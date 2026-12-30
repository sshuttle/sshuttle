import sys
import struct
import queue
import socket
import threading
import errno
import select
import os
import time

import sshuttle.helpers as helpers
from sshuttle.helpers import b, log, debug1, debug2, debug3, Fatal, set_non_blocking_io

MAX_CHANNEL = 65535

# Number of helper threads used to close finished sockets.
#
# close() on a socket is normally instant, but it can block in the kernel for
# many seconds on hosts where a socket-filter network extension inspects flow
# teardown (observed on macOS with third-party endpoint-security and VPN
# clients installed: individual close() calls blocking 9-12 seconds with the
# process at 0% CPU).
#
# sshuttle's event loop is single threaded, so one blocking close() stalls
# every other connection in the tunnel, not just the one being closed. The
# symptom is severe: requests that normally take 0.2s intermittently take
# 5-15s, and unrelated connections stall together in bursts because they are
# all queued behind the same close().
#
# Closing on helper threads keeps the event loop responsive. The threads only
# ever sleep in close(), so the pool size just sets how fast a backlog drains:
# CLOSERS/latency closes per second.
CLOSERS = 4

# Cap on the number of finished sockets waiting to be closed. Each one holds
# its fd open until a helper gets to it, so an unbounded queue trades a stalled
# event loop for fd exhaustion under sustained churn that outruns the closers.
# Past this many, close_later() closes inline instead: at that point the
# backlog is pathological and stalling is the lesser failure.
MAX_CLOSE_BACKLOG = 512

_close_q = None


def close_later(sock):
    """Close a finished socket without blocking the event loop.

    Only call this for sockets whose handler has already been dropped from
    the poll set, so nothing will touch them again. The socket object (not
    the fd) is queued, which keeps it referenced until the helper closes it,
    so the interpreter cannot close the same fd twice.

    If closes run slower than connection churn, the finished sockets pile up
    in the queue and hold their fds open until a helper gets to them. The
    queue is capped at MAX_CLOSE_BACKLOG for that reason; beyond it we close
    inline and take the stall, rather than run the process out of fds.
    """
    global _close_q
    if sock is None:
        return
    if _close_q is None:
        _close_q = queue.Queue(maxsize=MAX_CLOSE_BACKLOG)

        def closer():
            while True:
                sock = _close_q.get()
                try:
                    sock.close()
                except Exception as e:
                    debug1('error closing %r: %s' % (sock, e))

        for i in range(CLOSERS):
            threading.Thread(target=closer, name='sshuttle-closer-%d' % i,
                             daemon=True).start()
    try:
        _close_q.put_nowait(sock)
    except queue.Full:
        debug1('close backlog full (%d); closing inline' % MAX_CLOSE_BACKLOG)
        try:
            sock.close()
        except Exception as e:
            debug1('error closing %r: %s' % (sock, e))


# Before a reset, how often to look whether the peer has got everything, and
# how long to wait for one that does not read, in seconds.
RESET_POLL = 0.05
RESET_TIMEOUT = 60

_reset_q = None


def _unacked(sock):
    """How many bytes we wrote that the peer's kernel has not got yet."""
    if sys.platform == 'darwin':
        so_nwrite = 0x1024  # not in the socket module
        return sock.getsockopt(socket.SOL_SOCKET, so_nwrite)
    import fcntl
    import termios
    size = fcntl.ioctl(sock.fileno(), termios.TIOCOUTQ, struct.pack('i', 0))
    return struct.unpack('i', size)[0]


def _try_reset(sock, deadline):
    try:
        sock.getpeername()  # raises if the connection is gone already
        if _unacked(sock):
            if time.monotonic() > deadline:
                close_later(sock)  # EOF, whenever the peer gets that far
                return True
            # The peer may not read until it is done sending, so take that.
            sock.recv(1048576)
            return False
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                        struct.pack('ii', 1, 0))
    except BlockingIOError:
        return False
    except OSError as e:
        debug1('cannot reset %r: %s' % (sock, e))
    close_later(sock)
    return True


def reset_later(sock):
    """Like close_later(), but the peer gets a reset instead of EOF.

    A reset discards what the peer has not received yet, so first wait on a
    helper thread until it has everything. A peer that takes too long gets
    EOF after all, so that it cannot hold on to our descriptor.
    """
    global _reset_q
    sock.setblocking(False)
    deadline = time.monotonic() + RESET_TIMEOUT
    if _try_reset(sock, deadline):
        return
    if _reset_q is None:
        _reset_q = queue.Queue()

        def resetter():
            waiting = []
            while True:
                try:
                    waiting.append(_reset_q.get(
                        timeout=RESET_POLL if waiting else None))
                except queue.Empty:
                    pass
                waiting = [w for w in waiting if not _try_reset(*w)]

        threading.Thread(target=resetter, name='sshuttle-resetter',
                         daemon=True).start()
    _reset_q.put((sock, deadline))


# Latency control keeps at most a window of data in flight, so bulk data
# cannot fill ssh's buffers. A PING follows every quarter window and its PONG
# acks everything sent before it. The window doubles if it held data back and
# PINGs are at most LATENCY_TARGET / 2 over the fastest seen, halves when the
# last LATENCY_SAMPLES were over LATENCY_TARGET (or one far over), else holds.
# One PING per round trip counts, and none sent before a full new window.
# A PONG carries the peer's clock, so that a queue of the peer's own data on
# the way back does not count: both ends would react to it alike, and an end
# with a small window would never catch up.
LATENCY_BUFFER_SIZE = 32768
LATENCY_BUFFER_MAX = 16 * 1024 * 1024
LATENCY_TARGET = 0.03  # seconds of queueing a bulk transfer may add
LATENCY_SAMPLES = 4
LATENCY_IDLE = 4096  # a peer sending less per round trip has no queue

# Most channel data per mux packet. Channels wait while the mux has
# 2 * MAX_PACKET_DATA queued.
MAX_PACKET_DATA = 32768

# Most data one mux packet can hold: the length in its header is 16 bits.
# No UDP datagram is larger, so this is also the size to receive them with.
MAX_MUX_DATA = 65535

SHUT_RD = 0
SHUT_WR = 1
SHUT_RDWR = 2

HDR_LEN = 8

CMD_EXIT = 0x4200
CMD_PING = 0x4201
CMD_PONG = 0x4202
CMD_TCP_CONNECT = 0x4203
CMD_TCP_STOP_SENDING = 0x4204
CMD_TCP_EOF = 0x4205
CMD_TCP_DATA = 0x4206
CMD_ROUTES = 0x4207
CMD_HOST_REQ = 0x4208
CMD_HOST_LIST = 0x4209
CMD_DNS_REQ = 0x420a
CMD_DNS_RESPONSE = 0x420b
CMD_UDP_OPEN = 0x420c
CMD_UDP_DATA = 0x420d
CMD_UDP_CLOSE = 0x420e
CMD_TCP_RESET = 0x420f

cmd_to_name = {
    CMD_EXIT: 'EXIT',
    CMD_PING: 'PING',
    CMD_PONG: 'PONG',
    CMD_TCP_CONNECT: 'TCP_CONNECT',
    CMD_TCP_STOP_SENDING: 'TCP_STOP_SENDING',
    CMD_TCP_EOF: 'TCP_EOF',
    CMD_TCP_DATA: 'TCP_DATA',
    CMD_ROUTES: 'ROUTES',
    CMD_HOST_REQ: 'HOST_REQ',
    CMD_HOST_LIST: 'HOST_LIST',
    CMD_DNS_REQ: 'DNS_REQ',
    CMD_DNS_RESPONSE: 'DNS_RESPONSE',
    CMD_UDP_OPEN: 'UDP_OPEN',
    CMD_UDP_DATA: 'UDP_DATA',
    CMD_UDP_CLOSE: 'UDP_CLOSE',
    CMD_TCP_RESET: 'TCP_RESET',
}


NET_ERRS = [errno.ECONNREFUSED, errno.ETIMEDOUT,
            errno.EHOSTUNREACH, errno.ENETUNREACH,
            errno.EHOSTDOWN, errno.ENETDOWN,
            errno.ENETUNREACH, errno.ECONNABORTED,
            errno.ECONNRESET]


def _fd(sock):
    try:
        return sock.fileno()
    except AttributeError:
        return sock


def _fds(socks):
    return sorted(_fd(i) for i in socks)


def _select(r, w, x, timeout=None):
    """select.select() for descriptors of any number.

    select() cannot watch a descriptor numbered FD_SETSIZE (1024) or more,
    whatever the open file limit is. When it refuses, use poll() instead.
    """
    try:
        return select.select(r, w, x, timeout)
    except ValueError:
        if not hasattr(select, 'poll'):  # Windows
            raise
    masks = {}
    for socks, mask in ((r, select.POLLIN), (w, select.POLLOUT),
                        (x, select.POLLPRI)):
        for s in socks:
            fd = _fd(s)
            masks[fd] = masks.get(fd, 0) | mask
    poller = select.poll()
    for fd, mask in masks.items():
        poller.register(fd, mask)
    events = dict(poller.poll(None if timeout is None else timeout * 1000))
    if any(ev & select.POLLNVAL for ev in events.values()):
        raise OSError(errno.EBADF, os.strerror(errno.EBADF))
    # poll() reports errors and hangups whether asked to or not; select()
    # reports them as readable and writable, and so must we, or the caller
    # would be woken up forever without being told why.
    bad = select.POLLERR | select.POLLHUP

    def ready(socks, mask):
        return [s for s in socks if events.get(_fd(s), 0) & mask]
    return (ready(r, select.POLLIN | bad), ready(w, select.POLLOUT | bad),
            ready(x, select.POLLPRI))


def _nb_clean(func, *args):
    try:
        return func(*args)
    except (OSError, socket.error):
        # Note: In python2 socket.error != OSError (In python3, they are same)
        _, e = sys.exc_info()[:2]
        if e.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
            if helpers.verbose >= 3:
                debug3('%s: err was: %s' % (func.__name__, e))
            return None
        else:
            # Re-raise other errors (including EPIPE) so they can be handled
            # by the calling function appropriately
            raise


def _try_peername(sock):
    try:
        pn = sock.getpeername()
        if pn:
            return '%s:%s' % (pn[0], pn[1])
    except socket.error:
        _, e = sys.exc_info()[:2]
        if e.args[0] == errno.EINVAL:
            pass
        elif e.args[0] not in (errno.ENOTCONN, errno.ENOTSOCK, errno.EBADF):
            raise
    except AttributeError:
        pass
    return 'unknown'


_swcount = 0


class SockWrapper:
    exc = None
    rsock = None
    wsock = None
    peername = 'unknown'

    def dispose(self):
        """Hand our sockets to the closer pool.

        Only called once the wrapper's handler has been dropped from the
        poll set, so nothing will touch them again.
        """
        if self.aborted:
            reset_later(self.wsock)
            return
        close_later(self.rsock)
        if self.wsock is not self.rsock:
            close_later(self.wsock)

    def __init__(self, rsock, wsock, connect_to=None, peername=None):
        global _swcount
        _swcount += 1
        debug3('creating new SockWrapper (%d now exist)' % _swcount)
        self.exc = None
        self.rsock = rsock
        self.wsock = wsock
        self.shut_read = self.shut_write = False
        self.buf = []
        self.connect_to = connect_to
        self.outgoing = bool(connect_to)
        self.reset = False  # reading ended with an error, not with EOF
        self.write_failed = False
        self.aborted = False
        self.peername = peername or _try_peername(self.rsock)
        self.try_connect()

    def __del__(self):
        global _swcount
        _swcount -= 1
        debug1('%r: deleting (%d remain)' % (self, _swcount))
        if self.exc:
            debug1('%r: error was: %s' % (self, self.exc))

    def __repr__(self):
        if self.rsock is None or self.wsock is None:
            fds = '#?'
        elif self.rsock == self.wsock:
            fds = '#%d' % self.rsock.fileno()
        else:
            fds = '#%d,%d' % (self.rsock.fileno(), self.wsock.fileno())
        return 'SW%s:%s' % (fds, self.peername)

    def seterr(self, e):
        if not self.exc:
            self.exc = e
        # Only failures of connections we made are passed on. An application
        # that quits without reading everything also resets its connection,
        # and what it sent before that must still arrive.
        if self.outgoing and not self.shut_read:
            self.reset = True
        self.nowrite()
        self.noread()

    def try_connect(self):
        if self.connect_to and self.shut_write:
            self.noread()
            self.connect_to = None
        if not self.connect_to:
            return  # already connected
        self.rsock.setblocking(False)
        debug3('%r: trying connect to %r' % (self, self.connect_to))
        try:
            self.rsock.connect(self.connect_to)
            # connected successfully (Linux)
            self.connect_to = None
        except socket.error:
            _, e = sys.exc_info()[:2]
            debug3('%r: connect result: %s' % (self, e))
            if e.args[0] == errno.EINVAL:
                # this is what happens when you call connect() on a socket
                # that is now connected but returned EINPROGRESS last time,
                # on BSD, on python pre-2.5.1.  We need to use getsockopt()
                # to get the "real" error.  Later pythons do this
                # automatically, so this code won't run.
                realerr = self.rsock.getsockopt(socket.SOL_SOCKET,
                                                socket.SO_ERROR)
                e = socket.error(realerr, os.strerror(realerr))
                debug3('%r: fixed connect result: %s' % (self, e))
            if e.args[0] in [errno.EINPROGRESS, errno.EALREADY]:
                pass  # not connected yet
            elif sys.platform == 'win32' and e.args[0] == errno.WSAEWOULDBLOCK:  # 10035
                pass  # not connected yet
            elif e.args[0] == 0:
                if sys.platform == 'win32':
                    # On Windows "real" error of EINVAL could be 0, when socket is in connecting state
                    pass
                else:
                    # connected successfully (weird Linux bug?)
                    # Sometimes Linux seems to return EINVAL when it isn't
                    # invalid.  This *may* be caused by a race condition
                    # between connect() and getsockopt(SO_ERROR) (ie. it
                    # finishes connecting in between the two, so there is no
                    # longer an error).  However, I'm not sure of that.
                    #
                    # I did get at least one report that the problem went away
                    # when we added this, however.
                    self.connect_to = None
            elif e.args[0] == errno.EISCONN:
                # connected successfully (BSD + Windows)
                self.connect_to = None
            elif e.args[0] in NET_ERRS + [errno.EACCES, errno.EPERM]:
                # a "normal" kind of error
                self.connect_to = None
                self.seterr(e)
            else:
                raise  # error we've never heard of?!  barf completely.

    def noread(self):
        if not self.shut_read:
            debug2('%r: done reading' % self)
            self.shut_read = True

    def nowrite(self):
        if not self.shut_write:
            debug2('%r: done writing' % self)
            self.shut_write = True
            try:
                self.wsock.shutdown(SHUT_WR)
            except socket.error:
                _, e = sys.exc_info()[:2]
                if self.outgoing:
                    # There may be a reply left to read, and reading tells
                    # whether the connection ended or failed.
                    debug1('%r: nowrite: %s' % (self, e))
                else:
                    self.seterr('nowrite: %s' % e)

    def abort(self):
        """Like nowrite(), but the peer gets a reset instead of EOF."""
        if self.shut_write:
            return
        if sys.platform not in ('linux', 'darwin'):
            self.nowrite()
            return
        # shutdown() would send EOF; dispose() sends the reset
        self.aborted = self.shut_write = True
        self.noread()

    @staticmethod
    def too_full():
        return False  # fullness is determined by the socket's select() state

    def uwrite(self, buf):
        if self.connect_to:
            return 0  # still connecting
        self.wsock.setblocking(False)
        try:
            return _nb_clean(self.wsock.send, buf)
        except (OSError, socket.error):
            _, e = sys.exc_info()[:2]
            if e.errno == errno.EPIPE:
                debug1('%r: uwrite: got EPIPE' % self)
                self.nowrite()
                return 0
            else:
                # unexpected error... stream is dead
                if self.outgoing:
                    # Reported only once: reading now ends with EOF.
                    debug1('%r: uwrite: %s' % (self, e))
                    self.write_failed = True
                    self.nowrite()
                else:
                    self.seterr('uwrite: %s' % e)
                return 0

    def write(self, buf):
        assert buf
        return self.uwrite(buf)

    def uread(self):
        if self.connect_to:
            return None  # still connecting
        if self.shut_read:
            return
        self.rsock.setblocking(False)
        try:
            return _nb_clean(self.rsock.recv, 65536)
        except (OSError, socket.error):
            _, e = sys.exc_info()[:2]
            if e.errno == errno.EPIPE:
                debug1('%r: uread: got EPIPE' % self)
                self.noread()
                return b('')  # treat broken pipe as EOF
            else:
                self.seterr('uread: %s' % e)
                return b('')  # unexpected error... we'll call it EOF

    def fill(self):
        if self.buf:
            return
        rb = self.uread()
        if rb:
            self.buf.append(rb)
        if rb == b'':  # empty string means EOF; None means temporarily empty
            if self.write_failed:
                self.reset = True
            self.noread()

    def copy_to(self, outwrap):
        if self.buf and self.buf[0]:
            wrote = outwrap.write(self.buf[0])
            self.buf[0] = self.buf[0][wrote:]
        while self.buf and not self.buf[0]:
            self.buf.pop(0)
        if not self.buf and self.shut_read:
            if self.reset:
                outwrap.abort()
            else:
                outwrap.nowrite()


class Handler:

    def dispose(self):
        pass

    def __init__(self, socks=None, callback=None):
        self.ok = True
        self.socks = socks or []
        if callback:
            self.callback = callback

    def pre_select(self, r, w, x):
        for i in self.socks:
            r.add(i)

    def callback(self, sock):
        log('--no callback defined-- %r' % self)
        (r, _, _) = _select(self.socks, [], [], 0)
        for s in r:
            v = s.recv(4096)
            if not v:
                log('--closed-- %r' % self)
                self.socks = []
                self.ok = False


class Proxy(Handler):

    def dispose(self):
        self.wrap1.dispose()
        self.wrap2.dispose()

    def __init__(self, wrap1, wrap2):
        Handler.__init__(self, [wrap1.rsock, wrap1.wsock,
                                wrap2.rsock, wrap2.wsock])
        self.wrap1 = wrap1
        self.wrap2 = wrap2

    def pre_select(self, r, w, x):
        if self.wrap1.shut_write:
            self.wrap2.noread()
        if self.wrap2.shut_write:
            self.wrap1.noread()

        if self.wrap1.connect_to:
            w.add(self.wrap1.rsock)
        elif self.wrap1.buf:
            if not self.wrap2.too_full():
                w.add(self.wrap2.wsock)
        elif not self.wrap1.shut_read:
            r.add(self.wrap1.rsock)

        if self.wrap2.connect_to:
            w.add(self.wrap2.rsock)
        elif self.wrap2.buf:
            if not self.wrap1.too_full():
                w.add(self.wrap1.wsock)
        elif not self.wrap2.shut_read:
            r.add(self.wrap2.rsock)

    def callback(self, sock):
        self.wrap1.try_connect()
        self.wrap2.try_connect()
        # Every Proxy wakes when the shared mux is ready, so only read the
        # socket that woke us. select() is level triggered: nothing is lost.
        if sock is self.wrap1.rsock:
            self.wrap1.fill()
        if sock is self.wrap2.rsock:
            self.wrap2.fill()
        # Most Proxies are idle when the mux wakes them: nothing to do.
        if not (self.wrap1.buf or self.wrap2.buf or
                self.wrap1.shut_read or self.wrap2.shut_read):
            return
        self.wrap1.copy_to(self.wrap2)
        self.wrap2.copy_to(self.wrap1)
        if self.wrap1.buf and self.wrap2.shut_write:
            self.wrap1.buf = []
            self.wrap1.noread()
        if self.wrap2.buf and self.wrap1.shut_write:
            self.wrap2.buf = []
            self.wrap2.noread()
        if (self.wrap1.shut_read and self.wrap2.shut_read and
                not self.wrap1.buf and not self.wrap2.buf):
            self.ok = False
            self.wrap1.nowrite()
            self.wrap2.nowrite()


class Mux(Handler):

    def __init__(self, rfile, wfile, latency_control=True):
        Handler.__init__(self, [rfile, wfile])
        self.latency_control = latency_control
        self.rfile = rfile
        self.wfile = wfile
        self.new_channel = self.got_dns_req = self.got_routes = None
        self.got_udp_open = self.got_udp_data = self.got_udp_close = None
        self.got_host_req = self.got_host_list = None
        self.channels = {}
        self.chani = 0
        self.inbuf = b('')
        self.outbuf = []
        self.fullness = 0
        self.too_full = False
        self.limited = False  # did the window hold data back?
        self.window = LATENCY_BUFFER_SIZE
        self.min_rtt = None
        self.min_there = None  # fastest way there, plus the clocks' offset
        self.recent = []
        self.received = 0
        # fullness counts all bytes sent and is never reset.
        # pings maps each PING in flight to (time sent, fullness and
        # received then).
        self.acked = 0    # fullness acked by the latest PONG
        self.pinged = 0   # fullness at the last PING
        self.decided = 0  # PINGs up to here saw an old window
        self.seq = 0
        self.sampled = 0  # fullness at the last counted PING
        self.pings = {b('chicken'): (time.monotonic(), 0, 0)}
        self.queue_full = False
        self.packet_cap = MAX_PACKET_DATA
        self.send(0, CMD_PING, b('chicken'))

    def next_channel(self):
        # channel 0 is special, so we never allocate it
        for _ in range(1024):
            self.chani += 1
            if self.chani > MAX_CHANNEL:
                self.chani = 1
            if not self.channels.get(self.chani):
                return self.chani

    def amount_queued(self):
        total = 0
        for byte in self.outbuf:
            total += len(byte)
        return total

    def check_fullness(self):
        if not self.latency_control:
            return  # no window, full-size packets
        self.maybe_ping()
        self.update_too_full()
        # Small windows (slow links) get small packets so PINGs don't wait.
        self.packet_cap = max(1, min(MAX_PACKET_DATA, self.window // 4))

    def maybe_ping(self):
        # Waiting data always has a PING behind it, so a PONG will come.
        if self.fullness - self.pinged >= max(1, self.window // 4):
            self.seq += 1
            data = b('rt%d' % self.seq)
            self.send(0, CMD_PING, data)
            self.pinged = self.fullness  # after the PING's own bytes
            self.pings[data] = (time.monotonic(), self.fullness,
                                self.received)

    def update_too_full(self):
        self.too_full = (self.latency_control and
                         self.fullness - self.acked > self.window)
        self.limited |= self.too_full

    def adapt_window(self, data):
        data, _, peer_time = data.partition(b' ')
        entry = self.pings.pop(data, None)
        if entry is None:
            return
        sent, at, received = entry
        self.acked = max(self.acked, at)
        rtt = time.monotonic() - sent
        if self.min_rtt is None or rtt < self.min_rtt:
            self.min_rtt = rtt
        queued = self.queued_there(rtt, float(peer_time) - sent,
                                   self.received - received)
        # Hot path: format only when logging.
        if helpers.verbose >= 2:
            debug2('PING %r rtt=%.1fms min=%.1fms queued=%.1fms window=%d '
                   'in flight=%d'
                   % (data, rtt * 1000, self.min_rtt * 1000, queued * 1000,
                      self.window, self.fullness - self.acked))
        if data == b('chicken'):
            return  # the initial PING only measures the idle round trip
        if at <= self.decided:
            return  # sent before the window last changed
        if at < self.sampled + self.window:
            return  # same round trip as the last sample
        self.sampled = at
        old = self.window
        self.recent = (self.recent + [queued])[-LATENCY_SAMPLES:]
        # The limit for the whole round trip is only a safeguard against
        # drifting clocks: a slow way back alone may take 0.3 s.
        if (min(self.recent) > LATENCY_TARGET or
                queued > 4 * LATENCY_TARGET or
                rtt - self.min_rtt > 16 * LATENCY_TARGET):
            self.window = max(self.window // 2, LATENCY_BUFFER_SIZE)
        elif queued <= LATENCY_TARGET / 2 and self.limited:
            self.window = min(self.window * 2,
                              max(LATENCY_BUFFER_MAX, LATENCY_BUFFER_SIZE))
        self.limited = False
        if self.window != old:
            self.decided = self.fullness + self.window

    def queued_there(self, rtt, there, received):
        """How much of a PING's round trip was queueing on the way there."""
        # The fastest way there if nothing was queued on the way back.
        fastest = there - (rtt - self.min_rtt)
        if self.min_there is None or received < LATENCY_IDLE:
            self.min_there = fastest  # also follows drifting clocks
        self.min_there = min(there, max(self.min_there, fastest))
        return there - self.min_there

    def send(self, channel, cmd, data):
        assert isinstance(data, bytes)
        assert len(data) <= MAX_MUX_DATA
        p = struct.pack('!ccHHH', b('S'), b('S'), channel, cmd, len(data)) \
            + data
        self.outbuf.append(p)
        if helpers.verbose >= 2:
            debug2(' > channel=%d cmd=%s len=%d (fullness=%d)'
                   % (channel, cmd_to_name.get(cmd, hex(cmd)),
                      len(data), self.fullness))
        # debug3('>>> data: %r' % data)
        self.fullness += len(data)

    def send_udp_data(self, channel, addr, data):
        """Send a UDP datagram, together with the address of the far end.

        They must fit in one packet. That is always so with IPv4, but not for
        the last few bytes of the largest IPv6 datagrams. Drop those.
        """
        ip, port = addr[:2]
        packet = b('%s,%d,' % (ip, port)) + data
        if len(packet) > MAX_MUX_DATA:
            log('warning: UDP packet of %d bytes is too large.  Discarded.'
                % len(data))
            return
        self.send(channel, CMD_UDP_DATA, packet)

    def got_packet(self, channel, cmd, data):
        if helpers.verbose >= 2:
            debug2('<  channel=%d cmd=%s len=%d'
                   % (channel, cmd_to_name.get(cmd, hex(cmd)), len(data)))
        # debug3('<<< data: %r' % data)
        if cmd == CMD_PING:
            self.send(0, CMD_PONG, b'%s %.6f' % (data, time.monotonic()))
        elif cmd == CMD_PONG:
            debug2('received PING response')
            self.adapt_window(data)
            self.update_too_full()
        elif cmd == CMD_EXIT:
            self.ok = False
        elif cmd == CMD_TCP_CONNECT:
            assert not self.channels.get(channel)
            if self.new_channel:
                self.new_channel(channel, data)
        elif cmd == CMD_DNS_REQ:
            assert not self.channels.get(channel)
            if self.got_dns_req:
                self.got_dns_req(channel, data)
        elif cmd == CMD_UDP_OPEN:
            assert not self.channels.get(channel)
            if self.got_udp_open:
                self.got_udp_open(channel, data)
        elif cmd == CMD_ROUTES:
            if self.got_routes:
                self.got_routes(data)
            else:
                raise Exception('got CMD_ROUTES without got_routes?')
        elif cmd == CMD_HOST_REQ:
            if self.got_host_req:
                self.got_host_req(data)
            else:
                raise Exception('got CMD_HOST_REQ without got_host_req?')
        elif cmd == CMD_HOST_LIST:
            if self.got_host_list:
                self.got_host_list(data)
            else:
                raise Exception('got CMD_HOST_LIST without got_host_list?')
        else:
            callback = self.channels.get(channel)
            if not callback:
                log('warning: closed channel %d got cmd=%s len=%d'
                    % (channel, cmd_to_name.get(cmd, hex(cmd)), len(data)))
            else:
                callback(cmd, data)

    def flush(self):
        set_non_blocking_io(self.wfile.fileno())
        # Write until the pipe is full, not one packet per select().
        while self.outbuf:
            wrote = _nb_clean(self.wfile.write, self.outbuf[0])
            if helpers.verbose >= 2:
                debug2('mux wrote: %r/%d' % (wrote, len(self.outbuf[0])))
            if not wrote:
                break
            if wrote < len(self.outbuf[0]):
                self.outbuf[0] = self.outbuf[0][wrote:]
                break
            del self.outbuf[0]
        # Let channels refill this round once the queue has drained.
        if self.queue_full:
            self.queue_full = self.amount_queued() >= 2 * MAX_PACKET_DATA

    def fill(self):
        set_non_blocking_io(self.rfile.fileno())
        try:
            # If LATENCY_BUFFER_SIZE is inappropriately large, we will
            # get a MemoryError here. Read no more than 1MiB, and at least
            # 64 KiB so a full packet fits in one read.
            read = _nb_clean(self.rfile.read,
                             min(1048576, max(LATENCY_BUFFER_SIZE, 65536)))
            if helpers.verbose >= 2:
                debug2('mux read: %r' % len(read))
        except OSError:
            _, e = sys.exc_info()[:2]
            raise Fatal('other end: %r' % e)
        # log('<<< %r' % b)
        if read == b(''):  # EOF
            self.ok = False
        if read:
            self.inbuf += read
            self.received += len(read)

    def handle(self):
        self.fill()
        # Copy the rest of the buffer once per read, not once per packet.
        buf = self.inbuf
        pos = 0
        while len(buf) - pos >= HDR_LEN:
            (s1, s2, channel, cmd, datalen) = \
                struct.unpack_from('!ccHHH', buf, pos)
            assert s1 == b('S')
            assert s2 == b('S')
            end = pos + HDR_LEN + datalen
            if len(buf) < end:
                break
            self.got_packet(channel, cmd, buf[pos + HDR_LEN:end])
            pos = end
        self.inbuf = buf[pos:]

    def pre_select(self, r, w, x):
        # Once per round, so every channel gets its turn.
        self.queue_full = self.amount_queued() >= 2 * MAX_PACKET_DATA
        r.add(self.rfile)
        if self.outbuf:
            w.add(self.wfile)

    def callback(self, sock):
        (r, w, _) = _select([self.rfile], [self.wfile], [], 0)
        if self.rfile in r:
            self.handle()
        if self.outbuf and self.wfile in w:
            self.flush()


class MuxWrapper(SockWrapper):
    mux = None
    channel = None

    def dispose(self):
        # Our rsock/wsock are the mux's own stdin/stdout, shared by every
        # channel; the mux owns them and they must outlive us.
        pass

    def __init__(self, mux, channel):
        SockWrapper.__init__(self, mux.rfile, mux.wfile, peername='unknown')
        self.channel = channel
        mux.channels[channel] = self.got_packet
        self.mux = mux
        self.socks = []
        debug2('new channel: %d' % channel)

    def __del__(self):
        if self.mux is not None:
            self.nowrite()
        SockWrapper.__del__(self)

    def __repr__(self):
        return 'SW%r:Mux#%s' % (self.peername, self.channel)

    def noread(self):
        if not self.shut_read:
            self.mux.send(self.channel, CMD_TCP_STOP_SENDING, b(''))
            self.setnoread()

    def setnoread(self):
        if not self.shut_read:
            debug2('%r: done reading' % self)
            self.shut_read = True
            self.maybe_close()

    def nowrite(self):
        if not self.shut_write:
            self.mux.send(self.channel, CMD_TCP_EOF, b(''))
            self.setnowrite()

    def setnowrite(self):
        if not self.shut_write:
            debug2('%r: done writing' % self)
            self.shut_write = True
            self.maybe_close()

    def abort(self):
        if not (self.shut_read and self.shut_write):
            self.mux.send(self.channel, CMD_TCP_RESET, b(''))
            self.setnoread()
            self.setnowrite()

    def maybe_close(self):
        if self.shut_read and self.shut_write:
            debug2('%r: closing connection' % self)
            # remove the mux's reference to us.  The python garbage collector
            # will then be able to reap our object.
            self.mux.channels[self.channel] = None

    def too_full(self):
        return self.mux.too_full or self.mux.queue_full

    def uwrite(self, buf):
        if self.too_full():
            return 0  # too much already enqueued
        # At least 1, so a bad --latency-buffer-size cannot cut data off.
        buf = buf[:max(1, min(LATENCY_BUFFER_SIZE, self.mux.packet_cap))]
        self.mux.send(self.channel, CMD_TCP_DATA, buf)
        if self.mux.latency_control:
            self.mux.maybe_ping()  # too_full stays per round, for fairness
        return len(buf)

    def uread(self):
        if self.shut_read:
            return b('')  # EOF
        else:
            return None  # no data available right now

    def fill(self):
        pass  # channel data and EOF arrive through got_packet()

    def got_packet(self, cmd, data):
        if cmd == CMD_TCP_EOF:
            # Remote side already knows the status - set flag but don't notify
            self.setnoread()
        elif cmd == CMD_TCP_STOP_SENDING:
            # Remote side already knows the status - set flag but don't notify
            self.setnowrite()
        elif cmd == CMD_TCP_RESET:
            if not self.shut_read:  # else EOF came first
                self.reset = True
            self.setnoread()
            self.setnowrite()
        elif cmd == CMD_TCP_DATA:
            self.buf.append(data)
        else:
            raise Exception('unknown command %d (%d bytes)'
                            % (cmd, len(data)))


def set_nodelay(sock):
    """Send small writes at once instead of waiting for the last ACK."""
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError as e:
        # macOS refuses this once the peer has closed the connection.
        debug2('could not set TCP_NODELAY: %s' % e)


def connect_dst(family, ip, port):
    debug2('Connecting to %s:%d' % (ip, port))
    outsock = socket.socket(family)
    set_nodelay(outsock)

    return SockWrapper(outsock, outsock,
                       connect_to=(ip, port),
                       peername='%s:%d' % (ip, port))


def runonce(handlers, mux):
    r = set()
    w = set()
    x = set()
    to_remove = [s for s in handlers if not s.ok]
    for h in to_remove:
        handlers.remove(h)
        h.dispose()

    for s in handlers:
        s.pre_select(r, w, x)
    # Called every round: skip building the debug strings unless needed.
    if helpers.verbose >= 2:
        debug2('Waiting: %d r=%r w=%r x=%r (fullness=%d/%d)'
               % (len(handlers), _fds(r), _fds(w), _fds(x),
                  mux.fullness, mux.too_full))
    (r, w, x) = _select(r, w, x)
    if helpers.verbose >= 2:
        debug2('  Ready: %d r=%r w=%r x=%r'
               % (len(handlers), _fds(r), _fds(w), _fds(x)))
    ready = set(r + w + x)
    did = {}
    for h in handlers:
        for s in h.socks:
            if s in ready:
                h.callback(s)
                did[s] = 1
    for s in ready:
        if s not in did:
            raise Fatal('socket %r was not used by any handler' % s)
