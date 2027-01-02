import getopt
import sys
import os
import re
import socket
import zlib
import importlib
import importlib.util
import subprocess as ssubprocess
import shlex
from shlex import quote
import ipaddress
from urllib.parse import urlparse

import sshuttle.helpers as helpers
from sshuttle.helpers import debug1, debug2, which, get_path, SocketRWShim, Fatal


def get_module_source(name):
    spec = importlib.util.find_spec(name)
    with open(spec.origin, "rt") as f:
        return f.read().encode("utf-8")


def empackage(z, name, data=None):
    if not data:
        data = get_module_source(name)
    content = z.compress(data)
    content += z.flush(zlib.Z_SYNC_FLUSH)

    return b'%s\n%d\n%s' % (name.encode("ASCII"), len(content), content)


# The options of ssh, as in its own getopt() call.
SSH_OPTIONS = ("1246ACGKMNTVXYZafgknqstvxy"
               "B:D:E:F:I:J:L:O:P:Q:R:S:W:b:c:e:i:l:m:o:p:w:")


def ssh_config_commands(ssh_cmd):
    """
    Returns the commands to use for 'ssh -G' for the remote and for a jump
    host, so that they see the options given with --ssh-cmd. ssh hands only
    -F on to the jump host.

    If --ssh-cmd runs something other than ssh, we can't know if it supports
    -G, so plain ssh is used.
    """
    sshl = shlex.split(ssh_cmd) if ssh_cmd else []
    if not sshl or os.path.basename(sshl[0]) not in ('ssh', 'ssh.exe'):
        return ['ssh'], ['ssh']
    try:
        opts, _ = getopt.getopt(sshl[1:], SSH_OPTIONS)
    except getopt.GetoptError:
        opts = []
    jump = [sshl[0]]
    for opt, value in opts:
        if opt == '-F':
            jump += [opt, value]
    return sshl, jump


def parse_hostname(remotename, ssh_cmd=None):
    """
    Parse and resolve SSH remote hostname.
    Uses 'ssh -G' to query the effective SSH configuration, with the options
    from ssh_cmd (--ssh-cmd).
    Returns tuple of (remote_host, proxy_host, proxy_command, port).
    If a ProxyJump is used, port is the port of the first jump host,
    because that is where ssh connects to.
    """
    username, _, port, host = parse_hostport(remotename)
    if not host:
        return None, None, None, port

    remote_host = None
    proxy_host = None
    proxy_user = None
    proxy_port = None
    proxy_command = None
    remote_port = None

    try:
        remote_ssh, jump_ssh = ssh_config_commands(ssh_cmd)
        # Give ssh the same user and port as connect() does: a Match block
        # can depend on the user, and a host given with a port can still be
        # an alias or have a ProxyJump.
        args = remote_ssh + ['-G']
        if port is not None:
            args += ['-p', str(port)]
        args += ["{}@{}".format(username, host) if username else host]
        result = ssubprocess.run(
            args,
            capture_output=True, text=True, timeout=2)
        if result.returncode == 0:
            for line in result.stdout.split('\n'):
                if line.startswith('hostname '):
                    remote_host = line.split(' ', 1)[1].strip()
                elif line.startswith('port '):
                    remote_port = int(line.split(' ', 1)[1].strip())
                elif line.startswith('proxyjump '):
                    proxy_raw = line.split(' ', 1)[1].strip()
                    proxy_user, proxy_host, proxy_port = \
                        parse_proxyjump(proxy_raw)
                elif line.startswith('proxycommand '):
                    command = line.split(' ', 1)[1].strip()
                    if command.lower() != 'none':
                        proxy_command = command
    except Exception:
        pass

    if proxy_host:
        # ssh connects to the first jump host, not to the remote host. Its
        # real name and port may come from its own Host block.
        proxy_host, proxy_port = resolve_jump_host(
            proxy_user, proxy_host, proxy_port, jump_ssh)
        return remote_host or host, proxy_host, proxy_command, proxy_port

    if port is None:
        port = remote_port
        if port is None:
            debug1("Could not determine SSH port; using default port 22.\n")
            port = 22

    return remote_host or host, proxy_host, proxy_command, port


def resolve_jump_host(user, host, port, ssh_cmd=('ssh',)):
    """
    Returns (hostname, port) that ssh connects to for the jump host, as
    printed by 'ssh -G'. Falls back to the given host and port (or 22).
    """
    hostname = None
    args = [*ssh_cmd, '-G']
    if user:
        args += ['-l', user]
    if port is not None:
        args += ['-p', str(port)]
    try:
        result = ssubprocess.run(
            args + [host],
            capture_output=True, text=True, timeout=2)
        if result.returncode == 0:
            for line in result.stdout.split('\n'):
                if line.startswith('hostname '):
                    hostname = line.split(' ', 1)[1].strip()
                elif line.startswith('port '):
                    port = int(line.split(' ', 1)[1].strip())
    except Exception:
        pass
    return hostname or host, port if port is not None else 22


def parse_proxyjump(proxyjump):
    """
    parses the proxyjump value printed by 'ssh -G', looking like this:

            [user@]host[:port][,[user@]host[:port]...]

    where numeric hosts are in brackets, e.g. [192.0.2.1]:22

    and returns a tuple (user, host, port) for the first jump host, which is
    the one ssh connects to directly. user and port are None if not given.
    """
    first_hop = proxyjump.split(',', 1)[0]
    # ssh -G prints the first hop of a chain as given, maybe as a URI
    if first_hop.startswith('ssh://'):
        first_hop = first_hop[len('ssh://'):]
    match = re.match(r'(?:(.*)@)?\[([^]]+)](?::(\d+))?$', first_hop)
    if match:
        user, host, port = match.groups()
        return user, host, int(port) if port else None
    user, _, port, host = parse_hostport(first_hop)
    return user, host, port


def parse_hostport(rhostport):
    """
    parses the given rhostport variable, looking like this:

            [username[:password]@]host[:port]

    if only host is given, can be a hostname, IPv4/v6 address or a ssh alias
    from ~/.ssh/config

    and returns a tuple (username, password, port, host)
    """
    # leave use of default port to ssh command to prevent overwriting
    # ports configured in ~/.ssh/config when no port is given
    if rhostport is None or len(rhostport) == 0:
        return None, None, None, None
    port = None
    username = None
    password = None
    host = rhostport

    if "@" in host:
        # split username (and possible password) from the host[:port]
        username, host = host.rsplit("@", 1)
        # Fix #410 bad username error detect
        if ":" in username:
            # this will even allow for the username to be empty
            username, password = username.split(":", 1)

    if ":" in host:
        # IPv6 address and/or got a port specified

        # If it is an IPv6 address with port specification,
        # then it will look like: [::1]:22

        try:
            # try to parse host as an IP address,
            # if that works it is an IPv6 address
            host = str(ipaddress.ip_address(host))
        except ValueError:
            # if that fails parse as URL to get the port
            try:
                parsed = urlparse('//{}'.format(host))
            except ValueError:
                raise Fatal("--remote %r is not a valid host:port format"
                            % rhostport)
            try:
                host = str(ipaddress.ip_address(parsed.hostname))
            except ValueError:
                # else if both fails, we have a hostname with port.
                # parsed.hostname is lowercased, but ssh matches "Host"
                # aliases case-sensitively, so keep the original text.
                host = parsed.netloc.rsplit(':', 1)[0]
            try:
                port = parsed.port
            except ValueError:
                raise Fatal("--remote %r does not have a valid port; it must "
                            "be a number between 0 and 65535" % rhostport)

    if password is None or len(password) == 0:
        password = None

    return username, password, port, host


def connect(ssh_cmd, rhostport, python, stderr, add_cmd_delimiter, remote_shell, options):
    username, password, port, host = parse_hostport(rhostport)
    if username:
        rhost = "{}@{}".format(username, host)
    else:
        rhost = host

    z = zlib.compressobj(1)
    content = get_module_source('sshuttle.assembler')
    optdata = ''.join("%s=%r\n" % (k, v) for (k, v) in list(options.items()))
    optdata = optdata.encode("UTF8")
    content2 = (empackage(z, 'sshuttle') +
                empackage(z, 'sshuttle.cmdline_options', optdata) +
                empackage(z, 'sshuttle.helpers') +
                empackage(z, 'sshuttle.ssnet') +
                empackage(z, 'sshuttle.hostwatch') +
                empackage(z, 'sshuttle.server') +
                b"\n")

    # If the exec() program calls sys.exit(), it should exit python
    # and the sys.exit(98) call won't be reached (so we try to only
    # exit that way in the server). However, if the code that we
    # exec() simply returns from main, then we will return from
    # exec(). If the server's python process dies, it should stop
    # executing and also won't reach sys.exit(98).
    #
    # So, we shouldn't reach sys.exit(98) and we certainly shouldn't
    # reach it immediately after trying to start the server.
    pyscript = r"""
                import sys, os;
                verbosity=%d;
                stdin = os.fdopen(0, 'rb');
                exec(compile(stdin.read(%d), 'assembler.py', 'exec'));
                sys.exit(98);
                """ % (helpers.verbose or 0, len(content))
    pyscript = re.sub(r'\s+', ' ', pyscript.strip())

    if not rhost:
        # ignore the --python argument when running locally; we already know
        # which python version works.
        argv = [sys.executable, '-c', pyscript]
    else:
        if ssh_cmd:
            sshl = shlex.split(ssh_cmd)
        else:
            sshl = ['ssh']
        if port is not None:
            portl = ["-p", str(port)]
        else:
            portl = []
        if remote_shell == "cmd":
            pycmd = '"%s" -c "%s"' % (python or 'python', pyscript)
        elif remote_shell == "powershell":
            for c in ('\'', ' ', ';', '(', ')', ','):
                pyscript = pyscript.replace(c, '`' + c)
            pycmd = '%s -c %s' % (python or 'python', pyscript)
        else:  # posix shell expected
            if python:
                pycmd = '"%s" -c "%s"' % (python, pyscript)
            else:
                # By default, we run the following code in a shell.
                # However, with restricted shells and other unusual
                # situations, there can be trouble. See the RESTRICTED
                # SHELL section in "man bash" for more information. The
                # code makes many assumptions:
                #
                # (1) That /bin/sh exists and that we can call it.
                # Restricted shells often do *not* allow you to run
                # programs specified with an absolute path like /bin/sh.
                # Either way, if there is trouble with this, it should
                # return error code 127.
                #
                # (2) python3 or python exists in the PATH and is
                # executable. If they aren't, then exec won't work (see (4)
                # below).
                #
                # (3) In /bin/sh, that we can redirect stderr in order to
                # hide the version that "python3 -V" might print (some
                # restricted shells don't allow redirection, see
                # RESTRICTED SHELL section in 'man bash'). However, if we
                # are in a restricted shell, we'd likely have trouble with
                # assumption (1) above.
                #
                # (4) The 'exec' command should work except if we failed
                # to exec python because it doesn't exist or isn't
                # executable OR if exec isn't allowed (some restricted
                # shells don't allow exec). If the exec succeeded, it will
                # not return and not get to the "exit 97" command. If exec
                # does return, we exit with code 97.
                #
                # Specifying the exact python program to run with --python
                # avoids many of the issues above. However, if
                # you have a restricted shell on remote, you may only be
                # able to run python if it is in your PATH (and you can't
                # run programs specified with an absolute path). In that
                # case, sshuttle might not work at all since it is not
                # possible to run python on the remote machine---even if
                # it is present.
                devnull = '/dev/null'
                pycmd = ("P=python3; $P -V 2>%s || P=python; "
                         "exec \"$P\" -c %s; exit 97") % \
                    (devnull, quote(pyscript))
                pycmd = ("/bin/sh -c {}".format(quote(pycmd)))

        if password is not None:
            os.environ['SSHPASS'] = str(password)
            argv = (["sshpass", "-e"] + sshl +
                    portl + [rhost])

        else:
            argv = (sshl + portl + [rhost])

        if add_cmd_delimiter:
            argv += ['--', pycmd]
        else:
            argv += [pycmd]

    # Our which() function searches for programs in get_path()
    # directories (which include PATH). This step isn't strictly
    # necessary if ssh is already in the user's PATH, but it makes the
    # error message friendlier if the user incorrectly passes in a
    # custom ssh command that we cannot find.
    abs_path = which(argv[0])
    if abs_path is None:
        raise Fatal("Failed to find '%s' in path %s" % (argv[0], get_path()))
    argv[0] = abs_path

    if sys.platform != 'win32':
        (s1, s2) = socket.socketpair()
        pstdin, pstdout = os.dup(s1.fileno()), os.dup(s1.fileno())

        def preexec_fn():
            # runs in the child process
            s2.close()
        s1.close()

        def get_server_io():
            os.close(pstdin)
            os.close(pstdout)
            return s2.makefile("rb", buffering=0), s2.makefile("wb", buffering=0)
    else:
        # In Windows CPython, BSD sockets are not supported as subprocess stdio
        # and select.select() used in ssnet.py won't work on Windows pipes.
        # So we have to use both socketpair (for select.select) and pipes (for subprocess.Popen) together
        # along with reader/writer threads to stream data between them
        # NOTE: Their could be a better way. Need to investigate further on this.
        #   Either to use sockets as stdio for subprocess. Or to use pipes but with a select() alternative
        #   https://stackoverflow.com/questions/4993119/redirect-io-of-process-to-windows-socket

        pstdin = ssubprocess.PIPE
        pstdout = ssubprocess.PIPE

        preexec_fn = None

        def get_server_io():
            shim = SocketRWShim(p.stdout, p.stdin, on_end=lambda: p.terminate())
            return shim.makefiles()

    # See: stackoverflow.com/questions/48671215/howto-workaround-of-close-fds-true-and-redirect-stdout-stderr-on-windows
    close_fds = False if sys.platform == 'win32' else True

    debug2("executing: %r" % argv)
    p = ssubprocess.Popen(argv, stdin=pstdin, stdout=pstdout, preexec_fn=preexec_fn,
                          close_fds=close_fds, stderr=stderr, bufsize=0)

    rfile, wfile = get_server_io()
    wfile.write(content)
    wfile.write(content2)
    return p, rfile, wfile
