import errno
import inspect
import os
import socket
import sys
from unittest.mock import Mock, patch

import pytest

from sshuttle import client, cmdline, ssnet
from sshuttle.methods import Features


@pytest.mark.parametrize("kind", [socket.SOCK_STREAM, socket.SOCK_DGRAM])
@pytest.mark.parametrize("ipv4", [True, False])
@pytest.mark.parametrize("os_name", ["posix", "nt"])
def test_ipv6_only_set_before_bind_only_with_ipv4(kind, ipv4, os_name):
    v6 = Mock()
    v4 = Mock()
    with patch.object(client.socket, "socket", side_effect=[v6, v4]), \
            patch.object(client.os, "name", os_name):
        listener = client.MultiListener(kind)
        listener.bind(("::", 12300), ("0.0.0.0", 12300) if ipv4 else None)
    reuse = [("setsockopt", (socket.SOL_SOCKET, socket.SO_REUSEADDR, 1), {})] \
        if os_name == "posix" and kind == socket.SOCK_STREAM else []
    options = reuse + ([("setsockopt", (socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1), {})]
                       if ipv4 else [])
    assert v6.mock_calls == options + [("bind", (("::", 12300),), {})]
    if ipv4:
        assert v4.mock_calls == reuse + [("bind", (("0.0.0.0", 12300),), {})]


@pytest.mark.parametrize("kind", [socket.SOCK_STREAM, socket.SOCK_DGRAM])
def test_ipv4_only_does_not_set_ipv6_option(kind):
    sock = Mock()
    with patch.object(client.socket, "socket", return_value=sock) as create:
        client.MultiListener(kind).bind(None, ("0.0.0.0", 12300))
    create.assert_called_once_with(socket.AF_INET, kind, 0)
    if os.name == "posix" and kind == socket.SOCK_STREAM:
        sock.setsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    else:
        sock.setsockopt.assert_not_called()


@pytest.mark.parametrize("kind", [socket.SOCK_STREAM, socket.SOCK_DGRAM])
def test_dual_wildcard_real_sockets(kind):
    if not socket.has_ipv6:
        pytest.skip("IPv6 unavailable")
    listener = client.MultiListener(kind)
    try:
        try:
            listener.bind(("::", 0), None)
        except OSError as exc:
            if exc.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                pytest.skip("IPv6 unavailable on this host")
            raise
        port = listener.v6.getsockname()[1]
        listener.v6.close()
        listener = client.MultiListener(kind)
        listener.bind(("::", port), ("0.0.0.0", port))
        assert listener.v6.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) == 1
        if kind == socket.SOCK_STREAM:
            listener.listen(1)
        assert listener.v4.getsockname()[1] == port
    finally:
        for sock in (listener.v6, listener.v4):
            if sock is not None:
                sock.close()


@pytest.mark.parametrize("kind", [socket.SOCK_STREAM, socket.SOCK_DGRAM])
def test_real_occupied_ipv4_port_still_raises(kind):
    occupied = socket.socket(socket.AF_INET, kind)
    listener = client.MultiListener(kind)
    try:
        if os.name == "posix" and kind == socket.SOCK_STREAM:
            occupied.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        occupied.bind(("0.0.0.0", 0))
        if kind == socket.SOCK_STREAM:
            occupied.listen(1)
        with pytest.raises(OSError) as exc:
            listener.bind(None, ("0.0.0.0", occupied.getsockname()[1]))
            if kind == socket.SOCK_STREAM:
                listener.listen(1)
        assert exc.value.errno == errno.EADDRINUSE
    finally:
        occupied.close()
        if listener.v4 is not None:
            listener.v4.close()


@pytest.mark.parametrize("ports", [
    (12300, 12300), (12300, 12299), (0, 0), (12300, 0), (0, 12300),
    (12299, 0), (0, 12299), (None, 12304), (12304, None),
])
@pytest.mark.parametrize("dns", [False, True])
@pytest.mark.parametrize("flush_dns", [False, True])
@pytest.mark.parametrize("udp", [False, True])
@pytest.mark.parametrize("error", [None, errno.EADDRINUSE, errno.EACCES])
@pytest.mark.parametrize("failing_call", ["bind", "listen"])
def test_startup_port_bookkeeping(ports, dns, flush_dns, udp, error, failing_call):
    features = Features()
    for name in ("ipv4", "ipv6", "dns", "loopback_proxy_port"):
        setattr(features, name, True)
    features.udp = udp
    features.user = features.group = False
    fw = Mock()
    fw.method.assert_features = Mock()
    fw.method.get_supported_features.return_value = features
    fw.method.name = "fake"
    listeners = []

    def make_listener(*args):
        listener = Mock()
        if not listeners and error is not None:
            getattr(listener, failing_call).side_effect = OSError(error, "test failure")
        listeners.append(listener)
        return listener

    args = {name: None for name in inspect.signature(client.main).parameters}
    addresses = tuple((host, port) if port is not None else None
                      for host, port in zip(("::1", "127.0.0.1"), ports))
    nameserver = (socket.AF_INET, "192.0.2.1") if addresses[1] else (socket.AF_INET6, "2001:db8::1")
    args.update(listenip_v6=addresses[0], listenip_v4=addresses[1],
                remotename="example.invalid", nslist=[nameserver] if dns else [],
                subnets_include=[], subnets_exclude=[], daemon=False, flush_dns=flush_dns)
    with patch.object(client, "FirewallClient", return_value=fw) as firewall_client, \
            patch.object(client, "MultiListener", side_effect=make_listener), \
            patch.object(client.ssh, "parse_hostname", return_value=(None, None, None, 22)), \
            patch.object(client, "_main", return_value=0):
        if error == errno.EACCES or (error and 0 not in ports):
            with pytest.raises(client.Fatal, match="test failure"):
                client.main(**args)
            listeners[0].bind.assert_called_once_with(*(
                (address[0], address[1] or 12300) if address else None
                for address in addresses))
            assert len(listeners) == 1 + udp
            return
        assert client.main(**args) == 0
    firewall_client.assert_called_once_with(None, None, flush_dns=flush_dns)
    tcp = listeners[(1 + udp) if error else 0]
    candidate = 12299 if error else 12300
    expected = tuple((address[0], address[1] or candidate) if address else None
                     for address in addresses)
    tcp.bind.assert_called_once_with(*expected)
    if udp:
        listeners[listeners.index(tcp) + 1].bind.assert_called_once_with(*expected)
    tcp.listen.assert_called_once_with(socket.SOMAXCONN)
    if error:
        listeners[0].close.assert_called_once_with()
        if udp:
            listeners[1].close.assert_called_once_with()
    tcp_ports = {address[1] for address in tcp.bind.call_args.args if address}
    if dns:
        dns_ports = {address[1] for address in listeners[-1].bind.call_args.args if address}
        assert tcp_ports.isdisjoint(dns_ports)
    fw.setup.assert_called_once()
    fw.done.assert_called_once()


def _run_with_listen(listen):
    """Run the sshuttle command with --listen, without a firewall or ssh."""
    fw = Mock()
    fw.method.assert_features = Mock()
    fw.method.get_supported_features.return_value = Mock(
        ipv4=True, ipv6=True, udp=False, dns=True, loopback_proxy_port=True)
    argv = ["sshuttle", "-r", "example.invalid", "-l", listen, "10.0.0.0/8"]
    with patch.object(sys, "argv", argv), \
            patch.object(client, "FirewallClient", return_value=fw), \
            patch.object(client.ssh, "parse_hostname", return_value=(None, None, None, 22)), \
            patch.object(client, "_main", return_value=0):
        return cmdline.main()


def test_listen_port_in_use_is_reported_without_a_traceback(capsys):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        listen = "127.0.0.1:%d" % occupied.getsockname()[1]
        assert _run_with_listen(listen) == 99
    assert "fatal: Could not listen on %s: %s" % (
        listen, os.strerror(errno.EADDRINUSE)) in capsys.readouterr().err


@pytest.mark.parametrize("listen", ["192.0.2.10:12200", "192.0.2.10:12200,[::1]:0"])
def test_listen_address_of_another_host_is_reported_without_a_traceback(listen, capsys):
    error = OSError(errno.EADDRNOTAVAIL, "not our address")
    with patch.object(client.MultiListener, "bind", side_effect=error):
        assert _run_with_listen(listen) == 99
    assert ("fatal: Could not listen on %s: not our address" % listen
            in capsys.readouterr().err)


@pytest.mark.parametrize("error", [errno.EADDRINUSE, errno.EACCES])
def test_separate_ipv4_bind_errors_are_not_hidden(error):
    v6, v4 = Mock(), Mock()
    v4.bind.side_effect = OSError(error, "test bind failure")
    with patch.object(client.socket, "socket", side_effect=[v6, v4]):
        with pytest.raises(OSError) as exc:
            client.MultiListener().bind(("::", 12300), ("0.0.0.0", 12300))
    assert exc.value.errno == error


def test_ipv4_listen_address_in_use_is_not_hidden_by_ipv6():
    v6, v4 = Mock(), Mock()
    v4.listen.side_effect = OSError(errno.EADDRINUSE, "test listen failure")
    with patch.object(client.socket, "socket", side_effect=[v6, v4]):
        listener = client.MultiListener()
        listener.bind(("::", 12300), ("0.0.0.0", 12300))
        with pytest.raises(OSError) as exc:
            listener.listen(10)
    assert exc.value.errno == errno.EADDRINUSE
    assert listener.v4 is v4


def test_close_closes_each_bound_socket():
    v6, v4 = Mock(), Mock()
    with patch.object(client.socket, "socket", side_effect=[v6, v4]):
        listener = client.MultiListener()
        listener.bind(("::", 12300), ("0.0.0.0", 12300))
    listener.close()
    v6.close.assert_called_once_with()
    v4.close.assert_called_once_with()
    client.MultiListener().close()


@pytest.mark.skipif(sys.platform != "linux",
                    reason="Linux reports this conflict at listen, not bind")
@pytest.mark.parametrize("dual_stack", [False, True])
def test_real_port_race_fails_at_listen(dual_stack):
    if dual_stack and not socket.has_ipv6:
        pytest.skip("IPv6 unavailable")
    winner = client.MultiListener()
    loser = client.MultiListener()
    try:
        winner.bind(None, ("127.0.0.1", 0))
        address = winner.v4.getsockname()
        try:
            loser.bind(("::1", address[1]) if dual_stack else None, address)
        except OSError as exc:
            if exc.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                pytest.skip("IPv6 unavailable on this host")
            raise
        winner.listen(1)
        with pytest.raises(OSError) as exc:
            loser.listen(1)
        assert exc.value.errno == errno.EADDRINUSE
    finally:
        winner.close()
        loser.close()


def _no_ipv6_socket(family, *args):
    """socket.socket() on a kernel without IPv6 (Linux ipv6.disable=1)."""
    if family == socket.AF_INET6:
        raise OSError(errno.EAFNOSUPPORT,
                      "Address family not supported by protocol")
    return Mock()


@pytest.mark.parametrize("udp", [False, True])
def test_default_listeners_skip_ipv6_when_the_kernel_has_none(udp):
    features = Features()
    for name in ("ipv4", "ipv6", "dns", "loopback_proxy_port"):
        setattr(features, name, True)
    features.udp = udp
    features.user = features.group = False
    fw = Mock()
    fw.method.assert_features = Mock()
    fw.method.get_supported_features.return_value = features
    fw.method.name = "fake"
    args = {name: None for name in inspect.signature(client.main).parameters}
    args.update(listenip_v6="auto", listenip_v4="auto",
                remotename="example.invalid", nslist=[],
                subnets_include=[(socket.AF_INET, "10.0.0.0", 8, 0, 0)],
                subnets_exclude=[], daemon=False)
    with patch.object(client, "FirewallClient", return_value=fw), \
            patch.object(client.socket, "socket", side_effect=_no_ipv6_socket), \
            patch.object(client.ssh, "parse_hostname", return_value=(None, None, None, 22)), \
            patch.object(client, "_main", return_value=0) as _main:
        assert client.main(**args) == 0
    redirectport_v6, redirectport_v4 = fw.setup.call_args.args[3:5]
    assert (redirectport_v6, redirectport_v4) == (0, 12300)
    tcp_listener, udp_listener = _main.call_args.args[:2]
    assert tcp_listener.v6 is None and tcp_listener.v4 is not None
    assert (udp_listener is not None) == udp


def test_ipv6_supported_only_hides_a_missing_address_family():
    with patch.object(client.socket, "socket", side_effect=_no_ipv6_socket):
        assert client.ipv6_supported() is False
    with patch.object(client.socket, "socket",
                      side_effect=OSError(errno.EMFILE, "Too many open files")):
        with pytest.raises(OSError) as exc:
            client.ipv6_supported()
    assert exc.value.errno == errno.EMFILE
    sock = Mock()
    with patch.object(client.socket, "socket", return_value=sock):
        assert client.ipv6_supported() is True
    sock.close.assert_called_once_with()


def test_accepted_connection_sets_nodelay():
    mux = ssnet.Mux(Mock(spec=['fileno']), Mock(spec=['fileno']))
    method = Mock()
    method.get_tcp_dstip.return_value = ('192.0.2.1', 80)
    handlers = []
    with socket.create_server(('127.0.0.1', 0)) as listener, \
            socket.create_connection(listener.getsockname()):
        client.onaccept_tcp(listener, method, mux, handlers)
        sock = handlers[0].wrap1.rsock
        with sock:
            assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY)


def test_dns_done_survives_a_failed_reply_send():
    """An unreachable DNS client must not crash the whole tunnel."""
    method = Mock()
    method.send_udp.side_effect = OSError(
        errno.ENETUNREACH, 'Network is unreachable')
    mux = Mock()
    mux.channels = {7: Mock()}
    dstip = ('192.0.2.1', 5353)

    with patch.dict(client.dnsreqs, {7: 0}, clear=True), \
            patch('sshuttle.client.log') as mock_log:
        client.dns_done(7, b'reply', method, Mock(), None, dstip, mux)
        assert client.dnsreqs == {}

    assert mux.channels == {}
    assert 'Network is unreachable' in mock_log.call_args[0][0]


def test_udp_done_survives_a_failed_reply_send():
    method = Mock()
    method.send_udp.side_effect = OSError(
        errno.EHOSTUNREACH, 'No route to host')

    with patch('sshuttle.client.log') as mock_log:
        client.udp_done(3, b'198.51.100.7,53,payload', method, Mock(),
                        ('192.0.2.1', 40000))

    method.send_udp.assert_called_once()
    assert 'No route to host' in mock_log.call_args[0][0]


@pytest.mark.parametrize("handler", ["ondns", "onaccept_udp"])
def test_request_is_dropped_when_no_channel_is_free(handler):
    """Like a TCP connection, a DNS request or a new UDP flow is dropped
    when the mux has no free channel, instead of crashing the client."""
    mux = ssnet.Mux(Mock(), Mock())
    for chan in range(1, 1025):
        mux.channels[chan] = Mock()
    channels = dict(mux.channels)
    mux.outbuf = []
    method = Mock()
    method.recv_udp.return_value = (
        ('127.0.0.1', 40000), ('192.0.2.1', 53), b'query')
    listener = Mock()
    listener.family = socket.AF_INET

    with patch.dict(client.dnsreqs, clear=True), \
            patch.dict(client.udp_by_src, clear=True), \
            patch('sshuttle.client.log') as mock_log:
        getattr(client, handler)(listener, method, mux, [])
        assert client.dnsreqs == {}
        assert client.udp_by_src == {}

    assert mux.channels == channels
    assert mux.outbuf == []
    assert 'too many open channels' in mock_log.call_args[0][0]


@pytest.mark.skipif(os.name != "posix", reason="POSIX socket reuse semantics")
@pytest.mark.parametrize("ipv6", [False, True])
def test_tcp_listener_restarts_after_active_close(ipv6):
    host = "::1" if ipv6 else "127.0.0.1"
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    if ipv6:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as probe:
                probe.bind((host, 0))
        except OSError as exc:
            if exc.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL, errno.EPROTONOSUPPORT):
                pytest.skip("IPv6 unavailable on this host")
            raise
    listener = client.MultiListener()
    replacement = client.MultiListener()
    accepted = None
    try:
        listener.bind((host, 0) if ipv6 else None, None if ipv6 else (host, 0))
        listener.listen(1)
        sock = listener.v6 if ipv6 else listener.v4
        sock.settimeout(2)
        address = (host, sock.getsockname()[1])
        with socket.socket(family, socket.SOCK_STREAM) as peer:
            peer.settimeout(2)
            peer.connect(address)
            accepted, _ = sock.accept()
            accepted.settimeout(2)
            accepted.shutdown(socket.SHUT_WR)
            assert peer.recv(1) == b""
            peer.shutdown(socket.SHUT_WR)
            assert accepted.recv(1) == b""
            accepted.close()
        sock.close()
        replacement.bind(address if ipv6 else None, None if ipv6 else address)
        replacement.listen(1)
    finally:
        if accepted is not None:
            accepted.close()
        for sock in (listener.v6, listener.v4, replacement.v6, replacement.v4):
            if sock is not None:
                sock.close()


@pytest.mark.parametrize("ipv6", [False, True])
def test_remote_ipv6_address_is_excluded_only_when_ipv6_is_used(ipv6):
    """A dual-stack remote must not hand the firewall IPv6 subnets when
    IPv6 is off (--disable-ipv6, or a method without IPv6)."""
    features = Features()
    for name in ("ipv4", "ipv6", "dns", "loopback_proxy_port"):
        setattr(features, name, True)
    features.udp = features.user = features.group = False
    fw = Mock()
    fw.method.assert_features = Mock()
    fw.method.get_supported_features.return_value = features
    fw.method.name = "fake"
    remote = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::10", 0, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0)),
    ]
    args = {name: None for name in inspect.signature(client.main).parameters}
    args.update(listenip_v6=("::1", 0) if ipv6 else None,
                listenip_v4=("127.0.0.1", 0),
                remotename="remote.example", nslist=[],
                ssh_cmd="ssh -F config",
                subnets_include=[(socket.AF_INET, "10.0.0.0", 8, 0, 0)],
                subnets_exclude=[], daemon=False)
    with patch.object(client, "FirewallClient", return_value=fw), \
            patch.object(client, "MultiListener", side_effect=lambda *a: Mock()), \
            patch.object(client.ssh, "parse_hostname",
                         return_value=("remote_ip.example", None, None, 22)) as parse, \
            patch.object(client.socket, "getaddrinfo", return_value=remote), \
            patch.object(client, "_main", return_value=0):
        assert client.main(**args) == 0
    parse.assert_called_once_with("remote.example", "ssh -F config")
    subnets_exclude = fw.setup.call_args.args[1]
    assert (socket.AF_INET, "192.0.2.10", 32, 22, 22) in subnets_exclude
    excluded_v6 = [s for s in subnets_exclude if s[0] == socket.AF_INET6]
    if ipv6:
        assert (socket.AF_INET6, "2001:db8::10", 128, 22, 22) in excluded_v6
    else:
        assert excluded_v6 == []
