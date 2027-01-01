import io
from unittest.mock import patch, MagicMock

import pytest

import sshuttle.hostwatch as hostwatch


@pytest.fixture(autouse=True)
def clean_state(monkeypatch, tmp_path):
    monkeypatch.setattr(hostwatch, "hostnames", {})
    monkeypatch.setattr(hostwatch, "host_sources", {})
    monkeypatch.setattr(hostwatch, "CACHEFILE", str(tmp_path / "hosts"))
    monkeypatch.setattr(hostwatch, "SHOULD_WRITE_CACHE", False)


@patch('sshuttle.hostwatch.ssubprocess.Popen')
def test_check_netstat_non_ascii_output(mock_popen):
    """netstat -n also lists unix sockets, whose paths may hold non-ASCII
    bytes; that must not stop hostwatch from finding the IPs."""
    p = MagicMock()
    p.stdout = io.BytesIO(
        b'tcp  0  0 10.0.0.1:22  10.0.0.2:5000  ESTABLISHED\n'
        b'unix  2  [ ]  STREAM  CONNECTED  1234  /run/caf\xc3\xa9.sock\n')
    p.wait.return_value = 0
    mock_popen.return_value = p
    with patch('sshuttle.hostwatch.check_host') as check_host:
        hostwatch._check_netstat()
    assert [c.args[0] for c in check_host.call_args_list] == \
        ['10.0.0.1', '10.0.0.2']


@pytest.mark.parametrize('installed, argv', [
    (['netstat', 'ss'], ['netstat', '-n']),
    (['ss'], ['ss', '-tun', 'state', 'connected']),
    ([], ['netstat', '-n']),
])
@patch('sshuttle.hostwatch.ssubprocess.Popen')
def test_check_netstat_uses_ss_without_netstat(mock_popen, installed, argv):
    mock_popen.return_value.stdout = io.BytesIO(
        b'tcp  ESTAB  0  0  10.0.0.1:22  [::ffff:10.0.0.2]:5000\n')
    with patch('sshuttle.hostwatch.which',
               side_effect=lambda name: name in installed), \
            patch('sshuttle.hostwatch.check_host') as check_host:
        hostwatch._check_netstat()
    assert mock_popen.call_args.args[0] == argv
    assert [c.args[0] for c in check_host.call_args_list] == \
        ['10.0.0.1', '10.0.0.2']


def test_found_host_ignores_non_ascii_name(capsys):
    hostwatch.found_host("café", "10.0.0.1")
    assert hostwatch.hostnames == {}
    assert capsys.readouterr().out == ""


def test_write_host_cache_after_non_ascii_name(tmp_path):
    hostwatch.found_host("café", "10.0.0.1")
    hostwatch.found_host("example", "10.0.0.2")
    hostwatch.write_host_cache()
    assert (tmp_path / "hosts").read_text() == "example,10.0.0.2\n"
    assert [p.name for p in tmp_path.iterdir()] == ["hosts"]


def test_check_etc_hosts_non_utf8(tmp_path):
    """A byte that isn't valid UTF-8 (here in a comment) must not crash
    hostwatch, which would end the whole sshuttle session."""
    hosts = tmp_path / "etc_hosts"
    hosts.write_bytes(b"# caf\xe9\n10.0.0.1 server1\n")
    real_open = open

    def fake_open(path, *args, **kwargs):
        assert path == '/etc/hosts'
        return real_open(hosts, *args, **kwargs)

    with patch('sshuttle.hostwatch.open', create=True,
               side_effect=fake_open), \
            patch('sshuttle.hostwatch.check_host'):
        hostwatch._check_etc_hosts()
    assert hostwatch.hostnames == {"server1": "10.0.0.1"}


def test_read_host_cache_non_utf8(tmp_path):
    (tmp_path / "hosts").write_bytes(b"caf\xe9,10.0.0.1\nexample,10.0.0.2\n")
    hostwatch.read_host_cache()
    assert hostwatch.hostnames["example"] == "10.0.0.2"


def test_read_host_cache_skips_invalid_ips(tmp_path):
    (tmp_path / "hosts").write_text(
        "dots,...\n"
        "short,10.0.0\n"
        "long,10.0.0.1.2\n"
        "huge,999.0.0.1\n"
        "valid,10.0.0.2\n"
    )
    hostwatch.read_host_cache()
    assert hostwatch.hostnames == {"valid": "10.0.0.2"}


@pytest.mark.parametrize("ip, expected", [
    ("10.0.0.1", True),
    ("0.0.0.0", True),
    ("255.255.255.255", True),
    ("256.0.0.1", False),
    ("10.0.0.999", False),
    ("10.0.0.1.2", False),
    ("10.0.0.1\n", False),
    ("...", False),
])
def test_is_ip(ip, expected):
    assert bool(hostwatch._is_ip(ip)) is expected


def test_exact_hostname_not_overwritten_by_derived_fqdn_alias(capsys):
    hostwatch.found_host("remote1", "172.22.18.80")
    hostwatch.found_host("remote1.net.local.org", "172.22.18.80")
    hostwatch.found_host("remote1.data.local.org", "172.22.50.80")

    assert hostwatch.hostnames == {
        "remote1": "172.22.18.80",
        "remote1.net.local.org": "172.22.18.80",
        "remote1.data.local.org": "172.22.50.80",
    }
    assert capsys.readouterr().out.splitlines() == [
        "remote1,172.22.18.80",
        "remote1.net.local.org,172.22.18.80",
        "remote1.data.local.org,172.22.50.80",
    ]


def test_exact_hostname_overrides_earlier_derived_alias_and_stays_pinned():
    hostwatch.found_host("remote1.data.local.org", "172.22.50.80")
    hostwatch.found_host("remote1.net.local.org", "172.22.18.80")
    hostwatch.found_host("remote1", "172.22.18.80")
    # Subsequent polls for the conflicting FQDN must not overwrite exact remote1.
    hostwatch.found_host("remote1.data.local.org", "172.22.50.80")

    assert hostwatch.hostnames == {
        "remote1": "172.22.18.80",
        "remote1.net.local.org": "172.22.18.80",
        "remote1.data.local.org": "172.22.50.80",
    }


def test_derived_short_alias_keeps_first_fqdn_and_tracks_ip_changes():
    hostwatch.found_host("remote1.net.local.org", "172.22.18.80")
    hostwatch.found_host("remote1.data.local.org", "172.22.50.80")
    assert hostwatch.hostnames["remote1"] == "172.22.18.80"

    # The owning FQDN can still update the derived short alias if its IP changes.
    hostwatch.found_host("remote1.net.local.org", "172.22.18.99")
    assert hostwatch.hostnames["remote1"] == "172.22.18.99"
    assert hostwatch.hostnames["remote1.net.local.org"] == "172.22.18.99"
    assert hostwatch.hostnames["remote1.data.local.org"] == "172.22.50.80"


def test_read_host_cache_preserves_short_hostname_and_allows_live_updates(tmp_path):
    (tmp_path / "hosts").write_text(
        "remote1,172.22.18.80\n"
        "remote1.data.local.org,172.22.50.80\n"
        "remote1.net.local.org,172.22.18.80\n"
    )
    hostwatch.read_host_cache()
    assert hostwatch.hostnames["remote1"] == "172.22.18.80"
    assert hostwatch.hostnames["remote1.data.local.org"] == "172.22.50.80"

    # Live resolution can still update a cached entry if the IP changed.
    hostwatch.found_host("remote1.net.local.org", "172.22.18.99")
    assert hostwatch.hostnames["remote1"] == "172.22.18.99"


def test_hw_main_only_works_on_due_jobs(monkeypatch):
    """The loop runs every second, with one job per known host."""
    monkeypatch.setattr(hostwatch, "queue", {})
    clock = [1000000.0]
    monkeypatch.setattr(hostwatch.time, "time", lambda: clock[0])
    ran = []
    monkeypatch.setattr(hostwatch, "_check_netstat",
                        lambda: ran.append("netstat"))
    monkeypatch.setattr(hostwatch, "_check_dns", ran.append)
    hostwatch._enqueue(hostwatch._check_netstat)
    rounds = []
    polls = []

    def stdin_still_ok(timeout):
        polls.append(timeout)
        if timeout == 0:
            return True
        rounds.append((ran[:], polls.count(0)))
        ran.clear()
        polls.clear()
        clock[0] += [1, hostwatch.NETSTAT_POLL_TIME, hostwatch.POLL_TIME,
                     0][len(rounds) - 1]
        return len(rounds) < 4

    monkeypatch.setattr(hostwatch, "_stdin_still_ok", stdin_still_ok)
    hostwatch.hw_main(["host1", "host2"], False)
    everything = ["netstat", "host1", "host2"]
    assert rounds == [(everything, 3), ([], 0), (["netstat"], 1),
                      (everything, 3)]


def test_hw_main_stops_when_stdin_closes(monkeypatch):
    monkeypatch.setattr(hostwatch, "queue", {})
    ran = []
    monkeypatch.setattr(hostwatch, "_check_dns", ran.append)
    monkeypatch.setattr(hostwatch, "_stdin_still_ok", lambda timeout: False)
    hostwatch.hw_main(["host1"], False)
    assert ran == []
