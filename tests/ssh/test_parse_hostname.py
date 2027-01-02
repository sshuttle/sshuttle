from unittest.mock import Mock, patch

import pytest

from sshuttle import ssh


def parse_hostname_with_ssh_config(remotename, ssh_config, jump_config=None):
    """
    Runs parse_hostname() with a fake 'ssh -G': ssh_config is printed for
    the remote, jump_config (a dict by host name) for a jump host. A jump
    host is looked up as user@host when -l is given. One without an entry
    gets its name back and the port from -p, or 22.
    """
    jump_config = jump_config or {}

    def run(args, **kwargs):
        host = args[-1]
        if host == remotename:
            return Mock(returncode=0, stdout=ssh_config)
        if '-l' in args:
            host = args[args.index('-l') + 1] + '@' + host
        port = args[args.index('-p') + 1] if '-p' in args else '22'
        stdout = jump_config.get(
            host, "hostname %s\nport %s\n" % (host.split('@')[-1], port))
        return Mock(returncode=0, stdout=stdout)

    with patch.object(ssh.ssubprocess, "run", side_effect=run):
        return ssh.parse_hostname(remotename)


def test_no_proxyjump():
    assert parse_hostname_with_ssh_config(
        "target", "hostname 192.0.2.1\nport 2200\n") == \
        ("192.0.2.1", None, None, 2200)


# ssh connects to the first ProxyJump hop itself, so that is the
# connection that has to be excluded, using that hop's port.
@pytest.mark.parametrize("proxyjump, proxy_host, port", [
    ("jump", "jump", 22),
    ("user@jump:2222", "jump", 2222),
    ("[192.0.2.5]:2222", "192.0.2.5", 2222),
    ("[2001:db8::5]:2222", "2001:db8::5", 2222),
    ("first:2222,user@second:2200", "first", 2222),
    ("user@[2001:db8::5],[192.0.2.6]:2200", "2001:db8::5", 22),
    ("ssh://user@first:2222,second", "first", 2222),
])
def test_proxyjump(proxyjump, proxy_host, port):
    assert parse_hostname_with_ssh_config(
        "target",
        "hostname target\nport 2200\nproxyjump %s\n" % proxyjump) == \
        ("target", proxy_host, None, port)


# The jump host can be an alias with its own HostName and Port.
def test_proxyjump_host_block():
    assert parse_hostname_with_ssh_config(
        "target",
        "hostname target\nport 2200\nproxyjump bastion\n",
        {"bastion": "hostname 192.0.2.7\nport 2222\n"}) == \
        ("target", "192.0.2.7", None, 2222)


# A Match block for the jump user can change the jump host's port.
def test_proxyjump_user():
    assert parse_hostname_with_ssh_config(
        "target",
        "hostname target\nport 2200\nproxyjump alice@bastion\n",
        {"alice@bastion": "hostname bastion\nport 2201\n"}) == \
        ("target", "bastion", None, 2201)


# 'ssh -G' has to see the same options as the real connection. ssh itself
# hands only -F on to the jump host.
@pytest.mark.parametrize("ssh_cmd, remote_ssh, jump_ssh", [
    (None, ["ssh"], ["ssh"]),
    ("ssh -p 2222", ["ssh", "-p", "2222"], ["ssh"]),
    ("/opt/bin/ssh -v -F 'my config'",
     ["/opt/bin/ssh", "-v", "-F", "my config"],
     ["/opt/bin/ssh", "-F", "my config"]),
    ("ssh -vFconfig -o Port=2222",
     ["ssh", "-vFconfig", "-o", "Port=2222"], ["ssh", "-F", "config"]),
    # Not ssh, so it may not know -G.
    ("my-wrapper -p 2222", ["ssh"], ["ssh"]),
])
def test_ssh_cmd_options(ssh_cmd, remote_ssh, jump_ssh):
    remote = Mock(returncode=0, stdout="hostname 192.0.2.1\nport 22\n"
                                       "proxyjump bastion\n")
    jump = Mock(returncode=0, stdout="hostname 192.0.2.7\nport 2222\n")
    with patch.object(ssh.ssubprocess, "run",
                      side_effect=[remote, jump]) as run:
        assert ssh.parse_hostname("target", ssh_cmd) == \
            ("192.0.2.1", "192.0.2.7", None, 2222)
    assert [call.args[0] for call in run.call_args_list] == \
        [remote_ssh + ["-G", "target"], jump_ssh + ["-G", "bastion"]]


# 'ssh -G' has to get the same user and port as the real connection.
@pytest.mark.parametrize("remotename, args", [
    ("target", ["target"]),
    ("alice@target", ["alice@target"]),
    ("alice:secret@target", ["alice@target"]),
    ("target:2222", ["-p", "2222", "target"]),
    ("alice@target:2222", ["-p", "2222", "alice@target"]),
    ("alice@[2001:db8::1]:2222", ["-p", "2222", "alice@2001:db8::1"]),
])
def test_user_and_port(remotename, args):
    result = Mock(returncode=0, stdout="hostname 192.0.2.1\nport 2222\n")
    with patch.object(ssh.ssubprocess, "run", return_value=result) as run:
        assert ssh.parse_hostname(remotename) == \
            ("192.0.2.1", None, None, 2222)
    assert [call.args[0] for call in run.call_args_list] == \
        [["ssh", "-G"] + args]


# A port given with -r is the port of the remote, not of the jump host.
def test_port_with_proxyjump():
    remote = Mock(returncode=0, stdout="hostname 192.0.2.1\nport 2022\n"
                                       "proxyjump bastion\n")
    jump = Mock(returncode=0, stdout="hostname 192.0.2.7\nport 2222\n")
    with patch.object(ssh.ssubprocess, "run", side_effect=[remote, jump]):
        assert ssh.parse_hostname("target:2022") == \
            ("192.0.2.1", "192.0.2.7", None, 2222)


# Without a usable 'ssh -G', what was given with -r is all we know.
@pytest.mark.parametrize("remotename, port", [
    ("alice@target:2222", 2222),
    ("alice@target", 22),
])
def test_ssh_not_usable(remotename, port):
    with patch.object(ssh.ssubprocess, "run", side_effect=OSError):
        assert ssh.parse_hostname(remotename) == ("target", None, None, port)
