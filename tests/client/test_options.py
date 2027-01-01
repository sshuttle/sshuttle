import json
import platform
import socket
import subprocess
import sys
from argparse import ArgumentTypeError as Fatal
from pathlib import Path
from unittest.mock import patch

import pytest

import sshuttle.options
from sshuttle import client, cmdline

_ip4_reprs = {
        '0.0.0.0': '0.0.0.0',
        '255.255.255.255': '255.255.255.255',
        '10.0': '10.0.0.0',
        '184.172.10.74': '184.172.10.74',
        '3098282570': '184.172.10.74',
        '0xb8.0xac.0x0a.0x4a': '184.172.10.74',
        '0270.0254.0012.0112': '184.172.10.74',
}

_ip4_swidths = (1, 8, 22, 27, 32)

_ip6_reprs = {
        '::': '::',
        '::1': '::1',
        'fc00::': 'fc00::',
        '2a01:7e00:e000:188::1': '2a01:7e00:e000:188::1'
}

_ip6_swidths = (48, 64, 96, 115, 128)


def _mock_getaddrinfo(host, *_):
    return {
        "example.com": [
            (socket.AF_INET6, socket.SOCK_STREAM, 0, '', ('2606:2800:220:1:248:1893:25c8:1946', 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, '', ('93.184.216.34', 0)),
        ],
        "my.local": [
            (socket.AF_INET6, socket.SOCK_STREAM, 0, '', ('::1', 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, '', ('127.0.0.1', 0)),
        ],
        "*.blogspot.com": [
            (socket.AF_INET6, socket.SOCK_STREAM, 0, '', ('2404:6800:4004:821::2001', 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, '', ('142.251.42.129', 0)),
        ],
    }.get(host, [])


def test_parse_subnetport_ip4():
    for ip_repr, ip in _ip4_reprs.items():
        assert sshuttle.options.parse_subnetport(ip_repr) \
                == [(socket.AF_INET, ip, 32, 0, 0)]
    with pytest.raises(Fatal) as excinfo:
        sshuttle.options.parse_subnetport('10.256.0.0')
    assert str(excinfo.value) == 'Unable to resolve address: 10.256.0.0'


def test_parse_subnetport_ip4_with_mask():
    for ip_repr, ip in _ip4_reprs.items():
        for swidth in _ip4_swidths:
            assert sshuttle.options.parse_subnetport(
                    '/'.join((ip_repr, str(swidth)))
                    ) == [(socket.AF_INET, ip, swidth, 0, 0)]
    assert sshuttle.options.parse_subnetport('0/0') \
        == [(socket.AF_INET, '0.0.0.0', 0, 0, 0)]
    with pytest.raises(Fatal) as excinfo:
        sshuttle.options.parse_subnetport('10.0.0.0/33')
    assert str(excinfo.value) \
        == 'Slash in CIDR notation (/33) is not between 0 and 32'


def test_parse_subnetport_ip4_with_port():
    for ip_repr, ip in _ip4_reprs.items():
        assert sshuttle.options.parse_subnetport(':'.join((ip_repr, '80'))) \
            == [(socket.AF_INET, ip, 32, 80, 80)]
        assert sshuttle.options.parse_subnetport(':'.join((ip_repr, '80-90')))\
            == [(socket.AF_INET, ip, 32, 80, 90)]


def test_parse_subnetport_ip4_with_mask_and_port():
    for ip_repr, ip in _ip4_reprs.items():
        assert sshuttle.options.parse_subnetport(ip_repr + '/32:80') \
            == [(socket.AF_INET, ip, 32, 80, 80)]
        assert sshuttle.options.parse_subnetport(ip_repr + '/16:80-90') \
            == [(socket.AF_INET, ip, 16, 80, 90)]


def test_parse_subnetport_ip6():
    for ip_repr, ip in _ip6_reprs.items():
        assert sshuttle.options.parse_subnetport(ip_repr) \
                == [(socket.AF_INET6, ip, 128, 0, 0)]


def test_parse_subnetport_ip6_with_mask():
    for ip_repr, ip in _ip6_reprs.items():
        for swidth in _ip4_swidths + _ip6_swidths:
            assert sshuttle.options.parse_subnetport(
                    '/'.join((ip_repr, str(swidth)))
                    ) == [(socket.AF_INET6, ip, swidth, 0, 0)]
    assert sshuttle.options.parse_subnetport('::/0') \
        == [(socket.AF_INET6, '::', 0, 0, 0)]
    with pytest.raises(Fatal) as excinfo:
        sshuttle.options.parse_subnetport('fc00::/129')
    assert str(excinfo.value) \
        == 'Slash in CIDR notation (/129) is not between 0 and 128'


def test_parse_subnetport_ip6_with_port():
    for ip_repr, ip in _ip6_reprs.items():
        assert sshuttle.options.parse_subnetport('[' + ip_repr + ']:80') \
            == [(socket.AF_INET6, ip, 128, 80, 80)]
        assert sshuttle.options.parse_subnetport('[' + ip_repr + ']:80-90') \
            == [(socket.AF_INET6, ip, 128, 80, 90)]


def test_parse_subnetport_ip6_with_mask_and_port():
    for ip_repr, ip in _ip6_reprs.items():
        assert sshuttle.options.parse_subnetport('[' + ip_repr + '/128]:80') \
            == [(socket.AF_INET6, ip, 128, 80, 80)]
        assert sshuttle.options.parse_subnetport('[' + ip_repr + '/16]:80-90')\
            == [(socket.AF_INET6, ip, 16, 80, 90)]


def test_parse_subnetport_ip6_dotted_quad():
    assert sshuttle.options.parse_subnetport('::ffff:10.0.0.1') \
        == [(socket.AF_INET6, '::ffff:10.0.0.1', 128, 0, 0)]
    assert sshuttle.options.parse_subnetport('64:ff9b::192.0.2.0/120') \
        == [(socket.AF_INET6, '64:ff9b::c000:200', 120, 0, 0)]
    assert sshuttle.options.parse_subnetport('[64:ff9b::192.0.2.0/120]:80') \
        == [(socket.AF_INET6, '64:ff9b::c000:200', 120, 80, 80)]


@pytest.mark.parametrize('s', [
    '[::1',
    '::1]',
    '[::1/64:80',
    '::1/64]:80',
    '[fc00::/64',
    'fc00::/64]',
])
def test_parse_subnetport_ip6_mismatched_brackets(s):
    with pytest.raises(Fatal, match='not a valid address/mask:port format'):
        sshuttle.options.parse_subnetport(s)


def test_parse_subnetport_port_out_of_range():
    assert sshuttle.options.parse_subnetport('10.0.0.0/8:1-65535') \
        == [(socket.AF_INET, '10.0.0.0', 8, 1, 65535)]
    for s in ('10.0.0.0/8:70000', '10.0.0.0/8:80-70000',
              '[fc00::/64]:70000', '[fc00::/64]:80-70000'):
        with pytest.raises(Fatal) as excinfo:
            sshuttle.options.parse_subnetport(s)
        assert str(excinfo.value) == 'Port 70000 is not between 0 and 65535'


def test_parse_subnetport_reversed_port_range():
    for s in ('10.0.0.0/8:9000-8000', '[fc00::/64]:9000-8000'):
        with pytest.raises(Fatal) as excinfo:
            sshuttle.options.parse_subnetport(s)
        assert str(excinfo.value) \
            == 'Invalid port range 9000-8000: first port is greater than last'


def test_parse_subnetport_port_range_starting_at_zero():
    # a range starting at 0 used to be accepted and then treated as
    # "all ports" by the firewall methods
    for s in ('10.0.0.0/8:0-80', '[fc00::/64]:0-80'):
        with pytest.raises(Fatal) as excinfo:
            sshuttle.options.parse_subnetport(s)
        assert str(excinfo.value) \
            == 'Invalid port range 0-80: port 0 is not allowed in a range'
    # port 0 on its own still means "no port"
    assert sshuttle.options.parse_subnetport('10.0.0.0/8:0') \
        == [(socket.AF_INET, '10.0.0.0', 8, 0, 0)]
    assert sshuttle.options.parse_subnetport('10.0.0.0/8:0-0') \
        == [(socket.AF_INET, '10.0.0.0', 8, 0, 0)]


def test_parse_ipport_invalid_port():
    # used to fail with "Unable to resolve address: 127.0.0.1"
    with pytest.raises(Fatal, match='Port 70000 is not between 0 and 65535'):
        sshuttle.options.parse_ipport('127.0.0.1:70000')
    with pytest.raises(Fatal, match='Port 70000 is not between 0 and 65535'):
        sshuttle.options.parse_ipport('70000')
    with pytest.raises(Fatal, match='Port 99999 is not between 0 and 65535'):
        sshuttle.options.parse_ipport('[::1]:99999')


@pytest.mark.parametrize("host", ["foo..bar", "a" * 64 + ".example"])
def test_parse_invalid_hostname(host):
    # getaddrinfo() raises UnicodeError, not gaierror, for an empty or
    # too long label
    with pytest.raises(Fatal, match='Unable to resolve address: %s' % host):
        sshuttle.options.parse_ipport(host + ':0')
    with pytest.raises(Fatal, match='Unable to resolve address: %s' % host):
        sshuttle.options.parse_subnetport(host)


@pytest.mark.parametrize("line", [
    "# whatever something",
    "  # indented comment",
    "\t# tab-indented comment",
    "",
    "   ",
    "\n",
])
def test_convert_arg_line_to_args_skips_comments_and_blank_lines(line):
    parser = sshuttle.options.MyArgumentParser()
    assert parser.convert_arg_line_to_args(line) == []


@pytest.mark.parametrize("line, expected", [
    ("-r user@example.com", ["-r", "user@example.com"]),
    ("--remote user@example.com", ["--remote", "user@example.com"]),
    ("  -r\texample.com  ", ["-r", "example.com"]),
    ("--ssh-cmd ssh -i key", ["--ssh-cmd", "ssh -i key"]),
    ("-e 'ssh -i key'", ["-e", "ssh -i key"]),
    ("-e \"ssh -i key\"", ["-e", "ssh -i key"]),
    ("'-e ssh -i key'", ["-e", "ssh -i key"]),
])
def test_convert_arg_line_to_args_splits_option_and_value(line, expected):
    parser = sshuttle.options.MyArgumentParser()
    assert parser.convert_arg_line_to_args(line) == expected


@pytest.mark.parametrize("line, expected", [
    ("--remote", "--remote"),
    ("user@example.com", "user@example.com"),
    ("192.168.0.0/16", "192.168.0.0/16"),
    ("-vvv", "-vvv"),
    ("--ssh-cmd=ssh -i key", "--ssh-cmd=ssh -i key"),
    ("'--ssh-cmd=ssh -i key'", "--ssh-cmd=ssh -i key"),
    ("-essh -i key", "-essh -i key"),
])
def test_convert_arg_line_to_args_keeps_single_arguments(line, expected):
    parser = sshuttle.options.MyArgumentParser()
    assert parser.convert_arg_line_to_args(line) == [expected]


def test_parse_args_reads_option_and_value_from_one_line(tmp_path):
    config = tmp_path / "sshuttle.conf"
    config.write_text(
        "-r user@example.com\n"
        "--exclude 10.0.0.1\n"
        "-e ssh -i key\n"
        "10.0.0.0/8\n"
    )
    opt = sshuttle.options.parser.parse_args(["@%s" % config])
    assert opt.remote == "user@example.com"
    assert opt.ssh_cmd == "ssh -i key"
    assert opt.exclude == [[(socket.AF_INET, "10.0.0.1", 32, 0, 0)]]
    assert opt.subnets == [[(socket.AF_INET, "10.0.0.0", 8, 0, 0)]]


def test_parse_args_ignores_blank_and_indented_comment_lines(tmp_path):
    config = tmp_path / "sshuttle.conf"
    config.write_text(
        "-r user@example.com\n"
        "\n"
        "    # subnets to forward\n"
        "10.0.0.0/8\n"
    )
    opt = sshuttle.options.parser.parse_args(["@%s" % config])
    assert opt.remote == "user@example.com"
    assert opt.subnets == [[(socket.AF_INET, "10.0.0.0", 8, 0, 0)]]


def test_parse_subnetport_file_non_utf8(tmp_path):
    subnets = tmp_path / "subnets"
    subnets.write_bytes(b"# Netzwerkger\xe4te\n10.0.0.0/8\n")
    assert sshuttle.options.parse_subnetport_file(str(subnets)) \
        == [[(socket.AF_INET, '10.0.0.0', 8, 0, 0)]]


@patch('sshuttle.options.socket.getaddrinfo', side_effect=_mock_getaddrinfo)
def test_parse_subnetport_host(mock_getaddrinfo):
    assert set(sshuttle.options.parse_subnetport('example.com')) \
        == set([
            (socket.AF_INET6, '2606:2800:220:1:248:1893:25c8:1946', 128, 0, 0),
            (socket.AF_INET, '93.184.216.34', 32, 0, 0),
        ])
    assert set(sshuttle.options.parse_subnetport('my.local')) \
        == set([
            (socket.AF_INET6, '::1', 128, 0, 0),
            (socket.AF_INET, '127.0.0.1', 32, 0, 0),
        ])
    assert set(sshuttle.options.parse_subnetport('*.blogspot.com')) \
        == set([
            (socket.AF_INET6, '2404:6800:4004:821::2001', 128, 0, 0),
            (socket.AF_INET, '142.251.42.129', 32, 0, 0),
        ])


@patch('sshuttle.options.socket.getaddrinfo', side_effect=_mock_getaddrinfo)
def test_parse_subnetport_host_with_port(mock_getaddrinfo):
    assert set(sshuttle.options.parse_subnetport('example.com:80')) \
        == set([
            (socket.AF_INET6, '2606:2800:220:1:248:1893:25c8:1946', 128, 80, 80),
            (socket.AF_INET, '93.184.216.34', 32, 80, 80),
        ])
    assert set(sshuttle.options.parse_subnetport('example.com:80-90')) \
        == set([
            (socket.AF_INET6, '2606:2800:220:1:248:1893:25c8:1946', 128, 80, 90),
            (socket.AF_INET, '93.184.216.34', 32, 80, 90),
        ])
    assert set(sshuttle.options.parse_subnetport('my.local:445')) \
        == set([
            (socket.AF_INET6, '::1', 128, 445, 445),
            (socket.AF_INET, '127.0.0.1', 32, 445, 445),
        ])
    assert set(sshuttle.options.parse_subnetport('my.local:445-450')) \
        == set([
            (socket.AF_INET6, '::1', 128, 445, 450),
            (socket.AF_INET, '127.0.0.1', 32, 445, 450),
        ])
    assert set(sshuttle.options.parse_subnetport('*.blogspot.com:80')) \
        == set([
            (socket.AF_INET6, '2404:6800:4004:821::2001', 128, 80, 80),
            (socket.AF_INET, '142.251.42.129', 32, 80, 80),
        ])
    assert set(sshuttle.options.parse_subnetport('*.blogspot.com:80-90')) \
        == set([
            (socket.AF_INET6, '2404:6800:4004:821::2001', 128, 80, 90),
            (socket.AF_INET, '142.251.42.129', 32, 80, 90),
        ])


@pytest.mark.parametrize("value, expected", [
    ('1.1.1.1', ['1.1.1.1']),
    ('1.1.1.1, 8.8.8.8', ['1.1.1.1', '8.8.8.8']),
    ('1.1.1.1,', ['1.1.1.1']),
    (',1.1.1.1 , 8.8.8.8,', ['1.1.1.1', '8.8.8.8']),
    (',', []),
    ('', []),
])
def test_parse_list_skips_empty_items(value, expected):
    assert sshuttle.options.parse_list(value) == expected
    args = sshuttle.options.parser.parse_args(['--ns-hosts', value])
    assert args.ns_hosts == expected


def test_parse_namespace():
    valid_namespaces = [
        'my_namespace',
        'my.namespace',
        'my_namespace_with_underscore',
        'MyNamespace',
        '@my_namespace',
        'my.long_namespace.with.multiple.dots',
        '@my.long_namespace.with.multiple.dots',
        'my.Namespace.With.Mixed.Case',
        'a',
        '_',
        '@a',
        'a.b',
        'ns1.x',
    ]

    for namespace in valid_namespaces:
        assert sshuttle.options.parse_namespace(namespace) == namespace

    invalid_namespaces = [
        '',
        '123namespace',
        'my-namespace',
        'my_namespace!',
        '.my_namespace',
        'my_namespace.',
        'my..namespace',
    ]

    for namespace in invalid_namespaces:
        with pytest.raises(Fatal, match="'.*' is not a valid namespace name."):
            sshuttle.options.parse_namespace(namespace)


@pytest.mark.skipif(sys.platform != 'linux', reason='--namespace is Linux-only')
@pytest.mark.parametrize('optimization', [0, 1], ids=['normal', 'optimized'])
@pytest.mark.parametrize('namespace', [
    '',
    '123namespace',
    'my-namespace',
    'my_namespace!',
    '.my_namespace',
    'my_namespace.',
    'my..namespace',
    'my.namespace',
])
def test_namespace_parser_subprocess(optimization, namespace):
    if sys.flags.optimize != 0:
        pytest.fail('namespace parser checks require an unoptimized pytest parent')
    cwd = Path(__file__).resolve().parents[2]
    child = """
import argparse
import json
import platform
import sys
from pathlib import Path

import sshuttle.options as options

print(json.dumps({
    'executable': sys.executable,
    'version': list(sys.version_info),
    'implementation': platform.python_implementation(),
    'optimization': sys.flags.optimize,
    'platform': sys.platform,
    'module': str(Path(options.__file__).resolve()),
    'fatal_is_argument_type_error': options.Fatal is argparse.ArgumentTypeError,
}), flush=True)
parsed = options.parser.parse_args(['--namespace=' + sys.argv[1]])
print(json.dumps({'namespace': parsed.namespace}))
"""
    command = [sys.executable, '-B']
    if optimization:
        command.append('-O')
    command.extend(['-c', child, namespace])
    result = subprocess.run(
        command, shell=False, capture_output=True, text=True, timeout=10,
        cwd=cwd,
    )
    records = result.stdout.splitlines()
    assert json.loads(records[0]) == {
        'executable': sys.executable,
        'version': list(sys.version_info),
        'implementation': platform.python_implementation(),
        'optimization': optimization,
        'platform': sys.platform,
        'module': str(cwd / 'sshuttle' / 'options.py'),
        'fatal_is_argument_type_error': True,
    }
    if namespace == 'my.namespace':
        assert (result.returncode, len(records)) == (0, 2), result.stderr
        assert json.loads(records[1]) == {'namespace': namespace}
    else:
        assert result.returncode == 2, result.stderr
        assert len(records) == 1
        assert result.stderr.splitlines()[-1] == (
            'sshuttle: error: argument --namespace: %r is not a valid namespace name.'
            % namespace
        )


def test_invalid_listen_is_a_usage_error(capsys):
    argv = ['sshuttle', '-l', 'foo:bar', '-r', 'example.invalid', '0/0']
    with patch.object(sys, 'argv', argv), \
            patch.dict('os.environ', {}, clear=True), \
            patch.object(client, 'main', return_value=0) as main, \
            pytest.raises(SystemExit) as excinfo:
        cmdline.main()
    assert excinfo.value.code == 2
    assert ("argument -l/--listen: 'foo:bar' is not a valid IP:port format"
            in capsys.readouterr().err)
    main.assert_not_called()


def test_unresolvable_listen_is_a_usage_error(capsys):
    argv = ['sshuttle', '-l', 'foo..bar:0', '-r', 'example.invalid', '0/0']
    with patch.object(sys, 'argv', argv), \
            patch.dict('os.environ', {}, clear=True), \
            patch.object(client, 'main', return_value=0) as main, \
            pytest.raises(SystemExit) as excinfo:
        cmdline.main()
    assert excinfo.value.code == 2
    assert ("argument -l/--listen: Unable to resolve address: foo..bar"
            in capsys.readouterr().err)
    main.assert_not_called()


@pytest.mark.parametrize('value', ['0', '-1', 'abc'])
def test_latency_buffer_size_must_be_positive(value):
    with pytest.raises(Fatal):
        sshuttle.options.parse_positive_int(value)
    with pytest.raises(SystemExit):
        sshuttle.options.parser.parse_args(
            ['--latency-buffer-size', value, '-r', 'example.invalid', '0/0'])


def test_latency_buffer_size_accepts_positive_numbers():
    opt = sshuttle.options.parser.parse_args(
        ['--latency-buffer-size', '4096', '-r', 'example.invalid', '0/0'])
    assert opt.latency_buffer_size == 4096


@pytest.mark.parametrize('value,auto_hosts,expected', [
    (',foo,bar,', False, ['foo', 'bar']),
    ('foo, ,bar,', False, ['foo', 'bar']),
    (' , ', False, None),
    (',', True, []),
])
def test_seed_hosts_drops_empty_items(value, auto_hosts, expected):
    argv = ['sshuttle', '--seed-hosts', value, '-r', 'example.invalid', '0/0']
    if auto_hosts:
        argv.append('--auto-hosts')
    with patch.object(sys, 'argv', argv), \
            patch.dict('os.environ', {}, clear=True), \
            patch.object(client, 'main', return_value=0) as main:
        assert cmdline.main() == 0
    assert main.call_args.args[10] == expected


@pytest.mark.parametrize('value, expected', [
    ("'", "'"),
    ('"', '"'),
    ("''", ""),
    ('""', ""),
    ("'foo'", "foo"),
    ('"foo"', "foo"),
    ("'foo\"", "'foo\""),
    ("", ""),
])
def test_strip_quotes(value, expected):
    assert sshuttle.options.strip_quotes(value) == expected


@pytest.mark.parametrize('line, expected', [
    ("'", ["'"]),
    ('"', ['"']),
    ("-e '", ["-e", "'"]),
    ('-e "', ["-e", '"']),
])
def test_convert_arg_line_to_args_keeps_single_quote(line, expected):
    parser = sshuttle.options.MyArgumentParser()
    assert parser.convert_arg_line_to_args(line) == expected
