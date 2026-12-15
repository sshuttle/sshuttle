import subprocess
from itertools import takewhile
from pathlib import Path
from textwrap import dedent


def test_macos_lan_example():
    usage = Path(__file__).resolve().parents[2] / 'docs' / 'usage.rst'
    lines = usage.read_text().split(':name: macos-lan\n', 1)[1].splitlines()
    block = takewhile(lambda line: not line or line.startswith('    '), lines)
    example = dedent('\n'.join(block))
    stubs = r'''
        route() {
            [ "$*" = "-n get default" ] || return 1
            echo "  interface: $device"
        }
        ifconfig() {
            [ "$*" = "en0 inet" ] || return 1
            echo "$config"
        }
        sshuttle() { printf '%s\n' "$@"; }
        config=$1
        device=$2
    '''

    def check(config, exclusion=None, device='en0'):
        result = subprocess.run(['bash', '-c', stubs + example, 'bash', config, device],
                                capture_output=True, text=True)
        if exclusion is None:
            assert result.returncode != 0, config
            assert not result.stdout, config
        else:
            assert result.returncode == 0, result.stderr
            assert result.stdout.splitlines() == [
                '-r', 'username@sshserver', *exclusion, '10.0.0.0/8']

    first = 'inet 10.55.10.42 netmask 0xffffff00 broadcast 10.55.10.255'
    check(first, ['-x', '10.55.10.0/24'])
    check('inet 10.55.11.147 netmask 0xfffffe00', ['-x', '10.55.10.0/23'])
    check('inet 192.168.1.2 netmask 0xffffff00\n' + first, [])
    check(first, device='')
    check('')
    check('inet 10.55.10.42 netmask')
    check('inet 10.55.10.42 netmask 0xff000000')
    check('inet 10.55.10.42 netmask 0xfe000000')
