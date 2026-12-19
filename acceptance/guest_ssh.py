"""Build a pinned OpenSSH invocation from a public list_vms row."""
from pathlib import Path
import re
import shlex

from server import TAILNET_HOST, public_key, slug, valid_port


def validate_endpoint(ssh):
    if (not isinstance(ssh, dict)
            or set(ssh) - {'hostname', 'username', 'host_key', 'tailscale_hostname'}
            or ssh.get('username') != 'lume' or public_key(ssh.get('host_key')) != ssh['host_key']):
        raise ValueError('Invalid SSH destination')
    host = ssh.get('hostname')
    if not isinstance(host, str) or not re.fullmatch(r'[a-z0-9-]+[.]local|' + TAILNET_HOST, host):
        raise ValueError('Invalid SSH hostname')
    if 'tailscale_hostname' in ssh and (host.endswith('.ts.net') or not isinstance(ssh['tailscale_hostname'], str)
                                       or not re.fullmatch(TAILNET_HOST, ssh['tailscale_hostname'])):
        raise ValueError('Invalid alternate SSH hostname')


def guest_ssh(vm):
    if not slug(vm.get('name')) or not valid_port(vm.get('port')):
        raise ValueError('Invalid VM name or port')
    ssh = vm.get('ssh')
    validate_endpoint(ssh)
    host = ssh['hostname']
    alias = 'swarm-' + vm['name']
    args = ['/usr/bin/ssh', '-4', '-F', '/dev/null', '-oPreferredAuthentications=publickey',
            '-oConnectTimeout=10', '-p', str(vm['port']), '-oForwardAgent=no',
            '-oStrictHostKeyChecking=yes', '-oHostKeyAlgorithms=ssh-ed25519', '-oPubkeyAcceptedAlgorithms=ssh-ed25519',
            '-oUserKnownHostsFile=/dev/null', '-oGlobalKnownHostsFile=/dev/null',
            '-oVerifyHostKeyDNS=no', '-oUpdateHostKeys=no', '-oHostKeyAlias=' + alias,
            '-oKnownHostsCommand=/bin/echo ' + alias + ' ' + ssh['host_key']]
    control = Path.home() / '.swarm-heart/tailscale/control.sock'
    if host.endswith('.ts.net') and control.is_socket():
        args.append('-oProxyCommand=/opt/homebrew/bin/tailscale --socket=' + shlex.quote(str(control)) + ' nc %h %p')
    return [*args, 'lume@' + host]
