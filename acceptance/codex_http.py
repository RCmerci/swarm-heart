"""Verify installed swarm-heart using a fresh Codex app-server."""
import argparse
import itertools
import json
from pathlib import Path
import secrets
import shlex
import signal
import socket
import subprocess
import sys
import time

from mac_client import registered
from swarm_config import load

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'mcp'))
from server import fingerprint, public_key, slug, valid_port
from guest_ssh import guest_ssh, validate_endpoint

READ_ONLY = {'list_hosts', 'list_blueprints', 'list_vms', 'list_ssh_keys'}
LIFECYCLE = {'create_vm', 'start_vm', 'stop_vm', 'reset_vm', 'delete_vm'}
SECRET_TOOLS = {'set_secret', 'get_secret', 'list_secrets', 'delete_secret'}
TOOLS = READ_ONLY | LIFECYCLE | SECRET_TOOLS | {'authorize_ssh_key', 'revoke_ssh_key'}


def inventory(call, host):
    vms = {}
    ports = set()
    for vm in call('list_vms')['vms']:
        if (not isinstance(vm, dict) or not slug(vm.get('name')) or vm['name'] in vms
                or not valid_port(vm.get('port')) or vm['port'] in ports):
            raise ValueError('Invalid or duplicate VM name or port')
        fields = {'name', 'mode', 'state', 'port'}
        if vm.get('state') == 'ready':
            fields.add('ssh_keys')
            blocked = vm.get('mode') == 'shared-desktop' and vm.get('ssh_keys') != 'applied'
            if not blocked and ('ssh' in vm or not host.endswith('.ts.net')):
                fields.add('ssh')
                validate_endpoint(vm.get('ssh'))
                if vm['ssh']['hostname'] != host:
                    raise ValueError('SSH hostname does not match the registered Host')
        if set(vm) != fields:
            raise ValueError('Unexpected VM fields')
        ports.add(vm['port'])
        vms[vm['name']] = vm
    return vms


def check_login(vm, identity=None):
    if not vm or 'ssh' not in vm or vm['ssh_keys'] != 'applied':
        return False
    args = guest_ssh(vm)
    if identity is not None:
        args[1:1] = ['-oIdentitiesOnly=yes', '-i', str(identity)]
    print(shlex.join(args))
    try:
        result = subprocess.run([args[0], '-oBatchMode=yes', *args[1:], '/usr/bin/id', '-un'],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=12, check=True)
        return result.stdout == b'lume\n'
    except subprocess.SubprocessError:
        return False


def authorize(call, path, host):
    if path.suffix != '.pub':
        raise ValueError('Choose an Ed25519 .pub file')
    with path.open('rb') as source:
        key = public_key(source.read(4097).decode('utf-8'))
    reply = call('authorize_ssh_key', target='*', public_key=key)
    if (not isinstance(reply, dict) or set(reply) != {'scope', 'fingerprint', 'vms'} or reply['scope'] != '*'
            or reply['fingerprint'] != fingerprint(key) or not isinstance(reply['vms'], list)):
        raise ValueError('Could not confirm authorization for this key on current and future VMs')
    print('Saved', reply['fingerprint'], 'for all current and future VMs on', host)
    identity = path.with_suffix('')
    if not identity.is_file():
        identity = path
    failed = []
    vms = inventory(call, host)
    for row in reply['vms']:
        if (not isinstance(row, dict) or set(row) != {'name', 'status'} or not slug(row['name'])
                or row['status'] not in ('pending', 'applied', 'policy_required', 'failed')):
            raise ValueError('Invalid VM response')
        name, status = row['name'], row['status']
        if status == 'pending':
            print(name, 'pending. Check list_vms once ready.')
            continue
        if status == 'applied':
            if check_login(vms.get(name), identity):
                print(name, 'verified')
                continue
            print(name, 'unverified. Check list_vms or try interactive SSH.')
        else:
            hint = ('Ask an admin to update the Guest SSH policy.' if status == 'policy_required'
                    else 'Check the Host diagnostics and retry.')
            print(name, status, hint)
        failed.append(name)
    if failed:
        raise RuntimeError('SSH access unverified for ' + ', '.join(failed))


def verify(proc, site, host, lifecycle, ssh_key=None, check_vm=False):
    ids = itertools.count(1)

    def request(method, **params):
        ident = next(ids)
        print(json.dumps(dict(method=method, id=ident, params=params)), file=proc.stdin, flush=True)
        signal.alarm(310 if params.get('tool') == 'reset_vm' else 90)
        for line in proc.stdout:
            response = json.loads(line)
            if response.get('id') == ident:
                signal.alarm(0)
                if 'error' in response:
                    raise RuntimeError(method, response['error']['code'])
                return response['result']
            if 'swarm-heart' in line and 'error' in line:
                hints = ['certificate', 'UnknownIssuer', 'environment variable', '401', '400', 'connect', 'TLS']
                matches = [word for word in hints if word in line]
                if matches:
                    print('diagnostic', matches)
        raise RuntimeError('Codex disconnected')

    request('initialize', clientInfo={'name': 'swarm-check', 'version': '1'},
            capabilities={'experimentalApi': True})
    print('{"method":"initialized"}', file=proc.stdin, flush=True)
    thread = request('thread/start', ephemeral=True)['thread']['id']
    servers = request('mcpServerStatus/list', threadId=thread)['data']
    entry = next(item for item in servers if item['name'] == 'swarm-heart')
    if set(entry['tools']) != TOOLS:
        raise RuntimeError('Unexpected swarm-heart tool set')
    print('mcpServerStatus/list', sorted(TOOLS))

    def call(tool, **args):
        if tool not in READ_ONLY:
            permitted = (tool in LIFECYCLE and lifecycle or
                         tool == 'authorize_ssh_key' and ssh_key is not None and args.get('target') == '*')
            if not permitted:
                raise RuntimeError('Unexpected mutation')
        if tool != 'list_hosts':
            args['host'] = site.host_id
        result = request('mcpServer/tool/call', threadId=thread, server='swarm-heart', tool=tool, arguments=args)
        if result.get('isError'):
            raise RuntimeError(tool, 'tool error')
        return json.loads(result['content'][0]['text'])

    if ssh_key:
        return authorize(call, ssh_key, host)
    if site.host_id not in call('list_hosts')['hosts']:
        raise RuntimeError(f'Missing host {site.host_id}')
    print('list_hosts:', site.host_id)
    if 'desktop' not in call('list_blueprints')['blueprints']:
        raise RuntimeError('Missing blueprint desktop')
    print('list_blueprints: desktop')
    before = inventory(call, host)
    print('list_vms: VM count', len(before))
    if check_vm:
        if site.vm_name not in before:
            raise RuntimeError('Configured VM is missing')
        if not check_login(before[site.vm_name]):
            raise RuntimeError('SSH access unverified for ' + site.vm_name)
        print(site.vm_name, 'SSH login verified as lume')
    if not lifecycle:
        return
    name = 'http-check-' + secrets.token_hex(6)
    if name in before:
        raise RuntimeError('Name occupied')
    print('temporary clone', name, flush=True)

    def wait(state):
        deadline = time.monotonic() + 180
        last = None
        while time.monotonic() < deadline:
            vm = inventory(call, host)[name]
            if vm['port'] != port:
                raise RuntimeError('VM port changed')
            if vm['mode'] != 'desktop':
                raise RuntimeError('Not desktop')
            if vm['state'] != last:
                last = vm['state']
                print('desktop', last, flush=True)
            if last == state:
                if last == 'ready':
                    with socket.create_connection((site.lan_hostname, port), timeout=5) as client:
                        with client.makefile('rb') as stream:
                            if stream.read(8) != b'SSH-2.0-':
                                raise RuntimeError('Expected an SSH banner')
                    print('SSH banner verified on port', port)
                return vm
            time.sleep(4)
        raise TimeoutError(state)

    created = call('create_vm', name=name)
    try:
        if set(created) != {'port'} or not valid_port(created['port']):
            raise RuntimeError('Unexpected create response')
        port = created['port']
        ssh = wait('ready').get('ssh')
        if not ssh:
            raise RuntimeError('Missing SSH endpoint')
        for tool, state in [('stop_vm', 'stopped'), ('reset_vm', 'stopped'), ('start_vm', 'ready')]:
            args = {'confirm': name} if tool == 'reset_vm' else {}
            if call(tool, name=name, **args) != {'port': port}:
                raise RuntimeError('Unexpected lifecycle response')
            vm = wait(state)
            if state == 'ready' and vm.get('ssh', {}).get('host_key') != ssh['host_key']:
                raise RuntimeError('SSH host key changed after reset')
    finally:
        if call('delete_vm', name=name, confirm=name) != {}:
            raise RuntimeError('Unexpected delete response')
        if set(inventory(call, host)) != set(before):
            raise RuntimeError('Inventory changed')
        print('Confirmed deletion and restored inventory')
    try:
        with socket.create_connection((site.lan_hostname, port), timeout=5):
            raise RuntimeError('SSH port still open after deletion')
    except ConnectionRefusedError:
        print('SSH port released', port)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--smoke', action='store_true', help='read-only inventory (default)')
    mode.add_argument('--check-vm', action='store_true', help='verify SSH login to the configured VM with the MCP host key')
    mode.add_argument('--lifecycle', action='store_true', help='create, reset and delete a temporary VM')
    mode.add_argument('--authorize-ssh', type=Path, nargs='?', metavar='KEY.pub',
                      const=Path.home() / '.ssh/id_ed25519.pub',
                      help='save a public key (default ~/.ssh/id_ed25519.pub) for current and future VMs '
                           'and test direct SSH')
    args = parser.parse_args()
    site = load()
    host = registered(site)
    if not host:
        parser.error('swarm-heart is not registered')
    with subprocess.Popen(['codex', 'app-server'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True) as process:
        try:
            verify(process, site, host, args.lifecycle, args.authorize_ssh, args.check_vm)
        except (OSError, ValueError, RuntimeError) as exc:
            parser.exit(1, f'{exc}\n')
        finally:
            process.terminate()
