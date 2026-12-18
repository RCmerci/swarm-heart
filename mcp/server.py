"""Host Streamable HTTP MCP bridge to swarm-host's private RPC."""
import base64
import fcntl
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import ssl
import threading
import ipaddress
import json
import os
import re
import select
import shlex
import subprocess
import sys
import time

VERSIONS = ('2025-03-26', '2025-06-18', '2025-11-25')
LIMIT = 65536
SLUG = r'[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?'
# The first 19 decoded bytes encode the algorithm and the 32-byte key length.
PUBLIC_KEY = r'ssh-ed25519[ \t]+(AAAAC3NzaC1lZDI1NTE5AAAAI[A-P][A-Za-z0-9+/]{42})(?:[ \t]+[^\r\n\x00]*)?(?:\r?\n)?'
TOOLS = {
    'list_hosts': ('List configured host IDs.', ()),
    'list_blueprints': ('List available blueprints.', ('host',)),
    'list_vms': ('List VM ports. Ready VMs include a direct SSH command and ssh_keys sync status. Give remote users tailscale_command when present. Check ssh_keys before login.', ('host',)),
    'create_vm': ('Clone and boot a new VM. Defaults to desktop.', ('host', 'name', 'blueprint')),
    'start_vm': ('Start a stopped VM.', ('host', 'name')),
    'stop_vm': ('Stop a managed VM.', ('host', 'name')),
    'delete_vm': ('Permanently delete a VM. Obtain user approval and repeat its name in confirm.',
                  ('host', 'name', 'confirm')),
    'authorize_ssh_key': (
        'Grant SSH as lume on one shared-desktop clone without injected credentials. '
        'Name a VM for scoped access. Only use * for explicit admin access to all current and future VMs. '
        'Use the Ed25519 .pub file from the intended client. Never send a private key. '
        'Show the fingerprint and direct SSH commands for applied VMs. '
        'Pending VMs receive the key when ready. For policy_required, an admin must update the Guest SSH policy. '
        'Report failed VMs separately. Use list_vms for commands after boot.',
        ('host', 'target', 'public_key')),
    'revoke_ssh_key': (
        'Remove one SSH grant from its original scope. Use * to revoke a global grant. '
        'Report VMs without applied status. Shared VM forwarding disconnects sessions. Other active sessions may remain.',
        ('host', 'target', 'public_key')),
    'list_ssh_keys': (
        'List public keys and SHA256 fingerprints for one VM or the global scope (*). '
        'A named list excludes global keys. Check both scopes to audit access.',
        ('host', 'target')),
}


class Failure(Exception):
    pass


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate key')
    return result


def decode(data):
    return json.loads(data.decode('utf8'), object_pairs_hook=unique, parse_constant=reject_constant)


def reject_constant(value):
    raise ValueError('invalid number')


def slug(value):
    return isinstance(value, str) and re.fullmatch(SLUG, value) is not None


def hosts(config):
    if not isinstance(config, dict) or len(config) != 1:
        raise ValueError('Only the local Host can serve RPC')
    for key, hostname in config.items():
        if not (slug(key) and isinstance(hostname, str)
                and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', hostname)):
            raise ValueError('invalid host entry')
    return config


def public_key(value):
    match = isinstance(value, str) and len(value) <= 4096 and re.fullmatch(PUBLIC_KEY, value)
    if not match:
        raise ValueError('Expected one OpenSSH Ed25519 public key from a .pub file')
    return 'ssh-ed25519 ' + match[1]


def fingerprint(key):
    blob = base64.b64decode(key.split()[1])
    digest = hashlib.sha256(blob).digest()
    return 'SHA256:' + base64.b64encode(digest).decode('ascii').rstrip('=')


def guest_ssh(host, vm, ca, *, tailscale=False):
    if not valid_destination(vm) or public_key(ca) != ca:
        raise ValueError('Invalid SSH destination')
    alias = vm['alias']
    config = [] if tailscale else ['-F', '/dev/null']
    return ['/usr/bin/ssh', '-4', *config, '-oPreferredAuthentications=publickey',
            '-oConnectTimeout=10', '-p', str(vm['port']), '-oForwardAgent=no',
            '-oStrictHostKeyChecking=yes', '-oHostKeyAlgorithms=ssh-ed25519-cert-v01@openssh.com',
            '-oHostKeyAlias=' + alias, '-oKnownHostsCommand=/bin/echo @cert-authority ' + alias + ' ' + ca,
            'lume@' + host]


def exchange(argv, payload, timeout):
    deadline = time.monotonic() + timeout
    data = bytearray()
    with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        try:
            child.stdin.write(payload)
            child.stdin.close()
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([child.stdout], [], [], left)[0]:
                    raise Failure('RPC timeout; inspect list_vms before retrying')
                chunk = os.read(child.stdout.fileno(), 8192)
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > LIMIT:
                    raise Failure('Host output exceeds limit')
            status = child.wait(timeout=max(0, deadline - time.monotonic()))
            if status:
                raise Failure(f'RPC exit {status}; check Host daemon')
            return data
        except subprocess.TimeoutExpired:
            raise Failure('RPC exit timeout') from None
        finally:
            if child.poll() is None:
                child.kill()


def tailscale_endpoints():
    socket_path = Path.home() / '.swarm-heart/tailscale/control.sock'
    def query(*args):
        return decode(subprocess.check_output(
            ['/opt/homebrew/bin/tailscale', '--socket=' + str(socket_path), *args],
            timeout=2, stderr=subprocess.DEVNULL))
    try:
        status = query('status', '--json', '--peers=false')
        name = status['Self']['DNSName'].rstrip('.')
        if status['BackendState'] != 'Running' or not re.fullmatch(r'[a-z0-9-]+[.][a-z0-9-]+[.]ts[.]net', name):
            return {}
        sessions = query('serve', 'status', '--json').get('Foreground', {})
        return {port: name for session in sessions.values()
                for port, rule in session.get('TCP', {}).items()
                if rule.get('TCPForward') == '127.0.0.1:' + port}
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, AttributeError, TypeError):
        return {}


def rpc(host, request):
    argv = [str(Path.home() / '.local/bin/swarm-host'), 'rpc']
    data = exchange(argv, (json.dumps(request) + '\n').encode(), 50)
    try:
        result = decode(data)
        if not isinstance(result, dict):
            raise ValueError()
        if 'error' in result:
            reason = result['error']
            if reason not in ('busy', 'unknown VM', 'already exists', 'VM not ready', 'already running',
                              'unknown blueprint', 'Lume name occupied', 'VM limit reached', 'base image locked',
                              'base image running', 'clone failed', 'delete failed', 'RPC failed', 'VM locked',
                              'no free SSH port', 'cannot bind SSH port', 'too many SSH keys',
                              'SSH key belongs to another scope', 'VM requires shared-desktop blueprint',
                              'stop failed', 'start failed', 'VM still present', 'operation failed'):
                reason = 'Host rejected request; inspect Host diagnostics'
            raise Failure(reason)
        op = request['op']
        if op == 'blueprints':
            items = result.get('blueprints')
            if isinstance(items, list) and all(map(slug, items)):
                return {'blueprints': items}
        elif op == 'list':
            items = result.get('vms')
            if isinstance(items, list) and len(items) <= 32 and all(valid_vm(vm) for vm in items):
                endpoints = tailscale_endpoints() if items else {}
                for vm in items:
                    if vm['state'] == 'ready':
                        shared = vm['mode'] == 'shared-desktop'
                        if not shared or vm['ssh_keys'] == 'applied':
                            name = endpoints.get(str(vm['port']))
                            if name:
                                vm['tailscale_command'] = shlex.join(guest_ssh(name, vm, vm['host_ca'], tailscale=True))
                            if host.endswith('.ts.net'):
                                if name == host:
                                    vm['command'] = vm['tailscale_command']
                            else:
                                vm['command'] = shlex.join(guest_ssh(host, vm, vm['host_ca']))
                        del vm['alias'], vm['host_ca']
                return {'vms': items}
        elif op == 'list_ssh_keys':
            keys = result.get('keys')
            if (set(result) == {'scope', 'keys'} and result['scope'] == request['target']
                    and isinstance(keys, list) and len(keys) <= 50
                    and all(public_key(key) == key for key in keys) and len(set(keys)) == len(keys)):
                return {'scope': result['scope'], 'keys': [
                    {'public_key': key, 'fingerprint': fingerprint(key)} for key in keys]}
        elif op in ('authorize', 'revoke'):
            items = result.get('vms')
            ca = result.get('host_ca')
            target = request['target']
            if (set(result) == {'scope', 'host_ca', 'vms'} and result['scope'] == target
                    and public_key(ca) == ca and isinstance(items, list) and len(items) <= 32
                    and all(map(valid_grant, items))
                    and len({item['name'] for item in items}) == len(items)
                    and len({item['port'] for item in items}) == len(items)
                    and (target == '*' or len(items) == 1 and items[0]['name'] == target)):
                for item in items:
                    if op == 'authorize' and item['status'] == 'applied':
                        item['command'] = shlex.join(guest_ssh(host, item, ca, tailscale=host.endswith('.ts.net')))
                return {'scope': result['scope'], 'fingerprint': fingerprint(request['public_key']),
                        'host_ca': ca, 'vms': items}
        elif result.get('ok') is True:
            if op == 'delete':
                return {'ok': True}
            if valid_port(result.get('port')):
                return {'ok': True, 'port': result['port']}
    except (ValueError, RecursionError):
        pass
    raise Failure('Invalid Host RPC response')


def valid_port(port):
    return type(port) is int and 2201 <= port <= 2299


def valid_destination(vm):
    return (isinstance(vm, dict) and slug(vm.get('name')) and valid_port(vm.get('port'))
            and isinstance(vm.get('alias'), str)
            and re.fullmatch('sh-vm-' + vm['name'] + r'-[a-f0-9]{32}\.swarm', vm['alias'])
            and isinstance(vm.get('ip'), str) and ipaddress.IPv4Address(vm['ip']))


def valid_grant(vm):
    if not isinstance(vm, dict):
        return False
    if vm.get('status') == 'applied':
        return set(vm) == {'name', 'port', 'status', 'alias', 'ip'} and valid_destination(vm)
    return (set(vm) == {'name', 'port', 'status'} and slug(vm['name']) and valid_port(vm['port'])
            and vm['status'] in ('pending', 'failed', 'policy_required'))


def valid_vm(vm):
    if not isinstance(vm, dict) or vm.get('mode') not in ('auto', 'desktop', 'shared-desktop', 'terminal'):
        return False
    fields = {'name', 'ip', 'mode', 'state', 'port'}
    if vm.get('state') == 'ready':
        return (set(vm) == fields | {'alias', 'host_ca', 'ssh_keys'} and valid_destination(vm)
                and vm['ssh_keys'] in ('unconfigured', 'applied', 'policy_required', 'failed'))
    return (set(vm) == fields and slug(vm['name']) and valid_port(vm['port']) and vm['ip'] == ''
            and vm['state'] in ('enrolling', 'retrying', 'failed', 'stopped', 'provisioning'))


def schema(name, entry):
    description, keys = entry
    props = {key: {'type': 'string', 'pattern': '^' + SLUG + '$'} for key in keys}
    if 'blueprint' in props:
        props['blueprint']['default'] = 'desktop'
    if 'target' in props:
        props['target'] = {'type': 'string', 'pattern': rf'^(?:\*|{SLUG})$',
                           'description': 'One VM name or * for all current and future VMs.'}
    if 'public_key' in props:
        props['public_key'] = {'type': 'string', 'maxLength': 4096,
                               'description': 'One OpenSSH ssh-ed25519 public key with optional comment.'}
    return {'name': name, 'description': description, 'inputSchema': {
        'type': 'object', 'properties': props, 'additionalProperties': False,
        'required': [key for key in keys if key != 'blueprint']}}


def call(config, tool, args):
    if not isinstance(tool, str) or tool not in TOOLS or not isinstance(args, dict):
        raise Failure('Invalid tool or arguments')
    keys = set(TOOLS[tool][1])
    if 'target' in keys and args.get('target') != '*' and not slug(args.get('target')):
        raise Failure('Specify target as a VM name or * for all current and future VMs')
    if not keys - {'blueprint'} <= args.keys() <= keys or not all(
            slug(value) for key, value in args.items() if key not in ('public_key', 'target')):
        raise Failure('Invalid fields; use lowercase letters, digits and internal hyphens (1–48)')
    if tool == 'list_hosts':
        return {'hosts': sorted(config)}
    if args['host'] not in config:
        raise Failure('Unknown host')
    if args.get('name') == 'base-image' or args.get('target') == 'base-image':
        raise Failure('Protected image')
    if tool == 'delete_vm' and args['confirm'] != args['name']:
        raise Failure('confirm must match name')
    op = {'list_blueprints': 'blueprints', 'list_ssh_keys': 'list_ssh_keys'}.get(tool, tool.split('_')[0])
    request = {'op': op}
    if 'target' in args:
        request['target'] = args['target']
    if 'public_key' in args:
        try:
            request['public_key'] = public_key(args['public_key'])
        except ValueError as exc:
            raise Failure(str(exc)) from None
    if 'name' in args:
        request['name'] = args['name']
    if op == 'create':
        request['blueprint'] = args.get('blueprint', 'desktop')
    return rpc(config[args['host']], request)


def error(code, message, ident=None):
    return {'jsonrpc': '2.0', 'id': ident, 'error': {'code': code, 'message': message}}


def handle(config, msg):
    if (not isinstance(msg, dict) or msg.get('jsonrpc') != '2.0' or not isinstance(msg.get('method'), str)
            or set(msg) - {'jsonrpc', 'id', 'method', 'params'}):
        return error(-32600, 'Invalid request')
    if 'id' not in msg:
        return None
    ident, method, params = msg['id'], msg['method'], msg.get('params', {})
    if type(ident) not in (str, int) or len(str(ident)) > 256:
        return error(-32600, 'Invalid id')
    if not isinstance(params, dict):
        return error(-32602, 'Invalid params', ident)
    if method == 'initialize':
        version = params.get('protocolVersion')
        if version not in VERSIONS:
            version = VERSIONS[-1]
        result = {'protocolVersion': version, 'capabilities': {'tools': {}},
                  'serverInfo': {'name': 'swarm-heart', 'version': '1.0.0'}}
    elif method == 'ping':
        result = {}
    elif method == 'tools/list':
        result = {'tools': [schema(key, entry) for key, entry in TOOLS.items()]}
    elif method == 'tools/call':
        if set(params) - {'name', 'arguments', '_meta'}:
            return error(-32602, 'Invalid tool parameters', ident)
        try:
            text = json.dumps(call(config, params.get('name'), params.get('arguments', {})))
            failed = False
        except Failure as exc:
            text, failed = str(exc), True
        except OSError as exc:
            text, failed = f'RPC I/O failure ({exc.errno})', True
        result = {'content': [{'type': 'text', 'text': text}], 'isError': failed}
    else:
        return error(-32601, 'Method not found', ident)
    return {'jsonrpc': '2.0', 'id': ident, 'result': result}


# Darwin SIOCGIFADDR returns a 32-byte ifreq with sockaddr_in.sin_addr at offset 20.
SIOCGIFADDR = 0xC0206921


class Endpoint(ThreadingHTTPServer):
    def __init__(self, interface, port, context, config, token):
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', interface):
            raise ValueError('Invalid MCP interface name')
        self.ifreq = interface.encode('ascii').ljust(32, b'\0')
        self.config = hosts(config)
        self.authority = next(iter(self.config.values())) + ':8443'
        self.context = context
        self.authorization = b'Bearer ' + token
        self.slots = threading.BoundedSemaphore(8)
        bind = self.loopback if interface == 'lo0' else ''
        super().__init__((bind, port), Handler)

    loopback = '127.0.0.1'

    def verify_request(self, request, address):
        try:
            current = fcntl.ioctl(request, SIOCGIFADDR, self.ifreq)
            return request.getsockname()[0] == socket.inet_ntoa(current[20:24])
        except OSError:
            return False


    def process_request(self, request, address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            request.settimeout(8)
            if self.context:
                request = self.context.wrap_socket(request, server_side=True)
            super().process_request_thread(request, address)
        except OSError:
            request.close()
        finally:
            self.slots.release()

    def handle_error(self, request, address):
        print('MCP connection failed:', sys.exc_info()[0].__name__, file=sys.stderr)


class TailnetEndpoint(Endpoint):
    # Only explicit Serve traffic uses IPv6. Userspace port forwarding targets IPv4.
    address_family = socket.AF_INET6
    loopback = '::1'

    def verify_request(self, request, address):
        return address[0] == self.loopback and request.getsockname()[0] == self.loopback


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_error(self, code, *args):
        self.reply(code)

    def reply(self, code, body=b''):
        self.send_response(code)
        self.send_header('Connection', 'close')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        if body:
            self.send_header('Content-Type', 'application/json')
        if code == 401:
            self.send_header('WWW-Authenticate', 'Bearer')
        if code == 405:
            self.send_header('Allow', 'POST')
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        headers = self.headers
        if (headers.get_all('Host') != [self.server.authority] or
                headers.get_all('Origin') not in (None, ['https://' + self.server.authority])):
            return self.reply(403)
        if self.path != '/mcp' or self.requestline.split()[1] != '/mcp':
            return self.reply(404)
        auth = headers.get_all('Authorization', [])
        if len(auth) != 1 or not hmac.compare_digest(auth[0].encode(), self.server.authorization):
            return self.reply(401)
        if self.command != 'POST':
            return self.reply(405)
        versions = headers.get_all('MCP-Protocol-Version', [])
        if versions and (len(versions) != 1 or versions[0] not in VERSIONS):
            return self.reply(400)
        if len(headers.get_all('Content-Type', [])) != 1 or headers.get_content_type() != 'application/json':
            return self.reply(415)
        lengths = headers.get_all('Content-Length', [])
        if 'Transfer-Encoding' in headers or len(lengths) != 1 or not re.fullmatch('[0-9]{1,10}', lengths[0]):
            return self.reply(400)
        size = int(lengths[0])
        if size > LIMIT:
            return self.reply(413)
        body = self.rfile.read(size)
        if len(body) != size:
            return self.reply(400)
        self.timer.cancel()
        try:
            result = handle(self.server.config, decode(body))
        except (ValueError, RecursionError):
            result = error(-32700, 'Parse error')
        if result is None:
            return self.reply(202)
        encoded = json.dumps(result).encode()
        if len(encoded) > LIMIT:
            encoded = json.dumps(error(-32603, 'Response too large', result['id'])).encode()
        self.reply(200, encoded)

    do_GET = do_DELETE = do_POST

    def expire(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def handle(self):
        self.timer = threading.Timer(12, self.expire)
        self.timer.start()
        try:
            super().handle()
        finally:
            self.timer.cancel()


def read_token(secret):
    if secret.is_symlink() or not secret.is_file() or secret.stat().st_mode & 0o077 or secret.stat().st_uid != os.getuid():
        sys.exit('Unsafe MCP secret permissions')
    with secret.open('rb') as source:
        token = source.read(66).strip()
    if not re.fullmatch(b'[0-9a-f]{64}', token):
        sys.exit('Invalid MCP secret')
    return token


def main():
    # Isolated Python excludes the application directory from its module path.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from swarm_config import load
    site = load()
    if Path.home() != Path(site.host_home):
        sys.exit('Run MCP under the configured Host account')
    root = Path(site.host_home) / '.swarm-heart'
    token = read_token(root / 'mcp.token')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(root / 'cert.pem', root / 'key.pem')
    config = {site.host_id: site.lan_hostname}
    with Endpoint(site.lan_interface, 8443, context, config, token) as endpoint:
        if not site.tailnet_admin:
            endpoint.serve_forever()
            return
        remote = read_token(root / 'mcp-tailnet.token')
        if hmac.compare_digest(remote, token):
            sys.exit('Use separate admin tokens')
        with TailnetEndpoint('lo0', 8444, None, {site.host_id: site.tailnet_hostname}, remote) as tailnet:
            threading.Thread(target=tailnet.serve_forever, daemon=True).start()
            endpoint.serve_forever()


if __name__ == '__main__':
    main()
