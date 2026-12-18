import base64
import json
import re
import http.client
import socket
import threading
import sys
import unittest
from unittest.mock import patch

import server


class Tools(unittest.TestCase):
    key = 'ssh-ed25519 ' + base64.b64encode(b'\0\0\0\x0bssh-ed25519\0\0\0 ' + bytes(range(32))).decode()
    fingerprint = 'SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA'

    def setUp(self):
        self.hosts = server.hosts({'lab': 'lab.local'})

    def call(self, tool, **args):
        return server.handle(self.hosts, {'jsonrpc': '2.0', 'id': 7, 'method': 'tools/call',
            'params': {'name': tool, 'arguments': {'host': 'lab', **args}}})['result']

    @patch('server.rpc', return_value={'ok': True})
    def test_mutations(self, rpc):
        for tool, args in [('start_vm', {'name': 'a;id'}), ('stop_vm', {'name': 'base-image'}),
                           ('create_vm', {'name': 'a', 'blueprint': None}), ('list_vms', {'ssh': '-v'}),
                           ('list_vms', {'host': 'other'}), ('delete_vm', {'name': 'a'}),
                           ('delete_vm', {'name': 'a', 'confirm': True}), ('shell', {}), ('attach_vm', {'name': 'demo'})]:
            self.assertTrue(self.call(tool, **args)['isError'])
        rpc.assert_not_called()
        self.assertFalse(self.call('create_vm', name='demo')['isError'])
        self.assertEqual(rpc.call_args.args[1], {'op': 'create', 'name': 'demo', 'blueprint': 'desktop'})
        self.assertFalse(self.call('delete_vm', name='demo', confirm='demo')['isError'])
        self.assertEqual(rpc.call_args.args[1], {'op': 'delete', 'name': 'demo'})

    @patch('server.exchange')
    def test_vm_ports(self, exchange):
        for tool in ('create_vm', 'start_vm', 'stop_vm', 'list_vms'):
            args = {} if tool == 'list_vms' else {'name': 'demo'}
            for port in (None, True, '2201', 2201.0, 2200, 2300, 2201, 2299):
                fields = {} if port is None else {'port': port}
                if tool == 'list_vms':
                    reply = {'vms': [dict(fields, name='demo', mode='auto', state='stopped', ip='')]}
                else:
                    reply = dict(fields, ok=True)
                exchange.return_value = json.dumps(reply).encode()
                result = self.call(tool, **args)
                if type(port) is int and port in (2201, 2299):
                    self.assertFalse(result['isError'], (tool, reply))
                    output = json.loads(result['content'][0]['text'])
                    self.assertEqual(output, reply)
                else:
                    self.assertTrue(result['isError'], (tool, reply))
        exchange.return_value = b'{"ok": true}'
        result = self.call('delete_vm', name='demo', confirm='demo')
        self.assertEqual(json.loads(result['content'][0]['text']), {'ok': True})

    @patch('server.tailscale_endpoints', new=lambda: {})
    @patch('server.exchange')
    def test_authorize_ssh_key(self, exchange):
        key, fingerprint = self.key, self.fingerprint
        ca = key[:-1] + 'A'
        reply = {'scope': '*', 'host_ca': ca, 'vms': [
            {'name': 'one', 'port': 2201, 'status': 'applied', 'ip': '192.0.2.2', 'alias': 'sh-vm-one-' + 'a' * 32 + '.swarm'},
            {'name': 'two', 'port': 2202, 'status': 'pending'}, {'name': 'three', 'port': 2203, 'status': 'failed'},
            {'name': 'four', 'port': 2204, 'status': 'policy_required'}]}
        exchange.return_value = json.dumps(reply).encode()
        result = self.call('authorize_ssh_key', target='*', public_key=key + ' user@mac\n')
        self.assertFalse(result['isError'], result)
        output = json.loads(result['content'][0]['text'])
        self.assertIn('command', output['vms'][0])
        command = output['vms'][0].pop('command')
        self.assertEqual(output, dict(reply, fingerprint=fingerprint))
        self.assertNotIn('BatchMode', command)
        self.assertIn('PreferredAuthentications=publickey', command)
        self.assertTrue(command.endswith(' lume@lab.local'))
        self.assertIn('-p 2201 ', command)
        self.assertNotIn('ProxyCommand', command)
        self.assertNotIn('192.0.2.2', command)
        self.assertIn('-oHostKeyAlias=' + reply['vms'][0]['alias'], command)
        self.assertIn('-oForwardAgent=no', command)
        listed = dict(reply['vms'][0], mode='desktop', state='ready', host_ca=ca, ssh_keys='applied')
        del listed['status']
        exchange.return_value = json.dumps({'vms': [listed]}).encode()
        row = json.loads(self.call('list_vms')['content'][0]['text'])['vms'][0]
        self.assertEqual(row.pop('command'), command)
        self.assertEqual(row.pop('ssh_keys'), 'applied')
        self.assertEqual(set(row), {'name', 'mode', 'state', 'ip', 'port'})
        for bad in [dict(listed, alias='bad;id'), dict(listed, host_ca=key + ';id'),
                    dict(listed, ssh_keys='unknown'), dict(listed, state='stopped'), dict(listed, port=22)]:
            exchange.return_value = json.dumps({'vms': [bad]}).encode()
            self.assertTrue(self.call('list_vms')['isError'])
        self.assertIn('StrictHostKeyChecking=yes', command)
        self.assertIn('@cert-authority ' + reply['vms'][0]['alias'] + ' ' + ca, command)
        self.assertEqual(json.loads(exchange.call_args_list[0].args[1]), {'op': 'authorize', 'target': '*', 'public_key': key})
        empty = dict(reply, vms=[])
        exchange.return_value = json.dumps(empty).encode()
        output = self.call('authorize_ssh_key', target='*', public_key=key)
        self.assertEqual(json.loads(output['content'][0]['text']), dict(empty, fingerprint=fingerprint))
        exchange.return_value = json.dumps({'host_ca': ca, 'vms': []}).encode()
        self.assertTrue(self.call('authorize_ssh_key', target='*', public_key=key)['isError'])
        for bad in (dict(reply, scope='current'), dict(reply, host_ca=key + ';id'), {'ok': True},
                    {'vms': [{'name': 'one', 'status': 'applied'}]},
                    {'vms': [reply['vms'][0], dict(reply['vms'][1], port=2201)]},
                    {'vms': [reply['vms'][0], dict(reply['vms'][1], name='one')]},
                    {'vms': [dict(reply['vms'][1], extra='secret')]},
                    {'vms': [dict(reply['vms'][1], port='2201')]},
                    {'vms': [dict(reply['vms'][0], port=22)]},
                    {'vms': [{'name': 'one', 'status': 'pending'}]},
                    {'vms': [dict(reply['vms'][0], alias='bad;id')]}):
            exchange.return_value = json.dumps({'scope': '*', 'host_ca': ca, **bad}).encode()
            self.assertTrue(self.call('authorize_ssh_key', target='*', public_key=key)['isError'])

    @patch('server.exchange')
    @patch('server.subprocess.check_output')
    def test_tailscale_command_requires_live_shared_forward(self, cli, exchange):
        shared = dict(name='one', port=2201, ip='192.0.2.2', mode='shared-desktop', state='ready',
                      alias='sh-vm-one-' + 'a' * 32 + '.swarm', host_ca=self.key, ssh_keys='applied')
        def listed():
            exchange.return_value = json.dumps({'vms': [shared]}).encode()
            return json.loads(self.call('list_vms')['content'][0]['text'])['vms'][0]
        status = {'BackendState': 'Running', 'Self': {'DNSName': 'lab.tail123.ts.net.'}}
        def forward(dest):
            return {'Foreground': {'session': {'TCP': {'2201': {'TCPForward': dest}}}}}
        def responses(*items):
            cli.side_effect = [json.dumps(item).encode() for item in items]
        responses(status, forward('127.0.0.1:2201'))
        row = listed()
        self.assertEqual(row['tailscale_command'], row['command'].replace('lab.local', 'lab.tail123.ts.net').replace(' -F /dev/null', ''))
        responses(status, forward('127.0.0.1:22'))
        self.assertNotIn('tailscale_command', listed())
        cli.side_effect = FileNotFoundError()
        self.assertIn('command', listed())
        responses(status, forward('127.0.0.1:2201'))
        shared['ssh_keys'] = 'failed'
        offline = listed()
        self.assertNotIn('command', offline)
        self.assertNotIn('tailscale_command', offline)
        self.assertNotIn('host_ca', offline)
        responses(status, forward('127.0.0.1:2201'))
        shared['ssh_keys'] = 'applied'
        shared['mode'] = 'desktop'
        self.assertIn('tailscale_command', listed())
        responses(status, {})
        self.assertNotIn('tailscale_command', listed())
        responses(status, forward('127.0.0.1:2201'))
        remote = server.rpc('lab.tail123.ts.net', {'op': 'list'})['vms'][0]
        self.assertEqual(remote['command'], remote['tailscale_command'])

    @patch('server.exchange')
    def test_ssh_key_inputs(self, exchange):
        key = self.key
        for tool in ('authorize_ssh_key', 'revoke_ssh_key', 'list_ssh_keys'):
            args = {} if tool == 'list_ssh_keys' else {'public_key': key}
            self.assertTrue(self.call(tool, **args)['isError'])
            for target in (None, [], 'base-image', '', 'name*', '*\n', 'UPPER', 'one two'):
                self.assertTrue(self.call(tool, target=target, **args)['isError'])
            self.assertTrue(self.call(tool, target='one', name='two', **args)['isError'])
            self.assertTrue(self.call(tool, target='one', host='other', **args)['isError'])
            if tool == 'list_ssh_keys':
                self.assertTrue(self.call(tool, target='one', public_key=key)['isError'])
                continue
            self.assertTrue(self.call(tool, target='one')['isError'])
            for invalid in (None, [], 'id_ed25519.pub', '-----BEGIN OPENSSH PRIVATE KEY-----',
                            'command="id" ' + key, key + '\n' + key, key + '\rjunk', key + ' x\x00',
                            key.replace('AAAA', 'BBBB'), key[:-1], key + 'A'):
                result = self.call(tool, target='one', public_key=invalid)
                self.assertTrue(result['isError'])
                self.assertNotIn(str(invalid), result['content'][0]['text'])
        exchange.assert_not_called()

    @patch('server.exchange')
    def test_scoped_ssh_changes(self, exchange):
        applied = {'name': 'one', 'port': 2201, 'status': 'applied', 'ip': '192.0.2.2',
                   'alias': 'sh-vm-one-' + 'a' * 32 + '.swarm'}
        pending = {'name': 'two', 'port': 2202, 'status': 'pending'}
        reply = {'scope': 'one', 'host_ca': self.key[:-1] + 'A', 'vms': [applied]}
        for op in ('authorize', 'revoke'):
            tool = op + '_ssh_key'
            exchange.return_value = json.dumps(reply).encode()
            result = self.call(tool, target='one', public_key=self.key + ' colleague@mac\n')
            self.assertFalse(result['isError'], result)
            self.assertEqual(json.loads(exchange.call_args.args[1]),
                             {'op': op, 'target': 'one', 'public_key': self.key})
            output = json.loads(result['content'][0]['text'])
            if op == 'authorize':
                self.assertIn('-p 2201 ', output['vms'][0].pop('command'))
            self.assertEqual(output, dict(reply, fingerprint=self.fingerprint))
            fleet = dict(reply, scope='*', vms=[applied, pending])
            exchange.return_value = json.dumps(fleet).encode()
            result = self.call(tool, target='*', public_key=self.key)
            self.assertFalse(result['isError'], result)
            self.assertEqual(json.loads(exchange.call_args.args[1]),
                             {'op': op, 'target': '*', 'public_key': self.key})
            if op == 'revoke':
                self.assertEqual(json.loads(result['content'][0]['text']), dict(fleet, fingerprint=self.fingerprint))
            for bad in (dict(reply, scope='*'), dict(reply, vms=[]), dict(reply, vms=[pending]),
                        dict(reply, vms=[applied, pending]), dict(reply, vms=[applied, applied]),
                        dict(reply, extra='secret')):
                exchange.return_value = json.dumps(bad).encode()
                self.assertTrue(self.call(tool, target='one', public_key=self.key)['isError'])
            for reason in ('VM requires shared-desktop blueprint', 'SSH key belongs to another scope'):
                exchange.return_value = json.dumps({'error': reason}).encode()
                result = self.call(tool, target='one', public_key=self.key)
                self.assertTrue(result['isError'])
                self.assertEqual(result['content'][0]['text'], reason)

    @patch('server.exchange')
    def test_list_ssh_keys(self, exchange):
        for target in ('*', 'one'):
            for keys in ([], [self.key]):
                exchange.return_value = json.dumps({'scope': target, 'keys': keys}).encode()
                result = self.call('list_ssh_keys', target=target)
                self.assertFalse(result['isError'], result)
                self.assertEqual(json.loads(exchange.call_args.args[1]), {'op': 'list_ssh_keys', 'target': target})
                self.assertEqual(json.loads(result['content'][0]['text']), {
                    'scope': target, 'keys': [{'public_key': self.key, 'fingerprint': self.fingerprint}] if keys else []})
        for bad in ({'scope': '*', 'keys': []}, {'keys': []}, {'scope': 'one', 'keys': [], 'extra': 'secret'}):
            exchange.return_value = json.dumps(bad).encode()
            self.assertTrue(self.call('list_ssh_keys', target='one')['isError'])
        for keys in (None, {}, [None], [[]], [self.key, self.key], [self.key + ' comment'], ['secret']):
            exchange.return_value = json.dumps({'scope': 'one', 'keys': keys}).encode()
            self.assertTrue(self.call('list_ssh_keys', target='one')['isError'])

    def test_config_and_transport(self):
        for hostname in ('-oProxyCommand=id', 'user@lab.local', 'lab.local;id', {}):
            with self.assertRaises(ValueError):
                server.hosts({'a': hostname})
        for code, message in [('print("x"*70000)', 'limit'), ('import time; time.sleep(3)', 'timeout'),
                              ('print("secret"); exit(1)', 'exit')]:
            with self.assertRaisesRegex(server.Failure, message):
                server.exchange([sys.executable, '-c', code], b'{}\n', 0.5)

class Transport(unittest.TestCase):
    def setUp(self):
        self.http = server.Endpoint('lo0', 0, None, {'lab': 'lab.local'}, b'test')
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)

    def request(self, status, body=b'{}', method='POST', path='/mcp', **headers):
        client = http.client.HTTPConnection(self.http.loopback, self.http.server_port, timeout=2)
        self.addCleanup(client.close)
        defaults = {'Host': 'lab.local:8443', 'Authorization': 'Bearer test',
                    'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'}
        client.request(method, path, body, defaults | headers)
        response = client.getresponse()
        self.assertEqual(response.status, status)
        return response.read()

    def test_address_changes_on_one_listener(self):
        self.request(405, method='GET')
        with patch('fcntl.ioctl', side_effect=OSError('no address')):
            with self.assertRaises(ConnectionError):
                self.request(405, method='GET')
        changed = bytes(20) + socket.inet_aton('192.0.2.42') + bytes(8)
        with patch('fcntl.ioctl', return_value=changed):
            with self.assertRaises(ConnectionError):
                self.request(405, method='GET')
        self.request(405, method='GET')

    def test_tailnet_admin(self):
        authority = 'lab.tail123.ts.net:8443'
        remote = server.TailnetEndpoint('lo0', 0, None, {'lab': 'lab.tail123.ts.net'}, b'admin')
        threading.Thread(target=remote.serve_forever, daemon=True).start()
        self.addCleanup(remote.server_close)
        self.addCleanup(remote.shutdown)
        self.assertEqual(remote.server_address[0], '::1')
        self.request(403, Host=authority)
        self.http = remote
        self.request(403, b'', Authorization='Bearer admin')
        self.request(401, b'', Host=authority)
        self.request(403, b'', Host=authority, Origin='https://lab.local:8443', Authorization='Bearer admin')
        data = self.request(200, b'{"jsonrpc":"2.0","method":"tools/list","id":5}',
                            Host=authority, Origin='https://' + authority, Authorization='Bearer admin')
        self.assertEqual(set(server.TOOLS), {row['name'] for row in json.loads(data)['result']['tools']})

    def test_boundary(self):
        self.request(401, Authorization='Bearer wrong')
        self.request(403, Origin='null')
        self.request(403, Host='other.local:8443')
        self.request(400, **{'MCP-Protocol-Version': 'bad'})
        self.request(413, body=b'x'*65537)
        self.request(405, method='GET')
        self.assertEqual(self.request(404, method='GET', path='/'), b'')

    def test_messages(self):
        self.assertEqual(json.loads(self.request(200, b'{'))['error']['code'], -32700)
        init = {'jsonrpc': '2.0', 'method': 'initialize', 'id': 4,
                'params': {'protocolVersion': '2025-06-18'}}
        self.assertEqual(json.loads(self.request(200, json.dumps(init)))['result']['protocolVersion'], '2025-06-18')
        self.assertEqual(self.request(202, b'{"jsonrpc":"2.0","method":"notifications/initialized"}'), b'')
        tools = self.request(200, b'{"jsonrpc":"2.0","method":"tools/list","id":5}')
        entries = {tool['name']: tool for tool in json.loads(tools)['result']['tools']}
        self.assertEqual(set(entries), {'list_hosts', 'list_blueprints', 'list_vms', 'create_vm',
                                        'start_vm', 'stop_vm', 'delete_vm', 'authorize_ssh_key',
                                        'revoke_ssh_key', 'list_ssh_keys'})
        for tool in ('authorize_ssh_key', 'revoke_ssh_key', 'list_ssh_keys'):
            schema = entries[tool]['inputSchema']
            keys = ['host', 'target'] if tool == 'list_ssh_keys' else ['host', 'target', 'public_key']
            self.assertEqual(schema['required'], keys)
            self.assertFalse(schema['additionalProperties'])
            pattern = schema['properties']['target']['pattern']
            for value in ('*', 'vm-1', 'one'):
                self.assertTrue(re.fullmatch(pattern, value))
            for value in ('', '**', 'one*', 'vm 2'):
                self.assertFalse(re.fullmatch(pattern, value))


if __name__ == '__main__':
    unittest.main()
