import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
import re
import http.client
import socket
import threading
import sys
import tempfile
import unittest
from unittest.mock import patch

import server


class Tools(unittest.TestCase):
    key = 'ssh-ed25519 ' + base64.b64encode(b'\0\0\0\x0bssh-ed25519\0\0\0 ' + bytes(range(32))).decode()
    fingerprint = 'SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA'
    host_key = key[:-1] + 'A'

    def setUp(self):
        self.hosts = server.hosts({'lab': 'lab.local'})

    def call(self, tool, **args):
        return server.handle(self.hosts, {'jsonrpc': '2.0', 'id': 7, 'method': 'tools/call',
            'params': {'name': tool, 'arguments': {'host': 'lab', **args}}})['result']

    @patch('server.rpc', return_value={'port': 2201})
    def test_mutations(self, rpc):
        for tool, args in [('start_vm', {'name': 'a;id'}), ('stop_vm', {'name': 'base-image'}),
                           ('create_vm', {'name': 'a', 'blueprint': None}), ('list_vms', {'ssh': '-v'}),
                           ('list_vms', {'host': 'other'}), ('delete_vm', {'name': 'a'}),
                           ('delete_vm', {'name': 'a', 'confirm': True}), ('shell', {}), ('attach_vm', {'name': 'demo'})]:
            self.assertTrue(self.call(tool, **args)['isError'])
        rpc.assert_not_called()
        self.assertFalse(self.call('create_vm', name='demo')['isError'])
        self.assertEqual(rpc.call_args.args[1], {'op': 'create', 'name': 'demo', 'blueprint': 'desktop'})
        rpc.return_value = {}
        self.assertFalse(self.call('delete_vm', name='demo', confirm='demo')['isError'])
        self.assertEqual(rpc.call_args.args[1], {'op': 'delete', 'name': 'demo'})

    @patch('server.exchange')
    def test_reset_vm(self, exchange):
        for args in ({'name': 'one'}, {'name': 'one', 'confirm': 'two'},
                     {'name': 'base-image', 'confirm': 'base-image'},
                     {'name': 'one', 'confirm': 'one', 'blueprint': 'desktop'}):
            self.assertTrue(self.call('reset_vm', **args)['isError'])
        exchange.assert_not_called()
        exchange.return_value = b'{"ok": true, "port": 2201}'
        reply = self.call('reset_vm', name='one', confirm='one')
        self.assertFalse(reply['isError'], reply)
        self.assertEqual(json.loads(reply['content'][0]['text']), {'port': 2201})
        self.assertEqual(json.loads(exchange.call_args.args[1]), {'op': 'reset', 'name': 'one'})
        exchange.return_value = b'{"ok": true}'
        self.assertTrue(self.call('reset_vm', name='one', confirm='one')['isError'])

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
                    if tool == 'list_vms':
                        self.assertEqual(output, {'vms': [dict(name='demo', mode='auto', state='stopped', port=port)]})
                    else:
                        self.assertEqual(output, {'port': port})
                else:
                    self.assertTrue(result['isError'], (tool, reply))
        exchange.return_value = b'{"ok": true}'
        result = self.call('delete_vm', name='demo', confirm='demo')
        self.assertEqual(json.loads(result['content'][0]['text']), {})
        for bad in ({}, {'ok': 1}, {'ok': False}, {'ok': True, 'port': 2201}):
            exchange.return_value = json.dumps(bad).encode()
            self.assertTrue(self.call('delete_vm', name='demo', confirm='demo')['isError'])
        exchange.return_value = b'{"ok":true,"port":2201,"extra":"unexpected"}'
        self.assertTrue(self.call('start_vm', name='demo')['isError'])

    @patch('server.exchange')
    def test_authorize_ssh_key(self, exchange):
        key, fingerprint = self.key, self.fingerprint
        reply = {'scope': '*', 'vms': [
            {'name': 'one', 'port': 2201, 'status': 'applied', 'ip': '192.0.2.2',
             'alias': 'sh-vm-one-' + 'a' * 32 + '.swarm', 'host_key': self.host_key},
            {'name': 'two', 'port': 2202, 'status': 'pending'}, {'name': 'three', 'port': 2203, 'status': 'failed'},
            {'name': 'four', 'port': 2204, 'status': 'policy_required'}]}
        exchange.return_value = json.dumps(reply).encode()
        result = self.call('authorize_ssh_key', target='*', public_key=key + ' user@mac\n')
        self.assertFalse(result['isError'], result)
        output = json.loads(result['content'][0]['text'])
        self.assertEqual(output, {'scope': '*', 'fingerprint': fingerprint, 'vms': [
            {'name': 'one', 'status': 'applied'}, {'name': 'two', 'status': 'pending'},
            {'name': 'three', 'status': 'failed'}, {'name': 'four', 'status': 'policy_required'}]})
        self.assertEqual(json.loads(exchange.call_args_list[0].args[1]), {'op': 'authorize', 'target': '*', 'public_key': key})
        empty = dict(reply, vms=[])
        exchange.return_value = json.dumps(empty).encode()
        output = self.call('authorize_ssh_key', target='*', public_key=key)
        self.assertEqual(json.loads(output['content'][0]['text']), dict(empty, fingerprint=fingerprint))
        exchange.return_value = json.dumps({'vms': []}).encode()
        self.assertTrue(self.call('authorize_ssh_key', target='*', public_key=key)['isError'])
        for bad in (dict(reply, scope='current'), dict(reply, host_ca=key), {'ok': True},
                    {'vms': [{'name': 'one', 'status': 'applied'}]},
                    {'vms': [reply['vms'][0], dict(reply['vms'][1], port=2201)]},
                    {'vms': [reply['vms'][0], dict(reply['vms'][1], name='one')]},
                    {'vms': [dict(reply['vms'][1], extra='secret')]},
                    {'vms': [dict(reply['vms'][1], port='2201')]},
                    {'vms': [dict(reply['vms'][0], port=22)]},
                    {'vms': [{'name': 'one', 'status': 'pending'}]},
                    {'vms': [dict(reply['vms'][0], alias='bad;id')]}):
            exchange.return_value = json.dumps({'scope': '*', **bad}).encode()
            self.assertTrue(self.call('authorize_ssh_key', target='*', public_key=key)['isError'])

    @patch('server.tailscale_endpoints', new=lambda: {})
    @patch('server.exchange')
    def test_reject_invalid_host_keys(self, exchange):
        vm = dict(name='one', port=2201, ip='192.0.2.2', alias='sh-vm-one-' + 'a' * 32 + '.swarm')
        bad_keys = [None, [], self.key[:-1], self.key + ' comment', self.key + '\n',
                    self.key.replace(' ', '  '), self.key + ';id', self.key.replace('ssh-ed25519', 'ssh-rsa')]
        for fields in [{}, {'host_ca': self.key}, *({'host_key': key} for key in bad_keys)]:
            with self.subTest(fields=fields):
                listed = dict(vm, **fields, mode='shared-desktop', state='ready', ssh_keys='failed')
                exchange.return_value = json.dumps({'vms': [listed]}).encode()
                self.assertTrue(self.call('list_vms')['isError'])
                grant = dict(vm, **fields, status='applied')
                exchange.return_value = json.dumps({'scope': '*', 'vms': [grant]}).encode()
                for tool in ('authorize_ssh_key', 'revoke_ssh_key'):
                    self.assertTrue(self.call(tool, target='*', public_key=self.key)['isError'])

    @patch('server.tailscale_endpoints', new=lambda: {})
    @patch('server.exchange')
    def test_vm_connections(self, exchange):
        vms = [dict(name=name, port=2201 + index, ip='192.0.2.2', mode='desktop', state='ready',
                    alias='sh-vm-' + name + '-' + 'a' * 32 + '.swarm', host_key=key, ssh_keys='applied')
               for index, (name, key) in enumerate([('one', self.host_key), ('two', self.key)])]
        exchange.return_value = json.dumps({'vms': vms}).encode()
        reply = self.call('list_vms')
        self.assertEqual(json.loads(reply['content'][0]['text']), {'vms': [
            dict(name='one', port=2201, mode='desktop', state='ready', ssh_keys='applied',
                 ssh=dict(hostname='lab.local', username='lume', host_key=self.host_key)),
            dict(name='two', port=2202, mode='desktop', state='ready', ssh_keys='applied',
                 ssh=dict(hostname='lab.local', username='lume', host_key=self.key))]})
        exchange.return_value = json.dumps({'vms': vms, 'host_ca': self.key}).encode()
        self.assertTrue(self.call('list_vms')['isError'])
        for invalid in [dict(alias='bad;id'), dict(host_ca=self.key), dict(ssh_keys='unknown'),
                        dict(state='stopped'), dict(port=22), dict(ip='bad')]:
            exchange.return_value = json.dumps({'vms': [dict(vms[0], **invalid)]}).encode()
            self.assertTrue(self.call('list_vms')['isError'])

    @patch('server.exchange')
    @patch('server.subprocess.check_output')
    def test_tailscale_endpoint_requires_live_forward(self, cli, exchange):
        vm = dict(name='one', port=2201, ip='192.0.2.2', mode='shared-desktop', state='ready',
                  alias='sh-vm-one-' + 'a' * 32 + '.swarm', host_key=self.host_key, ssh_keys='applied')
        remote = 'lab.tail123.ts.net'
        lan_ssh = dict(hostname='lab.local', username='lume', host_key=self.host_key)
        def listed(dest='127.0.0.1:2201', host='lab.local'):
            self.hosts = server.hosts({'lab': host})
            exchange.return_value = json.dumps({'vms': [vm]}).encode()
            status = {'BackendState': 'Running', 'Self': {'DNSName': remote + '.'}}
            serve = {'Foreground': {'session': {'TCP': {'2201': {'TCPForward': dest}}}}}
            cli.side_effect = [json.dumps(status).encode(), json.dumps(serve).encode()] if dest else FileNotFoundError()
            return json.loads(self.call('list_vms')['content'][0]['text'])['vms'][0]

        self.assertEqual(listed()['ssh'], dict(lan_ssh, tailscale_hostname=remote))
        self.assertEqual(listed('127.0.0.1:22')['ssh'], lan_ssh)
        self.assertEqual(listed(None)['ssh'], lan_ssh)
        for state in ('failed', 'policy_required', 'unconfigured'):
            vm['ssh_keys'] = state
            self.assertEqual(listed(), dict(name='one', port=2201, mode='shared-desktop', state='ready', ssh_keys=state))
        vm['ssh_keys'] = 'applied'
        self.assertEqual(listed(host=remote)['ssh'], dict(lan_ssh, hostname=remote))
        self.assertNotIn('ssh', listed(None, host=remote))
        self.assertNotIn('ssh', listed(host='other.tail123.ts.net'))
        vm['mode'] = 'desktop'
        self.assertEqual(listed()['ssh'], dict(lan_ssh, tailscale_hostname=remote))
        self.assertEqual(listed(host=remote)['ssh'], dict(lan_ssh, hostname=remote))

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
                   'alias': 'sh-vm-one-' + 'a' * 32 + '.swarm', 'host_key': self.host_key}
        pending = {'name': 'two', 'port': 2202, 'status': 'pending'}
        reply = {'scope': 'one', 'vms': [applied]}
        for op in ('authorize', 'revoke'):
            tool = op + '_ssh_key'
            exchange.return_value = json.dumps(reply).encode()
            result = self.call(tool, target='one', public_key=self.key + ' colleague@mac\n')
            self.assertFalse(result['isError'], result)
            self.assertEqual(json.loads(exchange.call_args.args[1]),
                             {'op': op, 'target': 'one', 'public_key': self.key})
            output = json.loads(result['content'][0]['text'])
            self.assertEqual(output, {'scope': 'one', 'fingerprint': self.fingerprint,
                                      'vms': [{'name': 'one', 'status': 'applied'}]})
            fleet = dict(reply, scope='*', vms=[applied, pending])
            exchange.return_value = json.dumps(fleet).encode()
            result = self.call(tool, target='*', public_key=self.key)
            self.assertFalse(result['isError'], result)
            self.assertEqual(json.loads(exchange.call_args.args[1]),
                             {'op': op, 'target': '*', 'public_key': self.key})
            self.assertEqual(json.loads(result['content'][0]['text']), {
                'scope': '*', 'fingerprint': self.fingerprint,
                'vms': [{'name': 'one', 'status': 'applied'}, {'name': 'two', 'status': 'pending'}]})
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
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        patch_home = patch.object(Path, 'home', return_value=home)
        patch_home.start()
        self.addCleanup(patch_home.stop)
        self.root = home / '.swarm-heart'
        self.root.mkdir(mode=0o700)
        self.store = self.root / 'swarm-secrets'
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

    def secret(self, tool, *, failed=False, headers=None, **args):
        msg = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
               'params': {'name': tool, 'arguments': {'host': 'lab', **args}}}
        body = self.request(200, json.dumps(msg).encode(), **(headers or {}))
        self.assertNotIn(b'private-fixture', body)
        result = json.loads(body)['result']
        self.assertEqual(result['isError'], failed)
        if not failed:
            return json.loads(result['content'][0]['text'])

    def test_secret_lifecycle(self):
        meta = dict(name='CI_TOKEN', description='Repository access')
        record = dict(meta, value='private-fixture\n$spaces "🚀"')
        with redirect_stderr(io.StringIO()) as log:
            self.assertEqual(self.secret('list_secrets'), {'secrets': []})
            self.assertEqual(self.secret('set_secret', **record), {})
            file, = self.store.iterdir()
            self.assertEqual(json.loads(file.read_text()), record)
            self.assertEqual(self.store.stat().st_mode & 0o777, 0o700)
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
            with file.open() as old:
                self.secret('set_secret', **dict(record, value='private-fixture-2'))
                self.assertEqual(json.load(old), record)
            self.assertFalse(file.exists())
            file, = self.store.iterdir()
            self.assertEqual(json.loads(file.read_text())['value'], 'private-fixture-2')
            self.assertEqual(self.secret('get_secret', name='CI_TOKEN'), meta)
            other = dict(name='A', description='CI')
            self.secret('set_secret', **other, value='private-fixture-3')
            self.assertEqual(self.secret('list_secrets'), {'secrets': [other, meta]})
            self.secret('delete_secret', name='CI_TOKEN', failed=True)
            self.secret('delete_secret', name='CI_TOKEN', confirm='A', failed=True)
            self.assertTrue(file.exists())
            self.assertEqual(self.secret('delete_secret', name='CI_TOKEN', confirm='CI_TOKEN'), {})
            self.assertFalse(file.exists())
            self.secret('get_secret', name='CI_TOKEN', failed=True)
            self.assertEqual(self.secret('list_secrets'), {'secrets': [other]})
        self.assertNotIn('private-fixture', log.getvalue())

    def test_secret_validation(self):
        record = dict(name='TOKEN', description='test', value='private-fixture')
        body = dict(jsonrpc='2.0', id=9, method='tools/call',
                    params=dict(name='set_secret', arguments=dict(record, host='lab')))
        self.request(401, json.dumps(body).encode(), Authorization='Bearer wrong')
        self.assertFalse(self.store.exists())
        for name in (None, [], '../X', 'x', '1X', 'A\n', 'X' * 65, 'DYLD_TEST', 'LD_TEST', 'PATH', 'BASH_ENV'):
            self.secret('set_secret', failed=True, **dict(record, name=name))
            self.secret('get_secret', failed=True, name=name)
            self.secret('delete_secret', failed=True, name=name, confirm=name)
        for bad in [dict(host='other'), dict(host=[]), dict(extra='unknown'),
                    dict(description=None), dict(description=' '), dict(description='a' * 257),
                    dict(description='bad\0text'), dict(value=''), dict(value=False),
                    dict(value='private-fixture\0'), dict(value='🚀' * 2049), dict(value='\ud800')]:
            self.secret('set_secret', failed=True, **dict(record, **bad))
        self.secret('set_secret', failed=True, name='TOKEN', value='private-fixture')
        self.secret('get_secret', failed=True, name='TOKEN', value='private-fixture')
        self.secret('list_secrets', failed=True, name='TOKEN')
        self.assertEqual(self.secret('list_secrets'), {'secrets': []})

    def test_secret_store_rejects_unsafe_files(self):
        record = dict(name='CI', description='read-only', value='private-fixture')
        outside = self.root / 'outside'
        outside.mkdir(mode=0o700)
        self.store.symlink_to(outside)
        self.secret('set_secret', failed=True, **record)
        self.store.unlink()
        self.store.mkdir(mode=0o700)
        path = self.store / 'CI.00000000000000000001.json'
        victim = outside / 'original'
        victim.write_text(json.dumps(record))
        victim.chmod(0o600)
        path.symlink_to(victim)
        self.secret('get_secret', name='CI', failed=True)
        self.secret('delete_secret', name='CI', confirm='CI', failed=True)
        self.secret('set_secret', failed=True, **record)
        self.assertTrue(path.is_symlink())
        self.assertEqual(list(outside.iterdir()), [victim])
        path.unlink()
        os.link(victim, path)
        self.secret('get_secret', name='CI', failed=True)
        path.unlink()
        path.write_text('private-fixture')
        path.chmod(0o600)
        self.secret('list_secrets', failed=True)
        path.write_text(json.dumps(record))
        path.chmod(0o644)
        self.secret('get_secret', name='CI', failed=True)
        path.chmod(0o600)
        self.store.chmod(0o755)
        self.secret('list_secrets', failed=True)

    def test_failed_secret_rotation_keeps_previous_value(self):
        record = dict(name='CI', description='first', value='private-fixture')
        self.secret('set_secret', **record)
        file, = self.store.iterdir()
        with patch.object(os, 'replace', side_effect=OSError('private-fixture')):
            self.secret('set_secret', **dict(record, description='next', value='other'), failed=True)
        self.assertEqual(list(self.root.iterdir()), [self.store])
        self.assertEqual(list(self.store.iterdir()), [file])
        self.assertEqual(json.loads(file.read_text()), record)

    def test_interrupted_rotation_selects_latest_and_deletes_every_generation(self):
        record = dict(name='CI', description='first', value='private-fixture')
        self.secret('set_secret', **record)
        with patch.object(os, 'unlink', side_effect=OSError()):
            self.secret('set_secret', **dict(record, description='new'), failed=True)
        self.assertEqual(len(list(self.store.iterdir())), 2)
        latest = dict(name='CI', description='new')
        self.assertEqual(self.secret('get_secret', name='CI'), latest)
        self.assertEqual(self.secret('list_secrets'), {'secrets': [latest]})
        self.secret('delete_secret', name='CI', confirm='CI')
        self.assertEqual(list(self.store.iterdir()), [])

    def test_secret_capacity(self):
        description = '🧪' * 256
        expected = [dict(name=f'TOKEN_{i:02d}', description=description) for i in range(40)]
        def put(meta):
            return self.secret('set_secret', **meta, value='private-fixture')
        with ThreadPoolExecutor(4) as workers:
            self.assertEqual(list(workers.map(put, expected)), [{}] * 40)
        self.secret('set_secret', name='EXTRA', description='full', value='private-fixture', failed=True)
        self.assertEqual(put(expected[0]), {})
        self.assertEqual(self.secret('list_secrets'), {'secrets': expected})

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
        headers = {'Host': authority, 'Authorization': 'Bearer admin'}
        meta = dict(name='TOKEN', description='test')
        self.secret('set_secret', headers=headers, **meta, value='private-fixture')
        self.assertEqual(self.secret('get_secret', headers=headers, name='TOKEN'), meta)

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
                                        'start_vm', 'stop_vm', 'reset_vm', 'delete_vm', 'authorize_ssh_key',
                                        'revoke_ssh_key', 'list_ssh_keys', 'set_secret', 'list_secrets',
                                        'get_secret', 'delete_secret'})
        secret_schema = entries['set_secret']['inputSchema']
        self.assertEqual(secret_schema['required'], ['host', 'name', 'description', 'value'])
        self.assertTrue(re.fullmatch(secret_schema['properties']['name']['pattern'], 'CI_TOKEN'))
        self.assertIn('confirm', entries['delete_secret']['inputSchema']['required'])
        self.assertEqual(entries['reset_vm']['inputSchema']['required'], ['host', 'name', 'confirm'])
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
