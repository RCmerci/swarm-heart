from contextlib import redirect_stdout
from dataclasses import replace
import hashlib
import json
import io
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import mac_client as client
import codex_http
import swarm_config


class ClientTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        config = self.home / 'config.json'
        config.write_bytes((swarm_config.ROOT / 'config.example.json').read_bytes())
        profile = patch.object(swarm_config, 'CONFIG', config)
        profile.start()
        self.addCleanup(profile.stop)
        env = patch.dict(os.environ, HOME=temp.name, CODEX_HOME=temp.name,
                         SWARM_HEART_MCP_TOKEN='fake-test-value')
        env.start()
        self.addCleanup(env.stop)

    def test_failed_lookup_does_not_register(self):
        config = self.home / 'config.toml'
        config.write_text('[invalid')
        with self.assertRaises(subprocess.CalledProcessError):
            client.register()
        self.assertEqual(config.read_text(), '[invalid')

    def test_registration(self):
        config = self.home / 'config.toml'
        other = '[mcp_servers.other]\ncommand = "other"\n'
        config.write_text(other)
        client.register()
        saved = config.read_text()
        self.assertIn(other, saved)
        self.assertIn('https://lab.local:8443/mcp', saved)
        self.assertIn('SWARM_HEART_MCP_TOKEN', saved)
        self.assertNotIn('fake-test-value', saved)
        client.register()
        self.assertEqual(config.read_text(), saved)
        conflict = saved.replace('lab.local', 'other.local')
        config.write_text(conflict)
        with self.assertRaises(RuntimeError):
            client.register()
        self.assertEqual(config.read_text(), conflict)

    def test_tailnet_registration(self):
        site = replace(swarm_config.load(), tailnet_admin=True, tailnet_hostname='build.example.ts.net')
        transport = dict(type='streamable_http', url='https://build.example.ts.net:8443/mcp',
                         bearer_token_env_var='SWARM_HEART_TAILNET_TOKEN')
        entry = dict(name='swarm-heart', enabled=True, transport=transport)
        with patch.object(client, 'codex_mcp', return_value=json.dumps([entry])):
            self.assertEqual(client.registered(site), site.tailnet_hostname)
            with self.assertRaises(RuntimeError):
                client.registered(site, lan_only=True)
            with self.assertRaises(RuntimeError):
                client.registered(replace(site, tailnet_admin=False))
        transport['bearer_token_env_var'] = 'SWARM_HEART_MCP_TOKEN'
        with patch.object(client, 'codex_mcp', return_value=json.dumps([entry])):
            with self.assertRaises(RuntimeError):
                client.registered(site)

    def test_authorize_client(self):
        key = self.home / 'client.pub'
        key.write_text('-----BEGIN OPENSSH PRIVATE KEY-----')
        for path in (key, key.with_suffix('')):
            with self.assertRaises(ValueError):
                codex_http.authorize(lambda *a, **kw: self.fail('sent invalid key'), path, 'lab.local')
        subprocess.run(['ssh-keygen', '-qt', 'ed25519', '-N', '', '-f', key.with_suffix('')], check=True)
        public = ' '.join(key.read_text().split()[:2])
        fingerprint = subprocess.check_output(['ssh-keygen', '-lf', key], text=True).split()[1]
        host_key = self.home / 'host.pub'
        subprocess.run(['ssh-keygen', '-qt', 'ed25519', '-N', '', '-f', host_key.with_suffix('')], check=True)
        pin = ' '.join(host_key.read_text().split()[:2])
        reply = {'scope': '*', 'fingerprint': fingerprint, 'vms': []}

        ssh = dict(hostname='lab.local', username='lume', host_key=pin)
        vm = dict(name='one', port=2201, mode='desktop', state='ready', ssh_keys='applied', ssh=ssh)

        def call(tool, **args):
            if tool == 'list_vms':
                self.assertEqual(args, {})
                return {'vms': [dict(name='two', port=2202, mode='desktop', state='stopped'), vm]}
            self.assertEqual((tool, args), ('authorize_ssh_key', {'target': '*', 'public_key': public}))
            return reply

        with redirect_stdout(io.StringIO()) as output:
            codex_http.authorize(call, key, 'lab.local')
        self.assertIn(fingerprint, output.getvalue())
        self.assertIn('current and future', output.getvalue())
        for bad in (dict(reply, fingerprint='wrong'), dict(reply, scope='current'), dict(reply, host_ca=pin)):
            with self.assertRaises(ValueError):
                codex_http.authorize(lambda *a, **kw: bad, key, 'lab.local')
        reply['vms'] = [dict(name='two', status='pending'), dict(name='one', status='applied')]
        for invalid in (dict(hostname='other.local'), dict(username='root'), dict(host_key=pin + ' comment'),
                        dict(host_key=''), dict(command='ignored'), dict(tailscale_hostname='lab.local')):
            vm['ssh'] = dict(ssh, **invalid)
            with self.assertRaises(ValueError), patch('subprocess.run') as run, redirect_stdout(io.StringIO()):
                codex_http.authorize(call, key, 'lab.local')
            run.assert_not_called()
        vm['ssh'] = ssh
        with patch('subprocess.run') as run, redirect_stdout(io.StringIO()) as output:
            run.return_value.stdout = b'lume\n'
            codex_http.authorize(call, key, 'lab.local')
            args = run.call_args.args[0]
            self.assertEqual(args[-3:], ['lume@lab.local', '/usr/bin/id', '-un'])
            self.assertIn('-oBatchMode=yes', args)
            self.assertIn('-oKnownHostsCommand=/bin/echo swarm-one ' + pin, args)
            self.assertEqual(args[args.index('-p') + 1], '2201')
            self.assertFalse(any(arg.startswith('-oProxyCommand=') for arg in args))
            self.assertIn(str(key.with_suffix('')), args)
            self.assertIn('-oStrictHostKeyChecking=yes', args)
        self.assertIn('one verified', output.getvalue())
        self.assertIn('two pending', output.getvalue())
        self.assertNotIn('BatchMode', output.getvalue())
        ssh['hostname'] = 'lab.example.ts.net'
        with patch('subprocess.run') as run, patch.object(Path, 'is_socket', return_value=True), redirect_stdout(io.StringIO()):
            run.return_value.stdout = b'lume\n'
            codex_http.authorize(call, key, 'lab.example.ts.net')
            args = run.call_args.args[0]
            self.assertIn('-oProxyCommand=/opt/homebrew/bin/tailscale --socket=' +
                          str(self.home / '.swarm-heart/tailscale/control.sock') + ' nc %h %p', args)
            self.assertIn('-oKnownHostsCommand=/bin/echo swarm-one ' + pin, args)
        ssh['hostname'] = 'lab.local'
        key.with_suffix('').rename(self.home / 'agent-only')
        reply['vms'][0]['status'] = 'policy_required'
        with patch('subprocess.run') as run, redirect_stdout(io.StringIO()) as output:
            run.side_effect = subprocess.CalledProcessError(255, 'ssh')
            with self.assertRaisesRegex(RuntimeError, 'unverified for two, one$'):
                codex_http.authorize(call, key, 'lab.local')
        self.assertIn(str(key), run.call_args.args[0])
        self.assertIn('two policy_required', output.getvalue())
        self.assertIn('one unverified', output.getvalue())
        self.assertIn('-p 2201', output.getvalue())
        self.assertNotIn('-p 2202', output.getvalue())

    def test_unavailable_ssh(self):
        vm = dict(name='one', port=2201, mode='shared-desktop', state='ready', ssh_keys='failed')

        def call(tool):
            self.assertEqual(tool, 'list_vms')
            return {'vms': [vm]}

        with patch('subprocess.run') as run:
            self.assertFalse(codex_http.check_login(codex_http.inventory(call, 'lab.local')['one']))
            vm['ssh'] = {}
            with self.assertRaises(ValueError):
                codex_http.inventory(call, 'lab.local')
            del vm['ssh']
            vm['ssh_keys'] = 'applied'
            self.assertFalse(codex_http.check_login(codex_http.inventory(call, 'lab.example.ts.net')['one']))
            with self.assertRaises(ValueError):
                codex_http.inventory(call, 'lab.local')
            run.assert_not_called()

    def test_preflight(self):
        pem = self.home / 'public.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', os.devnull, '-out', str(pem), '-subj', '/CN=test'],
                       check=True, stderr=subprocess.DEVNULL)
        der = ssl.PEM_cert_to_DER_cert(pem.read_text())
        pin = hashlib.sha256(der).hexdigest()
        with patch('socket.create_connection') as connect, patch.object(ssl.SSLContext, 'wrap_socket') as wrap:
            with self.assertRaises(ValueError):
                client.verify_certificate(pem, '0' * 64)
            connect.assert_not_called()
            peer = wrap.return_value.__enter__.return_value
            peer.getpeercert.side_effect = lambda binary_form=False: der if binary_form else {
                'subjectAltName': [('DNS', 'other.local')]}
            with self.assertRaises(ValueError):
                client.verify_certificate(pem, pin)
            peer.getpeercert.side_effect = lambda binary_form=False: b'other' if binary_form else {
                'subjectAltName': [('DNS', 'lab.local')]}
            with self.assertRaises(ValueError):
                client.verify_certificate(pem, pin)


if __name__ == '__main__':
    unittest.main()
