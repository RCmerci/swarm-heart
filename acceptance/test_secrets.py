"""Run the real MCP HTTP handler and Guest command against a disposable directory."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'mcp'))
import server


class SecretsFlow(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name).resolve()
        override = patch.object(Path, 'home', return_value=home)
        override.start()
        self.addCleanup(override.stop)
        store = home / '.swarm-heart' / 'swarm-secrets'
        store.parent.mkdir(mode=0o700)
        store.mkdir(mode=0o700)
        source = ROOT / 'deploy/skills/secrets-inspect/secrets-inspect'
        self.cli = home / 'secrets-inspect'
        self.cli.write_text(source.read_text().replace('/Volumes/My Shared Files/swarm-secrets', str(store)))
        self.values = [secrets.token_hex(32) for _ in range(3)]
        self.http = server.Endpoint('lo0', 0, None, {'demo': 'demo.local'}, b'test')
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)

    def call(self, tool, **args):
        message = dict(jsonrpc='2.0', id=1, method='tools/call',
                       params=dict(name=tool, arguments=dict(host='demo', **args)))
        conn = http.client.HTTPConnection('127.0.0.1', self.http.server_port, timeout=5)
        self.addCleanup(conn.close)
        conn.request('POST', '/mcp', json.dumps(message), {
            'Host': 'demo.local:8443', 'Authorization': 'Bearer test', 'Content-Type': 'application/json'})
        response = conn.getresponse()
        self.assertEqual(response.status, 200)
        body = response.read()
        self.assertFalse(any(v.encode() in body for v in self.values))
        result = json.loads(body)['result']
        self.assertFalse(result.get('isError'))
        return json.loads(result['content'][0]['text'])

    def command(self, *args, status=0):
        result = subprocess.run([sys.executable, '-I', self.cli, *args], capture_output=True,
                                env={'PATH': os.defpath}, timeout=5, text=True)
        self.assertFalse(any(v in result.stdout + result.stderr for v in self.values))
        self.assertEqual(result.returncode, status)
        return result.stdout

    def test_injection_rotation_and_deletion(self):
        first, second, replacement = self.values
        a = dict(name='XXX_TOKEN', description='Test token')
        b = dict(name='YYY_SECRET', description='Test secret')
        for item, value in [(a, first), (b, second)]:
            self.assertEqual(self.call('set_secret', value=value, **item), {})
            self.assertEqual(self.call('get_secret', name=item['name']), item)
        self.assertEqual(self.call('list_secrets'), {'secrets': [a, b]})
        self.assertEqual(json.loads(self.command('--list')), {'secrets': [a, b]})
        probe = ['XXX_TOKEN', 'YYY_SECRET', '--', sys.executable, '-c',
                 "import hashlib,os; print(hashlib.sha256((os.environ['XXX_TOKEN'] + "
                 "os.environ['YYY_SECRET']).encode()).hexdigest())"]
        self.assertEqual(self.command(*probe).strip(), hashlib.sha256((first + second).encode()).hexdigest())
        self.assertEqual(self.call('set_secret', value=replacement, **a), {})
        self.assertEqual(self.command(*probe).strip(), hashlib.sha256((replacement + second).encode()).hexdigest())
        self.assertEqual(self.call('delete_secret', name=a['name'], confirm=a['name']), {})
        self.assertEqual(self.command(*probe, status=1), '')
        self.assertEqual(json.loads(self.command('--list')), {'secrets': [b]})


if __name__ == '__main__':
    unittest.main()
