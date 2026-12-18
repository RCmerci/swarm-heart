"""Exercise deployment settings without using the operator's configuration."""
import json
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import swarm_config
sys.path.insert(0, str(swarm_config.ROOT / 'mcp'))
import server


class DeploymentTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'config.json'
        profile = patch.object(swarm_config, 'CONFIG', self.path)
        profile.start()
        self.addCleanup(profile.stop)
        self.data = json.loads((swarm_config.ROOT / 'config.example.json').read_text())
        self.data.update(host_id='build', host_home='/Users/automation',
                         lan_hostname='build-node.local', lan_interface='test0',
                         tailnet_hostname='build.example.ts.net')

    def load(self, **kwargs):
        self.path.write_text(json.dumps(dict(self.data, **kwargs)))
        return swarm_config.load()

    def test_missing_and_invalid(self):
        with self.assertRaisesRegex(ValueError, 'Missing'):
            swarm_config.load()
        self.path.write_text('{"host_id":"one","host_id":"two"}')
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            swarm_config.load()
        for change in [dict(host_id='-host'), dict(host_home='/Users/a/../b'),
                       dict(lan_hostname='bad.local:23'), dict(lan_interface=''),
                       dict(client_name='bad name'), dict(tailnet_admin='false'),
                       dict(tailnet_admin=True, tailnet_hostname=None),
                       dict(tailnet_hostname='lab.invalid'), dict(vm_name='bad vm'),
                       dict(image={'cpus': True, 'memory_gib': 1, 'disk_gib': 2})]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.load(**change)

    def test_plists(self):
        site = self.load()
        host = plistlib.loads(site.plist('host'))
        mcp = plistlib.loads(site.plist('mcp'))
        self.assertEqual(host['ProgramArguments'][0], '/Users/automation/.local/bin/swarm-host')
        self.assertEqual(mcp['ProgramArguments'][-1], '/Users/automation/.local/lib/swarm-mcp/mcp/server.py')
        env = host['EnvironmentVariables']
        self.assertEqual(env['SWARM_SSH_INTERFACE'], 'test0')
        self.assertNotIn('SWARM_TAILSCALE_ADMIN', env)
        admin = plistlib.loads(self.load(tailnet_admin=True).plist('host'))
        self.assertEqual(admin['EnvironmentVariables']['SWARM_TAILSCALE_ADMIN'], '1')

    def test_image(self):
        site = self.load(image={'cpus': 2, 'memory_gib': 3, 'disk_gib': 48})
        metadata = dict(cpuCount=2, memorySize=3 << 30, diskSize=48 << 30)
        site.check_image(metadata)
        for key in metadata:
            with self.assertRaisesRegex(ValueError, key):
                site.check_image(dict(metadata, **{key: 0}))

    def test_mcp_startup(self):
        for admin in (False, True):
            site = self.load(tailnet_admin=admin)
            with patch.object(Path, 'home', return_value=Path(site.host_home)), \
                    patch.object(server, 'read_token', side_effect=[b'lan', b'admin']), \
                    patch.object(server.ssl, 'SSLContext'), patch.object(server, 'Endpoint') as lan, \
                    patch.object(server, 'TailnetEndpoint') as tail, patch.object(server.threading, 'Thread'):
                server.main()
                self.assertEqual(lan.call_args.args[:2], ('test0', 8443))
                self.assertEqual(lan.call_args.args[3], {'build': 'build-node.local'})
                if admin:
                    self.assertEqual(tail.call_args.args[3], {'build': 'build.example.ts.net'})
                else:
                    tail.assert_not_called()


if __name__ == '__main__':
    unittest.main()
