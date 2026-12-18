import json
import os
import plistlib
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

INSTALL = Path(__file__).resolve().with_name('cua-local-install')
HOME = Path('Users/lume')
APP = Path('Applications/Cua Spacesd.app/Contents/MacOS/cua-spacesd')
JOB = Path('Library/LaunchAgents/com.trycua.spacesd.plist')
CONFIG = HOME / '.config/devin/mcp_config.json'
TOKEN = HOME / '.cua/spacesd/token'


class Template(unittest.TestCase):
    def setUp(self):
        self.assertTrue(INSTALL.is_file(), 'missing template installer')
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / 'Data volume'
        for path in [APP, JOB, CONFIG, HOME / 'Library/LaunchAgents/item',
                     Path('opt/cua/bin/start-spacesd.sh')]:
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        (self.root / JOB).write_bytes(plistlib.dumps({'Label': JOB.stem}))
        (self.root / CONFIG).write_text('{"mcpServers":{"other":{"command":"keep"}}}')
        app = self.root / APP
        app.write_text('''#!/bin/sh
set -eu
[ "$#" = 3 ] && [ "$*" = 'serve --listen 127.0.0.1:3211' ] || exit 4
[ "$CUA_ENV_TOKEN_FILE" = "$HOME/.cua/spacesd/token" ] || exit 5
[ -s "$CUA_ENV_TOKEN_FILE" ] || exit 6
[ -z "${CUA_ENV_TOKEN-}${CUA_ENV_PORT-}${CUA_SPACESD_TOKEN-}" ] || exit 7
touch "$HOME/started"
''')
        app.chmod(0o755)

    def invoke(self, root, login=False, success=True):
        if login:
            args = plistlib.loads((root / HOME / JOB).read_bytes())['ProgramArguments']
            args[1] = str(root / args[1].lstrip('/'))
        else:
            args = ['/usr/bin/perl', str(INSTALL), 'install']
        result = subprocess.run([*args, '--root', str(root)], capture_output=True,
                                env=dict(os.environ, CUA_ENV_TOKEN='ignored',
                                         CUA_ENV_PORT='80', CUA_SPACESD_TOKEN='ignored'))
        self.assertEqual(result.returncode == 0, success, result.returncode)
        if success:
            self.assertEqual(len(result.stdout + result.stderr), 0)

    def test_first_install_without_user_config(self):
        shutil.rmtree(self.root / HOME / '.config')
        shutil.rmtree(self.root / HOME / 'Library/LaunchAgents')
        self.invoke(self.root)
        self.assertFalse((self.root / TOKEN).exists())
        self.assertEqual((self.root / 'opt/cua/bin/cua-local-install').stat().st_mode & 0o777, 0o755)
        self.invoke(self.root, login=True)
        self.assertTrue((self.root / HOME / 'started').exists())

    def test_live_login_identity(self):
        self.invoke(self.root)
        args = plistlib.loads((self.root / HOME / JOB).read_bytes())['ProgramArguments']
        runner = self.root / args[1].lstrip('/')
        args[1] = str(runner)
        uid = os.getuid()
        dscl = self.root / 'dscl'
        identity = self.root / 'id'
        source = runner.read_text().replace('my $root = \'\';', 'my $root = $ENV{FIXTURE};')
        source = source.replace('if (!$root)', 'if (1)')
        source = source.replace('/usr/bin/dscl', str(dscl)).replace('/usr/bin/id', str(identity))
        runner.write_text(source)
        for tool in [dscl, identity]:
            tool.touch(mode=0o755)
        record = f'NFSHomeDirectory: /Users/lume\nUniqueID: {uid}'
        for account, data, status, error in [
            (uid, record, 1, 'dscl'),
            ('bad', record, 0, 'id -u'),
            (uid, 'UniqueID: 0', 0, 'UniqueID'),
            (uid, record + '\nUniqueID: 999', 0, 'UniqueID'),
            (uid, f'UniqueID: {uid}', 0, 'NFSHomeDirectory'),
            (uid, record.replace('lume', 'other'), 0, 'NFSHomeDirectory'),
            (uid + 1, record, 0, 'UID mismatch'),
            (uid + 1, record.replace(str(uid), str(uid + 1)), 0, 'home owner'),
            (uid, record, 0, None),
        ]:
            with self.subTest(error=error, data=data):
                identity.write_text(f'#!/bin/sh\n[ "$*" = "-u lume" ] || exit 2\necho {account}\n')
                dscl.write_text(f'''#!/bin/sh
[ "$*" = ". -read /Users/lume UniqueID NFSHomeDirectory" ] || exit 2
echo "{data}"
exit {status}
''')
                result = subprocess.run(args, env={'FIXTURE': str(self.root)}, cwd='/',
                                        capture_output=True, text=True, timeout=10)
                if error:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(error, result.stderr)
                    self.assertFalse((self.root / TOKEN).exists())
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertTrue((self.root / HOME / 'started').exists())

    def test_remove_legacy_launcher_and_refuse_restored_agent(self):
        legacy = self.root / 'opt/cua/bin/start-spacesd.sh'
        legacy.write_text('serve --listen 0.0.0.0:3211')
        self.invoke(self.root)
        self.assertFalse(legacy.exists())
        (self.root / JOB).touch()
        self.invoke(self.root, True, False)
        self.assertFalse((self.root / TOKEN).exists())

    def test_clone_lifecycle(self):
        for attempt in range(2):
            self.invoke(self.root)
        self.assertFalse((self.root / JOB).exists())
        job = plistlib.loads((self.root / HOME / JOB).read_bytes())
        self.assertEqual(job['LimitLoadToSessionType'], 'Aqua')
        self.assertTrue(job['RunAtLoad'] and job['KeepAlive'])
        self.assertFalse((self.root / TOKEN).exists())
        servers = json.loads((self.root / CONFIG).read_bytes())['mcpServers']
        self.assertEqual(servers['cua-local'], {'url': 'http://127.0.0.1:3211/mcp', 'disabled': True})
        secrets = set()
        for name in ['first', 'second']:
            clone = self.root.with_name(name)
            shutil.copytree(self.root, clone)
            for boot in range(2):
                self.invoke(clone, login=True)
                (clone / HOME / 'started').unlink()
                token = (clone / TOKEN).read_text()
                self.assertTrue(len(token) == 64 and all(c in '0123456789abcdef' for c in token))
                if boot:
                    self.assertTrue(token in secrets)
                secrets.add(token)
                for path in [TOKEN, CONFIG]:
                    self.assertEqual((clone / path).stat().st_mode & 0o777, 0o600)
                self.assertEqual((clone / TOKEN).parent.stat().st_mode & 0o777, 0o700)
                servers = json.loads((clone / CONFIG).read_bytes())['mcpServers']
                self.assertEqual(servers['other'], {'command': 'keep'})
                self.assertTrue(servers['cua-local'] == {'url': 'http://127.0.0.1:3211/mcp',
                                                        'headers': {'Authorization': 'Bearer ' + token}})
            self.invoke(clone, success=False)
        self.assertEqual(len(secrets), 2)

    def test_refuse_dirty_template_or_bad_config(self):
        token = self.root / TOKEN
        token.parent.mkdir(parents=True)
        token.write_text('existing')
        self.invoke(self.root, success=False)
        token.unlink()
        for data in ['{broken', '{"mcpServers":{"cua-local":{"command":"other"}}}']:
            (self.root / CONFIG).write_text(data)
            self.invoke(self.root, success=False)
            self.assertEqual((self.root / CONFIG).read_text(), data)

    def test_refuse_links_and_corrupt_tokens(self):
        self.invoke(self.root)
        token = self.root / TOKEN
        token.parent.mkdir(parents=True)
        token.symlink_to(self.root / CONFIG)
        self.invoke(self.root, True, False)
        token.unlink()
        token.write_text('bad')
        token.chmod(0o600)
        self.invoke(self.root, True, False)
        self.assertFalse((self.root / HOME / 'started').exists())


if __name__ == '__main__':
    unittest.main()
