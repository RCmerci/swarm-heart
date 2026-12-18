"""Exercise the CLI with a temporary stand-in for the Lume volume."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SOURCE = Path(__file__).parent / 'skills/secrets-inspect/secrets-inspect'
MOUNT = '/Volumes/My Shared Files/swarm-secrets'
MARKER = 'private-fixture-value'


class SecretsInspect(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.share = self.root / 'shared files'
        self.share.mkdir()
        self.command = self.root / 'secrets-inspect'
        self.command.write_text(SOURCE.read_text().replace(MOUNT, str(self.share)))
        self.invoked = self.root / 'started'

    def put(self, name, value=MARKER, description='Fixture', generation=1):
        path = self.share / f'{name}.{generation:020d}.json'
        path.write_text(json.dumps(dict(name=name, description=description, value=value)))
        return path

    def invoke(self, *args, expected=0):
        result = subprocess.run(
            [sys.executable, '-I', self.command, *args], input='some input', timeout=5,
            text=True, capture_output=True, env={'PATH': os.defpath, 'KEEP': 'yes', 'TOKEN': 'old'})
        self.assertNotIn(MARKER, result.stdout + result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        self.assertEqual(result.returncode, expected, result.stderr)
        return result.stdout

    def reject(self, *args):
        self.assertEqual(self.invoke(*args, '--', 'touch', self.invoked, expected=1), '')
        self.assertFalse(self.invoked.exists())

    def test_environment_and_argv(self):
        self.put('TOKEN')
        self.put('OTHER', 'α\n\"$x=')
        self.put('UNREQUESTED')
        code = """
import os, sys
assert os.environ['TOKEN'] == 'private-' + 'fixture-value'
assert os.environ['OTHER'] == 'α\\n"$x='
assert os.environ['KEEP'] == 'yes'
assert 'UNREQUESTED' not in os.environ
assert sys.argv[1:] == ['a b', '--', '$(exit 1)', '']
assert sys.stdin.read() == 'some input'
print('received')
sys.exit(42)
"""
        output = self.invoke('TOKEN', 'OTHER', '--', sys.executable, '-c', code,
                             'a b', '--', '$(exit 1)', '', expected=42)
        self.assertEqual(output, 'received\n')

    def test_rotation_reads_only_the_newest_generation(self):
        self.put('TOKEN', 'rotated', 'Updated', generation=10)
        self.put('TOKEN', generation=9)
        self.assertEqual(json.loads(self.invoke('--list')), {'secrets': [
            {'name': 'TOKEN', 'description': 'Updated'}]})
        self.invoke('TOKEN', '--', 'sh', '-c', 'test "$TOKEN" = rotated')

    def test_metadata_and_revocation(self):
        self.assertEqual(json.loads(self.invoke('--list')), {'secrets': []})
        path = self.put('TOKEN', description='Access to service')
        self.put('API_KEY')
        self.assertEqual(json.loads(self.invoke('--list')), {'secrets': [
            {'name': 'API_KEY', 'description': 'Fixture'},
            {'name': 'TOKEN', 'description': 'Access to service'}]})
        self.put('TOKEN', value='rotated')
        self.invoke('TOKEN', '--', 'sh', '-c', 'test "$TOKEN" = rotated')
        path.unlink()
        self.reject('API_KEY', 'TOKEN')

    def test_invalid_commands(self):
        self.put('TOKEN')
        for args in ((), ('--', 'env'), ('TOKEN',), ('TOKEN', '--'), ('TOKEN', '--', ''),
                     ('--list', 'TOKEN'), ('TOKEN', 'TOKEN', '--', 'true'),
                     ('../TOKEN', '--', 'true'), ('A' * 65, '--', 'true')):
            with self.subTest(args=args):
                self.invoke(*args, expected=2)
        self.invoke('TOKEN', '--', '/missing-test-program', expected=127)
        self.invoke('TOKEN', '--', self.command, expected=126)

    def test_reserved_names(self):
        for name in ('PATH', 'BASH_ENV', 'NODE_OPTIONS', 'LD_PRELOAD', 'DYLD_INSERT_LIBRARIES'):
            self.put(name)
            self.invoke(name, '--', 'touch', self.invoked, expected=2)
            self.assertFalse(self.invoked.exists())

    def test_invalid_records(self):
        path = self.share / 'TOKEN.00000000000000000001.json'
        for data in ('not json ' + MARKER, '[]', '["' + MARKER + '"]',
                     '{"name":"TOKEN","description":"d","value":"a","value":"b"}',
                     json.dumps(dict(name='OTHER', description='d', value=MARKER)),
                     json.dumps(dict(name='TOKEN', description=' ', value=MARKER)),
                     json.dumps(dict(name='TOKEN', description='d', value='a\x00b')),
                     json.dumps(dict(name='TOKEN', description='d', value='α' * 4097))):
            path.write_text(data)
            self.reject('TOKEN')
            self.assertEqual(self.invoke('--list', expected=1), '')

    def test_symlinks_and_nonregular_files(self):
        valid = self.put('KEY')
        link = self.share / 'TOKEN.00000000000000000001.json'
        link.symlink_to(valid)
        self.reject('TOKEN')
        link.unlink()
        os.mkfifo(link)
        self.reject('TOKEN')
        directory = self.root / 'real'
        self.share.rename(directory)
        self.share.symlink_to(directory)
        self.reject('KEY')


if __name__ == '__main__':
    unittest.main()
