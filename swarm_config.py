"""Read the private deployment profile and render LaunchAgent templates."""
import argparse
from dataclasses import dataclass, fields
import json
from pathlib import Path
import plistlib
import re
import sys
from typing import Optional

ROOT = Path(__file__).resolve().parent
CONFIG = ROOT / 'config.json'
SLUG = r'[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?'
LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'


@dataclass(frozen=True)
class Deployment:
    host_id: str
    host_home: str
    lan_hostname: str
    lan_interface: str
    client_name: str
    tailnet_hostname: Optional[str]
    tailnet_admin: bool
    vm_name: str
    image: dict

    def __post_init__(self):
        patterns = {
            'host_id': SLUG, 'host_home': r'/Users/[a-zA-Z0-9_][a-zA-Z0-9_.-]*',
            'lan_hostname': LABEL + r'[.]local', 'lan_interface': r'[A-Za-z0-9_.-]{1,15}',
            'client_name': LABEL, 'vm_name': SLUG,
        }
        if self.tailnet_hostname is not None or self.tailnet_admin:
            patterns['tailnet_hostname'] = rf'{LABEL}[.]{LABEL}[.]ts[.]net'
        for key, pattern in patterns.items():
            value = getattr(self, key)
            if not isinstance(value, str) or not re.fullmatch(pattern, value):
                raise ValueError(f'Invalid {key} in config.json')
        if type(self.tailnet_admin) is not bool:
            raise ValueError('Expected a boolean tailnet_admin')
        if not isinstance(self.image, dict) or not all(
                type(self.image.get(k)) is int and self.image[k] > 0
                for k in ('cpus', 'memory_gib', 'disk_gib')):
            raise ValueError('Expected positive integer image sizes')

    def plist(self, service):
        template = {'host': 'host.plist', 'mcp': 'org.swarm-heart.mcp.plist'}[service]
        source = (ROOT / 'deploy' / template).read_text()
        job = plistlib.loads(source.replace('/Users/ACCOUNT', self.host_home).encode())
        if service == 'host':
            env = job['EnvironmentVariables']
            env['SWARM_SSH_INTERFACE'] = self.lan_interface
            if self.tailnet_admin:
                env['SWARM_TAILSCALE_ADMIN'] = '1'
        return plistlib.dumps(job, sort_keys=False)

    def check_image(self, metadata):
        expected = {
            'cpuCount': self.image['cpus'],
            'memorySize': self.image['memory_gib'] << 30,
            'diskSize': self.image['disk_gib'] << 30,
        }
        if not isinstance(metadata, dict):
            raise ValueError('Expected Lume image metadata')
        mismatches = [k for k, v in expected.items()
                      if type(metadata.get(k)) is not int or metadata[k] != v]
        if mismatches:
            raise ValueError('Unexpected image settings: ' + ', '.join(mismatches))


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('Duplicate configuration key')
    return result


def load():
    if not CONFIG.is_file():
        raise ValueError(f'Missing {CONFIG}. Copy config.example.json and set the deployment values.')
    values = json.loads(CONFIG.read_text(), object_pairs_hook=unique)
    if not isinstance(values, dict) or set(values) != {f.name for f in fields(Deployment)}:
        raise ValueError('Unexpected or missing fields in config.json. See config.example.json.')
    return Deployment(**values)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('get').add_argument('field', choices=[f.name for f in fields(Deployment)])
    commands.add_parser('plist').add_argument('service', choices=['host', 'mcp'])
    commands.add_parser('check-image', help='Compare the sealed Lume image with the profile')
    args = parser.parse_args()
    try:
        config = load()
        if args.command == 'plist':
            sys.stdout.buffer.write(config.plist(args.service))
        elif args.command == 'check-image':
            metadata = Path(config.host_home) / '.lume/base-image/config.json'
            config.check_image(json.loads(metadata.read_text(), object_pairs_hook=unique))
            print('Image CPU, memory and disk match config.json')
        else:
            value = getattr(config, args.field)
            if value is None:
                parser.error(f'Configure {args.field} first')
            print(value if isinstance(value, str) else json.dumps(value, indent=2))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
