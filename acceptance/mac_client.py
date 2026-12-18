"""Verify the public Host certificate before manual trust and optional Codex registration."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from swarm_config import load

TOKEN_ENV = 'SWARM_HEART_MCP_TOKEN'


def verify_certificate(path, fingerprint):
    hostname = load().lan_hostname
    pem = path.read_text('ascii').strip()
    if not re.fullmatch(r'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----', pem):
        raise ValueError('仅接受单张公开 PEM 证书')
    der = ssl.PEM_cert_to_DER_cert(pem)
    if hashlib.sha256(der).hexdigest() != fingerprint.replace(':', '').lower():
        raise ValueError('证书与独立 SHA-256 指纹不符')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.hostname_checks_common_name = False
    context.load_verify_locations(cadata=der)
    with socket.create_connection((hostname, 8443), timeout=10) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as peer:
            if peer.getpeercert(binary_form=True) != der:
                raise ValueError('在线证书与本地证书不符')
            if ('DNS', hostname) not in peer.getpeercert()['subjectAltName']:
                raise ValueError(f'Missing DNS SAN for {hostname}')


def codex_mcp(*args):
    env = os.environ.copy()
    env.pop(TOKEN_ENV, None)
    env.pop('SWARM_HEART_TAILNET_TOKEN', None)
    return subprocess.run(['codex', 'mcp', *args], check=True, capture_output=True,
                          timeout=20, env=env).stdout


def registered(site, *, lan_only=False):
    allowed = {site.lan_hostname: TOKEN_ENV}
    if site.tailnet_admin and not lan_only:
        allowed[site.tailnet_hostname] = 'SWARM_HEART_TAILNET_TOKEN'
    servers = json.loads(codex_mcp('list', '--json'))
    if not isinstance(servers, list):
        raise RuntimeError('Cannot verify Codex registration')
    for server in servers:
        if server['name'] == 'swarm-heart':
            transport = server['transport']
            for hostname, token in allowed.items():
                if (server['enabled'] and transport['type'] == 'streamable_http'
                        and transport['url'] == f'https://{hostname}:8443/mcp'
                        and transport.get('bearer_token_env_var') == token):
                    return hostname
            raise RuntimeError('Unexpected or disabled swarm-heart registration')
    return None


def register():
    site = load()
    if registered(site, lan_only=True):
        print('Matching swarm-heart registration already exists')
        return
    codex_mcp('add', 'swarm-heart', '--url', f'https://{site.lan_hostname}:8443/mcp',
              '--bearer-token-env-var', TOKEN_ENV)
    if not registered(site, lan_only=True):
        raise RuntimeError('Missing swarm-heart registration')
    print('Registered swarm-heart with a token environment variable')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('pem', type=Path)
    parser.add_argument('--sha256', required=True, help='独立可信渠道确认的证书 SHA-256')
    parser.add_argument('--register', action='store_true', help='手动信任后显式注册到 Codex')
    args = parser.parse_args()
    try:
        verify_certificate(args.pem, args.sha256)
        print('SHA-256、DNS SAN、TLS 和在线证书一致。请在“钥匙串访问”手动确认该证书的 SSL 信任。')
        if args.register:
            register()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f'接入失败：{error}\n')
