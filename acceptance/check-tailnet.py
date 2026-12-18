"""Verify the userspace client's access to Host ports."""
import argparse
import concurrent.futures
from pathlib import Path
import select
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from swarm_config import load

parser = argparse.ArgumentParser()
parser.add_argument('--private-port', type=int, action='append', default=[])
args = parser.parse_args()
site = load()
if not site.tailnet_hostname:
    parser.error('Set tailnet_hostname in config.json')
cli = ['/opt/homebrew/bin/tailscale', '--socket=' + str(Path.home() / '.swarm-heart/tailscale/control.sock')]


def check_closed(port):
    with subprocess.Popen([*cli, 'nc', site.tailnet_hostname, str(port)], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as peer:
        try:
            rc = peer.wait(timeout=8)
        except subprocess.TimeoutExpired:
            peer.kill()
            raise RuntimeError(f'TCP {port} did not refuse the connection')
        if not rc or peer.stdout.read() or b'connection was refused' not in peer.stderr.read().lower():
            raise RuntimeError(f'Cannot confirm refusal of TCP {port}')
        print(f'TCP {port} refused')


def check_host_ssh():
    with subprocess.Popen([*cli, 'nc', site.tailnet_hostname, '22'], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as peer:
        try:
            if not select.select([peer.stdout], [], [], 8)[0]:
                raise RuntimeError('Host SSH timed out')
            data = peer.stdout.read(255)
            if not data.startswith(b'SSH-2.0-'):
                raise RuntimeError('Missing Host SSH banner')
            print('Host SSH reachable')
        finally:
            peer.kill()


check_host_ssh()
with concurrent.futures.ThreadPoolExecutor(4) as workers:
    ports = [8444, *args.private_port]
    if not site.tailnet_admin:
        ports.append(8443)
    list(workers.map(check_closed, ports))
