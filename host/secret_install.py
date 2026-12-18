"""Install the Host-managed command and shared Pi and Devin skill over SSH."""
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

HOME = Path("/Users/lume")


def prepare(path, data, mode):
    parent = HOME
    for part in path.relative_to(HOME).parent.parts:
        parent /= part
        parent.mkdir(mode=0o700, exist_ok=True)
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise PermissionError
    try:
        info = path.lstat()
    except FileNotFoundError:
        return True
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
        raise PermissionError
    return stat.S_IMODE(info.st_mode) != mode or info.st_size != len(data) or path.read_bytes() != data


def install():
    os.umask(0o077)
    if Path.home() != HOME or HOME.resolve() != HOME or HOME.stat().st_uid != os.geteuid():
        raise PermissionError
    payload = json.load(sys.stdin.buffer)
    skill, cli = payload["skill"], payload["cli"]
    lines = skill.splitlines()
    if lines[0] != "---" or not cli.startswith("#!") or "\x00" in skill + cli:
        raise ValueError
    header = lines[1:lines.index("---", 1)]
    if "name: secrets-inspect" not in header or not any(
            line.startswith("description:") and line.partition(":")[2].strip() for line in header):
        raise ValueError
    targets = [
        (HOME / ".local/bin/secrets-inspect", cli.encode(), 0o700),
        (HOME / ".agents/skills/secrets-inspect/SKILL.md", skill.encode(), 0o600),
    ]
    with tempfile.TemporaryDirectory(dir=HOME) as staging:
        pending = []
        for path, data, mode in targets:
            if prepare(path, data, mode):
                source = Path(staging) / path.name
                source.write_bytes(data)
                source.chmod(mode)
                pending.append((source, path))
        for source, path in pending:
            os.replace(source, path)


install()
print("installed")
