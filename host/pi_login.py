"""One-time Pi enrollment over certificate-authenticated SSH."""
import json
import os
from pathlib import Path
import pty
import select
import stat
import subprocess
import sys
import tempfile
import termios
import time

PI = "/usr/local/bin/pi"
HOME = Path("/Users/lume")


def login(agent_dir, key):
    env = dict(HOME=str(HOME), PATH="/usr/local/bin:/usr/bin:/bin",
               PI_CODING_AGENT_DIR=str(agent_dir))
    master, slave = pty.openpty()
    try:
        with subprocess.Popen([PI, "auth", "login", "fireworks", "--api-key"],
                              env=env, stdin=slave, stdout=slave, stderr=slave) as proc:
            try:
                deadline = time.monotonic() + 20
                prompt = b""
                while not prompt.endswith(b"Enter Fireworks API key: "):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
                        raise TimeoutError
                    prompt += os.read(master, 1024)
                    if len(prompt) > 4096:
                        raise ValueError
                # Pi prints the prompt before switching the terminal to raw mode.
                while termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ICANON):
                    if time.monotonic() >= deadline or proc.poll() is not None:
                        raise TimeoutError
                    time.sleep(0.01)
                if os.write(master, key + b"\r") != len(key) + 1 or proc.wait(timeout=10):
                    raise RuntimeError
            finally:
                if proc.poll() is None:
                    proc.kill()
    finally:
        os.close(master)
        os.close(slave)
    auth = agent_dir / "auth.json"
    if json.loads(auth.read_bytes()) != {"fireworks": {"type": "api_key", "key": key.decode("ascii")}}:
        raise ValueError
    auth.chmod(0o600)
    subprocess.run([PI, "auth", "check", "--provider", "fireworks", "--no-refresh"],
                   env=env, check=True, timeout=10, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return auth


def config_state(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or info.st_mode & 0o022):
        raise PermissionError
    return info.st_dev, info.st_ino, info.st_ctime_ns


def enroll(length):
    os.umask(0o077)
    if Path.home() != HOME or not os.access(PI, os.X_OK):
        raise ValueError
    directory = HOME / ".pi" / "agent"
    for path in (HOME, directory.parent, directory):
        path.mkdir(mode=0o700, exist_ok=True)
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise PermissionError
    target = directory / "auth.json"
    if os.path.lexists(target):
        return "preserved"
    if not length:
        return "empty"
    if not 0 < length <= 2 * 65536 + 256 + 8:
        raise ValueError
    data = sys.stdin.buffer.read(length + 1)
    if len(data) != length:
        raise ValueError
    key, settings, mcp = json.loads(data)
    if not isinstance(settings, dict) or not isinstance(mcp["mcpServers"], dict):
        raise ValueError
    configs = {directory / "settings.json": settings, directory / "mcp.json": mcp}
    before = {path: config_state(path) for path in configs}
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        stage = Path(temp)
        source = login(stage, key.encode("ascii"))
        for path, value in configs.items():
            (stage / path.name).write_text(json.dumps(value, indent=2) + "\n")
        if any(config_state(path) != before[path] for path in configs):
            raise PermissionError
        if os.path.lexists(target):
            return "preserved"
        for path in configs:
            os.replace(stage / path.name, path)
        try:
            os.link(source, target)
        except FileExistsError:
            return "preserved"
    def update(*args, timeout):
        subprocess.run([PI, "update", *args], cwd=HOME, timeout=timeout, check=True,
                       env=dict(HOME=str(HOME), PATH="/usr/local/bin:/usr/bin:/bin",
                                PI_CODING_AGENT_DIR=str(directory), GIT_TERMINAL_PROMPT="0"),
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)

    # A pre-login refresh creates an empty auth.json and skips Fireworks.
    update("--models", timeout=30)
    if settings.get("packages"):
        update("--extensions", "--no-approve", timeout=60)
    return "installed"


print(enroll(int(sys.argv[1])))
