"""Offline Lume and SSH stand-ins. Use system OpenSSH tools to validate keys and policy."""
import fcntl
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time


def ssh(args):
    destination = args.index("lume@192.0.2.2")
    options, ops = args[:destination], args[destination + 1:]
    alias = next(a.split("=")[1] for a in options if a.startswith("-oHostKeyAlias="))
    vm = root / "store" / alias.rsplit("-", 1)[0]
    key = (vm / "host.pub").read_text().strip()
    assert options[options.index("-F") + 1] == "/dev/null"
    assert options[options.index("-i") + 1] == str(root / "state/identity")
    assert "-oStrictHostKeyChecking=yes" in options
    assert "-oClearAllForwardings=yes" in options
    assert "-oHostKeyAlgorithms=ssh-ed25519" in options
    assert "-oPubkeyAcceptedAlgorithms=ssh-ed25519" in options
    assert "-oBatchMode=yes" in options and "-oIdentityAgent=none" in options
    assert f"-oKnownHostsCommand=/bin/echo {alias} {key}" in options
    assert "-T" in options
    if (root / "ssh-down").exists():
        sys.exit(1)
    if ops == ["/usr/bin/id", "-un"]:
        print("lume")
    elif ops[:2] == ["/usr/local/bin/swarm-guest", "check-binding"]:
        mode, name = ops[2:]
        assert name == alias
        binding = root / "state" / (vm / ".swarm-id").read_text() / "binding/identity"
        assert binding.read_text() == f"{mode} {alias}\n{key}\n"
        (vm / "management-ssh").write_text(json.dumps(options))
        print("wrong" if (root / "wrong-binding").exists() else "ready")
    elif ops[:3] == ["/opt/homebrew/opt/python@3.11/bin/python3.11", "-I", "-c"]:
        assert all("fw_fixture" not in arg and "skill-fixture" not in arg for arg in args)
        home = root / "guest"
        home.mkdir(mode=0o700, exist_ok=True)
        script, = shlex.split(ops[3])
        script = script.replace("/Users/lume", str(home)).replace("/usr/local/bin/pi", str(root / "pi"))
        if len(ops) == 5:
            with (root / "pi-attempts").open("a") as log:
                log.write("probe\n" if ops[4] == "0" else "send\n")
        os.execve(sys.executable, [sys.executable, "-I", "-c", script, *ops[4:]], {"HOME": str(home)})
    elif ops[:2] == ["/usr/bin/perl", "-e"] and len(ops) == 3:
        assert "-T" in args
        home = vm / "home"
        home.mkdir(exist_ok=True, mode=0o700)
        policy = vm / "sshd_config"
        config = (root / "guest-sshd.conf").read_text()
        if (vm / "old-policy").exists():
            config = config.replace("/private/etc/ssh/swarm_management.pub .ssh/authorized_keys", "none")
        policy.write_text(config)
        script, = shlex.split(ops[2])
        script = (script.replace("/Users/lume", str(home))
                  .replace('getpwuid($>) eq "lume"', 'getpwuid($>) eq getpwuid($<)')
                  .replace('"/usr/sbin/sshd", "-G"', f'"/usr/sbin/sshd", "-G", "-f", "{policy}"'))
        os.execve("/usr/bin/perl", ["perl", "-e", script], {"HOME": str(home)})
    elif ops[:2] == ["/usr/bin/perl", "-e"]:
        assert "-T" in args
        assert not any("fixture-data" in arg for arg in args)
        with (root / "attempts").open("a") as log:
            log.write("send\n" if ops[3] != "0" else "probe\n")
        home = root / "guest"
        script, = shlex.split(ops[2])
        script = (script.replace("/Users/lume", str(home))
                  .replace('getpwuid($>) eq "lume"', 'getpwuid($>) eq getpwuid($<)')
                  .replace("/opt/homebrew/bin/devin", str(root / "devin"))
                  .replace("/opt/cua/bin/cua-local-install", str(root / "devin")))
        argv = ["perl", "-e", script, *ops[3:]]
        if ops[3] != "0" and (root / "truncate").exists():
            data = sys.stdin.buffer.read()
            sys.exit(subprocess.run(["/usr/bin/perl", *argv[1:]], env={"HOME": str(home)},
                                    input=data[:-1]).returncode)
        os.execve("/usr/bin/perl", argv, {"HOME": str(home)})
    else:
        (root / "unexpected-install").touch()
        raise AssertionError(ops)


def lume(op, name, *args):
    store = root / "store"
    path = store / name
    if op == "clone":
        clone = store / args[0]
        clone.mkdir()
        (clone / "config.json").write_text(name)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "",
                        "-f", clone / "host"], check=True)
    elif op == "get":
        active = (path / "worker").exists()
        print(json.dumps([dict(name=name, os="macOS", savedState=False, locationName=str(store),
                               status="running" if active else "stopped", ipAddress="192.0.2.2")]))
    elif op == "run":
        inherited = []
        for fd in range(3, 256):
            try:
                os.fstat(fd)
                inherited.append(fd)
            except OSError:
                pass
        with (path / "config.json").open() as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            share = Path(args[args.index("--shared-dir") + 1].removesuffix(":rw"))
            if not (share / "host.pub").exists():
                (share / "host.pub").write_text((path / "host.pub").read_text().strip() + "\n")
            info = dict(pid=os.getpid(), pgid=os.getpgrp(), parent=os.getppid(),
                        fds=inherited, args=args)
            (path / "started").write_text(json.dumps(info))
            (path / "started").replace(path / "worker")
            deadline = time.monotonic() + 120
            while (root / "alive").exists() and not (path / "exit").exists():
                if time.monotonic() >= deadline:
                    break
                time.sleep(.025)
            (path / "exit").unlink(missing_ok=True)
            (path / "worker").unlink()
    elif op == "stop":
        (path / "exit").touch()
        for _ in range(100):
            if not (path / "worker").exists():
                return
            time.sleep(.03)
        sys.exit(1)
    elif op == "delete":
        assert not (path / "worker").exists()
        shutil.rmtree(path)
    else:
        raise AssertionError(op)


tool = Path(sys.argv[0]).name
root = Path(sys.argv[0]).resolve().parent
if tool == "lume":
    lume(*sys.argv[1:])
elif tool == "tailscale":
    port = int(sys.argv[3].removeprefix("--tcp="))
    assert sys.argv[1:] == [f"--socket={root}/tail.sock", "serve", f"--tcp={port}", f"tcp://127.0.0.1:{port}"]
    pending = root / f"serve-{port}.new"
    pending.write_text(str(os.getpid()))
    pending.replace(root / f"serve-{port}")
    while (root / "alive").exists():
        time.sleep(.1)
elif tool == "ssh":
    ssh(sys.argv[1:])
elif tool == "pi":
    import tty
    auth = Path(os.environ["PI_CODING_AGENT_DIR"]) / "auth.json"
    if sys.argv[1:] == ["update", "--models"]:
        assert json.loads(auth.read_text())["fireworks"]["type"] == "api_key"
        (auth.parent / "models-store.json").write_text("{}")
    elif sys.argv[1:] == ["update", "--extensions", "--no-approve"]:
        assert os.environ["GIT_TERMINAL_PROMPT"] == "0"
        assert (auth.parent / "models-store.json").exists()
        settings = json.loads((auth.parent / "settings.json").read_text())
        (root / "installed-packages").write_text(json.dumps(settings["packages"]))
    elif sys.argv[1:] == ["auth", "login", "fireworks", "--api-key"]:
        print("Enter Fireworks API key: ", end="", flush=True)
        tty.setraw(0)
        key = b""
        while not key.endswith(b"\r"):
            key += os.read(0, 256)
        auth.write_text(json.dumps({"fireworks": {"type": "api_key", "key": key[:-1].decode()}}))
    else:
        assert sys.argv[1:] == ["auth", "check", "--provider", "fireworks", "--no-refresh"]
        assert auth.exists() and not (root / "pi-check-failed").exists()
elif tool == "devin":
    assert sys.argv[1:] == ["auth", "status", "--process-model", "in-process"]
    home = Path(os.environ["HOME"])
    data = Path(os.environ.get("XDG_DATA_HOME", home / ".local/share"))
    path = data / "devin/credentials.toml"
    valid = path.exists() and path.read_text() == "fixture-data"
    if (root / "signed-out").exists() and home == root:
        valid = False
    if (root / "nonportable").exists() and home != root:
        valid = False
    print("Logged in (via Devin)." if valid else "Not logged in.")
    print("fixture-data")
else:
    raise AssertionError(tool)
