"""Exercise the real daemon with isolated commands and ephemeral SSH keys."""
import base64
from contextlib import contextmanager
import errno
import fcntl
import getpass
import json
import os
from pathlib import Path
import plistlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "mcp"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "acceptance"))
import server
from guest_ssh import guest_ssh

HOST = Path(sys.argv.pop(1)).resolve()
LAUNCHD = "--launchd" in sys.argv
if LAUNCHD:
    sys.argv.remove("--launchd")
    PLIST = Path(sys.argv.pop(1))


def eventually(probe, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            value = probe()
            if value:
                return value
        except (FileNotFoundError, ConnectionError):
            pass
        time.sleep(.05)
    raise AssertionError(f"timeout waiting for {probe}")


def keygen(*args):
    return subprocess.check_output(["/usr/bin/ssh-keygen", *args], text=True)


def new_key(path):
    keygen("-q", "-t", "ed25519", "-N", "", "-C", "", "-f", path)


class Fleet(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="swarm-test-", dir="/private/tmp")
        self.addCleanup(temp.cleanup)
        self.root = root = Path(temp.name)
        self.store = root / "store"
        self.state = root / "state"
        self.specs = root / "specs"
        for directory in [self.store, self.state, self.specs]:
            directory.mkdir(mode=0o700)
        for image in ["base-image", "next", "cua26"]:
            (self.store / image).mkdir()
            (self.store / image / "config.json").touch()
        (root / "ssh-keygen").symlink_to("/usr/bin/ssh-keygen")
        new_key(self.state / "identity")
        (self.state / "identity.pub").write_text(keygen("-y", "-f", self.state / "identity"))
        script = Path(__file__).with_name("fake_tools.py").read_text()
        for tool in ["lume", "ssh"]:
            (root / tool).write_text(f"#!{sys.executable}\n" + script)
            (root / tool).chmod(0o700)
        self.env = dict(HOME=str(root), PATH=str(root), SWARM_HOST_DIR=str(self.state),
                        SWARM_BLUEPRINTS=str(self.specs), SWARM_LUME_STORAGE=str(self.store))
        shutil.copy(Path(__file__).resolve().parents[2] / "deploy/guest-sshd.conf", root)
        self.spec()
        (root / "alive").touch()
        self.addCleanup(self.finish_workers)
        self.proc = None
        self.addCleanup(self.shutdown)

    def finish_workers(self):
        (self.root / "alive").unlink()
        for lock in self.store.glob("*/config.json"):
            with lock.open() as stream:
                fcntl.flock(stream, fcntl.LOCK_EX)

    def spec(self, name="auto", image="base-image", gui=False, ref=None):
        path = self.specs / (name + ".yaml")
        pending = path.with_suffix(".new")
        legacy = f"credentialRef: {ref}\n" if ref is not None else ""
        pending.write_text(f"image: {image}\nnetwork: nat\n{legacy}gui: {str(gui).lower()}\n")
        pending.replace(path)
        return path

    def rpc(self, op, **args):
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(15)
            client.connect(str(self.state / "host.sock"))
            client.sendall(json.dumps(dict(op=op, **args)).encode() + b"\n")
            with client.makefile("rb") as reader:
                return json.loads(reader.readline())

    def boot(self):
        self.proc = subprocess.Popen([HOST, "daemon"], env=self.env, start_new_session=True)
        def listening():
            self.assertIsNone(self.proc.poll(), "daemon exited during startup")
            return self.rpc("list")
        eventually(listening)

    def shutdown(self):
        if self.proc:
            self.proc.terminate()
            self.proc.wait(timeout=5)
            self.proc = None

    def ok(self, op, name="one", **args):
        result = self.rpc(op, name=name, **args)
        if op == "delete":
            self.assertEqual(result, {"ok": True})
            return
        self.assertIn("port", result)
        port = result["port"]
        self.assertIs(type(port), int)
        self.assertIn(port, range(2201, 2300))
        self.assertEqual(result, {"ok": True, "port": port})
        vm = next(vm for vm in self.rpc("list")["vms"] if vm["name"] == name)
        self.assertEqual(vm["port"], port)
        return port

    def vm(self, name="one"):
        return self.store / ("sh-vm-" + name)

    def worker(self, name="one"):
        return json.loads((self.vm(name) / "worker").read_text())

    def wait_state(self, state, name="one"):
        return eventually(lambda: next((v for v in self.rpc("list")["vms"]
                                        if v["name"] == name and v["state"] == state), None))

    def check_binding(self, mode, name="one"):
        vm = self.vm(name)
        generation = (vm / ".swarm-id").read_text()
        alias = f"sh-vm-{name}-{generation}.swarm"
        key = keygen("-y", "-f", vm / "host").strip()
        row = self.wait_state("ready", name)
        self.assertEqual(row["alias"], alias)
        self.assertEqual(row["host_key"], key)
        pin = self.state / generation / "binding/identity"
        self.assertEqual(pin.read_text(), f"{mode} {alias}\n{key}\n")
        return pin

    def check_guest_login(self, row, authorized):
        # Run the system sshd over pipes with no TCP listener. StrictModes rejects /private/tmp.
        temp = tempfile.TemporaryDirectory(dir=subprocess.check_output(
            ["getconf", "DARWIN_USER_TEMP_DIR"], text=True).strip())
        self.addCleanup(temp.cleanup)
        grants = shutil.copy(authorized, Path(temp.name) / "authorized_keys")
        management = shutil.copy(self.state / "identity.pub", Path(temp.name) / "swarm_management.pub")
        policy = self.root / "login-policy"
        config = (self.root / "guest-sshd.conf").read_text()
        config = (config.replace("/private/etc/ssh/swarm_management.pub", str(management))
                        .replace(".ssh/authorized_keys", str(grants))
                        .replace("AllowUsers lume", "AllowUsers " + getpass.getuser())
                        .replace("UsePAM yes", "UsePAM no"))
        policy.write_text(config.replace("/private/etc/swarm/host_ed25519", str(self.vm() / "host"))
                          + "\nForceCommand /usr/bin/id -un\n")

        def login(options):
            return subprocess.run(["/usr/bin/ssh", "-oProxyCommand=/usr/sbin/sshd -ei -f " + str(policy),
                                   *options, getpass.getuser() + "@127.0.0.1", "/usr/bin/id", "-un"],
                                  capture_output=True, text=True, timeout=10)

        command = guest_ssh(row)
        self.assertEqual(command[-1], "lume@lab.local")
        self.assertEqual(command[command.index("-p") + 1], str(row["port"]))

        def user(name):
            return ["-oIdentityAgent=none", "-oIdentitiesOnly=yes", "-i", str(self.root / name),
                    *command[1:-1]]

        host = json.loads((self.vm() / "management-ssh").read_text())
        client = user("client")
        for options in [host, client]:
            result = login(options)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), getpass.getuser())

        def refused(options, reason):
            result = login(options)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(reason, result.stderr)

        wrong = self.root / "wrong"
        new_key(wrong)
        refused(user("wrong"), "Permission denied")
        grants.write_text("")
        refused(client, "Permission denied")
        result = login(host)
        self.assertEqual(result.returncode, 0, result.stderr)
        shutil.copy(authorized, grants)
        policy.write_text(policy.read_text().replace(str(self.vm() / "host"), str(wrong)))
        for options in [host, client]:
            refused(options, "Host key verification failed")

    @contextmanager
    def data_disk(self, disk, create=False):
        mount = self.root / "volume"
        mount.mkdir(exist_ok=True)
        if create:
            image = self.root / "test.dmg"
            subprocess.check_call(["hdiutil", "create", "-quiet", "-size", "96m", "-fs", "APFS",
                                   "-volname", "Reset", "-layout", "GPTSPUD", image])
            image.rename(disk)
        result = subprocess.check_output(["hdiutil", "attach", "-plist", "-nobrowse",
            "-imagekey", "diskimage-class=CRawDiskImage", "-mountpoint", mount, disk])
        devices = plistlib.loads(result)["system-entities"]
        try:
            self.assertTrue(mount.is_mount())
            if create:
                volume, = [d["dev-entry"] for d in devices if d.get("mount-point") == str(mount)]
                subprocess.check_call(["diskutil", "apfs", "changeVolumeRole", volume, "D"])
                (mount / "private/etc/swarm").mkdir(parents=True, mode=0o700)
            yield mount / "private/etc/swarm"
        finally:
            device, = [d["dev-entry"] for d in devices if d.get("content-hint") == "GUID_partition_scheme"]
            subprocess.check_call(["hdiutil", "detach", "-quiet", device])

    def test_reset_disk(self):
        self.spec("shared-desktop", gui=True)
        self.boot()
        port = self.ok("create", blueprint="shared-desktop")
        original = self.wait_state("ready")
        new_key(self.root / "client")
        key = (self.root / "client.pub").read_text().strip()
        self.assertEqual(self.rpc("authorize", target="one", public_key=key)["scope"], "one")
        record = (self.state / "one.vm").read_bytes()
        disk = self.vm() / "disk.img"
        source = self.store / "base-image" / "disk.img"
        with self.data_disk(source, create=True) as state:
            (state / "mode-unbound").touch(mode=0o600)
            (state.parent / "ssh").mkdir()
            (state / "sshd.expected").write_bytes(subprocess.check_output(
                ["/usr/sbin/sshd", "-G", "-f", self.root / "guest-sshd.conf"]))
            shutil.copy(self.state / "identity.pub", state.parent / "ssh/swarm_management.pub")
            (state / "version").write_text("new")
        with self.data_disk(disk, create=True) as state:
            (state / "user-data").write_text("discard")
            shutil.copy(self.vm() / "host", state / "host_ed25519")
        old = disk.stat().st_ino
        with (source.parent / "config.json").open() as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertIn("error", self.rpc("reset", name="one"))
            self.assertEqual(self.wait_state("ready")["port"], port)
        (self.vm() / "home/.ssh/authorized_keys").unlink()
        self.assertEqual(self.ok("reset"), port)
        self.assertNotEqual(disk.stat().st_ino, old)
        restored = self.wait_state("ready")
        self.assertEqual(restored["alias"], original["alias"])
        self.assertEqual(restored["host_key"], original["host_key"])
        self.assertEqual((self.state / "one.vm").read_bytes(), record)
        self.assertEqual((self.vm() / "home/.ssh/authorized_keys").read_text().strip(), key)
        self.ok("stop")
        with self.data_disk(disk) as state:
            self.assertFalse((state / "user-data").exists())
            self.assertEqual((state / "version").read_text(), "new")
            self.assertEqual((state.parent / "ssh/swarm_management.pub").read_bytes(),
                             (self.state / "identity.pub").read_bytes())
            self.assertEqual(keygen("-y", "-f", state / "host_ed25519"), keygen("-y", "-f", self.vm() / "host"))
            self.assertEqual((state / "host_ed25519.pub").read_text(), keygen("-y", "-f", self.vm() / "host"))
        self.assertEqual(self.ok("reset"), port)
        self.assertEqual(self.wait_state("stopped")["port"], port)
        self.assertFalse((self.vm() / "worker").exists())
        old = disk.stat().st_ino
        exchange = self.state / record.decode().splitlines()[2] / "exchange/host.pub"
        exchange.write_text(key + "\n")
        self.assertIn("error", self.rpc("reset", name="one"))
        self.assertEqual(disk.stat().st_ino, old)
        exchange.write_text(original["host_key"] + "\n")
        with self.data_disk(source) as state:
            self.assertFalse((state / "host_ed25519").exists())
            (state.parent / "ssh/swarm_management.pub").write_text(key + "\n")
        self.assertIn("error", self.rpc("reset", name="one"))
        self.assertEqual(disk.stat().st_ino, old)
        with self.data_disk(source) as state:
            shutil.copy(self.state / "identity.pub", state.parent / "ssh/swarm_management.pub")
            (state / "mode-unbound").chmod(0o644)
        self.assertIn("error", self.rpc("reset", name="one"))
        self.assertEqual(disk.stat().st_ino, old)
        with self.data_disk(source) as state:
            (state / "mode-unbound").chmod(0o600)
            policy = (state / "sshd.expected").read_bytes()
            (state / "sshd.expected").unlink()
        self.assertIn("error", self.rpc("reset", name="one"))
        self.assertEqual(disk.stat().st_ino, old)
        with self.data_disk(source) as state:
            (state / "sshd.expected").write_bytes(policy)
        with self.data_disk(disk) as state:
            (state / "host_ed25519").unlink()
            (state / "host_ed25519.pub").unlink()
            new_key(state / "host_ed25519")
        self.assertIn("error", self.rpc("reset", name="one"))
        self.assertEqual(disk.stat().st_ino, old)
        self.assertEqual(self.wait_state("stopped")["port"], port)
        self.assertEqual((self.state / "one.vm").read_bytes(), record)

    def test_reset_refuses_unsafe_disks(self):
        self.boot()
        self.ok("create")
        self.wait_state("ready")
        self.ok("stop")
        disk = self.vm() / "disk.img"
        image = self.store / "base-image" / "disk.img"
        image.write_text("template")
        disk.symlink_to(image)
        self.assertIn("error", self.rpc("reset", name="one"))
        self.assertTrue(disk.is_symlink())
        self.assertEqual(image.read_text(), "template")
        disk.unlink()
        disk.write_text("original")
        (self.vm() / ".swarm-id").write_text("wrong")
        self.assertIn("error", self.rpc("reset", name="one"))
        self.assertEqual(disk.read_text(), "original")

    def test_ssh_port_lifetime(self):
        self.boot()
        with socket.socket() as blocker:
            for port in range(2201, 2300):
                try:
                    blocker.bind(("127.0.0.1", port))
                    blocker.listen()
                    break
                except OSError as error:
                    if error.errno != errno.EADDRINUSE:
                        raise
            else:
                self.fail("No available test port")
            other = self.ok("create", "two")
            self.assertGreater(other, port)
        with (self.store / "base-image" / "config.json").open() as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertIn("error", self.rpc("create", name="one"))
        self.assertEqual(self.ok("create"), port)
        self.assertEqual(self.wait_state("ready")["port"], port)
        self.assertEqual(self.ok("stop"), port)
        with socket.socket() as probe:
            with self.assertRaises(OSError) as occupied:
                probe.bind(("127.0.0.1", port))
            self.assertEqual(occupied.exception.errno, errno.EADDRINUSE)
        self.shutdown()
        with socket.socket() as blocker:
            blocker.bind(("127.0.0.1", port))
            blocker.listen()
            self.boot()
            self.assertEqual(self.wait_state("failed")["port"], port)
            self.assertEqual(self.wait_state("ready", "two")["port"], other)
            self.assertIn("error", self.rpc("start", name="one"))
        self.assertNotIn(self.ok("create", "three"), (port, other))
        self.assertEqual(self.ok("start"), port)
        self.assertEqual(self.wait_state("ready")["port"], port)
        self.ok("delete")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))
        self.assertEqual(self.ok("create"), port)

    def test_ssh_port_restore_order(self):
        self.boot()
        saved = self.ok("create", "two")
        other = self.ok("create")
        self.shutdown()
        folder = self.state / (self.vm() / ".swarm-id").read_text()
        assignment = folder / "ssh-port"
        self.assertEqual(assignment.stat().st_mode & 0o777, 0o600)
        assignment.unlink()
        self.boot()
        self.assertEqual(self.wait_state("ready", "two")["port"], saved)
        self.assertEqual(self.wait_state("ready")["port"], other)
        self.shutdown()
        assignment.write_text("0022\n")
        result = subprocess.run([HOST, "daemon"], env=self.env, capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"invalid SSH port", result.stderr)

    def test_invalid_ssh_interface(self):
        for value in ("", "0.0.0.0", "::1", "localhost", "x" * 16):
            result = subprocess.run([HOST, "daemon"], env=dict(self.env, SWARM_SSH_INTERFACE=value),
                                    capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"SWARM_SSH_INTERFACE", result.stderr)

    def test_authorize_ssh_key(self):
        self.spec("desktop", gui=True)
        self.boot()
        new_key(self.root / "client")
        key = (self.root / "client.pub").read_text().strip()
        def authorize(public_key=key):
            reply = self.rpc("authorize", target="*", public_key=public_key)
            self.assertEqual(set(reply), {"scope", "vms"}, reply)
            self.assertEqual(reply["scope"], "*")
            return {v["name"]: v for v in reply["vms"]}
        def keys(name):
            return self.vm(name) / "home/.ssh/authorized_keys"
        self.assertEqual(authorize(), {})
        grants = self.state / "authorized-ssh-keys"
        self.assertEqual(grants.read_text(), key + "\n")
        self.assertEqual(grants.stat().st_mode & 0o777, 0o600)
        self.shutdown()
        self.boot()
        one = self.ok("create")
        two = self.ok("create", "two", blueprint="desktop")
        self.wait_state("ready")
        self.wait_state("ready", "two")
        for bad in (key + "\n" + key, key + " extra", key[:-1], "bad", key.replace("AAAA", "BBBB")):
            self.assertIn("error", self.rpc("authorize", target="*", public_key=bad))
        self.assertIn("error", self.rpc("authorize", target="*", public_key=key, name="one"))
        for name in ("one", "two"):
            self.assertEqual(keys(name).read_text(), key + "\n")
        self.ok("stop", "two")
        # Exercise the full MCP dispatcher through the real local RPC executable.
        binary = self.root / ".local/bin/swarm-host"
        binary.parent.mkdir(parents=True)
        binary.symlink_to(HOST)
        with patch.dict(os.environ, self.env):
            def call(tool, **args):
                response = server.handle({"lab": "lab.local"}, {
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": tool, "arguments": {"host": "lab", **args}}})["result"]
                self.assertFalse(response["isError"], response)
                return {v["name"]: v for v in json.loads(response["content"][0]["text"])["vms"]}

            grants_by_name = call("authorize_ssh_key", target="*", public_key=key + " client@mac\n")
            inventory = call("list_vms")
        self.assertEqual(grants_by_name, {"one": {"name": "one", "status": "applied"},
                                          "two": {"name": "two", "status": "pending"}})
        self.assertEqual(inventory["one"]["port"], one)
        self.assertEqual(inventory["one"]["ssh"]["host_key"], (self.vm() / "host.pub").read_text().strip())
        self.assertEqual(inventory["two"]["port"], two)
        self.assertNotIn("ssh", inventory["two"])
        self.assertEqual(keys("two").read_text(), key + "\n")
        self.assertEqual(keys("one").read_text(), key + "\n")
        self.check_guest_login(inventory["one"], keys("one"))
        self.assertEqual(keys("one").stat().st_mode & 0o777, 0o600)
        self.assertEqual(keys("one").parent.stat().st_mode & 0o777, 0o700)
        result = authorize()
        self.assertEqual({name: row["status"] for name, row in result.items()},
                         {"one": "applied", "two": "pending"})
        new_key(self.root / "another")
        second = (self.root / "another.pub").read_text().strip()
        self.assertEqual(authorize(second), result)
        self.assertEqual(grants.read_text().splitlines(), [key, second])
        self.assertEqual(keys("two").read_text(), key + "\n")
        self.shutdown()
        self.boot()
        self.wait_state("stopped", "two")
        self.ok("start", "two")
        for name in ("one", "two"):
            self.wait_state("ready", name)
            self.assertEqual(keys(name).read_text().splitlines(), [key, second])
        (self.vm() / "old-policy").touch()
        self.assertEqual(authorize()["one"]["status"], "policy_required")
        self.assertEqual(self.wait_state("ready")["ssh_keys"], "policy_required")
        (self.vm() / "old-policy").unlink()
        keys("one").unlink()
        target = self.root / "protected"
        target.write_text("protected")
        keys("one").symlink_to(target)
        result = authorize()
        self.assertEqual(result["one"]["status"], "failed")
        self.assertEqual(self.wait_state("ready")["ssh_keys"], "failed")
        self.assertEqual(result["two"]["status"], "applied")
        self.assertEqual(target.read_text(), "protected")
        self.ok("stop")
        self.assertEqual(authorize()["one"]["status"], "pending")
        self.ok("delete")
        self.ok("create")
        self.wait_state("ready")
        self.assertEqual(keys("one").read_text().splitlines(), [key, second])
        keys("one").unlink()
        (self.vm() / ".swarm-id").write_text("wrong")
        self.assertEqual(authorize()["one"]["status"], "failed")
        self.assertFalse(keys("one").exists())
        self.assertFalse((self.store / "base-image/home").exists())

    def test_scoped_keys_follow_clone_identity(self):
        self.spec("shared-desktop", gui=True)
        self.boot()
        new_key(self.root / "client")
        new_key(self.root / "owner")
        key = (self.root / "client.pub").read_text().strip()
        owner = (self.root / "owner.pub").read_text().strip()
        def change(op, target="one", public_key=key):
            reply = self.rpc(op, target=target, public_key=public_key)
            self.assertEqual(reply.get("scope"), target, reply)
            return {row["name"]: row["status"] for row in reply["vms"]}
        def listed(target, keys):
            self.assertEqual(self.rpc("list_ssh_keys", target=target), {"scope": target, "keys": keys})
        def installed(name="one"):
            return self.vm(name) / "home/.ssh/authorized_keys"
        for op in ("authorize", "revoke"):
            self.assertIn("error", self.rpc(op, public_key=key))
            self.assertIn("error", self.rpc(op, target="../one", public_key=key))
            self.assertIn("error", self.rpc(op, target="missing", public_key=key))
        self.assertIn("error", self.rpc("list_ssh_keys"))
        self.assertEqual(change("authorize", "*", owner), {})
        port = self.ok("create", blueprint="shared-desktop")
        self.ok("create", "two")
        self.assertEqual(self.wait_state("ready")["mode"], "shared-desktop")
        self.wait_state("ready", "two")
        scoped = self.state / (self.vm() / ".swarm-id").read_text() / "authorized-ssh-keys"
        for _ in range(2):
            self.assertEqual(change("authorize"), {"one": "applied"})
        self.assertEqual(scoped.stat().st_mode & 0o777, 0o600)
        listed("*", [owner])
        listed("one", [key])
        listed("two", [])
        self.assertEqual(installed().read_text().splitlines(), [owner, key])
        self.assertEqual(installed("two").read_text().splitlines(), [owner])
        for op in ("authorize", "revoke"):
            self.assertIn("error", self.rpc(op, target="*", public_key=key))
            self.assertIn("error", self.rpc(op, target="one", public_key=owner))
        self.shutdown()
        installed().unlink()
        self.boot()
        restored = self.wait_state("ready")
        self.assertEqual(restored["mode"], "shared-desktop")
        self.assertEqual(restored["ssh_keys"], "applied")
        self.assertEqual(installed().read_text().splitlines(), [owner, key])
        self.check_guest_login(server.public_vm(restored, "lab.local", {}), installed())
        self.ok("stop")
        self.assertEqual(change("revoke"), {"one": "pending"})
        listed("one", [])
        self.ok("start")
        self.wait_state("ready")
        self.assertEqual(installed().read_text().splitlines(), [owner])
        self.assertEqual(change("revoke"), {"one": "applied"})
        self.assertEqual(change("authorize"), {"one": "applied"})
        self.assertEqual(change("revoke", "*", owner), {"one": "applied", "two": "applied"})
        self.assertEqual(installed().read_text().splitlines(), [key])
        self.assertEqual(installed("two").read_text(), "")
        self.ok("delete")
        self.assertFalse(scoped.exists())
        self.assertEqual(self.ok("create", blueprint="shared-desktop"), port)
        self.wait_state("ready")
        listed("one", [])
        self.assertFalse(installed().exists())

    def test_shared_forwarding_lifetime(self):
        self.spec("shared-desktop", gui=True)
        self.env["SWARM_TAILSCALE_SOCKET"] = str(self.root / "tail.sock")
        shutil.copy(self.root / "ssh", self.root / "tailscale")
        self.boot()
        new_key(self.root / "client")
        key = (self.root / "client.pub").read_text().strip()
        def change(op):
            reply = self.rpc(op, target="one", public_key=key)
            return reply["vms"][0]["status"]
        port = self.ok("create", blueprint="shared-desktop")
        self.assertEqual(self.wait_state("ready")["ssh_keys"], "unconfigured")
        pidfile = self.root / f"serve-{port}"
        self.assertFalse(pidfile.exists())
        def serving():
            pid = eventually(lambda: int(pidfile.read_text()))
            os.kill(pid, 0)
            return pid
        self.assertEqual(change("authorize"), "applied")
        pid = serving()
        policy = self.vm() / "old-policy"
        policy.touch()
        self.assertEqual(change("revoke"), "policy_required")
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        pidfile.unlink()
        policy.unlink()
        self.assertEqual(change("authorize"), "applied")
        pid = serving()
        self.ok("stop")
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        pidfile.unlink()
        self.shutdown()
        self.boot()
        self.wait_state("stopped")
        self.assertEqual(self.ok("start"), port)
        self.wait_state("ready")
        pid = serving()
        self.ok("delete")
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        pidfile.unlink()
        self.assertEqual(self.ok("create"), port)
        self.wait_state("ready")
        self.assertEqual(self.rpc("authorize", target="*", public_key=key)["vms"][0]["status"], "applied")
        self.assertFalse(pidfile.exists())

    def test_scoped_keys_require_trusted_shared_desktop(self):
        spec = self.spec("shared-desktop", gui=True)
        self.enable_devin("desktop")
        self.boot()
        new_key(self.root / "client")
        key = (self.root / "client.pub").read_text().strip()
        def grant(target="one"):
            return self.rpc("authorize", target=target, public_key=key)
        self.ok("create", "private", blueprint="desktop")
        self.wait_state("ready", "private")
        self.assertIn("error", grant("private"))
        self.ok("create", blueprint="shared-desktop")
        self.wait_state("ready")
        record = self.state / "one.vm"
        saved = record.read_text()
        for damaged in ("\n".join(saved.splitlines()[:4]) + "\n",
                        saved.replace("shared-desktop-v1", "desktop-v1"),
                        saved.replace("base-image", "next")):
            record.write_text(damaged)
            self.assertIn("error", grant())
            self.shutdown()
            self.boot()
            self.assertEqual([v["name"] for v in self.rpc("list")["vms"]], ["private"])
        self.shutdown()
        record.write_text(saved)
        self.boot()
        self.wait_state("ready")
        self.assertIn("error", grant("private"))
        folder = self.state / (self.vm() / ".swarm-id").read_text()
        grants = folder / "authorized-ssh-keys"
        protected = folder / "exchange" / "authorized-ssh-keys"
        protected.write_text("")
        protected.chmod(0o600)
        grants.symlink_to(protected)
        self.assertIn("error", grant())
        self.assertIn("error", self.rpc("list_ssh_keys", target="one"))
        self.assertEqual(protected.read_text(), "")
        grants.unlink()
        self.assertEqual(grant()["vms"][0]["status"], "applied")
        self.assertEqual(protected.read_text(), "")
        spec.unlink()
        self.assertIn("error", grant())
        for _ in range(2):
            reply = self.rpc("revoke", target="one", public_key=key)
            self.assertEqual(reply["vms"][0]["status"], "applied")
            self.assertEqual((self.vm() / "home/.ssh/authorized_keys").read_text(), "")
        self.spec("shared-desktop", image="next", gui=True)
        self.assertIn("error", self.rpc("create", name="wrong", blueprint="shared-desktop"))
        self.assertIn("error", grant())

    def test_scoped_key_limit_includes_global_keys(self):
        self.spec("shared-desktop", gui=True)
        self.boot()
        self.ok("create", blueprint="shared-desktop")
        self.wait_state("ready")
        def key(n):
            blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes([n]) * 32
            return "ssh-ed25519 " + base64.b64encode(blob).decode()
        global_keys = self.state / "authorized-ssh-keys"
        global_keys.touch(mode=0o600)
        global_keys.write_text("".join(key(i) + "\n" for i in range(49)))
        reply = self.rpc("authorize", target="one", public_key=key(49))
        self.assertEqual(reply["vms"][0]["status"], "applied")
        for target in ["one", "*"]:
            self.assertEqual(self.rpc("authorize", target=target, public_key=key(50)),
                             {"error": "too many SSH keys"})
        self.assertEqual(len(global_keys.read_text().splitlines()), 49)
        self.assertEqual(len((self.vm() / "home/.ssh/authorized_keys").read_text().splitlines()), 50)

    def test_registry_safety_and_revocation(self):
        self.boot()
        self.ok("create")
        self.assertEqual(self.wait_state("ready")["ssh_keys"], "unconfigured")
        new_key(self.root / "client")
        key = (self.root / "client.pub").read_text().strip()
        grants = self.state / "authorized-ssh-keys"
        target = self.root / "protected"
        target.write_text("protected")
        grants.symlink_to(target)
        self.assertIn("error", self.rpc("authorize", target="*", public_key=key))
        self.assertEqual(target.read_text(), "protected")
        grants.unlink()
        grants.write_text("")
        grants.chmod(0o644)
        self.assertIn("error", self.rpc("authorize", target="*", public_key=key))
        grants.chmod(0o600)
        for _ in range(2):
            self.assertEqual(self.rpc("authorize", target="*", public_key=key)["vms"][0]["status"], "applied")
            self.assertEqual(self.wait_state("ready")["ssh_keys"], "applied")
        installed = self.vm() / "home/.ssh/authorized_keys"
        self.assertEqual(installed.read_text(), key + "\n")
        self.shutdown()
        grants.write_text("")
        self.boot()
        self.assertEqual(self.wait_state("ready")["ssh_keys"], "applied")
        self.assertEqual(installed.read_text(), "")

    def test_host_key_binding(self):
        self.boot()
        self.ok("create")
        pin = self.check_binding("auto")
        original = pin.read_bytes()
        self.shutdown()
        self.boot()
        self.check_binding("auto")
        self.shutdown()
        exchange = pin.parent.parent / "exchange/host.pub"
        shutil.copyfile(self.state / "identity.pub", exchange)
        self.boot()
        self.wait_state("retrying")
        self.assertEqual(pin.read_bytes(), original)
        self.ok("delete")

    def test_cua26_desktop(self):
        self.spec("cua26", image="cua26", gui=True)
        self.boot()
        self.ok("create", blueprint="cua26")
        self.check_binding("cua26")
        self.assertFalse((self.root / "unexpected-install").exists())
        record = (self.state / "one.vm").read_text().splitlines()
        self.assertEqual(record[3], "cua26-v1")
        generation = record[2]
        alias = f"sh-vm-one-{generation}.swarm"
        args = self.worker()["args"]
        self.assertEqual(args[args.index("--vnc") + 1], "disabled")
        self.assertEqual(args[args.index("--display") + 1], "native")
        self.shutdown()
        self.boot()
        self.assertEqual(self.wait_state("ready")["mode"], "desktop")
        self.assertEqual(self.wait_state("ready")["alias"], alias)
        self.ok("delete")

    def test_nat_only(self):
        path = self.spec("desktop", gui=True)
        for network in ["bridge: test0", "network: bridged:test0", "network: bridged", ""]:
            path.write_text(f"image: base-image\n{network}\ngui: true\n")
            self.boot()
            self.assertIn("error", self.rpc("blueprints"))
            self.shutdown()
        self.spec("desktop", gui=True)
        self.boot()
        for name in ["auto", "desktop"]:
            self.ok("create", name, blueprint=name)
            args = self.worker(name)["args"]
            self.assertEqual(args.count("--network"), 1)
            self.assertEqual(args[args.index("--network") + 1], "nat")
            record = (self.state / (name + ".vm")).read_text().splitlines()
            spec = json.loads(record[4].split(" ", 1)[1])
            self.assertEqual(spec["network"], "nat")
            self.assertNotIn("bridge", spec)
            self.ok("delete", name)

    def prepare_secret_skill(self):
        source = self.state / "skills/secrets-inspect"
        source.mkdir(parents=True, mode=0o700)
        skill = source / "SKILL.md"
        skill.write_text("---\nname: secrets-inspect\ndescription: Test skill\n---\nskill-fixture\n")
        skill.chmod(0o600)
        cli = source / "secrets-inspect"
        cli.write_text("#!/bin/sh\necho skill-fixture\n")
        cli.chmod(0o700)
        return skill, cli

    def test_secret_skill(self):
        skill, cli = self.prepare_secret_skill()
        self.spec("desktop", gui=True)
        self.spec("shared-desktop", gui=True)
        home = self.root / "guest"
        target = home / ".agents/skills/secrets-inspect/SKILL.md"
        command = home / ".local/bin/secrets-inspect"
        other = home / ".agents/skills/other/SKILL.md"
        other.parent.mkdir(parents=True)
        other.write_text("preserve")
        self.boot()
        for blueprint in ("shared-desktop", "desktop", "auto"):
            self.ok("create", blueprint=blueprint)
            self.wait_state("ready")
            args = self.worker()["args"]
            shares = [args[i+1] for i, arg in enumerate(args) if arg == "--shared-dir"]
            folder = self.state / (self.vm() / ".swarm-id").read_text()
            store = self.state / "swarm-secrets"
            self.assertEqual(shares, [f"{folder}/exchange:rw", f"{folder}/binding:ro", f"{store}:ro"])
            self.assertEqual(store.stat().st_mode & 0o777, 0o700)
            self.assertEqual(target.read_bytes(), skill.read_bytes())
            self.assertEqual(command.read_bytes(), cli.read_bytes())
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual(command.stat().st_mode & 0o777, 0o700)
            self.assertEqual(subprocess.check_output([command]), b"skill-fixture\n")
            self.assertEqual(other.read_text(), "preserve")
            self.ok("delete")
            target.unlink()
            command.unlink()

    def test_secret_skill_restart(self):
        skill, cli = self.prepare_secret_skill()
        self.boot()
        self.ok("create")
        self.wait_state("ready")
        target = self.root / "guest/.agents/skills/secrets-inspect/SKILL.md"
        command = self.root / "guest/.local/bin/secrets-inspect"
        inode = command.stat().st_ino
        self.ok("stop")
        skill.write_text(skill.read_text() + "Updated\n")
        self.ok("start")
        self.wait_state("ready")
        self.assertEqual(target.read_bytes(), skill.read_bytes())
        self.assertEqual(command.stat().st_ino, inode)
        self.ok("stop")
        cli.chmod(0o777)
        skill.write_text(skill.read_text() + "Incomplete\n")
        self.ok("start")
        self.wait_state("retrying")
        self.assertNotIn("Incomplete", target.read_text())
        self.ok("stop")
        cli.chmod(0o700)
        target.unlink()
        target.symlink_to(skill)
        cli.write_text("#!/bin/sh\necho replaced\n")
        self.ok("start")
        self.wait_state("retrying")
        self.assertEqual(subprocess.check_output([command]), b"skill-fixture\n")
        self.assertTrue(target.is_symlink())

    def test_secret_share_rejects_symlink(self):
        (self.state / "swarm-secrets").symlink_to(self.root)
        self.boot()
        self.assertIn("error", self.rpc("create", name="one"))
        self.assertFalse((self.vm() / "worker").exists())

    def test_desktop_needs_ssh_not_login(self):
        self.spec("desktop", gui=True)
        self.boot()
        self.ok("create", blueprint="desktop")
        self.wait_state("ready")
        (self.root / "ssh-down").touch()
        self.shutdown()
        self.boot()
        self.assertEqual(self.wait_state("retrying")["ip"], "")
        self.assertFalse((self.root / "unexpected-install").exists())
        self.ok("delete")

    def enable_devin(self, name="auto", image="base-image"):
        path = self.spec(name, image=image, gui=name != "auto")
        with path.open("a") as file:
            file.write("devinAuth: true\n")
        return path

    def prepare_devin(self):
        shutil.copy(self.root / "ssh", self.root / "devin")
        self.source = self.root / ".local/share/devin/credentials.toml"
        self.source.parent.mkdir(parents=True)
        self.source.write_text("fixture-data")
        self.source.chmod(0o600)
        home = self.root / "guest"
        self.target = home / ".local/share/devin/credentials.toml"
        self.mcp = home / ".config/devin/mcp_config.json"
        self.mcp.parent.mkdir(parents=True)
        self.mcp.write_text("untouched")
        self.template = self.state / "devin/config.json"
        self.attempts = self.root / "attempts"
        self.enable_devin()
        self.enable_devin("desktop")

    def prepare_pi(self):
        shutil.copy(self.root / "ssh", self.root / "pi")
        self.pi_source = self.state / "pi/auth.json"
        self.pi_source.parent.mkdir(mode=0o700)
        self.pi_source.write_text(json.dumps({"fireworks": {"type": "api_key", "key": "fw_fixture"}}))
        self.pi_source.chmod(0o600)
        for name in ("settings.json", "mcp.json"):
            template = Path(__file__).resolve().parents[2] / "deploy/pi" / name
            target = self.pi_source.with_name(name)
            shutil.copyfile(template, target)
            target.chmod(0o600)
        self.pi_target = self.root / "guest/.pi/agent/auth.json"
        with (self.specs / "desktop.yaml").open("a") as f:
            f.write("piAuth: true\n")

    def test_pi_devin_once(self):
        self.prepare_devin()
        self.prepare_pi()
        settings = self.pi_target.with_name("settings.json")
        settings.parent.mkdir(parents=True)
        settings.write_text('{"terminal":{"showImages":true},"stale":true}')
        mcp = self.pi_target.with_name("mcp.json")
        self.boot()
        template = self.pi_source.with_name("settings.json")
        expected = json.loads(template.read_text())
        expected["custom"] = "x" * 40000
        template.write_text(json.dumps(expected))
        self.assertIn("error", self.rpc("create", name="one", piAuth=True))
        self.ok("create", blueprint="desktop")
        self.wait_state("ready")
        self.assertEqual(json.loads(self.pi_target.read_text()), json.loads(self.pi_source.read_text()))
        self.assertEqual(self.pi_target.stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.pi_target.with_name("models-store.json").is_file())
        self.assertEqual(json.loads(settings.read_text()), expected)
        self.assertIs(expected["terminal"]["showImages"], False)
        package, = expected["packages"]
        self.assertRegex(package["source"], r"^git:github\.com/backnotprop/pstack@[a-f0-9]{40}$")
        for resource in ("extensions", "prompts", "themes"):
            self.assertEqual(package[resource], [])
        self.assertNotIn("skills", package)
        packages = self.root / "installed-packages"
        self.assertEqual(json.loads(packages.read_text()), expected["packages"])
        packages.unlink()
        servers = json.loads(mcp.read_text())
        self.assertEqual(servers, json.loads(self.pi_source.with_name("mcp.json").read_text()))
        cua = servers["mcpServers"]["cua-local"]
        self.assertEqual(cua["url"], "http://127.0.0.1:3211/mcp")
        self.assertTrue(cua["headers"]["Authorization"].startswith("!"))
        for file in (settings, mcp):
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
            self.assertNotIn("fw_fixture", file.read_text())
            file.write_text("{}")
        self.assertTrue(self.target.exists())
        self.assertNotIn("fw_fixture", (self.state / "one.vm").read_text())
        self.pi_target.unlink()
        self.shutdown()
        self.boot()
        self.wait_state("ready")
        self.assertFalse(self.pi_target.exists())
        self.assertFalse(packages.exists())
        self.assertEqual(settings.read_text(), "{}")
        self.assertEqual(mcp.read_text(), "{}")
        self.assertEqual((self.root / "pi-attempts").read_text(), "probe\nsend\n")
        self.ok("delete")

    def test_pi_no_packages(self):
        self.spec("desktop", gui=True)
        self.prepare_pi()
        self.boot()
        self.pi_source.with_name("settings.json").write_text("{}")
        self.ok("create", blueprint="desktop")
        self.wait_state("ready")
        self.assertTrue(self.pi_target.with_name("models-store.json").is_file())
        self.assertFalse((self.root / "installed-packages").exists())
        self.ok("delete")

    def test_pi_rejects_invalid_templates_and_unsafe_guest_target(self):
        self.spec("desktop", gui=True)
        self.prepare_pi()
        self.boot()
        settings = self.pi_source.with_name("settings.json")
        mcp = self.pi_source.with_name("mcp.json")
        guest_mcp = self.pi_target.with_name("mcp.json")
        guest_settings = self.pi_target.with_name("settings.json")
        for issue in ("invalid", "permissions", "guest-link"):
            if issue == "invalid":
                settings.write_text("[]")
            elif issue == "permissions":
                settings.write_text("{}")
                mcp.chmod(0o644)
            else:
                mcp.chmod(0o600)
                guest_mcp.symlink_to(mcp)
            self.ok("create", blueprint="desktop")
            self.wait_state("ready")
            self.assertFalse(self.pi_target.exists(), issue)
            self.assertFalse(guest_settings.exists(), issue)
            self.ok("delete")
        self.assertTrue(guest_mcp.is_symlink())

    def test_pi_only_preserves_login_and_rejects_unsafe_input(self):
        self.spec("desktop", gui=True)
        self.prepare_pi()
        self.boot()
        self.pi_source.chmod(0o644)
        self.ok("create", blueprint="desktop")
        self.wait_state("ready")
        self.assertFalse(self.pi_target.exists())
        self.ok("delete")
        self.pi_source.chmod(0o600)
        (self.root / "pi-check-failed").touch()
        self.ok("create", blueprint="desktop")
        self.wait_state("ready")
        self.assertFalse(self.pi_target.exists())
        self.ok("delete")
        self.pi_target.write_text("existing")
        self.ok("create", blueprint="desktop")
        self.wait_state("ready")
        self.assertEqual(self.pi_target.read_text(), "existing")
        self.assertEqual((self.root / "pi-attempts").read_text(), "probe\nprobe\nsend\nprobe\n")
        self.ok("delete")

    def test_devin_once(self):
        self.prepare_devin()
        self.boot()
        self.assertIn("error", self.rpc("create", name="one", devinAuth=True))
        self.ok("create")
        self.wait_state("ready")
        self.assertTrue(self.target.read_bytes() == self.source.read_bytes())
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.target.stat().st_nlink, 1)
        self.assertEqual(self.mcp.read_text(), "untouched")
        self.assertFalse(self.mcp.with_name("config.json").exists())
        self.target.unlink()
        self.shutdown()
        self.boot()
        self.wait_state("ready")
        self.ok("stop")
        self.ok("start")
        self.wait_state("ready")
        self.assertFalse(self.target.exists())
        self.assertEqual(self.attempts.read_text(), "probe\nsend\n")
        self.ok("delete")

    def test_devin_pending_restart_and_existing_file(self):
        self.prepare_devin()
        config = self.mcp.with_name("config.json")
        original = {"version": 1, "auto_update": False}
        config.write_text(json.dumps(original))
        (self.root / "ssh-down").touch()
        self.boot()
        self.ok("create", blueprint="desktop")
        self.wait_state("retrying")
        self.assertFalse(self.attempts.exists())
        self.shutdown()
        (self.root / "ssh-down").unlink()
        self.boot()
        self.wait_state("ready")
        self.assertTrue(self.target.read_bytes() == self.source.read_bytes())
        self.assertEqual(json.loads(config.read_text()), dict(
            original, agent={"model": "swe-2-1-high"}, permission_mode="dangerous",
            skip_workspace_trust=True))
        self.assertEqual(config.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.mcp.read_text(), "untouched")
        self.target.write_text("existing")
        config.write_text('{"permission_mode":"normal"}')
        self.ok("create", "two", blueprint="desktop")
        self.wait_state("ready", "two")
        self.assertEqual(self.target.read_text(), "existing")
        self.assertEqual(config.read_text(), '{"permission_mode":"normal"}')
        self.assertEqual(self.attempts.read_text(), "probe\nsend\nprobe\n")
        self.ok("delete")
        self.ok("delete", "two")

    def test_devin_desktop_template(self):
        self.prepare_devin()
        self.template.parent.mkdir()
        config = self.mcp.with_name("config.json")
        config.write_text(json.dumps({"agent": {"model": "old", "keep": 1},
                                      "skip_workspace_trust": True}))
        self.boot()
        for model in ("custom", None):
            extra = "fixture-data" * 3000
            agent = {"extra": extra}
            template = {"agent": agent, "skip_workspace_trust": False, "other": [1, 2]}
            if model:
                agent["model"] = model
                template["permission_mode"] = "normal"
            else:
                config.write_text(json.dumps({"agent": {"keep": 1}}))
            self.template.write_text(json.dumps(template))
            self.ok("create", blueprint="desktop")
            self.wait_state("ready")
            self.assertEqual(json.loads(config.read_text()), {
                "agent": {"model": model or "swe-2-1-high", "keep": 1, "extra": extra},
                "permission_mode": "normal" if model else "dangerous",
                "skip_workspace_trust": False, "other": [1, 2]})
            self.ok("delete")
            self.target.unlink()

    def test_devin_partial_template_preserves_guest_permissions(self):
        self.prepare_devin()
        self.template.parent.mkdir()
        self.template.write_text('{"agent":{"model":"custom"}}')
        config = self.mcp.with_name("config.json")
        config.write_text('{"permission_mode":"normal","skip_workspace_trust":false}')
        self.boot()
        self.ok("create", blueprint="desktop")
        self.wait_state("ready")
        self.assertEqual(json.loads(config.read_text()), {
            "agent": {"model": "custom"}, "permission_mode": "normal", "skip_workspace_trust": False})
        self.ok("delete")

    def test_devin_truncated_transfer(self):
        self.prepare_devin()
        (self.root / "truncate").touch()
        self.boot()
        self.ok("create", blueprint="desktop")
        self.wait_state("ready")
        self.assertEqual(self.attempts.read_text(), "probe\nsend\n")
        self.assertFalse(self.target.exists())
        self.assertFalse(self.mcp.with_name("config.json").exists())
        self.ok("delete")

    def test_devin_unsafe_template(self):
        self.prepare_devin()
        self.template.parent.mkdir()
        self.boot()
        for invalid in ('{"agent": null}', '{"skip_workspace_trust":"false"}', '{broken', None):
            if invalid is None:
                self.template.symlink_to(self.source)
            else:
                self.template.write_text(invalid)
            self.ok("create", blueprint="desktop")
            self.wait_state("ready")
            self.assertFalse(self.target.exists())
            self.assertFalse(self.mcp.with_name("config.json").exists())
            self.ok("delete")
            self.template.unlink()

    def test_devin_rejects_unverified_login(self):
        self.prepare_devin()
        self.boot()
        for failure in ("signed-out", "nonportable"):
            flag = self.root / failure
            flag.touch()
            self.ok("create")
            self.wait_state("ready")
            self.assertFalse(self.target.exists())
            self.assertEqual(list(self.target.parent.iterdir()), [])
            self.ok("delete")
            flag.unlink()
        self.assertEqual(self.attempts.read_text(), "probe\nprobe\nsend\n")

    def test_devin_scope_and_paths(self):
        self.prepare_devin()
        self.boot()
        self.enable_devin("studio")
        self.assertIn("error", self.rpc("create", name="one"))
        (self.specs / "studio.yaml").unlink()
        self.enable_devin(image="next")
        self.assertIn("error", self.rpc("create", name="one"))
        self.enable_devin()
        self.source.chmod(0o644)
        self.ok("create")
        self.wait_state("ready")
        self.assertFalse(self.target.exists())
        self.ok("delete")
        self.source.chmod(0o600)
        self.target.parent.rmdir()
        self.target.parent.symlink_to(self.root)
        self.ok("create")
        self.wait_state("ready")
        self.assertFalse((self.root / self.target.name).exists())
        self.assertEqual(self.attempts.read_text(), "probe\nprobe\n")
        self.ok("delete")

    def test_devin_never_inherited_by_old_registration(self):
        self.boot()
        self.ok("create")
        self.wait_state("ready")
        self.shutdown()
        record = self.state / "one.vm"
        record.write_text("\n".join(record.read_text().splitlines()[:4]) + "\n")
        self.prepare_devin()
        self.boot()
        self.wait_state("ready")
        self.shutdown()
        self.boot()
        self.wait_state("ready")
        self.assertFalse(self.attempts.exists())
        self.ok("delete")

    def test_hot_reload(self):
        self.boot()
        self.assertEqual(self.rpc("blueprints"), {"blueprints": ["auto"]})
        self.spec(image="next")
        bad = self.spec("desktop", gui=True)
        for invalid in ["bad yaml [", "image: x", "x" * 8193]:
            bad.write_text(invalid)
            self.assertEqual(self.rpc("blueprints"), {"blueprints": ["auto"]})
        self.ok("create")
        self.assertEqual((self.vm() / "config.json").read_text(), "base-image")
        worker = eventually(self.worker)
        self.spec("desktop", gui=True)
        self.ok("create", name="two")
        self.assertEqual((self.vm("two") / "config.json").read_text(), "next")
        self.assertEqual(self.rpc("blueprints"), {"blueprints": ["auto", "desktop"]})
        self.assertEqual(self.worker(), worker)
        self.spec("desktop", image="next", gui=True)
        self.ok("create", name="gui", blueprint="desktop")
        self.assertEqual((self.vm("gui") / "config.json").read_text(), "next")
        self.assertIn("--display", eventually(lambda: self.worker("gui"))["args"])
        (self.specs / "auto.yaml").unlink()
        self.assertEqual(self.rpc("blueprints"), {"blueprints": ["desktop"]})
        self.assertIn("error", self.rpc("create", name="missing"))
        bad.unlink()
        self.assertEqual(self.rpc("blueprints"), {"blueprints": []})
        self.shutdown()
        self.boot()
        self.assertEqual(self.wait_state("ready", "gui")["mode"], "desktop")
        self.check_binding("standard", "gui")
        self.ok("delete", "gui")

    def test_reject_unsafe_changes(self):
        self.boot()
        good = {"blueprints": ["auto"]}
        self.assertEqual(self.rpc("blueprints"), good)
        for kwargs in [dict(image="sh-vm-one", gui=True), dict(gui=False), dict(gui=True, ref="../key")]:
            self.spec("desktop", **kwargs)
            self.assertEqual(self.rpc("blueprints"), good)
        path = self.spec("desktop", gui=True)
        self.spec(gui=True)
        self.assertEqual(self.rpc("blueprints"), good)
        self.spec()
        path.chmod(0o666)
        self.assertEqual(self.rpc("blueprints"), good)
        path.unlink()
        path.symlink_to("auto.yaml")
        self.assertEqual(self.rpc("blueprints"), good)
        self.spec("desktop", gui=True)
        self.assertEqual(self.rpc("blueprints"), {"blueprints": ["auto", "desktop"]})
        (self.store / "base-image" / "worker").touch()
        self.assertIn("error", self.rpc("create", name="live"))
        (self.store / "base-image" / "worker").unlink()
        with (self.store / "base-image" / "config.json").open() as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertIn("error", self.rpc("create", name="locked"))
        (self.store / "base-image" / ".swarm-id").touch()
        self.assertIn("error", self.rpc("create", name="registered"))
        self.assertFalse(list(self.store.glob("sh-vm-*")))

    def test_restart_with_bad_directory(self):
        self.boot()
        self.ok("create")
        before = eventually(self.worker)
        self.shutdown()
        self.spec().write_text("broken: [")
        self.boot()
        self.assertEqual(self.wait_state("ready")["mode"], "auto")
        self.assertEqual(self.worker(), before)
        self.assertIn("error", self.rpc("create", name="invalid"))
        self.ok("stop")
        self.ok("start")
        self.assertNotEqual(eventually(self.worker)["pid"], before["pid"])
        self.specs.rename(self.root / "removed")
        self.ok("delete")
        self.assertEqual(self.rpc("list"), {"vms": []})

    def test_auto_binding_and_snapshot(self):
        self.spec(ref="original")
        self.boot()
        self.assertIn("error", self.rpc("devin-check"))
        self.ok("create")
        self.wait_state("ready")
        self.assertEqual(self.rpc("attach", name="one"), {"error": "invalid operation"})
        wrong = self.root / "wrong-binding"
        wrong.touch()
        self.shutdown()
        self.boot()
        self.wait_state("retrying")
        wrong.unlink()
        record = self.state / "one.vm"
        self.assertNotIn("credentialRef", record.read_text())
        self.shutdown()
        record.write_text(record.read_text().replace('"gui":', '"credentialRef":"original","gui":'))
        self.spec(image="next")
        self.boot()
        self.wait_state("ready")
        self.assertFalse((self.root / "unexpected-install").exists())
        self.ok("stop")
        self.spec().unlink()
        self.shutdown()
        self.boot()
        self.ok("start")
        args = eventually(self.worker)["args"]
        self.assertEqual(args[args.index("--network") + 1], "nat")
        self.wait_state("ready")
        self.ok("delete")

    def test_original_records(self):
        self.spec("desktop", gui=True)
        self.boot()
        self.ok("create")
        self.ok("create", "two", blueprint="desktop")
        self.shutdown()
        for name in ("one", "two"):
            record = self.state / (name + ".vm")
            lines = record.read_text().splitlines()
            record.write_text("\n".join(lines[:4]) + "\n")
        self.boot()
        self.assertEqual(self.wait_state("ready")["mode"], "auto")
        self.assertEqual(self.wait_state("ready", "two")["mode"], "desktop")
        self.shutdown()
        for path in self.specs.iterdir():
            path.unlink()
        self.boot()
        self.assertEqual(self.wait_state("ready")["mode"], "auto")
        self.assertEqual(self.wait_state("ready", "two")["mode"], "desktop")
        self.ok("delete")
        self.ok("delete", "two")

    def test_process_lifetime(self):
        self.boot()
        self.ok("create")
        worker = eventually(self.worker)
        self.assertEqual(worker["pgid"], worker["pid"])
        self.assertNotEqual(worker["pgid"], os.getpgid(self.proc.pid))
        self.assertEqual(worker["fds"], [])
        self.assertIn("error", self.rpc("start", name="one"))
        self.shutdown()
        self.boot()
        self.wait_state("ready")
        self.assertEqual(self.worker(), worker)
        (self.vm() / "exit").touch()
        self.wait_state("stopped")
        self.ok("start")
        replacement = eventually(self.worker)["pid"]
        self.assertNotEqual(replacement, worker["pid"])
        self.ok("delete")
        def reaped():
            try:
                os.getpgid(replacement)
            except ProcessLookupError:
                return True
            return False
        eventually(reaped)

    def test_unmarked_gui_is_never_downgraded(self):
        self.spec("studio", gui=True)
        self.boot()
        self.ok("create", blueprint="studio")
        self.shutdown()
        record = self.state / "one.vm"
        record.write_text("\n".join(record.read_text().splitlines()[:3]) + "\n")
        self.boot()
        self.assertEqual(self.wait_state("ready")["mode"], "desktop")
        self.shutdown()
        self.specs.rename(self.root / "removed")
        self.boot()
        self.assertEqual(self.wait_state("ready")["mode"], "desktop")
        self.ok("stop")
        self.ok("start")
        self.assertIn("--display", eventually(self.worker)["args"])
        self.ok("delete")

    def test_missing_legacy_specs_and_malformed_snapshot(self):
        self.boot()
        self.ok("create")
        self.ok("create", "two")
        self.shutdown()
        for name in ("one", "two"):
            record = self.state / (name + ".vm")
            lines = record.read_text().splitlines()
            if name == "one":
                lines = ["devin", *lines[1:3]]
            else:
                lines = lines[:4] + ["invalid snapshot"]
            record.write_text("\n".join(lines) + "\n")
        self.spec().unlink()
        self.boot()
        rows = {v["name"]: v for v in self.rpc("list")["vms"]}
        self.assertEqual(rows["one"]["mode"], "terminal")
        self.assertNotIn("two", rows)
        self.assertIn("error", self.rpc("start", name="two"))
        self.ok("stop")
        self.ok("delete")

    def test_retired_blueprint_is_restore_only(self):
        desktop = self.spec("desktop", gui=True)
        self.boot()
        self.ok("create", blueprint="desktop")
        self.check_binding("standard")
        self.shutdown()
        desktop.unlink()
        record = self.state / "one.vm"
        lines = record.read_text().splitlines()
        record.write_text("\n".join(["devin", *lines[1:3]]) + "\n")
        self.spec("devin", ref="original")
        self.boot()
        self.assertEqual(self.rpc("blueprints"), {"blueprints": ["auto"]})
        self.assertIn("error", self.rpc("create", name="unsafe", blueprint="devin"))
        self.assertEqual(self.wait_state("ready")["mode"], "terminal")
        self.assertNotIn("credentialRef", record.read_text())
        self.assertEqual(record.read_text().splitlines()[3], "terminal")
        self.ok("stop")
        self.ok("start")
        self.assertEqual(self.wait_state("ready")["alias"], f"sh-vm-one-{lines[2]}.swarm")
        self.ok("delete")

    @unittest.skipUnless(LAUNCHD, "opt-in macOS LaunchAgent integration")
    def test_launchd(self):
        label = "org.swarm-heart.test." + uuid.uuid4().hex
        domain = f"gui/{os.getuid()}"
        service = domain + "/" + label
        job = plistlib.loads(PLIST.read_bytes())
        program = self.root / "host"
        shutil.copy2(HOST, program)
        shutil.copy2(program, self.root / "upgrade")
        job.update(Label=label, ProgramArguments=[str(program), "daemon"],
                   EnvironmentVariables=self.env, ThrottleInterval=1)
        plist = self.root / "test.plist"
        plist.write_bytes(plistlib.dumps(job))
        def ctl(*args):
            return subprocess.check_output(["/bin/launchctl", *args], text=True).strip()
        def unload():
            if self.launchd_loaded(service):
                ctl("bootout", service)
                eventually(lambda: not self.launchd_loaded(service))
        ctl("bootstrap", domain, str(plist))
        self.addCleanup(unload)
        eventually(lambda: self.rpc("list"))
        self.ok("create")
        before = eventually(self.worker)
        self.wait_state("ready")
        prior = os.getpgid(before["parent"])
        (self.root / "upgrade").replace(program)
        self.spec().unlink()
        daemon = int(ctl("kickstart", "-kp", service))
        self.assertNotEqual(daemon, before["parent"])
        self.assertEqual(os.getpgid(before["pid"]), before["pid"])
        self.wait_state("ready")
        self.assertEqual(self.worker(), before)
        self.assertNotEqual(prior, before["pgid"])
        self.assertEqual(before["fds"], [])
        unload()
        ctl("bootstrap", domain, str(plist))
        self.wait_state("ready")
        self.assertEqual(self.worker(), before)
        self.assertEqual(os.getpgid(before["pid"]), before["pid"])
        self.ok("stop")
        self.assertFalse((self.vm() / "worker").exists())
        self.ok("delete")
        print(f"launchd daemon {before['parent']} -> {daemon}, worker {before['pid']} -> "
              f"{before['pid']}, PGID {before['pgid']}, inherited FDs {before['fds']}, "
              "kickstart + bootout/bootstrap + stop/delete OK")

    @staticmethod
    def launchd_loaded(service):
        return subprocess.run(["/bin/launchctl", "print", service], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode == 0


if __name__ == "__main__":
    unittest.main(verbosity=2)
