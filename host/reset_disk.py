"""Stage a fresh Lume disk with the enrolled guest's SSH identity."""
from contextlib import contextmanager
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import sys


def run(*args):
    return subprocess.check_output(args, timeout=30)


@contextmanager
def guest_state(image, mount, *, readonly):
    flags = ["-readonly"] if readonly else []
    attached = run("/usr/bin/hdiutil", "attach", "-plist", "-nomount", "-noverify",
                   "-noautofsck", "-imagekey", "diskimage-class=CRawDiskImage", *flags, image)
    device, = [entry["dev-entry"] for entry in plistlib.loads(attached)["system-entities"]
               if entry.get("content-hint") == "GUID_partition_scheme"]
    if not re.fullmatch(r"/dev/disk[0-9]+", device):
        raise ValueError("Invalid physical disk")
    try:
        # Cloned APFS disks share UUIDs. Select by the attached physical device.
        containers = plistlib.loads(run("/usr/sbin/diskutil", "apfs", "list", "-plist"))["Containers"]
        volume, = [v["DeviceIdentifier"] for c in containers
                   if re.fullmatch(device[5:] + r"s[0-9]+", c["DesignatedPhysicalStore"])
                   for v in c["Volumes"] if v["Roles"] == ["Data"]]
        flags = ["readOnly"] if readonly else []
        run("/usr/sbin/diskutil", "mount", *flags, "-mountPoint", mount, "nobrowse", volume)
        state = mount / "private/etc/swarm"
        if (not mount.is_mount() or state.resolve(strict=True) != state
                or not state.is_dir() or stat.S_IMODE(state.stat().st_mode) != 0o700):
            raise ValueError("Unsafe guest directory")
        yield state
    finally:
        run("/usr/bin/hdiutil", "detach", device)


def read_file(path, *, limit=4096):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
        raise ValueError("Invalid guest file")
    return path.read_bytes()


def stage(image, disk, target, pin, management):
    os.umask(0o077)
    os.environ["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
    mount = target.parent / "volume"
    mount.mkdir()
    try:
        with guest_state(disk, mount, readonly=True) as old:
            key = old / "host_ed25519"
            private = read_file(key)
            public = run("/usr/bin/ssh-keygen", "-y", "-P", "", "-f", key)
            if public.strip() != pin.encode():
                raise ValueError("Guest key does not match enrollment")
        run("/bin/cp", "-c", image, target)
        target.chmod(0o600)
        with guest_state(target, mount, readonly=False) as fresh:
            admin = fresh.parent / "ssh/swarm_management.pub"
            marker = fresh / "mode-unbound"
            if (read_file(marker) or stat.S_IMODE(marker.stat().st_mode) != 0o600
                    or os.path.lexists(fresh / "identity")
                    or not read_file(fresh / "sshd.expected", limit=65536).strip()
                    or admin.resolve(strict=True) != admin
                    or read_file(admin) != management.encode() + b"\n"):
                raise ValueError("Expected an unbound image for this Host")
            with (fresh / "host_ed25519").open("xb") as out:
                out.write(private)
            with (fresh / "host_ed25519.pub").open("xb") as out:
                out.write(pin.encode() + b"\n")
    finally:
        mount.rmdir()


if __name__ == "__main__":
    stage(*map(Path, sys.argv[1:4]), *sys.argv[4:])
