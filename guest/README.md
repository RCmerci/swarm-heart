# Seal a macOS Guest image

Use a clean, unregistered VirtualMac working copy. Keep a powered-off source disk for recovery.
Isolate the working copy from production networks and clone shares. Enable Remote Login from a trusted console.
The installer leaves local accounts, automatic login, and TCC unchanged. Configure automatic login for `lume` on the source disk if the desktop needs it. See [Spacesd](CUA26.md) for its network settings.

## Build the package

Prepare the [Host management key](../host/README.md) and verify the fingerprint of `identity.pub`.
Keep the private key on the Host. From the repository root on a trusted build machine, run

```sh
dune build guest/swarm_guest.exe
sh deploy/guest-seal _build/default/guest/swarm_guest.exe identity.pub guest.tar
```

Choose an unused archive name. The archive contains the Guest binary, installer, launchd job, SSH policy, and one Ed25519 management public key without a comment.
Send the printed SHA-256 digest through a trusted channel. Copy the archive into an empty private directory on the Guest.

## Install from the Guest console

Run `shasum -a 256 guest.tar` and compare the digest with the build machine's digest. If they match, run

```sh
tar xf guest.tar
sh guest-install check
sudo /bin/sh guest-install image
```

The installer requires an unused `/Users/lume/.ssh/authorized_keys` path.
It backs up the SSH configuration, installs the bootstrap job, and creates an empty `/private/etc/swarm/mode-unbound` marker.
Discard the working copy if installation fails. Shut down the sealed image before cloning.

## Verify enrollment

Each clone generates an Ed25519 host key in `/private/etc/swarm/host_ed25519` and publishes the public key in `exchange/host.pub`.
The Host pins the key and supplies a read-only `binding/identity` file under `/Volumes/My Shared Files`.
The first line contains the mode (`standard`, `auto`, or `cua26`) and the alias `sh-vm-<name>-<id>.swarm`, separated by a space.
The second line contains the canonical Ed25519 public key. Both lines end with a newline.

The Guest checks the public key against its private key and verifies the effective SSH policy.
It stores the binding in `/private/etc/swarm/identity` and rejects changes on later boots.
The Host runs `/usr/local/bin/swarm-guest check-binding <mode> <alias>` over SSH as `lume`.
Run `/usr/local/bin/swarm-guest status` to check the current boot receipt. Both commands print `ready` on success.

SSH permits only `lume` with an Ed25519 key. It checks the root-owned management key in `/private/etc/ssh/swarm_management.pub` first, then client keys in `/Users/lume/.ssh/authorized_keys`.
Replacing the client keys leaves management access intact. Root login, passwords, keyboard-interactive authentication, and forwarding stay disabled.
