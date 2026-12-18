# swarm-host

Run the daemon and RPC client as the same non-root macOS user. Install OCaml 5, Dune ≥3.16, unix, threads, yojson, yaml, mirage-crypto ≥1.0, base64 and digestif. Put [Lume 0.11.0](https://github.com/trycua/cua/releases/tag/lume-v0.11.0) and OpenSSH on a trusted PATH. Build from the repository root.

```sh
dune build host/swarm_host.exe
export SWARM_LUME_STORAGE="$HOME/.lume"
export SWARM_BLUEPRINTS="$PWD/blueprints"
export SWARM_HOST_DIR="$HOME/.swarm-heart"
_build/default/host/swarm_host.exe daemon
```

安装后的程序名是 `swarm-host`。daemon 前台运行；若由 launchd 管理，用登录用户的 LaunchAgent，显式指定程序、PATH、HOME 和上述三个绝对目录。不要让不可信用户写入这些目录。RPC 端需相同的 `SWARM_HOST_DIR`。目录默认 `~/.swarm-heart`，须用户所有且权限 0700，`host.sock` 权限 0600。不要将 RPC 暴露为未认证的网络服务。

## 启动前配置

1. Prepare the shared `base-image` from the supplied blueprints under the daemon account. A blueprint may name another sealed local image. The source must be stopped with no saved state, run lock or clone marker. Each blueprint requires `image` and `network: nat`. Allow Host-to-Guest TCP 22 on the private network. Legacy `credentialRef` values are syntax-checked and ignored. Names use 1–48 lowercase ASCII letters, digits or internal hyphens. The `sh-vm-` image prefix is reserved for clones.
2. Follow the [Guest image instructions](../guest/README.md). Use an Apple Silicon Host running macOS 14 or later with support for the selected Guest and IPSW. Install the independent User CA and production Host CA public keys. Verify the blueprint, image source and NAT connectivity. Protect these paths against writes by other users.
3. 使用独立的 Ed25519 Host CA。下列示例仅用于全新目录，不要覆盖已有密钥。Host CA 和客户端 identity 供 daemon 非交互使用。User CA 私钥在独立可信签发端保存。

```sh
umask 077
mkdir -p "$SWARM_HOST_DIR"
ssh-keygen -t ed25519 -N '' -f "$SWARM_HOST_DIR/host_ca"
ssh-keygen -t ed25519 -N '' -f "$SWARM_HOST_DIR/identity"
awk '{print "@cert-authority sh-vm-*.swarm",$1,$2}' "$SWARM_HOST_DIR/host_ca.pub" > "$SWARM_HOST_DIR/known_hosts"
```

On a separate trusted signing machine, use the **User CA** whose public key is installed in the Guest image. Keep its private key off the Host and out of the daemon. Transfer only `identity.pub` from the Host, verify its fingerprint, then run the standalone script from the repository root.

```sh
host/sign-user-cert /secure/user_ca identity.pub
ssh-keygen -Lf identity-cert.pub
```

Check for a user certificate with key ID `swarm-host`, the single principal `lume`, the expected User CA fingerprint and `Valid: forever`. Return only `identity-cert.pub` to `$SWARM_HOST_DIR`. Replace any old root or short-lived user certificate once using the same procedure. The daemon only signs VM host certificates.

Neither certificate expires. Protect the private keys and remove trust in compromised keys promptly. Issuing a replacement alone leaves the previous certificate valid.

## Blueprint cutover

Install `auto.yaml` and `desktop.yaml` in the trusted `SWARM_BLUEPRINTS` directory. Each filename stem is an RPC name. Only `auto` can create a headless clone and must use `gui: false` (the default). Other new clones require `gui: true`. A historical headless `devin.yaml` can supply a missing snapshot for a registered terminal. It is never listed or accepted for creation.

The daemon loads the directory at startup and on each `blueprints` and new `create` request. It publishes a complete set after two matching reads under a mutex. An empty directory removes all choices. On invalid input, the daemon can reuse a previous VM-only catalog. A cold start or a cached catalog with Pi or Devin enabled rejects queries and creates until the directory is fixed. Existing VM operations use the registrations. The RPC returns names only, so verify the deployed image and initialization options separately.

To switch images, prepare a stopped, sealed source first. Write a complete replacement with a non-YAML suffix and atomically rename it over the target. For a coordinated change to both files, prepare a sibling directory and atomically exchange the directories on the same volume. Sequential renames can expose an intermediate valid set. Keep the owner and permissions intact. No service restart is required. Existing clones keep their original display mode.

### One-time Pi login

Install `@earendil-works/pi-coding-agent@1.10.0` in the sealed image with the CLI at `/usr/local/bin/pi`, Node at `/usr/local/bin/node` and Python at `/opt/homebrew/opt/python@3.11/bin/python3.11`. Leave the image free of Pi credentials.

Keep Pi settings, MCP configuration and the model cache out of the image. Prepare [Cua Spacesd](../deploy/cua-local.md) before sealing. Install the two templates on the Host as the daemon account from the repository root.

```sh
pi_dir="${SWARM_HOST_DIR:-$HOME/.swarm-heart}/pi"
install -d -m 0700 "$pi_dir"
install -m 0600 deploy/pi/settings.json deploy/pi/mcp.json "$pi_dir/"
```

The [settings template](../deploy/pi/settings.json) selects Fireworks `accounts/fireworks/models/deepseek-v4p1-flash-1214` with high thinking. `terminal.showImages: false` hides inline terminal previews while keeping image input available. The [MCP template](../deploy/pi/mcp.json) exposes the local desktop and browser tools directly. Pi evaluates its Authorization command inside the VM with the per-clone token from `~/.cua/spacesd/token`. Keep this token off the Host. Treat both templates as executable configuration. Each must be a JSON object up to 64 KiB in a private, single-link file owned by the daemon account.

The Host settings pin the [pstack mirror for Pi](https://github.com/backnotprop/pstack) to a Git commit and select only skills. The Guest needs Git and HTTPS access to GitHub during setup. When `packages` is nonempty, the Guest runs `pi update --extensions --no-approve` after the model refresh to install the configured packages before the first interactive session. Check `pi list` and look for `/skill:poteto-mode` in Pi. If the download fails, SSH stays available and the package declaration remains in the Guest settings.

To change versions, review the new commit and replace the pinned source in the Host's `pi/settings.json`. To disable package installation, remove `packages` from that file. Both changes take effect on the next Pi-enabled clone without rebuilding the image or restarting the daemon.

On the Host, create `$SWARM_HOST_DIR/pi` with mode 0700 and store the following JSON in `pi/auth.json` with mode 0600. Replace the placeholder privately. Use a regular file owned by the daemon account with one link and no other providers.

```json
{"fireworks":{"type":"api_key","key":"<Fireworks API key>"}}
```

Add `piAuth: true` to the trusted Host copy of `desktop.yaml` or `auto.yaml` for `base-image`. This option is independent of `devinAuth`. Every user with shell access to such a clone can read the shared Fireworks key. Restrict clone access accordingly.

After SSH enrollment, the Host consumes the grant once and checks the current blueprint. It reads all three files and passes the key and templates over SSH standard input. An existing Guest `auth.json` skips enrollment. The Guest runs `pi auth login fireworks --api-key` in a private terminal and waits for echo to turn off. After verifying the staged credential it replaces `settings.json` and `mcp.json` and publishes `auth.json` in `~/.pi/agent/` with mode 0600. It runs `pi update --models` after login to fetch the Fireworks catalog. A failed login leaves SSH available. Check the result with `pi auth check --provider fireworks --no-refresh` and `pi mcp list`.

Replacing the Host files affects future clones. Removing the flag disables future grants. Existing VMs keep their settings and credentials across restarts. Revoke a compromised key at Fireworks and update affected VMs separately.

### One-time Devin login

The default is VM-only. Add `devinAuth: true` only to the trusted Host copies of `auto.yaml` and `desktop.yaml` for a sealed Cua `base-image` with [cua-local](../deploy/cua-local.md). Keep the image free of credentials. Every operator with shell access to an authorized clone can act as the Host account. Restrict access accordingly. RPC clients cannot supply the option, a path or a token.

[Devin Auth](https://docs.devin.ai/cli/enterprise/devin-auth) documents copying the complete credentials file between your own machines. Use the same CLI version on both ends (tested with 3000.17.20). The daemon needs `devin` on its trusted PATH and an owner-only, single-link regular file at `${XDG_DATA_HOME:-$HOME/.local/share}/devin/credentials.toml` (mode 0600, at most 64 KiB). The Guest uses `/opt/homebrew/bin/devin` and a data directory under `/Users/lume`.

Only new registrations capture the opt-in. After enrollment and certificate SSH checks, the Host consumes the pending flag in the snapshot and checks the current blueprint again. It probes the Guest before sending anything. It preserves any existing destination. On a signed-out clone with no file, SSH carries the file on standard input to a private staging directory. The Guest checks login there, publishes by exclusive hard link and verifies the final login. MCP configuration stays untouched. No agent, daemon or terminal multiplexer is started.

For each new `desktop` login, the Host reads `$SWARM_HOST_DIR/devin/config.json` (normally `~/.swarm-heart/devin/config.json`). The Host's personal Devin settings stay private. To install the [default template](../deploy/devin/config.json) on a fresh Host, run the following from the repository root.

```sh
dir="${SWARM_HOST_DIR:-$HOME/.swarm-heart}/devin"
install -d -m 700 "$dir"
install -m 600 deploy/devin/config.json "$dir/config.json"
```

The Host sends the template over SSH standard input. After login succeeds, the Guest writes `~/.config/devin/config.json` with mode 0600. Template fields override matching Guest fields recursively. Missing fields keep their Guest values, then use the defaults compiled from the same JSON file. A missing template supplies no overrides. Replace the template by atomic rename to affect the next clone without restarting the Host. Existing logins, existing VMs and headless clones keep their settings.

Use a regular JSON object file owned by the Host account. Keep the template and merged settings within 64 KiB each. Exclude secrets because anyone with access to a clone can read the template fields. Invalid JSON or an unsafe template stops Devin setup for that clone.

The template selects `agent.model` = `"swe-2-1-high"`, `permission_mode` = `"dangerous"` and `skip_workspace_trust` = `true`. Use it only for trusted projects. Shell commands, edits and MCP calls can run without confirmation. Organization policy still applies.

`ready` reports SSH availability. Check `devin auth status --process-model in-process` in the lume shell for the first line `Logged in (via Devin).`. A zero exit status alone also occurs when signed out. Never log the full output. Initialization errors leave shell access available. A restart or logout cannot repeat a consumed attempt. When manual authorization is needed, use [the official SSH flow](https://docs.devin.ai/cli/reference/commands#devin-auth) privately in the Guest.

```sh
devin auth login --force-manual-token-flow --process-model in-process
```

To disable future grants, remove the option from both deployed blueprints. Before rolling back the binary, check for pending grants in registrations and allow their consumption before restoring the previous release. Restore the saved VM-only blueprints and executable by atomic rename, then restart the Host LaunchAgent as described below. Leave running VMs, CA files and registration identities intact. Rolling back the Host leaves existing Guest logins in place. Use `devin auth logout --process-model in-process` inside an individual Guest if you also intend to sign it out.

### Service upgrades

Each foreground `lume run` gets its own process group at spawn time and inherits only standard streams connected to `/dev/null`. Keep launchd process group cleanup enabled for short-lived helpers. The daemon reaps its own children and determines VM state from the registered directory, generation marker, Lume status and run lock. Recovery resumes monitoring and Guest checks without launching a second runner. Explicit stop and delete use Lume after ownership checks. Never run two daemons against the same state or storage.

**First upgrade from the shared process group version.** Check the daemon and active runners with `ps -axo pid,ppid,pgid,command`. If any runner still shares the old job's PGID, defer the first service restart until those runners finish normally. A new binary or plist cannot retroactively isolate them. Preserve the original valid blueprint files for the first recovery of old registrations.

For subsequent upgrades, stage the new binary on the same volume and replace it by atomic rename. Keep the service account, state, storage and credentials unchanged. Restart the Host LaunchAgent and verify that runner PIDs remain unchanged and the registrations return to the expected states. RPC access is briefly unavailable. Process groups do not protect against logout, machine shutdown or failure of Lume itself.

### Local lifecycle tests

Run `dune runtest host` for the isolated RPC suite. It uses temporary Ed25519 keys and real `ssh-keygen` to test both signers, cache replacement and repeated publication. To exercise the real per-user launchd domain from a logged-in macOS session, run the following from the repository root.

```sh
dune build host/swarm_host.exe
python3 host/test/test_fleet.py _build/default/host/swarm_host.exe --launchd deploy/host.plist Fleet.test_launchd
```

The test bootstraps a uniquely named temporary LaunchAgent with a private socket, storage, credentials and stand-in commands. It checks the same worker PID across executable replacement, kickstart and bootout/bootstrap, verifies explicit stop/delete and unloads the test job.

## Desktop blueprint

`desktop.yaml` uses `gui: true` and `--display native`. VNC stays disabled. After launch the Host monitors enrollment, running state, strict certificate SSH and clone identity. `ready` means SSH is available, not that the desktop is unlocked. The Host neither sets a desktop password nor requests screen access.

## Lume 运行约定

使用官方 darwin-arm64 包，保留同目录的 `lume` 启动脚本和完整 `lume.app`（含资源和 com.apple.vm.networking 权限）。确认 `lume --version` 为 0.11.0。无需启动 Lume HTTP 服务。不要让其他进程同时管理该库。

稳定版默认目录为 ~/.lume/<VM 名>，没有 vms 中间层。LUME_HOME 不重定向此版本的 VM 库。SWARM_LUME_STORAGE 是本项目的绝对路径配置；须为可信、无链接、无尾斜杠的本地目录，建议同一 APFS 卷。clone 显式传 --source-storage 和 --dest-storage，其余命令传 --storage，不搜索同名 VM。

Run Lume in the foreground with `--network nat --vnc disabled`. Headless guests use `--no-display`. Desktop guests use the native window in an existing Host GUI session without automatic login.

The Host checks the clone directory, ownership marker, Lume name, storage, OS, saved state and run lock before resolving an address. It uses a valid IPv4 `ipAddress` from the current `lume get --format json` result. If Lume has no valid address yet, the monitor retries. The Host verifies the Guest SSH certificate and readiness before reporting the IP.

### Verify NAT and the Host TUN

Keep the Host TUN active and allow DNS and HTTPS from the VM network. Guests use DHCP and the NAT gateway for DNS. The Host routes outbound traffic according to its current routing table. The daemon does not set a proxy or select a specific `utun` interface. A ready VM has passed SSH checks. Verify internet access separately after creating or restarting a clone.

Authorize the client key and run the direct SSH command from the `demo` row of `list_vms`. In the Guest shell, run the following with explicit proxies disabled.

```sh
curl -q --noproxy '*' -fsSL --max-time 20 -o /dev/null \
  -w 'HTTP %{http_code} via %{remote_ip} TLS %{ssl_verify_result}\n' https://google.com
```

Expect HTTP 200 and TLS 0. On the Host, run `route -n get <remote_ip>` with the address printed by curl and verify the interface is the active TUN. If the request fails, check the Guest resolver with `scutil --dns` and the Host tunnel's DNS and routing rules.

Lume holds an exclusive flock on `config.json` while running. With VNC disabled it also relies on `sessions.json` and `lsof`. A lock and status mismatch blocks operations. Lume stop may force shutdown after ten seconds. Deletion rechecks ownership and holds the lock during `delete --force`, then confirms directory removal before deregistration. Leave the separate `.<name>.resize.guard` lock in place.

参见[对应标签源码](https://github.com/trycua/cua/tree/lume-v0.11.0/libs/lume/src)中的 LumeController.swift、FileSystem/Home.swift、VM/VMDetailsPrinter.swift、Utils/RunLockProbe.swift 和 Virtualization/VMVirtualizationService.swift。

## Registration and recovery

New `.vm` files retain the blueprint name, directory identity, generation ID and mode on the first four lines. The fifth line holds a versioned snapshot of the image name, NAT network and GUI setting. The Host writes it by atomic rename before launching the clone. Old snapshots with a credential reference remain readable. New snapshots omit it.

When a registration with a generation ID lacks a snapshot, the Host saves a matching blueprint after ownership verification. Only old `devin` records can use terminal mode. Unmarked desktop and custom records keep native display mode. `auto` requires an explicit `auto-v1` marker. The Host rejects malformed snapshots and records without a generation ID individually so other registrations can still load.

Blueprints and snapshots containing `bridge` are invalid. Retire bridged clones with the previous daemon before deploying the NAT release. The new daemon skips invalid registrations.

每次 clone 生成新 ID。只有 `$SWARM_HOST_DIR/<id>/exchange` 通过 `--shared-dir <绝对路径>:rw` 挂给对应克隆。目录必须为当前用户所有、0700，使用无符号链接的绝对路径。状态目录路径仅用 ASCII 字母、数字、点、斜线、下划线和短横线。不要共享整个状态目录。

The Host pins the first Ed25519 public key and signs it outside the exchange with the Host CA. The only principal is `sh-vm-<name>-<id>.swarm`. The key ID is the alias prefixed with `auto-v1:` for auto mode and `cua26-v1:` for legacy Cua mode; otherwise it is the plain alias. The Guest supplies only the public key. A different key requires a new clone.

The next publication replaces any short-lived VM certificate with one valid forever. The Host checks the cached certificate's signature, signing CA, pinned key fingerprint, principal, mode and validity before reuse. File age has no effect. A missing or changed exchange copy is restored from the verified cache. Inspect it with `ssh-keygen -Lf "$SWARM_HOST_DIR/<id>/host-cert.pub"`.

Recreating a clone with the same name generates a new ID. After deletion, verify the VM is stopped before cleaning up its old ID directory. Registrations from the retired backend grant no access. Use a fresh state directory and recreate the clones without copying registrations or editing identities.

## LaunchAgent

Install the built executable at `~/.local/bin/swarm-host` and the trusted blueprints in `~/.swarm-heart/blueprints/`. Follow the [deployment instructions](../README.md#production-endpoint) to generate and start the LaunchAgents from `config.json`. Run only one daemon.

## SSH port forwarding

The generated Host LaunchAgent sets `SWARM_SSH_INTERFACE` from `lan_interface`. The default is `lo0` for local access. The daemon checks the local destination of each connection against the current IPv4 address of that interface. While the interface has no IPv4 address, the ports stay reserved and connections close without reaching a Guest.

Connect with `ssh -p <port> lume@<lan_hostname>` after verifying the Guest identity, or use the certificate-checked command from `list_vms`. When the Host receives a new DHCP lease, reconnect by hostname using the same port. Existing TCP sessions may disconnect.

The Host reserves an available TCP port from 2201 through 2299 for each clone. It stores the number at `$SWARM_HOST_DIR/<id>/ssh-port` outside the Guest exchange. A stopped VM keeps its reservation. The daemon restores recorded reservations before assigning new ports. If another process owns a recorded port, resolve the conflict and restart the daemon. Check `list_vms` for the VM state and port.

Only a ready VM receives traffic. The daemon runs the macOS system tool `/usr/bin/nc` for each connection to TCP 22 at the verified Guest address. It permits up to eight simultaneous connections per VM. It closes additional connections and rejects traffic while the VM is offline. A stop or address change closes existing sessions. The next successful readiness check enables forwarding to the current address. Deleting the VM releases the reservation.

The RPC and MCP results for create, start, and stop include `port` alongside `ok`. The list and key authorization results include `port` on each VM. A successful delete returns `{"ok":true}`.

## Guest SSH grants

The client authenticates directly to the Guest on the mapped port. The generated command uses the clone's certificate alias and the public Host CA.

Use the private RPC with an explicit target. MCP strips the client key comment.
The Host sends the public key set over its certificate-verified SSH connection.

```json
{"op":"authorize","target":"team","public_key":"ssh-ed25519 <base64>"}
{"op":"list_ssh_keys","target":"team"}
{"op":"revoke","target":"team","public_key":"ssh-ed25519 <base64>"}
```

A VM name selects its generation under `$SWARM_HOST_DIR/<id>/authorized-ssh-keys`.
Only clones created from the trusted `shared-desktop` blueprint accept named grants.
The Host stores a separate `shared-desktop-v1` marker in each registration.
The regular desktop can contain credentials even after its initialization flags disappear.
Keep the sealed image free of credentials.

The explicit target `*` selects `$SWARM_HOST_DIR/authorized-ssh-keys`.
Global keys also reach future clones. The Host limits each combined set to 50 distinct keys.
The Host writes each registry atomically with mode 0600.
A key cannot have both a global and a scoped grant.
Query each scope separately to audit access.

The Host owns the complete `/Users/lume/.ssh/swarm_authorized_keys` file.
It syncs the combined set when a Guest becomes ready and after each change.
Offline VMs keep their old file until the next sync.
Check for `applied` after a restart. For `policy_required`, update the Guest SSH policy.
Revoking access to a shared VM closes its forwarded sessions before resync.
Private VMs can retain active sessions after a global revocation.
A stopped clone keeps its port. Deletion removes its scoped registry.
A replacement clone gets a fresh identity even when it reuses a name or port.

See the [Tailscale sharing guide](../deploy/tailscale.md) for the Host LaunchAgent and access policy.

## RPC

每次一行 JSON，stdout 一行结果；错误为 `{"error":"..."}`。例如在另一个终端中：

```sh
rpc() { printf '%s\n' "$1" | _build/default/host/swarm_host.exe rpc; }
rpc '{"op":"blueprints"}'
rpc '{"op":"create","name":"demo","blueprint":"auto"}'
rpc '{"op":"list"}'
rpc '{"op":"stop","name":"demo"}'
rpc '{"op":"start","name":"demo"}'
rpc '{"op":"delete","name":"demo"}'
```

MCP 默认显式选择 `desktop`。直接调用 Host RPC 时可以在 `create` 中省略蓝图，例如 `rpc '{"op":"create","name":"demo"}'`。仅省略时默认选择 `auto`；缺少此蓝图时报错，不回退到桌面。显式选择桌面需传 `"blueprint":"desktop"`。

`auto.yaml` sets `gui: false`. Only new `auto` clones receive the `auto-v1` registration and start with `--no-display`. SSH checks, enrollment and recovery retry asynchronously. A successful create does not imply readiness. Existing records retain their original blueprint name. Only `mode=desktop` indicates a desktop. `auto` and the historical `terminal` mode provide terminal access.

With the supplied files, `blueprints` returns `{"blueprints":["auto","desktop"]}`. Ready `list` rows include `port`, `ip`, `alias`, `host_ca` and the latest `ssh_keys` status. MCP uses the alias and CA to build the direct SSH command. The IP is empty until ready. Four workers handle requests of up to 4096 bytes with a five-second read timeout. The Host manages up to 32 VMs. Concurrent changes return `busy`. A failed operation can leave a running VM in `failed`. Fix the configuration before stopping and starting it again. Deletion stops the VM first.

The daemon manages only registered `.vm` clones whose device, inode and `.swarm-id` match. Never rename, replace or manage them concurrently outside the daemon. At startup it checks registered clones. `list` shows an in-memory snapshot. An interrupted clone can leave an unregistered VM. External changes or interrupted deletion can leave invalid records. During a safe maintenance window, stop the daemon and verify ownership before resolving discrepancies. A name alone does not establish ownership.
