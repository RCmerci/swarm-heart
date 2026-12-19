# swarm-heart

Codex connects to `https://<host>.<tailnet>.ts.net:8443/mcp` over Streamable HTTP. Follow the [Tailscale administrator setup](deploy/tailscale.md) for the remote token and the Mac client route. The LAN setup below uses a separate listener, certificate and token at `https://<lan_hostname>:8443/mcp`. The Host runs `~/.local/bin/swarm-host rpc` against its private daemon. SSH supports deployment, Guest management and direct Guest login on a mapped TCP port.

## Build and test

Host and Guest require macOS, C tools, OCaml 5.1+ and Dune 3.16+. The endpoint uses Python 3.9+ standard libraries.

    opam install . --deps-only
    dune build @all
    dune runtest

Follow the [Guest](guest/README.md) and [Host](host/README.md) instructions for the management key, sealing, Lume, blueprints and daemon setup. Configure [Pi login](host/README.md#one-time-pi-login), [Devin login](host/README.md#one-time-devin-login) and [Cua MCP](deploy/cua-local.md) independently.

VMs start with Lume NAT. To check that a Guest can reach Google through the Host TUN, follow the [NAT verification steps](host/README.md#verify-nat-and-the-host-tun).

## VM secrets

Use [secrets-inspect](deploy/secrets.md) to pass named secrets to commands in Pi, Devin, or a shell. All VMs, including shared desktops, have read access to every stored value.

## Private deployment settings

Create `config.json` in the repository root on the Host and on the administrator's Mac. Git ignores this file. Use the same deployment values on both machines. Keep tokens, private keys and passwords in their existing secret stores. Builds and tests use synthetic data and need no private configuration.

```sh
test -e config.json || install -m 600 config.example.json config.json
```

Edit the file before deployment. The [example](config.example.json) restricts LAN services to loopback and leaves Tailscale administration disabled.

| Field | Purpose |
| --- | --- |
| `host_id` | MCP Host identifier and Tailscale node name |
| `host_home` | Absolute home directory of the macOS service account |
| `lan_hostname` | Host DNS name ending in `.local`, also used for TLS and SSH |
| `lan_interface` | Trusted network interface for MCP and SSH forwarding |
| `client_name` | Administrator's Mac name in Tailscale |
| `tailnet_hostname` | Full Host MagicDNS name without the trailing dot, or `null` |
| `tailnet_admin` | Enable the separate admin MCP listener and forward all ready VM SSH ports on Tailscale |
| `vm_name` | VM to look up with the read-only `--check-vm` command |
| `image` | Expected CPU count, memory and disk size in GiB, plus optional private inventory notes |

On the Host, run `python3 swarm_config.py check-image` to compare the profile with the sealed Lume image. Clones inherit their resources from the image. Editing the profile leaves existing disks and VM settings unchanged. Use `python3 swarm_config.py get image` to inspect the local inventory.

## Production endpoint

Deploy the Host, MCP server and newly sealed Guest images together. Existing certificate-based Guests cannot enroll with this release. Back up their data before replacing them. The MCP endpoint still requires HTTPS.

The LAN services check the local destination of each connection against the configured interface's current IPv4 address. A wildcard listener in `lsof` is expected. After a DHCP change, reconnect by hostname once DNS updates. Shared desktops also accept loopback connections from the Host Tailscale service.

Run the following from the repository root as the configured Host account. Verify that `lan_hostname` resolves to the address returned by `ipconfig getifaddr "$(python3 swarm_config.py get lan_interface)"`. Check that TCP 8443 is free. Keep the sealed image stopped. Verify the certificate lifetime and exact DNS SAN against `lan_hostname`. Keep the private key on the Host.

Install the Host binary and blueprints per the [Host guide](host/README.md). Render the two LaunchAgents from the profile. Rerun this step and reload both jobs after changing deployment settings. The MCP server reads the installed profile at startup.

```sh
set -eu
umask 077
test "$HOME" = "$(python3 swarm_config.py get host_home)"
app="$HOME/.local/lib/swarm-mcp"
jobs="$HOME/Library/LaunchAgents"
mkdir -p "$jobs"
install -d -m 700 "$app" "$app/mcp"
install -m 600 swarm_config.py config.json "$app/"
install -m 600 mcp/server.py "$app/mcp/"
for service in host mcp; do
    job="$jobs/org.swarm-heart.$service.plist"
    python3 swarm_config.py plist "$service" > "$job.tmp"
    plutil -lint "$job.tmp"
    mv "$job.tmp" "$job"
done
```

Generate 32 random bytes encoded as 64 lowercase hex characters. Provision the same dedicated value to Host ~/.swarm-heart/mcp.token and Mac SWARM_HEART_MCP_TOKEN in ~/.codex/.env (both 0600). Use private streams over authenticated deployment channels, never command arguments, terminal output, source, shell tracing or logs. Preserve unrelated settings. Rotate both copies together, restart the agent and open a fresh Codex session.

Start the Host daemon before the MCP server on the logged-in Host. The agent restarts on failure and at login, not before login.

    launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.swarm-heart.host.plist
    launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.swarm-heart.mcp.plist
    launchctl print gui/$(id -u)/org.swarm-heart.mcp
    lsof -nPiTCP:8443 -sTCP:LISTEN

## Register a Mac on the LAN

Run the commands from the repository root with Python 3.9+ and the official Codex CLI. Check that you can resolve and reach `<lan_hostname>:8443` directly. If a proxy is configured, include the configured LAN hostname in both `NO_PROXY` and `no_proxy` while preserving existing exceptions.

1. Obtain the public `cert.pem` over an authenticated channel. Verify its fingerprint independently with the administrator using `openssl x509 -in ~/.swarm-heart/cert.pem -noout -sha256 -fingerprint` on the Host.

   ```sh
   PEM="$HOME/Downloads/cert.pem"
   FP='REPLACE_WITH_INDEPENDENTLY_VERIFIED_SHA256'
   python3 -B acceptance/mac_client.py "$PEM" --sha256 "$FP"
   ```

2. After verification, import the certificate into the login keychain using Keychain Access. Check the fingerprint again and set SSL trust for this certificate. Stop on any mismatch. The preflight verifies one handshake and leaves the system trust store unchanged.
3. Register the configured LAN endpoint once. The script verifies the certificate again and refuses to overwrite a different registration.

   ```sh
   python3 -B acceptance/mac_client.py "$PEM" --sha256 "$FP" --register
   ```

4. Use the approved secret store to supply the existing Host token as `SWARM_HEART_MCP_TOKEN` to Codex. Keep it out of command arguments, logs and shell tracing. The token grants write access. The following inventory check performs only read operations.

   ```sh
   python3 -B acceptance/codex_http.py --smoke
   ```

The read-only check verifies the full MCP tool set and queries `list_hosts`, `list_blueprints` and `list_vms`. Expect the configured Host ID, `desktop` and zero or more VMs. Omitting the flag also runs the read-only check. Run the isolated client tests with `python3 -B acceptance/test_mac_client.py` (requires OpenSSL and Codex CLI).

To check that the VM named in the private profile appears in the inventory, run `python3 -B acceptance/codex_http.py --check-vm`. The inventory checks accept only the configured LAN endpoint or an explicitly enabled Tailscale administrator endpoint with its matching token variable.

## Share VM access over Tailscale

Follow the [Tailscale sharing guide](deploy/tailscale.md) for access from another network.
For full management, configure a [dedicated remote admin token](deploy/tailscale.md#grant-full-administrator-access).
For access to one clone, create a `shared-desktop` VM and use its name as the SSH key target.
A named grant ends with that clone. A global grant covers every current and future VM.

## Connect to a Guest on its SSH port

Ask Codex to authorize this Mac's SSH public key on the configured Host for all current and future VMs and show the SSH command for the desired VM. The client reads `~/.ssh/id_ed25519.pub` and calls `authorize_ssh_key` with `host`, `target: "*"`, and `public_key`. The server accepts one OpenSSH Ed25519 public key and discards its comment. Keep the private key on the client.

To run the same operation from the repository root and check each applied login, use the registered Codex environment.

```sh
python3 -B acceptance/codex_http.py --authorize-ssh
```

For a different identity, append its `.pub` path. The check uses batch mode and expects `id -un` to return `lume`. Load encrypted keys into your local SSH agent first, or use the printed interactive command to enter the passphrase locally. The check exits with an error for a blocked policy, a failed installation or an unsuccessful login. Pending VMs can finish later.

The result includes the client's SHA256 fingerprint, `scope: "*"` and one row per registered VM. Each applied row includes the VM's `host_key` and `host_key_fingerprint`. The Host saves the grant even with no VMs. Repeating the same grant retries installation without duplicating the key.

| Status | Meaning |
| --- | --- |
| `applied` | The Guest installed the key. Use the returned `command` to authenticate as `lume`. |
| `pending` | The Host will sync the key when the VM becomes ready. |
| `policy_required` | Verify the [Guest SSH policy](guest/README.md) and the source image before retrying. |
| `failed` | Check VM ownership, network, SSH and file permissions. The Host processes other VMs independently. |

For subsequent logins, call `list_vms` and copy the ready VM's `command`. Check `ssh_keys` for the last sync status. `unconfigured` means this Host has no key registry. The command uses only the Ed25519 key in the authenticated MCP response. It ignores local SSH configuration and leaves `known_hosts` unchanged. It connects directly to the mapped port on the configured LAN hostname. The `ip` field is private to the NAT network. No Host login is needed.

For a client that implements SSH directly, read `host_key` and `host_key_fingerprint` from the ready VM row over the trusted MCP connection. Check the server's Ed25519 key against that exact key during the SSH handshake. Stop on any mismatch. Keep the user's private key on the device.

The port stays assigned across stops, restarts and IP changes. After deletion the Host can reuse it. Get a fresh command for a replacement VM, which has its own identity and receives the registered keys automatically.

Anyone with the MCP token can grant persistent access to current and future VMs, including credentials available to `lume`. Rotating the token leaves grants in place. See [Host operations](host/README.md#guest-ssh-grants) for revocation.

## Separate lifecycle verification (mutates VMs)

Run this check from the LAN so the raw TCP checks can reach the configured LAN hostname. Expect the configured Host ID and the desktop blueprint. Anonymous POST must return 401; authenticated GET /mcp returns 405 and GET / returns 404. With permission to create, reset and delete a temporary desktop, run the lifecycle check. Wait for both ready states and inventory restoration.

    python3 acceptance/codex_http.py --lifecycle

## Operations

Use list_hosts, list_blueprints and list_vms to inspect the fleet. create_vm defaults to desktop (direct Host RPC still defaults to auto). Names use 1–48 lowercase ASCII letters, digits or internal hyphens. Poll list_vms after create_vm or start_vm. Ready means SSH is available, not that Devin has signed in. Use the direct SSH command in the ready VM's row. Use stop_vm to stop a clone. Obtain approval before `reset_vm` or `delete_vm` and repeat the exact name in `confirm`.

`reset_vm(host="logseq1", name="demo", confirm="demo")` permanently replaces the disk with a fresh copy of the current image named in the VM registration. This erases local data, software changes, manual SSH settings and login sessions. The VM keeps its SSH host key, alias, port and managed access grants. An active VM restarts. Wait for `list_vms` to report `ready` and check `ssh_keys` before reconnecting with the same command. A stopped VM stays stopped.

The stateless endpoint accepts one JSON-RPC message per POST, with Content-Length and application/json. Notifications return empty 202. Supported versions: 2025-03-26, 2025-06-18 and 2025-11-25. The Host header must match the listener’s configured hostname and port 8443. An Origin header must match the HTTPS origin. Limits: eight active connections, 8 s socket timeout, 12 s HTTP read deadline, 64 KiB body/RPC output/JSON response, 50 s RPC deadline (300 s for disk reset). Excess connections close. After interruption or timeout inspect inventory before retrying; the daemon may still finish a mutation. If acceptance is interrupted, reconcile only its printed temporary name.

## Rollback

On the Host, run the following and verify port 8443 is no longer listening. Move only the MCP plist out of LaunchAgents to prevent login restart. Leave the Host daemon, management key, Guest, base image and VM data untouched.

    launchctl bootout gui/$(id -u)/org.swarm-heart.mcp

On the Mac remove only the swarm-heart registration with codex mcp remove swarm-heart. Restore just its prior stanza from the private backup if required. Remove only the dedicated token and this deployment's environment additions, retire the Host token and restart Codex. Registration rollback does not revoke separate OS trust settings; any such change requires separate user authorization.
