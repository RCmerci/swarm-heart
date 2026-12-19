# Share VM access over Tailscale

Use a dedicated clone for coworkers you trust with the entire `lume` account. Every clone, including a shared desktop, can read all [Host-managed VM secrets](secrets.md).
They can read files, run commands, and reach services accessible from the NAT network.
A port rule controls incoming connections. It cannot isolate users inside a Guest.
Choose either the administrator setup or the single-VM setup. Keep the LAN MCP token private.

## Connect the Macs

Install the Homebrew formula on the Host and on any Mac that uses Clash Verge.
Prepare [config.json](../README.md#private-deployment-settings) first. Run these commands as the logged-in user from the repository root on Apple Silicon.

```sh
brew install tailscale
tailctl() {
  /opt/homebrew/bin/tailscale --socket="$HOME/.swarm-heart/tailscale/control.sock" "$@"
}
```

Both Macs use the Homebrew `tailscaled` daemon in userspace mode. Start the Host profile on the VM Host. For a new installation, complete sign-in using the link from `tailctl up`. Keep the same private state directory when updating an existing node.

```sh
sh deploy/install-tailscale.sh host
tailctl up --hostname="$(python3 swarm_config.py get host_id)" --ssh=false --accept-dns=false --accept-routes=false
tailctl status
```

The [userspace network stack](https://github.com/tailscale/tailscale/blob/v1.106.5/wgengine/netstack/netstack.go) can forward inbound traffic on unhandled ports to 127.0.0.1. The Host LaunchAgent uses macOS `sandbox-exec` to limit loopback connections to TCP 22, 2201–2299 and 8444. Reserve these ports for system SSH, VM relays and the IPv6 MCP listener. Do not bind other services to them. Use the Host profile only on the Host. Rerun the checks below after macOS or Tailscale upgrades.

Run this on the owner's Mac and sign in to the same tailnet.

```sh
sh deploy/install-tailscale.sh client
tailctl up --hostname="$(python3 swarm_config.py get client_name)" --shields-up --accept-dns=false --accept-routes=false
tailctl status
```

The LaunchAgent runs in the GUI login session. It uses a private socket and userspace networking.
It leaves Clash in charge of system DNS and internet routes.
Keep the GUI session logged in. Avoid a second Tailscale daemon on either Mac.
The Guest uses NAT and needs no Tailscale client.

Set `tailnet_hostname` to the Host MagicDNS name. Render the [LaunchAgents](../README.md#production-endpoint) using the private profile.
Use the same `SWARM_TAILSCALE_SOCKET` as above.
Keep `SWARM_SSH_INTERFACE` set to the trusted LAN interface.
Deploy the matching MCP server and [shared blueprint](../blueprints/shared-desktop.yaml).
By default, only the shared mode adds loopback access for Tailscale Serve.
The Host owns a foreground TCP forward for each ready shared clone with applied SSH keys.
Stopping the VM or closing its relay ends the forward.
Keep the default launchd process group cleanup enabled.

## Grant full administrator access

An administrator can create and delete any VM, install SSH keys on future VMs, and access credentials in personal clones.
The Tailscale administrator token has the same VM permissions as the LAN token.
Use this setup only for trusted operators.

1. Enable HTTPS certificates in Tailscale. Check that the Host appears in `CertDomains` in `tailctl status --json`.
2. Generate a dedicated token on the Host once. Keep the file private.

   ```sh
   (umask 077 && set -C && openssl rand -hex 32 > ~/.swarm-heart/mcp-tailnet.token)
   ```

3. Verify `tailnet_hostname` against the Host DNS name without the trailing dot.
4. Set `tailnet_admin` to `true` in the private profile on both Macs. Reinstall the profile and render both jobs on the Host. This publishes SSH for all ready VMs.
5. Reload both LaunchAgents. Check for a listener on `[::1]:8444` and verify that IPv4 port 8444 is unused.
6. Configure the HTTPS endpoint on the Host. Tailscale terminates TLS and forwards the request to the IPv6 loopback listener.

   ```sh
   tailctl serve --bg --tls-terminated-tcp=8443 'tcp://[::1]:8444'
   ```

7. Grant the recipient TCP 8443 and the assigned VM ports in Tailscale. Use `tcp:2201-2299` for the entire fleet.
   Exclude Host SSH port 22 and the internal port 8444 from coworker grants. Share the Host in **Machines**.
8. Send the Tailscale admin token through a secure channel. Never put it in the URL, command arguments, or Git.
9. With the userspace Mac client, set up the [Clash route](#clash-route-for-the-userspace-mac-client) first. The standard Tailscale app already handles routing. Load the token into `SWARM_HEART_TAILNET_TOKEN` through the client's secret store.
   Register the endpoint with the actual Host DNS name.

   ```sh
   codex mcp add swarm-heart --url "https://$(python3 swarm_config.py get tailnet_hostname):8443/mcp" --bearer-token-env-var SWARM_HEART_TAILNET_TOKEN
   ```

10. Run `list_vms`. For full SSH access, call `authorize_ssh_key` with `target: "*"` and the administrator's Ed25519 public key.
    Run `python3 -B acceptance/codex_http.py --check-vm` to verify the configured VM host key and login.
    Start a fresh Codex process after changing the endpoint or token. The userspace Mac profile uses an SSH ProxyCommand for SSH connections only.

To revoke administrator access, remove the device share and grants. Rotate the remote token and restart MCP.

### Clash route for the userspace Mac client

The client LaunchAgent exposes a SOCKS5 proxy on `127.0.0.1:14957`. Keep `--shields-up` enabled on the client. In Clash Verge's active profile, prepend this outbound to the proxy list and the rule to the rule list. Replace `lab.example.ts.net` with the full Host MagicDNS name. Keep Clash in rule mode.

```yaml
proxies:
  - {name: Swarm-MCP, type: socks5, server: 127.0.0.1, port: 14957, udp: false}
rules:
  - AND,((DOMAIN,lab.example.ts.net),(DST-PORT,8443),(NETWORK,TCP),(OR,((SRC-IP-CIDR,127.0.0.1/32),(SRC-IP-CIDR,::1/128),(IN-TYPE,TUN)))),Swarm-MCP
```

Verify TLS and routing with an unauthenticated request. Expect HTTP 401. Then run `list_vms` in Codex and check the SSH destination for a ready VM.

```sh
curl -sS -o /dev/null -w '%{http_code}\n' -X POST "https://$(python3 swarm_config.py get tailnet_hostname):8443/mcp"
```
Audit SSH keys in every scope. Remove the administrator's grants separately.
To disable the remote endpoint, run `tailctl serve --tls-terminated-tcp=8443 off`.
Set `tailnet_admin` to `false` on both Macs, reinstall the profile, regenerate the jobs and reload both LaunchAgents.
Verify the closed ports with `python3 acceptance/check-tailnet.py --private-port 2202` while admin access is active and 2202 is unused.
Repeat the check after disabling the endpoint to verify that the MCP port also refuses connections.

## Grant access to one VM

1. Create a VM with `create_vm` and `blueprint: "shared-desktop"`.
2. Call `list_vms` to find the assigned port. Check the name before granting access.
3. Get the colleague's Ed25519 public key. Confirm its fingerprint with the colleague.
4. Call `authorize_ssh_key` with the Host, VM name as `target`, and `public_key`.
5. Wait for `ssh_keys: applied` and a Tailscale hostname under `ssh` in `list_vms`.
6. Check the [Tailscale sharing policy](https://tailscale.com/docs/features/sharing) before inviting the colleague.

Grant only the assigned TCP port. Replace the example address with the Host's `tailctl ip -4`.
Replace the email address with the recipient's account. Merge this entry into the existing grants.

```json
{
  "src": ["colleague@example.com"],
  "dst": ["100.100.100.10"],
  "ip": ["tcp:2202"]
}
```

Access rules add together. Narrow any wildcard rules that also allow the recipient.
Verify the policy denies coworkers Host TCP 22, MCP TCP 8443, and every unrelated VM port.
In **Machines**, share only the Host with the recipient's own Tailscale account.
Keep Funnel, exit nodes, subnet routing, and Tailscale SSH disabled.

## Host SSH

Enable Remote Login in macOS for the intended accounts. Leave Tailscale SSH disabled.
Peers with tailnet network access to TCP 22 can attempt ordinary SSH authentication using macOS credentials or authorized keys. Restrict which devices may attempt login with [Tailscale grants](https://tailscale.com/docs/features/access-control/grants).
Verify the Host SSH key against the LAN fingerprint before saving a Herdr profile.

## Connect with SSH

Read `port` and `ssh` from the authenticated `list_vms` response. Use `ssh.tailscale_hostname` if present. Otherwise use the MagicDNS name in `ssh.hostname` from the Tailscale endpoint. Wait for the port forward if the name is missing.

The Mac client pins `ssh.host_key` and adds the userspace proxy when it finds the local control socket. Run `python3 -B acceptance/codex_http.py --check-vm` with the registered Tailscale endpoint to verify login.

For regular SSH and Herdr, set a host-specific proxy in `~/.ssh/config` on userspace clients.
Use an absolute path to the socket. Substitute the full name and the local account.

```sshconfig
Host lab.example.ts.net
    ProxyCommand /opt/homebrew/bin/tailscale --socket=/Users/ACCOUNT/.swarm-heart/tailscale/control.sock nc %h %p
```

For clients that display a fingerprint, calculate it from the trusted `ssh.host_key` value.
Replace the placeholder with the full public key. Reject a mismatch before accepting a new key.

```sh
printf '%s\n' 'ssh-ed25519 <base64>' | ssh-keygen -lf -
```

Use the actual port and name in both commands.

```sh
target=$(python3 swarm_config.py get tailnet_hostname)
ssh -p 2202 "lume@$target"
herdr machine add "ssh://lume@$target:2202" --label team
```

## Verify and revoke

Run `tailctl serve status --json` on the Host. Check the `Foreground` TCP map.
From the owner's Mac, check that Host SSH responds and private ports are closed. Verify each VM connection separately.
Set `tailnet_hostname` and `tailnet_admin` in the profile. Replace the example private ports with ports that should be closed.

```sh
python3 acceptance/check-tailnet.py --private-port 2201 --private-port 5900 --private-port 7897
```

Use `CLASH_PORT=7897 sh acceptance/check-google.sh` on each Mac with Clash.
Run `sh acceptance/check-google.sh` inside the VM without setting a proxy port.
Each path should return HTTP 200 and TLS verification code 0.

Remove the colleague's Tailscale access before releasing the port for reuse.
Call `revoke_ssh_key` with the original VM name and public key.
Check `list_ssh_keys` with the VM name and again with `*`.
Verify the old key fails a fresh login. Remove the device share when access ends.
The Host deletes clone grants and stops Serve on VM deletion.
It cannot edit external tailnet policy or remove access a user created inside the Guest.
