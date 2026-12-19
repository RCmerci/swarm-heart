# Use Host secrets in VM commands

Every VM on this Host can read every stored secret, including `shared-desktop` clones. Anyone with shell access can read the files directly. Only store values that all VM users may use. Keep SSH private keys, MCP bearer tokens, and personal agent credentials out of this store.

## Install on the Host

Use the same macOS account for MCP and the Host daemon. The MCP server uses `~/.swarm-heart`. The Host LaunchAgent must use that directory for `SWARM_HOST_DIR`. Install both files from the repository root before starting the updated services.

```sh
dir="$HOME/.swarm-heart/skills/secrets-inspect"
install -d -m 700 "$HOME/.swarm-heart/skills" "$dir"
install -m 600 deploy/skills/secrets-inspect/SKILL.md "$dir/"
install -m 700 deploy/skills/secrets-inspect/secrets-inspect "$dir/"
```

Follow the [deployment steps](../README.md#production-endpoint). The Host passes the two files over SSH with the pinned Guest key. Pi and Devin discover `~/.agents/skills/secrets-inspect/SKILL.md`. The Guest command lives in `~/.local/bin` and uses the image's Homebrew Python 3.11. No image rebuild is needed.

Stop and start existing VMs through swarm-heart once to attach the new read-only Lume share. A Guest reboot alone does not change Lume launch options. Restart existing agent sessions to refresh skill discovery. The Host reads the files again on the next VM start. If you omit the skill directory, the read-only share still applies.

## Manage secrets over MCP

Use the administrator endpoint. All four calls require the Host ID in `host`.

| Tool | Other arguments | Result |
| --- | --- | --- |
| `set_secret` | `name`, `description`, `value` | Create or replace a secret and return its name and description |
| `get_secret` | `name` | Return one name and description |
| `list_secrets` | None | List names and descriptions in name order |
| `delete_secret` | `name`, `confirm` equal to the name | Delete the entry for every VM |

Use uppercase ASCII names matching `[A-Z][A-Z0-9_]{0,63}`. The service rejects reserved environment controls such as `PATH`, `LD_*`, and `DYLD_*`. Each description must contain visible text and fit in 256 characters. Each value must contain 1 to 8192 UTF-8 bytes without NUL. The store holds up to 40 names.

Descriptions are public to users of the tools. Keep sensitive data out of descriptions. Use a trusted client for `set_secret`. A chat client may record tool arguments. The server returns metadata only and stores plaintext records in `~/.swarm-heart/swarm-secrets` with directory mode 0700 and file mode 0600. Protect Host backups accordingly.

## Run a command in the Guest

```sh
secrets-inspect --list
secrets-inspect XXX_TOKEN YYY_SECRET -- cmd arg
```

The wrapper reads the selected values at invocation and replaces itself with the command. It preserves standard input, argument boundaries, the other environment variables and the exit status. A missing name prevents the command from starting. A trusted program must read the variables itself. Shell expansion before invocation can expose values in command arguments.

Each update publishes a new filename because VirtioFS can cache the old file by path. Readers use only the newest generation for each name. If cleanup fails after publication, check the current metadata and retry the operation. Delete prevents new lookups after the filesystem reflects the change. A running process or a copied file can retain the old value. Revoke the credential at its provider if exposure is suspected.

Run `dune runtest` for the isolated MCP, CLI and enrollment checks. For a live check, use disposable credentials, compare digests in a fresh clone, rotate one value, delete both entries, then verify that a command requiring them cannot start.
