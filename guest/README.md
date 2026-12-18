# swarm-guest：SSH 制镜与克隆注册

只支持 macOS VirtualMac。使用干净、未注册的工作副本，保留可恢复的关机源盘。先在可信控制台开启 Remote Login。不要把母盘直接接到生产桥接网络，不要挂载任何克隆的 exchange。桌面需要的 lume 自动登录由母盘预设；安装不改本地账户、自动登录或 TCC。可选 Spacesd 的限制见 [回环部署](CUA26.md)。

## 生成独立安装包

先按 [Host 配置](../host/README.md) 准备两个不同的 Ed25519 CA。独立签发机只导出 user_ca.pub，生产 Host 只导出 host_ca.pub。分别核对指纹。不要把 CA 私钥、客户端 identity 或已有实例的主机密钥放入工作副本。

在可信构建机的仓库根目录执行：

~~~sh
dune build guest/swarm_guest.exe
sh deploy/guest-seal _build/default/guest/swarm_guest.exe user_ca.pub host_ca.pub guest.tar
~~~

该命令只打包 Guest、安装脚本、launchd plist、sshd 策略和两份 CA 公钥，不连接 VM。输出文件必须不存在。通过可信渠道传递 SHA-256，复制归档到 Guest 本地管理员的私有空目录。无需在 Guest 安装开发工具。

## 在 Guest 控制台执行

~~~sh
shasum -a 256 guest.tar
# 与构建机摘要一致才继续
tar xf guest.tar
sh guest-install check
sudo /bin/sh guest-install image
~~~

Run `check` to validate the package. Use `image` only on a clean, unregistered working copy. It backs up the SSH configuration and installs the bootstrap job and SSH policy. SSH becomes available after enrollment. Discard a failed working copy. Shut down the sealed copy before cloning.

## Enrollment and verification

Each clone creates an Ed25519 host key. The Host pins the first key in its generation and signs the unique principal `sh-vm-<name>-<id>.swarm`. The Guest checks the CA, key, principal, mode and effective sshd policy. The Host checks the SSH username and the auto binding when applicable. Run `/usr/local/bin/swarm-guest status` in a direct SSH session to check registration.

The policy permits only `lume` through a User CA certificate or an Ed25519 key in `~/.ssh/swarm_authorized_keys`. Ordinary `authorized_keys` files are ignored. Root login, passwords, keyboard-interactive authentication and forwarding stay disabled. Keep the dedicated key file out of the image.

Create temporary auto and desktop clones and verify direct client SSH through each mapped port. Verify that a different key fails. Reboots retain the host key and generation. Recreating the same name must change both.

## Install the SSH policy on an existing Guest

Use the verified package built with the same CA public keys. Keep console access and a recoverable snapshot. From a trusted administrator console on the VirtualMac, stop the bootstrap job and install the policy. Reboot the Guest after success.

```sh
sudo launchctl bootout system/org.swarm-heart.bootstrap
sudo /bin/sh guest-install policy
```

For an unregistered working copy mounted on an independent Data volume with ownership enabled, use the same macOS and OpenSSH versions and run the following from the trusted build system.

```sh
sudo /bin/sh guest-install policy --root '/Volumes/Cua Data'
```

The installer checks the CA files, baseline and target key path, backs up the SSH configuration and baseline in `/private/etc/swarm/pre-ssh-policy`, and installs both together with error recovery. It leaves the Guest binary, identities and accounts unchanged. A pre-existing backup or dedicated key file stops installation. On a live Guest the installer checks `sshd -t` and the effective policy for `lume`. An offline image gets these checks at enrollment.

If verification fails, keep the Guest isolated and stop bootstrap before running `sudo /bin/sh guest-install rollback` from the console. Use the same `--root` option for an offline working copy. Reboot before reconnecting. Restoring the previous policy leaves any keys on disk. Use the snapshot if the backup is unavailable.
