# Cua macOS 本地 Spacesd 母盘

只处理可信、专用的构建副本。要求已有 `/Users/lume`、`/opt/cua/bin`、系统 Perl（JSON::PP、File::Temp）、原版 `/Applications/Cua Spacesd.app` 和供 lume 使用的 Devin CLI 3000.17.20。安装器不下载、运行、登录或管理 Devin，也不改 TCC、签名、自动登录或工具审批。只使用现有的屏幕录制和辅助功能授权。

## 安装并关机

优先离线：先确认副本已彻底关机、没有保存的运行状态，独占挂载其可写 Data 卷并启用所有权。核对卷标和设备，根下应直接看到 Users、Applications、Library、opt 和 private，不能选宿主卷。以下两种入口二选一：

```sh
sudo /usr/bin/perl deploy/cua-local-install install --root '/Volumes/Cua Build - Data'
```

或在隔离网络的构建 Guest 内用管理员权限运行（不要在宿主机执行此形式）：

```sh
sudo /usr/bin/perl deploy/cua-local-install install
```

在线入口尝试卸载 lume GUI 域的旧作业，发现残留进程会失败。原镜像可能在安装前已经开放端口，因此不要为安装而启动联网的旧镜像。离线入口不调用宿主 launchctl。安装移除系统级 `com.trycua.spacesd.plist` 和 `/opt/cua/bin/start-spacesd.sh`，改用 lume 的 `~/Library/LaunchAgents/com.trycua.spacesd.plist`，不主动加载。确认没有其他用户会话或额外自定义启动项；不要并行修改配置。

母盘上 `~/.config/devin/mcp_config.json` 的 `mcpServers.cua-local` 只有 URL 和 `disabled: true`。保留其他服务器；同名冲突、无效 JSON、既有 `~/.cua/spacesd/token` 或 `/private/etc/cua/env-token` 会使安装失败。不要使用含其他凭据、共享令牌或已有 Devin 会话的镜像。失败时不要发布，回到干净副本重做。

**安装成功后不要再登录 lume。** 立即关机或卸载卷，从关机状态制作母盘。不要用启动过的克隆重新封盘，也不要复制运行内存。安装只在未启动的母盘上可重复执行。

## 克隆首次登录

lume 的 Aqua 会话加载 LaunchAgent。它从 `/dev/urandom` 读取 32 字节，以 64 位十六进制文本原子创建私有令牌（目录 0700、文件 0600），不接受共享目录或环境传入的令牌。随后在 lume 的 MCP 配置（0600）中写入 `headers.Authorization` 的 Bearer 值并启用。令牌在这两个文件中均为明文，不要打印、上传或收集它们。重启复用同一个令牌；损坏、链接、权限不符或认证配置冲突会阻止服务启动，不会退回匿名模式。

最终直接执行原应用包内 `cua-spacesd serve --listen 127.0.0.1:3211`，仅通过 `CUA_ENV_TOKEN_FILE` 传递路径。仅在确认监听者为原版程序后才手动使用客户端。该配置面向可信的单用户 Guest，不防御已控制 lume 的进程。

## 验证

仓库内以普通用户运行 `python3 deploy/cua-local-test.py -v`。临时 Data 目录、两个模拟克隆和假应用验证安装、参数、权限、持久化及失败路径，不打开网络端口。

在一次性克隆的 lume 终端验收（不是母盘）：

```sh
launchctl print gui/$(id -u)/com.trycua.spacesd >/dev/null
lsof -nP -iTCP:3211 -sTCP:LISTEN
stat -f '%Su %Lp' ~/.cua/spacesd/token ~/.config/devin/mcp_config.json
curl -q --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' http://127.0.0.1:3211/mcp
```

应只有 lume 的 Spacesd 监听 `127.0.0.1:3211`，两个文件均为 lume 600，未认证请求返回 401。不要把令牌放入 curl 参数或开启调试输出。另在授权的测试环境核实实际 GUI 权限、客户端认证与重启行为。上游更新若恢复全局启动项，应重新制作母盘。

## 依据

- [Devin CLI MCP Configuration](https://docs.devin.ai/cli/extensibility/mcp/configuration)：自 v3000.3 起用户级专用文件为 `~/.config/devin/mcp_config.json`；URL 默认使用 Streamable HTTP，支持 `headers` 和 `disabled`。未假定 3000.17.20 支持在请求头展开文件引用。
- trycua/cua `fca2193`：[启动脚本](https://github.com/trycua/cua/blob/fca2193/libs/images/macos/files/start-spacesd.sh)、[原 LaunchAgent](https://github.com/trycua/cua/blob/fca2193/libs/images/macos/files/com.trycua.spacesd.plist)、[MCP 路由与认证](https://github.com/trycua/cua/blob/fca2193/libs/cua-spacesd/crates/cua-spacesd-server/src/http/mcp.rs)。
