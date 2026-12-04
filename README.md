# Self-host an Orca mobile relay

Run your own Orca phone relay so your phone can connect to your desktop Orca through a server you control. In the recommended **hybrid mode**, you keep your official Orca account and replace only the relay.

## Why

- Your desktop and phone are both commonly behind NAT.
- A phone cannot be expected to keep a VPN connected all day.
- The official relay may be slow or unreliable in some regions.

## How it works

```mermaid
flowchart LR
  P[Your phone] -->|HTTPS| R[Caddy + relay on your VPS]
  D[Your desktop Orca] -->|outbound connection| R
  J[Official Orca JWKS] -. verifies token .-> R
```

The relay is a reachable meeting point; the desktop connects out to it. In hybrid mode, the relay verifies desktop tokens using the official Orca JWKS. Session traffic remains end-to-end encrypted.

## What you need

- An always-on Mac (or headless Linux machine) running Orca Desktop.
- A VPS with a public IP address and Docker.
- A domain name that resolves to the VPS.

## Choose how to set it up

### Let an agent do it (recommended)

Setup crosses four places: a cloud control panel, a DNS panel, the VPS over SSH, and the Mac command line. An agent with shell/SSH access and browser automation can connect the command-line and web steps; you only need to take over for login, payment, QR scanning, or operating-system authorization prompts. Give your agent the following prompt and read [the agent setup runbook](docs/agent-setup.md) first.

> Set up my self-hosted Orca mobile relay. Read `docs/agent-setup.md` and follow it step by step, including every Verify checkpoint. Use browser automation for cloud and DNS control panels when needed. Ask me for missing inputs; stop and ask me to take over for login, payment, identity/filing, macOS authorization prompts, Orca sign-in, or phone QR scanning. Do not guess settings or bypass a failed checkpoint. Report the final domain, port, checkpoint results, and rollback steps.

**中文版提示词：**

> 请帮我部署自建 Orca 手机 relay。先阅读 `docs/agent-setup.md`，逐步执行并完成其中每个 Verify 检查点；需要操作云控制台或 DNS 面板时使用浏览器自动化。缺少输入就先问我；遇到登录、付款、实名/备案、macOS 授权弹窗、Orca 账号登录或手机扫码时停下来请我接手。不要猜配置，也不要绕过失败的检查点。最后报告域名、端口、各检查点结果和回滚方法。

### Do it by hand

Follow the [English self-hosting guide](docs/self-hosting.md) or [中文自建指南](docs/self-hosting.zh-CN.md). The outline is:

1. Point your domain's DNS record at the VPS.
2. Open the required inbound ports.
3. Configure the server `.env` and run `docker compose up -d`.
4. Set `ORCA_RELAY_URL` on the Mac.
5. Generate a fresh QR code and pair the phone again.

## Tested scope

Tested: headless Linux `orca-ide serve`, a VPS in mainland China, hybrid mode, and a physical phone. The Mac instructions are derived from code and have **not** been tested on a physical Mac.

## Security notes

- Hybrid mode has no account allowlist: any official Orca account that knows your relay address can use the relay and consume bandwidth, but cannot see session contents, which remain end-to-end encrypted. Keep the address private, but do not treat secrecy as access control.
- Generate `.env` secrets on the server and set `.env` permissions to `600`; never commit or share the file.
- Caddy blocks `/v1/admin`.

## Upstream and compatibility

Code is vendored from [`stablyai/orca` PR #46239](https://github.com/stablyai/orca/pull/46239); see [`UPSTREAM.md`](UPSTREAM.md). Local changes are listed in [`CHANGES.md`](CHANGES.md). Once that PR is included in a desktop build, custom relay configuration requires all three values (`ORCA_CLOUD_API_URL`, `ORCA_CLOUD_CLIENT_ID`, and `ORCA_RELAY_URL`) together. The custom-server behavior can affect connectors and other cloud services; read the compatibility section in the [self-hosting guide](docs/self-hosting.md#settings-ui-and-version-compatibility) before switching.

## Repository layout

- `cloud/`: vendored relay and relay-auth services, plus `cloud/self-hosted/` Docker Compose deployment.
- `src/packages/process-host/`: vendored process-host package.
- `docs/`: self-hosting guides and the [agent setup runbook](docs/agent-setup.md).

## License

MIT; see [`LICENSE`](LICENSE). Upstream copyright holder: Lovecast Inc.

## 中文

自建 Orca 手机 relay，让手机经由你自己的服务器连接到你自己的桌面 Orca。推荐的**混合模式**保留 Orca 官方账号，只替换 relay。

## 为什么需要

- 桌面和手机通常都在 NAT 后。
- 手机不能指望长期开着 VPN。
- 部分地区的官方 relay 可能较慢或不稳定。

## 工作方式

```mermaid
flowchart LR
  P[你的手机] -->|HTTPS| R[你的 VPS 上的 Caddy + relay]
  D[你的桌面 Orca] -->|出站连接| R
  J[官方 Orca JWKS] -. 验证 token .-> R
```

relay 是两端都能访问的会合点；桌面主动向 relay 建立出站连接。混合模式下，relay 使用 Orca 官方 JWKS 验证桌面 token。会话流量仍为端到端加密。

## 你需要准备什么

- 一台常在线、安装 Orca Desktop 的 Mac（或运行 Orca Desktop 的 Linux 无头设备）。
- 一台有公网 IP 且安装 Docker 的 VPS。
- 一个解析到 VPS 的域名。

## 选择上手方式

### 交给 agent 自建（推荐）

部署跨越四个地方：云控制台、DNS 面板、SSH 登录 VPS、Mac 命令行。具备 shell/SSH 与浏览器自动化能力的 agent 可以串起命令行和网页操作；你只需在登录、付款、扫码或系统授权弹窗时接手。先让 agent 阅读[部署执行说明](docs/agent-setup.md)，并可直接粘贴下面的提示词：

> 请帮我部署自建 Orca 手机 relay。先阅读 `docs/agent-setup.md`，逐步执行并完成其中每个 Verify 检查点；需要操作云控制台或 DNS 面板时使用浏览器自动化。缺少输入就先问我；遇到登录、付款、实名/备案、macOS 授权弹窗、Orca 账号登录或手机扫码时停下来请我接手。不要猜配置，也不要绕过失败的检查点。最后报告域名、端口、各检查点结果和回滚方法。

### 手动部署

参阅[英文自建指南](docs/self-hosting.md)或[中文自建指南](docs/self-hosting.zh-CN.md)。步骤概览：

1. 将域名解析到 VPS。
2. 开放所需入站端口。
3. 配置服务器 `.env` 并运行 `docker compose up -d`。
4. 在 Mac 上设置 `ORCA_RELAY_URL`。
5. 重新生成二维码并让手机重新配对。

## 已实测范围

已实测：Linux 无头 `orca-ide serve`、中国大陆 VPS、混合模式、真机手机。Mac 步骤依据代码推导，**未在真机 Mac 上实测**。

## 安全须知

- 混合模式没有账号允许名单：任何知道你的 relay 地址的 Orca 官方账号都能使用 relay、占用带宽，但看不到会话内容；会话仍为端到端加密。请保密地址，但不要把地址保密当作访问控制。
- `.env` 密钥只在服务器生成，并将文件权限设为 `600`；不要提交或分享该文件。
- Caddy 会屏蔽 `/v1/admin`。

## 上游与兼容性

代码 vendored 自 [`stablyai/orca` PR #46239](https://github.com/stablyai/orca/pull/46239)，详见 [`UPSTREAM.md`](UPSTREAM.md)；本地改动见 [`CHANGES.md`](CHANGES.md)。桌面版包含该 PR 后，自定义 relay 配置需要同时设置三个变量：`ORCA_CLOUD_API_URL`、`ORCA_CLOUD_CLIENT_ID`、`ORCA_RELAY_URL`。自定义服务器行为可能影响连接器等云服务；切换前请阅读[自建指南中的兼容章节](docs/self-hosting.md#settings-ui-and-version-compatibility)。

## 仓库结构

- `cloud/`：vendored relay 与 relay-auth 服务，以及 `cloud/self-hosted/` Docker Compose 部署文件。
- `src/packages/process-host/`：vendored process-host 包。
- `docs/`：自建指南和 [agent 部署执行说明](docs/agent-setup.md)。

## 许可证

MIT，见 [`LICENSE`](LICENSE)。上游版权方为 Lovecast Inc.
