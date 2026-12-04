# 自建 Orca 手机 relay

> 想让 AI agent 代劳？见 [agent 部署执行说明](agent-setup.md)。

本文介绍如何保留 Orca 官方账号与登录服务，只将手机 relay 换成自己运营的 relay。推荐路径面向「常开的 Mac + 有公网 IP 的 VPS」。另附 Linux 无头变体与完全自建账号的进阶方案。

> Mac 步骤依据上游桌面配置代码推导，**未在真机 Mac 上实测**。实际测试组合为：Linux 无头 `orca-ide serve`、VPS、混合模式、真机手机。当前发布版桌面读取 `ORCA_RELAY_URL` 作为 relay director 覆盖项，而账号端点保持不变（上游 `src/main/orca-profiles/profile-cloud-auth-config.ts` 的 `relayDirectorUrl` 表达式）。Windows 环境变量同理。

## 为什么需要 relay？

桌面 host 和手机通常都在 NAT 后，彼此无法稳定接收入站连接；也不能指望手机全天候保持 Tailscale 等 VPN 在线。在部分地区（包括中国大陆），官方 relay 可能较慢或不稳定。公网 relay 为两端提供可访问的会合点，不必让 Mac 接受公网入站连接。

## 最少需要哪些部件

三方角色：

- **桌面 host**：保持在线，提供 Orca 会话。
- **手机**：扫描桌面显示的二维码后连接。不登录账号；二维码带有 relay 地址和一次性邀请。
- **relay**：让两端会合并转发通信，不存业务数据。手机流量端到端加密（见 `cloud/self-hosted/README.md` 中 “The relay runs…”）。

relay 必须确认注册的桌面有权使用服务，因此要验证由 token 签发方签名的 token，并通过 JWKS 获取验签公钥。最少部件由此得出：①公网 HTTPS 源及公共可信证书（手机不接受私有/自签证书）；② token 签发方及 JWKS（官方或自建 `relay-auth`）；③常在线的桌面 host。

```mermaid
flowchart LR
  H[常在线桌面 host] -->|签名注册 token| R[自建 HTTPS relay]
  P[手机扫描一次性二维码] -->|加密会话帧| R
  R -->|不透明数据转发| H
  I[官方签发方 + JWKS] -. 验证 host token .-> R
```

## 两种模式对比

| | 混合模式（推荐） | 完全自建账号 |
|---|---|---|
| 部件 | 自建 relay + Caddy；官方 Orca 账号、token 签发及 JWKS | 自建 relay + Caddy + `relay-auth` |
| 桌面改动 | 仅 `ORCA_RELAY_URL` | `ORCA_CLOUD_API_URL`、`ORCA_CLOUD_CLIENT_ID`、`ORCA_RELAY_URL` 三项 |
| 官方账号功能 | 保持原账号，连接器和 bot 仍绑定官方账号 | 切换账号可能要求移除连接器或迁移 bot；官方账号功能不会自动转移 |
| 对官方服务的残余依赖 | 账号登录、token 签发/JWKS | 登录自建后不依赖官方签发方（其他 Orca 产品服务可能仍会用到） |
| 谁能用你的 relay？ | 任意满足官方签发方/受众校验的账号，并非只有你；无原生账号允许名单 | 由你的私有 `relay-auth` 配置签发的账号 |

混合模式不改变账号身份，可避免影响绑定在官方账号上的连接器和 bot。此模式下，任何能够取得 Orca 官方 token 且知道 relay 地址的人都可尝试使用。校验器检查 issuer 和 audience，但没有配置账号允许名单（`cloud/apps/relay/src/authentication/relay-token-verifier.ts:23-26`），没有原生的逐账号限制。保密地址、监控用量只能降低风险，不是访问控制。会话内容仍为端到端加密（`cloud/self-hosted/README.md` 中 “The relay runs…”）。

## 在 VPS 部署

需要安装 Docker Compose、有指向服务器的 DNS 域名，并开放 TCP 80 和 HTTPS 端口（默认 443）。Compose 服务和数据卷说明见 [`cloud/self-hosted/README.md`](../cloud/self-hosted/README.md)。

1. 建立 DNS A/AAAA 记录，将 `relay.example.com` 指向服务器。在云防火墙和系统防火墙都放行 TCP 80、443。
2. 在服务器克隆本仓并配置：

   ```sh
   cd cloud/self-hosted
   cp .env.example .env
   chmod 600 .env
   ```

   编辑 `.env`：填写 `ORCA_DOMAIN`、`ORCA_AUTH_EMAIL`，并分别生成非空的 `ORCA_AUTH_ADMIN_SECRET` 与 `ORCA_RELAY_ASSIGNMENT_SIGNING_KEY`（例如 `openssl rand -base64 48`）。密钥只在服务器生成，`.env` 不得提交。
3. **混合模式**在 `.env` 设置下面两项（或在 compose 命令环境中导出）：

   ```dotenv
   ORCA_RELAY_AUTH_ISSUER=https://login.onorca.dev
   ORCA_RELAY_JWKS_URL=https://login.onorca.dev/.well-known/jwks.json
   ```

   这两项只覆盖 relay 验证 token 的签发方与公钥地址。Compose 仍会启动 `relay-auth`（relay 服务依赖它）；混合模式下该服务闲置无害。
4. 启动并检查：

   ```sh
   docker compose up -d --build
   docker compose ps
   curl --fail https://relay.example.com/healthz
   ```

   Caddy 通过 HTTP-01 获取 Let's Encrypt 证书，要求外部可访问 80 端口。HTTPS 使用非 443 端口时，`ORCA_DOMAIN` 必须包含端口，例如 `relay.example.com:8443`，同时设置 `ORCA_HTTPS_PORT=8443`。`ORCA_DOMAIN` 也用于拼出 `ORCA_RELAY_PUBLIC_URL`；漏写端口会发布错误地址。

小内存 VPS 可能无法编译镜像。可选办法是在有 Docker 的机器构建，然后用 `docker save` 经 SSH 传输镜像，在服务器 `docker load`；使用项目所需的镜像名称和标签。

我们的实测组合是中国大陆 VPS、8443 对外 HTTPS、80 端口完成 HTTP-01，证书成功签发。这只是实测，不保证普适：大陆机房的 80/443 可能因未备案域名等原因被拦截。若 443 已被同机其他服务占用，使用单独 HTTPS 端口（如 8443）通常比 SNI 分流简单。请核实你的网络服务商及当地要求。

## Mac 桌面接入（主流路径）

先为当前登录会话设置变量，然后完全退出 Orca Desktop 并重新打开，使应用读取新环境：

```sh
launchctl setenv ORCA_RELAY_URL https://relay.example.com
```

若 Orca 版本已包含 PR `stablyai/orca#46239`（设置中出现 **Your own relay**），则仅设置 `ORCA_RELAY_URL` 会令云登录未配置。需要三项齐全：`ORCA_CLOUD_API_URL=https://login.onorca.dev`、`ORCA_CLOUD_CLIENT_ID=orca-desktop`、`ORCA_RELAY_URL=https://relay.example.com`。该版本会把自建 relay 判为自定义 cloud server，可能影响默认连接器等云服务；详见[版本兼容说明](#设置界面与版本兼容性)。

如需登录后持久生效，在 `~/Library/LaunchAgents/dev.orca.relay-env.plist` 新建文件（替换示例 URL）：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.orca.relay-env</string>
  <key>ProgramArguments</key>
  <array><string>/bin/launchctl</string><string>setenv</string><string>ORCA_RELAY_URL</string><string>https://relay.example.com</string></array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
```

加载并重启 Orca：

```sh
launchctl load ~/Library/LaunchAgents/dev.orca.relay-env.plist
```

Mac 必须保持唤醒并联网。接电源时可在 macOS 电源设置中禁止自动睡眠，或使用 `caffeinate`；合盖通常会令 Mac 睡眠并中断 host。

### 设置界面与版本兼容性

PR [`stablyai/orca#46239`](https://github.com/stablyai/orca/pull/46239) 改变了自定义 cloud 配置。包含此 PR 的版本不能只设置 `ORCA_RELAY_URL`：`ORCA_CLOUD_API_URL`、`ORCA_CLOUD_CLIENT_ID`、`ORCA_RELAY_URL` 三个环境值必须全部非空；缺少任一项会返回 `configured: false`（`src/main/orca-profiles/cloud-auth/profile-cloud-auth-config.ts:55-65`）。应填写官方认证 API `https://login.onorca.dev`、客户端 ID `orca-desktop` 和自建 relay 地址（同文件 `:74-87`；官方默认值见 `src/shared/settings/custom-cloud-server.ts:11-16`）。

该 PR 版 **Settings → Mobile → Your own relay** 表单也有 Auth server URL、Client ID、Relay director URL 三个字段（`src/renderer/src/components/mobile/pairing/MobileCustomRelayFields.tsx:28-30,51-53,71-84`），填写上述官方 API/客户端 ID 与自建 relay 即可表达混合配置。但该设置会被当成自定义 cloud server：`requiresExplicitCloudServiceUrl` 会比较 relay URL 是否不同于官方默认值（`src/main/orca-profiles/cloud-auth/profile-cloud-server-preferences.ts:16-25`）。因此，未配置显式 connector 服务 URL 时，标准 cloud connectors 不可用（`src/main/connector-cloud/connector-cloud-install.ts:67-72,121-126`）；artifact 与 skills 云操作也要求显式服务 URL（`src/main/artifacts/artifact-cloud-service.ts:255-264`；`src/main/skills/cloud/skill-cloud-auth.ts:51-60`）。因此这套配置可能影响 connectors、artifacts 和 skills：没有配置它们各自的显式服务 URL 时，这些功能会被禁用/标记为未配置，不会向默认官方服务端点发送生产 token（`src/main/connector-cloud/connector-cloud-install.ts:121-126`；`src/main/artifacts/artifact-cloud-service.ts:255-264`；`src/main/skills/cloud/skill-cloud-auth.ts:51-60`）。显式配置服务 URL 则表示选择将已登录 cloud session 用于该服务端点。

若所用版本设置界面出现 **Your own relay**，请配置三项而非只设置 `ORCA_RELAY_URL`。当前上游 main 在 API 和客户端 ID 未覆盖时使用官方生产默认值，并独立应用 `ORCA_RELAY_URL` 覆盖（`src/main/orca-profiles/cloud-auth/profile-cloud-auth-config.ts:26-28,51-60,99-103`）。因此这些官方值等同于当前 main 默认值，但 PR 版的自定义服务器限制仍适用于含该 PR 的版本。Mac 步骤依据上游代码推导，未在真机 Mac 上实测。

### 回滚 Mac 覆盖

```sh
launchctl unsetenv ORCA_RELAY_URL
launchctl unload ~/Library/LaunchAgents/dev.orca.relay-env.plist
rm ~/Library/LaunchAgents/dev.orca.relay-env.plist
```

完全退出并重开 Orca，然后重新生成二维码并配对手机，让桌面重新使用当前默认 relay。

## Linux 无头变体

让 `orca-ide serve` 运行在 systemd 用户服务中。为对应单元增加 drop-in（若单元名不同请替换）：

```sh
systemctl --user edit orca-ide.service
```

添加：

```ini
[Service]
Environment=ORCA_RELAY_URL=https://relay.example.com
```

应用并重启：

```sh
systemctl --user daemon-reload
systemctl --user restart orca-ide.service
```

无头 host 可通过浏览器批准（`approve-in-browser`）登录官方账号。实测 Linux 配置的 drop-in 仅含 `ORCA_RELAY_URL` 一行。若 Orca 版本已包含 PR `stablyai/orca#46239`（设置中出现 **Your own relay**），则 drop-in 要设置三项：官方 `ORCA_CLOUD_API_URL=https://login.onorca.dev`、`ORCA_CLOUD_CLIENT_ID=orca-desktop`、自建 `ORCA_RELAY_URL=https://relay.example.com`。该 PR 版会把自建 relay 判为自定义 cloud server，可能影响默认连接器等云服务；详见[版本兼容说明](#设置界面与版本兼容性)。回滚时删除 drop-in，执行 `daemon-reload`、重启服务，并重新配对手机。

## 手机配对

桌面切换 relay 后，旧 relay 配对会失效。在 Orca Desktop 打开 **Settings → Mobile**，重新生成二维码并用手机扫描。二维码邀请会过期，应尽快扫描。手机不需要登录 Orca 账号。

## 验证与排错

- `curl --fail https://relay.example.com/healthz` 检查健康端点（Caddy 路由见 `cloud/self-hosted/Caddyfile`；部署说明见 `cloud/self-hosted/README.md` 的 “Run it”）。
- 用 `docker compose ps` 检查容器状态；查看近期 relay 输出：`docker compose logs --since=10m relay`。relay 启动日志包含 `[orca-relay] listening`（`cloud/apps/relay/src/index.ts:193`）。不要公开包含运行细节的原始日志。
- 桌面确认服务继承了 `ORCA_RELAY_URL`（systemd 用户服务可用 `systemctl --user show orca-ide.service -p Environment` 检查），并在重启 Orca 后重新生成二维码。
- 证书错误：确认公共 DNS、HTTP-01 的 80 端口、HTTPS 端口，以及非默认端口是否写入 `ORCA_DOMAIN`。
- 桌面注册失败：核实混合模式 issuer 和 JWKS 两项均设置，且 issuer 与 token 签发方一致；可运行 `docker compose config` 查看最终配置。
- 手机连不上：检查防火墙及 relay 健康状态；确认二维码未过期；切换 relay 后重新配对。

## 安全与运维

Caddy 屏蔽 `/v1/admin`（`cloud/self-hosted/README.md` 有说明，路由定义在 `cloud/self-hosted/Caddyfile`）。不要公开管理 API。密钥只在服务器生成，`.env` 权限设为 `600`，妥善备份私有数据卷，不要公开密钥或原始日志。混合模式没有原生 Orca 账号允许名单；地址保密不是可靠的授权边界。任何持有有效官方 token 且知道 relay 地址的人都可能占用带宽，但会话内容仍端到端加密。

## 进阶：完全自建账号

若不使用官方签发方，运行 `relay-auth`，桌面需同时配置三项：

```sh
ORCA_CLOUD_API_URL=https://relay.example.com
ORCA_CLOUD_CLIENT_ID=orca-desktop
ORCA_RELAY_URL=https://relay.example.com
```

Relay 使用本地 issuer 和 JWKS 默认值。用配置的 `relay-auth` 管理员或上游身份提供方登录；详情见 [`cloud/apps/relay-auth/README.md`](../cloud/apps/relay-auth/README.md)。无头 `orca-ide serve` 登录使用 `/v1/server-sign-in/*` 浏览器批准流程，本部署的 Caddy 已配置路由。该模式会改变账号身份；官方账号绑定的连接器和 bot 可能需要迁移或移除。Compose 在两种模式下都会启动 relay-auth。
