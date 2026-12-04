# Self-hosting an Orca mobile relay

> Want an AI agent to handle setup? See the [agent setup runbook](agent-setup.md).

This guide keeps Orca accounts and sign-in on Orca's official service, while moving only mobile relay traffic to a relay you operate. It is the recommended setup for a Mac running Orca Desktop and a public VPS. A headless Linux variant and a fully self-hosted account service are included later.

> Mac instructions are derived from the upstream desktop configuration code and are not tested on a physical Mac. The tested combination was headless Linux `orca-ide serve`, a VPS, hybrid mode, and a physical phone. The current released desktop reads `ORCA_RELAY_URL` as the relay director override while leaving account endpoints unchanged (upstream `src/main/orca-profiles/profile-cloud-auth-config.ts`, `relayDirectorUrl` expression). Windows environment variables work similarly.

## Why use a relay?

A desktop host and a phone are commonly both behind NAT. Neither can reliably accept an inbound connection from the other. A phone also cannot be expected to keep a VPN such as Tailscale connected all day. In some regions, including mainland China, the official relay may be slow or unreliable. A public relay gives both devices a reachable meeting point without requiring inbound connectivity to the Mac.

## The minimum design

There are three participants:

- **Desktop host:** stays online and offers the Orca session.
- **Phone:** connects after scanning a QR code shown by the desktop. It does not sign in; the QR carries relay information and a one-time invitation.
- **Relay:** lets the devices find and communicate with one another. It forwards opaque traffic and does not store business data. Phone traffic is end-to-end encrypted (see `cloud/self-hosted/README.md`, “The relay runs…”).

The relay must establish that a registering desktop is authorized. It therefore verifies a signed token using keys published by a token issuer (JWKS). The minimum deployable parts are: (1) a public HTTPS origin with a publicly trusted certificate—packaged phones reject private/self-signed certificates; (2) an issuer and its JWKS, either Orca or your own `relay-auth`; and (3) an always-online desktop host.

```mermaid
flowchart LR
  H[Always-online desktop host] -->|signed host registration| R[Your HTTPS relay]
  P[Phone scans one-time QR] -->|encrypted session frames| R
  R -->|opaque forwarding| H
  I[Official Orca issuer + JWKS] -. verifies host token .-> R
```

## Choose a mode

| | Hybrid (recommended) | Fully self-hosted accounts |
|---|---|---|
| Components | Your relay + Caddy; official Orca account/token issuer and JWKS | Your relay + Caddy + `relay-auth` |
| Desktop change | `ORCA_RELAY_URL` only | `ORCA_CLOUD_API_URL`, `ORCA_CLOUD_CLIENT_ID`, and `ORCA_RELAY_URL` |
| Official account features | Remain on the official account; connectors and bots stay attached | Switching accounts may require removing connectors or migrating bots; official account features are not carried over automatically |
| Remaining official dependency | Account sign-in and token issuance/JWKS | None for account sign-in after setup (other Orca product services may still be used) |
| Who can use your relay? | Any account whose token is accepted by the official issuer/audience, not only your account; no native account allowlist | Accounts issued by your private `relay-auth` configuration |

Hybrid is simpler and avoids changing the account identity that owns connectors and bots. In hybrid mode, anyone who can obtain an official Orca token and knows the relay address can attempt to use the relay. The verifier checks issuer and audience, not a configured account allowlist (`cloud/apps/relay/src/authentication/relay-token-verifier.ts:23-26`). There is no native per-account restriction. Protect capacity by keeping the address private and monitoring usage; these are operational mitigations, not access control. Traffic remains end-to-end encrypted (`cloud/self-hosted/README.md`, “The relay runs…”).

## Deploy the relay on a VPS

You need Docker Compose, a DNS name pointing to the VPS, and inbound TCP ports 80 and HTTPS (normally 443). See [`cloud/self-hosted/README.md`](../cloud/self-hosted/README.md) for the compose services and data volumes.

1. Create a DNS A/AAAA record for `relay.example.com` pointing at your server. Allow inbound TCP 80 and 443 in both the cloud firewall and host firewall.
2. On the server, clone this repository and configure the stack:

   ```sh
   cd cloud/self-hosted
   cp .env.example .env
   chmod 600 .env
   ```

   Edit `.env`: set `ORCA_DOMAIN`, `ORCA_AUTH_EMAIL`, and generate non-empty independent values for `ORCA_AUTH_ADMIN_SECRET` and `ORCA_RELAY_ASSIGNMENT_SIGNING_KEY` (for example, `openssl rand -base64 48`). Keep secrets on the server and do not commit `.env`.
3. For **hybrid mode**, set these two values in `.env` (or export them for the compose command):

   ```dotenv
   ORCA_RELAY_AUTH_ISSUER=https://login.onorca.dev
   ORCA_RELAY_JWKS_URL=https://login.onorca.dev/.well-known/jwks.json
   ```

   They override only the relay's token verification issuer and key URL. `relay-auth` still starts because Compose depends on it; in hybrid mode it is idle and harmless.
4. Start the services:

   ```sh
   docker compose up -d --build
   docker compose ps
   curl --fail https://relay.example.com/healthz
   ```

   Caddy obtains a Let's Encrypt certificate using HTTP-01, which requires port 80 to be reachable. For HTTPS on a non-443 port, include the port in `ORCA_DOMAIN`, for example `relay.example.com:8443`, and set `ORCA_HTTPS_PORT=8443`. `ORCA_DOMAIN` also forms `ORCA_RELAY_PUBLIC_URL`; omitting the port will advertise the wrong public address.

A small-memory VPS may not have enough memory to build the images. As an optional alternative, build on a machine with Docker, transfer images with `docker save` over SSH, and load them on the server with `docker load`; use the repository's expected image names and tags.

Our tested deployment used a China mainland VPS, public HTTPS on port 8443 and port 80 for HTTP-01; certificate issuance succeeded. This is an observation, not a guarantee: in mainland China, ports 80/443 on mainland-hosted servers may be blocked for domains without the required filing. When another service already owns 443, a separate HTTPS port such as 8443 is often simpler than SNI sharing. Check your provider and local requirements.

## Connect a Mac desktop (recommended path)

Set the environment variable for the current login session, then fully quit and reopen Orca Desktop so the app inherits it:

```sh
launchctl setenv ORCA_RELAY_URL https://relay.example.com
```

To make this persistent at login, create `~/Library/LaunchAgents/dev.orca.relay-env.plist` with the following contents (replace the example URL):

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

Load it and restart Orca:

```sh
launchctl load ~/Library/LaunchAgents/dev.orca.relay-env.plist
```

Keep the Mac awake and connected to the network. While connected to power, disable automatic sleep in macOS power settings or use `caffeinate`; closing the lid normally sleeps the Mac and interrupts the relay host.

### Settings UI and version compatibility

PR [`stablyai/orca#46239`](https://github.com/stablyai/orca/pull/46239) changes custom cloud configuration. On a build containing that PR, setting only `ORCA_RELAY_URL` no longer works: the three environment values `ORCA_CLOUD_API_URL`, `ORCA_CLOUD_CLIENT_ID`, and `ORCA_RELAY_URL` must all be non-empty. The config returns `configured: false` if any is missing (`src/main/orca-profiles/cloud-auth/profile-cloud-auth-config.ts:55-65`). Use the official auth API `https://login.onorca.dev`, client ID `orca-desktop`, and your self-hosted relay URL (`src/main/orca-profiles/cloud-auth/profile-cloud-auth-config.ts:74-87`; defaults in `src/shared/settings/custom-cloud-server.ts:11-16`).

The PR build's **Settings → Mobile → Your own relay** form has corresponding Auth server URL, Client ID, and Relay director URL fields (`src/renderer/src/components/mobile/pairing/MobileCustomRelayFields.tsx:28-30,51-53,71-84`). Set them to the same official API/client ID and self-hosted relay URL. This is treated as a custom cloud server because `requiresExplicitCloudServiceUrl` compares the relay URL against the official default (`src/main/orca-profiles/cloud-auth/profile-cloud-server-preferences.ts:16-25`). As a result, standard cloud connectors are unavailable unless an explicit connector service URL is configured (`src/main/connector-cloud/connector-cloud-install.ts:67-72,121-126`); artifact and skills cloud operations also require explicit service URLs (`src/main/artifacts/artifact-cloud-service.ts:255-264`; `src/main/skills/cloud/skill-cloud-auth.ts:51-60`). Thus this setup can affect connectors, artifacts, and skills: without their explicit service URLs, those features are disabled/unconfigured, so they do not send production tokens to the default official service endpoints (`src/main/connector-cloud/connector-cloud-install.ts:121-126`; `src/main/artifacts/artifact-cloud-service.ts:255-264`; `src/main/skills/cloud/skill-cloud-auth.ts:51-60`). An explicit service URL opts into using the signed-in cloud session for that configured endpoint.

For versions containing this PR, configure the full three-value set rather than only `ORCA_RELAY_URL`. In current upstream main, the API and client ID default to the official production values when not overridden, and `ORCA_RELAY_URL` independently overrides only the relay (`src/main/orca-profiles/cloud-auth/profile-cloud-auth-config.ts:26-28,51-60,99-103`). Those values are therefore equivalent to the current main defaults, but the PR build's custom-server restriction still applies to that build. Mac instructions are derived from upstream code and have not been tested on a physical Mac.

### Roll back the Mac override

```sh
launchctl unsetenv ORCA_RELAY_URL
launchctl unload ~/Library/LaunchAgents/dev.orca.relay-env.plist
rm ~/Library/LaunchAgents/dev.orca.relay-env.plist
```

Fully quit and reopen Orca, then generate a fresh QR code and pair the phone again with the relay now selected by the desktop.

## Linux headless variant

Run `orca-ide serve` as a systemd user service. Add a drop-in for its unit (replace `orca-ide.service` if your unit has a different name):

```sh
systemctl --user edit orca-ide.service
```

Add:

```ini
[Service]
Environment=ORCA_RELAY_URL=https://relay.example.com
```

Then apply and restart:

```sh
systemctl --user daemon-reload
systemctl --user restart orca-ide.service
```

A headless host can sign in to the official account through browser approval (`approve-in-browser`). In the tested Linux setup, the drop-in contained only the `ORCA_RELAY_URL` line. For a version whose settings include **Your own relay** (the version with PR `stablyai/orca#46239`), configure all three environment values in the drop-in: `ORCA_CLOUD_API_URL=https://login.onorca.dev`, `ORCA_CLOUD_CLIENT_ID=orca-desktop`, and `ORCA_RELAY_URL=https://relay.example.com`. That version treats the self-hosted relay as a custom cloud server, so default connector access may be disabled; see [Mac version compatibility](#settings-ui-and-version-compatibility) before adopting this setup. To roll back, remove the drop-in, run `daemon-reload`, restart the service, and pair the phone again.

## Pair the phone

Changing the desktop's relay invalidates its previous relay pairing. In Orca Desktop, open **Settings → Mobile**, generate a new QR code and scan it with the phone. QR invitations expire, so scan promptly. The phone does not need an Orca account login.

## Verify and troubleshoot

- `curl --fail https://relay.example.com/healthz` checks the health endpoint routed by Caddy (`cloud/self-hosted/Caddyfile`; `cloud/self-hosted/README.md`, “Run it”).
- Check container state with `docker compose ps` and recent relay output with `docker compose logs --since=10m relay`. The relay startup log contains `[orca-relay] listening` (`cloud/apps/relay/src/index.ts:193`); avoid publishing logs containing private operational information.
- On desktop, confirm the service inherited `ORCA_RELAY_URL` (for a systemd user service, inspect `systemctl --user show orca-ide.service -p Environment`) and generate a new QR only after restarting Orca.
- Certificate errors: confirm public DNS, inbound port 80 for HTTP-01, correct HTTPS port, and that `ORCA_DOMAIN` includes a non-default port.
- Desktop registration rejected: confirm the hybrid issuer and JWKS values are both set, then check that the configured issuer matches the token issuer. Compose validation is available with `docker compose config`.
- Phone cannot connect: check firewall and relay health, ensure QR has not expired, and pair again after any relay change.

## Security and operations

Caddy blocks `/v1/admin` (documented in `cloud/self-hosted/README.md`; routing is defined in `cloud/self-hosted/Caddyfile`). Do not expose the admin API. Generate secrets on the server, set `.env` permissions to `600`, back up private volumes appropriately, and never publish secrets or raw logs. In hybrid mode there is no built-in allowlist for Orca accounts; address secrecy is not a strong authorization boundary. Anyone with a valid official token and the relay address may consume bandwidth, although session contents remain end-to-end encrypted.

## Advanced: fully self-hosted accounts

For an installation that does not use the official issuer, run `relay-auth` and configure the desktop with all three values:

```sh
ORCA_CLOUD_API_URL=https://relay.example.com
ORCA_CLOUD_CLIENT_ID=orca-desktop
ORCA_RELAY_URL=https://relay.example.com
```

The relay uses the local issuer and local JWKS defaults. Sign in with the configured `relay-auth` administrator; follow [`cloud/apps/relay-auth/README.md`](../cloud/apps/relay-auth/README.md) for setup details. Headless `orca-ide serve` uses the `/v1/server-sign-in/*` approval flow, routed by this deployment's Caddy configuration. This mode changes account identity; connectors and bots attached to an official account may need migration or removal first. The relay-auth service stays running in either compose mode.
