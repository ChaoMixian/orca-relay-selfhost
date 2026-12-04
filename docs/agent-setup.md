# Agent setup runbook: self-hosted Orca mobile relay

## Read first

Bring up a public HTTPS relay on the user's VPS, connect their Orca desktop to it, and pair their phone. This is an executable runbook; see [`docs/self-hosting.md`](self-hosting.md) for background and compatibility details. Use **hybrid mode** by default: preserve the official Orca account and use the official issuer/JWKS while replacing only the relay. Do not switch account identity unless the user explicitly requests it and understands the compatibility implications.

## Inputs to collect before starting

Ask for and confirm all of the following. Do not guess missing values.

- A domain name resolving to the VPS, or permission for the user to register one.
- VPS access: SSH host, username, and an available key/access path; alternatively, identify the cloud console and the authorized browser session to use.
- Public HTTPS port (default `443`). If 443 is occupied or local requirements make it unavailable (for example, an unfiled domain on a mainland China VPS), agree on an alternate such as `8443`.
- Desktop host type: Mac or headless Linux, plus how you can execute commands on it.
- VPS public IP, if not discoverable through the authorized server/cloud interface.

Never ask the user to paste passwords, private keys, or API tokens into chat. Use an authorized secret store or the user's logged-in session.

## Division of labour

| Agent does | User must do personally |
|---|---|
| Run shell commands over SSH; configure `.env`; run Docker Compose; run Mac `launchctl`/write plist/restart Orca; use browser automation for cloud firewall/security-group and DNS records; perform all technical verification. | Log into cloud and domain registrar accounts and complete MFA; pay, complete identity checks or domain filing; accept macOS privacy/authorization prompts; sign into the Orca account when required; scan the QR code with the phone. |

When a user-only action is required, stop. Explain exactly what action is needed, wait for the user to confirm completion, then run the relevant checkpoint. Do not attempt to bypass authentication, payment, authorization, or QR pairing.

## Tooling

Prefer an official cloud-provider CLI or DNS-provider API when one is available and authorized. Otherwise use any browser-automation tool that can drive the user's already logged-in browser session (for example, a Playwright-driven browser or an agent-provided browser tool) for cloud consoles and DNS panels. Do not ask the user to paste passwords or tokens into chat. Verify saved DNS/firewall settings rather than assuming a successful click means they took effect.

## Steps with checkpoints

### 1. Configure DNS

**Do:** Create or update an A record for the chosen domain pointing to the VPS public IPv4 address. Use the provider CLI/API or logged-in browser automation. If the user must authenticate, stop for them to log in and complete MFA.

**Verify:** Run from a machine with DNS access:

```sh
dig +short <domain>
```

**Expected:** The output includes the VPS public IP. If it does not, stop and report the observed result; do not proceed on an assumed DNS update.

### 2. Open firewall and security-group ports

**Do:** Allow inbound TCP port `80` (Caddy ACME HTTP-01 certificate issuance) and the agreed public HTTPS port (normally `443`) in both the cloud security group/firewall and the host firewall, where applicable. Use provider CLI/API first, otherwise the logged-in browser. Keep unrelated ports closed.

**Verify:** After the compose stack is running in step 3, run from outside the VPS:

```sh
curl -sI --max-time 10 http://<domain>
```

**Expected:** An HTTP response is returned (any HTTP status line demonstrates reachability). If there is no response, stop and investigate the DNS/firewall path; certificate issuance requires reachable port 80.

### 3. Prepare and start the VPS stack

**Do:** Install Docker Engine and the Compose plugin using the VPS distribution's official instructions. Clone this repository or copy `cloud/self-hosted/` with its required build context; the simplest path is to clone the repository. On the server:

```sh
cd <repository>/cloud/self-hosted
cp .env.example .env
chmod 600 .env
```

Set `.env` fields according to [`cloud/self-hosted/README.md`](../cloud/self-hosted/README.md) and [`.env.example`](../cloud/self-hosted/.env.example): `ORCA_DOMAIN`, `ORCA_AUTH_EMAIL`, `ORCA_AUTH_ADMIN_SECRET`, and `ORCA_RELAY_ASSIGNMENT_SIGNING_KEY`. Generate each secret separately on the server with `openssl rand -base64 48`; write the values directly to the protected file and never print them into chat or logs. For hybrid mode set both:

```dotenv
ORCA_RELAY_AUTH_ISSUER=https://login.onorca.dev
ORCA_RELAY_JWKS_URL=https://login.onorca.dev/.well-known/jwks.json
```

For a non-443 HTTPS port, include it in `ORCA_DOMAIN` (for example `relay.example.com:8443`) and set `ORCA_HTTPS_PORT=8443`. The Compose file uses `ORCA_DOMAIN` to form the public relay URL, so omitting the port advertises the wrong address. Do not invent environment variables; use the referenced example and compose configuration. Then run:

```sh
docker compose up -d --build
```

**Verify:** From the deployment directory run:

```sh
docker compose ps
```

**Expected:** Services report `running` (the one-shot `relay-data-owner` service may have completed successfully rather than remain running). Then test the health endpoint through Caddy:

```sh
curl --fail --silent --show-error https://<domain>[:port]/healthz
```

**Expected:** Exit status 0 and a successful HTTP response. Use `/healthz`, not `/health`: Caddy routes `/healthz` to `relay-auth`, while `/health` is a relay route that is not exposed on that path by the self-hosted Caddy configuration. For non-default HTTPS ports, replace `[:port]` with `:8443` (or the chosen port). Also repeat the external port-80 checkpoint from step 2 now that Caddy is running. Do not proceed if DNS, certificate issuance, or health verification fails.

### 4. Configure the desktop host

#### Mac

**Do:** First identify the installed app and confirm the user's authorization as needed:

```sh
ls /Applications | grep -i orca
```

Use the actual installed app name below; if Orca is not in `/Applications`, locate it with the user rather than guessing. On the Mac, set the current login session's relay URL:

```sh
launchctl setenv ORCA_RELAY_URL https://<domain>[:port]
```

For persistence across login, create `~/Library/LaunchAgents/dev.orca.relay-env.plist` using the XML in the Mac section of [`docs/self-hosting.md`](self-hosting.md), replacing the example URL. Load it:

```sh
launchctl load ~/Library/LaunchAgents/dev.orca.relay-env.plist
```

Keep the Mac awake and connected to the network; use macOS power settings or `caffeinate` as appropriate. Fully quit and reopen Orca. For the app named Orca, the documented commands are:

```sh
osascript -e 'quit app "Orca"'
open -a Orca
```

Run the quit command before reopening; if macOS presents an authorization prompt, stop for the user. The app's name may differ, so use the name discovered above.

**Verify:**

```sh
launchctl getenv ORCA_RELAY_URL
```

**Expected:** It prints exactly `https://<domain>[:port]`. Then inspect relay output from the server:

```sh
docker compose logs --since=10m relay
```

**Expected:** New connection activity is visible after Orca restarts. Do not claim a specific connection keyword unless one is confirmed for the running version; if none is reliable, report that you checked for new connection records. Mac instructions are derived from code and have not been tested on a physical Mac.

#### Linux headless variant

**Do:** For `orca-ide serve` running as a systemd user unit, identify its actual unit name and add a drop-in:

```sh
systemctl --user edit <unit>
```

Set:

```ini
[Service]
Environment=ORCA_RELAY_URL=https://<domain>[:port]
```

Then apply and restart:

```sh
systemctl --user daemon-reload
systemctl --user restart <unit>
```

If the Orca build reports that three cloud configuration values are required, stop and follow the compatibility condition below; do not silently switch account configuration.

**Verify:**

```sh
systemctl --user show <unit> -p Environment
```

**Expected:** The output contains `ORCA_RELAY_URL=https://<domain>[:port]`.

### 5. Pair the phone (user action)

**Do:** Stop and ask the user to sign into Orca on the desktop if necessary, generate a fresh mobile QR code, and scan it using their phone. The QR invitation may expire, so have them scan promptly. Do not scan on the user's behalf.

**Verify:** Ask the user to confirm that the phone can see the desktop session. Do not mark pairing complete without that confirmation.

## Stop conditions

Stop and report the observed failure instead of bypassing it when:

- DNS does not resolve to the VPS IP.
- Port 80 is unreachable and ACME certificate issuance fails.
- `https://<domain>[:port]/healthz` fails.
- Orca reports that three values are required (`ORCA_CLOUD_API_URL`, `ORCA_CLOUD_CLIENT_ID`, and `ORCA_RELAY_URL`). This indicates a build with the upstream #46239 configuration behavior. Read the compatibility section of [`docs/self-hosting.md`](self-hosting.md) and ask the user before changing course. Do not set all three values as an automatic workaround: custom-server mode can affect connectors/bots and other services associated with the official account.
- Any step requires user login, MFA, payment, identity/filing, macOS authorization, Orca account sign-in, or phone scanning. Pause for the user, then verify after their confirmation.

## Rollback

- **Server:** From `cloud/self-hosted/`, run `docker compose down`.
- **Mac:** Run `launchctl unsetenv ORCA_RELAY_URL`, remove `~/Library/LaunchAgents/dev.orca.relay-env.plist` (and unload it first with `launchctl unload ~/Library/LaunchAgents/dev.orca.relay-env.plist` if loaded), fully reopen Orca, and pair the phone again.
- **Linux:** Remove the unit drop-in, then run `systemctl --user daemon-reload` and restart the unit.

Confirm with the user before removing server state or data volumes; `docker compose down` does not remove named volumes.

## Report back to the user

Report the configured domain and HTTPS port, every checkpoint and its observed result, which steps the user completed personally, any unresolved issues, and the rollback commands above. Do not include secret values or raw logs. State clearly that the Mac procedure has not been tested on a physical Mac.
