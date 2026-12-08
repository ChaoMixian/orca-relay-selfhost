# orca-relay (Go, single binary)

A single-binary Go implementation of the self-hosted Orca mobile relay used in
**hybrid mode**: the official Orca account, token issuer and JWKS stay in place,
and only the relay is replaced.

It implements the wire contract of the vendored TypeScript relay for one
combined cell:

- `GET /health`, `GET /ready`
- `GET /v1/regions`, `POST /v1/assign`, `POST /v1/resolve`
- `WS /v1/host/control` — relay token (ES256/JWKS) auth, X25519 challenge and
  HMAC proof, invite minting, credential install/rotate, resume confirmation,
  device revocation, ping/pong liveness
- `WS /v1/host/data/{connId}` — host data leg for one admitted phone
- `WS /v1/connect/{relayHostId}` — phone invite/resume admission and opaque
  frame splice (text and binary preserved)
- `/v1/admin` stays unreachable (404), matching the Caddy rule in the Compose
  deployment

State is a single atomically rewritten JSON file (`state.json`, mode 0600) under
`ORCA_RELAY_DATA_DIR`: assignments, invites, device resume credentials,
connection bases, idempotent install/confirm results and rate windows.

## Not implemented

This is a self-hosting subset, not a replacement for the hosted fleet:

- director/cell split, multi-cell placement, regional rehome, relay edge
- the bundled `relay-auth` service (secret/OIDC sign-in); hybrid mode does not
  need it, and `authenticated-direct` credential installs are refused
- PostgreSQL, admin APIs, observability/metrics endpoints, Cloud Run hooks
- draining/admin-driven migration

## Build

```sh
cd relay
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o dist/orca-relay-linux-amd64 .
```

The result is a statically linked ~7 MB binary with no runtime dependencies.

## Deploy (bare metal, behind an existing reverse proxy)

```sh
useradd --system --home /var/lib/orca-relay --shell /usr/sbin/nologin orca-relay
install -D -m 755 dist/orca-relay-linux-amd64 /opt/orca-relay/orca-relay
install -D -m 600 deploy/orca-relay.env.example /opt/orca-relay/orca-relay.env   # then fill it in
install -m 644 deploy/orca-relay.service /etc/systemd/system/orca-relay.service
mkdir -p /var/lib/orca-relay && chown orca-relay:orca-relay /var/lib/orca-relay && chmod 700 /var/lib/orca-relay
systemctl daemon-reload && systemctl enable --now orca-relay
curl --fail http://127.0.0.1:8780/health
```

The process listens on `127.0.0.1:8780` and expects TLS termination in front of
it. With 1Panel/OpenResty, create a proxy site for the relay hostname and use:

```nginx
location ^~ /v1/admin {
    return 404;
}

location ^~ / {
    proxy_pass http://127.0.0.1:8780;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $http_connection;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    client_max_body_size 64k;
}
```

The WebSocket upgrade headers and long read timeout are required: the phone
leg is a WebSocket and the host leg is a second WebSocket.

## Desktop / phone

Point the desktop at the relay (`ORCA_RELAY_URL=https://relay.example.com`, plus
the official `ORCA_CLOUD_API_URL`/`ORCA_CLOUD_CLIENT_ID` when the Orca build
requires all three), fully restart Orca, then regenerate the pairing QR code in
**Settings → Mobile**. The relay verifies desktop tokens against
`https://login.onorca.dev/.well-known/jwks.json`.
