# relay-auth (Go port)

Self-hosted, single-tenant authentication service that issues Orca relay
host-control tokens. This package is a faithful Go port of
`cloud/apps/relay-auth` (the TypeScript source is the specification).

It supports an administrator secret or an upstream OIDC provider, persists
codes/sessions/refresh tokens in SQLite, serves ES256 JWKS and mints
five-minute relay JWTs. Serve it behind HTTPS with a trusted reverse proxy;
packaged desktop builds reject plain HTTP.

## Run

From the Go module root (`relay-go/`):

```sh
go run ./apps/relay-auth
# or
go build -o relay-auth ./apps/relay-auth && ./relay-auth
```

`apps/relay-auth` is `package main`; the handler, service, upstream OIDC client
and server-sign-in routes live alongside `main.go` and are exercised by the
package tests.

Tests:

```sh
go test ./apps/relay-auth/...
go vet ./apps/relay-auth/...
```

## Environment

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `PORT` | no | `8080` | Listen port (1–65535). |
| `ORCA_AUTH_ISSUER` | yes | — | Canonical public HTTPS origin, or loopback HTTP for development. Must equal the relay's `ORCA_RELAY_AUTH_ISSUER`. No path, query, fragment or trailing slash. |
| `ORCA_AUTH_CLIENT_ID` | no | `orca-desktop` | Desktop client ID (1–2048 characters). |
| `ORCA_AUTH_ADMIN_SECRET` | secret mode | — | Randomly generated secret of at least 32 characters. |
| `ORCA_AUTH_EMAIL` | secret mode | — | Administrator email. |
| `ORCA_AUTH_USER_ID` | no | `admin` | Stable administrator user ID. |
| `ORCA_AUTH_DATA_DIR` | no | `./data/relay-auth` | Persistent directory holding `sessions.sqlite` and the generated `signing-key.pem`. Created with mode `0700`. |
| `ORCA_AUTH_SIGNING_KEY_FILE` | no | — | Optional PEM PKCS#8 P-256 private key. Otherwise a key is generated in the data directory on first start. Must not be group/world accessible. |
| `ORCA_AUTH_PREVIOUS_PUBLIC_KEY_FILE` | no | — | Optional PEM SPKI public key retained in JWKS during rotation. |
| `ORCA_AUTH_TRUST_PROXY` | no | `false` | `true` only when every client reaches the service through a trusted proxy that overwrites the rightmost `X-Forwarded-For` address. |
| `ORCA_AUTH_UPSTREAM_ISSUER` | upstream mode | — | Provider's exact HTTPS issuer (paths and a terminal slash preserved; credentials, query and fragment rejected). Enables upstream OIDC. |
| `ORCA_AUTH_UPSTREAM_CLIENT_ID` | upstream mode | — | Provider application ID. |
| `ORCA_AUTH_UPSTREAM_CLIENT_SECRET` | no | — | Confidential-client secret; omit for public clients. |
| `ORCA_AUTH_UPSTREAM_TOKEN_ENDPOINT_AUTH_METHOD` | no | discovery | `client_secret_basic` or `client_secret_post`. Defaults to the first method advertised by discovery (`client_secret_basic` when the list is omitted). |
| `ORCA_AUTH_UPSTREAM_ALLOWED_EMAILS` | conditional | — | Comma-separated, case-insensitive email allowlist. |
| `ORCA_AUTH_UPSTREAM_ALLOWED_DOMAINS` | conditional | — | Comma-separated, case-insensitive domain allowlist. |
| `ORCA_AUTH_UPSTREAM_ALLOW_ANY` | conditional | `false` | `true` explicitly permits every verified email when both allowlists are empty. |
| `ORCA_AUTH_UPSTREAM_ALLOW_CROSS_ORIGIN` | no | `false` | `true` permits provider endpoints on a different origin than the issuer. |
| `ORCA_AUTH_UPSTREAM_KEEP_SECRET_LOGIN` | no | `false` | `true` keeps administrator-secret login alongside OIDC. |

Without an upstream issuer, `ORCA_AUTH_ADMIN_SECRET` (≥ 32 characters) and
`ORCA_AUTH_EMAIL` are required. With an upstream issuer, at least one allowlist
entry is required unless `ORCA_AUTH_UPSTREAM_ALLOW_ANY=true`. Keep
`ORCA_AUTH_UPSTREAM_KEEP_SECRET_LOGIN=true` requires both secret and email.

For rotation: preserve the old public key
(`openssl pkey -in signing-key.pem -pubout -out previous.pem`), point
`ORCA_AUTH_PREVIOUS_PUBLIC_KEY_FILE` at it, replace the private key with a
fresh PKCS#8 P-256 key and restart. Do not delete the SQLite database or
signing key on restart. Run one auth instance only; rate limiting and key
initialization are not coordinated across instances.

## Endpoints

- `GET /v1/desktop/auth/authorize` — browser sign-in (admin secret form), or
  redirect to the upstream provider.
- `POST /v1/desktop/auth/authorize` — submits the admin secret as form field
  `secret`.
- `GET /v1/desktop/auth/upstream/callback` — OIDC redirect target.
- `POST /v1/desktop/auth/session` — exchanges a one-time authorization code
  (PKCE S256, all bindings checked) for access and refresh credentials.
- `POST /v1/desktop/auth/refresh` — rotates the refresh token, with a 60-second
  replay grace; later reuse revokes the session family.
- `POST /v1/desktop/auth/capabilities`, `/org`, `/profile`, `/logout`,
  `/relay-token`, `/connector-token` — bearer-token endpoints. `/org` rejects
  with `organization_not_found`; `/connector-token` answers
  `connector_disabled` (501).
- `GET /v1/desktop/auth/clients/{clientId}` — server-sign-in capability probe.
- `POST /v1/server-sign-in/requests`, `/requests/poll`, `/requests/close`,
  `GET|POST /v1/server-sign-in/approve` — headless approve-in-browser flow
  (admin-secret mode only; 501 otherwise).
- `GET /v1/desktop/auth/server-sign-in/code` — explanatory page.
- `GET /.well-known/jwks.json` — ES256 public JWKS (`public, max-age=300`).
- `GET /healthz` — `{ "ok": true }`.

All JSON POST responses are JSON; errors are `{ "error": "code" }`. Success
redirects use 303. Request bodies are limited to 8 KiB. Access credentials last
15 minutes; sessions and refresh credentials at most 30 days from sign-in.
Authorization codes and upstream states expire after five minutes; pending
server sign-in requests expire after 600 seconds and poll every five seconds.

## Notes

- Signing keys: P-256 / ES256; `kid` is the RFC 7638 JWK thumbprint.
- Refresh-token successors (used for the replay grace) are sealed with
  AES-256-GCM using a key derived from the admin secret, or the signing key when
  no admin secret is configured.
- Upstream relay subjects are `base64url(SHA-256(UTF-8 issuer)) + ":" + sub`.
  Email/display name come from the ID token, with a UserInfo fallback; the
  email source must assert `email_verified=true`. Allowlists are rechecked on
  refresh, profile creation, capabilities and relay-token issuance.
- SQLite schema and migration semantics match the TypeScript service
  (`codes`, `sessions`, `refresh`, `access`, `upstream_states`,
  `server_sign_in_requests`).
