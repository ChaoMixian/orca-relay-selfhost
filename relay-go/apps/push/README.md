# push (Go port)

Push gateway: host challenge/session authentication, phone device registration,
durable per-host delivery queue, APNs/FCM providers, badge totals and startup
pruning. This package is a faithful Go port of `cloud/apps/push` (the
TypeScript source is the specification) and uses
`relay-go/packages/push-contract` and `relay-go/packages/cloud-database`.

## Run

From the Go module root (`relay-go/`):

```sh
go run ./apps/push
# or
go build -o push ./apps/push && ./push
```

Tests:

```sh
go test ./packages/push-contract/... ./packages/cloud-database/... ./apps/push/...
go vet ./packages/push-contract/... ./packages/cloud-database/... ./apps/push/...
```

## Environment

Same contract as the TypeScript image (`PORT` default `8080`; the former
`NODE_ENV=production` has no Go runtime effect). Empty values other than
`ORCA_PUSH_MODE` count as unset.

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `ORCA_PUSH_MODE` | no | `active` | `active`, or `validation` (read-only database, all routes except `/health` and `/ready` answer 503 `validation_only`, no worker/pruning). |
| `PORT` | no | `8080` | Listen port (positive integer). |
| `ORCA_PUSH_PUBLIC_URL` | yes | — | Canonical public gateway origin used as the challenge transcript `gatewayOrigin`. Exact origin only: no path, query, fragment or trailing slash; HTTPS unless loopback (`127.0.0.1`, `localhost`, `::1`) HTTP. |
| `ORCA_PUSH_DATABASE_URL` | no | — | PostgreSQL URL. Unset uses SQLite at `$ORCA_PUSH_DATA_DIR/orca-push.sqlite` with WAL. |
| `ORCA_PUSH_DATA_DIR` | no | `./data/push` | SQLite data directory (created if missing). |
| `ORCA_PUSH_DATABASE_POOL_MAX` | no | `10` | PostgreSQL pool size (1–100). Workers/pruners reserve one connection for request-path lookups. |
| `ORCA_PUSH_APNS_KEY` | iOS | — | APNs auth key PEM text (PKCS#8 or SEC1 EC). |
| `ORCA_PUSH_APNS_KEY_ID` | iOS | — | 10 uppercase letters/digits. |
| `ORCA_PUSH_APPLE_TEAM_ID` | iOS | — | 10 uppercase letters/digits. All three APNs values must be set together. |
| `ORCA_PUSH_APNS_TOPIC` | no | `com.stably.orca.mobile` | APNs topic (1–255 characters). |
| `ORCA_PUSH_FCM_PROJECT_ID` | yes | — | FCM project, `^[a-z0-9-]{4,64}$`. |
| `ORCA_PUSH_TRUSTED_PROXY_HOPS` | no | `0` | Proxy hops appended after the client in `x-forwarded-for` (0–8). |

## Endpoints

| Method | Path | Auth | Behavior |
| --- | --- | --- | --- |
| GET | `/health` | none | `{"ok":true,"pushProtocol":1,"deliveryProtocol":2,"mode":"…"}` (unconditional). |
| GET | `/ready` | unauth IP limit | Database reachability cached 10 s. `503 {"error":"dependency_unavailable"}` when unreachable. |
| POST | `/v1/host/challenge` | unauth IP limit + 16 KiB body | Host X25519 challenge; `400 invalid_request` for bad keys. |
| POST | `/v1/host/session` | unauth IP limit + 16 KiB body | Proof -> bearer session (`401 invalid_challenge` / `invalid_proof`). |
| POST | `/v1/devices` | bearer + IP/host limits + 16 KiB body | Register/renew a phone; `409 too_many_devices` at 64 per host. |
| DELETE | `/v1/devices/{registrationId}` | bearer + IP/host limits | `204`, `404 not_found` when not owned; removal badge sent after response. |
| GET | `/v1/devices` | bearer + IP/host limits | `{"devices":[{"registrationId","deviceId","platform","dead"}]}`. |
| POST | `/v1/send` | bearer + IP/host limits + 16 KiB body | Queue notifications or record badge counts; `{"results":[…]}`. |

Errors: `400 invalid_request`, `401 invalid_token` / `session_expired`, `413
request_too_large`, `429 rate_limited`, `503 busy` (`Retry-After: 1`), `503
shutting_down`, `500 internal`. Bodies are JSON (`{"error":"…"}`).

Rate limits per instance: 30 unauthenticated challenge/session/ready requests
per IP per minute; 6,000 authenticated requests per IP per minute; 600 per host
per minute; invalid bearer attempts 30 per IP per minute; host events 300 per
15-minute window (badge updates included).

## Runtime substitutions and missing upstream APIs

- **APNs HTTP/2**: `net/http` with ALPN HTTP/2 and a per-host idle-connection
  pool replaces the explicit `node:http2` session cache. Wire headers and
  `aps`/`orca` bodies are unchanged.
- **FCM credentials**: `google-auth-library` is not a pinned dependency, so
  Application Default Credentials are read directly: service-account JSON from
  `GOOGLE_APPLICATION_CREDENTIALS` (RS256 JWT exchange) or the GCE metadata
  server, cached until 60 s before expiry. `gcloud` user ADC, workforce/
  external-account and impersonation credential types are not implemented.
- **PostgreSQL pool**: a small pgx connection pool replaces `pgxpool` so the
  module stays on its pinned direct dependencies; pool size, timeouts,
  advisory locks, retry codes and read-only mode are unchanged.
- **PostgreSQL client-error listener**: `pgx` has no pool-level `error` event;
  `clouddatabase.AbsorbPostgresClientErrors` is retained as a no-op because
  query errors return to callers and failed connections are discarded on
  release.
- **afterCommit async callbacks**: callbacks are `func()`; a panic is logged as
  `orca_cloud_database_after_commit_failed` and ignored, like a rejected TS
  promise.
