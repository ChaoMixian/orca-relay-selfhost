# orca-relay

## If you were asked to deploy this relay for a user

Read [`docs/agent-setup.md`](docs/agent-setup.md) and follow its checkpoints. It is the deployment runbook; do not infer deployment steps from contributor guidance.

## Contributing to this repo

- Vendored upstream code lives in `cloud/` and `src/packages/process-host/`; keep diffs minimal and list every local change in `CHANGES.md`.
- Package manager inside `cloud/` is pnpm (pinned by `cloud/package.json` packageManager). Run relay-auth tests with `cd cloud && pnpm --filter @orca-cloud/relay-auth test`.
- Never commit `.env` files or secrets.
