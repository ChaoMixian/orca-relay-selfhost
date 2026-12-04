# Local changes on top of upstream

- Added bilingual self-hosting guides at `docs/self-hosting.md` and `docs/self-hosting.zh-CN.md`, linked from the root and self-hosted deployment READMEs.
- `cloud/self-hosted/compose.yaml`: made the relay issuer and JWKS URLs optionally overridable for hybrid mode while retaining upstream defaults.
- `cloud/apps/relay-auth`: added headless server sign-in (approve-in-browser) for `orca auth login` against headless `orca-ide serve`: new `server-sign-in.ts` with `/v1/desktop/auth/clients/:id` probe, `/v1/server-sign-in/requests[/poll|/close]`, `/v1/server-sign-in/approve` page and `GET /v1/desktop/auth/server-sign-in/code`; `service.ts` registers it and purges expired requests; admin-secret mode only (upstream OIDC answers 501). Tests in `server-sign-in.test.ts`; README "Headless server sign-in" section.
- `cloud/self-hosted/Caddyfile`: route `/v1/server-sign-in/*` to relay-auth.
