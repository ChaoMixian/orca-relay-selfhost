import { randomInt, timingSafeEqual } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { Hono, type Context } from 'hono'
import { z } from 'zod'

// Client contract source: Orca 1.4.274, /opt/Orca/resources/app.asar.unpacked/out/main/chunks/orcad-retained-source-DFyWp_Ra.js
// (probe Zut, start tdt, poll ndt, parse idt/odt, redirect path fdt). Field names are verbatim; do not rename.

type ServiceConfig = { issuer: string; clientId: string; secret: string; userId: string; email: string; upstream?: unknown }
export type ServerSignInContext = {
  db: DatabaseSync
  config: ServiceConfig
  token: () => string
  hash: (value: string) => string
  equal: (a: string, b: string) => boolean
  rate: (c: Context, scope?: string, globalLimit?: number, limit?: number) => { limited: boolean; failure: () => void }
  audit: (reason: string) => void
}

const str = z.string().min(1).max(2048)
const start = z.object({
  clientId: str,
  scope: str,
  codeChallenge: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  codeChallengeMethod: z.literal('S256'),
  state: str,
  nonce: str,
  localProfileId: str,
  machineLabel: z.string().min(1).max(256),
  machinePlatform: str
})
const identify = z.object({ requestId: str, claimToken: str })
const expiresInSeconds = 600
const intervalSeconds = 5
const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
const escapeHtml = (value: string) => value.replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]!)
const randomUserCode = () => Array.from({ length: 9 }, (_, index) => index === 4 ? '-' : alphabet[randomInt(36)]!).join('')
const readJson = async (request: Request) => { try { return await request.json() } catch { return null } }

type SignInRow = { claim_hash: string; challenge: string; nonce: string; state: string; profile: string; user_code: string; machine_label: string; machine_platform: string; expires: number; status: string }

export const registerServerSignIn = (app: Hono, ctx: ServerSignInContext) => {
  ctx.db.exec(`CREATE TABLE IF NOT EXISTS server_sign_in_requests (id_hash TEXT PRIMARY KEY, claim_hash TEXT NOT NULL, challenge TEXT NOT NULL, nonce TEXT NOT NULL, state TEXT NOT NULL, profile TEXT NOT NULL, user_code TEXT NOT NULL, machine_label TEXT NOT NULL, machine_platform TEXT NOT NULL, expires INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending')`)
  const redirectUri = `${ctx.config.issuer}/v1/desktop/auth/server-sign-in/code`
  const reject = (error: string, status: 400 | 401 | 404 | 429 | 501 = 400) => Response.json({ error }, { status, headers: { 'Cache-Control': 'no-store' } })
  const page = (c: Context, status: 200 | 404 | 410 | 501, html: string) => {
    c.header('Referrer-Policy', 'no-referrer')
    c.header('Content-Security-Policy', "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
    c.status(status)
    return c.html(html)
  }
  const message = (text: string) => `<!doctype html><title>Orca sign in</title><h1>Orca sign in</h1><p>${text}</p>`
  const row = (requestId: string) => ctx.db.prepare('SELECT * FROM server_sign_in_requests WHERE id_hash=?').get(ctx.hash(requestId)) as SignInRow | undefined
  // stored claim_hash is hash(claimToken); compare digest-to-digest (ctx.equal would hash both sides again)
  const matchesClaim = (claimToken: string, claimHash: string) => timingSafeEqual(Buffer.from(ctx.hash(claimToken)), Buffer.from(claimHash))
  const identified = (requestId: string, claimToken: string) => { const found = row(requestId); return found && matchesClaim(claimToken, found.claim_hash) ? found : undefined }
  const knownClient = (clientId: string) => clientId === 'orca-server' || clientId === ctx.config.clientId
  const adminSecretMode = () => !ctx.config.upstream && !!ctx.config.secret

  app.get('/v1/desktop/auth/clients/:id', c => knownClient(c.req.param('id')) ? c.json({ ok: true }) : reject('unknown_client', 404))

  app.post('/v1/server-sign-in/requests', async c => {
    if (!adminSecretMode()) return reject('server_sign_in_requires_admin_secret', 501)
    const limiter = ctx.rate(c, 'server_sign_in_requests', Infinity, 30)
    if (limiter.limited) return reject('rate_limited', 429)
    limiter.failure()
    const input = start.safeParse(await readJson(c.req.raw))
    if (!input.success || !knownClient(input.data.clientId)) return reject('invalid_request')
    const requestId = ctx.token(), claimToken = ctx.token(), code = randomUserCode()
    ctx.db.prepare('INSERT INTO server_sign_in_requests (id_hash,claim_hash,challenge,nonce,state,profile,user_code,machine_label,machine_platform,expires) VALUES (?,?,?,?,?,?,?,?,?,?)').run(ctx.hash(requestId), ctx.hash(claimToken), input.data.codeChallenge, input.data.nonce, input.data.state, input.data.localProfileId, code, input.data.machineLabel, input.data.machinePlatform, Date.now() + expiresInSeconds * 1000)
    ctx.audit('server_sign_in_requested')
    return c.json({ requestId, claimToken, userCode: code, verificationUrl: `${ctx.config.issuer}/v1/server-sign-in/approve?request=${encodeURIComponent(requestId)}`, intervalSeconds, expiresInSeconds })
  })

  app.post('/v1/server-sign-in/requests/poll', async c => {
    const input = identify.safeParse(await readJson(c.req.raw))
    if (!input.success) return reject('invalid_request')
    const found = identified(input.data.requestId, input.data.claimToken)
    if (!found) return reject('unknown_request', 404)
    if (found.expires < Date.now()) return c.json({ status: 'expired' })
    if (found.status === 'pending' || found.status === 'denied') return c.json({ status: found.status })
    const code = ctx.token()
    ctx.db.prepare('INSERT INTO codes (hash,challenge,nonce,state,redirect,profile,expires,user_id,email,name,email_verified) VALUES (?,?,?,?,?,?,?,?,?,?,?)').run(ctx.hash(code), found.challenge, found.nonce, found.state, redirectUri, found.profile, Date.now() + 300_000, ctx.config.userId, ctx.config.email, '', 0)
    ctx.db.prepare('DELETE FROM server_sign_in_requests WHERE id_hash=?').run(ctx.hash(input.data.requestId))
    return c.json({ status: 'approved', code, redirectUri })
  })

  app.post('/v1/server-sign-in/requests/close', async c => {
    const input = identify.safeParse(await readJson(c.req.raw))
    if (!input.success) return reject('invalid_request')
    if (!identified(input.data.requestId, input.data.claimToken)) return reject('unknown_request', 404)
    ctx.db.prepare('DELETE FROM server_sign_in_requests WHERE id_hash=?').run(ctx.hash(input.data.requestId))
    return c.json({ ok: true })
  })

  app.get('/v1/server-sign-in/approve', c => {
    if (!adminSecretMode()) return page(c, 501, message('Server sign-in requires admin-secret mode.'))
    const requestId = c.req.query('request') ?? ''
    const found = row(requestId)
    if (!found) return page(c, 404, message('This sign-in request is unknown. Open the link shown by Orca on your server again.'))
    if (found.expires < Date.now()) return page(c, 410, message('This sign-in request has expired. Start again on your server.'))
    if (found.status !== 'pending') return page(c, 200, message(`Sign-in code ${escapeHtml(found.user_code)} was already ${found.status}.`))
    return page(c, 200, `<!doctype html><title>Orca sign in</title><h1>Approve server sign-in</h1><p>Approve sign-in code <strong>${escapeHtml(found.user_code)}</strong> from <strong>${escapeHtml(found.machine_label)}</strong> (${escapeHtml(found.machine_platform)}).</p><form method="post"><input type="hidden" name="request" value="${escapeHtml(requestId)}"><label>Admin secret <input type="password" name="secret" required autofocus></label> <button name="action" value="approve">Approve</button> <button name="action" value="deny">Deny</button></form>`)
  })

  app.post('/v1/server-sign-in/approve', async c => {
    const limiter = ctx.rate(c, 'server_sign_in_approve')
    if (limiter.limited) return reject('rate_limited', 429)
    let form: Record<string, unknown>
    try { form = await c.req.parseBody() } catch { return reject('invalid_request') }
    if (typeof form.request !== 'string' || typeof form.secret !== 'string' || (form.action !== 'approve' && form.action !== 'deny')) return reject('invalid_request')
    const found = row(form.request)
    if (!found) return page(c, 404, message('This sign-in request is unknown. Open the link shown by Orca on your server again.'))
    if (found.expires < Date.now()) return page(c, 410, message('This sign-in request has expired. Start again on your server.'))
    if (found.status !== 'pending') return page(c, 200, message(`Sign-in code ${escapeHtml(found.user_code)} was already ${found.status}.`))
    if (!ctx.equal(form.secret, ctx.config.secret)) { limiter.failure(); ctx.audit('secret_invalid'); return reject('invalid_credentials', 401) }
    const approved = form.action === 'approve'
    ctx.db.prepare('UPDATE server_sign_in_requests SET status=? WHERE id_hash=?').run(approved ? 'approved' : 'denied', ctx.hash(form.request))
    ctx.audit(approved ? 'server_sign_in_approved' : 'server_sign_in_denied')
    return page(c, 200, message(`Sign-in code ${escapeHtml(found.user_code)} ${approved ? 'approved' : 'denied'}. You can close this page.`))
  })

  app.get('/v1/desktop/auth/server-sign-in/code', c => page(c, 200, message('This address is only used internally during Orca sign-in. There is nothing to show here.')))
}
