// Contract source: Orca 1.4.274, /opt/Orca/resources/app.asar.unpacked/out/main/chunks/orcad-retained-source-DFyWp_Ra.js
// (probe Zut -> GET /v1/desktop/auth/clients/{clientId}; start tdt -> POST /v1/server-sign-in/requests;
//  poll ndt -> POST /v1/server-sign-in/requests/poll; close rdt -> POST /v1/server-sign-in/requests/close;
//  approved code is exchanged at POST /v1/desktop/auth/session with redirect path fdt
//  /v1/desktop/auth/server-sign-in/code). JSON field names below are verbatim; do not rename.
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createHash } from 'node:crypto'
import { expect, it, vi } from 'vitest'
import { createService } from './service.js'

const setup = async (upstream?: { issuer: string; clientId: string; allowAny: boolean }) => {
  const dir = mkdtempSync(join(tmpdir(), 'relay-auth-ssi-'))
  const service = await createService({ issuer: 'https://auth.example', clientId: 'orca-desktop', secret: 'a'.repeat(32), email: 'admin@example.com', userId: 'admin', dataDir: dir, upstream })
  const post = (path: string, data: object) => service.app.request(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(data) })
  const form = (request: string, action: string, secret = 'a'.repeat(32)) => service.app.request('/v1/server-sign-in/approve', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ request, secret, action }) })
  const begin = async () => {
    const start = await post('/v1/server-sign-in/requests', { clientId: 'orca-server', scope: 'user', codeChallenge: 'c'.repeat(43), codeChallengeMethod: 'S256', state: 'st', nonce: 'no', localProfileId: 'prof', machineLabel: 'box', machinePlatform: 'linux' })
    expect(start.status).toBe(200)
    return await start.json() as { requestId: string; claimToken: string; userCode: string; verificationUrl: string; intervalSeconds: number; expiresInSeconds: number }
  }
  return { dir, service, post, form, begin }
}

it('serves headless server sign-in end to end: probe, request, pending, approval, session exchange', async () => {
  const { dir, service, post, form, begin } = await setup()
  try {
    expect((await service.app.request('/v1/desktop/auth/clients/orca-server')).status).toBe(200)
    expect((await service.app.request('/v1/desktop/auth/clients/orca-desktop')).status).toBe(200)
    expect((await service.app.request('/v1/desktop/auth/clients/other')).status).toBe(404)
    const verifier = 'b'.repeat(43)
    const start = await post('/v1/server-sign-in/requests', { clientId: 'orca-server', scope: 'user', codeChallenge: createHash('sha256').update(verifier).digest('base64url'), codeChallengeMethod: 'S256', state: 'st', nonce: 'no', localProfileId: 'prof', machineLabel: 'build-box', machinePlatform: 'linux' })
    expect(start.status).toBe(200)
    const request = await start.json() as { requestId: string; claimToken: string; userCode: string; verificationUrl: string; intervalSeconds: number; expiresInSeconds: number }
    expect(request.userCode).toMatch(/^[A-Z0-9]{4}-[A-Z0-9]{4}$/)
    expect(request.verificationUrl).toBe(`https://auth.example/v1/server-sign-in/approve?request=${encodeURIComponent(request.requestId)}`)
    expect(new URL(request.verificationUrl).origin).toBe('https://auth.example')
    expect(request.intervalSeconds).toBe(5)
    expect(request.expiresInSeconds).toBe(600)
    const poll = async () => { const response = await post('/v1/server-sign-in/requests/poll', { requestId: request.requestId, claimToken: request.claimToken }); return { status: response.status, json: await response.json() as Record<string, unknown> } }
    expect((await poll()).json).toEqual({ status: 'pending' })
    const approvalPage = await service.app.request(`/v1/server-sign-in/approve?request=${encodeURIComponent(request.requestId)}`)
    expect(approvalPage.status).toBe(200)
    expect(approvalPage.headers.get('referrer-policy')).toBe('no-referrer')
    const html = await approvalPage.text()
    expect(html).toContain(request.userCode)
    expect(html).toContain('build-box')
    expect((await form(request.requestId, 'approve', 'wrong-secret')).status).toBe(401)
    expect((await poll()).json).toEqual({ status: 'pending' })
    expect((await form(request.requestId, 'approve')).status).toBe(200)
    const approved = await poll()
    expect(approved.status).toBe(200)
    expect(approved.json).toEqual({ status: 'approved', code: expect.any(String), redirectUri: 'https://auth.example/v1/desktop/auth/server-sign-in/code' })
    const exchange = await post('/v1/desktop/auth/session', { code: approved.json.code, codeVerifier: verifier, nonce: 'no', state: 'st', redirectUri: 'https://auth.example/v1/desktop/auth/server-sign-in/code', localProfileId: 'prof' })
    expect(exchange.status).toBe(200)
    expect((await exchange.json() as { accessToken: string }).accessToken).toBeTruthy()
    expect((await post('/v1/desktop/auth/session', { code: approved.json.code, codeVerifier: verifier, nonce: 'no', state: 'st', redirectUri: 'https://auth.example/v1/desktop/auth/server-sign-in/code', localProfileId: 'prof' })).status).toBe(401)
    expect((await poll()).status).toBe(404)
  } finally { service.close(); rmSync(dir, { recursive: true, force: true }) }
})

it('ignores extra request fields, rejects unknown claim tokens and closes requests', async () => {
  const { dir, service, post, begin } = await setup()
  try {
    const request = await begin()
    expect(request.verificationUrl.startsWith('https://auth.example/')).toBe(true)
    const extras = await post('/v1/server-sign-in/requests', { clientId: 'orca-server', scope: 'user', codeChallenge: 'c'.repeat(43), codeChallengeMethod: 'S256', state: 'st', nonce: 'no', localProfileId: 'prof', machineLabel: 'box', machinePlatform: 'linux', previousUserId: 'u1', previousEmail: 'old@example.com', linkOwnerUserIds: ['a'], linkedBotNames: ['b'] })
    expect(extras.status).toBe(200)
    expect(await extras.json()).toMatchObject({ intervalSeconds: 5, expiresInSeconds: 600 })
    expect((await post('/v1/server-sign-in/requests/poll', { requestId: request.requestId, claimToken: 'wrong' })).status).toBe(404)
    expect((await post('/v1/server-sign-in/requests/poll', { requestId: 'nope', claimToken: 'x' })).status).toBe(404)
    expect((await post('/v1/server-sign-in/requests/close', { requestId: request.requestId, claimToken: request.claimToken })).status).toBe(200)
    expect((await post('/v1/server-sign-in/requests/poll', { requestId: request.requestId, claimToken: request.claimToken })).status).toBe(404)
    expect((await post('/v1/server-sign-in/requests/close', { requestId: request.requestId, claimToken: request.claimToken })).status).toBe(404)
  } finally { service.close(); rmSync(dir, { recursive: true, force: true }) }
})

it('returns denied after explicit denial', async () => {
  const { dir, service, post, form, begin } = await setup()
  try {
    const request = await begin()
    const poll = async () => { const response = await post('/v1/server-sign-in/requests/poll', { requestId: request.requestId, claimToken: request.claimToken }); return { status: response.status, json: await response.json() as Record<string, unknown> } }
    expect((await form(request.requestId, 'deny')).status).toBe(200)
    expect((await poll()).json).toEqual({ status: 'denied' })
    expect((await poll()).json).toEqual({ status: 'denied' })
    expect((await form(request.requestId, 'approve')).status).toBe(200)
    expect((await poll()).json).toEqual({ status: 'denied' })
  } finally { service.close(); rmSync(dir, { recursive: true, force: true }) }
})

it('expires pending requests after 600 seconds', async () => {
  const { dir, service, post, form, begin } = await setup()
  try {
    const request = await begin()
    const clock = vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 600_001)
    try {
      const poll = await post('/v1/server-sign-in/requests/poll', { requestId: request.requestId, claimToken: request.claimToken })
      expect(poll.status).toBe(200)
      expect(await poll.json()).toEqual({ status: 'expired' })
      expect((await form(request.requestId, 'approve')).status).toBe(410)
    } finally { clock.mockRestore() }
  } finally { service.close(); rmSync(dir, { recursive: true, force: true }) }
})

it('rejects server sign-in when upstream OIDC is configured', async () => {
  const { dir, service, post } = await setup({ issuer: 'https://id.example', clientId: 'id-client', allowAny: true })
  try {
    const start = await post('/v1/server-sign-in/requests', { clientId: 'orca-server', scope: 'user', codeChallenge: 'c'.repeat(43), codeChallengeMethod: 'S256', state: 'st', nonce: 'no', localProfileId: 'prof', machineLabel: 'box', machinePlatform: 'linux' })
    expect(start.status).toBe(501)
    expect(await start.json()).toEqual({ error: 'server_sign_in_requires_admin_secret' })
    const approvalPage = await service.app.request('/v1/server-sign-in/approve?request=x')
    expect(approvalPage.status).toBe(501)
    expect(await approvalPage.text()).toContain('admin-secret mode')
  } finally { service.close(); rmSync(dir, { recursive: true, force: true }) }
})
