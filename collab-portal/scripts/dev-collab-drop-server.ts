/**
 * Isolated local Drop Box for live UI testing (never touches production data).
 * - Memory store (WL_USE_MEMORY_STORE), throwaway HMAC secret, localhost only.
 * - Real Bitcoin/EVM explorers; twitterapi.io is faked with a fixture so no credits are spent.
 *
 *   npx.cmd tsx scripts/dev-collab-drop-server.ts [port]
 */
import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { extname, join, normalize } from 'node:path'
import { randomBytes } from 'node:crypto'
import * as btc from '@scure/btc-signer'

process.env.WL_USE_MEMORY_STORE = 'true'
process.env.WL_HMAC_SECRET = randomBytes(32).toString('hex')
process.env.TWITTERAPI_IO_KEY = 'fixture-key'
delete process.env.BLOB_READ_WRITE_TOKEN
delete process.env.VERCEL_ENV
process.env.NODE_ENV = 'development'

const PORT = Number(process.argv[2] || 4319)
const ROOT = join(process.cwd(), 'public')

// ---- twitterapi.io fixture ----
const FOLLOWERS: Record<string, string[]> = {
  ordvibehq: ['bothfollow', 'vibeonly', 'Smoke_Test'],
  itssmokedev: ['bothfollow', 'smokeonly', 'smoke_test'],
}
const JUST_FOLLOWED = new Set(['justfollowed']) // not in snapshot, live check says yes
const GHOSTS = new Set(['ghostuser404']) // live check errors (handle does not exist)
export const followApiCalls: string[] = []
const realFetch = globalThis.fetch
globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url)
  if (url.hostname !== 'api.twitterapi.io') return realFetch(input, init)
  followApiCalls.push(url.pathname + url.search)
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  if (url.pathname === '/twitter/user/followers') {
    const acct = (url.searchParams.get('userName') || '').toLowerCase()
    const list = FOLLOWERS[acct] ?? []
    return json({
      followers: list.map((u) => ({ userName: u })),
      has_next_page: false,
      next_cursor: '',
      status: 'success',
    })
  }
  if (url.pathname === '/twitter/user/check_follow_relationship') {
    const src = (url.searchParams.get('source_user_name') || '').toLowerCase()
    const tgt = (url.searchParams.get('target_user_name') || '').toLowerCase()
    if (GHOSTS.has(src)) return json({ status: 'error', message: 'User not found' }, 400)
    if (src.startsWith('flaky')) return json({ status: 'error', message: 'internal error' }, 500) // X API hiccup
    return json({ status: 'success', data: { following: JUST_FOLLOWED.has(src) || (FOLLOWERS[tgt] ?? []).some((u) => u.toLowerCase() === src), followed_by: false } })
  }
  return json({ status: 'error', message: 'unknown' }, 404)
}) as typeof fetch

const { GET, POST } = await import('../api/wl/collab-drop.ts')
const checkFollows = await import('../api/wl/check-follows.ts')
const { mintCollabInviteToken } = await import('../server/wl/collab-invite.ts')

function freshTaproot(): string {
  const payment = btc.p2tr(btc.utils.pubSchnorr(randomBytes(32)))
  return payment.address as string
}
function freshEvm(): string {
  return `0x${randomBytes(20).toString('hex')}`
}

const invites = {
  any10: mintCollabInviteToken({ community: 'Local Test DAO', maxSpots: 10, rail: 'any' }).token,
  btc3: mintCollabInviteToken({ community: 'BTC Only Test', maxSpots: 3, rail: 'btc' }).token,
}

// Same CSP production serves on /check (vercel.json), so a CSP break shows up locally too
const vercelJson = JSON.parse(await readFile(join(process.cwd(), 'vercel.json'), 'utf8')) as {
  headers: { source: string; headers: { key: string; value: string }[] }[]
}
const CHECK_CSP =
  vercelJson.headers
    .find((h) => h.source === '/check')
    ?.headers.find((h) => h.key === 'Content-Security-Policy')?.value ?? ''

const TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.mp4': 'video/mp4',
  '.webp': 'image/webp',
  '.png': 'image/png',
  '.json': 'application/json',
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url || '/', `http://127.0.0.1:${PORT}`)
    if (url.pathname === '/api/wl/collab-drop' || url.pathname === '/api/wl/check-follows') {
      const chunks: Buffer[] = []
      for await (const c of req) chunks.push(c as Buffer)
      const headers = new Headers()
      for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v)
      const request = new Request(url.href, {
        method: req.method,
        headers,
        body: req.method === 'GET' || req.method === 'HEAD' ? undefined : Buffer.concat(chunks),
      })
      const isFollow = url.pathname === '/api/wl/check-follows'
      const out = isFollow
        ? req.method === 'POST'
          ? await checkFollows.POST(request)
          : await checkFollows.GET()
        : req.method === 'POST'
          ? await POST(request)
          : await GET(request)
      res.writeHead(out.status, Object.fromEntries(out.headers.entries()))
      res.end(Buffer.from(await out.arrayBuffer()))
      return
    }
    if (url.pathname === '/__mint') {
      // Dev-only: fresh throwaway invites for testers (this server never runs in production)
      const minted = mintCollabInviteToken({
        community: url.searchParams.get('community') || 'Local Test DAO',
        maxSpots: Number(url.searchParams.get('spots') || 10),
        rail: url.searchParams.get('rail') || 'any',
        expiresAtIso: url.searchParams.get('exp') || undefined,
      })
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ token: minted.token, url: `http://localhost:${PORT}/collab?t=${minted.token}` }))
      return
    }
    if (url.pathname === '/__fixture') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ followApiCalls: followApiCalls.length, calls: followApiCalls.slice(-40) }))
      return
    }
    const isCheck = url.pathname === '/check' || url.pathname === '/check/'
    const rel =
      url.pathname === '/collab' || url.pathname === '/collab/'
        ? '/labs/collab-drop.html'
        : isCheck
          ? '/labs/fair-draw.html'
          : url.pathname
    const file = normalize(join(ROOT, rel))
    if (!file.startsWith(ROOT)) throw new Error('bad path')
    const data = await readFile(file)
    const extra: Record<string, string> = isCheck ? { 'content-security-policy': CHECK_CSP } : {}
    res.writeHead(200, { 'content-type': TYPES[extname(file)] || 'application/octet-stream', ...extra })
    res.end(data)
  } catch {
    res.writeHead(404)
    res.end('not found')
  }
})

server.listen(PORT, '127.0.0.1', () => {
  console.log(`DROPBOX_DEV http://localhost:${PORT}`)
  console.log(`CHECK_PAGE http://localhost:${PORT}/check`)
  console.log(`INVITE_ANY10 http://localhost:${PORT}/collab?t=${invites.any10}`)
  console.log(`INVITE_BTC3 http://localhost:${PORT}/collab?t=${invites.btc3}`)
  console.log(`FRESH_TAPROOT_0TX ${freshTaproot()}`)
  console.log(`FRESH_TAPROOT_0TX_2 ${freshTaproot()}`)
  console.log(`FRESH_EVM_0TX ${freshEvm()}`)
})
