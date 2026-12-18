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
import { existsSync } from 'node:fs'
import { parseEnv } from 'node:util'
import { randomBytes } from 'node:crypto'
import * as btc from '@scure/btc-signer'

// Read just the two public labels. This sandbox never loads live credentials or deadlines.
for (const file of ['.env.local', '.env']) {
  if (!existsSync(file)) continue
  const labels = parseEnv(await readFile(file, 'utf8'))
  for (const key of ['WL_PROJECT_NAME', 'WL_REQUIRED_FOLLOW_ACCOUNT']) {
    if (!process.env[key] && labels[key]) process.env[key] = labels[key]
  }
}
process.env.WL_PROJECT_NAME ||= 'Demo Project'
process.env.WL_REQUIRED_FOLLOW_ACCOUNT ||= 'DemoProject'
delete process.env.WL_BASE_URL
delete process.env.WL_COLLAB_CUTOFF_ISO
// An isolated, disposable organizer session. The real admin credential is never used.
process.env.WL_ADMIN_SECRET = randomBytes(32).toString('hex')
process.env.WL_USE_MEMORY_STORE = 'true'
process.env.WL_HMAC_SECRET = randomBytes(32).toString('hex')
process.env.TWITTERAPI_IO_KEY = 'fixture-key'
delete process.env.BLOB_READ_WRITE_TOKEN
delete process.env.VERCEL_ENV
process.env.NODE_ENV = 'development'

const PORT = Number(process.argv[2] || 4319)
const ROOT = join(process.cwd(), 'public')

// ---- twitterapi.io fixture ----
const FOLLOWERS: Record<string, string[]> = Object.fromEntries(
  process.env.WL_REQUIRED_FOLLOW_ACCOUNT.split(',').map((h) => [
    h.trim().replace(/^@/, '').toLowerCase(), ['bothfollow', 'demo_alex', 'demo_sam', 'demo_03', 'demo_04', 'practice_lane', 'practice_lou'],
  ]),
)
// A single simulated farmer controls two Taproot entries. The normal audit sees
// a joint spend, not a canned verdict. No real person, address or TX is used.
const farm = [freshTaproot(), freshTaproot()]
const samples = [freshEvm(), freshEvm(), ...farm]
const practiceTx = randomBytes(32).toString('hex')
const practiceSink = freshTaproot()
const deposits = farm.map(() => ({ id: randomBytes(32).toString('hex'), from: freshTaproot() }))
const practiceCsv = [
  'X Handle,Wallet',
  ...['demo_alex', 'demo_sma', 'demo_03', 'demo_04'].map((name, i) => `@${name},${samples[i]}`),
].join('\n')
const assistance = [freshTaproot(), freshTaproot()]
const sponsor = freshTaproot()
const supportTxs = assistance.map(() => randomBytes(32).toString('hex'))
const practiceSheetId = 'CollabPortalPracticeSheet001'

const JUST_FOLLOWED = new Set(['justfollowed']) // not in snapshot, live check says yes
const GHOSTS = new Set(['ghostuser404', 'demo_sma']) // live check errors (handle does not exist)
export const followApiCalls: string[] = []
const realFetch = globalThis.fetch
globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url)
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  if (url.hostname === 'docs.google.com' && url.pathname === `/spreadsheets/d/${practiceSheetId}/export`) {
    return new Response(practiceCsv, { headers: { 'content-type': 'text/csv' } })
  }
  if (url.hostname === 'blockstream.info' || url.hostname === 'mempool.space') {
    const match = /^\/api\/address\/([^/]+)(\/txs)?$/.exec(url.pathname)
    const support = match ? assistance.indexOf(match[1]) : -1
    if (support !== -1) {
      if (!match?.[2]) return json({ chain_stats: { tx_count: 7, spent_txo_count: 3 } })
      return json([{
        txid: supportTxs[support], status: { confirmed: true, block_time: 1738200000 + 86400 * 160 * support },
        vin: [{ prevout: { scriptpubkey_address: sponsor } }],
        vout: [{ scriptpubkey_address: assistance[support], value: support ? 20000 : 12000 }],
      }])
    }
    if (match?.[1] === sponsor) return json({ chain_stats: { tx_count: 21 } })
    const index = match ? farm.indexOf(match[1]) : -1
    if (index >= 0) {
      if (!match?.[2]) return json({ chain_stats: { tx_count: 2, spent_txo_count: 1 } })
      return json([
        {
          txid: practiceTx, status: { confirmed: true },
          vin: farm.map(address => ({ prevout: { scriptpubkey_address: address, value: 25000 } })),
          vout: [{ scriptpubkey_address: practiceSink, value: 49000 }],
        },
        {
          txid: deposits[index].id, status: { confirmed: true },
          vin: [{ prevout: { scriptpubkey_address: deposits[index].from, value: 26000 } }],
          vout: [{ scriptpubkey_address: farm[index], value: 25000 }],
        },
      ])
    }
    if (match && (match[1] === practiceSink || deposits.some(d => d.from === match[1]))) {
      return json({ chain_stats: { tx_count: 1 } })
    }
  }
  if (url.hostname.endsWith('.publicnode.com') && typeof init?.body === 'string') {
    const batch = JSON.parse(init.body)
    if (Array.isArray(batch) && samples.includes(batch[0]?.params?.[0]?.toLowerCase())) {
      return json(batch.map(({ id, method }) => ({
        jsonrpc: '2.0', id, result: method === 'eth_getTransactionCount' ? '0x5' : '0x',
      })))
    }
  }
  if (url.hostname !== 'api.twitterapi.io') return realFetch(input, init)
  followApiCalls.push(url.pathname + url.search)
  if (url.pathname === '/twitter/user/info') {
    return json({ status: 'success', data: { createdAt: '2020-01-01T00:00:00Z' } })
  }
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
const { portalBrand } = await import('../server/wl/brand.ts')
const desk = await import('../api/wl/collab-desk.ts')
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
  any10: mintCollabInviteToken({ community: 'Local Test DAO', maxSpots: 10, rail: 'any', strictActivity: true }).token,
  btc3: mintCollabInviteToken({ community: 'BTC Only Test', maxSpots: 3, rail: 'btc' }).token,
}

// Practice a review independently of the four-row walkthrough. Both pages
// use the real handlers, with simulated transactions and memory storage.
const practice = mintCollabInviteToken({ community: 'Sunset Club', maxSpots: 2, rail: 'btc', strictActivity: true })
const sample = await POST(new Request('http://127.0.0.1/api/wl/collab-drop', {
  method: 'POST', headers: { 'content-type': 'application/json', origin: 'http://127.0.0.1' },
  body: JSON.stringify({
    token: practice.token, proofUrl: 'https://example.org/sample-draw', confirmedOneTime: true,
    rawText: `@practice_lane,${assistance[0]}\n@practice_lou,${assistance[1]}`,
    fundingRequests: assistance.map((wallet,i) => ({ rowNum:i+1, wallet, reason:'mint_help' })),
  }),
}))
if (sample.status !== 200) throw new Error('The practice queue could not be prepared.')

// Same CSP production serves on /check (vercel.json), so a CSP break shows up locally too
const vercelJson = JSON.parse(await readFile(join(process.cwd(), 'vercel.json'), 'utf8')) as {
  headers: { source: string; headers: { key: string; value: string }[] }[]
}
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
    if (url.pathname === '/') {
      res.writeHead(302, { location: `/collab?t=${invites.any10}`, 'cache-control': 'no-store' })
      res.end()
      return
    }
    if (url.pathname === '/practice-partner') {
      res.writeHead(302, { location: `/collab?t=${practice.token}`, 'cache-control': 'no-store' })
      res.end()
      return
    }
    if (url.pathname === '/review' || url.pathname === '/collab-desk' || url.pathname === '/labs/collab-desk.html') {
      const html = await readFile(join(ROOT, 'labs/collab-desk.html'), 'utf8')
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-frame-options':'DENY' })
      res.end(html.replace('</head>', '<meta name="practice-desk"></head>'))
      return
    }
    if (url.pathname === '/demo-winners.csv') {
      res.writeHead(200, { 'content-type': 'text/csv', 'content-disposition': 'attachment; filename="winners.csv"', 'cache-control': 'no-store' })
      res.end(practiceCsv)
      return
    }
    if (url.pathname === '/api/wl/brand') {
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' })
      res.end(JSON.stringify(portalBrand()))
      return
    }
    const localDesk = url.pathname === '/api/wl/collab-desk'
    if (localDesk && (!/^(127\.0\.0\.1|localhost):\d+$/.test(req.headers.host || '') ||
        req.headers.authorization !== 'Bearer local-practice')) {
      res.writeHead(401)
      res.end()
      return
    }
    if (localDesk || url.pathname === '/api/wl/collab-drop' || url.pathname === '/api/wl/check-follows') {
      const chunks: Buffer[] = []
      for await (const c of req) chunks.push(c as Buffer)
      const headers = new Headers()
      for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v)
      if (localDesk) headers.set('authorization', 'Bearer ' + process.env.WL_ADMIN_SECRET)
      const request = new Request(url.href, {
        method: req.method,
        headers,
        body: req.method === 'GET' || req.method === 'HEAD' ? undefined : Buffer.concat(chunks),
      })
      const isFollow = url.pathname === '/api/wl/check-follows'
      const out = localDesk
        ? req.method === 'POST' ? await desk.POST(request) : await desk.GET(request)
        : isFollow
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
    const isCheck = url.pathname === '/draw' || url.pathname === '/draw/' || url.pathname === '/check' || url.pathname === '/check/'
    const rel =
      url.pathname === '/collab' || url.pathname === '/collab/'
        ? '/labs/collab-drop.html'
        : isCheck
          ? '/labs/fair-draw.html'
          : url.pathname
    const file = normalize(join(ROOT, rel))
    if (!file.startsWith(ROOT)) throw new Error('bad path')
    const data = await readFile(file)
    const route = isCheck ? '/check' : '/collab'
    const extra = Object.fromEntries((vercelJson.headers.find(h => h.source.includes(route.slice(1)))?.headers ?? [])
      .map(h => [h.key, h.value]))
    if (rel === '/labs/collab-drop.html' && url.searchParams.get('t') === invites.any10) {
      const demo = `<meta name="demo-wallets" content="${samples.join(',')}" data-tx="${practiceTx}" data-sheet="${practiceSheetId}">`
      res.writeHead(200, { ...extra, 'Content-Type': TYPES['.html'], 'Cache-Control': 'no-store' })
      res.end(data.toString('utf8').replace('</head>', demo + '</head>'))
      return
    }
    res.writeHead(200, { 'content-type': TYPES[extname(file)] || 'application/octet-stream', ...extra })
    res.end(data)
  } catch {
    res.writeHead(404)
    res.end('not found')
  }
})

server.on('error', (err: NodeJS.ErrnoException) => {
  console.error(err.code === 'EADDRINUSE' ? 'Port busy. Try npm run dev -- ' + (PORT + 1) : err.message)
  process.exitCode = 1
})
server.listen(PORT, '127.0.0.1', () => {
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('No demo address')
  const origin = `http://127.0.0.1:${address.port}`
  console.log(`OPEN DEMO  ${origin}/`)
  console.log('Four simulated rows. Fix Sam, review the two linked wallets, then lock the two accepted winners.')
  console.log(`REVIEW DEMO  ${origin}/review  ·  Partner view  ${origin}/practice-partner`)
  console.log(`CHECK_PAGE ${origin}/check`)
  if (process.argv.includes('--fixtures')) {
    console.log(`INVITE_BTC3 ${origin}/collab?t=${invites.btc3}`)
    console.log(`FRESH_TAPROOT_0TX ${freshTaproot()}`)
    console.log(`FRESH_EVM_0TX ${freshEvm()}`)
  }
})
