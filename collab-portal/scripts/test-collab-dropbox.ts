/**
 * Drop Box v2 gates: free scan never burns, stale scan never burns, follow check never
 * wrongly cuts when the API is down / over budget / unconfigured, and cuts real non-followers.
 * Fully offline: explorers, RPCs and twitterapi.io are faked.
 *
 *   npx.cmd tsx scripts/test-collab-dropbox.ts
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import * as btc from '@scure/btc-signer'

process.env.WL_USE_MEMORY_STORE = 'true'
process.env.WL_REQUIRED_FOLLOW_ACCOUNT = 'DemoProject'
process.env.WL_PROJECT_NAME = 'Demo Project'
delete process.env.WL_COLLAB_CUTOFF_ISO
delete process.env.WL_BASE_URL
process.env.WL_DISABLE_RATE_LIMIT = 'true'
process.env.WL_HMAC_SECRET = 'c'.repeat(64)
delete process.env.BLOB_READ_WRITE_TOKEN
delete process.env.VERCEL_ENV
process.env.NODE_ENV = 'development'

const ACTIVE = new Set<string>()
// Strict-activity fixtures: BTC stats, EVM nonce, X account creation dates
const BTC_STATS = new Map<string, { tx: number; spent: number }>()
// Incoming sender addresses per BTC fixture (one confirmed TX per entry); default = distinct senders
const BTC_SENDERS = new Map<string, string[]>()
const EVM_NONCE = new Map<string, number>()
// L2-only sent TXs (Arbitrum + Base each), for voucher farm tests
const EVM_L2_NONCE = new Map<string, number>()
const X_CREATED = new Map<string, string>()
let userInfoCalls = 0
let userInfoDown = false
let followApiMode: 'ok' | 'down' | 'relations-down' | 'route404' | 'all-missing' | 'followers-down' | 'followers-deep-fail' = 'ok'
let followCalls = 0
let followersCalls = 0
let relationCalls = 0
const FOLLOWERS: Record<string, string[]> = {
  demoproject: ['bothfollow', 'vibeonly'],
  otherproject: ['bothfollow', 'smokeonly'],
}

globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url)
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  if (url.hostname === 'api.twitterapi.io') {
    followCalls += 1
    if (followApiMode === 'down') return json({ error: 500, message: 'down' }, 500)
    if (url.pathname === '/twitter/user/followers') {
      followersCalls += 1
      if (followApiMode === 'followers-down') return json({ error: 500, message: 'down' }, 500)
      if (followApiMode === 'followers-deep-fail') {
        // Two good pages, then the third fails: an expensive failed pull
        const cur = url.searchParams.get('cursor') || ''
        if (cur === 'c2') return json({ error: 500, message: 'down' }, 500)
        return json({ followers: [], has_next_page: true, next_cursor: cur ? 'c2' : 'c1', status: 'success' })
      }
      const list = FOLLOWERS[(url.searchParams.get('userName') || '').toLowerCase()] ?? []
      return json({ followers: list.map((userName) => ({ userName })), has_next_page: false, status: 'success' })
    }
    if (url.pathname === '/twitter/user/info') {
      userInfoCalls += 1
      if (userInfoDown) return json({ status: 'error', message: 'down' }, 500)
      const created = X_CREATED.get((url.searchParams.get('userName') || '').toLowerCase()) ?? 'Mon Jan 04 10:00:00 +0000 2021'
      return json({ status: 'success', data: { createdAt: created } })
    }
    if (url.pathname === '/twitter/user/check_follow_relationship') {
      relationCalls += 1
      const src = (url.searchParams.get('source_user_name') || '').toLowerCase()
      const tgt = (url.searchParams.get('target_user_name') || '').toLowerCase()
      if (followApiMode === 'all-missing') return json({ status: 'error', message: 'User not found' }, 400) // broken API that blames every user
      if (followApiMode === 'relations-down') return json({ status: 'error', message: 'upstream timeout' }, 504)
      if (followApiMode === 'route404') return json({ message: 'Not Found' }, 404) // route-level outage
      if (src.startsWith('ghostx')) return json({ status: 'error', message: 'User not found' }, 400)
      if (src.startsWith('tgt')) return json({ status: 'error', message: 'target user not found' }, 400)
      if (src === 'ghost404') return json({ status: 'error', message: 'User not found' }, 400)
      if (src.startsWith('flaky')) return json({ status: 'error', message: 'internal error' }, 500)
      if (src.startsWith('throttled')) return json({ status: 'error', message: 'Too many requests' }, 429)
      if (src.startsWith('badreq')) return json({ status: 'error', message: 'Bad request' }, 400)
      // The live answer agrees with the follower lists (public /check never pulls a snapshot)
      return json({ status: 'success', data: { following: src === 'justfollowed' || src.startsWith('fan') || (FOLLOWERS[tgt] ?? []).includes(src) } })
    }
  }
  if (url.hostname === 'blockstream.info' || url.hostname === 'mempool.space') {
    const m = /\/address\/([^/]+)(\/txs)?$/.exec(url.pathname)
    if (m && m[2]) {
      const st = BTC_STATS.get(m[1].toLowerCase())
      if (!st) return json([])
      const senders = BTC_SENDERS.get(m[1].toLowerCase()) ?? Array.from({ length: st.tx }, (_, i) => `bc1qsender${i}`)
      return json(senders.map((from, i) => ({
        txid: (i + 1).toString(16).padStart(64, '0'),
        status: { confirmed: true },
        vin: [{ prevout: { scriptpubkey_address: from } }],
        vout: [{ scriptpubkey_address: m[1], value: 546 }],
      })))
    }
    if (m) {
      const st = BTC_STATS.get(m[1].toLowerCase())
      if (st) return json({ chain_stats: { tx_count: st.tx, funded_txo_sum: 0, spent_txo_sum: 0, spent_txo_count: st.spent } })
      const n = ACTIVE.has(m[1].toLowerCase()) ? 7 : 0
      return json({ chain_stats: { tx_count: n, funded_txo_sum: 0, spent_txo_sum: 0 } })
    }
  }
  if (url.hostname.endsWith('publicnode.com')) {
    const batch = JSON.parse(String(init?.body || '[]')) as Array<{ id: number; params: string[] }>
    const addr = (batch[0]?.params?.[0] || '').toLowerCase()
    return json([
      { jsonrpc: '2.0', id: 1, result: EVM_L2_NONCE.has(addr) ? `0x${(url.hostname.startsWith('ethereum') ? 0 : (EVM_L2_NONCE.get(addr) as number)).toString(16)}` : EVM_NONCE.has(addr) ? `0x${(url.hostname.startsWith('ethereum') ? (EVM_NONCE.get(addr) as number) : 0).toString(16)}` : ACTIVE.has(addr) ? '0x5' : '0x0' },
      { jsonrpc: '2.0', id: 2, result: '0x' },
    ])
  }
  return json({ error: 'unexpected host ' + url.hostname }, 599)
}) as typeof fetch

const { GET, POST } = await import('../api/wl/collab-drop.ts')
const { mintCollabInviteToken } = await import('../server/wl/collab-invite.ts')
const { resetFollowCacheForTest, resetFollowInstanceForTest } = await import('../server/wl/x-follow.ts')
const { resetCollabStoreForTest } = await import('../server/wl/collab-store.ts')

const taproot = () => btc.p2tr(btc.utils.pubSchnorr(randomBytes(32))).address as string
const evm = () => `0x${randomBytes(20).toString('hex')}`
const active = (w: string) => (ACTIVE.add(w.toLowerCase()), w)

function post(body: unknown, origin = 'http://localhost:4173') {
  return POST(
    new Request('http://localhost:4173/api/wl/collab-drop', {
      method: 'POST',
      headers: { host: 'localhost:4173', origin, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    }),
  )
}
async function get(token: string) {
  const res = await GET(new Request(`http://localhost:4173/api/wl/collab-drop?t=${encodeURIComponent(token)}`, { headers: { host: 'localhost:4173' } }))
  return (await res.json()) as { used: boolean }
}
const verdicts = (scan: { clean: Array<{ rowNum: number; followStatus: string | null }>; blocked: Array<{ rowNum: number; code: string }> }) =>
  Object.fromEntries([
    ...scan.clean.map((c) => [c.rowNum, `clean:${c.followStatus}`]),
    ...scan.blocked.map((b) => [b.rowNum, b.code]),
  ])

let passed = 0
async function test(name: string, fn: () => Promise<void>) {
  resetFollowCacheForTest()
  resetCollabStoreForTest()
  followApiMode = 'ok'
  followCalls = 0
  followersCalls = 0
  relationCalls = 0
  delete process.env.WL_FOLLOW_LOCK_ALLOW_PENDING
  process.env.TWITTERAPI_IO_KEY = 'test-key'
  // Hide only the deliberately simulated provider outage, never an unexpected failure.
  const logError = console.error
  console.error = (...args) => {
    if (args[0] === '[x-follow] followers page failed:' && args[1] === 'DemoProject' &&
        args[2] === 'FOLLOW_API_HTTP_500' && followApiMode !== 'ok') return
    logError(...args)
  }
  try {
    await fn()
  } finally {
    console.error = logError
  }
  passed += 1
  console.log(`  ok  ${name}`)
}

const W = { both: active(evm()), vibe: active(taproot()), just: active(evm()), ghost: active(evm()), none: active(evm()), empty: taproot() }
const LIST = [
  `@bothfollow, ${W.both}`,
  `@smokeonly, ${W.vibe}`,
  `@justfollowed, ${W.just}`,
  `@ghost404, ${W.ghost}`,
  `${W.none}`,
  `@bothfollow2, ${W.empty}`,
].join('\n')

await test('scan: verdicts per row, follow rule applied, link NOT burned', async () => {
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const res = await post({ token, mode: 'scan', rawText: LIST })
  assert.equal(res.status, 200)
  const data = (await res.json()) as { burned: boolean; scan: Parameters<typeof verdicts>[0] & { followCheck: { status: string } } }
  assert.equal(data.burned, false)
  const v = verdicts(data.scan)
  assert.equal(v[1], 'clean:ok')
  assert.equal(v[2], 'NOT_FOLLOWING')
  assert.equal(v[3], 'clean:ok', 'live relationship check rescues a just-followed winner')
  assert.equal(v[4], 'HANDLE_NOT_FOUND')
  assert.equal(v[5], 'clean:no_handle')
  assert.equal(v[6], 'EMPTY_WALLET_0TX')
  assert.equal(data.scan.followCheck.status, 'checked')
  assert.equal((await get(token)).used, false)
})

await test('lock after scan: burns once, records follow summary', async () => {
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const res = await post({ token, proofUrl: 'https://x.com/t/status/1', rawText: LIST, confirmedOneTime: true, expectCleanRows: [1, 3, 5] })
  assert.equal(res.status, 200)
  const data = (await res.json()) as { receipt: { cleanCount: number; followCheck: { rule: string } } }
  assert.equal(data.receipt.cleanCount, 3)
  assert.equal(data.receipt.followCheck.rule, 'v1')
  assert.equal((await get(token)).used, true)
  const again = await post({ token, mode: 'scan', rawText: LIST })
  assert.equal(again.status, 409, 'scan on a used link shows the receipt instead')
})

await test('stale scan: a row that scanned clean but now fails => 409, link NOT burned', async () => {
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const res = await post({ token, proofUrl: 'https://x.com/t/status/1', rawText: LIST, confirmedOneTime: true, expectCleanRows: [1, 2, 3] })
  assert.equal(res.status, 409)
  assert.equal(((await res.json()) as { error: string }).error, 'SCAN_STALE')
  assert.equal((await get(token)).used, false)
})

await test('follow API down: nobody cut for follows (pending), on-chain cuts still apply', async () => {
  followApiMode = 'down'
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const data = (await (await post({ token, mode: 'scan', rawText: LIST })).json()) as { scan: Parameters<typeof verdicts>[0] & { followCheck: { status: string } } }
  const v = verdicts(data.scan)
  assert.equal(v[2], 'clean:pending')
  assert.equal(v[4], 'clean:pending')
  assert.equal(v[6], 'EMPTY_WALLET_0TX')
  assert.equal(data.scan.followCheck.status, 'pending')
})

await test('no API key: follow check pending, zero follow API calls', async () => {
  delete process.env.TWITTERAPI_IO_KEY
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const data = (await (await post({ token, mode: 'scan', rawText: LIST })).json()) as { scan: Parameters<typeof verdicts>[0] }
  assert.equal(verdicts(data.scan)[2], 'clean:pending')
  assert.equal(followCalls, 0)
})

await test('snapshot cache: second scan reuses follower lists (no new list pulls)', async () => {
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  await post({ token, mode: 'scan', rawText: `@bothfollow, ${W.both}` })
  const first = followCalls
  assert.equal(first, 1, 'one followers page per account, no relationship calls for a known follower')
  await post({ token, mode: 'scan', rawText: `@bothfollow, ${W.both}` })
  assert.equal(followCalls, first, 'cached snapshot, zero extra calls')
})


type Scan = Parameters<typeof verdicts>[0] & {
  followCheck: { status: string; reason: string | null }
  alreadyWhitelisted?: Array<{ rowNum: number; code: string }>
}
async function scan(token: string, rawText: string): Promise<Scan> {
  const res = await post({ token, mode: 'scan', rawText })
  assert.equal(res.status, 200, `scan status ${res.status}`)
  return ((await res.json()) as { scan: Scan }).scan
}
let strangerN = 0
const strangers = (n: number) => Array.from({ length: n }, () => `@stranger${(strangerN += 1)}, ${active(evm())}`).join('\n')

await test('per-invite cap: one link cannot drain the follow budget (pending, never a cut)', async () => {
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  for (let i = 0; i < 6; i += 1) assert.equal((await scan(token, strangers(10))).followCheck.status, 'checked')
  const overBudgetScan = await scan(token, strangers(10))
  assert.equal(overBudgetScan.followCheck.status, 'pending')
  assert.equal(overBudgetScan.followCheck.reason, 'FOLLOW_BUDGET_EXHAUSTED')
  assert.ok(Object.values(verdicts(overBudgetScan)).every((v) => v === 'clean:pending'), 'over-cap rows are pending, not cut')
  assert.equal(relationCalls, 60, 'exactly the invite allowance (10 spots x 6) was spent')
})

await test('global cap holds across fresh instances; scans stop at 70%, locks keep the reserve', async () => {
  let sawPending = false
  for (let i = 0; i < 20 && !sawPending; i += 1) {
    resetFollowInstanceForTest() // every scan lands on a brand-new instance
    const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 60, rail: 'any' })
    const sc = await scan(token, strangers(60))
    if (sc.followCheck.status === 'pending') {
      assert.equal(sc.followCheck.reason, 'FOLLOW_BUDGET_EXHAUSTED')
      sawPending = true
    }
  }
  assert.ok(sawPending, 'scan share must run out')
  assert.ok(relationCalls <= 840, `relation calls ${relationCalls} stayed under 70% of the daily cap`)
  resetFollowInstanceForTest()
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const res = await post({ token, proofUrl: 'https://x.com/t/status/1', rawText: `@justfollowed, ${W.just}`, confirmedOneTime: true })
  assert.equal(res.status, 200, 'a lock still gets follow budget from the 30% reserve')
  assert.equal(((await res.json()) as { receipt: { clean: Array<{ followStatus: string }> } }).receipt.clean[0].followStatus, 'ok')
})

await test('verdict cache: re-scanning the same list spends nothing; whitelisted rows spend nothing', async () => {
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const list = strangers(5)
  await scan(token, list)
  const first = relationCalls
  assert.equal(first, 5)
  await scan(token, list)
  assert.equal(relationCalls, first, 'cached pair verdicts')
  // A wallet already live from another collab is skipped before any follow spend
  const a = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const w = active(evm())
  const locked = await post({ token: a.token, proofUrl: 'https://x.com/t/status/1', rawText: `@bothfollow, ${w}`, confirmedOneTime: true })
  assert.equal(locked.status, 200)
  const before = relationCalls
  const b = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const sc = await scan(b.token, `@neverseen99, ${w}`)
  assert.equal(sc.alreadyWhitelisted?.[0]?.code, 'ALREADY_WHITELISTED')
  assert.equal(relationCalls, before, 'no follow credits for an already-whitelisted row')
})

await test('transient X errors (500/429/504/plain 400) never cut: pending; only "user not found" cuts', async () => {
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const sc = await scan(token, [
    `@flaky1, ${active(evm())}`,
    `@throttled1, ${active(evm())}`,
    `@badreq1, ${active(evm())}`,
    `@ghost404, ${active(evm())}`,
    `@bothfollow, ${active(evm())}`,
  ].join('\n'))
  const v = verdicts(sc)
  assert.equal(v[1], 'clean:pending')
  assert.equal(v[2], 'clean:pending')
  assert.equal(v[3], 'clean:pending')
  assert.equal(v[4], 'HANDLE_NOT_FOUND')
  assert.equal(v[5], 'clean:ok')
  followApiMode = 'relations-down'
  resetFollowInstanceForTest()
  const down = await scan(token, `@stranger_down, ${active(evm())}`)
  assert.equal(verdicts(down)[1], 'clean:pending')
})

await test('lock refuses (503, link NOT used) while a handle is unverified; operator can override', async () => {
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const list = `@flaky2, ${active(evm())}\n@bothfollow, ${active(evm())}`
  const res = await post({ token, proofUrl: 'https://x.com/t/status/1', rawText: list, confirmedOneTime: true })
  assert.equal(res.status, 503)
  const body = (await res.json()) as { error: string; rows: number[] }
  assert.equal(body.error, 'FOLLOW_CHECK_UNAVAILABLE')
  assert.deepEqual(body.rows, [1])
  assert.equal((await get(token)).used, false)
  process.env.WL_FOLLOW_LOCK_ALLOW_PENDING = 'true'
  const ok = await post({ token, proofUrl: 'https://x.com/t/status/1', rawText: list, confirmedOneTime: true })
  assert.equal(ok.status, 200, 'override lets the lock through; the cutoff sweep decides')
  // No key at all still locks (rows stay pending for the sweep)
  delete process.env.WL_FOLLOW_LOCK_ALLOW_PENDING
  delete process.env.TWITTERAPI_IO_KEY
  const t2 = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const noKey = await post({ token: t2.token, proofUrl: 'https://x.com/t/status/1', rawText: `@anyone, ${active(evm())}`, confirmedOneTime: true })
  assert.equal(noKey.status, 200)
})

await test('a list where everyone is cut never burns the link', async () => {
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const res = await post({ token, proofUrl: 'https://x.com/t/status/1', rawText: `@smokeonly, ${W.vibe}\n${taproot()}`, confirmedOneTime: true })
  assert.equal(res.status, 400)
  assert.equal(((await res.json()) as { error: string }).error, 'NO_CLEAN_WALLETS')
  assert.equal((await get(token)).used, false)
})

await test('two links locking the same wallet at once: exactly one gets it, the other is NOT burned', async () => {
  const shared = active(evm())
  const a = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const b = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const body = (token: string) => ({ token, proofUrl: 'https://x.com/t/status/1', rawText: `${shared}\n${active(evm())}`, confirmedOneTime: true })
  const [ra, rb] = await Promise.all([post(body(a.token)), post(body(b.token))])
  const statuses = [ra.status, rb.status].sort()
  assert.deepEqual(statuses, [200, 409])
  const loser = ra.status === 409 ? ra : rb
  const loserToken = ra.status === 409 ? a.token : b.token
  assert.equal(((await loser.json()) as { error: string }).error, 'SCAN_STALE')
  assert.equal((await get(loserToken)).used, false, 'loser keeps an unused link and re-scans')
  const rescan = await scan(loserToken, `${shared}`)
  assert.equal(rescan.alreadyWhitelisted?.length, 1)
})

await test('server reads tricky handles (x:@, full-width, zero-width, #1, mobile URL) and ignores emails', async () => {
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const sc = await scan(token, [
    `x:@strangera, ${active(evm())}`,
    `\uFF20strangerb ${active(evm())}`,
    `@\u200Bstrangerc ${active(evm())}`,
    `#1 @strangerd ${active(evm())}`,
    `https://mobile.twitter.com/strangere ${active(evm())}`,
    `contact sample@example.org ${active(evm())}`,
  ].join('\n'))
  const v = verdicts(sc)
  for (const n of [1, 2, 3, 4, 5]) assert.equal(v[n], 'NOT_FOLLOWING', `row ${n} handle was read and checked`)
  assert.equal(v[6], 'clean:no_handle')
})

await test('one huge line cannot stall the parser (ReDoS)', async () => {
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const evil = 'a'.repeat(40_000) + '@' + 'b.'.repeat(9_000)
  const t0 = Date.now()
  const res = await post({ token, mode: 'scan', rawText: `${evil}\n@bothfollow, ${W.both}` })
  assert.equal(res.status, 200)
  assert.ok(Date.now() - t0 < 1_500, `scan took ${Date.now() - t0}ms`)
})

await test('btc-only link: 0x row cut as wrong rail; cross-origin scan rejected', async () => {
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 3, rail: 'btc' })
  const data = (await (await post({ token, mode: 'scan', rawText: `${W.both}` })).json()) as { scan: Parameters<typeof verdicts>[0] }
  assert.equal(verdicts(data.scan)[1], 'RAIL_NOT_ALLOWED_FOR_INVITE')
  const evil = await post({ token, mode: 'scan', rawText: `${W.both}` }, 'https://evil.example')
  assert.equal(evil.status, 403)
})

await test('over spot cap and garbage: rejected before any burn', async () => {
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 2, rail: 'any' })
  const over = await post({ token, mode: 'scan', rawText: LIST })
  assert.equal(((await over.json()) as { error: string }).error, 'OVER_SPOT_CAP')
  const junk = await post({ token, mode: 'scan', rawText: 'hello\nworld' })
  assert.equal(((await junk.json()) as { error: string }).error, 'WALLETS_REQUIRED')
  const forged = await post({ token: token.slice(0, -2) + 'xx', mode: 'scan', rawText: LIST })
  assert.equal(forged.status, 400)
  assert.equal((await get(token)).used, false)
})

// ---- Public /check follow endpoint ----
const { POST: PUBLIC_POST } = await import('../api/wl/check-follows.ts')
const { PUBLIC_DAILY_RELATIONS, PUBLIC_VISITOR_DAILY_RELATIONS, checkRequiredFollows } = await import('../server/wl/x-follow.ts')
let ipN = 0
function publicPost(body: unknown, opts: { origin?: string; ip?: string; raw?: string } = {}) {
  return PUBLIC_POST(
    new Request('http://localhost:4173/api/wl/check-follows', {
      method: 'POST',
      headers: {
        host: 'localhost:4173',
        origin: opts.origin ?? 'http://localhost:4173',
        'content-type': 'application/json',
        'x-real-ip': opts.ip ?? `10.0.0.${(ipN += 1) % 250}`,
      },
      body: opts.raw ?? JSON.stringify(body),
    }),
  )
}
type PublicOut = { ok: boolean; available: boolean; reason: string | null; verdicts: Record<string, { status: string; missing?: string[]; reason?: string }> }

await test('public check: real verdicts; snapshot followers cost nothing', async () => {
  // A collab scan keeps the follower snapshot fresh; public /check reads it on a cold instance
  await checkRequiredFollows(['bothfollow'], 'scan', { inviteId: 'cccccccccccc', maxSpots: 10, deadlineMs: Date.now() + 60_000 })
  resetFollowInstanceForTest()
  relationCalls = 0
  followersCalls = 0
  const res = await publicPost({ handles: ['@BothFollow', 'vibeonly', 'smokeonly', 'justfollowed', 'ghost404', '@@bad handle!', 'bothfollow'] })
  assert.equal(res.status, 200)
  const out = (await res.json()) as PublicOut
  assert.equal(out.available, true)
  assert.equal(out.verdicts.bothfollow.status, 'ok')
  assert.equal(out.verdicts.vibeonly.status, 'ok')
  assert.deepEqual(out.verdicts.smokeonly, { status: 'not_following', missing: ['DemoProject'] })
  assert.equal(out.verdicts.justfollowed.status, 'ok')
  assert.equal(out.verdicts.ghost404.status, 'not_found')
  assert.equal(Object.keys(out.verdicts).length, 5, 'junk dropped, duplicates merged')
  assert.equal(relationCalls, 4, 'only pairs missing from the snapshot were paid for, plus one canary for the ghost')
  assert.equal(followersCalls, 0, 'public reads the snapshot, never pulls it')
})

await test('public check never pays for a follower snapshot pull; live checks still answer', async () => {
  const out = (await (await publicPost({ handles: ['bothfollow', 'vibeonly', 'smokeonly'] })).json()) as PublicOut
  assert.equal(out.verdicts.bothfollow.status, 'ok')
  assert.equal(out.verdicts.vibeonly.status, 'ok')
  assert.deepEqual(out.verdicts.smokeonly, { status: 'not_following', missing: ['DemoProject'] })
  assert.equal(followersCalls, 0, 'no snapshot refresh from public traffic')
  assert.equal(relationCalls, 3)
})

await test('a failed snapshot pull: a cheap failure retries next slot; a costly one waits for the next 6h bucket', async () => {
  const SIX_H = 6 * 3600_000
  const t0 = Math.floor(Date.now() / SIX_H) * SIX_H + 3600_000
  const far = Date.now() + 24 * 3600_000
  const scanAt = async (h: string, atMs: number, deadlineMs = far) => {
    resetFollowInstanceForTest()
    // Each scan is its own link: fresh instances would otherwise strand one link's slots
    const inviteId = randomBytes(6).toString('hex')
    const r = await checkRequiredFollows([h], 'scan', { inviteId, maxSpots: 10, nowMs: atMs, deadlineMs })
    assert.equal(r.verdicts.get(h)?.status, 'not_following', 'live checks cover a missing snapshot')
  }
  // A pull with no time left never starts and blocks nothing
  await scanAt('strangerp0', t0, Date.now() + 14_000)
  assert.equal(followersCalls, 0, 'no time left: no pull')
  // First-page failure: retried in the next 10-minute slot, once per slot
  followApiMode = 'followers-down'
  await scanAt('strangerp1', t0 + 11 * 60_000)
  const firstTry = followersCalls
  assert.ok(firstTry > 0)
  await scanAt('strangerp2', t0 + 12 * 60_000)
  assert.equal(followersCalls, firstTry, 'same slot: no second try')
  await scanAt('strangerp3', t0 + 22 * 60_000)
  assert.ok(followersCalls > firstTry, 'next slot: a cheap failure is retried')
  // Paid 2 pages then failed: no retry for the rest of the 6h bucket
  followApiMode = 'followers-deep-fail'
  await scanAt('strangerp4', t0 + 33 * 60_000)
  const deep = followersCalls
  for (const later of [44, 55, 120, 240]) await scanAt(`strangerp${later}`, t0 + later * 60_000)
  assert.equal(followersCalls, deep, 'a costly failed pull is not retried this bucket')
  await scanAt('strangerpnext', t0 + 6 * 3600_000)
  assert.ok(followersCalls > deep, 'the next 6h bucket tries again')
})

await test('an outage that starts after a healthy canary cuts nobody, and a recovered API answers again', async () => {
  const far = () => Date.now() + 60_000
  let r = await checkRequiredFollows(['ghostx1'], 'scan', { inviteId: 'ffffffffffff', maxSpots: 10, deadlineMs: far() })
  assert.equal(r.verdicts.get('ghostx1')?.status, 'not_found', 'healthy API: a ghost is cut')
  followApiMode = 'all-missing'
  const fans = ['fan1', 'fan2', 'fan3', 'fan4', 'fan5']
  r = await checkRequiredFollows(fans, 'lock', { inviteId: 'ffffffffffff', maxSpots: 10, deadlineMs: far() })
  for (const f of fans) assert.equal(r.verdicts.get(f)?.status, 'pending', `${f}: the old canary does not vouch for new misses`)
  followApiMode = 'ok'
  r = await checkRequiredFollows(fans, 'lock', { inviteId: 'ffffffffffff', maxSpots: 10, deadlineMs: far() })
  for (const f of fans) assert.equal(r.verdicts.get(f)?.status, 'ok', `${f}: nothing from the outage was cached`)
})

await test('a lock never trusts a cached "not found": it asks X again', async () => {
  const far = () => Date.now() + 60_000
  await checkRequiredFollows(['ghostx9'], 'scan', { inviteId: 'abababababab', maxSpots: 10, deadlineMs: far() })
  const before = relationCalls
  const r = await checkRequiredFollows(['ghostx9'], 'lock', { inviteId: 'abababababab', maxSpots: 10, deadlineMs: far() })
  assert.ok(relationCalls > before, 'lock re-checked the ghost live')
  assert.equal(r.verdicts.get('ghostx9')?.status, 'not_found')
})

await test('a lock with a couple of nonexistent handles cuts them and still locks (no outage refusal)', async () => {
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  const rawText = [`@ghostx7, ${active(evm())}`, `@ghostx8, ${active(evm())}`, `@bothfollow, ${active(evm())}`].join('\n')
  const res = await post({ token, proofUrl: 'https://x.com/t/status/1', rawText, confirmedOneTime: true })
  assert.equal(res.status, 200)
  assert.equal(((await res.json()) as { receipt: { cleanCount: number } }).receipt.cleanCount, 1)
})

await test('public check: its own daily pool caps spend; collab scans keep their budget', async () => {
  let pending = false
  for (let i = 0; i < 8 && !pending; i += 1) {
    resetFollowInstanceForTest() // a new instance every time cannot reset the durable pool
    const handles = Array.from({ length: 60 }, () => `stranger${(strangerN += 1)}`)
    const out = (await (await publicPost({ handles })).json()) as PublicOut
    if (!out.available) {
      assert.equal(out.reason, 'FOLLOW_BUDGET_EXHAUSTED')
      assert.ok(Object.values(out.verdicts).every((v) => v.status === 'pending'), 'over-cap handles are pending, never a cut')
      pending = true
    }
  }
  assert.ok(pending, 'public pool must run out')
  assert.ok(relationCalls <= PUBLIC_DAILY_RELATIONS, `public spent ${relationCalls} <= ${PUBLIC_DAILY_RELATIONS} relations`)
  resetFollowInstanceForTest()
  const { token } = mintCollabInviteToken({ community: 'Test DAO', maxSpots: 10, rail: 'any' })
  assert.equal((await scan(token, strangers(10))).followCheck.status, 'checked', 'collab scan unaffected by public drain')
})

await test('public check: origin, body and size guards; rate limit per IP', async () => {
  assert.equal((await publicPost({ handles: ['bothfollow'] }, { origin: 'https://evil.example' })).status, 403)
  assert.equal((await publicPost(null, { raw: '{"handles":' })).status, 400)
  assert.equal((await publicPost({ handles: 'bothfollow' })).status, 400)
  assert.equal((await publicPost({ handles: [] })).status, 400)
  const tooMany = await publicPost({ handles: Array.from({ length: 301 }, (_, i) => `user${i}`) })
  assert.equal(((await tooMany.json()) as { error: string }).error, 'TOO_MANY_HANDLES')
  assert.equal(relationCalls, 0, 'rejected requests spend nothing')
  delete process.env.WL_DISABLE_RATE_LIMIT
  try {
    const codes: number[] = []
    for (let i = 0; i < 8; i += 1) codes.push((await publicPost({ handles: ['bothfollow'] }, { ip: '203.0.113.9' })).status)
    assert.deepEqual(codes.slice(0, 6), [200, 200, 200, 200, 200, 200])
    assert.equal(codes[6], 429, 'seventh check in 10 minutes from one IP is throttled')
  } finally {
    process.env.WL_DISABLE_RATE_LIMIT = 'true'
  }
})

await test('public check: generic API "not found" errors never cut; "user not found" cuts only when the API is healthy', async () => {
  followApiMode = 'route404'
  let out = (await (await publicPost({ handles: ['strangerroute'] })).json()) as PublicOut
  assert.equal(out.verdicts.strangerroute.status, 'pending', 'a route-level 404 is an outage, not a ghost')
  followApiMode = 'ok'
  out = (await (await publicPost({ handles: ['tgtuser'] })).json()) as PublicOut
  assert.equal(out.verdicts.tgtuser.status, 'pending', '"target user not found" is about our account, not theirs')
  out = (await (await publicPost({ handles: ['ghostx1', 'ghostx2', 'ghostx3', 'ghostx4', 'ghostx5', 'justfollowed'] })).json()) as PublicOut
  for (const h of ['ghostx1', 'ghostx2', 'ghostx3', 'ghostx4', 'ghostx5']) {
    assert.equal(out.verdicts[h].status, 'not_found', `${h}: the canary proved the API answers, so missing is missing`)
  }
  assert.equal(out.verdicts.justfollowed.status, 'ok')
  // An API that says "User not found" for everyone (even our own accounts) cuts nobody, and caches nothing
  resetFollowInstanceForTest()
  followApiMode = 'all-missing'
  out = (await (await publicPost({ handles: ['strangerq1'] })).json()) as PublicOut
  assert.equal(out.verdicts.strangerq1.status, 'pending', 'one handle during an outage is not cut')
  followApiMode = 'ok'
  const r = await checkRequiredFollows(['strangerq1'], 'scan', { inviteId: 'eeeeeeeeeeee', maxSpots: 10, deadlineMs: Date.now() + 60_000 })
  assert.equal(r.verdicts.get('strangerq1')?.status, 'not_following', 'the outage answer was never cached for collab scans')
})

await test('public check: one visitor is held to its share; the next visitor still gets checked', async () => {
  for (let i = 0; i < 4; i += 1) {
    resetFollowInstanceForTest() // fresh instances cannot reset the durable per-visitor share
    await publicPost({ handles: Array.from({ length: 30 }, () => `stranger${(strangerN += 1)}`) }, { ip: '198.51.100.7' })
  }
  assert.ok(relationCalls <= PUBLIC_VISITOR_DAILY_RELATIONS, `one visitor spent ${relationCalls} <= ${PUBLIC_VISITOR_DAILY_RELATIONS}`)
  const before = relationCalls
  const out = (await (await publicPost({ handles: ['strangernext'] }, { ip: '198.51.100.8' })).json()) as PublicOut
  assert.equal(out.verdicts.strangernext.status, 'not_following', 'another visitor is still served')
  assert.equal(relationCalls - before, 1)
})

await test('public check never spends from the collab scan ceiling', async () => {
  const many = (tag: string) => Array.from({ length: 500 }, (_, i) => `${tag}${i}`)
  const far = () => Date.now() + 10 * 60_000
  await checkRequiredFollows(many('basea'), 'scan', { inviteId: 'aaaaaaaaaaaa', maxSpots: 500, deadlineMs: far() })
  const baseline = relationCalls
  assert.ok(baseline > 0)
  resetFollowCacheForTest()
  for (let v = 0; v < 8; v += 1) {
    resetFollowInstanceForTest()
    await publicPost({ handles: Array.from({ length: 40 }, () => `stranger${(strangerN += 1)}`) }, { ip: `192.0.2.${v + 1}` })
  }
  const publicSpent = relationCalls - baseline
  assert.ok(publicSpent > 0 && publicSpent <= PUBLIC_DAILY_RELATIONS, `public spent ${publicSpent}`)
  resetFollowInstanceForTest()
  const startCollab = relationCalls
  await checkRequiredFollows(many('baseb'), 'scan', { inviteId: 'bbbbbbbbbbbb', maxSpots: 500, deadlineMs: far() })
  // Up to one 1,000-credit chunk (10 relations) can be stranded by the snapshot pull on a recycled instance;
  // before the fix a public drain took 200 relations (20 chunks) from collab scans
  const collab = relationCalls - startCollab
  assert.ok(collab >= baseline - 10, `collab scans kept their budget after a public drain (${collab} vs ${baseline})`)
})

await test('public check: cross-site requests never use up a visitor\'s rate limit; __proto__ is a plain key', async () => {
  delete process.env.WL_DISABLE_RATE_LIMIT
  try {
    for (let i = 0; i < 8; i += 1) {
      assert.equal((await publicPost({ handles: ['bothfollow'] }, { origin: 'https://evil.example', ip: '203.0.113.50' })).status, 403)
    }
    assert.equal((await publicPost({ handles: ['bothfollow'] }, { ip: '203.0.113.50' })).status, 200, 'the real visitor is not throttled')
  } finally {
    process.env.WL_DISABLE_RATE_LIMIT = 'true'
  }
  const out = (await (await publicPost({ handles: ['__proto__', 'bothfollow'] })).json()) as PublicOut
  assert.ok(Object.prototype.hasOwnProperty.call(out.verdicts, '__proto__'), '__proto__ comes back as its own verdict')
  assert.equal(out.verdicts.bothfollow.status, 'ok')
})

await test('public check: no API key means pending, never a cut', async () => {
  delete process.env.TWITTERAPI_IO_KEY
  const out = (await (await publicPost({ handles: ['vibeonly'] })).json()) as PublicOut
  assert.equal(out.available, false)
  assert.equal(out.reason, 'FOLLOW_CHECK_NOT_CONFIGURED')
  assert.equal(out.verdicts.vibeonly.status, 'pending')
  assert.equal(followCalls, 0)
})

// ---- Strict activity (v2): deposit-only wallets, 1-TX EVM and fresh X accounts get cut; doubt never cuts ----
const STRICT_DAYS_AGO = (d: number) => new Date(Date.now() - d * 86_400_000).toUTCString()
function btcWith(tx: number, spent: number) {
  const a = taproot()
  BTC_STATS.set(a.toLowerCase(), { tx, spent })
  return a
}
function evmWith(n: number) {
  const a = evm()
  EVM_NONCE.set(a.toLowerCase(), n)
  return a
}
const { resetXAccountAgeCacheForTest } = await import('../server/wl/x-account-age.ts')
const { setReverseDelegationFinderForTest } = await import('../server/wl/delegation.ts')
// Vault fixtures: burner -> vault (delegate-v2-eth). Everything else has no incoming delegation.
const VAULT_OF = new Map<string, string>()
setReverseDelegationFinderForTest(async (mint: string) => {
  const vault = VAULT_OF.get(mint.toLowerCase())
  return { delegations: vault ? [{ vault, source: 'delegate-v2-eth' as const }] : [], rpcError: false }
})
const STRICT = {
  depositOnly: btcWith(1, 0),
  twoInNoOut: btcWith(2, 0),
  oneSpend1Tx: btcWith(1, 1),
  realBtc: btcWith(2, 1),
  evm1: evmWith(1),
  evm2: evmWith(2),
  oldX: btcWith(40, 12),
  newX: btcWith(40, 12),
}
X_CREATED.set('fannew', STRICT_DAYS_AGO(30))
X_CREATED.set('fanold', STRICT_DAYS_AGO(400))
X_CREATED.set('fanedge', STRICT_DAYS_AGO(91))
const STRICT_LIST = [
  `${STRICT.depositOnly}`,
  `${STRICT.twoInNoOut}`,
  `${STRICT.oneSpend1Tx}`,
  `${STRICT.realBtc}`,
  `${STRICT.evm1}`,
  `${STRICT.evm2}`,
  `@fanold, ${STRICT.oldX}`,
  `@fannew, ${STRICT.newX}`,
].join('\n')

await test('strict v2: deposit-only / no-outgoing / 1-TX wallets cut, real wallets pass, X age enforced', async () => {
  resetXAccountAgeCacheForTest()
  userInfoCalls = 0
  const { token } = mintCollabInviteToken({ community: 'Strict DAO', maxSpots: 10, rail: 'any', strictActivity: true })
  const meta = (await (await GET(new Request(`http://localhost:4173/api/wl/collab-drop?t=${encodeURIComponent(token)}`, { headers: { host: 'localhost:4173' } }))).json()) as { invite: { activityRule: string } }
  assert.equal(meta.invite.activityRule, 'v2')
  const v = verdicts(await scan(token, STRICT_LIST))
  assert.equal(v[1], 'LOW_ACTIVITY_WALLET', 'a single deposit is not use')
  assert.equal(v[2], 'LOW_ACTIVITY_WALLET', '2 incoming, never sent')
  assert.equal(v[3], 'LOW_ACTIVITY_WALLET', '1 TX total')
  assert.equal(v[4], 'clean:no_handle', '2 TXs with 1 outgoing passes')
  assert.equal(v[5], 'LOW_ACTIVITY_WALLET', 'EVM with 1 sent TX')
  assert.equal(v[6], 'clean:no_handle', 'EVM with 2 sent TXs passes')
  assert.equal(v[7], 'clean:ok', 'aged X account passes')
  assert.equal(v[8], 'X_ACCOUNT_TOO_NEW', '30-day-old X account is cut')
  assert.equal(userInfoCalls, 2)
  assert.equal((await get(token)).used, false)
})

await test('strict v2: X age lookup down or unknown never cuts; 91-day account passes; cache reused', async () => {
  resetXAccountAgeCacheForTest()
  userInfoCalls = 0
  userInfoDown = true
  try {
    const { token } = mintCollabInviteToken({ community: 'Strict DAO', maxSpots: 10, rail: 'any', strictActivity: true })
    const v = verdicts(await scan(token, `@fannew, ${STRICT.newX}`))
    assert.equal(v[1], 'clean:ok', 'age unknown is never a cut')
  } finally {
    userInfoDown = false
  }
  const { token } = mintCollabInviteToken({ community: 'Strict DAO', maxSpots: 10, rail: 'any', strictActivity: true })
  assert.equal(verdicts(await scan(token, `@fanedge, ${STRICT.realBtc}`))[1], 'clean:ok')
  const calls = userInfoCalls
  await scan(token, `@fanedge, ${STRICT.realBtc}`)
  assert.equal(userInfoCalls, calls, 'second scan reuses the cached age')
})

await test('strict v2: lock keeps clean rows only and burns once', async () => {
  resetXAccountAgeCacheForTest()
  const { token } = mintCollabInviteToken({ community: 'Strict DAO', maxSpots: 10, rail: 'any', strictActivity: true })
  const res = await post({ token, proofUrl: 'https://x.com/t/status/1', rawText: STRICT_LIST, confirmedOneTime: true, expectCleanRows: [4, 6, 7] })
  assert.equal(res.status, 200)
  const data = (await res.json()) as { receipt: { cleanCount: number } }
  assert.equal(data.receipt.cleanCount, 3)
  assert.equal((await get(token)).used, true)
})

await test('strict v2: receive-only collector with 3+ TXs passes (bc1p only receives inscriptions)', async () => {
  const collector = btcWith(10, 0)
  const farmed = btcWith(4, 0)
  BTC_SENDERS.set(farmed.toLowerCase(), Array(4).fill('bc1qfarmerdustwallet'))
  const { token } = mintCollabInviteToken({ community: 'Strict DAO', maxSpots: 10, rail: 'any', strictActivity: true })
  const v = verdicts(await scan(token, `${collector}\n${btcWith(3, 0)}\n${farmed}`))
  assert.equal(v[1], 'clean:no_handle', 'OG airdrops from many projects pass')
  assert.equal(v[2], 'clean:no_handle')
  assert.equal(v[3], 'SINGLE_SENDER_DUST', '4 dust drops all from one farmer wallet is cut')
})

await test('strict v2: Cold Vault rescue needs a 2+ TX L1 vault; 1-TX burner gets the rescue too', async () => {
  const weakVault = evmWith(1)
  const strongVault = evmWith(9)
  const burner0Weak = evmWith(0)
  const burner0Strong = evmWith(0)
  const burner1Strong = evmWith(1)
  const burner1None = evmWith(1)
  const strongVault2 = evmWith(9)
  VAULT_OF.set(burner0Weak.toLowerCase(), weakVault)
  VAULT_OF.set(burner0Strong.toLowerCase(), strongVault)
  VAULT_OF.set(burner1Strong.toLowerCase(), strongVault2)
  const { token } = mintCollabInviteToken({ community: 'Strict DAO', maxSpots: 10, rail: 'any', strictActivity: true })
  const v = verdicts(await scan(token, [burner0Weak, burner0Strong, burner1Strong, burner1None].join('\n')))
  assert.equal(v[1], 'EMPTY_WALLET_0TX', 'vault whose only TX is the delegation does not rescue under v2')
  assert.equal(v[2], 'clean:no_handle', '0-TX burner on a real vault passes')
  assert.equal(v[3], 'clean:no_handle', '1-TX burner on a real vault passes')
  assert.equal(v[4], 'LOW_ACTIVITY_WALLET', '1-TX wallet with no vault is cut')
  // v1 keeps the old 1-TX L1 vault floor
  const old = mintCollabInviteToken({ community: 'Old DAO', maxSpots: 10, rail: 'any' })
  assert.equal(verdicts(await scan(old.token, burner0Weak))[1], 'clean:no_handle')
})

type VScan = Scan & { clean: Array<{ rowNum: number; followStatus: string | null; vouched?: boolean }>; blocked: Array<{ rowNum: number; code: string; detail?: string }> }
await test('voucher: fresh bc1p passes with an active 0x + handle; weak / missing-handle / reused vouchers do not', async () => {
  resetXAccountAgeCacheForTest()
  const goodV = evmWith(12)
  const weakV = evmWith(3)
  const ctr = evmWith(12)
  const { token } = mintCollabInviteToken({ community: 'Voucher DAO', maxSpots: 10, rail: 'btc', strictActivity: true })
  const list = [
    `@fanv1, ${taproot()}, ${goodV}`,
    `@fanv2, ${taproot()}, ${weakV}`,
    `${taproot()}, ${ctr}`,
    `@fanv4, ${taproot()}, ${goodV}`,
    `@fanv5, ${btcWith(2, 1)}, ${evmWith(12)}`,
    `@fanv6, ${btcWith(4, 0)}, ${evmWith(12)}`,
  ].join('\n')
  const sc = (await scan(token, list)) as VScan
  const v = verdicts(sc)
  assert.equal(v[1], 'clean:ok', 'fresh bc1p backed by a 12-TX 0x passes')
  assert.equal(sc.clean.find((c) => c.rowNum === 1)?.vouched, true)
  assert.equal(v[2], 'VOUCH_REJECTED', 'weak voucher does not rescue (and says why)')
  assert.match(sc.blocked.find((b) => b.rowNum === 2)?.detail ?? '', /backup 0x wallet has 3 sent/)
  assert.equal(v[3], 'EMPTY_WALLET_0TX', 'no handle: the backup is ignored and the bc1p is judged alone')
  assert.equal(v[4], 'VOUCH_REJECTED', 'same voucher twice in one list')
  assert.equal(v[5], 'clean:ok', 'active bc1p passes on its own')
  assert.equal(sc.clean.find((c) => c.rowNum === 5)?.vouched, false, 'voucher not consumed when not needed')
  assert.equal(v[6], 'clean:ok', 'receive-only 4 TX from 4 senders passes')
})

await test('voucher: locks the 0x so it cannot vouch again or take its own Robinhood spot', async () => {
  resetXAccountAgeCacheForTest()
  const vouch = evmWith(15)
  const a = mintCollabInviteToken({ community: 'Voucher A', maxSpots: 5, rail: 'btc', strictActivity: true })
  const listA = `@fanva, ${taproot()}, ${vouch}`
  const res = await post({ token: a.token, proofUrl: 'https://x.com/t/status/1', rawText: listA, confirmedOneTime: true, expectCleanRows: [1] })
  assert.equal(res.status, 200)
  const b = mintCollabInviteToken({ community: 'Voucher B', maxSpots: 5, rail: 'btc', strictActivity: true })
  const vb = verdicts(await scan(b.token, `@fanvb, ${taproot()}, ${vouch}`))
  assert.equal(vb[1], 'VOUCH_REJECTED', 'voucher already used cannot back a second wallet')
  const rh = mintCollabInviteToken({ community: 'RH C', maxSpots: 5, rail: 'robinhood', strictActivity: true })
  const vr = (await scan(rh.token, `@fanvc, ${vouch}`)) as Scan
  assert.equal(vr.alreadyWhitelisted?.[0]?.code, 'ALREADY_WHITELISTED', 'a used voucher cannot take its own RH spot')
})

await test('voucher: L2-only 0x, dust-farm bc1p, unknown X age and malformed backups', async () => {
  resetXAccountAgeCacheForTest()
  const l2Only = evm()
  EVM_L2_NONCE.set(l2Only.toLowerCase(), 20)
  const dust = btcWith(4, 0)
  BTC_SENDERS.set(dust.toLowerCase(), Array(4).fill('bc1qfarmerdust2'))
  const { token } = mintCollabInviteToken({ community: 'Voucher DAO', maxSpots: 10, rail: 'btc', strictActivity: true })
  const sc = (await scan(token, [
    `@fanw1, ${taproot()}, ${l2Only}`,
    `@fanw2, ${dust}, ${evmWith(14)}`,
    `@fanw3, ${btcWith(2, 1)}, 0x1234`,
  ].join('\n'))) as VScan
  const v = verdicts(sc)
  assert.equal(v[1], 'VOUCH_REJECTED', '1-cent L2 self-sends cannot make a voucher')
  assert.match(sc.blocked.find((b) => b.rowNum === 1)?.detail ?? '', /Ethereum mainnet/)
  assert.equal(v[2], 'SINGLE_SENDER_DUST', 'a voucher never rescues a dust-farm wallet')
  assert.equal(v[3], 'clean:ok', 'a malformed backup is dropped, the active bc1p still passes')
  userInfoDown = true
  try {
    resetXAccountAgeCacheForTest()
    const t2 = mintCollabInviteToken({ community: 'Voucher DAO', maxSpots: 10, rail: 'btc', strictActivity: true })
    const v2 = verdicts(await scan(t2.token, `@fanw4, ${taproot()}, ${evmWith(14)}\n@fanw5, ${btcWith(5, 2)}`))
    assert.equal(v2[1], 'X_ACCOUNT_TOO_NEW', 'vouched rows fail closed when X age is unknown')
    assert.equal(v2[2], 'clean:ok', 'normal rows still never cut on unknown age')
  } finally {
    userInfoDown = false
  }
})

await test('voucher: only on BTC-only v2 links; a 2-wallet row elsewhere stays MULTIPLE_WALLETS_IN_ROW', async () => {
  const anyV2 = mintCollabInviteToken({ community: 'Any', maxSpots: 5, rail: 'any', strictActivity: true })
  assert.equal(verdicts(await scan(anyV2.token, `@fanvx, ${taproot()}, ${evmWith(12)}`))[1], 'MULTIPLE_WALLETS_IN_ROW')
  const btcV1 = mintCollabInviteToken({ community: 'Old', maxSpots: 5, rail: 'btc' })
  assert.equal(verdicts(await scan(btcV1.token, `@fanvy, ${taproot()}, ${evmWith(12)}`))[1], 'MULTIPLE_WALLETS_IN_ROW')
})

await test('legacy v1 links unchanged: deposit-only and 1-TX wallets still pass, no X age lookups', async () => {
  resetXAccountAgeCacheForTest()
  userInfoCalls = 0
  const { token } = mintCollabInviteToken({ community: 'Old DAO', maxSpots: 10, rail: 'any' })
  const v = verdicts(await scan(token, STRICT_LIST))
  assert.equal(v[1], 'clean:no_handle')
  assert.equal(v[5], 'clean:no_handle')
  assert.equal(v[8], 'clean:ok', 'fresh X account not age-checked on old links')
  assert.equal(userInfoCalls, 0)
})

await test('blocked rows expose all distinct reason codes (codes[]) for combined burner + non-follower rescue', async () => {
  const { token } = mintCollabInviteToken({ community: 'Rescue DAO', maxSpots: 5, rail: 'any' })
  const sc = (await scan(token, `@smokeonly, ${evm()}\n@bothfollow, ${active(evm())}`)) as {
    blocked: Array<{ rowNum: number; code: string; codes?: string[]; detail: string }>
    clean: Array<{ rowNum: number }>
  }
  assert.equal(sc.clean.length, 1)
  assert.equal(sc.blocked.length, 1)
  const b = sc.blocked[0]
  assert.equal(b.code, 'EMPTY_WALLET_0TX')
  assert.deepEqual(b.codes, ['EMPTY_WALLET_0TX', 'NOT_FOLLOWING'])
})

await test('project branding and invite text use the deploying team’s settings', async () => {
  const { POST: mint } = await import('../api/wl/collab-mint.ts')
  const secret = randomBytes(32).toString('hex')
  process.env.WL_ADMIN_SECRET = secret
  const request = () => new Request('https://demo.example/api/wl/collab-mint', {
    method: 'POST', headers: { authorization: 'Bearer ' + secret },
    body: JSON.stringify({ community: 'Sample DAO', maxSpots: 4 }),
  })
  try {
    assert.equal((await mint(request())).status, 400)
    process.env.WL_BASE_URL = 'https://demo.example/'
    const result = await mint(request())
    assert.equal(result.status, 200)
    const { url, dmTemplate } = await result.json()
    assert.equal(new URL(url).origin, 'https://demo.example')
    assert.ok(dmTemplate.includes('https://demo.example/check'))
    assert.ok(dmTemplate.includes('Demo Project') && dmTemplate.includes('@DemoProject'))
    assert.ok(!dmTemplate.includes(secret))
  } finally {
    delete process.env.WL_ADMIN_SECRET
    delete process.env.WL_BASE_URL
  }
})

await test('new installs get seven days even after 2027 and explicit deadlines win', async () => {
  const nowMs = Date.UTC(2031, 0, 1)
  const args = { nowMs, community: 'Sample DAO', maxSpots: 2 }
  assert.equal(mintCollabInviteToken(args).payload.exp, nowMs + 7 * 86400000)
  const expiresAtIso = '2031-01-02T00:00:00Z'
  assert.equal(mintCollabInviteToken({ ...args, expiresAtIso }).payload.exp, Date.parse(expiresAtIso))
})

console.log(`\n${passed} Drop Box gates passed`)
