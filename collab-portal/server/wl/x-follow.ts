import { BlobNotFoundError, BlobPreconditionFailedError, get, list, put } from '@vercel/blob'
import { isWlProductionRuntime } from './config.js'

/**
 * Required-follow check for collab winners (Wave 02 rule, Dec 11 2026):
 * a winner row that carries an X handle must follow BOTH accounts below.
 *
 * Source: twitterapi.io (owner budget: max $5 over the 4-day window).
 *  1. A full follower snapshot per account (pages of 200, $0.002/page), refreshed at most
 *     once per 6h bucket under a Blob lease, written only when complete.
 *     Being in a complete snapshot = following.
 *  2. Anyone NOT in the snapshot gets a live check_follow_relationship call ($0.001),
 *     so a stale snapshot never cuts a winner who just followed. Pair results are cached
 *     in memory so re-scans of the same list cost nothing.
 *  3. Spend is claimed in 1,000-credit chunks written once to Blob (allowOverwrite:false),
 *     so concurrent instances can never overspend the daily cap. Scans may use 70% of the
 *     cap; each invite also has its own daily allowance (scan and lock counted apart).
 * Outcomes: following -> ok; live "false" -> not_following; X says the user does not exist
 * (for every pair checked) -> not_found; anything else in doubt -> pending (never a cut).
 */

const ENV_FOLLOW_ACCOUNTS = (process.env.WL_REQUIRED_FOLLOW_ACCOUNT || '')
  .split(',')
  .map((s) => s.trim().replace(/^@+/, ''))
  .filter((s) => /^[A-Za-z0-9_]{1,15}$/.test(s))

export const REQUIRED_FOLLOW_ACCOUNTS: readonly string[] =
  ENV_FOLLOW_ACCOUNTS.length > 0 ? ENV_FOLLOW_ACCOUNTS : ['OrdVibeHQ']

const API_BASE = 'https://api.twitterapi.io'
const CACHE_PREFIX = 'wl/x-followers/'
const SNAPSHOT_BUCKET_MS = 6 * 60 * 60_000
const REFRESH_RETRY_SLOT_MS = 10 * 60_000 // a failed pull is retried at most every 10 min
const MEMORY_TTL_MS = 60_000
const PAGE_SIZE = 200
const MAX_PAGES_PER_ACCOUNT = 60
const CREDITS_PER_PAGE = 200
const CREDITS_PER_RELATION = 100
const DAILY_CREDIT_CAP = 120_000 // $1.20/day, $4.80 over 4 days
const CHUNK_CREDITS = 1_000
const MAX_CHUNKS_PER_DAY = DAILY_CREDIT_CAP / CHUNK_CREDITS
const SCAN_MAX_CHUNKS = Math.floor(MAX_CHUNKS_PER_DAY * 0.7)
const INVITE_SLOT_RELATIONS = 10
const INVITE_SCAN_RELATIONS_PER_SPOT = 6 // 2 accounts x 3 full re-checks per spot per day
const INVITE_LOCK_RELATIONS_PER_SPOT = 4 // 2 accounts x 2 lock attempts per spot per day
// Public /check page: its own durable daily pool, the ONLY thing it can spend (never the shared chunk
// ceiling collab scans use), so anonymous traffic can never touch the collab budget
export const PUBLIC_DAILY_RELATIONS = 200 // 200 x 100 credits = 20,000 credits = $0.20/day max
// One visitor's (hashed IP) share of that pool, so a single visitor can't use up everyone's day
export const PUBLIC_VISITOR_DAILY_RELATIONS = 40
const PUBLIC_SLOT_RELATIONS = 2 // 1 handle x 2 accounts: a cold instance never strands a big slot
// Hashfall (/hash) claims: own isolated durable daily pool + durable per-run cap so cold lambdas
// never strand 1,000-credit collab chunks and 1 winning run can never DoS other Hashfall claimants.
export const HASHFALL_DAILY_RELATIONS = 400 // 400 x 100 credits = 40,000 credits = $0.40/day max
export const HASHFALL_RUN_DAILY_RELATIONS = 10 // max 10 live checks per winning proof.id across all instances
const HASHFALL_SLOT_RELATIONS = 2
const SAFE_CLIENT_KEY_RE = /^[a-f0-9]{16,64}$/
const FETCH_TIMEOUT_MS = 8_000
const REFRESH_TIME_BUDGET_MS = 25_000
const RELATION_CONCURRENCY = 6 // paid twitterapi.io accounts get 20 req/s; stay well under it
const RATE_LIMIT_RETRIES_MS = [1_200, 2_500] // 429 back-off, then give up (pending, never a cut)
const PAIR_TTL_MS = { following: 30 * 60_000, not_following: 45_000, missing: 10 * 60_000 } as const
const SAFE_HANDLE_RE = /^[a-z0-9_]{1,15}$/

export type FollowVerdict =
  | { status: 'ok' }
  | { status: 'not_following'; missing: string[] }
  | { status: 'not_found' }
  | { status: 'pending'; reason: string }

export interface FollowCheckResult {
  available: boolean
  checkedAtIso: string | null
  reason: string | null
  verdicts: Map<string, FollowVerdict>
}

export type FollowPurpose = 'scan' | 'lock' | 'public' | 'hashfall'
export interface FollowCheckContext {
  inviteId?: string
  maxSpots?: number
  /** Optional smaller durable slot size for single-handle lock checks (prevents cold-start stranding). */
  slotRelations?: number
  /** Public purpose only: a keyed hash of the visitor's IP (hex), never the raw IP */
  clientKey?: string
}
export type FollowChecker = (
  handles: string[],
  purpose: FollowPurpose,
  ctx?: FollowCheckContext,
) => Promise<FollowCheckResult>

interface FollowerSnapshot {
  version: 1
  account: string
  fetchedAtMs: number
  count: number
  handles: string[]
}

type PairOutcome = 'following' | 'not_following' | 'missing'
type RelationOutcome = PairOutcome | 'error' | 'skipped'

const memoryBlobs = new Map<string, string>()
const memorySnapshots = new Map<string, { loadedAtMs: number; snap: FollowerSnapshot | null; settled: boolean }>()
const pairCache = new Map<string, { outcome: PairOutcome; atMs: number }>()
let creditPool = { day: '', credits: 0 }
const invitePools = new Map<string, { day: string; relations: number }>()
let budgetChain: Promise<unknown> = Promise.resolve()
let testChecker: FollowChecker | null = null

export function setFollowCheckerForTest(fn: FollowChecker | null): void {
  testChecker = fn
}

export function resetFollowCacheForTest(): void {
  memoryBlobs.clear()
  resetFollowInstanceForTest()
}

/** Simulates a fresh serverless instance: drops in-memory pools and caches, keeps the durable store. */
export function resetFollowInstanceForTest(): void {
  memorySnapshots.clear()
  pairCache.clear()
  creditPool = { day: '', credits: 0 }
  invitePools.clear()
  canary = null
}

const ZERO_WIDTH_RE = /[\u200B-\u200D\u2060\uFEFF\u00AD]/g

export function normalizeXHandle(raw: string | null | undefined): string | null {
  if (!raw) return null
  const h = raw.normalize('NFKC').replace(ZERO_WIDTH_RE, '').trim().replace(/^@/, '').toLowerCase()
  return SAFE_HANDLE_RE.test(h) ? h : null
}

function useMemoryBlobs(): boolean {
  if (isWlProductionRuntime()) return false
  return process.env.WL_USE_MEMORY_STORE === 'true' || !process.env.BLOB_READ_WRITE_TOKEN
}

function isExistsError(err: unknown): boolean {
  if (err instanceof BlobPreconditionFailedError) return true
  const name = err instanceof Error ? err.name : ''
  const msg = err instanceof Error ? err.message : ''
  return name === 'BlobPreconditionFailedError' || /already exists|precondition failed|allowOverwrite/i.test(msg)
}

async function readJsonBlob<T>(pathname: string): Promise<T | null> {
  if (useMemoryBlobs()) {
    const raw = memoryBlobs.get(pathname)
    return raw ? (JSON.parse(raw) as T) : null
  }
  if (!process.env.BLOB_READ_WRITE_TOKEN) return null
  try {
    const res = await get(pathname, { access: 'private', useCache: false })
    if (!res || res.statusCode !== 200 || !res.stream) return null
    return JSON.parse(await new Response(res.stream).text()) as T
  } catch (err) {
    const name = err instanceof Error ? err.name : ''
    if (err instanceof BlobNotFoundError || name === 'BlobNotFoundError') return null
    console.error('[x-follow] blob read failed:', pathname, err)
    return null
  }
}

/** Write-once or overwrite. 'exists' only when allowOverwrite=false and the blob is already there. */
async function putJsonBlob(pathname: string, value: unknown, allowOverwrite: boolean): Promise<'ok' | 'exists' | 'error'> {
  const body = JSON.stringify(value)
  if (useMemoryBlobs()) {
    if (!allowOverwrite && memoryBlobs.has(pathname)) return 'exists'
    memoryBlobs.set(pathname, body)
    return 'ok'
  }
  if (!process.env.BLOB_READ_WRITE_TOKEN) return 'error'
  try {
    await put(pathname, body, {
      access: 'private',
      allowOverwrite,
      addRandomSuffix: false,
      contentType: 'application/json; charset=utf-8',
    })
    return 'ok'
  } catch (err) {
    if (!allowOverwrite && isExistsError(err)) return 'exists'
    console.error('[x-follow] blob write failed:', pathname, err)
    return 'error'
  }
}

async function countPrefix(prefix: string): Promise<number | null> {
  if (useMemoryBlobs()) {
    let n = 0
    for (const k of memoryBlobs.keys()) if (k.startsWith(prefix)) n += 1
    return n
  }
  if (!process.env.BLOB_READ_WRITE_TOKEN) return null
  try {
    let n = 0
    let cursor: string | undefined
    for (let page = 0; page < 5; page += 1) {
      const res = await list({ prefix, limit: 1000, cursor })
      n += res.blobs.length
      if (!res.hasMore) break
      cursor = res.cursor
    }
    return n
  } catch (err) {
    console.error('[x-follow] blob list failed:', prefix, err)
    return null
  }
}

/**
 * Claim up to `want` numbered slots under `prefix` (indexes below `ceiling`), each written once.
 * The list count is only a starting hint; the write-once put is what makes a claim atomic.
 */
async function claimSlots(prefix: string, want: number, ceiling: number, nowMs: number): Promise<number> {
  if (want <= 0) return 0
  const start = await countPrefix(prefix)
  if (start === null) return 0
  let next = start
  let got = 0
  while (got < want && next < ceiling) {
    const batch: number[] = []
    for (let i = next; i < Math.min(ceiling, next + (want - got)); i += 1) batch.push(i)
    next += batch.length
    const results = await Promise.all(
      batch.map((i) => putJsonBlob(`${prefix}${String(i).padStart(4, '0')}.json`, { atMs: nowMs }, false)),
    )
    got += results.filter((r) => r === 'ok').length
    if (results.includes('error')) break
  }
  return got
}

const dayOf = (nowMs: number) => new Date(nowMs).toISOString().slice(0, 10)

function withBudgetLock<T>(fn: () => Promise<T>): Promise<T> {
  const run = budgetChain.then(fn, fn)
  budgetChain = run.catch(() => undefined)
  return run
}

/** Top up an in-memory allowance from durable slots (each slot = `perSlot` relations) until it covers `units`. */
async function drawPool(
  key: string,
  prefix: string,
  slotCeiling: number,
  perSlot: number,
  units: number,
  day: string,
  nowMs: number,
): Promise<{ day: string; relations: number }> {
  let inv = invitePools.get(key) ?? { day, relations: 0 }
  if (inv.day !== day) inv = { day, relations: 0 }
  invitePools.set(key, inv)
  if (inv.relations < units) {
    const got = await claimSlots(prefix, Math.ceil((units - inv.relations) / perSlot), slotCeiling, nowMs)
    inv.relations += got * perSlot
  }
  return inv
}

/**
 * Reserve `units` x `creditsPerUnit` against the durable daily cap (and the invite's own
 * allowance when given). Returns how many units were granted; nothing is charged beyond that.
 */
async function reserveUnits(
  units: number,
  creditsPerUnit: number,
  purpose: FollowPurpose,
  nowMs: number,
  ctx?: FollowCheckContext,
): Promise<number> {
  if (units <= 0) return 0
  return withBudgetLock(async () => {
    const day = dayOf(nowMs)
    if (creditPool.day !== day) creditPool = { day, credits: 0 }

    if (purpose === 'public') {
      // Visitor share first, then the global public pool; the public slots are the whole money cap
      const visitor = ctx?.clientKey && SAFE_CLIENT_KEY_RE.test(ctx.clientKey) ? ctx.clientKey.slice(0, 32) : 'anon'
      const perSlot = PUBLIC_SLOT_RELATIONS
      const mine = await drawPool(
        `public-visitor|${visitor}`,
        `${CACHE_PREFIX}budget/${day}/public-visitor-${visitor}-`,
        Math.ceil(PUBLIC_VISITOR_DAILY_RELATIONS / perSlot),
        perSlot,
        units,
        day,
        nowMs,
      )
      const want = Math.min(units, mine.relations)
      if (want <= 0) return 0
      const all = await drawPool(
        'public|all',
        `${CACHE_PREFIX}budget/${day}/public-all-`,
        Math.ceil(PUBLIC_DAILY_RELATIONS / perSlot),
        perSlot,
        want,
        day,
        nowMs,
      )
      const granted = Math.min(want, all.relations)
      mine.relations -= granted
      all.relations -= granted
      return granted
    }

    if (purpose === 'hashfall') {
      // Isolated durable per-run + global Hashfall pool (decoupled from shared collab chunk-*)
      const runKey = ctx?.clientKey && SAFE_CLIENT_KEY_RE.test(ctx.clientKey) ? ctx.clientKey.slice(0, 32) : 'anon'
      const perSlot = HASHFALL_SLOT_RELATIONS
      const mine = await drawPool(
        `hashfall-run|${runKey}`,
        `${CACHE_PREFIX}budget/${day}/hashfall-run-${runKey}-`,
        Math.ceil(HASHFALL_RUN_DAILY_RELATIONS / perSlot),
        perSlot,
        units,
        day,
        nowMs,
      )
      const want = Math.min(units, mine.relations)
      if (want <= 0) return 0
      const all = await drawPool(
        'hashfall|all',
        `${CACHE_PREFIX}budget/${day}/hashfall-all-`,
        Math.ceil(HASHFALL_DAILY_RELATIONS / perSlot),
        perSlot,
        want,
        day,
        nowMs,
      )
      const granted = Math.min(want, all.relations)
      mine.relations -= granted
      all.relations -= granted
      return granted
    }

    let allowed = units
    let inv: { day: string; relations: number } | null = null
    // Collab traffic draws from its invite's own pool
    const perInviteSlot = Math.max(1, Math.min(INVITE_SLOT_RELATIONS, Math.floor(ctx?.slotRelations ?? INVITE_SLOT_RELATIONS)))
    const pool = ctx?.inviteId
      ? {
          key: `${ctx.inviteId}|${purpose}`,
          prefix: `${CACHE_PREFIX}budget/${day}/invite-${ctx.inviteId}-${purpose}-`,
          perSlot: perInviteSlot,
          slotCeiling: Math.ceil(
            (Math.max(5, Math.min(500, ctx.maxSpots ?? 10)) *
              (purpose === 'scan' ? INVITE_SCAN_RELATIONS_PER_SPOT : INVITE_LOCK_RELATIONS_PER_SPOT)) /
              perInviteSlot,
          ),
        }
      : null
    if (pool) {
      inv = await drawPool(pool.key, pool.prefix, pool.slotCeiling, pool.perSlot, units, day, nowMs)
      allowed = Math.min(units, inv.relations)
    }
    if (allowed <= 0) return 0

    const needCredits = allowed * creditsPerUnit - creditPool.credits
    if (needCredits > 0) {
      const got = await claimSlots(
        `${CACHE_PREFIX}budget/${day}/chunk-`,
        Math.ceil(needCredits / CHUNK_CREDITS),
        purpose === 'lock' ? MAX_CHUNKS_PER_DAY : SCAN_MAX_CHUNKS,
        nowMs,
      )
      creditPool.credits += got * CHUNK_CREDITS
    }
    const granted = Math.min(allowed, Math.floor(creditPool.credits / creditsPerUnit))
    creditPool.credits -= granted * creditsPerUnit
    if (inv) inv.relations -= granted
    return granted
  })
}

class FollowApiError extends Error {
  constructor(
    readonly httpStatus: number,
    readonly bodyMessage: string,
  ) {
    super(`FOLLOW_API_HTTP_${httpStatus}`)
  }
}

async function apiGet<T>(fetchImpl: typeof fetch, apiKey: string, path: string, params: Record<string, string>): Promise<T> {
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await apiGetOnce<T>(fetchImpl, apiKey, path, params)
    } catch (err) {
      const wait = RATE_LIMIT_RETRIES_MS[attempt]
      if (!(err instanceof FollowApiError) || err.httpStatus !== 429 || wait === undefined) throw err
      await new Promise((r) => setTimeout(r, wait + Math.floor(Math.random() * 400)))
    }
  }
}

async function apiGetOnce<T>(fetchImpl: typeof fetch, apiKey: string, path: string, params: Record<string, string>): Promise<T> {
  const url = new URL(`${API_BASE}${path}`)
  for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v)
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS)
  try {
    const res = await fetchImpl(url, { headers: { 'X-API-Key': apiKey }, signal: ctrl.signal })
    const data = (await res.json().catch(() => null)) as (T & { status?: string; message?: string; msg?: string }) | null
    if (!res.ok || !data) {
      throw new FollowApiError(res.status, String(data?.message ?? data?.msg ?? ''))
    }
    return data
  } finally {
    clearTimeout(timer)
  }
}

interface FollowersPage {
  followers?: Array<{ userName?: string; screen_name?: string; username?: string }>
  has_next_page?: boolean
  next_cursor?: string
  status?: string
}

async function pullFullSnapshot(
  account: string,
  fetchImpl: typeof fetch,
  apiKey: string,
  nowMs: number,
  stopAtMs: number,
  progress: { pages: number },
): Promise<FollowerSnapshot | null> {
  const handles = new Set<string>()
  let cursor = ''
  for (let page = 0; page < MAX_PAGES_PER_ACCOUNT; page += 1) {
    progress.pages = page
    if (Date.now() > stopAtMs) return null
    if ((await reserveUnits(1, CREDITS_PER_PAGE, 'lock', nowMs)) < 1) return null
    let data: FollowersPage
    try {
      data = await apiGet<FollowersPage>(fetchImpl, apiKey, '/twitter/user/followers', {
        userName: account,
        pageSize: String(PAGE_SIZE),
        cursor,
      })
    } catch (err) {
      console.error('[x-follow] followers page failed:', account, err instanceof Error ? err.message : err)
      return null
    }
    if ((data.status && data.status !== 'success') || !Array.isArray(data.followers)) return null
    for (const f of data.followers) {
      const h = normalizeXHandle(f.userName ?? f.screen_name ?? f.username ?? null)
      if (h) handles.add(h)
    }
    if (!data.has_next_page || !data.next_cursor) {
      return { version: 1, account: account.toLowerCase(), fetchedAtMs: nowMs, count: handles.size, handles: [...handles] }
    }
    cursor = data.next_cursor
  }
  return null // hit the page ceiling: treat as incomplete, never as truth
}

const GIVE_UP_AFTER_PAGES = 2

async function loadSnapshot(
  account: string,
  fetchImpl: typeof fetch,
  apiKey: string,
  nowMs: number,
  stopAtMs: number,
  allowRefresh: boolean,
): Promise<FollowerSnapshot | null> {
  const key = account.toLowerCase()
  const mem = memorySnapshots.get(key)
  const bucket = Math.floor(nowMs / SNAPSHOT_BUCKET_MS)
  // A stale snapshot memoized by public traffic is good enough for public, never for collab (which may refresh it)
  if (mem && nowMs - mem.loadedAtMs < MEMORY_TTL_MS && (mem.settled || !allowRefresh)) return mem.snap

  let snap = await readJsonBlob<FollowerSnapshot>(`${CACHE_PREFIX}${key}.json`)
  if (snap && (snap.version !== 1 || !Array.isArray(snap.handles))) snap = null
  const fresh = snap && Math.floor(snap.fetchedAtMs / SNAPSHOT_BUCKET_MS) === bucket
  // Public /check reads whatever snapshot exists and never pays for a refresh (collab traffic does)
  if (!fresh && allowRefresh) {
    // One refresher per 10-min slot across all instances while the 6h snapshot is stale; losers keep the old one
    const slot = Math.floor(nowMs / REFRESH_RETRY_SLOT_MS)
    // A pull that already failed expensively this 6h bucket is not retried until the next one
    const gaveUp = await readJsonBlob<{ atMs: number }>(`${CACHE_PREFIX}giveup-${key}-${bucket}.json`)
    const lease = gaveUp
      ? 'exists'
      : await putJsonBlob(`${CACHE_PREFIX}lease-${key}-${slot}.json`, { atMs: nowMs }, false)
    if (lease === 'ok') {
      const progress = { pages: 0 }
      const next = await pullFullSnapshot(account, fetchImpl, apiKey, nowMs, stopAtMs, progress)
      // A full pull that shrinks the list by >30% is suspicious (API hiccup): keep the old one
      const accepted = Boolean(next && (!snap || next.count >= snap.count * 0.7))
      // A pull that never started (deadline, budget) or failed on its first page retries in the next
      // 10-minute slot (1 page at most). A pull that paid for 2+ pages and still failed, or came back
      // shrunk, waits for the next 6h bucket: live checks cover the gap.
      if (!accepted && (next || progress.pages >= GIVE_UP_AFTER_PAGES)) {
        await putJsonBlob(`${CACHE_PREFIX}giveup-${key}-${bucket}.json`, { atMs: nowMs, pages: progress.pages }, false)
      }
      if (next && accepted) {
        const latest = await readJsonBlob<FollowerSnapshot>(`${CACHE_PREFIX}${key}.json`)
        if (!latest || latest.fetchedAtMs < next.fetchedAtMs) {
          await putJsonBlob(`${CACHE_PREFIX}${key}.json`, next, true)
        }
        snap = next
      }
    }
  }
  memorySnapshots.set(key, { loadedAtMs: nowMs, snap, settled: Boolean(fresh) || allowRefresh })
  return snap
}

interface RelationResponse {
  data?: { following?: boolean }
  status?: string
  message?: string
  msg?: string
}

// Only a message that is clearly about the user counts as "user does not exist". Generic route 404s
// ("Not Found"), "resource not found", "target user ...", and auth errors stay transient (pending).
const USER_MISSING_RE =
  /\b(?:user|account|source|screen[\s_]*name|user[\s_]*name)\b[^.]{0,40}\b(?:not\s*found|does\s*not\s*exist|suspended)\b|\bno\s*such\s*user\b/i
const NOT_ABOUT_SOURCE_RE =
  /target|api[\s_-]*key|route|endpoint|resource|path|token|auth|invalid|permission|quota|credit|rate|limit|retry|try\s*again|temporar|service|fail|timeout|unavailable/i
const isUserMissingMessage = (m: string) => USER_MISSING_RE.test(m) && !NOT_ABOUT_SOURCE_RE.test(m)
// "User does not exist" only counts after a canary proves the API still answers for a user that
// does exist (our own two accounts). Otherwise every "missing" in the batch is an outage: pending.
const CANARY_TTL_MS = 60_000
let canary: { startedAtMs: number; atMs: number; healthy: boolean } | null = null

async function checkRelation(
  fetchImpl: typeof fetch,
  apiKey: string,
  source: string,
  target: string,
): Promise<RelationOutcome> {
  try {
    const data = await apiGet<RelationResponse>(fetchImpl, apiKey, '/twitter/user/check_follow_relationship', {
      source_user_name: source,
      target_user_name: target,
    })
    if (data.status === 'success' && typeof data.data?.following === 'boolean') {
      return data.data.following ? 'following' : 'not_following'
    }
    // 200 with an error body: only an explicit "user missing" message counts as missing
    return isUserMissingMessage(String(data.message ?? data.msg ?? '')) ? 'missing' : 'error'
  } catch (err) {
    // Only a clear client-side "this user does not exist" answer can cut; rate limits,
    // auth trouble, 5xx and timeouts are transient and leave the winner pending
    if (
      err instanceof FollowApiError &&
      [400, 404].includes(err.httpStatus) &&
      isUserMissingMessage(err.bodyMessage)
    ) {
      return 'missing'
    }
    return 'error'
  }
}

/** One paid check on our own two accounts (both exist): a clear answer means "missing" really is missing. */
async function apiAnswersForRealUsers(
  fetchImpl: typeof fetch,
  apiKey: string,
  purpose: FollowPurpose,
  nowMs: number,
  ctx: FollowCheckContext,
  lastMissingAtMs: number,
): Promise<boolean> {
  // A canary only vouches for "missing" answers that came back BEFORE it ran: an older healthy canary
  // says nothing about an outage that started since
  const startedAtMs = Date.now()
  if (canary && canary.startedAtMs > lastMissingAtMs && startedAtMs - canary.atMs < CANARY_TTL_MS) return canary.healthy
  if ((await reserveUnits(1, CREDITS_PER_RELATION, purpose, nowMs, ctx)) < 1) return false
  const canarySource = (REQUIRED_FOLLOW_ACCOUNTS as readonly string[])[1] ?? 'ItsSmokeDev'
  const o = await checkRelation(fetchImpl, apiKey, canarySource, REQUIRED_FOLLOW_ACCOUNTS[0])
  canary = { startedAtMs, atMs: Date.now(), healthy: o === 'following' || o === 'not_following' }
  return canary.healthy
}

async function runPool<T>(items: T[], concurrency: number, fn: (item: T) => Promise<void>): Promise<void> {
  let idx = 0
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (idx < items.length) {
      const current = items[idx]
      idx += 1
      await fn(current)
    }
  })
  await Promise.all(workers)
}

function cachedPair(key: string, nowMs: number): PairOutcome | null {
  const hit = pairCache.get(key)
  if (!hit) return null
  if (nowMs - hit.atMs > PAIR_TTL_MS[hit.outcome]) {
    pairCache.delete(key)
    return null
  }
  return hit.outcome
}

export async function checkRequiredFollows(
  handles: string[],
  purpose: FollowPurpose,
  opts: {
    fetchImpl?: typeof fetch
    nowMs?: number
    deadlineMs?: number
    inviteId?: string
    maxSpots?: number
    slotRelations?: number
    clientKey?: string
    /** Skip refreshing the full 6h follower snapshot (read cached snapshot + run live check). */
    allowSnapshotRefresh?: boolean
    /** Skip the cached follower snapshot completely and verify live against X (blocks stale-snapshot unfollowers). */
    bypassSnapshot?: boolean
    /** Bypass the 45-second negative pairCache so a player who just clicked Follow verifies immediately. */
    freshNotFollowing?: boolean
  } = {},
): Promise<FollowCheckResult> {
  if (testChecker) return testChecker(handles, purpose, { inviteId: opts.inviteId, maxSpots: opts.maxSpots, slotRelations: opts.slotRelations, clientKey: opts.clientKey })
  const verdicts = new Map<string, FollowVerdict>()
  const wanted = [...new Set(handles.map((h) => normalizeXHandle(h)).filter((h): h is string => Boolean(h)))]
  const pendingAll = (reason: string): FollowCheckResult => {
    for (const h of wanted) verdicts.set(h, { status: 'pending', reason })
    return { available: false, checkedAtIso: null, reason, verdicts }
  }
  if (wanted.length === 0) return { available: true, checkedAtIso: null, reason: null, verdicts }

  const apiKey = process.env.TWITTERAPI_IO_KEY?.trim()
  if (!apiKey) return pendingAll('FOLLOW_CHECK_NOT_CONFIGURED')

  const fetchImpl = opts.fetchImpl ?? fetch
  const nowMs = opts.nowMs ?? Date.now()
  const stopAtMs = Math.min(Date.now() + REFRESH_TIME_BUDGET_MS, (opts.deadlineMs ?? Infinity) - 15_000)
  const allowRefresh = opts.allowSnapshotRefresh ?? (purpose !== 'public' && purpose !== 'hashfall')

  const snaps = opts.bypassSnapshot
    ? REQUIRED_FOLLOW_ACCOUNTS.map(() => null)
    : await Promise.all(
        REQUIRED_FOLLOW_ACCOUNTS.map((a) =>
          loadSnapshot(a, fetchImpl, apiKey, nowMs, stopAtMs, allowRefresh).catch(() => null),
        ),
      )
  const sets = snaps.map((s) => (s ? new Set(s.handles) : null))

  // Pairs (handle, account) not proven by a snapshot or a recent live answer get a live check
  const live = new Map<string, RelationOutcome>()
  const pairs: Array<{ handle: string; accountIdx: number; key: string }> = []
  for (const h of wanted) {
    REQUIRED_FOLLOW_ACCOUNTS.forEach((_, i) => {
      if (sets[i]?.has(h)) return
      const key = `${h}|${i}`
      const cached = cachedPair(key, nowMs)
      const skipCached =
        (cached === 'missing' && (purpose === 'lock' || purpose === 'hashfall')) ||
        (cached === 'not_following' && Boolean(opts.freshNotFollowing))
      if (cached && !skipCached) live.set(key, cached)
      else pairs.push({ handle: h, accountIdx: i, key })
    })
  }

  let budgetShort = false
  let unavailableReason: string | null = null
  if (pairs.length > 0) {
    const relationStopAtMs = (opts.deadlineMs ?? Date.now() + 40_000) - 6_000
    const ctx = { inviteId: opts.inviteId, maxSpots: opts.maxSpots, slotRelations: opts.slotRelations, clientKey: opts.clientKey }
    let lastMissingAtMs = 0
    const runRelation = async (p: { handle: string; accountIdx: number; key: string }, isRetry: boolean) => {
      if (Date.now() > relationStopAtMs) {
        if (!isRetry || live.get(p.key) === 'error') live.set(p.key, 'skipped')
        return
      }
      const outcome = await checkRelation(fetchImpl, apiKey, p.handle, REQUIRED_FOLLOW_ACCOUNTS[p.accountIdx])
      if (!isRetry || outcome !== 'error') live.set(p.key, outcome)
      if (outcome === 'missing') lastMissingAtMs = Math.max(lastMissingAtMs, Date.now())
      // "missing" is only cached after the canary below proves the API healthy
      if (outcome === 'following' || outcome === 'not_following') pairCache.set(p.key, { outcome, atMs: Date.now() })
    }

    const granted = await reserveUnits(pairs.length, CREDITS_PER_RELATION, purpose, nowMs, ctx)
    if (granted < pairs.length) budgetShort = true
    if (granted === 0) unavailableReason = 'FOLLOW_BUDGET_EXHAUSTED'
    // Only what was paid for is checked; the rest stays unknown -> pending, never a cut
    for (const p of pairs.slice(granted)) live.set(p.key, 'skipped')
    const paid = pairs.slice(0, granted)
    await runPool(paid, RELATION_CONCURRENCY, (p) => runRelation(p, false))
    // One retry for transient errors so a single timeout never decides anything
    const retry = paid.filter((p) => live.get(p.key) === 'error')
    if (retry.length > 0 && retry.length < paid.length) {
      const again = await reserveUnits(retry.length, CREDITS_PER_RELATION, purpose, nowMs, ctx)
      await runPool(retry.slice(0, again), RELATION_CONCURRENCY, (p) => runRelation(p, true))
    }
    const missingPaid = paid.filter((p) => live.get(p.key) === 'missing')
    if (missingPaid.length > 0) {
      const healthy = await apiAnswersForRealUsers(fetchImpl, apiKey, purpose, nowMs, ctx, lastMissingAtMs)
      for (const p of missingPaid) {
        if (healthy) pairCache.set(p.key, { outcome: 'missing', atMs: Date.now() })
        else live.set(p.key, 'error')
      }
    }
    // Every paid live call failed: X is down. Snapshot-proven followers still pass; the rest wait.
    if (paid.length > 0 && paid.every((p) => live.get(p.key) === 'error' || live.get(p.key) === 'skipped')) {
      unavailableReason = 'FOLLOW_CHECK_UNAVAILABLE'
    }
  }

  for (const h of wanted) {
    const missing: string[] = []
    let inSnapshot = false
    let userMissing = 0
    let unknown = false
    let unknownReason = 'FOLLOW_CHECK_TIMEOUT'
    REQUIRED_FOLLOW_ACCOUNTS.forEach((account, i) => {
      if (sets[i]?.has(h)) {
        inSnapshot = true
        return
      }
      const o = live.get(`${h}|${i}`)
      if (o === 'not_following') missing.push(account)
      else if (o === 'missing') userMissing += 1
      else if (o !== 'following') {
        unknown = true
        if (budgetShort && o === 'skipped') unknownReason = 'FOLLOW_BUDGET_EXHAUSTED'
        else if (o === 'error') unknownReason = 'FOLLOW_CHECK_UNAVAILABLE'
      }
    })
    if (missing.length > 0) verdicts.set(h, { status: 'not_following', missing })
    else if (unknown) verdicts.set(h, { status: 'pending', reason: unknownReason })
    // "User does not exist" only counts when it is consistent: no snapshot hit, no live follow
    else if (userMissing > 0 && !inSnapshot && userMissing === REQUIRED_FOLLOW_ACCOUNTS.length)
      verdicts.set(h, { status: 'not_found' })
    else if (userMissing > 0) verdicts.set(h, { status: 'pending', reason: 'FOLLOW_CHECK_UNAVAILABLE' })
    else verdicts.set(h, { status: 'ok' })
  }
  return {
    available: unavailableReason === null,
    checkedAtIso: new Date(nowMs).toISOString(),
    reason: unavailableReason,
    verdicts,
  }
}
