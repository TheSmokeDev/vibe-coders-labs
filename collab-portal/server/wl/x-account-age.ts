// X account age for strict-activity collab invites (activityRule 'v2').
// One person farming many spots needs many aged X accounts, which is harder to fake than wallet TXs.
// Doubt (no key, API down, odd date, lock deadline) is never a cut: the handle is left unknown.
// This fails open by design and there is no cutoff re-sweep for age.

const API_BASE = 'https://api.twitterapi.io'
const FETCH_TIMEOUT_MS = 6_000
const CONCURRENCY = 6
const CACHE_TTL_MS = 6 * 60 * 60_000
const MAX_LOOKUPS_PER_CALL = 100
const SAFE_HANDLE_RE = /^[a-z0-9_]{1,15}$/

export const MIN_X_ACCOUNT_AGE_DAYS = 90

const cache = new Map<string, { createdMs: number; atMs: number }>()
// Failed / unknown lookups are remembered briefly so repeated scans don't re-pay for them
const MISS_TTL_MS = 10 * 60_000
const misses = new Map<string, number>()

export function resetXAccountAgeCacheForTest(): void {
  cache.clear()
  misses.clear()
}

async function lookupCreatedMs(fetchImpl: typeof fetch, apiKey: string, handle: string): Promise<number | null> {
  const url = new URL(`${API_BASE}/twitter/user/info`)
  url.searchParams.set('userName', handle)
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS)
  try {
    const res = await fetchImpl(url, { headers: { 'X-API-Key': apiKey }, signal: ctrl.signal })
    if (!res.ok) return null
    const body = (await res.json().catch(() => null)) as { data?: { createdAt?: unknown } } | null
    const raw = body?.data?.createdAt
    if (typeof raw !== 'string') return null
    const ms = Date.parse(raw)
    return Number.isFinite(ms) && ms > Date.parse('2006-03-01T00:00:00Z') && ms <= Date.now() + 86_400_000 ? ms : null
  } catch {
    return null
  } finally {
    clearTimeout(timer)
  }
}

/** Returns handle -> account creation time (ms). Handles missing from the map are unknown (never cut). */
export async function getXAccountCreatedMs(
  handles: string[],
  opts: { fetchImpl?: typeof fetch; deadlineMs?: number } = {},
): Promise<Map<string, number>> {
  const out = new Map<string, number>()
  const apiKey = process.env.TWITTERAPI_IO_KEY?.trim()
  if (!apiKey) return out
  const fetchImpl = opts.fetchImpl ?? fetch
  const now = Date.now()
  const todo: string[] = []
  for (const h of new Set(handles.map((x) => x.toLowerCase()))) {
    if (!SAFE_HANDLE_RE.test(h)) continue
    const hit = cache.get(h)
    if (hit && now - hit.atMs < CACHE_TTL_MS) out.set(h, hit.createdMs)
    else if (now - (misses.get(h) ?? 0) < MISS_TTL_MS) continue
    else todo.push(h)
  }
  const queue = todo.slice(0, MAX_LOOKUPS_PER_CALL)
  const worker = async () => {
    for (;;) {
      const h = queue.shift()
      if (!h) return
      if (opts.deadlineMs !== undefined && Date.now() > opts.deadlineMs - 4_000) return
      const ms = await lookupCreatedMs(fetchImpl, apiKey, h)
      if (ms !== null) {
        cache.set(h, { createdMs: ms, atMs: Date.now() })
        out.set(h, ms)
      } else {
        if (misses.size > 5_000) misses.clear()
        misses.set(h, Date.now())
      }
    }
  }
  await Promise.all(Array.from({ length: CONCURRENCY }, worker))
  return out
}
