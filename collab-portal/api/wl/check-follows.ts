/**
 * Public X follow check for the /check page (Vibe Coders collab rule v1).
 *
 * Anyone can call it, so spending is capped twice over:
 *  - its own durable daily pool in x-follow.ts (PUBLIC_DAILY_RELATIONS, about $0.20/day),
 *    which the collab verifier's budget never shares, and
 *  - per-IP rate limits here (fairness; the pool is the real money guard).
 * Followers already in the cached snapshot of both accounts cost nothing.
 */
import { createHmac } from 'node:crypto'
import {
  assertSameOriginJsonPost,
  getWlHmacSecret,
  resolveWlDomain,
  sanitizeWlErrorCode,
  wlJsonResponse,
} from '../../server/wl/config.js'
import { checkWlRateLimit, extractClientIp } from '../../server/wl/rate-limit.js'
import { GoogleSheetFetchError, fetchPublicGoogleSheetCsv } from '../../server/wl/google-sheet.js'
import { REQUIRED_FOLLOW_ACCOUNTS, checkRequiredFollows, normalizeXHandle } from '../../server/wl/x-follow.js'

const MAX_BODY_BYTES = 24_000
export const MAX_PUBLIC_FOLLOW_HANDLES = 300
const DEADLINE_MS = 45_000

function rateLimited(retryAfterSeconds: number): Response {
  return wlJsonResponse({ error: 'RATE_LIMITED', retryAfterSeconds }, 429, {
    'Retry-After': String(retryAfterSeconds),
  })
}

/** Keyed hash of the visitor's IP: a durable per-visitor budget key that never stores the raw IP. */
function visitorKey(ip: string): string {
  return createHmac('sha256', getWlHmacSecret()).update(`follow-public|${ip}`).digest('hex').slice(0, 24)
}

export async function POST(request: Request): Promise<Response> {
  // Origin first: a cross-site page can never burn a real visitor's rate limit
  try {
    assertSameOriginJsonPost(request, resolveWlDomain(request))
  } catch (err) {
    const code = sanitizeWlErrorCode(err, 'DOMAIN_NOT_ALLOWED')
    return wlJsonResponse({ error: code }, code === 'UNSUPPORTED_CONTENT_TYPE' ? 415 : 403)
  }

  const ip = extractClientIp(request)
  const anyReq = checkWlRateLimit({ key: `check-follows-any:${ip}`, limit: 60, windowMs: 10 * 60_000 })
  if (!anyReq.allowed) return rateLimited(anyReq.retryAfterSeconds)

  const declaredLen = Number.parseInt(request.headers.get('content-length') || '', 10)
  if (Number.isFinite(declaredLen) && declaredLen > MAX_BODY_BYTES) {
    return wlJsonResponse({ error: 'INVALID_JSON_BODY' }, 413)
  }

  let raw: string
  try {
    raw = await request.text()
  } catch {
    return wlJsonResponse({ error: 'INVALID_JSON_BODY' }, 400)
  }
  if (!raw || Buffer.byteLength(raw, 'utf8') > MAX_BODY_BYTES) {
    return wlJsonResponse({ error: 'INVALID_JSON_BODY' }, 400)
  }
  let body: unknown
  try {
    body = JSON.parse(raw)
  } catch {
    return wlJsonResponse({ error: 'INVALID_JSON_BODY' }, 400)
  }

  // Strictly allowlisted public Google Sheets CSV import (shared by /collab and /check).
  // Uses its own per-IP rate limit bucket and never touches the X follow-check pool.
  if (
    body &&
    typeof body === 'object' &&
    !Array.isArray(body) &&
    (body as { action?: unknown }).action === 'fetch-sheet'
  ) {
    const sheetBurst = checkWlRateLimit({ key: `sheet-import:${ip}`, limit: 10, windowMs: 10 * 60_000 })
    if (!sheetBurst.allowed) return rateLimited(sheetBurst.retryAfterSeconds)
    const sheetDaily = checkWlRateLimit({ key: `sheet-import-day:${ip}`, limit: 40, windowMs: 24 * 60 * 60_000 })
    if (!sheetDaily.allowed) return rateLimited(sheetDaily.retryAfterSeconds)
    try {
      const sheet = await fetchPublicGoogleSheetCsv((body as { url?: unknown }).url)
      return wlJsonResponse(
        {
          ok: true,
          csvText: sheet.csvText,
          bytes: sheet.bytes,
          lineCount: sheet.lineCount,
          sheetId: sheet.sheetId,
          gid: sheet.gid,
        },
        200,
        { 'Cache-Control': 'no-store' },
      )
    } catch (err) {
      if (err instanceof GoogleSheetFetchError) {
        return wlJsonResponse({ error: err.code }, err.status, { 'Cache-Control': 'no-store' })
      }
      return wlJsonResponse({ error: 'SHEET_FETCH_FAILED' }, 502, { 'Cache-Control': 'no-store' })
    }
  }

  const burst = checkWlRateLimit({ key: `follow-public:${ip}`, limit: 6, windowMs: 10 * 60_000 })
  if (!burst.allowed) return rateLimited(burst.retryAfterSeconds)
  const daily = checkWlRateLimit({ key: `follow-public-day:${ip}`, limit: 30, windowMs: 24 * 60 * 60_000 })
  if (!daily.allowed) return rateLimited(daily.retryAfterSeconds)

  const list = body && typeof body === 'object' && !Array.isArray(body) ? (body as { handles?: unknown }).handles : null
  if (!Array.isArray(list)) return wlJsonResponse({ error: 'HANDLES_REQUIRED' }, 400)

  const handles = [
    ...new Set(
      list
        .filter((h): h is string => typeof h === 'string' && h.length <= 40)
        .map((h) => normalizeXHandle(h))
        .filter((h): h is string => Boolean(h)),
    ),
  ]
  if (handles.length === 0) return wlJsonResponse({ error: 'HANDLES_REQUIRED' }, 400)
  if (handles.length > MAX_PUBLIC_FOLLOW_HANDLES) return wlJsonResponse({ error: 'TOO_MANY_HANDLES' }, 400)

  const result = await checkRequiredFollows(handles, 'public', {
    deadlineMs: Date.now() + DEADLINE_MS,
    clientKey: visitorKey(ip),
  })
  const verdicts = Object.fromEntries(result.verdicts)
  return wlJsonResponse(
    {
      ok: true,
      rule: 'v1',
      required: REQUIRED_FOLLOW_ACCOUNTS.map((a) => `@${a}`),
      available: result.available,
      reason: result.reason,
      checkedAtIso: result.checkedAtIso,
      verdicts,
    },
    200,
    { 'Cache-Control': 'no-store' },
  )
}

export async function GET(): Promise<Response> {
  return wlJsonResponse({ error: 'METHOD_NOT_ALLOWED' }, 405, { Allow: 'POST' })
}
