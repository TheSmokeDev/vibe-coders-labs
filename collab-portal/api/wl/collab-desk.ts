import { assertSameOriginJsonPost, resolveWlDomain, verifyWlAdminBearer, wlJsonResponse } from '../../server/wl/config.js'
import { decide, readDesk } from '../../server/wl/collab-desk.js'
import { checkWlRateLimit, extractClientIp } from '../../server/wl/rate-limit.js'

function gate(req: Request) {
  if (!verifyWlAdminBearer(req.headers.get('authorization'))) return wlJsonResponse({ error: 'UNAUTHORIZED' }, 401)
  const limit = checkWlRateLimit({ key: 'review-desk:' + extractClientIp(req), limit: 60, windowMs: 60_000 })
  if (!limit.allowed) return wlJsonResponse({ error: 'RATE_LIMITED' }, 429)
  return null
}

export async function GET(request: Request) {
  const denied = gate(request)
  if (denied) return denied
  try {
    return wlJsonResponse(await readDesk(), 200)
  } catch {
    return wlJsonResponse({ error: 'INCOMPLETE' }, 503)
  }
}

export async function POST(request: Request) {
  const denied = gate(request)
  if (denied) return denied
  try {
    assertSameOriginJsonPost(request, resolveWlDomain(request))
  } catch {
    return wlJsonResponse({ error: 'FORBIDDEN' }, 403)
  }
  let body: Record<string, unknown>
  try {
    const text = await request.text()
    if (text.length > 2048) throw Error()
    body = JSON.parse(text)
    if (!body || Array.isArray(body) || typeof body !== 'object') throw Error()
  } catch {
    return wlJsonResponse({ error: 'INVALID' }, 400)
  }
  try {
    await decide(body)
    return wlJsonResponse({ ok: true }, 200)
  } catch (e) {
    const code = e instanceof Error ? e.message : ''
    if (code === 'INVALID') return wlJsonResponse({ error: code }, 400)
    if (['STALE', 'CAP', 'OTHER_REQUEST', 'ALREADY_LISTED', 'INELIGIBLE', 'MISSING_HANDLE', 'RECHECK_FAILED'].includes(code))
      return wlJsonResponse({ error: code }, 409)
    return wlJsonResponse({ error: code === 'UNVERIFIED' ? code : 'INCOMPLETE' }, 503)
  }
}
