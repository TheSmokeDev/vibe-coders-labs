import { portalBrand } from '../../server/wl/brand.js'
import {
  formatWlCutoffLabel,
  getPortalOrigin,
  sanitizeWlErrorCode,
  verifyWlAdminBearer,
  wlJsonResponse,
} from '../../server/wl/config.js'
import {
  mintCollabInviteToken,
  parseStrictCollabRail,
} from '../../server/wl/collab-invite.js'

const MAX_BODY_BYTES = 4096

export async function POST(request: Request): Promise<Response> {
  if (!verifyWlAdminBearer(request.headers.get('authorization'))) {
    return wlJsonResponse({ error: 'UNAUTHORIZED' }, 401)
  }

  let bodyText: string
  try {
    bodyText = await request.text()
  } catch {
    return wlJsonResponse({ error: 'INVALID_JSON_BODY' }, 400)
  }
  if (!bodyText || Buffer.byteLength(bodyText, 'utf8') > MAX_BODY_BYTES) {
    return wlJsonResponse({ error: 'INVALID_JSON_BODY' }, 400)
  }

  let parsed: Record<string, unknown>
  try {
    const raw = JSON.parse(bodyText) as unknown
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return wlJsonResponse({ error: 'INVALID_JSON_BODY' }, 400)
    }
    parsed = raw as Record<string, unknown>
  } catch {
    return wlJsonResponse({ error: 'INVALID_JSON_BODY' }, 400)
  }

  try {
    const rail = parseStrictCollabRail(parsed.rail)
    const strictOneShot = parsed.strictOneShot === true
    const strictActivity = parsed.strictActivity === true
    const { payload, token } = mintCollabInviteToken({
      community: String(parsed.community ?? ''),
      maxSpots: Number(parsed.maxSpots),
      rail,
      expiresAtIso: typeof parsed.expiresAtIso === 'string' ? parsed.expiresAtIso : undefined,
      strictOneShot,
      strictActivity,
    })

    const expiresAtIso = new Date(payload.exp).toISOString()
    const deadlineLabel = formatWlCutoffLabel(expiresAtIso)
    const baseUrl = getPortalOrigin()
    const url = `${baseUrl}/collab?t=${encodeURIComponent(token)}`
    const brand = portalBrand()
    const dmTemplate = [
      `${brand.projectName} · ${payload.maxSpots} spots for ${payload.community}. Submit by ${deadlineLabel}.`,
      url,
      strictOneShot
        ? 'One attempt only. No preview scans. Check every row before submitting.'
        : `Preview your list before locking. You can also check wallets at ${baseUrl}/check.`,
      ...(brand.followEnabled ? [`Winners with X handles should follow ${brand.requiredFollow}.`] : []),
      'Keep this link private. Locking saves the accepted wallets and uses up the link.',
    ].join('\n')

    return wlJsonResponse(
      {
        ok: true,
        invite: {
          id: payload.id,
          community: payload.community,
          maxSpots: payload.maxSpots,
          rail: payload.rail,
          strictOneShot: Boolean(payload.strictOneShot),
          activityRule: payload.activityRule ?? 'v1',
          expiresAtIso,
          deadlineLabel,
        },
        token,
        url,
        dmTemplate,
      },
      200,
    )
  } catch (err) {
    return wlJsonResponse({ error: sanitizeWlErrorCode(err, 'INVALID_REQUEST') }, 400)
  }
}

export async function GET(): Promise<Response> {
  return wlJsonResponse({ error: 'METHOD_NOT_ALLOWED' }, 405)
}
