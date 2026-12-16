import {
  formatWlCutoffLabel,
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
    const baseUrl = (process.env.WL_BASE_URL || 'https://ordvibehq.com').replace(/\/$/, '')
    const url = `${baseUrl}/collab?t=${encodeURIComponent(token)}`

    const dmTemplate = strictOneShot
      ? [
          `here is your strict 1-shot submit link for ${payload.maxSpots} replacement GTD spots (${payload.community}), cutoff ${deadlineLabel}:`,
          url,
          '',
          `fair warning: no preview scans and 1 attempt only. clean wallets go live instantly on ordvibehq.com/wl, anything sybil/0-TX gets cut and burns the link on that single try.`,
        ].join('\n')
      : [
          `down to run ${payload.maxSpots} GTD spots (2 free mints/wallet, zero overallocation) for ${payload.community}.`,
          '',
          `we're a 1-dev team and we check every wallet on-chain (no 0-TX burners, no sybil rings). once your draw is done, drop your winner wallets + raffle link into your private 1-time submit link before ${deadlineLabel}:`,
          url,
          '',
          `fair warning: the link is 1-time use only. clean wallets go live instantly on ordvibehq.com/wl, bots/sybils/0-TX burners get auto-cut with zero replacements. you can pre-check your list free anytime at https://ordvibehq.com/check before submitting 🧡`,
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
