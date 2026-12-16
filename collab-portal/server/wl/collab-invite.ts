import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { getWlHmacSecret } from './config.js'

const COLLAB_INVITE_DOMAIN = 'VIBE_CODERS_COLLAB_INVITE_V1'
const DEFAULT_INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000
export const MAX_COLLAB_SPOTS_PER_INVITE = 100
const SAFE_INVITE_ID_RE = /^[0-9a-f]{12}$/
const CONTROL_OR_BIDI_RE = /[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/

/**
 * Optional comma-separated list of permanently revoked 12-hex invite IDs via WL_REVOKED_INVITE_IDS.
 * Example: WL_REVOKED_INVITE_IDS="a1b2c3d4e5f6,112233445566"
 */
export const REVOKED_COLLAB_INVITE_IDS = new Set<string>(
  (process.env.WL_REVOKED_INVITE_IDS || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter((s) => SAFE_INVITE_ID_RE.test(s)),
)

export type CollabInviteRail = 'any' | 'btc' | 'robinhood'

export interface CollabInvitePayload {
  v: 1
  id: string
  community: string
  maxSpots: number
  rail: CollabInviteRail
  exp: number
  iat: number
  strictOneShot?: boolean
  /** 'v2' = stricter activity: BTC needs 2+ TXs incl. 1 outgoing, EVM 2+ sent TXs, X account 90+ days. */
  activityRule?: 'v2'
}

function signPayloadB64(payloadB64: string): string {
  return createHmac('sha256', getWlHmacSecret())
    .update(`${COLLAB_INVITE_DOMAIN}:${payloadB64}`)
    .digest('base64url')
}

export function sanitizeCommunityName(raw: unknown): string {
  if (typeof raw !== 'string') throw new Error('INVALID_REQUEST')
  const trimmed = raw.trim().replace(/\s+/g, ' ')
  if (trimmed.length < 2 || trimmed.length > 60 || CONTROL_OR_BIDI_RE.test(trimmed)) {
    throw new Error('INVALID_REQUEST')
  }
  return trimmed
}

export function parseStrictCollabRail(raw: unknown): CollabInviteRail {
  if (raw === undefined || raw === null || raw === '') return 'any'
  if (typeof raw !== 'string') throw new Error('INVALID_REQUEST')
  const norm = raw.trim().toLowerCase()
  if (norm === 'any' || norm === 'btc' || norm === 'robinhood') return norm
  throw new Error('INVALID_REQUEST')
}

export function mintCollabInviteToken(input: {
  community: string
  maxSpots: number
  rail?: string
  expiresAtIso?: string
  strictOneShot?: boolean
  strictActivity?: boolean
  nowMs?: number
}): { payload: CollabInvitePayload; token: string } {
  const community = sanitizeCommunityName(input.community)
  const maxSpots = Number(input.maxSpots)
  if (!Number.isInteger(maxSpots) || maxSpots < 1 || maxSpots > MAX_COLLAB_SPOTS_PER_INVITE) {
    throw new Error('INVALID_REQUEST')
  }
  const rail = parseStrictCollabRail(input.rail)
  const nowMs = input.nowMs ?? Date.now()
  const expIso = input.expiresAtIso?.trim() || process.env.WL_COLLAB_CUTOFF_ISO?.trim()
  const expMs = expIso ? Date.parse(expIso) : nowMs + DEFAULT_INVITE_TTL_MS
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    throw new Error('INVALID_REQUEST')
  }

  const payload: CollabInvitePayload = {
    v: 1,
    id: randomBytes(6).toString('hex'),
    community,
    maxSpots,
    rail,
    exp: expMs,
    iat: nowMs,
    ...(input.strictOneShot ? { strictOneShot: true } : {}),
    ...(input.strictActivity ? { activityRule: 'v2' as const } : {}),
  }

  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url')
  const sig = signPayloadB64(payloadB64)
  return { payload, token: `${payloadB64}.${sig}` }
}

export function verifyCollabInviteToken(
  rawToken: unknown,
  options?: { nowMs?: number; allowExpired?: boolean },
): CollabInvitePayload {
  const nowMs = options?.nowMs ?? Date.now()
  if (typeof rawToken !== 'string') {
    throw new Error('INVITE_TOKEN_REQUIRED')
  }
  const trimmed = rawToken.trim()
  if (!trimmed || trimmed.length > 512) {
    throw new Error('INVALID_INVITE_TOKEN')
  }
  const parts = trimmed.split('.')
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new Error('INVALID_INVITE_TOKEN')
  }
  const [payloadB64, suppliedSig] = parts
  const expectedSig = signPayloadB64(payloadB64)
  const expectedBuf = Buffer.from(expectedSig, 'utf8')
  const suppliedBuf = Buffer.from(suppliedSig, 'utf8')
  if (expectedBuf.length !== suppliedBuf.length || !timingSafeEqual(expectedBuf, suppliedBuf)) {
    throw new Error('INVALID_INVITE_TOKEN')
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'))
  } catch {
    throw new Error('INVALID_INVITE_TOKEN')
  }

  if (!parsed || typeof parsed !== 'object') {
    throw new Error('INVALID_INVITE_TOKEN')
  }
  const obj = parsed as Partial<CollabInvitePayload>
  if (
    obj.v !== 1 ||
    typeof obj.id !== 'string' ||
    !SAFE_INVITE_ID_RE.test(obj.id) ||
    typeof obj.community !== 'string' ||
    obj.community.length < 2 ||
    obj.community.length > 60 ||
    CONTROL_OR_BIDI_RE.test(obj.community) ||
    typeof obj.maxSpots !== 'number' ||
    !Number.isInteger(obj.maxSpots) ||
    obj.maxSpots < 1 ||
    obj.maxSpots > MAX_COLLAB_SPOTS_PER_INVITE ||
    (obj.rail !== 'any' && obj.rail !== 'btc' && obj.rail !== 'robinhood') ||
    typeof obj.exp !== 'number' ||
    !Number.isFinite(obj.exp) ||
    typeof obj.iat !== 'number' ||
    !Number.isFinite(obj.iat) ||
    (obj.strictOneShot !== undefined && typeof obj.strictOneShot !== 'boolean') ||
    (obj.activityRule !== undefined && obj.activityRule !== 'v2')
  ) {
    throw new Error('INVALID_INVITE_TOKEN')
  }

  if (REVOKED_COLLAB_INVITE_IDS.has(obj.id)) {
    throw new Error('INVITE_REVOKED')
  }

  if (!options?.allowExpired && nowMs >= obj.exp) throw new Error('INVITE_EXPIRED')
  return obj as CollabInvitePayload
}
