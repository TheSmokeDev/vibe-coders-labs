import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { getAddress } from 'viem'

export const WL_PARENT_NUMBER = 126739508
export const WL_PARENT_INSCRIPTION_ID =
  'c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0'
export const WL_CUSTODY_VAULT_BTC_ADDRESS =
  'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6'
export const WL_ROBINHOOD_DROP_CONTRACT =
  '0x28ba571d714591345031d8bae44b7de20456606c'

export const WL_NONCE_TTL_SECONDS = 300 // 5 minutes
export const WL_DEFAULT_CUTOFF_ISO = '2026-12-18T06:00:00Z' // Dec 17 · 10:00 PM PT
export const WL_COLLAB_ALLOCATION = 2

export type WlRail = 'btc' | 'robinhood'

const DISALLOWED_EVM_ADDRESSES = new Set<string>([
  '0x0000000000000000000000000000000000000000',
  '0x0000000000000000000000000000000000000001',
  '0x0000000000000000000000000000000000000002',
  '0x0000000000000000000000000000000000000003',
  '0x0000000000000000000000000000000000000004',
  '0x0000000000000000000000000000000000000005',
  '0x0000000000000000000000000000000000000006',
  '0x0000000000000000000000000000000000000007',
  '0x0000000000000000000000000000000000000008',
  '0x0000000000000000000000000000000000000009',
  '0x000000000000000000000000000000000000dead',
  '0xffffffffffffffffffffffffffffffffffffffff',
  WL_ROBINHOOD_DROP_CONTRACT,
])

const ETH_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/
const STRICT_HOST_RE =
  /^([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*)(?::([0-9]{1,5}))?$/

export function isWlProductionRuntime(): boolean {
  return process.env.VERCEL_ENV === 'production' || process.env.NODE_ENV === 'production'
}

export function getWlCutoffIso(): string {
  const override = process.env.WL_CUTOFF_ISO?.trim()
  if (override && Number.isFinite(Date.parse(override))) {
    return override
  }
  return WL_DEFAULT_CUTOFF_ISO
}

export function formatWlCutoffLabel(cutoffIso = getWlCutoffIso()): string {
  const ms = Date.parse(cutoffIso)
  if (!Number.isFinite(ms)) return 'DEC 17 · 10:00 PM PT'
  try {
    const formatted = new Intl.DateTimeFormat('en-US', {
      timeZone: 'America/Los_Angeles',
      month: 'short',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
      hour12: true,
    }).format(new Date(ms))
    return `${formatted.replace(',', ' ·').toUpperCase()} PT`
  } catch {
    return 'DEC 17 · 10:00 PM PT'
  }
}

export function isWlRegistrationOpen(nowMs = Date.now()): boolean {
  const cutoffMs = Date.parse(getWlCutoffIso())
  if (!Number.isFinite(cutoffMs)) return false
  return nowMs < cutoffMs
}

export function isNonTaprootBtcAddress(raw: string): boolean {
  const trimmed = raw.trim()
  if (/^bc1q[0-9a-z]{38,58}$/i.test(trimmed)) return true
  if (/^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(trimmed)) return true
  return false
}

export function validateEvmDestinationAddress(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new Error('INVALID_EVM_ADDRESS')
  }
  const trimmed = raw.trim()
  if (!ETH_ADDRESS_RE.test(trimmed)) {
    throw new Error('INVALID_EVM_ADDRESS')
  }
  const lower = trimmed.toLowerCase()
  if (DISALLOWED_EVM_ADDRESSES.has(lower)) {
    throw new Error('EVM_ADDRESS_DISALLOWED')
  }

  // If mixed-case, verify strict EIP-55 checksum so typos are caught immediately;
  // if all-lowercase or all-uppercase, normalize to canonical EIP-55 checksum.
  const body = trimmed.slice(2)
  const isAllLower = body === body.toLowerCase()
  const isAllUpper = body === body.toUpperCase()
  let checksummed: string
  try {
    checksummed = getAddress(lower)
  } catch {
    throw new Error('INVALID_EVM_ADDRESS')
  }
  if (!isAllLower && !isAllUpper && checksummed !== trimmed) {
    throw new Error('INVALID_EVM_CHECKSUM')
  }
  return checksummed
}

export function maskEvmAddress(evmAddress: string | null): string | null {
  if (!evmAddress || evmAddress.length < 12) return null
  return `${evmAddress.slice(0, 6)}...${evmAddress.slice(-4)}`
}

export function getWlAllowedDomains(): Set<string> {
  const allowed = new Set<string>(['ordvibehq.com', 'www.ordvibehq.com'])
  if (!isWlProductionRuntime()) {
    allowed.add('localhost')
    allowed.add('127.0.0.1')
  }
  const vercelUrl = process.env.VERCEL_URL?.trim().toLowerCase()
  if (vercelUrl) {
    const clean = vercelUrl.replace(/^https?:\/\//, '').split('/')[0]
    if (STRICT_HOST_RE.test(clean)) allowed.add(clean)
  }
  const extra = process.env.WL_ALLOWED_DOMAINS
  if (extra) {
    for (const entry of extra.split(',')) {
      const clean = entry.trim().toLowerCase()
      if (clean && STRICT_HOST_RE.test(clean)) allowed.add(clean)
    }
  }
  return allowed
}

export function resolveWlDomain(request: Request): string {
  const url = new URL(request.url)
  const forwardedHost = request.headers.get('x-forwarded-host')?.split(',')[0]?.trim()
  const hostHeader = forwardedHost || request.headers.get('host')?.trim() || url.host
  const normalizedHost = hostHeader.toLowerCase()

  const hostMatch = STRICT_HOST_RE.exec(normalizedHost)
  if (!hostMatch) {
    throw new Error('DOMAIN_NOT_ALLOWED')
  }

  const hostOnly = hostMatch[1]
  const portStr = hostMatch[2]
  if (portStr !== undefined) {
    const portNum = Number.parseInt(portStr, 10)
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new Error('DOMAIN_NOT_ALLOWED')
    }
  }

  const allowed = getWlAllowedDomains()
  const isLocalDevHost =
    !isWlProductionRuntime() && (hostOnly === 'localhost' || hostOnly === '127.0.0.1')
  const isExactAllowed = allowed.has(normalizedHost)

  if (!isExactAllowed && !isLocalDevHost) {
    throw new Error('DOMAIN_NOT_ALLOWED')
  }

  return normalizedHost
}

/**
 * Enforces JSON Content-Type and same-origin headers on state-changing POST endpoints
 * so cross-origin simple requests (`mode: 'no-cors'`) cannot trigger nonce/submit routes.
 */
export function assertSameOriginJsonPost(request: Request, resolvedDomain: string): void {
  const contentType = (request.headers.get('content-type') || '').toLowerCase()
  if (!contentType.startsWith('application/json')) {
    throw new Error('UNSUPPORTED_CONTENT_TYPE')
  }

  const secFetchSite = (request.headers.get('sec-fetch-site') || '').toLowerCase()
  if (secFetchSite === 'cross-site') {
    throw new Error('DOMAIN_NOT_ALLOWED')
  }

  const origin = request.headers.get('origin')?.trim()
  if (origin) {
    let originHost: string
    try {
      originHost = new URL(origin).host.toLowerCase()
    } catch {
      throw new Error('DOMAIN_NOT_ALLOWED')
    }
    if (originHost !== resolvedDomain.toLowerCase()) {
      throw new Error('DOMAIN_NOT_ALLOWED')
    }
  }
}

let devFallbackHmacSecret: string | null = null

export function getWlHmacSecret(): string {
  const configured = process.env.WL_HMAC_SECRET?.trim()
  if (configured && configured.length >= 32) return configured
  if (isWlProductionRuntime()) {
    throw new Error('WL_CONFIG_UNAVAILABLE')
  }
  if (!devFallbackHmacSecret) {
    devFallbackHmacSecret = randomBytes(32).toString('hex')
  }
  return devFallbackHmacSecret
}

export function verifyWlAdminBearer(authHeader: string | null): boolean {
  const secret = process.env.WL_ADMIN_SECRET?.trim()
  if (!secret || secret.length < 32) return false
  if (!authHeader || !authHeader.startsWith('Bearer ')) return false
  const supplied = authHeader.slice('Bearer '.length).trim()
  if (!supplied) return false
  const expectedDigest = createHash('sha256').update(secret).digest()
  const suppliedDigest = createHash('sha256').update(supplied).digest()
  return timingSafeEqual(expectedDigest, suppliedDigest)
}

const SAFE_WL_ERROR_CODES = new Set<string>([
  'INVALID_JSON_BODY',
  'INVALID_REQUEST',
  'METHOD_NOT_ALLOWED',
  'UNSUPPORTED_CONTENT_TYPE',
  'RATE_LIMITED',
  'ADDRESS_REQUIRED',
  'INVALID_ADDRESS_FORMAT',
  'INVALID_TAPROOT_ADDRESS',
  'INVALID_TAPROOT_ADDRESS_MIXED_CASE',
  'INVALID_TAPROOT_ADDRESS_OFF_CURVE',
  'CUSTODY_VAULT_BLOCKLISTED',
  'INVALID_RAIL',
  'INVALID_EVM_ADDRESS',
  'INVALID_EVM_CHECKSUM',
  'EVM_ADDRESS_DISALLOWED',
  'EVM_ADDRESS_NOT_ALLOWED_FOR_BTC_RAIL',
  'DOMAIN_NOT_ALLOWED',
  'WL_REGISTRATION_CLOSED',
  'WL_CONFIG_UNAVAILABLE',
  'NOT_A_GENESIS_HOLDER',
  'GENESIS_INDEXER_UNAVAILABLE',
  'CHALLENGE_REQUIRED',
  'INVALID_CHALLENGE_TOKEN',
  'INVALID_CHALLENGE_SIGNATURE',
  'CHALLENGE_DOMAIN_MISMATCH',
  'CHALLENGE_EXPIRED',
  'NONCE_ALREADY_USED',
  'STALE_CHALLENGE_SUPERSEDED',
  'CONCURRENT_UPDATE_RETRY',
  'INVALID_MESSAGE',
  'INVALID_SIGNATURE_FORMAT',
  'UNSUPPORTED_BIP322_VARIANT',
  'INVALID_BASE64_SIGNATURE',
  'INVALID_BIP322_WITNESS_LENGTH',
  'NON_CANONICAL_WITNESS_STACK',
  'MALFORMED_BIP322_WITNESS',
  'ONLY_KEYPATH_P2TR_SUPPORTED',
  'INVALID_TAPROOT_SIGHASH_TYPE',
  'INVALID_SCHNORR_SIGNATURE_LENGTH',
  'SCHNORR_SIGNATURE_MISMATCH',
  'BIP322_VERIFY_ERROR',
  'WL_STORE_UNAVAILABLE',
  'UNAUTHORIZED',
  'INTERN_RNG_CLOSED',
  'INVALID_X_URL',
  'TWEET_TOO_OLD',
  'TWEET_AFTER_CUTOFF',
  'TWEET_NOT_FOUND_OR_PRIVATE',
  'X_VERIFIER_UNAVAILABLE',
  'MISSING_ORDVIBEHQ_TAG',
  'MISSING_CARD_IMAGE',
  'OFFICIAL_ACCOUNT_EXCLUDED',
  'TWEET_ALREADY_USED',
  'INVALID_X_HANDLE',
  'INVALID_CARD_IMAGE',
  'CARD_TOO_LARGE',
  'INVITE_TOKEN_REQUIRED',
  'INVALID_INVITE_TOKEN',
  'INVITE_EXPIRED',
  'INVITE_REVOKED',
  'INVITE_ALREADY_USED',
  'PROOF_URL_REQUIRED',
  'INVALID_PROOF_URL',
  'WALLETS_REQUIRED',
  'TOO_MANY_ROWS',
  'OVER_SPOT_CAP',
  'CONFIRMATION_REQUIRED',
  'RAIL_NOT_ALLOWED_FOR_INVITE',
  'AUDIT_UPSTREAM_UNAVAILABLE',
])

export function sanitizeWlErrorCode(err: unknown, fallback: string): string {
  if (!(err instanceof Error) || typeof err.message !== 'string') {
    return fallback
  }
  const base = err.message.split(':')[0]?.trim() || ''
  return SAFE_WL_ERROR_CODES.has(base) ? base : fallback
}

export function wlJsonResponse(
  body: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      ...(extraHeaders ?? {}),
    },
  })
}
