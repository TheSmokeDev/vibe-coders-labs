import { portalBrand } from '../../server/wl/brand.js'
import { randomBytes } from 'node:crypto'
import {
  assertSameOriginJsonPost,
  formatWlCutoffLabel,
  resolveWlDomain,
  sanitizeWlErrorCode,
  wlJsonResponse,
} from '../../server/wl/config.js'
import { replyToReview } from '../../server/wl/collab-desk.js'
import { applyFundingDecisions, canReviewFunding, parseFundingRequests, reviewQuestion, reviewStatus } from '../../server/wl/collab-review.js'
import { auditCollabSubmission } from '../../server/wl/collab-auditor.js'
import { verifyCollabInviteToken } from '../../server/wl/collab-invite.js'
import {
  claimCollabWalletsBeforeBurn,
  collabWalletKey,
  entryExtraLocks,
  getCollabDropRecord,
  registerDynamicCollabWallets,
  releaseCollabWalletClaims,
  saveCollabDropOnce,
  type CollabDropRecord,
} from '../../server/wl/collab-store.js'
import { checkWlRateLimit, extractClientIp } from '../../server/wl/rate-limit.js'

const MAX_SUBMIT_BODY_BYTES = 65_536
const SAFE_HANDLE_RE = /^@?[A-Za-z0-9_]{1,15}$/

function maskWallet(w: string | null): string | null {
  if (!w) return null
  if (w.length <= 16) return w
  return `${w.slice(0, 10)}...${w.slice(-6)}`
}

function validateProofUrl(raw: unknown): string {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error('PROOF_URL_REQUIRED')
  }
  const trimmed = raw.trim()
  if (trimmed.length > 400) {
    throw new Error('INVALID_PROOF_URL')
  }
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    throw new Error('INVALID_PROOF_URL')
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.port) {
    throw new Error('INVALID_PROOF_URL')
  }
  const host = parsed.hostname.toLowerCase()
  if (
    !host.includes('.') ||
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    /^[0-9.]+$/.test(host) ||
    host.includes(':')
  ) {
    throw new Error('INVALID_PROOF_URL')
  }
  return parsed.toString()
}

function sanitizeContactHandle(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed) return null
  if (!SAFE_HANDLE_RE.test(trimmed)) return null
  return trimmed.startsWith('@') ? trimmed : `@${trimmed}`
}

function declineLabel(event?: import('../../server/wl/collab-review.js').ReviewEvent) {
  if (event?.action !== 'decline') return undefined
  return {
    unconfirmed: 'Review complete. The organizer could not confirm this entry.',
    conflict: 'Review complete. Another claim conflicts with this entry.',
    rules: 'Review complete. A separate requirement was not met.',
  }[event.reason]
}

function publicReceiptView(original: CollabDropRecord, preview = false) {
  const record = preview ? original : applyFundingDecisions(original)
  return {
    inviteId: record.inviteId,
    community: record.community,
    maxSpots: record.maxSpots,
    allowedRail: record.allowedRail,
    proofUrl: record.proofUrl,
    contactHandle: record.contactHandle,
    submittedAtIso: record.submittedAtIso,
    submittedRows: record.submittedRows,
    cleanCount: record.cleanCount,
    blockedCount: record.blockedCount,
    duplicateCount: record.duplicateCount,
    alreadyWhitelistedCount: record.alreadyWhitelistedCount,
    followCheck: record.followCheck ?? null,
    clean: record.clean.map((c) => ({
      rowNum: c.rowNum,
      label: c.label,
      chain: c.chain,
      rail: c.rail,
      walletMasked: maskWallet(c.wallet),
      txCount: c.txCount,
      followStatus: c.followStatus ?? null,
      approvedAtIso: c.approvedAtIso,
      vaultMasked: maskWallet(c.vaultWallet ?? null),
      delegationMethod: c.delegationMethod ?? null,
      vouched: Boolean(c.vouchWallet),
    })),
    pendingFunding: (record.pendingFunding ?? []).map(b => ({
      rowNum: b.rowNum, label: b.label, walletMasked: maskWallet(b.wallet),
      state: reviewStatus(b), question: reviewQuestion(b),
    })),
    blocked: record.blocked.map((b) => ({
      reviewable: preview && canReviewFunding(b),
      declined: reviewStatus(b) === 'declined',
      outcome: declineLabel(b.reviewLog?.slice(-1)[0]),
      rowNum: b.rowNum,
      label: b.label,
      walletMasked: maskWallet(b.wallet),
      code: b.code,
      codes: Array.isArray(b.codes) && b.codes.length > 0 ? b.codes : [b.code],
      detail: b.detail,
      txLink: b.txLink,
    })),
    duplicates: record.duplicates.map((d) => ({
      rowNum: d.rowNum,
      label: d.label,
      walletMasked: maskWallet(d.wallet),
      code: d.code,
      detail: d.detail,
    })),
    alreadyWhitelisted: record.alreadyWhitelisted.map((a) => ({
      rowNum: a.rowNum,
      label: a.label,
      walletMasked: maskWallet(a.wallet),
      code: a.code,
      detail: a.detail,
    })),
  }
}

export async function GET(request: Request): Promise<Response> {
  const ip = extractClientIp(request)
  const rl = checkWlRateLimit({ key: `collab-get:${ip}`, limit: 40, windowMs: 60_000 })
  if (!rl.allowed) {
    return wlJsonResponse(
      { error: 'RATE_LIMITED', retryAfterSeconds: rl.retryAfterSeconds },
      429,
      { 'Retry-After': String(rl.retryAfterSeconds) },
    )
  }

  const url = new URL(request.url)
  const token = url.searchParams.get('t') || ''

  let invite
  try {
    invite = verifyCollabInviteToken(token, { allowExpired: true })
  } catch (err) {
    const code = sanitizeWlErrorCode(err, 'INVALID_INVITE_TOKEN')
    return wlJsonResponse({ error: code }, code === 'INVITE_REVOKED' ? 410 : 400)
  }

  let existing: CollabDropRecord | null = null
  try {
    existing = await getCollabDropRecord(invite.id)
  } catch (err) {
    return wlJsonResponse(
      { error: sanitizeWlErrorCode(err, 'WL_STORE_UNAVAILABLE') },
      503,
    )
  }

  // Allow viewing finalized receipt even after cutoff, but reject expired unused links (S2-6)
  if (!existing && Date.now() >= invite.exp) {
    return wlJsonResponse({ error: 'INVITE_EXPIRED' }, 410)
  }

  // Self-heal wallet index if a finalized drop is reloaded
  if (existing && existing.clean.length > 0) {
    await registerDynamicCollabWallets(existing).catch(() => {})
  }

  const expiresAtIso = new Date(invite.exp).toISOString()
  return wlJsonResponse(
    {
      ok: true,
      used: Boolean(existing),
      brand: portalBrand(),
      invite: {
        id: invite.id,
        community: invite.community,
        maxSpots: invite.maxSpots,
        rail: invite.rail,
        strictOneShot: Boolean(invite.strictOneShot),
        activityRule: invite.activityRule ?? 'v1',
        expiresAtIso,
        deadlineLabel: formatWlCutoffLabel(expiresAtIso),
      },
      receipt: existing ? publicReceiptView(existing) : null,
    },
    200,
  )
}

function rateLimited(retryAfterSeconds: number): Response {
  return wlJsonResponse(
    { error: 'RATE_LIMITED', retryAfterSeconds },
    429,
    { 'Retry-After': String(retryAfterSeconds) },
  )
}

const MAX_SCAN_ROWS_TEXT = 60_000

/**
 * Free dry-run scan: the exact same server audit as a lock, but nothing is written,
 * the 1-time link is not burned and no wallet goes live.
 */
async function handleScan(
  body: Record<string, unknown>,
  invite: ReturnType<typeof verifyCollabInviteToken>,
  ip: string,
): Promise<Response> {
  const perInvite = checkWlRateLimit({ key: `collab-scan:${invite.id}`, limit: 20, windowMs: 10 * 60_000 })
  if (!perInvite.allowed) return rateLimited(perInvite.retryAfterSeconds)
  const perIp = checkWlRateLimit({ key: `collab-scan-ip:${ip}`, limit: 30, windowMs: 10 * 60_000 })
  if (!perIp.allowed) return rateLimited(perIp.retryAfterSeconds)

  const rawText = typeof body.rawText === 'string' ? body.rawText : ''
  if (!rawText.trim()) return wlJsonResponse({ error: 'WALLETS_REQUIRED' }, 400)
  if (rawText.length > MAX_SCAN_ROWS_TEXT) return wlJsonResponse({ error: 'TOO_MANY_ROWS' }, 400)

  try {
    const existing = await getCollabDropRecord(invite.id)
    if (existing) {
      return wlJsonResponse(
        { error: 'INVITE_ALREADY_USED', receipt: publicReceiptView(existing) },
        409,
      )
    }
  } catch (err) {
    return wlJsonResponse({ error: sanitizeWlErrorCode(err, 'WL_STORE_UNAVAILABLE') }, 503)
  }

  let audit
  try {
    audit = await auditCollabSubmission({ rawText, invite, purpose: 'scan' })
  } catch (err) {
    const code = sanitizeWlErrorCode(err, 'AUDIT_UPSTREAM_UNAVAILABLE')
    const status = code === 'AUDIT_UPSTREAM_UNAVAILABLE' ? 503 : 400
    return wlJsonResponse({ error: code }, status)
  }

  const preview: CollabDropRecord = {
    version: 1,
    inviteId: invite.id,
    community: invite.community,
    maxSpots: invite.maxSpots,
    allowedRail: invite.rail,
    proofUrl: '',
    contactHandle: null,
    submittedAtIso: new Date().toISOString(),
    submittedRows: audit.submittedRows,
    cleanCount: audit.clean.length,
    blockedCount: audit.blocked.length,
    duplicateCount: audit.duplicates.length,
    alreadyWhitelistedCount: audit.alreadyWhitelisted.length,
    clean: audit.clean,
    blocked: audit.blocked,
    duplicates: audit.duplicates,
    alreadyWhitelisted: audit.alreadyWhitelisted,
    followCheck: audit.followCheck,
  }
  return wlJsonResponse({ ok: true, scanned: true, burned: false, scan: publicReceiptView(preview, true) }, 200)
}

export async function POST(request: Request): Promise<Response> {
  const ip = extractClientIp(request)
  const rl = checkWlRateLimit({ key: `collab-any:${ip}`, limit: 60, windowMs: 10 * 60_000 })
  if (!rl.allowed) {
    return wlJsonResponse(
      { error: 'RATE_LIMITED', retryAfterSeconds: rl.retryAfterSeconds },
      429,
      { 'Retry-After': String(rl.retryAfterSeconds) },
    )
  }

  let domain: string
  try {
    domain = resolveWlDomain(request)
    assertSameOriginJsonPost(request, domain)
  } catch (err) {
    const code = sanitizeWlErrorCode(err, 'DOMAIN_NOT_ALLOWED')
    const status = code === 'UNSUPPORTED_CONTENT_TYPE' ? 415 : 403
    return wlJsonResponse({ error: code }, status)
  }

  let rawBody: string
  try {
    rawBody = await request.text()
  } catch {
    return wlJsonResponse({ error: 'INVALID_JSON_BODY' }, 400)
  }
  if (!rawBody || Buffer.byteLength(rawBody, 'utf8') > MAX_SUBMIT_BODY_BYTES) {
    return wlJsonResponse({ error: 'INVALID_JSON_BODY' }, 400)
  }

  let body: Record<string, unknown>
  try {
    const parsed = JSON.parse(rawBody) as unknown
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return wlJsonResponse({ error: 'INVALID_JSON_BODY' }, 400)
    }
    body = parsed as Record<string, unknown>
  } catch {
    return wlJsonResponse({ error: 'INVALID_JSON_BODY' }, 400)
  }

  let invite
  try {
    invite = verifyCollabInviteToken(body.token, { allowExpired: body.mode === 'review-evidence' })
  } catch (err) {
    const code = sanitizeWlErrorCode(err, 'INVALID_INVITE_TOKEN')
    const status = code === 'INVITE_EXPIRED' || code === 'INVITE_REVOKED' ? 410 : 400
    return wlJsonResponse({ error: code }, status)
  }

  // An existing, signed receipt can answer a single organizer question after
  // cutoff. This branch cannot alter the submission, reopen a link or lock rows.
  if (body.mode === 'review-evidence') {
    const limit = checkWlRateLimit({ key: 'funding-reply:' + invite.id, limit: 15, windowMs: 60_000 })
    if (!limit.allowed) return rateLimited(limit.retryAfterSeconds)
    try {
      await replyToReview(invite.id, body.rowNum, body.note)
      return wlJsonResponse({ ok: true }, 200)
    } catch (error) {
      const invalid = error instanceof Error && error.message === 'INVALID_NOTE'
      const stale = error instanceof Error && error.message === 'STALE'
      return wlJsonResponse({ error: invalid ? 'INVALID_NOTE' : stale ? 'STALE' : 'RETRY' }, invalid ? 400 : stale ? 409 : 503)
    }
  }

  if (body.mode === 'scan') {
    if (invite.strictOneShot) {
      return wlJsonResponse({ error: 'SCAN_DISABLED_ONE_SHOT' }, 403)
    }
    return handleScan(body, invite, ip)
  }

  const lockRl = checkWlRateLimit({ key: `collab-post:${ip}`, limit: 6, windowMs: 10 * 60_000 })
  if (!lockRl.allowed) return rateLimited(lockRl.retryAfterSeconds)

  if (body.confirmedOneTime !== true) {
    return wlJsonResponse({ error: 'CONFIRMATION_REQUIRED' }, 400)
  }

  let proofUrl: string
  try {
    proofUrl = validateProofUrl(body.proofUrl)
  } catch (err) {
    return wlJsonResponse({ error: sanitizeWlErrorCode(err, 'INVALID_PROOF_URL') }, 400)
  }

  const rawText = typeof body.rawText === 'string' ? body.rawText : ''
  if (!rawText.trim()) {
    return wlJsonResponse({ error: 'WALLETS_REQUIRED' }, 400)
  }

  // Fast pre-check before spending upstream RPC calls
  try {
    const existing = await getCollabDropRecord(invite.id)
    if (existing) {
      return wlJsonResponse(
        { error: 'INVITE_ALREADY_USED', receipt: publicReceiptView(existing) },
        409,
      )
    }
  } catch (err) {
    return wlJsonResponse(
      { error: sanitizeWlErrorCode(err, 'WL_STORE_UNAVAILABLE') },
      503,
    )
  }

  // Server-side deterministic on-chain anti-bot & anti-sybil audit (never trusts browser)
  let audit
  try {
    audit = await auditCollabSubmission({ rawText, invite, purpose: 'lock' })
  } catch (err) {
    const code = sanitizeWlErrorCode(err, 'AUDIT_UPSTREAM_UNAVAILABLE')
    const status = code === 'AUDIT_UPSTREAM_UNAVAILABLE' ? 503 : 400
    return wlJsonResponse({ error: code }, status)
  }

  // If the partner scanned first, never burn the link when a row that scanned clean would now be cut
  // (Ignored on strictOneShot links so an attacker cannot pass fake expectCleanRows to avoid burning.)
  if (!invite.strictOneShot && Array.isArray(body.expectCleanRows)) {
    const nowClean = new Set(audit.clean.map((c) => c.rowNum))
    const expected = body.expectCleanRows
      .filter((n): n is number => Number.isInteger(n) && (n as number) > 0 && (n as number) <= 500)
    const flipped = expected.filter((n) => !nowClean.has(n))
    if (flipped.length > 0) {
      return wlJsonResponse({ error: 'SCAN_STALE', rows: flipped.slice(0, 60) }, 409)
    }
  }

  // Never burn the link on an unverified follow check: when X could not be checked for a winner
  // with a handle, the partner retries in a minute and nothing is used. If the X API is down near
  // the cutoff, WL_FOLLOW_LOCK_ALLOW_PENDING=true lets locks through and the cutoff sweep decides.
  const followUnverified = audit.clean.filter((c) => c.followStatus === 'pending').map((c) => c.rowNum)
  if (
    followUnverified.length > 0 &&
    audit.followCheck.reason !== 'FOLLOW_CHECK_NOT_CONFIGURED' &&
    process.env.WL_FOLLOW_LOCK_ALLOW_PENDING !== 'true'
  ) {
    return wlJsonResponse(
      { error: 'FOLLOW_CHECK_UNAVAILABLE', rows: followUnverified.slice(0, 60), retryAfterSeconds: 60 },
      503,
      { 'Retry-After': '60' },
    )
  }

  // A partner can only request review for exact rows from the server's final audit.
  const requests = parseFundingRequests(body.fundingRequests, audit.blocked, invite.maxSpots)
  if (!requests || (requests.size && invite.strictOneShot)) {
    return wlJsonResponse({ error: 'SCAN_STALE' }, 409)
  }
  if (!audit.clean.length && !requests.size && !invite.strictOneShot) {
    return wlJsonResponse({ error: 'NO_CLEAN_WALLETS' }, 400)
  }

  const record: CollabDropRecord = {
    version: 1,
    inviteId: invite.id,
    community: invite.community,
    maxSpots: invite.maxSpots,
    allowedRail: invite.rail,
    activityRule: invite.activityRule ?? 'v1',
    proofUrl,
    contactHandle: sanitizeContactHandle(body.contactHandle),
    submittedAtIso: new Date().toISOString(),
    submittedRows: audit.submittedRows,
    cleanCount: audit.clean.length,
    blockedCount: audit.blocked.length,
    duplicateCount: audit.duplicates.length,
    alreadyWhitelistedCount: audit.alreadyWhitelisted.length,
    clean: audit.clean,
    blocked: audit.blocked.map(b => requests.has(b.rowNum)
      ? { ...b, reviewReason: requests.get(b.rowNum) } : b),
    duplicates: audit.duplicates,
    alreadyWhitelisted: audit.alreadyWhitelisted,
    followCheck: audit.followCheck,
  }

  // Claim each clean wallet & delegated vault lock under a unique per-request claimOwner BEFORE burning
  // (fixes S0-2: concurrent same-invite locks can never alias or delete another winning lock's claims)
  const claimOwner = randomBytes(6).toString('hex')
  const claim = await claimCollabWalletsBeforeBurn(record, claimOwner)
  if (claim.unavailable || claim.conflicts.length > 0) {
    await releaseCollabWalletClaims(claim.created, invite.id, new Set(), claimOwner)
    if (claim.unavailable) return wlJsonResponse({ error: 'WL_STORE_UNAVAILABLE' }, 503)
    return wlJsonResponse({ error: 'SCAN_STALE', rows: claim.conflicts.slice(0, 60) }, 409)
  }

  // Release any claims this request created ONLY if we can positively verify what landed (fixes S0-2 Path B)
  try {
    await saveCollabDropOnce(record)
  } catch (err) {
    const code = sanitizeWlErrorCode(err, 'WL_STORE_UNAVAILABLE')
    let raced: CollabDropRecord | null | undefined = undefined
    try {
      raced = await getCollabDropRecord(invite.id)
    } catch {
      raced = undefined
    }
    if (raced !== undefined) {
      const keepKeys = new Set<string>()
      for (const c of raced?.clean ?? []) {
        keepKeys.add(collabWalletKey(c.rail, c.wallet))
        for (const lock of entryExtraLocks(c)) keepKeys.add(collabWalletKey(lock.rail, lock.address))
      }
      await releaseCollabWalletClaims(claim.created, invite.id, keepKeys, claimOwner)
    }
    if (code === 'INVITE_ALREADY_USED') {
      return wlJsonResponse(
        { error: 'INVITE_ALREADY_USED', receipt: raced ? publicReceiptView(raced) : null },
        409,
      )
    }
    return wlJsonResponse({ error: code }, 503)
  }

  // Register only any clean wallets or delegated vault locks not already written by claimCollabWalletsBeforeBurn
  // (avoids 100 redundant Blob puts on 100-spot locks, keeping well inside Vercel's 60s limit)
  const claimedKeys = new Set(claim.created.map((c) => collabWalletKey(c.rail, c.wallet)))
  const remainingClean = record.clean.filter(
    (c) =>
      !claimedKeys.has(collabWalletKey(c.rail, c.wallet)) ||
      entryExtraLocks(c).some((lock) => !claimedKeys.has(collabWalletKey(lock.rail, lock.address))),
  )
  const idxStats =
    remainingClean.length > 0
      ? await registerDynamicCollabWallets({ ...record, clean: remainingClean })
      : { registered: 0, failed: 0 }
  const totalIndexed = claim.created.filter((c) => !c.consumedAsVault).length + idxStats.registered

  return wlJsonResponse(
    {
      ok: true,
      burned: true,
      indexedCount: totalIndexed,
      indexWarnings: idxStats.failed > 0 ? idxStats.failed : undefined,
      receipt: publicReceiptView(record),
    },
    200,
  )
}
