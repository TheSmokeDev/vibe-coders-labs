import { createHash, randomBytes } from 'node:crypto'
import { auditCollabSubmission } from './collab-auditor.js'
import { REVOKED_COLLAB_INVITE_IDS } from './collab-invite.js'
import { applyFundingDecisions, canReviewFunding, reviewStatus } from './collab-review.js'
import { lookupCollabWhitelist, lookupKnownWlHandle } from './collab-registry.js'
import { checkRequiredFollows, REQUIRED_FOLLOW_ACCOUNTS } from './x-follow.js'
import {
  appendReviewEvent, claimCollabWalletsBeforeBurn, getCollabDropRecord, HASHFALL_DROP,
  listAllCollabDrops, releaseCollabWalletClaims,
  type CollabDropRecord, type CollabDropBlockedEntry, type CollabDropWalletEntry,
} from './collab-store.js'

type Row = CollabDropBlockedEntry
const now = () => new Date().toISOString()
const short = (w: string) => w.slice(0, 8) + '…' + w.slice(-5)
const handle = (r: Row) => /^@[a-z0-9_]{1,15}$/i.test(r.label) ? r.label.toLowerCase() : null
const identity = (name: string | null | undefined) => name?.trim().toLowerCase().replace(/^@/, '') || ''
function revision(record: CollabDropRecord, row: Row) {
  return createHash('sha256').update(JSON.stringify([
    record.inviteId, record.submittedAtIso, row.rowNum, row.wallet, row.label, row.reviewLog ?? [],
  ])).digest('hex')
}

async function readAll() {
  const drops = await listAllCollabDrops()
  if (drops.warnings.length) throw Error('INCOMPLETE')
  return drops.records
}

function conflict(records: CollabDropRecord[], drop: CollabDropRecord, row: Row) {
  if (!row.wallet || !canReviewFunding(row) || REVOKED_COLLAB_INVITE_IDS.has(drop.inviteId) ||
      drop.inviteId === HASHFALL_DROP || drop.allowedRail === 'robinhood') return 'INELIGIBLE'
  if (drop.submittedRows > drop.maxSpots || drop.clean.length >= drop.maxSpots) return 'CAP'
  const wallet = row.wallet.toLowerCase(), h = identity(handle(row))
  if (!h && process.env.TWITTERAPI_IO_KEY?.trim() && REQUIRED_FOLLOW_ACCOUNTS.length) return 'MISSING_HANDLE'
  if (lookupCollabWhitelist('btc', wallet).eligible || (h && lookupKnownWlHandle(h).eligible)) return 'ALREADY_LISTED'
  for (const r of records) {
    if (r.clean.some(c => c.wallet.toLowerCase() === wallet || c.vaultWallet?.toLowerCase() === wallet ||
        (h && identity(c.xHandle) === h))) return 'ALREADY_LISTED'
    if (r.pendingFunding?.some(b => (r.inviteId !== drop.inviteId || b.rowNum !== row.rowNum) &&
      (b.wallet?.toLowerCase() === wallet || (h && identity(handle(b)) === h)))) return 'OTHER_REQUEST'
  }
  return null
}

// Display a public proof path only. Never forward login details, invite parameters
// or identifiers embedded in a proof's query string to the organizer dashboard.
function proofLink(value: string) {
  try {
    const url = new URL(value)
    if (url.protocol !== 'https:' || url.username || url.password || url.port ||
        !url.hostname.includes('.') || /(?:^|\.)local$|\.internal$|^[\d.]+$/.test(url.hostname) ||
        /(?:bc1[a-z0-9]{30}|0x[a-f0-9]{40}|[a-z0-9_-]{70})/i.test(decodeURIComponent(url.hostname + url.pathname))) return null
    return url.origin + url.pathname
  } catch { return null }
}

// Aggregate locked lists without sending rosters, vaults, full addresses or raw invites.
function receiptSummary(r: CollabDropRecord) {
  const requests = (r.pendingFunding ?? []).map(reviewStatus)
  const waitingPartner = requests.filter(s => s === 'waiting').length
  const cutReasons: Record<string, number> = Object.create(null)
  for (const row of r.blocked) {
    // One primary reason per exclusion even when the row has several flags.
    const code = /^[A-Z][A-Z0-9_]{1,49}$/.test(row.code) ? row.code : 'OTHER'
    cutReasons[code] = (cutReasons[code] ?? 0) + 1
  }
  return {
    id: r.inviteId, community: r.community, submitted: r.submittedAtIso, cap: r.maxSpots,
    accepted: r.cleanCount, waiting: requests.length, waitingPartner,
    forFounder: requests.length - waitingPartner, answered: requests.filter(s => s === 'answered').length,
    excluded: r.blockedCount, duplicates: r.duplicateCount, existing: r.alreadyWhitelistedCount,
    submittedRows: r.submittedRows, overCap: r.submittedRows > r.maxSpots,
    revoked: REVOKED_COLLAB_INVITE_IDS.has(r.inviteId), rail: r.allowedRail,
    contactHandle: r.contactHandle && /^@?[a-z0-9_]{1,15}$/i.test(r.contactHandle) ? r.contactHandle : null,
    proof: proofLink(r.proofUrl), followStatus: r.followCheck?.status ?? null, cutReasons,
  }
}

export async function readDesk() {
  const records = await readAll()
  const partners = records.filter(r => r.inviteId !== HASHFALL_DROP).map(receiptSummary)
  const cases = records.flatMap(r => (r.pendingFunding ?? []).map(row => {
    const traces = row.fundingEvidence ?? []
    const ids = new Set(traces.map(e => e.group))
    const peers = (r.pendingFunding ?? []).filter(b => row.rowNum !== b.rowNum &&
      b.fundingEvidence?.some(f => ids.has(f.group) || traces.some(t => t.txid === f.txid)))
    return {
      id: r.inviteId, community: r.community, row: row.rowNum,
      version: revision(r, row), who: row.label, wallet: short(row.wallet!),
      proof: proofLink(r.proofUrl), submitted: r.submittedAtIso, state: reviewStatus(row),
      reason: row.reviewReason, flags: row.codes, evidence: traces, tx: row.txLink,
      related: peers.map(b => b.rowNum), events: row.reviewLog ?? [],
      hold: conflict(records, r, row),
    }
  }))
  const history = records.flatMap(r => [
    ...r.clean.filter(c => c.approvedAtIso).map(c => ({
      id: r.inviteId, community: r.community, row: c.rowNum, who: c.label, state: 'approved', at: c.approvedAtIso!,
    })),
    ...r.blocked.flatMap(b => {
      const event = b.reviewLog?.slice(-1)[0]
      return event?.action === 'decline' ? [{
        id: r.inviteId, community: r.community, row: b.rowNum, who: b.label, state: 'declined', at: event.at, reason: event.reason,
      }] : []
    }),
  ]).sort((a,b) => b.at.localeCompare(a.at))
  const rank = (s: string) => s === 'answered' ? 0 : s === 'waiting' ? 2 : 1
  cases.sort((a,b) => rank(a.state) - rank(b.state) || a.submitted.localeCompare(b.submitted))
  return { at: now(), cases, history, partners, followEnabled: Boolean(REQUIRED_FOLLOW_ACCOUNTS.length && process.env.TWITTERAPI_IO_KEY?.trim()) }
}

export async function replyToReview(id: string, rowNum: unknown, input: unknown) {
  if (!Number.isInteger(rowNum) || typeof input !== 'string') throw Error('INVALID_NOTE')
  const note = input.trim().replace(/\s+/g, ' ')
  if (note.length < 8 || note.length > 280 ||
      /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]|https?:|www\.|[^\s@]+@[^\s@]+\.|(?:bc1|0x)[a-z0-9]{30,}/i.test(note))
    throw Error('INVALID_NOTE')
  const raw = await getCollabDropRecord(id)
  const row = raw && applyFundingDecisions(raw).pendingFunding?.find(b => b.rowNum === rowNum)
  if (!raw || !row || reviewStatus(row) !== 'waiting') throw Error('STALE')
  await appendReviewEvent(raw, row, { action: 'reply', at: now(), note })
}

async function recheck(record: CollabDropRecord, row: Row) {
  const x = handle(row)
  if (!row.wallet || !canReviewFunding(row)) throw Error('INELIGIBLE')
  const requireFollow = Boolean(process.env.TWITTERAPI_IO_KEY?.trim() && REQUIRED_FOLLOW_ACCOUNTS.length)
  // Preserve the peer context for co-spend / consolidation checks. Only the
  // target handle is sent to the opt-in X provider, never the entire list.
  const peers = [...record.clean, ...record.blocked, ...(record.pendingFunding ?? []), ...record.alreadyWhitelisted]
    .map(b => b.wallet).filter((w): w is string => !!w && w !== row.wallet && /^bc1p[a-z0-9]{58}$/.test(w))
  let followOK = false
  const audit = await auditCollabSubmission({
    purpose: 'lock',
    rawText: [[x, row.wallet].filter(Boolean).join(','), ...new Set(peers)].join('\n'),
    invite: {
      v: 1, id: record.inviteId, community: record.community,
      maxSpots: record.maxSpots, rail: 'btc', iat: Date.parse(record.submittedAtIso),
      exp: Date.now(), activityRule: record.activityRule === 'v1' ? undefined : 'v2',
    },
    followChecker: async (names, purpose, ctx) => {
      const result = await checkRequiredFollows(names, purpose, {
        ...ctx, bypassSnapshot: true, allowSnapshotRefresh: false, freshNotFollowing: true,
      })
      followOK = result.verdicts.get(identity(x))?.status === 'ok'
      return result
    },
  })
  if (audit.alreadyWhitelisted.some(b => b.rowNum === 1)) throw Error('ALREADY_LISTED')
  const fresh = audit.clean.find(c => c.rowNum === 1)
  const linked = audit.blocked.find(b => b.rowNum === 1)
  if (linked && (!canReviewFunding(linked) || linked.codes?.some(code => !row.codes?.includes(code)))) {
    throw Error('RECHECK_FAILED')
  }
  if ((fresh ?? linked)?.wallet !== row.wallet) throw Error('RECHECK_FAILED')
  if (requireFollow && (!x || !followOK)) throw Error('UNVERIFIED')
  const result: CollabDropWalletEntry = {
    rowNum: row.rowNum, wallet: row.wallet, xHandle: x, label: row.label, discordId: null,
    chain: 'BTC', rail: 'btc', txCount: fresh?.txCount ?? null,
    followStatus: x ? followOK ? 'ok' : 'pending' : 'no_handle',
  }
  return result
}

export async function decide(body: Record<string, unknown>) {
  const { id, row: num, version, action, reason } = body
  if (typeof id !== 'string' || !/^[0-9a-f]{12}$/.test(id) || id === HASHFALL_DROP ||
      !Number.isInteger(num) || typeof version !== 'string' || REVOKED_COLLAB_INVITE_IDS.has(id)) throw Error('INVALID')
  const raw = await getCollabDropRecord(id)
  if (!raw) throw Error('STALE')
  const record = applyFundingDecisions(raw)
  const row = record.pendingFunding?.find(b => b.rowNum === num)
  if (!row || revision(record, row) !== version || !row.reviewReason || !canReviewFunding(row)) throw Error('STALE')
  if (action === 'ask' && (reason === 'draw' || reason === 'funding' || reason === 'separate')) {
    await appendReviewEvent(raw, row, { action, question: reason, at: now() })
    return
  }
  if (action === 'decline' && body.confirm === true &&
      (reason === 'unconfirmed' || reason === 'conflict' || reason === 'rules')) {
    await appendReviewEvent(raw, row, { action, reason, at: now() })
    return
  }
  if (action !== 'approve' || body.confirm !== true || reviewStatus(row) === 'waiting') throw Error('INVALID')
  // Recheck chain/activity and any configured X gate using only the stored identity.
  // These checks run only on a founder decision, never on every dashboard refresh.
  // Resolve cheap conflicts before any provider calls, then repeat after the
  // network round trip to catch a winner who has since claimed elsewhere.
  const prior = conflict(await readAll(), record, row)
  if (prior) throw Error(prior)
  const checked: CollabDropWalletEntry = await recheck(record, row)
  const hold = conflict(await readAll(), record, row)
  if (hold) throw Error(hold)
  const owner = randomBytes(16).toString('hex')
  const claim = await claimCollabWalletsBeforeBurn({ ...raw, clean: [checked] }, owner, row.rowNum)
  if (claim.unavailable || claim.conflicts.length) {
    await releaseCollabWalletClaims(claim.created, id, new Set(), owner)
    throw Error(claim.unavailable ? 'INCOMPLETE' : 'STALE')
  }
  try {
    await appendReviewEvent(raw, row, {
      action: 'approve', at: now(), txCount: checked.txCount, followStatus: checked.followStatus,
    })
  } catch (err) {
    // Never discard a successful reservation after an ambiguous storage response.
    const latest = await getCollabDropRecord(id)
    if (latest && !applyFundingDecisions(latest).clean.some(c => c.wallet === row.wallet))
      await releaseCollabWalletClaims(claim.created, id, new Set(), owner)
    throw err
  }
}
