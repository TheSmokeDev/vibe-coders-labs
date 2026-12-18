import { lookupCollabWhitelist, lookupKnownWlHandle } from './collab-registry.js'
import type { CollabDropBlockedEntry, CollabDropRecord, CollabDropWalletEntry } from './collab-store.js'

const fundingCodes = new Set(['SHARED_FUNDER', 'SHARED_PRIVATE_RELAY', 'DIRECT_TRANSFER'])
const reasons = ['mint_help', 'repayment', 'other'] as const
export type FundingReason = typeof reasons[number]

export type ReviewEvent =
  | { action: 'ask'; at: string; question: 'draw' | 'funding' | 'separate' }
  | { action: 'reply'; at: string; note: string }
  | { action: 'decline'; at: string; reason: 'unconfirmed' | 'conflict' | 'rules' }
  | { action: 'approve'; at: string; txCount: number | null; followStatus: CollabDropWalletEntry['followStatus'] }

export function reviewStatus(row: CollabDropBlockedEntry) {
  switch (row.reviewLog?.slice(-1)[0]?.action) {
    case 'ask': return 'waiting'
    case 'reply': return 'answered'
    case 'approve': return 'approved'
    case 'decline': return 'declined'
    default: return 'pending'
  }
}

// A partner can request a human decision, never mark a wallet eligible.
// Legacy rows without a complete code list and rows with independent failures stay blocked.
export function canReviewFunding(row: CollabDropBlockedEntry): boolean {
  return Boolean(row.wallet?.startsWith('bc1p') && row.codes?.length &&
    row.codes.includes(row.code) && row.codes.every(code => fundingCodes.has(code)))
}

export function parseFundingRequests(
  input: unknown, blocked: CollabDropBlockedEntry[], maxSpots: number,
): Map<number, FundingReason> | null {
  const requests = new Map<number, FundingReason>()
  if (input === undefined) return requests
  if (!Array.isArray(input) || input.length > maxSpots) return null
  for (const entry of input) {
    if (!entry || !Number.isInteger(entry.rowNum) || requests.has(entry.rowNum) ||
        !reasons.includes(entry.reason)) return null
    const row = blocked.find(b => b.rowNum === entry.rowNum)
    if (!row || !canReviewFunding(row) || row.wallet !== entry.wallet) return null
    requests.set(row.rowNum, entry.reason)
  }
  return requests
}

export function applyFundingDecisions(record: CollabDropRecord): CollabDropRecord {
  const approved: CollabDropWalletEntry[] = []
  const pendingFunding: CollabDropBlockedEntry[] = []
  const blocked: CollabDropBlockedEntry[] = []
  for (const row of record.blocked) {
    if (!canReviewFunding(row) || !row.wallet) {
      blocked.push(row)
      continue
    }
    const last = row.reviewLog?.slice(-1)[0]
    if (row.reviewReason && last?.action === 'decline') {
      blocked.push(row)
      continue
    }
    const handle = row.label.match(/^@([a-zA-Z0-9_]{1,15})$/)?.[1]
    const entry = lookupKnownWlHandle(handle)?.entry
    const decision = entry?.fundingReview
    // The original audit stays intact. Only an authenticated decision on this row
    // or the earlier exact registry override changes the view of a locked receipt.
    if (row.reviewReason && last?.action === 'approve' &&
        record.submittedRows <= record.maxSpots && record.clean.length + approved.length < record.maxSpots &&
        !record.clean.some(c => c.wallet === row.wallet) && !approved.some(c => c.wallet === row.wallet)) {
      approved.push({
        rowNum: row.rowNum, label: row.label, wallet: row.wallet, xHandle: handle ? '@' + handle : null,
        chain: 'BTC', rail: 'btc', discordId: null, txCount: last.txCount,
        followStatus: last.followStatus, approvedAtIso: last.at,
      })
    } else if (handle && decision && entry?.rail === 'btc' && entry.wallet === row.wallet &&
        decision.inviteId === record.inviteId && decision.rowNum === row.rowNum &&
        decision.submittedAtIso === record.submittedAtIso &&
        Date.parse(decision.approvedAtIso) >= Date.parse(record.submittedAtIso) &&
        record.submittedRows <= record.maxSpots && record.clean.length + approved.length < record.maxSpots &&
        !record.clean.some(c => c.wallet === row.wallet) && !approved.some(c => c.wallet === row.wallet) &&
        lookupCollabWhitelist('btc', row.wallet).eligible) {
      approved.push({
        rowNum: row.rowNum, label: row.label, wallet: row.wallet, xHandle: '@' + handle,
        chain: 'BTC', rail: 'btc', discordId: null, txCount: null, approvedAtIso: decision.approvedAtIso,
      })
    } else if (row.reviewReason) pendingFunding.push(row)
    else blocked.push(row)
  }
  if (!approved.length && !pendingFunding.length) return record
  const clean = [...record.clean, ...approved].sort((a, b) => a.rowNum - b.rowNum)
  return { ...record, clean, cleanCount: clean.length, blocked, blockedCount: blocked.length, pendingFunding }
}

export function reviewQuestion(row: CollabDropBlockedEntry) {
  const last = row.reviewLog?.slice(-1)[0]
  return last?.action === 'ask' ? last.question : undefined
}
