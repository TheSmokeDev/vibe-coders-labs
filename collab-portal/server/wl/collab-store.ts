import { createHash } from 'node:crypto'
import {
  BlobNotFoundError,
  BlobPreconditionFailedError,
  del,
  get,
  list,
  put,
} from '@vercel/blob'
import {
  isWlProductionRuntime,
  WL_COLLAB_ALLOCATION,
  type WlRail,
} from './config.js'
import { applyFundingDecisions } from './collab-review.js'
import type { FundingReason, ReviewEvent } from './collab-review.js'
import type { CollabLookupResult } from './collab-registry.js'

const COLLAB_DROPS_PREFIX = 'wl/collab-drops/'
const COLLAB_WALLETS_PREFIX = 'wl/collab-wallets/'
export const HASHFALL_DROP='48a5fa110002'
export const HASHFALL_COMMUNITY='Hashfall · Beat The Censor'
const SAFE_INVITE_ID_RE = /^[0-9a-f]{12}$/
const BLOB_CONCURRENCY = 16

export interface CollabDropWalletEntry {
  rowNum: number
  label: string
  xHandle: string | null
  discordId: string | null
  chain: 'BTC' | 'EVM'
  rail: WlRail
  wallet: string
  txCount: number | null
  followStatus?: 'ok' | 'pending' | 'no_handle'
  approvedAtIso?: string
  vaultWallet?: string | null
  delegationMethod?: string | null
  /** ETH voucher that proved a fresh BTC wallet. Locked (allocation 0) under the robinhood rail so it can
   *  never vouch twice or later take its own Robinhood spot. Never exported, never shown unmasked. */
  vouchWallet?: string | null
}

/** Extra index locks a clean entry holds besides its own wallet (delegated Cold Vault, ETH voucher). */
export function entryExtraLocks(item: CollabDropWalletEntry): Array<{ rail: WlRail; address: string }> {
  const out: Array<{ rail: WlRail; address: string }> = []
  if (item.vaultWallet && item.vaultWallet.toLowerCase() !== item.wallet.toLowerCase()) {
    out.push({ rail: item.rail, address: item.vaultWallet })
  }
  if (item.vouchWallet && item.vouchWallet.toLowerCase() !== item.wallet.toLowerCase()) {
    out.push({ rail: 'robinhood', address: item.vouchWallet })
  }
  return out
}

export interface CollabDropBlockedEntry {
  rowNum: number
  label: string
  wallet: string | null
  code: string
  /** All distinct block codes on this row, ordered by priority (optional for older stored receipts). */
  codes?: string[]
  reviewReason?: FundingReason
  reviewLog?: ReviewEvent[]
  fundingEvidence?: Array<{
    group: string
    txid: string
    at: number | null
    sats: number
    outputs: number
    direction: 'sent' | 'received'
  }>
  detail: string
  txLink: string | null
}

export interface CollabDropRecord {
  version: 1
  inviteId: string
  community: string
  maxSpots: number
  allowedRail: 'any' | 'btc' | 'robinhood'
  activityRule?: 'v1' | 'v2'
  proofUrl: string
  contactHandle: string | null
  submittedAtIso: string
  submittedRows: number
  cleanCount: number
  blockedCount: number
  duplicateCount: number
  alreadyWhitelistedCount: number
  clean: CollabDropWalletEntry[]
  blocked: CollabDropBlockedEntry[]
  // Derived on read. These are never indexed as eligible wallets.
  pendingFunding?: CollabDropBlockedEntry[]
  duplicates: CollabDropBlockedEntry[]
  alreadyWhitelisted: CollabDropBlockedEntry[]
  followCheck?: {
    rule: 'v1'
    required: string[]
    status: 'checked' | 'pending' | 'no_handles'
    reason: string | null
    checkedAtIso: string | null
  }
}

interface DynamicWalletIndexRecord {
  version: 1
  rail: WlRail
  address: string
  inviteId: string
  community: string
  allocation: number
  addedAtIso: string
  consumedAsVault?: boolean
  claimOwner?: string
  reviewRow?: number
}

const memoryDrops = new Map<string, CollabDropRecord>()
const memoryWallets = new Map<string, DynamicWalletIndexRecord>()

function shouldUseMemoryStore(): boolean {
  if (isWlProductionRuntime()) return false
  return process.env.WL_USE_MEMORY_STORE === 'true' || !process.env.BLOB_READ_WRITE_TOKEN
}

function assertBlobConfigured(): void {
  if (!process.env.BLOB_READ_WRITE_TOKEN) {
    throw new Error('WL_STORE_UNAVAILABLE')
  }
}

function isNotFoundBlobError(err: unknown): boolean {
  if (err instanceof BlobNotFoundError) return true
  const name = err instanceof Error ? err.name : ''
  const msg = err instanceof Error ? err.message : ''
  return name === 'BlobNotFoundError' || /blob.*not.*found/i.test(msg)
}

function isPreconditionOrExistsBlobError(err: unknown): boolean {
  if (err instanceof BlobPreconditionFailedError) return true
  const name = err instanceof Error ? err.name : ''
  const msg = err instanceof Error ? err.message : ''
  return (
    name === 'BlobPreconditionFailedError' ||
    /already exists|precondition failed|allowOverwrite/i.test(msg)
  )
}

function dropPathname(inviteId: string): string {
  return `${COLLAB_DROPS_PREFIX}${inviteId}.json`
}

function walletKey(rail: WlRail, normalizedAddress: string): string {
  const digest = createHash('sha256')
    .update(`${rail}:${normalizedAddress.trim().toLowerCase()}`)
    .digest('hex')
  return `${rail}-${digest}`
}

function walletPathname(rail: WlRail, normalizedAddress: string): string {
  return `${COLLAB_WALLETS_PREFIX}${walletKey(rail, normalizedAddress)}.json`
}

async function runBounded<T>(
  items: T[],
  concurrency: number,
  fn: (item: T) => Promise<void>,
): Promise<void> {
  let idx = 0
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (idx < items.length) {
      const current = items[idx]
      idx += 1
      await fn(current)
    }
  })
  await Promise.all(workers)
}

export function resetCollabStoreForTest(): void {
  memoryDrops.clear()
  memoryWallets.clear()
}

export function mirrorChallengeForTest(drop:CollabDropRecord|null){
  if(!shouldUseMemoryStore())throw Error('WL_STORE_UNAVAILABLE')
  if(drop)memoryDrops.set(HASHFALL_DROP,structuredClone(drop))
  else memoryDrops.delete(HASHFALL_DROP)
}

// A reservation keeps other sources from locking the wallet during a race.
// Only the conditional-write winners list is evidence of a confirmed spot.
async function confirmedIndex(rec:DynamicWalletIndexRecord){
  if (rec.reviewRow !== undefined) {
    const source = await getCollabDropRecord(rec.inviteId)
    return !!source && applyFundingDecisions(source).clean.some(entry =>
      entry.rowNum === rec.reviewRow && entry.approvedAtIso && entry.wallet.toLowerCase() === rec.address)
  }
  if(rec.community!==HASHFALL_COMMUNITY)return true
  const drop=await getCollabDropRecord(HASHFALL_DROP)
  const target=rec.address.toLowerCase()
  if(rec.consumedAsVault){
    return !!drop?.clean.some(w=>w.rail===rec.rail&&(w as CollabDropWalletEntry&{vaultWallet?:string}).vaultWallet?.toLowerCase()===target)
  }
  return !!drop?.clean.some(w=>w.rail===rec.rail&&w.wallet.toLowerCase()===target)
}

/**
 * Atomically claim a consumed-vault lock in the shared collab wallet index so an OG Vault
 * used to unlock a delegated Hashfall burner cannot double-dip via Collab Verifier links.
 * Public /wl lookup hides consumedAsVault records so only the delegated mint burner shows eligible.
 */
export async function claimChallengeVaultReservation(
  rail: WlRail,
  vaultAddress: string,
  owner: string,
  addedAtIso: string,
): Promise<'ok' | 'conflict' | 'unavailable'> {
  const idxRecord: DynamicWalletIndexRecord = {
    version: 1,
    rail,
    address: vaultAddress,
    inviteId: owner,
    community: HASHFALL_COMMUNITY,
    allocation: 0,
    addedAtIso,
    consumedAsVault: true,
  }
  if (shouldUseMemoryStore()) {
    const key = walletKey(rail, vaultAddress)
    const prior = memoryWallets.get(key)
    if (!prior) {
      memoryWallets.set(key, idxRecord)
      return 'ok'
    }
    if (prior.inviteId === owner) return 'ok'
    return 'conflict'
  }
  if (!process.env.BLOB_READ_WRITE_TOKEN) return 'unavailable'
  const path = walletPathname(rail, vaultAddress)
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      await put(path, JSON.stringify(idxRecord), {
        access: 'private',
        allowOverwrite: false,
        addRandomSuffix: false,
        contentType: 'application/json; charset=utf-8',
      })
      return 'ok'
    } catch (err) {
      if (isPreconditionOrExistsBlobError(err)) {
        try {
          const res = await get(path, { access: 'private', useCache: false })
          const prior =
            res && res.statusCode === 200 && res.stream
              ? (JSON.parse(await new Response(res.stream).text()) as DynamicWalletIndexRecord)
              : null
          if (prior && prior.inviteId === owner) return 'ok'
          if (
            prior &&
            prior.community === HASHFALL_COMMUNITY &&
            res?.blob.etag &&
            Date.now() - (Date.parse(prior.addedAtIso) || 0) > 90_000 &&
            !(await confirmedIndex(prior))
          ) {
            await put(path, JSON.stringify(idxRecord), {
              access: 'private',
              allowOverwrite: true,
              addRandomSuffix: false,
              contentType: 'application/json; charset=utf-8',
              ifMatch: res.blob.etag.replace(/^W\//i, ''),
            })
            return 'ok'
          }
          return 'conflict'
        } catch {
          return 'conflict'
        }
      }
      if (attempt === 2) return 'unavailable'
      await new Promise((r) => setTimeout(r, 150 * (attempt + 1)))
    }
  }
  return 'unavailable'
}
export async function cancelChallengeReservation(rail:WlRail,address:string,owner:string){
  const key=walletKey(rail,address)
  if(shouldUseMemoryStore()){
    const cur=memoryWallets.get(key)
    if(cur?.inviteId===owner&&!(await confirmedIndex(cur)))memoryWallets.delete(key)
    return
  }
  const path=walletPathname(rail,address)
  try{
    const res=await get(path,{access:'private',useCache:false})
    if(!res||res.statusCode!==200||!res.stream||!res.blob.etag)return
    const prior=JSON.parse(await new Response(res.stream).text()) as DynamicWalletIndexRecord
    if(prior.inviteId===owner&&prior.community===HASHFALL_COMMUNITY&&!(await confirmedIndex(prior))){
      await del(path,{ifMatch:res.blob.etag.replace(/^W\//i,'')})
    }
  }catch{ /* Already deleted or updated by a winning claim. */ }
}

export async function getCollabDropRecord(
  inviteId: string,
): Promise<CollabDropRecord | null> {
  if (!SAFE_INVITE_ID_RE.test(inviteId)) return null
  if (shouldUseMemoryStore()) {
    return memoryDrops.get(inviteId) ?? null
  }
  assertBlobConfigured()

  try {
    const res = await get(dropPathname(inviteId), {
      access: 'private',
      useCache: false,
    })
    if (!res || res.statusCode !== 200 || !res.stream) return null
    const text = await new Response(res.stream).text()
    return JSON.parse(text) as CollabDropRecord
  } catch (err) {
    if (isNotFoundBlobError(err)) return null
    console.error('[collab-store] getCollabDropRecord failed:', err)
    throw new Error('WL_STORE_UNAVAILABLE')
  }
}

// Re-read before appending. Compare-and-swap protects decisions from simultaneous
// actions by multiple tabs, including an organizer acting on an old partner answer.
export async function appendReviewEvent(
  expected: CollabDropRecord, target: CollabDropBlockedEntry, event: ReviewEvent,
): Promise<void> {
  const id = expected.inviteId
  if (!SAFE_INVITE_ID_RE.test(id) || id === HASHFALL_DROP) throw Error('STALE')
  let current: CollabDropRecord | undefined
  let etag: string | undefined
  if (shouldUseMemoryStore()) current = memoryDrops.get(id)
  else {
    assertBlobConfigured()
    const fresh = await get(dropPathname(id), { access: 'private', useCache: false })
    if (!fresh?.stream || fresh.statusCode !== 200 || !fresh.blob.etag) throw Error('WL_STORE_UNAVAILABLE')
    current = await new Response(fresh.stream).json() as CollabDropRecord
    etag = fresh.blob.etag.replace(/^W\//i, '')
  }
  if (!current || current.inviteId !== id || current.submittedAtIso !== expected.submittedAtIso) throw Error('STALE')
  const pending = applyFundingDecisions(current).pendingFunding?.find(b => b.rowNum === target.rowNum)
  if (!pending || pending.wallet !== target.wallet || pending.label !== target.label ||
      JSON.stringify(pending.reviewLog) !== JSON.stringify(target.reviewLog)) throw Error('STALE')
  const last = pending.reviewLog?.slice(-1)[0]?.action
  if (event.action === 'reply' && last !== 'ask') throw Error('STALE')
  if (event.action === 'ask' && last) throw Error('STALE')
  if (event.action === 'approve' && last === 'ask') throw Error('STALE')
  const updated = { ...current, blocked: current.blocked.map(b => b === pending
    ? { ...b, reviewLog: [...(b.reviewLog ?? []), event] } : b) }
  if (event.action === 'approve' && !applyFundingDecisions(updated).clean.some(c =>
    c.rowNum === target.rowNum && c.wallet === target.wallet && c.approvedAtIso === event.at
  )) throw Error('STALE')
  if (!etag) {
    memoryDrops.set(id, updated)
    return
  }
  try {
    await put(dropPathname(id), JSON.stringify(updated), {
      access: 'private', allowOverwrite: true, addRandomSuffix: false,
      ifMatch: etag, contentType: 'application/json; charset=utf-8',
    })
  } catch (err) {
    if (isPreconditionOrExistsBlobError(err)) throw Error('STALE')
    throw Error('WL_STORE_UNAVAILABLE')
  }
}

export async function saveCollabDropOnce(record: CollabDropRecord): Promise<void> {
  if (!SAFE_INVITE_ID_RE.test(record.inviteId)) {
    throw new Error('INVALID_INVITE_TOKEN')
  }
  if (shouldUseMemoryStore()) {
    if (memoryDrops.has(record.inviteId)) {
      throw new Error('INVITE_ALREADY_USED')
    }
    memoryDrops.set(record.inviteId, structuredClone(record))
    return
  }
  assertBlobConfigured()

  try {
    await put(dropPathname(record.inviteId), JSON.stringify(record), {
      access: 'private',
      allowOverwrite: false,
      addRandomSuffix: false,
      contentType: 'application/json; charset=utf-8',
    })
  } catch (err) {
    if (isPreconditionOrExistsBlobError(err)) {
      throw new Error('INVITE_ALREADY_USED')
    }
    console.error('[collab-store] saveCollabDropOnce failed:', err)
    throw new Error('WL_STORE_UNAVAILABLE')
  }
}

export async function registerDynamicCollabWallets(
  record: CollabDropRecord,
): Promise<{ registered: number; failed: number }> {
  let registered = 0
  let failed = 0

  const targets: Array<{ rail: WlRail; address: string; consumedAsVault: boolean }> = []
  const seenTargetKeys = new Set<string>()
  for (const item of record.clean) {
    const mk = walletKey(item.rail, item.wallet)
    if (!seenTargetKeys.has(mk)) {
      seenTargetKeys.add(mk)
      targets.push({ rail: item.rail, address: item.wallet, consumedAsVault: false })
    }
    for (const lock of entryExtraLocks(item)) {
      const vk = walletKey(lock.rail, lock.address)
      if (!seenTargetKeys.has(vk)) {
        seenTargetKeys.add(vk)
        targets.push({ rail: lock.rail, address: lock.address, consumedAsVault: true })
      }
    }
  }

  await runBounded(targets, BLOB_CONCURRENCY, async (target) => {
    const idxRecord: DynamicWalletIndexRecord = {
      version: 1,
      rail: target.rail,
      address: target.address.toLowerCase(),
      inviteId: record.inviteId,
      community: record.community,
      allocation: target.consumedAsVault ? 0 : WL_COLLAB_ALLOCATION,
      addedAtIso: record.submittedAtIso,
      ...(target.consumedAsVault ? { consumedAsVault: true } : {}),
    }
    const key = walletKey(target.rail, target.address)
    if (shouldUseMemoryStore()) {
      if (!memoryWallets.has(key)) {
        memoryWallets.set(key, idxRecord)
        if (!target.consumedAsVault) registered += 1
      }
      return
    }
    assertBlobConfigured()

    for (let attempt = 0; attempt < 3; attempt += 1) {
      try {
        await put(walletPathname(target.rail, target.address), JSON.stringify(idxRecord), {
          access: 'private',
          allowOverwrite: false,
          addRandomSuffix: false,
          contentType: 'application/json; charset=utf-8',
        })
        if (!target.consumedAsVault) registered += 1
        return
      } catch (err) {
        if (isPreconditionOrExistsBlobError(err)) {
          return
        }
        if (attempt === 2) {
          failed += 1
          console.error('[collab-store] registerDynamicCollabWallets failed:', err)
        } else {
          await new Promise((r) => setTimeout(r, 150 * (attempt + 1)))
        }
      }
    }
  })

  return { registered, failed }
}

export interface CollabWalletClaim {
  rail: WlRail
  wallet: string
  consumedAsVault?: boolean
}

/**
 * Claim every clean wallet (and any delegated Cold Vault lock) in the index BEFORE the link is burned (S1-6):
 * two invites racing for the same wallet or same Cold Vault can never both show live.
 * A wallet/vault already claimed by another invite comes back as a conflict; one claimed by this same invite counts as ours.
 */
export async function claimCollabWalletsBeforeBurn(
  record: CollabDropRecord,
  claimOwner?: string,
  reviewRow?: number,
): Promise<{
  created: CollabWalletClaim[]
  conflicts: number[]
  unavailable: boolean
}> {
  const created: CollabWalletClaim[] = []
  const conflicts: number[] = []
  let unavailable = false

  const claimsToMake: Array<{
    rowNum: number
    rail: WlRail
    address: string
    consumedAsVault: boolean
  }> = []
  const seenKeys = new Set<string>()
  for (const item of record.clean) {
    const mk = walletKey(item.rail, item.wallet)
    if (seenKeys.has(mk)) {
      conflicts.push(item.rowNum)
    } else {
      seenKeys.add(mk)
      claimsToMake.push({ rowNum: item.rowNum, rail: item.rail, address: item.wallet, consumedAsVault: false })
    }
    for (const lock of entryExtraLocks(item)) {
      const vk = walletKey(lock.rail, lock.address)
      if (seenKeys.has(vk)) {
        conflicts.push(item.rowNum)
      } else {
        seenKeys.add(vk)
        claimsToMake.push({ rowNum: item.rowNum, rail: lock.rail, address: lock.address, consumedAsVault: true })
      }
    }
  }

  const ownedByUs = (prior: DynamicWalletIndexRecord | null | undefined) => {
    if (!prior || prior.inviteId !== record.inviteId) return false
    if (claimOwner) return prior.claimOwner === claimOwner
    return !prior.claimOwner
  }

  await runBounded(claimsToMake, BLOB_CONCURRENCY, async (target) => {
    const idxRecord: DynamicWalletIndexRecord = {
      version: 1,
      rail: target.rail,
      address: target.address.toLowerCase(),
      inviteId: record.inviteId,
      community: record.community,
      allocation: target.consumedAsVault ? 0 : WL_COLLAB_ALLOCATION,
      addedAtIso: record.submittedAtIso,
      ...(target.consumedAsVault ? { consumedAsVault: true } : {}),
      ...(claimOwner ? { claimOwner } : {}),
      ...(reviewRow ? { reviewRow } : {}),
    }
    const key = walletKey(target.rail, target.address)
    if (shouldUseMemoryStore()) {
      const prior = memoryWallets.get(key)
      if (!prior) {
        memoryWallets.set(key, idxRecord)
        created.push({ rail: target.rail, wallet: target.address, consumedAsVault: target.consumedAsVault })
      } else if (!ownedByUs(prior)) {
        conflicts.push(target.rowNum)
      }
      return
    }
    if (!process.env.BLOB_READ_WRITE_TOKEN) {
      unavailable = true
      return
    }
    for (let attempt = 0; attempt < 3; attempt += 1) {
      try {
        await put(walletPathname(target.rail, target.address), JSON.stringify(idxRecord), {
          access: 'private',
          allowOverwrite: false,
          addRandomSuffix: false,
          contentType: 'application/json; charset=utf-8',
        })
        created.push({ rail: target.rail, wallet: target.address, consumedAsVault: target.consumedAsVault })
        return
      } catch (err) {
        if (isPreconditionOrExistsBlobError(err)) {
          try {
            const path = walletPathname(target.rail, target.address)
            const res = await get(path, { access: 'private', useCache: false })
            const prior = res && res.statusCode === 200 && res.stream
              ? (JSON.parse(await new Response(res.stream).text()) as DynamicWalletIndexRecord)
              : null
            if (
              prior &&
              !ownedByUs(prior) &&
              prior.community === HASHFALL_COMMUNITY &&
              res?.blob.etag &&
              Date.now() - (Date.parse(prior.addedAtIso) || 0) > 90_000 &&
              !(await confirmedIndex(prior))
            ) {
              await put(path, JSON.stringify(idxRecord), {
                access: 'private',
                allowOverwrite: true,
                addRandomSuffix: false,
                contentType: 'application/json; charset=utf-8',
                ifMatch: res.blob.etag.replace(/^W\//i, ''),
              })
              created.push({ rail: target.rail, wallet: target.address, consumedAsVault: target.consumedAsVault })
              return
            }
            if (!ownedByUs(prior)) conflicts.push(target.rowNum)
          } catch {
            conflicts.push(target.rowNum)
          }
          return
        }
        if (attempt === 2) {
          unavailable = true
          console.error('[collab-store] claimCollabWalletsBeforeBurn failed:', err)
        } else {
          await new Promise((r) => setTimeout(r, 150 * (attempt + 1)))
        }
      }
    }
  })

  const uniqConflicts = Array.from(new Set(conflicts)).sort((a, b) => a - b)
  return { created, conflicts: uniqConflicts, unavailable }
}

/** Undo claims this request created when its lock did not go through (keep the winner's wallets). */
export async function releaseCollabWalletClaims(
  claims: CollabWalletClaim[],
  inviteId: string,
  keep: Set<string> = new Set(),
  claimOwner?: string,
): Promise<void> {
  const drop = claims.filter((c) => !keep.has(walletKey(c.rail, c.wallet)))
  if (drop.length === 0) return
  if (shouldUseMemoryStore()) {
    for (const c of drop) {
      const key = walletKey(c.rail, c.wallet)
      const cur = memoryWallets.get(key)
      if (cur?.inviteId === inviteId && (!claimOwner || cur.claimOwner === claimOwner)) {
        memoryWallets.delete(key)
      }
    }
    return
  }
  await runBounded(drop, BLOB_CONCURRENCY, async (c) => {
    const path = walletPathname(c.rail, c.wallet)
    try {
      const res = await get(path, { access: 'private', useCache: false })
      if (!res || res.statusCode !== 200 || !res.stream || !res.blob.etag) return
      const cur = JSON.parse(await new Response(res.stream).text()) as DynamicWalletIndexRecord
      if (cur.inviteId === inviteId && (!claimOwner || cur.claimOwner === claimOwner)) {
        await del(path, { ifMatch: res.blob.etag.replace(/^W\//i, '') })
      }
    } catch (err) {
      if (!isNotFoundBlobError(err)) {
        console.error('[collab-store] releaseCollabWalletClaims failed:', err)
      }
    }
  })
}

export function collabWalletKey(rail: WlRail, wallet: string): string {
  return walletKey(rail, wallet)
}

export async function lookupDynamicCollabWallet(
  kind: 'btc' | 'evm',
  normalizedAddress: string,
  options?: { failClosed?: boolean; includeConsumedVault?: boolean },
): Promise<CollabLookupResult | null> {
  const rail: WlRail = kind === 'btc' ? 'btc' : 'robinhood'
  const key = walletKey(rail, normalizedAddress)

  if (shouldUseMemoryStore()) {
    const rec = memoryWallets.get(key)
    if (!rec) return null
    if(!await confirmedIndex(rec))return null
    if (rec.consumedAsVault && !options?.includeConsumedVault) return null
    return {
      eligible: true,
      rail: rec.rail,
      allocation: rec.allocation,
      updatedAtIso: rec.addedAtIso,
    }
  }
  if (!process.env.BLOB_READ_WRITE_TOKEN) {
    if (options?.failClosed) throw new Error('WL_STORE_UNAVAILABLE')
    return null
  }

  try {
    const res = await get(walletPathname(rail, normalizedAddress), {
      access: 'private',
      useCache: false,
    })
    if (!res || res.statusCode !== 200 || !res.stream) return null
    const text = await new Response(res.stream).text()
    const rec = JSON.parse(text) as DynamicWalletIndexRecord
    if(!await confirmedIndex(rec))return null
    if (rec.consumedAsVault && !options?.includeConsumedVault) return null
    return {
      eligible: true,
      rail: rec.rail,
      allocation: rec.allocation || WL_COLLAB_ALLOCATION,
      updatedAtIso: rec.addedAtIso,
    }
  } catch (err) {
    if (isNotFoundBlobError(err)) return null
    console.error('[collab-store] lookupDynamicCollabWallet failed:', err)
    if (options?.failClosed) throw new Error('WL_STORE_UNAVAILABLE')
    return null
  }
}

export async function listAllCollabDrops(): Promise<{
  records: CollabDropRecord[]
  btcWallets: string[]
  evmWallets: string[]
  btcVaultWallets: string[]
  evmVaultWallets: string[]
  warnings: string[]
}> {
  const warnings: string[] = []
  const records: CollabDropRecord[] = []

  if (shouldUseMemoryStore()) {
    records.push(...memoryDrops.values())
  } else {
    assertBlobConfigured()
    let cursor: string | undefined
    const paths: string[] = []
    let pages = 0
    do {
      const page = await list({
        prefix: COLLAB_DROPS_PREFIX,
        limit: 1000,
        cursor,
      })
      for (const blob of page.blobs) {
        if (blob.pathname.endsWith('.json')) paths.push(blob.pathname)
      }
      cursor = page.hasMore ? page.cursor : undefined
      pages += 1
    } while (cursor && pages < 10)

    await runBounded(paths, BLOB_CONCURRENCY, async (pathname) => {
      try {
        const res = await get(pathname, { access: 'private', useCache: false })
        if (!res || res.statusCode !== 200 || !res.stream) {
          warnings.push('unreadable_drop:'+pathname)
          return
        }
        const text = await new Response(res.stream).text()
        records.push(JSON.parse(text) as CollabDropRecord)
      } catch (err) {
        warnings.push(`read_failed:${pathname}:${err instanceof Error ? err.message : 'err'}`)
      }
    })
  }

  // Project the same private decisions into the organizer export and the signed receipt.
  // The original rows and initial audit are preserved alongside the decision history.
  for (let i = 0; i < records.length; i++) records[i] = applyFundingDecisions(records[i])
  records.sort((a, b) => a.submittedAtIso.localeCompare(b.submittedAtIso))
  // Keep btcWallets / evmWallets strictly mintable addresses ONLY (fixes S0-1: consumed Cold Vaults
  // must NEVER be exported as separate 2-mint allowlist spots). Vaults are exposed separately for sybil scans.
  const btcSet = new Set<string>()
  const evmSet = new Set<string>()
  const btcVaultSet = new Set<string>()
  const evmVaultSet = new Set<string>()
  for (const r of records) {
    for (const c of r.clean) {
      const vault = (c as CollabDropWalletEntry & { vaultWallet?: string }).vaultWallet
      if (c.rail === 'btc') {
        btcSet.add(c.wallet.toLowerCase())
        if (typeof vault === 'string' && vault.trim()) btcVaultSet.add(vault.trim().toLowerCase())
      } else {
        evmSet.add(c.wallet.toLowerCase())
        if (typeof vault === 'string' && vault.trim()) evmVaultSet.add(vault.trim().toLowerCase())
      }
    }
  }

  return {
    records,
    btcWallets: [...btcSet],
    evmWallets: [...evmSet],
    btcVaultWallets: [...btcVaultSet],
    evmVaultWallets: [...evmVaultSet],
    warnings,
  }
}
