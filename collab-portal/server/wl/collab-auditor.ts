import { createHash } from 'node:crypto'
import {
  isNonTaprootBtcAddress,
  validateEvmDestinationAddress,
  type WlRail,
} from './config.js'
import type { CollabInvitePayload } from './collab-invite.js'
import { getStaticCollabBtcSet, lookupCollabWhitelist, lookupKnownWlHandle } from './collab-registry.js'
import {
  listAllCollabDrops,
  lookupDynamicCollabWallet,
  type CollabDropBlockedEntry,
  type CollabDropWalletEntry,
} from './collab-store.js'
import { findIncomingEvmDelegations } from './delegation.js'
import { getXAccountCreatedMs, MIN_X_ACCOUNT_AGE_DAYS } from './x-account-age.js'
import { validateMainnetTaprootAddress } from './verify-btc.js'
import {
  checkRequiredFollows,
  normalizeXHandle,
  REQUIRED_FOLLOW_ACCOUNTS,
  type FollowCheckResult,
  type FollowChecker,
  type FollowPurpose,
} from './x-follow.js'

const DISCORD_EPOCH_MS = 1420070400000n
const DISCORD_BURST_WINDOW_MS = 10 * 60 * 1000
const BTC_CONCURRENCY = 3
const BTC_PACING_MS = 80
const FETCH_TIMEOUT_MS = 5_000
const OVERALL_DEADLINE_MS_SCAN = 46_000
const OVERALL_DEADLINE_MS_LOCK = 38_000
const ESPLORA_COOLDOWN_MS = 15_000
const DYN_WL_CACHE_TTL_MS = 45_000
export const EXCHANGE_TX_THRESHOLD = 500
export const LARGE_FARM_HUB_TX_THRESHOLD = 1500
const MAX_SHARED_ENTITY_CHECKS = 48
const PAGE2_MIN_REMAINING_MS = 15_000
const ANCHOR_MIN_REMAINING_MS = 9_000
// A confirmed inscription counts as activity. It is not proof that the
// distributor controls a recipient. Apply these floors per address, before
// forming links, including shared funders and repeated contacts.
export const MIN_REAL_BTC_TRANSFER_SATS = 2_000
export const MIN_CONSOL_SWEEP_SATS = 5_000
// ETH voucher floor: sent TXs summed across Ethereum, Arbitrum and Base
export const MIN_VOUCH_EVM_TXS = 10
// ...and at least this many on Ethereum mainnet itself (real gas), so 1-cent L2 self-sends can't mint vouchers
export const MIN_VOUCH_ETH_L1_TXS = 1
const BLOB_LOOKUP_CONCURRENCY = 16
const HEX_64_RE = /^[0-9a-f]{64}$/i
const SAFE_EXPLORER_BTC_ADDR_RE = /^(?:bc1[0-9a-z]{38,87}|[13][1-9A-HJ-NP-Za-km-z]{25,34})$/

let cachedDynWlBtc: { fetchedAtMs: number; wallets: string[] } | null = null

async function getCachedDynamicWlBtcWallets(): Promise<string[]> {
  if (
    process.env.WL_USE_MEMORY_STORE !== 'true' &&
    cachedDynWlBtc &&
    Date.now() - cachedDynWlBtc.fetchedAtMs < DYN_WL_CACHE_TTL_MS
  ) {
    return cachedDynWlBtc.wallets
  }
  const dynDrops = await listAllCollabDrops().catch(() => null)
  if (!dynDrops) return cachedDynWlBtc?.wallets ?? []
  const wallets = Array.from(
    new Set([
      ...dynDrops.btcWallets.map((w) => w.toLowerCase()),
      ...dynDrops.btcVaultWallets.map((w) => w.toLowerCase()),
    ]),
  )
  if (process.env.WL_USE_MEMORY_STORE !== 'true') {
    cachedDynWlBtc = { fetchedAtMs: Date.now(), wallets }
  }
  return wallets
}

export const BTC_ESPLORA_BASES = [
  'https://blockstream.info/api',
  'https://mempool.space/api',
]

export const EVM_MAINNET_RPCS: Array<{ name: string; url: string }> = [
  { name: 'ETH', url: 'https://ethereum-rpc.publicnode.com' },
  { name: 'ARB', url: 'https://arbitrum-one-rpc.publicnode.com' },
  { name: 'BASE', url: 'https://base-rpc.publicnode.com' },
]

// Separate case-insensitive Bech32/EVM regex from case-sensitive Base58 legacy BTC regex (fixes S1-5)
const BECH32_OR_EVM_RE = /\b(?:bc1p[0-9a-z]{58}|bc1q[0-9a-z]{38,58}|0x[0-9a-f]{40})\b/gi
const BASE58_LEGACY_BTC_RE = /\b([13][1-9A-HJ-NP-Za-km-z]{25,34})\b/g
// Any non-handle character before @ counts as a boundary ("x:@alice", "(@alice)"); emails are stripped first
const X_HANDLE_RE = /(?:^|[^A-Za-z0-9_.@])@([A-Za-z0-9_]{1,15})(?![A-Za-z0-9_])/
const X_URL_HANDLE_RE =
  /https?:\/\/(?:www\.|mobile\.)?(?:x\.com|twitter\.com)\/([A-Za-z0-9_]{1,15})(?=[/?#\s,;|"')]|$)/i
const URL_STRIP_RE = /https?:\/\/\S+/gi
const DISCORD_ID_RE = /(?:^|[\s,|;"'])([1-9][0-9]{16,19})(?=$|[\s,|;"'])/
// Bounded quantifiers + MAX_LINE_CHARS keep this linear (the unbounded version stalled 3.6s on one long line)
const EMAIL_RE = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}/g
const MAX_LINE_CHARS = 1_000
const ZERO_WIDTH_RE = /[\u200B-\u200D\u2060\uFEFF\u00AD]/g

const REASON_PRIORITY: Record<string, number> = {
  DIRECT_TRANSFER: 1,
  CO_SPEND_SYBIL: 2,
  CROSS_COLLAB_SYBIL: 3,
  DELEGATED_VAULT_SYBIL: 4,
  SHARED_FUNDER: 5,
  SHARED_CONSOLIDATION: 6,
  SHARED_PRIVATE_RELAY: 7,
  DELEGATED_VAULT_ALREADY_USED: 8,
  CONTRACT_ADDRESS_BLOCKED: 9,
  EMPTY_WALLET_0TX: 10,
  VOUCH_REJECTED: 9.9,
  SINGLE_SENDER_DUST: 10.4,
  LOW_ACTIVITY_WALLET: 10.5,
  NOT_FOLLOWING: 11,
  X_ACCOUNT_TOO_NEW: 11.5,
  HANDLE_NOT_FOUND: 12,
  DISCORD_BURST: 13,
}

interface ParsedRow {
  rowNum: number
  raw: string
  label: string
  xHandle: string | null
  discordId: string | null
  discordCreatedMs: number | null
  tokens: string[]
}

interface ValidatedRow extends ParsedRow {
  chain: 'BTC' | 'EVM'
  rail: WlRail
  wallet: string
  txCount: number | null
  followStatus: 'ok' | 'pending' | 'no_handle'
  vaultWallet: string | null
  delegationMethod: string | null
  vouchWallet: string | null
  blockedReasons: Array<{ code: string; detail: string; txLink: string | null; fundingSource?: string }>
}

interface EsploraAddrStats {
  chain_stats?: {
    tx_count?: number
    funded_txo_sum?: number
    spent_txo_sum?: number
    spent_txo_count?: number
  }
}

export interface EsploraTx {
  txid: string
  status?: { confirmed?: boolean; block_height?: number; block_time?: number }
  vin?: Array<{ prevout?: { scriptpubkey_address?: string } }>
  vout?: Array<{ scriptpubkey_address?: string; value?: number }>
}

export interface CollabAuditOutput {
  submittedRows: number
  clean: CollabDropWalletEntry[]
  blocked: CollabDropBlockedEntry[]
  duplicates: CollabDropBlockedEntry[]
  alreadyWhitelisted: CollabDropBlockedEntry[]
  followCheck: CollabFollowCheckSummary
}

export interface CollabFollowCheckSummary {
  rule: 'v1'
  required: string[]
  status: 'checked' | 'pending' | 'no_handles'
  reason: string | null
  checkedAtIso: string | null
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/**
 * Only lowercase Bech32/Bech32m (bc1...) addresses.
 * Legacy Base58Check (1.../3...) addresses are case-sensitive (fixes S0-1).
 */
export function normalizeBtcExplorerAddress(addr: string): string {
  const trimmed = addr.trim()
  return trimmed.toLowerCase().startsWith('bc1') ? trimmed.toLowerCase() : trimmed
}

function extractWalletTokens(line: string): string[] {
  const found: string[] = []
  const seen = new Set<string>()

  BECH32_OR_EVM_RE.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = BECH32_OR_EVM_RE.exec(line)) !== null) {
    const tok = m[0]
    const key = tok.toLowerCase()
    if (!seen.has(key)) {
      seen.add(key)
      found.push(tok)
    }
  }
  BECH32_OR_EVM_RE.lastIndex = 0

  // Strip URLs before scanning Base58 legacy tokens so URL slugs never false-match
  const noUrls = line.replace(URL_STRIP_RE, ' ')
  BASE58_LEGACY_BTC_RE.lastIndex = 0
  while ((m = BASE58_LEGACY_BTC_RE.exec(noUrls)) !== null) {
    const tok = m[1]
    // Guard: real Base58 BTC addresses contain digits AND mixed case letters
    if (/[0-9]/.test(tok) && /[a-z]/.test(tok) && /[A-Z]/.test(tok)) {
      if (!seen.has(tok)) {
        seen.add(tok)
        found.push(tok)
      }
    }
  }
  BASE58_LEGACY_BTC_RE.lastIndex = 0
  return found
}

function decodeDiscordSnowflakeMs(id: string): number | null {
  if (!/^[1-9][0-9]{16,19}$/.test(id)) return null
  try {
    const ms = Number((BigInt(id) >> 22n) + DISCORD_EPOCH_MS)
    if (!Number.isFinite(ms) || ms < 1420070400000 || ms > Date.now() + 86_400_000) {
      return null
    }
    return ms
  } catch {
    return null
  }
}

function isHeaderOnlyLine(line: string): boolean {
  if (extractWalletTokens(line).length > 0) return false
  const lower = line.toLowerCase()
  return (
    /^(?:wallet|address|btc|evm|twitter|x handle|discord|winner|name|#|no\.?)\b/.test(lower) ||
    lower.includes('taproot') ||
    lower.includes('wallet address')
  )
}

function sanitizeSafeLabel(rawLine: string, xHandle: string | null, rowNum: number): string {
  if (xHandle) return xHandle
  const stripped = rawLine
    .replace(URL_STRIP_RE, ' ')
    .replace(BECH32_OR_EVM_RE, ' ')
    .replace(BASE58_LEGACY_BTC_RE, ' ')
    .replace(EMAIL_RE, ' ')
    .replace(/\b[1-9][0-9]{16,19}\b/g, ' ')
    .replace(/["'\t,|;]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
  BECH32_OR_EVM_RE.lastIndex = 0
  BASE58_LEGACY_BTC_RE.lastIndex = 0
  if (!stripped || stripped.length > 32) return `Row #${rowNum}`
  return stripped
}

function parseRawRows(rawText: string, maxSpots: number): ParsedRow[] {
  const lines = rawText.split(/\r?\n/)
  const out: ParsedRow[] = []
  let rowNum = 0

  for (const rawLine of lines) {
    // NFKC folds full-width @ and letters; zero-width characters could hide a handle from the follow check
    const trimmed = rawLine
      .slice(0, MAX_LINE_CHARS * 2)
      .normalize('NFKC')
      .replace(ZERO_WIDTH_RE, '')
      .trim()
      .slice(0, MAX_LINE_CHARS)
    if (!trimmed) continue
    // "#1 @alice bc1p..." is a numbered winner, not a comment: only skip comment lines with no wallet
    if ((trimmed.startsWith('#') || trimmed.startsWith('//')) && extractWalletTokens(trimmed).length === 0) continue
    if (out.length === 0 && isHeaderOnlyLine(trimmed)) continue

    rowNum += 1
    // Reject submissions over maxSpots BEFORE burning the 1-time link (fixes S1-2 & S0-3)
    if (rowNum > maxSpots) {
      throw new Error('OVER_SPOT_CAP')
    }

    const tokens = extractWalletTokens(trimmed)
    const noUrls = trimmed.replace(URL_STRIP_RE, ' ')

    let xHandle: string | null = null
    const hm = X_HANDLE_RE.exec(noUrls.replace(EMAIL_RE, ' '))
    if (hm) {
      xHandle = `@${hm[1].toLowerCase()}`
    } else {
      const um = X_URL_HANDLE_RE.exec(trimmed)
      if (um && !['i', 'home', 'search', 'intent', 'share'].includes(um[1].toLowerCase())) {
        xHandle = `@${um[1].toLowerCase()}`
      }
    }

    // Match Discord snowflakes only outside URLs (prevents X status ID false positives — S1-5)
    const dm = DISCORD_ID_RE.exec(noUrls)
    const discordId = dm ? dm[1] : null
    const discordCreatedMs = discordId ? decodeDiscordSnowflakeMs(discordId) : null

    out.push({
      rowNum,
      raw: trimmed,
      label: sanitizeSafeLabel(trimmed, xHandle, rowNum),
      xHandle,
      discordId,
      discordCreatedMs,
      tokens,
    })
  }

  return out
}

export async function fetchJsonWithTimeout<T>(
  fetchImpl: typeof fetch,
  url: string,
  deadlineMs: number,
  init?: RequestInit,
): Promise<T> {
  const remaining = deadlineMs - Date.now()
  if (remaining < 1500) {
    throw new Error('AUDIT_UPSTREAM_UNAVAILABLE')
  }
  const timeout = Math.min(FETCH_TIMEOUT_MS, remaining - 500)
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(), timeout)
  try {
    const res = await fetchImpl(url, {
      ...init,
      signal: ctrl.signal,
      headers: {
        'User-Agent': 'Collab-Scanner/1.0',
        ...(init?.headers ?? {}),
      },
    })
    if (!res.ok) {
      throw new Error(`HTTP_${res.status}`)
    }
    return (await res.json()) as T
  } finally {
    clearTimeout(timer)
  }
}

async function runPool<T>(
  items: T[],
  concurrency: number,
  pacingMs: number,
  deadlineMs: number,
  fn: (item: T) => Promise<void>,
): Promise<void> {
  let idx = 0
  let aborted = false
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (!aborted && idx < items.length) {
      if (Date.now() > deadlineMs) {
        aborted = true
        throw new Error('AUDIT_UPSTREAM_UNAVAILABLE')
      }
      const current = items[idx]
      idx += 1
      try {
        await fn(current)
      } catch (err) {
        aborted = true
        throw err
      }
      if (!aborted && pacingMs > 0 && idx < items.length) {
        await sleep(pacingMs)
      }
    }
  })
  await Promise.all(workers)
}

export async function checkEvmMainnetActivity(
  fetchImpl: typeof fetch,
  address: string,
  deadlineMs: number,
  networks = EVM_MAINNET_RPCS,
) {
  const counts = new Map<string,number>()
  let successCount = 0
  let failedCount = 0
  let totalTxs = 0
  let isContract = false

  await Promise.all(
    networks.map(async (rpc) => {
      try {
        // Batched JSON-RPC halves HTTP round-trips (fixes S0-3)
        const batchPayload = [
          { jsonrpc: '2.0', id: 1, method: 'eth_getTransactionCount', params: [address, 'latest'] },
          { jsonrpc: '2.0', id: 2, method: 'eth_getCode', params: [address, 'latest'] },
        ]
        const resArr = await fetchJsonWithTimeout<
          Array<{ id?: number; result?: string; error?: unknown }>
        >(fetchImpl, rpc.url, deadlineMs, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(batchPayload),
        })
        if (!Array.isArray(resArr)) {
          failedCount += 1
          return
        }
        const nonceItem = resArr.find((r) => r.id === 1)
        const codeItem = resArr.find((r) => r.id === 2)
        if (
          !nonceItem ||
          nonceItem.error ||
          typeof nonceItem.result !== 'string' ||
          !/^0x[0-9a-f]+$/i.test(nonceItem.result) ||
          !codeItem ||
          codeItem.error ||
          typeof codeItem.result !== 'string' || !/^0x[0-9a-f]*$/i.test(codeItem.result)
        ) {
          failedCount += 1
          return
        }

        const n = Number.parseInt(nonceItem.result, 16)
        if (!Number.isFinite(n) || n < 0) {
          failedCount += 1
          return
        }
        totalTxs += n
        counts.set(rpc.name,n)
        successCount += 1

        const codeLower = codeItem.result.toLowerCase()
        // Allow EIP-7702 delegated smart EOAs (23-byte 0xef0100 + 20-byte delegate)
        const isEip7702Eoa = /^0xef0100[0-9a-f]{40}$/.test(codeLower)
        if (codeLower !== '0x' && codeLower !== '0x0' && !isEip7702Eoa) {
          isContract = true
        }
      } catch {
        failedCount += 1
      }
    }),
  )

  // Fail closed on partial RPC outage unless address is already confirmed as a smart contract (fixes S1-1)
  if (successCount === 0 || (failedCount > 0 && !isContract)) {
    throw new Error('AUDIT_UPSTREAM_UNAVAILABLE')
  }
  return { totalTxs, isContract, counts }
}

export async function auditCollabSubmission(input: {
  rawText: string
  invite: CollabInvitePayload
  fetchImpl?: typeof fetch
  followChecker?: FollowChecker
  xAccountAge?: typeof getXAccountCreatedMs
  purpose?: FollowPurpose
}): Promise<CollabAuditOutput> {
  const fetchImpl = input.fetchImpl ?? fetch
  const strictActivity = input.invite.activityRule === 'v2'
  const deadlineMs =
    Date.now() + (input.purpose === 'scan' ? OVERALL_DEADLINE_MS_SCAN : OVERALL_DEADLINE_MS_LOCK)
  const parsed = parseRawRows(input.rawText, input.invite.maxSpots)
  if (parsed.length === 0) {
    throw new Error('WALLETS_REQUIRED')
  }

  // Guard S2-3: if user accidentally pasted usernames/text with ZERO wallets on every row, return 400 before burning link
  const anyWalletToken = parsed.some((r) => r.tokens.length > 0)
  if (!anyWalletToken) {
    throw new Error('WALLETS_REQUIRED')
  }

  // Health-aware round-robin across Esplora providers: puts a 429'd/stalled host into 15s cooldown
  // so healthy traffic never keeps slamming a degraded upstream (fixes S1-2)
  let nextEsploraIdx = 0
  const esploraCooldownUntil = BTC_ESPLORA_BASES.map(() => 0)
  async function fetchEsploraJson<T>(path: string): Promise<T> {
    let lastErr: unknown = null
    for (let attempt = 0; attempt < 3; attempt += 1) {
      if (attempt > 0) {
        if (deadlineMs - Date.now() < 2_500) break
        await sleep(attempt === 1 ? 650 : 1_400)
      }
      const now = Date.now()
      const healthy: number[] = []
      const cooled: number[] = []
      for (let i = 0; i < BTC_ESPLORA_BASES.length; i += 1) {
        const idx = (nextEsploraIdx + i) % BTC_ESPLORA_BASES.length
        if (esploraCooldownUntil[idx] <= now) healthy.push(idx)
        else cooled.push(idx)
      }
      nextEsploraIdx = (nextEsploraIdx + 1) % BTC_ESPLORA_BASES.length
      const order = healthy.length > 0 ? [...healthy, ...cooled] : cooled
      for (const idx of order) {
        try {
          return await fetchJsonWithTimeout<T>(
            fetchImpl,
            `${BTC_ESPLORA_BASES[idx]}${path}`,
            deadlineMs,
          )
        } catch (err) {
          lastErr = err
          esploraCooldownUntil[idx] = Date.now() + ESPLORA_COOLDOWN_MS
        }
      }
    }
    throw lastErr ?? new Error('AUDIT_UPSTREAM_UNAVAILABLE')
  }

  const blocked: CollabDropBlockedEntry[] = []
  const duplicates: CollabDropBlockedEntry[] = []
  const alreadyWhitelisted: CollabDropBlockedEntry[] = []
  const preValidated: Array<
    ParsedRow & { chain: 'BTC' | 'EVM'; rail: WlRail; wallet: string; vouchWallet: string | null }
  > = []
  // ETH voucher (v2 + BTC-only links): a row may carry "bc1p..., 0x..." where the 0x is an active EVM
  // wallet that proves the person behind a fresh Bitcoin wallet. Never a WL wallet itself.
  const vouchAllowed = strictActivity && input.invite.rail === 'btc'
  const seenVouches = new Map<string, number>()

  const seenWallets = new Map<string, number>()
  const seenHandles = new Map<string, number>()
  const seenDiscords = new Map<string, number>()

  // Phase 1a: Format, crypto validation, rail enforcement, intra-batch dedup
  for (const row of parsed) {
    if (row.tokens.length === 0) {
      blocked.push({
        rowNum: row.rowNum,
        label: row.label,
        wallet: null,
        code: 'NO_WALLET_FOUND',
        detail: 'No valid bc1p... Taproot or 0x... EVM wallet found on this row.',
        txLink: null,
      })
      continue
    }
    let vouchWallet: string | null = null
    let rowTokens = row.tokens
    if (vouchAllowed && row.tokens.length === 2) {
      const btcTok = row.tokens.filter((t) => t.toLowerCase().startsWith('bc1p'))
      const evmTok = row.tokens.filter((t) => /^0x/i.test(t))
      if (btcTok.length === 1 && evmTok.length === 1) {
        // A malformed backup or a row without a handle just drops the backup: the bc1p is audited alone
        try {
          vouchWallet = row.xHandle ? validateEvmDestinationAddress(evmTok[0]) : null
        } catch {
          vouchWallet = null
        }
        rowTokens = btcTok
      }
    }
    if (vouchWallet) {
      {
        const vk = vouchWallet.toLowerCase()
        if (seenVouches.has(vk)) {
          blocked.push({
            rowNum: row.rowNum,
            label: row.label,
            wallet: rowTokens[0],
            code: 'VOUCH_REJECTED',
            detail: `Same backup 0x wallet as Row #${seenVouches.get(vk)}. One backup wallet per person.`,
            txLink: null,
          })
          continue
        }
        seenVouches.set(vk, row.rowNum)
      }
    }
    if (rowTokens.length > 1) {
      blocked.push({
        rowNum: row.rowNum,
        label: row.label,
        wallet: row.tokens[0],
        code: 'MULTIPLE_WALLETS_IN_ROW',
        detail: `Found ${row.tokens.length} wallets on one row. Only 1 wallet per winner allowed.`,
        txLink: null,
      })
      continue
    }

    const token = rowTokens[0]
    let chain: 'BTC' | 'EVM'
    let rail: WlRail
    let normalizedWallet: string

    if (token.toLowerCase().startsWith('bc1p')) {
      try {
        normalizedWallet = validateMainnetTaprootAddress(token).address
        chain = 'BTC'
        rail = 'btc'
      } catch (err) {
        blocked.push({
          rowNum: row.rowNum,
          label: row.label,
          wallet: token,
          code: err instanceof Error ? err.message : 'INVALID_TAPROOT_ADDRESS',
          detail: 'Invalid Bitcoin Taproot address (failed BIP-350 checksum, curve check, or blocklist).',
          txLink: null,
        })
        continue
      }
    } else if (token.startsWith('0x') || token.startsWith('0X')) {
      try {
        normalizedWallet = validateEvmDestinationAddress(token)
        chain = 'EVM'
        rail = 'robinhood'
      } catch (err) {
        blocked.push({
          rowNum: row.rowNum,
          label: row.label,
          wallet: token,
          code: err instanceof Error ? err.message : 'INVALID_EVM_ADDRESS',
          detail: 'Invalid or disallowed EVM address (failed EIP-55 checksum or burn/contract blocklist).',
          txLink: null,
        })
        continue
      }
    } else if (isNonTaprootBtcAddress(token)) {
      blocked.push({
        rowNum: row.rowNum,
        label: row.label,
        wallet: token,
        code: 'NON_TAPROOT_BTC',
        detail: 'Legacy / SegWit Bitcoin address rejected. Ordinals require a bc1p... Taproot wallet.',
        txLink: null,
      })
      continue
    } else {
      blocked.push({
        rowNum: row.rowNum,
        label: row.label,
        wallet: token,
        code: 'INVALID_WALLET',
        detail: 'Unsupported wallet format.',
        txLink: null,
      })
      continue
    }

    if (input.invite.rail !== 'any' && rail !== input.invite.rail) {
      blocked.push({
        rowNum: row.rowNum,
        label: row.label,
        wallet: normalizedWallet,
        code: 'RAIL_NOT_ALLOWED_FOR_INVITE',
        detail: `This invite only accepts ${input.invite.rail.toUpperCase()} wallets.`,
        txLink: null,
      })
      continue
    }

    const walletLower = normalizedWallet.toLowerCase()
    if (seenWallets.has(walletLower)) {
      duplicates.push({
        rowNum: row.rowNum,
        label: row.label,
        wallet: normalizedWallet,
        code: 'DUPLICATE_WALLET',
        detail: `Duplicate of Row #${seenWallets.get(walletLower)}. Max 1 slot per wallet.`,
        txLink: null,
      })
      continue
    }
    if (row.xHandle && seenHandles.has(row.xHandle)) {
      duplicates.push({
        rowNum: row.rowNum,
        label: row.label,
        wallet: normalizedWallet,
        code: 'DUPLICATE_X_HANDLE',
        detail: `Duplicate X handle ${row.xHandle} (already on Row #${seenHandles.get(row.xHandle)}).`,
        txLink: null,
      })
      continue
    }
    if (row.discordId && seenDiscords.has(row.discordId)) {
      duplicates.push({
        rowNum: row.rowNum,
        label: row.label,
        wallet: normalizedWallet,
        code: 'DUPLICATE_DISCORD_ID',
        detail: `Duplicate Discord ID ${row.discordId} (already on Row #${seenDiscords.get(row.discordId)}).`,
        txLink: null,
      })
      continue
    }

    seenWallets.set(walletLower, row.rowNum)
    if (row.xHandle) seenHandles.set(row.xHandle, row.rowNum)
    if (row.discordId) seenDiscords.set(row.discordId, row.rowNum)

    preValidated.push({
      ...row,
      chain,
      rail,
      wallet: normalizedWallet,
      vouchWallet,
    })
  }

  // Phase 1b: Parallel fail-closed cross-collab live WL check + known/Hashfall X-handle dedupe (fixes S0-3 & S1-6)
  const existingFlags = new Map<number, string>()
  const liveHandleIndex = new Map<string, string>()
  const liveDropsForHandles = await listAllCollabDrops().catch(() => null)
  if (liveDropsForHandles) {
    for (const rec of liveDropsForHandles.records) {
      if (rec.inviteId === input.invite.id) continue
      for (const c of rec.clean) {
        const norm = (c.xHandle || '').trim().replace(/^@+/, '').toLowerCase()
        if (norm && !liveHandleIndex.has(norm)) {
          liveHandleIndex.set(norm, rec.community || 'Allowlist')
        }
      }
    }
  }
  await runPool(preValidated, BLOB_LOOKUP_CONCURRENCY, 0, deadlineMs, async (row) => {
    if (row.xHandle) {
      const bare = row.xHandle.replace(/^@+/, '').toLowerCase()
      const knownHandleHit = lookupKnownWlHandle(bare)
      if (knownHandleHit.eligible) {
        existingFlags.set(
          row.rowNum,
          `@${bare} already has an allowlist spot locked (${knownHandleHit.entry?.source ?? 'prior WL'}). Max 1 spot per person.`,
        )
        return
      }
      const liveHandleSource = liveHandleIndex.get(bare)
      if (liveHandleSource) {
        existingFlags.set(
          row.rowNum,
          `@${bare} already has an allowlist spot locked (${liveHandleSource}). Max 1 spot per person.`,
        )
        return
      }
    }
    const kind = row.chain === 'BTC' ? 'btc' : 'evm'
    const staticHit = lookupCollabWhitelist(kind, row.wallet)
    if (staticHit.eligible) {
      existingFlags.set(
        row.rowNum,
        'Already live on the project allowlist (max 1 slot per wallet across collabs).',
      )
      return
    }
    const dynamicHit = await lookupDynamicCollabWallet(kind, row.wallet, {
      failClosed: true,
      includeConsumedVault: true,
    })
    if (dynamicHit?.eligible) {
      existingFlags.set(
        row.rowNum,
        'Already live on the project allowlist (max 1 slot per wallet across collabs).',
      )
    }
  })

  const candidates: ValidatedRow[] = []
  for (const row of preValidated) {
    const existingDetail = existingFlags.get(row.rowNum)
    if (existingDetail) {
      alreadyWhitelisted.push({
        rowNum: row.rowNum,
        label: row.label,
        wallet: row.wallet,
        code: 'ALREADY_WHITELISTED',
        detail: existingDetail,
        txLink: null,
      })
      continue
    }
    candidates.push({
      ...row,
      txCount: null,
      followStatus: row.xHandle ? 'pending' : 'no_handle',
      vaultWallet: null,
      delegationMethod: null,
      blockedReasons: [],
    })
  }

  // Start the X follow check now so it runs alongside the on-chain phases (awaited in Phase 4b).
  // Only rows still in play are checked: already-whitelisted rows never spend follow credits.
  const followHandles = [
    ...new Set(
      candidates
        .map((r) => normalizeXHandle(r.xHandle))
        .filter((h): h is string => Boolean(h)),
    ),
  ]
  const followCtx = { inviteId: input.invite.id, maxSpots: input.invite.maxSpots }
  const followPromise: Promise<FollowCheckResult | null> =
    followHandles.length === 0
      ? Promise.resolve(null)
      : (input.followChecker
          ? input.followChecker(followHandles, input.purpose ?? 'lock', followCtx)
          : checkRequiredFollows(followHandles, input.purpose ?? 'lock', { deadlineMs, ...followCtx })
        ).catch(() => null)
  const agePromise: Promise<Map<string, number>> =
    strictActivity && followHandles.length > 0
      ? (input.xAccountAge ?? getXAccountCreatedMs)(followHandles, { fetchImpl, deadlineMs }).catch(
          () => new Map<string, number>(),
        )
      : Promise.resolve(new Map<string, number>())

  // Phase 2: Discord snowflake creation-burst check
  const withDiscord = candidates
    .filter((c) => c.discordCreatedMs !== null)
    .sort((a, b) => (a.discordCreatedMs ?? 0) - (b.discordCreatedMs ?? 0))
  for (let i = 0; i < withDiscord.length; i += 1) {
    const a = withDiscord[i]
    for (let j = i + 1; j < withDiscord.length; j += 1) {
      const b = withDiscord[j]
      const diff = Math.abs((b.discordCreatedMs ?? 0) - (a.discordCreatedMs ?? 0))
      if (diff <= DISCORD_BURST_WINDOW_MS) {
        const mins = Math.max(1, Math.round(diff / 60_000))
        a.blockedReasons.push({
          code: 'DISCORD_BURST',
          detail: `Discord account created within ~${mins} min of Row #${b.rowNum} (${b.label}).`,
          txLink: null,
        })
        b.blockedReasons.push({
          code: 'DISCORD_BURST',
          detail: `Discord account created within ~${mins} min of Row #${a.rowNum} (${a.label}).`,
          txLink: null,
        })
      } else {
        break
      }
    }
  }

  // Phase 3: Live Bitcoin On-Chain Activity & Sybil Graph Scan (v2)
  // Keep already-whitelisted BTC rows from this submission as graph anchors so clone wallets
  // linked to an already-loaded wallet on the same sheet can never slip past.
  const btcCandidates = candidates.filter((c) => c.chain === 'BTC')
  const btcByWallet = new Map<string, ValidatedRow>()
  for (const c of btcCandidates) btcByWallet.set(c.wallet, c)

  const sheetBtcMeta = new Map<string, { rowNum: number; label: string; isCandidate: boolean }>()
  for (const row of preValidated) {
    if (row.chain !== 'BTC') continue
    sheetBtcMeta.set(row.wallet, {
      rowNum: row.rowNum,
      label: row.label,
      isCandidate: btcByWallet.has(row.wallet),
    })
  }
  const alreadyWlBtcAnchors = preValidated.filter(
    (row) => row.chain === 'BTC' && existingFlags.has(row.rowNum),
  )

  const btcFunderMap = new Map<string, Array<{ wallet: string; txid: string; maxSats: number }>>()
  const btcConsolidationMap = new Map<string, Array<{ wallet: string; txid: string; maxSats: number }>>()
  const seenTxByWallet = new Map<string, Set<string>>()
  const page1LastConfirmedTx = new Map<string, string>()
  const reviewFacts = new Map<string, NonNullable<CollabDropBlockedEntry['fundingEvidence']>>()
  const crossWlTouchMap = new Map<string, Map<string, Set<string>>>()

  if (btcCandidates.length > 0) {
    // Merge static collab-wl.json BTC set + memoized live dynamic collab/Hashfall BTC set
    const existingWlBtcSet = new Set<string>(getStaticCollabBtcSet())
    const dynBtcWallets = await getCachedDynamicWlBtcWallets()
    for (const w of dynBtcWallets) existingWlBtcSet.add(w)

    const recordExternalHit = (
      map: Map<string, Array<{ wallet: string; txid: string; maxSats: number }>>,
      extAddr: string,
      wallet: string,
      txid: string,
      sats: number,
    ) => {
      if (!SAFE_EXPLORER_BTC_ADDR_RE.test(extAddr)) return
      const arr = map.get(extAddr) ?? []
      const existing = arr.find((e) => e.wallet === wallet)
      if (!existing) {
        arr.push({ wallet, txid, maxSats: sats })
        map.set(extAddr, arr)
      } else if (sats > existing.maxSats) {
        existing.maxSats = sats
        existing.txid = txid
      }
    }

    const recordCrossWlTouch = (candidateWallet: string, wlPeer: string, txid: string) => {
      let byPeer = crossWlTouchMap.get(candidateWallet)
      if (!byPeer) {
        byPeer = new Map()
        crossWlTouchMap.set(candidateWallet, byPeer)
      }
      let txsSet = byPeer.get(wlPeer)
      if (!txsSet) {
        txsSet = new Set()
        byPeer.set(wlPeer, txsSet)
      }
      txsSet.add(txid)
    }

    const analyzeBtcTx = (
      ownerWallet: string,
      ownerMeta: { rowNum: number; label: string; isCandidate: boolean },
      tx: EsploraTx,
    ) => {
      if (!tx.status?.confirmed || !tx.txid || !HEX_64_RE.test(tx.txid)) return
      let seen = seenTxByWallet.get(ownerWallet)
      if (!seen) {
        seen = new Set()
        seenTxByWallet.set(ownerWallet, seen)
      }
      if (seen.has(tx.txid)) return
      seen.add(tx.txid)

      const txid = tx.txid
      const txLink = `https://mempool.space/tx/${txid}`
      const ownerCandidate = btcByWallet.get(ownerWallet)

      // Preserve Base58Check case for 1.../3..., lowercase only bc1... (fixes S0-1)
      const inputs = new Set<string>()
      for (const vin of tx.vin ?? []) {
        const rawAddr = vin.prevout?.scriptpubkey_address
        if (!rawAddr) continue
        const norm = normalizeBtcExplorerAddress(rawAddr)
        if (SAFE_EXPLORER_BTC_ADDR_RE.test(norm)) inputs.add(norm)
      }
      const outputs = new Set<string>()
      const outputSats = new Map<string, number>()
      for (const vout of tx.vout ?? []) {
        const rawAddr = vout.scriptpubkey_address
        if (!rawAddr) continue
        const norm = normalizeBtcExplorerAddress(rawAddr)
        if (!SAFE_EXPLORER_BTC_ADDR_RE.test(norm)) continue
        outputs.add(norm)
        const val = vout.value
        if (typeof val !== 'number' || !Number.isSafeInteger(val) || val < 0) throw new Error('AUDIT_UPSTREAM_UNAVAILABLE')
        outputSats.set(norm, (outputSats.get(norm) ?? 0) + val)
      }
      const vinLen = (tx.vin ?? []).length
      const voutLen = (tx.vout ?? []).length
      const ownerInInputs = inputs.has(ownerWallet)
      const ownerInOutputs = outputs.has(ownerWallet)
      const ownerOutSats = outputSats.get(ownerWallet) ?? 0
      // Private review evidence only. Store the amounts from the original audit,
      // grouped by the actual counterparty within this receipt. No extra RPCs.
      if (ownerCandidate && voutLen <= 100 && vinLen <= 20) {
        const facts = reviewFacts.get(ownerWallet) ?? []
        const at = tx.status.block_time && Number.isSafeInteger(tx.status.block_time) &&
          tx.status.block_time <= Date.now() / 1000 ? tx.status.block_time : null
        if (ownerInInputs) {
          for (const [peer, sats] of outputSats) {
            if (peer !== ownerWallet && !inputs.has(peer) && sats > MIN_REAL_BTC_TRANSFER_SATS)
              facts.push({ group: peer, txid, at, sats, outputs: voutLen, direction: 'sent' })
          }
        } else if (ownerOutSats > MIN_REAL_BTC_TRANSFER_SATS) {
          for (const peer of inputs)
            facts.push({ group: peer, txid, at, sats: ownerOutSats, outputs: voutLen, direction: 'received' })
        }
        reviewFacts.set(ownerWallet, facts)
      }

      // Symmetric co-spend detection across ALL submitted BTC rows (candidates + already-WL anchors)
      if (ownerInInputs && inputs.size <= 40 && vinLen <= 60 && voutLen <= 100) {
        const coPeers = [...inputs].filter((a) => a !== ownerWallet && sheetBtcMeta.has(a))
        for (const peer of coPeers) {
          const peerMeta = sheetBtcMeta.get(peer)!
          if (ownerCandidate) {
            ownerCandidate.blockedReasons.push({
              code: 'CO_SPEND_SYBIL',
              detail: `Co-spent Bitcoin inputs with Row #${peerMeta.rowNum} (${peerMeta.label}) in TX ${txid.slice(0, 10)}.`,
              txLink,
            })
          }
          const peerCandidate = btcByWallet.get(peer)
          if (peerCandidate) {
            peerCandidate.blockedReasons.push({
              code: 'CO_SPEND_SYBIL',
              detail: `Co-spent Bitcoin inputs with Row #${ownerMeta.rowNum} (${ownerMeta.label}) in TX ${txid.slice(0, 10)}.`,
              txLink,
            })
          }
        }
      }

      // Bidirectional direct transfer between submitted BTC rows (including already-WL anchors)
      if (vinLen <= 40 && voutLen <= 50) {
        if (ownerInInputs) {
          const outPeers = [...outputs].filter((a) => !inputs.has(a) && sheetBtcMeta.has(a) &&
            (outputSats.get(a) ?? 0) > MIN_REAL_BTC_TRANSFER_SATS)
          for (const peer of outPeers) {
            const peerMeta = sheetBtcMeta.get(peer)!
            if (ownerCandidate) {
              ownerCandidate.blockedReasons.push({
                code: 'DIRECT_TRANSFER',
                detail: `Sent BTC directly to Row #${peerMeta.rowNum} (${peerMeta.label}) in TX ${txid.slice(0, 10)}.`,
                txLink,
              })
            }
            const peerCandidate = btcByWallet.get(peer)
            if (peerCandidate) {
              peerCandidate.blockedReasons.push({
                code: 'DIRECT_TRANSFER',
                detail: `Received BTC directly from Row #${ownerMeta.rowNum} (${ownerMeta.label}) in TX ${txid.slice(0, 10)}.`,
                txLink,
              })
            }
          }
        }
        if (!ownerInInputs && ownerOutSats > MIN_REAL_BTC_TRANSFER_SATS) {
          const inPeers = [...inputs].filter((a) => a !== ownerWallet && sheetBtcMeta.has(a))
          for (const peer of inPeers) {
            const peerMeta = sheetBtcMeta.get(peer)!
            if (ownerCandidate) {
              ownerCandidate.blockedReasons.push({
                code: 'DIRECT_TRANSFER',
                detail: `Received BTC directly from Row #${peerMeta.rowNum} (${peerMeta.label}) in TX ${txid.slice(0, 10)}.`,
                txLink,
              })
            }
            const peerCandidate = btcByWallet.get(peer)
            if (peerCandidate) {
              peerCandidate.blockedReasons.push({
                code: 'DIRECT_TRANSFER',
                detail: `Sent BTC directly to Row #${ownerMeta.rowNum} (${ownerMeta.label}) in TX ${txid.slice(0, 10)}.`,
                txLink,
              })
            }
          }
        }
      }

      // Cross-collab allowlist sybil shield (candidate wallets only):
      // 1) Pure 1-unique-sender direct BTC transfer >2,000 sats (excludes 546-sat prize/inscriptions & PSBTs)
      // 2) Pure 1-TX co-spend sweep (neither signer in outputs -> impossible for marketplace PSBT)
      // 3) Repeat non-PSBT link across 2+ distinct TXs with the same already-allowlisted wallet
      if (ownerCandidate && vinLen <= 40 && voutLen <= 40) {
        if (inputs.size === 1 && voutLen <= 20) {
          if (ownerInInputs) {
            for (const dest of outputs) {
              if (
                dest !== ownerWallet &&
                !sheetBtcMeta.has(dest) &&
                existingWlBtcSet.has(dest) &&
                (outputSats.get(dest) ?? 0) > MIN_REAL_BTC_TRANSFER_SATS
              ) {
                ownerCandidate.blockedReasons.push({
                  code: 'CROSS_COLLAB_SYBIL',
                  detail: `Sent BTC directly to an existing allowlisted wallet (${dest.slice(0, 12)}...) in TX ${txid.slice(0, 10)}.`,
                  txLink,
                })
              }
            }
          } else if (ownerInOutputs && ownerOutSats > MIN_REAL_BTC_TRANSFER_SATS) {
            for (const src of inputs) {
              if (src !== ownerWallet && !sheetBtcMeta.has(src) && existingWlBtcSet.has(src)) {
                ownerCandidate.blockedReasons.push({
                  code: 'CROSS_COLLAB_SYBIL',
                  detail: `Received BTC directly from an existing allowlisted wallet (${src.slice(0, 12)}...) in TX ${txid.slice(0, 10)}.`,
                  txLink,
                })
              }
            }
          }
        }

        if (ownerInInputs) {
          for (const a of inputs) {
            if (a === ownerWallet || sheetBtcMeta.has(a) || !existingWlBtcSet.has(a)) continue
            // Pure co-spend sweep: neither wallet receives an output (impossible for PSBT trade)
            if (!ownerInOutputs && !outputs.has(a) && voutLen <= 4) {
              ownerCandidate.blockedReasons.push({
                code: 'CROSS_COLLAB_SYBIL',
                detail: `Co-spent sweep with an existing allowlisted wallet (${a.slice(0, 12)}...) in TX ${txid.slice(0, 10)}.`,
                txLink,
              })
            } else if (!(ownerInOutputs && outputs.has(a))) {
              // Exclude atomic PSBT swaps where both buyer & seller are in inputs AND outputs
              recordCrossWlTouch(ownerWallet, a, txid)
            }
          }
          for (const a of outputs) {
            if (a === ownerWallet || sheetBtcMeta.has(a) || !existingWlBtcSet.has(a)) continue
            if (!inputs.has(a) && (outputSats.get(a) ?? 0) > MIN_REAL_BTC_TRANSFER_SATS) {
              recordCrossWlTouch(ownerWallet, a, txid)
            }
          }
        } else if (ownerOutSats > MIN_REAL_BTC_TRANSFER_SATS) {
          for (const a of inputs) {
            if (a !== ownerWallet && !sheetBtcMeta.has(a) && existingWlBtcSet.has(a)) {
              recordCrossWlTouch(ownerWallet, a, txid)
            }
          }
        }
      }

      // Shared consolidation tracking: skip PSBT swaps (multi-signer where owner gets change/inscription)
      // and skip input addresses receiving proceeds (inputs.has(dest)) + sub-5,000 sat dust/royalty outputs
      const isLikelyPsbtSwap = inputs.size >= 2 && ownerInInputs && ownerInOutputs
      if (ownerInInputs && voutLen <= 12 && !isLikelyPsbtSwap) {
        for (const dest of outputs) {
          if (dest === ownerWallet || sheetBtcMeta.has(dest) || inputs.has(dest)) continue
          const destSats = outputSats.get(dest) ?? 0
          if (destSats < MIN_CONSOL_SWEEP_SATS) continue
          recordExternalHit(btcConsolidationMap, dest, ownerWallet, txid, destSats)
        }
      }

      // Shared funder tracking: skip >100-output public airdrops, >20-input CoinJoin TXs, and atomic PSBT counterparties
      if (!ownerInInputs && ownerOutSats > MIN_REAL_BTC_TRANSFER_SATS && voutLen <= 100 && vinLen <= 20) {
        for (const src of inputs) {
          if (src === ownerWallet || sheetBtcMeta.has(src)) continue
          recordExternalHit(btcFunderMap, src, ownerWallet, txid, ownerOutSats)
        }
      }
    }

    // Pass 1a: Candidate BTC wallets (stats + page-1 TXs)
    await runPool(btcCandidates, BTC_CONCURRENCY, BTC_PACING_MS, deadlineMs, async (item) => {
      let stats: EsploraAddrStats
      try {
        stats = await fetchEsploraJson<EsploraAddrStats>(`/address/${item.wallet}`)
      } catch {
        throw new Error('AUDIT_UPSTREAM_UNAVAILABLE')
      }

      if (typeof stats?.chain_stats?.tx_count !== 'number') {
        throw new Error('AUDIT_UPSTREAM_UNAVAILABLE')
      }
      const confirmedTxs = stats.chain_stats.tx_count
      item.txCount = confirmedTxs
      if (confirmedTxs < 1) {
        item.blockedReasons.push({
          code: 'EMPTY_WALLET_0TX',
          detail: 'Brand-new empty Bitcoin wallet (0 confirmed mainnet transactions).',
          txLink: null, // No unmasked address URL leak (S1-8)
        })
        return
      }
      // Strict activity (v2): a single deposit is not use. Passes with 2+ TXs incl. 1 spend (outgoing),
      // or 3+ TXs total (holders whose bc1p only receives inscriptions: wallets pay from a separate address).
      // Keep scanning links even when this cuts, so farm wallets still feed the shared-funder graph.
      // A receive-only pass (3+ TXs, no spend) also needs the incoming TXs to come from 2+ different
      // addresses: real OG airdrops come from many projects, a farmer's dust comes from his one wallet.
      let needSenderCheck = false
      if (strictActivity) {
        const spent = stats.chain_stats.spent_txo_count
        const hasSpend = typeof spent === 'number' && spent >= 1
        needSenderCheck = !hasSpend && confirmedTxs >= 3
        if (!(confirmedTxs >= 3 || (confirmedTxs >= 2 && hasSpend))) {
          item.blockedReasons.push({
            code: 'LOW_ACTIVITY_WALLET',
            detail: `Not enough activity yet (${confirmedTxs} confirmed TX${confirmedTxs === 1 ? '' : 's'}, ${hasSpend ? 'has' : 'no'} outgoing). Needs 2+ transactions with 1 sent out, or 3+ transactions.`,
            txLink: null,
          })
        }
      }

      let txs: EsploraTx[]
      try {
        txs = await fetchEsploraJson<EsploraTx[]>(`/address/${item.wallet}/txs`)
      } catch {
        throw new Error('AUDIT_UPSTREAM_UNAVAILABLE')
      }
      if (!Array.isArray(txs)) {
        throw new Error('AUDIT_UPSTREAM_UNAVAILABLE')
      }

      const ownerMeta = sheetBtcMeta.get(item.wallet)!
      let lastConfirmed: string | null = null
      for (const tx of txs) {
        if (tx.status?.confirmed && tx.txid && HEX_64_RE.test(tx.txid)) lastConfirmed = tx.txid
        analyzeBtcTx(item.wallet, ownerMeta, tx)
      }
      if (confirmedTxs > 25 && txs.length >= 25 && lastConfirmed) {
        page1LastConfirmedTx.set(item.wallet, lastConfirmed)
      }
      if (needSenderCheck) {
        const senders = new Set<string>()
        for (const tx of txs) {
          if (!tx.status?.confirmed) continue
          for (const vin of tx.vin ?? []) {
            const a = vin.prevout?.scriptpubkey_address
            if (a && a !== item.wallet) senders.add(a)
          }
          if (senders.size >= 2) break
        }
        if (senders.size < 2) {
          item.blockedReasons.push({
            code: 'SINGLE_SENDER_DUST',
            detail: `Every incoming transaction came from the same single address and nothing was ever sent out. Needs 2+ transactions with 1 sent out, or incoming from 2+ different senders.`,
            txLink: null,
          })
        }
      }
    })

    // Pass 1b: Already-whitelisted BTC anchors from this submission (page-1 TXs for graph linkage only)
    // Guarded by remaining time so a 99-anchor sheet can never starve Vercel's 60s lock budget
    if (alreadyWlBtcAnchors.length > 0 && deadlineMs - Date.now() > ANCHOR_MIN_REMAINING_MS) {
      await runPool(alreadyWlBtcAnchors, BTC_CONCURRENCY, BTC_PACING_MS, deadlineMs, async (anchor) => {
        if (deadlineMs - Date.now() <= ANCHOR_MIN_REMAINING_MS) return
        let txs: EsploraTx[]
        try {
          txs = await fetchEsploraJson<EsploraTx[]>(`/address/${anchor.wallet}/txs`)
        } catch {
          throw new Error('AUDIT_UPSTREAM_UNAVAILABLE')
        }
        if (!Array.isArray(txs)) {
          throw new Error('AUDIT_UPSTREAM_UNAVAILABLE')
        }
        const ownerMeta = sheetBtcMeta.get(anchor.wallet)!
        for (const tx of txs) {
          analyzeBtcTx(anchor.wallet, ownerMeta, tx)
        }
      })
    }

    // Pass 2: 50-TX deep lookback on candidates without an on-chain sybil proof yet (catches buried funding TXs)
    const page2Survivors = btcCandidates.filter(
      (c) =>
        !c.blockedReasons.some((r) => (REASON_PRIORITY[r.code] ?? 99) <= 7) &&
        page1LastConfirmedTx.has(c.wallet),
    )
    if (page2Survivors.length > 0 && deadlineMs - Date.now() > PAGE2_MIN_REMAINING_MS) {
      await runPool(page2Survivors, BTC_CONCURRENCY, BTC_PACING_MS, deadlineMs, async (item) => {
        if (deadlineMs - Date.now() <= PAGE2_MIN_REMAINING_MS) return
        const lastTxid = page1LastConfirmedTx.get(item.wallet)
        if (!lastTxid || !HEX_64_RE.test(lastTxid)) return
        try {
          const p2 = await fetchEsploraJson<EsploraTx[]>(`/address/${item.wallet}/txs/chain/${lastTxid}`)
          if (Array.isArray(p2)) {
            const ownerMeta = sheetBtcMeta.get(item.wallet)!
            for (const tx of p2) {
              analyzeBtcTx(item.wallet, ownerMeta, tx)
            }
          }
        } catch {
          // Page 1 already passed fail-closed; ignore optional page-2 transient error
        }
      })
    }

    // Finalize multi-TX cross-collab links (Rule 3: >=2 distinct non-PSBT TXs with same already-WL wallet)
    for (const [candidateWallet, byPeer] of crossWlTouchMap.entries()) {
      const cand = btcByWallet.get(candidateWallet)
      if (!cand) continue
      for (const [wlPeer, txSet] of byPeer.entries()) {
        if (txSet.size >= 2) {
          const sampleTx = [...txSet][0]
          cand.blockedReasons.push({
            code: 'CROSS_COLLAB_SYBIL',
            detail: `Linked across ${txSet.size} Bitcoin TXs with an existing allowlisted wallet (${wlPeer.slice(0, 12)}...).`,
            txLink: `https://mempool.space/tx/${sampleTx}`,
          })
        }
      }
    }

    // Build shared external entity sets (Funders, Consolidators, and 1-Hop Private Relays B -> H -> A)
    // Only check entities that hit at least 1 candidate row (never waste RPCs on already-WL-only pairs)
    const sharedFunders = [...btcFunderMap.entries()].filter(
      ([, list]) => list.length >= 2 && list.some((h) => btcByWallet.has(h.wallet)),
    )
    const sharedConsols = [...btcConsolidationMap.entries()].filter(
      ([, list]) => list.length >= 2 && list.some((h) => btcByWallet.has(h.wallet)),
    )
    const sharedRelays: Array<{
      addr: string
      hits: Array<{ wallet: string; txid: string; maxSats: number }>
      distinctWallets: number
    }> = []
    for (const [addr, fundedList] of btcFunderMap.entries()) {
      const drainedList = btcConsolidationMap.get(addr)
      if (!drainedList) continue
      const byWallet = new Map<string, { txid: string; maxSats: number }>()
      for (const h of fundedList) byWallet.set(h.wallet, { txid: h.txid, maxSats: h.maxSats })
      for (const h of drainedList) {
        const prev = byWallet.get(h.wallet)
        if (!prev) byWallet.set(h.wallet, { txid: h.txid, maxSats: h.maxSats })
        else if (h.maxSats > prev.maxSats) prev.maxSats = h.maxSats
      }
      if (byWallet.size < 2) continue
      const hasDistinctPair = fundedList.some((f) => drainedList.some((d) => d.wallet !== f.wallet))
      if (!hasDistinctPair) continue
      const hits = [...byWallet.entries()].map(([wallet, v]) => ({ wallet, txid: v.txid, maxSats: v.maxSats }))
      if (!hits.some((h) => btcByWallet.has(h.wallet))) continue
      sharedRelays.push({ addr, hits, distinctWallets: byWallet.size })
    }

    // Priority-sort unique external addresses: private signals (relays, consolidators, or clusters with
    // low-TX wallets) come BEFORE noisy high-fanout public exchanges so 2-3 wallet private farms are never crowded out
    const entityMeta = new Map<string, { touchesUnblocked: boolean; privatePriority: boolean; maxWallets: number }>()
    const registerEntity = (
      addr: string,
      hits: Array<{ wallet: string }>,
      isPrivateSignalKind: boolean,
    ) => {
      const touchesUnblocked = hits.some((h) => {
        const c = btcByWallet.get(h.wallet)
        return Boolean(c && !c.blockedReasons.some((r) => (REASON_PRIORITY[r.code] ?? 99) <= 7))
      })
      const touchesLowTx = hits.some((h) => {
        const c = btcByWallet.get(h.wallet)
        return Boolean(c && c.txCount !== null && c.txCount <= 25)
      })
      const prev = entityMeta.get(addr)
      entityMeta.set(addr, {
        touchesUnblocked: Boolean(prev?.touchesUnblocked || touchesUnblocked),
        privatePriority: Boolean(prev?.privatePriority || isPrivateSignalKind || touchesLowTx),
        maxWallets: Math.max(prev?.maxWallets ?? 0, hits.length),
      })
    }
    for (const [addr, hits] of sharedFunders) registerEntity(addr, hits, false)
    for (const [addr, hits] of sharedConsols) registerEntity(addr, hits, true)
    for (const relay of sharedRelays) registerEntity(relay.addr, relay.hits, true)

    const prioritizedExtAddrs = [...entityMeta.entries()]
      .filter(([, meta]) => meta.touchesUnblocked)
      .sort((a, b) => {
        if (a[1].privatePriority !== b[1].privatePriority) {
          return a[1].privatePriority ? -1 : 1
        }
        return b[1].maxWallets - a[1].maxWallets
      })
      .slice(0, MAX_SHARED_ENTITY_CHECKS)
      .map(([addr]) => addr)

    // Single deduplicated lookup per external address (fail-closed on upstream outage)
    const extTxCountCache = new Map<string, number>()
    await runPool(prioritizedExtAddrs, BTC_CONCURRENCY, BTC_PACING_MS, deadlineMs, async (addr) => {
      let info: EsploraAddrStats
      try {
        info = await fetchEsploraJson<EsploraAddrStats>(`/address/${addr}`)
      } catch {
        throw new Error('AUDIT_UPSTREAM_UNAVAILABLE')
      }
      if (typeof info?.chain_stats?.tx_count !== 'number') {
        throw new Error('AUDIT_UPSTREAM_UNAVAILABLE')
      }
      extTxCountCache.set(addr, info.chain_stats.tx_count)
    })

    // 500 TX threshold normally; 1500 TX threshold for 4+ wallets ONLY when real BTC (>2,000 sats)
    // moved (never mass-blocks legitimate 546-sat Ordinals launchpad/mint delivery wallets)
    const privateHubLimit = (hits: Array<{ maxSats: number }>, walletCount: number) => {
      if (walletCount < 4) return EXCHANGE_TX_THRESHOLD
      const realValueCount = hits.filter((h) => h.maxSats > MIN_REAL_BTC_TRANSFER_SATS).length
      return realValueCount >= 4 ? LARGE_FARM_HUB_TX_THRESHOLD : EXCHANGE_TX_THRESHOLD
    }

    for (const [funder, hits] of sharedFunders) {
      const funderTxs = extTxCountCache.get(funder)
      if (funderTxs === undefined) continue
      if (funderTxs < privateHubLimit(hits, hits.length)) {
        const detail = `Funded by the same private wallet ${funder.slice(0, 12)}... (${funderTxs} TXs) alongside ${hits.length - 1} other submitted wallet(s).`
        for (const h of hits) {
          btcByWallet.get(h.wallet)?.blockedReasons.push({
            code: 'SHARED_FUNDER',
            fundingSource: funder,
            detail,
            txLink: `https://mempool.space/tx/${h.txid}`,
          })
        }
      }
    }

    for (const [dest, hits] of sharedConsols) {
      const destTxs = extTxCountCache.get(dest)
      if (destTxs === undefined) continue
      if (destTxs < privateHubLimit(hits, hits.length)) {
        const detail = `Drained sats to the same private wallet ${dest.slice(0, 12)}... (${destTxs} TXs) alongside ${hits.length - 1} other submitted wallet(s).`
        for (const h of hits) {
          btcByWallet.get(h.wallet)?.blockedReasons.push({
            code: 'SHARED_CONSOLIDATION',
            detail,
            txLink: `https://mempool.space/tx/${h.txid}`,
          })
        }
      }
    }

    for (const relay of sharedRelays) {
      const relayTxs = extTxCountCache.get(relay.addr)
      if (relayTxs === undefined) continue
      if (relayTxs < privateHubLimit(relay.hits, relay.distinctWallets)) {
        const detail = `Moved BTC through the same private relay wallet ${relay.addr.slice(0, 12)}... (${relayTxs} TXs) connecting ${relay.distinctWallets} submitted wallets.`
        for (const h of relay.hits) {
          btcByWallet.get(h.wallet)?.blockedReasons.push({
            code: 'SHARED_PRIVATE_RELAY',
            fundingSource: relay.addr,
            detail,
            txLink: `https://mempool.space/tx/${h.txid}`,
          })
        }
      }
    }
  }

  // Phase 3v: ETH voucher. Only rescues a BTC row whose ONLY problems are low activity (0-TX / LOW_ACTIVITY).
  // Linked / sybil findings are never rescued. A row whose BTC wallet already passes ignores its voucher.
  {
    const sheetWallets = new Set(preValidated.map((r) => r.wallet.toLowerCase()))
    const vouchRows = candidates.filter((c) => c.chain === 'BTC' && c.vouchWallet)
    await runPool(vouchRows, 4, 40, deadlineMs, async (item) => {
      const vouch = item.vouchWallet as string
      const activityOnly =
        item.blockedReasons.length > 0 &&
        item.blockedReasons.every((r) => r.code === 'EMPTY_WALLET_0TX' || r.code === 'LOW_ACTIVITY_WALLET')
      if (!activityOnly) {
        item.vouchWallet = null
        return
      }
      const reject = (detail: string) => {
        item.vouchWallet = null
        item.blockedReasons.push({ code: 'VOUCH_REJECTED', detail, txLink: null })
      }
      if (sheetWallets.has(vouch.toLowerCase())) {
        return reject('The backup 0x wallet is also submitted as a winner wallet on this list.')
      }
      if (lookupCollabWhitelist('evm', vouch).eligible) {
        return reject('The backup 0x wallet already has a spot or already backed another wallet.')
      }
      const dyn = await lookupDynamicCollabWallet('evm', vouch, { failClosed: true, includeConsumedVault: true })
      if (dyn?.eligible) {
        return reject('The backup 0x wallet already has a spot or already backed another wallet.')
      }
      const act = await checkEvmMainnetActivity(fetchImpl, vouch, deadlineMs)
      if (act.isContract) return reject('The backup 0x wallet is a contract, not a personal wallet.')
      const l1 = act.counts.get('ETH') ?? 0
      if (l1 < MIN_VOUCH_ETH_L1_TXS) {
        return reject('The backup 0x wallet has never sent a transaction on Ethereum mainnet. It needs real mainnet history to vouch.')
      }
      if (act.totalTxs < MIN_VOUCH_EVM_TXS) {
        return reject(
          `The backup 0x wallet has ${act.totalTxs} sent transaction${act.totalTxs === 1 ? '' : 's'}. It needs ${MIN_VOUCH_EVM_TXS}+ to vouch for a new Bitcoin wallet.`,
        )
      }
      item.blockedReasons = item.blockedReasons.filter(
        (r) => r.code !== 'EMPTY_WALLET_0TX' && r.code !== 'LOW_ACTIVITY_WALLET',
      )
    })
  }

  // Phase 4: Live EVM Mainnet Activity Check (ETH + Arbitrum + Base, batched RPC + EIP-7702 safe)
  // Auto-rescues genuine 0-TX delegated hot burners linked via Delegate.xyz (ETH/Base/Arb) or Warm.xyz (ETH)
  // to an active, unused Cold Vault (strict 1 slot per Cold Vault across the entire allowlist).
  const evmCandidates = candidates.filter((c) => c.chain === 'EVM')
  if (evmCandidates.length > 0) {
    const sheetEvmWalletToRow = new Map<string, { rowNum: number; label: string }>()
    for (const row of preValidated) {
      if (row.chain === 'EVM') {
        sheetEvmWalletToRow.set(row.wallet.toLowerCase(), { rowNum: row.rowNum, label: row.label })
      }
    }

    // Memoize per-vault dynamic WL + mainnet activity checks within this submission (fixes S1-3 DoS)
    const vaultCheckCache = new Map<
      string,
      Promise<{ alreadyUsed: boolean; totalTxs: number; isContract: boolean }>
    >()
    const inspectCandidateVault = (vault: string) => {
      const k = vault.toLowerCase()
      const hit = vaultCheckCache.get(k)
      if (hit) return hit
      const promise = (async () => {
        if (lookupCollabWhitelist('evm', vault).eligible) {
          return { alreadyUsed: true, totalTxs: 0, isContract: false }
        }
        const dynVaultHit = await lookupDynamicCollabWallet('evm', vault, {
          failClosed: true,
          includeConsumedVault: true,
        })
        if (dynVaultHit?.eligible) {
          return { alreadyUsed: true, totalTxs: 0, isContract: false }
        }
        const act = await checkEvmMainnetActivity(fetchImpl, vault, deadlineMs)
        return { alreadyUsed: false, totalTxs: act.totalTxs, isContract: act.isContract }
      })()
      vaultCheckCache.set(k, promise)
      return promise
    }

    await runPool(evmCandidates, 4, 40, deadlineMs, async (item) => {
      const { totalTxs, isContract } = await checkEvmMainnetActivity(
        fetchImpl,
        item.wallet,
        deadlineMs,
      )
      item.txCount = totalTxs
      if (isContract) {
        item.blockedReasons.push({
          code: 'CONTRACT_ADDRESS_BLOCKED',
          detail: 'Smart contract address detected; only EOA wallets can mint.',
          txLink: null, // No unmasked address URL leak (S1-8)
        })
        return
      }
      // Strict activity (v2): the nonce counts sent TXs only, so 2+ means real outgoing use.
      // A 1-TX wallet under v2 still gets the Cold Vault rescue below, same as a 0-TX burner.
      if (totalTxs >= 2 || (totalTxs >= 1 && !strictActivity)) return

      // 0-TX (or 1-TX under v2) EOA: check read-only Delegate.xyz (ETH/Base/Arb) + Warm.xyz (ETH) for an incoming Cold Vault
      const rev = await findIncomingEvmDelegations(item.wallet, { fetchImpl, deadlineMs })

      let rescued = false
      let sawAlreadyUsedVault: string | null = null
      let sawSheetCollision: { vault: string; rowNum: number; label: string } | null = null

      for (const cand of rev.delegations) {
        const vaultLower = cand.vault.toLowerCase()
        const sheetHit = sheetEvmWalletToRow.get(vaultLower)
        if (sheetHit) {
          sawSheetCollision = { vault: cand.vault, rowNum: sheetHit.rowNum, label: sheetHit.label }
          continue
        }

        const checked = await inspectCandidateVault(cand.vault)
        if (checked.alreadyUsed) {
          sawAlreadyUsedVault = cand.vault
          continue
        }
        if (checked.isContract) continue
        // Ethereum L1 delegation pays real L1 gas (>=1 TX proves real vault); Base/Arb L2 requires >=3 TXs
        // to block cheap $0.002 L2 spam delegation farms
        const isL1Delegation = cand.source.endsWith('-eth')
        const minVaultTxs = isL1Delegation ? (strictActivity ? 2 : 1) : 3
        if (checked.totalTxs < minVaultTxs) continue

        item.vaultWallet = cand.vault
        item.delegationMethod = cand.source
        item.txCount = checked.totalTxs
        rescued = true
        break
      }

      if (!rescued) {
        // S1-2: If any delegation RPC chain errored and no healthy chain rescued the burner, fail closed (503)
        if (rev.rpcError) {
          throw new Error('AUDIT_UPSTREAM_UNAVAILABLE')
        }
        if (sawSheetCollision) {
          item.blockedReasons.push({
            code: 'DELEGATED_VAULT_SYBIL',
            detail: `Delegated Cold Vault ${sawSheetCollision.vault.slice(0, 10)}... is already submitted on Row #${sawSheetCollision.rowNum} (${sawSheetCollision.label}). Max 1 slot per vault.`,
            txLink: null,
          })
        } else if (sawAlreadyUsedVault) {
          item.blockedReasons.push({
            code: 'DELEGATED_VAULT_ALREADY_USED',
            detail: `Delegated Cold Vault ${sawAlreadyUsedVault.slice(0, 10)}... is already used on the allowlist (max 1 slot per vault).`,
            txLink: null,
          })
        } else if (totalTxs >= 1) {
          item.blockedReasons.push({
            code: 'LOW_ACTIVITY_WALLET',
            detail: 'Only 1 sent transaction across Ethereum, Arbitrum, and Base (and no qualifying Delegate.xyz / Warm.xyz Cold Vault). Needs 2+ sent transactions.',
            txLink: null,
          })
        } else {
          item.blockedReasons.push({
            code: 'EMPTY_WALLET_0TX',
            detail: 'Zero confirmed mainnet transactions across Ethereum, Arbitrum, and Base (and no active Delegate.xyz / Warm.xyz Cold Vault found).',
            txLink: null, // No unmasked address URL leak (S1-8)
          })
        }
      }
    })

    // Intra-batch Cold Vault dedup: if 2+ 0-TX burners in this submission share the exact same Cold Vault,
    // block ALL of them as DELEGATED_VAULT_SYBIL (prevents 1 vault spawning multiple farm burners)
    const burnersByVault = new Map<string, ValidatedRow[]>()
    for (const item of evmCandidates) {
      if (!item.vaultWallet) continue
      const k = item.vaultWallet.toLowerCase()
      const arr = burnersByVault.get(k) ?? []
      arr.push(item)
      burnersByVault.set(k, arr)
    }
    for (const [, group] of burnersByVault.entries()) {
      if (group.length < 2) continue
      for (const item of group) {
        const peer = group.find((other) => other !== item)!
        const vaultShort = (item.vaultWallet ?? '').slice(0, 10)
        item.blockedReasons.push({
          code: 'DELEGATED_VAULT_SYBIL',
          detail: `Shared delegated Cold Vault ${vaultShort}... with Row #${peer.rowNum} (${peer.label}). Max 1 slot per vault.`,
          txLink: null,
        })
        item.vaultWallet = null
        item.delegationMethod = null
      }
    }
  }

  // Phase 4b: Required follows for every row that carries an X handle.
  // Doubt (no key, API down, partial pull) leaves the row 'pending' for the cutoff sweep; never a cut.
  const followCheck: CollabFollowCheckSummary = {
    rule: 'v1',
    required: REQUIRED_FOLLOW_ACCOUNTS.map((a) => `@${a}`),
    status: 'no_handles',
    reason: null,
    checkedAtIso: null,
  }
  const handleRows = candidates.filter((c) => normalizeXHandle(c.xHandle))
  const followResult = await followPromise
  if (handleRows.length > 0) {
    followCheck.status = followResult?.available ? 'checked' : 'pending'
    followCheck.reason = followResult ? followResult.reason : 'FOLLOW_CHECK_UNAVAILABLE'
    followCheck.checkedAtIso = followResult?.checkedAtIso ?? null
    for (const item of handleRows) {
      const verdict = followResult?.verdicts.get(normalizeXHandle(item.xHandle) as string)
      if (!verdict || verdict.status === 'pending') {
        item.followStatus = 'pending'
      } else if (verdict.status === 'ok') {
        item.followStatus = 'ok'
      } else if (verdict.status === 'not_found') {
        item.followStatus = 'pending'
        item.blockedReasons.push({
          code: 'HANDLE_NOT_FOUND',
          detail: `Could not find ${item.xHandle} on X. Check the spelling or use their current handle.`,
          txLink: null,
        })
      } else {
        item.followStatus = 'pending'
        item.blockedReasons.push({
          code: 'NOT_FOLLOWING',
          detail: `${item.xHandle} is not following ${verdict.missing.map((a) => `@${a}`).join(' + ')}. Use their current X handle.`,
          txLink: null,
        })
      }
    }
  }

  // Phase 4c (strict v2): X account must be 90+ days old. Unknown age is never a cut.
  if (strictActivity) {
    const ages = await agePromise
    const minAgeMs = MIN_X_ACCOUNT_AGE_DAYS * 86_400_000
    for (const item of handleRows) {
      const created = ages.get(normalizeXHandle(item.xHandle) as string)
      if (created === undefined) {
        // Vouched rows lean on the X account, so an unknown age fails closed for them only
        if (item.vouchWallet) {
          item.blockedReasons.push({
            code: 'X_ACCOUNT_TOO_NEW',
            detail: `Could not confirm the age of ${item.xHandle} right now, and rows using a backup 0x need it. Scan again in a minute.`,
            txLink: null,
          })
        }
        continue
      }
      const days = Math.floor((Date.now() - created) / 86_400_000)
      if (Date.now() - created < minAgeMs) {
        item.blockedReasons.push({
          code: 'X_ACCOUNT_TOO_NEW',
          detail: `${item.xHandle} X account is ${days} day${days === 1 ? '' : 's'} old. Needs ${MIN_X_ACCOUNT_AGE_DAYS}+ days.`,
          txLink: null,
        })
      }
    }
  }

  // Phase 5: Partition Clean vs Blocked (prioritize strongest on-chain proof first — fixes S2-4)
  const clean: CollabDropWalletEntry[] = []
  for (const item of candidates) {
    if (item.blockedReasons.length > 0) {
      item.blockedReasons.sort(
        (a, b) => (REASON_PRIORITY[a.code] ?? 99) - (REASON_PRIORITY[b.code] ?? 99),
      )
      const uniqueCodes = new Set<string>()
      const details: string[] = []
      let bestTxLink: string | null = null
      // Keep every code for audit. Explain correlated observations once per source.
      const funders = new Set(item.blockedReasons.filter(r => r.code === 'SHARED_FUNDER').map(r => r.fundingSource))
      const relays = new Set(item.blockedReasons.filter(r => r.code === 'SHARED_PRIVATE_RELAY').map(r => r.fundingSource))
      for (const r of item.blockedReasons) {
        if (!bestTxLink && r.txLink) bestTxLink = r.txLink
        if (!uniqueCodes.has(r.code)) {
          uniqueCodes.add(r.code)
          if (r.code === 'SHARED_PRIVATE_RELAY' && r.fundingSource && funders.has(r.fundingSource)) continue
          details.push(r.code === 'SHARED_FUNDER' && r.fundingSource && relays.has(r.fundingSource)
            ? 'The same address funded multiple entrants and also received BTC from an entrant. Review this connection in context.'
            : r.detail)
        }
      }
      blocked.push({
        rowNum: item.rowNum,
        label: item.label,
        wallet: item.wallet,
        code: item.blockedReasons[0].code,
        ...(item.chain === 'BTC' ? { fundingEvidence: (reviewFacts.get(item.wallet) ?? []).filter(f =>
          funders.has(f.group) || relays.has(f.group) ||
          item.blockedReasons.some(r => r.code === 'DIRECT_TRANSFER' && r.txLink?.endsWith(f.txid))
        ).slice(0, 8).map(f => ({
          ...f,
          group: createHash('sha256').update(input.invite.id + ':' + f.group).digest('hex').slice(0, 16),
        })) } : {}),
        codes: [...uniqueCodes],
        detail: details.slice(0, 2).join(' | '),
        txLink: bestTxLink,
      })
      continue
    }

    clean.push({
      rowNum: item.rowNum,
      label: item.label,
      xHandle: item.xHandle,
      discordId: item.discordId,
      chain: item.chain,
      rail: item.rail,
      wallet: item.wallet,
      txCount: item.txCount,
      followStatus: item.followStatus,
      ...(item.vaultWallet
        ? { vaultWallet: item.vaultWallet, delegationMethod: item.delegationMethod }
        : {}),
      ...(item.vouchWallet ? { vouchWallet: item.vouchWallet } : {}),
    })
  }

  return {
    submittedRows: parsed.length,
    clean,
    blocked,
    duplicates,
    alreadyWhitelisted,
    followCheck,
  }
}
