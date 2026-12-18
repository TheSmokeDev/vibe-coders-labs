import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { WL_COLLAB_ALLOCATION, type WlRail } from './config.js'

export interface CollabLookupResult {
  eligible: boolean
  rail: WlRail | null
  allocation: number
  updatedAtIso: string | null
}

export interface KnownWlHandleEntry {
  rail: WlRail
  wallet: string
  source: string
  fundingReview?: {
    inviteId: string
    rowNum: number
    submittedAtIso: string
    approvedAtIso: string
  }
}

interface CollabRegistryData {
  updatedAtIso: string | null
  btcSet: Set<string>
  evmSet: Set<string>
  handleMap: Map<string, KnownWlHandleEntry>
}

let cachedCollabRegistry: CollabRegistryData | null = null

export function resetCollabRegistryCacheForTest(): void {
  cachedCollabRegistry = null
}

function loadCollabRegistry(): CollabRegistryData {
  if (cachedCollabRegistry) return cachedCollabRegistry
  // Kept private under server/wl/data (never served statically from public/)
  const candidates = [
    resolve(process.cwd(), 'server/wl/data/collab-wl.json'),
  ]
  const found = candidates.find((p) => existsSync(p))
  const btcSet = new Set<string>()
  const evmSet = new Set<string>()
  const handleMap = new Map<string, KnownWlHandleEntry>()
  let updatedAtIso: string | null = null

  if (found) {
    try {
      const raw = JSON.parse(readFileSync(found, 'utf8')) as {
        updatedAtIso?: unknown
        btc?: unknown
        evm?: unknown
      }
      if (typeof raw.updatedAtIso === 'string') updatedAtIso = raw.updatedAtIso
      if (Array.isArray(raw.btc)) {
        for (const entry of raw.btc) {
          if (typeof entry === 'string' && entry.trim()) {
            btcSet.add(entry.trim().toLowerCase())
          }
        }
      }
      if (Array.isArray(raw.evm)) {
        for (const entry of raw.evm) {
          if (typeof entry === 'string' && entry.trim()) {
            evmSet.add(entry.trim().toLowerCase())
          }
        }
      }
    } catch {
      // Fail gracefully to empty collab registry if file unreadable
    }
  }

  const handlesPath = resolve(process.cwd(), 'server/wl/data/known-wl-handles.json')
  if (existsSync(handlesPath)) {
    try {
      const raw = JSON.parse(readFileSync(handlesPath, 'utf8')) as {
        handles?: Record<string, Partial<KnownWlHandleEntry>>
      }
      if (raw.handles && typeof raw.handles === 'object') {
        for (const [k, v] of Object.entries(raw.handles)) {
          const norm = k.trim().replace(/^@+/, '').toLowerCase()
          if (!norm || !v || (v.rail !== 'btc' && v.rail !== 'robinhood')) continue
          handleMap.set(norm, {
            rail: v.rail,
            wallet: typeof v.wallet === 'string' ? v.wallet : '',
            source: typeof v.source === 'string' ? v.source : 'Allowlist',
            ...(v.fundingReview ? { fundingReview: v.fundingReview } : {}),
          })
        }
      }
    } catch {
      // Fail gracefully if handle map unreadable
    }
  }

  cachedCollabRegistry = { updatedAtIso, btcSet, evmSet, handleMap }
  return cachedCollabRegistry
}

export function lookupKnownWlHandle(
  rawHandle: string | null | undefined,
): { eligible: boolean; entry: KnownWlHandleEntry | null } {
  if (!rawHandle) return { eligible: false, entry: null }
  const norm = rawHandle.trim().replace(/^@+/, '').toLowerCase()
  if (!norm) return { eligible: false, entry: null }
  const entry = loadCollabRegistry().handleMap.get(norm) ?? null
  return { eligible: entry !== null, entry }
}

export function getStaticCollabBtcSet(): ReadonlySet<string> {
  return loadCollabRegistry().btcSet
}

export function lookupCollabWhitelist(
  kind: 'btc' | 'evm',
  normalizedAddress: string,
): CollabLookupResult {
  const reg = loadCollabRegistry()
  const key = normalizedAddress.trim().toLowerCase()
  if (kind === 'btc' && reg.btcSet.has(key)) {
    return {
      eligible: true,
      rail: 'btc',
      allocation: WL_COLLAB_ALLOCATION,
      updatedAtIso: reg.updatedAtIso,
    }
  }
  if (kind === 'evm' && reg.evmSet.has(key)) {
    return {
      eligible: true,
      rail: 'robinhood',
      allocation: WL_COLLAB_ALLOCATION,
      updatedAtIso: reg.updatedAtIso,
    }
  }
  return {
    eligible: false,
    rail: null,
    allocation: 0,
    updatedAtIso: reg.updatedAtIso,
  }
}
