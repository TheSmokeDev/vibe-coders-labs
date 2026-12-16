import { decodeFunctionResult, encodeFunctionData, parseAbi, verifyMessage } from 'viem'
import { validateEvmDestinationAddress, type WlRail } from './config.js'
import { verifyBip322TaprootSignature, validateMainnetTaprootAddress } from './verify-btc.js'

/**
 * VibeVault Delegation Engine (MIT Open-Source Ready)
 *
 * Lets collectors safely mint from a fresh, zero-exposure burner/mint wallet while
 * proving real OG history via their cold vault — with ZERO vault wallet connect:
 *
 *  - EVM (0x):
 *      1. Read-only on-chain registries (zero signature needed):
 *         - Delegate.xyz v2 on Ethereum L1, Base, and Arbitrum
 *         - Delegate.xyz v1 on Ethereum L1
 *         - Warm.xyz v1 on Ethereum L1
 *      2. Offline EIP-191 personal_sign (signed locally in MetaMask/Rabby/Etherscan)
 *
 *  - Bitcoin Ordinals (bc1p Taproot):
 *      1. Read-only ASSIGN Protocol (The Wizards of Ord — https://assign.space)
 *         when api.assign.space/delegates is reachable
 *      2. Offline BIP-322 Taproot signature (signed locally in Xverse/UniSat/Sparrow/Leather)
 */

export const DELEGATE_V2_CONTRACT = '0x00000000000000447e69651d841bD8D104Bed493' as const
export const DELEGATE_V1_CONTRACT = '0x00000000000076A84feF008CDAbe6409d2FE638B' as const
export const WARM_V1_CONTRACT = '0xC3AA9bc72Bd623168860a1e5c6a4530d3D80456c' as const
export const ASSIGN_DELEGATES_API = 'https://api.assign.space/delegates'

const ZERO_BYTES32 =
  '0x0000000000000000000000000000000000000000000000000000000000000000' as const

const DELEGATE_V2_ABI = parseAbi([
  'function checkDelegateForAll(address to, address from, bytes32 rights) view returns (bool)',
  'function getIncomingDelegations(address to) view returns ((uint8 type_, address to, address from, bytes32 rights, address contract_, uint256 tokenId, uint256 amount)[])',
])
const DELEGATE_V1_ABI = parseAbi([
  'function checkDelegateForAll(address delegate, address vault) view returns (bool)',
  'function getDelegationsByDelegate(address delegate) view returns ((uint8 type_, address vault, address delegate, address contract_, uint256 tokenId)[])',
])
const WARM_V1_ABI = parseAbi([
  'function getHotWallet(address coldWallet) view returns (address)',
  'function getColdWallets(address hotWallet) view returns (address[])',
])

function getEvmDelegationChains() {
  return [
    {
      name: 'eth',
      rpcs: [process.env.RPC_URL_1?.trim(), 'https://ethereum-rpc.publicnode.com', 'https://eth.drpc.org'].filter(
        (u): u is string => Boolean(u),
      ),
      checkV1AndWarm: true,
    },
    {
      name: 'base',
      rpcs: [process.env.RPC_URL_8453?.trim(), 'https://base-rpc.publicnode.com', 'https://mainnet.base.org'].filter(
        (u): u is string => Boolean(u),
      ),
      checkV1AndWarm: false,
    },
    {
      name: 'arb',
      rpcs: [
        process.env.RPC_URL_42161?.trim(),
        'https://arbitrum-one-rpc.publicnode.com',
        'https://arb1.arbitrum.io/rpc',
      ].filter((u): u is string => Boolean(u)),
      checkV1AndWarm: false,
    },
  ] as const
}

export type OnChainDelegationSource =
  | 'delegate-v2-eth'
  | 'delegate-v2-base'
  | 'delegate-v2-arb'
  | 'delegate-v1-eth'
  | 'warm-v1-eth'
  | 'assign-protocol'

export type DelegationMethod = OnChainDelegationSource | 'bip322' | 'eip191'

export interface OnChainDelegationCheck {
  verified: boolean
  source: OnChainDelegationSource | null
  rpcError: boolean
}

type TestOnChainOverride = (
  rail: WlRail,
  mintAddress: string,
  vaultAddress: string,
) => Promise<OnChainDelegationCheck> | OnChainDelegationCheck

let testOnChainChecker: TestOnChainOverride | null = null

export interface IncomingEvmDelegation {
  vault: `0x${string}`
  source: Exclude<OnChainDelegationSource, 'assign-protocol'>
}

export interface ReverseEvmDelegationResult {
  delegations: IncomingEvmDelegation[]
  rpcError: boolean
}

type TestReverseFinder = (
  mintAddress: string,
) => Promise<ReverseEvmDelegationResult> | ReverseEvmDelegationResult

let testReverseFinder: TestReverseFinder | null = null

export function setReverseDelegationFinderForTest(fn: TestReverseFinder | null): void {
  testReverseFinder = fn
}

export function setDelegationCheckerForTest(fn: TestOnChainOverride | null): void {
  testOnChainChecker = fn
}

/**
 * Deterministic, domain-bound plain-text delegation message.
 * Identical on client and server so cold vaults can sign offline with zero extra round-trip.
 */
export function buildHashfallDelegationMessage(input: {
  mintAddress: string
  vaultAddress: string
  xHandle: string
  runId: string
}): string {
  const handle = input.xHandle.trim().replace(/^@/, '').toLowerCase()
  return [
    'Vibe Coders Wave 02 Delegation',
    `Mint Wallet: ${input.mintAddress.trim().toLowerCase()}`,
    `Vault Wallet: ${input.vaultAddress.trim().toLowerCase()}`,
    `X Handle: @${handle}`,
    `Run: ${input.runId.trim()}`,
    'Read-only proof of vault ownership. Zero funds moved. Never grants approvals.',
  ].join('\n')
}

async function rpcEthCall(
  urls: readonly string[],
  to: `0x${string}`,
  data: `0x${string}`,
  timeoutMs = 2800,
): Promise<string | null> {
  for (const url of urls) {
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'eth_call',
          params: [{ to, data }, 'latest'],
        }),
        signal: AbortSignal.timeout(timeoutMs),
      })
      if (!res.ok) continue
      const json = (await res.json()) as { result?: string; error?: unknown }
      if (typeof json.result === 'string' && json.result.startsWith('0x')) {
        return json.result
      }
    } catch {
      // try fallback RPC
    }
  }
  return null
}

function isAbiBoolTrue(hex: string | null): boolean {
  if (!hex || hex.length < 66) return false
  return hex.slice(-64) === '0000000000000000000000000000000000000000000000000000000000000001'
}

function decodeAbiAddress(hex: string | null): string | null {
  if (!hex || hex.length < 66) return null
  const addr = '0x' + hex.slice(-40).toLowerCase()
  if (addr === '0x0000000000000000000000000000000000000000') return null
  return addr
}

/**
 * Read-only on-chain check across Delegate.xyz v2 (ETH/Base/Arb), Delegate.xyz v1 (ETH),
 * and Warm.xyz v1 (ETH). Zero signing and zero vault wallet connection required.
 */
export async function checkEvmOnChainDelegation(
  mintAddress: `0x${string}`,
  vaultAddress: `0x${string}`,
): Promise<OnChainDelegationCheck> {
  if (testOnChainChecker) {
    return await testOnChainChecker('robinhood', mintAddress, vaultAddress)
  }

  const v2Data = encodeFunctionData({
    abi: DELEGATE_V2_ABI,
    functionName: 'checkDelegateForAll',
    args: [mintAddress, vaultAddress, ZERO_BYTES32],
  })
  const v1Data = encodeFunctionData({
    abi: DELEGATE_V1_ABI,
    functionName: 'checkDelegateForAll',
    args: [mintAddress, vaultAddress],
  })
  const warmData = encodeFunctionData({
    abi: WARM_V1_ABI,
    functionName: 'getHotWallet',
    args: [vaultAddress],
  })

  const mintLower = mintAddress.toLowerCase()

  const probes = getEvmDelegationChains().flatMap((chain) => {
    const list: Array<Promise<{ source: OnChainDelegationSource; ok: boolean; err: boolean }>> = [
      rpcEthCall(chain.rpcs, DELEGATE_V2_CONTRACT, v2Data).then((hex) => ({
        source: `delegate-v2-${chain.name}` as OnChainDelegationSource,
        ok: isAbiBoolTrue(hex),
        err: hex === null,
      })),
    ]
    if (chain.checkV1AndWarm) {
      list.push(
        rpcEthCall(chain.rpcs, DELEGATE_V1_CONTRACT, v1Data).then((hex) => ({
          source: 'delegate-v1-eth' as const,
          ok: isAbiBoolTrue(hex),
          err: hex === null,
        })),
        rpcEthCall(chain.rpcs, WARM_V1_CONTRACT, warmData).then((hex) => ({
          source: 'warm-v1-eth' as const,
          ok: decodeAbiAddress(hex) === mintLower,
          err: hex === null,
        })),
      )
    }
    return list
  })

  const results = await Promise.all(probes)
  const hit = results.find((r) => r.ok)
  if (hit) {
    return { verified: true, source: hit.source, rpcError: false }
  }
  // S1-3: Fail-closed if ANY chain registry probe errored (prevents ETH RPC outage -> false 403)
  const anyFailed = results.some((r) => r.err)
  return { verified: false, source: null, rpcError: anyFailed }
}

const MAX_INCOMING_VAULT_CANDIDATES = 8

async function rpcBatchEthCall(
  fetchImpl: typeof fetch,
  urls: readonly string[],
  calls: ReadonlyArray<{ id: number; to: `0x${string}`; data: `0x${string}` }>,
  deadlineMs: number,
): Promise<{ results: Map<number, `0x${string}`>; anyCallFailed: boolean } | null> {
  const payload = JSON.stringify(
    calls.map((c) => ({
      jsonrpc: '2.0',
      id: c.id,
      method: 'eth_call',
      params: [{ to: c.to, data: c.data }, 'latest'],
    })),
  )
  for (const url of urls) {
    const remaining = deadlineMs - Date.now()
    if (remaining < 1_000) break
    const timeoutMs = Math.min(2_800, remaining - 400)
    try {
      const res = await fetchImpl(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: payload,
        signal: AbortSignal.timeout(timeoutMs),
      })
      if (!res.ok) continue
      const json = (await res.json()) as unknown
      if (!Array.isArray(json)) continue
      const out = new Map<number, `0x${string}`>()
      let anyCallFailed = false
      for (const c of calls) {
        const item = json.find(
          (r): r is { id?: number; result?: string; error?: unknown } =>
            Boolean(r && typeof r === 'object' && (r as { id?: number }).id === c.id),
        )
        if (!item || item.error || typeof item.result !== 'string' || !/^0x[0-9a-f]*$/i.test(item.result)) {
          anyCallFailed = true
          continue
        }
        out.set(c.id, item.result as `0x${string}`)
      }
      // Keep any individually succeeded calls (S2-1: one OOG/reverted contract call does not drop the other 2)
      if (out.size > 0) return { results: out, anyCallFailed }
    } catch {
      // try fallback RPC
    }
  }
  return null
}

/**
 * Read-only reverse lookup for an EVM burner/hot wallet across:
 *   - Ethereum L1: Delegate.xyz v2 (ALL), Delegate.xyz v1 (ALL), Warm.xyz (getColdWallets)
 *   - Base & Arbitrum: Delegate.xyz v2 (ALL)
 * Zero wallet connect, zero signing. Returns validated unique cold vault candidates (ETH L1 first).
 */
export async function findIncomingEvmDelegations(
  mintAddress: string,
  options?: { fetchImpl?: typeof fetch; deadlineMs?: number },
): Promise<ReverseEvmDelegationResult> {
  if (testReverseFinder) {
    return await testReverseFinder(mintAddress)
  }

  let normalizedMint: `0x${string}`
  try {
    normalizedMint = validateEvmDestinationAddress(mintAddress) as `0x${string}`
  } catch {
    return { delegations: [], rpcError: false }
  }

  const fetchImpl = options?.fetchImpl ?? fetch
  const deadlineMs = options?.deadlineMs ?? Date.now() + 10_000
  if (deadlineMs - Date.now() < 1_200) {
    return { delegations: [], rpcError: true }
  }

  const v2Data = encodeFunctionData({
    abi: DELEGATE_V2_ABI,
    functionName: 'getIncomingDelegations',
    args: [normalizedMint],
  })
  const v1Data = encodeFunctionData({
    abi: DELEGATE_V1_ABI,
    functionName: 'getDelegationsByDelegate',
    args: [normalizedMint],
  })
  const warmData = encodeFunctionData({
    abi: WARM_V1_ABI,
    functionName: 'getColdWallets',
    args: [normalizedMint],
  })

  const chains = getEvmDelegationChains()
  const mintLower = normalizedMint.toLowerCase()

  const chainResults = await Promise.all(
    chains.map(async (chain) => {
      const calls: Array<{ id: number; to: `0x${string}`; data: `0x${string}` }> = [
        { id: 1, to: DELEGATE_V2_CONTRACT, data: v2Data },
      ]
      if (chain.checkV1AndWarm) {
        calls.push(
          { id: 2, to: DELEGATE_V1_CONTRACT, data: v1Data },
          { id: 3, to: WARM_V1_CONTRACT, data: warmData },
        )
      }
      const batch = await rpcBatchEthCall(fetchImpl, chain.rpcs, calls, deadlineMs)
      if (!batch) {
        return { chain: chain.name, hits: [] as IncomingEvmDelegation[], failed: true }
      }
      const resMap = batch.results
      let failed = batch.anyCallFailed

      const hits: IncomingEvmDelegation[] = []
      const v2Hex = resMap.get(1)
      if (v2Hex && v2Hex !== '0x') {
        try {
          const decoded = decodeFunctionResult({
            abi: DELEGATE_V2_ABI,
            functionName: 'getIncomingDelegations',
            data: v2Hex,
          })
          for (const d of decoded) {
            if (d.type_ !== 1) continue
            if (d.rights.toLowerCase() !== ZERO_BYTES32) continue
            try {
              const v = validateEvmDestinationAddress(d.from) as `0x${string}`
              if (v.toLowerCase() !== mintLower) {
                hits.push({
                  vault: v,
                  source: `delegate-v2-${chain.name}` as Exclude<OnChainDelegationSource, 'assign-protocol'>,
                })
              }
            } catch {
              // ignore burn/disallowed address
            }
          }
        } catch {
          failed = true
        }
      }

      if (chain.checkV1AndWarm) {
        const v1Hex = resMap.get(2)
        if (v1Hex && v1Hex !== '0x') {
          try {
            const decoded = decodeFunctionResult({
              abi: DELEGATE_V1_ABI,
              functionName: 'getDelegationsByDelegate',
              data: v1Hex,
            })
            for (const d of decoded) {
              if (d.type_ !== 1) continue
              try {
                const v = validateEvmDestinationAddress(d.vault) as `0x${string}`
                if (v.toLowerCase() !== mintLower) {
                  hits.push({ vault: v, source: 'delegate-v1-eth' })
                }
              } catch {
                // ignore burn/disallowed address
              }
            }
          } catch {
            failed = true
          }
        }

        const warmHex = resMap.get(3)
        if (warmHex && warmHex !== '0x') {
          try {
            const decoded = decodeFunctionResult({
              abi: WARM_V1_ABI,
              functionName: 'getColdWallets',
              data: warmHex,
            })
            for (const rawVault of decoded) {
              try {
                const v = validateEvmDestinationAddress(rawVault) as `0x${string}`
                if (v.toLowerCase() !== mintLower) {
                  hits.push({ vault: v, source: 'warm-v1-eth' })
                }
              } catch {
                // ignore burn/disallowed address
              }
            }
          } catch {
            failed = true
          }
        }
      }

      return { chain: chain.name, hits, failed }
    }),
  )

  // Preserve chain priority: ETH L1 first, then Base, then Arbitrum
  const seen = new Set<string>()
  const delegations: IncomingEvmDelegation[] = []
  for (const r of chainResults) {
    for (const h of r.hits) {
      const k = h.vault.toLowerCase()
      if (seen.has(k)) continue
      seen.add(k)
      delegations.push(h)
      if (delegations.length >= MAX_INCOMING_VAULT_CANDIDATES) break
    }
    if (delegations.length >= MAX_INCOMING_VAULT_CANDIDATES) break
  }

  // Report rpcError if ANY chain failed so callers fail-closed when no healthy chain rescues the burner (S1-2)
  const anyFailed = chainResults.some((r) => r.failed)
  return { delegations, rpcError: anyFailed }
}

/**
 * Read-only check against The Wizards of Ord ASSIGN Protocol (https://assign.space).
 * Gracefully degrades to verified=false when the reference API is offline/unreachable.
 */
export async function checkBtcAssignDelegation(
  mintAddress: string,
  vaultAddress: string,
): Promise<OnChainDelegationCheck> {
  if (testOnChainChecker) {
    return await testOnChainChecker('btc', mintAddress, vaultAddress)
  }

  try {
    const res = await fetch(ASSIGN_DELEGATES_API, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify([vaultAddress.toLowerCase()]),
      signal: AbortSignal.timeout(2500),
    })
    if (!res.ok) {
      return { verified: false, source: null, rpcError: true }
    }
    const payload = (await res.json()) as Array<
      Record<string, Array<{ address?: string }>>
    >
    if (!Array.isArray(payload)) {
      return { verified: false, source: null, rpcError: false }
    }
    const mintLower = mintAddress.toLowerCase()
    const vaultLower = vaultAddress.toLowerCase()
    for (const entry of payload) {
      if (!entry || typeof entry !== 'object') continue
      const list = entry[vaultLower] ?? entry[vaultAddress]
      if (!Array.isArray(list)) continue
      if (list.some((d) => typeof d?.address === 'string' && d.address.toLowerCase() === mintLower)) {
        return { verified: true, source: 'assign-protocol', rpcError: false }
      }
    }
    return { verified: false, source: null, rpcError: false }
  } catch {
    return { verified: false, source: null, rpcError: true }
  }
}

export async function verifyHashfallVaultDelegation(input: {
  rail: WlRail
  mintAddress: string
  vaultAddress: string
  xHandle: string
  runId: string
  signature?: string | null
}): Promise<{ vaultAddress: string; method: DelegationMethod }> {
  const sig = typeof input.signature === 'string' ? input.signature.trim() : ''

  if (input.rail === 'btc') {
    let vault: string
    try {
      vault = validateMainnetTaprootAddress(input.vaultAddress).address
    } catch {
      throw new Error('INVALID_VAULT_ADDRESS')
    }
    if (vault.toLowerCase() === input.mintAddress.toLowerCase()) {
      throw new Error('DELEGATION_SAME_WALLET')
    }

    if (sig) {
      // Allow signing with exact normalized addresses or original user-pasted casing
      const candidates = Array.from(
        new Set([
          buildHashfallDelegationMessage({
            mintAddress: input.mintAddress,
            vaultAddress: vault,
            xHandle: input.xHandle,
            runId: input.runId,
          }),
          buildHashfallDelegationMessage({
            mintAddress: input.mintAddress.toLowerCase(),
            vaultAddress: vault,
            xHandle: input.xHandle,
            runId: input.runId,
          }),
        ]),
      )
      for (const message of candidates) {
        const res = verifyBip322TaprootSignature({
          address: vault,
          message,
          signatureBase64: sig,
        })
        if (res.valid) {
          return { vaultAddress: vault, method: 'bip322' }
        }
      }
      throw new Error('INVALID_DELEGATION_SIGNATURE')
    }

    // No signature supplied -> try Wizards of Ord ASSIGN Protocol read-only
    const assign = await checkBtcAssignDelegation(input.mintAddress, vault)
    if (assign.verified && assign.source) {
      return { vaultAddress: vault, method: assign.source }
    }
    throw new Error('DELEGATION_PROOF_REQUIRED')
  }

  // EVM (Robinhood Chain 0x)
  let vault: `0x${string}`
  try {
    vault = validateEvmDestinationAddress(input.vaultAddress) as `0x${string}`
  } catch {
    throw new Error('INVALID_VAULT_ADDRESS')
  }
  const mint = validateEvmDestinationAddress(input.mintAddress) as `0x${string}`
  if (vault.toLowerCase() === mint.toLowerCase()) {
    throw new Error('DELEGATION_SAME_WALLET')
  }

  // 1. Always check read-only on-chain registries first (Delegate.xyz v2 ETH/Base/Arb, v1, Warm.xyz)
  const onChain = await checkEvmOnChainDelegation(mint, vault)
  if (onChain.verified && onChain.source) {
    return { vaultAddress: vault, method: onChain.source }
  }

  // 2. Fallback to offline EIP-191 personal_sign (zero wallet connect on site!)
  if (sig) {
    if (!/^0x[0-9a-fA-F]{130,2048}$/.test(sig)) {
      throw new Error('INVALID_DELEGATION_SIGNATURE')
    }
    const candidates = Array.from(
      new Set([
        buildHashfallDelegationMessage({
          mintAddress: mint,
          vaultAddress: vault,
          xHandle: input.xHandle,
          runId: input.runId,
        }),
        buildHashfallDelegationMessage({
          mintAddress: input.mintAddress.trim(),
          vaultAddress: input.vaultAddress.trim(),
          xHandle: input.xHandle,
          runId: input.runId,
        }),
      ]),
    )
    for (const message of candidates) {
      try {
        const ok = await verifyMessage({
          address: vault,
          message,
          signature: sig as `0x${string}`,
        })
        if (ok) {
          return { vaultAddress: vault, method: 'eip191' }
        }
      } catch {
        // try next message casing
      }
    }
    throw new Error('INVALID_DELEGATION_SIGNATURE')
  }

  throw new Error('DELEGATION_PROOF_REQUIRED')
}
