/**
 * Vibe Coders Kit 05 — Bitcoin Block-Hash Deterministic RNG (MIT License)
 *
 * Provably fair, zero-dependency, unbiased selection seeded by a future Bitcoin mainnet block hash:
 *   1. Pre-commit: normalize, deduplicate, and sort entrants by UTF-8 byte order -> publish
 *      commitmentSha256, entriesSha256, and targetBlockHeight BEFORE that Bitcoin block is mined.
 *   2. Draw: bind (PROTOCOL_VERSION, drawId, targetBlockHeight, blockHash, entriesSha256) with SHA-256,
 *      then run an exact rejection-sampled 256-bit Fisher-Yates partial shuffle (zero modulo bias).
 *   3. Verify: anyone can reproduce the exact winner list and verify blockHash against BOTH
 *      mempool.space and blockstream.info (--online) or their own Bitcoin Core node (--block-hash).
 */

import { createHash } from 'node:crypto'

export const PROTOCOL_VERSION = 'VIBE-CODERS-BTC-BLOCK-RNG-V1'

const TWO_256 = 1n << 256n
const HEX_64_RE = /^[0-9a-f]{64}$/
const DECIMAL_UINT_RE = /^\d+$/
const X_HANDLE_RE = /^[a-z0-9_]{1,15}$/
const STRICT_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/
const MAINNET_POW_PREFIX = '00000000' // Every real Bitcoin mainnet block hash starts with >= 8 hex zeros (32+ zero bits)
const FORBIDDEN_CHARS_RE = /[\x00-\x1F\x7F-\x9F\u2028\u2029\p{Cf}]/u
const LONE_SURROGATE_RE = /(?:^|[^\uD800-\uDBFF])[\uDC00-\uDFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])/

const ALLOWED_COMMITMENT_KEYS = new Set([
  'protocol',
  'drawId',
  'targetBlockHeight',
  'winnerCount',
  'normalizeMode',
  'entryCount',
  'entriesSha256',
  'commitmentSha256',
  'duplicatesRemoved',
  'blanksSkipped',
  'createdAtIso',
  'canonicalEntries',
])

const ALLOWED_RESULT_KEYS = new Set([
  'protocol',
  'drawId',
  'targetBlockHeight',
  'blockHash',
  'normalizeMode',
  'requestedWinnerCount',
  'selectedWinnerCount',
  'allEntrantsPromoted',
  'entryCount',
  'entriesSha256',
  'seedSha256',
  'prngBlocksConsumed',
  'winnersSha256',
  'drawnAtIso',
  'winners',
])

export function sha256Hex(input) {
  return createHash('sha256').update(input).digest('hex')
}

export function sha256Buf(input) {
  return createHash('sha256').update(input).digest()
}

export function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

/**
 * Strip ANSI/terminal escape sequences and control characters before printing untrusted strings.
 */
export function sanitizeForTerminal(value) {
  return String(value)
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/[\x00-\x1F\x7F-\x9F\u2028\u2029\p{Cf}]/gu, '')
}

function isValidStrictIso(v) {
  return typeof v === 'string' && STRICT_ISO_RE.test(v) && Number.isFinite(Date.parse(v))
}

function compareUtf8Bytes(a, b) {
  return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'))
}

/**
 * Minimal RFC 4180 first-column extractor for CSV/TXT rows.
 * Returns { value, hasMultipleColumns }.
 */
function extractFirstCsvColumn(line) {
  if (line.startsWith('"')) {
    let out = ''
    let i = 1
    let closed = false
    while (i < line.length) {
      const ch = line[i]
      if (ch === '"') {
        if (line[i + 1] === '"') {
          out += '"'
          i += 2
          continue
        }
        closed = true
        i++
        break
      }
      out += ch
      i++
    }
    if (!closed) {
      throw new Error(`Unterminated quoted CSV field: ${JSON.stringify(line)}`)
    }
    const rest = line.slice(i).trimStart()
    if (rest.length > 0 && !rest.startsWith(',')) {
      throw new Error(`Unexpected characters after quoted CSV field: ${JSON.stringify(line)}`)
    }
    return { value: out.trim(), hasMultipleColumns: rest.startsWith(',') }
  }
  const commaIdx = line.indexOf(',')
  if (commaIdx >= 0) {
    return { value: line.slice(0, commaIdx).trim(), hasMultipleColumns: true }
  }
  return { value: line.trim(), hasMultipleColumns: false }
}

/**
 * Normalize one entrant identifier (X handle or raw address/ID).
 * - Rejects C0/C1 control chars, ANSI escapes, invisible/BiDi format chars (\p{Cf}), and lone UTF-16 surrogates.
 * - Mode 'handle' (default): strips leading '@', lowercases, enforces strict X username charset ^[a-z0-9_]{1,15}$.
 * - Mode 'raw': applies Unicode NFC normalization and preserves case (e.g. Bech32m, EIP-55, custom IDs).
 */
export function normalizeEntry(raw, mode = 'handle') {
  if (typeof raw !== 'string') {
    throw new Error(`Invalid entry type: expected string, got ${typeof raw}`)
  }
  if (FORBIDDEN_CHARS_RE.test(raw) || LONE_SURROGATE_RE.test(raw)) {
    throw new Error(`Entry contains control, ANSI, lone surrogate, or invisible format characters: ${JSON.stringify(raw)}`)
  }
  const trimmed = raw.trim()
  if (!trimmed) return null

  if (mode === 'handle') {
    const cleaned = trimmed.replace(/^@+/, '').toLowerCase()
    if (!cleaned) return null
    if (!X_HANDLE_RE.test(cleaned)) {
      throw new Error(`Invalid X handle (must match [a-z0-9_]{1,15}, use --mode raw for non-handle IDs): ${JSON.stringify(raw)}`)
    }
    return cleaned
  }
  if (mode === 'raw') {
    return trimmed.normalize('NFC')
  }
  throw new Error(`Unsupported normalize mode ${JSON.stringify(mode)} (expected "handle" or "raw")`)
}

export function validateNormalizeMode(mode) {
  if (mode !== 'handle' && mode !== 'raw') {
    throw new Error(`Unsupported normalizeMode ${JSON.stringify(mode)} (expected "handle" or "raw")`)
  }
  return mode
}

/**
 * Parse entrants from JSON array, JSON object ({ canonicalEntries | entries | handles }),
 * or newline/CSV plain text. Strips leading UTF-8 BOM cleanly.
 */
export function parseEntrantsText(text, mode = 'handle') {
  validateNormalizeMode(mode)
  if (typeof text !== 'string') {
    throw new Error('Entrants input must be a UTF-8 string')
  }
  const trimmed = text.replace(/^\uFEFF/, '').trim()
  if (!trimmed) {
    throw new Error('Entrants input is empty')
  }

  let rawList
  let extraBlanksSkipped = 0
  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed)
    if (Array.isArray(parsed)) {
      rawList = parsed
    } else if (isPlainObject(parsed) && Array.isArray(parsed.canonicalEntries)) {
      rawList = parsed.canonicalEntries
    } else if (isPlainObject(parsed) && Array.isArray(parsed.entries)) {
      rawList = parsed.entries
    } else if (isPlainObject(parsed) && Array.isArray(parsed.handles)) {
      rawList = parsed.handles
    } else {
      throw new Error('JSON input must be an array or an object with canonicalEntries / entries / handles')
    }
  } else {
    rawList = []
    let sawFirstDataLine = false
    const csvHeaders = new Set(['handle', 'entry', 'address', 'username', 'x_handle', 'twitter', 'account'])
    for (const rawLine of trimmed.split(/\r?\n/)) {
      const cleaned = rawLine.trim()
      if (!cleaned) {
        extraBlanksSkipped++
        continue
      }
      if (cleaned.startsWith('#')) continue
      const { value: firstCol, hasMultipleColumns } = extractFirstCsvColumn(cleaned)
      if (!firstCol) {
        extraBlanksSkipped++
        continue
      }
      const lower = firstCol.toLowerCase()
      if (!sawFirstDataLine && hasMultipleColumns && csvHeaders.has(lower)) {
        sawFirstDataLine = true
        continue
      }
      sawFirstDataLine = true
      rawList.push(firstCol)
    }
  }

  const res = canonicalizeEntrants(rawList, mode)
  res.blanksSkipped += extraBlanksSkipped
  return res
}

/**
 * Canonicalize an entrant list:
 * - Requires strict string items (no silent object/number coercion)
 * - Normalizes and deduplicates
 * - Sorts strictly by UTF-8 byte order (cross-language deterministic across JS/Python/Rust/Go)
 * - Hashes compact UTF-8 JSON array JSON.stringify(unique)
 */
export function canonicalizeEntrants(rawEntries, mode = 'handle') {
  validateNormalizeMode(mode)
  if (!Array.isArray(rawEntries)) {
    throw new Error('rawEntries must be an array')
  }
  const seen = new Set()
  const unique = []
  let duplicatesRemoved = 0
  let blanksSkipped = 0

  for (const item of rawEntries) {
    if (typeof item !== 'string') {
      throw new Error(`Invalid entry type: expected string, got ${item === null ? 'null' : typeof item}`)
    }
    const normalized = normalizeEntry(item, mode)
    if (!normalized) {
      blanksSkipped++
      continue
    }
    if (seen.has(normalized)) {
      duplicatesRemoved++
      continue
    }
    seen.add(normalized)
    unique.push(normalized)
  }

  if (unique.length === 0) {
    throw new Error('No valid entrants found after normalization')
  }

  unique.sort(compareUtf8Bytes)

  const canonicalJson = JSON.stringify(unique)
  const entriesSha256 = sha256Hex(canonicalJson)

  return {
    mode,
    canonicalEntries: unique,
    entryCount: unique.length,
    duplicatesRemoved,
    blanksSkipped,
    entriesSha256,
  }
}

export function validateDrawId(drawId) {
  if (typeof drawId !== 'string') {
    throw new Error('drawId must be a non-empty single-line string')
  }
  if (FORBIDDEN_CHARS_RE.test(drawId) || LONE_SURROGATE_RE.test(drawId)) {
    throw new Error('drawId must not contain control, newline, lone surrogate, or invisible format characters')
  }
  const trimmed = drawId.normalize('NFC').trim()
  if (!trimmed) {
    throw new Error('drawId must be a non-empty single-line string')
  }
  return trimmed
}

function parseStrictNonNegativeInt(raw, label) {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 0 || Object.is(raw, -0)) {
      throw new Error(`Invalid ${label}: ${raw}`)
    }
    return raw
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (!DECIMAL_UINT_RE.test(trimmed)) {
      throw new Error(`Invalid ${label} (must be a base-10 non-negative integer): ${JSON.stringify(raw)}`)
    }
    const n = Number(trimmed)
    if (!Number.isSafeInteger(n)) {
      throw new Error(`Invalid ${label} (exceeds safe integer range): ${JSON.stringify(raw)}`)
    }
    return n
  }
  throw new Error(`Invalid ${label}: ${JSON.stringify(raw)}`)
}

export function validateBlockHeight(height) {
  const n = parseStrictNonNegativeInt(height, 'Bitcoin block height')
  if (n > 100_000_000) {
    throw new Error(`Invalid Bitcoin block height (out of range): ${n}`)
  }
  return n
}

export function validateWinnerCount(count) {
  const n = parseStrictNonNegativeInt(count, 'winnerCount')
  if (n < 1) {
    throw new Error(`winnerCount must be a positive integer, got: ${JSON.stringify(count)}`)
  }
  return n
}

export function validateSha256Hex(raw, label = 'sha256') {
  if (typeof raw !== 'string' || !HEX_64_RE.test(raw)) {
    throw new Error(`Invalid ${label} (must be 64 lowercase hex chars): ${JSON.stringify(raw)}`)
  }
  return raw
}

export function validateBlockHash(rawHash, { allowTestHash = false, strictCanonical = false } = {}) {
  if (typeof rawHash !== 'string') {
    throw new Error('blockHash must be a 64-character hex string')
  }
  const hash = strictCanonical ? rawHash : rawHash.trim().toLowerCase()
  if (!HEX_64_RE.test(hash)) {
    throw new Error(`Invalid blockHash (must be 64 lowercase hex chars): ${JSON.stringify(rawHash)}`)
  }
  if (!allowTestHash && !hash.startsWith(MAINNET_POW_PREFIX)) {
    throw new Error(
      `Block hash does not have valid Bitcoin mainnet PoW leading zeros (${MAINNET_POW_PREFIX}...): ${JSON.stringify(hash)}. ` +
        `Pass --allow-test-hash only for synthetic offline tests.`,
    )
  }
  return hash
}

export function computeCommitmentSha256(core) {
  return sha256Hex(
    JSON.stringify({
      protocol: core.protocol,
      drawId: core.drawId,
      targetBlockHeight: core.targetBlockHeight,
      winnerCount: core.winnerCount,
      normalizeMode: core.normalizeMode,
      entryCount: core.entryCount,
      entriesSha256: core.entriesSha256,
    }),
  )
}

/**
 * Strictly validate a loaded pre-commit manifest object.
 */
export function validateCommitmentObject(commitment) {
  const errors = []
  if (!isPlainObject(commitment)) {
    return { ok: false, errors: ['Commitment must be a JSON object'] }
  }
  for (const key of Object.keys(commitment)) {
    if (!ALLOWED_COMMITMENT_KEYS.has(key)) {
      errors.push(`commitment contains unexpected field: ${JSON.stringify(key)}`)
    }
  }
  if (commitment.protocol !== PROTOCOL_VERSION) {
    errors.push(`commitment.protocol mismatch: expected ${PROTOCOL_VERSION}, got ${JSON.stringify(commitment.protocol)}`)
  }
  try {
    const cleanId = validateDrawId(commitment.drawId)
    if (cleanId !== commitment.drawId) errors.push('commitment.drawId is not canonical (leading/trailing whitespace or non-NFC)')
  } catch (e) {
    errors.push(`commitment.drawId invalid: ${e.message}`)
  }
  if (
    typeof commitment.targetBlockHeight !== 'number' ||
    !Number.isSafeInteger(commitment.targetBlockHeight) ||
    commitment.targetBlockHeight < 0 ||
    commitment.targetBlockHeight > 100_000_000 ||
    Object.is(commitment.targetBlockHeight, -0)
  ) {
    errors.push(`commitment.targetBlockHeight must be an integer number in 0..100000000`)
  }
  if (typeof commitment.winnerCount !== 'number' || !Number.isSafeInteger(commitment.winnerCount) || commitment.winnerCount < 1) {
    errors.push(`commitment.winnerCount must be a positive integer number`)
  }
  if (commitment.normalizeMode !== 'handle' && commitment.normalizeMode !== 'raw') {
    errors.push(`commitment.normalizeMode must be "handle" or "raw"`)
  }
  if (typeof commitment.entryCount !== 'number' || !Number.isSafeInteger(commitment.entryCount) || commitment.entryCount < 1) {
    errors.push(`commitment.entryCount must be a positive integer number`)
  }
  if (typeof commitment.entriesSha256 !== 'string' || !HEX_64_RE.test(commitment.entriesSha256)) {
    errors.push(`commitment.entriesSha256 must be a 64-char lowercase hex string`)
  }
  if (commitment.createdAtIso !== undefined && !isValidStrictIso(commitment.createdAtIso)) {
    errors.push(`commitment.createdAtIso is not a valid strict ISO-8601 timestamp`)
  }
  for (const countKey of ['duplicatesRemoved', 'blanksSkipped']) {
    if (
      commitment[countKey] !== undefined &&
      (typeof commitment[countKey] !== 'number' ||
        !Number.isSafeInteger(commitment[countKey]) ||
        commitment[countKey] < 0 ||
        Object.is(commitment[countKey], -0))
    ) {
      errors.push(`commitment.${countKey} must be a non-negative integer number`)
    }
  }
  if (typeof commitment.commitmentSha256 !== 'string' || !HEX_64_RE.test(commitment.commitmentSha256)) {
    errors.push(`commitment.commitmentSha256 is missing or not a 64-char lowercase hex string`)
  } else if (errors.length === 0) {
    const recomputed = computeCommitmentSha256(commitment)
    if (recomputed !== commitment.commitmentSha256) {
      errors.push(`commitment.commitmentSha256 mismatch: expected ${recomputed}, got ${JSON.stringify(commitment.commitmentSha256)}`)
    }
  }
  if (commitment.canonicalEntries !== undefined) {
    if (!Array.isArray(commitment.canonicalEntries)) {
      errors.push('commitment.canonicalEntries must be an array when present')
    } else if (commitment.normalizeMode === 'handle' || commitment.normalizeMode === 'raw') {
      try {
        const c = canonicalizeEntrants(commitment.canonicalEntries, commitment.normalizeMode)
        if (c.entriesSha256 !== commitment.entriesSha256) {
          errors.push(`commitment.canonicalEntries hash (${c.entriesSha256}) does not match commitment.entriesSha256 (${JSON.stringify(commitment.entriesSha256)})`)
        }
        if (c.entryCount !== commitment.entryCount) {
          errors.push(`commitment.canonicalEntries length (${c.entryCount}) does not match commitment.entryCount (${JSON.stringify(commitment.entryCount)})`)
        }
        if (JSON.stringify(c.canonicalEntries) !== JSON.stringify(commitment.canonicalEntries)) {
          errors.push('commitment.canonicalEntries is not in canonical deduplicated UTF-8 sorted order')
        }
      } catch (e) {
        errors.push(`commitment.canonicalEntries invalid: ${e.message}`)
      }
    }
  }
  return { ok: errors.length === 0, errors }
}

/**
 * Create a pre-commit manifest BEFORE the target Bitcoin block is mined.
 */
export function createCommitment({
  drawId,
  targetBlockHeight,
  winnerCount,
  rawEntries,
  mode = 'handle',
  createdAtIso = new Date().toISOString(),
}) {
  const cleanDrawId = validateDrawId(drawId)
  const cleanHeight = validateBlockHeight(targetBlockHeight)
  const cleanWinnerCount = validateWinnerCount(winnerCount)
  const canon = canonicalizeEntrants(rawEntries, mode)

  const commitmentCore = {
    protocol: PROTOCOL_VERSION,
    drawId: cleanDrawId,
    targetBlockHeight: cleanHeight,
    winnerCount: cleanWinnerCount,
    normalizeMode: canon.mode,
    entryCount: canon.entryCount,
    entriesSha256: canon.entriesSha256,
  }
  const commitmentSha256 = computeCommitmentSha256(commitmentCore)

  return {
    ...commitmentCore,
    commitmentSha256,
    duplicatesRemoved: canon.duplicatesRemoved,
    blanksSkipped: canon.blanksSkipped,
    createdAtIso,
    canonicalEntries: canon.canonicalEntries,
  }
}

/**
 * Domain-separated master seed binding protocol, drawId, target block height, block hash, and pre-committed entries hash.
 */
export function computeDrawSeed({ drawId, targetBlockHeight, blockHash, entriesSha256, allowTestHash = false }) {
  const cleanId = validateDrawId(drawId)
  const cleanHeight = validateBlockHeight(targetBlockHeight)
  const cleanHash = validateBlockHash(blockHash, { allowTestHash, strictCanonical: true })
  const cleanEntriesHash = validateSha256Hex(entriesSha256, 'entriesSha256')
  const preimage = [
    PROTOCOL_VERSION,
    `drawId:${cleanId}`,
    `blockHeight:${cleanHeight}`,
    `blockHash:${cleanHash}`,
    `entriesSha256:${cleanEntriesHash}`,
  ].join('\n')
  return sha256Buf(preimage)
}

/**
 * Unbiased uniform random integer in [0, bound) using SHA-256 counter mode + exact 256-bit rejection sampling.
 * Eliminates modulo bias completely and enforces Number.isSafeInteger bounds.
 * When bound === 1, returns 0 without consuming a PRNG block.
 */
export function createUnbiasedPrng(seedBuf) {
  if (!Buffer.isBuffer(seedBuf) || seedBuf.length !== 32) {
    throw new Error('seedBuf must be a 32-byte Buffer')
  }
  let counter = 0n

  function nextUint256() {
    const ctrBuf = Buffer.alloc(8)
    ctrBuf.writeBigUInt64BE(counter, 0)
    counter += 1n
    const digest = sha256Buf(Buffer.concat([seedBuf, ctrBuf]))
    return BigInt('0x' + digest.toString('hex'))
  }

  function nextIntBelow(bound) {
    if (typeof bound !== 'number' || !Number.isSafeInteger(bound) || bound < 1) {
      throw new Error(`bound must be a positive safe integer, got ${bound}`)
    }
    if (bound === 1) return 0
    const bigBound = BigInt(bound)
    const limit = TWO_256 - (TWO_256 % bigBound)
    while (true) {
      const value = nextUint256()
      if (value < limit) {
        return Number(value % bigBound)
      }
    }
  }

  return {
    nextIntBelow,
    getBlocksConsumed: () => Number(counter),
  }
}

/**
 * Execute the deterministic Bitcoin block-hash draw.
 * Uses unbiased Fisher-Yates partial shuffle over the canonical UTF-8 sorted entrants array:
 *   for i in 0..k-1: offset = prng.nextIntBelow(n - i); swap(pool[i], pool[i + offset]); winner[i+1] = pool[i]
 */
export function runDraw({
  drawId,
  targetBlockHeight,
  blockHash,
  winnerCount,
  rawEntries,
  mode = 'handle',
  expectedEntriesSha256 = null,
  allowTestHash = false,
  drawnAtIso = new Date().toISOString(),
}) {
  const cleanDrawId = validateDrawId(drawId)
  const cleanHeight = validateBlockHeight(targetBlockHeight)
  const cleanHash = validateBlockHash(blockHash, { allowTestHash })
  const cleanWinnerCount = validateWinnerCount(winnerCount)
  const canon = canonicalizeEntrants(rawEntries, mode)

  if (expectedEntriesSha256 !== null && expectedEntriesSha256 !== undefined) {
    const cleanExpected = validateSha256Hex(expectedEntriesSha256, 'expectedEntriesSha256')
    if (canon.entriesSha256 !== cleanExpected) {
      throw new Error(
        `ENTRIES_HASH_MISMATCH: canonical entries hash ${canon.entriesSha256} does not match expected ${cleanExpected}`,
      )
    }
  }

  const seedBuf = computeDrawSeed({
    drawId: cleanDrawId,
    targetBlockHeight: cleanHeight,
    blockHash: cleanHash,
    entriesSha256: canon.entriesSha256,
    allowTestHash,
  })
  const seedHex = seedBuf.toString('hex')

  const pool = [...canon.canonicalEntries]
  const n = pool.length
  const k = Math.min(cleanWinnerCount, n)
  const prng = createUnbiasedPrng(seedBuf)

  const winners = []
  for (let i = 0; i < k; i++) {
    const span = n - i
    const offset = prng.nextIntBelow(span)
    const pickedIdx = i + offset
    const tmp = pool[i]
    pool[i] = pool[pickedIdx]
    pool[pickedIdx] = tmp
    winners.push({
      rank: i + 1,
      entry: pool[i],
    })
  }

  const winnersOnly = winners.map((w) => w.entry)
  const winnersSha256 = sha256Hex(JSON.stringify(winnersOnly))

  return {
    protocol: PROTOCOL_VERSION,
    drawId: cleanDrawId,
    targetBlockHeight: cleanHeight,
    blockHash: cleanHash,
    normalizeMode: canon.mode,
    requestedWinnerCount: cleanWinnerCount,
    selectedWinnerCount: k,
    allEntrantsPromoted: n <= cleanWinnerCount,
    entryCount: n,
    entriesSha256: canon.entriesSha256,
    seedSha256: seedHex,
    prngBlocksConsumed: prng.getBlocksConsumed(),
    winnersSha256,
    drawnAtIso,
    winners,
  }
}

async function fetchTextWithTimeout(fetchImpl, url, timeoutMs) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetchImpl(url, {
      signal: controller.signal,
      headers: { Accept: 'text/plain' },
    })
    const body = (await res.text()).trim()
    if (!res.ok) {
      const err = new Error(`HTTP ${res.status}`)
      err.httpStatus = res.status
      throw err
    }
    return body
  } finally {
    clearTimeout(timer)
  }
}

/**
 * Fetch the canonical Bitcoin mainnet block hash for a given height from two independent public explorers
 * (mempool.space + blockstream.info) in parallel, requiring exact agreement (minSources = 2 by default).
 * Also checks tip height to compute confirmation depth and produce clear unmined-block messages.
 */
export async function fetchMainnetBlockHash(
  height,
  { fetchImpl = fetch, timeoutMs = 15_000, minSources = 2 } = {},
) {
  const cleanHeight = validateBlockHeight(height)
  const endpoints = [
    {
      name: 'mempool.space',
      hashUrl: `https://mempool.space/api/block-height/${cleanHeight}`,
      tipUrl: 'https://mempool.space/api/blocks/tip/height',
    },
    {
      name: 'blockstream.info',
      hashUrl: `https://blockstream.info/api/block-height/${cleanHeight}`,
      tipUrl: 'https://blockstream.info/api/blocks/tip/height',
    },
  ]
  if (typeof minSources !== 'number' || !Number.isSafeInteger(minSources) || minSources < 1 || minSources > endpoints.length) {
    throw new Error(`minSources must be an integer between 1 and ${endpoints.length}, got ${minSources}`)
  }

  const settled = await Promise.all(
    endpoints.map(async (ep) => {
      let tipHeight = null
      try {
        const rawTip = await fetchTextWithTimeout(fetchImpl, ep.tipUrl, Math.min(timeoutMs, 8_000))
        if (DECIMAL_UINT_RE.test(rawTip)) tipHeight = Number(rawTip)
      } catch {
        // Tip height is advisory for confirmation depth / unmined-block diagnostics
      }
      try {
        const rawHash = await fetchTextWithTimeout(fetchImpl, ep.hashUrl, timeoutMs)
        const hash = validateBlockHash(rawHash)
        return { ok: true, source: ep.name, hash, tipHeight, status: 200 }
      } catch (err) {
        return { ok: false, source: ep.name, error: err.message, tipHeight, status: err.httpStatus ?? null }
      }
    }),
  )

  const results = settled.filter((r) => r.ok)
  const failed = settled.filter((r) => !r.ok)
  const errors = failed.map((r) => `${r.source}: ${r.error}`)
  const knownTips = settled.map((r) => r.tipHeight).filter((t) => Number.isSafeInteger(t))
  const maxTip = knownTips.length ? Math.max(...knownTips) : null

  if (results.length < minSources) {
    const all404 = results.length === 0 && failed.every((f) => f.status === 404)
    if (all404 || (maxTip !== null && cleanHeight > maxTip)) {
      const tipNote = maxTip !== null ? ` (current Bitcoin mainnet tip is #${maxTip})` : ''
      throw new Error(`Block #${cleanHeight} has not been mined yet${tipNote}. Wait until it mines and try again.`)
    }
    throw new Error(
      `Require ${minSources} agreeing Bitcoin explorers for block #${cleanHeight}, got ${results.length}` +
        (errors.length ? ` (${errors.join('; ')})` : ''),
    )
  }

  const firstHash = results[0].hash
  for (let i = 1; i < results.length; i++) {
    if (results[i].hash !== firstHash) {
      throw new Error(
        `EXPLORER_BLOCK_HASH_MISMATCH at height ${cleanHeight}: ` +
          `${results[0].source}=${firstHash} vs ${results[i].source}=${results[i].hash}`,
      )
    }
  }

  const validTips = results.map((r) => r.tipHeight).filter((t) => Number.isSafeInteger(t) && t >= cleanHeight)
  const confirmations = validTips.length ? Math.min(...validTips) - cleanHeight + 1 : null
  const warnings = [...errors]
  if (confirmations === null) {
    warnings.push(`Confirmation depth for block #${cleanHeight} could not be fetched; confirm >= 6 confirmations independently before finalizing.`)
  } else if (confirmations < 6) {
    const noun = confirmations === 1 ? 'confirmation' : 'confirmations'
    warnings.push(`Block #${cleanHeight} only has ${confirmations} ${noun}; wait for >= 6 confirmations to avoid shallow reorg risk.`)
  }

  return {
    height: cleanHeight,
    blockHash: firstHash,
    confirmations,
    sourcesAgreed: results.map((r) => r.source),
    warnings,
  }
}

/**
 * Strictly verify a published result.json against raw entrants (and optionally a pre-commit manifest,
 * an explicit expectedBlockHash, and/or live dual-explorer Bitcoin mainnet check).
 * All untrusted values interpolated into error strings are JSON.stringify-escaped to prevent terminal escape spoofing.
 */
export async function verifyDrawResult({
  result,
  rawEntries,
  commitment = null,
  expectedBlockHash = null,
  online = false,
  allowSingleExplorer = false,
  allowTestHash = false,
  fetchImpl = fetch,
}) {
  const errors = []
  if (!isPlainObject(result)) {
    return { ok: false, errors: ['Result must be a valid JSON object'] }
  }
  for (const key of Object.keys(result)) {
    if (!ALLOWED_RESULT_KEYS.has(key)) {
      errors.push(`result contains unexpected field: ${JSON.stringify(key)}`)
    }
  }
  if (result.protocol !== PROTOCOL_VERSION) {
    errors.push(`Protocol mismatch: expected ${PROTOCOL_VERSION}, got ${JSON.stringify(result.protocol)}`)
  }
  if (typeof result.drawId !== 'string' || !result.drawId.trim()) {
    errors.push('result.drawId must be a non-empty string')
  } else {
    try {
      if (validateDrawId(result.drawId) !== result.drawId) {
        errors.push('result.drawId is not canonical (leading/trailing whitespace or non-NFC)')
      }
    } catch (e) {
      errors.push(`result.drawId invalid: ${e.message}`)
    }
  }
  if (
    typeof result.targetBlockHeight !== 'number' ||
    !Number.isSafeInteger(result.targetBlockHeight) ||
    result.targetBlockHeight < 0 ||
    result.targetBlockHeight > 100_000_000 ||
    Object.is(result.targetBlockHeight, -0)
  ) {
    errors.push(`result.targetBlockHeight must be an integer number in 0..100000000, got ${JSON.stringify(result.targetBlockHeight)}`)
  }
  if (typeof result.requestedWinnerCount !== 'number' || !Number.isSafeInteger(result.requestedWinnerCount) || result.requestedWinnerCount < 1) {
    errors.push(`result.requestedWinnerCount must be a positive integer number, got ${JSON.stringify(result.requestedWinnerCount)}`)
  }
  if (result.normalizeMode !== 'handle' && result.normalizeMode !== 'raw') {
    errors.push(`result.normalizeMode must explicitly be "handle" or "raw", got ${JSON.stringify(result.normalizeMode)}`)
  }
  try {
    validateBlockHash(result.blockHash, { allowTestHash, strictCanonical: true })
  } catch (e) {
    errors.push(`result.blockHash invalid: ${e.message}`)
  }
  if (!isValidStrictIso(result.drawnAtIso)) {
    errors.push(`result.drawnAtIso must be a valid strict ISO-8601 timestamp, got ${JSON.stringify(result.drawnAtIso)}`)
  }

  if (expectedBlockHash !== null && expectedBlockHash !== undefined) {
    try {
      const cleanExpected = validateBlockHash(expectedBlockHash, { allowTestHash })
      if (result.blockHash !== cleanExpected) {
        errors.push(`Expected blockHash ${cleanExpected} does not match result.blockHash ${JSON.stringify(result.blockHash)}`)
      }
    } catch (e) {
      errors.push(`Invalid expectedBlockHash: ${e.message}`)
    }
  }

  const mode = result.normalizeMode === 'handle' || result.normalizeMode === 'raw' ? result.normalizeMode : null
  let canon = null
  if (mode) {
    try {
      canon = canonicalizeEntrants(rawEntries, mode)
    } catch (err) {
      errors.push(`Failed to canonicalize entrants: ${err.message}`)
    }
  }

  if (canon) {
    if (canon.entriesSha256 !== result.entriesSha256) {
      errors.push(`entriesSha256 mismatch: computed ${canon.entriesSha256} vs result ${JSON.stringify(result.entriesSha256)}`)
    }
    if (canon.entryCount !== result.entryCount) {
      errors.push(`entryCount mismatch: computed ${canon.entryCount} vs result ${JSON.stringify(result.entryCount)}`)
    }
  }

  if (commitment !== null && commitment !== undefined) {
    const cv = validateCommitmentObject(commitment)
    if (!cv.ok) {
      errors.push(...cv.errors)
    } else {
      if (commitment.drawId !== result.drawId) errors.push('commitment.drawId mismatch')
      if (commitment.targetBlockHeight !== result.targetBlockHeight) errors.push('commitment.targetBlockHeight mismatch')
      if (commitment.winnerCount !== result.requestedWinnerCount) errors.push('commitment.winnerCount mismatch')
      if (commitment.normalizeMode !== result.normalizeMode) errors.push('commitment.normalizeMode mismatch')
      if (commitment.entryCount !== result.entryCount) errors.push('commitment.entryCount mismatch')
      if (commitment.entriesSha256 !== result.entriesSha256) errors.push('commitment.entriesSha256 mismatch')
    }
  }

  let onlineCheck = null
  if (online && typeof result.targetBlockHeight === 'number' && Number.isSafeInteger(result.targetBlockHeight)) {
    try {
      const fetched = await fetchMainnetBlockHash(result.targetBlockHeight, {
        fetchImpl,
        minSources: allowSingleExplorer ? 1 : 2,
      })
      onlineCheck = fetched
      if (fetched.blockHash !== result.blockHash) {
        errors.push(
          `On-chain blockHash mismatch at height ${result.targetBlockHeight}: ` +
            `chain=${fetched.blockHash} vs result=${JSON.stringify(result.blockHash)}`,
        )
      }
    } catch (err) {
      errors.push(`Online Bitcoin block check failed: ${err.message}`)
    }
  }

  let recomputed = null
  if (errors.length === 0 && canon && mode) {
    try {
      recomputed = runDraw({
        drawId: result.drawId,
        targetBlockHeight: result.targetBlockHeight,
        blockHash: result.blockHash,
        winnerCount: result.requestedWinnerCount,
        rawEntries: canon.canonicalEntries,
        mode,
        allowTestHash,
        drawnAtIso: result.drawnAtIso,
      })
    } catch (err) {
      errors.push(`Failed to re-run draw: ${err.message}`)
    }
  }

  if (recomputed) {
    const exactFields = [
      'protocol',
      'drawId',
      'targetBlockHeight',
      'blockHash',
      'normalizeMode',
      'requestedWinnerCount',
      'selectedWinnerCount',
      'allEntrantsPromoted',
      'entryCount',
      'entriesSha256',
      'seedSha256',
      'prngBlocksConsumed',
      'winnersSha256',
    ]
    for (const field of exactFields) {
      if (result[field] !== recomputed[field]) {
        errors.push(`${field} mismatch: computed ${JSON.stringify(recomputed[field])} vs result ${JSON.stringify(result[field])}`)
      }
    }
    if (JSON.stringify(recomputed.winners) !== JSON.stringify(result.winners)) {
      errors.push('Exact ranked winners array does not match deterministic recomputation')
    }
  }

  return {
    ok: errors.length === 0,
    errors: errors.map((e) => sanitizeForTerminal(e)),
    onlineCheck,
    recomputed,
  }
}
