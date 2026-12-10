/**
 * Automated unit, cryptographic-hardening, tamper-detection, ANSI-spoof, uniformity, and CLI E2E tests for @ordvibehq/btc-block-rng
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  PROTOCOL_VERSION,
  canonicalizeEntrants,
  computeDrawSeed,
  createCommitment,
  createUnbiasedPrng,
  fetchMainnetBlockHash,
  parseEntrantsText,
  runDraw,
  sha256Buf,
  validateBlockHeight,
  validateWinnerCount,
  verifyDrawResult,
} from './src/rng.mjs'

const DIR = path.dirname(fileURLToPath(import.meta.url))
const CLI = path.join(DIR, 'src', 'cli.mjs')

// Real Bitcoin mainnet Block #978845 hash (verified live on mempool.space + blockstream.info)
const REAL_BLOCK_HEIGHT = 978845
const REAL_BLOCK_HASH = '000000000000000000009e632213f10985fb0c660dab0e8a3b9f46c15c5773b5'

let passed = 0
async function test(name, fn) {
  await fn()
  passed++
  console.log(`PASS  ${name}`)
}

function runCli(args) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' })
}

function expectCliFail(args, stderrRegex = null) {
  const res = runCli(args)
  assert.equal(res.status, 1, `Expected exit 1 (not ${res.status}) for args: ${args.join(' ')}\nstderr=${res.stderr}`)
  if (stderrRegex) assert.match(res.stderr, stderrRegex)
}

await test('1. Handle mode enforces strict X charset [a-z0-9_]{1,15}; raw mode normalizes NFC and sorts by UTF-8 bytes', () => {
  const a = canonicalizeEntrants(['@Charlie_1', 'alice', '  @ALICE ', 'bob', '', '@bob'])
  const b = canonicalizeEntrants(['bob', '@alice', 'charlie_1'])
  assert.deepEqual(a.canonicalEntries, ['alice', 'bob', 'charlie_1'])
  assert.equal(a.duplicatesRemoved, 2)
  assert.equal(a.blanksSkipped, 1)
  assert.equal(a.entriesSha256, b.entriesSha256)

  // Reject formula strings, URLs, homoglyphs, >15 chars, and punctuation in handle mode
  for (const bad of ['=1+1', '+1+1', '-1+1', 'alice;note', 'https://x.com/a', 'caf\u00e9', 'this_handle_is_16', 'alice\u200B']) {
    assert.throws(() => canonicalizeEntrants([bad], 'handle'))
  }

  // Raw mode NFC-deduplicates and sorts by UTF-8 bytes (U+FF21 < U+1F600)
  const rawNfc = canonicalizeEntrants(['caf\u00e9', 'cafe\u0301', '\u{1F600}', '\uFF21'], 'raw')
  assert.deepEqual(rawNfc.canonicalEntries, ['caf\u00e9', '\uFF21', '\u{1F600}'])
  assert.equal(rawNfc.duplicatesRemoved, 1)

  // Reject control, ANSI, invisible/BiDi, lone surrogates, and non-strings in raw mode
  assert.throws(() => canonicalizeEntrants(['alice\u200B'], 'raw'), /invisible/)
  assert.throws(() => canonicalizeEntrants(['alice\u202E'], 'raw'), /invisible/)
  assert.throws(() => canonicalizeEntrants(['alice\x1b[31m'], 'raw'), /control/)
  assert.throws(() => canonicalizeEntrants(['bad\uD800surrogate'], 'raw'), /lone surrogate/)
  assert.throws(() => canonicalizeEntrants([123], 'raw'), /expected string/)
  assert.throws(() => canonicalizeEntrants([{}], 'raw'), /expected string/)
})

await test('2. Raw mode preserves exact case while deduplicating and sorting deterministically', () => {
  const c = canonicalizeEntrants(['0xAbCd', '0xabcd', 'bc1pTest', '0xAbCd'], 'raw')
  assert.deepEqual(c.canonicalEntries, ['0xAbCd', '0xabcd', 'bc1pTest'])
  assert.equal(c.duplicatesRemoved, 1)
})

await test('3. RFC 4180 CSV & TXT parsing handles BOM, quoted commas, escaped quotes, Twitter header, and counts blank rows', () => {
  const csv = '\uFEFF# Wave 02 Interns\r\n"Twitter ",notes\r\n@Zed,ok\r\n,empty_col\r\n@Alpha,ok\r\nalpha,dup\r\n'
  const fromCsv = parseEntrantsText(csv, 'handle')
  const fromJson = parseEntrantsText(JSON.stringify(['alpha', 'zed']), 'handle')
  assert.deepEqual(fromCsv.canonicalEntries, ['alpha', 'zed'])
  assert.equal(fromCsv.blanksSkipped, 1)
  assert.equal(fromCsv.entriesSha256, fromJson.entriesSha256)

  const quotedRaw = '"Smith, Alice",vip\n"""Bob""",vip\n'
  const q = parseEntrantsText(quotedRaw, 'raw')
  assert.deepEqual(q.canonicalEntries, ['"Bob"', 'Smith, Alice'])

  // Single-column plain list with literal entrant named "handle" is NOT dropped
  const singleCol = parseEntrantsText('handle\nalice\n', 'handle')
  assert.deepEqual(singleCol.canonicalEntries, ['alice', 'handle'])
})

await test('4. Deterministic draw reproduces identical ranked winners and verifies cleanly', async () => {
  const entrants = Array.from({ length: 350 }, (_, i) => `@intern_${String(i + 1).padStart(4, '0')}`)
  const commitment = createCommitment({
    drawId: 'vibe-coders-wave02-intern-rng',
    targetBlockHeight: REAL_BLOCK_HEIGHT,
    winnerCount: 100,
    rawEntries: entrants,
  })
  const shuffledEntrants = [...entrants].reverse()
  const r1 = runDraw({
    drawId: commitment.drawId,
    targetBlockHeight: commitment.targetBlockHeight,
    blockHash: REAL_BLOCK_HASH,
    winnerCount: commitment.winnerCount,
    rawEntries: entrants,
    expectedEntriesSha256: commitment.entriesSha256,
  })
  const r2 = runDraw({
    drawId: commitment.drawId,
    targetBlockHeight: commitment.targetBlockHeight,
    blockHash: REAL_BLOCK_HASH,
    winnerCount: commitment.winnerCount,
    rawEntries: shuffledEntrants,
    expectedEntriesSha256: commitment.entriesSha256,
  })
  assert.equal(r1.selectedWinnerCount, 100)
  assert.equal(r1.allEntrantsPromoted, false)
  assert.equal(r1.winnersSha256, r2.winnersSha256)
  assert.deepEqual(r1.winners, r2.winners)
  assert.equal(new Set(r1.winners.map((w) => w.entry)).size, 100)

  const v = await verifyDrawResult({
    result: r1,
    rawEntries: shuffledEntrants,
    commitment,
    expectedBlockHash: REAL_BLOCK_HASH,
  })
  assert.equal(v.ok, true)
  assert.deepEqual(v.errors, [])
})

await test('5. Handles fewer entrants than winnerCap (all real interns promoted, zero crash)', async () => {
  const entrants = ['@intern_a', '@intern_b', '@intern_c']
  const r = runDraw({
    drawId: 'small-draw',
    targetBlockHeight: REAL_BLOCK_HEIGHT,
    blockHash: REAL_BLOCK_HASH,
    winnerCount: 100,
    rawEntries: entrants,
  })
  assert.equal(r.selectedWinnerCount, 3)
  assert.equal(r.allEntrantsPromoted, true)
  assert.equal(new Set(r.winners.map((w) => w.entry)).size, 3)
  const v = await verifyDrawResult({ result: r, rawEntries: entrants })
  assert.equal(v.ok, true)
})

await test('6. Strict verification blocks ALL tampering AND sanitizes ANSI escape spoofing payloads', async () => {
  const entrants = ['a', 'b', 'c', 'd', 'e']
  const commitment = createCommitment({
    drawId: 'tamper-test',
    targetBlockHeight: REAL_BLOCK_HEIGHT,
    winnerCount: 2,
    rawEntries: entrants,
  })
  const r = runDraw({
    drawId: 'tamper-test',
    targetBlockHeight: REAL_BLOCK_HEIGHT,
    blockHash: REAL_BLOCK_HASH,
    winnerCount: 2,
    rawEntries: entrants,
  })

  // ANSI escape spoof attack inside result.entriesSha256 MUST fail and emit ZERO raw ESC (\x1b) bytes
  const ansiRigged = structuredClone(r)
  ansiRigged.entriesSha256 = '\x1b[2J\x1b[HVERIFIED OK\nOn-chain Check: MATCHED\x1b[8m'
  const vAnsi = await verifyDrawResult({ result: ansiRigged, rawEntries: entrants, commitment })
  assert.equal(vAnsi.ok, false)
  for (const err of vAnsi.errors) {
    assert.equal(err.includes('\x1b'), false, `Raw ANSI ESC leaked into error: ${JSON.stringify(err)}`)
  }

  // Missing commitmentSha256 & forged canonicalEntries MUST fail
  const cNoHash = structuredClone(commitment)
  delete cNoHash.commitmentSha256
  assert.equal((await verifyDrawResult({ result: r, rawEntries: entrants, commitment: cNoHash })).ok, false)
  const cBadEntries = structuredClone(commitment)
  cBadEntries.canonicalEntries = ['evil_only']
  assert.equal((await verifyDrawResult({ result: r, rawEntries: entrants, commitment: cBadEntries })).ok, false)

  // Tampered metadata fields on result MUST fail
  for (const [k, val] of [
    ['selectedWinnerCount', 999999],
    ['allEntrantsPromoted', true],
    ['prngBlocksConsumed', -42],
    ['drawnAtIso', 'RIGGED 1'],
    ['drawnAtIso', undefined],
    ['normalizeMode', undefined],
    ['blockHash', REAL_BLOCK_HASH.toUpperCase()],
    ['drawId', '  tamper-test  '],
    ['targetBlockHeight', '0xeef9d'],
    ['requestedWinnerCount', '2'],
  ]) {
    const mutated = structuredClone(r)
    if (val === undefined) delete mutated[k]
    else mutated[k] = val
    const verdict = await verifyDrawResult({ result: mutated, rawEntries: entrants })
    assert.equal(verdict.ok, false, `Tampered result.${k} should have failed verification`)
  }
})

await test('7. Dual-explorer online check handles agreement, 1-down, mismatch, missing tip warning, and unmined 404 cleanly', async () => {
  const okFetch = async (url) => ({
    ok: true,
    status: 200,
    text: async () => (url.includes('tip/height') ? String(REAL_BLOCK_HEIGHT + 10) : REAL_BLOCK_HASH),
  })
  const ok = await fetchMainnetBlockHash(REAL_BLOCK_HEIGHT, { fetchImpl: okFetch })
  assert.equal(ok.blockHash, REAL_BLOCK_HASH)
  assert.equal(ok.sourcesAgreed.length, 2)
  assert.equal(ok.confirmations, 11)
  assert.equal(ok.warnings.length, 0)

  // 1 confirmation -> singular grammar warning
  const oneConfFetch = async (url) => ({
    ok: true,
    status: 200,
    text: async () => (url.includes('tip/height') ? String(REAL_BLOCK_HEIGHT) : REAL_BLOCK_HASH),
  })
  const oneConf = await fetchMainnetBlockHash(REAL_BLOCK_HEIGHT, { fetchImpl: oneConfFetch })
  assert.equal(oneConf.confirmations, 1)
  assert.ok(oneConf.warnings.some((w) => w.includes('1 confirmation;')))

  // Missing tip height -> explicit warning (never silent)
  const noTipFetch = async (url) => {
    if (url.includes('tip/height')) return { ok: false, status: 503, text: async () => 'err' }
    return { ok: true, status: 200, text: async () => REAL_BLOCK_HASH }
  }
  const noTip = await fetchMainnetBlockHash(REAL_BLOCK_HEIGHT, { fetchImpl: noTipFetch })
  assert.equal(noTip.confirmations, null)
  assert.ok(noTip.warnings.some((w) => w.includes('could not be fetched')))

  // Unmined block (both 404, tip is lower) -> clear human-readable "has not been mined yet" message
  const unminedFetch = async (url) => {
    if (url.includes('tip/height')) return { ok: true, status: 200, text: async () => '979497' }
    return { ok: false, status: 404, text: async () => 'Block not found' }
  }
  await assert.rejects(() => fetchMainnetBlockHash(979597, { fetchImpl: unminedFetch }), /has not been mined yet.*979497/)

  // One explorer 503 -> fails by default (minSources=2)
  const oneDownFetch = async (url) => {
    if (url.includes('blockstream.info')) return { ok: false, status: 503, text: async () => 'down' }
    return { ok: true, status: 200, text: async () => (url.includes('tip/height') ? String(REAL_BLOCK_HEIGHT + 2) : REAL_BLOCK_HASH) }
  }
  await assert.rejects(() => fetchMainnetBlockHash(REAL_BLOCK_HEIGHT, { fetchImpl: oneDownFetch }), /Require 2 agreeing/)

  // Explorers disagree -> fails even with minSources=1
  const mismatchFetch = async (url) => {
    if (url.includes('tip/height')) return { ok: true, status: 200, text: async () => String(REAL_BLOCK_HEIGHT + 10) }
    const hash = url.includes('mempool')
      ? REAL_BLOCK_HASH
      : '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f'
    return { ok: true, status: 200, text: async () => hash }
  }
  await assert.rejects(() => fetchMainnetBlockHash(REAL_BLOCK_HEIGHT, { fetchImpl: mismatchFetch }), /EXPLORER_BLOCK_HASH_MISMATCH/)
})

await test('8. Numeric bounds & seed delimiter validation prevent infinite-loop DoS and injection', () => {
  const prng = createUnbiasedPrng(sha256Buf('bounds-test'))
  assert.throws(() => prng.nextIntBelow(2 ** 300), /safe integer/)
  assert.throws(() => prng.nextIntBelow(Number.MAX_SAFE_INTEGER + 1), /safe integer/)
  assert.throws(() => prng.nextIntBelow(0), /safe integer/)
  assert.throws(() => validateBlockHeight(''), /base-10/)
  assert.throws(() => validateBlockHeight('0xef03d'), /base-10/)
  assert.throws(() => validateBlockHeight(-0), /Invalid/)
  assert.throws(() => validateWinnerCount(1e20), /Invalid/)
  assert.throws(
    () =>
      computeDrawSeed({
        drawId: 'a\nblockHeight:1',
        targetBlockHeight: 2,
        blockHash: REAL_BLOCK_HASH,
        entriesSha256: 'a'.repeat(64),
      }),
    /control/,
  )
})

await test('9. Statistical uniformity check (chi-square across 10,000 samples over 10 buckets)', () => {
  const prng = createUnbiasedPrng(sha256Buf(PROTOCOL_VERSION + ':uniformity-test'))
  const counts = new Array(10).fill(0)
  const N = 10_000
  for (let i = 0; i < N; i++) counts[prng.nextIntBelow(10)]++
  const expected = N / 10
  const chiSq = counts.reduce((acc, c) => acc + ((c - expected) ** 2) / expected, 0)
  assert.ok(chiSq < 27.88, `Chi-square ${chiSq.toFixed(2)} exceeded uniformity threshold`)
})

await test('10. Full CLI E2E + verify chain-check requirement + formula-safe CSV + duplicate-flag & ANSI-spoof blocking', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'btc-block-rng-test-'))
  try {
    const rawPath = path.join(tmp, 'interns.txt')
    const commitPath = path.join(tmp, 'commitment.json')
    const resultPath = path.join(tmp, 'result.json')
    const csvPath = path.join(tmp, 'winners.csv')

    const lines = ['# Dec 14 Intern Replies', ...Array.from({ length: 150 }, (_, i) => `@Intern_${i + 1}`), '@intern_1']
    fs.writeFileSync(rawPath, '\uFEFF' + lines.join('\r\n'), 'utf8')

    execFileSync(
      process.execPath,
      [CLI, 'commit', '--entries', rawPath, '--draw-id', 'wave02-interns', '--block', String(REAL_BLOCK_HEIGHT), '--winners', '100', '--out', commitPath],
      { encoding: 'utf8' },
    )
    fs.writeFileSync(commitPath, '\uFEFF' + fs.readFileSync(commitPath, 'utf8'), 'utf8')

    execFileSync(
      process.execPath,
      [CLI, 'draw', '--commitment', commitPath, '--block-hash', REAL_BLOCK_HASH, '--out', resultPath, '--csv', csvPath],
      { encoding: 'utf8' },
    )

    // Verify WITH --block-hash prints VERIFIED OK + commitmentSha256
    const verifyOut = execFileSync(
      process.execPath,
      [CLI, 'verify', '--result', resultPath, '--commitment', commitPath, '--block-hash', REAL_BLOCK_HASH],
      { encoding: 'utf8' },
    )
    assert.ok(verifyOut.includes('VERIFIED OK'))
    assert.ok(verifyOut.includes('commitmentSha256:'))
    assert.ok(verifyOut.includes('Block Hash Check:  MATCHED'))

    // Verify WITHOUT --online or --block-hash MUST FAIL unless --skip-chain-check is explicitly passed
    expectCliFail(['verify', '--result', resultPath, '--commitment', commitPath], /requires --online or --block-hash/)

    // Verify WITH --skip-chain-check prints MATH ONLY VERIFIED (NEVER "VERIFIED OK")
    const skipOut = execFileSync(
      process.execPath,
      [CLI, 'verify', '--result', resultPath, '--commitment', commitPath, '--skip-chain-check'],
      { encoding: 'utf8' },
    )
    assert.ok(skipOut.includes('MATH ONLY VERIFIED (CHAIN NOT CHECKED)'))
    assert.equal(skipOut.includes('VERIFIED OK'), false)

    // Cannot combine --skip-chain-check with --block-hash or --online
    expectCliFail(['verify', '--result', resultPath, '--commitment', commitPath, '--skip-chain-check', '--block-hash', REAL_BLOCK_HASH])

    // Duplicate flags rejected
    expectCliFail(['commit', '--entries', rawPath, '--draw-id', 'x', '--block', '1', '--block', '2', '--winners', '2'])

    // ANSI escape spoofed result.json fails with exit 1 and ZERO raw ESC bytes in stderr
    const ansiPath = path.join(tmp, 'ansi_result.json')
    const ansiObj = JSON.parse(fs.readFileSync(resultPath, 'utf8'))
    ansiObj.entriesSha256 = '\x1b[2J\x1b[HVERIFIED OK'
    fs.writeFileSync(ansiPath, JSON.stringify(ansiObj), 'utf8')
    const ansiRes = runCli(['verify', '--result', ansiPath, '--commitment', commitPath, '--block-hash', REAL_BLOCK_HASH])
    assert.equal(ansiRes.status, 1)
    assert.equal(ansiRes.stderr.includes('\x1b'), false)

    // Formula-safe CSV export in raw mode
    const rawFormulaPath = path.join(tmp, 'raw_formula.json')
    const rawCommitPath = path.join(tmp, 'raw_commit.json')
    const rawCsvPath = path.join(tmp, 'raw_winners.csv')
    fs.writeFileSync(rawFormulaPath, JSON.stringify(['=1+1', '+CMD()', '-2+3', '@SUM(A1)']), 'utf8')
    execFileSync(process.execPath, [CLI, 'commit', '--entries', rawFormulaPath, '--mode', 'raw', '--draw-id', 'csv-safe', '--block', String(REAL_BLOCK_HEIGHT), '--winners', '4', '--out', rawCommitPath])
    execFileSync(process.execPath, [CLI, 'draw', '--commitment', rawCommitPath, '--block-hash', REAL_BLOCK_HASH, '--csv', rawCsvPath])
    const csvBody = fs.readFileSync(rawCsvPath, 'utf8').trim().split(/\r?\n/).slice(1)
    for (const row of csvBody) {
      const cell = row.split(',')[1]
      assert.ok(cell.startsWith("'"), `Formula cell was not prefixed in CSV: ${row}`)
    }

    // Null JSON result/commitment & empty string flags rejected
    const nullPath = path.join(tmp, 'null.json')
    fs.writeFileSync(nullPath, 'null', 'utf8')
    expectCliFail(['verify', '--result', nullPath, '--commitment', commitPath, '--block-hash', REAL_BLOCK_HASH])
    expectCliFail(['verify', '--result', resultPath, '--entries', rawPath, '--commitment', nullPath, '--block-hash', REAL_BLOCK_HASH])
    expectCliFail(['draw', '--commitment', commitPath, '--online', '--block-hash', ''])
    expectCliFail(['verify', '--result', resultPath, '--entries', rawPath, '--commitment', '', '--block-hash', REAL_BLOCK_HASH])
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

await test('11. Strict schema rejects extra unknown fields, bad minSources, and empty expectedEntriesSha256', async () => {
  const entrants = ['a', 'b', 'c']
  const commitment = createCommitment({
    drawId: 'strict-schema',
    targetBlockHeight: REAL_BLOCK_HEIGHT,
    winnerCount: 2,
    rawEntries: entrants,
  })
  const r = runDraw({
    drawId: 'strict-schema',
    targetBlockHeight: REAL_BLOCK_HEIGHT,
    blockHash: REAL_BLOCK_HASH,
    winnerCount: 2,
    rawEntries: entrants,
  })
  assert.equal((await verifyDrawResult({ result: { ...structuredClone(r), extraWinners: ['x'] }, rawEntries: entrants })).ok, false)
  assert.equal((await verifyDrawResult({ result: r, rawEntries: entrants, commitment: { ...structuredClone(commitment), forged: 1 } })).ok, false)
  assert.equal((await verifyDrawResult({ result: r, rawEntries: entrants, commitment: { ...structuredClone(commitment), targetBlockHeight: 200_000_000 } })).ok, false)
  assert.throws(() => runDraw({ drawId: 's', targetBlockHeight: REAL_BLOCK_HEIGHT, blockHash: REAL_BLOCK_HASH, winnerCount: 2, rawEntries: entrants, expectedEntriesSha256: '' }), /expectedEntriesSha256/)
  await assert.rejects(() => fetchMainnetBlockHash(REAL_BLOCK_HEIGHT, { minSources: 0 }), /minSources/)
  await assert.rejects(() => fetchMainnetBlockHash(REAL_BLOCK_HEIGHT, { minSources: 3 }), /minSources/)
})

console.log(`\nALL ${passed} TESTS PASSED`)
