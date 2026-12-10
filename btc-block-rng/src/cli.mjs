#!/usr/bin/env node
/**
 * Vibe Coders Kit 05 — Bitcoin Block-Hash Deterministic RNG CLI (MIT License)
 *
 * Uses Node.js built-in strict parseArgs (zero npm dependencies).
 * Never calls process.exit() directly so open network/libuv handles close cleanly on Windows.
 *
 * Usage:
 *   node src/cli.mjs commit --entries raw.txt --draw-id wave02-interns --block 980200 --winners 100 --out commitment.json
 *   node src/cli.mjs draw   --commitment commitment.json [--block-hash <hex> | --online] --out result.json [--csv winners.csv]
 *   node src/cli.mjs verify --result result.json --commitment commitment.json [--entries raw.txt] (--online | --block-hash <hex> | --skip-chain-check)
 *   node src/cli.mjs block  <height>
 */

import fs from 'node:fs'
import path from 'node:path'
import { parseArgs as nodeParseArgs } from 'node:util'
import {
  createCommitment,
  fetchMainnetBlockHash,
  isPlainObject,
  parseEntrantsText,
  runDraw,
  sanitizeForTerminal,
  validateBlockHash,
  validateBlockHeight,
  validateCommitmentObject,
  validateDrawId,
  validateNormalizeMode,
  validateWinnerCount,
  verifyDrawResult,
} from './rng.mjs'

function usage() {
  console.log(`Vibe Coders Kit 05 — Bitcoin Block-Hash Deterministic RNG (MIT)

Commands:
  commit  Normalize, deduplicate & UTF-8 sort entrants and output a pre-commit manifest BEFORE the target block mines.
          --entries <file>           TXT, CSV, or JSON list of entrants (X handles or addresses)
          --draw-id <id>             Unique draw identifier (e.g. vibe-coders-wave02-intern-rng)
          --block <height>           Future unmined Bitcoin mainnet block height
          --winners <n>              Maximum number of winners to select (e.g. 100)
          [--mode handle|raw]        Normalization mode (default: handle -> strict X [a-z0-9_]{1,15})
          [--out commitment.json]    Write full pre-commit JSON manifest

  draw    Run the deterministic unbiased Fisher-Yates draw once the target Bitcoin block has mined.
          --commitment <file>        Pre-commit JSON (validated; or pass --entries, --draw-id, --block, --winners)
          --block-hash <hex>         64-char Bitcoin block hash (and/or --online to fetch & cross-verify from 2 explorers)
          [--online]                 Fetch & require exact agreement from mempool.space + blockstream.info
          [--allow-single-explorer]  Opt-in fallback if one explorer is down (prints explicit warning)
          [--out result.json]        Write auditable draw receipt JSON
          [--csv winners.csv]        Optional formula-safe RFC 4180 CSV export (rank,entry)
          [--allow-test-hash]        Allow synthetic non-PoW hash (testing only)

  verify  Independently reproduce and verify a published draw receipt (exit 0 = VERIFIED OK).
          --result <file>            Published result.json
          [--commitment <file>]      Pre-commit manifest (also supplies entrants if --entries is omitted)
          [--entries <file>]         Entrants file (commitment.json, JSON array, TXT, or CSV)
          --online                   Cross-check block hash live against BOTH mempool.space and blockstream.info
          --block-hash <hex>         Verify result.blockHash against an offline/local Bitcoin Core block hash
          --skip-chain-check         Explicitly verify deterministic math only without checking Bitcoin mainnet
          [--allow-single-explorer]  Opt-in fallback if one explorer is down (prints explicit warning)
          [--allow-test-hash]        Allow synthetic non-PoW hash (testing only)

  block   Fetch and cross-verify a Bitcoin mainnet block hash by height from mempool.space + blockstream.info.
          btc-block-rng block <height> [--allow-single-explorer]
`)
}

function readJson(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '')
  return JSON.parse(raw)
}

function writeFileEnsured(filePath, content) {
  fs.mkdirSync(path.dirname(path.resolve(filePath)), { recursive: true })
  fs.writeFileSync(filePath, content, 'utf8')
}

/**
 * RFC 4180 CSV escaping + spreadsheet formula-injection guard (=, +, -, @, tab, CR).
 */
function csvEscape(value) {
  let str = String(value)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`
  }
  return str
}

function formatConfs(confirmations) {
  if (confirmations === null || confirmations === undefined) return ''
  return `, ${confirmations} ${confirmations === 1 ? 'confirmation' : 'confirmations'}`
}

function parseCommandArgs(argv, options, allowPositionals = false) {
  // Reject duplicate flags (e.g. --block 1 --block 2) so silent last-wins cannot happen
  const seenFlags = new Set()
  const parsed = nodeParseArgs({
    args: argv,
    options: { help: { type: 'boolean', short: 'h' }, ...options },
    strict: true,
    allowPositionals,
    tokens: true,
  })
  for (const tok of parsed.tokens) {
    if (tok.kind === 'option') {
      if (seenFlags.has(tok.name)) {
        throw new Error(`Duplicate flag --${tok.name} is not allowed`)
      }
      seenFlags.add(tok.name)
    }
  }
  if (parsed.values.help) {
    usage()
    return null
  }
  for (const [key, spec] of Object.entries(options)) {
    if (spec.type === 'string' && parsed.values[key] !== undefined && parsed.values[key].trim() === '') {
      throw new Error(`Flag --${key} cannot be empty or whitespace-only`)
    }
  }
  return parsed
}

async function cmdCommit(argv) {
  const parsedArgs = parseCommandArgs(argv, {
    entries: { type: 'string' },
    'draw-id': { type: 'string' },
    block: { type: 'string' },
    winners: { type: 'string' },
    mode: { type: 'string' },
    out: { type: 'string' },
  })
  if (!parsedArgs) return
  const { values: flags } = parsedArgs

  if (!flags.entries || !flags['draw-id'] || !flags.block || !flags.winners) {
    throw new Error('commit requires --entries, --draw-id, --block, and --winners')
  }
  const mode = validateNormalizeMode(flags.mode || 'handle')
  const height = validateBlockHeight(flags.block)
  const winners = validateWinnerCount(flags.winners)
  const text = fs.readFileSync(flags.entries, 'utf8')
  const parsed = parseEntrantsText(text, mode)
  const commitment = createCommitment({
    drawId: flags['draw-id'],
    targetBlockHeight: height,
    winnerCount: winners,
    rawEntries: parsed.canonicalEntries,
    mode,
  })
  commitment.duplicatesRemoved = parsed.duplicatesRemoved
  commitment.blanksSkipped = parsed.blanksSkipped

  if (flags.out) {
    writeFileEnsured(flags.out, JSON.stringify(commitment, null, 2) + '\n')
  }

  console.log('=== PRE-COMMIT MANIFEST READY ===')
  console.log(`Protocol:          ${commitment.protocol}`)
  console.log(`Draw ID:           ${sanitizeForTerminal(commitment.drawId)}`)
  console.log(`Target BTC Block:  #${commitment.targetBlockHeight}`)
  console.log(`Winner Cap:        ${commitment.winnerCount}`)
  console.log(`Normalize Mode:    ${commitment.normalizeMode}`)
  console.log(`Unique Entrants:   ${commitment.entryCount} (removed ${commitment.duplicatesRemoved} dupes, ${commitment.blanksSkipped} blanks)`)
  console.log(`entriesSha256:     ${commitment.entriesSha256}`)
  console.log(`commitmentSha256:  ${commitment.commitmentSha256}`)
  if (flags.out) console.log(`Written to:        ${path.resolve(flags.out)}`)
  console.log(`Reminder:          Publish commitmentSha256 & commitment.json BEFORE Bitcoin block #${commitment.targetBlockHeight} is mined.`)
}

async function cmdDraw(argv) {
  const parsedArgs = parseCommandArgs(argv, {
    commitment: { type: 'string' },
    entries: { type: 'string' },
    'draw-id': { type: 'string' },
    block: { type: 'string' },
    winners: { type: 'string' },
    mode: { type: 'string' },
    'block-hash': { type: 'string' },
    online: { type: 'boolean' },
    'allow-single-explorer': { type: 'boolean' },
    'allow-test-hash': { type: 'boolean' },
    out: { type: 'string' },
    csv: { type: 'string' },
  })
  if (!parsedArgs) return
  const { values: flags } = parsedArgs

  let drawId = flags['draw-id']
  let targetBlockHeight = flags.block !== undefined ? validateBlockHeight(flags.block) : undefined
  let winnerCount = flags.winners !== undefined ? validateWinnerCount(flags.winners) : undefined
  let mode = flags.mode !== undefined ? validateNormalizeMode(flags.mode) : undefined
  let expectedEntriesSha256 = null
  let rawEntries

  if (flags.commitment !== undefined) {
    const c = readJson(flags.commitment)
    const cv = validateCommitmentObject(c)
    if (!cv.ok) {
      throw new Error(`Invalid commitment file:\n  - ${cv.errors.join('\n  - ')}`)
    }
    if (drawId !== undefined && validateDrawId(drawId) !== c.drawId) {
      throw new Error(`--draw-id (${drawId}) conflicts with commitment.drawId (${c.drawId})`)
    }
    if (targetBlockHeight !== undefined && targetBlockHeight !== c.targetBlockHeight) {
      throw new Error(`--block (${targetBlockHeight}) conflicts with commitment.targetBlockHeight (${c.targetBlockHeight})`)
    }
    if (winnerCount !== undefined && winnerCount !== c.winnerCount) {
      throw new Error(`--winners (${winnerCount}) conflicts with commitment.winnerCount (${c.winnerCount})`)
    }
    if (mode !== undefined && mode !== c.normalizeMode) {
      throw new Error(`--mode (${mode}) conflicts with commitment.normalizeMode (${c.normalizeMode})`)
    }
    drawId = c.drawId
    targetBlockHeight = c.targetBlockHeight
    winnerCount = c.winnerCount
    mode = c.normalizeMode
    expectedEntriesSha256 = c.entriesSha256
    if (Array.isArray(c.canonicalEntries)) {
      rawEntries = c.canonicalEntries
    }
  }
  mode = mode || 'handle'

  if (flags.entries !== undefined) {
    const parsed = parseEntrantsText(fs.readFileSync(flags.entries, 'utf8'), mode)
    rawEntries = parsed.canonicalEntries
  }
  if (!rawEntries || !drawId || targetBlockHeight === undefined || winnerCount === undefined) {
    throw new Error('draw requires --commitment (or --entries, --draw-id, --block, --winners)')
  }

  const allowTestHash = Boolean(flags['allow-test-hash'])
  let blockHash = flags['block-hash'] !== undefined ? validateBlockHash(flags['block-hash'], { allowTestHash }) : null
  let fetched = null

  if (flags.online) {
    fetched = await fetchMainnetBlockHash(targetBlockHeight, {
      minSources: flags['allow-single-explorer'] ? 1 : 2,
    })
    if (blockHash && blockHash !== fetched.blockHash) {
      throw new Error(
        `--block-hash (${blockHash}) does not match live Bitcoin mainnet block #${targetBlockHeight} (${fetched.blockHash})`,
      )
    }
    blockHash = fetched.blockHash
  }
  if (!blockHash) {
    throw new Error('draw requires --block-hash <64-hex> or --online')
  }

  const result = runDraw({
    drawId,
    targetBlockHeight,
    blockHash,
    winnerCount,
    rawEntries,
    mode,
    expectedEntriesSha256,
    allowTestHash,
  })

  if (flags.out) {
    writeFileEnsured(flags.out, JSON.stringify(result, null, 2) + '\n')
  }
  if (flags.csv) {
    const lines = ['rank,entry', ...result.winners.map((w) => `${w.rank},${csvEscape(w.entry)}`)]
    writeFileEnsured(flags.csv, lines.join('\n') + '\n')
  }

  console.log('=== BITCOIN BLOCK-HASH DRAW COMPLETE ===')
  console.log(`Draw ID:           ${sanitizeForTerminal(result.drawId)}`)
  console.log(`BTC Block:         #${result.targetBlockHeight}`)
  console.log(`Block Hash:        ${result.blockHash}`)
  console.log(`Entrants:          ${result.entryCount} (sha256: ${result.entriesSha256})`)
  console.log(`Winners Selected:  ${result.selectedWinnerCount} of ${result.requestedWinnerCount}`)
  console.log(`Seed SHA-256:      ${result.seedSha256}`)
  console.log(`Winners SHA-256:   ${result.winnersSha256}`)
  if (fetched) {
    console.log(`Explorers Agreed:  ${fetched.sourcesAgreed.join(' + ')}${formatConfs(fetched.confirmations)}`)
    for (const w of fetched.warnings) console.warn(`WARNING:           ${sanitizeForTerminal(w)}`)
  }
  if (flags.out) console.log(`Receipt JSON:      ${path.resolve(flags.out)}`)
  if (flags.csv) console.log(`Winners CSV:       ${path.resolve(flags.csv)}`)
}

async function cmdVerify(argv) {
  const parsedArgs = parseCommandArgs(argv, {
    result: { type: 'string' },
    entries: { type: 'string' },
    commitment: { type: 'string' },
    'block-hash': { type: 'string' },
    online: { type: 'boolean' },
    'skip-chain-check': { type: 'boolean' },
    'allow-single-explorer': { type: 'boolean' },
    'allow-test-hash': { type: 'boolean' },
  })
  if (!parsedArgs) return
  const { values: flags } = parsedArgs

  if (!flags.result) {
    throw new Error('verify requires --result <result.json> and --commitment <commitment.json> (or --entries <file>)')
  }
  if (flags.entries === undefined && flags.commitment === undefined) {
    throw new Error('verify requires --entries <file> and/or --commitment <commitment.json>')
  }

  const hasChainSource = Boolean(flags.online) || flags['block-hash'] !== undefined
  if (!hasChainSource && !flags['skip-chain-check']) {
    throw new Error(
      'verify requires --online or --block-hash <64-hex> to verify the Bitcoin block hash. ' +
        'Pass --skip-chain-check only to check deterministic math offline without chain verification.',
    )
  }
  if (hasChainSource && flags['skip-chain-check']) {
    throw new Error('Cannot combine --skip-chain-check with --online or --block-hash')
  }

  const result = readJson(flags.result)
  const hasCommitmentFlag = flags.commitment !== undefined
  const commitment = hasCommitmentFlag ? readJson(flags.commitment) : null

  if (!isPlainObject(result)) {
    console.error('VERIFICATION FAILED')
    console.error('  - Result file must contain a JSON object')
    process.exitCode = 1
    return
  }
  if (hasCommitmentFlag && !isPlainObject(commitment)) {
    console.error('VERIFICATION FAILED')
    console.error('  - Commitment file must contain a JSON object')
    process.exitCode = 1
    return
  }

  let rawEntries
  if (flags.entries !== undefined) {
    const parseMode = result.normalizeMode === 'handle' || result.normalizeMode === 'raw' ? result.normalizeMode : 'handle'
    const parsed = parseEntrantsText(fs.readFileSync(flags.entries, 'utf8'), parseMode)
    rawEntries = parsed.canonicalEntries
  } else if (isPlainObject(commitment) && Array.isArray(commitment.canonicalEntries)) {
    rawEntries = commitment.canonicalEntries
  } else {
    console.error('VERIFICATION FAILED')
    console.error('  - Commitment has no canonicalEntries; pass --entries <file>')
    process.exitCode = 1
    return
  }

  const verdict = await verifyDrawResult({
    result,
    rawEntries,
    commitment: hasCommitmentFlag ? commitment : null,
    expectedBlockHash: flags['block-hash'] ?? null,
    online: Boolean(flags.online),
    allowSingleExplorer: Boolean(flags['allow-single-explorer']),
    allowTestHash: Boolean(flags['allow-test-hash']),
  })

  if (verdict.ok) {
    const headline = flags['skip-chain-check'] ? 'MATH ONLY VERIFIED (CHAIN NOT CHECKED)' : 'VERIFIED OK'
    console.log(headline)
    console.log(`  Draw ID:           ${sanitizeForTerminal(result.drawId)}`)
    console.log(`  BTC Block:         #${result.targetBlockHeight} (${result.blockHash})`)
    console.log(`  Entrants:          ${result.entryCount} (entriesSha256: ${result.entriesSha256})`)
    if (hasCommitmentFlag) {
      console.log(`  commitmentSha256:  ${commitment.commitmentSha256} (compare against pre-block public post)`)
    }
    console.log(`  Winners:           ${result.selectedWinnerCount} (winnersSha256: ${result.winnersSha256})`)
    if (verdict.onlineCheck) {
      console.log(`  On-chain Check:    MATCHED (${verdict.onlineCheck.sourcesAgreed.join(' + ')}${formatConfs(verdict.onlineCheck.confirmations)})`)
      for (const w of verdict.onlineCheck.warnings) console.warn(`  WARNING:           ${sanitizeForTerminal(w)}`)
    } else if (flags['block-hash']) {
      console.log('  Block Hash Check:  MATCHED (--block-hash provided offline)')
    } else {
      console.log('  On-chain Check:    SKIPPED (--skip-chain-check passed; blockHash NOT verified against Bitcoin mainnet)')
    }
    process.exitCode = 0
  } else {
    console.error('VERIFICATION FAILED')
    for (const e of verdict.errors) console.error(`  - ${sanitizeForTerminal(e)}`)
    process.exitCode = 1
  }
}

async function cmdBlock(argv) {
  const parsedArgs = parseCommandArgs(argv, { 'allow-single-explorer': { type: 'boolean' } }, true)
  if (!parsedArgs) return
  const { positionals, values: flags } = parsedArgs
  if (positionals.length !== 1) throw new Error('Usage: btc-block-rng block <height> [--allow-single-explorer]')
  const res = await fetchMainnetBlockHash(validateBlockHeight(positionals[0]), {
    minSources: flags['allow-single-explorer'] ? 1 : 2,
  })
  const confStr = res.confirmations !== null ? ` (${res.confirmations} ${res.confirmations === 1 ? 'confirmation' : 'confirmations'})` : ''
  console.log(`Block #${res.height}: ${res.blockHash}${confStr}`)
  console.log(`Agreed sources: ${res.sourcesAgreed.join(' + ')}`)
  for (const w of res.warnings) console.warn(`WARNING: ${sanitizeForTerminal(w)}`)
}

async function main() {
  const argv = process.argv.slice(2)
  const cmd = argv[0]
  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') {
    usage()
    return
  }
  const rest = argv.slice(1)
  if (cmd === 'commit') await cmdCommit(rest)
  else if (cmd === 'draw') await cmdDraw(rest)
  else if (cmd === 'verify') await cmdVerify(rest)
  else if (cmd === 'block') await cmdBlock(rest)
  else {
    console.error(`Unknown command: ${sanitizeForTerminal(cmd)}`)
    usage()
    process.exitCode = 1
  }
}

main().catch((err) => {
  console.error(`ERROR: ${sanitizeForTerminal(err.message)}`)
  process.exitCode = 1
})
