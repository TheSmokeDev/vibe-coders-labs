#!/usr/bin/env node
/**
 * Vibe Coders Kit 04 — PQSB Ordinal Bunker CLI
 *
 * Opt-in Quantum Bunker Mode for Bitcoin Ordinals built on top of Espresso
 * Systems' Practical Quantum Safe Bitcoin (PQSB-segwit, unaffiliated).
 *
 * MIT License — Vibe Coders: Genesis (@OrdVibeHQ)
 */
import fs from 'node:fs';
import path from 'node:path';
import { parseArgs as nodeParseArgs } from 'node:util';
import {
  decodeSegwitAddress,
  hrpMatchesNetwork,
  normalizeNetwork,
  p2wshAddressFromWitnessScript,
  parseRawTx,
  sha256,
  strictHexToBuffer,
} from './btc-tx.mjs';
import {
  evaluateExitPreflight,
  evaluateLockPreflight,
  fetchAddressUsage,
  fetchOrdInscriptionState,
  HARD_MIN_BUFFER_SATS,
  isValidInscriptionId,
  PQSB_SEGWIT_LEVELS,
  RECOMMENDED_BUFFER_SATS,
  VIBE_CODERS_PARENT_ID,
} from './ordinals.mjs';
import {
  buildLockRecipes,
  runUpstreamNewLock,
  runUpstreamSpend,
} from './pqsb-driver.mjs';
import {
  getRebroadcastPayload,
  readVaultFile,
  recordSpendOnVault,
  sealVaultObject,
  shredPlaintextFile,
  unsealVaultObject,
  writeVaultFile,
} from './vault.mjs';
import { fetchTxHex, verifyBunkerCycle } from './verify-bunker.mjs';

const CLI_OPTIONS = {
  help: { type: 'boolean', short: 'h' },
  'pqsb-dir': { type: 'string' },
  out: { type: 'string' },
  in: { type: 'string' },
  vault: { type: 'string' },
  passphrase: { type: 'string' },
  'passphrase-file': { type: 'string' },
  inscription: { type: 'string' },
  'lock-address': { type: 'string' },
  'source-outpoint': { type: 'string' },
  buffer: { type: 'string' },
  'fee-rate': { type: 'string' },
  fee: { type: 'string' },
  to: { type: 'string' },
  level: { type: 'string' },
  network: { type: 'string' },
  'ord-url': { type: 'string' },
  'esplora-url': { type: 'string' },
  python: { type: 'string' },
  solver: { type: 'string' },
  'funding-txid': { type: 'string' },
  'spend-txid': { type: 'string' },
  'funding-hex': { type: 'string' },
  'spend-hex': { type: 'string' },
  'before-satpoint': { type: 'string' },
  'after-satpoint': { type: 'string' },
  'allow-parent': { type: 'boolean' },
  'allow-runes': { type: 'boolean' },
  'shred-input': { type: 'boolean' },
  'show-lock': { type: 'boolean' },
  force: { type: 'boolean' },
};

function resolvePassphrase(flags, required = true) {
  if (flags['passphrase-file']) {
    return fs.readFileSync(flags['passphrase-file'], 'utf8').replace(/\r?\n$/, '');
  }
  if (process.env.BUNKER_PASSPHRASE) {
    return process.env.BUNKER_PASSPHRASE;
  }
  if (flags.passphrase) {
    console.error(
      'WARNING: Passing --passphrase on CLI argv can leak to shell history and process lists. Prefer BUNKER_PASSPHRASE env var or --passphrase-file.',
    );
    return flags.passphrase;
  }
  if (required) {
    throw new Error('Missing passphrase: set BUNKER_PASSPHRASE env var or pass --passphrase-file <path>.');
  }
  return null;
}

function requireFlag(flags, key) {
  const val = flags[key];
  if (typeof val !== 'string' || val.trim() === '') {
    throw new Error(`Missing required option --${key}`);
  }
  return val.trim();
}

function printHelp() {
  console.log(`
Vibe Coders Kit 04 — PQSB Ordinal Bunker (MIT, zero vendored upstream code)
Experimental opt-in Quantum Bunker Mode for Bitcoin Ordinals using PQSB-segwit.

USAGE:
  node src/cli.mjs <command> [options]

PASSPHRASE INPUT (preferred order):
  1. --passphrase-file <path>
  2. BUNKER_PASSPHRASE environment variable
  3. --passphrase <str> (discouraged: leaks to shell history/process table)

COMMANDS:
  init            Generate a fresh PQSB-segwit lock via your local EspressoSystems/PQSB
                  clone and immediately seal it into an AES-256-GCM .bunker.enc vault.
                  Options: --pqsb-dir <path> --out <vault.bunker.enc> [--inscription <id>]
                           [--level 88] [--network main] [--allow-parent]

  preflight       Run live Ordinals FIFO safety checks (offset 0, 1 inscription, 0 runes,
                  unused PQSB P2WSH address, >= 30k sat buffer, Parent #126739508 guard).
                  Options: --inscription <id> --lock-address <bc1q...> [--buffer 30000]
                           [--level 88] [--network main] [--ord-url https://ordinals.com]
                           [--esplora-url https://mempool.space/api]

  lock-recipe     Print validated ord CLI & Sparrow Coin Control steps to bunker an Ordinal.
                  Options: --inscription <id> --lock-address <bc1q...> [--buffer 30000]
                           [--fee-rate 5] [--network main] [--source-outpoint tx:v]

  exit            Un-bunker an Ordinal from PQSB P2WSH back to your own Taproot (bc1p...)
                  using your local GPU/CPU solver. Verifies funding P2WSH before grinding
                  and verifies spend before sealing vault as spent. Refuses RBF re-grinding.
                  Options: --vault <vault.bunker.enc> --pqsb-dir <path>
                           --to <bc1p...> --fee <sats> [--inscription <id>]
                           [--ord-url ...] [--esplora-url ...] [--solver <path>]

  rotate          Rotate a bunkered Ordinal directly into a fresh unused PQSB P2WSH lock.
                  Same options as 'exit', with --to <fresh-bc1q...>.

  rebroadcast     Print the exact saved spend tx hex for safe identical-hex rebroadcasting
                  (NEVER re-grind / RBF a one-time PQSB lock). Passphrase authenticates GCM.
                  Options: --vault <vault.bunker.enc> [--passphrase-file <path>]

  seal            Encrypt an existing plaintext PQSB LOCK.json into a new .bunker.enc.
                  Refuses overwriting existing --out unless --force, and refuses --in === --out.
                  Options: --in <LOCK.json> --out <vault.bunker.enc> [--inscription <id>]
                           [--level 88] [--network main] [--shred-input] [--force]

  unseal          Verify passphrase & print safe metadata (pass --show-lock for redacted summary).
                  Options: --vault <vault.bunker.enc> [--show-lock]

  verify-bunker   Public-data-only verifier (ZERO secrets). Proves BIP-141 + P2WSH script
                  hash + PQSB-segwit pins structure + exact stack count + FIFO satpoint hop.
                  Options: --funding-txid <txid> --spend-txid <txid>
                           OR --funding-hex <file> --spend-hex <file>
                           [--network main] [--esplora-url https://mempool.space/api]
                           [--before-satpoint tx:v:0] [--after-satpoint tx:v:0]
`);
}

async function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
    printHelp();
    return;
  }

  const { values: flags } = nodeParseArgs({
    args: argv.slice(1),
    options: CLI_OPTIONS,
    strict: true,
    allowPositionals: false,
  });

  if (flags.help) {
    printHelp();
    return;
  }

  if (cmd === 'init') {
    const level = Number(flags.level ?? 88);
    const network = normalizeNetwork(flags.network ?? 'main');
    if (network === 'main' && !PQSB_SEGWIT_LEVELS[level]) {
      throw new Error(`REFUSED: Level ${level} is not approved for mainnet (use 80, 87, 88, or 95).`);
    }
    if (flags.inscription) {
      if (!isValidInscriptionId(flags.inscription)) {
        throw new Error(`Invalid --inscription: ${flags.inscription}`);
      }
      if (!flags['allow-parent'] && flags.inscription.toLowerCase() === VIBE_CODERS_PARENT_ID) {
        throw new Error('REFUSED: Parent #126739508 cannot be bound to an experimental PQSB vault without --allow-parent.');
      }
    }
    const outPath = requireFlag(flags, 'out');
    const passphrase = resolvePassphrase(flags, true);
    if (fs.existsSync(outPath)) throw new Error(`Vault file already exists: ${outPath}`);

    const { lockJson, lockAddress, stdout } = runUpstreamNewLock({
      pqsbDir: flags['pqsb-dir'],
      level,
      network,
      pythonBin: flags.python,
    });
    const envelope = sealVaultObject({
      lockJson,
      meta: {
        inscriptionId: flags.inscription ?? null,
        lockAddress,
        level,
        network,
      },
      passphrase,
    });
    writeVaultFile(outPath, envelope);
    console.log(
      JSON.stringify(
        { ok: true, vaultPath: path.resolve(outPath), lockAddress, level, network, upstream: stdout },
        null,
        2,
      ),
    );
    return;
  }

  if (cmd === 'preflight') {
    const inscription = requireFlag(flags, 'inscription');
    const lockAddress = requireFlag(flags, 'lock-address');
    const network = normalizeNetwork(flags.network ?? 'main');
    decodeSegwitAddress(lockAddress); // Validate before remote API calls

    const ordUrl = flags['ord-url'] || 'https://ordinals.com';
    const esploraUrl = flags['esplora-url'] || 'https://mempool.space/api';
    const inscriptionState = await fetchOrdInscriptionState(inscription, { ordUrl });
    const lockAddressUsage = await fetchAddressUsage(lockAddress, { esploraUrl });
    const result = evaluateLockPreflight({
      inscriptionState,
      lockAddress,
      lockAddressUsage,
      bufferSats: Number(flags.buffer ?? RECOMMENDED_BUFFER_SATS),
      level: Number(flags.level ?? 88),
      network,
      allowParent: Boolean(flags['allow-parent']),
      allowRunes: Boolean(flags['allow-runes']),
    });
    console.log(JSON.stringify(result, null, 2));
    if (!result.ok) process.exit(1);
    return;
  }

  if (cmd === 'lock-recipe') {
    const inscription = requireFlag(flags, 'inscription');
    const lockAddress = requireFlag(flags, 'lock-address');
    const network = normalizeNetwork(flags.network ?? 'main');
    const bufferSats = Number(flags.buffer ?? RECOMMENDED_BUFFER_SATS);
    const feeRateSatVb = Number(flags['fee-rate'] ?? 5);

    if (!isValidInscriptionId(inscription)) {
      throw new Error(`Invalid --inscription: ${inscription}`);
    }
    if (!flags['allow-parent'] && inscription.toLowerCase() === VIBE_CODERS_PARENT_ID) {
      throw new Error('REFUSED: Parent #126739508 must not be locked in experimental PQSB without --allow-parent.');
    }
    const decoded = decodeSegwitAddress(lockAddress);
    if (decoded.kind !== 'p2wsh') {
      throw new Error(`REFUSED: --lock-address must be a P2WSH (bc1q...) address, got ${decoded.kind}.`);
    }
    if (!hrpMatchesNetwork(decoded.hrp, network)) {
      throw new Error(`REFUSED: --lock-address HRP (${decoded.hrp}) does not match network (${network}).`);
    }
    if (!Number.isInteger(bufferSats) || bufferSats < HARD_MIN_BUFFER_SATS) {
      throw new Error(`REFUSED: --buffer must be an integer >= ${HARD_MIN_BUFFER_SATS} sats.`);
    }
    if (!Number.isFinite(feeRateSatVb) || feeRateSatVb < 1) {
      throw new Error(`REFUSED: --fee-rate must be >= 1 sat/vB.`);
    }

    const recipes = buildLockRecipes({
      inscriptionId: inscription,
      lockAddress,
      bufferSats,
      feeRateSatVb,
      sourceOutpoint: flags['source-outpoint'] ?? null,
    });
    console.log(JSON.stringify(recipes, null, 2));
    return;
  }

  if (cmd === 'exit' || cmd === 'rotate') {
    const vaultPath = requireFlag(flags, 'vault');
    const toAddress = requireFlag(flags, 'to');
    const feeSats = Number(requireFlag(flags, 'fee'));
    const passphrase = resolvePassphrase(flags, true);

    const envelope = readVaultFile(vaultPath);
    const { lockJson, meta } = unsealVaultObject(envelope, passphrase);
    const network = normalizeNetwork(meta.network || lockJson.network || 'main');
    const expectedLockAddress = p2wshAddressFromWitnessScript(lockJson.script, network);
    const targetInscription = flags.inscription || meta.inscriptionId;
    if (!targetInscription) {
      throw new Error('Missing --inscription (and vault metadata has no bound inscriptionId).');
    }

    const ordUrl = flags['ord-url'] || 'https://ordinals.com';
    const esploraUrl = flags['esplora-url'] || 'https://mempool.space/api';
    const currentInscriptionState = await fetchOrdInscriptionState(targetInscription, { ordUrl });
    const destinationUsage =
      cmd === 'rotate' ? await fetchAddressUsage(toAddress, { esploraUrl }) : null;

    const pre = evaluateExitPreflight({
      vaultMeta: meta,
      lockJson,
      expectedLockAddress,
      currentInscriptionState,
      destinationAddress: toAddress,
      destinationUsage,
      feeSats,
      mode: cmd,
      network,
      allowRunes: Boolean(flags['allow-runes']),
    });
    if (!pre.ok) {
      console.error(JSON.stringify(pre, null, 2));
      process.exit(1);
    }

    // S0-2: Verify funding tx output BEFORE launching GPU grind
    const fundingHex = await fetchTxHex(currentInscriptionState.txid, { esploraUrl });
    const parsedFunding = parseRawTx(fundingHex);
    const fundedOut = parsedFunding.outputs[currentInscriptionState.vout];
    const expectedSpk = Buffer.concat([
      Buffer.from([0x00, 0x20]),
      sha256(strictHexToBuffer(lockJson.script, 'lockJson.script')),
    ]);
    if (!fundedOut || !fundedOut.scriptPubKey.equals(expectedSpk)) {
      throw new Error(
        `REFUSED BEFORE GRIND: Funding output ${currentInscriptionState.outpoint} does NOT pay this vault's P2WSH scriptPubKey (${expectedLockAddress}).`,
      );
    }
    if (fundedOut.value !== currentInscriptionState.valueSats) {
      throw new Error(
        `REFUSED BEFORE GRIND: Funding output value (${fundedOut.value} sats) disagrees with ord value (${currentInscriptionState.valueSats} sats).`,
      );
    }

    const { spendHex, txid, stdout } = await runUpstreamSpend({
      pqsbDir: flags['pqsb-dir'],
      lockJson,
      outpoint: currentInscriptionState.outpoint,
      amountSats: currentInscriptionState.valueSats,
      toAddress,
      feeSats,
      fundingHex,
      pythonBin: flags.python,
      solverBin: flags.solver,
    });

    // S0-2: Verify spend BEFORE permanently marking vault as spent
    const verify = verifyBunkerCycle({
      fundingHex,
      spendHex,
      network,
      expectedInscriptionSatpointBefore: currentInscriptionState.satpoint,
    });
    if (!verify.ok) {
      console.error(JSON.stringify({ ok: false, error: 'Spend failed post-grind verification; vault NOT marked spent.', verification: verify }, null, 2));
      process.exit(1);
    }

    const updated = recordSpendOnVault(envelope, {
      txid,
      spendHex,
      lockOutpoint: currentInscriptionState.outpoint,
      passphrase,
    });
    writeVaultFile(vaultPath, updated);

    console.log(
      JSON.stringify(
        {
          ok: true,
          mode: cmd,
          txid,
          spendHex,
          verification: verify,
          upstream: stdout,
        },
        null,
        2,
      ),
    );
    return;
  }

  if (cmd === 'rebroadcast') {
    const vaultPath = requireFlag(flags, 'vault');
    const passphrase = resolvePassphrase(flags, false);
    const envelope = readVaultFile(vaultPath);
    console.log(JSON.stringify(getRebroadcastPayload(envelope, { passphrase }), null, 2));
    return;
  }

  if (cmd === 'seal') {
    const inPath = requireFlag(flags, 'in');
    const outPath = requireFlag(flags, 'out');
    if (path.resolve(inPath) === path.resolve(outPath)) {
      throw new Error('REFUSED: --in and --out cannot point to the exact same file.');
    }
    if (fs.existsSync(outPath) && !flags.force) {
      throw new Error(`REFUSED: Vault file already exists: ${outPath} (pass --force to overwrite).`);
    }
    const passphrase = resolvePassphrase(flags, true);
    const lockJson = JSON.parse(fs.readFileSync(inPath, 'utf8'));
    if (!lockJson || typeof lockJson.script !== 'string') {
      throw new Error('Input JSON is not a valid PQSB lock file (missing hex "script").');
    }
    const network = normalizeNetwork(flags.network || lockJson.network || 'main');
    const derivedAddress = p2wshAddressFromWitnessScript(lockJson.script, network);
    if (flags['lock-address'] && flags['lock-address'].toLowerCase() !== derivedAddress.toLowerCase()) {
      throw new Error(
        `REFUSED: --lock-address (${flags['lock-address']}) does not match SHA-256(lockJson.script) (${derivedAddress}).`,
      );
    }

    const envelope = sealVaultObject({
      lockJson,
      meta: {
        inscriptionId: flags.inscription ?? null,
        lockAddress: derivedAddress,
        level: Number(flags.level ?? 88),
        network,
      },
      passphrase,
    });
    writeVaultFile(outPath, envelope);
    if (flags['shred-input']) shredPlaintextFile(inPath);
    console.log(JSON.stringify({ ok: true, sealed: path.resolve(outPath), lockAddress: derivedAddress }, null, 2));
    return;
  }

  if (cmd === 'unseal') {
    const vaultPath = requireFlag(flags, 'vault');
    const passphrase = resolvePassphrase(flags, true);
    const envelope = readVaultFile(vaultPath);
    const { meta, lockJson } = unsealVaultObject(envelope, passphrase);
    const output = {
      ok: true,
      meta,
      lockSummary: {
        lock: lockJson.lock,
        network: lockJson.network,
        pins: lockJson.pins,
        commitments: lockJson.scalars?.length ?? null,
        spentBy: lockJson.spent_by ?? null,
      },
    };
    if (flags['show-lock']) {
      output.lockPublicDetails = {
        limits: lockJson.limits ?? null,
        scriptBytes: typeof lockJson.script === 'string' ? lockJson.script.length / 2 : null,
        derivedAddress:
          typeof lockJson.script === 'string'
            ? p2wshAddressFromWitnessScript(lockJson.script, meta.network || lockJson.network || 'main')
            : null,
        note: 'Secret scalars and private key remain redacted from stdout for safety.',
      };
    }
    console.log(JSON.stringify(output, null, 2));
    return;
  }

  if (cmd === 'verify-bunker') {
    const esploraUrl = flags['esplora-url'] || 'https://mempool.space/api';
    const network = normalizeNetwork(flags.network ?? 'main');
    const fundingHex = flags['funding-hex']
      ? fs.readFileSync(flags['funding-hex'], 'utf8').trim()
      : await fetchTxHex(requireFlag(flags, 'funding-txid'), { esploraUrl });
    const spendHex = flags['spend-hex']
      ? fs.readFileSync(flags['spend-hex'], 'utf8').trim()
      : await fetchTxHex(requireFlag(flags, 'spend-txid'), { esploraUrl });

    const report = verifyBunkerCycle({
      fundingHex,
      spendHex,
      network,
      expectedInscriptionSatpointBefore: flags['before-satpoint'] ?? null,
      expectedInscriptionSatpointAfter: flags['after-satpoint'] ?? null,
    });
    console.log(JSON.stringify(report, null, 2));
    if (!report.ok) process.exit(1);
    return;
  }

  throw new Error(`Unknown command: ${cmd}. Run --help for usage.`);
}

main().catch((err) => {
  console.error(`ERROR: ${err.message}`);
  process.exit(1);
});
