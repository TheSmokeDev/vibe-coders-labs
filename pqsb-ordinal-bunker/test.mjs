/**
 * Automated test suite for Kit 04: PQSB Ordinal Bunker.
 *
 * Covers every Ordinals FIFO trap ("how you lose your Ordinal"), one-time
 * signature RBF ban, fail-closed indexer parsing, encrypted AES-256-GCM vault
 * tamper & tag-truncation resistance, cloud GPU secret-leak guard, CLI safety
 * guards, and public-data-only P2WSH PQSB verification.
 *
 * Writes ONLY to isolated OS temp directories. Never mutates repo files.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  decodeSegwitAddress,
  encodeSegwitAddress,
  inspectPqsbWitnessScript,
  parseRawTx,
  sha256,
} from './src/btc-tx.mjs';
import {
  evaluateExitPreflight,
  evaluateLockPreflight,
  parseAddressUsageResponse,
  parseOrdOutputResponse,
  VIBE_CODERS_PARENT_ID,
} from './src/ordinals.mjs';
import { assertLocalEnvironment, buildLockRecipes, detectSolverBinary } from './src/pqsb-driver.mjs';
import {
  getRebroadcastPayload,
  readVaultFile,
  recordSpendOnVault,
  sealVaultObject,
  shredPlaintextFile,
  unsealVaultObject,
  writeVaultFile,
} from './src/vault.mjs';
import { verifyBunkerCycle } from './src/verify-bunker.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.join(HERE, 'src', 'cli.mjs');

let passed = 0;
function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  ok   ${name}`);
  } catch (err) {
    console.error(`  FAIL ${name}\n       ${err.message}`);
    process.exitCode = 1;
  }
}

function writeVarInt(n) {
  if (n < 0xfd) return Buffer.from([n]);
  const b = Buffer.alloc(3);
  b[0] = 0xfd;
  b.writeUInt16LE(n, 1);
  return b;
}

/**
 * Build a minimal synthetic SegWit funding + spend tx pair whose witnessScript
 * structurally matches a PQSB-segwit pins lock (79 commitments, 9 positions, 4 pins).
 */
function buildSyntheticPqsbPair({
  fundingValue = 30_000,
  exitValue = 25_000,
  tamperHash = false,
  exitToP2wsh = false,
  exitOpReturn = false,
  nonEmptyScriptSig = false,
  futureLocktime = false,
  badWitnessCount = false,
} = {}) {
  const parts = [];
  for (let i = 0; i < 79; i++) {
    parts.push(Buffer.from([20]), crypto.createHash('ripemd160').update(`c${i}`).digest());
  }
  for (let i = 0; i < 9; i++) {
    parts.push(Buffer.from([0xa9, 0x88])); // OP_HASH160 OP_EQUALVERIFY
    if (i < 4) parts.push(Buffer.from([0xa6, 0x88])); // OP_RIPEMD160 OP_EQUALVERIFY
  }
  for (let i = 0; i < 9; i++) {
    parts.push(Buffer.from([0x82, 0x88, 0xab, 0xad, 0xad, 0xad, 0xad]));
  }
  const pubkey = Buffer.concat([Buffer.from([0x02]), crypto.randomBytes(32)]);
  parts.push(Buffer.from([33]), pubkey, Buffer.from([0xac]));
  const witnessScript = Buffer.concat(parts);

  const scriptHash = tamperHash ? crypto.randomBytes(32) : sha256(witnessScript);
  const fundingSpk = Buffer.concat([Buffer.from([0x00, 0x20]), scriptHash]);

  const valBuf = Buffer.alloc(8);
  valBuf.writeBigInt64LE(BigInt(fundingValue), 0);
  const fundingRaw = Buffer.concat([
    Buffer.from('02000000', 'hex'),
    Buffer.from([1]),
    Buffer.alloc(32, 0xaa),
    Buffer.from('00000000', 'hex'),
    Buffer.from([0]),
    Buffer.from('ffffffff', 'hex'),
    Buffer.from([1]),
    valBuf,
    writeVarInt(fundingSpk.length),
    fundingSpk,
    Buffer.from('00000000', 'hex'),
  ]);
  const fundingParsed = parseRawTx(fundingRaw);

  const exitProg = crypto.randomBytes(32);
  const exitSpk = exitOpReturn
    ? Buffer.from('6a04deadbeef', 'hex')
    : Buffer.concat([Buffer.from([exitToP2wsh ? 0x00 : 0x51, 0x20]), exitProg]);
  const exitValBuf = Buffer.alloc(8);
  exitValBuf.writeBigInt64LE(BigInt(exitValue), 0);

  // Expected witness items for 9 positions, 4 pins: 1 + 5*9 + 4 = 50 stack items + witnessScript = 51 total
  const witnessItems = [];
  const stackCount = badWitnessCount ? 2 : 50;
  for (let i = 0; i < stackCount; i++) witnessItems.push(Buffer.alloc(33, i + 1));
  witnessItems.push(witnessScript);

  const witnessParts = [writeVarInt(witnessItems.length)];
  for (const item of witnessItems) {
    witnessParts.push(writeVarInt(item.length), item);
  }

  const seqBuf = Buffer.alloc(4);
  seqBuf.writeUInt32LE(0x80000001, 0);
  const ltBuf = Buffer.alloc(4);
  ltBuf.writeUInt32LE(futureLocktime ? 4_000_000_000 : 500_000_042, 0);
  const scriptSig = nonEmptyScriptSig ? Buffer.from('0101', 'hex') : Buffer.alloc(0);

  const spendRaw = Buffer.concat([
    Buffer.from('02000000', 'hex'),
    Buffer.from([0x00, 0x01]),
    Buffer.from([1]),
    Buffer.from(fundingParsed.txid, 'hex').reverse(),
    Buffer.from('00000000', 'hex'),
    writeVarInt(scriptSig.length),
    scriptSig,
    seqBuf,
    Buffer.from([1]),
    exitValBuf,
    writeVarInt(exitSpk.length),
    exitSpk,
    ...witnessParts,
    ltBuf,
  ]);

  return {
    fundingHex: fundingRaw.toString('hex'),
    spendHex: spendRaw.toString('hex'),
    fundingTxid: fundingParsed.txid,
    spendTxid: parseRawTx(spendRaw).txid,
    bunkerAddress: encodeSegwitAddress('main', 0, scriptHash),
    exitAddress: exitOpReturn ? null : encodeSegwitAddress('main', exitToP2wsh ? 0 : 1, exitProg),
    witnessScriptHex: witnessScript.toString('hex'),
  };
}

console.log('Running Kit 04 (PQSB Ordinal Bunker) hardened test suite...\n');

const sampleP2wsh = encodeSegwitAddress('main', 0, crypto.randomBytes(32));
const freshRotateP2wsh = encodeSegwitAddress('main', 0, crypto.randomBytes(32));
const testNetP2wsh = encodeSegwitAddress('test', 0, crypto.randomBytes(32));
const sampleTaproot = 'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6';
const sampleInscId = `${'11'.repeat(32)}i0`;
const sampleTxid = '22'.repeat(32);

test('Bech32 P2WSH & Bech32m Taproot decode cleanly, reject bad checksums & non-hex tx parsing', () => {
  const d1 = decodeSegwitAddress(sampleP2wsh);
  assert.equal(d1.kind, 'p2wsh');
  const d2 = decodeSegwitAddress(sampleTaproot);
  assert.equal(d2.kind, 'p2tr');
  assert.throws(() => decodeSegwitAddress(`${sampleTaproot.slice(0, -1)}q`), /checksum/i);
  // S1-5: reject trailing non-hex & non-minimal CompactSize
  assert.throws(() => parseRawTx('0200000001ZZZZ'), /hexadecimal/i);
  assert.throws(() => parseRawTx('02000000fd0100' + '00'.repeat(50)), /Non-minimal CompactSize/i);
});

test('Lock preflight PASSES on mainnet and testnet/signet (S1-4 HRP matching)', () => {
  const mainRes = evaluateLockPreflight({
    inscriptionState: {
      inscriptionId: sampleInscId,
      satpoint: `${sampleTxid}:0:0`,
      valueSats: 546,
      inscriptionsInUtxo: [sampleInscId],
      runesInUtxo: [],
    },
    lockAddress: sampleP2wsh,
    lockAddressUsage: { isUnused: true, txCount: 0, fundedTxoCount: 0 },
    bufferSats: 30_000,
    level: 88,
    network: 'main',
  });
  assert.equal(mainRes.ok, true, mainRes.errors.join('; '));

  const testRes = evaluateLockPreflight({
    inscriptionState: {
      inscriptionId: sampleInscId,
      satpoint: `${sampleTxid}:0:0`,
      valueSats: 546,
      inscriptionsInUtxo: [sampleInscId],
      runesInUtxo: [],
    },
    lockAddress: testNetP2wsh,
    lockAddressUsage: { isUnused: true, txCount: 0, fundedTxoCount: 0 },
    bufferSats: 30_000,
    level: 88,
    network: 'test',
  });
  assert.equal(testRes.ok, true, testRes.errors.join('; '));
});

test('NEGATIVE (T3): Refuses non-zero satpoint offset & unbound 0-sat UTXO', () => {
  const res = evaluateLockPreflight({
    inscriptionState: {
      inscriptionId: sampleInscId,
      satpoint: `${sampleTxid}:0:546`,
      valueSats: 0,
      inscriptionsInUtxo: [sampleInscId],
      runesInUtxo: [],
    },
    lockAddress: sampleP2wsh,
    lockAddressUsage: { isUnused: true, txCount: 0 },
    bufferSats: 30_000,
    level: 88,
  });
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => /offset is 546/i.test(e)));
  assert.ok(res.errors.some((e) => /unbound/i.test(e)));
});

test('NEGATIVE (S0-3 Fail-Closed Indexers): Refuses missing inscriptions array, spent UTXO, unindexed Runes, malformed Esplora', () => {
  assert.throws(
    () => parseOrdOutputResponse(sampleInscId, { satpoint: `${sampleTxid}:0:0` }, { spent: true, inscriptions: [sampleInscId] }),
    /already spent/i,
  );
  assert.throws(
    () => parseOrdOutputResponse(sampleInscId, { satpoint: `${sampleTxid}:0:0` }, { spent: false, inscriptions: null }),
    /fail-closed/i,
  );
  const unindexedRunes = parseOrdOutputResponse(
    sampleInscId,
    { satpoint: `${sampleTxid}:0:0` },
    { spent: false, value: 546, inscriptions: [sampleInscId], runes: null },
  );
  assert.equal(unindexedRunes.runesInUtxo, null);
  const pre = evaluateLockPreflight({
    inscriptionState: unindexedRunes,
    lockAddress: sampleP2wsh,
    lockAddressUsage: { isUnused: true, txCount: 0 },
  });
  assert.equal(pre.ok, false);
  assert.ok(pre.errors.some((e) => /Runes state is unindexed/i.test(e)));

  // Array runes must extract actual names, not index '0'
  const arrRunes = parseOrdOutputResponse(
    sampleInscId,
    { satpoint: `${sampleTxid}:0:0` },
    { spent: false, value: 546, inscriptions: [sampleInscId], runes: ['UNCOMMON•GOODS'] },
  );
  assert.deepEqual(arrRunes.runesInUtxo, ['UNCOMMON•GOODS']);

  // Malformed Esplora {} must throw instead of returning isUnused: true
  assert.throws(() => parseAddressUsageResponse(sampleP2wsh, {}), /fail-closed/i);
});

test('NEGATIVE (T2, T4, T11, Parent Guard): Refuses double-funding, weak level, low buffer, Taproot lock, Parent #126739508', () => {
  const res = evaluateLockPreflight({
    inscriptionState: {
      inscriptionId: VIBE_CODERS_PARENT_ID,
      satpoint: `${sampleTxid}:0:0`,
      valueSats: 546,
      inscriptionsInUtxo: [VIBE_CODERS_PARENT_ID],
      runesInUtxo: [],
    },
    lockAddress: sampleTaproot,
    lockAddressUsage: { isUnused: false, txCount: 1 },
    bufferSats: 546,
    level: 64,
  });
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => /Parent #126739508/i.test(e)));
  assert.ok(res.errors.some((e) => /P2WSH/i.test(e)));
  assert.ok(res.errors.some((e) => /NEVER fund a one-time PQSB lock address twice/i.test(e)));
  assert.ok(res.errors.some((e) => /not approved for mainnet/i.test(e)));
  assert.ok(res.errors.some((e) => /below hard minimum/i.test(e)));
});

test('NEGATIVE (S0-2 & T1 & S1-6): Exit rejects wrong vault address, mismatched inscriptionId, lockJson.spent_by RBF, and UPPERCASE self-rotate', () => {
  // Wrong address + mismatched inscriptionId + lockJson.spent_by
  const wrongOwner = evaluateExitPreflight({
    vaultMeta: { lockAddress: sampleP2wsh, inscriptionId: sampleInscId, level: 88 },
    lockJson: { spent_by: '44'.repeat(32) },
    expectedLockAddress: sampleP2wsh,
    currentInscriptionState: {
      inscriptionId: `${'99'.repeat(32)}i0`,
      address: sampleTaproot,
      satpoint: `${sampleTxid}:0:0`,
      valueSats: 30_000,
      inscriptionsInUtxo: [`${'99'.repeat(32)}i0`],
      runesInUtxo: [],
    },
    destinationAddress: sampleTaproot,
    feeSats: 4_000,
    mode: 'exit',
  });
  assert.equal(wrongOwner.ok, false);
  assert.ok(wrongOwner.errors.some((e) => /RBF BANNED/i.test(e)));
  assert.ok(wrongOwner.errors.some((e) => /NOT this vault's PQSB lock address/i.test(e)));
  assert.ok(wrongOwner.errors.some((e) => /does not match vault inscriptionId/i.test(e)));

  // Uppercase Bech32 self-rotate bypass must be blocked
  const upperSelf = evaluateExitPreflight({
    vaultMeta: { lockAddress: sampleP2wsh, inscriptionId: sampleInscId, level: 88 },
    expectedLockAddress: sampleP2wsh,
    currentInscriptionState: {
      inscriptionId: sampleInscId,
      address: sampleP2wsh,
      satpoint: `${sampleTxid}:0:0`,
      valueSats: 30_000,
      inscriptionsInUtxo: [sampleInscId],
      runesInUtxo: [],
    },
    destinationAddress: sampleP2wsh.toUpperCase(),
    destinationUsage: { isUnused: true, txCount: 0 },
    feeSats: 4_000,
    mode: 'rotate',
  });
  assert.equal(upperSelf.ok, false);
  assert.ok(upperSelf.errors.some((e) => /same PQSB lock address/i.test(e)));
});

test('Exit & Rotation preflight PASS for valid owner-verified Taproot exit & fresh P2WSH rotation', () => {
  const exitRes = evaluateExitPreflight({
    vaultMeta: { lockAddress: sampleP2wsh, inscriptionId: sampleInscId, level: 88 },
    expectedLockAddress: sampleP2wsh,
    currentInscriptionState: {
      inscriptionId: sampleInscId,
      address: sampleP2wsh,
      satpoint: `${sampleTxid}:0:0`,
      valueSats: 30_000,
      inscriptionsInUtxo: [sampleInscId],
      runesInUtxo: [],
    },
    destinationAddress: sampleTaproot,
    feeSats: 4_000,
    mode: 'exit',
  });
  assert.equal(exitRes.ok, true, exitRes.errors.join('; '));

  const rotRes = evaluateExitPreflight({
    vaultMeta: { lockAddress: sampleP2wsh, inscriptionId: sampleInscId, level: 88 },
    expectedLockAddress: sampleP2wsh,
    currentInscriptionState: {
      inscriptionId: sampleInscId,
      address: sampleP2wsh,
      satpoint: `${sampleTxid}:0:0`,
      valueSats: 30_000,
      inscriptionsInUtxo: [sampleInscId],
      runesInUtxo: [],
    },
    destinationAddress: freshRotateP2wsh,
    destinationUsage: { isUnused: true, txCount: 0 },
    feeSats: 4_000,
    mode: 'rotate',
  });
  assert.equal(rotRes.ok, true, rotRes.errors.join('; '));
});

test('S0-1 & S1-1 Vault Hardening: binds spentByTxid/savedSpendHex in AAD, rejects 4-byte truncated GCM tag, verifies rebroadcast txid', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqsb-kit04-vault-'));
  try {
    const pass = 'vibe-coders-bunker-passphrase-2026!';
    const pair = buildSyntheticPqsbPair();
    const lockJson = {
      lock: 'p2wsh-pins',
      network: 'main',
      pins: 4,
      scalars: ['aa'.repeat(32)],
      key: 'bb'.repeat(32),
      script: pair.witnessScriptHex,
      spent_by: null,
    };
    const env = sealVaultObject({
      lockJson,
      meta: { inscriptionId: sampleInscId, lockAddress: pair.bunkerAddress, level: 88, network: 'main' },
      passphrase: pass,
    });
    const vaultPath = path.join(tmpDir, 'test.bunker.enc');
    writeVaultFile(vaultPath, env);
    const loaded = readVaultFile(vaultPath);

    // S1-1: Truncated 4-byte GCM authTag MUST fail
    const shortTag = structuredClone(loaded);
    shortTag.cipher.authTagHex = shortTag.cipher.authTagHex.slice(0, 8);
    assert.throws(() => unsealVaultObject(shortTag, pass), /auth tag length/i);

    // Record real spend -> authenticated rebroadcast succeeds
    const spentEnv = recordSpendOnVault(loaded, {
      txid: pair.spendTxid,
      spendHex: pair.spendHex,
      lockOutpoint: `${pair.fundingTxid}:0`,
      passphrase: pass,
    });
    const rebroadcast = getRebroadcastPayload(spentEnv, { passphrase: pass });
    assert.equal(rebroadcast.authenticated, true);
    assert.equal(rebroadcast.txid, pair.spendTxid);

    // S0-1: Clearing spentByTxid or mutating savedSpendHex MUST break GCM AAD!
    const wipedSpend = structuredClone(spentEnv);
    wipedSpend.meta.spentByTxid = null;
    wipedSpend.meta.savedSpendHex = null;
    assert.throws(() => unsealVaultObject(wipedSpend, pass), /tampered/i);

    const fakeRebroadcast = structuredClone(spentEnv);
    fakeRebroadcast.meta.savedSpendHex = pair.fundingHex; // valid tx hex, wrong txid
    assert.throws(() => getRebroadcastPayload(fakeRebroadcast), /does not match spentByTxid/i);
    assert.throws(() => getRebroadcastPayload(fakeRebroadcast, { passphrase: pass }), /tampered/i);

    // RBF different spend refused
    const pair2 = buildSyntheticPqsbPair({ exitValue: 24_000 });
    assert.throws(
      () => recordSpendOnVault(spentEnv, { txid: pair2.spendTxid, spendHex: pair2.spendHex, passphrase: pass }),
      /RBF BANNED/i,
    );

    // Shred plaintext regular file
    const plain = path.join(tmpDir, 'LOCK.json');
    fs.writeFileSync(plain, '{"secret":"test"}');
    assert.equal(shredPlaintextFile(plain), true);
    assert.equal(fs.existsSync(plain), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('S0-4 & S1-3 & S1-6 CLI Hardening: seal refuses overwrite & --in === --out; lock-recipe validates inputs & emits --fee-rate', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqsb-kit04-cli-'));
  try {
    const pair = buildSyntheticPqsbPair();
    const inFile = path.join(tmpDir, 'LOCK.json');
    const outFile = path.join(tmpDir, 'vault.bunker.enc');
    fs.writeFileSync(inFile, JSON.stringify({ lock: 'p2wsh-pins', network: 'main', script: pair.witnessScriptHex }));

    // Refuse --in === --out
    const same = spawnSync(process.execPath, [CLI_PATH, 'seal', '--in', inFile, '--out', inFile, '--shred-input'], {
      env: { ...process.env, BUNKER_PASSPHRASE: 'vibe-coders-cli-test-pass-2026!' },
      encoding: 'utf8',
    });
    assert.notEqual(same.status, 0);
    assert.equal(fs.existsSync(inFile), true, 'Original file must survive refused same-path seal');

    // First seal succeeds
    const first = spawnSync(process.execPath, [CLI_PATH, 'seal', '--in', inFile, '--out', outFile], {
      env: { ...process.env, BUNKER_PASSPHRASE: 'vibe-coders-cli-test-pass-2026!' },
      encoding: 'utf8',
    });
    assert.equal(first.status, 0, first.stderr);

    // Second seal to existing --out refused without --force
    const overwrite = spawnSync(process.execPath, [CLI_PATH, 'seal', '--in', inFile, '--out', outFile], {
      env: { ...process.env, BUNKER_PASSPHRASE: 'vibe-coders-cli-test-pass-2026!' },
      encoding: 'utf8',
    });
    assert.notEqual(overwrite.status, 0);
    assert.match(overwrite.stderr, /already exists/i);

    // lock-recipe with no flags MUST fail (not print undefined)
    const emptyRecipe = spawnSync(process.execPath, [CLI_PATH, 'lock-recipe'], { encoding: 'utf8' });
    assert.notEqual(emptyRecipe.status, 0);

    // Valid lock-recipe emits --fee-rate and "sat"
    const goodRecipe = buildLockRecipes({
      inscriptionId: sampleInscId,
      lockAddress: sampleP2wsh,
      bufferSats: 30_000,
      feeRateSatVb: 4,
    });
    assert.match(goodRecipe.ordCliCommand, /ord wallet send --fee-rate 4 --postage "30000 sat"/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('NEGATIVE (T9 Cloud Guard) & platform-aware solver detection', () => {
  assert.throws(() => assertLocalEnvironment({ COLAB_RELEASE_TAG: 'release-2026' }), /CLOUD SECRET LEAK GUARD/i);
  assert.throws(() => assertLocalEnvironment({ MODAL_TASK_ID: 'ta-123' }), /CLOUD SECRET LEAK GUARD/i);
  assert.doesNotThrow(() => assertLocalEnvironment({}));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqsb-solver-detect-'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'solver'));
    fs.writeFileSync(path.join(tmpDir, 'solver', 'search.exe'), 'fake-win');
    fs.writeFileSync(path.join(tmpDir, 'solver', 'search'), 'fake-linux');
    assert.ok(detectSolverBinary(tmpDir, null, 'linux')?.endsWith(`${path.sep}search`));
    assert.ok(detectSolverBinary(tmpDir, null, 'win32')?.endsWith(`${path.sep}search.exe`));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('S1-2 Public-data-only verifyBunkerCycle passes valid PQSB and REJECTS OP_RETURN, non-empty scriptSig, future locktime, bad witness count, and hex hashing bug', () => {
  const pair = buildSyntheticPqsbPair({ fundingValue: 30_000, exitValue: 25_000 });
  const report = verifyBunkerCycle({
    fundingHex: pair.fundingHex,
    spendHex: pair.spendHex,
    network: 'main',
    expectedInscriptionSatpointBefore: `${pair.fundingTxid}:0:0`,
    expectedInscriptionSatpointAfter: `${pair.spendTxid}:0:0`,
  });
  assert.equal(report.ok, true, JSON.stringify(report.checks.filter((c) => !c.passed)));

  // S1-2: inspectPqsbWitnessScript must hash bytes identically for Buffer and hex string
  const fromBuf = inspectPqsbWitnessScript(Buffer.from(pair.witnessScriptHex, 'hex'));
  const fromHex = inspectPqsbWitnessScript(pair.witnessScriptHex);
  assert.equal(fromHex.witnessProgramHex, fromBuf.witnessProgramHex);

  // OP_RETURN burn rejected
  const burn = buildSyntheticPqsbPair({ exitOpReturn: true });
  assert.equal(verifyBunkerCycle({ fundingHex: burn.fundingHex, spendHex: burn.spendHex }).ok, false);

  // Non-empty scriptSig rejected (BIP-141)
  const badSig = buildSyntheticPqsbPair({ nonEmptyScriptSig: true });
  assert.equal(verifyBunkerCycle({ fundingHex: badSig.fundingHex, spendHex: badSig.spendHex }).ok, false);

  // Year-2096 unmineable nLockTime rejected
  const futureLt = buildSyntheticPqsbPair({ futureLocktime: true });
  assert.equal(verifyBunkerCycle({ fundingHex: futureLt.fundingHex, spendHex: futureLt.spendHex }).ok, false);

  // Wrong witness stack count rejected
  const badStack = buildSyntheticPqsbPair({ badWitnessCount: true });
  assert.equal(verifyBunkerCycle({ fundingHex: badStack.fundingHex, spendHex: badStack.spendHex }).ok, false);

  // Under-buffered rotation (< 10k sats) rejected
  const lowRot = buildSyntheticPqsbPair({ exitToP2wsh: true, fundingValue: 12_000, exitValue: 5_000 });
  assert.equal(verifyBunkerCycle({ fundingHex: lowRot.fundingHex, spendHex: lowRot.spendHex }).ok, false);

  // Healthy rotation passes
  const okRot = buildSyntheticPqsbPair({ exitToP2wsh: true, fundingValue: 30_000, exitValue: 25_000 });
  const rotReport = verifyBunkerCycle({ fundingHex: okRot.fundingHex, spendHex: okRot.spendHex });
  assert.equal(rotReport.ok, true);
  assert.equal(rotReport.exitAction, 'bunker-rotation');
});

// Optional live fixture test against Espresso's public mainnet pins-88-1 tx hex if local clone exists
const localMainnetDir = path.join(
  process.env.PQSB_DIR || path.join(os.homedir(), '.pqsb-bench'),
  'pqai-btc-everything',
  'implementation-app',
  'mainnet',
);
const pinsFundPath = path.join(localMainnetDir, 'pins-88-1-funding.hex');
const pinsSpendPath = path.join(localMainnetDir, 'pins-88-1-spend.hex');
if (fs.existsSync(pinsFundPath) && fs.existsSync(pinsSpendPath)) {
  test('LIVE MAINNET FIXTURE: Public-data verifier validates Espresso Block 978,542 PQSB-segwit Level 88 spend', () => {
    const report = verifyBunkerCycle({
      fundingHex: fs.readFileSync(pinsFundPath, 'utf8'),
      spendHex: fs.readFileSync(pinsSpendPath, 'utf8'),
      network: 'main',
    });
    assert.equal(report.ok, true, JSON.stringify(report.checks.filter((c) => !c.passed), null, 2));
    assert.equal(report.pqsb.variant, 'pqsb-segwit-pins');
    assert.equal(report.pqsb.commitments, 79);
    assert.equal(report.pqsb.positions, 9);
    assert.equal(report.pqsb.pins, 4);
    assert.equal(report.pqsb.nonPushOps, 201);
    assert.equal(report.spendVsize, 1060);
    console.log(
      `       -> verified mainnet spend ${report.spendTxid} (${report.spendVsize} vB, ${report.feeRateSatVb} sat/vB, ${report.pqsb.nonPushOps} ops)`,
    );
  });
}

console.log(`\n${passed} tests passed.${process.exitCode ? ' SOME TESTS FAILED.' : ''}`);
