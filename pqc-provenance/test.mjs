import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  buildArchive3kMerkleTree,
  buildGenesisMerkleTree,
  buildInclusionProof,
  canonicalJson,
  hashLeaf,
  hashLeafAsync,
  hexToBytes,
  sha256Hex,
  sha256HexAsync,
  utf8ToBytes,
  verifyPositionedInclusionProof,
  verifyPositionedInclusionProofAsync,
} from './src/merkle.mjs';
import {
  ALGORITHM_ID,
  BUNDLED_DATASET_PATHS,
  DEFAULT_PATHS,
  EXPECTED_CREATOR_VAULT,
  EXPECTED_PARENT_ID,
  EXPECTED_PARENT_NUMBER,
  FIPS_CONTEXT_STRING,
  KIT_ROOT,
  MANIFEST_VERSION,
  MONOREPO_DATASET_PATHS,
  PROTOCOL_ID,
  generateSignedManifest,
  loadOrGenerateKeypair,
} from './src/sign.mjs';
import { verifyManifest } from './src/verify.mjs';
import { DEFAULT_HTML_OUTPUT, buildWebVerifier } from './src/build-web-verifier.mjs';
import { createDemoServer } from './demo/server.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

let passed = 0;

async function runTest(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`[PASS] ${name}`);
  } catch (err) {
    console.error(`[FAIL] ${name}`);
    console.error(err);
    process.exit(1);
  }
}

console.log('=== Vibe Coders PQC Provenance v2 Automated Test Suite ===\n');

// Isolate ALL mutating test artifacts in an OS temp directory so npm test NEVER overwrites output/
const scratchDir = mkdtempSync(join(tmpdir(), 'vibecoders-pqc-test-'));
const tmpKeyPath = join(scratchDir, 'test-key.local.json');
const tmpManifestPath = join(scratchDir, 'provenance-pqc-manifest.json');
const tmpMinManifestPath = join(scratchDir, 'provenance-pqc-manifest.min.json');
const tmpHtmlPath = join(scratchDir, 'pqc-verifier.html');

try {
  // 1. Fresh keypair generation stores 32-byte FIPS 204 seed and signs valid v2 manifest in temp dir
  let generatedManifest;
  await runTest('Fresh sign.mjs generates 32B seed keypair and valid v2 ML-DSA-65 manifest (isolated tmpdir)', () => {
    const res = generateSignedManifest({
      keyPath: tmpKeyPath,
      manifestPath: tmpManifestPath,
      minManifestPath: tmpMinManifestPath,
      rotate: true,
    });
    generatedManifest = res.manifest;

    assert.equal(existsSync(tmpKeyPath), true, 'Temp key file should exist');
    const storedKey = JSON.parse(readFileSync(tmpKeyPath, 'utf8'));
    assert.equal(storedKey.seedBytes, 32);
    assert.equal(hexToBytes(storedKey.seedHex).length, 32);

    // Reloading keypair must verify seed derivation matches publicKey/secretKey
    const reloaded = loadOrGenerateKeypair(tmpKeyPath, { rotate: false });
    assert.equal(reloaded.hasSeed, true);
    assert.equal(reloaded.generated, false);

    assert.equal(existsSync(tmpManifestPath), true, 'Pretty manifest should exist');
    assert.equal(existsSync(tmpMinManifestPath), true, 'Minified L1 manifest should exist');
    const onDisk = JSON.parse(readFileSync(tmpManifestPath, 'utf8'));
    const onDiskMinRaw = readFileSync(tmpMinManifestPath, 'utf8');
    assert.ok(onDiskMinRaw.length < readFileSync(tmpManifestPath, 'utf8').length, 'Minified manifest must be smaller');
    assert.deepEqual(JSON.parse(onDiskMinRaw), onDisk, 'Minified manifest must parse identically');

    assert.equal(onDisk.manifestVersion, MANIFEST_VERSION);
    assert.equal(onDisk.algorithm, ALGORITHM_ID);
    assert.equal(onDisk.fipsContext, FIPS_CONTEXT_STRING);
    assert.equal(onDisk.payload.protocol, PROTOCOL_ID);
    assert.equal(onDisk.payload.parentInscriptionNumber, EXPECTED_PARENT_NUMBER);
    assert.equal(onDisk.payload.parentInscriptionId, EXPECTED_PARENT_ID);
    assert.equal(onDisk.payload.creatorVault, EXPECTED_CREATOR_VAULT);
    assert.equal(onDisk.payload.genesisCount, 150);
    assert.equal(onDisk.payload.archiveCount, 3000);

    // Exact NIST FIPS 204 ML-DSA-65 lengths
    assert.equal(onDisk.publicKeyBytes, 1952);
    assert.equal(onDisk.signatureBytes, 3309);
    assert.equal(hexToBytes(onDisk.publicKeyHex).length, 1952);
    assert.equal(hexToBytes(onDisk.signatureHex).length, 3309);

    // Sample proofs include #20, #1500, #2993 with full Wave 02+ traits on archive #1500
    const genesisNums = onDisk.sampleProofs.genesis.map((p) => p.coderNumber);
    const archiveNums = onDisk.sampleProofs.archive3k.map((p) => p.coderNumber);
    assert.deepEqual(genesisNums, [20, 2993]);
    assert.deepEqual(archiveNums, [20, 1500, 2993]);
    const slot1500 = onDisk.sampleProofs.archive3k.find((p) => p.coderNumber === 1500);
    assert.equal(typeof slot1500.record.hd, 'string', 'Archive v2 record must commit head trait (hd)');
    assert.equal(typeof slot1500.record.ho, 'string', 'Archive v2 record must commit hoodie trait (ho)');
  });

  // 2. CLI verify.mjs exits with code 0 on temp manifest (with pinned fingerprint) AND on bundled datasets
  await runTest('CLI src/verify.mjs exits 0 on valid v2 manifest with pinned fingerprint and bundled datasets', () => {
    const proc = spawnSync(
      process.execPath,
      [
        resolve(__dirname, 'src', 'verify.mjs'),
        '--manifest',
        tmpManifestPath,
        '--genesis',
        BUNDLED_DATASET_PATHS.genesisPath,
        '--catalog',
        BUNDLED_DATASET_PATHS.catalogPath,
        '--expected-fingerprint',
        generatedManifest.publicKeyFingerprint,
      ],
      { cwd: KIT_ROOT, encoding: 'utf8' }
    );
    assert.equal(proc.status, 0, `Expected exit 0, got ${proc.status}\nstdout:\n${proc.stdout}\nstderr:\n${proc.stderr}`);
    assert.match(proc.stdout, /ALL CHECKS PASSED/);
  });

  // 3. Tampering with 1 byte of payload, Merkle root, signature, OR wrong FIPS 204 context fails verification
  await runTest('Tampering payload, roots, signature, or wrong FIPS 204 context fails ml_dsa65.verify() and CLI', () => {
    const pk = hexToBytes(generatedManifest.publicKeyHex);
    const sig = hexToBytes(generatedManifest.signatureHex);
    const validPayloadBytes = utf8ToBytes(canonicalJson(generatedManifest.payload));
    const ctxBytes = utf8ToBytes(FIPS_CONTEXT_STRING);

    assert.equal(ml_dsa65.verify(sig, validPayloadBytes, pk, { context: ctxBytes }), true, 'Baseline verify must pass');

    // Wrong or empty FIPS 204 context MUST fail
    assert.equal(ml_dsa65.verify(sig, validPayloadBytes, pk), false, 'Empty FIPS 204 context must fail');
    assert.equal(
      ml_dsa65.verify(sig, validPayloadBytes, pk, { context: utf8ToBytes('wrong-context') }),
      false,
      'Mismatched FIPS 204 context must fail'
    );

    // 1-byte payload mutation
    const tamperedPayloadBytes = validPayloadBytes.slice();
    tamperedPayloadBytes[tamperedPayloadBytes.length - 2] ^= 0x01;
    assert.equal(ml_dsa65.verify(sig, tamperedPayloadBytes, pk, { context: ctxBytes }), false);

    // 1-char genesisMerkleRoot tamper
    const tamperedGenesisRootManifest = structuredClone(generatedManifest);
    const oldRoot = tamperedGenesisRootManifest.payload.genesisMerkleRoot;
    tamperedGenesisRootManifest.payload.genesisMerkleRoot = (oldRoot[0] === 'a' ? 'b' : 'a') + oldRoot.slice(1);
    assert.equal(verifyManifest({ manifestObject: tamperedGenesisRootManifest }).ok, false);

    // 1-char archive3kMerkleRoot tamper
    const tamperedArchiveRootManifest = structuredClone(generatedManifest);
    const oldArch = tamperedArchiveRootManifest.payload.archive3kMerkleRoot;
    tamperedArchiveRootManifest.payload.archive3kMerkleRoot = (oldArch[0] === 'a' ? 'b' : 'a') + oldArch.slice(1);
    assert.equal(verifyManifest({ manifestObject: tamperedArchiveRootManifest }).ok, false);

    // 1-bit signature tamper
    const tamperedSig = sig.slice();
    tamperedSig[100] ^= 0x01;
    assert.equal(ml_dsa65.verify(tamperedSig, validPayloadBytes, pk, { context: ctxBytes }), false);

    // CLI exits 1 on tampered manifest
    const tmpTamperedPath = join(scratchDir, 'tampered-manifest.json');
    writeFileSync(tmpTamperedPath, JSON.stringify(tamperedGenesisRootManifest, null, 2), 'utf8');
    const proc = spawnSync(process.execPath, [resolve(__dirname, 'src', 'verify.mjs'), '--manifest', tmpTamperedPath], {
      cwd: KIT_ROOT,
      encoding: 'utf8',
    });
    assert.equal(proc.status, 1, `Expected CLI exit 1 on tampered manifest, got ${proc.status}`);
  });

  // 4. Positioned Merkle proofs bind leafIndex/leafCount AND full Wave 02+ traits
  await runTest('Positioned Merkle proofs reject leafIndex spoofing and commit Wave 02+ fighter traits', async () => {
    const genesisTree = buildGenesisMerkleTree(DEFAULT_PATHS.genesisPath);
    const archiveTree = buildArchive3kMerkleTree(DEFAULT_PATHS.catalogPath);

    // Cross-check Node crypto vs SubtleCrypto SHA-256 parity
    const sampleText = canonicalJson(genesisTree.records[0]);
    assert.equal(await sha256HexAsync(utf8ToBytes(sampleText)), sha256Hex(sampleText));
    assert.equal(await hashLeafAsync(genesisTree.records[0]), hashLeaf(genesisTree.records[0]));

    for (const idx of [0, 1, 74, 75, 148, 149]) {
      const proof = buildInclusionProof(genesisTree.leaves, idx);
      const leaf = genesisTree.leaves[idx];
      assert.equal(verifyPositionedInclusionProof(leaf, proof, genesisTree.root, idx, genesisTree.count), true);
      assert.equal(await verifyPositionedInclusionProofAsync(leaf, proof, genesisTree.root, idx, genesisTree.count), true);

      // Spoofing leafIndex to a neighbor index MUST fail positioned check!
      const wrongIdx = idx === 0 ? 1 : idx - 1;
      assert.equal(verifyPositionedInclusionProof(leaf, proof, genesisTree.root, wrongIdx, genesisTree.count), false);
      assert.equal(await verifyPositionedInclusionProofAsync(leaf, proof, genesisTree.root, wrongIdx, genesisTree.count), false);
    }

    // Mutating Wave 02+ fighter-determining head trait (hd) MUST change leaf hash & archive3kMerkleRoot
    const idx1500 = 1499;
    const origRec = archiveTree.records[idx1500];
    const tamperedTraitRec = { ...origRec, hd: String(origRec.hd) + ' [FORGED]' };
    assert.notEqual(hashLeaf(tamperedTraitRec), archiveTree.leaves[idx1500], 'Mutating hd trait must change archive leaf hash');

    const mutatedCatalog = JSON.parse(readFileSync(DEFAULT_PATHS.catalogPath, 'utf8'));
    mutatedCatalog.items[idx1500].hd = 'Forged Final Boss';
    const tmpCatalogPath = join(scratchDir, 'catalog-mutated.json');
    writeFileSync(tmpCatalogPath, JSON.stringify(mutatedCatalog), 'utf8');
    const mutatedTree = buildArchive3kMerkleTree(tmpCatalogPath);
    assert.notEqual(mutatedTree.root, archiveTree.root, 'Mutating Wave 02+ trait must change archive3kMerkleRoot');

    // Mutating leafIndex inside manifest sampleProofs MUST fail verifyManifest
    const spoofedLeafIdx = structuredClone(generatedManifest);
    spoofedLeafIdx.sampleProofs.genesis[0].leafIndex = 1;
    assert.equal(verifyManifest({ manifestObject: spoofedLeafIdx }).ok, false);
  });

  // 5. Build standalone HTML web verifier with SHA-256 CSP digests (zero unsafe-inline) in temp dir
  await runTest('build-web-verifier.mjs builds standalone HTML with strict SHA-256 CSP digests and zero unsafe-inline', async () => {
    const res = await buildWebVerifier({
      manifestPath: tmpManifestPath,
      htmlOutputPath: tmpHtmlPath,
    });
    assert.equal(existsSync(tmpHtmlPath), true);
    assert.ok(res.htmlBytes > 20000);

    const html = readFileSync(tmpHtmlPath, 'utf8');
    assert.equal(html.includes('unsafe-inline'), false, 'HTML must NOT use unsafe-inline in CSP');
    assert.equal(html.includes('audited pure-JS'), false, 'HTML must NOT falsely claim @noble/post-quantum is audited');
    assert.ok(html.includes(`style-src 'sha256-${res.styleHash}'`));
    assert.ok(html.includes(`script-src 'sha256-${res.scriptHash}'`));
    assert.ok(html.includes("base-uri 'none'; form-action 'none'"));

    // Independently recompute SHA-256 hashes directly from extracted <style> and executable <script> tags
    const styleMatch = html.match(/<style>([\s\S]*?)<\/style>/);
    const scriptMatches = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
    assert.ok(styleMatch, 'Must contain inline <style>');
    assert.equal(scriptMatches.length, 1, 'Must contain exactly 1 executable inline <script>');
    const computedStyleHash = createHash('sha256').update(styleMatch[1], 'utf8').digest('base64');
    const computedScriptHash = createHash('sha256').update(scriptMatches[0][1], 'utf8').digest('base64');
    assert.equal(computedStyleHash, res.styleHash, 'Style SHA-256 hash must match exact tag body');
    assert.equal(computedScriptHash, res.scriptHash, 'Script SHA-256 hash must match exact tag body');
  });

  // 6. Security hygiene, MIT LICENSE, and standalone data parity
  await runTest('.gitignore ignores keys/, MIT LICENSE exists, and bundled datasets match monorepo', () => {
    const gitignore = readFileSync(resolve(KIT_ROOT, '.gitignore'), 'utf8');
    assert.match(gitignore, /^node_modules\/?$/m);
    assert.match(gitignore, /^keys\/?$/m);
    assert.equal(existsSync(resolve(KIT_ROOT, 'LICENSE')), true, 'MIT LICENSE file must exist');
    assert.match(readFileSync(resolve(KIT_ROOT, 'LICENSE'), 'utf8'), /MIT License/);

    assert.equal(existsSync(BUNDLED_DATASET_PATHS.genesisPath), true, 'Bundled genesis-collection.json must exist');
    assert.equal(existsSync(BUNDLED_DATASET_PATHS.catalogPath), true, 'Bundled catalog-3k.json must exist');
    if (existsSync(MONOREPO_DATASET_PATHS.genesisPath)) {
      assert.equal(
        sha256Hex(readFileSync(BUNDLED_DATASET_PATHS.genesisPath)),
        sha256Hex(readFileSync(MONOREPO_DATASET_PATHS.genesisPath)),
        'Bundled genesis-collection.json must stay synced with monorepo'
      );
    }
    if (existsSync(MONOREPO_DATASET_PATHS.catalogPath)) {
      assert.equal(
        sha256Hex(readFileSync(BUNDLED_DATASET_PATHS.catalogPath)),
        sha256Hex(readFileSync(MONOREPO_DATASET_PATHS.catalogPath)),
        'Bundled catalog-3k.json must stay synced with monorepo'
      );
    }
  });

  // 7. Strict dash ban: zero em-dashes (U+2014) or en-dashes (U+2013)
  await runTest('Zero em-dashes or en-dashes in README.md, verifier HTML, and all source files', () => {
    const filesToScan = [
      resolve(KIT_ROOT, 'README.md'),
      tmpHtmlPath,
      resolve(KIT_ROOT, 'package.json'),
      resolve(KIT_ROOT, 'src', 'merkle-core.mjs'),
      resolve(KIT_ROOT, 'src', 'merkle.mjs'),
      resolve(KIT_ROOT, 'src', 'sign.mjs'),
      resolve(KIT_ROOT, 'src', 'verify.mjs'),
      resolve(KIT_ROOT, 'src', 'web-verifier-client.mjs'),
      resolve(KIT_ROOT, 'src', 'build-web-verifier.mjs'),
      resolve(KIT_ROOT, 'demo', 'server.mjs'),
      resolve(KIT_ROOT, 'test.mjs'),
    ];
    if (existsSync(DEFAULT_HTML_OUTPUT)) {
      filesToScan.push(DEFAULT_HTML_OUTPUT);
    }

    const bannedRe = /[\u2013\u2014]/;
    for (const filePath of filesToScan) {
      const content = readFileSync(filePath, 'utf8');
      assert.equal(bannedRe.test(content), false, `Found banned em-dash or en-dash in ${filePath}`);
    }
  });

  // 8. Adversarial security regression tests (key substitution, extra keys, spoofing, malformed proofs, strict hex)
  await runTest('Adversarial checks: key substitution, extra payload keys, metadata spoofing, strict hex', () => {
    const attacker = ml_dsa65.keygen();
    const ctxBytes = utf8ToBytes(FIPS_CONTEXT_STRING);

    const forged = structuredClone(generatedManifest);
    forged.payload.injectedBackdoorField = 'ATTACKER_SIGNED_THIS';
    const forgedPayloadBytes = utf8ToBytes(canonicalJson(forged.payload));
    const forgedSig = ml_dsa65.sign(forgedPayloadBytes, attacker.secretKey, { context: ctxBytes });
    forged.publicKeyHex = Buffer.from(attacker.publicKey).toString('hex');
    forged.signatureHex = Buffer.from(forgedSig).toString('hex');
    forged.publicKeyFingerprint = sha256Hex(attacker.publicKey);
    forged.payloadSha256 = sha256Hex(forgedPayloadBytes);
    assert.equal(verifyManifest({ manifestObject: forged }).ok, false);

    const subKey = structuredClone(generatedManifest);
    const cleanBytes = utf8ToBytes(canonicalJson(subKey.payload));
    const subSig = ml_dsa65.sign(cleanBytes, attacker.secretKey, { context: ctxBytes });
    subKey.publicKeyHex = Buffer.from(attacker.publicKey).toString('hex');
    subKey.signatureHex = Buffer.from(subSig).toString('hex');
    subKey.publicKeyFingerprint = sha256Hex(attacker.publicKey);
    assert.equal(
      verifyManifest({
        manifestObject: subKey,
        expectedPublicKeyFingerprint: generatedManifest.publicKeyFingerprint,
      }).ok,
      false
    );
    assert.equal(
      verifyManifest({
        manifestObject: generatedManifest,
        expectedPublicKeyFingerprint: generatedManifest.publicKeyFingerprint,
      }).ok,
      true
    );

    const badCtxMeta = structuredClone(generatedManifest);
    badCtxMeta.fipsContext = 'wrong-ctx';
    assert.equal(verifyManifest({ manifestObject: badCtxMeta }).ok, false);

    const malformedProofs = structuredClone(generatedManifest);
    malformedProofs.sampleProofs = { genesis: [null], archive3k: [{}] };
    assert.equal(verifyManifest({ manifestObject: malformedProofs }).ok, false);

    const upperHex = structuredClone(generatedManifest);
    upperHex.signatureHex = ' ' + upperHex.signatureHex.toUpperCase() + ' ';
    assert.equal(verifyManifest({ manifestObject: upperHex }).ok, false);

    assert.equal(canonicalJson([1, , 3]), '[1,null,3]');
  });

  // 9. Demo server serves isolated scratchDir cleanly with SHA-256 CSP header (zero unsafe-inline) and blocks traversal
  await runTest('demo/server.mjs serves SHA-256 CSP header and blocks traversal, backslashes, ADS, and bad methods', async () => {
    const server = createDemoServer({ outputDir: scratchDir });
    await new Promise((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
    const addr = server.address();
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const homeRes = await fetch(`${baseUrl}/`);
      assert.equal(homeRes.status, 200);
      assert.match(homeRes.headers.get('content-type') || '', /text\/html/);
      const cspHeader = homeRes.headers.get('content-security-policy') || '';
      assert.match(cspHeader, /default-src 'none'/);
      assert.match(cspHeader, /script-src 'sha256-/);
      assert.equal(cspHeader.includes('unsafe-inline'), false);
      assert.equal(homeRes.headers.get('referrer-policy'), 'no-referrer');

      const manifestRes = await fetch(`${baseUrl}/provenance-pqc-manifest.json`);
      assert.equal(manifestRes.status, 200);
      const manifestJson = await manifestRes.json();
      assert.equal(manifestJson.payload.genesisCount, 150);

      const traversalRes = await fetch(`${baseUrl}/..%2Fkeys%2Fml-dsa-65-secret.local.json`);
      assert.equal(traversalRes.status, 403);
      assert.equal(traversalRes.headers.get('x-content-type-options'), 'nosniff');

      const backslashRes = await fetch(`${baseUrl}/a%5c..%5cpqc-verifier.html`);
      assert.equal(backslashRes.status, 403);

      const adsRes = await fetch(`${baseUrl}/pqc-verifier.html::$DATA`);
      assert.equal(adsRes.status, 403);

      const postRes = await fetch(`${baseUrl}/`, { method: 'POST' });
      assert.equal(postRes.status, 405);
    } finally {
      await new Promise((resolveClose) => server.close(resolveClose));
    }
  });

  console.log(`\nALL ${passed} AUTOMATED TESTS PASSED (ZERO PRODUCTION OUTPUT FILES MODIFIED).`);
} finally {
  rmSync(scratchDir, { recursive: true, force: true });
}
