import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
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
  verifyInclusionProof,
  verifyInclusionProofAsync,
} from './src/merkle.mjs';
import {
  ALGORITHM_ID,
  DEFAULT_PATHS,
  EXPECTED_CREATOR_VAULT,
  EXPECTED_PARENT_ID,
  EXPECTED_PARENT_NUMBER,
  KIT_ROOT,
  PROTOCOL_ID,
  generateSignedManifest,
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

console.log('=== Vibe Coders PQC Provenance Automated Test Suite ===\n');

// 1. Fresh sign.mjs run produces valid provenance-pqc-manifest.json
let generatedManifest;
await runTest('Fresh sign.mjs produces valid ML-DSA-65 manifest with 150 Genesis + 3000 Archive', () => {
  const res = generateSignedManifest();
  generatedManifest = res.manifest;

  assert.equal(existsSync(DEFAULT_PATHS.manifestPath), true, 'Manifest file should exist');
  const onDisk = JSON.parse(readFileSync(DEFAULT_PATHS.manifestPath, 'utf8'));

  assert.equal(onDisk.algorithm, ALGORITHM_ID);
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

  // Sample proofs include #20, #1500, #2993
  const genesisNums = onDisk.sampleProofs.genesis.map((p) => p.coderNumber);
  const archiveNums = onDisk.sampleProofs.archive3k.map((p) => p.coderNumber);
  assert.deepEqual(genesisNums, [20, 2993]);
  assert.deepEqual(archiveNums, [20, 1500, 2993]);
});

// 2. CLI verify.mjs exits with code 0 on valid manifest
await runTest('CLI src/verify.mjs exits 0 on valid signed manifest', () => {
  const proc = spawnSync(process.execPath, [resolve(__dirname, 'src', 'verify.mjs')], {
    cwd: KIT_ROOT,
    encoding: 'utf8',
  });
  assert.equal(proc.status, 0, `Expected exit 0, got ${proc.status}\nstdout:\n${proc.stdout}\nstderr:\n${proc.stderr}`);
  assert.match(proc.stdout, /ALL CHECKS PASSED/);
});

// 3. Tampering with 1 byte of payload, Merkle root, or signature causes ml_dsa65.verify() to return false
await runTest('Tampering 1 byte in payload, Merkle root, or signature fails ml_dsa65.verify() and CLI', () => {
  const pk = hexToBytes(generatedManifest.publicKeyHex);
  const sig = hexToBytes(generatedManifest.signatureHex);
  const validPayloadBytes = utf8ToBytes(canonicalJson(generatedManifest.payload));

  assert.equal(ml_dsa65.verify(sig, validPayloadBytes, pk), true, 'Baseline ML-DSA-65 verify must pass');

  // 3a. Flip 1 byte in canonical payload bytes
  const tamperedPayloadBytes = validPayloadBytes.slice();
  tamperedPayloadBytes[tamperedPayloadBytes.length - 2] ^= 0x01;
  assert.equal(ml_dsa65.verify(sig, tamperedPayloadBytes, pk), false, '1-byte payload mutation must fail');

  // 3b. Flip 1 hex char in genesisMerkleRoot
  const tamperedGenesisRootManifest = structuredClone(generatedManifest);
  const oldRoot = tamperedGenesisRootManifest.payload.genesisMerkleRoot;
  tamperedGenesisRootManifest.payload.genesisMerkleRoot = (oldRoot[0] === 'a' ? 'b' : 'a') + oldRoot.slice(1);
  const badRootBytes = utf8ToBytes(canonicalJson(tamperedGenesisRootManifest.payload));
  assert.equal(ml_dsa65.verify(sig, badRootBytes, pk), false, '1-char genesisMerkleRoot tamper must fail');
  assert.equal(verifyManifest({ manifestObject: tamperedGenesisRootManifest }).ok, false);

  // 3c. Flip 1 hex char in archive3kMerkleRoot
  const tamperedArchiveRootManifest = structuredClone(generatedManifest);
  const oldArch = tamperedArchiveRootManifest.payload.archive3kMerkleRoot;
  tamperedArchiveRootManifest.payload.archive3kMerkleRoot = (oldArch[0] === 'a' ? 'b' : 'a') + oldArch.slice(1);
  const badArchBytes = utf8ToBytes(canonicalJson(tamperedArchiveRootManifest.payload));
  assert.equal(ml_dsa65.verify(sig, badArchBytes, pk), false, '1-char archive3kMerkleRoot tamper must fail');
  assert.equal(verifyManifest({ manifestObject: tamperedArchiveRootManifest }).ok, false);

  // 3d. Flip 1 bit in signature
  const tamperedSig = sig.slice();
  tamperedSig[100] ^= 0x01;
  assert.equal(ml_dsa65.verify(tamperedSig, validPayloadBytes, pk), false, '1-bit signature tamper must fail');

  // 3e. Verify CLI exits 1 on tampered manifest file
  const tmpTamperedPath = resolve(KIT_ROOT, 'output', '.tmp-tampered-test.json');
  try {
    writeFileSync(tmpTamperedPath, JSON.stringify(tamperedGenesisRootManifest, null, 2), 'utf8');
    const proc = spawnSync(process.execPath, [resolve(__dirname, 'src', 'verify.mjs'), '--manifest', tmpTamperedPath], {
      cwd: KIT_ROOT,
      encoding: 'utf8',
    });
    assert.equal(proc.status, 1, `Expected CLI exit 1 on tampered manifest, got ${proc.status}`);
  } finally {
    if (existsSync(tmpTamperedPath)) unlinkSync(tmpTamperedPath);
  }
});

// 4. Merkle inclusion proof verification (sync + SubtleCrypto async) passes on valid leaves and fails on modified leaves
await runTest('Merkle inclusion proofs verify across Node crypto and SubtleCrypto, and fail on tampering', async () => {
  const genesisTree = buildGenesisMerkleTree(DEFAULT_PATHS.genesisPath);
  const archiveTree = buildArchive3kMerkleTree(DEFAULT_PATHS.catalogPath);

  // Cross-check Node node:crypto vs Web Crypto SubtleCrypto SHA-256 parity
  const sampleText = canonicalJson(genesisTree.records[0]);
  assert.equal(await sha256HexAsync(utf8ToBytes(sampleText)), sha256Hex(sampleText));
  assert.equal(await hashLeafAsync(genesisTree.records[0]), hashLeaf(genesisTree.records[0]));

  // Verify multiple Genesis indices (first, odd, middle, penultimate, last)
  for (const idx of [0, 1, 74, 75, 148, 149]) {
    const proof = buildInclusionProof(genesisTree.leaves, idx);
    const leaf = genesisTree.leaves[idx];
    assert.equal(verifyInclusionProof(leaf, proof, genesisTree.root), true);
    assert.equal(await verifyInclusionProofAsync(leaf, proof, genesisTree.root), true);

    // Modified leaf must fail
    const badLeaf = (leaf[0] === '0' ? '1' : '0') + leaf.slice(1);
    assert.equal(verifyInclusionProof(badLeaf, proof, genesisTree.root), false);
    assert.equal(await verifyInclusionProofAsync(badLeaf, proof, genesisTree.root), false);
  }

  // Verify Archive 3k indices including #20 (idx 19), #1500 (idx 1499), #2993 (idx 2992), plus edges 0 and 2999
  for (const idx of [0, 19, 1499, 2992, 2999]) {
    const proof = buildInclusionProof(archiveTree.leaves, idx);
    const leaf = archiveTree.leaves[idx];
    assert.equal(verifyInclusionProof(leaf, proof, archiveTree.root), true);
    assert.equal(await verifyInclusionProofAsync(leaf, proof, archiveTree.root), true);

    // Modified record trait must fail leaf hash check and proof check
    const tamperedRec = { ...archiveTree.records[idx], t: archiveTree.records[idx].t + '_forged' };
    const tamperedLeaf = hashLeaf(tamperedRec);
    assert.notEqual(tamperedLeaf, leaf);
    assert.equal(verifyInclusionProof(tamperedLeaf, proof, archiveTree.root), false);
  }

  // Verify embedded sample proofs in manifest via SubtleCrypto
  for (const p of generatedManifest.sampleProofs.genesis) {
    assert.equal(await hashLeafAsync(p.record), p.leafHash);
    assert.equal(await verifyInclusionProofAsync(p.leafHash, p.proof, generatedManifest.payload.genesisMerkleRoot), true);
  }
  for (const p of generatedManifest.sampleProofs.archive3k) {
    assert.equal(await hashLeafAsync(p.record), p.leafHash);
    assert.equal(await verifyInclusionProofAsync(p.leafHash, p.proof, generatedManifest.payload.archive3kMerkleRoot), true);
  }
});

// 5. Build standalone HTML web verifier and inspect bundle integrity
await runTest('build-web-verifier.mjs builds self-contained output/pqc-verifier.html', async () => {
  const res = await buildWebVerifier();
  assert.equal(existsSync(DEFAULT_HTML_OUTPUT), true);
  assert.ok(res.htmlBytes > 20000, 'Standalone HTML should include bundled ML-DSA-65 + manifest');

  const html = readFileSync(DEFAULT_HTML_OUTPUT, 'utf8');
  assert.ok(html.includes('NIST FIPS 204'), 'HTML mentions NIST FIPS 204');
  assert.ok(html.includes('TAMPER TEST'), 'HTML includes TAMPER TEST button');
  assert.ok(html.includes('RE-VERIFY'), 'HTML includes RE-VERIFY button');
  assert.ok(html.includes('RESTORE ORIGINAL'), 'HTML includes RESTORE ORIGINAL button');
  assert.ok(html.includes(generatedManifest.payload.genesisMerkleRoot), 'HTML embeds live genesisMerkleRoot');
  assert.ok(html.includes(generatedManifest.payload.archive3kMerkleRoot), 'HTML embeds live archive3kMerkleRoot');
});

// 6. Security hygiene: .gitignore ignores node_modules/ and keys/
await runTest('.gitignore ignores node_modules/ and keys/', () => {
  const gitignore = readFileSync(resolve(KIT_ROOT, '.gitignore'), 'utf8');
  assert.match(gitignore, /^node_modules\/?$/m);
  assert.match(gitignore, /^keys\/?$/m);
});

// 7. Strict dash ban: zero em-dashes (U+2014) or en-dashes (U+2013) in README, HTML, and all source files
await runTest('Zero em-dashes or en-dashes in README.md, output/pqc-verifier.html, and source files', () => {
  const filesToScan = [
    resolve(KIT_ROOT, 'README.md'),
    DEFAULT_HTML_OUTPUT,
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

  const bannedRe = /[\u2013\u2014]/;
  for (const filePath of filesToScan) {
    const content = readFileSync(filePath, 'utf8');
    assert.equal(bannedRe.test(content), false, `Found banned em-dash or en-dash in ${filePath}`);
  }
});

// 8. Adversarial security regression tests (key substitution, extra keys, spoofing, malformed proofs, strict hex)
await runTest('Adversarial checks: key substitution, extra payload keys, metadata spoofing, malformed proofs, strict hex', () => {
  // 8a. Reject extra injected payload key even when validly signed by an attacker keypair
  const attacker = ml_dsa65.keygen();
  const forged = structuredClone(generatedManifest);
  forged.payload.injectedBackdoorField = 'ATTACKER_SIGNED_THIS';
  const forgedPayloadBytes = utf8ToBytes(canonicalJson(forged.payload));
  const forgedSig = ml_dsa65.sign(forgedPayloadBytes, attacker.secretKey);
  forged.publicKeyHex = Buffer.from(attacker.publicKey).toString('hex');
  forged.signatureHex = Buffer.from(forgedSig).toString('hex');
  forged.publicKeyFingerprint = sha256Hex(attacker.publicKey);
  forged.payloadSha256 = sha256Hex(forgedPayloadBytes);
  assert.equal(verifyManifest({ manifestObject: forged }).ok, false, 'Extra injected payload key must fail');

  // 8b. Reject attacker key substitution when expectedPublicKeyFingerprint is pinned
  const subKey = structuredClone(generatedManifest);
  const cleanBytes = utf8ToBytes(canonicalJson(subKey.payload));
  const subSig = ml_dsa65.sign(cleanBytes, attacker.secretKey);
  subKey.publicKeyHex = Buffer.from(attacker.publicKey).toString('hex');
  subKey.signatureHex = Buffer.from(subSig).toString('hex');
  subKey.publicKeyFingerprint = sha256Hex(attacker.publicKey);
  assert.equal(
    verifyManifest({
      manifestObject: subKey,
      expectedPublicKeyFingerprint: generatedManifest.publicKeyFingerprint,
    }).ok,
    false,
    'Substituted key must fail pinned fingerprint check'
  );
  assert.equal(
    verifyManifest({
      manifestObject: generatedManifest,
      expectedPublicKeyFingerprint: generatedManifest.publicKeyFingerprint,
    }).ok,
    true,
    'Original manifest must pass pinned fingerprint check'
  );

  // 8c. Reject missing publicKeyFingerprint or payloadSha256 (no truthy bypass)
  const missingFp = structuredClone(generatedManifest);
  delete missingFp.publicKeyFingerprint;
  assert.equal(verifyManifest({ manifestObject: missingFp }).ok, false);

  const missingPayloadSha = structuredClone(generatedManifest);
  missingPayloadSha.payloadSha256 = '';
  assert.equal(verifyManifest({ manifestObject: missingPayloadSha }).ok, false);

  // 8d. Reject spoofed top-level envelope metadata
  const spoofedMeta = structuredClone(generatedManifest);
  spoofedMeta.algorithm = 'MD5-BROKEN';
  assert.equal(verifyManifest({ manifestObject: spoofedMeta }).ok, false);

  // 8e. Reject spoofed sampleProofs metadata
  const spoofedProof = structuredClone(generatedManifest);
  spoofedProof.sampleProofs.genesis[0].coderNumber = 999999;
  assert.equal(verifyManifest({ manifestObject: spoofedProof }).ok, false);

  // 8f. Malformed sampleProofs must return ok:false cleanly without throwing
  const malformedProofs = structuredClone(generatedManifest);
  malformedProofs.sampleProofs = { genesis: [null], archive3k: [{}] };
  const malRes = verifyManifest({ manifestObject: malformedProofs });
  assert.equal(malRes.ok, false);

  // 8g. Reject whitespace-padded / uppercase hex
  const upperHex = structuredClone(generatedManifest);
  upperHex.signatureHex = ' ' + upperHex.signatureHex.toUpperCase() + ' ';
  assert.equal(verifyManifest({ manifestObject: upperHex }).ok, false);

  // 8h. CLI --manifest without argument exits 1
  const missingArgProc = spawnSync(process.execPath, [resolve(__dirname, 'src', 'verify.mjs'), '--manifest'], {
    cwd: KIT_ROOT,
    encoding: 'utf8',
  });
  assert.equal(missingArgProc.status, 1);

  // 8i. canonicalJson handles sparse arrays deterministically like JSON.stringify
  const sparse = [1, , 3];
  assert.equal(canonicalJson(sparse), '[1,null,3]');
});

// 9. Demo server serves verifier HTML, manifest JSON, and blocks traversal, backslashes, ADS, and protocol-relative URLs
await runTest('demo/server.mjs serves output/ cleanly and blocks traversal, backslashes, ADS, and bad methods', async () => {
  const server = createDemoServer();
  await new Promise((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const homeRes = await fetch(`${baseUrl}/`);
    assert.equal(homeRes.status, 200);
    assert.match(homeRes.headers.get('content-type') || '', /text\/html/);
    assert.match(homeRes.headers.get('content-security-policy') || '', /default-src 'none'/);
    const homeBody = await homeRes.text();
    assert.ok(homeBody.includes('Post-Quantum'));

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
    assert.equal(postRes.headers.get('x-content-type-options'), 'nosniff');
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
  }
});

console.log(`\nALL ${passed} AUTOMATED TESTS PASSED.`);
