import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  buildArchive3kMerkleTree,
  buildGenesisMerkleTree,
  canonicalJson,
  hasExactPayloadKeys,
  hasValidMerkleSpec,
  hashLeaf,
  hexToBytes,
  isValidSha256Hex,
  sha256Hex,
  utf8ToBytes,
  verifyPositionedInclusionProof,
} from './merkle.mjs';
import {
  ALGORITHM_ID,
  DEFAULT_PATHS,
  EXPECTED_CREATOR_VAULT,
  EXPECTED_PARENT_ID,
  EXPECTED_PARENT_NUMBER,
  FIPS_CONTEXT_STRING,
  MANIFEST_VERSION,
  PROTOCOL_ID,
} from './sign.mjs';

const __filename = fileURLToPath(import.meta.url);

export function verifyManifest(options = {}) {
  const manifestPath = options.manifestPath || DEFAULT_PATHS.manifestPath;
  const genesisPath = options.genesisPath || DEFAULT_PATHS.genesisPath;
  const catalogPath = options.catalogPath || DEFAULT_PATHS.catalogPath;
  const expectedPkFingerprint = options.expectedPublicKeyFingerprint || null;

  const checks = [];
  const fail = (name, detail) => {
    checks.push({ name, ok: false, detail });
    return { ok: false, checks };
  };
  const pass = (name, detail) => {
    checks.push({ name, ok: true, detail });
  };

  let manifest;
  try {
    manifest = options.manifestObject !== undefined
      ? options.manifestObject
      : JSON.parse(readFileSync(manifestPath, 'utf8'));
  } catch (err) {
    return fail('manifest-parse', `Failed to read/parse manifest: ${err.message}`);
  }

  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest) || !manifest.payload || typeof manifest.payload !== 'object' || Array.isArray(manifest.payload)) {
    return fail('manifest-schema', 'Manifest must be an object with a payload object');
  }

  // 1. Validate required top-level manifest metadata (no silent spoofing or missing-field bypass)
  if (manifest.manifestVersion !== MANIFEST_VERSION) {
    return fail('manifest-version', `Expected manifestVersion ${MANIFEST_VERSION}, got ${JSON.stringify(manifest.manifestVersion)}`);
  }
  if (manifest.algorithm !== ALGORITHM_ID) {
    return fail('manifest-algorithm', `Expected top-level algorithm "${ALGORITHM_ID}", got ${JSON.stringify(manifest.algorithm)}`);
  }
  if (manifest.fipsStandard !== 'FIPS 204' || manifest.nistSecurityCategory !== 3) {
    return fail('manifest-fips-meta', 'Manifest fipsStandard must be "FIPS 204" and nistSecurityCategory must be 3');
  }
  if (manifest.fipsContext !== FIPS_CONTEXT_STRING) {
    return fail('manifest-fips-context', `Expected fipsContext "${FIPS_CONTEXT_STRING}", got ${JSON.stringify(manifest.fipsContext)}`);
  }
  if (!hasValidMerkleSpec(manifest.merkleSpec)) {
    return fail('manifest-merkle-spec', 'Manifest merkleSpec does not match canonical SHA-256 RFC 6962 v2 specification');
  }
  if (manifest.publicKeyBytes !== ml_dsa65.lengths.publicKey || manifest.signatureBytes !== ml_dsa65.lengths.signature) {
    return fail(
      'manifest-declared-sizes',
      `Declared sizes mismatch: publicKeyBytes=${manifest.publicKeyBytes}, signatureBytes=${manifest.signatureBytes}`
    );
  }
  if (!isValidSha256Hex(manifest.publicKeyFingerprint)) {
    return fail('public-key-fingerprint', 'Manifest publicKeyFingerprint is missing or not valid 64-char lowercase hex');
  }
  if (!isValidSha256Hex(manifest.payloadSha256)) {
    return fail('payload-sha256', 'Manifest payloadSha256 is missing or not valid 64-char lowercase hex');
  }
  pass('manifest-envelope', `Top-level v${MANIFEST_VERSION}, algorithm, FIPS 204 context, merkleSpec, and declared lengths verified`);

  // 2. Validate exact payload key allowlist & canonical protocol/parent bindings
  const p = manifest.payload;
  if (!hasExactPayloadKeys(p)) {
    return fail('payload-keys', 'Manifest payload contains unexpected or missing keys');
  }
  if (p.protocol !== PROTOCOL_ID) {
    return fail('protocol', `Expected protocol "${PROTOCOL_ID}", got "${p.protocol}"`);
  }
  if (p.algorithm !== ALGORITHM_ID) {
    return fail('algorithm', `Expected algorithm "${ALGORITHM_ID}", got "${p.algorithm}"`);
  }
  if (p.parentInscriptionNumber !== EXPECTED_PARENT_NUMBER) {
    return fail('parent-number', `Expected parent #${EXPECTED_PARENT_NUMBER}, got #${p.parentInscriptionNumber}`);
  }
  if (p.parentInscriptionId !== EXPECTED_PARENT_ID) {
    return fail('parent-id', 'Parent inscription ID mismatch');
  }
  if (p.creatorVault !== EXPECTED_CREATOR_VAULT) {
    return fail('creator-vault', 'Creator vault mismatch');
  }
  if (typeof p.createdAt !== 'string' || Number.isNaN(Date.parse(p.createdAt))) {
    return fail('created-at', `Invalid createdAt timestamp: ${p.createdAt}`);
  }
  if (!isValidSha256Hex(p.genesisMerkleRoot) || !isValidSha256Hex(p.archive3kMerkleRoot)) {
    return fail('payload-roots-format', 'Payload Merkle roots must be strict 64-char lowercase SHA-256 hex');
  }
  pass('payload-bindings', `Exact 10-key payload verified: ${p.protocol}, Parent #${p.parentInscriptionNumber}, Vault verified`);

  // 3. Recompute live Merkle roots from reference project files
  let genesisTree;
  let archiveTree;
  try {
    genesisTree = buildGenesisMerkleTree(genesisPath);
    archiveTree = buildArchive3kMerkleTree(catalogPath);
  } catch (err) {
    return fail('dataset-load', `Failed to load dataset files: ${err.message}`);
  }

  if (p.genesisCount !== genesisTree.count || p.genesisCount !== 150) {
    return fail('genesis-count', `Expected 150 Genesis children, manifest=${p.genesisCount}, dataset=${genesisTree.count}`);
  }
  if (p.genesisMerkleRoot !== genesisTree.root) {
    return fail('genesis-merkle-root', `Manifest genesisMerkleRoot does not match recomputed root (${genesisTree.root})`);
  }
  pass('genesis-merkle-root', `Recomputed 150-leaf root matches ${genesisTree.root}`);

  if (p.archiveCount !== archiveTree.count || p.archiveCount !== 3000) {
    return fail('archive-count', `Expected 3000 archive slots, manifest=${p.archiveCount}, dataset=${archiveTree.count}`);
  }
  if (p.archive3kMerkleRoot !== archiveTree.root) {
    return fail('archive-merkle-root', `Manifest archive3kMerkleRoot does not match recomputed root (${archiveTree.root})`);
  }
  pass('archive-merkle-root', `Recomputed 3000-leaf full-trait root matches ${archiveTree.root}`);

  // 4. Decode ML-DSA-65 public key and signature and check exact NIST FIPS 204 byte lengths + optional key pin
  let publicKeyBytes;
  let signatureBytes;
  try {
    publicKeyBytes = hexToBytes(manifest.publicKeyHex);
    signatureBytes = hexToBytes(manifest.signatureHex);
  } catch (err) {
    return fail('hex-decode', `Invalid strict lowercase hex in publicKeyHex or signatureHex: ${err.message}`);
  }

  if (publicKeyBytes.length !== ml_dsa65.lengths.publicKey) {
    return fail('public-key-length', `Expected ${ml_dsa65.lengths.publicKey} bytes, got ${publicKeyBytes.length}`);
  }
  if (signatureBytes.length !== ml_dsa65.lengths.signature) {
    return fail('signature-length', `Expected ${ml_dsa65.lengths.signature} bytes, got ${signatureBytes.length}`);
  }
  const computedPkFp = sha256Hex(publicKeyBytes);
  if (manifest.publicKeyFingerprint !== computedPkFp) {
    return fail('public-key-fingerprint', 'Public key SHA-256 fingerprint does not match SHA-256(publicKey)');
  }
  if (expectedPkFingerprint !== null) {
    if (!isValidSha256Hex(expectedPkFingerprint)) {
      return fail('expected-fingerprint', 'Provided expectedPublicKeyFingerprint is not valid 64-char lowercase hex');
    }
    if (computedPkFp !== expectedPkFingerprint) {
      return fail(
        'expected-fingerprint',
        `KEY SUBSTITUTION DETECTED: publicKeyFingerprint ${computedPkFp} !== expected ${expectedPkFingerprint}`
      );
    }
    pass('expected-fingerprint', `Public key fingerprint pinned and matched (${computedPkFp.slice(0, 16)}...)`);
  }
  pass('ml-dsa-65-sizes', `Public key ${publicKeyBytes.length} B, signature ${signatureBytes.length} B, fingerprint ${computedPkFp.slice(0, 16)}...`);

  // 5. Verify real NIST FIPS 204 ML-DSA-65 signature over canonical UTF-8 payload with FIPS 204 context
  let canonicalPayload;
  try {
    canonicalPayload = canonicalJson(p);
  } catch (err) {
    return fail('payload-canonical', `Failed to serialize canonical payload: ${err.message}`);
  }
  const payloadBytes = utf8ToBytes(canonicalPayload);
  const computedPayloadHash = sha256Hex(payloadBytes);
  if (manifest.payloadSha256 !== computedPayloadHash) {
    return fail('payload-sha256', 'Manifest payloadSha256 does not match canonical payload hash');
  }

  const contextBytes = utf8ToBytes(manifest.fipsContext);
  let sigValid = false;
  try {
    sigValid = ml_dsa65.verify(signatureBytes, payloadBytes, publicKeyBytes, { context: contextBytes });
  } catch (err) {
    return fail('ml-dsa-65-signature', `ML-DSA-65 verification threw error: ${err.message}`);
  }
  if (!sigValid) {
    return fail('ml-dsa-65-signature', 'NIST FIPS 204 ML-DSA-65 signature is INVALID');
  }
  pass('ml-dsa-65-signature', `NIST FIPS 204 ML-DSA-65 signature VERIFIED (context="${manifest.fipsContext}")`);

  // 6. Verify all embedded sample Merkle inclusion proofs defensively with strict positional index binding
  const genesisProofs = manifest.sampleProofs?.genesis;
  const archiveProofs = manifest.sampleProofs?.archive3k;
  if (!Array.isArray(genesisProofs) || genesisProofs.length === 0) {
    return fail('sample-proofs-genesis', 'Manifest missing sampleProofs.genesis');
  }
  if (!Array.isArray(archiveProofs) || archiveProofs.length === 0) {
    return fail('sample-proofs-archive3k', 'Manifest missing sampleProofs.archive3k');
  }

  for (let i = 0; i < genesisProofs.length; i++) {
    const entry = genesisProofs[i];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry) || !entry.record || typeof entry.record !== 'object' || Array.isArray(entry.record)) {
      return fail(`genesis-proof[${i}]`, 'Malformed Genesis sample proof entry');
    }
    if (entry.tree !== 'genesis') {
      return fail(`genesis-proof[${i}]`, `Expected proof tree "genesis", got ${JSON.stringify(entry.tree)}`);
    }
    if (entry.leafCount !== genesisTree.count) {
      return fail(`genesis-proof[${i}]`, `Expected leafCount ${genesisTree.count}, got ${JSON.stringify(entry.leafCount)}`);
    }
    if (!Number.isInteger(entry.leafIndex) || entry.leafIndex < 0 || entry.leafIndex >= genesisTree.count) {
      return fail(`genesis-proof[${i}]`, `Invalid leafIndex ${JSON.stringify(entry.leafIndex)}`);
    }
    if (entry.coderNumber !== entry.record.coderNumber) {
      return fail(`genesis-proof[${i}]`, `Proof coderNumber (${entry.coderNumber}) does not match record.coderNumber (${entry.record.coderNumber})`);
    }
    let recomputedLeaf;
    try {
      recomputedLeaf = hashLeaf(entry.record);
    } catch (err) {
      return fail(`genesis-proof-#${entry.coderNumber}`, `Cannot hash proof record: ${err.message}`);
    }
    if (recomputedLeaf !== entry.leafHash) {
      return fail(`genesis-proof-#${entry.coderNumber}`, `Leaf hash mismatch for Genesis #${entry.coderNumber}`);
    }
    if (entry.root !== p.genesisMerkleRoot) {
      return fail(`genesis-proof-#${entry.coderNumber}`, 'Proof root does not match signed genesisMerkleRoot');
    }
    if (genesisTree.leaves[entry.leafIndex] !== entry.leafHash) {
      return fail(`genesis-proof-#${entry.coderNumber}`, `Live dataset leaf at index ${entry.leafIndex} does not match proof leaf`);
    }
    if (!verifyPositionedInclusionProof(entry.leafHash, entry.proof, p.genesisMerkleRoot, entry.leafIndex, entry.leafCount)) {
      return fail(`genesis-proof-#${entry.coderNumber}`, `Positioned Merkle inclusion path INVALID for Genesis #${entry.coderNumber}`);
    }
    pass(`genesis-proof-#${entry.coderNumber}`, `Verified positioned ${entry.proof.length}-step SHA-256 path (idx ${entry.leafIndex}/${entry.leafCount}) to genesisMerkleRoot`);
  }

  for (let i = 0; i < archiveProofs.length; i++) {
    const entry = archiveProofs[i];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry) || !entry.record || typeof entry.record !== 'object' || Array.isArray(entry.record)) {
      return fail(`archive-proof[${i}]`, 'Malformed Archive 3k sample proof entry');
    }
    if (entry.tree !== 'archive3k') {
      return fail(`archive-proof[${i}]`, `Expected proof tree "archive3k", got ${JSON.stringify(entry.tree)}`);
    }
    if (entry.leafCount !== archiveTree.count) {
      return fail(`archive-proof[${i}]`, `Expected leafCount ${archiveTree.count}, got ${JSON.stringify(entry.leafCount)}`);
    }
    if (!Number.isInteger(entry.leafIndex) || entry.leafIndex < 0 || entry.leafIndex >= archiveTree.count) {
      return fail(`archive-proof[${i}]`, `Invalid leafIndex ${JSON.stringify(entry.leafIndex)}`);
    }
    if (entry.coderNumber !== entry.record.n) {
      return fail(`archive-proof[${i}]`, `Proof coderNumber (${entry.coderNumber}) does not match record.n (${entry.record.n})`);
    }
    let recomputedLeaf;
    try {
      recomputedLeaf = hashLeaf(entry.record);
    } catch (err) {
      return fail(`archive-proof-#${entry.coderNumber}`, `Cannot hash proof record: ${err.message}`);
    }
    if (recomputedLeaf !== entry.leafHash) {
      return fail(`archive-proof-#${entry.coderNumber}`, `Leaf hash mismatch for Archive #${entry.coderNumber}`);
    }
    if (entry.root !== p.archive3kMerkleRoot) {
      return fail(`archive-proof-#${entry.coderNumber}`, 'Proof root does not match signed archive3kMerkleRoot');
    }
    if (archiveTree.leaves[entry.leafIndex] !== entry.leafHash) {
      return fail(`archive-proof-#${entry.coderNumber}`, `Live dataset leaf at index ${entry.leafIndex} does not match proof leaf`);
    }
    if (!verifyPositionedInclusionProof(entry.leafHash, entry.proof, p.archive3kMerkleRoot, entry.leafIndex, entry.leafCount)) {
      return fail(`archive-proof-#${entry.coderNumber}`, `Positioned Merkle inclusion path INVALID for Archive #${entry.coderNumber}`);
    }
    pass(`archive-proof-#${entry.coderNumber}`, `Verified positioned ${entry.proof.length}-step SHA-256 path (idx ${entry.leafIndex}/${entry.leafCount}) to archive3kMerkleRoot`);
  }

  return {
    ok: true,
    checks,
    manifest,
    publicKeyFingerprint: computedPkFp,
  };
}

function parseCliArgs(argv) {
  let manifestPath = DEFAULT_PATHS.manifestPath;
  let genesisPath = DEFAULT_PATHS.genesisPath;
  let catalogPath = DEFAULT_PATHS.catalogPath;
  let expectedPublicKeyFingerprint = null;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--manifest' || arg === '--genesis' || arg === '--catalog' || arg === '--expected-fingerprint') {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        throw new Error(`Option ${arg} requires an argument`);
      }
      if (arg === '--manifest') manifestPath = resolve(next);
      if (arg === '--genesis') genesisPath = resolve(next);
      if (arg === '--catalog') catalogPath = resolve(next);
      if (arg === '--expected-fingerprint') expectedPublicKeyFingerprint = next;
      i += 1;
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }

  return { manifestPath, genesisPath, catalogPath, expectedPublicKeyFingerprint };
}

function isDirectRun() {
  if (!process.argv[1]) return false;
  return resolve(process.argv[1]) === __filename;
}

if (isDirectRun()) {
  let parsedArgs;
  try {
    parsedArgs = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`[ERROR] ${err.message}`);
    console.error('Usage: node src/verify.mjs [--manifest <path>] [--genesis <path>] [--catalog <path>] [--expected-fingerprint <sha256hex>]');
    process.exit(1);
  }

  const result = verifyManifest(parsedArgs);
  console.log('=== Vibe Coders PQC Provenance Verifier (NIST FIPS 204 ML-DSA-65 v2) ===');
  for (const c of result.checks) {
    const tag = c.ok ? '[PASS]' : '[FAIL]';
    console.log(`${tag} ${c.name}: ${c.detail}`);
  }
  if (result.ok) {
    if (!parsedArgs.expectedPublicKeyFingerprint) {
      console.log(
        `[INFO] Key pinning not specified. To pin against key substitution, pass: --expected-fingerprint ${result.publicKeyFingerprint}`
      );
    }
    console.log('\nRESULT: ALL CHECKS PASSED (ML-DSA-65 SIGNATURE + FULL-TRAIT MERKLE ROOTS + POSITIONED PROOFS VALID)');
    process.exit(0);
  } else {
    console.error('\nRESULT: VERIFICATION FAILED');
    process.exit(1);
  }
}
