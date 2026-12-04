import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  EXPECTED_MERKLE_SPEC,
  buildArchive3kMerkleTree,
  buildGenesisMerkleTree,
  buildInclusionProof,
  bytesToHex,
  canonicalJson,
  hashLeaf,
  hexToBytes,
  sha256Hex,
  utf8ToBytes,
  verifyPositionedInclusionProof,
} from './merkle.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
export const KIT_ROOT = resolve(__dirname, '..');
export const REPO_ROOT = resolve(KIT_ROOT, '..', '..');

export const MANIFEST_VERSION = 2;
export const PROTOCOL_ID = 'vibecoders-pqc-provenance-v2';
export const FIPS_CONTEXT_STRING = PROTOCOL_ID;
export const ALGORITHM_ID = 'NIST-FIPS-204-ML-DSA-65';
export const EXPECTED_PARENT_NUMBER = 126739508;
export const EXPECTED_PARENT_ID = 'c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0';
export const EXPECTED_CREATOR_VAULT = 'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6';
export const ARCHIVE_SNAPSHOT_NOTE =
  'Wave 01 Genesis (150) is final on Bitcoin L1; 3,000-slot archive commits full current traits including 203 Classified Legendary/Tribute slots reserved for Wave 02+ reveal.';

export function resolveDatasetPath(primaryPath, fallbackPath) {
  if (existsSync(primaryPath)) return primaryPath;
  return fallbackPath;
}

export const MONOREPO_DATASET_PATHS = {
  genesisPath: resolve(REPO_ROOT, 'src', 'data', 'genesis-collection.json'),
  catalogPath: resolve(REPO_ROOT, 'public', 'data', 'catalog-3k.json'),
};

export const BUNDLED_DATASET_PATHS = {
  genesisPath: resolve(KIT_ROOT, 'data', 'genesis-collection.json'),
  catalogPath: resolve(KIT_ROOT, 'data', 'catalog-3k.json'),
};

export const DEFAULT_PATHS = {
  genesisPath: resolveDatasetPath(MONOREPO_DATASET_PATHS.genesisPath, BUNDLED_DATASET_PATHS.genesisPath),
  catalogPath: resolveDatasetPath(MONOREPO_DATASET_PATHS.catalogPath, BUNDLED_DATASET_PATHS.catalogPath),
  keyPath: resolve(KIT_ROOT, 'keys', 'ml-dsa-65-secret.local.json'),
  manifestPath: resolve(KIT_ROOT, 'output', 'provenance-pqc-manifest.json'),
  minManifestPath: resolve(KIT_ROOT, 'output', 'provenance-pqc-manifest.min.json'),
};

export function loadOrGenerateKeypair(keyPath, { rotate = false } = {}) {
  if (!rotate && existsSync(keyPath)) {
    const stored = JSON.parse(readFileSync(keyPath, 'utf8'));
    const publicKey = hexToBytes(stored.publicKeyHex);
    const secretKey = hexToBytes(stored.secretKeyHex);
    if (publicKey.length !== ml_dsa65.lengths.publicKey || secretKey.length !== ml_dsa65.lengths.secretKey) {
      throw new Error(`Stored ML-DSA-65 keypair at ${keyPath} has invalid byte lengths`);
    }
    const derivedPublicKey = ml_dsa65.getPublicKey(secretKey);
    if (bytesToHex(derivedPublicKey) !== bytesToHex(publicKey)) {
      throw new Error(`Stored ML-DSA-65 publicKey does not match secretKey at ${keyPath}`);
    }
    let hasSeed = false;
    if (typeof stored.seedHex === 'string' && stored.seedHex.length > 0) {
      const seed = hexToBytes(stored.seedHex);
      if (seed.length !== ml_dsa65.lengths.seed) {
        throw new Error(`Stored ML-DSA-65 seed at ${keyPath} must be ${ml_dsa65.lengths.seed} bytes`);
      }
      const fromSeed = ml_dsa65.keygen(seed);
      if (bytesToHex(fromSeed.publicKey) !== bytesToHex(publicKey) || bytesToHex(fromSeed.secretKey) !== bytesToHex(secretKey)) {
        throw new Error(`Stored ML-DSA-65 seedHex does not derive stored keypair at ${keyPath}`);
      }
      hasSeed = true;
    }
    return { publicKey, secretKey, generated: false, hasSeed };
  }

  const seed = new Uint8Array(randomBytes(ml_dsa65.lengths.seed));
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  mkdirSync(dirname(keyPath), { recursive: true });
  const keyFile = {
    warning: 'LOCAL PRIVATE KEY ONLY - NEVER COMMIT THIS FILE TO GIT',
    algorithm: ALGORITHM_ID,
    fipsStandard: 'FIPS 204',
    nistSecurityCategory: 3,
    seedBytes: seed.length,
    publicKeyBytes: publicKey.length,
    secretKeyBytes: secretKey.length,
    publicKeyFingerprint: sha256Hex(publicKey),
    createdAt: new Date().toISOString(),
    seedHex: bytesToHex(seed),
    publicKeyHex: bytesToHex(publicKey),
    secretKeyHex: bytesToHex(secretKey),
  };
  writeFileSync(keyPath, JSON.stringify(keyFile, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
  return { publicKey, secretKey, generated: true, hasSeed: true };
}

function buildGenesisSampleProof(genesisTree, coderNumber) {
  const leafIndex = genesisTree.records.findIndex((r) => r.coderNumber === coderNumber);
  if (leafIndex === -1) {
    throw new Error(`Genesis coder #${coderNumber} not found in genesis-collection.json`);
  }
  const record = genesisTree.records[leafIndex];
  const leafHash = genesisTree.leaves[leafIndex];
  const proof = buildInclusionProof(genesisTree.leaves, leafIndex);
  if (
    hashLeaf(record) !== leafHash ||
    !verifyPositionedInclusionProof(leafHash, proof, genesisTree.root, leafIndex, genesisTree.count)
  ) {
    throw new Error(`Self-check failed for Genesis inclusion proof #${coderNumber}`);
  }
  return {
    coderNumber,
    tree: 'genesis',
    label: `Vibe Coder #${coderNumber} (Wave 01 Genesis)`,
    leafIndex,
    leafCount: genesisTree.count,
    record,
    leafHash,
    root: genesisTree.root,
    proof,
  };
}

function buildArchiveSampleProof(archiveTree, slotNumber) {
  const leafIndex = archiveTree.records.findIndex((r) => r.n === slotNumber);
  if (leafIndex === -1) {
    throw new Error(`Archive slot #${slotNumber} not found in catalog-3k.json`);
  }
  const record = archiveTree.records[leafIndex];
  const leafHash = archiveTree.leaves[leafIndex];
  const proof = buildInclusionProof(archiveTree.leaves, leafIndex);
  if (
    hashLeaf(record) !== leafHash ||
    !verifyPositionedInclusionProof(leafHash, proof, archiveTree.root, leafIndex, archiveTree.count)
  ) {
    throw new Error(`Self-check failed for Archive 3k inclusion proof #${slotNumber}`);
  }
  return {
    coderNumber: slotNumber,
    tree: 'archive3k',
    label: `Vibe Coder #${slotNumber} (3,000 Archive - ${record.s})`,
    leafIndex,
    leafCount: archiveTree.count,
    record,
    leafHash,
    root: archiveTree.root,
    proof,
  };
}

export function generateSignedManifest(options = {}) {
  const genesisPath = options.genesisPath || DEFAULT_PATHS.genesisPath;
  const catalogPath = options.catalogPath || DEFAULT_PATHS.catalogPath;
  const keyPath = options.keyPath || DEFAULT_PATHS.keyPath;
  const manifestPath = options.manifestPath || DEFAULT_PATHS.manifestPath;
  const minManifestPath =
    options.minManifestPath !== undefined
      ? options.minManifestPath
      : options.manifestPath
        ? null
        : DEFAULT_PATHS.minManifestPath;
  const rotate = Boolean(options.rotate);

  const genesisTree = buildGenesisMerkleTree(genesisPath);
  const archiveTree = buildArchive3kMerkleTree(catalogPath);

  const collection = genesisTree.collection;
  if (!collection) {
    throw new Error('genesis-collection.json is missing collection metadata');
  }
  if (
    collection.parentInscriptionNumber !== EXPECTED_PARENT_NUMBER ||
    collection.parentInscriptionId !== EXPECTED_PARENT_ID ||
    collection.creatorWallet !== EXPECTED_CREATOR_VAULT
  ) {
    throw new Error('genesis-collection.json parent metadata does not match expected Parent #126739508 constants');
  }
  if (genesisTree.count !== 150) {
    throw new Error(`Expected 150 Genesis inscriptions, found ${genesisTree.count}`);
  }
  if (archiveTree.count !== 3000) {
    throw new Error(`Expected 3000 archive slots, found ${archiveTree.count}`);
  }

  const { publicKey, secretKey, generated, hasSeed } = loadOrGenerateKeypair(keyPath, { rotate });

  const payload = {
    protocol: PROTOCOL_ID,
    algorithm: ALGORITHM_ID,
    parentInscriptionNumber: EXPECTED_PARENT_NUMBER,
    parentInscriptionId: EXPECTED_PARENT_ID,
    creatorVault: EXPECTED_CREATOR_VAULT,
    genesisCount: genesisTree.count,
    archiveCount: archiveTree.count,
    genesisMerkleRoot: genesisTree.root,
    archive3kMerkleRoot: archiveTree.root,
    createdAt: options.createdAt || new Date().toISOString(),
  };

  const canonicalPayload = canonicalJson(payload);
  const payloadBytes = utf8ToBytes(canonicalPayload);
  const payloadSha256 = sha256Hex(payloadBytes);
  const contextBytes = utf8ToBytes(FIPS_CONTEXT_STRING);

  // @noble/post-quantum v0.7+ NIST FIPS 204 Final API with explicit context domain separation
  const signatureBytes = ml_dsa65.sign(payloadBytes, secretKey, { context: contextBytes });

  // Immediate self-verification before writing manifest
  const selfVerified = ml_dsa65.verify(signatureBytes, payloadBytes, publicKey, { context: contextBytes });
  if (!selfVerified) {
    throw new Error('Internal error: newly produced ML-DSA-65 signature failed self-verification');
  }

  const publicKeyHex = bytesToHex(publicKey);
  const signatureHex = bytesToHex(signatureBytes);
  const publicKeyFingerprint = sha256Hex(publicKey);

  // Sample Merkle inclusion proofs for #20, #1500, and #2993:
  // #20 and #2993 are live Wave 01 Genesis children (in both trees);
  // #1500 is a sealed Wave 02+ slot in the 3,000 Archive (with full traits committed).
  const sampleProofs = {
    genesis: [
      buildGenesisSampleProof(genesisTree, 20),
      buildGenesisSampleProof(genesisTree, 2993),
    ],
    archive3k: [
      buildArchiveSampleProof(archiveTree, 20),
      buildArchiveSampleProof(archiveTree, 1500),
      buildArchiveSampleProof(archiveTree, 2993),
    ],
  };

  const manifest = {
    manifestVersion: MANIFEST_VERSION,
    algorithm: ALGORITHM_ID,
    fipsStandard: 'FIPS 204',
    fipsContext: FIPS_CONTEXT_STRING,
    nistSecurityCategory: 3,
    merkleSpec: { ...EXPECTED_MERKLE_SPEC },
    archiveSnapshotNote: ARCHIVE_SNAPSHOT_NOTE,
    publicKeyBytes: publicKey.length,
    signatureBytes: signatureBytes.length,
    publicKeyFingerprint,
    payloadSha256,
    publicKeyHex,
    payload,
    signatureHex,
    sampleProofs,
  };

  mkdirSync(dirname(manifestPath), { recursive: true });
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');

  if (minManifestPath) {
    mkdirSync(dirname(minManifestPath), { recursive: true });
    writeFileSync(minManifestPath, JSON.stringify(manifest), 'utf8');
  }

  return {
    manifest,
    manifestPath,
    minManifestPath,
    keyPath,
    keyGenerated: generated,
    hasSeed,
  };
}

function parseCliArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--rotate-key') {
      opts.rotate = true;
    } else if (arg === '--genesis' || arg === '--catalog' || arg === '--manifest' || arg === '--min-manifest' || arg === '--key') {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        throw new Error(`Option ${arg} requires a file path argument`);
      }
      if (arg === '--genesis') opts.genesisPath = resolve(next);
      if (arg === '--catalog') opts.catalogPath = resolve(next);
      if (arg === '--manifest') opts.manifestPath = resolve(next);
      if (arg === '--min-manifest') opts.minManifestPath = resolve(next);
      if (arg === '--key') opts.keyPath = resolve(next);
      i += 1;
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }
  return opts;
}

function isDirectRun() {
  if (!process.argv[1]) return false;
  return resolve(process.argv[1]) === __filename;
}

if (isDirectRun()) {
  const opts = parseCliArgs(process.argv.slice(2));
  const result = generateSignedManifest(opts);
  const { manifest, manifestPath, minManifestPath, keyPath, keyGenerated, hasSeed } = result;
  console.log('=== Vibe Coders PQC Provenance Signer (NIST FIPS 204 ML-DSA-65 v2) ===');
  console.log(`Keypair source      : ${keyGenerated ? 'GENERATED NEW' : 'LOADED EXISTING'} (${keyPath})${hasSeed ? ' [32B seed stored]' : ' [expanded key only]'}`);
  console.log(`FIPS 204 context    : ${manifest.fipsContext}`);
  console.log(`Public key length   : ${manifest.publicKeyBytes} bytes`);
  console.log(`Public key SHA-256  : ${manifest.publicKeyFingerprint}`);
  console.log(`Signature length    : ${manifest.signatureBytes} bytes`);
  console.log(`Parent inscription  : #${manifest.payload.parentInscriptionNumber} (${manifest.payload.parentInscriptionId})`);
  console.log(`Creator vault       : ${manifest.payload.creatorVault}`);
  console.log(`Genesis Merkle root : ${manifest.payload.genesisMerkleRoot} (${manifest.payload.genesisCount} inscriptions)`);
  console.log(`Archive Merkle root : ${manifest.payload.archive3kMerkleRoot} (${manifest.payload.archiveCount} slots, full traits)`);
  console.log(`Sample proofs       : Genesis [#20, #2993], Archive 3k [#20, #1500, #2993]`);
  console.log(`Manifest written    : ${manifestPath}`);
  if (minManifestPath) {
    console.log(`Minified L1 file    : ${minManifestPath}`);
  }
}
