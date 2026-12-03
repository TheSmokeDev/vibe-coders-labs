import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  buildArchive3kMerkleTree,
  buildGenesisMerkleTree,
  buildInclusionProof,
  bytesToHex,
  canonicalJson,
  hashLeaf,
  hexToBytes,
  sha256Hex,
  utf8ToBytes,
  verifyInclusionProof,
} from './merkle.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
export const KIT_ROOT = resolve(__dirname, '..');
export const REPO_ROOT = resolve(KIT_ROOT, '..', '..');

export const PROTOCOL_ID = 'vibecoders-pqc-provenance-v1';
export const ALGORITHM_ID = 'NIST-FIPS-204-ML-DSA-65';
export const EXPECTED_PARENT_NUMBER = 126739508;
export const EXPECTED_PARENT_ID = 'c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0';
export const EXPECTED_CREATOR_VAULT = 'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6';

export const DEFAULT_PATHS = {
  genesisPath: resolve(REPO_ROOT, 'src', 'data', 'genesis-collection.json'),
  catalogPath: resolve(REPO_ROOT, 'public', 'data', 'catalog-3k.json'),
  keyPath: resolve(KIT_ROOT, 'keys', 'ml-dsa-65-secret.local.json'),
  manifestPath: resolve(KIT_ROOT, 'output', 'provenance-pqc-manifest.json'),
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
    return { publicKey, secretKey, generated: false };
  }

  const { publicKey, secretKey } = ml_dsa65.keygen();
  mkdirSync(dirname(keyPath), { recursive: true });
  const keyFile = {
    warning: 'LOCAL PRIVATE KEY ONLY - NEVER COMMIT THIS FILE TO GIT',
    algorithm: ALGORITHM_ID,
    securityLevelBits: ml_dsa65.securityLevel,
    publicKeyBytes: publicKey.length,
    secretKeyBytes: secretKey.length,
    publicKeyFingerprint: sha256Hex(publicKey),
    createdAt: new Date().toISOString(),
    publicKeyHex: bytesToHex(publicKey),
    secretKeyHex: bytesToHex(secretKey),
  };
  writeFileSync(keyPath, JSON.stringify(keyFile, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
  return { publicKey, secretKey, generated: true };
}

function buildGenesisSampleProof(genesisTree, coderNumber) {
  const leafIndex = genesisTree.records.findIndex((r) => r.coderNumber === coderNumber);
  if (leafIndex === -1) {
    throw new Error(`Genesis coder #${coderNumber} not found in genesis-collection.json`);
  }
  const record = genesisTree.records[leafIndex];
  const leafHash = genesisTree.leaves[leafIndex];
  const proof = buildInclusionProof(genesisTree.leaves, leafIndex);
  if (hashLeaf(record) !== leafHash || !verifyInclusionProof(leafHash, proof, genesisTree.root)) {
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
  if (hashLeaf(record) !== leafHash || !verifyInclusionProof(leafHash, proof, archiveTree.root)) {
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

  const { publicKey, secretKey, generated } = loadOrGenerateKeypair(keyPath, { rotate });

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

  // @noble/post-quantum v0.5 API: ml_dsa65.sign(msgBytes, secretKey)
  const signatureBytes = ml_dsa65.sign(payloadBytes, secretKey);

  // Immediate self-verification before writing manifest
  const selfVerified = ml_dsa65.verify(signatureBytes, payloadBytes, publicKey);
  if (!selfVerified) {
    throw new Error('Internal error: newly produced ML-DSA-65 signature failed self-verification');
  }

  const publicKeyHex = bytesToHex(publicKey);
  const signatureHex = bytesToHex(signatureBytes);
  const publicKeyFingerprint = sha256Hex(publicKey);

  // Sample Merkle inclusion proofs for #20, #1500, and #2993:
  // #20 and #2993 are live Wave 01 Genesis children (in both trees);
  // #1500 is a sealed slot in the 3,000 Archive (in archive3k tree).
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
    manifestVersion: 1,
    algorithm: ALGORITHM_ID,
    fipsStandard: 'FIPS 204',
    nistSecurityCategory: 3,
    merkleSpec: {
      hash: 'SHA-256',
      leafPrefixHex: '00',
      nodePrefixHex: '01',
      oddNodeStrategy: 'promote',
      serialization: 'canonical-json-sorted-keys',
    },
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

  return {
    manifest,
    manifestPath,
    keyPath,
    keyGenerated: generated,
  };
}

function isDirectRun() {
  if (!process.argv[1]) return false;
  return resolve(process.argv[1]) === __filename;
}

if (isDirectRun()) {
  const rotate = process.argv.includes('--rotate-key');
  const result = generateSignedManifest({ rotate });
  const { manifest, manifestPath, keyPath, keyGenerated } = result;
  console.log('=== Vibe Coders PQC Provenance Signer (NIST FIPS 204 ML-DSA-65) ===');
  console.log(`Keypair source      : ${keyGenerated ? 'GENERATED NEW' : 'LOADED EXISTING'} (${keyPath})`);
  console.log(`Public key length   : ${manifest.publicKeyBytes} bytes`);
  console.log(`Public key SHA-256  : ${manifest.publicKeyFingerprint}`);
  console.log(`Signature length    : ${manifest.signatureBytes} bytes`);
  console.log(`Parent inscription  : #${manifest.payload.parentInscriptionNumber} (${manifest.payload.parentInscriptionId})`);
  console.log(`Creator vault       : ${manifest.payload.creatorVault}`);
  console.log(`Genesis Merkle root : ${manifest.payload.genesisMerkleRoot} (${manifest.payload.genesisCount} inscriptions)`);
  console.log(`Archive Merkle root : ${manifest.payload.archive3kMerkleRoot} (${manifest.payload.archiveCount} slots)`);
  console.log(`Sample proofs       : Genesis [#20, #2993], Archive 3k [#20, #1500, #2993]`);
  console.log(`Manifest written    : ${manifestPath}`);
}
