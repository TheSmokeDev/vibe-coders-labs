import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  LEAF_DOMAIN_PREFIX,
  NODE_DOMAIN_PREFIX,
  EXPECTED_PAYLOAD_KEYS,
  EXPECTED_MERKLE_SPEC,
  ARCHIVE_RECORD_KEYS,
  hasExactPayloadKeys,
  hasValidMerkleSpec,
  canonicalJson,
  utf8ToBytes,
  bytesToHex,
  hexToBytes,
  isValidSha256Hex,
  concatBytes,
  sha256HexAsync,
  hashLeafAsync,
  hashNodeAsync,
  expectedProofDirections,
  verifyInclusionProofAsync,
  verifyInclusionProofDetailedAsync,
  verifyPositionedInclusionProofAsync,
  verifyPositionedInclusionProofDetailedAsync,
  normalizeGenesisRecord,
  normalizeArchiveRecord,
} from './merkle-core.mjs';

export {
  LEAF_DOMAIN_PREFIX,
  NODE_DOMAIN_PREFIX,
  EXPECTED_PAYLOAD_KEYS,
  EXPECTED_MERKLE_SPEC,
  ARCHIVE_RECORD_KEYS,
  hasExactPayloadKeys,
  hasValidMerkleSpec,
  canonicalJson,
  utf8ToBytes,
  bytesToHex,
  hexToBytes,
  isValidSha256Hex,
  concatBytes,
  sha256HexAsync,
  hashLeafAsync,
  hashNodeAsync,
  expectedProofDirections,
  verifyInclusionProofAsync,
  verifyInclusionProofDetailedAsync,
  verifyPositionedInclusionProofAsync,
  verifyPositionedInclusionProofDetailedAsync,
  normalizeGenesisRecord,
  normalizeArchiveRecord,
};

/**
 * Synchronous SHA-256 helper backed by Node's node:crypto.
 */
export function sha256Hex(input) {
  const bytes = input instanceof Uint8Array ? input : utf8ToBytes(String(input));
  return createHash('sha256').update(bytes).digest('hex');
}

/**
 * Domain-separated leaf hash: SHA-256(0x00 || UTF-8(canonicalJson(record))).
 */
export function hashLeaf(record) {
  const payload = utf8ToBytes(canonicalJson(record));
  return sha256Hex(concatBytes(new Uint8Array([LEAF_DOMAIN_PREFIX]), payload));
}

/**
 * Domain-separated internal node hash: SHA-256(0x01 || left(32B) || right(32B)).
 */
export function hashNode(leftHex, rightHex) {
  const left = hexToBytes(leftHex);
  const right = hexToBytes(rightHex);
  return sha256Hex(concatBytes(new Uint8Array([NODE_DOMAIN_PREFIX]), left, right));
}

/**
 * Builds a deterministic binary SHA-256 Merkle tree from an array of 64-char hex leaves.
 * Odd trailing nodes at any level are promoted without self-duplication (RFC 6962 style).
 */
export function buildMerkleTree(leaves) {
  if (!Array.isArray(leaves) || leaves.length === 0) {
    throw new Error('Cannot build Merkle tree from an empty leaf array');
  }
  for (let i = 0; i < leaves.length; i++) {
    if (!isValidSha256Hex(leaves[i])) {
      throw new TypeError(`Invalid 32-byte lowercase hex leaf at index ${i}`);
    }
  }

  const levels = [leaves.slice()];
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      if (i + 1 < prev.length) {
        next.push(hashNode(prev[i], prev[i + 1]));
      } else {
        next.push(prev[i]);
      }
    }
    levels.push(next);
  }

  return {
    root: levels[levels.length - 1][0],
    leafCount: leaves.length,
    depth: levels.length - 1,
    leaves: levels[0],
    levels,
  };
}

/**
 * Builds a Merkle inclusion proof for the leaf at `index` in `leaves`.
 * Each proof step is `{ position: "left" | "right", hash: "<64-hex>" }`.
 */
export function buildInclusionProof(leaves, index) {
  if (!Number.isInteger(index) || index < 0 || index >= leaves.length) {
    throw new RangeError(`Leaf index ${index} out of bounds for ${leaves.length} leaves`);
  }
  const tree = buildMerkleTree(leaves);
  const proof = [];
  let idx = index;

  for (let levelIdx = 0; levelIdx < tree.levels.length - 1; levelIdx++) {
    const level = tree.levels[levelIdx];
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    if (siblingIdx < level.length) {
      proof.push({
        position: isRight ? 'left' : 'right',
        hash: level[siblingIdx],
      });
    }
    idx = Math.floor(idx / 2);
  }

  return proof;
}

/**
 * Verifies a Merkle inclusion proof synchronously using Node's node:crypto.
 */
export function verifyInclusionProof(leafHex, proof, rootHex) {
  if (!isValidSha256Hex(leafHex) || !isValidSha256Hex(rootHex) || !Array.isArray(proof)) {
    return false;
  }
  let current = leafHex;
  for (const step of proof) {
    if (!step || (step.position !== 'left' && step.position !== 'right') || !isValidSha256Hex(step.hash)) {
      return false;
    }
    current = step.position === 'left'
      ? hashNode(step.hash, current)
      : hashNode(current, step.hash);
  }
  return current === rootHex;
}

/**
 * Verifies a Merkle inclusion proof synchronously while cryptographically binding
 * proof step directions and length to (leafIndex, leafCount).
 */
export function verifyPositionedInclusionProof(leafHex, proof, rootHex, leafIndex, leafCount) {
  if (!isValidSha256Hex(leafHex) || !isValidSha256Hex(rootHex) || !Array.isArray(proof)) {
    return false;
  }
  const expectedDirs = expectedProofDirections(leafIndex, leafCount);
  if (expectedDirs === null || proof.length !== expectedDirs.length) {
    return false;
  }
  let current = leafHex;
  for (let i = 0; i < proof.length; i++) {
    const step = proof[i];
    if (!step || step.position !== expectedDirs[i] || !isValidSha256Hex(step.hash)) {
      return false;
    }
    current = step.position === 'left'
      ? hashNode(step.hash, current)
      : hashNode(current, step.hash);
  }
  return current === rootHex;
}

/**
 * Loads `genesis-collection.json`, sorts all Wave 01 Genesis children by `coderNumber`,
 * and builds the `genesisMerkleRoot` tree.
 */
export function buildGenesisMerkleTree(genesisFilePath) {
  const raw = JSON.parse(readFileSync(genesisFilePath, 'utf8'));
  const items = Array.isArray(raw.items) ? raw.items : [];
  const sorted = items.slice().sort((a, b) => a.coderNumber - b.coderNumber);
  const records = sorted.map(normalizeGenesisRecord);
  const leaves = records.map(hashLeaf);
  const tree = buildMerkleTree(leaves);

  return {
    collection: raw.collection || null,
    count: records.length,
    records,
    leaves,
    root: tree.root,
    tree,
  };
}

/**
 * Loads `catalog-3k.json`, sorts all 3,000 archive slots ascending by `n`,
 * and builds the `archive3kMerkleRoot` tree.
 */
export function buildArchive3kMerkleTree(catalogFilePath) {
  const raw = JSON.parse(readFileSync(catalogFilePath, 'utf8'));
  const items = Array.isArray(raw.items) ? raw.items : [];
  const sorted = items.slice().sort((a, b) => a.n - b.n);
  const records = sorted.map(normalizeArchiveRecord);
  const leaves = records.map(hashLeaf);
  const tree = buildMerkleTree(leaves);

  return {
    total: raw.total || records.length,
    count: records.length,
    records,
    leaves,
    root: tree.root,
    tree,
  };
}
