// Pure JS + Web Crypto (SubtleCrypto) canonical JSON, hex, and Merkle helpers.
// Zero Node-only imports so this module bundles cleanly into browser HTML.

export const LEAF_DOMAIN_PREFIX = 0x00;
export const NODE_DOMAIN_PREFIX = 0x01;

export const EXPECTED_PAYLOAD_KEYS = Object.freeze([
  'algorithm',
  'archive3kMerkleRoot',
  'archiveCount',
  'createdAt',
  'creatorVault',
  'genesisCount',
  'genesisMerkleRoot',
  'parentInscriptionId',
  'parentInscriptionNumber',
  'protocol',
]);

export const EXPECTED_MERKLE_SPEC = Object.freeze({
  archiveLeafSchema: 'catalog-3k-full-traits-v2',
  hash: 'SHA-256',
  leafPrefixHex: '00',
  nodePrefixHex: '01',
  oddNodeStrategy: 'promote',
  serialization: 'canonical-json-sorted-keys',
});

export const ARCHIVE_RECORD_KEYS = Object.freeze([
  'ak',
  'bg',
  'cat',
  'ex',
  'gl',
  'hd',
  'ho',
  'hs',
  'id',
  'img',
  'insc',
  'n',
  'rr',
  's',
  't',
]);

const HEX_RE = /^[0-9a-f]+$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/**
 * Validates that a payload object contains the exact allowed provenance keys and nothing extra.
 */
export function hasExactPayloadKeys(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return false;
  const keys = Object.keys(payload).sort();
  if (keys.length !== EXPECTED_PAYLOAD_KEYS.length) return false;
  for (let i = 0; i < keys.length; i++) {
    if (keys[i] !== EXPECTED_PAYLOAD_KEYS[i]) return false;
  }
  return true;
}

/**
 * Validates that manifest.merkleSpec matches the exact canonical SHA-256 RFC 6962 spec.
 */
export function hasValidMerkleSpec(spec) {
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) return false;
  const expectedKeys = Object.keys(EXPECTED_MERKLE_SPEC).sort();
  const actualKeys = Object.keys(spec).sort();
  if (actualKeys.length !== expectedKeys.length) return false;
  for (const k of expectedKeys) {
    if (spec[k] !== EXPECTED_MERKLE_SPEC[k]) return false;
  }
  return true;
}

/**
 * Deterministic canonical JSON serializer.
 * Sorts object keys recursively by UTF-16 code unit order (RFC 8785 / JCS style)
 * with no extra whitespace. Rejects non-finite numbers and omits undefined object properties.
 */
export function canonicalJson(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError('canonicalJson cannot serialize non-finite numbers');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    const parts = new Array(value.length);
    for (let i = 0; i < value.length; i++) {
      const item = value[i];
      parts[i] = canonicalJson(item === undefined ? null : item);
    }
    return '[' + parts.join(',') + ']';
  }
  if (t === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
  }
  throw new TypeError(`canonicalJson unsupported type: ${t}`);
}

export function utf8ToBytes(str) {
  return new TextEncoder().encode(str);
}

export function bytesToHex(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('bytesToHex expects Uint8Array');
  }
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string') {
    throw new TypeError('hexToBytes expects a string');
  }
  if (hex.length === 0 || hex.length % 2 !== 0 || !HEX_RE.test(hex)) {
    throw new RangeError('Invalid strict lowercase hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function isValidSha256Hex(hex) {
  return typeof hex === 'string' && SHA256_HEX_RE.test(hex);
}

export function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

// Compact FIPS 180-4 SHA-256 fallback used only when crypto.subtle is unavailable
// (for example, insecure non-localhost HTTP origins or restricted file:// contexts).
const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256Fallback(data) {
  const len = data.length;
  const bitLenHi = Math.floor(len / 0x20000000);
  const bitLenLo = (len << 3) >>> 0;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(data);
  buf[len] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, false);
  ov.setUint32(4, h1, false);
  ov.setUint32(8, h2, false);
  ov.setUint32(12, h3, false);
  ov.setUint32(16, h4, false);
  ov.setUint32(20, h5, false);
  ov.setUint32(24, h6, false);
  ov.setUint32(28, h7, false);
  return out;
}

/**
 * Browser SubtleCrypto SHA-256 helper (returns lowercase 64-char hex).
 * Falls back cleanly to pure JS SHA-256 if crypto.subtle is unavailable.
 */
export async function sha256HexAsync(bytes) {
  const input = bytes instanceof Uint8Array ? bytes : utf8ToBytes(String(bytes));
  if (globalThis.crypto && globalThis.crypto.subtle && typeof globalThis.crypto.subtle.digest === 'function') {
    const digest = await globalThis.crypto.subtle.digest('SHA-256', input);
    return bytesToHex(new Uint8Array(digest));
  }
  return bytesToHex(sha256Fallback(input));
}

export async function hashLeafAsync(record) {
  const payload = utf8ToBytes(canonicalJson(record));
  return sha256HexAsync(concatBytes(new Uint8Array([LEAF_DOMAIN_PREFIX]), payload));
}

export async function hashNodeAsync(leftHex, rightHex) {
  const left = hexToBytes(leftHex);
  const right = hexToBytes(rightHex);
  return sha256HexAsync(concatBytes(new Uint8Array([NODE_DOMAIN_PREFIX]), left, right));
}

/**
 * Browser-compatible Merkle inclusion proof verifier using SubtleCrypto.
 * Returns { valid, computedRoot, steps } for rich UI inspection.
 */
export async function verifyInclusionProofDetailedAsync(leafHex, proof, rootHex) {
  if (!isValidSha256Hex(leafHex) || !isValidSha256Hex(rootHex) || !Array.isArray(proof)) {
    return { valid: false, computedRoot: null, steps: [], error: 'Malformed leaf, proof, or root hash' };
  }
  let current = leafHex;
  const steps = [];
  for (let i = 0; i < proof.length; i++) {
    const step = proof[i];
    if (!step || (step.position !== 'left' && step.position !== 'right') || !isValidSha256Hex(step.hash)) {
      return { valid: false, computedRoot: null, steps, error: `Invalid proof step at index ${i}` };
    }
    const left = step.position === 'left' ? step.hash : current;
    const right = step.position === 'left' ? current : step.hash;
    const next = await hashNodeAsync(left, right);
    steps.push({
      level: i,
      position: step.position,
      sibling: step.hash,
      inputHash: current,
      outputHash: next,
    });
    current = next;
  }
  return {
    valid: current === rootHex,
    computedRoot: current,
    steps,
    error: current === rootHex ? null : 'Computed Merkle root does not match expected root',
  };
}

export async function verifyInclusionProofAsync(leafHex, proof, rootHex) {
  const res = await verifyInclusionProofDetailedAsync(leafHex, proof, rootHex);
  return res.valid;
}

/**
 * Computes the expected sequence of sibling directions ('left' | 'right') for a given
 * leafIndex inside a tree of leafCount leaves using odd-trailing-node promotion.
 */
export function expectedProofDirections(leafIndex, leafCount) {
  if (!Number.isSafeInteger(leafCount) || leafCount < 1) {
    return null;
  }
  if (!Number.isSafeInteger(leafIndex) || leafIndex < 0 || leafIndex >= leafCount) {
    return null;
  }
  const directions = [];
  let idx = leafIndex;
  let levelCount = leafCount;
  while (levelCount > 1) {
    const isRight = (idx % 2) === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    if (siblingIdx < levelCount) {
      directions.push(isRight ? 'left' : 'right');
    }
    idx = Math.floor(idx / 2);
    levelCount = Math.ceil(levelCount / 2);
  }
  return directions;
}

/**
 * Browser-compatible Merkle inclusion proof verifier that cryptographically binds
 * proof step directions and length to (leafIndex, leafCount).
 */
export async function verifyPositionedInclusionProofDetailedAsync(leafHex, proof, rootHex, leafIndex, leafCount) {
  if (!isValidSha256Hex(leafHex) || !isValidSha256Hex(rootHex) || !Array.isArray(proof)) {
    return { valid: false, computedRoot: null, steps: [], error: 'Malformed leaf, proof, or root hash' };
  }
  const expectedDirs = expectedProofDirections(leafIndex, leafCount);
  if (expectedDirs === null) {
    return { valid: false, computedRoot: null, steps: [], error: `Invalid leafIndex (${leafIndex}) for leafCount (${leafCount})` };
  }
  if (proof.length !== expectedDirs.length) {
    return {
      valid: false,
      computedRoot: null,
      steps: [],
      error: `Proof length (${proof.length}) does not match expected path depth (${expectedDirs.length}) for leafIndex ${leafIndex} of ${leafCount}`,
    };
  }
  let current = leafHex;
  const steps = [];
  for (let i = 0; i < proof.length; i++) {
    const step = proof[i];
    if (!step || (step.position !== 'left' && step.position !== 'right') || !isValidSha256Hex(step.hash)) {
      return { valid: false, computedRoot: null, steps, error: `Invalid proof step at index ${i}` };
    }
    if (step.position !== expectedDirs[i]) {
      return {
        valid: false,
        computedRoot: null,
        steps,
        error: `Proof direction mismatch at hop ${i}: expected "${expectedDirs[i]}" for leafIndex ${leafIndex}, got "${step.position}"`,
      };
    }
    const left = step.position === 'left' ? step.hash : current;
    const right = step.position === 'left' ? current : step.hash;
    const next = await hashNodeAsync(left, right);
    steps.push({
      level: i,
      position: step.position,
      sibling: step.hash,
      inputHash: current,
      outputHash: next,
    });
    current = next;
  }
  return {
    valid: current === rootHex,
    computedRoot: current,
    steps,
    error: current === rootHex ? null : 'Computed Merkle root does not match expected root',
  };
}

export async function verifyPositionedInclusionProofAsync(leafHex, proof, rootHex, leafIndex, leafCount) {
  const res = await verifyPositionedInclusionProofDetailedAsync(leafHex, proof, rootHex, leafIndex, leafCount);
  return res.valid;
}

/**
 * Normalize a single Wave 01 Genesis child record for Merkle commitment.
 * Binds coderNumber, inscription, id, sat, contentType, and lexicographically sorted traits.
 */
export function normalizeGenesisRecord(item) {
  const sortedTraits = {};
  const traitKeys = Object.keys(item.traits || {}).sort();
  for (const k of traitKeys) {
    sortedTraits[k] = item.traits[k];
  }
  return {
    coderNumber: item.coderNumber,
    contentType: item.contentType,
    id: item.id,
    inscription: item.inscription,
    sat: item.sat,
    traits: sortedTraits,
  };
}

/**
 * Normalize a single 3,000 Archive catalog slot record for Merkle commitment (v2).
 * Commits all defined catalog fields including fighter-determining traits (hd, ho, hs, ex, gl, cat)
 * and explicitly preserves Classified status on unreleased Legendary/Tribute Wave 02+ slots.
 */
export function normalizeArchiveRecord(item) {
  const out = {};
  for (const key of ARCHIVE_RECORD_KEYS) {
    if (item[key] !== undefined) {
      out[key] = item[key];
    }
  }
  return out;
}
