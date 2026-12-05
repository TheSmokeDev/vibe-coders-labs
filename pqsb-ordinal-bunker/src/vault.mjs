/**
 * Passphrase-encrypted AES-256-GCM + scrypt bunker vault container for PQSB
 * one-time lock files.
 *
 * Security hardening:
 *  - Every security-relevant metadata field (including lockOutpoint,
 *    spentByTxid, and SHA-256 of savedSpendHex) is bound into AES-256-GCM AAD,
 *    so tampering with RBF state or rebroadcast hex is detected immediately.
 *  - Strict 16-byte (128-bit) GCM authTagLength, 12-byte IV, 32-byte salt,
 *    and bounded power-of-2 scrypt parameters.
 *  - Atomic fsync'd vault writes + symlink-safe plaintext shredding.
 *
 * MIT License — Vibe Coders: Genesis (@OrdVibeHQ)
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { parseRawTx, sha256, strictHexToBuffer } from './btc-tx.mjs';

export const VAULT_FORMAT = 'vibecoders-pqsb-bunker-vault-v1';

const SCRYPT_PARAMS = Object.freeze({
  N: 32768, // 2^15 (fast interactive CLI; unseal accepts up to 2^20)
  r: 8,
  p: 1,
  keyLen: 32,
  maxmem: 64 * 1024 * 1024,
});

function isPowerOfTwo(n) {
  return Number.isInteger(n) && n > 0 && (n & (n - 1)) === 0;
}

function deriveKey(passphrase, salt, params = SCRYPT_PARAMS) {
  if (typeof passphrase !== 'string' || passphrase.length < 12) {
    throw new Error('Vault passphrase must be at least 12 characters.');
  }
  const passBuf = Buffer.from(passphrase, 'utf8');
  try {
    return crypto.scryptSync(passBuf, salt, params.keyLen, {
      N: params.N,
      r: params.r,
      p: params.p,
      maxmem: params.maxmem,
    });
  } finally {
    passBuf.fill(0);
  }
}

function canonicalAad(meta) {
  const savedHex = typeof meta?.savedSpendHex === 'string' && meta.savedSpendHex.length > 0
    ? meta.savedSpendHex
    : null;
  const clean = {
    format: VAULT_FORMAT,
    inscriptionId: meta?.inscriptionId ?? null,
    lockAddress: meta?.lockAddress ?? null,
    lockOutpoint: meta?.lockOutpoint ?? null,
    level: meta?.level ?? null,
    network: meta?.network ?? 'main',
    createdAt: meta?.createdAt ?? null,
    spentByTxid: meta?.spentByTxid ?? null,
    savedSpendHexSha256: savedHex ? sha256(Buffer.from(savedHex, 'utf8')).toString('hex') : null,
  };
  return Buffer.from(JSON.stringify(clean), 'utf8');
}

/**
 * Encrypt a plaintext PQSB lock JSON object + metadata into a tamper-evident
 * AES-256-GCM vault container.
 */
export function sealVaultObject({ lockJson, meta, passphrase }) {
  if (!lockJson || typeof lockJson !== 'object') {
    throw new Error('Missing PQSB lockJson payload.');
  }
  const salt = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const key = deriveKey(passphrase, salt);
  let plaintext = null;

  try {
    const normalizedMeta = {
      inscriptionId: meta?.inscriptionId ?? null,
      lockAddress: meta?.lockAddress ?? null,
      lockOutpoint: meta?.lockOutpoint ?? null,
      level: Number(meta?.level ?? 88),
      network: meta?.network ?? lockJson.network ?? 'main',
      createdAt: meta?.createdAt ?? new Date().toISOString(),
      spentByTxid: meta?.spentByTxid ?? lockJson.spent_by ?? null,
      savedSpendHex: meta?.savedSpendHex ?? null,
    };

    const aad = canonicalAad(normalizedMeta);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    cipher.setAAD(aad);
    plaintext = Buffer.from(JSON.stringify(lockJson), 'utf8');
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();

    return {
      format: VAULT_FORMAT,
      kdf: {
        algorithm: 'scrypt',
        N: SCRYPT_PARAMS.N,
        r: SCRYPT_PARAMS.r,
        p: SCRYPT_PARAMS.p,
        keyLen: SCRYPT_PARAMS.keyLen,
        saltHex: salt.toString('hex'),
      },
      cipher: {
        algorithm: 'aes-256-gcm',
        ivHex: iv.toString('hex'),
        authTagHex: authTag.toString('hex'),
      },
      meta: normalizedMeta,
      ciphertextHex: ciphertext.toString('hex'),
    };
  } finally {
    key.fill(0);
    if (plaintext) plaintext.fill(0);
  }
}

/**
 * Decrypt and authenticate a sealed `.bunker.enc` vault container.
 * Strictly validates KDF/cipher parameters and full 128-bit GCM auth tag.
 */
export function unsealVaultObject(envelope, passphrase) {
  if (!envelope || typeof envelope !== 'object' || envelope.format !== VAULT_FORMAT) {
    throw new Error(`Unsupported vault format: ${envelope?.format}`);
  }
  if (envelope.kdf?.algorithm !== 'scrypt') {
    throw new Error(`Unsupported KDF algorithm: ${envelope.kdf?.algorithm}`);
  }
  if (envelope.cipher?.algorithm !== 'aes-256-gcm') {
    throw new Error(`Unsupported cipher algorithm: ${envelope.cipher?.algorithm}`);
  }
  const { N, r, p, keyLen, saltHex } = envelope.kdf;
  if (
    !isPowerOfTwo(N) ||
    N < 16384 ||
    N > 1048576 ||
    !Number.isInteger(r) ||
    r < 1 ||
    r > 32 ||
    !Number.isInteger(p) ||
    p < 1 ||
    p > 8 ||
    keyLen !== 32
  ) {
    throw new Error('Invalid or out-of-bounds vault KDF parameters.');
  }

  let salt;
  let iv;
  let authTag;
  let ciphertext;
  try {
    salt = strictHexToBuffer(saltHex, 'saltHex');
    iv = strictHexToBuffer(envelope.cipher?.ivHex, 'ivHex');
    authTag = strictHexToBuffer(envelope.cipher?.authTagHex, 'authTagHex');
    ciphertext = strictHexToBuffer(envelope.ciphertextHex, 'ciphertextHex');
  } catch (err) {
    throw new Error(`Malformed vault container fields: ${err.message}`);
  }

  if (salt.length !== 32) throw new Error(`Invalid salt length: ${salt.length} (expected 32 B)`);
  if (iv.length !== 12) throw new Error(`Invalid GCM IV length: ${iv.length} (expected 12 B)`);
  if (authTag.length !== 16) {
    throw new Error(`Invalid GCM auth tag length: ${authTag.length} (expected 16 B / 128-bit)`);
  }

  const maxmem = Math.max(128 * 1024 * 1024, 256 * N * r);
  const key = deriveKey(passphrase, salt, { N, r, p, keyLen, maxmem });
  let plaintext = null;

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    decipher.setAAD(canonicalAad(envelope.meta));
    decipher.setAuthTag(authTag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return {
      meta: { ...envelope.meta },
      lockJson: JSON.parse(plaintext.toString('utf8')),
    };
  } catch {
    throw new Error('Failed to unseal vault: wrong passphrase or tampered vault container.');
  } finally {
    key.fill(0);
    if (plaintext) plaintext.fill(0);
  }
}

/**
 * Record a completed spend txid + exact raw hex on the vault envelope so
 * future RBF re-grinding is refused while identical-hex rebroadcast works.
 */
export function recordSpendOnVault(envelope, { txid, spendHex, lockOutpoint = null, passphrase }) {
  const cleanHex = String(spendHex ?? '').trim();
  const parsedSpend = parseRawTx(cleanHex);
  if (parsedSpend.txid !== txid) {
    throw new Error(`Spend hex txid (${parsedSpend.txid}) does not match recorded txid (${txid}).`);
  }

  // Always authenticate the existing envelope before trusting or mutating state
  const { lockJson, meta } = unsealVaultObject(envelope, passphrase);

  const existingTxid = meta.spentByTxid || lockJson.spent_by;
  if (existingTxid) {
    if (existingTxid === txid && meta.savedSpendHex === cleanHex) {
      return envelope; // Idempotent identical spend
    }
    throw new Error(
      `REFUSED (RBF BANNED): Vault already spent by ${existingTxid}. Never overwrite or re-grind a one-time PQSB lock.`,
    );
  }

  lockJson.spent_by = txid;
  return sealVaultObject({
    lockJson,
    meta: {
      ...meta,
      lockOutpoint: lockOutpoint || meta.lockOutpoint || null,
      spentByTxid: txid,
      savedSpendHex: cleanHex,
    },
    passphrase,
  });
}

/**
 * Return the saved spend hex for safe identical-hex rebroadcasting.
 * Always verifies txid === parseRawTx(savedSpendHex).txid; when `passphrase`
 * is provided, also authenticates the GCM vault tag to rule out tampering.
 */
export function getRebroadcastPayload(envelope, { passphrase = null } = {}) {
  let authenticated = false;
  if (passphrase) {
    unsealVaultObject(envelope, passphrase);
    authenticated = true;
  }
  if (!envelope?.meta?.savedSpendHex || !envelope?.meta?.spentByTxid) {
    throw new Error('Vault has no recorded spend yet.');
  }
  const parsed = parseRawTx(envelope.meta.savedSpendHex);
  if (parsed.txid !== envelope.meta.spentByTxid) {
    throw new Error(
      `REFUSED: Saved spend hex txid (${parsed.txid}) does not match spentByTxid (${envelope.meta.spentByTxid}) — vault may be tampered!`,
    );
  }
  return {
    txid: envelope.meta.spentByTxid,
    spendHex: envelope.meta.savedSpendHex,
    authenticated,
    note: 'Identical-hex rebroadcast is safe. NEVER re-grind a different transaction (RBF is banned on PQSB). Use CPFP from Output 0 to bump fees.',
  };
}

/**
 * Atomic, fsync'd write of a vault file (mode 0o600).
 */
export function writeVaultFile(filePath, envelope) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  const payload = Buffer.from(`${JSON.stringify(envelope, null, 2)}\n`, 'utf8');
  const fd = fs.openSync(tmpPath, 'wx', 0o600);
  try {
    fs.writeSync(fd, payload, 0, payload.length, 0);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpPath, filePath);
}

export function readVaultFile(filePath) {
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

/**
 * Overwrite a regular plaintext secret file (never following symlinks) with
 * random bytes + zeros before unlinking.
 */
export function shredPlaintextFile(filePath) {
  if (!fs.existsSync(filePath)) return false;
  const stat = fs.lstatSync(filePath);
  if (!stat.isFile()) {
    throw new Error(`Refused to shred non-regular file (symlink/directory): ${filePath}`);
  }
  if (stat.size > 0) {
    const fd = fs.openSync(filePath, 'r+');
    try {
      fs.writeSync(fd, crypto.randomBytes(stat.size), 0, stat.size, 0);
      fs.fsyncSync(fd);
      fs.writeSync(fd, Buffer.alloc(stat.size, 0), 0, stat.size, 0);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  }
  fs.unlinkSync(filePath);
  return true;
}
