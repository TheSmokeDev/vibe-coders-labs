/**
 * Full BIP-173 (Bech32) and BIP-350 (Bech32m) encoder, decoder, and Bitcoin Taproot (P2TR) verifier.
 * Zero external dependencies. Designed for off-chain claim verification and P2TR scriptPubKey derivation.
 */

export const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
export const BECH32_CONST = 1;
export const BECH32M_CONST = 0x2bc830a3;

// secp256k1 field prime P = 2^256 - 2^32 - 977 and sqrt exponent (P + 1) / 4 (P ≡ 3 mod 4)
const SECP256K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP256K1_SQRT_EXP =
  0x3fffffffffffffffffffffffffffffffffffffffffffffffffffffffbfffff0cn;

function modPow(base, exp, mod) {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

/**
 * Verifies BIP-340 / BIP-341 secp256k1 lift_x(x):
 *   0 <= x < P and (x^3 + 7) is a quadratic residue mod P.
 * Prevents accepting off-curve Bech32m bc1p... strings that are provably unspendable on L1.
 */
export function isValidSecp256k1XOnly(witnessProgramBytes) {
  if (!(witnessProgramBytes instanceof Uint8Array) || witnessProgramBytes.length !== 32) {
    return false;
  }
  let x = 0n;
  for (let i = 0; i < 32; i += 1) {
    x = (x << 8n) | BigInt(witnessProgramBytes[i]);
  }
  if (x >= SECP256K1_P) {
    return false;
  }
  const rhs = (((x * x) % SECP256K1_P) * x + 7n) % SECP256K1_P;
  const y = modPow(rhs, SECP256K1_SQRT_EXP, SECP256K1_P);
  return (y * y) % SECP256K1_P === rhs;
}

const GENERATORS = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

const CHARSET_MAP = new Map(
  BECH32_CHARSET.split('').map((ch, idx) => [ch, idx])
);

export function polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i += 1) {
      if ((top >>> i) & 1) {
        chk ^= GENERATORS[i];
      }
    }
  }
  return chk >>> 0;
}

export function hrpExpand(hrp) {
  const expanded = [];
  for (let i = 0; i < hrp.length; i += 1) {
    expanded.push(hrp.charCodeAt(i) >>> 5);
  }
  expanded.push(0);
  for (let i = 0; i < hrp.length; i += 1) {
    expanded.push(hrp.charCodeAt(i) & 31);
  }
  return expanded;
}

export function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const maxv = (1 << toBits) - 1;
  const result = [];

  for (const value of data) {
    if (value < 0 || (value >>> fromBits) !== 0) {
      throw new Error(`Invalid bit group value: ${value}`);
    }
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      result.push((acc >>> bits) & maxv);
    }
  }

  if (pad) {
    if (bits > 0) {
      result.push((acc << (toBits - bits)) & maxv);
    }
  } else {
    if (bits >= fromBits) {
      throw new Error('Excess non-zero padding length in Bech32 payload');
    }
    if (((acc << (toBits - bits)) & maxv) !== 0) {
      throw new Error('Non-zero trailing padding bits in Bech32 payload');
    }
  }

  return result;
}

export function decodeBech32(address) {
  if (typeof address !== 'string' || address.length === 0) {
    throw new Error('Address must be a non-empty string');
  }
  if (address.length < 8 || address.length > 90) {
    throw new Error(`Invalid Bech32 length (${address.length}); must be between 8 and 90`);
  }

  let hasLower = false;
  let hasUpper = false;
  for (let i = 0; i < address.length; i += 1) {
    const code = address.charCodeAt(i);
    if (code < 33 || code > 126) {
      throw new Error(`Invalid ASCII byte ${code} at index ${i}`);
    }
    if (code >= 97 && code <= 122) hasLower = true;
    if (code >= 65 && code <= 90) hasUpper = true;
  }
  if (hasLower && hasUpper) {
    throw new Error('Mixed case is forbidden by BIP-173/BIP-350');
  }

  const lower = address.toLowerCase();
  const sepIndex = lower.lastIndexOf('1');
  if (sepIndex < 1) {
    throw new Error('Missing Bech32 separator "1" or empty HRP');
  }
  if (sepIndex + 7 > lower.length) {
    throw new Error('Data section too short (checksum requires at least 6 characters)');
  }

  const hrp = lower.slice(0, sepIndex);
  const dataPart = lower.slice(sepIndex + 1);
  const words = [];

  for (let i = 0; i < dataPart.length; i += 1) {
    const ch = dataPart[i];
    const val = CHARSET_MAP.get(ch);
    if (val === undefined) {
      throw new Error(`Invalid Bech32 character "${ch}" at index ${sepIndex + 1 + i}`);
    }
    words.push(val);
  }

  const pm = polymod([...hrpExpand(hrp), ...words]);
  let encoding = null;
  if (pm === BECH32_CONST) {
    encoding = 'bech32';
  } else if (pm === BECH32M_CONST) {
    encoding = 'bech32m';
  } else {
    throw new Error(
      `Invalid Bech32/Bech32m checksum (polymod 0x${pm.toString(16)}, expected 0x2bc830a3 for Bech32m)`
    );
  }

  return {
    hrp,
    words: words.slice(0, -6),
    checksumWords: words.slice(-6),
    encoding,
    polymod: pm,
    polymodHex: `0x${pm.toString(16).padStart(8, '0')}`,
  };
}

export function decodeSegwitAddress(address, expectedHrp = 'bc') {
  const decoded = decodeBech32(address);
  if (decoded.hrp !== expectedHrp) {
    throw new Error(`Unexpected HRP "${decoded.hrp}"; expected "${expectedHrp}"`);
  }
  if (decoded.words.length < 1) {
    throw new Error('Missing SegWit witness version');
  }

  const witnessVersion = decoded.words[0];
  if (witnessVersion > 16) {
    throw new Error(`Invalid SegWit witness version ${witnessVersion}; must be 0..16`);
  }

  if (witnessVersion === 0 && decoded.encoding !== 'bech32') {
    throw new Error('SegWit v0 addresses must use Bech32 (constant 1), not Bech32m');
  }
  if (witnessVersion >= 1 && decoded.encoding !== 'bech32m') {
    throw new Error('SegWit v1+ (Taproot) addresses must use Bech32m (constant 0x2bc830a3)');
  }

  const programBytes = convertBits(decoded.words.slice(1), 5, 8, false);
  if (programBytes.length < 2 || programBytes.length > 40) {
    throw new Error(`Invalid witness program length ${programBytes.length}`);
  }
  if (witnessVersion === 0 && programBytes.length !== 20 && programBytes.length !== 32) {
    throw new Error(`Invalid SegWit v0 program length ${programBytes.length}`);
  }
  if (witnessVersion === 1 && programBytes.length !== 32) {
    throw new Error(`Taproot (SegWit v1) witness program must be 32 bytes, got ${programBytes.length}`);
  }

  const programHex = Buffer.from(programBytes).toString('hex');
  const opVersion = witnessVersion === 0 ? 0x00 : 0x50 + witnessVersion;
  const scriptPubKeyHex = Buffer.concat([
    Buffer.from([opVersion, programBytes.length]),
    Buffer.from(programBytes),
  ]).toString('hex');

  return {
    hrp: decoded.hrp,
    witnessVersion,
    encoding: decoded.encoding,
    polymod: decoded.polymod,
    polymodHex: decoded.polymodHex,
    witnessProgram: Uint8Array.from(programBytes),
    witnessProgramHex: programHex,
    scriptPubKeyHex,
  };
}

/**
 * Verifies a Bitcoin mainnet Taproot (P2TR, bc1p...) address strictly per BIP-350.
 * Never throws; returns a structured audit object.
 */
export function verifyMainnetTaprootAddress(address, { allowUppercase = false } = {}) {
  if (typeof address !== 'string') {
    return { valid: false, reason: 'Address must be a string' };
  }
  if (!allowUppercase && address !== address.toLowerCase()) {
    return { valid: false, reason: 'Taproot address must be canonical lowercase (bc1p...)' };
  }
  if (address.length !== 62) {
    return {
      valid: false,
      reason: `Mainnet Taproot (P2TR) address must be 62 characters, got ${address.length}`,
    };
  }
  if (!address.toLowerCase().startsWith('bc1p')) {
    return {
      valid: false,
      reason: 'Mainnet Taproot address must start with "bc1p"',
    };
  }

  try {
    const segwit = decodeSegwitAddress(address, 'bc');
    if (segwit.witnessVersion !== 1) {
      return {
        valid: false,
        reason: `Expected Taproot witness version 1, got v${segwit.witnessVersion}`,
      };
    }
    if (segwit.encoding !== 'bech32m' || segwit.polymod !== BECH32M_CONST) {
      return {
        valid: false,
        reason: 'Address failed BIP-350 Bech32m checksum constant 0x2bc830a3',
      };
    }
    if (segwit.witnessProgram.length !== 32) {
      return {
        valid: false,
        reason: `Taproot x-only pubkey must be 32 bytes, got ${segwit.witnessProgram.length}`,
      };
    }
    if (!isValidSecp256k1XOnly(segwit.witnessProgram)) {
      return {
        valid: false,
        reason: 'Taproot witness program is not a valid secp256k1 x-only public key (fails BIP-341 lift_x)',
      };
    }

    return {
      valid: true,
      address: address.toLowerCase(),
      hrp: segwit.hrp,
      witnessVersion: segwit.witnessVersion,
      encoding: segwit.encoding,
      polymodHex: segwit.polymodHex,
      // NOTE: bc1p... encodes the 32-byte TWEAKED Taproot output key Q (witness program),
      // NEVER the untweaked BIP-341/371 tapInternalKey P.
      tweakedOutputKeyHex: segwit.witnessProgramHex,
      witnessProgramHex: segwit.witnessProgramHex,
      xOnlyPubkeyHex: segwit.witnessProgramHex,
      scriptPubKeyHex: segwit.scriptPubKeyHex,
    };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Normalizes a mainnet Taproot address (including all-uppercase BIP-350 QR codes like BC1P...)
 * to canonical lowercase bc1p... while strictly rejecting mixed-case addresses per BIP-173/350.
 */
export function normalizeMainnetTaprootAddress(address) {
  if (typeof address !== 'string') {
    return { valid: false, reason: 'Address must be a string' };
  }
  const trimmed = address.trim();
  const audit = verifyMainnetTaprootAddress(trimmed, { allowUppercase: true });
  if (!audit.valid) {
    return audit;
  }
  return {
    ...audit,
    normalizedFromUppercase: trimmed !== audit.address,
  };
}

export function assertMainnetTaprootAddress(address, options) {
  const result = verifyMainnetTaprootAddress(address, options);
  if (!result.valid) {
    throw new Error(`Invalid Bitcoin Taproot address: ${result.reason}`);
  }
  return result;
}

/**
 * Encodes a 32-byte Taproot x-only public key into a canonical BIP-350 Bech32m address.
 */
export function encodeTaprootAddress(xOnlyPubkeyHex, hrp = 'bc') {
  const cleanHex = xOnlyPubkeyHex.startsWith('0x') ? xOnlyPubkeyHex.slice(2) : xOnlyPubkeyHex;
  if (!/^[0-9a-fA-F]{64}$/.test(cleanHex)) {
    throw new Error('Taproot x-only pubkey must be exactly 32 bytes (64 hex chars)');
  }
  const bytes = Buffer.from(cleanHex, 'hex');
  const words = [1, ...convertBits([...bytes], 8, 5, true)];
  const values = [...hrpExpand(hrp), ...words, 0, 0, 0, 0, 0, 0];
  const pm = polymod(values) ^ BECH32M_CONST;
  const checksum = [];
  for (let i = 0; i < 6; i += 1) {
    checksum.push((pm >>> (5 * (5 - i))) & 31);
  }
  return `${hrp}1${[...words, ...checksum].map((w) => BECH32_CHARSET[w]).join('')}`;
}
