/**
 * Pure-JS zero-dependency Bitcoin SegWit transaction parser, Bech32/Bech32m
 * encoder/decoder (BIP-173 / BIP-350), P2WSH standard relay checker, and
 * PQSB-segwit (pins lock) structural recognizer.
 *
 * MIT License — Vibe Coders: Genesis (@OrdVibeHQ)
 * Built independently to verify public Bitcoin L1 transactions produced by
 * Espresso Systems' PQSB (unaffiliated). Zero upstream code is vendored here.
 */
import crypto from 'node:crypto';

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;

export const NETWORK_HRP = Object.freeze({
  main: 'bc',
  mainnet: 'bc',
  test: 'tb',
  testnet: 'tb',
  signet: 'tb',
  regtest: 'bcrt',
});

export function normalizeNetwork(network = 'main') {
  const n = String(network).toLowerCase().trim();
  if (n === 'main' || n === 'mainnet') return 'main';
  if (n === 'test' || n === 'testnet') return 'test';
  if (n === 'signet') return 'signet';
  if (n === 'regtest') return 'regtest';
  throw new Error(`Unsupported Bitcoin network: ${network}`);
}

export function hrpMatchesNetwork(hrp, network = 'main') {
  const expected = NETWORK_HRP[normalizeNetwork(network)];
  return hrp === expected;
}

export function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

export function sha256d(buf) {
  return sha256(sha256(buf));
}

function polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= GEN[i];
    }
  }
  return chk >>> 0;
}

function hrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || (value >> fromBits) !== 0) {
      throw new Error('Invalid Bech32 bit value');
    }
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) ret.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error('Invalid Bech32 padding');
  }
  return ret;
}

export function encodeSegwitAddress(network, version, program) {
  const hrp = NETWORK_HRP[normalizeNetwork(network)];
  if (version < 0 || version > 16) throw new Error(`Invalid witness version: ${version}`);
  if (program.length < 2 || program.length > 40) throw new Error(`Invalid witness program length: ${program.length}`);
  if (version === 0 && program.length !== 20 && program.length !== 32) {
    throw new Error('SegWit v0 witness program must be 20 or 32 bytes');
  }
  if (version === 1 && program.length !== 32) {
    throw new Error('Taproot (v1) witness program must be 32 bytes');
  }
  const data = [version, ...convertBits(program, 8, 5, true)];
  const spec = version === 0 ? BECH32_CONST : BECH32M_CONST;
  const mod = polymod([...hrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0]) ^ spec;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((mod >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...data, ...checksum].map((d) => BECH32_CHARSET[d]).join('')}`;
}

export function p2wshAddressFromWitnessScript(witnessScriptHexOrBuf, network = 'main') {
  const scriptBuf = Buffer.isBuffer(witnessScriptHexOrBuf)
    ? witnessScriptHexOrBuf
    : strictHexToBuffer(witnessScriptHexOrBuf, 'witnessScript');
  return encodeSegwitAddress(network, 0, sha256(scriptBuf));
}

export function decodeSegwitAddress(address) {
  if (typeof address !== 'string' || address.length < 14 || address.length > 90) {
    throw new Error('Invalid Bech32/Bech32m address length');
  }
  for (let i = 0; i < address.length; i++) {
    const code = address.charCodeAt(i);
    if (code < 33 || code > 126) throw new Error('Invalid ASCII character in Bech32 address');
  }
  const hasLower = /[a-z]/.test(address);
  const hasUpper = /[A-Z]/.test(address);
  if (hasLower && hasUpper) throw new Error('Mixed-case Bech32 address');
  const lower = address.toLowerCase();
  const sep = lower.lastIndexOf('1');
  if (sep < 1 || sep + 7 > lower.length) throw new Error('Missing Bech32 separator');

  const hrp = lower.slice(0, sep);
  const dataPart = lower.slice(sep + 1);
  const words = [];
  for (const ch of dataPart) {
    const idx = BECH32_CHARSET.indexOf(ch);
    if (idx === -1) throw new Error(`Invalid Bech32 character: ${ch}`);
    words.push(idx);
  }

  const check = polymod([...hrpExpand(hrp), ...words]);
  if (check !== BECH32_CONST && check !== BECH32M_CONST) {
    throw new Error('Invalid Bech32/Bech32m checksum');
  }

  const version = words[0];
  if (version > 16) throw new Error(`Invalid witness version: ${version}`);
  if ((version === 0) !== (check === BECH32_CONST)) {
    throw new Error('Bech32/Bech32m checksum constant mismatch for witness version');
  }
  const program = Buffer.from(convertBits(words.slice(1, -6), 5, 8, false));
  if (program.length < 2 || program.length > 40) throw new Error('Invalid witness program length');
  if (version === 0 && program.length !== 20 && program.length !== 32) {
    throw new Error('SegWit v0 program must be 20 or 32 bytes');
  }
  if (version === 1 && program.length !== 32) {
    throw new Error('Taproot (v1) program must be 32 bytes');
  }

  let kind = 'unknown';
  if (version === 0 && program.length === 20) kind = 'p2wpkh';
  else if (version === 0 && program.length === 32) kind = 'p2wsh';
  else if (version === 1 && program.length === 32) kind = 'p2tr';

  const scriptPubKey = Buffer.concat([
    Buffer.from([version === 0 ? 0x00 : 0x50 + version, program.length]),
    program,
  ]);

  let network = 'unknown';
  if (hrp === 'bc') network = 'main';
  else if (hrp === 'tb') network = 'test';
  else if (hrp === 'bcrt') network = 'regtest';

  return { hrp, network, version, program, kind, scriptPubKey, canonical: lower };
}

export function scriptPubKeyToAddress(scriptPubKey, network = 'main') {
  const buf = Buffer.isBuffer(scriptPubKey)
    ? scriptPubKey
    : strictHexToBuffer(scriptPubKey, 'scriptPubKey');
  if (buf.length === 22 && buf[0] === 0x00 && buf[1] === 0x14) {
    return { kind: 'p2wpkh', address: encodeSegwitAddress(network, 0, buf.subarray(2)) };
  }
  if (buf.length === 34 && buf[0] === 0x00 && buf[1] === 0x20) {
    return { kind: 'p2wsh', address: encodeSegwitAddress(network, 0, buf.subarray(2)) };
  }
  if (buf.length === 34 && buf[0] === 0x51 && buf[1] === 0x20) {
    return { kind: 'p2tr', address: encodeSegwitAddress(network, 1, buf.subarray(2)) };
  }
  if (buf.length > 0 && buf[0] === 0x6a) {
    return { kind: 'op_return', address: null };
  }
  return { kind: 'non-segwit', address: null };
}

export function strictHexToBuffer(hexStr, label = 'hex') {
  if (typeof hexStr !== 'string') throw new Error(`Expected ${label} string`);
  const trimmed = hexStr.trim();
  if (trimmed.length === 0 || trimmed.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(trimmed)) {
    throw new Error(`Invalid ${label}: must be non-empty even-length hexadecimal`);
  }
  return Buffer.from(trimmed, 'hex');
}

function assertBounds(buf, offset, needed, what) {
  if (offset < 0 || needed < 0 || offset + needed > buf.length) {
    throw new Error(`Unexpected EOF reading ${what} (need ${needed} B at ${offset}/${buf.length})`);
  }
}

function readVarInt(buf, offset) {
  assertBounds(buf, offset, 1, 'varint prefix');
  const first = buf[offset];
  if (first < 0xfd) return { value: first, next: offset + 1 };
  if (first === 0xfd) {
    assertBounds(buf, offset + 1, 2, 'varint uint16');
    const value = buf.readUInt16LE(offset + 1);
    if (value < 0xfd) throw new Error('Non-minimal CompactSize uint16 encoding');
    return { value, next: offset + 3 };
  }
  if (first === 0xfe) {
    assertBounds(buf, offset + 1, 4, 'varint uint32');
    const value = buf.readUInt32LE(offset + 1);
    if (value <= 0xffff) throw new Error('Non-minimal CompactSize uint32 encoding');
    return { value, next: offset + 5 };
  }
  assertBounds(buf, offset + 1, 8, 'varint uint64');
  const big = buf.readBigUInt64LE(offset + 1);
  if (big <= 0xffffffffn) throw new Error('Non-minimal CompactSize uint64 encoding');
  if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('Varint overflow');
  return { value: Number(big), next: offset + 9 };
}

function writeVarInt(n) {
  if (n < 0xfd) return Buffer.from([n]);
  if (n <= 0xffff) {
    const b = Buffer.alloc(3);
    b[0] = 0xfd;
    b.writeUInt16LE(n, 1);
    return b;
  }
  if (n <= 0xffffffff) {
    const b = Buffer.alloc(5);
    b[0] = 0xfe;
    b.writeUInt32LE(n, 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = 0xff;
  b.writeBigUInt64LE(BigInt(n), 1);
  return b;
}

/**
 * Parse a raw Bitcoin transaction (legacy or BIP-141 SegWit) and compute
 * exact txid, wtxid, stripped size, total size, weight, and vsize.
 */
export function parseRawTx(hexOrBuf) {
  const raw = Buffer.isBuffer(hexOrBuf) ? hexOrBuf : strictHexToBuffer(hexOrBuf, 'raw tx hex');
  if (raw.length < 10) throw new Error('Transaction too short');

  let pos = 0;
  assertBounds(raw, pos, 4, 'version');
  const version = raw.readInt32LE(pos);
  pos += 4;

  let isSegwit = false;
  if (pos + 2 <= raw.length && raw[pos] === 0x00 && raw[pos + 1] === 0x01) {
    isSegwit = true;
    pos += 2;
  }

  const inCount = readVarInt(raw, pos);
  pos = inCount.next;
  if (inCount.value === 0) throw new Error('Transaction has zero inputs');
  if (inCount.value * 41 > raw.length - pos) {
    throw new Error(`Input count ${inCount.value} exceeds remaining transaction bytes`);
  }

  const inputs = [];
  for (let i = 0; i < inCount.value; i++) {
    assertBounds(raw, pos, 36, `input[${i}] outpoint`);
    const txid = Buffer.from(raw.subarray(pos, pos + 32)).reverse().toString('hex');
    pos += 32;
    const vout = raw.readUInt32LE(pos);
    pos += 4;
    const scriptLen = readVarInt(raw, pos);
    pos = scriptLen.next;
    assertBounds(raw, pos, scriptLen.value + 4, `input[${i}] scriptSig+sequence`);
    const scriptSig = raw.subarray(pos, pos + scriptLen.value);
    pos += scriptLen.value;
    const sequence = raw.readUInt32LE(pos);
    pos += 4;
    inputs.push({ txid, vout, scriptSig, sequence, witness: [] });
  }

  const outCount = readVarInt(raw, pos);
  pos = outCount.next;
  if (outCount.value === 0) throw new Error('Transaction has zero outputs');
  if (outCount.value * 9 > raw.length - pos) {
    throw new Error(`Output count ${outCount.value} exceeds remaining transaction bytes`);
  }

  const outputs = [];
  for (let i = 0; i < outCount.value; i++) {
    assertBounds(raw, pos, 8, `output[${i}] value`);
    const valueBig = raw.readBigInt64LE(pos);
    if (valueBig < 0n || valueBig > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error('Invalid output satoshi value');
    }
    const value = Number(valueBig);
    pos += 8;
    const spkLen = readVarInt(raw, pos);
    pos = spkLen.next;
    assertBounds(raw, pos, spkLen.value, `output[${i}] scriptPubKey`);
    const scriptPubKey = raw.subarray(pos, pos + spkLen.value);
    pos += spkLen.value;
    outputs.push({ value, scriptPubKey });
  }

  if (isSegwit) {
    let anyNonEmptyWitness = false;
    for (let i = 0; i < inputs.length; i++) {
      const stackCount = readVarInt(raw, pos);
      pos = stackCount.next;
      if (stackCount.value > raw.length - pos) {
        throw new Error(`Witness stack count ${stackCount.value} exceeds remaining bytes`);
      }
      if (stackCount.value > 0) anyNonEmptyWitness = true;
      const witness = [];
      for (let j = 0; j < stackCount.value; j++) {
        const itemLen = readVarInt(raw, pos);
        pos = itemLen.next;
        assertBounds(raw, pos, itemLen.value, `witness[${i}][${j}]`);
        witness.push(raw.subarray(pos, pos + itemLen.value));
        pos += itemLen.value;
      }
      inputs[i].witness = witness;
    }
    if (!anyNonEmptyWitness) {
      throw new Error('BIP-141 SegWit transaction must have at least one non-empty witness stack');
    }
  }

  assertBounds(raw, pos, 4, 'locktime');
  const locktime = raw.readUInt32LE(pos);
  pos += 4;
  if (pos !== raw.length) {
    throw new Error(`Trailing bytes after transaction end: ${raw.length - pos}`);
  }

  // Reconstruct stripped (non-witness) serialization for txid & weight
  const strippedParts = [raw.subarray(0, 4), writeVarInt(inputs.length)];
  for (const inp of inputs) {
    const voutBuf = Buffer.alloc(4);
    voutBuf.writeUInt32LE(inp.vout, 0);
    const seqBuf = Buffer.alloc(4);
    seqBuf.writeUInt32LE(inp.sequence, 0);
    strippedParts.push(
      Buffer.from(inp.txid, 'hex').reverse(),
      voutBuf,
      writeVarInt(inp.scriptSig.length),
      inp.scriptSig,
      seqBuf,
    );
  }
  strippedParts.push(writeVarInt(outputs.length));
  for (const out of outputs) {
    const valBuf = Buffer.alloc(8);
    valBuf.writeBigInt64LE(BigInt(out.value), 0);
    strippedParts.push(valBuf, writeVarInt(out.scriptPubKey.length), out.scriptPubKey);
  }
  const ltBuf = Buffer.alloc(4);
  ltBuf.writeUInt32LE(locktime, 0);
  strippedParts.push(ltBuf);

  const stripped = Buffer.concat(strippedParts);
  const txid = Buffer.from(sha256d(stripped)).reverse().toString('hex');
  const wtxid = Buffer.from(sha256d(raw)).reverse().toString('hex');
  const weight = stripped.length * 3 + raw.length;
  const vsize = Math.ceil(weight / 4);

  return {
    version,
    isSegwit,
    inputs,
    outputs,
    locktime,
    txid,
    wtxid,
    size: raw.length,
    strippedSize: stripped.length,
    weight,
    vsize,
  };
}

/**
 * Parse Bitcoin Script bytes into opcodes and pushdata chunks, counting
 * non-push opcodes (Bitcoin consensus MAX_OPS_PER_SCRIPT = 201).
 */
export function parseBitcoinScript(scriptBuf) {
  const buf = Buffer.isBuffer(scriptBuf)
    ? scriptBuf
    : strictHexToBuffer(scriptBuf, 'Bitcoin script');
  const tokens = [];
  let pos = 0;
  let nonPushOps = 0;

  while (pos < buf.length) {
    const op = buf[pos++];
    if (op >= 0x01 && op <= 0x4b) {
      if (pos + op > buf.length) throw new Error('Truncated direct push in script');
      tokens.push({ op, data: buf.subarray(pos, pos + op) });
      pos += op;
    } else if (op === 0x4c) {
      if (pos + 1 > buf.length) throw new Error('Truncated OP_PUSHDATA1');
      const len = buf[pos++];
      if (pos + len > buf.length) throw new Error('Truncated OP_PUSHDATA1 payload');
      tokens.push({ op, data: buf.subarray(pos, pos + len) });
      pos += len;
    } else if (op === 0x4d) {
      if (pos + 2 > buf.length) throw new Error('Truncated OP_PUSHDATA2');
      const len = buf.readUInt16LE(pos);
      pos += 2;
      if (pos + len > buf.length) throw new Error('Truncated OP_PUSHDATA2 payload');
      tokens.push({ op, data: buf.subarray(pos, pos + len) });
      pos += len;
    } else if (op === 0x4e) {
      if (pos + 4 > buf.length) throw new Error('Truncated OP_PUSHDATA4');
      const len = buf.readUInt32LE(pos);
      pos += 4;
      if (pos + len > buf.length) throw new Error('Truncated OP_PUSHDATA4 payload');
      tokens.push({ op, data: buf.subarray(pos, pos + len) });
      pos += len;
    } else {
      tokens.push({ op, data: null });
      if (op > 0x60) nonPushOps++;
    }
  }

  return { buf, tokens, nonPushOps, byteLength: buf.length };
}

/**
 * Check Bitcoin Core default P2WSH standardness / relay policy limits.
 */
export function checkP2wshRelayPolicy(witness) {
  const violations = [];
  if (!Array.isArray(witness) || witness.length < 2) {
    violations.push('Witness must contain stack items plus trailing witnessScript');
    return { ok: false, violations };
  }
  const script = witness[witness.length - 1];
  const stackItems = witness.slice(0, -1);

  if (script.length === 0) {
    violations.push('witnessScript is empty');
    return { ok: false, violations };
  }
  if (script.length > 3600) {
    violations.push(`witnessScript exceeds 3,600-byte standard relay limit (${script.length} B)`);
  }
  if (stackItems.length > 100) {
    violations.push(`Witness stack exceeds 100-item standard relay limit (${stackItems.length} items)`);
  }
  for (let i = 0; i < stackItems.length; i++) {
    if (stackItems[i].length > 80) {
      violations.push(`Witness item #${i} exceeds 80-byte standard relay limit (${stackItems[i].length} B)`);
    }
  }

  let parsed;
  try {
    parsed = parseBitcoinScript(script);
  } catch (err) {
    violations.push(`Malformed witnessScript: ${err.message}`);
    return { ok: false, violations, scriptBytes: script.length, stackItemCount: stackItems.length };
  }

  if (parsed.nonPushOps > 201) {
    violations.push(`witnessScript exceeds 201 non-push opcodes consensus limit (${parsed.nonPushOps} ops)`);
  }

  return {
    ok: violations.length === 0,
    violations,
    scriptBytes: script.length,
    stackItemCount: stackItems.length,
    nonPushOps: parsed.nonPushOps,
  };
}

/**
 * Recognize a PQSB-segwit P2WSH witnessScript (pins lock or legacy v1 P2WSH)
 * purely from its public opcode structure — zero secrets required.
 */
export function inspectPqsbWitnessScript(scriptHexOrBuf) {
  const parsed = parseBitcoinScript(scriptHexOrBuf);
  const { buf, tokens, nonPushOps, byteLength } = parsed;

  // Count leading 20-byte HASH160 commitment pushes
  let commitments = 0;
  while (
    commitments < tokens.length &&
    tokens[commitments].data &&
    tokens[commitments].data.length === 20
  ) {
    commitments++;
  }

  const countOp = (code) => tokens.filter((t) => t.data === null && t.op === code).length;
  const hash160Ops = countOp(0xa9); // OP_HASH160
  const ripemd160Ops = countOp(0xa6); // OP_RIPEMD160 (used for pins)
  const equalVerifyOps = countOp(0x88); // OP_EQUALVERIFY
  const codeSepOps = countOp(0xab); // OP_CODESEPARATOR (1 per gate position)
  const checksigVerifyOps = countOp(0xad); // OP_CHECKSIGVERIFY (4 per gate position)
  const checksigOps = countOp(0xac); // OP_CHECKSIG (1 trailing)
  const sizeOps = countOp(0x82); // OP_SIZE (1 per gate position)
  const forbiddenControlOps =
    countOp(0x63) + // OP_IF
    countOp(0x64) + // OP_NOTIF
    countOp(0x6a); // OP_RETURN

  const trailingPub = tokens.length >= 2 ? tokens[tokens.length - 2] : null;
  const trailingChecksig = tokens.length >= 1 ? tokens[tokens.length - 1] : null;
  const hasCompressedTrailingPubkey =
    Boolean(trailingPub?.data) &&
    trailingPub.data.length === 33 &&
    (trailingPub.data[0] === 0x02 || trailingPub.data[0] === 0x03) &&
    trailingChecksig?.data === null &&
    trailingChecksig?.op === 0xac;

  const isPinsLock =
    forbiddenControlOps === 0 &&
    commitments >= 64 &&
    commitments <= 127 &&
    codeSepOps >= 7 &&
    codeSepOps <= 10 &&
    hash160Ops === codeSepOps &&
    ripemd160Ops >= 1 &&
    ripemd160Ops <= codeSepOps &&
    sizeOps === codeSepOps &&
    equalVerifyOps >= codeSepOps * 2 + ripemd160Ops &&
    checksigVerifyOps === codeSepOps * 4 &&
    checksigOps === 1 &&
    hasCompressedTrailingPubkey &&
    nonPushOps <= 201;

  const isUnpinnedV1Lock =
    !isPinsLock &&
    forbiddenControlOps === 0 &&
    commitments >= 64 &&
    codeSepOps >= 7 &&
    hash160Ops === codeSepOps &&
    ripemd160Ops === 0 &&
    sizeOps === codeSepOps &&
    equalVerifyOps >= codeSepOps * 2 &&
    checksigVerifyOps === codeSepOps * 4 &&
    checksigOps === 1 &&
    hasCompressedTrailingPubkey &&
    nonPushOps <= 201;

  let detectedVariant = 'unknown';
  if (isPinsLock) detectedVariant = 'pqsb-segwit-pins';
  else if (isUnpinnedV1Lock) detectedVariant = 'pqsb-segwit-v1';

  return {
    isPqsbSegwit: isPinsLock || isUnpinnedV1Lock,
    variant: detectedVariant,
    commitments,
    positions: codeSepOps,
    pins: ripemd160Ops,
    nonPushOps,
    scriptBytes: byteLength,
    expectedWitnessItems: isPinsLock
      ? 1 + 5 * codeSepOps + ripemd160Ops + 1
      : isUnpinnedV1Lock
        ? 1 + 5 * codeSepOps + 1
        : null,
    hasCompressedTrailingPubkey,
    trailingPubkeyHex: hasCompressedTrailingPubkey ? trailingPub.data.toString('hex') : null,
    witnessProgramHex: sha256(buf).toString('hex'),
  };
}
