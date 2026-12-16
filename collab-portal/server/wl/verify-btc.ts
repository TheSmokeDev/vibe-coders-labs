import { schnorr } from '@noble/curves/secp256k1.js'
import { sha256 } from '@noble/hashes/sha2.js'
import * as btc from '@scure/btc-signer'
import { WL_CUSTODY_VAULT_BTC_ADDRESS } from './config.js'

const STRICT_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/
// BIP-322 Taproot uses 64-byte SIGHASH_DEFAULT (0x00) or 65-byte explicit SIGHASH_ALL (0x01)
const ALLOWED_EXPLICIT_TAPROOT_SIGHASH = new Set([0x01])
const BIP322_TAG_HASH = sha256(new TextEncoder().encode('BIP0322-signed-message'))

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  let total = 0
  for (const c of chunks) total += c.length
  const out = new Uint8Array(total)
  let offset = 0
  for (const c of chunks) {
    out.set(c, offset)
    offset += c.length
  }
  return out
}

function doubleSha256(data: Uint8Array): Uint8Array {
  return sha256(sha256(data))
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = ''
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0')
  }
  return hex
}

export interface NormalizedTaprootAddress {
  address: string
  tweakedOutputKey: Uint8Array
  scriptPubKey: Uint8Array
}

export function validateMainnetTaprootAddress(rawAddress: string): NormalizedTaprootAddress {
  if (typeof rawAddress !== 'string') {
    throw new Error('INVALID_TAPROOT_ADDRESS')
  }
  const trimmed = rawAddress.trim()
  if (trimmed.length !== 62) {
    throw new Error('INVALID_TAPROOT_ADDRESS')
  }

  const isAllLower = trimmed === trimmed.toLowerCase()
  const isAllUpper = trimmed === trimmed.toUpperCase()
  if (!isAllLower && !isAllUpper) {
    throw new Error('INVALID_TAPROOT_ADDRESS_MIXED_CASE')
  }

  const normalized = trimmed.toLowerCase()
  if (!normalized.startsWith('bc1p')) {
    throw new Error('INVALID_TAPROOT_ADDRESS')
  }
  if (normalized === WL_CUSTODY_VAULT_BTC_ADDRESS) {
    throw new Error('CUSTODY_VAULT_BLOCKLISTED')
  }

  let decoded: ReturnType<ReturnType<typeof btc.Address>['decode']>
  try {
    decoded = btc.Address().decode(normalized)
  } catch {
    throw new Error('INVALID_TAPROOT_ADDRESS')
  }

  if (decoded.type !== 'tr' || !(decoded.pubkey instanceof Uint8Array) || decoded.pubkey.length !== 32) {
    throw new Error('INVALID_TAPROOT_ADDRESS')
  }

  // Verify BIP-340/341 lift_x(Q) so off-curve burn addresses cannot pass
  try {
    schnorr.utils.lift_x(BigInt(`0x${bytesToHex(decoded.pubkey)}`))
  } catch {
    throw new Error('INVALID_TAPROOT_ADDRESS_OFF_CURVE')
  }

  const scriptPubKey = concatBytes(new Uint8Array([0x51, 0x20]), decoded.pubkey)
  return {
    address: normalized,
    tweakedOutputKey: decoded.pubkey,
    scriptPubKey,
  }
}

export function bip322TaggedMessageHash(message: string | Uint8Array): Uint8Array {
  const msgBytes = typeof message === 'string' ? new TextEncoder().encode(message) : message
  return sha256(concatBytes(BIP322_TAG_HASH, BIP322_TAG_HASH, msgBytes))
}

export function buildBip322ToSpendTxidBE(message: string | Uint8Array, scriptPubKey: Uint8Array): Uint8Array {
  const msgHash = bip322TaggedMessageHash(message)
  const scriptSig = concatBytes(new Uint8Array([0x00, 0x20]), msgHash)
  const rawToSpend = btc.RawTx.encode({
    version: 0,
    segwitFlag: false,
    lockTime: 0,
    inputs: [
      {
        txid: new Uint8Array(32),
        index: 0xffffffff,
        finalScriptSig: scriptSig,
        sequence: 0,
      },
    ],
    outputs: [
      {
        amount: 0n,
        script: scriptPubKey,
      },
    ],
    witnesses: [],
  })
  return doubleSha256(rawToSpend).reverse()
}

export function computeBip322TaprootSighash(
  message: string | Uint8Array,
  scriptPubKey: Uint8Array,
  hashType: number,
): Uint8Array {
  const toSpendTxidBE = buildBip322ToSpendTxidBE(message, scriptPubKey)
  const toSign = new btc.Transaction({
    version: 0,
    lockTime: 0,
    allowUnknownOutputs: true,
    allowLegacyWitnessUtxo: true,
  })
  toSign.addInput({
    txid: toSpendTxidBE,
    index: 0,
    sequence: 0,
    witnessUtxo: {
      script: scriptPubKey,
      amount: 0n,
    },
  })
  toSign.addOutput({
    script: new Uint8Array([0x6a]), // OP_RETURN
    amount: 0n,
  })
  return toSign.preimageWitnessV1(0, [scriptPubKey], hashType, [0n])
}

export function verifyBip322TaprootSignature(params: {
  address: string
  message: string
  signatureBase64: string
}): { valid: boolean; normalizedAddress?: string; error?: string } {
  let addrInfo: NormalizedTaprootAddress
  try {
    addrInfo = validateMainnetTaprootAddress(params.address)
  } catch (err) {
    return { valid: false, error: err instanceof Error ? err.message : 'INVALID_TAPROOT_ADDRESS' }
  }

  if (typeof params.message !== 'string' || params.message.length > 4096) {
    return { valid: false, error: 'INVALID_MESSAGE' }
  }
  if (typeof params.signatureBase64 !== 'string') {
    return { valid: false, error: 'INVALID_SIGNATURE_FORMAT' }
  }

  let sigText = params.signatureBase64.replace(/\s+/g, '')
  if (sigText.startsWith('ful') || sigText.startsWith('pof')) {
    return { valid: false, error: 'UNSUPPORTED_BIP322_VARIANT' }
  }
  if (sigText.startsWith('smp')) {
    sigText = sigText.slice(3)
  }

  if (sigText.length < 16 || sigText.length > 512 || sigText.length % 4 !== 0 || !STRICT_BASE64_RE.test(sigText)) {
    return { valid: false, error: 'INVALID_BASE64_SIGNATURE' }
  }

  const rawWitness = new Uint8Array(Buffer.from(sigText, 'base64'))
  if (rawWitness.length < 66 || rawWitness.length > 128) {
    return { valid: false, error: 'INVALID_BIP322_WITNESS_LENGTH' }
  }

  let witnessStack: Uint8Array[]
  try {
    witnessStack = btc.RawWitness.decode(rawWitness)
    const reEncoded = btc.RawWitness.encode(witnessStack)
    if (reEncoded.length !== rawWitness.length) {
      return { valid: false, error: 'NON_CANONICAL_WITNESS_STACK' }
    }
  } catch {
    return { valid: false, error: 'MALFORMED_BIP322_WITNESS' }
  }

  if (witnessStack.length !== 1) {
    return { valid: false, error: 'ONLY_KEYPATH_P2TR_SUPPORTED' }
  }

  const encodedSig = witnessStack[0]
  let sig64: Uint8Array
  let hashType: number

  if (encodedSig.length === 64) {
    hashType = 0x00
    sig64 = encodedSig
  } else if (encodedSig.length === 65) {
    hashType = encodedSig[64]
    if (!ALLOWED_EXPLICIT_TAPROOT_SIGHASH.has(hashType)) {
      return { valid: false, error: 'INVALID_TAPROOT_SIGHASH_TYPE' }
    }
    sig64 = encodedSig.subarray(0, 64)
  } else {
    return { valid: false, error: 'INVALID_SCHNORR_SIGNATURE_LENGTH' }
  }

  try {
    const sighash = computeBip322TaprootSighash(params.message, addrInfo.scriptPubKey, hashType)
    const ok = schnorr.verify(sig64, sighash, addrInfo.tweakedOutputKey)
    return ok
      ? { valid: true, normalizedAddress: addrInfo.address }
      : { valid: false, error: 'SCHNORR_SIGNATURE_MISMATCH' }
  } catch {
    return { valid: false, error: 'BIP322_VERIFY_ERROR' }
  }
}

export function signBip322TaprootForTest(privateKey32: Uint8Array, message: string): {
  address: string
  signatureBase64: string
} {
  const internalPubKey = btc.utils.pubSchnorr(privateKey32)
  const payment = btc.p2tr(internalPubKey)
  if (!payment.address || !payment.script) {
    throw new Error('Failed to derive P2TR payment')
  }
  const toSpendTxidBE = buildBip322ToSpendTxidBE(message, payment.script)
  const toSign = new btc.Transaction({
    version: 0,
    lockTime: 0,
    allowUnknownOutputs: true,
    allowLegacyWitnessUtxo: true,
  })
  toSign.addInput({
    txid: toSpendTxidBE,
    index: 0,
    sequence: 0,
    witnessUtxo: {
      script: payment.script,
      amount: 0n,
    },
    tapInternalKey: internalPubKey,
  })
  toSign.addOutput({
    script: new Uint8Array([0x6a]),
    amount: 0n,
  })
  toSign.signIdx(privateKey32, 0)
  toSign.finalizeIdx(0)
  const input = toSign.getInput(0)
  if (!input.finalScriptWitness) {
    throw new Error('Failed to finalize BIP-322 P2TR witness')
  }
  const rawWitness = btc.RawWitness.encode(input.finalScriptWitness)
  return {
    address: payment.address,
    signatureBase64: Buffer.from(rawWitness).toString('base64'),
  }
}
