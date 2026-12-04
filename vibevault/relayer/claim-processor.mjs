import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import * as btc from '@scure/btc-signer';
import { verifyMainnetTaprootAddress } from './bech32m.mjs';

export const MIN_TAPROOT_POSTAGE_SATS = 330;
export const PSBT_MAGIC_HEX = '70736274ff';
export const DEFAULT_MIN_CONFIRMATIONS = 12;
export const LEDGER_SCHEMA_VERSION = 'vibevault-dispatch-ledger/v2';

const TXID_RE = /^[0-9a-f]{64}$/;
const INSCRIPTION_ID_RE = /^([0-9a-f]{64})i(0|[1-9][0-9]*)$/;
const SATPOINT_RE = /^([0-9a-f]{64}):(0|[1-9][0-9]*):(0|[1-9][0-9]*)$/;
const CLAIM_KEY_RE = /^[1-9][0-9]*:0x[0-9a-f]{40}:(0|[1-9][0-9]*)$/;
const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const EVM_ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
const EVM_TX_HASH_RE = /^0x[0-9a-fA-F]{64}$/;
const TOKEN_ID_RE = /^(0|[1-9][0-9]*)$/;
const MAX_UINT32 = 0xffffffff;

function isPlainObject(val) {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function hexToUint8Array(hexStr, expectedBytes, label) {
  if (hexStr instanceof Uint8Array) {
    if (hexStr.length !== expectedBytes) {
      throw new Error(`${label} must be exactly ${expectedBytes} bytes, got ${hexStr.length}`);
    }
    return Uint8Array.from(hexStr);
  }
  if (typeof hexStr !== 'string') {
    throw new Error(`${label} must be a ${expectedBytes * 2}-char hex string or Uint8Array`);
  }
  const clean = hexStr.startsWith('0x') ? hexStr.slice(2) : hexStr;
  if (clean.length !== expectedBytes * 2 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`${label} must be exactly ${expectedBytes * 2} hex characters`);
  }
  return Uint8Array.from(Buffer.from(clean, 'hex'));
}

function bytesToHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

/**
 * Validates canonical ord 0.29.1 inscriptionId (<64-lowercase-hex>i<u32>, no leading zeros).
 */
export function isCanonicalInscriptionId(id) {
  if (typeof id !== 'string') return false;
  const match = INSCRIPTION_ID_RE.exec(id);
  if (!match) return false;
  const idx = Number(match[2]);
  return Number.isSafeInteger(idx) && idx >= 0 && idx <= MAX_UINT32;
}

/**
 * Parses a canonical ord satpoint string ("<txid>:<vout>:<offset>").
 */
export function parseSatpoint(satpoint) {
  if (typeof satpoint !== 'string') {
    throw new Error('Satpoint must be a string in "<txid>:<vout>:<offset>" format');
  }
  const match = SATPOINT_RE.exec(satpoint);
  if (!match) {
    throw new Error(`Invalid satpoint format "${satpoint}"; expected "<64-hex>:<vout>:<offset>"`);
  }
  const txid = match[1];
  const vout = Number(match[2]);
  const satpointOffset = Number(match[3]);
  if (!Number.isSafeInteger(vout) || vout < 0 || vout > MAX_UINT32) {
    throw new Error(`Invalid satpoint vout: ${match[2]}`);
  }
  if (!Number.isSafeInteger(satpointOffset) || satpointOffset < 0) {
    throw new Error(`Invalid satpoint offset: ${match[3]}`);
  }
  return { txid, vout, satpointOffset };
}

/**
 * Parses live ord 0.29.1 JSON responses from:
 *   - GET /inscription/<inscriptionId>  (Accept: application/json)
 *   - GET /output/<txid>:<vout>         (Accept: application/json)
 * into a strictly validated, fail-closed custody vault inventory record.
 */
export function parseOrdUtxoResponse({
  inscriptionJson,
  outputJson,
  custodyVaultBtcAddress,
  expectedInscriptionId = null,
}) {
  if (!isPlainObject(inscriptionJson)) {
    throw new Error('Missing ord inscription JSON payload');
  }
  if (!isPlainObject(outputJson)) {
    throw new Error('Missing ord output JSON payload');
  }
  const vaultAudit = verifyMainnetTaprootAddress(custodyVaultBtcAddress);
  if (!vaultAudit.valid) {
    throw new Error(`Invalid custodyVaultBtcAddress: ${vaultAudit.reason}`);
  }

  const inscriptionId = String(inscriptionJson.id || '');
  if (!isCanonicalInscriptionId(inscriptionId)) {
    throw new Error(`Invalid inscription.id from ord response: "${inscriptionId}"`);
  }
  if (expectedInscriptionId !== null && inscriptionId !== expectedInscriptionId) {
    throw new Error(
      `ord inscription ID mismatch: requested "${expectedInscriptionId}", got "${inscriptionId}"`
    );
  }

  const { txid, vout, satpointOffset } = parseSatpoint(String(inscriptionJson.satpoint || ''));
  const expectedOutpoint = `${txid}:${vout}`;
  if (String(outputJson.outpoint || '') !== expectedOutpoint) {
    throw new Error(
      `ord output outpoint mismatch: expected "${expectedOutpoint}", got "${outputJson.outpoint}"`
    );
  }

  // Fail-closed boolean checks (never accept omitted/null spent or indexed fields)
  if (outputJson.spent !== false) {
    throw new Error(`UTXO ${expectedOutpoint} must explicitly report spent === false (got ${String(outputJson.spent)})`);
  }
  if (outputJson.indexed !== true) {
    throw new Error(`UTXO ${expectedOutpoint} must explicitly report indexed === true (got ${String(outputJson.indexed)})`);
  }

  // Refuse UTXOs holding Runes to avoid burning/misdirecting Runes without a Runestone
  if (isPlainObject(outputJson.runes) && Object.keys(outputJson.runes).length > 0) {
    throw new Error(`UTXO ${expectedOutpoint} contains Runes; refusing to spend without Runestone protection`);
  }

  const inscriptions = outputJson.inscriptions;
  if (!Array.isArray(inscriptions) || inscriptions.length !== 1 || inscriptions[0] !== inscriptionId) {
    throw new Error(
      `UTXO ${expectedOutpoint} must contain solely inscription ${inscriptionId} (found ${
        Array.isArray(inscriptions) ? inscriptions.length : 'none'
      })`
    );
  }

  if (typeof outputJson.address !== 'string' || outputJson.address.length === 0) {
    throw new Error(`UTXO ${expectedOutpoint} is missing a valid outputJson.address`);
  }
  const outputAddress = outputJson.address.toLowerCase();
  if (outputAddress !== vaultAudit.address) {
    throw new Error(
      `UTXO ${expectedOutpoint} is held by "${outputAddress}", not custody vault "${vaultAudit.address}"`
    );
  }
  if (inscriptionJson.address !== undefined && inscriptionJson.address !== null) {
    const insAddress = String(inscriptionJson.address).toLowerCase();
    if (insAddress !== outputAddress) {
      throw new Error(
        `ord address mismatch: inscription.address ("${insAddress}") != output.address ("${outputAddress}")`
      );
    }
  }

  const valueSats = Number(outputJson.value);
  if (!Number.isSafeInteger(valueSats) || valueSats < MIN_TAPROOT_POSTAGE_SATS) {
    throw new Error(
      `UTXO ${expectedOutpoint} value ${outputJson.value} is below Taproot dust threshold (${MIN_TAPROOT_POSTAGE_SATS} sats)`
    );
  }
  if (satpointOffset >= valueSats) {
    throw new Error(
      `Ordinal FIFO violation: satpointOffset (${satpointOffset}) must be < UTXO value (${valueSats})`
    );
  }

  return {
    inscriptionId,
    inscriptionNumber: inscriptionJson.number ?? null,
    txid,
    vout,
    satpointOffset,
    satpoint: `${txid}:${vout}:${satpointOffset}`,
    valueSats,
    utxoAddress: outputAddress,
    inscriptionsOnUtxo: inscriptions.length,
    spent: false,
    confirmations: Number.isSafeInteger(outputJson.confirmations) ? outputJson.confirmations : null,
  };
}

/**
 * Fetches and strictly validates live UTXO/satpoint/postage state from an ord 0.29.1 HTTP node.
 */
export async function fetchLiveOrdVaultItem({
  ordBaseUrl,
  inscriptionId,
  custodyVaultBtcAddress,
  fetchImpl = globalThis.fetch,
}) {
  if (!isCanonicalInscriptionId(inscriptionId)) {
    throw new Error(`Invalid inscriptionId: "${inscriptionId}"`);
  }
  const base = String(ordBaseUrl || '').replace(/\/+$/, '');
  if (!base) {
    throw new Error('ordBaseUrl is required');
  }
  const headers = { Accept: 'application/json' };
  const insRes = await fetchImpl(`${base}/inscription/${inscriptionId}`, { headers });
  if (!insRes.ok) {
    throw new Error(`ord /inscription/${inscriptionId} failed with HTTP ${insRes.status}`);
  }
  const inscriptionJson = await insRes.json();
  const { txid, vout } = parseSatpoint(String(inscriptionJson?.satpoint || ''));

  const outRes = await fetchImpl(`${base}/output/${txid}:${vout}`, { headers });
  if (!outRes.ok) {
    throw new Error(`ord /output/${txid}:${vout} failed with HTTP ${outRes.status}`);
  }
  const outputJson = await outRes.json();

  return parseOrdUtxoResponse({
    inscriptionJson,
    outputJson,
    custodyVaultBtcAddress,
    expectedInscriptionId: inscriptionId,
  });
}

/**
 * VibeVault v2 Idempotent Bitcoin L1 Claim Auditor & Real BIP-174 Taproot PSBT Relayer.
 *
 * Security model:
 * - NEVER holds Bitcoin private keys or mnemonics on a hot server.
 * - Consumes finalized on-chain EVM ClaimRequested events after burnAndClaim().
 * - Independently re-verifies BIP-350 Bech32m checksums (0x2bc830a3) AND BIP-341 secp256k1
 *   lift_x curve membership, rejecting off-curve addresses and self-claims to the vault.
 * - Enforces multi-chain idempotency in a persistent v2 JSON ledger:
 *     - claimedTokenIds keyed by `${chainId}:${contractAddress.toLowerCase()}:${tokenId}`
 *     - claimedInscriptionIds globally unique across all chains
 *     - claimedOutpoints globally unique per `${txid}:${vout}` (prevents double-spend PSBTs)
 * - Enforces EVM finality (both requireFinalizedBlock and minConfirmations independently).
 * - Requires live-verified UTXO outpoints (txid, vout, satpointOffset, valueSats >= 330)
 *   with strict Ordinal Theory FIFO bounds (no stale genesis txid or 546-sat fallbacks).
 * - Uses @scure/btc-signer to emit genuine binary/base64 BIP-174 PSBTv0 payloads
 *   (magic 0x70736274ff / base64 cHNidP8...) verified via Transaction.fromPSBT().
 */
export class ClaimProcessor {
  constructor({
    custodyVaultBtcAddress,
    custodyVaultTapInternalKey = null,
    custodyVaultTapMerkleRoot = null,
    parentInscriptionId,
    ledgerPath = null,
    custodyInventory = [],
    minConfirmations = DEFAULT_MIN_CONFIRMATIONS,
    requireFinalizedBlock = false,
  }) {
    const vaultCheck = verifyMainnetTaprootAddress(custodyVaultBtcAddress);
    if (!vaultCheck.valid) {
      throw new Error(`Invalid custodyVaultBtcAddress: ${vaultCheck.reason}`);
    }
    if (!isCanonicalInscriptionId(parentInscriptionId)) {
      throw new Error(`Invalid parentInscriptionId: "${parentInscriptionId}"`);
    }
    if (!Number.isSafeInteger(minConfirmations) || minConfirmations < 0) {
      throw new Error(`minConfirmations must be a non-negative safe integer, got ${minConfirmations}`);
    }

    this.custodyVaultBtcAddress = vaultCheck.address;
    this.custodyVaultAudit = vaultCheck;
    this.custodyScriptBytes = hexToUint8Array(
      vaultCheck.scriptPubKeyHex,
      34,
      'custodyVaultScriptPubKey'
    );
    this.parentInscriptionId = parentInscriptionId;
    this.ledgerPath = ledgerPath;
    this.minConfirmations = minConfirmations;
    this.requireFinalizedBlock = Boolean(requireFinalizedBlock);

    // Cryptographically validate untweaked Taproot internal key P if provided.
    // NEVER derive tapInternalKey from the tweaked bc1p witness program Q.
    if (custodyVaultTapInternalKey !== null && custodyVaultTapInternalKey !== undefined) {
      const internalKeyBytes = hexToUint8Array(
        custodyVaultTapInternalKey,
        32,
        'custodyVaultTapInternalKey'
      );
      const merkleRootBytes =
        custodyVaultTapMerkleRoot !== null && custodyVaultTapMerkleRoot !== undefined
          ? hexToUint8Array(custodyVaultTapMerkleRoot, 32, 'custodyVaultTapMerkleRoot')
          : null;

      let derivedTweakedHex;
      if (merkleRootBytes) {
        const [tweakedPubkey] = btc.utils.taprootTweakPubkey(internalKeyBytes, merkleRootBytes);
        derivedTweakedHex = bytesToHex(tweakedPubkey);
      } else {
        const p2trPayment = btc.p2tr(internalKeyBytes, undefined, btc.NETWORK);
        if (p2trPayment.address !== this.custodyVaultBtcAddress) {
          throw new Error(
            'custodyVaultTapInternalKey does not tweak to custodyVaultBtcAddress ' +
              '(never pass the tweaked bc1p witness program Q as tapInternalKey)'
          );
        }
        derivedTweakedHex = bytesToHex(p2trPayment.tweakedPubkey);
      }

      if (derivedTweakedHex !== this.custodyVaultAudit.tweakedOutputKeyHex) {
        throw new Error(
          'custodyVaultTapInternalKey commitment does not match custodyVaultBtcAddress output key Q'
        );
      }

      this.custodyVaultTapInternalKey = internalKeyBytes;
      this.custodyVaultTapMerkleRoot = merkleRootBytes;
      this.psbtKeyMode = 'KEY_PATH_WITH_VERIFIED_INTERNAL_KEY';
    } else {
      if (custodyVaultTapMerkleRoot !== null && custodyVaultTapMerkleRoot !== undefined) {
        throw new Error(
          'custodyVaultTapMerkleRoot cannot be set without custodyVaultTapInternalKey'
        );
      }
      this.custodyVaultTapInternalKey = null;
      this.custodyVaultTapMerkleRoot = null;
      this.psbtKeyMode = 'WATCH_ONLY_DESCRIPTOR_MODE';
    }

    // Map of inscriptionId -> live-verified UTXO custody record & outpoint uniqueness index
    this.inventory = new Map();
    this.inventoryByOutpoint = new Map();
    for (const item of custodyInventory) {
      this.registerVaultItem(item);
    }

    this.ledger = this._loadLedger();
  }

  registerVaultItem(item) {
    if (!isPlainObject(item)) {
      throw new Error('Vault inventory item must be a plain object');
    }
    if (!isCanonicalInscriptionId(item.inscriptionId)) {
      throw new Error(`Invalid vault item inscriptionId: "${item.inscriptionId}"`);
    }
    if (typeof item.txid !== 'string' || !TXID_RE.test(item.txid)) {
      throw new Error(
        `Vault item ${item.inscriptionId} must provide explicit live 64-hex txid (genesis inscriptionId fallback is forbidden)`
      );
    }
    if (!Number.isSafeInteger(item.vout) || item.vout < 0 || item.vout > MAX_UINT32) {
      throw new Error(
        `Vault item ${item.inscriptionId} must provide explicit integer vout (0..4294967295)`
      );
    }

    let satpointOffset;
    if (item.satpointOffset !== undefined && item.satpointOffset !== null) {
      if (!Number.isSafeInteger(item.satpointOffset) || item.satpointOffset < 0) {
        throw new Error(
          `Vault item ${item.inscriptionId} has invalid satpointOffset: ${item.satpointOffset}`
        );
      }
      satpointOffset = item.satpointOffset;
    } else if (typeof item.satpoint === 'string') {
      const parsed = parseSatpoint(item.satpoint);
      if (parsed.txid !== item.txid || parsed.vout !== item.vout) {
        throw new Error(
          `Vault item ${item.inscriptionId} satpoint "${item.satpoint}" contradicts txid/vout "${item.txid}:${item.vout}"`
        );
      }
      satpointOffset = parsed.satpointOffset;
    } else {
      throw new Error(
        `Vault item ${item.inscriptionId} must provide explicit satpointOffset (or canonical satpoint)`
      );
    }

    const expectedSatpoint = `${item.txid}:${item.vout}:${satpointOffset}`;
    if (item.satpoint !== undefined && item.satpoint !== expectedSatpoint) {
      throw new Error(
        `Vault item ${item.inscriptionId} satpoint "${item.satpoint}" does not match "${expectedSatpoint}"`
      );
    }

    if (!Number.isSafeInteger(item.valueSats) || item.valueSats < MIN_TAPROOT_POSTAGE_SATS) {
      throw new Error(
        `Vault item ${item.inscriptionId} must provide explicit valueSats >= ${MIN_TAPROOT_POSTAGE_SATS} (got ${item.valueSats}; silent 546-sat fallback is forbidden)`
      );
    }
    if (satpointOffset >= item.valueSats) {
      throw new Error(
        `Ordinal FIFO violation on ${item.inscriptionId}: satpointOffset (${satpointOffset}) must be < valueSats (${item.valueSats})`
      );
    }
    if (item.spent === true) {
      throw new Error(`Vault UTXO ${item.txid}:${item.vout} is already spent`);
    }
    if (item.inscriptionsOnUtxo !== undefined) {
      const count = Array.isArray(item.inscriptionsOnUtxo)
        ? item.inscriptionsOnUtxo.length
        : Number(item.inscriptionsOnUtxo);
      if (count !== 1) {
        throw new Error(
          `Co-located multi-inscription UTXO rejected for ${item.inscriptionId} (inscriptionsOnUtxo=${count})`
        );
      }
      if (Array.isArray(item.inscriptionsOnUtxo) && item.inscriptionsOnUtxo[0] !== item.inscriptionId) {
        throw new Error(`UTXO inscriptions list does not match ${item.inscriptionId}`);
      }
    }
    if (item.utxoAddress !== undefined && item.utxoAddress !== null) {
      if (String(item.utxoAddress).toLowerCase() !== this.custodyVaultBtcAddress) {
        throw new Error(
          `Vault UTXO address "${item.utxoAddress}" does not match custody vault "${this.custodyVaultBtcAddress}"`
        );
      }
    }

    // Enforce unique Bitcoin UTXO outpoint (txid:vout) across distinct inscriptions
    const outpoint = `${item.txid}:${item.vout}`;
    const existingOwner = this.inventoryByOutpoint.get(outpoint);
    if (existingOwner && existingOwner !== item.inscriptionId) {
      throw new Error(
        `Duplicate Bitcoin UTXO outpoint ${outpoint}: already bound to ${existingOwner} (refusing to bind ${item.inscriptionId})`
      );
    }
    const previousItem = this.inventory.get(item.inscriptionId);
    if (previousItem) {
      this.inventoryByOutpoint.delete(`${previousItem.txid}:${previousItem.vout}`);
    }

    this.inventoryByOutpoint.set(outpoint, item.inscriptionId);
    this.inventory.set(item.inscriptionId, {
      inscriptionId: item.inscriptionId,
      inscriptionNumber: item.inscriptionNumber ?? null,
      name: item.name || item.inscriptionId,
      tier: item.tier || 'Genesis Wave 01',
      custodyAddress: this.custodyVaultBtcAddress,
      txid: item.txid,
      vout: item.vout,
      outpoint,
      satpointOffset,
      satpoint: expectedSatpoint,
      valueSats: item.valueSats,
    });
  }

  _loadLedger() {
    if (this.ledgerPath && fs.existsSync(this.ledgerPath)) {
      const raw = fs.readFileSync(this.ledgerPath, 'utf8');
      const parsed = JSON.parse(raw);
      if (!isPlainObject(parsed)) {
        throw new Error(`Corrupt ledger at ${this.ledgerPath}: root must be a JSON object`);
      }
      if (parsed.schemaVersion !== LEDGER_SCHEMA_VERSION) {
        throw new Error(
          `Unsupported ledger schemaVersion "${parsed.schemaVersion}" at ${this.ledgerPath}; expected "${LEDGER_SCHEMA_VERSION}" (migrate legacy v1 ledgers explicitly)`
        );
      }
      if (parsed.custodyVaultBtcAddress !== this.custodyVaultBtcAddress) {
        throw new Error(
          `Ledger custodyVaultBtcAddress mismatch: disk has "${parsed.custodyVaultBtcAddress}", expected "${this.custodyVaultBtcAddress}"`
        );
      }
      if (parsed.parentInscriptionId !== this.parentInscriptionId) {
        throw new Error(
          `Ledger parentInscriptionId mismatch: disk has "${parsed.parentInscriptionId}", expected "${this.parentInscriptionId}"`
        );
      }
      if (!isPlainObject(parsed.claimedTokenIds) || !isPlainObject(parsed.claimedInscriptionIds)) {
        throw new Error(`Corrupt ledger at ${this.ledgerPath}: claimed maps must be plain objects`);
      }
      for (const key of Object.keys(parsed.claimedTokenIds)) {
        if (!CLAIM_KEY_RE.test(key)) {
          throw new Error(
            `Corrupt or legacy ledger claim key "${key}" in claimedTokenIds; expected "<chainId>:<contractAddress>:<tokenId>"`
          );
        }
      }

      const dispatchQueue = Array.isArray(parsed.dispatchQueue) ? parsed.dispatchQueue : [];
      const claimedOutpoints = isPlainObject(parsed.claimedOutpoints)
        ? { ...parsed.claimedOutpoints }
        : {};
      // Hydrate claimedOutpoints from existing dispatchQueue entries for defense-in-depth
      for (const entry of dispatchQueue) {
        const utxo = entry?.bitcoinOrdinal?.utxo;
        if (utxo && typeof utxo.txid === 'string' && Number.isSafeInteger(utxo.vout)) {
          const op = `${utxo.txid}:${utxo.vout}`;
          if (!Object.hasOwn(claimedOutpoints, op)) {
            claimedOutpoints[op] = entry.dispatchId;
          }
        }
      }

      return {
        schemaVersion: LEDGER_SCHEMA_VERSION,
        custodyVaultBtcAddress: this.custodyVaultBtcAddress,
        parentInscriptionId: this.parentInscriptionId,
        claimedTokenIds: { ...parsed.claimedTokenIds },
        claimedInscriptionIds: { ...parsed.claimedInscriptionIds },
        claimedOutpoints,
        dispatchQueue,
        rejectedEvents: Array.isArray(parsed.rejectedEvents) ? parsed.rejectedEvents : [],
      };
    }
    return {
      schemaVersion: LEDGER_SCHEMA_VERSION,
      custodyVaultBtcAddress: this.custodyVaultBtcAddress,
      parentInscriptionId: this.parentInscriptionId,
      claimedTokenIds: {},
      claimedInscriptionIds: {},
      claimedOutpoints: {},
      dispatchQueue: [],
      rejectedEvents: [],
    };
  }

  _persistLedger() {
    if (!this.ledgerPath) return;
    const dir = path.dirname(this.ledgerPath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${this.ledgerPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
    fs.writeFileSync(tmpPath, JSON.stringify(this.ledger, null, 2) + '\n', 'utf8');
    fs.renameSync(tmpPath, this.ledgerPath);
  }

  _buildBip174Psbt({ vaultItem, destinationAddress, destinationScriptPubKeyHex, outputValueSats }) {
    const tx = new btc.Transaction({
      version: 2,
      lockTime: 0,
      PSBTVersion: 0,
    });

    const inputSpec = {
      txid: vaultItem.txid,
      index: vaultItem.vout,
      sequence: 0xfffffffd, // BIP-125 RBF opt-in
      witnessUtxo: {
        script: this.custodyScriptBytes,
        amount: BigInt(vaultItem.valueSats),
      },
    };

    // Only include PSBT_IN_TAP_INTERNAL_KEY (0x17) when an untweaked P was cryptographically
    // verified against custodyVaultBtcAddress in the constructor. In watch-only descriptor mode
    // this field is intentionally omitted so the cold signer fills it from its local tr(...) descriptor.
    if (this.custodyVaultTapInternalKey) {
      inputSpec.tapInternalKey = this.custodyVaultTapInternalKey;
      if (this.custodyVaultTapMerkleRoot) {
        inputSpec.tapMerkleRoot = this.custodyVaultTapMerkleRoot;
      }
    }

    tx.addInput(inputSpec);
    tx.addOutputAddress(destinationAddress, BigInt(outputValueSats), btc.NETWORK);

    const psbtBytes = tx.toPSBT(0);
    const psbtHex = bytesToHex(psbtBytes);
    const psbtBase64 = Buffer.from(psbtBytes).toString('base64');

    if (!psbtHex.startsWith(PSBT_MAGIC_HEX)) {
      throw new Error('Generated PSBT missing BIP-174 magic bytes 0x70736274ff');
    }

    // Mandatory round-trip parse check via @scure/btc-signer before emitting
    const decoded = btc.Transaction.fromPSBT(psbtBytes);
    if (decoded.inputsLength !== 1 || decoded.outputsLength !== 1) {
      throw new Error(
        `PSBT round-trip cardinality mismatch (inputs=${decoded.inputsLength}, outputs=${decoded.outputsLength})`
      );
    }

    const decodedIn = decoded.getInput(0);
    const decodedOut = decoded.getOutput(0);
    if (
      !decodedIn.witnessUtxo ||
      decodedIn.witnessUtxo.amount !== BigInt(vaultItem.valueSats) ||
      bytesToHex(decodedIn.witnessUtxo.script) !== this.custodyVaultAudit.scriptPubKeyHex
    ) {
      throw new Error('PSBT round-trip witnessUtxo verification failed');
    }
    if (
      !decodedOut ||
      decodedOut.amount !== BigInt(outputValueSats) ||
      bytesToHex(decodedOut.script) !== destinationScriptPubKeyHex
    ) {
      throw new Error('PSBT round-trip output verification failed');
    }

    if (this.custodyVaultTapInternalKey) {
      const expectedInternalHex = bytesToHex(this.custodyVaultTapInternalKey);
      const actualInternalHex = decodedIn.tapInternalKey ? bytesToHex(decodedIn.tapInternalKey) : '';
      if (actualInternalHex !== expectedInternalHex) {
        throw new Error('PSBT round-trip tapInternalKey (0x17) verification failed');
      }
      if (actualInternalHex === this.custodyVaultAudit.tweakedOutputKeyHex) {
        throw new Error('CRITICAL: tapInternalKey must never equal tweaked output key Q');
      }
    } else if (decodedIn.tapInternalKey !== undefined) {
      throw new Error('Watch-only descriptor mode PSBT must omit tapInternalKey (0x17)');
    }

    // Verify PSBT_IN_TAP_MERKLE_ROOT (0x18) round-trip parity
    if (this.custodyVaultTapMerkleRoot) {
      const expectedMerkleHex = bytesToHex(this.custodyVaultTapMerkleRoot);
      const actualMerkleHex = decodedIn.tapMerkleRoot ? bytesToHex(decodedIn.tapMerkleRoot) : '';
      if (actualMerkleHex !== expectedMerkleHex) {
        throw new Error('PSBT round-trip tapMerkleRoot (0x18) verification failed');
      }
    } else if (decodedIn.tapMerkleRoot !== undefined) {
      throw new Error('Key-only PSBT must omit tapMerkleRoot (0x18)');
    }

    return {
      format: 'BIP-174-PSBTv0',
      network: 'bitcoin-mainnet',
      psbtVersion: 0,
      txVersion: 2,
      lockTime: 0,
      base64: psbtBase64,
      hex: psbtHex,
      byteLength: psbtBytes.length,
      psbtKeyMode: this.psbtKeyMode,
      tapInternalKeyIncluded: Boolean(this.custodyVaultTapInternalKey),
      tapMerkleRootIncluded: Boolean(this.custodyVaultTapMerkleRoot),
      feeFundingRequired: vaultItem.valueSats === outputValueSats,
      inputsCount: 1,
      outputsCount: 1,
      inputValueSats: vaultItem.valueSats,
      outputValueSats,
      impliedFeeSats: vaultItem.valueSats - outputValueSats,
    };
  }

  /**
   * Processes one on-chain ClaimRequested event idempotently.
   * Never throws on malformed/adversarial events; returns
   * { accepted: true, dispatch } or { accepted: false, code, reason, transient, record }.
   */
  processClaimEvent(event) {
    const tokenIdKey = String(event?.tokenId ?? '');
    const inscriptionId = String(event?.inscriptionId ?? '');
    const btcTaprootAddress = String(event?.btcTaprootAddress ?? '');
    const claimant = String(event?.claimant ?? '');
    const chainId = Number(event?.chainId);
    const contractAddressRaw = String(event?.contractAddress ?? '');
    const txHash = String(event?.txHash ?? '');
    const blockNumber = Number(event?.blockNumber);
    const claimTimestamp =
      event?.timestamp !== undefined && event?.timestamp !== null
        ? Number(event.timestamp)
        : Math.floor(Date.now() / 1000);

    const reject = (code, reason, { transient = false } = {}) => {
      const record = {
        rejectedAt: new Date().toISOString(),
        code,
        reason,
        transient,
        chainId: Number.isSafeInteger(chainId) ? chainId : null,
        contractAddress: contractAddressRaw,
        tokenId: tokenIdKey,
        inscriptionId,
        btcTaprootAddress,
        claimant,
        txHash,
        blockNumber: Number.isSafeInteger(blockNumber) ? blockNumber : null,
      };
      this.ledger.rejectedEvents.push(record);
      this._persistLedger();
      return { accepted: false, code, reason, transient, record };
    };

    // 0. Validate EVM event identity fields strictly (safe integers & non-zero addresses)
    if (!Number.isSafeInteger(chainId) || chainId <= 0) {
      return reject('INVALID_EVM_EVENT', `Invalid EVM chainId: ${event?.chainId}`);
    }
    if (!EVM_ADDRESS_RE.test(contractAddressRaw) || contractAddressRaw.toLowerCase() === EVM_ZERO_ADDRESS) {
      return reject('INVALID_EVM_EVENT', `Invalid or zero EVM contractAddress: "${contractAddressRaw}"`);
    }
    if (!EVM_ADDRESS_RE.test(claimant) || claimant.toLowerCase() === EVM_ZERO_ADDRESS) {
      return reject('INVALID_EVM_EVENT', `Invalid or zero EVM claimant address: "${claimant}"`);
    }
    if (!TOKEN_ID_RE.test(tokenIdKey)) {
      return reject('INVALID_EVM_EVENT', `Invalid tokenId: "${tokenIdKey}"`);
    }
    if (!EVM_TX_HASH_RE.test(txHash)) {
      return reject('INVALID_EVM_EVENT', `Invalid EVM txHash: "${txHash}"`);
    }
    if (!Number.isSafeInteger(blockNumber) || blockNumber <= 0) {
      return reject('INVALID_EVM_EVENT', `Invalid EVM blockNumber: ${event?.blockNumber}`);
    }
    if (!Number.isSafeInteger(claimTimestamp) || claimTimestamp < 0) {
      return reject('INVALID_EVM_EVENT', `Invalid EVM claimTimestamp: ${event?.timestamp}`);
    }

    const contractAddressLower = contractAddressRaw.toLowerCase();
    const claimKey = `${chainId}:${contractAddressLower}:${tokenIdKey}`;

    // 1. Strict canonical BIP-350 Bech32m + BIP-341 secp256k1 lift_x Taproot verification
    const addrAudit = verifyMainnetTaprootAddress(btcTaprootAddress);
    if (!addrAudit.valid) {
      return reject('INVALID_TAPROOT_ADDRESS', addrAudit.reason);
    }

    // 2. Defense-in-depth self-claim guard (matches VibeVaultERC721.CannotClaimToCustodyVault)
    if (addrAudit.address === this.custodyVaultBtcAddress) {
      return reject(
        'SELF_CLAIM_TO_CUSTODY_VAULT',
        'Destination Taproot address cannot equal custodyVaultBtcAddress'
      );
    }

    // 3. Canonical inscriptionId check
    if (!isCanonicalInscriptionId(inscriptionId)) {
      return reject('INVALID_INSCRIPTION_ID', `Malformed inscriptionId: "${inscriptionId}"`);
    }

    // 4. Multi-chain composite idempotency guard: ${chainId}:${contractAddress}:${tokenId}
    if (Object.hasOwn(this.ledger.claimedTokenIds, claimKey)) {
      return reject(
        'DUPLICATE_TOKEN_CLAIM',
        `Token ${claimKey} was already queued under dispatch ${this.ledger.claimedTokenIds[claimKey]}`
      );
    }

    // 5. Global inscription idempotency guard across ALL EVM chains
    if (Object.hasOwn(this.ledger.claimedInscriptionIds, inscriptionId)) {
      return reject(
        'DUPLICATE_INSCRIPTION_CLAIM',
        `Inscription ${inscriptionId} was already queued under dispatch ${this.ledger.claimedInscriptionIds[inscriptionId]}`
      );
    }

    // 6. Verify custody vault holds this inscription as an unspent live UTXO & outpoint isn't already queued
    const vaultItem = this.inventory.get(inscriptionId);
    if (!vaultItem) {
      return reject(
        'INSCRIPTION_NOT_IN_VAULT',
        `Inscription ${inscriptionId} is not present in custody vault ${this.custodyVaultBtcAddress}`
      );
    }
    const outpoint = vaultItem.outpoint;
    if (Object.hasOwn(this.ledger.claimedOutpoints, outpoint)) {
      return reject(
        'DUPLICATE_UTXO_OUTPOINT',
        `Bitcoin UTXO outpoint ${outpoint} was already queued under dispatch ${this.ledger.claimedOutpoints[outpoint]}`
      );
    }

    // 7. EVM finality / confirmation gate (cross-checked; both policies evaluated independently!)
    const hasCurrentBlock =
      event.currentBlockNumber !== undefined && event.currentBlockNumber !== null;
    const currentBlockNumber = hasCurrentBlock ? Number(event.currentBlockNumber) : null;
    if (hasCurrentBlock && (!Number.isSafeInteger(currentBlockNumber) || currentBlockNumber <= 0)) {
      return reject('INVALID_EVM_EVENT', `Invalid currentBlockNumber: ${event.currentBlockNumber}`);
    }
    if (hasCurrentBlock && currentBlockNumber < blockNumber) {
      return reject(
        'INVALID_EVM_EVENT',
        `currentBlockNumber (${currentBlockNumber}) cannot be earlier than event blockNumber (${blockNumber})`
      );
    }

    const hasExplicitConfirmations =
      event.confirmations !== undefined && event.confirmations !== null;
    const explicitConfirmations = hasExplicitConfirmations ? Number(event.confirmations) : null;
    if (
      hasExplicitConfirmations &&
      (!Number.isSafeInteger(explicitConfirmations) || explicitConfirmations < 0)
    ) {
      return reject('INVALID_EVM_EVENT', `Invalid confirmations: ${event.confirmations}`);
    }

    const derivedConfirmations = hasCurrentBlock ? currentBlockNumber - blockNumber + 1 : null;
    if (
      hasExplicitConfirmations &&
      derivedConfirmations !== null &&
      explicitConfirmations !== derivedConfirmations
    ) {
      return reject(
        'INVALID_EVM_EVENT',
        `Inconsistent finality inputs: confirmations (${explicitConfirmations}) != currentBlockNumber - blockNumber + 1 (${derivedConfirmations})`
      );
    }
    const confirmations = hasExplicitConfirmations ? explicitConfirmations : derivedConfirmations;

    const hasFinalizedBlock =
      event.finalizedBlockNumber !== undefined && event.finalizedBlockNumber !== null;
    const finalizedBlockNumber = hasFinalizedBlock ? Number(event.finalizedBlockNumber) : null;
    if (hasFinalizedBlock && (!Number.isSafeInteger(finalizedBlockNumber) || finalizedBlockNumber <= 0)) {
      return reject('INVALID_EVM_EVENT', `Invalid finalizedBlockNumber: ${event.finalizedBlockNumber}`);
    }

    if (this.requireFinalizedBlock) {
      if (finalizedBlockNumber === null || blockNumber > finalizedBlockNumber) {
        return reject(
          'INSUFFICIENT_FINALITY',
          `Block #${blockNumber} exceeds finalized block #${finalizedBlockNumber ?? 'unknown'}; wait for EVM finality before queuing Bitcoin L1 dispatch`,
          { transient: true }
        );
      }
    }
    if (this.minConfirmations > 0) {
      if (confirmations === null || confirmations < this.minConfirmations) {
        return reject(
          'INSUFFICIENT_FINALITY',
          `Event at block #${blockNumber} has ${confirmations ?? 0} confirmations; requires at least ${this.minConfirmations}`,
          { transient: true }
        );
      }
    }

    // 8. Enforce Ordinal Theory FIFO safety & 330-sat Taproot dust postage
    const outputValueSats =
      event.outputValueSats !== undefined && event.outputValueSats !== null
        ? Number(event.outputValueSats)
        : vaultItem.valueSats;

    if (
      !Number.isSafeInteger(outputValueSats) ||
      outputValueSats < MIN_TAPROOT_POSTAGE_SATS ||
      outputValueSats > vaultItem.valueSats ||
      vaultItem.satpointOffset >= outputValueSats
    ) {
      return reject(
        'ORDINAL_FIFO_UNSAFE',
        `Unsafe Ordinal outputValueSats=${outputValueSats} for UTXO value=${vaultItem.valueSats} and satpointOffset=${vaultItem.satpointOffset} (min ${MIN_TAPROOT_POSTAGE_SATS} sats)`
      );
    }

    // 9. Construct & round-trip verify real binary BIP-174 Taproot PSBT (never throw uncaught)
    let psbt;
    try {
      psbt = this._buildBip174Psbt({
        vaultItem,
        destinationAddress: addrAudit.address,
        destinationScriptPubKeyHex: addrAudit.scriptPubKeyHex,
        outputValueSats,
      });
    } catch (err) {
      return reject(
        'PSBT_BUILD_FAILED',
        err instanceof Error ? err.message : String(err)
      );
    }

    const fingerprintInput = [
      chainId,
      contractAddressLower,
      tokenIdKey,
      inscriptionId,
      addrAudit.address,
    ].join('|');
    const dispatchId = `vv_${crypto.createHash('sha256').update(fingerprintInput).digest('hex').slice(0, 16)}`;

    const dispatchEntry = {
      dispatchId,
      claimKey,
      status: 'READY_FOR_COLD_SIGN',
      createdAt: new Date().toISOString(),
      signingMode: 'UNSIGNED_BIP174_PSBT_NO_HOT_KEYS',
      middlemanFeeBps: 0,
      evmProof: {
        chainId,
        contractAddress: contractAddressRaw,
        txHash,
        blockNumber,
        confirmations,
        finalizedBlockNumber,
        tokenId: tokenIdKey,
        claimant,
        claimTimestamp,
      },
      bitcoinOrdinal: {
        inscriptionId: vaultItem.inscriptionId,
        inscriptionNumber: vaultItem.inscriptionNumber,
        name: vaultItem.name,
        tier: vaultItem.tier,
        parentInscriptionId: this.parentInscriptionId,
        ordinalsContentUrl: `https://ordinals.com/content/${vaultItem.inscriptionId}`,
        custodyVaultAddress: this.custodyVaultBtcAddress,
        utxo: {
          txid: vaultItem.txid,
          vout: vaultItem.vout,
          satpointOffset: vaultItem.satpointOffset,
          satpoint: vaultItem.satpoint,
          valueSats: vaultItem.valueSats,
        },
      },
      destination: {
        btcTaprootAddress: addrAudit.address,
        witnessVersion: addrAudit.witnessVersion,
        encoding: addrAudit.encoding,
        polymodHex: addrAudit.polymodHex,
        tweakedOutputKeyHex: addrAudit.tweakedOutputKeyHex,
        scriptPubKeyHex: addrAudit.scriptPubKeyHex,
      },
      psbt,
      operatorInstructions: [
        '1. Confirm evmProof.txHash is finalized on Base (8453), Robinhood Chain (4663), or Ethereum (1) and shows permanent ERC-721 burn to 0x0.',
        '2. Re-verify bitcoinOrdinal.utxo against a live ord 0.29.1 node (unspent, indexed, single inscription, zero Runes, exact satpoint and 330+ sat postage).',
        this.custodyVaultTapInternalKey
          ? '3. Import psbt.base64 (or .psbt binary) into Sparrow / air-gapped hardware signer (verified BIP-371 PSBT_IN_TAP_INTERNAL_KEY included).'
          : '3. Import psbt.base64 (or .psbt binary) into watch-only Sparrow / Bitcoin Core descriptor wallet to populate PSBT_IN_TAP_INTERNAL_KEY & BIP32 derivation locally.',
        '4. Attach a separate fee-funding UTXO at input index >= 1 (keeping inscription input at index 0 and claimant output at index 0 so FIFO sat offset stays intact).',
        '5. Sign offline with cold hardware wallet and broadcast raw Bitcoin L1 transaction.',
      ],
      sparrowOutputLine: `${addrAudit.address}, ${outputValueSats}`,
    };

    this.ledger.claimedTokenIds[claimKey] = dispatchId;
    this.ledger.claimedInscriptionIds[inscriptionId] = dispatchId;
    this.ledger.claimedOutpoints[outpoint] = dispatchId;
    this.ledger.dispatchQueue.push(dispatchEntry);
    this._persistLedger();

    return { accepted: true, dispatch: dispatchEntry };
  }

  getDispatchById(dispatchId) {
    return this.ledger.dispatchQueue.find((d) => d.dispatchId === dispatchId) || null;
  }

  getPsbtBytes(dispatchId) {
    const entry = this.getDispatchById(dispatchId);
    if (!entry || !entry.psbt?.base64) return null;
    return Buffer.from(entry.psbt.base64, 'base64');
  }

  getAuditSummary() {
    const totalVaultRegistered = this.inventory.size;
    const totalQueuedDispatches = this.ledger.dispatchQueue.length;
    const remainingInCustody = [...this.inventory.values()].filter(
      (item) => !Object.hasOwn(this.ledger.claimedInscriptionIds, item.inscriptionId)
    );

    return {
      schemaVersion: this.ledger.schemaVersion,
      custodyVaultBtcAddress: this.custodyVaultBtcAddress,
      custodyVaultScriptPubKeyHex: this.custodyVaultAudit.scriptPubKeyHex,
      psbtKeyMode: this.psbtKeyMode,
      tapInternalKeyConfigured: Boolean(this.custodyVaultTapInternalKey),
      minConfirmations: this.minConfirmations,
      requireFinalizedBlock: this.requireFinalizedBlock,
      parentInscriptionId: this.parentInscriptionId,
      hotKeysHeld: false,
      middlemanFeeBps: 0,
      counts: {
        registeredInVault: totalVaultRegistered,
        dispatchesQueued: totalQueuedDispatches,
        remainingInCustody: remainingInCustody.length,
        rejectedAttempts: this.ledger.rejectedEvents.length,
      },
      dispatchQueue: this.ledger.dispatchQueue,
      rejectedEvents: this.ledger.rejectedEvents,
    };
  }
}

const isMain =
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  console.log('VibeVault v2 ClaimProcessor CLI (@scure/btc-signer BIP-174 Taproot PSBT)');
  console.log('Usage: import { ClaimProcessor, fetchLiveOrdVaultItem } from "./relayer/claim-processor.mjs"');
  console.log('Or run the full EVM + BIP-174 PSBT test suite: node compile-and-test.mjs');
}
