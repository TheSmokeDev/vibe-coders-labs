import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { verifyMainnetTaprootAddress } from './bech32m.mjs';

/**
 * VibeVault Idempotent Bitcoin L1 Claim Auditor & Unsigned PSBT Dispatch Builder.
 *
 * Security model:
 * - NEVER holds Bitcoin private keys or mnemonics on a hot server.
 * - Consumes on-chain EVM ClaimRequested events after burnAndClaim().
 * - Independently re-verifies BIP-350 Bech32m checksums (constant 0x2bc830a3).
 * - Enforces strict idempotency in a persistent JSON ledger (rejects replay by
 *   tokenId OR inscriptionId so a double-send is impossible).
 * - Validates custody vault inventory before emitting an unsigned Sparrow / Unisat
 *   dispatch queue entry ready for air-gapped hardware signing.
 */
export class ClaimProcessor {
  constructor({
    custodyVaultBtcAddress,
    parentInscriptionId,
    ledgerPath = null,
    custodyInventory = [],
  }) {
    const vaultCheck = verifyMainnetTaprootAddress(custodyVaultBtcAddress);
    if (!vaultCheck.valid) {
      throw new Error(`Invalid custodyVaultBtcAddress: ${vaultCheck.reason}`);
    }

    this.custodyVaultBtcAddress = vaultCheck.address;
    this.custodyVaultAudit = vaultCheck;
    this.parentInscriptionId = parentInscriptionId;
    this.ledgerPath = ledgerPath;

    // Map of inscriptionId -> UTXO custody record
    this.inventory = new Map();
    for (const item of custodyInventory) {
      this.registerVaultItem(item);
    }

    this.ledger = this._loadLedger();
  }

  registerVaultItem(item) {
    if (!item || !item.inscriptionId) {
      throw new Error('Vault inventory item must include inscriptionId');
    }
    const txid = item.txid || item.inscriptionId.split('i')[0];
    const vout = Number.isInteger(item.vout) ? item.vout : 0;
    const satpoint = item.satpoint || `${txid}:${vout}:0`;
    const valueSats = Number.isInteger(item.valueSats) ? item.valueSats : 546;

    this.inventory.set(item.inscriptionId, {
      inscriptionId: item.inscriptionId,
      inscriptionNumber: item.inscriptionNumber ?? null,
      name: item.name || item.inscriptionId,
      tier: item.tier || 'Genesis Wave 01',
      custodyAddress: this.custodyVaultBtcAddress,
      txid,
      vout,
      satpoint,
      valueSats,
    });
  }

  _loadLedger() {
    if (this.ledgerPath && fs.existsSync(this.ledgerPath)) {
      const raw = fs.readFileSync(this.ledgerPath, 'utf8');
      const parsed = JSON.parse(raw);
      return {
        schemaVersion: 'vibevault-dispatch-ledger/v1',
        custodyVaultBtcAddress: this.custodyVaultBtcAddress,
        parentInscriptionId: this.parentInscriptionId,
        claimedTokenIds: parsed.claimedTokenIds || {},
        claimedInscriptionIds: parsed.claimedInscriptionIds || {},
        dispatchQueue: Array.isArray(parsed.dispatchQueue) ? parsed.dispatchQueue : [],
        rejectedEvents: Array.isArray(parsed.rejectedEvents) ? parsed.rejectedEvents : [],
      };
    }
    return {
      schemaVersion: 'vibevault-dispatch-ledger/v1',
      custodyVaultBtcAddress: this.custodyVaultBtcAddress,
      parentInscriptionId: this.parentInscriptionId,
      claimedTokenIds: {},
      claimedInscriptionIds: {},
      dispatchQueue: [],
      rejectedEvents: [],
    };
  }

  _persistLedger() {
    if (!this.ledgerPath) return;
    const dir = path.dirname(this.ledgerPath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${this.ledgerPath}.tmp.${process.pid}`;
    fs.writeFileSync(tmpPath, JSON.stringify(this.ledger, null, 2) + '\n', 'utf8');
    fs.renameSync(tmpPath, this.ledgerPath);
  }

  /**
   * Processes one on-chain ClaimRequested event idempotently.
   * Returns { accepted: true, dispatch } or { accepted: false, code, reason }.
   */
  processClaimEvent(event) {
    const tokenIdKey = String(event.tokenId);
    const inscriptionId = String(event.inscriptionId || '');
    const btcTaprootAddress = String(event.btcTaprootAddress || '');
    const claimant = String(event.claimant || '');
    const chainId = Number(event.chainId ?? 8453);
    const contractAddress = String(event.contractAddress || '0x0000000000000000000000000000000000000000');
    const txHash = String(event.txHash || '');
    const blockNumber = Number(event.blockNumber ?? 0);
    const claimTimestamp = Number(event.timestamp ?? Math.floor(Date.now() / 1000));

    const reject = (code, reason) => {
      const record = {
        rejectedAt: new Date().toISOString(),
        code,
        reason,
        tokenId: tokenIdKey,
        inscriptionId,
        btcTaprootAddress,
        claimant,
        txHash,
      };
      this.ledger.rejectedEvents.push(record);
      this._persistLedger();
      return { accepted: false, code, reason, record };
    };

    // 1. Strict BIP-350 Bech32m Taproot checksum verification
    const addrAudit = verifyMainnetTaprootAddress(btcTaprootAddress);
    if (!addrAudit.valid) {
      return reject('INVALID_TAPROOT_ADDRESS', addrAudit.reason);
    }

    // 2. Idempotency guard: reject duplicate tokenId replay
    if (this.ledger.claimedTokenIds[tokenIdKey]) {
      return reject(
        'DUPLICATE_TOKEN_CLAIM',
        `Token #${tokenIdKey} was already queued under dispatch ${this.ledger.claimedTokenIds[tokenIdKey]}`
      );
    }

    // 3. Idempotency guard: reject duplicate inscriptionId replay
    if (this.ledger.claimedInscriptionIds[inscriptionId]) {
      return reject(
        'DUPLICATE_INSCRIPTION_CLAIM',
        `Inscription ${inscriptionId} was already queued under dispatch ${this.ledger.claimedInscriptionIds[inscriptionId]}`
      );
    }

    // 4. Verify custody vault holds this inscription
    const vaultItem = this.inventory.get(inscriptionId);
    if (!vaultItem) {
      return reject(
        'INSCRIPTION_NOT_IN_VAULT',
        `Inscription ${inscriptionId} is not present in custody vault ${this.custodyVaultBtcAddress}`
      );
    }

    // 5. Build deterministic unsigned Sparrow / Unisat PSBT dispatch manifest
    const fingerprintInput = [
      chainId,
      contractAddress.toLowerCase(),
      tokenIdKey,
      inscriptionId,
      addrAudit.address,
    ].join('|');
    const dispatchId = `vv_${crypto.createHash('sha256').update(fingerprintInput).digest('hex').slice(0, 16)}`;

    const dispatchEntry = {
      dispatchId,
      status: 'READY_FOR_COLD_SIGN',
      createdAt: new Date().toISOString(),
      signingMode: 'UNSIGNED_PSBT_MANIFEST_NO_HOT_KEYS',
      middlemanFeeBps: 0,
      evmProof: {
        chainId,
        contractAddress,
        txHash,
        blockNumber,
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
          satpoint: vaultItem.satpoint,
          valueSats: vaultItem.valueSats,
        },
      },
      destination: {
        btcTaprootAddress: addrAudit.address,
        witnessVersion: addrAudit.witnessVersion,
        encoding: addrAudit.encoding,
        polymodHex: addrAudit.polymodHex,
        xOnlyPubkeyHex: addrAudit.xOnlyPubkeyHex,
        scriptPubKeyHex: addrAudit.scriptPubKeyHex,
      },
      unsignedPsbtTemplate: {
        format: 'BIP-174/BIP-370-MANIFEST',
        network: 'bitcoin-mainnet',
        version: 2,
        locktime: 0,
        inputs: [
          {
            role: 'ORDINAL_INSCRIPTION_UTXO',
            txid: vaultItem.txid,
            vout: vaultItem.vout,
            sequence: 0xfffffffd,
            witnessUtxo: {
              scriptPubKeyHex: this.custodyVaultAudit.scriptPubKeyHex,
              valueSats: vaultItem.valueSats,
            },
            tapInternalKeyHex: this.custodyVaultAudit.xOnlyPubkeyHex,
          },
        ],
        outputs: [
          {
            role: 'CLAIMANT_ORDINAL_DESTINATION',
            address: addrAudit.address,
            scriptPubKeyHex: addrAudit.scriptPubKeyHex,
            valueSats: vaultItem.valueSats,
          },
        ],
        operatorInstructions: [
          '1. Verify evmProof.txHash on Base/Robinhood Chain/Ethereum block explorer shows ERC-721 burn to 0x0.',
          '2. Load this manifest into Sparrow Wallet or Unisat air-gapped cold signer.',
          '3. Attach a separate fee-funding UTXO from the custody fee wallet (index 1) so inscription sat offset stays at index 0.',
          '4. Sign offline with hardware key and broadcast raw Bitcoin L1 transaction.',
        ],
      },
      sparrowOutputLine: `${addrAudit.address}, ${vaultItem.valueSats}`,
    };

    this.ledger.claimedTokenIds[tokenIdKey] = dispatchId;
    this.ledger.claimedInscriptionIds[inscriptionId] = dispatchId;
    this.ledger.dispatchQueue.push(dispatchEntry);
    this._persistLedger();

    return { accepted: true, dispatch: dispatchEntry };
  }

  getAuditSummary() {
    const totalVaultRegistered = this.inventory.size;
    const totalQueuedDispatches = this.ledger.dispatchQueue.length;
    const remainingInCustody = [...this.inventory.values()].filter(
      (item) => !this.ledger.claimedInscriptionIds[item.inscriptionId]
    );

    return {
      schemaVersion: this.ledger.schemaVersion,
      custodyVaultBtcAddress: this.custodyVaultBtcAddress,
      custodyVaultScriptPubKeyHex: this.custodyVaultAudit.scriptPubKeyHex,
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

// Optional CLI check when invoked directly
const isMain =
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  console.log('VibeVault ClaimProcessor CLI');
  console.log('Usage: import { ClaimProcessor } from "./relayer/claim-processor.mjs"');
  console.log('Or run the full EVM + Relayer test suite: node compile-and-test.mjs');
}
