/**
 * Ordinals FIFO satpoint & safety preflight guards for PQSB-segwit bunkers.
 *
 * Enforces the critical Bitcoin Ordinals invariants that fungible BTC tools do
 * not check (strictly fail-closed on missing indexer metadata):
 *  1. Inscription MUST sit at satpoint offset 0 of an unspent UTXO.
 *  2. UTXO MUST carry exactly 1 inscription (this inscriptionId) and 0 Runes.
 *  3. Destination PQSB address MUST be a valid SegWit v0 P2WSH (bc1q..., 32B)
 *     with ZERO prior funding/history (never reuse a one-time hash lock).
 *  4. Buffer MUST cover PQSB exit fees (~1,072-1,089 vB) plus >= 546 sats
 *     postage so the inscribed satoshi can never leak to miner fees.
 *  5. Parent #126739508 is protected by default against accidental locking.
 *
 * MIT License — Vibe Coders: Genesis (@OrdVibeHQ)
 */
import { decodeSegwitAddress, hrpMatchesNetwork, normalizeNetwork } from './btc-tx.mjs';

export const VIBE_CODERS_PARENT_ID =
  'c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0';

export const RECOMMENDED_BUFFER_SATS = 30_000;
export const HARD_MIN_BUFFER_SATS = 10_000;
export const WARN_MAX_BUFFER_SATS = 1_000_000;
export const SAFE_ORDINAL_POSTAGE_SATS = 546;
export const TAPROOT_DUST_SATS = 330;
const FETCH_TIMEOUT_MS = 15_000;

export const PQSB_SEGWIT_LEVELS = Object.freeze({
  80: { level: 80, positions: 9, commitments: 79, pins: 4, vsizeToTaproot: 1073, scriptBytes: 1985 },
  87: { level: 87, positions: 8, commitments: 88, pins: 6, vsizeToTaproot: 1089, scriptBytes: 2176 },
  88: { level: 88, positions: 9, commitments: 79, pins: 4, vsizeToTaproot: 1072, scriptBytes: 1985 },
  95: { level: 95, positions: 8, commitments: 88, pins: 6, vsizeToTaproot: 1089, scriptBytes: 2176 },
});

export function parseSatpoint(satpoint) {
  if (typeof satpoint !== 'string') throw new Error('Missing satpoint string');
  const m = /^([0-9a-fA-F]{64}):(\d+):(\d+)$/.exec(satpoint.trim());
  if (!m) throw new Error(`Malformed satpoint (expected txid:vout:offset): ${satpoint}`);
  return {
    txid: m[1].toLowerCase(),
    vout: Number(m[2]),
    offset: Number(m[3]),
    outpoint: `${m[1].toLowerCase()}:${Number(m[2])}`,
  };
}

export function isValidInscriptionId(id) {
  return typeof id === 'string' && /^[0-9a-fA-F]{64}i\d+$/.test(id.trim());
}

/**
 * Normalize an `ord /output/<outpoint>` JSON response strictly (fail-closed).
 */
export function parseOrdOutputResponse(inscriptionId, insc, output) {
  const sp = parseSatpoint(insc?.satpoint);
  if (output?.spent === true) {
    throw new Error(`UTXO ${sp.outpoint} is already spent on ord indexer.`);
  }
  if (!Array.isArray(output?.inscriptions)) {
    throw new Error(
      `ord /output/${sp.outpoint} did not return an inscriptions array (fail-closed: ensure --index-inscriptions is enabled).`,
    );
  }
  let runesInUtxo = null;
  if (Array.isArray(output?.runes)) {
    runesInUtxo = output.runes.map((r) => (typeof r === 'string' ? r : String(r?.name ?? r)));
  } else if (output?.runes && typeof output.runes === 'object') {
    runesInUtxo = Object.keys(output.runes);
  }

  return {
    inscriptionId: inscriptionId.trim(),
    inscriptionNumber: insc?.number ?? null,
    satpoint: insc.satpoint,
    ...sp,
    address: output?.address ?? insc?.address ?? null,
    valueSats: Number(output?.value ?? insc?.value ?? 0),
    inscriptionsInUtxo: output.inscriptions,
    runesInUtxo, // null => unknown/unindexed (fail-closed in preflight unless allowRunes)
  };
}

/**
 * Fetch live inscription & output metadata from an `ord` HTTP server
 * (default: https://ordinals.com, or local http://127.0.0.1:80).
 */
export async function fetchOrdInscriptionState(inscriptionId, { ordUrl = 'https://ordinals.com' } = {}) {
  if (!isValidInscriptionId(inscriptionId)) {
    throw new Error(`Invalid inscriptionId format: ${inscriptionId}`);
  }
  const base = ordUrl.replace(/\/+$/, '');
  const inscRes = await fetch(`${base}/inscription/${inscriptionId}`, {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (!inscRes.ok) {
    throw new Error(`ord /inscription/${inscriptionId} returned HTTP ${inscRes.status}`);
  }
  const insc = await inscRes.json();
  const sp = parseSatpoint(insc.satpoint);

  const outRes = await fetch(`${base}/output/${sp.outpoint}`, {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (!outRes.ok) {
    throw new Error(`ord /output/${sp.outpoint} returned HTTP ${outRes.status}`);
  }
  const output = await outRes.json();
  return parseOrdOutputResponse(inscriptionId, insc, output);
}

/**
 * Parse an Esplora /address/<addr> JSON response strictly (fail-closed).
 */
export function parseAddressUsageResponse(address, data) {
  const cTx = data?.chain_stats?.tx_count;
  const mTx = data?.mempool_stats?.tx_count;
  const cFunded = data?.chain_stats?.funded_txo_count;
  const mFunded = data?.mempool_stats?.funded_txo_count;

  if (
    !Number.isInteger(cTx) ||
    !Number.isInteger(mTx) ||
    !Number.isInteger(cFunded) ||
    !Number.isInteger(mFunded) ||
    cTx < 0 ||
    mTx < 0 ||
    cFunded < 0 ||
    mFunded < 0
  ) {
    throw new Error(
      `Malformed Esplora /address/${address} stats (fail-closed: cannot prove lock address is unused).`,
    );
  }
  return {
    address,
    txCount: cTx + mTx,
    fundedTxoCount: cFunded + mFunded,
    isUnused: cTx === 0 && mTx === 0 && cFunded === 0 && mFunded === 0,
  };
}

/**
 * Query mempool.space / Esplora to check whether a PQSB lock address has ever
 * been funded or spent (must be strictly zero before funding!).
 */
export async function fetchAddressUsage(address, { esploraUrl = 'https://mempool.space/api' } = {}) {
  decodeSegwitAddress(address); // Reject invalid/undefined addresses before network call
  const base = esploraUrl.replace(/\/+$/, '');
  const res = await fetch(`${base}/address/${address}`, {
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (!res.ok) {
    throw new Error(`Esplora /address/${address} returned HTTP ${res.status}`);
  }
  const data = await res.json();
  return parseAddressUsageResponse(address, data);
}

/**
 * Fetch recommended mainnet fee rates (sat/vB) from mempool.space.
 */
export async function fetchRecommendedFees({ esploraUrl = 'https://mempool.space/api' } = {}) {
  const base = esploraUrl.replace(/\/+$/, '');
  const res = await fetch(`${base}/v1/fees/recommended`, {
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`Esplora fee lookup failed: HTTP ${res.status}`);
  return res.json();
}

/**
 * Pure, deterministic lock preflight validator.
 * Rejects every known Ordinals/PQSB footgun before a single sat is moved.
 */
export function evaluateLockPreflight({
  inscriptionState,
  lockAddress,
  lockAddressUsage,
  bufferSats = RECOMMENDED_BUFFER_SATS,
  level = 88,
  network = 'main',
  allowParent = false,
  allowRunes = false,
}) {
  const errors = [];
  const warnings = [];
  let normalizedNet = 'main';
  try {
    normalizedNet = normalizeNetwork(network);
  } catch (err) {
    errors.push(err.message);
  }

  if (!inscriptionState || !isValidInscriptionId(inscriptionState.inscriptionId)) {
    errors.push('Missing or invalid inscriptionId.');
  }

  if (
    !allowParent &&
    inscriptionState?.inscriptionId?.toLowerCase() === VIBE_CODERS_PARENT_ID
  ) {
    errors.push(
      'REFUSED: Parent #126739508 must NEVER be locked in experimental/unaudited PQSB while Wave 02+ children remain to be inscribed.',
    );
  }

  let sp = null;
  try {
    sp = parseSatpoint(inscriptionState?.satpoint);
    if (sp.offset !== 0) {
      errors.push(
        `REFUSED: Inscription satpoint offset is ${sp.offset} (must be 0). Non-zero offsets risk paying the inscribed satoshi to the miner on PQSB exit.`,
      );
    }
  } catch (err) {
    errors.push(`Invalid satpoint: ${err.message}`);
  }

  if (!Number.isInteger(inscriptionState?.valueSats) || inscriptionState.valueSats <= 0) {
    errors.push(`REFUSED: Source UTXO value is invalid or unbound (${inscriptionState?.valueSats}).`);
  }

  const inscList = inscriptionState?.inscriptionsInUtxo;
  if (!Array.isArray(inscList) || inscList.length !== 1) {
    errors.push(
      `REFUSED: Source UTXO carries ${Array.isArray(inscList) ? inscList.length : 'unknown'} inscriptions (must be exactly 1). Split UTXOs before bunkering.`,
    );
  } else if (
    inscriptionState?.inscriptionId &&
    !inscList.some((id) => String(id).toLowerCase() === inscriptionState.inscriptionId.toLowerCase())
  ) {
    errors.push(
      `REFUSED: Source UTXO does not contain inscription ${inscriptionState.inscriptionId}.`,
    );
  }

  const runes = inscriptionState?.runesInUtxo;
  if (runes == null && !allowRunes) {
    errors.push(
      'REFUSED: Runes state is unindexed/unknown on this ord node (fail-closed). Query an ord node with --index-runes or pass --allow-runes explicitly.',
    );
  } else if (Array.isArray(runes) && runes.length > 0 && !allowRunes) {
    errors.push(
      `REFUSED: Source UTXO also carries Runes (${runes.join(', ')}). Split Runes off this UTXO before bunkering.`,
    );
  }

  let decoded = null;
  try {
    decoded = decodeSegwitAddress(lockAddress);
    if (decoded.kind !== 'p2wsh') {
      errors.push(
        `REFUSED: Lock address must be a SegWit v0 P2WSH (bc1q... 32-byte witness program), got ${decoded.kind}.`,
      );
    }
    if (!hrpMatchesNetwork(decoded.hrp, normalizedNet)) {
      errors.push(
        `REFUSED: Lock address HRP (${decoded.hrp}) does not match target network (${normalizedNet}).`,
      );
    }
  } catch (err) {
    errors.push(`Invalid PQSB lock address: ${err.message}`);
  }

  if (!lockAddressUsage || lockAddressUsage.isUnused !== true) {
    errors.push(
      `REFUSED: Lock address ${lockAddress} already has on-chain/mempool history (txCount=${lockAddressUsage?.txCount ?? 'unknown'}). NEVER fund a one-time PQSB lock address twice.`,
    );
  }

  const levelSpec = PQSB_SEGWIT_LEVELS[Number(level)];
  if (!levelSpec) {
    errors.push(
      `REFUSED: Security level ${level} is not approved for mainnet Ordinals (use 80, 87, 88, or 95; never 64 or 72).`,
    );
  }

  const bufSats = Number(bufferSats);
  if (!Number.isInteger(bufSats) || bufSats < HARD_MIN_BUFFER_SATS) {
    errors.push(
      `REFUSED: Buffer ${bufferSats} sats is below hard minimum (${HARD_MIN_BUFFER_SATS} sats). Recommended: ${RECOMMENDED_BUFFER_SATS}-60,000 sats so exit fees never stall or eat postage.`,
    );
  } else if (bufSats < RECOMMENDED_BUFFER_SATS) {
    warnings.push(
      `Buffer ${bufSats} sats is below recommended ${RECOMMENDED_BUFFER_SATS} sats; a fee spike above ${Math.floor((bufSats - SAFE_ORDINAL_POSTAGE_SATS) / (levelSpec?.vsizeToTaproot ?? 1089))} sat/vB will require waiting for fees to drop (RBF is banned).`,
    );
  } else if (bufSats > WARN_MAX_BUFFER_SATS) {
    warnings.push(
      `Buffer ${bufSats.toLocaleString()} sats exceeds 1,000,000 sats — double-check for unit typos before locking experimental funds.`,
    );
  }

  const estVsize = levelSpec?.vsizeToTaproot ?? 1089;
  const maxSafeExitFeeRateSatVb = Math.max(
    0,
    Math.floor((bufSats - SAFE_ORDINAL_POSTAGE_SATS) / estVsize),
  );

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    summary: {
      inscriptionId: inscriptionState?.inscriptionId ?? null,
      sourceOutpoint: sp?.outpoint ?? null,
      sourceOffset: sp?.offset ?? null,
      lockAddress,
      level: levelSpec?.level ?? Number(level),
      bufferSats: bufSats,
      estimatedExitVsize: estVsize,
      maxSafeExitFeeRateSatVb,
      postageFloorSats: SAFE_ORDINAL_POSTAGE_SATS,
    },
  };
}

/**
 * Pure, deterministic exit / rotation preflight validator.
 * Blocks RBF re-grinding, wrong-vault ownership, fee-starved exits, offset
 * drift, Runes accidents, and case-sensitive self-rotation bypasses.
 */
export function evaluateExitPreflight({
  vaultMeta,
  lockJson = null,
  expectedLockAddress = null,
  currentInscriptionState,
  destinationAddress,
  destinationUsage = null,
  feeSats,
  mode = 'exit', // 'exit' (to Taproot bc1p) | 'rotate' (to fresh unused PQSB bc1q)
  network = 'main',
  allowRunes = false,
}) {
  const errors = [];
  const warnings = [];
  let normalizedNet = 'main';
  try {
    normalizedNet = normalizeNetwork(network);
  } catch (err) {
    errors.push(err.message);
  }

  if (mode !== 'exit' && mode !== 'rotate') {
    errors.push(`REFUSED: Invalid mode "${mode}" (expected "exit" or "rotate").`);
  }

  // T1: Hard RBF ban — inspect BOTH vaultMeta AND decrypted lockJson.spent_by
  if (vaultMeta?.spentByTxid || vaultMeta?.savedSpendHex || lockJson?.spent_by) {
    errors.push(
      `REFUSED (ONE-TIME SIGNATURE RULE / RBF BANNED): This PQSB lock already generated spend tx ${vaultMeta?.spentByTxid || lockJson?.spent_by || '(saved hex)'}. Re-grinding with a different fee or destination leaks a second set of hash openings and breaks PQSB security. Rebroadcast the IDENTICAL saved spend hex or use CPFP from Output 0 instead.`,
    );
  }

  // S0-2: Confirm inscription actually belongs to THIS vault's lockAddress & inscriptionId
  const vaultAddr = (expectedLockAddress || vaultMeta?.lockAddress || '').toLowerCase();
  const currentAddr = (currentInscriptionState?.address || '').toLowerCase();
  if (!vaultAddr) {
    errors.push('REFUSED: Vault lockAddress is missing — cannot verify inscription ownership.');
  } else if (!currentAddr || currentAddr !== vaultAddr) {
    errors.push(
      `REFUSED: Inscription sits at ${currentInscriptionState?.address || 'unknown'}, NOT this vault's PQSB lock address (${expectedLockAddress || vaultMeta?.lockAddress}).`,
    );
  }

  if (
    vaultMeta?.inscriptionId &&
    currentInscriptionState?.inscriptionId &&
    vaultMeta.inscriptionId.toLowerCase() !== currentInscriptionState.inscriptionId.toLowerCase()
  ) {
    errors.push(
      `REFUSED: Inscription ${currentInscriptionState.inscriptionId} does not match vault inscriptionId ${vaultMeta.inscriptionId}.`,
    );
  }

  // T3: Re-verify satpoint offset === 0 inside the bunker UTXO
  let sp = null;
  try {
    sp = parseSatpoint(currentInscriptionState?.satpoint);
    if (sp.offset !== 0) {
      errors.push(
        `REFUSED: Bunker inscription satpoint offset is ${sp.offset} (must be 0).`,
      );
    }
    if (vaultMeta?.lockOutpoint && sp.outpoint !== vaultMeta.lockOutpoint) {
      errors.push(
        `REFUSED: Inscription outpoint ${sp.outpoint} does not match vault lockOutpoint ${vaultMeta.lockOutpoint}.`,
      );
    }
  } catch (err) {
    errors.push(`Invalid current satpoint: ${err.message}`);
  }

  const inscList = currentInscriptionState?.inscriptionsInUtxo;
  if (!Array.isArray(inscList) || inscList.length !== 1) {
    errors.push(
      `REFUSED: Bunker UTXO carries ${Array.isArray(inscList) ? inscList.length : 'unknown'} inscriptions (expected 1).`,
    );
  } else if (
    currentInscriptionState?.inscriptionId &&
    !inscList.some((id) => String(id).toLowerCase() === currentInscriptionState.inscriptionId.toLowerCase())
  ) {
    errors.push(
      `REFUSED: Bunker UTXO does not contain inscription ${currentInscriptionState.inscriptionId}.`,
    );
  }

  const runes = currentInscriptionState?.runesInUtxo;
  if (Array.isArray(runes) && runes.length > 0 && !allowRunes) {
    errors.push(
      `REFUSED: Bunker UTXO carries Runes (${runes.join(', ')}). Pass --allow-runes if intentional.`,
    );
  }

  const levelSpec = PQSB_SEGWIT_LEVELS[Number(vaultMeta?.level ?? 88)] ?? PQSB_SEGWIT_LEVELS[88];
  const estVsize = levelSpec.vsizeToTaproot;
  const amountSats = Number(currentInscriptionState?.valueSats ?? 0);
  const fee = Number(feeSats);

  if (!Number.isInteger(fee) || fee < estVsize) {
    errors.push(
      `REFUSED: Exit fee ${feeSats} sats is below 1 sat/vB minimum for a ~${estVsize} vB PQSB spend.`,
    );
  }

  const outSats = amountSats - fee;
  if (outSats < TAPROOT_DUST_SATS) {
    errors.push(
      `REFUSED: Output value ${outSats} sats (amount ${amountSats} - fee ${fee}) is below Bitcoin dust (${TAPROOT_DUST_SATS} sats).`,
    );
  } else if (outSats < SAFE_ORDINAL_POSTAGE_SATS) {
    errors.push(
      `REFUSED: Output value ${outSats} sats is below safe Ordinal postage (${SAFE_ORDINAL_POSTAGE_SATS} sats).`,
    );
  }

  let decodedDest = null;
  try {
    decodedDest = decodeSegwitAddress(destinationAddress);
    if (!hrpMatchesNetwork(decodedDest.hrp, normalizedNet)) {
      errors.push(
        `REFUSED: Destination address HRP (${decodedDest.hrp}) does not match target network (${normalizedNet}).`,
      );
    }
    if (mode === 'exit' && decodedDest.kind !== 'p2tr') {
      warnings.push(
        `Exit destination is ${decodedDest.kind}, not Taproot (bc1p...). Standard Ordinals wallets (ord, Unisat, Xverse) expect bc1p... for CPFP and marketplace listing.`,
      );
    }
    if (mode === 'rotate') {
      if (decodedDest.kind !== 'p2wsh') {
        errors.push(
          `REFUSED: Rotation target must be a fresh PQSB P2WSH address (bc1q...), got ${decodedDest.kind}.`,
        );
      }
      if (vaultAddr && decodedDest.canonical === vaultAddr) {
        errors.push('REFUSED: Cannot rotate back into the exact same PQSB lock address.');
      }
      if (!destinationUsage || destinationUsage.isUnused !== true) {
        errors.push(
          `REFUSED: Rotation target ${destinationAddress} is not confirmed unused. Never fund a PQSB address twice.`,
        );
      }
      if (outSats < HARD_MIN_BUFFER_SATS) {
        errors.push(
          `REFUSED: Rotation leaves only ${outSats} sats in the new bunker (below ${HARD_MIN_BUFFER_SATS}-sat minimum for a future exit).`,
        );
      }
    }
  } catch (err) {
    errors.push(`Invalid destination address: ${err.message}`);
  }

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    summary: {
      mode,
      lockOutpoint: sp?.outpoint ?? null,
      amountSats,
      feeSats: fee,
      feeRateSatVb: Number((fee / estVsize).toFixed(2)),
      outputSats: outSats,
      destinationAddress,
      destinationKind: decodedDest?.kind ?? null,
    },
  };
}
