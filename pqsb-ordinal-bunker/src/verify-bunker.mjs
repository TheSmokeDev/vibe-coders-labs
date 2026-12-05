/**
 * Public-data-only PQSB Ordinal Bunker verifier.
 *
 * Requires ZERO private keys or secret scalars. Given a funding transaction
 * hex and a spend transaction hex (from disk or fetched live from Esplora /
 * mempool.space), plus optional Ordinal satpoint records, proves:
 *   1. Spend input 0 is BIP-141 compliant (empty scriptSig) & references funding txid:vout.
 *   2. Spend witnessScript hashes (SHA-256) to funding output's P2WSH program.
 *   3. Witness satisfies Bitcoin Core P2WSH standard relay rules & exact PQSB stack count.
 *   4. witnessScript matches Espresso's PQSB-segwit pins lock structure.
 *   5. nSequence disables BIP-68 relative timelock & nLockTime is final (mineable now).
 *   6. Spend preserves FIFO Ordinal satpoint (1-in / 1-out, non-OP_RETURN,
 *      script-type-aware dust floor, >= 10k buffer on rotation, fee >= 1 sat/vB).
 *   7. Emits independent verification links (quantum.espressosys.com + mempool.space).
 *
 * MIT License — Vibe Coders: Genesis (@OrdVibeHQ)
 */
import {
  checkP2wshRelayPolicy,
  inspectPqsbWitnessScript,
  normalizeNetwork,
  parseRawTx,
  scriptPubKeyToAddress,
  sha256,
} from './btc-tx.mjs';
import {
  HARD_MIN_BUFFER_SATS,
  parseSatpoint,
  SAFE_ORDINAL_POSTAGE_SATS,
  TAPROOT_DUST_SATS,
} from './ordinals.mjs';

export const ESPRESSO_QUANTUM_EXPLORER = 'https://quantum.espressosys.com';
const FETCH_TIMEOUT_MS = 15_000;
const LOCKTIME_THRESHOLD = 500_000_000;

export async function fetchTxHex(txid, { esploraUrl = 'https://mempool.space/api' } = {}) {
  if (!/^[0-9a-fA-F]{64}$/.test(String(txid ?? ''))) {
    throw new Error(`Invalid txid: ${txid}`);
  }
  const base = esploraUrl.replace(/\/+$/, '');
  const res = await fetch(`${base}/tx/${txid}/hex`, {
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`Failed to fetch raw tx ${txid}: HTTP ${res.status}`);
  return (await res.text()).trim();
}

function dustFloorForKind(kind) {
  if (kind === 'p2wpkh') return 294;
  if (kind === 'p2tr' || kind === 'p2wsh') return TAPROOT_DUST_SATS;
  return SAFE_ORDINAL_POSTAGE_SATS;
}

/**
 * Verify a complete PQSB-segwit bunker cycle purely from public transaction hex.
 */
export function verifyBunkerCycle({
  fundingHex,
  spendHex,
  network = 'main',
  expectedInscriptionSatpointBefore = null,
  expectedInscriptionSatpointAfter = null,
  nowUnixSec = Math.floor(Date.now() / 1000),
}) {
  const normalizedNet = normalizeNetwork(network);
  const checks = [];
  const addCheck = (id, passed, detail) => {
    checks.push({ id, passed: Boolean(passed), detail });
  };

  const funding = parseRawTx(fundingHex);
  const spend = parseRawTx(spendHex);

  addCheck(
    'spend_is_segwit',
    spend.isSegwit && spend.inputs.length >= 1,
    `segwit=${spend.isSegwit}, inputs=${spend.inputs.length}, outputs=${spend.outputs.length}`,
  );

  const inp0 = spend.inputs[0];
  addCheck(
    'bip141_empty_scriptsig',
    inp0.scriptSig.length === 0,
    `input[0].scriptSig=${inp0.scriptSig.length} B (must be 0 for native P2WSH)`,
  );

  const linksToFunding =
    inp0.txid === funding.txid && inp0.vout >= 0 && inp0.vout < funding.outputs.length;
  addCheck(
    'spend_references_funding',
    linksToFunding,
    `spend.in[0]=${inp0.txid}:${inp0.vout} vs funding=${funding.txid}`,
  );

  if (!linksToFunding) {
    return {
      ok: false,
      checks,
      fundingTxid: funding.txid,
      spendTxid: spend.txid,
    };
  }

  const fundedOut = funding.outputs[inp0.vout];
  const fundedAddr = scriptPubKeyToAddress(fundedOut.scriptPubKey, normalizedNet);
  const isFundingP2wsh =
    fundedOut.scriptPubKey.length === 34 &&
    fundedOut.scriptPubKey[0] === 0x00 &&
    fundedOut.scriptPubKey[1] === 0x20;
  addCheck(
    'funding_output_is_p2wsh',
    isFundingP2wsh,
    `kind=${fundedAddr.kind}, address=${fundedAddr.address}, value=${fundedOut.value} sats`,
  );

  const witness = inp0.witness;
  const witnessScript = witness.length > 0 ? witness[witness.length - 1] : Buffer.alloc(0);
  const computedProgram = sha256(witnessScript);
  const expectedP2wsh = Buffer.concat([Buffer.from([0x00, 0x20]), computedProgram]);
  const hashMatches = witnessScript.length > 0 && fundedOut.scriptPubKey.equals(expectedP2wsh);
  addCheck(
    'witness_script_matches_p2wsh',
    hashMatches,
    `SHA256(witnessScript)=${computedProgram.toString('hex')}`,
  );

  const relay = checkP2wshRelayPolicy(witness);
  addCheck(
    'p2wsh_relay_policy',
    relay.ok,
    relay.ok
      ? `script=${relay.scriptBytes} B, stackItems=${relay.stackItemCount}, ops=${relay.nonPushOps}/201`
      : relay.violations.join('; '),
  );

  let pqsb = { isPqsbSegwit: false, variant: 'malformed', expectedWitnessItems: null };
  try {
    pqsb = inspectPqsbWitnessScript(witnessScript);
  } catch (err) {
    pqsb = { isPqsbSegwit: false, variant: `malformed (${err.message})`, expectedWitnessItems: null };
  }
  addCheck(
    'pqsb_segwit_structure',
    pqsb.isPqsbSegwit,
    `variant=${pqsb.variant}, commitments=${pqsb.commitments ?? 0}, positions=${pqsb.positions ?? 0}, pins=${pqsb.pins ?? 0}, ops=${pqsb.nonPushOps ?? 0}`,
  );

  const witnessCountMatches =
    pqsb.expectedWitnessItems !== null && witness.length === pqsb.expectedWitnessItems;
  addCheck(
    'pqsb_witness_stack_count',
    witnessCountMatches,
    `witnessItems=${witness.length} vs expected=${pqsb.expectedWitnessItems}`,
  );

  // Check BIP-68 no-relative-timelock bit (0x80000000) & final (past) nLockTime
  const noRelativeTimelock = (inp0.sequence & 0x80000000) !== 0;
  const locktimeFinal =
    spend.locktime === 0 ||
    (spend.locktime >= LOCKTIME_THRESHOLD && spend.locktime < nowUnixSec);
  addCheck(
    'sequence_and_locktime_final',
    noRelativeTimelock && locktimeFinal,
    `sequence=0x${inp0.sequence.toString(16)} (noBip68=${noRelativeTimelock}), locktime=${spend.locktime} (final=${locktimeFinal})`,
  );

  // Economics & FIFO Ordinal preservation
  const totalOut = spend.outputs.reduce((acc, o) => acc + o.value, 0);
  const feeSats = fundedOut.value - totalOut;
  const feeRateSatVb = Number((feeSats / spend.vsize).toFixed(2));
  const out0 = spend.outputs[0];
  const exitAddr = out0
    ? scriptPubKeyToAddress(out0.scriptPubKey, normalizedNet)
    : { kind: 'none', address: null };
  const notBurned = Boolean(out0) && exitAddr.kind !== 'op_return' && out0.scriptPubKey.length > 0;

  addCheck(
    'single_input_fifo_layout',
    spend.inputs.length === 1 && spend.outputs.length >= 1 && notBurned,
    `inputs=${spend.inputs.length}, outputs=${spend.outputs.length}, out0=${out0?.value ?? 0} sats -> ${exitAddr.address || exitAddr.kind} (${exitAddr.kind})`,
  );

  const minPostage =
    exitAddr.kind === 'p2wsh' ? HARD_MIN_BUFFER_SATS : dustFloorForKind(exitAddr.kind);
  addCheck(
    'ordinal_postage_preserved',
    Boolean(out0) && notBurned && out0.value >= minPostage,
    `out0=${out0?.value ?? 0} sats (required>=${minPostage} for ${exitAddr.kind}), fee=${feeSats} sats (${feeRateSatVb} sat/vB over ${spend.vsize} vB)`,
  );

  addCheck(
    'fee_above_relay_floor',
    feeSats >= spend.vsize,
    `fee=${feeSats} sats vs vsize=${spend.vsize} vB (${feeRateSatVb} sat/vB)`,
  );

  // Optional satpoint hop verification (from ord / ordinals.com)
  if (expectedInscriptionSatpointBefore) {
    const beforeSp = parseSatpoint(expectedInscriptionSatpointBefore);
    const beforeOk =
      beforeSp.txid === funding.txid && beforeSp.vout === inp0.vout && beforeSp.offset === 0;
    addCheck(
      'satpoint_in_bunker_offset_zero',
      beforeOk,
      `before=${expectedInscriptionSatpointBefore} vs expected=${funding.txid}:${inp0.vout}:0`,
    );
  }
  if (expectedInscriptionSatpointAfter) {
    const afterSp = parseSatpoint(expectedInscriptionSatpointAfter);
    const afterOk = afterSp.txid === spend.txid && afterSp.vout === 0 && afterSp.offset === 0;
    addCheck(
      'satpoint_after_exit_offset_zero',
      afterOk,
      `after=${expectedInscriptionSatpointAfter} vs expected=${spend.txid}:0:0`,
    );
  }

  const allPassed = checks.every((c) => c.passed);

  return {
    ok: allPassed,
    checks,
    fundingTxid: funding.txid,
    fundingVout: inp0.vout,
    fundingAmountSats: fundedOut.value,
    bunkerAddress: fundedAddr.address,
    spendTxid: spend.txid,
    spendVsize: spend.vsize,
    spendWeight: spend.weight,
    feeSats,
    feeRateSatVb,
    exitAddress: exitAddr.address,
    exitKind: exitAddr.kind,
    exitAction: exitAddr.kind === 'p2wsh' ? 'bunker-rotation' : 'unbunker-to-wallet',
    exitOutputSats: out0?.value ?? 0,
    pqsb,
    links: {
      espressoQuantumExplorer: ESPRESSO_QUANTUM_EXPLORER,
      mempoolFunding:
        normalizedNet === 'main' ? `https://mempool.space/tx/${funding.txid}` : null,
      mempoolSpend:
        normalizedNet === 'main' ? `https://mempool.space/tx/${spend.txid}` : null,
    },
  };
}
