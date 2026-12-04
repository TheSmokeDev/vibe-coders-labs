import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  canonicalJson,
  hasExactPayloadKeys,
  hasValidMerkleSpec,
  hashLeafAsync,
  hexToBytes,
  isValidSha256Hex,
  sha256HexAsync,
  utf8ToBytes,
  verifyPositionedInclusionProofDetailedAsync,
} from './merkle-core.mjs';

const EXPECTED_MANIFEST_VERSION = 2;
const EXPECTED_PROTOCOL = 'vibecoders-pqc-provenance-v2';
const EXPECTED_FIPS_CONTEXT = EXPECTED_PROTOCOL;
const EXPECTED_ALGORITHM = 'NIST-FIPS-204-ML-DSA-65';
const EXPECTED_PARENT_NUMBER = 126739508;
const EXPECTED_PARENT_ID = 'c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0';
const EXPECTED_CREATOR_VAULT = 'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6';

function getEmbeddedManifest() {
  const el = document.getElementById('pqc-manifest-data');
  if (!el) throw new Error('Embedded manifest script element not found');
  return JSON.parse(el.textContent);
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatShortHex(hex, head = 12, tail = 10) {
  if (typeof hex !== 'string' || hex.length <= head + tail + 3) return String(hex || '');
  return `${hex.slice(0, head)}...${hex.slice(-tail)}`;
}

function flipOneHexChar(hex) {
  if (typeof hex !== 'string' || hex.length === 0) return 'f';
  const ch = hex[0].toLowerCase();
  const replacement = ch === 'f' ? 'e' : 'f';
  return replacement + hex.slice(1);
}

async function verifySingleSampleProof(entry, expectedTree, expectedRoot, expectedLeafCount) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
    return { ok: false, error: `Malformed ${expectedTree} sample proof entry` };
  }
  if (!entry.record || typeof entry.record !== 'object' || Array.isArray(entry.record)) {
    return { ok: false, error: `Sample proof for ${expectedTree} is missing record object` };
  }
  if (entry.tree !== expectedTree) {
    return { ok: false, error: `Sample proof tree mismatch: expected "${expectedTree}"` };
  }
  if (entry.leafCount !== expectedLeafCount) {
    return { ok: false, error: `Sample proof leafCount mismatch: expected ${expectedLeafCount}` };
  }
  if (!Number.isInteger(entry.leafIndex) || entry.leafIndex < 0 || entry.leafIndex >= expectedLeafCount) {
    return { ok: false, error: 'Sample proof leafIndex out of bounds' };
  }
  const recordNum = expectedTree === 'genesis' ? entry.record.coderNumber : entry.record.n;
  if (entry.coderNumber !== recordNum) {
    return { ok: false, error: 'Sample proof coderNumber does not match record number' };
  }
  if (entry.root !== expectedRoot) {
    return { ok: false, error: `Sample proof #${entry.coderNumber} root does not match signed ${expectedTree} Merkle root` };
  }
  let recomputedLeaf;
  try {
    recomputedLeaf = await hashLeafAsync(entry.record);
  } catch (err) {
    return { ok: false, error: `Cannot hash sample proof #${entry.coderNumber} record: ${err.message}` };
  }
  if (recomputedLeaf !== entry.leafHash) {
    return { ok: false, error: `Sample proof #${entry.coderNumber} leafHash does not match canonical record` };
  }
  const pathCheck = await verifyPositionedInclusionProofDetailedAsync(
    recomputedLeaf,
    entry.proof,
    expectedRoot,
    entry.leafIndex,
    entry.leafCount
  );
  if (!pathCheck.valid) {
    return { ok: false, error: `Sample proof #${entry.coderNumber} positioned Merkle path failed: ${pathCheck.error}` };
  }
  return { ok: true, error: null };
}

async function verifyManifestInBrowser(manifest, expectedPkFingerprint) {
  const t0 = performance.now();
  const details = {
    valid: false,
    reason: '',
    elapsedMs: 0,
    publicKeyBytes: 0,
    signatureBytes: 0,
    publicKeyFingerprint: null,
    payloadSha256: null,
    canonicalPayload: null,
    sigVerified: false,
    expectedCountsOk: false,
  };

  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest) || !manifest.payload || typeof manifest.payload !== 'object' || Array.isArray(manifest.payload)) {
    details.reason = 'Manifest JSON must be an object with a top-level "payload" object.';
    details.elapsedMs = performance.now() - t0;
    return details;
  }

  let pkBytes;
  let sigBytes;
  try {
    pkBytes = hexToBytes(manifest.publicKeyHex);
    sigBytes = hexToBytes(manifest.signatureHex);
  } catch (err) {
    details.reason = `Malformed strict lowercase hex in publicKeyHex or signatureHex: ${err.message}`;
    details.elapsedMs = performance.now() - t0;
    return details;
  }

  details.publicKeyBytes = pkBytes.length;
  details.signatureBytes = sigBytes.length;

  if (pkBytes.length !== ml_dsa65.lengths.publicKey) {
    details.reason = `Invalid ML-DSA-65 public key length: expected ${ml_dsa65.lengths.publicKey} bytes, got ${pkBytes.length} bytes.`;
    details.elapsedMs = performance.now() - t0;
    return details;
  }

  if (sigBytes.length !== ml_dsa65.lengths.signature) {
    details.reason = `Invalid ML-DSA-65 signature length: expected ${ml_dsa65.lengths.signature} bytes, got ${sigBytes.length} bytes.`;
    details.elapsedMs = performance.now() - t0;
    return details;
  }

  const pkFingerprint = await sha256HexAsync(pkBytes);
  details.publicKeyFingerprint = pkFingerprint;

  let canonicalPayload;
  try {
    canonicalPayload = canonicalJson(manifest.payload);
  } catch (err) {
    details.reason = `Cannot canonicalize manifest.payload: ${err.message}`;
    details.elapsedMs = performance.now() - t0;
    return details;
  }

  const payloadBytes = utf8ToBytes(canonicalPayload);
  details.canonicalPayload = canonicalPayload;
  details.payloadSha256 = await sha256HexAsync(payloadBytes);

  if (manifest.fipsContext !== EXPECTED_FIPS_CONTEXT) {
    details.reason = `Manifest fipsContext must equal "${EXPECTED_FIPS_CONTEXT}".`;
    details.elapsedMs = performance.now() - t0;
    return details;
  }

  let sigOk = false;
  try {
    sigOk = ml_dsa65.verify(sigBytes, payloadBytes, pkBytes, {
      context: utf8ToBytes(EXPECTED_FIPS_CONTEXT),
    });
  } catch (err) {
    details.reason = `ML-DSA-65 verifier threw an error: ${err.message}`;
    details.elapsedMs = performance.now() - t0;
    return details;
  }

  details.sigVerified = sigOk;
  details.elapsedMs = performance.now() - t0;

  if (!sigOk) {
    details.reason = 'Cryptographic ML-DSA-65 verification returned FALSE. Payload, public key, or signature was modified.';
    return details;
  }

  if (expectedPkFingerprint && pkFingerprint !== expectedPkFingerprint) {
    details.reason = 'KEY SUBSTITUTION DETECTED: Public key does not match the embedded creator key fingerprint.';
    return details;
  }

  if (
    manifest.manifestVersion !== EXPECTED_MANIFEST_VERSION ||
    manifest.algorithm !== EXPECTED_ALGORITHM ||
    manifest.fipsStandard !== 'FIPS 204' ||
    manifest.nistSecurityCategory !== 3
  ) {
    details.reason = 'Manifest envelope metadata (version, algorithm, or FIPS 204 category) was modified or missing.';
    return details;
  }

  if (!hasValidMerkleSpec(manifest.merkleSpec)) {
    details.reason = 'Manifest merkleSpec metadata was modified or missing.';
    return details;
  }

  if (manifest.publicKeyBytes !== ml_dsa65.lengths.publicKey || manifest.signatureBytes !== ml_dsa65.lengths.signature) {
    details.reason = 'Manifest declared publicKeyBytes or signatureBytes does not match NIST FIPS 204 ML-DSA-65 lengths.';
    return details;
  }

  if (!isValidSha256Hex(manifest.publicKeyFingerprint) || manifest.publicKeyFingerprint !== pkFingerprint) {
    details.reason = 'Embedded publicKeyFingerprint is missing or does not match SHA-256(publicKey).';
    return details;
  }

  if (!isValidSha256Hex(manifest.payloadSha256) || manifest.payloadSha256 !== details.payloadSha256) {
    details.reason = 'Embedded payloadSha256 is missing or does not match SHA-256 of canonical manifest.payload.';
    return details;
  }

  const p = manifest.payload;
  if (!hasExactPayloadKeys(p)) {
    details.reason = 'Manifest payload contains unexpected or missing keys.';
    return details;
  }

  if (
    p.protocol !== EXPECTED_PROTOCOL ||
    p.algorithm !== EXPECTED_ALGORITHM ||
    p.parentInscriptionNumber !== EXPECTED_PARENT_NUMBER ||
    p.parentInscriptionId !== EXPECTED_PARENT_ID ||
    p.creatorVault !== EXPECTED_CREATOR_VAULT ||
    p.genesisCount !== 150 ||
    p.archiveCount !== 3000 ||
    typeof p.createdAt !== 'string' ||
    Number.isNaN(Date.parse(p.createdAt)) ||
    !isValidSha256Hex(p.genesisMerkleRoot) ||
    !isValidSha256Hex(p.archive3kMerkleRoot)
  ) {
    details.reason = 'Payload metadata does not match Vibe Coders Parent #126739508 provenance bindings.';
    return details;
  }

  // Verify embedded sampleProofs integrity with strict positional leafIndex/leafCount binding
  const gProofs = manifest.sampleProofs?.genesis;
  const aProofs = manifest.sampleProofs?.archive3k;
  if (!Array.isArray(gProofs) || gProofs.length === 0 || !Array.isArray(aProofs) || aProofs.length === 0) {
    details.reason = 'Manifest sampleProofs.genesis or sampleProofs.archive3k is missing or empty.';
    return details;
  }
  for (const entry of gProofs) {
    const check = await verifySingleSampleProof(entry, 'genesis', p.genesisMerkleRoot, p.genesisCount);
    if (!check.ok) {
      details.reason = `ML-DSA-65 payload signature matched, but embedded proof failed: ${check.error}`;
      return details;
    }
  }
  for (const entry of aProofs) {
    const check = await verifySingleSampleProof(entry, 'archive3k', p.archive3kMerkleRoot, p.archiveCount);
    if (!check.ok) {
      details.reason = `ML-DSA-65 payload signature matched, but embedded proof failed: ${check.error}`;
      return details;
    }
  }

  details.valid = true;
  details.expectedCountsOk = true;
  details.reason =
    'Canonical UTF-8 payload verified against 1,952-byte ML-DSA-65 public key with 3,309-byte FIPS 204 signature (domain context bound), plus all positioned Merkle proofs.';
  return details;
}

function collectSampleProofs(manifest) {
  const list = [];
  if (Array.isArray(manifest?.sampleProofs?.genesis)) {
    for (const item of manifest.sampleProofs.genesis) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        list.push({ ...item, _sourceTree: 'genesis' });
      }
    }
  }
  if (Array.isArray(manifest?.sampleProofs?.archive3k)) {
    for (const item of manifest.sampleProofs.archive3k) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        list.push({ ...item, _sourceTree: 'archive3k' });
      }
    }
  }
  return list;
}

function initApp() {
  const originalManifest = getEmbeddedManifest();
  const originalJsonText = JSON.stringify(originalManifest, null, 2);

  let activeManifest = structuredClone(originalManifest);
  let selectedProofKey = 'genesis:20';
  let tamperedLeafOverride = false;

  const statusCard = document.getElementById('status-card');
  const statusBadge = document.getElementById('status-badge');
  const statusHeadline = document.getElementById('status-headline');
  const statusDetail = document.getElementById('status-detail');
  const statusMeta = document.getElementById('status-meta');

  const pkFpEl = document.getElementById('metric-pk-fp');
  const pkLenEl = document.getElementById('metric-pk-len');
  const sigLenEl = document.getElementById('metric-sig-len');
  const genesisRootEl = document.getElementById('metric-genesis-root');
  const archiveRootEl = document.getElementById('metric-archive-root');
  const genesisCountEl = document.getElementById('metric-genesis-count');
  const archiveCountEl = document.getElementById('metric-archive-count');
  const parentInfoEl = document.getElementById('metric-parent-info');
  const vaultInfoEl = document.getElementById('metric-vault-info');

  const editorEl = document.getElementById('manifest-editor');
  const editorNoticeEl = document.getElementById('editor-notice');
  const btnTamper = document.getElementById('btn-tamper');
  const btnReverify = document.getElementById('btn-reverify');
  const btnRestore = document.getElementById('btn-restore');
  const btnCopy = document.getElementById('btn-copy');

  const proofButtonsEl = document.getElementById('proof-buttons');
  const proofOutputEl = document.getElementById('proof-output');
  const btnTamperLeaf = document.getElementById('btn-tamper-leaf');

  editorEl.value = originalJsonText;

  function renderMetrics(manifest, verifyRes) {
    const p = manifest?.payload || {};
    pkFpEl.textContent = verifyRes.publicKeyFingerprint || manifest?.publicKeyFingerprint || 'unavailable';
    pkLenEl.textContent = `${(verifyRes.publicKeyBytes || manifest?.publicKeyBytes || 0).toLocaleString('en-US')} bytes`;
    sigLenEl.textContent = `${(verifyRes.signatureBytes || manifest?.signatureBytes || 0).toLocaleString('en-US')} bytes`;
    genesisRootEl.textContent = p.genesisMerkleRoot || 'missing';
    archiveRootEl.textContent = p.archive3kMerkleRoot || 'missing';
    genesisCountEl.textContent = `${p.genesisCount ?? '?'} Wave 01 Genesis children (final on L1)`;
    archiveCountEl.textContent = `${p.archiveCount ?? '?'} Archive 3k slots (full traits; 203 Classified)`;
    parentInfoEl.textContent = p.parentInscriptionNumber
      ? `#${p.parentInscriptionNumber} (${formatShortHex(p.parentInscriptionId || '', 14, 10)})`
      : 'missing';
    vaultInfoEl.textContent = p.creatorVault || 'missing';
  }

  function renderStatus(verifyRes) {
    statusCard.classList.remove('state-valid', 'state-invalid', 'state-pending');
    if (verifyRes.valid) {
      statusCard.classList.add('state-valid');
      statusBadge.textContent = 'VERIFIED ON-CLIENT';
      statusHeadline.textContent = 'NIST FIPS 204 ML-DSA-65 SIGNATURE VALID';
      statusDetail.textContent = verifyRes.reason;
    } else {
      statusCard.classList.add('state-invalid');
      statusBadge.textContent = 'CRYPTO CHECK FAILED';
      statusHeadline.textContent = 'SIGNATURE INVALID (TAMPER DETECTED)';
      statusDetail.textContent = verifyRes.reason;
    }
    statusMeta.textContent = `Algorithm: ML-DSA-65 (FIPS 204 / NIST Category 3 / AES-192 equiv) | Context: ${EXPECTED_FIPS_CONTEXT} | Signature: ${verifyRes.signatureBytes.toLocaleString('en-US')} bytes | Public Key: ${verifyRes.publicKeyBytes.toLocaleString('en-US')} bytes | Anchor: Pre-L1 (verify key FP until inscribed under Parent #126739508) | Verified in ${verifyRes.elapsedMs.toFixed(1)} ms`;
  }

  function renderProofButtons() {
    const proofs = collectSampleProofs(activeManifest);
    proofButtonsEl.innerHTML = '';
    for (const item of proofs) {
      const treeKind = item._sourceTree;
      const key = `${treeKind}:${item.coderNumber}`;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'proof-tab' + (key === selectedProofKey ? ' active' : '');
      btn.dataset.proofKey = key;
      const treeTag = treeKind === 'genesis' ? 'GENESIS 150' : 'ARCHIVE 3K';
      btn.innerHTML = `<span class="proof-tab-num">#${escapeHtml(item.coderNumber)}</span><span class="proof-tab-tree">${escapeHtml(treeTag)}</span>`;
      btn.addEventListener('click', () => {
        selectedProofKey = key;
        tamperedLeafOverride = false;
        updateTamperLeafButton();
        renderProofButtons();
        void runSelectedProofInspection();
      });
      proofButtonsEl.appendChild(btn);
    }
  }

  function updateTamperLeafButton() {
    if (!btnTamperLeaf) return;
    btnTamperLeaf.textContent = tamperedLeafOverride ? 'RESTORE LEAF RECORD' : 'TAMPER LEAF RECORD';
    btnTamperLeaf.classList.toggle('btn-active-danger', tamperedLeafOverride);
  }

  async function runSelectedProofInspection() {
    try {
      const proofs = collectSampleProofs(activeManifest);
      if (proofs.length === 0) {
        proofOutputEl.innerHTML = '<div class="proof-status invalid"><div class="proof-status-title">MERKLE INCLUSION PROOF FAILED</div><div class="proof-status-sub">No valid sample Merkle inclusion proofs found in active manifest.</div></div>';
        return;
      }
      let selected = proofs.find((p) => `${p._sourceTree}:${p.coderNumber}` === selectedProofKey);
      if (!selected) {
        selected = proofs[0];
        selectedProofKey = `${selected._sourceTree}:${selected.coderNumber}`;
      }

      if (!selected.record || typeof selected.record !== 'object' || Array.isArray(selected.record)) {
        proofOutputEl.innerHTML = '<div class="proof-status invalid"><div class="proof-status-title">MERKLE INCLUSION PROOF FAILED</div><div class="proof-status-sub">Selected proof entry is missing a valid record object.</div></div>';
        return;
      }

      const treeKind = selected._sourceTree;
      const expectedRoot = treeKind === 'genesis'
        ? activeManifest?.payload?.genesisMerkleRoot
        : activeManifest?.payload?.archive3kMerkleRoot;
      const expectedLeafCount = treeKind === 'genesis'
        ? activeManifest?.payload?.genesisCount
        : activeManifest?.payload?.archiveCount;

      const recordToHash = structuredClone(selected.record);
      if (tamperedLeafOverride) {
        if (recordToHash.traits && typeof recordToHash.traits.head === 'string') {
          recordToHash.traits.head = recordToHash.traits.head + ' [TAMPERED]';
        } else if (typeof recordToHash.hd === 'string') {
          recordToHash.hd = recordToHash.hd + ' [TAMPERED]';
        } else if (typeof recordToHash.t === 'string') {
          recordToHash.t = recordToHash.t + '_tampered';
        } else {
          recordToHash._tampered = true;
        }
      }

      const recomputedLeaf = await hashLeafAsync(recordToHash);
      const leafMatchesEmbedded = recomputedLeaf === selected.leafHash;
      const declaredRootMatches = selected.root === expectedRoot;
      const declaredTreeMatches = selected.tree === treeKind;
      const declaredCountMatches = selected.leafCount === expectedLeafCount;
      const recordNum = treeKind === 'genesis' ? selected.record.coderNumber : selected.record.n;
      const recordNumMatches = selected.coderNumber === recordNum;
      const verification = await verifyPositionedInclusionProofDetailedAsync(
        recomputedLeaf,
        selected.proof,
        expectedRoot || '',
        selected.leafIndex,
        expectedLeafCount
      );
      const allOk =
        leafMatchesEmbedded &&
        declaredRootMatches &&
        declaredTreeMatches &&
        declaredCountMatches &&
        recordNumMatches &&
        verification.valid;

      const targetRootLabel = treeKind === 'genesis' ? 'genesisMerkleRoot (150 Wave 01 Genesis)' : 'archive3kMerkleRoot (3,000 Archive Full Traits)';

      const stepsHtml = verification.steps.map((s) => `
        <div class="hop-row">
          <span class="hop-level">HOP ${s.level + 1}</span>
          <span class="hop-pos ${escapeHtml(s.position)}">${escapeHtml(s.position.toUpperCase())} SIBLING</span>
          <code class="hop-hash">${escapeHtml(s.sibling)}</code>
          <span class="hop-arrow">-></span>
          <code class="hop-out">${escapeHtml(formatShortHex(s.outputHash, 14, 12))}</code>
        </div>
      `).join('');

      const canonicalRecordStr = canonicalJson(recordToHash);
      const failureReasons = [];
      if (!recordNumMatches) failureReasons.push(`coderNumber (${selected.coderNumber}) does not match record (${recordNum})`);
      if (!declaredTreeMatches) failureReasons.push(`proof tree mismatch`);
      if (!declaredCountMatches) failureReasons.push(`declared leafCount (${selected.leafCount}) !== expected (${expectedLeafCount})`);
      if (!declaredRootMatches) failureReasons.push(`declared proof root does not match signed root`);
      if (!leafMatchesEmbedded) failureReasons.push(`recomputed leaf hash mismatch`);
      if (verification.error) failureReasons.push(verification.error);
      const errorNote = !allOk && failureReasons.length > 0 ? ` | Error: ${escapeHtml(failureReasons.join('; '))}` : '';

      proofOutputEl.innerHTML = `
        <div class="proof-status ${allOk ? 'valid' : 'invalid'}">
          <div class="proof-status-title">${allOk ? 'POSITIONED MERKLE INCLUSION PROOF VALID' : 'MERKLE INCLUSION PROOF FAILED'}</div>
          <div class="proof-status-sub">
            ${escapeHtml(selected.label || `Vibe Coder #${selected.coderNumber}`)} |
            Leaf index ${escapeHtml(selected.leafIndex)} of ${escapeHtml(selected.leafCount)} |
            Target: ${escapeHtml(targetRootLabel)}${errorNote}
          </div>
        </div>

        <div class="proof-grid">
          <div class="proof-kv">
            <div class="kv-label">CANONICAL LEAF RECORD (PREFIXED WITH 0x00 BEFORE SHA-256)</div>
            <pre class="mono-box">${escapeHtml(canonicalRecordStr)}</pre>
          </div>
          <div class="proof-kv">
            <div class="kv-label">RECOMPUTED LEAF SHA-256 ${leafMatchesEmbedded ? '(MATCHES COMMITTED LEAF)' : '(MISMATCH - LEAF RECORD ALTERED)'}</div>
            <code class="hash-line ${leafMatchesEmbedded ? 'ok' : 'bad'}">${escapeHtml(recomputedLeaf)}</code>
          </div>
          <div class="proof-kv">
            <div class="kv-label">POSITIONED MERKLE PATH (${verification.steps.length} SHA-256 INTERNAL HOPS, PREFIX 0x01)</div>
            <div class="hops-list">${stepsHtml}</div>
          </div>
          <div class="proof-kv two-col">
            <div>
              <div class="kv-label">COMPUTED ROOT FROM PATH</div>
              <code class="hash-line ${verification.valid ? 'ok' : 'bad'}">${escapeHtml(verification.computedRoot || 'invalid')}</code>
            </div>
            <div>
              <div class="kv-label">ACTIVE MANIFEST ${treeKind === 'genesis' ? 'GENESIS' : 'ARCHIVE 3K'} ROOT</div>
              <code class="hash-line ${declaredRootMatches ? '' : 'bad'}">${escapeHtml(expectedRoot || 'missing')}</code>
            </div>
          </div>
        </div>
      `;
    } catch (err) {
      proofOutputEl.innerHTML = `<div class="proof-status invalid"><div class="proof-status-title">MERKLE INCLUSION PROOF FAILED</div><div class="proof-status-sub">Error inspecting proof: ${escapeHtml(err.message)}</div></div>`;
    }
  }

  async function verifyFromEditor() {
    let parsed;
    try {
      parsed = JSON.parse(editorEl.value);
    } catch (err) {
      const failRes = {
        valid: false,
        reason: `Manifest JSON syntax error: ${err.message}`,
        elapsedMs: 0,
        publicKeyBytes: 0,
        signatureBytes: 0,
        publicKeyFingerprint: null,
        payloadSha256: null,
        canonicalPayload: null,
        sigVerified: false,
      };
      renderStatus(failRes);
      editorEl.classList.add('editor-dirty');
      editorNoticeEl.className = 'editor-notice danger';
      editorNoticeEl.textContent = `JSON parse error: ${err.message}`;
      return;
    }

    activeManifest = parsed;
    const verifyRes = await verifyManifestInBrowser(parsed, originalManifest.publicKeyFingerprint);
    renderMetrics(parsed, verifyRes);
    renderStatus(verifyRes);
    renderProofButtons();
    await runSelectedProofInspection();

    if (verifyRes.valid) {
      editorEl.classList.remove('editor-dirty');
      editorNoticeEl.className = 'editor-notice ok';
      editorNoticeEl.textContent = `Live ML-DSA-65 verification passed (${verifyRes.elapsedMs.toFixed(1)} ms). Edit any byte or click TAMPER TEST to challenge the signature.`;
    } else {
      editorEl.classList.add('editor-dirty');
      editorNoticeEl.className = 'editor-notice danger';
      editorNoticeEl.textContent = `Tamper detected by ML-DSA-65 (${verifyRes.elapsedMs.toFixed(1)} ms). Click RESTORE ORIGINAL to reset the signed manifest.`;
    }
  }

  btnTamper.addEventListener('click', () => {
    let current;
    try {
      current = JSON.parse(editorEl.value);
    } catch {
      current = structuredClone(originalManifest);
    }
    if (!current || typeof current !== 'object' || !current.payload || typeof current.payload !== 'object') {
      current = structuredClone(originalManifest);
    }
    const beforeRoot = String(current.payload.genesisMerkleRoot || '');
    const afterRoot = flipOneHexChar(beforeRoot);
    current.payload.genesisMerkleRoot = afterRoot;
    editorEl.value = JSON.stringify(current, null, 2);
    editorEl.classList.add('editor-dirty');
    editorNoticeEl.className = 'editor-notice warn';
    editorNoticeEl.textContent = `TAMPER APPLIED: Flipped 1 hex char in payload.genesisMerkleRoot ('${beforeRoot[0] || ''}' -> '${afterRoot[0]}'). Click RE-VERIFY now to watch ML-DSA-65 reject it.`;
    btnReverify.classList.add('pulse-cta');
    btnReverify.focus();
  });

  btnReverify.addEventListener('click', async () => {
    btnReverify.classList.remove('pulse-cta');
    await verifyFromEditor();
  });

  btnRestore.addEventListener('click', async () => {
    btnReverify.classList.remove('pulse-cta');
    tamperedLeafOverride = false;
    updateTamperLeafButton();
    editorEl.value = originalJsonText;
    await verifyFromEditor();
  });

  btnCopy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(editorEl.value);
      const prev = btnCopy.textContent;
      btnCopy.textContent = 'COPIED';
      setTimeout(() => {
        btnCopy.textContent = prev;
      }, 1400);
    } catch {
      editorEl.select();
    }
  });

  btnTamperLeaf.addEventListener('click', () => {
    tamperedLeafOverride = !tamperedLeafOverride;
    updateTamperLeafButton();
    void runSelectedProofInspection();
  });

  // Run live verification immediately on page load
  void verifyFromEditor();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initApp);
} else {
  initApp();
}
