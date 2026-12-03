import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';
import { DEFAULT_PATHS, KIT_ROOT } from './sign.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export const DEFAULT_HTML_OUTPUT = resolve(KIT_ROOT, 'output', 'pqc-verifier.html');

function safeInlineJson(obj) {
  return JSON.stringify(obj)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function escapeScriptBody(jsCode) {
  return jsCode.replace(/<\/script/gi, '<\\/script');
}

export async function buildWebVerifier(options = {}) {
  const manifestPath = options.manifestPath || DEFAULT_PATHS.manifestPath;
  const htmlOutputPath = options.htmlOutputPath || DEFAULT_HTML_OUTPUT;
  const entryPath = resolve(__dirname, 'web-verifier-client.mjs');

  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));

  const buildResult = await esbuild.build({
    entryPoints: [entryPath],
    bundle: true,
    minify: true,
    format: 'iife',
    platform: 'browser',
    target: ['es2022'],
    write: false,
    legalComments: 'none',
  });

  if (!buildResult.outputFiles || buildResult.outputFiles.length === 0) {
    throw new Error('esbuild produced no output bundle');
  }

  const bundleJs = escapeScriptBody(buildResult.outputFiles[0].text);
  const embeddedManifestJson = safeInlineJson(manifest);

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';" />
  <title>Vibe Coders | NIST FIPS 204 ML-DSA-65 Post-Quantum Provenance Verifier</title>
  <style>
    :root {
      --bg: #090909;
      --surface: #111113;
      --surface-2: #18181b;
      --border: #27272a;
      --border-strong: #3f3f46;
      --ink: #f4f1ea;
      --muted: #a1a1aa;
      --dim: #71717a;
      --btc: #f7931a;
      --ok: #22c55e;
      --ok-bg: rgba(34, 197, 94, 0.11);
      --ok-border: rgba(34, 197, 94, 0.45);
      --bad: #f43f5e;
      --bad-bg: rgba(244, 63, 94, 0.12);
      --bad-border: rgba(244, 63, 94, 0.55);
      --warn: #f59e0b;
      --warn-bg: rgba(245, 158, 11, 0.12);
      --warn-border: rgba(245, 158, 11, 0.5);
      --mono: ui-monospace, "Cascadia Code", "JetBrains Mono", Consolas, Menlo, monospace;
      --sans: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }

    * { box-sizing: border-box; }

    html, body {
      margin: 0;
      padding: 0;
      background-color: var(--bg);
      color: var(--ink);
      font-family: var(--sans);
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }

    body::after {
      content: "";
      pointer-events: none;
      position: fixed;
      inset: 0;
      z-index: 999;
      opacity: 0.045;
      background-image: repeating-linear-gradient(
        0deg,
        rgba(255, 255, 255, 0.12) 0px,
        rgba(255, 255, 255, 0.12) 1px,
        transparent 1px,
        transparent 3px
      );
    }

    .shell {
      max-width: 1120px;
      margin: 0 auto;
      padding: 28px 20px 64px;
    }

    .topbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 18px;
      margin-bottom: 24px;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
    }

    .brand-tag {
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.14em;
      text-transform: uppercase;
      background: var(--btc);
      color: #090909;
      padding: 4px 9px;
      border-radius: 2px;
    }

    .brand-title {
      margin: 0;
      font-size: 18px;
      font-weight: 800;
      letter-spacing: 0.04em;
      text-transform: uppercase;
    }

    .topbar-meta {
      font-family: var(--mono);
      font-size: 12px;
      color: var(--muted);
    }

    .hero {
      margin-bottom: 24px;
    }

    .hero h1 {
      margin: 0 0 8px;
      font-size: clamp(26px, 4vw, 40px);
      font-weight: 900;
      letter-spacing: -0.02em;
      text-transform: uppercase;
      line-height: 1.08;
    }

    .hero h1 span {
      color: var(--btc);
    }

    .hero p {
      margin: 0;
      max-width: 780px;
      color: var(--muted);
      font-size: 14px;
    }

    .status-card {
      border: 2px solid var(--border-strong);
      background: var(--surface);
      padding: 20px 22px;
      margin-bottom: 24px;
      transition: border-color 0.2s ease, background-color 0.2s ease;
    }

    .status-card.state-valid {
      border-color: var(--ok-border);
      background: linear-gradient(135deg, var(--ok-bg), var(--surface) 60%);
    }

    .status-card.state-invalid {
      border-color: var(--bad-border);
      background: linear-gradient(135deg, var(--bad-bg), var(--surface) 60%);
    }

    .status-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 12px;
      margin-bottom: 8px;
    }

    .status-badge {
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 800;
      letter-spacing: 0.14em;
      padding: 4px 10px;
      border-radius: 2px;
      text-transform: uppercase;
    }

    .state-valid .status-badge {
      background: var(--ok);
      color: #052e16;
    }

    .state-invalid .status-badge {
      background: var(--bad);
      color: #ffffff;
    }

    .status-headline {
      font-family: var(--mono);
      font-size: clamp(16px, 2.4vw, 22px);
      font-weight: 900;
      letter-spacing: 0.03em;
    }

    .state-valid .status-headline { color: #86efac; }
    .state-invalid .status-headline { color: #fda4af; }

    .status-detail {
      font-size: 14px;
      color: var(--ink);
      margin-bottom: 8px;
    }

    .status-meta {
      font-family: var(--mono);
      font-size: 12px;
      color: var(--muted);
    }

    .metrics-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 14px;
      margin-bottom: 28px;
    }

    @media (max-width: 720px) {
      .metrics-grid {
        grid-template-columns: 1fr;
      }
    }

    .metric-card {
      min-width: 0;
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 15px 16px;
    }

    .metric-label {
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.1em;
      color: var(--dim);
      text-transform: uppercase;
      margin-bottom: 6px;
    }

    .metric-val {
      font-family: var(--mono);
      font-size: 13px;
      color: var(--ink);
      word-break: break-all;
      overflow-wrap: anywhere;
    }

    .metric-sub {
      font-family: var(--mono);
      font-size: 11px;
      color: var(--muted);
      margin-top: 5px;
      word-break: break-all;
      overflow-wrap: anywhere;
    }

    .panel {
      background: var(--surface);
      border: 1px solid var(--border);
      margin-bottom: 24px;
    }

    .panel-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 14px 18px;
      border-bottom: 1px solid var(--border);
      background: var(--surface-2);
    }

    .panel-title {
      margin: 0;
      font-family: var(--mono);
      font-size: 13px;
      font-weight: 800;
      letter-spacing: 0.1em;
      text-transform: uppercase;
    }

    .panel-body {
      padding: 18px;
    }

    .btn-row {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
    }

    button {
      font-family: var(--mono);
      font-size: 12px;
      font-weight: 800;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      padding: 9px 14px;
      border-radius: 2px;
      border: 1px solid var(--border-strong);
      background: var(--surface-2);
      color: var(--ink);
      cursor: pointer;
      transition: background-color 0.15s ease, border-color 0.15s ease, transform 0.1s ease;
    }

    button:hover {
      border-color: var(--ink);
      background: #222226;
    }

    button:active { transform: translateY(1px); }

    .btn-danger {
      border-color: var(--bad-border);
      color: #fda4af;
      background: rgba(244, 63, 94, 0.1);
    }

    .btn-danger:hover {
      border-color: var(--bad);
      background: rgba(244, 63, 94, 0.22);
      color: #ffffff;
    }

    .btn-primary {
      border-color: var(--btc);
      background: var(--btc);
      color: #090909;
    }

    .btn-primary:hover {
      background: #fb923c;
      border-color: #fb923c;
      color: #090909;
    }

    .btn-active-danger {
      border-color: var(--bad);
      background: var(--bad);
      color: #ffffff;
    }

    .pulse-cta {
      box-shadow: 0 0 0 3px rgba(247, 147, 26, 0.45);
    }

    .editor-notice {
      font-family: var(--mono);
      font-size: 12px;
      padding: 10px 12px;
      margin-bottom: 12px;
      border: 1px solid var(--border);
      background: #0d0d0f;
    }

    .editor-notice.ok {
      border-color: var(--ok-border);
      color: #86efac;
      background: var(--ok-bg);
    }

    .editor-notice.warn {
      border-color: var(--warn-border);
      color: #fcd34d;
      background: var(--warn-bg);
    }

    .editor-notice.danger {
      border-color: var(--bad-border);
      color: #fda4af;
      background: var(--bad-bg);
    }

    textarea#manifest-editor {
      width: 100%;
      min-height: 290px;
      background: #070708;
      color: #e4e4e7;
      border: 1px solid var(--border-strong);
      padding: 14px;
      font-family: var(--mono);
      font-size: 12px;
      line-height: 1.45;
      resize: vertical;
    }

    textarea#manifest-editor.editor-dirty {
      border-color: var(--warn);
    }

    .proof-tabs {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 16px;
    }

    .proof-tab {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 8px 12px;
      border: 1px solid var(--border-strong);
      background: #0d0d0f;
      color: var(--ink);
    }

    .proof-tab.active {
      border-color: var(--btc);
      background: rgba(247, 147, 26, 0.14);
      color: #ffffff;
    }

    .proof-tab-num {
      font-weight: 900;
      font-size: 13px;
    }

    .proof-tab-tree {
      font-size: 10px;
      color: var(--muted);
      letter-spacing: 0.08em;
    }

    .proof-tab.active .proof-tab-tree {
      color: var(--btc);
    }

    .proof-status {
      padding: 13px 15px;
      border: 1px solid var(--border);
      margin-bottom: 14px;
    }

    .proof-status.valid {
      border-color: var(--ok-border);
      background: var(--ok-bg);
    }

    .proof-status.invalid {
      border-color: var(--bad-border);
      background: var(--bad-bg);
    }

    .proof-status-title {
      font-family: var(--mono);
      font-size: 13px;
      font-weight: 900;
      letter-spacing: 0.08em;
    }

    .proof-status.valid .proof-status-title { color: #86efac; }
    .proof-status.invalid .proof-status-title { color: #fda4af; }

    .proof-status-sub {
      font-family: var(--mono);
      font-size: 12px;
      color: var(--muted);
      margin-top: 4px;
    }

    .proof-grid {
      display: flex;
      flex-direction: column;
      gap: 14px;
    }

    .proof-kv.two-col {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 14px;
    }

    .kv-label {
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.08em;
      color: var(--dim);
      margin-bottom: 6px;
    }

    .mono-box {
      margin: 0;
      padding: 12px;
      background: #070708;
      border: 1px solid var(--border);
      font-family: var(--mono);
      font-size: 12px;
      color: #d4d4d8;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-all;
    }

    .hash-line {
      display: block;
      padding: 10px 12px;
      background: #070708;
      border: 1px solid var(--border);
      font-family: var(--mono);
      font-size: 12px;
      word-break: break-all;
    }

    .hash-line.ok {
      border-color: var(--ok-border);
      color: #86efac;
    }

    .hash-line.bad {
      border-color: var(--bad-border);
      color: #fda4af;
    }

    .hops-list {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .hop-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      padding: 8px 10px;
      background: #070708;
      border: 1px solid var(--border);
      font-family: var(--mono);
      font-size: 11px;
    }

    .hop-level {
      color: var(--btc);
      font-weight: 800;
      min-width: 52px;
    }

    .hop-pos {
      padding: 2px 6px;
      border-radius: 2px;
      font-size: 10px;
      font-weight: 800;
      min-width: 96px;
      text-align: center;
    }

    .hop-pos.left {
      background: rgba(56, 189, 248, 0.14);
      color: #7dd3fc;
      border: 1px solid rgba(56, 189, 248, 0.35);
    }

    .hop-pos.right {
      background: rgba(167, 139, 250, 0.14);
      color: #c4b5fd;
      border: 1px solid rgba(167, 139, 250, 0.35);
    }

    .hop-hash {
      color: #d4d4d8;
      word-break: break-all;
      flex: 1 1 280px;
    }

    .hop-arrow { color: var(--dim); }

    .hop-out {
      color: #86efac;
      white-space: nowrap;
    }

    .footer {
      border-top: 1px solid var(--border);
      padding-top: 18px;
      font-family: var(--mono);
      font-size: 12px;
      color: var(--dim);
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .footer strong { color: var(--muted); }
  </style>
</head>
<body>
  <div class="shell">
    <header class="topbar">
      <div class="brand">
        <span class="brand-tag">ORDVIBEHQ // PQC KIT</span>
        <h2 class="brand-title">Vibe Coders Provenance</h2>
      </div>
      <div class="topbar-meta">NIST FIPS 204 ML-DSA-65 | 100% CLIENT-SIDE ZERO-DEPENDENCY VERIFIER</div>
    </header>

    <section class="hero">
      <h1>Post-Quantum <span>ML-DSA-65</span> Manifest Verifier</h1>
      <p>
        Real lattice-based cryptographic signature verification running directly in your browser via audited pure-JS
        <code>@noble/post-quantum</code>. Verifies the canonical provenance manifest committing Bitcoin Ordinals
        Parent #126739508, all 150 on-chain Wave 01 Genesis children, and all 3,000 archive slots.
      </p>
    </section>

    <section id="status-card" class="status-card state-pending" aria-live="polite">
      <div class="status-row">
        <span id="status-badge" class="status-badge">VERIFYING</span>
        <div id="status-headline" class="status-headline">Running ML-DSA-65 signature verification...</div>
      </div>
      <div id="status-detail" class="status-detail"></div>
      <div id="status-meta" class="status-meta"></div>
    </section>

    <section class="metrics-grid">
      <div class="metric-card">
        <div class="metric-label">ML-DSA-65 Public Key Fingerprint (SHA-256)</div>
        <div id="metric-pk-fp" class="metric-val">...</div>
        <div class="metric-sub">Public key size: <span id="metric-pk-len">...</span> | Signature: <span id="metric-sig-len">...</span></div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Parent Inscription &amp; Creator Vault</div>
        <div id="metric-parent-info" class="metric-val">...</div>
        <div id="metric-vault-info" class="metric-sub">...</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Genesis Merkle Root (Wave 01)</div>
        <div id="metric-genesis-root" class="metric-val">...</div>
        <div id="metric-genesis-count" class="metric-sub">...</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Archive 3k Merkle Root (Full Catalog)</div>
        <div id="metric-archive-root" class="metric-val">...</div>
        <div id="metric-archive-count" class="metric-sub">...</div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <h3 class="panel-title">Interactive Tamper Test &amp; Manifest Inspector</h3>
        <div class="btn-row">
          <button id="btn-tamper" type="button" class="btn-danger">TAMPER TEST</button>
          <button id="btn-reverify" type="button" class="btn-primary">RE-VERIFY</button>
          <button id="btn-restore" type="button">RESTORE ORIGINAL</button>
          <button id="btn-copy" type="button">COPY JSON</button>
        </div>
      </div>
      <div class="panel-body">
        <div id="editor-notice" class="editor-notice">Initializing verifier...</div>
        <textarea id="manifest-editor" spellcheck="false" aria-label="Signed PQC Provenance Manifest JSON"></textarea>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <h3 class="panel-title">Interactive SHA-256 Merkle Inclusion Proof Inspector</h3>
        <div class="btn-row">
          <button id="btn-tamper-leaf" type="button" class="btn-danger">TAMPER LEAF RECORD</button>
        </div>
      </div>
      <div class="panel-body">
        <div id="proof-buttons" class="proof-tabs"></div>
        <div id="proof-output"></div>
      </div>
    </section>

    <footer class="footer">
      <div>
        <strong>HONEST BITCOIN DISCLOSURE:</strong> This verifier executes real NIST FIPS 204 ML-DSA-65 lattice cryptography
        on a provenance manifest ready to inscribe as a child under Parent #126739508. It does NOT claim that BIP-360 or
        post-quantum signature opcodes are activated on Bitcoin mainnet today.
      </div>
      <div>
        <strong>VERIFICATION SPEC:</strong> Leaf = SHA-256(0x00 || UTF-8(canonicalJson(record))) |
        Node = SHA-256(0x01 || left || right) | Odd nodes promoted | Signature = ML-DSA-65(UTF-8(canonicalJson(payload))).
      </div>
    </footer>
  </div>

  <script id="pqc-manifest-data" type="application/json">${embeddedManifestJson}</script>
  <script>${bundleJs}</script>
</body>
</html>
`;

  mkdirSync(dirname(htmlOutputPath), { recursive: true });
  writeFileSync(htmlOutputPath, html, 'utf8');

  return {
    htmlOutputPath,
    htmlBytes: Buffer.byteLength(html, 'utf8'),
    bundleJsBytes: Buffer.byteLength(bundleJs, 'utf8'),
  };
}

function isDirectRun() {
  if (!process.argv[1]) return false;
  return resolve(process.argv[1]) === __filename;
}

if (isDirectRun()) {
  const res = await buildWebVerifier();
  console.log('=== Vibe Coders PQC Standalone Web Verifier Build ===');
  console.log(`JS bundle size : ${(res.bundleJsBytes / 1024).toFixed(1)} KB`);
  console.log(`HTML file size : ${(res.htmlBytes / 1024).toFixed(1)} KB`);
  console.log(`Written to     : ${res.htmlOutputPath}`);
}
