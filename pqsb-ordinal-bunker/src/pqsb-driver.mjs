/**
 * Clean subprocess adapter for user-installed EspressoSystems/PQSB.
 *
 * IMPORTANT LICENSE & SECURITY BOUNDARY:
 *  - Zero Espresso Systems code is vendored or copied into this MIT repository.
 *  - Users clone `https://github.com/EspressoSystems/PQSB` themselves at the
 *    pinned commit (`944bc93` or newer) and point `--pqsb-dir` / `PQSB_DIR` to it.
 *  - NEVER run the PQSB solver in a cloud notebook (Colab/hosted GPU): solver
 *    job files contain your one-time secret scalars. Local GPU/CPU only.
 *  - Plaintext temporary `LOCK.json` files are always shredded (random + zero
 *    overwrite) before removal, including on SIGINT/SIGTERM interruption.
 *
 * MIT License — Vibe Coders: Genesis (@OrdVibeHQ)
 */
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { normalizeNetwork, p2wshAddressFromWitnessScript } from './btc-tx.mjs';
import { shredPlaintextFile } from './vault.mjs';

export const PINNED_UPSTREAM_REPO = 'https://github.com/EspressoSystems/PQSB.git';
export const PINNED_UPSTREAM_COMMIT = '944bc93';

const CLOUD_GPU_ENV_MARKERS = [
  'COLAB_RELEASE_TAG',
  'COLAB_GPU',
  'KAGGLE_KERNEL_RUN_TYPE',
  'RUNPOD_POD_ID',
  'VAST_CONTAINERLABEL',
  'PAPERSPACE_NOTEBOOK_REPO_ID',
  'SAGEMAKER_INTERNAL_IMAGE_URI',
  'MODAL_TASK_ID',
  'LIGHTNING_CLOUD_URL',
];

export function assertLocalEnvironment(env = process.env) {
  for (const key of CLOUD_GPU_ENV_MARKERS) {
    if (env[key]) {
      throw new Error(
        `REFUSED (CLOUD SECRET LEAK GUARD): Detected cloud environment variable ${key}. PQSB solver job files contain secret scalars — run ONLY on your local GPU/CPU.`,
      );
    }
  }
}

export function resolvePqsbAppDir(pqsbDir) {
  const raw = pqsbDir || process.env.PQSB_DIR;
  if (!raw) {
    throw new Error(
      'Missing --pqsb-dir (or PQSB_DIR env var). Clone https://github.com/EspressoSystems/PQSB locally first.',
    );
  }
  const direct = path.resolve(raw);
  const nested = path.join(direct, 'pqai-btc-everything', 'implementation-app');
  if (fs.existsSync(path.join(direct, 'qsb2', 'cli.py'))) return direct;
  if (fs.existsSync(path.join(nested, 'qsb2', 'cli.py'))) return nested;
  throw new Error(
    `Could not locate qsb2/cli.py under ${direct}. Expected EspressoSystems/PQSB clone.`,
  );
}

export function detectPythonBinary(explicitPython) {
  if (explicitPython) return explicitPython;
  const candidates =
    process.platform === 'win32'
      ? ['python', 'py', 'python3']
      : ['python3', 'python'];
  for (const bin of candidates) {
    const r = spawnSync(bin, ['--version'], { encoding: 'utf8' });
    if (r.status === 0 && /Python 3\.(1[2-9]|[2-9]\d)/.test(`${r.stdout}${r.stderr}`)) {
      return bin;
    }
  }
  throw new Error('Python 3.12+ is required to invoke EspressoSystems/PQSB.');
}

export function detectSolverBinary(appDir, explicitSolver, platform = process.platform) {
  if (explicitSolver) {
    if (!fs.existsSync(explicitSolver)) {
      throw new Error(`Explicit solver not found: ${explicitSolver}`);
    }
    return path.resolve(explicitSolver);
  }
  const solverDir = path.join(appDir, 'solver');
  const candidates =
    platform === 'win32'
      ? ['search.exe', 'search_shani_cpu.exe', 'search_cpu.exe']
      : platform === 'darwin'
        ? ['search_metal', 'search', 'search_armsha_cpu', 'search_shani_cpu', 'search_cpu']
        : ['search', 'search_armsha_cpu', 'search_shani_cpu', 'search_cpu'];
  for (const name of candidates) {
    const full = path.join(solverDir, name);
    if (fs.existsSync(full)) return full;
  }
  return null;
}

/**
 * Invoke `python -m qsb2 p2wsh new <tmpFile> --level <L> --network <N>`
 * and derive + cross-check the P2WSH address directly from `lockJson.script`.
 */
export function runUpstreamNewLock({ pqsbDir, level = 88, network = 'main', pythonBin }) {
  assertLocalEnvironment();
  const normalizedNet = normalizeNetwork(network);
  const appDir = resolvePqsbAppDir(pqsbDir);
  const py = detectPythonBinary(pythonBin);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqsb-new-'));
  const lockFile = path.join(tmpDir, 'LOCK.json');

  try {
    const res = spawnSync(
      py,
      ['-m', 'qsb2', 'p2wsh', 'new', lockFile, '--level', String(level), '--network', normalizedNet],
      { cwd: appDir, encoding: 'utf8' },
    );
    if (res.status !== 0) {
      throw new Error(`qsb2 p2wsh new failed: ${res.stderr || res.stdout}`);
    }
    const lockJson = JSON.parse(fs.readFileSync(lockFile, 'utf8'));
    const derivedAddress = p2wshAddressFromWitnessScript(lockJson.script, normalizedNet);
    const addrMatch = /fund once:\s*(\S+)/i.exec(res.stdout);
    if (addrMatch && addrMatch[1].trim().toLowerCase() !== derivedAddress.toLowerCase()) {
      throw new Error(
        `Address mismatch between upstream stdout (${addrMatch[1].trim()}) and SHA-256(lockJson.script) (${derivedAddress}).`,
      );
    }
    return {
      lockJson,
      lockAddress: derivedAddress,
      stdout: res.stdout.trim(),
    };
  } finally {
    try {
      shredPlaintextFile(lockFile);
    } catch {
      // ignore if never created
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Async subprocess runner for `python -m qsb2 p2wsh spend ...` with signal
 * cleanup so Ctrl+C / SIGTERM kills the solver and shreds temporary `LOCK.json`.
 */
export async function runUpstreamSpend({
  pqsbDir,
  lockJson,
  outpoint,
  amountSats,
  toAddress,
  feeSats,
  fundingHex = null,
  pythonBin,
  solverBin,
  streamProgress = true,
}) {
  assertLocalEnvironment();
  const appDir = resolvePqsbAppDir(pqsbDir);
  const py = detectPythonBinary(pythonBin);
  const solverPath = detectSolverBinary(appDir, solverBin);
  if (!solverPath) {
    throw new Error(
      `No compiled PQSB solver found in ${path.join(appDir, 'solver')}. Build search / search.exe first.`,
    );
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqsb-spend-'));
  const lockFile = path.join(tmpDir, 'LOCK.json');
  const spendFile = path.join(tmpDir, 'LOCK.spend.hex');
  const fundingFile = path.join(tmpDir, 'funding.hex');

  const cleanup = () => {
    for (const f of [lockFile, `${lockFile}.tmp`]) {
      try {
        shredPlaintextFile(f);
      } catch {
        // ignore missing temp files
      }
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  };

  try {
    fs.writeFileSync(lockFile, JSON.stringify(lockJson, null, 1), { mode: 0o600 });
    const args = [
      '-m',
      'qsb2',
      'p2wsh',
      'spend',
      lockFile,
      '--outpoint',
      outpoint,
      '--amount',
      String(amountSats),
      '--to',
      toAddress,
      '--fee',
      String(feeSats),
      '--solver',
      solverPath,
    ];
    if (fundingHex) {
      fs.writeFileSync(fundingFile, `${fundingHex.trim()}\n`, { mode: 0o600 });
      args.push('--funding', fundingFile);
    }

    const { status, stdout, stderr } = await new Promise((resolve, reject) => {
      const child = spawn(py, args, { cwd: appDir, stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '';
      let err = '';
      const onSignal = (sig) => {
        try {
          child.kill('SIGTERM');
        } catch {
          // ignore
        }
        cleanup();
        reject(new Error(`Aborted by ${sig}; temporary LOCK.json shredded.`));
      };
      process.once('SIGINT', onSignal);
      process.once('SIGTERM', onSignal);

      child.stdout.on('data', (chunk) => {
        const text = chunk.toString('utf8');
        out += text;
        if (streamProgress) process.stderr.write(text);
      });
      child.stderr.on('data', (chunk) => {
        const text = chunk.toString('utf8');
        err += text;
        if (streamProgress) process.stderr.write(text);
      });
      child.on('error', (spawnErr) => {
        process.off('SIGINT', onSignal);
        process.off('SIGTERM', onSignal);
        reject(spawnErr);
      });
      child.on('close', (code) => {
        process.off('SIGINT', onSignal);
        process.off('SIGTERM', onSignal);
        resolve({ status: code, stdout: out, stderr: err });
      });
    });

    if (status !== 0) {
      throw new Error(`qsb2 p2wsh spend failed (exit ${status}):\n${stderr || stdout}`);
    }
    const spendHex = fs.readFileSync(spendFile, 'utf8').trim();
    const updatedLock = JSON.parse(fs.readFileSync(lockFile, 'utf8'));
    return {
      spendHex,
      txid: updatedLock.spent_by,
      stdout: stdout.trim(),
    };
  } finally {
    cleanup();
  }
}

/**
 * Generate safe Ordinals lock-in instructions (`ord` CLI + Sparrow Coin Control)
 * so the inscription sits at offset 0 of Output 0 with the exact sat buffer.
 */
export function buildLockRecipes({
  inscriptionId,
  lockAddress,
  bufferSats,
  feeRateSatVb = 5,
  sourceOutpoint = null,
}) {
  return {
    ordCliCommand: `ord wallet send --fee-rate ${feeRateSatVb} --postage "${bufferSats} sat" ${lockAddress} ${inscriptionId}`,
    ordCliNote:
      'If your inscription UTXO currently holds less than --postage (e.g., 546 sats), ensure your ord wallet has a cardinal fee UTXO to top up postage, or use Sparrow Coin Control below.',
    sparrowCoinControlSteps: [
      `1. Open Sparrow Wallet -> UTXOs tab -> select ONLY the Ordinal UTXO (${sourceOutpoint || '<txid:vout>'}) plus a separate fee UTXO.`,
      `2. Click "Send Selected". Verify Input 0 is the Ordinal UTXO (offset 0) so Bitcoin FIFO routes the inscribed satoshi to Output 0.`,
      `3. Set Output 0 Pay To = ${lockAddress} (PQSB P2WSH) with Amount = ${bufferSats} sats.`,
      `4. Route remaining change from the fee UTXO to Output 1 (your own Taproot address).`,
      `5. Verify BEFORE signing: Output 0 is ${lockAddress}, Output 0 value is ${bufferSats} sats, and you have backed up your encrypted .bunker.enc vault offline.`,
      `6. NEVER send a second transaction to ${lockAddress}.`,
    ],
    criticalWarnings: [
      'Back up your encrypted .bunker.enc vault in two offline places BEFORE funding.',
      'NEVER fund the same PQSB lock address twice (one-time hash signature).',
      'A bunkered Ordinal cannot be listed on ord.net / Magic Eden / Unisat until un-bunkered back to Taproot (bc1p...).',
    ],
  };
}
