import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadOrCompileArtifact } from '../lib/compiler.mjs';
import { VibeVaultEvmSandbox, EvmRevertError } from '../lib/evm-sandbox.mjs';
import {
  PARENT_INSCRIPTION_NUMBER,
  PARENT_INSCRIPTION_ID,
  CUSTODY_VAULT_BTC_ADDRESS,
  SAMPLE_CLAIMANT_BTC_ADDRESS,
  DEFAULT_MAX_SUPPLY,
  MIN_TAPROOT_POSTAGE_SATS,
  SUPPORTED_CHAINS,
  SAMPLE_GENESIS_ITEMS,
} from '../lib/sample-genesis.mjs';
import {
  verifyMainnetTaprootAddress,
  normalizeMainnetTaprootAddress,
} from '../relayer/bech32m.mjs';
import { ClaimProcessor } from '../relayer/claim-processor.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const INDEX_HTML_PATH = path.join(__dirname, 'index.html');
const MAX_BODY_BYTES = 64 * 1024;
const DISPATCH_ID_RE = /^[a-zA-Z0-9_-]{4,64}$/;

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
};

function parseArgs(argv) {
  let port = Number(process.env.PORT || 4303);
  let chainId = Number(process.env.CHAIN_ID || 8453);
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--port' && argv[i + 1]) {
      port = Number(argv[i + 1]);
      i += 1;
    } else if (argv[i].startsWith('--port=')) {
      port = Number(argv[i].slice('--port='.length));
    } else if (argv[i] === '--chain-id' && argv[i + 1]) {
      chainId = Number(argv[i + 1]);
      i += 1;
    }
  }
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port: ${port}`);
  }
  return { port, chainId };
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function validateLocalPostRequest(req, port) {
  const allowedOrigins = new Set([`http://127.0.0.1:${port}`, `http://localhost:${port}`]);
  const origin = req.headers.origin;
  if (origin && !allowedOrigins.has(origin)) {
    throw Object.assign(new Error('Cross-origin POST request rejected'), { statusCode: 403 });
  }
  const contentType = String(req.headers['content-type'] || '').toLowerCase();
  if (!contentType.startsWith('application/json')) {
    throw Object.assign(new Error('POST requests must use Content-Type: application/json'), {
      statusCode: 415,
    });
  }
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        // Pause stream cleanly instead of req.destroy() so HTTP 413 flushes over TCP
        req.pause();
        fail(
          Object.assign(new Error('Request body exceeds 64 KB limit'), {
            statusCode: 413,
            closeConnection: true,
          })
        );
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(Object.assign(new Error('Request body must be a JSON object'), { statusCode: 400 }));
          return;
        }
        resolve(parsed);
      } catch {
        reject(Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 }));
      }
    });

    req.on('error', (err) => fail(err));
  });
}

function isValidTokenId(val, { min = 0 } = {}) {
  return Number.isSafeInteger(val) && val >= min;
}

/**
 * Holds a live in-process EVM running the real compiled VibeVaultERC721.sol v2 bytecode
 * paired with a live @scure/btc-signer BIP-174 Taproot PSBT ClaimProcessor relayer.
 */
class LiveDemoRuntime {
  constructor(artifact) {
    this.artifact = artifact;
    this.sandbox = null;
    this.relayer = null;
    this.activeChain = SUPPORTED_CHAINS[0];
    this.activityLog = [];
    this.eventCacheByDispatchId = new Map();
  }

  async boot(chainId = 8453) {
    const chain = SUPPORTED_CHAINS.find((c) => c.chainId === Number(chainId)) || SUPPORTED_CHAINS[0];
    this.activeChain = chain;
    this.activityLog = [];
    this.eventCacheByDispatchId = new Map();

    this.sandbox = await new VibeVaultEvmSandbox({
      artifact: this.artifact,
      chainId: chain.chainId,
    }).init();

    const deployReceipt = await this.sandbox.deployVibeVault({
      name: 'VibeVault: Vibe Coders Genesis',
      symbol: 'VVG',
      custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
      parentInscriptionId: PARENT_INSCRIPTION_ID,
      maxSupply: DEFAULT_MAX_SUPPLY,
    });

    this.activityLog.unshift({
      id: `tx_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`,
      status: 'SUCCESS',
      action: 'DEPLOY VibeVaultERC721 v2',
      actor: 'deployer',
      txHash: deployReceipt.txHash,
      blockNumber: deployReceipt.blockNumber,
      gasUsed: deployReceipt.gasUsed,
      detail: `Deployed solc 0.8.39 bytecode (${this.artifact.deployedBytecodeSizeBytes} bytes, maxSupply=${DEFAULT_MAX_SUPPLY}, Ownable2Step) to ${deployReceipt.contractAddress} on ${chain.name} (Chain ID ${chain.chainId})`,
      timestamp: new Date().toISOString(),
    });

    this.relayer = new ClaimProcessor({
      custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
      parentInscriptionId: PARENT_INSCRIPTION_ID,
      ledgerPath: null,
      custodyInventory: SAMPLE_GENESIS_ITEMS,
      // Local interactive sandbox confirms 1 block immediately; production defaults to >= 12 / finalized.
      minConfirmations: 1,
    });

    // Mint all 6 real Genesis items to Alice on the live EVM
    for (const item of SAMPLE_GENESIS_ITEMS) {
      const mintReceipt = await this.sandbox.sendTx({
        from: 'deployer',
        functionName: 'mintPaired',
        args: [
          this.sandbox.accounts.alice.address,
          item.tokenId,
          item.inscriptionId,
          item.name,
          item.tier,
        ],
      });
      this.activityLog.unshift({
        id: `tx_${Date.now()}_${item.tokenId}_${Math.random().toString(16).slice(2, 6)}`,
        status: 'SUCCESS',
        action: `mintPaired(#${item.tokenId})`,
        actor: 'deployer',
        txHash: mintReceipt.txHash,
        blockNumber: mintReceipt.blockNumber,
        gasUsed: mintReceipt.gasUsed,
        detail: `Bound ${item.name} -> ${item.inscriptionId.slice(0, 14)}... (${item.valueSats} sats UTXO) for Alice`,
        timestamp: new Date().toISOString(),
      });
    }
  }

  _labelForAddress(address) {
    if (!address) return null;
    const lower = address.toLowerCase();
    for (const acct of Object.values(this.sandbox.accounts)) {
      if (acct.address.toLowerCase() === lower) {
        return acct.label;
      }
    }
    return address;
  }

  async getState() {
    const [totalMinted, totalBurned, circulatingSupply, maxSupply, owner, custodyVault, parentId] =
      await Promise.all([
        this.sandbox.callView({ functionName: 'totalMinted' }),
        this.sandbox.callView({ functionName: 'totalBurned' }),
        this.sandbox.callView({ functionName: 'circulatingSupply' }),
        this.sandbox.callView({ functionName: 'maxSupply' }),
        this.sandbox.callView({ functionName: 'owner' }),
        this.sandbox.callView({ functionName: 'custodyVaultBtcAddress' }),
        this.sandbox.callView({ functionName: 'parentInscriptionId' }),
      ]);

    const tokens = [];
    for (const item of SAMPLE_GENESIS_ITEMS) {
      let tokenOwner = null;
      let ownerLabel = null;
      let status = 'ACTIVE';
      let claim = null;

      try {
        tokenOwner = await this.sandbox.callView({
          functionName: 'ownerOf',
          args: [item.tokenId],
        });
        ownerLabel = this._labelForAddress(tokenOwner);
      } catch {
        status = 'BURNED';
        const rec = await this.sandbox.callView({
          functionName: 'claims',
          args: [item.tokenId],
        });
        if (rec && rec.timestamp > 0n) {
          claim = {
            claimant: rec.claimant,
            claimantLabel: this._labelForAddress(rec.claimant),
            btcTaprootAddress: rec.btcTaprootAddress,
            inscriptionId: rec.inscriptionId,
            timestamp: Number(rec.timestamp),
          };
        }
      }

      tokens.push({
        ...item,
        ordinalsContentUrl: `https://ordinals.com/content/${item.inscriptionId}`,
        status,
        owner: tokenOwner,
        ownerLabel,
        claim,
      });
    }

    return {
      activeChain: this.activeChain,
      supportedChains: SUPPORTED_CHAINS,
      sampleClaimantBtcAddress: SAMPLE_CLAIMANT_BTC_ADDRESS,
      minTaprootPostageSats: MIN_TAPROOT_POSTAGE_SATS,
      contract: {
        name: 'VibeVault: Vibe Coders Genesis',
        symbol: 'VVG',
        address: this.sandbox.contractAddress,
        owner,
        compilerVersion: this.artifact.compilerVersion,
        evmVersion: this.artifact.evmVersion,
        deployedBytecodeSizeBytes: this.artifact.deployedBytecodeSizeBytes,
        eip170LimitBytes: this.artifact.eip170LimitBytes,
        custodyVaultBtcAddress: custodyVault,
        parentInscriptionNumber: PARENT_INSCRIPTION_NUMBER,
        parentInscriptionId: parentId,
        blockNumber: Number(this.sandbox.blockNumber),
        maxSupply: Number(maxSupply),
        totalMinted: Number(totalMinted),
        totalBurned: Number(totalBurned),
        circulatingSupply: Number(circulatingSupply),
      },
      accounts: Object.fromEntries(
        Object.entries(this.sandbox.accounts).map(([k, v]) => [k, { label: v.label, address: v.address }])
      ),
      tokens,
      relayer: this.relayer.getAuditSummary(),
      activityLog: this.activityLog.slice(0, 40),
    };
  }
}

async function startServer() {
  const { port, chainId } = parseArgs(process.argv.slice(2));
  const artifact = loadOrCompileArtifact();
  const runtime = new LiveDemoRuntime(artifact);
  await runtime.boot(chainId);

  const server = http.createServer(async (req, res) => {
    try {
      // Parse req.url against a fixed loopback base (never trust req.headers.host)
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      const pathname = url.pathname;

      if (req.method === 'POST') {
        validateLocalPostRequest(req, port);
      }

      if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        const html = fs.readFileSync(INDEX_HTML_PATH, 'utf8');
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(html);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/state') {
        const state = await runtime.getState();
        sendJson(res, 200, state);
        return;
      }

      if (req.method === 'GET' && pathname.startsWith('/api/psbt/')) {
        const dispatchId = pathname.slice('/api/psbt/'.length);
        if (!DISPATCH_ID_RE.test(dispatchId)) {
          sendJson(res, 400, { ok: false, error: 'Invalid dispatchId' });
          return;
        }
        const psbtBytes = runtime.relayer.getPsbtBytes(dispatchId);
        if (!psbtBytes) {
          sendJson(res, 404, { ok: false, error: `PSBT not found for dispatch ${dispatchId}` });
          return;
        }
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'Content-Type': 'application/octet-stream',
          'Content-Disposition': `attachment; filename="${dispatchId}.psbt"`,
          'Content-Length': psbtBytes.length,
          'Cache-Control': 'no-store',
        });
        res.end(psbtBytes);
        return;
      }

      if (req.method === 'GET' && pathname.startsWith('/api/token-uri/')) {
        const rawId = pathname.slice('/api/token-uri/'.length);
        const tokenId = Number(rawId);
        if (!/^[1-9][0-9]*$/.test(rawId) || !isValidTokenId(tokenId, { min: 1 })) {
          sendJson(res, 400, { ok: false, error: 'Invalid tokenId' });
          return;
        }
        try {
          const rawUri = await runtime.sandbox.callView({
            functionName: 'tokenURI',
            args: [tokenId],
          });
          const prefix = 'data:application/json;base64,';
          const decodedJson = JSON.parse(
            Buffer.from(rawUri.slice(prefix.length), 'base64').toString('utf8')
          );
          sendJson(res, 200, {
            ok: true,
            tokenId,
            rawUri,
            decodedJson,
            checks: {
              isOnChainBase64: rawUri.startsWith(prefix),
              zeroIpfs: !rawUri.toLowerCase().includes('ipfs'),
              ordinalsImageDirect: String(decodedJson.image || '').startsWith(
                'https://ordinals.com/content/'
              ),
            },
          });
        } catch (err) {
          if (err instanceof EvmRevertError) {
            sendJson(res, 400, {
              ok: false,
              reverted: true,
              errorName: err.errorName,
              reason: err.reason,
              rawReturnHex: err.rawReturnHex,
            });
            return;
          }
          throw err;
        }
        return;
      }

      if (req.method === 'POST' && pathname === '/api/validate-taproot') {
        const body = await readJsonBody(req);
        const rawAddress = typeof body.address === 'string' ? body.address : '';
        const normalizedAudit = normalizeMainnetTaprootAddress(rawAddress);
        const candidateForSolidity = normalizedAudit.valid ? normalizedAudit.address : rawAddress.trim();
        const strictAudit = verifyMainnetTaprootAddress(candidateForSolidity);
        const solidityValid = await runtime.sandbox.callView({
          functionName: 'isValidTaprootAddress',
          args: [candidateForSolidity],
        });
        const isSelfClaimToVault =
          normalizedAudit.valid && normalizedAudit.address === CUSTODY_VAULT_BTC_ADDRESS;

        sendJson(res, 200, {
          ok: true,
          address: rawAddress,
          normalizedAddress: normalizedAudit.valid ? normalizedAudit.address : null,
          normalizedFromUppercase: Boolean(normalizedAudit.normalizedFromUppercase),
          isSelfClaimToVault,
          solidityValid: Boolean(solidityValid),
          relayerAudit: normalizedAudit.valid ? strictAudit : normalizedAudit,
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/transfer') {
        const body = await readJsonBody(req);
        const tokenId = Number(body.tokenId);
        const fromLabel = String(body.from || 'alice');
        const toLabel = String(body.to || 'bob');
        if (
          !isValidTokenId(tokenId, { min: 0 }) ||
          !Object.hasOwn(runtime.sandbox.accounts, fromLabel) ||
          !Object.hasOwn(runtime.sandbox.accounts, toLabel)
        ) {
          sendJson(res, 400, { ok: false, error: 'Invalid tokenId or account label' });
          return;
        }
        try {
          const receipt = await runtime.sandbox.sendTx({
            from: fromLabel,
            functionName: 'transferFrom',
            args: [
              runtime.sandbox.accounts[fromLabel].address,
              runtime.sandbox.accounts[toLabel].address,
              tokenId,
            ],
          });
          runtime.activityLog.unshift({
            id: `tx_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`,
            status: 'SUCCESS',
            action: `transferFrom(#${tokenId}: ${fromLabel} -> ${toLabel})`,
            actor: fromLabel,
            txHash: receipt.txHash,
            blockNumber: receipt.blockNumber,
            gasUsed: receipt.gasUsed,
            detail: `Simulated OpenSea secondary sale on ${runtime.activeChain.name}. ${fromLabel.toUpperCase()} immediately loses burnAndClaim() authority; ${toLabel.toUpperCase()} is now sole owner.`,
            timestamp: new Date().toISOString(),
          });
          sendJson(res, 200, { ok: true, receipt, state: await runtime.getState() });
        } catch (err) {
          if (err instanceof EvmRevertError) {
            runtime.activityLog.unshift({
              id: `rev_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`,
              status: 'REVERTED',
              action: `transferFrom(#${tokenId}: ${fromLabel} -> ${toLabel})`,
              actor: fromLabel,
              txHash: err.txHash,
              blockNumber: Number(runtime.sandbox.blockNumber),
              gasUsed: err.gasUsed.toString(),
              detail: `Solidity EVM Revert: ${err.reason}`,
              timestamp: new Date().toISOString(),
            });
            sendJson(res, 400, {
              ok: false,
              reverted: true,
              errorName: err.errorName,
              reason: err.reason,
              rawReturnHex: err.rawReturnHex,
              txHash: err.txHash,
              gasUsed: err.gasUsed.toString(),
              state: await runtime.getState(),
            });
            return;
          }
          throw err;
        }
        return;
      }

      if (req.method === 'POST' && pathname === '/api/burn-and-claim') {
        const body = await readJsonBody(req);
        const tokenId = Number(body.tokenId);
        const caller = String(body.caller || 'bob');
        const rawBtcAddress = typeof body.btcTaprootAddress === 'string' ? body.btcTaprootAddress : '';

        if (!isValidTokenId(tokenId, { min: 0 }) || !Object.hasOwn(runtime.sandbox.accounts, caller)) {
          sendJson(res, 400, { ok: false, error: 'Invalid tokenId or caller account' });
          return;
        }

        // Normalize valid all-uppercase BIP-350 QR codes (BC1P... -> bc1p...);
        // pass invalid or mixed-case addresses straight through so Solidity reverts on-chain.
        const norm = normalizeMainnetTaprootAddress(rawBtcAddress);
        const addressForSolidity = norm.valid ? norm.address : rawBtcAddress.trim();

        try {
          const receipt = await runtime.sandbox.sendTx({
            from: caller,
            functionName: 'burnAndClaim',
            args: [tokenId, addressForSolidity],
          });

          const claimEvt = receipt.events.find((e) => e.name === 'ClaimRequested');
          const fullEvent = {
            ...claimEvt.args,
            txHash: receipt.txHash,
            blockNumber: receipt.blockNumber,
            currentBlockNumber: receipt.blockNumber,
            confirmations: 1,
            chainId: receipt.chainId,
            contractAddress: runtime.sandbox.contractAddress,
          };

          const relayerResult = runtime.relayer.processClaimEvent(fullEvent);
          if (relayerResult.accepted) {
            runtime.eventCacheByDispatchId.set(relayerResult.dispatch.dispatchId, fullEvent);
          }

          const qrNote = norm.normalizedFromUppercase ? ' (normalized uppercase QR BC1P -> bc1p)' : '';
          runtime.activityLog.unshift({
            id: `burn_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`,
            status: 'BURNED',
            action: `burnAndClaim(#${tokenId})`,
            actor: caller,
            txHash: receipt.txHash,
            blockNumber: receipt.blockNumber,
            gasUsed: receipt.gasUsed,
            detail: `ERC-721 #${tokenId} permanently burned to 0x0${qrNote}. ClaimRequested emitted -> Relayer generated BIP-174 PSBT ${relayerResult.dispatch?.dispatchId || 'ERROR'} (${relayerResult.dispatch?.psbt?.byteLength || 0} B, ${relayerResult.dispatch?.psbt?.outputValueSats || 0} sats) to ${addressForSolidity}`,
            timestamp: new Date().toISOString(),
          });

          sendJson(res, 200, {
            ok: true,
            normalizedFromUppercase: Boolean(norm.normalizedFromUppercase),
            receipt,
            claimEvent: fullEvent,
            relayerResult,
            state: await runtime.getState(),
          });
        } catch (err) {
          if (err instanceof EvmRevertError) {
            runtime.activityLog.unshift({
              id: `rev_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`,
              status: 'REVERTED',
              action: `burnAndClaim(#${tokenId})`,
              actor: caller,
              txHash: err.txHash,
              blockNumber: Number(runtime.sandbox.blockNumber),
              gasUsed: err.gasUsed.toString(),
              detail: `Solidity EVM Revert (${caller}): ${err.reason} | Token state untouched.`,
              timestamp: new Date().toISOString(),
            });
            sendJson(res, 400, {
              ok: false,
              reverted: true,
              errorName: err.errorName,
              reason: err.reason,
              rawReturnHex: err.rawReturnHex,
              txHash: err.txHash,
              gasUsed: err.gasUsed.toString(),
              state: await runtime.getState(),
            });
            return;
          }
          throw err;
        }
        return;
      }

      if (req.method === 'POST' && pathname === '/api/replay-claim') {
        const body = await readJsonBody(req);
        const dispatchId = String(body.dispatchId || '');
        const originalEvent = runtime.eventCacheByDispatchId.get(dispatchId);
        if (!originalEvent) {
          sendJson(res, 404, { ok: false, error: 'Dispatch event not found for replay test' });
          return;
        }
        const replayResult = runtime.relayer.processClaimEvent(originalEvent);
        runtime.activityLog.unshift({
          id: `rep_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`,
          status: 'BLOCKED',
          action: `Relayer Replay Guard (${dispatchId})`,
          actor: 'relayer',
          txHash: originalEvent.txHash,
          blockNumber: originalEvent.blockNumber,
          gasUsed: '0',
          detail: `Relayer rejected duplicate replay: ${replayResult.code} (${replayResult.reason})`,
          timestamp: new Date().toISOString(),
        });
        sendJson(res, 200, {
          ok: true,
          replayResult,
          state: await runtime.getState(),
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/switch-chain') {
        const body = await readJsonBody(req);
        const requestedChainId = Number(body.chainId);
        const match = SUPPORTED_CHAINS.find((c) => c.chainId === requestedChainId);
        if (!match) {
          sendJson(res, 400, {
            ok: false,
            error: `Unsupported chainId ${requestedChainId}. Choose 8453 (Base), 4663 (Robinhood Chain), or 1 (Ethereum).`,
          });
          return;
        }
        await runtime.boot(match.chainId);
        sendJson(res, 200, { ok: true, state: await runtime.getState() });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/reset') {
        await readJsonBody(req);
        await runtime.boot(runtime.activeChain.chainId);
        sendJson(res, 200, { ok: true, state: await runtime.getState() });
        return;
      }

      sendJson(res, 404, { ok: false, error: `Not found: ${req.method} ${pathname}` });
    } catch (err) {
      const statusCode = err?.statusCode || 500;
      const extraHeaders = err?.closeConnection ? { Connection: 'close' } : {};
      sendJson(
        res,
        statusCode,
        {
          ok: false,
          error: statusCode >= 500 ? 'Internal server error' : err instanceof Error ? err.message : String(err),
        },
        extraHeaders
      );
    }
  });

  server.listen(port, '127.0.0.1', () => {
    console.log(`\nVibeVault v2 Live Claim Portal running at http://127.0.0.1:${port}`);
    console.log(`Active Chain: ${runtime.activeChain.name} (Chain ID ${runtime.activeChain.chainId})`);
    console.log(`Deployed VibeVaultERC721 v2: ${runtime.sandbox.contractAddress} (maxSupply=${DEFAULT_MAX_SUPPLY})`);
    console.log(`Custody Vault (Taproot):     ${CUSTODY_VAULT_BTC_ADDRESS}`);
    console.log('Press Ctrl+C to stop.\n');
  });
}

startServer().catch((err) => {
  console.error('Failed to start VibeVault demo server:', err);
  process.exit(1);
});
