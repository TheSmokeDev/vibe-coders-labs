# VibeVault: Open-Source Cross-Chain `burnAndClaim` Protocol

**Bridge EVM NFT liquidity (Base `8453`, Robinhood Chain `4663`, Ethereum Mainnet `1`) 1:1 to Bitcoin L1 Ordinals with zero IPFS and zero middleman fees.**

Built by [OrdVibeHQ](https://ordvibehq.com) for Vibe Coders: Genesis (Parent Inscription `#126739508`, ID `c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0`).

---

## Why VibeVault Exists

Cross-chain Ordinal launches normally suffer from two fatal flaws:
1. **Middleman tax and centralized off-chain claim forms**: Platforms charge 5% to 15% fees or track claims in mutable databases where a seller can sell an NFT on OpenSea and still redeem the underlying Bitcoin inscription.
2. **Broken IPFS metadata**: Pinning gateways rot or disappear, even though the canonical artwork already lives permanently on Bitcoin L1.

VibeVault solves both with a minimal, auditable Solidity contract (`VibeVaultERC721.sol`) plus a zero-hot-key Bitcoin L1 relayer (`relayer/`):
- **Unsplittable 1:1 ownership**: Only the live EVM `ownerOf(tokenId)` (or `_isAuthorized` operator) can call `burnAndClaim(tokenId, btcTaprootAddress)`. The instant Alice sells to Bob on OpenSea, Alice loses claim authority forever.
- **Burn-first CEI security**: `burnAndClaim` validates the Bitcoin mainnet Taproot address strictly on-chain (length 62, `"bc1p"` prefix, BIP-173/350 charset, canonical zero-padding, and full BIP-350 Bech32m checksum `0x2bc830a3`), permanently executes `_burn(tokenId)` FIRST, records an immutable `ClaimRecord`, and emits `ClaimRequested`.
- **Zero IPFS**: `tokenURI(tokenId)` renders 100% on-chain `data:application/json;base64,...` OpenSea metadata pointing directly to `https://ordinals.com/content/<inscriptionId>`.
- **Zero hot keys**: The off-chain relayer never stores Bitcoin private keys. It independently re-verifies BIP-350 Bech32m checksums, blocks replay via a persistent idempotent JSON ledger, checks custody inventory, and emits unsigned Sparrow / Unisat PSBT dispatch manifests for air-gapped hardware signing.

---

## Protocol Architecture

```text
  [OpenSea / Base 8453 / Robinhood Chain 4663 / Ethereum 1]
                           |
                           |  1. Trade ERC-721 freely (0% protocol fee)
                           v
              VibeVaultERC721.burnAndClaim(tokenId, "bc1p...")
                           |
                           |  2. On-chain checks:
                           |     - _isAuthorized(ownerOf(tokenId), msg.sender)
                           |     - length == 62, prefix "bc1p", BIP-350 checksum 0x2bc830a3
                           |     - _burn(tokenId) FIRST (CEI)
                           |     - emit ClaimRequested(...)
                           v
           relayer/claim-processor.mjs (Hot Server, ZERO BTC Keys)
                           |
                           |  3. Off-chain audit:
                           |     - Re-verify BIP-350 Bech32m via relayer/bech32m.mjs
                           |     - Enforce persistent ledger idempotency (no double-send)
                           |     - Verify custody vault UTXO inventory
                           |     - Output unsigned Sparrow / Unisat PSBT manifest
                           v
      [Air-Gapped Cold Hardware Signer (Sparrow / Unisat)]
                           |
                           |  4. Sign & broadcast P2TR transaction on Bitcoin L1
                           v
              Claimant receives exact 1:1 Bitcoin Ordinal
```

---

## Quickstart

Requirements: Node.js `>= 20` (tested on Node 24).

```bash
npm install
```

### 1. Compile Solidity & Run the Real EVM + Relayer Test Suite

Compiles `contracts/VibeVaultERC721.sol` with `solc` (`evmVersion: "cancun"`, strict 0 errors / 0 warnings), saves `artifacts/VibeVaultERC721.json`, deploys the real bytecode onto an in-process `@ethereumjs/vm` Cancun EVM, executes every attack and happy-path scenario, and tests the BIP-350 Bech32m relayer end-to-end:

```bash
node compile-and-test.mjs
```

### 2. Launch the Live EVM Interactive Claim Portal

Runs a local HTTP portal (default port `4303`) backed by the real compiled `VibeVaultERC721.sol` contract executing live EVM transactions in-process:

```bash
node demo/server.mjs --port 4303
```

Open `http://127.0.0.1:4303` to:
- Switch live between **Base (`8453`)**, **Robinhood Chain (`4663`)**, and **Ethereum Mainnet (`1`)** in the in-process EVM.
- Inspect 100% on-chain `tokenURI` JSON (zero IPFS).
- Simulate an OpenSea sale (`Alice -> Bob`) and test Alice's immediate seller lockout (`NotTokenOwnerOrApproved`).
- Test invalid BTC addresses (`0x...`, `bc1q...`, bad Bech32m 1-char typo) to trigger real Solidity `InvalidTaprootAddress()` reverts without burning.
- Execute a valid Taproot `burnAndClaim()` and inspect the resulting unsigned Sparrow / Unisat PSBT manifest and replay-guard protection in the live Relayer Queue.

---

## Multi-Chain Deployment Guide (Robinhood Chain `4663`, Base `8453`, Ethereum `1`)

`VibeVaultERC721.sol` compiles cleanly to EVM Cancun (`10,440` bytes deployed, well below the `24,576` byte EIP-170 limit) and deploys identically with zero code edits across all supported EVM chains.

### Supported Target Networks

| Network | Chain ID | Layer | Notes |
| --- | --- | --- | --- |
| **Robinhood Chain Mainnet** | `4663` | Arbitrum Orbit L2 | Low-fee L2 deployment target for direct consumer distribution |
| **Base Mainnet** | `8453` | OP Stack L2 | Native OpenSea liquidity and low gas burn transactions |
| **Ethereum Mainnet** | `1` | Ethereum L1 | Maximum L1 settlement neutrality |

### Constructor Arguments

```text
1. name_                    : "VibeVault: Vibe Coders Genesis"
2. symbol_                  : "VVG"
3. custodyVaultBtcAddress_  : "bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6"
4. parentInscriptionId_     : "c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0"
5. initialOwner             : <YOUR_HARDWARE_OR_SAFE_MULTISIG_EVM_ADDRESS>
```

### Deploy to Robinhood Chain Mainnet (Chain ID `4663`)

Using Foundry (`forge create`) with a hardware wallet (recommended) or keystore:

```bash
forge create contracts/VibeVaultERC721.sol:VibeVaultERC721 \
  --rpc-url "$ROBINHOOD_CHAIN_RPC_URL" \
  --chain-id 4663 \
  --evm-version cancun \
  --optimize --optimizer-runs 200 \
  --ledger \
  --broadcast \
  --constructor-args \
    "VibeVault: Vibe Coders Genesis" \
    "VVG" \
    "bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6" \
    "c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0" \
    "$DEPLOYER_EVM_ADDRESS"
```

### Deploy to Base Mainnet (Chain ID `8453`)

```bash
forge create contracts/VibeVaultERC721.sol:VibeVaultERC721 \
  --rpc-url "https://mainnet.base.org" \
  --chain-id 8453 \
  --evm-version cancun \
  --optimize --optimizer-runs 200 \
  --ledger \
  --broadcast \
  --verify \
  --etherscan-api-key "$BASESCAN_API_KEY" \
  --constructor-args \
    "VibeVault: Vibe Coders Genesis" \
    "VVG" \
    "bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6" \
    "c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0" \
    "$DEPLOYER_EVM_ADDRESS"
```

### Deploy to Ethereum Mainnet (Chain ID `1`)

```bash
forge create contracts/VibeVaultERC721.sol:VibeVaultERC721 \
  --rpc-url "$ETH_MAINNET_RPC_URL" \
  --chain-id 1 \
  --evm-version cancun \
  --optimize --optimizer-runs 200 \
  --ledger \
  --broadcast \
  --verify \
  --etherscan-api-key "$ETHERSCAN_API_KEY" \
  --constructor-args \
    "VibeVault: Vibe Coders Genesis" \
    "VVG" \
    "bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6" \
    "c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0" \
    "$DEPLOYER_EVM_ADDRESS"
```

### Pairing a Wave After Deployment

```bash
cast send "$VIBEVAULT_CONTRACT" \
  "mintPaired(address,uint256,string,string,string)" \
  "$RECIPIENT_EVM_ADDRESS" \
  1 \
  "b399bc06d26f1e6ec3e15e93f3f1b5d6b61ba8e5db87ec423d897a0db0fbf2e9i17" \
  "Vibe Coder #1263" \
  "Genesis Mythic (Rank #1)" \
  --rpc-url "$RPC_URL" \
  --ledger
```

---

## Custody Transparency & Public Reserve Audit

Anyone can independently verify 1:1 Bitcoin Ordinal backing at any block without trusting OrdVibeHQ or any third-party indexer:

1. **Read immutable on-chain vault parameters**:
   - `custodyVaultBtcAddress()` returns `bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6` (no setter exists in the contract).
   - `parentInscriptionId()` returns `c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0` (Parent `#126739508`, no setter exists).
2. **Verify 1:1 solvency invariant**:
   - Query `circulatingSupply()` (`totalMinted() - totalBurned()`) on the EVM contract.
   - Query the Bitcoin Taproot custody address on any Bitcoin / Ordinals explorer (such as `ord.net` or `ordinals.com`).
   - Every unburned EVM token's `pairedOrdinals(tokenId).inscriptionId` must be held as an unspent UTXO inside `custodyVaultBtcAddress`.
3. **Verify permanent burn receipts**:
   - For any redeemed token, `ownerOf(tokenId)` reverts with `ERC721NonexistentToken(tokenId)` while `claims(tokenId)` permanently exposes `(claimant, btcTaprootAddress, inscriptionId, timestamp)` on-chain alongside the `ClaimRequested` log.
4. **Cold-signing operational separation**:
   - The relayer (`relayer/claim-processor.mjs`) produces deterministic unsigned PSBT manifests (`status: "READY_FOR_COLD_SIGN"`) with `hotKeysHeld: false` and `middlemanFeeBps: 0`.
   - Operators verify the EVM burn transaction hash, attach a separate fee-funding UTXO in Sparrow or Unisat (keeping the inscription sat at output index `0`), sign on an offline hardware wallet, and broadcast to Bitcoin L1.

---

## Repository Structure

```text
open-source/vibevault/
  contracts/
    VibeVaultERC721.sol        # Audited-style zero-IPFS ERC-721 + on-chain BIP-350 burnAndClaim
  relayer/
    bech32m.mjs                # Full BIP-173/BIP-350 Bech32m decoder & Taproot P2TR verifier
    claim-processor.mjs        # Idempotent JSON ledger & unsigned Sparrow/Unisat PSBT queue builder
  lib/
    compiler.mjs               # solc Standard JSON compiler -> artifacts/VibeVaultERC721.json
    evm-sandbox.mjs            # Real in-process @ethereumjs/vm (Cancun) runner + revert decoder
    sample-genesis.mjs         # Real Vibe Coders Genesis inscriptions + Chain ID configs (8453, 4663, 1)
  demo/
    server.mjs                 # Live local HTTP portal backed by real in-process EVM + Relayer
    index.html                 # Dark streetwear interactive VibeVault Live Claim Portal UI
  artifacts/
    VibeVaultERC721.json       # Generated ABI + bytecode from solc
  compile-and-test.mjs         # Full compilation, live EVM execution, and relayer test suite
  package.json
  .gitignore
  README.md
```

---

## License

MIT
