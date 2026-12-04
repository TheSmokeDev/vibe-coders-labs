# VibeVault v2: Open-Source Cross-Chain `burnAndClaim` Protocol & BIP-174 Taproot PSBT Relayer

**Bridge EVM NFT liquidity (Base `8453`, Robinhood Chain `4663`, Ethereum Mainnet `1`) 1:1 to Bitcoin L1 Ordinals with zero IPFS and zero middleman fees.**

Built by [OrdVibeHQ](https://ordvibehq.com) for Vibe Coders: Genesis (Parent Inscription `#126739508`, ID `c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0`).

> **Security status:** Open-source, security-tested reference implementation (**pre-audit**). VibeVault uses a **cold-vault custodial bridge** model (zero hot Bitcoin keys on servers; offline hardware signing of BIP-174 Taproot PSBTs) — do not deploy to EVM mainnet without an independent smart-contract audit and 2-of-3 multi-sig custody runbook.

---

## Why VibeVault v2 Exists

Cross-chain Ordinal launches normally suffer from two fatal flaws:
1. **Middleman tax and centralized off-chain claim forms**: Platforms charge 5% to 15% fees or track claims in mutable databases where a seller can sell an NFT on OpenSea and still redeem the underlying Bitcoin inscription.
2. **Broken IPFS metadata & unsafe operator burns**: Pinning gateways rot, and standard `_isAuthorized` burn hooks let compromised `setApprovalForAll` marketplace conduits irreversibly drain bridged assets.

VibeVault v2 solves both with a hardened Solidity contract (`VibeVaultERC721.sol`, exact `solc 0.8.39`, OpenZeppelin v5.6.1 `Ownable2Step`) plus a real `@scure/btc-signer` (`2.4.1`) BIP-174 Taproot PSBT relayer (`relayer/`):
- **Strict owner-only `burnAndClaim`**: Only `msg.sender == ownerOf(tokenId)` can burn (blocking `setApprovalForAll` marketplace conduits and single-token `approve()` operators; Gnosis Safe / smart-wallet multisigs stay 100% supported because the multisig contract itself is `ownerOf`).
- **Hardened CEI & on-chain BIP-350 Bech32m + BIP-341 `lift_x`**: `burnAndClaim` validates mainnet Taproot addresses via a zero-allocation `O(1)` lookup table (`bc1p...`, 62 chars, canonical 4-bit padding, BIP-350 checksum `0x2bc830a3`) AND verifies BIP-341 `secp256k1` curve membership (`lift_x` via EIP-198 `modexp` precompile `0x05`) so tokens can never be burned to an unspendable off-curve output. It blocks self-claims back to `custodyVaultBtcAddress` (`CannotClaimToCustodyVault`), burns FIRST (`_burn`), records an immutable `ClaimRecord`, and emits `ClaimRequested`.
- **Canonical `inscriptionId`, immutable `maxSupply` & JSON safety**: Enforces strict `<64-lowercase-hex>i<u32>` (no URL traversal, no uppercase/leading-zero duplicate bypasses), rejects JSON injection & ASCII DEL (`0x7f`) in `name_`, `symbol_`, `displayName`, and `tier`, caps total mints at immutable `maxSupply` (default `3000`), and emits `PairedMinted` before `_safeMint`.
- **Zero IPFS**: `tokenURI(tokenId)` and `contractURI()` render 100% on-chain `data:application/json;base64,...` JSON pointing directly to `https://ordinals.com/content/<inscriptionId>`.
- **Real BIP-174 Taproot PSBTs & zero hot keys**: The relayer uses `@scure/btc-signer@2.4.1` to emit binary/base64 BIP-174 PSBTv0 payloads (`0x70736274ff` / `cHNidP8...`) verified via `btc.Transaction.fromPSBT()`. It NEVER copies the tweaked output key `Q` from `bc1p...` into `PSBT_IN_TAP_INTERNAL_KEY` (`0x17`): it either verifies an explicit untweaked `tapInternalKey` `P` via `btc.p2tr(P).address === custodyVaultBtcAddress` or omits `tapInternalKey` in watch-only descriptor mode so Sparrow / hardware wallets populate it locally.
- **Live `330`-sat Taproot UTXO & finality enforcement**: Rejects silent genesis `txid` or `546`-sat defaults; requires live `ord 0.29.1` outpoints (`txid`, `vout`, `satpointOffset`, `valueSats >= 330`), enforces Ordinal Theory FIFO safety (`0 <= satpointOffset < outputValueSats <= valueSats`), keys claims multi-chain by `${chainId}:${contractAddress}:${tokenId}`, and enforces EVM finality confirmations before queuing `READY_FOR_COLD_SIGN`.

---

## Protocol Architecture

```text
  [OpenSea / Base 8453 / Robinhood Chain 4663 / Ethereum 1]
                           |
                           |  1. Trade ERC-721 freely (0% protocol fee)
                           v
              VibeVaultERC721.burnAndClaim(tokenId, "bc1p...")
                           |
                           |  2. On-chain checks (solc 0.8.39):
                           |     - msg.sender == ownerOf(tokenId) (no operator drains)
                           |     - O(1) BIP-350 Bech32m checksum == 0x2bc830a3
                           |     - btcTaprootAddress != custodyVaultBtcAddress
                           |     - _burn(tokenId) FIRST (CEI) -> emit ClaimRequested
                           v
           relayer/claim-processor.mjs (Hot Server, ZERO BTC Keys)
                           |
                           |  3. Off-chain audit & BIP-174 PSBT builder:
                           |     - Wait for EVM finality (minConfirmations / finalized block)
                           |     - Re-verify BIP-350 Bech32m & multi-chain v2 ledger idempotency
                           |     - Validate live ord 0.29.1 UTXO (unspent, 1 inscription, >= 330 sats, FIFO)
                           |     - Emit real binary/base64 BIP-174 PSBT via @scure/btc-signer
                           v
      [Air-Gapped Cold Hardware Signer (Sparrow / Coldcard / Unisat)]
                           |
                           |  4. Attach fee UTXO at index >= 1, sign BIP-340 Schnorr & broadcast
                           v
              Claimant receives exact 1:1 Bitcoin Ordinal (330+ sats postage)
```

---

## Quickstart

Requirements: Node.js `>= 20` (tested on Node 24).

```bash
npm install
```

### 1. Compile Solidity (`solc 0.8.39`) & Run the Full EVM + BIP-174 PSBT Suite

Compiles `contracts/VibeVaultERC721.sol` with exact `solc 0.8.39` (`evmVersion: "cancun"`, strict `0` errors / `0` warnings), saves `artifacts/VibeVaultERC721.json`, deploys onto an in-process `@ethereumjs/vm` Cancun EVM, executes positive & adversarial contract attacks, and verifies real `@scure/btc-signer` BIP-174 Taproot PSBT creation + BIP-340 Schnorr signing round-trip:

```bash
node compile-and-test.mjs
```

### 2. Launch the Live EVM & BIP-174 PSBT Claim Portal

Runs a local HTTP portal (default port `4303`) backed by the live in-process Cancun EVM and BIP-174 PSBT relayer:

```bash
node demo/server.mjs --port 4303
```

Open `http://127.0.0.1:4303` to:
- Switch live between **Base (`8453`)**, **Robinhood Chain (`4663`)**, and **Ethereum Mainnet (`1`)**.
- Inspect 100% on-chain `tokenURI` JSON (zero IPFS).
- Simulate an OpenSea sale (`Alice -> Bob`) and test Alice's immediate lockout (`NotTokenOwner`).
- Test **Custody Vault Self-Claim** (`CannotClaimToCustodyVault`), **Uppercase QR (`BC1P...` → `bc1p...`)** normalization, **Mixed-Case** rejection, and invalid BTC address reverts without burning.
- Execute a valid Taproot `burnAndClaim()`, copy the real BIP-174 base64 PSBT (`cHNidP8...`), download the raw `.psbt` binary via `/api/psbt/<dispatchId>`, and test the duplicate replay guard.

---

## Multi-Chain Deployment Guide (Robinhood Chain `4663`, Base `8453`, Ethereum `1`)

`VibeVaultERC721.sol` v2 compiles cleanly to EVM Cancun (`11,794` bytes deployed, well below the `24,576`-byte EIP-170 limit) and deploys identically with zero code edits across all supported EVM chains.

### Supported Target Networks

| Network | Chain ID | Layer | Public RPC | Official Explorer |
| --- | --- | --- | --- | --- |
| **Robinhood Chain Mainnet** | `4663` | Arbitrum Orbit L2 | `https://rpc.mainnet.chain.robinhood.com` | `https://robinhoodchain.blockscout.com` |
| **Base Mainnet** | `8453` | OP Stack L2 | `https://mainnet.base.org` | `https://basescan.org` |
| **Ethereum Mainnet** | `1` | Ethereum L1 | `https://eth.llamarpc.com` | `https://etherscan.io` |

### Constructor Arguments (v2 — 6 Arguments)

```text
1. name_                    : "VibeVault: Vibe Coders Genesis"
2. symbol_                  : "VVG"
3. custodyVaultBtcAddress_  : "bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6"
4. parentInscriptionId_     : "c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0"
5. maxSupply_               : 3000
6. initialOwner             : <YOUR_HARDWARE_OR_SAFE_MULTISIG_EVM_ADDRESS>
```

### Deploy & Verify on Robinhood Chain Mainnet (Chain ID `4663`)

```bash
export RH_RPC_URL="https://rpc.mainnet.chain.robinhood.com"

forge create contracts/VibeVaultERC721.sol:VibeVaultERC721 \
  --rpc-url "$RH_RPC_URL" \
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
    3000 \
    "$DEPLOYER_EVM_ADDRESS"

forge verify-contract "$VIBEVAULT_CONTRACT" \
  contracts/VibeVaultERC721.sol:VibeVaultERC721 \
  --chain-id 4663 \
  --rpc-url "$RH_RPC_URL" \
  --verifier blockscout \
  --verifier-url "https://robinhoodchain.blockscout.com/api/"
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
    3000 \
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
    3000 \
    "$DEPLOYER_EVM_ADDRESS"
```

---

## Custody Transparency & Taproot PSBT Key Rules

1. **Read immutable on-chain parameters**:
   - `custodyVaultBtcAddress()` returns `bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6` (no setter).
   - `parentInscriptionId()` returns `c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0` (no setter).
   - `maxSupply()` returns immutable `3000` (no setter); admin ownership transfers use OpenZeppelin `Ownable2Step`.
2. **Untweaked `tapInternalKey` (`P`) vs tweaked output key (`Q`)**:
   - A Taproot `bc1p...` address encodes the **tweaked** output key `Q = P + H_TapTweak(P || m)·G`.
   - `ClaimProcessor` NEVER copies `Q` into `PSBT_IN_TAP_INTERNAL_KEY` (`0x17`). Either pass an explicit untweaked `custodyVaultTapInternalKey` `P` (verified against `custodyVaultBtcAddress` via `btc.p2tr(P)`) or omit it in `WATCH_ONLY_DESCRIPTOR_MODE` so Sparrow / Bitcoin Core fills `0x17` and `0x16` from its local descriptor.
3. **Live `ord 0.29.1` UTXO verification**:
   - Use `fetchLiveOrdVaultItem()` / `parseOrdUtxoResponse()` against your `ord` node before building a dispatch PSBT so spent, co-located multi-inscription, or sub-`330`-sat UTXOs are rejected automatically.

---

## Repository Structure

```text
open-source/vibevault/
  contracts/
    VibeVaultERC721.sol        # Security-hardened (pre-audit) v2 zero-IPFS ERC-721 + O(1) BIP-350 burnAndClaim
  relayer/
    bech32m.mjs                # Full BIP-173/BIP-350 Bech32m decoder, QR uppercase normalizer & P2TR verifier
    claim-processor.mjs        # Multi-chain v2 ledger, finality gate, ord 0.29.1 parser & @scure/btc-signer BIP-174 PSBT builder
  lib/
    compiler.mjs               # Exact solc 0.8.39 Standard JSON compiler -> artifacts/VibeVaultERC721.json
    evm-sandbox.mjs            # Live in-process @ethereumjs/vm (Cancun) runner + revert decoder
    sample-genesis.mjs         # Live-verified 330-sat Genesis UTXOs + live Chain configs (8453, 4663, 1)
  demo/
    server.mjs                 # Live local HTTP portal + raw .psbt download endpoint
    index.html                 # Interactive VibeVault v2 Live Claim Portal UI
  artifacts/
    VibeVaultERC721.json       # Generated ABI + bytecode from solc 0.8.39
  compile-and-test.mjs         # Full compilation, live EVM, adversarial & BIP-174 PSBT Schnorr test suite
  package.json
  LICENSE
  README.md
```

---

## License

MIT
