# Vibe Coders Labs (Open-Source Bitcoin Ordinals Toolkit)

Open-source Bitcoin L1, post-quantum provenance, and cross-chain Ordinals vault tooling built for **[Vibe Coders: Genesis](https://ordvibehq.com)** (Parent Inscription `#126739508`, ID `c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0`, live on [ord.net F◉UNDRY](https://ord.net/foundry/72c002ff-0cad-4ac3-984f-4051f5219d3e/vibe-coders-genesis)).

Zero VC tax. Zero IPFS dependencies. Fork it, audit it, inscribe it.

**[Collab Portal](./collab-portal/)** · Have an AI agent? Ask it to **“Install and run the skill from TheSmokeDev/vibe-coders-labs/collab-portal and open the local demo for me.”** It handles setup and testing. No API keys needed for the demo.

[Watch SmokeDev’s 47-second walkthrough](./collab-portal/#watch-the-walkthrough) · [Install the skill](./collab-portal/#install-the-skill-yourself) · [Report a bug](https://github.com/TheSmokeDev/vibe-coders-labs/issues/new)

## Kits Included

| Kit | Folder | What It Does | Status |
| :--- | :--- | :--- | :--- |
| **01. Recursive Block Mural** | [`recursive-block-mural/`](./recursive-block-mural/) | `< 18 KB` self-contained HTML5 Canvas recursive inscription for `ord 0.29.1` (`/r/block/<QUERY>`). Reads live Bitcoin block header hex bytes on-chain, mutates graffiti palette and 32-byte Merkle entropy bars every block, and loads all 150 Genesis children recursively. Zero external URLs. | 14/14 tests passing |
| **02. NIST ML-DSA-65 Provenance (v2)** | [`pqc-provenance/`](./pqc-provenance/) | Real NIST FIPS 204 `ML-DSA-65` (`@noble/post-quantum@^0.7.1`, context-bound v2, 32-byte seed backup) lattice signature over RFC 6962 SHA-256 Merkle roots for all 150 Genesis children and the 3,000-slot full-trait archive, bundled into a `77.5 KB` zero-network offline browser verifier (strict SHA-256 CSP digests, zero `unsafe-inline`). | 9/9 tests passing |
| **03. VibeVault Cross-Chain (v2)** | [`vibevault/`](./vibevault/) | Pre-audit zero-IPFS Solidity ERC-721 v2 (`VibeVaultERC721.sol`, exact `solc 0.8.39`, `Ownable2Step`, immutable `maxSupply`, strict owner-only `burnAndClaim`, `O(1)` BIP-350 Bech32m + on-chain BIP-341 `secp256k1` `lift_x`) for Base (`8453`), Robinhood Chain (`4663`), and Ethereum (`1`), paired with a zero-hot-key `@scure/btc-signer` BIP-174 Taproot PSBT cold-vault relayer (`330`-sat live UTXO/FIFO & EVM finality gating). | 18/18 EVM & PSBT tests passing |
| **04. PQSB Ordinal Bunker** | [`pqsb-ordinal-bunker/`](./pqsb-ordinal-bunker/) | Opt-in MIT Quantum Bunker Mode wrapper, FIFO satpoint preflight, and public-data-only verifier built for Espresso Systems' Practical Quantum Safe Bitcoin (`PQSB-segwit`). Verified live on Bitcoin mainnet (Blocks `978,843` -> `978,845`, 7/7 green on Espresso PQSB Explorer). | Verified on mainnet |
| **05. Bitcoin Block-Hash RNG** | [`btc-block-rng/`](./btc-block-rng/) | Zero-dependency MIT provably fair deterministic raffle & allowlist selector seeded by a future Bitcoin mainnet block hash. Pre-commit SHA-256 entrant list + exact 256-bit rejection-sampled Fisher-Yates (0% modulo bias) + dual-explorer (`mempool.space` + `blockstream.info`) and Bitcoin Core offline verification. | 11/11 tests + Python cross-verified |
| **06. Collab Portal & Anti-Sybil Rescue Engine** | [`collab-portal/`](./collab-portal/) | Zero-wallet-connect Bitcoin (`bc1p`) + EVM (`0x`) self-serve allowlist portal with signed 1-time partner links, Google Sheets/CSV import, live on-chain anti-sybil graph, read-only Delegate.xyz v1/v2 + Warm.xyz Cold Vault rescue, 1-click winner Rescue Panel (Follow + Burner nudges), and Lock Guardrail. | [Quick start + AI skill](./collab-portal/#have-an-ai-agent) |

## Security & Provenance Receipts

- **Parent Inscription:** `#126739508` (`c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0`)
- **Wave 01 Supply:** `150 / 150` pre-inscribed AVIF children (0% team reserve)
- **Genesis Merkle Root (150):** `8e76d582e55e72bc20f7aafa852c13b3b52b2e7ccf94b47ff3ae94a96508718e`
- **Archive 3K Full-Trait Root (v2):** `e6572bea5bcfb475880d187062580e4c21c0692fbfa14465ce52a8326b4544d4`
- **ML-DSA-65 Pubkey SHA-256:** `62f087bee90a2ade2f05cd450b921641adc60a8c32211589952c77f85f6ef7a6`
- **Private Signing Keys:** Never stored in this repository. `keys/` and `*.local.json` are strictly `.gitignore`'d. Only public keys, Merkle roots, and signed manifests are committed.

## Quick Start

```bash
# Kit 01: Local ord 0.29.1 mock preview server (zero npm dependencies)
cd recursive-block-mural && npm test && npm run preview

# Kit 02: Verify NIST ML-DSA-65 v2 post-quantum manifest
cd pqc-provenance && npm install && npm test && npm run verify

# Kit 03: Compile VibeVaultERC721.sol v2 + run Cancun EVM & BIP-174 PSBT suite & demo UI
cd vibevault && npm install && npm test && npm run demo

# Kit 04: Run PQSB Ordinal Bunker test suite (zero npm dependencies)
cd pqsb-ordinal-bunker && npm test

# Kit 05: Run Bitcoin Block-Hash RNG test suite & verify any draw (zero npm dependencies)
cd btc-block-rng && npm test

# Kit 06 · Node.js 22.13+ · no keys for the local demo
node collab-portal/scripts/start.mjs
```

## Links

- **Website & 3,000 Archive:** https://ordvibehq.com
- **Live F◉UNDRY Launch:** https://ord.net/foundry/72c002ff-0cad-4ac3-984f-4051f5219d3e/vibe-coders-genesis
- **Verified Collection on ord.net:** https://ord.net/collection/vibe-coders-genesis
- **X / Twitter:** https://x.com/OrdVibeHQ

MIT Licensed. Built by [@OrdVibeHQ](https://x.com/OrdVibeHQ) / [TheSmokeDev](https://github.com/TheSmokeDev).
