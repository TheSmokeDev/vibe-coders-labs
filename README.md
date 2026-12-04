# Vibe Coders Labs (Open-Source Bitcoin Ordinals Toolkit)

Open-source Bitcoin L1, post-quantum provenance, and cross-chain Ordinals vault tooling built for **[Vibe Coders: Genesis](https://ordvibehq.com)** (Parent Inscription `#126739508`, ID `c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0`, live on [ord.net Fâ—‰UNDRY](https://ord.net/foundry/72c002ff-0cad-4ac3-984f-4051f5219d3e/vibe-coders-genesis)).

Zero VC tax. Zero IPFS dependencies. Fork it, audit it, inscribe it.

## Kits Included

| Kit | Folder | What It Does | Status |
| :--- | :--- | :--- | :--- |
| **01. Recursive Block Mural** | [`recursive-block-mural/`](./recursive-block-mural/) | `< 18 KB` self-contained HTML5 Canvas recursive inscription for `ord 0.29.1` (`/r/block/<QUERY>`). Reads live Bitcoin block header hex bytes on-chain, mutates graffiti palette and 32-byte Merkle entropy bars every block, and loads all 150 Genesis children recursively. Zero external URLs. | 15/15 tests passing |
| **02. NIST ML-DSA-65 Provenance** | [`pqc-provenance/`](./pqc-provenance/) | Real NIST FIPS 204 `ML-DSA-65` lattice signature over RFC 6962 SHA-256 Merkle roots for all 150 Genesis children and all 3,000 archive slots, bundled into a `69.8 KB` zero-network offline browser verifier (`output/pqc-verifier.html`). | 9/9 tests passing |
| **03. VibeVault Cross-Chain** | [`vibevault/`](./vibevault/) | Zero-IPFS Solidity ERC-721 (`VibeVaultERC721.sol`, `solc 0.8.39`) for Base (`8453`), Robinhood Chain (`4663`), and Ethereum (`1`) with on-chain BIP-350 Bech32m checksum validation on `burnAndClaim` plus a non-custodial unsigned-PSBT Bitcoin relayer (zero hot keys). | 11/11 EVM tests passing |

## Security & Provenance Receipts

- **Parent Inscription:** `#126739508` (`c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0`)
- **Wave 01 Supply:** `150 / 150` pre-inscribed AVIF children (0% team reserve)
- **Private Signing Keys:** Never stored in this repository. `pqc-provenance/keys/` is strictly `.gitignore`'d. Only public keys, Merkle roots, and signed manifests are committed.

## Quick Start

```bash
# Kit 01: Local ord 0.29.1 mock preview server (zero npm dependencies)
cd recursive-block-mural && npm test && npm run preview

# Kit 02: Verify NIST ML-DSA-65 post-quantum manifest
cd pqc-provenance && npm install && npm test

# Kit 03: Compile VibeVaultERC721.sol + run Cancun EVM suite & demo UI
cd vibevault && npm install && npm test && npm run demo
```

## Links

- **Website & 3,000 Archive:** https://ordvibehq.com
- **Live Fâ—‰UNDRY Launch:** https://ord.net/foundry/72c002ff-0cad-4ac3-984f-4051f5219d3e/vibe-coders-genesis
- **Verified Collection on ord.net:** https://ord.net/collection/vibe-coders-genesis
- **X / Twitter:** https://x.com/OrdVibeHQ

MIT Licensed. Built by [@OrdVibeHQ](https://x.com/OrdVibeHQ) / [TheSmokeDev](https://github.com/TheSmokeDev).
