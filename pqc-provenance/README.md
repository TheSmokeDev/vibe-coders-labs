# Vibe Coders Post-Quantum Provenance Kit (NIST FIPS 204 ML-DSA-65)

Open-source cryptographic provenance toolkit for **Vibe Coders: Genesis** on Bitcoin Ordinals.

This kit builds deterministic SHA-256 binary Merkle commitments over all **150 on-chain Wave 01 Genesis children** and all **3,000 archive slots**, signs the canonical provenance manifest with a real **NIST FIPS 204 `ML-DSA-65`** lattice keypair via audited pure-JS [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum), verifies everything from the CLI, and compiles a **100% self-contained single-file HTML verifier** (`output/pqc-verifier.html`) that executes real `ML-DSA-65` verification in any browser with zero external network requests.

## Honest Bitcoin Disclosure

Read this carefully before citing or sharing this kit:

- **What this IS:** Real **NIST FIPS 204 `ML-DSA-65`** (formerly CRYSTALS-Dilithium3, NIST Security Category 3 / 192-bit lattice security) post-quantum provenance signing and verification. The resulting signed manifest (`output/provenance-pqc-manifest.json`) and standalone browser verifier (`output/pqc-verifier.html`) are ready to be inscribed as child inscriptions under **Parent `#126739508`** (`c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0`).
- **What this is NOT:** This kit does **NOT** claim that BIP-360, OP_CAT, or post-quantum signature opcodes are activated on Bitcoin mainnet today. Bitcoin L1 UTXO spending still relies on Taproot/Schnorr (secp256k1). This manifest provides **application-layer and inscription-layer post-quantum provenance**, binding the canonical parent inscription, creator vault, 150 Genesis inscriptions, and 3,000-slot archive today under a NIST-standardized post-quantum signature so collectors and indexers can verify collection authenticity even in a post-quantum future.

## Key Security Warning

> **CRITICAL: NEVER COMMIT `keys/` OR `ml-dsa-65-secret.local.json` TO GIT.**
>
> Running `npm run sign` creates `keys/ml-dsa-65-secret.local.json` containing the 4,032-byte `ML-DSA-65` private signing key. `.gitignore` explicitly blocks `keys/`, `*.local.json`, and `node_modules/`. Always verify `git status` before pushing, and back up your production signing key offline in cold storage.

## On-Chain Anchors Committed

| Field | Value |
| --- | --- |
| Protocol | `vibecoders-pqc-provenance-v1` |
| Signature Algorithm | `NIST-FIPS-204-ML-DSA-65` (`@noble/post-quantum`) |
| Parent Inscription | `#126739508` |
| Parent Inscription ID | `c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0` |
| Creator Vault | `bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6` |
| Wave 01 Genesis Tree | 150 children from `src/data/genesis-collection.json` (sorted by `coderNumber`) |
| Full Archive Tree | 3,000 slots from `public/data/catalog-3k.json` (sorted by `n`) |
| ML-DSA-65 Public Key Size | `1,952` bytes (`3,904` hex chars) |
| ML-DSA-65 Secret Key Size | `4,032` bytes (`8,064` hex chars, local only) |
| ML-DSA-65 Signature Size | `3,309` bytes (`6,618` hex chars) |

## Quick Start

```bash
cd open-source/pqc-provenance
npm install
npm run sign       # Generate/load ML-DSA-65 keypair and write output/provenance-pqc-manifest.json
npm run verify     # Recompute both Merkle roots from live JSON files and verify ML-DSA-65 + proofs
npm run build:web  # Bundle @noble/post-quantum + manifest into output/pqc-verifier.html
npm test           # Run full automated cryptographic + tamper + Merkle + HTTP test suite
```

To pin verification against a known creator public key SHA-256 fingerprint (protecting against self-signed key substitution):

```bash
node src/verify.mjs --expected-fingerprint <64-char-public-key-sha256>
```

To inspect the standalone interactive browser verifier locally:

```bash
npm run demo       # Serves output/ at http://127.0.0.1:4302/ (override with --port <num>)
```

You can also open `output/pqc-verifier.html` directly in a browser with zero server required.

## Cryptographic Specification

### 1. Canonical JSON Serialization (`src/merkle-core.mjs`)

Every object is serialized deterministically with recursively sorted UTF-16 object keys and zero extraneous whitespace:

- **Genesis leaf record** (all 150 items sorted ascending by `coderNumber`):
  `{ coderNumber, contentType, id, inscription, sat, traits: { ...sortedKeys } }`
- **Archive 3k leaf record** (all 3,000 items sorted ascending by `n`):
  `{ ak, n, s, t }`
- **Signed manifest payload**:
  `{ algorithm, archive3kMerkleRoot, archiveCount, createdAt, creatorVault, genesisCount, genesisMerkleRoot, parentInscriptionId, parentInscriptionNumber, protocol }`

### 2. Domain-Separated SHA-256 Binary Merkle Tree (`src/merkle.mjs`)

To prevent leaf/internal-node second-preimage ambiguity (RFC 6962 style):

- **Leaf hash:** `SHA-256( 0x00 || UTF-8(canonicalJson(record)) )`
- **Internal node hash:** `SHA-256( 0x01 || leftBytes(32) || rightBytes(32) )`
- **Odd node rule:** An unpaired trailing node at any tree level is promoted unchanged to the next level (no self-duplication).
- **Inclusion proof format:** Array of `{ position: "left" | "right", hash: "<64-hex>" }` steps from leaf up to root.

Sample inclusion proofs embedded in `output/provenance-pqc-manifest.json`:

- **Genesis tree (`genesisMerkleRoot`):** `#20` (first Wave 01 child) and `#2993` (last Wave 01 child).
- **Archive 3k tree (`archive3kMerkleRoot`):** `#20`, `#1500` (sealed archive slot), and `#2993`.

### 3. NIST FIPS 204 `ML-DSA-65` Signature (`src/sign.mjs` & `src/verify.mjs`)

- Signs `UTF-8(canonicalJson(payload))` using `ml_dsa65.sign(payloadBytes, secretKey)`.
- Verifies using `ml_dsa65.verify(signatureBytes, payloadBytes, publicKey)`.
- `src/verify.mjs` exits `0` only if all bindings, both freshly recomputed Merkle roots, the 3,309-byte `ML-DSA-65` signature, and every embedded sample inclusion proof pass. Any single-bit mutation exits `1`.

## Files Included

| Path | Purpose |
| --- | --- |
| `src/merkle-core.mjs` | Pure-JS + SubtleCrypto canonical JSON, hex, SHA-256, and Merkle proof verifier (shared by Node and browser) |
| `src/merkle.mjs` | Node `node:crypto` binary Merkle tree builder, inclusion proof generator, and dataset loaders |
| `src/sign.mjs` | NIST FIPS 204 `ML-DSA-65` keygen/loader and signed manifest generator |
| `src/verify.mjs` | Independent CLI verifier checking live datasets, Merkle roots, proofs, and `ML-DSA-65` signature |
| `src/web-verifier-client.mjs` | Browser client app running live `ML-DSA-65` verification, tamper test, and Merkle proof inspector |
| `src/build-web-verifier.mjs` | `esbuild` bundler outputting standalone `output/pqc-verifier.html` |
| `demo/server.mjs` | Minimal local HTTP server for testing `output/` on `--port` (default `4302`) |
| `output/provenance-pqc-manifest.json` | Signed PQC provenance manifest with public key, signature, Merkle roots, and sample proofs |
| `output/pqc-verifier.html` | Self-contained dark streetwear browser verifier (~65 KB, zero external assets) |
| `test.mjs` | Automated Node test suite verifying signing, CLI exit codes, tamper detection, Merkle proofs, and typography rules |

## License

MIT
