# Vibe Coders Post-Quantum Provenance Kit v2 (NIST FIPS 204 ML-DSA-65)

Open-source (MIT-licensed) cryptographic provenance toolkit for **Vibe Coders: Genesis** on Bitcoin Ordinals.

This kit builds deterministic SHA-256 binary Merkle commitments over all **150 final on-chain Wave 01 Genesis children** and the **3,000-slot full-trait archive snapshot**, signs the canonical v2 provenance manifest with a real **NIST FIPS 204 `ML-DSA-65`** lattice keypair using auditable, ACVP-tested pure-JS [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) (`^0.7.1`, self-audited at `0.6.1` and QuantaKrypto-reviewed through `0.7.1`; not independently audited by a third-party firm), verifies everything from the CLI with strict positional Merkle binding, and compiles a **100% self-contained single-file HTML verifier** (`output/pqc-verifier.html`) enforced by SHA-256 CSP digests with zero `'unsafe-inline'` and zero external network requests.

## Honest Bitcoin Disclosure

Read this carefully before citing or sharing this kit:

- **What this IS:** Real **NIST FIPS 204 `ML-DSA-65`** (formerly CRYSTALS-Dilithium3, NIST Security Category 3 / AES-192 equivalent security) post-quantum provenance signing and verification with FIPS 204 domain-separation `context` (`vibecoders-pqc-provenance-v2`). The signed manifest (`output/provenance-pqc-manifest.min.json`) and standalone browser verifier (`output/pqc-verifier.html`) are ready to be inscribed as child inscriptions under **Parent `#126739508`** (`c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0`).
- **Pre-Inscription Trust Note:** Until the signed manifest is inscribed on Bitcoin L1 as a verified child of Parent `#126739508`, verifying from a website or downloaded HTML file relies on checking the creator's `ML-DSA-65` public key SHA-256 fingerprint out-of-band (`--expected-fingerprint`). Once inscribed under Parent `#126739508`, Bitcoin L1 parent-child provenance binds the key permanently.
- **Wave 01 vs Archive 3k Scope:** All **150 Wave 01 Genesis** inscriptions are final on Bitcoin L1 (`genesisMerkleRoot` is permanent). The **3,000-slot archive** root (`archive3kMerkleRoot`) commits all full traits for currently revealed slots plus **203 `Classified` Legendary/Tribute slots** reserved for Wave 02+ reveal. When Wave 02+ Legendaries/Tributes are finalized, a superseding manifest signed by this same `ML-DSA-65` key unveils those 203 slots while proving the 150 Genesis root and revealed traits were never altered.
- **What this is NOT:** This kit does **NOT** claim that BIP-360 (`P2MR`, currently Draft), `OP_CAT`, or post-quantum signature opcodes are activated on Bitcoin mainnet today. Bitcoin L1 UTXO spending still relies on Taproot/Schnorr (secp256k1). This manifest provides **application-layer and inscription-layer post-quantum provenance**.

## Key Security Warning

> **CRITICAL: NEVER COMMIT `keys/` OR `ml-dsa-65-secret.local.json` TO GIT.**
>
> Running `npm run sign` creates `keys/ml-dsa-65-secret.local.json` containing the 32-byte FIPS 204 seed (`seedHex`) and the 4,032-byte expanded `ML-DSA-65` private signing key. `.gitignore` explicitly blocks `keys/`, `*.local.json`, and `node_modules/`. Always verify `git status` before pushing, and back up your production signing seed offline in cold storage.

## On-Chain Anchors Committed

| Field | Value |
| --- | --- |
| Manifest Version | `2` |
| Protocol & FIPS 204 Context | `vibecoders-pqc-provenance-v2` |
| Signature Algorithm | `NIST-FIPS-204-ML-DSA-65` (`@noble/post-quantum` `^0.7.1`) |
| Parent Inscription | `#126739508` |
| Parent Inscription ID | `c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0` |
| Creator Vault | `bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl6` |
| Wave 01 Genesis Tree | 150 final on-chain children (`data/genesis-collection.json`, sorted by `coderNumber`) |
| Full Archive Tree | 3,000 full-trait slots (`data/catalog-3k.json`, sorted by `n`; includes 203 Classified Wave 02+ slots) |
| ML-DSA-65 Public Key Size | `1,952` bytes (`3,904` hex chars) |
| ML-DSA-65 Seed / Secret Key Size | `32` byte seed / `4,032` byte expanded secret key (local only) |
| ML-DSA-65 Signature Size | `3,309` bytes (`6,618` hex chars) |

## Quick Start

Works both inside the parent monorepo and as a standalone clone (datasets are bundled in `data/`):

```bash
cd open-source/pqc-provenance
npm install
npm run verify     # Recompute both Merkle roots from live JSON files and verify ML-DSA-65 + positioned proofs
npm test           # Run full isolated automated test suite (writes only to OS temp dir, never mutates output/)
npm run sign       # Load/generate ML-DSA-65 keypair and write output/provenance-pqc-manifest(.min).json
npm run build:web  # Bundle @noble/post-quantum + manifest into SHA-256 CSP output/pqc-verifier.html
```

To pin verification against the creator public key SHA-256 fingerprint (protecting against self-signed key substitution):

```bash
node src/verify.mjs --expected-fingerprint <64-char-public-key-sha256>
```

To inspect the standalone interactive browser verifier locally:

```bash
npm run demo       # Serves output/ at http://127.0.0.1:4302/ with exact SHA-256 CSP headers
```

You can also open `output/pqc-verifier.html` directly in a browser with zero server required.

## Inscribing on Bitcoin L1 as a Child of Parent `#126739508`

Use the compact minified file `output/provenance-pqc-manifest.min.json` to minimize Bitcoin blockspace fees:

```bash
ord wallet inscribe \
  --parent c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0 \
  --file output/provenance-pqc-manifest.min.json \
  --fee-rate 2
```

(Or upload `output/provenance-pqc-manifest.min.json` via `ord.net/foundry` Parent-Child Inscribe from the Taproot wallet holding Parent `#126739508`, verifying that Parent `#126739508` returns to your vault.)

## Cryptographic Specification (v2)

### 1. Canonical JSON Serialization (`src/merkle-core.mjs`)

Every object is serialized deterministically with recursively sorted UTF-16 object keys (RFC 8785 / JCS style) and zero extraneous whitespace:

- **Genesis leaf record** (all 150 items sorted ascending by `coderNumber`):
  `{ coderNumber, contentType, id, inscription, sat, traits: { ...sortedKeys } }`
- **Archive 3k leaf record** (all 3,000 items sorted ascending by `n`, omitting undefined fields):
  `{ ak, bg?, cat?, ex, gl, hd, ho, hs, id?, img, insc?, n, rr?, s, t }`
- **Signed manifest payload** (exact 10-key allowlist):
  `{ algorithm, archive3kMerkleRoot, archiveCount, createdAt, creatorVault, genesisCount, genesisMerkleRoot, parentInscriptionId, parentInscriptionNumber, protocol }`

### 2. Domain-Separated SHA-256 Binary Merkle Tree (`src/merkle.mjs`)

To prevent leaf/internal-node second-preimage ambiguity (RFC 6962 style):

- **Leaf hash:** `SHA-256( 0x00 || UTF-8(canonicalJson(record)) )`
- **Internal node hash:** `SHA-256( 0x01 || leftBytes(32) || rightBytes(32) )`
- **Odd node rule:** An unpaired trailing node at any tree level is promoted unchanged to the next level (no self-duplication).
- **Positioned inclusion proof verification:** Both Node (`verifyPositionedInclusionProof`) and browser (`verifyPositionedInclusionProofDetailedAsync`) derive the exact sequence of expected `left`/`right` sibling hops from `(leafIndex, leafCount)` and reject any forged index, wrong hop direction, or extra/missing step.

### 3. NIST FIPS 204 `ML-DSA-65` Signature (`src/sign.mjs` & `src/verify.mjs`)

- Signs `UTF-8(canonicalJson(payload))` using pure FIPS 204 ML-DSA with explicit context binding:
  `ml_dsa65.sign(payloadBytes, secretKey, { context: UTF-8("vibecoders-pqc-provenance-v2") })`
- Verifies using:
  `ml_dsa65.verify(signatureBytes, payloadBytes, publicKey, { context: UTF-8("vibecoders-pqc-provenance-v2") })`
- `src/verify.mjs` exits `0` only if all bindings, both freshly recomputed Merkle roots, the 3,309-byte `ML-DSA-65` signature, and every positioned sample inclusion proof pass. Any single-bit mutation exits `1`.

## Files Included

| Path | Purpose |
| --- | --- |
| `LICENSE` | Standard MIT License |
| `data/` | Bundled `genesis-collection.json` and `catalog-3k.json` snapshots for standalone clones |
| `src/merkle-core.mjs` | Pure-JS + SubtleCrypto canonical JSON, hex, SHA-256, and positioned Merkle verifier |
| `src/merkle.mjs` | Node `node:crypto` binary Merkle tree builder, inclusion proof generator, and dataset loaders |
| `src/sign.mjs` | NIST FIPS 204 `ML-DSA-65` keygen/loader (with 32B seed retention) and signed v2 manifest generator |
| `src/verify.mjs` | Independent CLI verifier checking live datasets, Merkle roots, positioned proofs, and `ML-DSA-65` |
| `src/web-verifier-client.mjs` | Browser client running live `ML-DSA-65` verification, tamper test, and positioned proof inspector |
| `src/build-web-verifier.mjs` | `esbuild` bundler emitting standalone `output/pqc-verifier.html` with strict SHA-256 CSP digests |
| `demo/server.mjs` | Minimal local HTTP server serving `output/` with matching SHA-256 CSP & traversal protections |
| `output/provenance-pqc-manifest.json` | Pretty-printed signed v2 PQC provenance manifest |
| `output/provenance-pqc-manifest.min.json` | Minified signed v2 manifest optimized for low-fee Bitcoin L1 inscription |
| `output/pqc-verifier.html` | Self-contained offline dark streetwear browser verifier (~77 KB, zero external requests, zero `unsafe-inline`) |
| `test.mjs` | Isolated automated Node test suite (uses OS temp dir so `output/` is never mutated by tests) |

## License

MIT (see [LICENSE](./LICENSE))
