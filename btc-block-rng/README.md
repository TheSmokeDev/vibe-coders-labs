# Vibe Coders Kit 05 — Bitcoin Block-Hash Deterministic RNG (`@ordvibehq/btc-block-rng`)

Zero-dependency, **MIT-licensed**, provably fair deterministic raffle & allowlist selector seeded by a **future Bitcoin mainnet block hash**. Built for **Vibe Coders: Genesis** (`@OrdVibeHQ`) Wave 02 Lab Intern promotions so anyone on Earth can independently verify every single winner with one command. **Don't trust, verify.**

---

## How It Works (Zero Backroom Picks)

1. **Pre-Commit BEFORE the Bitcoin block mines (`commit`):**
   - Collect all eligible entrants (e.g. X handles who posted their Lab Intern card tagging `@OrdVibeHQ` before cutoff).
   - Normalize (default `handle` mode strips `@`, lowercases, and enforces strict X usernames `^[a-z0-9_]{1,15}$`; `raw` mode applies Unicode NFC and preserves case), deduplicate, and sort strictly by **UTF-8 byte order** so input ordering can never be manipulated.
   - Hash the compact UTF-8 JSON array (`JSON.stringify(canonicalEntries)` — no spaces, no trailing newline) to produce `entriesSha256`.
   - Publish `commitment.json` (containing `commitmentSha256`, `entriesSha256`, `drawId`, `winnerCount`, `normalizeMode`, and the **future unmined Bitcoin block height** `targetBlockHeight`) publicly on X / GitHub **before** block `#targetBlockHeight` is mined.
2. **Wait for Bitcoin to mine `#targetBlockHeight` (`draw`):**
   - Nobody can predict a future Bitcoin mainnet block hash before it is mined.
   - Wait **3–6 confirmations** after `#targetBlockHeight` mines (to rule out 1-block shallow reorgs), then compute the domain-separated 256-bit seed:
     ```text
     SHA-256(
       "VIBE-CODERS-BTC-BLOCK-RNG-V1\n" +
       "drawId:<drawId>\n" +
       "blockHeight:<targetBlockHeight>\n" +
       "blockHash:<64-char-lowercase-hex>\n" +
       "entriesSha256:<64-char-lowercase-hex>"
     )
     ```
   - Select up to `winnerCount` winners via **exact 256-bit rejection-sampled Fisher-Yates** (`SHA-256(seed || uint64BE(counter))`, zero modulo bias).
   - If fewer entrants exist than `winnerCount`, every unique entrant is promoted cleanly.
3. **Anyone Verifies in 5 Seconds (`verify`):**
   - Clone this MIT repo, download `commitment.json` + `result.json`, and run one command to confirm `VERIFIED OK` — checking the Bitcoin block hash live against **both** `mempool.space` and `blockstream.info` (`--online`), or against your own Bitcoin Core node (`--block-hash <hex>`).
   - Check that the printed `commitmentSha256` matches the hash posted publicly **before** block `#targetBlockHeight` was mined.

---

## Quick Start (Node.js >= 20, Zero `npm install` Needed)

### 1. Pre-Commit Before Cutoff Block Mines
```bash
node src/cli.mjs commit \
  --entries interns.txt \
  --draw-id vibe-coders-wave02-intern-rng \
  --block 980200 \
  --winners 100 \
  --out commitment.json
```
Publish `commitment.json` and post `commitmentSha256` + `targetBlockHeight` publicly **before** block `#980200` mines.

### 2. Run the Draw After Block `#980200` Mines
Fetch and cross-verify the block hash automatically from **both** `mempool.space` and `blockstream.info`:
```bash
node src/cli.mjs draw \
  --commitment commitment.json \
  --online \
  --out result.json \
  --csv winners.csv
```
Or pass the block hash offline from your own Bitcoin Core node:
```bash
node src/cli.mjs draw \
  --commitment commitment.json \
  --block-hash 000000000000000000... \
  --out result.json \
  --csv winners.csv
```

### 3. Verify Independently (For Community Members)
Live dual-explorer verification (requires **both** `mempool.space` and `blockstream.info` to agree):
```bash
node src/cli.mjs verify \
  --result result.json \
  --commitment commitment.json \
  --online
```
Or offline against your own Bitcoin Core node:
```bash
node src/cli.mjs verify \
  --result result.json \
  --commitment commitment.json \
  --block-hash $(bitcoin-cli getblockhash 980200)
```

Outputs `VERIFIED OK` (exit code `0`) if and only if:
- `commitment.json` passes its own `commitmentSha256` integrity check (always compare the printed `commitmentSha256` against the timestamped pre-block post),
- `entriesSha256` matches the canonical UTF-8 byte-sorted entrant list byte-for-byte,
- `blockHash` matches Bitcoin mainnet block `#targetBlockHeight` on both explorers (`--online`) or your supplied `--block-hash` (if you pass `--skip-chain-check`, the headline explicitly reads `MATH ONLY VERIFIED (CHAIN NOT CHECKED)`), and
- Re-running the unbiased 256-bit Fisher-Yates shuffle reproduces every deterministic field (`seedSha256`, `prngBlocksConsumed`, `winnersSha256`, and the exact ranked `winners` array).

---

## Cross-Language Determinism Spec (Python / Rust / Go Verifiers)

Every field below is verified 100% bit-identical across independent Node.js and Python stdlib implementations:

- **`entriesSha256`:** `SHA-256(UTF-8(compact_json_array))` — e.g. Python `json.dumps(entries, separators=(',', ':'), ensure_ascii=False).encode('utf-8')`, sorted strictly by UTF-8 bytes.
- **`commitmentSha256`:** `SHA-256(UTF-8(compact_json))` with exact key order: `protocol`, `drawId`, `targetBlockHeight`, `winnerCount`, `normalizeMode`, `entryCount`, `entriesSha256`.
- **`winnersSha256`:** `SHA-256(UTF-8(compact_json_array_of_winner_entry_strings))` in rank order (`#1..#K`).
- **PRNG stream (`nextIntBelow(span)`):**
  - If `span == 1`, return `0` immediately **without** consuming a PRNG block.
  - Otherwise, compute `limit = 2^256 - (2^256 % span)`, read `value = uint256_BE(SHA-256(seed_32_bytes || uint64_BE(counter)))` incrementing `counter` from `0`, accept the first `value < limit`, and return `value % span`.
- **Fisher-Yates partial shuffle (`k = min(winnerCount, n)`):**
  - Initialize `pool = list(canonicalEntries)`.
  - For `i` in `0 .. k - 1`: `offset = nextIntBelow(n - i)`; swap `pool[i]` and `pool[i + offset]`; `winner[rank = i + 1] = pool[i]`.

---

## Honest Threat Model

| Attack Vector | Protected? | Technical Explanation |
|---|---|---|
| **Organizer secretly re-rolling until friends win** | **Prevented (with pre-block post)** | When `commitmentSha256` and `targetBlockHeight` are posted publicly *before* the block mines, the output is mathematically fixed once mined. Always compare `verify`'s printed `commitmentSha256` against the timestamped pre-block post. |
| **Organizer reordering `entries.txt` to shift indices** | **Prevented** | Entrants are always normalized, deduplicated, and sorted by UTF-8 bytes before hashing and shuffling. Input file order has zero effect. |
| **Organizer silently modifying entrants after seeing the hash** | **Detected via pre-block hash** | Changing even one character changes `entriesSha256` and `commitmentSha256`, which no longer matches the timestamped pre-block post. |
| **Modulo bias favoring early entrants** | **Prevented** | Uses exact 256-bit rejection sampling (`value < 2^256 - (2^256 % span)`), giving provably uniform inclusion probability `k / n` (`1 / n` at every rank). |
| **Single rogue/down block explorer** | **Prevented** | `--online` fetches `mempool.space` and `blockstream.info` in parallel and fails closed unless both respond and agree (or verify offline against your own Bitcoin Core node with `--block-hash`). |
| **1-block shallow reorg** | **Mitigated** | `--online` checks confirmation depth and warns if `< 6` confirmations (or if tip height is unavailable); organizers should wait 3–6 confirmations before publishing final winners. |
| **Bitcoin miner withholding a block to bias the raffle** | **Economically impractical** | Grinding one reroll costs forfeiting a full Bitcoin mainnet block reward (`3.125 BTC` + tx fees) for a free-mint allowlist spot. |
| **Organizer omitting a valid post *before* publishing `commitment.json`** | **Publicly auditable** | Because `commitment.json` lists every included handle publicly *before* the target block mines, anyone can confirm their handle is included before the draw locks. |

---

## Run Tests
```bash
npm test
# or directly:
node test.mjs
```

## License
MIT — Copyright (c) 2026 Vibe Coders: Genesis (`@OrdVibeHQ`). Free for any Ordinals, Bitcoin, or community builder to audit, fork, and reuse.
