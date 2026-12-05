# Vibe Coders Kit 04 — PQSB Ordinal Bunker (Opt-In Quantum Bunker Mode)

Open-source (**MIT-licensed**, zero npm dependencies) Ordinals-safe Quantum Bunker Mode toolkit built for **Vibe Coders: Genesis** (and any Bitcoin Ordinal) on top of **Practical Quantum Safe Bitcoin (`PQSB-segwit`)** by Espresso Systems & Prof. Ben Fisch (**unaffiliated**).

Wave 01 Vibe Coders mint and trade on normal Taproot (`bc1p...`) with **zero forced lock-in** — full Unisat, Xverse, Magic Eden, and `ord.net` F◉UNDRY liquidity. Kit 04 gives any holder the **opt-in choice** to move an Ordinal into a standard-relay **`PQSB-segwit` (`bc1q...`)** hash-based lock and **un-bunker back to Taproot (`bc1p...`)** whenever they want to sell, or **rotate** straight into a fresh PQSB vault.

> **EXPERIMENTAL & UNAUDITED WARNING:**
> Espresso Systems explicitly marks `PQSB` as **experimental and unaudited software**. Do not trust it with inscriptions or coins you cannot afford to lose. **NEVER** lock a collection Parent inscription (`#126739508`) while future waves remain to be inscribed — Kit 04 blocks Parent `#126739508` by default.

---

## Honest Threat Model (Read Before Using)

| Question | Straight Technical Answer |
|---|---|
| **Is a bunkered Ordinal safer *at rest* than a fresh `bc1q` P2WPKH?** | **No.** While unspent, any unused hash-committed address (`P2WPKH` or `P2WSH`) hides its public key behind a hash. Moving off **Taproot (`bc1p...`)** *does* remove the exposed-key-at-rest risk specific to Taproot outputs. |
| **Where does PQSB actually beat normal Bitcoin?** | **At spend time (in-flight mempool protection).** Spending a normal `bc1q`/`bc1p` exposes your elliptic-curve public key in the mempool, where a fast quantum computer could forge a competing spend. `PQSB-segwit` authorizes the spend via hash-based one-time openings bound to `BIP-143 SIGHASH_ALL` via a computational puzzle — **no soft fork required**. |
| **What happens when I un-bunker to sell?** | Un-bunkering moves your Ordinal back to your own Taproot (`bc1p...`) address so wallets & marketplaces can list it. Once back on Taproot, it returns to standard Taproot security. To stay quantum-locked across moves, use **`rotate`** to jump directly to a fresh PQSB `bc1q...` address. |
| **Can I list or trade a bunkered Ordinal directly?** | **No.** Unisat, Xverse, Magic Eden, and `ord.net` cannot spend or list a PQSB P2WSH UTXO yet. You must un-bunker first (`~1,072 vB` tx + local GPU/CPU solve). |
| **Can I use RBF if a spend gets stuck?** | **NO — RBF IS BANNED.** PQSB is a **one-time signature**. Grinding a second transaction with a higher fee reveals a second set of openings and breaks forgery security. Instead, rebroadcast the **identical saved hex** (`rebroadcast`) or **CPFP** from Output 0 (always exit to your own `bc1p...`, never straight to a buyer). |
| **Can I run the solver on Google Colab / cloud GPU?** | **NO.** PQSB solver job files contain your **secret scalars**. Kit 04 refuses cloud notebook environments (`COLAB_RELEASE_TAG`, etc.) — run on your **local GPU/CPU only**. |
| **Are security levels (80 / 87 / 88) quantum-adjusted?** | **No.** Espresso's level numbers measure **classical** forgery work (`2^-level` per try against in-flight forgery); unspent security is ~150-bit hash preimage resistance. |

---

## License Boundary (Zero Vendored Upstream Code)

As of December 2026 (`commit 944bc93`), [`EspressoSystems/PQSB`](https://github.com/EspressoSystems/PQSB) has **no LICENSE file** (`all rights reserved`).
Accordingly, **Kit 04 contains zero copied or vendored Espresso code.** Everything in `open-source/pqsb-ordinal-bunker/` is original MIT-licensed JavaScript that invokes the user's own local clone of `EspressoSystems/PQSB` as an external subprocess.

---

## Measured Local Hardware Benchmarks (`NVIDIA RTX 3090`, Native Windows CUDA 12.8)

Measured directly against `EspressoSystems/PQSB` (`commit 944bc93`, `search.cu` compiled natively for Ampere `sm_86` with CUDA 12.8 + VS 2022 Build Tools — **no WSL2 required**):

| Metric | Measured Result (`RTX 3090 24 GB`) |
|---|---|
| **Solver Throughput (`qsb2 p2wsh rate`)** | **`1.476 billion tries/sec`** (`4.29B` tries in `2.91s`) |
| **Level 80 (`PQSB-segwit`, 9 pos / 4 pins, `1,072 vB`)** | **`2.38s – 3.34s` GPU** (`2.70s – 3.98s` wall) |
| **Level 87 (`PQSB-segwit`, 8 pos / 6 pins, `1,089 vB`)** | **~`2.7 minutes`** (`2^37.79` expected tries) |
| **Level 88 (`PQSB-segwit`, 9 pos / 4 pins, `1,072 vB`)** | **~`10.8 minutes`** (`2^39.79` expected tries; matches Espresso mainnet block `978,542`) |

> **Native Windows CUDA tip:** Upstream `solver/search.cu` uses POSIX `clock_gettime(CLOCK_MONOTONIC, &t)` at `now_s()`. On native Windows (`nvcc -O3 -arch=sm_86 -allow-unsupported-compiler -o search.exe search.cu`), replacing `now_s()` with standard C++17 `std::chrono::steady_clock` compiles cleanly with zero WSL2 overhead.

---

## Quick Start

### 1. Run Kit 04's Isolated Test Suite (No Upstream Clone Needed)

```bash
cd open-source/pqsb-ordinal-bunker
npm test
```

Tests cover every Ordinals FIFO trap ("how you lose your Ordinal"): non-zero offset rejection, multi-inscription & Rune rejection, double-funded PQSB address rejection, Parent `#126739508` protection, RBF ban, identical-hex rebroadcast, AES-256-GCM vault tamper detection, cloud GPU secret-leak refusal, and public-data-only P2WSH PQSB verification.

### 2. Clone & Build Upstream `EspressoSystems/PQSB` Locally

```bash
git clone https://github.com/EspressoSystems/PQSB.git ~/pqsb
cd ~/pqsb/pqai-btc-everything/implementation-app
./solver/build.sh    # Linux / macOS / WSL2 (or nvcc -O3 -arch=sm_86 on Windows CUDA)
```

### 3. Bunker → Confirm → Un-Bunker (or Rotate)

Set your passphrase via `BUNKER_PASSPHRASE` (or `--passphrase-file <path>`) so it never leaks into shell history or process lists:

```bash
export BUNKER_PASSPHRASE="<12+ char passphrase>"

# 1. Create a fresh Level 88 PQSB-segwit lock & immediately encrypt it (.bunker.enc)
node src/cli.mjs init \
  --pqsb-dir ~/pqsb \
  --inscription <INSCRIPTION_ID> \
  --level 88 \
  --out ./my-coder.bunker.enc

# 2. Back up my-coder.bunker.enc in TWO offline locations BEFORE funding!

# 3. Run live Ordinals FIFO preflight (offset 0, 1 inscription, 0 runes, unused P2WSH, >= 30k sat buffer)
node src/cli.mjs preflight \
  --inscription <INSCRIPTION_ID> \
  --lock-address <bc1q...> \
  --buffer 30000 \
  --level 88

# 4. Print validated ord CLI & Sparrow Coin Control lock-in recipe
node src/cli.mjs lock-recipe \
  --inscription <INSCRIPTION_ID> \
  --lock-address <bc1q...> \
  --buffer 30000 \
  --fee-rate 5

# 5. Later, Un-Bunker back to your own Taproot (bc1p...) to sell/transfer
node src/cli.mjs exit \
  --vault ./my-coder.bunker.enc \
  --pqsb-dir ~/pqsb \
  --to <YOUR_OWN_bc1p...> \
  --fee 6500
```

### 4. Public-Data-Only Verification (Zero Secrets Required)

Anyone can verify a completed bunker cycle from public Bitcoin L1 transaction data alone, and cross-check it independently on **[quantum.espressosys.com](https://quantum.espressosys.com)**:

```bash
node src/cli.mjs verify-bunker \
  --funding-txid <LOCK_TXID> \
  --spend-txid <EXIT_TXID> \
  --before-satpoint <LOCK_TXID>:0:0 \
  --after-satpoint <EXIT_TXID>:0:0
```

---

## Live Bitcoin Mainnet Proof (Vibe Coder #2278 · `#126,973,979`)

Verified end-to-end on Bitcoin Mainnet using a single local **NVIDIA RTX 3090** (native Windows CUDA 12.8, zero WSL2, standard P2WSH mempool relay — zero miner deals, ~$2.42 total round-trip fees):

| Stage | On-Chain Receipt |
|---|---|
| **Inscription** | **Vibe Coder #2278** (`#126,973,979`) · `cf2f23e0f5503df42c15bf01068f7debe875b37f83ea920f0264b34f6ada7addi14` |
| **Lock TX (`bc1p` → Level 88 `PQSB-segwit` `bc1q`)** | [`a17e12fdbdaba6b72d5234a029736eddb6ffc668a8d4fb5328aee4fcbd182bbb`](https://mempool.space/tx/a17e12fdbdaba6b72d5234a029736eddb6ffc668a8d4fb5328aee4fcbd182bbb) (Confirmed Block `978,843` · `30,000` sats · `900`-sat fee) |
| **PQSB Bunker Address (Level 88 Pins)** | `bc1qddytwetyctqzuwgzh8l0m9fj0ack49cztk4jepa3gtqmjmnjruvsraccsa` |
| **Un-Bunker Exit TX (`bc1q` → `bc1p`)** | [`9188828235f2135895edceedf968a85641264cc8bb87c3b142837fbddc02957f`](https://mempool.space/tx/9188828235f2135895edceedf968a85641264cc8bb87c3b142837fbddc02957f) (Confirmed Block `978,845` · `1,072 vB` · `25,500` sats returned at offset `0` · `4,500`-sat fee · `2,062,960,033,792` tries in `1,475 s` GPU) |
| **Independent Explorer & Upstream PR** | [quantum.espressosys.com](https://quantum.espressosys.com) · [EspressoSystems/PQSB#5](https://github.com/EspressoSystems/PQSB/pull/5) · [Issue #3](https://github.com/EspressoSystems/PQSB/issues/3) |

Verify this live mainnet cycle yourself with zero secrets:

```bash
node src/cli.mjs verify-bunker \
  --funding-txid a17e12fdbdaba6b72d5234a029736eddb6ffc668a8d4fb5328aee4fcbd182bbb \
  --spend-txid 9188828235f2135895edceedf968a85641264cc8bb87c3b142837fbddc02957f \
  --before-satpoint a17e12fdbdaba6b72d5234a029736eddb6ffc668a8d4fb5328aee4fcbd182bbb:0:0 \
  --after-satpoint 9188828235f2135895edceedf968a85641264cc8bb87c3b142837fbddc02957f:0:0
```

---

## Attribution

- **PQSB Protocol & Paper:** *Practical Quantum Safe Bitcoin — Introspection Signatures: Hash-Based One-Time Signatures for Bitcoin Script* by Espresso Systems (Ben Fisch, Benedikt Bünz, et al., December 2026) — [github.com/EspressoSystems/PQSB](https://github.com/EspressoSystems/PQSB) · Explorer: [quantum.espressosys.com](https://quantum.espressosys.com)
- **Kit 04 Wrapper, Preflight, Vault & Verifier:** MIT License, Vibe Coders: Genesis (`@OrdVibeHQ`). Unaffiliated with Espresso Systems.
