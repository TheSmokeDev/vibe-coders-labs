# Kit 06: Collab Portal & Anti-Sybil Rescue Engine

**Zero-wallet-connect allowlist submission portal for Bitcoin Ordinals (`bc1p`) + EVM (`0x`) mints.**

Built for solo founders and collab managers who are done chasing Google Sheets, manually backtracing sybil farms, and losing legit winners to avoidable mistakes. Battle-tested live on **[Vibe Coders: Genesis](https://ordvibehq.com/collab)**.

**Ship first, talk second. MIT licensed — fork it, brand it, deploy it on Vercel in 2 minutes.**

---

## Why Projects Use This

1. **Zero Wallet Connect, 1-2-3 Flow:** Mint a cryptographically signed 1-time link per partner (`node scripts/mint-collab-link.mjs "Partner DAO" 20`). They drag in a CSV/Alphabot export or paste a public Google Sheets link, run unlimited **Free Scans**, and **Lock Once** when clean.
2. **Live On-Chain Anti-Sybil & Anti-Bot Graph (`server/wl/collab-auditor.ts`):**
   - **Bitcoin L1 (`bc1p` Taproot):** Full BIP-350 checksum validation, activity rules (strict `v2`: `2+` TXs incl. `1` spend, or `3+` TXs from `2+` distinct senders — real inscription collectors pass, single-sender dust farms get cut), co-spend detection, direct transfers, shared private funders, shared consolidators, shared private relays, cross-collab sybil shield, and 50-TX deep lookback.
   - **EVM (`0x`):** Strict EIP-55 checksum, contract-address blocking (EIP-7702 EOA safe), multi-chain mainnet activity checks across Ethereum + Arbitrum + Base, and cross-collab wallet + X-handle deduplication.
   - **X Follow & Account-Age Gate (`server/wl/x-follow.ts`):** Budget-capped follow verification with 6h cached snapshots + live relationship checks + `90+` day X account-age gate on `v2` links. Fails open as `pending` on API hiccups so an upstream outage never falsely cuts a real winner.
3. **Cold Vault Auto-Delegation — Zero Vault Connect (`server/wl/delegation.ts`):**
   - Real humans using a fresh `0x` burner wallet pass automatically if their active Cold Vault delegates to it on **Delegate.xyz v2** (Ethereum, Base, Arbitrum), **Delegate.xyz v1** (Ethereum), or **Warm.xyz v1** (Ethereum).
   - Strict **1 slot per Cold Vault** across the entire allowlist (blocks 1 vault spawning multiple farm burners).
   - **BTC Backup `0x` Voucher:** On strict `v2` BTC-only links, a brand-new `bc1p` wallet can be vouched by an active `0x` wallet (`10+` sent TXs incl. Ethereum mainnet), locked 1-to-1 so it can never vouch twice or claim its own EVM spot.
4. **Built-In Rescue Panel & Anti-Accidental-Burn Guardrail (`public/labs/collab-drop.html`):**
   - When a free scan flags rescuable winners (not following yet, misspelled X handle, or fresh `0x` burner), the portal pops up a **Rescue Panel** with **1-click copy-paste messages** containing your direct Follow link and `Delegate.xyz` / `Warm.xyz` instructions.
   - Confirmed sybils/bots (`CO_SPEND_SYBIL`, `DIRECT_TRANSFER`, `CONTRACT_ADDRESS_BLOCKED`, `SINGLE_SENDER_DUST`, etc.) are strictly isolated and **never** placed into rescue messages.
   - **Lock Guardrail:** Automatically unchecks the one-time lock box and displays a prominent warning whenever red rows remain, preventing partners from accidentally burning spots before rescuing real humans.
5. **Public Pre-Checker + Provably Fair Bitcoin-Block Draw (`public/labs/fair-draw.html`):**
   - Included `/check` page so any community can pre-audit a winner list client-side before locking.

---

## 2-Minute Local Quick Start

```bash
cd collab-portal
npm install

# Run all 41 automated Drop Box + anti-sybil + follow-budget + voucher gates (fully offline)
npm test

# Start an isolated local portal (in-memory store, throwaway HMAC secret, zero prod credentials)
npm run dev
```

`npm run dev` prints live localhost URLs for `/collab?t=...`, `/check`, and fresh test wallets so you can click through the full scan -> rescue -> re-scan -> lock flow locally in seconds.

---

## Deploy to Your Own Project (Vercel)

1. Copy `.env.example` to `.env.local` and set your project config (zero code edits needed):
   - `WL_PROJECT_NAME` — your collection / project name (updates Rescue Panel & winner nudge copy automatically)
   - `WL_REQUIRED_FOLLOW_ACCOUNT` — your project's X handle without `@` (updates BOTH backend follow verification AND frontend 1-click Follow buttons automatically!)
   - `WL_HMAC_SECRET` — 32 random bytes hex (`node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`)
   - `WL_ADMIN_SECRET` — strong bearer secret for minting links & exporting locked lists
   - `WL_ALLOWED_DOMAINS` — your domain(s), e.g. `myproject.xyz,www.myproject.xyz`
   - `WL_BASE_URL` — `https://myproject.xyz`
   - `BLOB_READ_WRITE_TOKEN` — Vercel Blob store token (private store)
   - `TWITTERAPI_IO_KEY` *(optional)* — enables live X follow & 90-day account-age checks
2. Deploy with `vercel --prod` (swap the logo/art in `public/labs/collab-drop.html` whenever you want custom branding).
3. Mint a 1-time link for any collab partner in 2 seconds:

```bash
# Any rail (BTC or EVM), 20 spots, strict WL-v2 activity by default
node scripts/mint-collab-link.mjs "Partner Community" 20

# Bitcoin-only 10 spots (enables backup 0x vouch box for fresh bc1p wallets)
node scripts/mint-collab-link.mjs "Ordinals Partner" 10 btc

# Strict 1-shot replacement link (disables preview scans)
node scripts/mint-collab-link.mjs "Partner Replacements" 5 any --one-shot
```

5. Export all clean locked BTC & EVM wallets anytime:

```bash
curl -H "Authorization: Bearer $WL_ADMIN_SECRET" https://yourproject.com/api/wl/export?type=collabs
```

---

## Repository Structure

```text
collab-portal/
├── api/wl/
│   ├── collab-drop.ts       # GET verify invite/receipt · POST free scan & atomic 1-time lock
│   ├── collab-mint.ts       # Admin HMAC invite link minter
│   ├── check-follows.ts     # Public /check follow checks & allowlisted Google Sheets CSV proxy
│   └── export.ts            # Admin export of all locked clean BTC & EVM wallets
├── server/wl/
│   ├── collab-auditor.ts    # Full BTC + EVM anti-sybil graph, activity, voucher & follow auditor
│   ├── collab-invite.ts     # Stateless HMAC-SHA256 signed invite tokens + revocation list
│   ├── collab-store.ts      # Atomic wallet-claim-before-burn Vercel Blob / memory store
│   ├── collab-registry.ts   # Optional static pre-loaded allowlist & handle deduplication
│   ├── delegation.ts        # Read-only Delegate.xyz v1/v2 + Warm.xyz + BIP-322 / ASSIGN verifier
│   ├── google-sheet.ts      # Safe plain-text public Google Sheets CSV fetcher (SSRF-hardened)
│   ├── verify-btc.ts        # BIP-350 Taproot + BIP-322 verification
│   ├── x-follow.ts          # Budget-capped X follow checker (6h snapshot + live relation checks)
│   ├── x-account-age.ts     # 90-day X account-age check
│   ├── rate-limit.ts        # Per-IP / per-invite sliding rate limiter
│   └── config.ts            # Strict EIP-55, domain/origin checks, admin bearer validation
├── public/labs/
│   ├── collab-drop.html     # Self-serve /collab UI + Rescue Panel + Lock Guardrail
│   └── fair-draw.html       # Public /check pre-checker + Bitcoin-block fair draw UI
└── scripts/
    ├── mint-collab-link.mjs         # 2-second CLI invite minter
    ├── dev-collab-drop-server.ts    # Isolated local sandbox server
    └── test-collab-dropbox.ts       # 41 automated security, budget, anti-sybil & voucher gates
```

## License

MIT — built by [@OrdVibeHQ](https://x.com/OrdVibeHQ) / [TheSmokeDev](https://github.com/TheSmokeDev).
