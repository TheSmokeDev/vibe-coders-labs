# Kit 06 · Collab Portal

Give each partner one private link to check a winner list and lock accepted Bitcoin or EVM wallets. No wallet connection or signature. The local demo comes with two sample winners.

## Try it in three steps

1. **[Download Vibe Coders Labs](https://github.com/TheSmokeDev/vibe-coders-labs/archive/refs/heads/main.zip)**, unzip it and open the whole folder in Claude Code, Codex or Gemini CLI. Use Node.js 22.13 or newer with npm. Node 24 is a good choice.
2. **Paste this prompt** into your assistant.

   > Run the collab-portal skill locally.

3. **Open the demo link** it returns. Choose **Scan Free**, check the two green rows, tick the one-time confirmation and lock. Reload to see the receipt. Restart the demo to reset it.

The [skill](../.agents/skills/collab-portal/SKILL.md) comes with the project. No global install or account keys needed. If the assistant misses it, open the repository root, review and trust the folder if appropriate, then restart the assistant. You can also say “Read `.agents/skills/collab-portal/SKILL.md` and follow it for the local demo.” Claude Code also has [a project copy](../.claude/skills/collab-portal/SKILL.md).

### Prefer a terminal?

From the extracted repository root run these three commands, one at a time. On Windows use `npm.cmd` if PowerShell blocks `npm`.

```sh
cd collab-portal
npm ci --ignore-scripts
npm run dev
```

Open the **OPEN DEMO** address, normally `http://127.0.0.1:4319/`. Stop with **Ctrl+C**. If the port is busy, run `npm run dev -- 4320`. To run the same checks as the skill, use `npm run check`. It checks TypeScript, runs the offline tests and scans, locks and reloads a separate disposable demo.

**Try your branding** by creating `collab-portal/.env.local` with just these two public labels and restarting. Replace both examples.

```dotenv
WL_PROJECT_NAME="Orbit Club"
WL_REQUIRED_FOLLOW_ACCOUNT=OrbitClub
```

**Privacy and risk.** The demo simulates the sample wallets and X checks in memory. Other addresses can reach public blockchain services. Sheet imports contact Google. Use synthetic data for testing. Keep private invites, exported lists, keys and real participant data out of Git and assistant chats. Automated checks can flag legitimate people. Review each flag before locking. This is MIT-licensed software provided as is, without warranty. Review the code and use it at your own risk.

## Go live on your own Vercel project

1. **Choose the right folder.** Import your fork into Vercel. Set Root Directory to `collab-portal`, framework to Other and use the included `vercel.json`. Connect your own **private** Blob store. Check that the connection sets `BLOB_READ_WRITE_TOKEN` for production.
2. **Configure the server.** Add the following values in the hosting project's environment settings before deploying. A local file alone does not configure the host. See [.env.example](.env.example).

   | Setting | Value |
   | --- | --- |
   | `WL_PROJECT_NAME` and `WL_REQUIRED_FOLLOW_ACCOUNT` | Your name and one X handle without `@`. |
   | `WL_BASE_URL` | Your own HTTPS origin, such as `https://portal.example.org`. Use no path. |
   | `WL_HMAC_SECRET` and `WL_ADMIN_SECRET` | Two **different** random secrets. Run the generator below twice and keep both outputs private. |
   | `TWITTERAPI_IO_KEY` | Optional. Enables live X checks, which can cost money. Without it, follows stay unverified and standard locks can proceed. |
   | `WL_COLLAB_CUTOFF_ISO` | Optional future UTC deadline. Leave blank for seven days from each invite's creation. |

   ```sh
   node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
   ```

3. **Deploy and test privately.** In your local `collab-portal/.env.local` set `WL_BASE_URL` and `WL_ADMIN_SECRET` to the same values as the server. Keep the file private. Generate a test link from `collab-portal`, check the domain and branding, and try a preview scan before inviting partners.

```sh
node scripts/mint-collab-link.mjs "Partner DAO" 20
```

Use `btc` after the spot count for Bitcoin only. Adding `--one-shot` disables previews and consumes the link on one submission even if no rows pass. Send each link privately. Anyone with it can see its receipt. Standard links support repeat previews, then one final lock. Locking records a list for the organizer. It does not mint assets or update a separate website.

To export, set `WL_ADMIN_SECRET` and `WL_BASE_URL` in your **shell** first. Save the response somewhere private. This example uses a POSIX shell.

```sh
curl --fail --silent --show-error -H "Authorization: Bearer $WL_ADMIN_SECRET" "$WL_BASE_URL/api/wl/export?type=collabs" -o collabs.local.json
```

## Why Projects Use This

1. **Zero Wallet Connect, 1-2-3 Flow:** Mint a cryptographically signed 1-time link per partner (`node scripts/mint-collab-link.mjs "Partner DAO" 20`). They drag in a CSV/Alphabot export or paste a public Google Sheets link, run repeat **preview scans** within rate limits, and **Lock Once** when clean.
2. **Live On-Chain Anti-Sybil & Anti-Bot Graph (`server/wl/collab-auditor.ts`):**
   - **Bitcoin L1 (`bc1p` Taproot):** Full BIP-350 checksum validation, activity rules (strict `v2`: `2+` TXs incl. `1` spend, or `3+` TXs from `2+` distinct senders — review flagged wallets before final submission), co-spend detection, direct transfers, shared private funders, shared consolidators, shared private relays, cross-collab sybil shield, and 50-TX deep lookback.
   - **EVM (`0x`):** Strict EIP-55 checksum, contract-address blocking (EIP-7702 EOA safe), multi-chain mainnet activity checks across Ethereum + Arbitrum + Base, and cross-collab wallet + X-handle deduplication.
   - **X Follow & Account-Age Gate (`server/wl/x-follow.ts`):** Budget-capped follow verification with 6h cached snapshots + live relationship checks + `90+` day X account-age gate on `v2` links. Fails open as `pending` on API hiccups so an upstream outage never falsely cuts a real winner.
3. **Cold Vault Auto-Delegation — Zero Vault Connect (`server/wl/delegation.ts`):**
   - Real humans using a fresh `0x` burner wallet pass automatically if their active Cold Vault delegates to it on **Delegate.xyz v2** (Ethereum, Base, Arbitrum), **Delegate.xyz v1** (Ethereum), or **Warm.xyz v1** (Ethereum).
   - Strict **1 slot per Cold Vault** across the entire allowlist (blocks 1 vault spawning multiple farm burners).
   - **BTC Backup `0x` Voucher:** On strict `v2` BTC-only links, a brand-new `bc1p` wallet can be vouched by an active `0x` wallet (`10+` sent TXs incl. Ethereum mainnet), locked 1-to-1 so it can never vouch twice or claim its own EVM spot.
4. **Built-In Rescue Panel & Anti-Accidental-Burn Guardrail (`public/labs/collab-drop.html`):**
   - When a free scan flags rescuable winners (not following yet, misspelled X handle, or fresh `0x` burner), the portal pops up a **Rescue Panel** with **1-click copy-paste messages** containing your direct Follow link and `Delegate.xyz` / `Warm.xyz` instructions.
   - Rows with non-rescuable flags (`CO_SPEND_SYBIL`, `DIRECT_TRANSFER`, `CONTRACT_ADDRESS_BLOCKED`, `SINGLE_SENDER_DUST`, etc.) are strictly isolated and **never** placed into rescue messages.
   - **Lock Guardrail:** Automatically unchecks the one-time lock box and displays a prominent warning whenever red rows remain, preventing partners from accidentally burning spots before rescuing real humans.
5. **Public Pre-Checker + Provably Fair Bitcoin-Block Draw (`public/labs/fair-draw.html`):**
   - Included `/check` page so any community can pre-audit a winner list client-side before locking.

---

## Repository Structure

```text
collab-portal/
├── api/wl/
│   ├── brand.ts             # Public labels and follow status only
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
    ├── mint-collab-link.mjs         # CLI invite minter
    ├── dev-collab-drop-server.ts    # Isolated local sandbox server
    └── test-collab-dropbox.ts       # Offline scan, lock, branding and deadline tests
```

## License

MIT — built by [@OrdVibeHQ](https://x.com/OrdVibeHQ) / [TheSmokeDev](https://github.com/TheSmokeDev).
