# Collab Portal

Give partners one private link to check winners and lock the list. No wallet connection. Free and open source.

## Have an AI agent?

**Paste this into Claude Code, Codex or Gemini CLI. Your agent handles the setup.**

```text
Install and run the skill from TheSmokeDev/vibe-coders-labs/collab-portal and walk me through setup.
```

The agent gets the app, installs its dependencies, runs the checks and opens the demo or gives you a link. **The demo runs on your computer. No API keys or wallet connection needed.** Your agent can also help you add your project name and X handle.

## Watch the walkthrough

https://github.com/user-attachments/assets/4b3ea9fa-355e-4c27-ac35-ccb45ff0f378

[Watch or download SmokeDev’s 64-second MP4](https://raw.githubusercontent.com/TheSmokeDev/vibe-coders-labs/main/walkthroughs/collab-portal.mp4) · [Captions](https://github.com/TheSmokeDev/vibe-coders-labs/blob/main/walkthroughs/collab-portal.srt) · [Report a bug or suggest an improvement](https://github.com/TheSmokeDev/vibe-coders-labs/issues/new)

## Try the organizer dashboard

After starting the demo, choose **Try organizer inbox** or open `/review` on the printed local address. Sample entries are ready and no key is needed for practice.

1. Choose **Ask partner** on one entry. Pick a question about the draw, funding or whether the winners are different people.
2. Open **Partner view**. Answer on the private receipt. The partner sees only their own submission and can reply once per question.
3. Refresh the inbox. Check the payments, review the reply and choose **Approve** or **Decline**. A final confirmation is required. The partner can refresh their receipt to see the outcome.

**Partners** opens when your inbox is clear. Search by partner or contact, filter by outcome and open a list for its draw proof, exclusion reasons and decision history. The accepted count is shown against the original spot limit. **Copy recap** gives you a short summary without wallet addresses or notes. The totals above the filters cover all submitted lists.

**Inbox** puts replies first. Pick a request, check the evidence and confirm your decision. The next matching request opens automatically. Only requested reviews appear here. **History** links past decisions to the right list. Press / to search, J or K to move, and Esc to go back.

For a deployed project, the founder uses **`/collab-desk`** with their existing `WL_ADMIN_SECRET`. Keep that key private. Partners always use their own invite. Standard invites can request review of a Bitcoin payment flag before locking. A review request grants no allocation. Only the organizer can decide it.

The inbox groups related entries and shows transaction dates, directions, amounts and output counts when recorded. It checks for conflicting claims and prioritizes partner answers. Opening it does not call paid X services. Approval rechecks activity and any enabled X requirements, which can use credits. The visible inbox refreshes every two minutes, and **Lock** clears the session. The portal sends no messages automatically.

Funding can have a legitimate explanation. Verify the original draw and transaction before deciding. A pending case stays out of the mint export until approved. An approval updates the receipt and export without a code change. If you've already exported, regenerate the file and update your mint platform separately.

## See who gets a spot

Click **Scan Demo List**. The four practice entries are already loaded.

- **Alex passes** on the first scan.
- **Sam has a typo.** Copy the rescue message, then click **Use @demo_sam in demo** and **Scan Free** again. The portal never sends the message for you.
- **One simulated farmer entered twice.** Both Bitcoin wallets were inputs to the same transaction. The demo blocks those two entries. On a real list, inspect the transaction before deciding what the connection means.

When you're ready, confirm and lock the two green winners. Reload to see the receipt. Restart the demo to reset the list. Standard invites allow repeat scans before you lock. One-shot replacements skip previews.

## Import a winner list

**CSV** · Drag and drop the file. The portal reads the handles and wallets and fills the table. For a practice run, choose **Get Practice CSV**, then **Clear All** and drop the file into the box.

**Google Forms** · Open the responses in Google Sheets. Copy only the winning handles and wallets into a separate public Sheet. Paste that Sheet's link into the portal, or export a winners-only CSV instead. Keep the full response spreadsheet private. The form link itself won't import.

To try the same import without sharing data, click **Clear All** and **Try Practice Sheet**. This local example uses simulated Google Sheets data. Check the parsed rows before scanning.

## Install the skill yourself

Run this once in your project folder with [Node.js](https://nodejs.org/en/download) 22.13+ and npm installed.

```sh
npx -y skills add TheSmokeDev/vibe-coders-labs/collab-portal -y
```

Then ask your agent to **“Run the collab-portal skill and walk me through setup.”** If the skill hasn't appeared yet, reopen the project or ask your agent to read `.agents/skills/collab-portal/SKILL.md`. On Windows, use `npx.cmd` or `npm.cmd` if PowerShell blocks a command.

<details>
<summary>Prefer to run it without an agent?</summary>

After the install command above, run this from the same project folder.

```sh
node .agents/skills/collab-portal/scripts/start.mjs
```

If you already have this repository, run `node collab-portal/scripts/start.mjs` from its root. Open the **OPEN DEMO** address printed in your terminal. Press **Ctrl+C** to stop.

</details>

## Make it yours

Tell your agent **“Use my project name and X handle. Walk me through going live, one step at a time.”** You can preview your branding without keys.

**Keep keys out of chat.** If you want your agent to help save a key, it can use a supported private prompt. Otherwise, ask it to open `collab-portal/.env.local` in your editor. It will tell you which line to fill in and where to get that value. Paste after `=`, save and say **“saved.”** The agent can check which fields are filled without showing their contents.

<details>
<summary>Setting up without an agent</summary>

In the `collab-portal` folder, run `npm run setup -- init`. Open the new `.env.local` file in your editor. If the file already exists, the setup keeps it.

```dotenv
WL_PROJECT_NAME="Orbit Club"
WL_REQUIRED_FOLLOW_ACCOUNT=OrbitClub
```

Replace both examples, save and restart. Run `npm run setup -- status` to check the fields. Only the labels above affect the local demo. When you go live, add the hosting settings below.

</details>

**Use at your own risk.** We open source our tools so everyone can experiment, build and have fun. Review the code and test with sample data first. The demo simulates its sample winners and X checks. Other addresses can reach public blockchain services. Sheet imports contact Google. Keep invites, lists and keys private. Review flagged entries before locking. The software comes without warranty.

## Go live on your own Vercel project

1. **Choose the right folder.** Import your fork into Vercel. Set Root Directory to `collab-portal`, framework to Other and use the included `vercel.json`. Connect your own **private** Blob store. Check that the connection sets `BLOB_READ_WRITE_TOKEN` for production.
2. **Configure the server.** Add the following values in the hosting project's environment settings before deploying. A local file alone does not configure the host. See [.env.example](.env.example).

   | Setting | Value |
   | --- | --- |
   | `WL_PROJECT_NAME` and `WL_REQUIRED_FOLLOW_ACCOUNT` | Your name and one X handle without `@`. |
   | `WL_BASE_URL` | Your own HTTPS origin, such as `https://portal.example.org`. Use no path. |
   | `WL_HMAC_SECRET` and `WL_ADMIN_SECRET` | For a new deployment, generate both locally as described below. Keep existing secrets when reconnecting. |
   | `TWITTERAPI_IO_KEY` | Optional. Enables live X checks, which can cost money. Without it, follows stay unverified and standard locks can proceed. |
   | `WL_COLLAB_CUTOFF_ISO` | Optional future UTC deadline. Leave blank for seven days from each invite's creation. |

   For a **new** project, run `npm run setup -- generate` in `collab-portal`. This fills the two empty secret fields in `.env.local` without printing them. Copy them into the matching Vercel fields privately. For an **existing** project, use its current values. Your local settings stay on your computer.

3. **Deploy and test privately.** In `collab-portal/.env.local` make sure `WL_BASE_URL` and `WL_ADMIN_SECRET` match the server. Keep the file private. Generate a test link from `collab-portal`, check the domain and branding, and try a preview scan before inviting partners.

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
│   ├── collab-desk.ts       # Authenticated review and decisions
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
    ├── test-collab-desk.ts         # Synthetic review workflow checks
    ├── mint-collab-link.mjs         # CLI invite minter
    ├── dev-collab-drop-server.ts    # Isolated local sandbox server
    └── test-collab-dropbox.ts       # Offline scan, lock, branding and deadline tests
```

## License

MIT — built by [@OrdVibeHQ](https://x.com/OrdVibeHQ) / [TheSmokeDev](https://github.com/TheSmokeDev).
