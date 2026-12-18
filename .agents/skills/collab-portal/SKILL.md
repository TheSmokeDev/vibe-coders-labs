---
name: collab-portal
description: Set up and run a local Collab Portal with four practice entries, preview a team's branding or guide a requested live setup for a Bitcoin or EVM allowlist. Supports private prompts and a local file fallback.
---

# Collab Portal

Default to the local demo. Do the work in the user's project folder, never in a global skill directory. A demo needs no keys, wallet, hosting account or real entries.

## Start it for them

1. Check for Node.js 22.13+ and npm. If missing, help install Node.js LTS using the user's usual installer, or walk them through [the Node installer](https://nodejs.org/en/download) and verify both commands afterward. On Windows use `npm.cmd` and `npx.cmd`.
2. Look for `collab-portal/scripts/start.mjs` in the project, `scripts/start.mjs` inside the kit, or `scripts/start.mjs` beside this skill. If none exists, run `npx -y skills add TheSmokeDev/vibe-coders-labs/collab-portal -y` from the project folder and locate the new script under `.agents/skills/collab-portal` or the active assistant's project skills folder. Use the actual installed path, even if the assistant needs a restart for automatic discovery.
3. From the project folder, run `node "<path to scripts/start.mjs>"` as a managed process. This prepares a separate `collab-portal` app if needed, installs dependencies, runs the checks and starts a loopback server on an available port. Preserve any existing app and settings. If another folder has that name, use an empty project directory instead. Report and fix the actual failing step before claiming the demo works.
4. Verify the printed `OPEN DEMO` root loads the portal after redirects. Open that root for the user if local browser tools are available, otherwise give them a clickable link. Leave the process running. Share only the root URL without the invite query. Tell them “Click Scan Demo List. Correct Sam’s handle in the rescue panel and scan again. Review the two linked wallets before locking Alex and Sam. Restart for a fresh list.” Explain how to stop the process.

After showing the demo, offer to help set their project name and X handle. Never require this to try the portal. Use only the practice entries. The example has two winners and one simulated farmer using two wallets. To demonstrate imports, use Get Practice CSV or Try Practice Sheet after clearing the practice rows. Keep full Google Forms responses private. Only a separate public winners-only Google Sheet link or a CSV works for Forms responses. Other inputs can reach external services. Do not upload a real list, spend credits, deploy or send invites on a demo request.

## Show the two views

Give the organizer a clickable `/review` link on the printed demo origin and mention **Partner view**. When asked to demonstrate the inbox, use its synthetic records only. Ask for context, answer on the practice receipt, refresh, then confirm one approval and one decline. The regular four-entry walkthrough stays separate. Never send a DM or make a decision on a real submission as part of onboarding.

On a hosted project, point the organizer to `/collab-desk` on their own domain. Partners keep using their private receipt links. The organizer enters the admin key on their own site. Never request that key in chat. Explain that an approval updates the export and that publishing the final mint list is separate.

## Customize or go live only when requested

Work inside the prepared app folder, outside the installed skill. Run `npm run setup -- status` first. It reports which fields are set without showing values. Use authorized existing connections. Ask for only the missing public details and explain each in plain English. For a branding preview, just set the project name and X handle, then restart. No private keys needed.

- To fill an empty public field, run `node scripts/setup.mjs set WL_PROJECT_NAME "Orbit Club"`, `node scripts/setup.mjs set WL_REQUIRED_FOLLOW_ACCOUNT OrbitClub` or `node scripts/setup.mjs set WL_BASE_URL https://portal.example.org` with the user's values. Use safe argument handling. The URL is the HTTPS address of their portal, without a path.
- For a new live project, offer to generate the two random secrets locally with `npm run setup -- generate`. It fills only missing entries. For an existing deployment, keep the current secrets. Do not generate replacements. Use the hosting project's own private Blob connection. X verification is optional and can cost money.
- Ask whether they want a private prompt or to fill the file themselves. Never ask for secrets in chat. If they choose a secure prompt and the agent supports one, request one missing value at a time, saying what it is for and where it will be stored. In T3 Code use `request_secret` with `delivery: "file"` and use the resulting one-use path directly in `node scripts/setup.mjs private WL_ADMIN_SECRET "<one-use path>"`, substituting the intended field. Never display or log the file. Use an equivalent protected input on another host only if available. A normal chat question is not a private prompt.
- If they prefer to paste locally, the prompt is unavailable or they decline it, run `npm run setup -- init`. Open `.env.local` in their own editor without reading it into chat, or link to the file. Point out the exact empty line. Explain where to find its value, paste after `=`, save, then say “saved.” Run `npm run setup -- status` again. Do not print settings, terminal history, private links or full exports. Never commit settings.
- Hosting has separate settings. Walk them through the kit README, one field at a time. Use a supported private hosting integration when authorized, otherwise guide them through copying values themselves. Confirm the project, domain and deployment scope before publishing. Distinguish the running local demo from a live deployment. Review flagged rows before any real lock and remind them to use the open-source code at their own risk.
