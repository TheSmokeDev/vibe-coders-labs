---
name: collab-portal
description: Install, test and start the local Kit 06 Collab Portal demo in Vibe Coders Labs when a user wants to try the partner allowlist flow or preview their own project name and X handle.
---

# Run Collab Portal locally

1. Find `collab-portal/package.json` in this repository and work inside `collab-portal`. Confirm Node.js 22.13+ and npm. Use `npm.cmd` on Windows. Run `npm ci --ignore-scripts` on a fresh download. Reuse an existing working install. If the folder has custom dependency changes, preserve them.
2. Run `npm run check` and verify the type check, tests and disposable demo all pass. The demo test starts and stops its own server. Report the failing step if any check fails. No wallet, API key, private list or .env file is needed. For custom labels set only `WL_PROJECT_NAME` and `WL_REQUIRED_FOLLOW_ACCOUNT` on the demo process when provided.
3. Start `npm run dev` as a managed local process. If the port is busy, try `npm run dev -- 4320` or another available port. Verify the printed `OPEN DEMO` loopback root returns the portal after redirects. Leave that process running for the user. Give them the root URL without the invite query, how to stop the process, and instructions to scan the two sample winners, tick the confirmation and lock once. Restarting clears the demo.

The demo uses simulated results for its sample winners. Other inputs can reach external services. Keep secrets, real entries and private URLs out of chat and Git. This skill only starts the local demo. For requested hosting, follow the kit README and use the team's own accounts. A demo request does not authorize publishing, billing, sending invitations or operating a live list. Remind the user to review the code and use it at their own risk.
