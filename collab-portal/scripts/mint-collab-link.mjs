#!/usr/bin/env node
/**
 * 2-Second 1-Time Collab Invite Link Minter
 * Usage:
 *   node scripts/mint-collab-link.mjs "Kimi Boy / Wizards" 10
 *   node scripts/mint-collab-link.mjs "EMON / Bitcoin Frogs" 10 btc
 *   node scripts/mint-collab-link.mjs "Abious / Yuzo" 5 robinhood
 */
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'

function loadEnvLocal() {
  for (const rel of ['.env.local', '.env']) {
    const p = resolve(process.cwd(), rel)
    if (!existsSync(p)) continue
    for (const line of readFileSync(p, 'utf8').split(/\r?\n/)) {
      const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/.exec(line)
      if (!m) continue
      const k = m[1]
      let v = m[2].trim()
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
        v = v.slice(1, -1)
      }
      if (!process.env[k]) process.env[k] = v
    }
  }
}

loadEnvLocal()

const rawArgs = process.argv.slice(2)
const strictOneShot = rawArgs.includes('--one-shot') || rawArgs.includes('--strict-one-shot')
// New links default to the stricter activity rule (WL-v2). --legacy-activity opts out.
const strictActivity = !rawArgs.includes('--legacy-activity')
const KNOWN_FLAGS = new Set(['--one-shot', '--strict-one-shot', '--legacy-activity'])
const badFlag = rawArgs.find((a) => a.startsWith('--') && !KNOWN_FLAGS.has(a))
if (badFlag) {
  console.error(`Error: unknown flag ${badFlag} (known: ${[...KNOWN_FLAGS].join(', ')})`)
  process.exit(1)
}
const posArgs = rawArgs.filter((a) => !a.startsWith('--'))
const [community, spotsRaw, railRaw = 'any', expiresAtIso] = posArgs
if (!community || !spotsRaw) {
  console.error('Usage: node scripts/mint-collab-link.mjs "<Community Name>" <spots> [any|btc|robinhood] [expiresAtIso] [--one-shot]')
  process.exit(1)
}

if (!/^\d+$/.test(spotsRaw)) {
  console.error('Error: spots must be an integer between 1 and 100')
  process.exit(1)
}
const maxSpots = Number.parseInt(spotsRaw, 10)
if (!Number.isInteger(maxSpots) || maxSpots < 1 || maxSpots > 100) {
  console.error('Error: spots must be an integer between 1 and 100')
  process.exit(1)
}
const railNorm = String(railRaw).trim().toLowerCase()
if (!['any', 'btc', 'robinhood'].includes(railNorm)) {
  console.error('Error: rail must be one of: any, btc, robinhood')
  process.exit(1)
}

const adminSecret = process.env.WL_ADMIN_SECRET?.trim()
if (!adminSecret) {
  console.error('Error: WL_ADMIN_SECRET not found in environment or .env.local')
  process.exit(1)
}

const baseUrl = (process.env.WL_BASE_URL || 'https://ordvibehq.com').replace(/\/$/, '')
const res = await fetch(`${baseUrl}/api/wl/collab-mint`, {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${adminSecret}`,
  },
  body: JSON.stringify({
    community,
    maxSpots,
    rail: railRaw,
    ...(expiresAtIso ? { expiresAtIso } : {}),
    ...(strictOneShot ? { strictOneShot: true } : {}),
    ...(strictActivity ? { strictActivity: true } : {}),
  }),
})

const data = await res.json().catch(() => ({}))
if (!res.ok) {
  console.error(`Failed (${res.status}):`, data)
  process.exit(1)
}

console.log('\n=== 1-TIME COLLAB INVITE MINTED ===')
console.log(`Community : ${data.invite.community}`)
console.log(`Spots     : ${data.invite.maxSpots} GTD (${data.invite.maxSpots * 2} free mints)`)
console.log(`Rail      : ${data.invite.rail}`)
console.log(`Activity  : ${data.invite.activityRule ?? 'v1'}`)
console.log(`Deadline  : ${data.invite.deadlineLabel}`)
console.log(`Invite ID : ${data.invite.id}`)
console.log(`\n1-TIME URL:\n${data.url}`)
console.log(`\nCOPY-PASTE DM:\n${data.dmTemplate}\n`)
