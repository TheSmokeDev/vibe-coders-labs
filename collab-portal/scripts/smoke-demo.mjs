// Run a disposable demo on an OS-assigned port. Never consume the user's demo link.
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { createInterface } from 'node:readline'

const child = spawn(process.execPath, ['--import', 'tsx', 'scripts/dev-collab-drop-server.ts', '0'], {
  env: { ...process.env, WL_PROJECT_NAME: 'Test Club', WL_REQUIRED_FOLLOW_ACCOUNT: 'TestClub' },
  stdio: ['ignore', 'pipe', 'inherit'],
})
const exit = once(child, 'exit')
const timer = setTimeout(() => child.kill(), 30000)
try {
  const lines = createInterface({ input: child.stdout })
  const [first] = await Promise.race([once(lines, 'line'), exit.then(() => [''])])
  const origin = first.match(/^OPEN DEMO\s+(http:\/\/127\.0\.0\.1:\d+)\/$/)?.[1]
  assert.ok(origin, 'Demo did not start')
  const page = await fetch(origin)
  const token = new URL(page.url).searchParams.get('t')
  assert.ok(token)
  const samples = (await page.text()).match(/name="demo-wallets" content="([^"]+)"/)?.[1].split(',')
  assert.equal(samples?.length, 2)
  const endpoint = origin + '/api/wl/collab-drop'
  const read = () => fetch(endpoint + '?t=' + encodeURIComponent(token)).then(r => r.json())
  const brand = await fetch(origin + '/api/wl/brand').then(r => r.json())
  assert.deepEqual(brand, {
    projectName: 'Test Club', requiredFollow: '@TestClub', followEnabled: true,
    followIntentUrl: 'https://x.com/intent/follow?screen_name=TestClub',
  })
  assert.deepEqual((await read()).brand, brand)
  for (const path of ['/collab', '/check', '/draw']) {
    const res = await fetch(origin + path)
    assert.equal(res.status, 200)
    assert.ok(res.headers.has('content-security-policy'))
    assert.ok((await res.text()).includes('<title>'))
  }
  const rawText = `@demo_alex,${samples[0]}\n@demo_sam,${samples[1]}`
  const submit = extra => fetch(endpoint, {
    method: 'POST', headers: { 'content-type': 'application/json', origin },
    body: JSON.stringify({ token, rawText, ...extra }),
  }).then(r => r.json())
  const firstScan = await submit({ mode: 'scan', rawText: rawText.replace('@demo_sam', '@demo_sma') })
  assert.equal(firstScan.scan.clean.length, 1)
  assert.equal(firstScan.scan.blocked[0].code, 'HANDLE_NOT_FOUND')
  assert.equal((await read()).used, false)
  const { scan } = await submit({ mode: 'scan' })
  assert.equal(scan.clean.length, 2)
  assert.equal((await read()).used, false)
  const { receipt } = await submit({
    proofUrl: 'https://example.org/demo', confirmedOneTime: true, expectCleanRows: [1, 2],
  })
  assert.equal(receipt.cleanCount, 2)
  assert.equal((await read()).used, true)
  console.log('Demo passed. Typo flagged, corrected, rescanned and both winners locked. Receipt verified.')
} finally {
  clearTimeout(timer)
  child.kill()
  await exit
}
