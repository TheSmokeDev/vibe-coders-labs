import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PARENT_ID = 'c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0';
const GENESIS_HEADER_PREFIX =
  '010000000000000000000000000000000000000000000000000000000000000000000000' +
  '3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a' +
  '29ab5f49ffff001d1dac2b7c';

function reverseHex(hex) {
  let out = '';
  for (let i = hex.length - 2; i >= 0; i -= 2) {
    out += hex.slice(i, i + 2);
  }
  return out;
}

function startPreviewServer() {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.join(__dirname, 'preview-server.mjs'), '--port', '0'], {
      cwd: __dirname,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGTERM');
      reject(new Error(`preview-server.mjs timed out starting. stdout=${stdout} stderr=${stderr}`));
    }, 8000);

    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString('utf8');
      const m = stdout.match(/http:\/\/127\.0\.0\.1:(\d+)/);
      if (m) {
        clearTimeout(timer);
        resolve({ child, port: Number.parseInt(m[1], 10), baseUrl: `http://127.0.0.1:${m[1]}` });
      }
    });

    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });

    child.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`preview-server.mjs exited early with code ${code}. stderr=${stderr}`));
    });
  });
}

function stopChild(child) {
  return new Promise((resolve) => {
    if (!child || child.exitCode !== null || child.killed) {
      resolve();
      return;
    }
    const forceTimer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        // already exited
      }
      resolve();
    }, 3000);

    child.once('exit', () => {
      clearTimeout(forceTimer);
      resolve();
    });
    child.kill('SIGTERM');
  });
}

async function run() {
  let passed = 0;
  const check = (label, fn) => {
    fn();
    passed++;
    console.log(`PASS: ${label}`);
  };
  const checkAsync = async (label, fn) => {
    await fn();
    passed++;
    console.log(`PASS: ${label}`);
  };

  const inscriptionPath = path.join(__dirname, 'inscription.html');
  const readmePath = path.join(__dirname, 'README.md');
  const serverPath = path.join(__dirname, 'preview-server.mjs');
  const pkgPath = path.join(__dirname, 'package.json');

  const inscription = fs.readFileSync(inscriptionPath, 'utf8');
  const readme = fs.readFileSync(readmePath, 'utf8');
  const serverSrc = fs.readFileSync(serverPath, 'utf8');
  const pkgSrc = fs.readFileSync(pkgPath, 'utf8');
  const testSrc = fs.readFileSync(__filename, 'utf8');

  const byteSize = Buffer.byteLength(inscription, 'utf8');
  check(`inscription.html size (${byteSize} bytes / ${(byteSize / 1024).toFixed(2)} KB) < 18 KB and < 20 KB`, () => {
    assert.ok(byteSize > 2000, 'inscription.html unexpectedly small');
    assert.ok(byteSize < 18 * 1024, `inscription.html exceeded 18 KB: ${byteSize} bytes`);
    assert.ok(byteSize < 20 * 1024, `inscription.html exceeded 20 KB: ${byteSize} bytes`);
  });

  check('inscription.html contains zero http:// or https:// external dependencies', () => {
    assert.equal(/https?:\/\//i.test(inscription), false, 'Found external http(s):// URL in inscription.html');
  });

  check('zero em-dashes or en-dashes in inscription.html, README.md, and kit source files', () => {
    const dashRe = /[\u2013\u2014]/;
    assert.equal(dashRe.test(inscription), false, 'Found em-dash or en-dash in inscription.html');
    assert.equal(dashRe.test(readme), false, 'Found em-dash or en-dash in README.md');
    assert.equal(dashRe.test(serverSrc), false, 'Found em-dash or en-dash in preview-server.mjs');
    assert.equal(dashRe.test(pkgSrc), false, 'Found em-dash or en-dash in package.json');
    assert.equal(dashRe.test(testSrc), false, 'Found em-dash or en-dash in test.mjs');
  });

  check('inscription.html references all required ord 0.29.1 recursive endpoints and Parent ID', () => {
    assert.ok(inscription.includes('/r/blockheight'), 'Missing /r/blockheight');
    assert.ok(inscription.includes('/r/blockhash/'), 'Missing /r/blockhash/');
    assert.ok(inscription.includes('/r/block/'), 'Missing /r/block/');
    assert.ok(inscription.includes('/r/children/'), 'Missing /r/children/');
    assert.ok(inscription.includes('/content/'), 'Missing /content/');
    assert.ok(inscription.includes(PARENT_ID), 'Missing Parent inscription ID');
  });

  check('README.md documents exact ord wallet inscribe --parent command and /r/block/<QUERY>', () => {
    assert.ok(readme.includes(`--parent ${PARENT_ID}`), 'Missing --parent command in README.md');
    assert.ok(readme.includes('/r/block/<QUERY>'), 'Missing /r/block/<QUERY> docs in README.md');
  });

  check('inscription.html hardening: AbortController, LRU block cache, O(1) header parse, Wave 02 pagination, self/non-image skip, bits tilt, bounded spray & drag release', () => {
    assert.ok(inscription.includes('AbortController'), 'Missing AbortController cancellation for rapid block stepping');
    assert.ok(inscription.includes('S.th=h') && inscription.includes('S.th+d'), 'Missing synchronous target-height stepping (S.th)');
    assert.ok(inscription.includes('BC=new Map()') && inscription.includes('BC.size>63') && inscription.includes('BC.delete(h),BC.set(h,blk)'), 'Missing bounded 64-entry LRU block cache');
    assert.ok(inscription.includes('raw.slice(0,180)') && inscription.includes('rw.slice(0,160)'), 'Missing O(1) 80-byte header prefix parsing');
    assert.equal(/\/\^\[0-9a-f\]\+\$\/i\.test\(rw\)/.test(inscription), false, 'Must not regex-scan multi-MB full block hex');
    assert.ok(inscription.includes('pg<100'), 'Pagination cap must support Wave 02 (3,000+ children)');
    assert.ok(inscription.includes('!==SELF') && inscription.includes('BAD=new Set()') && inscription.includes('!BAD.has(cid)'), 'Missing self-ID exclusion and non-image child skip');
    assert.ok(inscription.includes('b.bt&255'), 'Missing bits (b.bt) visual binding in drawWall');
    assert.ok(inscription.includes('CAP(S.pt,360)'), 'Missing particle array cap');
    assert.ok(inscription.includes('e.buttons&1') && inscription.includes('onpointercancel=onblur='), 'Missing iframe drag-release guard');
    assert.ok(inscription.includes('e.ctrlKey||e.metaKey||e.altKey'), 'Missing modifier-key guard on keyboard shortcuts');
  });

  const proc = await startPreviewServer();
  try {
    await checkAsync(`GET / returns HTTP 200 HTML with strict ord CSP (port ${proc.port})`, async () => {
      const res = await fetch(`${proc.baseUrl}/`);
      assert.equal(res.status, 200);
      assert.ok((res.headers.get('content-type') || '').includes('text/html'));
      const csp = res.headers.get('content-security-policy') || '';
      assert.ok(csp.includes("default-src 'self'"), 'Missing self-only CSP header');
      const body = await res.text();
      assert.equal(body, inscription);
    });

    let tipHeight = 0;
    await checkAsync('GET /r/blockheight returns HTTP 200 valid JSON integer', async () => {
      const res = await fetch(`${proc.baseUrl}/r/blockheight`);
      assert.equal(res.status, 200);
      assert.ok((res.headers.get('content-type') || '').includes('application/json'));
      const data = await res.json();
      assert.equal(typeof data, 'number');
      assert.ok(Number.isInteger(data) && data >= 900000);
      tipHeight = data;
    });

    let hash900000 = '';
    let hash899999 = '';
    await checkAsync('GET /r/blockhash/900000 returns HTTP 200 valid 64-char hex JSON string', async () => {
      const [res900, res899] = await Promise.all([
        fetch(`${proc.baseUrl}/r/blockhash/900000`),
        fetch(`${proc.baseUrl}/r/blockhash/899999`),
      ]);
      assert.equal(res900.status, 200);
      assert.equal(res899.status, 200);
      hash900000 = await res900.json();
      hash899999 = await res899.json();
      assert.match(hash900000, /^[0-9a-f]{64}$/);
      assert.match(hash899999, /^[0-9a-f]{64}$/);
      assert.notEqual(hash900000, hash899999);
    });

    await checkAsync('GET /r/block/900000 returns valid 80-byte+ Bitcoin block hex linked to block 899999', async () => {
      const res = await fetch(`${proc.baseUrl}/r/block/900000`);
      assert.equal(res.status, 200);
      assert.ok((res.headers.get('content-type') || '').includes('application/json'));
      const hex = await res.json();
      assert.equal(typeof hex, 'string');
      assert.match(hex, /^[0-9a-f]+$/);
      assert.ok(hex.length >= 162, `Expected >= 162 hex chars, got ${hex.length}`);
      const prevHashFromHeader = reverseHex(hex.slice(8, 72));
      assert.equal(prevHashFromHeader, hash899999, 'Block 900000 prevHash must link to block 899999');

      // Also verify /r/block/<hash> works identically
      const byHashRes = await fetch(`${proc.baseUrl}/r/block/${hash900000}`);
      assert.equal(byHashRes.status, 200);
      const byHashHex = await byHashRes.json();
      assert.equal(byHashHex, hex);
    });

    await checkAsync('GET /r/block/0 returns genuine Bitcoin Genesis 80-byte header prefix', async () => {
      const res = await fetch(`${proc.baseUrl}/r/block/0`);
      assert.equal(res.status, 200);
      const hex = await res.json();
      assert.ok(hex.startsWith(GENESIS_HEADER_PREFIX), 'Genesis block header mismatch');
    });

    let firstChildId = '';
    await checkAsync(`GET /r/children/${PARENT_ID} matches real ord 0.29.1 pagination (100/page -> 150 unique Genesis children)`, async () => {
      const res = await fetch(`${proc.baseUrl}/r/children/${PARENT_ID}`);
      assert.equal(res.status, 200);
      assert.ok((res.headers.get('content-type') || '').includes('application/json'));
      const data = await res.json();
      assert.ok(Array.isArray(data.ids));
      assert.equal(data.ids.length, 100, `Expected real ord page-0 size 100, got ${data.ids.length}`);
      assert.equal(data.more, true);
      assert.equal(data.page, 0);
      assert.match(data.ids[0], /^[0-9a-f]{64}i\d+$/);
      firstChildId = data.ids[0];

      // Verify ord-style pagination routes /0 and /1 match unpaged /r/children/:id and total 150 unique children
      const [p0Res, p1Res] = await Promise.all([
        fetch(`${proc.baseUrl}/r/children/${PARENT_ID}/0`),
        fetch(`${proc.baseUrl}/r/children/${PARENT_ID}/1`),
      ]);
      assert.equal(p0Res.status, 200);
      assert.equal(p1Res.status, 200);
      const p0 = await p0Res.json();
      const p1 = await p1Res.json();
      assert.deepEqual(p0, data);
      assert.equal(p0.ids.length, 100);
      assert.equal(p0.more, true);
      assert.equal(p0.page, 0);
      assert.equal(p1.ids.length, 50);
      assert.equal(p1.more, false);
      assert.equal(p1.page, 1);
      const allIds = [...p0.ids, ...p1.ids];
      assert.equal(new Set(allIds).size, 150, 'Expected 150 unique real Genesis child IDs across pages 0 and 1');
    });

    await checkAsync('GET /content/<childId> returns crisp HTTP 200 local SVG art with zero external URLs', async () => {
      const res = await fetch(`${proc.baseUrl}/content/${firstChildId}`);
      assert.equal(res.status, 200);
      assert.ok((res.headers.get('content-type') || '').includes('image/svg+xml'));
      assert.ok((res.headers.get('content-security-policy') || '').includes("default-src 'none'"));
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      const svg = await res.text();
      assert.ok(svg.includes('<svg') && svg.includes('</svg>'));
      assert.equal(/https?:\/\/(?!www\.w3\.org\/2000\/svg)/i.test(svg), false, 'Unexpected external URL in SVG');
    });

    await checkAsync('Out-of-range block height returns clean HTTP 404 JSON', async () => {
      const res = await fetch(`${proc.baseUrl}/r/block/${tipHeight + 500}`);
      assert.equal(res.status, 404);
      const err = await res.json();
      assert.equal(typeof err.error, 'string');
    });

    await checkAsync('Hardening: malformed URLs, /favicon.ico, 405 Allow, and overflow page', async () => {
      // Raw socket test for GET //[ HTTP/1.1 (must return 400 and keep server alive)
      const net = await import('node:net');
      const rawStatus = await new Promise((resolve, reject) => {
        const sock = net.connect(proc.port, '127.0.0.1', () => {
          sock.write('GET //[ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n');
        });
        let data = '';
        sock.on('data', (c) => { data += c.toString('utf8'); });
        sock.on('end', () => resolve(data.split('\r\n')[0] || ''));
        sock.on('error', reject);
      });
      assert.ok(rawStatus.includes('400'), `Expected 400 for malformed URL, got: ${rawStatus}`);

      const favRes = await fetch(`${proc.baseUrl}/favicon.ico`);
      assert.equal(favRes.status, 204);

      const postRes = await fetch(`${proc.baseUrl}/r/blockheight`, { method: 'POST' });
      assert.equal(postRes.status, 405);
      assert.ok((postRes.headers.get('allow') || '').includes('GET'));

      const overflowRes = await fetch(`${proc.baseUrl}/r/children/${PARENT_ID}/${'9'.repeat(320)}`);
      assert.equal(overflowRes.status, 400);

      // Server must still respond cleanly after fuzzing
      const aliveRes = await fetch(`${proc.baseUrl}/r/blockheight`);
      assert.equal(aliveRes.status, 200);
    });
  } finally {
    await stopChild(proc.child);
  }

  console.log(`\nALL ${passed} CHECKS PASSED. inscription.html = ${byteSize} bytes (${(byteSize / 1024).toFixed(2)} KB).`);
}

run().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});
