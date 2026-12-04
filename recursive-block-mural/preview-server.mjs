import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const PARENT_ID = 'c0de2afc06f0489ea5328e1f24c7af006ffc777dca83267a713d8374824bdfc2i0';
export const DEFAULT_TIP = 932420;

const GENESIS_HASH = '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f';
const GENESIS_HEADER_HEX =
  '01000000' +
  '0000000000000000000000000000000000000000000000000000000000000000' +
  '3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a' +
  '29ab5f49' +
  'ffff001d' +
  '1dac2b7c';

const INSCRIPTION_PATH = path.join(__dirname, 'inscription.html');
const COLLECTION_CANDIDATES = [
  path.resolve(__dirname, '../../src/data/genesis-collection.json'),
  path.resolve(__dirname, 'genesis-collection.json'),
  path.resolve(__dirname, '../pqc-provenance/data/genesis-collection.json'),
];

function loadGenesisCollection() {
  try {
    const collectionPath = COLLECTION_CANDIDATES.find((p) => fs.existsSync(p));
    if (!collectionPath) {
      throw new Error('genesis-collection.json not found');
    }
    const raw = fs.readFileSync(collectionPath, 'utf8');
    const parsed = JSON.parse(raw);
    const items = Array.isArray(parsed.items) ? parsed.items : [];
    const byId = new Map();
    for (const item of items) {
      if (item && typeof item.id === 'string') {
        byId.set(item.id, item);
      }
    }
    return {
      ids: items.map((item) => item.id).filter(Boolean),
      byId,
    };
  } catch {
    const fallbackIds = [
      'b399bc06d26f1e6ec3e15e93f3f1b5d6b61ba8e5db87ec423d897a0db0fbf2e9i17',
      'f827f9978e0c9a1186dd3abb3e96403dbfbcc491a11504ac789c89ac6c33894fi4',
      '22ab4102a9281875369edc7ac1c38e1cff6f1b9ac7675469d76a4272d29ea2b0i13',
      '2252689d144663fe987f1ff0f1029b451a57e67c320e16bab0f6666d9a7e67fdi11',
    ];
    return { ids: fallbackIds, byId: new Map() };
  }
}

function sha256Buf(input) {
  return crypto.createHash('sha256').update(input).digest();
}

function reverseHexBytes(hex) {
  let out = '';
  for (let i = hex.length - 2; i >= 0; i -= 2) {
    out += hex.slice(i, i + 2);
  }
  return out;
}

function u32leHex(val) {
  const buf = Buffer.allocUnsafe(4);
  buf.writeUInt32LE(val >>> 0, 0);
  return buf.toString('hex');
}

function encodeVarIntHex(n) {
  if (n < 0xfd) {
    return n.toString(16).padStart(2, '0');
  }
  if (n <= 0xffff) {
    const b = Buffer.allocUnsafe(3);
    b[0] = 0xfd;
    b.writeUInt16LE(n, 1);
    return b.toString('hex');
  }
  const b = Buffer.allocUnsafe(5);
  b[0] = 0xfe;
  b.writeUInt32LE(n >>> 0, 1);
  return b.toString('hex');
}

const hashToHeight = new Map([[GENESIS_HASH, 0]]);
const MAX_HASH_CACHE = 4096;

export function blockHashForHeight(height) {
  if (height === 0) return GENESIS_HASH;
  const digest = sha256Buf(`ord-0.29.1-mock-blockhash:${height}`).toString('hex');
  const hash = '0000000000000000000' + digest.slice(0, 45);
  if (hashToHeight.size >= MAX_HASH_CACHE) {
    hashToHeight.clear();
    hashToHeight.set(GENESIS_HASH, 0);
  }
  hashToHeight.set(hash, height);
  return hash;
}

export function blockHexForHeight(height) {
  const tagHex = Buffer.from(`VIBECODERS/ORD0.29.1/#${height}`, 'utf8').toString('hex');
  const scriptLen = (tagHex.length / 2).toString(16).padStart(2, '0');
  const coinbaseTx =
    '02000000' + // tx version
    '01' + // 1 input
    '0000000000000000000000000000000000000000000000000000000000000000' + // prevout null
    'ffffffff' + // prevout index
    scriptLen +
    tagHex +
    'ffffffff' + // sequence
    '01' + // 1 output
    '00f2052a01000000' + // value
    '00' + // empty scriptPubKey placeholder
    '00000000'; // locktime

  if (height === 0) {
    return GENESIS_HEADER_HEX + '01' + coinbaseTx;
  }

  const seedA = sha256Buf(`ord-0.29.1-mock-block-a:${height}`);
  const seedB = sha256Buf(`ord-0.29.1-mock-block-b:${height}`);
  const version = (0x20000000 | ((seedA[0] & 0x3f) << 14)) >>> 0;
  const prevHashInternal = reverseHexBytes(blockHashForHeight(height - 1));
  const merkleRootInternal = seedB.toString('hex');
  const jitter = (seedA.readUInt16LE(2) % 360) - 180;
  const timestamp = (1231006505 + height * 600 + jitter) >>> 0;
  const bits = (0x17020000 | seedA.readUInt16LE(4)) >>> 0;
  const nonce = seedA.readUInt32LE(6);
  const txCount = 240 + (seedA.readUInt16LE(10) % 3600);

  return (
    u32leHex(version) +
    prevHashInternal +
    merkleRootInternal +
    u32leHex(timestamp) +
    u32leHex(bits) +
    u32leHex(nonce) +
    encodeVarIntHex(txCount) +
    coinbaseTx
  );
}

function escapeXml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderChildSvg(id, item) {
  const digest = sha256Buf(`vibe-art:${id}`);
  const palettes = [
    ['#ff9f1c', '#ff3b30', '#1c140d'],
    ['#ff2a54', '#ffd166', '#1b0d12'],
    ['#00f0ff', '#ff2e97', '#0a161b'],
    ['#b8ff00', '#00f5d4', '#10180a'],
    ['#b55cff', '#ff4ecd', '#140e1d'],
  ];
  const [acc, sec, bgDark] = palettes[digest[0] % palettes.length];
  const name = item?.name || `Vibe Coder ${id.slice(0, 6)}`;
  const rank = item?.rarityRank ? `RANK #${item.rarityRank}/150` : 'GENESIS CHILD';
  const inscr = item?.inscription ? `#${item.inscription}` : id.slice(0, 10);
  const traits = item?.traits || {};
  const category = String(traits.category || 'CODER').toUpperCase();
  const head = String(traits.head || 'ANON').toUpperCase();
  const hoodie = String(traits.hoodie || 'DARK MODE ONLY').toUpperCase();
  const hoodUp = String(traits.hood || 'Up').toLowerCase() === 'up';
  const glowing = String(traits.glowing_eyes || 'No').toLowerCase() === 'yes';
  const eyes = String(traits.eyes || 'angry').toLowerCase();
  const mouth = String(traits.mouth || 'grin').toLowerCase();

  const eyeFill = glowing ? '#ffffff' : acc;
  const eyeGlow = glowing ? `filter="url(#glow)"` : '';
  let eyesSvg = `<rect x="192" y="216" width="46" height="16" rx="2" fill="${eyeFill}" ${eyeGlow}/>` +
    `<rect x="274" y="216" width="46" height="16" rx="2" fill="${eyeFill}" ${eyeGlow}/>`;
  if (eyes === 'angry') {
    eyesSvg =
      `<polygon points="188,210 242,222 238,236 192,230" fill="${eyeFill}" ${eyeGlow}/>` +
      `<polygon points="324,210 270,222 274,236 320,230" fill="${eyeFill}" ${eyeGlow}/>`;
  } else if (eyes === 'stoned' || eyes === 'smug') {
    eyesSvg =
      `<rect x="190" y="222" width="48" height="10" fill="${eyeFill}" ${eyeGlow}/>` +
      `<rect x="274" y="222" width="48" height="10" fill="${eyeFill}" ${eyeGlow}/>`;
  } else if (eyes === 'covered' || eyes === 'display') {
    eyesSvg =
      `<rect x="176" y="208" width="160" height="32" rx="4" fill="#09090b" stroke="${acc}" stroke-width="4"/>` +
      `<rect x="188" y="220" width="136" height="8" fill="${sec}" ${eyeGlow}/>`;
  }

  let mouthSvg = `<path d="M214 276 Q256 296 298 276" fill="none" stroke="#f4f1ea" stroke-width="6" stroke-linecap="round"/>`;
  if (mouth === 'fangs' || mouth === 'teeth') {
    mouthSvg =
      `<rect x="210" y="270" width="92" height="18" rx="3" fill="#09090a" stroke="#f4f1ea" stroke-width="3"/>` +
      `<polygon points="222,272 230,287 238,272" fill="#f4f1ea"/>` +
      `<polygon points="274,272 282,287 290,272" fill="#f4f1ea"/>`;
  } else if (mouth === 'frown' || mouth === 'angry') {
    mouthSvg = `<path d="M216 286 Q256 264 296 286" fill="none" stroke="#f4f1ea" stroke-width="6" stroke-linecap="round"/>`;
  }

  const hoodPath = hoodUp
    ? `<path d="M114 490 L132 238 C136 126 192 92 256 92 C320 92 376 126 380 238 L398 490 Z" fill="#131317" stroke="${acc}" stroke-width="6"/>`
    : `<path d="M118 490 L146 334 C180 310 332 310 366 334 L394 490 Z" fill="#131317" stroke="${acc}" stroke-width="6"/>`;

  const bars = [];
  for (let i = 0; i < 16; i++) {
    const h = 16 + (digest[i] % 74);
    bars.push(
      `<rect x="${28 + i * 29}" y="${486 - h}" width="18" height="${h}" fill="${i % 3 === 0 ? sec : acc}" opacity="0.22"/>`,
    );
  }

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">
  <defs>
    <radialGradient id="bg" cx="50%" cy="42%" r="68%">
      <stop offset="0%" stop-color="${acc}" stop-opacity="0.34"/>
      <stop offset="52%" stop-color="${bgDark}" stop-opacity="0.96"/>
      <stop offset="100%" stop-color="#09090a"/>
    </radialGradient>
    <filter id="glow" x="-40%" y="-40%" width="180%" height="180%">
      <feGaussianBlur stdDeviation="5" result="b"/>
      <feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
    </filter>
  </defs>
  <rect width="512" height="512" fill="#09090a"/>
  <rect width="512" height="512" fill="url(#bg)"/>
  ${bars.join('')}
  <g opacity="0.16" stroke="#f4f1ea" stroke-width="1">
    <line x1="0" y1="64" x2="512" y2="64"/>
    <line x1="0" y1="128" x2="512" y2="128"/>
    <line x1="0" y1="192" x2="512" y2="192"/>
    <line x1="0" y1="256" x2="512" y2="256"/>
    <line x1="0" y1="320" x2="512" y2="320"/>
    <line x1="0" y1="384" x2="512" y2="384"/>
  </g>
  ${hoodPath}
  <circle cx="256" cy="232" r="90" fill="#1d1b1a" stroke="#f4f1ea" stroke-opacity="0.3" stroke-width="4"/>
  ${eyesSvg}
  ${mouthSvg}
  <rect x="132" y="362" width="248" height="44" fill="#09090a" stroke="${sec}" stroke-width="3"/>
  <text x="256" y="392" text-anchor="middle" fill="${sec}" font-family="ui-monospace,Menlo,Consolas,monospace" font-size="18" font-weight="700" letter-spacing="1">${escapeXml(hoodie.slice(0, 18))}</text>
  <rect x="14" y="14" width="484" height="48" fill="#09090a" fill-opacity="0.92" stroke="${acc}" stroke-width="2.5"/>
  <text x="28" y="45" fill="#f4f1ea" font-family="ui-monospace,Menlo,Consolas,monospace" font-size="22" font-weight="700" letter-spacing="1">${escapeXml(name.toUpperCase())}</text>
  <text x="484" y="45" text-anchor="end" fill="${acc}" font-family="ui-monospace,Menlo,Consolas,monospace" font-size="18" font-weight="700">${escapeXml(rank)}</text>
  <rect x="14" y="432" width="484" height="66" fill="#09090a" fill-opacity="0.94" stroke="#f4f1ea" stroke-opacity="0.3" stroke-width="2"/>
  <text x="28" y="460" fill="${acc}" font-family="ui-monospace,Menlo,Consolas,monospace" font-size="18" font-weight="700" letter-spacing="1">${escapeXml(category)} // ${escapeXml(head.slice(0, 18))}</text>
  <text x="28" y="485" fill="#d4cfc7" font-family="ui-monospace,Menlo,Consolas,monospace" font-size="16">PARENT #126739508 // ${escapeXml(inscr)}</text>
</svg>`;
}

function send(req, res, status, contentType, body, extraHeaders = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(req.method === 'HEAD' ? undefined : buf);
}

export function createPreviewServer(options = {}) {
  const tipHeight = Number.isInteger(options.tipHeight) ? options.tipHeight : DEFAULT_TIP;
  const collection = loadGenesisCollection();

  // Pre-seed tip hash in lookup cache so querying tip by hash always works immediately.
  blockHashForHeight(tipHeight);

  const server = http.createServer((req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
      });
      res.end();
      return;
    }

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      send(req, res, 405, 'application/json; charset=utf-8', JSON.stringify({ error: 'Method not allowed' }), {
        Allow: 'GET, HEAD, OPTIONS',
      });
      return;
    }

    const rawUrl = req.url || '/';
    if (!rawUrl.startsWith('/') || rawUrl.startsWith('//') || /(?:^|\/)(?:\.\.|%2e%2e)(?:\/|$)/i.test(rawUrl)) {
      send(req, res, 400, 'application/json; charset=utf-8', JSON.stringify({ error: 'Malformed request URL' }));
      return;
    }

    let pathname;
    try {
      const parsedUrl = new URL(rawUrl, 'http://127.0.0.1');
      pathname = parsedUrl.pathname;
    } catch {
      send(req, res, 400, 'application/json; charset=utf-8', JSON.stringify({ error: 'Malformed request URL' }));
      return;
    }

    if (pathname === '/favicon.ico') {
      res.writeHead(204, { 'Cache-Control': 'public, max-age=86400' });
      res.end();
      return;
    }

    // Main inscription HTML with strict ord-equivalent self-only CSP
    if (pathname === '/' || pathname === '/inscription.html') {
      const html = fs.readFileSync(INSCRIPTION_PATH, 'utf8');
      send(req, res, 200, 'text/html; charset=utf-8', html, {
        'Content-Security-Policy':
          "default-src 'self' 'unsafe-inline' data: blob:; img-src 'self' data: blob:; connect-src 'self'; font-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline';",
      });
      return;
    }

    // ord recursive: /r/blockheight
    if (pathname === '/r/blockheight') {
      send(req, res, 200, 'application/json; charset=utf-8', JSON.stringify(tipHeight));
      return;
    }

    // ord recursive: /r/blockhash (tip) or /r/blockhash/:height
    if (pathname === '/r/blockhash') {
      send(req, res, 200, 'application/json; charset=utf-8', JSON.stringify(blockHashForHeight(tipHeight)));
      return;
    }
    const bhMatch = pathname.match(/^\/r\/blockhash\/(\d+)$/);
    if (bhMatch) {
      const height = Number.parseInt(bhMatch[1], 10);
      if (!Number.isSafeInteger(height) || height < 0 || height > tipHeight) {
        send(req, res, 404, 'application/json; charset=utf-8', JSON.stringify({ error: 'Block height out of range' }));
        return;
      }
      send(req, res, 200, 'application/json; charset=utf-8', JSON.stringify(blockHashForHeight(height)));
      return;
    }

    // ord 0.29.1 recursive: /r/block/:query (height or 64-char block hash)
    const blkMatch = pathname.match(/^\/r\/block\/([0-9a-fA-F]+)$/);
    if (blkMatch) {
      const query = blkMatch[1].toLowerCase();
      let height = null;
      if (query.length === 64 && /^[0-9a-f]{64}$/.test(query)) {
        if (hashToHeight.has(query)) {
          height = hashToHeight.get(query);
        }
      } else if (/^\d+$/.test(query)) {
        const parsed = Number.parseInt(query, 10);
        if (Number.isSafeInteger(parsed) && parsed >= 0 && parsed <= tipHeight) {
          height = parsed;
        }
      }
      if (height === null) {
        send(req, res, 404, 'application/json; charset=utf-8', JSON.stringify({ error: 'Block not found' }));
        return;
      }
      send(req, res, 200, 'application/json; charset=utf-8', JSON.stringify(blockHexForHeight(height)));
      return;
    }

    // ord recursive: /r/children/:id (page 0, 100/page) and /r/children/:id/:page
    const chMatch = pathname.match(/^\/r\/children\/([0-9a-fA-F]{64}i\d+)(?:\/(\d+))?$/);
    if (chMatch) {
      const parentId = chMatch[1].toLowerCase();
      const pageArg = chMatch[2];
      const allIds = parentId === PARENT_ID ? collection.ids : [];
      const page = pageArg === undefined ? 0 : Number.parseInt(pageArg, 10);
      if (!Number.isSafeInteger(page) || page < 0 || page > 1000000) {
        send(req, res, 400, 'application/json; charset=utf-8', JSON.stringify({ error: 'Invalid page index' }));
        return;
      }
      const pageSize = 100;
      const start = page * pageSize;
      const slice = allIds.slice(start, start + pageSize);
      send(
        req,
        res,
        200,
        'application/json; charset=utf-8',
        JSON.stringify({ ids: slice, more: start + pageSize < allIds.length, page }),
      );
      return;
    }

    // ord recursive content: /content/:id
    const contentMatch = pathname.match(/^\/content\/([0-9a-fA-F]{64}i\d+)$/);
    if (contentMatch) {
      const childId = contentMatch[1].toLowerCase();
      const item = collection.byId.get(childId) || null;
      const svg = renderChildSvg(childId, item);
      send(req, res, 200, 'image/svg+xml; charset=utf-8', svg, {
        'Content-Security-Policy': "default-src 'none'",
        'X-Content-Type-Options': 'nosniff',
      });
      return;
    }

    send(req, res, 404, 'application/json; charset=utf-8', JSON.stringify({ error: 'Not found', path: pathname }));
  });

  return server;
}

function parsePortArg(argv) {
  let port = process.env.PORT !== undefined ? Number.parseInt(process.env.PORT, 10) : 4301;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--port' && argv[i + 1] !== undefined) {
      port = Number.parseInt(argv[i + 1], 10);
      i++;
    } else if (arg.startsWith('--port=')) {
      port = Number.parseInt(arg.slice('--port='.length), 10);
    }
  }
  return Number.isInteger(port) && port >= 0 && port <= 65535 ? port : 4301;
}

const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isDirectRun) {
  const requestedPort = parsePortArg(process.argv.slice(2));
  const server = createPreviewServer();
  server.listen(requestedPort, '127.0.0.1', () => {
    const addr = server.address();
    const boundPort = typeof addr === 'object' && addr ? addr.port : requestedPort;
    console.log(`ord 0.29.1 mock preview server listening on http://127.0.0.1:${boundPort}`);
  });
  const shutdown = () => {
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
