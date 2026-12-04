import http from 'node:http';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, extname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const OUTPUT_DIR = resolve(__dirname, '..', 'output');

const SAFE_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
};

const BASE_SECURITY_HEADERS = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
};

function sendTextError(res, status, text, extraHeaders = {}) {
  const body = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    ...BASE_SECURITY_HEADERS,
    'Content-Type': 'text/plain; charset=utf-8',
    'Content-Length': String(body.length),
    ...extraHeaders,
  });
  res.end(body);
}

function parsePort(argv) {
  const idx = argv.indexOf('--port');
  if (idx !== -1 && argv[idx + 1]) {
    const parsed = Number(argv[idx + 1]);
    if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 65535) return parsed;
  }
  if (process.env.PORT) {
    const parsed = Number(process.env.PORT);
    if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 65535) return parsed;
  }
  return 4302;
}

export function createDemoServer({ outputDir = OUTPUT_DIR } = {}) {
  const rootDir = resolve(outputDir);
  const rootPrefix = rootDir.endsWith(sep) ? rootDir : rootDir + sep;

  return http.createServer((req, res) => {
    const method = req.method || 'GET';
    if (method !== 'GET' && method !== 'HEAD') {
      sendTextError(res, 405, 'Method Not Allowed', { Allow: 'GET, HEAD' });
      return;
    }

    const rawUrl = req.url || '/';
    if (!rawUrl.startsWith('/') || rawUrl.startsWith('//')) {
      sendTextError(res, 400, 'Bad Request');
      return;
    }

    let pathname;
    try {
      const url = new URL(rawUrl, 'http://127.0.0.1');
      pathname = decodeURIComponent(url.pathname);
    } catch {
      sendTextError(res, 400, 'Bad Request');
      return;
    }

    // Reject Windows backslashes, NTFS alternate data streams (colons), null bytes, or control chars
    if (pathname.includes('\\') || pathname.includes(':') || /[\x00-\x1f\x7f]/.test(pathname)) {
      sendTextError(res, 403, 'Forbidden');
      return;
    }

    const relPath = pathname === '/' ? 'pqc-verifier.html' : pathname.replace(/^\/+/, '');
    const segments = relPath.split('/');
    if (segments.some((seg) => !SAFE_SEGMENT_RE.test(seg) || seg === '.' || seg === '..' || seg.includes('..'))) {
      sendTextError(res, 403, 'Forbidden');
      return;
    }

    const filePath = resolve(rootDir, ...segments);
    if (!filePath.startsWith(rootPrefix)) {
      sendTextError(res, 403, 'Forbidden');
      return;
    }

    let body;
    try {
      if (!existsSync(filePath)) {
        sendTextError(res, 404, 'Not Found');
        return;
      }
      const st = statSync(filePath);
      if (!st.isFile()) {
        sendTextError(res, 404, 'Not Found');
        return;
      }
      body = readFileSync(filePath);
    } catch {
      sendTextError(res, 404, 'Not Found');
      return;
    }

    const ext = extname(filePath).toLowerCase();
    const mime = MIME_TYPES[ext] || 'application/octet-stream';
    const headers = {
      ...BASE_SECURITY_HEADERS,
      'Content-Type': mime,
      'Content-Length': String(body.length),
    };
    if (ext === '.html') {
      const htmlStr = body.toString('utf8');
      const cspMatch = htmlStr.match(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"\s*\/?>/i);
      headers['Content-Security-Policy'] = cspMatch
        ? cspMatch[1]
        : "default-src 'none'; base-uri 'none'; form-action 'none';";
      headers['Referrer-Policy'] = 'no-referrer';
      headers['X-Frame-Options'] = 'SAMEORIGIN';
    }

    res.writeHead(200, headers);
    if (method === 'HEAD') {
      res.end();
      return;
    }
    res.end(body);
  });
}

function isDirectRun() {
  if (!process.argv[1]) return false;
  return resolve(process.argv[1]) === __filename;
}

if (isDirectRun()) {
  const port = parsePort(process.argv);
  const server = createDemoServer();
  server.listen(port, '127.0.0.1', () => {
    const addr = server.address();
    const actualPort = typeof addr === 'object' && addr ? addr.port : port;
    console.log(`Vibe Coders PQC Verifier Demo Server listening at http://127.0.0.1:${actualPort}/`);
    console.log(`Serving output directory: ${OUTPUT_DIR}`);
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
