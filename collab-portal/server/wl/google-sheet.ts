/**
 * Strictly allowlisted public Google Sheets CSV fetcher for /collab and /check.
 *
 * Security model:
 * - Accepts ONLY https://docs.google.com/spreadsheets/d/<id> (or /d/e/<2PACX-...>) URLs.
 * - Reconstructs the export URL server-side from extracted alphanumeric IDs only (zero SSRF).
 * - Manually follows up to 3 redirects and pins EVERY hop to docs.google.com or
 *   doc-*.googleusercontent.com (Google's CSV export CDN). Redirects to accounts.google.com
 *   return SHEET_NOT_PUBLIC immediately.
 * - Rejects non-CSV/HTML/binary responses, strips NUL/control bytes, enforces 256 KB max
 *   streaming cap and 8-second total timeout. Zero scripts, macros, or HTML ever execute.
 */

export const MAX_SHEET_BYTES = 256 * 1024
const FETCH_TIMEOUT_MS = 8_000
const MAX_REDIRECTS = 3

const STANDARD_SHEET_RE = /^\/spreadsheets\/(?:u\/[0-9]{1,2}\/)?d\/([A-Za-z0-9_-]{20,80})(?:\/|$)/
const PUBLISHED_SHEET_RE = /^\/spreadsheets\/(?:u\/[0-9]{1,2}\/)?d\/e\/(2PACX-[A-Za-z0-9_-]{20,140})(?:\/|$)/
const GID_RE = /^[0-9]{1,12}$/
const ALLOWED_REDIRECT_HOST_RE = /^doc-[a-z0-9-]+\.(?:docs\.)?googleusercontent\.com$/i

export interface ParsedGoogleSheetTarget {
  kind: 'standard' | 'published'
  id: string
  gid: string | null
  exportUrl: string
}

export interface FetchedGoogleSheet {
  csvText: string
  bytes: number
  lineCount: number
  sheetId: string
  gid: string | null
}

export class GoogleSheetFetchError extends Error {
  readonly code: string
  readonly status: number
  constructor(code: string, status: number, message?: string) {
    super(message ?? code)
    this.code = code
    this.status = status
  }
}

export function parseGoogleSheetUrl(raw: unknown): ParsedGoogleSheetTarget {
  if (typeof raw !== 'string') {
    throw new GoogleSheetFetchError('INVALID_GOOGLE_SHEET_URL', 400)
  }
  const trimmed = raw.trim()
  if (!trimmed || trimmed.length > 500) {
    throw new GoogleSheetFetchError('INVALID_GOOGLE_SHEET_URL', 400)
  }

  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    throw new GoogleSheetFetchError('INVALID_GOOGLE_SHEET_URL', 400)
  }

  if (
    parsed.protocol !== 'https:' ||
    parsed.hostname.toLowerCase() !== 'docs.google.com' ||
    parsed.port !== '' ||
    parsed.username !== '' ||
    parsed.password !== ''
  ) {
    throw new GoogleSheetFetchError('INVALID_GOOGLE_SHEET_URL', 400)
  }

  let gid: string | null = null
  const queryGid = parsed.searchParams.get('gid')
  if (queryGid && GID_RE.test(queryGid)) {
    gid = queryGid
  } else if (parsed.hash) {
    const hashMatch = /(?:^|[#&])gid=([0-9]{1,12})(?:&|$)/.exec(parsed.hash)
    if (hashMatch) gid = hashMatch[1]
  }

  const pubMatch = PUBLISHED_SHEET_RE.exec(parsed.pathname)
  if (pubMatch) {
    const id = pubMatch[1]
    const exportUrl = `https://docs.google.com/spreadsheets/d/e/${id}/pub?output=csv${gid ? `&gid=${gid}&single=true` : ''}`
    return { kind: 'published', id, gid, exportUrl }
  }

  const stdMatch = STANDARD_SHEET_RE.exec(parsed.pathname)
  if (stdMatch) {
    const id = stdMatch[1]
    const exportUrl = `https://docs.google.com/spreadsheets/d/${id}/export?format=csv${gid ? `&gid=${gid}` : ''}`
    return { kind: 'standard', id, gid, exportUrl }
  }

  throw new GoogleSheetFetchError('INVALID_GOOGLE_SHEET_URL', 400)
}

function isAllowedGoogleHost(hostname: string): boolean {
  const lower = hostname.toLowerCase()
  return lower === 'docs.google.com' || ALLOWED_REDIRECT_HOST_RE.test(lower)
}

async function readBoundedUtf8(response: Response, maxBytes: number): Promise<{ text: string; bytes: number }> {
  const contentLengthHeader = response.headers.get('content-length')
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10)
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => undefined)
      throw new GoogleSheetFetchError('SHEET_TOO_LARGE', 413)
    }
  }

  if (!response.body) {
    const text = await response.text()
    const bytes = Buffer.byteLength(text, 'utf8')
    if (bytes > maxBytes) throw new GoogleSheetFetchError('SHEET_TOO_LARGE', 413)
    return { text, bytes }
  }

  const reader = response.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (!value) continue
      total += value.byteLength
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined)
        throw new GoogleSheetFetchError('SHEET_TOO_LARGE', 413)
      }
      chunks.push(value)
    }
  } finally {
    reader.releaseLock()
  }

  const merged = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    merged.set(chunk, offset)
    offset += chunk.byteLength
  }

  // Reject binary payloads containing NUL bytes
  for (let i = 0; i < merged.length; i += 1) {
    if (merged[i] === 0) {
      throw new GoogleSheetFetchError('SHEET_INVALID_CONTENT', 422)
    }
  }

  const text = new TextDecoder('utf-8', { fatal: false }).decode(merged)
  return { text, bytes: total }
}

export async function fetchPublicGoogleSheetCsv(
  rawUrl: unknown,
  fetchImpl: typeof fetch = fetch,
): Promise<FetchedGoogleSheet> {
  const target = parseGoogleSheetUrl(rawUrl)
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS)

  try {
    let currentUrl = target.exportUrl
    let response: Response | null = null

    for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
      const currentParsed = new URL(currentUrl)
      if (currentParsed.protocol !== 'https:' || !isAllowedGoogleHost(currentParsed.hostname)) {
        throw new GoogleSheetFetchError('UNTRUSTED_REDIRECT', 400)
      }

      response = await fetchImpl(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          Accept: 'text/csv,text/plain;q=0.9',
          'User-Agent': 'OrdVibeHQ-SheetImporter/1.0',
        },
      })

      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location')
        // Drain body if any to avoid leaking sockets
        await response.body?.cancel().catch(() => undefined)
        if (!location || hop === MAX_REDIRECTS) {
          throw new GoogleSheetFetchError('SHEET_REDIRECT_FAILED', 502)
        }
        let nextUrl: URL
        try {
          nextUrl = new URL(location, currentUrl)
        } catch {
          throw new GoogleSheetFetchError('UNTRUSTED_REDIRECT', 400)
        }
        const nextHost = nextUrl.hostname.toLowerCase()
        if (nextHost === 'accounts.google.com' || nextHost.endsWith('.accounts.google.com')) {
          throw new GoogleSheetFetchError('SHEET_NOT_PUBLIC', 403)
        }
        if (
          nextUrl.protocol !== 'https:' ||
          nextUrl.port !== '' ||
          nextUrl.username !== '' ||
          nextUrl.password !== '' ||
          !isAllowedGoogleHost(nextHost)
        ) {
          throw new GoogleSheetFetchError('UNTRUSTED_REDIRECT', 400)
        }
        currentUrl = nextUrl.toString()
        continue
      }

      break
    }

    if (!response) {
      throw new GoogleSheetFetchError('SHEET_FETCH_FAILED', 502)
    }

    if (response.status === 401 || response.status === 403) {
      await response.body?.cancel().catch(() => undefined)
      throw new GoogleSheetFetchError('SHEET_NOT_PUBLIC', 403)
    }
    if (response.status === 404) {
      await response.body?.cancel().catch(() => undefined)
      throw new GoogleSheetFetchError('SHEET_NOT_FOUND', 404)
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined)
      throw new GoogleSheetFetchError('SHEET_FETCH_FAILED', 502)
    }

    const contentType = (response.headers.get('content-type') || '').toLowerCase()
    const mime = contentType.split(';')[0]?.trim() || ''
    if (mime === 'text/html' || mime === 'application/xhtml+xml') {
      await response.body?.cancel().catch(() => undefined)
      throw new GoogleSheetFetchError('SHEET_NOT_PUBLIC', 403)
    }
    if (mime !== 'text/csv' && mime !== 'text/plain' && mime !== 'application/csv') {
      await response.body?.cancel().catch(() => undefined)
      throw new GoogleSheetFetchError('SHEET_INVALID_CONTENT', 422)
    }

    const { text, bytes } = await readBoundedUtf8(response, MAX_SHEET_BYTES)
    const trimmedHead = text.trimStart().slice(0, 128).toLowerCase()
    if (
      trimmedHead.startsWith('<!doctype') ||
      trimmedHead.startsWith('<html') ||
      trimmedHead.startsWith('<?xml')
    ) {
      throw new GoogleSheetFetchError('SHEET_NOT_PUBLIC', 403)
    }

    // Strip BOM and unexpected control characters while preserving tabs & newlines
    const cleaned = text
      .replace(/^\uFEFF/, '')
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')

    const lines = cleaned.split(/\r?\n/).filter((l) => l.trim().length > 0)
    if (lines.length === 0) {
      throw new GoogleSheetFetchError('SHEET_EMPTY', 422)
    }

    return {
      csvText: cleaned,
      bytes,
      lineCount: lines.length,
      sheetId: target.id,
      gid: target.gid,
    }
  } catch (err) {
    if (err instanceof GoogleSheetFetchError) throw err
    if (
      controller.signal.aborted ||
      (err instanceof Error && (err.name === 'AbortError' || err.name === 'TimeoutError'))
    ) {
      throw new GoogleSheetFetchError('SHEET_FETCH_TIMEOUT', 504)
    }
    throw new GoogleSheetFetchError('SHEET_FETCH_FAILED', 502)
  } finally {
    clearTimeout(timer)
  }
}
