interface Bucket {
  timestamps: number[]
  windowMs: number
}

const buckets = new Map<string, Bucket>()
const MAX_BUCKETS = 4096

export function resetWlRateLimiterForTest(): void {
  buckets.clear()
}

export function extractClientIp(request: Request): string {
  // Prefer Vercel's edge-authenticated headers before generic x-forwarded-for
  const vercelIp = request.headers.get('x-vercel-forwarded-for')?.split(',')[0]?.trim()
  if (vercelIp) return vercelIp.slice(0, 64)
  const realIp = request.headers.get('x-real-ip')?.trim()
  if (realIp) return realIp.slice(0, 64)
  const xff = request.headers.get('x-forwarded-for')?.split(',')[0]?.trim()
  if (xff) return xff.slice(0, 64)
  return 'unknown'
}

/**
 * Per-instance sliding-window rate limiter (defense-in-depth alongside Vercel WAF).
 * Returns { allowed: true } or { allowed: false, retryAfterSeconds }.
 */
export function checkWlRateLimit(params: {
  key: string
  limit: number
  windowMs: number
  nowMs?: number
}): { allowed: boolean; retryAfterSeconds: number } {
  if (process.env.WL_DISABLE_RATE_LIMIT === 'true' && process.env.VERCEL_ENV !== 'production') {
    return { allowed: true, retryAfterSeconds: 0 }
  }

  const nowMs = params.nowMs ?? Date.now()
  const cutoff = nowMs - params.windowMs

  if (buckets.size > MAX_BUCKETS) {
    // Evict expired entries using each bucket's OWN windowMs (prevents 1m calls from erasing 10m limits)
    for (const [k, b] of buckets.entries()) {
      const bCutoff = nowMs - b.windowMs
      b.timestamps = b.timestamps.filter((t) => t > bCutoff)
      if (b.timestamps.length === 0) buckets.delete(k)
    }
    // If still above cap under flood, evict oldest keys (Map preserves insertion order)
    while (buckets.size > MAX_BUCKETS) {
      const oldestKey = buckets.keys().next().value
      if (!oldestKey) break
      buckets.delete(oldestKey)
    }
  }

  let bucket = buckets.get(params.key)
  if (!bucket) {
    bucket = { timestamps: [], windowMs: params.windowMs }
    buckets.set(params.key, bucket)
  } else {
    bucket.windowMs = params.windowMs
  }

  bucket.timestamps = bucket.timestamps.filter((t) => t > cutoff)
  if (bucket.timestamps.length >= params.limit) {
    const oldest = bucket.timestamps[0] ?? nowMs
    const retryAfterSeconds = Math.max(1, Math.ceil((oldest + params.windowMs - nowMs) / 1000))
    return { allowed: false, retryAfterSeconds }
  }

  bucket.timestamps.push(nowMs)
  return { allowed: true, retryAfterSeconds: 0 }
}
