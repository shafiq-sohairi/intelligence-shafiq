import { NextResponse, type NextRequest } from 'next/server';
import { anonymizeRequestTraffic } from './privacy';

export const DEFAULT_RATE_LIMIT_PER_MIN = Math.max(
  10,
  Number(process.env['TI_RATE_LIMIT_PER_MIN'] ?? '120') || 120
);

interface Bucket {
  count: number;
  resetAt: number;
}

const buckets = new Map<string, Bucket>();

function purgeExpiredBuckets(nowMs: number) {
  for (const [k, v] of buckets) {
    if (v.resetAt <= nowMs) {
      buckets.delete(k);
    }
  }
}

export function getActiveEphemeralBucketCount(nowMs = Date.now()): number {
  purgeExpiredBuckets(nowMs);
  return buckets.size;
}

export function checkRateLimit(
  req: NextRequest | Request,
  limit = DEFAULT_RATE_LIMIT_PER_MIN,
  windowMs = 60_000
): {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAt: number;
  ephemeralToken: string;
} {
  const now = Date.now();
  if (buckets.size > 1000) {
    purgeExpiredBuckets(now);
  }

  // Anonymize via IPv4 /24 or IPv6 /48 subnet masking + hourly rotating 256-bit CSPRNG HMAC-SHA256.
  // Raw IP is never stored in memory or written to disk/database.
  const { ephemeralToken } = anonymizeRequestTraffic(req, now);

  const existing = buckets.get(ephemeralToken);
  if (!existing || existing.resetAt <= now) {
    const resetAt = now + windowMs;
    buckets.set(ephemeralToken, { count: 1, resetAt });
    return {
      allowed: true,
      limit,
      remaining: limit - 1,
      resetAt,
      ephemeralToken,
    };
  }

  existing.count += 1;
  const remaining = Math.max(0, limit - existing.count);
  return {
    allowed: existing.count <= limit,
    limit,
    remaining,
    resetAt: existing.resetAt,
    ephemeralToken,
  };
}

export interface ApiJsonOptions {
  status?: number;
  cacheSeconds?: number;
  startedAtMs?: number;
  lastSyncedAt?: string | null;
}

export function apiJson(
  req: NextRequest | Request,
  payload: unknown,
  statusOrOpts: number | ApiJsonOptions = 200,
  legacyCacheSeconds = 120
): NextResponse {
  const opts: ApiJsonOptions =
    typeof statusOrOpts === 'number'
      ? { status: statusOrOpts, cacheSeconds: legacyCacheSeconds }
      : statusOrOpts;

  const status = opts.status ?? 200;
  const cacheSeconds = opts.cacheSeconds ?? 120;
  const elapsedMs =
    typeof opts.startedAtMs === 'number'
      ? Math.max(0.01, Number((performance.now() - opts.startedAtMs).toFixed(2)))
      : undefined;

  const rl = checkRateLimit(req);
  const resetEpochSec = Math.ceil(rl.resetAt / 1000);

  const commonHeaders: Record<string, string> = {
    'X-API-Version': 'v1',
    'X-RateLimit-Limit': String(rl.limit),
    'X-RateLimit-Remaining': String(rl.remaining),
    'X-RateLimit-Reset': String(resetEpochSec),
    'X-Privacy-Policy': 'zero-pii; subnet-masked-ephemeral-hmac-sha256; no-db-logging',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Expose-Headers':
      'X-API-Version, X-Response-Time, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, X-Data-Last-Synced, X-Privacy-Policy, Cache-Control',
  };

  if (elapsedMs !== undefined) {
    commonHeaders['X-Response-Time'] = `${elapsedMs}ms`;
  }
  if (opts.lastSyncedAt) {
    commonHeaders['X-Data-Last-Synced'] = opts.lastSyncedAt;
  }

  if (!rl.allowed) {
    return NextResponse.json(
      {
        error: 'Rate limit exceeded. Please retry after the reset window.',
        rateLimit: {
          limitPerMinute: rl.limit,
          remaining: 0,
          resetAt: new Date(rl.resetAt).toISOString(),
        },
      },
      {
        status: 429,
        headers: {
          ...commonHeaders,
          'Retry-After': String(Math.max(1, Math.ceil((rl.resetAt - Date.now()) / 1000))),
          'Cache-Control': 'no-store',
        },
      }
    );
  }

  return NextResponse.json(payload, {
    status,
    headers: {
      ...commonHeaders,
      'Cache-Control':
        cacheSeconds > 0
          ? `public, s-maxage=${cacheSeconds}, stale-while-revalidate=${cacheSeconds * 2}`
          : 'no-store',
    },
  });
}
