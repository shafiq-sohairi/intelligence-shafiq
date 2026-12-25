import crypto from 'node:crypto';
import { getDb, type TiDatabase } from '@/db/client';

const SALT_ROTATION_MS = 60 * 60 * 1000; // 60 minutes

interface EphemeralSaltState {
  secret: Buffer;
  rotatedAtMs: number;
  expiresAtMs: number;
}

let saltState: EphemeralSaltState | null = null;

function getOrRotateEphemeralSalt(nowMs = Date.now()): EphemeralSaltState {
  if (!saltState || nowMs >= saltState.expiresAtMs) {
    saltState = {
      secret: crypto.randomBytes(32), // 256-bit CSPRNG volatile RAM key, never persisted
      rotatedAtMs: nowMs,
      expiresAtMs: nowMs + SALT_ROTATION_MS,
    };
  }
  return saltState;
}

/**
 * Masks host-identifying bits from a client IP address in memory before hashing:
 * - IPv4 (`a.b.c.d`) -> `a.b.c.0/24`
 * - IPv4-mapped IPv6 (`::ffff:a.b.c.d`) -> `a.b.c.0/24`
 * - IPv6 (`2001:db8:abcd:1234:...`) -> first 3 hextets `2001:db8:abcd::/48`
 */
export function maskClientIpSubnet(rawIp: string | null | undefined): string {
  if (!rawIp) return 'anonymous/0';
  let cleaned = rawIp.trim().toLowerCase();
  if (!cleaned || cleaned === 'anonymous') return 'anonymous/0';

  if (cleaned.startsWith('::ffff:')) {
    cleaned = cleaned.slice('::ffff:'.length);
  }

  // Strip port if present on IPv4
  if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(cleaned)) {
    cleaned = cleaned.split(':')[0];
  }

  const ipv4Parts = cleaned.split('.');
  if (
    ipv4Parts.length === 4 &&
    ipv4Parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)
  ) {
    return `${ipv4Parts[0]}.${ipv4Parts[1]}.${ipv4Parts[2]}.0/24`;
  }

  if (cleaned.includes(':')) {
    const expanded = cleaned.split(':').filter((seg) => seg.length > 0);
    const prefix = expanded.slice(0, 3);
    while (prefix.length < 3) prefix.push('0');
    return `${prefix.join(':')}::/48`;
  }

  return 'anonymous/0';
}

export function extractRawRequestIp(req: Request): string {
  return (
    req.headers.get('cf-connecting-ip') ??
    req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ??
    'anonymous'
  );
}

/**
 * Computes a non-reversible, 64-bit truncated HMAC-SHA256 rate-limit key from the
 * subnet-masked client IP using an hourly rotating 256-bit CSPRNG in-memory salt.
 * Raw client IPs are discarded immediately and never stored in RAM buckets or SQLite.
 */
export function anonymizeRequestTraffic(
  req: Request,
  nowMs = Date.now()
): {
  maskedSubnet: string;
  ephemeralToken: string;
  saltRotatedAtIso: string;
  saltExpiresInSeconds: number;
} {
  const rawIp = extractRawRequestIp(req);
  const maskedSubnet = maskClientIpSubnet(rawIp);
  const salt = getOrRotateEphemeralSalt(nowMs);

  const digest = crypto
    .createHmac('sha256', salt.secret)
    .update(maskedSubnet)
    .digest('hex')
    .slice(0, 16);

  return {
    maskedSubnet,
    ephemeralToken: `anon_${digest}`,
    saltRotatedAtIso: new Date(salt.rotatedAtMs).toISOString(),
    saltExpiresInSeconds: Math.max(1, Math.ceil((salt.expiresAtMs - nowMs) / 1000)),
  };
}

const EXPECTED_THREAT_TABLES = new Set([
  'advisories',
  'advisory_stack_tags',
  'briefing_stack_tags',
  'briefings',
  'cve_products',
  'cve_stack_tags',
  'cves',
  'cves_fts',
  'cves_fts_config',
  'cves_fts_content',
  'cves_fts_data',
  'cves_fts_docsize',
  'cves_fts_idx',
  'exploits',
  'ioc_stack_tags',
  'iocs',
  'iocs_fts',
  'iocs_fts_config',
  'iocs_fts_content',
  'iocs_fts_data',
  'iocs_fts_docsize',
  'iocs_fts_idx',
  'sync_runs',
  'sync_state',
]);

export function inspectDatabasePrivacySchema(dbOverride?: TiDatabase): {
  sqliteTables: string[];
  publicThreatTables: string[];
  userOrTrackingTables: string[];
  zeroUserTablesVerified: boolean;
} {
  const db = dbOverride ?? getDb();
  const rows = db
    .prepare(
      `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC`
    )
    .all<{ name: string }>();

  const allNames = rows.map((r) => r.name);
  const publicThreatTables = allNames.filter(
    (name) => !name.includes('_fts_') && EXPECTED_THREAT_TABLES.has(name)
  );
  const userOrTrackingTables = allNames.filter((name) => !EXPECTED_THREAT_TABLES.has(name));

  return {
    sqliteTables: allNames,
    publicThreatTables,
    userOrTrackingTables,
    zeroUserTablesVerified: userOrTrackingTables.length === 0,
  };
}
