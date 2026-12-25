const HASH_RE = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i;
const CVE_EXACT_RE = /^CVE-\d{4}-\d{4,7}$/i;
const CVE_GLOBAL_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
const GHSA_EXACT_RE = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i;
const IPV4_PORT_RE = /^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?$/;

/**
 * Safely defangs URLs, domains, and IP indicators so live malware links
 * cannot be accidentally clicked or prefetched by browsers/bots.
 * Leaves cryptographic hashes untouched.
 */
export function defangIndicator(rawValue: string, iocType?: string): string {
  const value = rawValue.trim();
  if (!value) return '';

  const lowerType = (iocType ?? '').toLowerCase();
  if (lowerType.includes('hash') || lowerType.includes('sha') || lowerType.includes('md5') || HASH_RE.test(value)) {
    return value;
  }

  let out = value
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/^ftp:\/\//i, 'fxp://');

  // Replace dots in hostnames/IPs/URLs with [.] while avoiding double-bracketing
  out = out.replace(/\.(?!\])/g, '[.]').replace(/\[\[\.\]\]/g, '[.]');
  return out;
}

/**
 * Restores a defanged indicator back to raw form if an analyst pastes a defanged IOC into search.
 */
export function refangIndicator(input: string): string {
  return input
    .trim()
    .replace(/^hxxps:\/\//i, 'https://')
    .replace(/^hxxp:\/\//i, 'http://')
    .replace(/^fxp:\/\//i, 'ftp://')
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.');
}

/**
 * Extracts unique uppercase CVE IDs from freeform text (advisories, RSS briefings, repo descriptions).
 */
export function extractCveIds(text: string | null | undefined): string[] {
  if (!text) return [];
  const matches = text.match(CVE_GLOBAL_RE);
  if (!matches) return [];
  const unique = Array.from(new Set(matches.map((m) => m.toUpperCase())));
  return unique.sort((a, b) => b.localeCompare(a));
}

export type OmniboxIntent =
  | { kind: 'cve'; value: string }
  | { kind: 'ghsa'; value: string }
  | { kind: 'hash'; value: string }
  | { kind: 'ip'; value: string }
  | { kind: 'text'; value: string };

export function detectOmniboxIntent(rawQuery: string): OmniboxIntent {
  const cleaned = refangIndicator(rawQuery.trim());
  if (CVE_EXACT_RE.test(cleaned)) {
    return { kind: 'cve', value: cleaned.toUpperCase() };
  }
  if (GHSA_EXACT_RE.test(cleaned)) {
    return { kind: 'ghsa', value: cleaned };
  }
  if (HASH_RE.test(cleaned)) {
    return { kind: 'hash', value: cleaned.toLowerCase() };
  }
  if (IPV4_PORT_RE.test(cleaned)) {
    return { kind: 'ip', value: cleaned };
  }
  return { kind: 'text', value: cleaned };
}

/**
 * Sanitizes free-text input into a safe SQLite FTS5 prefix/phrase query so special FTS operators
 * (-, :, ", *, OR, NEAR) in user queries never throw SQLite syntax errors.
 */
export function toSafeFtsQuery(rawQuery: string): string {
  const cleaned = refangIndicator(rawQuery)
    .replace(/[^\w.\-:/@ ]+/g, ' ')
    .trim();
  if (!cleaned) return '';

  const tokens = cleaned
    .split(/\s+/)
    .map((t) => t.replace(/"/g, '').trim())
    .filter((t) => t.length > 0)
    .slice(0, 8);

  if (tokens.length === 0) return '';
  return tokens.map((token) => `"${token}"*`).join(' AND ');
}
