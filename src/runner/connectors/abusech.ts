import type { TiDatabase } from '../../db/client';
import { setSyncCursor, upsertIocsBatch, type IocUpsertInput } from '../../db/upsert';
import { fetchWithRetry } from '../http';

interface ThreatFoxResponse {
  query_status?: string;
  data?: Array<{
    ioc?: string;
    ioc_type?: string;
    threat_type?: string;
    malware_printable?: string;
    confidence_level?: number;
    first_seen?: string;
    last_seen?: string | null;
    tags?: string[] | null;
    reference?: string | null;
  }>;
}

interface FeodoEntry {
  ip_address?: string;
  port?: number;
  status?: string;
  hostname?: string | null;
  as_name?: string | null;
  country?: string | null;
  first_seen?: string;
  last_online?: string | null;
  malware?: string | null;
}

function splitCsvLine(line: string): string[] {
  const result: string[] = [];
  let current = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      inQuotes = !inQuotes;
    } else if (ch === ',' && !inQuotes) {
      result.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}

function toIsoOrNow(raw: string | undefined): string {
  if (!raw) return new Date().toISOString();
  const trimmed = raw.trim();
  const normalized = trimmed.includes('T')
    ? trimmed
    : trimmed.length === 10
    ? `${trimmed}T00:00:00Z`
    : `${trimmed.replace(' ', 'T')}Z`;
  const d = new Date(normalized);
  return Number.isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString();
}

export function parseUrlhausCsv(csvText: string, limit = 500): IocUpsertInput[] {
  const lines = csvText.split(/\r?\n/);
  const items: IocUpsertInput[] = [];

  for (const line of lines) {
    if (!line || line.startsWith('#')) continue;
    const cols = splitCsvLine(line);
    if (cols.length < 8 || cols[0] === 'id') continue;
    const [, dateAdded, url, , lastOnline, threat, tagsRaw, urlhausLink] = cols;
    if (!url || !url.startsWith('http')) continue;

    const tags = tagsRaw && tagsRaw !== 'None' ? tagsRaw.split(/[|, ]+/).filter(Boolean) : [];
    items.push({
      source: 'urlhaus',
      iocType: 'url',
      iocValue: url,
      threatType: threat || 'malware_download',
      malwareFamily: tags[0] ?? null,
      confidenceLevel: 90,
      firstSeenAt: toIsoOrNow(dateAdded),
      lastSeenAt: lastOnline ? toIsoOrNow(lastOnline) : null,
      tags,
      referenceUrl: urlhausLink || null,
    });

    if (items.length >= limit) break;
  }

  return items;
}

export function parseMalwareBazaarCsv(csvText: string, limit = 500): IocUpsertInput[] {
  const lines = csvText.split(/\r?\n/);
  const items: IocUpsertInput[] = [];

  for (const line of lines) {
    if (!line || line.startsWith('#')) continue;
    const cols = splitCsvLine(line);
    if (cols.length < 9 || cols[1] === 'sha256_hash') continue;
    const [firstSeen, sha256, , , , fileName, fileType, , signature] = cols;
    if (!sha256 || !/^[a-f0-9]{64}$/i.test(sha256)) continue;

    const family = signature && signature !== 'n/a' ? signature : null;
    const tags = [fileType, fileName].filter((t) => Boolean(t && t !== 'n/a'));

    items.push({
      source: 'malwarebazaar',
      iocType: 'sha256_hash',
      iocValue: sha256.toLowerCase(),
      threatType: 'malware_sample',
      malwareFamily: family,
      confidenceLevel: 95,
      firstSeenAt: toIsoOrNow(firstSeen),
      tags,
      referenceUrl: `https://bazaar.abuse.ch/sample/${sha256.toLowerCase()}/`,
    });

    if (items.length >= limit) break;
  }

  return items;
}

export function parseFeodoTrackerJson(entries: FeodoEntry[], limit = 300): IocUpsertInput[] {
  const items: IocUpsertInput[] = [];
  for (const entry of entries) {
    if (!entry.ip_address) continue;
    const value = entry.port ? `${entry.ip_address}:${entry.port}` : entry.ip_address;
    const tags = [
      entry.malware ?? '',
      entry.status ?? '',
      entry.as_name ?? '',
      entry.hostname ?? '',
      entry.country ?? '',
    ].filter(Boolean);

    items.push({
      source: 'feodotracker',
      iocType: 'ip:port',
      iocValue: value,
      threatType: 'botnet_c2',
      malwareFamily: entry.malware ?? 'Botnet C2',
      confidenceLevel: entry.status === 'online' ? 100 : 85,
      firstSeenAt: toIsoOrNow(entry.first_seen),
      lastSeenAt: entry.last_online ? toIsoOrNow(entry.last_online) : null,
      tags,
      referenceUrl: `https://feodotracker.abuse.ch/browse/host/${entry.ip_address}/`,
    });
    if (items.length >= limit) break;
  }
  return items;
}

export function parseSslblCsv(csvText: string, limit = 250): IocUpsertInput[] {
  const lines = csvText.split(/\r?\n/);
  const items: IocUpsertInput[] = [];

  for (const line of lines) {
    if (!line || line.startsWith('#')) continue;
    const cols = splitCsvLine(line);
    if (cols.length < 3) continue;
    const [listingDate, sha1, reason] = cols;
    if (!sha1 || !/^[a-f0-9]{40}$/i.test(sha1)) continue;

    const family = reason ? reason.replace(/\s*C&C\s*$/i, '').trim() : null;
    items.push({
      source: 'sslbl',
      iocType: 'sha1_cert',
      iocValue: sha1.toLowerCase(),
      threatType: 'c2_tls_cert',
      malwareFamily: family || reason || null,
      confidenceLevel: 95,
      firstSeenAt: toIsoOrNow(listingDate),
      tags: [reason, 'tls-cert'].filter(Boolean),
      referenceUrl: `https://sslbl.abuse.ch/ssl-certificates/sha1/${sha1.toLowerCase()}/`,
    });
    if (items.length >= limit) break;
  }
  return items;
}

export function parseC2IntelCsv(csvText: string, limit = 250): IocUpsertInput[] {
  const lines = csvText.split(/\r?\n/);
  const items: IocUpsertInput[] = [];
  const nowIso = new Date().toISOString();

  for (const line of lines) {
    if (!line || line.startsWith('#')) continue;
    const cols = splitCsvLine(line);
    if (cols.length < 2) continue;
    const [ip, desc] = cols;
    if (!ip || !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) continue;

    const cleanedFamily = desc
      .replace(/^Possible\s+/i, '')
      .replace(/\s+C2(\s+IP)?$/i, '')
      .trim();

    items.push({
      source: 'c2intel',
      iocType: 'ipv4',
      iocValue: ip,
      threatType: 'c2_server',
      malwareFamily: cleanedFamily || desc,
      confidenceLevel: 85,
      firstSeenAt: nowIso,
      tags: [cleanedFamily, 'c2'].filter(Boolean),
      referenceUrl: 'https://github.com/drb-ra/C2IntelFeeds',
    });
    if (items.length >= limit) break;
  }
  return items;
}

export async function syncAbuseChConnector(
  db: TiDatabase
): Promise<{ count: number; skippedReason?: string }> {
  const authKey = process.env.ABUSECH_AUTH_KEY?.trim();
  let total = 0;

  // 1. Keyless abuse.ch Feodo Tracker Botnet C2 Blocklist
  try {
    const feodoRes = await fetchWithRetry(
      'https://feodotracker.abuse.ch/downloads/ipblocklist.json',
      { timeoutMs: 25000 }
    );
    if (feodoRes.ok) {
      const entries = (await feodoRes.json()) as FeodoEntry[];
      if (Array.isArray(entries)) {
        total += upsertIocsBatch(db, parseFeodoTrackerJson(entries, 300));
      }
    }
  } catch {
    // non-fatal
  }

  // 2. Keyless abuse.ch SSLBL Malicious TLS Certificate Blacklist
  try {
    const sslRes = await fetchWithRetry(
      'https://sslbl.abuse.ch/blacklist/sslblacklist.csv',
      { timeoutMs: 25000 }
    );
    if (sslRes.ok) {
      const csv = await sslRes.text();
      total += upsertIocsBatch(db, parseSslblCsv(csv, 250));
    }
  } catch {
    // non-fatal
  }

  // 3. Keyless C2IntelFeeds 30-Day Active C2 Infrastructure
  try {
    const c2Res = await fetchWithRetry(
      'https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv',
      { timeoutMs: 25000 }
    );
    if (c2Res.ok) {
      const csv = await c2Res.text();
      total += upsertIocsBatch(db, parseC2IntelCsv(csv, 250));
    }
  } catch {
    // non-fatal
  }

  // 4. Optional Authenticated abuse.ch ThreatFox, URLhaus v2 & MalwareBazaar v2
  if (authKey) {
    try {
      const tfRes = await fetchWithRetry('https://threatfox-api.abuse.ch/api/v1/', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Auth-Key': authKey,
        },
        body: JSON.stringify({ query: 'get_iocs', days: 2 }),
        timeoutMs: 30000,
      });
      if (tfRes.ok) {
        const tfJson = (await tfRes.json()) as ThreatFoxResponse;
        if (Array.isArray(tfJson.data)) {
          const mapped: IocUpsertInput[] = tfJson.data.slice(0, 600).map((entry) => ({
            source: 'threatfox',
            iocType: entry.ioc_type ?? 'indicator',
            iocValue: entry.ioc ?? '',
            threatType: entry.threat_type ?? null,
            malwareFamily:
              entry.malware_printable && entry.malware_printable !== 'Unknown malware'
                ? entry.malware_printable
                : null,
            confidenceLevel: entry.confidence_level ?? null,
            firstSeenAt: toIsoOrNow(entry.first_seen),
            lastSeenAt: entry.last_seen ? toIsoOrNow(entry.last_seen) : null,
            tags: Array.isArray(entry.tags) ? entry.tags.filter(Boolean) : [],
            referenceUrl: entry.reference ?? null,
          }));
          total += upsertIocsBatch(db, mapped);
        }
      }
    } catch {
      // non-fatal
    }

    try {
      const uhRes = await fetchWithRetry(
        `https://urlhaus-api.abuse.ch/v2/files/exports/${encodeURIComponent(authKey)}/recent.csv`,
        { timeoutMs: 30000 }
      );
      if (uhRes.ok) {
        total += upsertIocsBatch(db, parseUrlhausCsv(await uhRes.text(), 400));
      }
    } catch {
      // non-fatal
    }

    try {
      const mbRes = await fetchWithRetry(
        `https://mb-api.abuse.ch/v2/files/exports/${encodeURIComponent(authKey)}/recent.csv`,
        { timeoutMs: 30000 }
      );
      if (mbRes.ok) {
        total += upsertIocsBatch(db, parseMalwareBazaarCsv(await mbRes.text(), 400));
      }
    } catch {
      // non-fatal
    }
  }

  if (total === 0) {
    return {
      count: 0,
      skippedReason: 'No IOC records returned from upstream feeds',
    };
  }

  setSyncCursor(db, 'abuse_ch', new Date().toISOString());
  return { count: total };
}
