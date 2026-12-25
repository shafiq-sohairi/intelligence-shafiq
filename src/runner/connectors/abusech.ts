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

export function parseUrlhausCsv(csvText: string, limit = 500): IocUpsertInput[] {
  const lines = csvText.split(/\r?\n/);
  const items: IocUpsertInput[] = [];

  for (const line of lines) {
    if (!line || line.startsWith('#')) continue;
    // id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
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
    // first_seen_utc,sha256_hash,md5_hash,sha1_hash,reporter,file_name,file_type_guess,mime_type,signature,clamav,vtpercent,imphash,ssdeep,tlsh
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

function toIsoOrNow(raw: string | undefined): string {
  if (!raw) return new Date().toISOString();
  const normalized = raw.includes('T') ? raw : `${raw.replace(' ', 'T')}Z`;
  const d = new Date(normalized);
  return Number.isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString();
}

export async function syncAbuseChConnector(
  db: TiDatabase
): Promise<{ count: number; skippedReason?: string }> {
  const authKey = process.env.ABUSECH_AUTH_KEY?.trim();
  let total = 0;

  // 1. ThreatFox JSON API (requires Auth-Key)
  if (authKey) {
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
  }

  // 2. URLhaus recent CSV (authenticated v2 export or public mirror fallback)
  const urlhausEndpoint = authKey
    ? `https://urlhaus-api.abuse.ch/v2/files/exports/${encodeURIComponent(authKey)}/recent.csv`
    : 'https://urlhaus.abuse.ch/downloads/csv_recent/';

  try {
    const uhRes = await fetchWithRetry(urlhausEndpoint, { timeoutMs: 30000 });
    if (uhRes.ok) {
      const text = await uhRes.text();
      const parsed = parseUrlhausCsv(text, 400);
      total += upsertIocsBatch(db, parsed);
    }
  } catch {
    // non-fatal if unauthenticated mirror blocks
  }

  // 3. MalwareBazaar recent CSV (authenticated v2 export or public mirror fallback)
  const mbEndpoint = authKey
    ? `https://mb-api.abuse.ch/v2/files/exports/${encodeURIComponent(authKey)}/recent.csv`
    : 'https://bazaar.abuse.ch/export/csv/recent/';

  try {
    const mbRes = await fetchWithRetry(mbEndpoint, { timeoutMs: 30000 });
    if (mbRes.ok) {
      const text = await mbRes.text();
      const parsed = parseMalwareBazaarCsv(text, 400);
      total += upsertIocsBatch(db, parsed);
    }
  } catch {
    // non-fatal if unauthenticated mirror blocks
  }

  if (total === 0 && !authKey) {
    return {
      count: 0,
      skippedReason:
        'ABUSECH_AUTH_KEY not configured (register a free community key at https://auth.abuse.ch/)',
    };
  }

  setSyncCursor(db, 'abuse_ch', new Date().toISOString());
  return { count: total };
}
