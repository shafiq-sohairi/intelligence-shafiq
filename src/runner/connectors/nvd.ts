import type { TiDatabase } from '../../db/client';
import {
  getSyncCursor,
  setSyncCursor,
  upsertCveBatch,
  type CveUpsertInput,
} from '../../db/upsert';
import { fetchWithRetry, sleep } from '../http';

const NVD_API_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

interface RawNvdCve {
  id: string;
  published: string;
  lastModified: string;
  vulnStatus?: string;
  descriptions?: Array<{ lang: string; value: string }>;
  metrics?: {
    cvssMetricV40?: Array<{ cvssData: { baseScore: number; baseSeverity?: string; vectorString?: string } }>;
    cvssMetricV31?: Array<{ cvssData: { baseScore: number; baseSeverity?: string; vectorString?: string } }>;
    cvssMetricV30?: Array<{ cvssData: { baseScore: number; baseSeverity?: string; vectorString?: string } }>;
    cvssMetricV2?: Array<{ baseSeverity?: string; cvssData: { baseScore: number; vectorString?: string } }>;
  };
  weaknesses?: Array<{ description?: Array<{ lang: string; value: string }> }>;
  configurations?: Array<{
    nodes?: Array<{
      cpeMatch?: Array<{ criteria?: string; vulnerable?: boolean }>;
    }>;
  }>;
  references?: Array<{ url: string; source?: string; tags?: string[] }>;
}

export function parseNvdVulnerability(raw: RawNvdCve): CveUpsertInput {
  const enDesc =
    raw.descriptions?.find((d) => d.lang === 'en')?.value ??
    raw.descriptions?.[0]?.value ??
    'No description provided.';

  let cvssVersion: string | null = null;
  let cvssScore: number | null = null;
  let cvssSeverity: string | null = null;
  let cvssVector: string | null = null;

  const m40 = raw.metrics?.cvssMetricV40?.[0]?.cvssData;
  const m31 = raw.metrics?.cvssMetricV31?.[0]?.cvssData;
  const m30 = raw.metrics?.cvssMetricV30?.[0]?.cvssData;
  const m2 = raw.metrics?.cvssMetricV2?.[0];

  if (m40) {
    cvssVersion = '4.0';
    cvssScore = m40.baseScore;
    cvssSeverity = m40.baseSeverity ?? scoreToSeverity(m40.baseScore);
    cvssVector = m40.vectorString ?? null;
  } else if (m31) {
    cvssVersion = '3.1';
    cvssScore = m31.baseScore;
    cvssSeverity = m31.baseSeverity ?? scoreToSeverity(m31.baseScore);
    cvssVector = m31.vectorString ?? null;
  } else if (m30) {
    cvssVersion = '3.0';
    cvssScore = m30.baseScore;
    cvssSeverity = m30.baseSeverity ?? scoreToSeverity(m30.baseScore);
    cvssVector = m30.vectorString ?? null;
  } else if (m2) {
    cvssVersion = '2.0';
    cvssScore = m2.cvssData.baseScore;
    cvssSeverity = m2.baseSeverity ?? scoreToSeverity(m2.cvssData.baseScore);
    cvssVector = m2.cvssData.vectorString ?? null;
  }

  const cwes = new Set<string>();
  for (const w of raw.weaknesses ?? []) {
    for (const d of w.description ?? []) {
      if (d.value && d.value.startsWith('CWE-')) {
        cwes.add(d.value);
      }
    }
  }

  const vendors = new Set<string>();
  const products = new Set<string>();
  const pairs: Array<{ vendor: string; product: string }> = [];
  const pairSet = new Set<string>();

  for (const cfg of raw.configurations ?? []) {
    for (const node of cfg.nodes ?? []) {
      for (const match of node.cpeMatch ?? []) {
        if (!match.criteria) continue;
        // cpe:2.3:part:vendor:product:version:...
        const parts = match.criteria.split(':');
        if (parts.length >= 5 && parts[0] === 'cpe' && parts[1] === '2.3') {
          const vendor = parts[3]?.toLowerCase();
          const product = parts[4]?.toLowerCase();
          if (vendor && vendor !== '*') vendors.add(vendor);
          if (product && product !== '*') products.add(product);
          if (vendor && product && vendor !== '*' && product !== '*') {
            const key = `${vendor}:${product}`;
            if (!pairSet.has(key)) {
              pairSet.add(key);
              pairs.push({ vendor, product });
            }
          }
        }
      }
    }
  }

  return {
    id: raw.id.toUpperCase(),
    description: enDesc,
    publishedAt: toIsoTimestamp(raw.published),
    lastModifiedAt: toIsoTimestamp(raw.lastModified),
    vulnStatus: raw.vulnStatus ?? null,
    cvssVersion,
    cvssScore,
    cvssSeverity,
    cvssVector,
    cweIds: Array.from(cwes),
    cpeVendors: Array.from(vendors).slice(0, 20),
    cpeProducts: Array.from(products).slice(0, 30),
    cpePairs: pairs.slice(0, 40),
    references: (raw.references ?? []).slice(0, 20),
  };
}

function toIsoTimestamp(ts: string): string {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toISOString();
}

function scoreToSeverity(score: number): string {
  if (score >= 9.0) return 'CRITICAL';
  if (score >= 7.0) return 'HIGH';
  if (score >= 4.0) return 'MEDIUM';
  return 'LOW';
}

function formatNvdDate(d: Date): string {
  return d.toISOString().replace('Z', '');
}

export async function syncNvdConnector(
  db: TiDatabase,
  mode: 'seed' | 'sync' | 'backfill' = 'sync',
  maxPages = mode === 'seed' ? 2 : mode === 'backfill' ? 10 : 5
): Promise<number> {
  const apiKey = process.env.NVD_API_KEY?.trim();
  const headers: Record<string, string> = {};
  if (apiKey) {
    headers.apiKey = apiKey;
  }
  const delayMs = apiKey ? 700 : 6200;

  if (mode === 'backfill') {
    const startCursor = Number(getSyncCursor(db, 'nvd_backfill_index') ?? '0');
    let startIndex = Number.isNaN(startCursor) ? 0 : startCursor;
    let totalProcessed = 0;

    for (let page = 0; page < maxPages; page++) {
      const url = `${NVD_API_URL}?resultsPerPage=2000&startIndex=${startIndex}`;
      const res = await fetchWithRetry(url, { headers, timeoutMs: 45000 });
      if (!res.ok) {
        throw new Error(`NVD backfill HTTP ${res.status}: ${await res.text()}`);
      }
      const data = (await res.json()) as {
        totalResults: number;
        vulnerabilities?: Array<{ cve: RawNvdCve }>;
      };
      const items = (data.vulnerabilities ?? []).map((v) => parseNvdVulnerability(v.cve));
      if (items.length === 0) break;

      upsertCveBatch(db, items);
      totalProcessed += items.length;
      startIndex += items.length;
      setSyncCursor(db, 'nvd_backfill_index', String(startIndex));

      if (startIndex >= data.totalResults) break;
      if (page < maxPages - 1) await sleep(delayMs);
    }
    return totalProcessed;
  }

  const now = new Date();
  let windowStart: Date;
  const savedCursor = getSyncCursor(db, 'nvd_last_mod');

  if (mode === 'seed' || !savedCursor) {
    const daysBack = mode === 'seed' ? 14 : 30;
    windowStart = new Date(now.getTime() - daysBack * 24 * 60 * 60 * 1000);
  } else {
    const parsed = new Date(savedCursor);
    // Overlap by 10 minutes so eventual-consistency NVD updates are never missed
    windowStart = Number.isNaN(parsed.getTime())
      ? new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000)
      : new Date(parsed.getTime() - 10 * 60 * 1000);
  }

  // NVD max date range per request is 120 days
  const maxWindowMs = 115 * 24 * 60 * 60 * 1000;
  const windowEnd =
    now.getTime() - windowStart.getTime() > maxWindowMs
      ? new Date(windowStart.getTime() + maxWindowMs)
      : now;

  let startIndex = 0;
  let totalProcessed = 0;

  for (let page = 0; page < maxPages; page++) {
    const params = new URLSearchParams({
      resultsPerPage: '2000',
      startIndex: String(startIndex),
      lastModStartDate: formatNvdDate(windowStart),
      lastModEndDate: formatNvdDate(windowEnd),
    });

    const res = await fetchWithRetry(`${NVD_API_URL}?${params.toString()}`, {
      headers,
      timeoutMs: 45000,
    });
    if (!res.ok) {
      throw new Error(`NVD sync HTTP ${res.status}: ${await res.text()}`);
    }

    const data = (await res.json()) as {
      totalResults: number;
      vulnerabilities?: Array<{ cve: RawNvdCve }>;
    };
    const items = (data.vulnerabilities ?? []).map((v) => parseNvdVulnerability(v.cve));
    if (items.length > 0) {
      upsertCveBatch(db, items);
      totalProcessed += items.length;
    }

    startIndex += items.length;
    if (items.length === 0 || startIndex >= data.totalResults) {
      break;
    }

    if (page < maxPages - 1) {
      await sleep(delayMs);
    }
  }

  if (totalProcessed > 0 || mode === 'sync') {
    setSyncCursor(db, 'nvd_last_mod', windowEnd.toISOString());
  }

  return totalProcessed;
}
