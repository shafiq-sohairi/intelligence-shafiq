import type { TiDatabase } from '../../db/client';
import { setSyncCursor, upsertKevBatch, type KevUpsertInput } from '../../db/upsert';
import { fetchWithRetry } from '../http';

const CISA_KEV_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

export interface RawKevEntry {
  cveID?: string;
  cveId?: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  dateAdded?: string;
  shortDescription?: string;
  requiredAction?: string;
  dueDate?: string;
  knownRansomwareCampaignUse?: string;
}

interface RawKevFeed {
  catalogVersion?: string;
  dateReleased?: string;
  vulnerabilities?: RawKevEntry[];
}

export function parseCisaKevEntries(entries: RawKevEntry[]): KevUpsertInput[] {
  const out: KevUpsertInput[] = [];
  for (const e of entries) {
    const cveId = (e.cveID ?? e.cveId ?? '').trim().toUpperCase();
    if (!cveId.startsWith('CVE-')) continue;
    out.push({
      cveId,
      vendorProject: e.vendorProject ?? 'Unknown',
      product: e.product ?? 'Unknown',
      vulnerabilityName: e.vulnerabilityName ?? cveId,
      dateAdded: e.dateAdded ?? new Date().toISOString().slice(0, 10),
      shortDescription: e.shortDescription ?? '',
      requiredAction: e.requiredAction ?? '',
      dueDate: e.dueDate ?? '',
      knownRansomwareCampaignUse: e.knownRansomwareCampaignUse ?? 'Unknown',
    });
  }
  return out;
}

export async function syncKevConnector(db: TiDatabase): Promise<number> {
  const res = await fetchWithRetry(CISA_KEV_URL, { timeoutMs: 30000 });
  if (!res.ok) {
    throw new Error(`CISA KEV HTTP ${res.status}`);
  }

  const payload = (await res.json()) as RawKevFeed;
  const vulns = parseCisaKevEntries(payload.vulnerabilities ?? []);
  const count = upsertKevBatch(db, vulns);

  setSyncCursor(
    db,
    'cisa_kev',
    payload.catalogVersion ?? payload.dateReleased ?? new Date().toISOString()
  );
  return count;
}
