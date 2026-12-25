import type { TiDatabase } from '../../db/client';
import {
  setSyncCursor,
  upsertAdvisoriesBatch,
  type AdvisoryUpsertInput,
} from '../../db/upsert';
import { fetchWithRetry } from '../http';

const GHSA_API_URL = 'https://api.github.com/advisories';

interface RawGhsaAdvisory {
  ghsa_id: string;
  cve_id?: string | null;
  summary: string;
  severity?: string | null;
  cvss?: { score?: number | null };
  published_at: string;
  updated_at: string;
  html_url: string;
  vulnerabilities?: Array<{
    package?: { ecosystem?: string; name?: string } | null;
    vulnerable_version_range?: string | null;
    first_patched_version?: string | { identifier?: string } | null;
  }>;
}

export function parseGhsaAdvisories(rawList: RawGhsaAdvisory[]): AdvisoryUpsertInput[] {
  const out: AdvisoryUpsertInput[] = [];

  for (const item of rawList) {
    const firstVuln = item.vulnerabilities?.[0];
    const ecosystem = firstVuln?.package?.ecosystem?.toLowerCase() ?? 'unknown';
    const packageName = firstVuln?.package?.name ?? 'unknown';
    const rawPatched = firstVuln?.first_patched_version;
    const patchedVersions =
      typeof rawPatched === 'string'
        ? rawPatched
        : rawPatched && typeof rawPatched === 'object'
        ? rawPatched.identifier ?? null
        : null;

    out.push({
      ghsaId: item.ghsa_id,
      cveId: item.cve_id ?? null,
      ecosystem,
      packageName,
      summary: item.summary ?? 'GitHub Security Advisory',
      severity: item.severity ? item.severity.toUpperCase() : null,
      cvssScore: typeof item.cvss?.score === 'number' ? item.cvss.score : null,
      vulnerableRange: firstVuln?.vulnerable_version_range ?? null,
      patchedVersions,
      publishedAt: item.published_at,
      updatedAt: item.updated_at,
      htmlUrl: item.html_url,
    });
  }

  return out;
}

export async function syncGhsaConnector(db: TiDatabase, pages = 2): Promise<number> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  if (process.env.GITHUB_TOKEN?.trim()) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN.trim()}`;
  }

  let total = 0;
  let nextUrl: string | null = `${GHSA_API_URL}?type=reviewed&per_page=100&sort=updated&direction=desc`;

  for (let page = 0; page < pages && nextUrl; page++) {
    const res = await fetchWithRetry(nextUrl, { headers, timeoutMs: 30000 });
    if (!res.ok) {
      throw new Error(`GHSA API HTTP ${res.status}: ${await res.text()}`);
    }
    const raw = (await res.json()) as RawGhsaAdvisory[];
    const mapped = parseGhsaAdvisories(raw);
    total += upsertAdvisoriesBatch(db, mapped);

    const linkHeader = res.headers.get('link') ?? '';
    const nextMatch = linkHeader.match(/<([^>]+)>;\s*rel="next"/);
    nextUrl = nextMatch?.[1] ?? null;
  }

  setSyncCursor(db, 'github_ghsa', new Date().toISOString());
  return total;
}
