import { getDb } from '@/db/client';
import { getCveDossier, type CveDossier } from '@/db/queries';
import { upsertCveBatch } from '@/db/upsert';
import { matchTechStacks } from '@/lib/tech-stacks';
import { parseNvdVulnerability } from '@/runner/connectors/nvd';
import { fetchWithRetry } from '@/runner/http';

const VALID_CVE_RE = /^CVE-\d{4}-\d{4,7}$/i;

/**
 * Resolves a CVE dossier from local SQLite, automatically fetching live from NIST NVD API 2.0
 * on cache miss (or stub record) and caching permanently. Even if NIST NVD has not published
 * the CVE yet (e.g. brand-new CNA reservation or GitHub PoC), synthesizes a valid dossier
 * so clicking any CVE link across the site never hits a dead 404 page.
 */
export async function resolveOrFetchCveDossier(rawId: string): Promise<CveDossier | null> {
  const cveId = decodeURIComponent(rawId).trim().toUpperCase();
  if (!VALID_CVE_RE.test(cveId)) {
    return null;
  }

  const db = getDb();
  const existing = getCveDossier(cveId, db);
  const isStub =
    existing?.cve.vulnStatus === 'GitHub Advisory Indexed' ||
    existing?.cve.vulnStatus === 'Public PoC Indexed';

  if (existing && !isStub) {
    return existing;
  }

  // Attempt fast on-demand NIST NVD 2.0 lookup and cache into SQLite
  try {
    const headers: Record<string, string> = {};
    if (process.env.NVD_API_KEY?.trim()) {
      headers.apiKey = process.env.NVD_API_KEY.trim();
    }
    const res = await fetchWithRetry(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`,
      { headers, timeoutMs: 4500, retries: 0 }
    );
    if (res.ok) {
      const payload = (await res.json()) as {
        vulnerabilities?: Array<{ cve: Parameters<typeof parseNvdVulnerability>[0] }>;
      };
      const rawCve = payload.vulnerabilities?.[0]?.cve;
      if (rawCve) {
        const parsed = parseNvdVulnerability(rawCve);
        upsertCveBatch(db, [parsed]);
        // Recompute PoC count if local exploits already exist for this CVE
        db.prepare(`
          UPDATE cves
          SET poc_count = (SELECT COUNT(*) FROM exploits WHERE exploits.cve_id = cves.id)
          WHERE id = ?
        `).run(cveId);

        const refreshed = getCveDossier(cveId, db);
        if (refreshed) return refreshed;
      }
    }
  } catch {
    // Fall back gracefully to local cross-referenced records if NVD is slow/rate-limited
  }

  if (existing) {
    return existing;
  }

  // Synthesize from local advisories, exploits, or briefings (or reserved CVE notice)
  const advRows = db
    .prepare(`SELECT * FROM advisories WHERE cve_id = ? ORDER BY published_at DESC`)
    .all(cveId) as Array<Record<string, unknown>>;

  const expRows = db
    .prepare(`SELECT * FROM exploits WHERE cve_id = ? ORDER BY stars DESC, discovered_at DESC`)
    .all(cveId) as Array<Record<string, unknown>>;

  const briefRows = db
    .prepare(`SELECT * FROM briefings WHERE extracted_cves_json LIKE ? ORDER BY published_at DESC LIMIT 15`)
    .all(`%"${cveId}"%`) as Array<Record<string, unknown>>;

  const firstAdv = advRows[0];
  const firstExp = expRows[0];
  const firstBrief = briefRows[0];

  const description = firstAdv
    ? String(firstAdv.summary)
    : firstExp?.description
    ? `Public proof-of-concept repository indexed (${String(firstExp.full_name)}): ${String(firstExp.description)}`
    : firstBrief
    ? `Referenced in ${String(firstBrief.source_name)}: "${String(firstBrief.title)}". Formal NIST NVD enrichment is pending.`
    : `${cveId} is a reserved or unindexed CVE identifier not yet published in the local NIST NVD mirror. Use the external NIST NVD or CVE.org links to check upstream reservation status.`;

  const now = new Date().toISOString();
  const publishedAt = String(
    firstAdv?.published_at ?? firstBrief?.published_at ?? firstExp?.discovered_at ?? now
  );

  const stackTags = matchTechStacks({ description });

  return {
    cve: {
      id: cveId,
      description,
      publishedAt,
      lastModifiedAt: publishedAt,
      vulnStatus:
        advRows.length > 0 || expRows.length > 0 || briefRows.length > 0
          ? 'Pending NVD Enrichment (Cross-Referenced Locally)'
          : 'Unindexed / Pending NVD Publication',
      cvssVersion: null,
      cvssScore: typeof firstAdv?.cvss_score === 'number' ? firstAdv.cvss_score : null,
      cvssSeverity: firstAdv?.severity ? String(firstAdv.severity) : null,
      cvssVector: null,
      cweIds: [],
      cpeVendors: [],
      cpeProducts: [],
      references: [
        { url: `https://www.cve.org/CVERecord?id=${cveId}`, tags: ['CVE.org Record'] },
        { url: `https://nvd.nist.gov/vuln/detail/${cveId}`, tags: ['NIST NVD'] },
      ],
      epssScore: null,
      epssPercentile: null,
      inKev: false,
      kevDateAdded: null,
      kevDueDate: null,
      kevRansomwareUse: null,
      kevRequiredAction: null,
      pocCount: expRows.length,
      stackTags,
    },
    advisories: advRows.map((r) => ({
      ghsaId: String(r.ghsa_id),
      cveId: r.cve_id ? String(r.cve_id) : null,
      ecosystem: String(r.ecosystem),
      packageName: String(r.package_name),
      summary: String(r.summary),
      severity: r.severity ? String(r.severity) : null,
      cvssScore: typeof r.cvss_score === 'number' ? r.cvss_score : null,
      vulnerableRange: r.vulnerable_range ? String(r.vulnerable_range) : null,
      patchedVersions: r.patched_versions ? String(r.patched_versions) : null,
      publishedAt: String(r.published_at),
      updatedAt: String(r.updated_at),
      htmlUrl: String(r.html_url),
      stackTags: [],
    })),
    exploits: expRows.map((r) => ({
      repoId: Number(r.repo_id),
      cveId: String(r.cve_id),
      fullName: String(r.full_name),
      htmlUrl: String(r.html_url),
      description: r.description ? String(r.description) : null,
      stars: Number(r.stars ?? 0),
      pushedAt: r.pushed_at ? String(r.pushed_at) : null,
      discoveredAt: String(r.discovered_at),
    })),
    briefings: briefRows.map((r) => ({
      id: String(r.id),
      sourceName: String(r.source_name),
      title: String(r.title),
      url: String(r.url),
      summary: r.summary ? String(r.summary) : null,
      publishedAt: String(r.published_at),
      extractedCves: [cveId],
      stackTags: [],
    })),
  };
}
