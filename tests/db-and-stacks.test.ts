import { describe, expect, it } from 'vitest';
import { createDatabase } from '../src/db/client';
import {
  getCveDossier,
  getPlatformStats,
  getPriorityWatchlist,
  quickOmniboxSearch,
  searchAdvisories,
  searchBriefings,
  searchCves,
  searchExploits,
  searchIocs,
} from '../src/db/queries';
import { parseStackSelection } from '../src/lib/tech-stacks';
import {
  upsertAdvisoriesBatch,
  upsertBriefingsBatch,
  upsertCveBatch,
  upsertEpssBatch,
  upsertExploitsBatch,
  upsertIocsBatch,
  upsertKevBatch,
} from '../src/db/upsert';

describe('SQLite FTS5 Storage & Personalized Tech Stack Filtering', () => {
  it('indexes CVEs, KEV, EPSS, Advisories, PoCs, IOCs, and filters accurately by Tech Stack', () => {
    const db = createDatabase(':memory:');

    upsertCveBatch(db, [
      {
        id: 'CVE-2025-29927',
        description: 'Next.js authorization bypass vulnerability in middleware.',
        publishedAt: '2025-03-21T00:00:00.000Z',
        lastModifiedAt: '2025-03-23T00:00:00.000Z',
        cvssVersion: '3.1',
        cvssScore: 9.1,
        cvssSeverity: 'CRITICAL',
        cweIds: ['CWE-285'],
        cpeVendors: ['vercel'],
        cpeProducts: ['next.js'],
        cpePairs: [{ vendor: 'vercel', product: 'next.js' }],
      },
      {
        id: 'CVE-2025-11111',
        description: 'Fortinet FortiOS heap buffer overflow in SSL-VPN daemon.',
        publishedAt: '2025-02-10T00:00:00.000Z',
        lastModifiedAt: '2025-02-12T00:00:00.000Z',
        cvssVersion: '3.1',
        cvssScore: 9.8,
        cvssSeverity: 'CRITICAL',
        cweIds: ['CWE-122'],
        cpeVendors: ['fortinet'],
        cpeProducts: ['fortios'],
        cpePairs: [{ vendor: 'fortinet', product: 'fortios' }],
      },
    ]);

    upsertKevBatch(db, [
      {
        cveId: 'CVE-2025-11111',
        vendorProject: 'Fortinet',
        product: 'FortiOS',
        vulnerabilityName: 'Fortinet FortiOS Buffer Overflow',
        dateAdded: '2025-02-11',
        shortDescription: 'Actively exploited in the wild.',
        requiredAction: 'Upgrade FortiOS immediately.',
        dueDate: '2025-02-18',
        knownRansomwareCampaignUse: 'Known',
      },
    ]);

    upsertEpssBatch(db, [
      { cveId: 'CVE-2025-29927', epss: 0.74, percentile: 0.98 },
      { cveId: 'CVE-2025-11111', epss: 0.95, percentile: 0.999 },
    ]);

    upsertAdvisoriesBatch(db, [
      {
        ghsaId: 'GHSA-f82v-jwr5-mffw',
        cveId: 'CVE-2025-29927',
        ecosystem: 'npm',
        packageName: 'next',
        summary: 'Authorization Bypass in Next.js Middleware',
        severity: 'CRITICAL',
        cvssScore: 9.1,
        vulnerableRange: '< 15.2.3',
        patchedVersions: '15.2.3',
        publishedAt: '2025-03-21T00:00:00.000Z',
        updatedAt: '2025-03-22T00:00:00.000Z',
        htmlUrl: 'https://github.com/advisories/GHSA-f82v-jwr5-mffw',
      },
    ]);

    upsertExploitsBatch(db, [
      {
        repoId: 9001,
        cveId: 'CVE-2025-29927',
        fullName: 'researcher/CVE-2025-29927-nextjs-poc',
        htmlUrl: 'https://github.com/researcher/CVE-2025-29927-nextjs-poc',
        description: 'Verification PoC for Next.js middleware bypass',
        stars: 142,
      },
    ]);

    upsertIocsBatch(db, [
      {
        source: 'urlhaus',
        iocType: 'url',
        iocValue: 'https://malicious-c2.example.net/loader.exe',
        malwareFamily: 'LummaStealer',
        tags: ['exe', 'win32'],
        firstSeenAt: '2026-12-24T00:00:00.000Z',
      },
    ]);

    upsertBriefingsBatch(db, [
      {
        sourceName: 'GitHub Security',
        title: 'Critical Next.js Middleware Advisory CVE-2025-29927 Analysis',
        url: 'https://example.com/blog/nextjs-cve-2025-29927',
        summary: 'Deep dive into Next.js middleware header bypass.',
        publishedAt: '2025-03-23T00:00:00.000Z',
      },
    ]);

    // 1. Verify Tech Stack filtering isolates Next.js / Node.js from Fortinet
    const nextOnly = searchCves({ stackIds: ['nextjs'] }, db);
    expect(nextOnly.total).toBe(1);
    expect(nextOnly.items[0].id).toBe('CVE-2025-29927');
    expect(nextOnly.items[0].pocCount).toBe(1);
    // Notice GHSA npm ecosystem also propagated 'nodejs' stack tag to CVE-2025-29927!
    const nodeOnly = searchCves({ stackIds: ['nodejs'] }, db);
    expect(nodeOnly.items.map((i) => i.id)).toContain('CVE-2025-29927');

    // 2. Verify Fortinet stack filter + KEV + Ransomware filter
    const fortinetKev = searchCves({ stackIds: ['fortinet'], kevOnly: true, ransomwareOnly: true }, db);
    expect(fortinetKev.total).toBe(1);
    expect(fortinetKev.items[0].id).toBe('CVE-2025-11111');

    // 3. Verify FTS5 full-text search
    const ftsRes = searchCves({ q: 'SSL-VPN overflow' }, db);
    expect(ftsRes.total).toBe(1);
    expect(ftsRes.items[0].id).toBe('CVE-2025-11111');

    // 4. Verify Stack-scoped Advisories, Exploits & Briefings
    expect(searchAdvisories({ stackIds: ['nextjs'] }, db).total).toBe(1);
    expect(searchAdvisories({ stackIds: ['fortinet'] }, db).total).toBe(0);
    expect(searchExploits({ stackIds: ['nextjs'] }, db)).toHaveLength(1);
    expect(searchBriefings({ stackIds: ['nextjs'] }, db)).toHaveLength(1);

    // 5. Verify Dossier cross-referencing
    const dossier = getCveDossier('CVE-2025-29927', db);
    expect(dossier).not.toBeNull();
    expect(dossier?.advisories).toHaveLength(1);
    expect(dossier?.exploits).toHaveLength(1);
    expect(dossier?.briefings).toHaveLength(1);

    // 6. Verify IOC defanging, stack tagging & global stack search
    const iocs = searchIocs({ q: 'LummaStealer' }, db);
    expect(iocs.total).toBe(1);
    expect(iocs.items[0].iocDefanged).toBe('hxxps://malicious-c2[.]example[.]net/loader[.]exe');
    expect(iocs.items[0].stackTags).toContain('windows');
    expect(searchIocs({ stackIds: ['windows'] }, db).total).toBe(1);
    expect(searchIocs({ stackIds: ['nextjs'] }, db).total).toBe(0);

    // 7. Verify Watchlist, Scoped Stats (including briefings & IOCs) & Stack-scoped Omnibox
    const watchlist = getPriorityWatchlist(['fortinet'], 5, db);
    expect(watchlist[0].id).toBe('CVE-2025-11111');
    const stats = getPlatformStats(['nextjs'], db);
    expect(stats.totalCves).toBe(1);
    expect(stats.advisoriesCount).toBe(1);
    expect(stats.exploitsCount).toBe(1);
    expect(stats.briefingsCount).toBe(1);
    expect(stats.iocsCount).toBe(0);
    expect(getPlatformStats(['fortinet'], db).briefingsCount).toBe(0);

    const scopedOmni = quickOmniboxSearch('middleware', ['nextjs'], db);
    expect(scopedOmni.cves).toHaveLength(1);
    expect(scopedOmni.advisories).toHaveLength(1);
    expect(scopedOmni.exploits).toHaveLength(1);
    expect(scopedOmni.briefings).toHaveLength(1);
    expect(quickOmniboxSearch('SSL-VPN', ['nextjs'], db).cves).toHaveLength(0);

    const exactFallbackOmni = quickOmniboxSearch('CVE-2025-11111', ['nextjs'], db);
    expect(exactFallbackOmni.exactIdFallback).toBe(true);
    expect(exactFallbackOmni.cves[0].id).toBe('CVE-2025-11111');

    // 8. Verify PoCs & GHSA referencing brand-new CVEs not yet in NVD auto-create valid CVE dossiers (never 404)
    upsertExploitsBatch(db, [
      {
        repoId: 9999,
        cveId: 'CVE-2026-99999',
        fullName: 'lab/CVE-2026-99999-docker-poc',
        htmlUrl: 'https://github.com/lab/CVE-2026-99999-docker-poc',
        description: 'Zero-day Docker container escape PoC',
        stars: 50,
      },
    ]);
    const stubDossier = getCveDossier('CVE-2026-99999', db);
    expect(stubDossier).not.toBeNull();
    expect(stubDossier?.cve.pocCount).toBe(1);
    expect(stubDossier?.cve.stackTags).toContain('docker');

    // 9. Verify URL-encoded %2C parsing & custom watch keyword (`kw:*`) curation across streams
    const parsedFromCookie = parseStackSelection('docker%2Ckw%3Acontainer%2Cnextjs');
    expect(parsedFromCookie).toEqual(['docker', 'kw:container', 'nextjs']);

    const kwStats = getPlatformStats(['kw:container'], db);
    expect(kwStats.totalCves).toBe(1);
    expect(kwStats.exploitsCount).toBe(1);

    const kwWatchlist = getPriorityWatchlist(['kw:container'], 10, db, 'all');
    expect(kwWatchlist.map((c) => c.id)).toContain('CVE-2026-99999');

    db.close();
  });
});
