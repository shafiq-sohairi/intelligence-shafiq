import { describe, expect, it } from 'vitest';
import { createDatabase } from '../src/db/client';
import { finishSyncRun, startSyncRun, upsertCveBatch } from '../src/db/upsert';
import { buildPublicHealthReport, sanitizePublicNote } from '../src/lib/health';
import {
  anonymizeRequestTraffic,
  inspectDatabasePrivacySchema,
  maskClientIpSubnet,
} from '../src/lib/privacy';
import { getSiteConfig } from '../src/lib/site-config';

describe('Transparent Public Health Telemetry & Infra Redaction', () => {
  it('redacts filesystem paths, internal loopback addresses, and secret key names from notes', () => {
    expect(
      sanitizePublicNote('Failed reading /Users/alice/app/data/ti.sqlite on 127.0.0.1:3100')
    ).toBe('Failed reading [redacted-path] on [internal]');

    expect(
      sanitizePublicNote('ABUSECH_AUTH_KEY not configured (register at https://auth.abuse.ch/)')
    ).toBe('Standby — optional upstream feed key not enabled');
  });

  it('builds a complete, infrastructure-agnostic health report with dataset and feed metrics', () => {
    const db = createDatabase(':memory:');
    upsertCveBatch(db, [
      {
        id: 'CVE-2026-5000',
        description: 'Linux kernel netfilter out-of-bounds write.',
        publishedAt: '2026-12-20T00:00:00.000Z',
        lastModifiedAt: '2026-12-21T00:00:00.000Z',
        cvssScore: 9.8,
        cvssSeverity: 'CRITICAL',
      },
    ]);

    const runId = startSyncRun(db, 'nvd_cves');
    finishSyncRun(db, runId, 'success', 1);

    const report = buildPublicHealthReport(db);
    expect(report.status).toBe('operational');
    expect(report.datasets.cves).toBe(1);
    expect(report.datasets.criticalCves).toBe(1);
    expect(report.checks.database.queryLatencyMs).toBeGreaterThanOrEqual(0);
    expect(report.checks.searchIndex.status).toBe('operational');
    expect(report.endpoints.length).toBeGreaterThanOrEqual(8);

    const serialized = JSON.stringify(report).toLowerCase();
    expect(serialized).not.toContain('127.0.0.1');
    expect(serialized).not.toContain('launch-agent');
    expect(serialized).not.toContain('/users/');

    db.close();
  });

  it('derives custom self-hosted domain, wordmark, and white-label defaults from SITE_URL', () => {
    const custom = getSiteConfig({
      SITE_URL: 'https://cti.acme-sec.org/',
    });
    expect(custom.siteUrl).toBe('https://cti.acme-sec.org');
    expect(custom.siteHost).toBe('cti.acme-sec.org');
    expect(custom.wordmarkPrimary).toBe('cti');
    expect(custom.wordmarkAccent).toBe('.acme-sec.org');
    expect(custom.siteName).toBe('cti.acme-sec.org Threat Intelligence');
    expect(custom.maintainerName).toBeNull();
    expect(custom.extraNavUrl).toBeNull();
    expect(custom.userAgent).toContain('cti.acme-sec.org/1.0');

    const def = getSiteConfig({});
    expect(def.siteHost).toBe('intelligence.shafiq.my');
    expect(def.wordmarkPrimary).toBe('intelligence');
    expect(def.wordmarkAccent).toBe('.shafiq.my');
    expect(def.maintainerName).toBe('Muhammad Shafiq');
  });

  it('masks client subnets, hashes rate-limit traffic with CSPRNG HMAC-SHA256, and verifies zero user DB tables', () => {
    expect(maskClientIpSubnet('203.0.113.42')).toBe('203.0.113.0/24');
    expect(maskClientIpSubnet('::ffff:198.51.100.77')).toBe('198.51.100.0/24');
    expect(maskClientIpSubnet('2001:db8:abcd:1234:5678::1')).toBe('2001:db8:abcd::/48');

    const reqA = new Request('https://intelligence.shafiq.my/api/v1/cves', {
      headers: { 'cf-connecting-ip': '203.0.113.42' },
    });
    const reqB = new Request('https://intelligence.shafiq.my/api/v1/cves', {
      headers: { 'cf-connecting-ip': '203.0.113.199' },
    });
    const reqOther = new Request('https://intelligence.shafiq.my/api/v1/cves', {
      headers: { 'cf-connecting-ip': '198.51.100.10' },
    });

    const anonA = anonymizeRequestTraffic(reqA, 1_700_000_000_000);
    const anonB = anonymizeRequestTraffic(reqB, 1_700_000_000_000);
    const anonOther = anonymizeRequestTraffic(reqOther, 1_700_000_000_000);

    expect(anonA.ephemeralToken).toMatch(/^anon_[a-f0-9]{16}$/);
    expect(anonA.ephemeralToken).toBe(anonB.ephemeralToken); // host octet stripped before HMAC
    expect(anonA.ephemeralToken).not.toBe(anonOther.ephemeralToken);
    expect(anonA.ephemeralToken).not.toContain('203.0.113');

    // Advancing past 60m rotates the volatile CSPRNG salt and invalidates old digests
    const anonRotated = anonymizeRequestTraffic(reqA, 1_700_000_000_000 + 61 * 60 * 1000);
    expect(anonRotated.ephemeralToken).not.toBe(anonA.ephemeralToken);

    const db = createDatabase(':memory:');
    const schemaAudit = inspectDatabasePrivacySchema(db);
    expect(schemaAudit.zeroUserTablesVerified).toBe(true);
    expect(schemaAudit.userOrTrackingTables).toHaveLength(0);
    db.close();
  });
});
