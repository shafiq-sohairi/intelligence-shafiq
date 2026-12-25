import { describe, expect, it } from 'vitest';
import { createDatabase } from '../src/db/client';
import { finishSyncRun, startSyncRun, upsertCveBatch } from '../src/db/upsert';
import { buildPublicHealthReport, sanitizePublicNote } from '../src/lib/health';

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
    expect(serialized).not.toContain('mac mini');
    expect(serialized).not.toContain('macmini');
    expect(serialized).not.toContain('launchd');
    expect(serialized).not.toContain('hekerman');

    db.close();
  });
});
