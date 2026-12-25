import type { NextRequest } from 'next/server';
import { buildPublicHealthReport } from '@/lib/health';
import { apiJson } from '@/lib/rate-limit';
import { getSiteConfig } from '@/lib/site-config';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const startedAtMs = performance.now();
  try {
    const report = buildPublicHealthReport();
    return apiJson(req, report, {
      status: 200,
      cacheSeconds: 0,
      startedAtMs,
      lastSyncedAt: report.checks.ingestionPipeline.lastSuccessAt,
    });
  } catch {
    return apiJson(
      req,
      {
        status: 'degraded',
        service: getSiteConfig().siteHost,
        timestamp: new Date().toISOString(),
        error: 'Health probe encountered a temporary database read error.',
      },
      { status: 503, cacheSeconds: 0, startedAtMs }
    );
  }
}
