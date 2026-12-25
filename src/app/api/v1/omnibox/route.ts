import type { NextRequest } from 'next/server';
import { quickOmniboxSearch } from '@/db/queries';
import { apiJson } from '@/lib/rate-limit';
import { resolveServerStackContext } from '@/lib/stack-server';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const startedAtMs = performance.now();
  const sp = req.nextUrl.searchParams;
  const q = sp.get('q')?.trim() ?? '';
  const rawStackParam = sp.get('stack') ?? undefined;
  const stackCtx = await resolveServerStackContext(rawStackParam);
  const cacheSeconds = rawStackParam !== undefined ? 60 : 0;

  if (!q) {
    return apiJson(
      req,
      {
        intent: { kind: 'text', value: '' },
        stackFilter: stackCtx.effectiveStackIds,
        exactIdFallback: false,
        cves: [],
        advisories: [],
        exploits: [],
        briefings: [],
        iocs: [],
      },
      { status: 200, cacheSeconds, startedAtMs }
    );
  }

  const results = quickOmniboxSearch(q, stackCtx.effectiveStackIds);
  return apiJson(req, results, { status: 200, cacheSeconds, startedAtMs });
}
