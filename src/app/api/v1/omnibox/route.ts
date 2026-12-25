import type { NextRequest } from 'next/server';
import { quickOmniboxSearch } from '@/db/queries';
import { apiJson } from '@/lib/rate-limit';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const startedAtMs = performance.now();
  const q = req.nextUrl.searchParams.get('q')?.trim() ?? '';
  if (!q) {
    return apiJson(
      req,
      { intent: { kind: 'text', value: '' }, cves: [], advisories: [], iocs: [] },
      { status: 200, cacheSeconds: 60, startedAtMs }
    );
  }
  const results = quickOmniboxSearch(q);
  return apiJson(req, results, { status: 200, cacheSeconds: 60, startedAtMs });
}
