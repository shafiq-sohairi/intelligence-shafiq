import type { NextRequest } from 'next/server';
import { searchIocs } from '@/db/queries';
import { apiJson } from '@/lib/rate-limit';
import { parseStackSelection } from '@/lib/tech-stacks';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const startedAtMs = performance.now();
  const sp = req.nextUrl.searchParams;
  const stackIds = parseStackSelection(sp.get('stack'));
  const includeUntagged = sp.get('includeUntagged') === '1' || sp.get('includeUntagged') === 'true';

  const result = searchIocs({
    q: sp.get('q') ?? undefined,
    source: sp.get('source') ?? undefined,
    iocType: sp.get('type') ?? undefined,
    stackIds,
    includeUntagged,
    limit: Number(sp.get('limit') ?? '50') || 50,
  });

  return apiJson(
    req,
    { stackFilter: stackIds, ...result },
    { status: 200, cacheSeconds: 120, startedAtMs }
  );
}
