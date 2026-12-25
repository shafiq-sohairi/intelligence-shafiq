import type { NextRequest } from 'next/server';
import { searchCves } from '@/db/queries';
import { apiJson } from '@/lib/rate-limit';
import { parseStackSelection } from '@/lib/tech-stacks';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const startedAtMs = performance.now();
  const sp = req.nextUrl.searchParams;
  const stackIds = parseStackSelection(sp.get('stack'));
  const minEpssRaw = sp.get('minEpss');
  const minEpss = minEpssRaw ? Number(minEpssRaw) : undefined;
  const sortParam = sp.get('sort');
  const sort =
    sortParam && ['published', 'modified', 'cvss', 'epss', 'pocs'].includes(sortParam)
      ? (sortParam as 'published' | 'modified' | 'cvss' | 'epss' | 'pocs')
      : 'published';

  const result = searchCves({
    q: sp.get('q') ?? undefined,
    severity: sp.get('severity') ?? undefined,
    kevOnly: sp.get('kev') === '1' || sp.get('kev') === 'true',
    hasPoc: sp.get('poc') === '1' || sp.get('poc') === 'true',
    ransomwareOnly: sp.get('ransomware') === '1' || sp.get('ransomware') === 'true',
    minEpss,
    stackIds,
    sort,
    page: Number(sp.get('page') ?? '1') || 1,
    pageSize: Number(sp.get('pageSize') ?? '25') || 25,
  });

  return apiJson(
    req,
    { stackFilter: stackIds, ...result },
    { status: 200, cacheSeconds: 120, startedAtMs }
  );
}
