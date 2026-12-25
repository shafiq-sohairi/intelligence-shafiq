import type { NextRequest } from 'next/server';
import { searchIocs } from '@/db/queries';
import { apiJson } from '@/lib/rate-limit';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const startedAtMs = performance.now();
  const sp = req.nextUrl.searchParams;
  const result = searchIocs({
    q: sp.get('q') ?? undefined,
    source: sp.get('source') ?? undefined,
    iocType: sp.get('type') ?? undefined,
    limit: Number(sp.get('limit') ?? '50') || 50,
  });

  return apiJson(req, result, { status: 200, cacheSeconds: 120, startedAtMs });
}
