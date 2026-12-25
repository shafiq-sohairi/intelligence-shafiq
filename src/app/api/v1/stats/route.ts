import type { NextRequest } from 'next/server';
import { getPlatformStats } from '@/db/queries';
import { apiJson } from '@/lib/rate-limit';
import { parseStackSelection } from '@/lib/tech-stacks';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const startedAtMs = performance.now();
  const stackIds = parseStackSelection(req.nextUrl.searchParams.get('stack'));
  const stats = getPlatformStats(stackIds);
  return apiJson(
    req,
    { stackFilter: stackIds, stats },
    { status: 200, cacheSeconds: 120, startedAtMs, lastSyncedAt: stats.lastSyncAt }
  );
}
