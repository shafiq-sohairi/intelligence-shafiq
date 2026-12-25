import type { NextRequest } from 'next/server';
import { getPlatformStats } from '@/db/queries';
import { apiJson } from '@/lib/rate-limit';
import { STACK_CATEGORIES, STACK_PRESETS, TECH_STACK_CATALOG } from '@/lib/tech-stacks';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const startedAtMs = performance.now();
  const stats = getPlatformStats();
  const stacks = TECH_STACK_CATALOG.map((item) => ({
    id: item.id,
    label: item.label,
    category: item.category,
    shortDesc: item.shortDesc,
    cveCount: stats.stackCounts[item.id] ?? 0,
  }));

  return apiJson(
    req,
    {
      categories: STACK_CATEGORIES,
      presets: STACK_PRESETS,
      stacks,
    },
    { status: 200, cacheSeconds: 300, startedAtMs, lastSyncedAt: stats.lastSyncAt }
  );
}
