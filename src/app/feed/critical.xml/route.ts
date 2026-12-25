import { NextResponse, type NextRequest } from 'next/server';
import { searchCves } from '@/db/queries';
import { buildRssXml } from '@/lib/rss';
import { resolveServerStackContext } from '@/lib/stack-server';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const siteUrl = process.env.NEXT_PUBLIC_SITE_URL ?? 'https://intelligence.shafiq.my';
  const rawStackParam = req.nextUrl.searchParams.get('stack') ?? undefined;
  const stackCtx = await resolveServerStackContext(rawStackParam);
  const stackIds = stackCtx.effectiveStackIds;

  const { items } = searchCves({
    severity: 'CRITICAL',
    stackIds,
    sort: 'published',
    pageSize: 40,
  });

  const stackSuffix = stackIds.length > 0 ? ` [${stackIds.join(', ')}]` : '';
  const xml = buildRssXml({
    title: `Shafiq Threat Intelligence — Critical CVEs${stackSuffix}`,
    description: `Critical severity CVEs aggregated from NIST NVD, CISA KEV, FIRST EPSS & GitHub${stackSuffix}`,
    siteUrl,
    feedUrl: `${siteUrl}/feed/critical.xml${stackIds.length ? `?stack=${stackIds.join(',')}` : ''}`,
    items: items.map((c) => ({
      title: `${c.id} (${c.cvssScore?.toFixed(1) ?? 'CRITICAL'}${c.inKev ? ' · CISA KEV' : ''}${c.pocCount > 0 ? ` · ${c.pocCount} PoC` : ''})`,
      link: `${siteUrl}/cve/${c.id}`,
      guid: `cve-critical-${c.id}`,
      pubDate: c.publishedAt,
      description: c.description,
      categories: c.stackTags,
    })),
  });

  const isCookieScoped = rawStackParam === undefined && stackIds.length > 0;
  return new NextResponse(xml, {
    headers: {
      'Content-Type': 'application/rss+xml; charset=utf-8',
      'Cache-Control': isCookieScoped
        ? 'private, no-cache'
        : 'public, s-maxage=300, stale-while-revalidate=600',
    },
  });
}
