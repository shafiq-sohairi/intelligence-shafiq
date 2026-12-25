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
    kevOnly: true,
    stackIds,
    sort: 'modified',
    pageSize: 40,
  });

  const stackSuffix = stackIds.length > 0 ? ` [${stackIds.join(', ')}]` : '';
  const xml = buildRssXml({
    title: `Shafiq Threat Intelligence — CISA KEV Active Exploits${stackSuffix}`,
    description: `Actively exploited vulnerabilities in CISA KEV${stackSuffix}`,
    siteUrl,
    feedUrl: `${siteUrl}/feed/kev.xml${stackIds.length ? `?stack=${stackIds.join(',')}` : ''}`,
    items: items.map((c) => ({
      title: `${c.id} [KEV${c.kevRansomwareUse === 'Known' ? ' · Ransomware' : ''}]`,
      link: `${siteUrl}/cve/${c.id}`,
      guid: `kev-${c.id}-${c.kevDateAdded ?? ''}`,
      pubDate: c.kevDateAdded ? `${c.kevDateAdded}T00:00:00.000Z` : c.publishedAt,
      description: `${c.description}${c.kevRequiredAction ? ` | Required Action: ${c.kevRequiredAction}` : ''}`,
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
