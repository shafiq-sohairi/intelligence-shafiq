import { XMLParser } from 'fast-xml-parser';
import type { TiDatabase } from '../../db/client';
import {
  setSyncCursor,
  upsertBriefingsBatch,
  type BriefingUpsertInput,
} from '../../db/upsert';
import { fetchWithRetry } from '../http';

export interface VendorFeedSource {
  name: string;
  url: string;
}

export const VENDOR_FEED_SOURCES: VendorFeedSource[] = [
  { name: 'CISA Advisories', url: 'https://www.cisa.gov/cybersecurity-advisories/all.xml' },
  { name: 'Microsoft MSRC', url: 'https://api.msrc.microsoft.com/update-guide/rss' },
  {
    name: 'Google Project Zero',
    url: 'https://googleprojectzero.blogspot.com/feeds/posts/default?alt=rss',
  },
  { name: 'GitHub Security', url: 'https://github.blog/security/feed/' },
  { name: 'Cloudflare Security', url: 'https://blog.cloudflare.com/tag/security/rss/' },
  { name: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews' },
];

const xmlParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
});

function stripHtml(html: string | undefined | null): string {
  if (!html) return '';
  return String(html)
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

export function parseRssOrAtomXml(sourceName: string, xmlText: string): BriefingUpsertInput[] {
  const doc = xmlParser.parse(xmlText) as Record<string, unknown>;
  const out: BriefingUpsertInput[] = [];

  // RSS 2.0
  const rssChannel = (doc.rss as { channel?: { item?: unknown } } | undefined)?.channel;
  const rssItems = rssChannel?.item
    ? Array.isArray(rssChannel.item)
      ? rssChannel.item
      : [rssChannel.item]
    : [];

  for (const item of rssItems as Array<Record<string, unknown>>) {
    const title = stripHtml(String(item.title ?? ''));
    const link = String(item.link ?? '').trim();
    if (!title || !link.startsWith('http')) continue;
    const rawDate = String(item.pubDate ?? item['dc:date'] ?? '');
    const parsedDate = new Date(rawDate);
    const publishedAt = Number.isNaN(parsedDate.getTime())
      ? new Date().toISOString()
      : parsedDate.toISOString();
    const summary = stripHtml(String(item.description ?? item['content:encoded'] ?? ''));

    out.push({
      sourceName,
      title,
      url: link,
      summary: summary.slice(0, 600),
      publishedAt,
    });
  }

  // Atom
  const atomFeed = doc.feed as { entry?: unknown } | undefined;
  const atomEntries = atomFeed?.entry
    ? Array.isArray(atomFeed.entry)
      ? atomFeed.entry
      : [atomFeed.entry]
    : [];

  for (const entry of atomEntries as Array<Record<string, unknown>>) {
    const rawTitle =
      typeof entry.title === 'object' && entry.title !== null
        ? String((entry.title as Record<string, unknown>)['#text'] ?? '')
        : String(entry.title ?? '');
    const title = stripHtml(rawTitle);

    let link = '';
    if (Array.isArray(entry.link)) {
      const alt = entry.link.find(
        (l: Record<string, unknown>) => !l['@_rel'] || l['@_rel'] === 'alternate'
      ) as Record<string, unknown> | undefined;
      link = String(alt?.['@_href'] ?? '');
    } else if (typeof entry.link === 'object' && entry.link !== null) {
      link = String((entry.link as Record<string, unknown>)['@_href'] ?? '');
    } else if (typeof entry.link === 'string') {
      link = entry.link;
    }

    if (!title || !link.startsWith('http')) continue;
    const rawDate = String(entry.published ?? entry.updated ?? '');
    const parsedDate = new Date(rawDate);
    const publishedAt = Number.isNaN(parsedDate.getTime())
      ? new Date().toISOString()
      : parsedDate.toISOString();
    const rawSummary =
      typeof entry.summary === 'object' && entry.summary !== null
        ? String((entry.summary as Record<string, unknown>)['#text'] ?? '')
        : String(entry.summary ?? entry.content ?? '');

    out.push({
      sourceName,
      title,
      url: link.trim(),
      summary: stripHtml(rawSummary).slice(0, 600),
      publishedAt,
    });
  }

  return out.slice(0, 30);
}

export async function syncBriefingsConnector(db: TiDatabase): Promise<number> {
  let total = 0;

  await Promise.all(
    VENDOR_FEED_SOURCES.map(async (feed) => {
      try {
        const res = await fetchWithRetry(feed.url, { timeoutMs: 20000, retries: 1 });
        if (!res.ok) return;
        const xml = await res.text();
        const items = parseRssOrAtomXml(feed.name, xml);
        total += upsertBriefingsBatch(db, items);
      } catch {
        // Individual feed failures do not fail the whole briefing run
      }
    })
  );

  setSyncCursor(db, 'vendor_briefings', new Date().toISOString());
  return total;
}
