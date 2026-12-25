import React from 'react';
import Link from 'next/link';
import { getSiteConfig } from '@/lib/site-config';
import { resolveServerStackContext } from '@/lib/stack-server';
import { CopyButton } from '@/components/CopyButton';
import { InteractiveApiTester, type ApiEndpointDoc } from '@/components/InteractiveApiTester';
import { PrivacyTrustVerifier } from '@/components/PrivacyTrustVerifier';
import { DEFAULT_RATE_LIMIT_PER_MIN } from '@/lib/rate-limit';

export const dynamic = 'force-dynamic';

export default async function ApiDocsPage() {
  const { siteUrl } = getSiteConfig();
  const stackCtx = await resolveServerStackContext();
  const activeStacks = stackCtx.effectiveStackIds;
  const stackQueryPrefix =
    activeStacks.length > 0 ? `?stack=${activeStacks.join(',')}` : '';
  const stackQueryAmp =
    activeStacks.length > 0 ? `&stack=${activeStacks.join(',')}` : '';

  const rssFeeds = [
    {
      name: 'Critical CVEs (RSS 2.0)',
      url: `${siteUrl}/feed/critical.xml${stackQueryPrefix}`,
      desc:
        activeStacks.length > 0
          ? `Scoped to your active My Stack (${activeStacks.length} technologies).`
          : 'Critical severity CVEs, optionally scoped via ?stack=slug1,slug2.',
    },
    {
      name: 'CISA KEV Active Exploits (RSS 2.0)',
      url: `${siteUrl}/feed/kev.xml${stackQueryPrefix}`,
      desc:
        activeStacks.length > 0
          ? `Scoped to your active My Stack (${activeStacks.length} technologies).`
          : 'Known Exploited Vulnerabilities catalog updates, optionally scoped via ?stack=.',
    },
    {
      name: 'Public PoC Repositories (RSS 2.0)',
      url: `${siteUrl}/feed/exploits.xml${stackQueryPrefix}`,
      desc:
        activeStacks.length > 0
          ? `Scoped to your active My Stack (${activeStacks.length} technologies).`
          : 'Newly discovered public GitHub proof-of-concept repositories.',
    },
  ];

  const endpoints: ApiEndpointDoc[] = [
    {
      path: '/api/v1/privacy',
      desc: 'Live zero-PII traffic masking proof (hourly rotating 256-bit CSPRNG HMAC-SHA256), TLS 1.3 posture, and live sqlite_master table audit.',
      cacheTtlSeconds: 0,
      rateLimitPerMinute: DEFAULT_RATE_LIMIT_PER_MIN,
    },
    {
      path: '/api/health',
      desc: 'Transparent subsystem health, database/FTS5 latency, dataset counts, and upstream feed freshness.',
      cacheTtlSeconds: 0,
      rateLimitPerMinute: DEFAULT_RATE_LIMIT_PER_MIN,
    },
    {
      path: `/api/v1/cves?kev=1&sort=epss&pageSize=5${stackQueryAmp}`,
      desc: 'Paginated CVE query (q, severity, kev=1, poc=1, ransomware=1, minEpss, stack, sort, page, pageSize).',
      cacheTtlSeconds: 120,
      rateLimitPerMinute: DEFAULT_RATE_LIMIT_PER_MIN,
    },
    {
      path: '/api/v1/cves/CVE-2024-3094',
      desc: 'Single CVE specification & cross-referenced advisories, PoCs, and vendor bulletins.',
      cacheTtlSeconds: 180,
      rateLimitPerMinute: DEFAULT_RATE_LIMIT_PER_MIN,
    },
    {
      path: `/api/v1/exploits?sort=stars&limit=5${stackQueryAmp}`,
      desc: 'Public GitHub PoC repositories enriched with CVSS, EPSS, and KEV flags.',
      cacheTtlSeconds: 180,
      rateLimitPerMinute: DEFAULT_RATE_LIMIT_PER_MIN,
    },
    {
      path: `/api/v1/iocs?limit=10${stackQueryAmp}`,
      desc: 'Defanged and raw Indicators of Compromise from ThreatFox, URLhaus, and MalwareBazaar.',
      cacheTtlSeconds: 120,
      rateLimitPerMinute: DEFAULT_RATE_LIMIT_PER_MIN,
    },
    {
      path: '/api/v1/stacks',
      desc: 'Supported technology stack identifiers, presets, and current CVE counts.',
      cacheTtlSeconds: 300,
      rateLimitPerMinute: DEFAULT_RATE_LIMIT_PER_MIN,
    },
    {
      path: `/api/v1/stats${stackQueryPrefix}`,
      desc: 'Aggregate counts and last synchronization timestamp.',
      cacheTtlSeconds: 120,
      rateLimitPerMinute: DEFAULT_RATE_LIMIT_PER_MIN,
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">
            Public JSON API &amp; RSS Feeds
          </h1>
          <p className="mt-1.5 text-[15.5px]" style={{ color: 'var(--ink-muted)' }}>
            Open, read-only endpoints at <code className="font-mono-code text-sm">{siteUrl}</code>.
            Every response includes <code className="font-mono-code text-sm">X-Response-Time</code>, <code className="font-mono-code text-sm">X-RateLimit-*</code>, and <code className="font-mono-code text-sm">Cache-Control</code> headers.
          </p>
        </div>
        <Link href="/status" className="ui-btn ui-btn-sky">
          ● View Live API &amp; Feed Health
        </Link>
      </div>

      {/* Verifiable Zero-Data-Retention, Traffic Masking & Encryption Trust Anchor */}
      <PrivacyTrustVerifier />

      {/* Interactive Live API Tester */}
      <InteractiveApiTester siteUrl={siteUrl} endpoints={endpoints} />

      {/* RSS 2.0 Feeds */}
      <section className="ui-card overflow-hidden">
        <div
          className="border-b px-5 py-4 text-[16px] font-semibold"
          style={{ borderColor: 'var(--border-hairline)' }}
        >
          RSS 2.0 Feeds (Slack, Microsoft Teams, Discord &amp; Feedly)
        </div>
        <div className="overflow-x-auto">
          <table className="ui-table">
            <thead>
              <tr>
                <th>Feed</th>
                <th>URL</th>
                <th>Notes</th>
                <th className="text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {rssFeeds.map((feed) => (
                <tr key={feed.name}>
                  <td className="font-medium whitespace-nowrap">{feed.name}</td>
                  <td
                    className="max-w-md font-mono-code text-[13px]"
                    style={{ color: 'var(--accent-blue)' }}
                  >
                    <span className="cell-1row">{feed.url}</span>
                  </td>
                  <td className="text-[13.5px]" style={{ color: 'var(--ink-muted)' }}>
                    {feed.desc}
                  </td>
                  <td className="text-right whitespace-nowrap">
                    <CopyButton value={feed.url} label="Copy URL" />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
