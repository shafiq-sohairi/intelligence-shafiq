import React from 'react';
import Link from 'next/link';
import { ArrowUpRight, Search } from 'lucide-react';
import {
  getPlatformStats,
  getPriorityWatchlist,
  searchBriefings,
  searchExploits,
} from '@/db/queries';
import { resolveServerStackContext } from '@/lib/stack-server';
import {
  EmptyStateBox,
  EpssBadge,
  formatShortDate,
  InlineStackCell,
  KevBadge,
  PocBadge,
  SeverityBadge,
} from '@/components/Badges';

export const dynamic = 'force-dynamic';

export default async function HomePage({
  searchParams,
}: {
  searchParams: Promise<{ stack?: string }>;
}) {
  const sp = await searchParams;
  const stackCtx = await resolveServerStackContext(sp.stack);
  const activeStackIds = stackCtx.effectiveStackIds;
  const activeSet = new Set(activeStackIds);

  const stats = getPlatformStats(activeStackIds);
  const watchlist = getPriorityWatchlist(activeStackIds, 12);
  const recentExploits = searchExploits({ stackIds: activeStackIds, sort: 'recent', limit: 8 });
  const recentBriefings = searchBriefings({ stackIds: activeStackIds, limit: 8 });

  return (
    <div className="space-y-6">
      {/* Grounded Workbench Header — Zero Marketing Slogans */}
      <section className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
        <div>
          <h1 className="text-2xl font-bold tracking-tight sm:text-[26px]">
            Vulnerability &amp; Exploit Index
          </h1>
          <p className="mt-1 text-[15.5px]" style={{ color: 'var(--ink-muted)' }}>
            NIST NVD, CISA KEV, FIRST EPSS, GitHub package advisories, public PoCs, and vendor bulletins.
          </p>
        </div>

        <form action="/cves" method="GET" className="w-full lg:w-92">
          <div className="relative">
            <Search
              className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2"
              style={{ color: 'var(--ink-faint)' }}
            />
            <input
              type="text"
              name="q"
              placeholder="Search CVE, vendor, product, or CWE…"
              className="ui-input ui-input-search w-full"
            />
          </div>
        </form>
      </section>

      {/* Inline Facet Counts Bar (globally scoped when My Stack is active) */}
      <section className="ui-card flex flex-wrap items-center justify-between gap-x-6 gap-y-2 px-4 py-3 text-[14px]">
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
          <InlineStat
            href="/cves"
            value={stats.totalCves.toLocaleString()}
            label={activeStackIds.length ? 'Scoped CVEs' : 'CVEs'}
            valueColor="var(--accent-blue)"
          />
          <InlineStat
            href="/cves?severity=CRITICAL"
            value={stats.criticalCves.toLocaleString()}
            label="Critical"
            dotColor="var(--sev-crit-dot)"
          />
          <InlineStat
            href="/cves?kev=1"
            value={stats.kevCount.toLocaleString()}
            label="CISA KEV"
            dotColor="var(--sev-high-dot)"
          />
          <InlineStat
            href="/cves?minEpss=0.5&sort=epss"
            value={stats.highEpssCount.toLocaleString()}
            label="EPSS ≥ 50%"
            dotColor="var(--ok-dot)"
          />
          <InlineStat
            href="/exploits"
            value={stats.exploitsCount.toLocaleString()}
            label="Public PoCs"
          />
          <InlineStat
            href="/advisories"
            value={stats.advisoriesCount.toLocaleString()}
            label="Package Advisories"
          />
          <InlineStat
            href="/briefings"
            value={stats.briefingsCount.toLocaleString()}
            label="Bulletins"
          />
        </div>

        {activeStackIds.length > 0 && (
          <span
            className="font-mono-code text-xs"
            style={{ color: 'var(--accent-blue)' }}
          >
            ● Scoped to My Stack ({activeStackIds.length})
          </span>
        )}
      </section>

      {/* Primary Table Above the Fold: Actively Exploited & High-Risk CVEs */}
      <section className="ui-card overflow-hidden">
        <div
          className="flex flex-wrap items-baseline justify-between gap-2 border-b px-5 py-3.5"
          style={{ borderColor: 'var(--border-hairline)' }}
        >
          <div className="flex items-baseline gap-2.5">
            <h2 className="text-[17px] font-semibold tracking-tight">
              Actively Exploited &amp; High-Risk CVEs
            </h2>
            {activeStackIds.length > 0 && (
              <span
                className="font-mono-code text-xs"
                style={{ color: 'var(--accent-blue)' }}
              >
                filtered ({activeStackIds.length})
              </span>
            )}
          </div>
          <Link
            href="/cves"
            className="text-[13.5px] font-medium hover:underline"
            style={{ color: 'var(--accent-blue)' }}
          >
            All CVEs →
          </Link>
        </div>

        {watchlist.length === 0 ? (
          <div className="p-10 text-center text-[15px]" style={{ color: 'var(--ink-muted)' }}>
            No KEV or PoC vulnerabilities match the active stack filter. Switch to &ldquo;All Stacks&rdquo; above to view all entries.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="ui-table">
              <thead>
                <tr>
                  <th>CVE</th>
                  <th>Severity</th>
                  <th>EPSS (30d)</th>
                  <th>Signals</th>
                  <th>Description</th>
                  <th>Stack</th>
                  <th>Date</th>
                </tr>
              </thead>
              <tbody>
                {watchlist.map((cve) => (
                  <tr key={cve.id}>
                    <td className="whitespace-nowrap">
                      <Link
                        href={`/cve/${cve.id}`}
                        className="font-mono-code text-[14px] font-semibold hover:underline"
                        style={{ color: 'var(--accent-blue)' }}
                      >
                        {cve.id}
                      </Link>
                    </td>
                    <td className="whitespace-nowrap">
                      <SeverityBadge severity={cve.cvssSeverity} score={cve.cvssScore} />
                    </td>
                    <td className="whitespace-nowrap">
                      <EpssBadge score={cve.epssScore} percentile={cve.epssPercentile} />
                    </td>
                    <td className="whitespace-nowrap">
                      <div className="flex items-center gap-2">
                        {cve.inKev && <KevBadge ransomware={cve.kevRansomwareUse} />}
                        <PocBadge count={cve.pocCount} />
                        {!cve.inKev && cve.pocCount === 0 && (
                          <span className="font-mono-code text-xs" style={{ color: 'var(--ink-faint)' }}>
                            —
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="max-w-md min-w-[260px]">
                      <p className="cell-2row text-[14px]" style={{ color: 'var(--ink-secondary)' }}>
                        {cve.description}
                      </p>
                    </td>
                    <td className="whitespace-nowrap">
                      <InlineStackCell stackTags={cve.stackTags} activeSet={activeSet} max={2} />
                    </td>
                    <td
                      className="font-mono-code text-[12.5px] whitespace-nowrap"
                      style={{ color: 'var(--ink-muted)' }}
                    >
                      {formatShortDate(cve.kevDateAdded ?? cve.publishedAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Bottom Two-Column Tables (Uniform 2-Row Height, No Redundant Sub-captions) */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Vendor & CERT Bulletins (7 cols) */}
        <section className="ui-card overflow-hidden lg:col-span-7">
          <div
            className="flex items-baseline justify-between border-b px-5 py-3.5"
            style={{ borderColor: 'var(--border-hairline)' }}
          >
            <h2 className="text-[17px] font-semibold tracking-tight">
              Vendor &amp; CERT Bulletins
            </h2>
            <Link
              href="/briefings"
              className="text-[13.5px] font-medium hover:underline"
              style={{ color: 'var(--accent-blue)' }}
            >
              All bulletins →
            </Link>
          </div>

          {recentBriefings.length === 0 ? (
            <div className="p-6">
              <EmptyStateBox
                title="No bulletins in current stack scope"
                description="Switch to All Stacks to inspect recent CERT and vendor advisories."
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="ui-table">
                <thead>
                  <tr>
                    <th>Source</th>
                    <th>Bulletin</th>
                    <th>CVEs</th>
                    <th>Date</th>
                  </tr>
                </thead>
                <tbody>
                  {recentBriefings.map((b) => (
                    <tr key={b.id}>
                      <td
                        className="text-[13px] font-semibold whitespace-nowrap"
                        style={{ color: 'var(--ink-secondary)' }}
                      >
                        {b.sourceName}
                      </td>
                      <td className="max-w-xs">
                        <a
                          href={b.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="cell-2row text-[14px] font-medium hover:text-[var(--accent-blue)] hover:underline"
                        >
                          {b.title}
                        </a>
                      </td>
                      <td className="whitespace-nowrap">
                        {b.extractedCves.length === 0 ? (
                          <span className="font-mono-code text-xs" style={{ color: 'var(--ink-faint)' }}>
                            —
                          </span>
                        ) : (
                          <div className="flex items-center gap-1.5">
                            {b.extractedCves.slice(0, 1).map((cveId) => (
                              <Link
                                key={cveId}
                                href={`/cve/${cveId}`}
                                style={{ color: 'var(--accent-blue)' }}
                                className="font-mono-code text-xs font-medium hover:underline"
                              >
                                {cveId}
                              </Link>
                            ))}
                            {b.extractedCves.length > 1 && (
                              <span
                                className="font-mono-code text-[11px]"
                                style={{ color: 'var(--ink-muted)' }}
                              >
                                +{b.extractedCves.length - 1}
                              </span>
                            )}
                          </div>
                        )}
                      </td>
                      <td
                        className="font-mono-code text-[12.5px] whitespace-nowrap"
                        style={{ color: 'var(--ink-muted)' }}
                      >
                        {formatShortDate(b.publishedAt)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Recent Public PoCs (5 cols) */}
        <section className="ui-card overflow-hidden lg:col-span-5">
          <div
            className="flex items-baseline justify-between border-b px-5 py-3.5"
            style={{ borderColor: 'var(--border-hairline)' }}
          >
            <h2 className="text-[17px] font-semibold tracking-tight">
              Recent Public PoCs
            </h2>
            <Link
              href="/exploits"
              className="text-[13.5px] font-medium hover:underline"
              style={{ color: 'var(--accent-blue)' }}
            >
              All PoCs →
            </Link>
          </div>

          {recentExploits.length === 0 ? (
            <div className="p-6">
              <EmptyStateBox
                title="No PoCs in current stack scope"
                description="No public GitHub proof-of-concept repositories match the active stack filter."
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="ui-table">
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>Repository</th>
                    <th className="text-right">Stars</th>
                  </tr>
                </thead>
                <tbody>
                  {recentExploits.map((exp) => (
                    <tr key={exp.repoId}>
                      <td className="whitespace-nowrap">
                        <Link
                          href={`/cve/${exp.cveId}`}
                          className="font-mono-code text-[13px] font-semibold hover:underline"
                          style={{ color: 'var(--accent-blue)' }}
                        >
                          {exp.cveId}
                        </Link>
                      </td>
                      <td className="max-w-[230px]">
                        <div className="min-h-[2.9em] max-h-[2.9em] flex flex-col justify-center">
                          <a
                            href={exp.htmlUrl}
                            target="_blank"
                            rel="noopener noreferrer nofollow"
                            className="cell-1row inline-flex items-center gap-1 font-mono-code text-[13px] font-medium hover:underline"
                          >
                            <span className="truncate">{exp.fullName}</span>
                            <ArrowUpRight className="h-3 w-3 shrink-0 opacity-50" />
                          </a>
                          <p
                            className="cell-1row text-[12.5px]"
                            style={{ color: 'var(--ink-muted)' }}
                          >
                            {exp.description || 'Proof-of-concept repository'}
                          </p>
                        </div>
                      </td>
                      <td
                        className="text-right font-mono-code text-[12.5px] whitespace-nowrap"
                        style={{ color: 'var(--ink-muted)' }}
                      >
                        {exp.stars}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

function InlineStat({
  href,
  value,
  label,
  dotColor,
  valueColor,
}: {
  href: string;
  value: string;
  label: string;
  dotColor?: string;
  valueColor?: string;
}) {
  return (
    <Link
      href={href}
      className="inline-flex items-baseline gap-1.5 transition hover:opacity-80"
    >
      {dotColor && (
        <span
          className="h-2 w-2 self-center rounded-full"
          style={{ background: dotColor }}
        />
      )}
      <span
        className="font-mono-code text-[16px] font-bold"
        style={valueColor ? { color: valueColor } : { color: 'var(--ink-primary)' }}
      >
        {value}
      </span>
      <span className="text-[13.5px]" style={{ color: 'var(--ink-muted)' }}>
        {label}
      </span>
    </Link>
  );
}
