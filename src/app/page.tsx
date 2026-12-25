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
  KevBadge,
  PocBadge,
  SeverityBadge,
  StackTagChip,
} from '@/components/Badges';
import { StackQuickOnboarding } from '@/components/StackQuickOnboarding';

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
      {/* Header + Inline Search */}
      <section className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-[26px]">
            Vulnerability &amp; Threat Index
          </h1>
          <p className="mt-1 max-w-2xl text-[13.5px]" style={{ color: 'var(--ink-muted)' }}>
            Cross-referenced CVEs, CISA known exploited vulnerabilities, FIRST EPSS scores, package advisories, and public PoC repositories.
          </p>
        </div>

        <form action="/cves" method="GET" className="w-full lg:w-88">
          <div className="relative">
            <Search
              className="pointer-events-none absolute top-2.5 left-3 h-4 w-4"
              style={{ color: 'var(--ink-faint)' }}
            />
            <input
              type="text"
              name="q"
              placeholder="Filter by CVE, vendor, product, or CWE…"
              className="ui-input ui-input-search w-full"
            />
          </div>
        </form>
      </section>

      {/* Single-row Stack Pill Bar */}
      <StackQuickOnboarding
        hasSavedStack={stackCtx.savedStackIds.length > 0}
        filterEnabled={stackCtx.filterEnabled}
        activeIds={activeStackIds}
      />

      {/* Unified 6-Column KPI Panel */}
      <section
        className="ui-card grid grid-cols-2 divide-x divide-y overflow-hidden sm:grid-cols-3 lg:grid-cols-6 lg:divide-y-0"
        style={{ borderColor: 'var(--border-hairline)' }}
      >
        <KpiCell
          label={activeStackIds.length ? 'Scoped CVEs' : 'Indexed CVEs'}
          value={stats.totalCves.toLocaleString()}
          sub="NIST NVD + KEV"
          href="/cves"
        />
        <KpiCell
          label="Critical"
          value={stats.criticalCves.toLocaleString()}
          sub="CVSS ≥ 9.0"
          href="/cves?severity=CRITICAL"
          dotColor="var(--sev-crit-dot)"
        />
        <KpiCell
          label="CISA KEV"
          value={stats.kevCount.toLocaleString()}
          sub="Exploited in wild"
          href="/cves?kev=1"
          dotColor="var(--sev-high-dot)"
        />
        <KpiCell
          label="EPSS ≥ 50%"
          value={stats.highEpssCount.toLocaleString()}
          sub="30-day exploit risk"
          href="/cves?minEpss=0.5&sort=epss"
        />
        <KpiCell
          label="Public PoCs"
          value={stats.exploitsCount.toLocaleString()}
          sub="GitHub repositories"
          href="/exploits"
        />
        <KpiCell
          label="Advisories"
          value={stats.advisoriesCount.toLocaleString()}
          sub={`GHSA · ${stats.iocsCount} IOCs`}
          href="/advisories"
        />
      </section>

      {/* Primary Card: Actively Exploited & High-Risk Vulnerabilities */}
      <section className="ui-card overflow-hidden">
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-b px-5 py-3.5"
          style={{ borderColor: 'var(--border-hairline)' }}
        >
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-[14.5px] font-semibold tracking-tight">
                Actively Exploited &amp; High-Risk Vulnerabilities
              </h2>
              {activeStackIds.length > 0 && (
                <span
                  className="rounded-full border px-2 py-0.5 font-mono-code text-[10.5px] font-medium"
                  style={{
                    borderColor: 'var(--accent-blue-border)',
                    background: 'var(--accent-blue-bg)',
                    color: 'var(--accent-blue)',
                  }}
                >
                  {activeStackIds.length} stack filter{activeStackIds.length === 1 ? '' : 's'}
                </span>
              )}
            </div>
            <p className="text-xs" style={{ color: 'var(--ink-muted)' }}>
              Prioritized by CISA KEV active exploitation, public PoC repositories, and 30-day EPSS probability.
            </p>
          </div>
          <Link href="/cves" className="ui-btn text-xs">
            <span>Explore all CVEs</span>
          </Link>
        </div>

        {watchlist.length === 0 ? (
          <div className="p-8 text-center text-xs" style={{ color: 'var(--ink-muted)' }}>
            No high-risk KEV or PoC vulnerabilities match the active stack filter. Select &ldquo;All Stacks&rdquo; above to view global entries.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="ui-table">
              <thead>
                <tr>
                  <th>CVE ID</th>
                  <th>Severity</th>
                  <th>EPSS (30d)</th>
                  <th>Signals</th>
                  <th>Description &amp; Affected Stack</th>
                  <th>Date</th>
                </tr>
              </thead>
              <tbody>
                {watchlist.map((cve) => (
                  <tr key={cve.id}>
                    <td className="whitespace-nowrap">
                      <Link
                        href={`/cve/${cve.id}`}
                        className="font-mono-code text-[13px] font-semibold hover:underline"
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
                      <div className="flex flex-wrap gap-1">
                        {cve.inKev && <KevBadge ransomware={cve.kevRansomwareUse} />}
                        <PocBadge count={cve.pocCount} />
                        {!cve.inKev && cve.pocCount === 0 && (
                          <span className="font-mono-code text-xs" style={{ color: 'var(--ink-faint)' }}>
                            —
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="max-w-xl">
                      <p
                        className="line-clamp-2 text-[13px] leading-relaxed"
                        style={{ color: 'var(--ink-secondary)' }}
                      >
                        {cve.description}
                      </p>
                      {cve.stackTags.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap gap-1">
                          {cve.stackTags.slice(0, 6).map((tag) => (
                            <StackTagChip
                              key={tag}
                              stackId={tag}
                              highlighted={activeSet.has(tag)}
                              href={`/cves?stack=${tag}`}
                            />
                          ))}
                        </div>
                      )}
                    </td>
                    <td
                      className="font-mono-code text-xs whitespace-nowrap"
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

      {/* Bottom Two-Column Cards: Vendor Bulletins & Recent Public PoCs */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Vendor & CERT Bulletins (7 cols) */}
        <section className="ui-card overflow-hidden lg:col-span-7">
          <div
            className="flex items-center justify-between border-b px-5 py-3.5"
            style={{ borderColor: 'var(--border-hairline)' }}
          >
            <div>
              <h2 className="text-[14.5px] font-semibold tracking-tight">
                Vendor &amp; CERT Security Bulletins
              </h2>
              <p className="text-xs" style={{ color: 'var(--ink-muted)' }}>
                Dispatches with automatically extracted CVE references
              </p>
            </div>
            <Link href="/briefings" className="ui-btn text-xs">
              All bulletins
            </Link>
          </div>

          {recentBriefings.length === 0 ? (
            <div className="p-6">
              <EmptyStateBox
                title="No bulletins in current stack scope"
                description="Switch to All Stacks to inspect all recent CERT and vendor advisories."
              />
            </div>
          ) : (
            <div className="divide-y" style={{ borderColor: 'var(--border-hairline)' }}>
              {recentBriefings.map((b) => (
                <div
                  key={b.id}
                  className="px-5 py-3.5 transition hover:bg-[var(--bg-hover)]"
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-semibold" style={{ color: 'var(--ink-secondary)' }}>
                      {b.sourceName}
                    </span>
                    <span className="font-mono-code" style={{ color: 'var(--ink-muted)' }}>
                      {formatShortDate(b.publishedAt)}
                    </span>
                  </div>
                  <a
                    href={b.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="mt-1 inline-flex items-baseline gap-1 text-[13.5px] font-medium hover:underline"
                  >
                    <span>{b.title}</span>
                    <ArrowUpRight className="h-3 w-3 shrink-0 opacity-50" />
                  </a>
                  {b.extractedCves.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {b.extractedCves.slice(0, 6).map((cveId) => (
                        <Link
                          key={cveId}
                          href={`/cve/${cveId}`}
                          style={{
                            background: 'var(--bg-subtle)',
                            borderColor: 'var(--border-hairline)',
                          }}
                          className="rounded-[5px] border px-1.5 py-0.5 font-mono-code text-[11px] font-medium hover:border-[var(--border-strong)]"
                        >
                          {cveId}
                        </Link>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Recent Public PoCs (5 cols) */}
        <section className="ui-card overflow-hidden lg:col-span-5">
          <div
            className="flex items-center justify-between border-b px-5 py-3.5"
            style={{ borderColor: 'var(--border-hairline)' }}
          >
            <div>
              <h2 className="text-[14.5px] font-semibold tracking-tight">
                Recent Public PoC Repositories
              </h2>
              <p className="text-xs" style={{ color: 'var(--ink-muted)' }}>
                Newly updated exploit proof-of-concepts on GitHub
              </p>
            </div>
            <Link href="/exploits" className="ui-btn text-xs">
              All PoCs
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
            <div className="divide-y" style={{ borderColor: 'var(--border-hairline)' }}>
              {recentExploits.map((exp) => (
                <div
                  key={exp.repoId}
                  className="px-5 py-3.5 transition hover:bg-[var(--bg-hover)]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <Link
                      href={`/cve/${exp.cveId}`}
                      className="font-mono-code text-xs font-semibold hover:underline"
                    >
                      {exp.cveId}
                    </Link>
                    <span
                      className="rounded border px-1.5 py-0.5 font-mono-code text-[11px]"
                      style={{
                        borderColor: 'var(--border-hairline)',
                        background: 'var(--bg-subtle)',
                        color: 'var(--ink-secondary)',
                      }}
                    >
                      ★ {exp.stars}
                    </span>
                  </div>
                  <a
                    href={exp.htmlUrl}
                    target="_blank"
                    rel="noopener noreferrer nofollow"
                    className="mt-1 inline-flex items-center gap-1 font-mono-code text-xs font-medium hover:underline"
                    style={{ color: 'var(--accent-blue)' }}
                  >
                    <span className="truncate">{exp.fullName}</span>
                    <ArrowUpRight className="h-3 w-3 shrink-0 opacity-60" />
                  </a>
                  {exp.description && (
                    <p
                      className="mt-1 line-clamp-2 text-xs leading-relaxed"
                      style={{ color: 'var(--ink-muted)' }}
                    >
                      {exp.description}
                    </p>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

function KpiCell({
  label,
  value,
  sub,
  href,
  dotColor,
}: {
  label: string;
  value: string;
  sub: string;
  href: string;
  dotColor?: string;
}) {
  return (
    <Link
      href={href}
      className="block px-4 py-3.5 transition hover:bg-[var(--bg-hover)]"
      style={{ borderColor: 'var(--border-hairline)' }}
    >
      <div className="flex items-center gap-1.5 text-xs font-medium" style={{ color: 'var(--ink-muted)' }}>
        {dotColor && (
          <span
            className="h-1.5 w-1.5 rounded-full"
            style={{ background: dotColor }}
          />
        )}
        <span>{label}</span>
      </div>
      <div className="mt-1.5 font-mono-code text-[22px] font-semibold tracking-tight leading-none">
        {value}
      </div>
      <div className="mt-1.5 text-[11px]" style={{ color: 'var(--ink-faint)' }}>
        {sub}
      </div>
    </Link>
  );
}
