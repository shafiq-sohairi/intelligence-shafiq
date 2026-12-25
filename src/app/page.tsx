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
    <div className="space-y-7">
      {/* DefendFlow-style Micro Telemetry Ribbon */}
      <div
        className="hidden flex-wrap items-center justify-between gap-2 font-mono-code text-[11px] uppercase tracking-[0.14em] md:flex"
        style={{ color: 'var(--ink-faint)' }}
      >
        <span>[INDEX: OPEN THREAT INTELLIGENCE]</span>
        <span>HOURLY AUTO-SYNC · PUBLIC REST &amp; RSS · ZERO VENDOR LOCK-IN</span>
        <span className="inline-flex items-center gap-1.5" style={{ color: 'var(--ink-muted)' }}>
          <span className="h-1.5 w-1.5 rounded-full" style={{ background: 'var(--ok-dot)' }} />
          NVD · CISA KEV · EPSS · GHSA · ABUSE.CH
        </span>
      </div>

      {/* DefendFlow-style Hero Masthead + Inline Search */}
      <section className="flex flex-col justify-between gap-6 pt-1 lg:flex-row lg:items-end">
        <div className="max-w-3xl">
          <div className="df-eyebrow">Multi-Source Vulnerability Lineage</div>
          <h1 className="mt-3 text-3xl font-bold tracking-tight sm:text-[38px] sm:leading-[1.12]">
            Threat intelligence beyond raw feeds.{' '}
            <span className="font-serif-brand block sm:inline">
              Scoped to your exact stack.
            </span>
          </h1>
          <p
            className="mt-3 max-w-2xl text-[16px] leading-relaxed"
            style={{ color: 'var(--ink-muted)' }}
          >
            Unify NIST NVD CVEs, CISA known exploited vulnerabilities, FIRST EPSS 30-day probabilities, GitHub package advisories, and public proof-of-concept repositories in one open reference.
          </p>
        </div>

        <form action="/cves" method="GET" className="w-full lg:w-96">
          <div className="relative">
            <Search
              className="pointer-events-none absolute top-3 left-3.5 h-4 w-4"
              style={{ color: 'var(--ink-faint)' }}
            />
            <input
              type="text"
              name="q"
              placeholder="Search CVE, vendor, product, or CWE…"
              className="ui-input ui-input-search w-full py-2.5 text-[14.5px]"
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
          valueColor="var(--accent-blue)"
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
          valueColor="var(--ok-ink)"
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

      {/* Primary Featured Card: Actively Exploited & High-Risk Vulnerabilities (Strict 2-row height) */}
      <section className="ui-card-featured overflow-hidden">
        <div
          className="flex flex-wrap items-center justify-between gap-3 border-b px-5 py-4"
          style={{ borderColor: 'var(--border-hairline)' }}
        >
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-[18px] font-semibold tracking-tight">
                Actively Exploited &amp; High-Risk Vulnerabilities
              </h2>
              {activeStackIds.length > 0 && (
                <span
                  className="rounded-[4px] border px-2 py-0.5 font-mono-code text-[11px] font-medium uppercase tracking-wider"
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
            <p className="mt-0.5 text-[14px]" style={{ color: 'var(--ink-muted)' }}>
              Prioritized by CISA KEV active exploitation, public PoC repositories, and 30-day EPSS probability.
            </p>
          </div>
          <Link href="/cves" className="ui-btn ui-btn-sky">
            <span>Explore all CVEs →</span>
          </Link>
        </div>

        {watchlist.length === 0 ? (
          <div className="p-10 text-center text-[15px]" style={{ color: 'var(--ink-muted)' }}>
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
                      <div className="flex items-center gap-1">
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

      {/* Bottom Two-Column Tables: Both Strictly Uniform 2-Row Height */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Vendor & CERT Bulletins (7 cols) */}
        <section className="ui-card overflow-hidden lg:col-span-7">
          <div
            className="flex items-center justify-between border-b px-5 py-4"
            style={{ borderColor: 'var(--border-hairline)' }}
          >
            <div>
              <h2 className="text-[17.5px] font-semibold tracking-tight">
                Vendor &amp; CERT Security Bulletins
              </h2>
              <p className="mt-0.5 text-[14px]" style={{ color: 'var(--ink-muted)' }}>
                Upstream advisories with extracted CVE cross-links
              </p>
            </div>
            <Link href="/briefings" className="ui-btn">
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
                          <div className="flex items-center gap-1">
                            {b.extractedCves.slice(0, 1).map((cveId) => (
                              <Link
                                key={cveId}
                                href={`/cve/${cveId}`}
                                style={{
                                  background: 'var(--accent-blue-bg)',
                                  borderColor: 'var(--accent-blue-border)',
                                  color: 'var(--accent-blue)',
                                }}
                                className="rounded-[4px] border px-1.5 py-0.5 font-mono-code text-[11px] font-medium"
                              >
                                {cveId}
                              </Link>
                            ))}
                            {b.extractedCves.length > 1 && (
                              <span
                                className="rounded-[4px] border px-1.5 py-0.5 font-mono-code text-[11px]"
                                style={{
                                  borderColor: 'var(--border-hairline)',
                                  background: 'var(--bg-subtle)',
                                  color: 'var(--ink-muted)',
                                }}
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
            className="flex items-center justify-between border-b px-5 py-4"
            style={{ borderColor: 'var(--border-hairline)' }}
          >
            <div>
              <h2 className="text-[17.5px] font-semibold tracking-tight">
                Recent Public PoCs
              </h2>
              <p className="mt-0.5 text-[14px]" style={{ color: 'var(--ink-muted)' }}>
                Newly updated GitHub exploit repositories
              </p>
            </div>
            <Link href="/exploits" className="ui-btn">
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
            <div className="overflow-x-auto">
              <table className="ui-table">
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>Repository &amp; Notes</th>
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
                            <ArrowUpRight className="h-3 w-3 shrink-0 opacity-60" />
                          </a>
                          <p
                            className="cell-1row text-[12.5px]"
                            style={{ color: 'var(--ink-muted)' }}
                          >
                            {exp.description || 'Public proof-of-concept repository'}
                          </p>
                        </div>
                      </td>
                      <td
                        className="text-right font-mono-code text-[12.5px] whitespace-nowrap"
                        style={{ color: 'var(--ink-secondary)' }}
                      >
                        ★ {exp.stars}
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

function KpiCell({
  label,
  value,
  sub,
  href,
  dotColor,
  valueColor,
}: {
  label: string;
  value: string;
  sub: string;
  href: string;
  dotColor?: string;
  valueColor?: string;
}) {
  return (
    <Link
      href={href}
      className="block px-5 py-4 transition hover:bg-[var(--bg-hover)]"
      style={{ borderColor: 'var(--border-hairline)' }}
    >
      <div
        className="flex items-center gap-1.5 text-[13.5px] font-medium"
        style={{ color: 'var(--ink-muted)' }}
      >
        {dotColor && (
          <span
            className="h-2 w-2 rounded-full"
            style={{ background: dotColor }}
          />
        )}
        <span>{label}</span>
      </div>
      <div
        className="mt-2 font-mono-code text-[26px] font-bold tracking-tight leading-none"
        style={valueColor ? { color: valueColor } : undefined}
      >
        {value}
      </div>
      <div className="mt-2 text-[12.5px]" style={{ color: 'var(--ink-faint)' }}>
        {sub}
      </div>
    </Link>
  );
}
