import React from 'react';
import Link from 'next/link';
import { ArrowUpRight, Search } from 'lucide-react';
import {
  getPlatformStats,
  getPriorityWatchlist,
  searchAdvisories,
  searchBriefings,
  searchExploits,
  searchIocs,
} from '@/db/queries';
import { resolveServerStackContext, type SignalPriorityMode } from '@/lib/stack-server';
import {
  EmptyStateBox,
  EpssBadge,
  formatShortDate,
  InlineStackCell,
  KevBadge,
  PocBadge,
  SeverityBadge,
} from '@/components/Badges';
import { CopyButton } from '@/components/CopyButton';

export const dynamic = 'force-dynamic';

const SIGNAL_LABELS: Record<SignalPriorityMode, string> = {
  all: 'Ranked by active exploitation & severity',
  kev: 'CISA Known Exploited Vulnerabilities only',
  poc: 'Vulnerabilities with public GitHub PoCs',
  critical_high: 'Critical & High severity (CVSS ≥ 7.0)',
  epss: 'Elevated 30-day exploit probability (EPSS ≥ 30%)',
};

export default async function HomePage({
  searchParams,
}: {
  searchParams: Promise<{
    stack?: string;
    streams?: string;
    signal?: string;
  }>;
}) {
  const sp = await searchParams;
  const stackCtx = await resolveServerStackContext(sp.stack, {
    urlStreamsParam: sp.streams,
    urlSignalParam: sp.signal,
  });
  const activeStackIds = stackCtx.effectiveStackIds;
  const activeSet = new Set(activeStackIds);
  const streamSet = new Set(stackCtx.enabledStreams);
  const signalMode = stackCtx.signalMode;

  const stats = getPlatformStats(activeStackIds);

  const showCves = streamSet.has('cves');
  const showAdvisories = streamSet.has('advisories');
  const showPocs = streamSet.has('pocs');
  const showIocs = streamSet.has('iocs');
  const showBriefings = streamSet.has('briefings');

  const watchlist = showCves
    ? getPriorityWatchlist(activeStackIds, 12, undefined, signalMode)
    : [];

  const advisoriesResult = showAdvisories
    ? searchAdvisories({
        stackIds: activeStackIds,
        criticalHighOnly: signalMode === 'critical_high',
        page: 1,
        pageSize: 8,
      })
    : { items: [], total: 0 };

  const recentExploits = showPocs
    ? searchExploits({ stackIds: activeStackIds, sort: 'recent', limit: 8 })
    : [];

  const iocsScopedResult = showIocs
    ? searchIocs({ stackIds: activeStackIds, includeUntagged: false, limit: 8 })
    : { items: [], total: 0 };
  const iocsFallbackUntagged =
    showIocs && activeStackIds.length > 0 && iocsScopedResult.items.length === 0
      ? searchIocs({ limit: 6 })
      : null;

  const recentBriefings = showBriefings
    ? searchBriefings({ stackIds: activeStackIds, limit: 8 })
    : [];

  const splitBottomColumns = showBriefings && showPocs;

  return (
    <div className="space-y-4 sm:space-y-6">
      {/* Grounded Command Center Header */}
      <section className="flex flex-col justify-between gap-3 sm:gap-4 lg:flex-row lg:items-center">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-xl font-bold tracking-tight sm:text-[26px]">
              Threat Intelligence Command Center
            </h1>
            {activeStackIds.length > 0 && (
              <span
                className="rounded-[4px] border px-2 py-0.5 font-mono-code text-xs font-medium"
                style={{
                  background: 'var(--btn-primary-bg)',
                  borderColor: 'var(--btn-primary-border)',
                  color: 'var(--btn-primary-ink)',
                }}
              >
                {activeStackIds.length} stack {activeStackIds.length === 1 ? 'target' : 'targets'} ·{' '}
                {stackCtx.enabledStreams.length}/5 streams
              </span>
            )}
          </div>
          <p className="mt-1 text-[14px] sm:text-[15.5px]" style={{ color: 'var(--ink-muted)' }}>
            {activeStackIds.length > 0
              ? `Curated intelligence feed (${SIGNAL_LABELS[signalMode]}). Toggle technologies, custom keywords, and feed streams in the Stack Command Center above.`
              : 'Pick your stack technologies, custom keywords, and intelligence streams above to curate CVEs, package advisories, public PoCs, defanged IOCs, and CERT bulletins.'}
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

      {/* Live Curated Telemetry Bar */}
      <section className="ui-card px-3.5 py-2.5 text-[13px] sm:px-4 sm:py-3 sm:text-[14px]">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 sm:gap-x-6 sm:gap-y-2">
          <InlineStat
            href="/cves"
            value={stats.totalCves.toLocaleString()}
            label={activeStackIds.length ? 'Curated CVEs' : 'CVEs'}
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
            href="/advisories"
            value={stats.advisoriesCount.toLocaleString()}
            label="Advisories"
          />
          <InlineStat
            href="/exploits"
            value={stats.exploitsCount.toLocaleString()}
            label="Public PoCs"
          />
          <InlineStat
            href="/iocs"
            value={stats.iocsCount.toLocaleString()}
            label="IOCs"
          />
          <InlineStat
            href="/briefings"
            value={stats.briefingsCount.toLocaleString()}
            label="Bulletins"
          />
        </div>
      </section>

      {/* Stream 1: Curated CVEs */}
      {showCves && (
        <section className="ui-card overflow-hidden">
          <div
            className="flex flex-wrap items-baseline justify-between gap-2 border-b px-5 py-3.5"
            style={{ borderColor: 'var(--border-hairline)' }}
          >
            <div className="flex flex-wrap items-baseline gap-2.5">
              <h2 className="text-[17px] font-semibold tracking-tight">
                {activeStackIds.length > 0
                  ? 'Curated Stack Vulnerabilities (CVEs)'
                  : 'Actively Exploited & High-Risk CVEs'}
              </h2>
              <span className="font-mono-code text-xs" style={{ color: 'var(--ink-muted)' }}>
                {SIGNAL_LABELS[signalMode]}
              </span>
            </div>
            <Link
              href="/cves"
              prefetch={false}
              className="text-[13.5px] font-medium hover:underline"
              style={{ color: 'var(--accent-blue)' }}
            >
              Explore all {stats.totalCves.toLocaleString()} CVEs →
            </Link>
          </div>

          {watchlist.length === 0 ? (
            <div className="p-8 text-center text-[15px]" style={{ color: 'var(--ink-muted)' }}>
              No CVEs matched the current stack + signal combination ({SIGNAL_LABELS[signalMode]}). Switch Signal Focus to &ldquo;All Signals&rdquo; or add more technologies above.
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
                              {cve.cweIds[0] ?? '—'}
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
      )}

      {/* Stream 2: Supply-Chain Package Advisories (GHSA) */}
      {showAdvisories && (
        <section className="ui-card overflow-hidden">
          <div
            className="flex flex-wrap items-baseline justify-between gap-2 border-b px-5 py-3.5"
            style={{ borderColor: 'var(--border-hairline)' }}
          >
            <div className="flex items-baseline gap-2.5">
              <h2 className="text-[17px] font-semibold tracking-tight">
                Package &amp; Supply-Chain Advisories (GHSA)
              </h2>
              <span className="font-mono-code text-xs" style={{ color: 'var(--ink-muted)' }}>
                {advisoriesResult.total.toLocaleString()} matching
              </span>
            </div>
            <Link
              href="/advisories"
              prefetch={false}
              className="text-[13.5px] font-medium hover:underline"
              style={{ color: 'var(--accent-blue)' }}
            >
              All advisories →
            </Link>
          </div>

          {advisoriesResult.items.length === 0 ? (
            <div className="p-6 text-center text-[14.5px]" style={{ color: 'var(--ink-muted)' }}>
              No GitHub package advisories matched your current stack (or toggle off &ldquo;Advisories&rdquo; in Feed Streams above if you only monitor infrastructure appliances).
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="ui-table">
                <thead>
                  <tr>
                    <th>GHSA</th>
                    <th>CVE</th>
                    <th>Package</th>
                    <th>Severity</th>
                    <th>Patched</th>
                    <th>Summary</th>
                    <th>Stack</th>
                  </tr>
                </thead>
                <tbody>
                  {advisoriesResult.items.map((adv) => (
                    <tr key={adv.ghsaId}>
                      <td className="whitespace-nowrap">
                        <a
                          href={adv.htmlUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="font-mono-code text-[13.5px] font-semibold hover:underline"
                          style={{ color: 'var(--accent-blue)' }}
                        >
                          {adv.ghsaId}
                        </a>
                      </td>
                      <td className="whitespace-nowrap font-mono-code text-[13px]">
                        {adv.cveId ? (
                          <Link href={`/cve/${adv.cveId}`} className="hover:underline">
                            {adv.cveId}
                          </Link>
                        ) : (
                          <span style={{ color: 'var(--ink-faint)' }}>—</span>
                        )}
                      </td>
                      <td className="max-w-[180px] font-mono-code text-[13px]">
                        <span className="cell-1row">
                          {adv.ecosystem}/{adv.packageName}
                        </span>
                      </td>
                      <td className="whitespace-nowrap">
                        <SeverityBadge severity={adv.severity} score={adv.cvssScore} />
                      </td>
                      <td
                        className="max-w-[130px] font-mono-code text-xs whitespace-nowrap"
                        style={{ color: adv.patchedVersions ? 'var(--ok-ink)' : 'var(--ink-muted)' }}
                      >
                        <span className="cell-1row">
                          {adv.patchedVersions ? `fix: ${adv.patchedVersions}` : 'unpatched'}
                        </span>
                      </td>
                      <td className="max-w-md min-w-[220px]">
                        <p className="cell-2row text-[14px]" style={{ color: 'var(--ink-secondary)' }}>
                          {adv.summary}
                        </p>
                      </td>
                      <td className="whitespace-nowrap">
                        <InlineStackCell stackTags={adv.stackTags} activeSet={activeSet} max={1} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* Streams 3 & 4: Vendor Bulletins + Public PoCs */}
      {(showBriefings || showPocs) && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {showBriefings && (
            <section
              className={`ui-card overflow-hidden ${
                splitBottomColumns ? 'lg:col-span-7' : 'lg:col-span-12'
              }`}
            >
              <div
                className="flex items-baseline justify-between border-b px-5 py-3.5"
                style={{ borderColor: 'var(--border-hairline)' }}
              >
                <div className="flex items-baseline gap-2.5">
                  <h2 className="text-[17px] font-semibold tracking-tight">
                    Vendor &amp; CERT Bulletins
                  </h2>
                  <span className="font-mono-code text-xs" style={{ color: 'var(--ink-muted)' }}>
                    {stats.briefingsCount.toLocaleString()} matching
                  </span>
                </div>
                <Link
                  href="/briefings"
                  prefetch={false}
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
                    description="Add vendor technologies or custom keywords above, or toggle Bulletins off in Feed Streams."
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
                              <span
                                className="font-mono-code text-xs"
                                style={{ color: 'var(--ink-faint)' }}
                              >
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
          )}

          {showPocs && (
            <section
              className={`ui-card overflow-hidden ${
                splitBottomColumns ? 'lg:col-span-5' : 'lg:col-span-12'
              }`}
            >
              <div
                className="flex items-baseline justify-between border-b px-5 py-3.5"
                style={{ borderColor: 'var(--border-hairline)' }}
              >
                <div className="flex items-baseline gap-2.5">
                  <h2 className="text-[17px] font-semibold tracking-tight">
                    Public PoCs &amp; Exploits
                  </h2>
                  <span className="font-mono-code text-xs" style={{ color: 'var(--ink-muted)' }}>
                    {stats.exploitsCount.toLocaleString()} matching
                  </span>
                </div>
                <Link
                  href="/exploits"
                  prefetch={false}
                  className="text-[13.5px] font-medium hover:underline"
                  style={{ color: 'var(--accent-blue)' }}
                >
                  All PoCs →
                </Link>
              </div>

              {recentExploits.length === 0 ? (
                <div className="p-6">
                  <EmptyStateBox
                    title="No public PoCs in current stack scope"
                    description="No public GitHub proof-of-concept repositories match the active stack targets."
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
                          <td className="max-w-[240px]">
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
                            ★ {exp.stars}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}
        </div>
      )}

      {/* Stream 5: Defanged Indicators of Compromise (IOCs) */}
      {showIocs && (
        <section className="ui-card overflow-hidden">
          <div
            className="flex flex-wrap items-baseline justify-between gap-2 border-b px-5 py-3.5"
            style={{ borderColor: 'var(--border-hairline)' }}
          >
            <div className="flex flex-wrap items-baseline gap-2.5">
              <h2 className="text-[17px] font-semibold tracking-tight">
                Indicators of Compromise (Defanged C2 &amp; Malware IOCs)
              </h2>
              <span className="font-mono-code text-xs" style={{ color: 'var(--ink-muted)' }}>
                {iocsScopedResult.items.length > 0
                  ? `${iocsScopedResult.total.toLocaleString()} stack-matched`
                  : iocsFallbackUntagged && iocsFallbackUntagged.items.length > 0
                  ? `0 stack-specific · showing ${iocsFallbackUntagged.items.length} recent global C2 indicators`
                  : '0 matching'}
              </span>
            </div>
            <Link
              href="/iocs"
              prefetch={false}
              className="text-[13.5px] font-medium hover:underline"
              style={{ color: 'var(--accent-blue)' }}
            >
              All IOCs →
            </Link>
          </div>

          {iocsScopedResult.items.length === 0 &&
          (!iocsFallbackUntagged || iocsFallbackUntagged.items.length === 0) ? (
            <div className="p-6 text-center text-[14.5px]" style={{ color: 'var(--ink-muted)' }}>
              No Indicators of Compromise indexed yet; automatic feed sync runs hourly.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="ui-table">
                <thead>
                  <tr>
                    <th>Indicator (Defanged)</th>
                    <th>Source / Type</th>
                    <th>Malware / C2 Family</th>
                    <th>Stack</th>
                    <th>First Seen</th>
                    <th className="text-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {(iocsScopedResult.items.length > 0
                    ? iocsScopedResult.items
                    : iocsFallbackUntagged?.items ?? []
                  ).map((ioc) => (
                    <tr key={ioc.id}>
                      <td className="max-w-md min-w-[240px]">
                        <div className="cell-2row flex items-center break-all font-mono-code text-[13.5px]">
                          {ioc.iocDefanged}
                        </div>
                      </td>
                      <td className="whitespace-nowrap text-[13.5px]">
                        <span className="font-semibold">{ioc.source}</span>
                        <span
                          className="ml-1.5 font-mono-code text-xs"
                          style={{ color: 'var(--ink-muted)' }}
                        >
                          ({ioc.iocType})
                        </span>
                      </td>
                      <td className="whitespace-nowrap text-[13.5px]">
                        {ioc.malwareFamily ?? '—'}
                      </td>
                      <td className="whitespace-nowrap">
                        <InlineStackCell stackTags={ioc.stackTags} activeSet={activeSet} max={1} />
                      </td>
                      <td
                        className="font-mono-code text-[12.5px] whitespace-nowrap"
                        style={{ color: 'var(--ink-muted)' }}
                      >
                        {formatShortDate(ioc.firstSeenAt)}
                      </td>
                      <td className="text-right whitespace-nowrap">
                        <CopyButton value={ioc.iocDefanged} label="Copy" />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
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
      prefetch={false}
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
