import React from 'react';
import Link from 'next/link';
import { searchCves } from '@/db/queries';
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
import { UiSelect } from '@/components/UiSelect';

export const dynamic = 'force-dynamic';

export default async function CvesExplorerPage({
  searchParams,
}: {
  searchParams: Promise<{
    q?: string;
    severity?: string;
    kev?: string;
    poc?: string;
    ransomware?: string;
    minEpss?: string;
    sort?: string;
    page?: string;
    stack?: string;
  }>;
}) {
  const sp = await searchParams;
  const stackCtx = await resolveServerStackContext(sp.stack);
  const activeStacks = stackCtx.effectiveStackIds;
  const activeSet = new Set(activeStacks);

  const page = Math.max(1, Number(sp.page ?? '1') || 1);
  const sort = (
    ['published', 'modified', 'cvss', 'epss', 'pocs'].includes(sp.sort ?? '')
      ? sp.sort
      : 'published'
  ) as 'published' | 'modified' | 'cvss' | 'epss' | 'pocs';
  const minEpss = sp.minEpss ? Number(sp.minEpss) : undefined;

  const { items, total, pageSize } = searchCves({
    q: sp.q,
    severity: sp.severity,
    kevOnly: sp.kev === '1',
    hasPoc: sp.poc === '1',
    ransomwareOnly: sp.ransomware === '1',
    minEpss,
    stackIds: activeStacks,
    sort,
    page,
    pageSize: 30,
  });

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  function buildPageHref(nextPage: number) {
    const params = new URLSearchParams();
    if (sp.q) params.set('q', sp.q);
    if (sp.severity) params.set('severity', sp.severity);
    if (sp.kev) params.set('kev', sp.kev);
    if (sp.poc) params.set('poc', sp.poc);
    if (sp.ransomware) params.set('ransomware', sp.ransomware);
    if (sp.minEpss) params.set('minEpss', sp.minEpss);
    if (sp.sort) params.set('sort', sp.sort);
    if (sp.stack) params.set('stack', sp.stack);
    params.set('page', String(nextPage));
    return `/cves?${params.toString()}`;
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">
          CVE Vulnerabilities
        </h1>
        <p className="mt-1 text-[15.5px]" style={{ color: 'var(--ink-muted)' }}>
          {total.toLocaleString()} matching records across NIST NVD, CISA KEV, FIRST EPSS, and GitHub PoCs
          {activeStacks.length > 0 ? (
            <span className="ml-2 font-mono-code text-xs" style={{ color: 'var(--accent-blue)' }}>
              · Scoped to My Stack ({activeStacks.length})
            </span>
          ) : (
            '.'
          )}
        </p>
      </div>

      {/* Filter Card */}
      <form method="GET" action="/cves" className="ui-card space-y-3 p-3.5 text-[13.5px] sm:space-y-3.5 sm:p-4">
        {sp.stack && <input type="hidden" name="stack" value={sp.stack} />}
        <div className="grid grid-cols-2 gap-2 sm:flex sm:flex-wrap sm:items-center sm:gap-2.5">
          <input
            type="text"
            name="q"
            defaultValue={sp.q ?? ''}
            placeholder="Search CVE ID, vendor, product, CWE, or keyword…"
            className="ui-input col-span-2 w-full sm:min-w-[240px] sm:w-auto sm:flex-1"
          />

          <UiSelect
            name="severity"
            ariaLabel="Severity filter"
            defaultValue={sp.severity ?? ''}
            minWidthClass="w-full sm:w-auto sm:min-w-[152px]"
            options={[
              { value: '', label: 'All severities' },
              { value: 'CRITICAL', label: 'Critical (≥ 9.0)' },
              { value: 'HIGH', label: 'High (7.0–8.9)' },
              { value: 'MEDIUM', label: 'Medium (4.0–6.9)' },
              { value: 'LOW', label: 'Low (< 4.0)' },
            ]}
          />

          <UiSelect
            name="minEpss"
            ariaLabel="Minimum EPSS probability"
            defaultValue={sp.minEpss ?? ''}
            minWidthClass="w-full sm:w-auto sm:min-w-[152px]"
            options={[
              { value: '', label: 'Any EPSS risk' },
              { value: '0.1', label: 'EPSS ≥ 10%' },
              { value: '0.3', label: 'EPSS ≥ 30%' },
              { value: '0.5', label: 'EPSS ≥ 50%' },
              { value: '0.8', label: 'EPSS ≥ 80%' },
            ]}
          />

          <UiSelect
            name="sort"
            ariaLabel="Sort order"
            defaultValue={sort}
            minWidthClass="w-full sm:w-auto sm:min-w-[168px]"
            options={[
              { value: 'published', label: 'Newest published' },
              { value: 'modified', label: 'Recently modified' },
              { value: 'epss', label: 'Highest EPSS' },
              { value: 'cvss', label: 'Highest CVSS' },
              { value: 'pocs', label: 'Most PoCs' },
            ]}
          />

          <button type="submit" className="ui-btn ui-btn-solid ui-btn-control w-full sm:w-auto px-5">
            Filter
          </button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-0.5">
          <div className="flex flex-wrap items-center gap-5" style={{ color: 'var(--ink-secondary)' }}>
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input type="checkbox" name="kev" value="1" defaultChecked={sp.kev === '1'} />
              <span>CISA KEV only</span>
            </label>
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input type="checkbox" name="poc" value="1" defaultChecked={sp.poc === '1'} />
              <span>Has public PoC</span>
            </label>
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                name="ransomware"
                value="1"
                defaultChecked={sp.ransomware === '1'}
              />
              <span>Known ransomware use</span>
            </label>
          </div>

          {(sp.q || sp.severity || sp.kev || sp.poc || sp.ransomware || sp.minEpss) && (
            <Link href="/cves" className="underline underline-offset-3" style={{ color: 'var(--accent-blue)' }}>
              Reset filters
            </Link>
          )}
        </div>
      </form>

      {/* Uniform 2-Row Results Table */}
      {items.length === 0 ? (
        <EmptyStateBox
          title="No CVEs matched"
          description="Try broadening your search terms, clearing filters, or switching to All Stacks."
        />
      ) : (
        <div className="ui-card overflow-hidden">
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
                  <th>Published</th>
                </tr>
              </thead>
              <tbody>
                {items.map((cve) => (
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
                        {!cve.inKev && cve.pocCount === 0 && cve.cweIds[0] && (
                          <span
                            className="font-mono-code text-xs"
                            style={{ color: 'var(--ink-muted)' }}
                          >
                            {cve.cweIds[0]}
                          </span>
                        )}
                        {!cve.inKev && cve.pocCount === 0 && !cve.cweIds[0] && (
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
                      {formatShortDate(cve.publishedAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Pagination */}
      {totalPages > 1 && (
        <div className="flex items-center justify-between pt-1 text-sm" style={{ color: 'var(--ink-muted)' }}>
          <span className="tabular">
            Page <strong style={{ color: 'var(--ink-primary)' }}>{page}</strong> of{' '}
            <strong style={{ color: 'var(--ink-primary)' }}>{totalPages}</strong> ({total.toLocaleString()} records)
          </span>
          <div className="flex items-center gap-2">
            {page > 1 && (
              <Link href={buildPageHref(page - 1)} className="ui-btn">
                ← Previous
              </Link>
            )}
            {page < totalPages && (
              <Link href={buildPageHref(page + 1)} className="ui-btn">
                Next →
              </Link>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
