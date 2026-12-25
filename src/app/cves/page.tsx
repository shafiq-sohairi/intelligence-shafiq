import React from 'react';
import Link from 'next/link';
import { searchCves } from '@/db/queries';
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
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">CVE Vulnerabilities</h1>
        <p className="mt-0.5 text-xs" style={{ color: 'var(--ink-muted)' }}>
          {total.toLocaleString()} matching records across NIST NVD, CISA KEV, FIRST EPSS, and GitHub PoCs.
        </p>
      </div>

      {/* Filter Card */}
      <form method="GET" action="/cves" className="ui-card space-y-3 p-4 text-xs">
        {sp.stack && <input type="hidden" name="stack" value={sp.stack} />}
        <div className="grid grid-cols-1 gap-2.5 md:grid-cols-12">
          <div className="md:col-span-5">
            <input
              type="text"
              name="q"
              defaultValue={sp.q ?? ''}
              placeholder="Search CVE ID, vendor, product, CWE, or keyword…"
              className="ui-input w-full"
            />
          </div>

          <div className="md:col-span-2">
            <select name="severity" defaultValue={sp.severity ?? ''} className="ui-input w-full">
              <option value="">All severities</option>
              <option value="CRITICAL">Critical (≥ 9.0)</option>
              <option value="HIGH">High (7.0–8.9)</option>
              <option value="MEDIUM">Medium (4.0–6.9)</option>
              <option value="LOW">Low (&lt; 4.0)</option>
            </select>
          </div>

          <div className="md:col-span-2">
            <select name="minEpss" defaultValue={sp.minEpss ?? ''} className="ui-input w-full">
              <option value="">Any EPSS risk</option>
              <option value="0.1">EPSS ≥ 10%</option>
              <option value="0.3">EPSS ≥ 30%</option>
              <option value="0.5">EPSS ≥ 50%</option>
              <option value="0.8">EPSS ≥ 80%</option>
            </select>
          </div>

          <div className="md:col-span-2">
            <select name="sort" defaultValue={sort} className="ui-input w-full">
              <option value="published">Newest published</option>
              <option value="modified">Recently modified</option>
              <option value="epss">Highest EPSS</option>
              <option value="cvss">Highest CVSS</option>
              <option value="pocs">Most PoCs</option>
            </select>
          </div>

          <div className="md:col-span-1">
            <button type="submit" className="ui-btn ui-btn-solid h-full w-full">
              Filter
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-0.5">
          <div className="flex flex-wrap items-center gap-4" style={{ color: 'var(--ink-secondary)' }}>
            <label className="inline-flex cursor-pointer items-center gap-1.5">
              <input type="checkbox" name="kev" value="1" defaultChecked={sp.kev === '1'} />
              <span>CISA KEV only</span>
            </label>
            <label className="inline-flex cursor-pointer items-center gap-1.5">
              <input type="checkbox" name="poc" value="1" defaultChecked={sp.poc === '1'} />
              <span>Has public PoC</span>
            </label>
            <label className="inline-flex cursor-pointer items-center gap-1.5">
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
            <Link href="/cves" className="underline underline-offset-2" style={{ color: 'var(--ink-muted)' }}>
              Reset filters
            </Link>
          )}
        </div>
      </form>

      {/* Results Table Card */}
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
                  <th>Description &amp; Affected Stack</th>
                  <th>Published</th>
                </tr>
              </thead>
              <tbody>
                {items.map((cve) => (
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
                        {cve.cweIds.slice(0, 1).map((cwe) => (
                          <span
                            key={cwe}
                            className="font-mono-code text-[11px]"
                            style={{ color: 'var(--ink-muted)' }}
                          >
                            {cwe}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="max-w-xl">
                      <p
                        className="line-clamp-2 text-[13px] leading-relaxed"
                        style={{ color: 'var(--ink-secondary)' }}
                      >
                        {cve.description}
                      </p>
                      {(cve.stackTags.length > 0 || cve.cpeProducts.length > 0) && (
                        <div className="mt-1.5 flex flex-wrap items-center gap-1">
                          {cve.stackTags.map((tag) => (
                            <StackTagChip
                              key={tag}
                              stackId={tag}
                              highlighted={activeSet.has(tag)}
                              href={`/cves?stack=${tag}`}
                            />
                          ))}
                          {cve.cpeProducts.slice(0, 3).map((prod) => (
                            <span
                              key={prod}
                              className="font-mono-code text-[11px]"
                              style={{ color: 'var(--ink-muted)' }}
                            >
                              {prod}
                            </span>
                          ))}
                        </div>
                      )}
                    </td>
                    <td
                      className="font-mono-code text-xs whitespace-nowrap"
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
        <div className="flex items-center justify-between pt-1 text-xs" style={{ color: 'var(--ink-muted)' }}>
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
