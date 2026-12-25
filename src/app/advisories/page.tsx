import React from 'react';
import Link from 'next/link';
import { searchAdvisories } from '@/db/queries';
import { resolveServerStackContext } from '@/lib/stack-server';
import {
  EmptyStateBox,
  formatShortDate,
  InlineStackCell,
  SeverityBadge,
} from '@/components/Badges';
import { UiSelect } from '@/components/UiSelect';

export const dynamic = 'force-dynamic';

const ECOSYSTEMS = ['npm', 'pip', 'go', 'maven', 'rust', 'composer', 'nuget', 'rubygems', 'actions'];

export default async function AdvisoriesPage({
  searchParams,
}: {
  searchParams: Promise<{ q?: string; ecosystem?: string; page?: string; stack?: string }>;
}) {
  const sp = await searchParams;
  const stackCtx = await resolveServerStackContext(sp.stack);
  const activeStacks = stackCtx.effectiveStackIds;
  const activeSet = new Set(activeStacks);

  const page = Math.max(1, Number(sp.page ?? '1') || 1);
  const { items, total } = searchAdvisories({
    q: sp.q,
    ecosystem: sp.ecosystem,
    stackIds: activeStacks,
    page,
    pageSize: 40,
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">
          Package Advisories (GHSA)
        </h1>
        <p className="mt-1 text-[15.5px]" style={{ color: 'var(--ink-muted)' }}>
          Reviewed open-source package advisories from the GitHub Advisory Database ({total.toLocaleString()} matching records)
          {activeStacks.length > 0 ? (
            <span className="ml-2 font-mono-code text-xs" style={{ color: 'var(--accent-blue)' }}>
              · Scoped to My Stack ({activeStacks.length})
            </span>
          ) : (
            '.'
          )}
        </p>
      </div>

      <form method="GET" action="/advisories" className="ui-card grid grid-cols-2 gap-2 p-3.5 sm:flex sm:flex-wrap sm:items-center sm:gap-2.5 sm:p-4">
        {sp.stack && <input type="hidden" name="stack" value={sp.stack} />}
        <input
          type="text"
          name="q"
          defaultValue={sp.q ?? ''}
          placeholder="Search GHSA ID, CVE ID, or package name (next, django, axios)…"
          className="ui-input col-span-2 w-full sm:min-w-[240px] sm:w-auto sm:flex-1"
        />
        <UiSelect
          name="ecosystem"
          ariaLabel="Package ecosystem"
          defaultValue={sp.ecosystem ?? ''}
          minWidthClass="w-full sm:w-auto sm:min-w-[152px]"
          options={[
            { value: '', label: 'All ecosystems' },
            ...ECOSYSTEMS.map((eco) => ({ value: eco, label: eco })),
          ]}
        />
        <button type="submit" className="ui-btn ui-btn-solid ui-btn-control w-full sm:w-auto">
          Filter
        </button>
      </form>

      {items.length === 0 ? (
        <EmptyStateBox
          title="No package advisories matched"
          description="Clear search or ecosystem filters, or switch to All Stacks."
        />
      ) : (
        <div className="ui-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="ui-table">
              <thead>
                <tr>
                  <th>GHSA</th>
                  <th>CVE</th>
                  <th>Package</th>
                  <th>Severity</th>
                  <th>Versions</th>
                  <th>Summary</th>
                  <th>Stack</th>
                  <th>Published</th>
                </tr>
              </thead>
              <tbody>
                {items.map((adv) => (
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
                    <td className="whitespace-nowrap">
                      {adv.cveId ? (
                        <Link
                          href={`/cve/${adv.cveId}`}
                          className="font-mono-code text-[13px] hover:underline"
                        >
                          {adv.cveId}
                        </Link>
                      ) : (
                        <span style={{ color: 'var(--ink-faint)' }}>—</span>
                      )}
                    </td>
                    <td className="max-w-[180px] font-mono-code text-[13px]">
                      <span className="cell-1row">{adv.ecosystem}/{adv.packageName}</span>
                    </td>
                    <td className="whitespace-nowrap">
                      <SeverityBadge severity={adv.severity} score={adv.cvssScore} />
                    </td>
                    <td className="max-w-[150px] font-mono-code text-xs">
                      <div className="min-h-[2.9em] max-h-[2.9em] flex flex-col justify-center">
                        <div className="cell-1row">{adv.vulnerableRange ?? '—'}</div>
                        <div className="cell-1row" style={{ color: 'var(--ok-ink)' }}>
                          {adv.patchedVersions ? `fix: ${adv.patchedVersions}` : 'unpatched'}
                        </div>
                      </div>
                    </td>
                    <td className="max-w-sm min-w-[220px]">
                      <p className="cell-2row text-[14px]" style={{ color: 'var(--ink-secondary)' }}>
                        {adv.summary}
                      </p>
                    </td>
                    <td className="whitespace-nowrap">
                      <InlineStackCell stackTags={adv.stackTags} activeSet={activeSet} max={1} />
                    </td>
                    <td
                      className="font-mono-code text-[12.5px] whitespace-nowrap"
                      style={{ color: 'var(--ink-muted)' }}
                    >
                      {formatShortDate(adv.publishedAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
