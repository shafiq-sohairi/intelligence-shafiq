import React from 'react';
import Link from 'next/link';
import { searchAdvisories } from '@/db/queries';
import { resolveServerStackContext } from '@/lib/stack-server';
import {
  EmptyStateBox,
  formatShortDate,
  SeverityBadge,
  StackTagChip,
} from '@/components/Badges';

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
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Package Advisories (GHSA)</h1>
        <p className="mt-0.5 text-xs" style={{ color: 'var(--ink-muted)' }}>
          Reviewed open-source package advisories from the GitHub Advisory Database ({total.toLocaleString()} matching records).
        </p>
      </div>

      <form method="GET" action="/advisories" className="ui-card flex flex-wrap items-center gap-2.5 p-3.5 text-xs">
        {sp.stack && <input type="hidden" name="stack" value={sp.stack} />}
        <input
          type="text"
          name="q"
          defaultValue={sp.q ?? ''}
          placeholder="Search GHSA ID, CVE ID, or package name (next, django, axios)…"
          className="ui-input min-w-[240px] flex-1"
        />
        <select name="ecosystem" defaultValue={sp.ecosystem ?? ''} className="ui-input">
          <option value="">All ecosystems</option>
          {ECOSYSTEMS.map((eco) => (
            <option key={eco} value={eco}>
              {eco}
            </option>
          ))}
        </select>
        <button type="submit" className="ui-btn ui-btn-solid py-2">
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
                  <th>Vulnerable / Patched</th>
                  <th>Summary</th>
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
                        className="font-mono-code font-semibold hover:underline"
                      >
                        {adv.ghsaId}
                      </a>
                    </td>
                    <td className="whitespace-nowrap">
                      {adv.cveId ? (
                        <Link
                          href={`/cve/${adv.cveId}`}
                          className="font-mono-code text-xs hover:underline"
                          style={{ color: 'var(--accent-blue)' }}
                        >
                          {adv.cveId}
                        </Link>
                      ) : (
                        <span style={{ color: 'var(--ink-faint)' }}>—</span>
                      )}
                    </td>
                    <td className="font-mono-code text-xs whitespace-nowrap">
                      {adv.ecosystem}/{adv.packageName}
                    </td>
                    <td className="whitespace-nowrap">
                      <SeverityBadge severity={adv.severity} score={adv.cvssScore} />
                    </td>
                    <td className="font-mono-code text-xs whitespace-nowrap">
                      <div>{adv.vulnerableRange ?? '—'}</div>
                      {adv.patchedVersions && (
                        <div style={{ color: 'var(--ok-ink)' }}>fix: {adv.patchedVersions}</div>
                      )}
                    </td>
                    <td className="max-w-md">
                      <p className="text-[13px] leading-relaxed" style={{ color: 'var(--ink-secondary)' }}>
                        {adv.summary}
                      </p>
                      {adv.stackTags.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap gap-1">
                          {adv.stackTags.map((tag) => (
                            <StackTagChip key={tag} stackId={tag} highlighted={activeSet.has(tag)} />
                          ))}
                        </div>
                      )}
                    </td>
                    <td
                      className="font-mono-code text-xs whitespace-nowrap"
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
