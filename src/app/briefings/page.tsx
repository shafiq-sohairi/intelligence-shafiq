import React from 'react';
import Link from 'next/link';
import { ArrowUpRight } from 'lucide-react';
import { searchBriefings } from '@/db/queries';
import { resolveServerStackContext } from '@/lib/stack-server';
import { EmptyStateBox, formatShortDate, InlineStackCell } from '@/components/Badges';

export const dynamic = 'force-dynamic';

export default async function BriefingsPage({
  searchParams,
}: {
  searchParams: Promise<{ q?: string; stack?: string }>;
}) {
  const sp = await searchParams;
  const stackCtx = await resolveServerStackContext(sp.stack);
  const activeStacks = stackCtx.effectiveStackIds;
  const activeSet = new Set(activeStacks);

  const items = searchBriefings({
    q: sp.q,
    stackIds: activeStacks,
    limit: 80,
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">
          Vendor &amp; CERT Security Bulletins
        </h1>
        <p className="mt-1 text-[15.5px]" style={{ color: 'var(--ink-muted)' }}>
          Advisories and research from CISA, Microsoft MSRC, Google Project Zero, GitHub Security, Cloudflare, and public threat feeds ({items.length.toLocaleString()} matching bulletins)
          {activeStacks.length > 0 ? (
            <span className="ml-2 font-mono-code text-xs" style={{ color: 'var(--accent-blue)' }}>
              · Scoped to My Stack ({activeStacks.length})
            </span>
          ) : (
            '.'
          )}
        </p>
      </div>

      <form method="GET" action="/briefings" className="ui-card flex flex-wrap items-center gap-2.5 p-4">
        {sp.stack && <input type="hidden" name="stack" value={sp.stack} />}
        <input
          type="text"
          name="q"
          defaultValue={sp.q ?? ''}
          placeholder="Search title, summary, vendor, or CVE ID…"
          className="ui-input min-w-[240px] flex-1"
        />
        <button type="submit" className="ui-btn ui-btn-solid ui-btn-control">
          Search
        </button>
      </form>

      {items.length === 0 ? (
        <EmptyStateBox
          title="No security bulletins matched"
          description="Clear search terms or switch to All Stacks."
        />
      ) : (
        <div className="ui-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="ui-table">
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Bulletin</th>
                  <th>Referenced CVEs</th>
                  <th>Stack</th>
                  <th>Published</th>
                </tr>
              </thead>
              <tbody>
                {items.map((b) => (
                  <tr key={b.id}>
                    <td
                      className="text-[13.5px] font-semibold whitespace-nowrap"
                      style={{ color: 'var(--ink-secondary)' }}
                    >
                      {b.sourceName}
                    </td>
                    <td className="max-w-lg min-w-[260px]">
                      <div className="min-h-[2.9em] max-h-[2.9em] flex flex-col justify-center">
                        <a
                          href={b.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="cell-1row inline-flex items-center gap-1 text-[14.5px] font-semibold hover:text-[var(--accent-blue)] hover:underline"
                        >
                          <span className="truncate">{b.title}</span>
                          <ArrowUpRight className="h-3.5 w-3.5 shrink-0 opacity-50" />
                        </a>
                        <p
                          className="cell-1row text-[13.5px]"
                          style={{ color: 'var(--ink-muted)' }}
                        >
                          {b.summary || b.title}
                        </p>
                      </div>
                    </td>
                    <td className="whitespace-nowrap">
                      {b.extractedCves.length === 0 ? (
                        <span className="font-mono-code text-xs" style={{ color: 'var(--ink-faint)' }}>
                          —
                        </span>
                      ) : (
                        <div className="flex items-center gap-1">
                          {b.extractedCves.slice(0, 2).map((cveId) => (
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
                          {b.extractedCves.length > 2 && (
                            <span
                              className="rounded-[4px] border px-1.5 py-0.5 font-mono-code text-[11px]"
                              style={{
                                borderColor: 'var(--border-hairline)',
                                background: 'var(--bg-subtle)',
                                color: 'var(--ink-muted)',
                              }}
                            >
                              +{b.extractedCves.length - 2}
                            </span>
                          )}
                        </div>
                      )}
                    </td>
                    <td className="whitespace-nowrap">
                      <InlineStackCell stackTags={b.stackTags} activeSet={activeSet} max={1} />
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
        </div>
      )}
    </div>
  );
}
