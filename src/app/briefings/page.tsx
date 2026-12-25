import React from 'react';
import Link from 'next/link';
import { ArrowUpRight } from 'lucide-react';
import { searchBriefings } from '@/db/queries';
import { resolveServerStackContext } from '@/lib/stack-server';
import { EmptyStateBox, formatShortDate, StackTagChip } from '@/components/Badges';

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
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Vendor &amp; CERT Security Bulletins</h1>
        <p className="mt-0.5 text-xs" style={{ color: 'var(--ink-muted)' }}>
          Advisories and research from CISA, Microsoft MSRC, Google Project Zero, GitHub Security, Cloudflare, and public threat feeds with extracted CVE links.
        </p>
      </div>

      <form method="GET" action="/briefings" className="ui-card flex flex-wrap items-center gap-2.5 p-3.5 text-xs">
        {sp.stack && <input type="hidden" name="stack" value={sp.stack} />}
        <input
          type="text"
          name="q"
          defaultValue={sp.q ?? ''}
          placeholder="Search title, summary, vendor, or CVE ID…"
          className="ui-input min-w-[240px] flex-1"
        />
        <button type="submit" className="ui-btn ui-btn-solid py-2">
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
                  <th>Bulletin &amp; Extracted CVEs</th>
                  <th>Published</th>
                </tr>
              </thead>
              <tbody>
                {items.map((b) => (
                  <tr key={b.id}>
                    <td
                      className="text-xs font-semibold whitespace-nowrap"
                      style={{ color: 'var(--ink-secondary)' }}
                    >
                      {b.sourceName}
                    </td>
                    <td className="max-w-2xl">
                      <a
                        href={b.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-baseline gap-1 font-medium hover:underline"
                      >
                        <span>{b.title}</span>
                        <ArrowUpRight className="h-3 w-3 shrink-0 opacity-50" />
                      </a>
                      {b.summary && (
                        <p
                          className="mt-1 line-clamp-2 text-xs leading-relaxed"
                          style={{ color: 'var(--ink-muted)' }}
                        >
                          {b.summary}
                        </p>
                      )}
                      {(b.extractedCves.length > 0 || b.stackTags.length > 0) && (
                        <div className="mt-2 flex flex-wrap items-center gap-1.5">
                          {b.extractedCves.map((cveId) => (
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
                          {b.stackTags.map((tag) => (
                            <StackTagChip key={tag} stackId={tag} highlighted={activeSet.has(tag)} />
                          ))}
                        </div>
                      )}
                    </td>
                    <td
                      className="font-mono-code text-xs whitespace-nowrap"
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
