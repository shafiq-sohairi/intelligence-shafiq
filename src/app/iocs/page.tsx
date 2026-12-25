import React from 'react';
import { searchIocs } from '@/db/queries';
import { resolveServerStackContext } from '@/lib/stack-server';
import { EmptyStateBox, formatShortDate, InlineStackCell } from '@/components/Badges';
import { CopyButton } from '@/components/CopyButton';
import { UiSelect } from '@/components/UiSelect';

export const dynamic = 'force-dynamic';

export default async function IocsPage({
  searchParams,
}: {
  searchParams: Promise<{
    q?: string;
    source?: string;
    type?: string;
    untagged?: string;
    stack?: string;
  }>;
}) {
  const sp = await searchParams;
  const stackCtx = await resolveServerStackContext(sp.stack);
  const activeStacks = stackCtx.effectiveStackIds;
  const activeSet = new Set(activeStacks);
  const includeUntagged = sp.untagged === '1';

  const { items, total } = searchIocs({
    q: sp.q,
    source: sp.source,
    iocType: sp.type,
    stackIds: activeStacks,
    includeUntagged,
    limit: 100,
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">
          Indicators of Compromise (IOCs)
        </h1>
        <p className="mt-1 text-[15.5px]" style={{ color: 'var(--ink-muted)' }}>
          Malware C2 infrastructure, payload URLs, and sample SHA256 hashes from abuse.ch (ThreatFox, URLhaus, MalwareBazaar). Network indicators are automatically defanged (`hxxps://`, `[.]`)
          {activeStacks.length > 0 ? (
            <span className="ml-2 font-mono-code text-xs" style={{ color: 'var(--accent-blue)' }}>
              · Scoped to My Stack ({activeStacks.length})
            </span>
          ) : (
            '.'
          )}
        </p>
      </div>

      <form method="GET" action="/iocs" className="ui-card space-y-3 p-4">
        {sp.stack && <input type="hidden" name="stack" value={sp.stack} />}
        <div className="grid grid-cols-2 gap-2 sm:flex sm:flex-wrap sm:items-center sm:gap-2.5">
          <input
            type="text"
            name="q"
            defaultValue={sp.q ?? ''}
            placeholder="Search SHA256 hash, IP, domain, URL, or malware family (raw or defanged)…"
            className="ui-input col-span-2 w-full sm:min-w-[240px] sm:w-auto sm:flex-1"
          />
          <UiSelect
            name="source"
            ariaLabel="IOC feed source"
            defaultValue={sp.source ?? ''}
            minWidthClass="w-full sm:w-auto sm:min-w-[184px]"
            options={[
              { value: '', label: `All sources (${total.toLocaleString()})` },
              { value: 'feodotracker', label: 'abuse.ch Feodo C2' },
              { value: 'sslbl', label: 'abuse.ch SSLBL Certs' },
              { value: 'c2intel', label: 'C2IntelFeeds (30d)' },
              { value: 'threatfox', label: 'abuse.ch ThreatFox' },
              { value: 'urlhaus', label: 'abuse.ch URLhaus' },
              { value: 'malwarebazaar', label: 'abuse.ch MalwareBazaar' },
            ]}
          />
          <button type="submit" className="ui-btn ui-btn-solid ui-btn-control w-full sm:w-auto">
            Lookup
          </button>
        </div>

        {activeStacks.length > 0 && (
          <div className="flex flex-wrap items-center gap-4 text-[13px]" style={{ color: 'var(--ink-secondary)' }}>
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                name="untagged"
                value="1"
                defaultChecked={includeUntagged}
              />
              <span>Also include untagged generic network IOCs</span>
            </label>
          </div>
        )}
      </form>

      {items.length === 0 ? (
        <EmptyStateBox
          title="No matching IOCs in index"
          description={
            activeStacks.length > 0
              ? 'No IOCs matched your active My Stack filter (or the abuse.ch feed pipeline is in standby). Try enabling untagged IOCs or switching to All Stacks.'
              : 'No Indicators of Compromise matched your query, or the abuse.ch feed pipeline is currently in standby.'
          }
        />
      ) : (
        <div className="ui-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="ui-table">
              <thead>
                <tr>
                  <th>Indicator (Defanged)</th>
                  <th>Source / Type</th>
                  <th>Family</th>
                  <th>Stack</th>
                  <th>First Seen</th>
                  <th className="text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {items.map((ioc) => (
                  <tr key={ioc.id}>
                    <td className="max-w-md min-w-[260px]">
                      <div className="cell-2row break-all font-mono-code text-[13.5px]">
                        {ioc.iocDefanged}
                      </div>
                    </td>
                    <td className="whitespace-nowrap text-[13.5px]">
                      <span className="font-semibold">{ioc.source}</span>
                      <span className="ml-1.5 font-mono-code text-xs" style={{ color: 'var(--ink-muted)' }}>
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
        </div>
      )}
    </div>
  );
}
