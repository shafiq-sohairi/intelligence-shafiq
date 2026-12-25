import React from 'react';
import { searchIocs } from '@/db/queries';
import { EmptyStateBox, formatShortDate } from '@/components/Badges';
import { CopyButton } from '@/components/CopyButton';

export const dynamic = 'force-dynamic';

export default async function IocsPage({
  searchParams,
}: {
  searchParams: Promise<{ q?: string; source?: string; type?: string }>;
}) {
  const sp = await searchParams;
  const { items, total } = searchIocs({
    q: sp.q,
    source: sp.source,
    iocType: sp.type,
    limit: 100,
  });

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Indicators of Compromise (IOCs)</h1>
        <p className="mt-0.5 text-xs" style={{ color: 'var(--ink-muted)' }}>
          Malware C2 infrastructure, payload URLs, and sample SHA256 hashes from abuse.ch (ThreatFox, URLhaus, MalwareBazaar). Network indicators are automatically defanged (`hxxps://`, `[.]`).
        </p>
      </div>

      <form method="GET" action="/iocs" className="ui-card flex flex-wrap items-center gap-2.5 p-3.5 text-xs">
        <input
          type="text"
          name="q"
          defaultValue={sp.q ?? ''}
          placeholder="Search SHA256 hash, IP, domain, URL, or malware family (raw or defanged)…"
          className="ui-input min-w-[240px] flex-1"
        />
        <select name="source" defaultValue={sp.source ?? ''} className="ui-input">
          <option value="">All sources ({total.toLocaleString()})</option>
          <option value="threatfox">ThreatFox</option>
          <option value="urlhaus">URLhaus</option>
          <option value="malwarebazaar">MalwareBazaar</option>
        </select>
        <button type="submit" className="ui-btn ui-btn-solid py-2">
          Lookup
        </button>
      </form>

      {items.length === 0 ? (
        <EmptyStateBox
          title="No matching IOCs in index"
          description="No Indicators of Compromise matched your query, or the abuse.ch feed pipeline is currently in standby."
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
                  <th>First Seen</th>
                  <th className="text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {items.map((ioc) => (
                  <tr key={ioc.id}>
                    <td className="max-w-md break-all font-mono-code text-xs">
                      {ioc.iocDefanged}
                    </td>
                    <td className="whitespace-nowrap text-xs">
                      <span className="font-semibold">{ioc.source}</span>
                      <span className="ml-1.5 font-mono-code" style={{ color: 'var(--ink-muted)' }}>
                        ({ioc.iocType})
                      </span>
                    </td>
                    <td className="whitespace-nowrap text-xs">
                      {ioc.malwareFamily ?? '—'}
                    </td>
                    <td
                      className="font-mono-code text-xs whitespace-nowrap"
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
