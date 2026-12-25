import React from 'react';
import { ArrowUpRight } from 'lucide-react';
import { buildPublicHealthReport } from '@/lib/health';
import { getPlatformStats } from '@/db/queries';
import { resolveServerStackContext } from '@/lib/stack-server';
import { formatRelativeAge } from '@/components/Badges';
import { LiveEndpointProber } from '@/components/LiveEndpointProber';

export const dynamic = 'force-dynamic';

export default async function SystemHealthPage() {
  const health = buildPublicHealthReport();
  const stackCtx = await resolveServerStackContext();
  const scopedStats =
    stackCtx.effectiveStackIds.length > 0
      ? getPlatformStats(stackCtx.effectiveStackIds)
      : null;
  const isHealthy = health.status === 'operational';

  return (
    <div className="space-y-6">
      {/* Header & Raw JSON Health Link */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-2xl font-bold tracking-tight">
              API &amp; Feed Health
            </h1>
            <span
              style={{
                color: isHealthy ? 'var(--ok-ink)' : 'var(--sev-high-ink)',
                background: isHealthy ? 'var(--ok-bg)' : 'var(--sev-high-bg)',
                borderColor: isHealthy ? 'var(--ok-border)' : 'var(--sev-high-border)',
              }}
              className="inline-flex items-center gap-1.5 rounded-[4px] border px-2.5 py-1 font-mono-code text-xs font-semibold uppercase tracking-wider"
            >
              <span
                className="h-2 w-2 rounded-full"
                style={{ background: isHealthy ? 'var(--ok-dot)' : 'var(--sev-high-dot)' }}
              />
              {isHealthy ? 'All Systems Operational' : 'Degraded'}
            </span>
          </div>
          <p className="mt-1.5 text-[15.5px]" style={{ color: 'var(--ink-muted)' }}>
            Real-time telemetry for public REST endpoints, full-text search latency, and hourly threat feed ingestion pipelines.
          </p>
        </div>

        <a
          href="/api/health"
          target="_blank"
          rel="noopener noreferrer"
          className="ui-btn ui-btn-sky font-mono-code"
        >
          <span>GET /api/health (JSON)</span>
          <ArrowUpRight className="h-3.5 w-3.5 opacity-75" />
        </a>
      </div>

      {/* Subsystem Latency & Policy Strip */}
      <section
        className="ui-card grid grid-cols-2 divide-x divide-y overflow-hidden sm:grid-cols-4 sm:divide-y-0"
        style={{ borderColor: 'var(--border-hairline)' }}
      >
        <div className="px-5 py-4">
          <div className="text-[13.5px] font-medium" style={{ color: 'var(--ink-muted)' }}>
            Database Read Latency
          </div>
          <div
            className="mt-2 font-mono-code text-2xl font-bold leading-none"
            style={{ color: 'var(--accent-blue)' }}
          >
            {health.checks.database.queryLatencyMs}ms
          </div>
          <div className="mt-2 text-[12.5px]" style={{ color: 'var(--ink-faint)' }}>
            {health.datasets.cves.toLocaleString()} CVEs indexed
            {scopedStats && (
              <span className="ml-1" style={{ color: 'var(--accent-blue)' }}>
                ({scopedStats.totalCves.toLocaleString()} in My Stack)
              </span>
            )}
          </div>
        </div>

        <div className="px-5 py-4">
          <div className="text-[13.5px] font-medium" style={{ color: 'var(--ink-muted)' }}>
            Full-Text Search (FTS5)
          </div>
          <div className="mt-2 font-mono-code text-2xl font-bold leading-none">
            {health.checks.searchIndex.ftsLatencyMs}ms
          </div>
          <div className="mt-2 text-[12.5px]" style={{ color: 'var(--ink-faint)' }}>
            Status: {health.checks.searchIndex.status}
          </div>
        </div>

        <div className="px-5 py-4">
          <div className="text-[13.5px] font-medium" style={{ color: 'var(--ink-muted)' }}>
            Upstream Feed Pipeline
          </div>
          <div
            className="mt-2 font-mono-code text-2xl font-bold leading-none"
            style={{ color: 'var(--ok-ink)' }}
          >
            {health.checks.ingestionPipeline.operationalFeeds}/{health.checks.ingestionPipeline.totalFeeds} active
          </div>
          <div className="mt-2 text-[12.5px]" style={{ color: 'var(--ink-faint)' }}>
            Last sync {formatRelativeAge(health.checks.ingestionPipeline.lastSuccessAt)}
          </div>
        </div>

        <div className="px-5 py-4">
          <div className="text-[13.5px] font-medium" style={{ color: 'var(--ink-muted)' }}>
            Public API Quota
          </div>
          <div className="mt-2 font-mono-code text-2xl font-bold leading-none">
            {health.policy.rateLimitPerMinute}/min
          </div>
          <div className="mt-2 text-[12.5px]" style={{ color: 'var(--ink-faint)' }}>
            No auth required · CORS *
          </div>
        </div>
      </section>

      {/* Live Browser-Side API Endpoint Prober */}
      <LiveEndpointProber />

      {/* Upstream Feed Pipeline Matrix */}
      <section className="ui-card overflow-hidden">
        <div
          className="border-b px-5 py-4"
          style={{ borderColor: 'var(--border-hairline)' }}
        >
          <h2 className="text-[17px] font-semibold">Upstream Threat Intelligence Feeds</h2>
          <p className="mt-0.5 text-[14px]" style={{ color: 'var(--ink-muted)' }}>
            Synchronization cadence, freshness, and record throughput per external source.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="ui-table">
            <thead>
              <tr>
                <th>Feed</th>
                <th>Upstream</th>
                <th>Status</th>
                <th>Cadence</th>
                <th className="text-right">Last Batch</th>
                <th className="text-right">Duration</th>
                <th>Last Synced</th>
              </tr>
            </thead>
            <tbody>
              {health.feeds.map((feed) => (
                <tr key={feed.id}>
                  <td>
                    <div className="font-medium">{feed.name}</div>
                    {feed.note && (
                      <div className="mt-0.5 text-xs" style={{ color: 'var(--ink-muted)' }}>
                        {feed.note}
                      </div>
                    )}
                  </td>
                  <td className="font-mono-code text-[13px]" style={{ color: 'var(--ink-muted)' }}>
                    {feed.upstream}
                  </td>
                  <td className="whitespace-nowrap">
                    <span
                      style={
                        feed.status === 'operational'
                          ? {
                              color: 'var(--ok-ink)',
                              background: 'var(--ok-bg)',
                              borderColor: 'var(--ok-border)',
                            }
                          : feed.status === 'degraded'
                          ? {
                              color: 'var(--sev-crit-ink)',
                              background: 'var(--sev-crit-bg)',
                              borderColor: 'var(--sev-crit-border)',
                            }
                          : {
                              color: 'var(--ink-muted)',
                              background: 'var(--bg-subtle)',
                              borderColor: 'var(--border-hairline)',
                            }
                      }
                      className="inline-flex items-center gap-1.5 rounded-[4px] border px-2 py-0.5 font-mono-code text-[11px] font-semibold uppercase"
                    >
                      <span
                        className="h-1.5 w-1.5 rounded-full"
                        style={{
                          background:
                            feed.status === 'operational'
                              ? 'var(--ok-dot)'
                              : feed.status === 'degraded'
                              ? 'var(--sev-crit-dot)'
                              : 'var(--ink-faint)',
                        }}
                      />
                      {feed.status}
                    </span>
                  </td>
                  <td className="text-[13.5px] whitespace-nowrap" style={{ color: 'var(--ink-secondary)' }}>
                    {feed.cadence}
                  </td>
                  <td className="text-right font-mono-code text-[13.5px] whitespace-nowrap">
                    {feed.lastRecordsProcessed.toLocaleString()}
                  </td>
                  <td
                    className="text-right font-mono-code text-[13px] whitespace-nowrap"
                    style={{ color: 'var(--ink-muted)' }}
                  >
                    {feed.lastDurationMs !== null ? `${(feed.lastDurationMs / 1000).toFixed(1)}s` : '—'}
                  </td>
                  <td
                    className="font-mono-code text-[13px] whitespace-nowrap"
                    style={{ color: 'var(--ink-muted)' }}
                  >
                    {formatRelativeAge(feed.lastSyncAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Recent Sync Execution History */}
      <section className="ui-card overflow-hidden">
        <div
          className="border-b px-5 py-4 text-[17px] font-semibold"
          style={{ borderColor: 'var(--border-hairline)' }}
        >
          Recent Sync Audit Log
        </div>
        <div className="overflow-x-auto">
          <table className="ui-table">
            <thead>
              <tr>
                <th>Run</th>
                <th>Feed</th>
                <th>Outcome</th>
                <th className="text-right">Records</th>
                <th className="text-right">Duration</th>
                <th>When</th>
                <th>Notes</th>
              </tr>
            </thead>
            <tbody>
              {health.recentRuns.map((run) => (
                <tr key={run.id}>
                  <td className="font-mono-code text-[13px]" style={{ color: 'var(--ink-muted)' }}>
                    #{run.id}
                  </td>
                  <td className="text-[14px] font-medium">{run.feedName}</td>
                  <td
                    className="font-mono-code text-[13px] font-medium whitespace-nowrap"
                    style={{
                      color:
                        run.status === 'success'
                          ? 'var(--ok-ink)'
                          : run.status === 'error'
                          ? 'var(--sev-crit-ink)'
                          : 'var(--ink-muted)',
                    }}
                  >
                    {run.status}
                  </td>
                  <td className="text-right font-mono-code text-[13.5px]">
                    {run.recordsProcessed.toLocaleString()}
                  </td>
                  <td
                    className="text-right font-mono-code text-[13px] whitespace-nowrap"
                    style={{ color: 'var(--ink-muted)' }}
                  >
                    {run.durationMs !== null ? `${(run.durationMs / 1000).toFixed(1)}s` : '—'}
                  </td>
                  <td
                    className="font-mono-code text-[13px] whitespace-nowrap"
                    style={{ color: 'var(--ink-muted)' }}
                  >
                    {formatRelativeAge(run.startedAt)}
                  </td>
                  <td className="max-w-xs truncate text-[13px]" style={{ color: 'var(--ink-muted)' }}>
                    {run.note ?? '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
