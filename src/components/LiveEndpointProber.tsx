'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';

interface ProbeTarget {
  label: string;
  path: string;
}

const PROBE_TARGETS: ProbeTarget[] = [
  { label: 'Health & Telemetry', path: '/api/health' },
  { label: 'Zero-PII & Encryption Proof', path: '/api/v1/privacy' },
  { label: 'Platform Counters', path: '/api/v1/stats' },
  { label: 'CVE Search (KEV + EPSS)', path: '/api/v1/cves?kev=1&sort=epss&pageSize=2' },
  { label: 'CVE Dossier Lookup', path: '/api/v1/cves/CVE-2024-3094' },
  { label: 'Public PoC Index', path: '/api/v1/exploits?limit=2' },
  { label: 'Tech Stack Catalog', path: '/api/v1/stacks' },
  { label: 'CISA KEV RSS 2.0 Feed', path: '/feed/kev.xml' },
];

interface ProbeResult {
  status: number | null;
  ok: boolean;
  rttMs: number | null;
  serverComputeMs: string | null;
  rateLimit: string | null;
  cacheControl: string | null;
  contentType: string | null;
  headersRaw: Record<string, string>;
  bodyPreview: string;
  loading: boolean;
}

export function LiveEndpointProber() {
  const [results, setResults] = useState<Record<string, ProbeResult>>({});
  const [expandedPath, setExpandedPath] = useState<string | null>(null);
  const [runningAll, setRunningAll] = useState(false);

  const probeOne = useCallback(async (target: ProbeTarget) => {
    setResults((prev) => ({
      ...prev,
      [target.path]: {
        status: prev[target.path]?.status ?? null,
        ok: prev[target.path]?.ok ?? false,
        rttMs: prev[target.path]?.rttMs ?? null,
        serverComputeMs: prev[target.path]?.serverComputeMs ?? null,
        rateLimit: prev[target.path]?.rateLimit ?? null,
        cacheControl: prev[target.path]?.cacheControl ?? null,
        contentType: prev[target.path]?.contentType ?? null,
        headersRaw: prev[target.path]?.headersRaw ?? {},
        bodyPreview: prev[target.path]?.bodyPreview ?? '',
        loading: true,
      },
    }));

    const t0 = performance.now();
    try {
      const res = await fetch(target.path, { cache: 'no-store' });
      const rttMs = Math.round(performance.now() - t0);
      const rawText = await res.text();

      let formattedBody = rawText;
      if (rawText.trim().startsWith('{')) {
        try {
          formattedBody = JSON.stringify(JSON.parse(rawText), null, 2);
        } catch {
          // keep raw
        }
      }

      const headersRaw: Record<string, string> = {};
      for (const key of [
        'content-type',
        'cache-control',
        'x-api-version',
        'x-response-time',
        'x-ratelimit-limit',
        'x-ratelimit-remaining',
        'x-ratelimit-reset',
        'x-data-last-synced',
        'x-privacy-policy',
        'cf-cache-status',
      ]) {
        const val = res.headers.get(key);
        if (val) headersRaw[key] = val;
      }

      const limit = res.headers.get('x-ratelimit-limit');
      const rem = res.headers.get('x-ratelimit-remaining');

      setResults((prev) => ({
        ...prev,
        [target.path]: {
          status: res.status,
          ok: res.ok,
          rttMs,
          serverComputeMs: res.headers.get('x-response-time'),
          rateLimit: limit && rem ? `${rem}/${limit}` : null,
          cacheControl: res.headers.get('cache-control'),
          contentType: res.headers.get('content-type'),
          headersRaw,
          bodyPreview: formattedBody.slice(0, 3200),
          loading: false,
        },
      }));
    } catch (err) {
      const rttMs = Math.round(performance.now() - t0);
      setResults((prev) => ({
        ...prev,
        [target.path]: {
          status: 0,
          ok: false,
          rttMs,
          serverComputeMs: null,
          rateLimit: null,
          cacheControl: null,
          contentType: null,
          headersRaw: {},
          bodyPreview: err instanceof Error ? err.message : 'Request failed',
          loading: false,
        },
      }));
    }
  }, []);

  const runAllProbes = useCallback(async () => {
    setRunningAll(true);
    await Promise.all(PROBE_TARGETS.map((t) => probeOne(t)));
    setRunningAll(false);
  }, [probeOne]);

  useEffect(() => {
    void runAllProbes();
  }, [runAllProbes]);

  return (
    <section className="ui-card overflow-hidden">
      <div
        className="flex flex-wrap items-center justify-between gap-2 border-b px-5 py-4"
        style={{ borderColor: 'var(--border-hairline)' }}
      >
        <div>
          <h2 className="text-[17px] font-semibold">Live Endpoint Verification &amp; Response Inspector</h2>
          <p className="mt-0.5 text-[14px]" style={{ color: 'var(--ink-muted)' }}>
            Real-time probes executed directly from your browser showing HTTP status, server compute (`X-Response-Time`), round-trip latency, rate-limit headers, and raw payload.
          </p>
        </div>
        <button
          type="button"
          onClick={runAllProbes}
          disabled={runningAll}
          className="ui-btn text-xs"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${runningAll ? 'animate-spin' : ''}`} />
          <span>{runningAll ? 'Probing…' : 'Re-probe endpoints'}</span>
        </button>
      </div>

      <div className="overflow-x-auto">
        <table className="ui-table">
          <thead>
            <tr>
              <th>Endpoint</th>
              <th>HTTP Status</th>
              <th>Server Compute</th>
              <th>Client RTT</th>
              <th>Rate Quota</th>
              <th>Cache Policy</th>
              <th className="text-right">Payload</th>
            </tr>
          </thead>
          <tbody>
            {PROBE_TARGETS.map((t) => {
              const r = results[t.path];
              const isExpanded = expandedPath === t.path;
              return (
                <React.Fragment key={t.path}>
                  <tr>
                    <td>
                      <div className="text-xs font-medium">{t.label}</div>
                      <code
                        className="font-mono-code text-[11.5px]"
                        style={{ color: 'var(--ink-muted)' }}
                      >
                        GET {t.path}
                      </code>
                    </td>
                    <td className="whitespace-nowrap">
                      {!r || r.loading ? (
                        <span className="font-mono-code text-xs" style={{ color: 'var(--ink-faint)' }}>
                          probing…
                        </span>
                      ) : (
                        <span
                          style={{
                            color: r.ok ? 'var(--ok-ink)' : 'var(--sev-crit-ink)',
                            background: r.ok ? 'var(--ok-bg)' : 'var(--sev-crit-bg)',
                            borderColor: r.ok ? 'var(--ok-border)' : 'var(--sev-crit-border)',
                          }}
                          className="inline-flex items-center gap-1.5 rounded-[5px] border px-2 py-0.5 font-mono-code text-[11px] font-semibold"
                        >
                          <span
                            className="h-1.5 w-1.5 rounded-full"
                            style={{ background: r.ok ? '#16a34a' : 'var(--sev-crit-dot)' }}
                          />
                          {r.status} {r.ok ? 'OK' : 'ERR'}
                        </span>
                      )}
                    </td>
                    <td className="font-mono-code text-xs whitespace-nowrap">
                      {r?.serverComputeMs ?? '—'}
                    </td>
                    <td className="font-mono-code text-xs whitespace-nowrap">
                      {r?.rttMs !== null && r?.rttMs !== undefined ? `${r.rttMs}ms` : '—'}
                    </td>
                    <td
                      className="font-mono-code text-xs whitespace-nowrap"
                      style={{ color: 'var(--ink-secondary)' }}
                    >
                      {r?.rateLimit ? `${r.rateLimit}/min` : '—'}
                    </td>
                    <td
                      className="max-w-[200px] truncate font-mono-code text-[11px]"
                      style={{ color: 'var(--ink-muted)' }}
                    >
                      {r?.cacheControl ?? '—'}
                    </td>
                    <td className="text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => setExpandedPath(isExpanded ? null : t.path)}
                        className="ui-btn text-xs"
                      >
                        {isExpanded ? 'Hide' : 'Inspect'}
                      </button>
                    </td>
                  </tr>

                  {isExpanded && r && (
                    <tr>
                      <td
                        colSpan={7}
                        style={{ background: 'var(--bg-subtle)' }}
                        className="p-4"
                      >
                        <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
                          <div className="lg:col-span-4">
                            <div
                              className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider"
                              style={{ color: 'var(--ink-muted)' }}
                            >
                              Response Headers
                            </div>
                            <pre
                              className="overflow-x-auto rounded-lg border p-3 font-mono-code text-[11px] leading-relaxed"
                              style={{
                                background: 'var(--bg-surface)',
                                borderColor: 'var(--border-hairline)',
                              }}
                            >
                              {Object.entries(r.headersRaw)
                                .map(([k, v]) => `${k}: ${v}`)
                                .join('\n') || 'No exposed headers'}
                            </pre>
                          </div>

                          <div className="lg:col-span-8">
                            <div
                              className="mb-1.5 flex items-center justify-between text-[11px] font-semibold uppercase tracking-wider"
                              style={{ color: 'var(--ink-muted)' }}
                            >
                              <span>Live Response Body</span>
                              <a
                                href={t.path}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="font-mono-code normal-case underline"
                              >
                                Open raw {t.path} ↗
                              </a>
                            </div>
                            <pre
                              className="max-h-72 overflow-auto rounded-lg border p-3 font-mono-code text-[11px] leading-relaxed"
                              style={{
                                background: 'var(--bg-surface)',
                                borderColor: 'var(--border-hairline)',
                              }}
                            >
                              {r.bodyPreview}
                            </pre>
                          </div>
                        </div>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}
