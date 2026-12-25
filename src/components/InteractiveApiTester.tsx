'use client';

import React, { useState } from 'react';
import { Play } from 'lucide-react';
import { CopyButton } from './CopyButton';

export interface ApiEndpointDoc {
  path: string;
  desc: string;
  cacheTtlSeconds: number;
  rateLimitPerMinute: number;
}

export function InteractiveApiTester({
  siteUrl,
  endpoints,
}: {
  siteUrl: string;
  endpoints: ApiEndpointDoc[];
}) {
  const [activePath, setActivePath] = useState<string | null>(null);
  const [customPath, setCustomPath] = useState<string>('');
  const [loading, setLoading] = useState(false);
  const [responseState, setResponseState] = useState<{
    status: number;
    ok: boolean;
    rttMs: number;
    serverTime: string | null;
    rateRemaining: string | null;
    rateLimit: string | null;
    cacheControl: string | null;
    body: string;
  } | null>(null);

  async function executeCall(targetPath: string) {
    setActivePath(targetPath);
    setCustomPath(targetPath);
    setLoading(true);
    const t0 = performance.now();
    try {
      const res = await fetch(targetPath, { cache: 'no-store' });
      const rttMs = Math.round(performance.now() - t0);
      const text = await res.text();
      let pretty = text;
      try {
        pretty = JSON.stringify(JSON.parse(text), null, 2);
      } catch {
        // leave text as-is
      }
      setResponseState({
        status: res.status,
        ok: res.ok,
        rttMs,
        serverTime: res.headers.get('x-response-time'),
        rateRemaining: res.headers.get('x-ratelimit-remaining'),
        rateLimit: res.headers.get('x-ratelimit-limit'),
        cacheControl: res.headers.get('cache-control'),
        body: pretty.slice(0, 6000),
      });
    } catch (err) {
      setResponseState({
        status: 0,
        ok: false,
        rttMs: Math.round(performance.now() - t0),
        serverTime: null,
        rateRemaining: null,
        rateLimit: null,
        cacheControl: null,
        body: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-4">
      <section className="ui-card overflow-hidden">
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-b px-5 py-3.5"
          style={{ borderColor: 'var(--border-hairline)' }}
        >
          <div>
            <h2 className="text-[17px] font-semibold">REST JSON Endpoints (v1)</h2>
            <p className="mt-0.5 text-[14px]" style={{ color: 'var(--ink-muted)' }}>
              No API key required · CORS enabled (`*`) · Transparent `X-Response-Time` and `X-RateLimit-*` headers on every call.
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="ui-table">
            <thead>
              <tr>
                <th>Endpoint</th>
                <th>Description</th>
                <th>Policy</th>
                <th className="text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {endpoints.map((ep) => (
                <tr key={ep.path}>
                  <td className="font-mono-code text-xs font-semibold whitespace-nowrap">
                    GET {ep.path}
                  </td>
                  <td className="text-xs" style={{ color: 'var(--ink-secondary)' }}>
                    {ep.desc}
                  </td>
                  <td className="font-mono-code text-[11px] whitespace-nowrap" style={{ color: 'var(--ink-muted)' }}>
                    {ep.rateLimitPerMinute}/min · {ep.cacheTtlSeconds > 0 ? `TTL ${ep.cacheTtlSeconds}s` : 'no-store'}
                  </td>
                  <td className="text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => executeCall(ep.path)}
                        className="ui-btn ui-btn-solid text-xs"
                      >
                        <Play className="h-3 w-3" />
                        <span>Test Live</span>
                      </button>
                      <CopyButton value={`curl -i -s "${siteUrl}${ep.path}"`} label="cURL" />
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Live Response Inspector Panel */}
      {activePath && (
        <section className="ui-card overflow-hidden">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (customPath.trim().startsWith('/')) {
                void executeCall(customPath.trim());
              }
            }}
            className="flex flex-wrap items-center gap-2 border-b px-5 py-3"
            style={{
              borderColor: 'var(--border-hairline)',
              background: 'var(--bg-subtle)',
            }}
          >
            <span
              className="inline-flex h-[38px] items-center rounded-[5px] border px-2.5 font-mono-code text-[11.5px] font-semibold"
              style={{
                background: 'var(--bg-control)',
                borderColor: 'var(--border-control)',
                color: 'var(--accent-blue)',
              }}
            >
              GET
            </span>
            <input
              type="text"
              value={customPath}
              onChange={(e) => setCustomPath(e.target.value)}
              className="ui-input min-w-[240px] flex-1 font-mono-code text-xs"
            />
            <button type="submit" disabled={loading} className="ui-btn ui-btn-solid ui-btn-control">
              {loading ? 'Calling…' : 'Send Request'}
            </button>
          </form>

          {responseState && (
            <div className="p-5 space-y-3">
              <div className="flex flex-wrap items-center gap-3 font-mono-code text-xs">
                <span
                  style={{
                    color: responseState.ok ? 'var(--ok-ink)' : 'var(--sev-crit-ink)',
                    background: responseState.ok ? 'var(--ok-bg)' : 'var(--sev-crit-bg)',
                    borderColor: responseState.ok ? 'var(--ok-border)' : 'var(--sev-crit-border)',
                  }}
                  className="rounded-[5px] border px-2 py-0.5 font-semibold"
                >
                  HTTP {responseState.status}
                </span>
                {responseState.serverTime && (
                  <span style={{ color: 'var(--ink-secondary)' }}>
                    X-Response-Time: <strong>{responseState.serverTime}</strong>
                  </span>
                )}
                <span style={{ color: 'var(--ink-secondary)' }}>
                  Client RTT: <strong>{responseState.rttMs}ms</strong>
                </span>
                {responseState.rateRemaining && responseState.rateLimit && (
                  <span style={{ color: 'var(--ink-secondary)' }}>
                    X-RateLimit: <strong>{responseState.rateRemaining}/{responseState.rateLimit}</strong>
                  </span>
                )}
                {responseState.cacheControl && (
                  <span style={{ color: 'var(--ink-muted)' }}>
                    Cache-Control: {responseState.cacheControl}
                  </span>
                )}
              </div>

              <pre
                className="max-h-96 overflow-auto rounded-lg border p-4 font-mono-code text-xs leading-relaxed"
                style={{
                  background: 'var(--bg-subtle)',
                  borderColor: 'var(--border-hairline)',
                }}
              >
                {responseState.body}
              </pre>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
