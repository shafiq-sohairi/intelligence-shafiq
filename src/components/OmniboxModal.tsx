'use client';

import React, { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { useRouter } from 'next/navigation';
import { Search } from 'lucide-react';
import { SeverityBadge } from './Badges';

interface OmniboxResponse {
  intent: { kind: string; value: string };
  cves: Array<{
    id: string;
    description: string;
    cvssScore: number | null;
    cvssSeverity: string | null;
    inKev: boolean;
  }>;
  advisories: Array<{
    ghsaId: string;
    cveId: string | null;
    ecosystem: string;
    packageName: string;
    summary: string;
  }>;
  iocs: Array<{
    id: string;
    source: string;
    iocType: string;
    iocDefanged: string;
    malwareFamily: string | null;
  }>;
}

export function OmniboxModal() {
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState<OmniboxResponse | null>(null);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setOpen((v) => !v);
      } else if (e.key === 'Escape') {
        setOpen(false);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    if (!open || !query.trim()) {
      setResults(null);
      return;
    }
    const timer = setTimeout(async () => {
      setLoading(true);
      try {
        const res = await fetch(`/api/v1/omnibox?q=${encodeURIComponent(query.trim())}`);
        if (res.ok) {
          setResults((await res.json()) as OmniboxResponse);
        }
      } finally {
        setLoading(false);
      }
    }, 140);
    return () => clearTimeout(timer);
  }, [query, open]);

  function navigateTo(href: string) {
    setOpen(false);
    router.push(href);
  }

  function handleFormSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = query.trim();
    if (!trimmed) return;
    if (/^CVE-\d{4}-\d{4,7}$/i.test(trimmed)) {
      navigateTo(`/cve/${trimmed.toUpperCase()}`);
    } else if (/^[a-f0-9]{32,64}$/i.test(trimmed)) {
      navigateTo(`/iocs?q=${encodeURIComponent(trimmed)}`);
    } else {
      navigateTo(`/cves?q=${encodeURIComponent(trimmed)}`);
    }
  }

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="ui-btn"
        style={{ color: 'var(--ink-muted)' }}
      >
        <Search className="h-3.5 w-3.5 shrink-0" />
        <span>Search</span>
        <kbd
          className="ml-1 rounded-[4px] border px-1.5 py-0.2 font-mono-code text-[10px]"
          style={{
            borderColor: 'var(--border-hairline)',
            background: 'var(--bg-subtle)',
            color: 'var(--ink-muted)',
          }}
        >
          ⌘K
        </kbd>
      </button>

      {open &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Quick search"
            className="fixed inset-0 z-50 flex items-start justify-center bg-black/45 p-4 pt-20 backdrop-blur-[1px]"
            onClick={(e) => {
              if (e.target === e.currentTarget) setOpen(false);
            }}
          >
            <div
              className="w-full max-w-2xl overflow-hidden rounded-xl border"
              style={{
                background: 'var(--bg-surface)',
                borderColor: 'var(--border-hairline)',
                boxShadow: 'var(--shadow-float)',
              }}
            >
              <form
                onSubmit={handleFormSubmit}
                className="flex items-center gap-2.5 border-b px-4 py-3"
                style={{ borderColor: 'var(--border-hairline)' }}
              >
                <Search className="h-4 w-4 shrink-0" style={{ color: 'var(--ink-muted)' }} />
                <input
                  autoFocus
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Jump to CVE-2025-..., GHSA-..., SHA256 hash, IP, or keyword…"
                  className="flex-1 bg-transparent text-sm focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setOpen(false)}
                  className="ui-btn px-2 py-0.5 text-[11px]"
                >
                  ESC
                </button>
              </form>

              <div className="max-h-[60vh] overflow-y-auto p-3 text-xs">
                {!query.trim() && (
                  <p className="px-2 py-5 text-center" style={{ color: 'var(--ink-muted)' }}>
                    Search across NVD CVEs, CISA KEV, GitHub package advisories, and abuse.ch indicators.
                  </p>
                )}

                {loading && (
                  <p className="px-2 py-5 text-center" style={{ color: 'var(--ink-muted)' }}>
                    Searching index…
                  </p>
                )}

                {!loading && results && (
                  <div className="space-y-4">
                    {results.cves.length > 0 && (
                      <div>
                        <div
                          className="mb-1 px-2 text-[11px] font-semibold uppercase tracking-wider"
                          style={{ color: 'var(--ink-muted)' }}
                        >
                          Vulnerabilities
                        </div>
                        <div className="space-y-0.5">
                          {results.cves.map((c) => (
                            <button
                              key={c.id}
                              type="button"
                              onClick={() => navigateTo(`/cve/${c.id}`)}
                              className="flex w-full cursor-pointer items-start justify-between gap-3 rounded-lg px-2.5 py-2 text-left transition hover:bg-[var(--bg-subtle)]"
                            >
                              <div className="min-w-0">
                                <div className="flex items-center gap-2">
                                  <span className="font-mono-code font-semibold">{c.id}</span>
                                  {c.inKev && (
                                    <span
                                      className="font-mono-code text-[10px] font-semibold"
                                      style={{ color: 'var(--sev-crit-ink)' }}
                                    >
                                      KEV
                                    </span>
                                  )}
                                </div>
                                <p
                                  className="mt-0.5 line-clamp-1"
                                  style={{ color: 'var(--ink-secondary)' }}
                                >
                                  {c.description}
                                </p>
                              </div>
                              <SeverityBadge severity={c.cvssSeverity} score={c.cvssScore} />
                            </button>
                          ))}
                        </div>
                      </div>
                    )}

                    {results.advisories.length > 0 && (
                      <div>
                        <div
                          className="mb-1 px-2 text-[11px] font-semibold uppercase tracking-wider"
                          style={{ color: 'var(--ink-muted)' }}
                        >
                          Package Advisories
                        </div>
                        <div className="space-y-0.5">
                          {results.advisories.map((a) => (
                            <button
                              key={a.ghsaId}
                              type="button"
                              onClick={() =>
                                navigateTo(
                                  a.cveId
                                    ? `/cve/${a.cveId}`
                                    : `/advisories?q=${encodeURIComponent(a.ghsaId)}`
                                )
                              }
                              className="w-full cursor-pointer rounded-lg px-2.5 py-2 text-left transition hover:bg-[var(--bg-subtle)]"
                            >
                              <div className="flex items-center gap-2">
                                <span className="font-mono-code font-semibold">{a.ghsaId}</span>
                                <span
                                  className="font-mono-code text-[11px]"
                                  style={{ color: 'var(--ink-muted)' }}
                                >
                                  {a.ecosystem}/{a.packageName}
                                </span>
                              </div>
                              <p
                                className="mt-0.5 line-clamp-1"
                                style={{ color: 'var(--ink-secondary)' }}
                              >
                                {a.summary}
                              </p>
                            </button>
                          ))}
                        </div>
                      </div>
                    )}

                    {results.iocs.length > 0 && (
                      <div>
                        <div
                          className="mb-1 px-2 text-[11px] font-semibold uppercase tracking-wider"
                          style={{ color: 'var(--ink-muted)' }}
                        >
                          Indicators (Defanged)
                        </div>
                        <div className="space-y-0.5">
                          {results.iocs.map((i) => (
                            <button
                              key={i.id}
                              type="button"
                              onClick={() => navigateTo(`/iocs?q=${encodeURIComponent(query.trim())}`)}
                              className="w-full cursor-pointer rounded-lg px-2.5 py-2 text-left transition hover:bg-[var(--bg-subtle)]"
                            >
                              <p className="truncate font-mono-code">{i.iocDefanged}</p>
                              <p style={{ color: 'var(--ink-muted)' }}>
                                {i.source} · {i.iocType}
                                {i.malwareFamily ? ` · ${i.malwareFamily}` : ''}
                              </p>
                            </button>
                          ))}
                        </div>
                      </div>
                    )}

                    {results.cves.length === 0 &&
                      results.advisories.length === 0 &&
                      results.iocs.length === 0 && (
                        <p className="px-2 py-5 text-center" style={{ color: 'var(--ink-muted)' }}>
                          No exact matches for &ldquo;{query}&rdquo;. Press Enter for full-text CVE search.
                        </p>
                      )}
                  </div>
                )}
              </div>
            </div>
          </div>,
          document.body
        )}
    </>
  );
}
