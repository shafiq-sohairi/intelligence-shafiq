'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { createPortal } from 'react-dom';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { Check, SlidersHorizontal, X } from 'lucide-react';
import {
  STACK_CATEGORIES,
  STACK_COOKIE_NAME,
  STACK_PRESETS,
  TECH_STACK_BY_ID,
  TECH_STACK_CATALOG,
} from '@/lib/tech-stacks';

const STACK_MODE_COOKIE = 'ti_stack_mode';

function writeCookie(name: string, value: string, days = 365) {
  const maxAge = days * 24 * 60 * 60;
  document.cookie = `${name}=${encodeURIComponent(value)}; path=/; max-age=${maxAge}; SameSite=Lax`;
}

export interface TechStackPickerProps {
  initialSavedIds: string[];
  initialFilterEnabled: boolean;
  stackCounts: Record<string, number>;
}

export function TechStackManager({
  initialSavedIds,
  initialFilterEnabled,
  stackCounts,
}: TechStackPickerProps) {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();

  const [open, setOpen] = useState(false);
  const [selected, setSelected] = useState<string[]>(initialSavedIds);
  const [filterQuery, setFilterQuery] = useState('');

  useEffect(() => {
    setSelected(initialSavedIds);
  }, [initialSavedIds]);

  useEffect(() => {
    const handler = () => setOpen(true);
    window.addEventListener('ti:open-stack-picker', handler);
    return () => window.removeEventListener('ti:open-stack-picker', handler);
  }, []);

  const selectedSet = useMemo(() => new Set(selected), [selected]);

  function toggleStack(id: string) {
    setSelected((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  }

  function persistAndRefresh(nextIds: string[], enableFilter: boolean) {
    const serialized = nextIds.join(',');
    writeCookie(STACK_COOKIE_NAME, serialized);
    writeCookie(STACK_MODE_COOKIE, enableFilter && nextIds.length > 0 ? 'active' : 'global');
    try {
      localStorage.setItem(STACK_COOKIE_NAME, serialized);
    } catch {
      // ignore
    }

    const params = new URLSearchParams(searchParams.toString());
    if (params.has('stack')) {
      params.delete('stack');
      const qs = params.toString();
      router.push(qs ? `${pathname}?${qs}` : pathname);
    }
    router.refresh();
  }

  function handleSaveModal() {
    persistAndRefresh(selected, selected.length > 0);
    setOpen(false);
  }

  function handleClearAll() {
    setSelected([]);
    persistAndRefresh([], false);
    setOpen(false);
  }

  const activeCount = initialSavedIds.length;

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        className={initialFilterEnabled && activeCount > 0 ? 'ui-btn ui-btn-solid' : 'ui-btn'}
      >
        <SlidersHorizontal className="h-3.5 w-3.5" />
        <span>
          {activeCount > 0
            ? `My Stack (${activeCount})${initialFilterEnabled ? '' : ' · Paused'}`
            : 'My Stack'}
        </span>
      </button>

      {/* Slide-over Right Sheet Drawer */}
      {open &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Configure your technology stack"
            className="fixed inset-0 z-50 flex justify-end bg-black/40 backdrop-blur-[1px]"
            onClick={(e) => {
              if (e.target === e.currentTarget) setOpen(false);
            }}
          >
            <div
              className="flex h-full w-full max-w-xl flex-col border-l"
              style={{
                background: 'var(--bg-surface)',
                borderColor: 'var(--border-hairline)',
                boxShadow: 'var(--shadow-float)',
              }}
            >
              {/* Drawer Header */}
              <div
                className="flex items-start justify-between border-b px-6 py-4"
                style={{ borderColor: 'var(--border-hairline)' }}
              >
                <div>
                  <h2 className="text-base font-semibold tracking-tight">
                    Your Technology Stack
                  </h2>
                  <p className="mt-0.5 text-xs" style={{ color: 'var(--ink-muted)' }}>
                    Select the platforms, frameworks, and appliances you run to filter CVEs, advisories, PoCs, and RSS feeds automatically.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setOpen(false)}
                  className="ui-btn px-2 py-1"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {/* Quick Presets + Search */}
              <div
                className="space-y-3 border-b px-6 py-3.5"
                style={{
                  borderColor: 'var(--border-hairline)',
                  background: 'var(--bg-subtle)',
                }}
              >
                <div className="flex flex-wrap items-center gap-1.5">
                  <span
                    className="mr-1 text-[11px] font-semibold uppercase tracking-wider"
                    style={{ color: 'var(--ink-muted)' }}
                  >
                    Presets
                  </span>
                  {STACK_PRESETS.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      title={preset.description}
                      onClick={() => setSelected(preset.stackIds)}
                      className="ui-pill text-[11.5px]"
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>

                <input
                  type="text"
                  value={filterQuery}
                  onChange={(e) => setFilterQuery(e.target.value)}
                  placeholder="Filter 42 technologies (Docker, Linux Kernel, FortiOS, Next.js, PostgreSQL)…"
                  className="ui-input w-full"
                />
              </div>

              {/* Categorized Toggle Cards */}
              <div className="flex-1 space-y-6 overflow-y-auto px-6 py-5">
                {STACK_CATEGORIES.map((category) => {
                  const items = TECH_STACK_CATALOG.filter((item) => {
                    if (item.category !== category) return false;
                    if (!filterQuery.trim()) return true;
                    const q = filterQuery.toLowerCase();
                    return (
                      item.label.toLowerCase().includes(q) ||
                      item.id.toLowerCase().includes(q) ||
                      item.shortDesc.toLowerCase().includes(q)
                    );
                  });
                  if (items.length === 0) return null;

                  return (
                    <div key={category}>
                      <h3
                        className="mb-2.5 text-[11px] font-semibold uppercase tracking-wider"
                        style={{ color: 'var(--ink-muted)' }}
                      >
                        {category}
                      </h3>
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        {items.map((tech) => {
                          const isChecked = selectedSet.has(tech.id);
                          const count = stackCounts[tech.id] ?? 0;
                          return (
                            <button
                              key={tech.id}
                              type="button"
                              onClick={() => toggleStack(tech.id)}
                              style={
                                isChecked
                                  ? {
                                      borderColor: 'var(--ink-primary)',
                                      background: 'var(--bg-subtle)',
                                    }
                                  : {
                                      borderColor: 'var(--border-hairline)',
                                      background: 'var(--bg-surface)',
                                    }
                              }
                              className="flex cursor-pointer items-start justify-between gap-2 rounded-lg border p-3 text-left transition hover:border-[var(--border-strong)]"
                            >
                              <div className="min-w-0">
                                <div className="flex items-center gap-1.5">
                                  <span className="truncate text-[13px] font-medium">
                                    {tech.label}
                                  </span>
                                  {count > 0 && (
                                    <span
                                      className="rounded px-1.5 py-0.5 font-mono-code text-[10.5px]"
                                      style={{
                                        background: 'var(--bg-subtle)',
                                        color: 'var(--ink-muted)',
                                      }}
                                    >
                                      {count}
                                    </span>
                                  )}
                                </div>
                                <p
                                  className="mt-0.5 line-clamp-1 text-[11.5px]"
                                  style={{ color: 'var(--ink-muted)' }}
                                >
                                  {tech.shortDesc}
                                </p>
                              </div>

                              <span
                                style={
                                  isChecked
                                    ? {
                                        background: 'var(--ink-primary)',
                                        borderColor: 'var(--ink-primary)',
                                        color: 'var(--bg-surface)',
                                      }
                                    : {
                                        borderColor: 'var(--border-strong)',
                                      }
                                }
                                className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-[4px] border"
                              >
                                {isChecked && <Check className="h-3 w-3 stroke-[2.75]" />}
                              </span>
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  );
                })}
              </div>

              {/* Drawer Footer */}
              <div
                className="flex items-center justify-between gap-3 border-t px-6 py-4"
                style={{
                  borderColor: 'var(--border-hairline)',
                  background: 'var(--bg-subtle)',
                }}
              >
                <div className="text-xs" style={{ color: 'var(--ink-muted)' }}>
                  <strong style={{ color: 'var(--ink-primary)' }}>{selected.length}</strong> selected
                  {selected.length > 0 && (
                    <button
                      type="button"
                      onClick={handleClearAll}
                      className="ml-3 cursor-pointer underline underline-offset-2 hover:text-[var(--ink-primary)]"
                    >
                      Reset
                    </button>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setOpen(false)}
                    className="ui-btn"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    onClick={handleSaveModal}
                    className="ui-btn ui-btn-solid"
                  >
                    Apply Stack ({selected.length})
                  </button>
                </div>
              </div>
            </div>
          </div>,
          document.body
        )}
    </>
  );
}

export function StackContextBanner({
  savedIds,
  filterEnabled,
}: {
  savedIds: string[];
  filterEnabled: boolean;
}) {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const [notice, setNotice] = useState<string | null>(null);

  if (pathname.startsWith('/iocs') || pathname.startsWith('/cve/') || savedIds.length === 0) {
    return null;
  }

  function openModal() {
    window.dispatchEvent(new CustomEvent('ti:open-stack-picker'));
  }

  function toggleFilterMode() {
    const nextEnabled = !filterEnabled;
    writeCookie(STACK_MODE_COOKIE, nextEnabled ? 'active' : 'global');
    const params = new URLSearchParams(searchParams.toString());
    if (params.has('stack')) {
      params.delete('stack');
      const qs = params.toString();
      router.push(qs ? `${pathname}?${qs}` : pathname);
    }
    router.refresh();
  }

  async function copyLink(kind: 'share' | 'rss') {
    const origin = window.location.origin;
    const ids = savedIds.join(',');
    const url =
      kind === 'share'
        ? `${origin}${pathname}?stack=${ids}`
        : `${origin}/feed/critical.xml?stack=${ids}`;
    try {
      await navigator.clipboard.writeText(url);
      setNotice(kind === 'share' ? 'Copied permalink' : 'Copied RSS URL');
      setTimeout(() => setNotice(null), 1800);
    } catch {
      // ignore
    }
  }

  return (
    <div
      className="border-t text-xs"
      style={{
        borderColor: 'var(--border-hairline)',
        background: 'var(--bg-subtle)',
      }}
    >
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2 px-4 py-1.5 sm:px-6">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="font-medium" style={{ color: 'var(--ink-secondary)' }}>
            {filterEnabled ? 'Stack filter:' : 'Stack filter (paused):'}
          </span>
          {savedIds.slice(0, 7).map((id) => (
            <span
              key={id}
              style={{
                background: 'var(--bg-surface)',
                borderColor: 'var(--border-hairline)',
                color: filterEnabled ? 'var(--ink-primary)' : 'var(--ink-muted)',
              }}
              className="rounded-[5px] border px-1.5 py-0.5 text-[11px] font-medium"
            >
              {TECH_STACK_BY_ID.get(id)?.label ?? id}
            </span>
          ))}
          {savedIds.length > 7 && (
            <span style={{ color: 'var(--ink-muted)' }}>+{savedIds.length - 7} more</span>
          )}
        </div>

        <div className="flex items-center gap-3 font-medium" style={{ color: 'var(--ink-secondary)' }}>
          {notice && <span className="font-mono-code text-[11px]">{notice}</span>}
          <button type="button" onClick={openModal} className="cursor-pointer hover:underline">
            Edit
          </button>
          <button type="button" onClick={toggleFilterMode} className="cursor-pointer hover:underline">
            {filterEnabled ? 'Show all' : 'Resume'}
          </button>
          <button type="button" onClick={() => copyLink('share')} className="cursor-pointer hover:underline">
            Share URL
          </button>
          <button type="button" onClick={() => copyLink('rss')} className="cursor-pointer hover:underline">
            Stack RSS
          </button>
        </div>
      </div>
    </div>
  );
}
