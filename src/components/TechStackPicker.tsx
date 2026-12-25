'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { createPortal } from 'react-dom';
import { usePathname, useRouter } from 'next/navigation';
import { Check, Plus, SlidersHorizontal, X } from 'lucide-react';
import {
  STACK_CATEGORIES,
  STACK_COOKIE_NAME,
  STACK_PRESETS,
  TECH_STACK_BY_ID,
  TECH_STACK_CATALOG,
} from '@/lib/tech-stacks';

const STACK_MODE_COOKIE = 'ti_stack_mode';

const COMPACT_PRESET_LABELS: Record<string, string> = {
  'modern-web': 'Modern Web',
  'cloud-k8s': 'Cloud & Linux',
  'python-ai': 'Python & Data',
  'perimeter-soc': 'Perimeter & SOC',
  'mac-selfhosted': 'macOS & Homelab',
};

function writeCookie(name: string, value: string, days = 365) {
  const maxAge = days * 24 * 60 * 60;
  document.cookie = `${name}=${encodeURIComponent(value)}; path=/; max-age=${maxAge}; SameSite=Lax`;
}

function stripStackParamBeforeRefresh() {
  if (typeof window === 'undefined') return;
  const url = new URL(window.location.href);
  if (url.searchParams.has('stack')) {
    url.searchParams.delete('stack');
    const clean = `${url.pathname}${url.search}${url.hash}`;
    window.history.replaceState(null, '', clean);
  }
}

export function applyGlobalStackState(
  router: ReturnType<typeof useRouter>,
  nextIds: string[],
  enableFilter: boolean
) {
  const serialized = nextIds.join(',');
  writeCookie(STACK_COOKIE_NAME, serialized);
  writeCookie(STACK_MODE_COOKIE, enableFilter && nextIds.length > 0 ? 'active' : 'global');
  try {
    localStorage.setItem(STACK_COOKIE_NAME, serialized);
  } catch {
    // ignore storage errors
  }
  stripStackParamBeforeRefresh();
  router.refresh();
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

  function handleSaveModal() {
    applyGlobalStackState(router, selected, selected.length > 0);
    setOpen(false);
  }

  function handleClearAll() {
    setSelected([]);
    applyGlobalStackState(router, [], false);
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
            aria-label="Configure your global technology stack"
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
                    Global Technology Stack Filter
                  </h2>
                  <p className="mt-0.5 text-xs" style={{ color: 'var(--ink-muted)' }}>
                    Applies globally across Overview, CVEs, Advisories, PoCs, IOCs, Bulletins, Search (⌘K), and RSS feeds.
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
                                      borderColor: 'var(--accent-blue)',
                                      background: 'var(--accent-blue-bg)',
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
                                        background: 'var(--accent-blue)',
                                        borderColor: 'var(--accent-blue)',
                                        color: '#0b0d12',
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
                      Reset to All Stacks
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
                    Apply Globally ({selected.length})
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

/**
 * Persistent Global Stack Filter Bar shown inside <header> across EVERY route
 * (Overview, CVEs, Advisories, PoCs, IOCs, Bulletins, CVE Dossiers, API & RSS, Health).
 */
export function StackContextBanner({
  savedIds,
  filterEnabled,
}: {
  savedIds: string[];
  filterEnabled: boolean;
}) {
  const router = useRouter();
  const pathname = usePathname();
  const [notice, setNotice] = useState<string | null>(null);

  function openModal() {
    window.dispatchEvent(new CustomEvent('ti:open-stack-picker'));
  }

  function applyPreset(stackIds: string[]) {
    applyGlobalStackState(router, stackIds, stackIds.length > 0);
  }

  function removeSingleTag(idToRemove: string) {
    const next = savedIds.filter((id) => id !== idToRemove);
    applyGlobalStackState(router, next, next.length > 0 && filterEnabled);
  }

  function toggleFilterMode() {
    const nextEnabled = !filterEnabled;
    writeCookie(STACK_MODE_COOKIE, nextEnabled ? 'active' : 'global');
    stripStackParamBeforeRefresh();
    router.refresh();
  }

  function resetAllStacks() {
    applyGlobalStackState(router, [], false);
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
      // ignore clipboard errors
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
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-3 overflow-x-auto px-4 py-1.5 whitespace-nowrap sm:px-6">
        {savedIds.length === 0 ? (
          <>
            <div className="flex items-center gap-1.5">
              <span
                className="mr-1 text-[11.5px] font-medium"
                style={{ color: 'var(--ink-muted)' }}
              >
                Global Stack:
              </span>
              <button
                type="button"
                onClick={() => applyPreset([])}
                className="ui-pill ui-pill-active !py-0.5 !text-[11.5px]"
              >
                All Stacks
              </button>
              {STACK_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  title={`${preset.label}: ${preset.description}`}
                  onClick={() => applyPreset(preset.stackIds)}
                  className="ui-pill !py-0.5 !text-[11.5px]"
                >
                  {COMPACT_PRESET_LABELS[preset.id] ?? preset.label}
                </button>
              ))}
              <button
                type="button"
                onClick={openModal}
                className="ui-pill !py-0.5 !text-[11.5px]"
                style={{ borderStyle: 'dashed' }}
              >
                <Plus className="h-3 w-3" />
                <span>Customize (42)</span>
              </button>
            </div>

            <span
              className="hidden font-mono-code text-[11px] lg:inline"
              style={{ color: 'var(--ink-faint)' }}
            >
              Applies across all tabs &amp; ⌘K search
            </span>
          </>
        ) : (
          <>
            <div className="flex items-center gap-1.5">
              <span
                className="inline-flex items-center gap-1.5 font-medium"
                style={{ color: filterEnabled ? 'var(--ink-primary)' : 'var(--ink-muted)' }}
              >
                <span
                  className="h-1.5 w-1.5 rounded-full"
                  style={{
                    background: filterEnabled ? 'var(--accent-blue)' : 'var(--ink-faint)',
                  }}
                />
                {filterEnabled
                  ? `Global Stack (${savedIds.length}):`
                  : `Global Stack (Paused — All Stacks):`}
              </span>

              {savedIds.slice(0, 7).map((id) => (
                <span
                  key={id}
                  style={
                    filterEnabled
                      ? {
                          background: 'var(--accent-blue-bg)',
                          borderColor: 'var(--accent-blue-border)',
                          color: 'var(--accent-blue)',
                        }
                      : {
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-hairline)',
                          color: 'var(--ink-muted)',
                        }
                  }
                  className="inline-flex items-center gap-1 rounded-[4px] border px-1.5 py-0.5 text-[11px] font-medium"
                >
                  <span>{TECH_STACK_BY_ID.get(id)?.label ?? id}</span>
                  <button
                    type="button"
                    title={`Remove ${TECH_STACK_BY_ID.get(id)?.label ?? id}`}
                    onClick={() => removeSingleTag(id)}
                    className="cursor-pointer opacity-70 hover:opacity-100"
                  >
                    <X className="h-2.5 w-2.5" />
                  </button>
                </span>
              ))}

              {savedIds.length > 7 && (
                <button
                  type="button"
                  onClick={openModal}
                  className="cursor-pointer font-mono-code text-[11px] hover:underline"
                  style={{ color: 'var(--ink-muted)' }}
                >
                  +{savedIds.length - 7} more
                </button>
              )}

              <button
                type="button"
                onClick={openModal}
                className="ml-0.5 cursor-pointer rounded-[4px] px-1.5 py-0.5 text-[11px] font-medium hover:underline"
                style={{ color: 'var(--ink-secondary)' }}
              >
                + Edit
              </button>
            </div>

            <div
              className="flex shrink-0 items-center gap-3 font-medium"
              style={{ color: 'var(--ink-secondary)' }}
            >
              {notice && (
                <span
                  className="font-mono-code text-[11px]"
                  style={{ color: 'var(--ok-ink)' }}
                >
                  {notice}
                </span>
              )}
              <button
                type="button"
                onClick={toggleFilterMode}
                className="cursor-pointer hover:underline"
                style={{ color: filterEnabled ? 'var(--ink-secondary)' : 'var(--accent-blue)' }}
              >
                {filterEnabled ? 'Pause (All Stacks)' : `Resume (${savedIds.length})`}
              </button>
              <button
                type="button"
                onClick={resetAllStacks}
                className="cursor-pointer hover:underline"
              >
                Reset
              </button>
              <button
                type="button"
                onClick={() => copyLink('share')}
                className="cursor-pointer hover:underline"
              >
                Share URL
              </button>
              <button
                type="button"
                onClick={() => copyLink('rss')}
                className="cursor-pointer hover:underline"
              >
                Stack RSS
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
