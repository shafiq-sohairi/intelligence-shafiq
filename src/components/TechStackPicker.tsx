'use client';

import React, { useEffect, useMemo, useState, useTransition } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import {
  Check,
  ChevronDown,
  ChevronUp,
  Layers,
  Plus,
  RotateCcw,
  Rss,
  Search,
  Share2,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import {
  getStackItemLabel,
  isCustomKeywordStackId,
  sanitizeCustomKeyword,
  STACK_CATEGORIES,
  STACK_COOKIE_NAME,
  STACK_PRESETS,
  TECH_STACK_CATALOG,
} from '@/lib/tech-stacks';
import type { FeedStreamId, SignalPriorityMode } from '@/lib/stack-server';

const STACK_MODE_COOKIE = 'ti_stack_mode';
const STACK_STREAMS_COOKIE = 'ti_streams';
const STACK_SIGNAL_COOKIE = 'ti_signal';

const COMPACT_PRESET_LABELS: Record<string, string> = {
  'modern-web': 'Modern Web',
  'cloud-k8s': 'Cloud & Linux',
  'python-ai': 'Python & Data',
  'perimeter-soc': 'Perimeter & SOC',
  'mac-selfhosted': 'macOS & Homelab',
};

export interface ScopedStreamCounts {
  totalCves: number;
  criticalCves: number;
  kevCount: number;
  highEpssCount: number;
  advisoriesCount: number;
  exploitsCount: number;
  iocsCount: number;
  briefingsCount: number;
}

const STREAM_DEFS: Array<{
  id: FeedStreamId;
  label: string;
  countKey: keyof ScopedStreamCounts;
  href: string;
}> = [
  { id: 'cves', label: 'CVEs', countKey: 'totalCves', href: '/cves' },
  { id: 'advisories', label: 'Advisories', countKey: 'advisoriesCount', href: '/advisories' },
  { id: 'pocs', label: 'Public PoCs', countKey: 'exploitsCount', href: '/exploits' },
  { id: 'iocs', label: 'IOCs', countKey: 'iocsCount', href: '/iocs' },
  { id: 'briefings', label: 'Bulletins', countKey: 'briefingsCount', href: '/briefings' },
];

const SIGNAL_MODES: Array<{ id: SignalPriorityMode; label: string }> = [
  { id: 'all', label: 'All Signals' },
  { id: 'kev', label: 'CISA KEV' },
  { id: 'poc', label: 'Has PoC' },
  { id: 'critical_high', label: 'Critical & High' },
  { id: 'epss', label: 'EPSS ≥ 30%' },
];

function writeCookie(name: string, value: string, days = 365) {
  const maxAge = days * 24 * 60 * 60;
  document.cookie = `${name}=${encodeURIComponent(value)}; path=/; max-age=${maxAge}; SameSite=Lax`;
}

function stripCurationUrlParamsBeforeRefresh() {
  if (typeof window === 'undefined') return;
  const url = new URL(window.location.href);
  let changed = false;
  for (const key of ['stack', 'streams', 'signal']) {
    if (url.searchParams.has(key)) {
      url.searchParams.delete(key);
      changed = true;
    }
  }
  if (changed) {
    window.history.replaceState(null, '', `${url.pathname}${url.search}${url.hash}`);
  }
}

export interface TechStackPickerProps {
  initialSavedIds: string[];
  initialFilterEnabled: boolean;
  stackCounts: Record<string, number>;
}

/**
 * Top-right Navbar button that toggles/focuses the inline Stack Command Center Deck on ANY route.
 */
export function TechStackManager({
  initialSavedIds,
  initialFilterEnabled,
}: TechStackPickerProps) {
  const activeCount = initialSavedIds.length;

  function toggleDeck() {
    window.dispatchEvent(new CustomEvent('ti:toggle-command-deck'));
  }

  return (
    <button
      type="button"
      onClick={toggleDeck}
      className={initialFilterEnabled && activeCount > 0 ? 'ui-btn ui-btn-solid' : 'ui-btn'}
    >
      <SlidersHorizontal className="h-3.5 w-3.5" />
      <span>
        {activeCount > 0
          ? `Curate Stack (${activeCount})${initialFilterEnabled ? '' : ' · Paused'}`
          : 'Curate Stack'}
      </span>
    </button>
  );
}

export interface StackCommandCenterProps {
  savedIds: string[];
  filterEnabled: boolean;
  enabledStreams: FeedStreamId[];
  signalMode: SignalPriorityMode;
  stackCounts: Record<string, number>;
  scopedCounts: ScopedStreamCounts;
}

/**
 * Persistent Global Stack Command Center rendered under <header> across all pages.
 * - On Overview (`/`), opens expanded by default as an interactive curation command center
 *   where users compose technologies, custom watch keywords, feed streams (CVEs, Advisories,
 *   PoCs, IOCs, Bulletins), and signal priorities in real time.
 * - On dedicated sub-tabs (`/cves`, `/advisories`, etc.), renders as a compact global command bar
 *   that expands inline into the full Command Center Deck with 1 click on `Curate Stack`.
 */
export function StackContextBanner({
  savedIds,
  filterEnabled,
  enabledStreams,
  signalMode,
  stackCounts,
  scopedCounts,
}: StackCommandCenterProps) {
  const router = useRouter();
  const pathname = usePathname();
  const isOverview = pathname === '/';

  const [isPending, startTransition] = useTransition();
  const [deckOpen, setDeckOpen] = useState<boolean>(isOverview);
  const [catalogExpanded, setCatalogExpanded] = useState<boolean>(false);
  const [query, setQuery] = useState<string>('');
  const [notice, setNotice] = useState<string | null>(null);

  // Optimistic local state so every click responds in 0ms while SSR refreshes
  const [optIds, setOptIds] = useState<string[]>(savedIds);
  const [optFilterEnabled, setOptFilterEnabled] = useState<boolean>(filterEnabled);
  const [optStreams, setOptStreams] = useState<FeedStreamId[]>(enabledStreams);
  const [optSignal, setOptSignal] = useState<SignalPriorityMode>(signalMode);

  useEffect(() => {
    setOptIds(savedIds);
  }, [savedIds]);

  useEffect(() => {
    setOptFilterEnabled(filterEnabled);
  }, [filterEnabled]);

  useEffect(() => {
    setOptStreams(enabledStreams);
  }, [enabledStreams]);

  useEffect(() => {
    setOptSignal(signalMode);
  }, [signalMode]);

  useEffect(() => {
    if (pathname === '/') {
      setDeckOpen(true);
    } else {
      setDeckOpen(false);
    }
  }, [pathname]);

  useEffect(() => {
    const onToggle = () => setDeckOpen((prev) => !prev);
    const onOpen = () => setDeckOpen(true);
    window.addEventListener('ti:toggle-command-deck', onToggle);
    window.addEventListener('ti:open-stack-picker', onOpen);
    return () => {
      window.removeEventListener('ti:toggle-command-deck', onToggle);
      window.removeEventListener('ti:open-stack-picker', onOpen);
    };
  }, []);

  const optSet = useMemo(() => new Set(optIds), [optIds]);
  const streamSet = useMemo(() => new Set(optStreams), [optStreams]);

  function commitStack(nextIds: string[], nextEnabled: boolean) {
    setOptIds(nextIds);
    setOptFilterEnabled(nextEnabled && nextIds.length > 0);
    const serialized = nextIds.join(',');
    writeCookie(STACK_COOKIE_NAME, serialized);
    writeCookie(STACK_MODE_COOKIE, nextEnabled && nextIds.length > 0 ? 'active' : 'global');
    try {
      localStorage.setItem(STACK_COOKIE_NAME, serialized);
    } catch {
      // ignore
    }
    stripCurationUrlParamsBeforeRefresh();
    startTransition(() => {
      router.refresh();
    });
  }

  function commitStreams(nextStreams: FeedStreamId[]) {
    const safeStreams: FeedStreamId[] =
      nextStreams.length > 0
        ? nextStreams
        : ['cves', 'advisories', 'pocs', 'iocs', 'briefings'];
    setOptStreams(safeStreams);
    writeCookie(STACK_STREAMS_COOKIE, safeStreams.join(','));
    stripCurationUrlParamsBeforeRefresh();
    startTransition(() => {
      router.refresh();
    });
  }

  function commitSignal(nextSignal: SignalPriorityMode) {
    setOptSignal(nextSignal);
    writeCookie(STACK_SIGNAL_COOKIE, nextSignal);
    stripCurationUrlParamsBeforeRefresh();
    startTransition(() => {
      router.refresh();
    });
  }

  function toggleTech(id: string) {
    const next = optSet.has(id) ? optIds.filter((x) => x !== id) : [...optIds, id];
    commitStack(next, next.length > 0);
  }

  function soloTech(id: string) {
    commitStack([id], true);
  }

  function togglePresetBlueprint(presetStackIds: string[]) {
    const allPresent = presetStackIds.every((id) => optSet.has(id));
    if (allPresent && optFilterEnabled) {
      const remaining = optIds.filter((id) => !presetStackIds.includes(id));
      commitStack(remaining, remaining.length > 0);
    } else {
      const base = optFilterEnabled ? optIds : [];
      const merged = Array.from(new Set([...base, ...presetStackIds]));
      commitStack(merged, true);
    }
  }

  function addCustomKeyword(rawTerm: string) {
    const cleaned = sanitizeCustomKeyword(rawTerm);
    if (cleaned.length < 2) return;
    const exactBuiltin = TECH_STACK_CATALOG.find(
      (t) => t.id === cleaned || t.label.toLowerCase() === cleaned
    );
    const token = exactBuiltin ? exactBuiltin.id : `kw:${cleaned}`;
    const next = optSet.has(token) ? optIds : [...optIds, token];
    commitStack(next, true);
    setQuery('');
  }

  function toggleStream(streamId: FeedStreamId) {
    if (streamSet.has(streamId)) {
      if (optStreams.length === 1) return; // keep at least 1 stream active
      commitStreams(optStreams.filter((s) => s !== streamId));
    } else {
      commitStreams([...optStreams, streamId]);
    }
  }

  function togglePause() {
    if (optIds.length === 0) return;
    commitStack(optIds, !optFilterEnabled);
  }

  function resetAll() {
    setOptIds([]);
    setOptFilterEnabled(false);
    setOptStreams(['cves', 'advisories', 'pocs', 'iocs', 'briefings']);
    setOptSignal('all');
    writeCookie(STACK_COOKIE_NAME, '');
    writeCookie(STACK_MODE_COOKIE, 'global');
    writeCookie(STACK_STREAMS_COOKIE, 'cves,advisories,pocs,iocs,briefings');
    writeCookie(STACK_SIGNAL_COOKIE, 'all');
    stripCurationUrlParamsBeforeRefresh();
    startTransition(() => {
      router.refresh();
    });
  }

  async function copyLink(kind: 'share' | 'rss') {
    const origin = window.location.origin;
    const params = new URLSearchParams();
    if (optFilterEnabled && optIds.length > 0) {
      params.set('stack', optIds.join(','));
    }
    if (kind === 'share') {
      if (optStreams.length < 5) params.set('streams', optStreams.join(','));
      if (optSignal !== 'all') params.set('signal', optSignal);
      const qs = params.toString();
      const url = `${origin}${pathname}${qs ? `?${qs}` : ''}`;
      try {
        await navigator.clipboard.writeText(url);
        setNotice('Copied workspace URL');
        setTimeout(() => setNotice(null), 1800);
      } catch {
        // ignore
      }
    } else {
      const qs = optIds.length > 0 ? `?stack=${encodeURIComponent(optIds.join(','))}` : '';
      try {
        await navigator.clipboard.writeText(`${origin}/feed/critical.xml${qs}`);
        setNotice('Copied stack RSS');
        setTimeout(() => setNotice(null), 1800);
      } catch {
        // ignore
      }
    }
  }

  const trimmedQuery = query.trim().toLowerCase();
  const matchingCatalogItems = useMemo(() => {
    if (!trimmedQuery) return [];
    return TECH_STACK_CATALOG.filter(
      (item) =>
        item.label.toLowerCase().includes(trimmedQuery) ||
        item.id.toLowerCase().includes(trimmedQuery) ||
        item.shortDesc.toLowerCase().includes(trimmedQuery)
    ).slice(0, 10);
  }, [trimmedQuery]);

  const cleanedCustomCandidate = sanitizeCustomKeyword(query);
  const canAddCustomKeyword =
    cleanedCustomCandidate.length >= 2 &&
    !TECH_STACK_CATALOG.some(
      (t) =>
        t.id === cleanedCustomCandidate ||
        t.label.toLowerCase() === cleanedCustomCandidate
    );

  return (
    <div
      className="border-t"
      style={{
        borderColor: 'var(--border-hairline)',
        background: 'var(--bg-subtle)',
      }}
    >
      {/* Compact Global Command Bar (always visible across every route) */}
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-3 overflow-x-auto px-4 py-1.5 text-xs whitespace-nowrap sm:px-6">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setDeckOpen((v) => !v)}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-[4px] border px-2 py-0.5 font-medium transition hover:border-[var(--border-strong)]"
            style={{
              background: 'var(--btn-bg)',
              borderColor: 'var(--btn-border)',
              color: 'var(--ink-primary)',
            }}
          >
            <Layers className="h-3 w-3" style={{ color: 'var(--accent-blue)' }} />
            <span>Stack Command Center</span>
            {deckOpen ? (
              <ChevronUp className="h-3 w-3 opacity-70" />
            ) : (
              <ChevronDown className="h-3 w-3 opacity-70" />
            )}
          </button>

          {isPending && (
            <span
              className="font-mono-code text-[11px]"
              style={{ color: 'var(--accent-blue)' }}
            >
              Syncing…
            </span>
          )}

          {optIds.length === 0 ? (
            <span style={{ color: 'var(--ink-muted)' }}>
              Viewing all feeds · Click blueprints or add your technologies to curate CVEs, Advisories, PoCs, IOCs &amp; Bulletins
            </span>
          ) : (
            <div className="flex items-center gap-1.5">
              <span
                className="font-mono-code text-[11px]"
                style={{
                  color: optFilterEnabled ? 'var(--accent-blue)' : 'var(--ink-muted)',
                }}
              >
                {optFilterEnabled ? `● Active (${optIds.length}):` : `○ Paused (${optIds.length}):`}
              </span>
              {optIds.slice(0, 6).map((id) => (
                <span
                  key={id}
                  style={
                    optFilterEnabled
                      ? {
                          background: 'var(--btn-primary-bg)',
                          borderColor: 'var(--btn-primary-border)',
                          color: 'var(--btn-primary-ink)',
                        }
                      : {
                          background: 'var(--btn-bg)',
                          borderColor: 'var(--btn-border)',
                          color: 'var(--ink-muted)',
                        }
                  }
                  className="inline-flex items-center gap-1 rounded-[4px] border px-1.5 py-0.5 text-[11px] font-medium"
                >
                  <button
                    type="button"
                    title="Click to focus only this item"
                    onClick={() => soloTech(id)}
                    className="cursor-pointer hover:underline"
                  >
                    {getStackItemLabel(id)}
                  </button>
                  <button
                    type="button"
                    title={`Remove ${getStackItemLabel(id)}`}
                    onClick={() => toggleTech(id)}
                    className="cursor-pointer opacity-75 hover:opacity-100"
                  >
                    <X className="h-2.5 w-2.5" />
                  </button>
                </span>
              ))}
              {optIds.length > 6 && (
                <button
                  type="button"
                  onClick={() => setDeckOpen(true)}
                  className="cursor-pointer font-mono-code text-[11px] hover:underline"
                  style={{ color: 'var(--ink-muted)' }}
                >
                  +{optIds.length - 6} more
                </button>
              )}
            </div>
          )}
        </div>

        <div
          className="flex shrink-0 items-center gap-3 font-medium"
          style={{ color: 'var(--ink-secondary)' }}
        >
          {notice && (
            <span className="font-mono-code text-[11px]" style={{ color: 'var(--ok-ink)' }}>
              {notice}
            </span>
          )}
          {optIds.length > 0 && (
            <>
              <button
                type="button"
                onClick={togglePause}
                className="cursor-pointer hover:underline"
                style={{ color: optFilterEnabled ? 'var(--ink-secondary)' : 'var(--accent-blue)' }}
              >
                {optFilterEnabled ? 'Pause' : 'Resume'}
              </button>
              <button
                type="button"
                onClick={resetAll}
                className="inline-flex cursor-pointer items-center gap-1 hover:underline"
              >
                <RotateCcw className="h-3 w-3" />
                <span>Reset</span>
              </button>
            </>
          )}
          <button
            type="button"
            onClick={() => copyLink('share')}
            className="inline-flex cursor-pointer items-center gap-1 hover:underline"
          >
            <Share2 className="h-3 w-3" />
            <span>Share</span>
          </button>
          <button
            type="button"
            onClick={() => copyLink('rss')}
            className="inline-flex cursor-pointer items-center gap-1 hover:underline"
          >
            <Rss className="h-3 w-3" />
            <span>RSS</span>
          </button>
        </div>
      </div>

      {/* Expanded Inline Stack Curation Command Deck */}
      {deckOpen && (
        <div
          className="border-t"
          style={{
            borderColor: 'var(--border-hairline)',
            background: 'var(--bg-surface)',
          }}
        >
          <div className="mx-auto max-w-7xl space-y-3.5 px-4 py-4 sm:px-6">
            {/* Row 1: Blueprints + Inline Search / Custom Watch Input */}
            <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
              <div className="flex flex-wrap items-center gap-1.5">
                <span
                  className="mr-1 font-mono-code text-[11px] font-semibold uppercase tracking-wider"
                  style={{ color: 'var(--ink-muted)' }}
                >
                  Blueprints
                </span>
                <button
                  type="button"
                  onClick={() => commitStack([], false)}
                  className={
                    !optFilterEnabled || optIds.length === 0
                      ? 'ui-pill ui-pill-active !py-1 !text-xs'
                      : 'ui-pill !py-1 !text-xs'
                  }
                >
                  All Intelligence
                </button>

                {STACK_PRESETS.map((preset) => {
                  const isAllActive =
                    optFilterEnabled && preset.stackIds.every((id) => optSet.has(id));
                  const partialCount = optFilterEnabled
                    ? preset.stackIds.filter((id) => optSet.has(id)).length
                    : 0;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      title={`Toggle ${preset.label} (${preset.description}) — click multiple blueprints to combine`}
                      onClick={() => togglePresetBlueprint(preset.stackIds)}
                      className={
                        isAllActive
                          ? 'ui-pill ui-pill-active !py-1 !text-xs'
                          : 'ui-pill !py-1 !text-xs'
                      }
                    >
                      {isAllActive ? (
                        <Check className="h-3 w-3" />
                      ) : (
                        <Plus className="h-3 w-3 opacity-65" />
                      )}
                      <span>{COMPACT_PRESET_LABELS[preset.id] ?? preset.label}</span>
                      {!isAllActive && partialCount > 0 && (
                        <span
                          className="font-mono-code text-[10.5px]"
                          style={{ color: 'var(--accent-blue)' }}
                        >
                          +{partialCount}
                        </span>
                      )}
                    </button>
                  );
                })}

                <button
                  type="button"
                  onClick={() => setCatalogExpanded((v) => !v)}
                  className={
                    catalogExpanded
                      ? 'ui-pill ui-pill-active !py-1 !text-xs'
                      : 'ui-pill !py-1 !text-xs'
                  }
                >
                  <span>All 42 Technologies</span>
                  {catalogExpanded ? (
                    <ChevronUp className="h-3 w-3" />
                  ) : (
                    <ChevronDown className="h-3 w-3" />
                  )}
                </button>
              </div>

              {/* Instant Stack & Custom Vendor/Keyword Search Input */}
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (matchingCatalogItems.length === 1 && !canAddCustomKeyword) {
                    toggleTech(matchingCatalogItems[0].id);
                    setQuery('');
                  } else if (query.trim().length >= 2) {
                    addCustomKeyword(query);
                  }
                }}
                className="relative w-full lg:w-96"
              >
                <Search
                  className="pointer-events-none absolute top-1/2 left-3 h-3.5 w-3.5 -translate-y-1/2"
                  style={{ color: 'var(--ink-faint)' }}
                />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Add technology or custom vendor/keyword (e.g. SonicWall, F5)…"
                  className="ui-input w-full !h-8 !pl-8 !pr-3 !text-[12.75px]"
                />
              </form>
            </div>

            {/* Instant Search Results & Custom Keyword Watch Row */}
            {trimmedQuery.length > 0 && (
              <div
                className="flex flex-wrap items-center gap-1.5 rounded-[5px] border px-3 py-2 text-xs"
                style={{
                  borderColor: 'var(--border-control)',
                  background: 'var(--bg-control)',
                }}
              >
                <span className="mr-1 text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                  Matches:
                </span>
                {matchingCatalogItems.map((tech) => {
                  const active = optFilterEnabled && optSet.has(tech.id);
                  const count = stackCounts[tech.id] ?? 0;
                  return (
                    <button
                      key={tech.id}
                      type="button"
                      onClick={() => {
                        toggleTech(tech.id);
                        setQuery('');
                      }}
                      className={
                        active
                          ? 'ui-pill ui-pill-active !py-0.5 !text-xs'
                          : 'ui-pill !py-0.5 !text-xs'
                      }
                    >
                      {active ? <Check className="h-3 w-3" /> : <Plus className="h-3 w-3" />}
                      <span>{tech.label}</span>
                      <span className="font-mono-code text-[10.5px] opacity-75">
                        {count}
                      </span>
                    </button>
                  );
                })}
                {canAddCustomKeyword && (
                  <button
                    type="button"
                    onClick={() => addCustomKeyword(query)}
                    className="ui-btn ui-btn-solid !h-7 !px-2.5 !text-xs"
                  >
                    <Plus className="h-3 w-3" />
                    <span>Watch custom keyword &ldquo;{cleanedCustomCandidate}&rdquo;</span>
                  </button>
                )}
              </div>
            )}

            {/* Expandable 5-Category Catalog Grid (inline, no modal disconnect) */}
            {catalogExpanded && (
              <div
                className="grid grid-cols-1 gap-3 rounded-[6px] border p-3.5 sm:grid-cols-2 lg:grid-cols-5"
                style={{
                  borderColor: 'var(--border-control)',
                  background: 'var(--bg-control)',
                }}
              >
                {STACK_CATEGORIES.map((category) => {
                  const items = TECH_STACK_CATALOG.filter((t) => t.category === category);
                  return (
                    <div key={category} className="space-y-1.5">
                      <div
                        className="font-mono-code text-[10.5px] font-semibold uppercase tracking-wider"
                        style={{ color: 'var(--ink-muted)' }}
                      >
                        {category}
                      </div>
                      <div className="flex flex-wrap gap-1">
                        {items.map((tech) => {
                          const checked = optFilterEnabled && optSet.has(tech.id);
                          const cnt = stackCounts[tech.id] ?? 0;
                          return (
                            <button
                              key={tech.id}
                              type="button"
                              title={tech.shortDesc}
                              onClick={() => toggleTech(tech.id)}
                              className={
                                checked
                                  ? 'ui-pill ui-pill-active !px-2 !py-0.5 !text-[11.5px]'
                                  : 'ui-pill !px-2 !py-0.5 !text-[11.5px]'
                              }
                            >
                              <span>{tech.label}</span>
                              {cnt > 0 && (
                                <span className="font-mono-code text-[10px] opacity-70">
                                  {cnt}
                                </span>
                              )}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {/* Active Curated Stack Tray (shows per-item counts & custom keywords) */}
            {optIds.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                <span
                  className="mr-1 font-mono-code text-[11px] font-semibold uppercase tracking-wider"
                  style={{ color: 'var(--ink-muted)' }}
                >
                  Your Stack ({optIds.length})
                </span>
                {optIds.map((id) => {
                  const isKw = isCustomKeywordStackId(id);
                  const count = !isKw ? stackCounts[id] : undefined;
                  return (
                    <span
                      key={id}
                      style={
                        optFilterEnabled
                          ? {
                              background: 'var(--btn-primary-bg)',
                              borderColor: 'var(--btn-primary-border)',
                              color: 'var(--btn-primary-ink)',
                            }
                          : {
                              background: 'var(--btn-bg)',
                              borderColor: 'var(--btn-border)',
                              color: 'var(--ink-muted)',
                            }
                      }
                      className="inline-flex items-center gap-1.5 rounded-[4px] border px-2 py-0.5 text-xs font-medium"
                    >
                      <button
                        type="button"
                        title="Click to focus only this item"
                        onClick={() => soloTech(id)}
                        className="cursor-pointer hover:underline"
                      >
                        {getStackItemLabel(id)}
                      </button>
                      {typeof count === 'number' && (
                        <span className="font-mono-code text-[10.5px] opacity-75">
                          {count}
                        </span>
                      )}
                      <button
                        type="button"
                        title={`Remove ${getStackItemLabel(id)}`}
                        onClick={() => toggleTech(id)}
                        className="cursor-pointer opacity-75 hover:opacity-100"
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </span>
                  );
                })}
              </div>
            )}

            {/* Row 2: Curate Feed Streams (CVEs, Advisories, PoCs, IOCs, Bulletins) & Signal Priority */}
            <div
              className="flex flex-col gap-2.5 border-t pt-3 lg:flex-row lg:items-center lg:justify-between"
              style={{ borderColor: 'var(--border-hairline)' }}
            >
              <div className="flex flex-wrap items-center gap-1.5">
                <span
                  className="mr-1 font-mono-code text-[11px] font-semibold uppercase tracking-wider"
                  style={{ color: 'var(--ink-muted)' }}
                >
                  Feed Streams
                </span>
                {STREAM_DEFS.map((stream) => {
                  const enabled = streamSet.has(stream.id);
                  const cnt = scopedCounts[stream.countKey];
                  return (
                    <button
                      key={stream.id}
                      type="button"
                      onClick={() => {
                        if (isOverview) {
                          toggleStream(stream.id);
                        } else {
                          router.push(stream.href);
                        }
                      }}
                      title={
                        isOverview
                          ? `Toggle ${stream.label} stream in your Command Center`
                          : `Open curated ${stream.label}`
                      }
                      className={
                        (isOverview ? enabled : pathname.startsWith(stream.href))
                          ? 'ui-pill ui-pill-active !py-0.5 !text-xs'
                          : 'ui-pill !py-0.5 !text-xs opacity-75'
                      }
                    >
                      {isOverview && (
                        <span className="font-mono-code text-[11px]">
                          {enabled ? '✓' : '+'}
                        </span>
                      )}
                      <span>{stream.label}</span>
                      <span className="font-mono-code text-[11px] font-semibold">
                        {cnt.toLocaleString()}
                      </span>
                    </button>
                  );
                })}
              </div>

              {isOverview && (
                <div className="flex flex-wrap items-center gap-1.5">
                  <span
                    className="mr-1 font-mono-code text-[11px] font-semibold uppercase tracking-wider"
                    style={{ color: 'var(--ink-muted)' }}
                  >
                    Signal Focus
                  </span>
                  <div
                    className="inline-flex flex-wrap items-center gap-0.5 rounded-[5px] border p-0.5"
                    style={{
                      borderColor: 'var(--btn-border)',
                      background: 'var(--bg-control)',
                    }}
                  >
                    {SIGNAL_MODES.map((m) => {
                      const active = optSignal === m.id;
                      return (
                        <button
                          key={m.id}
                          type="button"
                          onClick={() => commitSignal(m.id)}
                          style={
                            active
                              ? {
                                  background: 'var(--seg-active-bg)',
                                  borderColor: 'var(--seg-active-border)',
                                  color: 'var(--seg-active-ink)',
                                }
                              : {
                                  borderColor: 'transparent',
                                  color: 'var(--ink-muted)',
                                }
                          }
                          className="cursor-pointer rounded-[4px] border px-2 py-0.5 text-[11.5px] font-medium transition hover:text-[var(--ink-primary)]"
                        >
                          {m.label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
