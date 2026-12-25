'use client';

import React, { useEffect, useMemo, useState, useTransition } from 'react';
import { createPortal } from 'react-dom';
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

interface OptimisticStackDetail {
  ids: string[];
  filterEnabled: boolean;
  streams?: FeedStreamId[];
  signal?: SignalPriorityMode;
}

function broadcastOptimisticState(detail: OptimisticStackDetail) {
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('ti:optimistic-stack', { detail }));
  }
}

export interface TechStackPickerProps {
  initialSavedIds: string[];
  initialFilterEnabled: boolean;
  stackCounts: Record<string, number>;
}

/**
 * Top-right Navbar button (compact "Stack" on <640px mobile, "Curate Stack" on >=640px).
 */
export function TechStackManager({
  initialSavedIds,
  initialFilterEnabled,
}: TechStackPickerProps) {
  const [ids, setIds] = useState<string[]>(initialSavedIds);
  const [enabled, setEnabled] = useState<boolean>(initialFilterEnabled);

  useEffect(() => {
    setIds(initialSavedIds);
  }, [initialSavedIds]);

  useEffect(() => {
    setEnabled(initialFilterEnabled);
  }, [initialFilterEnabled]);

  useEffect(() => {
    const onOpt = (e: Event) => {
      const detail = (e as CustomEvent<OptimisticStackDetail>).detail;
      if (detail) {
        setIds(detail.ids);
        setEnabled(detail.filterEnabled);
      }
    };
    window.addEventListener('ti:optimistic-stack', onOpt);
    return () => window.removeEventListener('ti:optimistic-stack', onOpt);
  }, []);

  const activeCount = ids.length;

  function toggleDeck() {
    window.dispatchEvent(new CustomEvent('ti:toggle-command-deck'));
  }

  return (
    <button
      type="button"
      onClick={toggleDeck}
      className={enabled && activeCount > 0 ? 'ui-btn ui-btn-solid !px-2.5 sm:!px-[0.72rem]' : 'ui-btn !px-2.5 sm:!px-[0.72rem]'}
    >
      <SlidersHorizontal className="h-3.5 w-3.5 shrink-0" />
      <span className="sm:hidden">
        {activeCount > 0 ? `Stack (${activeCount})` : 'Stack'}
      </span>
      <span className="hidden sm:inline">
        {activeCount > 0
          ? `Curate Stack (${activeCount})${enabled ? '' : ' · Paused'}`
          : 'Curate Stack'}
      </span>
    </button>
  );
}

export interface StackCommandBarAndDeckProps {
  mode: 'sticky-bar' | 'deck';
  savedIds: string[];
  filterEnabled: boolean;
  enabledStreams: FeedStreamId[];
  signalMode: SignalPriorityMode;
  stackCounts: Record<string, number>;
  scopedCounts: ScopedStreamCounts;
}

export function StackCommandBarAndDeck({
  mode,
  savedIds,
  filterEnabled,
  enabledStreams,
  signalMode,
  stackCounts,
  scopedCounts,
}: StackCommandBarAndDeckProps) {
  const router = useRouter();
  const pathname = usePathname();
  const isOverview = pathname === '/';

  const [isPending, startTransition] = useTransition();
  // Desktop deck: null = auto (open on `/` on md+, closed on subpages); boolean = user-toggled
  const [desktopToggled, setDesktopToggled] = useState<boolean | null>(null);
  // Mobile bottom sheet: ALWAYS starts closed (`false`) so mobile viewports are never blocked!
  const [mobileSheetOpen, setMobileSheetOpen] = useState<boolean>(false);
  const [catalogExpanded, setCatalogExpanded] = useState<boolean>(false);
  const [query, setQuery] = useState<string>('');
  const [notice, setNotice] = useState<string | null>(null);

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
    setDesktopToggled(null);
    setMobileSheetOpen(false);
  }, [pathname]);

  useEffect(() => {
    const onOpt = (e: Event) => {
      const detail = (e as CustomEvent<OptimisticStackDetail>).detail;
      if (detail) {
        setOptIds(detail.ids);
        setOptFilterEnabled(detail.filterEnabled);
        if (detail.streams) setOptStreams(detail.streams);
        if (detail.signal) setOptSignal(detail.signal);
      }
    };
    window.addEventListener('ti:optimistic-stack', onOpt);
    return () => window.removeEventListener('ti:optimistic-stack', onOpt);
  }, []);

  useEffect(() => {
    if (mode !== 'deck') return;

    const handleToggle = () => {
      if (typeof window !== 'undefined' && window.innerWidth < 768) {
        setMobileSheetOpen((prev) => !prev);
      } else {
        setDesktopToggled((prev) => {
          const currentlyOpen = prev === null ? isOverview : prev;
          const next = !currentlyOpen;
          if (next && typeof window !== 'undefined' && window.scrollY > 180) {
            window.scrollTo({ top: 0, behavior: 'smooth' });
          }
          return next;
        });
      }
    };

    const handleOpen = () => {
      if (typeof window !== 'undefined' && window.innerWidth < 768) {
        setMobileSheetOpen(true);
      } else {
        setDesktopToggled(true);
        if (typeof window !== 'undefined' && window.scrollY > 180) {
          window.scrollTo({ top: 0, behavior: 'smooth' });
        }
      }
    };

    window.addEventListener('ti:toggle-command-deck', handleToggle);
    window.addEventListener('ti:open-stack-picker', handleOpen);
    return () => {
      window.removeEventListener('ti:toggle-command-deck', handleToggle);
      window.removeEventListener('ti:open-stack-picker', handleOpen);
    };
  }, [mode, isOverview]);

  const optSet = useMemo(() => new Set(optIds), [optIds]);
  const streamSet = useMemo(() => new Set(optStreams), [optStreams]);

  function commitStack(nextIds: string[], nextEnabled: boolean) {
    const active = nextEnabled && nextIds.length > 0;
    setOptIds(nextIds);
    setOptFilterEnabled(active);
    broadcastOptimisticState({ ids: nextIds, filterEnabled: active });

    const serialized = nextIds.join(',');
    writeCookie(STACK_COOKIE_NAME, serialized);
    writeCookie(STACK_MODE_COOKIE, active ? 'active' : 'global');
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
    broadcastOptimisticState({
      ids: optIds,
      filterEnabled: optFilterEnabled,
      streams: safeStreams,
    });
    writeCookie(STACK_STREAMS_COOKIE, safeStreams.join(','));
    stripCurationUrlParamsBeforeRefresh();
    startTransition(() => {
      router.refresh();
    });
  }

  function commitSignal(nextSignal: SignalPriorityMode) {
    setOptSignal(nextSignal);
    broadcastOptimisticState({
      ids: optIds,
      filterEnabled: optFilterEnabled,
      signal: nextSignal,
    });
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
      if (optStreams.length === 1) return;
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
    const allStreams: FeedStreamId[] = ['cves', 'advisories', 'pocs', 'iocs', 'briefings'];
    setOptIds([]);
    setOptFilterEnabled(false);
    setOptStreams(allStreams);
    setOptSignal('all');
    broadcastOptimisticState({
      ids: [],
      filterEnabled: false,
      streams: allStreams,
      signal: 'all',
    });
    writeCookie(STACK_COOKIE_NAME, '');
    writeCookie(STACK_MODE_COOKIE, 'global');
    writeCookie(STACK_STREAMS_COOKIE, allStreams.join(','));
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
        setNotice('Copied URL');
        setTimeout(() => setNotice(null), 1800);
      } catch {
        // ignore
      }
    } else {
      const qs = optIds.length > 0 ? `?stack=${encodeURIComponent(optIds.join(','))}` : '';
      try {
        await navigator.clipboard.writeText(`${origin}/feed/critical.xml${qs}`);
        setNotice('Copied RSS');
        setTimeout(() => setNotice(null), 1800);
      } catch {
        // ignore
      }
    }
  }

  // ---------------------------------------------------------------------------
  // MODE 1: Slim 1-Line Sticky Command Bar (inside <header>, ~34px tall)
  // ---------------------------------------------------------------------------
  if (mode === 'sticky-bar') {
    return (
      <div
        className="border-t"
        style={{
          borderColor: 'var(--border-hairline)',
          background: 'var(--bg-subtle)',
        }}
      >
        <div className="no-scrollbar mx-auto flex max-w-7xl items-center justify-between gap-2.5 overflow-x-auto px-3 py-1.5 text-xs whitespace-nowrap sm:px-6">
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => window.dispatchEvent(new CustomEvent('ti:toggle-command-deck'))}
              className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-[4px] border px-2 py-0.5 font-medium transition hover:border-[var(--border-strong)]"
              style={{
                background: 'var(--btn-bg)',
                borderColor: 'var(--btn-border)',
                color: 'var(--ink-primary)',
              }}
            >
              <Layers className="h-3 w-3 shrink-0" style={{ color: 'var(--accent-blue)' }} />
              <span className="sm:hidden">Curate</span>
              <span className="hidden sm:inline">Stack Command Center</span>
              <ChevronDown className="h-3 w-3 opacity-70" />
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
              <>
                {/* Swipeable 1-tap Blueprints on mobile & subpages when no stack is set */}
                <div className="flex items-center gap-1 md:hidden">
                  {STACK_PRESETS.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => togglePresetBlueprint(preset.stackIds)}
                      className="ui-pill !px-2 !py-0.5 !text-[11px]"
                    >
                      <Plus className="h-2.5 w-2.5 opacity-65" />
                      <span>{COMPACT_PRESET_LABELS[preset.id] ?? preset.label}</span>
                    </button>
                  ))}
                </div>
                <span className="hidden md:inline" style={{ color: 'var(--ink-muted)' }}>
                  Viewing all feeds · Pick blueprints or technologies to curate CVEs, Advisories, PoCs, IOCs &amp; Bulletins
                </span>
              </>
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
                {optIds.slice(0, 5).map((id) => (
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
                {optIds.length > 5 && (
                  <button
                    type="button"
                    onClick={() => window.dispatchEvent(new CustomEvent('ti:open-stack-picker'))}
                    className="cursor-pointer font-mono-code text-[11px] hover:underline"
                    style={{ color: 'var(--ink-muted)' }}
                  >
                    +{optIds.length - 5} more
                  </button>
                )}
              </div>
            )}
          </div>

          <div
            className="flex shrink-0 items-center gap-2.5 font-medium sm:gap-3"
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
              <span className="hidden sm:inline">Share</span>
            </button>
            <button
              type="button"
              onClick={() => copyLink('rss')}
              className="inline-flex cursor-pointer items-center gap-1 hover:underline"
            >
              <Rss className="h-3 w-3" />
              <span className="hidden sm:inline">RSS</span>
            </button>
          </div>
        </div>
      </div>
    );
  }

  // ---------------------------------------------------------------------------
  // MODE 2: Non-Sticky Desktop Inline Deck + Bounded Mobile Bottom Sheet
  // ---------------------------------------------------------------------------
  const trimmedQuery = query.trim().toLowerCase();
  const matchingCatalogItems = trimmedQuery
    ? TECH_STACK_CATALOG.filter(
        (item) =>
          item.label.toLowerCase().includes(trimmedQuery) ||
          item.id.toLowerCase().includes(trimmedQuery) ||
          item.shortDesc.toLowerCase().includes(trimmedQuery)
      ).slice(0, 10)
    : [];

  const cleanedCustomCandidate = sanitizeCustomKeyword(query);
  const canAddCustomKeyword =
    cleanedCustomCandidate.length >= 2 &&
    !TECH_STACK_CATALOG.some(
      (t) =>
        t.id === cleanedCustomCandidate ||
        t.label.toLowerCase() === cleanedCustomCandidate
    );

  const deckControls = (
    <div className="space-y-3.5">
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
                title={`Toggle ${preset.label} (${preset.description})`}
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
            className="ui-input w-full !h-9 sm:!h-8 !pl-8 !pr-3 !text-[13px]"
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
                <span className="font-mono-code text-[10.5px] opacity-75">{count}</span>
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

      {/* Expandable 5-Category Catalog Grid */}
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
                          <span className="font-mono-code text-[10px] opacity-70">{cnt}</span>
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

      {/* Active Curated Stack Tray */}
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
                  <span className="font-mono-code text-[10.5px] opacity-75">{count}</span>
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

      {/* Row 2: Curate Feed Streams & Signal Priority */}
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
                    setMobileSheetOpen(false);
                    router.push(stream.href);
                  }
                }}
                className={
                  (isOverview ? enabled : pathname.startsWith(stream.href))
                    ? 'ui-pill ui-pill-active !py-0.5 !text-xs'
                    : 'ui-pill !py-0.5 !text-xs opacity-75'
                }
              >
                {isOverview && (
                  <span className="font-mono-code text-[11px]">{enabled ? '✓' : '+'}</span>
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
  );

  // Desktop inline visibility: SSR auto-mode uses `hidden md:block` on `/` (0 CLS on mobile!)
  const showDesktopInline =
    desktopToggled === true || (desktopToggled === null && isOverview);

  return (
    <>
      {/* Desktop (>=768px) Non-Sticky Inline Deck — scrolls naturally out of view */}
      {showDesktopInline && (
        <div
          className="hidden border-b md:block"
          style={{
            borderColor: 'var(--border-hairline)',
            background: 'var(--bg-surface)',
          }}
        >
          <div className="mx-auto max-w-7xl px-4 py-4 sm:px-6">{deckControls}</div>
        </div>
      )}

      {/* Mobile (<768px) Bounded Bottom-Sheet Curator — only appears when tapped */}
      {mobileSheetOpen &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Stack Command Center"
            className="fixed inset-0 z-50 flex flex-col justify-end bg-black/55 backdrop-blur-[1px] md:hidden"
            onClick={(e) => {
              if (e.target === e.currentTarget) setMobileSheetOpen(false);
            }}
          >
            <div
              className="flex max-h-[82dvh] w-full flex-col rounded-t-xl border-t"
              style={{
                background: 'var(--bg-surface)',
                borderColor: 'var(--border-strong)',
                boxShadow: 'var(--shadow-float)',
              }}
            >
              <div
                className="flex items-center justify-between border-b px-4 py-3"
                style={{ borderColor: 'var(--border-hairline)' }}
              >
                <div className="flex items-center gap-2">
                  <Layers className="h-4 w-4" style={{ color: 'var(--accent-blue)' }} />
                  <span className="text-sm font-semibold">Stack Command Center</span>
                  {isPending && (
                    <span
                      className="font-mono-code text-[11px]"
                      style={{ color: 'var(--accent-blue)' }}
                    >
                      Syncing…
                    </span>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => setMobileSheetOpen(false)}
                  aria-label="Close Stack Command Center"
                  className="ui-btn !h-7 !w-7 !px-0"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="flex-1 overflow-y-auto px-4 py-3.5">{deckControls}</div>

              <div
                className="flex items-center justify-between gap-2 border-t px-4 py-3"
                style={{
                  borderColor: 'var(--border-hairline)',
                  background: 'var(--bg-subtle)',
                }}
              >
                {optIds.length > 0 ? (
                  <button type="button" onClick={resetAll} className="ui-btn">
                    <RotateCcw className="h-3.5 w-3.5" />
                    <span>Reset</span>
                  </button>
                ) : (
                  <span className="text-xs" style={{ color: 'var(--ink-muted)' }}>
                    Tap blueprints or search above
                  </span>
                )}
                <button
                  type="button"
                  onClick={() => setMobileSheetOpen(false)}
                  className="ui-btn ui-btn-solid px-5"
                >
                  Done {optIds.length > 0 ? `(${optIds.length} active)` : ''}
                </button>
              </div>
            </div>
          </div>,
          document.body
        )}
    </>
  );
}
