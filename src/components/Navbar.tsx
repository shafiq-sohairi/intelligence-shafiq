import React, { Suspense } from 'react';
import Link from 'next/link';
import { OmniboxModal } from './OmniboxModal';
import {
  StackCommandBarAndDeck,
  TechStackManager,
  type ScopedStreamCounts,
} from './TechStackPicker';
import { ThemeToggle } from './ThemeToggle';
import { NavLinks } from './NavLinks';
import { formatRelativeAge } from './Badges';
import type { FeedStreamId, SignalPriorityMode } from '@/lib/stack-server';

export interface NavbarProps {
  wordmarkPrimary: string;
  wordmarkAccent: string;
  savedStackIds: string[];
  filterEnabled: boolean;
  enabledStreams: FeedStreamId[];
  signalMode: SignalPriorityMode;
  stackCounts: Record<string, number>;
  scopedCounts: ScopedStreamCounts;
  lastSyncAt: string | null;
}

export function Navbar({
  wordmarkPrimary,
  wordmarkAccent,
  savedStackIds,
  filterEnabled,
  enabledStreams,
  signalMode,
  stackCounts,
  scopedCounts,
  lastSyncAt,
}: NavbarProps) {
  return (
    <>
      <header className="df-header">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-2 px-3 sm:gap-4 sm:px-6">
          <div className="flex min-w-0 items-center gap-6">
            <Link
              href="/"
              className="flex shrink-0 items-baseline gap-0.5 py-2.5 font-mono-code text-[13.5px] font-semibold tracking-tight whitespace-nowrap sm:py-3 sm:text-[14px]"
            >
              <span style={{ color: 'var(--ink-primary)' }}>{wordmarkPrimary}</span>
              {wordmarkAccent && (
                <span style={{ color: 'var(--accent-blue)' }}>{wordmarkAccent}</span>
              )}
            </Link>

            <NavLinks />
          </div>

          <div className="flex shrink-0 items-center gap-1.5 py-1.5 sm:gap-2 sm:py-2">
            <Link
              href="/status"
              title="API & feed health"
              className="mr-1 hidden shrink-0 items-center gap-1.5 font-mono-code text-xs whitespace-nowrap md:inline-flex hover:underline"
              style={{ color: 'var(--ink-muted)' }}
            >
              <span className="h-2 w-2 rounded-full" style={{ background: 'var(--ok-dot)' }} />
              <span>{formatRelativeAge(lastSyncAt)}</span>
            </Link>
            <OmniboxModal
              savedStackIds={savedStackIds}
              filterEnabled={filterEnabled}
            />
            <Suspense fallback={null}>
              <TechStackManager
                initialSavedIds={savedStackIds}
                initialFilterEnabled={filterEnabled}
                stackCounts={stackCounts}
              />
            </Suspense>
            <ThemeToggle />
          </div>
        </div>

        {/* Compact touch-scrollable horizontal nav on <1280px */}
        <div
          className="border-t px-3 sm:px-6 xl:hidden"
          style={{ borderColor: 'var(--border-hairline)' }}
        >
          <NavLinks mobile />
        </div>

        {/* Slim 1-line sticky command bar ONLY (never expands inside sticky header) */}
        <Suspense fallback={null}>
          <StackCommandBarAndDeck
            mode="sticky-bar"
            savedIds={savedStackIds}
            filterEnabled={filterEnabled}
            enabledStreams={enabledStreams}
            signalMode={signalMode}
            stackCounts={stackCounts}
            scopedCounts={scopedCounts}
          />
        </Suspense>
      </header>

      {/* Non-sticky Command Center Deck:
          - Desktop (>=768px): scrolls naturally with page flow (never blocks viewport while scrolling)
          - Mobile (<768px): collapsed by default on all pages; opens as a bounded bottom sheet on tap */}
      <Suspense fallback={null}>
        <StackCommandBarAndDeck
          mode="deck"
          savedIds={savedStackIds}
          filterEnabled={filterEnabled}
          enabledStreams={enabledStreams}
          signalMode={signalMode}
          stackCounts={stackCounts}
          scopedCounts={scopedCounts}
        />
      </Suspense>
    </>
  );
}
