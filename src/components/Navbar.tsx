import React, { Suspense } from 'react';
import Link from 'next/link';
import { OmniboxModal } from './OmniboxModal';
import {
  StackContextBanner,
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
    <header className="df-header">
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 sm:px-6">
        <div className="flex min-w-0 items-center gap-6">
          <Link
            href="/"
            className="flex shrink-0 items-baseline gap-0.5 py-3 font-mono-code text-[14px] font-semibold tracking-tight whitespace-nowrap"
          >
            <span style={{ color: 'var(--ink-primary)' }}>{wordmarkPrimary}</span>
            {wordmarkAccent && (
              <span style={{ color: 'var(--accent-blue)' }}>{wordmarkAccent}</span>
            )}
          </Link>

          <NavLinks />
        </div>

        <div className="flex shrink-0 items-center gap-2 py-2">
          <Link
            href="/status"
            title="API & feed health"
            className="mr-1.5 hidden shrink-0 items-center gap-1.5 font-mono-code text-xs whitespace-nowrap sm:inline-flex hover:underline"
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

      {/* Sub-row horizontal navigation on <1280px */}
      <div
        className="border-t px-4 xl:hidden"
        style={{ borderColor: 'var(--border-hairline)' }}
      >
        <NavLinks mobile />
      </div>

      <Suspense fallback={null}>
        <StackContextBanner
          savedIds={savedStackIds}
          filterEnabled={filterEnabled}
          enabledStreams={enabledStreams}
          signalMode={signalMode}
          stackCounts={stackCounts}
          scopedCounts={scopedCounts}
        />
      </Suspense>
    </header>
  );
}
