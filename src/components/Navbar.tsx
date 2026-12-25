import React, { Suspense } from 'react';
import Link from 'next/link';
import { OmniboxModal } from './OmniboxModal';
import { StackContextBanner, TechStackManager } from './TechStackPicker';
import { ThemeToggle } from './ThemeToggle';
import { NavLinks } from './NavLinks';
import { formatRelativeAge } from './Badges';

export interface NavbarProps {
  savedStackIds: string[];
  filterEnabled: boolean;
  stackCounts: Record<string, number>;
  lastSyncAt: string | null;
}

export function Navbar({
  savedStackIds,
  filterEnabled,
  stackCounts,
  lastSyncAt,
}: NavbarProps) {
  return (
    <header
      className="sticky top-0 z-40 border-b backdrop-blur-md"
      style={{
        background: 'color-mix(in srgb, var(--bg-surface) 88%, transparent)',
        borderColor: 'var(--border-hairline)',
      }}
    >
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-2.5 sm:px-6">
        <div className="flex min-w-0 items-center gap-4">
          <Link href="/" className="flex shrink-0 items-center gap-2">
            <span
              className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[7px] font-mono-code text-xs font-bold tracking-tighter"
              style={{
                background: 'var(--ink-primary)',
                color: 'var(--bg-surface)',
              }}
            >
              TI
            </span>
            <span className="text-[13.5px] font-semibold tracking-tight whitespace-nowrap">
              intelligence.shafiq.my
            </span>
          </Link>

          <div
            className="hidden h-4 w-[1px] shrink-0 xl:block"
            style={{ background: 'var(--border-hairline)' }}
          />

          <NavLinks />
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <OmniboxModal />
          <Suspense fallback={null}>
            <TechStackManager
              initialSavedIds={savedStackIds}
              initialFilterEnabled={filterEnabled}
              stackCounts={stackCounts}
            />
          </Suspense>
          <ThemeToggle />
          <Link
            href="/status"
            title="Live API & feed health telemetry"
            className="hidden shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono-code text-[11px] whitespace-nowrap sm:inline-flex"
            style={{
              borderColor: 'var(--border-hairline)',
              background: 'var(--bg-subtle)',
              color: 'var(--ink-muted)',
            }}
          >
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
            <span>Health · {formatRelativeAge(lastSyncAt)}</span>
          </Link>
        </div>
      </div>

      {/* Sub-row horizontal navigation on <1280px so links never squeeze or collide */}
      <div
        className="border-t px-4 py-1.5 xl:hidden"
        style={{ borderColor: 'var(--border-hairline)' }}
      >
        <NavLinks mobile />
      </div>

      <Suspense fallback={null}>
        <StackContextBanner savedIds={savedStackIds} filterEnabled={filterEnabled} />
      </Suspense>
    </header>
  );
}
