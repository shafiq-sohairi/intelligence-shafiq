'use client';

import React, { useEffect, useState } from 'react';
import { Monitor, Moon, Sun } from 'lucide-react';

type ThemePref = 'system' | 'light' | 'dark';

const CYCLE_ORDER: ThemePref[] = ['dark', 'light', 'system'];

export function ThemeToggle() {
  const [pref, setPref] = useState<ThemePref>('dark');

  useEffect(() => {
    const saved = document.documentElement.getAttribute('data-theme-pref') as ThemePref | null;
    if (saved === 'system' || saved === 'light' || saved === 'dark') {
      setPref(saved);
    }
  }, []);

  function selectTheme(next: ThemePref) {
    setPref(next);
    const resolved =
      next === 'system'
        ? window.matchMedia('(prefers-color-scheme: light)').matches
          ? 'light'
          : 'dark'
        : next;
    document.documentElement.setAttribute('data-theme', resolved);
    document.documentElement.setAttribute('data-theme-pref', next);
    try {
      localStorage.setItem('ti_theme', next);
    } catch {
      // ignore
    }
  }

  function cycleMobileTheme() {
    const idx = CYCLE_ORDER.indexOf(pref);
    const next = CYCLE_ORDER[(idx + 1) % CYCLE_ORDER.length];
    selectTheme(next);
  }

  const options: Array<{ id: ThemePref; label: string; icon: React.ReactNode }> = [
    { id: 'system', label: 'System theme', icon: <Monitor className="h-3.5 w-3.5" /> },
    { id: 'light', label: 'Light theme', icon: <Sun className="h-3.5 w-3.5" /> },
    { id: 'dark', label: 'Dark theme', icon: <Moon className="h-3.5 w-3.5" /> },
  ];

  const activeOpt = options.find((o) => o.id === pref) ?? options[2];

  return (
    <>
      {/* Compact single-icon cycle button on narrow mobile (<640px) */}
      <button
        type="button"
        onClick={cycleMobileTheme}
        aria-label={`Switch theme (current: ${activeOpt.label})`}
        title={`Theme: ${activeOpt.label} (tap to switch)`}
        className="ui-btn !w-8 !px-0 sm:!hidden"
      >
        {activeOpt.icon}
      </button>

      {/* 3-segment switcher on >=640px */}
      <div
        role="group"
        aria-label="Theme switcher"
        className="hidden h-8 items-center gap-0.5 rounded-[5px] border p-0.5 sm:inline-flex"
        style={{
          borderColor: 'var(--btn-border)',
          background: 'var(--bg-control)',
        }}
      >
        {options.map((opt) => {
          const active = pref === opt.id;
          return (
            <button
              key={opt.id}
              type="button"
              onClick={() => selectTheme(opt.id)}
              aria-label={opt.label}
              title={opt.label}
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
              className="flex h-[26px] w-7 cursor-pointer items-center justify-center rounded-[4px] border transition hover:text-[var(--ink-primary)]"
            >
              {opt.icon}
            </button>
          );
        })}
      </div>
    </>
  );
}
