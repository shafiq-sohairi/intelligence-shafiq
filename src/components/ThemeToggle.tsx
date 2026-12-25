'use client';

import React, { useEffect, useState } from 'react';
import { Monitor, Moon, Sun } from 'lucide-react';

type ThemePref = 'system' | 'light' | 'dark';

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

  const options: Array<{ id: ThemePref; label: string; icon: React.ReactNode }> = [
    { id: 'system', label: 'System theme', icon: <Monitor className="h-3.5 w-3.5" /> },
    { id: 'light', label: 'Light theme', icon: <Sun className="h-3.5 w-3.5" /> },
    { id: 'dark', label: 'Dark theme', icon: <Moon className="h-3.5 w-3.5" /> },
  ];

  return (
    <div
      role="group"
      aria-label="Theme switcher"
      className="inline-flex items-center rounded-[5px] border p-0.5"
      style={{
        borderColor: 'var(--border-hairline)',
        background: 'var(--bg-subtle)',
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
                    background: 'var(--accent-ink)',
                    color: 'var(--accent-invert-fg)',
                  }
                : {
                    color: 'var(--ink-muted)',
                  }
            }
            className="flex h-6 w-6 cursor-pointer items-center justify-center rounded-[3px] transition"
          >
            {opt.icon}
          </button>
        );
      })}
    </div>
  );
}
