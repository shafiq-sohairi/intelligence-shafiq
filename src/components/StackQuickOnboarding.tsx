'use client';

import React from 'react';
import { useRouter } from 'next/navigation';
import { Plus } from 'lucide-react';
import { STACK_COOKIE_NAME, STACK_PRESETS } from '@/lib/tech-stacks';

const COMPACT_LABELS: Record<string, string> = {
  'modern-web': 'Modern Web',
  'cloud-k8s': 'Cloud & Linux',
  'python-ai': 'Python & Data',
  'perimeter-soc': 'Perimeter & SOC',
  'mac-selfhosted': 'macOS & Homelab',
};

export function StackQuickOnboarding({
  hasSavedStack,
  filterEnabled,
  activeIds,
}: {
  hasSavedStack: boolean;
  filterEnabled: boolean;
  activeIds: string[];
}) {
  const router = useRouter();

  function openPicker() {
    window.dispatchEvent(new CustomEvent('ti:open-stack-picker'));
  }

  function applyQuickPreset(stackIds: string[]) {
    const serialized = stackIds.join(',');
    const maxAge = 365 * 24 * 60 * 60;
    document.cookie = `${STACK_COOKIE_NAME}=${encodeURIComponent(serialized)}; path=/; max-age=${maxAge}; SameSite=Lax`;
    document.cookie = `ti_stack_mode=${stackIds.length > 0 ? 'active' : 'global'}; path=/; max-age=${maxAge}; SameSite=Lax`;
    try {
      localStorage.setItem(STACK_COOKIE_NAME, serialized);
    } catch {
      // ignore
    }
    router.refresh();
  }

  const activeJoined = filterEnabled ? [...activeIds].sort().join(',') : '';

  return (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex flex-wrap items-center gap-1.5">
        <span
          className="mr-1 text-xs font-medium"
          style={{ color: 'var(--ink-muted)' }}
        >
          Stack:
        </span>
        <button
          type="button"
          onClick={() => applyQuickPreset([])}
          className={!filterEnabled || !hasSavedStack ? 'ui-pill ui-pill-active' : 'ui-pill'}
        >
          All Stacks
        </button>

        {STACK_PRESETS.map((preset) => {
          const isMatch =
            filterEnabled && [...preset.stackIds].sort().join(',') === activeJoined;
          return (
            <button
              key={preset.id}
              type="button"
              title={preset.description}
              onClick={() => applyQuickPreset(preset.stackIds)}
              className={isMatch ? 'ui-pill ui-pill-active' : 'ui-pill'}
            >
              {COMPACT_LABELS[preset.id] ?? preset.label}
            </button>
          );
        })}

        <button
          type="button"
          onClick={openPicker}
          className="ui-pill"
          style={{ borderStyle: 'dashed' }}
        >
          <Plus className="h-3 w-3" />
          <span>Customize (42)</span>
        </button>
      </div>
    </div>
  );
}
