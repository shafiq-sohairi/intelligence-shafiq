'use client';

import React, { useEffect, useRef, useState } from 'react';
import { Check, ChevronDown } from 'lucide-react';

export interface UiSelectOption {
  value: string;
  label: string;
}

export function UiSelect({
  name,
  defaultValue = '',
  options,
  ariaLabel,
  minWidthClass = 'min-w-[152px]',
}: {
  name: string;
  defaultValue?: string;
  options: UiSelectOption[];
  ariaLabel?: string;
  minWidthClass?: string;
}) {
  const [value, setValue] = useState(defaultValue);
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setValue(defaultValue);
  }, [defaultValue]);

  useEffect(() => {
    if (!open) return;
    function onPointerDown(e: MouseEvent) {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        setOpen(false);
      }
    }
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  const activeOption = options.find((opt) => opt.value === value) ?? options[0];
  const isFiltered = value !== '' && value !== options[0]?.value;

  return (
    <div ref={rootRef} className={`relative ${minWidthClass}`}>
      {value !== '' && <input type="hidden" name={name} value={value} />}

      <button
        type="button"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={ariaLabel ?? name}
        onClick={() => setOpen((v) => !v)}
        style={{
          background: 'var(--bg-control)',
          borderColor: open
            ? 'var(--accent-blue)'
            : isFiltered
            ? 'var(--btn-primary-border)'
            : 'var(--border-control)',
          color: isFiltered ? 'var(--btn-primary-ink)' : 'var(--ink-primary)',
          boxShadow: open ? '0 0 0 2px var(--accent-blue-bg)' : undefined,
        }}
        className="flex h-[38px] w-full cursor-pointer items-center justify-between gap-2.5 rounded-[5px] border px-3 text-[13.75px] font-medium whitespace-nowrap transition hover:border-[var(--border-strong)]"
      >
        <span className="truncate">{activeOption?.label ?? 'Select'}</span>
        <ChevronDown
          className={`h-3.5 w-3.5 shrink-0 transition-transform duration-150 ${
            open ? 'rotate-180' : ''
          }`}
          style={{ color: 'var(--ink-muted)' }}
        />
      </button>

      {open && (
        <div
          role="listbox"
          style={{
            background: 'var(--bg-surface-elevated)',
            borderColor: 'var(--border-control)',
            boxShadow: 'var(--shadow-float)',
          }}
          className="absolute right-0 left-0 z-30 mt-1.5 max-h-64 min-w-[180px] overflow-y-auto rounded-[6px] border p-1"
        >
          {options.map((opt) => {
            const selected = opt.value === value;
            return (
              <button
                key={opt.value}
                type="button"
                role="option"
                aria-selected={selected}
                onClick={() => {
                  setValue(opt.value);
                  setOpen(false);
                }}
                style={
                  selected
                    ? {
                        background: 'var(--btn-primary-bg)',
                        color: 'var(--btn-primary-ink)',
                      }
                    : {
                        color: 'var(--ink-secondary)',
                      }
                }
                className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[4px] px-2.5 py-1.5 text-left text-[13.25px] font-medium transition hover:bg-[var(--bg-hover)] hover:text-[var(--ink-primary)]"
              >
                <span className="truncate">{opt.label}</span>
                {selected && <Check className="h-3.5 w-3.5 shrink-0" />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
