import React from 'react';
import Link from 'next/link';
import { TECH_STACK_BY_ID } from '@/lib/tech-stacks';

export function SeverityBadge({
  severity,
  score,
}: {
  severity?: string | null;
  score?: number | null;
}) {
  const norm = (severity ?? '').toUpperCase();
  let ink = 'var(--sev-low-ink)';
  let dot = 'var(--sev-low-dot)';
  let bg = 'var(--sev-low-bg)';
  let border = 'var(--sev-low-border)';

  if (norm === 'CRITICAL' || (score !== null && score !== undefined && score >= 9.0)) {
    ink = 'var(--sev-crit-ink)';
    dot = 'var(--sev-crit-dot)';
    bg = 'var(--sev-crit-bg)';
    border = 'var(--sev-crit-border)';
  } else if (norm === 'HIGH' || (score !== null && score !== undefined && score >= 7.0)) {
    ink = 'var(--sev-high-ink)';
    dot = 'var(--sev-high-dot)';
    bg = 'var(--sev-high-bg)';
    border = 'var(--sev-high-border)';
  } else if (norm === 'MEDIUM' || (score !== null && score !== undefined && score >= 4.0)) {
    ink = 'var(--sev-med-ink)';
    dot = 'var(--sev-med-dot)';
    bg = 'var(--sev-med-bg)';
    border = 'var(--sev-med-border)';
  }

  const shortSev =
    norm === 'CRITICAL' ? 'CRIT' : norm === 'MEDIUM' ? 'MED' : norm || 'N/A';

  const label =
    score !== null && score !== undefined
      ? `${score.toFixed(1)} ${shortSev}`
      : shortSev;

  return (
    <span
      style={{ color: ink, background: bg, borderColor: border }}
      className="inline-flex items-center gap-1.5 rounded-[4px] border px-2 py-0.5 font-mono-code text-xs font-semibold leading-tight whitespace-nowrap"
    >
      <span
        style={{ background: dot }}
        className="h-1.5 w-1.5 shrink-0 rounded-full"
      />
      {label}
    </span>
  );
}

export function KevBadge({ ransomware }: { ransomware?: string | null }) {
  return (
    <span
      title="Confirmed active exploitation in CISA Known Exploited Vulnerabilities catalog"
      style={{
        color: 'var(--sev-crit-ink)',
        background: 'var(--sev-crit-bg)',
        borderColor: 'var(--sev-crit-border)',
      }}
      className="inline-flex items-center gap-1 rounded-[4px] border px-1.5 py-0.5 font-mono-code text-[11px] font-semibold tracking-tight whitespace-nowrap"
    >
      KEV{ransomware === 'Known' ? ' · RANSOM' : ''}
    </span>
  );
}

export function PocBadge({ count }: { count: number }) {
  if (count <= 0) return null;
  return (
    <span
      title={`${count} public GitHub proof-of-concept repository(s)`}
      style={{
        color: 'var(--accent-blue)',
        background: 'var(--accent-blue-bg)',
        borderColor: 'var(--accent-blue-border)',
      }}
      className="inline-flex items-center rounded-[4px] border px-1.5 py-0.5 font-mono-code text-[11px] font-medium whitespace-nowrap"
    >
      {count} {count === 1 ? 'PoC' : 'PoCs'}
    </span>
  );
}

export function EpssBadge({
  score,
  percentile,
}: {
  score?: number | null;
  percentile?: number | null;
}) {
  if (score === null || score === undefined) {
    return (
      <span className="font-mono-code text-xs" style={{ color: 'var(--ink-faint)' }}>
        —
      </span>
    );
  }
  const pctNum = score * 100;
  const pctLabel = pctNum >= 10 ? `${pctNum.toFixed(1)}%` : `${pctNum.toFixed(2)}%`;
  const high = score >= 0.5;
  const med = score >= 0.15 && score < 0.5;

  const barColor = high
    ? 'var(--sev-crit-dot)'
    : med
    ? 'var(--sev-high-dot)'
    : 'var(--accent-blue)';

  return (
    <div
      title={
        percentile
          ? `FIRST EPSS 30-day probability: ${pctLabel} (${(percentile * 100).toFixed(1)}th percentile)`
          : `FIRST EPSS 30-day probability: ${pctLabel}`
      }
      className="inline-flex items-center gap-2 whitespace-nowrap"
    >
      <div
        className="h-1.5 w-10 overflow-hidden rounded-full"
        style={{ background: 'var(--bg-subtle)' }}
      >
        <div
          className="h-full rounded-full"
          style={{
            width: `${Math.max(8, Math.min(100, pctNum))}%`,
            background: barColor,
          }}
        />
      </div>
      <span
        style={{
          color: high ? 'var(--sev-crit-ink)' : 'var(--ink-secondary)',
          fontWeight: high ? 600 : 500,
        }}
        className="font-mono-code text-[12.5px]"
      >
        {pctLabel}
      </span>
    </div>
  );
}

export function StackTagChip({
  stackId,
  highlighted = false,
  href,
}: {
  stackId: string;
  highlighted?: boolean;
  href?: string;
}) {
  const def = TECH_STACK_BY_ID.get(stackId);
  const label = def?.label ?? stackId;
  const style: React.CSSProperties = highlighted
    ? {
        color: 'var(--accent-blue)',
        background: 'var(--accent-blue-bg)',
        borderColor: 'var(--accent-blue-border)',
        fontWeight: 600,
      }
    : {
        color: 'var(--ink-secondary)',
        background: 'var(--bg-subtle)',
        borderColor: 'var(--border-hairline)',
      };

  const content = (
    <span
      style={style}
      className="inline-block rounded-[4px] border px-2 py-0.5 text-[11.5px] leading-tight whitespace-nowrap transition hover:border-[var(--accent-blue)]"
    >
      {label}
    </span>
  );

  if (href) {
    return <Link href={href}>{content}</Link>;
  }
  return content;
}

/**
 * Renders up to `max` stack tags on a single non-wrapping line (with +N counter)
 * so table row heights remain strictly uniform across every row.
 */
export function InlineStackCell({
  stackTags,
  activeSet,
  max = 2,
}: {
  stackTags: string[];
  activeSet?: Set<string>;
  max?: number;
}) {
  if (!stackTags || stackTags.length === 0) {
    return (
      <span className="font-mono-code text-xs" style={{ color: 'var(--ink-faint)' }}>
        —
      </span>
    );
  }
  const visible = stackTags.slice(0, max);
  const extra = stackTags.length - visible.length;

  return (
    <div className="flex items-center gap-1 whitespace-nowrap">
      {visible.map((tag) => (
        <StackTagChip
          key={tag}
          stackId={tag}
          highlighted={activeSet?.has(tag)}
          href={`/cves?stack=${tag}`}
        />
      ))}
      {extra > 0 && (
        <span
          className="rounded-[4px] border px-1.5 py-0.5 font-mono-code text-[11px]"
          style={{
            borderColor: 'var(--border-hairline)',
            background: 'var(--bg-subtle)',
            color: 'var(--ink-muted)',
          }}
        >
          +{extra}
        </span>
      )}
    </div>
  );
}

export function formatShortDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 10);
  return d.toISOString().slice(0, 10);
}

export function formatRelativeAge(iso: string | null | undefined): string {
  if (!iso) return 'never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
  if (diffSec < 60) return 'now';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

export function EmptyStateBox({
  title,
  description,
}: {
  title: string;
  description: string;
}) {
  return (
    <div className="ui-card p-10 text-center">
      <p className="text-base font-semibold">{title}</p>
      <p className="mx-auto mt-2 max-w-lg text-[15px] leading-relaxed" style={{ color: 'var(--ink-muted)' }}>
        {description}
      </p>
    </div>
  );
}
