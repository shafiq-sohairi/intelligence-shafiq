import { cookies } from 'next/headers';
import {
  getStackItemLabel,
  parseStackSelection,
  STACK_COOKIE_NAME,
} from './tech-stacks';

export const STACK_MODE_COOKIE = 'ti_stack_mode';
export const STACK_STREAMS_COOKIE = 'ti_streams';
export const STACK_SIGNAL_COOKIE = 'ti_signal';

export type FeedStreamId = 'cves' | 'advisories' | 'pocs' | 'iocs' | 'briefings';
export const ALL_FEED_STREAMS: FeedStreamId[] = [
  'cves',
  'advisories',
  'pocs',
  'iocs',
  'briefings',
];

export type SignalPriorityMode = 'all' | 'kev' | 'poc' | 'critical_high' | 'epss';
export const VALID_SIGNAL_MODES: SignalPriorityMode[] = [
  'all',
  'kev',
  'poc',
  'critical_high',
  'epss',
];

export function parseEnabledStreams(raw?: string | string[] | null): FeedStreamId[] {
  if (!raw) return [...ALL_FEED_STREAMS];
  let joined = Array.isArray(raw) ? raw.join(',') : raw;
  try {
    joined = decodeURIComponent(joined);
  } catch {
    // ignore
  }
  const valid = joined
    .split(',')
    .map((s) => s.trim().toLowerCase() as FeedStreamId)
    .filter((id): id is FeedStreamId => ALL_FEED_STREAMS.includes(id));
  const unique = Array.from(new Set(valid));
  return unique.length > 0 ? unique : [...ALL_FEED_STREAMS];
}

export function parseSignalMode(raw?: string | string[] | null): SignalPriorityMode {
  if (!raw) return 'all';
  const val = (Array.isArray(raw) ? raw[0] : raw)?.trim().toLowerCase() as SignalPriorityMode;
  return VALID_SIGNAL_MODES.includes(val) ? val : 'all';
}

export interface ActiveStackContext {
  /** Saved stack IDs (and kw:* custom watch keywords) from URL ?stack= or user cookie */
  savedStackIds: string[];
  /** Whether stack filtering is currently active (true) or temporarily paused in Global view (false) */
  filterEnabled: boolean;
  /** Effective stack IDs to pass into database queries ([] when Global view) */
  effectiveStackIds: string[];
  /** Human-readable labels for the active stack */
  labels: Array<{ id: string; label: string }>;
  /** Whether URL query explicitly overrode the stack */
  fromUrlOverride: boolean;
  /** Which intelligence streams the user curated into their Command Center */
  enabledStreams: FeedStreamId[];
  /** Active signal focus mode in the Command Center */
  signalMode: SignalPriorityMode;
}

export async function resolveServerStackContext(
  urlStackParam?: string | string[],
  options?: {
    urlStreamsParam?: string | string[];
    urlSignalParam?: string | string[];
  }
): Promise<ActiveStackContext> {
  const cookieStore = await cookies();
  const cookieRaw = cookieStore.get(STACK_COOKIE_NAME)?.value ?? '';
  const modeCookie = cookieStore.get(STACK_MODE_COOKIE)?.value ?? 'active';
  const streamsCookie = cookieStore.get(STACK_STREAMS_COOKIE)?.value;
  const signalCookie = cookieStore.get(STACK_SIGNAL_COOKIE)?.value;

  const enabledStreams = parseEnabledStreams(options?.urlStreamsParam ?? streamsCookie);
  const signalMode = parseSignalMode(options?.urlSignalParam ?? signalCookie);

  const rawParam = Array.isArray(urlStackParam) ? urlStackParam.join(',') : urlStackParam;

  if (rawParam !== undefined) {
    const lower = rawParam.trim().toLowerCase();
    if (lower === 'all' || lower === 'global' || lower === 'none') {
      const saved = parseStackSelection(cookieRaw);
      return {
        savedStackIds: saved,
        filterEnabled: false,
        effectiveStackIds: [],
        labels: saved.map((id) => ({ id, label: getStackItemLabel(id) })),
        fromUrlOverride: true,
        enabledStreams,
        signalMode,
      };
    }

    const urlIds = parseStackSelection(rawParam);
    return {
      savedStackIds: urlIds,
      filterEnabled: urlIds.length > 0,
      effectiveStackIds: urlIds,
      labels: urlIds.map((id) => ({ id, label: getStackItemLabel(id) })),
      fromUrlOverride: true,
      enabledStreams,
      signalMode,
    };
  }

  const saved = parseStackSelection(cookieRaw);
  const filterEnabled = saved.length > 0 && modeCookie !== 'global';
  const effective = filterEnabled ? saved : [];

  return {
    savedStackIds: saved,
    filterEnabled,
    effectiveStackIds: effective,
    labels: saved.map((id) => ({ id, label: getStackItemLabel(id) })),
    fromUrlOverride: false,
    enabledStreams,
    signalMode,
  };
}
