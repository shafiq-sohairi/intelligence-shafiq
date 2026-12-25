import { cookies } from 'next/headers';
import {
  parseStackSelection,
  STACK_COOKIE_NAME,
  TECH_STACK_BY_ID,
} from './tech-stacks';

export const STACK_MODE_COOKIE = 'ti_stack_mode';

export interface ActiveStackContext {
  /** Saved stack IDs from URL ?stack= or user cookie */
  savedStackIds: string[];
  /** Whether stack filtering is currently active (true) or temporarily paused in Global view (false) */
  filterEnabled: boolean;
  /** Effective stack IDs to pass into database queries ([] when Global view) */
  effectiveStackIds: string[];
  /** Human-readable labels for the active stack */
  labels: Array<{ id: string; label: string }>;
  /** Whether URL query explicitly overrode the stack */
  fromUrlOverride: boolean;
}

export async function resolveServerStackContext(
  urlStackParam?: string | string[]
): Promise<ActiveStackContext> {
  const cookieStore = await cookies();
  const cookieRaw = cookieStore.get(STACK_COOKIE_NAME)?.value ?? '';
  const modeCookie = cookieStore.get(STACK_MODE_COOKIE)?.value ?? 'active';

  const rawParam = Array.isArray(urlStackParam) ? urlStackParam.join(',') : urlStackParam;

  if (rawParam !== undefined) {
    const lower = rawParam.trim().toLowerCase();
    if (lower === 'all' || lower === 'global' || lower === 'none') {
      const saved = parseStackSelection(cookieRaw);
      return {
        savedStackIds: saved,
        filterEnabled: false,
        effectiveStackIds: [],
        labels: saved.map((id) => ({ id, label: TECH_STACK_BY_ID.get(id)?.label ?? id })),
        fromUrlOverride: true,
      };
    }

    const urlIds = parseStackSelection(rawParam);
    return {
      savedStackIds: urlIds,
      filterEnabled: urlIds.length > 0,
      effectiveStackIds: urlIds,
      labels: urlIds.map((id) => ({ id, label: TECH_STACK_BY_ID.get(id)?.label ?? id })),
      fromUrlOverride: true,
    };
  }

  const saved = parseStackSelection(cookieRaw);
  const filterEnabled = saved.length > 0 && modeCookie !== 'global';
  const effective = filterEnabled ? saved : [];

  return {
    savedStackIds: saved,
    filterEnabled,
    effectiveStackIds: effective,
    labels: saved.map((id) => ({ id, label: TECH_STACK_BY_ID.get(id)?.label ?? id })),
    fromUrlOverride: false,
  };
}
