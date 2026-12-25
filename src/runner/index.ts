import fs from 'node:fs';
import path from 'node:path';

// Automatically load .env / .env.local when invoked by background scheduler or CLI
for (const envFile of ['.env.local', '.env']) {
  const full = path.resolve(process.cwd(), envFile);
  if (fs.existsSync(full) && typeof process.loadEnvFile === 'function') {
    process.loadEnvFile(full);
  }
}
import { createDatabase, resolveDbPath, type TiDatabase } from '../db/client';
import { finishSyncRun, startSyncRun } from '../db/upsert';
import { syncAbuseChConnector } from './connectors/abusech';
import { syncBriefingsConnector } from './connectors/briefings';
import { syncEpssConnector } from './connectors/epss';
import { syncGhsaConnector } from './connectors/ghsa';
import { syncKevConnector } from './connectors/kev';
import { syncNvdConnector } from './connectors/nvd';
import { syncPocsConnector } from './connectors/pocs';

type RunnerMode = 'migrate' | 'seed' | 'sync' | 'backfill';

function parseCliArgs(argv: string[]): { mode: RunnerMode; source: string } {
  let mode: RunnerMode = 'sync';
  let source = 'all';

  for (const arg of argv) {
    if (arg.startsWith('--mode=')) {
      const val = arg.slice('--mode='.length) as RunnerMode;
      if (['migrate', 'seed', 'sync', 'backfill'].includes(val)) {
        mode = val;
      }
    } else if (arg.startsWith('--source=')) {
      source = arg.slice('--source='.length).toLowerCase();
    }
  }
  return { mode, source };
}

function acquireLock(lockPath: string): () => void {
  fs.mkdirSync(path.dirname(lockPath), { recursive: true });
  if (fs.existsSync(lockPath)) {
    try {
      const existingPid = Number(fs.readFileSync(lockPath, 'utf8').trim());
      if (existingPid && existingPid !== process.pid) {
        process.kill(existingPid, 0);
        throw new Error(`Another TI runner process (PID ${existingPid}) is currently active.`);
      }
    } catch (err) {
      if (err instanceof Error && err.message.includes('currently active')) {
        throw err;
      }
      // Stale lockfile from terminated process; safe to overwrite
    }
  }

  fs.writeFileSync(lockPath, String(process.pid), 'utf8');
  return () => {
    try {
      if (fs.existsSync(lockPath)) fs.unlinkSync(lockPath);
    } catch {
      // ignore
    }
  };
}

async function executeTask(
  db: TiDatabase,
  label: string,
  fn: () => Promise<{ count: number; skippedReason?: string } | number>
): Promise<void> {
  const runId = startSyncRun(db, label);
  const t0 = Date.now();
  console.log(`[ti-runner] -> starting ${label}...`);
  try {
    const res = await fn();
    const elapsed = ((Date.now() - t0) / 1000).toFixed(1);
    if (typeof res === 'object' && res.skippedReason) {
      finishSyncRun(db, runId, 'skipped', res.count, res.skippedReason);
      console.log(`[ti-runner] ~ ${label} skipped (${elapsed}s): ${res.skippedReason}`);
    } else {
      const count = typeof res === 'number' ? res : res.count;
      finishSyncRun(db, runId, 'success', count);
      console.log(`[ti-runner] ok ${label}: ${count} records (${elapsed}s)`);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    finishSyncRun(db, runId, 'error', 0, msg);
    console.error(`[ti-runner] !! ${label} error: ${msg}`);
  }
}

async function main(): Promise<void> {
  const { mode, source } = parseCliArgs(process.argv.slice(2));
  const dbPath = resolveDbPath();
  const db = createDatabase(dbPath);

  if (mode === 'migrate') {
    console.log(`[ti-runner] Schema & FTS5 indexes ready at ${dbPath}`);
    db.close();
    return;
  }

  const lockPath = path.join(path.dirname(dbPath === ':memory:' ? './data/ti.sqlite' : dbPath), 'runner.lock');
  const releaseLock = acquireLock(lockPath);

  try {
    if (mode === 'backfill') {
      await executeTask(db, 'nvd_backfill', () => syncNvdConnector(db, 'backfill', 10));
      await executeTask(db, 'first_epss', () => syncEpssConnector(db));
      return;
    }

    const shouldRun = (name: string) => source === 'all' || source === name;

    if (shouldRun('kev')) {
      await executeTask(db, 'cisa_kev', () => syncKevConnector(db));
    }

    if (shouldRun('nvd')) {
      await executeTask(db, 'nvd_cves', () =>
        syncNvdConnector(db, mode === 'seed' ? 'seed' : 'sync', mode === 'seed' ? 1 : 4)
      );
    }

    if (shouldRun('ghsa')) {
      await executeTask(db, 'github_ghsa', () => syncGhsaConnector(db, mode === 'seed' ? 2 : 2));
    }

    if (shouldRun('pocs')) {
      await executeTask(db, 'github_pocs', () => syncPocsConnector(db));
    }

    if (shouldRun('epss')) {
      await executeTask(db, 'first_epss', () => syncEpssConnector(db));
    }

    if (shouldRun('abusech')) {
      await executeTask(db, 'abuse_ch', () => syncAbuseChConnector(db));
    }

    if (shouldRun('briefings')) {
      await executeTask(db, 'vendor_briefings', () => syncBriefingsConnector(db));
    }
  } finally {
    releaseLock();
    db.close();
  }
}

main().catch((err) => {
  console.error('[ti-runner] Fatal error:', err);
  process.exit(1);
});
