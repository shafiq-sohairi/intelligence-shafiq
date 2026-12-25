import fs from 'node:fs';
import path from 'node:path';
// eslint-disable-next-line @typescript-eslint/no-require-imports
const nodeSqlite = require('node:sqlite') as {
  DatabaseSync: new (location: string) => RawDatabaseSync;
};

interface RawStatementSync {
  run(...params: unknown[]): { changes: number | bigint; lastInsertRowid: number | bigint };
  get(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
  setAllowBareNamedParameters?: (enabled: boolean) => void;
}

interface RawDatabaseSync {
  exec(sql: string): void;
  prepare(sql: string): RawStatementSync;
  close(): void;
}

export interface TiStatement {
  run(...params: unknown[]): { changes: number; lastInsertRowid: number };
  get<T = Record<string, unknown>>(...params: unknown[]): T | undefined;
  all<T = Record<string, unknown>>(...params: unknown[]): T[];
}

export class TiDatabase {
  private readonly raw: RawDatabaseSync;
  private txDepth = 0;

  constructor(location: string) {
    this.raw = new nodeSqlite.DatabaseSync(location);
  }

  exec(sql: string): void {
    this.raw.exec(sql);
  }

  pragma(pragmaExpr: string): void {
    this.raw.exec(`PRAGMA ${pragmaExpr};`);
  }

  prepare(sql: string): TiStatement {
    const stmt = this.raw.prepare(sql);
    if (typeof stmt.setAllowBareNamedParameters === 'function') {
      stmt.setAllowBareNamedParameters(true);
    }
    return {
      run: (...params: unknown[]) => {
        const res = stmt.run(...params);
        return {
          changes: Number(res.changes),
          lastInsertRowid: Number(res.lastInsertRowid),
        };
      },
      get: <T = Record<string, unknown>>(...params: unknown[]) =>
        stmt.get(...params) as T | undefined,
      all: <T = Record<string, unknown>>(...params: unknown[]) =>
        stmt.all(...params) as T[],
    };
  }

  transaction<TArgs extends unknown[], TResult>(
    fn: (...args: TArgs) => TResult
  ): (...args: TArgs) => TResult {
    return (...args: TArgs): TResult => {
      const isOuter = this.txDepth === 0;
      const savepoint = `sp_${this.txDepth}`;
      this.txDepth += 1;
      this.raw.exec(isOuter ? 'BEGIN IMMEDIATE' : `SAVEPOINT ${savepoint}`);
      try {
        const result = fn(...args);
        this.txDepth -= 1;
        this.raw.exec(isOuter ? 'COMMIT' : `RELEASE SAVEPOINT ${savepoint}`);
        return result;
      } catch (err) {
        this.txDepth -= 1;
        try {
          this.raw.exec(isOuter ? 'ROLLBACK' : `ROLLBACK TO SAVEPOINT ${savepoint}`);
        } catch {
          // ignore secondary rollback errors
        }
        throw err;
      }
    };
  }

  close(): void {
    this.raw.close();
  }
}

let singletonDb: TiDatabase | null = null;
let singletonDbPath: string | null = null;

export function resolveDbPath(overridePath?: string): string {
  const configured = overridePath ?? process.env.TI_DB_PATH ?? './data/ti.sqlite';
  if (configured === ':memory:') return ':memory:';
  return path.isAbsolute(configured)
    ? configured
    : path.resolve(process.cwd(), configured);
}

export function applySchema(db: TiDatabase): void {
  const schemaPath = path.resolve(process.cwd(), 'src/db/schema.sql');
  const sql = fs.readFileSync(schemaPath, 'utf8');
  db.exec(sql);

  // Idempotent migration for existing databases created prior to iocs.stack_tags_json
  const iocCols = db.prepare(`PRAGMA table_info(iocs)`).all<{ name: string }>();
  if (iocCols.length > 0 && !iocCols.some((col) => col.name === 'stack_tags_json')) {
    db.exec(`ALTER TABLE iocs ADD COLUMN stack_tags_json TEXT NOT NULL DEFAULT '[]';`);
  }
}

export function createDatabase(overridePath?: string): TiDatabase {
  const dbPath = resolveDbPath(overridePath);
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }

  const db = new TiDatabase(dbPath);
  if (dbPath !== ':memory:') {
    db.pragma('journal_mode = WAL');
  }
  db.pragma('synchronous = NORMAL');
  db.pragma('foreign_keys = ON');
  db.pragma('busy_timeout = 5000');
  db.pragma('temp_store = MEMORY');
  db.pragma('cache_size = -32000');

  applySchema(db);
  return db;
}

export function getDb(): TiDatabase {
  const targetPath = resolveDbPath();
  if (singletonDb && singletonDbPath === targetPath) {
    return singletonDb;
  }
  if (singletonDb) {
    try {
      singletonDb.close();
    } catch {
      // ignore close errors
    }
  }
  singletonDb = createDatabase(targetPath);
  singletonDbPath = targetPath;
  return singletonDb;
}

export function resetDbSingleton(): void {
  if (singletonDb) {
    try {
      singletonDb.close();
    } catch {
      // ignore
    }
    singletonDb = null;
    singletonDbPath = null;
  }
}
