import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Pool, type PoolClient } from 'pg';
import type { RuntimeStatusDTO } from '../../shared/types.ts';

export interface DbExecutor {
  dialect: 'postgres' | 'sqlite';
  get<T = Record<string, unknown>>(sql: string, ...params: unknown[]): Promise<T | undefined>;
  all<T = Record<string, unknown>>(sql: string, ...params: unknown[]): Promise<T[]>;
  run(sql: string, ...params: unknown[]): Promise<{ changes: number }>;
  exec(sql: string): Promise<void>;
}

let pgPool: Pool | null = null;
let sqliteDb: DatabaseSync | null = null;

export function getSupabaseDbUrl(): string | null {
  const url = process.env.SUPABASE_DB_URL?.trim();
  return url ? url : null;
}

export function isSupabaseDbConfigured(): boolean {
  return Boolean(getSupabaseDbUrl());
}

export function isSupabaseStorageConfigured(): boolean {
  return Boolean(process.env.SUPABASE_URL?.trim() && process.env.SUPABASE_SERVICE_ROLE_KEY?.trim());
}

export function isLocalFallbackAllowed(): boolean {
  return process.env.NODE_ENV !== 'production' || process.env.STP_ALLOW_LOCAL_FALLBACK === 'true';
}

export function assertPersistenceConfiguration(): void {
  if (isLocalFallbackAllowed()) {
    return;
  }
  const missing: string[] = [];
  if (!isSupabaseDbConfigured()) {
    missing.push('SUPABASE_DB_URL');
  }
  if (!process.env.SUPABASE_URL?.trim()) {
    missing.push('SUPABASE_URL');
  }
  if (!process.env.SUPABASE_SERVICE_ROLE_KEY?.trim()) {
    missing.push('SUPABASE_SERVICE_ROLE_KEY');
  }
  if (missing.length > 0) {
    throw new Error(
      `Production mode refuses to fall back to temporary local SQLite/disk storage. Missing required Supabase environment variables: ${missing.join(
        ', '
      )}. Set these variables or explicitly set STP_ALLOW_LOCAL_FALLBACK=true only for ephemeral non-production testing.`
    );
  }
}

export function getRuntimeStatus(): RuntimeStatusDTO {
  const pgConfigured = isSupabaseDbConfigured();
  const storageConfigured = isSupabaseStorageConfigured();
  const bucket = process.env.SUPABASE_STORAGE_BUCKET?.trim() || 'stp-archives';
  return {
    architecture: 'api_only',
    databaseMode: pgConfigured ? 'supabase_postgres' : 'local_sqlite_unconfigured',
    storageMode: storageConfigured ? 'supabase_storage' : 'local_temp_unconfigured',
    supabaseDbConfigured: pgConfigured,
    supabaseStorageConfigured: storageConfigured,
    productionPersistenceEnforced: !isLocalFallbackAllowed(),
    storageBucket: storageConfigured ? bucket : null,
  };
}

export function getDbPath(): string {
  if (process.env.STP_DB_PATH) {
    return process.env.STP_DB_PATH;
  }
  if (process.env.VERCEL || process.env.VERCEL_ENV) {
    return path.join(os.tmpdir(), 'stp-data', 'stp.db');
  }
  return path.resolve(process.cwd(), 'data', 'stp.db');
}

/**
 * Converts `?` placeholders to PostgreSQL `$1, $2, ...` while ignoring single-quoted string literals.
 */
function toPgPlaceholders(sql: string): string {
  let out = '';
  let idx = 1;
  let inSingleQuote = false;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (ch === "'") {
      if (inSingleQuote && sql[i + 1] === "'") {
        out += "''";
        i += 1;
        continue;
      }
      inSingleQuote = !inSingleQuote;
      out += ch;
      continue;
    }
    if (ch === '?' && !inSingleQuote) {
      out += `$${idx}`;
      idx += 1;
    } else {
      out += ch;
    }
  }
  return out;
}

function normalizeSqlParams(params: unknown[]): Array<string | number | Uint8Array | null> {
  return params.map((p) => {
    if (p === undefined) return null;
    if (typeof p === 'boolean') return p ? 1 : 0;
    if (p instanceof Uint8Array || typeof p === 'string' || typeof p === 'number' || p === null) {
      return p;
    }
    return String(p);
  });
}

function getPgPool(): Pool {
  if (pgPool) return pgPool;
  const connectionString = getSupabaseDbUrl();
  if (!connectionString) {
    throw new Error('SUPABASE_DB_URL is not configured.');
  }
  pgPool = new Pool({
    connectionString,
    ssl: connectionString.includes('localhost') || connectionString.includes('127.0.0.1')
      ? false
      : { rejectUnauthorized: false },
    max: 10,
  });
  return pgPool;
}

function getSqliteInstance(): DatabaseSync {
  if (sqliteDb) return sqliteDb;
  const dbPath = getDbPath();
  if (dbPath !== ':memory:') {
    const dir = path.dirname(dbPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
    }
  }
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA busy_timeout = 5000;');
  sqliteDb = db;
  return db;
}

function wrapPgClient(client: Pool | PoolClient): DbExecutor {
  return {
    dialect: 'postgres',
    async get<T = Record<string, unknown>>(sql: string, ...params: unknown[]): Promise<T | undefined> {
      const res = await client.query(toPgPlaceholders(sql), normalizeSqlParams(params));
      return (res.rows[0] as T | undefined) ?? undefined;
    },
    async all<T = Record<string, unknown>>(sql: string, ...params: unknown[]): Promise<T[]> {
      const res = await client.query(toPgPlaceholders(sql), normalizeSqlParams(params));
      return res.rows as T[];
    },
    async run(sql: string, ...params: unknown[]): Promise<{ changes: number }> {
      const res = await client.query(toPgPlaceholders(sql), normalizeSqlParams(params));
      return { changes: res.rowCount ?? 0 };
    },
    async exec(sql: string): Promise<void> {
      await client.query(sql);
    },
  };
}

function wrapSqlite(db: DatabaseSync): DbExecutor {
  return {
    dialect: 'sqlite',
    async get<T = Record<string, unknown>>(sql: string, ...params: unknown[]): Promise<T | undefined> {
      const row = db.prepare(sql).get(...normalizeSqlParams(params)) as T | undefined;
      return row;
    },
    async all<T = Record<string, unknown>>(sql: string, ...params: unknown[]): Promise<T[]> {
      return db.prepare(sql).all(...normalizeSqlParams(params)) as T[];
    },
    async run(sql: string, ...params: unknown[]): Promise<{ changes: number }> {
      const res = db.prepare(sql).run(...normalizeSqlParams(params));
      return { changes: Number(res.changes) };
    },
    async exec(sql: string): Promise<void> {
      db.exec(sql);
    },
  };
}

export function getDb(): DbExecutor {
  if (isSupabaseDbConfigured()) {
    return wrapPgClient(getPgPool());
  }
  return wrapSqlite(getSqliteInstance());
}

export async function closeDb(): Promise<void> {
  if (pgPool) {
    await pgPool.end();
    pgPool = null;
  }
  if (sqliteDb) {
    sqliteDb.close();
    sqliteDb = null;
  }
}

export async function verifyDatabaseConnection(): Promise<void> {
  if (!isSupabaseDbConfigured()) {
    if (!isLocalFallbackAllowed()) {
      throw new Error('SUPABASE_DB_URL is required in production mode.');
    }
    return;
  }
  const pool = getPgPool();
  await pool.query('SELECT 1');
}

export async function withTransaction<T>(fn: (tx: DbExecutor) => Promise<T>): Promise<T> {
  if (isSupabaseDbConfigured()) {
    const client = await getPgPool().connect();
    try {
      await client.query('BEGIN');
      const result = await fn(wrapPgClient(client));
      await client.query('COMMIT');
      return result;
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // ignore rollback failure
      }
      throw err;
    } finally {
      client.release();
    }
  }

  const db = getSqliteInstance();
  db.exec('BEGIN IMMEDIATE;');
  try {
    const result = await fn(wrapSqlite(db));
    db.exec('COMMIT;');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK;');
    } catch {
      // ignore rollback failure
    }
    throw err;
  }
}
