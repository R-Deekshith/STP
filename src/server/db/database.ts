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

export function buildPgPoolConfig(
  rawConnectionString: string,
  options: { serverless?: boolean } = {}
): {
  host: string;
  port: number;
  user: string;
  password: string;
  database: string;
  ssl: false | { rejectUnauthorized: boolean };
  max: number;
  idleTimeoutMillis: number;
  connectionTimeoutMillis: number;
  maxUses: number;
} {
  const trimmed = rawConnectionString.trim();
  const schemeMatch = /^postgres(?:ql)?:\/\/(.+)$/i.exec(trimmed);
  if (!schemeMatch) {
    throw new Error('SUPABASE_DB_URL must start with postgresql:// or postgres://.');
  }

  // Split at the LAST '@' so unencoded '@' or '#' inside passwords does not break host parsing
  const body = schemeMatch[1];
  const lastAtIdx = body.lastIndexOf('@');
  if (lastAtIdx === -1) {
    throw new Error('SUPABASE_DB_URL is missing credentials or host separator ("@").');
  }

  const credsPart = body.slice(0, lastAtIdx);
  const targetPart = body.slice(lastAtIdx + 1);
  const firstColonIdx = credsPart.indexOf(':');
  if (firstColonIdx === -1) {
    throw new Error('SUPABASE_DB_URL is missing username:password credentials.');
  }

  const rawUser = credsPart.slice(0, firstColonIdx);
  const rawPassword = credsPart.slice(firstColonIdx + 1);

  let user = rawUser;
  try {
    user = decodeURIComponent(rawUser);
  } catch {
    // keep raw user
  }

  let password = rawPassword;
  try {
    password = decodeURIComponent(rawPassword);
  } catch {
    // keep raw password if '%' is literal rather than percent-encoded
  }

  if (
    /\[your[-_ ]?password\]/i.test(rawPassword) ||
    /\[password\]/i.test(rawPassword) ||
    /^your[-_ ]?password$/i.test(password.trim())
  ) {
    throw new Error(
      'SUPABASE_DB_URL still contains the [YOUR-PASSWORD] placeholder. Replace [YOUR-PASSWORD] (including brackets) with your Supabase database password.'
    );
  }

  // Parse host[:port][/database][?query]
  const qIdx = targetPart.indexOf('?');
  const hostAndDb = qIdx === -1 ? targetPart : targetPart.slice(0, qIdx);
  const queryPart = qIdx === -1 ? '' : targetPart.slice(qIdx + 1);
  const slashIdx = hostAndDb.indexOf('/');
  const hostPort = slashIdx === -1 ? hostAndDb : hostAndDb.slice(0, slashIdx);
  const databaseRaw = slashIdx === -1 ? 'postgres' : hostAndDb.slice(slashIdx + 1) || 'postgres';
  const database = databaseRaw.trim() || 'postgres';

  let host = hostPort;
  let port = 5432;
  const ipv6Match = /^\[([^\]]+)\](?::(\d+))?$/.exec(hostPort);
  if (ipv6Match) {
    host = ipv6Match[1];
    if (ipv6Match[2]) port = Number.parseInt(ipv6Match[2], 10);
  } else {
    const colonIdx = hostPort.lastIndexOf(':');
    if (colonIdx !== -1) {
      host = hostPort.slice(0, colonIdx);
      const parsedPort = Number.parseInt(hostPort.slice(colonIdx + 1), 10);
      if (Number.isFinite(parsedPort) && parsedPort > 0) {
        port = parsedPort;
      }
    }
  }

  if (!host) {
    throw new Error('SUPABASE_DB_URL is missing a valid PostgreSQL host.');
  }

  const searchParams = new URLSearchParams(queryPart);
  const sslMode = searchParams.get('sslmode')?.toLowerCase();
  const isLocal = host === 'localhost' || host === '127.0.0.1';
  const ssl = isLocal || sslMode === 'disable' ? false : { rejectUnauthorized: false };

  // Vercel functions are short-lived and horizontally scaled. Keep one
  // connection per instance so aggregate connections cannot exhaust a small
  // Supabase Session Pooler. Local/long-lived servers retain the larger pool.
  const serverless = options.serverless ?? Boolean(process.env.VERCEL || process.env.VERCEL_ENV);
  return {
    host,
    port,
    user,
    password,
    database,
    ssl,
    max: serverless ? 1 : 10,
    idleTimeoutMillis: 5_000,
    connectionTimeoutMillis: 5_000,
    maxUses: 7_500,
  };
}

function getPgPool(): Pool {
  if (pgPool) return pgPool;
  const connectionString = getSupabaseDbUrl();
  if (!connectionString) {
    throw new Error('SUPABASE_DB_URL is not configured.');
  }
  const config = buildPgPoolConfig(connectionString);
  pgPool = new Pool(config);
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
  const rawUrl = getSupabaseDbUrl()!;
  const parsed = buildPgPoolConfig(rawUrl);
  const pool = getPgPool();
  try {
    await pool.query('SELECT 1');
  } catch (err) {
    await closeDb().catch(() => {});
    const rawMsg = err instanceof Error ? err.message : String(err);
    const pgCode = (err as { code?: string })?.code;
    if (pgCode === '28P01' || /password authentication failed/i.test(rawMsg)) {
      if (parsed.host.includes('pooler.supabase.com') && parsed.user === 'postgres') {
        throw new Error(
          'Supabase PostgreSQL authentication failed ("password authentication failed for user \\"postgres\\""). When connecting via a Supabase Pooler host (*.pooler.supabase.com), the username in SUPABASE_DB_URL must be "postgres.<project-ref>" (not plain "postgres"), and remove any brackets around [YOUR-PASSWORD].'
        );
      }
      throw new Error(
        `Supabase PostgreSQL authentication failed for user "${parsed.user}". Verify your database password in Supabase Project Settings -> Database, ensure [YOUR-PASSWORD] brackets are removed, and update SUPABASE_DB_URL.`
      );
    }
    throw err;
  }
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
