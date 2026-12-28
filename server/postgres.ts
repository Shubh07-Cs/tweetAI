import { Pool, type PoolClient, type PoolConfig } from 'pg';
import type { PersistenceAdapter } from './persistence.ts';

export interface PostgresQueryResult<R = Record<string, unknown>> {
  rows: R[];
}

export interface PostgresClientLike {
  query<R = Record<string, unknown>>(text: string, values?: unknown[]): Promise<PostgresQueryResult<R>>;
  release(): void;
}

export interface PostgresPoolLike {
  query<R = Record<string, unknown>>(text: string, values?: unknown[]): Promise<PostgresQueryResult<R>>;
  connect(): Promise<PostgresClientLike>;
  end(): Promise<void>;
}

interface StateWithAuditAndNonces {
  audit?: {
    entries?: Array<{
      index: number;
      id: string;
      prevHash: string;
      entryHash: string;
      entrySignature?: string;
      actorId: string;
      category: string;
      severity: string;
      summary: string;
      details: Record<string, unknown>;
      timestamp: string;
    }>;
  };
  usedNonces?: Array<[string, number]>;
}

export interface PostgresAdapterOptions {
  connectionString?: string;
  ssl?: boolean | { rejectUnauthorized: boolean };
  debounceMs?: number;
  pool?: PostgresPoolLike;
}

export const POSTGRES_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS aegis_state (
  id TEXT PRIMARY KEY,
  version INTEGER NOT NULL DEFAULT 2,
  payload JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aegis_audit_entries (
  entry_index BIGINT PRIMARY KEY,
  entry_id TEXT NOT NULL UNIQUE,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  entry_signature TEXT,
  actor_id TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL,
  summary TEXT NOT NULL,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_aegis_audit_created_at
  ON aegis_audit_entries (created_at DESC);

CREATE TABLE IF NOT EXISTS aegis_nonces (
  nonce TEXT PRIMARY KEY,
  seen_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_aegis_nonces_seen_at
  ON aegis_nonces (seen_at);
`;

const PRIMARY_STATE_ID = 'primary';

function resolveSslOption(raw?: string): PoolConfig['ssl'] {
  if (!raw) return undefined;
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'disable' || normalized === 'false' || normalized === '0') {
    return false;
  }
  if (normalized === 'no-verify') {
    return { rejectUnauthorized: false };
  }
  return { rejectUnauthorized: true };
}

/**
 * Durable PostgreSQL / Cloud SQL persistence adapter implementing PersistenceAdapter<T>.
 * - Persists the full versioned JSONB snapshot in `aegis_state` inside a transaction.
 * - Also mirrors audit entries into `aegis_audit_entries` (append-only via ON CONFLICT DO NOTHING)
 *   and nonces into `aegis_nonces` for cross-replica durability and SQL auditability.
 * - Designed to be hydrated asynchronously via `init()` + `loadAsync()` before HTTP listen.
 */
export class PostgresPersistenceAdapter<T extends object> implements PersistenceAdapter<T> {
  private readonly pool: PostgresPoolLike;
  private readonly ownsPool: boolean;
  private readonly debounceMs: number;
  private cachedState: T | null = null;
  private pendingState: T | null = null;
  private writeTimer: NodeJS.Timeout | null = null;
  private inFlightFlush: Promise<void> | null = null;

  constructor(options: PostgresAdapterOptions = {}) {
    this.debounceMs = options.debounceMs ?? 150;
    if (options.pool) {
      this.pool = options.pool;
      this.ownsPool = false;
    } else {
      const connectionString = options.connectionString ?? process.env.DATABASE_URL?.trim();
      if (!connectionString) {
        throw new Error('DATABASE_URL is required to initialize PostgresPersistenceAdapter.');
      }
      const config: PoolConfig = {
        connectionString,
        max: 10,
        idleTimeoutMillis: 30_000,
        connectionTimeoutMillis: 10_000,
        ssl: options.ssl ?? resolveSslOption(process.env.PG_SSL),
      };
      this.pool = new Pool(config) as unknown as PostgresPoolLike;
      this.ownsPool = true;
    }
  }

  public describe(): string {
    return 'postgresql';
  }

  public async init(): Promise<void> {
    await this.pool.query(POSTGRES_SCHEMA_SQL);
  }

  public async loadAsync(): Promise<T | null> {
    const res = await this.pool.query<{ payload: T }>(
      'SELECT payload FROM aegis_state WHERE id = $1 LIMIT 1',
      [PRIMARY_STATE_ID],
    );
    const payload = res.rows[0]?.payload ?? null;
    this.cachedState = payload;
    return payload;
  }

  /**
   * Synchronous read of the pre-hydrated snapshot (call `loadAsync()` during server bootstrap first).
   */
  public load(): T | null {
    return this.cachedState;
  }

  public save(state: T): void {
    this.cachedState = state;
    this.pendingState = state;
    if (this.writeTimer) {
      return;
    }
    this.writeTimer = setTimeout(() => {
      this.flush();
    }, this.debounceMs);
    this.writeTimer.unref?.();
  }

  public flush(): void {
    if (this.writeTimer) {
      clearTimeout(this.writeTimer);
      this.writeTimer = null;
    }
    void this.flushAsync().catch((err) => {
      console.error(
        JSON.stringify({
          level: 'error',
          event: 'postgres_flush_failed',
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    });
  }

  public async flushAsync(): Promise<void> {
    if (this.writeTimer) {
      clearTimeout(this.writeTimer);
      this.writeTimer = null;
    }
    if (this.inFlightFlush) {
      await this.inFlightFlush;
    }
    if (this.pendingState === null) {
      return;
    }
    const snapshot = this.pendingState;
    this.pendingState = null;

    this.inFlightFlush = this.writeTransaction(snapshot);
    try {
      await this.inFlightFlush;
    } finally {
      this.inFlightFlush = null;
    }
  }

  private async writeTransaction(state: T): Promise<void> {
    const client: PostgresClientLike | PoolClient = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        `INSERT INTO aegis_state (id, version, payload, updated_at)
         VALUES ($1, 2, $2::jsonb, NOW())
         ON CONFLICT (id)
         DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()`,
        [PRIMARY_STATE_ID, JSON.stringify(state)],
      );

      const structured = state as StateWithAuditAndNonces;
      const entries = structured.audit?.entries;
      if (Array.isArray(entries) && entries.length > 0) {
        for (const e of entries) {
          await client.query(
            `INSERT INTO aegis_audit_entries
               (entry_index, entry_id, prev_hash, entry_hash, entry_signature, actor_id, category, severity, summary, details, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11::timestamptz)
             ON CONFLICT (entry_index) DO NOTHING`,
            [
              e.index,
              e.id,
              e.prevHash,
              e.entryHash,
              e.entrySignature ?? null,
              e.actorId,
              e.category,
              e.severity,
              e.summary,
              JSON.stringify(e.details ?? {}),
              e.timestamp,
            ],
          );
        }
      }

      const nonces = structured.usedNonces;
      if (Array.isArray(nonces) && nonces.length > 0) {
        for (const [nonce, seenAt] of nonces) {
          await client.query(
            `INSERT INTO aegis_nonces (nonce, seen_at)
             VALUES ($1, $2)
             ON CONFLICT (nonce) DO NOTHING`,
            [nonce, seenAt],
          );
        }
      }

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  public clear(): void {
    this.cachedState = null;
    this.pendingState = null;
    void this.clearAsync().catch((err) => {
      console.error(
        JSON.stringify({
          level: 'error',
          event: 'postgres_clear_failed',
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    });
  }

  public async clearAsync(): Promise<void> {
    if (this.writeTimer) {
      clearTimeout(this.writeTimer);
      this.writeTimer = null;
    }
    this.cachedState = null;
    this.pendingState = null;
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('DELETE FROM aegis_state WHERE id = $1', [PRIMARY_STATE_ID]);
      await client.query('DELETE FROM aegis_audit_entries');
      await client.query('DELETE FROM aegis_nonces');
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  public async close(): Promise<void> {
    await this.flushAsync();
    if (this.ownsPool) {
      await this.pool.end();
    }
  }
}
