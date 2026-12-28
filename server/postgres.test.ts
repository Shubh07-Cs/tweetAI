import test from 'node:test';
import assert from 'node:assert/strict';
import {
  POSTGRES_SCHEMA_SQL,
  PostgresPersistenceAdapter,
  type PostgresClientLike,
  type PostgresPoolLike,
} from './postgres.ts';
import { AegisStore, type PersistedState } from './store.ts';

function createMockPool(options?: { failOnInsert?: boolean }) {
  const queries: Array<{ text: string; values?: unknown[] }> = [];
  let storedPayload: PersistedState | null = null;
  let released = 0;

  const client: PostgresClientLike = {
    async query(text: string, values?: unknown[]) {
      queries.push({ text, values });
      if (options?.failOnInsert && text.includes('INSERT INTO aegis_state')) {
        throw new Error('simulated postgres write failure');
      }
      if (text.includes('INSERT INTO aegis_state') && values?.[1]) {
        storedPayload = JSON.parse(String(values[1])) as PersistedState;
      }
      if (text.includes('DELETE FROM aegis_state')) {
        storedPayload = null;
      }
      return { rows: [] };
    },
    release() {
      released += 1;
    },
  };

  const pool: PostgresPoolLike = {
    async query<R = Record<string, unknown>>(text: string, values?: unknown[]) {
      queries.push({ text, values });
      if (text.includes('SELECT payload FROM aegis_state')) {
        return {
          rows: storedPayload ? ([{ payload: storedPayload }] as unknown as R[]) : [],
        };
      }
      return { rows: [] };
    },
    async connect() {
      return client;
    },
    async end() {
      // no-op
    },
  };

  return { pool, queries, getStored: () => storedPayload, getReleased: () => released };
}

test('PostgresPersistenceAdapter initializes schema, persists transactionally, and hydrates AegisStore', async () => {
  const mock = createMockPool();
  const adapter = new PostgresPersistenceAdapter<PersistedState>({
    pool: mock.pool,
    debounceMs: 5,
  });

  await adapter.init();
  assert.equal(mock.queries[0].text, POSTGRES_SCHEMA_SQL);
  assert.match(POSTGRES_SCHEMA_SQL, /CREATE TABLE IF NOT EXISTS aegis_state/);
  assert.match(POSTGRES_SCHEMA_SQL, /CREATE TABLE IF NOT EXISTS aegis_audit_entries/);
  assert.match(POSTGRES_SCHEMA_SQL, /CREATE TABLE IF NOT EXISTS aegis_nonces/);

  // Empty DB returns null
  assert.equal(await adapter.loadAsync(), null);
  assert.equal(adapter.describe(), 'postgresql');

  // Seed store and flush to Postgres
  const store1 = new AegisStore(adapter, null);
  store1.issueAndSubmitFromAgent({
    senderId: 'scout',
    recipientId: 'analyst',
    type: 'handoff',
    payload: { topic: 'Postgres durability check' },
  });
  await adapter.flushAsync();

  const txStatements = mock.queries.map((q) => q.text.trim());
  assert.ok(txStatements.includes('BEGIN'));
  assert.ok(txStatements.some((s) => s.includes('INSERT INTO aegis_state')));
  assert.ok(txStatements.some((s) => s.includes('INSERT INTO aegis_audit_entries')));
  assert.ok(txStatements.some((s) => s.includes('INSERT INTO aegis_nonces')));
  assert.ok(txStatements.includes('COMMIT'));
  assert.equal(mock.getReleased(), 1);

  // Hydrate fresh store instance from Postgres snapshot
  const hydratedState = await adapter.loadAsync();
  assert.ok(hydratedState !== null);
  const store2 = new AegisStore(adapter, hydratedState);
  assert.equal(store2.verifyAuditIntegrity().valid, true);
  assert.equal(store2.verifyAuditIntegrity().signaturesVerified, true);
  assert.ok(store2.getSnapshot().envelopes.length >= 1);

  // Clear truncates all three tables transactionally
  await adapter.clearAsync();
  assert.equal(await adapter.loadAsync(), null);
  assert.ok(mock.queries.some((q) => q.text.includes('DELETE FROM aegis_audit_entries')));
  assert.ok(mock.queries.some((q) => q.text.includes('DELETE FROM aegis_nonces')));

  store1.shutdown();
  store2.shutdown();
});

test('PostgresPersistenceAdapter rolls back transaction and releases client on write failure', async () => {
  const mock = createMockPool({ failOnInsert: true });
  const adapter = new PostgresPersistenceAdapter<PersistedState>({
    pool: mock.pool,
    debounceMs: 5,
  });

  adapter.save({
    version: 2,
    systemKeyPair: { publicKeyPem: '', privateKeyPem: '', keyFingerprint: '' },
    agents: [],
    tasks: [],
    activeTaskId: null,
    envelopes: [],
    reviews: [],
    audit: { entries: [], anchorPrevHash: '0'.repeat(64), startIndex: 0, checkpoints: [] },
    attackHistory: [],
    usedNonces: [],
    networkStopped: false,
    authCredential: null,
  });

  await assert.rejects(() => adapter.flushAsync(), /simulated postgres write failure/);
  const txStatements = mock.queries.map((q) => q.text.trim());
  assert.ok(txStatements.includes('BEGIN'));
  assert.ok(txStatements.includes('ROLLBACK'));
  assert.ok(!txStatements.includes('COMMIT'));
  assert.equal(mock.getReleased(), 1);
});

test('PostgresPersistenceAdapter requires DATABASE_URL when no pool is injected', () => {
  const prev = process.env.DATABASE_URL;
  delete process.env.DATABASE_URL;
  try {
    assert.throws(() => new PostgresPersistenceAdapter(), /DATABASE_URL is required/);
  } finally {
    if (prev !== undefined) process.env.DATABASE_URL = prev;
  }
});
