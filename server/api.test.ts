import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { createApp, type CreateAppOptions } from './app.ts';
import { generateAgentKeyPair, signEnvelope } from './crypto.ts';
import { AtomicFileAdapter, MemoryPersistenceAdapter } from './persistence.ts';
import { AegisStore } from './store.ts';
import { performWebhookChallenge } from './webhook.ts';

async function withServer(
  store: AegisStore,
  fn: (baseUrl: string, token: string) => Promise<void>,
  options: CreateAppOptions = {},
): Promise<void> {
  const app = createApp(store, { isProduction: false, enableRequestLogging: false, ...options });
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', () => resolve()));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;
  const token = store.auth.issueToken('operator', 'operator').token;

  try {
    await fn(baseUrl, token);
  } finally {
    store.shutdown();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

test('HTTP routes enforce 401 unauthenticated and 404 JSON for unknown /api/*', async () => {
  const store = new AegisStore(new MemoryPersistenceAdapter());
  await withServer(store, async (baseUrl) => {
    const protectedChecks: Array<{ method: string; path: string; body?: object }> = [
      { method: 'POST', path: '/api/tasks/run', body: { topic: 'Solar grid storage', mode: 'simulated' } },
      { method: 'POST', path: '/api/agents/register', body: {} },
      { method: 'POST', path: '/api/agents/scout/status', body: { status: 'paused' } },
      { method: 'POST', path: '/api/attacks/impersonation' },
      { method: 'POST', path: '/api/audit/tamper-test' },
      { method: 'POST', path: '/api/network/stop' },
      { method: 'GET', path: '/api/audit/export' },
      { method: 'GET', path: '/api/stream/operator' },
    ];

    for (const check of protectedChecks) {
      const res = await fetch(`${baseUrl}${check.path}`, {
        method: check.method,
        headers: check.body ? { 'Content-Type': 'application/json' } : undefined,
        body: check.body ? JSON.stringify(check.body) : undefined,
      });
      assert.equal(res.status, 401, `Expected 401 for ${check.method} ${check.path}, got ${res.status}`);
    }

    const notFound = await fetch(`${baseUrl}/api/does-not-exist`);
    assert.equal(notFound.status, 404);
    assert.match(notFound.headers.get('content-type') ?? '', /application\/json/i);
    const nfJson = (await notFound.json()) as { error?: string };
    assert.equal(nfJson.error, 'API endpoint not found.');
  });
});

test('Public vs operator /api/state separation redacts internal metadata when unauthenticated', async () => {
  const store = new AegisStore(new MemoryPersistenceAdapter());
  const extKeys = generateAgentKeyPair();
  store.registerAgent({
    name: 'PrivateHookAgent',
    description: 'External agent with secret webhook URL',
    capabilities: ['fact_audit'],
    publicKeyPem: extKeys.publicKeyPem,
    keyFingerprint: extKeys.keyFingerprint,
    origin: 'external',
    webhookUrl: 'https://hooks.example.org/secret-endpoint',
  });

  await withServer(store, async (baseUrl, token) => {
    const pubRes = await fetch(`${baseUrl}/api/state`);
    assert.equal(pubRes.status, 200);
    const pub = (await pubRes.json()) as Record<string, unknown> & {
      agents: Array<{ name: string; webhookUrl?: string }>;
      auditLog: unknown[];
      envelopes: unknown[];
      reviews: unknown[];
      attackHistory: unknown[];
    };
    assert.equal(pub.accessScope, 'public');
    assert.equal(pub.auditLog.length, 0);
    assert.equal(pub.envelopes.length, 0);
    assert.equal(pub.reviews.length, 0);
    assert.equal(pub.attackHistory.length, 0);
    assert.equal(pub.persistenceMode, undefined);
    assert.equal(pub.agents.find((a) => a.name === 'PrivateHookAgent')?.webhookUrl, undefined);

    const opRes = await fetch(`${baseUrl}/api/state`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(opRes.status, 200);
    const op = (await opRes.json()) as Record<string, unknown> & {
      agents: Array<{ name: string; webhookUrl?: string }>;
      auditLog: unknown[];
    };
    assert.equal(op.accessScope, 'operator');
    assert.ok(op.auditLog.length > 0);
    assert.equal(op.agents.find((a) => a.name === 'PrivateHookAgent')?.webhookUrl, 'https://hooks.example.org/secret-endpoint');
  });
});

test('External key custody returns 409 without webhook and succeeds via signed webhook challenge', async () => {
  const store = new AegisStore(new MemoryPersistenceAdapter());
  const noHookKeys = generateAgentKeyPair();
  const hookKeys = generateAgentKeyPair();

  const noHookAgent = store.registerAgent({
    name: 'NoHookExternal',
    description: 'Public key only',
    capabilities: ['fact_audit'],
    publicKeyPem: noHookKeys.publicKeyPem,
    keyFingerprint: noHookKeys.keyFingerprint,
    origin: 'external',
  });

  const hookAgent = store.registerAgent({
    name: 'HookExternal',
    description: 'Supports signed webhook challenge-response',
    capabilities: ['fact_audit'],
    publicKeyPem: hookKeys.publicKeyPem,
    keyFingerprint: hookKeys.keyFingerprint,
    origin: 'external',
    webhookUrl: 'https://hook-agent.example.org/challenge',
  });

  const webhookOverrides: CreateAppOptions['webhookOverrides'] = {
    resolveHost: async () => ({ valid: true, resolvedAddresses: ['93.184.216.34'] }),
    fetchImpl: async (_url, init) => {
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        agentId: string;
        challengeNonce: string;
        timestamp: string;
        purpose: string;
      };
      const signature = signEnvelope(
        {
          senderId: reqBody.agentId,
          recipientId: 'gateway',
          type: 'attack_probe',
          payload: {
            protocol: 'aegis-challenge-v1',
            challengeNonce: reqBody.challengeNonce,
            purpose: reqBody.purpose,
          },
          timestamp: reqBody.timestamp,
          nonce: reqBody.challengeNonce,
        },
        hookKeys.privateKeyPem,
      );
      return new Response(
        JSON.stringify({ signature, timestamp: reqBody.timestamp, nonce: reqBody.challengeNonce }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    },
  };

  await withServer(
    store,
    async (baseUrl, token) => {
      const headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };

      // 409 without webhook
      const res409 = await fetch(`${baseUrl}/api/agents/${noHookAgent.id}/challenge`, {
        method: 'POST',
        headers,
      });
      assert.equal(res409.status, 409);
      const body409 = (await res409.json()) as { code?: string };
      assert.equal(body409.code, 'EXTERNAL_KEY_CUSTODY');

      // 409 unsigned review from external agent
      const rev409 = await fetch(`${baseUrl}/api/reviews`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          reviewerId: noHookAgent.id,
          subjectId: 'scout',
          rating: 5,
          comment: 'Missing external signature',
        }),
      });
      assert.equal(rev409.status, 409);

      // 200 signed webhook challenge passes
      const resOk = await fetch(`${baseUrl}/api/agents/${hookAgent.id}/challenge`, {
        method: 'POST',
        headers,
      });
      assert.equal(resOk.status, 200);
      const bodyOk = (await resOk.json()) as { challenge: { passed: boolean; envelope: { verification: string } } };
      assert.equal(bodyOk.challenge.passed, true);
      assert.equal(bodyOk.challenge.envelope.verification, 'valid');
    },
    { webhookOverrides },
  );
});

test('performWebhookChallenge blocks HTTP 30x redirects to prevent SSRF bypasses', async () => {
  const kp = generateAgentKeyPair();
  const outcome = await performWebhookChallenge({
    agentId: 'ext-redirect',
    publicKeyPem: kp.publicKeyPem,
    keyFingerprint: kp.keyFingerprint,
    webhookUrl: 'https://agent.example.org/challenge',
    challengeNonce: 'nonce-abc',
    resolveHost: async () => ({ valid: true, resolvedAddresses: ['93.184.216.34'] }),
    fetchImpl: async () => new Response(null, { status: 302, headers: { Location: 'http://127.0.0.1/admin' } }),
  });
  assert.equal(outcome.passed, false);
  assert.match(outcome.reason, /redirect/i);
});

test('POST /api/auth/login enforces 429 rate limiting with Retry-After', async () => {
  const store = new AegisStore(new MemoryPersistenceAdapter());
  store.auth.setupFirstOperator('test-operator-passphrase');

  await withServer(store, async (baseUrl) => {
    let saw429 = false;
    let retryAfter = '';
    for (let i = 0; i < 15; i += 1) {
      const res = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ passphrase: 'wrong' }),
      });
      if (res.status === 429) {
        saw429 = true;
        retryAfter = res.headers.get('retry-after') ?? '';
        break;
      }
    }
    assert.equal(saw429, true);
    assert.ok(Number(retryAfter) >= 1);
  });
});

test('SSE stream cleans up disconnected clients cleanly', async () => {
  const store = new AegisStore(new MemoryPersistenceAdapter());
  await withServer(store, async (baseUrl) => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/stream`, { signal: controller.signal });
    assert.equal(res.status, 200);
    assert.equal(store.getSseClientCount('public'), 1);

    controller.abort();
    await new Promise((resolve) => setTimeout(resolve, 60));
    assert.equal(store.getSseClientCount('public'), 0);
  });
});

test('Disk restart hydration preserves agents, tasks, and Ed25519-signed audit chain', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-hydrate-'));
  const statePath = path.join(tmpDir, 'state.json');

  try {
    const store1 = new AegisStore(new AtomicFileAdapter(statePath, 10));
    const extKeys = generateAgentKeyPair();
    const added = store1.registerAgent({
      name: 'PersistedAgent',
      description: 'Must survive restart',
      capabilities: ['fact_audit'],
      publicKeyPem: extKeys.publicKeyPem,
      keyFingerprint: extKeys.keyFingerprint,
      origin: 'external',
    });
    store1.flushPersistence();

    const store2 = new AegisStore(new AtomicFileAdapter(statePath, 10));
    assert.equal(store2.getPublicAgent(added.id)?.name, 'PersistedAgent');
    assert.equal(store2.verifyAuditIntegrity().valid, true);
    assert.equal(store2.verifyAuditIntegrity().signaturesVerified, true);
    store1.shutdown();
    store2.shutdown();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Concurrent /api/tasks/run requests execute cleanly without corrupting audit chain', async () => {
  const store = new AegisStore(new MemoryPersistenceAdapter());
  await withServer(store, async (baseUrl, token) => {
    const headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
    const [r1, r2] = await Promise.all([
      fetch(`${baseUrl}/api/tasks/run`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ topic: 'Solar electricity capacity growth', mode: 'simulated' }),
      }),
      fetch(`${baseUrl}/api/tasks/run`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ topic: 'Post-quantum cryptography RSA-2048', mode: 'simulated' }),
      }),
    ]);

    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(store.verifyAuditIntegrity().valid, true);
    const snap = store.getSnapshot();
    assert.equal(snap.tasks.length, 2);
  });
});

test('POST /api/auth/change-passphrase rotates credential securely and rejects wrong current passphrase', async () => {
  const store = new AegisStore(new MemoryPersistenceAdapter());
  const prevEnv = process.env.AEGIS_ADMIN_PASSCODE;
  delete process.env.AEGIS_ADMIN_PASSCODE;

  try {
    const initialSession = store.auth.setupFirstOperator('old-passphrase-1');
    await withServer(store, async (baseUrl) => {
      const headers = {
        Authorization: `Bearer ${initialSession.token}`,
        'Content-Type': 'application/json',
      };

      const wrongCurrent = await fetch(`${baseUrl}/api/auth/change-passphrase`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ currentPassphrase: 'wrong-password', newPassphrase: 'new-passphrase-2' }),
      });
      assert.equal(wrongCurrent.status, 401);

      const okRes = await fetch(`${baseUrl}/api/auth/change-passphrase`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ currentPassphrase: 'old-passphrase-1', newPassphrase: 'new-passphrase-2' }),
      });
      assert.equal(okRes.status, 200);

      const oldLogin = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ passphrase: 'old-passphrase-1' }),
      });
      assert.equal(oldLogin.status, 401);

      const newLogin = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ passphrase: 'new-passphrase-2' }),
      });
      assert.equal(newLogin.status, 200);
    });
  } finally {
    if (prevEnv === undefined) delete process.env.AEGIS_ADMIN_PASSCODE;
    else process.env.AEGIS_ADMIN_PASSCODE = prevEnv;
  }
});
