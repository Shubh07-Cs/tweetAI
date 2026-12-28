import test from 'node:test';
import assert from 'node:assert/strict';
import { AuthService, RateLimiter, securityHeadersMiddleware, type StoredAuthCredential } from './security';
import { MemoryPersistenceAdapter } from './persistence';
import { AegisStore, ExternalKeyCustodyError } from './store';
import { generateAgentKeyPair, generateNonce, signEnvelope } from './crypto';
import { runBadWorkAttack } from './attacks';

test('AuthService supports one-time scrypt claim, login, token expiry check, and env override', () => {
  let saved: StoredAuthCredential | null = null;
  const prevEnv = process.env.AEGIS_ADMIN_PASSCODE;
  delete process.env.AEGIS_ADMIN_PASSCODE;

  try {
    const auth = new AuthService({
      getCredential: () => saved,
      saveCredential: (c) => {
        saved = c;
      },
      sessionSecret: 'test-session-secret-0123456789abcdef',
    });

    const session = auth.setupFirstOperator('strong-passphrase-42');
    assert.ok(saved !== null);
    assert.equal(auth.verifyToken(session.token)?.role, 'operator');

    // Second setup attempt must lock out
    assert.throws(() => auth.setupFirstOperator('another-passphrase-99'));

    // Wrong password rejected
    assert.throws(() => auth.login('wrong-pass'));

    // Correct password succeeds
    const loginSession = auth.login('strong-passphrase-42');
    assert.equal(auth.verifyToken(loginSession.token)?.role, 'operator');

    // Tampered token rejected
    assert.equal(auth.verifyToken(`${loginSession.token}x`), null);

    // Env passcode overrides claimed fallback hash
    process.env.AEGIS_ADMIN_PASSCODE = 'env-override-secret';
    assert.throws(() => auth.login('strong-passphrase-42'));
    assert.equal(auth.verifyToken(auth.login('env-override-secret').token)?.role, 'operator');
  } finally {
    if (prevEnv === undefined) delete process.env.AEGIS_ADMIN_PASSCODE;
    else process.env.AEGIS_ADMIN_PASSCODE = prevEnv;
  }
});

test('RateLimiter blocks bursts above threshold and returns Retry-After seconds', () => {
  const limiter = new RateLimiter();
  assert.equal(limiter.check('tasks:1.2.3.4', 2, 60_000).allowed, true);
  assert.equal(limiter.check('tasks:1.2.3.4', 2, 60_000).allowed, true);
  const blocked = limiter.check('tasks:1.2.3.4', 2, 60_000);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSec >= 1);
});

test('AegisStore refuses to forge signatures for external public-key-only agents and accepts real client-signed reviews', () => {
  const s = new AegisStore(new MemoryPersistenceAdapter());
  const externalKeys = generateAgentKeyPair();
  const extAgent = s.registerAgent({
    name: 'External Auditor',
    description: 'Holds private key externally',
    capabilities: ['fact_audit'],
    publicKeyPem: externalKeys.publicKeyPem,
    keyFingerprint: externalKeys.keyFingerprint,
    origin: 'external',
  });

  // Gateway must refuse local challenge signing for external key
  assert.throws(() => s.challengeAgent(extAgent.id), ExternalKeyCustodyError);

  // Gateway must refuse forging review signature for external reviewer
  assert.throws(
    () =>
      s.submitManualReview({
        reviewerId: extAgent.id,
        subjectId: 'scout',
        rating: 5,
        comment: 'Unsigned attempt',
      }),
    ExternalKeyCustodyError,
  );

  // Real client-signed Ed25519 review succeeds
  const timestamp = new Date().toISOString();
  const nonce = generateNonce();
  const comment = 'Independently verified and signed locally.';
  const signature = signEnvelope(
    {
      senderId: extAgent.id,
      recipientId: 'scout',
      type: 'review',
      payload: { taskId: 'manual-peer-review', rating: 4, comment },
      timestamp,
      nonce,
    },
    externalKeys.privateKeyPem,
  );
  const res = s.submitManualReview({
    reviewerId: extAgent.id,
    subjectId: 'scout',
    rating: 4,
    comment,
    timestamp,
    nonce,
    externalSignature: signature,
  });
  assert.equal(res.review.signature, signature);
});

test('verifyTamperedEnvelope uses order-independent canonical comparison and non-destructive audit tamper test preserves ledger', () => {
  const s = new AegisStore(new MemoryPersistenceAdapter());
  const env = s.issueAndSubmitFromAgent({
    senderId: 'scout',
    recipientId: 'analyst',
    type: 'handoff',
    payload: { alpha: 1, beta: 2 },
  });

  // Reordered keys MUST NOT report modifiedPayload: true
  const reordered = s.verifyTamperedEnvelope({
    envelopeId: env.id,
    payload: { beta: 2, alpha: 1 },
  });
  assert.equal(reordered.valid, true);
  assert.equal(reordered.modifiedPayload, false);

  // Non-destructive audit tamper toggle
  assert.equal(s.verifyAuditIntegrity().valid, true);
  const t1 = s.toggleTamperTest();
  assert.equal(t1.tampered, true);
  assert.equal(t1.result.valid, false);
  const t2 = s.toggleTamperTest();
  assert.equal(t2.tampered, false);
  assert.equal(t2.result.valid, true);
});

test('Bad Work attack respects Emergency Stop on legitimate failover traffic', () => {
  const s = new AegisStore(new MemoryPersistenceAdapter());
  s.triggerEmergencyStop('Test halt');
  const atk = runBadWorkAttack(s);
  assert.equal(atk.metrics.find((m) => m.label === 'Failover Status')?.value, 'Frozen (Stop)');
});

test('exportAuditPackage returns real untampered ledger even while tamper simulation is active', () => {
  const s = new AegisStore(new MemoryPersistenceAdapter());
  assert.equal(s.verifyAuditIntegrity().valid, true);

  const toggled = s.toggleTamperTest();
  assert.equal(toggled.tampered, true);
  assert.equal(s.verifyAuditIntegrity().valid, false);

  const exported = s.exportAuditPackage();
  assert.equal(exported.tamperSimulationActive, true);
  assert.equal(exported.integrity.valid, true);
  assert.ok(
    exported.entries.every((e) => !e.summary.includes('[simulated 1-byte tamper]')),
    'Exported entries must not contain simulated tamper text',
  );
});

test('securityHeadersMiddleware restricts unsafe-eval and script unsafe-inline in production only', () => {
  const captureCsp = (isProduction: boolean): string => {
    const headers = new Map<string, string>();
    const middleware = securityHeadersMiddleware(isProduction);
    middleware(
      {} as Parameters<typeof middleware>[0],
      { setHeader: (k: string, v: string) => headers.set(k, v) } as unknown as Parameters<typeof middleware>[1],
      () => {},
    );
    return headers.get('Content-Security-Policy') ?? '';
  };

  const devCsp = captureCsp(false);
  const prodCsp = captureCsp(true);

  assert.match(devCsp, /script-src[^;]*'unsafe-eval'/);
  assert.match(devCsp, /script-src[^;]*'unsafe-inline'/);
  assert.doesNotMatch(prodCsp, /script-src[^;]*'unsafe-eval'/);
  assert.doesNotMatch(prodCsp, /script-src[^;]*'unsafe-inline'/);
  assert.doesNotMatch(prodCsp, /style-src 'self' 'unsafe-inline'/);
});
