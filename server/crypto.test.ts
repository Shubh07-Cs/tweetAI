import test from 'node:test';
import assert from 'node:assert/strict';
import {
  canonicalizeJson,
  computeAuditHash,
  GENESIS_HASH,
  generateAgentKeyPair,
  generateNonce,
  signEnvelope,
  validateEd25519PublicKeyPem,
  verifyAuditChain,
  verifyEnvelopeSignature,
} from './crypto';
import type { AuditEntry } from '../shared/types';

test('canonicalizeJson produces identical strings regardless of key order', () => {
  const a = canonicalizeJson({ b: 2, a: { d: 4, c: 3 } });
  const b = canonicalizeJson({ a: { c: 3, d: 4 }, b: 2 });
  assert.equal(a, b);
});

test('Ed25519 sign and verify round-trip succeeds and rejects tampering', () => {
  const kp = generateAgentKeyPair();
  const fields = {
    senderId: 'scout',
    recipientId: 'analyst',
    type: 'handoff',
    payload: { topic: 'Solar growth', claimsCount: 3 },
    timestamp: '2026-12-27T12:00:00.000Z',
    nonce: generateNonce(),
  };

  const signature = signEnvelope(fields, kp.privateKeyPem);
  assert.equal(verifyEnvelopeSignature(fields, signature, kp.publicKeyPem), true);

  // Tampering with payload breaks signature verification
  const tampered = { ...fields, payload: { topic: 'Solar growth', claimsCount: 99 } };
  assert.equal(verifyEnvelopeSignature(tampered, signature, kp.publicKeyPem), false);

  // Wrong public key rejects signature
  const other = generateAgentKeyPair();
  assert.equal(verifyEnvelopeSignature(fields, signature, other.publicKeyPem), false);
});

test('validateEd25519PublicKeyPem accepts valid keys and rejects invalid input', () => {
  const kp = generateAgentKeyPair();
  const ok = validateEd25519PublicKeyPem(kp.publicKeyPem);
  assert.equal(ok.valid, true);
  assert.equal(ok.fingerprint, kp.keyFingerprint);

  const bad = validateEd25519PublicKeyPem('not-a-pem-key');
  assert.equal(bad.valid, false);
});

test('verifyAuditChain confirms intact SHA-256 chain and detects single-byte tampering', () => {
  const makeEntry = (index: number, prevHash: string, summary: string): AuditEntry => {
    const base = {
      index,
      id: `audit-${index}`,
      timestamp: `2026-12-27T12:0${index}:00.000Z`,
      category: 'identity' as const,
      actorId: 'system',
      actorName: 'Gateway',
      summary,
      severity: 'verified' as const,
      details: { step: index },
      prevHash,
    };
    return { ...base, entryHash: computeAuditHash(base) };
  };

  const e0 = makeEntry(0, GENESIS_HASH, 'Genesis entry');
  const e1 = makeEntry(1, e0.entryHash, 'Agent signed handoff');
  const e2 = makeEntry(2, e1.entryHash, 'Verdict recorded');

  const intact = verifyAuditChain([e0, e1, e2]);
  assert.equal(intact.valid, true);
  assert.equal(intact.brokenAtIndex, null);

  // Tamper with middle entry summary
  const tamperedList = [e0, { ...e1, summary: 'Agent signed handoff (altered)' }, e2];
  const broken = verifyAuditChain(tamperedList);
  assert.equal(broken.valid, false);
  assert.equal(broken.brokenAtIndex, 1);
});

test('canonicalizeJson handles NaN, Infinity, undefined, Date, and BigInt deterministically', () => {
  const result = canonicalizeJson({
    n: Number.NaN,
    inf: Number.POSITIVE_INFINITY,
    u: undefined,
    d: new Date('2026-12-28T00:00:00.000Z'),
    b: 12345678901234567890n,
  });
  assert.equal(
    result,
    '{"b":"12345678901234567890","d":"2026-12-28T00:00:00.000Z","inf":null,"n":null}',
  );
});

test('verifyAuditChain detects rewritten chains when authority Ed25519 signature verification is enabled', async () => {
  const { signAuditDigest } = await import('./crypto');
  const authority = generateAgentKeyPair();
  const base0 = {
    index: 0,
    id: 'audit-0',
    timestamp: '2026-12-28T00:00:00.000Z',
    category: 'identity' as const,
    actorId: 'gateway',
    actorName: 'Gateway',
    summary: 'Origin',
    severity: 'verified' as const,
    details: {},
    prevHash: GENESIS_HASH,
  };
  const h0 = computeAuditHash(base0);
  const signed0: AuditEntry = { ...base0, entryHash: h0, entrySignature: signAuditDigest(h0, authority.privateKeyPem) };
  assert.equal(
    verifyAuditChain([signed0], { authorityPublicKeyPem: authority.publicKeyPem }).valid,
    true,
  );

  // Rewrite entry #0 with a recomputed hash but no valid authority signature
  const forgedBase = { ...base0, summary: 'Rewritten history' };
  const forgedHash = computeAuditHash(forgedBase);
  const forged0: AuditEntry = { ...forgedBase, entryHash: forgedHash, entrySignature: signed0.entrySignature };
  assert.equal(verifyAuditChain([forged0]).valid, true);
  assert.equal(
    verifyAuditChain([forged0], { authorityPublicKeyPem: authority.publicKeyPem }).valid,
    false,
  );
});

