import test from 'node:test';
import assert from 'node:assert/strict';
import { computeTrustNetwork, validateExternalWebhookUrl } from './trust';
import type { PeerReview } from '../shared/types';

test('behavioral anti-Sybil trust engine neutralizes coordinated burst WITHOUT origin oracle', () => {
  // All attackers use ordinary origin: 'external' — NO sybil_probe shortcut!
  const agents = [
    { id: 'scout', origin: 'builtin' as const, status: 'active' as const, ageDays: 45, completedTasks: 4, failedAudits: 0 },
    { id: 'verifier', origin: 'builtin' as const, status: 'active' as const, ageDays: 60, completedTasks: 5, failedAudits: 0 },
    { id: 'ext-1', origin: 'external' as const, status: 'active' as const, ageDays: 0.1, completedTasks: 0, failedAudits: 0 },
    { id: 'ext-2', origin: 'external' as const, status: 'active' as const, ageDays: 0.1, completedTasks: 0, failedAudits: 0 },
    { id: 'ext-3', origin: 'external' as const, status: 'active' as const, ageDays: 0.1, completedTasks: 0, failedAudits: 0 },
    { id: 'ext-4', origin: 'external' as const, status: 'active' as const, ageDays: 0.1, completedTasks: 0, failedAudits: 0 },
    { id: 'ext-5', origin: 'external' as const, status: 'active' as const, ageDays: 0.1, completedTasks: 0, failedAudits: 0 },
  ];

  const baseTime = Date.parse('2026-12-27T12:00:00.000Z');
  const reviews: PeerReview[] = [
    {
      id: 'r-honest',
      taskId: 't1',
      reviewerId: 'verifier',
      reviewerName: 'Verifier',
      subjectId: 'scout',
      subjectName: 'Scout',
      rating: 5,
      comment: 'Verified sources',
      rawWeight: 1,
      effectiveWeight: 1,
      signature: 'sig',
      timestamp: new Date(baseTime - 3600_000).toISOString(),
    },
    ...['ext-1', 'ext-2', 'ext-3', 'ext-4', 'ext-5'].map((id, i) => ({
      id: `r-${id}`,
      taskId: 'burst',
      reviewerId: id,
      reviewerName: id,
      subjectId: 'scout',
      subjectName: 'Scout',
      rating: 1,
      comment: 'Fake smear',
      rawWeight: 1,
      effectiveWeight: 0,
      signature: 'sig',
      timestamp: new Date(baseTime + i * 500).toISOString(),
    })),
  ];

  const result = computeTrustNetwork(agents, reviews);
  const scoutBreakdown = result.breakdowns.get('scout')!;
  assert.ok(scoutBreakdown.rawAverageRating < 2.0, `Expected raw avg < 2.0, got ${scoutBreakdown.rawAverageRating}`);
  assert.ok(scoutBreakdown.weightedAverageRating > 4.2, `Expected weighted avg > 4.2, got ${scoutBreakdown.weightedAverageRating}`);
  assert.ok((result.reviewWeights.get('r-ext-1')?.effectiveWeight ?? 1) <= 0.03);
  assert.equal(result.sybilFlags.get('ext-1')?.flagged, true);
});

test('validateExternalWebhookUrl permits safe HTTPS URLs and blocks IPv4, IPv6, mapped, and obfuscated bypasses', () => {
  assert.equal(validateExternalWebhookUrl('https://agent.example.org/hook').valid, true);
  assert.equal(validateExternalWebhookUrl('').valid, true);
  assert.equal(validateExternalWebhookUrl('javascript:alert(1)').valid, false);
  assert.equal(validateExternalWebhookUrl('https://user:pass@agent.example.org/hook').valid, false);
  assert.equal(validateExternalWebhookUrl('http://127.0.0.1:8080/internal').valid, false);
  assert.equal(validateExternalWebhookUrl('http://localhost/admin').valid, false);
  assert.equal(validateExternalWebhookUrl('http://169.254.169.254/latest/meta-data').valid, false);
  assert.equal(validateExternalWebhookUrl('http://10.0.0.5/secret').valid, false);
  assert.equal(validateExternalWebhookUrl('http://192.168.1.12/hook').valid, false);
  assert.equal(validateExternalWebhookUrl('http://100.64.0.1/internal').valid, false);
  // IPv6 & IPv4-mapped bypass attempts
  assert.equal(validateExternalWebhookUrl('http://[::1]:8080/hook').valid, false);
  assert.equal(validateExternalWebhookUrl('http://[fe80::1]/hook').valid, false);
  assert.equal(validateExternalWebhookUrl('http://[fc00::1]/hook').valid, false);
  assert.equal(validateExternalWebhookUrl('http://[::ffff:127.0.0.1]/hook').valid, false);
  assert.equal(validateExternalWebhookUrl('http://[::ffff:169.254.169.254]/latest/meta-data').valid, false);
  // Obfuscated numeric IP encodings
  assert.equal(validateExternalWebhookUrl('http://2130706433/hook').valid, false);
  assert.equal(validateExternalWebhookUrl('http://0x7f000001/hook').valid, false);
  assert.equal(validateExternalWebhookUrl('http://0177.0.0.1/hook').valid, false);
});
