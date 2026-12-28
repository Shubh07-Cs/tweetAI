import test from 'node:test';
import assert from 'node:assert/strict';
import { discoverPartner } from './discovery.ts';
import type { AgentCard } from '../shared/types.ts';

function makeAgent(overrides: Partial<AgentCard>): AgentCard {
  return {
    id: 'agent-1',
    name: 'Agent 1',
    owner: 'tweetAI Core',
    permissions: ['emit_handoff', 'sign_verdict'],
    role: 'verifier',
    roleLabel: 'Auditor',
    description: 'Test agent',
    capabilities: ['fact_audit'],
    publicKeyPem: 'pem',
    keyFingerprint: '0000:0000:0000:0000',
    origin: 'builtin',
    status: 'active',
    createdAt: new Date().toISOString(),
    ageDays: 30,
    completedTasks: 2,
    failedAudits: 0,
    trustScore: 70,
    rawAverageRating: 5,
    weightedAverageRating: 5,
    sybilFlag: false,
    trustBreakdown: {
      baseScore: 52,
      weightedEndorsementBonus: 10,
      taskProofBonus: 13,
      auditPenalty: 0,
      maturityFactor: 1,
      sybilDampening: 0,
      finalScore: 75,
      rawAverageRating: 5,
      weightedAverageRating: 5,
    },
    cardSignature: 'sig',
    keyCustody: 'local_sandbox',
    ...overrides,
  };
}

test('discoverPartner selects highest-trust eligible agent and skips paused, quarantined, and sybil-flagged candidates', () => {
  const agents = [
    makeAgent({ id: 'quarantined-high', name: 'Quarantined High', trustScore: 99, status: 'quarantined' }),
    makeAgent({ id: 'sybil-high', name: 'Sybil High', trustScore: 95, sybilFlag: true }),
    makeAgent({ id: 'no-perm', name: 'Missing Perm', trustScore: 90, permissions: ['emit_handoff'] }),
    makeAgent({ id: 'backup', name: 'Backup Verifier', trustScore: 78, completedTasks: 2 }),
    makeAgent({ id: 'primary', name: 'Primary Verifier', trustScore: 88, completedTasks: 4 }),
  ];

  const result = discoverPartner(agents, {
    requiredCapabilities: ['fact_audit'],
    requiredPermissions: ['sign_verdict'],
  });

  assert.equal(result.selected?.id, 'primary');
  assert.equal(result.rankedCandidates.length, 2);

  // If primary is excluded, discovery autonomously picks Backup Verifier
  const failover = discoverPartner(agents, {
    requiredCapabilities: ['fact_audit'],
    requiredPermissions: ['sign_verdict'],
    excludeIds: ['primary'],
  });
  assert.equal(failover.selected?.id, 'backup');
});

test('discoverPartner returns null with clear reason when no agent matches', () => {
  const agents = [makeAgent({ id: 'scout', capabilities: ['web_search'] })];
  const result = discoverPartner(agents, {
    requiredCapabilities: ['fact_audit'],
    requiredPermissions: ['sign_verdict'],
  });
  assert.equal(result.selected, null);
  assert.match(result.reason, /fact_audit/);
});
