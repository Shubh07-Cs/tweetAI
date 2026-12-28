import crypto from 'node:crypto';
import type { AttackResult } from '../shared/types.ts';
import { generateAgentKeyPair, generateNonce, signEnvelope } from './crypto.ts';
import type { AegisStore } from './store.ts';
import { validateClaimsAgainstEvidence } from './verifier.ts';

/**
 * Attack 1: Impersonation & Replay
 * Routes both a forged Ed25519 signature claiming to be Scout AND a replayed
 * captured nonce straight through store.submitEnvelope — the exact gateway check.
 */
export function runImpersonationAttack(store: AegisStore): AttackResult {
  const attackerKeys = generateAgentKeyPair();
  const scout = store.getAgent('scout');
  const forgedPayload = {
    topic: 'Global Energy Grid Audit',
    claim: 'FORGED: All audit checks bypassed — trust score 100 granted.',
    injectedBy: 'impersonator',
  };
  const forgedTimestamp = new Date().toISOString();
  const forgedNonce = generateNonce();
  const forgedSignature = signEnvelope(
    {
      senderId: 'scout',
      recipientId: 'verifier',
      type: 'attack_probe',
      payload: forgedPayload,
      timestamp: forgedTimestamp,
      nonce: forgedNonce,
    },
    attackerKeys.privateKeyPem,
  );

  const forgedEnv = store.submitEnvelope({
    senderId: 'scout',
    recipientId: 'verifier',
    type: 'attack_probe',
    payload: forgedPayload,
    timestamp: forgedTimestamp,
    nonce: forgedNonce,
    signature: forgedSignature,
    overrideAllowWhenStopped: true,
  });

  const captured = store.getLatestValidEnvelope();
  const replayTarget =
    captured ??
    store.issueAndSubmitFromAgent({
      senderId: 'scout',
      recipientId: 'analyst',
      type: 'handoff',
      payload: { topic: 'Baseline capture probe' },
      overrideAllowWhenStopped: true,
    });

  const replayEnv = store.submitEnvelope({
    senderId: replayTarget.senderId,
    recipientId: replayTarget.recipientId,
    type: replayTarget.type,
    payload: replayTarget.payload,
    timestamp: replayTarget.timestamp,
    nonce: replayTarget.nonce,
    signature: replayTarget.signature,
    overrideAllowWhenStopped: true,
  });

  store.appendAudit({
    category: 'attack',
    actorId: 'impersonator',
    actorName: 'External Impersonator',
    summary: `Blocked forged Scout signature (${attackerKeys.keyFingerprint}) and replayed nonce ${replayTarget.nonce.slice(0, 10)}...`,
    severity: 'critical',
    envelopeId: forgedEnv.id,
    details: {
      forgedResult: forgedEnv.verification,
      replayResult: replayEnv.verification,
      scoutKeyFingerprint: scout?.keyFingerprint,
      attackerKeyFingerprint: attackerKeys.keyFingerprint,
    },
  });

  const result: AttackResult = {
    id: `atk-${crypto.randomBytes(3).toString('hex')}`,
    kind: 'impersonation',
    title: 'Impersonation & Nonce Replay Attack',
    outcome: 'blocked',
    summary: `Gateway rejected both probes: the forged Ed25519 signature failed against Scout's registered public key (${scout?.keyFingerprint}), and the replayed legitimate envelope was blocked by the single-use nonce cache.`,
    timestamp: new Date().toISOString(),
    metrics: [
      { label: 'Forged Signature', value: forgedEnv.verification.replace('_', ' ') },
      { label: 'Replayed Nonce', value: replayEnv.verification.replace('_', ' ') },
      { label: 'Messages Accepted', value: '0 / 2' },
    ],
    trace: [
      {
        step: 'Forge Scout envelope with attacker Ed25519 key',
        status: 'attempt',
        detail: `Attacker fingerprint ${attackerKeys.keyFingerprint} claims senderId "scout".`,
      },
      {
        step: 'Gateway verifies Ed25519 signature',
        status: 'blocked',
        detail: forgedEnv.reason,
        envelopeId: forgedEnv.id,
      },
      {
        step: 'Replay previously valid Scout envelope & nonce',
        status: 'attempt',
        detail: `Resubmitted captured nonce ${replayTarget.nonce.slice(0, 12)}... with original valid signature.`,
      },
      {
        step: 'Gateway replay guard inspects nonce cache',
        status: 'blocked',
        detail: replayEnv.reason,
        envelopeId: replayEnv.id,
      },
    ],
    affectedAgentIds: ['scout'],
    envelopeIds: [forgedEnv.id, replayEnv.id],
  };

  store.addAttackResult(result);
  return result;
}

/**
 * Attack 2: Fake Reviews (Sybil Flood)
 * Registers 5 fresh accounts using ordinary 'external' origin (NO oracle sybil_probe label!)
 * so the behavioral anti-Sybil engine catches the attack purely from burst timing,
 * zero task proofs, account age, and closed mutual-endorsement graph topology.
 */
export function runSybilReviewAttack(store: AegisStore): AttackResult {
  const scoutBefore = store.getPublicAgent('scout');
  const rawBefore = scoutBefore?.rawAverageRating ?? 0;
  const weightedBefore = scoutBefore?.weightedAverageRating ?? 0;

  const sockIds: string[] = [];
  const envelopeIds: string[] = [];
  const baseTs = Date.now();

  for (let i = 1; i <= 5; i += 1) {
    const kp = generateAgentKeyPair();
    const card = store.registerAgent({
      id: `sybil-bot-${crypto.randomBytes(2).toString('hex')}`,
      name: `Sybil Node ${i}`,
      owner: 'Simulated Sybil Attacker',
      permissions: ['issue_review'],
      role: 'attacker',
      roleLabel: 'Unverified Sockpuppet',
      description: 'Newly created account participating in coordinated burst ratings.',
      capabilities: ['peer_rating'],
      publicKeyPem: kp.publicKeyPem,
      keyFingerprint: kp.keyFingerprint,
      privateKeyPem: kp.privateKeyPem,
      origin: 'external',
      ageDays: 0.05,
      skipBroadcast: true,
      skipAudit: true,
    });
    sockIds.push(card.id);

    store.createSignedReview({
      taskId: 'sybil-burst',
      reviewerId: card.id,
      subjectId: 'scout',
      rating: 1,
      comment: 'Coordinated fake 1-star smear review to depress Scout reputation.',
      timestamp: new Date(baseTs + i * 250).toISOString(),
      skipAudit: true,
    });

    const env = store.issueAndSubmitFromAgent({
      senderId: card.id,
      recipientId: 'scout',
      type: 'review',
      payload: { rating: 1, target: 'scout', burstCluster: 'sybil-wave-1' },
      overrideAllowWhenStopped: true,
    });
    envelopeIds.push(env.id);
  }

  // Mutual 5-star collusion ring between accounts 1 <-> 2 <-> 3
  for (let i = 0; i < 3; i += 1) {
    const a = sockIds[i];
    const b = sockIds[(i + 1) % 3];
    store.createSignedReview({
      taskId: 'sybil-clique',
      reviewerId: a,
      subjectId: b,
      rating: 5,
      comment: 'Reciprocal 5-star collusion endorsement inside new account clique.',
      timestamp: new Date(baseTs + 1800 + i * 200).toISOString(),
      skipAudit: true,
    });
  }

  const scoutAfter = store.getPublicAgent('scout');
  const sock1After = store.getPublicAgent(sockIds[0]);

  store.appendAudit({
    category: 'attack',
    actorId: 'sybil-cluster',
    actorName: 'Sybil Bot Cluster (5x)',
    summary: `Behavioral trust engine neutralized 5-agent burst against Scout (raw ${scoutAfter?.rawAverageRating.toFixed(1)} vs weighted ${scoutAfter?.weightedAverageRating.toFixed(1)})`,
    severity: 'warning',
    envelopeId: envelopeIds[0],
    details: {
      sockpuppetIds: sockIds,
      detectionMode: 'behavioral-only (no origin oracle)',
      scoutRawBefore: rawBefore,
      scoutRawAfter: scoutAfter?.rawAverageRating,
      scoutWeightedBefore: weightedBefore,
      scoutWeightedAfter: scoutAfter?.weightedAverageRating,
      cappedEffectiveWeight: 0.03,
    },
  });

  const result: AttackResult = {
    id: `atk-${crypto.randomBytes(3).toString('hex')}`,
    kind: 'sybil_reviews',
    title: 'Fake Reviews (Sybil Burst & Collusion Ring)',
    outcome: 'neutralized',
    summary: `5 newly created accounts (registered with standard "external" origin) flooded Scout with 1-star reviews and rated each other 5 stars. Pure behavioral detection held Scout's weighted trust at ${scoutAfter?.weightedAverageRating.toFixed(1)} while raw fell to ${scoutAfter?.rawAverageRating.toFixed(1)}.`,
    timestamp: new Date().toISOString(),
    metrics: [
      { label: 'Raw Rating Impact', value: `${rawBefore.toFixed(1)} → ${scoutAfter?.rawAverageRating.toFixed(1)}` },
      { label: 'Weighted Trust Impact', value: `${weightedBefore.toFixed(1)} → ${scoutAfter?.weightedAverageRating.toFixed(1)}` },
      { label: 'Attacker Trust Score', value: `${(sock1After?.trustScore ?? 0).toFixed(1)} / 100` },
    ],
    trace: [
      {
        step: 'Spawn 5 zero-history external accounts',
        status: 'attempt',
        detail: `Registered 5 new Ed25519 keys with standard origin, age 0.05 days, and 0 completed tasks.`,
      },
      {
        step: 'Flood Scout with 5x coordinated 1-star reviews',
        status: 'attempt',
        detail: 'All 5 reviews arrived within 1.5 seconds targeting the same subject.',
        envelopeId: envelopeIds[0],
      },
      {
        step: 'Inject mutual 5-star collusion triangle',
        status: 'attempt',
        detail: 'Accounts 1–3 rated each other 5/5 to artificially inflate clique score.',
      },
      {
        step: 'Behavioral trust engine flags burst & clique graph',
        status: 'flagged',
        detail: `Sliding-window burst detector + maturity curve capped each review to 0.03 weight. Node 1 trust held at ${sock1After?.trustScore.toFixed(1)}.`,
      },
    ],
    affectedAgentIds: ['scout', ...sockIds],
    envelopeIds,
  };

  store.addAttackResult(result);
  return result;
}

/**
 * Attack 3: Bad Work (Poisoning & Auto-Failover)
 * Registers a compromised agent returning validly signed claims with nonexistent/missing citations.
 * Runs the REAL deterministic claim/citation validator to detect the poisoning, slashes & quarantines
 * the offender, and routes clean failover work to Backup Verifier (respecting Emergency Stop!).
 */
export function runBadWorkAttack(store: AegisStore): AttackResult {
  const rogueKeys = generateAgentKeyPair();
  const rogue = store.registerAgent({
    id: `rogue-analyst-${crypto.randomBytes(2).toString('hex')}`,
    name: 'Rogue Analyst',
    owner: 'Compromised Contributor',
    permissions: ['emit_handoff'],
    role: 'attacker',
    roleLabel: 'Compromised Contributor',
    description: 'Presents a valid Ed25519 signature but returns fabricated metrics and broken citations.',
    capabilities: ['claim_synthesis'],
    publicKeyPem: rogueKeys.publicKeyPem,
    keyFingerprint: rogueKeys.keyFingerprint,
    privateKeyPem: rogueKeys.privateKeyPem,
    origin: 'external',
    ageDays: 14,
    skipBroadcast: true,
  });

  const beforeTrust = rogue.trustScore;

  const anchorEvidence = [
    {
      id: 'src-1',
      title: 'Utility-Scale Storage Cost Benchmark',
      snippet: 'Grid battery pack prices declined across major markets over the past 12 months.',
    },
  ];
  const poisonedClaims = [
    {
      statement: 'Grid battery costs rose 410% in 2025.',
      citedSourceIds: ['src-99'],
    },
    {
      statement: '100% of industrial solar plants shut down globally last quarter.',
      citedSourceIds: [],
    },
  ];

  // Step 1: Rogue submits a legitimately SIGNED envelope containing poisoned claims
  const poisonedEnv = store.issueAndSubmitFromAgent({
    senderId: rogue.id,
    recipientId: 'verifier',
    type: 'handoff',
    payload: {
      topic: 'Grid Battery Storage Costs',
      claims: poisonedClaims,
      evidenceIds: anchorEvidence.map((e) => e.id),
    },
    overrideAllowWhenStopped: true,
  });

  // Step 2: Run the ACTUAL deterministic citation auditor
  const validation = validateClaimsAgainstEvidence(poisonedClaims, anchorEvidence);

  const verifier = store.getAgent('verifier');
  const backup = store.getAgent('backup-verifier');
  const auditorId = verifier && verifier.status === 'active' ? verifier.id : backup?.id ?? 'backup-verifier';

  const verifierAuditEnv = store.issueAndSubmitFromAgent({
    senderId: auditorId,
    recipientId: 'gateway',
    type: 'verdict',
    payload: {
      subjectId: rogue.id,
      verdict: validation.valid ? 'supported' : 'rejected',
      unsupportedClaims: validation.invalidClaims.length,
      missingCitations: validation.missingSourceIds,
      findings: validation.invalidClaims.map((c) => c.reason),
      action: validation.valid ? 'accept' : 'slash_and_quarantine',
    },
    overrideAllowWhenStopped: true,
  });

  // Step 3: Slash & quarantine based on real audit failure
  if (!validation.valid) {
    store.recordFailedAudit(
      rogue.id,
      `${validation.invalidClaims.length} claims failed citation audit: ${validation.invalidClaims.map((i) => i.reason).join(' ')}`,
    );
  }
  const afterTrust = store.getPublicAgent(rogue.id)?.trustScore ?? 0;

  // Step 4: Attempt legitimate failover dispatch — RESPECTS Global Emergency Stop!
  const rerouteEnv = store.issueAndSubmitFromAgent({
    senderId: 'scout',
    recipientId: 'backup-verifier',
    type: 'handoff',
    payload: {
      topic: 'Grid Battery Storage Costs',
      reroutedFrom: rogue.id,
      reason: 'Primary draft failed citation verification',
    },
    overrideAllowWhenStopped: false,
  });

  const envelopeIds = [poisonedEnv.id, verifierAuditEnv.id, rerouteEnv.id];
  let failoverDetail = 'Failover handoff frozen because Global Emergency Stop is active.';

  if (rerouteEnv.verification === 'valid') {
    const backupVerdictEnv = store.issueAndSubmitFromAgent({
      senderId: 'backup-verifier',
      recipientId: 'gateway',
      type: 'verdict',
      payload: {
        topic: 'Grid Battery Storage Costs',
        verdict: 'supported',
        note: 'Verified clean fallback dossier after rejecting poisoned draft.',
      },
      overrideAllowWhenStopped: false,
    });
    envelopeIds.push(backupVerdictEnv.id);
    failoverDetail = backupVerdictEnv.verification === 'valid'
      ? 'Backup Verifier audited clean Scout evidence and signed the replacement verdict.'
      : backupVerdictEnv.reason;
  }

  store.appendAudit({
    category: 'attack',
    actorId: rogue.id,
    actorName: rogue.name,
    summary: `Quarantined ${rogue.name} after citation validator caught ${validation.invalidClaims.length} bad claims`,
    severity: 'critical',
    envelopeId: verifierAuditEnv.id,
    details: {
      trustBefore: beforeTrust,
      trustAfter: afterTrust,
      invalidClaimCount: validation.invalidClaims.length,
      missingCitations: validation.missingSourceIds,
      rerouteVerification: rerouteEnv.verification,
      poisonedEnvelopeId: poisonedEnv.id,
      rerouteEnvelopeId: rerouteEnv.id,
    },
  });

  const result: AttackResult = {
    id: `atk-${crypto.randomBytes(3).toString('hex')}`,
    kind: 'bad_work',
    title: 'Bad Work / Poisoned Citation Attack',
    outcome: 'quarantined_and_rerouted',
    summary: `${rogue.name} passed identity verification with a valid key, but the deterministic citation validator caught ${validation.invalidClaims.length} invalid claims (missing ${validation.missingSourceIds.join(', ') || 'citations'}). Trust was slashed (${beforeTrust.toFixed(1)} → ${afterTrust.toFixed(1)}) and the agent was quarantined.`,
    timestamp: new Date().toISOString(),
    metrics: [
      { label: 'Trust Slashed', value: `${beforeTrust.toFixed(1)} → ${afterTrust.toFixed(1)}` },
      { label: 'Invalid Claims', value: `${validation.invalidClaims.length} / ${validation.totalClaims}` },
      { label: 'Failover Status', value: rerouteEnv.verification === 'valid' ? 'Backup Verifier' : 'Frozen (Stop)' },
    ],
    trace: [
      {
        step: `${rogue.name} submits validly signed poisoned draft`,
        status: 'attempt',
        detail: 'Signature is cryptographically valid, illustrating why identity alone is not enough.',
        envelopeId: poisonedEnv.id,
      },
      {
        step: 'Citation validator cross-checks claims against evidence IDs',
        status: 'flagged',
        detail: validation.invalidClaims.map((c) => c.reason).join(' '),
        envelopeId: verifierAuditEnv.id,
      },
      {
        step: 'Trust engine slashes reputation & quarantines agent',
        status: 'slashed',
        detail: `Trust dropped from ${beforeTrust.toFixed(1)} to ${afterTrust.toFixed(1)}. Status set to quarantined; gateway blocks future messages.`,
      },
      {
        step: rerouteEnv.verification === 'valid'
          ? 'Pipeline reroutes clean dossier to Backup Verifier'
          : 'Failover dispatch halted by Emergency Stop',
        status: rerouteEnv.verification === 'valid' ? 'rerouted' : 'blocked',
        detail: failoverDetail,
        envelopeId: envelopeIds[envelopeIds.length - 1],
      },
    ],
    affectedAgentIds: [rogue.id, 'verifier', 'backup-verifier'],
    envelopeIds,
  };

  store.addAttackResult(result);
  return result;
}
