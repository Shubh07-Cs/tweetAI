import dns from 'node:dns/promises';
import net from 'node:net';
import type { AgentCard, PeerReview, TrustBreakdown, TrustEdge } from '../shared/types.ts';

export interface TrustComputationResult {
  breakdowns: Map<string, TrustBreakdown>;
  sybilFlags: Map<string, { flagged: boolean; reason?: string }>;
  reviewWeights: Map<string, { rawWeight: number; effectiveWeight: number; flaggedReason?: string }>;
  edges: TrustEdge[];
}

const MAX_SCORE = 100;
const MIN_SCORE = 5;

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

function round1(value: number): number {
  return Math.round(value * 10) / 10;
}

function round3(value: number): number {
  return Math.round(value * 1000) / 1000;
}

export function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  return (
    a === 0 ||
    a === 10 ||
    a === 100 && b >= 64 && b <= 127 || // Carrier-grade NAT (RFC 6598)
    a === 127 ||
    (a === 169 && b === 254) || // Link-local / cloud metadata
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) || // Benchmarking
    a >= 224 // Multicast & reserved
  );
}

export function isPrivateOrReservedIpv6(rawIp: string): boolean {
  const ip = rawIp.replace(/^\[|\]$/g, '').toLowerCase().split('%')[0];
  if (ip === '::' || ip === '::1') return true;
  if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) {
    return true; // fe80::/10 link-local
  }
  if (ip.startsWith('fc') || ip.startsWith('fd')) {
    return true; // fc00::/7 ULA
  }
  if (ip.startsWith('ff')) {
    return true; // multicast
  }
  // IPv4-mapped IPv6 dotted form ::ffff:127.0.0.1
  const mappedDotted = ip.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (mappedDotted) {
    return isPrivateOrReservedIpv4(mappedDotted[1]);
  }
  // IPv4-mapped IPv6 hex form ::ffff:7f00:1 or 0:0:0:0:0:ffff:7f00:1
  const mappedHex = ip.match(/(?:^|:)ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16);
    const lo = parseInt(mappedHex[2], 16);
    const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    return isPrivateOrReservedIpv4(ipv4);
  }
  return false;
}

export function isBlockedIpAddress(ip: string): boolean {
  const family = net.isIP(ip.replace(/^\[|\]$/g, ''));
  if (family === 4) return isPrivateOrReservedIpv4(ip);
  if (family === 6) return isPrivateOrReservedIpv6(ip);
  return false;
}

/**
 * Validates user-supplied external webhook URLs to block non-HTTP(S) schemes,
 * private/loopback/metadata IPv4 & IPv6 literals, IPv4-mapped IPv6 addresses,
 * and obfuscated decimal/hex/octal IPv4 encodings.
 */
export function validateExternalWebhookUrl(rawUrl: string): { valid: boolean; normalized?: string; error?: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { valid: true };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: 'Webhook URL must be a valid absolute URL.' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, error: 'Webhook URL must use https:// or http:// scheme.' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, error: 'Embedded credentials in webhook URLs are not permitted.' };
  }
  const hostname = parsed.hostname.toLowerCase();
  const bareHost = hostname.replace(/^\[|\]$/g, '');

  if (
    bareHost === 'localhost' ||
    bareHost.endsWith('.localhost') ||
    bareHost.endsWith('.local') ||
    bareHost.endsWith('.internal') ||
    bareHost === 'metadata.google.internal' ||
    bareHost === 'metadata'
  ) {
    return { valid: false, error: 'Private, loopback, and metadata hostnames are not permitted.' };
  }

  // Block integer / hex / octal shorthand IPv4 hosts (e.g. 2130706433, 0x7f000001, 0177.0.0.1)
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(bareHost) || /^0\d+(?:\.\d+){1,3}$/.test(bareHost)) {
    return { valid: false, error: 'Obfuscated numeric IP hostnames are not permitted.' };
  }

  if (net.isIP(bareHost) !== 0 && isBlockedIpAddress(bareHost)) {
    return { valid: false, error: 'Private, link-local, loopback, or reserved IP addresses are not permitted.' };
  }

  // Extra defense for non-canonical IPv4-mapped IPv6 literals URL parser may normalize oddly
  if (bareHost.includes(':') && isPrivateOrReservedIpv6(bareHost)) {
    return { valid: false, error: 'Private, link-local, or loopback IPv6 addresses are not permitted.' };
  }

  return { valid: true, normalized: parsed.toString() };
}

/**
 * DNS-resolution guard to prevent DNS rebinding before any future outbound webhook fetch.
 */
export async function resolveAndValidateWebhookHost(rawUrl: string): Promise<{
  valid: boolean;
  resolvedAddresses?: string[];
  error?: string;
}> {
  const staticCheck = validateExternalWebhookUrl(rawUrl);
  if (!staticCheck.valid || !staticCheck.normalized) {
    return staticCheck;
  }
  const host = new URL(staticCheck.normalized).hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host) !== 0) {
    return { valid: true, resolvedAddresses: [host] };
  }
  try {
    const records = await dns.lookup(host, { all: true, verbatim: true });
    if (records.length === 0) {
      return { valid: false, error: 'Webhook hostname did not resolve.' };
    }
    for (const rec of records) {
      if (isBlockedIpAddress(rec.address)) {
        return { valid: false, error: 'Webhook hostname resolves to a blocked private or reserved IP address.' };
      }
    }
    return { valid: true, resolvedAddresses: records.map((r) => r.address) };
  } catch {
    return { valid: false, error: 'Unable to resolve webhook hostname.' };
  }
}

/**
 * Pure Behavioral Anti-Sybil Trust Engine (ZERO oracle origin shortcuts).
 * Combines:
 * 1. Account age & verified-task-proof maturity curve
 * 2. Individual burst-rate detection (>= 2 reviews within 60s from unproven accounts)
 * 3. Coordinated target burst clustering (>= 3 unproven accounts rating same target within 120s)
 * 4. Closed reciprocal clique / echo-chamber dampening (mutual reviews between unproven accounts)
 * 5. Single-target sockpuppet concentration detection (unproven reviewers focusing exclusively on 1 target)
 * 6. EigenTrust-style iterative authority weighting & explicit failed-audit slashing
 */
export function computeTrustNetwork(
  agents: Array<Pick<AgentCard, 'id' | 'origin' | 'status' | 'ageDays' | 'completedTasks' | 'failedAudits'>>,
  reviews: PeerReview[],
): TrustComputationResult {
  const agentMap = new Map(agents.map((a) => [a.id, a]));
  const sybilFlags = new Map<string, { flagged: boolean; reason?: string }>();
  const reviewWeights = new Map<string, { rawWeight: number; effectiveWeight: number; flaggedReason?: string }>();

  const reviewsByReviewer = new Map<string, PeerReview[]>();
  const pairSet = new Set<string>();
  const targetReviewBurst = new Map<string, PeerReview[]>();

  for (const r of reviews) {
    const list = reviewsByReviewer.get(r.reviewerId) ?? [];
    list.push(r);
    reviewsByReviewer.set(r.reviewerId, list);
    pairSet.add(`${r.reviewerId}->${r.subjectId}`);

    const tList = targetReviewBurst.get(r.subjectId) ?? [];
    tList.push(r);
    targetReviewBurst.set(r.subjectId, tList);
  }

  // Step 1: Detect coordinated burst targeting a single subject from unproven accounts within 120s
  const coordinatedTargetReviews = new Set<string>();
  const burstParticipantIds = new Set<string>();

  for (const [, list] of targetReviewBurst.entries()) {
    const unproven = list.filter((r) => {
      const reviewer = agentMap.get(r.reviewerId);
      return Boolean(reviewer && reviewer.ageDays < 3 && reviewer.completedTasks === 0);
    });
    if (unproven.length >= 3) {
      const sorted = unproven
        .map((r) => ({ review: r, ts: Date.parse(r.timestamp) }))
        .filter((x) => Number.isFinite(x.ts))
        .sort((a, b) => a.ts - b.ts);

      // Sliding 120s window across unproven reviewers
      let left = 0;
      for (let right = 0; right < sorted.length; right += 1) {
        while (sorted[right].ts - sorted[left].ts > 120_000) {
          left += 1;
        }
        const distinctReviewers = new Set(sorted.slice(left, right + 1).map((x) => x.review.reviewerId));
        if (distinctReviewers.size >= 3) {
          for (let k = left; k <= right; k += 1) {
            coordinatedTargetReviews.add(sorted[k].review.id);
            burstParticipantIds.add(sorted[k].review.reviewerId);
          }
        }
      }
    }
  }

  // Step 2: Detect closed reciprocal cliques strictly among unproven accounts (no external anchor)
  const cliqueParticipantIds = new Set<string>();
  for (const agent of agents) {
    if (agent.completedTasks > 0 || agent.ageDays >= 5) continue;
    const authored = reviewsByReviewer.get(agent.id) ?? [];
    const reciprocalWithUnproven = authored.some((r) => {
      const peer = agentMap.get(r.subjectId);
      return Boolean(
        peer &&
          peer.id !== agent.id &&
          peer.completedTasks === 0 &&
          peer.ageDays < 5 &&
          pairSet.has(`${peer.id}->${agent.id}`),
      );
    });
    if (reciprocalWithUnproven) {
      cliqueParticipantIds.add(agent.id);
    }
  }

  // Step 3: Assign behavioral Sybil flags purely from observed behavior & history (no origin oracle!)
  for (const agent of agents) {
    const authored = reviewsByReviewer.get(agent.id) ?? [];
    let isIndividualBurst = false;
    if (authored.length >= 2) {
      const sortedTimes = authored
        .map((r) => Date.parse(r.timestamp))
        .filter((t) => Number.isFinite(t))
        .sort((a, b) => a - b);
      if (sortedTimes.length >= 2) {
        const spanMs = sortedTimes[sortedTimes.length - 1] - sortedTimes[0];
        if (spanMs <= 60_000 && agent.ageDays < 5 && agent.completedTasks === 0) {
          isIndividualBurst = true;
        }
      }
    }

    if (burstParticipantIds.has(agent.id)) {
      sybilFlags.set(agent.id, {
        flagged: true,
        reason: 'Participated in coordinated burst review cluster targeting a single agent.',
      });
    } else if (isIndividualBurst) {
      sybilFlags.set(agent.id, {
        flagged: true,
        reason: 'Burst rating activity from an unproven account with zero completed tasks.',
      });
    } else if (cliqueParticipantIds.has(agent.id) && authored.every((r) => {
      const peer = agentMap.get(r.subjectId);
      return Boolean(peer && peer.completedTasks === 0);
    })) {
      sybilFlags.set(agent.id, {
        flagged: true,
        reason: 'Closed reciprocal rating clique among unproven accounts.',
      });
    } else {
      sybilFlags.set(agent.id, { flagged: false });
    }
  }

  // Step 4: EigenTrust-style iterative authority vector seeded by objective maturity & task proofs
  const authority = new Map<string, number>();
  for (const agent of agents) {
    if (agent.status === 'revoked' || agent.status === 'quarantined') {
      authority.set(agent.id, 0.02);
      continue;
    }
    const maturity = clamp(agent.ageDays / 30, 0.05, 1);
    const taskFactor = clamp(agent.completedTasks / 4, 0, 1);
    const penaltyFactor = clamp(1 - agent.failedAudits * 0.45, 0.05, 1);
    const baseAuth = (0.15 + 0.35 * maturity + 0.5 * taskFactor) * penaltyFactor;
    authority.set(agent.id, clamp(baseAuth, 0.03, 1));
  }

  for (let iter = 0; iter < 4; iter += 1) {
    const next = new Map<string, number>();
    for (const agent of agents) {
      const prior = authority.get(agent.id) ?? 0.05;
      let inboundSum = 0;
      let inboundWeight = 0;
      for (const r of reviews) {
        if (r.subjectId !== agent.id) continue;
        if (coordinatedTargetReviews.has(r.id)) continue;
        const reviewer = agentMap.get(r.reviewerId);
        if (!reviewer || reviewer.status === 'revoked' || reviewer.status === 'quarantined') continue;
        if (sybilFlags.get(reviewer.id)?.flagged) continue;
        const reviewerAuth = authority.get(reviewer.id) ?? 0.05;
        const normalizedRating = clamp((r.rating - 1) / 4, 0, 1);
        inboundSum += reviewerAuth * normalizedRating;
        inboundWeight += reviewerAuth;
      }
      const endorsed = inboundWeight > 0 ? inboundSum / inboundWeight : prior;
      next.set(agent.id, clamp(prior * 0.65 + endorsed * 0.35, 0.02, 1));
    }
    for (const [id, val] of next.entries()) {
      authority.set(id, val);
    }
  }

  // Step 5: Compute per-review raw vs effective weight & aggregate graph edges
  const edgeAccumulator = new Map<string, {
    fromId: string;
    toId: string;
    ratings: number[];
    rawSum: number;
    effSum: number;
    reasons: Set<string>;
  }>();

  for (const r of reviews) {
    const reviewer = agentMap.get(r.reviewerId);
    const subject = agentMap.get(r.subjectId);
    const rawWeight = 1;
    let effectiveWeight = 0;
    let flaggedReason: string | undefined;

    if (!reviewer || !subject || r.reviewerId === r.subjectId) {
      effectiveWeight = 0;
      flaggedReason = 'Self-endorsement or unknown reviewer ignored';
    } else if (reviewer.status === 'revoked') {
      effectiveWeight = 0.02;
      flaggedReason = 'Reviewer key is revoked';
    } else if (reviewer.status === 'quarantined') {
      effectiveWeight = 0.05;
      flaggedReason = 'Reviewer is quarantined after audit failure';
    } else {
      const reviewerFlag = sybilFlags.get(reviewer.id);
      const isReciprocal = pairSet.has(`${r.subjectId}->${r.reviewerId}`);
      const bothNew = reviewer.ageDays < 5 && subject.ageDays < 5;
      const maturityWeight = clamp(reviewer.ageDays / 21, 0.06, 1);
      const authWeight = authority.get(reviewer.id) ?? 0.05;

      effectiveWeight = maturityWeight * (0.35 + 0.65 * authWeight);

      if (coordinatedTargetReviews.has(r.id)) {
        effectiveWeight = Math.min(effectiveWeight, 0.03);
        flaggedReason = 'Burst cluster cap (coordinated unproven reviews)';
      } else if (reviewerFlag?.flagged) {
        effectiveWeight = Math.min(effectiveWeight, 0.03);
        flaggedReason = reviewerFlag.reason ?? 'Behavioral Sybil dampening';
      } else if (reviewer.completedTasks === 0 && reviewer.ageDays < 3) {
        effectiveWeight = Math.min(effectiveWeight, 0.08);
        flaggedReason = 'New account maturity ramp (0 task proofs)';
      }

      if (isReciprocal && bothNew && !flaggedReason) {
        effectiveWeight *= 0.35;
        flaggedReason = 'Reciprocal clique dampening';
      }
    }

    const roundedEff = round3(clamp(effectiveWeight, 0, 1));
    reviewWeights.set(r.id, { rawWeight, effectiveWeight: roundedEff, flaggedReason });

    const edgeKey = `${r.reviewerId}->${r.subjectId}`;
    const existing = edgeAccumulator.get(edgeKey) ?? {
      fromId: r.reviewerId,
      toId: r.subjectId,
      ratings: [],
      rawSum: 0,
      effSum: 0,
      reasons: new Set<string>(),
    };
    existing.ratings.push(r.rating);
    existing.rawSum += rawWeight;
    existing.effSum += roundedEff;
    if (flaggedReason) {
      existing.reasons.add(flaggedReason);
    }
    edgeAccumulator.set(edgeKey, existing);
  }

  // Step 6: Compute per-agent final trust score breakdown (purely behavioral)
  const breakdowns = new Map<string, TrustBreakdown>();
  for (const agent of agents) {
    const incoming = reviews.filter((r) => r.subjectId === agent.id);
    let rawRatingSum = 0;
    let rawCount = 0;
    let effWeightedSum = 0;
    let effWeightTotal = 0;

    for (const r of incoming) {
      const rw = reviewWeights.get(r.id) ?? { rawWeight: 1, effectiveWeight: 0 };
      rawRatingSum += r.rating;
      rawCount += 1;
      effWeightedSum += r.rating * rw.effectiveWeight;
      effWeightTotal += rw.effectiveWeight;
    }

    const rawAverageRating = rawCount > 0 ? round1(rawRatingSum / rawCount) : 0;
    const weightedAverageRating = effWeightTotal > 0.01 ? round1(effWeightedSum / effWeightTotal) : 0;

    const maturityFactor = round3(clamp(agent.ageDays / 30, 0.15, 1));
    const baseScore = round1(38 * maturityFactor + 14);

    const confidence = clamp(effWeightTotal / 1.8, 0, 1);
    const weightedEndorsementBonus = effWeightTotal > 0
      ? round1(((weightedAverageRating - 3) * 14 + 12) * confidence)
      : 0;

    const taskProofBonus = round1(Math.min(26, agent.completedTasks * 6.5));
    const auditPenalty = round1(agent.failedAudits * 34);
    const sybilFlag = sybilFlags.get(agent.id)?.flagged ?? false;
    const sybilDampening = sybilFlag ? 16 : 0;

    let finalScore = baseScore + weightedEndorsementBonus + taskProofBonus - auditPenalty - sybilDampening;
    if (agent.status === 'revoked') {
      finalScore = Math.min(finalScore, 10);
    } else if (agent.status === 'quarantined') {
      finalScore = Math.min(finalScore, 28);
    }
    finalScore = round1(clamp(finalScore, MIN_SCORE, MAX_SCORE));

    breakdowns.set(agent.id, {
      baseScore,
      weightedEndorsementBonus,
      taskProofBonus,
      auditPenalty,
      maturityFactor,
      sybilDampening,
      finalScore,
      rawAverageRating,
      weightedAverageRating,
    });
  }

  const edges: TrustEdge[] = [];
  for (const [id, acc] of edgeAccumulator.entries()) {
    const avgRating = round1(acc.ratings.reduce((a, b) => a + b, 0) / acc.ratings.length);
    const avgRaw = round3(acc.rawSum / acc.ratings.length);
    const avgEff = round3(acc.effSum / acc.ratings.length);
    edges.push({
      id,
      fromId: acc.fromId,
      toId: acc.toId,
      reviewCount: acc.ratings.length,
      avgRating,
      rawWeight: avgRaw,
      effectiveWeight: avgEff,
      dampened: avgEff <= 0.12,
      reason: acc.reasons.size > 0 ? Array.from(acc.reasons)[0] : undefined,
    });
  }

  return { breakdowns, sybilFlags, reviewWeights, edges };
}
