import type { AgentCard } from '../shared/types.ts';

export interface DiscoveryQuery {
  requiredCapabilities: string[];
  requiredPermissions?: string[];
  excludeIds?: string[];
  requireLocalKey?: boolean;
}

export interface DiscoveryResult<T extends AgentCard = AgentCard> {
  selected: T | null;
  candidatesConsidered: number;
  rankedCandidates: Array<{ id: string; name: string; trustScore: number; reason: string }>;
  reason: string;
}

/**
 * Autonomous capability-, permission-, and trust-ranked partner discovery.
 * Agents find the best active partner for a stage without a human manually selecting IDs:
 * 1. Filters to `active` agents that hold at least one required capability AND all required permissions.
 * 2. Excludes agents already assigned to earlier stages, paused/quarantined/revoked agents,
 *    and agents flagged by behavioral anti-Sybil detection.
 * 3. Ranks remaining candidates by trustScore DESC, completedTasks DESC, failedAudits ASC.
 */
export function discoverPartner<T extends AgentCard>(
  agents: T[],
  query: DiscoveryQuery,
): DiscoveryResult<T> {
  const excluded = new Set(query.excludeIds ?? []);
  const reqCaps = new Set(query.requiredCapabilities.map((c) => c.toLowerCase()));
  const reqPerms = (query.requiredPermissions ?? []).map((p) => p.toLowerCase());

  const eligible = agents.filter((agent) => {
    if (agent.status !== 'active') return false;
    if (excluded.has(agent.id)) return false;
    if (agent.sybilFlag) return false;
    if (query.requireLocalKey && agent.keyCustody === 'external_public_only') return false;

    const agentCaps = new Set(agent.capabilities.map((c) => c.toLowerCase()));
    const hasCap = reqCaps.size === 0 || Array.from(reqCaps).some((cap) => agentCaps.has(cap));
    if (!hasCap) return false;

    if (reqPerms.length > 0) {
      const agentPerms = new Set((agent.permissions ?? []).map((p) => p.toLowerCase()));
      const hasAllPerms = reqPerms.every((perm) => agentPerms.has(perm));
      if (!hasAllPerms) return false;
    }

    return true;
  });

  const ranked = [...eligible].sort((a, b) => {
    if (b.trustScore !== a.trustScore) return b.trustScore - a.trustScore;
    if (b.completedTasks !== a.completedTasks) return b.completedTasks - a.completedTasks;
    if (a.failedAudits !== b.failedAudits) return a.failedAudits - b.failedAudits;
    return a.id.localeCompare(b.id);
  });

  const rankedCandidates = ranked.map((c) => ({
    id: c.id,
    name: c.name,
    trustScore: c.trustScore,
    reason: `trust ${c.trustScore.toFixed(1)}, ${c.completedTasks} proofs, ${c.failedAudits} failed audits`,
  }));

  if (ranked.length === 0) {
    return {
      selected: null,
      candidatesConsidered: agents.length,
      rankedCandidates: [],
      reason: `No active, non-flagged agent matched capabilities [${query.requiredCapabilities.join(', ')}]${
        reqPerms.length ? ` with permissions [${reqPerms.join(', ')}]` : ''
      }.`,
    };
  }

  const chosen = ranked[0];
  return {
    selected: chosen,
    candidatesConsidered: agents.length,
    rankedCandidates,
    reason: `Selected ${chosen.name} autonomously (${ranked.length} eligible of ${agents.length}; trust ${chosen.trustScore.toFixed(1)}, ${chosen.completedTasks} verified proofs).`,
  };
}
