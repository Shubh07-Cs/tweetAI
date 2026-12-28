export type AgentStatus = 'active' | 'paused' | 'quarantined' | 'revoked';
export type AgentOrigin = 'builtin' | 'external' | 'sybil_probe';
export type AgentRole = 'scout' | 'analyst' | 'verifier' | 'backup_verifier' | 'external' | 'attacker';

export interface TrustBreakdown {
  baseScore: number;
  weightedEndorsementBonus: number;
  taskProofBonus: number;
  auditPenalty: number;
  maturityFactor: number;
  sybilDampening: number;
  finalScore: number;
  rawAverageRating: number;
  weightedAverageRating: number;
}

export interface AgentCard {
  id: string;
  name: string;
  owner: string;
  permissions: string[];
  role: AgentRole;
  roleLabel: string;
  description: string;
  capabilities: string[];
  publicKeyPem: string;
  keyFingerprint: string;
  origin: AgentOrigin;
  status: AgentStatus;
  webhookUrl?: string;
  createdAt: string;
  ageDays: number;
  completedTasks: number;
  failedAudits: number;
  trustScore: number;
  rawAverageRating: number;
  weightedAverageRating: number;
  sybilFlag: boolean;
  sybilReason?: string;
  trustBreakdown: TrustBreakdown;
  cardSignature: string;
  keyCustody?: 'local_sandbox' | 'external_public_only';
}

export type EnvelopeType =
  | 'task_dispatch'
  | 'handoff'
  | 'verdict'
  | 'review'
  | 'attack_probe'
  | 'agent_registration'
  | 'system_override';

export type EnvelopeVerification =
  | 'valid'
  | 'invalid_signature'
  | 'replayed_nonce'
  | 'sender_revoked'
  | 'sender_paused'
  | 'sender_quarantined'
  | 'unknown_sender'
  | 'expired_timestamp'
  | 'network_stopped';

export interface SignedEnvelope {
  id: string;
  taskId?: string;
  senderId: string;
  senderName: string;
  recipientId: string;
  recipientName: string;
  type: EnvelopeType;
  payload: Record<string, unknown>;
  timestamp: string;
  nonce: string;
  signature: string;
  verification: EnvelopeVerification;
  reason: string;
}

export interface PeerReview {
  id: string;
  taskId: string;
  reviewerId: string;
  reviewerName: string;
  subjectId: string;
  subjectName: string;
  rating: number;
  comment: string;
  rawWeight: number;
  effectiveWeight: number;
  flaggedReason?: string;
  signature: string;
  timestamp: string;
}

export interface EvidenceItem {
  id: string;
  title: string;
  url: string;
  domain: string;
  snippet: string;
  collectedBy: string;
}

export type ClaimStatus = 'verified' | 'qualified' | 'unsupported';

export interface ClaimAudit {
  id: string;
  statement: string;
  citedSourceIds: string[];
  status: ClaimStatus;
  confidence: number;
  auditNote: string;
}

export type TaskMode = 'simulated' | 'live';
export type TaskStatus = 'running' | 'completed' | 'rerouted' | 'aborted' | 'failed';
export type OverallVerdict = 'supported' | 'mixed' | 'unsupported' | 'pending' | 'aborted';

export interface PipelineStep {
  id: string;
  stage: 'discover' | 'scout' | 'analyst' | 'verifier' | 'backup_verifier' | 'review' | 'system';
  agentId: string;
  agentName: string;
  action: string;
  status: 'running' | 'verified' | 'flagged' | 'rerouted' | 'blocked' | 'aborted' | 'failed';
  detail: string;
  envelopeId?: string;
  timestamp: string;
}

export interface TaskRun {
  id: string;
  topic: string;
  mode: TaskMode;
  status: TaskStatus;
  verdict: OverallVerdict;
  finalSummary: string;
  errorMessage?: string;
  evidence: EvidenceItem[];
  claims: ClaimAudit[];
  assignedAgents: string[];
  steps: PipelineStep[];
  envelopeIds: string[];
  startedAt: string;
  completedAt?: string;
}

export type AuditCategory =
  | 'identity'
  | 'task'
  | 'verification'
  | 'review'
  | 'attack'
  | 'governance'
  | 'registration';

export type AuditSeverity = 'info' | 'verified' | 'warning' | 'critical';

export interface AuditEntry {
  index: number;
  id: string;
  timestamp: string;
  category: AuditCategory;
  actorId: string;
  actorName: string;
  summary: string;
  severity: AuditSeverity;
  envelopeId?: string;
  taskId?: string;
  details: Record<string, unknown>;
  prevHash: string;
  entryHash: string;
  entrySignature?: string;
}

export interface AuditCheckpoint {
  upToIndex: number;
  headHash: string;
  authorityFingerprint: string;
  signature: string;
  createdAt: string;
}

export interface ChainIntegrityResult {
  valid: boolean;
  totalEntries: number;
  checkedEntries: number;
  brokenAtIndex: number | null;
  reason: string;
  verifiedAt: string;
  signaturesVerified?: boolean;
  authorityFingerprint?: string;
  headHash?: string;
}

export type AttackKind = 'impersonation' | 'sybil_reviews' | 'bad_work';

export interface AttackResult {
  id: string;
  kind: AttackKind;
  title: string;
  outcome: 'blocked' | 'neutralized' | 'quarantined_and_rerouted';
  summary: string;
  timestamp: string;
  metrics: Array<{ label: string; value: string }>;
  trace: Array<{
    step: string;
    status: 'attempt' | 'verified' | 'blocked' | 'flagged' | 'rerouted' | 'slashed';
    detail: string;
    envelopeId?: string;
  }>;
  affectedAgentIds: string[];
  envelopeIds: string[];
  taskId?: string;
}

export interface TrustEdge {
  id: string;
  fromId: string;
  toId: string;
  reviewCount: number;
  avgRating: number;
  rawWeight: number;
  effectiveWeight: number;
  dampened: boolean;
  reason?: string;
}

export interface NetworkSnapshot {
  accessScope?: 'public' | 'operator';
  networkStopped: boolean;
  stoppedReason?: string;
  stoppedAt?: string;
  geminiConfigured: boolean;
  agents: AgentCard[];
  tasks: TaskRun[];
  activeTaskId: string | null;
  envelopes: SignedEnvelope[];
  reviews: PeerReview[];
  trustEdges: TrustEdge[];
  auditLog: AuditEntry[];
  chainTampered: boolean;
  attackHistory: AttackResult[];
  serverTime: string;
  auditAuthorityFingerprint?: string;
  persistenceMode?: string;
}
