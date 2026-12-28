import crypto from 'node:crypto';
import path from 'node:path';
import type { Response } from 'express';
import type {
  AgentCard,
  AgentOrigin,
  AgentRole,
  AgentStatus,
  AttackResult,
  AuditCategory,
  AuditSeverity,
  ChainIntegrityResult,
  EnvelopeType,
  EnvelopeVerification,
  NetworkSnapshot,
  PeerReview,
  SignedEnvelope,
  TaskRun,
} from '../shared/types.ts';
import {
  canonicalizeJson,
  generateAgentKeyPair,
  generateNonce,
  signEnvelope,
  verifyEnvelopeSignature,
  type Ed25519KeyPair,
} from './crypto.ts';
import { AuditLedger, type SerializedAuditLedger } from './audit.ts';
import { EventBus, type SseScope } from './eventBus.ts';
import { AtomicFileAdapter, type PersistenceAdapter } from './persistence.ts';
import { AuthService, type StoredAuthCredential } from './security.ts';
import { computeTrustNetwork } from './trust.ts';
import { isGeminiApiKeyConfigured } from './verifier.ts';
import { performWebhookChallenge, type WebhookChallengeOptions } from './webhook.ts';

interface InternalAgentRecord extends AgentCard {
  privateKeyPem?: string;
}

export interface PersistedState {
  version: 2;
  systemKeyPair: Ed25519KeyPair;
  agents: InternalAgentRecord[];
  tasks: TaskRun[];
  activeTaskId: string | null;
  envelopes: SignedEnvelope[];
  reviews: PeerReview[];
  audit: SerializedAuditLedger;
  attackHistory: AttackResult[];
  usedNonces: Array<[string, number]>;
  networkStopped: boolean;
  stoppedReason?: string;
  stoppedAt?: string;
  authCredential: StoredAuthCredential | null;
}

const NONCE_TTL_MS = 10 * 60 * 1000;
const MAX_AGENTS = 100;
const MAX_ENVELOPES = 200;
const MAX_TASKS = 30;
const MAX_REVIEWS = 300;
const MAX_ATTACKS = 40;
const DEFAULT_DATA_FILE = path.resolve(process.cwd(), 'data', 'aegis-state.json');

export class ExternalKeyCustodyError extends Error {
  public readonly code = 'EXTERNAL_KEY_CUSTODY';
  constructor(message: string) {
    super(message);
    this.name = 'ExternalKeyCustodyError';
  }
}

/**
 * Slim orchestrator composing:
 * - PersistenceAdapter (atomic JSON file storage, swappable for Postgres/Firestore)
 * - AuditLedger (Ed25519-signed SHA-256 chain with checkpoints & non-destructive tamper sim)
 * - EventBus (SSE fan-out with clean shutdown)
 * - AuthService (salted scrypt one-time setup / env override + HMAC Bearer tokens)
 * - Per-task AbortController map (eliminates concurrent-task cancellation races)
 * - Honest key custody (zero silent fallback to systemKeyPair for external agents)
 */
export class AegisStore {
  private agents = new Map<string, InternalAgentRecord>();
  private tasks: TaskRun[] = [];
  private activeTaskId: string | null = null;
  private envelopes: SignedEnvelope[] = [];
  private reviews: PeerReview[] = [];
  private attackHistory: AttackResult[] = [];
  private usedNonces = new Map<string, number>();
  private taskAbortControllers = new Map<string, AbortController>();
  private networkStopped = false;
  private stoppedReason?: string;
  private stoppedAt?: string;
  private systemKeyPair: Ed25519KeyPair = generateAgentKeyPair();
  private authCredential: StoredAuthCredential | null = null;

  private readonly persistence: PersistenceAdapter<PersistedState>;
  private audit: AuditLedger;
  private readonly events = new EventBus();
  public readonly auth: AuthService;

  constructor(persistence?: PersistenceAdapter<PersistedState>, initialState?: PersistedState | null) {
    const dataPath = process.env.AEGIS_DATA_FILE?.trim() || DEFAULT_DATA_FILE;
    this.persistence = persistence ?? new AtomicFileAdapter<PersistedState>(dataPath);
    this.audit = new AuditLedger(this.systemKeyPair);
    this.auth = new AuthService({
      getCredential: () => this.authCredential,
      saveCredential: (cred) => {
        this.authCredential = cred;
        this.persist();
        this.persistence.flush();
      },
    });

    const loaded = initialState !== undefined ? initialState : this.persistence.load();
    if (loaded && loaded.version === 2 && loaded.systemKeyPair?.privateKeyPem) {
      this.hydrate(loaded);
    } else {
      this.seedInitialNetwork();
      this.persist();
    }
  }

  private hydrate(state: PersistedState): void {
    this.systemKeyPair = state.systemKeyPair;
    this.audit.setAuthority(this.systemKeyPair);
    this.agents = new Map(
      (Array.isArray(state.agents) ? state.agents : []).map((a) => [
        a.id,
        {
          ...a,
          owner: a.owner ?? (a.origin === 'builtin' ? 'tweetAI Core' : 'External Contributor'),
          permissions: Array.isArray(a.permissions) && a.permissions.length > 0
            ? a.permissions
            : a.role === 'verifier' || a.role === 'backup_verifier'
              ? ['audit_claims', 'sign_verdict', 'issue_review']
              : ['emit_handoff', 'issue_review'],
        },
      ]),
    );
    this.tasks = Array.isArray(state.tasks) ? state.tasks.slice(0, MAX_TASKS) : [];
    // Mark any in-flight tasks interrupted by restart as aborted
    for (const t of this.tasks) {
      if (t.status === 'running') {
        t.status = 'aborted';
        t.verdict = 'aborted';
        t.completedAt = new Date().toISOString();
        t.finalSummary = 'Interrupted by server restart.';
      }
    }
    this.activeTaskId = state.activeTaskId ?? this.tasks[0]?.id ?? null;
    this.envelopes = Array.isArray(state.envelopes) ? state.envelopes.slice(0, MAX_ENVELOPES) : [];
    this.reviews = Array.isArray(state.reviews) ? state.reviews.slice(0, MAX_REVIEWS) : [];
    this.attackHistory = Array.isArray(state.attackHistory) ? state.attackHistory.slice(0, MAX_ATTACKS) : [];
    this.usedNonces = new Map(Array.isArray(state.usedNonces) ? state.usedNonces : []);
    this.pruneExpiredNonces();
    this.networkStopped = Boolean(state.networkStopped);
    this.stoppedReason = state.stoppedReason;
    this.stoppedAt = state.stoppedAt;
    this.authCredential = state.authCredential ?? null;
    if (state.audit?.entries) {
      this.audit = new AuditLedger(this.systemKeyPair, state.audit);
    } else {
      this.audit.reset(this.systemKeyPair);
    }
    this.recomputeTrust();
  }

  private serialize(): PersistedState {
    return {
      version: 2,
      systemKeyPair: this.systemKeyPair,
      agents: Array.from(this.agents.values()),
      tasks: this.tasks.slice(0, MAX_TASKS),
      activeTaskId: this.activeTaskId,
      envelopes: this.envelopes.slice(0, MAX_ENVELOPES),
      reviews: this.reviews.slice(0, MAX_REVIEWS),
      audit: this.audit.serialize(),
      attackHistory: this.attackHistory.slice(0, MAX_ATTACKS),
      usedNonces: Array.from(this.usedNonces.entries()),
      networkStopped: this.networkStopped,
      stoppedReason: this.stoppedReason,
      stoppedAt: this.stoppedAt,
      authCredential: this.authCredential,
    };
  }

  private persist(): void {
    this.persistence.save(this.serialize());
  }

  public flushPersistence(): void {
    this.persistence.flush();
  }

  public shutdown(): void {
    for (const controller of this.taskAbortControllers.values()) {
      controller.abort();
    }
    this.taskAbortControllers.clear();
    this.events.closeAll();
    this.persistence.flush();
  }

  public isGeminiConfigured(): boolean {
    return isGeminiApiKeyConfigured();
  }

  public addSseClient(res: Response, scope: SseScope = 'public'): void {
    this.events.addClient(res, scope);
  }

  public removeSseClient(res: Response): void {
    this.events.removeClient(res);
  }

  public getSseClientCount(scope?: SseScope): number {
    return this.events.clientCount(scope);
  }

  public broadcast(event = 'snapshot', payload?: unknown): void {
    if (payload !== undefined) {
      this.events.broadcast(event, payload);
      return;
    }
    if (this.events.clientCount('public') > 0) {
      this.events.broadcast(event, this.getPublicSnapshot(), 'public');
    }
    if (this.events.clientCount('operator') > 0) {
      this.events.broadcast(event, this.getSnapshot(), 'operator');
    }
  }

  public startTaskAbortController(taskId: string): AbortController {
    const controller = new AbortController();
    this.taskAbortControllers.set(taskId, controller);
    return controller;
  }

  public clearTaskAbortController(taskId: string): void {
    this.taskAbortControllers.delete(taskId);
  }

  public isNetworkStopped(): boolean {
    return this.networkStopped;
  }

  /**
   * Computes trust network EXACTLY ONCE per snapshot build.
   */
  public getSnapshot(): NetworkSnapshot {
    const trustEdges = this.recomputeTrust();
    const publicAgents: AgentCard[] = Array.from(this.agents.values()).map(
      ({ privateKeyPem: _privateKey, ...card }) => card,
    );

    return {
      accessScope: 'operator',
      networkStopped: this.networkStopped,
      stoppedReason: this.stoppedReason,
      stoppedAt: this.stoppedAt,
      geminiConfigured: this.isGeminiConfigured(),
      agents: publicAgents,
      tasks: this.tasks.slice(0, 12),
      activeTaskId: this.activeTaskId,
      envelopes: this.envelopes.slice(0, 80),
      reviews: this.reviews.slice(0, 80),
      trustEdges,
      auditLog: this.audit.getEntries(120),
      chainTampered: this.audit.isTamperSimulated(),
      attackHistory: this.attackHistory.slice(0, 15),
      serverTime: new Date().toISOString(),
      auditAuthorityFingerprint: this.systemKeyPair.keyFingerprint,
      persistenceMode: this.persistence.describe(),
    };
  }

  /**
   * Minimal redacted summary snapshot safe for unauthenticated visitors and public SSE.
   * Omits webhook URLs, signed envelope payloads, peer review details, raw audit log entries,
   * attack traces, and internal persistence metadata.
   */
  public getPublicSnapshot(): NetworkSnapshot {
    const trustEdges = this.recomputeTrust();
    const publicAgents: AgentCard[] = Array.from(this.agents.values()).map(
      ({ privateKeyPem: _privateKey, webhookUrl: _webhookUrl, ...card }) => card,
    );
    const summaryTasks: TaskRun[] = this.tasks.slice(0, 12).map((task) => ({
      ...task,
      errorMessage: undefined,
      evidence: [],
      claims: [],
      envelopeIds: [],
      steps: task.steps.map(({ envelopeId: _envId, ...step }) => step),
    }));

    return {
      accessScope: 'public',
      networkStopped: this.networkStopped,
      stoppedReason: this.networkStopped ? 'Global Emergency Stop is active.' : undefined,
      stoppedAt: this.stoppedAt,
      geminiConfigured: this.isGeminiConfigured(),
      agents: publicAgents,
      tasks: summaryTasks,
      activeTaskId: this.activeTaskId,
      envelopes: [],
      reviews: [],
      trustEdges,
      auditLog: [],
      chainTampered: this.audit.isTamperSimulated(),
      attackHistory: [],
      serverTime: new Date().toISOString(),
      auditAuthorityFingerprint: this.systemKeyPair.keyFingerprint,
    };
  }

  public resetNetwork(): void {
    for (const controller of this.taskAbortControllers.values()) {
      controller.abort();
    }
    this.taskAbortControllers.clear();

    // Preserve claimed operator credential across demo baseline resets so auth stays locked
    const savedCredential = this.authCredential;

    this.agents.clear();
    this.tasks = [];
    this.activeTaskId = null;
    this.envelopes = [];
    this.reviews = [];
    this.attackHistory = [];
    this.usedNonces.clear();
    this.networkStopped = false;
    this.stoppedReason = undefined;
    this.stoppedAt = undefined;
    this.systemKeyPair = generateAgentKeyPair();
    this.audit.reset(this.systemKeyPair);
    this.authCredential = savedCredential;
    this.seedInitialNetwork();
    this.persist();
    this.broadcast('snapshot');
  }

  private seedInitialNetwork(): void {
    const now = Date.now();
    const builtins: Array<{
      id: string;
      name: string;
      owner: string;
      permissions: string[];
      role: AgentRole;
      roleLabel: string;
      description: string;
      capabilities: string[];
      ageDays: number;
      completedTasks: number;
    }> = [
      {
        id: 'scout',
        name: 'Scout',
        owner: 'tweetAI Core',
        permissions: ['read_sources', 'emit_handoff', 'issue_review'],
        role: 'scout',
        roleLabel: 'Evidence Researcher',
        description: 'Discovers primary sources, collects verifiable URLs, and prepares signed research dossiers for downstream analysis.',
        capabilities: ['web_search', 'source_grounding', 'citation_extraction'],
        ageDays: 42,
        completedTasks: 3,
      },
      {
        id: 'analyst',
        name: 'Analyst',
        owner: 'tweetAI Core',
        permissions: ['read_evidence', 'emit_handoff', 'issue_review'],
        role: 'analyst',
        roleLabel: 'Claim Synthesizer',
        description: 'Synthesizes structured factual claims strictly anchored to Scout source identifiers with explicit uncertainty flags.',
        capabilities: ['claim_synthesis', 'citation_mapping', 'structured_brief'],
        ageDays: 38,
        completedTasks: 3,
      },
      {
        id: 'verifier',
        name: 'Verifier',
        owner: 'tweetAI Core',
        permissions: ['audit_claims', 'sign_verdict', 'issue_review', 'quarantine_peer'],
        role: 'verifier',
        roleLabel: 'Independent Auditor',
        description: 'Audits every claim against primary evidence, rejects unsupported stats, signs final verdicts, and issues peer reviews.',
        capabilities: ['fact_audit', 'citation_verification', 'verdict_signing'],
        ageDays: 64,
        completedTasks: 4,
      },
      {
        id: 'backup-verifier',
        name: 'Backup Verifier',
        owner: 'tweetAI Safety Desk',
        permissions: ['audit_claims', 'sign_verdict', 'issue_review'],
        role: 'backup_verifier',
        roleLabel: 'Standby Auditor',
        description: 'Clean failover auditor that automatically takes over when a primary agent fails verification or is quarantined.',
        capabilities: ['fact_audit', 'failover_review', 'verdict_signing'],
        ageDays: 51,
        completedTasks: 2,
      },
    ];

    for (const def of builtins) {
      const kp = generateAgentKeyPair();
      const createdAt = new Date(now - def.ageDays * 86_400_000).toISOString();
      const cardSig = signEnvelope(
        {
          senderId: 'gateway',
          recipientId: def.id,
          type: 'agent_registration',
          payload: {
            id: def.id,
            name: def.name,
            role: def.role,
            fingerprint: kp.keyFingerprint,
            capabilities: def.capabilities,
          },
          timestamp: createdAt,
          nonce: generateNonce(),
        },
        this.systemKeyPair.privateKeyPem,
      );

      this.agents.set(def.id, {
        id: def.id,
        name: def.name,
        owner: def.owner,
        permissions: def.permissions,
        role: def.role,
        roleLabel: def.roleLabel,
        description: def.description,
        capabilities: def.capabilities,
        publicKeyPem: kp.publicKeyPem,
        privateKeyPem: kp.privateKeyPem,
        keyFingerprint: kp.keyFingerprint,
        keyCustody: 'local_sandbox',
        origin: 'builtin',
        status: 'active',
        createdAt,
        ageDays: def.ageDays,
        completedTasks: def.completedTasks,
        failedAudits: 0,
        trustScore: 80,
        rawAverageRating: 4.8,
        weightedAverageRating: 4.8,
        sybilFlag: false,
        trustBreakdown: {
          baseScore: 52,
          weightedEndorsementBonus: 20,
          taskProofBonus: 19.5,
          auditPenalty: 0,
          maturityFactor: 1,
          sybilDampening: 0,
          finalScore: 85,
          rawAverageRating: 4.8,
          weightedAverageRating: 4.8,
        },
        cardSignature: cardSig,
      });
    }

    const seedReviews = [
      { from: 'verifier', to: 'scout', rating: 5, comment: 'All cited primary sources resolved and matched quoted metrics.', offsetMs: 86_400_000 * 6 },
      { from: 'analyst', to: 'scout', rating: 5, comment: 'Clean evidence dossier with well-scoped publication dates.', offsetMs: 86_400_000 * 4 },
      { from: 'verifier', to: 'analyst', rating: 5, comment: 'Claims remained faithful to provided evidence without extrapolation.', offsetMs: 86_400_000 * 5 },
      { from: 'scout', to: 'verifier', rating: 5, comment: 'Thorough line-by-line audit notes and timely signed verdict.', offsetMs: 86_400_000 * 3 },
      { from: 'analyst', to: 'verifier', rating: 5, comment: 'Objective qualification rules applied consistently.', offsetMs: 86_400_000 * 2 },
      { from: 'backup-verifier', to: 'scout', rating: 4, comment: 'Good source breadth; secondary trade citation included for cross-check.', offsetMs: 86_400_000 * 2 },
      { from: 'verifier', to: 'backup-verifier', rating: 5, comment: 'Passed standby audit parity test with zero discrepancies.', offsetMs: 86_400_000 * 7 },
    ];

    for (const sr of seedReviews) {
      this.createSignedReview({
        taskId: 'seed-baseline',
        reviewerId: sr.from,
        subjectId: sr.to,
        rating: sr.rating,
        comment: sr.comment,
        timestamp: new Date(now - sr.offsetMs).toISOString(),
        skipAudit: true,
      });
    }

    this.recomputeTrust();

    this.appendAudit({
      category: 'identity',
      actorId: 'gateway',
      actorName: 'tweetAI Gateway',
      summary: 'Initialized Ed25519 trust registry with 4 built-in sandbox agents',
      severity: 'verified',
      details: {
        agents: builtins.map((b) => b.name),
        algorithm: 'Ed25519',
        chainAlgorithm: 'SHA-256 + Ed25519-signed entries',
        authorityFingerprint: this.systemKeyPair.keyFingerprint,
      },
    });

    this.appendAudit({
      category: 'review',
      actorId: 'verifier',
      actorName: 'Verifier',
      summary: 'Seeded 7 verified historical peer reviews across active agents',
      severity: 'info',
      details: { reviewCount: seedReviews.length },
    });
  }

  public getAgent(id: string): InternalAgentRecord | undefined {
    return this.agents.get(id);
  }

  public getAgents(): AgentCard[] {
    return Array.from(this.agents.values()).map(({ privateKeyPem: _p, ...card }) => card);
  }

  public getPublicAgent(id: string): AgentCard | undefined {
    const rec = this.agents.get(id);
    if (!rec) return undefined;
    const { privateKeyPem: _privateKey, ...card } = rec;
    return card;
  }

  private enforceAgentBound(): void {
    if (this.agents.size <= MAX_AGENTS) return;
    // Evict oldest non-builtin agents first (sybil probes / rogue probes before external contributors)
    const evictable = Array.from(this.agents.values())
      .filter((a) => a.origin !== 'builtin')
      .sort((a, b) => {
        const rankA = a.origin === 'sybil_probe' ? 0 : 1;
        const rankB = b.origin === 'sybil_probe' ? 0 : 1;
        if (rankA !== rankB) return rankA - rankB;
        return Date.parse(a.createdAt) - Date.parse(b.createdAt);
      });
    const toDrop = this.agents.size - MAX_AGENTS;
    for (let i = 0; i < Math.min(toDrop, evictable.length); i += 1) {
      this.agents.delete(evictable[i].id);
    }
  }

  public registerAgent(input: {
    id?: string;
    name: string;
    owner?: string;
    permissions?: string[];
    role?: AgentRole;
    roleLabel?: string;
    description: string;
    capabilities: string[];
    publicKeyPem: string;
    keyFingerprint: string;
    origin: AgentOrigin;
    webhookUrl?: string;
    ageDays?: number;
    privateKeyPem?: string;
    skipBroadcast?: boolean;
    skipAudit?: boolean;
  }): AgentCard {
    const slug =
      input.id ??
      `${input.name
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '')}-${crypto.randomBytes(2).toString('hex')}`;

    const createdAt = new Date().toISOString();
    const keyCustody: 'local_sandbox' | 'external_public_only' = input.privateKeyPem
      ? 'local_sandbox'
      : 'external_public_only';

    const cardSignature = signEnvelope(
      {
        senderId: 'gateway',
        recipientId: slug,
        type: 'agent_registration',
        payload: {
          id: slug,
          name: input.name,
          fingerprint: input.keyFingerprint,
          capabilities: input.capabilities,
          origin: input.origin,
          keyCustody,
        },
        timestamp: createdAt,
        nonce: generateNonce(),
      },
      this.systemKeyPair.privateKeyPem,
    );

    const record: InternalAgentRecord = {
      id: slug,
      name: input.name,
      owner: input.owner?.trim() || (input.origin === 'builtin' ? 'tweetAI Core' : 'External Contributor'),
      permissions:
        input.permissions && input.permissions.length > 0
          ? input.permissions
          : ['emit_handoff', 'issue_review'],
      role: input.role ?? (input.origin === 'sybil_probe' ? 'attacker' : 'external'),
      roleLabel: input.roleLabel ?? (input.origin === 'sybil_probe' ? 'Unverified Probe' : 'External Contributor'),
      description: input.description,
      capabilities: input.capabilities,
      publicKeyPem: input.publicKeyPem,
      keyFingerprint: input.keyFingerprint,
      privateKeyPem: input.privateKeyPem,
      keyCustody,
      origin: input.origin,
      status: 'active',
      webhookUrl: input.webhookUrl,
      createdAt,
      ageDays: input.ageDays ?? 0.2,
      completedTasks: 0,
      failedAudits: 0,
      trustScore: 20,
      rawAverageRating: 0,
      weightedAverageRating: 0,
      sybilFlag: false,
      trustBreakdown: {
        baseScore: 19.7,
        weightedEndorsementBonus: 0,
        taskProofBonus: 0,
        auditPenalty: 0,
        maturityFactor: 0.15,
        sybilDampening: 0,
        finalScore: 20,
        rawAverageRating: 0,
        weightedAverageRating: 0,
      },
      cardSignature,
    };

    this.agents.set(slug, record);
    this.enforceAgentBound();
    this.recomputeTrust();

    if (!input.skipAudit) {
      this.appendAudit({
        category: 'registration',
        actorId: slug,
        actorName: input.name,
        summary: `Registered ${input.origin} agent "${input.name}" (${keyCustody}) with Ed25519 key ${input.keyFingerprint}`,
        severity: 'verified',
        details: {
          agentId: slug,
          fingerprint: input.keyFingerprint,
          capabilities: input.capabilities,
          keyCustody,
          webhookConfigured: Boolean(input.webhookUrl),
        },
      });
    }

    this.persist();
    if (!input.skipBroadcast) {
      this.broadcast('snapshot');
    }
    const { privateKeyPem: _p, ...card } = record;
    return card;
  }

  public setAgentStatus(agentId: string, status: AgentStatus, reason: string): AgentCard | null {
    const agent = this.agents.get(agentId);
    if (!agent) return null;

    if (agent.status === 'revoked' && status !== 'revoked') {
      throw new Error(`Agent "${agent.name}" key is permanently revoked. Reset the demo network to re-issue.`);
    }

    const prevStatus = agent.status;
    agent.status = status;
    this.recomputeTrust();

    const severity: AuditSeverity =
      status === 'revoked' ? 'critical' : status === 'quarantined' || status === 'paused' ? 'warning' : 'verified';

    this.appendAudit({
      category: 'governance',
      actorId: 'operator',
      actorName: 'Human Operator',
      summary: `Changed ${agent.name} status from ${prevStatus} to ${status}`,
      severity,
      details: { agentId, previousStatus: prevStatus, newStatus: status, reason },
    });

    this.persist();
    this.broadcast('snapshot');
    const { privateKeyPem: _p, ...card } = agent;
    return card;
  }

  public incrementCompletedTask(agentId: string): void {
    const agent = this.agents.get(agentId);
    if (agent) {
      agent.completedTasks += 1;
      this.recomputeTrust();
      this.persist();
    }
  }

  public recordFailedAudit(agentId: string, reason: string): void {
    const agent = this.agents.get(agentId);
    if (agent) {
      agent.failedAudits += 1;
      agent.status = 'quarantined';
      this.recomputeTrust();
      this.appendAudit({
        category: 'governance',
        actorId: 'verifier',
        actorName: 'Verifier',
        summary: `Slashed trust and quarantined ${agent.name} after failed claim audit`,
        severity: 'critical',
        details: { agentId, failedAudits: agent.failedAudits, reason, newTrustScore: agent.trustScore },
      });
      this.persist();
    }
  }

  public submitEnvelope(input: {
    taskId?: string;
    senderId: string;
    recipientId: string;
    type: EnvelopeType;
    payload: Record<string, unknown>;
    timestamp?: string;
    nonce?: string;
    signature: string;
    overrideAllowWhenStopped?: boolean;
  }): SignedEnvelope {
    const timestamp = input.timestamp ?? new Date().toISOString();
    const nonce = input.nonce ?? generateNonce();
    const sender = this.agents.get(input.senderId);
    const recipient = this.agents.get(input.recipientId);

    this.pruneExpiredNonces();

    let verification: EnvelopeVerification = 'valid';
    let reason = 'Valid Ed25519 signature, fresh nonce, and active sender key.';

    if (this.networkStopped && !input.overrideAllowWhenStopped) {
      verification = 'network_stopped';
      reason = 'Global Emergency Stop is active. Autonomous dispatch is frozen.';
    } else if (!sender) {
      verification = 'unknown_sender';
      reason = `Sender "${input.senderId}" is not registered in the trust directory.`;
    } else if (sender.status === 'revoked') {
      verification = 'sender_revoked';
      reason = `Sender "${sender.name}" key has been permanently revoked.`;
    } else if (sender.status === 'quarantined') {
      verification = 'sender_quarantined';
      reason = `Sender "${sender.name}" is quarantined pending human review.`;
    } else if (sender.status === 'paused') {
      verification = 'sender_paused';
      reason = `Sender "${sender.name}" is paused by human operator.`;
    } else if (this.usedNonces.has(nonce)) {
      verification = 'replayed_nonce';
      reason = `Duplicate nonce ${nonce.slice(0, 12)}... detected and blocked (replay attack prevention).`;
    } else {
      const ageMs = Math.abs(Date.now() - Date.parse(timestamp));
      if (!Number.isFinite(ageMs) || ageMs > 5 * 60 * 1000) {
        verification = 'expired_timestamp';
        reason = 'Envelope timestamp falls outside the 5-minute freshness window.';
      } else {
        const sigOk = verifyEnvelopeSignature(
          {
            senderId: input.senderId,
            recipientId: input.recipientId,
            type: input.type,
            payload: input.payload,
            timestamp,
            nonce,
          },
          input.signature,
          sender.publicKeyPem,
        );
        if (!sigOk) {
          verification = 'invalid_signature';
          reason = `Ed25519 signature verification failed against ${sender.name}'s registered public key (${sender.keyFingerprint}).`;
        }
      }
    }

    if (verification === 'valid') {
      this.usedNonces.set(nonce, Date.now());
    }

    const envelope: SignedEnvelope = {
      id: `env-${crypto.randomBytes(4).toString('hex')}`,
      taskId: input.taskId,
      senderId: input.senderId,
      senderName: sender?.name ?? input.senderId,
      recipientId: input.recipientId,
      recipientName: recipient?.name ?? input.recipientId,
      type: input.type,
      payload: input.payload,
      timestamp,
      nonce,
      signature: input.signature,
      verification,
      reason,
    };

    this.envelopes.unshift(envelope);
    if (this.envelopes.length > MAX_ENVELOPES) {
      this.envelopes.length = MAX_ENVELOPES;
    }

    this.persist();
    return envelope;
  }

  /**
   * Signs an envelope using ONLY the sender's own local sandbox private key.
   * Refuses to silently substitute systemKeyPair for external agents.
   */
  public issueAndSubmitFromAgent(input: {
    taskId?: string;
    senderId: string;
    recipientId: string;
    type: EnvelopeType;
    payload: Record<string, unknown>;
    overrideAllowWhenStopped?: boolean;
  }): SignedEnvelope {
    const sender = this.agents.get(input.senderId);
    if (!sender) {
      throw new Error(`Agent "${input.senderId}" is not registered.`);
    }
    if (!sender.privateKeyPem) {
      throw new ExternalKeyCustodyError(
        `Agent "${sender.name}" holds its own external private key. The gateway will not forge signatures on its behalf.`,
      );
    }

    const timestamp = new Date().toISOString();
    const nonce = generateNonce();
    const signature = signEnvelope(
      {
        senderId: input.senderId,
        recipientId: input.recipientId,
        type: input.type,
        payload: input.payload,
        timestamp,
        nonce,
      },
      sender.privateKeyPem,
    );
    return this.submitEnvelope({
      taskId: input.taskId,
      senderId: input.senderId,
      recipientId: input.recipientId,
      type: input.type,
      payload: input.payload,
      timestamp,
      nonce,
      signature,
      overrideAllowWhenStopped: input.overrideAllowWhenStopped,
    });
  }

  /**
   * Records a peer review strictly signed by the reviewer's own Ed25519 key.
   * For external agents without local sandbox keys, callers must supply a valid
   * client-signed signature + timestamp + nonce verified against publicKeyPem.
   */
  public createSignedReview(input: {
    taskId: string;
    reviewerId: string;
    subjectId: string;
    rating: number;
    comment: string;
    timestamp?: string;
    nonce?: string;
    externalSignature?: string;
    skipAudit?: boolean;
  }): PeerReview | null {
    const reviewer = this.agents.get(input.reviewerId);
    const subject = this.agents.get(input.subjectId);
    if (!reviewer || !subject) return null;

    const timestamp = input.timestamp ?? new Date().toISOString();
    const nonce = input.nonce ?? generateNonce();
    const clampedRating = Math.max(1, Math.min(5, Math.round(input.rating)));
    const payload = { taskId: input.taskId, rating: clampedRating, comment: input.comment };

    let signature: string;
    if (input.externalSignature) {
      const ok = verifyEnvelopeSignature(
        {
          senderId: reviewer.id,
          recipientId: subject.id,
          type: 'review',
          payload,
          timestamp,
          nonce,
        },
        input.externalSignature,
        reviewer.publicKeyPem,
      );
      if (!ok) {
        throw new Error(`Provided Ed25519 review signature failed verification against ${reviewer.name}'s public key.`);
      }
      signature = input.externalSignature;
    } else if (reviewer.privateKeyPem) {
      signature = signEnvelope(
        {
          senderId: reviewer.id,
          recipientId: subject.id,
          type: 'review',
          payload,
          timestamp,
          nonce,
        },
        reviewer.privateKeyPem,
      );
    } else {
      throw new ExternalKeyCustodyError(
        `External agent "${reviewer.name}" holds its private key externally. Submit a client-signed Ed25519 signature to record a verified review.`,
      );
    }

    const review: PeerReview = {
      id: `rev-${crypto.randomBytes(4).toString('hex')}`,
      taskId: input.taskId,
      reviewerId: reviewer.id,
      reviewerName: reviewer.name,
      subjectId: subject.id,
      subjectName: subject.name,
      rating: clampedRating,
      comment: input.comment,
      rawWeight: 1,
      effectiveWeight: 1,
      signature,
      timestamp,
    };

    this.reviews.unshift(review);
    if (this.reviews.length > MAX_REVIEWS) {
      this.reviews.length = MAX_REVIEWS;
    }
    this.recomputeTrust();

    if (!input.skipAudit) {
      this.appendAudit({
        category: 'review',
        actorId: reviewer.id,
        actorName: reviewer.name,
        summary: `${reviewer.name} rated ${subject.name} ${review.rating}/5 (effective weight ${review.effectiveWeight.toFixed(2)})`,
        severity: review.effectiveWeight <= 0.1 ? 'warning' : 'info',
        taskId: input.taskId,
        details: {
          subjectId: subject.id,
          rating: review.rating,
          rawWeight: review.rawWeight,
          effectiveWeight: review.effectiveWeight,
          flaggedReason: review.flaggedReason,
          signatureVerified: true,
        },
      });
    }

    this.persist();
    return review;
  }

  public addTask(task: TaskRun): void {
    this.tasks.unshift(task);
    if (this.tasks.length > MAX_TASKS) {
      this.tasks.length = MAX_TASKS;
    }
    this.activeTaskId = task.id;
    this.persist();
    this.broadcast('snapshot');
  }

  public updateTask(task: TaskRun): void {
    const idx = this.tasks.findIndex((t) => t.id === task.id);
    if (idx >= 0) {
      this.tasks[idx] = task;
    } else {
      this.tasks.unshift(task);
      if (this.tasks.length > MAX_TASKS) {
        this.tasks.length = MAX_TASKS;
      }
    }
    this.persist();
    this.broadcast('snapshot');
  }

  public getTask(id: string): TaskRun | undefined {
    return this.tasks.find((t) => t.id === id);
  }

  public addAttackResult(result: AttackResult): void {
    this.attackHistory.unshift(result);
    if (this.attackHistory.length > MAX_ATTACKS) {
      this.attackHistory.length = MAX_ATTACKS;
    }
    this.persist();
    this.broadcast('snapshot');
  }

  public triggerEmergencyStop(reason = 'Human operator triggered Global Emergency Stop'): void {
    this.networkStopped = true;
    this.stoppedReason = reason;
    this.stoppedAt = new Date().toISOString();

    for (const controller of this.taskAbortControllers.values()) {
      controller.abort();
    }
    this.taskAbortControllers.clear();

    for (const task of this.tasks) {
      if (task.status === 'running') {
        task.status = 'aborted';
        task.verdict = 'aborted';
        task.completedAt = new Date().toISOString();
        task.finalSummary = 'Execution halted immediately by Global Emergency Stop.';
        task.steps.push({
          id: `step-${crypto.randomBytes(3).toString('hex')}`,
          stage: 'system',
          agentId: 'operator',
          agentName: 'Human Operator',
          action: 'Emergency Stop activated',
          status: 'aborted',
          detail: reason,
          timestamp: new Date().toISOString(),
        });
      }
    }

    this.appendAudit({
      category: 'governance',
      actorId: 'operator',
      actorName: 'Human Operator',
      summary: 'GLOBAL EMERGENCY STOP activated — all active agent runs aborted',
      severity: 'critical',
      details: { reason, networkStopped: true },
    });

    this.persist();
    this.broadcast('snapshot');
  }

  public resumeNetwork(): void {
    this.networkStopped = false;
    this.stoppedReason = undefined;
    this.stoppedAt = undefined;
    this.appendAudit({
      category: 'governance',
      actorId: 'operator',
      actorName: 'Human Operator',
      summary: 'Resumed tweetAI autonomous dispatch after human safety review',
      severity: 'verified',
      details: { networkStopped: false },
    });
    this.persist();
    this.broadcast('snapshot');
  }

  public appendAudit(input: {
    category: AuditCategory;
    actorId: string;
    actorName: string;
    summary: string;
    severity: AuditSeverity;
    envelopeId?: string;
    taskId?: string;
    details: Record<string, unknown>;
  }) {
    const entry = this.audit.append(input);
    this.persist();
    return entry;
  }

  public verifyAuditIntegrity(): ChainIntegrityResult {
    return this.audit.verify();
  }

  public exportAuditPackage() {
    const integrity = this.audit.verifyPersisted();
    const exported = this.audit.getAllForExport();
    return {
      exportedAt: new Date().toISOString(),
      integrity,
      tamperSimulationActive: this.audit.isTamperSimulated(),
      entryCount: exported.entries.length,
      startIndex: exported.startIndex,
      anchorPrevHash: exported.anchorPrevHash,
      authorityFingerprint: exported.authorityFingerprint,
      authorityPublicKeyPem: exported.authorityPublicKeyPem,
      checkpoints: exported.checkpoints,
      entries: exported.entries,
    };
  }

  public toggleTamperTest(): { tampered: boolean; result: ChainIntegrityResult } {
    const outcome = this.audit.toggleTamperSimulation();
    this.broadcast('snapshot');
    return outcome;
  }

  public selectActiveTask(taskId: string): TaskRun | null {
    const task = this.tasks.find((t) => t.id === taskId);
    if (!task) return null;
    this.activeTaskId = task.id;
    this.persist();
    this.broadcast('snapshot');
    return task;
  }

  public verifyTamperedEnvelope(input: {
    envelopeId: string;
    payload: Record<string, unknown>;
    nonce?: string;
    timestamp?: string;
  }): {
    valid: boolean;
    originalEnvelopeId: string;
    senderName: string;
    senderFingerprint: string;
    modifiedNonce: boolean;
    modifiedPayload: boolean;
    reason: string;
    checkedAt: string;
  } {
    const original = this.envelopes.find((e) => e.id === input.envelopeId);
    if (!original) {
      throw new Error(`Envelope "${input.envelopeId}" not found.`);
    }
    const sender = this.agents.get(original.senderId);
    if (!sender) {
      throw new Error(`Sender "${original.senderId}" is not registered.`);
    }
    const candidateNonce = typeof input.nonce === 'string' && input.nonce.trim()
      ? input.nonce.trim()
      : original.nonce;
    const candidateTimestamp = typeof input.timestamp === 'string' && input.timestamp.trim()
      ? input.timestamp.trim()
      : original.timestamp;

    const sigOk = verifyEnvelopeSignature(
      {
        senderId: original.senderId,
        recipientId: original.recipientId,
        type: original.type,
        payload: input.payload,
        timestamp: candidateTimestamp,
        nonce: candidateNonce,
      },
      original.signature,
      sender.publicKeyPem,
    );

    const modifiedNonce = candidateNonce !== original.nonce;
    // Canonical order-independent JSON comparison (reordered keys do NOT trigger false positives)
    const modifiedPayload = canonicalizeJson(input.payload) !== canonicalizeJson(original.payload);

    return {
      valid: sigOk,
      originalEnvelopeId: original.id,
      senderName: sender.name,
      senderFingerprint: sender.keyFingerprint,
      modifiedNonce,
      modifiedPayload,
      reason: sigOk
        ? `Ed25519 signature verified cleanly against ${sender.name}'s registered public key (${sender.keyFingerprint}). Payload matches what was originally signed.`
        : `Ed25519 signature verification FAILED against ${sender.name}'s registered public key (${sender.keyFingerprint}). Changing even a single character invalidates the cryptographic proof.`,
      checkedAt: new Date().toISOString(),
    };
  }

  public replayEnvelopeById(envelopeId: string): SignedEnvelope {
    const original = this.envelopes.find((e) => e.id === envelopeId);
    if (!original) {
      throw new Error(`Envelope "${envelopeId}" not found.`);
    }
    const replayed = this.submitEnvelope({
      taskId: original.taskId,
      senderId: original.senderId,
      recipientId: original.recipientId,
      type: original.type,
      payload: original.payload,
      timestamp: original.timestamp,
      nonce: original.nonce,
      signature: original.signature,
      overrideAllowWhenStopped: true,
    });

    this.appendAudit({
      category: 'attack',
      actorId: 'operator',
      actorName: 'Replay Probe',
      summary: `Replayed envelope ${original.id} (nonce ${original.nonce.slice(0, 10)}…) — gateway returned ${replayed.verification}`,
      severity: replayed.verification === 'valid' ? 'warning' : 'critical',
      envelopeId: replayed.id,
      taskId: original.taskId,
      details: {
        originalEnvelopeId: original.id,
        verification: replayed.verification,
        reason: replayed.reason,
      },
    });
    this.broadcast('snapshot');
    return replayed;
  }

  public challengeAgent(agentId: string): {
    passed: boolean;
    agentId: string;
    agentName: string;
    fingerprint: string;
    challengeNonce: string;
    envelope: SignedEnvelope;
    latencyMs: number;
  } {
    const started = Date.now();
    const agent = this.agents.get(agentId);
    if (!agent) {
      throw new Error(`Agent "${agentId}" not found.`);
    }
    if (!agent.privateKeyPem) {
      throw new ExternalKeyCustodyError(
        `"${agent.name}" keeps its private key externally. Configure a signed webhook challenge-response endpoint to verify liveness without forging its signature locally.`,
      );
    }
    const challengeNonce = generateNonce();
    const env = this.issueAndSubmitFromAgent({
      senderId: agent.id,
      recipientId: 'gateway',
      type: 'attack_probe',
      payload: {
        protocol: 'aegis-challenge-v1',
        challengeNonce,
        purpose: 'Live identity liveness check',
      },
      overrideAllowWhenStopped: true,
    });

    const passed = env.verification === 'valid';
    this.appendAudit({
      category: 'identity',
      actorId: agent.id,
      actorName: agent.name,
      summary: passed
        ? `Passed live Ed25519 challenge-response (${agent.keyFingerprint})`
        : `Failed live challenge-response: ${env.verification}`,
      severity: passed ? 'verified' : 'warning',
      envelopeId: env.id,
      details: {
        challengeNonce,
        verification: env.verification,
        reason: env.reason,
      },
    });
    this.broadcast('snapshot');

    return {
      passed,
      agentId: agent.id,
      agentName: agent.name,
      fingerprint: agent.keyFingerprint,
      challengeNonce,
      envelope: env,
      latencyMs: Math.max(1, Date.now() - started),
    };
  }

  /**
   * Executes a real DNS-rebinding-guarded outbound Ed25519 challenge-response against an
   * external agent's registered webhook URL without ever possessing its private key.
   */
  public async challengeAgentWebhook(
    agentId: string,
    overrides?: Pick<WebhookChallengeOptions, 'resolveHost' | 'fetchImpl' | 'timeoutMs'>,
  ): Promise<{
    passed: boolean;
    agentId: string;
    agentName: string;
    fingerprint: string;
    challengeNonce: string;
    envelope: SignedEnvelope;
    latencyMs: number;
  }> {
    const agent = this.agents.get(agentId);
    if (!agent) {
      throw new Error(`Agent "${agentId}" not found.`);
    }
    if (!agent.webhookUrl) {
      throw new ExternalKeyCustodyError(
        `"${agent.name}" keeps its private key externally. Configure a signed webhook challenge-response endpoint to verify liveness without forging its signature locally.`,
      );
    }

    const challengeNonce = generateNonce();
    const outcome = await performWebhookChallenge({
      agentId: agent.id,
      publicKeyPem: agent.publicKeyPem,
      keyFingerprint: agent.keyFingerprint,
      webhookUrl: agent.webhookUrl,
      challengeNonce,
      resolveHost: overrides?.resolveHost,
      fetchImpl: overrides?.fetchImpl,
      timeoutMs: overrides?.timeoutMs,
    });

    const env = this.submitEnvelope({
      senderId: agent.id,
      recipientId: 'gateway',
      type: 'attack_probe',
      payload: {
        protocol: 'aegis-challenge-v1',
        challengeNonce,
        purpose: 'Live identity liveness check',
      },
      timestamp: outcome.timestamp,
      nonce: outcome.nonce,
      signature: outcome.signature,
      overrideAllowWhenStopped: true,
    });

    const passed = outcome.passed && env.verification === 'valid';
    this.appendAudit({
      category: 'identity',
      actorId: agent.id,
      actorName: agent.name,
      summary: passed
        ? `Passed external webhook Ed25519 challenge-response (${agent.keyFingerprint})`
        : `Failed external webhook challenge-response: ${outcome.reason}`,
      severity: passed ? 'verified' : 'warning',
      envelopeId: env.id,
      details: {
        challengeNonce,
        verification: env.verification,
        reason: passed ? env.reason : outcome.reason,
        resolvedAddresses: outcome.resolvedAddresses,
        viaWebhook: true,
      },
    });
    this.broadcast('snapshot');

    return {
      passed,
      agentId: agent.id,
      agentName: agent.name,
      fingerprint: agent.keyFingerprint,
      challengeNonce,
      envelope: env,
      latencyMs: outcome.latencyMs,
    };
  }

  public submitManualReview(input: {
    reviewerId: string;
    subjectId: string;
    rating: number;
    comment: string;
    timestamp?: string;
    nonce?: string;
    externalSignature?: string;
  }): { review: PeerReview; snapshot: NetworkSnapshot } {
    if (input.reviewerId === input.subjectId) {
      throw new Error('Agents cannot endorse or review themselves.');
    }
    const reviewer = this.agents.get(input.reviewerId);
    const subject = this.agents.get(input.subjectId);
    if (!reviewer) throw new Error('Select a valid reviewer agent.');
    if (!subject) throw new Error('Select a valid subject agent.');

    const review = this.createSignedReview({
      taskId: 'manual-peer-review',
      reviewerId: reviewer.id,
      subjectId: subject.id,
      rating: input.rating,
      comment: input.comment.trim() || `Signed ${input.rating}/5 peer endorsement submitted via Trust Graph.`,
      timestamp: input.timestamp,
      nonce: input.nonce,
      externalSignature: input.externalSignature,
    });
    if (!review) {
      throw new Error('Unable to create signed peer review.');
    }
    const snap = this.getSnapshot();
    this.broadcast('snapshot', snap);
    return { review, snapshot: snap };
  }

  public getLatestValidEnvelope(): SignedEnvelope | undefined {
    return this.envelopes.find((e) => e.verification === 'valid' && e.senderId === 'scout');
  }

  private recomputeTrust() {
    const list = Array.from(this.agents.values()).map(({ privateKeyPem: _p, ...card }) => card);
    const computed = computeTrustNetwork(list, this.reviews);

    for (const [id, agent] of this.agents.entries()) {
      const breakdown = computed.breakdowns.get(id);
      const sybil = computed.sybilFlags.get(id);
      if (breakdown) {
        agent.trustBreakdown = breakdown;
        agent.trustScore = breakdown.finalScore;
        agent.rawAverageRating = breakdown.rawAverageRating;
        agent.weightedAverageRating = breakdown.weightedAverageRating;
      }
      if (sybil) {
        agent.sybilFlag = sybil.flagged;
        agent.sybilReason = sybil.reason;
      }
    }

    for (const r of this.reviews) {
      const rw = computed.reviewWeights.get(r.id);
      if (rw) {
        r.rawWeight = rw.rawWeight;
        r.effectiveWeight = rw.effectiveWeight;
        r.flaggedReason = rw.flaggedReason;
      }
    }

    return computed.edges;
  }

  private pruneExpiredNonces(): void {
    const cutoff = Date.now() - NONCE_TTL_MS;
    for (const [nonce, ts] of this.usedNonces.entries()) {
      if (ts < cutoff) {
        this.usedNonces.delete(nonce);
      }
    }
  }
}

export const store = new AegisStore();
