import type {
  AgentCard,
  AgentStatus,
  AttackResult,
  ChainIntegrityResult,
  NetworkSnapshot,
  TaskMode,
  TaskRun,
} from '../../shared/types';

export interface AuthStatusResponse {
  envConfigured: boolean;
  claimed: boolean;
  authenticated: boolean;
  role: 'operator' | null;
  requiresSetup: boolean;
}

export interface AuthSessionResponse {
  token: string;
  role: 'operator';
  expiresAt: string;
}

// Held strictly in JS memory (never localStorage or sessionStorage)
let inMemoryToken: string | null = null;
let onUnauthorizedCallback: ((requiresSetup: boolean) => void) | null = null;

export function setAuthToken(token: string | null): void {
  inMemoryToken = token;
}

export function getAuthToken(): string | null {
  return inMemoryToken;
}

export function setUnauthorizedHandler(handler: ((requiresSetup: boolean) => void) | null): void {
  onUnauthorizedCallback = handler;
}

function buildHeaders(includeJson = false): Record<string, string> {
  const headers: Record<string, string> = {};
  if (includeJson) {
    headers['Content-Type'] = 'application/json';
  }
  if (inMemoryToken) {
    headers.Authorization = `Bearer ${inMemoryToken}`;
  }
  return headers;
}

async function parseJson<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const message =
      data && typeof data === 'object' && 'error' in data && typeof data.error === 'string'
        ? data.error
        : `Request failed (${res.status})`;
    if (
      res.status === 401 &&
      data &&
      typeof data === 'object' &&
      'authRequired' in data &&
      data.authRequired === true
    ) {
      inMemoryToken = null;
      const requiresSetup = 'requiresSetup' in data && data.requiresSetup === true;
      onUnauthorizedCallback?.(requiresSetup);
    }
    throw new Error(message);
  }
  return data as T;
}

export async function fetchAuthStatus(): Promise<AuthStatusResponse> {
  const res = await fetch('/api/auth/status', {
    headers: buildHeaders(false),
  });
  return parseJson<AuthStatusResponse>(res);
}

export async function setupOperatorAccount(passphrase: string): Promise<AuthSessionResponse> {
  const res = await fetch('/api/auth/setup', {
    method: 'POST',
    headers: buildHeaders(true),
    body: JSON.stringify({ passphrase }),
  });
  return parseJson<AuthSessionResponse>(res);
}

export async function loginOperatorAccount(passphrase: string): Promise<AuthSessionResponse> {
  const res = await fetch('/api/auth/login', {
    method: 'POST',
    headers: buildHeaders(true),
    body: JSON.stringify({ passphrase }),
  });
  return parseJson<AuthSessionResponse>(res);
}

export async function changeOperatorPassphrase(
  currentPassphrase: string,
  newPassphrase: string,
): Promise<AuthSessionResponse> {
  const res = await fetch('/api/auth/change-passphrase', {
    method: 'POST',
    headers: buildHeaders(true),
    body: JSON.stringify({ currentPassphrase, newPassphrase }),
  });
  return parseJson<AuthSessionResponse>(res);
}

export async function fetchSnapshot(): Promise<NetworkSnapshot> {
  const res = await fetch('/api/state', { headers: buildHeaders(false) });
  return parseJson<NetworkSnapshot>(res);
}

export async function runResearchBrief(
  topic: string,
  mode: TaskMode,
): Promise<{ task: TaskRun; snapshot: NetworkSnapshot }> {
  const res = await fetch('/api/tasks/run', {
    method: 'POST',
    headers: buildHeaders(true),
    body: JSON.stringify({ topic, mode }),
  });
  return parseJson(res);
}

export async function updateAgentStatus(
  agentId: string,
  status: AgentStatus,
  reason: string,
): Promise<{ agent: AgentCard; snapshot: NetworkSnapshot }> {
  const res = await fetch(`/api/agents/${encodeURIComponent(agentId)}/status`, {
    method: 'POST',
    headers: buildHeaders(true),
    body: JSON.stringify({ status, reason }),
  });
  return parseJson(res);
}

export async function generateDemoKeypair(): Promise<{
  publicKeyPem: string;
  keyFingerprint: string;
  note: string;
}> {
  const res = await fetch('/api/agents/generate-keypair', { headers: buildHeaders(false) });
  return parseJson(res);
}

export async function registerExternalAgent(payload: {
  name: string;
  roleLabel: string;
  description: string;
  capabilities: string[];
  publicKeyPem: string;
  webhookUrl?: string;
}): Promise<{ agent: AgentCard; snapshot: NetworkSnapshot }> {
  const res = await fetch('/api/agents/register', {
    method: 'POST',
    headers: buildHeaders(true),
    body: JSON.stringify(payload),
  });
  return parseJson(res);
}

export async function triggerAttack(
  kind: 'impersonation' | 'sybil' | 'bad-work',
): Promise<{ result: AttackResult; snapshot: NetworkSnapshot }> {
  const res = await fetch(`/api/attacks/${kind}`, {
    method: 'POST',
    headers: buildHeaders(false),
  });
  return parseJson(res);
}

export async function verifyChain(): Promise<ChainIntegrityResult> {
  const res = await fetch('/api/audit/verify', { headers: buildHeaders(false) });
  return parseJson(res);
}

export async function toggleTamperTest(): Promise<{
  tampered: boolean;
  result: ChainIntegrityResult;
  snapshot: NetworkSnapshot;
}> {
  const res = await fetch('/api/audit/tamper-test', {
    method: 'POST',
    headers: buildHeaders(false),
  });
  return parseJson(res);
}

export async function emergencyStop(reason?: string): Promise<{ snapshot: NetworkSnapshot }> {
  const res = await fetch('/api/network/stop', {
    method: 'POST',
    headers: buildHeaders(true),
    body: JSON.stringify({ reason }),
  });
  return parseJson(res);
}

export async function resumeNetwork(): Promise<{ snapshot: NetworkSnapshot }> {
  const res = await fetch('/api/network/resume', {
    method: 'POST',
    headers: buildHeaders(false),
  });
  return parseJson(res);
}

export async function resetDemoNetwork(): Promise<{ snapshot: NetworkSnapshot }> {
  const res = await fetch('/api/network/reset', {
    method: 'POST',
    headers: buildHeaders(false),
  });
  return parseJson(res);
}

export async function selectTask(taskId: string): Promise<{ task: TaskRun; snapshot: NetworkSnapshot }> {
  const res = await fetch(`/api/tasks/${encodeURIComponent(taskId)}/select`, {
    method: 'POST',
    headers: buildHeaders(false),
  });
  return parseJson(res);
}

export async function exportTaskReport(taskId: string): Promise<Record<string, unknown>> {
  const res = await fetch(`/api/tasks/${encodeURIComponent(taskId)}/export`, {
    headers: buildHeaders(false),
  });
  return parseJson(res);
}

export async function exportAuditLedger(): Promise<Record<string, unknown>> {
  const res = await fetch('/api/audit/export', { headers: buildHeaders(false) });
  return parseJson(res);
}

export interface ChallengeResponse {
  passed: boolean;
  agentId: string;
  agentName: string;
  fingerprint: string;
  challengeNonce: string;
  envelope: import('../../shared/types').SignedEnvelope;
  latencyMs: number;
}

export async function challengeAgentIdentity(
  agentId: string,
): Promise<{ challenge: ChallengeResponse; snapshot: NetworkSnapshot }> {
  const res = await fetch(`/api/agents/${encodeURIComponent(agentId)}/challenge`, {
    method: 'POST',
    headers: buildHeaders(false),
  });
  return parseJson(res);
}

export interface TamperVerifyResult {
  valid: boolean;
  originalEnvelopeId: string;
  senderName: string;
  senderFingerprint: string;
  modifiedNonce: boolean;
  modifiedPayload: boolean;
  reason: string;
  checkedAt: string;
}

export async function verifyTamperedEnvelope(input: {
  envelopeId: string;
  payload: Record<string, unknown>;
  nonce?: string;
}): Promise<TamperVerifyResult> {
  const res = await fetch('/api/envelopes/verify-tampered', {
    method: 'POST',
    headers: buildHeaders(true),
    body: JSON.stringify(input),
  });
  return parseJson(res);
}

export async function replayEnvelope(
  envelopeId: string,
): Promise<{ envelope: import('../../shared/types').SignedEnvelope; snapshot: NetworkSnapshot }> {
  const res = await fetch(`/api/envelopes/${encodeURIComponent(envelopeId)}/replay`, {
    method: 'POST',
    headers: buildHeaders(false),
  });
  return parseJson(res);
}

export async function submitManualPeerReview(input: {
  reviewerId: string;
  subjectId: string;
  rating: number;
  comment: string;
  signature?: string;
  timestamp?: string;
  nonce?: string;
}): Promise<{ review: import('../../shared/types').PeerReview; snapshot: NetworkSnapshot }> {
  const res = await fetch('/api/reviews', {
    method: 'POST',
    headers: buildHeaders(true),
    body: JSON.stringify(input),
  });
  return parseJson(res);
}
