import { verifyEnvelopeSignature } from './crypto.ts';
import { resolveAndValidateWebhookHost } from './trust.ts';

export interface WebhookChallengeRequest {
  protocol: 'aegis-challenge-v1';
  agentId: string;
  challengeNonce: string;
  timestamp: string;
  purpose: string;
}

export interface WebhookChallengeOutcome {
  passed: boolean;
  signature: string;
  timestamp: string;
  nonce: string;
  reason: string;
  latencyMs: number;
  resolvedAddresses?: string[];
}

export interface WebhookChallengeOptions {
  agentId: string;
  publicKeyPem: string;
  keyFingerprint: string;
  webhookUrl: string;
  challengeNonce: string;
  timeoutMs?: number;
  resolveHost?: typeof resolveAndValidateWebhookHost;
  fetchImpl?: typeof fetch;
}

const DEFAULT_WEBHOOK_TIMEOUT_MS = 5000;

/**
 * Executes an SSRF- and DNS-rebinding-guarded outbound Ed25519 challenge-response
 * against an external agent's registered webhook URL.
 * - Validates URL scheme/host and resolves DNS records before dialing.
 * - Disables automatic redirects (`redirect: 'manual'`) so 30x responses cannot bounce to private IPs.
 * - Enforces a strict wall-clock timeout.
 * - Verifies the returned Ed25519 signature strictly against the agent's registered SPKI public key.
 */
export async function performWebhookChallenge(
  opts: WebhookChallengeOptions,
): Promise<WebhookChallengeOutcome> {
  const started = Date.now();
  const resolveHost = opts.resolveHost ?? resolveAndValidateWebhookHost;
  const fetchFn = opts.fetchImpl ?? fetch;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_WEBHOOK_TIMEOUT_MS;
  const requestTimestamp = new Date().toISOString();

  const dnsCheck = await resolveHost(opts.webhookUrl);
  if (!dnsCheck.valid) {
    return {
      passed: false,
      signature: '',
      timestamp: requestTimestamp,
      nonce: opts.challengeNonce,
      reason: dnsCheck.error ?? 'Webhook URL failed host/DNS validation.',
      latencyMs: Math.max(1, Date.now() - started),
    };
  }

  const body: WebhookChallengeRequest = {
    protocol: 'aegis-challenge-v1',
    agentId: opts.agentId,
    challengeNonce: opts.challengeNonce,
    timestamp: requestTimestamp,
    purpose: 'Live identity liveness check',
  };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let response: Response;
  try {
    response = await fetchFn(opts.webhookUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'tweetAI-Challenge/1.0',
      },
      body: JSON.stringify(body),
      redirect: 'manual',
      signal: controller.signal,
    });
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === 'AbortError';
    return {
      passed: false,
      signature: '',
      timestamp: requestTimestamp,
      nonce: opts.challengeNonce,
      reason: isTimeout
        ? `Webhook challenge timed out after ${Math.round(timeoutMs / 1000)}s.`
        : `Webhook request failed: ${err instanceof Error ? err.message : 'network error'}`,
      latencyMs: Math.max(1, Date.now() - started),
      resolvedAddresses: dnsCheck.resolvedAddresses,
    };
  } finally {
    clearTimeout(timer);
  }

  if (response.status >= 300 && response.status < 400) {
    return {
      passed: false,
      signature: '',
      timestamp: requestTimestamp,
      nonce: opts.challengeNonce,
      reason: `Webhook returned HTTP ${response.status} redirect. Redirects are blocked to prevent SSRF bypasses.`,
      latencyMs: Math.max(1, Date.now() - started),
      resolvedAddresses: dnsCheck.resolvedAddresses,
    };
  }

  if (!response.ok) {
    return {
      passed: false,
      signature: '',
      timestamp: requestTimestamp,
      nonce: opts.challengeNonce,
      reason: `Webhook returned HTTP ${response.status}.`,
      latencyMs: Math.max(1, Date.now() - started),
      resolvedAddresses: dnsCheck.resolvedAddresses,
    };
  }

  let data: Record<string, unknown>;
  try {
    const parsed = await response.json();
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Response must be a JSON object.');
    }
    data = parsed as Record<string, unknown>;
  } catch {
    return {
      passed: false,
      signature: '',
      timestamp: requestTimestamp,
      nonce: opts.challengeNonce,
      reason: 'Webhook did not return a valid JSON object containing an Ed25519 signature.',
      latencyMs: Math.max(1, Date.now() - started),
      resolvedAddresses: dnsCheck.resolvedAddresses,
    };
  }

  const signature = typeof data.signature === 'string' ? data.signature.trim() : '';
  const echoedNonce = typeof data.nonce === 'string' && data.nonce.trim()
    ? data.nonce.trim()
    : opts.challengeNonce;
  const echoedTimestamp = typeof data.timestamp === 'string' && data.timestamp.trim()
    ? data.timestamp.trim()
    : requestTimestamp;

  if (echoedNonce !== opts.challengeNonce) {
    return {
      passed: false,
      signature,
      timestamp: echoedTimestamp,
      nonce: echoedNonce,
      reason: 'Webhook echoed a mismatched challenge nonce.',
      latencyMs: Math.max(1, Date.now() - started),
      resolvedAddresses: dnsCheck.resolvedAddresses,
    };
  }

  const payload = {
    protocol: 'aegis-challenge-v1',
    challengeNonce: opts.challengeNonce,
    purpose: 'Live identity liveness check',
  };

  const sigOk = verifyEnvelopeSignature(
    {
      senderId: opts.agentId,
      recipientId: 'gateway',
      type: 'attack_probe',
      payload,
      timestamp: echoedTimestamp,
      nonce: echoedNonce,
    },
    signature,
    opts.publicKeyPem,
  );

  return {
    passed: sigOk,
    signature,
    timestamp: echoedTimestamp,
    nonce: echoedNonce,
    reason: sigOk
      ? `External webhook signed challenge nonce cleanly against public key (${opts.keyFingerprint}).`
      : `External webhook signature failed Ed25519 verification against public key (${opts.keyFingerprint}).`,
    latencyMs: Math.max(1, Date.now() - started),
    resolvedAddresses: dnsCheck.resolvedAddresses,
  };
}
