import crypto from 'node:crypto';
import type { AuditEntry, ChainIntegrityResult } from '../shared/types.ts';

export interface Ed25519KeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
  keyFingerprint: string;
}

/**
 * Deterministic canonical JSON serialization with recursively sorted object keys
 * so Ed25519 signatures and SHA-256 hashes never depend on key insertion order.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? JSON.stringify(value) : 'null';
  }
  if (typeof value === 'bigint') {
    return JSON.stringify(value.toString());
  }
  if (typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value !== 'object') {
    return 'null';
  }
  if (value instanceof Date) {
    return JSON.stringify(Number.isFinite(value.getTime()) ? value.toISOString() : null);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalizeJson(item)).join(',') + ']';
  }
  const record = value as Record<string, unknown>;
  const sortedKeys = Object.keys(record).sort();
  const pairs: string[] = [];
  for (const key of sortedKeys) {
    if (record[key] !== undefined && typeof record[key] !== 'function' && typeof record[key] !== 'symbol') {
      pairs.push(`${JSON.stringify(key)}:${canonicalizeJson(record[key])}`);
    }
  }
  return '{' + pairs.join(',') + '}';
}

export function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

export function computeKeyFingerprint(publicKeyPem: string): string {
  const der = crypto.createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
  const digest = crypto.createHash('sha256').update(der).digest('hex');
  return digest.slice(0, 16).match(/.{1,4}/g)?.join(':') ?? digest.slice(0, 16);
}

export function generateAgentKeyPair(): Ed25519KeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const keyFingerprint = computeKeyFingerprint(publicKeyPem);
  return { publicKeyPem, privateKeyPem, keyFingerprint };
}

export function validateEd25519PublicKeyPem(pem: string): { valid: boolean; fingerprint?: string; error?: string } {
  if (typeof pem !== 'string' || !pem.trim()) {
    return { valid: false, error: 'Public key PEM is required.' };
  }
  const trimmed = pem.trim();
  if (!trimmed.includes('BEGIN PUBLIC KEY') || !trimmed.includes('END PUBLIC KEY')) {
    return { valid: false, error: 'Public key must be an SPKI PEM block (BEGIN PUBLIC KEY).' };
  }
  try {
    const keyObj = crypto.createPublicKey(trimmed);
    if (keyObj.asymmetricKeyType !== 'ed25519') {
      return {
        valid: false,
        error: `Expected an Ed25519 public key, received ${keyObj.asymmetricKeyType ?? 'unknown'}.`,
      };
    }
    const normalizedPem = keyObj.export({ type: 'spki', format: 'pem' }).toString();
    return { valid: true, fingerprint: computeKeyFingerprint(normalizedPem) };
  } catch {
    return { valid: false, error: 'Invalid SPKI public key format. Unable to parse Ed25519 key.' };
  }
}

export interface SignableEnvelopeFields {
  senderId: string;
  recipientId: string;
  type: string;
  payload: Record<string, unknown>;
  timestamp: string;
  nonce: string;
}

export function buildEnvelopeMessage(fields: SignableEnvelopeFields): Buffer {
  const canonical = canonicalizeJson({
    nonce: fields.nonce,
    payload: fields.payload,
    recipientId: fields.recipientId,
    senderId: fields.senderId,
    timestamp: fields.timestamp,
    type: fields.type,
  });
  return Buffer.from(canonical, 'utf8');
}

export function signEnvelope(fields: SignableEnvelopeFields, privateKeyPem: string): string {
  const message = buildEnvelopeMessage(fields);
  const signature = crypto.sign(null, message, privateKeyPem);
  return signature.toString('base64');
}

export function verifyEnvelopeSignature(
  fields: SignableEnvelopeFields,
  signatureBase64: string,
  publicKeyPem: string,
): boolean {
  if (!signatureBase64 || typeof signatureBase64 !== 'string') {
    return false;
  }
  try {
    const message = buildEnvelopeMessage(fields);
    const sigBuffer = Buffer.from(signatureBase64, 'base64');
    if (sigBuffer.length !== 64) {
      return false;
    }
    return crypto.verify(null, message, publicKeyPem, sigBuffer);
  } catch {
    return false;
  }
}

export function generateNonce(): string {
  return crypto.randomBytes(16).toString('hex');
}

export function computeAuditHash(
  entry: Omit<AuditEntry, 'entryHash' | 'entrySignature'>,
): string {
  const material = canonicalizeJson({
    actorId: entry.actorId,
    actorName: entry.actorName,
    category: entry.category,
    details: entry.details,
    envelopeId: entry.envelopeId ?? null,
    id: entry.id,
    index: entry.index,
    prevHash: entry.prevHash,
    severity: entry.severity,
    summary: entry.summary,
    taskId: entry.taskId ?? null,
    timestamp: entry.timestamp,
  });
  return sha256Hex(material);
}

export function signAuditDigest(entryHash: string, privateKeyPem: string): string {
  return crypto.sign(null, Buffer.from(entryHash, 'utf8'), privateKeyPem).toString('base64');
}

export function verifyAuditDigest(
  entryHash: string,
  signatureBase64: string | undefined,
  publicKeyPem: string,
): boolean {
  if (!signatureBase64 || typeof signatureBase64 !== 'string') return false;
  try {
    const sigBuf = Buffer.from(signatureBase64, 'base64');
    if (sigBuf.length !== 64) return false;
    return crypto.verify(null, Buffer.from(entryHash, 'utf8'), publicKeyPem, sigBuf);
  } catch {
    return false;
  }
}

export const GENESIS_HASH = '0'.repeat(64);

export function verifyAuditChain(
  entries: AuditEntry[],
  options?: {
    authorityPublicKeyPem?: string;
    authorityFingerprint?: string;
    anchorPrevHash?: string;
    startIndex?: number;
  },
): ChainIntegrityResult {
  const verifiedAt = new Date().toISOString();
  const expectedStartIndex = options?.startIndex ?? 0;
  let expectedPrev = options?.anchorPrevHash ?? GENESIS_HASH;
  const checkSignatures = Boolean(options?.authorityPublicKeyPem);

  if (entries.length === 0) {
    return {
      valid: true,
      totalEntries: 0,
      checkedEntries: 0,
      brokenAtIndex: null,
      reason: 'Audit ledger is empty.',
      verifiedAt,
      signaturesVerified: checkSignatures,
      authorityFingerprint: options?.authorityFingerprint,
      headHash: expectedPrev,
    };
  }

  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    const expectedIndex = expectedStartIndex + i;
    if (entry.index !== expectedIndex) {
      return {
        valid: false,
        totalEntries: entries.length,
        checkedEntries: i + 1,
        brokenAtIndex: entry.index,
        reason: `Sequence mismatch at entry #${expectedIndex} (found index ${entry.index}).`,
        verifiedAt,
        signaturesVerified: false,
        authorityFingerprint: options?.authorityFingerprint,
        headHash: expectedPrev,
      };
    }
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        totalEntries: entries.length,
        checkedEntries: i + 1,
        brokenAtIndex: entry.index,
        reason: `Broken previous-hash link at entry #${entry.index}: recorded prevHash does not match previous entry's hash.`,
        verifiedAt,
        signaturesVerified: false,
        authorityFingerprint: options?.authorityFingerprint,
        headHash: expectedPrev,
      };
    }
    const recomputed = computeAuditHash({
      index: entry.index,
      id: entry.id,
      timestamp: entry.timestamp,
      category: entry.category,
      actorId: entry.actorId,
      actorName: entry.actorName,
      summary: entry.summary,
      severity: entry.severity,
      envelopeId: entry.envelopeId,
      taskId: entry.taskId,
      details: entry.details,
      prevHash: entry.prevHash,
    });
    if (recomputed !== entry.entryHash) {
      return {
        valid: false,
        totalEntries: entries.length,
        checkedEntries: i + 1,
        brokenAtIndex: entry.index,
        reason: `Payload digest mismatch at entry #${entry.index}: recomputed SHA-256 differs from recorded entryHash.`,
        verifiedAt,
        signaturesVerified: false,
        authorityFingerprint: options?.authorityFingerprint,
        headHash: expectedPrev,
      };
    }
    if (options?.authorityPublicKeyPem) {
      if (!verifyAuditDigest(entry.entryHash, entry.entrySignature, options.authorityPublicKeyPem)) {
        return {
          valid: false,
          totalEntries: entries.length,
          checkedEntries: i + 1,
          brokenAtIndex: entry.index,
          reason: `Ed25519 authority signature verification failed at entry #${entry.index}.`,
          verifiedAt,
          signaturesVerified: false,
          authorityFingerprint: options?.authorityFingerprint,
          headHash: expectedPrev,
        };
      }
    }
    expectedPrev = entry.entryHash;
  }

  return {
    valid: true,
    totalEntries: entries.length,
    checkedEntries: entries.length,
    brokenAtIndex: null,
    reason: checkSignatures
      ? `All ${entries.length} entries verified end-to-end against SHA-256 links and Ed25519 authority signatures.`
      : `All ${entries.length} entries verified end-to-end against SHA-256 chain links.`,
    verifiedAt,
    signaturesVerified: checkSignatures,
    authorityFingerprint: options?.authorityFingerprint,
    headHash: expectedPrev,
  };
}

