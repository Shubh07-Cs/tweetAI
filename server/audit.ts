import type {
  AuditCategory,
  AuditCheckpoint,
  AuditEntry,
  AuditSeverity,
  ChainIntegrityResult,
} from '../shared/types.ts';
import {
  computeAuditHash,
  GENESIS_HASH,
  signAuditDigest,
  verifyAuditChain,
  type Ed25519KeyPair,
} from './crypto.ts';

export interface SerializedAuditLedger {
  entries: AuditEntry[];
  anchorPrevHash: string;
  startIndex: number;
  checkpoints: AuditCheckpoint[];
}

const MAX_AUDIT_ENTRIES = 500;
const CHECKPOINT_INTERVAL = 25;

/**
 * Bounded, Ed25519-signed SHA-256 audit ledger.
 * - Signs every appended entryHash with the gateway audit authority key.
 * - Rolls old entries cleanly once MAX_AUDIT_ENTRIES is exceeded while preserving
 *   a cryptographic anchorPrevHash + signed checkpoint chain.
 * - Runs tamper tests on an isolated clone so the persisted ledger is never mutated in place.
 */
export class AuditLedger {
  private entries: AuditEntry[] = [];
  private anchorPrevHash: string = GENESIS_HASH;
  private startIndex = 0;
  private checkpoints: AuditCheckpoint[] = [];
  private tamperSimulationActive = false;
  private authority: Ed25519KeyPair;

  constructor(authority: Ed25519KeyPair, initial?: SerializedAuditLedger) {
    this.authority = authority;
    if (initial && Array.isArray(initial.entries)) {
      this.entries = initial.entries;
      this.anchorPrevHash = initial.anchorPrevHash ?? GENESIS_HASH;
      this.startIndex = initial.startIndex ?? 0;
      this.checkpoints = Array.isArray(initial.checkpoints) ? initial.checkpoints : [];
    }
  }

  public setAuthority(authority: Ed25519KeyPair): void {
    this.authority = authority;
  }

  public reset(authority: Ed25519KeyPair): void {
    this.authority = authority;
    this.entries = [];
    this.anchorPrevHash = GENESIS_HASH;
    this.startIndex = 0;
    this.checkpoints = [];
    this.tamperSimulationActive = false;
  }

  public isTamperSimulated(): boolean {
    return this.tamperSimulationActive;
  }

  public append(input: {
    category: AuditCategory;
    actorId: string;
    actorName: string;
    summary: string;
    severity: AuditSeverity;
    envelopeId?: string;
    taskId?: string;
    details: Record<string, unknown>;
  }): AuditEntry {
    const last = this.entries[this.entries.length - 1];
    const index = last ? last.index + 1 : this.startIndex;
    const prevHash = last ? last.entryHash : this.anchorPrevHash;

    const base = {
      index,
      id: `audit-${String(index + 1).padStart(4, '0')}`,
      timestamp: new Date().toISOString(),
      category: input.category,
      actorId: input.actorId,
      actorName: input.actorName,
      summary: input.summary,
      severity: input.severity,
      envelopeId: input.envelopeId,
      taskId: input.taskId,
      details: input.details,
      prevHash,
    };
    const entryHash = computeAuditHash(base);
    const entrySignature = signAuditDigest(entryHash, this.authority.privateKeyPem);
    const full: AuditEntry = { ...base, entryHash, entrySignature };
    this.entries.push(full);

    if ((index + 1) % CHECKPOINT_INTERVAL === 0) {
      this.recordCheckpoint(index, entryHash);
    }

    // Bound in-memory & disk growth by anchoring and evicting oldest entries
    if (this.entries.length > MAX_AUDIT_ENTRIES) {
      const dropCount = this.entries.length - MAX_AUDIT_ENTRIES;
      const droppedLast = this.entries[dropCount - 1];
      this.recordCheckpoint(droppedLast.index, droppedLast.entryHash);
      this.anchorPrevHash = droppedLast.entryHash;
      this.startIndex = droppedLast.index + 1;
      this.entries.splice(0, dropCount);
    }

    return full;
  }

  private recordCheckpoint(upToIndex: number, headHash: string): void {
    const sig = signAuditDigest(`checkpoint:${upToIndex}:${headHash}`, this.authority.privateKeyPem);
    this.checkpoints.push({
      upToIndex,
      headHash,
      authorityFingerprint: this.authority.keyFingerprint,
      signature: sig,
      createdAt: new Date().toISOString(),
    });
    if (this.checkpoints.length > 40) {
      this.checkpoints.shift();
    }
  }

  public getEntries(limit = 120): AuditEntry[] {
    const slice = this.entries.length > limit ? this.entries.slice(-limit) : this.entries.slice();
    if (!this.tamperSimulationActive || slice.length === 0) {
      return slice;
    }
    // Non-destructive copy-on-read tamper simulation: never corrupts the persisted ledger
    const targetIdx = slice.length > 1 ? 1 : 0;
    const copy = slice.slice();
    copy[targetIdx] = {
      ...copy[targetIdx],
      summary: `${copy[targetIdx].summary} [simulated 1-byte tamper]`,
    };
    return copy;
  }

  public getAllForExport(): {
    entries: AuditEntry[];
    checkpoints: AuditCheckpoint[];
    anchorPrevHash: string;
    startIndex: number;
    authorityFingerprint: string;
    authorityPublicKeyPem: string;
  } {
    return {
      entries: this.entries.slice(),
      checkpoints: this.checkpoints.slice(),
      anchorPrevHash: this.anchorPrevHash,
      startIndex: this.startIndex,
      authorityFingerprint: this.authority.keyFingerprint,
      authorityPublicKeyPem: this.authority.publicKeyPem,
    };
  }

  public verifyPersisted(): ChainIntegrityResult {
    return verifyAuditChain(this.entries, {
      authorityPublicKeyPem: this.authority.publicKeyPem,
      authorityFingerprint: this.authority.keyFingerprint,
      anchorPrevHash: this.anchorPrevHash,
      startIndex: this.startIndex,
    });
  }

  public verify(): ChainIntegrityResult {
    const candidateEntries = this.tamperSimulationActive ? this.getEntries(MAX_AUDIT_ENTRIES) : this.entries;
    return verifyAuditChain(candidateEntries, {
      authorityPublicKeyPem: this.authority.publicKeyPem,
      authorityFingerprint: this.authority.keyFingerprint,
      anchorPrevHash: this.anchorPrevHash,
      startIndex: this.startIndex,
    });
  }

  public toggleTamperSimulation(): { tampered: boolean; result: ChainIntegrityResult } {
    this.tamperSimulationActive = !this.tamperSimulationActive;
    return {
      tampered: this.tamperSimulationActive,
      result: this.verify(),
    };
  }

  public serialize(): SerializedAuditLedger {
    return {
      entries: this.entries.slice(),
      anchorPrevHash: this.anchorPrevHash,
      startIndex: this.startIndex,
      checkpoints: this.checkpoints.slice(),
    };
  }

  public count(): number {
    return this.entries.length;
  }
}
