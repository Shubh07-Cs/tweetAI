import type { ClaimAudit, EvidenceItem } from '../shared/types.ts';
import { canonicalizeJson, sha256Hex } from './crypto.ts';

/**
 * Computes a deterministic SHA-256 content hash over any structured payload
 * (evidence arrays, claims arrays, final verdicts) so Ed25519 envelopes bind
 * cryptographically to actual research content, not just summary counts.
 */
export function computeContentHash(data: unknown): string {
  return sha256Hex(canonicalizeJson(data));
}

/**
 * Safely parses JSON returned by an LLM, stripping optional markdown code fences
 * without crashing on malformed output.
 */
export function safeParseJsonObject<T extends Record<string, unknown>>(
  raw: string | undefined | null,
  fallback: T,
): { parsed: T; ok: boolean; error?: string } {
  if (typeof raw !== 'string' || !raw.trim()) {
    return { parsed: fallback, ok: false, error: 'Model returned empty output.' };
  }
  let cleaned = raw.trim();
  const fenceMatch = cleaned.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  if (fenceMatch && fenceMatch[1]) {
    cleaned = fenceMatch[1].trim();
  } else {
    const firstBrace = cleaned.indexOf('{');
    const lastBrace = cleaned.lastIndexOf('}');
    if (firstBrace >= 0 && lastBrace > firstBrace) {
      cleaned = cleaned.slice(firstBrace, lastBrace + 1);
    }
  }
  try {
    const value = JSON.parse(cleaned);
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      return { parsed: fallback, ok: false, error: 'Expected a JSON object.' };
    }
    return { parsed: value as T, ok: true };
  } catch (err) {
    return {
      parsed: fallback,
      ok: false,
      error: err instanceof Error ? err.message : 'Invalid JSON syntax.',
    };
  }
}

export interface ClaimCitationValidationResult {
  valid: boolean;
  totalClaims: number;
  validClaims: number;
  invalidClaims: Array<{
    claimText: string;
    missingCitations: string[];
    reason: string;
  }>;
  missingSourceIds: string[];
}

/**
 * Deterministic citation & evidence auditor used by both the live pipeline
 * and Attack Lab's Bad Work simulation (replacing hardcoded failure triggers).
 */
export function validateClaimsAgainstEvidence(
  claims: Array<{ statement: string; citedSourceIds: string[] }>,
  evidence: Array<Pick<EvidenceItem, 'id' | 'snippet' | 'title'>>,
): ClaimCitationValidationResult {
  const validIds = new Set(evidence.map((e) => e.id));
  const invalidClaims: ClaimCitationValidationResult['invalidClaims'] = [];
  const missingSourceIds = new Set<string>();

  for (const claim of claims) {
    const statement = typeof claim.statement === 'string' ? claim.statement.trim() : '';
    const cited = Array.isArray(claim.citedSourceIds)
      ? claim.citedSourceIds.filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
      : [];

    if (!statement) {
      invalidClaims.push({
        claimText: '(empty claim)',
        missingCitations: [],
        reason: 'Claim statement is empty.',
      });
      continue;
    }

    if (cited.length === 0) {
      invalidClaims.push({
        claimText: statement,
        missingCitations: [],
        reason: 'Claim has no cited source identifier.',
      });
      continue;
    }

    const nonexistent = cited.filter((id) => !validIds.has(id));
    if (nonexistent.length > 0) {
      for (const id of nonexistent) {
        missingSourceIds.add(id);
      }
      invalidClaims.push({
        claimText: statement,
        missingCitations: nonexistent,
        reason: `Cited nonexistent source ID(s): ${nonexistent.join(', ')}.`,
      });
    }
  }

  return {
    valid: invalidClaims.length === 0 && claims.length > 0,
    totalClaims: claims.length,
    validClaims: Math.max(0, claims.length - invalidClaims.length),
    invalidClaims,
    missingSourceIds: Array.from(missingSourceIds),
  };
}

/**
 * Normalizes LLM-audited claims without EVER fabricating fallback citations.
 * Claims with zero valid citations are explicitly downgraded to "unsupported".
 */
export function sanitizeAuditedClaims(
  rawClaims: unknown,
  validSourceIds: Set<string>,
): ClaimAudit[] {
  if (!Array.isArray(rawClaims)) return [];
  return rawClaims.slice(0, 6).map((item, idx) => {
    const c = (item && typeof item === 'object' ? item : {}) as Record<string, unknown>;
    const cited = Array.isArray(c.citedSourceIds)
      ? c.citedSourceIds.filter((s): s is string => typeof s === 'string' && validSourceIds.has(s))
      : [];
    const requestedStatus =
      c.status === 'verified' || c.status === 'qualified' || c.status === 'unsupported'
        ? c.status
        : 'qualified';
    const hasCitation = cited.length > 0;
    const status = hasCitation ? requestedStatus : 'unsupported';
    const baseNote =
      typeof c.auditNote === 'string' && c.auditNote.trim()
        ? c.auditNote.trim()
        : 'Audited against grounded search output.';
    const auditNote = hasCitation
      ? baseNote
      : `Downgraded: no verifiable source citation matched. ${baseNote}`;

    return {
      id: typeof c.id === 'string' && c.id.trim() ? c.id.trim() : `clm-${idx + 1}`,
      statement: typeof c.statement === 'string' ? c.statement.trim() : '',
      citedSourceIds: cited,
      status,
      confidence: typeof c.confidence === 'number' && Number.isFinite(c.confidence)
        ? Math.max(0, Math.min(1, c.confidence))
        : hasCitation
          ? 0.7
          : 0.2,
      auditNote,
    };
  });
}

export function isGeminiApiKeyConfigured(): boolean {
  const key = process.env.GEMINI_API_KEY;
  return typeof key === 'string' && key.trim().length > 10 && key.trim() !== 'MY_GEMINI_API_KEY';
}
