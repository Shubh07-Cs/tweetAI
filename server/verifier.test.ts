import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeContentHash,
  safeParseJsonObject,
  sanitizeAuditedClaims,
  validateClaimsAgainstEvidence,
} from './verifier';

test('safeParseJsonObject strips markdown fences and never throws on malformed output', () => {
  const fenced = safeParseJsonObject<{ verdict?: string }>(
    '```json\n{"verdict":"supported"}\n```',
    {},
  );
  assert.equal(fenced.ok, true);
  assert.equal(fenced.parsed.verdict, 'supported');

  const broken = safeParseJsonObject<{ claims: unknown[] }>('not valid json at all', { claims: [] });
  assert.equal(broken.ok, false);
  assert.deepEqual(broken.parsed.claims, []);
});

test('sanitizeAuditedClaims never fabricates fallback citations and downgrades uncited claims', () => {
  const validIds = new Set(['src-1', 'src-2']);
  const sanitized = sanitizeAuditedClaims(
    [
      {
        id: 'c1',
        statement: 'Claim citing hallucinated source',
        citedSourceIds: ['src-99'],
        status: 'verified',
        confidence: 0.99,
        auditNote: 'Looks great.',
      },
      {
        id: 'c2',
        statement: 'Grounded claim',
        citedSourceIds: ['src-2'],
        status: 'verified',
        confidence: 0.91,
        auditNote: 'Confirmed.',
      },
    ],
    validIds,
  );

  assert.deepEqual(sanitized[0].citedSourceIds, []);
  assert.equal(sanitized[0].status, 'unsupported');
  assert.match(sanitized[0].auditNote, /no verifiable source citation/i);

  assert.deepEqual(sanitized[1].citedSourceIds, ['src-2']);
  assert.equal(sanitized[1].status, 'verified');
});

test('validateClaimsAgainstEvidence flags nonexistent citations and empty citations', () => {
  const res = validateClaimsAgainstEvidence(
    [
      { statement: 'Battery spike 410%', citedSourceIds: ['src-99'] },
      { statement: 'All plants shut down', citedSourceIds: [] },
      { statement: 'Prices declined', citedSourceIds: ['src-1'] },
    ],
    [{ id: 'src-1', title: 'Report', snippet: 'Prices fell.' }],
  );
  assert.equal(res.valid, false);
  assert.equal(res.validClaims, 1);
  assert.equal(res.invalidClaims.length, 2);
  assert.deepEqual(res.missingSourceIds, ['src-99']);
});

test('computeContentHash detects any single-character change in evidence content', () => {
  const h1 = computeContentHash([{ id: 'src-1', snippet: 'Solar rose 22%.' }]);
  const h2 = computeContentHash([{ id: 'src-1', snippet: 'Solar rose 99%.' }]);
  assert.notEqual(h1, h2);
});
