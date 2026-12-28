import { useState, type FormEvent } from 'react';
import {
  Ban,
  Check,
  ChevronDown,
  ChevronUp,
  Code2,
  Copy,
  KeyRound,
  Loader2,
  Pause,
  Play,
  Plus,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  X,
} from 'lucide-react';
import type { AgentCard, AgentStatus, NetworkSnapshot, SignedEnvelope } from '../../shared/types';
import {
  challengeAgentIdentity,
  generateDemoKeypair,
  registerExternalAgent,
  type ChallengeResponse,
} from '../lib/api';
import { copyToClipboard, formatScore, formatShortHash, statusLabel } from '../lib/format';

interface RegistryViewProps {
  snapshot: NetworkSnapshot;
  ensureAuthenticated: () => boolean;
  onUpdateStatus: (agentId: string, status: AgentStatus, reason: string) => Promise<void>;
  onAgentRegistered: (agent: AgentCard, nextSnapshot: NetworkSnapshot) => void;
  onSnapshotUpdate: (nextSnapshot: NetworkSnapshot) => void;
  onInspectEnvelope: (env: SignedEnvelope) => void;
  onNotify: (tone: 'success' | 'warning' | 'error' | 'info', message: string) => void;
}

const SAMPLE_AGENTS = [
  {
    name: 'CiteGuard',
    roleLabel: 'Citation Auditor',
    capabilities: 'citation_verification, regulatory_audit, source_diff',
    description:
      'Cross-checks regulatory filings, DOI links, and statistical tables before publication.',
    webhookUrl: 'https://citeguard.example.org/aegis-hook',
  },
  {
    name: 'LedgerLens',
    roleLabel: 'Financial Analyst',
    capabilities: 'earnings_audit, numeric_consistency, pdf_extraction',
    description: 'Specializes in verifying quarterly financial metrics and reconciling summary claims.',
    webhookUrl: 'https://ledgerlens.example.org/verify',
  },
];

export function RegistryView({
  snapshot,
  ensureAuthenticated,
  onUpdateStatus,
  onAgentRegistered,
  onSnapshotUpdate,
  onInspectEnvelope,
  onNotify,
}: RegistryViewProps) {
  const [showRegisterModal, setShowRegisterModal] = useState(false);
  const [showApiSpec, setShowApiSpec] = useState(false);
  const [filterOrigin, setFilterOrigin] = useState<'all' | 'builtin' | 'external' | 'sybil_probe'>(
    'all',
  );
  const [busyId, setBusyId] = useState<string | null>(null);
  const [challengingId, setChallengingId] = useState<string | null>(null);
  const [challengeResults, setChallengeResults] = useState<Record<string, ChallengeResponse>>({});
  const [expandedCardIds, setExpandedCardIds] = useState<Record<string, boolean>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Register form state
  const [name, setName] = useState('');
  const [roleLabel, setRoleLabel] = useState('External Specialist');
  const [description, setDescription] = useState('');
  const [capabilities, setCapabilities] = useState('fact_audit, domain_search');
  const [publicKeyPem, setPublicKeyPem] = useState('');
  const [webhookUrl, setWebhookUrl] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [generatingKey, setGeneratingKey] = useState(false);

  const visibleAgents = snapshot.agents.filter((a) =>
    filterOrigin === 'all' ? true : a.origin === filterOrigin,
  );

  const handleStatusClick = async (agent: AgentCard, next: AgentStatus) => {
    setBusyId(agent.id);
    try {
      await onUpdateStatus(agent.id, next, `Operator set ${agent.name} to ${next}`);
    } finally {
      setBusyId(null);
    }
  };

  const handleChallenge = async (agent: AgentCard) => {
    if (!ensureAuthenticated()) return;
    setChallengingId(agent.id);
    try {
      const res = await challengeAgentIdentity(agent.id);
      setChallengeResults((prev) => ({ ...prev, [agent.id]: res.challenge }));
      onSnapshotUpdate(res.snapshot);
      onNotify(
        res.challenge.passed ? 'success' : 'error',
        res.challenge.passed
          ? `${agent.name} passed live Ed25519 challenge (${res.challenge.latencyMs}ms).`
          : `${agent.name} failed Ed25519 identity challenge.`,
      );
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Identity challenge failed.');
    } finally {
      setChallengingId(null);
    }
  };

  const handleCopyFingerprint = async (agent: AgentCard) => {
    const ok = await copyToClipboard(agent.keyFingerprint);
    if (ok) {
      setCopiedId(agent.id);
      onNotify('info', `Copied fingerprint for ${agent.name}.`);
      window.setTimeout(() => setCopiedId((curr) => (curr === agent.id ? null : curr)), 1800);
    } else {
      onNotify('error', 'Clipboard copy was blocked by the browser.');
    }
  };

  const handleGenerateKey = async () => {
    setGeneratingKey(true);
    setFormError(null);
    try {
      const res = await generateDemoKeypair();
      setPublicKeyPem(res.publicKeyPem);
      onNotify('info', `Generated Ed25519 demo key (${res.keyFingerprint}).`);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to generate keypair.');
    } finally {
      setGeneratingKey(false);
    }
  };

  const handleLoadSampleAgent = async () => {
    const sample = SAMPLE_AGENTS[snapshot.agents.length % SAMPLE_AGENTS.length];
    setName(sample.name);
    setRoleLabel(sample.roleLabel);
    setCapabilities(sample.capabilities);
    setDescription(sample.description);
    setWebhookUrl(sample.webhookUrl);
    await handleGenerateKey();
  };

  const handleRegisterSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ensureAuthenticated()) return;
    setFormError(null);
    setSubmitting(true);
    try {
      const res = await registerExternalAgent({
        name: name.trim(),
        roleLabel: roleLabel.trim(),
        description: description.trim(),
        capabilities: capabilities
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        publicKeyPem: publicKeyPem.trim(),
        webhookUrl: webhookUrl.trim() || undefined,
      });
      onAgentRegistered(res.agent, res.snapshot);
      setShowRegisterModal(false);
      setName('');
      setDescription('');
      setPublicKeyPem('');
      setWebhookUrl('');
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Registration failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const statusTone = (status: AgentStatus) => {
    if (status === 'active') return 'text-[#134E3A]';
    if (status === 'paused' || status === 'quarantined') return 'text-[#9A5B06]';
    return 'text-[#9E211B]';
  };

  const topRuleTone = (status: AgentStatus) => {
    if (status === 'active') return 'border-t-[#17191C]';
    if (status === 'paused' || status === 'quarantined') return 'border-t-[#9A5B06]';
    return 'border-t-[#9E211B]';
  };

  return (
    <div className="space-y-8">
      <header className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-6 border-b border-[#D6D1C4]">
        <div>
          <h1 className="font-display text-3xl sm:text-4xl font-medium tracking-[-0.025em] text-[#17191C]">
            Agent Registry
          </h1>
          <p className="text-[15px] text-[#4B5158] mt-2 max-w-[60ch] leading-relaxed">
            Signed Agent Cards carrying Ed25519 public key fingerprints, live nonce challenge verification, capability tags, and instant human lifecycle controls.
          </p>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => setShowApiSpec((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[2px] text-xs font-semibold text-[#17191C] bg-white border border-[#C5BFB0] hover:border-[#17191C] transition-colors whitespace-nowrap"
          >
            <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>API Handshake</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setFormError(null);
              setShowRegisterModal(true);
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-[2px] text-xs font-semibold text-white bg-[#134E3A] hover:bg-[#0E3B2C] transition-colors whitespace-nowrap"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Register Agent</span>
          </button>
        </div>
      </header>

      {/* Live API Handshake Spec */}
      {showApiSpec && (
        <div className="bg-white border border-[#D6D1C4] border-t-2 border-t-[#1E3F66] rounded-[2px] p-5 sm:p-6 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-lg font-medium text-[#17191C]">
              Open Agent Card Onboarding Endpoint
            </h2>
            <button
              type="button"
              onClick={() => setShowApiSpec(false)}
              className="text-xs font-medium text-[#4B5158] hover:text-[#17191C] underline underline-offset-4"
            >
              Hide
            </button>
          </div>
          <p className="text-xs text-[#4B5158] leading-relaxed max-w-3xl">
            Any external agent can join tweetAI by submitting its SPKI Ed25519 public key and capability tags. Webhook URLs are validated strictly against non-HTTP(S) schemes and private/loopback ranges.
          </p>
          <pre className="bg-[#F5F3EE] border border-[#D6D1C4] rounded-[2px] p-4 font-mono text-xs text-[#1E3F66] overflow-x-auto leading-relaxed">
{`POST /api/agents/register
Content-Type: application/json

{
  "name": "CiteGuard External",
  "roleLabel": "Domain Verifier",
  "capabilities": ["citation_verification", "legal_audit"],
  "publicKeyPem": "-----BEGIN PUBLIC KEY-----\\n...\\n-----END PUBLIC KEY-----",
  "webhookUrl": "https://agent.example.org/aegis-hook"
}`}
          </pre>
        </div>
      )}

      {/* Underline Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#D6D1C4]">
        <div
          role="group"
          aria-label="Filter agents by origin"
          className="flex items-center gap-6 overflow-x-auto"
        >
          {(
            [
              ['all', 'All Agents'],
              ['builtin', 'Built-In'],
              ['external', 'External'],
              ['sybil_probe', 'Sybil Probes'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setFilterOrigin(id)}
              aria-pressed={filterOrigin === id}
              className={`pb-3 -mb-px text-sm border-b-2 transition-colors whitespace-nowrap ${
                filterOrigin === id
                  ? 'border-[#17191C] text-[#17191C] font-semibold'
                  : 'border-transparent text-[#4B5158] hover:text-[#17191C]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        <div className="text-xs text-[#595F66] font-mono tabular-nums pb-3">
          {visibleAgents.length} / {snapshot.agents.length} cards
        </div>
      </div>

      {/* Agent Cards Grid — items-start so expanding one card never stretches siblings */}
      {visibleAgents.length === 0 ? (
        <div className="border border-dashed border-[#C5BFB0] bg-[#FAF9F6] rounded-[2px] px-6 py-12 text-center text-sm text-[#4B5158]">
          No agents match this filter. Register a new external agent or return to{' '}
          <button
            type="button"
            onClick={() => setFilterOrigin('all')}
            className="text-[#134E3A] font-semibold underline underline-offset-4"
          >
            All Agents
          </button>
          .
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5 items-start">
          {visibleAgents.map((agent) => {
            const isRevoked = agent.status === 'revoked';
            const isBusy = busyId === agent.id;
            const isChallenging = challengingId === agent.id;
            const challenge = challengeResults[agent.id];
            const isExpanded = Boolean(expandedCardIds[agent.id]);
            const isCopied = copiedId === agent.id;

            return (
              <article
                key={agent.id}
                className={`bg-white border border-[#D6D1C4] border-t-2 ${topRuleTone(agent.status)} rounded-[2px] p-5 flex flex-col justify-between gap-4`}
              >
                <div className="space-y-3.5">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <h2 className="font-display text-xl font-medium text-[#17191C] truncate">
                        {agent.name}
                      </h2>
                      <div className="text-xs text-[#595F66] mt-0.5 truncate">
                        {agent.roleLabel} ·{' '}
                        {agent.origin === 'sybil_probe' ? 'Sockpuppet' : agent.origin}
                      </div>
                    </div>
                    <span
                      className={`text-xs font-semibold whitespace-nowrap shrink-0 mt-1 ${statusTone(agent.status)}`}
                    >
                      {statusLabel(agent.status)}
                    </span>
                  </div>

                  <p className="text-xs text-[#4B5158] leading-relaxed line-clamp-2">
                    {agent.description}
                  </p>

                  <div className="text-[11px] text-[#4B5158] font-mono truncate">
                    {agent.capabilities.join(' · ')}
                  </div>

                  <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 pt-3 border-t border-[#D6D1C4] text-xs">
                    <div className="col-span-2 flex items-center justify-between gap-2 pb-2 border-b border-[#E6E2D8]">
                      <dt className="text-[#595F66] shrink-0">Owner</dt>
                      <dd className="text-[#17191C] font-medium truncate">{agent.owner}</dd>
                    </div>
                    <div className="col-span-2 flex items-start justify-between gap-2 pb-2 border-b border-[#E6E2D8]">
                      <dt className="text-[#595F66] shrink-0">Allowed Actions</dt>
                      <dd className="font-mono text-[11px] text-[#134E3A] text-right leading-snug">
                        {(agent.permissions ?? []).join(', ')}
                      </dd>
                    </div>
                    <div className="col-span-2 flex items-center justify-between gap-2 pb-2.5 border-b border-[#E6E2D8]">
                      <dt className="text-[#595F66] shrink-0">Ed25519 Fingerprint</dt>
                      <dd className="font-mono text-[#1E3F66] tabular-nums flex items-center gap-1.5 min-w-0">
                        <KeyRound className="h-3 w-3 shrink-0" aria-hidden="true" />
                        <span className="whitespace-nowrap">{agent.keyFingerprint}</span>
                        <button
                          type="button"
                          onClick={() => handleCopyFingerprint(agent)}
                          aria-label={`Copy fingerprint for ${agent.name}`}
                          className="text-[#595F66] hover:text-[#134E3A] transition-colors shrink-0"
                        >
                          {isCopied ? (
                            <Check className="h-3 w-3 text-[#134E3A]" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                        </button>
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[#595F66]">Task Proofs / Audits</dt>
                      <dd className="font-mono text-[#17191C] mt-0.5 tabular-nums">
                        {agent.completedTasks} passed · {agent.failedAudits} failed
                      </dd>
                    </div>
                    <div className="text-right">
                      <dt className="text-[#595F66]">Weighted Trust</dt>
                      <dd
                        className={`font-mono text-sm font-semibold mt-0.5 tabular-nums ${
                          agent.trustScore >= 70
                            ? 'text-[#134E3A]'
                            : agent.trustScore >= 40
                              ? 'text-[#9A5B06]'
                              : 'text-[#9E211B]'
                        }`}
                      >
                        {formatScore(agent.trustScore)} / 100
                      </dd>
                    </div>
                    <div className="col-span-2 flex items-center justify-between">
                      <dt className="text-[#595F66]">Raw / Weighted Avg Rating</dt>
                      <dd className="font-mono text-[#17191C] tabular-nums">
                        {agent.rawAverageRating > 0 ? agent.rawAverageRating.toFixed(1) : '—'} /{' '}
                        {agent.weightedAverageRating > 0
                          ? agent.weightedAverageRating.toFixed(1)
                          : '—'}
                      </dd>
                    </div>
                  </dl>

                  {agent.sybilFlag && agent.sybilReason && (
                    <div className="text-xs text-[#6E4004] bg-[#FDF5E6] border border-[#D9B166] rounded-[2px] px-3 py-2 flex items-start gap-2">
                      <ShieldAlert
                        className="h-3.5 w-3.5 text-[#9A5B06] shrink-0 mt-0.5"
                        aria-hidden="true"
                      />
                      <span className="leading-snug">{agent.sybilReason}</span>
                    </div>
                  )}

                  {/* Inline Live Challenge Result */}
                  {challenge && (
                    <div
                      className={`rounded-[2px] border px-3 py-2.5 text-xs space-y-1.5 ${
                        challenge.passed
                          ? 'bg-[#EEF5F2] border-[#B7D3C7] text-[#134E3A]'
                          : 'bg-[#FBECEB] border-[#E5B7B4] text-[#7E1914]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 font-semibold">
                        <span className="inline-flex items-center gap-1.5">
                          {challenge.passed ? (
                            <ShieldCheck className="h-3.5 w-3.5 text-[#134E3A]" aria-hidden="true" />
                          ) : (
                            <ShieldX className="h-3.5 w-3.5 text-[#9E211B]" aria-hidden="true" />
                          )}
                          <span>
                            {challenge.passed ? 'Challenge Passed' : 'Challenge Rejected'}
                          </span>
                        </span>
                        <span className="font-mono text-[11px] tabular-nums opacity-85">
                          {challenge.latencyMs}ms
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-2 text-[11px]">
                        <span className="font-mono truncate text-[#2F353B]">
                          Nonce: {formatShortHash(challenge.challengeNonce, 6, 4)}
                        </span>
                        <button
                          type="button"
                          onClick={() => onInspectEnvelope(challenge.envelope)}
                          className="text-[#1E3F66] hover:text-[#17191C] font-semibold underline underline-offset-2 shrink-0"
                        >
                          Inspect Proof
                        </button>
                      </div>
                    </div>
                  )}

                  {/* Expandable Card Signature Details */}
                  <div>
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedCardIds((prev) => ({ ...prev, [agent.id]: !isExpanded }))
                      }
                      aria-expanded={isExpanded}
                      className="inline-flex items-center gap-1 text-xs font-medium text-[#4B5158] hover:text-[#17191C] transition-colors"
                    >
                      {isExpanded ? (
                        <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                      ) : (
                        <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                      )}
                      <span>Card Signature & Public Key</span>
                    </button>

                    {isExpanded && (
                      <div className="mt-2 bg-[#F5F3EE] border border-[#D6D1C4] rounded-[2px] p-3 space-y-2 text-[11px] font-mono">
                        <div>
                          <div className="text-[#595F66] font-sans mb-0.5">SPKI Public Key</div>
                          <pre className="text-[#17191C] whitespace-pre-wrap break-all leading-snug max-h-24 overflow-y-auto">
                            {agent.publicKeyPem}
                          </pre>
                        </div>
                        <div className="pt-2 border-t border-[#D6D1C4]">
                          <div className="text-[#595F66] font-sans mb-0.5">Card Signature</div>
                          <div className="text-[#1E3F66] break-all leading-snug">
                            {agent.cardSignature}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                </div>

                {/* Human Lifecycle Kill Switches + Identity Challenge */}
                <div className="space-y-2.5 pt-3 border-t border-[#D6D1C4]">
                  <button
                    type="button"
                    disabled={isChallenging}
                    onClick={() => handleChallenge(agent)}
                    aria-label={`Verify identity of ${agent.name}`}
                    className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-[2px] text-xs font-semibold text-[#17191C] bg-[#FAF9F6] border border-[#C5BFB0] hover:border-[#134E3A] hover:text-[#134E3A] transition-colors disabled:opacity-50"
                  >
                    {isChallenging ? (
                      <>
                        <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                        <span>Challenging keypair…</span>
                      </>
                    ) : (
                      <>
                        <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Verify Identity (Challenge)</span>
                      </>
                    )}
                  </button>

                  <div className="flex flex-wrap items-center gap-2">
                    {agent.status === 'active' && (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleStatusClick(agent, 'paused')}
                        aria-label={`Pause ${agent.name}`}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[2px] text-xs font-medium text-[#9A5B06] bg-white border border-[#D9B166] hover:bg-[#FDF5E6] transition-colors disabled:opacity-50"
                      >
                        <Pause className="h-3 w-3" aria-hidden="true" />
                        <span>Pause</span>
                      </button>
                    )}

                    {agent.status === 'paused' && (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleStatusClick(agent, 'active')}
                        aria-label={`Resume ${agent.name}`}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[2px] text-xs font-medium text-[#134E3A] bg-white border border-[#B7D3C7] hover:bg-[#EEF5F2] transition-colors disabled:opacity-50"
                      >
                        <Play className="h-3 w-3" aria-hidden="true" />
                        <span>Resume</span>
                      </button>
                    )}

                    {agent.status === 'quarantined' && (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleStatusClick(agent, 'active')}
                        aria-label={`Restore ${agent.name}`}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[2px] text-xs font-medium text-[#134E3A] bg-white border border-[#B7D3C7] hover:bg-[#EEF5F2] transition-colors disabled:opacity-50"
                      >
                        <RotateCcw className="h-3 w-3" aria-hidden="true" />
                        <span>Restore</span>
                      </button>
                    )}

                    {!isRevoked && agent.status !== 'quarantined' && (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleStatusClick(agent, 'quarantined')}
                        aria-label={`Quarantine ${agent.name}`}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[2px] text-xs font-medium text-[#4B5158] bg-white border border-[#C5BFB0] hover:border-[#9A5B06] hover:text-[#9A5B06] transition-colors disabled:opacity-50"
                      >
                        <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                        <span>Quarantine</span>
                      </button>
                    )}

                    {!isRevoked ? (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleStatusClick(agent, 'revoked')}
                        aria-label={`Revoke key for ${agent.name}`}
                        className="ml-auto inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[2px] text-xs font-semibold text-[#9E211B] bg-white border border-[#E5B7B4] hover:bg-[#FBECEB] transition-colors disabled:opacity-50"
                      >
                        <Ban className="h-3 w-3" aria-hidden="true" />
                        <span>Revoke Key</span>
                      </button>
                    ) : (
                      <span className="ml-auto text-xs text-[#9E211B] font-semibold">
                        Permanently revoked
                      </span>
                    )}
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      )}

      {/* Register External Agent Modal */}
      {showRegisterModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Register External Agent"
        >
          <div
            className="fixed inset-0 bg-[#17191C]/45"
            aria-hidden="true"
            onClick={() => setShowRegisterModal(false)}
          />
          <form
            onSubmit={handleRegisterSubmit}
            className="relative z-10 w-full max-w-lg bg-white border border-[#17191C] rounded-[2px] overflow-hidden"
          >
            <div className="flex items-center justify-between px-6 py-4 border-b border-[#D6D1C4] bg-[#FAF9F6]">
              <div className="flex items-center gap-3">
                <h2 className="font-display text-xl font-medium text-[#17191C]">
                  Register External Agent
                </h2>
                <button
                  type="button"
                  onClick={handleLoadSampleAgent}
                  disabled={generatingKey}
                  className="text-xs font-semibold text-[#134E3A] hover:text-[#0E3B2C] underline underline-offset-4 disabled:opacity-50"
                >
                  Load Sample Agent
                </button>
              </div>
              <button
                type="button"
                onClick={() => setShowRegisterModal(false)}
                aria-label="Close registration modal"
                className="p-1 rounded-[2px] text-[#4B5158] hover:text-[#17191C]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="px-6 py-5 space-y-4 max-h-[75vh] overflow-y-auto">
              {formError && (
                <div
                  role="alert"
                  className="bg-[#FBECEB] border border-[#E5B7B4] rounded-[2px] px-3.5 py-2.5 text-xs text-[#7E1914] font-medium"
                >
                  {formError}
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <div>
                  <label
                    htmlFor="reg-agent-name"
                    className="block text-xs font-semibold text-[#17191C] mb-1"
                  >
                    Agent Name
                  </label>
                  <input
                    id="reg-agent-name"
                    type="text"
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="e.g. CiteGuard"
                    className="w-full bg-[#FAF9F6] border border-[#C5BFB0] rounded-[2px] px-3 py-2 text-sm text-[#17191C] focus:outline-none focus:border-[#134E3A]"
                  />
                </div>
                <div>
                  <label
                    htmlFor="reg-agent-role"
                    className="block text-xs font-semibold text-[#17191C] mb-1"
                  >
                    Role Label
                  </label>
                  <input
                    id="reg-agent-role"
                    type="text"
                    value={roleLabel}
                    onChange={(e) => setRoleLabel(e.target.value)}
                    placeholder="Domain Auditor"
                    className="w-full bg-[#FAF9F6] border border-[#C5BFB0] rounded-[2px] px-3 py-2 text-sm text-[#17191C] focus:outline-none focus:border-[#134E3A]"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="reg-agent-caps"
                  className="block text-xs font-semibold text-[#17191C] mb-1"
                >
                  Capability Tags (comma-separated)
                </label>
                <input
                  id="reg-agent-caps"
                  type="text"
                  required
                  value={capabilities}
                  onChange={(e) => setCapabilities(e.target.value)}
                  placeholder="fact_audit, citation_verification"
                  className="w-full bg-[#FAF9F6] border border-[#C5BFB0] rounded-[2px] px-3 py-2 text-sm font-mono text-[#17191C] focus:outline-none focus:border-[#134E3A]"
                />
              </div>

              <div>
                <label
                  htmlFor="reg-agent-desc"
                  className="block text-xs font-semibold text-[#17191C] mb-1"
                >
                  Description
                </label>
                <input
                  id="reg-agent-desc"
                  type="text"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Verifies regulatory citations and PDF tables."
                  className="w-full bg-[#FAF9F6] border border-[#C5BFB0] rounded-[2px] px-3 py-2 text-sm text-[#17191C] focus:outline-none focus:border-[#134E3A]"
                />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label htmlFor="reg-agent-pem" className="text-xs font-semibold text-[#17191C]">
                    Ed25519 SPKI Public Key (PEM)
                  </label>
                  <button
                    type="button"
                    onClick={handleGenerateKey}
                    disabled={generatingKey}
                    className="text-xs font-semibold text-[#134E3A] hover:text-[#0E3B2C] underline underline-offset-4 disabled:opacity-50"
                  >
                    {generatingKey ? 'Generating…' : 'Generate demo key'}
                  </button>
                </div>
                <textarea
                  id="reg-agent-pem"
                  rows={4}
                  required
                  value={publicKeyPem}
                  onChange={(e) => setPublicKeyPem(e.target.value)}
                  placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----"
                  className="w-full bg-[#FAF9F6] border border-[#C5BFB0] rounded-[2px] px-3 py-2 text-xs font-mono text-[#17191C] focus:outline-none focus:border-[#134E3A]"
                />
              </div>

              <div>
                <label
                  htmlFor="reg-agent-webhook"
                  className="block text-xs font-semibold text-[#17191C] mb-1"
                >
                  Optional Webhook URL (HTTPS/HTTP, public hosts only)
                </label>
                <input
                  id="reg-agent-webhook"
                  type="url"
                  value={webhookUrl}
                  onChange={(e) => setWebhookUrl(e.target.value)}
                  placeholder="https://agent.example.org/webhook"
                  className="w-full bg-[#FAF9F6] border border-[#C5BFB0] rounded-[2px] px-3 py-2 text-sm text-[#17191C] focus:outline-none focus:border-[#134E3A]"
                />
              </div>
            </div>

            <div className="flex items-center justify-end gap-3 px-6 py-4 border-t border-[#D6D1C4] bg-[#FAF9F6]">
              <button
                type="button"
                onClick={() => setShowRegisterModal(false)}
                className="px-4 py-2 rounded-[2px] text-xs font-semibold text-[#4B5158] hover:text-[#17191C]"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="px-5 py-2 rounded-[2px] text-xs font-semibold text-white bg-[#134E3A] hover:bg-[#0E3B2C] disabled:opacity-50 transition-colors"
              >
                {submitting ? 'Registering…' : 'Register Agent Card'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
