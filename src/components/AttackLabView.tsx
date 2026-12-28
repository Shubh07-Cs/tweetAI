import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileWarning,
  KeyRound,
  Loader2,
  Play,
  ShieldAlert,
  ShieldX,
  Users,
  Zap,
} from 'lucide-react';
import type { AttackKind, AttackResult, NetworkSnapshot, SignedEnvelope } from '../../shared/types';
import { formatTime } from '../lib/format';

interface AttackLabViewProps {
  snapshot: NetworkSnapshot;
  onRunAttack: (kind: 'impersonation' | 'sybil' | 'bad-work') => Promise<AttackResult | null>;
  onInspectEnvelope: (env: SignedEnvelope) => void;
  onNavigate: (section: 'trust' | 'registry' | 'audit') => void;
}

const ATTACK_SCENARIOS: Array<{
  indexLabel: string;
  kind: AttackKind;
  apiSlug: 'impersonation' | 'sybil' | 'bad-work';
  title: string;
  threat: string;
  mechanism: string;
  buttonLabel: string;
  icon: typeof ShieldAlert;
}> = [
  {
    indexLabel: '01',
    kind: 'impersonation',
    apiSlug: 'impersonation',
    title: 'Impersonation & Nonce Replay',
    threat:
      'An attacker pretends to be Scout using a forged Ed25519 key, then replays a previously captured valid Scout envelope.',
    mechanism:
      'Gateway checks the canonical payload signature against Scout’s registered public key and blocks reused single-use nonces.',
    buttonLabel: 'Launch Impersonation Attack',
    icon: KeyRound,
  },
  {
    indexLabel: '02',
    kind: 'sybil_reviews',
    apiSlug: 'sybil',
    title: 'Fake Reviews (Sybil Flood)',
    threat:
      '5 brand-new sockpuppet agents with zero task proofs flood Scout with 1-star smears and boost each other 5 stars in a clique.',
    mechanism:
      'Maturity ramps, burst-rate detection, and reciprocal-clique dampening cap sockpuppet effective weight at 0.03.',
    buttonLabel: 'Launch Sybil Review Flood',
    icon: Users,
  },
  {
    indexLabel: '03',
    kind: 'bad_work',
    apiSlug: 'bad-work',
    title: 'Bad Work (Poisoned Citations)',
    threat:
      'A validly signed compromised agent returns fabricated statistics and a nonexistent citation ("src-99").',
    mechanism:
      'Verifier catches unsupported claims, slashes trust, quarantines the offender, and reroutes verification to Backup Verifier.',
    buttonLabel: 'Launch Bad Work Attack',
    icon: FileWarning,
  },
];

function outcomeLabel(outcome: AttackResult['outcome']): string {
  switch (outcome) {
    case 'blocked':
      return 'Blocked';
    case 'neutralized':
      return 'Neutralized';
    case 'quarantined_and_rerouted':
      return 'Quarantined & Rerouted';
  }
}

interface ComparisonBar {
  label: string;
  beforeLabel: string;
  beforeValue: number;
  beforeMax: number;
  beforeTone: string;
  afterLabel: string;
  afterValue: number;
  afterMax: number;
  afterTone: string;
}

function deriveComparisonBars(result: AttackResult): ComparisonBar[] {
  const getMetricNum = (needle: string): number | null => {
    const found = result.metrics.find((m) => m.label.toLowerCase().includes(needle));
    if (!found) return null;
    const match = found.value.match(/[\d.]+/);
    return match ? Number(match[0]) : null;
  };

  if (result.kind === 'sybil_reviews') {
    const raw = getMetricNum('raw');
    const weighted = getMetricNum('weighted');
    if (raw !== null && weighted !== null) {
      return [
        {
          label: 'Scout Rating Resilience (out of 5.0)',
          beforeLabel: `Raw Unfiltered (${raw.toFixed(1)}/5)`,
          beforeValue: raw,
          beforeMax: 5,
          beforeTone: 'bg-[#9A5B06]',
          afterLabel: `Anti-Sybil Weighted (${weighted.toFixed(1)}/5)`,
          afterValue: weighted,
          afterMax: 5,
          afterTone: 'bg-[#134E3A]',
        },
      ];
    }
  }

  if (result.kind === 'bad_work') {
    const trustMetric = result.metrics.find((m) => m.label.toLowerCase().includes('trust'));
    if (trustMetric) {
      const nums = trustMetric.value.match(/[\d.]+/g);
      if (nums && nums.length >= 2) {
        const before = Number(nums[0]);
        const after = Number(nums[1]);
        return [
          {
            label: 'Compromised Agent Trust Score (out of 100)',
            beforeLabel: `Before Poisoning (${before.toFixed(1)})`,
            beforeValue: before,
            beforeMax: 100,
            beforeTone: 'bg-[#1E3F66]',
            afterLabel: `After Slashing (${after.toFixed(1)})`,
            afterValue: after,
            afterMax: 100,
            afterTone: 'bg-[#9E211B]',
          },
        ];
      }
    }
  }

  return [];
}

export function AttackLabView({
  snapshot,
  onRunAttack,
  onInspectEnvelope,
  onNavigate,
}: AttackLabViewProps) {
  const [busyKind, setBusyKind] = useState<string | null>(null);
  const [suiteProgress, setSuiteProgress] = useState<string | null>(null);
  const [selectedResultId, setSelectedResultId] = useState<string | null>(null);

  const activeResult: AttackResult | undefined =
    snapshot.attackHistory.find((a) => a.id === selectedResultId) ?? snapshot.attackHistory[0];

  const defenseStats = useMemo(() => {
    const forgedBlocked = snapshot.envelopes.filter(
      (e) => e.verification === 'invalid_signature',
    ).length;
    const replaysBlocked = snapshot.envelopes.filter(
      (e) => e.verification === 'replayed_nonce',
    ).length;
    const sybilDampened = snapshot.trustEdges.filter((e) => e.dampened).length;
    const quarantined = snapshot.agents.filter(
      (a) => a.status === 'quarantined' || a.status === 'revoked',
    ).length;
    return { forgedBlocked, replaysBlocked, sybilDampened, quarantined };
  }, [snapshot]);

  const comparisonBars = useMemo(
    () => (activeResult ? deriveComparisonBars(activeResult) : []),
    [activeResult],
  );

  const handleLaunch = async (slug: 'impersonation' | 'sybil' | 'bad-work') => {
    setBusyKind(slug);
    try {
      const res = await onRunAttack(slug);
      if (res) {
        setSelectedResultId(res.id);
      }
    } finally {
      setBusyKind(null);
    }
  };

  const handleRunSuite = async () => {
    setBusyKind('suite');
    const sequence: Array<{ slug: 'impersonation' | 'sybil' | 'bad-work'; label: string }> = [
      { slug: 'impersonation', label: '1/3 Impersonation & Replay…' },
      { slug: 'sybil', label: '2/3 Sybil Review Flood…' },
      { slug: 'bad-work', label: '3/3 Poisoned Citations…' },
    ];
    try {
      for (const step of sequence) {
        setSuiteProgress(step.label);
        const res = await onRunAttack(step.slug);
        if (res) {
          setSelectedResultId(res.id);
        }
      }
    } finally {
      setSuiteProgress(null);
      setBusyKind(null);
    }
  };

  const findEnvelope = (id?: string) =>
    id ? snapshot.envelopes.find((e) => e.id === id) : undefined;

  return (
    <div className="space-y-8">
      <header className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 pb-6 border-b border-[#D6D1C4]">
        <div>
          <h1 className="font-display text-3xl sm:text-4xl font-medium tracking-[-0.025em] text-[#17191C]">
            Attack Lab
          </h1>
          <p className="text-[15px] text-[#4B5158] mt-2 max-w-[62ch] leading-relaxed">
            Execute three adversarial scenarios live against the Ed25519 gateway, Verifier audit rules, and anti-Sybil trust engine used by legitimate tasks.
          </p>
        </div>

        <button
          type="button"
          disabled={busyKind !== null}
          onClick={handleRunSuite}
          className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-[2px] text-xs font-semibold text-white bg-[#9E211B] hover:bg-[#7E1914] disabled:opacity-50 transition-colors self-start lg:self-auto whitespace-nowrap shrink-0"
        >
          {busyKind === 'suite' ? (
            <>
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              <span>{suiteProgress ?? 'Running Suite…'}</span>
            </>
          ) : (
            <>
              <Zap className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Run Full Attack Suite</span>
            </>
          )}
        </button>
      </header>

      {/* Unboxed 4-up Hairline Defense Summary Ledger */}
      <dl className="grid grid-cols-2 lg:grid-cols-4 border-t border-b border-[#D6D1C4] divide-x divide-[#D6D1C4]">
        <div className="py-4 pr-4 lg:px-5 lg:first:pl-0 border-b lg:border-b-0 border-[#D6D1C4]">
          <dt className="text-xs text-[#595F66]">Forged Signatures Blocked</dt>
          <dd className="font-display lining-nums text-3xl font-medium text-[#17191C] mt-1.5 tabular-nums leading-none">
            {defenseStats.forgedBlocked}
          </dd>
        </div>
        <div className="py-4 pl-4 lg:px-5 border-b lg:border-b-0 border-[#D6D1C4]">
          <dt className="text-xs text-[#595F66]">Nonce Replays Blocked</dt>
          <dd className="font-display lining-nums text-3xl font-medium text-[#17191C] mt-1.5 tabular-nums leading-none">
            {defenseStats.replaysBlocked}
          </dd>
        </div>
        <div className="py-4 pr-4 lg:px-5">
          <dt className="text-xs text-[#595F66]">Sybil Edges Dampened</dt>
          <dd className="font-display lining-nums text-3xl font-medium text-[#9A5B06] mt-1.5 tabular-nums leading-none">
            {defenseStats.sybilDampened}
          </dd>
        </div>
        <div className="py-4 pl-4 lg:px-5">
          <dt className="text-xs text-[#595F66]">Quarantined / Revoked</dt>
          <dd className="font-display lining-nums text-3xl font-medium text-[#9E211B] mt-1.5 tabular-nums leading-none">
            {defenseStats.quarantined}
          </dd>
        </div>
      </dl>

      {/* Three Ruled Attack Scenario Panels */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {ATTACK_SCENARIOS.map((scenario) => {
          const Icon = scenario.icon;
          const isRunning = busyKind === scenario.apiSlug;
          const latestForKind = snapshot.attackHistory.find((h) => h.kind === scenario.kind);

          return (
            <section
              key={scenario.kind}
              className="bg-white border border-[#D6D1C4] border-t-2 border-t-[#17191C] rounded-[2px] p-5 flex flex-col justify-between gap-5"
            >
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="font-mono text-[11px] text-[#595F66] flex items-center gap-1.5">
                      <Icon className="h-3.5 w-3.5 text-[#9E211B]" aria-hidden="true" />
                      <span>Scenario {scenario.indexLabel}</span>
                    </div>
                    <h2 className="font-display text-xl font-medium text-[#17191C] mt-1 leading-snug">
                      {scenario.title}
                    </h2>
                  </div>
                  {latestForKind && (
                    <span className="text-xs font-semibold text-[#134E3A] whitespace-nowrap shrink-0 mt-0.5">
                      Defended
                    </span>
                  )}
                </div>

                <div className="space-y-2.5 text-xs leading-relaxed">
                  <p className="text-[#2F353B]">{scenario.threat}</p>
                  <p className="text-[#4B5158] pt-2 border-t border-[#E6E2D8]">
                    <strong className="text-[#17191C] font-semibold">Defense:</strong>{' '}
                    {scenario.mechanism}
                  </p>
                </div>
              </div>

              <button
                type="button"
                disabled={busyKind !== null}
                onClick={() => handleLaunch(scenario.apiSlug)}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-[2px] text-xs font-semibold text-[#9E211B] bg-[#FAF9F6] border border-[#E5B7B4] hover:bg-[#9E211B] hover:text-white hover:border-[#9E211B] disabled:opacity-50 transition-colors"
              >
                {isRunning ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                    <span>Running Probe…</span>
                  </>
                ) : (
                  <>
                    <Play className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{scenario.buttonLabel}</span>
                  </>
                )}
              </button>
            </section>
          );
        })}
      </div>

      {/* Live Defense Trace Result */}
      {!activeResult ? (
        <div className="border border-dashed border-[#C5BFB0] bg-[#FAF9F6] rounded-[2px] px-6 py-14 text-center">
          <ShieldAlert className="h-7 w-7 text-[#686E74] mx-auto" aria-hidden="true" />
          <h2 className="font-display text-xl font-medium text-[#17191C] mt-3">
            No attack simulations recorded yet
          </h2>
          <p className="text-xs text-[#4B5158] mt-1.5 max-w-md mx-auto leading-relaxed">
            Launch any scenario above or run the full suite to inspect gateway rejections, anti-Sybil weight dampening, and automated quarantine with failover.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Selected Defense Trace */}
          <section className="xl:col-span-8 bg-white border border-[#D6D1C4] border-t-2 border-t-[#134E3A] rounded-[2px] overflow-hidden">
            <div className="px-6 py-4 border-b border-[#D6D1C4] flex flex-col sm:flex-row sm:items-center justify-between gap-2 bg-[#FAF9F6]">
              <div>
                <h2 className="font-display text-2xl font-medium text-[#17191C]">
                  {activeResult.title}
                </h2>
                <p className="text-xs text-[#595F66] mt-0.5 font-mono tabular-nums">
                  {activeResult.id} · {formatTime(activeResult.timestamp)}
                </p>
              </div>
              <span className="text-xs font-semibold text-[#134E3A] whitespace-nowrap">
                {outcomeLabel(activeResult.outcome)}
              </span>
            </div>

            <div className="px-6 py-5 border-b border-[#D6D1C4] space-y-5">
              <p className="text-sm text-[#2F353B] leading-relaxed">{activeResult.summary}</p>

              <dl className="grid grid-cols-1 sm:grid-cols-3 border-t border-b border-[#D6D1C4] divide-y sm:divide-y-0 sm:divide-x divide-[#D6D1C4]">
                {activeResult.metrics.map((metric) => (
                  <div key={metric.label} className="py-3 sm:px-4 sm:first:pl-0">
                    <dt className="text-[11px] text-[#595F66]">{metric.label}</dt>
                    <dd className="font-mono text-sm font-semibold text-[#17191C] mt-0.5 tabular-nums">
                      {metric.value}
                    </dd>
                  </div>
                ))}
              </dl>

              {/* Before vs After Impact Visualization */}
              {comparisonBars.map((bar) => {
                const beforePct = Math.max(4, Math.min(100, (bar.beforeValue / bar.beforeMax) * 100));
                const afterPct = Math.max(4, Math.min(100, (bar.afterValue / bar.afterMax) * 100));
                return (
                  <div
                    key={bar.label}
                    className="bg-[#FAF9F6] border border-[#D6D1C4] rounded-[2px] p-4 space-y-3"
                  >
                    <div className="text-xs font-semibold text-[#17191C]">{bar.label}</div>
                    <div className="space-y-3 text-xs font-mono">
                      <div>
                        <div className="flex justify-between text-[#4B5158] mb-1">
                          <span>{bar.beforeLabel}</span>
                          <span className="tabular-nums">{Math.round(beforePct)}%</span>
                        </div>
                        <div className="h-2.5 w-full bg-[#ECE9E1] rounded-[1px] overflow-hidden">
                          <div
                            className={`h-full ${bar.beforeTone} transition-all duration-300`}
                            style={{ width: `${beforePct}%` }}
                          />
                        </div>
                      </div>
                      <div>
                        <div className="flex justify-between text-[#17191C] font-semibold mb-1">
                          <span>{bar.afterLabel}</span>
                          <span className="tabular-nums">{Math.round(afterPct)}%</span>
                        </div>
                        <div className="h-2.5 w-full bg-[#ECE9E1] rounded-[1px] overflow-hidden">
                          <div
                            className={`h-full ${bar.afterTone} transition-all duration-300`}
                            style={{ width: `${afterPct}%` }}
                          />
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>

            <ol className="divide-y divide-[#E6E2D8]">
              {activeResult.trace.map((step, idx) => {
                const env = findEnvelope(step.envelopeId);
                return (
                  <li
                    key={`${activeResult.id}-${idx}`}
                    className="px-6 py-4 flex items-start gap-3"
                  >
                    {step.status === 'blocked' || step.status === 'slashed' ? (
                      <ShieldX
                        className="h-4 w-4 text-[#9E211B] shrink-0 mt-0.5"
                        aria-hidden="true"
                      />
                    ) : step.status === 'flagged' || step.status === 'rerouted' ? (
                      <AlertTriangle
                        className="h-4 w-4 text-[#9A5B06] shrink-0 mt-0.5"
                        aria-hidden="true"
                      />
                    ) : step.status === 'verified' ? (
                      <CheckCircle2
                        className="h-4 w-4 text-[#134E3A] shrink-0 mt-0.5"
                        aria-hidden="true"
                      />
                    ) : (
                      <ShieldAlert
                        className="h-4 w-4 text-[#595F66] shrink-0 mt-0.5"
                        aria-hidden="true"
                      />
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="text-sm font-semibold text-[#17191C]">{step.step}</div>
                      <p className="text-xs text-[#4B5158] mt-0.5 leading-relaxed">{step.detail}</p>
                      {env && (
                        <button
                          type="button"
                          onClick={() => onInspectEnvelope(env)}
                          className="mt-2 inline-flex items-center gap-1.5 text-xs font-semibold text-[#1E3F66] hover:text-[#17191C] underline decoration-[#1E3F66]/35 underline-offset-4"
                        >
                          <KeyRound className="h-3 w-3" aria-hidden="true" />
                          <span>Inspect cryptographic proof ({env.id})</span>
                        </button>
                      )}
                    </div>
                  </li>
                );
              })}
            </ol>

            <div className="px-6 py-3.5 bg-[#FAF9F6] border-t border-[#D6D1C4] flex flex-wrap items-center gap-x-6 gap-y-2 text-xs">
              <button
                type="button"
                onClick={() => onNavigate('trust')}
                className="text-[#134E3A] hover:text-[#0E3B2C] font-semibold underline decoration-[#134E3A]/35 underline-offset-4"
              >
                View impact in Trust Graph →
              </button>
              <button
                type="button"
                onClick={() => onNavigate('registry')}
                className="text-[#17191C] hover:text-[#134E3A] font-medium underline decoration-[#B5AFA0] underline-offset-4"
              >
                Inspect agent statuses →
              </button>
              <button
                type="button"
                onClick={() => onNavigate('audit')}
                className="text-[#17191C] hover:text-[#134E3A] font-medium underline decoration-[#B5AFA0] underline-offset-4"
              >
                Verify SHA-256 audit entry →
              </button>
            </div>
          </section>

          {/* Attack History */}
          <aside className="xl:col-span-4 border-t-2 border-[#17191C] pt-3">
            <div className="pb-3 border-b border-[#D6D1C4] font-display text-lg font-medium text-[#17191C]">
              Recent Defense Runs ({snapshot.attackHistory.length})
            </div>
            <ul className="divide-y divide-[#D6D1C4]">
              {snapshot.attackHistory.map((item) => {
                const isSelected = item.id === activeResult.id;
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      onClick={() => setSelectedResultId(item.id)}
                      className={`w-full text-left px-3 py-3 transition-colors rounded-[2px] ${
                        isSelected ? 'bg-white' : 'hover:bg-[#ECE9E1]/60'
                      }`}
                    >
                      <div className="text-xs font-semibold text-[#17191C] truncate">
                        {item.title}
                      </div>
                      <div className="text-[11px] text-[#595F66] mt-0.5 font-mono tabular-nums">
                        {formatTime(item.timestamp)} · {outcomeLabel(item.outcome)}
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          </aside>
        </div>
      )}
    </div>
  );
}
