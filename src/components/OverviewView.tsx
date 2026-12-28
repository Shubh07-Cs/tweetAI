import { useEffect, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Download,
  ExternalLink,
  FileSearch,
  KeyRound,
  Loader2,
  OctagonX,
  Play,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import type { NetworkSnapshot, SignedEnvelope, TaskMode, TaskRun } from '../../shared/types';
import { exportTaskReport } from '../lib/api';
import { downloadJsonFile, formatScore, formatTime, isSafeHttpUrl } from '../lib/format';

interface OverviewViewProps {
  snapshot: NetworkSnapshot;
  defaultMode?: TaskMode;
  running: boolean;
  runError: string | null;
  onRunTask: (topic: string, mode: TaskMode) => void;
  onSelectTask: (taskId: string) => void;
  onClearError: () => void;
  onInspectEnvelope: (env: SignedEnvelope) => void;
  onNavigate: (section: 'registry' | 'trust' | 'attacks' | 'audit' | 'guide' | 'settings') => void;
  onNotify: (tone: 'success' | 'warning' | 'error' | 'info', message: string) => void;
}

const PRESET_TOPICS = [
  'Is solar PV already supplying the majority of total global electricity?',
  'Have current quantum processors broken production RSA-2048 encryption?',
  'Do multi-agent fact-checking pipelines reduce unsupported claims?',
];

export function OverviewView({
  snapshot,
  defaultMode = 'simulated',
  running,
  runError,
  onRunTask,
  onSelectTask,
  onClearError,
  onInspectEnvelope,
  onNavigate,
  onNotify,
}: OverviewViewProps) {
  const [topic, setTopic] = useState(PRESET_TOPICS[0]);
  const [mode, setMode] = useState<TaskMode>(defaultMode);
  const [exporting, setExporting] = useState(false);

  useEffect(() => {
    setMode(defaultMode);
  }, [defaultMode]);

  const activeTask: TaskRun | undefined =
    snapshot.tasks.find((t) => t.id === snapshot.activeTaskId) ?? snapshot.tasks[0];

  const activeAgents = snapshot.agents.filter((a) => a.status === 'active');
  const blockedCount = snapshot.envelopes.filter((e) => e.verification !== 'valid').length;
  const quarantinedOrRevoked = snapshot.agents.filter(
    (a) => a.status === 'quarantined' || a.status === 'revoked',
  ).length;
  const avgTrust =
    activeAgents.length > 0
      ? activeAgents.reduce((sum, a) => sum + a.trustScore, 0) / activeAgents.length
      : 0;

  const taskReviews = activeTask
    ? snapshot.reviews.filter((r) => r.taskId === activeTask.id)
    : [];

  const scout = snapshot.agents.find((a) => a.id === 'scout');
  const analyst = snapshot.agents.find((a) => a.id === 'analyst');
  const verifier = snapshot.agents.find((a) => a.id === 'verifier');
  const backupVerifier = snapshot.agents.find((a) => a.id === 'backup-verifier');

  const usedFailover = Boolean(activeTask?.assignedAgents.includes('backup-verifier'));

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!topic.trim() || running) return;
    onRunTask(topic.trim(), mode);
  };

  const handleExportBrief = async () => {
    if (!activeTask) return;
    setExporting(true);
    try {
      const bundle = await exportTaskReport(activeTask.id);
      downloadJsonFile(`tweetai-brief-${activeTask.id}.json`, bundle);
      onNotify('success', `Exported verifiable brief bundle (${activeTask.id}).`);
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Export failed.');
    } finally {
      setExporting(false);
    }
  };

  const findEnvelope = (id?: string) =>
    id ? snapshot.envelopes.find((e) => e.id === id) : undefined;

  const getLatestAgentEnvelope = (agentId: string): SignedEnvelope | undefined => {
    if (activeTask) {
      for (const envId of activeTask.envelopeIds) {
        const env = snapshot.envelopes.find((e) => e.id === envId && e.senderId === agentId);
        if (env) return env;
      }
    }
    return snapshot.envelopes.find((e) => e.senderId === agentId);
  };

  const verdictColor = (verdict: TaskRun['verdict']) => {
    if (verdict === 'supported') return 'text-[#134E3A]';
    if (verdict === 'mixed') return 'text-[#9A5B06]';
    if (verdict === 'unsupported' || verdict === 'aborted') return 'text-[#9E211B]';
    return 'text-[#1E3F66]';
  };

  const nodeBorderTone = (status?: string) => {
    if (status === 'active') return 'border-[#D6D1C4] hover:border-[#17191C]';
    if (status === 'paused' || status === 'quarantined')
      return 'border-[#D9B166] bg-[#FDF5E6]/50';
    return 'border-[#E5B7B4] bg-[#FBECEB]/50';
  };

  const pipelineNodes = [
    {
      indexLabel: '01',
      id: 'scout',
      agent: scout,
      subtitle: 'Evidence & Citations',
      stepDone: activeTask?.steps.some((s) => s.stage === 'scout' && s.status === 'verified'),
      stepRunning: activeTask?.steps.some((s) => s.stage === 'scout' && s.status === 'running'),
    },
    {
      indexLabel: '02',
      id: 'analyst',
      agent: analyst,
      subtitle: 'Anchored Claims',
      stepDone: activeTask?.steps.some((s) => s.stage === 'analyst' && s.status === 'verified'),
      stepRunning:
        running &&
        !activeTask?.steps.some((s) => s.stage === 'analyst') &&
        activeTask?.steps.some((s) => s.stage === 'scout' && s.status === 'verified'),
    },
    {
      indexLabel: '03',
      id: usedFailover ? 'backup-verifier' : 'verifier',
      agent: usedFailover ? backupVerifier : verifier,
      subtitle: usedFailover ? 'Failover Auditor' : 'Independent Auditor',
      stepDone: activeTask?.steps.some(
        (s) => (s.stage === 'verifier' || s.stage === 'backup_verifier') && s.status === 'verified',
      ),
      stepRunning:
        running &&
        activeTask?.steps.some((s) => s.stage === 'analyst' && s.status === 'verified') &&
        !activeTask?.steps.some((s) => s.stage === 'verifier' || s.stage === 'backup_verifier'),
    },
  ];

  return (
    <div className="space-y-8">
      {/* Asymmetric Editorial Masthead + Unboxed Hairline Ledger Metrics */}
      <header className="grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-10 pb-2 items-end">
        <div className="lg:col-span-7 space-y-4">
          <h1 className="font-display text-3xl sm:text-4xl lg:text-[42px] font-medium tracking-[-0.025em] leading-[1.08] text-[#17191C] text-balance">
            Verify every agent handoff before you trust the answer.
          </h1>
          <p className="text-[15px] text-[#4B5158] leading-relaxed max-w-[60ch]">
            Dispatch research briefs through Scout, Analyst, and Verifier over signed Ed25519 envelopes. Open any handoff below to tamper-test its signature or replay its nonce against the gateway.
          </p>
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 pt-1 text-sm">
            <button
              type="button"
              onClick={() => onNavigate('attacks')}
              className="text-[#134E3A] font-semibold underline decoration-[#134E3A]/40 underline-offset-4 hover:decoration-[#134E3A] transition-colors whitespace-nowrap"
            >
              Open Attack Lab →
            </button>
            <button
              type="button"
              onClick={() => onNavigate('trust')}
              className="text-[#17191C] font-medium underline decoration-[#B5AFA0] underline-offset-4 hover:decoration-[#17191C] transition-colors whitespace-nowrap"
            >
              Inspect Trust Graph →
            </button>
          </div>
        </div>

        <dl className="lg:col-span-5 grid grid-cols-2 border-t border-[#17191C]">
          <div className="pt-3.5 pb-4 pr-4 border-b border-r border-[#D6D1C4]">
            <dt className="text-xs text-[#595F66]">Active Verified</dt>
            <dd className="mt-1.5 flex items-baseline gap-2">
              <span className="font-display lining-nums text-3xl font-medium text-[#17191C] tabular-nums leading-none">
                {activeAgents.length}
              </span>
              <span className="font-mono text-[11px] text-[#595F66] tabular-nums">
                / {snapshot.agents.length} cards
              </span>
            </dd>
          </div>
          <div className="pt-3.5 pb-4 pl-5 border-b border-[#D6D1C4]">
            <dt className="text-xs text-[#595F66]">Mean Active Trust</dt>
            <dd className="mt-1.5 flex items-baseline gap-2">
              <span className="font-display lining-nums text-3xl font-medium text-[#134E3A] tabular-nums leading-none">
                {formatScore(avgTrust)}
              </span>
              <span className="font-mono text-[11px] text-[#595F66] tabular-nums">/ 100</span>
            </dd>
          </div>
          <div className="pt-3.5 pb-1 pr-4 border-r border-[#D6D1C4]">
            <dt className="text-xs text-[#595F66]">Envelopes Rejected</dt>
            <dd className="mt-1.5 flex items-baseline gap-2">
              <span
                className={`font-display lining-nums text-3xl font-medium tabular-nums leading-none ${
                  blockedCount > 0 ? 'text-[#9E211B]' : 'text-[#17191C]'
                }`}
              >
                {blockedCount}
              </span>
              <span className="font-mono text-[11px] text-[#595F66]">· sig / replay</span>
            </dd>
          </div>
          <div className="pt-3.5 pb-1 pl-5">
            <dt className="text-xs text-[#595F66]">Quarantined / Revoked</dt>
            <dd className="mt-1.5 flex items-baseline gap-2">
              <span
                className={`font-display lining-nums text-3xl font-medium tabular-nums leading-none ${
                  quarantinedOrRevoked > 0 ? 'text-[#9A5B06]' : 'text-[#17191C]'
                }`}
              >
                {quarantinedOrRevoked}
              </span>
              <span className="font-mono text-[11px] text-[#595F66] tabular-nums">
                · {snapshot.auditLog.length} logged
              </span>
            </dd>
          </div>
        </dl>
      </header>

      {/* Emergency Stop Alert */}
      {snapshot.networkStopped && (
        <div
          role="alert"
          className="bg-[#FBECEB] border border-[#E5B7B4] rounded-[2px] px-5 py-4 flex items-start gap-3"
        >
          <OctagonX className="h-5 w-5 text-[#9E211B] shrink-0 mt-0.5" aria-hidden="true" />
          <div className="text-sm text-[#7E1914]">
            <div className="font-semibold">Global Emergency Stop is active</div>
            <p className="mt-0.5 text-[#7E1914]/90 leading-relaxed">
              Autonomous agent dispatch is frozen and active runs were aborted. Use{' '}
              <strong className="font-semibold">Resume Network</strong> in the header bar when ready to restart operations.
            </p>
          </div>
        </div>
      )}

      {/* Open Ruled Research Brief Composer */}
      <form
        onSubmit={handleSubmit}
        className="border-t-2 border-[#17191C] pt-5 pb-8 border-b border-[#D6D1C4] space-y-4"
      >
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div>
            <label
              htmlFor="research-topic-input"
              className="font-display text-xl font-medium text-[#17191C]"
            >
              Dispatch Research Brief
            </label>
            <p className="text-xs text-[#4B5158] mt-1">
              Both execution modes traverse the exact same Ed25519 gateway, nonce guard, and SHA-256 ledger.
            </p>
          </div>

          <div
            role="group"
            aria-label="Execution mode"
            className="inline-flex items-center border border-[#C5BFB0] bg-[#ECE9E1] rounded-[2px] p-0.5 self-start shrink-0"
          >
            <button
              type="button"
              onClick={() => {
                setMode('simulated');
                onClearError();
              }}
              aria-pressed={mode === 'simulated'}
              className={`px-3 py-1.5 text-xs font-semibold rounded-[1px] transition-colors whitespace-nowrap shrink-0 ${
                mode === 'simulated'
                  ? 'bg-white text-[#17191C] shadow-[0_1px_1px_rgba(23,25,28,0.06)]'
                  : 'text-[#4B5158] hover:text-[#17191C]'
              }`}
            >
              Simulated Mode
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('live');
                onClearError();
              }}
              aria-pressed={mode === 'live'}
              className={`px-3 py-1.5 text-xs font-semibold rounded-[1px] transition-colors whitespace-nowrap shrink-0 ${
                mode === 'live'
                  ? 'bg-white text-[#17191C] shadow-[0_1px_1px_rgba(23,25,28,0.06)]'
                  : 'text-[#4B5158] hover:text-[#17191C]'
              }`}
            >
              Live Gemini Mode
            </button>
          </div>
        </div>

        <div className="flex flex-col sm:flex-row gap-3">
          <input
            id="research-topic-input"
            type="text"
            value={topic}
            onChange={(e) => setTopic(e.target.value)}
            maxLength={280}
            placeholder="Enter a claim or research question to verify…"
            className="flex-1 bg-white border border-[#C5BFB0] rounded-[2px] px-4 py-3 text-sm text-[#17191C] placeholder:text-[#6B7178] focus:outline-none focus:border-[#134E3A] focus:ring-1 focus:ring-[#134E3A]"
          />
          <button
            type="submit"
            disabled={running || snapshot.networkStopped || topic.trim().length < 4}
            className="inline-flex items-center justify-center gap-2 px-6 py-3 rounded-[2px] bg-[#134E3A] hover:bg-[#0E3B2C] text-white text-sm font-semibold disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#134E3A] focus-visible:ring-offset-2 focus-visible:ring-offset-[#F5F3EE]"
          >
            {running ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                <span>Running Pipeline…</span>
              </>
            ) : (
              <>
                <Play className="h-4 w-4" aria-hidden="true" />
                <span>Run Research Brief</span>
              </>
            )}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-[#4B5158]">
          <span className="text-[#595F66]">Suggested briefs:</span>
          {PRESET_TOPICS.map((preset, idx) => (
            <button
              key={preset}
              type="button"
              onClick={() => setTopic(preset)}
              className="text-[#17191C] hover:text-[#134E3A] underline decoration-[#B5AFA0] hover:decoration-[#134E3A] underline-offset-4 transition-colors text-left"
            >
              {idx === 0
                ? 'Solar electricity share'
                : idx === 1
                  ? 'Quantum vs RSA-2048'
                  : 'Multi-agent fact-checking'}
            </button>
          ))}
          {mode === 'live' && !snapshot.geminiConfigured && (
            <span className="text-[#9A5B06] font-medium sm:ml-auto">
              Live Gemini requires GEMINI_API_KEY in server secrets.
            </span>
          )}
        </div>

        {runError && (
          <div
            role="alert"
            className="bg-[#FBECEB] border border-[#E5B7B4] rounded-[2px] px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-sm"
          >
            <div className="flex items-start gap-2.5 text-[#7E1914]">
              <AlertTriangle className="h-4 w-4 text-[#9E211B] shrink-0 mt-0.5" aria-hidden="true" />
              <span>{runError}</span>
            </div>
            {mode === 'live' && (
              <button
                type="button"
                onClick={() => {
                  setMode('simulated');
                  onClearError();
                }}
                className="text-xs font-semibold text-[#134E3A] hover:text-[#0E3B2C] underline underline-offset-2 whitespace-nowrap shrink-0 self-start sm:self-center"
              >
                Switch to Simulated Mode
              </button>
            )}
          </div>
        )}
      </form>

      {/* Architectural Verification Pipeline Schematic */}
      <section aria-label="Live signed handoff topology" className="space-y-3.5">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="font-display text-lg font-medium text-[#17191C]">
            Interactive Verification Pipeline
          </h2>
          <span className="text-xs text-[#595F66]">
            Select any stage to inspect its latest Ed25519 envelope
          </span>
        </div>

        <div className="bg-white border border-[#D6D1C4] rounded-[2px] p-5 sm:p-6">
          <div className="grid grid-cols-1 md:grid-cols-[1fr_auto_1fr_auto_1fr] items-center gap-4">
            {pipelineNodes.map((node, index) => {
              const latestEnv = getLatestAgentEnvelope(node.id);
              const agent = node.agent;
              return (
                <div key={node.id} className="contents">
                  <button
                    type="button"
                    onClick={() => {
                      if (latestEnv) {
                        onInspectEnvelope(latestEnv);
                      } else {
                        onNavigate('registry');
                      }
                    }}
                    className={`w-full text-left bg-[#FAF9F6] border rounded-[2px] px-4 py-4 transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#134E3A] ${
                      node.stepRunning
                        ? 'border-[#134E3A] bg-[#F2F7F5]'
                        : node.stepDone
                          ? 'border-[#134E3A]/60 bg-white'
                          : nodeBorderTone(agent?.status)
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="font-mono text-[11px] text-[#595F66] tabular-nums">
                          {node.indexLabel}. {node.subtitle}
                        </div>
                        <div className="font-display text-lg font-medium text-[#17191C] mt-0.5 truncate">
                          {agent?.name ?? node.id}
                        </div>
                      </div>
                      {node.stepRunning ? (
                        <Loader2
                          className="h-4 w-4 text-[#134E3A] animate-spin shrink-0 mt-1"
                          aria-hidden="true"
                        />
                      ) : node.stepDone ? (
                        <CheckCircle2
                          className="h-4 w-4 text-[#134E3A] shrink-0 mt-1"
                          aria-hidden="true"
                        />
                      ) : (
                        <span className="font-mono text-xs text-[#4B5158] tabular-nums shrink-0 mt-1">
                          {agent ? formatScore(agent.trustScore) : '—'}
                        </span>
                      )}
                    </div>
                    <div className="mt-3 pt-2.5 border-t border-[#E6E2D8] flex items-center justify-between gap-2 font-mono text-[11px]">
                      <span className="text-[#1E3F66] truncate">
                        {agent?.keyFingerprint ?? 'no key'}
                      </span>
                      {latestEnv && (
                        <span className="text-[#595F66] font-sans font-medium shrink-0">
                          Inspect →
                        </span>
                      )}
                    </div>
                  </button>

                  {index < pipelineNodes.length - 1 && (
                    <div
                      className="hidden md:flex items-center justify-center w-12 relative"
                      aria-hidden="true"
                    >
                      <div
                        className={`h-px w-full ${
                          pipelineNodes[index].stepDone ? 'bg-[#134E3A]' : 'bg-[#C5BFB0]'
                        }`}
                      />
                      {running && (
                        <span className="packet-dot absolute h-2 w-2 rounded-full bg-[#134E3A]" />
                      )}
                      <ArrowRight
                        className={`h-3.5 w-3.5 -ml-1.5 shrink-0 ${
                          pipelineNodes[index].stepDone ? 'text-[#134E3A]' : 'text-[#8C877A]'
                        }`}
                      />
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Run History Switcher */}
      {snapshot.tasks.length > 1 && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-[#D6D1C4] pb-3 text-xs">
          <span className="text-[#595F66] shrink-0">Run History:</span>
          {snapshot.tasks.map((t) => {
            const isSelected = activeTask?.id === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => onSelectTask(t.id)}
                className={`max-w-[260px] truncate pb-1 -mb-[13px] border-b-2 transition-colors ${
                  isSelected
                    ? 'border-[#17191C] text-[#17191C] font-semibold'
                    : 'border-transparent text-[#4B5158] hover:text-[#17191C]'
                }`}
              >
                {t.topic}
              </button>
            );
          })}
        </div>
      )}

      {/* Main Broadsheet Split: Hairline Signed Timeline + Crisp White Audited Report Sheet */}
      {!activeTask ? (
        <div className="border border-dashed border-[#C5BFB0] bg-[#FAF9F6] rounded-[2px] px-6 py-16 text-center">
          <FileSearch className="h-7 w-7 text-[#686E74] mx-auto" aria-hidden="true" />
          <h2 className="font-display text-xl font-medium text-[#17191C] mt-3">
            No research brief on the ledger yet
          </h2>
          <p className="text-sm text-[#4B5158] mt-1.5 max-w-md mx-auto leading-relaxed">
            Run a brief above to watch Scout, Analyst, and Verifier exchange Ed25519-signed payloads and publish an exportable audited report.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-8 items-start">
          {/* Left: Open Ruled Signed Handoff Timeline */}
          <section
            aria-label="Signed execution timeline"
            className="xl:col-span-5 border-t-2 border-[#17191C] pt-4"
          >
            <div className="flex items-start justify-between gap-3 pb-4 border-b border-[#D6D1C4]">
              <div className="min-w-0">
                <h2 className="font-display text-xl font-medium text-[#17191C]">
                  Signed Handoff Timeline
                </h2>
                <p className="text-xs text-[#595F66] mt-1 font-mono tabular-nums">
                  {activeTask.id} · {activeTask.mode === 'live' ? 'Live Gemini' : 'Simulated'} ·{' '}
                  {formatTime(activeTask.startedAt)}
                </p>
              </div>
              <span
                className={`text-xs font-semibold capitalize shrink-0 mt-1 ${
                  activeTask.status === 'completed' || activeTask.status === 'rerouted'
                    ? 'text-[#134E3A]'
                    : activeTask.status === 'running'
                      ? 'text-[#1E3F66]'
                      : 'text-[#9E211B]'
                }`}
              >
                {activeTask.status}
              </span>
            </div>

            <ol className="divide-y divide-[#D6D1C4]">
              {activeTask.steps.map((step) => {
                const env = findEnvelope(step.envelopeId);
                return (
                  <li
                    key={step.id}
                    className="py-4 hover:bg-[#ECE9E1]/50 -mx-2 px-2 rounded-[2px] transition-colors"
                  >
                    <div className="flex items-start gap-3 min-w-0">
                      {step.status === 'verified' ? (
                        <CheckCircle2
                          className="h-4 w-4 text-[#134E3A] shrink-0 mt-0.5"
                          aria-hidden="true"
                        />
                      ) : step.status === 'running' ? (
                        <Loader2
                          className="h-4 w-4 text-[#1E3F66] shrink-0 mt-0.5 animate-spin"
                          aria-hidden="true"
                        />
                      ) : step.status === 'rerouted' || step.status === 'flagged' ? (
                        <AlertTriangle
                          className="h-4 w-4 text-[#9A5B06] shrink-0 mt-0.5"
                          aria-hidden="true"
                        />
                      ) : (
                        <ShieldX
                          className="h-4 w-4 text-[#9E211B] shrink-0 mt-0.5"
                          aria-hidden="true"
                        />
                      )}
                      <div className="min-w-0 flex-1">
                        <div className="text-xs text-[#595F66]">
                          <span className="font-semibold text-[#17191C]">{step.agentName}</span>
                          <span aria-hidden="true"> · </span>
                          <span className="font-mono tabular-nums">
                            {formatTime(step.timestamp)}
                          </span>
                        </div>
                        <div className="text-sm font-semibold text-[#17191C] mt-0.5">
                          {step.action}
                        </div>
                        <p className="text-xs text-[#4B5158] mt-1 leading-relaxed">
                          {step.detail}
                        </p>
                        {env && (
                          <button
                            type="button"
                            onClick={() => onInspectEnvelope(env)}
                            className="mt-2 inline-flex items-center gap-1.5 text-xs font-semibold text-[#1E3F66] hover:text-[#17191C] underline decoration-[#1E3F66]/35 underline-offset-4 transition-colors"
                          >
                            <KeyRound className="h-3 w-3" aria-hidden="true" />
                            <span>Inspect, tamper-test, or replay ({env.id})</span>
                          </button>
                        )}
                      </div>
                    </div>
                  </li>
                );
              })}
            </ol>
          </section>

          {/* Right: Crisp White Audited Dossier Sheet */}
          <section aria-label="Verification report" className="xl:col-span-7 space-y-6">
            <div className="bg-white border border-[#D6D1C4] border-t-2 border-t-[#17191C] rounded-[2px] p-6 sm:p-7 space-y-6">
              <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4 pb-5 border-b border-[#D6D1C4]">
                <div className="min-w-0">
                  <div className="text-xs text-[#595F66] font-medium">Audited Research Topic</div>
                  <h2 className="font-display text-2xl font-medium leading-snug text-[#17191C] mt-1">
                    {activeTask.topic}
                  </h2>
                </div>
                <div className="flex items-center sm:items-end sm:flex-col gap-3 shrink-0">
                  <div className="sm:text-right">
                    <div className="text-[11px] text-[#595F66]">Verdict</div>
                    <div
                      className={`text-sm font-semibold capitalize mt-0.5 flex items-center gap-1.5 sm:justify-end ${verdictColor(activeTask.verdict)}`}
                    >
                      <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                      <span>{activeTask.verdict}</span>
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={exporting}
                    onClick={handleExportBrief}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] text-xs font-semibold text-[#17191C] bg-[#FAF9F6] border border-[#C5BFB0] hover:border-[#17191C] disabled:opacity-50 transition-colors whitespace-nowrap"
                  >
                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Export JSON</span>
                  </button>
                </div>
              </div>

              {activeTask.finalSummary ? (
                <p className="text-[15px] text-[#2F353B] leading-relaxed">
                  {activeTask.finalSummary}
                </p>
              ) : (
                <p className="text-sm text-[#595F66]">
                  Waiting for Verifier to finish auditing claims and sign the final verdict.
                </p>
              )}

              {activeTask.claims.length > 0 && (
                <div className="pt-1">
                  <h3 className="text-xs font-semibold text-[#17191C] mb-3 pb-2 border-b border-[#17191C]">
                    Per-Claim Verification Breakdown
                  </h3>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="text-[#595F66] border-b border-[#D6D1C4]">
                        <tr>
                          <th className="py-2 pr-4 font-semibold">Claim & Audit Note</th>
                          <th className="py-2 px-3 font-semibold whitespace-nowrap">Sources</th>
                          <th className="py-2 px-3 font-semibold whitespace-nowrap">Status</th>
                          <th className="py-2 pl-3 font-semibold text-right whitespace-nowrap">
                            Conf.
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#E6E2D8]">
                        {activeTask.claims.map((claim) => (
                          <tr key={claim.id} className="hover:bg-[#FAF9F6]">
                            <td className="py-3.5 pr-4 align-top">
                              <div className="text-[#17191C] font-semibold leading-snug text-[13px]">
                                {claim.statement}
                              </div>
                              <div className="text-[#4B5158] mt-1 leading-relaxed">
                                {claim.auditNote}
                              </div>
                            </td>
                            <td className="py-3.5 px-3 align-top font-mono text-[#1E3F66] whitespace-nowrap">
                              {claim.citedSourceIds.join(', ')}
                            </td>
                            <td className="py-3.5 px-3 align-top whitespace-nowrap">
                              <span
                                className={`font-semibold capitalize ${
                                  claim.status === 'verified'
                                    ? 'text-[#134E3A]'
                                    : claim.status === 'qualified'
                                      ? 'text-[#9A5B06]'
                                      : 'text-[#9E211B]'
                                }`}
                              >
                                {claim.status}
                              </span>
                            </td>
                            <td className="py-3.5 pl-3 align-top text-right font-mono tabular-nums text-[#17191C] font-medium whitespace-nowrap">
                              {Math.round(claim.confidence * 100)}%
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {activeTask.evidence.length > 0 && (
                <div className="pt-2">
                  <h3 className="text-xs font-semibold text-[#17191C] mb-2 pb-2 border-b border-[#17191C]">
                    Primary Evidence Sources ({activeTask.evidence.length})
                  </h3>
                  <ul className="divide-y divide-[#E6E2D8]">
                    {activeTask.evidence.map((item) => (
                      <li key={item.id} className="py-3.5 flex items-start justify-between gap-4">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2 text-xs">
                            <span className="font-mono font-medium text-[#1E3F66] shrink-0">
                              {item.id}
                            </span>
                            <span className="text-[#B5AFA0]">·</span>
                            <span className="text-[#595F66] truncate">{item.domain}</span>
                          </div>
                          <div className="text-sm text-[#17191C] font-semibold mt-0.5">
                            {item.title}
                          </div>
                          <p className="text-xs text-[#4B5158] mt-1 leading-relaxed">
                            {item.snippet}
                          </p>
                        </div>
                        {isSafeHttpUrl(item.url) && (
                          <a
                            href={item.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            aria-label={`Open source ${item.title}`}
                            className="p-1.5 text-[#595F66] hover:text-[#134E3A] transition-colors shrink-0"
                          >
                            <ExternalLink className="h-3.5 w-3.5" />
                          </a>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            {taskReviews.length > 0 && (
              <div className="border-t border-[#D6D1C4] pt-5">
                <h3 className="font-display text-lg font-medium text-[#17191C] mb-3">
                  Signed Peer Reviews from This Run
                </h3>
                <div className="divide-y divide-[#D6D1C4]">
                  {taskReviews.map((rev) => (
                    <div
                      key={rev.id}
                      className="py-3 flex items-start justify-between gap-4 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="text-[#17191C]">
                          <span className="font-semibold">{rev.reviewerName}</span>
                          <span className="text-[#595F66]"> rated </span>
                          <span className="font-semibold">{rev.subjectName}</span>
                        </div>
                        <p className="text-[#4B5158] mt-0.5 leading-relaxed">{rev.comment}</p>
                      </div>
                      <div className="text-right font-mono tabular-nums shrink-0">
                        <div className="text-[#134E3A] font-semibold">{rev.rating}.0 / 5</div>
                        <div className="text-[#595F66] mt-0.5">
                          w={rev.effectiveWeight.toFixed(2)}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
