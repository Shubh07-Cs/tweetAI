import { useCallback, useEffect, useRef, useState } from 'react';
import { Loader2, RotateCcw } from 'lucide-react';
import type {
  AgentCard,
  AgentStatus,
  AttackResult,
  ChainIntegrityResult,
  NetworkSnapshot,
  SignedEnvelope,
  TaskMode,
} from '../shared/types';
import {
  emergencyStop,
  fetchAuthStatus,
  fetchSnapshot,
  getAuthToken,
  resetDemoNetwork,
  resumeNetwork,
  runResearchBrief,
  selectTask,
  setAuthToken,
  setUnauthorizedHandler,
  toggleTamperTest,
  triggerAttack,
  updateAgentStatus,
  verifyChain,
  type AuthStatusResponse,
} from './lib/api';
import { Sidebar, type NavSection } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { OverviewView } from './components/OverviewView';
import { RegistryView } from './components/RegistryView';
import { TrustGraphView } from './components/TrustGraphView';
import { AttackLabView } from './components/AttackLabView';
import { AuditLogView } from './components/AuditLogView';
import { GuideView } from './components/GuideView';
import { SettingsView } from './components/SettingsView';
import { EnvelopeDrawer } from './components/EnvelopeDrawer';
import { AuthModal } from './components/AuthModal';
import { Toast, type ToastNotice } from './components/Toast';

const DEFAULT_MODE_STORAGE_KEY = 'tweetai.defaultMode';

function readStoredDefaultMode(): TaskMode {
  try {
    return window.localStorage.getItem(DEFAULT_MODE_STORAGE_KEY) === 'live' ? 'live' : 'simulated';
  } catch {
    return 'simulated';
  }
}

export default function App() {
  const [section, setSection] = useState<NavSection>('overview');
  const [defaultMode, setDefaultMode] = useState<TaskMode>(() => readStoredDefaultMode());
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [snapshot, setSnapshot] = useState<NetworkSnapshot | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [runningTask, setRunningTask] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [inspectedEnvelope, setInspectedEnvelope] = useState<SignedEnvelope | null>(null);
  const [integrityResult, setIntegrityResult] = useState<ChainIntegrityResult | null>(null);
  const [toast, setToast] = useState<ToastNotice | null>(null);
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const toastTimerRef = useRef<number | null>(null);

  const notify = useCallback(
    (tone: ToastNotice['tone'], message: string) => {
      if (toastTimerRef.current) {
        window.clearTimeout(toastTimerRef.current);
      }
      setToast({ id: Date.now(), tone, message });
      toastTimerRef.current = window.setTimeout(() => {
        setToast(null);
      }, 4500);
    },
    [],
  );

  // Initial load + auth status + 401 handler + live SSE stream subscription
  useEffect(() => {
    let cancelled = false;

    setUnauthorizedHandler((requiresSetup) => {
      if (cancelled) return;
      setAuthStatus((prev) => ({
        envConfigured: prev?.envConfigured ?? false,
        claimed: prev?.claimed ?? !requiresSetup,
        authenticated: false,
        role: null,
        requiresSetup,
      }));
      setAuthModalOpen(true);
    });

    fetchAuthStatus()
      .then((status) => {
        if (!cancelled) setAuthStatus(status);
      })
      .catch(() => {
        // Non-fatal on initial load
      });

    fetchSnapshot()
      .then((data) => {
        if (!cancelled) {
          setSnapshot(data);
          setLoadError(null);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setLoadError(err instanceof Error ? err.message : 'Unable to reach tweetAI server.');
        }
      });

    const es = new EventSource('/api/stream');
    es.addEventListener('snapshot', (event) => {
      try {
        const next = JSON.parse((event as MessageEvent).data) as NetworkSnapshot;
        if (cancelled) return;
        // Never overwrite an authenticated operator snapshot with the redacted public SSE payload.
        if (getAuthToken()) {
          fetchSnapshot()
            .then((full) => {
              if (!cancelled) {
                setSnapshot(full);
                setLoadError(null);
              }
            })
            .catch(() => {
              // Keep last good operator snapshot on transient refresh failure
            });
          return;
        }
        setSnapshot(next);
        setLoadError(null);
      } catch {
        // Ignore malformed SSE frame
      }
    });

    return () => {
      cancelled = true;
      setUnauthorizedHandler(null);
      es.close();
      if (toastTimerRef.current) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  const handleAuthenticated = useCallback(
    (token: string, mode: 'setup' | 'login') => {
      setAuthToken(token);
      setAuthStatus((prev) => ({
        envConfigured: prev?.envConfigured ?? false,
        claimed: prev?.claimed ?? mode === 'setup',
        authenticated: true,
        role: 'operator',
        requiresSetup: false,
      }));
      setAuthModalOpen(false);
      fetchSnapshot()
        .then((full) => {
          setSnapshot(full);
          setLoadError(null);
        })
        .catch(() => {
          // Non-fatal: next action will also refresh
        });
      notify('success', mode === 'setup' ? 'Operator passphrase claimed and session unlocked.' : 'Operator session unlocked.');
    },
    [notify],
  );

  const handleChangeDefaultMode = useCallback((nextMode: TaskMode) => {
    setDefaultMode(nextMode);
    try {
      window.localStorage.setItem(DEFAULT_MODE_STORAGE_KEY, nextMode);
    } catch {
      // Ignore storage quota/privacy errors
    }
  }, []);

  const handlePassphraseChanged = useCallback((newToken: string) => {
    setAuthToken(newToken);
  }, []);

  const handleSignOut = useCallback(() => {
    setAuthToken(null);
    setInspectedEnvelope(null);
    setAuthStatus((prev) => (prev ? { ...prev, authenticated: false, role: null } : prev));
    fetchSnapshot()
      .then((pub) => {
        setSnapshot(pub);
        setLoadError(null);
      })
      .catch(() => {
        // Non-fatal
      });
    notify('info', 'Operator session locked.');
  }, [notify]);

  const ensureAuthenticated = useCallback((): boolean => {
    if (!authStatus?.authenticated) {
      setAuthModalOpen(true);
      return false;
    }
    return true;
  }, [authStatus?.authenticated]);

  const handleRunTask = useCallback(
    async (topic: string, mode: TaskMode) => {
      if (!ensureAuthenticated()) return;
      setRunningTask(true);
      setRunError(null);
      try {
        const res = await runResearchBrief(topic, mode);
        setSnapshot(res.snapshot);
        if (res.task.status === 'aborted') {
          notify('warning', 'Research brief aborted by Emergency Stop.');
        } else {
          notify('success', `Signed verdict published: ${res.task.verdict}.`);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Task execution failed.';
        setRunError(msg);
        notify('error', msg);
      } finally {
        setRunningTask(false);
      }
    },
    [ensureAuthenticated, notify],
  );

  const handleSelectTask = useCallback(
    async (taskId: string) => {
      if (!ensureAuthenticated()) return;
      try {
        const res = await selectTask(taskId);
        setSnapshot(res.snapshot);
      } catch (err) {
        notify('error', err instanceof Error ? err.message : 'Unable to switch research brief.');
      }
    },
    [ensureAuthenticated, notify],
  );

  const handleSnapshotUpdate = useCallback((nextSnapshot: NetworkSnapshot) => {
    setSnapshot(nextSnapshot);
  }, []);

  const handleCloseDrawer = useCallback(() => {
    setInspectedEnvelope(null);
  }, []);

  const handleReplayComplete = useCallback(
    (_replayed: SignedEnvelope, nextSnapshot: NetworkSnapshot) => {
      setSnapshot(nextSnapshot);
    },
    [],
  );

  const handleUpdateAgentStatus = useCallback(
    async (agentId: string, status: AgentStatus, reason: string) => {
      if (!ensureAuthenticated()) return;
      try {
        const res = await updateAgentStatus(agentId, status, reason);
        setSnapshot(res.snapshot);
        notify(
          status === 'revoked' ? 'error' : status === 'active' ? 'success' : 'warning',
          `${res.agent.name} is now ${status}.`,
        );
      } catch (err) {
        notify('error', err instanceof Error ? err.message : 'Unable to update agent status.');
      }
    },
    [ensureAuthenticated, notify],
  );

  const handleAgentRegistered = useCallback(
    (agent: AgentCard, nextSnapshot: NetworkSnapshot) => {
      setSnapshot(nextSnapshot);
      notify('success', `Registered external agent "${agent.name}" (${agent.keyFingerprint}).`);
    },
    [notify],
  );

  const handleRunAttack = useCallback(
    async (kind: 'impersonation' | 'sybil' | 'bad-work'): Promise<AttackResult | null> => {
      if (!ensureAuthenticated()) return null;
      try {
        const res = await triggerAttack(kind);
        setSnapshot(res.snapshot);
        notify('warning', `${res.result.title}: ${res.result.outcome.replace(/_/g, ' ')}.`);
        return res.result;
      } catch (err) {
        notify('error', err instanceof Error ? err.message : 'Attack simulation failed.');
        return null;
      }
    },
    [ensureAuthenticated, notify],
  );

  const handleVerifyChain = useCallback(async () => {
    try {
      const res = await verifyChain();
      setIntegrityResult(res);
      notify(
        res.valid ? 'success' : 'error',
        res.valid
          ? `All ${res.checkedEntries} SHA-256 audit entries verified.`
          : `Broken chain link detected at entry #${res.brokenAtIndex}.`,
      );
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Chain verification failed.');
    }
  }, [notify]);

  const handleToggleTamper = useCallback(async () => {
    if (!ensureAuthenticated()) return;
    try {
      const res = await toggleTamperTest();
      setSnapshot(res.snapshot);
      setIntegrityResult(res.result);
      notify(
        res.tampered ? 'error' : 'success',
        res.tampered
          ? `Tampered 1 byte in entry #${res.result.brokenAtIndex ?? 1} — chain broken.`
          : 'Restored audit entry and re-verified SHA-256 chain.',
      );
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Tamper test failed.');
    }
  }, [ensureAuthenticated, notify]);

  const handleEmergencyStop = useCallback(async () => {
    if (!ensureAuthenticated()) return;
    setBusyAction('stop');
    try {
      const res = await emergencyStop();
      setSnapshot(res.snapshot);
      setRunningTask(false);
      notify('error', 'Emergency Stop active — all autonomous runs halted.');
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Failed to stop network.');
    } finally {
      setBusyAction(null);
    }
  }, [ensureAuthenticated, notify]);

  const handleResumeNetwork = useCallback(async () => {
    if (!ensureAuthenticated()) return;
    setBusyAction('resume');
    try {
      const res = await resumeNetwork();
      setSnapshot(res.snapshot);
      notify('success', 'Network dispatch resumed.');
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Failed to resume network.');
    } finally {
      setBusyAction(null);
    }
  }, [ensureAuthenticated, notify]);

  const handleResetDemo = useCallback(async () => {
    if (!ensureAuthenticated()) return;
    setBusyAction('reset');
    try {
      const res = await resetDemoNetwork();
      setSnapshot(res.snapshot);
      setIntegrityResult(null);
      setRunError(null);
      setInspectedEnvelope(null);
      notify('info', 'Demo network restored to clean baseline.');
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Reset failed.');
    } finally {
      setBusyAction(null);
    }
  }, [ensureAuthenticated, notify]);

  return (
    <div className="min-h-screen bg-[#F5F3EE] text-[#17191C] flex flex-col">
      <TopBar
        section={section}
        onSelect={setSection}
        networkStopped={snapshot?.networkStopped ?? false}
        busyAction={busyAction}
        authenticated={Boolean(authStatus?.authenticated)}
        requiresSetup={Boolean(authStatus?.requiresSetup)}
        onOpenAuth={() => setAuthModalOpen(true)}
        onSignOut={handleSignOut}
        onOpenMobileNav={() => setMobileNavOpen(true)}
        onEmergencyStop={handleEmergencyStop}
        onResumeNetwork={handleResumeNetwork}
      />

      <Sidebar
        active={section}
        onSelect={setSection}
        agentCount={snapshot?.agents.length ?? 0}
        auditCount={snapshot?.auditLog.length ?? 0}
        attackCount={snapshot?.attackHistory.length ?? 0}
        networkStopped={snapshot?.networkStopped ?? false}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
        onResetDemo={handleResetDemo}
        busyAction={busyAction}
      />

      {/* Quiet archival footer-like context strip? Keep above content minimal */}
      <main className="flex-1 max-w-[1360px] w-full mx-auto px-4 sm:px-6 lg:px-10 pt-8 pb-16">
        {loadError ? (
          <div className="bg-[#FBECEB] border border-[#E5B7B4] p-6 text-sm text-[#7E1914]">
            <div className="font-semibold">Unable to connect to tweetAI gateway</div>
            <p className="mt-1">{loadError}</p>
          </div>
        ) : !snapshot ? (
          <div className="flex items-center justify-center py-28 text-[#4B5158] text-sm gap-2.5">
            <Loader2 className="h-4 w-4 animate-spin text-[#134E3A]" aria-hidden="true" />
            <span>Initializing Ed25519 trust registry…</span>
          </div>
        ) : section === 'overview' ? (
          <OverviewView
            snapshot={snapshot}
            defaultMode={defaultMode}
            running={runningTask}
            runError={runError}
            onRunTask={handleRunTask}
            onSelectTask={handleSelectTask}
            onClearError={() => setRunError(null)}
            onInspectEnvelope={setInspectedEnvelope}
            onNavigate={setSection}
            onNotify={notify}
          />
        ) : section === 'registry' ? (
          <RegistryView
            snapshot={snapshot}
            ensureAuthenticated={ensureAuthenticated}
            onUpdateStatus={handleUpdateAgentStatus}
            onAgentRegistered={handleAgentRegistered}
            onSnapshotUpdate={handleSnapshotUpdate}
            onInspectEnvelope={setInspectedEnvelope}
            onNotify={notify}
          />
        ) : section === 'trust' ? (
          <TrustGraphView
            snapshot={snapshot}
            ensureAuthenticated={ensureAuthenticated}
            onNavigate={setSection}
            onSnapshotUpdate={handleSnapshotUpdate}
            onNotify={notify}
          />
        ) : section === 'attacks' ? (
          <AttackLabView
            snapshot={snapshot}
            onRunAttack={handleRunAttack}
            onInspectEnvelope={setInspectedEnvelope}
            onNavigate={setSection}
          />
        ) : section === 'audit' ? (
          <AuditLogView
            snapshot={snapshot}
            lastIntegrityResult={integrityResult}
            onVerifyChain={handleVerifyChain}
            onToggleTamper={handleToggleTamper}
            onInspectEnvelope={setInspectedEnvelope}
            onNotify={notify}
          />
        ) : section === 'guide' ? (
          <GuideView onNavigate={setSection} />
        ) : (
          <SettingsView
            snapshot={snapshot}
            authStatus={authStatus}
            defaultMode={defaultMode}
            busyAction={busyAction}
            ensureAuthenticated={ensureAuthenticated}
            onChangeDefaultMode={handleChangeDefaultMode}
            onPassphraseChanged={handlePassphraseChanged}
            onOpenAuth={() => setAuthModalOpen(true)}
            onSignOut={handleSignOut}
            onEmergencyStop={handleEmergencyStop}
            onResumeNetwork={handleResumeNetwork}
            onResetDemo={handleResetDemo}
            onVerifyChain={handleVerifyChain}
            onNavigate={setSection}
            onNotify={notify}
          />
        )}
      </main>

      <footer className="border-t border-[#D6D1C4] mt-auto">
        <div className="max-w-[1360px] mx-auto px-4 sm:px-6 lg:px-10 py-5 flex flex-wrap items-center justify-between gap-4 text-xs text-[#686E74]">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="font-serif text-sm font-semibold text-[#17191C]">tweetAI</span>
            <span aria-hidden="true">·</span>
            <span>Ed25519 identity</span>
            <span aria-hidden="true">·</span>
            <span>SHA-256 audit ledger</span>
            {snapshot && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">
                  {snapshot.agents.length} agents / {snapshot.auditLog.length} entries
                </span>
              </>
            )}
          </div>

          <button
            type="button"
            onClick={handleResetDemo}
            disabled={busyAction !== null}
            className="inline-flex items-center gap-1.5 font-medium text-[#4B5158] hover:text-[#17191C] underline underline-offset-4 decoration-[#C5BFB0] hover:decoration-[#17191C] disabled:opacity-50 transition-colors"
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Reset Demo Baseline</span>
          </button>
        </div>
      </footer>

      <EnvelopeDrawer
        envelope={inspectedEnvelope}
        ensureAuthenticated={ensureAuthenticated}
        onClose={handleCloseDrawer}
        onReplayComplete={handleReplayComplete}
        onNotify={notify}
      />

      <AuthModal
        open={authModalOpen}
        authStatus={authStatus}
        onClose={() => setAuthModalOpen(false)}
        onAuthenticated={handleAuthenticated}
      />

      <Toast notice={toast} onDismiss={() => setToast(null)} />
    </div>
  );
}
