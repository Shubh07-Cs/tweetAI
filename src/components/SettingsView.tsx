import { useState, type FormEvent } from 'react';
import {
  Check,
  Copy,
  Database,
  KeyRound,
  Loader2,
  Lock,
  LockOpen,
  OctagonX,
  Play,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react';
import type { NetworkSnapshot, TaskMode } from '../../shared/types';
import { changeOperatorPassphrase, type AuthStatusResponse } from '../lib/api';
import { copyToClipboard } from '../lib/format';
import type { NavSection } from './Sidebar';

interface SettingsViewProps {
  snapshot: NetworkSnapshot;
  authStatus: AuthStatusResponse | null;
  defaultMode: TaskMode;
  busyAction: string | null;
  ensureAuthenticated: () => boolean;
  onChangeDefaultMode: (mode: TaskMode) => void;
  onPassphraseChanged: (newToken: string) => void;
  onOpenAuth: () => void;
  onSignOut: () => void;
  onEmergencyStop: () => void;
  onResumeNetwork: () => void;
  onResetDemo: () => void;
  onVerifyChain: () => Promise<void>;
  onNavigate: (section: NavSection) => void;
  onNotify: (tone: 'success' | 'warning' | 'error' | 'info', message: string) => void;
}

export function SettingsView({
  snapshot,
  authStatus,
  defaultMode,
  busyAction,
  ensureAuthenticated,
  onChangeDefaultMode,
  onPassphraseChanged,
  onOpenAuth,
  onSignOut,
  onEmergencyStop,
  onResumeNetwork,
  onResetDemo,
  onVerifyChain,
  onNavigate,
  onNotify,
}: SettingsViewProps) {
  const [currentPassphrase, setCurrentPassphrase] = useState('');
  const [newPassphrase, setNewPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [rotating, setRotating] = useState(false);
  const [rotateError, setRotateError] = useState<string | null>(null);
  const [copiedFingerprint, setCopiedFingerprint] = useState(false);
  const [verifying, setVerifying] = useState(false);

  const isAuthenticated = Boolean(authStatus?.authenticated);
  const envManaged = Boolean(authStatus?.envConfigured);

  const handleCopyFingerprint = async () => {
    if (!snapshot.auditAuthorityFingerprint) return;
    const ok = await copyToClipboard(snapshot.auditAuthorityFingerprint);
    if (ok) {
      setCopiedFingerprint(true);
      onNotify('info', 'Copied audit authority key fingerprint.');
      window.setTimeout(() => setCopiedFingerprint(false), 1600);
    } else {
      onNotify('error', 'Clipboard copy was blocked by the browser.');
    }
  };

  const handleRotatePassphrase = async (e: FormEvent) => {
    e.preventDefault();
    setRotateError(null);
    if (!ensureAuthenticated()) return;

    if (!currentPassphrase.trim()) {
      setRotateError('Enter your current operator passphrase.');
      return;
    }
    if (newPassphrase.trim().length < 8) {
      setRotateError('New passphrase must be at least 8 characters.');
      return;
    }
    if (newPassphrase !== confirmPassphrase) {
      setRotateError('New passphrases do not match.');
      return;
    }

    setRotating(true);
    try {
      const session = await changeOperatorPassphrase(currentPassphrase, newPassphrase);
      onPassphraseChanged(session.token);
      setCurrentPassphrase('');
      setNewPassphrase('');
      setConfirmPassphrase('');
      onNotify('success', 'Operator passphrase updated and session refreshed.');
    } catch (err) {
      setRotateError(err instanceof Error ? err.message : 'Unable to update passphrase.');
    } finally {
      setRotating(false);
    }
  };

  const handleVerify = async () => {
    setVerifying(true);
    try {
      await onVerifyChain();
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-8">
      <header className="pb-6 border-b border-[#D6D1C4] flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-3xl sm:text-4xl font-medium tracking-[-0.025em] text-[#17191C]">
            Settings
          </h1>
          <p className="text-[15px] text-[#4B5158] mt-2 max-w-[62ch] leading-relaxed">
            Configure your default execution mode, manage operator access and passphrase rotation, inspect server persistence, and run network governance controls.
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('guide')}
          className="text-xs font-semibold text-[#134E3A] hover:text-[#0E3B2C] underline decoration-[#134E3A]/40 underline-offset-4 self-start sm:self-auto whitespace-nowrap"
        >
          Read Plain-English Guide →
        </button>
      </header>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left column */}
        <div className="lg:col-span-7 space-y-6">
          {/* Default Execution Mode */}
          <section className="bg-white border border-[#D6D1C4] border-t-2 border-t-[#17191C] rounded-[2px] p-6 space-y-4">
            <div className="pb-3 border-b border-[#E6E2D8]">
              <h2 className="font-display text-xl font-medium text-[#17191C]">
                Default Research Mode
              </h2>
              <p className="text-xs text-[#4B5158] mt-1 leading-relaxed">
                Saved in your browser and pre-selected whenever you open the Overview page.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => {
                  onChangeDefaultMode('simulated');
                  onNotify('info', 'Default execution mode set to Simulated Mode.');
                }}
                aria-pressed={defaultMode === 'simulated'}
                className={`text-left p-4 rounded-[2px] border transition-colors ${
                  defaultMode === 'simulated'
                    ? 'border-[#134E3A] bg-[#EEF5F2]'
                    : 'border-[#D6D1C4] bg-[#FAF9F6] hover:border-[#17191C]'
                }`}
              >
                <div className="text-sm font-semibold text-[#17191C]">Simulated Mode</div>
                <p className="text-xs text-[#4B5158] mt-1 leading-relaxed">
                  Instant built-in sample data with zero API cost. Still runs full Ed25519 signing and audit chaining.
                </p>
              </button>

              <button
                type="button"
                onClick={() => {
                  onChangeDefaultMode('live');
                  onNotify(
                    snapshot.geminiConfigured ? 'info' : 'warning',
                    snapshot.geminiConfigured
                      ? 'Default execution mode set to Live Gemini Mode.'
                      : 'Live Gemini Mode selected — requires GEMINI_API_KEY on the server.',
                  );
                }}
                aria-pressed={defaultMode === 'live'}
                className={`text-left p-4 rounded-[2px] border transition-colors ${
                  defaultMode === 'live'
                    ? 'border-[#134E3A] bg-[#EEF5F2]'
                    : 'border-[#D6D1C4] bg-[#FAF9F6] hover:border-[#17191C]'
                }`}
              >
                <div className="text-sm font-semibold text-[#17191C]">Live Gemini Mode</div>
                <p className="text-xs text-[#4B5158] mt-1 leading-relaxed">
                  Live Google Search grounding via Gemini.{' '}
                  <span className={snapshot.geminiConfigured ? 'text-[#134E3A] font-medium' : 'text-[#9A5B06] font-medium'}>
                    {snapshot.geminiConfigured ? 'API key configured.' : 'GEMINI_API_KEY not set.'}
                  </span>
                </p>
              </button>
            </div>
          </section>

          {/* Operator Access & Passphrase Rotation */}
          <section className="bg-white border border-[#D6D1C4] border-t-2 border-t-[#134E3A] rounded-[2px] p-6 space-y-5">
            <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-[#E6E2D8]">
              <div>
                <h2 className="font-display text-xl font-medium text-[#17191C]">
                  Operator Access &amp; Passphrase
                </h2>
                <p className="text-xs text-[#4B5158] mt-1 leading-relaxed">
                  Session tokens live strictly in JS memory and clear automatically on page reload.
                </p>
              </div>
              {isAuthenticated ? (
                <button
                  type="button"
                  onClick={onSignOut}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-[#C5BFB0] bg-[#FAF9F6] text-xs font-semibold text-[#134E3A] hover:border-[#134E3A] transition-colors whitespace-nowrap"
                >
                  <LockOpen className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Lock Session</span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={onOpenAuth}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] bg-[#134E3A] hover:bg-[#0E3B2C] text-white text-xs font-semibold transition-colors whitespace-nowrap"
                >
                  <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{authStatus?.requiresSetup ? 'Run First-Time Setup' : 'Sign In as Operator'}</span>
                </button>
              )}
            </div>

            {envManaged ? (
              <div className="bg-[#FAF9F6] border border-[#D6D1C4] rounded-[2px] p-4 text-xs text-[#4B5158] leading-relaxed">
                Operator credentials are currently managed by the{' '}
                <code className="font-mono text-[#17191C]">AEGIS_ADMIN_PASSCODE</code> environment variable on the server. Update that variable to rotate the passphrase.
              </div>
            ) : !isAuthenticated ? (
              <div className="bg-[#FAF9F6] border border-[#D6D1C4] rounded-[2px] p-4 text-xs text-[#4B5158] leading-relaxed">
                {authStatus?.requiresSetup
                  ? 'No operator passphrase has been claimed yet. Complete first-time setup to unlock privileged controls and enable passphrase management.'
                  : 'Sign in as operator to rotate the passphrase or access full audit logs and envelope payloads.'}
              </div>
            ) : (
              <form onSubmit={handleRotatePassphrase} className="space-y-3.5">
                <div>
                  <label
                    htmlFor="settings-current-passphrase"
                    className="block text-xs font-semibold text-[#17191C] mb-1"
                  >
                    Current Passphrase
                  </label>
                  <input
                    id="settings-current-passphrase"
                    type="password"
                    value={currentPassphrase}
                    onChange={(e) => setCurrentPassphrase(e.target.value)}
                    placeholder="Enter current passphrase"
                    className="w-full bg-[#FAF9F6] border border-[#C5BFB0] rounded-[2px] px-3 py-2 text-sm text-[#17191C] focus:outline-none focus:border-[#134E3A]"
                  />
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="settings-new-passphrase"
                      className="block text-xs font-semibold text-[#17191C] mb-1"
                    >
                      New Passphrase
                    </label>
                    <input
                      id="settings-new-passphrase"
                      type="password"
                      value={newPassphrase}
                      onChange={(e) => setNewPassphrase(e.target.value)}
                      placeholder="At least 8 characters"
                      className="w-full bg-[#FAF9F6] border border-[#C5BFB0] rounded-[2px] px-3 py-2 text-sm text-[#17191C] focus:outline-none focus:border-[#134E3A]"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="settings-confirm-passphrase"
                      className="block text-xs font-semibold text-[#17191C] mb-1"
                    >
                      Confirm New Passphrase
                    </label>
                    <input
                      id="settings-confirm-passphrase"
                      type="password"
                      value={confirmPassphrase}
                      onChange={(e) => setConfirmPassphrase(e.target.value)}
                      placeholder="Repeat new passphrase"
                      className="w-full bg-[#FAF9F6] border border-[#C5BFB0] rounded-[2px] px-3 py-2 text-sm text-[#17191C] focus:outline-none focus:border-[#134E3A]"
                    />
                  </div>
                </div>

                {rotateError && (
                  <div
                    role="alert"
                    className="bg-[#FBECEB] border border-[#E5B7B4] rounded-[2px] px-3 py-2 text-xs text-[#7E1914]"
                  >
                    {rotateError}
                  </div>
                )}

                <button
                  type="submit"
                  disabled={rotating}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-[2px] text-xs font-semibold text-white bg-[#134E3A] hover:bg-[#0E3B2C] disabled:opacity-50 transition-colors"
                >
                  {rotating ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>Update Passphrase</span>
                </button>
              </form>
            )}
          </section>
        </div>

        {/* Right column */}
        <div className="lg:col-span-5 space-y-6">
          {/* System & Persistence Info */}
          <section className="bg-white border border-[#D6D1C4] border-t-2 border-t-[#1E3F66] rounded-[2px] p-6 space-y-4">
            <div className="flex items-center gap-2 pb-3 border-b border-[#E6E2D8]">
              <Database className="h-4 w-4 text-[#1E3F66]" aria-hidden="true" />
              <h2 className="font-display text-xl font-medium text-[#17191C]">
                System &amp; Persistence
              </h2>
            </div>

            <dl className="space-y-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[#595F66]">Access Scope</dt>
                <dd className="font-mono font-semibold text-[#17191C] capitalize">
                  {snapshot.accessScope ?? (isAuthenticated ? 'operator' : 'public')}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[#595F66]">Storage Backend</dt>
                <dd className="font-mono text-[#17191C]">
                  {snapshot.persistenceMode ?? 'Redacted (sign in to view)'}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[#595F66]">Live Gemini API</dt>
                <dd
                  className={`font-semibold ${
                    snapshot.geminiConfigured ? 'text-[#134E3A]' : 'text-[#9A5B06]'
                  }`}
                >
                  {snapshot.geminiConfigured ? 'Configured' : 'Not configured'}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[#595F66]">Dispatch Status</dt>
                <dd
                  className={`font-semibold ${
                    snapshot.networkStopped ? 'text-[#9E211B]' : 'text-[#134E3A]'
                  }`}
                >
                  {snapshot.networkStopped ? 'Stopped' : 'Active'}
                </dd>
              </div>
              <div className="pt-2 border-t border-[#E6E2D8] space-y-1.5">
                <dt className="text-[#595F66]">Audit Authority Fingerprint</dt>
                <dd className="flex items-center justify-between gap-2 bg-[#F5F3EE] border border-[#D6D1C4] rounded-[2px] px-3 py-2 font-mono text-[#1E3F66]">
                  <span className="truncate">{snapshot.auditAuthorityFingerprint ?? '—'}</span>
                  {snapshot.auditAuthorityFingerprint && (
                    <button
                      type="button"
                      onClick={handleCopyFingerprint}
                      aria-label="Copy audit authority fingerprint"
                      className="text-[#4B5158] hover:text-[#134E3A] shrink-0"
                    >
                      {copiedFingerprint ? (
                        <Check className="h-3.5 w-3.5 text-[#134E3A]" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                    </button>
                  )}
                </dd>
              </div>
            </dl>
          </section>

          {/* Network Governance Controls */}
          <section className="bg-white border border-[#D6D1C4] border-t-2 border-t-[#9E211B] rounded-[2px] p-6 space-y-3">
            <div className="pb-3 border-b border-[#E6E2D8]">
              <h2 className="font-display text-xl font-medium text-[#17191C]">
                Governance Controls
              </h2>
              <p className="text-xs text-[#4B5158] mt-1">
                Verify the ledger, halt autonomous dispatch, or restore the clean demo baseline.
              </p>
            </div>

            <button
              type="button"
              disabled={verifying}
              onClick={handleVerify}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-[2px] text-xs font-semibold text-[#17191C] bg-[#FAF9F6] border border-[#C5BFB0] hover:border-[#134E3A] hover:text-[#134E3A] disabled:opacity-50 transition-colors"
            >
              {verifying ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>Verify Audit Chain Integrity</span>
            </button>

            {snapshot.networkStopped ? (
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={onResumeNetwork}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-[2px] text-xs font-semibold text-white bg-[#134E3A] hover:bg-[#0E3B2C] disabled:opacity-50 transition-colors"
              >
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Resume Network</span>
              </button>
            ) : (
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={onEmergencyStop}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-[2px] text-xs font-semibold text-white bg-[#9E211B] hover:bg-[#7E1914] disabled:opacity-50 transition-colors"
              >
                <OctagonX className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Emergency Stop Network</span>
              </button>
            )}

            <button
              type="button"
              disabled={busyAction !== null}
              onClick={onResetDemo}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-[2px] text-xs font-semibold text-[#4B5158] bg-white border border-[#C5BFB0] hover:border-[#17191C] hover:text-[#17191C] disabled:opacity-50 transition-colors"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Reset Demo Baseline</span>
            </button>
          </section>
        </div>
      </div>
    </div>
  );
}
