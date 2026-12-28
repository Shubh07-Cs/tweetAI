import { useEffect, useState, type FormEvent } from 'react';
import { KeyRound, Loader2, X } from 'lucide-react';
import { loginOperatorAccount, setupOperatorAccount, type AuthStatusResponse } from '../lib/api';

interface AuthModalProps {
  open: boolean;
  authStatus: AuthStatusResponse | null;
  onClose: () => void;
  onAuthenticated: (token: string, mode: 'setup' | 'login') => void;
}

export function AuthModal({ open, authStatus, onClose, onAuthenticated }: AuthModalProps) {
  const [passphrase, setPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isSetup = Boolean(authStatus?.requiresSetup);

  useEffect(() => {
    if (!open) {
      setPassphrase('');
      setConfirmPassphrase('');
      setError(null);
      return;
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    if (isSetup) {
      if (passphrase.trim().length < 8) {
        setError('Use at least 8 characters for the operator passphrase.');
        return;
      }
      if (passphrase !== confirmPassphrase) {
        setError('Passphrases do not match.');
        return;
      }
      setSubmitting(true);
      try {
        const session = await setupOperatorAccount(passphrase);
        onAuthenticated(session.token, 'setup');
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to complete setup.');
      } finally {
        setSubmitting(false);
      }
      return;
    }

    if (!passphrase.trim()) {
      setError('Enter your operator passphrase.');
      return;
    }
    setSubmitting(true);
    try {
      const session = await loginOperatorAccount(passphrase);
      onAuthenticated(session.token, 'login');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#17191C]/45 px-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="operator-auth-title"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md bg-[#FFFDF9] border border-[#D6D1C4] p-7 shadow-xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 border-b border-[#E5E0D5] pb-4">
          <div>
            <div className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-[0.08em] text-[#134E3A]">
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{isSetup ? 'First-Run Setup' : 'Operator Access'}</span>
            </div>
            <h2 id="operator-auth-title" className="mt-1 font-serif text-2xl font-semibold text-[#17191C]">
              {isSetup ? 'Claim Operator Passphrase' : 'Sign In as Operator'}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close operator dialog"
            className="p-1 text-[#686E74] hover:text-[#17191C] transition-colors"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="mt-4 text-[13px] leading-relaxed text-[#4B5158]">
          {isSetup
            ? 'No operator credential is configured yet. Create a passphrase to lock agent controls, attack simulations, research runs, and emergency stop actions. Only a salted scrypt hash is persisted on the server.'
            : authStatus?.envConfigured
              ? 'Passcode verification is managed by AEGIS_ADMIN_PASSCODE on the server. Session tokens remain in memory only.'
              : 'Unlock privileged controls for this session. Your session token stays in browser memory and clears on reload.'}
        </p>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label htmlFor="operator-passphrase" className="block text-xs font-semibold text-[#17191C] mb-1.5">
              {isSetup ? 'New operator passphrase' : 'Operator passphrase'}
            </label>
            <input
              id="operator-passphrase"
              type="password"
              autoFocus
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder={isSetup ? 'At least 8 characters' : 'Enter passphrase'}
              className="w-full px-3 py-2 text-sm bg-[#F5F3EE] border border-[#C5BFB0] text-[#17191C] focus:outline-none focus:border-[#134E3A]"
            />
          </div>

          {isSetup && (
            <div>
              <label htmlFor="operator-passphrase-confirm" className="block text-xs font-semibold text-[#17191C] mb-1.5">
                Confirm passphrase
              </label>
              <input
                id="operator-passphrase-confirm"
                type="password"
                value={confirmPassphrase}
                onChange={(e) => setConfirmPassphrase(e.target.value)}
                placeholder="Repeat passphrase"
                className="w-full px-3 py-2 text-sm bg-[#F5F3EE] border border-[#C5BFB0] text-[#17191C] focus:outline-none focus:border-[#134E3A]"
              />
            </div>
          )}

          {error && (
            <div className="bg-[#FBECEB] border border-[#E5B7B4] px-3 py-2 text-xs text-[#7E1914]">
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-2 text-xs font-medium text-[#4B5158] hover:text-[#17191C] transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-[3px] text-xs font-semibold text-white bg-[#134E3A] hover:bg-[#0E3B2C] disabled:opacity-50 transition-colors"
            >
              {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
              <span>{isSetup ? 'Claim & Unlock' : 'Unlock Controls'}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
