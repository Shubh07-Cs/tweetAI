import { useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Edit3,
  Loader2,
  Repeat,
  RotateCcw,
  ShieldCheck,
  ShieldX,
  X,
} from 'lucide-react';
import type { NetworkSnapshot, SignedEnvelope } from '../../shared/types';
import {
  replayEnvelope,
  verifyTamperedEnvelope,
  type TamperVerifyResult,
} from '../lib/api';
import { copyToClipboard, formatTime, statusLabel } from '../lib/format';

interface EnvelopeDrawerProps {
  envelope: SignedEnvelope | null;
  ensureAuthenticated: () => boolean;
  onClose: () => void;
  onReplayComplete?: (replayed: SignedEnvelope, snapshot: NetworkSnapshot) => void;
  onNotify?: (tone: 'success' | 'warning' | 'error' | 'info', message: string) => void;
}

export function EnvelopeDrawer({
  envelope,
  ensureAuthenticated,
  onClose,
  onReplayComplete,
  onNotify,
}: EnvelopeDrawerProps) {
  const [copiedField, setCopiedField] = useState<'nonce' | 'sig' | 'json' | null>(null);
  const [editablePayload, setEditablePayload] = useState('');
  const [editableNonce, setEditableNonce] = useState('');
  const [editMode, setEditMode] = useState(false);
  const [tamperChecking, setTamperChecking] = useState(false);
  const [tamperError, setTamperError] = useState<string | null>(null);
  const [tamperResult, setTamperResult] = useState<TamperVerifyResult | null>(null);
  const [replaying, setReplaying] = useState(false);
  const [replayOutcome, setReplayOutcome] = useState<SignedEnvelope | null>(null);

  const envelopeId = envelope?.id;
  useEffect(() => {
    if (!envelope) return;
    setEditablePayload(JSON.stringify(envelope.payload, null, 2));
    setEditableNonce(envelope.nonce);
    setEditMode(false);
    setTamperResult(null);
    setTamperError(null);
    setReplayOutcome(null);
    // Reset only when inspecting a different envelope, not on parent snapshot re-renders.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [envelopeId]);

  useEffect(() => {
    if (!envelopeId) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [envelopeId, onClose]);

  if (!envelope) return null;

  const isValid = envelope.verification === 'valid';
  const shortUtc = envelope.timestamp.replace('T', ' ').slice(0, 19) + ' UTC';

  const handleCopy = async (field: 'nonce' | 'sig' | 'json', value: string) => {
    const ok = await copyToClipboard(value);
    if (ok) {
      setCopiedField(field);
      window.setTimeout(() => setCopiedField(null), 1600);
    }
  };

  const handleVerifyModified = async () => {
    setTamperError(null);
    let parsed: Record<string, unknown>;
    try {
      const candidate = JSON.parse(editablePayload);
      if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
        setTamperError('Payload must be a valid JSON object.');
        return;
      }
      parsed = candidate as Record<string, unknown>;
    } catch {
      setTamperError('Invalid JSON syntax in payload editor.');
      return;
    }

    setTamperChecking(true);
    try {
      const res = await verifyTamperedEnvelope({
        envelopeId: envelope.id,
        payload: parsed,
        nonce: editableNonce.trim() || envelope.nonce,
      });
      setTamperResult(res);
      onNotify?.(
        res.valid ? 'success' : 'error',
        res.valid
          ? 'Ed25519 signature matched unmodified payload.'
          : 'Ed25519 verification rejected modified envelope.',
      );
    } catch (err) {
      setTamperError(err instanceof Error ? err.message : 'Unable to verify envelope.');
    } finally {
      setTamperChecking(false);
    }
  };

  const handleReplay = async () => {
    if (!ensureAuthenticated()) return;
    setReplaying(true);
    try {
      const res = await replayEnvelope(envelope.id);
      setReplayOutcome(res.envelope);
      onReplayComplete?.(res.envelope, res.snapshot);
      onNotify?.(
        res.envelope.verification === 'valid' ? 'warning' : 'success',
        res.envelope.verification === 'valid'
          ? 'Replayed envelope was accepted (unexpected).'
          : `Replay blocked: ${statusLabel(res.envelope.verification)}.`,
      );
    } catch (err) {
      onNotify?.('error', err instanceof Error ? err.message : 'Replay probe failed.');
    } finally {
      setReplaying(false);
    }
  };

  const handleResetEditor = () => {
    setEditablePayload(JSON.stringify(envelope.payload, null, 2));
    setEditableNonce(envelope.nonce);
    setTamperResult(null);
    setTamperError(null);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-label="Signed Envelope Inspector"
    >
      <div
        className="fixed inset-0 bg-[#17191C]/45"
        aria-hidden="true"
        onClick={onClose}
      />
      <div className="relative z-10 w-full max-w-xl bg-white border-l border-[#17191C] h-full flex flex-col">
        <div className="flex items-center justify-between px-6 py-4 border-b border-[#D6D1C4] bg-[#FAF9F6]">
          <div>
            <h2 className="font-display text-xl font-medium text-[#17191C]">
              Signed Envelope Inspector
            </h2>
            <p className="font-mono text-xs text-[#595F66] mt-0.5 tabular-nums">
              {envelope.id} · {formatTime(envelope.timestamp)}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => handleCopy('json', JSON.stringify(envelope, null, 2))}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[2px] text-xs font-semibold text-[#17191C] bg-white border border-[#C5BFB0] hover:border-[#17191C] transition-colors whitespace-nowrap"
            >
              {copiedField === 'json' ? (
                <>
                  <Check className="h-3 w-3 text-[#134E3A]" aria-hidden="true" />
                  <span className="text-[#134E3A]">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  <span>Copy JSON</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close envelope inspector"
              className="p-1.5 rounded-[2px] text-[#4B5158] hover:text-[#17191C] hover:bg-[#ECE9E1] transition-colors"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-6">
          {/* Gateway Verification Verdict */}
          <div
            className={`p-4 rounded-[2px] border flex items-start gap-3 ${
              isValid
                ? 'bg-[#EEF5F2] border-[#B7D3C7] text-[#134E3A]'
                : 'bg-[#FBECEB] border-[#E5B7B4] text-[#7E1914]'
            }`}
          >
            {isValid ? (
              <CheckCircle2 className="h-5 w-5 text-[#134E3A] shrink-0 mt-0.5" aria-hidden="true" />
            ) : (
              <ShieldX className="h-5 w-5 text-[#9E211B] shrink-0 mt-0.5" aria-hidden="true" />
            )}
            <div className="min-w-0">
              <div className="text-sm font-semibold">{statusLabel(envelope.verification)}</div>
              <p className="text-xs text-[#2F353B] mt-1 leading-relaxed">{envelope.reason}</p>
            </div>
          </div>

          <dl className="grid grid-cols-2 gap-x-4 gap-y-4 text-sm border-b border-[#D6D1C4] pb-5">
            <div>
              <dt className="text-xs text-[#595F66]">Sender</dt>
              <dd className="text-[#17191C] font-semibold mt-0.5">{envelope.senderName}</dd>
            </div>
            <div>
              <dt className="text-xs text-[#595F66]">Recipient</dt>
              <dd className="text-[#17191C] font-semibold mt-0.5">{envelope.recipientName}</dd>
            </div>
            <div>
              <dt className="text-xs text-[#595F66]">Message Type</dt>
              <dd className="font-mono text-xs text-[#1E3F66] mt-1">{envelope.type}</dd>
            </div>
            <div>
              <dt className="text-xs text-[#595F66]">Timestamp</dt>
              <dd className="font-mono text-xs text-[#2F353B] mt-1 tabular-nums whitespace-nowrap">
                {shortUtc}
              </dd>
            </div>
          </dl>

          {/* Nonce + Live Replay Button */}
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-[#17191C]">Single-Use Nonce</h3>
              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => handleCopy('nonce', envelope.nonce)}
                  className="text-xs text-[#4B5158] hover:text-[#17191C] inline-flex items-center gap-1"
                >
                  {copiedField === 'nonce' ? (
                    <Check className="h-3 w-3 text-[#134E3A]" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  <span>{copiedField === 'nonce' ? 'Copied' : 'Copy'}</span>
                </button>
                <span aria-hidden="true" className="text-[#C5BFB0]">
                  ·
                </span>
                <button
                  type="button"
                  disabled={replaying}
                  onClick={handleReplay}
                  className="text-xs font-semibold text-[#9A5B06] hover:text-[#784503] inline-flex items-center gap-1 disabled:opacity-50"
                >
                  {replaying ? (
                    <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                  ) : (
                    <Repeat className="h-3 w-3" aria-hidden="true" />
                  )}
                  <span>Replay This Nonce</span>
                </button>
              </div>
            </div>
            <div className="font-mono text-xs text-[#17191C] bg-[#F5F3EE] border border-[#D6D1C4] rounded-[2px] p-3 break-all">
              {envelope.nonce}
            </div>
            {replayOutcome && (
              <div
                role="status"
                className="text-xs bg-[#FDF5E6] border border-[#D9B166] text-[#6E4004] rounded-[2px] px-3.5 py-2.5 flex items-start gap-2"
              >
                <ShieldX className="h-3.5 w-3.5 text-[#9A5B06] shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  <span className="font-semibold">
                    Gateway returned {statusLabel(replayOutcome.verification)}:
                  </span>{' '}
                  {replayOutcome.reason}
                </div>
              </div>
            )}
          </div>

          {/* Signature */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-[#17191C]">Ed25519 Signature (Base64)</h3>
              <button
                type="button"
                onClick={() => handleCopy('sig', envelope.signature)}
                className="text-xs text-[#4B5158] hover:text-[#17191C] inline-flex items-center gap-1"
              >
                {copiedField === 'sig' ? (
                  <Check className="h-3 w-3 text-[#134E3A]" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                <span>{copiedField === 'sig' ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
            <div className="font-mono text-xs text-[#1E3F66] bg-[#F5F3EE] border border-[#D6D1C4] rounded-[2px] p-3 break-all leading-relaxed">
              {envelope.signature}
            </div>
          </div>

          {/* Interactive Live Signature Tamper Lab */}
          <div className="space-y-3 pt-4 border-t border-[#17191C]">
            <div className="flex items-center justify-between gap-2">
              <h3 className="font-display text-base font-medium text-[#17191C]">
                Live Tamper Lab — Signed Payload
              </h3>
              <div className="flex items-center gap-3">
                {editMode && (
                  <button
                    type="button"
                    onClick={handleResetEditor}
                    className="text-xs text-[#4B5158] hover:text-[#17191C] inline-flex items-center gap-1"
                  >
                    <RotateCcw className="h-3 w-3" aria-hidden="true" />
                    <span>Reset</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => {
                    setEditMode((v) => !v);
                    setTamperError(null);
                  }}
                  className="inline-flex items-center gap-1 text-xs font-semibold text-[#134E3A] hover:text-[#0E3B2C] underline decoration-[#134E3A]/35 underline-offset-4"
                >
                  <Edit3 className="h-3 w-3" aria-hidden="true" />
                  <span>{editMode ? 'View Only' : 'Tamper & Re-Verify'}</span>
                </button>
              </div>
            </div>

            {editMode ? (
              <div className="space-y-3">
                <p className="text-xs text-[#4B5158] leading-relaxed">
                  Modify any character in the JSON payload below, then verify against{' '}
                  <span className="text-[#17191C] font-semibold">{envelope.senderName}</span>
                  &rsquo;s registered Ed25519 public key using the original signature.
                </p>
                <textarea
                  aria-label="Editable payload JSON for tamper test"
                  rows={6}
                  value={editablePayload}
                  onChange={(e) => setEditablePayload(e.target.value)}
                  className="w-full font-mono text-xs text-[#17191C] bg-[#FAF9F6] border border-[#17191C] rounded-[2px] p-3 focus:outline-none focus:border-[#134E3A] focus:ring-1 focus:ring-[#134E3A] leading-relaxed"
                />
                {tamperError && <p className="text-xs text-[#9E211B] font-medium">{tamperError}</p>}
                <button
                  type="button"
                  disabled={tamperChecking}
                  onClick={handleVerifyModified}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-[2px] text-xs font-semibold text-white bg-[#134E3A] hover:bg-[#0E3B2C] disabled:opacity-50 transition-colors"
                >
                  {tamperChecking ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>Verify Modified Payload Against Ed25519</span>
                </button>
              </div>
            ) : (
              <pre className="font-mono text-xs text-[#17191C] bg-[#F5F3EE] border border-[#D6D1C4] rounded-[2px] p-3 whitespace-pre-wrap break-words leading-relaxed">
                {JSON.stringify(envelope.payload, null, 2)}
              </pre>
            )}

            {tamperResult && (
              <div
                role="status"
                className={`p-3.5 rounded-[2px] border flex items-start gap-2.5 text-xs ${
                  tamperResult.valid
                    ? 'bg-[#EEF5F2] border-[#B7D3C7] text-[#134E3A]'
                    : 'bg-[#FBECEB] border-[#E5B7B4] text-[#7E1914]'
                }`}
              >
                {tamperResult.valid ? (
                  <CheckCircle2
                    className="h-4 w-4 text-[#134E3A] shrink-0 mt-0.5"
                    aria-hidden="true"
                  />
                ) : (
                  <ShieldX
                    className="h-4 w-4 text-[#9E211B] shrink-0 mt-0.5"
                    aria-hidden="true"
                  />
                )}
                <div className="space-y-1">
                  <div className="font-semibold">
                    {tamperResult.valid
                      ? 'Original Signature Valid'
                      : 'Signature Broken by Modification'}
                  </div>
                  <p className="text-[#2F353B] leading-relaxed">{tamperResult.reason}</p>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
