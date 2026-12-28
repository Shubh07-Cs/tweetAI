import { Fragment, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  KeyRound,
  Search,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import type {
  AuditCategory,
  ChainIntegrityResult,
  NetworkSnapshot,
  SignedEnvelope,
} from '../../shared/types';
import { exportAuditLedger } from '../lib/api';
import { downloadJsonFile, formatShortHash, formatTime } from '../lib/format';

interface AuditLogViewProps {
  snapshot: NetworkSnapshot;
  lastIntegrityResult: ChainIntegrityResult | null;
  onVerifyChain: () => Promise<void>;
  onToggleTamper: () => Promise<void>;
  onInspectEnvelope: (env: SignedEnvelope) => void;
  onNotify: (tone: 'success' | 'warning' | 'error' | 'info', message: string) => void;
}

const CATEGORIES: Array<{ id: 'all' | AuditCategory; label: string }> = [
  { id: 'all', label: 'All Events' },
  { id: 'identity', label: 'Identity' },
  { id: 'verification', label: 'Verification' },
  { id: 'attack', label: 'Attacks' },
  { id: 'governance', label: 'Governance' },
  { id: 'review', label: 'Reviews' },
  { id: 'registration', label: 'Registration' },
];

export function AuditLogView({
  snapshot,
  lastIntegrityResult,
  onVerifyChain,
  onToggleTamper,
  onInspectEnvelope,
  onNotify,
}: AuditLogViewProps) {
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState<'all' | AuditCategory>('all');
  const [busy, setBusy] = useState<'verify' | 'tamper' | 'export' | null>(null);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return [...snapshot.auditLog]
      .reverse()
      .filter((entry) => (category === 'all' ? true : entry.category === category))
      .filter((entry) => {
        if (!q) return true;
        return (
          entry.summary.toLowerCase().includes(q) ||
          entry.actorName.toLowerCase().includes(q) ||
          entry.entryHash.toLowerCase().includes(q) ||
          entry.category.toLowerCase().includes(q)
        );
      });
  }, [snapshot.auditLog, query, category]);

  const handleVerify = async () => {
    setBusy('verify');
    try {
      await onVerifyChain();
    } finally {
      setBusy(null);
    }
  };

  const handleTamper = async () => {
    setBusy('tamper');
    try {
      await onToggleTamper();
    } finally {
      setBusy(null);
    }
  };

  const handleExport = async () => {
    setBusy('export');
    try {
      const ledger = await exportAuditLedger();
      downloadJsonFile(
        `tweetai-audit-ledger-${new Date().toISOString().slice(0, 10)}.json`,
        ledger,
      );
      onNotify('success', 'Exported SHA-256 audit ledger JSON.');
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Unable to export audit ledger.');
    } finally {
      setBusy(null);
    }
  };

  const toggleRow = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const findEnvelope = (id?: string) =>
    id ? snapshot.envelopes.find((e) => e.id === id) : undefined;

  const severityTone = (severity: string) => {
    if (severity === 'verified') return 'text-[#134E3A]';
    if (severity === 'warning') return 'text-[#9A5B06]';
    if (severity === 'critical') return 'text-[#9E211B]';
    return 'text-[#595F66]';
  };

  return (
    <div className="space-y-8">
      <header className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 pb-6 border-b border-[#D6D1C4]">
        <div>
          <h1 className="font-display text-3xl sm:text-4xl font-medium tracking-[-0.025em] text-[#17191C]">
            Tamper-Evident Audit Log
          </h1>
          <p className="text-[15px] text-[#4B5158] mt-2 max-w-[62ch] leading-relaxed">
            Every identity proof, task verdict, attack rejection, and human kill switch is chained with SHA-256 hashes. Select any row to expand full hashes and event metadata.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            disabled={busy !== null}
            onClick={handleExport}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[2px] text-xs font-semibold text-[#17191C] bg-white border border-[#C5BFB0] hover:border-[#17191C] transition-colors whitespace-nowrap disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{busy === 'export' ? 'Exporting…' : 'Export Ledger JSON'}</span>
          </button>

          <button
            type="button"
            disabled={busy !== null}
            onClick={handleTamper}
            className={`px-3.5 py-2 rounded-[2px] text-xs font-semibold border transition-colors whitespace-nowrap disabled:opacity-50 ${
              snapshot.chainTampered
                ? 'text-[#134E3A] bg-[#EEF5F2] border-[#B7D3C7] hover:bg-[#DFECE6]'
                : 'text-[#9A5B06] bg-white border-[#D9B166] hover:bg-[#FDF5E6]'
            }`}
          >
            {snapshot.chainTampered ? 'Restore Tampered Entry' : 'Test Tamper Detection'}
          </button>

          <button
            type="button"
            disabled={busy !== null}
            onClick={handleVerify}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-[2px] text-xs font-semibold text-white bg-[#134E3A] hover:bg-[#0E3B2C] disabled:opacity-50 transition-colors whitespace-nowrap"
          >
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Verify Chain Integrity</span>
          </button>
        </div>
      </header>

      {/* Integrity Verification Banner */}
      {lastIntegrityResult && (
        <div
          role="status"
          className={`rounded-[2px] border px-5 py-4 flex items-start gap-3 ${
            lastIntegrityResult.valid
              ? 'bg-[#EEF5F2] border-[#B7D3C7] text-[#134E3A]'
              : 'bg-[#FBECEB] border-[#E5B7B4] text-[#7E1914]'
          }`}
        >
          {lastIntegrityResult.valid ? (
            <CheckCircle2
              className="h-5 w-5 text-[#134E3A] shrink-0 mt-0.5"
              aria-hidden="true"
            />
          ) : (
            <ShieldX className="h-5 w-5 text-[#9E211B] shrink-0 mt-0.5" aria-hidden="true" />
          )}
          <div className="min-w-0 text-sm">
            <div className="font-semibold">
              {lastIntegrityResult.valid
                ? `SHA-256 Chain Intact (${lastIntegrityResult.checkedEntries} / ${lastIntegrityResult.totalEntries} verified)`
                : `Integrity Breach Detected at Entry #${lastIntegrityResult.brokenAtIndex}`}
            </div>
            <p className="text-xs text-[#2F353B] mt-0.5 leading-relaxed">
              {lastIntegrityResult.reason}
            </p>
          </div>
        </div>
      )}

      {/* Search & Underline Category Tabs */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-[#D6D1C4] pb-3">
        <div className="relative flex-1 max-w-md">
          <Search
            className="h-4 w-4 text-[#595F66] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="search"
            aria-label="Search audit log"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search actor, summary, or SHA-256 hash…"
            className="w-full bg-white border border-[#C5BFB0] rounded-[2px] pl-9 pr-3.5 py-2 text-sm text-[#17191C] placeholder:text-[#6B7178] focus:outline-none focus:border-[#134E3A]"
          />
        </div>

        <div className="flex items-center gap-4 overflow-x-auto pb-0.5">
          {CATEGORIES.map((cat) => (
            <button
              key={cat.id}
              type="button"
              onClick={() => setCategory(cat.id)}
              aria-pressed={category === cat.id}
              className={`text-xs pb-1 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                category === cat.id
                  ? 'border-[#17191C] text-[#17191C] font-semibold'
                  : 'border-transparent text-[#595F66] hover:text-[#17191C]'
              }`}
            >
              {cat.label}
            </button>
          ))}
        </div>
      </div>

      {/* Hash-Chained Ledger Table */}
      <div className="bg-white border border-[#D6D1C4] border-t-2 border-t-[#17191C] rounded-[2px] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#FAF9F6] text-[#595F66] border-b border-[#D6D1C4]">
              <tr>
                <th className="px-4 py-3 font-semibold whitespace-nowrap">#</th>
                <th className="px-4 py-3 font-semibold whitespace-nowrap">Time</th>
                <th className="px-4 py-3 font-semibold whitespace-nowrap">Actor · Category</th>
                <th className="px-4 py-3 font-semibold">Event Summary</th>
                <th className="px-4 py-3 font-semibold whitespace-nowrap">Prev → Entry SHA-256</th>
                <th className="px-4 py-3 font-semibold text-right whitespace-nowrap">Proof</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E6E2D8]">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-5 py-10 text-center text-[#595F66]">
                    No audit entries match your current filter.
                  </td>
                </tr>
              ) : (
                filtered.map((entry) => {
                  const env = findEnvelope(entry.envelopeId);
                  const isExpanded = Boolean(expandedIds[entry.id]);
                  const isBrokenRow =
                    lastIntegrityResult &&
                    !lastIntegrityResult.valid &&
                    lastIntegrityResult.brokenAtIndex === entry.index;

                  return (
                    <Fragment key={entry.id}>
                      <tr
                        onClick={() => toggleRow(entry.id)}
                        className={`cursor-pointer transition-colors ${
                          isBrokenRow
                            ? 'bg-[#FBECEB]'
                            : isExpanded
                              ? 'bg-[#FAF9F6]'
                              : 'hover:bg-[#FAF9F6]'
                        }`}
                      >
                        <td className="px-4 py-3.5 font-mono tabular-nums text-[#4B5158] whitespace-nowrap align-top">
                          <span className="inline-flex items-center gap-1">
                            {isExpanded ? (
                              <ChevronDown className="h-3.5 w-3.5 text-[#17191C]" aria-hidden="true" />
                            ) : (
                              <ChevronRight className="h-3.5 w-3.5 text-[#686E74]" aria-hidden="true" />
                            )}
                            <span>#{entry.index}</span>
                          </span>
                        </td>
                        <td className="px-4 py-3.5 font-mono tabular-nums text-[#595F66] whitespace-nowrap align-top">
                          {formatTime(entry.timestamp)}
                        </td>
                        <td className="px-4 py-3.5 whitespace-nowrap align-top">
                          <div className="font-semibold text-[#17191C]">{entry.actorName}</div>
                          <div className={`text-[11px] font-medium capitalize ${severityTone(entry.severity)}`}>
                            {entry.category} · {entry.severity}
                          </div>
                        </td>
                        <td className="px-4 py-3.5 text-[#2F353B] align-top max-w-md leading-relaxed">
                          <div className="flex items-start gap-2">
                            {isBrokenRow && (
                              <AlertTriangle
                                className="h-3.5 w-3.5 text-[#9E211B] shrink-0 mt-0.5"
                                aria-hidden="true"
                              />
                            )}
                            <span>{entry.summary}</span>
                          </div>
                        </td>
                        <td className="px-4 py-3.5 font-mono text-[11px] whitespace-nowrap align-top tabular-nums">
                          <div className="text-[#595F66]">
                            {formatShortHash(entry.prevHash, 6, 4)}
                          </div>
                          <div className="text-[#1E3F66] font-medium mt-0.5">
                            {formatShortHash(entry.entryHash, 8, 6)}
                          </div>
                        </td>
                        <td className="px-4 py-3.5 text-right whitespace-nowrap align-top">
                          {env ? (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onInspectEnvelope(env);
                              }}
                              className="inline-flex items-center gap-1 text-[#1E3F66] hover:text-[#17191C] font-semibold underline decoration-[#1E3F66]/35 underline-offset-4"
                            >
                              <KeyRound className="h-3 w-3" aria-hidden="true" />
                              <span>Inspect</span>
                            </button>
                          ) : (
                            <span className="text-[#9C978A]">—</span>
                          )}
                        </td>
                      </tr>

                      {isExpanded && (
                        <tr className="bg-[#F5F3EE]">
                          <td colSpan={6} className="px-6 py-4 space-y-3 text-xs">
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono">
                              <div>
                                <div className="text-[11px] font-sans font-semibold text-[#4B5158] mb-1">
                                  Previous Entry Hash (64 hex chars)
                                </div>
                                <div className="bg-white border border-[#D6D1C4] rounded-[2px] px-3 py-2 text-[#17191C] break-all">
                                  {entry.prevHash}
                                </div>
                              </div>
                              <div>
                                <div className="text-[11px] font-sans font-semibold text-[#4B5158] mb-1">
                                  Current Entry SHA-256 Hash (64 hex chars)
                                </div>
                                <div className="bg-white border border-[#D6D1C4] rounded-[2px] px-3 py-2 text-[#1E3F66] font-medium break-all">
                                  {entry.entryHash}
                                </div>
                              </div>
                            </div>

                            {entry.details && Object.keys(entry.details).length > 0 && (
                              <div>
                                <div className="text-[11px] font-semibold text-[#4B5158] mb-1">
                                  Structured Event Details
                                </div>
                                <pre className="bg-white border border-[#D6D1C4] rounded-[2px] px-3 py-2.5 font-mono text-[11px] text-[#17191C] whitespace-pre-wrap break-words overflow-x-auto">
                                  {JSON.stringify(entry.details, null, 2)}
                                </pre>
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
