import { useMemo, useState, type FormEvent } from 'react';
import { Send, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import type { AgentCard, NetworkSnapshot, TrustEdge } from '../../shared/types';
import { submitManualPeerReview } from '../lib/api';
import { formatScore, statusLabel } from '../lib/format';

interface TrustGraphViewProps {
  snapshot: NetworkSnapshot;
  ensureAuthenticated: () => boolean;
  onNavigate: (section: 'attacks') => void;
  onSnapshotUpdate: (nextSnapshot: NetworkSnapshot) => void;
  onNotify: (tone: 'success' | 'warning' | 'error' | 'info', message: string) => void;
}

interface PositionedNode {
  agent: AgentCard;
  x: number;
  y: number;
}

type EdgeFilter = 'all' | 'trusted' | 'sybil';

export function TrustGraphView({
  snapshot,
  ensureAuthenticated,
  onNavigate,
  onSnapshotUpdate,
  onNotify,
}: TrustGraphViewProps) {
  const [mode, setMode] = useState<'weighted' | 'raw'>('weighted');
  const [edgeFilter, setEdgeFilter] = useState<EdgeFilter>('all');
  const [selectedId, setSelectedId] = useState<string>('scout');
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);

  // Manual signed peer review composer state
  const [reviewerId, setReviewerId] = useState<string>('analyst');
  const [subjectId, setSubjectId] = useState<string>('scout');
  const [rating, setRating] = useState<number>(5);
  const [comment, setComment] = useState<string>('');
  const [submittingReview, setSubmittingReview] = useState(false);

  const positioned = useMemo<PositionedNode[]>(() => {
    const core = snapshot.agents.filter((a) => a.origin === 'builtin');
    const others = snapshot.agents.filter((a) => a.origin !== 'builtin');

    const cx = 340;
    const cy = 220;
    const nodes: PositionedNode[] = [];

    // Place built-in honest core cleanly left of the external/Sybil column
    const coreCoords = [
      { x: 140, y: 115 },
      { x: 415, y: 115 },
      { x: 280, y: 265 },
      { x: 140, y: 315 },
    ];
    core.forEach((agent, i) => {
      const pos = coreCoords[i] ?? {
        x: cx + Math.cos((i / core.length) * Math.PI * 2) * 140,
        y: cy + Math.sin((i / core.length) * Math.PI * 2) * 110,
      };
      nodes.push({ agent, x: pos.x, y: pos.y });
    });

    // Place external / sybil probe agents in a clean staggered right-side grid with generous spacing
    others.forEach((agent, i) => {
      const col = i % 2;
      const row = Math.floor(i / 2);
      const totalRows = Math.ceil(others.length / 2);
      const startY = totalRows <= 1 ? 210 : 95;
      const rowGap = totalRows <= 1 ? 0 : Math.min(115, 260 / Math.max(1, totalRows - 1));
      const x = col === 0 ? 575 : 695;
      const y = startY + row * rowGap + (col === 1 ? 24 : 0);
      nodes.push({ agent, x, y });
    });

    return nodes;
  }, [snapshot.agents]);

  const nodeMap = useMemo(() => new Map(positioned.map((n) => [n.agent.id, n])), [positioned]);
  const selectedAgent = snapshot.agents.find((a) => a.id === selectedId) ?? snapshot.agents[0];

  const dampenedEdges = snapshot.trustEdges.filter((e) => e.dampened);

  const visibleEdges = useMemo(() => {
    return snapshot.trustEdges.filter((edge) => {
      if (edgeFilter === 'trusted') return !edge.dampened;
      if (edgeFilter === 'sybil') return edge.dampened;
      return true;
    });
  }, [snapshot.trustEdges, edgeFilter]);

  const selectedEdge: TrustEdge | undefined = selectedEdgeId
    ? snapshot.trustEdges.find((e) => e.id === selectedEdgeId)
    : undefined;

  const scout = snapshot.agents.find((a) => a.id === 'scout');

  const safeReviewerId = snapshot.agents.some((a) => a.id === reviewerId)
    ? reviewerId
    : (snapshot.agents[0]?.id ?? '');
  const safeSubjectId = snapshot.agents.some((a) => a.id === subjectId && a.id !== safeReviewerId)
    ? subjectId
    : (snapshot.agents.find((a) => a.id !== safeReviewerId)?.id ?? '');

  const handleSubmitReview = async (e: FormEvent) => {
    e.preventDefault();
    if (!safeReviewerId || !safeSubjectId || safeReviewerId === safeSubjectId) return;
    if (!ensureAuthenticated()) return;
    setSubmittingReview(true);
    try {
      const res = await submitManualPeerReview({
        reviewerId: safeReviewerId,
        subjectId: safeSubjectId,
        rating,
        comment: comment.trim() || `Manual ${rating}-star signed peer evaluation.`,
      });
      onSnapshotUpdate(res.snapshot);
      setComment('');
      const reviewerName =
        snapshot.agents.find((a) => a.id === safeReviewerId)?.name ?? safeReviewerId;
      const subjectName =
        snapshot.agents.find((a) => a.id === safeSubjectId)?.name ?? safeSubjectId;
      onNotify(
        'success',
        `Signed ${rating}-star review recorded: ${reviewerName} → ${subjectName}.`,
      );
      setSelectedId(safeSubjectId);
      setSelectedEdgeId(null);
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Unable to submit peer review.');
    } finally {
      setSubmittingReview(false);
    }
  };

  const getAgentName = (id: string) => snapshot.agents.find((a) => a.id === id)?.name ?? id;

  return (
    <div className="space-y-8">
      <header className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 pb-6 border-b border-[#D6D1C4]">
        <div>
          <h1 className="font-display text-3xl sm:text-4xl font-medium tracking-[-0.025em] text-[#17191C]">
            Anti-Sybil Trust Graph
          </h1>
          <p className="text-[15px] text-[#4B5158] mt-2 max-w-[62ch] leading-relaxed">
            Compare raw unweighted ratings against EigenTrust-style weighted reputation. Hover nodes to isolate paths, click edges to inspect weighting math, or record a live signed peer review below.
          </p>
        </div>

        <div
          role="group"
          aria-label="Trust graph weighting mode"
          className="inline-flex items-center p-0.5 bg-[#ECE9E1] border border-[#C5BFB0] rounded-[2px] self-start shrink-0"
        >
          <button
            type="button"
            onClick={() => setMode('raw')}
            aria-pressed={mode === 'raw'}
            className={`px-3 py-1.5 text-xs font-semibold rounded-[1px] transition-colors whitespace-nowrap ${
              mode === 'raw'
                ? 'bg-white text-[#9A5B06] shadow-[0_1px_1px_rgba(23,25,28,0.06)]'
                : 'text-[#4B5158] hover:text-[#17191C]'
            }`}
          >
            Raw Ratings
          </button>
          <button
            type="button"
            onClick={() => setMode('weighted')}
            aria-pressed={mode === 'weighted'}
            className={`px-3 py-1.5 text-xs font-semibold rounded-[1px] transition-colors whitespace-nowrap ${
              mode === 'weighted'
                ? 'bg-white text-[#1E3F66] shadow-[0_1px_1px_rgba(23,25,28,0.06)]'
                : 'text-[#4B5158] hover:text-[#17191C]'
            }`}
          >
            Anti-Sybil Weighted Trust
          </button>
        </div>
      </header>

      {/* Live Scout Resilience Callout when Sybil edges are present */}
      {dampenedEdges.length > 0 && scout && (
        <div className="bg-[#EEF5F2] border border-[#B7D3C7] rounded-[2px] px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-sm">
          <div className="flex items-center gap-2.5 text-[#17191C]">
            <ShieldCheck className="h-4 w-4 text-[#134E3A] shrink-0" aria-hidden="true" />
            <span>
              {dampenedEdges.length} coordinated or unproven review edges dampened. Scout holds{' '}
              <strong className="font-mono text-[#134E3A] tabular-nums">
                {scout.weightedAverageRating.toFixed(1)}/5
              </strong>{' '}
              weighted vs{' '}
              <strong className="font-mono text-[#9A5B06] tabular-nums">
                {scout.rawAverageRating.toFixed(1)}/5
              </strong>{' '}
              raw.
            </span>
          </div>
          <span className="text-xs text-[#4B5158] font-mono whitespace-nowrap">
            {mode === 'weighted' ? 'Weighted (Sybil dimmed)' : 'Raw (Unfiltered)'}
          </span>
        </div>
      )}

      {/* Main Split: Light Archival SVG Plotting Sheet + Node/Edge Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-8 space-y-6">
          <div className="bg-white border border-[#D6D1C4] border-t-2 border-t-[#17191C] rounded-[2px] overflow-hidden">
            <div className="px-5 py-3 border-b border-[#D6D1C4] bg-[#FAF9F6] flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex flex-wrap items-center gap-4">
                <span className="font-semibold text-[#17191C]">
                  Directed Network ({visibleEdges.length}/{snapshot.trustEdges.length} edges)
                </span>
                <div
                  role="group"
                  aria-label="Filter trust edges"
                  className="inline-flex items-center gap-3"
                >
                  {(
                    [
                      ['all', 'All'],
                      ['trusted', 'Trusted Only'],
                      ['sybil', 'Sybil Only'],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => {
                        setEdgeFilter(id);
                        setSelectedEdgeId(null);
                      }}
                      aria-pressed={edgeFilter === id}
                      className={`text-xs transition-colors whitespace-nowrap ${
                        edgeFilter === id
                          ? 'text-[#17191C] font-semibold underline decoration-[#17191C] underline-offset-4'
                          : 'text-[#595F66] hover:text-[#17191C]'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="flex items-center gap-4 text-[#4B5158]">
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-0.5 w-4 bg-[#1E3F66] inline-block" aria-hidden="true" />
                  Trusted
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span
                    className="h-0.5 w-4 bg-[#9A5B06] inline-block"
                    aria-hidden="true"
                  />
                  {mode === 'weighted' ? 'Dampened' : 'Unfiltered Sybil'}
                </span>
              </div>
            </div>

            <div className="bg-white overflow-x-auto">
              <svg
                viewBox="0 0 780 430"
                className="w-full min-w-[620px] h-[390px] select-none"
                role="img"
                aria-label="Directed trust graph of AI agents and peer review weights"
                data-testid="trust-graph-svg"
              >
                <defs>
                  <pattern
                    id="archival-dot-grid"
                    width="28"
                    height="28"
                    patternUnits="userSpaceOnUse"
                  >
                    <circle cx="1" cy="1" r="0.8" fill="#DDD8CA" />
                  </pattern>
                  <marker
                    id="arrow-trusted"
                    markerUnits="userSpaceOnUse"
                    markerWidth="10"
                    markerHeight="8"
                    refX="32"
                    refY="4"
                    orient="auto"
                  >
                    <polygon points="0 0, 10 4, 0 8" fill="#1E3F66" opacity="0.88" />
                  </marker>
                  <marker
                    id="arrow-sybil"
                    markerUnits="userSpaceOnUse"
                    markerWidth="9"
                    markerHeight="7"
                    refX="29"
                    refY="3.5"
                    orient="auto"
                  >
                    <polygon points="0 0, 9 3.5, 0 7" fill="#9A5B06" opacity="0.72" />
                  </marker>
                  <marker
                    id="arrow-focus"
                    markerUnits="userSpaceOnUse"
                    markerWidth="11"
                    markerHeight="9"
                    refX="33"
                    refY="4.5"
                    orient="auto"
                  >
                    <polygon points="0 0, 11 4.5, 0 9" fill="#17191C" />
                  </marker>
                </defs>

                {/* Subtle graph plotting sheet dots */}
                <rect width="780" height="430" fill="url(#archival-dot-grid)" />

                {/* Edges */}
                {visibleEdges.map((edge) => {
                  const from = nodeMap.get(edge.fromId);
                  const to = nodeMap.get(edge.toId);
                  if (!from || !to) return null;

                  const isDampened = edge.dampened;
                  const isSelectedEdge = edge.id === selectedEdgeId;
                  const isConnectedToHover =
                    hoveredNodeId !== null &&
                    (edge.fromId === hoveredNodeId || edge.toId === hoveredNodeId);
                  const isDimmedByHover =
                    (hoveredNodeId !== null && !isConnectedToHover) ||
                    (selectedEdgeId !== null && !isSelectedEdge);

                  const baseWidth = mode === 'raw' ? 1.8 : Math.max(1.1, edge.effectiveWeight * 2.5);
                  const strokeWidth = isSelectedEdge
                    ? baseWidth + 1.5
                    : isConnectedToHover
                      ? baseWidth + 0.8
                      : baseWidth;

                  const baseOpacity =
                    mode === 'raw'
                      ? isDampened
                        ? 0.82
                        : 0.72
                      : isDampened
                        ? 0.3
                        : Math.max(0.45, edge.effectiveWeight * 0.9);
                  const opacity = isSelectedEdge
                    ? 1
                    : isConnectedToHover
                      ? Math.max(0.92, baseOpacity)
                      : isDimmedByHover
                        ? 0.12
                        : baseOpacity;

                  const strokeColor = isSelectedEdge
                    ? '#17191C'
                    : isDampened
                      ? '#9A5B06'
                      : '#1E3F66';

                  return (
                    <g
                      key={edge.id}
                      className="cursor-pointer"
                      onClick={() => setSelectedEdgeId(edge.id === selectedEdgeId ? null : edge.id)}
                    >
                      {/* Wide invisible hit target for easy clicking */}
                      <line
                        x1={from.x}
                        y1={from.y}
                        x2={to.x}
                        y2={to.y}
                        stroke="transparent"
                        strokeWidth={14}
                      />
                      <line
                        x1={from.x}
                        y1={from.y}
                        x2={to.x}
                        y2={to.y}
                        stroke={strokeColor}
                        strokeWidth={strokeWidth}
                        strokeOpacity={opacity}
                        strokeDasharray={isDampened && mode === 'weighted' ? '4 4' : undefined}
                        markerEnd={
                          isSelectedEdge
                            ? 'url(#arrow-focus)'
                            : isDampened
                              ? 'url(#arrow-sybil)'
                              : 'url(#arrow-trusted)'
                        }
                        className="transition-opacity duration-150"
                      />
                    </g>
                  );
                })}

                {/* Nodes */}
                {positioned.map(({ agent, x, y }) => {
                  const isSelected = agent.id === selectedAgent?.id && !selectedEdgeId;
                  const isHovered = agent.id === hoveredNodeId;
                  const isConnectedToFocus =
                    hoveredNodeId === null ||
                    agent.id === hoveredNodeId ||
                    visibleEdges.some(
                      (e) =>
                        (e.fromId === hoveredNodeId && e.toId === agent.id) ||
                        (e.toId === hoveredNodeId && e.fromId === agent.id),
                    );
                  const isSelectedEdgeEndpoint =
                    selectedEdge !== undefined &&
                    (selectedEdge.fromId === agent.id || selectedEdge.toId === agent.id);
                  const isDimmed =
                    (mode === 'weighted' &&
                      agent.sybilFlag &&
                      !isHovered &&
                      !isSelectedEdgeEndpoint) ||
                    (!isConnectedToFocus && hoveredNodeId !== null) ||
                    (selectedEdge !== undefined && !isSelectedEdgeEndpoint);

                  const isHarmful = agent.status === 'revoked' || agent.status === 'quarantined';
                  const fillColor = isHarmful
                    ? '#FBECEB'
                    : agent.sybilFlag
                      ? '#FDF5E6'
                      : isSelected
                        ? '#17191C'
                        : '#FFFFFF';
                  const strokeColor =
                    isSelected || isHovered || isSelectedEdgeEndpoint
                      ? '#134E3A'
                      : isHarmful
                        ? '#9E211B'
                        : agent.sybilFlag
                          ? '#9A5B06'
                          : '#1E3F66';
                  const valueTextColor = isSelected
                    ? '#FFFFFF'
                    : isHarmful
                      ? '#9E211B'
                      : agent.sybilFlag
                        ? '#9A5B06'
                        : '#17191C';

                  const displayScore =
                    mode === 'raw'
                      ? agent.rawAverageRating > 0
                        ? `${agent.rawAverageRating.toFixed(1)}★`
                        : '—'
                      : formatScore(agent.trustScore);

                  return (
                    <g
                      key={agent.id}
                      transform={`translate(${x}, ${y})`}
                      opacity={isDimmed ? 0.35 : 1}
                      className="cursor-pointer transition-opacity duration-150"
                      onClick={() => {
                        setSelectedId(agent.id);
                        setSelectedEdgeId(null);
                      }}
                      onMouseEnter={() => setHoveredNodeId(agent.id)}
                      onMouseLeave={() => setHoveredNodeId(null)}
                    >
                      <circle
                        r={agent.origin === 'sybil_probe' ? 20 : 25}
                        fill={fillColor}
                        stroke={strokeColor}
                        strokeWidth={isSelected || isHovered || isSelectedEdgeEndpoint ? 2.6 : 1.6}
                      />
                      <text
                        y={4}
                        textAnchor="middle"
                        fill={valueTextColor}
                        fontSize={agent.origin === 'sybil_probe' ? 10 : 11}
                        fontFamily="IBM Plex Mono, monospace"
                        fontWeight={600}
                      >
                        {displayScore}
                      </text>
                      {/* Paper halo behind label for legibility over lines */}
                      <text
                        y={agent.origin === 'sybil_probe' ? 35 : 41}
                        textAnchor="middle"
                        fill="#17191C"
                        stroke="#FFFFFF"
                        strokeWidth="4"
                        strokeLinejoin="round"
                        fontSize={11}
                        fontFamily="Manrope, sans-serif"
                        fontWeight={isSelected || isHovered ? 700 : 600}
                      >
                        {agent.name}
                      </text>
                      <text
                        y={agent.origin === 'sybil_probe' ? 35 : 41}
                        textAnchor="middle"
                        fill={isSelected || isHovered ? '#134E3A' : '#17191C'}
                        fontSize={11}
                        fontFamily="Manrope, sans-serif"
                        fontWeight={isSelected || isHovered ? 700 : 600}
                      >
                        {agent.name}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
            {edgeFilter === 'sybil' && visibleEdges.length === 0 && (
              <div className="px-5 py-3 border-t border-[#D6D1C4] bg-[#FAF9F6] text-xs text-[#4B5158]">
                No Sybil edges detected yet. Trigger a fake review flood in the Attack Lab or submit a review from a brand-new unproven agent.
              </div>
            )}
          </div>

          {/* Horizontal Live Signed Peer Review Composer neatly aligned under the graph */}
          <form
            onSubmit={handleSubmitReview}
            className="bg-white border border-[#D6D1C4] rounded-[2px] p-5 space-y-4"
          >
            <div className="flex flex-col sm:flex-row sm:items-baseline justify-between gap-2 pb-3 border-b border-[#D6D1C4]">
              <h2 className="font-display text-lg font-medium text-[#17191C]">
                Submit Signed Peer Review
              </h2>
              <p className="text-xs text-[#595F66]">
                Recomputes EigenTrust weights immediately upon submission.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 items-end">
              <div>
                <label
                  htmlFor="review-from"
                  className="block text-xs font-semibold text-[#17191C] mb-1"
                >
                  Reviewer
                </label>
                <select
                  id="review-from"
                  value={safeReviewerId}
                  onChange={(e) => setReviewerId(e.target.value)}
                  className="w-full bg-[#FAF9F6] border border-[#C5BFB0] rounded-[2px] px-2.5 py-2 text-xs text-[#17191C] focus:outline-none focus:border-[#134E3A]"
                >
                  {snapshot.agents.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} ({formatScore(a.trustScore)})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label
                  htmlFor="review-to"
                  className="block text-xs font-semibold text-[#17191C] mb-1"
                >
                  Subject
                </label>
                <select
                  id="review-to"
                  value={safeSubjectId}
                  onChange={(e) => setSubjectId(e.target.value)}
                  className="w-full bg-[#FAF9F6] border border-[#C5BFB0] rounded-[2px] px-2.5 py-2 text-xs text-[#17191C] focus:outline-none focus:border-[#134E3A]"
                >
                  {snapshot.agents
                    .filter((a) => a.id !== safeReviewerId)
                    .map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name}
                      </option>
                    ))}
                </select>
              </div>
              <div className="sm:col-span-2">
                <div className="flex items-center justify-between mb-1">
                  <span className="text-xs font-semibold text-[#17191C]">Star Rating</span>
                  <span className="text-xs font-mono text-[#134E3A] font-semibold tabular-nums">
                    {rating} / 5
                  </span>
                </div>
                <div
                  role="group"
                  aria-label="Select star rating"
                  className="grid grid-cols-5 gap-1.5"
                >
                  {[1, 2, 3, 4, 5].map((value) => (
                    <button
                      key={value}
                      type="button"
                      onClick={() => setRating(value)}
                      aria-pressed={rating === value}
                      className={`py-1.5 rounded-[2px] text-xs font-mono font-semibold border transition-colors ${
                        rating === value
                          ? 'bg-[#17191C] border-[#17191C] text-white'
                          : 'bg-[#FAF9F6] border-[#C5BFB0] text-[#4B5158] hover:text-[#17191C]'
                      }`}
                    >
                      {value}★
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row gap-3 items-stretch sm:items-end">
              <div className="flex-1">
                <label
                  htmlFor="review-comment"
                  className="block text-xs font-semibold text-[#17191C] mb-1"
                >
                  Evaluation Note (optional)
                </label>
                <input
                  id="review-comment"
                  type="text"
                  value={comment}
                  onChange={(e) => setComment(e.target.value)}
                  placeholder="e.g. Accurate primary source links."
                  className="w-full bg-[#FAF9F6] border border-[#C5BFB0] rounded-[2px] px-3 py-2 text-xs text-[#17191C] placeholder:text-[#6B7178] focus:outline-none focus:border-[#134E3A]"
                />
              </div>
              <button
                type="submit"
                disabled={
                  submittingReview ||
                  !safeReviewerId ||
                  !safeSubjectId ||
                  safeReviewerId === safeSubjectId
                }
                className="inline-flex items-center justify-center gap-1.5 py-2 px-5 rounded-[2px] text-xs font-semibold text-white bg-[#134E3A] hover:bg-[#0E3B2C] disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
              >
                <Send className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{submittingReview ? 'Signing & Scoring…' : 'Sign & Submit Review'}</span>
              </button>
            </div>
          </form>
        </div>

        {/* Selected Edge or Node Inspector */}
        <aside className="xl:col-span-4 space-y-5">
          {selectedEdge ? (
            <div className="bg-white border border-[#D6D1C4] border-t-2 border-t-[#1E3F66] rounded-[2px] p-5 space-y-4">
              <div className="flex items-start justify-between gap-2 pb-3 border-b border-[#D6D1C4]">
                <div>
                  <div className="text-[11px] font-semibold text-[#1E3F66]">
                    Selected Review Edge
                  </div>
                  <h2 className="font-display text-xl font-medium text-[#17191C] mt-0.5">
                    {getAgentName(selectedEdge.fromId)} → {getAgentName(selectedEdge.toId)}
                  </h2>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedEdgeId(null)}
                  aria-label="Clear selected edge"
                  className="p-1 text-[#4B5158] hover:text-[#17191C] rounded-[2px]"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <dl className="space-y-3 text-xs">
                <div className="flex items-center justify-between">
                  <dt className="text-[#4B5158]">Average star rating</dt>
                  <dd className="font-mono text-[#17191C] font-medium tabular-nums">
                    {selectedEdge.avgRating.toFixed(1)} / 5.0
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-[#4B5158]">Raw unweighted weight</dt>
                  <dd className="font-mono text-[#595F66] tabular-nums">
                    {selectedEdge.rawWeight.toFixed(2)}
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-[#4B5158]">Anti-Sybil effective weight</dt>
                  <dd
                    className={`font-mono font-semibold tabular-nums ${
                      selectedEdge.dampened ? 'text-[#9A5B06]' : 'text-[#134E3A]'
                    }`}
                  >
                    {selectedEdge.effectiveWeight.toFixed(2)}
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-[#4B5158]">Influence retained</dt>
                  <dd className="font-mono text-[#17191C] font-medium tabular-nums">
                    {selectedEdge.rawWeight > 0
                      ? `${Math.round((selectedEdge.effectiveWeight / selectedEdge.rawWeight) * 100)}%`
                      : '0%'}
                  </dd>
                </div>
              </dl>

              <div
                className={`rounded-[2px] px-3.5 py-2.5 text-xs border leading-relaxed ${
                  selectedEdge.dampened
                    ? 'bg-[#FDF5E6] border-[#D9B166] text-[#6E4004]'
                    : 'bg-[#EEF5F2] border-[#B7D3C7] text-[#134E3A]'
                }`}
              >
                {selectedEdge.reason ??
                  'Trusted peer with verified task history and independent signing behavior.'}
              </div>

              <div className="flex items-center gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setSelectedId(selectedEdge.fromId);
                    setSelectedEdgeId(null);
                  }}
                  className="flex-1 py-2 px-2.5 rounded-[2px] bg-[#FAF9F6] border border-[#C5BFB0] text-[#17191C] font-medium hover:border-[#17191C] transition-colors"
                >
                  Inspect {getAgentName(selectedEdge.fromId)}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedId(selectedEdge.toId);
                    setSelectedEdgeId(null);
                  }}
                  className="flex-1 py-2 px-2.5 rounded-[2px] bg-[#FAF9F6] border border-[#C5BFB0] text-[#17191C] font-medium hover:border-[#17191C] transition-colors"
                >
                  Inspect {getAgentName(selectedEdge.toId)}
                </button>
              </div>
            </div>
          ) : selectedAgent ? (
            <div className="bg-white border border-[#D6D1C4] border-t-2 border-t-[#17191C] rounded-[2px] p-5 space-y-4">
              <div className="flex items-start justify-between gap-2 pb-3 border-b border-[#D6D1C4]">
                <div>
                  <h2 className="font-display text-2xl font-medium text-[#17191C]">
                    {selectedAgent.name}
                  </h2>
                  <p className="text-xs text-[#595F66] mt-0.5">
                    {selectedAgent.roleLabel} · {statusLabel(selectedAgent.status)}
                  </p>
                </div>
                <div className="text-right tabular-nums">
                  <div className="font-display lining-nums text-3xl font-medium text-[#134E3A] leading-none">
                    {formatScore(selectedAgent.trustScore)}
                  </div>
                  <div className="text-[11px] text-[#595F66] mt-1">trust score</div>
                </div>
              </div>

              {selectedAgent.sybilFlag && (
                <div className="bg-[#FDF5E6] border border-[#D9B166] rounded-[2px] px-3.5 py-2.5 text-xs text-[#6E4004] flex items-start gap-2">
                  <ShieldAlert
                    className="h-4 w-4 text-[#9A5B06] shrink-0 mt-0.5"
                    aria-hidden="true"
                  />
                  <span>{selectedAgent.sybilReason}</span>
                </div>
              )}

              <dl className="space-y-3 text-xs">
                <div className="flex items-center justify-between">
                  <dt className="text-[#4B5158]">Maturity base score</dt>
                  <dd className="font-mono text-[#17191C] tabular-nums">
                    +{selectedAgent.trustBreakdown.baseScore.toFixed(1)}
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-[#4B5158]">Weighted endorsement bonus</dt>
                  <dd className="font-mono text-[#134E3A] font-medium tabular-nums">
                    +{selectedAgent.trustBreakdown.weightedEndorsementBonus.toFixed(1)}
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-[#4B5158]">
                    Verified task proofs ({selectedAgent.completedTasks})
                  </dt>
                  <dd className="font-mono text-[#134E3A] font-medium tabular-nums">
                    +{selectedAgent.trustBreakdown.taskProofBonus.toFixed(1)}
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-[#4B5158]">
                    Failed audit slashing ({selectedAgent.failedAudits})
                  </dt>
                  <dd className="font-mono text-[#9E211B] font-medium tabular-nums">
                    -{selectedAgent.trustBreakdown.auditPenalty.toFixed(1)}
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-[#4B5158]">Sybil burst penalty</dt>
                  <dd className="font-mono text-[#9A5B06] font-medium tabular-nums">
                    -{selectedAgent.trustBreakdown.sybilDampening.toFixed(1)}
                  </dd>
                </div>
                <div className="flex items-center justify-between pt-3 border-t border-[#D6D1C4]">
                  <dt className="text-[#17191C] font-semibold">Raw vs Weighted rating</dt>
                  <dd className="font-mono text-[#17191C] font-medium tabular-nums">
                    {selectedAgent.rawAverageRating > 0
                      ? selectedAgent.rawAverageRating.toFixed(1)
                      : '—'}{' '}
                    /{' '}
                    {selectedAgent.weightedAverageRating > 0
                      ? selectedAgent.weightedAverageRating.toFixed(1)
                      : '—'}
                  </dd>
                </div>
              </dl>

              <button
                type="button"
                onClick={() => onNavigate('attacks')}
                className="w-full py-2.5 px-3 rounded-[2px] text-xs font-semibold text-[#17191C] bg-[#FAF9F6] border border-[#C5BFB0] hover:border-[#17191C] transition-colors"
              >
                Simulate Fake Review Attack →
              </button>
            </div>
          ) : null}
        </aside>
      </div>

      {/* Hairline-Ruled Edge Weighting Ledger Table */}
      <section className="border-t-2 border-[#17191C] pt-4 space-y-3">
        <div className="flex items-baseline justify-between gap-2">
          <h2 className="font-display text-xl font-medium text-[#17191C]">
            Peer Review Edge Weighting
          </h2>
          <span className="text-xs text-[#595F66]">Select any row to highlight on graph</span>
        </div>
        <div className="bg-white border border-[#D6D1C4] rounded-[2px] overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#FAF9F6] text-[#595F66] border-b border-[#D6D1C4]">
              <tr>
                <th className="px-5 py-3 font-semibold">Reviewer</th>
                <th className="px-4 py-3 font-semibold">Subject</th>
                <th className="px-4 py-3 font-semibold text-right">Avg Rating</th>
                <th className="px-4 py-3 font-semibold text-right">Raw Weight</th>
                <th className="px-4 py-3 font-semibold text-right">Effective Weight</th>
                <th className="px-5 py-3 font-semibold">Anti-Sybil Assessment</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E6E2D8]">
              {visibleEdges.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center text-[#595F66]">
                    No edges match the selected filter.
                  </td>
                </tr>
              ) : (
                visibleEdges.map((edge) => {
                  const isSelected = edge.id === selectedEdgeId;
                  return (
                    <tr
                      key={edge.id}
                      onClick={() => setSelectedEdgeId(isSelected ? null : edge.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-[#EEF3F7]' : 'hover:bg-[#FAF9F6]'
                      }`}
                    >
                      <td className="px-5 py-3 font-semibold text-[#17191C] whitespace-nowrap">
                        {getAgentName(edge.fromId)}
                      </td>
                      <td className="px-4 py-3 text-[#2F353B] whitespace-nowrap">
                        {getAgentName(edge.toId)}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-[#17191C]">
                        {edge.avgRating.toFixed(1)} / 5
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-[#595F66]">
                        {edge.rawWeight.toFixed(2)}
                      </td>
                      <td
                        className={`px-4 py-3 text-right font-mono tabular-nums font-semibold ${
                          edge.dampened ? 'text-[#9A5B06]' : 'text-[#134E3A]'
                        }`}
                      >
                        {edge.effectiveWeight.toFixed(2)}
                      </td>
                      <td className="px-5 py-3 text-[#4B5158]">
                        {edge.reason ?? 'Trusted peer with verified history'}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
