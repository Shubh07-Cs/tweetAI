import { ArrowRight, BookOpen, KeyRound, Lock, OctagonX, RotateCcw, ShieldCheck } from 'lucide-react';
import type { NavSection } from './Sidebar';

interface GuideViewProps {
  onNavigate: (section: NavSection) => void;
}

const BIG_IDEAS = [
  {
    index: '01',
    title: 'Ed25519 Key / Fingerprint',
    body: 'Like a tamper-proof digital wax seal unique to each AI agent. The fingerprint (for example, aec0:9db0:fda5:a470) is simply a short, readable ID for that agent’s public seal.',
  },
  {
    index: '02',
    title: 'Signed Envelope',
    body: 'Whenever one agent hands information to another, the message is wrapped in an envelope containing the payload, a timestamp, a one-time ID (nonce), and a digital signature proving who sent it and that nothing was changed.',
  },
  {
    index: '03',
    title: 'Nonce (Single-Use ID)',
    body: 'A unique ticket number stamped on every message. If an attacker copies a real message and tries to send it a second time (a replay attack), the gateway sees the ticket number was already used and rejects it.',
  },
  {
    index: '04',
    title: 'SHA-256 Audit Chain',
    body: 'A diary where each entry contains a fingerprint (hash) of the previous entry. If someone changes even one letter in an old entry, the chain visibly breaks.',
  },
];

const ALWAYS_VISIBLE_CONTROLS = [
  {
    label: 'Navigation Links',
    detail: 'Switch between Overview, Registry, Trust Graph, Attack Lab, Audit Log, Guide, and Settings.',
    icon: BookOpen,
  },
  {
    label: 'Setup / Sign In / Lock',
    detail: 'Protects actions that change the network (running tasks, pausing/revoking agents, launching attacks, resetting). First time you click it, you create an operator passphrase; after that, it locks or unlocks controls for your current browser session.',
    icon: Lock,
  },
  {
    label: 'Emergency Stop / Resume Network',
    detail: 'The global kill switch. Emergency Stop immediately halts any running research brief and freezes new autonomous agent handoffs. Resume Network unfreezes it.',
    icon: OctagonX,
  },
  {
    label: 'Reset Demo Baseline',
    detail: 'Clears all attack leftovers, extra agents, and tasks, and restores the clean starting network of 4 built-in agents and 7 historical reviews. Your claimed operator passphrase stays intact.',
    icon: RotateCcw,
  },
];

const PAGE_GUIDES: Array<{
  section: NavSection;
  number: string;
  title: string;
  subtitle: string;
  summary: string;
  items: Array<{ label: string; text: string }>;
}> = [
  {
    section: 'overview',
    number: '1',
    title: 'Overview Page',
    subtitle: 'Command Desk',
    summary: 'Watch AI agents collaborate on a research question and inspect the signed messages between them.',
    items: [
      {
        label: 'Top Metrics',
        text: 'Active Verified, Mean Active Trust, Envelopes Rejected, and Quarantined / Revoked give a live summary of network health, reputation, blocked messages, and isolated agents.',
      },
      {
        label: 'Dispatch Research Brief',
        text: 'Type a claim or question (or click a suggested brief chip) and press Run Research Brief. Simulated Mode uses built-in sample data instantly with zero API cost. Live Gemini Mode uses live Google Search grounding when GEMINI_API_KEY is configured.',
      },
      {
        label: 'Interactive Verification Pipeline (Scout → Analyst → Verifier)',
        text: 'Scout gathers sources and URLs, Analyst maps concrete factual claims to source IDs, and Verifier audits each claim (verified, qualified, or unsupported) and signs the final verdict. Click any stage box to open the Signed Envelope Inspector.',
      },
      {
        label: 'Report Panel',
        text: 'After a run finishes, inspect the overall verdict, written summary, source cards, claim-by-claim audit notes, run history switcher, and export the signed report JSON.',
      },
    ],
  },
  {
    section: 'registry',
    number: '2',
    title: 'Registry Page',
    subtitle: 'Agent Directory & Kill Switches',
    summary: 'The ID-badge office for every AI agent in the network.',
    items: [
      {
        label: 'Origin Filters & Agent Cards',
        text: 'Filter between all agents, built-in core agents, external agents, and Sybil probes. Each card shows role, capabilities, status, trust score, key fingerprint (with copy button), and completed/failed audit counts.',
      },
      {
        label: 'Verify Identity (Challenge)',
        text: 'Sends a fresh random nonce challenge and verifies the signed reply. Built-in sandbox agents respond locally; external agents with a webhook URL are verified via signed outbound webhook; external agents without a webhook honestly refuse local signing.',
      },
      {
        label: 'Lifecycle Buttons',
        text: 'Pause / Resume temporarily freezes one agent without hurting reputation. Quarantine / Restore isolates a suspicious agent until reviewed. Revoke Key permanently blocks that key until the demo baseline is reset.',
      },
      {
        label: 'Register Agent',
        text: 'Onboard an external AI agent with its Ed25519 SPKI public key and optional webhook URL. Includes Generate demo key and blocks unsafe private/local/metadata webhook targets.',
      },
    ],
  },
  {
    section: 'trust',
    number: '3',
    title: 'Trust Graph Page',
    subtitle: 'Reputation & Anti-Fake-Review Engine',
    summary: 'Shows who trusts whom—and how the system stops fake review bots from manipulating rankings.',
    items: [
      {
        label: 'Weighting Toggle (Raw vs. Anti-Sybil Weighted)',
        text: 'Compare counting every rating equally (Raw—easy to game) against weighting ratings by reviewer age, task history, and behavioral burst/clique signals (Weighted—protects honest agents).',
      },
      {
        label: 'Directed Graph & Clickable Edges',
        text: 'Nodes are agents and arrows point from reviewer to subject. Click any arrow to inspect rating averages, raw vs. effective weight, and why any suspicious review was dampened.',
      },
      {
        label: 'Submit Signed Peer Review',
        text: 'Pick a reviewer, subject, 1–5 star rating, and comment, then click Sign & Submit Review to sign the review and immediately recalculate trust scores.',
      },
    ],
  },
  {
    section: 'attacks',
    number: '4',
    title: 'Attack Lab Page',
    subtitle: 'Live Security Stress Tests',
    summary: 'Actively try to break the network and watch the real defenses respond step by step.',
    items: [
      {
        label: 'Launch Impersonation Attack',
        text: 'Creates a forged key pretending to be Scout and replays a previously captured valid message. Both are blocked (invalid_signature and replayed_nonce).',
      },
      {
        label: 'Launch Sybil Review Flood',
        text: 'Spawns 5 brand-new accounts that bombard Scout with 1-star reviews while rating each other 5 stars. Scout’s raw rating crashes while weighted trust barely moves.',
      },
      {
        label: 'Launch Bad Work Attack',
        text: 'Registers a rogue agent with a valid key submitting fake facts and nonexistent citations (src-99). The citation validator catches it, slashes trust, quarantines the agent, and reroutes clean work to Backup Verifier (respecting Emergency Stop).',
      },
      {
        label: 'Run Full Attack Suite & Trace Links',
        text: 'Runs all three scenarios back to back and logs clickable step-by-step traces linking directly to blocked envelopes, Trust Graph, Registry, and Audit Log entries.',
      },
    ],
  },
  {
    section: 'audit',
    number: '5',
    title: 'Audit Log Page',
    subtitle: 'Tamper-Evident Diary',
    summary: 'A chronological record of every registration, handoff, verdict, review, attack, and operator action.',
    items: [
      {
        label: 'Search & Category Filters',
        text: 'Filter entries by identity, verification, attack, governance, review, or registration—or search by actor, summary, or SHA-256 hash.',
      },
      {
        label: 'Verify Chain Integrity',
        text: 'Re-checks every SHA-256 link from start to finish and verifies each entry’s Ed25519 signature against the gateway’s audit authority key.',
      },
      {
        label: 'Test Tamper Detection / Restore',
        text: 'Temporarily flips one byte in a copy of an entry so you can watch Verify Chain Integrity pinpoint the exact broken entry number without corrupting the stored log.',
      },
      {
        label: 'Export Ledger JSON',
        text: 'Downloads the real persisted audit ledger, integrity check, and signed checkpoints as a JSON file (always excluding simulated tamper text).',
      },
    ],
  },
];

export function GuideView({ onNavigate }: GuideViewProps) {
  return (
    <div className="space-y-10">
      <header className="pb-6 border-b border-[#D6D1C4]">
        <div className="text-xs font-semibold uppercase tracking-[0.08em] text-[#134E3A]">
          Plain-English Guide
        </div>
        <h1 className="mt-1 font-display text-3xl sm:text-4xl font-medium tracking-[-0.025em] text-[#17191C]">
          How tweetAI works, from top to bottom.
        </h1>
        <p className="text-[15px] text-[#4B5158] mt-2 max-w-[64ch] leading-relaxed">
          A straightforward walkthrough of every concept, page, button, and verification drawer in tweetAI—no cryptography background required.
        </p>
      </header>

      {/* The 4 Big Ideas */}
      <section aria-labelledby="guide-big-ideas" className="space-y-4">
        <div className="pb-2 border-b-2 border-[#17191C]">
          <h2 id="guide-big-ideas" className="font-display text-2xl font-medium text-[#17191C]">
            The 4 Big Ideas Behind the App
          </h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {BIG_IDEAS.map((idea) => (
            <article
              key={idea.index}
              className="bg-white border border-[#D6D1C4] border-t-2 border-t-[#134E3A] rounded-[2px] p-5 space-y-2"
            >
              <div className="font-mono text-[11px] text-[#134E3A] font-semibold">
                Idea {idea.index}
              </div>
              <h3 className="font-display text-lg font-medium text-[#17191C]">
                {idea.title}
              </h3>
              <p className="text-sm text-[#4B5158] leading-relaxed">{idea.body}</p>
            </article>
          ))}
        </div>
      </section>

      {/* Always-Visible Controls */}
      <section aria-labelledby="guide-controls" className="space-y-4">
        <div className="pb-2 border-b-2 border-[#17191C]">
          <h2 id="guide-controls" className="font-display text-2xl font-medium text-[#17191C]">
            Always-Visible Controls (Top Bar &amp; Footer)
          </h2>
        </div>

        <div className="bg-white border border-[#D6D1C4] rounded-[2px] divide-y divide-[#E6E2D8]">
          {ALWAYS_VISIBLE_CONTROLS.map((ctrl) => {
            const Icon = ctrl.icon;
            return (
              <div key={ctrl.label} className="p-5 flex items-start gap-3.5">
                <Icon className="h-4 w-4 text-[#134E3A] shrink-0 mt-1" aria-hidden="true" />
                <div>
                  <h3 className="text-sm font-semibold text-[#17191C]">{ctrl.label}</h3>
                  <p className="text-xs sm:text-sm text-[#4B5158] mt-1 leading-relaxed">
                    {ctrl.detail}
                  </p>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Page-by-Page Walkthrough */}
      <section aria-labelledby="guide-pages" className="space-y-6">
        <div className="pb-2 border-b-2 border-[#17191C]">
          <h2 id="guide-pages" className="font-display text-2xl font-medium text-[#17191C]">
            Page-by-Page Walkthrough
          </h2>
        </div>

        <div className="space-y-5">
          {PAGE_GUIDES.map((page) => (
            <article
              key={page.section}
              className="bg-white border border-[#D6D1C4] border-t-2 border-t-[#17191C] rounded-[2px] p-5 sm:p-6 space-y-4"
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-[#E6E2D8]">
                <div>
                  <div className="font-mono text-[11px] text-[#595F66]">
                    {page.number}. {page.subtitle}
                  </div>
                  <h3 className="font-display text-2xl font-medium text-[#17191C] mt-0.5">
                    {page.title}
                  </h3>
                  <p className="text-sm text-[#4B5158] mt-1">{page.summary}</p>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate(page.section)}
                  className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#134E3A] hover:text-[#0E3B2C] underline decoration-[#134E3A]/40 underline-offset-4 whitespace-nowrap self-start sm:self-center shrink-0"
                >
                  <span>Open {page.title.replace(' Page', '')}</span>
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>

              <dl className="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-4 text-sm">
                {page.items.map((item) => (
                  <div key={item.label} className="space-y-1">
                    <dt className="font-semibold text-[#17191C] text-[13px]">{item.label}</dt>
                    <dd className="text-xs text-[#4B5158] leading-relaxed">{item.text}</dd>
                  </div>
                ))}
              </dl>
            </article>
          ))}
        </div>
      </section>

      {/* Side Drawer: Signed Envelope Inspector */}
      <section aria-labelledby="guide-drawer" className="space-y-4">
        <div className="pb-2 border-b-2 border-[#17191C]">
          <h2 id="guide-drawer" className="font-display text-2xl font-medium text-[#17191C]">
            Side Drawer: Signed Envelope Inspector
          </h2>
        </div>

        <div className="bg-white border border-[#D6D1C4] border-t-2 border-t-[#1E3F66] rounded-[2px] p-5 sm:p-6 space-y-4">
          <p className="text-sm text-[#4B5158] leading-relaxed">
            Whenever you click a pipeline box, an attack envelope link, or an audit envelope button, this slide-over drawer opens showing the exact cryptographic message details.
          </p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="flex items-start gap-2.5 bg-[#FAF9F6] border border-[#E6E2D8] rounded-[2px] p-3.5">
              <ShieldCheck className="h-4 w-4 text-[#134E3A] shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <div className="font-semibold text-[#17191C]">Verification Badge &amp; Reason</div>
                <p className="text-[#4B5158] mt-1 leading-relaxed">
                  Explains clearly whether the gateway accepted or rejected the envelope and why.
                </p>
              </div>
            </div>
            <div className="flex items-start gap-2.5 bg-[#FAF9F6] border border-[#E6E2D8] rounded-[2px] p-3.5">
              <RotateCcw className="h-4 w-4 text-[#9A5B06] shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <div className="font-semibold text-[#17191C]">Replay This Nonce</div>
                <p className="text-[#4B5158] mt-1 leading-relaxed">
                  Resubmits that exact same envelope through the gateway so you can watch the single-use nonce guard block it live.
                </p>
              </div>
            </div>
            <div className="flex items-start gap-2.5 bg-[#FAF9F6] border border-[#E6E2D8] rounded-[2px] p-3.5">
              <KeyRound className="h-4 w-4 text-[#1E3F66] shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <div className="font-semibold text-[#17191C]">Ed25519 Signature</div>
                <p className="text-[#4B5158] mt-1 leading-relaxed">
                  The base64 digital signature tied mathematically to the sender’s registered public key.
                </p>
              </div>
            </div>
            <div className="flex items-start gap-2.5 bg-[#FAF9F6] border border-[#E6E2D8] rounded-[2px] p-3.5">
              <ShieldCheck className="h-4 w-4 text-[#9E211B] shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <div className="font-semibold text-[#17191C]">Live Tamper Lab</div>
                <p className="text-[#4B5158] mt-1 leading-relaxed">
                  Edit even one character of the JSON payload and click Verify Modified Payload Against Ed25519 to watch the signature fail instantly.
                </p>
              </div>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
