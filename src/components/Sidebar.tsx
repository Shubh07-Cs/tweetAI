import { X } from 'lucide-react';

export type NavSection = 'overview' | 'registry' | 'trust' | 'attacks' | 'audit' | 'guide' | 'settings';

export const NAV_ITEMS: Array<{
  id: NavSection;
  label: string;
}> = [
  { id: 'overview', label: 'Overview' },
  { id: 'registry', label: 'Registry' },
  { id: 'trust', label: 'Trust Graph' },
  { id: 'attacks', label: 'Attack Lab' },
  { id: 'audit', label: 'Audit Log' },
  { id: 'guide', label: 'Guide' },
  { id: 'settings', label: 'Settings' },
];

interface MobileNavDrawerProps {
  active: NavSection;
  onSelect: (section: NavSection) => void;
  agentCount: number;
  auditCount: number;
  attackCount: number;
  networkStopped: boolean;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  onResetDemo: () => void;
  busyAction: string | null;
}

export function Sidebar({
  active,
  onSelect,
  agentCount,
  auditCount,
  attackCount,
  networkStopped,
  mobileOpen,
  onCloseMobile,
  onResetDemo,
  busyAction,
}: MobileNavDrawerProps) {
  if (!mobileOpen) return null;

  const getCount = (id: NavSection): number | null => {
    if (id === 'registry') return agentCount;
    if (id === 'audit') return auditCount;
    if (id === 'attacks') return attackCount > 0 ? attackCount : null;
    return null;
  };

  return (
    <div className="fixed inset-0 z-50 lg:hidden flex" role="dialog" aria-modal="true" aria-label="Navigation menu">
      <div
        className="fixed inset-0 bg-[#17191C]/45"
        aria-hidden="true"
        onClick={onCloseMobile}
      />
      <aside className="relative z-10 w-72 max-w-[85vw] h-full bg-[#F5F3EE] border-r border-[#D6D1C4] flex flex-col">
        <div className="flex h-16 items-center justify-between px-5 border-b border-[#D6D1C4]">
          <span className="font-serif text-xl font-semibold tracking-tight text-[#17191C]">
            tweetAI
          </span>
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="p-2 -mr-2 text-[#4B5158] hover:text-[#17191C] transition-colors"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav aria-label="Mobile navigation" className="flex-1 overflow-y-auto px-5 py-6 divide-y divide-[#D6D1C4]">
          {NAV_ITEMS.map((item) => {
            const isActive = active === item.id;
            const count = getCount(item.id);
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelect(item.id);
                  onCloseMobile();
                }}
                aria-current={isActive ? 'page' : undefined}
                className={`w-full flex items-center justify-between py-3.5 text-left transition-colors ${
                  isActive
                    ? 'text-[#134E3A] font-semibold'
                    : 'text-[#4B5158] hover:text-[#17191C] font-medium'
                }`}
              >
                <span className="text-base">{item.label}</span>
                {count !== null && (
                  <span className="font-mono text-xs tabular-nums text-[#686E74]">
                    {count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="px-5 py-5 border-t border-[#D6D1C4] space-y-3 text-xs">
          <div className="flex items-center justify-between text-[#4B5158]">
            <span>Dispatch State</span>
            <span className={`font-semibold ${networkStopped ? 'text-[#9E211B]' : 'text-[#134E3A]'}`}>
              {networkStopped ? 'Stopped' : 'Active'}
            </span>
          </div>
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() => {
              onResetDemo();
              onCloseMobile();
            }}
            className="w-full py-2.5 text-xs font-medium text-[#17191C] border border-[#C5BFB0] bg-white hover:border-[#17191C] transition-colors disabled:opacity-50"
          >
            Reset Demo Baseline
          </button>
        </div>
      </aside>
    </div>
  );
}
