import { Lock, LockOpen, Menu } from 'lucide-react';
import { NAV_ITEMS, type NavSection } from './Sidebar';

interface TopBarProps {
  section: NavSection;
  onSelect: (section: NavSection) => void;
  networkStopped: boolean;
  busyAction: string | null;
  authenticated: boolean;
  requiresSetup: boolean;
  onOpenAuth: () => void;
  onSignOut: () => void;
  onOpenMobileNav: () => void;
  onEmergencyStop: () => void;
  onResumeNetwork: () => void;
}

export function TopBar({
  section,
  onSelect,
  networkStopped,
  busyAction,
  authenticated,
  requiresSetup,
  onOpenAuth,
  onSignOut,
  onOpenMobileNav,
  onEmergencyStop,
  onResumeNetwork,
}: TopBarProps) {
  return (
    <header className="sticky top-0 z-30 h-16 bg-[#F5F3EE]/95 backdrop-blur-sm border-b border-[#D6D1C4]">
      <div className="max-w-[1360px] mx-auto h-full px-4 sm:px-6 lg:px-10 flex items-center justify-between gap-4 sm:gap-8">
        {/* Zone 1: Single text element wordmark */}
        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={onOpenMobileNav}
            aria-label="Open navigation menu"
            className="lg:hidden p-1.5 -ml-1.5 text-[#17191C] hover:text-[#134E3A] transition-colors"
          >
            <Menu className="h-5 w-5" />
          </button>
          <button
            type="button"
            onClick={() => onSelect('overview')}
            className="font-serif text-[22px] font-semibold tracking-[-0.02em] text-[#17191C] whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#134E3A]"
          >
            tweetAI
          </button>
        </div>

        {/* Zone 2: Concise single-line text navigation links */}
        <nav aria-label="Primary navigation" className="hidden lg:flex items-center gap-5 xl:gap-6 h-full">
          {NAV_ITEMS.map((item) => {
            const isActive = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelect(item.id)}
                aria-current={isActive ? 'page' : undefined}
                className={`relative h-full inline-flex items-center text-[13px] tracking-[0.01em] whitespace-nowrap shrink-0 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#134E3A] ${
                  isActive
                    ? 'font-semibold text-[#17191C]'
                    : 'font-medium text-[#4B5158] hover:text-[#17191C]'
                }`}
              >
                <span>{item.label}</span>
                {isActive && (
                  <span
                    aria-hidden="true"
                    className="absolute bottom-0 left-0 right-0 h-[2px] bg-[#134E3A]"
                  />
                )}
              </button>
            );
          })}
        </nav>

        {/* Zone 3: Operator auth control + 1 primary action */}
        <div className="flex items-center gap-2.5 shrink-0">
          {authenticated ? (
            <button
              type="button"
              onClick={onSignOut}
              title="Lock operator controls"
              className="inline-flex items-center gap-1.5 px-2.5 py-2 rounded-[3px] border border-[#D6D1C4] bg-[#FFFDF9] text-xs font-medium text-[#134E3A] hover:border-[#134E3A] transition-colors whitespace-nowrap shrink-0"
            >
              <LockOpen className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">Lock</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={onOpenAuth}
              className="inline-flex items-center gap-1.5 px-2.5 py-2 rounded-[3px] border border-[#C5BFB0] bg-[#FFFDF9] text-xs font-medium text-[#17191C] hover:border-[#134E3A] hover:text-[#134E3A] transition-colors whitespace-nowrap shrink-0"
            >
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">{requiresSetup ? 'Setup' : 'Sign In'}</span>
            </button>
          )}

          {networkStopped ? (
            <button
              type="button"
              onClick={onResumeNetwork}
              disabled={busyAction !== null}
              className="px-3.5 sm:px-4 py-2 rounded-[3px] text-xs font-semibold text-white bg-[#134E3A] hover:bg-[#0E3B2C] disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#134E3A] focus-visible:ring-offset-2 focus-visible:ring-offset-[#F5F3EE]"
            >
              Resume Network
            </button>
          ) : (
            <button
              type="button"
              onClick={onEmergencyStop}
              disabled={busyAction === 'reset'}
              className="px-3.5 sm:px-4 py-2 rounded-[3px] text-xs font-semibold text-white bg-[#9E211B] hover:bg-[#7E1914] disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#9E211B] focus-visible:ring-offset-2 focus-visible:ring-offset-[#F5F3EE]"
            >
              <span className="hidden sm:inline">Emergency Stop</span>
              <span className="sm:hidden">Stop</span>
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
