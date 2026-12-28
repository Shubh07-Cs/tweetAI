import { AlertTriangle, CheckCircle2, Info, X } from 'lucide-react';

export interface ToastNotice {
  id: number;
  tone: 'success' | 'warning' | 'error' | 'info';
  message: string;
}

interface ToastProps {
  notice: ToastNotice | null;
  onDismiss: () => void;
}

export function Toast({ notice, onDismiss }: ToastProps) {
  if (!notice) return null;

  const styles =
    notice.tone === 'success'
      ? 'bg-[#134E3A] border-[#0E3B2C] text-white'
      : notice.tone === 'error'
        ? 'bg-[#9E211B] border-[#7E1914] text-white'
        : notice.tone === 'warning'
          ? 'bg-[#FDF5E6] border-[#D9B166] text-[#5F3704]'
          : 'bg-[#17191C] border-[#17191C] text-[#F5F3EE]';

  const Icon =
    notice.tone === 'success'
      ? CheckCircle2
      : notice.tone === 'error' || notice.tone === 'warning'
        ? AlertTriangle
        : Info;

  return (
    <div
      role="status"
      aria-live="polite"
      className={`fixed bottom-5 left-5 z-50 max-w-md w-[calc(100%-2.5rem)] sm:w-auto flex items-start gap-2.5 px-4 py-3 rounded-[3px] border text-xs font-medium shadow-md ${styles}`}
    >
      <Icon className="h-4 w-4 shrink-0 mt-px" aria-hidden="true" />
      <span className="flex-1 leading-snug">{notice.message}</span>
      <button
        type="button"
        onClick={onDismiss}
        aria-label="Dismiss notification"
        className="text-current opacity-75 hover:opacity-100 transition-opacity shrink-0"
      >
        <X className="h-4 w-4" />
      </button>
    </div>
  );
}
