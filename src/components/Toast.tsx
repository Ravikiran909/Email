import React from 'react';
import { CheckCircle2, X } from 'lucide-react';

export interface ToastNotification {
  id: string;
  title: string;
  description: string;
}

interface ToastProps {
  toast: ToastNotification | null;
  onDismiss: () => void;
}

export const Toast: React.FC<ToastProps> = ({ toast, onDismiss }) => {
  if (!toast) return null;

  return (
    <div
      role="status"
      aria-live="polite"
      className="fixed bottom-5 right-5 z-50 max-w-sm w-[calc(100vw-2.5rem)] sm:w-auto bg-slate-900 text-white border border-slate-800 rounded-xl shadow-xl p-4 flex items-start gap-3 transition-all duration-200"
    >
      <div className="w-8 h-8 rounded-lg bg-emerald-500/20 text-emerald-400 flex items-center justify-center shrink-0">
        <CheckCircle2 className="w-4 h-4" />
      </div>

      <div className="min-w-0 flex-1 space-y-0.5">
        <div className="text-xs font-bold text-white">{toast.title}</div>
        <p className="text-xs text-slate-300 leading-relaxed break-words tabular-nums">
          {toast.description}
        </p>
      </div>

      <button
        type="button"
        onClick={onDismiss}
        className="p-1 text-slate-400 hover:text-white hover:bg-slate-800 rounded-md transition-colors shrink-0 cursor-pointer"
        aria-label="Dismiss notification"
      >
        <X className="w-3.5 h-3.5" />
      </button>
    </div>
  );
};
