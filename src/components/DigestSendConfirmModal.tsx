import React, { useEffect } from 'react';
import {
  Mail,
  ShieldAlert,
  X,
  Send,
  AlertCircle,
  CheckCircle2,
  SkipForward,
} from 'lucide-react';
import { DailyDigestTriggerType } from '../types';
import {
  ComposedDailyDigestEmail,
  DailyDigestEvaluation,
} from '../services/dailyDigestService';

interface DigestSendConfirmModalProps {
  isOpen: boolean;
  onClose: () => void;
  onConfirmSend: () => Promise<void>;
  onSkipToday?: () => Promise<void>;
  onConnectGmail: () => Promise<void>;
  hasGmailToken: boolean;
  isConnectingGmail: boolean;
  isSending: boolean;
  sendError: string | null;
  recipientEmail: string;
  triggerType: DailyDigestTriggerType;
  evaluation: DailyDigestEvaluation;
  composedEmail: ComposedDailyDigestEmail;
}

export const DigestSendConfirmModal: React.FC<DigestSendConfirmModalProps> = ({
  isOpen,
  onClose,
  onConfirmSend,
  onSkipToday,
  onConnectGmail,
  hasGmailToken,
  isConnectingGmail,
  isSending,
  sendError,
  recipientEmail,
  triggerType,
  evaluation,
  composedEmail,
}) => {
  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !isSending) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, isSending, onClose]);

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 backdrop-blur-xs p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="digest-confirm-title"
      onClick={() => {
        if (!isSending) onClose();
      }}
    >
      <div
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-2xl max-w-2xl w-full overflow-hidden flex flex-col max-h-[90vh]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-6 py-4 bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 flex items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="w-10 h-10 rounded-xl bg-rose-600 text-white flex items-center justify-center shrink-0">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <h2
                id="digest-confirm-title"
                className="text-base font-bold text-slate-900 dark:text-slate-100"
              >
                Confirm Sending Daily Spam Risk Summary
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {triggerType === 'scheduled_daily'
                  ? 'Daily high-threat schedule triggered — review and approve sending this summary email via Gmail.'
                  : 'Review the email recipient and high-threat risk summary below before sending via Gmail.'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={isSending}
            className="p-1.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 rounded-lg transition-colors cursor-pointer disabled:opacity-50"
            aria-label="Close confirmation dialog"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-4 overflow-y-auto">
          <div className="bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl divide-y divide-slate-200 dark:divide-slate-800 text-xs">
            <div className="px-4 py-2.5 flex items-center justify-between gap-3">
              <span className="font-semibold text-slate-500 dark:text-slate-400">Recipient (To):</span>
              <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                {recipientEmail || 'No recipient email configured'}
              </span>
            </div>
            <div className="px-4 py-2.5 flex items-center justify-between gap-3">
              <span className="font-semibold text-slate-500 dark:text-slate-400">Email Subject:</span>
              <span className="font-semibold text-slate-900 dark:text-slate-100 text-right truncate max-w-md">
                {composedEmail.subject}
              </span>
            </div>
            <div className="px-4 py-2.5 flex items-center justify-between gap-3">
              <span className="font-semibold text-slate-500 dark:text-slate-400">Threat Snapshot:</span>
              <span className="font-mono tabular-nums font-bold text-rose-700 dark:text-rose-400">
                {composedEmail.highThreatCount} high-risk · {composedEmail.phishing24hCount}{' '}
                phishing (24h) · Peak {composedEmail.peakSpamScore}%
              </span>
            </div>
          </div>

          {/* Warning if Gmail token is missing in current session */}
          {!hasGmailToken && (
            <div className="p-4 rounded-xl bg-amber-50 border border-amber-200 space-y-3">
              <div className="flex items-start gap-2.5 text-xs text-amber-900">
                <Mail className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
                <div>
                  <div className="font-bold">Connect Gmail Session Required</div>
                  <p className="text-amber-800 mt-0.5 leading-relaxed">
                    To protect your account, Gmail sending authorization is kept in memory for this session only. Sign in with Google below to grant permission to send this summary email.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={onConnectGmail}
                disabled={isConnectingGmail}
                className="inline-flex items-center gap-2.5 px-4 py-2 bg-white hover:bg-slate-50 text-slate-800 border border-slate-300 rounded-lg text-xs font-semibold shadow-2xs transition-colors cursor-pointer disabled:opacity-60"
              >
                <svg
                  className="w-4 h-4 shrink-0"
                  viewBox="0 0 48 48"
                  aria-hidden="true"
                >
                  <path
                    fill="#EA4335"
                    d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
                  />
                  <path
                    fill="#4285F4"
                    d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
                  />
                  <path
                    fill="#FBBC05"
                    d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
                  />
                  <path
                    fill="#34A853"
                    d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
                  />
                </svg>
                <span>
                  {isConnectingGmail ? 'Connecting Gmail...' : 'Sign in with Google to Connect Gmail'}
                </span>
              </button>
            </div>
          )}

          {hasGmailToken && (
            <div className="px-3.5 py-2 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-800 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
              <span>Gmail sending session connected. Ready to deliver summary email.</span>
            </div>
          )}

          {!evaluation.isHighThreatDetected && (
            <div className="px-3.5 py-2.5 rounded-lg bg-slate-100 border border-slate-200 text-xs text-slate-700">
              Note: High-threat activity is currently below your automatic daily trigger threshold. You can still send this snapshot manually if desired.
            </div>
          )}

          <div className="space-y-1.5">
            <div className="text-xs font-bold text-slate-700 dark:text-slate-300">
              Email Body Preview
            </div>
            <pre className="p-3.5 rounded-xl bg-slate-950 text-slate-100 text-[11px] font-mono whitespace-pre-wrap leading-relaxed max-h-56 overflow-y-auto border border-slate-800">
              {composedEmail.textBody}
            </pre>
          </div>

          {sendError && (
            <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 text-xs text-rose-800 dark:text-rose-300 flex items-start gap-2">
              <AlertCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
              <span>{sendError}</span>
            </div>
          )}
        </div>

        <div className="px-6 py-4 bg-slate-50 dark:bg-slate-950 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            {onSkipToday && triggerType === 'scheduled_daily' && (
              <button
                type="button"
                onClick={onSkipToday}
                disabled={isSending}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 rounded-lg transition-colors cursor-pointer disabled:opacity-50"
              >
                <SkipForward className="w-3.5 h-3.5" />
                <span>Skip Today</span>
              </button>
            )}
          </div>

          <div className="flex items-center gap-2.5 ml-auto">
            <button
              type="button"
              onClick={onClose}
              disabled={isSending}
              className="px-4 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors cursor-pointer disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={onConfirmSend}
              disabled={isSending || !hasGmailToken || !recipientEmail.trim()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-rose-600 hover:bg-rose-500 rounded-lg transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {isSending ? (
                <>
                  <div className="w-3.5 h-3.5 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                  <span>Sending via Gmail...</span>
                </>
              ) : (
                <>
                  <Send className="w-3.5 h-3.5" />
                  <span>Confirm &amp; Send Email</span>
                </>
              )}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
