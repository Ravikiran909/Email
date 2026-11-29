import React, { useEffect, useState } from 'react';
import {
  BellRing,
  Mail,
  Clock,
  ShieldAlert,
  CheckCircle2,
  Send,
  SlidersHorizontal,
  History,
  Check,
} from 'lucide-react';
import {
  DailyNotificationSettings,
  NotificationLogEntry,
  NotificationTriggerMode,
} from '../types';
import { DailyDigestEvaluation } from '../services/dailyDigestService';

interface DailyDigestPanelProps {
  settings: DailyNotificationSettings;
  evaluation: DailyDigestEvaluation;
  logs: NotificationLogEntry[];
  hasGmailToken: boolean;
  isConnectingGmail: boolean;
  onUpdateSettings: (next: DailyNotificationSettings) => Promise<void>;
  onConnectGmail: () => Promise<void>;
  onOpenSendModal: (triggerType: 'scheduled_daily' | 'manual_now') => void;
}

function formatHourLabel(hour: number): string {
  const suffix = hour >= 12 ? 'PM' : 'AM';
  const h12 = hour % 12 === 0 ? 12 : hour % 12;
  return `${String(h12).padStart(2, '0')}:00 ${suffix} (${String(hour).padStart(2, '0')}:00)`;
}

export const DailyDigestPanel: React.FC<DailyDigestPanelProps> = ({
  settings,
  evaluation,
  logs,
  hasGmailToken,
  isConnectingGmail,
  onUpdateSettings,
  onConnectGmail,
  onOpenSendModal,
}) => {
  const [recipientDraft, setRecipientDraft] = useState(settings.recipientEmail);
  const [isSaving, setIsSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);

  useEffect(() => {
    setRecipientDraft(settings.recipientEmail);
  }, [settings.recipientEmail]);

  const persistUpdate = async (partial: Partial<DailyNotificationSettings>) => {
    setIsSaving(true);
    try {
      await onUpdateSettings({
        ...settings,
        ...partial,
      });
      setSavedNotice(true);
      window.setTimeout(() => setSavedNotice(false), 2000);
    } finally {
      setIsSaving(false);
    }
  };

  const handleRecipientBlur = () => {
    const trimmed = recipientDraft.trim();
    if (trimmed && trimmed !== settings.recipientEmail) {
      void persistUpdate({ recipientEmail: trimmed });
    }
  };

  const statusText = !settings.enabled
    ? 'Paused'
    : evaluation.alreadySentToday
    ? 'Sent Today'
    : evaluation.isDueToday
    ? 'Action Ready (High Threat)'
    : evaluation.isHighThreatDetected
    ? `Armed · Scheduled ${formatHourLabel(settings.dailyHourLocal).split(' ')[0]}`
    : 'Monitoring · Quiet';

  return (
    <section
      aria-label="Recurring Daily Email Notifications"
      className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 border-b border-slate-100 dark:border-slate-800 pb-4">
        <div className="flex items-start gap-3">
          <div
            className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${
              !settings.enabled
                ? 'bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400'
                : evaluation.isHighThreatDetected
                ? 'bg-cyan-600 text-white'
                : 'bg-emerald-600 text-white'
            }`}
          >
            <BellRing className="w-5 h-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                Daily High-Threat Email Notifications
              </h2>
              <span className="text-xs text-slate-400" aria-hidden="true">
                ·
              </span>
              <span
                className={`text-xs font-semibold ${
                  !settings.enabled
                    ? 'text-slate-500 dark:text-slate-400'
                    : evaluation.isDueToday
                    ? 'text-rose-700 dark:text-rose-400'
                    : evaluation.alreadySentToday
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-cyan-700 dark:text-cyan-400'
                }`}
              >
                {statusText}
              </span>
              {savedNotice && (
                <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-600 dark:text-emerald-400">
                  <Check className="w-3 h-3" />
                  Saved
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Automatically checks once per day and prepares an email summary to your inbox whenever high-threat spam or phishing activity is detected.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {!hasGmailToken ? (
            <button
              type="button"
              onClick={onConnectGmail}
              disabled={isConnectingGmail}
              className="inline-flex items-center gap-2 px-3 py-1.5 text-xs font-semibold bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
            >
              <Mail className="w-3.5 h-3.5 text-rose-500" />
              <span>{isConnectingGmail ? 'Connecting...' : 'Connect Gmail'}</span>
            </button>
          ) : (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/60 border border-emerald-200 dark:border-emerald-800 rounded-lg whitespace-nowrap">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>Gmail Connected</span>
            </span>
          )}

          <button
            type="button"
            onClick={() =>
              onOpenSendModal(evaluation.isDueToday ? 'scheduled_daily' : 'manual_now')
            }
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold bg-slate-900 dark:bg-cyan-600 hover:bg-slate-800 dark:hover:bg-cyan-500 text-white rounded-lg transition-colors whitespace-nowrap cursor-pointer"
          >
            <Send className="w-3.5 h-3.5" />
            <span>Preview &amp; Send Summary</span>
          </button>
        </div>
      </div>

      {/* Controls Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {/* 1. Enable Toggle */}
        <div className="p-3.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950 flex flex-col justify-between gap-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-bold text-slate-800 dark:text-slate-200">
              Recurring Daily Digest
            </span>
            <button
              type="button"
              role="switch"
              aria-checked={settings.enabled}
              disabled={isSaving}
              onClick={() => void persistUpdate({ enabled: !settings.enabled })}
              className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors cursor-pointer ${
                settings.enabled ? 'bg-cyan-600' : 'bg-slate-300 dark:bg-slate-700'
              }`}
            >
              <span
                className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                  settings.enabled ? 'translate-x-4.5' : 'translate-x-1'
                }`}
              />
            </button>
          </div>
          <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-snug">
            {settings.enabled
              ? 'Enabled: sends at most once per calendar day when high-threat thresholds trigger.'
              : 'Disabled: daily email summary prompts are paused.'}
          </p>
        </div>

        {/* 2. Recipient Email */}
        <div className="p-3.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950 space-y-1.5">
          <label
            htmlFor="digest-recipient-email"
            className="block text-xs font-bold text-slate-800 dark:text-slate-200"
          >
            Recipient Email
          </label>
          <input
            id="digest-recipient-email"
            type="email"
            value={recipientDraft}
            onChange={(e) => setRecipientDraft(e.target.value)}
            onBlur={handleRecipientBlur}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.currentTarget.blur();
              }
            }}
            placeholder="you@example.com"
            className="w-full text-xs px-2.5 py-1.5 border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 text-slate-900 dark:text-slate-100 rounded-lg focus:outline-none focus:ring-2 focus:ring-cyan-500 font-mono"
          />
          <p className="text-[11px] text-slate-400">
            Destination inbox for daily threat digests.
          </p>
        </div>

        {/* 3. Daily Check Time */}
        <div className="p-3.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950 space-y-1.5">
          <label
            htmlFor="digest-daily-hour"
            className="flex items-center gap-1.5 text-xs font-bold text-slate-800 dark:text-slate-200"
          >
            <Clock className="w-3.5 h-3.5 text-cyan-500" />
            <span>Daily Check Window</span>
          </label>
          <select
            id="digest-daily-hour"
            value={settings.dailyHourLocal}
            disabled={isSaving}
            onChange={(e) =>
              void persistUpdate({ dailyHourLocal: Number(e.target.value) })
            }
            className="w-full text-xs px-2.5 py-1.5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-500"
          >
            {Array.from({ length: 24 }, (_, hour) => (
              <option key={hour} value={hour}>
                {formatHourLabel(hour)}
              </option>
            ))}
          </select>
          <p className="text-[11px] text-slate-400">
            Triggers once daily after this local hour.
          </p>
        </div>

        {/* 4. Trigger Sensitivity & Min Score */}
        <div className="p-3.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950 space-y-1.5">
          <label
            htmlFor="digest-trigger-mode"
            className="flex items-center gap-1.5 text-xs font-bold text-slate-800 dark:text-slate-200"
          >
            <SlidersHorizontal className="w-3.5 h-3.5 text-rose-500" />
            <span>High-Threat Condition</span>
          </label>
          <div className="flex items-center gap-2">
            <select
              id="digest-trigger-mode"
              value={settings.triggerMode}
              disabled={isSaving}
              onChange={(e) =>
                void persistUpdate({
                  triggerMode: e.target.value as NotificationTriggerMode,
                })
              }
              className="flex-1 min-w-0 text-xs px-2 py-1.5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-500"
            >
              <option value="high_or_critical">High / Critical (Default)</option>
              <option value="critical_only">Critical Surges Only</option>
              <option value="any_elevated">Any High-Risk Spam</option>
            </select>
            <select
              aria-label="Minimum spam risk score"
              value={settings.minSpamScoreThreshold}
              disabled={isSaving}
              onChange={(e) =>
                void persistUpdate({
                  minSpamScoreThreshold: Number(e.target.value),
                })
              }
              className="w-20 text-xs px-2 py-1.5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 font-mono focus:outline-none focus:ring-2 focus:ring-cyan-500"
            >
              <option value={65}>≥65%</option>
              <option value={70}>≥70%</option>
              <option value={75}>≥75%</option>
              <option value={80}>≥80%</option>
              <option value={85}>≥85%</option>
            </select>
          </div>
          <p className="text-[11px] text-slate-400">
            Sends only when risk threshold is met.
          </p>
        </div>
      </div>

      {/* Live Daily Readiness & Delivery Audit */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 pt-1">
        <div className="lg:col-span-6 p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-bold text-slate-900 dark:text-slate-100">
              <ShieldAlert
                className={`w-4 h-4 ${
                  evaluation.isHighThreatDetected ? 'text-rose-500' : 'text-emerald-500'
                }`}
              />
              <span>Today&apos;s Threat Digest Evaluation ({evaluation.todayDateKey})</span>
            </div>
            <span className="font-mono tabular-nums text-[11px] text-slate-500 dark:text-slate-400">
              Peak: {evaluation.peakHighThreatScore}%
            </span>
          </div>

          <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            {evaluation.triggerReason}
          </p>

          <div className="flex flex-wrap items-center gap-3 pt-1 text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
            <span>
              24h high-risk items:{' '}
              <strong className="text-slate-800 dark:text-slate-200">{evaluation.highThreat24hCount}</strong>
            </span>
            <span aria-hidden="true">·</span>
            <span>
              24h phishing:{' '}
              <strong className="text-rose-700 dark:text-rose-400">
                {evaluation.summary.phishing24h.length}
              </strong>
            </span>
            <span aria-hidden="true">·</span>
            <span>
              Daily status:{' '}
              <strong className="text-slate-800 dark:text-slate-200">
                {evaluation.alreadySentToday
                  ? `Sent (${new Date(settings.lastSentAt).toLocaleTimeString([], {
                      hour: '2-digit',
                      minute: '2-digit',
                    })})`
                  : evaluation.alreadySkippedToday
                  ? 'Skipped for today'
                  : evaluation.isDueToday
                  ? 'Due now'
                  : evaluation.isScheduleWindowReached
                  ? 'Waiting for high threat'
                  : `Scheduled after ${String(settings.dailyHourLocal).padStart(2, '0')}:00`}
              </strong>
            </span>
          </div>
        </div>

        <div className="lg:col-span-6 p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950 space-y-2.5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-bold text-slate-900 dark:text-slate-100">
              <History className="w-4 h-4 text-cyan-500" />
              <span>Recent Sent Digest Emails</span>
            </div>
            <span className="text-[11px] text-slate-400 font-mono tabular-nums">
              {logs.length} sent
            </span>
          </div>

          {logs.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400 py-2">
              No daily spam summary emails have been sent yet.
            </p>
          ) : (
            <div className="divide-y divide-slate-100 dark:divide-slate-800 max-h-32 overflow-y-auto">
              {logs.slice(0, 5).map((log) => (
                <div
                  key={log.id}
                  className="py-2 flex items-center justify-between gap-3 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <div className="font-semibold text-slate-800 dark:text-slate-200 truncate">
                      {log.subject}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                      To {log.recipientEmail} ·{' '}
                      {new Date(log.sentAt).toLocaleString([], {
                        month: 'short',
                        day: 'numeric',
                        hour: '2-digit',
                        minute: '2-digit',
                      })}
                    </div>
                  </div>
                  <span className="shrink-0 font-mono tabular-nums text-[11px] font-bold text-rose-700 dark:text-rose-400">
                    {log.highThreatCount} risks · {log.peakSpamScore}%
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
