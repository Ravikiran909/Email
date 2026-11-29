import React, { useMemo, useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Clock,
  ChevronDown,
  ChevronUp,
  ChevronRight,
  X,
} from 'lucide-react';
import { PredictionResult } from '../types';
import { evaluateThreatAlerts } from '../services/threatMonitorService';

interface ThreatAlertsProps {
  history: PredictionResult[];
  variant?: 'full' | 'banner';
  onSelectPrediction?: (prediction: PredictionResult) => void;
  onNavigateToHistory?: () => void;
  onNavigateToDashboard?: () => void;
  onDismiss?: () => void;
}

function formatRelativeTime(timestamp: string): string {
  const diffMs = Math.max(0, Date.now() - new Date(timestamp).getTime());
  const mins = Math.floor(diffMs / 60_000);
  if (mins < 1) return 'Just now';
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

export const ThreatAlerts: React.FC<ThreatAlertsProps> = ({
  history,
  variant = 'full',
  onSelectPrediction,
  onNavigateToHistory,
  onNavigateToDashboard,
  onDismiss,
}) => {
  const [expanded, setExpanded] = useState(true);

  const summary = useMemo(() => evaluateThreatAlerts(history), [history]);

  // Compact banner mode only surfaces when multiple phishing attempts are detected in 24h
  if (variant === 'banner') {
    if (!summary.hasPhishingBurst24h) return null;

    return (
      <div className="mb-6 bg-rose-50/80 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-900/70 rounded-xl p-4 sm:px-5 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-3 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-rose-600 text-white flex items-center justify-center shrink-0">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Threat Alert: Multiple Phishing Attempts Detected (24h)
                </h2>
                <span className="text-xs font-semibold text-rose-700 dark:text-rose-400 font-mono tabular-nums">
                  {summary.phishing24h.length} incidents · {summary.avgPhishingRisk24h}% avg risk
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300 mt-0.5">
                {summary.phishing24h.length} phishing attempts detected across{' '}
                {summary.uniquePhishingSenders24h}{' '}
                {summary.uniquePhishingSenders24h === 1 ? 'sender' : 'unique senders'} within
                the last 24 hours. Peak severity reached{' '}
                <span className="font-mono tabular-nums font-semibold text-rose-700 dark:text-rose-400">
                  {summary.peakPhishingScore24h}%
                </span>
                .
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0 self-end sm:self-center">
            {onNavigateToDashboard && (
              <button
                type="button"
                onClick={onNavigateToDashboard}
                className="px-3 py-1.5 text-xs font-semibold bg-rose-600 hover:bg-rose-500 text-white rounded-lg transition-colors whitespace-nowrap cursor-pointer"
              >
                Review in Dashboard
              </button>
            )}
            {onSelectPrediction && summary.phishing24h[0] && (
              <button
                type="button"
                onClick={() => onSelectPrediction(summary.phishing24h[0])}
                className="px-3 py-1.5 text-xs font-semibold bg-white dark:bg-slate-900 hover:bg-rose-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 border border-rose-200 dark:border-rose-800 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
              >
                Inspect Latest
              </button>
            )}
            {onDismiss && (
              <button
                type="button"
                onClick={onDismiss}
                className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-rose-100 dark:hover:bg-rose-900/50 rounded-lg transition-colors cursor-pointer"
                aria-label="Dismiss threat alert banner"
              >
                <X className="w-4 h-4" />
              </button>
            )}
          </div>
        </div>
      </div>
    );
  }

  // Full Threat Alerts monitoring component (used in Dashboard)
  const levelHeading =
    summary.alertLevel === 'critical'
      ? 'Critical Threat Activity'
      : summary.alertLevel === 'high'
      ? 'Elevated Phishing Activity'
      : summary.alertLevel === 'elevated'
      ? 'High-Risk Spam Monitored'
      : 'No Active Threat Surges';

  return (
    <section
      aria-label="Threat Alerts Monitor"
      className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-b border-slate-100 dark:border-slate-800 pb-4">
        <div className="flex items-start gap-3">
          <div
            className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${
              summary.hasPhishingBurst24h
                ? 'bg-rose-600 text-white'
                : summary.alertLevel === 'elevated'
                ? 'bg-amber-500 text-white'
                : 'bg-emerald-600 text-white'
            }`}
          >
            {summary.hasPhishingBurst24h ? (
              <ShieldAlert className="w-5 h-5" />
            ) : summary.alertLevel === 'elevated' ? (
              <AlertTriangle className="w-5 h-5" />
            ) : (
              <ShieldCheck className="w-5 h-5" />
            )}
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                Latest High-Risk Threat Alerts
              </h2>
              <span className="text-xs text-slate-400" aria-hidden="true">
                ·
              </span>
              <span
                className={`text-xs font-semibold ${
                  summary.hasPhishingBurst24h
                    ? 'text-rose-700 dark:text-rose-400'
                    : summary.alertLevel === 'elevated'
                    ? 'text-amber-700 dark:text-amber-400'
                    : 'text-emerald-700 dark:text-emerald-400'
                }`}
              >
                {levelHeading}
              </span>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Monitors recent history for recurring high-risk spam patterns and 24-hour phishing surges.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 self-start sm:self-center">
          <span className="inline-flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            <Clock className="w-3.5 h-3.5 text-slate-400" />
            24h phishing: {summary.phishing24h.length}
          </span>

          {onNavigateToHistory && (
            <button
              type="button"
              onClick={onNavigateToHistory}
              className="px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-slate-50 dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
            >
              Open History
            </button>
          )}

          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
          >
            <span>{expanded ? 'Collapse' : 'Expand'}</span>
            {expanded ? (
              <ChevronUp className="w-3.5 h-3.5" />
            ) : (
              <ChevronDown className="w-3.5 h-3.5" />
            )}
          </button>
        </div>
      </div>

      {/* Automatic 24-Hour Multi-Phishing Summary Card */}
      {summary.hasPhishingBurst24h && (
        <div className="bg-rose-50/75 dark:bg-rose-950/35 border border-rose-200 dark:border-rose-900/70 rounded-lg p-4 sm:p-5 space-y-4">
          <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-rose-800 dark:text-rose-300">
                <ShieldAlert className="w-4 h-4 shrink-0" />
                <h3 className="text-sm font-bold">
                  24-Hour Phishing Surge Summary
                </h3>
              </div>
              <p className="text-xs text-rose-950/80 dark:text-rose-200/80 leading-relaxed max-w-2xl">
                Detected{' '}
                <strong className="font-mono tabular-nums">
                  {summary.phishing24h.length} phishing attempts
                </strong>{' '}
                in the past 24 hours across{' '}
                <strong className="font-mono tabular-nums">
                  {summary.uniquePhishingSenders24h}
                </strong>{' '}
                {summary.uniquePhishingSenders24h === 1 ? 'sender' : 'distinct senders'}.
                Review credential verification links and suspend targeted sender domains immediately.
              </p>
            </div>

            <div className="grid grid-cols-3 divide-x divide-rose-200 dark:divide-rose-900/70 border border-rose-200 dark:border-rose-900/70 rounded-lg bg-white dark:bg-slate-900 shrink-0">
              <div className="px-3.5 py-2 text-center">
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Phishing (24h)</div>
                <div className="text-base font-bold text-rose-700 dark:text-rose-400 font-mono tabular-nums">
                  {summary.phishing24h.length}
                </div>
              </div>
              <div className="px-3.5 py-2 text-center">
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Avg Risk</div>
                <div className="text-base font-bold text-rose-700 dark:text-rose-400 font-mono tabular-nums">
                  {summary.avgPhishingRisk24h}%
                </div>
              </div>
              <div className="px-3.5 py-2 text-center">
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Peak Risk</div>
                <div className="text-base font-bold text-slate-900 dark:text-slate-100 font-mono tabular-nums">
                  {summary.peakPhishingScore24h}%
                </div>
              </div>
            </div>
          </div>

          {expanded && (
            <div className="divide-y divide-rose-200/70 dark:divide-rose-900/60 border-t border-rose-200/80 dark:border-rose-900/70 pt-2">
              {summary.phishing24h.slice(0, 5).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectPrediction?.(item)}
                  className="w-full py-2.5 flex items-center justify-between gap-4 text-left hover:bg-rose-100/40 dark:hover:bg-rose-950/60 rounded-md px-2 transition-colors cursor-pointer group"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <span className="font-mono tabular-nums text-rose-700 dark:text-rose-400 font-semibold">
                        {formatRelativeTime(item.timestamp)}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="truncate max-w-[220px] font-medium text-slate-700 dark:text-slate-300">
                        {item.inputSnapshot.sender}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>{item.category || 'Phishing'}</span>
                    </div>
                    <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 group-hover:text-rose-700 dark:group-hover:text-rose-400 truncate mt-0.5">
                      {item.inputSnapshot.subject}
                    </div>
                  </div>

                  <div className="flex items-center gap-2.5 shrink-0">
                    <span className="font-mono tabular-nums text-xs font-bold text-rose-700 dark:text-rose-400">
                      {item.spamScore}% risk
                    </span>
                    {onSelectPrediction && (
                      <ChevronRight className="w-4 h-4 text-rose-400 group-hover:text-rose-700" />
                    )}
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      {/* High-Risk Pattern & Repeat Sender Monitoring Grid */}
      {expanded && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 space-y-3">
            <div className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 pb-2">
              <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                High-Risk Spam Patterns in Recent History
              </h3>
              <span className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                {summary.highRiskSpamRecent.length} high-risk records
              </span>
            </div>

            {summary.repeatedPatterns.length === 0 ? (
              <div className="py-6 text-center text-xs text-slate-500 dark:text-slate-400 border border-dashed border-slate-200 dark:border-slate-800 rounded-lg">
                No high-risk spam signatures detected in your recent analysis history.
              </div>
            ) : (
              <div className="divide-y divide-slate-100 dark:divide-slate-800">
                {summary.repeatedPatterns.map((entry) => (
                  <div
                    key={entry.pattern}
                    className="py-2.5 flex items-center justify-between gap-4 text-xs"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="font-semibold text-slate-800 dark:text-slate-200 truncate">
                        {entry.pattern}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 flex items-center gap-1.5 tabular-nums">
                        <span>Last seen {formatRelativeTime(entry.latestTimestamp)}</span>
                        <span aria-hidden="true">·</span>
                        <span>Peak score {entry.maxSpamScore}%</span>
                      </div>
                    </div>

                    <div className="text-right shrink-0 font-mono tabular-nums">
                      <div className="font-bold text-slate-900 dark:text-slate-100">
                        {entry.totalHits} {entry.totalHits === 1 ? 'hit' : 'hits'}
                      </div>
                      <div
                        className={`text-[11px] ${
                          entry.hits24h > 0 ? 'text-rose-600 dark:text-rose-400 font-semibold' : 'text-slate-400'
                        }`}
                      >
                        {entry.hits24h} in 24h
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="lg:col-span-5 space-y-3">
            <div className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 pb-2">
              <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                24-Hour &amp; Repeat Sender Watchlist
              </h3>
              <span className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                {summary.spam24h.length} spam / 24h
              </span>
            </div>

            {!summary.hasPhishingBurst24h && (
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400">
                {summary.phishing24h.length === 1 ? (
                  <span>
                    <strong className="text-slate-900 dark:text-slate-100">1 phishing attempt</strong> logged in the
                    last 24 hours. The surge summary card activates automatically at 2 or more attempts.
                  </span>
                ) : (
                  <span>
                    No 24-hour phishing burst detected. Monitoring{' '}
                    <span className="font-mono tabular-nums font-semibold text-slate-800 dark:text-slate-200">
                      {summary.totalRecent24h}
                    </span>{' '}
                    recent checks for multi-attempt phishing patterns.
                  </span>
                )}
              </div>
            )}

            {summary.repeatSenders.length === 0 ? (
              <div className="py-5 text-center text-xs text-slate-500 dark:text-slate-400 border border-dashed border-slate-200 dark:border-slate-800 rounded-lg">
                No repeat spam senders or 24-hour threat sources flagged.
              </div>
            ) : (
              <div className="divide-y divide-slate-100 dark:divide-slate-800">
                {summary.repeatSenders.map((entry) => (
                  <button
                    key={entry.domain}
                    type="button"
                    onClick={() => onSelectPrediction?.(entry.latestRecord)}
                    className="w-full py-2.5 px-1.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 dark:hover:bg-slate-800/50 rounded-md transition-colors cursor-pointer group"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 group-hover:text-cyan-500 truncate">
                        {entry.domain}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                        {entry.sender}
                      </div>
                    </div>
                    <div className="text-right shrink-0 font-mono tabular-nums text-xs">
                      <div className="font-bold text-rose-700 dark:text-rose-400">
                        {entry.count} {entry.count === 1 ? 'alert' : 'alerts'}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {entry.avgSpamScore}% avg · {entry.count24h} in 24h
                      </div>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
};
