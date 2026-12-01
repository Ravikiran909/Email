import React, { useEffect, useState } from 'react';
import {
  Sliders,
  Moon,
  Sun,
  Server,
  CheckCircle2,
  AlertCircle,
  ShieldCheck,
  RefreshCw,
  ShieldAlert,
  ArrowRight,
} from 'lucide-react';
import {
  DailyNotificationSettings,
  EmergencyAlertSettings,
  NotificationLogEntry,
} from '../types';
import { DailyDigestEvaluation } from '../services/dailyDigestService';
import {
  fetchThreatIntelStatus,
  ThreatIntelStatusResponse,
} from '../services/threatIntelClient';
import { DailyDigestPanel } from './DailyDigestPanel';

interface SettingsViewProps {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  threshold: number;
  onThresholdChange: (next: number) => void;
  notificationSettings: DailyNotificationSettings | null;
  digestEvaluation: DailyDigestEvaluation | null;
  notificationLogs: NotificationLogEntry[];
  hasGmailToken: boolean;
  isConnectingGmail: boolean;
  onUpdateNotificationSettings: (next: DailyNotificationSettings) => Promise<void>;
  onConnectGmail: () => Promise<void>;
  onOpenDigestSendModal: (triggerType: 'scheduled_daily' | 'manual_now') => void;
  emergencyAlertSettings?: EmergencyAlertSettings | null;
  onOpenEmergencyAlerts?: () => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  theme,
  onToggleTheme,
  threshold,
  onThresholdChange,
  notificationSettings,
  digestEvaluation,
  notificationLogs,
  hasGmailToken,
  isConnectingGmail,
  onUpdateNotificationSettings,
  onConnectGmail,
  onOpenDigestSendModal,
  emergencyAlertSettings,
  onOpenEmergencyAlerts,
}) => {
  const [statusData, setStatusData] = useState<ThreatIntelStatusResponse | null>(null);
  const [statusLoading, setStatusLoading] = useState(false);
  const [statusError, setStatusError] = useState<string | null>(null);

  const loadStatus = async () => {
    setStatusLoading(true);
    setStatusError(null);
    try {
      const data = await fetchThreatIntelStatus();
      setStatusData(data);
    } catch (err) {
      setStatusError(
        err instanceof Error ? err.message : 'Unable to reach backend threat intelligence route.'
      );
    } finally {
      setStatusLoading(false);
    }
  };

  useEffect(() => {
    void loadStatus();
  }, []);

  const thresholdPct = Math.round(threshold * 100);

  return (
    <div className="space-y-6">
      {/* Top Row: Appearance & Sensitivity */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Theme & Appearance */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              {theme === 'dark' ? (
                <Moon className="w-4 h-4 text-cyan-400" />
              ) : (
                <Sun className="w-4 h-4 text-amber-500" />
              )}
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Workspace Theme
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Switch between dark cybersecurity console and high-contrast light mode.
                </p>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <button
              type="button"
              onClick={() => {
                if (theme !== 'dark') onToggleTheme();
              }}
              className={`p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                theme === 'dark'
                  ? 'border-cyan-500 bg-cyan-500/10 text-slate-900 dark:text-slate-100'
                  : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400'
              }`}
            >
              <div className="flex items-center gap-2 text-xs font-bold">
                <Moon className="w-3.5 h-3.5" />
                <span>Dark Cybersecurity</span>
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                Recommended for SOC monitoring
              </p>
            </button>

            <button
              type="button"
              onClick={() => {
                if (theme !== 'light') onToggleTheme();
              }}
              className={`p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                theme === 'light'
                  ? 'border-cyan-500 bg-cyan-50 text-slate-900'
                  : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400'
              }`}
            >
              <div className="flex items-center gap-2 text-xs font-bold">
                <Sun className="w-3.5 h-3.5" />
                <span>Light Workspace</span>
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                Crisp daylight readability
              </p>
            </button>
          </div>
        </div>

        {/* Detection Sensitivity */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <Sliders className="w-4 h-4 text-cyan-500" />
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Global Threat Cutoff Sensitivity
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Minimum composite score required to flag emails and URLs as threats.
                </p>
              </div>
            </div>
            <span className="font-mono tabular-nums text-base font-bold text-cyan-600 dark:text-cyan-400">
              {thresholdPct}%
            </span>
          </div>

          <input
            type="range"
            min={25}
            max={75}
            step={5}
            value={thresholdPct}
            onChange={(e) => onThresholdChange(Number(e.target.value) / 100)}
            className="w-full accent-cyan-600 cursor-pointer"
          />

          <div className="flex justify-between text-[11px] text-slate-500 dark:text-slate-400 font-mono">
            <span>25% (Strict Security)</span>
            <span>45% (Balanced Default)</span>
            <span>75% (Conservative)</span>
          </div>
        </div>
      </div>

      {/* Server-Side Threat Intelligence & AI Configuration Status (Read-Only) */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 dark:border-slate-800 pb-4">
          <div className="flex items-center gap-2.5">
            <Server className="w-4 h-4 text-cyan-500" />
            <div>
              <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                Server Threat Intelligence & AI Engine Configuration
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                External keys are stored exclusively in server environment variables (.env) and never exposed to the frontend.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => void loadStatus()}
            disabled={statusLoading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${statusLoading ? 'animate-spin' : ''}`} />
            <span>Refresh Status</span>
          </button>
        </div>

        {statusError ? (
          <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 text-xs text-rose-700 dark:text-rose-300">
            {statusError}
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
            {/* Gemini Status Card */}
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-bold text-slate-900 dark:text-slate-100">
                  CyberShield AI Assistant
                </span>
                {statusData?.geminiConfigured ? (
                  <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-semibold">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    Configured
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-400 font-semibold">
                    <AlertCircle className="w-3.5 h-3.5" />
                    Key Unset
                  </span>
                )}
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Server env var: <code className="font-mono">GEMINI_API_KEY</code>
              </p>
            </div>

            {(statusData?.providers || []).map((prov) => {
              const envVarMap: Record<string, string> = {
                google_safe_browsing: 'GOOGLE_SAFE_BROWSING_API_KEY',
                virustotal: 'VIRUSTOTAL_API_KEY',
                urlhaus: 'URLHAUS_AUTH_KEY',
              };
              const envVarName = envVarMap[prov.id];
              return (
                <div
                  key={prov.name}
                  className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1.5"
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-bold text-slate-900 dark:text-slate-100">
                      {prov.name}
                    </span>
                    {prov.configured ? (
                      <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-semibold">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Active
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-slate-500 dark:text-slate-400 font-medium">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        Fallback Mode
                      </span>
                    )}
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    {envVarName ? (
                      <>
                        Server env var: <code className="font-mono">{envVarName}</code>
                      </>
                    ) : (
                      prov.mode || 'Built-in SSRF-safe server redirect & DNS probe'
                    )}
                  </p>
                </div>
              );
            })}
          </div>
        )}

        <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400 space-y-1">
          <div className="font-semibold text-slate-800 dark:text-slate-200">
            How to Enable Optional External Providers
          </div>
          <p>
            Add <code className="font-mono text-[11px]">GEMINI_API_KEY</code>,{' '}
            <code className="font-mono text-[11px]">GOOGLE_SAFE_BROWSING_API_KEY</code>,{' '}
            <code className="font-mono text-[11px]">VIRUSTOTAL_API_KEY</code>, or{' '}
            <code className="font-mono text-[11px]">URLHAUS_AUTH_KEY</code> to your server environment variables (see{' '}
            <code className="font-mono text-[11px]">.env.example</code>) and restart the server. When keys are absent or rate-limited, CyberShield falls back cleanly to local ML heuristics and its built-in SSRF-safe DNS/redirect probe.
          </p>
        </div>
      </div>

      {/* Emergency Contact & Email Alerts Shortcut */}
      {onOpenEmergencyAlerts && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="w-10 h-10 rounded-xl bg-rose-50 dark:bg-rose-950/60 text-rose-600 dark:text-rose-400 flex items-center justify-center shrink-0">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                Emergency Contact &amp; Email Alerts
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {emergencyAlertSettings?.contactPhoneVerified
                  ? `Verified contact: ${emergencyAlertSettings.contactName}`
                  : 'No verified emergency contact yet'}{' '}
                ·{' '}
                {emergencyAlertSettings?.alertEmailVerified
                  ? `Verified alert email: ${emergencyAlertSettings.alertEmail}`
                  : 'No verified alert email yet'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onOpenEmergencyAlerts}
            className="min-h-[44px] px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold inline-flex items-center gap-2 shrink-0 cursor-pointer"
          >
            <span>Manage Emergency Alerts</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Daily Email Digest Automation Panel */}
      {notificationSettings && digestEvaluation && (
        <DailyDigestPanel
          settings={notificationSettings}
          evaluation={digestEvaluation}
          logs={notificationLogs}
          hasGmailToken={hasGmailToken}
          isConnectingGmail={isConnectingGmail}
          onUpdateSettings={onUpdateNotificationSettings}
          onConnectGmail={onConnectGmail}
          onOpenSendModal={onOpenDigestSendModal}
        />
      )}
    </div>
  );
};
