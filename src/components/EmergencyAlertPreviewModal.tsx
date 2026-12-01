import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  ExternalLink,
  Lock,
  Mail,
  Phone,
  Send,
  ShieldAlert,
  X,
  XCircle,
} from 'lucide-react';
import {
  EmergencyAlertChannel,
  EmergencyAlertLog,
  EmergencyAlertProviderStatus,
  EmergencyAlertSettings,
  EmergencyDetectionContext,
} from '../types';
import {
  composeEmergencyAlertPreview,
  maskPhoneNumber,
} from '../services/emergencyAlertService';

interface EmergencyAlertPreviewModalProps {
  isOpen: boolean;
  detection: EmergencyDetectionContext | null;
  initialChannel: EmergencyAlertChannel;
  settings: EmergencyAlertSettings;
  providers: EmergencyAlertProviderStatus | null;
  hasGmailToken: boolean;
  isConnectingGmail: boolean;
  isSending: boolean;
  lastOutcome: {
    log: EmergencyAlertLog;
    mobileSmsLaunchUri?: string;
  } | null;
  onConnectGmail: () => Promise<void>;
  onConfirmSend: (params: {
    channels: EmergencyAlertChannel;
    customSubject: string;
    customTextBody: string;
  }) => Promise<void>;
  onClose: () => void;
  onOpenSetup: () => void;
}

export const EmergencyAlertPreviewModal: React.FC<EmergencyAlertPreviewModalProps> = ({
  isOpen,
  detection,
  initialChannel,
  settings,
  providers,
  hasGmailToken,
  isConnectingGmail,
  isSending,
  lastOutcome,
  onConnectGmail,
  onConfirmSend,
  onClose,
  onOpenSetup,
}) => {
  const [selectedChannel, setSelectedChannel] =
    useState<EmergencyAlertChannel>(initialChannel);
  const [customSubject, setCustomSubject] = useState('');
  const [customTextBody, setCustomTextBody] = useState('');

  const preview = useMemo(() => {
    if (!detection) return null;
    return composeEmergencyAlertPreview(detection, settings);
  }, [detection, settings]);

  useEffect(() => {
    if (!isOpen) return;
    setSelectedChannel(initialChannel);
  }, [isOpen, initialChannel]);

  useEffect(() => {
    if (!isOpen || !preview) return;
    setCustomSubject(preview.subject);
    setCustomTextBody(preview.textBody);
  }, [isOpen, preview]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !isSending) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, isSending, onClose]);

  if (!isOpen || !detection || !preview) return null;

  const wantsSms =
    selectedChannel === 'emergency_contact' || selectedChannel === 'both';
  const wantsEmail = selectedChannel === 'email' || selectedChannel === 'both';

  const hasVerifiedPhone = Boolean(
    settings.contactPhoneVerified && settings.contactPhone
  );
  const hasVerifiedEmail = Boolean(
    settings.alertEmailVerified && settings.alertEmail
  );

  const missingSmsSetup = wantsSms && !hasVerifiedPhone;
  const missingEmailSetup = wantsEmail && !hasVerifiedEmail;
  const emailProviderReady = Boolean(providers?.resendConfigured || hasGmailToken);
  const canConfirm =
    settings.alertsEnabled &&
    !missingSmsSetup &&
    !missingEmailSetup &&
    !isSending &&
    !lastOutcome;

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center p-0 sm:p-4 bg-slate-950/70 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="emergency-alert-modal-title"
    >
      <div className="w-full sm:max-w-2xl max-h-[92vh] flex flex-col bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-t-2xl sm:rounded-2xl shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 bg-rose-50/70 dark:bg-rose-950/30 flex items-start justify-between gap-3">
          <div className="flex items-start gap-3 min-w-0">
            <div className="w-10 h-10 rounded-xl bg-rose-600 text-white flex items-center justify-center shrink-0">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <h2
                id="emergency-alert-modal-title"
                className="text-base font-bold text-slate-900 dark:text-white"
              >
                Review &amp; Confirm Security Alert
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-300 mt-0.5">
                {detection.detectionResult} · {detection.confidenceScore}% confidence ·{' '}
                {lastOutcome ? 'Delivery summary below' : 'Awaiting your confirmation'}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            disabled={isSending}
            aria-label="Close alert preview"
            className="min-w-[44px] min-h-[44px] flex items-center justify-center rounded-lg text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-white hover:bg-slate-200/60 dark:hover:bg-slate-800 transition-colors cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Body */}
        <div className="p-5 overflow-y-auto space-y-5">
          {/* Status Indicator */}
          {!lastOutcome ? (
            <div className="flex items-center gap-2.5 p-3 rounded-xl border border-amber-200 dark:border-amber-800/70 bg-amber-50/80 dark:bg-amber-950/30 text-xs text-amber-900 dark:text-amber-200">
              <Clock className="w-4 h-4 shrink-0 text-amber-600 dark:text-amber-400" />
              <div>
                <span className="font-bold">Status: Awaiting Confirmation.</span>{' '}
                Nothing is sent until you press Confirm &amp; Send below.
              </div>
            </div>
          ) : (
            <div className="space-y-2.5">
              {lastOutcome.log.smsStatus !== 'not_requested' && (
                <div
                  className={`p-3.5 rounded-xl border text-xs flex items-start justify-between gap-3 ${
                    lastOutcome.log.smsStatus === 'sent'
                      ? 'bg-emerald-50 dark:bg-emerald-950/35 border-emerald-200 dark:border-emerald-800 text-emerald-900 dark:text-emerald-200'
                      : 'bg-rose-50 dark:bg-rose-950/35 border-rose-200 dark:border-rose-800 text-rose-900 dark:text-rose-200'
                  }`}
                >
                  <div className="flex items-start gap-2.5 min-w-0">
                    {lastOutcome.log.smsStatus === 'sent' ? (
                      <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-600 dark:text-emerald-400" />
                    ) : (
                      <XCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-600 dark:text-rose-400" />
                    )}
                    <div className="space-y-1 min-w-0">
                      <div className="font-bold">
                        Emergency Contact SMS:{' '}
                        {lastOutcome.log.smsStatus === 'sent' ? 'Sent' : 'Failed'}
                      </div>
                      <div className="text-[11px] opacity-90">
                        Target: {lastOutcome.log.smsTargetMasked || 'Saved contact'}
                        {lastOutcome.log.smsError ? ` — ${lastOutcome.log.smsError}` : ''}
                      </div>
                    </div>
                  </div>

                  {lastOutcome.log.smsStatus === 'failed' &&
                    lastOutcome.mobileSmsLaunchUri && (
                      <a
                        href={lastOutcome.mobileSmsLaunchUri}
                        className="shrink-0 inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 dark:bg-white text-white dark:text-slate-900 text-xs font-semibold hover:opacity-90"
                      >
                        <ExternalLink className="w-3.5 h-3.5" />
                        <span>Open SMS App</span>
                      </a>
                    )}
                </div>
              )}

              {lastOutcome.log.emailStatus !== 'not_requested' && (
                <div
                  className={`p-3.5 rounded-xl border text-xs flex items-start gap-2.5 ${
                    lastOutcome.log.emailStatus === 'sent'
                      ? 'bg-emerald-50 dark:bg-emerald-950/35 border-emerald-200 dark:border-emerald-800 text-emerald-900 dark:text-emerald-200'
                      : 'bg-rose-50 dark:bg-rose-950/35 border-rose-200 dark:border-rose-800 text-rose-900 dark:text-rose-200'
                  }`}
                >
                  {lastOutcome.log.emailStatus === 'sent' ? (
                    <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <XCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-600 dark:text-rose-400" />
                  )}
                  <div className="space-y-1 min-w-0">
                    <div className="font-bold">
                      Alert Email:{' '}
                      {lastOutcome.log.emailStatus === 'sent' ? 'Sent' : 'Failed'}
                    </div>
                    <div className="text-[11px] opacity-90 break-words">
                      Recipient: {lastOutcome.log.emailTarget}
                      {lastOutcome.log.emailError ? ` — ${lastOutcome.log.emailError}` : ''}
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Channel Selector */}
          {!lastOutcome && (
            <div className="space-y-2">
              <div className="text-xs font-bold text-slate-700 dark:text-slate-300">
                Choose Who to Alert
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                {(
                  [
                    {
                      id: 'emergency_contact' as const,
                      label: 'Emergency Contact',
                      sub: hasVerifiedPhone
                        ? `${settings.contactName || 'Contact'} (${maskPhoneNumber(settings.contactPhone)})`
                        : 'No verified phone',
                      icon: <Phone className="w-4 h-4" />,
                    },
                    {
                      id: 'email' as const,
                      label: 'Email Notification',
                      sub: hasVerifiedEmail ? settings.alertEmail : 'No verified email',
                      icon: <Mail className="w-4 h-4" />,
                    },
                    {
                      id: 'both' as const,
                      label: 'Both Channels',
                      sub: 'Alert contact + email',
                      icon: <ShieldAlert className="w-4 h-4" />,
                    },
                  ] as const
                ).map((opt) => {
                  const active = selectedChannel === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setSelectedChannel(opt.id)}
                      className={`min-h-[52px] p-3 rounded-xl border text-left transition-colors cursor-pointer ${
                        active
                          ? 'border-indigo-600 bg-indigo-50 dark:bg-indigo-950/50 text-indigo-900 dark:text-indigo-100'
                          : 'border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/60'
                      }`}
                    >
                      <div className="flex items-center gap-2 text-xs font-bold">
                        {opt.icon}
                        <span>{opt.label}</span>
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate mt-1">
                        {opt.sub}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* Setup Guardrails */}
          {!lastOutcome && (missingSmsSetup || missingEmailSetup || !settings.alertsEnabled) && (
            <div className="p-3.5 rounded-xl border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/35 text-xs text-rose-800 dark:text-rose-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-rose-600 dark:text-rose-400" />
                <div>
                  {!settings.alertsEnabled
                    ? 'Emergency & email alerts are currently disabled in Privacy Controls.'
                    : missingSmsSetup && missingEmailSetup
                    ? 'Add and verify both an emergency contact number and alert email before sending.'
                    : missingSmsSetup
                    ? 'Add and verify an emergency contact phone number before sending an SMS alert.'
                    : 'Add and verify an alert email address before sending an email notification.'}
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onOpenSetup();
                }}
                className="shrink-0 px-3 py-2 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-semibold cursor-pointer"
              >
                Open Alert Setup
              </button>
            </div>
          )}

          {/* Optional Gmail Server-Relay Connection Prompt if Resend unset */}
          {!lastOutcome && wantsEmail && hasVerifiedEmail && !emailProviderReady && (
            <div className="p-3.5 rounded-xl border border-amber-200 dark:border-amber-800 bg-amber-50/70 dark:bg-amber-950/30 text-xs text-amber-900 dark:text-amber-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <span className="font-bold">Email delivery needs a server channel:</span>{' '}
                Either set <code className="font-mono">RESEND_API_KEY</code> on the server or connect Gmail for server-relayed alert emails.
              </div>
              <button
                type="button"
                onClick={() => void onConnectGmail()}
                disabled={isConnectingGmail}
                className="shrink-0 px-3 py-2 rounded-lg bg-slate-900 dark:bg-white text-white dark:text-slate-900 font-semibold cursor-pointer disabled:opacity-60"
              >
                {isConnectingGmail ? 'Connecting...' : 'Connect Gmail Relay'}
              </button>
            </div>
          )}

          {/* Privacy Guarantee */}
          <div className="flex items-start gap-2.5 p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-300">
            <Lock className="w-4 h-4 shrink-0 mt-0.5 text-emerald-600 dark:text-emerald-400" />
            <div>
              <span className="font-semibold text-slate-800 dark:text-slate-100">
                Privacy-first payload:
              </span>{' '}
              Includes only sender/caller identifier, detection timestamp, confidence score, and warning reason.
              {preview.omittedMessageBody
                ? ' Original message contents are omitted by default.'
                : ' Brief excerpt included because you enabled it in Privacy Settings.'}
            </div>
          </div>

          {/* Email Preview Before Sending */}
          {wantsEmail && (
            <div className="space-y-3 border border-slate-200 dark:border-slate-800 rounded-xl p-4 bg-slate-50/60 dark:bg-slate-950/60">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                  <Mail className="w-3.5 h-3.5 text-indigo-500" />
                  <span>Alert Email Preview (Editable Before Sending)</span>
                </span>
                {hasVerifiedEmail && (
                  <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    To: {settings.alertEmail}
                  </span>
                )}
              </div>

              <div>
                <label
                  htmlFor="alert-preview-subject"
                  className="block text-[11px] font-semibold text-slate-600 dark:text-slate-400 mb-1"
                >
                  Subject
                </label>
                <input
                  id="alert-preview-subject"
                  type="text"
                  value={customSubject}
                  onChange={(e) => setCustomSubject(e.target.value)}
                  disabled={Boolean(lastOutcome)}
                  maxLength={220}
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                />
              </div>

              <div>
                <label
                  htmlFor="alert-preview-body"
                  className="block text-[11px] font-semibold text-slate-600 dark:text-slate-400 mb-1"
                >
                  Email Message Body
                </label>
                <textarea
                  id="alert-preview-body"
                  rows={6}
                  value={customTextBody}
                  onChange={(e) => setCustomTextBody(e.target.value)}
                  disabled={Boolean(lastOutcome)}
                  maxLength={4000}
                  className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                />
              </div>
            </div>
          )}

          {/* SMS Preview */}
          {wantsSms && (
            <div className="space-y-2 border border-slate-200 dark:border-slate-800 rounded-xl p-4 bg-slate-50/60 dark:bg-slate-950/60">
              <div className="flex items-center justify-between text-xs">
                <span className="font-bold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                  <Phone className="w-3.5 h-3.5 text-indigo-500" />
                  <span>Emergency Contact SMS Preview</span>
                </span>
                {hasVerifiedPhone && (
                  <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    To: {settings.contactName} ({maskPhoneNumber(settings.contactPhone)})
                  </span>
                )}
              </div>
              <pre className="whitespace-pre-wrap text-xs font-mono text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-3">
                {preview.smsBody}
              </pre>
            </div>
          )}
        </div>

        {/* Footer Actions */}
        <div className="px-5 py-4 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/90 flex flex-col-reverse sm:flex-row sm:items-center justify-end gap-2.5">
          <button
            type="button"
            onClick={onClose}
            disabled={isSending}
            className="min-h-[44px] px-4 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-xl transition-colors cursor-pointer"
          >
            {lastOutcome ? 'Close' : 'Cancel'}
          </button>

          {!lastOutcome && (
            <button
              type="button"
              disabled={!canConfirm}
              onClick={() =>
                void onConfirmSend({
                  channels: selectedChannel,
                  customSubject,
                  customTextBody,
                })
              }
              className="min-h-[44px] px-5 py-2 text-xs font-semibold text-white bg-rose-600 hover:bg-rose-700 disabled:opacity-50 disabled:cursor-not-allowed rounded-xl shadow-xs inline-flex items-center justify-center gap-2 transition-colors cursor-pointer"
            >
              {isSending ? (
                <>
                  <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                  <span>Sending Alert...</span>
                </>
              ) : (
                <>
                  <Send className="w-4 h-4" />
                  <span>Confirm &amp; Send Alert</span>
                </>
              )}
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
