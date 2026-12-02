import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  Clock,
  Info,
  Lock,
  Mail,
  MessageSquareWarning,
  Pencil,
  Phone,
  PhoneCall,
  Send,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Trash2,
  XCircle,
} from 'lucide-react';
import {
  EmergencyAlertChannel,
  EmergencyAlertLog,
  EmergencyAlertProviderStatus,
  EmergencyAlertSettings,
  EmergencyDeliveryStatus,
  EmergencyDetectionContext,
} from '../types';
import {
  confirmTargetVerification,
  isValidAlertEmail,
  isValidPhoneNumber,
  maskPhoneNumber,
  normalizePhoneNumber,
  screenMobileCallOrSms,
  startTargetVerification,
  VerificationStartResponse,
} from '../services/emergencyAlertService';

interface EmergencyAlertsViewProps {
  settings: EmergencyAlertSettings;
  logs: EmergencyAlertLog[];
  providers: EmergencyAlertProviderStatus | null;
  hasGmailToken: boolean;
  isConnectingGmail: boolean;
  onSaveSettings: (next: EmergencyAlertSettings) => Promise<void>;
  onConnectGmail: () => Promise<void>;
  onRequestAlert: (
    detection: EmergencyDetectionContext,
    channel: EmergencyAlertChannel
  ) => void;
  onDeleteLog: (logId: string) => Promise<void>;
  onClearLogs: () => Promise<void>;
  onOpenSmsScanner?: () => void;
}

const MOBILE_PRESETS: Array<{
  id: string;
  label: string;
  mode: 'call' | 'sms';
  sender: string;
  content: string;
}> = [
  {
    id: 'bank_otp_call',
    label: 'Bank OTP Scam Call',
    mode: 'call',
    sender: 'Unknown Caller (+1-876-555-0194)',
    content:
      'Urgent fraud department alert: unauthorized wire transfer detected on your bank account. Read back your 6-digit verification code OTP immediately to avoid account arrest.',
  },
  {
    id: 'parcel_smish',
    label: 'Delivery Smishing SMS',
    mode: 'sms',
    sender: '+1-900-555-0142',
    content:
      'USPS Package held at depot due to unpaid customs fee ($2.99). Verify your card immediately at https://bit.ly/3xParcelVerify before return.',
  },
  {
    id: 'legit_clinic',
    label: 'Clinic Reminder SMS',
    mode: 'sms',
    sender: 'City Dental Care',
    content:
      'Reminder: Your dental cleaning appointment is scheduled for Thursday at 2:30 PM. Reply C to confirm.',
  },
];

function StatusBadge({ status, label }: { status: EmergencyDeliveryStatus; label: string }) {
  if (status === 'not_requested') return null;
  if (status === 'sent') {
    return (
      <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">
        <CheckCircle2 className="w-3.5 h-3.5" />
        <span>{label}: Sent</span>
      </span>
    );
  }
  if (status === 'failed') {
    return (
      <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-rose-700 dark:text-rose-300">
        <XCircle className="w-3.5 h-3.5" />
        <span>{label}: Failed</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-amber-700 dark:text-amber-300">
      <Clock className="w-3.5 h-3.5" />
      <span>{label}: Awaiting Confirmation</span>
    </span>
  );
}

export const EmergencyAlertsView: React.FC<EmergencyAlertsViewProps> = ({
  settings,
  logs,
  providers,
  hasGmailToken,
  isConnectingGmail,
  onSaveSettings,
  onConnectGmail,
  onRequestAlert,
  onDeleteLog,
  onClearLogs,
  onOpenSmsScanner,
}) => {
  // Emergency contact form + verification state
  const [editingContact, setEditingContact] = useState(
    !settings.contactPhoneVerified
  );
  const [contactNameInput, setContactNameInput] = useState(settings.contactName);
  const [contactPhoneInput, setContactPhoneInput] = useState(settings.contactPhone);
  const [phoneChallenge, setPhoneChallenge] =
    useState<VerificationStartResponse | null>(null);
  const [phoneCodeInput, setPhoneCodeInput] = useState('');
  const [phoneBusy, setPhoneBusy] = useState(false);
  const [phoneError, setPhoneError] = useState<string | null>(null);

  // Alert email form + verification state
  const [editingEmail, setEditingEmail] = useState(!settings.alertEmailVerified);
  const [alertEmailInput, setAlertEmailInput] = useState(settings.alertEmail);
  const [emailChallenge, setEmailChallenge] =
    useState<VerificationStartResponse | null>(null);
  const [emailCodeInput, setEmailCodeInput] = useState('');
  const [emailBusy, setEmailBusy] = useState(false);
  const [emailError, setEmailError] = useState<string | null>(null);

  // Mobile Call/SMS Screener state
  const [screenMode, setScreenMode] = useState<'call' | 'sms'>('sms');
  const [screenSender, setScreenSender] = useState('');
  const [screenContent, setScreenContent] = useState('');
  const [screenResult, setScreenResult] = useState<{
    isLikelySpam: boolean;
    context: EmergencyDetectionContext;
    signals: string[];
  } | null>(null);

  const [savingPrefs, setSavingPrefs] = useState(false);

  useEffect(() => {
    setContactNameInput(settings.contactName);
    setContactPhoneInput(settings.contactPhone);
    if (settings.contactPhoneVerified) {
      setEditingContact(false);
    }
  }, [settings.contactName, settings.contactPhone, settings.contactPhoneVerified]);

  useEffect(() => {
    setAlertEmailInput(settings.alertEmail);
    if (settings.alertEmailVerified) {
      setEditingEmail(false);
    }
  }, [settings.alertEmail, settings.alertEmailVerified]);

  const handleConsentToggle = async (granted: boolean) => {
    setSavingPrefs(true);
    try {
      await onSaveSettings({
        ...settings,
        dataAccessConsentGranted: granted,
        dataAccessConsentAt: granted ? new Date().toISOString() : '',
      });
      if (!granted) {
        setScreenResult(null);
      }
    } finally {
      setSavingPrefs(false);
    }
  };

  const handleStartPhoneVerification = async (e: React.FormEvent) => {
    e.preventDefault();
    setPhoneError(null);
    if (!contactNameInput.trim()) {
      setPhoneError('Enter a name for your emergency contact.');
      return;
    }
    if (!isValidPhoneNumber(contactPhoneInput)) {
      setPhoneError('Enter a valid phone number including country/area code (7–15 digits).');
      return;
    }
    setPhoneBusy(true);
    try {
      const normalized = normalizePhoneNumber(contactPhoneInput);
      const challenge = await startTargetVerification('phone', normalized);
      setPhoneChallenge(challenge);
      setPhoneCodeInput('');
    } catch (err) {
      setPhoneError(
        err instanceof Error ? err.message : 'Unable to start phone verification.'
      );
    } finally {
      setPhoneBusy(false);
    }
  };

  const handleConfirmPhoneVerification = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!phoneChallenge) return;
    setPhoneError(null);
    setPhoneBusy(true);
    try {
      const confirmed = await confirmTargetVerification(
        phoneChallenge.challengeToken,
        phoneCodeInput.trim()
      );
      await onSaveSettings({
        ...settings,
        contactName: contactNameInput.trim(),
        contactPhone: confirmed.target,
        contactPhoneVerified: true,
        contactPhoneVerifiedAt: confirmed.verifiedAt,
      });
      setPhoneChallenge(null);
      setPhoneCodeInput('');
      setEditingContact(false);
    } catch (err) {
      setPhoneError(
        err instanceof Error ? err.message : 'Phone verification code failed.'
      );
    } finally {
      setPhoneBusy(false);
    }
  };

  const handleRemoveEmergencyContact = async () => {
    setPhoneError(null);
    setPhoneChallenge(null);
    setPhoneBusy(true);
    try {
      await onSaveSettings({
        ...settings,
        contactName: '',
        contactPhone: '',
        contactPhoneVerified: false,
        contactPhoneVerifiedAt: '',
      });
      setContactNameInput('');
      setContactPhoneInput('');
      setEditingContact(true);
    } finally {
      setPhoneBusy(false);
    }
  };

  const handleStartEmailVerification = async (e: React.FormEvent) => {
    e.preventDefault();
    setEmailError(null);
    if (!isValidAlertEmail(alertEmailInput)) {
      setEmailError('Enter a valid email address.');
      return;
    }
    setEmailBusy(true);
    try {
      const challenge = await startTargetVerification(
        'email',
        alertEmailInput.trim().toLowerCase()
      );
      setEmailChallenge(challenge);
      setEmailCodeInput('');
    } catch (err) {
      setEmailError(
        err instanceof Error ? err.message : 'Unable to start email verification.'
      );
    } finally {
      setEmailBusy(false);
    }
  };

  const handleConfirmEmailVerification = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!emailChallenge) return;
    setEmailError(null);
    setEmailBusy(true);
    try {
      const confirmed = await confirmTargetVerification(
        emailChallenge.challengeToken,
        emailCodeInput.trim()
      );
      await onSaveSettings({
        ...settings,
        alertEmail: confirmed.target,
        alertEmailVerified: true,
        alertEmailVerifiedAt: confirmed.verifiedAt,
      });
      setEmailChallenge(null);
      setEmailCodeInput('');
      setEditingEmail(false);
    } catch (err) {
      setEmailError(
        err instanceof Error ? err.message : 'Email verification code failed.'
      );
    } finally {
      setEmailBusy(false);
    }
  };

  const handleRemoveAlertEmail = async () => {
    setEmailError(null);
    setEmailChallenge(null);
    setEmailBusy(true);
    try {
      await onSaveSettings({
        ...settings,
        alertEmail: '',
        alertEmailVerified: false,
        alertEmailVerifiedAt: '',
      });
      setAlertEmailInput('');
      setEditingEmail(true);
    } finally {
      setEmailBusy(false);
    }
  };

  const handleRunScreen = (e: React.FormEvent) => {
    e.preventDefault();
    if (!settings.dataAccessConsentGranted) return;
    if (!screenSender.trim() && !screenContent.trim()) return;
    const screened = screenMobileCallOrSms({
      mode: screenMode,
      senderOrNumber: screenSender,
      content: screenContent,
    });
    setScreenResult(screened);
  };

  const latestLogForScreened = screenResult
    ? logs.find((l) => l.detectionId === screenResult.context.detectionId)
    : undefined;

  return (
    <div className="space-y-6">
      {/* Browser Limitations & Privacy Consent Banner */}
      <section
        aria-label="Privacy permissions and mobile browser capabilities"
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
      >
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="w-10 h-10 rounded-xl bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 flex items-center justify-center shrink-0">
              <Lock className="w-5 h-5" />
            </div>
            <div className="space-y-1">
              <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                Call &amp; Message Privacy Permission
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                Before screening incoming call or SMS details, please confirm consent. Only minimal detection metadata (caller/sender identifier, detection timestamp, confidence score, and warning reason) is stored or shared.{' '}
                <strong>Message contents are excluded from alerts by default.</strong>
              </p>
            </div>
          </div>

          <button
            type="button"
            disabled={savingPrefs}
            onClick={() => void handleConsentToggle(!settings.dataAccessConsentGranted)}
            className={`min-h-[44px] px-4 py-2 rounded-xl text-xs font-semibold shrink-0 transition-colors cursor-pointer ${
              settings.dataAccessConsentGranted
                ? 'bg-emerald-600 hover:bg-emerald-700 text-white'
                : 'bg-indigo-600 hover:bg-indigo-700 text-white'
            }`}
          >
            {settings.dataAccessConsentGranted
              ? 'Permission Granted (Revoke)'
              : 'Grant Screening Permission'}
          </button>
        </div>

        <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-300 flex items-start gap-2.5">
          <Info className="w-4 h-4 text-sky-500 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <div className="font-semibold text-slate-800 dark:text-slate-100">
              Mobile Web Browser Limitations &amp; Companion Integration
            </div>
            <p className="leading-relaxed">
              Standard web browsers cannot silently access your phone&apos;s native call log, intercept carrier SMS messages in the background, or send carrier SMS directly. Use the <strong>Call &amp; SMS Screener</strong> below to paste/check suspicious calls or texts; server-side alerts use{' '}
              <code className="font-mono text-[11px]">Twilio SMS</code> (
              {providers?.twilioConfigured ? 'Configured' : 'Unset — mobile sms: quick-launch fallback enabled'}) and{' '}
              <code className="font-mono text-[11px]">Resend / Gmail Relay</code> (
              {providers?.resendConfigured || hasGmailToken ? 'Ready' : 'Connect Gmail or configure RESEND_API_KEY'}).
            </p>
          </div>
        </div>
      </section>

      {/* Mobile Call & SMS Threat Screener */}
      <section
        aria-label="Mobile call and SMS threat screener"
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 dark:border-slate-800 pb-4">
          <div className="flex items-center gap-2.5">
            <Smartphone className="w-4 h-4 text-indigo-500" />
            <div>
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                Mobile Call &amp; Message Threat Screener
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Screen suspicious phone calls or text messages and choose whether to alert your emergency contact or email.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {MOBILE_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                disabled={!settings.dataAccessConsentGranted}
                onClick={() => {
                  setScreenMode(preset.mode);
                  setScreenSender(preset.sender);
                  setScreenContent(preset.content);
                }}
                className="min-h-[36px] px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-[11px] font-medium text-slate-700 dark:text-slate-200 disabled:opacity-40 cursor-pointer"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        {!settings.dataAccessConsentGranted ? (
          <div className="p-4 rounded-xl border border-dashed border-slate-300 dark:border-slate-700 text-center text-xs text-slate-500 dark:text-slate-400">
            Grant screening permission above to analyze call numbers or SMS messages.
          </div>
        ) : (
          <form onSubmit={handleRunScreen} className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="grid grid-cols-2 gap-2 max-w-xs flex-1">
                <button
                  type="button"
                  onClick={() => setScreenMode('sms')}
                  className={`min-h-[44px] px-3 py-2 rounded-xl border text-xs font-semibold flex items-center justify-center gap-2 cursor-pointer ${
                    screenMode === 'sms'
                      ? 'border-indigo-600 bg-indigo-50 dark:bg-indigo-950/50 text-indigo-700 dark:text-indigo-300'
                      : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300'
                  }`}
                >
                  <MessageSquareWarning className="w-4 h-4" />
                  <span>SMS / Text</span>
                </button>
                <button
                  type="button"
                  onClick={() => setScreenMode('call')}
                  className={`min-h-[44px] px-3 py-2 rounded-xl border text-xs font-semibold flex items-center justify-center gap-2 cursor-pointer ${
                    screenMode === 'call'
                      ? 'border-indigo-600 bg-indigo-50 dark:bg-indigo-950/50 text-indigo-700 dark:text-indigo-300'
                      : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300'
                  }`}
                >
                  <PhoneCall className="w-4 h-4" />
                  <span>Phone Call</span>
                </button>
              </div>

              {screenMode === 'sms' && onOpenSmsScanner && (
                <button
                  type="button"
                  onClick={onOpenSmsScanner}
                  className="min-h-[40px] px-3 py-1.5 rounded-xl border border-indigo-200 dark:border-indigo-800 bg-indigo-50/70 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300 text-xs font-semibold hover:bg-indigo-100 dark:hover:bg-indigo-950/70 cursor-pointer"
                >
                  Open Full SMS Messenger
                </button>
              )}
            </div>

            {screenMode === 'sms' ? (
              <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950 overflow-hidden">
                {/* Compact SMS Messenger Box Header */}
                <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0 flex-1">
                    <div className="w-8 h-8 rounded-full bg-indigo-100 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 flex items-center justify-center shrink-0">
                      <MessageSquareWarning className="w-4 h-4" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <label htmlFor="screener-sender" className="sr-only">
                        Sender Number or Shortcode
                      </label>
                      <input
                        id="screener-sender"
                        type="text"
                        value={screenSender}
                        onChange={(e) => setScreenSender(e.target.value)}
                        placeholder="Sender number or shortcode (e.g., +1-900-555-0142)"
                        className="w-full text-xs font-mono font-bold text-slate-900 dark:text-white bg-transparent border-b border-slate-200 dark:border-slate-800 focus:border-indigo-500 focus:outline-none py-1"
                      />
                    </div>
                  </div>
                  <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400 shrink-0">
                    SMS Messenger Box
                  </span>
                </div>

                {/* Live SMS Bubble Preview */}
                <div className="p-4 space-y-2 min-h-[96px]">
                  {screenContent.trim() ? (
                    <div className="flex justify-start">
                      <div className="max-w-[90%] px-3.5 py-2.5 rounded-2xl rounded-bl-sm bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 shadow-xs space-y-1">
                        <div className="text-[10px] font-mono text-slate-400">
                          {screenSender.trim() || 'Incoming SMS'}
                        </div>
                        <p className="text-xs text-slate-800 dark:text-slate-100 whitespace-pre-wrap break-words leading-relaxed">
                          {screenContent}
                        </p>
                      </div>
                    </div>
                  ) : (
                    <div className="py-4 text-center text-xs text-slate-400 dark:text-slate-500">
                      Incoming SMS bubble preview appears here as you type or choose a preset above.
                    </div>
                  )}
                </div>

                {/* Messenger Composer Footer */}
                <div className="p-3 border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col sm:flex-row items-stretch sm:items-end gap-2">
                  <div className="flex-1">
                    <label htmlFor="screener-content" className="sr-only">
                      Message Text
                    </label>
                    <textarea
                      id="screener-content"
                      rows={2}
                      value={screenContent}
                      onChange={(e) => setScreenContent(e.target.value)}
                      placeholder="Type or paste incoming SMS message into the messenger box..."
                      className="w-full resize-none px-3 py-2 text-xs rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                    />
                  </div>
                  <button
                    type="submit"
                    className="min-h-[44px] px-5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold inline-flex items-center justify-center gap-2 cursor-pointer shrink-0"
                  >
                    <Send className="w-4 h-4" />
                    <span>Screen SMS</span>
                  </button>
                </div>
              </div>
            ) : (
              <>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label
                      htmlFor="screener-sender"
                      className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1"
                    >
                      Caller Number / Caller ID
                    </label>
                    <input
                      id="screener-sender"
                      type="text"
                      value={screenSender}
                      onChange={(e) => setScreenSender(e.target.value)}
                      placeholder="e.g., +1-876-555-0194 or Unknown"
                      className="w-full min-h-[44px] px-3 py-2 text-xs rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="screener-content"
                      className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1"
                    >
                      Call Summary / Transcript
                    </label>
                    <input
                      id="screener-content"
                      type="text"
                      value={screenContent}
                      onChange={(e) => setScreenContent(e.target.value)}
                      placeholder="Paste suspicious call summary..."
                      className="w-full min-h-[44px] px-3 py-2 text-xs rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                    />
                  </div>
                </div>

                <button
                  type="submit"
                  className="min-h-[44px] px-5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold inline-flex items-center gap-2 cursor-pointer"
                >
                  <ShieldAlert className="w-4 h-4" />
                  <span>Screen for Spam &amp; Scams</span>
                </button>
              </>
            )}
          </form>
        )}

        {/* Screener Warning Result */}
        {screenResult && (
          <div
            role="status"
            className={`p-4 rounded-xl border space-y-3 ${
              screenResult.isLikelySpam
                ? 'bg-rose-50/80 dark:bg-rose-950/30 border-rose-200 dark:border-rose-800'
                : 'bg-emerald-50/80 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-800'
            }`}
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                {screenResult.isLikelySpam ? (
                  <AlertTriangle className="w-5 h-5 text-rose-600 dark:text-rose-400 shrink-0" />
                ) : (
                  <ShieldCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                )}
                <div>
                  <div className="text-sm font-bold text-slate-900 dark:text-white">
                    {screenResult.context.detectionResult} · Confidence{' '}
                    <span className="font-mono">{screenResult.context.confidenceScore}%</span>
                  </div>
                  <div className="text-xs text-slate-600 dark:text-slate-300">
                    Source: <span className="font-mono">{screenResult.context.senderOrCaller}</span> · Risk Score{' '}
                    <span className="font-mono">{screenResult.context.spamScore}%</span>
                  </div>
                </div>
              </div>

              {latestLogForScreened && (
                <div className="flex flex-wrap items-center gap-3">
                  <StatusBadge status={latestLogForScreened.smsStatus} label="SMS" />
                  <StatusBadge status={latestLogForScreened.emailStatus} label="Email" />
                </div>
              )}
            </div>

            <p className="text-xs text-slate-700 dark:text-slate-300">
              <strong>Why flagged:</strong> {screenResult.context.reason}
            </p>

            {screenResult.isLikelySpam && (
              <div className="pt-2 border-t border-rose-200/70 dark:border-rose-800/60 flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold text-rose-900 dark:text-rose-200 mr-1">
                  Alert Options:
                </span>
                <button
                  type="button"
                  onClick={() => onRequestAlert(screenResult.context, 'emergency_contact')}
                  className="min-h-[44px] px-3.5 py-2 rounded-xl bg-white dark:bg-slate-900 border border-rose-300 dark:border-rose-700 text-rose-700 dark:text-rose-300 text-xs font-semibold inline-flex items-center gap-1.5 hover:bg-rose-50 dark:hover:bg-rose-950/60 cursor-pointer"
                >
                  <Phone className="w-3.5 h-3.5" />
                  <span>Alert Emergency Contact</span>
                </button>
                <button
                  type="button"
                  onClick={() => onRequestAlert(screenResult.context, 'email')}
                  className="min-h-[44px] px-3.5 py-2 rounded-xl bg-white dark:bg-slate-900 border border-rose-300 dark:border-rose-700 text-rose-700 dark:text-rose-300 text-xs font-semibold inline-flex items-center gap-1.5 hover:bg-rose-50 dark:hover:bg-rose-950/60 cursor-pointer"
                >
                  <Mail className="w-3.5 h-3.5" />
                  <span>Send Email Notification</span>
                </button>
                <button
                  type="button"
                  onClick={() => onRequestAlert(screenResult.context, 'both')}
                  className="min-h-[44px] px-3.5 py-2 rounded-xl bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Send className="w-3.5 h-3.5" />
                  <span>Alert Both</span>
                </button>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Emergency Contact & Email Alert Settings Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Emergency Contact Form */}
        <section
          aria-label="Emergency contact settings"
          className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
        >
          <div className="flex items-start justify-between gap-2 border-b border-slate-100 dark:border-slate-800 pb-3.5">
            <div className="flex items-center gap-2.5">
              <Phone className="w-4 h-4 text-indigo-500" />
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                  Trusted Emergency Contact
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Phone verification is required before saving an emergency contact.
                </p>
              </div>
            </div>
            {settings.contactPhoneVerified && !editingContact && (
              <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-600 dark:text-emerald-400">
                <CheckCircle2 className="w-4 h-4" />
                <span>Verified</span>
              </span>
            )}
          </div>

          {settings.contactPhoneVerified && !editingContact ? (
            <div className="space-y-4">
              <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1.5 text-xs">
                <div className="font-bold text-slate-900 dark:text-white text-sm">
                  {settings.contactName}
                </div>
                <div className="font-mono text-slate-600 dark:text-slate-300">
                  {maskPhoneNumber(settings.contactPhone)} ({settings.contactPhone})
                </div>
                <div className="text-[11px] text-emerald-600 dark:text-emerald-400">
                  Verified on {new Date(settings.contactPhoneVerifiedAt || Date.now()).toLocaleDateString()}
                </div>
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => setEditingContact(true)}
                  className="min-h-[44px] px-3.5 py-2 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Pencil className="w-3.5 h-3.5" />
                  <span>Edit Contact</span>
                </button>
                <button
                  type="button"
                  disabled={phoneBusy}
                  onClick={() => void handleRemoveEmergencyContact()}
                  className="min-h-[44px] px-3.5 py-2 rounded-xl border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/40 hover:bg-rose-100 dark:hover:bg-rose-950/70 text-xs font-semibold text-rose-700 dark:text-rose-300 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Delete Contact</span>
                </button>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              {!phoneChallenge ? (
                <form onSubmit={handleStartPhoneVerification} className="space-y-3">
                  <div>
                    <label
                      htmlFor="emergency-contact-name"
                      className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1"
                    >
                      Contact Name
                    </label>
                    <input
                      id="emergency-contact-name"
                      type="text"
                      value={contactNameInput}
                      onChange={(e) => setContactNameInput(e.target.value)}
                      maxLength={100}
                      placeholder="e.g., Jordan Rivera"
                      className="w-full min-h-[44px] px-3 py-2 text-xs rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="emergency-contact-phone"
                      className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1"
                    >
                      Mobile Phone Number (with country code)
                    </label>
                    <input
                      id="emergency-contact-phone"
                      type="tel"
                      value={contactPhoneInput}
                      onChange={(e) => setContactPhoneInput(e.target.value)}
                      maxLength={32}
                      placeholder="e.g., +1 415 555 0198"
                      className="w-full min-h-[44px] px-3 py-2 text-xs rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                    />
                  </div>

                  {phoneError && (
                    <p role="alert" className="text-xs text-rose-600 dark:text-rose-400">
                      {phoneError}
                    </p>
                  )}

                  <div className="flex flex-wrap gap-2">
                    <button
                      type="submit"
                      disabled={phoneBusy}
                      className="min-h-[44px] px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
                    >
                      {phoneBusy ? 'Sending Code...' : 'Verify Number to Save'}
                    </button>
                    {settings.contactPhoneVerified && (
                      <button
                        type="button"
                        onClick={() => {
                          setEditingContact(false);
                          setPhoneError(null);
                        }}
                        className="min-h-[44px] px-4 py-2 rounded-xl border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-600 dark:text-slate-300 cursor-pointer"
                      >
                        Cancel
                      </button>
                    )}
                  </div>
                </form>
              ) : (
                <form onSubmit={handleConfirmPhoneVerification} className="space-y-3">
                  <div className="p-3 rounded-xl bg-indigo-50 dark:bg-indigo-950/40 border border-indigo-200 dark:border-indigo-800 text-xs text-indigo-900 dark:text-indigo-200 space-y-1">
                    <div className="font-bold">
                      Verify {phoneChallenge.maskedTarget} ({phoneChallenge.provider})
                    </div>
                    {phoneChallenge.previewCode && (
                      <div>
                        Challenge Code:{' '}
                        <code className="font-mono font-bold text-sm px-1.5 py-0.5 rounded bg-white dark:bg-slate-900">
                          {phoneChallenge.previewCode}
                        </code>
                      </div>
                    )}
                    {phoneChallenge.note && (
                      <p className="text-[11px] opacity-85">{phoneChallenge.note}</p>
                    )}
                  </div>

                  <div>
                    <label
                      htmlFor="phone-verify-code"
                      className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1"
                    >
                      Enter 6-Digit Verification Code
                    </label>
                    <input
                      id="phone-verify-code"
                      type="text"
                      inputMode="numeric"
                      maxLength={6}
                      value={phoneCodeInput}
                      onChange={(e) => setPhoneCodeInput(e.target.value.replace(/\D/g, ''))}
                      placeholder="123456"
                      className="w-full min-h-[44px] px-3 py-2 text-sm font-mono tracking-widest rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                    />
                  </div>

                  {phoneError && (
                    <p role="alert" className="text-xs text-rose-600 dark:text-rose-400">
                      {phoneError}
                    </p>
                  )}

                  <div className="flex flex-wrap gap-2">
                    <button
                      type="submit"
                      disabled={phoneBusy || phoneCodeInput.length !== 6}
                      className="min-h-[44px] px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
                    >
                      {phoneBusy ? 'Confirming...' : 'Confirm & Save Contact'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setPhoneChallenge(null)}
                      className="min-h-[44px] px-4 py-2 rounded-xl border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-600 dark:text-slate-300 cursor-pointer"
                    >
                      Back
                    </button>
                  </div>
                </form>
              )}
            </div>
          )}
        </section>

        {/* Alert Email Form */}
        <section
          aria-label="Alert email settings"
          className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
        >
          <div className="flex items-start justify-between gap-2 border-b border-slate-100 dark:border-slate-800 pb-3.5">
            <div className="flex items-center gap-2.5">
              <Mail className="w-4 h-4 text-indigo-500" />
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                  Verified Alert Email Address
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Sent securely through the server email service with pre-send preview.
                </p>
              </div>
            </div>
            {settings.alertEmailVerified && !editingEmail && (
              <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-600 dark:text-emerald-400">
                <CheckCircle2 className="w-4 h-4" />
                <span>Verified</span>
              </span>
            )}
          </div>

          {settings.alertEmailVerified && !editingEmail ? (
            <div className="space-y-4">
              <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1.5 text-xs">
                <div className="font-mono font-bold text-slate-900 dark:text-white text-sm break-all">
                  {settings.alertEmail}
                </div>
                <div className="text-[11px] text-emerald-600 dark:text-emerald-400">
                  Verified on {new Date(settings.alertEmailVerifiedAt || Date.now()).toLocaleDateString()}
                </div>
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => setEditingEmail(true)}
                  className="min-h-[44px] px-3.5 py-2 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Pencil className="w-3.5 h-3.5" />
                  <span>Change Email</span>
                </button>
                <button
                  type="button"
                  disabled={emailBusy}
                  onClick={() => void handleRemoveAlertEmail()}
                  className="min-h-[44px] px-3.5 py-2 rounded-xl border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/40 hover:bg-rose-100 dark:hover:bg-rose-950/70 text-xs font-semibold text-rose-700 dark:text-rose-300 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Remove Email</span>
                </button>
                {!providers?.resendConfigured && !hasGmailToken && (
                  <button
                    type="button"
                    disabled={isConnectingGmail}
                    onClick={() => void onConnectGmail()}
                    className="min-h-[44px] px-3.5 py-2 rounded-xl bg-slate-900 dark:bg-white text-white dark:text-slate-900 text-xs font-semibold cursor-pointer"
                  >
                    {isConnectingGmail ? 'Connecting...' : 'Connect Gmail Relay'}
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              {!emailChallenge ? (
                <form onSubmit={handleStartEmailVerification} className="space-y-3">
                  <div>
                    <label
                      htmlFor="alert-email-input"
                      className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1"
                    >
                      Alert Email Address
                    </label>
                    <input
                      id="alert-email-input"
                      type="email"
                      value={alertEmailInput}
                      onChange={(e) => setAlertEmailInput(e.target.value)}
                      maxLength={254}
                      placeholder="security-contact@example.com"
                      className="w-full min-h-[44px] px-3 py-2 text-xs rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                    />
                  </div>

                  {emailError && (
                    <p role="alert" className="text-xs text-rose-600 dark:text-rose-400">
                      {emailError}
                    </p>
                  )}

                  <div className="flex flex-wrap gap-2">
                    <button
                      type="submit"
                      disabled={emailBusy}
                      className="min-h-[44px] px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
                    >
                      {emailBusy ? 'Sending Code...' : 'Verify Email to Save'}
                    </button>
                    {settings.alertEmailVerified && (
                      <button
                        type="button"
                        onClick={() => {
                          setEditingEmail(false);
                          setEmailError(null);
                        }}
                        className="min-h-[44px] px-4 py-2 rounded-xl border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-600 dark:text-slate-300 cursor-pointer"
                      >
                        Cancel
                      </button>
                    )}
                  </div>
                </form>
              ) : (
                <form onSubmit={handleConfirmEmailVerification} className="space-y-3">
                  <div className="p-3 rounded-xl bg-indigo-50 dark:bg-indigo-950/40 border border-indigo-200 dark:border-indigo-800 text-xs text-indigo-900 dark:text-indigo-200 space-y-1">
                    <div className="font-bold">
                      Verify {emailChallenge.maskedTarget} ({emailChallenge.provider})
                    </div>
                    {emailChallenge.previewCode && (
                      <div>
                        Challenge Code:{' '}
                        <code className="font-mono font-bold text-sm px-1.5 py-0.5 rounded bg-white dark:bg-slate-900">
                          {emailChallenge.previewCode}
                        </code>
                      </div>
                    )}
                    {emailChallenge.note && (
                      <p className="text-[11px] opacity-85">{emailChallenge.note}</p>
                    )}
                  </div>

                  <div>
                    <label
                      htmlFor="email-verify-code"
                      className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1"
                    >
                      Enter 6-Digit Verification Code
                    </label>
                    <input
                      id="email-verify-code"
                      type="text"
                      inputMode="numeric"
                      maxLength={6}
                      value={emailCodeInput}
                      onChange={(e) => setEmailCodeInput(e.target.value.replace(/\D/g, ''))}
                      placeholder="123456"
                      className="w-full min-h-[44px] px-3 py-2 text-sm font-mono tracking-widest rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                    />
                  </div>

                  {emailError && (
                    <p role="alert" className="text-xs text-rose-600 dark:text-rose-400">
                      {emailError}
                    </p>
                  )}

                  <div className="flex flex-wrap gap-2">
                    <button
                      type="submit"
                      disabled={emailBusy || emailCodeInput.length !== 6}
                      className="min-h-[44px] px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
                    >
                      {emailBusy ? 'Confirming...' : 'Confirm & Save Email'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setEmailChallenge(null)}
                      className="min-h-[44px] px-4 py-2 rounded-xl border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-600 dark:text-slate-300 cursor-pointer"
                    >
                      Back
                    </button>
                  </div>
                </form>
              )}
            </div>
          )}
        </section>
      </div>

      {/* Alert Automation & Privacy Controls */}
      <section
        aria-label="Alert automation and privacy controls"
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
      >
        <div className="flex items-center gap-2.5 border-b border-slate-100 dark:border-slate-800 pb-3.5">
          <Bell className="w-4 h-4 text-indigo-500" />
          <div>
            <h3 className="text-sm font-bold text-slate-900 dark:text-white">
              Alert Behavior &amp; Privacy Controls
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Alerts always require manual confirmation unless you explicitly turn on Automatic Alerting below.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <label className="flex items-start gap-3 p-3.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950 cursor-pointer">
            <input
              type="checkbox"
              checked={settings.alertsEnabled}
              onChange={(e) =>
                void onSaveSettings({ ...settings, alertsEnabled: e.target.checked })
              }
              className="mt-0.5 w-4 h-4 accent-indigo-600 cursor-pointer"
            />
            <div className="text-xs">
              <div className="font-bold text-slate-900 dark:text-white">
                Enable Emergency &amp; Email Alerts
              </div>
              <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                Turn off anytime to pause all alert prompts and deliveries.
              </div>
            </div>
          </label>

          <label className="flex items-start gap-3 p-3.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950 cursor-pointer">
            <input
              type="checkbox"
              checked={settings.autoAlertEnabled}
              onChange={(e) =>
                void onSaveSettings({ ...settings, autoAlertEnabled: e.target.checked })
              }
              className="mt-0.5 w-4 h-4 accent-rose-600 cursor-pointer"
            />
            <div className="text-xs">
              <div className="font-bold text-slate-900 dark:text-white">
                Auto-Send High-Confidence Alerts
              </div>
              <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                Off by default. When enabled, sends automatically only at ≥{' '}
                {settings.autoAlertMinConfidence}% confidence.
              </div>
            </div>
          </label>

          <label className="flex items-start gap-3 p-3.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950 cursor-pointer">
            <input
              type="checkbox"
              checked={settings.includeMessageExcerpt}
              onChange={(e) =>
                void onSaveSettings({
                  ...settings,
                  includeMessageExcerpt: e.target.checked,
                })
              }
              className="mt-0.5 w-4 h-4 accent-indigo-600 cursor-pointer"
            />
            <div className="text-xs">
              <div className="font-bold text-slate-900 dark:text-white">
                Include Brief Excerpt (Opt-In)
              </div>
              <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                Off by default so message bodies are never included in alerts.
              </div>
            </div>
          </label>
        </div>

        {settings.autoAlertEnabled && (
          <div className="p-3.5 rounded-xl border border-amber-200 dark:border-amber-800 bg-amber-50/70 dark:bg-amber-950/30 grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <div>
              <label
                htmlFor="auto-alert-channel"
                className="block font-semibold text-slate-800 dark:text-slate-200 mb-1"
              >
                Automatic Alert Target
              </label>
              <select
                id="auto-alert-channel"
                value={
                  settings.defaultAlertChannel === 'ask_each_time'
                    ? 'email'
                    : settings.defaultAlertChannel
                }
                onChange={(e) =>
                  void onSaveSettings({
                    ...settings,
                    defaultAlertChannel: e.target.value as EmergencyAlertChannel,
                  })
                }
                className="w-full min-h-[40px] px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
              >
                <option value="emergency_contact">Emergency Contact Only</option>
                <option value="email">Verified Email Only</option>
                <option value="both">Both Emergency Contact &amp; Email</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="auto-alert-confidence"
                className="block font-semibold text-slate-800 dark:text-slate-200 mb-1"
              >
                Minimum Confidence Threshold ({settings.autoAlertMinConfidence}%)
              </label>
              <input
                id="auto-alert-confidence"
                type="range"
                min={60}
                max={95}
                step={5}
                value={settings.autoAlertMinConfidence}
                onChange={(e) =>
                  void onSaveSettings({
                    ...settings,
                    autoAlertMinConfidence: Number(e.target.value),
                  })
                }
                className="w-full accent-rose-600 cursor-pointer mt-2"
              />
            </div>
          </div>
        )}
      </section>

      {/* Alert Delivery History */}
      <section
        aria-label="Emergency alert history"
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 dark:border-slate-800 pb-3.5">
          <div>
            <h3 className="text-sm font-bold text-slate-900 dark:text-white">
              Emergency Alert History
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Review sent, failed, or pending alert notifications and remove records anytime.
            </p>
          </div>
          {logs.length > 0 && (
            <button
              type="button"
              onClick={() => void onClearLogs()}
              className="min-h-[40px] px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 self-start sm:self-auto cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Clear History</span>
            </button>
          )}
        </div>

        {logs.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-500 dark:text-slate-400">
            No emergency contact or email alerts have been triggered yet.
          </div>
        ) : (
          <div className="space-y-3">
            {logs.map((item) => (
              <div
                key={item.id}
                className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950 flex flex-col sm:flex-row sm:items-start justify-between gap-3"
              >
                <div className="space-y-1.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-bold text-slate-900 dark:text-white">
                      {item.detectionResult} ({item.confidenceScore}% confidence)
                    </span>
                    <span className="text-slate-400">·</span>
                    <span className="font-mono text-slate-600 dark:text-slate-300 truncate">
                      {item.senderOrCaller}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    {new Date(item.createdAtIso).toLocaleString()} · {item.reason}
                  </div>
                  <div className="flex flex-wrap items-center gap-3 pt-1">
                    <StatusBadge status={item.smsStatus} label="Emergency SMS" />
                    <StatusBadge status={item.emailStatus} label="Email Alert" />
                  </div>
                  {(item.smsError || item.emailError) && (
                    <div className="text-[11px] text-rose-600 dark:text-rose-400">
                      {item.smsError || item.emailError}
                    </div>
                  )}
                </div>

                <button
                  type="button"
                  onClick={() => void onDeleteLog(item.id)}
                  aria-label="Delete alert history entry"
                  className="min-w-[40px] min-h-[40px] px-2.5 py-1.5 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/40 self-end sm:self-start cursor-pointer"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
};
