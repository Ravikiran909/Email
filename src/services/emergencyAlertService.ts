import { auth, getGmailAccessToken } from '../firebase';
import {
  EmergencyAlertChannel,
  EmergencyAlertProviderStatus,
  EmergencyAlertSettings,
  EmergencyDetectionContext,
  PredictionResult,
} from '../types';
import { runSpamAnalysis } from './spamAnalysisService';

export function createDefaultEmergencyAlertSettings(userId: string): EmergencyAlertSettings {
  return {
    id: 'emergencyConfig',
    userId,
    alertsEnabled: true,
    autoAlertEnabled: false, // Never send automatically unless explicitly enabled
    autoAlertMinConfidence: 80,
    defaultAlertChannel: 'ask_each_time',
    includeMessageExcerpt: false, // Omit message contents by default for privacy
    dataAccessConsentGranted: false,
    dataAccessConsentAt: '',
    contactName: '',
    contactPhone: '',
    contactPhoneVerified: false,
    contactPhoneVerifiedAt: '',
    alertEmail: '',
    alertEmailVerified: false,
    alertEmailVerifiedAt: '',
  };
}

export function normalizePhoneNumber(raw: string): string {
  const trimmed = raw.trim();
  const digits = trimmed.replace(/\D/g, '');
  if (digits.length < 7 || digits.length > 15) return '';
  return `+${digits}`;
}

export function isValidPhoneNumber(raw: string): boolean {
  return normalizePhoneNumber(raw).length >= 8;
}

export function isValidAlertEmail(raw: string): boolean {
  const trimmed = raw.trim();
  return /^[^\s@<>()\[\]]+@[^\s@<>()\[\]]+\.[^\s@<>()\[\]]{2,}$/.test(trimmed) && trimmed.length <= 254;
}

export function maskPhoneNumber(phone: string): string {
  const trimmed = phone.trim();
  if (!trimmed) return '';
  if (trimmed.length <= 4) return '••••';
  return `${trimmed.slice(0, 3)}••••${trimmed.slice(-4)}`;
}

export interface ComposedEmergencyAlertPreview {
  subject: string;
  textBody: string;
  smsBody: string;
  omittedMessageBody: boolean;
}

export function composeEmergencyAlertPreview(
  detection: EmergencyDetectionContext,
  settings: EmergencyAlertSettings
): ComposedEmergencyAlertPreview {
  const includeExcerpt = Boolean(settings.includeMessageExcerpt && detection.excerpt?.trim());
  const safeExcerpt = includeExcerpt ? detection.excerpt!.trim().slice(0, 140) : '';
  const contactLabel = settings.contactName.trim() || 'Trusted Contact';
  const detectedAtFormatted = new Date(detection.detectedAt).toLocaleString();

  const subject = `[CyberShield Alert] ${detection.detectionResult} (${detection.confidenceScore}% confidence) — ${detection.senderOrCaller}`.slice(
    0,
    220
  );

  const textBody = [
    'CyberShield Security Alert',
    '',
    `Detection Result: ${detection.detectionResult}`,
    `Confidence Level: ${detection.confidenceScore}% (Threat Score: ${detection.spamScore}%)`,
    `Sender / Caller: ${detection.senderOrCaller}`,
    `Detection Time: ${detectedAtFormatted}`,
    `Reason for Warning: ${detection.reason}`,
    '',
    includeExcerpt
      ? `Optional Excerpt: "${safeExcerpt}"`
      : 'Privacy Notice: Original call/message contents were excluded by default.',
  ].join('\n');

  const smsBody = [
    `[CyberShield Security Alert for ${contactLabel}]`,
    `Warning: ${detection.detectionResult} (${detection.confidenceScore}% confidence / ${detection.spamScore}% risk)`,
    `Source: ${detection.senderOrCaller}`,
    `Time: ${detectedAtFormatted}`,
    `Reason: ${detection.reason}`,
    ...(includeExcerpt ? [`Excerpt: "${safeExcerpt}"`] : []),
  ].join('\n');

  return {
    subject,
    textBody,
    smsBody,
    omittedMessageBody: !includeExcerpt,
  };
}

async function getAuthHeaders(includeGmailToken = false): Promise<Record<string, string>> {
  const currentUser = auth.currentUser;
  if (!currentUser) {
    throw new Error('Sign in required before performing emergency alert actions.');
  }
  const idToken = await currentUser.getIdToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${idToken}`,
  };
  if (includeGmailToken) {
    const gmailToken = getGmailAccessToken();
    if (gmailToken) {
      headers['X-Gmail-Access-Token'] = gmailToken;
    }
  }
  return headers;
}

export async function fetchEmergencyAlertProviders(): Promise<EmergencyAlertProviderStatus> {
  const headers = await getAuthHeaders(false);
  const resp = await fetch('/api/emergency-alerts/providers', {
    method: 'GET',
    headers,
  });
  const data = (await resp.json().catch(() => ({}))) as Partial<EmergencyAlertProviderStatus> & {
    error?: string;
  };
  if (!resp.ok) {
    throw new Error(data.error || `Failed to load alert provider status (HTTP ${resp.status}).`);
  }
  return {
    resendConfigured: Boolean(data.resendConfigured),
    twilioConfigured: Boolean(data.twilioConfigured),
    gmailRelaySupported: Boolean(data.gmailRelaySupported),
  };
}

export interface VerificationStartResponse {
  channel: 'phone' | 'email';
  normalizedTarget: string;
  maskedTarget: string;
  deliveryMode: 'live_sms' | 'live_email' | 'in_app_preview_challenge';
  provider: string;
  previewCode?: string;
  challengeToken: string;
  expiresAt: string;
  note?: string;
}

export async function startTargetVerification(
  channel: 'phone' | 'email',
  target: string
): Promise<VerificationStartResponse> {
  const headers = await getAuthHeaders(channel === 'email');
  const resp = await fetch('/api/emergency-alerts/verification/start', {
    method: 'POST',
    headers,
    body: JSON.stringify({ channel, target }),
  });
  const data = (await resp.json().catch(() => ({}))) as Partial<VerificationStartResponse> & {
    error?: string;
  };
  if (!resp.ok) {
    throw new Error(data.error || `Unable to start ${channel} verification.`);
  }
  return data as VerificationStartResponse;
}

export async function confirmTargetVerification(
  challengeToken: string,
  code: string
): Promise<{
  verified: boolean;
  channel: 'phone' | 'email';
  target: string;
  verifiedAt: string;
  verifiedProofToken: string;
}> {
  const headers = await getAuthHeaders(false);
  const resp = await fetch('/api/emergency-alerts/verification/confirm', {
    method: 'POST',
    headers,
    body: JSON.stringify({ challengeToken, code }),
  });
  const data = (await resp.json().catch(() => ({}))) as {
    verified?: boolean;
    channel?: 'phone' | 'email';
    target?: string;
    verifiedAt?: string;
    verifiedProofToken?: string;
    error?: string;
  };
  if (!resp.ok || !data.verified || !data.target || !data.channel || !data.verifiedAt) {
    throw new Error(data.error || 'Verification code check failed.');
  }
  return {
    verified: true,
    channel: data.channel,
    target: data.target,
    verifiedAt: data.verifiedAt,
    verifiedProofToken: data.verifiedProofToken || '',
  };
}

export interface DispatchEmergencyAlertResult {
  smsStatus: 'not_requested' | 'sent' | 'failed';
  smsError: string;
  smsProvider: string;
  mobileSmsLaunchUri: string;
  emailStatus: 'not_requested' | 'sent' | 'failed';
  emailError: string;
  emailProvider: string;
  emailMessageId: string;
}

export async function dispatchEmergencyAlert(params: {
  channels: EmergencyAlertChannel;
  detection: EmergencyDetectionContext;
  settings: EmergencyAlertSettings;
  customEmailSubject?: string;
  customEmailTextBody?: string;
}): Promise<DispatchEmergencyAlertResult> {
  const headers = await getAuthHeaders(true);
  const resp = await fetch('/api/emergency-alerts/dispatch', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      channels: params.channels,
      detection: {
        ...params.detection,
        includeExcerpt: params.settings.includeMessageExcerpt,
        excerpt: params.settings.includeMessageExcerpt ? params.detection.excerpt : undefined,
      },
      emergencyContact: {
        name: params.settings.contactName,
        phone: params.settings.contactPhone,
        phoneVerified: params.settings.contactPhoneVerified,
      },
      emailAlert: {
        toEmail: params.settings.alertEmail,
        emailVerified: params.settings.alertEmailVerified,
        subject: params.customEmailSubject,
        textBody: params.customEmailTextBody,
      },
    }),
  });
  const data = (await resp.json().catch(() => ({}))) as Partial<DispatchEmergencyAlertResult> & {
    error?: string;
  };
  if (!resp.ok) {
    throw new Error(data.error || `Alert dispatch failed (HTTP ${resp.status}).`);
  }
  return {
    smsStatus: data.smsStatus || 'not_requested',
    smsError: data.smsError || '',
    smsProvider: data.smsProvider || '',
    mobileSmsLaunchUri: data.mobileSmsLaunchUri || '',
    emailStatus: data.emailStatus || 'not_requested',
    emailError: data.emailError || '',
    emailProvider: data.emailProvider || '',
    emailMessageId: data.emailMessageId || '',
  };
}

export function buildEmergencyContextFromPrediction(
  prediction: PredictionResult
): EmergencyDetectionContext {
  const sender = prediction.inputSnapshot?.sender || '(Unspecified sender)';
  const reasonParts: string[] = [];
  if (prediction.explanation) {
    reasonParts.push(prediction.explanation);
  } else if (prediction.detectedPatterns.length > 0) {
    reasonParts.push(prediction.detectedPatterns.slice(0, 2).join('; '));
  }
  return {
    detectionId: prediction.id,
    channelType: 'email',
    senderOrCaller: sender,
    detectionResult: prediction.scanClassification || (prediction.prediction === 'SPAM' ? 'Spam' : 'Safe'),
    confidenceScore: Math.round(prediction.confidence),
    spamScore: Math.round(prediction.spamScore),
    detectedAt: prediction.timestamp || new Date().toISOString(),
    reason: reasonParts.join(' ').slice(0, 380) || 'Flagged by multi-layer spam & phishing classifier.',
    excerpt: prediction.inputSnapshot?.snippet || prediction.inputSnapshot?.subject,
  };
}

export function screenMobileCallOrSms(params: {
  mode: 'call' | 'sms';
  senderOrNumber: string;
  content: string;
  threshold?: number;
}): {
  isLikelySpam: boolean;
  context: EmergencyDetectionContext;
  signals: string[];
} {
  const senderClean = params.senderOrNumber.trim() || 'Unknown Caller / Sender';
  const contentClean = params.content.trim();
  const base = runSpamAnalysis(
    {
      subject:
        params.mode === 'call'
          ? `Call Screening: ${senderClean}`
          : `SMS Screening: ${senderClean}`,
      sender: senderClean,
      body: contentClean || `Incoming ${params.mode} metadata from ${senderClean}`,
    },
    params.threshold ?? 0.45
  );

  const extraSignals: string[] = [];
  let bonusRisk = 0;

  if (/^(unknown|private|restricted|no caller id|scam likely|spam risk)/i.test(senderClean)) {
    bonusRisk += 22;
    extraSignals.push('Hidden or flagged caller ID label');
  }
  if (/^\+?(809|876|284|473|664|767|868|900)/.test(senderClean.replace(/[\s()-]/g, ''))) {
    bonusRisk += 25;
    extraSignals.push('High-risk toll or Wangiri callback area code');
  }
  if (/(irs|ssa|social security|arrest warrant|tax fraud|medicare|bank fraud department|wire transfer|gift card|zelle|venmo|otp|passcode|verification code)/i.test(contentClean)) {
    bonusRisk += 24;
    extraSignals.push('Phone/SMS social engineering or OTP/financial coercion language');
  }
  if (/(bit\.ly|tinyurl\.com|t\.co|rb\.gy|is\.gd|short\.gy)/i.test(contentClean)) {
    bonusRisk += 18;
    extraSignals.push('Shortened URL inside SMS/call transcript');
  }

  const finalScore = Math.min(100, Math.round(Math.max(base.spamScore, base.spamScore * 0.75 + bonusRisk)));
  const isLikelySpam = finalScore >= Math.round((params.threshold ?? 0.45) * 100) || base.prediction === 'SPAM';
  const confidenceScore = isLikelySpam
    ? Math.min(99, Math.max(base.confidence, Math.round(58 + finalScore * 0.4)))
    : Math.max(55, base.confidence);

  const mergedSignals = Array.from(new Set([...extraSignals, ...base.detectedPatterns])).slice(0, 6);
  const detectionResult = isLikelySpam
    ? params.mode === 'call'
      ? finalScore >= 75
        ? 'Likely Scam Call'
        : 'Suspicious Call'
      : finalScore >= 75
      ? 'Likely Smishing / Spam SMS'
      : 'Suspicious SMS'
    : 'Low Risk';

  const reason =
    mergedSignals.length > 0
      ? mergedSignals.slice(0, 3).join('; ')
      : isLikelySpam
      ? base.explanation
      : 'No urgent scam, OTP theft, or suspicious link indicators detected.';

  return {
    isLikelySpam,
    signals: mergedSignals,
    context: {
      detectionId: `mobile-${params.mode}-${Date.now()}`,
      channelType: params.mode,
      senderOrCaller: senderClean,
      detectionResult,
      confidenceScore,
      spamScore: finalScore,
      detectedAt: new Date().toISOString(),
      reason: reason.slice(0, 380),
      excerpt: contentClean.slice(0, 140),
    },
  };
}
