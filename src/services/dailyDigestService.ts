import {
  DailyDigestTriggerType,
  DailyNotificationSettings,
  PredictionResult,
} from '../types';
import {
  evaluateThreatAlerts,
  isPhishingAttempt,
  ThreatAlertsSummary,
} from './threatMonitorService';

export interface DailyDigestEvaluation {
  summary: ThreatAlertsSummary;
  highThreatItems: PredictionResult[];
  highThreat24hCount: number;
  peakHighThreatScore: number;
  isHighThreatDetected: boolean;
  triggerReason: string;
  todayDateKey: string;
  alreadySentToday: boolean;
  alreadySkippedToday: boolean;
  isScheduleWindowReached: boolean;
  isDueToday: boolean;
}

export interface ComposedDailyDigestEmail {
  subject: string;
  textBody: string;
  htmlBody: string;
  highThreatCount: number;
  phishing24hCount: number;
  peakSpamScore: number;
}

export class GmailAuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GmailAuthError';
  }
}

export function getLocalDateKey(date: Date = new Date()): string {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  return `${year}-${month}-${day}`;
}

export function createDefaultNotificationSettings(
  userId: string,
  userEmail: string | null | undefined
): DailyNotificationSettings {
  return {
    id: 'dailyDigest',
    userId,
    enabled: true,
    recipientEmail: (userEmail || '').trim(),
    dailyHourLocal: 9,
    triggerMode: 'high_or_critical',
    minSpamScoreThreshold: 70,
    lastSentAt: '',
    lastSentDateKey: '',
    skippedDateKey: '',
  };
}

export function evaluateDailyDigestTrigger(
  history: PredictionResult[],
  settings: DailyNotificationSettings,
  now: Date = new Date()
): DailyDigestEvaluation {
  const nowMs = now.getTime();
  const summary = evaluateThreatAlerts(history, nowMs);
  const todayDateKey = getLocalDateKey(now);
  const dayAgoMs = nowMs - 24 * 60 * 60 * 1000;

  const thresholdScore = Math.min(95, Math.max(50, settings.minSpamScoreThreshold || 70));

  const spamRecords = history
    .filter((item) => item.prediction === 'SPAM')
    .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());

  const highThreatItems24h = spamRecords.filter((item) => {
    const ts = new Date(item.timestamp).getTime();
    const in24h = Number.isFinite(ts) && ts >= dayAgoMs && ts <= nowMs + 60_000;
    return in24h && (item.spamScore >= thresholdScore || isPhishingAttempt(item));
  });

  const highThreatItems =
    highThreatItems24h.length > 0
      ? highThreatItems24h
      : spamRecords.filter(
          (item) => item.spamScore >= thresholdScore || isPhishingAttempt(item)
        );

  let isHighThreatDetected = false;
  let triggerReason = 'No high-threat spam activity detected in recent scans.';

  if (settings.triggerMode === 'critical_only') {
    isHighThreatDetected =
      summary.alertLevel === 'critical' ||
      (highThreatItems24h.length >= 2 &&
        Math.max(...highThreatItems24h.map((i) => i.spamScore), 0) >= 85);
    if (isHighThreatDetected) {
      triggerReason = `Critical threat surge: ${summary.phishing24h.length} phishing attempt(s) and ${highThreatItems24h.length} high-risk spam item(s) in the last 24h.`;
    }
  } else if (settings.triggerMode === 'any_elevated') {
    isHighThreatDetected = summary.alertLevel !== 'nominal' || highThreatItems.length > 0;
    if (isHighThreatDetected) {
      triggerReason = `Elevated spam risk detected (${highThreatItems.length} high-risk record(s) scoring ≥ ${thresholdScore}% or flagged as phishing).`;
    }
  } else {
    // 'high_or_critical'
    isHighThreatDetected =
      summary.alertLevel === 'critical' ||
      summary.alertLevel === 'high' ||
      highThreatItems24h.length >= 1;
    if (isHighThreatDetected) {
      triggerReason =
        summary.phishing24h.length > 0
          ? `${summary.phishing24h.length} phishing attempt(s) and ${highThreatItems.length} high-risk spam detection(s) require daily summary notification.`
          : `${highThreatItems24h.length} high-risk spam message(s) (≥ ${thresholdScore}% risk) detected in the past 24 hours.`;
    }
  }

  const alreadySentToday = settings.lastSentDateKey === todayDateKey;
  const alreadySkippedToday = settings.skippedDateKey === todayDateKey;
  const isScheduleWindowReached = now.getHours() >= settings.dailyHourLocal;

  const isDueToday = Boolean(
    settings.enabled &&
      settings.recipientEmail.trim() &&
      isHighThreatDetected &&
      !alreadySentToday &&
      !alreadySkippedToday &&
      isScheduleWindowReached
  );

  const peakHighThreatScore =
    highThreatItems.length > 0
      ? Math.max(...highThreatItems.map((i) => i.spamScore))
      : summary.peakPhishingScore24h;

  return {
    summary,
    highThreatItems,
    highThreat24hCount: highThreatItems24h.length,
    peakHighThreatScore,
    isHighThreatDetected,
    triggerReason,
    todayDateKey,
    alreadySentToday,
    alreadySkippedToday,
    isScheduleWindowReached,
    isDueToday,
  };
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function composeDailyDigestEmail(params: {
  recipientEmail: string;
  userName?: string | null;
  evaluation: DailyDigestEvaluation;
  triggerType: DailyDigestTriggerType;
  now?: Date;
}): ComposedDailyDigestEmail {
  const now = params.now ?? new Date();
  const dateLabel = now.toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
  const { summary, highThreatItems, peakHighThreatScore } = params.evaluation;
  const levelLabel = summary.alertLevel.toUpperCase();
  const topIncidents = highThreatItems.slice(0, 6);

  const subject = `[${levelLabel} Threat Digest] ${highThreatItems.length} High-Risk Spam Detection${
    highThreatItems.length === 1 ? '' : 's'
  } — ${dateLabel}`.slice(0, 230);

  const greetingName = (params.userName || '').trim() || 'there';

  const incidentLinesText =
    topIncidents.length > 0
      ? topIncidents
          .map((item, idx) => {
            const subj = item.inputSnapshot?.subject || '(No Subject)';
            const sender = item.inputSnapshot?.sender || '(Unspecified Sender)';
            const ts = new Date(item.timestamp).toLocaleString();
            return `${idx + 1}. [${item.spamScore}% risk · ${item.category}] ${subj}\n   Sender: ${sender} | Detected: ${ts}`;
          })
          .join('\n')
      : 'No individual high-risk items queued.';

  const patternLinesText =
    summary.repeatedPatterns.length > 0
      ? summary.repeatedPatterns
          .map((p) => `- ${p.pattern} (${p.totalHits} hit(s), peak ${p.maxSpamScore}%)`)
          .join('\n')
      : '- None recorded';

  const senderLinesText =
    summary.repeatSenders.length > 0
      ? summary.repeatSenders
          .map(
            (s) =>
              `- ${s.domain} (${s.count} alert(s), ${s.avgSpamScore}% avg risk, ${s.count24h} in 24h)`
          )
          .join('\n')
      : '- None flagged';

  const textBody = `Hello ${greetingName},

Here is your daily Email Spam Detection threat summary for ${dateLabel}.

ALERT STATUS: ${levelLabel}
Trigger Reason: ${params.evaluation.triggerReason}

24-HOUR THREAT SNAPSHOT
- Phishing Attempts (24h): ${summary.phishing24h.length}
- Total Spam (24h): ${summary.spam24h.length}
- High-Risk Incidents: ${highThreatItems.length}
- Peak Spam Risk Score: ${peakHighThreatScore}%
- Avg Phishing Risk (24h): ${summary.avgPhishingRisk24h}%

TOP HIGH-RISK INCIDENTS
${incidentLinesText}

RECURRING THREAT SIGNALS
${patternLinesText}

REPEAT OFFENDING DOMAINS
${senderLinesText}

Recommended Action:
Review suspicious sender domains, avoid clicking credential-verification links, and verify flagged records inside your Email Spam Detection Dashboard.

---
Sent by Email Spam Detection Using Machine Learning (${
    params.triggerType === 'scheduled_daily' ? 'Daily Scheduled Alert' : 'Manual Digest'
  })`;

  const incidentRowsHtml =
    topIncidents.length > 0
      ? topIncidents
          .map((item) => {
            const subj = escapeHtml(item.inputSnapshot?.subject || '(No Subject)');
            const sender = escapeHtml(item.inputSnapshot?.sender || '(Unspecified Sender)');
            const cat = escapeHtml(item.category || 'Spam');
            const ts = escapeHtml(new Date(item.timestamp).toLocaleString());
            return `
              <tr>
                <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;">
                  <div style="font-weight:600;color:#0f172a;font-size:13px;">${subj}</div>
                  <div style="color:#64748b;font-size:12px;margin-top:2px;">From: ${sender} · ${ts}</div>
                </td>
                <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;white-space:nowrap;font-size:12px;color:#334155;">${cat}</td>
                <td style="padding:10px 12px;border-bottom:1px solid #e2e8f0;text-align:right;white-space:nowrap;font-weight:700;color:#be123c;font-family:monospace;font-size:13px;">${item.spamScore}%</td>
              </tr>`;
          })
          .join('')
      : `<tr><td colspan="3" style="padding:12px;color:#64748b;font-size:13px;">No high-risk records to list.</td></tr>`;

  const htmlBody = `<!DOCTYPE html>
<html>
  <body style="margin:0;padding:24px;background-color:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0f172a;">
    <div style="max-width:640px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;overflow:hidden;">
      <div style="padding:20px 24px;background:linear-gradient(135deg,#0f172a,#1e293b);color:#ffffff;">
        <div style="font-size:11px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:#fda4af;">
          Daily Threat Digest · ${escapeHtml(levelLabel)}
        </div>
        <h1 style="margin:6px 0 4px;font-size:20px;line-height:1.3;">High-Risk Spam Activity Summary</h1>
        <div style="font-size:13px;color:#cbd5e1;">${escapeHtml(dateLabel)} · Prepared for ${escapeHtml(params.recipientEmail)}</div>
      </div>

      <div style="padding:20px 24px;">
        <p style="margin:0 0 16px;font-size:14px;line-height:1.6;color:#334155;">
          Hello ${escapeHtml(greetingName)}, ${escapeHtml(params.evaluation.triggerReason)}
        </p>

        <table style="width:100%;border-collapse:collapse;margin-bottom:20px;background:#fff1f2;border:1px solid #fecdd3;border-radius:8px;">
          <tr>
            <td style="padding:12px;text-align:center;border-right:1px solid #fecdd3;">
              <div style="font-size:11px;color:#64748b;">Phishing (24h)</div>
              <div style="font-size:20px;font-weight:800;color:#be123c;font-family:monospace;">${summary.phishing24h.length}</div>
            </td>
            <td style="padding:12px;text-align:center;border-right:1px solid #fecdd3;">
              <div style="font-size:11px;color:#64748b;">High-Risk Items</div>
              <div style="font-size:20px;font-weight:800;color:#0f172a;font-family:monospace;">${highThreatItems.length}</div>
            </td>
            <td style="padding:12px;text-align:center;">
              <div style="font-size:11px;color:#64748b;">Peak Score</div>
              <div style="font-size:20px;font-weight:800;color:#be123c;font-family:monospace;">${peakHighThreatScore}%</div>
            </td>
          </tr>
        </table>

        <h2 style="margin:0 0 8px;font-size:14px;font-weight:700;color:#0f172a;">Flagged High-Risk Detections</h2>
        <table style="width:100%;border-collapse:collapse;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;margin-bottom:18px;">
          <thead>
            <tr style="background:#f8fafc;text-align:left;font-size:11px;text-transform:uppercase;color:#64748b;">
              <th style="padding:8px 12px;border-bottom:1px solid #e2e8f0;">Message &amp; Sender</th>
              <th style="padding:8px 12px;border-bottom:1px solid #e2e8f0;">Category</th>
              <th style="padding:8px 12px;border-bottom:1px solid #e2e8f0;text-align:right;">Risk</th>
            </tr>
          </thead>
          <tbody>
            ${incidentRowsHtml}
          </tbody>
        </table>

        <p style="margin:0;font-size:12px;color:#64748b;line-height:1.5;">
          Please inspect suspicious sender domains and credential links before interacting with these messages.
        </p>
      </div>
    </div>
  </body>
</html>`;

  return {
    subject,
    textBody,
    htmlBody,
    highThreatCount: highThreatItems.length,
    phishing24hCount: summary.phishing24h.length,
    peakSpamScore: peakHighThreatScore,
  };
}

function toBase64Utf8(str: string): string {
  const bytes = new TextEncoder().encode(str);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function toBase64UrlUtf8(str: string): string {
  return toBase64Utf8(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function encodeMimeHeader(value: string): string {
  // Encode non-ASCII subjects cleanly via RFC 2047 UTF-8 Base64
  if (/^[\x20-\x7E]*$/.test(value)) {
    return value.replace(/[\r\n]+/g, ' ');
  }
  return `=?UTF-8?B?${toBase64Utf8(value.replace(/[\r\n]+/g, ' '))}?=`;
}

export async function sendGmailDigestEmail(params: {
  accessToken: string;
  recipientEmail: string;
  subject: string;
  textBody: string;
  htmlBody: string;
}): Promise<{ messageId: string }> {
  const boundary = `digest_boundary_${Date.now().toString(36)}`;
  const cleanRecipient = params.recipientEmail.trim().replace(/[\r\n]+/g, '');

  const mimeMessage = [
    `To: ${cleanRecipient}`,
    `Subject: ${encodeMimeHeader(params.subject)}`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    '',
    `--${boundary}`,
    'Content-Type: text/plain; charset="UTF-8"',
    'Content-Transfer-Encoding: base64',
    '',
    toBase64Utf8(params.textBody),
    '',
    `--${boundary}`,
    'Content-Type: text/html; charset="UTF-8"',
    'Content-Transfer-Encoding: base64',
    '',
    toBase64Utf8(params.htmlBody),
    '',
    `--${boundary}--`,
  ].join('\r\n');

  const raw = toBase64UrlUtf8(mimeMessage);

  const response = await fetch(
    'https://gmail.googleapis.com/gmail/v1/users/me/messages/send',
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${params.accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ raw }),
    }
  );

  if (response.status === 401 || response.status === 403) {
    throw new GmailAuthError(
      'Gmail send permission expired or was not granted. Please reconnect your Google account with Gmail access.'
    );
  }

  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const errJson = await response.json();
      if (errJson?.error?.message) {
        detail = String(errJson.error.message);
      }
    } catch {
      // Ignore JSON parse fallback
    }
    throw new Error(`Failed to send Gmail summary: ${detail}`);
  }

  const data = (await response.json()) as { id?: string };
  return { messageId: String(data.id || `gmail-${Date.now()}`) };
}
