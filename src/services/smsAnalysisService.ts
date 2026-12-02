import {
  EmailAnalysisRequest,
  ExplainableAiReport,
  ExtractedEmailUrlScan,
  PredictionResult,
  ScanClassification,
} from '../types';
import { runSpamAnalysis } from './spamAnalysisService';
import { analyzeUrl, extractAllUrlsFromText } from './urlAnalysisService';

export interface SmsSampleThread {
  id: string;
  title: string;
  sender: string;
  senderLabel: string;
  category: string;
  expectedLabel: 'SPAM' | 'NOT_SPAM';
  messages: Array<{
    id: string;
    direction: 'incoming' | 'outgoing';
    text: string;
    timeLabel: string;
  }>;
}

export interface SmsAnalysisResult {
  id: string;
  sender: string;
  messageText: string;
  timestamp: string;
  prediction: 'SPAM' | 'NOT_SPAM';
  scanClassification: ScanClassification;
  category: string;
  riskScore: number;
  confidence: number;
  thresholdApplied: number;
  senderRiskLabel: string;
  senderRiskTone: 'danger' | 'warning' | 'safe';
  detectedSignals: string[];
  matchedKeywords: string[];
  extractedUrls: ExtractedEmailUrlScan[];
  whySuspicious: string[];
  explanation: string;
  safetyAdvice: string;
  explainableAi: ExplainableAiReport;
  basePrediction: PredictionResult;
}

export const SAMPLE_SMS_THREADS: SmsSampleThread[] = [
  {
    id: 'sms-sample-parcel',
    title: 'USPS Customs Smishing',
    sender: '+1-900-555-0142',
    senderLabel: 'Unknown Shortcode',
    category: 'Delivery Smishing',
    expectedLabel: 'SPAM',
    messages: [
      {
        id: 'm1',
        direction: 'incoming',
        text: 'USPS ALERT: Your parcel #US94821 is held at customs due to an unpaid $2.99 redelivery fee. Update your address & card within 12 hrs at https://bit.ly/3xParcelVerify or package returns.',
        timeLabel: '09:42 AM',
      },
    ],
  },
  {
    id: 'sms-sample-bank-otp',
    title: 'Fake Bank OTP Theft',
    sender: 'CHASE-VERIFY',
    senderLabel: 'Alphanumeric Sender ID',
    category: 'OTP & Bank Fraud',
    expectedLabel: 'SPAM',
    messages: [
      {
        id: 'm1',
        direction: 'incoming',
        text: 'Chase Fraud Dept: Attempted $1,840 Zelle wire detected. If this was NOT you, reply YES immediately or enter your 6-digit OTP verification code at https://chase-security-check.top/verify to prevent card suspension.',
        timeLabel: '10:15 AM',
      },
    ],
  },
  {
    id: 'sms-sample-toll',
    title: 'Unpaid Toll Road Phishing',
    sender: '+1-876-555-0194',
    senderLabel: 'High-Risk Toll Code',
    category: 'Government / Toll Scam',
    expectedLabel: 'SPAM',
    messages: [
      {
        id: 'm1',
        direction: 'incoming',
        text: 'EZ-Pass Final Notice: You have an unpaid highway toll balance of $6.40. Settle immediately to avoid a $75 late penalty and license hold: http://ezpass-pay-portal.xyz/invoice',
        timeLabel: '11:08 AM',
      },
    ],
  },
  {
    id: 'sms-sample-job',
    title: 'WhatsApp Remote Job Lure',
    sender: '+44-70-5550-8812',
    senderLabel: 'Unverified International',
    category: 'Job & Task Scam',
    expectedLabel: 'SPAM',
    messages: [
      {
        id: 'm1',
        direction: 'incoming',
        text: 'Hi! I am Sarah from Talent HR. Earn $350-$600 daily reviewing app listings from home, 1 hr/day, no experience needed! Message me on WhatsApp +1-555-0182 to claim your sign-on crypto bonus.',
        timeLabel: '01:27 PM',
      },
    ],
  },
  {
    id: 'sms-sample-clinic',
    title: 'Dental Appointment Reminder',
    sender: 'City Dental Care',
    senderLabel: 'Local Clinic',
    category: 'Appointment Reminder',
    expectedLabel: 'NOT_SPAM',
    messages: [
      {
        id: 'm1',
        direction: 'incoming',
        text: 'Reminder from City Dental Care: Your teeth cleaning appointment is tomorrow at 2:30 PM with Dr. Patel. Reply C to confirm or call our front desk to reschedule.',
        timeLabel: '02:05 PM',
      },
    ],
  },
  {
    id: 'sms-sample-2fa-safe',
    title: 'Legitimate 2FA Code',
    sender: '22000',
    senderLabel: 'Standard Shortcode',
    category: 'Security Notification',
    expectedLabel: 'NOT_SPAM',
    messages: [
      {
        id: 'm1',
        direction: 'incoming',
        text: 'Your Google verification code is 492817. Do not share this code with anyone; Google employees will never ask for it.',
        timeLabel: '03:18 PM',
      },
    ],
  },
];

const HIGH_RISK_AREA_CODE_RE = /^\+?(1)?(809|876|284|473|664|767|868|900|4470)/;
const SMS_SHORTENER_RE =
  /(bit\.ly|tinyurl\.com|t\.co|rb\.gy|is\.gd|short\.gy|cutt\.ly|ow\.ly|tiny\.cc)/i;
const SMS_URGENT_SCAM_RE =
  /(urgent|final notice|immediately|within 12|within 24|suspended|license hold|late penalty|arrest|frozen|blocked|expire today)/i;
const SMS_OTP_THEFT_RE =
  /(reply (yes|with|the code)|send (me |us )?(your |the )?(otp|code|passcode)|enter your (6-digit|4-digit|otp|verification)|share (your )?code|google voice|whatsapp code)/i;
const SMS_PAYMENT_COERCION_RE =
  /(unpaid|redelivery fee|customs fee|toll balance|zelle|venmo|cash app|gift card|crypto bonus|wire transfer|card suspension|update your (card|payment|address))/i;
const SMS_JOB_LURE_RE =
  /(earn \$\d+|daily (pay|income)|no experience|message .*whatsapp|telegram|remote (part-time|job) offer|sign-on .*bonus)/i;

function classifySenderRisk(
  sender: string,
  body: string
): { label: string; tone: 'danger' | 'warning' | 'safe'; score: number; signal?: string } {
  const clean = sender.trim();
  const digits = clean.replace(/[\s()-]/g, '');

  if (!clean || /^(unknown|private|restricted|no caller id|scam likely|spam risk)/i.test(clean)) {
    return {
      label: 'Hidden / Unverified Sender',
      tone: 'danger',
      score: 22,
      signal: 'Hidden or flagged caller/sender identifier',
    };
  }

  if (HIGH_RISK_AREA_CODE_RE.test(digits)) {
    return {
      label: 'High-Risk Toll / International Area Code',
      tone: 'danger',
      score: 26,
      signal: `Sender uses high-risk toll or callback area code (${clean})`,
    };
  }

  const looksLikeBrandSpoof =
    /^[A-Z0-9_-]{4,20}$/.test(clean) &&
    /(verify|alert|bank|chase|paypal|usps|fedex|irs|ezpass|apple|amazon|support)/i.test(clean) &&
    (SMS_SHORTENER_RE.test(body) || SMS_URGENT_SCAM_RE.test(body) || SMS_PAYMENT_COERCION_RE.test(body));

  if (looksLikeBrandSpoof) {
    return {
      label: 'Spoofed Brand Sender ID Pattern',
      tone: 'danger',
      score: 24,
      signal: `Alphanumeric sender ID "${clean}" paired with coercive link or urgency`,
    };
  }

  if (/^\+?[0-9]{7,15}$/.test(digits)) {
    return {
      label: 'Standard Phone Number / Shortcode',
      tone: 'safe',
      score: 0,
    };
  }

  return {
    label: 'Named Sender',
    tone: 'safe',
    score: 0,
  };
}

export function analyzeSmsMessage(params: {
  sender: string;
  messageText: string;
  threshold?: number;
}): SmsAnalysisResult {
  const threshold = params.threshold ?? 0.45;
  const senderClean = params.sender.trim() || 'Unknown Sender';
  const bodyClean = params.messageText.trim();

  const request: EmailAnalysisRequest = {
    subject: `SMS Scan: ${senderClean}`,
    sender: senderClean,
    body: bodyClean,
  };

  const base = runSpamAnalysis(request, threshold);
  const senderAssessment = classifySenderRisk(senderClean, bodyClean);

  const rawUrls = extractAllUrlsFromText(bodyClean);
  const extractedUrls: ExtractedEmailUrlScan[] = rawUrls.map((url) => {
    const analyzed = analyzeUrl(url, threshold);
    return {
      url: analyzed.components.normalizedUrl || url,
      hostname: analyzed.components.hostname,
      verdict: analyzed.verdict,
      riskScore: analyzed.riskScore,
      confidence: analyzed.confidence,
      category: analyzed.category,
      detectedSignals: analyzed.detectedSignals,
      explanation: analyzed.explanation,
    };
  });

  const smsSignals: string[] = [];
  const matchedKeywords: string[] = [];
  let smsBonus = senderAssessment.score;

  if (senderAssessment.signal) {
    smsSignals.push(senderAssessment.signal);
  }

  const urgentMatch = bodyClean.match(SMS_URGENT_SCAM_RE);
  if (urgentMatch) {
    smsBonus += 18;
    smsSignals.push(`Urgent pressure phrase ("${urgentMatch[0]}") demanding fast action`);
    matchedKeywords.push(urgentMatch[0]);
  }

  const otpMatch = bodyClean.match(SMS_OTP_THEFT_RE);
  if (otpMatch) {
    smsBonus += 28;
    smsSignals.push(`Attempts to intercept or solicit an OTP / verification code ("${otpMatch[0]}")`);
    matchedKeywords.push(otpMatch[0]);
  }

  const paymentMatch = bodyClean.match(SMS_PAYMENT_COERCION_RE);
  if (paymentMatch) {
    smsBonus += 24;
    smsSignals.push(`Requests fee payment, card update, or peer-to-peer transfer ("${paymentMatch[0]}")`);
    matchedKeywords.push(paymentMatch[0]);
  }

  const jobMatch = bodyClean.match(SMS_JOB_LURE_RE);
  if (jobMatch) {
    smsBonus += 24;
    smsSignals.push(`Unsolicited high-pay job or messaging-app redirect lure ("${jobMatch[0]}")`);
    matchedKeywords.push(jobMatch[0]);
  }

  const shortenerMatch = bodyClean.match(SMS_SHORTENER_RE);
  if (shortenerMatch) {
    smsBonus += 22;
    smsSignals.push(`Uses shortened link (${shortenerMatch[0]}) to mask final destination`);
    matchedKeywords.push(shortenerMatch[0]);
  }

  // Legitimate passive 2FA safety notice reduces false positives when no links or reply prompts exist
  const isBenign2FaNotice =
    /do not share this code with anyone/i.test(bodyClean) &&
    extractedUrls.length === 0 &&
    !otpMatch &&
    !paymentMatch;

  const maxUrlRisk = extractedUrls.reduce((acc, u) => Math.max(acc, u.riskScore), 0);
  let combinedScore = Math.max(
    base.spamScore,
    Math.round(base.spamScore * 0.55 + smsBonus + maxUrlRisk * 0.35)
  );

  if (isBenign2FaNotice) {
    combinedScore = Math.min(combinedScore, 18);
  }

  const riskScore = Math.max(0, Math.min(100, combinedScore));
  const thresholdPercent = Math.round(threshold * 100);
  const prediction: 'SPAM' | 'NOT_SPAM' =
    riskScore >= thresholdPercent || extractedUrls.some((u) => u.verdict === 'MALICIOUS')
      ? 'SPAM'
      : 'NOT_SPAM';

  let scanClassification: ScanClassification = 'Safe';
  let category = 'Safe SMS';
  if (prediction === 'SPAM') {
    if (otpMatch) {
      scanClassification = 'Phishing';
      category = 'OTP Scam SMS';
    } else if (extractedUrls.some((u) => u.verdict === 'MALICIOUS') || shortenerMatch) {
      scanClassification = 'Phishing';
      category = 'Smishing Link';
    } else if (paymentMatch || jobMatch) {
      scanClassification = 'Scam';
      category = jobMatch ? 'Job Scam SMS' : 'Payment / Fee Scam';
    } else if (riskScore >= 70) {
      scanClassification = 'Spam';
      category = 'High-Risk SMS';
    } else {
      scanClassification = 'Suspicious';
      category = 'Suspicious SMS';
    }
  } else if (riskScore >= Math.max(25, thresholdPercent - 15)) {
    scanClassification = 'Suspicious';
    category = 'Low-Risk Notice';
  }

  const confidence =
    prediction === 'SPAM'
      ? Math.min(99, Math.max(base.confidence, Math.round(62 + riskScore * 0.36)))
      : Math.min(98, Math.max(68, Math.round(95 - riskScore * 0.8)));

  const mergedSignals = Array.from(
    new Set([...smsSignals, ...base.detectedPatterns])
  ).slice(0, 8);

  const mergedKeywords = Array.from(
    new Set([
      ...matchedKeywords,
      ...(base.explainableAi?.suspiciousKeywords || []),
    ])
  ).slice(0, 12);

  const whySuspicious: string[] = [];
  if (prediction === 'SPAM') {
    if (smsSignals.length > 0) {
      whySuspicious.push(...smsSignals.slice(0, 4));
    }
    extractedUrls.forEach((u) => {
      if (u.verdict !== 'SAFE') {
        whySuspicious.push(
          `Embedded SMS link "${u.hostname}" scored ${u.riskScore}% (${u.verdict}): ${u.explanation}`
        );
      }
    });
    if (whySuspicious.length === 0) {
      whySuspicious.push(base.explanation);
    }
  } else {
    whySuspicious.push(
      isBenign2FaNotice
        ? 'This looks like a standard one-time passcode notice that explicitly warns against sharing the code and contains no external links.'
        : 'No smishing links, fee demands, OTP harvesting prompts, or high-risk sender patterns were found.'
    );
  }

  const explanation =
    prediction === 'SPAM'
      ? `${category}: ${whySuspicious[0]}`
      : whySuspicious[0];

  const safetyAdvice =
    prediction === 'SPAM'
      ? 'Do not tap links, call back unfamiliar toll numbers, or reply with verification codes. Block the sender or verify independently through the official app or website.'
      : 'Message appears low risk, though you should still avoid sharing passcodes or sensitive personal data unless you initiated the request.';

  const explainableAi: ExplainableAiReport = {
    headline:
      prediction === 'SPAM'
        ? `Why this SMS was flagged as ${scanClassification}`
        : 'Why this SMS appears safe',
    verdictSummary: explanation,
    whySuspicious,
    suspiciousKeywords: mergedKeywords,
    urlPatterns: extractedUrls.map((u) => `${u.url} (${u.verdict} ${u.riskScore}%)`),
    senderTrustIndicators: [senderAssessment.label],
    domainRiskIndicators: extractedUrls.map((u) => `${u.hostname}: ${u.category}`),
    attachmentIndicators: [],
    riskScoreExplanation: `Combined SMS risk score ${riskScore}% evaluated sender reputation (${senderAssessment.label}), smishing coercion triggers, and ${extractedUrls.length} embedded link(s).`,
    confidenceExplanation: `Classifier confidence is ${confidence}% based on ${mergedSignals.length} matched SMS threat signals.`,
    safetyRecommendations: [safetyAdvice],
  };

  const id = `sms-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
  const timestamp = new Date().toISOString();

  const basePrediction: PredictionResult = {
    ...base,
    id,
    timestamp,
    prediction,
    scanClassification,
    category,
    categoryDescription: explanation,
    spamScore: riskScore,
    confidence,
    thresholdApplied: threshold,
    explanation,
    detectedPatterns: mergedSignals,
    extractedUrlAnalyses: extractedUrls,
    explainableAi,
    inputSnapshot: {
      subject: `SMS Scan: ${senderClean}`,
      sender: senderClean,
      body: bodyClean || `(SMS from ${senderClean})`,
      snippet: (bodyClean || senderClean).slice(0, 140),
    },
  };

  return {
    id,
    sender: senderClean,
    messageText: bodyClean,
    timestamp,
    prediction,
    scanClassification,
    category,
    riskScore,
    confidence,
    thresholdApplied: threshold,
    senderRiskLabel: senderAssessment.label,
    senderRiskTone: senderAssessment.tone,
    detectedSignals: mergedSignals,
    matchedKeywords: mergedKeywords,
    extractedUrls,
    whySuspicious,
    explanation,
    safetyAdvice,
    explainableAi,
    basePrediction,
  };
}
