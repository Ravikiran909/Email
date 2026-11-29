import {
  AttachmentThreatWarning,
  CategoryBreakdownItem,
  EmailAnalysisRequest,
  EmailCategoryTag,
  EmailHeaderAnalysisResult,
  ExplainableAiReport,
  ExtractedEmailUrlScan,
  ImpersonationAnalysisResult,
  PredictionResult,
  RiskFactor,
  ScanClassification,
  ThreatModuleAssessment,
  ThreatModuleId,
  ThreatRiskLevel,
} from '../types';
import { analyzeEmailHeaders, extractDomainFromValue } from './emailHeaderService';
import { detectAttachmentThreats } from './attachmentAnalysisService';
import { analyzeUrl, extractAllUrlsFromText } from './urlAnalysisService';

const URGENCY_TRIGGERS = [
  'urgent',
  'urgently',
  'immediately',
  'immediate action',
  'within 24 hours',
  'within 12 hours',
  'act now',
  'action required',
  'account suspended',
  'account terminated',
  'final warning',
  'critical alert',
  'last chance',
  'limited time',
  'deadline',
  'expire today',
  'expires in',
  'unauthorized sign-in',
  'security breach',
];

const FINANCIAL_TRIGGERS = [
  'wire transfer',
  'millions',
  'inheritance',
  'unclaimed',
  'lottery',
  'sweepstakes',
  'winner',
  'cash prize',
  'payout',
  'offshore account',
  'clearing fee',
  'guaranteed profit',
  'bitcoin',
  'crypto reward',
  'next of kin',
  'bank routing',
  'customs fee',
  'consignment',
  'treasury',
];

const PHISHING_TRIGGERS = [
  'verify your account',
  'verify your credentials',
  'click the link below',
  'secure verification portal',
  'confirm password',
  'reset credentials',
  'billing failure',
  'update payment method',
  'forfeiture of stored balances',
  'passport copy',
  'routing information',
  'social security',
  'ssn',
];

const SUSPICIOUS_DOMAINS = ['.xyz', '.top', '.buzz', '.work', '.click', '.monster', '.support-verify'];

const PROMOTIONAL_KEYWORDS = [
  'gift card',
  'sweepstakes',
  'winner',
  'exclusive reward',
  'free prize',
  'discount',
  'coupon',
  'special promotion',
  'promo code',
  'claim now',
  'apple store gift',
  'limited-time offer',
  'limited time offer',
  'flash sale',
  '% off',
  'shop now',
  'unsubscribe',
  'newsletter',
  'won $',
  'win-',
];

const SOCIAL_KEYWORDS = [
  'linkedin',
  'instagram',
  'facebook',
  'twitter',
  'discord',
  'reddit',
  'tiktok',
  'meetup',
  'friend request',
  'connection request',
  'invited you to connect',
  'mentioned you',
  'tagged you',
  'new follower',
  'liked your',
  'commented on',
  'replied to your',
  'direct message',
  'community digest',
  'profile views',
  'event invitation',
  'rsvp',
];

const PHISHING_CATEGORY_KEYWORDS = [
  'verify your',
  'verify credentials',
  'password',
  'unauthorized sign-in',
  'security alert',
  'verification portal',
  'account suspended',
  'confirm password',
  'login',
  'ssn',
  'social security',
];

const FINANCIAL_CATEGORY_KEYWORDS = [
  'wire transfer',
  'millions',
  'inheritance',
  'unclaimed',
  'offshore',
  'crypto',
  'clearing fee',
  'treasury',
  'next of kin',
  'bitcoin',
  'consignment',
  'dr. arthur',
  'barrister',
];

const WORKPLACE_KEYWORDS = [
  'sprint',
  'planning',
  'standup',
  'jira',
  'figma',
  'ticket',
  'engineering',
  'code review',
  'sync',
  'team',
  'meeting',
  'deadline',
  'notes',
];

const TRANSACTIONAL_KEYWORDS = [
  'shipping',
  'tracking number',
  'package',
  'order #',
  'delivered',
  'courier',
  'pull request',
  'github',
  'receipt',
  'invoice',
  'express',
];

const BANK_PAYMENT_BRAND_CUES = [
  'chase',
  'bank of america',
  'wells fargo',
  'citibank',
  'hsbc',
  'barclays',
  'capital one',
  'paypal',
  'zelle',
  'venmo',
  'cash app',
  'stripe',
  'apple pay',
  'upi',
  'swift',
  'ach transfer',
];

const BANK_PAYMENT_ACTION_CUES = [
  'card suspended',
  'account frozen',
  'account locked',
  'wire transfer hold',
  'unauthorized transaction',
  'unauthorized charge',
  'billing failure',
  'payment on hold',
  'update payment method',
  'kyc verification',
  're-verify your card',
  'confirm wire transfer',
  'pending debit',
  'bank routing',
  'forfeiture of stored balances',
  'overdue invoice',
];

const OTP_CORE_CUES = [
  'otp',
  'one-time password',
  'one-time passcode',
  'one time password',
  'one time passcode',
  'verification code',
  'security code',
  '2fa code',
  '6-digit code',
  '4-digit code',
  'passcode',
  'login code',
  'whatsapp code',
  'google voice code',
];

const OTP_INTERCEPT_CUES = [
  'reply with',
  'send the code',
  'share the code',
  'share your code',
  'share your otp',
  'enter your otp',
  'enter the code',
  'confirm the code',
  'read back',
  'forward the code',
  'cancel this transaction',
  'cancel transaction',
  'cancel transfer',
  'stop this login',
  'verify otp',
  'code expires',
  'did not authorize',
];

const LOTTERY_CORE_CUES = [
  'lottery',
  'sweepstakes',
  'jackpot',
  'prize winner',
  '1st prize',
  'lucky winner',
  'unclaimed prize',
  'claim code',
  'gift card',
  'cash reward',
  'tax-free',
  'inheritance',
  'unclaimed estate',
  'next of kin',
  'grant award',
  'won $',
];

const LOTTERY_ADVANCE_FEE_CUES = [
  'clearing fee',
  'customs fee',
  'processing fee',
  'release your guaranteed payout',
  'claim-reward',
  'claim deadline',
  'alternate runner-up',
  'barrister',
  'offshore account',
  'bank wire routing',
];

const JOB_CORE_CUES = [
  'work from home',
  'remote position',
  'remote data entry',
  'data entry clerk',
  'mystery shopper',
  'parcel inspector',
  'package reshipping',
  'payroll assistant',
  'immediate hire',
  'hiring immediately',
  'no interview',
  'no experience required',
  'earn $',
  'per day',
  'weekly pay',
  'weekly stipend',
];

const JOB_SCAM_RED_FLAGS = [
  'telegram',
  'whatsapp',
  'equipment fee',
  'starter kit',
  'training check',
  'mobile deposit',
  'check reimbursement',
  'upfront deposit',
  'bank routing',
  'ssn',
  'social security',
  'passport copy',
  'direct deposit form',
  'reply with your resume and bank',
];

const EXECUTIVE_ROLE_CUES = [
  'ceo',
  'cfo',
  'chief executive',
  'chief financial',
  'managing director',
  'president',
  'vp finance',
  'finance director',
];

const EXECUTIVE_BEC_ACTION_CUES = [
  'are you at your desk',
  'available right now',
  'confidential task',
  'discreetly',
  'wire transfer',
  'urgent payment',
  'gift cards',
  'apple gift card',
  'vendor invoice',
  'updated bank details',
  'direct deposit update',
  'do not call',
  'in a meeting',
];

const FREE_WEBMAIL_LIST = new Set([
  'gmail.com',
  'outlook.com',
  'hotmail.com',
  'yahoo.com',
  'protonmail.com',
  'proton.me',
  'mail.com',
  'aol.com',
]);

function scoreToRiskLevel(score: number): ThreatRiskLevel {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 30) return 'moderate';
  if (score >= 15) return 'low';
  return 'none';
}

export function evaluateImpersonationRisk(params: {
  subject?: string;
  sender?: string;
  body?: string;
  rawHeaders?: string;
  headerAnalysis?: EmailHeaderAnalysisResult;
}): ImpersonationAnalysisResult {
  const subject = params.subject || '';
  const sender = params.sender || '';
  const body = params.body || '';
  const lower = `${subject} ${sender} ${body}`.toLowerCase();
  const header =
    params.headerAnalysis ||
    analyzeEmailHeaders({ sender, subject, body, rawHeaders: params.rawHeaders });

  const senderDomain = header.fromDomain || extractDomainFromValue(sender);
  const isFreeMail = Boolean(senderDomain && FREE_WEBMAIL_LIST.has(senderDomain));

  const indicators: string[] = [];
  let score = 0;
  let spoofedTarget: string | null = null;
  let impersonationType: ImpersonationAnalysisResult['impersonationType'] = 'none';

  // 1. Header display-name & domain spoofing
  const brandSpoofAnomalies = header.anomalies.filter(
    (a) => a.id.startsWith('brand-spoof-') || a.id === 'lookalike-domain'
  );
  if (brandSpoofAnomalies.length > 0) {
    score += 42;
    brandSpoofAnomalies.forEach((a) => indicators.push(a.detail));
    const matchedBank = BANK_PAYMENT_BRAND_CUES.find((b) => lower.includes(b));
    if (matchedBank) {
      spoofedTarget = matchedBank.toUpperCase();
      impersonationType = 'banking';
    } else if (lower.includes('hr') || lower.includes('payroll') || lower.includes('talent')) {
      spoofedTarget = 'HR / Payroll Department';
      impersonationType = 'hr_payroll';
    } else {
      spoofedTarget = header.fromDisplayName || 'Trusted Brand';
      impersonationType = 'brand';
    }
  }

  // 2. Reply-To / Return-Path impersonation mismatch
  if (header.anomalies.some((a) => a.id === 'reply-to-mismatch')) {
    score += 24;
    indicators.push(
      `Reply-To redirects replies to "${header.replyToDomain}" instead of claimed sender "${senderDomain || header.from}".`
    );
  }

  // 3. Executive / CEO Business Email Compromise (BEC)
  const execHits = EXECUTIVE_ROLE_CUES.filter((k) => lower.includes(k));
  const becActionHits = EXECUTIVE_BEC_ACTION_CUES.filter((k) => lower.includes(k));
  if (execHits.length > 0 && (becActionHits.length > 0 || isFreeMail || header.spf === 'fail')) {
    score += 35 + Math.min(25, becActionHits.length * 14);
    indicators.push(
      `Executive identity cue (${execHits[0]}) combined with ${
        isFreeMail ? `free webmail sender (${senderDomain})` : 'urgent payment/confidentiality request'
      }`
    );
    if (!spoofedTarget) {
      spoofedTarget = execHits[0].toUpperCase();
      impersonationType = 'executive';
    }
  }

  // 4. HR / Payroll / Bank impersonation using free webmail
  if (
    isFreeMail &&
    /\b(hr|payroll|finance|billing|fraud desk|security center|account resolution|support team)\b/i.test(
      `${sender} ${subject} ${body.slice(0, 350)}`
    )
  ) {
    score += 32;
    indicators.push(
      `Corporate/institutional role claimed from consumer webmail address (${senderDomain})`
    );
    if (impersonationType === 'none') {
      impersonationType = 'hr_payroll';
      spoofedTarget = 'Corporate HR / Finance';
    }
  }

  // 5. Auth failure reinforcement
  if ((header.spf === 'fail' || header.dmarc === 'fail') && indicators.length > 0) {
    score += 18;
    indicators.push('SPF/DMARC authentication failure confirms unverified sender origin');
  }

  const boundedScore = Math.min(100, score);
  const detected = boundedScore >= 30 && indicators.length > 0;

  return {
    detected,
    riskLevel: scoreToRiskLevel(boundedScore),
    score: boundedScore,
    spoofedTarget,
    impersonationType,
    indicators: Array.from(new Set(indicators)).slice(0, 6),
    summary: detected
      ? `Impersonation indicators detected${spoofedTarget ? ` (spoofing ${spoofedTarget})` : ''}: ${indicators[0]}.`
      : 'No sender display-name, executive BEC, or brand impersonation cues detected.',
    recommendation: detected
      ? 'Verify the sender through an independent phone call or internal directory before acting on financial, HR, or login requests.'
      : 'No impersonation action needed.',
  };
}

export function evaluateSpecializedThreatModules(params: {
  subject?: string;
  sender?: string;
  body?: string;
  rawHeaders?: string;
  headerAnalysis?: EmailHeaderAnalysisResult;
  impersonationAnalysis?: ImpersonationAnalysisResult;
}): ThreatModuleAssessment[] {
  const subject = params.subject || '';
  const sender = params.sender || '';
  const body = params.body || '';
  const lower = `${subject} ${sender} ${body}`.toLowerCase();
  const header =
    params.headerAnalysis ||
    analyzeEmailHeaders({ sender, subject, body, rawHeaders: params.rawHeaders });
  const impersonation =
    params.impersonationAnalysis ||
    evaluateImpersonationRisk({ subject, sender, body, rawHeaders: params.rawHeaders, headerAnalysis: header });

  const hasHttpInsecureLink = /http:\/\/[^\s]+/i.test(body);
  const linkMatches = body.match(/https?:\/\/[^\s]+/gi) || [];
  const hasSusDomain = SUSPICIOUS_DOMAINS.some((d) => lower.includes(d));
  const hasAuthFailure =
    header.spf === 'fail' ||
    header.dkim === 'fail' ||
    header.dmarc === 'fail' ||
    header.anomalies.some((a) => a.severity === 'critical');

  // 1. Phishing Email Detection
  const phishingMatched = Array.from(
    new Set([
      ...PHISHING_TRIGGERS.filter((k) => lower.includes(k)),
      ...PHISHING_CATEGORY_KEYWORDS.filter((k) => lower.includes(k)),
    ])
  );
  if (hasHttpInsecureLink) phishingMatched.push('insecure http:// portal link');
  if (hasSusDomain) phishingMatched.push('untrusted lookalike domain');
  if (header.anomalies.some((a) => a.id.startsWith('brand-spoof') || a.id === 'lookalike-domain')) {
    phishingMatched.push('sender brand spoofing');
  }
  if (header.anomalies.some((a) => a.id === 'reply-to-mismatch')) {
    phishingMatched.push('reply-to mismatch');
  }
  const phishingRawScore =
    phishingMatched.length * 22 +
    (linkMatches.length > 0 && phishingMatched.length > 0 ? 15 : 0) +
    (hasAuthFailure && phishingMatched.length > 0 ? 15 : 0);
  const phishingModuleScore = Math.min(100, phishingRawScore);
  const phishingDetected = phishingModuleScore >= 30;

  // 2. Fake Bank & Payment Email Detection
  const bankBrandsMatched = BANK_PAYMENT_BRAND_CUES.filter((k) => lower.includes(k));
  const bankActionsMatched = BANK_PAYMENT_ACTION_CUES.filter((k) => lower.includes(k));
  const bankSignals = Array.from(new Set([...bankBrandsMatched, ...bankActionsMatched]));
  const isBankSpoofHeader =
    bankBrandsMatched.length > 0 &&
    (hasSusDomain ||
      hasAuthFailure ||
      header.anomalies.some((a) => a.id.startsWith('brand-spoof') || a.id === 'reply-to-mismatch'));
  if (isBankSpoofHeader) {
    bankSignals.push('unverified bank/payment sender domain');
  }
  const bankModuleScore = Math.min(
    100,
    bankActionsMatched.length * 28 +
      (bankBrandsMatched.length > 0 && (bankActionsMatched.length > 0 || isBankSpoofHeader)
        ? bankBrandsMatched.length * 18
        : 0) +
      (isBankSpoofHeader ? 24 : 0)
  );
  const bankDetected = bankModuleScore >= 30;

  // 3. OTP Scam Detection
  const otpCoreMatched = OTP_CORE_CUES.filter((k) => lower.includes(k));
  const otpInterceptMatched = OTP_INTERCEPT_CUES.filter((k) => lower.includes(k));
  const otpNumericCodeMentions = /\b\d{4,8}\b/.test(body) && otpCoreMatched.length > 0;
  const otpSignals = Array.from(new Set([...otpCoreMatched, ...otpInterceptMatched]));
  if (otpNumericCodeMentions && otpInterceptMatched.length > 0) {
    otpSignals.push('code interception urgency');
  }
  const otpModuleScore = Math.min(
    100,
    otpCoreMatched.length > 0
      ? otpCoreMatched.length * 26 +
          otpInterceptMatched.length * 28 +
          (hasSusDomain || hasAuthFailure ? 18 : 0) +
          (linkMatches.length > 0 && otpInterceptMatched.length > 0 ? 12 : 0)
      : 0
  );
  const otpDetected = otpModuleScore >= 35;

  // 4. Lottery & Prize Scam Detection
  const lotteryCoreMatched = LOTTERY_CORE_CUES.filter((k) => lower.includes(k));
  const lotteryFeeMatched = LOTTERY_ADVANCE_FEE_CUES.filter((k) => lower.includes(k));
  const lotterySignals = Array.from(new Set([...lotteryCoreMatched, ...lotteryFeeMatched]));
  const hasLegitimateUnsubscribePromo =
    lower.includes('unsubscribe') &&
    lower.includes('promo code') &&
    lotteryFeeMatched.length === 0;
  const lotteryModuleScore = hasLegitimateUnsubscribePromo
    ? 0
    : Math.min(
        100,
        lotteryCoreMatched.length * 24 +
          lotteryFeeMatched.length * 28 +
          ((body.match(/\$/g) || []).length >= 2 && lotteryCoreMatched.length > 0 ? 14 : 0)
      );
  const lotteryDetected = lotteryModuleScore >= 35;

  // 5. Job Scam Email Detection
  const jobCoreMatched = JOB_CORE_CUES.filter((k) => lower.includes(k));
  const jobFlagsMatched = JOB_SCAM_RED_FLAGS.filter((k) => lower.includes(k));
  const jobSignals = Array.from(new Set([...jobCoreMatched, ...jobFlagsMatched]));
  const hasUnrealisticDailyPay = /\$\s?\d{3,4}\s*(?:\/|\s*per\s*)(?:day|week|hr|hour)/i.test(body);
  if (hasUnrealisticDailyPay) {
    jobSignals.push('unrealistic pay claim');
  }
  const jobModuleScore =
    jobCoreMatched.length > 0 && (jobFlagsMatched.length > 0 || hasUnrealisticDailyPay || hasSusDomain)
      ? Math.min(
          100,
          jobCoreMatched.length * 22 +
            jobFlagsMatched.length * 26 +
            (hasUnrealisticDailyPay ? 22 : 0) +
            (hasAuthFailure ? 14 : 0)
        )
      : 0;
  const jobDetected = jobModuleScore >= 35;

  const modules: ThreatModuleAssessment[] = [
    {
      id: 'phishing',
      label: 'Phishing Email Detection',
      detected: phishingDetected,
      riskLevel: scoreToRiskLevel(phishingModuleScore),
      score: phishingModuleScore,
      matchedSignals: phishingMatched.slice(0, 6),
      summary: phishingDetected
        ? `Detected credential-harvesting language and deceptive portal signals (${phishingMatched.slice(0, 2).join(', ')}).`
        : 'No deceptive credential-harvesting or account-takeover links detected.',
      recommendation: phishingDetected
        ? 'Do not click embedded login links or enter passwords; navigate directly to the official service domain.'
        : 'No phishing action needed.',
    },
    {
      id: 'fake_bank_payment',
      label: 'Fake Bank & Payment Detection',
      detected: bankDetected,
      riskLevel: scoreToRiskLevel(bankModuleScore),
      score: bankModuleScore,
      matchedSignals: bankSignals.slice(0, 6),
      summary: bankDetected
        ? `Impersonates banking or payment alerts (${bankSignals.slice(0, 2).join(', ')}) outside verified institution channels.`
        : 'No fraudulent bank alert, card freeze, or payment-hold impersonation detected.',
      recommendation: bankDetected
        ? 'Verify account status solely through your bank app or the phone number on the back of your card.'
        : 'No banking threat detected.',
    },
    {
      id: 'otp_scam',
      label: 'OTP Scam Detection',
      detected: otpDetected,
      riskLevel: scoreToRiskLevel(otpModuleScore),
      score: otpModuleScore,
      matchedSignals: otpSignals.slice(0, 6),
      summary: otpDetected
        ? `Social-engineering attempt targeting one-time passcodes or 2FA interception (${otpSignals.slice(0, 2).join(', ')}).`
        : 'No one-time passcode (OTP) interception or 2FA code harvesting cues found.',
      recommendation: otpDetected
        ? 'Never reply with, share, or enter an OTP/2FA code requested via unsolicited email or link.'
        : 'No OTP interception risk detected.',
    },
    {
      id: 'lottery_prize',
      label: 'Lottery & Prize Scam Detection',
      detected: lotteryDetected,
      riskLevel: scoreToRiskLevel(lotteryModuleScore),
      score: lotteryModuleScore,
      matchedSignals: lotterySignals.slice(0, 6),
      summary: lotteryDetected
        ? `Advance-fee prize/sweepstakes lure promising unearned payouts (${lotterySignals.slice(0, 2).join(', ')}).`
        : 'No fraudulent lottery, inheritance, or advance-fee prize claim signals detected.',
      recommendation: lotteryDetected
        ? 'Legitimate lotteries and prizes never require upfront clearing fees, taxes, or gift cards to claim winnings.'
        : 'No prize scam detected.',
    },
    {
      id: 'job_scam',
      label: 'Job Scam Email Detection',
      detected: jobDetected,
      riskLevel: scoreToRiskLevel(jobModuleScore),
      score: jobModuleScore,
      matchedSignals: jobSignals.slice(0, 6),
      summary: jobDetected
        ? `Fraudulent employment lure with red-flag recruitment patterns (${jobSignals.slice(0, 2).join(', ')}).`
        : 'No unsolicited job offer, off-platform recruiter redirect, or upfront equipment-fee scam detected.',
      recommendation: jobDetected
        ? 'Never pay upfront equipment fees, deposit unsolicited checks, or move interviews to Telegram/WhatsApp.'
        : 'No recruitment scam detected.',
    },
    {
      id: 'impersonation',
      label: 'Email Impersonation Detection',
      detected: impersonation.detected,
      riskLevel: impersonation.riskLevel,
      score: impersonation.score,
      matchedSignals: impersonation.indicators.slice(0, 6),
      summary: impersonation.summary,
      recommendation: impersonation.recommendation,
    },
  ];

  return modules;
}

function getModuleById(
  modules: ThreatModuleAssessment[],
  id: ThreatModuleId
): ThreatModuleAssessment | undefined {
  return modules.find((m) => m.id === id);
}

export function deriveEmailCategoryTags(
  prediction: 'SPAM' | 'NOT_SPAM',
  fullText: string,
  scores: {
    phishingScore: number;
    financialScore: number;
    urgencyScore: number;
    structuralScore: number;
  },
  options?: {
    threatDetectors?: ThreatModuleAssessment[];
    headerAnalysis?: EmailHeaderAnalysisResult;
    attachmentWarnings?: AttachmentThreatWarning[];
  }
): EmailCategoryTag[] {
  const tags: EmailCategoryTag[] = [];
  const lower = fullText.toLowerCase();
  const detectors =
    options?.threatDetectors ||
    evaluateSpecializedThreatModules({ body: fullText, headerAnalysis: options?.headerAnalysis });

  const bankMod = getModuleById(detectors, 'fake_bank_payment');
  if (bankMod?.detected) {
    tags.push({ tag: 'Fake Bank & Payment', reason: bankMod.summary, tone: 'danger' });
  }

  const otpMod = getModuleById(detectors, 'otp_scam');
  if (otpMod?.detected) {
    tags.push({ tag: 'OTP Scam', reason: otpMod.summary, tone: 'warning' });
  }

  const lotteryMod = getModuleById(detectors, 'lottery_prize');
  if (lotteryMod?.detected) {
    tags.push({ tag: 'Lottery & Prize', reason: lotteryMod.summary, tone: 'amber' });
  }

  const jobMod = getModuleById(detectors, 'job_scam');
  if (jobMod?.detected) {
    tags.push({ tag: 'Job Scam', reason: jobMod.summary, tone: 'amber' });
  }

  const impMod = getModuleById(detectors, 'impersonation');
  if (impMod?.detected) {
    tags.push({ tag: 'Impersonation', reason: impMod.summary, tone: 'danger' });
  }

  if (options?.attachmentWarnings && options.attachmentWarnings.length > 0) {
    tags.push({
      tag: 'Risky Attachment',
      reason: options.attachmentWarnings[0].reason,
      tone: 'danger',
    });
  }

  if (options?.headerAnalysis && options.headerAnalysis.headerRiskScore >= 25) {
    tags.push({ tag: 'Header Spoof', reason: options.headerAnalysis.summary, tone: 'danger' });
  }

  const phishingHits = PHISHING_CATEGORY_KEYWORDS.filter((k) => lower.includes(k));
  if (scores.phishingScore >= 25 || phishingHits.length > 0) {
    tags.push({
      tag: 'Phishing',
      reason:
        phishingHits.length > 0
          ? `Credential/verification cues (${phishingHits.slice(0, 2).join(', ')})`
          : `Elevated phishing risk score (${scores.phishingScore}%)`,
      tone: 'danger',
    });
  }

  const urgencyHits = URGENCY_TRIGGERS.filter((k) => lower.includes(k));
  if (scores.urgencyScore >= 25 || urgencyHits.length > 0) {
    tags.push({
      tag: 'Urgent',
      reason:
        urgencyHits.length > 0
          ? `Time-pressure cues (${urgencyHits.slice(0, 2).join(', ')})`
          : `High urgency pressure (${scores.urgencyScore}%)`,
      tone: 'warning',
    });
  }

  const promoHits = PROMOTIONAL_KEYWORDS.filter((k) => lower.includes(k));
  if (promoHits.length > 0) {
    tags.push({
      tag: 'Promotional',
      reason: `Commercial offer/promo cues (${promoHits.slice(0, 2).join(', ')})`,
      tone: 'purple',
    });
  }

  const socialHits = SOCIAL_KEYWORDS.filter((k) => lower.includes(k));
  if (socialHits.length > 0) {
    tags.push({
      tag: 'Social',
      reason: `Social activity/network cues (${socialHits.slice(0, 2).join(', ')})`,
      tone: 'sky',
    });
  }

  const financialHits = FINANCIAL_CATEGORY_KEYWORDS.filter((k) => lower.includes(k));
  if (
    !lotteryMod?.detected &&
    !bankMod?.detected &&
    (scores.financialScore >= 25 || financialHits.length > 0)
  ) {
    tags.push({
      tag: 'Financial Scam',
      reason:
        financialHits.length > 0
          ? `Monetary lure cues (${financialHits.slice(0, 2).join(', ')})`
          : `Elevated financial bait score (${scores.financialScore}%)`,
      tone: 'amber',
    });
  }

  const transactionalHits = TRANSACTIONAL_KEYWORDS.filter((k) => lower.includes(k));
  if (transactionalHits.length > 0 && prediction === 'NOT_SPAM') {
    tags.push({
      tag: 'Transactional',
      reason: `Order/system notification (${transactionalHits.slice(0, 2).join(', ')})`,
      tone: 'emerald',
    });
  }

  const workplaceHits = WORKPLACE_KEYWORDS.filter((k) => lower.includes(k));
  if (workplaceHits.length > 0 && prediction === 'NOT_SPAM') {
    tags.push({
      tag: 'Workplace',
      reason: `Team collaboration cues (${workplaceHits.slice(0, 2).join(', ')})`,
      tone: 'blue',
    });
  }

  if (tags.length === 0) {
    tags.push(
      prediction === 'SPAM'
        ? {
            tag: 'General Spam',
            reason: 'Unsolicited structural or stylistic spam markers',
            tone: 'amber',
          }
        : {
            tag: 'General',
            reason: 'Standard personal or business correspondence',
            tone: 'slate',
          }
    );
  }

  return tags;
}

export function deriveMultiCategoryBreakdown(
  prediction: 'SPAM' | 'NOT_SPAM',
  fullText: string,
  scores: {
    phishingScore: number;
    financialScore: number;
    urgencyScore: number;
    structuralScore: number;
  },
  options?: {
    threatDetectors?: ThreatModuleAssessment[];
    headerAnalysis?: EmailHeaderAnalysisResult;
  }
): CategoryBreakdownItem[] {
  const lower = fullText.toLowerCase();
  const detectors =
    options?.threatDetectors ||
    evaluateSpecializedThreatModules({ body: fullText, headerAnalysis: options?.headerAnalysis });

  const phishingMod = getModuleById(detectors, 'phishing');
  const bankMod = getModuleById(detectors, 'fake_bank_payment');
  const otpMod = getModuleById(detectors, 'otp_scam');
  const lotteryMod = getModuleById(detectors, 'lottery_prize');
  const jobMod = getModuleById(detectors, 'job_scam');
  const impMod = getModuleById(detectors, 'impersonation');

  const phishingHits = Array.from(
    new Set([
      ...PHISHING_TRIGGERS.filter((k) => lower.includes(k)),
      ...PHISHING_CATEGORY_KEYWORDS.filter((k) => lower.includes(k)),
    ])
  );
  const phishingIntensity = Math.min(
    100,
    Math.max(scores.phishingScore, phishingHits.length * 25, phishingMod?.score ?? 0)
  );

  const financialHits = Array.from(
    new Set([
      ...FINANCIAL_TRIGGERS.filter((k) => lower.includes(k)),
      ...FINANCIAL_CATEGORY_KEYWORDS.filter((k) => lower.includes(k)),
    ])
  );
  const scamIntensity = Math.min(
    100,
    Math.max(scores.financialScore, financialHits.length * 25)
  );

  const urgencyHits = URGENCY_TRIGGERS.filter((k) => lower.includes(k));
  const urgentIntensity = Math.min(
    100,
    Math.max(scores.urgencyScore, urgencyHits.length * 25)
  );

  const promoHits = PROMOTIONAL_KEYWORDS.filter((k) => lower.includes(k));
  const promoIntensity = Math.min(
    100,
    promoHits.length * 28 +
      (lower.includes('gift card') || lower.includes('sweepstakes') ? 15 : 0)
  );

  const items: CategoryBreakdownItem[] = [
    {
      category: 'Phishing',
      score: phishingIntensity,
      detected: phishingIntensity >= 25 || phishingHits.length > 0,
      matchedCues: (phishingMod?.matchedSignals.length ? phishingMod.matchedSignals : phishingHits).slice(0, 4),
      reason:
        phishingHits.length > 0
          ? `Matched ${phishingHits.slice(0, 2).join(', ')}`
          : phishingIntensity >= 25
          ? 'Elevated credential/link risk'
          : 'No credential harvesting cues',
      tone: 'danger',
    },
    {
      category: 'Impersonation',
      score: impMod?.score ?? 0,
      detected: Boolean(impMod?.detected),
      matchedCues: impMod?.matchedSignals.slice(0, 4) ?? [],
      reason:
        impMod && impMod.matchedSignals.length > 0
          ? impMod.matchedSignals[0]
          : 'No sender impersonation detected',
      tone: 'danger',
    },
    {
      category: 'Fake Bank & Payment',
      score: bankMod?.score ?? 0,
      detected: Boolean(bankMod?.detected),
      matchedCues: bankMod?.matchedSignals.slice(0, 4) ?? [],
      reason:
        bankMod && bankMod.matchedSignals.length > 0
          ? `Matched ${bankMod.matchedSignals.slice(0, 2).join(', ')}`
          : 'No fake bank or payment alert cues',
      tone: 'danger',
    },
    {
      category: 'OTP Scam',
      score: otpMod?.score ?? 0,
      detected: Boolean(otpMod?.detected),
      matchedCues: otpMod?.matchedSignals.slice(0, 4) ?? [],
      reason:
        otpMod && otpMod.matchedSignals.length > 0
          ? `Matched ${otpMod.matchedSignals.slice(0, 2).join(', ')}`
          : 'No OTP/2FA interception cues',
      tone: 'warning',
    },
    {
      category: 'Lottery & Prize',
      score: lotteryMod?.score ?? 0,
      detected: Boolean(lotteryMod?.detected),
      matchedCues: lotteryMod?.matchedSignals.slice(0, 4) ?? [],
      reason:
        lotteryMod && lotteryMod.matchedSignals.length > 0
          ? `Matched ${lotteryMod.matchedSignals.slice(0, 2).join(', ')}`
          : 'No lottery or prize advance-fee cues',
      tone: 'amber',
    },
    {
      category: 'Job Scam',
      score: jobMod?.score ?? 0,
      detected: Boolean(jobMod?.detected),
      matchedCues: jobMod?.matchedSignals.slice(0, 4) ?? [],
      reason:
        jobMod && jobMod.matchedSignals.length > 0
          ? `Matched ${jobMod.matchedSignals.slice(0, 2).join(', ')}`
          : 'No fraudulent job offer cues',
      tone: 'amber',
    },
    {
      category: 'Scam',
      score: scamIntensity,
      detected: scamIntensity >= 25 || financialHits.length > 0,
      matchedCues: financialHits.slice(0, 4),
      reason:
        financialHits.length > 0
          ? `Matched ${financialHits.slice(0, 2).join(', ')}`
          : scamIntensity >= 25
          ? 'Elevated monetary lure risk'
          : 'No advance-fee or payout bait',
      tone: 'amber',
    },
    {
      category: 'Urgent',
      score: urgentIntensity,
      detected: urgentIntensity >= 25 || urgencyHits.length > 0,
      matchedCues: urgencyHits.slice(0, 4),
      reason:
        urgencyHits.length > 0
          ? `Matched ${urgencyHits.slice(0, 2).join(', ')}`
          : urgentIntensity >= 25
          ? 'Elevated pressure & deadline cues'
          : 'No artificial urgency pressure',
      tone: 'warning',
    },
    {
      category: 'Promotional',
      score: promoIntensity,
      detected: promoHits.length > 0,
      matchedCues: promoHits.slice(0, 4),
      reason:
        promoHits.length > 0
          ? `Matched ${promoHits.slice(0, 2).join(', ')}`
          : 'No promotional offer or prize cues',
      tone: 'purple',
    },
  ];

  if (options?.headerAnalysis && options.headerAnalysis.headerRiskScore >= 20) {
    items.push({
      category: 'Header Spoof',
      score: options.headerAnalysis.headerRiskScore,
      detected: true,
      matchedCues: options.headerAnalysis.anomalies.map((a) => a.title).slice(0, 4),
      reason: options.headerAnalysis.summary,
      tone: 'danger',
    });
  }

  const socialHits = SOCIAL_KEYWORDS.filter((k) => lower.includes(k));
  if (socialHits.length > 0) {
    items.push({
      category: 'Social',
      score: Math.min(100, socialHits.length * 30),
      detected: true,
      matchedCues: socialHits.slice(0, 4),
      reason: `Matched ${socialHits.slice(0, 2).join(', ')}`,
      tone: 'sky',
    });
  }

  const transactionalHits = TRANSACTIONAL_KEYWORDS.filter((k) => lower.includes(k));
  if (transactionalHits.length > 0 && prediction === 'NOT_SPAM') {
    items.push({
      category: 'Transactional',
      score: Math.min(100, transactionalHits.length * 30),
      detected: true,
      matchedCues: transactionalHits.slice(0, 4),
      reason: `Matched ${transactionalHits.slice(0, 2).join(', ')}`,
      tone: 'emerald',
    });
  }

  const workplaceHits = WORKPLACE_KEYWORDS.filter((k) => lower.includes(k));
  if (workplaceHits.length > 0 && prediction === 'NOT_SPAM') {
    items.push({
      category: 'Workplace',
      score: Math.min(100, workplaceHits.length * 30),
      detected: true,
      matchedCues: workplaceHits.slice(0, 4),
      reason: `Matched ${workplaceHits.slice(0, 2).join(', ')}`,
      tone: 'blue',
    });
  }

  return items.sort((a, b) => b.score - a.score);
}

export type ConfidenceLevel = 'High' | 'Medium' | 'Low';

export interface ConfidenceAssessment {
  level: ConfidenceLevel;
  score: number;
  reason: string;
}

export function deriveConfidenceAssessment(params: {
  spamScore: number;
  threshold: number;
  prediction: 'SPAM' | 'NOT_SPAM';
  isManualOverride?: boolean;
  riskFactors: {
    urgencyScore: number;
    financialScore: number;
    phishingScore: number;
    structuralScore: number;
  };
}): ConfidenceAssessment {
  const thresholdPercent = Math.min(100, Math.max(0, Math.round(params.threshold * 100)));
  const distanceFromThreshold = Math.abs(params.spamScore - thresholdPercent);
  const factorScores = [
    params.riskFactors.urgencyScore,
    params.riskFactors.financialScore,
    params.riskFactors.phishingScore,
    params.riskFactors.structuralScore,
  ];
  const maxFactor = Math.max(...factorScores);
  const activeHighFactors = factorScores.filter((s) => s >= 50).length;
  const isSpam = params.isManualOverride
    ? params.prediction === 'SPAM'
    : params.spamScore >= thresholdPercent;

  let score = 55 + Math.round(distanceFromThreshold * 0.9);
  if (isSpam && (activeHighFactors >= 2 || maxFactor >= 75)) {
    score += 4;
  } else if (!isSpam && maxFactor >= 60) {
    score -= 6;
  }
  score = Math.min(97, Math.max(50, score));

  if (score >= 80) {
    const reason = isSpam
      ? `Strong multi-factor threat alignment (${score}% confidence)`
      : `Decisively low risk across all factors (${score}% confidence)`;
    return { level: 'High', score, reason };
  }

  if (score >= 66) {
    const reason = isSpam
      ? `Moderate risk margin above cutoff (${score}% confidence)`
      : `Moderate risk margin below cutoff (${score}% confidence)`;
    return { level: 'Medium', score, reason };
  }

  const reason =
    !isSpam && maxFactor >= 60
      ? `Mixed signals: elevated sub-factor (${maxFactor}%) near threshold (${score}% confidence)`
      : `Borderline risk score near decision cutoff (${score}% confidence)`;
  return { level: 'Low', score, reason };
}

export function determineEmailCategory(
  prediction: 'SPAM' | 'NOT_SPAM',
  fullText: string,
  scores: {
    phishingScore: number;
    financialScore: number;
    urgencyScore: number;
    structuralScore: number;
  },
  options?: {
    threatDetectors?: ThreatModuleAssessment[];
    headerAnalysis?: EmailHeaderAnalysisResult;
  }
): { category: string; description: string } {
  const lower = fullText.toLowerCase();
  const detectors =
    options?.threatDetectors ||
    evaluateSpecializedThreatModules({ body: fullText, headerAnalysis: options?.headerAnalysis });

  if (prediction === 'SPAM') {
    const otpMod = getModuleById(detectors, 'otp_scam');
    if (otpMod?.detected && otpMod.score >= 45) {
      return {
        category: 'OTP Scam',
        description:
          'Social-engineering lure attempting to intercept one-time passcodes (OTP) or 2FA verification codes.',
      };
    }

    const bankMod = getModuleById(detectors, 'fake_bank_payment');
    if (bankMod?.detected && bankMod.score >= 45) {
      return {
        category: 'Fake Bank & Payment',
        description:
          'Impersonates a bank or payment provider with fake transaction holds, card freezes, or fraudulent wire alerts.',
      };
    }

    const jobMod = getModuleById(detectors, 'job_scam');
    if (jobMod?.detected && jobMod.score >= 45) {
      return {
        category: 'Job Scam',
        description:
          'Fraudulent remote job or recruiter offer soliciting upfront equipment fees, check deposits, or off-platform chats.',
      };
    }

    const lotteryMod = getModuleById(detectors, 'lottery_prize');
    if (lotteryMod?.detected && lotteryMod.score >= 50) {
      return {
        category: 'Lottery & Prize',
        description:
          'Advance-fee lottery, sweepstakes, or inheritance scheme requesting fees or bank details to release payouts.',
      };
    }

    const impMod = getModuleById(detectors, 'impersonation');
    if (impMod?.detected && impMod.score >= 55 && scores.phishingScore < 45) {
      return {
        category: 'Impersonation',
        description:
          'Sender impersonates an executive, HR representative, or trusted institution using spoofed display names or webmail.',
      };
    }

    const hasPhishingKeywords = PHISHING_CATEGORY_KEYWORDS.some((k) => lower.includes(k));
    if (scores.phishingScore >= 25 || hasPhishingKeywords) {
      return {
        category: 'Phishing',
        description:
          'Attempts to harvest credentials, passwords, or personal identity info under false security pretenses.',
      };
    }

    const hasFinancialKeywords = FINANCIAL_CATEGORY_KEYWORDS.some((k) => lower.includes(k));
    if (scores.financialScore >= 25 || hasFinancialKeywords) {
      return {
        category: 'Scam',
        description:
          'Promises large monetary payouts, lottery prizes, or inheritance transfers in exchange for bank info or upfront clearing fees.',
      };
    }

    const hasPromotionalKeywords = PROMOTIONAL_KEYWORDS.some((k) => lower.includes(k));
    if (hasPromotionalKeywords) {
      return {
        category: 'Promotional',
        description:
          'Unsolicited commercial promotion, sweepstakes lure, discount blast, or deceptive gift card incentive.',
      };
    }

    if (scores.urgencyScore >= 30 || URGENCY_TRIGGERS.some((k) => lower.includes(k))) {
      return {
        category: 'Urgent',
        description:
          'Employs manufactured deadlines, account termination warnings, or panic-inducing pressure tactics.',
      };
    }

    if (SOCIAL_KEYWORDS.some((k) => lower.includes(k))) {
      return {
        category: 'Social',
        description:
          'Impersonates social network alerts, connection requests, or community messages to drive clicks.',
      };
    }

    if (options?.headerAnalysis && options.headerAnalysis.headerRiskScore >= 40) {
      return {
        category: 'Header Spoof',
        description:
          'Email headers failed SPF/DKIM/DMARC authentication or exhibited Reply-To/From domain spoofing.',
      };
    }

    return {
      category: 'General Spam',
      description:
        'Contains high-density unsolicited noise, aggressive punctuation, or untrusted structural markers.',
    };
  } else {
    if (SOCIAL_KEYWORDS.some((k) => lower.includes(k))) {
      return {
        category: 'Social',
        description:
          'Social network digest, connection request, community reply, or event invitation.',
      };
    }

    if (PROMOTIONAL_KEYWORDS.some((k) => lower.includes(k))) {
      return {
        category: 'Promotional',
        description:
          'Opted-in retail offer, product announcement, or subscriber newsletter.',
      };
    }

    if (WORKPLACE_KEYWORDS.some((k) => lower.includes(k))) {
      return {
        category: 'Workplace & Team',
        description:
          'Internal workplace communication, engineering notes, or project task tracking.',
      };
    }

    if (TRANSACTIONAL_KEYWORDS.some((k) => lower.includes(k))) {
      return {
        category: 'Transactional',
        description:
          'Automated notification for package shipment, software versioning, or account receipts.',
      };
    }

    if (scores.urgencyScore >= 25 || URGENCY_TRIGGERS.some((k) => lower.includes(k))) {
      return {
        category: 'Urgent',
        description:
          'Time-sensitive correspondence highlighting an upcoming deadline or required follow-up.',
      };
    }

    return {
      category: 'Legitimate Correspondence',
      description:
        'Standard authentic personal or business correspondence with natural syntax.',
    };
  }
}

export function deriveScanClassification(params: {
  prediction: 'SPAM' | 'NOT_SPAM';
  category: string;
  spamScore: number;
  hasMaliciousUrl?: boolean;
  hasCriticalAttachment?: boolean;
}): ScanClassification {
  if (params.prediction === 'NOT_SPAM') {
    if (params.category === 'Promotional') return 'Promotional';
    if (params.spamScore >= 30) return 'Suspicious';
    return 'Safe';
  }
  const catLower = params.category.toLowerCase();
  if (
    catLower.includes('phishing') ||
    catLower.includes('fake bank') ||
    catLower.includes('otp') ||
    catLower.includes('impersonation') ||
    catLower.includes('header')
  ) {
    return 'Phishing';
  }
  if (params.hasCriticalAttachment || params.hasMaliciousUrl) {
    return params.spamScore >= 70 ? 'Malicious' : 'Phishing';
  }
  if (catLower.includes('scam') || catLower.includes('lottery') || catLower.includes('job')) {
    return 'Scam';
  }
  if (catLower.includes('promotional')) return 'Promotional';
  if (params.spamScore < 55) return 'Suspicious';
  return 'Spam';
}

function buildExplainableAiReport(params: {
  prediction: 'SPAM' | 'NOT_SPAM';
  classification: ScanClassification;
  category: string;
  spamScore: number;
  confidence: number;
  confidenceReason: string;
  thresholdPercent: number;
  detectedKeywords: string[];
  headerAnalysis: EmailHeaderAnalysisResult;
  impersonation: ImpersonationAnalysisResult;
  attachmentWarnings: AttachmentThreatWarning[];
  extractedUrlAnalyses: ExtractedEmailUrlScan[];
  scores: {
    urgencyScore: number;
    financialScore: number;
    phishingScore: number;
    structuralScore: number;
  };
  threatDetectors: ThreatModuleAssessment[];
}): ExplainableAiReport {
  const whySuspicious: string[] = [];

  if (params.prediction === 'NOT_SPAM' && params.spamScore < 25) {
    whySuspicious.push(
      'Language, formatting, sender authentication, and embedded URLs align with safe everyday correspondence.'
    );
  } else {
    if (params.impersonation.detected) {
      whySuspicious.push(params.impersonation.summary);
    }
    if (params.attachmentWarnings.length > 0) {
      whySuspicious.push(
        `Risky attachment reference found (${params.attachmentWarnings[0].filename}): ${params.attachmentWarnings[0].reason}`
      );
    }
    const riskyLinks = params.extractedUrlAnalyses.filter((u) => u.verdict !== 'SAFE');
    if (riskyLinks.length > 0) {
      whySuspicious.push(
        `${riskyLinks.length} embedded link${riskyLinks.length === 1 ? '' : 's'} scored as ${riskyLinks[0].verdict} (up to ${Math.max(...riskyLinks.map((l) => l.riskScore))}% link risk).`
      );
    }
    if (params.headerAnalysis.headerRiskScore >= 25 && params.headerAnalysis.anomalies.length > 0) {
      whySuspicious.push(
        `Email authentication/routing check raised ${params.headerAnalysis.anomalies.length} warning(s): ${params.headerAnalysis.anomalies[0].title}.`
      );
    }
    const activeMods = params.threatDetectors.filter((m) => m.detected);
    if (activeMods.length > 0) {
      whySuspicious.push(activeMods[0].summary);
    }
    if (params.detectedKeywords.length > 0) {
      whySuspicious.push(
        `Contains high-pressure or deceptive phrasing (${params.detectedKeywords.slice(0, 4).join(', ')}).`
      );
    }
  }

  const urlPatterns = params.extractedUrlAnalyses.flatMap((u) =>
    u.verdict === 'SAFE'
      ? [`${u.hostname} — Safe (${u.riskScore}%)`]
      : [`${u.hostname} — ${u.verdict} (${u.riskScore}%): ${u.detectedSignals[0] || u.category}`]
  );

  const senderTrustIndicators: string[] = [];
  if (params.headerAnalysis.hasRawHeaders) {
    senderTrustIndicators.push(
      `SPF: ${params.headerAnalysis.spf.toUpperCase()}`,
      `DKIM: ${params.headerAnalysis.dkim.toUpperCase()}`,
      `DMARC: ${params.headerAnalysis.dmarc.toUpperCase()}`
    );
  } else {
    senderTrustIndicators.push('No raw RFC-5322 headers pasted; evaluated sender address & body cues');
  }
  if (params.impersonation.detected) {
    senderTrustIndicators.push(params.impersonation.summary);
  }

  const domainRiskIndicators =
    params.headerAnalysis.anomalies.length > 0
      ? params.headerAnalysis.anomalies.map((a) => `${a.title}: ${a.detail}`)
      : params.headerAnalysis.fromDomain
      ? [`Sender domain "${params.headerAnalysis.fromDomain}" passed local lexical checks`]
      : ['No sender domain specified'];

  const attachmentIndicators = params.attachmentWarnings.map(
    (w) => `${w.filename} [${w.riskLevel.toUpperCase()}]: ${w.reason}`
  );

  const safetyRecommendations = new Set<string>();
  if (params.prediction === 'NOT_SPAM') {
    safetyRecommendations.add(
      'Continue standard verification before sharing sensitive info or approving unexpected requests.'
    );
  } else {
    params.threatDetectors
      .filter((m) => m.detected)
      .forEach((m) => safetyRecommendations.add(m.recommendation));
    params.attachmentWarnings.forEach((w) => safetyRecommendations.add(w.recommendation));
    if (params.extractedUrlAnalyses.some((u) => u.verdict !== 'SAFE')) {
      safetyRecommendations.add(
        'Do not click links inside this email. Visit the organization directly via a trusted bookmark.'
      );
    }
    if (safetyRecommendations.size === 0) {
      safetyRecommendations.add('Mark as spam/junk and avoid replying or downloading attachments.');
    }
  }

  return {
    headline:
      params.prediction === 'SPAM'
        ? `Classified as ${params.classification} (${params.spamScore}/100 threat score · ${params.category})`
        : `Classified as ${params.classification} (${params.spamScore}/100 low risk · ${params.category})`,
    verdictSummary: whySuspicious[0] || 'Evaluated linguistic, header, URL, and attachment signals.',
    whySuspicious: whySuspicious.slice(0, 6),
    suspiciousKeywords: params.detectedKeywords.slice(0, 12),
    urlPatterns: urlPatterns.slice(0, 8),
    senderTrustIndicators,
    domainRiskIndicators: domainRiskIndicators.slice(0, 6),
    attachmentIndicators,
    riskScoreExplanation: `Weighted composite across Phishing (${params.scores.phishingScore}%), Financial (${params.scores.financialScore}%), Urgency (${params.scores.urgencyScore}%), Headers/Structure (${params.scores.structuralScore}%), plus embedded URL & attachment risk calibration = ${params.spamScore}%.`,
    confidenceExplanation: `${params.confidenceReason} (active threshold: ${params.thresholdPercent}%).`,
    safetyRecommendations: Array.from(safetyRecommendations).slice(0, 5),
  };
}

export function runSpamAnalysis(
  request: EmailAnalysisRequest,
  threshold: number = 0.45
): PredictionResult {
  const subject = request.subject || '';
  const sender = request.sender || '';
  const body = request.body || '';
  const rawHeaders = request.rawHeaders || '';
  const fullText = `${subject} ${sender} ${body}`.toLowerCase();

  // 0. Email Header, Impersonation, Attachments, URL Extraction & Specialized Threat Modules
  const headerAnalysis = analyzeEmailHeaders({
    sender,
    subject,
    body,
    rawHeaders,
  });

  const impersonationAnalysis = evaluateImpersonationRisk({
    subject,
    sender,
    body,
    rawHeaders,
    headerAnalysis,
  });

  const attachmentWarnings = detectAttachmentThreats({
    subject,
    body,
    rawHeaders,
  });

  const extractedUrls = extractAllUrlsFromText(`${subject}\n${body}`).slice(0, 15);
  const extractedUrlAnalyses: ExtractedEmailUrlScan[] = extractedUrls.map((url) => {
    const res = analyzeUrl(url, threshold);
    return {
      url: res.components.normalizedUrl,
      hostname: res.components.hostname,
      verdict: res.verdict,
      riskScore: res.riskScore,
      confidence: res.confidence,
      category: res.category,
      detectedSignals: res.detectedSignals,
      explanation: res.explanation,
    };
  });

  const threatDetectors = evaluateSpecializedThreatModules({
    subject,
    sender,
    body,
    rawHeaders,
    headerAnalysis,
    impersonationAnalysis,
  });

  const bankMod = getModuleById(threatDetectors, 'fake_bank_payment');
  const otpMod = getModuleById(threatDetectors, 'otp_scam');
  const lotteryMod = getModuleById(threatDetectors, 'lottery_prize');
  const jobMod = getModuleById(threatDetectors, 'job_scam');

  // 1. Text Metrics
  const charCount = body.length;
  const words = body.trim().length > 0 ? body.trim().split(/\s+/) : [];
  const wordCount = words.length;
  const sentenceCount = body.split(/[.!?]+/).filter(Boolean).length || 1;

  const capsMatch = body.match(/[A-Z]/g) || [];
  const totalLetters = body.match(/[a-zA-Z]/g) || [];
  const capsRatioPercent =
    totalLetters.length > 0
      ? Math.round((capsMatch.length / totalLetters.length) * 100)
      : 0;

  const exclamationCount = (body.match(/!/g) || []).length;
  const dollarSignCount = (body.match(/\$/g) || []).length;
  const linkCount = extractedUrls.length || (body.match(/https?:\/\/[^\s]+/gi) || []).length;

  // 2. Pattern Matching
  const detectedUrgency: string[] = [];
  URGENCY_TRIGGERS.forEach((pattern) => {
    if (fullText.includes(pattern)) {
      detectedUrgency.push(pattern);
    }
  });

  const detectedFinancial: string[] = [];
  FINANCIAL_TRIGGERS.forEach((pattern) => {
    if (fullText.includes(pattern)) {
      detectedFinancial.push(pattern);
    }
  });
  if (lotteryMod?.detected) {
    lotteryMod.matchedSignals.forEach((sig) => {
      if (!detectedFinancial.includes(sig)) detectedFinancial.push(sig);
    });
  }
  if (jobMod?.detected) {
    jobMod.matchedSignals.forEach((sig) => {
      if (!detectedFinancial.includes(sig)) detectedFinancial.push(sig);
    });
  }

  const detectedPhishing: string[] = [];
  PHISHING_TRIGGERS.forEach((pattern) => {
    if (fullText.includes(pattern)) {
      detectedPhishing.push(pattern);
    }
  });
  if (bankMod?.detected) {
    bankMod.matchedSignals.forEach((sig) => {
      if (!detectedPhishing.includes(sig)) detectedPhishing.push(sig);
    });
  }
  if (otpMod?.detected) {
    otpMod.matchedSignals.forEach((sig) => {
      if (!detectedPhishing.includes(sig)) detectedPhishing.push(sig);
    });
  }
  if (impersonationAnalysis.detected) {
    impersonationAnalysis.indicators.slice(0, 2).forEach((ind) => {
      if (!detectedPhishing.includes(ind)) detectedPhishing.push(ind);
    });
  }

  const maxEmbeddedUrlRisk =
    extractedUrlAnalyses.length > 0
      ? Math.max(...extractedUrlAnalyses.map((u) => u.riskScore))
      : 0;
  const maliciousUrls = extractedUrlAnalyses.filter((u) => u.verdict === 'MALICIOUS');
  const suspiciousUrls = extractedUrlAnalyses.filter((u) => u.verdict === 'SUSPICIOUS');

  const hasCriticalAttachment = attachmentWarnings.some((w) => w.riskLevel === 'critical');
  const hasHighAttachment = attachmentWarnings.some(
    (w) => w.riskLevel === 'critical' || w.riskLevel === 'high'
  );

  const detectedStructural: string[] = [];
  if (capsRatioPercent > 22 && totalLetters.length > 30) {
    detectedStructural.push(`Abnormally high uppercase ratio (${capsRatioPercent}%)`);
  }
  if (exclamationCount >= 3) {
    detectedStructural.push(`Excessive exclamation marks (${exclamationCount})`);
  }
  if (dollarSignCount >= 2) {
    detectedStructural.push(`Multiple currency symbols (${dollarSignCount})`);
  }
  if (linkCount > 2) {
    detectedStructural.push(`High link density (${linkCount} hyperlinks detected)`);
  }
  if (maliciousUrls.length > 0) {
    detectedStructural.push(
      `Malicious URL inside email (${maliciousUrls[0].hostname} · ${maliciousUrls[0].riskScore}%)`
    );
  } else if (suspiciousUrls.length > 0) {
    detectedStructural.push(
      `Suspicious URL inside email (${suspiciousUrls[0].hostname} · ${suspiciousUrls[0].riskScore}%)`
    );
  }
  attachmentWarnings.forEach((w) => {
    detectedStructural.push(`Risky attachment (${w.filename} · ${w.riskLevel.toUpperCase()})`);
  });
  SUSPICIOUS_DOMAINS.forEach((tld) => {
    if (fullText.includes(tld)) {
      detectedStructural.push(`Suspicious domain pattern (${tld})`);
    }
  });
  headerAnalysis.anomalies.forEach((anomaly) => {
    detectedStructural.push(`Header anomaly: ${anomaly.title}`);
  });

  // 3. Category Score Calculations (0 to 100)
  const urgencyScore = Math.min(
    100,
    detectedUrgency.length * 28 +
      (fullText.includes('urgent') ? 20 : 0) +
      (otpMod?.detected ? 18 : 0)
  );
  const financialScore = Math.min(
    100,
    detectedFinancial.length * 24 +
      dollarSignCount * 12 +
      (lotteryMod?.detected ? Math.round(lotteryMod.score * 0.35) : 0) +
      (jobMod?.detected ? Math.round(jobMod.score * 0.4) : 0)
  );
  const phishingScore = Math.min(
    100,
    detectedPhishing.length * 26 +
      (linkCount > 0 ? 12 : 0) +
      (maliciousUrls.length > 0 ? 32 : suspiciousUrls.length > 0 ? 18 : 0) +
      (bankMod?.detected ? Math.round(bankMod.score * 0.35) : 0) +
      (otpMod?.detected ? Math.round(otpMod.score * 0.45) : 0) +
      (impersonationAnalysis.detected ? Math.round(impersonationAnalysis.score * 0.35) : 0)
  );
  const structuralScore = Math.min(
    100,
    (capsRatioPercent > 25 ? 35 : capsRatioPercent > 15 ? 15 : 0) +
      Math.min(30, exclamationCount * 8) +
      Math.min(35, linkCount * 12) +
      Math.round(headerAnalysis.headerRiskScore * 0.65) +
      (hasCriticalAttachment ? 45 : hasHighAttachment ? 30 : attachmentWarnings.length > 0 ? 15 : 0) +
      (maliciousUrls.length > 0 ? 25 : suspiciousUrls.length > 0 ? 12 : 0)
  );

  // 4. Weighted Composite Score + Combined Email/URL/Attachment/Impersonation Floor Calibration
  const weightedSum =
    phishingScore * 0.32 +
    urgencyScore * 0.22 +
    financialScore * 0.24 +
    structuralScore * 0.22;

  const activeSpecializedScores = threatDetectors
    .filter((m) => m.detected)
    .map((m) => m.score);
  const maxSpecializedThreat =
    activeSpecializedScores.length > 0 ? Math.max(...activeSpecializedScores) : 0;

  let compositeScore = weightedSum;
  if (maxSpecializedThreat >= 50) {
    compositeScore = Math.max(compositeScore, Math.round(maxSpecializedThreat * 0.78));
  }
  if (headerAnalysis.headerRiskScore >= 55) {
    compositeScore = Math.max(compositeScore, Math.round(headerAnalysis.headerRiskScore * 0.72));
  }
  if (maliciousUrls.length > 0) {
    compositeScore = Math.max(compositeScore + 12, Math.round(maxEmbeddedUrlRisk * 0.85));
  } else if (suspiciousUrls.length > 0) {
    compositeScore = Math.max(compositeScore + 6, Math.round(maxEmbeddedUrlRisk * 0.75));
  }
  if (hasCriticalAttachment) {
    compositeScore = Math.max(compositeScore + 15, 76);
  } else if (hasHighAttachment) {
    compositeScore = Math.max(compositeScore + 10, 62);
  }
  if (impersonationAnalysis.detected && impersonationAnalysis.score >= 55) {
    compositeScore = Math.max(compositeScore, Math.round(impersonationAnalysis.score * 0.78));
  }

  const boundedScore = Math.min(99, Math.max(1, Math.round(compositeScore)));

  const thresholdPercent = Math.min(100, Math.max(0, Math.round(threshold * 100)));
  const isSpam = boundedScore >= thresholdPercent;
  const prediction = isSpam ? 'SPAM' : 'NOT_SPAM';

  const confidenceAssessment = deriveConfidenceAssessment({
    spamScore: boundedScore,
    threshold,
    prediction,
    isManualOverride: false,
    riskFactors: {
      urgencyScore,
      financialScore,
      phishingScore,
      structuralScore,
    },
  });
  const confidence = confidenceAssessment.score;

  const specializedPatterns = threatDetectors
    .filter((m) => m.detected)
    .map((m) => `${m.label.replace(' Detection', '')} (${m.score}%): ${m.matchedSignals.slice(0, 2).join(', ')}`);

  const allDetectedPatterns = Array.from(
    new Set([
      ...specializedPatterns,
      ...detectedUrgency.map((u) => `Urgency cue: "${u}"`),
      ...detectedFinancial.map((f) => `Monetary indicator: "${f}"`),
      ...detectedPhishing.map((p) => `Credential/identity cue: "${p}"`),
      ...detectedStructural,
    ])
  ).slice(0, 30);

  const urgencyRisk: RiskFactor = {
    name: 'Urgency & Pressure',
    score: urgencyScore,
    description: 'Artificial deadlines, OTP panic tactics, threat of termination, or rush language.',
    detectedItems: detectedUrgency,
  };

  const financialRisk: RiskFactor = {
    name: 'Financial & Reward Bait',
    score: financialScore,
    description: 'Lottery prizes, fake job pay lures, inheritance claims, wire transfers, or advance fees.',
    detectedItems: detectedFinancial,
  };

  const phishingRisk: RiskFactor = {
    name: 'Credential & Identity Harvesting',
    score: phishingScore,
    description: 'Fake bank portals, OTP/2FA interception, malicious links, or spoofed identities.',
    detectedItems: detectedPhishing,
  };

  const structuralRisk: RiskFactor = {
    name: 'Headers, Attachments & Structure',
    score: structuralScore,
    description:
      'SPF/DKIM/DMARC failures, risky attachments, suspicious links, or high uppercase ratio.',
    detectedItems: detectedStructural,
  };

  const scoreSummary = {
    phishingScore,
    financialScore,
    urgencyScore,
    structuralScore,
  };
  const categoryInfo = determineEmailCategory(prediction, fullText, scoreSummary, {
    threatDetectors,
    headerAnalysis,
  });
  const autoTags = deriveEmailCategoryTags(prediction, fullText, scoreSummary, {
    threatDetectors,
    headerAnalysis,
    attachmentWarnings,
  });
  const categoryBreakdown = deriveMultiCategoryBreakdown(prediction, fullText, scoreSummary, {
    threatDetectors,
    headerAnalysis,
  });

  const scanClassification = deriveScanClassification({
    prediction,
    category: categoryInfo.category,
    spamScore: boundedScore,
    hasMaliciousUrl: maliciousUrls.length > 0,
    hasCriticalAttachment,
  });

  const allKeywords = Array.from(
    new Set([...detectedUrgency, ...detectedFinancial, ...detectedPhishing])
  );
  const explainableAi = buildExplainableAiReport({
    prediction,
    classification: scanClassification,
    category: categoryInfo.category,
    spamScore: boundedScore,
    confidence,
    confidenceReason: confidenceAssessment.reason,
    thresholdPercent,
    detectedKeywords: allKeywords,
    headerAnalysis,
    impersonation: impersonationAnalysis,
    attachmentWarnings,
    extractedUrlAnalyses,
    scores: scoreSummary,
    threatDetectors,
  });

  const explanation = isSpam
    ? `Classification flagged this message as ${scanClassification.toUpperCase()} (${boundedScore}% risk score · ${categoryInfo.category}). Key threat signals: ${allDetectedPatterns.slice(0, 2).join(' and ') || 'suspicious threat patterns'}.`
    : `Classification verified this message as ${scanClassification} (${boundedScore}% risk score · ${categoryInfo.category}). Content, attachment, link, and header checks show natural structure without active threat indicators.`;

  return {
    id: `pred-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: new Date().toISOString(),
    prediction,
    scanClassification,
    category: categoryInfo.category,
    categoryDescription: categoryInfo.description,
    tags: autoTags,
    categoryBreakdown,
    threatDetectors,
    headerAnalysis,
    attachmentWarnings,
    impersonationAnalysis,
    extractedUrlAnalyses,
    explainableAi,
    spamScore: boundedScore,
    confidence,
    thresholdApplied: threshold,
    isManualOverride: false,
    originalPrediction: prediction,
    flaggedAt: '',
    explanation,
    detectedPatterns: allDetectedPatterns,
    riskFactors: {
      urgencyRisk,
      financialRisk,
      phishingRisk,
      structuralRisk,
    },
    metrics: {
      charCount,
      wordCount,
      sentenceCount,
      capsRatioPercent,
      exclamationCount,
      dollarSignCount,
      linkCount,
    },
    inputSnapshot: {
      subject: subject || '(No Subject)',
      sender: sender || '(Unspecified Sender)',
      body,
      snippet: body.slice(0, 140).trim() + (body.length > 140 ? '...' : ''),
      ...(rawHeaders.trim() ? { rawHeaders: rawHeaders.trim() } : {}),
    },
  };
}

export async function analyzeEmail(
  request: EmailAnalysisRequest,
  threshold: number = 0.45
): Promise<PredictionResult> {
  return runSpamAnalysis(request, threshold);
}

/**
 * Computes rich insights (Explainable AI, extracted URLs, attachment warnings,
 * impersonation analysis, specialized threat detectors, scanClassification)
 * for any historical record loaded from Firestore without altering stored data.
 */
export function rehydratePredictionInsights(item: PredictionResult): PredictionResult {
  const subject = item.inputSnapshot?.subject || '';
  const isUrlRecord =
    item.id.startsWith('url-') ||
    subject.startsWith('URL Scan:') ||
    subject.startsWith('QR Scan (URL)');

  if (isUrlRecord && !item.explainableAi) {
    const urlRes = analyzeUrl(
      item.inputSnapshot?.body || subject.replace(/^URL Scan:\s*/, ''),
      item.thresholdApplied ?? 0.45
    );
    return {
      ...item,
      scanClassification:
        item.scanClassification ||
        deriveScanClassification({
          prediction: item.prediction,
          category: item.category,
          spamScore: item.spamScore,
          hasMaliciousUrl: urlRes.verdict === 'MALICIOUS',
        }),
      explainableAi: urlRes.explainableAi,
      extractedUrlAnalyses: [
        {
          url: urlRes.components.normalizedUrl,
          hostname: urlRes.components.hostname,
          verdict: urlRes.verdict,
          riskScore: urlRes.riskScore,
          confidence: urlRes.confidence,
          category: urlRes.category,
          detectedSignals: urlRes.detectedSignals,
          explanation: urlRes.explanation,
        },
      ],
    };
  }

  if (
    item.explainableAi &&
    item.threatDetectors &&
    item.attachmentWarnings &&
    item.impersonationAnalysis &&
    item.extractedUrlAnalyses
  ) {
    return item;
  }

  const fresh = runSpamAnalysis(
    {
      subject: item.inputSnapshot?.subject,
      sender: item.inputSnapshot?.sender,
      body: item.inputSnapshot?.body || '',
      rawHeaders: item.inputSnapshot?.rawHeaders,
    },
    item.thresholdApplied ?? 0.45
  );

  return {
    ...item,
    scanClassification:
      item.scanClassification ||
      deriveScanClassification({
        prediction: item.prediction,
        category: item.category || fresh.category,
        spamScore: item.spamScore,
        hasMaliciousUrl: (fresh.extractedUrlAnalyses || []).some((u) => u.verdict === 'MALICIOUS'),
        hasCriticalAttachment: (fresh.attachmentWarnings || []).some((w) => w.riskLevel === 'critical'),
      }),
    tags: item.tags || fresh.tags,
    categoryBreakdown: item.categoryBreakdown || fresh.categoryBreakdown,
    threatDetectors: item.threatDetectors || fresh.threatDetectors,
    headerAnalysis: item.headerAnalysis || fresh.headerAnalysis,
    attachmentWarnings: item.attachmentWarnings || fresh.attachmentWarnings,
    impersonationAnalysis: item.impersonationAnalysis || fresh.impersonationAnalysis,
    extractedUrlAnalyses: item.extractedUrlAnalyses || fresh.extractedUrlAnalyses,
    explainableAi: item.explainableAi || fresh.explainableAi,
  };
}
