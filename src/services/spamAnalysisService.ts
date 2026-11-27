import {
  CategoryBreakdownItem,
  EmailAnalysisRequest,
  EmailCategoryTag,
  PredictionResult,
  RiskFactor,
} from '../types';

const URGENCY_TRIGGERS = [
  'urgent',
  'urgently',
  'immediately',
  'immediate action',
  'within 24 hours',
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

/**
 * Automated Categorization for Email Classifier.
 * Identifies specific threat sub-categories (Phishing, Scam, Marketing, etc.)
 * or legitimate message categories (Workplace & Team, Transactional, etc.).
 */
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

/**
 * Automatically tags an analyzed email with content-driven labels such as
 * 'Phishing', 'Promotional', 'Urgent', 'Social', etc.
 */
export function deriveEmailCategoryTags(
  prediction: 'SPAM' | 'NOT_SPAM',
  fullText: string,
  scores: {
    phishingScore: number;
    financialScore: number;
    urgencyScore: number;
    structuralScore: number;
  }
): EmailCategoryTag[] {
  const tags: EmailCategoryTag[] = [];
  const lower = fullText.toLowerCase();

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
  if (scores.financialScore >= 25 || financialHits.length > 0) {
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

/**
 * Produces a multi-category signal breakdown (Phishing, Promotional, Scam, Urgent,
 * plus Social/Transactional/Workplace when active) with per-category intensity scores.
 */
export function deriveMultiCategoryBreakdown(
  prediction: 'SPAM' | 'NOT_SPAM',
  fullText: string,
  scores: {
    phishingScore: number;
    financialScore: number;
    urgencyScore: number;
    structuralScore: number;
  }
): CategoryBreakdownItem[] {
  const lower = fullText.toLowerCase();

  const phishingHits = Array.from(
    new Set([
      ...PHISHING_TRIGGERS.filter((k) => lower.includes(k)),
      ...PHISHING_CATEGORY_KEYWORDS.filter((k) => lower.includes(k)),
    ])
  );
  const phishingIntensity = Math.min(
    100,
    Math.max(scores.phishingScore, phishingHits.length * 25)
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
      matchedCues: phishingHits.slice(0, 4),
      reason:
        phishingHits.length > 0
          ? `Matched ${phishingHits.slice(0, 2).join(', ')}`
          : phishingIntensity >= 25
          ? 'Elevated credential/link risk'
          : 'No credential harvesting cues',
      tone: 'danger',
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

/**
 * Derives classification certainty (High, Medium, Low) and numeric score
 * from the calculated risk factor scores, composite spam risk, and active threshold.
 */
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

/**
 * Automated Categorization for Email Classifier.
 * Identifies primary category labels (Phishing, Promotional, Urgent, Social, etc.)
 * based on analyzed email content and signal scores.
 */
export function determineEmailCategory(
  prediction: 'SPAM' | 'NOT_SPAM',
  fullText: string,
  scores: {
    phishingScore: number;
    financialScore: number;
    urgencyScore: number;
    structuralScore: number;
  }
): { category: string; description: string } {
  const lower = fullText.toLowerCase();

  if (prediction === 'SPAM') {
    // 1. Phishing / Credential Harvesting
    const hasPhishingKeywords = PHISHING_CATEGORY_KEYWORDS.some((k) => lower.includes(k));
    if (scores.phishingScore >= 25 || hasPhishingKeywords) {
      return {
        category: 'Phishing',
        description:
          'Attempts to harvest credentials, passwords, or personal identity info under false security pretenses.',
      };
    }

    // 2. Financial & Advance-Fee Fraud
    const hasFinancialKeywords = FINANCIAL_CATEGORY_KEYWORDS.some((k) => lower.includes(k));
    if (scores.financialScore >= 25 || hasFinancialKeywords) {
      return {
        category: 'Scam',
        description:
          'Promises large monetary payouts, lottery prizes, or inheritance transfers in exchange for bank info or upfront clearing fees.',
      };
    }

    // 3. Promotional / Marketing Spam
    const hasPromotionalKeywords = PROMOTIONAL_KEYWORDS.some((k) => lower.includes(k));
    if (hasPromotionalKeywords) {
      return {
        category: 'Promotional',
        description:
          'Unsolicited commercial promotion, sweepstakes lure, discount blast, or deceptive gift card incentive.',
      };
    }

    // 4. Urgent Extortion & Pressure Tactics
    if (scores.urgencyScore >= 30 || URGENCY_TRIGGERS.some((k) => lower.includes(k))) {
      return {
        category: 'Urgent',
        description:
          'Employs manufactured deadlines, account termination warnings, or panic-inducing pressure tactics.',
      };
    }

    // 5. Social Engineering / Fake Social Notification
    if (SOCIAL_KEYWORDS.some((k) => lower.includes(k))) {
      return {
        category: 'Social',
        description:
          'Impersonates social network alerts, connection requests, or community messages to drive clicks.',
      };
    }

    return {
      category: 'General Spam',
      description:
        'Contains high-density unsolicited noise, aggressive punctuation, or untrusted structural markers.',
    };
  } else {
    // Legitimate Sub-Categories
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

/**
 * Evaluates linguistic signals, keyword densities, and structural email metrics
 * to classify an email message as SPAM or NOT_SPAM.
 */
export function runSpamAnalysis(
  request: EmailAnalysisRequest,
  threshold: number = 0.45
): PredictionResult {
  const subject = request.subject || '';
  const sender = request.sender || '';
  const body = request.body || '';
  const fullText = `${subject} ${sender} ${body}`.toLowerCase();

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
  const linksMatch = body.match(/https?:\/\/[^\s]+/gi) || [];
  const linkCount = linksMatch.length;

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

  const detectedPhishing: string[] = [];
  PHISHING_TRIGGERS.forEach((pattern) => {
    if (fullText.includes(pattern)) {
      detectedPhishing.push(pattern);
    }
  });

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
  SUSPICIOUS_DOMAINS.forEach((tld) => {
    if (fullText.includes(tld)) {
      detectedStructural.push(`Suspicious domain pattern (${tld})`);
    }
  });

  // 3. Category Score Calculations (0 to 100)
  const urgencyScore = Math.min(
    100,
    detectedUrgency.length * 28 + (fullText.includes('urgent') ? 20 : 0)
  );
  const financialScore = Math.min(
    100,
    detectedFinancial.length * 26 + dollarSignCount * 12
  );
  const phishingScore = Math.min(
    100,
    detectedPhishing.length * 30 + (linkCount > 0 ? 15 : 0)
  );
  const structuralScore = Math.min(
    100,
    (capsRatioPercent > 25 ? 35 : capsRatioPercent > 15 ? 15 : 0) +
      Math.min(30, exclamationCount * 8) +
      Math.min(35, linkCount * 15)
  );

  // 4. Weighted Composite Score
  // Weights: Phishing (35%), Urgency (25%), Financial (25%), Structural (15%)
  const weightedSum =
    phishingScore * 0.35 +
    urgencyScore * 0.25 +
    financialScore * 0.25 +
    structuralScore * 0.15;

  const boundedScore = Math.min(99, Math.max(1, Math.round(weightedSum)));

  // Determination: score >= thresholdPercent is classified as SPAM
  const thresholdPercent = Math.min(100, Math.max(0, Math.round(threshold * 100)));
  const isSpam = boundedScore >= thresholdPercent;
  const prediction = isSpam ? 'SPAM' : 'NOT_SPAM';

  // Confidence estimation based on distance from decision boundary and risk factor alignment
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

  const allDetectedPatterns = [
    ...detectedUrgency.map((u) => `Urgency cue: "${u}"`),
    ...detectedFinancial.map((f) => `Monetary indicator: "${f}"`),
    ...detectedPhishing.map((p) => `Credential request: "${p}"`),
    ...detectedStructural,
  ];

  const urgencyRisk: RiskFactor = {
    name: 'Urgency & Pressure',
    score: urgencyScore,
    description: 'Artificial deadlines, threat of termination, or rush tactics.',
    detectedItems: detectedUrgency,
  };

  const financialRisk: RiskFactor = {
    name: 'Financial & Reward Bait',
    score: financialScore,
    description: 'Promises of unclaimed funds, lotteries, wire instructions, or gift cards.',
    detectedItems: detectedFinancial,
  };

  const phishingRisk: RiskFactor = {
    name: 'Credential & Identity Harvesting',
    score: phishingScore,
    description: 'Direct requests for personal info, portal logins, or passwords.',
    detectedItems: detectedPhishing,
  };

  const structuralRisk: RiskFactor = {
    name: 'Stylistic & Structural Anomalies',
    score: structuralScore,
    description:
      'High uppercase ratio, multiple links, exclamation density, or untrusted domains.',
    detectedItems: detectedStructural,
  };

  const scoreSummary = {
    phishingScore,
    financialScore,
    urgencyScore,
    structuralScore,
  };
  const categoryInfo = determineEmailCategory(prediction, fullText, scoreSummary);
  const autoTags = deriveEmailCategoryTags(prediction, fullText, scoreSummary);
  const categoryBreakdown = deriveMultiCategoryBreakdown(prediction, fullText, scoreSummary);

  const explanation = isSpam
    ? `Classification flagged this message as SPAM (${boundedScore}% risk score · ${categoryInfo.category}). Key threat signals detected: ${allDetectedPatterns.slice(0, 2).join(' and ') || 'suspicious threat patterns'}.`
    : `Classification verified this message as NOT SPAM (${boundedScore}% risk score · ${categoryInfo.category}). The text exhibits natural linguistic structure without urgent phishing or financial lure indicators.`;

  return {
    id: `pred-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: new Date().toISOString(),
    prediction,
    category: categoryInfo.category,
    categoryDescription: categoryInfo.description,
    tags: autoTags,
    categoryBreakdown,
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
    },
  };
}

export async function analyzeEmail(
  request: EmailAnalysisRequest,
  threshold: number = 0.45
): Promise<PredictionResult> {
  return runSpamAnalysis(request, threshold);
}
