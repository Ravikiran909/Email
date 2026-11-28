export type SpamPredictionLabel = 'SPAM' | 'NOT_SPAM';

export interface EmailAnalysisRequest {
  subject?: string;
  sender?: string;
  body: string;
}

export interface RiskFactor {
  name: string;
  score: number; // 0 to 100
  description: string;
  detectedItems: string[];
}

export interface EmailCategoryTag {
  tag: string;
  reason: string;
  tone: 'danger' | 'warning' | 'purple' | 'sky' | 'amber' | 'emerald' | 'blue' | 'slate';
}

export interface CategoryBreakdownItem {
  category: string;
  score: number; // 0 to 100
  detected: boolean;
  matchedCues: string[];
  reason: string;
  tone: 'danger' | 'warning' | 'purple' | 'sky' | 'amber' | 'emerald' | 'blue' | 'slate';
}

export interface PredictionResult {
  id: string;
  userId?: string;
  timestamp: string;
  prediction: SpamPredictionLabel;
  category: string; // e.g., 'Phishing', 'Promotional', 'Urgent', 'Social', 'Scam', 'Workplace & Team', 'Transactional'
  categoryDescription?: string;
  tags?: EmailCategoryTag[];
  categoryBreakdown?: CategoryBreakdownItem[];
  spamScore: number; // 0 to 100 (percentage)
  confidence: number; // 0 to 100
  thresholdApplied?: number; // 0.0 to 1.0 (default 0.45)
  isManualOverride?: boolean;
  originalPrediction?: SpamPredictionLabel;
  flaggedAt?: string;
  explanation: string;
  detectedPatterns: string[];
  riskFactors: {
    urgencyRisk: RiskFactor;
    financialRisk: RiskFactor;
    phishingRisk: RiskFactor;
    structuralRisk: RiskFactor;
  };
  metrics: {
    charCount: number;
    wordCount: number;
    sentenceCount: number;
    capsRatioPercent: number;
    exclamationCount: number;
    dollarSignCount: number;
    linkCount: number;
  };
  inputSnapshot: {
    subject: string;
    sender: string;
    body: string;
    snippet: string;
  };
}

export interface SampleEmail {
  id: string;
  title: string;
  category: string;
  sender: string;
  subject: string;
  body: string;
  expectedLabel: SpamPredictionLabel;
  reason: string;
}

export interface DashboardStats {
  totalAnalyzed: number;
  spamCount: number;
  legitimateCount: number;
  avgSpamScore: number;
  highestScore: number;
  lowestScore: number;
}

export type NotificationTriggerMode = 'critical_only' | 'high_or_critical' | 'any_elevated';

export type DailyDigestTriggerType = 'scheduled_daily' | 'manual_now';

export interface DailyNotificationSettings {
  id: string;
  userId: string;
  enabled: boolean;
  recipientEmail: string;
  dailyHourLocal: number;
  triggerMode: NotificationTriggerMode;
  minSpamScoreThreshold: number;
  lastSentAt: string;
  lastSentDateKey: string;
  skippedDateKey: string;
}

export interface NotificationLogEntry {
  id: string;
  userId: string;
  sentAt: string;
  dateKey: string;
  recipientEmail: string;
  subject: string;
  alertLevel: 'critical' | 'high' | 'elevated' | 'nominal';
  highThreatCount: number;
  phishing24hCount: number;
  peakSpamScore: number;
  triggerType: DailyDigestTriggerType;
  gmailMessageId: string;
}

