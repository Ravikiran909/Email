export type SpamPredictionLabel = 'SPAM' | 'NOT_SPAM';

export type ScanClassification =
  | 'Safe'
  | 'Suspicious'
  | 'Spam'
  | 'Phishing'
  | 'Scam'
  | 'Promotional'
  | 'Malicious';

export type ThreatModuleId =
  | 'phishing'
  | 'fake_bank_payment'
  | 'otp_scam'
  | 'lottery_prize'
  | 'job_scam'
  | 'impersonation';

export type ThreatRiskLevel = 'critical' | 'high' | 'moderate' | 'low' | 'none';

export interface ThreatModuleAssessment {
  id: ThreatModuleId;
  label: string;
  detected: boolean;
  riskLevel: ThreatRiskLevel;
  score: number; // 0 to 100
  matchedSignals: string[];
  summary: string;
  recommendation: string;
}

export interface AttachmentThreatWarning {
  filename: string;
  extension: string;
  riskLevel: 'critical' | 'high' | 'moderate' | 'low';
  reason: string;
  recommendation: string;
}

export interface ImpersonationAnalysisResult {
  detected: boolean;
  riskLevel: ThreatRiskLevel;
  score: number; // 0 to 100
  spoofedTarget: string | null;
  impersonationType: 'brand' | 'executive' | 'hr_payroll' | 'banking' | 'none';
  indicators: string[];
  summary: string;
  recommendation: string;
}

export interface ExtractedEmailUrlScan {
  url: string;
  hostname: string;
  verdict: 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS';
  riskScore: number;
  confidence: number;
  category: string;
  detectedSignals: string[];
  explanation: string;
}

export interface ExplainableAiReport {
  headline: string;
  verdictSummary: string;
  whySuspicious: string[];
  suspiciousKeywords: string[];
  urlPatterns: string[];
  senderTrustIndicators: string[];
  domainRiskIndicators: string[];
  attachmentIndicators: string[];
  riskScoreExplanation: string;
  confidenceExplanation: string;
  safetyRecommendations: string[];
}

export interface ThreatIntelProviderResult {
  provider: 'Google Safe Browsing' | 'VirusTotal' | 'URLhaus' | 'Redirect & TLS Probe';
  status: 'matched_threat' | 'no_match_found' | 'unavailable' | 'rate_limited' | 'error';
  configured: boolean;
  details: string;
  threatLabels: string[];
  checkedAt: string;
}

export interface ThreatIntelCheckResponse {
  url: string;
  hostname: string;
  resolvedIp: string | null;
  checkedAt: string;
  threatMatched: boolean;
  liveProvidersConfigured: number;
  finalRedirectUrl: string;
  redirectCount: number;
  providers: ThreatIntelProviderResult[];
  caveat: string;
}

export type ThreatReportCategory =
  | 'spam_email'
  | 'phishing_email'
  | 'malicious_url'
  | 'suspicious_website';

export type ThreatReportStatus =
  | 'pending_review'
  | 'verified_threat'
  | 'dismissed_false_positive';

export interface ThreatReportRecord {
  id: string;
  userId: string;
  reportType: ThreatReportCategory;
  targetValue: string;
  subjectOrTitle: string;
  description: string;
  status: ThreatReportStatus;
  autoValidationScore: number;
  autoValidationNotes: string;
  createdAt: string;
  reviewedAt?: string;
}

export type HeaderAuthStatus = 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'missing';

export interface HeaderAnomaly {
  id: string;
  severity: 'critical' | 'high' | 'warning' | 'info';
  title: string;
  detail: string;
  field: string;
}

export interface EmailHeaderAnalysisResult {
  hasRawHeaders: boolean;
  from: string;
  fromDisplayName: string;
  fromEmail: string;
  fromDomain: string;
  replyTo: string;
  replyToDomain: string;
  returnPath: string;
  returnPathDomain: string;
  spf: HeaderAuthStatus;
  dkim: HeaderAuthStatus;
  dmarc: HeaderAuthStatus;
  receivedCount: number;
  originatingIps: string[];
  messageId: string;
  messageIdDomain: string;
  xMailer: string;
  anomalies: HeaderAnomaly[];
  headerRiskScore: number; // 0 to 100
  summary: string;
}

export interface EmailAnalysisRequest {
  subject?: string;
  sender?: string;
  body: string;
  rawHeaders?: string;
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
  scanClassification?: ScanClassification;
  category: string; // e.g., 'Phishing', 'Fake Bank & Payment', 'OTP Scam', 'Lottery & Prize', 'Job Scam', 'Impersonation', 'Promotional', 'Urgent', 'Social', 'Scam', 'Workplace & Team', 'Transactional'
  categoryDescription?: string;
  tags?: EmailCategoryTag[];
  categoryBreakdown?: CategoryBreakdownItem[];
  threatDetectors?: ThreatModuleAssessment[];
  headerAnalysis?: EmailHeaderAnalysisResult;
  attachmentWarnings?: AttachmentThreatWarning[];
  impersonationAnalysis?: ImpersonationAnalysisResult;
  extractedUrlAnalyses?: ExtractedEmailUrlScan[];
  explainableAi?: ExplainableAiReport;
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
    rawHeaders?: string;
  };
}

export interface SampleEmail {
  id: string;
  title: string;
  category: string;
  sender: string;
  subject: string;
  body: string;
  rawHeaders?: string;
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

export interface GlobalThreatFeedStatus {
  id: 'openphish' | 'spamhaus_drop' | 'feodo_tracker' | 'urlhaus_recent';
  name: string;
  status: 'live' | 'unavailable' | 'rate_limited';
  itemCount: number;
  updatedAt: string | null;
  note: string;
}

export interface GlobalTrendSlice {
  label: string;
  count: number;
  sharePercent: number;
}

export interface GlobalPhishingIndicator {
  url: string;
  hostname: string;
  suffix: string;
  targetTheme: string;
  source: string;
}

export interface GlobalBotnetOriginRow {
  country: string;
  count: number;
  sharePercent: number;
}

export interface GlobalDailyCategoryPoint {
  date: string;
  label: string;
  phishing: number;
  credentialSso: number;
  financialScam: number;
  malwareSpam: number;
  total: number;
  isLiveSnapshot: boolean;
}

export interface GlobalCountryThreatHeat {
  isoNumeric: string;
  isoAlpha2: string;
  countryName: string;
  region: string;
  totalIndicators: number;
  phishingUrls: number;
  spamNetblocks: number;
  botnetC2Nodes: number;
  threatIntensity: number;
  sharePercent: number;
  topThemes: string[];
  attributionNote: string;
}

export interface GlobalRegionalThreatSummary {
  region: string;
  rirRegistry: 'ARIN' | 'RIPE NCC' | 'APNIC' | 'LACNIC' | 'AFRINIC';
  totalIndicators: number;
  phishingUrls: number;
  spamNetblocks: number;
  botnetC2Nodes: number;
  sharePercent: number;
  topCountries: string[];
}

export interface GlobalThreatIntelligenceResponse {
  fetchedAt: string;
  cacheTtlSeconds: number;
  cached: boolean;
  trendSourceMode?: 'live_multi_day' | 'live_snapshot_with_baseline';
  feeds: GlobalThreatFeedStatus[];
  metrics: {
    activePhishingUrls: number;
    spamhausDropCidrs: number;
    activeBotnetC2Nodes: number;
    distinctAbusedSuffixes: number;
  };
  abusedSuffixes: GlobalTrendSlice[];
  targetedThemes: GlobalTrendSlice[];
  malwareFamilies: GlobalTrendSlice[];
  topOriginCountries: GlobalBotnetOriginRow[];
  recentPhishingSamples: GlobalPhishingIndicator[];
  sevenDayTrends?: GlobalDailyCategoryPoint[];
  globalGeoHeatmap?: GlobalCountryThreatHeat[];
  regionalThreatSummary?: GlobalRegionalThreatSummary[];
}

export type EmergencyAlertChannel = 'emergency_contact' | 'email' | 'both';

export type EmergencyDeliveryStatus =
  | 'not_requested'
  | 'awaiting_confirmation'
  | 'sent'
  | 'failed';

export interface EmergencyAlertSettings {
  id: string;
  userId: string;
  alertsEnabled: boolean;
  autoAlertEnabled: boolean;
  autoAlertMinConfidence: number;
  defaultAlertChannel: 'ask_each_time' | EmergencyAlertChannel;
  includeMessageExcerpt: boolean;
  dataAccessConsentGranted: boolean;
  dataAccessConsentAt: string;
  contactName: string;
  contactPhone: string;
  contactPhoneVerified: boolean;
  contactPhoneVerifiedAt: string;
  alertEmail: string;
  alertEmailVerified: boolean;
  alertEmailVerifiedAt: string;
}

export interface EmergencyAlertLog {
  id: string;
  userId: string;
  createdAtIso: string;
  detectionId: string;
  channelType: 'email' | 'sms' | 'call' | 'url';
  senderOrCaller: string;
  detectionResult: string;
  confidenceScore: number;
  spamScore: number;
  reason: string;
  requestedChannels: EmergencyAlertChannel;
  smsStatus: EmergencyDeliveryStatus;
  smsTargetMasked: string;
  smsError: string;
  emailStatus: EmergencyDeliveryStatus;
  emailTarget: string;
  emailError: string;
  emailSubject: string;
  triggeredBy: 'manual' | 'auto_enabled';
}

export interface EmergencyDetectionContext {
  detectionId: string;
  channelType: 'email' | 'sms' | 'call' | 'url';
  senderOrCaller: string;
  detectionResult: string;
  confidenceScore: number;
  spamScore: number;
  detectedAt: string;
  reason: string;
  excerpt?: string;
}

export interface EmergencyAlertProviderStatus {
  resendConfigured: boolean;
  twilioConfigured: boolean;
  gmailRelaySupported: boolean;
}

