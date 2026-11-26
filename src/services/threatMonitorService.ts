import { PredictionResult } from '../types';

export type ThreatAlertLevel = 'critical' | 'high' | 'elevated' | 'nominal';

export interface ThreatPatternAlert {
  pattern: string;
  totalHits: number;
  hits24h: number;
  maxSpamScore: number;
  latestTimestamp: string;
}

export interface RepeatThreatSender {
  sender: string;
  domain: string;
  count: number;
  count24h: number;
  avgSpamScore: number;
  latestRecord: PredictionResult;
}

export interface ThreatAlertsSummary {
  alertLevel: ThreatAlertLevel;
  windowHours: 24;
  totalRecent24h: number;
  spam24h: PredictionResult[];
  phishing24h: PredictionResult[];
  hasPhishingBurst24h: boolean;
  avgPhishingRisk24h: number;
  peakPhishingScore24h: number;
  highRiskSpamRecent: PredictionResult[];
  repeatedPatterns: ThreatPatternAlert[];
  repeatSenders: RepeatThreatSender[];
  uniquePhishingSenders24h: number;
  lastPhishingAt: string | null;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const RECENT_HISTORY_WINDOW_MS = 30 * DAY_MS;

export function isPhishingAttempt(record: PredictionResult): boolean {
  if (record.prediction !== 'SPAM') return false;

  const category = (record.category || '').toLowerCase();
  if (
    category.includes('phish') ||
    category.includes('credential') ||
    category.includes('brand spoof')
  ) {
    return true;
  }

  const phishingFactorScore = record.riskFactors?.phishingRisk?.score ?? 0;
  if (phishingFactorScore >= 35) {
    return true;
  }

  return (record.detectedPatterns || []).some((pattern) =>
    /phish|credential|password|spoof|impersonat|verification portal|unauthorized sign-in|open redirect/i.test(
      pattern
    )
  );
}

function extractSenderDomain(sender: string): string {
  const match = (sender || '').match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  if (match) return match[1].toLowerCase();
  return (sender || 'unknown').trim().toLowerCase();
}

export function evaluateThreatAlerts(
  history: PredictionResult[],
  nowMs: number = Date.now()
): ThreatAlertsSummary {
  const cutoff24h = nowMs - DAY_MS;
  const cutoffRecent = nowMs - RECENT_HISTORY_WINDOW_MS;

  const sortedHistory = [...history].sort(
    (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );

  const recent24h = sortedHistory.filter((item) => {
    const ts = new Date(item.timestamp).getTime();
    return Number.isFinite(ts) && ts >= cutoff24h && ts <= nowMs + 60_000;
  });

  const spam24h = recent24h.filter((item) => item.prediction === 'SPAM');
  const phishing24h = spam24h.filter(isPhishingAttempt);
  const hasPhishingBurst24h = phishing24h.length >= 2;

  const avgPhishingRisk24h =
    phishing24h.length > 0
      ? Math.round(
          phishing24h.reduce((sum, item) => sum + item.spamScore, 0) /
            phishing24h.length
        )
      : 0;

  const peakPhishingScore24h =
    phishing24h.length > 0
      ? Math.max(...phishing24h.map((item) => item.spamScore))
      : 0;

  const uniquePhishingSenders24h = new Set(
    phishing24h.map((item) =>
      (item.inputSnapshot?.sender || item.id).trim().toLowerCase()
    )
  ).size;

  const recentSpamPool = sortedHistory.filter((item) => {
    if (item.prediction !== 'SPAM') return false;
    const ts = new Date(item.timestamp).getTime();
    return Number.isFinite(ts) && ts >= cutoffRecent;
  });

  const effectiveSpamPool =
    recentSpamPool.length > 0
      ? recentSpamPool
      : sortedHistory.filter((item) => item.prediction === 'SPAM');

  const highRiskSpamRecent = effectiveSpamPool.filter(
    (item) => item.spamScore >= 65 || isPhishingAttempt(item)
  );

  // Aggregate recurring threat patterns across recent spam records
  const patternMap = new Map<
    string,
    {
      pattern: string;
      totalHits: number;
      hits24h: number;
      maxSpamScore: number;
      latestTimestamp: string;
    }
  >();

  effectiveSpamPool.forEach((item) => {
    const ts = new Date(item.timestamp).getTime();
    const is24h = Number.isFinite(ts) && ts >= cutoff24h;
    (item.detectedPatterns || []).forEach((pattern) => {
      const existing = patternMap.get(pattern);
      if (!existing) {
        patternMap.set(pattern, {
          pattern,
          totalHits: 1,
          hits24h: is24h ? 1 : 0,
          maxSpamScore: item.spamScore,
          latestTimestamp: item.timestamp,
        });
      } else {
        existing.totalHits += 1;
        if (is24h) existing.hits24h += 1;
        if (item.spamScore > existing.maxSpamScore) {
          existing.maxSpamScore = item.spamScore;
        }
        if (
          new Date(item.timestamp).getTime() >
          new Date(existing.latestTimestamp).getTime()
        ) {
          existing.latestTimestamp = item.timestamp;
        }
      }
    });
  });

  const repeatedPatterns = Array.from(patternMap.values())
    .sort((a, b) => {
      if (b.hits24h !== a.hits24h) return b.hits24h - a.hits24h;
      if (b.totalHits !== a.totalHits) return b.totalHits - a.totalHits;
      return b.maxSpamScore - a.maxSpamScore;
    })
    .slice(0, 5);

  // Detect repeat offending senders / domains across spam records
  const senderMap = new Map<
    string,
    {
      sender: string;
      domain: string;
      count: number;
      count24h: number;
      scoreSum: number;
      latestRecord: PredictionResult;
    }
  >();

  effectiveSpamPool.forEach((item) => {
    const sender = (item.inputSnapshot?.sender || 'Unknown Sender').trim();
    const domain = extractSenderDomain(sender);
    const key = domain || sender.toLowerCase();
    const ts = new Date(item.timestamp).getTime();
    const is24h = Number.isFinite(ts) && ts >= cutoff24h;

    const existing = senderMap.get(key);
    if (!existing) {
      senderMap.set(key, {
        sender,
        domain,
        count: 1,
        count24h: is24h ? 1 : 0,
        scoreSum: item.spamScore,
        latestRecord: item,
      });
    } else {
      existing.count += 1;
      if (is24h) existing.count24h += 1;
      existing.scoreSum += item.spamScore;
      if (
        new Date(item.timestamp).getTime() >
        new Date(existing.latestRecord.timestamp).getTime()
      ) {
        existing.latestRecord = item;
      }
    }
  });

  const repeatSenders: RepeatThreatSender[] = Array.from(senderMap.values())
    .filter((entry) => entry.count >= 2 || entry.count24h >= 1)
    .map((entry) => ({
      sender: entry.sender,
      domain: entry.domain,
      count: entry.count,
      count24h: entry.count24h,
      avgSpamScore: Math.round(entry.scoreSum / entry.count),
      latestRecord: entry.latestRecord,
    }))
    .sort((a, b) => {
      if (b.count24h !== a.count24h) return b.count24h - a.count24h;
      if (b.count !== a.count) return b.count - a.count;
      return b.avgSpamScore - a.avgSpamScore;
    })
    .slice(0, 4);

  let alertLevel: ThreatAlertLevel = 'nominal';
  if (
    phishing24h.length >= 3 ||
    (phishing24h.length >= 2 && avgPhishingRisk24h >= 75)
  ) {
    alertLevel = 'critical';
  } else if (hasPhishingBurst24h || spam24h.length >= 3) {
    alertLevel = 'high';
  } else if (highRiskSpamRecent.length > 0 || spam24h.length > 0) {
    alertLevel = 'elevated';
  }

  return {
    alertLevel,
    windowHours: 24,
    totalRecent24h: recent24h.length,
    spam24h,
    phishing24h,
    hasPhishingBurst24h,
    avgPhishingRisk24h,
    peakPhishingScore24h,
    highRiskSpamRecent,
    repeatedPatterns,
    repeatSenders,
    uniquePhishingSenders24h,
    lastPhishingAt: phishing24h[0]?.timestamp || null,
  };
}
