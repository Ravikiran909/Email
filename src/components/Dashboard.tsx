import React, { useState, useMemo } from 'react';
import {
  BarChart3,
  ShieldAlert,
  ShieldCheck,
  Percent,
  Trash2,
  Search,
  Mail,
  Link2,
  ChevronRight,
  TrendingUp,
  Download,
  Check,
  FileSpreadsheet,
  FileJson,
  Flag,
  Layers,
  AlertTriangle,
  Activity,
  X,
  Plus,
  AtSign,
  Radar,
  Globe,
} from 'lucide-react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  BarChart,
  Bar,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ReferenceLine,
} from 'recharts';
import {
  DailyNotificationSettings,
  NotificationLogEntry,
  PredictionResult,
} from '../types';
import { SpamOriginHeatmap } from './SpamOriginHeatmap';
import { ThreatAlerts } from './ThreatAlerts';
import { DailyDigestPanel } from './DailyDigestPanel';
import { ThreatIntelligencePanel } from './ThreatIntelligencePanel';
import { GlobalThreatTrendsWidget } from './GlobalThreatTrendsWidget';
import { GlobalThreatHeatmapWidget } from './GlobalThreatHeatmapWidget';
import { DailyDigestEvaluation } from '../services/dailyDigestService';
import { rehydratePredictionInsights } from '../services/spamAnalysisService';
import {
  COUNTRY_CATALOG,
  resolveSpamOriginCountry,
} from '../services/geoOriginService';

interface DashboardProps {
  history: PredictionResult[];
  onClearHistory: () => void;
  onSelectPrediction: (prediction: PredictionResult) => void;
  onNavigateToDetector: () => void;
  onNavigateToUrlScanner?: () => void;
  onNavigateToHistory?: () => void;
  onInspectUrl?: (url: string) => void;
  onDownloadSuccess?: (info: {
    format: 'CSV' | 'JSON' | 'PDF';
    filename: string;
    recordCount: number;
  }) => void;
  notificationSettings?: DailyNotificationSettings | null;
  digestEvaluation?: DailyDigestEvaluation | null;
  notificationLogs?: NotificationLogEntry[];
  hasGmailToken?: boolean;
  isConnectingGmail?: boolean;
  onUpdateNotificationSettings?: (next: DailyNotificationSettings) => Promise<void>;
  onConnectGmail?: () => Promise<void>;
  onOpenDigestSendModal?: (triggerType: 'scheduled_daily' | 'manual_now') => void;
}

const CATEGORY_COLORS: Record<string, string> = {
  Phishing: '#e11d48',
  'Fake Bank & Payment': '#e11d48',
  'OTP Scam': '#f97316',
  'Lottery & Prize': '#f59e0b',
  'Job Scam': '#d97706',
  Impersonation: '#ef4444',
  Scam: '#f97316',
  'Financial Scam': '#f97316',
  Promotional: '#8b5cf6',
  Marketing: '#8b5cf6',
  'Marketing Spam': '#8b5cf6',
  Urgent: '#dc2626',
  'Urgent Threat': '#dc2626',
  Social: '#0284c7',
  'General Spam': '#f43f5e',
  'Phishing URL': '#e11d48',
  'Typosquatting / Brand Spoof': '#e11d48',
  'Malicious URI': '#dc2626',
  'Suspicious Redirect': '#f59e0b',
  'Safe Link': '#10b981',
  Transactional: '#2563eb',
  'Work & Collaboration': '#059669',
  'Workplace & Team': '#059669',
  'Legitimate Correspondence': '#10b981',
  Legitimate: '#10b981',
};

function getRecordScanType(item: PredictionResult): 'URL' | 'QR' | 'EMAIL' {
  const sub = item.inputSnapshot?.subject || '';
  if (
    item.id.startsWith('url-') ||
    item.id.startsWith('bulk-url-') ||
    sub.startsWith('URL Scan:') ||
    sub.startsWith('Bulk URL:')
  ) {
    return 'URL';
  }
  if (item.id.startsWith('qr-') || sub.startsWith('QR Scan')) {
    return 'QR';
  }
  return 'EMAIL';
}

function extractSenderDomainFromRecord(item: PredictionResult): string | null {
  const sender = (item.inputSnapshot?.sender || '').trim();
  const body = item.inputSnapshot?.body || '';

  const emailMatch = sender.match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  if (emailMatch) {
    return emailMatch[1].toLowerCase();
  }

  const hostLine = body.match(/^(?:Host|URL):\s*(.+)$/im);
  if (hostLine) {
    const candidate = hostLine[1].trim();
    try {
      const parsed = new URL(
        candidate.includes('://') ? candidate : `https://${candidate}`
      );
      if (parsed.hostname) return parsed.hostname.toLowerCase();
    } catch {
      const fallback = candidate.match(/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
      if (fallback) return fallback[1].toLowerCase();
    }
  }

  const bareDomain = sender.match(/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  if (bareDomain) {
    return bareDomain[1].toLowerCase();
  }

  return null;
}

export const Dashboard: React.FC<DashboardProps> = ({
  history,
  onClearHistory,
  onSelectPrediction,
  onNavigateToDetector,
  onNavigateToUrlScanner,
  onNavigateToHistory,
  onInspectUrl,
  onDownloadSuccess,
  notificationSettings,
  digestEvaluation,
  notificationLogs = [],
  hasGmailToken = false,
  isConnectingGmail = false,
  onUpdateNotificationSettings,
  onConnectGmail,
  onOpenDigestSendModal,
}) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [filterType, setFilterType] = useState<'ALL' | 'SPAM' | 'NOT_SPAM'>('ALL');
  const [timeframe, setTimeframe] = useState<'all' | '30d' | '7d'>('all');
  const [selectedCategory, setSelectedCategory] = useState<string | null>(null);
  const [selectedCountryIso, setSelectedCountryIso] = useState<string | null>(null);
  const [dashboardView, setDashboardView] = useState<'overview' | 'global_heatmap'>('overview');
  const [chartView, setChartView] = useState<'30days' | 'risk' | 'cumulative'>('30days');
  const [showClearConfirm, setShowClearConfirm] = useState(false);
  const [csvDownloaded, setCsvDownloaded] = useState(false);
  const [jsonDownloaded, setJsonDownloaded] = useState(false);

  const scopedHistory = useMemo(() => {
    const nowMs = Date.now();
    const dayMs = 24 * 60 * 60 * 1000;

    return history.filter((item) => {
      if (timeframe === '30d') {
        const ageMs = nowMs - new Date(item.timestamp).getTime();
        if (ageMs > 30 * dayMs) return false;
      } else if (timeframe === '7d') {
        const ageMs = nowMs - new Date(item.timestamp).getTime();
        if (ageMs > 7 * dayMs) return false;
      }
      return true;
    });
  }, [history, timeframe]);

  const enrichedScoped = useMemo(() => {
    return scopedHistory.map((item) => ({
      raw: item,
      hydrated: rehydratePredictionInsights(item),
      scanType: getRecordScanType(item),
    }));
  }, [scopedHistory]);

  // Core KPI Stats & 8 Platform Cards (strictly derived from real DB records)
  const totalAnalyzed = scopedHistory.length;
  const spamItems = useMemo(
    () => scopedHistory.filter((item) => item.prediction === 'SPAM'),
    [scopedHistory]
  );
  const legitItems = useMemo(
    () => scopedHistory.filter((item) => item.prediction === 'NOT_SPAM'),
    [scopedHistory]
  );

  const spamCount = spamItems.length;
  const legitCount = legitItems.length;
  const overrideCount = scopedHistory.filter((item) => item.isManualOverride).length;
  const spamRate = totalAnalyzed > 0 ? Math.round((spamCount / totalAnalyzed) * 100) : 0;
  const legitRate = totalAnalyzed > 0 ? Math.round((legitCount / totalAnalyzed) * 100) : 0;

  const socKpis = useMemo(() => {
    let totalUrlsScanned = 0;
    let totalEmailsScanned = 0;
    let spamEmailsDetected = 0;
    let phishingEmailsDetected = 0;
    let maliciousUrlsDetected = 0;
    let safeScans = 0;
    let suspiciousScans = 0;

    for (const { raw, hydrated, scanType } of enrichedScoped) {
      const cls = hydrated.scanClassification || (raw.prediction === 'SPAM' ? 'Spam' : 'Safe');

      if (scanType === 'URL') {
        totalUrlsScanned++;
        if (cls === 'Malicious' || cls === 'Phishing' || raw.spamScore >= 60) {
          maliciousUrlsDetected++;
        } else if (cls === 'Suspicious') {
          suspiciousScans++;
        } else {
          safeScans++;
        }
      } else if (scanType === 'EMAIL') {
        totalEmailsScanned++;
        if (cls === 'Phishing') {
          phishingEmailsDetected++;
        } else if (cls === 'Spam' || cls === 'Scam' || cls === 'Malicious') {
          spamEmailsDetected++;
        } else if (cls === 'Suspicious') {
          suspiciousScans++;
        } else {
          safeScans++;
        }
        // Also include embedded extracted URLs scanned inside emails if desired? Keep primary URL scan count distinct & clear
      } else {
        if (raw.prediction === 'NOT_SPAM') safeScans++;
        else if (cls === 'Suspicious') suspiciousScans++;
      }
    }

    const totalThreatCount = scopedHistory.filter((r) => r.prediction === 'SPAM').length;
    const threatDetectionPct =
      totalAnalyzed > 0 ? Math.round((totalThreatCount / totalAnalyzed) * 100) : 0;

    return {
      totalUrlsScanned,
      totalEmailsScanned,
      spamEmailsDetected,
      phishingEmailsDetected,
      maliciousUrlsDetected,
      safeScans,
      suspiciousScans,
      threatDetectionPct,
    };
  }, [enrichedScoped, scopedHistory, totalAnalyzed]);

  const avgSpamScore =
    totalAnalyzed > 0
      ? Math.round(scopedHistory.reduce((acc, curr) => acc + curr.spamScore, 0) / totalAnalyzed)
      : 0;
  const avgConfidence =
    totalAnalyzed > 0
      ? Math.round(scopedHistory.reduce((acc, curr) => acc + curr.confidence, 0) / totalAnalyzed)
      : 0;

  // Sender Domain Frequency Stats
  const senderDomainInsights = useMemo(() => {
    const domainMap = new Map<
      string,
      {
        domain: string;
        count: number;
        spamCount: number;
        legitCount: number;
        latestTimestampMs: number;
      }
    >();

    scopedHistory.forEach((item) => {
      const domain = extractSenderDomainFromRecord(item);
      if (!domain) return;
      const ts = new Date(item.timestamp).getTime() || 0;
      const existing = domainMap.get(domain);
      if (!existing) {
        domainMap.set(domain, {
          domain,
          count: 1,
          spamCount: item.prediction === 'SPAM' ? 1 : 0,
          legitCount: item.prediction === 'NOT_SPAM' ? 1 : 0,
          latestTimestampMs: ts,
        });
      } else {
        existing.count += 1;
        if (item.prediction === 'SPAM') existing.spamCount += 1;
        else existing.legitCount += 1;
        if (ts > existing.latestTimestampMs) existing.latestTimestampMs = ts;
      }
    });

    const ranked = Array.from(domainMap.values()).sort((a, b) => {
      if (b.count !== a.count) return b.count - a.count;
      if (b.spamCount !== a.spamCount) return b.spamCount - a.spamCount;
      if (b.latestTimestampMs !== a.latestTimestampMs) {
        return b.latestTimestampMs - a.latestTimestampMs;
      }
      return a.domain.localeCompare(b.domain);
    });

    const top = ranked[0] || null;
    return {
      uniqueDomainCount: ranked.length,
      topDomain: top
        ? {
            ...top,
            sharePercent:
              totalAnalyzed > 0 ? Math.round((top.count / totalAnalyzed) * 100) : 0,
          }
        : null,
    };
  }, [scopedHistory, totalAnalyzed]);

  // 4 Required Platform Charts Data (strictly derived from real DB records)
  const dailyActivityGraphData = useMemo(() => {
    const map = new Map<string, { day: string; emails: number; urls: number; threats: number }>();
    const now = new Date();
    const list: Array<{ key: string; day: string; emails: number; urls: number; threats: number }> = [];
    for (let i = 13; i >= 0; i--) {
      const d = new Date(now);
      d.setDate(d.getDate() - i);
      const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(
        d.getDate()
      ).padStart(2, '0')}`;
      const row = {
        key,
        day: d.toLocaleDateString([], { month: 'short', day: 'numeric' }),
        emails: 0,
        urls: 0,
        threats: 0,
      };
      map.set(key, row);
      list.push(row);
    }

    enrichedScoped.forEach(({ raw, scanType }) => {
      const d = new Date(raw.timestamp);
      const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(
        d.getDate()
      ).padStart(2, '0')}`;
      const row = map.get(key);
      if (!row) return;
      if (scanType === 'URL') row.urls += 1;
      else row.emails += 1;
      if (raw.prediction === 'SPAM') row.threats += 1;
    });
    return list;
  }, [enrichedScoped]);

  const weeklyThreatGraphData = useMemo(() => {
    const map = new Map<string, { week: string; phishing: number; spamScam: number; maliciousUrls: number }>();
    const ordered = [...enrichedScoped].sort(
      (a, b) => new Date(a.raw.timestamp).getTime() - new Date(b.raw.timestamp).getTime()
    );
    ordered.forEach(({ raw, hydrated, scanType }) => {
      if (raw.prediction !== 'SPAM') return;
      const d = new Date(raw.timestamp);
      const start = new Date(d.getFullYear(), d.getMonth(), d.getDate() - d.getDay());
      const label = `Wk ${start.getMonth() + 1}/${start.getDate()}`;
      const entry = map.get(label) || {
        week: label,
        phishing: 0,
        spamScam: 0,
        maliciousUrls: 0,
      };
      const cls = hydrated.scanClassification || 'Spam';
      if (scanType === 'URL') entry.maliciousUrls += 1;
      else if (cls === 'Phishing') entry.phishing += 1;
      else entry.spamScam += 1;
      map.set(label, entry);
    });
    return Array.from(map.values()).slice(-8);
  }, [enrichedScoped]);

  const emailThreatDistData = useMemo(() => {
    const counts: Record<string, number> = {
      Safe: 0,
      Phishing: 0,
      Spam: 0,
      Scam: 0,
      Suspicious: 0,
      Promotional: 0,
    };
    enrichedScoped
      .filter((r) => r.scanType === 'EMAIL')
      .forEach(({ raw, hydrated }) => {
        const cls = hydrated.scanClassification || (raw.prediction === 'SPAM' ? 'Spam' : 'Safe');
        if (cls === 'Malicious') counts.Phishing += 1;
        else if (counts[cls] !== undefined) counts[cls] += 1;
        else counts.Spam += 1;
      });
    return [
      { label: 'Safe', count: counts.Safe, color: '#10b981' },
      { label: 'Phishing', count: counts.Phishing, color: '#f43f5e' },
      { label: 'Spam', count: counts.Spam, color: '#f97316' },
      { label: 'Scam', count: counts.Scam, color: '#f59e0b' },
      { label: 'Suspicious', count: counts.Suspicious, color: '#fb923c' },
      { label: 'Promo', count: counts.Promotional, color: '#8b5cf6' },
    ];
  }, [enrichedScoped]);

  const urlRiskDistData = useMemo(() => {
    let safe = 0;
    let suspicious = 0;
    let malicious = 0;
    enrichedScoped
      .filter((r) => r.scanType === 'URL')
      .forEach(({ raw, hydrated }) => {
        const cls = hydrated.scanClassification;
        if (cls === 'Malicious' || cls === 'Phishing' || raw.spamScore >= 60) {
          malicious += 1;
        } else if (cls === 'Suspicious' || raw.prediction === 'SPAM') {
          suspicious += 1;
        } else {
          safe += 1;
        }
      });
    return [
      { tier: 'Safe (0–44%)', count: safe, color: '#10b981' },
      { tier: 'Suspicious (45–59%)', count: suspicious, color: '#f59e0b' },
      { tier: 'Malicious (60–100%)', count: malicious, color: '#f43f5e' },
    ];
  }, [enrichedScoped]);

  // 30-Day Trend Data
  const thirtyDaysData = useMemo(() => {
    const daysMap = new Map<
      string,
      {
        dateKey: string;
        label: string;
        dayOfWeek: string;
        fullDateLabel: string;
        spam: number;
        ham: number;
        total: number;
      }
    >();

    const now = new Date();
    const result: Array<{
      dateKey: string;
      label: string;
      dayOfWeek: string;
      fullDateLabel: string;
      spam: number;
      ham: number;
      total: number;
    }> = [];

    for (let i = 29; i >= 0; i--) {
      const d = new Date(now);
      d.setDate(d.getDate() - i);
      const year = d.getFullYear();
      const month = String(d.getMonth() + 1).padStart(2, '0');
      const day = String(d.getDate()).padStart(2, '0');
      const dateKey = `${year}-${month}-${day}`;
      const label = d.toLocaleDateString([], { month: 'short', day: 'numeric' });
      const dayOfWeek = d.toLocaleDateString([], { weekday: 'short' });
      const fullDateLabel = d.toLocaleDateString([], {
        weekday: 'short',
        month: 'short',
        day: 'numeric',
        year: 'numeric',
      });

      const dayObj = {
        dateKey,
        label,
        dayOfWeek,
        fullDateLabel,
        spam: 0,
        ham: 0,
        total: 0,
      };
      daysMap.set(dateKey, dayObj);
      result.push(dayObj);
    }

    scopedHistory.forEach((record) => {
      const recDate = new Date(record.timestamp);
      const year = recDate.getFullYear();
      const month = String(recDate.getMonth() + 1).padStart(2, '0');
      const day = String(recDate.getDate()).padStart(2, '0');
      const key = `${year}-${month}-${day}`;
      const dayObj = daysMap.get(key);
      if (dayObj) {
        if (record.prediction === 'SPAM') dayObj.spam += 1;
        else dayObj.ham += 1;
        dayObj.total += 1;
      }
    });

    return result;
  }, [scopedHistory]);

  const thirtyDaysSpamTotal = useMemo(
    () => thirtyDaysData.reduce((acc, curr) => acc + curr.spam, 0),
    [thirtyDaysData]
  );
  const thirtyDaysHamTotal = useMemo(
    () => thirtyDaysData.reduce((acc, curr) => acc + curr.ham, 0),
    [thirtyDaysData]
  );
  const thirtyDaysTotalVolume = thirtyDaysSpamTotal + thirtyDaysHamTotal;
  const peakDayVolume = useMemo(
    () => Math.max(...thirtyDaysData.map((d) => d.total), 0),
    [thirtyDaysData]
  );

  // Chronological trend data
  const trendData = useMemo(() => {
    const chronological = [...scopedHistory].sort(
      (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
    );

    let cumSpam = 0;
    let cumLegit = 0;

    return chronological.map((item, idx) => {
      const isSpam = item.prediction === 'SPAM';
      if (isSpam) cumSpam += 1;
      else cumLegit += 1;

      const d = new Date(item.timestamp);
      const timeLabel = d.toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });

      return {
        pointIndex: idx + 1,
        id: item.id,
        timeLabel,
        fullDate: d.toLocaleString(),
        subject: item.inputSnapshot.subject || 'No Subject',
        sender: item.inputSnapshot.sender || 'Unknown Sender',
        spamScore: item.spamScore,
        confidence: item.confidence,
        prediction: item.prediction,
        cumulativeSpam: cumSpam,
        cumulativeLegit: cumLegit,
      };
    });
  }, [scopedHistory]);

  // Category Distribution Analytics
  const categoryBreakdown = useMemo(() => {
    const map = new Map<
      string,
      { category: string; count: number; totalScore: number; spamCount: number }
    >();

    scopedHistory.forEach((item) => {
      const cat = item.category || (item.prediction === 'SPAM' ? 'General Spam' : 'Legitimate');
      const existing = map.get(cat) || { category: cat, count: 0, totalScore: 0, spamCount: 0 };
      existing.count += 1;
      existing.totalScore += item.spamScore;
      if (item.prediction === 'SPAM') existing.spamCount += 1;
      map.set(cat, existing);
    });

    return Array.from(map.values())
      .map((entry) => ({
        category: entry.category,
        count: entry.count,
        avgRisk: Math.round(entry.totalScore / entry.count),
        share: totalAnalyzed > 0 ? Math.round((entry.count / totalAnalyzed) * 100) : 0,
        color: CATEGORY_COLORS[entry.category] || '#06b6d4',
      }))
      .sort((a, b) => b.count - a.count);
  }, [scopedHistory, totalAnalyzed]);

  // Risk Factor Dimension Comparison (Spam vs. Ham)
  const riskDimensionComparison = useMemo(() => {
    const avgOf = (items: PredictionResult[], extractor: (r: PredictionResult) => number) =>
      items.length > 0
        ? Math.round(items.reduce((sum, item) => sum + extractor(item), 0) / items.length)
        : 0;

    return [
      {
        dimension: 'Urgency',
        spamAvg: avgOf(spamItems, (r) => r.riskFactors?.urgencyRisk?.score ?? 0),
        hamAvg: avgOf(legitItems, (r) => r.riskFactors?.urgencyRisk?.score ?? 0),
      },
      {
        dimension: 'Financial',
        spamAvg: avgOf(spamItems, (r) => r.riskFactors?.financialRisk?.score ?? 0),
        hamAvg: avgOf(legitItems, (r) => r.riskFactors?.financialRisk?.score ?? 0),
      },
      {
        dimension: 'Phishing',
        spamAvg: avgOf(spamItems, (r) => r.riskFactors?.phishingRisk?.score ?? 0),
        hamAvg: avgOf(legitItems, (r) => r.riskFactors?.phishingRisk?.score ?? 0),
      },
      {
        dimension: 'Structural',
        spamAvg: avgOf(spamItems, (r) => r.riskFactors?.structuralRisk?.score ?? 0),
        hamAvg: avgOf(legitItems, (r) => r.riskFactors?.structuralRisk?.score ?? 0),
      },
    ];
  }, [spamItems, legitItems]);

  // Top Detected Threat Patterns
  const topThreatPatterns = useMemo(() => {
    const counts = new Map<string, { pattern: string; count: number; spamHits: number }>();
    scopedHistory.forEach((item) => {
      item.detectedPatterns.forEach((pattern) => {
        const current = counts.get(pattern) || { pattern, count: 0, spamHits: 0 };
        current.count += 1;
        if (item.prediction === 'SPAM') current.spamHits += 1;
        counts.set(pattern, current);
      });
    });

    return Array.from(counts.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 6);
  }, [scopedHistory]);

  // Structural Email Telemetry (Spam vs. Ham)
  const structuralTelemetry = useMemo(() => {
    const avgMetric = (items: PredictionResult[], selector: (m: PredictionResult['metrics']) => number) =>
      items.length > 0
        ? Number(
            (
              items.reduce((acc, item) => acc + (item.metrics ? selector(item.metrics) : 0), 0) /
              items.length
            ).toFixed(1)
          )
        : 0;

    return [
      {
        metric: 'Avg Word Count',
        spamValue: `${avgMetric(spamItems, (m) => m.wordCount)}`,
        hamValue: `${avgMetric(legitItems, (m) => m.wordCount)}`,
      },
      {
        metric: 'Avg Links / Message',
        spamValue: `${avgMetric(spamItems, (m) => m.linkCount)}`,
        hamValue: `${avgMetric(legitItems, (m) => m.linkCount)}`,
      },
      {
        metric: 'Uppercase Ratio',
        spamValue: `${avgMetric(spamItems, (m) => m.capsRatioPercent)}%`,
        hamValue: `${avgMetric(legitItems, (m) => m.capsRatioPercent)}%`,
      },
      {
        metric: 'Exclamation Marks',
        spamValue: `${avgMetric(spamItems, (m) => m.exclamationCount)}`,
        hamValue: `${avgMetric(legitItems, (m) => m.exclamationCount)}`,
      },
      {
        metric: 'Currency Symbols ($)',
        spamValue: `${avgMetric(spamItems, (m) => m.dollarSignCount)}`,
        hamValue: `${avgMetric(legitItems, (m) => m.dollarSignCount)}`,
      },
    ];
  }, [spamItems, legitItems]);

  // Filtered classification log inside dashboard
  const filteredHistory = useMemo(() => {
    return scopedHistory.filter((item) => {
      const matchesFilter = filterType === 'ALL' ? true : item.prediction === filterType;
      const matchesCategory = selectedCategory
        ? (item.category || (item.prediction === 'SPAM' ? 'General Spam' : 'Legitimate')) ===
          selectedCategory
        : true;
      const matchesCountry = selectedCountryIso
        ? item.prediction === 'SPAM' &&
          resolveSpamOriginCountry(item).isoNumeric === selectedCountryIso
        : true;
      const query = searchTerm.trim().toLowerCase();
      if (!query) return matchesFilter && matchesCategory && matchesCountry;

      const isSpam = item.prediction === 'SPAM';
      const matchesStatus = isSpam
        ? 'spam'.includes(query)
        : query === 'not spam' ||
          query === 'not_spam' ||
          query === 'not' ||
          ['safe', 'legitimate', 'ham'].some((kw) => kw.includes(query));

      const matchesSearch =
        item.inputSnapshot.subject.toLowerCase().includes(query) ||
        item.inputSnapshot.sender.toLowerCase().includes(query) ||
        item.inputSnapshot.body.toLowerCase().includes(query) ||
        matchesStatus ||
        (item.category && item.category.toLowerCase().includes(query)) ||
        item.detectedPatterns.some((p) => p.toLowerCase().includes(query));
      return matchesFilter && matchesCategory && matchesCountry && matchesSearch;
    });
  }, [scopedHistory, filterType, selectedCategory, selectedCountryIso, searchTerm]);

  const handleDownloadCSV = () => {
    if (scopedHistory.length === 0) return;

    const headers = [
      'Record ID',
      'Timestamp (ISO)',
      'Local Date Time',
      'Classification',
      'Manual Override',
      'Category (Sub-label)',
      'Category Description',
      'Spam Score (%)',
      'Confidence (%)',
      'Threshold Applied',
      'Subject',
      'Sender',
      'Detected Threat Signals',
      'Email Snippet',
    ];

    const escapeCSV = (val: string | number | undefined | null) => {
      if (val === undefined || val === null) return '""';
      const str = String(val).replace(/"/g, '""');
      return `"${str}"`;
    };

    const rows = scopedHistory.map((item) => {
      const d = new Date(item.timestamp);
      const thresholdVal = item.thresholdApplied !== undefined ? item.thresholdApplied : 0.45;
      const patterns = item.detectedPatterns.join('; ');

      return [
        escapeCSV(item.id),
        escapeCSV(item.timestamp),
        escapeCSV(d.toLocaleString()),
        escapeCSV(item.prediction),
        escapeCSV(item.isManualOverride ? 'YES' : 'NO'),
        escapeCSV(item.category || 'General'),
        escapeCSV(item.categoryDescription || ''),
        escapeCSV(item.spamScore),
        escapeCSV(item.confidence),
        escapeCSV(thresholdVal),
        escapeCSV(item.inputSnapshot.subject),
        escapeCSV(item.inputSnapshot.sender),
        escapeCSV(patterns),
        escapeCSV(item.inputSnapshot.snippet),
      ].join(',');
    });

    const csvString = [headers.join(','), ...rows].join('\r\n');
    const blob = new Blob([csvString], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const dateStr = new Date().toISOString().slice(0, 10);
    const filename = `email_spam_detection_history_${dateStr}.csv`;
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setCsvDownloaded(true);
    onDownloadSuccess?.({
      format: 'CSV',
      filename,
      recordCount: scopedHistory.length,
    });
    setTimeout(() => setCsvDownloaded(false), 2500);
  };

  const handleDownloadJSON = () => {
    if (scopedHistory.length === 0) return;

    const payload = {
      exportedAt: new Date().toISOString(),
      appName: 'CyberShield Threat Detection Platform',
      totalRecords: scopedHistory.length,
      spamCount,
      legitimateCount: legitCount,
      records: scopedHistory,
    };

    const jsonString = JSON.stringify(payload, null, 2);
    const blob = new Blob([jsonString], { type: 'application/json;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const dateStr = new Date().toISOString().slice(0, 10);
    const filename = `email_spam_detection_history_${dateStr}.json`;
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setJsonDownloaded(true);
    onDownloadSuccess?.({
      format: 'JSON',
      filename,
      recordCount: scopedHistory.length,
    });
    setTimeout(() => setJsonDownloaded(false), 2500);
  };

  return (
    <div className="space-y-6">
      {/* Scope & Quick Action Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
        <div>
          <h2 className="text-xl sm:text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Security Operations Dashboard
          </h2>
          <p className="text-xs sm:text-sm text-slate-500 dark:text-slate-400 mt-1">
            Real-time telemetry computed strictly from your verified Firestore scan records ({totalAnalyzed} total).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Dashboard Sub-View Switcher */}
          <div
            role="tablist"
            aria-label="Dashboard view"
            className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg"
          >
            <button
              type="button"
              role="tab"
              aria-selected={dashboardView === 'overview'}
              onClick={() => setDashboardView('overview')}
              className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                dashboardView === 'overview'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Overview
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={dashboardView === 'global_heatmap'}
              onClick={() => setDashboardView('global_heatmap')}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                dashboardView === 'global_heatmap'
                  ? 'bg-white dark:bg-slate-900 text-rose-600 dark:text-rose-400 shadow-xs font-semibold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <Globe className="w-3.5 h-3.5" />
              <span>Global Threat Heatmap</span>
            </button>
          </div>

          {/* Timeframe Segmented Control */}
          <div className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg">
            <button
              type="button"
              onClick={() => setTimeframe('all')}
              className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                timeframe === 'all'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              All Time
            </button>
            <button
              type="button"
              onClick={() => setTimeframe('30d')}
              className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                timeframe === '30d'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              30 Days
            </button>
            <button
              type="button"
              onClick={() => setTimeframe('7d')}
              className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                timeframe === '7d'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              7 Days
            </button>
          </div>

          <button
            type="button"
            onClick={onNavigateToDetector}
            className="flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-slate-900 dark:bg-cyan-600 hover:bg-slate-800 dark:hover:bg-cyan-500 text-white rounded-lg shadow-xs transition-colors whitespace-nowrap cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Analyze Email</span>
          </button>

          {onNavigateToUrlScanner && (
            <button
              type="button"
              onClick={onNavigateToUrlScanner}
              className="flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
            >
              <Link2 className="w-3.5 h-3.5 text-cyan-500" />
              <span>Scan URL</span>
            </button>
          )}

          {history.length > 0 && (
            <>
              <button
                type="button"
                onClick={handleDownloadCSV}
                disabled={scopedHistory.length === 0}
                className={`flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-lg border transition-colors whitespace-nowrap disabled:opacity-50 cursor-pointer ${
                  csvDownloaded
                    ? 'bg-emerald-50 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-300 border-emerald-300 dark:border-emerald-800'
                    : 'bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 border-slate-200 dark:border-slate-700'
                }`}
              >
                {csvDownloaded ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-500" />
                    <span>Exported</span>
                  </>
                ) : (
                  <>
                    <Download className="w-3.5 h-3.5 text-cyan-500" />
                    <span>Export CSV</span>
                  </>
                )}
              </button>

              {showClearConfirm ? (
                <div className="flex items-center gap-1.5 bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 px-2.5 py-1.5 rounded-lg text-xs">
                  <span className="text-rose-700 dark:text-rose-300 font-medium">
                    Clear {history.length}?
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      onClearHistory();
                      setShowClearConfirm(false);
                    }}
                    className="px-2 py-0.5 bg-rose-600 text-white rounded hover:bg-rose-500 font-medium cursor-pointer"
                  >
                    Yes
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowClearConfirm(false)}
                    className="px-2 py-0.5 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 rounded cursor-pointer"
                  >
                    No
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => setShowClearConfirm(true)}
                  className="flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 border border-slate-200 dark:border-slate-800 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Clear</span>
                </button>
              )}
            </>
          )}
        </div>
      </div>

      {dashboardView === 'global_heatmap' ? (
        <div className="space-y-6">
          <GlobalThreatHeatmapWidget />
          <GlobalThreatTrendsWidget />
          <ThreatIntelligencePanel onInspectUrl={onInspectUrl} />
        </div>
      ) : (
        <>
          {/* 8 Cybersecurity Platform KPI Cards */}
          <section aria-label="Cybersecurity KPI Metrics" className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {/* 1. Total URLs Scanned */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
            <span>Total URLs Scanned</span>
            <Link2 className="w-4 h-4 text-cyan-500" />
          </div>
          <div className="text-2xl sm:text-3xl font-extrabold text-slate-900 dark:text-slate-100 font-mono tabular-nums">
            {socKpis.totalUrlsScanned}
          </div>
          <div className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {socKpis.maliciousUrlsDetected} malicious flagged
          </div>
        </div>

        {/* 2. Total Emails Scanned */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
            <span>Total Emails Scanned</span>
            <Mail className="w-4 h-4 text-blue-500" />
          </div>
          <div className="text-2xl sm:text-3xl font-extrabold text-slate-900 dark:text-slate-100 font-mono tabular-nums">
            {socKpis.totalEmailsScanned}
          </div>
          <div className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {senderDomainInsights.uniqueDomainCount} sender domains
          </div>
        </div>

        {/* 3. Spam Emails Detected */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
            <span>Spam Emails Detected</span>
            <AlertTriangle className="w-4 h-4 text-amber-500" />
          </div>
          <div className="text-2xl sm:text-3xl font-extrabold text-amber-600 dark:text-amber-400 font-mono tabular-nums">
            {socKpis.spamEmailsDetected}
          </div>
          <div className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
            Spam, lottery, job & scam lures
          </div>
        </div>

        {/* 4. Phishing Emails Detected */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
            <span>Phishing Emails Detected</span>
            <ShieldAlert className="w-4 h-4 text-rose-500" />
          </div>
          <div className="text-2xl sm:text-3xl font-extrabold text-rose-600 dark:text-rose-400 font-mono tabular-nums">
            {socKpis.phishingEmailsDetected}
          </div>
          <div className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
            Credential, bank, OTP & BEC spoof
          </div>
        </div>

        {/* 5. Malicious URLs Detected */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
            <span>Malicious URLs Detected</span>
            <Radar className="w-4 h-4 text-rose-500" />
          </div>
          <div className="text-2xl sm:text-3xl font-extrabold text-rose-600 dark:text-rose-400 font-mono tabular-nums">
            {socKpis.maliciousUrlsDetected}
          </div>
          <div className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
            Typosquatting, IP hosts & phishing
          </div>
        </div>

        {/* 6. Safe Scans */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
            <span>Safe Scans</span>
            <ShieldCheck className="w-4 h-4 text-emerald-500" />
          </div>
          <div className="text-2xl sm:text-3xl font-extrabold text-emerald-600 dark:text-emerald-400 font-mono tabular-nums">
            {socKpis.safeScans}
          </div>
          <div className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {legitRate}% verified legitimate
          </div>
        </div>

        {/* 7. Suspicious Scans */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
            <span>Suspicious Scans</span>
            <Flag className="w-4 h-4 text-orange-500" />
          </div>
          <div className="text-2xl sm:text-3xl font-extrabold text-orange-600 dark:text-orange-400 font-mono tabular-nums">
            {socKpis.suspiciousScans}
          </div>
          <div className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
            Borderline or obfuscated signals
          </div>
        </div>

        {/* 8. Threat Detection Percentage */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
            <span>Threat Detection %</span>
            <Percent className="w-4 h-4 text-cyan-500" />
          </div>
          <div className="text-2xl sm:text-3xl font-extrabold text-cyan-600 dark:text-cyan-400 font-mono tabular-nums">
            {socKpis.threatDetectionPct}%
          </div>
          <div className="mt-2 w-full h-1.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
            <div
              style={{ width: `${socKpis.threatDetectionPct}%` }}
              className="h-full bg-cyan-500 rounded-full transition-all duration-300"
            />
          </div>
        </div>
      </section>

      {/* Secondary Insights Bar */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3">
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">Total Corpus Analyzed</div>
            <div className="text-xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
              {totalAnalyzed} records
            </div>
          </div>
          <BarChart3 className="w-5 h-5 text-cyan-500 shrink-0" />
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3">
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">Avg Risk & Confidence</div>
            <div className="text-xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
              {avgSpamScore}% <span className="text-xs font-normal text-slate-400">risk · {avgConfidence}% conf{overrideCount > 0 ? ` · ${overrideCount} flagged` : ''}</span>
            </div>
          </div>
          <Activity className="w-5 h-5 text-indigo-500 shrink-0" />
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3 min-w-0">
          <div className="min-w-0">
            <div className="text-xs text-slate-500 dark:text-slate-400">Most Frequent Sender Domain</div>
            {senderDomainInsights.topDomain ? (
              <button
                type="button"
                onClick={() => setSearchTerm(senderDomainInsights.topDomain?.domain || '')}
                className="text-left font-mono text-sm font-bold text-slate-900 dark:text-slate-100 hover:text-cyan-500 truncate block w-full mt-0.5 cursor-pointer"
              >
                {senderDomainInsights.topDomain.domain}{' '}
                <span className="text-xs font-normal text-slate-400">
                  ({senderDomainInsights.topDomain.count} · {senderDomainInsights.topDomain.spamCount} threat)
                </span>
              </button>
            ) : (
              <div className="text-sm text-slate-400 mt-0.5">No domains yet</div>
            )}
          </div>
          <AtSign className="w-5 h-5 text-cyan-500 shrink-0" />
        </div>
      </div>

      {/* Threat Alerts Monitor (Latest High-Risk Alerts) */}
      <ThreatAlerts
        history={history}
        onSelectPrediction={onSelectPrediction}
        onNavigateToHistory={onNavigateToHistory}
      />

      {/* Recurring Daily Threat Email Digest */}
      {notificationSettings &&
        digestEvaluation &&
        onUpdateNotificationSettings &&
        onConnectGmail &&
        onOpenDigestSendModal && (
          <DailyDigestPanel
            settings={notificationSettings}
            evaluation={digestEvaluation}
            logs={notificationLogs}
            hasGmailToken={hasGmailToken}
            isConnectingGmail={isConnectingGmail}
            onUpdateSettings={onUpdateNotificationSettings}
            onConnectGmail={onConnectGmail}
            onOpenSendModal={onOpenDigestSendModal}
          />
        )}

      {/* Global Threat Heatmap (World Map from Live Threat Feeds) */}
      <GlobalThreatHeatmapWidget />

      {/* Global Threat Trends (7-Day Active Spam Categories) */}
      <GlobalThreatTrendsWidget />

      {/* Global Real-Time Threat Intelligence Feeds */}
      <ThreatIntelligencePanel onInspectUrl={onInspectUrl} />

      {/* Empty State or Full Visualizations */}
      {totalAnalyzed === 0 ? (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-12 text-center">
          <div className="w-12 h-12 rounded-xl bg-cyan-50 dark:bg-cyan-500/15 text-cyan-600 dark:text-cyan-400 mx-auto flex items-center justify-center mb-3">
            <Mail className="w-6 h-6" />
          </div>
          <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            {history.length === 0
              ? 'No Analyzed Emails or URLs Yet'
              : 'No Scans Match Selected Timeframe'}
          </h3>
          <p className="text-sm text-slate-500 dark:text-slate-400 max-w-md mx-auto mt-1 mb-5">
            {history.length === 0
              ? 'Submit an email, URL, QR code, or bulk file to populate all real-time cybersecurity charts and threat metrics.'
              : 'Reset the timeframe filter above, or analyze a new message or link.'}
          </p>
          {history.length === 0 ? (
            <button
              type="button"
              onClick={onNavigateToDetector}
              className="inline-flex items-center gap-2 px-4 py-2 bg-slate-900 dark:bg-cyan-600 text-white rounded-lg text-sm font-medium hover:bg-slate-800 dark:hover:bg-cyan-500 transition-colors cursor-pointer"
            >
              Go to Email Analyzer
              <ChevronRight className="w-4 h-4" />
            </button>
          ) : (
            <button
              type="button"
              onClick={() => setTimeframe('all')}
              className="inline-flex items-center gap-2 px-4 py-2 bg-slate-900 dark:bg-cyan-600 text-white rounded-lg text-sm font-medium cursor-pointer"
            >
              Reset Dashboard Filters
            </button>
          )}
        </div>
      ) : (
        <>
          {/* 4 Requested Platform Visualizations */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* 1. Daily Scanning Activity Graph */}
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Daily Scanning Activity (14 Days)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Email scans vs URL scans vs total flagged threats per day
                </p>
              </div>
              <div className="w-full h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={dailyActivityGraphData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} vertical={false} />
                    <XAxis dataKey="day" tick={{ fontSize: 10, fill: '#94a3b8' }} interval={1} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#1e293b',
                        color: '#f1f5f9',
                        fontSize: '12px',
                        borderRadius: '8px',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />
                    <Bar dataKey="emails" name="Emails" fill="#3b82f6" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="urls" name="URLs" fill="#06b6d4" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="threats" name="Threats" fill="#f43f5e" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 2. Weekly Threat Detection Graph */}
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Weekly Threat Detection Breakdown
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Weekly phishing, spam/scam, and malicious URL incidents
                </p>
              </div>
              <div className="w-full h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={weeklyThreatGraphData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} vertical={false} />
                    <XAxis dataKey="week" tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#1e293b',
                        color: '#f1f5f9',
                        fontSize: '12px',
                        borderRadius: '8px',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />
                    <Bar dataKey="phishing" name="Phishing" stackId="w" fill="#f43f5e" />
                    <Bar dataKey="spamScam" name="Spam / Scam" stackId="w" fill="#f59e0b" />
                    <Bar dataKey="maliciousUrls" name="Malicious URLs" stackId="w" fill="#06b6d4" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 3. Email Threat Distribution Chart */}
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Email Threat Distribution
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Safe, Phishing, Spam, Scam, Suspicious & Promotional email counts
                </p>
              </div>
              <div className="w-full h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={emailThreatDistData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} vertical={false} />
                    <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#1e293b',
                        color: '#f1f5f9',
                        fontSize: '12px',
                        borderRadius: '8px',
                      }}
                    />
                    <Bar dataKey="count" name="Emails" radius={[4, 4, 0, 0]} barSize={28}>
                      {emailThreatDistData.map((entry) => (
                        <Cell key={entry.label} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 4. URL Risk Distribution Chart */}
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  URL Risk Distribution
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Scanned URLs segmented by Safe, Suspicious, and Malicious risk bands
                </p>
              </div>
              <div className="w-full h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={urlRiskDistData} layout="vertical" margin={{ left: 20, right: 20 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} horizontal={false} />
                    <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <YAxis type="category" dataKey="tier" width={135} tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#1e293b',
                        color: '#f1f5f9',
                        fontSize: '12px',
                        borderRadius: '8px',
                      }}
                    />
                    <Bar dataKey="count" name="URLs" radius={[0, 4, 4, 0]} barSize={24}>
                      {urlRiskDistData.map((entry) => (
                        <Cell key={entry.tier} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* 30-Day Trend Line Chart Section (Preserved) */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-b border-slate-100 dark:border-slate-800 pb-4">
              <div>
                <div className="flex items-center gap-2">
                  <TrendingUp className="w-4 h-4 text-cyan-500" />
                  <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                    {chartView === '30days'
                      ? '30-Day Detection Volume (Threats vs. Safe)'
                      : chartView === 'risk'
                      ? 'Estimated Risk Score Trend (%)'
                      : 'Cumulative Detections Growth'}
                  </h2>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  {chartView === '30days'
                    ? 'Daily volume comparing flagged threats vs. safe messages over the past 30 days.'
                    : chartView === 'risk'
                    ? 'Chronological progression of estimated risk scores across analyzed scans.'
                    : 'Aggregate running total count of detected threats versus safe scans over time.'}
                </p>
              </div>

              <div className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg self-start sm:self-auto">
                <button
                  type="button"
                  onClick={() => setChartView('30days')}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    chartView === '30days'
                      ? 'bg-white dark:bg-slate-900 text-cyan-700 dark:text-cyan-400 shadow-xs font-semibold'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  30-Day Volume
                </button>
                <button
                  type="button"
                  onClick={() => setChartView('risk')}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    chartView === 'risk'
                      ? 'bg-white dark:bg-slate-900 text-cyan-700 dark:text-cyan-400 shadow-xs font-semibold'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  Risk Score (%)
                </button>
                <button
                  type="button"
                  onClick={() => setChartView('cumulative')}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    chartView === 'cumulative'
                      ? 'bg-white dark:bg-slate-900 text-cyan-700 dark:text-cyan-400 shadow-xs font-semibold'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  Cumulative
                </button>
              </div>
            </div>

            {chartView === '30days' && (
              <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg bg-slate-50/50 dark:bg-slate-950/60">
                <div className="p-3 text-center">
                  <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    30-Day Total
                  </div>
                  <div className="text-base font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                    {thirtyDaysTotalVolume}
                  </div>
                </div>
                <div className="p-3 text-center">
                  <div className="text-[11px] font-medium text-rose-600 dark:text-rose-400">
                    30-Day Threats
                  </div>
                  <div className="text-base font-bold font-mono tabular-nums text-rose-700 dark:text-rose-400 mt-0.5">
                    {thirtyDaysSpamTotal}
                  </div>
                </div>
                <div className="p-3 text-center">
                  <div className="text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
                    30-Day Safe
                  </div>
                  <div className="text-base font-bold font-mono tabular-nums text-emerald-700 dark:text-emerald-400 mt-0.5">
                    {thirtyDaysHamTotal}
                  </div>
                </div>
                <div className="p-3 text-center">
                  <div className="text-[11px] font-medium text-cyan-600 dark:text-cyan-400">
                    Peak Single Day
                  </div>
                  <div className="text-base font-bold font-mono tabular-nums text-cyan-700 dark:text-cyan-400 mt-0.5">
                    {peakDayVolume} scans
                  </div>
                </div>
              </div>
            )}

            <div className="w-full h-72 sm:h-80">
              <ResponsiveContainer width="100%" height="100%">
                {chartView === '30days' ? (
                  <LineChart data={thirtyDaysData} margin={{ top: 15, right: 20, left: -10, bottom: 5 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} vertical={false} />
                    <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#94a3b8' }} interval={3} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#1e293b',
                        color: '#f1f5f9',
                        fontSize: '12px',
                        borderRadius: '8px',
                      }}
                    />
                    <Legend verticalAlign="top" align="right" wrapperStyle={{ paddingBottom: 10, fontSize: '12px' }} />
                    <Line type="monotone" dataKey="spam" name="Threats Volume" stroke="#f43f5e" strokeWidth={2.5} dot={{ r: 3 }} />
                    <Line type="monotone" dataKey="ham" name="Safe Volume" stroke="#10b981" strokeWidth={2.5} dot={{ r: 3 }} />
                  </LineChart>
                ) : chartView === 'risk' ? (
                  <LineChart data={trendData} margin={{ top: 15, right: 20, left: -10, bottom: 5 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} vertical={false} />
                    <XAxis dataKey="timeLabel" tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: '#94a3b8' }} unit="%" />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#1e293b',
                        color: '#f1f5f9',
                        fontSize: '12px',
                        borderRadius: '8px',
                      }}
                    />
                    <ReferenceLine
                      y={45}
                      stroke="#f43f5e"
                      strokeDasharray="4 4"
                      label={{ value: '45% Threshold', position: 'insideTopRight', fill: '#f43f5e', fontSize: 10 }}
                    />
                    <Line type="monotone" dataKey="spamScore" name="Risk Score" stroke="#06b6d4" strokeWidth={2.5} dot={{ r: 3 }} />
                  </LineChart>
                ) : (
                  <LineChart data={trendData} margin={{ top: 15, right: 20, left: -10, bottom: 5 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} vertical={false} />
                    <XAxis dataKey="timeLabel" tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#1e293b',
                        color: '#f1f5f9',
                        fontSize: '12px',
                        borderRadius: '8px',
                      }}
                    />
                    <Legend verticalAlign="top" height={36} wrapperStyle={{ fontSize: '12px' }} />
                    <Line type="monotone" dataKey="cumulativeSpam" name="Threats Detected" stroke="#f43f5e" strokeWidth={2} dot={{ r: 3 }} />
                    <Line type="monotone" dataKey="cumulativeLegit" name="Safe Messages" stroke="#10b981" strokeWidth={2} dot={{ r: 3 }} />
                  </LineChart>
                )}
              </ResponsiveContainer>
            </div>
          </div>

          {/* Geographic Spam Origin Heatmap (D3) */}
          <SpamOriginHeatmap
            records={scopedHistory}
            selectedCountryIso={selectedCountryIso}
            onSelectCountryIso={setSelectedCountryIso}
            onSelectPrediction={onSelectPrediction}
          />

          {/* Category Breakdown + Risk Dimension Comparison */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
              <div className="flex items-start justify-between gap-3 border-b border-slate-100 dark:border-slate-800 pb-3.5">
                <div>
                  <div className="flex items-center gap-2">
                    <Layers className="w-4 h-4 text-purple-500" />
                    <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                      Classification Category Breakdown
                    </h2>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Click any category bar to filter the classification log below.
                  </p>
                </div>
                {selectedCategory && (
                  <button
                    type="button"
                    onClick={() => setSelectedCategory(null)}
                    className="flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-cyan-700 dark:text-cyan-300 bg-cyan-50 dark:bg-cyan-500/15 rounded-md cursor-pointer"
                  >
                    <X className="w-3 h-3" />
                    <span>{selectedCategory}</span>
                  </button>
                )}
              </div>

              <div className="w-full h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={categoryBreakdown}
                    layout="vertical"
                    margin={{ top: 5, right: 24, left: 10, bottom: 5 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} horizontal={false} />
                    <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <YAxis type="category" dataKey="category" width={135} tick={{ fontSize: 11, fill: '#94a3b8' }} tickLine={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#1e293b',
                        color: '#f1f5f9',
                        fontSize: '12px',
                        borderRadius: '8px',
                      }}
                    />
                    <Bar
                      dataKey="count"
                      name="Scans"
                      radius={[0, 6, 6, 0]}
                      barSize={20}
                      className="cursor-pointer"
                    >
                      {categoryBreakdown.map((entry) => (
                        <Cell
                          key={entry.category}
                          fill={entry.color}
                          className="cursor-pointer"
                          onClick={() =>
                            setSelectedCategory((prev) =>
                              prev === entry.category ? null : entry.category
                            )
                          }
                          opacity={
                            selectedCategory && selectedCategory !== entry.category ? 0.35 : 1
                          }
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
              <div className="border-b border-slate-100 dark:border-slate-800 pb-3.5">
                <div className="flex items-center gap-2">
                  <Activity className="w-4 h-4 text-blue-500" />
                  <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                    Risk Dimension Profile: Threats vs. Safe
                  </h2>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Average sub-risk scores (0–100) across urgency, financial, phishing, and structural signals.
                </p>
              </div>

              <div className="w-full h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={riskDimensionComparison}
                    margin={{ top: 10, right: 16, left: -12, bottom: 5 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} vertical={false} />
                    <XAxis dataKey="dimension" tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: '#94a3b8' }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#1e293b',
                        color: '#f1f5f9',
                        fontSize: '12px',
                        borderRadius: '8px',
                      }}
                    />
                    <Legend verticalAlign="top" align="right" wrapperStyle={{ fontSize: '12px' }} />
                    <Bar dataKey="spamAvg" name="Threat Avg" fill="#f43f5e" radius={[4, 4, 0, 0]} barSize={22} />
                    <Bar dataKey="hamAvg" name="Safe Avg" fill="#10b981" radius={[4, 4, 0, 0]} barSize={22} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Threat Signals & Structural Email Telemetry Row */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
              <div className="border-b border-slate-100 dark:border-slate-800 pb-3.5">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-amber-500" />
                  <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                    Top Detected Threat Signals
                  </h2>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Most frequent heuristic triggers observed across analyzed scans.
                </p>
              </div>

              {topThreatPatterns.length === 0 ? (
                <div className="py-8 text-center text-xs text-slate-500 dark:text-slate-400">
                  No threat signal patterns recorded in the current view.
                </div>
              ) : (
                <div className="divide-y divide-slate-100 dark:divide-slate-800">
                  {topThreatPatterns.map((entry) => {
                    const hitPct =
                      totalAnalyzed > 0 ? Math.round((entry.count / totalAnalyzed) * 100) : 0;
                    return (
                      <div key={entry.pattern} className="py-2.5 flex items-center justify-between gap-4 text-xs">
                        <div className="min-w-0 flex-1">
                          <div className="font-medium text-slate-800 dark:text-slate-200 truncate">
                            {entry.pattern}
                          </div>
                          <div className="w-full h-1.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden mt-1.5">
                            <div
                              style={{ width: `${hitPct}%` }}
                              className="h-full bg-cyan-500 rounded-full"
                            />
                          </div>
                        </div>
                        <div className="text-right shrink-0 font-mono tabular-nums">
                          <div className="font-bold text-slate-900 dark:text-slate-100">
                            {entry.count} hits
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">
                            {hitPct}% of scans
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
              <div className="border-b border-slate-100 dark:border-slate-800 pb-3.5">
                <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                  Structural Telemetry (Threats vs. Safe)
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Average surface characteristics computed from analyzed content.
                </p>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                      <th className="py-2 text-left font-semibold">Feature Metric</th>
                      <th className="py-2 text-right font-semibold text-rose-600 dark:text-rose-400">
                        Threat Avg
                      </th>
                      <th className="py-2 text-right font-semibold text-emerald-600 dark:text-emerald-400">
                        Safe Avg
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {structuralTelemetry.map((row) => (
                      <tr key={row.metric} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                        <td className="py-2.5 text-slate-700 dark:text-slate-300 font-medium">
                          {row.metric}
                        </td>
                        <td className="py-2.5 text-right font-mono tabular-nums font-semibold text-rose-600 dark:text-rose-400">
                          {row.spamValue}
                        </td>
                        <td className="py-2.5 text-right font-mono tabular-nums font-semibold text-emerald-600 dark:text-emerald-400">
                          {row.hamValue}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="pt-2 border-t border-slate-100 dark:border-slate-800">
                <div className="flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  <span>Corpus Balance</span>
                  <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {spamCount} Threats ({spamRate}%) · {legitCount} Safe ({legitRate}%)
                  </span>
                </div>
                <div className="w-full h-2.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden flex">
                  <div style={{ width: `${spamRate}%` }} className="h-full bg-rose-500" />
                  <div style={{ width: `${legitRate}%` }} className="h-full bg-emerald-500" />
                </div>
              </div>
            </div>
          </div>

          {/* Recent Scan History Table */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="p-4 sm:p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
              <div className="flex items-center gap-3 flex-wrap">
                <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                  Recent Scan History
                </h2>
                <span className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                  {filteredHistory.length} of {totalAnalyzed}
                </span>
                {selectedCountryIso && (
                  <button
                    type="button"
                    onClick={() => setSelectedCountryIso(null)}
                    className="flex items-center gap-1 px-2 py-0.5 text-xs font-medium text-rose-700 dark:text-rose-300 bg-rose-50 dark:bg-rose-950/60 rounded-md cursor-pointer"
                  >
                    <X className="w-3 h-3" />
                    <span>{COUNTRY_CATALOG[selectedCountryIso]?.countryName || 'Country'}</span>
                  </button>
                )}
                {onNavigateToHistory && (
                  <button
                    type="button"
                    onClick={onNavigateToHistory}
                    className="text-xs font-semibold text-cyan-600 dark:text-cyan-400 hover:underline flex items-center gap-0.5 cursor-pointer"
                  >
                    <span>Manage Full History</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>

              <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
                <div className="relative">
                  <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
                  <input
                    type="text"
                    placeholder="Search sender, subject, status..."
                    value={searchTerm}
                    onChange={(e) => setSearchTerm(e.target.value)}
                    className="pl-9 pr-3 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-lg focus:outline-none focus:ring-2 focus:ring-cyan-500/30 w-full sm:w-64"
                  />
                </div>

                <div className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg">
                  <button
                    type="button"
                    onClick={() => setFilterType('ALL')}
                    className={`px-3 py-1 text-xs font-medium rounded-md cursor-pointer ${
                      filterType === 'ALL'
                        ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    All
                  </button>
                  <button
                    type="button"
                    onClick={() => setFilterType('SPAM')}
                    className={`px-3 py-1 text-xs font-medium rounded-md cursor-pointer ${
                      filterType === 'SPAM'
                        ? 'bg-white dark:bg-slate-900 text-rose-600 dark:text-rose-400 shadow-xs font-semibold'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Threats
                  </button>
                  <button
                    type="button"
                    onClick={() => setFilterType('NOT_SPAM')}
                    className={`px-3 py-1 text-xs font-medium rounded-md cursor-pointer ${
                      filterType === 'NOT_SPAM'
                        ? 'bg-white dark:bg-slate-900 text-emerald-600 dark:text-emerald-400 shadow-xs font-semibold'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Safe
                  </button>
                </div>

                <div className="hidden sm:flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    onClick={handleDownloadCSV}
                    className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded-lg cursor-pointer"
                  >
                    <FileSpreadsheet className="w-3.5 h-3.5 text-cyan-500" />
                    <span>{csvDownloaded ? 'Exported!' : 'CSV'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadJSON}
                    className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded-lg cursor-pointer"
                  >
                    <FileJson className="w-3.5 h-3.5 text-purple-500" />
                    <span>{jsonDownloaded ? 'Exported!' : 'JSON'}</span>
                  </button>
                </div>
              </div>
            </div>

            {filteredHistory.length === 0 ? (
              <div className="text-center py-12 px-4 space-y-2">
                <p className="text-slate-500 dark:text-slate-400 text-sm">
                  No classifications match your search or category filter.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setSearchTerm('');
                    setFilterType('ALL');
                    setSelectedCategory(null);
                    setSelectedCountryIso(null);
                  }}
                  className="text-xs font-semibold text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
                >
                  Clear filters
                </button>
              </div>
            ) : (
              <div className="divide-y divide-slate-100 dark:divide-slate-800">
                {filteredHistory.map((item) => {
                  const isSpam = item.prediction === 'SPAM';
                  const hydrated = rehydratePredictionInsights(item);
                  const scanType = getRecordScanType(item);
                  const formattedDate = new Date(item.timestamp).toLocaleDateString([], {
                    month: 'short',
                    day: 'numeric',
                  });

                  return (
                    <div
                      key={item.id}
                      onClick={() => onSelectPrediction(item)}
                      className="p-4 sm:px-6 hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors cursor-pointer flex flex-col sm:flex-row sm:items-center justify-between gap-3 group"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 mb-1">
                          <span className="font-mono text-[11px] font-semibold text-cyan-700 dark:text-cyan-400">
                            {scanType}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono tabular-nums">{formattedDate}</span>
                          <span aria-hidden="true">·</span>
                          <span className="truncate max-w-[200px] sm:max-w-xs font-medium text-slate-700 dark:text-slate-300">
                            {item.inputSnapshot.sender}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span>{item.category || hydrated.scanClassification}</span>
                          {item.isManualOverride && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-400 font-medium">
                                <Flag className="w-3 h-3" />
                                Override
                              </span>
                            </>
                          )}
                        </div>

                        <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100 group-hover:text-cyan-600 dark:group-hover:text-cyan-400 transition-colors truncate">
                          {item.inputSnapshot.subject}
                        </h4>

                        <p className="text-xs text-slate-500 dark:text-slate-400 line-clamp-1 mt-0.5">
                          {item.inputSnapshot.snippet}
                        </p>
                      </div>

                      <div className="flex items-center gap-4 shrink-0 justify-between sm:justify-end">
                        <div className="text-right">
                          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                            Risk Score
                          </div>
                          <div className="font-mono font-bold text-sm tabular-nums text-slate-900 dark:text-slate-100">
                            {item.spamScore}%
                          </div>
                        </div>

                        <div className="w-24 text-right">
                          <span
                            className={`inline-block text-xs font-bold px-2.5 py-1 rounded-md ${
                              isSpam
                                ? 'bg-rose-100 dark:bg-rose-950/70 text-rose-700 dark:text-rose-300'
                                : 'bg-emerald-100 dark:bg-emerald-950/70 text-emerald-700 dark:text-emerald-300'
                            }`}
                          >
                            {hydrated.scanClassification || (isSpam ? 'Threat' : 'Safe')}
                          </span>
                        </div>

                        <ChevronRight className="w-4 h-4 text-slate-300 dark:text-slate-600 group-hover:text-slate-600 dark:group-hover:text-slate-300 transition-colors hidden sm:block" />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </>
      )}
        </>
      )}
    </div>
  );
};
