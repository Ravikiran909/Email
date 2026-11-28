import React, { useState, useMemo } from 'react';
import {
  BarChart3,
  ShieldAlert,
  ShieldCheck,
  Percent,
  Trash2,
  Search,
  Mail,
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
import { DailyDigestEvaluation } from '../services/dailyDigestService';
import {
  COUNTRY_CATALOG,
  resolveSpamOriginCountry,
} from '../services/geoOriginService';

interface DashboardProps {
  history: PredictionResult[];
  onClearHistory: () => void;
  onSelectPrediction: (prediction: PredictionResult) => void;
  onNavigateToDetector: () => void;
  onNavigateToHistory?: () => void;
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
  Scam: '#f97316',
  'Financial Scam': '#f97316',
  Promotional: '#7c3aed',
  Marketing: '#7c3aed',
  'Marketing Spam': '#7c3aed',
  Urgent: '#dc2626',
  'Urgent Threat': '#dc2626',
  Social: '#0284c7',
  'General Spam': '#f43f5e',
  Transactional: '#2563eb',
  'Work & Collaboration': '#059669',
  'Workplace & Team': '#059669',
  Legitimate: '#10b981',
};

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
  onNavigateToHistory,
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
  const [chartView, setChartView] = useState<'30days' | 'risk' | 'cumulative'>('30days');
  const [showClearConfirm, setShowClearConfirm] = useState(false);
  const [csvDownloaded, setCsvDownloaded] = useState(false);
  const [jsonDownloaded, setJsonDownloaded] = useState(false);

  // Scoped dataset based on timeframe filter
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

  // Core KPI Stats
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

  const avgSpamScore =
    totalAnalyzed > 0
      ? Math.round(scopedHistory.reduce((acc, curr) => acc + curr.spamScore, 0) / totalAnalyzed)
      : 0;
  const avgConfidence =
    totalAnalyzed > 0
      ? Math.round(scopedHistory.reduce((acc, curr) => acc + curr.confidence, 0) / totalAnalyzed)
      : 0;

  // Sender Domain Frequency Stats for Key Insights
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
        if (item.prediction === 'SPAM') {
          existing.spamCount += 1;
        } else {
          existing.legitCount += 1;
        }
        if (ts > existing.latestTimestampMs) {
          existing.latestTimestampMs = ts;
        }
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

  // 30-Day Trend Data for Recharts (Spam vs. Ham Detection Volume)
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
        if (record.prediction === 'SPAM') {
          dayObj.spam += 1;
        } else {
          dayObj.ham += 1;
        }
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

  // Chronological trend data for Recharts (Per-event progression)
  const trendData = useMemo(() => {
    const chronological = [...scopedHistory].sort(
      (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
    );

    let cumSpam = 0;
    let cumLegit = 0;

    return chronological.map((item, idx) => {
      const isSpam = item.prediction === 'SPAM';
      if (isSpam) {
        cumSpam += 1;
      } else {
        cumLegit += 1;
      }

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
        color: CATEGORY_COLORS[entry.category] || '#4f46e5',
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

  // Export history to CSV (Blob-based)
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

  // Export history to JSON (Blob-based)
  const handleDownloadJSON = () => {
    if (scopedHistory.length === 0) return;

    const payload = {
      exportedAt: new Date().toISOString(),
      appName: 'Email Spam Detection Using Machine Learning',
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
      {/* Analysis Dashboard Header & Scope Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 border-b border-slate-200 pb-5">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Analysis Dashboard
          </h1>
          <p className="text-sm text-slate-500 mt-1">
            Corpus telemetry, category distribution, geographic spam origins, and 30-day detection trends.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Timeframe Segmented Control */}
          <div className="flex items-center bg-slate-100 p-1 rounded-lg">
            <button
              type="button"
              onClick={() => setTimeframe('all')}
              className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                timeframe === 'all'
                  ? 'bg-white text-slate-900 shadow-xs font-semibold'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              All Time
            </button>
            <button
              type="button"
              onClick={() => setTimeframe('30d')}
              className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                timeframe === '30d'
                  ? 'bg-white text-slate-900 shadow-xs font-semibold'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              30 Days
            </button>
            <button
              type="button"
              onClick={() => setTimeframe('7d')}
              className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                timeframe === '7d'
                  ? 'bg-white text-slate-900 shadow-xs font-semibold'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              7 Days
            </button>
          </div>

          {/* Primary Analyze CTA */}
          <button
            type="button"
            onClick={onNavigateToDetector}
            className="flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-blue-600 hover:bg-blue-700 text-white rounded-lg shadow-xs transition-colors whitespace-nowrap cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Analyze Email</span>
          </button>

          {history.length > 0 && (
            <>
              <button
                type="button"
                onClick={handleDownloadCSV}
                disabled={scopedHistory.length === 0}
                className={`flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-lg border transition-colors shadow-2xs whitespace-nowrap disabled:opacity-50 ${
                  csvDownloaded
                    ? 'bg-emerald-50 text-emerald-700 border-emerald-300'
                    : 'bg-white text-slate-700 hover:text-blue-700 hover:bg-blue-50/70 border-slate-200'
                }`}
                title="Export scoped analysis dataset to CSV"
              >
                {csvDownloaded ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-600" />
                    <span>Exported</span>
                  </>
                ) : (
                  <>
                    <Download className="w-3.5 h-3.5 text-blue-600" />
                    <span>Export CSV</span>
                  </>
                )}
              </button>

              {showClearConfirm ? (
                <div className="flex items-center gap-1.5 bg-red-50 border border-red-200 px-2.5 py-1.5 rounded-lg text-xs">
                  <span className="text-red-700 font-medium">Clear {history.length}?</span>
                  <button
                    type="button"
                    onClick={() => {
                      onClearHistory();
                      setShowClearConfirm(false);
                    }}
                    className="px-2 py-0.5 bg-red-600 text-white rounded hover:bg-red-700 font-medium"
                  >
                    Yes
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowClearConfirm(false)}
                    className="px-2 py-0.5 bg-white border border-slate-200 text-slate-600 rounded hover:bg-slate-100"
                  >
                    No
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => setShowClearConfirm(true)}
                  className="flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-600 hover:text-red-600 hover:bg-red-50 border border-slate-200 rounded-lg transition-colors whitespace-nowrap"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Clear</span>
                </button>
              )}
            </>
          )}
        </div>
      </div>

      {/* Key Insights Section */}
      <section aria-label="Key Insights" className="space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-sm font-bold text-slate-900">Key Insights</h2>
          <span className="text-xs text-slate-500">
            Summary across{' '}
            {timeframe === 'all'
              ? 'all recorded history'
              : timeframe === '30d'
              ? 'the last 30 days'
              : 'the last 7 days'}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {/* Insight 1: Total Number of Items Analyzed */}
          <div className="bg-white border border-slate-200 rounded-xl p-5">
            <div className="flex items-center justify-between text-xs font-medium text-slate-500 mb-2">
              <span>Total Items Analyzed</span>
              <BarChart3 className="w-4 h-4 text-blue-600" />
            </div>
            <div className="text-3xl font-extrabold text-slate-900 font-mono tabular-nums">
              {totalAnalyzed}
            </div>
            <div className="mt-2 text-xs text-slate-500 flex flex-wrap items-center gap-1.5 tabular-nums">
              <span>{spamCount} spam</span>
              <span aria-hidden="true">·</span>
              <span>{legitCount} legitimate</span>
              <span aria-hidden="true">·</span>
              <span>{senderDomainInsights.uniqueDomainCount} domains</span>
            </div>
          </div>

          {/* Insight 2: Percentage of Spam Detected */}
          <div className="bg-white border border-slate-200 rounded-xl p-5">
            <div className="flex items-center justify-between text-xs font-medium text-slate-500 mb-2">
              <span>Spam Detected Rate</span>
              <Percent className="w-4 h-4 text-rose-600" />
            </div>
            <div className="text-3xl font-extrabold text-rose-600 font-mono tabular-nums">
              {spamRate}%
            </div>
            <div className="mt-2.5 w-full h-1.5 bg-slate-100 rounded-full overflow-hidden">
              <div
                style={{ width: `${spamRate}%` }}
                className="h-full bg-rose-500 rounded-full transition-all duration-300"
              />
            </div>
            <div className="mt-2 text-xs text-slate-500 tabular-nums">
              {spamCount} of {totalAnalyzed} analyzed {totalAnalyzed === 1 ? 'item' : 'items'} flagged as spam
            </div>
          </div>

          {/* Insight 3: Most Frequent Sender Domain */}
          <div className="bg-white border border-slate-200 rounded-xl p-5 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between text-xs font-medium text-slate-500 mb-2">
                <span>Most Frequent Sender Domain</span>
                <AtSign className="w-4 h-4 text-indigo-600" />
              </div>
              {senderDomainInsights.topDomain ? (
                <button
                  type="button"
                  onClick={() =>
                    setSearchTerm(senderDomainInsights.topDomain?.domain || '')
                  }
                  className="text-left w-full group cursor-pointer focus:outline-none"
                  title="Filter Analyzed Emails Log by this domain"
                >
                  <div className="text-lg sm:text-xl font-bold text-slate-900 group-hover:text-indigo-700 transition-colors font-mono truncate">
                    {senderDomainInsights.topDomain.domain}
                  </div>
                </button>
              ) : (
                <div className="text-lg font-semibold text-slate-400">
                  No sender domains yet
                </div>
              )}
            </div>

            <div className="mt-2 text-xs text-slate-500 flex flex-wrap items-center gap-1.5 tabular-nums">
              {senderDomainInsights.topDomain ? (
                <>
                  <span className="font-semibold text-slate-700">
                    {senderDomainInsights.topDomain.count}{' '}
                    {senderDomainInsights.topDomain.count === 1 ? 'email' : 'emails'}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{senderDomainInsights.topDomain.sharePercent}% of total</span>
                  <span aria-hidden="true">·</span>
                  <span className="text-rose-600 font-medium">
                    {senderDomainInsights.topDomain.spamCount} spam
                  </span>
                </>
              ) : (
                <span>Analyze an email to identify top sender domains</span>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* KPI Stats Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Total Analyzed */}
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="flex items-center justify-between text-slate-500 text-xs font-medium mb-2">
            <span>Total Analyzed</span>
            <BarChart3 className="w-4 h-4 text-blue-600" />
          </div>
          <div className="text-3xl font-extrabold text-slate-900 font-mono tabular-nums">
            {totalAnalyzed}
          </div>
          <div className="mt-2 text-xs text-slate-500 flex items-center gap-1.5 tabular-nums">
            <span>{categoryBreakdown.length} active categories</span>
            <span>·</span>
            <span>{timeframe === 'all' ? 'All time' : timeframe === '30d' ? 'Last 30 days' : 'Last 7 days'}</span>
          </div>
        </div>

        {/* Spam Count */}
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="flex items-center justify-between text-slate-500 text-xs font-medium mb-2">
            <span>Identified Spam</span>
            <ShieldAlert className="w-4 h-4 text-rose-600" />
          </div>
          <div className="text-3xl font-extrabold text-rose-600 font-mono tabular-nums">
            {spamCount}
          </div>
          <div className="mt-2 text-xs text-slate-500 flex items-center gap-1">
            <span className="font-semibold text-rose-600 tabular-nums">{spamRate}%</span>
            <span>of analyzed email corpus</span>
          </div>
        </div>

        {/* Legitimate Messages */}
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="flex items-center justify-between text-slate-500 text-xs font-medium mb-2">
            <span>Legitimate Messages (Ham)</span>
            <ShieldCheck className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="text-3xl font-extrabold text-emerald-600 font-mono tabular-nums">
            {legitCount}
          </div>
          <div className="mt-2 text-xs text-slate-500 flex items-center gap-1">
            <span className="font-semibold text-emerald-600 tabular-nums">{legitRate}%</span>
            <span>passed safe inspection</span>
          </div>
        </div>

        {/* Average Risk & Overrides */}
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="flex items-center justify-between text-slate-500 text-xs font-medium mb-2">
            <span>Avg Estimated Risk</span>
            <Percent className="w-4 h-4 text-indigo-600" />
          </div>
          <div className="text-3xl font-extrabold text-indigo-700 font-mono tabular-nums">
            {avgSpamScore}%
          </div>
          <div className="mt-2 text-xs text-slate-500 flex items-center gap-1.5 tabular-nums">
            <span>{avgConfidence}% avg confidence</span>
            {overrideCount > 0 && (
              <>
                <span>·</span>
                <span className="text-amber-700 font-medium">{overrideCount} flagged</span>
              </>
            )}
          </div>
        </div>
      </div>

      {/* Threat Alerts Monitor (24h Phishing Surge & High-Risk Patterns) */}
      <ThreatAlerts
        history={history}
        onSelectPrediction={onSelectPrediction}
        onNavigateToHistory={onNavigateToHistory}
      />

      {/* Recurring Daily Threat Email Digest Settings & Audit */}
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

      {/* Empty State when no records match or history is empty */}
      {totalAnalyzed === 0 ? (
        <div className="bg-white border border-slate-200 rounded-xl p-12 text-center">
          <div className="w-12 h-12 rounded-xl bg-blue-50 text-blue-600 mx-auto flex items-center justify-center mb-3">
            <Mail className="w-6 h-6" />
          </div>
          <h3 className="text-base font-semibold text-slate-900">
            {history.length === 0
              ? 'No Analyzed Emails Yet'
              : 'No Emails Match Selected Timeframe'}
          </h3>
          <p className="text-sm text-slate-500 max-w-md mx-auto mt-1 mb-5">
            {history.length === 0
              ? 'Submit your first email or test with preloaded sample emails to populate charts, category metrics, and structural telemetry.'
              : 'Reset the timeframe filter above, or analyze a new email message.'}
          </p>
          {history.length === 0 ? (
            <button
              type="button"
              onClick={onNavigateToDetector}
              className="inline-flex items-center gap-2 px-4 py-2 bg-blue-600 text-white rounded-lg text-sm font-medium hover:bg-blue-700 transition-colors"
            >
              Go to Email Analyzer
              <ChevronRight className="w-4 h-4" />
            </button>
          ) : (
            <button
              type="button"
              onClick={() => {
                setTimeframe('all');
              }}
              className="inline-flex items-center gap-2 px-4 py-2 bg-slate-900 text-white rounded-lg text-sm font-medium hover:bg-slate-800 transition-colors"
            >
              Reset Dashboard Filters
            </button>
          )}
        </div>
      ) : (
        <>
          {/* Trend Line Chart Section (Recharts) */}
          <div className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-b border-slate-100 pb-4">
              <div>
                <div className="flex items-center gap-2">
                  <TrendingUp className="w-4 h-4 text-indigo-600" />
                  <h2 className="text-base font-bold text-slate-900">
                    {chartView === '30days'
                      ? '30-Day Detection Volume (Spam vs. Ham)'
                      : chartView === 'risk'
                      ? 'Estimated Spam Score Trend (%)'
                      : 'Cumulative Detections Growth'}
                  </h2>
                </div>
                <p className="text-xs text-slate-500 mt-0.5">
                  {chartView === '30days'
                    ? 'Daily volume comparing flagged spam vs. legitimate (ham) messages over the past 30 days.'
                    : chartView === 'risk'
                    ? 'Chronological progression of estimated spam risk scores across analyzed emails.'
                    : 'Aggregate running total count of detected spam versus safe messages over time.'}
                </p>
              </div>

              {/* Chart View Toggle Tabs */}
              <div className="flex items-center bg-slate-100 p-1 rounded-lg self-start sm:self-auto">
                <button
                  type="button"
                  onClick={() => setChartView('30days')}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    chartView === '30days'
                      ? 'bg-white text-indigo-700 shadow-xs font-semibold'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  30-Day Volume
                </button>
                <button
                  type="button"
                  onClick={() => setChartView('risk')}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    chartView === 'risk'
                      ? 'bg-white text-indigo-700 shadow-xs font-semibold'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Risk Score (%)
                </button>
                <button
                  type="button"
                  onClick={() => setChartView('cumulative')}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    chartView === 'cumulative'
                      ? 'bg-white text-indigo-700 shadow-xs font-semibold'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Cumulative
                </button>
              </div>
            </div>

            {/* 30-Day Summary Strip (unboxed clean dividers) */}
            {chartView === '30days' && (
              <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 border border-slate-200 rounded-lg bg-slate-50/50">
                <div className="p-3 text-center">
                  <div className="text-[11px] font-medium text-slate-500">
                    30-Day Total
                  </div>
                  <div className="text-base font-bold font-mono tabular-nums text-slate-900 mt-0.5">
                    {thirtyDaysTotalVolume}
                  </div>
                </div>
                <div className="p-3 text-center">
                  <div className="text-[11px] font-medium text-rose-600">
                    30-Day Spam
                  </div>
                  <div className="text-base font-bold font-mono tabular-nums text-rose-700 mt-0.5">
                    {thirtyDaysSpamTotal}
                  </div>
                </div>
                <div className="p-3 text-center">
                  <div className="text-[11px] font-medium text-emerald-600">
                    30-Day Safe (Ham)
                  </div>
                  <div className="text-base font-bold font-mono tabular-nums text-emerald-700 mt-0.5">
                    {thirtyDaysHamTotal}
                  </div>
                </div>
                <div className="p-3 text-center">
                  <div className="text-[11px] font-medium text-indigo-600">
                    Peak Single Day
                  </div>
                  <div className="text-base font-bold font-mono tabular-nums text-indigo-700 mt-0.5">
                    {peakDayVolume} msgs
                  </div>
                </div>
              </div>
            )}

            {/* Recharts Container */}
            <div className="w-full h-72 sm:h-80">
              <ResponsiveContainer width="100%" height="100%">
                {chartView === '30days' ? (
                  <LineChart
                    data={thirtyDaysData}
                    margin={{ top: 15, right: 20, left: -10, bottom: 5 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" vertical={false} />
                    <XAxis
                      dataKey="label"
                      tick={{ fontSize: 11, fill: '#64748b' }}
                      tickLine={{ stroke: '#cbd5e1' }}
                      axisLine={{ stroke: '#cbd5e1' }}
                      interval={3}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fontSize: 11, fill: '#64748b' }}
                      tickLine={{ stroke: '#cbd5e1' }}
                      axisLine={{ stroke: '#cbd5e1' }}
                    />
                    <Tooltip
                      content={({ active, payload }) => {
                        if (active && payload && payload.length) {
                          const data = payload[0].payload;
                          const total = data.spam + data.ham;
                          const spamRatio = total > 0 ? Math.round((data.spam / total) * 100) : 0;
                          return (
                            <div className="bg-slate-900 text-white p-3.5 rounded-xl shadow-xl text-xs space-y-2 border border-slate-800 min-w-[200px]">
                              <div className="border-b border-slate-800 pb-1.5 flex items-center justify-between">
                                <span className="font-semibold text-slate-100">
                                  {data.fullDateLabel}
                                </span>
                                <span className="text-[10px] text-slate-400 font-mono">
                                  {data.dayOfWeek}
                                </span>
                              </div>
                              <div className="space-y-1">
                                <div className="flex items-center justify-between text-rose-300">
                                  <span>Spam Detected:</span>
                                  <span className="font-mono font-bold text-sm tabular-nums">
                                    {data.spam}
                                  </span>
                                </div>
                                <div className="flex items-center justify-between text-emerald-300">
                                  <span>Ham (Legitimate):</span>
                                  <span className="font-mono font-bold text-sm tabular-nums">
                                    {data.ham}
                                  </span>
                                </div>
                              </div>
                              <div className="border-t border-slate-800 pt-1.5 flex items-center justify-between text-slate-400 text-[11px]">
                                <span>
                                  Total:{' '}
                                  <strong className="text-white font-mono tabular-nums">
                                    {total}
                                  </strong>
                                </span>
                                <span>
                                  Spam Rate:{' '}
                                  <strong className="text-rose-400 font-mono tabular-nums">
                                    {spamRatio}%
                                  </strong>
                                </span>
                              </div>
                            </div>
                          );
                        }
                        return null;
                      }}
                    />
                    <Legend
                      verticalAlign="top"
                      align="right"
                      wrapperStyle={{ paddingBottom: 10, fontSize: '12px' }}
                    />
                    <Line
                      type="monotone"
                      dataKey="spam"
                      name="Spam Volume"
                      stroke="#ef4444"
                      strokeWidth={2.5}
                      activeDot={{ r: 6, fill: '#ef4444', stroke: '#ffffff', strokeWidth: 2 }}
                      dot={{ r: 3, fill: '#ef4444', stroke: '#ffffff', strokeWidth: 1.5 }}
                    />
                    <Line
                      type="monotone"
                      dataKey="ham"
                      name="Ham (Legitimate) Volume"
                      stroke="#10b981"
                      strokeWidth={2.5}
                      activeDot={{ r: 6, fill: '#10b981', stroke: '#ffffff', strokeWidth: 2 }}
                      dot={{ r: 3, fill: '#10b981', stroke: '#ffffff', strokeWidth: 1.5 }}
                    />
                  </LineChart>
                ) : chartView === 'risk' ? (
                  <LineChart
                    data={trendData}
                    margin={{ top: 15, right: 20, left: -10, bottom: 5 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" vertical={false} />
                    <XAxis
                      dataKey="timeLabel"
                      tick={{ fontSize: 11, fill: '#64748b' }}
                      tickLine={{ stroke: '#cbd5e1' }}
                      axisLine={{ stroke: '#cbd5e1' }}
                    />
                    <YAxis
                      domain={[0, 100]}
                      tick={{ fontSize: 11, fill: '#64748b' }}
                      tickLine={{ stroke: '#cbd5e1' }}
                      axisLine={{ stroke: '#cbd5e1' }}
                      unit="%"
                    />
                    <Tooltip
                      content={({ active, payload }) => {
                        if (active && payload && payload.length) {
                          const data = payload[0].payload;
                          const isSpam = data.prediction === 'SPAM';
                          return (
                            <div className="bg-slate-900 text-white p-3 rounded-lg shadow-xl text-xs max-w-xs space-y-1.5 border border-slate-800">
                              <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-1 text-[11px] text-slate-400">
                                <span>
                                  #{data.pointIndex} · {data.timeLabel}
                                </span>
                                <span
                                  className={`px-1.5 py-0.2 rounded font-bold text-[10px] ${
                                    isSpam
                                      ? 'bg-rose-500/20 text-rose-300'
                                      : 'bg-emerald-500/20 text-emerald-300'
                                  }`}
                                >
                                  {data.prediction}
                                </span>
                              </div>
                              <div className="font-semibold text-slate-100 truncate">
                                {data.subject}
                              </div>
                              <div className="text-[11px] text-slate-400 truncate">
                                From: {data.sender}
                              </div>
                              <div className="flex justify-between items-center pt-1 border-t border-slate-800">
                                <span className="text-slate-400">Spam Score:</span>
                                <span className="font-mono font-bold text-sm text-indigo-400 tabular-nums">
                                  {data.spamScore}%
                                </span>
                              </div>
                            </div>
                          );
                        }
                        return null;
                      }}
                    />
                    <ReferenceLine
                      y={45}
                      stroke="#f43f5e"
                      strokeDasharray="4 4"
                      label={{
                        value: '45% Threshold',
                        position: 'insideTopRight',
                        fill: '#e11d48',
                        fontSize: 10,
                      }}
                    />
                    <Line
                      type="monotone"
                      dataKey="spamScore"
                      name="Spam Score"
                      stroke="#6366f1"
                      strokeWidth={2.5}
                      activeDot={{ r: 6, fill: '#4f46e5', stroke: '#ffffff', strokeWidth: 2 }}
                      dot={(props: { cx?: number; cy?: number; payload?: { id?: string; prediction?: string }; index?: number }) => {
                        const { cx, cy, payload, index } = props;
                        if (cx == null || cy == null || !payload) {
                          return <g key={`empty-dot-${index ?? 0}`} />;
                        }
                        const isSpam = payload.prediction === 'SPAM';
                        return (
                          <circle
                            key={`dot-${payload.id || index || cx}`}
                            cx={cx}
                            cy={cy}
                            r={4}
                            fill={isSpam ? '#ef4444' : '#10b981'}
                            stroke="#ffffff"
                            strokeWidth={1.5}
                          />
                        );
                      }}
                    />
                  </LineChart>
                ) : (
                  <LineChart
                    data={trendData}
                    margin={{ top: 15, right: 20, left: -10, bottom: 5 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" vertical={false} />
                    <XAxis
                      dataKey="timeLabel"
                      tick={{ fontSize: 11, fill: '#64748b' }}
                      tickLine={{ stroke: '#cbd5e1' }}
                      axisLine={{ stroke: '#cbd5e1' }}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fontSize: 11, fill: '#64748b' }}
                      tickLine={{ stroke: '#cbd5e1' }}
                      axisLine={{ stroke: '#cbd5e1' }}
                    />
                    <Tooltip
                      content={({ active, payload }) => {
                        if (active && payload && payload.length) {
                          const data = payload[0].payload;
                          return (
                            <div className="bg-slate-900 text-white p-3 rounded-lg shadow-xl text-xs space-y-1.5 border border-slate-800">
                              <div className="text-[11px] text-slate-400 border-b border-slate-800 pb-1">
                                Step #{data.pointIndex} ({data.timeLabel})
                              </div>
                              <div className="flex items-center justify-between gap-4">
                                <span className="text-rose-300">Cumulative Spam:</span>
                                <span className="font-mono font-bold tabular-nums">
                                  {data.cumulativeSpam}
                                </span>
                              </div>
                              <div className="flex items-center justify-between gap-4">
                                <span className="text-emerald-300">Cumulative Legitimate:</span>
                                <span className="font-mono font-bold tabular-nums">
                                  {data.cumulativeLegit}
                                </span>
                              </div>
                            </div>
                          );
                        }
                        return null;
                      }}
                    />
                    <Legend verticalAlign="top" height={36} wrapperStyle={{ fontSize: '12px' }} />
                    <Line
                      type="monotone"
                      dataKey="cumulativeSpam"
                      name="Spam Detected"
                      stroke="#f43f5e"
                      strokeWidth={2}
                      dot={{ r: 3, fill: '#f43f5e' }}
                    />
                    <Line
                      type="monotone"
                      dataKey="cumulativeLegit"
                      name="Legitimate Messages"
                      stroke="#10b981"
                      strokeWidth={2}
                      dot={{ r: 3, fill: '#10b981' }}
                    />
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

          {/* Deep Corpus Analysis Row: Category Distribution + Risk Dimension Comparison */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* 1. Category Sub-Label Distribution */}
            <div className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-4">
              <div className="flex items-start justify-between gap-3 border-b border-slate-100 pb-3.5">
                <div>
                  <div className="flex items-center gap-2">
                    <Layers className="w-4 h-4 text-purple-600" />
                    <h2 className="text-base font-bold text-slate-900">
                      Classification Category Breakdown
                    </h2>
                  </div>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Click any category bar to filter the classification log below.
                  </p>
                </div>
                {selectedCategory && (
                  <button
                    type="button"
                    onClick={() => setSelectedCategory(null)}
                    className="flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-indigo-700 bg-indigo-50 hover:bg-indigo-100 rounded-md transition-colors whitespace-nowrap"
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
                    <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" horizontal={false} />
                    <XAxis
                      type="number"
                      allowDecimals={false}
                      tick={{ fontSize: 11, fill: '#64748b' }}
                      axisLine={{ stroke: '#cbd5e1' }}
                    />
                    <YAxis
                      type="category"
                      dataKey="category"
                      width={130}
                      tick={{ fontSize: 11, fill: '#334155', fontWeight: 500 }}
                      axisLine={{ stroke: '#cbd5e1' }}
                      tickLine={false}
                    />
                    <Tooltip
                      cursor={{ fill: '#f8fafc' }}
                      content={({ active, payload }) => {
                        if (active && payload && payload.length) {
                          const data = payload[0].payload;
                          return (
                            <div className="bg-slate-900 text-white p-3 rounded-lg shadow-xl text-xs space-y-1 border border-slate-800">
                              <div className="font-bold text-slate-100">{data.category}</div>
                              <div className="flex justify-between gap-4 text-slate-300">
                                <span>Volume:</span>
                                <span className="font-mono font-bold tabular-nums">
                                  {data.count} ({data.share}%)
                                </span>
                              </div>
                              <div className="flex justify-between gap-4 text-slate-300">
                                <span>Avg Risk Score:</span>
                                <span className="font-mono font-bold tabular-nums text-indigo-300">
                                  {data.avgRisk}%
                                </span>
                              </div>
                            </div>
                          );
                        }
                        return null;
                      }}
                    />
                    <Bar
                      dataKey="count"
                      name="Emails"
                      radius={[0, 6, 6, 0]}
                      barSize={20}
                      className="cursor-pointer"
                      onClick={(barItem) => {
                        const clickedCategory = (
                          barItem as unknown as { payload?: { category?: string } }
                        )?.payload?.category;
                        if (clickedCategory) {
                          setSelectedCategory((prev) =>
                            prev === clickedCategory ? null : clickedCategory
                          );
                        }
                      }}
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

            {/* 2. Risk Dimension Profile (Spam vs. Ham) */}
            <div className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-4">
              <div className="border-b border-slate-100 pb-3.5">
                <div className="flex items-center gap-2">
                  <Activity className="w-4 h-4 text-blue-600" />
                  <h2 className="text-base font-bold text-slate-900">
                    Risk Dimension Profile: Spam vs. Ham
                  </h2>
                </div>
                <p className="text-xs text-slate-500 mt-0.5">
                  Average sub-risk scores (0–100) across urgency, financial, phishing, and structural signals.
                </p>
              </div>

              <div className="w-full h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={riskDimensionComparison}
                    margin={{ top: 10, right: 16, left: -12, bottom: 5 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" vertical={false} />
                    <XAxis
                      dataKey="dimension"
                      tick={{ fontSize: 11, fill: '#475569', fontWeight: 500 }}
                      axisLine={{ stroke: '#cbd5e1' }}
                    />
                    <YAxis
                      domain={[0, 100]}
                      tick={{ fontSize: 11, fill: '#64748b' }}
                      axisLine={{ stroke: '#cbd5e1' }}
                    />
                    <Tooltip
                      cursor={{ fill: '#f8fafc' }}
                      content={({ active, payload, label }) => {
                        if (active && payload && payload.length) {
                          const row = payload[0].payload;
                          return (
                            <div className="bg-slate-900 text-white p-3 rounded-lg shadow-xl text-xs space-y-1 border border-slate-800">
                              <div className="font-bold text-slate-100">{label} Risk</div>
                              <div className="flex justify-between gap-4 text-rose-300">
                                <span>Spam Average:</span>
                                <span className="font-mono font-bold tabular-nums">
                                  {row.spamAvg}/100
                                </span>
                              </div>
                              <div className="flex justify-between gap-4 text-emerald-300">
                                <span>Ham Average:</span>
                                <span className="font-mono font-bold tabular-nums">
                                  {row.hamAvg}/100
                                </span>
                              </div>
                            </div>
                          );
                        }
                        return null;
                      }}
                    />
                    <Legend verticalAlign="top" align="right" wrapperStyle={{ fontSize: '12px' }} />
                    <Bar
                      dataKey="spamAvg"
                      name="Spam Avg"
                      fill="#f43f5e"
                      radius={[4, 4, 0, 0]}
                      barSize={22}
                    />
                    <Bar
                      dataKey="hamAvg"
                      name="Ham Avg"
                      fill="#10b981"
                      radius={[4, 4, 0, 0]}
                      barSize={22}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Threat Signals & Structural Email Telemetry Row */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Top Threat Signals */}
            <div className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-4">
              <div className="border-b border-slate-100 pb-3.5">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-amber-600" />
                  <h2 className="text-base font-bold text-slate-900">
                    Top Detected Threat Signals
                  </h2>
                </div>
                <p className="text-xs text-slate-500 mt-0.5">
                  Most frequent heuristic triggers observed across analyzed emails.
                </p>
              </div>

              {topThreatPatterns.length === 0 ? (
                <div className="py-8 text-center text-xs text-slate-500">
                  No threat signal patterns recorded in the current view.
                </div>
              ) : (
                <div className="divide-y divide-slate-100">
                  {topThreatPatterns.map((entry) => {
                    const hitPct =
                      totalAnalyzed > 0 ? Math.round((entry.count / totalAnalyzed) * 100) : 0;
                    return (
                      <div
                        key={entry.pattern}
                        className="py-2.5 flex items-center justify-between gap-4 text-xs"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="font-medium text-slate-800 truncate">{entry.pattern}</div>
                          <div className="w-full h-1.5 bg-slate-100 rounded-full overflow-hidden mt-1.5">
                            <div
                              style={{ width: `${hitPct}%` }}
                              className="h-full bg-indigo-600 rounded-full"
                            />
                          </div>
                        </div>
                        <div className="text-right shrink-0 font-mono tabular-nums">
                          <div className="font-bold text-slate-900">{entry.count} hits</div>
                          <div className="text-[11px] text-slate-500">{hitPct}% of emails</div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Structural Email Telemetry Comparison */}
            <div className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-4">
              <div className="border-b border-slate-100 pb-3.5">
                <h2 className="text-base font-bold text-slate-900">
                  Structural Telemetry (Spam vs. Ham)
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Average surface characteristics computed from analyzed email content.
                </p>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500">
                      <th className="py-2 text-left font-semibold">Feature Metric</th>
                      <th className="py-2 text-right font-semibold text-rose-700">Spam Avg</th>
                      <th className="py-2 text-right font-semibold text-emerald-700">Ham Avg</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {structuralTelemetry.map((row) => (
                      <tr key={row.metric} className="hover:bg-slate-50/70">
                        <td className="py-2.5 text-slate-700 font-medium">{row.metric}</td>
                        <td className="py-2.5 text-right font-mono tabular-nums font-semibold text-rose-700">
                          {row.spamValue}
                        </td>
                        <td className="py-2.5 text-right font-mono tabular-nums font-semibold text-emerald-700">
                          {row.hamValue}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* Class Distribution Bar */}
              <div className="pt-2 border-t border-slate-100">
                <div className="flex items-center justify-between text-xs font-medium text-slate-700 mb-1.5">
                  <span>Corpus Balance</span>
                  <span className="font-mono tabular-nums text-slate-500">
                    {spamCount} Spam ({spamRate}%) · {legitCount} Safe ({legitRate}%)
                  </span>
                </div>
                <div className="w-full h-2.5 bg-slate-100 rounded-full overflow-hidden flex">
                  <div
                    style={{ width: `${spamRate}%` }}
                    className="h-full bg-rose-500 transition-all duration-300"
                    title={`Spam: ${spamRate}%`}
                  />
                  <div
                    style={{ width: `${legitRate}%` }}
                    className="h-full bg-emerald-500 transition-all duration-300"
                    title={`Legitimate: ${legitRate}%`}
                  />
                </div>
              </div>
            </div>
          </div>

          {/* Classification Log Summary Table */}
          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="p-4 sm:p-5 border-b border-slate-200 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
              <div className="flex items-center gap-3 flex-wrap">
                <h2 className="text-base font-bold text-slate-900">
                  Analyzed Emails Log
                </h2>
                <span className="text-xs text-slate-500 font-mono tabular-nums">
                  {filteredHistory.length} of {totalAnalyzed}
                </span>
                {selectedCountryIso && (
                  <button
                    type="button"
                    onClick={() => setSelectedCountryIso(null)}
                    className="flex items-center gap-1 px-2 py-0.5 text-xs font-medium text-rose-700 bg-rose-50 hover:bg-rose-100 rounded-md transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <X className="w-3 h-3" />
                    <span>
                      {COUNTRY_CATALOG[selectedCountryIso]?.countryName || 'Country'}
                    </span>
                  </button>
                )}
                {onNavigateToHistory && (
                  <button
                    type="button"
                    onClick={onNavigateToHistory}
                    className="text-xs font-semibold text-blue-600 hover:text-blue-700 hover:underline flex items-center gap-0.5 cursor-pointer"
                  >
                    <span>Manage in History</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>

              <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
                {/* Search Input */}
                <div className="relative">
                  <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
                  <input
                    type="text"
                    placeholder="Search sender, subject, status..."
                    value={searchTerm}
                    onChange={(e) => setSearchTerm(e.target.value)}
                    className="pl-9 pr-3 py-1.5 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500 w-full sm:w-64"
                  />
                </div>

                {/* Filter Tabs */}
                <div className="flex items-center bg-slate-100 p-1 rounded-lg">
                  <button
                    type="button"
                    onClick={() => setFilterType('ALL')}
                    className={`px-3 py-1 text-xs font-medium rounded-md transition-colors ${
                      filterType === 'ALL'
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    All
                  </button>
                  <button
                    type="button"
                    onClick={() => setFilterType('SPAM')}
                    className={`px-3 py-1 text-xs font-medium rounded-md transition-colors ${
                      filterType === 'SPAM'
                        ? 'bg-white text-rose-700 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    Spam
                  </button>
                  <button
                    type="button"
                    onClick={() => setFilterType('NOT_SPAM')}
                    className={`px-3 py-1 text-xs font-medium rounded-md transition-colors ${
                      filterType === 'NOT_SPAM'
                        ? 'bg-white text-emerald-700 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    Legitimate
                  </button>
                </div>

                <div className="hidden sm:flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    onClick={handleDownloadCSV}
                    className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 rounded-lg transition-colors"
                    title="Download prediction history as CSV"
                  >
                    <FileSpreadsheet className="w-3.5 h-3.5 text-indigo-600" />
                    <span>{csvDownloaded ? 'Exported!' : 'CSV'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadJSON}
                    className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 rounded-lg transition-colors"
                    title="Download prediction history as JSON"
                  >
                    <FileJson className="w-3.5 h-3.5 text-purple-600" />
                    <span>{jsonDownloaded ? 'Exported!' : 'JSON'}</span>
                  </button>
                </div>
              </div>
            </div>

            {filteredHistory.length === 0 ? (
              <div className="text-center py-12 px-4 space-y-2">
                <p className="text-slate-500 text-sm">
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
                  className="text-xs font-semibold text-blue-600 hover:underline"
                >
                  Clear filters
                </button>
              </div>
            ) : (
              <div className="divide-y divide-slate-100">
                {filteredHistory.map((item) => {
                  const isSpam = item.prediction === 'SPAM';
                  const formattedDate = new Date(item.timestamp).toLocaleDateString([], {
                    month: 'short',
                    day: 'numeric',
                  });

                  return (
                    <div
                      key={item.id}
                      onClick={() => onSelectPrediction(item)}
                      className="p-4 sm:px-6 hover:bg-slate-50/80 transition-colors cursor-pointer flex flex-col sm:flex-row sm:items-center justify-between gap-3 group"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 mb-1">
                          <span className="font-mono tabular-nums text-slate-500">
                            {formattedDate}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className="truncate max-w-[200px] sm:max-w-xs font-medium text-slate-700">
                            {item.inputSnapshot.sender}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span>
                            {item.category || (isSpam ? 'General Spam' : 'Legitimate')}
                          </span>
                          {item.isManualOverride && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span className="inline-flex items-center gap-1 text-amber-700 font-medium">
                                <Flag className="w-3 h-3" />
                                Override
                              </span>
                            </>
                          )}
                        </div>

                        <h4 className="text-sm font-semibold text-slate-900 group-hover:text-blue-600 transition-colors truncate">
                          {item.inputSnapshot.subject}
                        </h4>

                        <p className="text-xs text-slate-500 line-clamp-1 mt-0.5">
                          {item.inputSnapshot.snippet}
                        </p>
                      </div>

                      <div className="flex items-center gap-4 shrink-0 justify-between sm:justify-end">
                        <div className="text-right">
                          <div className="text-[11px] font-medium text-slate-500">
                            Spam Risk
                          </div>
                          <div className="font-mono font-bold text-sm tabular-nums text-slate-900">
                            {item.spamScore}%
                          </div>
                        </div>

                        <div className="w-24 text-right">
                          <span
                            className={`inline-block text-xs font-bold px-2.5 py-1 rounded-md ${
                              isSpam
                                ? 'bg-rose-100 text-rose-700'
                                : 'bg-emerald-100 text-emerald-700'
                            }`}
                          >
                            {isSpam ? 'SPAM' : 'NOT SPAM'}
                          </span>
                        </div>

                        <ChevronRight className="w-4 h-4 text-slate-300 group-hover:text-slate-600 transition-colors hidden sm:block" />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
};
