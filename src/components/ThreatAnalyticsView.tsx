import React, { useMemo, useState } from 'react';
import {
  BarChart,
  Bar,
  LineChart,
  Line,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from 'recharts';
import {
  Activity,
  Download,
  FileText,
  FileJson,
  ShieldCheck,
  ShieldAlert,
  TrendingUp,
} from 'lucide-react';
import { PredictionResult } from '../types';
import { rehydratePredictionInsights } from '../services/spamAnalysisService';
import { generatePredictionPdfReport } from '../services/pdfReportService';

interface ThreatAnalyticsViewProps {
  history: PredictionResult[];
  onNavigateToDetector: () => void;
  onDownloadSuccess?: (filename: string, format: 'CSV' | 'JSON' | 'PDF', count: number) => void;
}

type DateRangeKey = 'all' | '30d' | '7d' | 'today';

function getScanType(item: PredictionResult): 'EMAIL' | 'URL' | 'QR' {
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

export const ThreatAnalyticsView: React.FC<ThreatAnalyticsViewProps> = ({
  history,
  onNavigateToDetector,
  onDownloadSuccess,
}) => {
  const [dateRange, setDateRange] = useState<DateRangeKey>('30d');

  const scopedRecords = useMemo(() => {
    const now = Date.now();
    const startOfToday = new Date();
    startOfToday.setHours(0, 0, 0, 0);

    return history
      .filter((item) => {
        if (dateRange === 'all') return true;
        const ts = new Date(item.timestamp).getTime();
        if (dateRange === 'today') return ts >= startOfToday.getTime();
        const days = dateRange === '7d' ? 7 : 30;
        return ts >= now - days * 86_400_000;
      })
      .map((item) => ({
        raw: item,
        hydrated: rehydratePredictionInsights(item),
        scanType: getScanType(item),
      }));
  }, [history, dateRange]);

  const metrics = useMemo(() => {
    const total = scopedRecords.length;
    if (total === 0) {
      return {
        total: 0,
        safePct: 0,
        unsafePct: 0,
        emailSpamRate: 0,
        urlMaliciousRate: 0,
        avgScore: 0,
        avgConfidence: 0,
      };
    }

    const unsafeCount = scopedRecords.filter((r) => r.raw.prediction === 'SPAM').length;
    const safeCount = total - unsafeCount;
    const emailRows = scopedRecords.filter((r) => r.scanType === 'EMAIL');
    const emailSpam = emailRows.filter((r) => r.raw.prediction === 'SPAM').length;
    const urlRows = scopedRecords.filter((r) => r.scanType === 'URL');
    const urlMalicious = urlRows.filter(
      (r) =>
        r.hydrated.scanClassification === 'Malicious' ||
        r.hydrated.scanClassification === 'Phishing' ||
        r.raw.spamScore >= 60
    ).length;

    const avgScore = Math.round(
      scopedRecords.reduce((acc, r) => acc + r.raw.spamScore, 0) / total
    );
    const avgConfidence = Math.round(
      scopedRecords.reduce((acc, r) => acc + r.raw.confidence, 0) / total
    );

    return {
      total,
      safePct: Math.round((safeCount / total) * 100),
      unsafePct: Math.round((unsafeCount / total) * 100),
      emailSpamRate: emailRows.length > 0 ? Math.round((emailSpam / emailRows.length) * 100) : 0,
      urlMaliciousRate:
        urlRows.length > 0 ? Math.round((urlMalicious / urlRows.length) * 100) : 0,
      avgScore,
      avgConfidence,
    };
  }, [scopedRecords]);

  // Daily scanning volume + threat count
  const dailyData = useMemo(() => {
    const map = new Map<string, { day: string; safe: number; threats: number; total: number }>();
    const ordered = [...scopedRecords].sort(
      (a, b) => new Date(a.raw.timestamp).getTime() - new Date(b.raw.timestamp).getTime()
    );
    for (const r of ordered) {
      const d = new Date(r.raw.timestamp);
      const key = `${d.getMonth() + 1}/${d.getDate()}`;
      const curr = map.get(key) || { day: key, safe: 0, threats: 0, total: 0 };
      curr.total++;
      if (r.raw.prediction === 'SPAM') curr.threats++;
      else curr.safe++;
      map.set(key, curr);
    }
    return Array.from(map.values()).slice(-14);
  }, [scopedRecords]);

  // Weekly aggregation
  const weeklyData = useMemo(() => {
    const map = new Map<string, { week: string; threats: number; safe: number; avgRisk: number; _sum: number; _count: number }>();
    const ordered = [...scopedRecords].sort(
      (a, b) => new Date(a.raw.timestamp).getTime() - new Date(b.raw.timestamp).getTime()
    );
    for (const r of ordered) {
      const d = new Date(r.raw.timestamp);
      const dayOfWeek = d.getDay();
      const diff = d.getDate() - dayOfWeek;
      const weekStart = new Date(d.getFullYear(), d.getMonth(), diff);
      const label = `${weekStart.getMonth() + 1}/${weekStart.getDate()}`;
      const curr = map.get(label) || {
        week: `Wk ${label}`,
        threats: 0,
        safe: 0,
        avgRisk: 0,
        _sum: 0,
        _count: 0,
      };
      curr._count++;
      curr._sum += r.raw.spamScore;
      curr.avgRisk = Math.round(curr._sum / curr._count);
      if (r.raw.prediction === 'SPAM') curr.threats++;
      else curr.safe++;
      map.set(label, curr);
    }
    return Array.from(map.values()).slice(-8);
  }, [scopedRecords]);

  // Monthly / cumulative trend
  const monthlyData = useMemo(() => {
    const map = new Map<string, { month: string; scans: number; threatRate: number; _threats: number }>();
    const ordered = [...scopedRecords].sort(
      (a, b) => new Date(a.raw.timestamp).getTime() - new Date(b.raw.timestamp).getTime()
    );
    for (const r of ordered) {
      const d = new Date(r.raw.timestamp);
      const key = d.toLocaleDateString('en-US', { month: 'short', year: '2-digit' });
      const curr = map.get(key) || { month: key, scans: 0, threatRate: 0, _threats: 0 };
      curr.scans++;
      if (r.raw.prediction === 'SPAM') curr._threats++;
      curr.threatRate = Math.round((curr._threats / curr.scans) * 100);
      map.set(key, curr);
    }
    return Array.from(map.values());
  }, [scopedRecords]);

  // Top Threat Categories
  const categoryData = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of scopedRecords) {
      if (r.raw.prediction !== 'SPAM') continue;
      const cat = r.raw.category || r.hydrated.scanClassification || 'Threat';
      counts.set(cat, (counts.get(cat) || 0) + 1);
    }
    return Array.from(counts.entries())
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 8);
  }, [scopedRecords]);

  // Top Detected Patterns
  const topPatterns = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of scopedRecords) {
      for (const pat of r.raw.detectedPatterns || []) {
        const clean = pat.slice(0, 68);
        counts.set(clean, (counts.get(clean) || 0) + 1);
      }
    }
    return Array.from(counts.entries())
      .map(([pattern, count]) => ({ pattern, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);
  }, [scopedRecords]);

  const handleExportCsv = () => {
    if (scopedRecords.length === 0) return;
    const escape = (v: string | number) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const headers = [
      'ID',
      'Timestamp',
      'Scan Type',
      'Subject',
      'Sender',
      'Classification',
      'Category',
      'Score',
      'Confidence',
    ];
    const rows = scopedRecords.map(({ raw, hydrated, scanType }) =>
      [
        escape(raw.id),
        escape(raw.timestamp),
        escape(scanType),
        escape(raw.inputSnapshot.subject),
        escape(raw.inputSnapshot.sender),
        escape(hydrated.scanClassification || raw.prediction),
        escape(raw.category),
        raw.spamScore,
        raw.confidence,
      ].join(',')
    );
    const csv = [headers.join(','), ...rows].join('\n');
    const filename = `cybershield-analytics-${dateRange}.csv`;
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    onDownloadSuccess?.(filename, 'CSV', scopedRecords.length);
  };

  const handleExportJson = () => {
    if (scopedRecords.length === 0) return;
    const payload = {
      exportedAt: new Date().toISOString(),
      dateRange,
      summaryMetrics: metrics,
      topThreatCategories: categoryData,
      topPatterns,
      records: scopedRecords.map((r) => r.raw),
    };
    const filename = `cybershield-analytics-${dateRange}.json`;
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    onDownloadSuccess?.(filename, 'JSON', scopedRecords.length);
  };

  const handleExportPdf = () => {
    if (scopedRecords.length === 0) return;
    const { filename, recordCount } = generatePredictionPdfReport(
      scopedRecords.map((r) => r.raw),
      {
        scopeLabel: `Threat Analytics Audit (${dateRange.toUpperCase()})`,
        filenamePrefix: 'cybershield-analytics-report',
      }
    );
    onDownloadSuccess?.(filename, 'PDF', recordCount);
  };

  return (
    <div className="space-y-6">
      {/* Top Toolbar */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg">
            {(
              [
                { id: 'today', label: 'Today' },
                { id: '7d', label: 'Last 7 Days' },
                { id: '30d', label: 'Last 30 Days' },
                { id: 'all', label: 'All Time' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setDateRange(opt.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                  dateRange === opt.id
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
          <span className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums ml-1">
            {metrics.total} scans in range
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={scopedRecords.length === 0}
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg disabled:opacity-40 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>CSV</span>
          </button>
          <button
            type="button"
            disabled={scopedRecords.length === 0}
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg disabled:opacity-40 cursor-pointer"
          >
            <FileJson className="w-3.5 h-3.5" />
            <span>JSON</span>
          </button>
          <button
            type="button"
            disabled={scopedRecords.length === 0}
            onClick={handleExportPdf}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 dark:bg-cyan-600 hover:bg-slate-800 dark:hover:bg-cyan-500 rounded-lg disabled:opacity-40 cursor-pointer"
          >
            <FileText className="w-3.5 h-3.5" />
            <span>Export PDF</span>
          </button>
        </div>
      </div>

      {metrics.total === 0 ? (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-12 text-center space-y-3">
          <Activity className="w-8 h-8 text-slate-400 mx-auto" />
          <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            No Telemetry Available in Selected Range
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
            Run email, URL, QR, or bulk scans or expand the date range above to inspect longitudinal analytics.
          </p>
          <button
            type="button"
            onClick={onNavigateToDetector}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-slate-900 dark:bg-cyan-600 rounded-lg cursor-pointer"
          >
            Launch Email Scanner
          </button>
        </div>
      ) : (
        <>
          {/* Summary Rate KPIs */}
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
              <div className="text-xs text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
                <span>Safe vs Unsafe</span>
              </div>
              <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {metrics.safePct}% <span className="text-sm font-normal text-slate-400">/ {metrics.unsafePct}%</span>
              </div>
              <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                Verified clean vs flagged
              </div>
            </div>

            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
              <div className="text-xs text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5 text-rose-500" />
                <span>Email Spam Rate</span>
              </div>
              <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-rose-600 dark:text-rose-400">
                {metrics.emailSpamRate}%
              </div>
              <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                Across email inspections
              </div>
            </div>

            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
              <div className="text-xs text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                <TrendingUp className="w-3.5 h-3.5 text-amber-500" />
                <span>URL Malicious Rate</span>
              </div>
              <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-amber-600 dark:text-amber-400">
                {metrics.urlMaliciousRate}%
              </div>
              <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                Phishing / high-risk URLs
              </div>
            </div>

            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
              <div className="text-xs text-slate-500 dark:text-slate-400">Avg Threat Score</div>
              <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {metrics.avgScore}%
              </div>
              <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                Composite risk index
              </div>
            </div>

            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 col-span-2 lg:col-span-1">
              <div className="text-xs text-slate-500 dark:text-slate-400">Avg Model Confidence</div>
              <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-cyan-600 dark:text-cyan-400">
                {metrics.avgConfidence}%
              </div>
              <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                Decision certainty
              </div>
            </div>
          </div>

          {/* Charts Grid: Daily & Weekly */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Daily Scanning Volume
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Safe vs flagged inspections per day
                </p>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={dailyData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} />
                    <XAxis dataKey="day" tick={{ fontSize: 11, fill: '#94a3b8' }} />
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
                    <Bar dataKey="safe" name="Safe" stackId="a" fill="#10b981" radius={[0, 0, 0, 0]} />
                    <Bar dataKey="threats" name="Threats" stackId="a" fill="#f43f5e" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Weekly Threat Detection & Avg Risk
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Weekly count of blocked threats and average severity
                </p>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={weeklyData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} />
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
                    <Line type="monotone" dataKey="threats" name="Threats Flagged" stroke="#f43f5e" strokeWidth={2.5} dot={{ r: 3 }} />
                    <Line type="monotone" dataKey="avgRisk" name="Avg Risk %" stroke="#06b6d4" strokeWidth={2} dot={{ r: 3 }} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Monthly Trend + Top Categories & Patterns */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Monthly Threat Rate Trend
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Percentage of scans flagged per month
                </p>
              </div>
              <div className="h-60 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={monthlyData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} />
                    <XAxis dataKey="month" tick={{ fontSize: 11, fill: '#94a3b8' }} />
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
                    <Area
                      type="monotone"
                      dataKey="threatRate"
                      name="Threat Rate %"
                      stroke="#f59e0b"
                      fill="#f59e0b"
                      fillOpacity={0.2}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="lg:col-span-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
              <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                Top Threat Categories
              </h3>
              {categoryData.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400 py-8 text-center">
                  No flagged threat categories in this timeframe.
                </p>
              ) : (
                <div className="space-y-2.5">
                  {categoryData.map((cat) => {
                    const max = categoryData[0]?.count || 1;
                    const width = Math.max(8, Math.round((cat.count / max) * 100));
                    return (
                      <div key={cat.name} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-medium text-slate-800 dark:text-slate-200 truncate">
                            {cat.name}
                          </span>
                          <span className="font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                            {cat.count}
                          </span>
                        </div>
                        <div className="h-1.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
                          <div
                            style={{ width: `${width}%` }}
                            className="h-full bg-rose-500 rounded-full"
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="lg:col-span-3 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
              <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                Most Detected Signals
              </h3>
              {topPatterns.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400 py-8 text-center">
                  No threat patterns recorded yet.
                </p>
              ) : (
                <div className="divide-y divide-slate-100 dark:divide-slate-800 max-h-60 overflow-y-auto pr-1">
                  {topPatterns.map((p, idx) => (
                    <div
                      key={`${p.pattern}-${idx}`}
                      className="py-2 flex items-center justify-between gap-2 text-xs"
                    >
                      <span className="text-slate-700 dark:text-slate-300 truncate">
                        {p.pattern}
                      </span>
                      <span className="font-mono tabular-nums font-semibold text-cyan-700 dark:text-cyan-400 shrink-0">
                        ×{p.count}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
};
