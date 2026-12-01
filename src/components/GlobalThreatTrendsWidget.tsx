import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  TrendingUp,
  RefreshCw,
  AlertCircle,
  Clock,
  Info,
  BarChart2,
  Activity,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
} from 'recharts';
import { GlobalDailyCategoryPoint } from '../types';
import {
  fetchGlobalSpamCategoryTrends7d,
  GlobalSpamTrends7dReport,
} from '../services/globalThreatTrendsService';

type ChartViewMode = 'area' | 'bar';

type SpamCategoryKey = 'phishing' | 'credentialSso' | 'financialScam' | 'malwareSpam';

interface CategoryConfig {
  key: SpamCategoryKey;
  label: string;
  shortLabel: string;
  color: string;
  gradientId: string;
}

const SPAM_CATEGORIES: CategoryConfig[] = [
  {
    key: 'phishing',
    label: 'Phishing & Redirects',
    shortLabel: 'Phishing',
    color: '#f43f5e',
    gradientId: 'gttPhishingFill',
  },
  {
    key: 'credentialSso',
    label: 'Credential & Cloud SSO',
    shortLabel: 'Credential SSO',
    color: '#06b6d4',
    gradientId: 'gttCredentialFill',
  },
  {
    key: 'financialScam',
    label: 'Financial & Crypto',
    shortLabel: 'Financial Scam',
    color: '#f59e0b',
    gradientId: 'gttFinancialFill',
  },
  {
    key: 'malwareSpam',
    label: 'Malware & Botnet C2',
    shortLabel: 'Malware C2',
    color: '#8b5cf6',
    gradientId: 'gttMalwareFill',
  },
];

interface TooltipPayloadEntry {
  dataKey?: string;
  name?: string;
  value?: number;
  color?: string;
  payload?: GlobalDailyCategoryPoint;
}

interface CustomTrendTooltipProps {
  active?: boolean;
  payload?: TooltipPayloadEntry[];
  label?: string;
  trendSourceMode: 'live_multi_day' | 'live_snapshot_with_baseline';
}

const CustomTrendTooltip: React.FC<CustomTrendTooltipProps> = ({
  active,
  payload,
  label,
  trendSourceMode,
}) => {
  if (!active || !payload || payload.length === 0) {
    return null;
  }

  const point = payload[0]?.payload;
  const visibleSum = payload.reduce((acc, item) => acc + (Number(item.value) || 0), 0);

  return (
    <div className="bg-slate-900 text-slate-100 border border-slate-700 rounded-lg px-3.5 py-2.5 shadow-lg text-xs min-w-[215px]">
      <div className="flex items-center justify-between gap-3 pb-1.5 mb-1.5 border-b border-slate-800">
        <div>
          <span className="font-bold text-slate-100">{label}</span>
          {point?.date && (
            <span className="ml-1.5 font-mono text-[11px] text-slate-400">{point.date}</span>
          )}
        </div>
        <span className="text-[10px] font-medium text-cyan-400">
          {trendSourceMode === 'live_multi_day'
            ? 'Live feed'
            : point?.isLiveSnapshot
            ? 'Live today'
            : 'Baseline'}
        </span>
      </div>

      <div className="space-y-1">
        {payload.map((entry) => (
          <div key={String(entry.dataKey)} className="flex items-center justify-between gap-4">
            <span className="flex items-center gap-1.5 text-slate-300">
              <span
                className="w-2 h-2 rounded-xs shrink-0"
                style={{ backgroundColor: entry.color }}
              />
              {entry.name}
            </span>
            <span className="font-mono tabular-nums font-semibold text-slate-100">
              {Number(entry.value || 0).toLocaleString()}
            </span>
          </div>
        ))}
      </div>

      <div className="flex items-center justify-between gap-4 pt-1.5 mt-1.5 border-t border-slate-800">
        <span className="font-semibold text-slate-400">Visible Total</span>
        <span className="font-mono tabular-nums font-bold text-white">
          {visibleSum.toLocaleString()}
        </span>
      </div>
    </div>
  );
};

export const GlobalThreatTrendsWidget: React.FC = () => {
  const [report, setReport] = useState<GlobalSpamTrends7dReport | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [chartView, setChartView] = useState<ChartViewMode>('area');
  const [visibleCategories, setVisibleCategories] = useState<Record<SpamCategoryKey, boolean>>({
    phishing: true,
    credentialSso: true,
    financialScam: true,
    malwareSpam: true,
  });

  const loadReport = useCallback(async (forceRefresh = false) => {
    if (forceRefresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setError(null);

    try {
      const next = await fetchGlobalSpamCategoryTrends7d(forceRefresh);
      setReport(next);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to load 7-day global spam category trends.'
      );
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadReport(false);
  }, [loadReport]);

  const activeCategoryList = useMemo(
    () => SPAM_CATEGORIES.filter((cat) => visibleCategories[cat.key]),
    [visibleCategories]
  );

  const toggleCategory = (key: SpamCategoryKey) => {
    setVisibleCategories((prev) => {
      const activeCount = Object.values(prev).filter(Boolean).length;
      if (prev[key] && activeCount <= 1) {
        return prev; // Keep at least one spam category visible on the chart
      }
      return { ...prev, [key]: !prev[key] };
    });
  };

  const todayPoint = useMemo(() => {
    if (!report || report.series.length === 0) return null;
    return report.series[report.series.length - 1];
  }, [report]);

  const feedSummaryLabel = useMemo(() => {
    if (!report) return '';
    if (report.activeFeedNames.length === 0) return '0 live feeds';
    return `${report.activeFeedNames.length} live ${
      report.activeFeedNames.length === 1 ? 'feed' : 'feeds'
    } (${report.activeFeedNames.join(', ')})`;
  }, [report]);

  return (
    <section
      aria-label="Global Threat Trends"
      className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Header */}
      <div className="p-5 sm:px-6 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <TrendingUp className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0" />
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              Global Threat Trends
            </h2>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 mt-1">
            <span>Active global spam categories over the last 7 days</span>
            {report && (
              <>
                <span aria-hidden="true">·</span>
                <span className="truncate max-w-md" title={feedSummaryLabel}>
                  {feedSummaryLabel}
                </span>
                <span aria-hidden="true">·</span>
                <span className="inline-flex items-center gap-1 font-mono tabular-nums">
                  <Clock className="w-3 h-3" />
                  {new Date(report.fetchedAt).toLocaleTimeString([], {
                    hour: '2-digit',
                    minute: '2-digit',
                  })}
                  {report.cached ? ' (cached)' : ''}
                </span>
              </>
            )}
          </div>
        </div>

        {/* Chart Mode Toggle + Refresh */}
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <div
            role="tablist"
            aria-label="Global trend chart type"
            className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg"
          >
            <button
              type="button"
              role="tab"
              aria-selected={chartView === 'area'}
              onClick={() => setChartView('area')}
              className={`inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                chartView === 'area'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <Activity className="w-3.5 h-3.5" />
              <span>Area Trend</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={chartView === 'bar'}
              onClick={() => setChartView('bar')}
              className={`inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                chartView === 'bar'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <BarChart2 className="w-3.5 h-3.5" />
              <span>Stacked Bar</span>
            </button>
          </div>

          <button
            type="button"
            onClick={() => void loadReport(true)}
            disabled={loading || refreshing}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-500 ${refreshing ? 'animate-spin' : ''}`} />
            <span>{refreshing ? 'Updating...' : 'Refresh'}</span>
          </button>
        </div>
      </div>

      {/* Loading Skeleton */}
      {loading && !report && (
        <div className="p-6 space-y-5">
          <div className="flex flex-wrap gap-2">
            {[0, 1, 2, 3].map((idx) => (
              <div
                key={idx}
                className="h-7 w-36 bg-slate-100 dark:bg-slate-800 rounded-md animate-pulse"
              />
            ))}
          </div>
          <div className="h-64 w-full bg-slate-100 dark:bg-slate-800/60 rounded-lg animate-pulse" />
        </div>
      )}

      {/* Error State */}
      {error && (
        <div className="p-5 sm:p-6 border-b border-slate-200 dark:border-slate-800 bg-rose-50/70 dark:bg-rose-950/30 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-2.5 text-xs text-rose-800 dark:text-rose-200">
            <AlertCircle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold">Failed to Load Global Threat Trends</div>
              <div className="text-rose-700 dark:text-rose-300 mt-0.5">{error}</div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void loadReport(true)}
            className="px-3 py-1.5 text-xs font-semibold bg-rose-600 hover:bg-rose-700 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer self-start sm:self-auto"
          >
            Retry
          </button>
        </div>
      )}

      {/* Populated Trend Chart & Category Breakdown */}
      {report && (
        <>
          {/* Category Filter Toggles + Today Snapshot */}
          <div className="px-5 sm:px-6 pt-4 pb-2 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              {SPAM_CATEGORIES.map((cat) => {
                const isActive = visibleCategories[cat.key];
                return (
                  <button
                    key={cat.key}
                    type="button"
                    aria-pressed={isActive}
                    onClick={() => toggleCategory(cat.key)}
                    className={`inline-flex items-center gap-2 px-2.5 py-1 text-xs font-medium rounded-md border transition-colors cursor-pointer ${
                      isActive
                        ? 'bg-slate-50 dark:bg-slate-800/80 border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100'
                        : 'bg-transparent border-slate-200 dark:border-slate-800 text-slate-400 dark:text-slate-500 opacity-70 hover:opacity-100'
                    }`}
                  >
                    <span
                      className="w-2.5 h-2.5 rounded-xs shrink-0"
                      style={{
                        backgroundColor: isActive ? cat.color : '#64748b',
                      }}
                    />
                    <span>{cat.label}</span>
                  </button>
                );
              })}
            </div>

            {todayPoint && (
              <div className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums shrink-0">
                Today active:{' '}
                <span className="font-bold text-slate-900 dark:text-slate-100">
                  {todayPoint.total.toLocaleString()}
                </span>{' '}
                indicators
              </div>
            )}
          </div>

          {/* Chart Body */}
          <div className="px-5 sm:px-6 pb-5 pt-2">
            {report.series.length === 0 ? (
              <div className="h-64 flex flex-col items-center justify-center text-center text-xs text-slate-500 dark:text-slate-400 gap-2">
                <AlertCircle className="w-5 h-5 text-amber-500" />
                <span>No 7-day trend points returned by global threat feeds.</span>
              </div>
            ) : (
              <div className="w-full h-72">
                <ResponsiveContainer width="100%" height="100%">
                  {chartView === 'area' ? (
                    <AreaChart
                      data={report.series}
                      margin={{ top: 10, right: 16, left: -12, bottom: 4 }}
                    >
                      <defs>
                        {SPAM_CATEGORIES.map((cat) => (
                          <linearGradient
                            key={cat.gradientId}
                            id={cat.gradientId}
                            x1="0"
                            y1="0"
                            x2="0"
                            y2="1"
                          >
                            <stop offset="5%" stopColor={cat.color} stopOpacity={0.28} />
                            <stop offset="95%" stopColor={cat.color} stopOpacity={0.02} />
                          </linearGradient>
                        ))}
                      </defs>
                      <CartesianGrid
                        strokeDasharray="3 3"
                        stroke="#334155"
                        opacity={0.2}
                        vertical={false}
                      />
                      <XAxis
                        dataKey="label"
                        tick={{ fontSize: 11, fill: '#94a3b8' }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        allowDecimals={false}
                        tick={{ fontSize: 11, fill: '#94a3b8' }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <Tooltip
                        content={<CustomTrendTooltip trendSourceMode={report.trendSourceMode} />}
                      />
                      {activeCategoryList.map((cat) => (
                        <Area
                          key={cat.key}
                          type="monotone"
                          dataKey={cat.key}
                          name={cat.label}
                          stroke={cat.color}
                          strokeWidth={2}
                          fill={`url(#${cat.gradientId})`}
                          activeDot={{ r: 4, strokeWidth: 0 }}
                        />
                      ))}
                    </AreaChart>
                  ) : (
                    <BarChart
                      data={report.series}
                      margin={{ top: 10, right: 16, left: -12, bottom: 4 }}
                    >
                      <CartesianGrid
                        strokeDasharray="3 3"
                        stroke="#334155"
                        opacity={0.2}
                        vertical={false}
                      />
                      <XAxis
                        dataKey="label"
                        tick={{ fontSize: 11, fill: '#94a3b8' }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        allowDecimals={false}
                        tick={{ fontSize: 11, fill: '#94a3b8' }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <Tooltip
                        content={<CustomTrendTooltip trendSourceMode={report.trendSourceMode} />}
                      />
                      {activeCategoryList.map((cat, idx) => (
                        <Bar
                          key={cat.key}
                          dataKey={cat.key}
                          name={cat.label}
                          stackId="spamCategories"
                          fill={cat.color}
                          barSize={28}
                          radius={
                            idx === activeCategoryList.length - 1 ? [4, 4, 0, 0] : [0, 0, 0, 0]
                          }
                        />
                      ))}
                    </BarChart>
                  )}
                </ResponsiveContainer>
              </div>
            )}
          </div>

          {/* 4-Column 7-Day Category Totals Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-100 dark:divide-slate-800 border-t border-slate-200 dark:border-slate-800">
            {SPAM_CATEGORIES.map((cat) => {
              const count = report.categoryTotals[cat.key];
              const pct =
                report.categoryTotals.grandTotal > 0
                  ? Math.round((count / report.categoryTotals.grandTotal) * 100)
                  : 0;
              return (
                <div key={cat.key} className="p-4 sm:px-5">
                  <div className="flex items-center gap-2 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <span
                      className="w-2 h-2 rounded-xs shrink-0"
                      style={{ backgroundColor: cat.color }}
                    />
                    <span className="truncate">{cat.label}</span>
                  </div>
                  <div className="flex items-baseline gap-2 mt-1">
                    <span className="text-xl font-extrabold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      {count.toLocaleString()}
                    </span>
                    <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      ({pct}% 7d share)
                    </span>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Provenance Footer */}
          <div className="px-5 sm:px-6 py-3 border-t border-slate-100 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 flex items-start gap-2 text-[11px] text-slate-500 dark:text-slate-400">
            <Info className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400 shrink-0 mt-0.5" />
            <span>
              {report.trendSourceMode === 'live_multi_day'
                ? '7-day category counts are aggregated directly from timestamped multi-day global threat telemetry.'
                : 'Today reflects live indicator counts from active public feeds; prior 6 days show a modeled baseline anchored to today’s live category mix because unauthenticated OpenPhish and Spamhaus feeds expose current rolling snapshots only (configure URLHAUS_AUTH_KEY on the server for multi-day archive timestamps).'}
            </span>
          </div>
        </>
      )}
    </section>
  );
};
