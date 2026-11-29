import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Globe,
  RefreshCw,
  AlertCircle,
  Search,
  ArrowUpRight,
  CheckCircle2,
  ShieldAlert,
  Clock,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Cell,
} from 'recharts';
import { GlobalThreatIntelligenceResponse } from '../types';
import { fetchGlobalThreatTrends } from '../services/threatIntelClient';

interface ThreatIntelligencePanelProps {
  onInspectUrl?: (url: string) => void;
}

type IntelTab = 'overview' | 'urls' | 'malware';

const SUFFIX_BAR_COLORS = [
  '#06b6d4',
  '#3b82f6',
  '#6366f1',
  '#8b5cf6',
  '#f59e0b',
  '#f43f5e',
  '#10b981',
  '#64748b',
];

export const ThreatIntelligencePanel: React.FC<ThreatIntelligencePanelProps> = ({
  onInspectUrl,
}) => {
  const [data, setData] = useState<GlobalThreatIntelligenceResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<IntelTab>('overview');
  const [urlQuery, setUrlQuery] = useState<string>('');

  const loadTrends = useCallback(async (forceRefresh = false) => {
    if (forceRefresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setError(null);

    try {
      const payload = await fetchGlobalThreatTrends(forceRefresh);
      setData(payload);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to retrieve global threat intelligence feeds.'
      );
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadTrends(false);
  }, [loadTrends]);

  const filteredPhishingSamples = useMemo(() => {
    const samples = data?.recentPhishingSamples || [];
    const q = urlQuery.trim().toLowerCase();
    if (!q) return samples;
    return samples.filter(
      (item) =>
        item.hostname.toLowerCase().includes(q) ||
        item.url.toLowerCase().includes(q) ||
        item.targetTheme.toLowerCase().includes(q) ||
        item.suffix.toLowerCase().includes(q)
    );
  }, [data, urlQuery]);

  const liveFeedCount = useMemo(
    () => (data?.feeds || []).filter((f) => f.status === 'live').length,
    [data]
  );

  return (
    <section
      aria-label="Global Threat Intelligence"
      className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Header Bar */}
      <div className="p-5 sm:px-6 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <Globe className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0" />
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              Threat Intelligence
            </h2>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 mt-1">
            <span>Real-time global phishing, spam netblock, and botnet C2 feeds</span>
            {data && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">
                  {liveFeedCount} of {data.feeds.length} feeds live
                </span>
                <span aria-hidden="true">·</span>
                <span className="inline-flex items-center gap-1 font-mono tabular-nums">
                  <Clock className="w-3 h-3" />
                  {new Date(data.fetchedAt).toLocaleTimeString([], {
                    hour: '2-digit',
                    minute: '2-digit',
                  })}
                  {data.cached ? ' (cached)' : ''}
                </span>
              </>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <div
            role="tablist"
            aria-label="Global threat intelligence views"
            className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg"
          >
            {(
              [
                { id: 'overview', label: 'Global Trends' },
                { id: 'urls', label: 'Live Phishing URLs' },
                { id: 'malware', label: 'Botnet & Origins' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={activeTab === tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  activeTab === tab.id
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => void loadTrends(true)}
            disabled={loading || refreshing}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-500 ${refreshing ? 'animate-spin' : ''}`} />
            <span>{refreshing ? 'Refreshing...' : 'Refresh Feeds'}</span>
          </button>
        </div>
      </div>

      {/* Loading Skeleton State */}
      {loading && !data && (
        <div className="p-6 space-y-5">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {[0, 1, 2, 3].map((idx) => (
              <div key={idx} className="space-y-2 py-2">
                <div className="h-3 w-28 bg-slate-200 dark:bg-slate-800 rounded animate-pulse" />
                <div className="h-7 w-16 bg-slate-200 dark:bg-slate-800 rounded animate-pulse" />
              </div>
            ))}
          </div>
          <div className="h-52 w-full bg-slate-100 dark:bg-slate-800/60 rounded-lg animate-pulse" />
        </div>
      )}

      {/* Error Banner */}
      {error && (
        <div className="p-5 sm:p-6 border-b border-slate-200 dark:border-slate-800 bg-rose-50/70 dark:bg-rose-950/30 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-2.5 text-xs text-rose-800 dark:text-rose-200">
            <AlertCircle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold">Live Global Feed Request Failed</div>
              <div className="text-rose-700 dark:text-rose-300 mt-0.5">{error}</div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void loadTrends(true)}
            className="px-3 py-1.5 text-xs font-semibold bg-rose-600 hover:bg-rose-700 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer self-start sm:self-auto"
          >
            Retry
          </button>
        </div>
      )}

      {/* Populated Content */}
      {data && (
        <>
          {/* 4-Column Global Telemetry Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-100 dark:divide-slate-800 border-b border-slate-200 dark:border-slate-800">
            <div className="p-4 sm:p-5">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Active Phishing URLs
              </div>
              <div className="text-2xl font-extrabold font-mono tabular-nums text-rose-600 dark:text-rose-400 mt-1">
                {data.metrics.activePhishingUrls.toLocaleString()}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                OpenPhish &amp; URLhaus stream
              </div>
            </div>

            <div className="p-4 sm:p-5">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Spamhaus DROP Netblocks
              </div>
              <div className="text-2xl font-extrabold font-mono tabular-nums text-amber-600 dark:text-amber-400 mt-1">
                {data.metrics.spamhausDropCidrs.toLocaleString()}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                Hijacked / high-spam CIDRs
              </div>
            </div>

            <div className="p-4 sm:p-5">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Active Botnet C2 Nodes
              </div>
              <div className="text-2xl font-extrabold font-mono tabular-nums text-cyan-600 dark:text-cyan-400 mt-1">
                {data.metrics.activeBotnetC2Nodes.toLocaleString()}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                abuse.ch Feodo Tracker
              </div>
            </div>

            <div className="p-4 sm:p-5">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Abused TLDs &amp; Hosts
              </div>
              <div className="text-2xl font-extrabold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-1">
                {data.metrics.distinctAbusedSuffixes.toLocaleString()}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                Unique suffixes observed
              </div>
            </div>
          </div>

          {/* Tab 1: Overview Charts + Feed Status */}
          {activeTab === 'overview' && (
            <div className="p-5 sm:p-6 space-y-6">
              {liveFeedCount === 0 ? (
                <div className="py-10 text-center space-y-2">
                  <ShieldAlert className="w-7 h-7 text-amber-500 mx-auto" />
                  <p className="text-sm font-semibold text-slate-800 dark:text-slate-200">
                    All upstream public threat feeds are temporarily unreachable
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Local heuristic detection remains active. Use Refresh Feeds to retry external sources.
                  </p>
                </div>
              ) : (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  {/* Chart A: Targeted Phishing Themes */}
                  <div className="space-y-3">
                    <div>
                      <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                        Global Phishing Campaign Themes
                      </h3>
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        Live target breakdown extracted from active phishing URL streams
                      </p>
                    </div>
                    {data.targetedThemes.length === 0 ? (
                      <div className="h-56 flex items-center justify-center text-xs text-slate-500 dark:text-slate-400">
                        No active phishing theme data returned in this refresh cycle.
                      </div>
                    ) : (
                      <div className="w-full h-60">
                        <ResponsiveContainer width="100%" height="100%">
                          <BarChart
                            data={data.targetedThemes}
                            layout="vertical"
                            margin={{ top: 5, right: 20, left: 10, bottom: 5 }}
                          >
                            <CartesianGrid
                              strokeDasharray="3 3"
                              stroke="#334155"
                              opacity={0.2}
                              horizontal={false}
                            />
                            <XAxis
                              type="number"
                              allowDecimals={false}
                              tick={{ fontSize: 11, fill: '#94a3b8' }}
                            />
                            <YAxis
                              type="category"
                              dataKey="label"
                              width={165}
                              tick={{ fontSize: 11, fill: '#94a3b8' }}
                            />
                            <Tooltip
                              contentStyle={{
                                backgroundColor: '#0f172a',
                                borderColor: '#1e293b',
                                color: '#f1f5f9',
                                fontSize: '12px',
                                borderRadius: '8px',
                              }}
                            />
                            <Bar dataKey="count" name="Active URLs" fill="#f43f5e" radius={[0, 4, 4, 0]} barSize={20} />
                          </BarChart>
                        </ResponsiveContainer>
                      </div>
                    )}
                  </div>

                  {/* Chart B: Top Abused TLDs & Shared Hosting */}
                  <div className="space-y-3">
                    <div>
                      <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                        Top Abused Hosting &amp; TLDs
                      </h3>
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        Most frequent domain endings and cloud platforms seen in global spam/phishing links
                      </p>
                    </div>
                    {data.abusedSuffixes.length === 0 ? (
                      <div className="h-56 flex items-center justify-center text-xs text-slate-500 dark:text-slate-400">
                        No TLD distribution data available.
                      </div>
                    ) : (
                      <div className="w-full h-60">
                        <ResponsiveContainer width="100%" height="100%">
                          <BarChart
                            data={data.abusedSuffixes}
                            margin={{ top: 5, right: 16, left: -12, bottom: 5 }}
                          >
                            <CartesianGrid
                              strokeDasharray="3 3"
                              stroke="#334155"
                              opacity={0.2}
                              vertical={false}
                            />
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
                            <Bar dataKey="count" name="Observed URLs" radius={[4, 4, 0, 0]} barSize={26}>
                              {data.abusedSuffixes.map((entry, idx) => (
                                <Cell
                                  key={entry.label}
                                  fill={SUFFIX_BAR_COLORS[idx % SUFFIX_BAR_COLORS.length]}
                                />
                              ))}
                            </Bar>
                          </BarChart>
                        </ResponsiveContainer>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* Feed Provenance Table */}
              <div className="pt-4 border-t border-slate-100 dark:border-slate-800">
                <h3 className="text-xs font-bold text-slate-900 dark:text-slate-100 mb-3">
                  Upstream Feed Status
                </h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                        <th className="py-2 text-left font-semibold">Intelligence Source</th>
                        <th className="py-2 text-left font-semibold">Status</th>
                        <th className="py-2 text-right font-semibold">Live Records</th>
                        <th className="py-2 text-left font-semibold pl-4">Feed Scope &amp; Notes</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                      {data.feeds.map((feed) => (
                        <tr key={feed.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                          <td className="py-2.5 font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                            {feed.name}
                          </td>
                          <td className="py-2.5 whitespace-nowrap">
                            {feed.status === 'live' ? (
                              <span className="inline-flex items-center gap-1 font-medium text-emerald-600 dark:text-emerald-400">
                                <CheckCircle2 className="w-3.5 h-3.5" />
                                Live
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 font-medium text-slate-500 dark:text-slate-400">
                                <AlertCircle className="w-3.5 h-3.5" />
                                {feed.status === 'rate_limited' ? 'Rate Limited' : 'Unavailable'}
                              </span>
                            )}
                          </td>
                          <td className="py-2.5 text-right font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                            {feed.itemCount.toLocaleString()}
                          </td>
                          <td className="py-2.5 pl-4 text-slate-500 dark:text-slate-400">
                            {feed.note}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* Tab 2: Live Phishing URL Indicators */}
          {activeTab === 'urls' && (
            <div className="p-5 sm:p-6 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Recent live phishing URLs observed in global telemetry. Inspect any URL inside the Malicious URL Scanner before interacting.
                </p>
                <div className="relative shrink-0">
                  <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
                  <input
                    type="text"
                    value={urlQuery}
                    onChange={(e) => setUrlQuery(e.target.value)}
                    placeholder="Filter domain, theme, suffix..."
                    className="pl-8 pr-3 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-lg focus:outline-none focus:ring-2 focus:ring-cyan-500/30 w-full sm:w-64"
                  />
                </div>
              </div>

              {filteredPhishingSamples.length === 0 ? (
                <div className="py-10 text-center text-xs text-slate-500 dark:text-slate-400">
                  {data.recentPhishingSamples.length === 0
                    ? 'No live phishing URLs available from upstream feeds.'
                    : 'No live phishing indicators match your search filter.'}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                        <th className="py-2 text-left font-semibold">Observed Host &amp; Path</th>
                        <th className="py-2 text-left font-semibold">Detected Theme</th>
                        <th className="py-2 text-left font-semibold">Suffix</th>
                        <th className="py-2 text-left font-semibold">Feed</th>
                        {onInspectUrl && <th className="py-2 text-right font-semibold">Action</th>}
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                      {filteredPhishingSamples.map((item) => (
                        <tr key={item.url} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                          <td className="py-2.5 pr-4 max-w-md">
                            <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                              {item.hostname}
                            </div>
                            <div
                              className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate"
                              title={item.url}
                            >
                              {item.url}
                            </div>
                          </td>
                          <td className="py-2.5 pr-4 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                            {item.targetTheme}
                          </td>
                          <td className="py-2.5 pr-4 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                            {item.suffix}
                          </td>
                          <td className="py-2.5 pr-4 text-slate-500 dark:text-slate-400 whitespace-nowrap">
                            {item.source}
                          </td>
                          {onInspectUrl && (
                            <td className="py-2.5 text-right whitespace-nowrap">
                              <button
                                type="button"
                                onClick={() => onInspectUrl(item.url)}
                                className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-semibold text-cyan-700 dark:text-cyan-300 bg-cyan-50 dark:bg-cyan-950/60 hover:bg-cyan-100 dark:hover:bg-cyan-900/60 rounded-md transition-colors cursor-pointer"
                              >
                                <span>Inspect URL</span>
                                <ArrowUpRight className="w-3 h-3" />
                              </button>
                            </td>
                          )}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* Tab 3: Malware Families & Origin Countries */}
          {activeTab === 'malware' && (
            <div className="p-5 sm:p-6 grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="space-y-3">
                <div>
                  <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                    Active Botnet &amp; Spam Malware Families
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Live C2 families reported by abuse.ch Feodo Tracker &amp; URLhaus
                  </p>
                </div>
                {data.malwareFamilies.length === 0 ? (
                  <div className="py-8 text-xs text-slate-500 dark:text-slate-400">
                    No active botnet C2 malware entries reported.
                  </div>
                ) : (
                  <div className="divide-y divide-slate-100 dark:divide-slate-800">
                    {data.malwareFamilies.map((fam) => (
                      <div key={fam.label} className="py-2.5 flex items-center justify-between gap-4 text-xs">
                        <div className="min-w-0 flex-1">
                          <div className="font-semibold text-slate-800 dark:text-slate-200 truncate">
                            {fam.label}
                          </div>
                          <div className="w-full h-1.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden mt-1.5">
                            <div
                              style={{ width: `${Math.max(4, fam.sharePercent)}%` }}
                              className="h-full bg-rose-500 rounded-full"
                            />
                          </div>
                        </div>
                        <div className="text-right font-mono tabular-nums shrink-0">
                          <span className="font-bold text-slate-900 dark:text-slate-100">
                            {fam.count}
                          </span>
                          <span className="text-slate-500 dark:text-slate-400 ml-1.5">
                            ({fam.sharePercent}%)
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-3">
                <div>
                  <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                    Botnet Hosting Countries
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Country concentration of live botnet C2 infrastructure
                  </p>
                </div>
                {data.topOriginCountries.length === 0 ? (
                  <div className="py-8 text-xs text-slate-500 dark:text-slate-400">
                    No country distribution data available.
                  </div>
                ) : (
                  <div className="divide-y divide-slate-100 dark:divide-slate-800">
                    {data.topOriginCountries.map((row) => (
                      <div key={row.country} className="py-2.5 flex items-center justify-between gap-4 text-xs">
                        <div className="min-w-0 flex-1">
                          <div className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                            {row.country}
                          </div>
                          <div className="w-full h-1.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden mt-1.5">
                            <div
                              style={{ width: `${Math.max(4, row.sharePercent)}%` }}
                              className="h-full bg-cyan-500 rounded-full"
                            />
                          </div>
                        </div>
                        <div className="text-right font-mono tabular-nums shrink-0">
                          <span className="font-bold text-slate-900 dark:text-slate-100">
                            {row.count} nodes
                          </span>
                          <span className="text-slate-500 dark:text-slate-400 ml-1.5">
                            ({row.sharePercent}%)
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
};
