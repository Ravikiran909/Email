import { GlobalDailyCategoryPoint, GlobalThreatFeedStatus } from '../types';
import { fetchGlobalThreatTrends } from './threatIntelClient';

export interface GlobalSpamTrends7dReport {
  fetchedAt: string;
  cached: boolean;
  trendSourceMode: 'live_multi_day' | 'live_snapshot_with_baseline';
  activeFeedNames: string[];
  feeds: GlobalThreatFeedStatus[];
  series: GlobalDailyCategoryPoint[];
  categoryTotals: {
    phishing: number;
    credentialSso: number;
    financialScam: number;
    malwareSpam: number;
    grandTotal: number;
  };
}

/**
 * Fetches real-time global threat intelligence via our backend API framework
 * (OpenPhish, Spamhaus DROP, Feodo Tracker, and optional URLhaus) and returns
 * a normalized 7-day active spam category trend report for Dashboard charts.
 */
export async function fetchGlobalSpamCategoryTrends7d(
  forceRefresh: boolean = false
): Promise<GlobalSpamTrends7dReport> {
  const intel = await fetchGlobalThreatTrends(forceRefresh);

  const series: GlobalDailyCategoryPoint[] =
    Array.isArray(intel.sevenDayTrends) && intel.sevenDayTrends.length > 0
      ? intel.sevenDayTrends
      : [];

  const categoryTotals = series.reduce(
    (acc, day) => ({
      phishing: acc.phishing + day.phishing,
      credentialSso: acc.credentialSso + day.credentialSso,
      financialScam: acc.financialScam + day.financialScam,
      malwareSpam: acc.malwareSpam + day.malwareSpam,
      grandTotal: acc.grandTotal + day.total,
    }),
    { phishing: 0, credentialSso: 0, financialScam: 0, malwareSpam: 0, grandTotal: 0 }
  );

  const activeFeedNames = intel.feeds
    .filter((f) => f.status === 'live')
    .map((f) => f.name);

  return {
    fetchedAt: intel.fetchedAt,
    cached: intel.cached,
    trendSourceMode: intel.trendSourceMode || 'live_snapshot_with_baseline',
    activeFeedNames,
    feeds: intel.feeds,
    series,
    categoryTotals,
  };
}
