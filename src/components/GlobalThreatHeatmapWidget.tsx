import React, { useCallback, useEffect, useMemo, useState } from 'react';
import * as d3 from 'd3';
import { feature } from 'topojson-client';
import type { Topology, GeometryCollection } from 'topojson-specification';
import worldAtlas from 'world-atlas/countries-110m.json';
import {
  Globe,
  RefreshCw,
  AlertCircle,
  Clock,
  Info,
  X,
  RotateCcw,
  ShieldAlert,
} from 'lucide-react';
import { GlobalCountryThreatHeat } from '../types';
import {
  fetchGlobalThreatHeatmapData,
  GlobalThreatHeatmapReport,
} from '../services/globalThreatTrendsService';

type ThreatLayer = 'all' | 'phishing' | 'netblocks' | 'c2';

interface CountryFeatureProperties {
  name?: string;
}

interface TooltipState {
  x: number;
  y: number;
  countryName: string;
  isoNumeric: string;
  data: GlobalCountryThreatHeat | null;
}

const MAP_WIDTH = 960;
const MAP_HEIGHT = 460;

const LAYER_OPTIONS: Array<{ id: ThreatLayer; label: string }> = [
  { id: 'all', label: 'All Feeds' },
  { id: 'phishing', label: 'Phishing URLs' },
  { id: 'netblocks', label: 'Spam Netblocks' },
  { id: 'c2', label: 'Botnet C2' },
];

function getLayerMetric(row: GlobalCountryThreatHeat, layer: ThreatLayer): number {
  switch (layer) {
    case 'phishing':
      return row.phishingUrls;
    case 'netblocks':
      return row.spamNetblocks;
    case 'c2':
      return row.botnetC2Nodes;
    case 'all':
    default:
      return row.totalIndicators;
  }
}

export const GlobalThreatHeatmapWidget: React.FC = () => {
  const [report, setReport] = useState<GlobalThreatHeatmapReport | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const [activeLayer, setActiveLayer] = useState<ThreatLayer>('all');
  const [selectedRegion, setSelectedRegion] = useState<string | null>(null);
  const [selectedIso, setSelectedIso] = useState<string | null>(null);
  const [hoveredIso, setHoveredIso] = useState<string | null>(null);
  const [tooltip, setTooltip] = useState<TooltipState | null>(null);

  const loadHeatmap = useCallback(async (forceRefresh = false) => {
    if (forceRefresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setError(null);

    try {
      const next = await fetchGlobalThreatHeatmapData(forceRefresh);
      setReport(next);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to retrieve global threat intelligence heatmap.'
      );
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadHeatmap(false);
  }, [loadHeatmap]);

  // Decode world-atlas TopoJSON once into SVG paths using D3 Natural Earth projection
  const { countryGeometries, graticulePath, spherePath } = useMemo(() => {
    const topology = worldAtlas as unknown as Topology<{
      countries: GeometryCollection<CountryFeatureProperties>;
    }>;

    const geoCollection = feature(topology, topology.objects.countries);
    const inhabitedFeatures = geoCollection.features.filter(
      (f) => String(f.id) !== '010'
    );

    const projection = d3
      .geoNaturalEarth1()
      .fitExtent(
        [
          [14, 14],
          [MAP_WIDTH - 14, MAP_HEIGHT - 14],
        ],
        {
          type: 'FeatureCollection',
          features: inhabitedFeatures,
        }
      );

    const pathGenerator = d3.geoPath(projection);
    const graticuleGenerator = d3.geoGraticule10();

    return {
      countryGeometries: inhabitedFeatures.map((feat) => ({
        id: String(feat.id ?? feat.properties?.name ?? ''),
        name: feat.properties?.name || 'Unknown Territory',
        d: pathGenerator(feat) || '',
      })),
      graticulePath: pathGenerator(graticuleGenerator) || '',
      spherePath: pathGenerator({ type: 'Sphere' }) || '',
    };
  }, []);

  // Filter countries by active feed layer (>0 count) and optional macro region
  const scopedCountries = useMemo(() => {
    if (!report) return [];
    return report.countries
      .filter((c) => {
        if (getLayerMetric(c, activeLayer) <= 0) return false;
        if (selectedRegion && c.region !== selectedRegion) return false;
        return true;
      })
      .sort((a, b) => getLayerMetric(b, activeLayer) - getLayerMetric(a, activeLayer));
  }, [report, activeLayer, selectedRegion]);

  const scopedTotal = useMemo(
    () => scopedCountries.reduce((sum, c) => sum + getLayerMetric(c, activeLayer), 0),
    [scopedCountries, activeLayer]
  );

  const maxLayerValue = useMemo(() => {
    if (scopedCountries.length === 0) return 1;
    return Math.max(...scopedCountries.map((c) => getLayerMetric(c, activeLayer)), 1);
  }, [scopedCountries, activeLayer]);

  const colorScale = useMemo(() => {
    const interpolator = d3.interpolateRgbBasis([
      '#fde68a', // low hotspot
      '#fb923c', // moderate
      '#f43f5e', // elevated
      '#be123c', // high
      '#881337', // critical concentration
    ]);

    return d3.scaleSequential(interpolator).domain([0, Math.max(Math.log1p(maxLayerValue), 1)]);
  }, [maxLayerValue]);

  const getHeatColor = useCallback(
    (value: number): string => {
      if (value <= 0) return '#e2e8f0';
      if (maxLayerValue <= 1) return '#f43f5e';
      return colorScale(Math.log1p(value));
    },
    [colorScale, maxLayerValue]
  );

  const legendStops = useMemo(() => {
    if (scopedCountries.length === 0) {
      return [{ label: '0', color: '#e2e8f0' }];
    }
    if (maxLayerValue === 1) {
      return [
        { label: '0', color: '#e2e8f0' },
        { label: '1', color: '#f43f5e' },
      ];
    }
    const q1 = Math.max(1, Math.round(maxLayerValue * 0.2));
    const q2 = Math.max(q1 + 1, Math.round(maxLayerValue * 0.55));
    return [
      { label: '0', color: '#e2e8f0' },
      { label: '1', color: getHeatColor(1) },
      { label: `${q1}`, color: getHeatColor(q1) },
      { label: `${q2}`, color: getHeatColor(q2) },
      { label: `${maxLayerValue}`, color: getHeatColor(maxLayerValue) },
    ];
  }, [scopedCountries.length, maxLayerValue, getHeatColor]);

  const selectedCountry = useMemo(() => {
    if (!report || !selectedIso) return null;
    return report.byIsoNumeric[selectedIso] || null;
  }, [report, selectedIso]);

  const handleSvgMouseMove = (
    e: React.MouseEvent<SVGPathElement>,
    isoNumeric: string,
    countryName: string
  ) => {
    const container = e.currentTarget.ownerSVGElement?.parentElement;
    if (!container) return;
    const rect = container.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;

    setHoveredIso(isoNumeric);
    setTooltip({
      x,
      y,
      countryName,
      isoNumeric,
      data: report?.byIsoNumeric[isoNumeric] || null,
    });
  };

  const handleSvgMouseLeave = () => {
    setHoveredIso(null);
    setTooltip(null);
  };

  return (
    <section
      aria-label="Global Threat Heatmap"
      className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Header Bar */}
      <div className="p-5 sm:px-6 border-b border-slate-200 dark:border-slate-800 flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <Globe className="w-4 h-4 text-rose-500 shrink-0" />
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              Global Threat Heatmap
            </h2>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 mt-1">
            <span>World map highlighting regions with high spam, phishing &amp; C2 activity</span>
            {report && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">
                  {scopedTotal.toLocaleString()} indicators across {scopedCountries.length}{' '}
                  {scopedCountries.length === 1 ? 'country' : 'countries'}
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

        {/* Feed Layer Segmented Control + Refresh */}
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <div
            role="tablist"
            aria-label="Global threat map layer"
            className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg overflow-x-auto max-w-full"
          >
            {LAYER_OPTIONS.map((layer) => (
              <button
                key={layer.id}
                type="button"
                role="tab"
                aria-selected={activeLayer === layer.id}
                onClick={() => setActiveLayer(layer.id)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  activeLayer === layer.id
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {layer.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => void loadHeatmap(true)}
            disabled={loading || refreshing}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-500 ${refreshing ? 'animate-spin' : ''}`} />
            <span>{refreshing ? 'Refreshing...' : 'Refresh Map'}</span>
          </button>
        </div>
      </div>

      {/* Loading Skeleton */}
      {loading && !report && (
        <div className="p-6 space-y-5">
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
            {[0, 1, 2, 3, 4].map((idx) => (
              <div key={idx} className="space-y-2 py-2">
                <div className="h-3 w-24 bg-slate-200 dark:bg-slate-800 rounded animate-pulse" />
                <div className="h-6 w-14 bg-slate-200 dark:bg-slate-800 rounded animate-pulse" />
              </div>
            ))}
          </div>
          <div className="h-72 w-full bg-slate-100 dark:bg-slate-800/60 rounded-lg animate-pulse" />
        </div>
      )}

      {/* Error State */}
      {error && (
        <div className="p-5 sm:p-6 border-b border-slate-200 dark:border-slate-800 bg-rose-50/70 dark:bg-rose-950/30 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-2.5 text-xs text-rose-800 dark:text-rose-200">
            <AlertCircle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold">Global Threat Heatmap Feed Unavailable</div>
              <div className="text-rose-700 dark:text-rose-300 mt-0.5">{error}</div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void loadHeatmap(true)}
            className="px-3 py-1.5 text-xs font-semibold bg-rose-600 hover:bg-rose-700 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer self-start sm:self-auto"
          >
            Retry
          </button>
        </div>
      )}

      {/* Populated Heatmap Content */}
      {report && (
        <>
          {/* 5-Region RIR Activity Strip (Click to Filter World Region) */}
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 divide-y lg:divide-y-0 lg:divide-x divide-slate-100 dark:divide-slate-800 border-b border-slate-200 dark:border-slate-800">
            {report.regions.map((reg) => {
              const isSelected = selectedRegion === reg.region;
              const regCount =
                activeLayer === 'phishing'
                  ? reg.phishingUrls
                  : activeLayer === 'netblocks'
                  ? reg.spamNetblocks
                  : activeLayer === 'c2'
                  ? reg.botnetC2Nodes
                  : reg.totalIndicators;

              return (
                <button
                  key={reg.region}
                  type="button"
                  aria-pressed={isSelected}
                  onClick={() =>
                    setSelectedRegion((prev) => (prev === reg.region ? null : reg.region))
                  }
                  className={`text-left p-4 transition-colors cursor-pointer ${
                    isSelected
                      ? 'bg-rose-50/80 dark:bg-rose-950/40'
                      : 'hover:bg-slate-50/70 dark:hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    <span className="truncate">{reg.region}</span>
                    <span className="font-mono text-[10px] text-slate-400 dark:text-slate-500 shrink-0">
                      {reg.rirRegistry}
                    </span>
                  </div>
                  <div className="flex items-baseline gap-2 mt-1">
                    <span className="text-xl font-extrabold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      {regCount.toLocaleString()}
                    </span>
                    <span className="text-xs font-mono tabular-nums text-rose-600 dark:text-rose-400">
                      {reg.sharePercent}%
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                    {reg.topCountries.length > 0 ? reg.topCountries.join(', ') : 'Nominal activity'}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Main World Map + Country Hotspots Split */}
          <div className="p-5 sm:p-6 grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
            {/* Left: D3 Choropleth World Map */}
            <div className="xl:col-span-8 space-y-3">
              {/* Active Filters Strip */}
              {(selectedRegion || selectedIso) && (
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-slate-500 dark:text-slate-400">Active scope:</span>
                  {selectedRegion && (
                    <button
                      type="button"
                      onClick={() => setSelectedRegion(null)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-rose-700 dark:text-rose-300 bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 rounded-md cursor-pointer"
                    >
                      <span>{selectedRegion}</span>
                      <X className="w-3 h-3" />
                    </button>
                  )}
                  {selectedCountry && (
                    <button
                      type="button"
                      onClick={() => setSelectedIso(null)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-cyan-700 dark:text-cyan-300 bg-cyan-50 dark:bg-cyan-950/60 border border-cyan-200 dark:border-cyan-800 rounded-md cursor-pointer"
                    >
                      <span>{selectedCountry.countryName}</span>
                      <X className="w-3 h-3" />
                    </button>
                  )}
                </div>
              )}

              <div className="relative w-full rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950 overflow-hidden">
                <svg
                  viewBox={`0 0 ${MAP_WIDTH} ${MAP_HEIGHT}`}
                  className="w-full h-auto block select-none"
                  role="img"
                  aria-label="Global Threat Heatmap world map highlighting geographic regions with high spam and phishing activity"
                >
                  {/* Ocean Sphere */}
                  <path
                    d={spherePath}
                    className="fill-slate-50 stroke-slate-200 dark:fill-slate-950 dark:stroke-slate-800"
                    strokeWidth={0.8}
                  />

                  {/* Latitude/Longitude Graticule */}
                  <path
                    d={graticulePath}
                    fill="none"
                    className="stroke-slate-200 dark:stroke-slate-800/70"
                    strokeWidth={0.45}
                    strokeDasharray="2 2"
                  />

                  {/* Country Polygons */}
                  <g>
                    {countryGeometries.map((country) => {
                      const geoData = report.byIsoNumeric[country.id];
                      const layerVal = geoData ? getLayerMetric(geoData, activeLayer) : 0;
                      const inRegion =
                        !selectedRegion || (geoData ? geoData.region === selectedRegion : false);
                      const isActiveHotspot = layerVal > 0 && inRegion;
                      const isHovered = hoveredIso === country.id;
                      const isSelected = selectedIso === country.id;
                      const dimmedByCountrySelection = Boolean(
                        selectedIso && !isSelected && isActiveHotspot
                      );

                      return (
                        <path
                          key={country.id}
                          d={country.d}
                          style={
                            isActiveHotspot
                              ? { fill: getHeatColor(layerVal) }
                              : undefined
                          }
                          fillOpacity={dimmedByCountrySelection ? 0.35 : 1}
                          className={
                            isActiveHotspot
                              ? `cursor-pointer transition-opacity duration-150 ${
                                  isSelected
                                    ? 'stroke-slate-950 dark:stroke-white'
                                    : isHovered
                                    ? 'stroke-slate-900 dark:stroke-slate-200'
                                    : 'stroke-white/80 dark:stroke-slate-900'
                                }`
                              : `${
                                  isHovered
                                    ? 'fill-slate-300/80 dark:fill-slate-700/80 stroke-slate-400 dark:stroke-slate-600'
                                    : 'fill-slate-200/75 dark:fill-slate-800/85 stroke-slate-300/80 dark:stroke-slate-700/70'
                                } transition-colors duration-150`
                          }
                          strokeWidth={isSelected ? 1.8 : isHovered ? 1.1 : 0.55}
                          onMouseMove={(e) => handleSvgMouseMove(e, country.id, country.name)}
                          onMouseLeave={handleSvgMouseLeave}
                          onClick={() => {
                            if (!isActiveHotspot) return;
                            setSelectedIso(isSelected ? null : country.id);
                          }}
                        />
                      );
                    })}
                  </g>
                </svg>

                {/* Hover Tooltip */}
                {tooltip && (
                  <div
                    style={{
                      left: Math.min(Math.max(tooltip.x + 14, 12), 460),
                      top: Math.max(tooltip.y - 16, 12),
                    }}
                    className="pointer-events-none absolute z-20 bg-slate-900 text-white p-3.5 rounded-xl shadow-xl text-xs border border-slate-700 min-w-[225px] max-w-[285px] space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-3 border-b border-slate-800 pb-1.5">
                      <span className="font-bold text-slate-100 truncate">
                        {tooltip.data?.countryName || tooltip.countryName}
                      </span>
                      {tooltip.data && (
                        <span className="font-mono text-[10px] text-slate-400 shrink-0">
                          {tooltip.data.isoAlpha2}
                        </span>
                      )}
                    </div>

                    {tooltip.data ? (
                      <>
                        <div className="flex items-center justify-between text-rose-300">
                          <span>Total Feed Indicators:</span>
                          <span className="font-mono font-bold tabular-nums">
                            {tooltip.data.totalIndicators.toLocaleString()} ({tooltip.data.sharePercent}%)
                          </span>
                        </div>
                        <div className="flex items-center justify-between text-slate-300">
                          <span>Phishing URLs:</span>
                          <span className="font-mono tabular-nums font-semibold">
                            {tooltip.data.phishingUrls.toLocaleString()}
                          </span>
                        </div>
                        <div className="flex items-center justify-between text-amber-300">
                          <span>Spamhaus Netblocks:</span>
                          <span className="font-mono tabular-nums font-semibold">
                            {tooltip.data.spamNetblocks.toLocaleString()}
                          </span>
                        </div>
                        <div className="flex items-center justify-between text-cyan-300">
                          <span>Botnet C2 Nodes:</span>
                          <span className="font-mono tabular-nums font-semibold">
                            {tooltip.data.botnetC2Nodes.toLocaleString()}
                          </span>
                        </div>
                        {tooltip.data.topThemes.length > 0 && (
                          <div className="pt-1 border-t border-slate-800 text-[11px] text-slate-400 truncate">
                            Themes: {tooltip.data.topThemes.join(', ')}
                          </div>
                        )}
                        <div className="text-[10px] text-slate-500">
                          {tooltip.data.region} · Click to inspect country
                        </div>
                      </>
                    ) : (
                      <div className="text-slate-400 text-[11px]">
                        No global spam or threat indicators attributed to this territory in current feeds.
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Heat Scale Legend */}
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                <div className="flex items-center gap-2">
                  <span className="font-medium text-slate-600 dark:text-slate-300">
                    Threat Density:
                  </span>
                  <div className="flex items-center gap-1.5">
                    {legendStops.map((stop, idx) => (
                      <div key={`${stop.label}-${idx}`} className="flex items-center gap-1">
                        <span
                          style={{ backgroundColor: stop.color }}
                          className="w-3.5 h-2.5 rounded-xs border border-slate-300 dark:border-slate-700 inline-block"
                        />
                        <span className="font-mono tabular-nums text-[11px]">
                          {stop.label}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                <span className="text-[11px] text-slate-400 dark:text-slate-500">
                  Log-scaled heat across live global threat feeds
                </span>
              </div>
            </div>

            {/* Right: Top High-Activity Countries & Country Inspector */}
            <div className="xl:col-span-4 space-y-4">
              <div className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 pb-2.5">
                <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  High-Activity Countries
                </h3>
                {(selectedIso || selectedRegion) && (
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedIso(null);
                      setSelectedRegion(null);
                    }}
                    className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                  >
                    <RotateCcw className="w-3 h-3" />
                    <span>Reset filters</span>
                  </button>
                )}
              </div>

              {scopedCountries.length === 0 ? (
                <div className="py-10 px-4 text-center border border-dashed border-slate-200 dark:border-slate-800 rounded-lg space-y-2">
                  <ShieldAlert className="w-6 h-6 text-slate-400 mx-auto" />
                  <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                    No Indicators Match Selected Layer
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Switch back to All Feeds or clear the region filter to inspect global spam hotspots.
                  </p>
                </div>
              ) : (
                <div className="divide-y divide-slate-100 dark:divide-slate-800 max-h-[340px] overflow-y-auto pr-1">
                  {scopedCountries.slice(0, 15).map((country, idx) => {
                    const val = getLayerMetric(country, activeLayer);
                    const pct =
                      scopedTotal > 0 ? Math.round((val / scopedTotal) * 1000) / 10 : 0;
                    const barWidth = Math.max(
                      8,
                      Math.round((Math.log1p(val) / Math.max(Math.log1p(maxLayerValue), 1)) * 100)
                    );
                    const isSelected = selectedIso === country.isoNumeric;

                    return (
                      <button
                        key={country.isoNumeric}
                        type="button"
                        onClick={() =>
                          setSelectedIso(isSelected ? null : country.isoNumeric)
                        }
                        className={`w-full text-left py-2.5 px-2 rounded-lg transition-colors cursor-pointer ${
                          isSelected
                            ? 'bg-rose-50/80 dark:bg-rose-950/50 ring-1 ring-rose-200 dark:ring-rose-800'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <div className="flex items-center gap-2 min-w-0">
                            <span className="font-mono tabular-nums text-[11px] text-slate-400 w-4 shrink-0">
                              {idx + 1}.
                            </span>
                            <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                              {country.countryName}
                            </span>
                            <span className="font-mono text-[10px] text-slate-400 shrink-0">
                              {country.isoAlpha2}
                            </span>
                          </div>
                          <div className="font-mono tabular-nums text-xs font-bold text-rose-700 dark:text-rose-400 shrink-0">
                            {val.toLocaleString()}{' '}
                            <span className="text-slate-400 font-normal">({pct}%)</span>
                          </div>
                        </div>

                        <div className="mt-1.5 flex items-center justify-between gap-3">
                          <div className="flex-1 h-1.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
                            <div
                              style={{
                                width: `${barWidth}%`,
                                backgroundColor: getHeatColor(val),
                              }}
                              className="h-full rounded-full transition-all duration-200"
                            />
                          </div>
                          <span className="font-mono tabular-nums text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
                            {country.region}
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}

              {/* Selected Country Inspector */}
              {selectedCountry && (
                <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-900 dark:text-slate-100">
                      {selectedCountry.countryName} ({selectedCountry.isoAlpha2})
                    </span>
                    <span className="font-mono tabular-nums text-rose-600 dark:text-rose-400 font-semibold">
                      {selectedCountry.totalIndicators.toLocaleString()} total
                    </span>
                  </div>
                  <div className="grid grid-cols-3 gap-2 py-1 text-center border-y border-slate-100 dark:border-slate-800 font-mono tabular-nums">
                    <div>
                      <div className="text-[10px] text-slate-500 dark:text-slate-400">Phishing</div>
                      <div className="font-bold text-slate-900 dark:text-slate-100">
                        {selectedCountry.phishingUrls}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] text-slate-500 dark:text-slate-400">Netblocks</div>
                      <div className="font-bold text-slate-900 dark:text-slate-100">
                        {selectedCountry.spamNetblocks}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] text-slate-500 dark:text-slate-400">Botnet C2</div>
                      <div className="font-bold text-slate-900 dark:text-slate-100">
                        {selectedCountry.botnetC2Nodes}
                      </div>
                    </div>
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    Attribution: {selectedCountry.attributionNote || selectedCountry.region}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Provenance Footer */}
          <div className="px-5 sm:px-6 py-3 border-t border-slate-100 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 flex items-start gap-2 text-[11px] text-slate-500 dark:text-slate-400">
            <Info className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400 shrink-0 mt-0.5" />
            <span>
              Geographic density combines live abuse.ch Feodo Tracker C2 country codes, OpenPhish/URLhaus ccTLD &amp; regional campaign indicators, and Spamhaus DROP CIDR netblocks mapped via IANA IPv4 Regional Internet Registry (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC) allocations.
            </span>
          </div>
        </>
      )}
    </section>
  );
};
