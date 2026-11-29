import React, { useMemo, useState } from 'react';
import * as d3 from 'd3';
import { feature } from 'topojson-client';
import type { Topology, GeometryCollection } from 'topojson-specification';
import worldAtlas from 'world-atlas/countries-110m.json';
import { Globe, X, RotateCcw, ShieldAlert } from 'lucide-react';
import { PredictionResult } from '../types';
import {
  aggregateSpamByCountry,
  CountrySpamSummary,
} from '../services/geoOriginService';

interface SpamOriginHeatmapProps {
  records: PredictionResult[];
  selectedCountryIso: string | null;
  onSelectCountryIso: (isoNumeric: string | null) => void;
  onSelectPrediction: (prediction: PredictionResult) => void;
}

interface CountryFeatureProperties {
  name?: string;
}

interface TooltipState {
  x: number;
  y: number;
  countryName: string;
  isoNumeric: string;
  summary: CountrySpamSummary | null;
}

type HeatMetricMode = 'volume' | 'risk';

const MAP_WIDTH = 960;
const MAP_HEIGHT = 460;

export const SpamOriginHeatmap: React.FC<SpamOriginHeatmapProps> = ({
  records,
  selectedCountryIso,
  onSelectCountryIso,
  onSelectPrediction,
}) => {
  const [metricMode, setMetricMode] = useState<HeatMetricMode>('volume');
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [tooltip, setTooltip] = useState<TooltipState | null>(null);

  const { byIsoNumeric, rankedCountries, totalAttributedSpam, uniqueCountriesCount } =
    useMemo(() => aggregateSpamByCountry(records), [records]);

  // Decode bundled TopoJSON once and generate D3 projection + country paths
  const { countryGeometries, graticulePath, spherePath } = useMemo(() => {
    const topology = worldAtlas as unknown as Topology<{
      countries: GeometryCollection<CountryFeatureProperties>;
    }>;

    const geoCollection = feature(topology, topology.objects.countries);
    // Exclude Antarctica (ISO 010) for balanced world-continent visual proportion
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

  const maxMetricValue = useMemo(() => {
    if (rankedCountries.length === 0) return 1;
    if (metricMode === 'risk') {
      return 100;
    }
    return Math.max(...rankedCountries.map((c) => c.spamCount), 1);
  }, [rankedCountries, metricMode]);

  // D3 sequential color scale for heat intensity
  const colorScale = useMemo(() => {
    const interpolator = d3.interpolateRgbBasis([
      '#fde68a', // amber-200 (low)
      '#fb923c', // orange-400 (moderate)
      '#f43f5e', // rose-500 (elevated)
      '#be123c', // rose-700 (high)
      '#881337', // rose-900 (critical)
    ]);

    return d3.scaleSequential(interpolator).domain([1, Math.max(maxMetricValue, 2)]);
  }, [maxMetricValue]);

  const getCountryFill = (isoNumeric: string, isHovered: boolean): string => {
    const summary = byIsoNumeric[isoNumeric];
    if (!summary) {
      return isHovered ? '#e2e8f0' : '#f1f5f9';
    }
    const rawVal = metricMode === 'volume' ? summary.spamCount : summary.avgSpamScore;
    if (metricMode === 'volume' && maxMetricValue === 1) {
      return '#f43f5e';
    }
    const scaled = colorScale(Math.max(1, rawVal));
    return scaled;
  };

  const selectedSummary = selectedCountryIso ? byIsoNumeric[selectedCountryIso] || null : null;

  const legendStops = useMemo(() => {
    if (metricMode === 'risk') {
      return [
        { label: '0%', color: '#f1f5f9' },
        { label: '25%', color: colorScale(25) },
        { label: '50%', color: colorScale(50) },
        { label: '75%', color: colorScale(75) },
        { label: '100%', color: colorScale(100) },
      ];
    }

    const max = Math.max(maxMetricValue, 1);
    if (max === 1) {
      return [
        { label: '0', color: '#f1f5f9' },
        { label: '1 spam', color: '#f43f5e' },
      ];
    }
    const mid = Math.round(max / 2);
    const stops = [
      { label: '0', color: '#f1f5f9' },
      { label: '1', color: colorScale(1) },
    ];
    if (mid > 1 && mid < max) {
      stops.push({ label: `${mid}`, color: colorScale(mid) });
    }
    stops.push({ label: `${max}`, color: colorScale(max) });
    return stops;
  }, [metricMode, maxMetricValue, colorScale]);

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

    setHoveredId(isoNumeric);
    setTooltip({
      x,
      y,
      countryName,
      isoNumeric,
      summary: byIsoNumeric[isoNumeric] || null,
    });
  };

  const handleSvgMouseLeave = () => {
    setHoveredId(null);
    setTooltip(null);
  };

  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 border-b border-slate-100 dark:border-slate-800 pb-4">
        <div>
          <div className="flex items-center gap-2">
            <Globe className="w-4 h-4 text-rose-500" />
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              Spam Origin Geographic Heatmap
            </h2>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            D3 choropleth mapping inferred sender origin countries across{' '}
            <span className="font-mono tabular-nums font-semibold text-slate-700 dark:text-slate-300">
              {totalAttributedSpam}
            </span>{' '}
            detected spam messages in{' '}
            <span className="font-mono tabular-nums font-semibold text-slate-700 dark:text-slate-300">
              {uniqueCountriesCount}
            </span>{' '}
            {uniqueCountriesCount === 1 ? 'country' : 'countries'}.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {selectedCountryIso && (
            <button
              type="button"
              onClick={() => onSelectCountryIso(null)}
              className="flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-rose-700 dark:text-rose-300 bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
              <span>{selectedSummary?.countryName || 'Country Filter'}</span>
            </button>
          )}

          <div className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg">
            <button
              type="button"
              onClick={() => setMetricMode('volume')}
              className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                metricMode === 'volume'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Spam Volume
            </button>
            <button
              type="button"
              onClick={() => setMetricMode('risk')}
              className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                metricMode === 'risk'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Avg Risk Severity
            </button>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-8 space-y-3">
          <div className="relative w-full rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950 overflow-hidden">
            <svg
              viewBox={`0 0 ${MAP_WIDTH} ${MAP_HEIGHT}`}
              className="w-full h-auto block select-none"
              role="img"
              aria-label="World geographic heatmap showing spam email origin countries"
            >
              {/* Ocean sphere backdrop */}
              <path d={spherePath} fill="#f8fafc" stroke="#e2e8f0" strokeWidth={0.8} />

              {/* Latitude/Longitude graticule */}
              <path
                d={graticulePath}
                fill="none"
                stroke="#e2e8f0"
                strokeWidth={0.45}
                strokeDasharray="2 2"
              />

              {/* Country polygons */}
              <g>
                {countryGeometries.map((country) => {
                  const summary = byIsoNumeric[country.id];
                  const isHovered = hoveredId === country.id;
                  const isSelected = selectedCountryIso === country.id;
                  const hasSpam = Boolean(summary);
                  const dimmedBySelection = Boolean(
                    selectedCountryIso && !isSelected && hasSpam
                  );

                  return (
                    <path
                      key={country.id}
                      d={country.d}
                      fill={getCountryFill(country.id, isHovered)}
                      fillOpacity={dimmedBySelection ? 0.35 : 1}
                      stroke={
                        isSelected
                          ? '#0f172a'
                          : isHovered
                          ? '#334155'
                          : hasSpam
                          ? '#ffffff'
                          : '#cbd5e1'
                      }
                      strokeWidth={isSelected ? 1.8 : isHovered ? 1.2 : 0.6}
                      className={hasSpam ? 'cursor-pointer transition-opacity duration-150' : 'transition-colors duration-150'}
                      onMouseMove={(e) => handleSvgMouseMove(e, country.id, country.name)}
                      onMouseLeave={handleSvgMouseLeave}
                      onClick={() => {
                        if (!hasSpam) return;
                        onSelectCountryIso(isSelected ? null : country.id);
                      }}
                    />
                  );
                })}
              </g>
            </svg>

            {/* Floating D3 Hover Tooltip */}
            {tooltip && (
              <div
                style={{
                  left: Math.min(Math.max(tooltip.x + 14, 12), 460),
                  top: Math.max(tooltip.y - 16, 12),
                }}
                className="pointer-events-none absolute z-20 bg-slate-900 text-white p-3.5 rounded-xl shadow-xl text-xs border border-slate-800 min-w-[210px] max-w-[270px] space-y-1.5"
              >
                <div className="flex items-center justify-between gap-3 border-b border-slate-800 pb-1.5">
                  <span className="font-bold text-slate-100 truncate">
                    {tooltip.summary?.countryName || tooltip.countryName}
                  </span>
                  {tooltip.summary && (
                    <span className="font-mono text-[10px] text-slate-400 shrink-0">
                      {tooltip.summary.isoAlpha2}
                    </span>
                  )}
                </div>

                {tooltip.summary ? (
                  <>
                    <div className="flex items-center justify-between text-rose-300">
                      <span>Detected Spam:</span>
                      <span className="font-mono font-bold tabular-nums">
                        {tooltip.summary.spamCount} ({tooltip.summary.sharePercent}%)
                      </span>
                    </div>
                    <div className="flex items-center justify-between text-amber-300">
                      <span>Avg Spam Risk:</span>
                      <span className="font-mono font-bold tabular-nums">
                        {tooltip.summary.avgSpamScore}%
                      </span>
                    </div>
                    <div className="flex items-center justify-between text-slate-300">
                      <span>Primary Threat:</span>
                      <span className="font-medium text-slate-100 truncate max-w-[130px]">
                        {tooltip.summary.topCategory}
                      </span>
                    </div>
                    <div className="pt-1 border-t border-slate-800 text-[11px] text-slate-400">
                      <div className="truncate">
                        Sender: {tooltip.summary.senders[0] || 'Unknown'}
                      </div>
                      <div className="text-slate-500 mt-0.5">
                        Via {tooltip.summary.methods.join(', ')} · Click to filter
                      </div>
                    </div>
                  </>
                ) : (
                  <div className="text-slate-400 text-[11px]">
                    No spam messages attributed to this country in the active timeframe.
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Heat Scale Legend & Attribution Note */}
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs text-slate-500">
            <div className="flex items-center gap-2">
              <span className="font-medium text-slate-600">
                {metricMode === 'volume' ? 'Spam Count:' : 'Avg Risk:'}
              </span>
              <div className="flex items-center gap-1.5">
                {legendStops.map((stop, idx) => (
                  <div key={`${stop.label}-${idx}`} className="flex items-center gap-1">
                    <span
                      style={{ backgroundColor: stop.color }}
                      className="w-3.5 h-2.5 rounded-xs border border-slate-300 inline-block"
                    />
                    <span className="font-mono tabular-nums text-[11px] text-slate-600">
                      {stop.label}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <span className="text-[11px] text-slate-400">
              Inferred from sender ccTLD, header geo clues, IP prefix &amp; domain ASN profile
            </span>
          </div>
        </div>

        {/* Right: Origin Countries Breakdown & Selected Country Inspector */}
        <div className="xl:col-span-4 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 pb-2.5">
            <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
              Top Origin Countries
            </h3>
            {selectedCountryIso && (
              <button
                type="button"
                onClick={() => onSelectCountryIso(null)}
                className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
              >
                <RotateCcw className="w-3 h-3" />
                <span>Show all</span>
              </button>
            )}
          </div>

          {rankedCountries.length === 0 ? (
            <div className="py-10 px-4 text-center border border-dashed border-slate-200 dark:border-slate-800 rounded-lg space-y-2">
              <ShieldAlert className="w-6 h-6 text-slate-400 mx-auto" />
              <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                No Spam Origins Detected
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Analyze spam messages or widen the dashboard timeframe to map sender origin countries.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-slate-100 dark:divide-slate-800 max-h-[340px] overflow-y-auto pr-1">
              {rankedCountries.map((country, idx) => {
                const isSelected = selectedCountryIso === country.isoNumeric;
                const barWidth = Math.max(
                  8,
                  Math.round(
                    ((metricMode === 'volume' ? country.spamCount : country.avgSpamScore) /
                      Math.max(maxMetricValue, 1)) *
                      100
                  )
                );

                return (
                  <button
                    key={country.isoNumeric}
                    type="button"
                    onClick={() =>
                      onSelectCountryIso(isSelected ? null : country.isoNumeric)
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
                        {country.spamCount}{' '}
                        <span className="text-slate-400 font-normal">
                          ({country.sharePercent}%)
                        </span>
                      </div>
                    </div>

                    <div className="mt-1.5 flex items-center justify-between gap-3">
                      <div className="flex-1 h-1.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
                        <div
                          style={{
                            width: `${barWidth}%`,
                            backgroundColor: getCountryFill(country.isoNumeric, false),
                          }}
                          className="h-full rounded-full transition-all duration-200"
                        />
                      </div>
                      <span className="font-mono tabular-nums text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
                        {country.avgSpamScore}% avg
                      </span>
                    </div>

                    <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 truncate">
                      {country.topCategory} · {country.methods[0]}
                    </div>
                  </button>
                );
              })}
            </div>
          )}

          {selectedSummary && (
            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  {selectedSummary.countryName} Flagged Messages
                </span>
                <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  {selectedSummary.records.length}
                </span>
              </div>
              <div className="divide-y divide-slate-100 dark:divide-slate-800 max-h-36 overflow-y-auto">
                {selectedSummary.records.map((rec) => (
                  <button
                    key={rec.id}
                    type="button"
                    onClick={() => onSelectPrediction(rec)}
                    className="w-full text-left py-1.5 hover:bg-slate-50 dark:hover:bg-slate-800/50 rounded px-1 transition-colors cursor-pointer"
                  >
                    <div className="text-xs font-medium text-slate-800 dark:text-slate-200 truncate">
                      {rec.inputSnapshot.subject}
                    </div>
                    <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400 gap-2">
                      <span className="truncate">{rec.inputSnapshot.sender}</span>
                      <span className="font-mono tabular-nums text-rose-600 dark:text-rose-400 font-semibold shrink-0">
                        {rec.spamScore}%
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
