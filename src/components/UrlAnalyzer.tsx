import React, { useState, useEffect, useCallback } from 'react';
import {
  Link2,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Play,
  RotateCcw,
  Clipboard,
  Check,
  SlidersHorizontal,
  BookmarkPlus,
  Globe,
  ExternalLink,
  HelpCircle,
  Radar,
  Download,
  Bot,
  Flag,
  RefreshCw,
} from 'lucide-react';
import { PredictionResult, ThreatIntelCheckResponse } from '../types';
import {
  analyzeUrl,
  SAMPLE_URLS,
  SampleUrlPreset,
  UrlAnalysisResult,
  urlAnalysisToPredictionResult,
} from '../services/urlAnalysisService';
import { checkUrlThreatIntel } from '../services/threatIntelClient';
import { generateUrlAnalysisPdfReport } from '../services/pdfReportService';

interface UrlAnalyzerProps {
  initialUrl?: string | null;
  threshold: number;
  onThresholdChange: (threshold: number) => void;
  onSaveToHistory: (prediction: PredictionResult) => Promise<void>;
  onAskAiAboutUrl?: (urlResult: UrlAnalysisResult) => void;
  onReportUrl?: (urlResult: UrlAnalysisResult) => void;
  onDownloadSuccess?: (info: {
    format: 'CSV' | 'JSON' | 'PDF';
    filename: string;
    recordCount: number;
  }) => void;
}

export const UrlAnalyzer: React.FC<UrlAnalyzerProps> = ({
  initialUrl,
  threshold,
  onThresholdChange,
  onSaveToHistory,
  onAskAiAboutUrl,
  onReportUrl,
  onDownloadSuccess,
}) => {
  const [urlInput, setUrlInput] = useState(initialUrl || '');
  const [result, setResult] = useState<UrlAnalysisResult | null>(() =>
    initialUrl ? analyzeUrl(initialUrl, threshold) : null
  );
  const [activePresetId, setActivePresetId] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [isSaving, setIsSaving] = useState(false);
  const [savedId, setSavedId] = useState<string | null>(null);

  const [intelLoading, setIntelLoading] = useState(false);
  const [intelError, setIntelError] = useState<string | null>(null);
  const [intelData, setIntelData] = useState<ThreatIntelCheckResponse | null>(null);

  const runThreatIntelLookup = useCallback(async (targetUrl: string) => {
    setIntelLoading(true);
    setIntelError(null);
    try {
      const resp = await checkUrlThreatIntel(targetUrl);
      setIntelData(resp);
    } catch (err) {
      setIntelData(null);
      setIntelError(
        err instanceof Error ? err.message : 'External threat intelligence lookup unavailable.'
      );
    } finally {
      setIntelLoading(false);
    }
  }, []);

  useEffect(() => {
    if (initialUrl && initialUrl.trim()) {
      const analysis = analyzeUrl(initialUrl, threshold);
      setUrlInput(initialUrl);
      setResult(analysis);
      setActivePresetId(null);
      setSavedId(null);
      setIntelData(null);
      setIntelError(null);
      if (analysis.components.protocol === 'http:' || analysis.components.protocol === 'https:') {
        void runThreatIntelLookup(analysis.components.normalizedUrl);
      }
    }
  }, [initialUrl, threshold, runThreatIntelLookup]);

  const handleAnalyze = (e?: React.FormEvent, overrideUrl?: string) => {
    if (e) e.preventDefault();
    const target = (overrideUrl ?? urlInput).trim();
    if (!target) return;
    const analysis = analyzeUrl(target, threshold);
    setResult(analysis);
    setSavedId(null);
    setIntelData(null);
    setIntelError(null);
    if (analysis.components.protocol === 'http:' || analysis.components.protocol === 'https:') {
      void runThreatIntelLookup(analysis.components.normalizedUrl);
    }
  };

  const handleSelectPreset = (preset: SampleUrlPreset) => {
    setActivePresetId(preset.id);
    setUrlInput(preset.url);
    const analysis = analyzeUrl(preset.url, threshold);
    setResult(analysis);
    setSavedId(null);
    setIntelData(null);
    setIntelError(null);
  };

  const handlePaste = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setUrlInput(text.trim());
        setActivePresetId(null);
      }
    } catch {
      // Clipboard read may be blocked by browser permissions
    }
  };

  const handleClear = () => {
    setUrlInput('');
    setResult(null);
    setActivePresetId(null);
    setSavedId(null);
    setIntelData(null);
    setIntelError(null);
  };

  const handleCopyReport = async () => {
    if (!result) return;
    const report = `[URL Threat Analysis]
Verdict: ${result.verdict} (${result.prediction})
Category: ${result.category}
Risk Score: ${result.riskScore}% (Threshold: ${Math.round(result.thresholdApplied * 100)}%)
Confidence: ${result.confidence}%
URL: ${result.components.normalizedUrl}
Host: ${result.components.hostname}
Why Suspicious: ${result.explainableAi.whySuspicious.join(' ')}
Detected Signals: ${result.detectedSignals.join('; ') || 'None'}`;
    try {
      await navigator.clipboard.writeText(report);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard write may be blocked
    }
  };

  const handleExportPdf = () => {
    if (!result) return;
    const { filename, recordCount } = generateUrlAnalysisPdfReport(result);
    onDownloadSuccess?.({ format: 'PDF', filename, recordCount });
  };

  const handleSave = async () => {
    if (!result || isSaving || savedId === result.id) return;
    setIsSaving(true);
    try {
      const record = urlAnalysisToPredictionResult(result);
      await onSaveToHistory(record);
      setSavedId(result.id);
    } finally {
      setIsSaving(false);
    }
  };

  const thresholdPercent = Math.round(threshold * 100);
  const effectiveIsThreat = result
    ? result.components.hasDangerousScheme || result.riskScore >= thresholdPercent
    : false;
  const intelMaliciousHit = Boolean(intelData?.threatMatched);
  const effectiveVerdict: 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS' = result
    ? intelMaliciousHit || result.riskScore >= 60 || result.components.hasDangerousScheme
      ? 'MALICIOUS'
      : effectiveIsThreat
      ? 'SUSPICIOUS'
      : 'SAFE'
    : 'SAFE';

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Left Column: URL Input, Anatomy, & Threat Intelligence */}
        <div className="lg:col-span-7 space-y-6">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
            <div className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 pb-3">
              <div>
                <h2 className="text-base font-bold text-slate-900 dark:text-white">Target URL Input</h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Enter any HTTP/HTTPS link, shortener, or test a sample preset below.
                </p>
              </div>
            </div>

            {/* Test Presets */}
            <div>
              <div className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                Test with Sample URLs:
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {SAMPLE_URLS.map((preset) => {
                  const isSelected = activePresetId === preset.id;
                  const isSafe = preset.expectedVerdict === 'SAFE';
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => handleSelectPreset(preset)}
                      className={`text-left p-3 rounded-lg border text-xs transition-colors cursor-pointer ${
                        isSelected
                          ? 'border-indigo-500 bg-indigo-50/70 dark:bg-indigo-950/50'
                          : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800/60 bg-white dark:bg-slate-950/40'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {preset.title}
                        </span>
                        <span
                          className={`text-[10px] font-bold shrink-0 ${
                            isSafe
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : preset.expectedVerdict === 'MALICIOUS'
                              ? 'text-rose-700 dark:text-rose-400'
                              : 'text-amber-700 dark:text-amber-400'
                          }`}
                        >
                          {preset.expectedVerdict}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate font-mono">
                        {preset.category} · {preset.url}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* URL Form */}
            <form onSubmit={(e) => handleAnalyze(e)} className="space-y-4">
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label htmlFor="url-analyzer-input" className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                    URL to Inspect <span className="text-rose-500">*</span>
                  </label>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={handlePaste}
                      className="text-[11px] font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white flex items-center gap-1 cursor-pointer"
                    >
                      <Clipboard className="w-3 h-3" />
                      Paste
                    </button>
                    <span className="text-slate-300 dark:text-slate-700">|</span>
                    <button
                      type="button"
                      onClick={handleClear}
                      disabled={!urlInput}
                      className="text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 disabled:opacity-40 flex items-center gap-1 cursor-pointer"
                    >
                      <RotateCcw className="w-3 h-3" />
                      Clear
                    </button>
                  </div>
                </div>

                <input
                  id="url-analyzer-input"
                  type="text"
                  value={urlInput}
                  onChange={(e) => {
                    setUrlInput(e.target.value);
                    setActivePresetId(null);
                  }}
                  placeholder="https://example.com/verify?token=..."
                  className="w-full text-xs font-mono px-3.5 py-2.5 border border-slate-200 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-indigo-500 bg-slate-50/50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>

              {/* Sensitivity Slider */}
              <div className="bg-slate-50/90 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2.5">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <SlidersHorizontal className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                    <label htmlFor="url-threshold-slider" className="text-xs font-bold text-slate-800 dark:text-slate-200">
                      Threat Sensitivity Threshold
                    </label>
                  </div>
                  <span className="font-mono text-xs font-bold text-indigo-700 dark:text-indigo-300 tabular-nums">
                    {threshold.toFixed(2)} ({thresholdPercent}%)
                  </span>
                </div>
                <input
                  id="url-threshold-slider"
                  type="range"
                  min="0.1"
                  max="0.9"
                  step="0.05"
                  value={threshold}
                  onChange={(e) => onThresholdChange(parseFloat(e.target.value))}
                  className="w-full h-2 bg-slate-200 dark:bg-slate-800 rounded-lg appearance-none cursor-pointer accent-indigo-600"
                />
              </div>

              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  type="submit"
                  disabled={!urlInput.trim()}
                  className="px-6 py-2.5 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700 text-white font-semibold text-sm rounded-lg shadow-xs disabled:opacity-50 disabled:cursor-not-allowed transition-all flex items-center justify-center gap-2 cursor-pointer"
                >
                  <Play className="w-4 h-4 fill-current" />
                  <span>Analyze URL</span>
                </button>

                {result && (result.components.protocol === 'http:' || result.components.protocol === 'https:') && (
                  <button
                    type="button"
                    onClick={() => void runThreatIntelLookup(result.components.normalizedUrl)}
                    disabled={intelLoading}
                    className="px-4 py-2.5 text-xs font-semibold border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 rounded-lg transition-colors flex items-center gap-2 cursor-pointer disabled:opacity-60"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${intelLoading ? 'animate-spin' : ''}`} />
                    <span>{intelLoading ? 'Checking Feeds...' : 'Check Threat Intel Feeds'}</span>
                  </button>
                )}
              </div>
            </form>
          </div>

          {/* Structural URL Anatomy Card */}
          {result && (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
              <div className="border-b border-slate-100 dark:border-slate-800 pb-3 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Globe className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                  <h2 className="text-sm font-bold text-slate-900 dark:text-white">URL Component Breakdown</h2>
                </div>
                <span className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                  {result.components.originalInput.length} chars
                </span>
              </div>

              <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
                <div className="py-2 flex items-center justify-between gap-4">
                  <span className="text-slate-500 dark:text-slate-400 font-medium">Protocol / TLS</span>
                  <span
                    className={`font-mono font-semibold ${
                      result.components.protocol === 'https:'
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : 'text-rose-700 dark:text-rose-400'
                    }`}
                  >
                    {result.components.protocol.replace(':', '').toUpperCase()}
                    {result.components.missingScheme ? ' (assumed)' : ''}
                  </span>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <span className="text-slate-500 dark:text-slate-400 font-medium">Hostname</span>
                  <span className="font-mono font-semibold text-slate-900 dark:text-white truncate max-w-xs">
                    {result.components.hostname}
                  </span>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <span className="text-slate-500 dark:text-slate-400 font-medium">Subdomain Levels / TLD</span>
                  <span className="font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {result.components.subdomainCount} subdomain(s) · {result.components.tld || 'N/A'}
                  </span>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <span className="text-slate-500 dark:text-slate-400 font-medium">Spoofing &amp; Host Flags</span>
                  <span className="font-mono text-right text-slate-700 dark:text-slate-300">
                    {[
                      result.components.typosquatTarget ? `Typosquat (${result.components.typosquatTarget})` : null,
                      result.components.hasHomographChars ? 'Mixed-Script Homograph' : null,
                      result.components.isPunycode ? 'Punycode (xn--)' : null,
                      result.components.isIpAddress ? 'Raw IP Host' : null,
                      result.components.isShortener ? 'URL Shortener' : null,
                      result.components.isDynamicDns ? 'Dynamic DNS' : null,
                    ]
                      .filter(Boolean)
                      .join(' · ') || 'None detected'}
                  </span>
                </div>
                {result.components.port && (
                  <div className="py-2 flex items-center justify-between gap-4">
                    <span className="text-slate-500 dark:text-slate-400 font-medium">Port</span>
                    <span className="font-mono tabular-nums font-semibold text-amber-700 dark:text-amber-400">
                      :{result.components.port}
                    </span>
                  </div>
                )}
                <div className="py-2 flex items-center justify-between gap-4">
                  <span className="text-slate-500 dark:text-slate-400 font-medium">Path</span>
                  <span className="font-mono text-slate-700 dark:text-slate-300 truncate max-w-xs">
                    {result.components.pathname}
                  </span>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <span className="text-slate-500 dark:text-slate-400 font-medium">Query Parameters</span>
                  <span className="font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {result.components.queryParams.length}
                  </span>
                </div>
              </div>

              {result.components.queryParams.length > 0 && (
                <div className="pt-2 border-t border-slate-100 dark:border-slate-800 space-y-1.5">
                  <div className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                    Parsed Query Strings
                  </div>
                  <div className="divide-y divide-slate-100 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden bg-slate-50/60 dark:bg-slate-950/60">
                    {result.components.queryParams.slice(0, 8).map((param, idx) => (
                      <div
                        key={`${param.key}-${idx}`}
                        className="px-3 py-1.5 flex items-center justify-between gap-3 text-[11px] font-mono"
                      >
                        <span className="font-semibold text-indigo-700 dark:text-indigo-400 shrink-0">
                          {param.key}
                        </span>
                        <span className="text-slate-600 dark:text-slate-300 truncate">{param.value}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* External Threat Intelligence Verification Card */}
          {result && (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
              <div className="border-b border-slate-100 dark:border-slate-800 pb-3 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Radar className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                  <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                    Live Threat Intelligence &amp; Redirect Probe
                  </h2>
                </div>
                {intelData && (
                  <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                    Checked {new Date(intelData.checkedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                  </span>
                )}
              </div>

              {intelLoading && (
                <div className="py-4 flex items-center gap-2.5 text-xs text-slate-500 dark:text-slate-400">
                  <div className="w-4 h-4 border-2 border-indigo-200 border-t-indigo-600 rounded-full animate-spin" />
                  <span>Querying backend SSRF-safe DNS/redirect probe &amp; threat intelligence feeds...</span>
                </div>
              )}

              {intelError && (
                <div className="p-3 rounded-lg bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900 text-xs text-amber-800 dark:text-amber-200">
                  {intelError} Heuristic &amp; structural URL analysis remains active above.
                </div>
              )}

              {intelData && (
                <div className="space-y-3">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    {intelData.providers.map((prov) => (
                      <div
                        key={prov.provider}
                        className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 space-y-1 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-slate-900 dark:text-slate-100">
                            {prov.provider}
                          </span>
                          <span
                            className={`font-mono text-[10px] font-bold uppercase ${
                              prov.status === 'matched_threat'
                                ? 'text-rose-700 dark:text-rose-400'
                                : prov.status === 'rate_limited' || prov.status === 'error'
                                ? 'text-amber-700 dark:text-amber-400'
                                : prov.status === 'no_match_found'
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-slate-500 dark:text-slate-400'
                            }`}
                          >
                            {prov.status.replace(/_/g, ' ')}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-600 dark:text-slate-400 leading-snug">
                          {prov.details}
                        </p>
                      </div>
                    ))}
                  </div>

                  {(intelData.resolvedIp || intelData.finalRedirectUrl) && (
                    <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 rounded-lg p-3 space-y-1">
                      <div>
                        Resolved IP: {intelData.resolvedIp || 'Unresolved'} · Redirect Hops:{' '}
                        {intelData.redirectCount} · Checked: {new Date(intelData.checkedAt).toLocaleTimeString()}
                      </div>
                      {intelData.finalRedirectUrl && (
                        <div className="truncate">
                          Final Destination: {intelData.finalRedirectUrl}
                        </div>
                      )}
                    </div>
                  )}

                  <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                    {intelData.caveat}
                  </p>
                </div>
              )}

              {!intelLoading && !intelData && !intelError && (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Click &quot;Check Threat Intel Feeds&quot; above to run live DNS resolution, redirect checks, and configured blacklist lookups.
                </p>
              )}
            </div>
          )}
        </div>

        {/* Right Column: Threat Verdict + Explainable AI */}
        <div className="lg:col-span-5">
          {result ? (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
              <div
                className={`p-5 sm:p-6 border-b ${
                  effectiveVerdict === 'SAFE'
                    ? 'bg-emerald-50/70 dark:bg-emerald-950/35 border-emerald-100 dark:border-emerald-900/70'
                    : effectiveVerdict === 'MALICIOUS'
                    ? 'bg-rose-50/70 dark:bg-rose-950/35 border-rose-100 dark:border-rose-900/70'
                    : 'bg-amber-50/70 dark:bg-amber-950/35 border-amber-100 dark:border-amber-900/70'
                }`}
              >
                <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                  <span className="font-semibold">URL Threat Verdict</span>
                  <span className="font-mono tabular-nums">
                    Confidence: {result.confidence}%
                  </span>
                </div>

                <div className="mt-3 flex items-center gap-3">
                  <div
                    className={`w-12 h-12 rounded-xl flex items-center justify-center shrink-0 text-white ${
                      effectiveVerdict === 'SAFE'
                        ? 'bg-emerald-600'
                        : effectiveVerdict === 'MALICIOUS'
                        ? 'bg-rose-600'
                        : 'bg-amber-600'
                    }`}
                  >
                    {effectiveVerdict === 'SAFE' ? (
                      <ShieldCheck className="w-7 h-7" />
                    ) : effectiveVerdict === 'MALICIOUS' ? (
                      <ShieldAlert className="w-7 h-7" />
                    ) : (
                      <AlertTriangle className="w-7 h-7" />
                    )}
                  </div>
                  <div className="min-w-0">
                    <h3
                      className={`text-2xl font-extrabold tracking-tight ${
                        effectiveVerdict === 'SAFE'
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : effectiveVerdict === 'MALICIOUS'
                          ? 'text-rose-700 dark:text-rose-400'
                          : 'text-amber-700 dark:text-amber-400'
                      }`}
                    >
                      {effectiveVerdict === 'SAFE'
                        ? 'Safe Link'
                        : effectiveVerdict === 'MALICIOUS'
                        ? 'Malicious URL'
                        : 'Suspicious URL'}
                    </h3>
                    <div className="text-xs text-slate-600 dark:text-slate-300 mt-0.5 truncate">
                      {result.category} · {result.components.hostname}
                    </div>
                  </div>
                </div>
              </div>

              <div className="p-5 sm:p-6 space-y-5">
                {/* Score Gauge */}
                <div>
                  <div className="flex items-baseline justify-between mb-2">
                    <span className="text-xs font-bold text-slate-700 dark:text-slate-300">Estimated Risk Score</span>
                    <div className="flex items-baseline gap-2">
                      <span className="text-2xl font-extrabold font-mono tabular-nums text-slate-900 dark:text-white">
                        {result.riskScore}%
                      </span>
                      <span className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                        (Cut-off {thresholdPercent}%)
                      </span>
                    </div>
                  </div>
                  <div className="relative w-full h-3 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
                    <div
                      style={{ width: `${result.riskScore}%` }}
                      className={`h-full transition-all duration-200 ${
                        effectiveVerdict === 'SAFE'
                          ? 'bg-emerald-500'
                          : effectiveVerdict === 'MALICIOUS'
                          ? 'bg-rose-500'
                          : 'bg-amber-500'
                      }`}
                    />
                    <div
                      style={{ left: `${thresholdPercent}%` }}
                      className="absolute top-0 bottom-0 w-1 bg-slate-900 dark:bg-white -ml-0.5"
                    />
                  </div>
                </div>

                {/* Explainable AI Section: "Why is this suspicious?" */}
                <section
                  aria-label="Explainable AI URL analysis"
                  className="border border-slate-200 dark:border-slate-800 rounded-xl p-4 bg-slate-50/70 dark:bg-slate-950/60 space-y-2.5"
                >
                  <h4 className="text-xs font-bold text-slate-900 dark:text-white flex items-center gap-1.5">
                    <HelpCircle className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                    <span>{result.explainableAi.headline}</span>
                  </h4>
                  <ul className="space-y-1.5 text-xs text-slate-700 dark:text-slate-300 list-disc pl-4 leading-relaxed">
                    {result.explainableAi.whySuspicious.map((reason, idx) => (
                      <li key={idx}>{reason}</li>
                    ))}
                  </ul>
                  {result.explainableAi.safetyRecommendations.length > 0 && (
                    <div className="pt-2 border-t border-slate-200 dark:border-slate-800 text-[11px] text-slate-600 dark:text-slate-400">
                      <strong className="text-slate-800 dark:text-slate-200">Recommendation: </strong>
                      {result.explainableAi.safetyRecommendations[0]}
                    </div>
                  )}
                </section>

                {/* Risk Breakdown */}
                <div className="space-y-3 pt-1">
                  <h4 className="text-xs font-bold text-slate-900 dark:text-white uppercase tracking-wider">
                    URL Risk Factors
                  </h4>
                  <div className="space-y-2.5">
                    {Object.values(result.riskFactors).map((factor) => (
                      <div key={factor.name} className="space-y-1">
                        <div className="flex justify-between text-xs">
                          <span className="font-medium text-slate-700 dark:text-slate-300">{factor.name}</span>
                          <span className="font-mono tabular-nums font-semibold text-slate-900 dark:text-white">
                            {factor.score}%
                          </span>
                        </div>
                        <div className="w-full h-1.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
                          <div
                            style={{ width: `${factor.score}%` }}
                            className={`h-full ${
                              factor.score >= 50 ? 'bg-rose-500' : 'bg-indigo-500'
                            }`}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Detected Signals */}
                {result.detectedSignals.length > 0 && (
                  <div className="space-y-2">
                    <h4 className="text-xs font-bold text-slate-900 dark:text-white">
                      Detected Indicators ({result.detectedSignals.length})
                    </h4>
                    <div className="space-y-1.5">
                      {result.detectedSignals.map((sig, i) => (
                        <div
                          key={i}
                          className="text-xs text-slate-700 dark:text-slate-300 bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded px-2.5 py-1.5 font-mono"
                        >
                          {sig}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {effectiveVerdict === 'SAFE' &&
                  (result.components.protocol === 'https:' ||
                    result.components.protocol === 'http:') && (
                    <a
                      href={result.components.normalizedUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-indigo-600 dark:text-indigo-400 hover:underline"
                    >
                      <span>Open destination in new tab</span>
                      <ExternalLink className="w-3.5 h-3.5" />
                    </a>
                  )}
              </div>

              {/* Actions Footer */}
              <div className="p-4 bg-slate-50 dark:bg-slate-950/60 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleSave}
                  disabled={isSaving || savedId === result.id}
                  className={`px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors flex items-center gap-1.5 cursor-pointer ${
                    savedId === result.id
                      ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800'
                      : 'bg-indigo-600 hover:bg-indigo-700 text-white border-indigo-600'
                  } disabled:opacity-70`}
                >
                  {savedId === result.id ? (
                    <>
                      <Check className="w-3.5 h-3.5" />
                      <span>Saved</span>
                    </>
                  ) : (
                    <>
                      <BookmarkPlus className="w-3.5 h-3.5" />
                      <span>{isSaving ? 'Saving...' : 'Save'}</span>
                    </>
                  )}
                </button>

                <button
                  type="button"
                  onClick={handleExportPdf}
                  className="px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors flex items-center gap-1.5 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5 text-indigo-600 dark:text-indigo-400" />
                  <span>PDF</span>
                </button>

                {onAskAiAboutUrl && (
                  <button
                    type="button"
                    onClick={() => onAskAiAboutUrl(result)}
                    className="px-3 py-1.5 text-xs font-semibold text-indigo-700 dark:text-indigo-300 bg-indigo-50 dark:bg-indigo-950/50 hover:bg-indigo-100 dark:hover:bg-indigo-900/60 border border-indigo-200 dark:border-indigo-800 rounded-lg transition-colors flex items-center gap-1.5 cursor-pointer"
                  >
                    <Bot className="w-3.5 h-3.5" />
                    <span>Ask AI</span>
                  </button>
                )}

                {onReportUrl && (
                  <button
                    type="button"
                    onClick={() => onReportUrl(result)}
                    className="px-3 py-1.5 text-xs font-semibold text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900 rounded-lg transition-colors flex items-center gap-1.5 cursor-pointer"
                  >
                    <Flag className="w-3.5 h-3.5" />
                    <span>Report</span>
                  </button>
                )}

                <button
                  type="button"
                  onClick={handleCopyReport}
                  className="px-3 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white ml-auto flex items-center gap-1 cursor-pointer"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Clipboard className="w-3.5 h-3.5" />}
                  <span>{copied ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
            </div>
          ) : (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-8 text-center">
              <div className="w-12 h-12 rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-400 mx-auto flex items-center justify-center mb-3">
                <Link2 className="w-6 h-6" />
              </div>
              <h3 className="text-base font-bold text-slate-900 dark:text-white">Ready to Inspect a URL</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-xs mx-auto mt-1 leading-relaxed">
                Paste a link or select a preset on the left to evaluate domain spoofing, homographs, redirects, Explainable AI signals, and live threat feeds.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
