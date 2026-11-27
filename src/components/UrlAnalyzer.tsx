import React, { useState, useEffect } from 'react';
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
} from 'lucide-react';
import { PredictionResult } from '../types';
import {
  analyzeUrl,
  SAMPLE_URLS,
  SampleUrlPreset,
  UrlAnalysisResult,
  urlAnalysisToPredictionResult,
} from '../services/urlAnalysisService';

interface UrlAnalyzerProps {
  initialUrl?: string | null;
  threshold: number;
  onThresholdChange: (threshold: number) => void;
  onSaveToHistory: (prediction: PredictionResult) => Promise<void>;
}

export const UrlAnalyzer: React.FC<UrlAnalyzerProps> = ({
  initialUrl,
  threshold,
  onThresholdChange,
  onSaveToHistory,
}) => {
  const [urlInput, setUrlInput] = useState(initialUrl || '');
  const [result, setResult] = useState<UrlAnalysisResult | null>(() =>
    initialUrl ? analyzeUrl(initialUrl, threshold) : null
  );
  const [activePresetId, setActivePresetId] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [isSaving, setIsSaving] = useState(false);
  const [savedId, setSavedId] = useState<string | null>(null);

  useEffect(() => {
    if (initialUrl && initialUrl.trim()) {
      setUrlInput(initialUrl);
      setResult(analyzeUrl(initialUrl, threshold));
      setActivePresetId(null);
      setSavedId(null);
    }
  }, [initialUrl, threshold]);

  const handleAnalyze = (e?: React.FormEvent, overrideUrl?: string) => {
    if (e) e.preventDefault();
    const target = (overrideUrl ?? urlInput).trim();
    if (!target) return;
    const analysis = analyzeUrl(target, threshold);
    setResult(analysis);
    setSavedId(null);
  };

  const handleSelectPreset = (preset: SampleUrlPreset) => {
    setActivePresetId(preset.id);
    setUrlInput(preset.url);
    setResult(analyzeUrl(preset.url, threshold));
    setSavedId(null);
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
Detected Signals: ${result.detectedSignals.join('; ') || 'None'}
Summary: ${result.explanation}`;
    try {
      await navigator.clipboard.writeText(report);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard write may be blocked by browser permissions
    }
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
  const effectiveVerdict: 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS' = result
    ? result.riskScore >= 60 || result.components.hasDangerousScheme
      ? 'MALICIOUS'
      : effectiveIsThreat
      ? 'SUSPICIOUS'
      : 'SAFE'
    : 'SAFE';

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="border-b border-slate-200 pb-5">
        <div className="flex items-center gap-2.5">
          <Link2 className="w-6 h-6 text-indigo-600" />
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            URL Phishing &amp; Threat Analyzer
          </h1>
        </div>
        <p className="text-sm text-slate-500 mt-1">
          Inspect suspicious links for brand spoofing, credential tricks, redirect chains, and malicious URI schemes before clicking.
        </p>
      </div>

      {/* Main 2-Column Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Left Column: URL Input & Structural Anatomy */}
        <div className="lg:col-span-7 space-y-6">
          <div className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-5">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <div>
                <h2 className="text-base font-bold text-slate-900">Target URL Input</h2>
                <p className="text-xs text-slate-500">
                  Enter any HTTP/HTTPS URL, shortened link, or choose a test sample below.
                </p>
              </div>
            </div>

            {/* Test Presets */}
            <div>
              <div className="text-xs font-semibold text-slate-700 mb-2">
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
                          ? 'border-indigo-500 bg-indigo-50/60'
                          : 'border-slate-200 hover:border-slate-300 hover:bg-slate-50 bg-white'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <span className="font-semibold text-slate-900 truncate">
                          {preset.title}
                        </span>
                        <span
                          className={`text-[10px] font-bold shrink-0 ${
                            isSafe
                              ? 'text-emerald-700'
                              : preset.expectedVerdict === 'MALICIOUS'
                              ? 'text-rose-700'
                              : 'text-amber-700'
                          }`}
                        >
                          {preset.expectedVerdict}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-500 truncate font-mono">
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
                  <label htmlFor="url-analyzer-input" className="block text-xs font-semibold text-slate-700">
                    URL to Inspect <span className="text-rose-500">*</span>
                  </label>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={handlePaste}
                      className="text-[11px] font-medium text-slate-600 hover:text-slate-900 flex items-center gap-1 cursor-pointer"
                    >
                      <Clipboard className="w-3 h-3" />
                      Paste
                    </button>
                    <span className="text-slate-300">|</span>
                    <button
                      type="button"
                      onClick={handleClear}
                      disabled={!urlInput}
                      className="text-[11px] font-medium text-slate-500 hover:text-rose-600 disabled:opacity-40 flex items-center gap-1 cursor-pointer"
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
                  className="w-full text-xs font-mono px-3.5 py-2.5 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-indigo-500 bg-slate-50/50 focus:bg-white"
                />
              </div>

              {/* Sensitivity Slider */}
              <div className="bg-slate-50/90 border border-slate-200 rounded-xl p-4 space-y-2.5">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <SlidersHorizontal className="w-4 h-4 text-indigo-600" />
                    <label htmlFor="url-threshold-slider" className="text-xs font-bold text-slate-800">
                      Threat Sensitivity Threshold
                    </label>
                  </div>
                  <span className="font-mono text-xs font-bold text-indigo-700 tabular-nums">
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
                  className="w-full h-2 bg-slate-200 rounded-lg appearance-none cursor-pointer accent-indigo-600"
                />
              </div>

              <div>
                <button
                  type="submit"
                  disabled={!urlInput.trim()}
                  className="w-full sm:w-auto px-6 py-2.5 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700 text-white font-semibold text-sm rounded-lg shadow-xs disabled:opacity-50 disabled:cursor-not-allowed transition-all flex items-center justify-center gap-2 cursor-pointer"
                >
                  <Play className="w-4 h-4 fill-current" />
                  <span>Analyze URL</span>
                </button>
              </div>
            </form>
          </div>

          {/* Structural URL Anatomy Card */}
          {result && (
            <div className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-4">
              <div className="border-b border-slate-100 pb-3 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Globe className="w-4 h-4 text-indigo-600" />
                  <h2 className="text-sm font-bold text-slate-900">URL Component Breakdown</h2>
                </div>
                <span className="text-xs text-slate-500 font-mono tabular-nums">
                  {result.components.originalInput.length} chars
                </span>
              </div>

              <div className="divide-y divide-slate-100 text-xs">
                <div className="py-2 flex items-center justify-between gap-4">
                  <span className="text-slate-500 font-medium">Protocol</span>
                  <span
                    className={`font-mono font-semibold ${
                      result.components.protocol === 'https:'
                        ? 'text-emerald-700'
                        : 'text-rose-700'
                    }`}
                  >
                    {result.components.protocol.replace(':', '').toUpperCase()}
                    {result.components.missingScheme ? ' (assumed)' : ''}
                  </span>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <span className="text-slate-500 font-medium">Hostname</span>
                  <span className="font-mono font-semibold text-slate-900 truncate max-w-xs">
                    {result.components.hostname}
                  </span>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <span className="text-slate-500 font-medium">Subdomain Levels / TLD</span>
                  <span className="font-mono tabular-nums text-slate-700">
                    {result.components.subdomainCount} subdomain(s) · {result.components.tld || 'N/A'}
                  </span>
                </div>
                {result.components.port && (
                  <div className="py-2 flex items-center justify-between gap-4">
                    <span className="text-slate-500 font-medium">Port</span>
                    <span className="font-mono tabular-nums font-semibold text-amber-700">
                      :{result.components.port}
                    </span>
                  </div>
                )}
                <div className="py-2 flex items-center justify-between gap-4">
                  <span className="text-slate-500 font-medium">Path</span>
                  <span className="font-mono text-slate-700 truncate max-w-xs">
                    {result.components.pathname}
                  </span>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <span className="text-slate-500 font-medium">Query Parameters</span>
                  <span className="font-mono tabular-nums text-slate-700">
                    {result.components.queryParams.length}
                  </span>
                </div>
              </div>

              {result.components.queryParams.length > 0 && (
                <div className="pt-2 border-t border-slate-100 space-y-1.5">
                  <div className="text-[11px] font-semibold text-slate-500">
                    Parsed Query Strings
                  </div>
                  <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden bg-slate-50/60">
                    {result.components.queryParams.slice(0, 8).map((param, idx) => (
                      <div
                        key={`${param.key}-${idx}`}
                        className="px-3 py-1.5 flex items-center justify-between gap-3 text-[11px] font-mono"
                      >
                        <span className="font-semibold text-indigo-700 shrink-0">
                          {param.key}
                        </span>
                        <span className="text-slate-600 truncate">{param.value}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Right Column: Threat Verdict */}
        <div className="lg:col-span-5">
          {result ? (
            <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
              <div
                className={`p-5 sm:p-6 border-b ${
                  effectiveVerdict === 'SAFE'
                    ? 'bg-emerald-50/60 border-emerald-100'
                    : effectiveVerdict === 'MALICIOUS'
                    ? 'bg-rose-50/60 border-rose-100'
                    : 'bg-amber-50/60 border-amber-100'
                }`}
              >
                <div className="flex items-center justify-between text-xs text-slate-500">
                  <span className="font-bold uppercase tracking-wider">URL Threat Verdict</span>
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
                  <div>
                    <h3
                      className={`text-2xl font-extrabold tracking-tight ${
                        effectiveVerdict === 'SAFE'
                          ? 'text-emerald-700'
                          : effectiveVerdict === 'MALICIOUS'
                          ? 'text-rose-700'
                          : 'text-amber-700'
                      }`}
                    >
                      {effectiveVerdict === 'SAFE'
                        ? 'Safe Link'
                        : effectiveVerdict === 'MALICIOUS'
                        ? 'High-Risk Threat'
                        : 'Suspicious URL'}
                    </h3>
                    <div className="text-xs text-slate-600 mt-0.5">
                      {result.category} · {result.components.hostname}
                    </div>
                  </div>
                </div>
              </div>

              <div className="p-5 sm:p-6 space-y-5">
                {/* Score Gauge */}
                <div>
                  <div className="flex items-baseline justify-between mb-2">
                    <span className="text-xs font-bold text-slate-700">Estimated Risk Score</span>
                    <div className="flex items-baseline gap-2">
                      <span className="text-2xl font-extrabold font-mono tabular-nums text-slate-900">
                        {result.riskScore}%
                      </span>
                      <span className="text-xs text-slate-500 font-mono tabular-nums">
                        (Cut-off: {thresholdPercent}%)
                      </span>
                    </div>
                  </div>
                  <div className="relative w-full h-3 bg-slate-100 rounded-full overflow-hidden">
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
                      className="absolute top-0 bottom-0 w-1 bg-slate-900 -ml-0.5"
                    />
                  </div>
                </div>

                {/* Risk Breakdown */}
                <div className="space-y-3 pt-1">
                  <h4 className="text-xs font-bold text-slate-900 uppercase tracking-wider">
                    URL Risk Factors
                  </h4>
                  <div className="space-y-2.5">
                    {Object.values(result.riskFactors).map((factor) => (
                      <div key={factor.name} className="space-y-1">
                        <div className="flex justify-between text-xs">
                          <span className="font-medium text-slate-700">{factor.name}</span>
                          <span className="font-mono tabular-nums font-semibold text-slate-900">
                            {factor.score}%
                          </span>
                        </div>
                        <div className="w-full h-1.5 bg-slate-100 rounded-full overflow-hidden">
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
                    <h4 className="text-xs font-bold text-slate-900">
                      Detected Signals ({result.detectedSignals.length})
                    </h4>
                    <div className="space-y-1.5">
                      {result.detectedSignals.map((sig, i) => (
                        <div
                          key={i}
                          className="text-xs text-slate-700 bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5 font-mono"
                        >
                          {sig}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Explanation */}
                <div>
                  <h4 className="text-xs font-bold text-slate-900 mb-1">Summary</h4>
                  <p className="text-xs text-slate-600 leading-relaxed bg-slate-50 p-3 rounded-lg border border-slate-200">
                    {result.explanation}
                  </p>
                </div>

                {effectiveVerdict === 'SAFE' &&
                  (result.components.protocol === 'https:' ||
                    result.components.protocol === 'http:') && (
                    <a
                      href={result.components.normalizedUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-indigo-600 hover:text-indigo-800 hover:underline"
                    >
                      <span>Open destination in new tab</span>
                      <ExternalLink className="w-3.5 h-3.5" />
                    </a>
                  )}
              </div>

              {/* Actions Footer */}
              <div className="p-4 bg-slate-50 border-t border-slate-200 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleSave}
                    disabled={isSaving || savedId === result.id}
                    className={`px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors flex items-center gap-1.5 cursor-pointer ${
                      savedId === result.id
                        ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                        : 'bg-indigo-600 hover:bg-indigo-700 text-white border-indigo-600'
                    } disabled:opacity-70`}
                  >
                    {savedId === result.id ? (
                      <>
                        <Check className="w-3.5 h-3.5" />
                        <span>Saved to History</span>
                      </>
                    ) : (
                      <>
                        <BookmarkPlus className="w-3.5 h-3.5" />
                        <span>{isSaving ? 'Saving...' : 'Save to History'}</span>
                      </>
                    )}
                  </button>

                  <button
                    type="button"
                    onClick={handleCopyReport}
                    className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-white hover:bg-slate-100 border border-slate-200 rounded-lg transition-colors flex items-center gap-1.5 cursor-pointer"
                  >
                    {copied ? (
                      <Check className="w-3.5 h-3.5 text-emerald-600" />
                    ) : (
                      <Clipboard className="w-3.5 h-3.5" />
                    )}
                    <span>{copied ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>

                <button
                  type="button"
                  onClick={handleClear}
                  className="text-xs text-slate-600 hover:text-slate-900 font-medium cursor-pointer"
                >
                  Reset
                </button>
              </div>
            </div>
          ) : (
            <div className="bg-white border border-slate-200 rounded-xl p-8 text-center">
              <div className="w-12 h-12 rounded-xl bg-slate-100 text-slate-400 mx-auto flex items-center justify-center mb-3">
                <Link2 className="w-6 h-6" />
              </div>
              <h3 className="text-base font-bold text-slate-900">Ready to Inspect a URL</h3>
              <p className="text-xs text-slate-500 max-w-xs mx-auto mt-1 leading-relaxed">
                Paste a link or choose one of the sample URLs on the left to inspect its domain reputation, redirects, and phishing risk.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
