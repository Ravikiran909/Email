import React, { useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Play,
  RotateCcw,
  Clipboard,
  Check,
  Info,
  FileText,
  ChevronDown,
  ChevronUp,
  SlidersHorizontal,
  Tag,
  Banknote,
  KeyRound,
  Flame,
  Briefcase,
  Package,
  MailCheck,
  Users,
  Megaphone,
  Gauge,
} from 'lucide-react';
import { PredictionResult, SampleEmail } from '../types';
import { SAMPLE_EMAILS } from '../data/sampleEmails';
import {
  deriveConfidenceAssessment,
  deriveEmailCategoryTags,
  deriveMultiCategoryBreakdown,
  determineEmailCategory,
} from '../services/spamAnalysisService';
import { EmailPreviewPanel } from './EmailPreviewPanel';

interface EmailAnalyzerProps {
  onAnalyze: (data: { subject: string; sender: string; body: string }, customThreshold?: number) => Promise<void>;
  isLoading: boolean;
  currentResult: PredictionResult | null;
  threshold: number;
  onThresholdChange: (threshold: number) => void;
}

export const EmailAnalyzer: React.FC<EmailAnalyzerProps> = ({
  onAnalyze,
  isLoading,
  currentResult,
  threshold,
  onThresholdChange,
}) => {
  const [subject, setSubject] = useState('');
  const [sender, setSender] = useState('');
  const [body, setBody] = useState('');
  const [showAdvancedInputs, setShowAdvancedInputs] = useState(true);
  const [copied, setCopied] = useState(false);
  const [activeSampleId, setActiveSampleId] = useState<string | null>(null);

  const wordCount = body.trim() ? body.trim().split(/\s+/).length : 0;
  const charCount = body.length;

  const handleSelectSample = (sample: SampleEmail) => {
    setActiveSampleId(sample.id);
    setSubject(sample.subject);
    setSender(sample.sender);
    setBody(sample.body);
  };

  const handleClear = () => {
    setSubject('');
    setSender('');
    setBody('');
    setActiveSampleId(null);
  };

  const handlePaste = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setBody(text);
      }
    } catch {
      // Clipboard permissions may be denied in some iframe environments
    }
  };

  const handleSubmit = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!body.trim()) return;
    onAnalyze({ subject, sender, body });
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      handleSubmit();
    }
  };

  const handleCopyResult = async () => {
    if (!currentResult) return;
    const rawText = `${currentResult.inputSnapshot?.subject || ''} ${currentResult.inputSnapshot?.sender || ''} ${currentResult.inputSnapshot?.body || ''}`.toLowerCase();
    const scoreSummary = {
      phishingScore: currentResult.riskFactors?.phishingRisk?.score ?? 0,
      financialScore: currentResult.riskFactors?.financialRisk?.score ?? 0,
      urgencyScore: currentResult.riskFactors?.urgencyRisk?.score ?? 0,
      structuralScore: currentResult.riskFactors?.structuralRisk?.score ?? 0,
    };
    const tagsList = (
      currentResult.tags && currentResult.tags.length > 0
        ? currentResult.tags
        : deriveEmailCategoryTags(currentResult.prediction, rawText, scoreSummary)
    ).map((t) => t.tag);
    const confidenceSummary = deriveConfidenceAssessment({
      spamScore: currentResult.spamScore,
      threshold,
      prediction: currentResult.prediction,
      isManualOverride: currentResult.isManualOverride,
      riskFactors: scoreSummary,
    });
    const breakdownSummary = deriveMultiCategoryBreakdown(
      currentResult.prediction,
      rawText,
      scoreSummary
    )
      .filter((item) => item.detected)
      .map((item) => `${item.category} (${item.score}%)`)
      .join(', ');

    const summaryText = `[Spam Analysis Summary]
Classification: ${currentResult.prediction}
Confidence Score: ${confidenceSummary.level} (${confidenceSummary.score}%)
Primary Category: ${currentResult.category}
Auto-Tagged Categories: ${tagsList.join(', ')}
Multi-Category Breakdown: ${breakdownSummary || 'None'}
Estimated Spam Score: ${currentResult.spamScore}%
Subject: ${currentResult.inputSnapshot?.subject || '(No Subject)'}
Detected Patterns: ${(currentResult.detectedPatterns || []).join(', ')}
Explanation: ${currentResult.explanation}`;

    try {
      await navigator.clipboard.writeText(summaryText);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard write permissions may be denied in some iframe environments
    }
  };

  return (
    <div className="space-y-8">
      {/* Main Split: Input, Classification Result, and Email Preview Side-Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left Column: Input Form */}
        <div className="lg:col-span-6 xl:col-span-4 bg-white border border-slate-200 rounded-xl shadow-xs p-5 space-y-5">
          <div className="flex items-center justify-between border-b border-slate-100 pb-3">
            <div>
              <h2 className="text-base font-bold text-slate-900">Email Input Area</h2>
              <p className="text-xs text-slate-500">
                Paste an email body or select a preloaded sample below.
              </p>
            </div>
            <button
              onClick={() => setShowAdvancedInputs(!showAdvancedInputs)}
              className="text-xs text-slate-600 hover:text-slate-900 font-medium flex items-center gap-1"
            >
              {showAdvancedInputs ? 'Hide Headers' : 'Add Subject & Sender'}
              {showAdvancedInputs ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            </button>
          </div>

          {/* Sample Selectors */}
          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-2">
              Test with Sample Emails:
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-1 gap-2">
              {SAMPLE_EMAILS.map((sample) => {
                const isSelected = activeSampleId === sample.id;
                const isSpam = sample.expectedLabel === 'SPAM';
                return (
                  <button
                    key={sample.id}
                    type="button"
                    onClick={() => handleSelectSample(sample)}
                    className={`text-left p-2.5 rounded-lg border text-xs transition-all ${
                      isSelected
                        ? 'border-blue-500 bg-blue-50/60 ring-1 ring-blue-500'
                        : 'border-slate-200 hover:border-slate-300 hover:bg-slate-50/80 bg-white'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1 mb-1">
                      <span className="font-semibold text-slate-900 truncate">
                        {sample.title}
                      </span>
                      <span
                        className={`text-[10px] font-bold px-1.5 py-0.5 rounded shrink-0 ${
                          isSpam
                            ? 'bg-rose-100 text-rose-700'
                            : 'bg-emerald-100 text-emerald-700'
                        }`}
                      >
                        {sample.expectedLabel}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500 truncate">
                      {sample.category} · {sample.sender}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {/* Optional Header Fields */}
            {showAdvancedInputs && (
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-1 gap-3 pt-2">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    Subject Line (Optional)
                  </label>
                  <input
                    type="text"
                    value={subject}
                    onChange={(e) => setSubject(e.target.value)}
                    placeholder="e.g. URGENT: Action required on your account"
                    className="w-full text-xs px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    Sender Address (Optional)
                  </label>
                  <input
                    type="text"
                    value={sender}
                    onChange={(e) => setSender(e.target.value)}
                    placeholder="e.g. security@unknown-domain.xyz"
                    className="w-full text-xs px-3 py-2 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500"
                  />
                </div>
              </div>
            )}

            {/* Email Body Area */}
            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label className="block text-xs font-semibold text-slate-700">
                  Email Body Content <span className="text-rose-500">*</span>
                </label>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handlePaste}
                    className="text-[11px] font-medium text-slate-600 hover:text-slate-900 flex items-center gap-1"
                  >
                    <Clipboard className="w-3 h-3" />
                    Paste
                  </button>
                  <span className="text-slate-300">|</span>
                  <button
                    type="button"
                    onClick={handleClear}
                    disabled={!body && !subject && !sender}
                    className="text-[11px] font-medium text-slate-500 hover:text-rose-600 disabled:opacity-40 flex items-center gap-1"
                  >
                    <RotateCcw className="w-3 h-3" />
                    Clear
                  </button>
                </div>
              </div>

              <textarea
                value={body}
                onChange={(e) => setBody(e.target.value)}
                onKeyDown={handleKeyDown}
                rows={9}
                placeholder="Paste the full email text here (headers, body, links, or disclaimer)..."
                className="w-full text-xs font-mono p-3 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500 leading-relaxed resize-y bg-slate-50/50"
              />

              <div className="flex items-center justify-between text-[11px] text-slate-400 mt-1.5 px-0.5">
                <span className="font-mono tabular-nums">
                  {charCount} characters · {wordCount} words
                </span>
                <span className="hidden sm:inline">
                  Press <kbd className="px-1.5 py-0.5 bg-slate-100 border border-slate-200 rounded text-[10px]">Ctrl+Enter</kbd> to analyze
                </span>
              </div>
            </div>

            {/* Custom Spam Confidence Threshold Slider */}
            <div className="bg-slate-50/90 border border-slate-200 rounded-xl p-4 space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <SlidersHorizontal className="w-4 h-4 text-indigo-600" />
                  <label htmlFor="threshold-slider" className="text-xs font-bold text-slate-800">
                    Spam Confidence Threshold
                  </label>
                </div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-bold px-2 py-0.5 rounded bg-indigo-100 text-indigo-800 tabular-nums">
                    {threshold.toFixed(2)} ({Math.round(threshold * 100)}%)
                  </span>
                  {threshold !== 0.45 && (
                    <button
                      type="button"
                      onClick={() => onThresholdChange(0.45)}
                      className="text-[10px] text-slate-500 hover:text-slate-800 underline"
                      title="Reset to standard 0.45 threshold"
                    >
                      Reset (0.45)
                    </button>
                  )}
                </div>
              </div>

              {/* Range Slider */}
              <div className="space-y-1">
                <input
                  id="threshold-slider"
                  type="range"
                  min="0.0"
                  max="1.0"
                  step="0.05"
                  value={threshold}
                  onChange={(e) => onThresholdChange(parseFloat(e.target.value))}
                  className="w-full h-2 bg-slate-200 rounded-lg appearance-none cursor-pointer accent-indigo-600"
                />
                <div className="flex justify-between text-[10px] text-slate-400 font-mono">
                  <span>0.0 (High Sensitivity)</span>
                  <span>0.45 (Standard)</span>
                  <span>1.0 (Strict / Conservative)</span>
                </div>
              </div>

              {/* Sensitivity Preset Buttons */}
              <div className="flex flex-wrap items-center gap-1.5 pt-1">
                <span className="text-[11px] text-slate-500 mr-1">Presets:</span>
                <button
                  type="button"
                  onClick={() => onThresholdChange(0.30)}
                  className={`px-2 py-0.5 text-[11px] rounded transition-colors ${
                    threshold === 0.30
                      ? 'bg-indigo-600 text-white font-semibold'
                      : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-100'
                  }`}
                >
                  Aggressive (0.30)
                </button>
                <button
                  type="button"
                  onClick={() => onThresholdChange(0.45)}
                  className={`px-2 py-0.5 text-[11px] rounded transition-colors ${
                    threshold === 0.45
                      ? 'bg-indigo-600 text-white font-semibold'
                      : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-100'
                  }`}
                >
                  Balanced (0.45)
                </button>
                <button
                  type="button"
                  onClick={() => onThresholdChange(0.70)}
                  className={`px-2 py-0.5 text-[11px] rounded transition-colors ${
                    threshold === 0.70
                      ? 'bg-indigo-600 text-white font-semibold'
                      : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-100'
                  }`}
                >
                  Conservative (0.70)
                </button>
              </div>

              {/* Sensitivity Explanation */}
              <p className="text-[11px] text-slate-500 leading-relaxed">
                {threshold < 0.35 ? (
                  <span className="text-amber-700">
                    <strong>High sensitivity:</strong> Flags emails even with slight urgency cues. Catches elusive spam but increases false positives.
                  </span>
                ) : threshold > 0.65 ? (
                  <span className="text-indigo-700">
                    <strong>Conservative sensitivity:</strong> Only flags messages with strong multi-factor threats. Minimizes false alarms on legitimate mail.
                  </span>
                ) : (
                  <span>
                    <strong>Balanced sensitivity:</strong> Standard provider baseline. Emails scoring &ge; {Math.round(threshold * 100)}% are classified as SPAM.
                  </span>
                )}
              </p>
            </div>

            {/* Submit Action */}
            <div className="pt-2">
              <button
                type="submit"
                disabled={isLoading || !body.trim()}
                className="w-full sm:w-auto px-6 py-2.5 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700 text-white font-medium text-sm rounded-lg shadow-sm disabled:opacity-50 disabled:cursor-not-allowed transition-all flex items-center justify-center gap-2"
              >
                {isLoading ? (
                  <>
                    <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                    <span>Analyzing Email...</span>
                  </>
                ) : (
                  <>
                    <Play className="w-4 h-4 fill-current" />
                    <span>Analyze Email</span>
                  </>
                )}
              </button>
            </div>
          </form>
        </div>

        {/* Middle Column: Prediction Result */}
        <div className="lg:col-span-6 xl:col-span-4 space-y-6">
          {currentResult ? (() => {
            const thresholdPercent = Math.round(threshold * 100);
            const effectiveIsSpam = currentResult.isManualOverride
              ? currentResult.prediction === 'SPAM'
              : currentResult.spamScore >= thresholdPercent;
            const effectivePrediction: 'SPAM' | 'NOT_SPAM' = effectiveIsSpam ? 'SPAM' : 'NOT_SPAM';
            const isThresholdOverridden =
              !currentResult.isManualOverride && effectivePrediction !== currentResult.prediction;

            // Compute automated category and multi-label content tags dynamically
            const fullRawText = `${currentResult.inputSnapshot?.subject || ''} ${currentResult.inputSnapshot?.sender || ''} ${currentResult.inputSnapshot?.body || ''}`.toLowerCase();
            const scoreSummary = {
              phishingScore: currentResult.riskFactors?.phishingRisk?.score ?? 0,
              financialScore: currentResult.riskFactors?.financialRisk?.score ?? 0,
              urgencyScore: currentResult.riskFactors?.urgencyRisk?.score ?? 0,
              structuralScore: currentResult.riskFactors?.structuralRisk?.score ?? 0,
            };
            const categoryInfo = determineEmailCategory(effectivePrediction, fullRawText, scoreSummary);
            const autoTags = deriveEmailCategoryTags(effectivePrediction, fullRawText, scoreSummary);
            const categoryBreakdown = deriveMultiCategoryBreakdown(
              effectivePrediction,
              fullRawText,
              scoreSummary
            );
            const activeBreakdownLabels = categoryBreakdown.filter((item) => item.detected);
            const confidenceAssessment = deriveConfidenceAssessment({
              spamScore: currentResult.spamScore,
              threshold,
              prediction: effectivePrediction,
              isManualOverride: currentResult.isManualOverride,
              riskFactors: scoreSummary,
            });

            const getConfidenceBadgeClasses = (level: 'High' | 'Medium' | 'Low') => {
              switch (level) {
                case 'High':
                  return 'bg-emerald-100 text-emerald-800 border-emerald-300';
                case 'Medium':
                  return 'bg-amber-100 text-amber-800 border-amber-300';
                case 'Low':
                  return 'bg-slate-100 text-slate-700 border-slate-300';
              }
            };

            const effectiveCategory = categoryInfo.category;
            const effectiveCategoryDesc = categoryInfo.description;

            const getTagIcon = (tagName: string) => {
              switch (tagName) {
                case 'Phishing':
                  return <KeyRound className="w-3.5 h-3.5" />;
                case 'Urgent':
                  return <Flame className="w-3.5 h-3.5" />;
                case 'Promotional':
                  return <Megaphone className="w-3.5 h-3.5" />;
                case 'Social':
                  return <Users className="w-3.5 h-3.5" />;
                case 'Scam':
                case 'Financial Scam':
                  return <Banknote className="w-3.5 h-3.5" />;
                case 'Transactional':
                  return <Package className="w-3.5 h-3.5" />;
                case 'Workplace':
                  return <Briefcase className="w-3.5 h-3.5" />;
                default:
                  return <Tag className="w-3.5 h-3.5" />;
              }
            };

            const getBreakdownBarColor = (tone: string, detected: boolean) => {
              if (!detected) return 'bg-slate-200';
              switch (tone) {
                case 'danger':
                  return 'bg-rose-500';
                case 'warning':
                  return 'bg-red-500';
                case 'amber':
                  return 'bg-amber-500';
                case 'purple':
                  return 'bg-purple-500';
                case 'sky':
                  return 'bg-sky-500';
                case 'emerald':
                  return 'bg-emerald-500';
                case 'blue':
                  return 'bg-blue-500';
                default:
                  return 'bg-slate-500';
              }
            };

            const getTagToneClasses = (tone: string) => {
              switch (tone) {
                case 'danger':
                  return 'bg-rose-50 text-rose-800 border-rose-200';
                case 'warning':
                  return 'bg-red-50 text-red-800 border-red-200';
                case 'purple':
                  return 'bg-purple-50 text-purple-800 border-purple-200';
                case 'sky':
                  return 'bg-sky-50 text-sky-800 border-sky-200';
                case 'amber':
                  return 'bg-amber-50 text-amber-800 border-amber-200';
                case 'emerald':
                  return 'bg-emerald-50 text-emerald-800 border-emerald-200';
                case 'blue':
                  return 'bg-blue-50 text-blue-800 border-blue-200';
                default:
                  return 'bg-slate-50 text-slate-800 border-slate-200';
              }
            };

            const getCategoryMeta = (cat: string) => {
              switch (cat) {
                case 'Phishing':
                  return {
                    icon: <KeyRound className="w-3.5 h-3.5" />,
                    badgeStyle: 'bg-rose-100 text-rose-800 border-rose-200',
                    cardBg: 'bg-rose-50/70 border-rose-200',
                    iconBg: 'bg-rose-100 text-rose-700',
                  };
                case 'Scam':
                case 'Financial Scam':
                  return {
                    icon: <Banknote className="w-3.5 h-3.5" />,
                    badgeStyle: 'bg-amber-100 text-amber-800 border-amber-200',
                    cardBg: 'bg-amber-50/70 border-amber-200',
                    iconBg: 'bg-amber-100 text-amber-700',
                  };
                case 'Promotional':
                case 'Marketing':
                case 'Marketing Spam':
                  return {
                    icon: <Megaphone className="w-3.5 h-3.5" />,
                    badgeStyle: 'bg-purple-100 text-purple-800 border-purple-200',
                    cardBg: 'bg-purple-50/70 border-purple-200',
                    iconBg: 'bg-purple-100 text-purple-700',
                  };
                case 'Urgent':
                case 'Urgent Threat':
                  return {
                    icon: <Flame className="w-3.5 h-3.5" />,
                    badgeStyle: 'bg-red-100 text-red-800 border-red-200',
                    cardBg: 'bg-red-50/70 border-red-200',
                    iconBg: 'bg-red-100 text-red-700',
                  };
                case 'Social':
                  return {
                    icon: <Users className="w-3.5 h-3.5" />,
                    badgeStyle: 'bg-sky-100 text-sky-800 border-sky-200',
                    cardBg: 'bg-sky-50/70 border-sky-200',
                    iconBg: 'bg-sky-100 text-sky-700',
                  };
                case 'General Spam':
                  return {
                    icon: <ShieldAlert className="w-3.5 h-3.5" />,
                    badgeStyle: 'bg-orange-100 text-orange-800 border-orange-200',
                    cardBg: 'bg-orange-50/70 border-orange-200',
                    iconBg: 'bg-orange-100 text-orange-700',
                  };
                case 'Workplace & Team':
                case 'Work / Team':
                  return {
                    icon: <Briefcase className="w-3.5 h-3.5" />,
                    badgeStyle: 'bg-blue-100 text-blue-800 border-blue-200',
                    cardBg: 'bg-blue-50/70 border-blue-200',
                    iconBg: 'bg-blue-100 text-blue-700',
                  };
                case 'Transactional':
                case 'E-commerce':
                  return {
                    icon: <Package className="w-3.5 h-3.5" />,
                    badgeStyle: 'bg-emerald-100 text-emerald-800 border-emerald-200',
                    cardBg: 'bg-emerald-50/70 border-emerald-200',
                    iconBg: 'bg-emerald-100 text-emerald-700',
                  };
                default:
                  return {
                    icon: <MailCheck className="w-3.5 h-3.5" />,
                    badgeStyle: 'bg-slate-100 text-slate-800 border-slate-200',
                    cardBg: 'bg-slate-50 border-slate-200',
                    iconBg: 'bg-slate-100 text-slate-700',
                  };
              }
            };

            const catMeta = getCategoryMeta(effectiveCategory);

            return (
              <div className="bg-white border border-slate-200 rounded-xl shadow-xs overflow-hidden">
                {/* Result Header Badge */}
                <div
                  className={`p-5 sm:p-6 border-b ${
                    effectiveIsSpam
                      ? 'bg-rose-50/60 border-rose-100'
                      : 'bg-emerald-50/60 border-emerald-100'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold uppercase tracking-wider text-slate-500">
                      Classification Result
                    </span>
                    <span className="text-xs text-slate-500 font-mono tabular-nums">
                      {new Date(currentResult.timestamp).toLocaleTimeString([], {
                        hour: '2-digit',
                        minute: '2-digit',
                      })}
                    </span>
                  </div>

                  <div className="mt-3 flex items-center gap-3">
                    <div
                      className={`w-12 h-12 rounded-xl flex items-center justify-center shrink-0 ${
                        effectiveIsSpam
                          ? 'bg-rose-600 text-white'
                          : 'bg-emerald-600 text-white'
                      }`}
                    >
                      {effectiveIsSpam ? (
                        <ShieldAlert className="w-7 h-7" />
                      ) : (
                        <ShieldCheck className="w-7 h-7" />
                      )}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <h3
                          className={`text-2xl font-extrabold tracking-tight ${
                            effectiveIsSpam
                              ? 'text-rose-700'
                              : 'text-emerald-700'
                          }`}
                        >
                          {effectiveIsSpam ? 'Spam Detected' : 'Not Spam (Legitimate)'}
                        </h3>
                        <span
                          data-testid="confidence-score-badge"
                          title={confidenceAssessment.reason}
                          className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md text-xs font-bold border shadow-2xs tabular-nums ${getConfidenceBadgeClasses(
                            confidenceAssessment.level
                          )}`}
                        >
                          <Gauge className="w-3.5 h-3.5 shrink-0" />
                          <span>Confidence: {confidenceAssessment.level}</span>
                          <span className="font-mono opacity-80">
                            ({confidenceAssessment.score}%)
                          </span>
                        </span>
                      </div>
                      <p className="text-xs text-slate-600 mt-0.5">
                        {currentResult.isManualOverride
                          ? `Manually overridden (originally classified as ${currentResult.originalPrediction === 'SPAM' ? 'SPAM' : 'NOT SPAM'}).`
                          : effectiveIsSpam
                          ? 'Risk score meets or exceeds custom sensitivity threshold.'
                          : 'Risk score is below active sensitivity threshold.'}
                      </p>
                    </div>
                  </div>

                  {/* Automated Category Sub-label Badge & Auto-Tags */}
                  <div className="mt-4 pt-3.5 border-t border-slate-200/70 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">
                          Category:
                        </span>
                        <span className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-extrabold border shadow-2xs ${catMeta.badgeStyle}`}>
                          {catMeta.icon}
                          <span>{effectiveCategory}</span>
                        </span>
                      </div>
                      {effectiveCategoryDesc && (
                        <span className="text-xs text-slate-600 font-medium hidden sm:inline max-w-sm truncate" title={effectiveCategoryDesc}>
                          {effectiveCategoryDesc}
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 text-xs text-slate-600">
                      <span className="text-[11px] font-semibold text-slate-500 mr-0.5">
                        Auto-Tags:
                      </span>
                      {autoTags.map((t, idx) => (
                        <React.Fragment key={t.tag}>
                          {idx > 0 && (
                            <span aria-hidden="true" className="text-slate-300">
                              ·
                            </span>
                          )}
                          <span className="font-semibold text-slate-800">{t.tag}</span>
                        </React.Fragment>
                      ))}
                    </div>
                  </div>
                </div>

                {/* Spam Score & Gauge */}
                <div className="p-5 sm:p-6 space-y-5 border-b border-slate-100">
                  <div>
                    <div className="flex items-baseline justify-between mb-2">
                      <span className="text-xs font-bold text-slate-700">
                        Estimated Spam Score
                      </span>
                      <div className="flex items-baseline gap-2">
                        <span className="text-2xl font-extrabold font-mono tabular-nums text-slate-900">
                          {currentResult.spamScore}%
                        </span>
                        <span className="text-xs text-slate-500 font-mono">
                          (Cut-off: {thresholdPercent}%)
                        </span>
                      </div>
                    </div>

                    {/* Visual Progress Bar with Threshold Marker */}
                    <div className="relative w-full h-3.5 bg-slate-100 rounded-full overflow-hidden">
                      <div
                        style={{ width: `${currentResult.spamScore}%` }}
                        className={`h-full transition-all duration-300 ${
                          effectiveIsSpam ? 'bg-rose-500' : 'bg-emerald-500'
                        }`}
                      />
                      {/* Vertical Cut-off Marker */}
                      <div
                        style={{ left: `${thresholdPercent}%` }}
                        className="absolute top-0 bottom-0 w-1 bg-slate-900 z-10 -ml-0.5"
                        title={`Custom threshold: ${thresholdPercent}%`}
                      />
                    </div>

                    <div className="flex justify-between text-[11px] text-slate-400 mt-1.5 font-mono">
                      <span>0% (Clean)</span>
                      <span className="text-indigo-600 font-semibold font-mono">
                        Threshold: {threshold.toFixed(2)} ({thresholdPercent}%)
                      </span>
                      <span>100% (High Risk)</span>
                    </div>

                    {/* Multi-Category Labels Alongside Spam Score */}
                    <div
                      data-testid="score-category-labels"
                      className="mt-3 pt-3 border-t border-slate-100 flex flex-wrap items-center gap-1.5"
                    >
                      <span className="text-[11px] font-semibold text-slate-500 mr-0.5">
                        Categories:
                      </span>
                      {activeBreakdownLabels.length > 0 ? (
                        activeBreakdownLabels.map((item) => (
                          <span
                            key={item.category}
                            title={item.reason}
                            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-semibold tabular-nums ${getTagToneClasses(
                              item.tone
                            )}`}
                          >
                            {getTagIcon(item.category)}
                            <span>{item.category}</span>
                            <span className="font-mono opacity-80">{item.score}%</span>
                          </span>
                        ))
                      ) : (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-semibold bg-slate-50 text-slate-700 border-slate-200">
                          {getTagIcon(effectiveCategory)}
                          <span>{effectiveCategory}</span>
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Sensitivity Override Notice if Verdict Changed */}
                  {isThresholdOverridden && (
                    <div className="p-3 bg-purple-50 border border-purple-200 rounded-lg text-xs text-purple-900 space-y-1">
                      <div className="flex items-center gap-1.5 font-semibold text-purple-900">
                        <SlidersHorizontal className="w-4 h-4 text-purple-700 shrink-0" />
                        <span>Threshold Sensitivity Override Active</span>
                      </div>
                      <p className="text-[11px] text-purple-800 leading-relaxed">
                        Under the default threshold (0.45 / 45%), this message was classified as{' '}
                        <strong>{currentResult.prediction}</strong>. With your custom threshold of{' '}
                        <strong>{threshold.toFixed(2)} ({thresholdPercent}%)</strong>, the verdict shifts to{' '}
                        <strong className={effectiveIsSpam ? 'text-rose-700' : 'text-emerald-700'}>
                          {effectivePrediction}
                        </strong>.
                      </p>
                    </div>
                  )}

                  {/* Estimate Disclaimer */}
                  <div className="p-3 bg-amber-50 border border-amber-200/80 rounded-lg text-xs text-amber-900 space-y-1">
                    <div className="flex items-center gap-1.5 font-semibold">
                      <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0" />
                      <span>Important: Estimated Score</span>
                    </div>
                    <p className="text-[11px] text-amber-800 leading-relaxed">
                      This score is calculated from weighted linguistic signals, phishing indicators, and structural email heuristics. Adjust the threshold slider to tune sensitivity.
                    </p>
                  </div>

                  {/* Automated Threat / Content Categorization Card + Auto-Tags */}
                  <div className="space-y-3 pt-1">
                    <div className="flex items-center justify-between">
                      <h4 className="text-xs font-bold text-slate-900 uppercase tracking-wider">
                        Threat &amp; Content Categorization
                      </h4>
                      <span className="text-[11px] font-semibold text-slate-500">
                        Automated Tagging
                      </span>
                    </div>
                    <div className={`p-3.5 rounded-xl border flex items-start gap-3 ${catMeta.cardBg}`}>
                      <div className={`p-2 rounded-lg border border-white/60 shrink-0 shadow-2xs ${catMeta.iconBg}`}>
                        {catMeta.icon}
                      </div>
                      <div className="space-y-1">
                        <div className="text-xs font-extrabold text-slate-900 flex items-center gap-2">
                          <span>{effectiveCategory}</span>
                          {effectiveIsSpam ? (
                            <span className="text-[10px] font-mono uppercase px-1.5 py-0.2 rounded bg-rose-600 text-white font-bold">
                              Spam Sub-type
                            </span>
                          ) : (
                            <span className="text-[10px] font-mono uppercase px-1.5 py-0.2 rounded bg-emerald-600 text-white font-bold">
                              Verified Legitimate
                            </span>
                          )}
                        </div>
                        <p className="text-xs text-slate-600 leading-relaxed">
                          {effectiveCategoryDesc}
                        </p>
                      </div>
                    </div>

                    {/* Multi-Category Breakdown Matrix */}
                    <div className="space-y-2">
                      <div className="flex items-center justify-between text-[11px] text-slate-500">
                        <span className="font-semibold text-slate-700">
                          Multi-Category Breakdown ({activeBreakdownLabels.length} active)
                        </span>
                        <span>Per-category signal strength</span>
                      </div>
                      <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg bg-white">
                        {categoryBreakdown.map((item) => (
                          <div
                            key={item.category}
                            className={`px-3 py-2.5 space-y-1.5 ${
                              item.detected ? 'bg-white' : 'bg-slate-50/40 opacity-75'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2 text-xs">
                              <div className="flex items-center gap-2 min-w-0">
                                <span
                                  className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border font-semibold shrink-0 text-[11px] ${
                                    item.detected
                                      ? getTagToneClasses(item.tone)
                                      : 'bg-slate-100 text-slate-600 border-slate-200'
                                  }`}
                                >
                                  {getTagIcon(item.category)}
                                  <span>{item.category}</span>
                                </span>
                                <span className="text-[11px] text-slate-500 truncate">
                                  {item.reason}
                                </span>
                              </div>
                              <span
                                className={`font-mono tabular-nums font-bold shrink-0 ${
                                  item.detected ? 'text-slate-900' : 'text-slate-400'
                                }`}
                              >
                                {item.score}%
                              </span>
                            </div>
                            <div className="w-full h-1.5 bg-slate-100 rounded-full overflow-hidden">
                              <div
                                style={{ width: `${item.score}%` }}
                                className={`h-full transition-all duration-300 ${getBreakdownBarColor(
                                  item.tone,
                                  item.detected
                                )}`}
                              />
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* Multi-Label Content Tags */}
                    {autoTags.length > 0 && (
                      <div className="text-[11px] text-slate-500 flex flex-wrap items-center gap-1.5 pt-0.5">
                        <span className="font-semibold text-slate-600">Applied Tags:</span>
                        {autoTags.map((item, idx) => (
                          <React.Fragment key={item.tag}>
                            {idx > 0 && (
                              <span aria-hidden="true" className="text-slate-300">
                                ·
                              </span>
                            )}
                            <span className="font-medium text-slate-700">{item.tag}</span>
                          </React.Fragment>
                        ))}
                      </div>
                    )}
                  </div>

                {/* Risk Factor Breakdown */}
                <div className="space-y-3 pt-1">
                  <h4 className="text-xs font-bold text-slate-900 uppercase tracking-wider">
                    Risk Breakdown by Factor
                  </h4>

                  <div className="space-y-2.5">
                    {Object.values(currentResult.riskFactors).map((factor) => (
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
                              factor.score > 50 ? 'bg-rose-500' : 'bg-blue-500'
                            }`}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Detected Patterns */}
                {currentResult.detectedPatterns.length > 0 && (
                  <div className="pt-2">
                    <h4 className="text-xs font-bold text-slate-900 mb-2">
                      Detected Key Signals
                    </h4>
                    <div className="space-y-1.5">
                      {currentResult.detectedPatterns.map((pat, idx) => (
                        <div
                          key={idx}
                          className="text-xs text-slate-700 bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5 font-mono"
                        >
                          {pat}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Natural Language Explanation */}
                <div className="pt-2">
                  <h4 className="text-xs font-bold text-slate-900 mb-1">
                    Analysis Explanation
                  </h4>
                  <p className="text-xs text-slate-600 leading-relaxed bg-slate-50 p-3 rounded-lg border border-slate-200">
                    {currentResult.explanation}
                  </p>
                </div>
              </div>

              {/* Actions Footer */}
              <div className="p-4 bg-slate-50 border-t border-slate-200 flex items-center justify-between">
                <button
                  onClick={handleCopyResult}
                  className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-white hover:bg-slate-100 border border-slate-200 rounded-lg transition-colors flex items-center gap-1.5 shadow-xs"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Clipboard className="w-3.5 h-3.5" />}
                  {copied ? 'Copied to Clipboard' : 'Copy Summary'}
                </button>

                <button
                  onClick={() => {
                    handleClear();
                  }}
                  className="text-xs text-blue-600 hover:text-blue-800 font-medium"
                >
                  Analyze Another
                </button>
              </div>
            </div>
          );
        })() : (
            /* Empty Result State */
            <div className="bg-white border border-slate-200 rounded-xl p-8 text-center shadow-xs">
              <div className="w-12 h-12 rounded-xl bg-slate-100 text-slate-400 mx-auto flex items-center justify-center mb-3">
                <FileText className="w-6 h-6" />
              </div>
              <h3 className="text-base font-bold text-slate-900">
                Ready for Analysis
              </h3>
              <p className="text-xs text-slate-500 max-w-xs mx-auto mt-1 mb-4 leading-relaxed">
                Paste any email content or select one of the test samples on the left, then click{' '}
                <strong className="text-slate-700">Analyze Email</strong> to view spam classifications.
              </p>
              <div className="text-[11px] text-slate-400 border-t border-slate-100 pt-3">
                Evaluates lexical patterns, urgency signals, and structural markers.
              </div>
            </div>
          )}
        </div>

        {/* Right Column: Dedicated Email Preview Side-Panel */}
        <div className="lg:col-span-12 xl:col-span-4 xl:sticky xl:top-24">
          <EmailPreviewPanel
            result={currentResult}
            draftSubject={subject}
            draftSender={sender}
            draftBody={body}
          />
        </div>
      </div>
    </div>
  );
};
