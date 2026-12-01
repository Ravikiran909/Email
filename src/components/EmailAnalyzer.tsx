import React, { useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Play,
  RotateCcw,
  Clipboard,
  Check,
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
  Landmark,
  Smartphone,
  Trophy,
  Server,
  Paperclip,
  UserX,
  Link2,
  HelpCircle,
  Bot,
  Flag,
  Download,
  ArrowUpRight,
  Phone,
  Mail,
  Send,
  CheckCircle2,
  XCircle,
  Clock,
} from 'lucide-react';
import {
  EmergencyAlertChannel,
  EmergencyAlertLog,
  PredictionResult,
  SampleEmail,
  ThreatModuleId,
} from '../types';
import { SAMPLE_EMAILS } from '../data/sampleEmails';
import {
  deriveConfidenceAssessment,
  rehydratePredictionInsights,
} from '../services/spamAnalysisService';
import { generatePredictionPdfReport } from '../services/pdfReportService';
import { EmailPreviewPanel } from './EmailPreviewPanel';

interface EmailAnalyzerProps {
  onAnalyze: (
    data: { subject: string; sender: string; body: string; rawHeaders?: string },
    customThreshold?: number
  ) => Promise<void>;
  isLoading: boolean;
  currentResult: PredictionResult | null;
  threshold: number;
  onThresholdChange: (threshold: number) => void;
  onInspectUrl?: (url: string) => void;
  onAskAiAboutScan?: (prediction: PredictionResult) => void;
  onReportThreat?: (prediction: PredictionResult) => void;
  onRequestEmergencyAlert?: (
    prediction: PredictionResult,
    channel: EmergencyAlertChannel
  ) => void;
  latestEmergencyLog?: EmergencyAlertLog | null;
  onDownloadSuccess?: (info: {
    format: 'CSV' | 'JSON' | 'PDF';
    filename: string;
    recordCount: number;
  }) => void;
}

export const EmailAnalyzer: React.FC<EmailAnalyzerProps> = ({
  onAnalyze,
  isLoading,
  currentResult,
  threshold,
  onThresholdChange,
  onInspectUrl,
  onAskAiAboutScan,
  onReportThreat,
  onRequestEmergencyAlert,
  latestEmergencyLog,
  onDownloadSuccess,
}) => {
  const [subject, setSubject] = useState('');
  const [sender, setSender] = useState('');
  const [rawHeaders, setRawHeaders] = useState('');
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
    setRawHeaders(sample.rawHeaders || '');
    setBody(sample.body);
  };

  const handleClear = () => {
    setSubject('');
    setSender('');
    setRawHeaders('');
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
      // Clipboard permissions may be denied
    }
  };

  const handleSubmit = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!body.trim()) return;
    onAnalyze({ subject, sender, body, rawHeaders });
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      handleSubmit();
    }
  };

  const handleCopyResult = async () => {
    if (!currentResult) return;
    const enriched = rehydratePredictionInsights(currentResult);
    const activeModules = (enriched.threatDetectors || [])
      .filter((m) => m.detected)
      .map((m) => `${m.label}: ${m.score}%`)
      .join(', ');
    const extractedUrlsSummary = (enriched.extractedUrlAnalyses || [])
      .map((u) => `${u.url} [${u.verdict} ${u.riskScore}%]`)
      .join('; ');
    const attachmentsSummary = (enriched.attachmentWarnings || [])
      .map((a) => `${a.filename} [${a.riskLevel}]`)
      .join('; ');

    const summaryText = `[Email Threat Analysis]
Classification: ${enriched.scanClassification || enriched.prediction} (${enriched.prediction})
Spam Risk Score: ${enriched.spamScore}%
Confidence: ${enriched.confidence}%
Primary Category: ${enriched.category}
Why Suspicious: ${enriched.explainableAi?.whySuspicious.join(' ') || enriched.explanation}
Specialized Detectors: ${activeModules || 'None'}
Extracted URLs: ${extractedUrlsSummary || 'None'}
Attachment Warnings: ${attachmentsSummary || 'None'}
Impersonation Risk: ${enriched.impersonationAnalysis?.detected ? `${enriched.impersonationAnalysis.spoofedTarget || enriched.impersonationAnalysis.impersonationType} (${enriched.impersonationAnalysis.score}%)` : 'None'}
Subject: ${enriched.inputSnapshot?.subject || '(No Subject)'}`;

    try {
      await navigator.clipboard.writeText(summaryText);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard write may be denied
    }
  };

  const handleExportPdf = () => {
    if (!currentResult) return;
    const enriched = rehydratePredictionInsights(currentResult);
    const { filename, recordCount } = generatePredictionPdfReport([enriched], {
      scopeLabel: `Email Scan: ${enriched.inputSnapshot.subject || 'Untitled'}`,
      filenamePrefix: 'cybershield_email_report',
    });
    onDownloadSuccess?.({ format: 'PDF', filename, recordCount });
  };

  const enrichedResult = currentResult ? rehydratePredictionInsights(currentResult) : null;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left Column: Input Form */}
        <div className="lg:col-span-6 xl:col-span-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xs p-5 space-y-5">
          <div className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 pb-3">
            <div>
              <h2 className="text-base font-bold text-slate-900 dark:text-white">Email Input Area</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Paste headers &amp; body or test a sample threat below.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setShowAdvancedInputs(!showAdvancedInputs)}
              className="text-xs text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white font-medium flex items-center gap-1 cursor-pointer"
            >
              {showAdvancedInputs ? 'Hide Headers' : 'Add Headers'}
              {showAdvancedInputs ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            </button>
          </div>

          {/* Sample Selectors */}
          <div>
            <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
              Test with Sample Emails:
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-1 gap-2 max-h-64 overflow-y-auto pr-1">
              {SAMPLE_EMAILS.map((sample) => {
                const isSelected = activeSampleId === sample.id;
                const isSpam = sample.expectedLabel === 'SPAM';
                return (
                  <button
                    key={sample.id}
                    type="button"
                    onClick={() => handleSelectSample(sample)}
                    className={`text-left p-2.5 rounded-lg border text-xs transition-all cursor-pointer ${
                      isSelected
                        ? 'border-indigo-500 bg-indigo-50/70 dark:bg-indigo-950/50 ring-1 ring-indigo-500'
                        : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 hover:bg-slate-50/80 dark:hover:bg-slate-800/60 bg-white dark:bg-slate-950/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 mb-0.5">
                      <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {sample.title}
                      </span>
                      <span
                        className={`text-[10px] font-bold shrink-0 ${
                          isSpam ? 'text-rose-700 dark:text-rose-400' : 'text-emerald-700 dark:text-emerald-400'
                        }`}
                      >
                        {sample.expectedLabel}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                      {sample.category} · {sample.sender}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {showAdvancedInputs && (
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-1 gap-3 pt-1">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                    Subject Line (Optional)
                  </label>
                  <input
                    type="text"
                    value={subject}
                    onChange={(e) => setSubject(e.target.value)}
                    placeholder="e.g. URGENT: Wire authorization required"
                    className="w-full text-xs px-3 py-2 border border-slate-200 dark:border-slate-700 rounded-lg bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                    Sender Address (Optional)
                  </label>
                  <input
                    type="text"
                    value={sender}
                    onChange={(e) => setSender(e.target.value)}
                    placeholder="e.g. security@unknown-domain.xyz"
                    className="w-full text-xs px-3 py-2 border border-slate-200 dark:border-slate-700 rounded-lg bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
                <div className="sm:col-span-2 xl:col-span-1">
                  <div className="flex items-center justify-between mb-1">
                    <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                      Raw Email Headers / Attachments (Optional)
                    </label>
                    <span className="text-[10px] text-slate-400 dark:text-slate-500">
                      SPF · DKIM · Reply-To · MIME
                    </span>
                  </div>
                  <textarea
                    value={rawHeaders}
                    onChange={(e) => setRawHeaders(e.target.value)}
                    rows={3}
                    placeholder={'From: "CEO" <ceo@corp-notice.xyz>\nReply-To: collector@gmail.com\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail'}
                    className="w-full text-[11px] font-mono p-2.5 border border-slate-200 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-indigo-500 leading-relaxed resize-y bg-slate-50/50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  />
                </div>
              </div>
            )}

            {/* Email Body Area */}
            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Email Body Content <span className="text-rose-500">*</span>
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
                    disabled={!body && !subject && !sender && !rawHeaders}
                    className="text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 disabled:opacity-40 flex items-center gap-1 cursor-pointer"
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
                rows={8}
                placeholder="Paste the full email text here (body, links, attachments, or disclaimer)..."
                className="w-full text-xs font-mono p-3 border border-slate-200 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-indigo-500 leading-relaxed resize-y bg-slate-50/50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />

              <div className="flex items-center justify-between text-[11px] text-slate-400 dark:text-slate-500 mt-1.5 px-0.5">
                <span className="font-mono tabular-nums">
                  {charCount} chars · {wordCount} words
                </span>
                <span className="hidden sm:inline">Ctrl+Enter to scan</span>
              </div>
            </div>

            {/* Custom Sensitivity Threshold */}
            <div className="bg-slate-50/90 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <SlidersHorizontal className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                  <label htmlFor="threshold-slider" className="text-xs font-bold text-slate-800 dark:text-slate-200">
                    Sensitivity Threshold
                  </label>
                </div>
                <span className="font-mono text-xs font-bold text-indigo-700 dark:text-indigo-300 tabular-nums">
                  {threshold.toFixed(2)} ({Math.round(threshold * 100)}%)
                </span>
              </div>

              <input
                id="threshold-slider"
                type="range"
                min="0.1"
                max="0.9"
                step="0.05"
                value={threshold}
                onChange={(e) => onThresholdChange(parseFloat(e.target.value))}
                className="w-full h-2 bg-slate-200 dark:bg-slate-800 rounded-lg appearance-none cursor-pointer accent-indigo-600"
              />

              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                {[
                  { label: 'Aggressive (0.30)', value: 0.3 },
                  { label: 'Balanced (0.45)', value: 0.45 },
                  { label: 'Conservative (0.70)', value: 0.7 },
                ].map((preset) => (
                  <button
                    key={preset.value}
                    type="button"
                    onClick={() => onThresholdChange(preset.value)}
                    className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer ${
                      threshold === preset.value
                        ? 'bg-indigo-600 text-white font-semibold'
                        : 'bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
            </div>

            <button
              type="submit"
              disabled={isLoading || !body.trim()}
              className="w-full sm:w-auto px-6 py-2.5 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700 text-white font-semibold text-sm rounded-lg shadow-sm disabled:opacity-50 disabled:cursor-not-allowed transition-all flex items-center justify-center gap-2 cursor-pointer"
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
          </form>
        </div>

        {/* Middle Column: Classification + Explainable AI + Threat Breakdown */}
        <div className="lg:col-span-6 xl:col-span-4 space-y-6">
          {enrichedResult ? (() => {
            const thresholdPercent = Math.round(threshold * 100);
            const effectiveIsSpam = enrichedResult.isManualOverride
              ? enrichedResult.prediction === 'SPAM'
              : enrichedResult.spamScore >= thresholdPercent;
            const effectivePrediction: 'SPAM' | 'NOT_SPAM' = effectiveIsSpam ? 'SPAM' : 'NOT_SPAM';

            const scoreSummary = {
              phishingScore: enrichedResult.riskFactors?.phishingRisk?.score ?? 0,
              financialScore: enrichedResult.riskFactors?.financialRisk?.score ?? 0,
              urgencyScore: enrichedResult.riskFactors?.urgencyRisk?.score ?? 0,
              structuralScore: enrichedResult.riskFactors?.structuralRisk?.score ?? 0,
            };
            const headerEval = enrichedResult.headerAnalysis!;
            const threatDetectors = enrichedResult.threatDetectors || [];
            const activeThreatCount = threatDetectors.filter((m) => m.detected).length;
            const categoryBreakdown = enrichedResult.categoryBreakdown || [];
            const activeBreakdownLabels = categoryBreakdown.filter((item) => item.detected);
            const attachmentWarnings = enrichedResult.attachmentWarnings || [];
            const impersonation = enrichedResult.impersonationAnalysis;
            const extractedUrls = enrichedResult.extractedUrlAnalyses || [];
            const explainableAi = enrichedResult.explainableAi;
            const confidenceAssessment = deriveConfidenceAssessment({
              spamScore: enrichedResult.spamScore,
              threshold,
              prediction: effectivePrediction,
              isManualOverride: enrichedResult.isManualOverride,
              riskFactors: scoreSummary,
            });

            const getThreatModuleIcon = (id: ThreatModuleId) => {
              switch (id) {
                case 'phishing':
                  return <KeyRound className="w-3.5 h-3.5" />;
                case 'fake_bank_payment':
                  return <Landmark className="w-3.5 h-3.5" />;
                case 'otp_scam':
                  return <Smartphone className="w-3.5 h-3.5" />;
                case 'lottery_prize':
                  return <Trophy className="w-3.5 h-3.5" />;
                case 'job_scam':
                  return <Briefcase className="w-3.5 h-3.5" />;
                case 'impersonation':
                  return <UserX className="w-3.5 h-3.5" />;
              }
            };

            const getAuthStatusTone = (status: string) => {
              switch (status) {
                case 'pass':
                  return 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-900';
                case 'fail':
                  return 'bg-rose-50 dark:bg-rose-950/40 text-rose-700 dark:text-rose-300 border-rose-200 dark:border-rose-900';
                case 'softfail':
                case 'none':
                  return 'bg-amber-50 dark:bg-amber-950/40 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-900';
                default:
                  return 'bg-slate-50 dark:bg-slate-800 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700';
              }
            };

            const getTagIcon = (tagName: string) => {
              switch (tagName) {
                case 'Phishing':
                  return <KeyRound className="w-3.5 h-3.5" />;
                case 'Fake Bank & Payment':
                  return <Landmark className="w-3.5 h-3.5" />;
                case 'OTP Scam':
                  return <Smartphone className="w-3.5 h-3.5" />;
                case 'Lottery & Prize':
                  return <Trophy className="w-3.5 h-3.5" />;
                case 'Job Scam':
                  return <Briefcase className="w-3.5 h-3.5" />;
                case 'Header Spoof':
                  return <Server className="w-3.5 h-3.5" />;
                case 'Impersonation':
                  return <UserX className="w-3.5 h-3.5" />;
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
                default:
                  return <Tag className="w-3.5 h-3.5" />;
              }
            };

            const getBreakdownBarColor = (tone: string, detected: boolean) => {
              if (!detected) return 'bg-slate-200 dark:bg-slate-700';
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

            const classificationLabel =
              enrichedResult.scanClassification || (effectiveIsSpam ? 'Spam' : 'Safe');

            return (
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xs overflow-hidden">
                {/* Verdict Header */}
                <div
                  className={`p-5 sm:p-6 border-b ${
                    effectiveIsSpam
                      ? 'bg-rose-50/70 dark:bg-rose-950/35 border-rose-100 dark:border-rose-900/70'
                      : 'bg-emerald-50/70 dark:bg-emerald-950/35 border-emerald-100 dark:border-emerald-900/70'
                  }`}
                >
                  <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-semibold">Classification Result</span>
                    <span className="font-mono tabular-nums">
                      {new Date(enrichedResult.timestamp).toLocaleTimeString([], {
                        hour: '2-digit',
                        minute: '2-digit',
                      })}
                    </span>
                  </div>

                  <div className="mt-3 flex items-center gap-3">
                    <div
                      className={`w-12 h-12 rounded-xl flex items-center justify-center shrink-0 text-white ${
                        effectiveIsSpam ? 'bg-rose-600' : 'bg-emerald-600'
                      }`}
                    >
                      {effectiveIsSpam ? (
                        <ShieldAlert className="w-7 h-7" />
                      ) : (
                        <ShieldCheck className="w-7 h-7" />
                      )}
                    </div>
                    <div className="min-w-0 flex-1">
                      <h3
                        className={`text-2xl font-extrabold tracking-tight ${
                          effectiveIsSpam
                            ? 'text-rose-700 dark:text-rose-400'
                            : 'text-emerald-700 dark:text-emerald-400'
                        }`}
                      >
                        {classificationLabel}
                      </h3>
                      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600 dark:text-slate-300 mt-0.5 tabular-nums">
                        <span className="font-semibold">{enrichedResult.category}</span>
                        <span aria-hidden="true">·</span>
                        <span className="inline-flex items-center gap-1 font-mono">
                          <Gauge className="w-3.5 h-3.5" />
                          {confidenceAssessment.level} ({confidenceAssessment.score}%)
                        </span>
                      </div>
                    </div>
                  </div>
                </div>

                {/* Body Sections */}
                <div className="p-5 sm:p-6 space-y-5">
                  {/* Emergency Contact & Email Alert Choice on Likely Spam */}
                  {effectiveIsSpam && onRequestEmergencyAlert && (
                    <div
                      role="region"
                      aria-label="Emergency contact and email alert options"
                      className="p-4 rounded-xl border border-rose-200 dark:border-rose-900 bg-rose-50/70 dark:bg-rose-950/35 space-y-3"
                    >
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                        <div className="text-xs text-rose-900 dark:text-rose-200">
                          <span className="font-bold">
                            Warning: {classificationLabel} detected ({confidenceAssessment.score}% confidence).
                          </span>{' '}
                          Choose whether to notify your emergency contact, send an alert email, or both.
                        </div>
                        {latestEmergencyLog && latestEmergencyLog.detectionId === enrichedResult.id && (
                          <div className="flex flex-wrap items-center gap-2 text-[11px] font-semibold">
                            {latestEmergencyLog.smsStatus !== 'not_requested' && (
                              <span className="inline-flex items-center gap-1">
                                {latestEmergencyLog.smsStatus === 'sent' ? (
                                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                                ) : latestEmergencyLog.smsStatus === 'failed' ? (
                                  <XCircle className="w-3.5 h-3.5 text-rose-600" />
                                ) : (
                                  <Clock className="w-3.5 h-3.5 text-amber-600" />
                                )}
                                <span>SMS: {latestEmergencyLog.smsStatus.replace('_', ' ')}</span>
                              </span>
                            )}
                            {latestEmergencyLog.emailStatus !== 'not_requested' && (
                              <span className="inline-flex items-center gap-1">
                                {latestEmergencyLog.emailStatus === 'sent' ? (
                                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                                ) : latestEmergencyLog.emailStatus === 'failed' ? (
                                  <XCircle className="w-3.5 h-3.5 text-rose-600" />
                                ) : (
                                  <Clock className="w-3.5 h-3.5 text-amber-600" />
                                )}
                                <span>Email: {latestEmergencyLog.emailStatus.replace('_', ' ')}</span>
                              </span>
                            )}
                          </div>
                        )}
                      </div>

                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          onClick={() => onRequestEmergencyAlert(enrichedResult, 'emergency_contact')}
                          className="min-h-[40px] px-3 py-1.5 rounded-lg border border-rose-300 dark:border-rose-700 bg-white dark:bg-slate-900 text-rose-700 dark:text-rose-300 text-xs font-semibold inline-flex items-center gap-1.5 hover:bg-rose-50 dark:hover:bg-rose-950/60 cursor-pointer"
                        >
                          <Phone className="w-3.5 h-3.5" />
                          <span>Alert Emergency Contact</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => onRequestEmergencyAlert(enrichedResult, 'email')}
                          className="min-h-[40px] px-3 py-1.5 rounded-lg border border-rose-300 dark:border-rose-700 bg-white dark:bg-slate-900 text-rose-700 dark:text-rose-300 text-xs font-semibold inline-flex items-center gap-1.5 hover:bg-rose-50 dark:hover:bg-rose-950/60 cursor-pointer"
                        >
                          <Mail className="w-3.5 h-3.5" />
                          <span>Send Email Notification</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => onRequestEmergencyAlert(enrichedResult, 'both')}
                          className="min-h-[40px] px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer"
                        >
                          <Send className="w-3.5 h-3.5" />
                          <span>Alert Both</span>
                        </button>
                      </div>
                    </div>
                  )}

                  {/* Threat Score Bar + Categories */}
                  <div>
                    <div className="flex items-baseline justify-between mb-2">
                      <span className="text-xs font-bold text-slate-700 dark:text-slate-300">
                        Threat Score
                      </span>
                      <div className="flex items-baseline gap-2">
                        <span className="text-2xl font-extrabold font-mono tabular-nums text-slate-900 dark:text-white">
                          {enrichedResult.spamScore}%
                        </span>
                        <span className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                          (Cut-off {thresholdPercent}%)
                        </span>
                      </div>
                    </div>

                    <div className="relative w-full h-3 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
                      <div
                        style={{ width: `${enrichedResult.spamScore}%` }}
                        className={`h-full transition-all duration-300 ${
                          effectiveIsSpam ? 'bg-rose-500' : 'bg-emerald-500'
                        }`}
                      />
                      <div
                        style={{ left: `${thresholdPercent}%` }}
                        className="absolute top-0 bottom-0 w-1 bg-slate-900 dark:bg-white -ml-0.5"
                      />
                    </div>

                    <div
                      data-testid="score-category-labels"
                      className="mt-3 pt-2.5 border-t border-slate-100 dark:border-slate-800 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs"
                    >
                      <span className="text-slate-500 dark:text-slate-400 font-semibold">
                        Categories:
                      </span>
                      {(activeBreakdownLabels.length > 0
                        ? activeBreakdownLabels
                        : [{ category: enrichedResult.category, score: enrichedResult.spamScore }]
                      ).map((item, idx) => (
                        <React.Fragment key={item.category}>
                          {idx > 0 && <span className="text-slate-300 dark:text-slate-700">·</span>}
                          <span className="inline-flex items-center gap-1 font-semibold text-slate-800 dark:text-slate-200 tabular-nums">
                            {getTagIcon(item.category)}
                            <span>{item.category}</span>
                            <span className="font-mono text-slate-500 dark:text-slate-400">
                              {item.score}%
                            </span>
                          </span>
                        </React.Fragment>
                      ))}
                    </div>
                  </div>

                  {/* EXPLAINABLE AI: "Why is this suspicious?" */}
                  {explainableAi && (
                    <section
                      aria-label="Explainable AI analysis"
                      className="border border-slate-200 dark:border-slate-800 rounded-xl p-4 bg-slate-50/70 dark:bg-slate-950/60 space-y-3"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <h4 className="text-xs font-bold text-slate-900 dark:text-white flex items-center gap-1.5">
                          <HelpCircle className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                          <span>{explainableAi.headline}</span>
                        </h4>
                        <span className="font-mono text-[11px] font-semibold text-indigo-600 dark:text-indigo-400 tabular-nums">
                          {explainableAi.riskScoreExplanation.split(':')[0]}
                        </span>
                      </div>

                      <ul className="space-y-1.5 text-xs text-slate-700 dark:text-slate-300 list-disc pl-4 leading-relaxed">
                        {explainableAi.whySuspicious.map((reason, i) => (
                          <li key={i}>{reason}</li>
                        ))}
                      </ul>

                      <div className="grid grid-cols-1 gap-2 pt-1 text-[11px]">
                        {explainableAi.suspiciousKeywords.length > 0 && (
                          <div className="text-slate-600 dark:text-slate-400">
                            <strong className="text-slate-800 dark:text-slate-200">Keywords: </strong>
                            <span className="font-mono">
                              {explainableAi.suspiciousKeywords.slice(0, 6).join(', ')}
                            </span>
                          </div>
                        )}
                        {explainableAi.senderTrustIndicators.length > 0 && (
                          <div className="text-slate-600 dark:text-slate-400">
                            <strong className="text-slate-800 dark:text-slate-200">Sender Trust: </strong>
                            {explainableAi.senderTrustIndicators.join(' · ')}
                          </div>
                        )}
                        {explainableAi.domainRiskIndicators.length > 0 && (
                          <div className="text-slate-600 dark:text-slate-400">
                            <strong className="text-slate-800 dark:text-slate-200">Domain Signals: </strong>
                            {explainableAi.domainRiskIndicators.slice(0, 3).join(' · ')}
                          </div>
                        )}
                      </div>

                      <div className="pt-2 border-t border-slate-200 dark:border-slate-800 text-[11px] text-slate-500 dark:text-slate-400 space-y-1">
                        <div>{explainableAi.riskScoreExplanation}</div>
                        <div>{explainableAi.confidenceExplanation}</div>
                      </div>
                    </section>
                  )}

                  {/* Attachment Threat Warnings */}
                  {attachmentWarnings.length > 0 && (
                    <div className="space-y-2" data-testid="attachment-threat-warnings">
                      <div className="flex items-center justify-between">
                        <h4 className="text-xs font-bold text-rose-700 dark:text-rose-400 uppercase tracking-wider flex items-center gap-1.5">
                          <Paperclip className="w-3.5 h-3.5" />
                          <span>Attachment Threat Warnings</span>
                        </h4>
                        <span className="font-mono text-[11px] text-rose-600 dark:text-rose-400 tabular-nums">
                          {attachmentWarnings.length} flagged
                        </span>
                      </div>
                      <div className="space-y-2">
                        {attachmentWarnings.map((att) => (
                          <div
                            key={att.filename}
                            className="p-3 rounded-lg border border-rose-200 dark:border-rose-900 bg-rose-50/70 dark:bg-rose-950/35 text-xs space-y-1"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-bold text-slate-900 dark:text-white truncate">
                                {att.filename}
                              </span>
                              <span className="font-mono text-[11px] font-bold text-rose-700 dark:text-rose-400 shrink-0 uppercase">
                                {att.riskLevel} · {att.extension}
                              </span>
                            </div>
                            <div className="text-[11px] text-rose-800 dark:text-rose-200">
                              {att.reason}
                            </div>
                            <div className="text-[11px] text-slate-600 dark:text-slate-400">
                              {att.recommendation}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Email Impersonation Detection */}
                  {impersonation && impersonation.detected && (
                    <div className="space-y-2" data-testid="email-impersonation-card">
                      <div className="flex items-center justify-between">
                        <h4 className="text-xs font-bold text-amber-800 dark:text-amber-300 uppercase tracking-wider flex items-center gap-1.5">
                          <UserX className="w-3.5 h-3.5" />
                          <span>Email Impersonation Detection</span>
                        </h4>
                        <span className="font-mono text-[11px] font-bold text-amber-700 dark:text-amber-400 tabular-nums">
                          {impersonation.score}% risk
                        </span>
                      </div>
                      <div className="p-3 rounded-lg border border-amber-200 dark:border-amber-900 bg-amber-50/70 dark:bg-amber-950/35 text-xs space-y-1.5">
                        <div className="font-semibold text-slate-900 dark:text-white">
                          Spoofed / Impersonated Target: {impersonation.spoofedTarget || impersonation.impersonationType}
                        </div>
                        <ul className="list-disc pl-4 space-y-0.5 text-[11px] text-slate-700 dark:text-slate-300">
                          {impersonation.indicators.map((ind, idx) => (
                            <li key={idx}>{ind}</li>
                          ))}
                        </ul>
                        <p className="text-[11px] font-medium text-amber-900 dark:text-amber-200">
                          {impersonation.recommendation}
                        </p>
                      </div>
                    </div>
                  )}

                  {/* Extracted Email URLs & Combined Detection */}
                  {extractedUrls.length > 0 && (
                    <div className="space-y-2" data-testid="extracted-email-urls">
                      <div className="flex items-center justify-between">
                        <h4 className="text-xs font-bold text-slate-900 dark:text-white uppercase tracking-wider flex items-center gap-1.5">
                          <Link2 className="w-3.5 h-3.5 text-indigo-600 dark:text-indigo-400" />
                          <span>Extracted URLs ({extractedUrls.length})</span>
                        </h4>
                        <span className="text-[11px] text-slate-500 dark:text-slate-400">
                          Linked to email score
                        </span>
                      </div>
                      <div className="divide-y divide-slate-100 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-950/50">
                        {extractedUrls.map((link) => (
                          <div key={link.url} className="p-2.5 space-y-1.5 text-xs">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                                {link.hostname || link.url}
                              </span>
                              <div className="flex items-center gap-2 shrink-0">
                                <span
                                  className={`font-mono tabular-nums font-bold text-[11px] ${
                                    link.verdict === 'MALICIOUS'
                                      ? 'text-rose-700 dark:text-rose-400'
                                      : link.verdict === 'SUSPICIOUS'
                                      ? 'text-amber-700 dark:text-amber-400'
                                      : 'text-emerald-700 dark:text-emerald-400'
                                  }`}
                                >
                                  {link.verdict} · {link.riskScore}%
                                </span>
                                {onInspectUrl && (
                                  <button
                                    type="button"
                                    onClick={() => onInspectUrl(link.url)}
                                    className="inline-flex items-center gap-0.5 text-[11px] font-semibold text-indigo-600 dark:text-indigo-400 hover:underline cursor-pointer"
                                  >
                                    <span>Inspect</span>
                                    <ArrowUpRight className="w-3 h-3" />
                                  </button>
                                )}
                              </div>
                            </div>
                            <div className="w-full h-1.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
                              <div
                                style={{ width: `${link.riskScore}%` }}
                                className={`h-full ${
                                  link.verdict === 'MALICIOUS'
                                    ? 'bg-rose-500'
                                    : link.verdict === 'SUSPICIOUS'
                                    ? 'bg-amber-500'
                                    : 'bg-emerald-500'
                                }`}
                              />
                            </div>
                            {link.detectedSignals.length > 0 && (
                              <div className="text-[10px] font-mono text-slate-500 dark:text-slate-400 truncate">
                                {link.detectedSignals.slice(0, 3).join(' · ')}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Specialized Threat Detectors */}
                  <div className="space-y-2 pt-1" data-testid="specialized-threat-detectors">
                    <div className="flex items-center justify-between">
                      <h4 className="text-xs font-bold text-slate-900 dark:text-white uppercase tracking-wider">
                        Specialized Threat Detectors
                      </h4>
                      <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                        {activeThreatCount} of {threatDetectors.length} flagged
                      </span>
                    </div>

                    <div className="divide-y divide-slate-100 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-950/40">
                      {threatDetectors.map((mod) => (
                        <div
                          key={mod.id}
                          className={`px-3 py-2.5 space-y-1.5 ${
                            mod.detected ? 'bg-rose-50/40 dark:bg-rose-950/20' : ''
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2 text-xs">
                            <div className="flex items-center gap-2 min-w-0">
                              <span
                                className={`shrink-0 ${
                                  mod.detected
                                    ? 'text-rose-600 dark:text-rose-400'
                                    : 'text-slate-400 dark:text-slate-500'
                                }`}
                              >
                                {getThreatModuleIcon(mod.id)}
                              </span>
                              <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                                {mod.label}
                              </span>
                            </div>
                            <div className="flex items-center gap-2 shrink-0">
                              <span
                                className={`text-[10px] font-bold uppercase ${
                                  mod.detected
                                    ? 'text-rose-700 dark:text-rose-400'
                                    : 'text-emerald-700 dark:text-emerald-400'
                                }`}
                              >
                                {mod.detected ? mod.riskLevel : 'clear'}
                              </span>
                              <span className="font-mono tabular-nums font-bold text-slate-800 dark:text-slate-200 w-9 text-right">
                                {mod.score}%
                              </span>
                            </div>
                          </div>

                          <div className="w-full h-1.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
                            <div
                              style={{ width: `${mod.score}%` }}
                              className={`h-full transition-all duration-300 ${
                                mod.detected
                                  ? mod.score >= 70
                                    ? 'bg-rose-600'
                                    : 'bg-amber-500'
                                  : 'bg-slate-300 dark:bg-slate-700'
                              }`}
                            />
                          </div>

                          {mod.detected && (
                            <p className="text-[11px] text-slate-600 dark:text-slate-400 leading-relaxed pt-0.5">
                              {mod.summary}
                            </p>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Email Header Analysis */}
                  <div className="space-y-2 pt-1" data-testid="email-header-analysis">
                    <div className="flex items-center justify-between">
                      <h4 className="text-xs font-bold text-slate-900 dark:text-white uppercase tracking-wider flex items-center gap-1.5">
                        <Server className="w-3.5 h-3.5 text-indigo-600 dark:text-indigo-400" />
                        <span>Header Authentication</span>
                      </h4>
                      <span
                        className={`text-[11px] font-mono tabular-nums font-bold ${
                          headerEval.headerRiskScore >= 40
                            ? 'text-rose-700 dark:text-rose-400'
                            : headerEval.headerRiskScore >= 20
                            ? 'text-amber-700 dark:text-amber-400'
                            : 'text-emerald-700 dark:text-emerald-400'
                        }`}
                      >
                        Header Risk: {headerEval.headerRiskScore}%
                      </span>
                    </div>

                    <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-950/40 divide-y divide-slate-100 dark:divide-slate-800 text-xs">
                      <div className="p-2.5 grid grid-cols-3 gap-2">
                        {(['spf', 'dkim', 'dmarc'] as const).map((mech) => {
                          const status = headerEval[mech];
                          return (
                            <div
                              key={mech}
                              className={`border rounded-md px-2 py-1 text-center ${getAuthStatusTone(
                                status
                              )}`}
                            >
                              <div className="text-[10px] font-bold uppercase opacity-75">{mech}</div>
                              <div className="font-mono text-xs font-bold uppercase">{status}</div>
                            </div>
                          );
                        })}
                      </div>
                      <div className="px-3 py-2 text-[11px] text-slate-600 dark:text-slate-400">
                        {headerEval.summary}
                      </div>
                    </div>
                  </div>

                  {/* Multi-Category Breakdown Matrix */}
                  <div className="space-y-2 pt-1">
                    <div className="flex items-center justify-between text-xs">
                      <h4 className="font-bold text-slate-900 dark:text-white uppercase tracking-wider">
                        Category Signal Matrix
                      </h4>
                      <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {activeBreakdownLabels.length} active
                      </span>
                    </div>
                    <div className="divide-y divide-slate-100 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-950/40">
                      {categoryBreakdown.map((item) => (
                        <div key={item.category} className="px-3 py-2 space-y-1">
                          <div className="flex items-center justify-between gap-2 text-xs">
                            <span className="inline-flex items-center gap-1.5 font-semibold text-slate-800 dark:text-slate-200">
                              {getTagIcon(item.category)}
                              <span>{item.category}</span>
                            </span>
                            <span className="font-mono tabular-nums font-bold text-slate-800 dark:text-slate-200">
                              {item.score}%
                            </span>
                          </div>
                          <div className="w-full h-1.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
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
                </div>

                {/* Actions Footer */}
                <div className="p-4 bg-slate-50 dark:bg-slate-950/60 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={handleExportPdf}
                    className="px-3 py-1.5 text-xs font-semibold text-white bg-indigo-600 hover:bg-indigo-700 rounded-lg transition-colors flex items-center gap-1.5 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>PDF Report</span>
                  </button>

                  {onAskAiAboutScan && (
                    <button
                      type="button"
                      onClick={() => onAskAiAboutScan(enrichedResult)}
                      className="px-3 py-1.5 text-xs font-semibold text-indigo-700 dark:text-indigo-300 bg-indigo-50 dark:bg-indigo-950/50 hover:bg-indigo-100 dark:hover:bg-indigo-900/60 border border-indigo-200 dark:border-indigo-800 rounded-lg transition-colors flex items-center gap-1.5 cursor-pointer"
                    >
                      <Bot className="w-3.5 h-3.5" />
                      <span>Ask AI</span>
                    </button>
                  )}

                  {onReportThreat && (
                    <button
                      type="button"
                      onClick={() => onReportThreat(enrichedResult)}
                      className="px-3 py-1.5 text-xs font-semibold text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-amber-950/40 hover:bg-amber-100 dark:hover:bg-amber-900/50 border border-amber-200 dark:border-amber-900 rounded-lg transition-colors flex items-center gap-1.5 cursor-pointer"
                    >
                      <Flag className="w-3.5 h-3.5" />
                      <span>Report</span>
                    </button>
                  )}

                  <button
                    type="button"
                    onClick={handleCopyResult}
                    className="px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors flex items-center gap-1.5 ml-auto cursor-pointer"
                  >
                    {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Clipboard className="w-3.5 h-3.5" />}
                    <span>{copied ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
              </div>
            );
          })() : (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-8 text-center shadow-xs">
              <div className="w-12 h-12 rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-400 mx-auto flex items-center justify-center mb-3">
                <FileText className="w-6 h-6" />
              </div>
              <h3 className="text-base font-bold text-slate-900 dark:text-white">
                Ready for Analysis
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-xs mx-auto mt-1 leading-relaxed">
                Paste any email or select a sample on the left, then click <strong className="text-slate-700 dark:text-slate-200">Analyze Email</strong> to see Explainable AI, extracted URLs, attachment alerts, and impersonation checks.
              </p>
            </div>
          )}
        </div>

        {/* Right Column: Dedicated Email Preview Side-Panel */}
        <div className="lg:col-span-12 xl:col-span-4 xl:sticky xl:top-6">
          <EmailPreviewPanel
            result={enrichedResult}
            draftSubject={subject}
            draftSender={sender}
            draftBody={body}
            draftRawHeaders={rawHeaders}
            onInspectUrl={onInspectUrl}
          />
        </div>
      </div>
    </div>
  );
};
