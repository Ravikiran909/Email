import React, { useEffect, useMemo, useState } from 'react';
import {
  FileText,
  Download,
  FileJson,
  Flag,
  CheckCircle2,
  XCircle,
  RotateCcw,
  Trash2,
  ShieldAlert,
  Clock,
  AlertTriangle,
  Loader2,
} from 'lucide-react';
import {
  PredictionResult,
  ThreatReportCategory,
  ThreatReportRecord,
  ThreatReportStatus,
} from '../types';
import { validateThreatReportInput } from '../firebase';
import { generatePredictionPdfReport } from '../services/pdfReportService';
import { rehydratePredictionInsights } from '../services/spamAnalysisService';

interface ReportsCenterProps {
  history: PredictionResult[];
  threatReports: ThreatReportRecord[];
  prefillReport?: {
    reportType: ThreatReportCategory;
    targetValue: string;
    subjectOrTitle: string;
  } | null;
  onClearPrefill?: () => void;
  onSubmitReport: (input: {
    reportType: ThreatReportCategory;
    targetValue: string;
    subjectOrTitle: string;
    description: string;
  }) => Promise<void>;
  onModerateReport: (id: string, status: ThreatReportStatus) => Promise<void>;
  onDeleteReport: (id: string) => Promise<void>;
  onDownloadSuccess?: (filename: string, format: 'CSV' | 'JSON' | 'PDF', count: number) => void;
}

type ExportScope = 'all' | 'threats' | 'emails' | 'urls';
type QueueFilter = 'ALL' | ThreatReportStatus;

export const ReportsCenter: React.FC<ReportsCenterProps> = ({
  history,
  threatReports,
  prefillReport,
  onClearPrefill,
  onSubmitReport,
  onModerateReport,
  onDeleteReport,
  onDownloadSuccess,
}) => {
  const [exportScope, setExportScope] = useState<ExportScope>('all');

  const [reportType, setReportType] = useState<ThreatReportCategory>('phishing_email');
  const [targetValue, setTargetValue] = useState('');
  const [subjectOrTitle, setSubjectOrTitle] = useState('');
  const [description, setDescription] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitSuccess, setSubmitSuccess] = useState(false);

  const [queueFilter, setQueueFilter] = useState<QueueFilter>('ALL');

  useEffect(() => {
    if (prefillReport) {
      setReportType(prefillReport.reportType);
      setTargetValue(prefillReport.targetValue);
      setSubjectOrTitle(prefillReport.subjectOrTitle);
      setDescription(
        `Submitted from scan inspector for verification (${prefillReport.reportType.replace('_', ' ')}).`
      );
      onClearPrefill?.();
    }
  }, [prefillReport, onClearPrefill]);

  const scopedHistory = useMemo(() => {
    return history.filter((item) => {
      const sub = item.inputSnapshot?.subject || '';
      const isUrl =
        item.id.startsWith('url-') ||
        item.id.startsWith('bulk-url-') ||
        sub.startsWith('URL Scan:') ||
        sub.startsWith('Bulk URL:');
      if (exportScope === 'threats') return item.prediction === 'SPAM';
      if (exportScope === 'urls') return isUrl;
      if (exportScope === 'emails') return !isUrl && !item.id.startsWith('qr-');
      return true;
    });
  }, [history, exportScope]);

  const liveValidation = useMemo(() => {
    if (!targetValue.trim() && !subjectOrTitle.trim() && !description.trim()) {
      return null;
    }
    return validateThreatReportInput({
      reportType,
      targetValue,
      subjectOrTitle,
      description,
    });
  }, [reportType, targetValue, subjectOrTitle, description]);

  const filteredReports = useMemo(() => {
    if (queueFilter === 'ALL') return threatReports;
    return threatReports.filter((r) => r.status === queueFilter);
  }, [threatReports, queueFilter]);

  const handleExportPdf = () => {
    if (scopedHistory.length === 0) return;
    const { filename, recordCount } = generatePredictionPdfReport(scopedHistory, {
      scopeLabel: `Security Audit Report (${exportScope.toUpperCase()})`,
      filenamePrefix: 'cybershield-security-audit',
    });
    onDownloadSuccess?.(filename, 'PDF', recordCount);
  };

  const handleExportCsv = () => {
    if (scopedHistory.length === 0) return;
    const escape = (v: string | number) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const headers = [
      'ID',
      'Timestamp',
      'Subject / Target',
      'Sender / Host',
      'Classification',
      'Category',
      'Score',
      'Confidence',
      'Explanation',
    ];
    const rows = scopedHistory.map((item) => {
      const hydrated = rehydratePredictionInsights(item);
      return [
        escape(item.id),
        escape(item.timestamp),
        escape(item.inputSnapshot.subject),
        escape(item.inputSnapshot.sender),
        escape(hydrated.scanClassification || item.prediction),
        escape(item.category),
        item.spamScore,
        item.confidence,
        escape(item.explanation),
      ].join(',');
    });
    const csv = [headers.join(','), ...rows].join('\n');
    const filename = `cybershield-security-report-${exportScope}.csv`;
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    onDownloadSuccess?.(filename, 'CSV', scopedHistory.length);
  };

  const handleExportJson = () => {
    if (scopedHistory.length === 0) return;
    const filename = `cybershield-security-report-${exportScope}.json`;
    const blob = new Blob([JSON.stringify(scopedHistory, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    onDownloadSuccess?.(filename, 'JSON', scopedHistory.length);
  };

  const handleFormSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError(null);
    setSubmitSuccess(false);

    if (!targetValue.trim() || !subjectOrTitle.trim()) {
      setSubmitError('Please provide both the suspicious target (email/URL/domain) and a title.');
      return;
    }

    setIsSubmitting(true);
    try {
      await onSubmitReport({
        reportType,
        targetValue: targetValue.trim(),
        subjectOrTitle: subjectOrTitle.trim(),
        description: description.trim() || 'Submitted via Threat Reporting Center.',
      });
      setTargetValue('');
      setSubjectOrTitle('');
      setDescription('');
      setSubmitSuccess(true);
      window.setTimeout(() => setSubmitSuccess(false), 3000);
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : 'Failed to submit threat report.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Card: Security Report Generator */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg bg-slate-900 dark:bg-cyan-500/15 border border-slate-800 dark:border-cyan-500/30 flex items-center justify-center text-white dark:text-cyan-400">
              <FileText className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                Security Report Generator
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Generate downloadable PDF, CSV, or JSON audit reports containing Explainable AI verdicts & extracted URL risks.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg">
              {(
                [
                  { id: 'all', label: 'All Scans' },
                  { id: 'threats', label: 'Threats Only' },
                  { id: 'emails', label: 'Emails' },
                  { id: 'urls', label: 'URLs' },
                ] as const
              ).map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => setExportScope(s.id)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                    exportScope === s.id
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {s.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-100 dark:border-slate-800">
          <span className="text-xs text-slate-600 dark:text-slate-400 font-mono tabular-nums">
            {scopedHistory.length} matching records ready for export
          </span>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={scopedHistory.length === 0}
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg disabled:opacity-40 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export CSV</span>
            </button>
            <button
              type="button"
              disabled={scopedHistory.length === 0}
              onClick={handleExportJson}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg disabled:opacity-40 cursor-pointer"
            >
              <FileJson className="w-3.5 h-3.5" />
              <span>Export JSON</span>
            </button>
            <button
              type="button"
              disabled={scopedHistory.length === 0}
              onClick={handleExportPdf}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-slate-900 dark:bg-cyan-600 hover:bg-slate-800 dark:hover:bg-cyan-500 rounded-lg disabled:opacity-40 cursor-pointer"
            >
              <FileText className="w-3.5 h-3.5" />
              <span>Download PDF Report</span>
            </button>
          </div>
        </div>
      </div>

      {/* Bottom Split: Submit Threat Report + Moderation Queue */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Submission Form */}
        <form
          onSubmit={handleFormSubmit}
          className="lg:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
        >
          <div className="flex items-center gap-2 border-b border-slate-100 dark:border-slate-800 pb-3">
            <Flag className="w-4 h-4 text-rose-500" />
            <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
              Submit Threat Report
            </h3>
          </div>

          <div className="space-y-3">
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                Threat Category
              </label>
              <select
                value={reportType}
                onChange={(e) => setReportType(e.target.value as ThreatReportCategory)}
                className="w-full px-3 py-2 text-xs bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-lg"
              >
                <option value="phishing_email">Phishing Email</option>
                <option value="spam_email">Spam Email</option>
                <option value="malicious_url">Malicious URL</option>
                <option value="suspicious_website">Suspicious Website</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                Target URL, Domain, or Sender Email
              </label>
              <input
                type="text"
                value={targetValue}
                onChange={(e) => setTargetValue(e.target.value)}
                placeholder="e.g., http://secure-login.paypa1.com or alert@fake.xyz"
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-lg"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                Subject or Incident Title
              </label>
              <input
                type="text"
                value={subjectOrTitle}
                onChange={(e) => setSubjectOrTitle(e.target.value)}
                placeholder="e.g., Fake PayPal account lock verification lure"
                className="w-full px-3 py-2 text-xs bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-lg"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                Observed Evidence / Notes
              </label>
              <textarea
                rows={3}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Describe spoofed sender headers, OTP/credential lure, or suspicious redirect..."
                className="w-full px-3 py-2 text-xs bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-lg"
              />
            </div>

            {liveValidation && (
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-700 dark:text-slate-200">
                    Automated Pre-Screening Score
                  </span>
                  <span className="font-mono tabular-nums font-bold text-cyan-600 dark:text-cyan-400">
                    {liveValidation.score}/100
                  </span>
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  {liveValidation.notes}
                </p>
              </div>
            )}

            {submitError && (
              <div className="p-2.5 rounded-lg bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 text-xs text-rose-700 dark:text-rose-300 flex items-center gap-2">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                <span>{submitError}</span>
              </div>
            )}

            {submitSuccess && (
              <div className="p-2.5 rounded-lg bg-emerald-50 dark:bg-emerald-950/60 border border-emerald-200 dark:border-emerald-800 text-xs text-emerald-700 dark:text-emerald-300 flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                <span>Threat report submitted to moderation queue.</span>
              </div>
            )}

            <button
              type="submit"
              disabled={isSubmitting}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-rose-600 hover:bg-rose-500 disabled:opacity-50 rounded-lg cursor-pointer"
            >
              {isSubmitting ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Flag className="w-3.5 h-3.5" />
              )}
              <span>Submit to Threat Queue</span>
            </button>
          </div>
        </form>

        {/* Moderation Queue */}
        <div className="lg:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 dark:border-slate-800 pb-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                Threat Moderation Queue ({filteredReports.length})
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Validate submitted threats, mark false positives, or archive resolved entries.
              </p>
            </div>

            <div className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg">
              {(
                [
                  { id: 'ALL', label: 'All' },
                  { id: 'pending_review', label: 'Pending' },
                  { id: 'verified_threat', label: 'Verified' },
                  { id: 'dismissed_false_positive', label: 'Dismissed' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setQueueFilter(tab.id)}
                  className={`px-2.5 py-1 text-[11px] font-medium rounded-md cursor-pointer ${
                    queueFilter === tab.id
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {filteredReports.length === 0 ? (
            <div className="py-12 text-center space-y-2">
              <ShieldAlert className="w-7 h-7 text-slate-400 mx-auto" />
              <p className="text-xs font-medium text-slate-700 dark:text-slate-300">
                No threat reports in this queue filter
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Submit a suspicious URL, website, or email using the form or click &quot;Report&quot; inside any scan.
              </p>
            </div>
          ) : (
            <div className="space-y-3 max-h-[540px] overflow-y-auto pr-1">
              {filteredReports.map((rep) => (
                <div
                  key={rep.id}
                  className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2.5"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="font-bold text-slate-900 dark:text-slate-100 truncate">
                          {rep.subjectOrTitle}
                        </span>
                        <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {rep.reportType.replace('_', ' ')}
                        </span>
                      </div>
                      <div className="text-xs font-mono text-cyan-700 dark:text-cyan-400 truncate mt-0.5">
                        {rep.targetValue}
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0 text-[11px] font-mono">
                      <span className="text-slate-600 dark:text-slate-300">
                        Pre-score {rep.autoValidationScore}%
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded border font-semibold ${
                          rep.status === 'verified_threat'
                            ? 'bg-rose-50 dark:bg-rose-950/60 text-rose-700 dark:text-rose-300 border-rose-200 dark:border-rose-800'
                            : rep.status === 'dismissed_false_positive'
                            ? 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-700'
                            : 'bg-amber-50 dark:bg-amber-950/60 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-800'
                        }`}
                      >
                        {rep.status === 'verified_threat'
                          ? 'Verified'
                          : rep.status === 'dismissed_false_positive'
                          ? 'Dismissed'
                          : 'Pending'}
                      </span>
                    </div>
                  </div>

                  <p className="text-xs text-slate-600 dark:text-slate-300">{rep.description}</p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    {rep.autoValidationNotes}
                  </p>

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-200/70 dark:border-slate-800 text-[11px]">
                    <span className="text-slate-400 flex items-center gap-1 font-mono">
                      <Clock className="w-3 h-3" />
                      {new Date(rep.createdAt).toLocaleString()}
                    </span>

                    <div className="flex flex-wrap items-center gap-2">
                      {rep.status !== 'verified_threat' && (
                        <button
                          type="button"
                          onClick={() => void onModerateReport(rep.id, 'verified_threat')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-600 hover:bg-rose-500 text-white font-semibold cursor-pointer"
                        >
                          <CheckCircle2 className="w-3 h-3" />
                          <span>Verify Threat</span>
                        </button>
                      )}
                      {rep.status !== 'dismissed_false_positive' && (
                        <button
                          type="button"
                          onClick={() =>
                            void onModerateReport(rep.id, 'dismissed_false_positive')
                          }
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 font-medium cursor-pointer"
                        >
                          <XCircle className="w-3 h-3" />
                          <span>False Positive</span>
                        </button>
                      )}
                      {rep.status !== 'pending_review' && (
                        <button
                          type="button"
                          onClick={() => void onModerateReport(rep.id, 'pending_review')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 font-medium cursor-pointer"
                        >
                          <RotateCcw className="w-3 h-3" />
                          <span>Reopen</span>
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => void onDeleteReport(rep.id)}
                        className="inline-flex items-center gap-1 px-2 py-1 text-slate-400 hover:text-rose-500 cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
