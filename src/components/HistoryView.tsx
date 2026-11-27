import React, { useState, useEffect } from 'react';
import {
  Download,
  Check,
  Search,
  Trash2,
  Mail,
  ChevronRight,
  ChevronDown,
  ChevronUp,
  FileSpreadsheet,
  FileJson,
  FileText,
  Clock,
  Copy,
  ExternalLink,
  Layers,
  X,
  RefreshCw,
  Flag,
  MoreVertical,
  RotateCcw,
} from 'lucide-react';
import { PredictionResult } from '../types';
import { generatePredictionPdfReport } from '../services/pdfReportService';

interface HistoryViewProps {
  history: PredictionResult[];
  onClearHistory: () => void;
  onSelectPrediction: (prediction: PredictionResult) => void;
  onReanalyzePrediction: (prediction: PredictionResult) => Promise<PredictionResult>;
  onToggleMisclassified: (id: string) => void;
  onDeleteRecord?: (id: string) => void;
  onNavigateToDetector: () => void;
  onDownloadSuccess?: (info: {
    format: 'CSV' | 'JSON' | 'PDF';
    filename: string;
    recordCount: number;
  }) => void;
}

export const HistoryView: React.FC<HistoryViewProps> = ({
  history,
  onClearHistory,
  onSelectPrediction,
  onReanalyzePrediction,
  onToggleMisclassified,
  onDeleteRecord,
  onNavigateToDetector,
  onDownloadSuccess,
}) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [filterType, setFilterType] = useState<'ALL' | 'SPAM' | 'NOT_SPAM'>('ALL');
  const [showClearConfirm, setShowClearConfirm] = useState(false);
  const [isDownloadModalOpen, setIsDownloadModalOpen] = useState(false);
  const [downloadScope, setDownloadScope] = useState<'all' | 'filtered' | 'selected'>('all');
  const [lastDownloadedFormat, setLastDownloadedFormat] = useState<'CSV' | 'JSON' | 'PDF' | null>(null);
  const [expandedIds, setExpandedIds] = useState<Set<string>>(new Set());
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [copiedBodyId, setCopiedBodyId] = useState<string | null>(null);
  const [reanalyzingId, setReanalyzingId] = useState<string | null>(null);
  const [justReanalyzedId, setJustReanalyzedId] = useState<string | null>(null);
  const [actionBanner, setActionBanner] = useState<{
    type: 'reanalyzed' | 'flagged' | 'deleted';
    message: string;
    targetId?: string;
    result?: PredictionResult;
  } | null>(null);
  const [contextMenu, setContextMenu] = useState<{
    item: PredictionResult;
    x: number;
    y: number;
  } | null>(null);

  const totalCount = history.length;
  const spamCount = history.filter((item) => item.prediction === 'SPAM').length;
  const legitCount = history.filter((item) => item.prediction === 'NOT_SPAM').length;

  useEffect(() => {
    if (!isDownloadModalOpen && !contextMenu) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setIsDownloadModalOpen(false);
        setContextMenu(null);
      }
    };
    const handleCloseContextMenu = () => setContextMenu(null);
    window.addEventListener('keydown', handleKeyDown);
    if (contextMenu) {
      window.addEventListener('click', handleCloseContextMenu);
      window.addEventListener('scroll', handleCloseContextMenu, true);
    }
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('click', handleCloseContextMenu);
      window.removeEventListener('scroll', handleCloseContextMenu, true);
    };
  }, [isDownloadModalOpen, contextMenu]);

  // Filtered records (by classification tab and search by sender, subject, status, category, or patterns)
  const filteredHistory = history.filter((item) => {
    const matchesFilter =
      filterType === 'ALL' ? true : item.prediction === filterType;
    const query = searchTerm.trim().toLowerCase();
    if (!query) return matchesFilter;

    const isSpam = item.prediction === 'SPAM';
    const matchesStatus = isSpam
      ? 'spam'.includes(query)
      : query === 'not spam' ||
        query === 'not_spam' ||
        query === 'not' ||
        ['safe', 'legitimate', 'ham'].some((keyword) => keyword.includes(query));

    const matchesSearch =
      item.inputSnapshot.subject.toLowerCase().includes(query) ||
      item.inputSnapshot.sender.toLowerCase().includes(query) ||
      item.inputSnapshot.body.toLowerCase().includes(query) ||
      matchesStatus ||
      (item.category && item.category.toLowerCase().includes(query)) ||
      item.detectedPatterns.some((p) => p.toLowerCase().includes(query));
    return matchesFilter && matchesSearch;
  });

  // Toggle expand/collapse for in-place inspection
  const toggleExpand = (id: string, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const handleToggleExpandAll = () => {
    if (expandedIds.size === filteredHistory.length && filteredHistory.length > 0) {
      setExpandedIds(new Set());
    } else {
      setExpandedIds(new Set(filteredHistory.map((item) => item.id)));
    }
  };

  const handleCopyBody = async (id: string, body: string, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    try {
      await navigator.clipboard.writeText(body);
      setCopiedBodyId(id);
      setTimeout(() => {
        setCopiedBodyId((curr) => (curr === id ? null : curr));
      }, 2000);
    } catch {
      // Clipboard permissions may be denied in some iframe environments
    }
  };

  const handleReanalyze = async (item: PredictionResult, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    setContextMenu(null);
    if (reanalyzingId) return;
    setReanalyzingId(item.id);
    try {
      const freshResult = await onReanalyzePrediction(item);
      setJustReanalyzedId(item.id);
      setActionBanner({
        type: 'reanalyzed',
        message: `Re-analyzed "${item.inputSnapshot.subject || 'Email'}" → ${
          freshResult.prediction === 'SPAM' ? 'SPAM' : 'NOT SPAM'
        } (${freshResult.spamScore}% risk)`,
        result: freshResult,
      });
      setTimeout(() => {
        setJustReanalyzedId((curr) => (curr === item.id ? null : curr));
      }, 2500);
    } finally {
      setReanalyzingId(null);
    }
  };

  const handleFlagMisclassified = (item: PredictionResult, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    setContextMenu(null);
    const nextStatus = item.prediction === 'SPAM' ? 'NOT SPAM' : 'SPAM';
    const baseOriginal = item.originalPrediction ?? item.prediction;
    const isReverting = item.isManualOverride && (item.prediction === 'SPAM' ? 'NOT_SPAM' : 'SPAM') === baseOriginal;
    onToggleMisclassified(item.id);
    setActionBanner({
      type: 'flagged',
      targetId: item.id,
      message: isReverting
        ? `Restored original classification (${baseOriginal === 'SPAM' ? 'SPAM' : 'NOT SPAM'}) for "${item.inputSnapshot.subject}"`
        : `Flagged as misclassified — manually overridden to ${nextStatus}`,
    });
  };

  const handleDelete = (item: PredictionResult, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    setContextMenu(null);
    if (onDeleteRecord) {
      onDeleteRecord(item.id);
      setActionBanner({
        type: 'deleted',
        message: `Removed "${item.inputSnapshot.subject || 'Email'}" from history.`,
      });
    }
  };

  const handleOpenContextMenu = (item: PredictionResult, e: React.MouseEvent) => {
    e.preventDefault();
    e.stopPropagation();
    const menuWidth = 245;
    const menuHeight = 290;
    const x = Math.min(e.clientX, window.innerWidth - menuWidth - 12);
    const y = Math.min(e.clientY, window.innerHeight - menuHeight - 12);
    setContextMenu({ item, x: Math.max(12, x), y: Math.max(12, y) });
  };

  // Prune stale selected IDs when history records are removed/cleared
  useEffect(() => {
    setSelectedIds((prev) => {
      if (prev.size === 0) return prev;
      const validIds = new Set(history.map((h) => h.id));
      const next = new Set(Array.from(prev).filter((id) => validIds.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [history]);

  const selectedRecords = history.filter((item) => selectedIds.has(item.id));
  const allVisibleSelected =
    filteredHistory.length > 0 && filteredHistory.every((item) => selectedIds.has(item.id));

  const toggleSelectRecord = (id: string, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const handleToggleSelectVisible = () => {
    if (allVisibleSelected) {
      setSelectedIds((prev) => {
        const next = new Set(prev);
        filteredHistory.forEach((item) => next.delete(item.id));
        return next;
      });
    } else {
      setSelectedIds((prev) => {
        const next = new Set(prev);
        filteredHistory.forEach((item) => next.add(item.id));
        return next;
      });
    }
  };

  const handleClearSelection = () => {
    setSelectedIds(new Set());
  };

  const resolveExportRecords = (): PredictionResult[] => {
    if (downloadScope === 'selected' && selectedRecords.length > 0) {
      return selectedRecords;
    }
    if (downloadScope === 'filtered' && filteredHistory.length > 0) {
      return filteredHistory;
    }
    return history;
  };

  const resolveScopeLabel = (): string => {
    if (downloadScope === 'selected' && selectedRecords.length > 0) {
      return `Selected Records (${selectedRecords.length})`;
    }
    if (downloadScope === 'filtered' && filteredHistory.length > 0) {
      return `Filtered View (${filteredHistory.length})`;
    }
    return `All Logged Records (${history.length})`;
  };

  const openDownloadModal = (preferredScope?: 'all' | 'filtered' | 'selected') => {
    if (preferredScope) {
      setDownloadScope(preferredScope);
    } else if (selectedRecords.length > 0) {
      setDownloadScope('selected');
    } else if (filteredHistory.length > 0 && filteredHistory.length < history.length) {
      setDownloadScope('filtered');
    } else {
      setDownloadScope('all');
    }
    setIsDownloadModalOpen(true);
  };

  // CSV Generator function (Blob-based)
  const handleDownloadCSV = (recordsToExport: PredictionResult[] = history) => {
    if (recordsToExport.length === 0) return;

    const headers = [
      'Record ID',
      'Timestamp (ISO)',
      'Local Date Time',
      'Classification',
      'Manual Override',
      'Original Classification',
      'Category (Sub-label)',
      'Category Description',
      'Spam Score (%)',
      'Confidence (%)',
      'Threshold Applied',
      'Subject',
      'Sender',
      'Detected Threat Signals',
      'Email Snippet',
    ];

    const escapeCSV = (val: string | number | undefined | null) => {
      if (val === undefined || val === null) return '""';
      const str = String(val).replace(/"/g, '""');
      return `"${str}"`;
    };

    const rows = recordsToExport.map((item) => {
      const d = new Date(item.timestamp);
      const thresholdVal = item.thresholdApplied !== undefined ? item.thresholdApplied : 0.45;
      const patterns = item.detectedPatterns.join('; ');

      return [
        escapeCSV(item.id),
        escapeCSV(item.timestamp),
        escapeCSV(d.toLocaleString()),
        escapeCSV(item.prediction),
        escapeCSV(item.isManualOverride ? 'YES' : 'NO'),
        escapeCSV(item.originalPrediction || item.prediction),
        escapeCSV(item.category || 'General'),
        escapeCSV(item.categoryDescription || ''),
        escapeCSV(item.spamScore),
        escapeCSV(item.confidence),
        escapeCSV(thresholdVal),
        escapeCSV(item.inputSnapshot.subject),
        escapeCSV(item.inputSnapshot.sender),
        escapeCSV(patterns),
        escapeCSV(item.inputSnapshot.snippet),
      ].join(',');
    });

    const csvContent = [headers.join(','), ...rows].join('\r\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const dateStr = new Date().toISOString().slice(0, 10);
    const filename = `email_spam_predictions_${dateStr}.csv`;
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setLastDownloadedFormat('CSV');
    setIsDownloadModalOpen(false);
    onDownloadSuccess?.({
      format: 'CSV',
      filename,
      recordCount: recordsToExport.length,
    });
    setTimeout(() => setLastDownloadedFormat(null), 2500);
  };

  // JSON Generator function (Blob-based)
  const handleDownloadJSON = (recordsToExport: PredictionResult[] = history) => {
    if (recordsToExport.length === 0) return;

    const exportSpamCount = recordsToExport.filter((r) => r.prediction === 'SPAM').length;
    const exportLegitCount = recordsToExport.filter((r) => r.prediction === 'NOT_SPAM').length;

    const payload = {
      exportedAt: new Date().toISOString(),
      appName: 'Email Spam Detection Using Machine Learning',
      totalRecords: recordsToExport.length,
      spamCount: exportSpamCount,
      legitimateCount: exportLegitCount,
      records: recordsToExport,
    };

    const jsonContent = JSON.stringify(payload, null, 2);
    const blob = new Blob([jsonContent], { type: 'application/json;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const dateStr = new Date().toISOString().slice(0, 10);
    const filename = `email_spam_predictions_${dateStr}.json`;
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setLastDownloadedFormat('JSON');
    setIsDownloadModalOpen(false);
    onDownloadSuccess?.({
      format: 'JSON',
      filename,
      recordCount: recordsToExport.length,
    });
    setTimeout(() => setLastDownloadedFormat(null), 2500);
  };

  // PDF Report Generator function (Client-side jsPDF)
  const handleDownloadPDF = (
    recordsToExport: PredictionResult[] = history,
    scopeLabel?: string
  ) => {
    if (recordsToExport.length === 0) return;

    const { filename, recordCount } = generatePredictionPdfReport(recordsToExport, {
      scopeLabel,
      filenamePrefix:
        recordsToExport.length === 1 ? 'email_spam_record' : 'email_spam_report',
    });

    setLastDownloadedFormat('PDF');
    setIsDownloadModalOpen(false);
    onDownloadSuccess?.({
      format: 'PDF',
      filename,
      recordCount,
    });
    setTimeout(() => setLastDownloadedFormat(null), 2500);
  };

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Header Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-slate-200 pb-5">
        <div>
          <div className="flex items-center gap-2">
            <Clock className="w-6 h-6 text-indigo-600" />
            <h1 className="text-2xl font-bold tracking-tight text-slate-900">
              Prediction History
            </h1>
          </div>
          <p className="text-sm text-slate-500 mt-1">
            Search, review, and download your logged email classification records.
          </p>
        </div>

        {totalCount > 0 && (
          <div className="flex flex-wrap items-center gap-2.5">
            {/* Primary Download Button (Opens Format Modal) */}
            <button
              onClick={() => openDownloadModal()}
              className={`flex items-center gap-1.5 px-4 py-2 text-xs font-bold rounded-lg shadow-2xs transition-all cursor-pointer ${
                lastDownloadedFormat
                  ? 'bg-emerald-600 text-white'
                  : 'bg-gradient-to-r from-blue-600 to-purple-600 hover:from-blue-700 hover:to-purple-700 text-white active:scale-98'
              }`}
              title="Download prediction history as PDF, JSON, or CSV"
            >
              {lastDownloadedFormat ? (
                <>
                  <Check className="w-3.5 h-3.5 text-white" />
                  <span>{lastDownloadedFormat} Downloaded!</span>
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5" />
                  <span>Download</span>
                </>
              )}
            </button>

            {/* Clear History */}
            {showClearConfirm ? (
              <div className="flex items-center gap-1.5 bg-red-50 border border-red-200 px-3 py-1.5 rounded-lg text-xs">
                <span className="text-red-700 font-medium">Clear all {totalCount}?</span>
                <button
                  onClick={() => {
                    onClearHistory();
                    setShowClearConfirm(false);
                  }}
                  className="px-2 py-1 bg-red-600 text-white rounded font-medium hover:bg-red-700"
                >
                  Yes
                </button>
                <button
                  onClick={() => setShowClearConfirm(false)}
                  className="px-2 py-1 bg-white border border-slate-200 text-slate-600 rounded"
                >
                  No
                </button>
              </div>
            ) : (
              <button
                onClick={() => setShowClearConfirm(true)}
                className="flex items-center gap-1 px-3 py-2 text-xs font-medium text-slate-600 hover:text-red-600 hover:bg-red-50 border border-slate-200 rounded-lg transition-colors ml-1"
                title="Clear all records"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>Clear</span>
              </button>
            )}
          </div>
        )}
      </div>

      {/* Offline Record-Keeping Export Card */}
      {totalCount > 0 && (
        <div className="bg-gradient-to-r from-blue-50/70 via-indigo-50/70 to-purple-50/70 border border-indigo-100 rounded-xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-5">
          <div className="flex items-start gap-3">
            <div className="p-2.5 bg-white border border-indigo-200 rounded-xl text-indigo-700 shadow-xs shrink-0">
              <Download className="w-6 h-6" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-bold text-slate-900">
                  Offline Record-Keeping & Export
                </span>
                <span className="text-xs font-mono font-semibold px-2 py-0.5 rounded bg-indigo-100 text-indigo-800 tabular-nums">
                  {totalCount} Record{totalCount !== 1 ? 's' : ''}
                </span>
              </div>
              <p className="text-xs text-slate-600 mt-1 max-w-xl leading-relaxed">
                Download your analyzed email records, classification verdicts (SPAM vs NOT SPAM), automated categories, probability scores, and threat signals as formatted PDF audit reports, CSV spreadsheets, or JSON data.
              </p>
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500 mt-2">
                <span className="font-semibold text-slate-700">Supported Formats:</span>
                <span className="font-mono bg-white/90 text-rose-700 font-semibold px-2 py-0.5 rounded border border-rose-200">
                  PDF (Executive Report)
                </span>
                <span className="font-mono bg-white/90 text-indigo-700 font-semibold px-2 py-0.5 rounded border border-indigo-200">
                  CSV (Spreadsheets)
                </span>
                <span className="font-mono bg-white/90 text-purple-700 font-semibold px-2 py-0.5 rounded border border-purple-200">
                  JSON (Structured Data)
                </span>
              </div>
            </div>
          </div>

          <div className="flex items-center shrink-0">
            <button
              onClick={() => openDownloadModal()}
              className="w-full sm:w-auto flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-bold rounded-lg shadow-xs transition-colors bg-indigo-600 hover:bg-indigo-700 text-white cursor-pointer"
            >
              <Download className="w-4 h-4" />
              <span>Download History</span>
            </button>
          </div>
        </div>
      )}

      {/* Main Records Container */}
      <div className="bg-white border border-slate-200 rounded-xl shadow-xs overflow-hidden">
        {/* Controls Bar: Search & Filter Tabs */}
        <div className="p-4 sm:p-5 border-b border-slate-200 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="flex items-center gap-3">
            <h2 className="text-base font-bold text-slate-900">
              Classification Log
            </h2>
            <span className="text-xs text-slate-500 font-mono tabular-nums">
              ({filteredHistory.length} of {totalCount} records)
            </span>
          </div>

          <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
            {/* Search Bar Input */}
            <div className="relative flex-1 sm:flex-initial">
              <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none" />
              <input
                type="text"
                aria-label="Search analysis history by sender, subject line, or classification status"
                placeholder="Search sender, subject, or status..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="pl-9 pr-8 py-1.5 text-xs border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-indigo-500 w-full sm:w-72 bg-slate-50/50 focus:bg-white transition-colors"
              />
              {searchTerm && (
                <button
                  type="button"
                  onClick={() => setSearchTerm('')}
                  className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 text-slate-400 hover:text-slate-600 rounded"
                  title="Clear search"
                  aria-label="Clear search"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>

            {/* Filter Tabs */}
            <div className="flex items-center bg-slate-100 p-1 rounded-lg">
              <button
                onClick={() => setFilterType('ALL')}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors ${
                  filterType === 'ALL'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                All ({totalCount})
              </button>
              <button
                onClick={() => setFilterType('SPAM')}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors ${
                  filterType === 'SPAM'
                    ? 'bg-white text-rose-700 shadow-xs font-semibold'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Spam ({spamCount})
              </button>
              <button
                onClick={() => setFilterType('NOT_SPAM')}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors ${
                  filterType === 'NOT_SPAM'
                    ? 'bg-white text-emerald-700 shadow-xs font-semibold'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Safe ({legitCount})
              </button>
            </div>

            {totalCount > 0 && (
              <div className="flex items-center gap-1.5 shrink-0">
                {filteredHistory.length > 0 && (
                  <>
                    <button
                      type="button"
                      onClick={handleToggleSelectVisible}
                      className={`flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold border rounded-lg shadow-2xs transition-colors cursor-pointer ${
                        allVisibleSelected
                          ? 'bg-indigo-600 text-white border-indigo-600'
                          : 'bg-white text-slate-700 hover:bg-slate-50 border-slate-200'
                      }`}
                      title={
                        allVisibleSelected
                          ? 'Deselect visible records'
                          : 'Select all records in the current view'
                      }
                    >
                      <Check className="w-3.5 h-3.5" />
                      <span className="hidden sm:inline">
                        {allVisibleSelected ? 'Deselect View' : 'Select View'}
                      </span>
                    </button>

                    <button
                      onClick={handleToggleExpandAll}
                      className="flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold text-slate-700 bg-white hover:bg-slate-50 border border-slate-200 rounded-lg shadow-2xs transition-colors"
                      title={expandedIds.size === filteredHistory.length ? 'Collapse all records' : 'Expand all records to inspect full email content'}
                    >
                      <Layers className="w-3.5 h-3.5 text-indigo-600" />
                      <span className="hidden sm:inline">
                        {expandedIds.size === filteredHistory.length && filteredHistory.length > 0
                          ? 'Collapse All'
                          : 'Expand All'}
                      </span>
                    </button>
                  </>
                )}
                <button
                  onClick={() => openDownloadModal()}
                  className="hidden sm:flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold text-indigo-700 bg-indigo-50/70 hover:bg-indigo-100 border border-indigo-200 rounded-lg shadow-2xs transition-colors cursor-pointer"
                  title="Choose PDF, JSON, or CSV format to download"
                >
                  <Download className="w-3.5 h-3.5 text-indigo-600" />
                  <span>Download</span>
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Selected Records Action Bar */}
        {selectedRecords.length > 0 && (
          <div className="px-4 sm:px-6 py-2.5 bg-slate-900 text-white border-b border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex items-center gap-2 font-medium">
              <span className="inline-flex items-center justify-center px-2 py-0.5 rounded bg-indigo-500 text-white font-mono font-bold tabular-nums">
                {selectedRecords.length}
              </span>
              <span>
                record{selectedRecords.length === 1 ? '' : 's'} selected for export
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() =>
                  handleDownloadPDF(
                    selectedRecords,
                    `Selected Records (${selectedRecords.length})`
                  )
                }
                className="flex items-center gap-1.5 px-3 py-1.5 bg-rose-600 hover:bg-rose-500 text-white rounded-md font-semibold transition-colors cursor-pointer"
              >
                <FileText className="w-3.5 h-3.5" />
                <span>Export Selected PDF</span>
              </button>
              <button
                type="button"
                onClick={() => openDownloadModal('selected')}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 rounded-md font-semibold transition-colors cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Other Formats</span>
              </button>
              <button
                type="button"
                onClick={handleClearSelection}
                className="px-2.5 py-1.5 text-slate-300 hover:text-white rounded-md hover:bg-slate-800 transition-colors cursor-pointer"
              >
                Clear
              </button>
            </div>
          </div>
        )}

        {/* Action Feedback Banner (Re-analyze / Flag Override) */}
        {actionBanner && (
          <div className="px-4 sm:px-6 py-2.5 bg-indigo-50/80 border-b border-indigo-100 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 text-indigo-900 font-medium">
              <Check className="w-3.5 h-3.5 text-indigo-600 shrink-0" />
              <span>{actionBanner.message}</span>
            </div>
            <div className="flex items-center gap-2">
              {actionBanner.type === 'reanalyzed' && actionBanner.result && (
                <button
                  type="button"
                  onClick={() => onSelectPrediction(actionBanner.result!)}
                  className="px-2.5 py-1 bg-indigo-600 text-white rounded-md font-semibold hover:bg-indigo-700 transition-colors"
                >
                  View Result
                </button>
              )}
              {actionBanner.type === 'flagged' && actionBanner.targetId && (
                <button
                  type="button"
                  onClick={() => {
                    onToggleMisclassified(actionBanner.targetId!);
                    setActionBanner(null);
                  }}
                  className="px-2.5 py-1 bg-white border border-indigo-200 text-indigo-700 rounded-md font-semibold hover:bg-indigo-100 transition-colors"
                >
                  Undo
                </button>
              )}
              <button
                type="button"
                onClick={() => setActionBanner(null)}
                className="p-1 text-slate-400 hover:text-slate-700 rounded"
                aria-label="Dismiss notification"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}

        {/* Records List or Empty State */}
        {totalCount === 0 ? (
          <div className="text-center py-16 px-4">
            <div className="w-12 h-12 rounded-xl bg-indigo-50 text-indigo-600 mx-auto flex items-center justify-center mb-3">
              <Mail className="w-6 h-6" />
            </div>
            <h3 className="text-base font-semibold text-slate-900">
              No Analyzed Emails in History
            </h3>
            <p className="text-sm text-slate-500 max-w-md mx-auto mt-1 mb-5">
              Submit your first email or test with preloaded sample emails to start recording classification logs and generating downloadable PDF, CSV & JSON exports.
            </p>
            <button
              onClick={onNavigateToDetector}
              className="inline-flex items-center gap-2 px-4 py-2 bg-indigo-600 text-white rounded-lg text-sm font-medium hover:bg-indigo-700 transition-colors shadow-xs"
            >
              Go to Email Analyzer
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        ) : filteredHistory.length === 0 ? (
          <div className="text-center py-12 px-4 space-y-3">
            <p className="text-slate-500 text-sm">
              No classifications match your search or filter criteria.
            </p>
            {(searchTerm || filterType !== 'ALL') && (
              <button
                type="button"
                onClick={() => {
                  setSearchTerm('');
                  setFilterType('ALL');
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-indigo-600 bg-indigo-50 hover:bg-indigo-100 rounded-lg transition-colors"
              >
                Reset Search & Filters
              </button>
            )}
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {filteredHistory.map((item) => {
              const isSpam = item.prediction === 'SPAM';
              const isExpanded = expandedIds.has(item.id);
              const isSelected = selectedIds.has(item.id);
              const isReanalyzing = reanalyzingId === item.id;
              const isJustReanalyzed = justReanalyzedId === item.id;
              const formattedDate = new Date(item.timestamp).toLocaleString([], {
                month: 'short',
                day: 'numeric',
                hour: '2-digit',
                minute: '2-digit',
              });

              return (
                <div
                  key={item.id}
                  onContextMenu={(e) => handleOpenContextMenu(item, e)}
                  className={`transition-colors ${
                    isSelected
                      ? 'bg-indigo-50/40'
                      : isExpanded
                      ? 'bg-indigo-50/20'
                      : 'hover:bg-slate-50/80'
                  }`}
                >
                  {/* Clickable Header Row: expands/collapses inline */}
                  <div
                    onClick={() => toggleExpand(item.id)}
                    className="p-4 sm:px-6 cursor-pointer flex flex-col sm:flex-row sm:items-center justify-between gap-3 group"
                    role="button"
                    tabIndex={0}
                    aria-expanded={isExpanded}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        toggleExpand(item.id);
                      }
                    }}
                  >
                    <div className="flex items-start gap-3 min-w-0 flex-1">
                      <button
                        type="button"
                        onClick={(e) => toggleSelectRecord(item.id, e)}
                        aria-label={`Select record ${item.inputSnapshot.subject || item.id}`}
                        aria-pressed={isSelected}
                        className={`mt-1 w-4 h-4 rounded border flex items-center justify-center shrink-0 transition-colors cursor-pointer ${
                          isSelected
                            ? 'bg-indigo-600 border-indigo-600 text-white'
                            : 'bg-white border-slate-300 text-transparent hover:border-indigo-400'
                        }`}
                      >
                        <Check className="w-3 h-3" />
                      </button>

                      <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 mb-1">
                        <span className="font-mono tabular-nums text-slate-500 font-medium">
                          {formattedDate}
                        </span>
                        <span>·</span>
                        <span className="truncate max-w-[200px] sm:max-w-xs font-semibold text-slate-700">
                          {item.inputSnapshot.sender}
                        </span>
                        {item.category && (
                          <>
                            <span>·</span>
                            <span
                              className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold border ${
                                isSpam
                                  ? 'bg-rose-50 text-rose-700 border-rose-200'
                                  : 'bg-slate-100 text-slate-700 border-slate-200'
                              }`}
                            >
                              {item.category}
                            </span>
                          </>
                        )}
                        {item.thresholdApplied !== undefined && (
                          <>
                            <span>·</span>
                            <span className="text-[11px] text-indigo-600 font-mono">
                              Threshold: {item.thresholdApplied.toFixed(2)}
                            </span>
                          </>
                        )}
                        {item.isManualOverride && (
                          <>
                            <span>·</span>
                            <span
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-amber-50 text-amber-800 border border-amber-200"
                              title={`Manually overridden from ${
                                item.originalPrediction === 'SPAM' ? 'SPAM' : 'NOT SPAM'
                              }`}
                            >
                              <Flag className="w-2.5 h-2.5" />
                              Override (was {item.originalPrediction === 'SPAM' ? 'SPAM' : 'NOT SPAM'})
                            </span>
                          </>
                        )}
                      </div>

                      <h4 className="text-sm font-bold text-slate-900 group-hover:text-indigo-600 transition-colors truncate flex items-center gap-2">
                        <span>{item.inputSnapshot.subject}</span>
                        <span className="text-[11px] font-normal text-indigo-600 group-hover:underline">
                          {isExpanded ? '(click to collapse)' : '(click to view full email)'}
                        </span>
                      </h4>

                      {!isExpanded && (
                        <p className="text-xs text-slate-500 line-clamp-1 mt-0.5">
                          {item.inputSnapshot.snippet}
                        </p>
                      )}

                      {!isExpanded && item.detectedPatterns.length > 0 && (
                        <div className="flex flex-wrap gap-1.5 mt-2">
                          {item.detectedPatterns.slice(0, 3).map((pat, pidx) => (
                            <span
                              key={pidx}
                              className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-100 text-slate-600"
                            >
                              {pat}
                            </span>
                          ))}
                          {item.detectedPatterns.length > 3 && (
                            <span className="text-[10px] text-slate-400 font-mono">
                              +{item.detectedPatterns.length - 3} more
                            </span>
                          )}
                        </div>
                      )}
                      </div>
                    </div>

                    <div className="flex items-center gap-3 shrink-0 justify-between sm:justify-end">
                      {/* Score display */}
                      <div className="text-right">
                        <div className="text-[11px] font-medium text-slate-500">
                          Spam Risk
                        </div>
                        <div className="font-mono font-extrabold text-base tabular-nums text-slate-900">
                          {item.spamScore}%
                        </div>
                      </div>

                      {/* Verdict Label */}
                      <div className="w-24 text-right">
                        <span
                          className={`inline-block text-xs font-bold px-2.5 py-1 rounded-md ${
                            isSpam
                              ? 'bg-rose-100 text-rose-700'
                              : 'bg-emerald-100 text-emerald-700'
                          }`}
                        >
                          {isSpam ? 'SPAM' : 'NOT SPAM'}
                        </span>
                      </div>

                      {/* Quick Action Buttons */}
                      <div
                        className="flex items-center gap-1 border-l border-slate-200 pl-2.5"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          onClick={(e) => handleReanalyze(item, e)}
                          disabled={isReanalyzing}
                          className={`flex items-center gap-1 px-2 py-1.5 rounded-lg border text-[11px] font-semibold transition-all cursor-pointer ${
                            isJustReanalyzed
                              ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                              : 'bg-white text-slate-600 border-slate-200 hover:text-indigo-700 hover:border-indigo-300 hover:bg-indigo-50/60'
                          } disabled:opacity-50`}
                          title="Re-analyze this email through the detector"
                          aria-label="Re-analyze email"
                        >
                          {isJustReanalyzed ? (
                            <Check className="w-3.5 h-3.5 text-emerald-600" />
                          ) : (
                            <RefreshCw
                              className={`w-3.5 h-3.5 ${isReanalyzing ? 'animate-spin text-indigo-600' : ''}`}
                            />
                          )}
                          <span className="hidden lg:inline">
                            {isReanalyzing ? 'Running...' : isJustReanalyzed ? 'Done' : 'Re-analyze'}
                          </span>
                        </button>

                        <button
                          type="button"
                          onClick={(e) => handleFlagMisclassified(item, e)}
                          className={`flex items-center gap-1 px-2 py-1.5 rounded-lg border text-[11px] font-semibold transition-all cursor-pointer ${
                            item.isManualOverride
                              ? 'bg-amber-50 text-amber-800 border-amber-300 hover:bg-amber-100'
                              : 'bg-white text-slate-600 border-slate-200 hover:text-amber-700 hover:border-amber-300 hover:bg-amber-50/70'
                          }`}
                          title={
                            item.isManualOverride
                              ? `Revert manual override (was ${
                                  item.originalPrediction === 'SPAM' ? 'SPAM' : 'NOT SPAM'
                                })`
                              : `Flag as misclassified & override to ${isSpam ? 'NOT SPAM' : 'SPAM'}`
                          }
                          aria-label={
                            item.isManualOverride ? 'Revert misclassified flag' : 'Flag as misclassified'
                          }
                        >
                          {item.isManualOverride ? (
                            <RotateCcw className="w-3.5 h-3.5 text-amber-700" />
                          ) : (
                            <Flag className="w-3.5 h-3.5" />
                          )}
                          <span className="hidden xl:inline">
                            {item.isManualOverride ? 'Revert' : 'Flag'}
                          </span>
                        </button>

                        {/* Context Menu Button */}
                        <button
                          type="button"
                          onClick={(e) => handleOpenContextMenu(item, e)}
                          className="p-1.5 rounded-lg border border-slate-200 bg-white text-slate-500 hover:text-slate-900 hover:bg-slate-100 transition-colors cursor-pointer"
                          title="More quick actions (right-click row anytime)"
                          aria-label="Open quick actions menu"
                        >
                          <MoreVertical className="w-3.5 h-3.5" />
                        </button>

                        {/* Expand / Collapse Indicator Button */}
                        <button
                          type="button"
                          onClick={(e) => toggleExpand(item.id, e)}
                          className={`p-1.5 rounded-lg border transition-all cursor-pointer ${
                            isExpanded
                              ? 'bg-indigo-600 text-white border-indigo-600 shadow-2xs'
                              : 'bg-white text-slate-400 border-slate-200 group-hover:text-indigo-600 group-hover:border-indigo-300'
                          }`}
                          title={isExpanded ? 'Collapse email content' : 'Expand full email content'}
                        >
                          {isExpanded ? (
                            <ChevronUp className="w-4 h-4" />
                          ) : (
                            <ChevronDown className="w-4 h-4" />
                          )}
                        </button>
                      </div>
                    </div>
                  </div>

                  {/* Expanded Full Email View (in-place inspection without leaving page) */}
                  {isExpanded && (
                    <div
                      onClick={(e) => e.stopPropagation()}
                      className="border-t border-slate-200/80 bg-slate-50/70 p-4 sm:p-6 space-y-4 cursor-default"
                    >
                      {/* Quick Meta & Actions Bar */}
                      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 bg-white border border-slate-200 rounded-xl p-3.5 shadow-2xs">
                        <div className="space-y-1 min-w-0 flex-1">
                          <div className="text-xs text-slate-600">
                            <span className="font-semibold text-slate-800">Sender / From:</span>{' '}
                            <span className="font-mono text-slate-700">{item.inputSnapshot.sender}</span>
                          </div>
                          <div className="text-xs font-bold text-slate-900">
                            <span className="font-semibold text-slate-800">Subject:</span>{' '}
                            {item.inputSnapshot.subject}
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center gap-2 shrink-0">
                          <button
                            type="button"
                            onClick={(e) => handleReanalyze(item, e)}
                            disabled={isReanalyzing}
                            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white hover:bg-indigo-50 text-indigo-700 border border-indigo-200 rounded-lg shadow-2xs transition-colors cursor-pointer disabled:opacity-50"
                            title="Run this email through the spam detector again"
                          >
                            <RefreshCw className={`w-3.5 h-3.5 ${isReanalyzing ? 'animate-spin' : ''}`} />
                            <span>{isReanalyzing ? 'Re-analyzing...' : 'Re-analyze'}</span>
                          </button>

                          <button
                            type="button"
                            onClick={(e) => handleFlagMisclassified(item, e)}
                            className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border rounded-lg shadow-2xs transition-colors cursor-pointer ${
                              item.isManualOverride
                                ? 'bg-amber-50 hover:bg-amber-100 text-amber-800 border-amber-300'
                                : 'bg-white hover:bg-amber-50 text-slate-700 hover:text-amber-800 border-slate-200 hover:border-amber-300'
                            }`}
                            title="Manually override classification status"
                          >
                            {item.isManualOverride ? (
                              <>
                                <RotateCcw className="w-3.5 h-3.5" />
                                <span>Revert Override</span>
                              </>
                            ) : (
                              <>
                                <Flag className="w-3.5 h-3.5" />
                                <span>Flag Misclassified</span>
                              </>
                            )}
                          </button>

                          <button
                            onClick={(e) => handleCopyBody(item.id, item.inputSnapshot.body, e)}
                            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 rounded-lg shadow-2xs transition-colors cursor-pointer"
                            title="Copy full email text to clipboard"
                          >
                            {copiedBodyId === item.id ? (
                              <>
                                <Check className="w-3.5 h-3.5 text-emerald-600" />
                                <span className="text-emerald-700 font-semibold">Copied!</span>
                              </>
                            ) : (
                              <>
                                <Copy className="w-3.5 h-3.5 text-slate-500" />
                                <span>Copy Body</span>
                              </>
                            )}
                          </button>

                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleDownloadPDF([item], `Single Record: ${item.inputSnapshot.subject || item.id}`);
                            }}
                            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white hover:bg-rose-50 text-rose-700 border border-rose-200 rounded-lg shadow-2xs transition-colors cursor-pointer"
                            title="Export this record as a formatted PDF report"
                          >
                            <FileText className="w-3.5 h-3.5" />
                            <span>Export PDF</span>
                          </button>

                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              onSelectPrediction(item);
                            }}
                            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white rounded-lg shadow-2xs transition-colors cursor-pointer"
                            title="Open this email inside the interactive Email Analyzer"
                          >
                            <ExternalLink className="w-3.5 h-3.5" />
                            <span>Open in Analyzer</span>
                          </button>
                        </div>
                      </div>

                      {/* Full Email Body Content */}
                      <div>
                        <div className="text-xs font-bold uppercase tracking-wider text-slate-500 mb-1.5 flex items-center justify-between">
                          <span>Complete Email Message</span>
                          <span className="text-[11px] font-normal text-slate-400 font-mono">
                            {item.inputSnapshot.body.length} chars ·{' '}
                            {item.inputSnapshot.body.split(/\s+/).filter(Boolean).length} words
                          </span>
                        </div>
                        <div className="bg-white border border-slate-200 rounded-xl p-4 font-mono text-xs text-slate-800 whitespace-pre-wrap leading-relaxed max-h-80 overflow-y-auto selection:bg-indigo-100 shadow-2xs">
                          {item.inputSnapshot.body}
                        </div>
                      </div>

                      {/* Diagnostic Breakdown Grid */}
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                        {/* Category Sub-label */}
                        <div className="bg-white border border-slate-200 rounded-xl p-3.5 shadow-2xs">
                          <div className="text-[11px] font-semibold text-slate-500 uppercase tracking-wider mb-1">
                            Spam Category Sub-label
                          </div>
                          <div className="flex items-center gap-2">
                            <span
                              className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-bold ${
                                isSpam
                                  ? 'bg-rose-100 text-rose-800'
                                  : 'bg-emerald-100 text-emerald-800'
                              }`}
                            >
                              {item.category || 'General'}
                            </span>
                          </div>
                          {item.categoryDescription && (
                            <p className="text-xs text-slate-500 mt-1.5 leading-snug">
                              {item.categoryDescription}
                            </p>
                          )}
                        </div>

                        {/* Confidence & Sensitivity */}
                        <div className="bg-white border border-slate-200 rounded-xl p-3.5 shadow-2xs">
                          <div className="text-[11px] font-semibold text-slate-500 uppercase tracking-wider mb-1">
                            Scoring & Sensitivity
                          </div>
                          <div className="flex items-center justify-between text-xs mb-1">
                            <span className="text-slate-600">Model Confidence:</span>
                            <span className="font-mono font-bold text-slate-900">{item.confidence}%</span>
                          </div>
                          <div className="flex items-center justify-between text-xs">
                            <span className="text-slate-600">Applied Threshold:</span>
                            <span className="font-mono font-bold text-indigo-600">
                              {item.thresholdApplied !== undefined
                                ? item.thresholdApplied.toFixed(2)
                                : '0.45'}
                            </span>
                          </div>
                        </div>

                        {/* Explanation */}
                        <div className="bg-white border border-slate-200 rounded-xl p-3.5 shadow-2xs">
                          <div className="text-[11px] font-semibold text-slate-500 uppercase tracking-wider mb-1">
                            Classification Reasoning
                          </div>
                          <p className="text-xs text-slate-600 leading-snug line-clamp-3">
                            {item.explanation}
                          </p>
                        </div>
                      </div>

                      {/* Detected Threat Triggers */}
                      {item.detectedPatterns.length > 0 && (
                        <div>
                          <div className="text-[11px] font-semibold text-slate-500 uppercase tracking-wider mb-1.5">
                            Detected Triggers & Threat Signals ({item.detectedPatterns.length})
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {item.detectedPatterns.map((pat, idx) => (
                              <span
                                key={idx}
                                className={`text-xs px-2.5 py-1 rounded-md border font-medium ${
                                  isSpam
                                    ? 'bg-rose-50 text-rose-700 border-rose-200'
                                    : 'bg-slate-100 text-slate-700 border-slate-200'
                                }`}
                              >
                                {pat}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}

                      {/* Bottom Collapse Toggle */}
                      <div className="flex justify-end pt-1">
                        <button
                          type="button"
                          onClick={(e) => toggleExpand(item.id, e)}
                          className="flex items-center gap-1 text-xs text-slate-600 hover:text-slate-900 font-semibold py-1 px-2.5 rounded-md hover:bg-slate-200/60 transition-colors"
                        >
                          <ChevronUp className="w-3.5 h-3.5" />
                          <span>Collapse Full Email</span>
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Download Format Selection Modal (JSON or CSV) */}
      {isDownloadModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-xs p-4"
          onClick={() => setIsDownloadModalOpen(false)}
          role="dialog"
          aria-modal="true"
          aria-labelledby="download-modal-title"
        >
          <div
            className="bg-white border border-slate-200 rounded-2xl shadow-2xl max-w-md w-full overflow-hidden animate-in fade-in zoom-in-95 duration-150"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header */}
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-100 bg-gradient-to-r from-blue-50/70 via-indigo-50/70 to-purple-50/70">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-lg bg-white border border-indigo-100 text-indigo-600 shadow-2xs">
                  <Download className="w-4 h-4" />
                </div>
                <div>
                  <h3 id="download-modal-title" className="text-base font-bold text-slate-900">
                    Download Analysis History
                  </h3>
                  <p className="text-xs text-slate-500">
                    Choose a file format for offline record-keeping
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setIsDownloadModalOpen(false)}
                className="p-1.5 text-slate-400 hover:text-slate-600 hover:bg-white rounded-lg transition-colors"
                aria-label="Close download modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-6 space-y-4">
              {/* Optional Scope Selector when selected or filtered */}
              {(selectedRecords.length > 0 ||
                (filteredHistory.length > 0 && filteredHistory.length < history.length)) && (
                <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-50 border border-slate-200 rounded-xl p-2.5 text-xs">
                  <span className="font-medium text-slate-700 pl-1">Records to export:</span>
                  <div className="flex items-center gap-1 bg-white p-0.5 rounded-lg border border-slate-200">
                    {selectedRecords.length > 0 && (
                      <button
                        type="button"
                        onClick={() => setDownloadScope('selected')}
                        className={`px-2.5 py-1 rounded-md font-medium transition-colors ${
                          downloadScope === 'selected'
                            ? 'bg-indigo-600 text-white'
                            : 'text-slate-600 hover:text-slate-900'
                        }`}
                      >
                        Selected ({selectedRecords.length})
                      </button>
                    )}
                    {filteredHistory.length > 0 && filteredHistory.length < history.length && (
                      <button
                        type="button"
                        onClick={() => setDownloadScope('filtered')}
                        className={`px-2.5 py-1 rounded-md font-medium transition-colors ${
                          downloadScope === 'filtered'
                            ? 'bg-indigo-600 text-white'
                            : 'text-slate-600 hover:text-slate-900'
                        }`}
                      >
                        Filtered ({filteredHistory.length})
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setDownloadScope('all')}
                      className={`px-2.5 py-1 rounded-md font-medium transition-colors ${
                        downloadScope === 'all'
                          ? 'bg-indigo-600 text-white'
                          : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      All ({history.length})
                    </button>
                  </div>
                </div>
              )}

              <div className="space-y-3">
                {/* PDF Report Option */}
                <button
                  type="button"
                  onClick={() =>
                    handleDownloadPDF(resolveExportRecords(), resolveScopeLabel())
                  }
                  className="w-full text-left p-4 rounded-xl border border-rose-200 bg-rose-50/40 hover:bg-rose-50 hover:border-rose-400 transition-all flex items-start gap-3.5 group cursor-pointer"
                >
                  <div className="p-2.5 rounded-lg bg-rose-600 text-white shrink-0 group-hover:scale-105 transition-transform">
                    <FileText className="w-5 h-5" />
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-bold text-slate-900 group-hover:text-rose-700">
                        Download as PDF Report (.pdf)
                      </span>
                      <span className="text-[11px] font-mono font-semibold text-rose-700 bg-rose-100 px-2 py-0.5 rounded">
                        Executive Report
                      </span>
                    </div>
                    <p className="text-xs text-slate-600 mt-1 leading-relaxed">
                      Formatted audit report with summary KPIs, classification overview table, risk breakdowns, and threat signal profiles.
                    </p>
                  </div>
                </button>

                {/* JSON Format Option */}
                <button
                  type="button"
                  onClick={() => handleDownloadJSON(resolveExportRecords())}
                  className="w-full text-left p-4 rounded-xl border border-purple-200 bg-purple-50/40 hover:bg-purple-50 hover:border-purple-400 transition-all flex items-start gap-3.5 group cursor-pointer"
                >
                  <div className="p-2.5 rounded-lg bg-purple-600 text-white shrink-0 group-hover:scale-105 transition-transform">
                    <FileJson className="w-5 h-5" />
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-bold text-slate-900 group-hover:text-purple-700">
                        Download as JSON (.json)
                      </span>
                      <span className="text-[11px] font-mono font-semibold text-purple-700 bg-purple-100 px-2 py-0.5 rounded">
                        Structured
                      </span>
                    </div>
                    <p className="text-xs text-slate-600 mt-1 leading-relaxed">
                      Full prediction objects including complete email bodies, metadata, timestamps, scores, and detected patterns.
                    </p>
                  </div>
                </button>

                {/* CSV Format Option */}
                <button
                  type="button"
                  onClick={() => handleDownloadCSV(resolveExportRecords())}
                  className="w-full text-left p-4 rounded-xl border border-indigo-200 bg-indigo-50/40 hover:bg-indigo-50 hover:border-indigo-400 transition-all flex items-start gap-3.5 group cursor-pointer"
                >
                  <div className="p-2.5 rounded-lg bg-indigo-600 text-white shrink-0 group-hover:scale-105 transition-transform">
                    <FileSpreadsheet className="w-5 h-5" />
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-bold text-slate-900 group-hover:text-indigo-700">
                        Download as CSV (.csv)
                      </span>
                      <span className="text-[11px] font-mono font-semibold text-indigo-700 bg-indigo-100 px-2 py-0.5 rounded">
                        Spreadsheet
                      </span>
                    </div>
                    <p className="text-xs text-slate-600 mt-1 leading-relaxed">
                      Tabular spreadsheet format ready for Microsoft Excel, Google Sheets, or Python pandas analysis.
                    </p>
                  </div>
                </button>
              </div>
            </div>

            {/* Modal Footer */}
            <div className="px-6 py-3.5 bg-slate-50 border-t border-slate-100 flex items-center justify-between text-xs">
              <span className="text-slate-500 font-mono tabular-nums">
                Exporting {resolveExportRecords().length} record(s)
              </span>
              <button
                type="button"
                onClick={() => setIsDownloadModalOpen(false)}
                className="px-3.5 py-1.5 text-xs font-semibold text-slate-600 hover:text-slate-900 bg-white border border-slate-200 rounded-lg hover:bg-slate-100 transition-colors"
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}
      {/* Floating Quick-Action Context Menu */}
      {contextMenu && (
        <div
          style={{ top: contextMenu.y, left: contextMenu.x }}
          className="fixed z-50 w-60 bg-white border border-slate-200 rounded-xl shadow-2xl py-1.5 text-xs animate-in fade-in zoom-in-95 duration-100"
          role="menu"
          aria-label="History item quick actions"
          onClick={(e) => e.stopPropagation()}
        >
          <div className="px-3 py-1.5 border-b border-slate-100 mb-1">
            <div className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
              Quick Actions
            </div>
            <div className="text-[11px] font-semibold text-slate-800 truncate">
              {contextMenu.item.inputSnapshot.subject}
            </div>
          </div>

          <button
            type="button"
            role="menuitem"
            onClick={(e) => handleReanalyze(contextMenu.item, e)}
            className="w-full px-3 py-2 text-left flex items-center gap-2.5 text-slate-700 hover:bg-indigo-50 hover:text-indigo-700 transition-colors cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5 text-indigo-600" />
            <span>Re-analyze Email</span>
          </button>

          <button
            type="button"
            role="menuitem"
            onClick={(e) => handleFlagMisclassified(contextMenu.item, e)}
            className="w-full px-3 py-2 text-left flex items-center gap-2.5 text-slate-700 hover:bg-amber-50 hover:text-amber-800 transition-colors cursor-pointer"
          >
            {contextMenu.item.isManualOverride ? (
              <>
                <RotateCcw className="w-3.5 h-3.5 text-amber-600" />
                <span>
                  Restore Original (
                  {contextMenu.item.originalPrediction === 'SPAM' ? 'SPAM' : 'NOT SPAM'})
                </span>
              </>
            ) : (
              <>
                <Flag className="w-3.5 h-3.5 text-amber-600" />
                <span>
                  Flag as Misclassified (→{' '}
                  {contextMenu.item.prediction === 'SPAM' ? 'NOT SPAM' : 'SPAM'})
                </span>
              </>
            )}
          </button>

          <button
            type="button"
            role="menuitem"
            onClick={(e) => {
              e.stopPropagation();
              const target = contextMenu.item;
              setContextMenu(null);
              onSelectPrediction(target);
            }}
            className="w-full px-3 py-2 text-left flex items-center gap-2.5 text-slate-700 hover:bg-slate-50 hover:text-slate-900 transition-colors cursor-pointer"
          >
            <ExternalLink className="w-3.5 h-3.5 text-slate-500" />
            <span>Open in Analyzer</span>
          </button>

          <button
            type="button"
            role="menuitem"
            onClick={(e) => {
              const targetId = contextMenu.item.id;
              setContextMenu(null);
              toggleExpand(targetId, e);
            }}
            className="w-full px-3 py-2 text-left flex items-center gap-2.5 text-slate-700 hover:bg-slate-50 hover:text-slate-900 transition-colors cursor-pointer"
          >
            {expandedIds.has(contextMenu.item.id) ? (
              <>
                <ChevronUp className="w-3.5 h-3.5 text-slate-500" />
                <span>Collapse Full Email</span>
              </>
            ) : (
              <>
                <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
                <span>Expand Full Email</span>
              </>
            )}
          </button>

          <button
            type="button"
            role="menuitem"
            onClick={(e) => {
              const target = contextMenu.item;
              setContextMenu(null);
              handleCopyBody(target.id, target.inputSnapshot.body, e);
            }}
            className="w-full px-3 py-2 text-left flex items-center gap-2.5 text-slate-700 hover:bg-slate-50 hover:text-slate-900 transition-colors cursor-pointer"
          >
            <Copy className="w-3.5 h-3.5 text-slate-500" />
            <span>Copy Email Body</span>
          </button>

          <button
            type="button"
            role="menuitem"
            onClick={() => {
              const target = contextMenu.item;
              setContextMenu(null);
              handleDownloadPDF(
                [target],
                `Single Record: ${target.inputSnapshot.subject || target.id}`
              );
            }}
            className="w-full px-3 py-2 text-left flex items-center gap-2.5 text-rose-700 hover:bg-rose-50 transition-colors cursor-pointer"
          >
            <FileText className="w-3.5 h-3.5 text-rose-600" />
            <span>Export Record as PDF</span>
          </button>

          {onDeleteRecord && (
            <>
              <div className="my-1 border-t border-slate-100" />
              <button
                type="button"
                role="menuitem"
                onClick={(e) => handleDelete(contextMenu.item, e)}
                className="w-full px-3 py-2 text-left flex items-center gap-2.5 text-rose-600 hover:bg-rose-50 transition-colors cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>Delete Record</span>
              </button>
            </>
          )}
        </div>
      )}
    </div>
  );
};
