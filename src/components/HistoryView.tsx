import React, { useState, useEffect, useMemo } from 'react';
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
  Sparkles,
  Link2,
  QrCode,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { PredictionResult, ScanClassification } from '../types';
import { generatePredictionPdfReport } from '../services/pdfReportService';
import { rehydratePredictionInsights } from '../services/spamAnalysisService';

interface HistoryViewProps {
  history: PredictionResult[];
  onClearHistory: () => void;
  onSelectPrediction: (prediction: PredictionResult) => void;
  onReanalyzePrediction: (prediction: PredictionResult) => Promise<PredictionResult>;
  onToggleMisclassified: (id: string) => void;
  onDeleteRecord?: (id: string) => void;
  onNavigateToDetector: () => void;
  onNavigateToQrScanner?: () => void;
  onRevisitQrScan?: (prediction: PredictionResult) => void;
  onDownloadSuccess?: (info: {
    format: 'CSV' | 'JSON' | 'PDF';
    filename: string;
    recordCount: number;
  }) => void;
}

type ScanTypeFilter = 'ALL' | 'EMAIL' | 'SMS' | 'URL' | 'QR';
type ClassificationFilter = 'ALL' | ScanClassification;
type DateFilter = 'all' | 'today' | '7d' | '30d';

function toLocalDateKey(timestamp: string): string {
  const d = new Date(timestamp);
  if (Number.isNaN(d.getTime())) return '';
  const yyyy = d.getFullYear();
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const dd = String(d.getDate()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd}`;
}

function getSearchableDateStrings(timestamp: string): string[] {
  const d = new Date(timestamp);
  if (Number.isNaN(d.getTime())) return [];

  const yyyy = d.getFullYear();
  const m = d.getMonth() + 1;
  const day = d.getDate();
  const mm = String(m).padStart(2, '0');
  const dd = String(day).padStart(2, '0');

  return [
    `${yyyy}-${mm}-${dd}`,
    `${m}/${day}/${yyyy}`,
    `${mm}/${dd}/${yyyy}`,
    `${m}/${day}`,
    `${mm}/${dd}`,
    timestamp.slice(0, 10),
    d.toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' }),
    d.toLocaleDateString([], { month: 'long', day: 'numeric', year: 'numeric' }),
    d.toLocaleString([], {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }),
  ].map((s) => s.toLowerCase());
}

function matchesScanDateQuery(timestamp: string, query: string): boolean {
  if (!query) return false;
  const dateStrings = getSearchableDateStrings(timestamp);
  if (dateStrings.some((s) => s.includes(query))) {
    return true;
  }
  const todayKey = toLocalDateKey(new Date().toISOString());
  const yesterdayKey = toLocalDateKey(new Date(Date.now() - 86_400_000).toISOString());
  const itemKey = toLocalDateKey(timestamp);
  if (query === 'today' && itemKey === todayKey) return true;
  if (query === 'yesterday' && itemKey === yesterdayKey) return true;
  return false;
}

function getScanType(item: PredictionResult): 'EMAIL' | 'SMS' | 'URL' | 'QR' {
  const sub = item.inputSnapshot?.subject || '';
  if (
    item.id.startsWith('url-') ||
    item.id.startsWith('bulk-url-') ||
    sub.startsWith('URL Scan:') ||
    sub.startsWith('Bulk URL:')
  ) {
    return 'URL';
  }
  if (item.id.startsWith('qr-') || sub.startsWith('QR Scan')) {
    return 'QR';
  }
  if (item.id.startsWith('sms-') || sub.startsWith('SMS Scan:')) {
    return 'SMS';
  }
  return 'EMAIL';
}

export const HistoryView: React.FC<HistoryViewProps> = ({
  history,
  onClearHistory,
  onSelectPrediction,
  onReanalyzePrediction,
  onToggleMisclassified,
  onDeleteRecord,
  onNavigateToDetector,
  onNavigateToQrScanner,
  onRevisitQrScan,
  onDownloadSuccess,
}) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [filterType, setFilterType] = useState<'ALL' | 'SPAM' | 'NOT_SPAM'>('ALL');
  const [scanTypeFilter, setScanTypeFilter] = useState<ScanTypeFilter>('ALL');
  const [classificationFilter, setClassificationFilter] = useState<ClassificationFilter>('ALL');
  const [dateFilter, setDateFilter] = useState<DateFilter>('all');
  const [selectedDate, setSelectedDate] = useState<string>('');
  const [qrSearchTerm, setQrSearchTerm] = useState('');
  const [qrVerdictFilter, setQrVerdictFilter] = useState<'ALL' | 'SPAM' | 'NOT_SPAM'>('ALL');
  const [showAllQrScans, setShowAllQrScans] = useState(false);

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

  const filteredHistory = useMemo(() => {
    const now = Date.now();
    const startToday = new Date();
    startToday.setHours(0, 0, 0, 0);

    return history.filter((item) => {
      if (filterType !== 'ALL' && item.prediction !== filterType) return false;

      const sType = getScanType(item);
      if (scanTypeFilter !== 'ALL' && sType !== scanTypeFilter) return false;

      const hydrated = rehydratePredictionInsights(item);
      const cls = hydrated.scanClassification || (item.prediction === 'SPAM' ? 'Spam' : 'Safe');
      if (classificationFilter !== 'ALL' && cls !== classificationFilter) return false;

      if (dateFilter !== 'all') {
        const ts = new Date(item.timestamp).getTime();
        if (dateFilter === 'today' && ts < startToday.getTime()) return false;
        if (dateFilter === '7d' && ts < now - 7 * 86_400_000) return false;
        if (dateFilter === '30d' && ts < now - 30 * 86_400_000) return false;
      }

      if (selectedDate && toLocalDateKey(item.timestamp) !== selectedDate) {
        return false;
      }

      const query = searchTerm.trim().toLowerCase();
      if (!query) return true;

      const isSpam = item.prediction === 'SPAM';
      const matchesStatus = isSpam
        ? 'spam'.includes(query)
        : query === 'not spam' ||
          query === 'not_spam' ||
          query === 'not' ||
          ['safe', 'legitimate', 'ham'].some((keyword) => keyword.includes(query));

      return (
        item.inputSnapshot.subject.toLowerCase().includes(query) ||
        item.inputSnapshot.sender.toLowerCase().includes(query) ||
        item.inputSnapshot.body.toLowerCase().includes(query) ||
        matchesScanDateQuery(item.timestamp, query) ||
        matchesStatus ||
        cls.toLowerCase().includes(query) ||
        (item.category && item.category.toLowerCase().includes(query)) ||
        item.detectedPatterns.some((p) => p.toLowerCase().includes(query))
      );
    });
  }, [history, filterType, scanTypeFilter, classificationFilter, dateFilter, selectedDate, searchTerm]);

  const qrHistory = useMemo(
    () => history.filter((item) => getScanType(item) === 'QR'),
    [history]
  );

  const filteredQrHistory = useMemo(() => {
    const query = qrSearchTerm.trim().toLowerCase();
    return qrHistory.filter((item) => {
      if (qrVerdictFilter !== 'ALL' && item.prediction !== qrVerdictFilter) return false;
      if (!query) return true;
      return (
        item.inputSnapshot.subject.toLowerCase().includes(query) ||
        item.inputSnapshot.sender.toLowerCase().includes(query) ||
        item.inputSnapshot.body.toLowerCase().includes(query) ||
        matchesScanDateQuery(item.timestamp, query) ||
        (item.category && item.category.toLowerCase().includes(query))
      );
    });
  }, [qrHistory, qrSearchTerm, qrVerdictFilter]);

  const qrThreatCount = useMemo(
    () => qrHistory.filter((item) => item.prediction === 'SPAM').length,
    [qrHistory]
  );

  const visibleQrScans = showAllQrScans
    ? filteredQrHistory
    : filteredQrHistory.slice(0, 6);

  const toggleExpand = (id: string, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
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
      // Clipboard permissions may be denied in iframe environments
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
        message: `Re-analyzed "${item.inputSnapshot.subject || 'Scan'}" → ${
          freshResult.prediction === 'SPAM' ? 'THREAT' : 'SAFE'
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
    const isReverting =
      item.isManualOverride &&
      (item.prediction === 'SPAM' ? 'NOT_SPAM' : 'SPAM') === baseOriginal;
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
        message: `Removed "${item.inputSnapshot.subject || 'Record'}" from history.`,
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
      if (next.has(id)) next.delete(id);
      else next.add(id);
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

  const handleClearSelection = () => setSelectedIds(new Set());

  const resolveExportRecords = (): PredictionResult[] => {
    if (downloadScope === 'selected' && selectedRecords.length > 0) return selectedRecords;
    if (downloadScope === 'filtered' && filteredHistory.length > 0) return filteredHistory;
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
    if (preferredScope) setDownloadScope(preferredScope);
    else if (selectedRecords.length > 0) setDownloadScope('selected');
    else if (filteredHistory.length > 0 && filteredHistory.length < history.length) {
      setDownloadScope('filtered');
    } else setDownloadScope('all');
    setIsDownloadModalOpen(true);
  };

  const handleDownloadCSV = (recordsToExport: PredictionResult[] = history) => {
    if (recordsToExport.length === 0) return;

    const headers = [
      'Record ID',
      'Timestamp (ISO)',
      'Scan Type',
      'Classification',
      'Category (Sub-label)',
      'Threat Score (%)',
      'Confidence (%)',
      'Subject',
      'Sender',
      'Detected Threat Signals',
      'Email Snippet',
    ];

    const escapeCSV = (val: string | number | undefined | null) => {
      if (val === undefined || val === null) return '""';
      return `"${String(val).replace(/"/g, '""')}"`;
    };

    const rows = recordsToExport.map((item) => {
      const hydrated = rehydratePredictionInsights(item);
      return [
        escapeCSV(item.id),
        escapeCSV(item.timestamp),
        escapeCSV(getScanType(item)),
        escapeCSV(hydrated.scanClassification || item.prediction),
        escapeCSV(item.category || 'General'),
        escapeCSV(item.spamScore),
        escapeCSV(item.confidence),
        escapeCSV(item.inputSnapshot.subject),
        escapeCSV(item.inputSnapshot.sender),
        escapeCSV(item.detectedPatterns.join('; ')),
        escapeCSV(item.inputSnapshot.snippet),
      ].join(',');
    });

    const csvContent = [headers.join(','), ...rows].join('\r\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const filename = `cybershield_scan_history_${new Date().toISOString().slice(0, 10)}.csv`;
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setLastDownloadedFormat('CSV');
    setIsDownloadModalOpen(false);
    onDownloadSuccess?.({ format: 'CSV', filename, recordCount: recordsToExport.length });
    setTimeout(() => setLastDownloadedFormat(null), 2500);
  };

  const handleDownloadJSON = (recordsToExport: PredictionResult[] = history) => {
    if (recordsToExport.length === 0) return;
    const payload = {
      exportedAt: new Date().toISOString(),
      appName: 'CyberShield Threat Detection Platform',
      totalRecords: recordsToExport.length,
      records: recordsToExport,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const filename = `cybershield_scan_history_${new Date().toISOString().slice(0, 10)}.json`;
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setLastDownloadedFormat('JSON');
    setIsDownloadModalOpen(false);
    onDownloadSuccess?.({ format: 'JSON', filename, recordCount: recordsToExport.length });
    setTimeout(() => setLastDownloadedFormat(null), 2500);
  };

  const handleDownloadPDF = (recordsToExport: PredictionResult[] = history, scopeLabel?: string) => {
    if (recordsToExport.length === 0) return;
    const { filename, recordCount } = generatePredictionPdfReport(recordsToExport, {
      scopeLabel,
      filenamePrefix: recordsToExport.length === 1 ? 'cybershield_record' : 'cybershield_report',
    });
    setLastDownloadedFormat('PDF');
    setIsDownloadModalOpen(false);
    onDownloadSuccess?.({ format: 'PDF', filename, recordCount });
    setTimeout(() => setLastDownloadedFormat(null), 2500);
  };

  const hasActiveFilters =
    searchTerm !== '' ||
    filterType !== 'ALL' ||
    scanTypeFilter !== 'ALL' ||
    classificationFilter !== 'ALL' ||
    dateFilter !== 'all' ||
    selectedDate !== '';

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Header Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
        <div>
          <div className="flex items-center gap-2">
            <Clock className="w-6 h-6 text-cyan-500" />
            <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
              Scan History & Threat Archive
            </h1>
          </div>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Search, filter by scan type, classification, or date, inspect Explainable AI details, and export reports.
          </p>
        </div>

        {totalCount > 0 && (
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => openDownloadModal()}
              className={`flex items-center gap-1.5 px-4 py-2 text-xs font-bold rounded-lg transition-all cursor-pointer ${
                lastDownloadedFormat
                  ? 'bg-emerald-600 text-white'
                  : 'bg-slate-900 dark:bg-cyan-600 hover:bg-slate-800 dark:hover:bg-cyan-500 text-white'
              }`}
            >
              {lastDownloadedFormat ? (
                <>
                  <Check className="w-3.5 h-3.5" />
                  <span>{lastDownloadedFormat} Downloaded</span>
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5" />
                  <span>Export History</span>
                </>
              )}
            </button>

            {showClearConfirm ? (
              <div className="flex items-center gap-1.5 bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 px-3 py-1.5 rounded-lg text-xs">
                <span className="text-rose-700 dark:text-rose-300 font-medium">
                  Clear all {totalCount}?
                </span>
                <button
                  type="button"
                  onClick={() => {
                    onClearHistory();
                    setShowClearConfirm(false);
                  }}
                  className="px-2 py-1 bg-rose-600 text-white rounded font-medium hover:bg-rose-500 cursor-pointer"
                >
                  Yes
                </button>
                <button
                  type="button"
                  onClick={() => setShowClearConfirm(false)}
                  className="px-2 py-1 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 rounded cursor-pointer"
                >
                  No
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setShowClearConfirm(true)}
                className="flex items-center gap-1 px-3 py-2 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 border border-slate-200 dark:border-slate-800 rounded-lg transition-colors cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>Clear</span>
              </button>
            )}
          </div>
        )}
      </div>

      {/* Dedicated Scanned QR Codes Section */}
      <section
        aria-label="Scanned QR codes history"
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden"
      >
        <div className="p-4 sm:p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="w-9 h-9 rounded-lg bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 flex items-center justify-center shrink-0">
              <QrCode className="w-5 h-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                  Scanned QR Codes
                </h2>
                <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  ({qrHistory.length} total · {qrThreatCount} flagged)
                </span>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Quickly revisit QR payloads decoded in the QR Scanner, inspect risk verdicts, or copy raw contents.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {qrHistory.length > 0 && (
              <button
                type="button"
                onClick={() =>
                  setScanTypeFilter((prev) => (prev === 'QR' ? 'ALL' : 'QR'))
                }
                className={`px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors cursor-pointer ${
                  scanTypeFilter === 'QR'
                    ? 'bg-indigo-600 text-white border-indigo-600'
                    : 'bg-slate-50 dark:bg-slate-800 text-slate-700 dark:text-slate-200 border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-700'
                }`}
              >
                {scanTypeFilter === 'QR' ? 'Showing QR in Main Log' : 'Filter Main Log to QR Only'}
              </button>
            )}
            {onNavigateToQrScanner && (
              <button
                type="button"
                onClick={onNavigateToQrScanner}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white transition-colors cursor-pointer"
              >
                <QrCode className="w-3.5 h-3.5" />
                <span>Scan New QR</span>
              </button>
            )}
          </div>
        </div>

        {qrHistory.length === 0 ? (
          <div className="p-6 text-center space-y-2">
            <p className="text-xs text-slate-500 dark:text-slate-400">
              No QR code scans saved yet. Scan a QR code and click &ldquo;Save to History&rdquo; to revisit it here anytime.
            </p>
            {onNavigateToQrScanner && (
              <button
                type="button"
                onClick={onNavigateToQrScanner}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-indigo-700 dark:text-indigo-300 bg-indigo-50 dark:bg-indigo-950/50 border border-indigo-200 dark:border-indigo-800 rounded-lg hover:bg-indigo-100 dark:hover:bg-indigo-950 cursor-pointer"
              >
                <QrCode className="w-3.5 h-3.5" />
                <span>Open QR Scanner</span>
              </button>
            )}
          </div>
        ) : (
          <div className="p-4 sm:p-5 space-y-4">
            {/* QR Section Filter Bar */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
              <div className="relative flex-1 sm:max-w-xs">
                <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none" />
                <input
                  type="text"
                  value={qrSearchTerm}
                  onChange={(e) => setQrSearchTerm(e.target.value)}
                  placeholder="Search QR payload, domain, or type..."
                  aria-label="Search scanned QR codes"
                  className="w-full pl-8 pr-7 py-1.5 text-xs border border-slate-200 dark:border-slate-800 rounded-lg bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                />
                {qrSearchTerm && (
                  <button
                    type="button"
                    onClick={() => setQrSearchTerm('')}
                    aria-label="Clear QR search"
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>

              <div className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg self-start sm:self-auto">
                <button
                  type="button"
                  onClick={() => setQrVerdictFilter('ALL')}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md cursor-pointer ${
                    qrVerdictFilter === 'ALL'
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  All ({qrHistory.length})
                </button>
                <button
                  type="button"
                  onClick={() => setQrVerdictFilter('SPAM')}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md cursor-pointer ${
                    qrVerdictFilter === 'SPAM'
                      ? 'bg-white dark:bg-slate-900 text-rose-600 dark:text-rose-400 shadow-xs font-semibold'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  Flagged ({qrThreatCount})
                </button>
                <button
                  type="button"
                  onClick={() => setQrVerdictFilter('NOT_SPAM')}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md cursor-pointer ${
                    qrVerdictFilter === 'NOT_SPAM'
                      ? 'bg-white dark:bg-slate-900 text-emerald-600 dark:text-emerald-400 shadow-xs font-semibold'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  Safe ({qrHistory.length - qrThreatCount})
                </button>
              </div>
            </div>

            {filteredQrHistory.length === 0 ? (
              <div className="py-6 text-center text-xs text-slate-500 dark:text-slate-400">
                No scanned QR codes match your current filter.
              </div>
            ) : (
              <>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                  {visibleQrScans.map((qrItem) => {
                    const isSpam = qrItem.prediction === 'SPAM';
                    const hydratedQr = rehydratePredictionInsights(qrItem);
                    const cls =
                      hydratedQr.scanClassification || (isSpam ? 'Suspicious' : 'Safe');
                    const typeMatch = qrItem.inputSnapshot.subject.match(/\(([^)]+)\)/);
                    const payloadKind = typeMatch?.[1] || 'QR';
                    const isHttpUrl = /^https?:\/\//i.test(qrItem.inputSnapshot.body.trim());

                    return (
                      <div
                        key={qrItem.id}
                        className={`rounded-xl border p-3.5 flex flex-col justify-between gap-3 transition-colors ${
                          isSpam
                            ? 'border-rose-200 dark:border-rose-900/70 bg-rose-50/40 dark:bg-rose-950/20'
                            : 'border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/60'
                        }`}
                      >
                        <div className="space-y-2 min-w-0">
                          <div className="flex items-center justify-between gap-2">
                            <span className="inline-flex items-center gap-1.5 text-[11px] font-mono font-bold text-indigo-600 dark:text-indigo-400 uppercase">
                              <QrCode className="w-3.5 h-3.5" />
                              <span>{payloadKind}</span>
                            </span>
                            <span
                              className={`inline-flex items-center gap-1 text-[11px] font-bold px-2 py-0.5 rounded ${
                                isSpam
                                  ? 'bg-rose-100 dark:bg-rose-950/70 text-rose-700 dark:text-rose-300'
                                  : 'bg-emerald-100 dark:bg-emerald-950/70 text-emerald-700 dark:text-emerald-300'
                              }`}
                            >
                              {isSpam ? (
                                <ShieldAlert className="w-3 h-3" />
                              ) : (
                                <ShieldCheck className="w-3 h-3" />
                              )}
                              <span>
                                {cls} · {qrItem.spamScore}%
                              </span>
                            </span>
                          </div>

                          <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                            {qrItem.inputSnapshot.subject}
                          </div>

                          <div className="p-2 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 font-mono text-[11px] text-slate-700 dark:text-slate-300 break-all line-clamp-2">
                            {qrItem.inputSnapshot.body}
                          </div>

                          <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                            {new Date(qrItem.timestamp).toLocaleString([], {
                              month: 'short',
                              day: 'numeric',
                              hour: '2-digit',
                              minute: '2-digit',
                            })}
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center justify-between gap-1.5 pt-2 border-t border-slate-200/70 dark:border-slate-800">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() =>
                                onRevisitQrScan
                                  ? onRevisitQrScan(qrItem)
                                  : onSelectPrediction(hydratedQr)
                              }
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-indigo-600 hover:bg-indigo-700 text-white text-[11px] font-semibold cursor-pointer"
                            >
                              <QrCode className="w-3 h-3" />
                              <span>Revisit QR</span>
                            </button>

                            {isHttpUrl && (
                              <button
                                type="button"
                                onClick={() => onSelectPrediction(hydratedQr)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700 text-[11px] font-medium cursor-pointer"
                              >
                                <ExternalLink className="w-3 h-3" />
                                <span>Inspect URL</span>
                              </button>
                            )}
                          </div>

                          <div className="flex items-center gap-1">
                            <button
                              type="button"
                              onClick={(e) =>
                                handleCopyBody(qrItem.id, qrItem.inputSnapshot.body, e)
                              }
                              aria-label="Copy QR payload"
                              className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white cursor-pointer"
                              title="Copy QR payload"
                            >
                              {copiedBodyId === qrItem.id ? (
                                <Check className="w-3.5 h-3.5 text-emerald-500" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                            </button>
                            {onDeleteRecord && (
                              <button
                                type="button"
                                onClick={(e) => handleDelete(qrItem, e)}
                                aria-label="Delete QR scan record"
                                className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 cursor-pointer"
                                title="Delete QR scan"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            )}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>

                {filteredQrHistory.length > 6 && (
                  <div className="flex justify-center pt-1">
                    <button
                      type="button"
                      onClick={() => setShowAllQrScans((prev) => !prev)}
                      className="text-xs font-semibold text-indigo-600 dark:text-indigo-400 hover:underline cursor-pointer"
                    >
                      {showAllQrScans
                        ? 'Show fewer QR scans'
                        : `Show all ${filteredQrHistory.length} scanned QR codes`}
                    </button>
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </section>

      {/* Main Records Container */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        {/* Controls Bar: Search & Advanced Filters */}
        <div className="p-4 sm:p-5 border-b border-slate-200 dark:border-slate-800 space-y-3">
          <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
            <div className="flex items-center gap-3">
              <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                Classification Log
              </h2>
              <span className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                ({filteredHistory.length} of {totalCount} records)
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              {/* Local Search Bar (Sender, Subject, or Scan Date) */}
              <div className="relative flex-1 sm:flex-initial">
                <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none" />
                <input
                  type="text"
                  aria-label="Search scan history by sender, subject, or scan date"
                  placeholder="Search sender, subject, or scan date..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  className="pl-9 pr-8 py-1.5 text-xs border border-slate-200 dark:border-slate-800 rounded-lg focus:outline-none focus:ring-2 focus:ring-cyan-500/30 w-full sm:w-72 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
                {searchTerm && (
                  <button
                    type="button"
                    onClick={() => setSearchTerm('')}
                    aria-label="Clear search query"
                    className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 text-slate-400 hover:text-slate-600 rounded cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>

              {/* Quick Verdict Filter */}
              <div className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg">
                <button
                  type="button"
                  onClick={() => setFilterType('ALL')}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md cursor-pointer ${
                    filterType === 'ALL'
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  All ({totalCount})
                </button>
                <button
                  type="button"
                  onClick={() => setFilterType('SPAM')}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md cursor-pointer ${
                    filterType === 'SPAM'
                      ? 'bg-white dark:bg-slate-900 text-rose-600 dark:text-rose-400 shadow-xs font-semibold'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  Threats ({spamCount})
                </button>
                <button
                  type="button"
                  onClick={() => setFilterType('NOT_SPAM')}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md cursor-pointer ${
                    filterType === 'NOT_SPAM'
                      ? 'bg-white dark:bg-slate-900 text-emerald-600 dark:text-emerald-400 shadow-xs font-semibold'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  Safe ({legitCount})
                </button>
              </div>
            </div>
          </div>

          {/* Granular Filter Row: Scan Type, Classification, Date Range, Selection */}
          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                value={scanTypeFilter}
                onChange={(e) => setScanTypeFilter(e.target.value as ScanTypeFilter)}
                aria-label="Filter by scan type"
                className="px-2.5 py-1.5 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-800 rounded-lg"
              >
                <option value="ALL">All Scan Types</option>
                <option value="EMAIL">Email Scans</option>
                <option value="SMS">SMS Scans</option>
                <option value="URL">URL Scans</option>
                <option value="QR">QR Code Scans</option>
              </select>

              <select
                value={classificationFilter}
                onChange={(e) => setClassificationFilter(e.target.value as ClassificationFilter)}
                aria-label="Filter by classification"
                className="px-2.5 py-1.5 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-800 rounded-lg"
              >
                <option value="ALL">All Classifications</option>
                <option value="Safe">Safe</option>
                <option value="Suspicious">Suspicious</option>
                <option value="Spam">Spam</option>
                <option value="Phishing">Phishing</option>
                <option value="Scam">Scam</option>
                <option value="Promotional">Promotional</option>
                <option value="Malicious">Malicious</option>
              </select>

              <select
                value={dateFilter}
                onChange={(e) => setDateFilter(e.target.value as DateFilter)}
                aria-label="Filter by date range"
                className="px-2.5 py-1.5 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-800 rounded-lg"
              >
                <option value="all">Any Date</option>
                <option value="today">Today</option>
                <option value="7d">Last 7 Days</option>
                <option value="30d">Last 30 Days</option>
              </select>

              <div className="inline-flex items-center gap-1">
                <input
                  type="date"
                  value={selectedDate}
                  onChange={(e) => setSelectedDate(e.target.value)}
                  aria-label="Filter by exact scan date"
                  title="Filter by exact scan date"
                  className="px-2.5 py-1 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-800 rounded-lg"
                />
                {selectedDate && (
                  <button
                    type="button"
                    onClick={() => setSelectedDate('')}
                    aria-label="Clear selected scan date"
                    className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 rounded cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>

              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={() => {
                    setSearchTerm('');
                    setFilterType('ALL');
                    setScanTypeFilter('ALL');
                    setClassificationFilter('ALL');
                    setDateFilter('all');
                    setSelectedDate('');
                  }}
                  className="text-xs font-medium text-cyan-600 dark:text-cyan-400 hover:underline px-2 cursor-pointer"
                >
                  Reset filters
                </button>
              )}
            </div>

            {filteredHistory.length > 0 && (
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={handleToggleSelectVisible}
                  className={`flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold border rounded-lg transition-colors cursor-pointer ${
                    allVisibleSelected
                      ? 'bg-cyan-600 text-white border-cyan-600'
                      : 'bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 border-slate-200 dark:border-slate-700'
                  }`}
                >
                  <Check className="w-3.5 h-3.5" />
                  <span className="hidden sm:inline">
                    {allVisibleSelected ? 'Deselect View' : 'Select View'}
                  </span>
                </button>

                <button
                  type="button"
                  onClick={handleToggleExpandAll}
                  className="flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg cursor-pointer"
                >
                  <Layers className="w-3.5 h-3.5 text-cyan-500" />
                  <span className="hidden sm:inline">
                    {expandedIds.size === filteredHistory.length && filteredHistory.length > 0
                      ? 'Collapse All'
                      : 'Expand All'}
                  </span>
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Selected Records Action Bar */}
        {selectedRecords.length > 0 && (
          <div className="px-4 sm:px-6 py-2.5 bg-slate-900 dark:bg-slate-950 text-white border-b border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex items-center gap-2 font-medium">
              <span className="inline-flex items-center justify-center px-2 py-0.5 rounded bg-cyan-600 text-white font-mono font-bold tabular-nums">
                {selectedRecords.length}
              </span>
              <span>record{selectedRecords.length === 1 ? '' : 's'} selected</span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() =>
                  handleDownloadPDF(selectedRecords, `Selected Records (${selectedRecords.length})`)
                }
                className="flex items-center gap-1.5 px-3 py-1.5 bg-rose-600 hover:bg-rose-500 text-white rounded-md font-semibold cursor-pointer"
              >
                <FileText className="w-3.5 h-3.5" />
                <span>Export Selected PDF</span>
              </button>
              <button
                type="button"
                onClick={() => openDownloadModal('selected')}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 rounded-md font-semibold cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Other Formats</span>
              </button>
              <button
                type="button"
                onClick={handleClearSelection}
                className="px-2.5 py-1.5 text-slate-300 hover:text-white rounded-md hover:bg-slate-800 cursor-pointer"
              >
                Clear
              </button>
            </div>
          </div>
        )}

        {/* Action Feedback Banner */}
        {actionBanner && (
          <div className="px-4 sm:px-6 py-2.5 bg-cyan-50/80 dark:bg-cyan-950/40 border-b border-cyan-100 dark:border-cyan-900/60 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 text-cyan-900 dark:text-cyan-200 font-medium">
              <Check className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400 shrink-0" />
              <span>{actionBanner.message}</span>
            </div>
            <div className="flex items-center gap-2">
              {actionBanner.type === 'reanalyzed' && actionBanner.result && (
                <button
                  type="button"
                  onClick={() => onSelectPrediction(actionBanner.result!)}
                  className="px-2.5 py-1 bg-cyan-600 text-white rounded-md font-semibold hover:bg-cyan-500 cursor-pointer"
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
                  className="px-2.5 py-1 bg-white dark:bg-slate-800 border border-cyan-200 dark:border-cyan-800 text-cyan-700 dark:text-cyan-300 rounded-md font-semibold cursor-pointer"
                >
                  Undo
                </button>
              )}
              <button
                type="button"
                onClick={() => setActionBanner(null)}
                className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 rounded cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}

        {/* Records List or Empty State */}
        {totalCount === 0 ? (
          <div className="text-center py-16 px-4">
            <div className="w-12 h-12 rounded-xl bg-cyan-50 dark:bg-cyan-500/15 text-cyan-600 dark:text-cyan-400 mx-auto flex items-center justify-center mb-3">
              <Mail className="w-6 h-6" />
            </div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              No Analyzed Records in History
            </h3>
            <p className="text-sm text-slate-500 dark:text-slate-400 max-w-md mx-auto mt-1 mb-5">
              Submit emails, URLs, QR payloads, or bulk batches to record scan logs and export audit reports.
            </p>
            <button
              type="button"
              onClick={onNavigateToDetector}
              className="inline-flex items-center gap-2 px-4 py-2 bg-slate-900 dark:bg-cyan-600 text-white rounded-lg text-sm font-medium cursor-pointer"
            >
              Go to Email Analyzer
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        ) : filteredHistory.length === 0 ? (
          <div className="text-center py-12 px-4 space-y-3">
            <p className="text-slate-500 dark:text-slate-400 text-sm">
              No records match your current search or filters.
            </p>
            {hasActiveFilters && (
              <button
                type="button"
                onClick={() => {
                  setSearchTerm('');
                  setFilterType('ALL');
                  setScanTypeFilter('ALL');
                  setClassificationFilter('ALL');
                  setDateFilter('all');
                  setSelectedDate('');
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-cyan-700 dark:text-cyan-400 bg-cyan-50 dark:bg-cyan-500/15 rounded-lg cursor-pointer"
              >
                Reset Search & Filters
              </button>
            )}
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800">
            {filteredHistory.map((item) => {
              const isSpam = item.prediction === 'SPAM';
              const hydrated = rehydratePredictionInsights(item);
              const sType = getScanType(item);
              const cls = hydrated.scanClassification || (isSpam ? 'Spam' : 'Safe');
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
                      ? 'bg-cyan-50/40 dark:bg-cyan-950/20'
                      : isExpanded
                      ? 'bg-slate-50/70 dark:bg-slate-800/30'
                      : 'hover:bg-slate-50/80 dark:hover:bg-slate-800/40'
                  }`}
                >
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
                            ? 'bg-cyan-600 border-cyan-600 text-white'
                            : 'bg-white dark:bg-slate-900 border-slate-300 dark:border-slate-700 text-transparent hover:border-cyan-500'
                        }`}
                      >
                        <Check className="w-3 h-3" />
                      </button>

                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 mb-1">
                          <span className="font-mono text-[11px] font-bold text-cyan-600 dark:text-cyan-400">
                            {sType}
                          </span>
                          <span>·</span>
                          <span className="font-mono tabular-nums font-medium">{formattedDate}</span>
                          <span>·</span>
                          <span className="truncate max-w-[200px] sm:max-w-xs font-semibold text-slate-700 dark:text-slate-300">
                            {item.inputSnapshot.sender}
                          </span>
                          {item.category && (
                            <>
                              <span>·</span>
                              <span
                                className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold border ${
                                  isSpam
                                    ? 'bg-rose-50 dark:bg-rose-950/60 text-rose-700 dark:text-rose-300 border-rose-200 dark:border-rose-800'
                                    : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700'
                                }`}
                              >
                                {item.category}
                              </span>
                            </>
                          )}
                          {item.isManualOverride && (
                            <>
                              <span>·</span>
                              <span className="inline-flex items-center gap-1 text-[10px] font-bold text-amber-700 dark:text-amber-400">
                                <Flag className="w-2.5 h-2.5" />
                                Override
                              </span>
                            </>
                          )}
                        </div>

                        <h4 className="text-sm font-bold text-slate-900 dark:text-slate-100 group-hover:text-cyan-600 dark:group-hover:text-cyan-400 transition-colors truncate flex items-center gap-2">
                          <span>{item.inputSnapshot.subject}</span>
                          <span className="text-[11px] font-normal text-cyan-600 dark:text-cyan-400">
                            {isExpanded ? '(collapse)' : '(inspect details)'}
                          </span>
                        </h4>

                        {!isExpanded && (
                          <p className="text-xs text-slate-500 dark:text-slate-400 line-clamp-1 mt-0.5">
                            {item.inputSnapshot.snippet}
                          </p>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center gap-3 shrink-0 justify-between sm:justify-end">
                      <div className="text-right">
                        <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                          Threat Score
                        </div>
                        <div className="font-mono font-extrabold text-base tabular-nums text-slate-900 dark:text-slate-100">
                          {item.spamScore}%
                        </div>
                      </div>

                      <div className="w-24 text-right">
                        <span
                          className={`inline-block text-xs font-bold px-2.5 py-1 rounded-md ${
                            isSpam
                              ? 'bg-rose-100 dark:bg-rose-950/70 text-rose-700 dark:text-rose-300'
                              : 'bg-emerald-100 dark:bg-emerald-950/70 text-emerald-700 dark:text-emerald-300'
                          }`}
                        >
                          {cls}
                        </span>
                      </div>

                      <div
                        className="flex items-center gap-1 border-l border-slate-200 dark:border-slate-800 pl-2.5"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          onClick={(e) => handleReanalyze(item, e)}
                          disabled={isReanalyzing}
                          className={`flex items-center gap-1 px-2 py-1.5 rounded-lg border text-[11px] font-semibold transition-all cursor-pointer ${
                            isJustReanalyzed
                              ? 'bg-emerald-50 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800'
                              : 'bg-white dark:bg-slate-800 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:border-cyan-500'
                          }`}
                        >
                          {isJustReanalyzed ? (
                            <Check className="w-3.5 h-3.5 text-emerald-500" />
                          ) : (
                            <RefreshCw className={`w-3.5 h-3.5 ${isReanalyzing ? 'animate-spin text-cyan-500' : ''}`} />
                          )}
                          <span className="hidden lg:inline">
                            {isReanalyzing ? 'Running...' : isJustReanalyzed ? 'Done' : 'Re-analyze'}
                          </span>
                        </button>

                        <button
                          type="button"
                          onClick={(e) => handleFlagMisclassified(item, e)}
                          className={`flex items-center gap-1 px-2 py-1.5 rounded-lg border text-[11px] font-semibold cursor-pointer ${
                            item.isManualOverride
                              ? 'bg-amber-50 dark:bg-amber-950/60 text-amber-800 dark:text-amber-300 border-amber-300 dark:border-amber-800'
                              : 'bg-white dark:bg-slate-800 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700'
                          }`}
                        >
                          {item.isManualOverride ? (
                            <RotateCcw className="w-3.5 h-3.5 text-amber-500" />
                          ) : (
                            <Flag className="w-3.5 h-3.5" />
                          )}
                          <span className="hidden xl:inline">
                            {item.isManualOverride ? 'Revert' : 'Flag'}
                          </span>
                        </button>

                        <button
                          type="button"
                          onClick={(e) => handleOpenContextMenu(item, e)}
                          className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                          aria-label="More quick actions"
                        >
                          <MoreVertical className="w-3.5 h-3.5" />
                        </button>

                        <button
                          type="button"
                          onClick={(e) => toggleExpand(item.id, e)}
                          className={`p-1.5 rounded-lg border cursor-pointer ${
                            isExpanded
                              ? 'bg-cyan-600 text-white border-cyan-600'
                              : 'bg-white dark:bg-slate-800 text-slate-400 border-slate-200 dark:border-slate-700'
                          }`}
                        >
                          {isExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                        </button>
                      </div>
                    </div>
                  </div>

                  {/* Expanded Full Record Details + Explainable AI */}
                  {isExpanded && (
                    <div
                      onClick={(e) => e.stopPropagation()}
                      className="border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-4 sm:p-6 space-y-4 cursor-default"
                    >
                      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5">
                        <div className="space-y-1 min-w-0 flex-1">
                          <div className="text-xs text-slate-600 dark:text-slate-400">
                            <span className="font-semibold text-slate-800 dark:text-slate-200">Sender / Host:</span>{' '}
                            <span className="font-mono">{item.inputSnapshot.sender}</span>
                          </div>
                          <div className="text-xs font-bold text-slate-900 dark:text-slate-100">
                            <span className="font-semibold text-slate-800 dark:text-slate-200">Subject:</span>{' '}
                            {item.inputSnapshot.subject}
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center gap-2 shrink-0">
                          <button
                            type="button"
                            onClick={(e) => handleCopyBody(item.id, item.inputSnapshot.body, e)}
                            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded-lg cursor-pointer"
                          >
                            {copiedBodyId === item.id ? (
                              <>
                                <Check className="w-3.5 h-3.5 text-emerald-500" />
                                <span>Copied</span>
                              </>
                            ) : (
                              <>
                                <Copy className="w-3.5 h-3.5" />
                                <span>Copy</span>
                              </>
                            )}
                          </button>

                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleDownloadPDF([item], `Single Record: ${item.inputSnapshot.subject || item.id}`);
                            }}
                            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-800 text-rose-700 dark:text-rose-400 border border-rose-200 dark:border-rose-800 rounded-lg cursor-pointer"
                          >
                            <FileText className="w-3.5 h-3.5" />
                            <span>PDF</span>
                          </button>

                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onSelectPrediction(hydrated);
                            }}
                            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-slate-900 dark:bg-cyan-600 text-white rounded-lg cursor-pointer"
                          >
                            <ExternalLink className="w-3.5 h-3.5" />
                            <span>Open in Analyzer</span>
                          </button>
                        </div>
                      </div>

                      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 font-mono text-xs text-slate-800 dark:text-slate-200 whitespace-pre-wrap leading-relaxed max-h-64 overflow-y-auto">
                        {item.inputSnapshot.body}
                      </div>

                      {/* Explainable AI ("Why is this suspicious?") */}
                      {hydrated.explainableAi && (
                        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2 text-xs font-bold text-slate-900 dark:text-slate-100">
                              <Sparkles className="w-4 h-4 text-cyan-500" />
                              <span>Why is this suspicious? (Explainable AI)</span>
                            </div>
                            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                              Confidence {item.confidence}%
                            </span>
                          </div>
                          <p className="text-xs text-slate-700 dark:text-slate-300">
                            {hydrated.explainableAi.headline}
                          </p>
                          {hydrated.explainableAi.whySuspicious.length > 0 && (
                            <ul className="space-y-1 text-xs text-slate-600 dark:text-slate-400 list-disc pl-5">
                              {hydrated.explainableAi.whySuspicious.map((reason, idx) => (
                                <li key={idx}>{reason}</li>
                              ))}
                            </ul>
                          )}
                        </div>
                      )}

                      {/* Extracted Embedded URLs Summary */}
                      {hydrated.extractedUrlAnalyses && hydrated.extractedUrlAnalyses.length > 0 && (
                        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2">
                          <div className="flex items-center gap-2 text-xs font-bold text-slate-900 dark:text-slate-100">
                            <Link2 className="w-4 h-4 text-cyan-500" />
                            <span>Extracted URLs ({hydrated.extractedUrlAnalyses.length})</span>
                          </div>
                          <div className="space-y-1.5">
                            {hydrated.extractedUrlAnalyses.map((u, idx) => (
                              <div
                                key={idx}
                                className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 px-3 py-1.5 rounded border border-slate-200 dark:border-slate-800"
                              >
                                <span className="truncate max-w-lg text-slate-700 dark:text-slate-300">
                                  {u.url}
                                </span>
                                <span
                                  className={`font-bold ${
                                    u.verdict === 'MALICIOUS'
                                      ? 'text-rose-600 dark:text-rose-400'
                                      : u.verdict === 'SUSPICIOUS'
                                      ? 'text-amber-600 dark:text-amber-400'
                                      : 'text-emerald-600 dark:text-emerald-400'
                                  }`}
                                >
                                  {u.verdict} ({u.riskScore}%)
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      {item.detectedPatterns.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {item.detectedPatterns.map((pat, idx) => (
                            <span
                              key={idx}
                              className={`text-xs px-2.5 py-1 rounded-md border font-medium ${
                                isSpam
                                  ? 'bg-rose-50 dark:bg-rose-950/60 text-rose-700 dark:text-rose-300 border-rose-200 dark:border-rose-800'
                                  : 'bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700'
                              }`}
                            >
                              {pat}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Download Format Selection Modal */}
      {isDownloadModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 backdrop-blur-xs p-4"
          onClick={() => setIsDownloadModalOpen(false)}
          role="dialog"
          aria-modal="true"
        >
          <div
            className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-2xl max-w-md w-full overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-100 dark:border-slate-800">
              <div className="flex items-center gap-2.5">
                <Download className="w-4 h-4 text-cyan-500" />
                <div>
                  <h3 className="text-base font-bold text-slate-900 dark:text-slate-100">
                    Download Analysis History
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Choose an audit format
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setIsDownloadModalOpen(false)}
                className="p-1.5 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 rounded-lg cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 space-y-3">
              {(selectedRecords.length > 0 ||
                (filteredHistory.length > 0 && filteredHistory.length < history.length)) && (
                <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl p-2.5 text-xs">
                  <span className="font-medium text-slate-700 dark:text-slate-300 pl-1">Scope:</span>
                  <div className="flex items-center gap-1">
                    {selectedRecords.length > 0 && (
                      <button
                        type="button"
                        onClick={() => setDownloadScope('selected')}
                        className={`px-2.5 py-1 rounded-md font-medium cursor-pointer ${
                          downloadScope === 'selected'
                            ? 'bg-cyan-600 text-white'
                            : 'text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        Selected ({selectedRecords.length})
                      </button>
                    )}
                    {filteredHistory.length > 0 && filteredHistory.length < history.length && (
                      <button
                        type="button"
                        onClick={() => setDownloadScope('filtered')}
                        className={`px-2.5 py-1 rounded-md font-medium cursor-pointer ${
                          downloadScope === 'filtered'
                            ? 'bg-cyan-600 text-white'
                            : 'text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        Filtered ({filteredHistory.length})
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setDownloadScope('all')}
                      className={`px-2.5 py-1 rounded-md font-medium cursor-pointer ${
                        downloadScope === 'all'
                          ? 'bg-cyan-600 text-white'
                          : 'text-slate-600 dark:text-slate-400'
                      }`}
                    >
                      All ({history.length})
                    </button>
                  </div>
                </div>
              )}

              <button
                type="button"
                onClick={() => handleDownloadPDF(resolveExportRecords(), resolveScopeLabel())}
                className="w-full text-left p-4 rounded-xl border border-rose-200 dark:border-rose-800/70 bg-rose-50/40 dark:bg-rose-950/30 hover:bg-rose-50 dark:hover:bg-rose-950/50 flex items-start gap-3.5 cursor-pointer"
              >
                <div className="p-2.5 rounded-lg bg-rose-600 text-white shrink-0">
                  <FileText className="w-5 h-5" />
                </div>
                <div className="flex-1">
                  <div className="text-sm font-bold text-slate-900 dark:text-slate-100">
                    PDF Executive Report (.pdf)
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                    Formatted report with verdicts, Explainable AI analysis, extracted URLs & recommendations.
                  </p>
                </div>
              </button>

              <button
                type="button"
                onClick={() => handleDownloadJSON(resolveExportRecords())}
                className="w-full text-left p-4 rounded-xl border border-purple-200 dark:border-purple-800/70 bg-purple-50/40 dark:bg-purple-950/30 hover:bg-purple-50 dark:hover:bg-purple-950/50 flex items-start gap-3.5 cursor-pointer"
              >
                <div className="p-2.5 rounded-lg bg-purple-600 text-white shrink-0">
                  <FileJson className="w-5 h-5" />
                </div>
                <div className="flex-1">
                  <div className="text-sm font-bold text-slate-900 dark:text-slate-100">
                    Structured JSON (.json)
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                    Complete prediction payloads, scores, timestamps, and indicators.
                  </p>
                </div>
              </button>

              <button
                type="button"
                onClick={() => handleDownloadCSV(resolveExportRecords())}
                className="w-full text-left p-4 rounded-xl border border-cyan-200 dark:border-cyan-800/70 bg-cyan-50/40 dark:bg-cyan-950/30 hover:bg-cyan-50 dark:hover:bg-cyan-950/50 flex items-start gap-3.5 cursor-pointer"
              >
                <div className="p-2.5 rounded-lg bg-cyan-600 text-white shrink-0">
                  <FileSpreadsheet className="w-5 h-5" />
                </div>
                <div className="flex-1">
                  <div className="text-sm font-bold text-slate-900 dark:text-slate-100">
                    Spreadsheet CSV (.csv)
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                    Ready for Excel, Google Sheets, or data science notebooks.
                  </p>
                </div>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Floating Context Menu */}
      {contextMenu && (
        <div
          style={{ top: contextMenu.y, left: contextMenu.x }}
          className="fixed z-50 w-60 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-2xl py-1.5 text-xs"
          role="menu"
          onClick={(e) => e.stopPropagation()}
        >
          <div className="px-3 py-1.5 border-b border-slate-100 dark:border-slate-800 mb-1">
            <div className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
              Quick Actions
            </div>
            <div className="text-[11px] font-semibold text-slate-800 dark:text-slate-200 truncate">
              {contextMenu.item.inputSnapshot.subject}
            </div>
          </div>

          <button
            type="button"
            onClick={(e) => handleReanalyze(contextMenu.item, e)}
            className="w-full px-3 py-2 text-left flex items-center gap-2.5 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5 text-cyan-500" />
            <span>Re-analyze Scan</span>
          </button>

          <button
            type="button"
            onClick={(e) => handleFlagMisclassified(contextMenu.item, e)}
            className="w-full px-3 py-2 text-left flex items-center gap-2.5 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
          >
            <Flag className="w-3.5 h-3.5 text-amber-500" />
            <span>{contextMenu.item.isManualOverride ? 'Revert Override' : 'Flag Misclassified'}</span>
          </button>

          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              const target = contextMenu.item;
              setContextMenu(null);
              onSelectPrediction(target);
            }}
            className="w-full px-3 py-2 text-left flex items-center gap-2.5 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
          >
            <ExternalLink className="w-3.5 h-3.5 text-slate-500" />
            <span>Open in Analyzer</span>
          </button>

          <button
            type="button"
            onClick={() => {
              const target = contextMenu.item;
              setContextMenu(null);
              handleDownloadPDF([target], `Single Record: ${target.inputSnapshot.subject || target.id}`);
            }}
            className="w-full px-3 py-2 text-left flex items-center gap-2.5 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
          >
            <FileText className="w-3.5 h-3.5 text-rose-500" />
            <span>Export PDF Report</span>
          </button>

          {onDeleteRecord && (
            <button
              type="button"
              onClick={(e) => handleDelete(contextMenu.item, e)}
              className="w-full px-3 py-2 text-left flex items-center gap-2.5 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/40 border-t border-slate-100 dark:border-slate-800 mt-1 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Delete Record</span>
            </button>
          )}
        </div>
      )}
    </div>
  );
};
