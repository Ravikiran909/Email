import React, { useMemo, useRef, useState } from 'react';
import {
  Layers,
  Upload,
  Link2,
  Mail,
  Search,
  Download,
  FileText,
  Database,
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  Trash2,
  Loader2,
  ExternalLink,
  Eye,
} from 'lucide-react';
import { PredictionResult, ScanClassification } from '../types';
import {
  analyzeUrl,
  urlAnalysisToPredictionResult,
} from '../services/urlAnalysisService';
import {
  rehydratePredictionInsights,
  runSpamAnalysis,
} from '../services/spamAnalysisService';
import { generatePredictionPdfReport } from '../services/pdfReportService';

interface BulkScannerProps {
  threshold: number;
  onSaveBatchToHistory: (items: PredictionResult[]) => Promise<void>;
  onInspectEmail?: (item: PredictionResult) => void;
  onInspectUrl?: (url: string) => void;
  onDownloadSuccess?: (filename: string, format: 'CSV' | 'PDF', count: number) => void;
}

type BulkMode = 'urls' | 'emails';
type ClassificationFilter = 'ALL' | 'Safe' | 'Suspicious' | 'Spam' | 'Phishing' | 'Malicious' | 'Scam';

interface ParsedEmailEntry {
  subject: string;
  sender: string;
  body: string;
  rawHeaders?: string;
}

const MAX_UPLOAD_BYTES = 2 * 1024 * 1024;
const MAX_BATCH_ITEMS = 250;

function parseCsvRows(text: string): string[][] {
  const rows: string[][] = [];
  let currentRow: string[] = [];
  let currentField = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (ch === '"') {
      if (inQuotes && next === '"') {
        currentField += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      currentRow.push(currentField.trim());
      currentField = '';
    } else if ((ch === '\n' || ch === '\r') && !inQuotes) {
      if (ch === '\r' && next === '\n') i++;
      currentRow.push(currentField.trim());
      if (currentRow.some((cell) => cell.length > 0)) {
        rows.push(currentRow);
      }
      currentRow = [];
      currentField = '';
    } else {
      currentField += ch;
    }
  }
  currentRow.push(currentField.trim());
  if (currentRow.some((cell) => cell.length > 0)) {
    rows.push(currentRow);
  }
  return rows;
}

function parseEmlContent(raw: string, fallbackName: string): ParsedEmailEntry {
  const normalized = raw.replace(/\r\n/g, '\n');
  const splitIdx = normalized.indexOf('\n\n');
  const headerBlock = splitIdx >= 0 ? normalized.slice(0, splitIdx) : '';
  const bodyBlock = splitIdx >= 0 ? normalized.slice(splitIdx + 2).trim() : normalized.trim();

  const unfoldedHeaders = headerBlock.replace(/\n[ \t]+/g, ' ');
  const subjectMatch = unfoldedHeaders.match(/^Subject:\s*(.+)$/im);
  const fromMatch = unfoldedHeaders.match(/^From:\s*(.+)$/im);

  return {
    subject: subjectMatch?.[1]?.trim() || fallbackName,
    sender: fromMatch?.[1]?.trim() || 'Unknown Sender',
    body: bodyBlock || raw,
    rawHeaders: headerBlock.trim() || undefined,
  };
}

function parseBulkUrlsInput(raw: string, isCsv: boolean): string[] {
  if (isCsv) {
    const rows = parseCsvRows(raw);
    if (rows.length === 0) return [];
    const header = rows[0].map((h) => h.toLowerCase());
    const urlCol = header.findIndex((h) => h.includes('url') || h.includes('link') || h.includes('domain'));
    const hasHeader = urlCol >= 0;
    const targetIdx = hasHeader ? urlCol : 0;
    const dataRows = hasHeader ? rows.slice(1) : rows;
    return dataRows
      .map((r) => r[targetIdx] || '')
      .map((u) => u.trim())
      .filter((u) => u.length >= 3 && !u.startsWith('#'));
  }

  return raw
    .split(/[\r\n,;]+/)
    .map((line) => line.trim())
    .filter((line) => line.length >= 3 && !line.startsWith('#'));
}

function parseBulkEmailsInput(raw: string, filename?: string): ParsedEmailEntry[] {
  const lowerName = (filename || '').toLowerCase();
  if (lowerName.endsWith('.eml')) {
    return [parseEmlContent(raw, filename || 'Uploaded Email (.eml)')];
  }

  if (lowerName.endsWith('.csv')) {
    const rows = parseCsvRows(raw);
    if (rows.length === 0) return [];
    const header = rows[0].map((h) => h.toLowerCase());
    const subIdx = header.findIndex((h) => h.includes('subject') || h.includes('title'));
    const senderIdx = header.findIndex((h) => h.includes('sender') || h.includes('from'));
    const bodyIdx = header.findIndex(
      (h) => h.includes('body') || h.includes('content') || h.includes('message') || h.includes('text')
    );
    const hasHeader = subIdx >= 0 || senderIdx >= 0 || bodyIdx >= 0;
    const dataRows = hasHeader ? rows.slice(1) : rows;
    return dataRows
      .map((r, i) => {
        if (hasHeader) {
          const subject = subIdx >= 0 ? r[subIdx] || '' : '';
          const sender = senderIdx >= 0 ? r[senderIdx] || '' : '';
          const body = bodyIdx >= 0 ? r[bodyIdx] || '' : r.join(' ');
          return {
            subject: subject || `CSV Email #${i + 1}`,
            sender: sender || 'Unspecified Sender',
            body,
          };
        }
        if (r.length >= 3) {
          return { subject: r[0], sender: r[1], body: r.slice(2).join(' ') };
        }
        return {
          subject: `Email Entry #${i + 1}`,
          sender: 'Unspecified Sender',
          body: r.join(' '),
        };
      })
      .filter((e) => e.body.trim().length > 0);
  }

  // Plain text blocks separated by ---
  const blocks = raw
    .split(/\n\s*---+\s*\n/)
    .map((b) => b.trim())
    .filter(Boolean);

  return blocks.map((block, idx) => {
    const subjectLine = block.match(/^Subject:\s*(.+)$/im);
    const fromLine = block.match(/^From:\s*(.+)$/im);
    const cleanedBody = block
      .replace(/^Subject:\s*.+$/gim, '')
      .replace(/^From:\s*.+$/gim, '')
      .trim();
    return {
      subject: subjectLine?.[1]?.trim() || `Batch Email #${idx + 1}`,
      sender: fromLine?.[1]?.trim() || 'Unspecified Sender',
      body: cleanedBody || block,
    };
  });
}

function getClassificationBadgeClasses(classification: ScanClassification): string {
  switch (classification) {
    case 'Malicious':
    case 'Phishing':
      return 'bg-rose-50 dark:bg-rose-950/60 text-rose-700 dark:text-rose-300 border-rose-200 dark:border-rose-800/80';
    case 'Scam':
    case 'Spam':
      return 'bg-amber-50 dark:bg-amber-950/60 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-800/80';
    case 'Suspicious':
      return 'bg-orange-50 dark:bg-orange-950/60 text-orange-700 dark:text-orange-300 border-orange-200 dark:border-orange-800/80';
    case 'Promotional':
      return 'bg-purple-50 dark:bg-purple-950/60 text-purple-700 dark:text-purple-300 border-purple-200 dark:border-purple-800/80';
    case 'Safe':
    default:
      return 'bg-emerald-50 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/80';
  }
}

export const BulkScanner: React.FC<BulkScannerProps> = ({
  threshold,
  onSaveBatchToHistory,
  onInspectEmail,
  onInspectUrl,
  onDownloadSuccess,
}) => {
  const [mode, setMode] = useState<BulkMode>('urls');
  const [rawInput, setRawInput] = useState('');
  const [uploadedFilename, setUploadedFilename] = useState<string | null>(null);
  const [emlQueue, setEmlQueue] = useState<ParsedEmailEntry[]>([]);
  const [results, setResults] = useState<PredictionResult[]>([]);
  const [isScanning, setIsScanning] = useState(false);
  const [progress, setProgress] = useState({ done: 0, total: 0 });
  const [isSaving, setIsSaving] = useState(false);
  const [savedToHistory, setSavedToHistory] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [classificationFilter, setClassificationFilter] = useState<ClassificationFilter>('ALL');

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleLoadSamples = () => {
    setErrorMsg(null);
    setEmlQueue([]);
    setUploadedFilename(null);
    if (mode === 'urls') {
      setRawInput(
        [
          'https://github.com/vercel/next.js/releases',
          'http://login-security-resolve-auth.xyz/verify-account?token=99182',
          'https://secure-login.paypa1.com/account/update-payment',
          'https://bit.ly/claim-5000-apple-gift-reward?promo=winner',
          'https://developer.mozilla.org/en-US/docs/Web/Security',
          'https://accounts.google.com@198.51.100.42:8443/signin/confirm-password',
        ].join('\n')
      );
    } else {
      setRawInput(
        [
          'Subject: URGENT: Chase Wire Transfer Hold - Re-verify Card\nFrom: Chase Security <alert@chase-verify-portal.xyz>\nYour Chase Visa debit card is locked due to an unauthorized charge of $1,890. Verify immediately at http://chase-verify-portal.xyz/unlock-card to avoid balance forfeiture.',
          '---',
          'Subject: Engineering Sprint 42 Notes & PR Review\nFrom: Maya Patel <maya@acme-engineering.com>\nHi team, I merged the schema migration PR and posted the release checklist for Friday deployment. Let me know if you need any QA access.',
          '---',
          'Subject: Remote Data Entry Clerk - $450/day Immediate Hire\nFrom: Talent Desk <hr.recruiting.desk88@gmail.com>\nCongratulations! No interview required. Contact our onboarding manager on Telegram to deposit your starter equipment check.',
        ].join('\n')
      );
    }
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files || []);
    if (files.length === 0) return;

    setErrorMsg(null);
    setSavedToHistory(false);

    for (const f of files) {
      if (f.size > MAX_UPLOAD_BYTES) {
        setErrorMsg(`File "${f.name}" exceeds the 2 MB upload limit.`);
        return;
      }
      const lower = f.name.toLowerCase();
      if (!lower.endsWith('.csv') && !lower.endsWith('.txt') && !lower.endsWith('.eml')) {
        setErrorMsg(`Unsupported file format for "${f.name}". Upload .csv, .txt, or .eml files.`);
        return;
      }
    }

    try {
      if (files.every((f) => f.name.toLowerCase().endsWith('.eml'))) {
        setMode('emails');
        const parsedEmls = await Promise.all(
          files.map(async (f) => parseEmlContent(await f.text(), f.name))
        );
        setEmlQueue(parsedEmls);
        setUploadedFilename(
          files.length === 1 ? files[0].name : `${files.length} .eml files loaded`
        );
        setRawInput(
          parsedEmls
            .map(
              (m) =>
                `Subject: ${m.subject}\nFrom: ${m.sender}\n${m.body}`
            )
            .join('\n---\n')
        );
      } else {
        const file = files[0];
        const text = await file.text();
        setUploadedFilename(file.name);
        setEmlQueue([]);
        setRawInput(text);
      }
    } catch {
      setErrorMsg('Failed to read uploaded file. Ensure it uses UTF-8 text encoding.');
    } finally {
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const runBatchScan = async () => {
    setErrorMsg(null);
    setSavedToHistory(false);

    const isCsv = Boolean(uploadedFilename?.toLowerCase().endsWith('.csv'));

    if (mode === 'urls') {
      const urls = parseBulkUrlsInput(rawInput, isCsv);
      if (urls.length === 0) {
        setErrorMsg('No valid URLs found. Paste one URL per line or upload a .csv / .txt file.');
        return;
      }
      if (urls.length > MAX_BATCH_ITEMS) {
        setErrorMsg(`Maximum batch size is ${MAX_BATCH_ITEMS} URLs per scan (${urls.length} provided).`);
        return;
      }

      setIsScanning(true);
      setResults([]);
      setProgress({ done: 0, total: urls.length });

      const scanned: PredictionResult[] = [];
      for (let i = 0; i < urls.length; i++) {
        const res = analyzeUrl(urls[i], threshold);
        const mapped = urlAnalysisToPredictionResult(res);
        scanned.push({
          ...mapped,
          id: `bulk-url-${Date.now()}-${i}-${Math.random().toString(36).slice(2, 6)}`,
          inputSnapshot: {
            ...mapped.inputSnapshot,
            subject: `Bulk URL: ${res.components.hostname}`,
          },
        });
        setProgress({ done: i + 1, total: urls.length });
        if ((i + 1) % 10 === 0) {
          await new Promise((r) => window.setTimeout(r, 0));
        }
      }
      setResults(scanned);
      setIsScanning(false);
    } else {
      const entries =
        emlQueue.length > 0
          ? emlQueue
          : parseBulkEmailsInput(rawInput, uploadedFilename || undefined);

      if (entries.length === 0) {
        setErrorMsg(
          'No email entries found. Separate multiple emails with "---" or upload .csv / .eml files.'
        );
        return;
      }
      if (entries.length > MAX_BATCH_ITEMS) {
        setErrorMsg(
          `Maximum batch size is ${MAX_BATCH_ITEMS} emails per scan (${entries.length} provided).`
        );
        return;
      }

      setIsScanning(true);
      setResults([]);
      setProgress({ done: 0, total: entries.length });

      const scanned: PredictionResult[] = [];
      for (let i = 0; i < entries.length; i++) {
        const entry = entries[i];
        const res = runSpamAnalysis(
          {
            subject: entry.subject,
            sender: entry.sender,
            body: entry.body,
            rawHeaders: entry.rawHeaders,
          },
          threshold
        );
        scanned.push({
          ...res,
          id: `bulk-email-${Date.now()}-${i}-${Math.random().toString(36).slice(2, 6)}`,
        });
        setProgress({ done: i + 1, total: entries.length });
        if ((i + 1) % 5 === 0) {
          await new Promise((r) => window.setTimeout(r, 0));
        }
      }
      setResults(scanned);
      setIsScanning(false);
    }
  };

  const handleSaveToDb = async () => {
    if (results.length === 0 || isSaving) return;
    setIsSaving(true);
    setErrorMsg(null);
    try {
      await onSaveBatchToHistory(results);
      setSavedToHistory(true);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Unable to save batch results to Firestore.'
      );
    } finally {
      setIsSaving(false);
    }
  };

  const filteredResults = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return results.filter((item) => {
      const hydrated = rehydratePredictionInsights(item);
      const cls = hydrated.scanClassification || 'Safe';
      if (classificationFilter !== 'ALL' && cls !== classificationFilter) return false;
      if (!q) return true;
      return (
        item.inputSnapshot.subject.toLowerCase().includes(q) ||
        item.inputSnapshot.sender.toLowerCase().includes(q) ||
        item.inputSnapshot.body.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q) ||
        cls.toLowerCase().includes(q)
      );
    });
  }, [results, searchQuery, classificationFilter]);

  const counts = useMemo(() => {
    let safe = 0;
    let suspicious = 0;
    let spam = 0;
    let phishing = 0;
    let malicious = 0;
    let scam = 0;
    for (const r of results) {
      const cls = rehydratePredictionInsights(r).scanClassification || 'Safe';
      if (cls === 'Safe' || cls === 'Promotional') safe++;
      else if (cls === 'Suspicious') suspicious++;
      else if (cls === 'Spam') spam++;
      else if (cls === 'Phishing') phishing++;
      else if (cls === 'Malicious') malicious++;
      else if (cls === 'Scam') scam++;
    }
    return { safe, suspicious, spam, phishing, malicious, scam };
  }, [results]);

  const handleExportCsv = () => {
    if (filteredResults.length === 0) return;
    const headers = [
      'Scan ID',
      'Timestamp',
      'Target / Subject',
      'Sender / Host',
      'Classification',
      'Category',
      'Threat Score (%)',
      'Confidence (%)',
      'Top Signals',
    ];
    const escape = (v: string | number) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const rows = filteredResults.map((r) => {
      const hydrated = rehydratePredictionInsights(r);
      return [
        escape(r.id),
        escape(r.timestamp),
        escape(r.inputSnapshot.subject),
        escape(r.inputSnapshot.sender),
        escape(hydrated.scanClassification || r.prediction),
        escape(r.category),
        r.spamScore,
        r.confidence,
        escape((r.detectedPatterns || []).slice(0, 3).join('; ')),
      ].join(',');
    });
    const csv = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const filename = `cybershield-bulk-scan-${new Date().toISOString().slice(0, 10)}.csv`;
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    onDownloadSuccess?.(filename, 'CSV', filteredResults.length);
  };

  const handleExportPdf = () => {
    if (filteredResults.length === 0) return;
    const { filename, recordCount } = generatePredictionPdfReport(filteredResults, {
      scopeLabel: `Bulk ${mode === 'urls' ? 'URL' : 'Email'} Threat Audit (${filteredResults.length} records)`,
      filenamePrefix: 'cybershield-bulk-audit',
    });
    onDownloadSuccess?.(filename, 'PDF', recordCount);
  };

  return (
    <div className="space-y-6">
      {/* Input & File Upload Card */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-slate-100 dark:border-slate-800 pb-4">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg bg-slate-900 dark:bg-cyan-500/15 border border-slate-800 dark:border-cyan-500/30 flex items-center justify-center text-white dark:text-cyan-400">
              <Layers className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                Bulk Email & URL Threat Scanner
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Upload .csv, .txt, or .eml files or paste multiple items (up to {MAX_BATCH_ITEMS} entries per batch).
              </p>
            </div>
          </div>

          <div className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg self-start sm:self-auto">
            <button
              type="button"
              onClick={() => {
                setMode('urls');
                setResults([]);
                setEmlQueue([]);
                setErrorMsg(null);
              }}
              className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                mode === 'urls'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <Link2 className="w-3.5 h-3.5" />
              <span>Bulk URLs</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('emails');
                setResults([]);
                setErrorMsg(null);
              }}
              className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                mode === 'emails'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <Mail className="w-3.5 h-3.5" />
              <span>Bulk Emails</span>
            </button>
          </div>
        </div>

        {/* Upload & Helper Actions */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <input
              ref={fileInputRef}
              type="file"
              accept={mode === 'urls' ? '.csv,.txt' : '.csv,.txt,.eml'}
              multiple={mode === 'emails'}
              onChange={handleFileUpload}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              <span>Upload {mode === 'urls' ? 'CSV / TXT' : 'CSV / TXT / EML'}</span>
            </button>

            <button
              type="button"
              onClick={handleLoadSamples}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-cyan-700 dark:text-cyan-400 bg-cyan-50 dark:bg-cyan-500/10 hover:bg-cyan-100 dark:hover:bg-cyan-500/20 border border-cyan-200 dark:border-cyan-500/30 rounded-lg transition-colors cursor-pointer"
            >
              <span>Load Sample Batch</span>
            </button>

            {uploadedFilename && (
              <span className="text-xs font-mono text-slate-600 dark:text-slate-400">
                Loaded: {uploadedFilename}
              </span>
            )}
          </div>

          {rawInput.trim() && (
            <button
              type="button"
              onClick={() => {
                setRawInput('');
                setUploadedFilename(null);
                setEmlQueue([]);
                setResults([]);
                setErrorMsg(null);
              }}
              className="inline-flex items-center gap-1 text-xs text-slate-500 dark:text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Clear</span>
            </button>
          )}
        </div>

        {/* Batch Textarea */}
        <textarea
          rows={7}
          value={rawInput}
          onChange={(e) => {
            setRawInput(e.target.value);
            setEmlQueue([]);
          }}
          placeholder={
            mode === 'urls'
              ? 'Paste one URL per line (or upload a CSV/TXT file):\nhttps://example.com/docs\nhttp://login-verify-portal.xyz/auth'
              : 'Paste multiple emails separated by "---" on its own line (or upload .eml / .csv / .txt files):\nSubject: Verify your account\nFrom: alert@example.xyz\nClick here to confirm password\n---\nSubject: Team sync notes\nFrom: alex@company.com\nSee agenda attached.'
          }
          className="w-full px-3.5 py-3 text-xs sm:text-sm font-mono bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-lg focus:outline-none focus:ring-2 focus:ring-cyan-500/30 focus:border-cyan-500 placeholder:text-slate-400 dark:placeholder:text-slate-500"
        />

        {errorMsg && (
          <div className="flex items-start gap-2.5 p-3 rounded-lg bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800/80 text-xs text-rose-700 dark:text-rose-300">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{errorMsg}</span>
          </div>
        )}

        {/* Progress & Run CTA */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex-1 max-w-md">
            {isScanning || progress.total > 0 ? (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
                  <span>{isScanning ? 'Scanning batch...' : 'Batch scan complete'}</span>
                  <span className="font-mono tabular-nums">
                    {progress.done} / {progress.total}
                  </span>
                </div>
                <div className="h-2 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
                  <div
                    style={{
                      width: `${
                        progress.total > 0
                          ? Math.round((progress.done / progress.total) * 100)
                          : 0
                      }%`,
                    }}
                    className="h-full bg-cyan-600 dark:bg-cyan-500 transition-all duration-150"
                  />
                </div>
              </div>
            ) : (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Each entry runs through the full {mode === 'urls' ? 'URL heuristic & spoofing' : 'email + extracted-URL + attachment + impersonation'} engine.
              </p>
            )}
          </div>

          <button
            type="button"
            disabled={isScanning || !rawInput.trim()}
            onClick={runBatchScan}
            className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-slate-900 dark:bg-cyan-600 hover:bg-slate-800 dark:hover:bg-cyan-500 disabled:opacity-50 rounded-lg transition-colors cursor-pointer"
          >
            {isScanning ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Scanning...</span>
              </>
            ) : (
              <>
                <ShieldAlert className="w-4 h-4" />
                <span>Run Bulk Scan</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Results Table Section */}
      {results.length > 0 && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
          {/* Summary KPI Strip & Actions */}
          <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-100 dark:border-slate-800 pb-4">
            <div className="flex flex-wrap items-center gap-4 text-xs">
              <div>
                <span className="text-slate-500 dark:text-slate-400">Total: </span>
                <span className="font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                  {results.length}
                </span>
              </div>
              <div>
                <span className="text-emerald-600 dark:text-emerald-400">Safe: </span>
                <span className="font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                  {counts.safe}
                </span>
              </div>
              <div>
                <span className="text-orange-600 dark:text-orange-400">Suspicious: </span>
                <span className="font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                  {counts.suspicious}
                </span>
              </div>
              <div>
                <span className="text-amber-600 dark:text-amber-400">Spam/Scam: </span>
                <span className="font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                  {counts.spam + counts.scam}
                </span>
              </div>
              <div>
                <span className="text-rose-600 dark:text-rose-400">Phishing/Malicious: </span>
                <span className="font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                  {counts.phishing + counts.malicious}
                </span>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={isSaving || savedToHistory}
                onClick={handleSaveToDb}
                className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg border transition-colors cursor-pointer ${
                  savedToHistory
                    ? 'bg-emerald-50 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800'
                    : 'bg-slate-900 dark:bg-cyan-600 text-white border-transparent hover:bg-slate-800 dark:hover:bg-cyan-500'
                }`}
              >
                {isSaving ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : savedToHistory ? (
                  <CheckCircle2 className="w-3.5 h-3.5" />
                ) : (
                  <Database className="w-3.5 h-3.5" />
                )}
                <span>{savedToHistory ? 'Saved to History' : 'Save Batch to History'}</span>
              </button>

              <button
                type="button"
                onClick={handleExportCsv}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export CSV</span>
              </button>

              <button
                type="button"
                onClick={handleExportPdf}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors cursor-pointer"
              >
                <FileText className="w-3.5 h-3.5" />
                <span>Export PDF</span>
              </button>
            </div>
          </div>

          {/* Search & Classification Filter */}
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1 bg-slate-100 dark:bg-slate-800 p-1 rounded-lg">
              {(['ALL', 'Safe', 'Suspicious', 'Spam', 'Phishing', 'Malicious', 'Scam'] as ClassificationFilter[]).map(
                (cls) => (
                  <button
                    key={cls}
                    type="button"
                    onClick={() => setClassificationFilter(cls)}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                      classificationFilter === cls
                        ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs font-semibold'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {cls === 'ALL' ? 'All Results' : cls}
                  </button>
                )
              )}
            </div>

            <div className="relative w-full lg:w-72">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by host, subject, signal..."
                className="w-full pl-9 pr-3 py-2 text-xs bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-lg focus:outline-none focus:ring-2 focus:ring-cyan-500/30"
              />
            </div>
          </div>

          {/* Table */}
          <div className="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 uppercase tracking-wider text-[11px]">
                  <th className="py-3 px-4 font-semibold">Target / Subject</th>
                  <th className="py-3 px-3 font-semibold">Classification</th>
                  <th className="py-3 px-3 font-semibold text-right">Score</th>
                  <th className="py-3 px-3 font-semibold text-right">Confidence</th>
                  <th className="py-3 px-4 font-semibold">Primary Indicator</th>
                  <th className="py-3 px-4 font-semibold text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {filteredResults.map((item) => {
                  const hydrated = rehydratePredictionInsights(item);
                  const cls = hydrated.scanClassification || 'Safe';
                  const isUrl = item.id.startsWith('bulk-url-');
                  return (
                    <tr
                      key={item.id}
                      className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="py-3 px-4 max-w-xs">
                        <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {item.inputSnapshot.subject}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono truncate">
                          {isUrl ? item.inputSnapshot.body : item.inputSnapshot.sender}
                        </div>
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <span
                          className={`inline-block px-2 py-0.5 text-[11px] font-semibold border rounded ${getClassificationBadgeClasses(
                            cls
                          )}`}
                        >
                          {cls}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-right font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                        {item.spamScore}%
                      </td>
                      <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                        {item.confidence}%
                      </td>
                      <td className="py-3 px-4 max-w-sm text-slate-600 dark:text-slate-300 truncate">
                        {item.detectedPatterns[0] || item.category}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        {isUrl && onInspectUrl ? (
                          <button
                            type="button"
                            onClick={() => onInspectUrl(item.inputSnapshot.body)}
                            className="inline-flex items-center gap-1 text-xs font-medium text-cyan-700 dark:text-cyan-400 hover:underline cursor-pointer"
                          >
                            <ExternalLink className="w-3.5 h-3.5" />
                            <span>Inspect URL</span>
                          </button>
                        ) : !isUrl && onInspectEmail ? (
                          <button
                            type="button"
                            onClick={() => onInspectEmail(hydrated)}
                            className="inline-flex items-center gap-1 text-xs font-medium text-cyan-700 dark:text-cyan-400 hover:underline cursor-pointer"
                          >
                            <Eye className="w-3.5 h-3.5" />
                            <span>View Details</span>
                          </button>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
                {filteredResults.length === 0 && (
                  <tr>
                    <td
                      colSpan={6}
                      className="py-10 text-center text-slate-500 dark:text-slate-400"
                    >
                      No batch results match your current filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
