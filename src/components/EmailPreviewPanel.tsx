import React, { useMemo, useState } from 'react';
import {
  Eye,
  Mail,
  Link2,
  ShieldAlert,
  ShieldCheck,
  Highlighter,
  FileCode2,
  AtSign,
  AlignLeft,
  AlertTriangle,
  Paperclip,
  ArrowUpRight,
} from 'lucide-react';
import { PredictionResult } from '../types';
import { analyzeEmailHeaders } from '../services/emailHeaderService';
import { analyzeUrl, extractAllUrlsFromText } from '../services/urlAnalysisService';
import { detectAttachmentThreats } from '../services/attachmentAnalysisService';

interface EmailPreviewPanelProps {
  result: PredictionResult | null;
  draftSubject: string;
  draftSender: string;
  draftBody: string;
  draftRawHeaders?: string;
  onInspectUrl?: (url: string) => void;
}

const SUSPICIOUS_TLDS = ['.xyz', '.top', '.buzz', '.work', '.click', '.monster', '.support-verify'];

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function extractSenderDomain(sender: string): string {
  const match = sender.match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  return match ? match[1].toLowerCase() : '';
}

interface HighlightSegment {
  text: string;
  kind: 'plain' | 'url' | 'cue';
}

function tokenizeHighlightedText(
  text: string,
  cues: string[],
  enableHighlights: boolean
): HighlightSegment[] {
  if (!text) return [];
  if (!enableHighlights) {
    return [{ text, kind: 'plain' }];
  }

  const cleanCues = Array.from(
    new Set(cues.map((c) => c.trim()).filter((c) => c.length >= 2))
  )
    .sort((a, b) => b.length - a.length)
    .slice(0, 25);

  const parts: string[] = ['https?:\\/\\/[^\\s<>"\')]+'];
  if (cleanCues.length > 0) {
    parts.push(...cleanCues.map(escapeRegex));
  }

  const combinedRegex = new RegExp(`(${parts.join('|')})`, 'gi');
  const segments: HighlightSegment[] = [];
  let lastIndex = 0;

  for (const match of text.matchAll(combinedRegex)) {
    const idx = match.index ?? 0;
    if (idx > lastIndex) {
      segments.push({ text: text.slice(lastIndex, idx), kind: 'plain' });
    }
    const matchedText = match[0];
    const isUrl = /^https?:\/\//i.test(matchedText);
    segments.push({
      text: matchedText,
      kind: isUrl ? 'url' : 'cue',
    });
    lastIndex = idx + matchedText.length;
  }

  if (lastIndex < text.length) {
    segments.push({ text: text.slice(lastIndex), kind: 'plain' });
  }

  return segments;
}

export const EmailPreviewPanel: React.FC<EmailPreviewPanelProps> = ({
  result,
  draftSubject,
  draftSender,
  draftBody,
  draftRawHeaders = '',
  onInspectUrl,
}) => {
  const [highlightSignals, setHighlightSignals] = useState(true);
  const [viewMode, setViewMode] = useState<'rendered' | 'structure'>('rendered');

  const isDraftMode = !result;
  const activeSubject = result ? result.inputSnapshot.subject : draftSubject.trim() || '(No Subject)';
  const activeSender = result ? result.inputSnapshot.sender : draftSender.trim() || '(Unspecified Sender)';
  const activeBody = result ? result.inputSnapshot.body : draftBody;
  const activeRawHeaders = result
    ? result.inputSnapshot.rawHeaders || ''
    : draftRawHeaders;

  const hasUnsavedDraftChanges = Boolean(
    result &&
      (draftBody.trim().length > 0 ||
        draftSubject.trim().length > 0 ||
        draftSender.trim().length > 0 ||
        draftRawHeaders.trim().length > 0) &&
      (draftBody !== result.inputSnapshot.body ||
        (draftSubject || '(No Subject)') !== result.inputSnapshot.subject ||
        (draftSender || '(Unspecified Sender)') !== result.inputSnapshot.sender ||
        draftRawHeaders.trim() !== (result.inputSnapshot.rawHeaders || '').trim())
  );

  const parsedHeaderEval = useMemo(
    () =>
      result?.headerAnalysis ||
      analyzeEmailHeaders({
        sender: activeSender === '(Unspecified Sender)' ? '' : activeSender,
        subject: activeSubject === '(No Subject)' ? '' : activeSubject,
        body: activeBody,
        rawHeaders: activeRawHeaders,
      }),
    [result, activeSender, activeSubject, activeBody, activeRawHeaders]
  );

  const detectedCues = useMemo(() => {
    if (!result) return [];
    const rf = result.riskFactors;
    return [
      ...(rf?.urgencyRisk?.detectedItems || []),
      ...(rf?.financialRisk?.detectedItems || []),
      ...(rf?.phishingRisk?.detectedItems || []),
    ];
  }, [result]);

  const senderDomain = useMemo(() => extractSenderDomain(activeSender), [activeSender]);
  const isSuspiciousSenderDomain = useMemo(
    () =>
      Boolean(
        (senderDomain && SUSPICIOUS_TLDS.some((tld) => senderDomain.includes(tld))) ||
          parsedHeaderEval.headerRiskScore >= 35
      ),
    [senderDomain, parsedHeaderEval.headerRiskScore]
  );

  const extractedUrlScans = useMemo(() => {
    if (result?.extractedUrlAnalyses && result.extractedUrlAnalyses.length > 0) {
      return result.extractedUrlAnalyses;
    }
    const urls = extractAllUrlsFromText(`${activeSubject}\n${activeBody}`);
    return urls.map((url) => {
      const scan = analyzeUrl(url, 0.45);
      return {
        url,
        normalizedUrl: scan.components.normalizedUrl,
        hostname: scan.components.hostname,
        riskScore: scan.riskScore,
        verdict: scan.verdict,
        category: scan.category,
        topSignals: scan.detectedSignals.slice(0, 2),
      };
    });
  }, [result, activeSubject, activeBody]);

  const attachmentWarnings = useMemo(() => {
    if (result?.attachmentWarnings) return result.attachmentWarnings;
    return detectAttachmentThreats({
      subject: activeSubject === '(No Subject)' ? '' : activeSubject,
      body: activeBody,
      rawHeaders: activeRawHeaders,
    });
  }, [result, activeSubject, activeBody, activeRawHeaders]);

  const subjectSegments = useMemo(
    () => tokenizeHighlightedText(activeSubject, detectedCues, highlightSignals),
    [activeSubject, detectedCues, highlightSignals]
  );

  const bodySegments = useMemo(
    () => tokenizeHighlightedText(activeBody, detectedCues, highlightSignals),
    [activeBody, detectedCues, highlightSignals]
  );

  const bodyMetrics = useMemo(() => {
    if (result?.metrics) return result.metrics;
    const words = activeBody.trim() ? activeBody.trim().split(/\s+/).length : 0;
    const chars = activeBody.length;
    const letters = activeBody.replace(/[^a-zA-Z]/g, '');
    const uppercase = letters.replace(/[^A-Z]/g, '').length;
    const capsRatioPercent = letters.length > 0 ? Math.round((uppercase / letters.length) * 100) : 0;
    const exclamationCount = (activeBody.match(/!/g) || []).length;
    const dollarSignCount = (activeBody.match(/\$/g) || []).length;
    return {
      charCount: chars,
      wordCount: words,
      sentenceCount: activeBody.split(/[.!?]+/).filter((s) => s.trim().length > 0).length,
      capsRatioPercent,
      exclamationCount,
      dollarSignCount,
      linkCount: extractedUrlScans.length,
    };
  }, [result, activeBody, extractedUrlScans.length]);

  const subjectUppercaseRatio = useMemo(() => {
    const letters = activeSubject.replace(/[^a-zA-Z]/g, '');
    if (!letters.length) return 0;
    const upper = letters.replace(/[^A-Z]/g, '').length;
    return Math.round((upper / letters.length) * 100);
  }, [activeSubject]);

  const hasContent = Boolean(
    result || draftBody.trim() || draftSubject.trim() || draftSender.trim() || draftRawHeaders.trim()
  );

  return (
    <aside
      aria-label="Email Preview side-panel"
      className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xs overflow-hidden flex flex-col"
    >
      {/* Panel Top Bar */}
      <div className="px-4 py-3.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/60 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <div className="p-1.5 rounded-lg bg-indigo-50 dark:bg-indigo-950/60 border border-indigo-100 dark:border-indigo-900 text-indigo-600 dark:text-indigo-400 shrink-0">
            <Eye className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-bold text-slate-900 dark:text-white truncate">
                Email Preview
              </h2>
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                {isDraftMode ? 'Draft' : 'Scanned'}
              </span>
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
              Header, attachments &amp; extracted URLs
            </p>
          </div>
        </div>

        {/* View Controls */}
        {hasContent && (
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setHighlightSignals((prev) => !prev)}
              aria-pressed={highlightSignals}
              className={`inline-flex items-center gap-1 px-2 py-1 text-[11px] font-semibold rounded-md border transition-colors cursor-pointer ${
                highlightSignals
                  ? 'bg-amber-50 dark:bg-amber-950/50 text-amber-800 dark:text-amber-300 border-amber-300 dark:border-amber-800'
                  : 'bg-white dark:bg-slate-800 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700'
              }`}
              title="Highlight scanned URLs and threat cues inside the rendered email"
            >
              <Highlighter className="w-3 h-3" />
              <span>Signals</span>
            </button>

            <button
              type="button"
              onClick={() =>
                setViewMode((prev) => (prev === 'rendered' ? 'structure' : 'rendered'))
              }
              className={`inline-flex items-center gap-1 px-2 py-1 text-[11px] font-semibold rounded-md border transition-colors cursor-pointer ${
                viewMode === 'structure'
                  ? 'bg-slate-900 dark:bg-indigo-600 text-white border-slate-900 dark:border-indigo-500'
                  : 'bg-white dark:bg-slate-800 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700'
              }`}
              title="Toggle between rendered email view and raw scanner input structure"
            >
              <FileCode2 className="w-3 h-3" />
              <span>{viewMode === 'rendered' ? 'Structure' : 'Rendered'}</span>
            </button>
          </div>
        )}
      </div>

      {/* Unsaved draft notice */}
      {hasUnsavedDraftChanges && (
        <div className="px-4 py-2 bg-amber-50/90 dark:bg-amber-950/40 border-b border-amber-200 dark:border-amber-900 text-[11px] text-amber-900 dark:text-amber-200 flex items-center gap-1.5">
          <AlertTriangle className="w-3.5 h-3.5 text-amber-700 dark:text-amber-400 shrink-0" />
          <span>Showing last analyzed email. Click Analyze Email to inspect your updated input.</span>
        </div>
      )}

      {!hasContent ? (
        <div className="p-8 text-center flex-1 flex flex-col items-center justify-center">
          <div className="w-11 h-11 rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-400 flex items-center justify-center mb-3">
            <Mail className="w-5 h-5" />
          </div>
          <h3 className="text-sm font-bold text-slate-900 dark:text-white">No Email Loaded Yet</h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 max-w-xs mt-1 leading-relaxed">
            Select a sample or paste an email to inspect the parsed headers, attachments, and embedded URLs.
          </p>
        </div>
      ) : viewMode === 'rendered' ? (
        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {/* 1. HEADER SECTION */}
          <section aria-label="Scanned email header" className="p-4 bg-slate-50/50 dark:bg-slate-950/40 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-indigo-700 dark:text-indigo-400">
                <AtSign className="w-3.5 h-3.5" />
                Header Envelope
              </span>
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                Subject CAPS: {subjectUppercaseRatio}%
              </span>
            </div>

            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-100 dark:divide-slate-800 text-xs">
              <div className="px-3 py-2 flex items-start justify-between gap-2">
                <div className="min-w-0 flex-1">
                  <span className="text-[11px] font-semibold text-slate-400 dark:text-slate-500 block">
                    From
                  </span>
                  <span className="font-mono text-slate-800 dark:text-slate-100 break-all font-medium">
                    {activeSender}
                  </span>
                </div>
                {senderDomain && (
                  <span
                    className={`shrink-0 mt-1 inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-semibold border ${
                      isSuspiciousSenderDomain
                        ? 'bg-rose-50 dark:bg-rose-950/50 text-rose-700 dark:text-rose-300 border-rose-200 dark:border-rose-800'
                        : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700'
                    }`}
                    title={`Extracted sender domain: ${senderDomain}`}
                  >
                    {isSuspiciousSenderDomain ? (
                      <ShieldAlert className="w-2.5 h-2.5" />
                    ) : (
                      <ShieldCheck className="w-2.5 h-2.5 text-emerald-600 dark:text-emerald-400" />
                    )}
                    <span>{senderDomain}</span>
                  </span>
                )}
              </div>

              <div className="px-3 py-2">
                <span className="text-[11px] font-semibold text-slate-400 dark:text-slate-500 block mb-0.5">
                  Subject
                </span>
                <div className="font-semibold text-slate-900 dark:text-white leading-snug break-words">
                  {subjectSegments.map((seg, i) =>
                    seg.kind === 'cue' ? (
                      <mark
                        key={i}
                        className="bg-amber-200/80 dark:bg-amber-500/30 text-slate-900 dark:text-amber-100 px-0.5 rounded-xs font-bold"
                        title="Flagged threat cue in header subject"
                      >
                        {seg.text}
                      </mark>
                    ) : seg.kind === 'url' ? (
                      <span
                        key={i}
                        className="font-mono text-[11px] bg-rose-50 dark:bg-rose-950/50 text-rose-700 dark:text-rose-300 border border-rose-200 dark:border-rose-800 px-1 rounded-xs break-all"
                      >
                        {seg.text}
                      </span>
                    ) : (
                      <React.Fragment key={i}>{seg.text}</React.Fragment>
                    )
                  )}
                </div>
              </div>

              {(parsedHeaderEval.hasRawHeaders || parsedHeaderEval.anomalies.length > 0) && (
                <div className="px-3 py-2 space-y-1.5 bg-slate-50/70 dark:bg-slate-950/50 text-[11px]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-mono text-[10px]">
                      {(['spf', 'dkim', 'dmarc'] as const).map((mech) => {
                        const val = parsedHeaderEval[mech];
                        const color =
                          val === 'pass'
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : val === 'fail'
                            ? 'text-rose-700 dark:text-rose-400 font-bold'
                            : val === 'softfail' || val === 'none'
                            ? 'text-amber-700 dark:text-amber-400 font-bold'
                            : 'text-slate-500 dark:text-slate-400';
                        return (
                          <span key={mech} className={color}>
                            {mech.toUpperCase()}:{val}
                          </span>
                        );
                      })}
                    </div>
                    <span className="font-mono tabular-nums text-[10px] text-slate-500 dark:text-slate-400">
                      {parsedHeaderEval.receivedCount} hop{parsedHeaderEval.receivedCount === 1 ? '' : 's'}
                    </span>
                  </div>
                  {parsedHeaderEval.replyTo && (
                    <div className="text-[10px] font-mono text-slate-600 dark:text-slate-300 truncate">
                      Reply-To: {parsedHeaderEval.replyTo}
                    </div>
                  )}
                  {parsedHeaderEval.anomalies.length > 0 && (
                    <div className="text-[10px] font-semibold text-rose-700 dark:text-rose-400">
                      {parsedHeaderEval.anomalies.map((a) => a.title).join(' · ')}
                    </div>
                  )}
                </div>
              )}
            </div>
          </section>

          {/* 2. BODY SECTION */}
          <section aria-label="Scanned email body" className="p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                <AlignLeft className="w-3.5 h-3.5" />
                Body Payload
              </span>
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                {bodyMetrics.wordCount}w · {bodyMetrics.charCount}c · {extractedUrlScans.length} URL
                {extractedUrlScans.length === 1 ? '' : 's'}
              </span>
            </div>

            <div className="bg-slate-50/70 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 text-xs text-slate-800 dark:text-slate-200 whitespace-pre-wrap leading-relaxed max-h-72 overflow-y-auto break-words">
              {activeBody ? (
                bodySegments.map((seg, i) =>
                  seg.kind === 'url' ? (
                    <span
                      key={i}
                      className="inline font-mono text-[11px] bg-rose-50 dark:bg-rose-950/50 text-rose-700 dark:text-rose-300 border border-rose-200 dark:border-rose-800 px-1 rounded break-all"
                      title="Extracted URL (disabled for safety)"
                    >
                      {seg.text}
                    </span>
                  ) : seg.kind === 'cue' ? (
                    <mark
                      key={i}
                      className="bg-amber-200/80 dark:bg-amber-500/30 text-slate-900 dark:text-amber-100 px-0.5 rounded-xs font-semibold"
                      title="Matched threat phrase"
                    >
                      {seg.text}
                    </mark>
                  ) : (
                    <React.Fragment key={i}>{seg.text}</React.Fragment>
                  )
                )
              ) : (
                <span className="italic text-slate-400 dark:text-slate-500">(Empty email body)</span>
              )}
            </div>

            {/* Attachment Warnings */}
            {attachmentWarnings.length > 0 && (
              <div className="border border-rose-200 dark:border-rose-900/80 bg-rose-50/60 dark:bg-rose-950/30 rounded-lg p-2.5 space-y-1.5">
                <div className="flex items-center justify-between text-[11px] font-semibold text-rose-800 dark:text-rose-300">
                  <span className="inline-flex items-center gap-1.5">
                    <Paperclip className="w-3.5 h-3.5" />
                    Attachment Warnings ({attachmentWarnings.length})
                  </span>
                  <span className="font-mono text-[10px]">Do not open</span>
                </div>
                <div className="space-y-1">
                  {attachmentWarnings.map((att) => (
                    <div
                      key={att.filename}
                      className="flex items-center justify-between gap-2 px-2 py-1 rounded bg-white/90 dark:bg-slate-900/90 border border-rose-200/70 dark:border-rose-900/70 text-[11px]"
                    >
                      <span className="font-mono text-slate-800 dark:text-slate-200 truncate" title={att.filename}>
                        {att.filename}
                      </span>
                      <span className="shrink-0 font-mono text-[10px] font-bold text-rose-700 dark:text-rose-400 uppercase">
                        {att.riskLevel} · {att.extension}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Extracted Embedded URLs with per-URL Risk Score */}
            {extractedUrlScans.length > 0 && (
              <div className="border border-slate-200 dark:border-slate-800 rounded-lg p-2.5 space-y-1.5 bg-white dark:bg-slate-900/70">
                <div className="flex items-center justify-between text-[11px] font-semibold text-slate-700 dark:text-slate-200">
                  <span className="inline-flex items-center gap-1.5">
                    <Link2 className="w-3.5 h-3.5 text-indigo-600 dark:text-indigo-400" />
                    Extracted URLs ({extractedUrlScans.length})
                  </span>
                  <span className="text-[10px] text-slate-400 dark:text-slate-500 font-normal">
                    Auto-screened
                  </span>
                </div>
                <div className="space-y-1.5">
                  {extractedUrlScans.map((entry) => (
                    <div
                      key={entry.url}
                      className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-slate-50 dark:bg-slate-950/70 border border-slate-100 dark:border-slate-800 text-[11px]"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="font-mono text-slate-800 dark:text-slate-200 truncate" title={entry.url}>
                          {entry.hostname || entry.url}
                        </div>
                        <div className="text-[10px] font-mono text-slate-400 dark:text-slate-500 truncate">
                          {entry.url}
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <span
                          className={`font-mono tabular-nums font-bold text-[10px] ${
                            entry.verdict === 'MALICIOUS'
                              ? 'text-rose-700 dark:text-rose-400'
                              : entry.verdict === 'SUSPICIOUS'
                              ? 'text-amber-700 dark:text-amber-400'
                              : 'text-emerald-700 dark:text-emerald-400'
                          }`}
                        >
                          {entry.verdict} · {entry.riskScore}%
                        </span>
                        {onInspectUrl && (
                          <button
                            type="button"
                            onClick={() => onInspectUrl(entry.url)}
                            className="p-1 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-50 dark:hover:bg-indigo-950/60 rounded cursor-pointer"
                            title="Inspect URL in URL Scanner"
                            aria-label={`Inspect ${entry.hostname}`}
                          >
                            <ArrowUpRight className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>
        </div>
      ) : (
        <div className="p-4 space-y-3 text-xs">
          <div className="bg-slate-900 dark:bg-slate-950 text-slate-100 rounded-lg p-3 font-mono text-[11px] space-y-2.5 overflow-x-auto border border-slate-800">
            <div>
              <div className="text-indigo-300 font-bold mb-1">
                [1] SCANNED HEADER FIELDS
              </div>
              <div className="text-slate-300">
                <span className="text-slate-500">subject: </span>
                &quot;{activeSubject}&quot;
              </div>
              <div className="text-slate-300">
                <span className="text-slate-500">sender:  </span>
                &quot;{activeSender}&quot;
              </div>
              <div className="text-slate-400">
                <span className="text-slate-500">domain:  </span>
                {senderDomain || '(none)'}{' '}
                {isSuspiciousSenderDomain ? '[SUSPICIOUS_DOMAIN]' : ''}
              </div>
              <div className="text-slate-300">
                <span className="text-slate-500">auth:    </span>
                SPF={parsedHeaderEval.spf} · DKIM={parsedHeaderEval.dkim} · DMARC={parsedHeaderEval.dmarc}
              </div>
              {parsedHeaderEval.replyToDomain && (
                <div className="text-slate-300">
                  <span className="text-slate-500">reply_to:</span>
                  {parsedHeaderEval.replyToDomain}
                </div>
              )}
              {parsedHeaderEval.returnPathDomain && (
                <div className="text-slate-300">
                  <span className="text-slate-500">ret_path:</span>
                  {parsedHeaderEval.returnPathDomain}
                </div>
              )}
              <div className="text-slate-400">
                <span className="text-slate-500">hops/ip: </span>
                {parsedHeaderEval.receivedCount} ({parsedHeaderEval.originatingIps.join(', ') || 'none'}) · risk {parsedHeaderEval.headerRiskScore}%
              </div>
            </div>

            <div className="border-t border-slate-700 pt-2">
              <div className="text-emerald-300 font-bold mb-1">
                [2] SCANNED BODY METRICS &amp; PAYLOAD
              </div>
              <div className="text-slate-300 grid grid-cols-2 gap-x-3 gap-y-0.5 mb-2">
                <span>words: {bodyMetrics.wordCount}</span>
                <span>chars: {bodyMetrics.charCount}</span>
                <span>caps_ratio: {bodyMetrics.capsRatioPercent}%</span>
                <span>links: {extractedUrlScans.length}</span>
                <span>attachments: {attachmentWarnings.length}</span>
                <span>currency_$: {bodyMetrics.dollarSignCount}</span>
              </div>
              <div className="bg-slate-950/70 border border-slate-800 rounded p-2 text-slate-300 whitespace-pre-wrap max-h-56 overflow-y-auto break-words">
                {activeBody || '(empty)'}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Transparency Footer */}
      {hasContent && (
        <div className="px-4 py-2.5 bg-slate-50 dark:bg-slate-950/60 border-t border-slate-200 dark:border-slate-800 text-[11px] text-slate-500 dark:text-slate-400 flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono tabular-nums">
            Signals: {highlightSignals ? detectedCues.length + extractedUrlScans.length + attachmentWarnings.length : 0}
          </span>
          <span className="font-mono tabular-nums">
            CAPS {bodyMetrics.capsRatioPercent}% · ! ×{bodyMetrics.exclamationCount} · $ ×
            {bodyMetrics.dollarSignCount}
          </span>
        </div>
      )}
    </aside>
  );
};
