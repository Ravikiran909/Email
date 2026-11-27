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
} from 'lucide-react';
import { PredictionResult } from '../types';

interface EmailPreviewPanelProps {
  result: PredictionResult | null;
  draftSubject: string;
  draftSender: string;
  draftBody: string;
}

const SUSPICIOUS_TLDS = ['.xyz', '.top', '.buzz', '.work', '.click', '.monster', '.support-verify'];

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function extractSenderDomain(sender: string): string {
  const match = sender.match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  return match ? match[1].toLowerCase() : '';
}

function extractUrls(text: string): string[] {
  const matches = text.match(/https?:\/\/[^\s<>"')]+/gi);
  if (!matches) return [];
  return Array.from(new Set(matches));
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
}) => {
  const [highlightSignals, setHighlightSignals] = useState(true);
  const [viewMode, setViewMode] = useState<'rendered' | 'structure'>('rendered');

  const isDraftMode = !result;
  const activeSubject = result ? result.inputSnapshot.subject : draftSubject.trim() || '(No Subject)';
  const activeSender = result ? result.inputSnapshot.sender : draftSender.trim() || '(Unspecified Sender)';
  const activeBody = result ? result.inputSnapshot.body : draftBody;

  const hasUnsavedDraftChanges = Boolean(
    result &&
      (draftBody.trim().length > 0 ||
        draftSubject.trim().length > 0 ||
        draftSender.trim().length > 0) &&
      (draftBody !== result.inputSnapshot.body ||
        (draftSubject || '(No Subject)') !== result.inputSnapshot.subject ||
        (draftSender || '(Unspecified Sender)') !== result.inputSnapshot.sender)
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
    () => Boolean(senderDomain && SUSPICIOUS_TLDS.some((tld) => senderDomain.includes(tld))),
    [senderDomain]
  );

  const bodyUrls = useMemo(() => extractUrls(activeBody), [activeBody]);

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
      linkCount: bodyUrls.length,
    };
  }, [result, activeBody, bodyUrls.length]);

  const subjectUppercaseRatio = useMemo(() => {
    const letters = activeSubject.replace(/[^a-zA-Z]/g, '');
    if (!letters.length) return 0;
    const upper = letters.replace(/[^A-Z]/g, '').length;
    return Math.round((upper / letters.length) * 100);
  }, [activeSubject]);

  const hasContent = Boolean(result || draftBody.trim() || draftSubject.trim() || draftSender.trim());

  return (
    <aside
      aria-label="Email Preview side-panel"
      className="bg-white border border-slate-200 rounded-xl shadow-xs overflow-hidden flex flex-col"
    >
      {/* Panel Top Bar */}
      <div className="px-4 py-3.5 border-b border-slate-200 bg-slate-50/80 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <div className="p-1.5 rounded-lg bg-indigo-50 border border-indigo-100 text-indigo-600 shrink-0">
            <Eye className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-bold text-slate-900 truncate">
                Email Preview
              </h2>
              <span
                className={`text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded border ${
                  isDraftMode
                    ? 'bg-slate-100 text-slate-600 border-slate-200'
                    : 'bg-indigo-50 text-indigo-700 border-indigo-200'
                }`}
              >
                {isDraftMode ? 'Draft' : 'Scanned'}
              </span>
            </div>
            <p className="text-[11px] text-slate-500 truncate">
              Header vs. Body structure inspected by scanner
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
                  ? 'bg-amber-50 text-amber-800 border-amber-300'
                  : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'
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
                  ? 'bg-slate-900 text-white border-slate-900'
                  : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'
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
        <div className="px-4 py-2 bg-amber-50/90 border-b border-amber-200 text-[11px] text-amber-900 flex items-center gap-1.5">
          <AlertTriangle className="w-3.5 h-3.5 text-amber-700 shrink-0" />
          <span>Showing last analyzed email. Click Analyze Email to preview your updated input.</span>
        </div>
      )}

      {!hasContent ? (
        /* Empty State */
        <div className="p-8 text-center flex-1 flex flex-col items-center justify-center">
          <div className="w-11 h-11 rounded-xl bg-slate-100 text-slate-400 flex items-center justify-center mb-3">
            <Mail className="w-5 h-5" />
          </div>
          <h3 className="text-sm font-bold text-slate-900">No Email Loaded Yet</h3>
          <p className="text-xs text-slate-500 max-w-xs mt-1 leading-relaxed">
            Select a sample or paste an email to inspect the parsed header fields and message body that the detector scans.
          </p>
        </div>
      ) : viewMode === 'rendered' ? (
        /* Rendered Header vs. Body View */
        <div className="divide-y divide-slate-200">
          {/* 1. HEADER SECTION */}
          <section aria-label="Scanned email header" className="p-4 bg-slate-50/50 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider text-indigo-700 bg-indigo-50 border border-indigo-200 px-2 py-0.5 rounded">
                <AtSign className="w-3 h-3" />
                Header Envelope
              </span>
              <span className="text-[10px] font-mono text-slate-500 tabular-nums">
                Subject CAPS: {subjectUppercaseRatio}%
              </span>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-100 text-xs">
              {/* From / Sender Row */}
              <div className="px-3 py-2 flex items-start justify-between gap-2">
                <div className="min-w-0 flex-1">
                  <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block">
                    From
                  </span>
                  <span className="font-mono text-slate-800 break-all font-medium">
                    {activeSender}
                  </span>
                </div>
                {senderDomain && (
                  <span
                    className={`shrink-0 mt-1 inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-semibold border ${
                      isSuspiciousSenderDomain
                        ? 'bg-rose-50 text-rose-700 border-rose-200'
                        : 'bg-slate-100 text-slate-600 border-slate-200'
                    }`}
                    title={`Extracted sender domain: ${senderDomain}`}
                  >
                    {isSuspiciousSenderDomain ? (
                      <ShieldAlert className="w-2.5 h-2.5" />
                    ) : (
                      <ShieldCheck className="w-2.5 h-2.5 text-emerald-600" />
                    )}
                    <span>{senderDomain}</span>
                  </span>
                )}
              </div>

              {/* Subject Row */}
              <div className="px-3 py-2">
                <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block mb-0.5">
                  Subject
                </span>
                <div className="font-semibold text-slate-900 leading-snug break-words">
                  {subjectSegments.map((seg, i) =>
                    seg.kind === 'cue' ? (
                      <mark
                        key={i}
                        className="bg-amber-200/80 text-slate-900 px-0.5 rounded-xs font-bold"
                        title="Flagged threat cue in header subject"
                      >
                        {seg.text}
                      </mark>
                    ) : seg.kind === 'url' ? (
                      <span
                        key={i}
                        className="font-mono text-[11px] bg-rose-50 text-rose-700 border border-rose-200 px-1 rounded-xs break-all"
                      >
                        {seg.text}
                      </span>
                    ) : (
                      <React.Fragment key={i}>{seg.text}</React.Fragment>
                    )
                  )}
                </div>
              </div>
            </div>
          </section>

          {/* 2. BODY SECTION */}
          <section aria-label="Scanned email body" className="p-4 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider text-slate-700 bg-slate-100 border border-slate-200 px-2 py-0.5 rounded">
                <AlignLeft className="w-3 h-3" />
                Body Payload
              </span>
              <span className="text-[10px] font-mono text-slate-500 tabular-nums">
                {bodyMetrics.wordCount}w · {bodyMetrics.charCount}c · {bodyMetrics.linkCount} URL
                {bodyMetrics.linkCount === 1 ? '' : 's'}
              </span>
            </div>

            <div className="bg-slate-50/70 border border-slate-200 rounded-lg p-3.5 text-xs text-slate-800 whitespace-pre-wrap leading-relaxed max-h-80 overflow-y-auto break-words selection:bg-indigo-100">
              {activeBody ? (
                bodySegments.map((seg, i) =>
                  seg.kind === 'url' ? (
                    <span
                      key={i}
                      className="inline font-mono text-[11px] bg-rose-50 text-rose-700 border border-rose-200 px-1 py-0.2 rounded break-all"
                      title="Scanned URL (disabled for safety)"
                    >
                      {seg.text}
                    </span>
                  ) : seg.kind === 'cue' ? (
                    <mark
                      key={i}
                      className="bg-amber-200/80 text-slate-900 px-0.5 rounded-xs font-semibold"
                      title="Matched threat phrase"
                    >
                      {seg.text}
                    </mark>
                  ) : (
                    <React.Fragment key={i}>{seg.text}</React.Fragment>
                  )
                )
              ) : (
                <span className="italic text-slate-400">(Empty email body)</span>
              )}
            </div>

            {/* Extracted Embedded URLs */}
            {bodyUrls.length > 0 && (
              <div className="bg-white border border-slate-200 rounded-lg p-2.5 space-y-1.5">
                <div className="flex items-center justify-between text-[11px] font-semibold text-slate-700">
                  <span className="inline-flex items-center gap-1.5">
                    <Link2 className="w-3.5 h-3.5 text-indigo-600" />
                    Extracted Body URLs ({bodyUrls.length})
                  </span>
                  <span className="text-[10px] text-slate-400 font-normal">Non-clickable</span>
                </div>
                <div className="space-y-1">
                  {bodyUrls.map((url) => {
                    const isInsecureHttp = url.toLowerCase().startsWith('http://');
                    const hasRiskyTld = SUSPICIOUS_TLDS.some((tld) =>
                      url.toLowerCase().includes(tld)
                    );
                    return (
                      <div
                        key={url}
                        className="flex items-center justify-between gap-2 px-2 py-1 rounded bg-slate-50 border border-slate-100 text-[11px]"
                      >
                        <span className="font-mono text-slate-700 truncate" title={url}>
                          {url}
                        </span>
                        <span
                          className={`shrink-0 text-[10px] font-mono font-bold px-1.5 py-0.5 rounded ${
                            isInsecureHttp || hasRiskyTld
                              ? 'bg-rose-100 text-rose-700'
                              : 'bg-emerald-100 text-emerald-700'
                          }`}
                        >
                          {isInsecureHttp ? 'HTTP' : 'HTTPS'}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </section>
        </div>
      ) : (
        /* Raw Scanner Input Structure View */
        <div className="p-4 space-y-3 text-xs">
          <div className="bg-slate-900 text-slate-100 rounded-lg p-3 font-mono text-[11px] space-y-2.5 overflow-x-auto">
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
                {isSuspiciousSenderDomain ? '[SUSPICIOUS_TLD]' : ''}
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
                <span>links: {bodyMetrics.linkCount}</span>
                <span>exclamations: {bodyMetrics.exclamationCount}</span>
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
        <div className="px-4 py-2.5 bg-slate-50 border-t border-slate-200 text-[11px] text-slate-500 flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono tabular-nums">
            Signals highlighted: {highlightSignals ? detectedCues.length + bodyUrls.length : 0}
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
