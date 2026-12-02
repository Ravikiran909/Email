import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  BookmarkPlus,
  Bot,
  Check,
  Clipboard,
  Clock,
  Copy,
  ExternalLink,
  HelpCircle,
  Link2,
  Mail,
  MessageSquare,
  Phone,
  Plus,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Smartphone,
  Trash2,
} from 'lucide-react';
import {
  EmergencyAlertChannel,
  EmergencyAlertLog,
  EmergencyDetectionContext,
  PredictionResult,
} from '../types';
import {
  analyzeSmsMessage,
  SAMPLE_SMS_THREADS,
  SmsAnalysisResult,
} from '../services/smsAnalysisService';

interface SmsBubble {
  id: string;
  direction: 'incoming' | 'outgoing';
  text: string;
  timeLabel: string;
  analysis?: SmsAnalysisResult;
}

interface MessengerThread {
  id: string;
  title: string;
  sender: string;
  senderLabel: string;
  isSample: boolean;
  messages: SmsBubble[];
}

interface SmsMessengerScannerProps {
  threshold: number;
  onThresholdChange: (threshold: number) => void;
  onSaveToHistory: (prediction: PredictionResult) => Promise<void>;
  onInspectUrl?: (url: string) => void;
  onAskAiAboutScan?: (prediction: PredictionResult) => void;
  onRequestEmergencyAlert?: (
    detection: EmergencyDetectionContext,
    channel: EmergencyAlertChannel
  ) => void;
  latestEmergencyLog?: EmergencyAlertLog | null;
  initialSms?: { sender: string; body: string } | null;
  onClearInitialSms?: () => void;
}

function buildInitialThreads(threshold: number): MessengerThread[] {
  return SAMPLE_SMS_THREADS.map((sample) => {
    const messages: SmsBubble[] = sample.messages.map((msg) => ({
      id: msg.id,
      direction: msg.direction,
      text: msg.text,
      timeLabel: msg.timeLabel,
      analysis:
        msg.direction === 'incoming'
          ? analyzeSmsMessage({
              sender: sample.sender,
              messageText: msg.text,
              threshold,
            })
          : undefined,
    }));

    return {
      id: sample.id,
      title: sample.title,
      sender: sample.sender,
      senderLabel: sample.senderLabel,
      isSample: true,
      messages,
    };
  });
}

function formatNowTime(): string {
  return new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function renderTextWithHighlightedLinks(
  text: string,
  onInspectUrl?: (url: string) => void
): React.ReactNode {
  const urlRegex = /(https?:\/\/[^\s<>()]+|(?:bit\.ly|tinyurl\.com|rb\.gy|is\.gd|short\.gy)\/[^\s<>()]+)/gi;
  const parts = text.split(urlRegex);
  if (parts.length <= 1) return text;

  return parts.map((part, idx) => {
    if (!part) return null;
    const isUrl =
      /^https?:\/\//i.test(part) ||
      /^(?:bit\.ly|tinyurl\.com|rb\.gy|is\.gd|short\.gy)\//i.test(part);
    if (!isUrl) {
      return <React.Fragment key={idx}>{part}</React.Fragment>;
    }
    const normalized = /^https?:\/\//i.test(part) ? part : `https://${part}`;
    return (
      <button
        key={idx}
        type="button"
        onClick={(e) => {
          e.stopPropagation();
          onInspectUrl?.(normalized);
        }}
        title="Inspect link in URL Scanner"
        className="inline underline decoration-dotted underline-offset-2 font-mono font-semibold text-indigo-600 dark:text-cyan-300 hover:text-indigo-800 dark:hover:text-cyan-200 cursor-pointer break-all text-left"
      >
        {part}
      </button>
    );
  });
}

export const SmsMessengerScanner: React.FC<SmsMessengerScannerProps> = ({
  threshold,
  onThresholdChange,
  onSaveToHistory,
  onInspectUrl,
  onAskAiAboutScan,
  onRequestEmergencyAlert,
  latestEmergencyLog,
  initialSms,
  onClearInitialSms,
}) => {
  const [threads, setThreads] = useState<MessengerThread[]>(() =>
    buildInitialThreads(threshold)
  );
  const [activeThreadId, setActiveThreadId] = useState<string>(
    SAMPLE_SMS_THREADS[0].id
  );
  const [selectedBubbleId, setSelectedBubbleId] = useState<string | null>(
    SAMPLE_SMS_THREADS[0].messages[0]?.id || null
  );

  // Composer state inside the Messenger Box
  const [senderInput, setSenderInput] = useState<string>(SAMPLE_SMS_THREADS[0].sender);
  const [composerText, setComposerText] = useState<string>('');
  const [composerDirection, setComposerDirection] = useState<'incoming' | 'outgoing'>(
    'incoming'
  );
  const [copied, setCopied] = useState(false);
  const [isSaving, setIsSaving] = useState(false);
  const [savedBubbleIds, setSavedBubbleIds] = useState<Set<string>>(new Set());

  const messageStreamRef = useRef<HTMLDivElement | null>(null);

  // Sync sender input when switching threads
  const activeThread = useMemo(
    () => threads.find((t) => t.id === activeThreadId) || threads[0],
    [threads, activeThreadId]
  );

  useEffect(() => {
    if (activeThread) {
      setSenderInput(activeThread.sender);
      const lastIncoming = [...activeThread.messages]
        .reverse()
        .find((m) => m.direction === 'incoming');
      setSelectedBubbleId(lastIncoming?.id || activeThread.messages[0]?.id || null);
    }
  }, [activeThread?.id]);

  // Re-evaluate incoming SMS bubbles cleanly when sensitivity threshold changes
  useEffect(() => {
    setThreads((prev) =>
      prev.map((thread) => ({
        ...thread,
        messages: thread.messages.map((msg) =>
          msg.direction === 'incoming'
            ? {
                ...msg,
                analysis: analyzeSmsMessage({
                  sender: thread.sender,
                  messageText: msg.text,
                  threshold,
                }),
              }
            : msg
        ),
      }))
    );
  }, [threshold]);

  // Handle reopening an SMS scan from History
  useEffect(() => {
    if (!initialSms || !initialSms.body.trim()) return;
    const sender = initialSms.sender.trim() || 'Unknown Sender';
    const bubbleId = `hist-msg-${Date.now()}`;
    const newThreadId = `sms-thread-${Date.now()}`;
    const analysis = analyzeSmsMessage({
      sender,
      messageText: initialSms.body,
      threshold,
    });

    const newThread: MessengerThread = {
      id: newThreadId,
      title: sender,
      sender,
      senderLabel: analysis.senderRiskLabel,
      isSample: false,
      messages: [
        {
          id: bubbleId,
          direction: 'incoming',
          text: initialSms.body,
          timeLabel: formatNowTime(),
          analysis,
        },
      ],
    };

    setThreads((prev) => [newThread, ...prev]);
    setActiveThreadId(newThreadId);
    setSelectedBubbleId(bubbleId);
    setSenderInput(sender);
    setSavedBubbleIds((prev) => new Set(prev).add(bubbleId));
    onClearInitialSms?.();
  }, [initialSms, threshold, onClearInitialSms]);

  // Auto-scroll chat feed when messages change
  useEffect(() => {
    if (messageStreamRef.current) {
      messageStreamRef.current.scrollTop = messageStreamRef.current.scrollHeight;
    }
  }, [activeThread?.messages.length, activeThreadId]);

  const activeAnalysis: SmsAnalysisResult | null = useMemo(() => {
    if (!activeThread) return null;
    const selected = activeThread.messages.find(
      (m) => m.id === selectedBubbleId && m.direction === 'incoming'
    );
    if (selected?.analysis) return selected.analysis;
    const lastIncoming = [...activeThread.messages]
      .reverse()
      .find((m) => m.direction === 'incoming' && m.analysis);
    return lastIncoming?.analysis || null;
  }, [activeThread, selectedBubbleId]);

  const handleStartNewThread = () => {
    const newId = `sms-custom-${Date.now()}`;
    const defaultSender = '+1-555-0199';
    const newThread: MessengerThread = {
      id: newId,
      title: 'New SMS Thread',
      sender: defaultSender,
      senderLabel: 'Custom Sender',
      isSample: false,
      messages: [],
    };
    setThreads((prev) => [newThread, ...prev]);
    setActiveThreadId(newId);
    setSenderInput(defaultSender);
    setSelectedBubbleId(null);
    setComposerDirection('incoming');
    setComposerText('');
  };

  const handleSenderChange = (nextSender: string) => {
    setSenderInput(nextSender);
    if (!activeThread) return;
    setThreads((prev) =>
      prev.map((t) => {
        if (t.id !== activeThread.id) return t;
        const updatedSender = nextSender;
        return {
          ...t,
          sender: updatedSender,
          title: t.isSample ? t.title : updatedSender.trim() || 'New SMS Thread',
          messages: t.messages.map((m) =>
            m.direction === 'incoming'
              ? {
                  ...m,
                  analysis: analyzeSmsMessage({
                    sender: updatedSender || 'Unknown Sender',
                    messageText: m.text,
                    threshold,
                  }),
                }
              : m
          ),
        };
      })
    );
  };

  const handleSendMessageToBox = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const cleanText = composerText.trim();
    if (!cleanText || !activeThread) return;

    const cleanSender = senderInput.trim() || 'Unknown Sender';
    const bubbleId = `msg-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const analysis =
      composerDirection === 'incoming'
        ? analyzeSmsMessage({
            sender: cleanSender,
            messageText: cleanText,
            threshold,
          })
        : undefined;

    const newBubble: SmsBubble = {
      id: bubbleId,
      direction: composerDirection,
      text: cleanText,
      timeLabel: formatNowTime(),
      analysis,
    };

    setThreads((prev) =>
      prev.map((t) =>
        t.id === activeThread.id
          ? {
              ...t,
              sender: cleanSender,
              title: t.isSample ? t.title : cleanSender,
              senderLabel: analysis ? analysis.senderRiskLabel : t.senderLabel,
              messages: [...t.messages, newBubble],
            }
          : t
      )
    );

    if (composerDirection === 'incoming') {
      setSelectedBubbleId(bubbleId);
    }
    setComposerText('');
  };

  const handleComposerKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSendMessageToBox();
    }
  };

  const handlePasteToComposer = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setComposerText(text);
      }
    } catch {
      // Clipboard read denied
    }
  };

  const handleClearCustomMessages = () => {
    if (!activeThread) return;
    setThreads((prev) =>
      prev.map((t) =>
        t.id === activeThread.id
          ? { ...t, messages: [] }
          : t
      )
    );
    setSelectedBubbleId(null);
  };

  const handleSaveActiveToHistory = async () => {
    if (!activeAnalysis || isSaving) return;
    setIsSaving(true);
    try {
      await onSaveToHistory(activeAnalysis.basePrediction);
      if (selectedBubbleId) {
        setSavedBubbleIds((prev) => new Set(prev).add(selectedBubbleId));
      }
    } finally {
      setIsSaving(false);
    }
  };

  const handleCopySummary = async () => {
    if (!activeAnalysis) return;
    const summary = `[SMS Threat Scan]
Sender: ${activeAnalysis.sender} (${activeAnalysis.senderRiskLabel})
Classification: ${activeAnalysis.scanClassification} (${activeAnalysis.category})
Risk Score: ${activeAnalysis.riskScore}% | Confidence: ${activeAnalysis.confidence}%
Message: ${activeAnalysis.messageText}
Why Flagged: ${activeAnalysis.whySuspicious.join(' ')}`;
    try {
      await navigator.clipboard.writeText(summary);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard write denied
    }
  };

  const buildEmergencyContext = (analysis: SmsAnalysisResult): EmergencyDetectionContext => ({
    detectionId: analysis.id,
    channelType: 'sms',
    senderOrCaller: analysis.sender,
    detectionResult:
      analysis.prediction === 'SPAM'
        ? `${analysis.scanClassification} (${analysis.category})`
        : 'Low Risk SMS',
    confidenceScore: analysis.confidence,
    spamScore: analysis.riskScore,
    detectedAt: analysis.timestamp,
    reason: analysis.whySuspicious.slice(0, 2).join(' ').slice(0, 380),
    excerpt: analysis.messageText.slice(0, 140),
  });

  const isSelectedSaved = selectedBubbleId ? savedBubbleIds.has(selectedBubbleId) : false;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left Column: SMS Inbox / Sample Threads */}
        <aside
          aria-label="SMS threads and sample conversations"
          className="lg:col-span-3 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xs p-4 space-y-4"
        >
          <div className="flex items-center justify-between gap-2 border-b border-slate-100 dark:border-slate-800 pb-3">
            <div className="flex items-center gap-2 min-w-0">
              <Smartphone className="w-4 h-4 text-indigo-500 shrink-0" />
              <h2 className="text-sm font-bold text-slate-900 dark:text-white truncate">
                SMS Inbox
              </h2>
            </div>
            <button
              type="button"
              onClick={handleStartNewThread}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold cursor-pointer shrink-0"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>New</span>
            </button>
          </div>

          <div className="space-y-2 max-h-[540px] overflow-y-auto pr-1">
            {threads.map((thread) => {
              const isActive = thread.id === activeThread?.id;
              const lastIncoming = [...thread.messages]
                .reverse()
                .find((m) => m.direction === 'incoming');
              const lastAnalysis = lastIncoming?.analysis;
              const isThreat = lastAnalysis?.prediction === 'SPAM';
              const preview =
                thread.messages[thread.messages.length - 1]?.text ||
                'Empty thread — paste an SMS below';

              return (
                <button
                  key={thread.id}
                  type="button"
                  onClick={() => setActiveThreadId(thread.id)}
                  className={`w-full text-left p-3 rounded-xl border transition-all cursor-pointer ${
                    isActive
                      ? 'border-indigo-500 bg-indigo-50/70 dark:bg-indigo-950/50 ring-1 ring-indigo-500'
                      : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 bg-white dark:bg-slate-950/50'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <span className="text-xs font-bold text-slate-900 dark:text-white truncate">
                      {thread.title}
                    </span>
                    {lastAnalysis && (
                      <span
                        className={`text-[10px] font-bold font-mono shrink-0 ${
                          isThreat
                            ? 'text-rose-600 dark:text-rose-400'
                            : 'text-emerald-600 dark:text-emerald-400'
                        }`}
                      >
                        {lastAnalysis.scanClassification} {lastAnalysis.riskScore}%
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                    {thread.sender}
                  </div>
                  <p className="text-[11px] text-slate-600 dark:text-slate-300 line-clamp-2 mt-1">
                    {preview}
                  </p>
                </button>
              );
            })}
          </div>
        </aside>

        {/* Center Column: Interactive SMS Messenger Box */}
        <section
          aria-label="SMS spam detection messenger box"
          className="lg:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xs flex flex-col h-[660px] overflow-hidden"
        >
          {/* Messenger Header */}
          <div className="px-4 py-3.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/60 flex items-center justify-between gap-3 shrink-0">
            <div className="flex items-center gap-3 min-w-0 flex-1">
              <div
                className={`w-10 h-10 rounded-full flex items-center justify-center shrink-0 font-bold text-xs ${
                  activeAnalysis?.prediction === 'SPAM'
                    ? 'bg-rose-100 dark:bg-rose-950/70 text-rose-700 dark:text-rose-300 border border-rose-200 dark:border-rose-800'
                    : 'bg-indigo-100 dark:bg-indigo-950/70 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800'
                }`}
              >
                <MessageSquare className="w-5 h-5" />
              </div>
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <label htmlFor="sms-sender-input" className="sr-only">
                    Sender number or ID
                  </label>
                  <input
                    id="sms-sender-input"
                    type="text"
                    value={senderInput}
                    onChange={(e) => handleSenderChange(e.target.value)}
                    placeholder="Sender number or shortcode (e.g. +1-900-555-0142)"
                    className="w-full text-sm font-bold font-mono text-slate-900 dark:text-white bg-transparent border-b border-transparent hover:border-slate-300 dark:hover:border-slate-700 focus:border-indigo-500 focus:outline-none py-0.5 truncate"
                  />
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center gap-1.5 truncate">
                  <span
                    className={`inline-block w-1.5 h-1.5 rounded-full ${
                      activeAnalysis?.senderRiskTone === 'danger'
                        ? 'bg-rose-500'
                        : 'bg-emerald-500'
                    }`}
                  />
                  <span>
                    {activeAnalysis?.senderRiskLabel || activeThread?.senderLabel || 'SMS Messenger'}
                  </span>
                </div>
              </div>
            </div>

            {activeThread && activeThread.messages.length > 0 && (
              <button
                type="button"
                onClick={handleClearCustomMessages}
                title="Clear messages in this thread"
                className="p-2 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer shrink-0"
                aria-label="Clear messages in thread"
              >
                <Trash2 className="w-4 h-4" />
              </button>
            )}
          </div>

          {/* Messenger Conversation Stream */}
          <div
            ref={messageStreamRef}
            className="flex-1 overflow-y-auto p-4 space-y-4 bg-slate-50/40 dark:bg-slate-950/30"
          >
            {!activeThread || activeThread.messages.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-center px-6 space-y-2.5 text-slate-500 dark:text-slate-400">
                <div className="w-12 h-12 rounded-2xl bg-indigo-50 dark:bg-indigo-950/50 text-indigo-600 dark:text-indigo-400 flex items-center justify-center">
                  <MessageSquare className="w-6 h-6" />
                </div>
                <div className="text-sm font-bold text-slate-800 dark:text-slate-200">
                  SMS Messenger Box Ready
                </div>
                <p className="text-xs max-w-xs leading-relaxed">
                  Type or paste an incoming text message below and press Send to screen it for smishing links, OTP theft, and delivery or bank scams.
                </p>
              </div>
            ) : (
              activeThread.messages.map((msg) => {
                const isIncoming = msg.direction === 'incoming';
                const isSelected = msg.id === selectedBubbleId;
                const isSpam = msg.analysis?.prediction === 'SPAM';

                if (!isIncoming) {
                  return (
                    <div key={msg.id} className="flex justify-end">
                      <div className="max-w-[82%] space-y-1">
                        <div className="px-4 py-2.5 rounded-2xl rounded-br-sm bg-indigo-600 text-white text-xs sm:text-sm leading-relaxed shadow-xs whitespace-pre-wrap break-words">
                          {msg.text}
                        </div>
                        <div className="text-[10px] text-slate-400 text-right font-mono">
                          You · {msg.timeLabel}
                        </div>
                      </div>
                    </div>
                  );
                }

                return (
                  <div key={msg.id} className="flex justify-start">
                    <div className="max-w-[88%] space-y-1.5">
                      <div
                        role="button"
                        tabIndex={0}
                        onClick={() => setSelectedBubbleId(msg.id)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setSelectedBubbleId(msg.id);
                          }
                        }}
                        className={`w-full text-left px-4 py-3 rounded-2xl rounded-bl-sm border transition-all cursor-pointer shadow-xs ${
                          isSpam
                            ? isSelected
                              ? 'bg-rose-50 dark:bg-rose-950/50 border-rose-400 dark:border-rose-600 ring-2 ring-rose-500/20'
                              : 'bg-rose-50/70 dark:bg-rose-950/30 border-rose-200 dark:border-rose-800/80 hover:border-rose-400'
                            : isSelected
                            ? 'bg-white dark:bg-slate-800 border-emerald-400 dark:border-emerald-600 ring-2 ring-emerald-500/20'
                            : 'bg-white dark:bg-slate-800 border-slate-200 dark:border-slate-700 hover:border-slate-300'
                        }`}
                      >
                        <p className="text-xs sm:text-sm text-slate-800 dark:text-slate-100 leading-relaxed whitespace-pre-wrap break-words">
                          {renderTextWithHighlightedLinks(msg.text, onInspectUrl)}
                        </p>

                        {msg.analysis && (
                          <div className="mt-2.5 pt-2 border-t border-slate-200/70 dark:border-slate-700/70 flex items-center justify-between gap-2 text-[11px]">
                            <span
                              className={`inline-flex items-center gap-1 font-bold ${
                                isSpam
                                  ? 'text-rose-700 dark:text-rose-300'
                                  : 'text-emerald-700 dark:text-emerald-300'
                              }`}
                            >
                              {isSpam ? (
                                <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                              ) : (
                                <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                              )}
                              <span>
                                {msg.analysis.scanClassification} · {msg.analysis.category}
                              </span>
                            </span>
                            <span className="font-mono font-bold tabular-nums text-slate-600 dark:text-slate-300">
                              {msg.analysis.riskScore}% Risk
                            </span>
                          </div>
                        )}
                      </div>

                      <div className="flex items-center gap-2 text-[10px] text-slate-400 font-mono pl-1">
                        <span>{activeThread.sender}</span>
                        <span>·</span>
                        <span className="inline-flex items-center gap-1">
                          <Clock className="w-3 h-3" />
                          {msg.timeLabel}
                        </span>
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>

          {/* Messenger Box Composer */}
          <form
            onSubmit={handleSendMessageToBox}
            className="p-3.5 border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-2.5 shrink-0"
          >
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-slate-950">
                <button
                  type="button"
                  onClick={() => setComposerDirection('incoming')}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-semibold transition-colors cursor-pointer ${
                    composerDirection === 'incoming'
                      ? 'bg-indigo-600 text-white'
                      : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  Incoming SMS (Screen)
                </button>
                <button
                  type="button"
                  onClick={() => setComposerDirection('outgoing')}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-semibold transition-colors cursor-pointer ${
                    composerDirection === 'outgoing'
                      ? 'bg-slate-800 dark:bg-slate-700 text-white'
                      : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  Simulated Reply
                </button>
              </div>

              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => void handlePasteToComposer()}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  <Clipboard className="w-3 h-3" />
                  <span>Paste</span>
                </button>
                {composerText && (
                  <button
                    type="button"
                    onClick={() => setComposerText('')}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-[11px] text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 cursor-pointer"
                  >
                    <RotateCcw className="w-3 h-3" />
                    <span>Clear</span>
                  </button>
                )}
              </div>
            </div>

            <div className="flex items-end gap-2">
              <label htmlFor="sms-messenger-composer" className="sr-only">
                SMS message text
              </label>
              <textarea
                id="sms-messenger-composer"
                rows={2}
                value={composerText}
                onChange={(e) => setComposerText(e.target.value)}
                onKeyDown={handleComposerKeyDown}
                placeholder={
                  composerDirection === 'incoming'
                    ? 'Paste or type an SMS text to screen in the Messenger Box... (Enter to scan)'
                    : 'Type a test reply bubble...'
                }
                className="flex-1 resize-none rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2.5 text-xs sm:text-sm text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500"
              />
              <button
                type="submit"
                disabled={!composerText.trim()}
                className="min-h-[44px] px-4 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-700 disabled:opacity-45 disabled:cursor-not-allowed text-white text-xs font-semibold inline-flex items-center gap-1.5 shrink-0 cursor-pointer transition-colors"
              >
                <Send className="w-4 h-4" />
                <span>{composerDirection === 'incoming' ? 'Scan SMS' : 'Send'}</span>
              </button>
            </div>
          </form>
        </section>

        {/* Right Column: Threat Analysis & Explainable AI */}
        <section
          aria-label="SMS threat analysis details"
          className="lg:col-span-4 space-y-4"
        >
          {/* Sensitivity Slider */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-700 dark:text-slate-300 flex items-center gap-1.5">
                <SlidersHorizontal className="w-3.5 h-3.5 text-indigo-500" />
                <span>SMS Detection Sensitivity</span>
              </span>
              <span className="font-mono font-bold text-indigo-600 dark:text-indigo-400">
                {Math.round(threshold * 100)}% threshold
              </span>
            </div>
            <input
              type="range"
              min={0.25}
              max={0.85}
              step={0.05}
              value={threshold}
              onChange={(e) => onThresholdChange(parseFloat(e.target.value))}
              aria-label="SMS spam detection threshold"
              className="w-full accent-indigo-600 cursor-pointer"
            />
          </div>

          {!activeAnalysis ? (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 text-center space-y-2">
              <ShieldCheck className="w-8 h-8 text-slate-400 mx-auto" />
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                No Incoming SMS Selected
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Send an incoming SMS into the Messenger Box or pick a message bubble to inspect its threat score, extracted links, and explanation.
              </p>
            </div>
          ) : (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
              {/* Verdict Header */}
              <div
                className={`p-4 rounded-xl border ${
                  activeAnalysis.prediction === 'SPAM'
                    ? 'bg-rose-50/80 dark:bg-rose-950/30 border-rose-200 dark:border-rose-800'
                    : 'bg-emerald-50/80 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-800'
                }`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-2.5 min-w-0">
                    {activeAnalysis.prediction === 'SPAM' ? (
                      <AlertTriangle className="w-5 h-5 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
                    ) : (
                      <ShieldCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                    )}
                    <div className="min-w-0">
                      <div className="text-sm font-extrabold text-slate-900 dark:text-white">
                        {activeAnalysis.scanClassification} · {activeAnalysis.category}
                      </div>
                      <div className="text-xs text-slate-600 dark:text-slate-300 mt-0.5">
                        Confidence{' '}
                        <span className="font-mono font-bold">
                          {activeAnalysis.confidence}%
                        </span>{' '}
                        · Sender:{' '}
                        <span className="font-mono">{activeAnalysis.sender}</span>
                      </div>
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <div
                      className={`text-xl font-black font-mono tabular-nums ${
                        activeAnalysis.prediction === 'SPAM'
                          ? 'text-rose-600 dark:text-rose-400'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    >
                      {activeAnalysis.riskScore}%
                    </div>
                    <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                      Risk Score
                    </div>
                  </div>
                </div>
              </div>

              {/* Action Toolbar */}
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={isSaving || isSelectedSaved}
                  onClick={() => void handleSaveActiveToHistory()}
                  className="min-h-[38px] px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-60 text-white text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer"
                >
                  {isSelectedSaved ? (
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
                  onClick={() => void handleCopySummary()}
                  className="min-h-[38px] px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copied ? 'Copied' : 'Copy Report'}</span>
                </button>

                {onAskAiAboutScan && (
                  <button
                    type="button"
                    onClick={() => onAskAiAboutScan(activeAnalysis.basePrediction)}
                    className="min-h-[38px] px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Bot className="w-3.5 h-3.5 text-cyan-500" />
                    <span>Ask AI</span>
                  </button>
                )}
              </div>

              {/* Explainable AI Section */}
              <div className="space-y-2">
                <h3 className="text-xs font-bold text-slate-900 dark:text-white flex items-center gap-1.5">
                  <HelpCircle className="w-3.5 h-3.5 text-indigo-500" />
                  <span>Why is this {activeAnalysis.prediction === 'SPAM' ? 'suspicious?' : 'safe?'}</span>
                </h3>
                <ul className="space-y-1.5 text-xs text-slate-700 dark:text-slate-300">
                  {activeAnalysis.whySuspicious.map((reason, idx) => (
                    <li
                      key={idx}
                      className="p-2.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200/80 dark:border-slate-800 leading-relaxed"
                    >
                      {reason}
                    </li>
                  ))}
                </ul>
              </div>

              {/* Extracted Links */}
              {activeAnalysis.extractedUrls.length > 0 && (
                <div className="space-y-2">
                  <h3 className="text-xs font-bold text-slate-900 dark:text-white flex items-center gap-1.5">
                    <Link2 className="w-3.5 h-3.5 text-indigo-500" />
                    <span>Links Inside SMS ({activeAnalysis.extractedUrls.length})</span>
                  </h3>
                  <div className="space-y-2">
                    {activeAnalysis.extractedUrls.map((link) => (
                      <div
                        key={link.url}
                        className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950 flex items-center justify-between gap-2 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="font-mono font-semibold text-slate-800 dark:text-slate-100 truncate">
                            {link.url}
                          </div>
                          <div
                            className={`text-[11px] font-semibold ${
                              link.verdict === 'MALICIOUS'
                                ? 'text-rose-600 dark:text-rose-400'
                                : link.verdict === 'SUSPICIOUS'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-emerald-600 dark:text-emerald-400'
                            }`}
                          >
                            {link.verdict} · {link.riskScore}% risk
                          </div>
                        </div>
                        {onInspectUrl && (
                          <button
                            type="button"
                            onClick={() => onInspectUrl(link.url)}
                            className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-[11px] font-semibold text-indigo-600 dark:text-indigo-400 hover:bg-indigo-50 dark:hover:bg-indigo-950/50 inline-flex items-center gap-1 shrink-0 cursor-pointer"
                          >
                            <span>Inspect</span>
                            <ExternalLink className="w-3 h-3" />
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Safety Advice */}
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-[11px] text-slate-600 dark:text-slate-300 leading-relaxed">
                <strong className="text-slate-800 dark:text-slate-100">Recommended Action:</strong>{' '}
                {activeAnalysis.safetyAdvice}
              </div>

              {/* Emergency Contact & Email Alert Actions when Spam Detected */}
              {activeAnalysis.prediction === 'SPAM' && onRequestEmergencyAlert && (
                <div className="pt-3 border-t border-slate-100 dark:border-slate-800 space-y-2">
                  <div className="text-xs font-bold text-rose-700 dark:text-rose-300 flex items-center justify-between gap-2">
                    <span>Notify Emergency Contact or Email</span>
                    {latestEmergencyLog && (
                      <span className="text-[11px] font-mono text-slate-500">
                        Alert {latestEmergencyLog.smsStatus === 'sent' || latestEmergencyLog.emailStatus === 'sent' ? 'Sent' : 'Logged'}
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        onRequestEmergencyAlert(
                          buildEmergencyContext(activeAnalysis),
                          'emergency_contact'
                        )
                      }
                      className="min-h-[38px] px-3 py-1.5 rounded-lg border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/40 text-rose-700 dark:text-rose-300 text-xs font-semibold inline-flex items-center gap-1.5 hover:bg-rose-100 dark:hover:bg-rose-950/70 cursor-pointer"
                    >
                      <Phone className="w-3.5 h-3.5" />
                      <span>Alert Contact</span>
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        onRequestEmergencyAlert(buildEmergencyContext(activeAnalysis), 'email')
                      }
                      className="min-h-[38px] px-3 py-1.5 rounded-lg border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/40 text-rose-700 dark:text-rose-300 text-xs font-semibold inline-flex items-center gap-1.5 hover:bg-rose-100 dark:hover:bg-rose-950/70 cursor-pointer"
                    >
                      <Mail className="w-3.5 h-3.5" />
                      <span>Email Alert</span>
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        onRequestEmergencyAlert(buildEmergencyContext(activeAnalysis), 'both')
                      }
                      className="min-h-[38px] px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      <Send className="w-3.5 h-3.5" />
                      <span>Alert Both</span>
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
