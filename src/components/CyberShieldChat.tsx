import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Bot,
  Send,
  ShieldCheck,
  AlertTriangle,
  Sparkles,
  Trash2,
  Loader2,
  Info,
} from 'lucide-react';
import { PredictionResult } from '../types';
import { UrlAnalysisResult } from '../services/urlAnalysisService';
import { rehydratePredictionInsights } from '../services/spamAnalysisService';
import { sendCyberShieldChat } from '../services/threatIntelClient';

interface CyberShieldChatProps {
  latestScan: PredictionResult | null;
  latestUrlScan?: UrlAnalysisResult | null;
  prefillPrompt?: string | null;
  onClearPrefill?: () => void;
}

interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  timestamp: string;
  model?: string;
}

const STARTER_PROMPTS = [
  'What are the biggest phishing red flags in email headers and links?',
  'Explain why my latest scan received its threat score and classification.',
  'How do typosquatting and Punycode homograph URL attacks trick users?',
  'What safe incident-response steps should I take if I clicked a malicious link?',
];

export const CyberShieldChat: React.FC<CyberShieldChatProps> = ({
  latestScan,
  latestUrlScan,
  prefillPrompt,
  onClearPrefill,
}) => {
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: 'welcome',
      role: 'assistant',
      text: 'Hello! I am CyberShield AI Assistant. Ask me about phishing indicators, suspicious URL anatomy, email header authentication (SPF/DKIM/DMARC), or enable "Include Active Scan Context" below to analyze your most recent scan.',
      timestamp: new Date().toISOString(),
    },
  ]);
  const [input, setInput] = useState('');
  const [attachContext, setAttachContext] = useState(true);
  const [isLoading, setIsLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (prefillPrompt && prefillPrompt.trim()) {
      setInput(prefillPrompt);
      setAttachContext(true);
      onClearPrefill?.();
    }
  }, [prefillPrompt, onClearPrefill]);

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: 'smooth' });
  }, [messages, isLoading]);

  const activeScanSummary = useMemo(() => {
    if (latestUrlScan) {
      return {
        type: 'URL' as const,
        label: `${latestUrlScan.verdict} (${latestUrlScan.riskScore}%) · ${latestUrlScan.components.hostname}`,
        contextPayload: {
          scanType: 'URL',
          url: latestUrlScan.components.normalizedUrl,
          hostname: latestUrlScan.components.hostname,
          verdict: latestUrlScan.verdict,
          classification: latestUrlScan.scanClassification,
          riskScore: latestUrlScan.riskScore,
          confidence: latestUrlScan.confidence,
          detectedSignals: latestUrlScan.detectedSignals,
          explainableAi: latestUrlScan.explainableAi,
        },
      };
    }
    if (latestScan) {
      const hydrated = rehydratePredictionInsights(latestScan);
      return {
        type: 'EMAIL' as const,
        label: `${hydrated.scanClassification || hydrated.prediction} (${hydrated.spamScore}%) · ${hydrated.inputSnapshot.subject}`,
        contextPayload: {
          scanType: 'EMAIL',
          subject: hydrated.inputSnapshot.subject,
          sender: hydrated.inputSnapshot.sender,
          prediction: hydrated.prediction,
          classification: hydrated.scanClassification,
          category: hydrated.category,
          spamScore: hydrated.spamScore,
          confidence: hydrated.confidence,
          detectedPatterns: hydrated.detectedPatterns,
          headerSummary: hydrated.headerAnalysis?.summary,
          impersonation: hydrated.impersonationAnalysis?.summary,
          attachmentWarnings: hydrated.attachmentWarnings?.map((a) => `${a.filename}: ${a.reason}`),
          extractedUrls: hydrated.extractedUrlAnalyses?.map((u) => `${u.url} (${u.verdict} ${u.riskScore}%)`),
          explainableAi: hydrated.explainableAi,
        },
      };
    }
    return null;
  }, [latestScan, latestUrlScan]);

  const handleSend = async (promptOverride?: string) => {
    const trimmed = (promptOverride ?? input).trim();
    if (!trimmed || isLoading) return;

    setErrorMsg(null);
    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      text: trimmed,
      timestamp: new Date().toISOString(),
    };
    const nextMessages = [...messages, userMsg];
    setMessages(nextMessages);
    if (!promptOverride) setInput('');
    setIsLoading(true);

    try {
      const historyPayload = nextMessages
        .filter((m) => m.id !== 'welcome')
        .slice(-8)
        .map((m) => ({ role: m.role, content: m.text }));

      const res = await sendCyberShieldChat({
        message: trimmed,
        history: historyPayload.slice(0, -1),
        scanContext:
          attachContext && activeScanSummary
            ? JSON.stringify(activeScanSummary.contextPayload, null, 2)
            : undefined,
      });

      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'assistant',
          text: res.reply,
          timestamp: res.generatedAt,
          model: res.model,
        },
      ]);
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Unable to reach CyberShield AI Assistant. Verify server GEMINI_API_KEY configuration.'
      );
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
      {/* Main Chat Panel */}
      <div className="lg:col-span-8 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl flex flex-col h-[640px]">
        {/* Header */}
        <div className="px-5 py-4 border-b border-slate-100 dark:border-slate-800 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-cyan-600/15 border border-cyan-500/30 flex items-center justify-center text-cyan-600 dark:text-cyan-400">
              <Bot className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                CyberShield AI Assistant
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Explainable security guidance & scan interpretation
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setMessages(messages.slice(0, 1))}
            className="inline-flex items-center gap-1 text-xs text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Reset</span>
          </button>
        </div>

        {/* Transcript */}
        <div ref={scrollRef} className="flex-1 overflow-y-auto p-5 space-y-4">
          {messages.map((msg) => (
            <div
              key={msg.id}
              className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
            >
              <div
                className={`max-w-[85%] rounded-xl px-4 py-3 text-xs sm:text-sm leading-relaxed whitespace-pre-wrap ${
                  msg.role === 'user'
                    ? 'bg-slate-900 dark:bg-cyan-600 text-white'
                    : 'bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-100 border border-slate-200 dark:border-slate-700'
                }`}
              >
                {msg.text}
              </div>
            </div>
          ))}

          {isLoading && (
            <div className="flex justify-start">
              <div className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-xs text-slate-600 dark:text-slate-300">
                <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-500" />
                <span>Analyzing security context...</span>
              </div>
            </div>
          )}
        </div>

        {errorMsg && (
          <div className="mx-5 mb-2 p-3 rounded-lg bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800/80 text-xs text-rose-700 dark:text-rose-300 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{errorMsg}</span>
          </div>
        )}

        {/* Composer */}
        <div className="p-4 border-t border-slate-100 dark:border-slate-800 space-y-3">
          {activeScanSummary && (
            <label className="flex items-center justify-between gap-3 px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs cursor-pointer">
              <div className="flex items-center gap-2 min-w-0">
                <input
                  type="checkbox"
                  checked={attachContext}
                  onChange={(e) => setAttachContext(e.target.checked)}
                  className="rounded border-slate-300 text-cyan-600 focus:ring-cyan-500"
                />
                <span className="font-semibold text-slate-700 dark:text-slate-200 shrink-0">
                  Include Active Scan Context:
                </span>
                <span className="text-slate-500 dark:text-slate-400 truncate font-mono">
                  {activeScanSummary.label}
                </span>
              </div>
            </label>
          )}

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleSend();
            }}
            className="flex items-center gap-2"
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask about phishing tactics, URL spoofing, or your scan results..."
              className="flex-1 px-3.5 py-2.5 text-sm bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-lg focus:outline-none focus:ring-2 focus:ring-cyan-500/30"
            />
            <button
              type="submit"
              disabled={isLoading || !input.trim()}
              className="inline-flex items-center gap-1.5 px-4 py-2.5 text-sm font-semibold text-white bg-slate-900 dark:bg-cyan-600 hover:bg-slate-800 dark:hover:bg-cyan-500 disabled:opacity-50 rounded-lg cursor-pointer"
            >
              <Send className="w-4 h-4" />
              <span>Send</span>
            </button>
          </form>
        </div>
      </div>

      {/* Side Guidance & Quick Prompts */}
      <div className="lg:col-span-4 space-y-4">
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-slate-100">
            <Sparkles className="w-4 h-4 text-cyan-500" />
            <span>Quick Security Prompts</span>
          </div>
          <div className="space-y-2">
            {STARTER_PROMPTS.map((q) => (
              <button
                key={q}
                type="button"
                disabled={isLoading}
                onClick={() => void handleSend(q)}
                className="w-full text-left p-3 rounded-lg bg-slate-50 dark:bg-slate-950 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-800 text-xs text-slate-700 dark:text-slate-300 transition-colors cursor-pointer"
              >
                {q}
              </button>
            ))}
          </div>
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-2.5 text-xs text-slate-600 dark:text-slate-400">
          <div className="flex items-center gap-2 font-bold text-slate-900 dark:text-slate-100">
            <Info className="w-4 h-4 text-cyan-500" />
            <span>How CyberShield AI Works</span>
          </div>
          <p className="leading-relaxed">
            Responses are powered server-side via Google Gemini using your server <code className="font-mono text-[11px]">GEMINI_API_KEY</code>. Keys are never exposed to the browser.
          </p>
          <div className="flex items-start gap-2 pt-1 text-[11px] text-slate-500 dark:text-slate-400">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-500 shrink-0 mt-0.5" />
            <span>
              Advice supplements—but never replaces—verified threat intelligence feeds or your organization&apos;s security team.
            </span>
          </div>
        </div>
      </div>
    </div>
  );
};
