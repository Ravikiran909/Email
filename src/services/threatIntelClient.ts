import { GlobalThreatIntelligenceResponse, ThreatIntelCheckResponse } from '../types';

export interface ThreatIntelStatusResponse {
  geminiConfigured: boolean;
  providers: Array<{
    id: string;
    name: string;
    configured: boolean;
    mode: string;
  }>;
}

export async function fetchThreatIntelStatus(): Promise<ThreatIntelStatusResponse> {
  const resp = await fetch('/api/threat-intel/status');
  if (!resp.ok) {
    throw new Error(`Unable to fetch threat intelligence status (HTTP ${resp.status}).`);
  }
  return (await resp.json()) as ThreatIntelStatusResponse;
}

export async function fetchGlobalThreatTrends(
  forceRefresh: boolean = false
): Promise<GlobalThreatIntelligenceResponse> {
  const qs = forceRefresh ? '?refresh=true' : '';
  const resp = await fetch(`/api/threat-intel/global-trends${qs}`);
  const data = (await resp.json()) as GlobalThreatIntelligenceResponse & { error?: string };
  if (!resp.ok) {
    throw new Error(data.error || `Global threat trends request failed (HTTP ${resp.status}).`);
  }
  return data;
}

export async function checkUrlThreatIntel(url: string): Promise<ThreatIntelCheckResponse> {
  const resp = await fetch('/api/threat-intel/check', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url }),
  });

  const data = (await resp.json()) as ThreatIntelCheckResponse & { error?: string };
  if (!resp.ok) {
    throw new Error(data.error || `Threat intelligence lookup failed (HTTP ${resp.status}).`);
  }
  return data;
}

export interface ChatTurn {
  role: 'user' | 'assistant';
  content: string;
}

export async function sendCyberShieldChat(params: {
  message: string;
  history: ChatTurn[];
  scanContext?: string;
}): Promise<{ reply: string; model: string; generatedAt: string }> {
  const resp = await fetch('/api/ai/chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      message: params.message,
      history: params.history,
      scanContext: params.scanContext,
    }),
  });

  const data = (await resp.json()) as {
    reply?: string;
    model?: string;
    generatedAt?: string;
    error?: string;
  };
  if (!resp.ok || !data.reply) {
    throw new Error(data.error || `CyberShield AI request failed (HTTP ${resp.status}).`);
  }
  return {
    reply: data.reply,
    model: data.model || 'gemini-4-hydrogen',
    generatedAt: data.generatedAt || new Date().toISOString(),
  };
}
