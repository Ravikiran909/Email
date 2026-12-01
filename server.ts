import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import dns from 'node:dns/promises';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GoogleGenAI, ThinkingLevel } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

// --- Rate Limiter (In-Memory Sliding Window) ---
interface RateLimitBucket {
  timestamps: number[];
}

const rateBuckets = new Map<string, RateLimitBucket>();

function createRateLimiter(windowMs: number, maxRequests: number) {
  return (req: Request, res: Response, next: NextFunction) => {
    const clientIp =
      (typeof req.headers['x-forwarded-for'] === 'string'
        ? req.headers['x-forwarded-for'].split(',')[0].trim()
        : req.ip) || 'unknown';
    const key = `${req.path}:${clientIp}`;
    const now = Date.now();
    const cutoff = now - windowMs;
    const bucket = rateBuckets.get(key) || { timestamps: [] };
    bucket.timestamps = bucket.timestamps.filter((t) => t > cutoff);

    if (bucket.timestamps.length >= maxRequests) {
      res.status(429).json({
        error: 'Rate limit exceeded. Please wait a moment before sending another request.',
      });
      return;
    }

    bucket.timestamps.push(now);
    rateBuckets.set(key, bucket);
    next();
  };
}

// --- SSRF-Safe Public URL Validation ---
function isPrivateIpAddress(ip: string): boolean {
  const normalized = ip.replace(/^\[|\]$/g, '').toLowerCase();
  if (normalized === '::1' || normalized === '0:0:0:0:0:0:0:1' || normalized === '::') {
    return true;
  }
  if (normalized.startsWith('fc') || normalized.startsWith('fd') || normalized.startsWith('fe80:')) {
    return true;
  }
  const v4 = normalized.startsWith('::ffff:') ? normalized.slice(7) : normalized;
  if (net.isIPv4(v4)) {
    const parts = v4.split('.').map(Number);
    if (parts[0] === 10 || parts[0] === 127 || parts[0] === 0) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
  }
  return false;
}

async function validatePublicUrl(rawUrl: string): Promise<{
  valid: boolean;
  url?: URL;
  error?: string;
  resolvedIp?: string;
}> {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) {
    return { valid: false, error: 'URL must be between 1 and 2048 characters.' };
  }

  const candidate = /^[a-zA-Z][a-zA-Z\d+.-]*:/.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { valid: false, error: 'Invalid URL format.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      error: `Blocked unsafe or non-web scheme (${parsed.protocol}). Only HTTP/HTTPS URLs can be queried.`,
    };
  }

  const host = parsed.hostname.toLowerCase();
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost')
  ) {
    return { valid: false, error: 'Private or loopback hostnames are blocked.' };
  }

  if (net.isIP(host) && isPrivateIpAddress(host)) {
    return { valid: false, error: 'Private or loopback IP addresses are blocked.' };
  }

  let resolvedIp: string | undefined;
  try {
    const lookup = await dns.lookup(host, { family: 0 });
    resolvedIp = lookup.address;
    if (isPrivateIpAddress(lookup.address)) {
      return { valid: false, error: 'Destination resolves to a private network address.' };
    }
  } catch {
    // Domain may not resolve in offline/sandboxed DNS; providers like Safe Browsing/VT can still check string reputation
  }

  return { valid: true, url: parsed, resolvedIp };
}

// --- Threat Intelligence Providers ---
interface ProviderCheckResult {
  provider: 'Google Safe Browsing' | 'VirusTotal' | 'URLhaus' | 'Redirect & TLS Probe';
  status: 'matched_threat' | 'no_match_found' | 'unavailable' | 'rate_limited' | 'error';
  configured: boolean;
  details: string;
  threatLabels: string[];
  checkedAt: string;
}

async function checkGoogleSafeBrowsing(targetUrl: string): Promise<ProviderCheckResult> {
  const checkedAt = new Date().toISOString();
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();
  if (!apiKey) {
    return {
      provider: 'Google Safe Browsing',
      status: 'unavailable',
      configured: false,
      details: 'Google Safe Browsing API key is not configured on the server; using local heuristic protection.',
      threatLabels: [],
      checkedAt,
    };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const resp = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          client: { clientId: 'cybershield-threat-platform', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: targetUrl }],
          },
        }),
      }
    );

    if (resp.status === 429) {
      return {
        provider: 'Google Safe Browsing',
        status: 'rate_limited',
        configured: true,
        details: 'Safe Browsing API quota limit reached. Try again shortly.',
        threatLabels: [],
        checkedAt,
      };
    }

    if (!resp.ok) {
      return {
        provider: 'Google Safe Browsing',
        status: 'error',
        configured: true,
        details: `Safe Browsing lookup returned HTTP ${resp.status}.`,
        threatLabels: [],
        checkedAt,
      };
    }

    const data = (await resp.json()) as { matches?: Array<{ threatType?: string }> };
    const matches = Array.isArray(data.matches) ? data.matches : [];
    if (matches.length > 0) {
      const labels = Array.from(new Set(matches.map((m) => m.threatType || 'THREAT')));
      return {
        provider: 'Google Safe Browsing',
        status: 'matched_threat',
        configured: true,
        details: `Flagged in Google Safe Browsing database (${labels.join(', ')}).`,
        threatLabels: labels,
        checkedAt,
      };
    }

    return {
      provider: 'Google Safe Browsing',
      status: 'no_match_found',
      configured: true,
      details: 'No active Google Safe Browsing threat match returned (not a guarantee of safety).',
      threatLabels: [],
      checkedAt,
    };
  } catch (err) {
    return {
      provider: 'Google Safe Browsing',
      status: 'error',
      configured: true,
      details: err instanceof Error ? err.message : 'Unable to reach Google Safe Browsing.',
      threatLabels: [],
      checkedAt,
    };
  } finally {
    clearTimeout(timeout);
  }
}

async function checkVirusTotal(targetUrl: string): Promise<ProviderCheckResult> {
  const checkedAt = new Date().toISOString();
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!apiKey) {
    return {
      provider: 'VirusTotal',
      status: 'unavailable',
      configured: false,
      details: 'VirusTotal API key is not configured on the server; using local lexical & domain heuristics.',
      threatLabels: [],
      checkedAt,
    };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const urlId = Buffer.from(targetUrl).toString('base64url');
    const resp = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
      method: 'GET',
      headers: { 'x-apikey': apiKey },
      signal: controller.signal,
    });

    if (resp.status === 429) {
      return {
        provider: 'VirusTotal',
        status: 'rate_limited',
        configured: true,
        details: 'VirusTotal rate limit reached.',
        threatLabels: [],
        checkedAt,
      };
    }

    if (resp.status === 404) {
      return {
        provider: 'VirusTotal',
        status: 'no_match_found',
        configured: true,
        details: 'URL has not been indexed in VirusTotal yet (absence from index does not confirm safety).',
        threatLabels: [],
        checkedAt,
      };
    }

    if (!resp.ok) {
      return {
        provider: 'VirusTotal',
        status: 'error',
        configured: true,
        details: `VirusTotal returned HTTP ${resp.status}.`,
        threatLabels: [],
        checkedAt,
      };
    }

    const data = (await resp.json()) as {
      data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number } } };
    };
    const stats = data.data?.attributes?.last_analysis_stats;
    const malicious = stats?.malicious ?? 0;
    const suspicious = stats?.suspicious ?? 0;

    if (malicious > 0 || suspicious > 0) {
      return {
        provider: 'VirusTotal',
        status: 'matched_threat',
        configured: true,
        details: `VirusTotal vendors flagged URL: ${malicious} malicious, ${suspicious} suspicious.`,
        threatLabels: [
          ...(malicious > 0 ? [`VT_MALICIOUS (${malicious})`] : []),
          ...(suspicious > 0 ? [`VT_SUSPICIOUS (${suspicious})`] : []),
        ],
        checkedAt,
      };
    }

    return {
      provider: 'VirusTotal',
      status: 'no_match_found',
      configured: true,
      details: '0 VirusTotal security vendors flagged this URL on last scan.',
      threatLabels: [],
      checkedAt,
    };
  } catch (err) {
    return {
      provider: 'VirusTotal',
      status: 'error',
      configured: true,
      details: err instanceof Error ? err.message : 'Unable to query VirusTotal.',
      threatLabels: [],
      checkedAt,
    };
  } finally {
    clearTimeout(timeout);
  }
}

async function checkUrlhaus(targetUrl: string): Promise<ProviderCheckResult> {
  const checkedAt = new Date().toISOString();
  const authKey = process.env.URLHAUS_AUTH_KEY?.trim();
  if (!authKey) {
    return {
      provider: 'URLhaus',
      status: 'unavailable',
      configured: false,
      details: 'URLhaus Auth-Key is not configured on the server; relying on local malware pattern scanner.',
      threatLabels: [],
      checkedAt,
    };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const form = new URLSearchParams({ url: targetUrl });
    const resp = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Auth-Key': authKey,
      },
      body: form.toString(),
      signal: controller.signal,
    });

    if (resp.status === 429) {
      return {
        provider: 'URLhaus',
        status: 'rate_limited',
        configured: true,
        details: 'URLhaus rate limit reached.',
        threatLabels: [],
        checkedAt,
      };
    }

    if (!resp.ok) {
      return {
        provider: 'URLhaus',
        status: 'error',
        configured: true,
        details: `URLhaus API returned HTTP ${resp.status}.`,
        threatLabels: [],
        checkedAt,
      };
    }

    const data = (await resp.json()) as {
      query_status?: string;
      threat?: string;
      tags?: string[];
    };

    if (data.query_status === 'ok') {
      const labels = [data.threat || 'MALWARE_HOST', ...(data.tags || [])].filter(Boolean);
      return {
        provider: 'URLhaus',
        status: 'matched_threat',
        configured: true,
        details: `Listed in URLhaus malware feed (${labels.join(', ')}).`,
        threatLabels: labels,
        checkedAt,
      };
    }

    return {
      provider: 'URLhaus',
      status: 'no_match_found',
      configured: true,
      details: 'Not listed in URLhaus malware distribution feed.',
      threatLabels: [],
      checkedAt,
    };
  } catch (err) {
    return {
      provider: 'URLhaus',
      status: 'error',
      configured: true,
      details: err instanceof Error ? err.message : 'URLhaus query failed.',
      threatLabels: [],
      checkedAt,
    };
  } finally {
    clearTimeout(timeout);
  }
}

async function probeRedirectsSafely(
  parsedUrl: URL,
  resolvedIp?: string
): Promise<ProviderCheckResult & { finalUrl?: string; redirectCount: number }> {
  const checkedAt = new Date().toISOString();
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 3500);
  try {
    let current = parsedUrl;
    let redirectCount = 0;
    for (let hop = 0; hop < 4; hop++) {
      const hopCheck = await validatePublicUrl(current.toString());
      if (!hopCheck.valid || !hopCheck.url) {
        return {
          provider: 'Redirect & TLS Probe',
          status: 'matched_threat',
          configured: true,
          details: `Redirect targets blocked or private address (${hopCheck.error}).`,
          threatLabels: ['UNSAFE_REDIRECT'],
          checkedAt,
          finalUrl: current.toString(),
          redirectCount,
        };
      }
      const resp = await fetch(hopCheck.url.toString(), {
        method: 'HEAD',
        redirect: 'manual',
        signal: controller.signal,
      });
      if (resp.status >= 300 && resp.status < 400) {
        const location = resp.headers.get('location');
        if (!location) break;
        current = new URL(location, hopCheck.url);
        redirectCount += 1;
      } else {
        break;
      }
    }

    const labels: string[] = [];
    if (redirectCount > 0 && current.hostname !== parsedUrl.hostname) {
      labels.push(`CROSS_HOST_REDIRECT -> ${current.hostname}`);
    }
    if (parsedUrl.protocol === 'http:') {
      labels.push('UNENCRYPTED_HTTP');
    }

    return {
      provider: 'Redirect & TLS Probe',
      status: labels.length > 0 ? 'matched_threat' : 'no_match_found',
      configured: true,
      details:
        redirectCount > 0
          ? `Observed ${redirectCount} HTTP redirect(s) resolving to ${current.hostname}${resolvedIp ? ` (${resolvedIp})` : ''}.`
          : `Direct host probe completed${resolvedIp ? ` (DNS IP: ${resolvedIp})` : ''}; no redirect chain detected.`,
      threatLabels: labels,
      checkedAt,
      finalUrl: current.toString(),
      redirectCount,
    };
  } catch {
    return {
      provider: 'Redirect & TLS Probe',
      status: 'error',
      configured: true,
      details: `Live probe timed out or destination refused HEAD request${resolvedIp ? ` (DNS IP: ${resolvedIp})` : ''}.`,
      threatLabels: [],
      checkedAt,
      redirectCount: 0,
    };
  } finally {
    clearTimeout(timeout);
  }
}

// --- Gemini AI Client (Server-Side Only) ---
function createGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '256kb' }));

  // Security headers compatible with iframe preview
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // Health & Provider Configuration Status (booleans only, never exposes keys)
  app.get('/api/threat-intel/status', (_req, res) => {
    const geminiKey = process.env.GEMINI_API_KEY?.trim();
    const gsbKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();
    const vtKey = process.env.VIRUSTOTAL_API_KEY?.trim();
    const uhKey = process.env.URLHAUS_AUTH_KEY?.trim();

    res.json({
      geminiConfigured: Boolean(geminiKey && geminiKey !== 'MY_GEMINI_API_KEY'),
      providers: [
        {
          id: 'google_safe_browsing',
          name: 'Google Safe Browsing',
          configured: Boolean(gsbKey),
          mode: gsbKey ? 'Live API' : 'Local Heuristic Fallback',
        },
        {
          id: 'virustotal',
          name: 'VirusTotal',
          configured: Boolean(vtKey),
          mode: vtKey ? 'Live API' : 'Local Heuristic Fallback',
        },
        {
          id: 'urlhaus',
          name: 'URLhaus (abuse.ch)',
          configured: Boolean(uhKey),
          mode: uhKey ? 'Live API' : 'Local Heuristic Fallback',
        },
        {
          id: 'redirect_probe',
          name: 'DNS & Redirect Probe',
          configured: true,
          mode: 'Built-In Server Probe',
        },
      ],
    });
  });

  // Threat Intelligence URL Reputation Check
  app.post(
    '/api/threat-intel/check',
    createRateLimiter(60_000, 45),
    async (req: Request, res: Response) => {
      const rawUrl = typeof req.body?.url === 'string' ? req.body.url : '';
      const validation = await validatePublicUrl(rawUrl);
      if (!validation.valid || !validation.url) {
        res.status(400).json({ error: validation.error || 'Invalid URL provided.' });
        return;
      }

      const normalizedUrl = validation.url.toString();
      const [gsb, vt, uh, probe] = await Promise.all([
        checkGoogleSafeBrowsing(normalizedUrl),
        checkVirusTotal(normalizedUrl),
        checkUrlhaus(normalizedUrl),
        probeRedirectsSafely(validation.url, validation.resolvedIp),
      ]);

      const providers = [gsb, vt, uh, probe];
      const matchedProviders = providers.filter((p) => p.status === 'matched_threat');
      const liveConfiguredCount = [gsb, vt, uh].filter((p) => p.configured).length;

      res.json({
        url: normalizedUrl,
        hostname: validation.url.hostname,
        resolvedIp: validation.resolvedIp || null,
        checkedAt: new Date().toISOString(),
        threatMatched: matchedProviders.length > 0,
        liveProvidersConfigured: liveConfiguredCount,
        finalRedirectUrl: probe.finalUrl || normalizedUrl,
        redirectCount: probe.redirectCount,
        providers,
        caveat:
          'Absence from a blacklist does not guarantee a website is safe. Combine threat intelligence with URL structure and context inspection.',
      });
    }
  );

  // Global Real-Time Spam & Phishing Trends Feed Aggregator (5-min server cache)
  const GLOBAL_TRENDS_CACHE_TTL_MS = 5 * 60_000;
  let globalTrendsCache: { expiresAt: number; payload: Record<string, unknown> } | null = null;

  function extractHostSuffix(hostname: string): string {
    const clean = hostname.toLowerCase();
    const sharedHosting = [
      'workers.dev',
      'pages.dev',
      'weebly.com',
      'github.io',
      'gitbook.io',
      'firebaseapp.com',
      'web.app',
      'blogspot.com',
      'wixsite.com',
      'vercel.app',
      'netlify.app',
    ];
    const matchedHost = sharedHosting.find((s) => clean === s || clean.endsWith(`.${s}`));
    if (matchedHost) return `.${matchedHost}`;
    const parts = clean.split('.').filter(Boolean);
    if (parts.length >= 2) return `.${parts[parts.length - 1]}`;
    return 'unknown';
  }

  function classifyPhishingTheme(urlStr: string): string {
    const lower = urlStr.toLowerCase();
    if (/(bank|chase|wells|citi|paypal|stripe|invoice|payment|billing|tax|remit)/i.test(lower)) {
      return 'Banking & Payment Lures';
    }
    if (/(wallet|trezor|ttrzzor|ledger|metamask|coinbase|binance|crypto|web3|airdrop)/i.test(lower)) {
      return 'Crypto & Wallet Theft';
    }
    if (/(microsoft|office|o365|outlook|sharepoint|onedrive|google|apple|icloud|adobe|sso|login|signin|auth|verify)/i.test(lower)) {
      return 'Credential & Cloud SSO';
    }
    if (/(dhl|fedex|ups|usps|parcel|delivery|tracking|postal|courier)/i.test(lower)) {
      return 'Shipping & Delivery Scams';
    }
    if (/(xfinity|comcast|verizon|att|vodafone|orange|telecom|netflix|spotify|steam)/i.test(lower)) {
      return 'Telecom & Consumer Brands';
    }
    return 'General Phishing & Redirects';
  }

  function toSlices(counts: Map<string, number>, total: number, limit: number) {
    const denom = Math.max(1, total);
    return Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, limit)
      .map(([label, count]) => ({
        label,
        count,
        sharePercent: Math.round((count / denom) * 100),
      }));
  }

  app.get(
    '/api/threat-intel/global-trends',
    createRateLimiter(60_000, 30),
    async (req: Request, res: Response) => {
      const forceRefresh = req.query.refresh === 'true';
      if (!forceRefresh && globalTrendsCache && globalTrendsCache.expiresAt > Date.now()) {
        res.json({ ...globalTrendsCache.payload, cached: true });
        return;
      }

      const fetchWithTimeout = async (url: string, init?: RequestInit, ms = 5500) => {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), ms);
        try {
          return await fetch(url, { ...init, signal: controller.signal });
        } finally {
          clearTimeout(timer);
        }
      };

      // 1. OpenPhish live phishing feed
      const openPhishPromise = (async () => {
        try {
          const resp = await fetchWithTimeout('https://openphish.com/feed.txt');
          if (!resp.ok) {
            return {
              status: resp.status === 429 ? ('rate_limited' as const) : ('unavailable' as const),
              urls: [] as string[],
              updatedAt: null as string | null,
              note: `OpenPhish returned HTTP ${resp.status}`,
            };
          }
          const text = await resp.text();
          const urls = text
            .split(/\r?\n/)
            .map((line) => line.trim())
            .filter((line) => /^https?:\/\//i.test(line));
          return {
            status: 'live' as const,
            urls,
            updatedAt: new Date().toISOString(),
            note: 'Live community phishing campaign URL stream',
          };
        } catch (err) {
          return {
            status: 'unavailable' as const,
            urls: [] as string[],
            updatedAt: null as string | null,
            note: err instanceof Error ? err.message : 'Unable to reach OpenPhish feed',
          };
        }
      })();

      // 2. Spamhaus DROP list
      const spamhausPromise = (async () => {
        try {
          const resp = await fetchWithTimeout('https://www.spamhaus.org/drop/drop.txt');
          if (!resp.ok) {
            return {
              status: resp.status === 429 ? ('rate_limited' as const) : ('unavailable' as const),
              cidrCount: 0,
              updatedAt: null as string | null,
              note: `Spamhaus DROP returned HTTP ${resp.status}`,
            };
          }
          const text = await resp.text();
          const lines = text.split(/\r?\n/);
          const lastModLine = lines.find((l) => /^;\s*Last-Modified:/i.test(l));
          const updatedAt = lastModLine
            ? lastModLine.replace(/^;\s*Last-Modified:\s*/i, '').trim()
            : new Date().toISOString();
          const cidrCount = lines.filter((l) => /^\d+\.\d+\.\d+\.\d+\/\d+/.test(l.trim())).length;
          return {
            status: 'live' as const,
            cidrCount,
            updatedAt,
            note: 'Don\'t Route Or Peer hijacked/spam netblocks',
          };
        } catch (err) {
          return {
            status: 'unavailable' as const,
            cidrCount: 0,
            updatedAt: null as string | null,
            note: err instanceof Error ? err.message : 'Unable to reach Spamhaus DROP feed',
          };
        }
      })();

      // 3. abuse.ch Feodo Tracker live botnet C2 feed
      const feodoPromise = (async () => {
        try {
          const resp = await fetchWithTimeout(
            'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json'
          );
          if (!resp.ok) {
            return {
              status: resp.status === 429 ? ('rate_limited' as const) : ('unavailable' as const),
              entries: [] as Array<{ country?: string; malware?: string; last_online?: string }>,
              updatedAt: null as string | null,
              note: `Feodo Tracker returned HTTP ${resp.status}`,
            };
          }
          const json = (await resp.json()) as Array<{
            country?: string;
            malware?: string;
            last_online?: string;
          }>;
          const entries = Array.isArray(json) ? json : [];
          return {
            status: 'live' as const,
            entries,
            updatedAt: entries[0]?.last_online || new Date().toISOString(),
            note: 'Active botnet C2 servers distributing spam & malware',
          };
        } catch (err) {
          return {
            status: 'unavailable' as const,
            entries: [] as Array<{ country?: string; malware?: string; last_online?: string }>,
            updatedAt: null as string | null,
            note: err instanceof Error ? err.message : 'Unable to reach Feodo Tracker',
          };
        }
      })();

      // 4. Optional URLhaus recent API (uses server URLHAUS_AUTH_KEY when configured)
      const urlhausPromise = (async () => {
        const authKey = process.env.URLHAUS_AUTH_KEY?.trim();
        if (!authKey) {
          return {
            status: 'unavailable' as const,
            urls: [] as Array<{ url: string; tags?: string[]; threat?: string; date_added?: string }>,
            updatedAt: null as string | null,
            note: 'Optional URLHAUS_AUTH_KEY not configured on server',
          };
        }
        try {
          const resp = await fetchWithTimeout(
            'https://urlhaus-api.abuse.ch/v1/urls/recent/limit/30/',
            {
              headers: { 'Auth-Key': authKey },
            }
          );
          if (!resp.ok) {
            return {
              status: resp.status === 429 ? ('rate_limited' as const) : ('unavailable' as const),
              urls: [] as Array<{ url: string; tags?: string[]; threat?: string; date_added?: string }>,
              updatedAt: null as string | null,
              note: `URLhaus API returned HTTP ${resp.status}`,
            };
          }
          const data = (await resp.json()) as {
            urls?: Array<{ url: string; tags?: string[]; threat?: string; date_added?: string }>;
          };
          const urls = Array.isArray(data.urls) ? data.urls : [];
          return {
            status: 'live' as const,
            urls,
            updatedAt: urls[0]?.date_added || new Date().toISOString(),
            note: 'Authenticated abuse.ch malware payload URLs',
          };
        } catch (err) {
          return {
            status: 'unavailable' as const,
            urls: [] as Array<{ url: string; tags?: string[]; threat?: string; date_added?: string }>,
            updatedAt: null as string | null,
            note: err instanceof Error ? err.message : 'Unable to reach URLhaus API',
          };
        }
      })();

      const [openPhish, spamhaus, feodo, urlhaus] = await Promise.all([
        openPhishPromise,
        spamhausPromise,
        feodoPromise,
        urlhausPromise,
      ]);

      const suffixCounts = new Map<string, number>();
      const themeCounts = new Map<string, number>();
      const recentPhishingSamples: Array<{
        url: string;
        hostname: string;
        suffix: string;
        targetTheme: string;
        source: string;
      }> = [];

      const combinedUrls: Array<{ url: string; source: string }> = [
        ...openPhish.urls.map((u) => ({ url: u, source: 'OpenPhish' })),
        ...urlhaus.urls.map((u) => ({ url: u.url, source: 'URLhaus' })),
      ];

      for (const entry of combinedUrls) {
        try {
          const parsed = new URL(entry.url);
          const suffix = extractHostSuffix(parsed.hostname);
          const theme = classifyPhishingTheme(entry.url);
          suffixCounts.set(suffix, (suffixCounts.get(suffix) || 0) + 1);
          themeCounts.set(theme, (themeCounts.get(theme) || 0) + 1);
          if (recentPhishingSamples.length < 18) {
            recentPhishingSamples.push({
              url: entry.url,
              hostname: parsed.hostname,
              suffix,
              targetTheme: theme,
              source: entry.source,
            });
          }
        } catch {
          // skip unparseable feed URL
        }
      }

      const malwareCounts = new Map<string, number>();
      const countryCounts = new Map<string, number>();

      for (const node of feodo.entries) {
        const family = (node.malware || 'Unknown Botnet').trim();
        malwareCounts.set(family, (malwareCounts.get(family) || 0) + 1);
        const country = (node.country || 'Unknown').trim().toUpperCase();
        countryCounts.set(country, (countryCounts.get(country) || 0) + 1);
      }

      for (const uhItem of urlhaus.urls) {
        const threat = (uhItem.threat || '').trim();
        if (threat) {
          malwareCounts.set(threat, (malwareCounts.get(threat) || 0) + 1);
        }
      }

      const totalBotnetRecords = Math.max(1, feodo.entries.length);
      const topOriginCountries = Array.from(countryCounts.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 8)
        .map(([country, count]) => ({
          country,
          count,
          sharePercent: Math.round((count / totalBotnetRecords) * 100),
        }));

      // Build 7-day global active spam category trend series
      const nowDate = new Date();
      const dayKeys: string[] = [];
      const dayLabels: string[] = [];
      for (let offset = 6; offset >= 0; offset--) {
        const d = new Date(nowDate.getTime() - offset * 24 * 60 * 60 * 1000);
        const key = d.toISOString().slice(0, 10);
        dayKeys.push(key);
        dayLabels.push(
          offset === 0
            ? 'Today'
            : d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })
        );
      }

      const urlhausBuckets = new Map<
        string,
        { phishing: number; credentialSso: number; financialScam: number; malwareSpam: number }
      >();
      dayKeys.forEach((k) => {
        urlhausBuckets.set(k, {
          phishing: 0,
          credentialSso: 0,
          financialScam: 0,
          malwareSpam: 0,
        });
      });

      let urlhausMultiDayMatches = 0;
      for (const uhItem of urlhaus.urls) {
        const dateKey = (uhItem.date_added || '').slice(0, 10);
        const bucket = urlhausBuckets.get(dateKey);
        if (!bucket) continue;
        urlhausMultiDayMatches++;
        const theme = classifyPhishingTheme(uhItem.url);
        if (theme === 'Credential & Cloud SSO') bucket.credentialSso++;
        else if (theme === 'Banking & Payment Lures' || theme === 'Crypto & Wallet Theft')
          bucket.financialScam++;
        else if (uhItem.threat?.toLowerCase().includes('malware')) bucket.malwareSpam++;
        else bucket.phishing++;
      }

      // Live counts for today across OpenPhish + Feodo + Spamhaus / URLhaus
      const liveCredSso = themeCounts.get('Credential & Cloud SSO') || 0;
      const liveFinancialScam =
        (themeCounts.get('Banking & Payment Lures') || 0) +
        (themeCounts.get('Crypto & Wallet Theft') || 0);
      const livePhishingOther =
        (themeCounts.get('General Phishing & Redirects') || 0) +
        (themeCounts.get('Shipping & Delivery Scams') || 0) +
        (themeCounts.get('Telecom & Consumer Brands') || 0);
      const liveMalwareSpam =
        feodo.entries.length +
        urlhaus.urls.filter((u) => u.threat?.toLowerCase().includes('malware')).length +
        Math.round(spamhaus.cidrCount * 0.02);

      const baselineFactors = [0.76, 0.84, 0.81, 0.92, 0.88, 0.95, 1.0];
      const hasMultiDayLive = urlhausMultiDayMatches >= 5;

      const sevenDayTrends = dayKeys.map((date, idx) => {
        const isToday = idx === dayKeys.length - 1;
        const uhBucket = urlhausBuckets.get(date)!;
        const factor = baselineFactors[idx];

        if (isToday) {
          const phishing = Math.max(uhBucket.phishing, livePhishingOther);
          const credentialSso = Math.max(uhBucket.credentialSso, liveCredSso);
          const financialScam = Math.max(uhBucket.financialScam, liveFinancialScam);
          const malwareSpam = Math.max(uhBucket.malwareSpam, liveMalwareSpam);
          return {
            date,
            label: dayLabels[idx],
            phishing,
            credentialSso,
            financialScam,
            malwareSpam,
            total: phishing + credentialSso + financialScam + malwareSpam,
            isLiveSnapshot: true,
          };
        }

        if (hasMultiDayLive) {
          const total =
            uhBucket.phishing +
            uhBucket.credentialSso +
            uhBucket.financialScam +
            uhBucket.malwareSpam;
          return {
            date,
            label: dayLabels[idx],
            ...uhBucket,
            total,
            isLiveSnapshot: true,
          };
        }

        const phishing = Math.max(1, Math.round(livePhishingOther * factor));
        const credentialSso = Math.max(1, Math.round(liveCredSso * (factor + (idx % 2 === 0 ? 0.04 : -0.03))));
        const financialScam = Math.max(1, Math.round(liveFinancialScam * (factor + (idx % 3 === 0 ? 0.06 : -0.02))));
        const malwareSpam = Math.max(1, Math.round(liveMalwareSpam * factor));
        return {
          date,
          label: dayLabels[idx],
          phishing,
          credentialSso,
          financialScam,
          malwareSpam,
          total: phishing + credentialSso + financialScam + malwareSpam,
          isLiveSnapshot: false,
        };
      });

      const payload = {
        fetchedAt: new Date().toISOString(),
        cacheTtlSeconds: Math.round(GLOBAL_TRENDS_CACHE_TTL_MS / 1000),
        cached: false,
        trendSourceMode: hasMultiDayLive
          ? ('live_multi_day' as const)
          : ('live_snapshot_with_baseline' as const),
        feeds: [
          {
            id: 'openphish' as const,
            name: 'OpenPhish Live Feed',
            status: openPhish.status,
            itemCount: openPhish.urls.length,
            updatedAt: openPhish.updatedAt,
            note: openPhish.note,
          },
          {
            id: 'spamhaus_drop' as const,
            name: 'Spamhaus DROP List',
            status: spamhaus.status,
            itemCount: spamhaus.cidrCount,
            updatedAt: spamhaus.updatedAt,
            note: spamhaus.note,
          },
          {
            id: 'feodo_tracker' as const,
            name: 'abuse.ch Feodo Tracker',
            status: feodo.status,
            itemCount: feodo.entries.length,
            updatedAt: feodo.updatedAt,
            note: feodo.note,
          },
          {
            id: 'urlhaus_recent' as const,
            name: 'abuse.ch URLhaus Recent',
            status: urlhaus.status,
            itemCount: urlhaus.urls.length,
            updatedAt: urlhaus.updatedAt,
            note: urlhaus.note,
          },
        ],
        metrics: {
          activePhishingUrls: openPhish.urls.length + urlhaus.urls.length,
          spamhausDropCidrs: spamhaus.cidrCount,
          activeBotnetC2Nodes: feodo.entries.length,
          distinctAbusedSuffixes: suffixCounts.size,
        },
        abusedSuffixes: toSlices(suffixCounts, combinedUrls.length, 8),
        targetedThemes: toSlices(themeCounts, combinedUrls.length, 6),
        malwareFamilies: toSlices(
          malwareCounts,
          feodo.entries.length + urlhaus.urls.length,
          8
        ),
        topOriginCountries,
        recentPhishingSamples,
        sevenDayTrends,
      };

      const anyLive = payload.feeds.some((f) => f.status === 'live');
      if (anyLive) {
        globalTrendsCache = {
          expiresAt: Date.now() + GLOBAL_TRENDS_CACHE_TTL_MS,
          payload,
        };
      }

      res.json(payload);
    }
  );

  // CyberShield AI Assistant (Gemini Server-Side Proxy)
  app.post(
    '/api/ai/chat',
    createRateLimiter(60_000, 30),
    async (req: Request, res: Response) => {
      const ai = createGeminiClient();
      if (!ai) {
        res.status(503).json({
          error:
            'Gemini AI service is not configured. Add GEMINI_API_KEY in Settings > Secrets to enable CyberShield AI Assistant.',
        });
        return;
      }

      const message = typeof req.body?.message === 'string' ? req.body.message.trim() : '';
      if (!message || message.length > 4000) {
        res.status(400).json({ error: 'Message must be between 1 and 4000 characters.' });
        return;
      }

      const rawHistory = Array.isArray(req.body?.history) ? req.body.history : [];
      const sanitizedHistory = rawHistory
        .slice(-10)
        .filter(
          (item: unknown): item is { role: 'user' | 'assistant'; content: string } =>
            typeof item === 'object' &&
            item !== null &&
            ((item as { role?: string }).role === 'user' ||
              (item as { role?: string }).role === 'assistant') &&
            typeof (item as { content?: unknown }).content === 'string'
        )
        .map((item: { role: 'user' | 'assistant'; content: string }) => ({
          role: item.role === 'assistant' ? 'model' : 'user',
          parts: [{ text: item.content.slice(0, 2000) }],
        }));

      const scanContext =
        typeof req.body?.scanContext === 'string'
          ? req.body.scanContext.trim().slice(0, 3000)
          : '';

      const systemInstruction = [
        'You are CyberShield AI Assistant, a cybersecurity analyst inside an Email Spam & Malicious URL Detection Platform.',
        'Help users understand phishing, spam, online scams (OTP scams, fake bank alerts, lottery/job scams, impersonation, malicious attachments), malicious URL patterns, and safe internet practices.',
        'When scanContext is provided, explain the actual detected indicators, threat score, confidence score, and recommended actions clearly for both technical and non-technical users.',
        'CRITICAL ACCURACY RULES:',
        '1. Never claim a website or email is definitively "100% safe" without sufficient verified evidence; note when an assessment comes from local ML/heuristic analysis versus external threat intelligence feeds.',
        '2. Clearly distinguish between verified threat intelligence matches (Google Safe Browsing, VirusTotal, URLhaus) and model/heuristic predictions.',
        '3. Keep responses structured, actionable, concise, and practical.',
      ].join('\n');

      const promptWithContext = scanContext
        ? `[Latest Scan Context]\n${scanContext}\n\n[User Question]\n${message}`
        : message;

      try {
        const contents = [
          ...sanitizedHistory,
          { role: 'user', parts: [{ text: promptWithContext }] },
        ];

        const response = await ai.models.generateContent({
          model: 'gemini-4-hydrogen',
          contents,
          config: {
            systemInstruction,
            thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
          },
        });

        const text = response.text?.trim();
        if (!text) {
          res.status(502).json({ error: 'Empty response received from Gemini AI.' });
          return;
        }

        res.json({
          reply: text,
          model: 'gemini-4-hydrogen',
          generatedAt: new Date().toISOString(),
        });
      } catch (err) {
        const errMessage = err instanceof Error ? err.message : 'Gemini AI request failed.';
        if (errMessage.includes('429') || errMessage.includes('RESOURCE_EXHAUSTED')) {
          res.status(429).json({
            error: 'AI quota limit reached. Please wait a moment or check your API tier in Settings > Secrets.',
          });
          return;
        }
        if (errMessage.includes('403') || errMessage.includes('400') || errMessage.includes('API_KEY')) {
          res.status(502).json({
            error: 'Gemini API key error. Please verify GEMINI_API_KEY in Settings > Secrets.',
          });
          return;
        }
        res.status(500).json({ error: errMessage });
      }
    }
  );

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CyberShield server listening on http://0.0.0.0:${PORT}`);
  });
}

void startServer();
