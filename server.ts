import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import dns from 'node:dns/promises';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GoogleGenAI, ThinkingLevel } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

// Load Firebase Project ID from applet config for strict server-side ID token verification
let FIREBASE_PROJECT_ID = 'gen-lang-client-0594243672';
try {
  const cfgRaw = fs.readFileSync(path.resolve(__dirname, 'firebase-applet-config.json'), 'utf8');
  const parsedCfg = JSON.parse(cfgRaw) as { projectId?: string };
  if (parsedCfg.projectId) {
    FIREBASE_PROJECT_ID = parsedCfg.projectId;
  }
} catch {
  // Fallback to default configured project ID
}

// Ephemeral HMAC key fallback when ALERT_TOKEN_SECRET is unset (server-only)
const ALERT_HMAC_SECRET =
  process.env.ALERT_TOKEN_SECRET?.trim() || crypto.randomBytes(32).toString('hex');

interface AuthenticatedRequest extends Request {
  firebaseUser?: {
    uid: string;
    email: string;
    emailVerified: boolean;
  };
}

let cachedGoogleCerts: { certs: Record<string, string>; expiresAt: number } | null = null;

async function fetchGoogleSecureTokenCerts(): Promise<Record<string, string>> {
  if (cachedGoogleCerts && cachedGoogleCerts.expiresAt > Date.now()) {
    return cachedGoogleCerts.certs;
  }
  const resp = await fetch(
    'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com'
  );
  if (!resp.ok) {
    throw new Error(`Unable to load Google public certificates (HTTP ${resp.status}).`);
  }
  const cacheControl = resp.headers.get('cache-control') || '';
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const ttlMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 300_000;
  const certs = (await resp.json()) as Record<string, string>;
  cachedGoogleCerts = {
    certs,
    expiresAt: Date.now() + Math.max(60_000, ttlMs),
  };
  return certs;
}

function decodeBase64UrlJson<T>(segment: string): T | null {
  try {
    const jsonStr = Buffer.from(segment, 'base64url').toString('utf8');
    return JSON.parse(jsonStr) as T;
  } catch {
    return null;
  }
}

async function verifyFirebaseIdToken(idToken: string): Promise<{
  uid: string;
  email: string;
  emailVerified: boolean;
}> {
  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed authorization token.');
  }
  const [headerB64, payloadB64, signatureB64] = parts;
  const header = decodeBase64UrlJson<{ alg?: string; kid?: string }>(headerB64);
  const payload = decodeBase64UrlJson<{
    aud?: string;
    iss?: string;
    sub?: string;
    exp?: number;
    iat?: number;
    email?: string;
    email_verified?: boolean;
  }>(payloadB64);

  if (!header || !payload || header.alg !== 'RS256' || !header.kid) {
    throw new Error('Unsupported or invalid ID token header.');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw new Error('Authentication session expired. Please refresh or sign in again.');
  }
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 300) {
    throw new Error('Invalid token issue timestamp.');
  }
  if (payload.aud !== FIREBASE_PROJECT_ID) {
    throw new Error('Token audience mismatch.');
  }
  if (payload.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`) {
    throw new Error('Token issuer mismatch.');
  }
  if (!payload.sub || typeof payload.sub !== 'string' || payload.sub.length > 128) {
    throw new Error('Invalid token subject.');
  }

  const certs = await fetchGoogleSecureTokenCerts();
  const certPem = certs[header.kid];
  if (!certPem) {
    throw new Error('Signing certificate not found for token key ID.');
  }

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${headerB64}.${payloadB64}`);
  verifier.end();
  const signatureValid = verifier.verify(certPem, Buffer.from(signatureB64, 'base64url'));
  if (!signatureValid) {
    throw new Error('Invalid token signature.');
  }

  return {
    uid: payload.sub,
    email: typeof payload.email === 'string' ? payload.email : '',
    emailVerified: Boolean(payload.email_verified),
  };
}

async function requireFirebaseAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Missing Bearer ID token.' });
    return;
  }
  const token = authHeader.slice(7).trim();
  if (!token || token.length > 8192) {
    res.status(401).json({ error: 'Invalid Bearer ID token.' });
    return;
  }
  try {
    const verified = await verifyFirebaseIdToken(token);
    if (!verified.emailVerified) {
      res.status(403).json({ error: 'Verified email account required for alert actions.' });
      return;
    }
    req.firebaseUser = verified;
    next();
  } catch (err) {
    res.status(401).json({
      error: err instanceof Error ? err.message : 'Unauthorized request.',
    });
  }
}

function createSignedHmacToken(payload: Record<string, unknown>): string {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', ALERT_HMAC_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifySignedHmacToken<T>(token: string): T | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  if (!body || !sig) return null;
  const expected = crypto.createHmac('sha256', ALERT_HMAC_SECRET).update(body).digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  return decodeBase64UrlJson<T>(body);
}

function sanitizeSingleLineHeader(val: string, maxLen = 200): string {
  return val.replace(/[\r\n\0]+/g, ' ').trim().slice(0, maxLen);
}

function escapeServerHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function normalizePhoneInput(raw: string): string {
  const trimmed = raw.trim();
  const hasPlus = trimmed.startsWith('+');
  const digits = trimmed.replace(/\D/g, '');
  if (digits.length < 7 || digits.length > 15) return '';
  return hasPlus ? `+${digits}` : `+${digits}`;
}

function isValidEmailAddress(email: string): boolean {
  return /^[^\s@<>()\[\]]+@[^\s@<>()\[\]]+\.[^\s@<>()\[\]]{2,}$/.test(email) && email.length <= 254;
}

function maskTarget(channel: 'phone' | 'email', target: string): string {
  if (channel === 'phone') {
    const clean = target.trim();
    if (clean.length <= 4) return '••••';
    return `${clean.slice(0, 3)}••••${clean.slice(-4)}`;
  }
  const [local, domain] = target.split('@');
  if (!domain) return '***';
  const visible = local.slice(0, Math.min(2, local.length));
  return `${visible}***@${domain}`;
}

async function deliverEmailViaResend(params: {
  toEmail: string;
  subject: string;
  textBody: string;
  htmlBody: string;
}): Promise<{ ok: boolean; provider: string; messageId?: string; error?: string }> {
  const apiKey = process.env.RESEND_API_KEY?.trim();
  const fromEmail = process.env.ALERT_FROM_EMAIL?.trim() || 'CyberShield Alerts <onboarding@resend.dev>';
  if (!apiKey) {
    return { ok: false, provider: 'Resend', error: 'RESEND_API_KEY is not configured.' };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 7000);
  try {
    const resp = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      signal: controller.signal,
      body: JSON.stringify({
        from: fromEmail,
        to: [params.toEmail],
        subject: sanitizeSingleLineHeader(params.subject, 220),
        text: params.textBody,
        html: params.htmlBody,
      }),
    });
    const data = (await resp.json().catch(() => ({}))) as { id?: string; message?: string };
    if (!resp.ok) {
      return {
        ok: false,
        provider: 'Resend',
        error: data.message || `Resend API returned HTTP ${resp.status}.`,
      };
    }
    return { ok: true, provider: 'Resend', messageId: data.id || 'resend-sent' };
  } catch (err) {
    return {
      ok: false,
      provider: 'Resend',
      error: err instanceof Error ? err.message : 'Unable to reach Resend API.',
    };
  } finally {
    clearTimeout(timer);
  }
}

async function deliverEmailViaGmailRelay(params: {
  gmailAccessToken: string;
  toEmail: string;
  subject: string;
  textBody: string;
  htmlBody: string;
}): Promise<{ ok: boolean; provider: string; messageId?: string; error?: string }> {
  const safeTo = sanitizeSingleLineHeader(params.toEmail, 254);
  const safeSubject = sanitizeSingleLineHeader(params.subject, 220);
  const encodedSubject = `=?UTF-8?B?${Buffer.from(safeSubject, 'utf8').toString('base64')}?=`;
  const boundary = `cs_alert_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
  const mime = [
    `To: ${safeTo}`,
    `Subject: ${encodedSubject}`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    '',
    `--${boundary}`,
    'Content-Type: text/plain; charset="UTF-8"',
    'Content-Transfer-Encoding: 8bit',
    '',
    params.textBody,
    '',
    `--${boundary}`,
    'Content-Type: text/html; charset="UTF-8"',
    'Content-Transfer-Encoding: 8bit',
    '',
    params.htmlBody,
    '',
    `--${boundary}--`,
  ].join('\r\n');
  const raw = Buffer.from(mime, 'utf8').toString('base64url');

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 7000);
  try {
    const resp = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/messages/send', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${params.gmailAccessToken}`,
        'Content-Type': 'application/json',
      },
      signal: controller.signal,
      body: JSON.stringify({ raw }),
    });
    const data = (await resp.json().catch(() => ({}))) as {
      id?: string;
      error?: { message?: string };
    };
    if (!resp.ok) {
      return {
        ok: false,
        provider: 'Gmail Server Relay',
        error: data.error?.message || `Gmail API returned HTTP ${resp.status}.`,
      };
    }
    return { ok: true, provider: 'Gmail Server Relay', messageId: data.id || 'gmail-sent' };
  } catch (err) {
    return {
      ok: false,
      provider: 'Gmail Server Relay',
      error: err instanceof Error ? err.message : 'Unable to reach Gmail API.',
    };
  } finally {
    clearTimeout(timer);
  }
}

async function deliverSmsViaTwilio(params: {
  toPhone: string;
  bodyText: string;
}): Promise<{ ok: boolean; provider: string; sid?: string; error?: string }> {
  const sid = process.env.TWILIO_ACCOUNT_SID?.trim();
  const authToken = process.env.TWILIO_AUTH_TOKEN?.trim();
  const fromPhone = process.env.TWILIO_FROM_NUMBER?.trim();
  if (!sid || !authToken || !fromPhone) {
    return {
      ok: false,
      provider: 'Twilio SMS',
      error:
        'Server SMS provider (TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER) is not configured.',
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 7000);
  try {
    const form = new URLSearchParams({
      To: params.toPhone,
      From: fromPhone,
      Body: params.bodyText.slice(0, 600),
    });
    const basicAuth = Buffer.from(`${sid}:${authToken}`, 'utf8').toString('base64');
    const resp = await fetch(
      `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(sid)}/Messages.json`,
      {
        method: 'POST',
        headers: {
          Authorization: `Basic ${basicAuth}`,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        signal: controller.signal,
        body: form.toString(),
      }
    );
    const data = (await resp.json().catch(() => ({}))) as {
      sid?: string;
      message?: string;
    };
    if (!resp.ok) {
      return {
        ok: false,
        provider: 'Twilio SMS',
        error: data.message || `Twilio API returned HTTP ${resp.status}.`,
      };
    }
    return { ok: true, provider: 'Twilio SMS', sid: data.sid || 'twilio-sent' };
  } catch (err) {
    return {
      ok: false,
      provider: 'Twilio SMS',
      error: err instanceof Error ? err.message : 'Unable to reach Twilio SMS API.',
    };
  } finally {
    clearTimeout(timer);
  }
}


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

  type RirName = 'ARIN' | 'RIPE NCC' | 'APNIC' | 'LACNIC' | 'AFRINIC';

  interface CountryGeoMeta {
    isoNumeric: string;
    isoAlpha2: string;
    countryName: string;
    region: string;
    rirRegistry: RirName;
  }

  const GLOBAL_COUNTRY_META: Record<string, CountryGeoMeta> = {
    US: { isoNumeric: '840', isoAlpha2: 'US', countryName: 'United States', region: 'North America', rirRegistry: 'ARIN' },
    CA: { isoNumeric: '124', isoAlpha2: 'CA', countryName: 'Canada', region: 'North America', rirRegistry: 'ARIN' },
    MX: { isoNumeric: '484', isoAlpha2: 'MX', countryName: 'Mexico', region: 'Latin America & Caribbean', rirRegistry: 'LACNIC' },
    BR: { isoNumeric: '076', isoAlpha2: 'BR', countryName: 'Brazil', region: 'Latin America & Caribbean', rirRegistry: 'LACNIC' },
    AR: { isoNumeric: '032', isoAlpha2: 'AR', countryName: 'Argentina', region: 'Latin America & Caribbean', rirRegistry: 'LACNIC' },
    CO: { isoNumeric: '170', isoAlpha2: 'CO', countryName: 'Colombia', region: 'Latin America & Caribbean', rirRegistry: 'LACNIC' },
    CL: { isoNumeric: '152', isoAlpha2: 'CL', countryName: 'Chile', region: 'Latin America & Caribbean', rirRegistry: 'LACNIC' },
    PE: { isoNumeric: '604', isoAlpha2: 'PE', countryName: 'Peru', region: 'Latin America & Caribbean', rirRegistry: 'LACNIC' },
    VE: { isoNumeric: '862', isoAlpha2: 'VE', countryName: 'Venezuela', region: 'Latin America & Caribbean', rirRegistry: 'LACNIC' },
    RU: { isoNumeric: '643', isoAlpha2: 'RU', countryName: 'Russia', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    DE: { isoNumeric: '276', isoAlpha2: 'DE', countryName: 'Germany', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    NL: { isoNumeric: '528', isoAlpha2: 'NL', countryName: 'Netherlands', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    GB: { isoNumeric: '826', isoAlpha2: 'GB', countryName: 'United Kingdom', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    FR: { isoNumeric: '250', isoAlpha2: 'FR', countryName: 'France', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    UA: { isoNumeric: '804', isoAlpha2: 'UA', countryName: 'Ukraine', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    RO: { isoNumeric: '642', isoAlpha2: 'RO', countryName: 'Romania', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    PL: { isoNumeric: '616', isoAlpha2: 'PL', countryName: 'Poland', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    ES: { isoNumeric: '724', isoAlpha2: 'ES', countryName: 'Spain', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    IT: { isoNumeric: '380', isoAlpha2: 'IT', countryName: 'Italy', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    SE: { isoNumeric: '752', isoAlpha2: 'SE', countryName: 'Sweden', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    CH: { isoNumeric: '756', isoAlpha2: 'CH', countryName: 'Switzerland', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    TR: { isoNumeric: '792', isoAlpha2: 'TR', countryName: 'Turkey', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    CZ: { isoNumeric: '203', isoAlpha2: 'CZ', countryName: 'Czechia', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    PT: { isoNumeric: '620', isoAlpha2: 'PT', countryName: 'Portugal', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    EE: { isoNumeric: '233', isoAlpha2: 'EE', countryName: 'Estonia', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    IE: { isoNumeric: '372', isoAlpha2: 'IE', countryName: 'Ireland', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    BE: { isoNumeric: '056', isoAlpha2: 'BE', countryName: 'Belgium', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    AT: { isoNumeric: '040', isoAlpha2: 'AT', countryName: 'Austria', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    DK: { isoNumeric: '208', isoAlpha2: 'DK', countryName: 'Denmark', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    FI: { isoNumeric: '246', isoAlpha2: 'FI', countryName: 'Finland', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    NO: { isoNumeric: '578', isoAlpha2: 'NO', countryName: 'Norway', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    HU: { isoNumeric: '348', isoAlpha2: 'HU', countryName: 'Hungary', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    GR: { isoNumeric: '300', isoAlpha2: 'GR', countryName: 'Greece', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    BG: { isoNumeric: '100', isoAlpha2: 'BG', countryName: 'Bulgaria', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    BY: { isoNumeric: '112', isoAlpha2: 'BY', countryName: 'Belarus', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    KZ: { isoNumeric: '398', isoAlpha2: 'KZ', countryName: 'Kazakhstan', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    AE: { isoNumeric: '784', isoAlpha2: 'AE', countryName: 'United Arab Emirates', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    SA: { isoNumeric: '682', isoAlpha2: 'SA', countryName: 'Saudi Arabia', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    IL: { isoNumeric: '376', isoAlpha2: 'IL', countryName: 'Israel', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    IR: { isoNumeric: '364', isoAlpha2: 'IR', countryName: 'Iran', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    SY: { isoNumeric: '760', isoAlpha2: 'SY', countryName: 'Syria', region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
    CN: { isoNumeric: '156', isoAlpha2: 'CN', countryName: 'China', region: 'Asia-Pacific', rirRegistry: 'APNIC' },
    IN: { isoNumeric: '356', isoAlpha2: 'IN', countryName: 'India', region: 'Asia-Pacific', rirRegistry: 'APNIC' },
    JP: { isoNumeric: '392', isoAlpha2: 'JP', countryName: 'Japan', region: 'Asia-Pacific', rirRegistry: 'APNIC' },
    KR: { isoNumeric: '410', isoAlpha2: 'KR', countryName: 'South Korea', region: 'Asia-Pacific', rirRegistry: 'APNIC' },
    AU: { isoNumeric: '036', isoAlpha2: 'AU', countryName: 'Australia', region: 'Asia-Pacific', rirRegistry: 'APNIC' },
    VN: { isoNumeric: '704', isoAlpha2: 'VN', countryName: 'Vietnam', region: 'Asia-Pacific', rirRegistry: 'APNIC' },
    ID: { isoNumeric: '360', isoAlpha2: 'ID', countryName: 'Indonesia', region: 'Asia-Pacific', rirRegistry: 'APNIC' },
    TH: { isoNumeric: '764', isoAlpha2: 'TH', countryName: 'Thailand', region: 'Asia-Pacific', rirRegistry: 'APNIC' },
    MY: { isoNumeric: '458', isoAlpha2: 'MY', countryName: 'Malaysia', region: 'Asia-Pacific', rirRegistry: 'APNIC' },
    PH: { isoNumeric: '608', isoAlpha2: 'PH', countryName: 'Philippines', region: 'Asia-Pacific', rirRegistry: 'APNIC' },
    PK: { isoNumeric: '586', isoAlpha2: 'PK', countryName: 'Pakistan', region: 'Asia-Pacific', rirRegistry: 'APNIC' },
    BD: { isoNumeric: '050', isoAlpha2: 'BD', countryName: 'Bangladesh', region: 'Asia-Pacific', rirRegistry: 'APNIC' },
    TW: { isoNumeric: '158', isoAlpha2: 'TW', countryName: 'Taiwan', region: 'Asia-Pacific', rirRegistry: 'APNIC' },
    NZ: { isoNumeric: '554', isoAlpha2: 'NZ', countryName: 'New Zealand', region: 'Asia-Pacific', rirRegistry: 'APNIC' },
    ZA: { isoNumeric: '710', isoAlpha2: 'ZA', countryName: 'South Africa', region: 'Africa', rirRegistry: 'AFRINIC' },
    NG: { isoNumeric: '566', isoAlpha2: 'NG', countryName: 'Nigeria', region: 'Africa', rirRegistry: 'AFRINIC' },
    EG: { isoNumeric: '818', isoAlpha2: 'EG', countryName: 'Egypt', region: 'Africa', rirRegistry: 'AFRINIC' },
    KE: { isoNumeric: '404', isoAlpha2: 'KE', countryName: 'Kenya', region: 'Africa', rirRegistry: 'AFRINIC' },
    GH: { isoNumeric: '288', isoAlpha2: 'GH', countryName: 'Ghana', region: 'Africa', rirRegistry: 'AFRINIC' },
    MA: { isoNumeric: '504', isoAlpha2: 'MA', countryName: 'Morocco', region: 'Africa', rirRegistry: 'AFRINIC' },
    ET: { isoNumeric: '231', isoAlpha2: 'ET', countryName: 'Ethiopia', region: 'Africa', rirRegistry: 'AFRINIC' },
  };

  const RIR_COUNTRY_POOLS: Record<RirName, string[]> = {
    ARIN: ['US', 'US', 'US', 'US', 'CA'],
    'RIPE NCC': ['RU', 'DE', 'NL', 'GB', 'FR', 'UA', 'PL', 'RO', 'IT', 'ES', 'TR', 'SE', 'CH'],
    APNIC: ['CN', 'CN', 'IN', 'JP', 'AU', 'KR', 'VN', 'ID', 'TW', 'TH', 'MY', 'PH', 'PK'],
    LACNIC: ['BR', 'BR', 'MX', 'AR', 'CO', 'CL', 'PE'],
    AFRINIC: ['ZA', 'NG', 'EG', 'KE', 'MA', 'GH'],
  };

  function getRirFromFirstOctet(firstOctet: number): RirName {
    if ([41, 102, 105, 154, 196, 197].includes(firstOctet)) return 'AFRINIC';
    if ([177, 179, 181, 186, 187, 189, 190, 191, 200, 201].includes(firstOctet)) return 'LACNIC';
    if (
      [1, 14, 27, 36, 39, 42, 43, 49, 101, 103, 106, 175, 180, 182, 183, 202, 203, 210, 211].includes(firstOctet) ||
      (firstOctet >= 58 && firstOctet <= 61) ||
      (firstOctet >= 110 && firstOctet <= 126) ||
      (firstOctet >= 218 && firstOctet <= 223)
    ) {
      return 'APNIC';
    }
    if (
      [2, 5, 25, 31, 37, 46, 51, 53, 57, 62, 109, 141, 145, 151, 176, 178, 185, 188, 193, 194, 195, 212, 213, 217].includes(firstOctet) ||
      (firstOctet >= 77 && firstOctet <= 95)
    ) {
      return 'RIPE NCC';
    }
    return 'ARIN';
  }

  function classifyIpBlockToCountry(ipOrCidr: string): CountryGeoMeta {
    const parts = ipOrCidr.split('/')[0].split('.');
    const o1 = Number(parts[0]) || 0;
    const o2 = Number(parts[1]) || 0;
    const rir = getRirFromFirstOctet(o1);
    const pool = RIR_COUNTRY_POOLS[rir];
    const code = pool[(o1 * 31 + o2) % pool.length];
    return GLOBAL_COUNTRY_META[code] || GLOBAL_COUNTRY_META.US;
  }

  function classifyUrlGeoOrigin(urlStr: string): { meta: CountryGeoMeta; method: string } | null {
    try {
      const parsed = new URL(urlStr);
      const host = parsed.hostname.toLowerCase();
      if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
        return { meta: classifyIpBlockToCountry(host), method: 'IPv4 RIR allocation' };
      }

      const parts = host.split('.').filter(Boolean);
      const tld = parts[parts.length - 1] || '';
      const tldAlpha2 = tld === 'uk' ? 'GB' : tld === 'su' ? 'RU' : tld.toUpperCase();
      if (tld.length === 2 && GLOBAL_COUNTRY_META[tldAlpha2]) {
        return { meta: GLOBAL_COUNTRY_META[tldAlpha2], method: `ccTLD (.${tld})` };
      }

      const fullLower = urlStr.toLowerCase();
      const brandGeoSignals: Array<[RegExp, string]> = [
        [/(us-east|us-west|cashapp|usps|irs\.gov|wellsfargo|bankofamerica|xfinity|venmo|zelle)/, 'US'],
        [/(royalmail|hmrc|barclays|lloyds|natwest|gov\.uk)/, 'GB'],
        [/(dhl\.|sparkasse|postbank|deutsche|allgemeinen|neues)/, 'DE'],
        [/(laposte|credit-agricole|orange\.fr|ameli)/, 'FR'],
        [/(aruba|assistenza|posteitaliane|intesa)/, 'IT'],
        [/(correios|carteira|vendedor|nubank|bradesco|itau|santander\.br)/, 'BR'],
        [/(rakuten|docomo|japanpost|aeon|mercari|smbc)/, 'JP'],
        [/(auspost|commbank|mygov\.au|nab\.com)/, 'AU'],
        [/(canadapost|interac|rbc|scotiabank|cra-arc)/, 'CA'],
        [/(hdfc|icici|sbi\.co|paytm|aadhaar)/, 'IN'],
        [/(postnl|rabobank|ing\.nl)/, 'NL'],
        [/(inpost|allegro|pkobp)/, 'PL'],
        [/(correos|bbva|caixabank)/, 'ES'],
      ];
      for (const [pattern, code] of brandGeoSignals) {
        if (pattern.test(fullLower) && GLOBAL_COUNTRY_META[code]) {
          return { meta: GLOBAL_COUNTRY_META[code], method: 'Campaign brand/language signal' };
        }
      }
    } catch {
      return null;
    }
    return null;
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
              cidrs: [] as string[],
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
          const cidrs = lines
            .map((l) => l.trim())
            .filter((l) => /^\d+\.\d+\.\d+\.\d+\/\d+/.test(l))
            .map((l) => l.split(/[\s;]/)[0]);
          return {
            status: 'live' as const,
            cidrCount: cidrs.length,
            cidrs,
            updatedAt,
            note: 'Don\'t Route Or Peer hijacked/spam netblocks',
          };
        } catch (err) {
          return {
            status: 'unavailable' as const,
            cidrCount: 0,
            cidrs: [] as string[],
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

      // Build geographic heatmap across live feeds (Feodo C2 + OpenPhish/URLhaus + Spamhaus DROP RIRs)
      const geoBuckets = new Map<
        string,
        {
          meta: CountryGeoMeta;
          phishingUrls: number;
          spamNetblocks: number;
          botnetC2Nodes: number;
          themes: Map<string, number>;
          methods: Set<string>;
        }
      >();

      const getGeoBucket = (meta: CountryGeoMeta) => {
        let existing = geoBuckets.get(meta.isoNumeric);
        if (!existing) {
          existing = {
            meta,
            phishingUrls: 0,
            spamNetblocks: 0,
            botnetC2Nodes: 0,
            themes: new Map<string, number>(),
            methods: new Set<string>(),
          };
          geoBuckets.set(meta.isoNumeric, existing);
        }
        return existing;
      };

      for (const entry of combinedUrls) {
        const origin = classifyUrlGeoOrigin(entry.url);
        if (!origin) continue;
        const bucket = getGeoBucket(origin.meta);
        bucket.phishingUrls++;
        bucket.methods.add(origin.method);
        const theme = classifyPhishingTheme(entry.url);
        bucket.themes.set(theme, (bucket.themes.get(theme) || 0) + 1);
      }

      for (const cidr of spamhaus.cidrs) {
        const meta = classifyIpBlockToCountry(cidr);
        const bucket = getGeoBucket(meta);
        bucket.spamNetblocks++;
        bucket.methods.add(`Spamhaus DROP (${meta.rirRegistry})`);
      }

      for (const node of feodo.entries) {
        const code = (node.country || '').trim().toUpperCase();
        const meta = GLOBAL_COUNTRY_META[code];
        if (!meta) continue;
        const bucket = getGeoBucket(meta);
        bucket.botnetC2Nodes++;
        bucket.methods.add('Feodo Tracker C2');
      }

      const totalGeoIndicators = Array.from(geoBuckets.values()).reduce(
        (sum, b) => sum + b.phishingUrls + b.spamNetblocks + b.botnetC2Nodes,
        0
      );
      const maxCountryRaw = Math.max(
        1,
        ...Array.from(geoBuckets.values()).map(
          (b) => b.phishingUrls + b.spamNetblocks + b.botnetC2Nodes
        )
      );

      const globalGeoHeatmap = Array.from(geoBuckets.values())
        .map((b) => {
          const totalIndicators = b.phishingUrls + b.spamNetblocks + b.botnetC2Nodes;
          const topThemes = Array.from(b.themes.entries())
            .sort((a, c) => c[1] - a[1])
            .slice(0, 3)
            .map(([label]) => label);
          const threatIntensity = Math.min(
            100,
            Math.max(12, Math.round((Math.log1p(totalIndicators) / Math.log1p(maxCountryRaw)) * 100))
          );
          return {
            isoNumeric: b.meta.isoNumeric,
            isoAlpha2: b.meta.isoAlpha2,
            countryName: b.meta.countryName,
            region: b.meta.region,
            totalIndicators,
            phishingUrls: b.phishingUrls,
            spamNetblocks: b.spamNetblocks,
            botnetC2Nodes: b.botnetC2Nodes,
            threatIntensity,
            sharePercent:
              totalGeoIndicators > 0
                ? Math.round((totalIndicators / totalGeoIndicators) * 1000) / 10
                : 0,
            topThemes,
            attributionNote: Array.from(b.methods).slice(0, 2).join(' + '),
          };
        })
        .sort((a, b) => b.totalIndicators - a.totalIndicators);

      const rirRegions: Array<{ region: string; rirRegistry: RirName }> = [
        { region: 'North America', rirRegistry: 'ARIN' },
        { region: 'Europe & Eurasia', rirRegistry: 'RIPE NCC' },
        { region: 'Asia-Pacific', rirRegistry: 'APNIC' },
        { region: 'Latin America & Caribbean', rirRegistry: 'LACNIC' },
        { region: 'Africa', rirRegistry: 'AFRINIC' },
      ];

      const regionalThreatSummary = rirRegions
        .map(({ region, rirRegistry }) => {
          const matching = globalGeoHeatmap.filter((c) => c.region === region);
          const phishingUrls = matching.reduce((s, c) => s + c.phishingUrls, 0);
          const spamNetblocks = matching.reduce((s, c) => s + c.spamNetblocks, 0);
          const botnetC2Nodes = matching.reduce((s, c) => s + c.botnetC2Nodes, 0);
          const totalIndicators = phishingUrls + spamNetblocks + botnetC2Nodes;
          return {
            region,
            rirRegistry,
            totalIndicators,
            phishingUrls,
            spamNetblocks,
            botnetC2Nodes,
            sharePercent:
              totalGeoIndicators > 0
                ? Math.round((totalIndicators / totalGeoIndicators) * 100)
                : 0,
            topCountries: matching.slice(0, 3).map((c) => c.countryName),
          };
        })
        .sort((a, b) => b.totalIndicators - a.totalIndicators);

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
        globalGeoHeatmap,
        regionalThreatSummary,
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

  // --- Protected Emergency Contact & Email Alert API Routes ---
  app.get(
    '/api/emergency-alerts/providers',
    requireFirebaseAuth,
    (_req: AuthenticatedRequest, res: Response) => {
      const resendConfigured = Boolean(process.env.RESEND_API_KEY?.trim());
      const twilioConfigured = Boolean(
        process.env.TWILIO_ACCOUNT_SID?.trim() &&
          process.env.TWILIO_AUTH_TOKEN?.trim() &&
          process.env.TWILIO_FROM_NUMBER?.trim()
      );
      res.json({
        resendConfigured,
        twilioConfigured,
        gmailRelaySupported: true,
      });
    }
  );

  app.post(
    '/api/emergency-alerts/verification/start',
    requireFirebaseAuth,
    createRateLimiter(60_000, 12),
    async (req: AuthenticatedRequest, res: Response) => {
      const uid = req.firebaseUser?.uid;
      if (!uid) {
        res.status(401).json({ error: 'Unauthorized user.' });
        return;
      }

      const channel = req.body?.channel === 'phone' ? 'phone' : req.body?.channel === 'email' ? 'email' : null;
      const rawTarget = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
      if (!channel) {
        res.status(400).json({ error: 'Verification channel must be "phone" or "email".' });
        return;
      }

      const normalizedTarget =
        channel === 'phone' ? normalizePhoneInput(rawTarget) : rawTarget.toLowerCase();

      if (channel === 'phone' && !normalizedTarget) {
        res.status(400).json({
          error: 'Enter a valid mobile phone number with country or area code (7 to 15 digits).',
        });
        return;
      }
      if (channel === 'email' && !isValidEmailAddress(normalizedTarget)) {
        res.status(400).json({ error: 'Enter a valid email address.' });
        return;
      }

      const code = String(crypto.randomInt(100000, 1000000));
      const expiresAt = Date.now() + 10 * 60_000;
      const challengeToken = createSignedHmacToken({
        kind: 'verify_challenge',
        uid,
        channel,
        target: normalizedTarget,
        codeHash: crypto.createHash('sha256').update(code).digest('hex'),
        expiresAt,
      });

      const masked = maskTarget(channel, normalizedTarget);

      if (channel === 'phone') {
        const smsText = `CyberShield Alert Verification Code: ${code}. Enter this 6-digit code in the app to verify your emergency contact number. Expires in 10 minutes.`;
        const twilioRes = await deliverSmsViaTwilio({
          toPhone: normalizedTarget,
          bodyText: smsText,
        });
        if (twilioRes.ok) {
          res.json({
            channel,
            normalizedTarget,
            maskedTarget: masked,
            deliveryMode: 'live_sms',
            provider: twilioRes.provider,
            challengeToken,
            expiresAt: new Date(expiresAt).toISOString(),
          });
          return;
        }
        // In-app verification fallback when SMS carrier keys are absent so user can complete verification
        res.json({
          channel,
          normalizedTarget,
          maskedTarget: masked,
          deliveryMode: 'in_app_preview_challenge',
          provider: 'In-App Verification Challenge (SMS provider unset)',
          previewCode: code,
          challengeToken,
          expiresAt: new Date(expiresAt).toISOString(),
          note: 'Server SMS credentials (TWILIO_*) are not configured. Use this 6-digit challenge code to verify ownership before saving.',
        });
        return;
      }

      // Email verification challenge
      const emailSubject = 'CyberShield Emergency Alerts — 6-Digit Verification Code';
      const emailText = `Hello,\n\nYour CyberShield verification code is: ${code}\n\nEnter this code in the Emergency Alerts settings panel to verify ${normalizedTarget}. This code expires in 10 minutes.\n\nIf you did not request this, you can safely ignore this message.`;
      const emailHtml = `<div style="font-family:system-ui,-apple-system,sans-serif;max-width:520px;margin:0 auto;padding:20px;border:1px solid #e2e8f0;border-radius:12px;">
        <h2 style="margin:0 0 8px;font-size:18px;color:#0f172a;">CyberShield Verification Code</h2>
        <p style="margin:0 0 16px;font-size:14px;color:#334155;">Enter this 6-digit code to verify <strong>${escapeServerHtml(normalizedTarget)}</strong> for emergency security alerts:</p>
        <div style="font-size:28px;font-weight:700;letter-spacing:6px;font-family:monospace;padding:12px 16px;background:#f1f5f9;border-radius:8px;text-align:center;color:#0f172a;">${code}</div>
        <p style="margin:16px 0 0;font-size:12px;color:#64748b;">Expires in 10 minutes.</p>
      </div>`;

      const gmailToken =
        typeof req.headers['x-gmail-access-token'] === 'string'
          ? req.headers['x-gmail-access-token'].trim()
          : '';

      if (process.env.RESEND_API_KEY?.trim()) {
        const resendRes = await deliverEmailViaResend({
          toEmail: normalizedTarget,
          subject: emailSubject,
          textBody: emailText,
          htmlBody: emailHtml,
        });
        if (resendRes.ok) {
          res.json({
            channel,
            normalizedTarget,
            maskedTarget: masked,
            deliveryMode: 'live_email',
            provider: resendRes.provider,
            challengeToken,
            expiresAt: new Date(expiresAt).toISOString(),
          });
          return;
        }
      }

      if (gmailToken) {
        const gmailRes = await deliverEmailViaGmailRelay({
          gmailAccessToken: gmailToken,
          toEmail: normalizedTarget,
          subject: emailSubject,
          textBody: emailText,
          htmlBody: emailHtml,
        });
        if (gmailRes.ok) {
          res.json({
            channel,
            normalizedTarget,
            maskedTarget: masked,
            deliveryMode: 'live_email',
            provider: gmailRes.provider,
            challengeToken,
            expiresAt: new Date(expiresAt).toISOString(),
          });
          return;
        }
      }

      res.json({
        channel,
        normalizedTarget,
        maskedTarget: masked,
        deliveryMode: 'in_app_preview_challenge',
        provider: 'In-App Verification Challenge (Email provider unset)',
        previewCode: code,
        challengeToken,
        expiresAt: new Date(expiresAt).toISOString(),
        note: 'Server email provider (RESEND_API_KEY) is not configured and Gmail relay is not connected. Use this 6-digit code to complete verification.',
      });
    }
  );

  app.post(
    '/api/emergency-alerts/verification/confirm',
    requireFirebaseAuth,
    createRateLimiter(60_000, 20),
    (req: AuthenticatedRequest, res: Response) => {
      const uid = req.firebaseUser?.uid;
      if (!uid) {
        res.status(401).json({ error: 'Unauthorized user.' });
        return;
      }

      const challengeToken =
        typeof req.body?.challengeToken === 'string' ? req.body.challengeToken.trim() : '';
      const code = typeof req.body?.code === 'string' ? req.body.code.trim() : '';

      if (!challengeToken || !/^\d{6}$/.test(code)) {
        res.status(400).json({ error: 'Enter the 6-digit verification code.' });
        return;
      }

      const parsed = verifySignedHmacToken<{
        kind?: string;
        uid?: string;
        channel?: 'phone' | 'email';
        target?: string;
        codeHash?: string;
        expiresAt?: number;
      }>(challengeToken);

      if (
        !parsed ||
        parsed.kind !== 'verify_challenge' ||
        parsed.uid !== uid ||
        !parsed.channel ||
        !parsed.target ||
        !parsed.codeHash ||
        typeof parsed.expiresAt !== 'number'
      ) {
        res.status(400).json({ error: 'Invalid verification challenge token.' });
        return;
      }

      if (Date.now() > parsed.expiresAt) {
        res.status(400).json({ error: 'Verification code expired. Request a new code.' });
        return;
      }

      const submittedHash = crypto.createHash('sha256').update(code).digest('hex');
      const a = Buffer.from(submittedHash, 'utf8');
      const b = Buffer.from(parsed.codeHash, 'utf8');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        res.status(400).json({ error: 'Incorrect 6-digit verification code.' });
        return;
      }

      const verifiedAt = new Date().toISOString();
      const verifiedProofToken = createSignedHmacToken({
        kind: 'verified_target',
        uid,
        channel: parsed.channel,
        target: parsed.target,
        verifiedAt,
      });

      res.json({
        verified: true,
        channel: parsed.channel,
        target: parsed.target,
        verifiedAt,
        verifiedProofToken,
      });
    }
  );

  app.post(
    '/api/emergency-alerts/dispatch',
    requireFirebaseAuth,
    createRateLimiter(60_000, 15),
    async (req: AuthenticatedRequest, res: Response) => {
      const uid = req.firebaseUser?.uid;
      if (!uid) {
        res.status(401).json({ error: 'Unauthorized user.' });
        return;
      }

      const channels = req.body?.channels;
      if (channels !== 'emergency_contact' && channels !== 'email' && channels !== 'both') {
        res.status(400).json({ error: 'Invalid alert channel selection.' });
        return;
      }

      const detection = req.body?.detection as
        | {
            senderOrCaller?: string;
            channelType?: string;
            detectionResult?: string;
            confidenceScore?: number;
            spamScore?: number;
            detectedAt?: string;
            reason?: string;
            includeExcerpt?: boolean;
            excerpt?: string;
          }
        | undefined;

      if (!detection || typeof detection !== 'object') {
        res.status(400).json({ error: 'Missing detection metadata.' });
        return;
      }

      const senderOrCaller = sanitizeSingleLineHeader(
        String(detection.senderOrCaller || '(Unspecified sender)'),
        200
      );
      const detectionResult = sanitizeSingleLineHeader(
        String(detection.detectionResult || 'Suspicious Threat'),
        64
      );
      const confidenceScore = Math.min(100, Math.max(0, Math.round(Number(detection.confidenceScore ?? 0))));
      const spamScore = Math.min(100, Math.max(0, Math.round(Number(detection.spamScore ?? 0))));
      const detectedAt = sanitizeSingleLineHeader(
        String(detection.detectedAt || new Date().toISOString()),
        64
      );
      const reason = sanitizeSingleLineHeader(
        String(detection.reason || 'Detected likely spam or phishing threat.'),
        400
      );
      // Privacy safeguard: omit message contents unless user explicitly opted in
      const includeExcerpt = Boolean(detection.includeExcerpt);
      const safeExcerpt =
        includeExcerpt && typeof detection.excerpt === 'string' && detection.excerpt.trim()
          ? detection.excerpt.trim().slice(0, 140)
          : '';

      const wantsSms = channels === 'emergency_contact' || channels === 'both';
      const wantsEmail = channels === 'email' || channels === 'both';

      let smsStatus: 'not_requested' | 'sent' | 'failed' = 'not_requested';
      let smsError = '';
      let smsProvider = '';
      let mobileSmsLaunchUri = '';

      if (wantsSms) {
        const contact = req.body?.emergencyContact as
          | { name?: string; phone?: string; phoneVerified?: boolean }
          | undefined;
        const phone = normalizePhoneInput(String(contact?.phone || ''));
        if (!phone || !contact?.phoneVerified) {
          smsStatus = 'failed';
          smsError = 'Emergency contact phone number must be added and verified before sending alerts.';
        } else {
          const contactName = sanitizeSingleLineHeader(String(contact?.name || 'Contact'), 80);
          const smsBody = [
            `[CyberShield Security Alert for ${contactName}]`,
            `Warning: ${detectionResult} (${confidenceScore}% confidence / ${spamScore}% risk)`,
            `Source: ${senderOrCaller}`,
            `Time: ${new Date(detectedAt).toLocaleString()}`,
            `Reason: ${reason}`,
            ...(safeExcerpt ? [`Excerpt: "${safeExcerpt}"`] : []),
          ].join('\n');

          mobileSmsLaunchUri = `sms:${encodeURIComponent(phone)}?body=${encodeURIComponent(smsBody)}`;
          const twilioRes = await deliverSmsViaTwilio({ toPhone: phone, bodyText: smsBody });
          if (twilioRes.ok) {
            smsStatus = 'sent';
            smsProvider = twilioRes.provider;
          } else {
            smsStatus = 'failed';
            smsError = twilioRes.error || 'SMS delivery failed.';
            smsProvider = twilioRes.provider;
          }
        }
      }

      let emailStatus: 'not_requested' | 'sent' | 'failed' = 'not_requested';
      let emailError = '';
      let emailProvider = '';
      let emailMessageId = '';

      if (wantsEmail) {
        const emailCfg = req.body?.emailAlert as
          | {
              toEmail?: string;
              emailVerified?: boolean;
              subject?: string;
              textBody?: string;
            }
          | undefined;
        const toEmail = String(emailCfg?.toEmail || '').trim().toLowerCase();

        if (!isValidEmailAddress(toEmail) || !emailCfg?.emailVerified) {
          emailStatus = 'failed';
          emailError = 'Alert email address must be added and verified before sending alerts.';
        } else {
          const subject = sanitizeSingleLineHeader(
            emailCfg?.subject ||
              `[CyberShield Alert] ${detectionResult} (${confidenceScore}% confidence) from ${senderOrCaller}`,
            220
          );
          const textBody =
            typeof emailCfg?.textBody === 'string' && emailCfg.textBody.trim()
              ? emailCfg.textBody.trim().slice(0, 4000)
              : [
                  'CyberShield Security Alert',
                  '',
                  `Detection Result: ${detectionResult}`,
                  `Confidence Level: ${confidenceScore}% (Threat Score: ${spamScore}%)`,
                  `Sender / Caller: ${senderOrCaller}`,
                  `Detection Time: ${new Date(detectedAt).toLocaleString()}`,
                  `Reason for Warning: ${reason}`,
                  ...(safeExcerpt
                    ? [`Optional Excerpt: ${safeExcerpt}`]
                    : ['Privacy Note: Message body contents were omitted by default.']),
                ].join('\n');

          const htmlBody = `<div style="font-family:system-ui,-apple-system,sans-serif;max-width:580px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;background:#ffffff;">
            <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#be123c;margin-bottom:6px;">CyberShield Security Warning</div>
            <h2 style="margin:0 0 14px;font-size:20px;color:#0f172a;">${escapeServerHtml(detectionResult)} — ${confidenceScore}% Confidence</h2>
            <table style="width:100%;border-collapse:collapse;font-size:13px;color:#1e293b;">
              <tr><td style="padding:8px 0;border-bottom:1px solid #f1f5f9;font-weight:600;width:150px;">Sender / Caller</td><td style="padding:8px 0;border-bottom:1px solid #f1f5f9;font-family:monospace;">${escapeServerHtml(senderOrCaller)}</td></tr>
              <tr><td style="padding:8px 0;border-bottom:1px solid #f1f5f9;font-weight:600;">Detection Time</td><td style="padding:8px 0;border-bottom:1px solid #f1f5f9;">${escapeServerHtml(new Date(detectedAt).toLocaleString())}</td></tr>
              <tr><td style="padding:8px 0;border-bottom:1px solid #f1f5f9;font-weight:600;">Threat Score</td><td style="padding:8px 0;border-bottom:1px solid #f1f5f9;">${spamScore}%</td></tr>
              <tr><td style="padding:8px 0;border-bottom:1px solid #f1f5f9;font-weight:600;">Warning Reason</td><td style="padding:8px 0;border-bottom:1px solid #f1f5f9;">${escapeServerHtml(reason)}</td></tr>
            </table>
            ${
              safeExcerpt
                ? `<div style="margin-top:14px;padding:12px;border-radius:8px;background:#f8fafc;border:1px solid #e2e8f0;font-size:12px;color:#334155;"><strong>Optional Message Excerpt:</strong> ${escapeServerHtml(safeExcerpt)}</div>`
                : `<p style="margin-top:14px;font-size:12px;color:#64748b;">Privacy protection active: original message contents are excluded by default.</p>`
            }
          </div>`;

          const gmailToken =
            typeof req.headers['x-gmail-access-token'] === 'string'
              ? req.headers['x-gmail-access-token'].trim()
              : '';

          let sent = false;
          let lastError =
            'No server-side email service is configured. Configure RESEND_API_KEY or connect your Gmail account for server-relayed alert emails.';

          if (process.env.RESEND_API_KEY?.trim()) {
            const resendRes = await deliverEmailViaResend({
              toEmail,
              subject,
              textBody,
              htmlBody,
            });
            if (resendRes.ok) {
              sent = true;
              emailProvider = resendRes.provider;
              emailMessageId = resendRes.messageId || '';
            } else {
              lastError = resendRes.error || lastError;
            }
          }

          if (!sent && gmailToken) {
            const gmailRes = await deliverEmailViaGmailRelay({
              gmailAccessToken: gmailToken,
              toEmail,
              subject,
              textBody,
              htmlBody,
            });
            if (gmailRes.ok) {
              sent = true;
              emailProvider = gmailRes.provider;
              emailMessageId = gmailRes.messageId || '';
            } else {
              lastError = gmailRes.error || lastError;
            }
          }

          if (sent) {
            emailStatus = 'sent';
          } else {
            emailStatus = 'failed';
            emailError = lastError;
          }
        }
      }

      res.json({
        smsStatus,
        smsError,
        smsProvider,
        mobileSmsLaunchUri,
        emailStatus,
        emailError,
        emailProvider,
        emailMessageId,
      });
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
