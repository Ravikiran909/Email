import { PredictionResult, RiskFactor, SpamPredictionLabel } from '../types';
import { runSpamAnalysis } from './spamAnalysisService';

export interface UrlComponentBreakdown {
  originalInput: string;
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  port: string;
  pathname: string;
  search: string;
  hash: string;
  queryParams: Array<{ key: string; value: string }>;
  hasAtSymbolTrick: boolean;
  isIpAddress: boolean;
  isPunycode: boolean;
  isShortener: boolean;
  hasDangerousScheme: boolean;
  missingScheme: boolean;
  subdomainCount: number;
  tld: string;
}

export interface UrlAnalysisResult {
  id: string;
  timestamp: string;
  verdict: 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS';
  prediction: SpamPredictionLabel;
  category: string;
  categoryDescription: string;
  riskScore: number; // 0 to 100
  confidence: number; // 0 to 100
  thresholdApplied: number;
  explanation: string;
  detectedSignals: string[];
  components: UrlComponentBreakdown;
  riskFactors: {
    domainSpoofingRisk: RiskFactor;
    obfuscationRedirectRisk: RiskFactor;
    phishingCueRisk: RiskFactor;
    protocolStructureRisk: RiskFactor;
  };
}

export interface SampleUrlPreset {
  id: string;
  title: string;
  category: string;
  url: string;
  expectedVerdict: 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS';
}

export const SAMPLE_URLS: SampleUrlPreset[] = [
  {
    id: 'url-phish-1',
    title: 'Fake Account Verification Portal',
    category: 'Phishing URL',
    url: 'http://login-security-resolve-auth.xyz/verify-account?token=928471928&redirect=http://evil-mirror.top/login',
    expectedVerdict: 'MALICIOUS',
  },
  {
    id: 'url-spoof-2',
    title: 'Brand Impersonation & @ Credential Trick',
    category: 'Brand Spoofing',
    url: 'https://accounts.google.com@198.51.100.42:8443/signin/confirm-password?next=http://bit.ly/3xClaim',
    expectedVerdict: 'MALICIOUS',
  },
  {
    id: 'url-short-3',
    title: 'Shortened Prize Claim Redirect',
    category: 'Shortener / Redirect',
    url: 'https://bit.ly/claim-5000-apple-gift-reward?promo=winner',
    expectedVerdict: 'SUSPICIOUS',
  },
  {
    id: 'url-safe-1',
    title: 'GitHub Pull Request Link',
    category: 'Safe Link',
    url: 'https://github.com/acme-corp/core-service/pull/142',
    expectedVerdict: 'SAFE',
  },
  {
    id: 'url-safe-2',
    title: 'MDN Web Documentation',
    category: 'Safe Link',
    url: 'https://developer.mozilla.org/en-US/docs/Web/API/URL',
    expectedVerdict: 'SAFE',
  },
];

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rebrand.ly',
  'cutt.ly',
  'shorturl.at',
  'rb.gy',
  'tiny.cc',
  'cli.gs',
  'v.gd',
  'lnkd.in',
]);

const SUSPICIOUS_TLDS = [
  '.xyz',
  '.top',
  '.buzz',
  '.work',
  '.click',
  '.monster',
  '.gq',
  '.tk',
  '.ml',
  '.cf',
  '.ga',
  '.pw',
  '.icu',
  '.rest',
  '.support-verify',
];

const BRAND_TARGETS: Array<{ keyword: string; officialDomains: string[] }> = [
  { keyword: 'paypal', officialDomains: ['paypal.com'] },
  { keyword: 'apple', officialDomains: ['apple.com', 'icloud.com'] },
  { keyword: 'microsoft', officialDomains: ['microsoft.com', 'live.com', 'office.com'] },
  { keyword: 'google', officialDomains: ['google.com', 'gmail.com', 'googleapis.com'] },
  { keyword: 'amazon', officialDomains: ['amazon.com', 'amazon.co.uk', 'aws.amazon.com'] },
  { keyword: 'netflix', officialDomains: ['netflix.com'] },
  { keyword: 'chase', officialDomains: ['chase.com'] },
  { keyword: 'bankofamerica', officialDomains: ['bankofamerica.com'] },
  { keyword: 'binance', officialDomains: ['binance.com'] },
  { keyword: 'coinbase', officialDomains: ['coinbase.com'] },
  { keyword: 'dropbox', officialDomains: ['dropbox.com'] },
  { keyword: 'fedex', officialDomains: ['fedex.com'] },
  { keyword: 'dhl', officialDomains: ['dhl.com'] },
  { keyword: 'usps', officialDomains: ['usps.com'] },
  { keyword: 'instagram', officialDomains: ['instagram.com'] },
  { keyword: 'facebook', officialDomains: ['facebook.com', 'fb.com'] },
];

const PHISHING_PATH_KEYWORDS = [
  'verify',
  'signin',
  'sign-in',
  'login',
  'log-in',
  'password',
  'credential',
  'update-payment',
  'billing',
  'suspended',
  'unlock',
  'wallet',
  'airdrop',
  'claim',
  'prize',
  'gift',
  'winner',
  'reward',
  'sweepstakes',
  'secure-portal',
  'webscr',
  'confirm',
  'ssn',
];

const REDIRECT_PARAM_NAMES = new Set([
  'redirect',
  'redirect_uri',
  'redirect_url',
  'next',
  'url',
  'goto',
  'target',
  'return',
  'return_to',
  'dest',
  'destination',
  'continue',
]);

const EXECUTABLE_EXTENSIONS = [
  '.exe',
  '.apk',
  '.scr',
  '.bat',
  '.ps1',
  '.vbs',
  '.msi',
  '.iso',
  '.dmg',
  '.jar',
];

function isIpHostname(hostname: string): boolean {
  const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  const ipv6 = /^\[?[0-9a-fA-F:]+\]?$/;
  if (ipv4.test(hostname)) return true;
  if (hostname.includes(':') && ipv6.test(hostname)) return true;
  return false;
}

function hostMatchesOfficial(hostname: string, officialDomains: string[]): boolean {
  const lower = hostname.toLowerCase();
  return officialDomains.some(
    (domain) => lower === domain || lower.endsWith(`.${domain}`)
  );
}

export function analyzeUrl(rawInput: string, threshold: number = 0.45): UrlAnalysisResult {
  const trimmed = rawInput.trim();
  const lowerRaw = trimmed.toLowerCase();

  const dangerousSchemes = ['javascript:', 'data:', 'vbscript:', 'file:'];
  const hasDangerousScheme = dangerousSchemes.some((scheme) => lowerRaw.startsWith(scheme));

  const hasExplicitScheme = /^[a-zA-Z][a-zA-Z\d+.-]*:/.test(trimmed);
  const missingScheme = !hasExplicitScheme && !hasDangerousScheme;
  const candidateUrl = missingScheme ? `https://${trimmed}` : trimmed;

  let parsed: URL | null = null;
  try {
    parsed = new URL(candidateUrl);
  } catch {
    parsed = null;
  }

  const protocol = parsed?.protocol || (hasDangerousScheme ? lowerRaw.split(':')[0] + ':' : 'unknown:');
  const hostname = (parsed?.hostname || '').toLowerCase();
  const port = parsed?.port || '';
  const pathname = parsed?.pathname || '';
  const search = parsed?.search || '';
  const hash = parsed?.hash || '';

  const queryParams: Array<{ key: string; value: string }> = [];
  if (parsed) {
    parsed.searchParams.forEach((value, key) => {
      queryParams.push({ key, value });
    });
  }

  const hasAtSymbolTrick =
    Boolean(parsed?.username || parsed?.password) ||
    /^https?:\/\/[^/]*@/.test(candidateUrl);
  const ipHost = hostname ? isIpHostname(hostname) : false;
  const isPunycode = hostname.includes('xn--');
  const isShortener = hostname ? URL_SHORTENERS.has(hostname) : false;

  const hostParts = hostname ? hostname.split('.').filter(Boolean) : [];
  const subdomainCount = hostParts.length > 2 ? hostParts.length - 2 : 0;
  const tld = hostParts.length >= 2 ? `.${hostParts[hostParts.length - 1]}` : '';

  const components: UrlComponentBreakdown = {
    originalInput: trimmed,
    normalizedUrl: parsed ? parsed.toString() : trimmed,
    protocol,
    hostname: hostname || '(Unparsed Host)',
    port,
    pathname: pathname || '/',
    search,
    hash,
    queryParams,
    hasAtSymbolTrick,
    isIpAddress: ipHost,
    isPunycode,
    isShortener,
    hasDangerousScheme,
    missingScheme,
    subdomainCount,
    tld,
  };

  // 1. Domain & Spoofing Risk
  const domainItems: string[] = [];
  let domainScore = 0;

  if (hasDangerousScheme) {
    domainItems.push(`Executable/unsafe URI scheme (${protocol})`);
    domainScore += 95;
  }
  if (hasAtSymbolTrick) {
    domainItems.push('Embedded "@" credential/authority obfuscation');
    domainScore += 45;
  }
  if (ipHost) {
    domainItems.push(`Raw IP address host (${hostname}) instead of domain`);
    domainScore += 45;
  }
  if (isPunycode) {
    domainItems.push('Internationalized Punycode (xn--) homograph indicator');
    domainScore += 40;
  }
  SUSPICIOUS_TLDS.forEach((badTld) => {
    if (hostname.endsWith(badTld) || hostname.includes(badTld)) {
      domainItems.push(`High-abuse TLD detected (${badTld})`);
      domainScore += 28;
    }
  });
  BRAND_TARGETS.forEach(({ keyword, officialDomains }) => {
    if (
      (hostname.includes(keyword) || pathname.toLowerCase().includes(keyword)) &&
      hostname &&
      !hostMatchesOfficial(hostname, officialDomains)
    ) {
      domainItems.push(`Possible brand impersonation ("${keyword}") on unofficial host "${hostname}"`);
      domainScore += 38;
    }
  });
  if (!parsed) {
    domainItems.push('Malformed or unparseable URL syntax');
    domainScore += 35;
  }
  domainScore = Math.min(100, domainScore);

  // 2. Obfuscation & Redirects Risk
  const obfuscationItems: string[] = [];
  let obfuscationScore = 0;

  if (isShortener) {
    obfuscationItems.push(`URL shortener hides final destination (${hostname})`);
    obfuscationScore += 42;
  }
  const suspiciousRedirects = queryParams.filter(
    (p) =>
      REDIRECT_PARAM_NAMES.has(p.key.toLowerCase()) ||
      /https?:\/\//i.test(p.value)
  );
  if (suspiciousRedirects.length > 0) {
    obfuscationItems.push(
      `Open-redirect / nested URL parameter (${suspiciousRedirects.map((r) => r.key).join(', ')})`
    );
    obfuscationScore += 34;
  }
  const percentEncodedCount = (trimmed.match(/%[0-9a-fA-F]{2}/g) || []).length;
  if (percentEncodedCount >= 5) {
    obfuscationItems.push(`Heavy percent-encoding (${percentEncodedCount} encoded sequences)`);
    obfuscationScore += 22;
  }
  if (trimmed.length > 120) {
    obfuscationItems.push(`Unusually long URL (${trimmed.length} characters)`);
    obfuscationScore += 18;
  }
  const hostHyphens = (hostname.match(/-/g) || []).length;
  if (hostHyphens >= 3) {
    obfuscationItems.push(`Multiple hyphens in hostname (${hostHyphens} hyphens)`);
    obfuscationScore += 22;
  }
  obfuscationScore = Math.min(100, obfuscationScore);

  // 3. Phishing & Lure Keywords Risk
  const cueItems: string[] = [];
  let cueScore = 0;
  const inspectText = `${hostname}${pathname}${search}${hash}`.toLowerCase();

  PHISHING_PATH_KEYWORDS.forEach((kw) => {
    if (inspectText.includes(kw)) {
      cueItems.push(`Suspicious URL keyword: "${kw}"`);
    }
  });
  if (cueItems.length > 0) {
    cueScore = Math.min(100, cueItems.length * 24 + (cueItems.length >= 2 ? 15 : 0));
  }
  const lowerPath = pathname.toLowerCase();
  const matchedExt = EXECUTABLE_EXTENSIONS.find((ext) => lowerPath.endsWith(ext));
  if (matchedExt) {
    cueItems.push(`Direct executable or archive download (${matchedExt})`);
    cueScore = Math.min(100, cueScore + 45);
  }

  // 4. Protocol & Structural Risk
  const structureItems: string[] = [];
  let structureScore = 0;

  if (protocol === 'http:') {
    structureItems.push('Unencrypted HTTP connection (lacks TLS/SSL)');
    structureScore += 32;
  }
  if (port && port !== '80' && port !== '443') {
    structureItems.push(`Non-standard network port (:${port})`);
    structureScore += 28;
  }
  if (subdomainCount >= 3) {
    structureItems.push(`Deep subdomain nesting (${subdomainCount} subdomain levels)`);
    structureScore += 24;
  }
  const pathSegments = pathname.split('/').filter(Boolean);
  if (pathSegments.length >= 5) {
    structureItems.push(`Deep URL path hierarchy (${pathSegments.length} segments)`);
    structureScore += 14;
  }
  if (queryParams.length >= 4) {
    structureItems.push(`High query parameter count (${queryParams.length} parameters)`);
    structureScore += 12;
  }
  structureScore = Math.min(100, structureScore);

  // Composite Score (Weights: Domain 35%, Obfuscation 25%, Cues 25%, Structure 15%)
  const weighted =
    domainScore * 0.35 +
    obfuscationScore * 0.25 +
    cueScore * 0.25 +
    structureScore * 0.15;

  const riskScore = Math.min(99, Math.max(1, Math.round(weighted)));
  const thresholdPercent = Math.min(100, Math.max(0, Math.round(threshold * 100)));
  const isThreat = hasDangerousScheme || riskScore >= thresholdPercent;
  const prediction: SpamPredictionLabel = isThreat ? 'SPAM' : 'NOT_SPAM';

  const verdict: 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS' =
    riskScore >= 60 || hasDangerousScheme
      ? 'MALICIOUS'
      : isThreat
      ? 'SUSPICIOUS'
      : 'SAFE';

  const distance = Math.abs(riskScore - thresholdPercent);
  const confidence = Math.min(96, Math.max(54, 58 + Math.round(distance * 0.85)));

  const detectedSignals = [
    ...domainItems,
    ...obfuscationItems,
    ...cueItems,
    ...structureItems,
  ];

  let category = 'Safe Link';
  let categoryDescription =
    'Standard HTTPS destination with clean domain structure and no detected phishing or obfuscation markers.';

  if (verdict !== 'SAFE') {
    if (hasDangerousScheme) {
      category = 'Malicious URI';
      categoryDescription =
        'Uses an executable or inline URI scheme capable of triggering scripts or local actions.';
    } else if (domainScore >= 35 || cueScore >= 35) {
      category = 'Phishing URL';
      categoryDescription =
        'Exhibits brand impersonation, credential-harvesting paths, IP hosting, or untrusted domain patterns.';
    } else if (isShortener || obfuscationScore >= 30) {
      category = 'Suspicious Redirect';
      categoryDescription =
        'Uses a URL shortener, open-redirect parameter, or obfuscated query string masking the final host.';
    } else {
      category = 'Suspicious URL';
      categoryDescription =
        'Contains unencrypted transport or atypical URL structure that warrants caution before opening.';
    }
  }

  const explanation =
    verdict === 'SAFE'
      ? `URL analysis marked ${hostname || 'this link'} as SAFE (${riskScore}% risk score). Uses clean structure with no credential spoofing or redirect obfuscation signals.`
      : `URL analysis flagged ${hostname || 'this link'} as ${verdict} (${riskScore}% risk score · ${category}). Key indicators: ${detectedSignals.slice(0, 2).join('; ') || 'suspicious URL structure'}.`;

  return {
    id: `url-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: new Date().toISOString(),
    verdict,
    prediction,
    category,
    categoryDescription,
    riskScore,
    confidence,
    thresholdApplied: threshold,
    explanation,
    detectedSignals,
    components,
    riskFactors: {
      domainSpoofingRisk: {
        name: 'Domain & Spoofing Risk',
        score: domainScore,
        description: 'Brand lookalikes, IP hosts, Punycode, @ tricks, and high-abuse TLDs.',
        detectedItems: domainItems,
      },
      obfuscationRedirectRisk: {
        name: 'Obfuscation & Redirects',
        score: obfuscationScore,
        description: 'URL shorteners, open-redirect params, percent-encoding, and excessive length.',
        detectedItems: obfuscationItems,
      },
      phishingCueRisk: {
        name: 'Phishing & Lure Keywords',
        score: cueScore,
        description: 'Credential verification terms, prize lures, or direct executable downloads.',
        detectedItems: cueItems,
      },
      protocolStructureRisk: {
        name: 'Protocol & Structure',
        score: structureScore,
        description: 'Unencrypted HTTP, non-standard ports, and deep subdomain/path nesting.',
        detectedItems: structureItems,
      },
    },
  };
}

export type QrPayloadType = 'URL' | 'WIFI' | 'EMAIL' | 'PHONE_SMS' | 'VCARD' | 'TEXT';

export interface ParsedQrResult {
  rawContent: string;
  payloadType: QrPayloadType;
  extractedUrl: string | null;
  urlAnalysis: UrlAnalysisResult | null;
  emailAnalysis: PredictionResult | null;
  metadata: Array<{ label: string; value: string }>;
  warningNote: string | null;
}

export function extractFirstUrlFromText(text: string): string | null {
  const urlMatch = text.match(/https?:\/\/[^\s"'<>]+/i);
  if (urlMatch) return urlMatch[0];
  const domainMatch = text.match(/\b(?:www\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+\/[^\s"'<>]*/i);
  if (domainMatch) return `https://${domainMatch[0]}`;
  return null;
}

export function parseQrPayload(rawContent: string, threshold: number = 0.45): ParsedQrResult {
  const trimmed = rawContent.trim();
  const lower = trimmed.toLowerCase();

  // 1. Direct URL or dangerous URI
  if (
    lower.startsWith('http://') ||
    lower.startsWith('https://') ||
    lower.startsWith('javascript:') ||
    lower.startsWith('data:') ||
    /^www\.[a-z0-9.-]+\.[a-z]{2,}/i.test(trimmed) ||
    /^[a-z0-9-]+\.(com|org|net|xyz|top|io|co|app|dev|click|info|biz)(\/|$|\?)/i.test(trimmed)
  ) {
    const urlAnalysis = analyzeUrl(trimmed, threshold);
    return {
      rawContent: trimmed,
      payloadType: 'URL',
      extractedUrl: urlAnalysis.components.normalizedUrl,
      urlAnalysis,
      emailAnalysis: null,
      metadata: [
        { label: 'Destination Host', value: urlAnalysis.components.hostname },
        { label: 'Protocol', value: urlAnalysis.components.protocol.replace(':', '').toUpperCase() },
        { label: 'Path', value: urlAnalysis.components.pathname },
      ],
      warningNote:
        urlAnalysis.verdict !== 'SAFE'
          ? 'This QR code points to a potentially risky URL. Review the threat breakdown before opening.'
          : null,
    };
  }

  // 2. Wi-Fi configuration QR
  if (lower.startsWith('wifi:')) {
    const ssidMatch = trimmed.match(/S:([^;]*)/i);
    const typeMatch = trimmed.match(/T:([^;]*)/i);
    const passMatch = trimmed.match(/P:([^;]*)/i);
    const hiddenMatch = trimmed.match(/H:([^;]*)/i);
    const enc = (typeMatch?.[1] || 'nopass').toUpperCase();
    const isOpen = enc === 'NOPASS' || !passMatch?.[1];
    return {
      rawContent: trimmed,
      payloadType: 'WIFI',
      extractedUrl: null,
      urlAnalysis: null,
      emailAnalysis: null,
      metadata: [
        { label: 'Network (SSID)', value: ssidMatch?.[1] || '(Unnamed)' },
        { label: 'Security', value: isOpen ? 'Open (Unencrypted)' : enc },
        { label: 'Hidden SSID', value: hiddenMatch?.[1]?.toLowerCase() === 'true' ? 'Yes' : 'No' },
      ],
      warningNote: isOpen
        ? 'This QR code connects to an unencrypted open Wi-Fi network. Avoid transmitting sensitive credentials.'
        : null,
    };
  }

  // 3. Email QR (mailto: or MATMSG:)
  if (lower.startsWith('mailto:') || lower.startsWith('matmsg:')) {
    let recipient = '';
    let subject = '';
    let body = '';

    if (lower.startsWith('mailto:')) {
      const [addrPart, queryPart] = trimmed.slice(7).split('?');
      recipient = decodeURIComponent(addrPart || '');
      if (queryPart) {
        const params = new URLSearchParams(queryPart);
        subject = params.get('subject') || '';
        body = params.get('body') || '';
      }
    } else {
      recipient = trimmed.match(/TO:([^;]*)/i)?.[1] || '';
      subject = trimmed.match(/SUB:([^;]*)/i)?.[1] || '';
      body = trimmed.match(/BODY:([^;]*)/i)?.[1] || '';
    }

    const emailText = body || subject || recipient;
    const extractedUrl = extractFirstUrlFromText(emailText);
    const urlAnalysis = extractedUrl ? analyzeUrl(extractedUrl, threshold) : null;
    const emailAnalysis = runSpamAnalysis({ sender: recipient, subject, body: emailText }, threshold);

    return {
      rawContent: trimmed,
      payloadType: 'EMAIL',
      extractedUrl,
      urlAnalysis,
      emailAnalysis,
      metadata: [
        { label: 'Recipient', value: recipient || '(None)' },
        { label: 'Subject', value: subject || '(No Subject)' },
      ],
      warningNote:
        emailAnalysis.prediction === 'SPAM'
          ? 'The pre-filled email content in this QR code triggered spam/phishing indicators.'
          : null,
    };
  }

  // 4. Phone / SMS QR
  if (lower.startsWith('tel:') || lower.startsWith('smsto:') || lower.startsWith('sms:')) {
    const cleaned = trimmed.replace(/^(tel:|smsto:|sms:)/i, '');
    const [phone, smsBody] = cleaned.split(':');
    const extractedUrl = smsBody ? extractFirstUrlFromText(smsBody) : null;
    const urlAnalysis = extractedUrl ? analyzeUrl(extractedUrl, threshold) : null;
    const emailAnalysis = smsBody
      ? runSpamAnalysis({ sender: phone, subject: 'QR SMS Payload', body: smsBody }, threshold)
      : null;

    return {
      rawContent: trimmed,
      payloadType: 'PHONE_SMS',
      extractedUrl,
      urlAnalysis,
      emailAnalysis,
      metadata: [
        { label: 'Phone Number', value: phone || '(Unknown)' },
        ...(smsBody ? [{ label: 'Pre-filled Message', value: smsBody }] : []),
      ],
      warningNote:
        urlAnalysis && urlAnalysis.verdict !== 'SAFE'
          ? 'Embedded link inside SMS QR code appears suspicious.'
          : emailAnalysis?.prediction === 'SPAM'
          ? 'Pre-filled SMS message contains spam or scam language.'
          : null,
    };
  }

  // 5. vCard Contact
  if (trimmed.toUpperCase().startsWith('BEGIN:VCARD')) {
    const fn = trimmed.match(/FN:([^\r\n]+)/i)?.[1] || '';
    const org = trimmed.match(/ORG:([^\r\n]+)/i)?.[1] || '';
    const email = trimmed.match(/EMAIL[^:]*:([^\r\n]+)/i)?.[1] || '';
    const url = extractFirstUrlFromText(trimmed);
    const urlAnalysis = url ? analyzeUrl(url, threshold) : null;

    return {
      rawContent: trimmed,
      payloadType: 'VCARD',
      extractedUrl: url,
      urlAnalysis,
      emailAnalysis: null,
      metadata: [
        { label: 'Contact Name', value: fn || '(Unspecified)' },
        ...(org ? [{ label: 'Organization', value: org }] : []),
        ...(email ? [{ label: 'Email', value: email }] : []),
      ],
      warningNote:
        urlAnalysis && urlAnalysis.verdict !== 'SAFE'
          ? 'Website URL embedded in contact vCard triggered threat indicators.'
          : null,
    };
  }

  // 6. Plain Text (inspect for embedded URLs or spam text)
  const extractedUrl = extractFirstUrlFromText(trimmed);
  const urlAnalysis = extractedUrl ? analyzeUrl(extractedUrl, threshold) : null;
  const emailAnalysis = runSpamAnalysis(
    { sender: 'QR Code Text', subject: 'Decoded QR Payload', body: trimmed },
    threshold
  );

  return {
    rawContent: trimmed,
    payloadType: 'TEXT',
    extractedUrl,
    urlAnalysis,
    emailAnalysis,
    metadata: [{ label: 'Character Length', value: `${trimmed.length} chars` }],
    warningNote:
      urlAnalysis && urlAnalysis.verdict !== 'SAFE'
        ? 'An embedded URL inside this QR text payload was flagged as risky.'
        : emailAnalysis.prediction === 'SPAM'
        ? 'Decoded QR text contains spam or phishing indicators.'
        : null,
  };
}

export function urlAnalysisToPredictionResult(result: UrlAnalysisResult): PredictionResult {
  const bodyText = result.components.normalizedUrl;
  return {
    id: result.id,
    timestamp: result.timestamp,
    prediction: result.prediction,
    category: result.category,
    categoryDescription: result.categoryDescription,
    spamScore: result.riskScore,
    confidence: result.confidence,
    thresholdApplied: result.thresholdApplied,
    isManualOverride: false,
    originalPrediction: result.prediction,
    flaggedAt: '',
    explanation: result.explanation,
    detectedPatterns: result.detectedSignals.slice(0, 30),
    riskFactors: {
      urgencyRisk: result.riskFactors.phishingCueRisk,
      financialRisk: result.riskFactors.obfuscationRedirectRisk,
      phishingRisk: result.riskFactors.domainSpoofingRisk,
      structuralRisk: result.riskFactors.protocolStructureRisk,
    },
    metrics: {
      charCount: bodyText.length,
      wordCount: result.components.queryParams.length + 1,
      sentenceCount: 1,
      capsRatioPercent: Math.min(
        100,
        Math.round(
          ((bodyText.match(/[A-Z]/g) || []).length / Math.max(1, bodyText.length)) * 100
        )
      ),
      exclamationCount: (bodyText.match(/!/g) || []).length,
      dollarSignCount: (bodyText.match(/\$/g) || []).length,
      linkCount: 1,
    },
    inputSnapshot: {
      subject: `URL Scan: ${result.components.hostname}`,
      sender: result.components.hostname || 'URL Scanner',
      body: bodyText,
      snippet: bodyText.slice(0, 140) + (bodyText.length > 140 ? '...' : ''),
    },
  };
}

export function qrAnalysisToPredictionResult(parsed: ParsedQrResult): PredictionResult {
  if (parsed.urlAnalysis) {
    const base = urlAnalysisToPredictionResult(parsed.urlAnalysis);
    return {
      ...base,
      id: `qr-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      inputSnapshot: {
        ...base.inputSnapshot,
        subject: `QR Scan (${parsed.payloadType}): ${parsed.urlAnalysis.components.hostname}`,
        body: parsed.rawContent,
        snippet: parsed.rawContent.slice(0, 140) + (parsed.rawContent.length > 140 ? '...' : ''),
      },
    };
  }

  if (parsed.emailAnalysis) {
    return {
      ...parsed.emailAnalysis,
      id: `qr-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      inputSnapshot: {
        ...parsed.emailAnalysis.inputSnapshot,
        subject: `QR Scan (${parsed.payloadType})`,
        body: parsed.rawContent,
        snippet: parsed.rawContent.slice(0, 140) + (parsed.rawContent.length > 140 ? '...' : ''),
      },
    };
  }

  const isWarning = Boolean(parsed.warningNote);
  return {
    id: `qr-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: new Date().toISOString(),
    prediction: isWarning ? 'SPAM' : 'NOT_SPAM',
    category: isWarning ? 'Suspicious QR' : `QR (${parsed.payloadType})`,
    categoryDescription:
      parsed.warningNote || 'QR payload decoded with no embedded phishing URLs or threat triggers.',
    spamScore: isWarning ? 55 : 5,
    confidence: 82,
    thresholdApplied: 0.45,
    isManualOverride: false,
    originalPrediction: isWarning ? 'SPAM' : 'NOT_SPAM',
    flaggedAt: '',
    explanation:
      parsed.warningNote ||
      `QR code (${parsed.payloadType}) inspected with no malicious URLs or spam content detected.`,
    detectedPatterns: parsed.warningNote ? [parsed.warningNote] : [],
    riskFactors: {
      urgencyRisk: { name: 'Urgency & Pressure', score: 0, description: 'No urgency signals.', detectedItems: [] },
      financialRisk: { name: 'Financial & Reward Bait', score: 0, description: 'No financial lures.', detectedItems: [] },
      phishingRisk: { name: 'Credential & Identity Harvesting', score: isWarning ? 45 : 0, description: 'Evaluated QR payload.', detectedItems: [] },
      structuralRisk: { name: 'Stylistic & Structural Anomalies', score: isWarning ? 35 : 0, description: 'Evaluated QR format.', detectedItems: [] },
    },
    metrics: {
      charCount: parsed.rawContent.length,
      wordCount: parsed.rawContent.split(/\s+/).filter(Boolean).length,
      sentenceCount: 1,
      capsRatioPercent: 0,
      exclamationCount: 0,
      dollarSignCount: 0,
      linkCount: 0,
    },
    inputSnapshot: {
      subject: `QR Scan (${parsed.payloadType})`,
      sender: 'QR Scanner',
      body: parsed.rawContent,
      snippet: parsed.rawContent.slice(0, 140) + (parsed.rawContent.length > 140 ? '...' : ''),
    },
  };
}
