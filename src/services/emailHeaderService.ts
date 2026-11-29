import {
  EmailHeaderAnalysisResult,
  HeaderAnomaly,
  HeaderAuthStatus,
} from '../types';

const FREE_WEBMAIL_DOMAINS = new Set([
  'gmail.com',
  'googlemail.com',
  'yahoo.com',
  'ymail.com',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'aol.com',
  'protonmail.com',
  'proton.me',
  'icloud.com',
  'mail.com',
  'gmx.com',
  'yandex.com',
]);

const RISKY_TLDS = [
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
  '.loan',
  '.vip',
  '.cfd',
  '.sbs',
  '.support-verify',
];

const SPOOFED_BRAND_KEYWORDS = [
  'paypal',
  'chase',
  'bank of america',
  'wells fargo',
  'citibank',
  'citi bank',
  'hsbc',
  'barclays',
  'capital one',
  'american express',
  'amex',
  'zelle',
  'venmo',
  'cash app',
  'stripe',
  'apple',
  'microsoft',
  'amazon',
  'google',
  'netflix',
  'irs',
  'fedex',
  'dhl',
  'usps',
  'hr department',
  'talent acquisition',
  'payroll',
  'security team',
  'lottery',
];

const OFFICIAL_BRAND_DOMAINS: Record<string, string[]> = {
  paypal: ['paypal.com'],
  chase: ['chase.com', 'jpmorganchase.com', 'jpmorgan.com'],
  'bank of america': ['bankofamerica.com', 'bofa.com'],
  'wells fargo': ['wellsfargo.com'],
  citibank: ['citi.com', 'citibank.com'],
  'citi bank': ['citi.com', 'citibank.com'],
  hsbc: ['hsbc.com', 'hsbc.co.uk'],
  barclays: ['barclays.com', 'barclays.co.uk'],
  'capital one': ['capitalone.com'],
  'american express': ['americanexpress.com', 'aexp.com'],
  amex: ['americanexpress.com', 'aexp.com'],
  zelle: ['zellepay.com'],
  venmo: ['venmo.com'],
  'cash app': ['cash.app', 'squareup.com', 'square.com'],
  stripe: ['stripe.com'],
  apple: ['apple.com', 'icloud.com'],
  microsoft: ['microsoft.com', 'live.com', 'office.com'],
  amazon: ['amazon.com', 'amazon.co.uk', 'amazon.in'],
  google: ['google.com', 'youtube.com'],
  netflix: ['netflix.com'],
  fedex: ['fedex.com'],
  dhl: ['dhl.com'],
  usps: ['usps.com'],
};

const LOOKALIKE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Typosquatted brand characters', regex: /(paypa1|arnazon|micros0ft|g00gle|app1e|chas3|netf1ix|bank0famerica)/i },
  { label: 'Compound security/verify domain', regex: /(verify-auth|security-resolve|account-verify|chase-verify|paypal-secure|bank-alert|support-verify|login-resolve|update-billing)/i },
];

function extractEmailAddress(value: string): string {
  if (!value) return '';
  const angleMatch = value.match(/<([^<>@\s]+@[^<>@\s]+\.[^<>@\s]+)>/);
  if (angleMatch) return angleMatch[1].trim().toLowerCase();
  const plainMatch = value.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  return plainMatch ? plainMatch[1].trim().toLowerCase() : '';
}

function extractDisplayName(value: string): string {
  if (!value) return '';
  const angleIdx = value.indexOf('<');
  if (angleIdx > 0) {
    return value.slice(0, angleIdx).replace(/^["'\s]+|["'\s]+$/g, '').trim();
  }
  return '';
}

export function extractDomainFromValue(value: string): string {
  const email = extractEmailAddress(value);
  if (email && email.includes('@')) {
    return email.split('@')[1].toLowerCase();
  }
  const domainOnly = value.match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  return domainOnly ? domainOnly[1].toLowerCase() : '';
}

function getRegistrableBaseDomain(domain: string): string {
  if (!domain) return '';
  const parts = domain.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const secondLast = parts[parts.length - 2];
  if (['co', 'com', 'org', 'net', 'gov', 'ac'].includes(secondLast) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

function domainsAlign(domainA: string, domainB: string): boolean {
  if (!domainA || !domainB) return true;
  const baseA = getRegistrableBaseDomain(domainA);
  const baseB = getRegistrableBaseDomain(domainB);
  return (
    domainA === domainB ||
    baseA === baseB ||
    domainA.endsWith(`.${baseB}`) ||
    domainB.endsWith(`.${baseA}`)
  );
}

function isPrivateOrLoopbackIp(ip: string): boolean {
  if (ip.startsWith('10.') || ip.startsWith('127.') || ip.startsWith('192.168.')) return true;
  if (ip.startsWith('172.')) {
    const second = Number(ip.split('.')[1]);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
}

/**
 * Unfolds RFC-5322 multi-line headers and parses them into a case-insensitive multi-map.
 */
function parseRawHeaderLines(headerBlock: string): Record<string, string[]> {
  const map: Record<string, string[]> = {};
  if (!headerBlock.trim()) return map;

  const lines = headerBlock.replace(/\r\n/g, '\n').split('\n');
  const unfolded: string[] = [];

  for (const line of lines) {
    if (!line.trim()) {
      // Blank line ends RFC header section
      if (unfolded.length > 0) break;
      continue;
    }
    if (/^[ \t]+/.test(line) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] = `${unfolded[unfolded.length - 1]} ${line.trim()}`;
    } else if (/^[a-zA-Z0-9-]+:\s*/.test(line)) {
      unfolded.push(line.trim());
    }
  }

  for (const entry of unfolded) {
    const colonIdx = entry.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = entry.slice(0, colonIdx).trim().toLowerCase();
    const val = entry.slice(colonIdx + 1).trim();
    if (!map[key]) map[key] = [];
    map[key].push(val);
  }

  return map;
}

/**
 * Attempts to extract leading RFC-5322 header lines from the email body
 * when the user pastes an entire raw `.eml` message into the body box.
 */
function extractInlineHeadersFromBody(body: string): string {
  if (!body) return '';
  const lines = body.replace(/\r\n/g, '\n').split('\n').slice(0, 40);
  const headerStartRegex =
    /^(from|reply-to|return-path|received|received-spf|authentication-results|dkim-signature|message-id|x-originating-ip|x-mailer|subject|to|date):/i;

  let headerLikeCount = 0;
  const collected: string[] = [];
  for (const line of lines) {
    if (!line.trim()) break;
    if (headerStartRegex.test(line) || (/^[ \t]+/.test(line) && collected.length > 0)) {
      if (headerStartRegex.test(line)) headerLikeCount++;
      collected.push(line);
    } else {
      break;
    }
  }

  return headerLikeCount >= 2 ? collected.join('\n') : '';
}

function parseAuthResult(rawAuth: string, mechanism: 'spf' | 'dkim' | 'dmarc'): HeaderAuthStatus {
  if (!rawAuth) return 'missing';
  const match = rawAuth.match(new RegExp(`\\b${mechanism}=(pass|fail|softfail|neutral|none|temperror|permerror)\\b`, 'i'));
  if (!match) return 'missing';
  const status = match[1].toLowerCase();
  if (status === 'pass') return 'pass';
  if (status === 'fail' || status === 'permerror') return 'fail';
  if (status === 'softfail' || status === 'temperror') return 'softfail';
  if (status === 'neutral') return 'neutral';
  return 'none';
}

export function analyzeEmailHeaders(params: {
  sender?: string;
  subject?: string;
  body?: string;
  rawHeaders?: string;
}): EmailHeaderAnalysisResult {
  const inlineHeaders = extractInlineHeadersFromBody(params.body || '');
  const combinedRawHeaders = [params.rawHeaders?.trim() || '', inlineHeaders]
    .filter(Boolean)
    .join('\n');

  const parsedMap = parseRawHeaderLines(combinedRawHeaders);
  const hasRawHeaders = Object.keys(parsedMap).length > 0;

  const fromHeader = parsedMap['from']?.[0] || params.sender?.trim() || '';
  const fromDisplayName = extractDisplayName(fromHeader);
  const fromEmail = extractEmailAddress(fromHeader);
  const fromDomain = extractDomainFromValue(fromHeader);

  const replyTo = parsedMap['reply-to']?.[0] || '';
  const replyToDomain = extractDomainFromValue(replyTo);

  const returnPath = parsedMap['return-path']?.[0] || '';
  const returnPathDomain = extractDomainFromValue(returnPath);

  const authResultsJoined = (parsedMap['authentication-results'] || []).join(' ');
  const receivedSpfJoined = (parsedMap['received-spf'] || []).join(' ');

  let spf = parseAuthResult(authResultsJoined, 'spf');
  if (spf === 'missing' && receivedSpfJoined) {
    if (/\bpass\b/i.test(receivedSpfJoined)) spf = 'pass';
    else if (/\bfail\b/i.test(receivedSpfJoined)) spf = 'fail';
    else if (/\bsoftfail\b/i.test(receivedSpfJoined)) spf = 'softfail';
    else if (/\bneutral\b/i.test(receivedSpfJoined)) spf = 'neutral';
    else if (/\bnone\b/i.test(receivedSpfJoined)) spf = 'none';
  }

  let dkim = parseAuthResult(authResultsJoined, 'dkim');
  if (dkim === 'missing' && parsedMap['dkim-signature']?.length) {
    dkim = 'neutral';
  }
  const dmarc = parseAuthResult(authResultsJoined, 'dmarc');

  const receivedHeaders = parsedMap['received'] || [];
  const receivedCount = receivedHeaders.length;

  const ipCandidates = [
    ...receivedHeaders,
    ...(parsedMap['x-originating-ip'] || []),
    ...(parsedMap['x-sender-ip'] || []),
  ].join(' ');
  const ipMatches = ipCandidates.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
  const originatingIps = Array.from(
    new Set(
      ipMatches.filter((ip) => {
        const octets = ip.split('.').map(Number);
        return (
          octets.length === 4 &&
          octets.every((o) => o >= 0 && o <= 255) &&
          !isPrivateOrLoopbackIp(ip)
        );
      })
    )
  ).slice(0, 6);

  const messageId = parsedMap['message-id']?.[0] || '';
  const messageIdDomain = extractDomainFromValue(messageId);
  const xMailer = parsedMap['x-mailer']?.[0] || parsedMap['user-agent']?.[0] || '';

  const anomalies: HeaderAnomaly[] = [];
  let riskScore = 0;

  // 1. SPF / DKIM / DMARC authentication failures
  if (spf === 'fail' || spf === 'softfail') {
    riskScore += spf === 'fail' ? 28 : 16;
    anomalies.push({
      id: 'spf-fail',
      severity: spf === 'fail' ? 'critical' : 'high',
      title: spf === 'fail' ? 'SPF Verification Failed' : 'SPF Softfail Detected',
      detail: `Sending server IP is not authorized to send mail on behalf of ${fromDomain || 'claimed domain'}.`,
      field: 'Authentication-Results / SPF',
    });
  } else if (spf === 'none' && hasRawHeaders) {
    riskScore += 10;
    anomalies.push({
      id: 'spf-none',
      severity: 'warning',
      title: 'Missing SPF Policy',
      detail: `Domain ${fromDomain || 'sender'} publishes no SPF authorization record.`,
      field: 'Authentication-Results / SPF',
    });
  }

  if (dkim === 'fail') {
    riskScore += 28;
    anomalies.push({
      id: 'dkim-fail',
      severity: 'critical',
      title: 'DKIM Signature Failed',
      detail: 'Cryptographic message signature did not validate—content or headers may have been forged or altered.',
      field: 'Authentication-Results / DKIM',
    });
  } else if (dkim === 'none' && hasRawHeaders) {
    riskScore += 8;
    anomalies.push({
      id: 'dkim-none',
      severity: 'warning',
      title: 'Unsigned Message (No DKIM)',
      detail: 'No valid DKIM signature was verified for this message.',
      field: 'DKIM-Signature',
    });
  }

  if (dmarc === 'fail') {
    riskScore += 32;
    anomalies.push({
      id: 'dmarc-fail',
      severity: 'critical',
      title: 'DMARC Alignment Failed',
      detail: 'Message failed domain-level spoofing policy (DMARC alignment mismatch between From and envelope/DKIM).',
      field: 'Authentication-Results / DMARC',
    });
  }

  // 2. Reply-To domain mismatch
  if (fromDomain && replyToDomain && !domainsAlign(fromDomain, replyToDomain)) {
    riskScore += 24;
    anomalies.push({
      id: 'reply-to-mismatch',
      severity: 'high',
      title: 'Reply-To Domain Mismatch',
      detail: `Replies are redirected to "${replyToDomain}" instead of sender domain "${fromDomain}".`,
      field: 'Reply-To',
    });
  }

  // 3. Return-Path (envelope sender) mismatch
  if (fromDomain && returnPathDomain && !domainsAlign(fromDomain, returnPathDomain)) {
    riskScore += 18;
    anomalies.push({
      id: 'return-path-mismatch',
      severity: 'high',
      title: 'Return-Path Envelope Mismatch',
      detail: `Envelope bounce address (${returnPathDomain}) differs from displayed From domain (${fromDomain}).`,
      field: 'Return-Path',
    });
  }

  // 4. Display name brand spoofing vs. actual sender domain
  const displayLower = fromDisplayName.toLowerCase();
  const senderPrefixLower = fromHeader.toLowerCase();
  for (const brand of SPOOFED_BRAND_KEYWORDS) {
    const mentionsBrandInName = displayLower.includes(brand) || (fromEmail && fromEmail.split('@')[0].includes(brand.replace(/\s+/g, '')));
    if (!mentionsBrandInName) continue;

    const officialList = OFFICIAL_BRAND_DOMAINS[brand];
    const isFreeMail = FREE_WEBMAIL_DOMAINS.has(fromDomain);
    const mismatchesOfficial =
      officialList && fromDomain && !officialList.some((d) => domainsAlign(fromDomain, d));

    if (isFreeMail || mismatchesOfficial) {
      riskScore += 26;
      anomalies.push({
        id: `brand-spoof-${brand.replace(/\s+/g, '-')}`,
        severity: 'critical',
        title: 'Sender Display-Name Spoofing',
        detail: `Sender claims "${brand.toUpperCase()}" identity while originating from "${fromDomain || 'unverified domain'}".`,
        field: 'From',
      });
      break;
    }
  }

  // 5. Risky TLD / Lookalike domain in From, Reply-To, or Return-Path
  const inspectedDomains = [fromDomain, replyToDomain, returnPathDomain].filter(Boolean);
  for (const dom of inspectedDomains) {
    if (RISKY_TLDS.some((tld) => dom.endsWith(tld) || dom.includes(tld))) {
      riskScore += 22;
      anomalies.push({
        id: `risky-tld-${dom}`,
        severity: 'high',
        title: 'High-Risk Sender Domain TLD',
        detail: `Header references disposable or frequently abused domain "${dom}".`,
        field: 'From / Envelope',
      });
      break;
    }
  }

  for (const pat of LOOKALIKE_PATTERNS) {
    if (inspectedDomains.some((d) => pat.regex.test(d)) || pat.regex.test(senderPrefixLower)) {
      riskScore += 24;
      anomalies.push({
        id: 'lookalike-domain',
        severity: 'critical',
        title: pat.label,
        detail: `Domain "${fromDomain || fromHeader}" matches deceptive lookalike or impersonation naming.`,
        field: 'From',
      });
      break;
    }
  }

  // 6. Message-ID domain mismatch (common in forged/scripted bulk mail)
  if (hasRawHeaders && fromDomain && messageIdDomain && !domainsAlign(fromDomain, messageIdDomain)) {
    const isMajorEsp = /(amazonses\.com|sendgrid\.net|mailgun\.org|sparkpostmail\.com|rsgsv\.net|hubspotemail\.net|google\.com|github\.com|linkedin\.com)$/.test(
      messageIdDomain
    );
    if (!isMajorEsp) {
      riskScore += 10;
      anomalies.push({
        id: 'message-id-mismatch',
        severity: 'warning',
        title: 'Message-ID Host Mismatch',
        detail: `Message-ID domain (${messageIdDomain}) does not align with From domain (${fromDomain}).`,
        field: 'Message-ID',
      });
    }
  }

  // 7. Excessive relay hops
  if (receivedCount >= 7) {
    riskScore += 10;
    anomalies.push({
      id: 'excessive-hops',
      severity: 'warning',
      title: 'Unusually Long Relay Chain',
      detail: `Email traversed ${receivedCount} Received SMTP hops before delivery.`,
      field: 'Received',
    });
  }

  // 8. Suspicious bulk mailer signature
  if (xMailer && /(phpmailer|python|curl|mass|bulk|leaf|kingmailer|emkei)/i.test(xMailer)) {
    riskScore += 14;
    anomalies.push({
      id: 'suspicious-mailer',
      severity: 'warning',
      title: 'Scripted / Bulk Mailer Agent',
      detail: `Header identifies "${xMailer}" as the originating mail client.`,
      field: 'X-Mailer',
    });
  }

  const headerRiskScore = Math.min(100, Math.round(riskScore));

  let summary = 'Sender domain inspection clean; paste raw RFC-5322 headers for SPF, DKIM, and DMARC verification.';
  if (hasRawHeaders) {
    if (anomalies.length === 0 && spf === 'pass' && dkim === 'pass') {
      summary = `Header authentication passed (SPF ${spf.toUpperCase()}, DKIM ${dkim.toUpperCase()}, DMARC ${dmarc.toUpperCase()}) with aligned envelope domains.`;
    } else if (anomalies.length > 0) {
      summary = `Detected ${anomalies.length} header integrity ${anomalies.length === 1 ? 'anomaly' : 'anomalies'}: ${anomalies
        .slice(0, 2)
        .map((a) => a.title)
        .join(', ')}.`;
    } else {
      summary = `Parsed ${receivedCount || 1} header relay ${receivedCount === 1 ? 'hop' : 'hops'}; partial authentication metadata available.`;
    }
  } else if (anomalies.length > 0) {
    summary = `Sender address analysis flagged ${anomalies.map((a) => a.title).join(', ')}.`;
  }

  return {
    hasRawHeaders,
    from: fromHeader,
    fromDisplayName,
    fromEmail,
    fromDomain,
    replyTo,
    replyToDomain,
    returnPath,
    returnPathDomain,
    spf,
    dkim,
    dmarc,
    receivedCount,
    originatingIps,
    messageId,
    messageIdDomain,
    xMailer,
    anomalies,
    headerRiskScore,
    summary,
  };
}
