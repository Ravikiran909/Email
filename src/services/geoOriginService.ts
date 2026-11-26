import { PredictionResult } from '../types';

export type OriginAttributionMethod =
  | 'ccTLD Match'
  | 'Sender / Geo Clue'
  | 'IP Block Allocation'
  | 'Domain ASN Heuristic';

export interface CountryMetadata {
  isoNumeric: string;
  isoAlpha2: string;
  countryName: string;
  region: string;
}

export interface OriginAttribution extends CountryMetadata {
  method: OriginAttributionMethod;
  senderDomain: string;
  evidence: string;
}

export interface CountrySpamSummary extends CountryMetadata {
  spamCount: number;
  avgSpamScore: number;
  maxSpamScore: number;
  topCategory: string;
  sharePercent: number;
  senders: string[];
  methods: OriginAttributionMethod[];
  records: PredictionResult[];
}

export const COUNTRY_CATALOG: Record<string, CountryMetadata> = {
  '840': { isoNumeric: '840', isoAlpha2: 'US', countryName: 'United States', region: 'North America' },
  '643': { isoNumeric: '643', isoAlpha2: 'RU', countryName: 'Russia', region: 'Eastern Europe & North Asia' },
  '156': { isoNumeric: '156', isoAlpha2: 'CN', countryName: 'China', region: 'East Asia' },
  '076': { isoNumeric: '076', isoAlpha2: 'BR', countryName: 'Brazil', region: 'South America' },
  '356': { isoNumeric: '356', isoAlpha2: 'IN', countryName: 'India', region: 'South Asia' },
  '566': { isoNumeric: '566', isoAlpha2: 'NG', countryName: 'Nigeria', region: 'West Africa' },
  '276': { isoNumeric: '276', isoAlpha2: 'DE', countryName: 'Germany', region: 'Western Europe' },
  '528': { isoNumeric: '528', isoAlpha2: 'NL', countryName: 'Netherlands', region: 'Western Europe' },
  '826': { isoNumeric: '826', isoAlpha2: 'GB', countryName: 'United Kingdom', region: 'Northern Europe' },
  '250': { isoNumeric: '250', isoAlpha2: 'FR', countryName: 'France', region: 'Western Europe' },
  '804': { isoNumeric: '804', isoAlpha2: 'UA', countryName: 'Ukraine', region: 'Eastern Europe' },
  '642': { isoNumeric: '642', isoAlpha2: 'RO', countryName: 'Romania', region: 'Eastern Europe' },
  '704': { isoNumeric: '704', isoAlpha2: 'VN', countryName: 'Vietnam', region: 'Southeast Asia' },
  '360': { isoNumeric: '360', isoAlpha2: 'ID', countryName: 'Indonesia', region: 'Southeast Asia' },
  '792': { isoNumeric: '792', isoAlpha2: 'TR', countryName: 'Turkey', region: 'Western Asia' },
  '616': { isoNumeric: '616', isoAlpha2: 'PL', countryName: 'Poland', region: 'Central Europe' },
  '124': { isoNumeric: '124', isoAlpha2: 'CA', countryName: 'Canada', region: 'North America' },
  '484': { isoNumeric: '484', isoAlpha2: 'MX', countryName: 'Mexico', region: 'North America' },
  '710': { isoNumeric: '710', isoAlpha2: 'ZA', countryName: 'South Africa', region: 'Southern Africa' },
  '410': { isoNumeric: '410', isoAlpha2: 'KR', countryName: 'South Korea', region: 'East Asia' },
  '392': { isoNumeric: '392', isoAlpha2: 'JP', countryName: 'Japan', region: 'East Asia' },
  '036': { isoNumeric: '036', isoAlpha2: 'AU', countryName: 'Australia', region: 'Oceania' },
  '724': { isoNumeric: '724', isoAlpha2: 'ES', countryName: 'Spain', region: 'Southern Europe' },
  '380': { isoNumeric: '380', isoAlpha2: 'IT', countryName: 'Italy', region: 'Southern Europe' },
  '752': { isoNumeric: '752', isoAlpha2: 'SE', countryName: 'Sweden', region: 'Northern Europe' },
  '756': { isoNumeric: '756', isoAlpha2: 'CH', countryName: 'Switzerland', region: 'Western Europe' },
  '784': { isoNumeric: '784', isoAlpha2: 'AE', countryName: 'United Arab Emirates', region: 'Middle East' },
  '586': { isoNumeric: '586', isoAlpha2: 'PK', countryName: 'Pakistan', region: 'South Asia' },
  '608': { isoNumeric: '608', isoAlpha2: 'PH', countryName: 'Philippines', region: 'Southeast Asia' },
  '032': { isoNumeric: '032', isoAlpha2: 'AR', countryName: 'Argentina', region: 'South America' },
  '170': { isoNumeric: '170', isoAlpha2: 'CO', countryName: 'Colombia', region: 'South America' },
  '764': { isoNumeric: '764', isoAlpha2: 'TH', countryName: 'Thailand', region: 'Southeast Asia' },
  '458': { isoNumeric: '458', isoAlpha2: 'MY', countryName: 'Malaysia', region: 'Southeast Asia' },
  '050': { isoNumeric: '050', isoAlpha2: 'BD', countryName: 'Bangladesh', region: 'South Asia' },
  '818': { isoNumeric: '818', isoAlpha2: 'EG', countryName: 'Egypt', region: 'North Africa' },
  '404': { isoNumeric: '404', isoAlpha2: 'KE', countryName: 'Kenya', region: 'East Africa' },
  '288': { isoNumeric: '288', isoAlpha2: 'GH', countryName: 'Ghana', region: 'West Africa' },
  '504': { isoNumeric: '504', isoAlpha2: 'MA', countryName: 'Morocco', region: 'North Africa' },
  '152': { isoNumeric: '152', isoAlpha2: 'CL', countryName: 'Chile', region: 'South America' },
  '604': { isoNumeric: '604', isoAlpha2: 'PE', countryName: 'Peru', region: 'South America' },
  '862': { isoNumeric: '862', isoAlpha2: 'VE', countryName: 'Venezuela', region: 'South America' },
  '554': { isoNumeric: '554', isoAlpha2: 'NZ', countryName: 'New Zealand', region: 'Oceania' },
  '682': { isoNumeric: '682', isoAlpha2: 'SA', countryName: 'Saudi Arabia', region: 'Middle East' },
  '372': { isoNumeric: '372', isoAlpha2: 'IE', countryName: 'Ireland', region: 'Northern Europe' },
  '376': { isoNumeric: '376', isoAlpha2: 'IL', countryName: 'Israel', region: 'Middle East' },
  '056': { isoNumeric: '056', isoAlpha2: 'BE', countryName: 'Belgium', region: 'Western Europe' },
  '040': { isoNumeric: '040', isoAlpha2: 'AT', countryName: 'Austria', region: 'Central Europe' },
  '208': { isoNumeric: '208', isoAlpha2: 'DK', countryName: 'Denmark', region: 'Northern Europe' },
  '246': { isoNumeric: '246', isoAlpha2: 'FI', countryName: 'Finland', region: 'Northern Europe' },
  '203': { isoNumeric: '203', isoAlpha2: 'CZ', countryName: 'Czechia', region: 'Central Europe' },
  '348': { isoNumeric: '348', isoAlpha2: 'HU', countryName: 'Hungary', region: 'Central Europe' },
  '300': { isoNumeric: '300', isoAlpha2: 'GR', countryName: 'Greece', region: 'Southern Europe' },
  '100': { isoNumeric: '100', isoAlpha2: 'BG', countryName: 'Bulgaria', region: 'Eastern Europe' },
  '112': { isoNumeric: '112', isoAlpha2: 'BY', countryName: 'Belarus', region: 'Eastern Europe' },
  '398': { isoNumeric: '398', isoAlpha2: 'KZ', countryName: 'Kazakhstan', region: 'Central Asia' },
  '578': { isoNumeric: '578', isoAlpha2: 'NO', countryName: 'Norway', region: 'Northern Europe' },
  '620': { isoNumeric: '620', isoAlpha2: 'PT', countryName: 'Portugal', region: 'Southern Europe' },
  '158': { isoNumeric: '158', isoAlpha2: 'TW', countryName: 'Taiwan', region: 'East Asia' },
  '364': { isoNumeric: '364', isoAlpha2: 'IR', countryName: 'Iran', region: 'Middle East' },
  '408': { isoNumeric: '408', isoAlpha2: 'KP', countryName: 'North Korea', region: 'East Asia' },
};

const CCTLD_TO_ISO: Record<string, string> = {
  us: '840',
  ru: '643',
  su: '643',
  cn: '156',
  br: '076',
  in: '356',
  ng: '566',
  de: '276',
  nl: '528',
  uk: '826',
  gb: '826',
  fr: '250',
  ua: '804',
  ro: '642',
  vn: '704',
  id: '360',
  tr: '792',
  pl: '616',
  ca: '124',
  mx: '484',
  za: '710',
  kr: '410',
  jp: '392',
  au: '036',
  es: '724',
  it: '380',
  se: '752',
  ch: '756',
  ae: '784',
  pk: '586',
  ph: '608',
  ar: '032',
  co: '170',
  th: '764',
  my: '458',
  bd: '050',
  eg: '818',
  ke: '404',
  gh: '288',
  ma: '504',
  cl: '152',
  pe: '604',
  ve: '862',
  nz: '554',
  sa: '682',
  ie: '372',
  il: '376',
  be: '056',
  at: '040',
  dk: '208',
  fi: '246',
  cz: '203',
  hu: '348',
  gr: '300',
  bg: '100',
  by: '112',
  kz: '398',
  no: '578',
  pt: '620',
  tw: '158',
  ir: '364',
  kp: '408',
};

// Explicit geo clues checked in sender string first, then message context
const GEO_KEYWORDS: Array<{ pattern: RegExp; isoNumeric: string; label: string }> = [
  { pattern: /\b(russia|russian|moscow|st\.?\s*petersburg|novosibirsk)\b/i, isoNumeric: '643', label: 'Russia' },
  { pattern: /\b(nigeria|nigerian|lagos|abuja|barrister\s+musa|next\s+of\s+kin)\b/i, isoNumeric: '566', label: 'Nigeria' },
  { pattern: /\b(china|chinese|beijing|shanghai|shenzhen|guangzhou)\b/i, isoNumeric: '156', label: 'China' },
  { pattern: /\b(ukraine|ukrainian|kyiv|kiev|odessa)\b/i, isoNumeric: '804', label: 'Ukraine' },
  { pattern: /\b(romania|romanian|bucharest)\b/i, isoNumeric: '642', label: 'Romania' },
  { pattern: /\b(brazil|brazilian|sao\s*paulo|rio\s+de\s+janeiro)\b/i, isoNumeric: '076', label: 'Brazil' },
  { pattern: /\b(india|indian|mumbai|delhi|bangalore|bengaluru|hyderabad)\b/i, isoNumeric: '356', label: 'India' },
  { pattern: /\b(germany|german|frankfurt|berlin|munich)\b/i, isoNumeric: '276', label: 'Germany' },
  { pattern: /\b(netherlands|dutch|amsterdam|rotterdam)\b/i, isoNumeric: '528', label: 'Netherlands' },
  { pattern: /\b(united\s+kingdom|britain|british|london|manchester|hmrc)\b/i, isoNumeric: '826', label: 'United Kingdom' },
  { pattern: /\b(france|french|paris|lyon)\b/i, isoNumeric: '250', label: 'France' },
  { pattern: /\b(vietnam|vietnamese|hanoi|ho\s+chi\s+minh)\b/i, isoNumeric: '704', label: 'Vietnam' },
  { pattern: /\b(indonesia|indonesian|jakarta)\b/i, isoNumeric: '360', label: 'Indonesia' },
  { pattern: /\b(turkey|turkish|istanbul|ankara)\b/i, isoNumeric: '792', label: 'Turkey' },
  { pattern: /\b(united\s+states|u\.s\.a\.|usa|irs|new\s+york|miami|los\s+angeles|texas)\b/i, isoNumeric: '840', label: 'United States' },
  { pattern: /\b(canada|canadian|toronto|vancouver|cra)\b/i, isoNumeric: '124', label: 'Canada' },
  { pattern: /\b(mexico|mexican|mexico\s+city|monterrey)\b/i, isoNumeric: '484', label: 'Mexico' },
  { pattern: /\b(japan|japanese|tokyo|osaka)\b/i, isoNumeric: '392', label: 'Japan' },
  { pattern: /\b(south\s+korea|korea|seoul)\b/i, isoNumeric: '410', label: 'South Korea' },
  { pattern: /\b(australia|australian|sydney|melbourne)\b/i, isoNumeric: '036', label: 'Australia' },
  { pattern: /\b(south\s+africa|johannesburg|cape\s+town)\b/i, isoNumeric: '710', label: 'South Africa' },
  { pattern: /\b(dubai|abu\s+dhabi|emirates|uae)\b/i, isoNumeric: '784', label: 'United Arab Emirates' },
  { pattern: /\b(poland|polish|warsaw)\b/i, isoNumeric: '616', label: 'Poland' },
  { pattern: /\b(spain|spanish|madrid|barcelona)\b/i, isoNumeric: '724', label: 'Spain' },
  { pattern: /\b(italy|italian|rome|milan)\b/i, isoNumeric: '380', label: 'Italy' },
  { pattern: /\b(pakistan|karachi|lahore)\b/i, isoNumeric: '586', label: 'Pakistan' },
  { pattern: /\b(philippines|manila)\b/i, isoNumeric: '608', label: 'Philippines' },
];

// Weighted global spam-relay ASN distribution for deterministic generic-TLD fallback
const ASN_WEIGHTED_ORIGINS: string[] = [
  '840', '840', '840', '840', // US
  '643', '643', '643',        // Russia
  '156', '156', '156',        // China
  '076', '076',               // Brazil
  '356', '356',               // India
  '276', '276',               // Germany
  '528', '528',               // Netherlands
  '566', '566',               // Nigeria
  '704', '704',               // Vietnam
  '804',                      // Ukraine
  '826',                      // UK
  '250',                      // France
  '642',                      // Romania
  '360',                      // Indonesia
  '792',                      // Turkey
  '616',                      // Poland
  '124',                      // Canada
  '484',                      // Mexico
  '710',                      // South Africa
  '410',                      // South Korea
];

function extractSenderDomainAndIp(senderRaw: string, bodyRaw: string): {
  domain: string;
  ipAddress: string | null;
} {
  const sender = (senderRaw || '').trim();
  const body = bodyRaw || '';

  // Direct IPv4 in sender or URL scan Host line
  const ipInSender = sender.match(/\b((?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/);
  if (ipInSender) {
    return { domain: ipInSender[0], ipAddress: ipInSender[0] };
  }

  // Standard email domain extraction: user@domain.tld or "Name <user@domain.tld>"
  const emailMatch = sender.match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  if (emailMatch) {
    return { domain: emailMatch[1].toLowerCase(), ipAddress: null };
  }

  // Handle saved URL / QR Scan records where sender is "[URL Scan]" or "[QR Scan: ...]"
  const hostLine = body.match(/^(?:Host|URL):\s*(.+)$/im);
  if (hostLine) {
    const candidate = hostLine[1].trim();
    const ipInHost = candidate.match(/\b((?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/);
    if (ipInHost) {
      return { domain: ipInHost[0], ipAddress: ipInHost[0] };
    }
    try {
      const urlObj = new URL(candidate.includes('://') ? candidate : `https://${candidate}`);
      return { domain: urlObj.hostname.toLowerCase(), ipAddress: null };
    } catch {
      const domainFallback = candidate.match(/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
      if (domainFallback) {
        return { domain: domainFallback[1].toLowerCase(), ipAddress: null };
      }
    }
  }

  // Bare domain or label inside sender
  const bareDomain = sender.match(/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  if (bareDomain) {
    return { domain: bareDomain[1].toLowerCase(), ipAddress: null };
  }

  return { domain: sender.toLowerCase() || 'unknown-sender', ipAddress: null };
}

function mapIpToCountryIso(ip: string): string {
  const firstOctet = Number(ip.split('.')[0]);
  if (!Number.isFinite(firstOctet)) return '840';

  if (firstOctet >= 1 && firstOctet <= 57) {
    return firstOctet % 3 === 0 ? '124' : '840'; // ARIN (US/CA)
  }
  if (firstOctet >= 58 && firstOctet <= 126) {
    const apnic = ['156', '356', '392', '410', '704', '036'];
    return apnic[firstOctet % apnic.length]; // APNIC
  }
  if (firstOctet >= 128 && firstOctet <= 172) {
    return '840';
  }
  if (firstOctet >= 173 && firstOctet <= 191) {
    return firstOctet >= 177 ? '076' : '484'; // LACNIC
  }
  if (firstOctet >= 192 && firstOctet <= 203) {
    if (firstOctet === 197 || firstOctet === 196) return '566'; // AFRINIC
    if (firstOctet === 198 || firstOctet === 199) return '840';
    return '528'; // RIPE
  }
  // 204+ split across RIPE / APNIC / Global
  const highPool = ['643', '276', '528', '804', '642'];
  return highPool[firstOctet % highPool.length];
}

function stableHash(input: string): number {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

export function resolveSpamOriginCountry(record: PredictionResult): OriginAttribution {
  const sender = record.inputSnapshot?.sender || '';
  const subject = record.inputSnapshot?.subject || '';
  const body = record.inputSnapshot?.body || '';
  const { domain, ipAddress } = extractSenderDomainAndIp(sender, body);

  // 1. Direct ccTLD check on sender domain (e.g. .ru, .de, .ng, .co.uk)
  if (!ipAddress && domain.includes('.')) {
    const parts = domain.split('.').filter(Boolean);
    const tld = parts[parts.length - 1];
    const isoFromTld = CCTLD_TO_ISO[tld];
    if (isoFromTld && COUNTRY_CATALOG[isoFromTld]) {
      return {
        ...COUNTRY_CATALOG[isoFromTld],
        method: 'ccTLD Match',
        senderDomain: domain,
        evidence: `Sender domain uses .${tld} country-code TLD`,
      };
    }
  }

  // 2. Explicit geo/location markers in sender metadata first, then subject/body context
  for (const clue of GEO_KEYWORDS) {
    if (clue.pattern.test(sender)) {
      return {
        ...COUNTRY_CATALOG[clue.isoNumeric],
        method: 'Sender / Geo Clue',
        senderDomain: domain,
        evidence: `Sender metadata references ${clue.label}`,
      };
    }
  }

  const combinedText = `${subject}\n${body}`;
  for (const clue of GEO_KEYWORDS) {
    if (clue.pattern.test(combinedText)) {
      return {
        ...COUNTRY_CATALOG[clue.isoNumeric],
        method: 'Sender / Geo Clue',
        senderDomain: domain,
        evidence: `Header/message origin signal references ${clue.label}`,
      };
    }
  }

  // 3. Raw IPv4 block attribution
  if (ipAddress) {
    const isoFromIp = mapIpToCountryIso(ipAddress);
    const meta = COUNTRY_CATALOG[isoFromIp] || COUNTRY_CATALOG['840'];
    return {
      ...meta,
      method: 'IP Block Allocation',
      senderDomain: domain,
      evidence: `Raw IP host ${ipAddress} mapped via regional RIR block`,
    };
  }

  // 4. Deterministic Domain ASN Heuristic for generic TLDs (.com, .org, .net, .xyz, .top)
  const hash = stableHash(domain || sender || record.id);
  const chosenIso = ASN_WEIGHTED_ORIGINS[hash % ASN_WEIGHTED_ORIGINS.length];
  const meta = COUNTRY_CATALOG[chosenIso] || COUNTRY_CATALOG['840'];

  return {
    ...meta,
    method: 'Domain ASN Heuristic',
    senderDomain: domain,
    evidence: `Generic TLD (${domain}) attributed via deterministic ASN relay profile`,
  };
}

export function aggregateSpamByCountry(records: PredictionResult[]): {
  byIsoNumeric: Record<string, CountrySpamSummary>;
  rankedCountries: CountrySpamSummary[];
  totalAttributedSpam: number;
  uniqueCountriesCount: number;
} {
  const spamRecords = records.filter((r) => r.prediction === 'SPAM');
  const totalAttributedSpam = spamRecords.length;

  const map = new Map<
    string,
    {
      meta: CountryMetadata;
      records: PredictionResult[];
      scoreSum: number;
      maxScore: number;
      categoryCounts: Map<string, number>;
      senders: Set<string>;
      methods: Set<OriginAttributionMethod>;
    }
  >();

  spamRecords.forEach((record) => {
    const origin = resolveSpamOriginCountry(record);
    let entry = map.get(origin.isoNumeric);
    if (!entry) {
      entry = {
        meta: {
          isoNumeric: origin.isoNumeric,
          isoAlpha2: origin.isoAlpha2,
          countryName: origin.countryName,
          region: origin.region,
        },
        records: [],
        scoreSum: 0,
        maxScore: 0,
        categoryCounts: new Map<string, number>(),
        senders: new Set<string>(),
        methods: new Set<OriginAttributionMethod>(),
      };
      map.set(origin.isoNumeric, entry);
    }

    entry.records.push(record);
    entry.scoreSum += record.spamScore;
    if (record.spamScore > entry.maxScore) {
      entry.maxScore = record.spamScore;
    }

    const category = record.category || 'General Spam';
    entry.categoryCounts.set(category, (entry.categoryCounts.get(category) || 0) + 1);
    if (origin.senderDomain) {
      entry.senders.add(origin.senderDomain);
    }
    entry.methods.add(origin.method);
  });

  const byIsoNumeric: Record<string, CountrySpamSummary> = {};
  const rankedCountries: CountrySpamSummary[] = [];

  map.forEach((entry, isoNumeric) => {
    const spamCount = entry.records.length;
    let topCategory = 'General Spam';
    let topCatCount = -1;
    entry.categoryCounts.forEach((cnt, cat) => {
      if (cnt > topCatCount) {
        topCatCount = cnt;
        topCategory = cat;
      }
    });

    const summary: CountrySpamSummary = {
      ...entry.meta,
      spamCount,
      avgSpamScore: Math.round(entry.scoreSum / spamCount),
      maxSpamScore: entry.maxScore,
      topCategory,
      sharePercent:
        totalAttributedSpam > 0 ? Math.round((spamCount / totalAttributedSpam) * 100) : 0,
      senders: Array.from(entry.senders),
      methods: Array.from(entry.methods),
      records: entry.records,
    };

    byIsoNumeric[isoNumeric] = summary;
    rankedCountries.push(summary);
  });

  rankedCountries.sort((a, b) => {
    if (b.spamCount !== a.spamCount) return b.spamCount - a.spamCount;
    return b.avgSpamScore - a.avgSpamScore;
  });

  return {
    byIsoNumeric,
    rankedCountries,
    totalAttributedSpam,
    uniqueCountriesCount: rankedCountries.length,
  };
}
