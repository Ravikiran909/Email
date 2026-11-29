import { AttachmentThreatWarning } from '../types';

const CRITICAL_EXEC_EXTENSIONS = new Set([
  '.exe',
  '.scr',
  '.bat',
  '.cmd',
  '.ps1',
  '.vbs',
  '.vbe',
  '.js',
  '.jse',
  '.hta',
  '.msi',
  '.com',
  '.pif',
  '.apk',
  '.jar',
  '.lnk',
]);

const HIGH_MACRO_OR_DISK_EXTENSIONS = new Set([
  '.xlsm',
  '.docm',
  '.pptm',
  '.iso',
  '.img',
  '.vhd',
  '.vhdx',
  '.html',
  '.htm',
  '.svg',
]);

const ARCHIVE_EXTENSIONS = new Set([
  '.zip',
  '.rar',
  '.7z',
  '.tar',
  '.gz',
  '.cab',
]);

const ALL_EXTENSIONS = [
  ...Array.from(CRITICAL_EXEC_EXTENSIONS),
  ...Array.from(HIGH_MACRO_OR_DISK_EXTENSIONS),
  ...Array.from(ARCHIVE_EXTENSIONS),
];

function extractCandidateFilenames(text: string): string[] {
  const found = new Set<string>();

  // 1. Explicit header Content-Disposition / Content-Type filename="..."
  const headerFileRegex = /(?:filename|name)\*?=(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s;\r\n]+))/gi;
  for (const match of text.matchAll(headerFileRegex)) {
    const candidate = (match[1] || match[2] || match[3] || '').trim();
    if (candidate) found.add(candidate);
  }

  // 2. Inline body or attachment references like invoice_2026.pdf.exe, remittance.xlsm, parcel_label.zip
  const inlineFileRegex =
    /\b([a-zA-Z0-9][a-zA-Z0-9._-]{1,80}\.(?:exe|scr|bat|cmd|ps1|vbs|vbe|js|jse|hta|msi|pif|apk|jar|lnk|xlsm|docm|pptm|iso|img|vhd|vhdx|html|htm|svg|zip|rar|7z|tar|gz|cab))\b/gi;
  for (const match of text.matchAll(inlineFileRegex)) {
    const candidate = match[1].trim();
    // Ignore obvious web URLs ending in .html/.htm/.js if preceded directly by /
    const idx = match.index ?? 0;
    const prevChar = idx > 0 ? text[idx - 1] : '';
    if (prevChar === '/' && /\.(html|htm|js)$/i.test(candidate)) {
      continue;
    }
    found.add(candidate);
  }

  return Array.from(found).slice(0, 12);
}

export function detectAttachmentThreats(params: {
  subject?: string;
  body?: string;
  rawHeaders?: string;
}): AttachmentThreatWarning[] {
  const subject = params.subject || '';
  const body = params.body || '';
  const rawHeaders = params.rawHeaders || '';
  const combined = `${subject}\n${rawHeaders}\n${body}`;
  const lower = combined.toLowerCase();

  const filenames = extractCandidateFilenames(combined);
  const warnings: AttachmentThreatWarning[] = [];

  for (const filename of filenames) {
    const lowerName = filename.toLowerCase();
    const extMatch = ALL_EXTENSIONS.find((ext) => lowerName.endsWith(ext));
    if (!extMatch) continue;

    // Check double-extension masquerading (e.g. invoice.pdf.exe or statement.docx.zip)
    const isDoubleExtension = /\.(pdf|doc|docx|xls|xlsx|jpg|png|txt)\.(exe|scr|bat|cmd|ps1|vbs|js|hta|zip|iso|apk|lnk)$/i.test(
      lowerName
    );

    if (isDoubleExtension || CRITICAL_EXEC_EXTENSIONS.has(extMatch)) {
      warnings.push({
        filename,
        extension: extMatch,
        riskLevel: 'critical',
        reason: isDoubleExtension
          ? `Double-extension disguise ("${filename}") masks an executable payload behind a document extension.`
          : `Executable/script attachment (${extMatch}) can run arbitrary code or install malware if opened.`,
        recommendation:
          'Never open executable or double-extension email attachments. Delete or quarantine immediately.',
      });
    } else if (HIGH_MACRO_OR_DISK_EXTENSIONS.has(extMatch)) {
      warnings.push({
        filename,
        extension: extMatch,
        riskLevel: 'high',
        reason:
          extMatch === '.html' || extMatch === '.htm' || extMatch === '.svg'
            ? `HTML/SVG attachment (${extMatch}) is frequently used for offline credential-harvesting phishing forms.`
            : `Macro-enabled or disk-image attachment (${extMatch}) can execute embedded scripts or bypass Mark-of-the-Web checks.`,
        recommendation:
          'Do not enable macros, mount disk images, or enter passwords inside attached HTML files.',
      });
    } else if (ARCHIVE_EXTENSIONS.has(extMatch)) {
      const mentionsPassword = /(password|passcode|pin|extract|unzip|protected)\s*(?:is|:)?\s*[a-z0-9]{3,}/i.test(
        lower
      );
      warnings.push({
        filename,
        extension: extMatch,
        riskLevel: mentionsPassword ? 'high' : 'moderate',
        reason: mentionsPassword
          ? `Password-protected archive (${extMatch}) paired with extraction password in body — a common technique to evade antivirus scanners.`
          : `Compressed archive attachment (${extMatch}) may conceal hidden executables or scripts inside.`,
        recommendation:
          'Verify the sender via a trusted secondary channel and scan contents before extracting.',
      });
    }
  }

  // Fallback cue if message explicitly urges opening an encrypted attachment without naming file
  if (
    warnings.length === 0 &&
    /(attached invoice|see attached|open the attached|password to open|encrypted attachment|enable content|enable editing)/i.test(
      lower
    ) &&
    /(enable macros|enable content|password is|unzip|remittance|wire)/i.test(lower)
  ) {
    warnings.push({
      filename: '(Referenced Email Attachment)',
      extension: 'unknown',
      riskLevel: 'moderate',
      reason:
        'Message instructs recipient to open an attachment and enable macros/editing or supply an archive password.',
      recommendation:
        'Do not enable macros or unlock unsolicited attachments without out-of-band verification.',
    });
  }

  return warnings;
}
