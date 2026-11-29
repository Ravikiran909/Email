import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import { PredictionResult } from '../types';
import {
  deriveEmailCategoryTags,
  rehydratePredictionInsights,
} from './spamAnalysisService';
import { UrlAnalysisResult, urlAnalysisToPredictionResult } from './urlAnalysisService';

export interface PdfExportOptions {
  scopeLabel?: string;
  filenamePrefix?: string;
}

export interface PdfExportResult {
  filename: string;
  recordCount: number;
}

function sanitizePdfText(text: string | undefined | null): string {
  if (!text) return '';
  return String(text)
    .replace(/\r\n/g, '\n')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .replace(/[^\x20-\x7E\xA0-\xFF\n]/g, ' ')
    .trim();
}

export function generatePredictionPdfReport(
  rawRecords: PredictionResult[],
  options: PdfExportOptions = {}
): PdfExportResult {
  if (rawRecords.length === 0) {
    throw new Error('Cannot generate PDF report with zero records.');
  }

  const records = rawRecords.map(rehydratePredictionInsights);

  const doc = new jsPDF({
    orientation: 'portrait',
    unit: 'mm',
    format: 'a4',
  });

  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const marginX = 14;
  const contentWidth = pageWidth - marginX * 2;

  const totalRecords = records.length;
  const spamRecords = records.filter((r) => r.prediction === 'SPAM');
  const legitRecords = records.filter((r) => r.prediction === 'NOT_SPAM');
  const spamCount = spamRecords.length;
  const legitCount = legitRecords.length;
  const spamRate = Math.round((spamCount / totalRecords) * 100);
  const legitRate = Math.round((legitCount / totalRecords) * 100);
  const avgRisk = Math.round(
    records.reduce((sum, r) => sum + (r.spamScore ?? 0), 0) / totalRecords
  );

  const generatedDate = new Date();
  const dateStr = generatedDate.toISOString().slice(0, 10);
  const scopeText =
    options.scopeLabel ||
    (totalRecords === 1 ? 'Single Scan Security Report' : `Security Audit (${totalRecords} records)`);

  // 1. Top Header Banner
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 34, 'F');

  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(15.5);
  doc.text('CyberShield AI · Cybersecurity Threat Report', marginX, 13);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(203, 213, 225);
  doc.text(
    sanitizePdfText(`Scope: ${scopeText}  |  Generated: ${generatedDate.toLocaleString()}`),
    marginX,
    20.5
  );

  doc.setFontSize(8.5);
  doc.setTextColor(148, 163, 184);
  doc.text('Email Spam, Impersonation, Attachment & Malicious URL Detection Platform', marginX, 27);

  // 2. Executive Summary KPI Strip
  let cursorY = 41;
  const boxGap = 3.5;
  const boxWidth = (contentWidth - boxGap * 3) / 4;
  const boxHeight = 19;

  const kpis = [
    {
      label: 'TOTAL SCANNED',
      value: `${totalRecords}`,
      sub: `${totalRecords === 1 ? '1 scan record' : `${totalRecords} scan records`}`,
      valueColor: [15, 23, 42] as [number, number, number],
    },
    {
      label: 'THREATS DETECTED',
      value: `${spamCount}`,
      sub: `${spamRate}% of selection`,
      valueColor: [225, 29, 72] as [number, number, number],
    },
    {
      label: 'SAFE VERDICT',
      value: `${legitCount}`,
      sub: `${legitRate}% of selection`,
      valueColor: [5, 150, 105] as [number, number, number],
    },
    {
      label: 'AVG THREAT SCORE',
      value: `${avgRisk}%`,
      sub: '0-100 risk index',
      valueColor: [79, 70, 229] as [number, number, number],
    },
  ];

  kpis.forEach((kpi, idx) => {
    const x = marginX + idx * (boxWidth + boxGap);
    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(226, 232, 240);
    doc.roundedRect(x, cursorY, boxWidth, boxHeight, 2, 2, 'FD');

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7);
    doc.setTextColor(100, 116, 139);
    doc.text(kpi.label, x + 3.5, cursorY + 5.5);

    doc.setFontSize(13);
    doc.setTextColor(...kpi.valueColor);
    doc.text(kpi.value, x + 3.5, cursorY + 12.2);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(kpi.sub, x + 3.5, cursorY + 16.8);
  });

  cursorY += boxHeight + 8;

  // 3. Summary Table
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('Classification & Threat Overview', marginX, cursorY);
  cursorY += 3;

  const tableRows = records.map((item) => {
    const d = new Date(item.timestamp);
    const shortDate = d.toLocaleString([], {
      month: 'short',
      day: 'numeric',
      year: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    });
    const statusLabel = item.scanClassification || (item.prediction === 'SPAM' ? 'Spam' : 'Safe');
    return [
      sanitizePdfText(shortDate),
      sanitizePdfText(statusLabel.toUpperCase()),
      sanitizePdfText(item.category || 'General'),
      `${item.spamScore}%`,
      `${item.confidence}%`,
      sanitizePdfText(item.inputSnapshot?.subject || item.inputSnapshot?.sender || '(Input)').slice(0, 48),
    ];
  });

  autoTable(doc, {
    startY: cursorY,
    head: [['Timestamp', 'Verdict', 'Category', 'Score', 'Conf.', 'Subject / Target']],
    body: tableRows,
    margin: { left: marginX, right: marginX },
    styles: {
      font: 'helvetica',
      fontSize: 8,
      cellPadding: 2.5,
      textColor: [30, 41, 59],
      lineColor: [226, 232, 240],
      lineWidth: 0.2,
      overflow: 'linebreak',
    },
    headStyles: {
      fillColor: [30, 41, 59],
      textColor: [255, 255, 255],
      fontStyle: 'bold',
      fontSize: 8,
    },
    alternateRowStyles: {
      fillColor: [248, 250, 252],
    },
    columnStyles: {
      0: { cellWidth: 27 },
      1: { cellWidth: 24, fontStyle: 'bold' },
      2: { cellWidth: 30 },
      3: { cellWidth: 14, halign: 'right', fontStyle: 'bold' },
      4: { cellWidth: 14, halign: 'right' },
      5: { cellWidth: 'auto' },
    },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 1) {
        const text = String(data.cell.raw || '');
        if (text === 'SAFE') {
          data.cell.styles.textColor = [5, 150, 105];
        } else {
          data.cell.styles.textColor = [225, 29, 72];
        }
      }
    },
  });

  const lastTableY =
    (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ??
    cursorY + 30;
  cursorY = lastTableY + 10;

  // 4. Detailed Record Breakdowns (with Explainable AI, Extracted URLs & Recommendations)
  if (cursorY > pageHeight - 40) {
    doc.addPage();
    cursorY = 18;
  }

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('Detailed Threat & Explainable AI Analysis', marginX, cursorY);
  cursorY += 6;

  records.slice(0, 25).forEach((item, index) => {
    const isSpam = item.prediction === 'SPAM';
    const rawText = `${item.inputSnapshot?.subject || ''} ${item.inputSnapshot?.sender || ''} ${item.inputSnapshot?.body || ''}`;
    const tags = (
      item.tags && item.tags.length > 0
        ? item.tags
        : deriveEmailCategoryTags(item.prediction, rawText, {
            phishingScore: item.riskFactors?.phishingRisk?.score ?? 0,
            financialScore: item.riskFactors?.financialRisk?.score ?? 0,
            urgencyScore: item.riskFactors?.urgencyRisk?.score ?? 0,
            structuralScore: item.riskFactors?.structuralRisk?.score ?? 0,
          })
    ).map((t) => t.tag);

    const xai = item.explainableAi;
    const whyLines = doc.splitTextToSize(
      sanitizePdfText(
        `Why is this suspicious?: ${(xai?.whySuspicious || [item.explanation]).slice(0, 3).join(' ')}`
      ),
      contentWidth - 8
    );

    const extractedUrlsText =
      item.extractedUrlAnalyses && item.extractedUrlAnalyses.length > 0
        ? `Extracted URLs (${item.extractedUrlAnalyses.length}): ${item.extractedUrlAnalyses
            .slice(0, 4)
            .map((u) => `${u.hostname} [${u.verdict} ${u.riskScore}%]`)
            .join(', ')}`
        : 'Extracted URLs: None detected';
    const urlLines = doc.splitTextToSize(sanitizePdfText(extractedUrlsText), contentWidth - 8);

    const recText =
      xai?.safetyRecommendations && xai.safetyRecommendations.length > 0
        ? `Recommendations: ${xai.safetyRecommendations.slice(0, 2).join(' ')}`
        : '';
    const recLines = recText
      ? doc.splitTextToSize(sanitizePdfText(recText), contentWidth - 8)
      : [];

    const patternsText =
      item.detectedPatterns.length > 0
        ? item.detectedPatterns.slice(0, 5).map(sanitizePdfText).join(' | ')
        : 'None';
    const patternLines = doc.splitTextToSize(`Signals: ${patternsText}`, contentWidth - 8);

    const estimatedCardHeight =
      34 +
      whyLines.length * 3.8 +
      urlLines.length * 3.8 +
      patternLines.length * 3.8 +
      recLines.length * 3.8;

    if (cursorY + estimatedCardHeight > pageHeight - 18) {
      doc.addPage();
      cursorY = 18;
    }

    doc.setFillColor(255, 255, 255);
    doc.setDrawColor(203, 213, 225);
    doc.roundedRect(marginX, cursorY, contentWidth, estimatedCardHeight, 2, 2, 'FD');

    doc.setFillColor(isSpam ? 255 : 236, isSpam ? 241 : 253, isSpam ? 242 : 245);
    doc.rect(marginX + 0.2, cursorY + 0.2, contentWidth - 0.4, 9.5, 'F');

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.5);
    doc.setTextColor(15, 23, 42);
    const subjectTitle = sanitizePdfText(
      `#${index + 1}  ${item.inputSnapshot?.subject || '(No Subject)'}`
    ).slice(0, 68);
    doc.text(subjectTitle, marginX + 4, cursorY + 6.3);

    doc.setFontSize(8.5);
    doc.setTextColor(isSpam ? 225 : 5, isSpam ? 29 : 150, isSpam ? 72 : 105);
    const finalVerdict = (item.scanClassification || (isSpam ? 'SPAM' : 'SAFE')).toUpperCase();
    doc.text(
      `VERDICT: ${finalVerdict} (${item.spamScore}%)`,
      pageWidth - marginX - 4,
      cursorY + 6.3,
      { align: 'right' }
    );

    let innerY = cursorY + 14.5;

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(71, 85, 105);
    const metaLine = sanitizePdfText(
      `Source: ${item.inputSnapshot?.sender || '(Unspecified)'}  |  Category: ${
        item.category || 'General'
      }  |  Confidence: ${item.confidence}%  |  Tags: ${tags.slice(0, 4).join(', ')}`
    );
    doc.text(metaLine.slice(0, 118), marginX + 4, innerY);
    innerY += 5;

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.8);
    doc.setTextColor(51, 65, 85);
    const rf = item.riskFactors;
    doc.text(
      `Risk Factors:  Urgency ${rf?.urgencyRisk?.score ?? 0}%  ·  Financial ${
        rf?.financialRisk?.score ?? 0
      }%  ·  Phishing ${rf?.phishingRisk?.score ?? 0}%  ·  Structural ${
        rf?.structuralRisk?.score ?? 0
      }%`,
      marginX + 4,
      innerY
    );
    innerY += 5.2;

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.8);
    doc.setTextColor(30, 41, 59);
    doc.text(whyLines, marginX + 4, innerY);
    innerY += whyLines.length * 3.8 + 1.5;

    doc.setTextColor(71, 85, 105);
    doc.text(patternLines, marginX + 4, innerY);
    innerY += patternLines.length * 3.8 + 1.5;

    doc.setTextColor(79, 70, 229);
    doc.text(urlLines, marginX + 4, innerY);
    innerY += urlLines.length * 3.8 + 1.5;

    if (recLines.length > 0) {
      doc.setTextColor(5, 150, 105);
      doc.text(recLines, marginX + 4, innerY);
    }

    cursorY += estimatedCardHeight + 5;
  });

  // 5. Footer
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    doc.setDrawColor(226, 232, 240);
    doc.line(marginX, pageHeight - 12, pageWidth - marginX, pageHeight - 12);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(148, 163, 184);
    doc.text(
      'CyberShield AI · Email Spam & Malicious URL Detection Platform',
      marginX,
      pageHeight - 7.5
    );
    doc.text(
      `Page ${p} of ${totalPages}`,
      pageWidth - marginX,
      pageHeight - 7.5,
      { align: 'right' }
    );
  }

  const prefix = options.filenamePrefix || 'cybershield_security_report';
  const filename = `${prefix}_${dateStr}.pdf`;
  doc.save(filename);

  return {
    filename,
    recordCount: totalRecords,
  };
}

export function generateUrlAnalysisPdfReport(
  urlResult: UrlAnalysisResult
): PdfExportResult {
  const converted = urlAnalysisToPredictionResult(urlResult);
  return generatePredictionPdfReport([converted], {
    scopeLabel: `URL Threat Audit — ${urlResult.components.hostname}`,
    filenamePrefix: 'cybershield_url_report',
  });
}
