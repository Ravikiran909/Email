import React, { useState, useRef, useEffect, useCallback } from 'react';
import jsQR from 'jsqr';
import {
  QrCode,
  Camera,
  Upload,
  StopCircle,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Copy,
  Check,
  BookmarkPlus,
  ExternalLink,
  RotateCcw,
  Clipboard,
  Link2,
} from 'lucide-react';
import { PredictionResult } from '../types';
import {
  ParsedQrResult,
  parseQrPayload,
  qrAnalysisToPredictionResult,
} from '../services/urlAnalysisService';

interface QrScannerProps {
  threshold: number;
  onSaveToHistory: (prediction: PredictionResult) => Promise<void>;
  onOpenInUrlAnalyzer: (url: string) => void;
  initialPayload?: string | null;
  onClearInitialPayload?: () => void;
}

export const QrScanner: React.FC<QrScannerProps> = ({
  threshold,
  onSaveToHistory,
  onOpenInUrlAnalyzer,
  initialPayload,
  onClearInitialPayload,
}) => {
  const [scanMode, setScanMode] = useState<'upload' | 'camera'>('upload');
  const [isDragging, setIsDragging] = useState(false);
  const [previewDataUrl, setPreviewDataUrl] = useState<string | null>(null);
  const [parsedQr, setParsedQr] = useState<ParsedQrResult | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [cameraActive, setCameraActive] = useState(false);
  const [cameraError, setCameraError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [isSaving, setIsSaving] = useState(false);
  const [savedRaw, setSavedRaw] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);

  const stopCamera = useCallback(() => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setCameraActive(false);
  }, []);

  useEffect(() => {
    return () => {
      stopCamera();
    };
  }, [stopCamera]);

  useEffect(() => {
    if (!initialPayload) return;
    stopCamera();
    setPreviewDataUrl(null);
    setScanError(null);
    setParsedQr(parseQrPayload(initialPayload, threshold));
    setSavedRaw(initialPayload);
    onClearInitialPayload?.();
  }, [initialPayload, threshold, stopCamera, onClearInitialPayload]);

  const decodeImageElement = useCallback(
    (img: HTMLImageElement): string | null => {
      const canvas = canvasRef.current || document.createElement('canvas');
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      if (!ctx) return null;

      // Try native dimensions (capped at 1600px) and fallback scaled pass for high-res photos
      const attempts = [
        Math.min(1600, Math.max(img.naturalWidth, img.naturalHeight)),
        640,
      ];

      for (const maxDim of attempts) {
        if (!img.naturalWidth || !img.naturalHeight) continue;
        const scale = Math.min(1, maxDim / Math.max(img.naturalWidth, img.naturalHeight));
        const width = Math.max(1, Math.round(img.naturalWidth * scale));
        const height = Math.max(1, Math.round(img.naturalHeight * scale));
        canvas.width = width;
        canvas.height = height;
        ctx.clearRect(0, 0, width, height);
        ctx.drawImage(img, 0, 0, width, height);
        const imageData = ctx.getImageData(0, 0, width, height);
        const code = jsQR(imageData.data, width, height, {
          inversionAttempts: 'attemptBoth',
        });
        if (code && code.data) {
          return code.data;
        }
      }
      return null;
    },
    []
  );

  const processImageFile = useCallback(
    (file: File) => {
      if (!file.type.startsWith('image/')) {
        setScanError('Please upload a valid image file (PNG, JPG, WebP, GIF, or SVG).');
        return;
      }

      setScanError(null);
      setSavedRaw(null);

      const reader = new FileReader();
      reader.onload = () => {
        const dataUrl = typeof reader.result === 'string' ? reader.result : null;
        if (!dataUrl) {
          setScanError('Unable to read the selected image file.');
          return;
        }
        setPreviewDataUrl(dataUrl);

        const img = new Image();
        img.onload = () => {
          const decoded = decodeImageElement(img);
          if (decoded) {
            setParsedQr(parseQrPayload(decoded, threshold));
            setScanError(null);
          } else {
            setParsedQr(null);
            setScanError(
              'No QR code was detected in this image. Ensure the QR code is sharp, well-lit, and uncropped.'
            );
          }
        };
        img.onerror = () => {
          setParsedQr(null);
          setScanError('Failed to load the image for QR scanning.');
        };
        img.src = dataUrl;
      };
      reader.readAsDataURL(file);
    },
    [decodeImageElement, threshold]
  );

  // Support Ctrl+V pasting a QR image in Upload mode
  useEffect(() => {
    if (scanMode !== 'upload') return;
    const handleWindowPaste = (e: ClipboardEvent) => {
      const items = e.clipboardData?.items;
      if (!items) return;
      for (const item of Array.from(items)) {
        if (item.type.startsWith('image/')) {
          const file = item.getAsFile();
          if (file) {
            e.preventDefault();
            processImageFile(file);
            break;
          }
        }
      }
    };
    window.addEventListener('paste', handleWindowPaste);
    return () => window.removeEventListener('paste', handleWindowPaste);
  }, [scanMode, processImageFile]);

  const handlePasteFromClipboardButton = async () => {
    setScanError(null);
    try {
      if (navigator.clipboard && 'read' in navigator.clipboard) {
        const clipboardItems = await navigator.clipboard.read();
        for (const item of clipboardItems) {
          const imgType = item.types.find((t) => t.startsWith('image/'));
          if (imgType) {
            const blob = await item.getType(imgType);
            processImageFile(new File([blob], 'pasted-qr.png', { type: imgType }));
            return;
          }
        }
        setScanError('No image found in clipboard. Copy a QR image first or upload a file.');
      } else {
        setScanError('Use Ctrl+V / Cmd+V to paste an image, or select a file.');
      }
    } catch {
      setScanError('Clipboard image access was blocked. Drag & drop or choose an image file instead.');
    }
  };

  const scanVideoFrame = useCallback(() => {
    const video = videoRef.current;
    const canvas = canvasRef.current;
    if (!video || !canvas || !streamRef.current) return;

    if (video.readyState === video.HAVE_ENOUGH_DATA && video.videoWidth > 0) {
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      if (ctx) {
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = jsQR(imageData.data, canvas.width, canvas.height, {
          inversionAttempts: 'dontInvert',
        });

        if (code && code.data) {
          setParsedQr(parseQrPayload(code.data, threshold));
          setSavedRaw(null);
          setScanError(null);
          stopCamera();
          return;
        }
      }
    }

    rafRef.current = requestAnimationFrame(scanVideoFrame);
  }, [stopCamera, threshold]);

  const startCamera = async () => {
    setCameraError(null);
    setScanError(null);
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      setCameraError('Camera API is not supported in this browser context. Use Image Upload instead.');
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: 'environment' } },
        audio: false,
      });
      streamRef.current = stream;
      setCameraActive(true);

      // Attach stream after video element renders
      requestAnimationFrame(() => {
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          void videoRef.current.play();
          rafRef.current = requestAnimationFrame(scanVideoFrame);
        }
      });
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : 'Camera access denied or unavailable.';
      setCameraError(`Unable to start camera: ${msg}`);
      stopCamera();
    }
  };

  const handleModeSwitch = (mode: 'upload' | 'camera') => {
    if (mode !== 'camera') {
      stopCamera();
    }
    setScanMode(mode);
    setCameraError(null);
  };

  const handleCopyPayload = async () => {
    if (!parsedQr) return;
    try {
      await navigator.clipboard.writeText(parsedQr.rawContent);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard permissions may be blocked in some iframe environments
    }
  };

  const handleSave = async () => {
    if (!parsedQr || isSaving || savedRaw === parsedQr.rawContent) return;
    setIsSaving(true);
    try {
      const record = qrAnalysisToPredictionResult(parsedQr);
      await onSaveToHistory(record);
      setSavedRaw(parsedQr.rawContent);
    } finally {
      setIsSaving(false);
    }
  };

  const handleReset = () => {
    setParsedQr(null);
    setPreviewDataUrl(null);
    setScanError(null);
    setSavedRaw(null);
  };

  const urlResult = parsedQr?.urlAnalysis || null;
  const emailResult = parsedQr?.emailAnalysis || null;
  const isRisky = Boolean(
    (urlResult && urlResult.verdict !== 'SAFE') ||
      (emailResult && emailResult.prediction === 'SPAM') ||
      parsedQr?.warningNote
  );

  return (
    <div className="space-y-6">
      {/* Hidden canvas used for image & video frame decoding */}
      <canvas ref={canvasRef} className="hidden" />

      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
        <div>
          <div className="flex items-center gap-2.5">
            <QrCode className="w-6 h-6 text-indigo-600 dark:text-indigo-400" />
            <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
              QR Code Scanner &amp; Safety Inspector
            </h1>
          </div>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Decode QR codes via camera or image upload and automatically screen embedded links for phishing or malicious destinations.
          </p>
        </div>

        {/* Mode Segmented Control */}
        <div className="flex items-center bg-slate-100 dark:bg-slate-800 p-1 rounded-lg self-start sm:self-auto">
          <button
            type="button"
            onClick={() => handleModeSwitch('upload')}
            className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              scanMode === 'upload'
                ? 'bg-white dark:bg-slate-900 text-indigo-700 dark:text-indigo-300 shadow-xs font-semibold'
                : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            <Upload className="w-3.5 h-3.5" />
            <span>Upload / Drop Image</span>
          </button>
          <button
            type="button"
            onClick={() => handleModeSwitch('camera')}
            className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              scanMode === 'camera'
                ? 'bg-white dark:bg-slate-900 text-indigo-700 dark:text-indigo-300 shadow-xs font-semibold'
                : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            <Camera className="w-3.5 h-3.5" />
            <span>Live Camera</span>
          </button>
        </div>
      </div>

      {/* Main 2-Column Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Left Column: Scanner Input */}
        <div className="lg:col-span-6 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
          {scanMode === 'upload' ? (
            <>
              <div className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 pb-3">
                <div>
                  <h2 className="text-base font-bold text-slate-900 dark:text-white">QR Image Input</h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Drag &amp; drop a QR screenshot, browse files, or paste an image (Ctrl+V).
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handlePasteFromClipboardButton}
                  className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-700 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-lg transition-colors cursor-pointer whitespace-nowrap"
                >
                  <Clipboard className="w-3.5 h-3.5" />
                  <span>Paste Image</span>
                </button>
              </div>

              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setIsDragging(false);
                  const file = e.dataTransfer.files?.[0];
                  if (file) processImageFile(file);
                }}
                onClick={() => fileInputRef.current?.click()}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    fileInputRef.current?.click();
                  }
                }}
                className={`border-2 border-dashed rounded-xl p-6 text-center transition-colors cursor-pointer ${
                  isDragging
                    ? 'border-indigo-500 bg-indigo-50/70'
                    : 'border-slate-200 hover:border-indigo-400 hover:bg-slate-50/60'
                }`}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/*"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) processImageFile(file);
                    e.target.value = '';
                  }}
                />

                {previewDataUrl ? (
                  <div className="space-y-3">
                    <img
                      src={previewDataUrl}
                      alt="Uploaded QR code preview"
                      className="max-h-56 mx-auto rounded-lg border border-slate-200 bg-white p-2 object-contain"
                    />
                    <div className="text-xs text-indigo-600 font-semibold">
                      Click or drop another image to scan again
                    </div>
                  </div>
                ) : (
                  <div className="py-6 space-y-2.5">
                    <div className="w-12 h-12 rounded-xl bg-indigo-50 text-indigo-600 mx-auto flex items-center justify-center">
                      <Upload className="w-6 h-6" />
                    </div>
                    <div className="text-sm font-bold text-slate-900">
                      Drop QR code image here or click to browse
                    </div>
                    <p className="text-xs text-slate-500 max-w-sm mx-auto">
                      Supports PNG, JPEG, WebP, and screenshots. Decoding runs locally in your browser.
                    </p>
                  </div>
                )}
              </div>

              {scanError && (
                <div className="p-3.5 rounded-lg bg-rose-50 border border-rose-200 text-rose-800 text-xs flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
                  <span>{scanError}</span>
                </div>
              )}
            </>
          ) : (
            <>
              <div className="flex items-center justify-between border-b border-slate-100 pb-3">
                <div>
                  <h2 className="text-base font-bold text-slate-900">Live Camera Scanner</h2>
                  <p className="text-xs text-slate-500">
                    Point your webcam or rear camera at a QR code to decode automatically.
                  </p>
                </div>

                {cameraActive ? (
                  <button
                    type="button"
                    onClick={stopCamera}
                    className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-rose-600 hover:bg-rose-700 text-white rounded-lg transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <StopCircle className="w-3.5 h-3.5" />
                    <span>Stop Camera</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={startCamera}
                    className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white rounded-lg transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <Camera className="w-3.5 h-3.5" />
                    <span>Start Camera</span>
                  </button>
                )}
              </div>

              <div className="relative rounded-xl overflow-hidden bg-slate-900 border border-slate-800 aspect-video flex items-center justify-center">
                {cameraActive ? (
                  <>
                    <video
                      ref={videoRef}
                      playsInline
                      muted
                      className="w-full h-full object-cover"
                    />
                    <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
                      <div className="w-44 h-44 border-2 border-white/80 rounded-xl shadow-[0_0_0_9999px_rgba(15,23,42,0.45)]" />
                    </div>
                  </>
                ) : (
                  <div className="text-center p-6 space-y-3">
                    <div className="w-12 h-12 rounded-xl bg-slate-800 text-slate-300 mx-auto flex items-center justify-center">
                      <Camera className="w-6 h-6" />
                    </div>
                    <div className="text-sm font-semibold text-slate-100">
                      {parsedQr ? 'QR Code Captured' : 'Camera Preview Inactive'}
                    </div>
                    <p className="text-xs text-slate-400 max-w-xs mx-auto">
                      Click Start Camera above to scan a QR code in real time, or switch to Upload Image.
                    </p>
                  </div>
                )}
              </div>

              {cameraError && (
                <div className="p-3.5 rounded-lg bg-amber-50 border border-amber-200 text-amber-900 text-xs space-y-2">
                  <div className="flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
                    <span>{cameraError}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleModeSwitch('upload')}
                    className="text-xs font-semibold text-indigo-700 hover:underline cursor-pointer"
                  >
                    Switch to Image Upload
                  </button>
                </div>
              )}
            </>
          )}
        </div>

        {/* Right Column: Decoded QR Payload & Threat Analysis */}
        <div className="lg:col-span-6">
          {parsedQr ? (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
              {/* Verdict Header */}
              <div
                className={`p-5 sm:p-6 border-b ${
                  isRisky
                    ? 'bg-rose-50/70 dark:bg-rose-950/35 border-rose-100 dark:border-rose-900/70'
                    : 'bg-emerald-50/70 dark:bg-emerald-950/35 border-emerald-100 dark:border-emerald-900/70'
                }`}
              >
                <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                  <span className="font-bold uppercase tracking-wider">Decoded QR Inspection</span>
                  <span className="font-mono font-semibold text-slate-700 dark:text-slate-300">
                    Type: {parsedQr.payloadType.replace('_', ' / ')}
                  </span>
                </div>

                <div className="mt-3 flex items-center gap-3">
                  <div
                    className={`w-12 h-12 rounded-xl flex items-center justify-center shrink-0 text-white ${
                      isRisky ? 'bg-rose-600' : 'bg-emerald-600'
                    }`}
                  >
                    {isRisky ? (
                      <ShieldAlert className="w-7 h-7" />
                    ) : (
                      <ShieldCheck className="w-7 h-7" />
                    )}
                  </div>
                  <div>
                    <h3
                      className={`text-xl font-extrabold tracking-tight ${
                        isRisky ? 'text-rose-700 dark:text-rose-400' : 'text-emerald-700 dark:text-emerald-400'
                      }`}
                    >
                      {urlResult
                        ? urlResult.verdict === 'SAFE'
                          ? 'Safe Destination URL'
                          : urlResult.verdict === 'MALICIOUS'
                          ? 'Phishing / Malicious QR Link'
                          : 'Suspicious QR Link'
                        : isRisky
                        ? 'Caution Advised'
                        : 'QR Payload Decoded'}
                    </h3>
                    <p className="text-xs text-slate-600 dark:text-slate-300 mt-0.5">
                      {parsedQr.warningNote ||
                        (urlResult
                          ? `${urlResult.category} · ${urlResult.riskScore}% estimated risk`
                          : 'No malicious URLs or threat indicators detected.')}
                    </p>
                  </div>
                </div>
              </div>

              <div className="p-5 sm:p-6 space-y-5">
                {/* Raw Decoded Payload */}
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <span className="text-xs font-bold text-slate-900 dark:text-white">Raw QR Content</span>
                    <button
                      type="button"
                      onClick={handleCopyPayload}
                      className="text-xs font-medium text-indigo-600 dark:text-indigo-400 hover:underline flex items-center gap-1 cursor-pointer"
                    >
                      {copied ? (
                        <Check className="w-3.5 h-3.5 text-emerald-600" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                      <span>{copied ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                  <div className="p-3 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg font-mono text-xs text-slate-800 dark:text-slate-200 break-all whitespace-pre-wrap max-h-40 overflow-y-auto">
                    {parsedQr.rawContent}
                  </div>
                </div>

                {/* Extracted Metadata */}
                {parsedQr.metadata.length > 0 && (
                  <div className="divide-y divide-slate-100 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg px-3.5 text-xs">
                    {parsedQr.metadata.map((row) => (
                      <div
                        key={row.label}
                        className="py-2 flex items-center justify-between gap-4"
                      >
                        <span className="text-slate-500 dark:text-slate-400 font-medium">{row.label}</span>
                        <span className="font-mono text-slate-900 dark:text-slate-100 truncate max-w-xs">
                          {row.value}
                        </span>
                      </div>
                    ))}
                  </div>
                )}

                {/* Automated URL Threat Inspection */}
                {urlResult && (
                  <div className="space-y-3 pt-1 border-t border-slate-100 dark:border-slate-800">
                    <div className="flex items-center justify-between">
                      <h4 className="text-xs font-bold text-slate-900 dark:text-white uppercase tracking-wider">
                        Embedded URL Security Analysis
                      </h4>
                      <span className="text-xs font-mono font-bold tabular-nums text-slate-900 dark:text-white">
                        Risk Score: {urlResult.riskScore}%
                      </span>
                    </div>

                    <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed bg-slate-50 dark:bg-slate-950 p-3 rounded-lg border border-slate-200 dark:border-slate-800">
                      {urlResult.explanation}
                    </p>

                    {urlResult.detectedSignals.length > 0 && (
                      <div className="space-y-1.5">
                        {urlResult.detectedSignals.map((sig, i) => (
                          <div
                            key={i}
                            className="text-xs text-slate-700 dark:text-slate-200 bg-rose-50/50 dark:bg-rose-950/30 border border-rose-200/70 dark:border-rose-900/70 rounded px-2.5 py-1.5 font-mono"
                          >
                            {sig}
                          </div>
                        ))}
                      </div>
                    )}

                    <div className="flex flex-wrap items-center gap-3 pt-1">
                      <button
                        type="button"
                        onClick={() => onOpenInUrlAnalyzer(urlResult.components.normalizedUrl)}
                        className="inline-flex items-center gap-1.5 text-xs font-semibold text-indigo-600 dark:text-indigo-400 hover:underline cursor-pointer"
                      >
                        <Link2 className="w-3.5 h-3.5" />
                        <span>Inspect Full Anatomy in URL Analyzer</span>
                      </button>

                      {urlResult.verdict === 'SAFE' &&
                        (urlResult.components.protocol === 'https:' ||
                          urlResult.components.protocol === 'http:') && (
                          <a
                            href={urlResult.components.normalizedUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-700 dark:text-emerald-400 hover:underline"
                          >
                            <span>Open Link</span>
                            <ExternalLink className="w-3.5 h-3.5" />
                          </a>
                        )}
                    </div>
                  </div>
                )}

                {/* Email / SMS Text Inspection */}
                {!urlResult && emailResult && (
                  <div className="space-y-2 pt-1 border-t border-slate-100 dark:border-slate-800">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-bold text-slate-900 dark:text-white uppercase tracking-wider">
                        Content Spam Screening
                      </span>
                      <span className="font-mono font-bold tabular-nums text-slate-900 dark:text-white">
                        {emailResult.prediction} · {emailResult.spamScore}% risk
                      </span>
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed bg-slate-50 dark:bg-slate-950 p-3 rounded-lg border border-slate-200 dark:border-slate-800">
                      {emailResult.explanation}
                    </p>
                  </div>
                )}
              </div>

              {/* Actions Footer */}
              <div className="p-4 bg-slate-50 dark:bg-slate-950/60 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={handleSave}
                  disabled={isSaving || savedRaw === parsedQr.rawContent}
                  className={`px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors flex items-center gap-1.5 cursor-pointer ${
                    savedRaw === parsedQr.rawContent
                      ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800'
                      : 'bg-indigo-600 hover:bg-indigo-700 text-white border-indigo-600'
                  } disabled:opacity-70`}
                >
                  {savedRaw === parsedQr.rawContent ? (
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
                  onClick={() => {
                    handleReset();
                    if (scanMode === 'camera') {
                      void startCamera();
                    }
                  }}
                  className="flex items-center gap-1 text-xs text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white font-medium cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Scan Another</span>
                </button>
              </div>
            </div>
          ) : (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-8 text-center">
              <div className="w-12 h-12 rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-400 mx-auto flex items-center justify-center mb-3">
                <QrCode className="w-6 h-6" />
              </div>
              <h3 className="text-base font-bold text-slate-900 dark:text-white">Ready to Scan a QR Code</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-xs mx-auto mt-1 leading-relaxed">
                Upload or paste a QR code image, or switch to Live Camera to decode its payload and screen embedded links before visiting them.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
