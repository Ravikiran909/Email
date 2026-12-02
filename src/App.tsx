import React, { useState, useEffect, useMemo, useRef } from 'react';
import { onAuthStateChanged, User } from 'firebase/auth';
import { Shield, Mail, BarChart3, Clock, AlertCircle, BellRing, X, Link2, MessageSquare } from 'lucide-react';
import { Navbar, ActiveTab, TAB_TITLES } from './components/Navbar';
import { EmailAnalyzer } from './components/EmailAnalyzer';
import { SmsMessengerScanner } from './components/SmsMessengerScanner';
import { UrlAnalyzer } from './components/UrlAnalyzer';
import { QrScanner } from './components/QrScanner';
import { BulkScanner } from './components/BulkScanner';
import { Dashboard } from './components/Dashboard';
import { HistoryView } from './components/HistoryView';
import { ThreatAnalyticsView } from './components/ThreatAnalyticsView';
import { CyberShieldChat } from './components/CyberShieldChat';
import { ReportsCenter } from './components/ReportsCenter';
import { SettingsView } from './components/SettingsView';
import { EmergencyAlertsView } from './components/EmergencyAlertsView';
import { EmergencyAlertPreviewModal } from './components/EmergencyAlertPreviewModal';
import { ThreatAlerts } from './components/ThreatAlerts';
import { DigestSendConfirmModal } from './components/DigestSendConfirmModal';
import { Toast, ToastNotification } from './components/Toast';
import { evaluateThreatAlerts } from './services/threatMonitorService';
import { UrlAnalysisResult } from './services/urlAnalysisService';
import {
  composeDailyDigestEmail,
  createDefaultNotificationSettings,
  evaluateDailyDigestTrigger,
  GmailAuthError,
  sendGmailDigestEmail,
} from './services/dailyDigestService';
import {
  buildEmergencyContextFromPrediction,
  composeEmergencyAlertPreview,
  createDefaultEmergencyAlertSettings,
  dispatchEmergencyAlert,
  fetchEmergencyAlertProviders,
  maskPhoneNumber,
} from './services/emergencyAlertService';
import {
  DailyDigestTriggerType,
  DailyNotificationSettings,
  EmailAnalysisRequest,
  EmergencyAlertChannel,
  EmergencyAlertLog,
  EmergencyAlertProviderStatus,
  EmergencyAlertSettings,
  EmergencyDetectionContext,
  NotificationLogEntry,
  PredictionResult,
  ThreatReportCategory,
  ThreatReportRecord,
  ThreatReportStatus,
} from './types';
import { analyzeEmail, runSpamAnalysis } from './services/spamAnalysisService';
import { SAMPLE_EMAILS } from './data/sampleEmails';
import {
  auth,
  signInWithGoogle,
  connectGmailForNotifications,
  getGmailAccessToken,
  clearGmailAccessToken,
  signOutUser,
  formatAuthErrorMessage,
  ensureUserProfile,
  subscribeToUserAnalyses,
  subscribeToNotificationSettings,
  saveNotificationSettings,
  subscribeToNotificationLogs,
  saveNotificationLog,
  saveAnalysisToFirestore,
  saveBulkAnalysesToFirestore,
  updateAnalysisOverrideInFirestore,
  deleteAnalysisFromFirestore,
  clearAllAnalysesInFirestore,
  seedInitialAnalysesInFirestore,
  subscribeToThreatReports,
  submitThreatReportToFirestore,
  moderateThreatReportInFirestore,
  deleteThreatReportFromFirestore,
  subscribeToEmergencyAlertSettings,
  saveEmergencyAlertSettings,
  subscribeToEmergencyAlertLogs,
  createEmergencyAlertLog,
  updateEmergencyAlertLogStatus,
  deleteEmergencyAlertLog,
  clearEmergencyAlertLogs,
} from './firebase';

function buildInitialSampleAnalyses(): PredictionResult[] {
  const now = Date.now();
  const dayMs = 24 * 60 * 60 * 1000;

  return [
    {
      ...runSpamAnalysis(
        {
          subject: SAMPLE_EMAILS[0].subject,
          sender: SAMPLE_EMAILS[0].sender,
          body: SAMPLE_EMAILS[0].body,
          rawHeaders: SAMPLE_EMAILS[0].rawHeaders,
        },
        0.45
      ),
      id: 'seed-hist-1',
      timestamp: new Date(now - 25 * dayMs).toISOString(),
    },
    {
      ...runSpamAnalysis(
        {
          subject: SAMPLE_EMAILS[3].subject,
          sender: SAMPLE_EMAILS[3].sender,
          body: SAMPLE_EMAILS[3].body,
          rawHeaders: SAMPLE_EMAILS[3].rawHeaders,
        },
        0.45
      ),
      id: 'seed-hist-2',
      timestamp: new Date(now - 21 * dayMs).toISOString(),
    },
    {
      ...runSpamAnalysis(
        {
          subject: SAMPLE_EMAILS[1].subject,
          sender: SAMPLE_EMAILS[1].sender,
          body: SAMPLE_EMAILS[1].body,
          rawHeaders: SAMPLE_EMAILS[1].rawHeaders,
        },
        0.45
      ),
      id: 'seed-hist-3',
      timestamp: new Date(now - 16 * dayMs).toISOString(),
    },
    {
      ...runSpamAnalysis(
        {
          subject: SAMPLE_EMAILS[4].subject,
          sender: SAMPLE_EMAILS[4].sender,
          body: SAMPLE_EMAILS[4].body,
          rawHeaders: SAMPLE_EMAILS[4].rawHeaders,
        },
        0.45
      ),
      id: 'seed-hist-4',
      timestamp: new Date(now - 12 * dayMs).toISOString(),
    },
    {
      ...runSpamAnalysis(
        {
          subject: SAMPLE_EMAILS[2].subject,
          sender: SAMPLE_EMAILS[2].sender,
          body: SAMPLE_EMAILS[2].body,
          rawHeaders: SAMPLE_EMAILS[2].rawHeaders,
        },
        0.45
      ),
      id: 'seed-hist-5',
      timestamp: new Date(now - 8 * dayMs).toISOString(),
    },
    {
      ...runSpamAnalysis(
        {
          subject: SAMPLE_EMAILS[5].subject,
          sender: SAMPLE_EMAILS[5].sender,
          body: SAMPLE_EMAILS[5].body,
          rawHeaders: SAMPLE_EMAILS[5].rawHeaders,
        },
        0.45
      ),
      id: 'seed-hist-6',
      timestamp: new Date(now - 4 * dayMs).toISOString(),
    },
    {
      ...runSpamAnalysis(
        {
          subject: SAMPLE_EMAILS[0].subject,
          sender: SAMPLE_EMAILS[0].sender,
          body: SAMPLE_EMAILS[0].body,
        },
        0.45
      ),
      id: 'seed-hist-7',
      timestamp: new Date(now - 1 * dayMs).toISOString(),
    },
    {
      ...runSpamAnalysis(
        {
          subject: SAMPLE_EMAILS[3].subject,
          sender: SAMPLE_EMAILS[3].sender,
          body: SAMPLE_EMAILS[3].body,
        },
        0.45
      ),
      id: 'seed-hist-8',
      timestamp: new Date(now).toISOString(),
    },
  ];
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('dashboard');
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    try {
      return window.localStorage.getItem('cybershield_theme') === 'light' ? 'light' : 'dark';
    } catch {
      return 'dark';
    }
  });
  const [user, setUser] = useState<User | null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [isSigningIn, setIsSigningIn] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [history, setHistory] = useState<PredictionResult[]>([]);
  const [threatReports, setThreatReports] = useState<ThreatReportRecord[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [currentResult, setCurrentResult] = useState<PredictionResult | null>(null);
  const [latestUrlScan, setLatestUrlScan] = useState<UrlAnalysisResult | null>(null);
  const [aiPrefillPrompt, setAiPrefillPrompt] = useState<string | null>(null);
  const [reportPrefill, setReportPrefill] = useState<{
    reportType: ThreatReportCategory;
    targetValue: string;
    subjectOrTitle: string;
  } | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [threshold, setThreshold] = useState<number>(0.45);
  const [pendingUrlForAnalyzer, setPendingUrlForAnalyzer] = useState<string | null>(null);
  const [pendingQrPayload, setPendingQrPayload] = useState<string | null>(null);
  const [pendingSmsForScanner, setPendingSmsForScanner] = useState<{
    sender: string;
    body: string;
  } | null>(null);
  const [dismissedPhishingCount, setDismissedPhishingCount] = useState<number | null>(null);
  const [toast, setToast] = useState<ToastNotification | null>(null);
  const [asyncError, setAsyncError] = useState<Error | null>(null);

  // Recurring Daily Notification state
  const [notificationSettings, setNotificationSettings] =
    useState<DailyNotificationSettings | null>(null);
  const [notificationLogs, setNotificationLogs] = useState<NotificationLogEntry[]>([]);
  const [hasGmailToken, setHasGmailToken] = useState<boolean>(() =>
    Boolean(getGmailAccessToken())
  );
  const [isConnectingGmail, setIsConnectingGmail] = useState(false);
  const [isSendingDigest, setIsSendingDigest] = useState(false);
  const [digestSendError, setDigestSendError] = useState<string | null>(null);
  const [digestModalState, setDigestModalState] = useState<{
    isOpen: boolean;
    triggerType: DailyDigestTriggerType;
  }>({ isOpen: false, triggerType: 'manual_now' });
  const [scheduleTick, setScheduleTick] = useState<number>(() => Date.now());
  const dueToastDateRef = useRef<string | null>(null);

  // Emergency Contact & Email Alert state
  const [emergencySettings, setEmergencySettings] =
    useState<EmergencyAlertSettings | null>(null);
  const [emergencyLogs, setEmergencyLogs] = useState<EmergencyAlertLog[]>([]);
  const [emergencyProviders, setEmergencyProviders] =
    useState<EmergencyAlertProviderStatus | null>(null);
  const [emergencyModalState, setEmergencyModalState] = useState<{
    isOpen: boolean;
    detection: EmergencyDetectionContext | null;
    initialChannel: EmergencyAlertChannel;
    pendingLogId: string | null;
    isSending: boolean;
    lastOutcome: {
      log: EmergencyAlertLog;
      mobileSmsLaunchUri?: string;
    } | null;
  }>({
    isOpen: false,
    detection: null,
    initialChannel: 'email',
    pendingLogId: null,
    isSending: false,
    lastOutcome: null,
  });

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    try {
      window.localStorage.setItem('cybershield_theme', theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  const handleToggleTheme = () => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  };

  const pendingReportCount = useMemo(
    () => threatReports.filter((r) => r.status === 'pending_review').length,
    [threatReports]
  );

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => {
      setToast((curr) => (curr?.id === toast.id ? null : curr));
    }, 4500);
    return () => window.clearTimeout(timer);
  }, [toast]);

  // Recurring 60-second schedule evaluator while user is signed in
  useEffect(() => {
    if (!user) return;
    const interval = window.setInterval(() => {
      setScheduleTick(Date.now());
    }, 60_000);
    return () => window.clearInterval(interval);
  }, [user]);

  const handleDownloadSuccess = (info: {
    format: 'CSV' | 'JSON' | 'PDF';
    filename: string;
    recordCount: number;
  }) => {
    setToast({
      id: `toast-${Date.now()}`,
      title: `${info.format} Export Downloaded`,
      description: `Successfully generated "${info.filename}" (${info.recordCount} ${
        info.recordCount === 1 ? 'record' : 'records'
      }).`,
    });
  };

  const phishing24hCount = useMemo(
    () => evaluateThreatAlerts(history).phishing24h.length,
    [history]
  );

  const activeNotificationSettings = useMemo(() => {
    if (notificationSettings) return notificationSettings;
    if (!user) return null;
    return createDefaultNotificationSettings(user.uid, user.email);
  }, [notificationSettings, user]);

  const activeEmergencySettings = useMemo(() => {
    if (emergencySettings) return emergencySettings;
    if (!user) return null;
    return createDefaultEmergencyAlertSettings(user.uid);
  }, [emergencySettings, user]);

  const digestEvaluation = useMemo(() => {
    if (!activeNotificationSettings) return null;
    return evaluateDailyDigestTrigger(
      history,
      activeNotificationSettings,
      new Date(scheduleTick)
    );
  }, [history, activeNotificationSettings, scheduleTick]);

  const composedDigestEmail = useMemo(() => {
    if (!activeNotificationSettings || !digestEvaluation) return null;
    return composeDailyDigestEmail({
      recipientEmail: activeNotificationSettings.recipientEmail || user?.email || '',
      userName: user?.displayName,
      evaluation: digestEvaluation,
      triggerType: digestModalState.triggerType,
      now: new Date(scheduleTick),
    });
  }, [
    activeNotificationSettings,
    digestEvaluation,
    digestModalState.triggerType,
    scheduleTick,
    user?.displayName,
    user?.email,
  ]);

  // Notify once per calendar day when recurring schedule detects due high-threat summary
  useEffect(() => {
    if (
      !user ||
      !digestEvaluation ||
      !digestEvaluation.isDueToday ||
      historyLoading
    ) {
      return;
    }
    if (dueToastDateRef.current === digestEvaluation.todayDateKey) {
      return;
    }
    dueToastDateRef.current = digestEvaluation.todayDateKey;
    setToast({
      id: `digest-due-${digestEvaluation.todayDateKey}`,
      title: 'Daily Threat Digest Ready',
      description: `High-threat spam activity detected (${digestEvaluation.highThreat24hCount} high-risk / ${digestEvaluation.summary.phishing24h.length} phishing). Review & send your daily summary email.`,
    });
  }, [user, digestEvaluation, historyLoading]);

  // Propagate async Firestore errors to React ErrorBoundary
  if (asyncError) {
    throw asyncError;
  }

  // Firebase Auth listener + per-user Firestore real-time subscriptions
  useEffect(() => {
    let unsubscribeHistory: (() => void) | null = null;
    let unsubscribeNotifSettings: (() => void) | null = null;
    let unsubscribeNotifLogs: (() => void) | null = null;
    let unsubscribeThreatReports: (() => void) | null = null;
    let unsubscribeEmergencySettings: (() => void) | null = null;
    let unsubscribeEmergencyLogs: (() => void) | null = null;
    let isMounted = true;

    const cleanupSubscriptions = () => {
      if (unsubscribeHistory) {
        unsubscribeHistory();
        unsubscribeHistory = null;
      }
      if (unsubscribeNotifSettings) {
        unsubscribeNotifSettings();
        unsubscribeNotifSettings = null;
      }
      if (unsubscribeNotifLogs) {
        unsubscribeNotifLogs();
        unsubscribeNotifLogs = null;
      }
      if (unsubscribeThreatReports) {
        unsubscribeThreatReports();
        unsubscribeThreatReports = null;
      }
      if (unsubscribeEmergencySettings) {
        unsubscribeEmergencySettings();
        unsubscribeEmergencySettings = null;
      }
      if (unsubscribeEmergencyLogs) {
        unsubscribeEmergencyLogs();
        unsubscribeEmergencyLogs = null;
      }
    };

    const unsubscribeAuth = onAuthStateChanged(auth, async (firebaseUser) => {
      cleanupSubscriptions();

      if (!isMounted) return;

      if (!firebaseUser) {
        clearGmailAccessToken();
        setHasGmailToken(false);
        setUser(null);
        setHistory([]);
        setThreatReports([]);
        setNotificationSettings(null);
        setNotificationLogs([]);
        setEmergencySettings(null);
        setEmergencyLogs([]);
        setEmergencyProviders(null);
        setEmergencyModalState({
          isOpen: false,
          detection: null,
          initialChannel: 'email',
          pendingLogId: null,
          isSending: false,
          lastOutcome: null,
        });
        setCurrentResult(null);
        setLatestUrlScan(null);
        setDigestModalState({ isOpen: false, triggerType: 'manual_now' });
        setDigestSendError(null);
        setIsSigningIn(false);
        setHistoryLoading(false);
        setAuthLoading(false);
        return;
      }

      setUser(firebaseUser);
      setHasGmailToken(Boolean(getGmailAccessToken()));
      setAuthError(null);
      setAuthLoading(false);
      setHistoryLoading(true);

      try {
        const isNewProfile = await ensureUserProfile(firebaseUser);
        if (!isMounted) return;

        if (isNewProfile) {
          await seedInitialAnalysesInFirestore(
            firebaseUser.uid,
            buildInitialSampleAnalyses()
          );
        }

        if (!isMounted) return;

        void fetchEmergencyAlertProviders()
          .then((status) => {
            if (isMounted) setEmergencyProviders(status);
          })
          .catch(() => {
            // Non-blocking provider status probe
          });

        unsubscribeHistory = subscribeToUserAnalyses(
          firebaseUser.uid,
          (records) => {
            if (!isMounted) return;
            setHistory(records);
            setHistoryLoading(false);
            setCurrentResult((prev) => {
              if (!prev) return records[0] || null;
              return records.find((r) => r.id === prev.id) || prev;
            });
          },
          (err) => {
            if (isMounted) setAsyncError(err);
          }
        );

        unsubscribeNotifSettings = subscribeToNotificationSettings(
          firebaseUser.uid,
          firebaseUser.email,
          (settings) => {
            if (!isMounted) return;
            setNotificationSettings(settings);
          },
          (err) => {
            if (isMounted) setAsyncError(err);
          }
        );

        unsubscribeNotifLogs = subscribeToNotificationLogs(
          firebaseUser.uid,
          (logs) => {
            if (!isMounted) return;
            setNotificationLogs(logs);
          },
          (err) => {
            if (isMounted) setAsyncError(err);
          }
        );

        unsubscribeThreatReports = subscribeToThreatReports(
          firebaseUser.uid,
          (reports) => {
            if (!isMounted) return;
            setThreatReports(reports);
          },
          (err) => {
            if (isMounted) setAsyncError(err);
          }
        );

        unsubscribeEmergencySettings = subscribeToEmergencyAlertSettings(
          firebaseUser.uid,
          (settings) => {
            if (!isMounted) return;
            setEmergencySettings(settings);
          },
          (err) => {
            if (isMounted) setAsyncError(err);
          }
        );

        unsubscribeEmergencyLogs = subscribeToEmergencyAlertLogs(
          firebaseUser.uid,
          (logs) => {
            if (!isMounted) return;
            setEmergencyLogs(logs);
          },
          (err) => {
            if (isMounted) setAsyncError(err);
          }
        );
      } catch (err) {
        if (isMounted) {
          setHistoryLoading(false);
          setAsyncError(err instanceof Error ? err : new Error(String(err)));
        }
      }
    });

    return () => {
      isMounted = false;
      unsubscribeAuth();
      cleanupSubscriptions();
    };
  }, []);

  const handleSignIn = async () => {
    if (isSigningIn) return;
    setAuthError(null);
    setIsSigningIn(true);
    try {
      await signInWithGoogle();
      setHasGmailToken(Boolean(getGmailAccessToken()));
    } catch (err: unknown) {
      const friendly = formatAuthErrorMessage(err);
      if (friendly) {
        setAuthError(friendly);
      }
    } finally {
      setIsSigningIn(false);
    }
  };

  const handleSignOut = async () => {
    setAuthError(null);
    try {
      await signOutUser();
      setHasGmailToken(false);
      setPendingUrlForAnalyzer(null);
      setPendingQrPayload(null);
      setPendingSmsForScanner(null);
      setLatestUrlScan(null);
      setAiPrefillPrompt(null);
      setReportPrefill(null);
      setActiveTab('dashboard');
    } catch (err: unknown) {
      setAuthError(
        formatAuthErrorMessage(err) || 'Failed to sign out. Please try again.'
      );
    }
  };

  const handleConnectGmail = async () => {
    if (isConnectingGmail) return;
    setDigestSendError(null);
    setIsConnectingGmail(true);
    try {
      await connectGmailForNotifications();
      setHasGmailToken(Boolean(getGmailAccessToken()));
      setToast({
        id: `gmail-connected-${Date.now()}`,
        title: 'Gmail Connected',
        description: 'Daily high-threat email alerts are authorized for this session.',
      });
    } catch (err: unknown) {
      const friendly = formatAuthErrorMessage(err);
      if (friendly) {
        setDigestSendError(friendly);
      }
    } finally {
      setIsConnectingGmail(false);
    }
  };

  const handleUpdateNotificationSettings = async (
    nextSettings: DailyNotificationSettings
  ) => {
    if (!user) return;
    try {
      await saveNotificationSettings(user.uid, nextSettings);
    } catch (err) {
      setAsyncError(err instanceof Error ? err : new Error(String(err)));
    }
  };

  const handleOpenDigestSendModal = (triggerType: DailyDigestTriggerType) => {
    setDigestSendError(null);
    setScheduleTick(Date.now());
    setDigestModalState({ isOpen: true, triggerType });
  };

  const handleSkipDigestToday = async () => {
    if (!user || !activeNotificationSettings || !digestEvaluation) return;
    await handleUpdateNotificationSettings({
      ...activeNotificationSettings,
      skippedDateKey: digestEvaluation.todayDateKey,
    });
    setDigestModalState((prev) => ({ ...prev, isOpen: false }));
    setToast({
      id: `digest-skipped-${Date.now()}`,
      title: 'Daily Digest Skipped for Today',
      description: 'You will not be prompted again until tomorrow if high-threat activity persists.',
    });
  };

  const handleConfirmSendDigest = async () => {
    if (
      !user ||
      !activeNotificationSettings ||
      !digestEvaluation ||
      !composedDigestEmail
    ) {
      return;
    }

    const token = getGmailAccessToken();
    if (!token) {
      setHasGmailToken(false);
      setDigestSendError('Please connect your Gmail account before sending.');
      return;
    }

    const recipient = (activeNotificationSettings.recipientEmail || user.email || '').trim();
    if (!recipient) {
      setDigestSendError('Please enter a valid recipient email address.');
      return;
    }

    setDigestSendError(null);
    setIsSendingDigest(true);
    try {
      const { messageId } = await sendGmailDigestEmail({
        accessToken: token,
        recipientEmail: recipient,
        subject: composedDigestEmail.subject,
        textBody: composedDigestEmail.textBody,
        htmlBody: composedDigestEmail.htmlBody,
      });

      const sentAt = new Date().toISOString();
      await saveNotificationLog(user.uid, {
        sentAt,
        dateKey: digestEvaluation.todayDateKey,
        recipientEmail: recipient,
        subject: composedDigestEmail.subject,
        alertLevel: digestEvaluation.summary.alertLevel,
        highThreatCount: composedDigestEmail.highThreatCount,
        phishing24hCount: composedDigestEmail.phishing24hCount,
        peakSpamScore: composedDigestEmail.peakSpamScore,
        triggerType: digestModalState.triggerType,
        gmailMessageId: messageId,
      });

      await saveNotificationSettings(user.uid, {
        ...activeNotificationSettings,
        recipientEmail: recipient,
        lastSentAt: sentAt,
        lastSentDateKey: digestEvaluation.todayDateKey,
        skippedDateKey: '',
      });

      setDigestModalState((prev) => ({ ...prev, isOpen: false }));
      setToast({
        id: `digest-sent-${Date.now()}`,
        title: 'Daily Threat Digest Sent',
        description: `Sent high-threat summary to ${recipient}.`,
      });
    } catch (err: unknown) {
      if (err instanceof GmailAuthError) {
        clearGmailAccessToken();
        setHasGmailToken(false);
        setDigestSendError(err.message);
      } else {
        setDigestSendError(
          err instanceof Error ? err.message : 'Failed to send summary email.'
        );
      }
    } finally {
      setIsSendingDigest(false);
    }
  };

  // Emergency Contact & Email Alerts handlers (Manual-first, auto only if explicitly enabled)
  const handleSaveEmergencySettings = async (next: EmergencyAlertSettings) => {
    if (!user) return;
    await saveEmergencyAlertSettings(user.uid, next);
  };

  const handleOpenEmergencyAlertModal = async (
    detection: EmergencyDetectionContext,
    initialChannel: EmergencyAlertChannel
  ) => {
    if (!user || !activeEmergencySettings) return;
    const preview = composeEmergencyAlertPreview(detection, activeEmergencySettings);
    const wantsSms =
      initialChannel === 'emergency_contact' || initialChannel === 'both';
    const wantsEmail = initialChannel === 'email' || initialChannel === 'both';

    let pendingLogId: string | null = null;
    try {
      const created = await createEmergencyAlertLog(user.uid, {
        createdAtIso: new Date().toISOString(),
        detectionId: detection.detectionId,
        channelType: detection.channelType,
        senderOrCaller: detection.senderOrCaller,
        detectionResult: detection.detectionResult,
        confidenceScore: detection.confidenceScore,
        spamScore: detection.spamScore,
        reason: detection.reason,
        requestedChannels: initialChannel,
        smsStatus: wantsSms ? 'awaiting_confirmation' : 'not_requested',
        smsTargetMasked: activeEmergencySettings.contactPhoneVerified
          ? maskPhoneNumber(activeEmergencySettings.contactPhone)
          : '',
        smsError: '',
        emailStatus: wantsEmail ? 'awaiting_confirmation' : 'not_requested',
        emailTarget: activeEmergencySettings.alertEmailVerified
          ? activeEmergencySettings.alertEmail
          : '',
        emailError: '',
        emailSubject: preview.subject,
        triggeredBy: 'manual',
      });
      pendingLogId = created.id;
    } catch {
      // Non-blocking audit draft
    }

    setEmergencyModalState({
      isOpen: true,
      detection,
      initialChannel,
      pendingLogId,
      isSending: false,
      lastOutcome: null,
    });
  };

  const handleConfirmSendEmergencyAlert = async (params: {
    channels: EmergencyAlertChannel;
    customSubject: string;
    customTextBody: string;
  }) => {
    if (!user || !activeEmergencySettings || !emergencyModalState.detection) return;
    const detection = emergencyModalState.detection;
    const wantsSms =
      params.channels === 'emergency_contact' || params.channels === 'both';
    const wantsEmail =
      params.channels === 'email' || params.channels === 'both';

    setEmergencyModalState((prev) => ({ ...prev, isSending: true }));
    try {
      const dispatchRes = await dispatchEmergencyAlert({
        channels: params.channels,
        detection,
        settings: activeEmergencySettings,
        customEmailSubject: params.customSubject,
        customEmailTextBody: params.customTextBody,
      });

      const nextSmsStatus = wantsSms ? dispatchRes.smsStatus : 'not_requested';
      const nextEmailStatus = wantsEmail ? dispatchRes.emailStatus : 'not_requested';

      let finalLog: EmergencyAlertLog;
      if (emergencyModalState.pendingLogId) {
        await updateEmergencyAlertLogStatus(user.uid, emergencyModalState.pendingLogId, {
          smsStatus: nextSmsStatus,
          smsError: dispatchRes.smsError,
          emailStatus: nextEmailStatus,
          emailError: dispatchRes.emailError,
          emailSubject: params.customSubject,
        });
        finalLog = {
          id: emergencyModalState.pendingLogId,
          userId: user.uid,
          createdAtIso: new Date().toISOString(),
          detectionId: detection.detectionId,
          channelType: detection.channelType,
          senderOrCaller: detection.senderOrCaller,
          detectionResult: detection.detectionResult,
          confidenceScore: detection.confidenceScore,
          spamScore: detection.spamScore,
          reason: detection.reason,
          requestedChannels: params.channels,
          smsStatus: nextSmsStatus,
          smsTargetMasked: activeEmergencySettings.contactPhoneVerified
            ? maskPhoneNumber(activeEmergencySettings.contactPhone)
            : '',
          smsError: dispatchRes.smsError,
          emailStatus: nextEmailStatus,
          emailTarget: activeEmergencySettings.alertEmailVerified
            ? activeEmergencySettings.alertEmail
            : '',
          emailError: dispatchRes.emailError,
          emailSubject: params.customSubject,
          triggeredBy: 'manual',
        };
      } else {
        finalLog = await createEmergencyAlertLog(user.uid, {
          createdAtIso: new Date().toISOString(),
          detectionId: detection.detectionId,
          channelType: detection.channelType,
          senderOrCaller: detection.senderOrCaller,
          detectionResult: detection.detectionResult,
          confidenceScore: detection.confidenceScore,
          spamScore: detection.spamScore,
          reason: detection.reason,
          requestedChannels: params.channels,
          smsStatus: nextSmsStatus,
          smsTargetMasked: activeEmergencySettings.contactPhoneVerified
            ? maskPhoneNumber(activeEmergencySettings.contactPhone)
            : '',
          smsError: dispatchRes.smsError,
          emailStatus: nextEmailStatus,
          emailTarget: activeEmergencySettings.alertEmailVerified
            ? activeEmergencySettings.alertEmail
            : '',
          emailError: dispatchRes.emailError,
          emailSubject: params.customSubject,
          triggeredBy: 'manual',
        });
      }

      setEmergencyModalState((prev) => ({
        ...prev,
        isSending: false,
        lastOutcome: {
          log: finalLog,
          mobileSmsLaunchUri: dispatchRes.mobileSmsLaunchUri || undefined,
        },
      }));
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to deliver emergency alert.';
      if (emergencyModalState.pendingLogId) {
        await updateEmergencyAlertLogStatus(user.uid, emergencyModalState.pendingLogId, {
          smsStatus: wantsSms ? 'failed' : 'not_requested',
          smsError: wantsSms ? msg : '',
          emailStatus: wantsEmail ? 'failed' : 'not_requested',
          emailError: wantsEmail ? msg : '',
          emailSubject: params.customSubject,
        }).catch(() => {});
      }
      setEmergencyModalState((prev) => ({
        ...prev,
        isSending: false,
        lastOutcome: {
          log: {
            id: prev.pendingLogId || `err-${Date.now()}`,
            userId: user.uid,
            createdAtIso: new Date().toISOString(),
            detectionId: detection.detectionId,
            channelType: detection.channelType,
            senderOrCaller: detection.senderOrCaller,
            detectionResult: detection.detectionResult,
            confidenceScore: detection.confidenceScore,
            spamScore: detection.spamScore,
            reason: detection.reason,
            requestedChannels: params.channels,
            smsStatus: wantsSms ? 'failed' : 'not_requested',
            smsTargetMasked: activeEmergencySettings.contactPhoneVerified
              ? maskPhoneNumber(activeEmergencySettings.contactPhone)
              : '',
            smsError: wantsSms ? msg : '',
            emailStatus: wantsEmail ? 'failed' : 'not_requested',
            emailTarget: activeEmergencySettings.alertEmailVerified
              ? activeEmergencySettings.alertEmail
              : '',
            emailError: wantsEmail ? msg : '',
            emailSubject: params.customSubject,
            triggeredBy: 'manual',
          },
        },
      }));
    }
  };

  const maybeTriggerOptInAutoAlert = async (prediction: PredictionResult) => {
    if (!user || !activeEmergencySettings) return;
    // Strict safety rule: never send automatically unless explicitly enabled by user
    if (
      !activeEmergencySettings.alertsEnabled ||
      !activeEmergencySettings.autoAlertEnabled ||
      prediction.prediction !== 'SPAM' ||
      prediction.confidence < activeEmergencySettings.autoAlertMinConfidence
    ) {
      return;
    }

    const chosenChannel: EmergencyAlertChannel =
      activeEmergencySettings.defaultAlertChannel === 'ask_each_time'
        ? activeEmergencySettings.alertEmailVerified
          ? 'email'
          : 'emergency_contact'
        : activeEmergencySettings.defaultAlertChannel;

    const wantsSms =
      chosenChannel === 'emergency_contact' || chosenChannel === 'both';
    const wantsEmail = chosenChannel === 'email' || chosenChannel === 'both';

    if (wantsSms && !activeEmergencySettings.contactPhoneVerified) return;
    if (wantsEmail && !activeEmergencySettings.alertEmailVerified) return;

    const detection = buildEmergencyContextFromPrediction(prediction);
    const preview = composeEmergencyAlertPreview(detection, activeEmergencySettings);
    try {
      const res = await dispatchEmergencyAlert({
        channels: chosenChannel,
        detection,
        settings: activeEmergencySettings,
        customEmailSubject: preview.subject,
        customEmailTextBody: preview.textBody,
      });
      await createEmergencyAlertLog(user.uid, {
        createdAtIso: new Date().toISOString(),
        detectionId: detection.detectionId,
        channelType: detection.channelType,
        senderOrCaller: detection.senderOrCaller,
        detectionResult: detection.detectionResult,
        confidenceScore: detection.confidenceScore,
        spamScore: detection.spamScore,
        reason: detection.reason,
        requestedChannels: chosenChannel,
        smsStatus: wantsSms ? res.smsStatus : 'not_requested',
        smsTargetMasked: activeEmergencySettings.contactPhoneVerified
          ? maskPhoneNumber(activeEmergencySettings.contactPhone)
          : '',
        smsError: res.smsError,
        emailStatus: wantsEmail ? res.emailStatus : 'not_requested',
        emailTarget: activeEmergencySettings.alertEmailVerified
          ? activeEmergencySettings.alertEmail
          : '',
        emailError: res.emailError,
        emailSubject: preview.subject,
        triggeredBy: 'auto_enabled',
      });
      setToast({
        id: `auto-alert-${Date.now()}`,
        title: 'Auto-Alert Triggered (User Opt-In Active)',
        description: `High-confidence threat (${prediction.confidence}%) processed via ${chosenChannel.replace('_', ' ')}.`,
      });
    } catch {
      // Do not break primary email scan UX on optional auto-alert error
    }
  };

  // Perform Analysis and persist to Firestore
  const handleAnalyze = async (
    request: EmailAnalysisRequest,
    customThreshold?: number
  ) => {
    if (!user) return;
    const activeThreshold = customThreshold !== undefined ? customThreshold : threshold;
    setIsLoading(true);
    try {
      const result = await analyzeEmail(request, activeThreshold);
      const saved = await saveAnalysisToFirestore(user.uid, result);
      setCurrentResult(saved);
      void maybeTriggerOptInAutoAlert(saved);
    } catch (err) {
      setAsyncError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      setIsLoading(false);
    }
  };

  // Persist URL Analyzer / QR Scanner predictions to Firestore
  const handleSaveExternalPrediction = async (prediction: PredictionResult) => {
    if (!user) return;
    try {
      const saved = await saveAnalysisToFirestore(user.uid, prediction);
      setCurrentResult(saved);
    } catch (err) {
      setAsyncError(err instanceof Error ? err : new Error(String(err)));
      throw err;
    }
  };

  // Persist Bulk Scan batches to Firestore
  const handleSaveBulkToHistory = async (items: PredictionResult[]) => {
    if (!user || items.length === 0) return;
    try {
      const count = await saveBulkAnalysesToFirestore(user.uid, items);
      setToast({
        id: `bulk-saved-${Date.now()}`,
        title: 'Bulk Batch Saved',
        description: `Saved ${count} bulk scan ${count === 1 ? 'record' : 'records'} to your scan history.`,
      });
    } catch (err) {
      setAsyncError(err instanceof Error ? err : new Error(String(err)));
      throw err;
    }
  };

  // Threat Reporting & Moderation handlers
  const handleSubmitThreatReport = async (input: {
    reportType: ThreatReportCategory;
    targetValue: string;
    subjectOrTitle: string;
    description: string;
  }) => {
    if (!user) return;
    await submitThreatReportToFirestore(user.uid, input);
    setToast({
      id: `report-submitted-${Date.now()}`,
      title: 'Threat Report Submitted',
      description: 'Added to the moderation queue with automatic heuristic validation.',
    });
  };

  const handleModerateThreatReport = async (id: string, status: ThreatReportStatus) => {
    if (!user) return;
    await moderateThreatReportInFirestore(user.uid, id, status);
  };

  const handleDeleteThreatReport = async (id: string) => {
    if (!user) return;
    await deleteThreatReportFromFirestore(user.uid, id);
  };

  // Clear History
  const handleClearHistory = async () => {
    if (!user) return;
    try {
      await clearAllAnalysesInFirestore(
        user.uid,
        history.map((item) => item.id)
      );
      setCurrentResult(null);
    } catch (err) {
      setAsyncError(err instanceof Error ? err : new Error(String(err)));
    }
  };

  // Select a historical item to view
  const handleSelectPrediction = (prediction: PredictionResult) => {
    const subject = prediction.inputSnapshot?.subject || '';
    const isQrRecord = prediction.id.startsWith('qr-') || subject.startsWith('QR Scan');
    const isUrlRecord =
      prediction.id.startsWith('url-') ||
      prediction.id.startsWith('bulk-url-') ||
      subject.startsWith('URL Scan:') ||
      subject.startsWith('Bulk URL:');

    if (isUrlRecord || (isQrRecord && /^https?:\/\//i.test(prediction.inputSnapshot?.body?.trim() || ''))) {
      const urlMatch =
        prediction.inputSnapshot?.body?.match(/https?:\/\/[^\s"'<>]+/i)?.[0] ||
        subject.replace(/^(URL Scan:|Bulk URL:)\s*/i, '').trim();
      if (urlMatch) {
        setPendingUrlForAnalyzer(urlMatch);
        setActiveTab('url');
        return;
      }
    }

    if (isQrRecord) {
      setPendingQrPayload(prediction.inputSnapshot?.body || '');
      setActiveTab('qr');
      return;
    }

    const isSmsRecord = prediction.id.startsWith('sms-') || subject.startsWith('SMS Scan:');
    if (isSmsRecord) {
      setPendingSmsForScanner({
        sender: prediction.inputSnapshot?.sender || 'Unknown Sender',
        body: prediction.inputSnapshot?.body || '',
      });
      setActiveTab('sms');
      return;
    }

    setCurrentResult(prediction);
    setActiveTab('detector');
  };

  const handleRevisitQrScan = (prediction: PredictionResult) => {
    setPendingQrPayload(prediction.inputSnapshot?.body || '');
    setActiveTab('qr');
  };

  // Cross-view callbacks
  const handleInspectUrl = (url: string) => {
    setPendingUrlForAnalyzer(url);
    setActiveTab('url');
  };

  const handleAskAiAboutEmail = (prediction: PredictionResult) => {
    setCurrentResult(prediction);
    setLatestUrlScan(null);
    setAiPrefillPrompt(
      `Explain why "${prediction.inputSnapshot.subject}" was classified as ${
        prediction.scanClassification || prediction.prediction
      } (${prediction.spamScore}% threat score), highlight the top URL/header/impersonation signals, and suggest next steps.`
    );
    setActiveTab('assistant');
  };

  const handleAskAiAboutUrl = (urlResult: UrlAnalysisResult) => {
    setLatestUrlScan(urlResult);
    setAiPrefillPrompt(
      `Explain why "${urlResult.components.normalizedUrl}" was classified as ${urlResult.verdict} (${urlResult.riskScore}% risk score) and how to safely verify or handle it.`
    );
    setActiveTab('assistant');
  };

  const handleReportEmailThreat = (prediction: PredictionResult) => {
    const isPhishing =
      prediction.scanClassification === 'Phishing' ||
      prediction.category.toLowerCase().includes('phish');
    setReportPrefill({
      reportType: isPhishing ? 'phishing_email' : 'spam_email',
      targetValue: `${prediction.inputSnapshot.sender}\n${prediction.inputSnapshot.snippet}`,
      subjectOrTitle: prediction.inputSnapshot.subject,
    });
    setActiveTab('reports');
  };

  const handleReportUrlThreat = (urlResult: UrlAnalysisResult) => {
    setReportPrefill({
      reportType: urlResult.verdict === 'MALICIOUS' ? 'malicious_url' : 'suspicious_website',
      targetValue: urlResult.components.normalizedUrl,
      subjectOrTitle: `${urlResult.verdict} URL: ${urlResult.components.hostname}`,
    });
    setActiveTab('reports');
  };

  // Re-analyze a historical email through the detector
  const handleReanalyzePrediction = async (
    item: PredictionResult
  ): Promise<PredictionResult> => {
    if (!user) return item;
    const request: EmailAnalysisRequest = {
      subject: item.inputSnapshot.subject,
      sender: item.inputSnapshot.sender,
      body: item.inputSnapshot.body,
      rawHeaders: item.inputSnapshot.rawHeaders,
    };
    setIsLoading(true);
    try {
      const result = await analyzeEmail(request, threshold);
      const saved = await saveAnalysisToFirestore(user.uid, result);
      setCurrentResult(saved);
      return saved;
    } catch (err) {
      setAsyncError(err instanceof Error ? err : new Error(String(err)));
      throw err;
    } finally {
      setIsLoading(false);
    }
  };

  // Flag as misclassified (manually toggle SPAM <-> NOT_SPAM status)
  const handleToggleMisclassified = async (id: string) => {
    if (!user) return;
    const target = history.find((item) => item.id === id);
    if (!target) return;
    try {
      await updateAnalysisOverrideInFirestore(user.uid, target);
    } catch (err) {
      setAsyncError(err instanceof Error ? err : new Error(String(err)));
    }
  };

  // Delete a single history record
  const handleDeleteRecord = async (id: string) => {
    if (!user) return;
    try {
      await deleteAnalysisFromFirestore(user.uid, id);
      if (currentResult?.id === id) {
        setCurrentResult(history.find((item) => item.id !== id) || null);
      }
    } catch (err) {
      setAsyncError(err instanceof Error ? err : new Error(String(err)));
    }
  };

  return (
    <div
      className={`min-h-screen flex flex-col ${
        user ? 'lg:flex-row' : ''
      } bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 transition-colors`}
    >
      {/* Navigation Sidebar / Unauthenticated Header */}
      <Navbar
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        user={user}
        authLoading={authLoading}
        isSigningIn={isSigningIn}
        theme={theme}
        onToggleTheme={handleToggleTheme}
        onSignIn={handleSignIn}
        onSignOut={handleSignOut}
        pendingReportCount={pendingReportCount}
      />

      {/* Right Workspace Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        {user && !authLoading && (
          <header className="hidden lg:flex sticky top-0 z-20 h-16 px-8 items-center justify-between gap-4 bg-white/90 dark:bg-slate-900/90 backdrop-blur-md border-b border-slate-200 dark:border-slate-800">
            <div className="min-w-0">
              <h1 className="text-base font-bold text-slate-900 dark:text-white tracking-tight truncate">
                {TAB_TITLES[activeTab].title}
              </h1>
              <p className="text-xs text-slate-500 dark:text-slate-400 truncate">
                {TAB_TITLES[activeTab].subtitle}
              </p>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setActiveTab('url')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 transition-colors cursor-pointer"
              >
                <Link2 className="w-3.5 h-3.5 text-indigo-500" />
                <span>Scan URL</span>
              </button>
              <button
                type="button"
                onClick={() => setActiveTab('sms')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 transition-colors cursor-pointer"
              >
                <MessageSquare className="w-3.5 h-3.5 text-indigo-500" />
                <span>Scan SMS</span>
              </button>
              <button
                type="button"
                onClick={() => setActiveTab('detector')}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold shadow-xs transition-colors cursor-pointer"
              >
                <Mail className="w-3.5 h-3.5" />
                <span>Scan Email</span>
              </button>
            </div>
          </header>
        )}

        {/* Main Content Area */}
        <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6 sm:py-8">
          {authLoading ? (
            <div className="flex flex-col items-center justify-center py-24 text-slate-500 dark:text-slate-400 gap-3">
              <div className="w-8 h-8 border-2 border-indigo-200 dark:border-indigo-900 border-t-indigo-600 dark:border-t-indigo-400 rounded-full animate-spin" />
              <span className="text-xs font-medium">Checking account session...</span>
            </div>
          ) : !user ? (
            /* User Sign-In Gate */
            <div className="max-w-lg mx-auto my-8 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-sm overflow-hidden">
              <div className="p-6 sm:p-8 bg-gradient-to-br from-blue-50/80 via-indigo-50/70 to-slate-50 dark:from-slate-900 dark:via-indigo-950/40 dark:to-slate-900 border-b border-slate-200 dark:border-slate-800 text-center space-y-3">
                <div className="w-14 h-14 rounded-2xl bg-gradient-to-br from-blue-600 to-indigo-700 text-white mx-auto flex items-center justify-center shadow-sm">
                  <Shield className="w-7 h-7" />
                </div>
                <h1 className="text-2xl font-extrabold tracking-tight text-slate-900 dark:text-white">
                  Sign in to CyberShield Threat Platform
                </h1>
                <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                  Authenticate with Google to run AI-powered email, URL, QR, and bulk scans, track synced history, export PDF security briefings, and inspect threat telemetry.
                </p>
              </div>

              <div className="p-6 sm:p-8 space-y-6">
                <div className="space-y-3">
                  <div className="flex items-start gap-3 text-xs text-slate-600 dark:text-slate-300">
                    <div className="p-1.5 rounded-lg bg-blue-50 dark:bg-blue-950/60 text-blue-600 dark:text-blue-400 shrink-0">
                      <Mail className="w-4 h-4" />
                    </div>
                    <div>
                      <div className="font-semibold text-slate-900 dark:text-white">
                        Multi-Layer Threat Detection
                      </div>
                      <div>
                        Detect phishing, fake bank scams, OTP lures, impersonation, attachment risks, and malicious links.
                      </div>
                    </div>
                  </div>
                  <div className="flex items-start gap-3 text-xs text-slate-600 dark:text-slate-300">
                    <div className="p-1.5 rounded-lg bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 shrink-0">
                      <BarChart3 className="w-4 h-4" />
                    </div>
                    <div>
                      <div className="font-semibold text-slate-900 dark:text-white">
                        Explainable AI &amp; Security Dashboard
                      </div>
                      <div>
                        Inspect real-database metrics, threat intelligence lookups, and plain-language risk explanations.
                      </div>
                    </div>
                  </div>
                  <div className="flex items-start gap-3 text-xs text-slate-600 dark:text-slate-300">
                    <div className="p-1.5 rounded-lg bg-emerald-50 dark:bg-emerald-950/60 text-emerald-600 dark:text-emerald-400 shrink-0">
                      <Clock className="w-4 h-4" />
                    </div>
                    <div>
                      <div className="font-semibold text-slate-900 dark:text-white">
                        Synced History &amp; PDF Reports
                      </div>
                      <div>
                        Your scan records stay isolated to your account and export to CSV, JSON, or formatted PDF reports.
                      </div>
                    </div>
                  </div>
                </div>

                {authError && (
                  <div
                    role="alert"
                    className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/50 border border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-200 text-xs flex items-start justify-between gap-2"
                  >
                    <div className="flex items-start gap-2 min-w-0">
                      <AlertCircle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
                      <span className="leading-relaxed break-words">{authError}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setAuthError(null)}
                      className="p-0.5 text-rose-500 hover:text-rose-700 dark:hover:text-rose-300 rounded transition-colors shrink-0 cursor-pointer"
                      aria-label="Dismiss sign-in error"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                )}

                <button
                  type="button"
                  onClick={handleSignIn}
                  disabled={isSigningIn}
                  className="w-full py-3 px-4 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700 text-white font-semibold text-sm rounded-xl shadow-sm transition-all flex items-center justify-center gap-2.5 disabled:opacity-60 disabled:cursor-not-allowed cursor-pointer"
                >
                  {isSigningIn ? (
                    <>
                      <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                      <span>Signing in...</span>
                    </>
                  ) : (
                    <>
                      <span className="w-5 h-5 rounded-full bg-white flex items-center justify-center shrink-0">
                        <svg className="w-3.5 h-3.5" viewBox="0 0 48 48" aria-hidden="true">
                          <path
                            fill="#EA4335"
                            d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
                          />
                          <path
                            fill="#4285F4"
                            d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
                          />
                          <path
                            fill="#FBBC05"
                            d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
                          />
                          <path
                            fill="#34A853"
                            d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
                          />
                        </svg>
                      </span>
                      <span>Sign in with Google</span>
                    </>
                  )}
                </button>
              </div>
            </div>
          ) : historyLoading ? (
            <div className="flex flex-col items-center justify-center py-24 text-slate-500 dark:text-slate-400 gap-3">
              <div className="w-8 h-8 border-2 border-indigo-200 dark:border-indigo-900 border-t-indigo-600 dark:border-t-indigo-400 rounded-full animate-spin" />
              <span className="text-xs font-medium">Loading your analysis history...</span>
            </div>
          ) : (
            <>
              {digestEvaluation?.isDueToday && activeNotificationSettings && (
                <div className="mb-6 bg-indigo-50/90 dark:bg-indigo-950/40 border border-indigo-200 dark:border-indigo-800/70 rounded-xl p-4 sm:px-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="flex items-start gap-3 min-w-0">
                    <div className="w-9 h-9 rounded-lg bg-indigo-600 text-white flex items-center justify-center shrink-0">
                      <BellRing className="w-5 h-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-sm font-bold text-slate-900 dark:text-white">
                        Daily High-Threat Email Summary Ready
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-300 mt-0.5">
                        {digestEvaluation.triggerReason} Ready to send to{' '}
                        <span className="font-mono font-semibold text-slate-800 dark:text-slate-100">
                          {activeNotificationSettings.recipientEmail || user.email}
                        </span>
                        .
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0 self-end sm:self-center">
                    <button
                      type="button"
                      onClick={() => void handleSkipDigestToday()}
                      className="px-3 py-1.5 text-xs font-semibold text-slate-600 dark:text-slate-300 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                    >
                      Skip Today
                    </button>
                    <button
                      type="button"
                      onClick={() => handleOpenDigestSendModal('scheduled_daily')}
                      className="px-3.5 py-1.5 text-xs font-semibold text-white bg-indigo-600 hover:bg-indigo-700 rounded-lg shadow-xs transition-colors whitespace-nowrap cursor-pointer"
                    >
                      Review &amp; Send Email
                    </button>
                  </div>
                </div>
              )}

              {activeTab !== 'dashboard' &&
                phishing24hCount >= 2 &&
                dismissedPhishingCount !== phishing24hCount && (
                  <ThreatAlerts
                    history={history}
                    variant="banner"
                    onSelectPrediction={handleSelectPrediction}
                    onNavigateToDashboard={() => setActiveTab('dashboard')}
                    onDismiss={() => setDismissedPhishingCount(phishing24hCount)}
                  />
                )}

              {activeTab === 'dashboard' && (
                <Dashboard
                  history={history}
                  onClearHistory={handleClearHistory}
                  onSelectPrediction={handleSelectPrediction}
                  onNavigateToDetector={() => setActiveTab('detector')}
                  onNavigateToUrlScanner={() => setActiveTab('url')}
                  onNavigateToHistory={() => setActiveTab('history')}
                  onInspectUrl={handleInspectUrl}
                  onDownloadSuccess={handleDownloadSuccess}
                  notificationSettings={activeNotificationSettings}
                  digestEvaluation={digestEvaluation}
                  notificationLogs={notificationLogs}
                  hasGmailToken={hasGmailToken}
                  isConnectingGmail={isConnectingGmail}
                  onUpdateNotificationSettings={handleUpdateNotificationSettings}
                  onConnectGmail={handleConnectGmail}
                  onOpenDigestSendModal={handleOpenDigestSendModal}
                />
              )}

              {activeTab === 'detector' && (
                <EmailAnalyzer
                  onAnalyze={handleAnalyze}
                  isLoading={isLoading}
                  currentResult={currentResult}
                  threshold={threshold}
                  onThresholdChange={setThreshold}
                  onInspectUrl={handleInspectUrl}
                  onAskAiAboutScan={handleAskAiAboutEmail}
                  onReportThreat={handleReportEmailThreat}
                  onRequestEmergencyAlert={(prediction, channel) =>
                    void handleOpenEmergencyAlertModal(
                      buildEmergencyContextFromPrediction(prediction),
                      channel
                    )
                  }
                  latestEmergencyLog={
                    currentResult
                      ? emergencyLogs.find((l) => l.detectionId === currentResult.id) || null
                      : null
                  }
                  onDownloadSuccess={handleDownloadSuccess}
                />
              )}

              {activeTab === 'sms' && (
                <SmsMessengerScanner
                  threshold={threshold}
                  onThresholdChange={setThreshold}
                  onSaveToHistory={handleSaveExternalPrediction}
                  onInspectUrl={handleInspectUrl}
                  onAskAiAboutScan={handleAskAiAboutEmail}
                  onRequestEmergencyAlert={(detection, channel) =>
                    void handleOpenEmergencyAlertModal(detection, channel)
                  }
                  initialSms={pendingSmsForScanner}
                  onClearInitialSms={() => setPendingSmsForScanner(null)}
                />
              )}

              {activeTab === 'url' && (
                <UrlAnalyzer
                  initialUrl={pendingUrlForAnalyzer}
                  threshold={threshold}
                  onThresholdChange={setThreshold}
                  onSaveToHistory={handleSaveExternalPrediction}
                  onAskAiAboutUrl={handleAskAiAboutUrl}
                  onReportUrl={handleReportUrlThreat}
                  onDownloadSuccess={handleDownloadSuccess}
                />
              )}

              {activeTab === 'qr' && (
                <QrScanner
                  threshold={threshold}
                  onSaveToHistory={handleSaveExternalPrediction}
                  onOpenInUrlAnalyzer={handleInspectUrl}
                  initialPayload={pendingQrPayload}
                  onClearInitialPayload={() => setPendingQrPayload(null)}
                />
              )}

              {activeTab === 'bulk' && (
                <BulkScanner
                  threshold={threshold}
                  onSaveBatchToHistory={handleSaveBulkToHistory}
                  onInspectEmail={handleSelectPrediction}
                  onInspectUrl={handleInspectUrl}
                  onDownloadSuccess={(filename, format, recordCount) =>
                    handleDownloadSuccess({ format, filename, recordCount })
                  }
                />
              )}

              {activeTab === 'history' && (
                <HistoryView
                  history={history}
                  onClearHistory={handleClearHistory}
                  onSelectPrediction={handleSelectPrediction}
                  onReanalyzePrediction={handleReanalyzePrediction}
                  onToggleMisclassified={handleToggleMisclassified}
                  onDeleteRecord={handleDeleteRecord}
                  onNavigateToDetector={() => setActiveTab('detector')}
                  onNavigateToQrScanner={() => setActiveTab('qr')}
                  onRevisitQrScan={handleRevisitQrScan}
                  onDownloadSuccess={handleDownloadSuccess}
                />
              )}

              {activeTab === 'analytics' && (
                <ThreatAnalyticsView
                  history={history}
                  onNavigateToDetector={() => setActiveTab('detector')}
                  onDownloadSuccess={(filename, format, recordCount) =>
                    handleDownloadSuccess({ format, filename, recordCount })
                  }
                />
              )}

              {activeTab === 'assistant' && (
                <CyberShieldChat
                  latestScan={currentResult}
                  latestUrlScan={latestUrlScan}
                  prefillPrompt={aiPrefillPrompt}
                  onClearPrefill={() => setAiPrefillPrompt(null)}
                />
              )}

              {activeTab === 'reports' && (
                <ReportsCenter
                  history={history}
                  threatReports={threatReports}
                  prefillReport={reportPrefill}
                  onClearPrefill={() => setReportPrefill(null)}
                  onSubmitReport={handleSubmitThreatReport}
                  onModerateReport={handleModerateThreatReport}
                  onDeleteReport={handleDeleteThreatReport}
                  onDownloadSuccess={(filename, format, recordCount) =>
                    handleDownloadSuccess({ format, filename, recordCount })
                  }
                />
              )}

              {activeTab === 'emergency_alerts' && activeEmergencySettings && (
                <EmergencyAlertsView
                  settings={activeEmergencySettings}
                  logs={emergencyLogs}
                  providers={emergencyProviders}
                  hasGmailToken={hasGmailToken}
                  isConnectingGmail={isConnectingGmail}
                  onSaveSettings={handleSaveEmergencySettings}
                  onConnectGmail={handleConnectGmail}
                  onRequestAlert={(detection, channel) =>
                    void handleOpenEmergencyAlertModal(detection, channel)
                  }
                  onDeleteLog={async (logId) => {
                    if (user) await deleteEmergencyAlertLog(user.uid, logId);
                  }}
                  onClearLogs={async () => {
                    if (user) {
                      await clearEmergencyAlertLogs(
                        user.uid,
                        emergencyLogs.map((l) => l.id)
                      );
                    }
                  }}
                  onOpenSmsScanner={() => setActiveTab('sms')}
                />
              )}

              {activeTab === 'settings' && (
                <SettingsView
                  theme={theme}
                  onToggleTheme={handleToggleTheme}
                  threshold={threshold}
                  onThresholdChange={setThreshold}
                  notificationSettings={activeNotificationSettings}
                  digestEvaluation={digestEvaluation}
                  notificationLogs={notificationLogs}
                  hasGmailToken={hasGmailToken}
                  isConnectingGmail={isConnectingGmail}
                  onUpdateNotificationSettings={handleUpdateNotificationSettings}
                  onConnectGmail={handleConnectGmail}
                  onOpenDigestSendModal={handleOpenDigestSendModal}
                  emergencyAlertSettings={activeEmergencySettings}
                  onOpenEmergencyAlerts={() => setActiveTab('emergency_alerts')}
                />
              )}
            </>
          )}
        </main>

        {/* Footer */}
        <footer className="mt-auto border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 py-5 text-xs text-slate-500 dark:text-slate-400">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-col md:flex-row items-center justify-between gap-4">
            <div className="flex items-center gap-2">
              <div className="w-5 h-5 rounded bg-blue-600 text-white flex items-center justify-center">
                <Shield className="w-3 h-3" />
              </div>
              <span className="font-semibold text-slate-800 dark:text-slate-200">
                Email Spam Detection Using Machine Learning
              </span>
            </div>

            <div className="text-slate-400 dark:text-slate-500">
              Per-user history synced with Firebase Authentication &amp; Firestore
            </div>
          </div>
        </footer>
      </div>

      {activeNotificationSettings && digestEvaluation && composedDigestEmail && (
        <DigestSendConfirmModal
          isOpen={digestModalState.isOpen}
          onClose={() =>
            setDigestModalState((prev) => ({ ...prev, isOpen: false }))
          }
          onConfirmSend={handleConfirmSendDigest}
          onSkipToday={handleSkipDigestToday}
          onConnectGmail={handleConnectGmail}
          hasGmailToken={hasGmailToken}
          isConnectingGmail={isConnectingGmail}
          isSending={isSendingDigest}
          sendError={digestSendError}
          recipientEmail={
            activeNotificationSettings.recipientEmail || user?.email || ''
          }
          triggerType={digestModalState.triggerType}
          evaluation={digestEvaluation}
          composedEmail={composedDigestEmail}
        />
      )}

      {activeEmergencySettings && (
        <EmergencyAlertPreviewModal
          isOpen={emergencyModalState.isOpen}
          detection={emergencyModalState.detection}
          initialChannel={emergencyModalState.initialChannel}
          settings={activeEmergencySettings}
          providers={emergencyProviders}
          hasGmailToken={hasGmailToken}
          isConnectingGmail={isConnectingGmail}
          isSending={emergencyModalState.isSending}
          lastOutcome={emergencyModalState.lastOutcome}
          onConnectGmail={handleConnectGmail}
          onConfirmSend={handleConfirmSendEmergencyAlert}
          onClose={() =>
            setEmergencyModalState((prev) => ({
              ...prev,
              isOpen: false,
              lastOutcome: null,
            }))
          }
          onOpenSetup={() => setActiveTab('emergency_alerts')}
        />
      )}

      <Toast toast={toast} onDismiss={() => setToast(null)} />
    </div>
  );
}
