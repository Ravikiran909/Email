import React, { useState, useEffect, useMemo } from 'react';
import { onAuthStateChanged, User } from 'firebase/auth';
import { Shield, LogIn, Mail, BarChart3, Clock, AlertCircle } from 'lucide-react';
import { Navbar, ActiveTab } from './components/Navbar';
import { EmailAnalyzer } from './components/EmailAnalyzer';
import { UrlAnalyzer } from './components/UrlAnalyzer';
import { QrScanner } from './components/QrScanner';
import { Dashboard } from './components/Dashboard';
import { HistoryView } from './components/HistoryView';
import { ThreatAlerts } from './components/ThreatAlerts';
import { Toast, ToastNotification } from './components/Toast';
import { evaluateThreatAlerts } from './services/threatMonitorService';
import {
  EmailAnalysisRequest,
  PredictionResult,
} from './types';
import { analyzeEmail, runSpamAnalysis } from './services/spamAnalysisService';
import { SAMPLE_EMAILS } from './data/sampleEmails';
import {
  auth,
  signInWithGoogle,
  signOutUser,
  ensureUserProfile,
  subscribeToUserAnalyses,
  saveAnalysisToFirestore,
  updateAnalysisOverrideInFirestore,
  deleteAnalysisFromFirestore,
  clearAllAnalysesInFirestore,
  seedInitialAnalysesInFirestore,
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
  const [activeTab, setActiveTab] = useState<ActiveTab>('detector');
  const [user, setUser] = useState<User | null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [isSigningIn, setIsSigningIn] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [history, setHistory] = useState<PredictionResult[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [currentResult, setCurrentResult] = useState<PredictionResult | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [threshold, setThreshold] = useState<number>(0.45);
  const [pendingUrlForAnalyzer, setPendingUrlForAnalyzer] = useState<string | null>(null);
  const [dismissedPhishingCount, setDismissedPhishingCount] = useState<number | null>(null);
  const [toast, setToast] = useState<ToastNotification | null>(null);
  const [asyncError, setAsyncError] = useState<Error | null>(null);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => {
      setToast((curr) => (curr?.id === toast.id ? null : curr));
    }, 4500);
    return () => window.clearTimeout(timer);
  }, [toast]);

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

  // Propagate async Firestore errors to React ErrorBoundary
  if (asyncError) {
    throw asyncError;
  }

  // Firebase Auth listener + per-user Firestore real-time subscription
  useEffect(() => {
    let unsubscribeHistory: (() => void) | null = null;
    let isMounted = true;

    const unsubscribeAuth = onAuthStateChanged(auth, async (firebaseUser) => {
      if (unsubscribeHistory) {
        unsubscribeHistory();
        unsubscribeHistory = null;
      }

      if (!isMounted) return;

      if (!firebaseUser) {
        setUser(null);
        setHistory([]);
        setCurrentResult(null);
        setHistoryLoading(false);
        setAuthLoading(false);
        return;
      }

      setUser(firebaseUser);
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
      if (unsubscribeHistory) {
        unsubscribeHistory();
      }
    };
  }, []);

  const handleSignIn = async () => {
    setAuthError(null);
    setIsSigningIn(true);
    try {
      await signInWithGoogle();
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : 'Unable to complete Google sign-in.';
      if (!message.includes('popup-closed-by-user')) {
        setAuthError(message);
      }
    } finally {
      setIsSigningIn(false);
    }
  };

  const handleSignOut = async () => {
    setAuthError(null);
    try {
      await signOutUser();
      setPendingUrlForAnalyzer(null);
      setActiveTab('detector');
    } catch (err: unknown) {
      setAuthError(
        err instanceof Error ? err.message : 'Failed to sign out. Please try again.'
      );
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
    setCurrentResult(prediction);
    setActiveTab('detector');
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
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      {/* Top Navbar */}
      <Navbar
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        user={user}
        authLoading={authLoading}
        onSignIn={handleSignIn}
        onSignOut={handleSignOut}
      />

      {/* Main Content Area */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {authLoading ? (
          <div className="flex flex-col items-center justify-center py-24 text-slate-500 gap-3">
            <div className="w-8 h-8 border-2 border-indigo-200 border-t-indigo-600 rounded-full animate-spin" />
            <span className="text-xs font-medium">Checking account session...</span>
          </div>
        ) : !user ? (
          /* User Sign-In Gate */
          <div className="max-w-lg mx-auto my-8 bg-white border border-slate-200 rounded-2xl shadow-sm overflow-hidden">
            <div className="p-6 sm:p-8 bg-gradient-to-br from-blue-50/80 via-indigo-50/70 to-slate-50 border-b border-slate-200 text-center space-y-3">
              <div className="w-14 h-14 rounded-2xl bg-gradient-to-br from-blue-600 to-indigo-700 text-white mx-auto flex items-center justify-center shadow-sm">
                <Shield className="w-7 h-7" />
              </div>
              <h1 className="text-2xl font-extrabold tracking-tight text-slate-900">
                Sign in to Email Spam Detection
              </h1>
              <p className="text-sm text-slate-600 leading-relaxed">
                Authenticate with Google to analyze emails, sync your classification history across sessions, flag misclassifications, and explore your 30-day threat analytics dashboard.
              </p>
            </div>

            <div className="p-6 sm:p-8 space-y-6">
              <div className="space-y-3">
                <div className="flex items-start gap-3 text-xs text-slate-600">
                  <div className="p-1.5 rounded-lg bg-blue-50 text-blue-600 shrink-0">
                    <Mail className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="font-semibold text-slate-900">Real-Time Risk Scoring</div>
                    <div>Inspect urgency, financial bait, phishing, and structural signals with customizable thresholds.</div>
                  </div>
                </div>
                <div className="flex items-start gap-3 text-xs text-slate-600">
                  <div className="p-1.5 rounded-lg bg-indigo-50 text-indigo-600 shrink-0">
                    <BarChart3 className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="font-semibold text-slate-900">Personal Analysis Dashboard</div>
                    <div>Track spam vs. ham volume trends over 30 days, category breakdowns, and telemetry.</div>
                  </div>
                </div>
                <div className="flex items-start gap-3 text-xs text-slate-600">
                  <div className="p-1.5 rounded-lg bg-emerald-50 text-emerald-600 shrink-0">
                    <Clock className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="font-semibold text-slate-900">Synced History & Export</div>
                    <div>Your prediction records stay private to your account and export cleanly to CSV or JSON.</div>
                  </div>
                </div>
              </div>

              {authError && (
                <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-800 text-xs flex items-start gap-2">
                  <AlertCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
                  <span>{authError}</span>
                </div>
              )}

              <button
                type="button"
                onClick={handleSignIn}
                disabled={isSigningIn}
                className="w-full py-3 px-4 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700 text-white font-semibold text-sm rounded-xl shadow-sm transition-all flex items-center justify-center gap-2 disabled:opacity-60 cursor-pointer"
              >
                {isSigningIn ? (
                  <>
                    <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                    <span>Signing in...</span>
                  </>
                ) : (
                  <>
                    <LogIn className="w-4 h-4" />
                    <span>Sign in with Google</span>
                  </>
                )}
              </button>
            </div>
          </div>
        ) : historyLoading ? (
          <div className="flex flex-col items-center justify-center py-24 text-slate-500 gap-3">
            <div className="w-8 h-8 border-2 border-indigo-200 border-t-indigo-600 rounded-full animate-spin" />
            <span className="text-xs font-medium">Loading your analysis history...</span>
          </div>
        ) : (
          <>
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

            {activeTab === 'detector' && (
              <EmailAnalyzer
                onAnalyze={handleAnalyze}
                isLoading={isLoading}
                currentResult={currentResult}
                threshold={threshold}
                onThresholdChange={setThreshold}
              />
            )}

            {activeTab === 'url' && (
              <UrlAnalyzer
                initialUrl={pendingUrlForAnalyzer}
                threshold={threshold}
                onThresholdChange={setThreshold}
                onSaveToHistory={handleSaveExternalPrediction}
              />
            )}

            {activeTab === 'qr' && (
              <QrScanner
                threshold={threshold}
                onSaveToHistory={handleSaveExternalPrediction}
                onOpenInUrlAnalyzer={(url) => {
                  setPendingUrlForAnalyzer(url);
                  setActiveTab('url');
                }}
              />
            )}

            {activeTab === 'dashboard' && (
              <Dashboard
                history={history}
                onClearHistory={handleClearHistory}
                onSelectPrediction={handleSelectPrediction}
                onNavigateToDetector={() => setActiveTab('detector')}
                onNavigateToHistory={() => setActiveTab('history')}
                onDownloadSuccess={handleDownloadSuccess}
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
                onDownloadSuccess={handleDownloadSuccess}
              />
            )}
          </>
        )}
      </main>

      {/* Clean Editorial Footer */}
      <footer className="mt-auto border-t border-slate-200 bg-white py-6 text-xs text-slate-500">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-col md:flex-row items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <div className="w-5 h-5 rounded bg-blue-600 text-white flex items-center justify-center">
              <Shield className="w-3 h-3" />
            </div>
            <span className="font-semibold text-slate-800">
              Email Spam Detection Using Machine Learning
            </span>
          </div>

          <div className="text-slate-400">
            Per-user history synced with Firebase Authentication &amp; Firestore
          </div>
        </div>
      </footer>

      <Toast toast={toast} onDismiss={() => setToast(null)} />
    </div>
  );
}
