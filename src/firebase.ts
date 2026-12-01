import { initializeApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signOut,
  User,
} from 'firebase/auth';
import {
  getFirestore,
  doc,
  getDoc,
  getDocs,
  getDocFromServer,
  collection,
  query,
  where,
  limit,
  onSnapshot,
  setDoc,
  updateDoc,
  deleteDoc,
  writeBatch,
  serverTimestamp,
  Unsubscribe,
} from 'firebase/firestore';
import firebaseConfig from '../firebase-applet-config.json';
import {
  DailyDigestTriggerType,
  DailyNotificationSettings,
  EmergencyAlertChannel,
  EmergencyAlertLog,
  EmergencyAlertSettings,
  EmergencyDeliveryStatus,
  NotificationLogEntry,
  NotificationTriggerMode,
  PredictionResult,
  RiskFactor,
  SpamPredictionLabel,
  ThreatReportCategory,
  ThreatReportRecord,
  ThreatReportStatus,
} from './types';
import { createDefaultNotificationSettings } from './services/dailyDigestService';
import { createDefaultEmergencyAlertSettings } from './services/emergencyAlertService';
import { runSpamAnalysis } from './services/spamAnalysisService';
import { analyzeUrl } from './services/urlAnalysisService';

const typedFirebaseConfig = firebaseConfig as typeof firebaseConfig & {
  firestoreDatabaseId?: string;
};

const app = initializeApp(typedFirebaseConfig);
export const db = typedFirebaseConfig.firestoreDatabaseId
  ? getFirestore(app, typedFirebaseConfig.firestoreDatabaseId)
  : getFirestore(app);
export const auth = getAuth(app);
export const GMAIL_SEND_SCOPE = 'https://www.googleapis.com/auth/gmail.send';
export const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

export const gmailProvider = new GoogleAuthProvider();
gmailProvider.addScope(GMAIL_SEND_SCOPE);
gmailProvider.setCustomParameters({ prompt: 'consent select_account' });

// Strictly in-memory OAuth access token cache (never stored in localStorage/sessionStorage/Firestore)
let cachedGmailAccessToken: string | null = null;

export function getGmailAccessToken(): string | null {
  return cachedGmailAccessToken;
}

export function clearGmailAccessToken(): void {
  cachedGmailAccessToken = null;
}

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

async function testConnection() {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}
void testConnection();

export function formatAuthErrorMessage(error: unknown): string | null {
  const code =
    typeof error === 'object' && error !== null && 'code' in error
      ? String((error as { code?: unknown }).code || '')
      : '';
  const rawMessage = error instanceof Error ? error.message : String(error || '');

  // Benign popup dismissal / duplicate click: clear silently without alarming the user
  if (
    code === 'auth/popup-closed-by-user' ||
    code === 'auth/cancelled-popup-request' ||
    code === 'auth/user-cancelled' ||
    rawMessage.includes('popup-closed-by-user') ||
    rawMessage.includes('cancelled-popup-request')
  ) {
    return null;
  }

  if (code === 'auth/popup-blocked' || rawMessage.includes('popup-blocked')) {
    return 'Your browser blocked the Google sign-in popup. Please allow popups for this site or open the app in a new tab and try again.';
  }

  if (code === 'auth/unauthorized-domain' || rawMessage.includes('unauthorized-domain')) {
    return 'This preview domain is not yet authorized in Firebase Authentication. Add the domain to Authorized Domains in the Firebase console or open the hosted app URL.';
  }

  if (code === 'auth/network-request-failed' || rawMessage.includes('network-request-failed')) {
    return 'Network error while reaching Google Sign-In. Please check your connection and try again.';
  }

  if (code === 'auth/operation-not-allowed' || rawMessage.includes('operation-not-allowed')) {
    return 'Google Sign-In is not enabled for this Firebase project yet. Enable Google under Authentication → Sign-in method.';
  }

  if (code === 'auth/too-many-requests' || rawMessage.includes('too-many-requests')) {
    return 'Too many sign-in attempts in a short period. Please wait a moment and try again.';
  }

  if (
    code === 'auth/account-exists-with-different-credential' ||
    rawMessage.includes('account-exists-with-different-credential')
  ) {
    return 'An account with this email already exists using a different sign-in method.';
  }

  return rawMessage || 'Unable to complete Google sign-in. Please try again.';
}

export async function signInWithGoogle(): Promise<User> {
  const result = await signInWithPopup(auth, googleProvider);
  const credential = GoogleAuthProvider.credentialFromResult(result);
  if (credential?.accessToken) {
    cachedGmailAccessToken = credential.accessToken;
  }
  return result.user;
}

export async function connectGmailForNotifications(): Promise<{
  user: User;
  accessToken: string;
}> {
  const result = await signInWithPopup(auth, gmailProvider);
  const credential = GoogleAuthProvider.credentialFromResult(result);
  if (!credential?.accessToken) {
    throw new Error('Unable to obtain Gmail send access token from Google sign-in.');
  }
  cachedGmailAccessToken = credential.accessToken;
  return { user: result.user, accessToken: credential.accessToken };
}

export async function signOutUser(): Promise<void> {
  cachedGmailAccessToken = null;
  await signOut(auth);
}

// --- Blueprint Volumetric Sanitization Helpers ---
function clamp(val: number, min: number, max: number): number {
  if (!Number.isFinite(val)) return min;
  return Math.min(max, Math.max(min, val));
}

function clampString(val: string | undefined | null, maxLen: number, fallback = ''): string {
  const str = typeof val === 'string' ? val : fallback;
  return str.slice(0, maxLen);
}

function nonEmptyString(val: string | undefined | null, maxLen: number, fallback: string): string {
  const trimmed = typeof val === 'string' ? val.trim() : '';
  const chosen = trimmed.length > 0 ? trimmed : fallback;
  return chosen.slice(0, maxLen);
}

function sanitizeId(rawId: string): string {
  const cleaned = rawId.replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
  return cleaned.length > 0 ? cleaned : `pred-${Date.now()}`;
}

function sanitizeRiskFactor(factor: RiskFactor, fallbackName: string): RiskFactor {
  return {
    name: nonEmptyString(factor?.name, 80, fallbackName),
    score: Math.round(clamp(factor?.score ?? 0, 0, 100)),
    description: clampString(factor?.description, 300, ''),
    detectedItems: Array.isArray(factor?.detectedItems)
      ? factor.detectedItems
          .filter((item): item is string => typeof item === 'string')
          .slice(0, 25)
          .map((item) => item.slice(0, 150))
      : [],
  };
}

export function buildFirestoreAnalysisPayload(
  result: PredictionResult,
  userId: string
) {
  const safeId = sanitizeId(result.id);
  const safeUserId = sanitizeId(userId);
  const prediction: SpamPredictionLabel = result.prediction === 'SPAM' ? 'SPAM' : 'NOT_SPAM';
  const originalPrediction: SpamPredictionLabel =
    result.originalPrediction === 'SPAM' || result.originalPrediction === 'NOT_SPAM'
      ? result.originalPrediction
      : prediction;

  const rawBody = result.inputSnapshot?.body || '';
  const safeBody = nonEmptyString(rawBody, 20000, '(Empty email body)');
  const safeSnippet = clampString(
    result.inputSnapshot?.snippet || safeBody.slice(0, 140),
    200,
    safeBody.slice(0, 140)
  );

  const rawHeaders = clampString(result.inputSnapshot?.rawHeaders, 8000, '').trim();

  return {
    id: safeId,
    userId: safeUserId,
    timestamp: nonEmptyString(result.timestamp, 64, new Date().toISOString()),
    prediction,
    category: nonEmptyString(result.category, 64, 'General'),
    categoryDescription: clampString(result.categoryDescription, 500, ''),
    spamScore: Math.round(clamp(result.spamScore, 0, 100)),
    confidence: Math.round(clamp(result.confidence, 0, 100)),
    thresholdApplied: Number(clamp(result.thresholdApplied ?? 0.45, 0, 1).toFixed(2)),
    isManualOverride: false,
    originalPrediction: prediction,
    flaggedAt: '',
    explanation: nonEmptyString(result.explanation, 1000, 'Email classification completed.'),
    detectedPatterns: Array.isArray(result.detectedPatterns)
      ? result.detectedPatterns
          .filter((item): item is string => typeof item === 'string')
          .slice(0, 30)
          .map((item) => item.slice(0, 200))
      : [],
    riskFactors: {
      urgencyRisk: sanitizeRiskFactor(result.riskFactors?.urgencyRisk, 'Urgency & Pressure'),
      financialRisk: sanitizeRiskFactor(
        result.riskFactors?.financialRisk,
        'Financial & Reward Bait'
      ),
      phishingRisk: sanitizeRiskFactor(
        result.riskFactors?.phishingRisk,
        'Credential & Identity Harvesting'
      ),
      structuralRisk: sanitizeRiskFactor(
        result.riskFactors?.structuralRisk,
        'Stylistic & Structural Anomalies'
      ),
    },
    metrics: {
      charCount: Math.max(0, Math.round(result.metrics?.charCount ?? 0)),
      wordCount: Math.max(0, Math.round(result.metrics?.wordCount ?? 0)),
      sentenceCount: Math.max(0, Math.round(result.metrics?.sentenceCount ?? 1)),
      capsRatioPercent: Math.round(clamp(result.metrics?.capsRatioPercent ?? 0, 0, 100)),
      exclamationCount: Math.max(0, Math.round(result.metrics?.exclamationCount ?? 0)),
      dollarSignCount: Math.max(0, Math.round(result.metrics?.dollarSignCount ?? 0)),
      linkCount: Math.max(0, Math.round(result.metrics?.linkCount ?? 0)),
    },
    inputSnapshot: {
      subject: nonEmptyString(result.inputSnapshot?.subject, 300, '(No Subject)'),
      sender: nonEmptyString(result.inputSnapshot?.sender, 300, '(Unspecified Sender)'),
      body: safeBody,
      snippet: safeSnippet,
      ...(rawHeaders ? { rawHeaders } : {}),
    },
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };
}

export async function ensureUserProfile(user: User): Promise<boolean> {
  const userPath = `users/${user.uid}`;
  const userRef = doc(db, 'users', user.uid);
  const displayName = nonEmptyString(
    user.displayName || user.email?.split('@')[0],
    120,
    'User'
  );
  const email = clampString(user.email, 254, '');
  const photoURL = clampString(user.photoURL, 1024, '');

  try {
    const existingSnap = await getDoc(userRef);
    if (existingSnap.exists()) {
      const existingData = existingSnap.data();
      if (
        existingData &&
        typeof existingData.uid === 'string' &&
        existingData.uid === user.uid &&
        existingData.createdAt != null &&
        (existingData.displayName !== displayName ||
          existingData.email !== email ||
          existingData.photoURL !== photoURL)
      ) {
        await updateDoc(userRef, {
          displayName,
          email,
          photoURL,
          updatedAt: serverTimestamp(),
        });
      }
      return false;
    } else {
      await setDoc(userRef, {
        uid: user.uid,
        displayName,
        email,
        photoURL,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      return true;
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, userPath);
  }
}

export function subscribeToUserAnalyses(
  userId: string,
  onData: (records: PredictionResult[]) => void,
  onError?: (error: Error) => void
): Unsubscribe {
  const path = `users/${userId}/analyses`;
  const analysesQuery = query(
    collection(db, 'users', userId, 'analyses'),
    where('userId', '==', userId)
  );

  return onSnapshot(
    analysesQuery,
    (snapshot) => {
      const records: PredictionResult[] = snapshot.docs
        .map((docSnap) => {
          const data = docSnap.data();
          return {
            id: String(data.id || docSnap.id),
            userId: String(data.userId || userId),
            timestamp: String(data.timestamp || new Date().toISOString()),
            prediction: (data.prediction === 'SPAM' ? 'SPAM' : 'NOT_SPAM') as SpamPredictionLabel,
            category: String(data.category || 'General'),
            categoryDescription: String(data.categoryDescription || ''),
            spamScore: Number(data.spamScore ?? 0),
            confidence: Number(data.confidence ?? 0),
            thresholdApplied:
              typeof data.thresholdApplied === 'number' ? data.thresholdApplied : 0.45,
            isManualOverride: Boolean(data.isManualOverride),
            originalPrediction: (
              data.originalPrediction === 'SPAM' || data.originalPrediction === 'NOT_SPAM'
                ? data.originalPrediction
                : data.prediction === 'SPAM'
                ? 'SPAM'
                : 'NOT_SPAM'
            ) as SpamPredictionLabel,
            flaggedAt: typeof data.flaggedAt === 'string' && data.flaggedAt ? data.flaggedAt : undefined,
            explanation: String(data.explanation || ''),
            detectedPatterns: Array.isArray(data.detectedPatterns) ? data.detectedPatterns : [],
            riskFactors: {
              urgencyRisk: sanitizeRiskFactor(data.riskFactors?.urgencyRisk, 'Urgency & Pressure'),
              financialRisk: sanitizeRiskFactor(
                data.riskFactors?.financialRisk,
                'Financial & Reward Bait'
              ),
              phishingRisk: sanitizeRiskFactor(
                data.riskFactors?.phishingRisk,
                'Credential & Identity Harvesting'
              ),
              structuralRisk: sanitizeRiskFactor(
                data.riskFactors?.structuralRisk,
                'Stylistic & Structural Anomalies'
              ),
            },
            metrics: {
              charCount: Number(data.metrics?.charCount ?? 0),
              wordCount: Number(data.metrics?.wordCount ?? 0),
              sentenceCount: Number(data.metrics?.sentenceCount ?? 1),
              capsRatioPercent: Number(data.metrics?.capsRatioPercent ?? 0),
              exclamationCount: Number(data.metrics?.exclamationCount ?? 0),
              dollarSignCount: Number(data.metrics?.dollarSignCount ?? 0),
              linkCount: Number(data.metrics?.linkCount ?? 0),
            },
            inputSnapshot: {
              subject: String(data.inputSnapshot?.subject || '(No Subject)'),
              sender: String(data.inputSnapshot?.sender || '(Unspecified Sender)'),
              body: String(data.inputSnapshot?.body || ''),
              snippet: String(data.inputSnapshot?.snippet || ''),
              ...(typeof data.inputSnapshot?.rawHeaders === 'string' && data.inputSnapshot.rawHeaders
                ? { rawHeaders: data.inputSnapshot.rawHeaders }
                : {}),
            },
          };
        })
        .sort(
          (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
        );
      onData(records);
    },
    (error) => {
      try {
        handleFirestoreError(error, OperationType.LIST, path);
      } catch (wrappedError) {
        if (onError && wrappedError instanceof Error) {
          onError(wrappedError);
        } else {
          throw wrappedError;
        }
      }
    }
  );
}

export async function saveAnalysisToFirestore(
  userId: string,
  result: PredictionResult
): Promise<PredictionResult> {
  const payload = buildFirestoreAnalysisPayload(result, userId);
  const path = `users/${userId}/analyses/${payload.id}`;
  try {
    await setDoc(doc(db, 'users', userId, 'analyses', payload.id), payload);
    return {
      ...result,
      id: payload.id,
      userId: payload.userId,
      originalPrediction: payload.originalPrediction,
      isManualOverride: payload.isManualOverride,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function saveBulkAnalysesToFirestore(
  userId: string,
  results: PredictionResult[]
): Promise<number> {
  if (results.length === 0) return 0;
  const path = `users/${userId}/analyses`;
  try {
    for (let i = 0; i < results.length; i += 400) {
      const chunk = results.slice(i, i + 400);
      const batch = writeBatch(db);
      chunk.forEach((item) => {
        const payload = buildFirestoreAnalysisPayload(item, userId);
        batch.set(doc(db, 'users', userId, 'analyses', payload.id), payload);
      });
      await batch.commit();
    }
    return results.length;
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function updateAnalysisOverrideInFirestore(
  userId: string,
  item: PredictionResult
): Promise<void> {
  const path = `users/${userId}/analyses/${item.id}`;
  const flippedPrediction: SpamPredictionLabel =
    item.prediction === 'SPAM' ? 'NOT_SPAM' : 'SPAM';
  const baseOriginal: SpamPredictionLabel = item.originalPrediction ?? item.prediction;
  const isRevertingToOriginal =
    Boolean(item.isManualOverride) && flippedPrediction === baseOriginal;

  try {
    await updateDoc(doc(db, 'users', userId, 'analyses', item.id), {
      prediction: isRevertingToOriginal ? baseOriginal : flippedPrediction,
      isManualOverride: !isRevertingToOriginal,
      flaggedAt: isRevertingToOriginal ? '' : new Date().toISOString(),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteAnalysisFromFirestore(
  userId: string,
  analysisId: string
): Promise<void> {
  const path = `users/${userId}/analyses/${analysisId}`;
  try {
    await deleteDoc(doc(db, 'users', userId, 'analyses', analysisId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function clearAllAnalysesInFirestore(
  userId: string,
  analysisIds: string[]
): Promise<void> {
  if (analysisIds.length === 0) return;
  const path = `users/${userId}/analyses`;
  try {
    // Commit in chunks of 450 to stay within Firestore batch limit (500)
    for (let i = 0; i < analysisIds.length; i += 450) {
      const chunk = analysisIds.slice(i, i + 450);
      const batch = writeBatch(db);
      chunk.forEach((id) => {
        batch.delete(doc(db, 'users', userId, 'analyses', id));
      });
      await batch.commit();
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function seedInitialAnalysesInFirestore(
  userId: string,
  samples: PredictionResult[]
): Promise<void> {
  if (samples.length === 0) return;
  const path = `users/${userId}/analyses`;
  try {
    const existingSnap = await getDocs(
      query(collection(db, 'users', userId, 'analyses'), where('userId', '==', userId), limit(1))
    );
    if (!existingSnap.empty) return;

    const batch = writeBatch(db);
    samples.forEach((sample) => {
      const payload = buildFirestoreAnalysisPayload(sample, userId);
      batch.set(doc(db, 'users', userId, 'analyses', payload.id), payload);
    });
    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

// --- Recurring Daily Notification Settings & Audit Logs ---
function normalizeTriggerMode(val: unknown): NotificationTriggerMode {
  if (val === 'critical_only' || val === 'any_elevated') return val;
  return 'high_or_critical';
}

export function subscribeToNotificationSettings(
  userId: string,
  userEmail: string | null | undefined,
  onData: (settings: DailyNotificationSettings) => void,
  onError?: (error: Error) => void
): Unsubscribe {
  const path = `users/${userId}/notificationSettings/dailyDigest`;
  const settingsRef = doc(db, 'users', userId, 'notificationSettings', 'dailyDigest');

  return onSnapshot(
    settingsRef,
    (docSnap) => {
      if (!docSnap.exists()) {
        onData(createDefaultNotificationSettings(userId, userEmail));
        return;
      }
      const data = docSnap.data();
      onData({
        id: 'dailyDigest',
        userId: String(data.userId || userId),
        enabled: Boolean(data.enabled),
        recipientEmail: String(data.recipientEmail || userEmail || '').slice(0, 254),
        dailyHourLocal: Math.round(clamp(Number(data.dailyHourLocal ?? 9), 0, 23)),
        triggerMode: normalizeTriggerMode(data.triggerMode),
        minSpamScoreThreshold: Math.round(
          clamp(Number(data.minSpamScoreThreshold ?? 70), 50, 95)
        ),
        lastSentAt: String(data.lastSentAt || '').slice(0, 64),
        lastSentDateKey: String(data.lastSentDateKey || '').slice(0, 16),
        skippedDateKey: String(data.skippedDateKey || '').slice(0, 16),
      });
    },
    (error) => {
      try {
        handleFirestoreError(error, OperationType.GET, path);
      } catch (wrappedError) {
        if (onError && wrappedError instanceof Error) {
          onError(wrappedError);
        } else {
          throw wrappedError;
        }
      }
    }
  );
}

export async function saveNotificationSettings(
  userId: string,
  settings: DailyNotificationSettings
): Promise<void> {
  const path = `users/${userId}/notificationSettings/dailyDigest`;
  const settingsRef = doc(db, 'users', userId, 'notificationSettings', 'dailyDigest');
  const safeUserId = sanitizeId(userId);
  const mutableFields = {
    enabled: Boolean(settings.enabled),
    recipientEmail: clampString(settings.recipientEmail.trim(), 254, ''),
    dailyHourLocal: Math.round(clamp(settings.dailyHourLocal, 0, 23)),
    triggerMode: normalizeTriggerMode(settings.triggerMode),
    minSpamScoreThreshold: Math.round(clamp(settings.minSpamScoreThreshold, 50, 95)),
    lastSentAt: clampString(settings.lastSentAt, 64, ''),
    lastSentDateKey: clampString(settings.lastSentDateKey, 16, ''),
    skippedDateKey: clampString(settings.skippedDateKey, 16, ''),
    updatedAt: serverTimestamp(),
  };

  try {
    const existingSnap = await getDoc(settingsRef);
    if (existingSnap.exists()) {
      await updateDoc(settingsRef, mutableFields);
    } else {
      await setDoc(settingsRef, {
        id: 'dailyDigest',
        userId: safeUserId,
        ...mutableFields,
        createdAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export function subscribeToNotificationLogs(
  userId: string,
  onData: (logs: NotificationLogEntry[]) => void,
  onError?: (error: Error) => void
): Unsubscribe {
  const path = `users/${userId}/notificationLogs`;
  const logsQuery = query(
    collection(db, 'users', userId, 'notificationLogs'),
    where('userId', '==', userId)
  );

  return onSnapshot(
    logsQuery,
    (snapshot) => {
      const logs: NotificationLogEntry[] = snapshot.docs
        .map((docSnap) => {
          const data = docSnap.data();
          const alertLevel: NotificationLogEntry['alertLevel'] =
            data.alertLevel === 'critical' ||
            data.alertLevel === 'high' ||
            data.alertLevel === 'elevated'
              ? data.alertLevel
              : 'nominal';
          const triggerType: DailyDigestTriggerType =
            data.triggerType === 'scheduled_daily' ? 'scheduled_daily' : 'manual_now';
          return {
            id: String(data.id || docSnap.id),
            userId: String(data.userId || userId),
            sentAt: String(data.sentAt || new Date().toISOString()),
            dateKey: String(data.dateKey || ''),
            recipientEmail: String(data.recipientEmail || ''),
            subject: String(data.subject || ''),
            alertLevel,
            highThreatCount: Number(data.highThreatCount ?? 0),
            phishing24hCount: Number(data.phishing24hCount ?? 0),
            peakSpamScore: Number(data.peakSpamScore ?? 0),
            triggerType,
            gmailMessageId: String(data.gmailMessageId || ''),
          };
        })
        .sort((a, b) => new Date(b.sentAt).getTime() - new Date(a.sentAt).getTime());
      onData(logs);
    },
    (error) => {
      try {
        handleFirestoreError(error, OperationType.LIST, path);
      } catch (wrappedError) {
        if (onError && wrappedError instanceof Error) {
          onError(wrappedError);
        } else {
          throw wrappedError;
        }
      }
    }
  );
}

export async function saveNotificationLog(
  userId: string,
  entry: Omit<NotificationLogEntry, 'id' | 'userId'> & { id?: string }
): Promise<NotificationLogEntry> {
  const safeId = sanitizeId(
    entry.id || `digest-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`
  );
  const safeUserId = sanitizeId(userId);
  const path = `users/${userId}/notificationLogs/${safeId}`;
  const alertLevel: NotificationLogEntry['alertLevel'] =
    entry.alertLevel === 'critical' ||
    entry.alertLevel === 'high' ||
    entry.alertLevel === 'elevated'
      ? entry.alertLevel
      : 'nominal';

  const triggerType: DailyDigestTriggerType =
    entry.triggerType === 'scheduled_daily' ? 'scheduled_daily' : 'manual_now';

  const payload = {
    id: safeId,
    userId: safeUserId,
    sentAt: nonEmptyString(entry.sentAt, 64, new Date().toISOString()),
    dateKey: nonEmptyString(entry.dateKey, 16, new Date().toISOString().slice(0, 10)),
    recipientEmail: nonEmptyString(entry.recipientEmail, 254, 'user@example.com'),
    subject: nonEmptyString(entry.subject, 240, 'Daily Threat Digest'),
    alertLevel,
    highThreatCount: Math.round(clamp(entry.highThreatCount, 0, 10000)),
    phishing24hCount: Math.round(clamp(entry.phishing24hCount, 0, 10000)),
    peakSpamScore: Math.round(clamp(entry.peakSpamScore, 0, 100)),
    triggerType,
    gmailMessageId: clampString(entry.gmailMessageId, 128, ''),
    createdAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'users', userId, 'notificationLogs', safeId), payload);
    return {
      id: payload.id,
      userId: payload.userId,
      sentAt: payload.sentAt,
      dateKey: payload.dateKey,
      recipientEmail: payload.recipientEmail,
      subject: payload.subject,
      alertLevel: payload.alertLevel,
      highThreatCount: payload.highThreatCount,
      phishing24hCount: payload.phishing24hCount,
      peakSpamScore: payload.peakSpamScore,
      triggerType: payload.triggerType,
      gmailMessageId: payload.gmailMessageId,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

// --- User Threat Reporting & Moderation Queue ---
export function validateThreatReportInput(params: {
  reportType: ThreatReportCategory;
  targetValue: string;
  subjectOrTitle: string;
  description: string;
}): { score: number; notes: string } {
  const isUrlReport =
    params.reportType === 'malicious_url' || params.reportType === 'suspicious_website';
  if (isUrlReport) {
    const res = analyzeUrl(params.targetValue, 0.45);
    const notes =
      res.detectedSignals.length > 0
        ? `Auto-check (${res.verdict}, ${res.riskScore}%): ${res.detectedSignals.slice(0, 2).join('; ')}`
        : `Auto-check (${res.verdict}, ${res.riskScore}%): No lexical red flags found locally; requires analyst or threat-intel review.`;
    return {
      score: Math.round(clamp(res.riskScore, 0, 100)),
      notes: notes.slice(0, 500),
    };
  }

  const emailRes = runSpamAnalysis(
    {
      subject: params.subjectOrTitle,
      sender: '',
      body: `${params.targetValue}\n${params.description}`,
    },
    0.45
  );
  const notes =
    emailRes.detectedPatterns.length > 0
      ? `Auto-check (${emailRes.scanClassification || emailRes.prediction}, ${emailRes.spamScore}%): ${emailRes.detectedPatterns.slice(0, 2).join('; ')}`
      : `Auto-check (${emailRes.scanClassification || emailRes.prediction}, ${emailRes.spamScore}%): Minimal heuristic cues; queued for verification.`;
  return {
    score: Math.round(clamp(emailRes.spamScore, 0, 100)),
    notes: notes.slice(0, 500),
  };
}

export function subscribeToThreatReports(
  userId: string,
  onData: (reports: ThreatReportRecord[]) => void,
  onError?: (error: Error) => void
): Unsubscribe {
  const path = `users/${userId}/threatReports`;
  const reportsQuery = query(
    collection(db, 'users', userId, 'threatReports'),
    where('userId', '==', userId)
  );

  return onSnapshot(
    reportsQuery,
    (snapshot) => {
      const items: ThreatReportRecord[] = snapshot.docs
        .map((docSnap) => {
          const data = docSnap.data();
          const status: ThreatReportStatus =
            data.status === 'verified_threat' || data.status === 'dismissed_false_positive'
              ? data.status
              : 'pending_review';
          const reportType: ThreatReportCategory =
            data.reportType === 'phishing_email' ||
            data.reportType === 'malicious_url' ||
            data.reportType === 'suspicious_website'
              ? data.reportType
              : 'spam_email';
          return {
            id: String(data.id || docSnap.id),
            userId: String(data.userId || userId),
            reportType,
            targetValue: String(data.targetValue || ''),
            subjectOrTitle: String(data.subjectOrTitle || ''),
            description: String(data.description || ''),
            status,
            autoValidationScore: Number(data.autoValidationScore ?? 0),
            autoValidationNotes: String(data.autoValidationNotes || ''),
            createdAt: String(data.createdAt || new Date().toISOString()),
            reviewedAt: typeof data.reviewedAt === 'string' && data.reviewedAt ? data.reviewedAt : undefined,
          };
        })
        .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
      onData(items);
    },
    (error) => {
      try {
        handleFirestoreError(error, OperationType.LIST, path);
      } catch (wrappedError) {
        if (onError && wrappedError instanceof Error) {
          onError(wrappedError);
        } else {
          throw wrappedError;
        }
      }
    }
  );
}

export async function submitThreatReportToFirestore(
  userId: string,
  input: {
    reportType: ThreatReportCategory;
    targetValue: string;
    subjectOrTitle: string;
    description: string;
  }
): Promise<ThreatReportRecord> {
  const safeId = sanitizeId(`rep-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`);
  const safeUserId = sanitizeId(userId);
  const path = `users/${userId}/threatReports/${safeId}`;
  const validation = validateThreatReportInput(input);
  const createdAt = new Date().toISOString();

  const payload = {
    id: safeId,
    userId: safeUserId,
    reportType: input.reportType,
    targetValue: nonEmptyString(input.targetValue, 2000, '(No target provided)'),
    subjectOrTitle: nonEmptyString(input.subjectOrTitle, 200, 'Reported Threat'),
    description: clampString(input.description.trim(), 2000, ''),
    status: 'pending_review' as ThreatReportStatus,
    autoValidationScore: validation.score,
    autoValidationNotes: validation.notes,
    createdAt,
    reviewedAt: '',
    serverCreatedAt: serverTimestamp(),
    serverUpdatedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'users', userId, 'threatReports', safeId), payload);
    return {
      id: payload.id,
      userId: payload.userId,
      reportType: payload.reportType,
      targetValue: payload.targetValue,
      subjectOrTitle: payload.subjectOrTitle,
      description: payload.description,
      status: payload.status,
      autoValidationScore: payload.autoValidationScore,
      autoValidationNotes: payload.autoValidationNotes,
      createdAt: payload.createdAt,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function moderateThreatReportInFirestore(
  userId: string,
  reportId: string,
  nextStatus: ThreatReportStatus
): Promise<void> {
  const path = `users/${userId}/threatReports/${reportId}`;
  try {
    await updateDoc(doc(db, 'users', userId, 'threatReports', reportId), {
      status: nextStatus,
      reviewedAt: nextStatus === 'pending_review' ? '' : new Date().toISOString(),
      serverUpdatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteThreatReportFromFirestore(
  userId: string,
  reportId: string
): Promise<void> {
  const path = `users/${userId}/threatReports/${reportId}`;
  try {
    await deleteDoc(doc(db, 'users', userId, 'threatReports', reportId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

// --- Emergency Contact & Email Alert Settings & Delivery History ---
function normalizeDeliveryStatus(val: unknown): EmergencyDeliveryStatus {
  if (val === 'awaiting_confirmation' || val === 'sent' || val === 'failed') {
    return val;
  }
  return 'not_requested';
}

function normalizeDefaultChannel(
  val: unknown
): EmergencyAlertSettings['defaultAlertChannel'] {
  if (val === 'emergency_contact' || val === 'email' || val === 'both') {
    return val;
  }
  return 'ask_each_time';
}

export function subscribeToEmergencyAlertSettings(
  userId: string,
  onData: (settings: EmergencyAlertSettings) => void,
  onError?: (error: Error) => void
): Unsubscribe {
  const path = `users/${userId}/emergencyAlertSettings/emergencyConfig`;
  const settingsRef = doc(db, 'users', userId, 'emergencyAlertSettings', 'emergencyConfig');

  return onSnapshot(
    settingsRef,
    (docSnap) => {
      if (!docSnap.exists()) {
        onData(createDefaultEmergencyAlertSettings(userId));
        return;
      }
      const data = docSnap.data();
      const contactPhone = String(data.contactPhone || '').slice(0, 32);
      const contactPhoneVerified = Boolean(data.contactPhoneVerified) && contactPhone.length >= 7;
      const alertEmail = String(data.alertEmail || '').slice(0, 254);
      const alertEmailVerified = Boolean(data.alertEmailVerified) && alertEmail.length >= 5;

      onData({
        id: 'emergencyConfig',
        userId: String(data.userId || userId),
        alertsEnabled: data.alertsEnabled !== false,
        autoAlertEnabled: Boolean(data.autoAlertEnabled),
        autoAlertMinConfidence: Math.round(
          clamp(Number(data.autoAlertMinConfidence ?? 80), 50, 100)
        ),
        defaultAlertChannel: normalizeDefaultChannel(data.defaultAlertChannel),
        includeMessageExcerpt: Boolean(data.includeMessageExcerpt),
        dataAccessConsentGranted: Boolean(data.dataAccessConsentGranted),
        dataAccessConsentAt: String(data.dataAccessConsentAt || '').slice(0, 64),
        contactName: String(data.contactName || '').slice(0, 100),
        contactPhone: contactPhoneVerified ? contactPhone : '',
        contactPhoneVerified,
        contactPhoneVerifiedAt: contactPhoneVerified
          ? String(data.contactPhoneVerifiedAt || '').slice(0, 64)
          : '',
        alertEmail: alertEmailVerified ? alertEmail : '',
        alertEmailVerified,
        alertEmailVerifiedAt: alertEmailVerified
          ? String(data.alertEmailVerifiedAt || '').slice(0, 64)
          : '',
      });
    },
    (error) => {
      try {
        handleFirestoreError(error, OperationType.GET, path);
      } catch (wrappedError) {
        if (onError && wrappedError instanceof Error) {
          onError(wrappedError);
        } else {
          throw wrappedError;
        }
      }
    }
  );
}

export async function saveEmergencyAlertSettings(
  userId: string,
  settings: EmergencyAlertSettings
): Promise<void> {
  const path = `users/${userId}/emergencyAlertSettings/emergencyConfig`;
  const settingsRef = doc(db, 'users', userId, 'emergencyAlertSettings', 'emergencyConfig');
  const safeUserId = sanitizeId(userId);

  const rawPhone = clampString(settings.contactPhone.trim(), 32, '');
  const phoneVerified = Boolean(settings.contactPhoneVerified) && rawPhone.length >= 7;
  const rawEmail = clampString(settings.alertEmail.trim().toLowerCase(), 254, '');
  const emailVerified = Boolean(settings.alertEmailVerified) && rawEmail.length >= 5;

  const mutableFields = {
    alertsEnabled: Boolean(settings.alertsEnabled),
    autoAlertEnabled: Boolean(settings.autoAlertEnabled),
    autoAlertMinConfidence: Math.round(clamp(settings.autoAlertMinConfidence, 50, 100)),
    defaultAlertChannel: normalizeDefaultChannel(settings.defaultAlertChannel),
    includeMessageExcerpt: Boolean(settings.includeMessageExcerpt),
    dataAccessConsentGranted: Boolean(settings.dataAccessConsentGranted),
    dataAccessConsentAt: settings.dataAccessConsentGranted
      ? clampString(settings.dataAccessConsentAt || new Date().toISOString(), 64, '')
      : '',
    contactName: phoneVerified ? clampString(settings.contactName.trim(), 100, '') : '',
    contactPhone: phoneVerified ? rawPhone : '',
    contactPhoneVerified: phoneVerified,
    contactPhoneVerifiedAt: phoneVerified
      ? clampString(settings.contactPhoneVerifiedAt || new Date().toISOString(), 64, '')
      : '',
    alertEmail: emailVerified ? rawEmail : '',
    alertEmailVerified: emailVerified,
    alertEmailVerifiedAt: emailVerified
      ? clampString(settings.alertEmailVerifiedAt || new Date().toISOString(), 64, '')
      : '',
    updatedAt: serverTimestamp(),
  };

  try {
    const existingSnap = await getDoc(settingsRef);
    if (existingSnap.exists()) {
      await updateDoc(settingsRef, mutableFields);
    } else {
      await setDoc(settingsRef, {
        id: 'emergencyConfig',
        userId: safeUserId,
        ...mutableFields,
        createdAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export function subscribeToEmergencyAlertLogs(
  userId: string,
  onData: (logs: EmergencyAlertLog[]) => void,
  onError?: (error: Error) => void
): Unsubscribe {
  const path = `users/${userId}/emergencyAlertLogs`;
  const logsQuery = query(
    collection(db, 'users', userId, 'emergencyAlertLogs'),
    where('userId', '==', userId)
  );

  return onSnapshot(
    logsQuery,
    (snapshot) => {
      const logs: EmergencyAlertLog[] = snapshot.docs
        .map((docSnap) => {
          const data = docSnap.data();
          const requestedChannels: EmergencyAlertChannel =
            data.requestedChannels === 'emergency_contact' ||
            data.requestedChannels === 'email' ||
            data.requestedChannels === 'both'
              ? data.requestedChannels
              : 'email';
          const channelType: EmergencyAlertLog['channelType'] =
            data.channelType === 'sms' ||
            data.channelType === 'call' ||
            data.channelType === 'url'
              ? data.channelType
              : 'email';
          const triggeredBy: EmergencyAlertLog['triggeredBy'] =
            data.triggeredBy === 'auto_enabled' ? 'auto_enabled' : 'manual';

          return {
            id: String(data.id || docSnap.id),
            userId: String(data.userId || userId),
            createdAtIso: String(data.createdAtIso || new Date().toISOString()),
            detectionId: String(data.detectionId || ''),
            channelType,
            senderOrCaller: String(data.senderOrCaller || '(Unspecified)'),
            detectionResult: String(data.detectionResult || 'Suspicious'),
            confidenceScore: Number(data.confidenceScore ?? 0),
            spamScore: Number(data.spamScore ?? 0),
            reason: String(data.reason || ''),
            requestedChannels,
            smsStatus: normalizeDeliveryStatus(data.smsStatus),
            smsTargetMasked: String(data.smsTargetMasked || ''),
            smsError: String(data.smsError || ''),
            emailStatus: normalizeDeliveryStatus(data.emailStatus),
            emailTarget: String(data.emailTarget || ''),
            emailError: String(data.emailError || ''),
            emailSubject: String(data.emailSubject || ''),
            triggeredBy,
          };
        })
        .sort(
          (a, b) =>
            new Date(b.createdAtIso).getTime() - new Date(a.createdAtIso).getTime()
        );
      onData(logs);
    },
    (error) => {
      try {
        handleFirestoreError(error, OperationType.LIST, path);
      } catch (wrappedError) {
        if (onError && wrappedError instanceof Error) {
          onError(wrappedError);
        } else {
          throw wrappedError;
        }
      }
    }
  );
}

export async function createEmergencyAlertLog(
  userId: string,
  entry: Omit<EmergencyAlertLog, 'id' | 'userId'> & { id?: string }
): Promise<EmergencyAlertLog> {
  const safeId = sanitizeId(
    entry.id || `ealert-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`
  );
  const safeUserId = sanitizeId(userId);
  const path = `users/${userId}/emergencyAlertLogs/${safeId}`;

  const payload = {
    id: safeId,
    userId: safeUserId,
    createdAtIso: nonEmptyString(entry.createdAtIso, 64, new Date().toISOString()),
    detectionId: clampString(entry.detectionId, 128, ''),
    channelType: entry.channelType,
    senderOrCaller: nonEmptyString(entry.senderOrCaller, 200, '(Unspecified)'),
    detectionResult: nonEmptyString(entry.detectionResult, 64, 'Suspicious'),
    confidenceScore: Math.round(clamp(entry.confidenceScore, 0, 100)),
    spamScore: Math.round(clamp(entry.spamScore, 0, 100)),
    reason: nonEmptyString(entry.reason, 400, 'Flagged by threat detection engine.'),
    requestedChannels: entry.requestedChannels,
    smsStatus: normalizeDeliveryStatus(entry.smsStatus),
    smsTargetMasked: clampString(entry.smsTargetMasked, 64, ''),
    smsError: clampString(entry.smsError, 300, ''),
    emailStatus: normalizeDeliveryStatus(entry.emailStatus),
    emailTarget: clampString(entry.emailTarget, 254, ''),
    emailError: clampString(entry.emailError, 300, ''),
    emailSubject: clampString(entry.emailSubject, 240, ''),
    triggeredBy: entry.triggeredBy === 'auto_enabled' ? 'auto_enabled' : 'manual',
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  } as const;

  try {
    await setDoc(doc(db, 'users', userId, 'emergencyAlertLogs', safeId), payload);
    return {
      id: payload.id,
      userId: payload.userId,
      createdAtIso: payload.createdAtIso,
      detectionId: payload.detectionId,
      channelType: payload.channelType,
      senderOrCaller: payload.senderOrCaller,
      detectionResult: payload.detectionResult,
      confidenceScore: payload.confidenceScore,
      spamScore: payload.spamScore,
      reason: payload.reason,
      requestedChannels: payload.requestedChannels,
      smsStatus: payload.smsStatus,
      smsTargetMasked: payload.smsTargetMasked,
      smsError: payload.smsError,
      emailStatus: payload.emailStatus,
      emailTarget: payload.emailTarget,
      emailError: payload.emailError,
      emailSubject: payload.emailSubject,
      triggeredBy: payload.triggeredBy,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function updateEmergencyAlertLogStatus(
  userId: string,
  logId: string,
  patch: {
    smsStatus: EmergencyDeliveryStatus;
    smsError: string;
    emailStatus: EmergencyDeliveryStatus;
    emailError: string;
    emailSubject: string;
  }
): Promise<void> {
  const path = `users/${userId}/emergencyAlertLogs/${logId}`;
  try {
    await updateDoc(doc(db, 'users', userId, 'emergencyAlertLogs', logId), {
      smsStatus: normalizeDeliveryStatus(patch.smsStatus),
      smsError: clampString(patch.smsError, 300, ''),
      emailStatus: normalizeDeliveryStatus(patch.emailStatus),
      emailError: clampString(patch.emailError, 300, ''),
      emailSubject: clampString(patch.emailSubject, 240, ''),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteEmergencyAlertLog(
  userId: string,
  logId: string
): Promise<void> {
  const path = `users/${userId}/emergencyAlertLogs/${logId}`;
  try {
    await deleteDoc(doc(db, 'users', userId, 'emergencyAlertLogs', logId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function clearEmergencyAlertLogs(
  userId: string,
  logIds: string[]
): Promise<void> {
  if (logIds.length === 0) return;
  const path = `users/${userId}/emergencyAlertLogs`;
  try {
    for (let i = 0; i < logIds.length; i += 450) {
      const chunk = logIds.slice(i, i + 450);
      const batch = writeBatch(db);
      chunk.forEach((id) => {
        batch.delete(doc(db, 'users', userId, 'emergencyAlertLogs', id));
      });
      await batch.commit();
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

