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
  getDocFromServer,
  collection,
  query,
  where,
  onSnapshot,
  setDoc,
  updateDoc,
  deleteDoc,
  writeBatch,
  serverTimestamp,
  Unsubscribe,
} from 'firebase/firestore';
import firebaseConfig from '../firebase-applet-config.json';
import { PredictionResult, RiskFactor, SpamPredictionLabel } from './types';

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);
export const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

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

export async function signInWithGoogle(): Promise<User> {
  const result = await signInWithPopup(auth, googleProvider);
  return result.user;
}

export async function signOutUser(): Promise<void> {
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
