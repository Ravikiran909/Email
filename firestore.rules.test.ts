/**
 * Security Rules Specification & Verification Suite (Phase 0 TDD)
 * Targets: /users/{userId} and /users/{userId}/analyses/{analysisId}
 */

export interface DirtyDozenCase {
  id: number;
  name: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  path: string;
  auth: { uid: string; email_verified: boolean } | null;
  payload?: Record<string, unknown>;
  expectedOutcome: 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_TESTS: DirtyDozenCase[] = [
  {
    id: 1,
    name: 'Unauthenticated read/write',
    operation: 'get',
    path: '/users/userA/analyses/rec1',
    auth: null,
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Unverified email write',
    operation: 'create',
    path: '/users/userA/analyses/rec1',
    auth: { uid: 'userA', email_verified: false },
    payload: { id: 'rec1', userId: 'userA' },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Cross-tenant list query',
    operation: 'list',
    path: '/users/userA/analyses',
    auth: { uid: 'userB', email_verified: true },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'Identity spoofing on create',
    operation: 'create',
    path: '/users/userA/analyses/rec1',
    auth: { uid: 'userA', email_verified: true },
    payload: { id: 'rec1', userId: 'userB' },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Shadow / ghost field injection (isAdmin)',
    operation: 'create',
    path: '/users/userA',
    auth: { uid: 'userA', email_verified: true },
    payload: { uid: 'userA', displayName: 'Alice', email: 'a@example.com', photoURL: '', isAdmin: true },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'Document ID poisoning (invalid characters)',
    operation: 'create',
    path: '/users/userA/analyses/bad$id!',
    auth: { uid: 'userA', email_verified: true },
    payload: { id: 'bad$id!', userId: 'userA' },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'Orphaned subcollection write without parent user doc',
    operation: 'create',
    path: '/users/userNoProfile/analyses/rec1',
    auth: { uid: 'userNoProfile', email_verified: true },
    payload: { id: 'rec1', userId: 'userNoProfile' },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Client timestamp forgery on createdAt',
    operation: 'create',
    path: '/users/userA/analyses/rec1',
    auth: { uid: 'userA', email_verified: true },
    payload: { id: 'rec1', userId: 'userA', createdAt: '2020-01-01T00:00:00Z' },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'Immutable originalPrediction mutation on update',
    operation: 'update',
    path: '/users/userA/analyses/rec1',
    auth: { uid: 'userA', email_verified: true },
    payload: { originalPrediction: 'NOT_SPAM', prediction: 'NOT_SPAM', isManualOverride: true },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'Value poisoning outside affectedKeys allowlist',
    operation: 'update',
    path: '/users/userA/analyses/rec1',
    auth: { uid: 'userA', email_verified: true },
    payload: { spamScore: 0, prediction: 'NOT_SPAM', isManualOverride: true },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Oversized email body (>20,000 chars)',
    operation: 'create',
    path: '/users/userA/analyses/rec1',
    auth: { uid: 'userA', email_verified: true },
    payload: { id: 'rec1', userId: 'userA', inputSnapshot: { body: 'x'.repeat(20001) } },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Unbounded or non-string array element in detectedPatterns',
    operation: 'create',
    path: '/users/userA/analyses/rec1',
    auth: { uid: 'userA', email_verified: true },
    payload: { id: 'rec1', userId: 'userA', detectedPatterns: [12345] },
    expectedOutcome: 'PERMISSION_DENIED',
  },
];
