# Security Specification — Email Spam Detection Firestore Rules

## Phase 0: Data Invariants
1. **Identity Isolation**: A user can only read, create, update, or delete records inside `/users/{userId}` and `/users/{userId}/analyses/{analysisId}` where `userId == request.auth.uid`.
2. **Email Verification Gate**: All mutating writes (`create`, `update`, `delete`) require `request.auth.token.email_verified == true`.
3. **Parent Integrity (Master Gate)**: An `EmailAnalysis` document under `/users/{userId}/analyses/{analysisId}` cannot be created or updated unless `/users/{userId}` exists (`exists(...)`), and `incoming().userId == userId == request.auth.uid` and `incoming().id == analysisId`.
4. **Immutability**:
   - On `/users/{userId}`: `uid` and `createdAt` are immutable after creation; `updatedAt == request.time`.
   - On `/users/{userId}/analyses/{analysisId}`: `id`, `userId`, `originalPrediction`, and `createdAt` are immutable after creation. Updates are strictly restricted via `affectedKeys().hasOnly(['prediction', 'isManualOverride', 'flaggedAt', 'updatedAt'])`.
5. **No PII Leaks / No Blanket Reads**: No collection allows `isSignedIn()` blanket reads or `allow list` on `/users`. `allow list` on `/users/{userId}/analyses` explicitly validates `resource.data.userId == request.auth.uid` without `get()` or `exists()` lookups.
6. **Bounded Resources (Denial-of-Wallet Prevention)**: Every document ID matches `^[a-zA-Z0-9_\-]+$` (`<= 128` chars), every string has explicit `.size()` bounds, and every array (`detectedPatterns <= 30`, `detectedItems <= 25`) is bounded and element-guarded.

## The "Dirty Dozen" Adversarial Payloads (Must All Return `PERMISSION_DENIED`)
1. **Unauthenticated Read/Write**: Read or write `/users/u1/analyses/a1` with `auth == null`.
2. **Unverified Email Write**: Authenticated user `u1` with `email_verified: false` creating `/users/u1/analyses/a1`.
3. **Cross-Tenant Read/List**: Authenticated user `u2` reading or listing `/users/u1/analyses`.
4. **Identity Spoofing on Create**: User `u1` creating `/users/u1/analyses/a1` with `userId: "u2"`.
5. **Shadow / Ghost Field Injection**: User `u1` creating a profile or analysis containing an extra key `"isAdmin": true`.
6. **ID Poisoning**: Creating `/users/u1/analyses/invalid$id!` or a 200-char document ID.
7. **Orphaned Subcollection Write**: Creating `/users/u1/analyses/a1` before `/users/u1` exists.
8. **Client Timestamp Forgery**: Creating `/users/u1/analyses/a1` with `createdAt` set to a forged past timestamp instead of `request.time`.
9. **Immutable Field Mutation**: Updating `originalPrediction` or `userId` or `createdAt` on an existing analysis record.
10. **Unauthorized Field Mutation (Value Poisoning)**: Updating `spamScore` or `inputSnapshot` during a flag-override update (`affectedKeys().hasOnly(...)` rejects).
11. **Oversized String / Denial-of-Wallet**: Creating an analysis with `inputSnapshot.body` > 20,000 characters or `explanation` > 1,000 characters.
12. **Unbounded Array / Type Poisoning**: Creating an analysis with 31 entries in `detectedPatterns` or `[12345]` (non-string) in `detectedPatterns`.
