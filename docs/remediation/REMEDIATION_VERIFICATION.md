# Independent Remediation Verification & Separation of Duties

## Purpose

A remediation case in SoVaEye cannot be closed merely because a remediation owner claims an issue is fixed. Stage 9E enforces **independent verification** combining strict Separation of Duties (SoD), mandatory supporting evidence, and live re-evaluation of the underlying technical control or security finding.

---

## Mandatory Verification Gates

When `POST /api/compliance/remediations/:id/verify` is invoked, `RemediationService.verifyCase()` enforces five sequential controls:

### 1. Permission Check (`remediation.verify`)
- Only users holding `remediation.verify` (`Auditor`, `Security Manager`, `Super Admin`) may execute verification.
- The `Administrator` role intentionally excludes `remediation.verify` to maintain governance separation between operational administration and independent audit sign-off.

### 2. Strict Separation of Duties (No Self-Verification)
- The verifying user (`actor.userId` / `actor.username`) **must not** match the remediation case's assigned owner (`ownerUserId` / `ownerUsername`) **and must not** match the case's creator (`createdByUserId` / `createdByUsername`).
- **Super Admin Override Prohibited:** Even a `Super Admin` cannot self-verify a remediation case they created or own. Self-verification attempts fail closed with HTTP `403 SELF_VERIFICATION_PROHIBITED`, append a `self_verification_blocked` entry in `remediation_history`, record a critical denied audit event (`remediation.self_verification_blocked`), and leave the case unchanged.

### 3. Case Readiness, Supporting Evidence & Rationale Gate
- The case must be in `pending_review` state.
- At least one supporting evidence item (`supportingEvidence`) must already be attached (`SUPPORTING_EVIDENCE_REQUIRED`, HTTP `400`).
- Verification requires `decision` (`'verified'` or `'failed'`) and a documented `rationale` (minimum 10 characters).

### 4. Live Underlying Control / Finding Verification Gate
When the independent verifier submits `decision: 'verified'`, SoVaEye does **not** trust the attestation alone:
- **Control-Linked Cases (`frameworkId` + `controlId`):** SoVaEye executes Stage 9D's deterministic `ComplianceEvaluationService.evaluateFramework({ includeSimulated: false })` for the linked framework, records any resulting drift via `ComplianceDriftService.detectAndRecordDrift()`, and inspects the newly evaluated outcome for `controlId`.
  - Only `compliant` (or `not_applicable`) satisfies live verification.
  - `non_compliant`, `partially_compliant`, `insufficient_evidence`, `not_assessed`, and `risk_accepted` **fail live verification** (confirming that risk acceptance is never remediation closure).
- **Finding-Linked Cases (`findingId`):** SoVaEye inspects `assessment_findings` (and any newer completed re-assessment on the same target running the same scanner). If the finding remains active (`result_status = 'fail'` or `status IN ('vulnerable', 'potential')`) without a clean subsequent re-test, live verification fails.

### 5. Automated Failure Handling & Immutable Verification Ledger
- If the verifier submits `decision: 'failed'`, the case transitions to `rejected` and remains actionable.
- If the verifier submits `decision: 'verified'` **but the live underlying state check fails**, `verifyCase()` records `decision = 'failed'` and `underlyingStatePassed = false` in `remediation_verifications`, **automatically returns the case to `in_progress`** (never `verified`), logs `remediation.verification.failed` to `audit_events`, and emits the `remediation_verification_failed` Stage 9C operational alert.
- Only when both the independent verifier approves (`decision: 'verified'`) **and** `underlyingStatePassed === true` does the case transition to `verified` (recording `verifiedByUserId`, `verifiedByUsername`, `verifiedAt`, and the live `evaluationId`).

---

## Reopening & Preserving Full History

If a previously `verified` control regresses later (for example, detected by a scheduled continuous compliance run), an authorized operator (`remediation.update`) may reopen the case via `POST /api/compliance/remediations/:id/reopen` with a documented `reason` (minimum 10 characters).

- Reopening transitions the case to `reopened`, increments `reopenCount`, clears active verified sign-off fields on the case row, and emits the `remediation_case_reopened` Stage 9C operational alert.
- All previous `remediation_history` entries and `remediation_verifications` rows remain completely intact (protected by SQLite `BEFORE UPDATE` and `BEFORE DELETE` immutability triggers).
- Re-closing a reopened case requires fresh submission and a new independent verification pass.

---

## Auditability & Database Immutability

| Table | Protection | Purpose |
| :--- | :--- | :--- |
| `remediation_history` | `BEFORE UPDATE` & `BEFORE DELETE` triggers (`ABORT`) | Complete append-only log of creation, assignment, reassignment, evidence attachment, status transitions, SLA breaches, escalations, blocked self-verification attempts, and reopens. |
| `remediation_verifications` | `BEFORE UPDATE` & `BEFORE DELETE` triggers (`ABORT`) | Immutable record of every independent verification attempt, including verifier identity, `underlyingCheckType`, `underlyingStatePassed`, `controlOutcomeObserved`, `findingStatusObserved`, and snapshot `evaluationId`. |
| `audit_events` | Stage 9D SHA-256 hash chain + immutability triggers | Platform-wide cryptographic tamper-evidence covering every `remediation.*` event. |
