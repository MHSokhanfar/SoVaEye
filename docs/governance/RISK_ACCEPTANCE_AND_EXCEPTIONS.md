# Risk Acceptance, Control Exceptions & Compensating Controls

## 1. Governance Purpose

Organizations occasionally require time-bound approval to accept residual risk, grant a scoped control exception, or document compensating safeguards while remediation is underway. SoVaEye implements a strict, auditable workflow (`src/compliance/riskAcceptanceService.ts`) backed by SQLite tables `compliance_risk_acceptances` and append-only `compliance_risk_acceptance_reviews`.

### Supported Record Types
- **`risk_acceptance`**: Formal documented acceptance of residual risk for a specific control or finding.
- **`control_exception`**: Time-bounded deviation from a control baseline with remediation plan.
- **`compensating_control`**: Alternative technical or procedural safeguard mitigating the underlying risk (requires a mandatory `compensatingControls` description).

## 2. RBAC & Separation of Duties (SoD)

Two distinct least-privilege permissions separate requesting from approving:

- **`risk_acceptance.request`**: Submit new requests and withdraw one's own `pending_approval` request. Granted to `Super Admin`, `Security Manager`, `Administrator`, and `SOC Analyst`.
- **`risk_acceptance.approve`**: Approve, reject, or revoke requests. Granted strictly to `Super Admin` and `Security Manager` (excluded from `Administrator` and `SOC Analyst`).

### Strict No-Self-Approval Enforcement

Even if an actor holds **both** `risk_acceptance.request` and `risk_acceptance.approve` (for example, a `Super Admin` or `Security Manager`), `RiskAcceptanceService` strictly compares `requester_user_id` and `requester_username` against the approving actor:

- Self-approval and self-rejection are **always rejected with HTTP `403` (`SEPARATION_OF_DUTIES_VIOLATION`)**.
- Every blocked self-approval attempt is permanently logged in both `compliance_risk_acceptance_reviews` (`action = 'self_approval_blocked'`) and `audit_events` (`risk_acceptance.self_approval_blocked`, `outcome = 'denied'`).

## 3. Mandatory Finite Expiration & Review Dates

Indefinite risk acceptances are prohibited:

- `expiresAt` MUST be strictly in the future and no more than **365 days** from creation.
- `reviewDate` MUST be strictly in the future and on or before `expiresAt`.
- `reconcileExpired()` runs automatically on runtime startup, before every compliance evaluation, and before every risk acceptance query—automatically transitioning expired `approved` records to `expired`, appending an immutable `expired` review record, and emitting `risk_acceptance.expired` to the governance audit trail.

## 4. Transactional Optimistic Locking & Immutable Review History

- Every state transition (`approve`, `reject`, `revoke`, `withdraw`, `expire`) increments `version` and executes `WHERE id = ? AND status = ? AND version = ?`.
- Conflicting concurrent updates return HTTP `409` (`CONCURRENT_STATE_TRANSITION`).
- All transitions append to `compliance_risk_acceptance_reviews`, protected by SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers (`trg_risk_acceptance_reviews_no_update`, `trg_risk_acceptance_reviews_no_delete`).
- All mutations write fail-closed critical audit events (`auditLog.recordCritical`) with sanitized `beforeState` and `afterState`.

## 5. Impact on Compliance Evaluations

> **Transparency Guarantee:** An approved risk acceptance **NEVER silently converts failed technical evidence into `compliant`**. Controls with failing evidence remain `non_compliant` in the deterministic evaluation engine while explicitly surfacing `hasActiveRiskAcceptance: true`, `activeRiskAcceptanceIds`, expiration date, and justification across the dashboard and PDF/HTML/JSON reports. Once expired, `hasExpiredRiskAcceptance: true` highlights that the control has returned to unresolved posture.
