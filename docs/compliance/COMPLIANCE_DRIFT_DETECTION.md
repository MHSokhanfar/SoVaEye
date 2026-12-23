# Compliance Drift Detection Guide

## Purpose

Compliance drift detection compares consecutive persisted Stage 9D compliance evaluation snapshots (`compliance_evaluations`) for the same framework and identifies meaningful changes in control outcome, evidence freshness, authoritative evidence coverage, manual attestations, and risk acceptance posture.

All drift detection is deterministic, evidence-backed, and append-only. Simulated or non-authoritative evidence (`reliabilityTier === 'simulated_non_authoritative'`) is strictly excluded from compliance evaluation and drift analysis.

---

## Supported Drift Event Types

`computeComplianceDrift()` in `src/compliance/driftDetectionService.ts` compares the previous persisted snapshot against the newly persisted snapshot for the same `frameworkId` and persists structured records into `compliance_drift_events` (protected by a SQLite `BEFORE DELETE` immutability trigger).

| Drift Type | Severity | Trigger Condition |
| :--- | :--- | :--- |
| `critical_control_regression` | `critical` | Control regressed directly from `compliant` to `non_compliant`. |
| `partial_to_non_compliant` | `critical` | Control worsened from `partially_compliant` to `non_compliant`. |
| `regression_to_partial` | `high` | Control regressed from `compliant` to `partially_compliant`. |
| `regression_to_insufficient` | `high` | Control degraded from `compliant` to `insufficient_evidence`. |
| `remediation_recovery` | `info` | Control recovered from `non_compliant` to `compliant` **and** is backed by at least one fresh, non-simulated passing authoritative evidence item. |
| `evidence_freshness_degradation` | `high` / `medium` | Authoritative stale evidence count increased (or fresh count dropped to `0` while stale items exist). |
| `newly_unsupported_control` | `medium` | Control transitioned from an assessed outcome to `not_assessed`. |
| `expired_risk_acceptance` | `high` | One or more new expired risk acceptance IDs appeared on the control compared to the prior snapshot. |
| `expired_manual_attestation` | `high` / `medium` | Previously valid fresh passing manual attestation(s) expired or were lost. |
| `missing_evidence_reference` | `medium` | Authoritative evidence reference IDs supporting the control in the prior snapshot are absent in the new snapshot and total authoritative evidence decreased. |

---

## Simulated Evidence Exclusion

Stage 9D and Stage 9E enforce strict authoritative evidence discipline:

- Any evidence item with `reliabilityTier === 'simulated_non_authoritative'` is excluded from drift evidence counts, evidence reference sets, freshness calculations, and `remediation_recovery` checks.
- Scheduled evaluations always invoke `ComplianceEvaluationService.evaluateFramework()` with `includeSimulated: false`.
- Every drift event stores `previousEvaluationId`, `newEvaluationId`, `previousOutcome`, `newOutcome`, `evidenceReferences`, `previousEvidenceCount`, and `newEvidenceCount` so auditors can trace every change back to two immutable snapshots.

---

## Non-Incident Score Change Caveat

Every regression and degradation drift event carries an explicit caveat in its `reason` field:

> *"Note: A changed compliance status or score alone does not establish a confirmed security incident; inspect underlying evidence references before escalating."*

Compliance status changes may result from evidence exceeding its freshness window, risk acceptance expiration, manual attestation expiration, assessment scope changes, or new control findings.

---

## Alerting & Remediation Linkage

When drift is recorded during a scheduled evaluation, manual `POST /api/compliance/evaluations`, or live remediation verification:

1. **Audit Trail:** `compliance.drift.detected` is recorded fail-closed in the Stage 9D hash-chained `audit_events` ledger.
2. **Stage 9C Operational Alerts:**
   - `critical_control_regression` fires on `critical_control_regression` and `partial_to_non_compliant` drift events (`severityOverride: 'critical'`).
   - `compliance_drift_detected` fires on all other non-recovery drift events.
3. **One-Click Remediation Creation:** In `Administration -> Audit & Governance -> Continuous Compliance`, operators with `remediation.create` can open a traceable remediation case directly from any drift event (`sourceType: 'drift_event'`, `driftEventId`, `frameworkId`, `controlId`).
4. **Acknowledgement:** Drift events are append-only (never deleted), and operators with `compliance.assess` can acknowledge reviewed drift events via `POST /api/compliance/drift/:id/acknowledge` (logged as `compliance.drift.acknowledged`).

---

## REST API Reference

| Method | Path | Required Permission | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/compliance/drift` | `compliance.view` | List persisted compliance drift events (filterable by `frameworkId`, `controlId`, `severity`, `driftType`, `unacknowledgedOnly`, `limit`, `offset`). |
| `POST` | `/api/compliance/drift/:id/acknowledge` | `compliance.assess` | Mark a drift event as acknowledged by the current user. |
| `GET` | `/api/compliance/controls/:frameworkId/:controlId/history` | `compliance.view` | View unified governance history for a control: evaluated outcome timeline, drift events, remediation cases, and risk acceptances. |
