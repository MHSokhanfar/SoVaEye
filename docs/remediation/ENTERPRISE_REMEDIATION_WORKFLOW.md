# Enterprise Remediation Workflow Guide

## Purpose

SoVaEye's Enterprise Remediation Workflow closes the operational gap between detecting a compliance deficiency or security finding and independently verifying its resolution. Remediation management is strictly defensive and governance-driven:

> **No Autonomous Infrastructure Modification:** SoVaEye tracks remediation ownership, evidence, SLAs, and verification. It never autonomously executes infrastructure changes, firewall mutations, host reconfigurations, or Splunk ES mutations.

---

## Traceability Requirement

Every remediation case **must** originate from a verifiable, persisted source record. Orphan or unlinked remediation cases are rejected by `RemediationService.createCase()` with HTTP `400 TRACEABLE_SOURCE_REQUIRED`.

Supported traceable `sourceType` values:
- `control` — Linked to a Stage 9D compliance framework control (`frameworkId` + `controlId`).
- `drift_event` — Linked to a persisted `compliance_drift_events` record (`driftEventId` / `sourceId`, validated against SQLite).
- `finding` — Linked to an assessment finding (`findingId` / `sourceId`, optionally scoped to `assessmentId`).
- `assessment_evidence` — Linked to an assessment evidence record (`assessmentId` / `sourceId`).
- `expired_risk_acceptance` — Linked to a persisted Stage 9D `compliance_risk_acceptances` record (`riskAcceptanceId` / `sourceId`, validated against SQLite).

---

## Eight-State Lifecycle

Remediation cases (`remediation_cases`) follow a strict deterministic state machine:

```
open -> assigned -> in_progress -> pending_review -> verified
                                        |               |
                                        v               v
                                    rejected        reopened -> in_progress -> pending_review -> verified
                                        |
                                        v
                                   in_progress
(non-verified states -> cancelled with documented reason)
```

| State | Meaning |
| :--- | :--- |
| `open` | Traceable case created without an initial owner. |
| `assigned` | Case assigned to a named remediation owner (`ownerUserId`, `ownerUsername`). |
| `in_progress` | Remediation work is actively underway; supporting evidence items may be attached. |
| `pending_review` | Owner submitted remediation for independent verification; requires at least one supporting evidence item (`supportingEvidence`). |
| `verified` | Closed **only** after independent verification passes both Separation of Duties and live control/finding re-evaluation. |
| `rejected` | Independent verifier rejected remediation (`decision: 'failed'`); case remains actionable and can be reworked. |
| `reopened` | Previously `verified`, `rejected`, or `cancelled` case reopened with a documented reason; retains 100% of prior history and verification logs. |
| `cancelled` | Explicitly cancelled with documented rationale (minimum 5 characters; never counts as verified remediation). |

### Transition Rules & Optimistic Locking

- Every creation, assignment, reassignment, evidence attachment, progress update, verification decision, SLA breach, escalation, blocked self-verification attempt, and reopen appends an immutable row to `remediation_history` (enforced via SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers) and logs to the Stage 9D hash-chained `audit_events` ledger under the `remediation` operation category.
- Mutating operations support `expectedVersion` optimistic locking; stale concurrent writes fail with HTTP `409 VERSION_CONFLICT`.
- Submitting a case to `pending_review` requires at least one supporting evidence item (`SUPPORTING_EVIDENCE_REQUIRED`, HTTP `400`).

---

## Ownership, Reassignment & RBAC

| Permission | Description | Default Roles |
| :--- | :--- | :--- |
| `remediation.view` | View remediation cases, history, verifications, SLA policies, and breaches. | Viewer, SOC Analyst, Auditor, Security Manager, Administrator, Super Admin |
| `remediation.create` | Open traceable remediation cases and assign/reassign owners. | SOC Analyst, Security Manager, Administrator, Super Admin |
| `remediation.update` | Update progress, attach supporting evidence, submit for review, cancel, or reopen cases. | SOC Analyst, Security Manager, Administrator, Super Admin |
| `remediation.verify` | Perform independent remediation verification (subject to Separation of Duties). | Auditor, Security Manager, Super Admin *(explicitly excluded from Administrator)* |
| `remediation.sla.manage` | Configure priority SLA policies and trigger manual SLA evaluation sweeps. | Security Manager, Administrator, Super Admin |

All owner assignments and reassignments preserve both `from_owner` and `to_owner` in `remediation_history`.

---

## REST API Reference

| Method | Path | Required Permission | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/compliance/remediations` | `remediation.view` | List remediation cases (`status`, `priority`, `frameworkId`, `controlId`, `overdueOnly`, `limit`, `offset`) and aggregate `metrics`. |
| `POST` | `/api/compliance/remediations` | `remediation.create` | Create a traceable remediation case (automatically calculates `dueAt` from the active priority SLA policy unless explicitly provided). |
| `GET` | `/api/compliance/remediations/:id` | `remediation.view` | Fetch full case details including append-only `history` and `verifications`. |
| `POST` | `/api/compliance/remediations/:id/assign` | `remediation.create` | Assign or reassign remediation owner (records reassignment history). |
| `PATCH` | `/api/compliance/remediations/:id/progress` | `remediation.update` | Attach supporting evidence (`addEvidence`), update `closureNotes`, or transition to `in_progress`, `pending_review`, or `cancelled`. |
| `POST` | `/api/compliance/remediations/:id/verify` | `remediation.verify` | Execute independent verification (enforces SoD + live control/finding verification). |
| `POST` | `/api/compliance/remediations/:id/reopen` | `remediation.update` | Reopen a verified, rejected, or cancelled case while preserving full prior history. |

---

## Relationship with Risk Acceptance

Risk acceptance (`compliance_risk_acceptances`) and remediation (`remediation_cases`) are strictly separated:
- Approving a risk acceptance **never** marks a remediation case as `verified` or closes an underlying technical deficiency.
- When a risk acceptance expires without remediation, `RemediationService.evaluateSlas()` reconciles it to `expired`, emits `risk_acceptance_expired`, and enables operators to create a traceable `expired_risk_acceptance` remediation case.
