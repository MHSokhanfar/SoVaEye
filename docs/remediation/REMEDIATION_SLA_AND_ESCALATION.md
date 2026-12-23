# Remediation SLA & Escalation Guide

## Purpose

SoVaEye enforces configurable remediation Service Level Agreements (SLAs) per priority tier (`critical`, `high`, `medium`, `low`), records pre-deadline reminders, SLA breaches, and escalations durably in SQLite, reconciles expired risk acceptances, and routes operational alerts through the existing Stage 9C Operational Alerting and Stage 8O-A Webhook Delivery Engine.

---

## Default SLA Policies

Schema Migration v14 seeds four priority-based policies in `remediation_sla_policies`:

| Priority | Default Target SLA (`targetHours`) | Pre-Deadline Reminder (`reminderBeforeHours`) | Escalation Levels (`escalationLevels`) | Auto-Escalate |
| :--- | :---: | :---: | :--- | :---: |
| `critical` | 24 hours | 6 hours before due | L1: `+0h` (`security_manager`), L2: `+12h` (`super_admin`) | Enabled |
| `high` | 72 hours (3 days) | 12 hours before due | L1: `+0h` (`security_manager`), L2: `+24h` (`super_admin`) | Enabled |
| `medium` | 168 hours (7 days) | 24 hours before due | L1: `+24h` (`security_manager`), L2: `+72h` (`administrator`) | Enabled |
| `low` | 336 hours (14 days) | 48 hours before due | L1: `+72h` (`security_manager`) | Enabled |

Administrators with `remediation.sla.manage` can modify these policies through `Administration -> Audit & Governance -> Remediation Center -> SLA & Escalation Policies` or via `PUT /api/compliance/remediation-sla-policies/:priority` (protected by optimistic locking `expectedVersion`).

---

## SLA Evaluation Lifecycle

`RemediationService.evaluateSlas()` executes automatically inside the Stage 9C observability monitor loop (`src/ops/index.ts`) and can also be triggered on demand via `POST /api/compliance/remediation-sla/evaluate`.

1. **Expired Risk Acceptance Reconciliation:** Queries approved `compliance_risk_acceptances` where `expires_at <= now`, transitions them to `expired` via `RiskAcceptanceService.reconcileExpired()`, and emits a `risk_acceptance_expired` Stage 9C operational alert for each newly expired exception.
2. **Pre-Deadline Assignment Reminder (`breachType: 'reminder'`):** For active cases (`open`, `assigned`, `in_progress`, `pending_review`, `reopened`) within `reminderBeforeHours` of `dueAt` that have not yet received a reminder, records a durable row in `remediation_sla_breaches` and a `reminder_sent` entry in `remediation_history`.
3. **Overdue & Initial SLA Breach (`breachType: 'sla_breached'`):** When `now > dueAt` and `slaBreached === false`, marks `sla_breached = 1`, records a durable `sla_breached` entry in `remediation_sla_breaches` and `remediation_history`, logs `remediation.sla.breached` to `audit_events`, and emits both `remediation_overdue` and `remediation_sla_breached` Stage 9C alerts.
4. **Escalation Level Progression (`breachType: 'escalation'`):** When `autoEscalateOnBreach` is enabled and `overdueHours >= level.afterOverdueHours`, increments `escalation_level`, records an `escalation` row in `remediation_sla_breaches` and `escalated` entry in `remediation_history`, and emits a critical `remediation_sla_breached` escalation alert targeting the configured `targetRole`.

---

## Stage 9C Operational Alert Integration

Stage 9E adds 8 domain alert rules into `OperationalAlertService` (`src/ops/observabilityTypes.ts`, expanding `ALL_OPERATIONAL_ALERT_RULE_IDS` from 11 to 19 rules) and dispatches webhook notifications through the existing Stage 8O-A `DeliveryEngine` (preserving fingerprint deduplication, cooldown suppression, severity escalation, secret redaction, and dead-letter handling):

| Rule ID | Component | Trigger |
| :--- | :--- | :--- |
| `compliance_schedule_missed` | `compliance_operations` | Scheduled compliance evaluation slot elapsed without execution. |
| `compliance_drift_detected` | `compliance_operations` | Non-recovery compliance drift detected (freshness degradation, missing evidence, partial/insufficient regression, expired exception/attestation). |
| `critical_control_regression` | `compliance_operations` | Control regressed to `non_compliant` (`critical_control_regression` or `partial_to_non_compliant`). |
| `risk_acceptance_expired` | `compliance_operations` | Approved risk acceptance expired without verified remediation. |
| `remediation_overdue` | `remediation_workflow` | Active remediation case passed its SLA due timestamp. |
| `remediation_sla_breached` | `remediation_workflow` | Remediation case breached SLA or crossed an escalation tier. |
| `remediation_verification_failed` | `remediation_workflow` | Independent verification rejected a case or live control/finding check failed. |
| `remediation_case_reopened` | `remediation_workflow` | Previously verified, rejected, or cancelled remediation case was reopened. |

Stage 9E domain alerts (`STAGE_9E_DOMAIN_ALERT_RULE_IDS`) are event-driven and explicitly excluded from health-probe auto-resolution so they remain visible in `Administration -> Operational Monitoring` until acknowledged or resolved by an operator.

---

## REST API Reference

| Method | Path | Required Permission | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/compliance/remediation-sla-policies` | `remediation.view` | List configured SLA policies for `critical`, `high`, `medium`, `low`. |
| `PUT` | `/api/compliance/remediation-sla-policies/:priority` | `remediation.sla.manage` | Update `targetHours`, `reminderBeforeHours`, `escalationLevels`, and `autoEscalateOnBreach` (supports `expectedVersion`). |
| `GET` | `/api/compliance/remediation-sla-breaches` | `remediation.view` | List recorded reminders, SLA breaches, and escalations (filterable by `remediationId`, `limit`). |
| `POST` | `/api/compliance/remediation-sla/evaluate` | `remediation.sla.manage` | Trigger an immediate SLA & expired risk acceptance evaluation sweep. |
