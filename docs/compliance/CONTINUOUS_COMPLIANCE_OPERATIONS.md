# Continuous Compliance Operations Guide

## Purpose

SoVaEye Stage 9E extends the Stage 9D deterministic compliance evaluation engine with recurring compliance scheduling, restart-safe execution tracking, drift detection, and operational alerting. Continuous compliance operations evaluate persisted compliance frameworks (`iso_27001_2022`, `nist_csf_2_0`, `cis_controls_v8_1`) on defined schedules without introducing synthetic compliance scores or autonomous infrastructure modifications.

> **Governance Disclaimer:** SoVaEye compliance evaluations are technical evidence assessments only. They do not constitute formal regulatory certification, legal attestation, or an accredited third-party audit opinion. External enterprise adapter verification remains at `0/11` live vendor environments unless independently completed and documented outside local testing.

---

## Architecture Overview

Continuous compliance reuses Stage 9D's deterministic evaluation engine (`ComplianceEvaluationService.evaluateFramework`) and Stage 9C's operational alerting and webhook delivery pipeline (`OperationalAlertService.recordDomainAlert` -> Stage 8O-A `DeliveryEngine`).

| Component | Source Module | Responsibility |
| :--- | :--- | :--- |
| Compliance Scheduler | `src/compliance/complianceScheduler.ts` | Evaluates due recurring schedules, prevents duplicate slot execution, recovers interrupted runs after restart, detects missed schedules, enforces bounded concurrency. |
| Drift Detection Service | `src/compliance/driftDetectionService.ts` | Compares consecutive persisted snapshots across 10 deterministic drift types and emits Stage 9C domain alerts. |
| Compliance Evaluation Engine | `src/compliance/evaluationEngine.ts` | Stage 9D deterministic evaluation engine reused verbatim (`includeSimulated: false`) for scheduled and on-demand evaluations. |
| Operational Runtime | `src/ops/index.ts` | Starts/stops the scheduler with `server.ts`, coordinates pause/resume during Stage 9A restore operations, and wires Stage 9C domain alerting. |

---

## Schedule Configuration

Schedules are stored in SQLite (`compliance_schedules`, Schema v14) and managed through `Administration -> Audit & Governance -> Continuous Compliance` or the REST API.

### Supported Intervals and Timezones

| Field | Accepted Values / Validation |
| :--- | :--- |
| `name` | Schedule display name (`3..140` characters). |
| `frameworkId` | Registered Stage 9D framework ID (`iso_27001_2022`, `nist_csf_2_0`, `cis_controls_v8_1`). |
| `interval` | `daily`, `weekly`, or `monthly`. |
| `timezone` | Valid IANA timezone identifier (validated via `Intl.DateTimeFormat`), e.g., `UTC`, `America/New_York`, `Europe/London`. |
| `hour` / `minute` | `0..23` and `0..59` in the schedule's configured IANA timezone. |
| `dayOfWeek` | Used for `weekly` schedules (`0` = Sunday through `6` = Saturday). |
| `dayOfMonth` | Used for `monthly` schedules (`1..31`; clamped automatically to the last day of shorter months such as Feb 28/29). |
| `evidenceFreshnessMaxDays` | Authoritative evidence freshness window in days (`1..365`, default `30`). |
| `scopeLabel` / `scopeAssessmentId` / `scopeTargetUrl` | Optional evaluation scoping metadata passed verbatim to Stage 9D `evaluateFramework()`. |
| `enabled` | Boolean toggle controlling automatic scheduled execution. |

### Optimistic Locking

Schedule updates (`PATCH /api/compliance/schedules/:id`) support `expectedVersion`. Concurrent updates with a stale version fail cleanly with HTTP `409 VERSION_CONFLICT`.

---

## Restart Safety, Deduplication, and Restore Coordination

1. **Duplicate Execution Prevention:** Every scheduled execution computes a deterministic timezone-aligned `slotKey` (`YYYY-MM-DDTHH:MM@<timezone>`). Both in-memory active-slot tracking and the SQLite `UNIQUE(schedule_id, slot_key)` constraint on `compliance_schedule_runs` prevent duplicate execution across overlapping ticks or restarts.
2. **Interrupted Run Recovery:** On startup (`ComplianceScheduler.start()`), `recoverInterruptedRuns()` marks any previously `running` rows in `compliance_schedule_runs` as `interrupted` with an explicit restart reason and appends an audit event (`compliance.schedule.interrupted_recovered`).
3. **Missed Schedule Detection:** When a tick observes an elapsed slot older than `max(tickIntervalMs * 2, 120000)` ms without a recorded run, the scheduler increments `missed_schedule_count`, logs `compliance.schedule.missed_detected`, emits the `compliance_schedule_missed` Stage 9C alert, and executes a single catch-up run (`triggerType: 'missed_recovery'`).
4. **Bounded Concurrency & Graceful Shutdown:** The scheduler limits concurrent evaluations (`maxConcurrentEvaluations`, default `2`, capped `1..8`) and provides `stop(timeoutMs)` during server shutdown so in-flight evaluations drain gracefully.
5. **Backup & Restore Coordination:** During Stage 9A restore operations, `BackupRestoreCoordinator` pauses the compliance scheduler (`stop()`) and resumes it (`start()`) once restore completes.

---

## REST API Reference

All endpoints require an authenticated IAM session and CSRF protection on mutating requests.

| Method | Path | Required Permission | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/compliance/schedules` | `compliance.view` | List configured compliance schedules and live scheduler status (`ComplianceSchedulerStatus`). |
| `POST` | `/api/compliance/schedules` | `compliance.schedules.manage` | Create a new recurring compliance schedule. |
| `PATCH` | `/api/compliance/schedules/:id` | `compliance.schedules.manage` | Update schedule settings (supports `expectedVersion` for optimistic locking). |
| `DELETE` | `/api/compliance/schedules/:id` | `compliance.schedules.manage` | Delete a schedule (persisted snapshots remain intact). |
| `POST` | `/api/compliance/schedules/:id/trigger` | `compliance.schedules.manage` | Trigger an immediate manual execution (`triggerType: 'manual'`). |
| `GET` | `/api/compliance/schedules/:id/runs` | `compliance.view` | List historical runs for a specific schedule. |
| `GET` | `/api/compliance/schedule-runs` | `compliance.view` | List recent compliance schedule executions across all schedules. |
| `GET` | `/api/compliance/management-overview` | `compliance.view` or `remediation.view` | Executive governance overview combining posture trends, critical regressions, overdue remediations, and expiring risk acceptances. |
| `GET` | `/api/compliance/trends` | `compliance.view` | Historical compliance posture trend series (`strictCompliancePercent`, `evidenceCoveragePercent`) from persisted snapshots. |

---

## RBAC Matrix

| Role | `compliance.view` | `compliance.assess` | `compliance.schedules.manage` |
| :--- | :---: | :---: | :---: |
| Viewer | Yes | No | No |
| SOC Analyst | Yes | Yes | No |
| Auditor | Yes | No | No |
| Security Manager | Yes | Yes | Yes |
| Administrator | Yes | Yes | Yes |
| Super Admin | Yes | Yes | Yes |

---

## Audit & Operational Alerting

Schedule creation, updates, deletion, interrupted recovery, missed slots, and run failures are written to the Stage 9D tamper-evident hash-chained `audit_events` ledger under the `compliance_scheduling` operation category. Missed schedules emit the `compliance_schedule_missed` Stage 9C operational alert via `OperationalAlertService.recordDomainAlert`.
