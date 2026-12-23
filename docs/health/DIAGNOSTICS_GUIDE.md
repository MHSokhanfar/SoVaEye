# Stage 9J — Self-Health Diagnostics & Troubleshooting Guide

This guide explains how SoVaEye's Stage 9J diagnostics engine separates observed evidence from hypotheses, sanitizes sensitive data, tracks regressions across runs, and helps operators pinpoint root causes rapidly.

---

## 1. Evidence vs. Hypothesis Discipline

Every non-healthy check produces a structured `HealthDiagnosticFinding` containing:

- **Observed Evidence (`evidence` & `measuredValues`):** Deterministic metrics and metadata directly measured during the check (for example: SQLite `PRAGMA quick_check` status, WAL file size in bytes, stale lease count, backup age in hours, event-loop lag p95 in milliseconds, or circuit breaker state).
- **Likely Cause (`likelyCause`) & Hypothesis Indicator (`causeIsHypothesis`):**
  - When `causeIsHypothesis: false`, the cause is directly verified by local evidence (e.g., `SOVAEYE_SECRETS_MASTER_KEY` is missing or malformed, or no local backup exists in the backup directory).
  - When `causeIsHypothesis: true`, the diagnostic surfaces the most probable operational cause while clearly signaling that upstream or environmental verification is still required (e.g., sustained memory pressure or upstream webhook timeouts causing an open circuit breaker).
- **Operational Impact (`operationalImpact`):** Explains which SoVaEye capabilities are degraded or blocked if left unresolved.
- **Remediation Guidance (`remediation`):** Step-by-step operator instructions, verification method, and—only when strictly applicable—a linked allowlisted safe remediation action ID.

---

## 2. Severity Classification

| Severity | Operational Meaning | Stage 9C Alert Integration |
| :--- | :--- | :--- |
| **Critical** | Immediate threat to data integrity, security enforcement, or core platform availability (e.g., SQLite integrity failure, broken audit hash chain, vault decryption failure, zero active Super Admins). | Emits deduplicated Stage 9C operational alert (`self_health:<findingKey>`). |
| **High** | Active subsystem failure or severe capacity pressure (e.g., stopped delivery worker with pending queue, expired RPO without verified backup, memory/event-loop critical threshold breach). | Emits deduplicated Stage 9C operational alert (`self_health:<findingKey>`). |
| **Medium** | Operational degradation or warning condition (e.g., open integration circuit breaker, stale leases, high WAL size, blocking Stage 9G setup warnings). | Persisted in Diagnostics & Overview; does **not** emit noisy Stage 9C incident alerts. |
| **Low / Info** | Informational or minor advisory condition (e.g., unconfigured optional integrations marked `not_applicable`). | Persisted for auditability; zero alert noise. |

---

## 3. Secret Redaction Guarantees

All strings, error messages, stack traces, evidence payloads, and approval notes pass through `src/ops/health/secretSanitizer.ts` (`redactDiagnosticString` and `sanitizeDiagnosticObject`) **before** persistence or API serialization:

- Redacts sensitive object keys (`password`, `secret`, `token`, `apiKey`, `authorization`, `cookie`, `privateKey`, `masterKey`, `webhookUrl`, `dsn`, `connectionString`, `credential`, `salt`, `hash`).
- Masks secret string patterns including `Bearer <token>`, `sk-...` / `ghp_...` / `xoxb-...` / `AIza...` tokens, Slack incoming webhook URLs (`https://hooks.slack.com/services/...`), PEM private key blocks, high-entropy 64-character hex keys (such as `SOVAEYE_SECRETS_MASTER_KEY`), and embedded basic-auth URL credentials.
- Enforces depth (`<= 6`), array length, key count, and string length bounds to prevent payload amplification or circular-reference crashes.

---

## 4. Historical Run Comparison, Regressions & Recoveries

Every completed health run is persisted in SQLite (`health_check_runs` + `health_check_results`). Operators can compare any two runs via **Administration → System Health → History** or `GET /api/admin/health/runs/compare?baseRunId=...&targetRunId=...`:

- **Regressions:** Checks whose state worsened between `baseRun` and `targetRun` (for example, `healthy → degraded` or `degraded → unhealthy`).
- **Recoveries:** Checks whose state improved between `baseRun` and `targetRun` (for example, `unhealthy → healthy` or `degraded → healthy`).
- **Persistent Issues:** Checks that remained `degraded`, `unhealthy`, `timed_out`, or `unknown` across both runs.
- **Unchanged Healthy / Not Applicable:** Checks that remained stable without degradation.

Additionally, `health_diagnostic_findings` tracks `first_seen_at`, `last_seen_at`, and `occurrence_count` across consecutive runs, automatically marking findings as `recovered` when a subsequent full or targeted run verifies the check back to `healthy`.

---

## 5. Common Diagnostic Playbooks

### A. Unconfigured Optional Integrations (`not_applicable`)
When AI providers, Splunk HEC, Splunk ES, Slack, or S3 off-site backup storage are not configured, their checks report `not_applicable` (`severity: Info`). This is expected and does **not** degrade overall system health.

### B. Idle Background Workers (`healthy`)
Scheduled workers (compliance scheduler, backup scheduler, off-site replication) that are waiting for their next tick with zero errors report `healthy`. Only stopped required workers, stale leases, or repeated execution failures trigger `degraded` or `unhealthy`.

### C. High WAL Size or SQLite Contention (`db.wal_locks_and_storage`)
1. Inspect `measuredValues.walSizeBytes` and `measuredValues.busyErrors` in **Diagnostics**.
2. Confirm no long-running restore or backup operation is active.
3. If WAL size exceeds threshold (`walSizeWarningBytes`, default 64 MiB), operators with `health.remediation.execute` may run the safe, allowlisted **SQLite WAL Passive Checkpoint** (`run_wal_passive_checkpoint`) and verify recovery.

### D. Open Integration Circuit Breaker (`workers.circuit_breaker_posture`)
1. Inspect the affected `integrationKey` (`ai_providers`, `slack_webhooks`, `webhook_delivery`, `splunk_hec`, `splunk_es_rest`, `s3_backup_storage`) and recent failure summary.
2. Verify upstream endpoint availability outside SoVaEye or via the explicit Stage 9G integration connectivity test.
3. Once upstream stability is confirmed, use the allowlisted **Reset Open Integration Circuit Breaker** (`reset_open_circuit_breaker`) action with a documented approval note.
