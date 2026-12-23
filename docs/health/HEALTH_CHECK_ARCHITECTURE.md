# Stage 9J — Self-Health Check & Diagnostics Architecture

**Classification:** Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL  
**External Vendor Validation Posture:** `0/11` live external infrastructure vendor environments validated (all built-in health checks evaluate local/runtime state and persisted metadata without issuing unsolicited external network probes).

---

## 1. Architectural Purpose & Additive Design

Stage 9J adds an evidence-driven, read-only self-health check, diagnostics, run-history comparison, and guided remediation orchestration layer to SoVaEye Enterprise. It reuses rather than duplicates existing operational engines:

| Existing Stage | Reused Capabilities |
| :--- | :--- |
| **Stage 9C (Operational Monitoring)** | `HealthMonitorService`, `AlertingService` (preserving `ALL_OPERATIONAL_ALERT_RULE_IDS.length === 19`), `observability_sla_loop`, `ObservabilityRepository` |
| **Stage 9G (Installation & Readiness)** | `InstallationConfigService.getInstallationStatus()` and `.assessReadiness()` to distinguish configuration gaps from runtime failures |
| **Stage 9H (Reliability & Resilience)** | `WorkerRegistry`, `CircuitBreakerRegistry` (6 integration keys), `StateReconciliationService`, `LifecycleCoordinator`, `BackupRestoreCoordinator` |
| **Stage 9I (Performance & Capacity)** | `PerformanceCollector` ring buffers, event-loop lag, RSS/heap usage, SQLite contention counters, queue depth telemetry |
| **Stage 8P / 9D (IAM & Immutable Audit)** | Granular RBAC (`83` total permissions after adding 7 `health.*` keys), `AuditLogService` SHA-256 hash chain |

---

## 2. Health vs. Readiness vs. Diagnostics

SoVaEye separates three operational questions cleanly:

1. **Liveness / Health (`/api/health` & Stage 9J Self-Health Checks):** Is the Node.js process responsive, is SQLite WAL intact, are background loops operating without stalls, and are memory/storage/queue budgets within bounds?
2. **Readiness (`/api/ready` & Stage 9G Synthesis):** Are deployment prerequisites satisfied (first-run setup complete, 32-byte `SecretVault` master key configured, backup directory writable, TLS/proxy configuration valid)? Exposed inside Stage 9J via `ReadinessSynthesis` and `app.installation_readiness`.
3. **Diagnostics (Stage 9J Findings & Evidence):** *Why* is a component degraded or unhealthy, what concrete evidence was measured, is the likely cause proven or a hypothesis, what is the operational impact, and what safe remediation applies?

---

## 3. Seven-State Health Vocabulary

Every check returns one of seven explicit states (never collapsing unconfigured optional features into `unhealthy`):

| State | Meaning | Affects Overall Health? |
| :--- | :--- | :--- |
| `healthy` | Component verified within configured operational thresholds. | Yes |
| `degraded` | Operational with warning/capacity pressure, stale backups, open circuit breakers, or non-blocking config gaps. | Yes (elevates overall state to `degraded`) |
| `unhealthy` | Active failure in a critical subsystem (DB integrity failure, broken audit hash chain, vault decryption failure, stopped required worker). | Yes (elevates overall state to `unhealthy`) |
| `timed_out` | Check exceeded its per-check timeout budget and was aborted via `AbortSignal`. | Yes (degrades overall state; critical check timeout marks `unhealthy`) |
| `unknown` | Check threw an unexpected internal error or could not gather evidence (isolated by registry; never crashes the run). | Yes (degrades overall state) |
| `disabled` | Feature or integration is explicitly disabled by administrator configuration. | No |
| `not_applicable` | Optional integration or feature is not configured in this deployment (e.g., no Splunk/Slack/AI providers configured). | No |

---

## 4. Nine Health Domains & 21 Built-In Read-Only Checks

All 21 built-in checks registered in `src/ops/health/builtInChecks.ts` are strictly **read-only** (`readOnly: true`) and never mutate application data or initiate outbound AI/vendor HTTP requests:

| Domain (`HealthCheckCategory`) | Built-In Checks (`checkId`) |
| :--- | :--- |
| `application_api` | `app.process_and_routes`, `app.auth_rbac_csrf`, `app.installation_readiness` |
| `database_persistence` | `db.connectivity_and_integrity`, `db.wal_locks_and_storage`, `db.backup_restore_metadata` |
| `background_workers` | `workers.webhook_delivery`, `workers.backup_and_replication`, `workers.compliance_and_observability`, `workers.execution_and_restore` |
| `assessment_engine` | `engine.catalog_integrity`, `engine.executor_and_reports` |
| `ai_providers` | `ai.provider_readiness` |
| `external_integrations` | `integrations.splunk_hec_and_es`, `integrations.slack_and_webhooks`, `workers.circuit_breaker_posture` |
| `backup_dr` | `backup.policy_and_freshness`, `backup.offsite_and_restore_readiness` |
| `secret_vault` | `crypto.secret_vault_readiness` |
| `storage_capacity` | `capacity.runtime_and_resources`, `storage.audit_and_telemetry_bounds` |

---

## 5. Execution Safety, Isolation & Bounded Resources

- **Bounded Concurrency:** `HealthCheckRegistry` enforces a worker pool bounded between `1` and `8` concurrent checks (default `4`).
- **Per-Check Timeouts & Cancellation:** Each check receives an `AbortSignal` bounded by `Math.min(check.defaultTimeoutMs, config.defaultTimeoutMs)` (configurable `500–30000 ms`). On timeout, the check returns `timed_out` cleanly without stalling remaining checks.
- **Failure Isolation:** Any thrown exception inside a single check is caught, sanitized via `redactDiagnosticString`, and recorded as `unknown` without aborting the health run.
- **Overlap Protection:** `SelfHealthService` permits only one active run at a time; concurrent run triggers fail fast with `HealthCheckConflictError` (HTTP `409 Conflict`).
- **Crash/Restart Recovery:** On startup, `OperationalDatabase.recoverInterruptedHealthRuns()` marks any persisted `running` runs from an abruptly terminated process as `cancelled` with an explicit crash-recovery note.

---

## 6. Persistent Storage (SQLite Schema v17)

Migration `v17_self_health_diagnostics` in `src/ops/database.ts` adds five additive tables (preserving all v1–v16 tables and WAL pragmas):

1. `health_check_runs` — Run metadata, trigger (`manual`, `scheduled`, `category`), overall state, summary counts, duration, actor, correlation ID.
2. `health_check_results` — Per-check state, severity, sanitized evidence JSON, measured values, likely cause, hypothesis flag, operational impact, remediation guidance.
3. `health_diagnostic_findings` — Deduplicated active/historical findings keyed by `finding_key` with `first_seen_at`, `last_seen_at`, `occurrence_count`, and status (`open`, `recovered`, `remediated`).
4. `health_remediation_executions` — Explicit administrator approvals, precondition results, execution outcome, pre/post verification snapshots, and audit correlation IDs.
5. `health_check_schedule_config` — Singleton persisted configuration for scheduled intervals, enabled categories, timeout/concurrency bounds, and customizable thresholds.

---

## 7. Single-Node Deployment Boundary

Stage 9J is designed and verified for SoVaEye's authoritative **Single-Node Node.js + Embedded SQLite WAL** deployment model. Multi-node distributed consensus, clustered worker coordination, or external database health checks are outside the Stage 9J scope.
