# SoVaEye Enterprise — Background Worker Recovery Guide

SoVaEye runs **8 managed background workers and executors** inside the single-node operational runtime. Every worker enforces bounded concurrency, non-overlapping execution, structured failure reporting, and crash-safe recovery.

---

## 1. Worker Inventory & Recovery Semantics

| Worker Key | Role | Concurrency / Overlap Guard | Crash / Stall Recovery Mechanism |
|---|---|---|---|
| `webhook_delivery_worker` | Delivers Slack, Splunk HEC, and generic webhooks | Single poll loop + per-delivery lease (`claimed_at`) | Stale `processing` leases past TTL are expired by `recoverStaleProcessingLeases` -> `retry_scheduled` (bounded exponential backoff + jitter) or `dead_letter` once `attempt_count >= max_attempts`. |
| `backup_scheduler` | Executes recurring local backup schedules | In-flight guard prevents overlapping runs | Boot recovery marks any persisted `running` schedule record as interrupted/failed without corrupting completed backups. |
| `backup_replication_worker` | Replicates verified local backups to S3-compatible storage | Bounded queue + per-backup replication ledger | Boot recovery transitions interrupted `in_progress` replications to `interrupted` so operators or subsequent sweeps can re-upload safely. |
| `restore_coordinator` | Orchestrates verified database & vault restores | Strict single-flight lock + maintenance gate | Failed restores roll back automatically to the pre-restore snapshot; interrupted boot states are flagged in `.restore-history.json`. |
| `compliance_scheduler` | Evaluates recurring compliance framework schedules | In-flight guard prevents duplicate schedule runs | Boot recovery marks orphaned `running` compliance runs as failed with diagnostic reason. |
| `observability_sla_loop` | Runs periodic alert/SLA checks and stale lease sweeps | `slaLoopInFlight` overlap guard + heartbeat tracking | Records consecutive failures and last sanitized error without crashing the main Node.js event loop. |
| `assessment_executor` | Runs Enterprise Assessment Catalog modules | `MAX_CONCURRENT_ASSESSMENTS` slot limit | Boot recovery transitions orphaned `running` assessments to failed so slots are never leaked. |
| `simulation_executor` | Runs security validation simulations | `MAX_CONCURRENT_SIMULATIONS` slot limit | Boot recovery transitions orphaned `running` simulations to failed and releases slots. |

---

## 2. Detecting Stale or Degraded Workers

Inspect **Administration → System Operations → Reliability & Resilience → Background Worker Resilience** or call `GET /api/admin/reliability/workers`:

- **`heartbeatStale: true`**: A periodic loop (`observability_sla_loop`, `backup_scheduler`, `compliance_scheduler`, or `webhook_delivery_worker`) has not reported a heartbeat within its expected interval.
- **`failedOrDeadLetterCount > 0`**: One or more deliveries reached `dead_letter` or scheduled runs failed.
- **`consecutiveFailures > 0`**: Repeated execution errors occurred; inspect `lastErrorSummary` (sanitized, no secrets).

---

## 3. Safe Operator Recovery Actions

### Recovering Stale Delivery Leases or Orphaned Runs
1. Trigger **Run Safe Reconciliation** in **Reliability & Resilience** (or `POST /api/admin/reliability/reconcile`).
2. The reconciliation engine:
   - Calls `deliveryEngine.recoverStaleProcessingLeases()` to release any expired `processing` leases back to `retry_scheduled` or `dead_letter`.
   - Audits all 9 workflows for orphaned in-progress records.
   - Verifies the hash-chained audit trail (`audit_hash_chain`).
   - Emits an immutable audit log entry documenting the reconciliation run and actor.
   - Guarantees `autoRetriedExternalWrites: 0` (non-idempotent external mutations are never retried automatically).

### Handling Dead-Lettered Deliveries
- Deliveries stop retrying automatically once `attempt_count >= max_attempts` (preventing infinite retry loops and retry storms).
- Investigate the failure reason in **Integrations → Deliveries**.
- Fix target connectivity, credentials, or allowlist configuration before manually retrying individual records.

### Graceful Worker Drain on Shutdown
During `SIGTERM` / `SIGINT`, `OperationalRuntime.shutdown()` stops all workers via bounded per-worker timeouts and records a `ShutdownDrainSummary` indicating whether each worker drained cleanly or timed out, followed by closing SQLite only after workers have stopped.
