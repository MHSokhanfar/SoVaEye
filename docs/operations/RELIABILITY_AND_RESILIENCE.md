# SoVaEye Enterprise — Reliability & Resilience Engineering

> **Operational Readiness Classification:** `Enterprise Pilot-Ready`  
> **Deployment Model:** Single-Node Node.js + SQLite WAL (`node:sqlite`, Schema v15)  
> **External Vendor Validation:** `0/11` real external vendor environments verified (all 11 adapters and 6 integration boundaries verified locally with deterministic mocks and fault injection)

---

## 1. Architectural Boundaries & Honest Scope

SoVaEye Enterprise is designed for **single-node operational reliability** with durable SQLite Write-Ahead Logging (WAL), bounded background workers, circuit-breaker fault isolation, deterministic startup recovery, and verified local + off-site disaster recovery.

**What Stage 9H Guarantees:**
- Deterministic startup/shutdown lifecycle with explicit traffic gating, component startup outcomes, and bounded worker drain (`SIGTERM` / `SIGINT`).
- Crash-safe restart reconciliation across **9 durable operational workflows** without silently dropping queued security events or auto-retrying uncertain non-idempotent external writes.
- Structured SQLite failure classification (`SQLITE_BUSY`, `SQLITE_LOCKED`, `SQLITE_FULL`, `SQLITE_READONLY`, `SQLITE_CORRUPT`, `SQLITE_IOERR`, `SQLITE_CANTOPEN`, `SQLITE_CONSTRAINT`) with bounded transient busy/lock retries and non-destructive integrity inspection.
- Circuit-breaker fault isolation (`closed -> open -> half_open -> closed`) across all **6 external integration boundaries** (`ai_providers`, `slack_webhooks`, `webhook_delivery`, `splunk_hec`, `splunk_es_rest`, `s3_backup_storage`) with retry-storm suppression and zero TLS/SSRF/allowlist bypasses.
- Visibility into all **8 background workers**, memory/disk/queue pressure, and RBAC-protected operator recovery controls (`/api/admin/reliability/*` and **Administration → System Operations → Reliability & Resilience**).

**What SoVaEye Does NOT Claim:**
- **No multi-node clustering or active-active high availability (HA).** SQLite WAL is single-writer, local-filesystem bound.
- **No zero-downtime live upgrades or automatic multi-region failover.** Process restarts briefly interrupt active HTTP connections while draining workers cleanly.
- **No automatic destructive database repair.** Corrupted or unreadable SQLite files are surfaced as critical failures requiring verified backup restoration.
- **No production fault-injection endpoints.** All fault injection exists exclusively in test-only helpers (`src/ops/reliability/faultInjection.testHelper.ts`).

---

## 2. Failure-Domain Map

| Failure Domain | Mechanism | Containment & Recovery Behavior |
|---|---|---|
| **Process Lifecycle** | `OperationalRuntime` + `server.ts` signal handlers | Traffic gate flips to `503` on shutdown, idle HTTP connections closed (`closeIdleConnections`), each worker drained with a bounded timeout, SQLite closed last. |
| **SQLite Storage** | `DatabaseReliabilityMonitor` + `runInTransactionWithRetry` | Transient `SQLITE_BUSY` / `SQLITE_LOCKED` retried with bounded jitter; `FULL` / `READONLY` / `CORRUPT` fail fast with structured remediation and never delete/recreate the DB. |
| **Background Workers (8)** | Heartbeats, overlap guards, stale lease TTL | Stale webhook `processing` leases (`claimed_at` past TTL) transition to `retry_scheduled` or `dead_letter` (never infinite loops). Boot recovery marks orphaned in-progress runs safely. |
| **External Integrations (6)** | `CircuitBreakerRegistry` | Consecutive transient faults open the circuit, suppressing retry storms while preserving core SoVaEye availability. TLS verification, SSRF guards, and host allowlists remain enforced. |
| **Non-Idempotent Writes** | Splunk ES 4-gate mutation workflow | Dispatched Splunk ES mutations interrupted by crash are marked `reconciliation_required`—**never** auto-retried (`autoRetriedExternalWrites: 0`). |
| **Backup & Restore / DR** | Manifests, SHA-256 checksums, rollback snapshot | Partial backups excluded from verification; invalid manifests, SHA-256 mismatches, or missing `SecretVault` keys abort restore cleanly; failed mid-restore rolls back to pre-restore snapshot. |
| **Resource Pressure** | `ResourcePressureSnapshot` | Monitors RSS/heap, disk free space, webhook queue backpressure, and execution slot saturation; degrades health honestly with `eventsSilentlyDiscarded: 0`. |

---

## 3. Monitored Background Workers (8)

1. `webhook_delivery_worker` — Asynchronous Slack / Splunk HEC / Webhook delivery queue with bounded exponential backoff, jitter, stale processing lease expiration, and dead-letter escalation.
2. `backup_scheduler` — Recurring local backup scheduler with overlap prevention and interrupted-run recovery on boot.
3. `backup_replication_worker` — Off-site S3-compatible replication worker with SHA-256 verification and boot-time interrupted-replication reconciliation.
4. `restore_coordinator` — Single-flight restore coordinator with pre-restore rollback snapshot and maintenance traffic gating.
5. `compliance_scheduler` — Continuous compliance evaluation scheduler with overlap prevention and boot orphan recovery.
6. `observability_sla_loop` — Periodic health evaluation, alert/SLA evaluation, and stale delivery lease sweep with overlap guard and heartbeat telemetry.
7. `assessment_executor` — Bounded-concurrency enterprise assessment runner with boot orphan recovery.
8. `simulation_executor` — Bounded-concurrency security simulation runner with boot orphan recovery.

---

## 4. Reliability API Endpoints (RBAC + `Cache-Control: no-store`)

All endpoints under `/api/admin/reliability` require authenticated sessions, enforce strict RBAC, emit `Cache-Control: no-store`, and sanitize error output:

| Method & Path | Required Permission | Purpose |
|---|---|---|
| `GET /api/admin/reliability/overview` | `system.operations.view` or `settings.view` | Unified lifecycle, 8 workers, DB telemetry, 6 circuit breakers, 9-workflow consistency, resource pressure, and recent recovery events. |
| `GET /api/admin/reliability/workers` | `system.operations.view` or `settings.view` | Detailed status of all 8 background workers. |
| `GET /api/admin/reliability/reconciliation` | `system.operations.view` or `settings.view` | Non-mutating dry-run consistency inspection across all 9 workflows plus hash-chained audit verification. |
| `POST /api/admin/reliability/reconcile` | `system.operations.manage` | Runs safe, idempotent reconciliation across all 9 workflows (expires stale leases, marks orphans, verifies audit chain, **0 external writes auto-retried**) and writes an immutable audit event. |
| `POST /api/admin/reliability/circuit-breakers/:integrationKey/reset` | `system.operations.manage` | Resets an open/half-open integration circuit breaker back to `closed` without issuing outbound network traffic; audited. |

---

## 5. Related Operational Runbooks

- [Failure Recovery Runbook](./FAILURE_RECOVERY_RUNBOOK.md)
- [Background Worker Recovery](./BACKGROUND_WORKER_RECOVERY.md)
- [Database Failure Handling](./DATABASE_FAILURE_HANDLING.md)
- [Disaster Recovery Testing](./DISASTER_RECOVERY_TESTING.md)
