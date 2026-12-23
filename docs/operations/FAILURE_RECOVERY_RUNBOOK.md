# SoVaEye Enterprise — Failure Recovery Runbook

This runbook provides step-by-step operator procedures for recovering from operational faults in single-node SoVaEye Enterprise deployments without losing audit integrity or triggering duplicate external actions.

---

## 1. Unexpected Process Crash or Unclean Restart

### What Happens Automatically on Boot
When SoVaEye starts after an unexpected process termination (`SIGKILL`, OOM kill, host reboot):
1. SQLite opens in WAL mode and replays committed WAL frames automatically.
2. Startup reconciliation inspects all durable tables and ledgers:
   - Interrupted `assessments` and `simulation_runs` are marked failed/recovered.
   - In-flight `webhook_deliveries` (`processing`) are transitioned safely without silent deletion.
   - Dispatched `splunk_es_mutation_requests` are marked `reconciliation_required` (never auto-retried).
   - Interrupted restore records, scheduled backup runs, off-site replications, and compliance runs are marked interrupted/failed cleanly.
   - Expired risk acceptances are transitioned.

### Operator Verification Steps
1. Open **Administration → System Operations → Reliability & Resilience** (or `GET /api/admin/reliability/overview`).
2. Review **Application Lifecycle & Boot Recovery** to confirm `phase: running` and inspect `bootRecoveryTotals`.
3. Inspect **Durable Workflow Consistency (9 Workflows)**:
   - Confirm `audit_hash_chain` reports `consistent` (`auditChainValid: true`).
   - If any workflow reports `attention_required` or orphans > 0, click **Run Safe Reconciliation** (`POST /api/admin/reliability/reconcile`).
4. For any `splunk_es_mutations` in `reconciliation_required`:
   - Verify target notable event state directly inside Splunk ES before deciding whether to submit a new operator-approved mutation. **Never** assume an interrupted write did or did not complete remotely.

---

## 2. External Integration Outage & Open Circuit Breakers

### Symptoms
- One of the 6 circuit breakers (`ai_providers`, `slack_webhooks`, `webhook_delivery`, `splunk_hec`, `splunk_es_rest`, `s3_backup_storage`) transitions to `OPEN` or `HALF_OPEN`.
- `retryStormSuppressed: true` is displayed alongside the last failure category (`network_timeout`, `connection_reset`, `rate_limited_429`, `server_error_5xx`, `tls_error`, `ssrf_blocked`, etc.).
- Core SoVaEye UI, authentication, local assessments, and compliance evaluation remain operational.

### Recovery Procedure
1. **Diagnose Root Cause First:**
   - For `tls_error` or `ssrf_blocked`: inspect certificate trust, endpoint URL, and `DELIVERY_ALLOWED_HOSTS` / integration allowlists under **Installation & Config**. Never disable TLS verification or SSRF guards.
   - For `rate_limited_429` or `server_error_5xx`: confirm external vendor availability and rate limits.
   - For `auth_failure`: rotate or verify credentials in **Integrations** or **AI Providers**.
2. **Wait for Automatic Half-Open Probe OR Reset Safely:**
   - After cooldown expires, the breaker automatically allows a single probe (`half_open`) and closes on success.
   - Once the underlying outage is confirmed resolved, an authorized administrator (`system.operations.manage`) may click **Reset Circuit** (`POST /api/admin/reliability/circuit-breakers/:integrationKey/reset`) to return state to `CLOSED`. Resetting performs **zero outbound network requests** and records an immutable audit event.
3. **Replay Dead-Lettered Deliveries (Optional):**
   - Review dead-lettered webhook/Slack/HEC records in **Integrations → Deliveries** and explicitly retry only verified safe events.

---

## 3. Resource Exhaustion & Operational Degradation

### Disk Space Pressure
1. Inspect `resources.disk` in **Reliability & Resilience** and storage usage in **Backup & Recovery**.
2. Verify backup retention policies are pruning old local backups after off-site replication succeeds.
3. Free filesystem capacity before triggering new backups or restores. **Never delete `sovaeye.sqlite`, `-wal`, or `-shm` manually.**

### Memory (RSS / Heap) Pressure
1. Check active concurrency (`assessments` and `simulations`) in **Resource Pressure & Operational Degradation**.
2. Allow in-flight assessments to drain, then perform a graceful restart (`SIGTERM`) during a maintenance window so `ShutdownDrainSummary` completes cleanly.

### Webhook Queue Backpressure
- Queued security events are **never silently discarded** (`eventsSilentlyDiscarded: 0`).
- If `webhookQueuedCount + webhookRetryScheduledCount` exceeds the backpressure threshold, inspect failing target endpoints, fix or disable broken targets, and drain dead-letter records explicitly.

---

## 4. Graceful Shutdown & Maintenance Restarts

1. Send `SIGTERM` (standard `systemd` / container stop signal).
2. SoVaEye immediately flips readiness (`/api/ready`) to `503`, stops accepting new work, closes idle HTTP connections, drains all background workers within bounded timeouts, and closes SQLite cleanly.
3. Wait for process exit code `0` before performing host-level filesystem snapshots or upgrades.
