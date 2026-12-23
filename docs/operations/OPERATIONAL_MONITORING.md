# SoVaEye Enterprise — Operational Monitoring Guide (Stage 9C)

**Product:** SoVaEye Enterprise  
**Scope:** Unified operational health model, backup & DR posture monitoring, background worker observability, and Administration UI monitoring workflows.

## 1. Architecture Overview

SoVaEye Enterprise consolidates operational monitoring directly on top of the existing runtime architecture rather than introducing a parallel monitoring framework:

- **Unified Health Service** (`src/ops/operationalHealth.ts`): Aggregates live state across 11 operational dimensions from SQLite, `ProviderSecretVault`, `DeliveryEngine`, `BackupScheduler`, `BackupReplicationManager`, `BackupRestoreCoordinator`, `AssessmentLifecycleManager`, `EnterpriseSimulationManager`, and registered integrations.
- **Alerting & Incident Service** (`src/ops/operationalAlerting.ts`): Evaluates 11 configurable operational alert rules, enforces deduplication and cooldowns, persists bounded incident ledgers atomically outside SQLite (`<backupDir>/.ops-alerts-ledger.json`), and routes outbound alert notifications exclusively through the existing Stage 8O-A `DeliveryEngine`.
- **Bounded Operational Metrics** (`src/ops/operationalMetrics.ts`): Captures ring-buffered operational trend samples (`<backupDir>/.ops-metrics-history.json`, default ceiling 288 samples / 168 hours) and provides both JSON and Prometheus text exposition formats.
- **Consolidated Administration UI** (`Administration → System Operations`): Presents **Operational Health**, **Alerts & Incidents**, **Metrics & Trends**, and **Runtime Diagnostics** in a single workspace with drill-down links to **Backup & Recovery**, **AI Providers**, **Platform Config**, and **Integrations & CLI**.

## 2. Unified Health Model

Every monitored component reports one of five explicit states:

| State | Meaning |
| --- | --- |
| `healthy` | Component is operating within configured thresholds and policies. |
| `degraded` | Component is functional with warnings, stale heartbeats, RPO drift, recent failures, or optional integration issues. |
| `unhealthy` | A critical component has failed (e.g., database unavailable, critical storage threshold reached, enabled core worker stopped, or invalid SecretVault key with encrypted secrets). |
| `unknown` | State cannot be determined cleanly. |
| `disabled` | Optional subsystem is intentionally disabled (e.g., automated scheduling off, off-site replication disabled, or no optional integrations configured). |

### Isolation of Optional Integrations

Failures in optional external integrations (AI Providers, Slack Webhooks, Splunk HEC, Splunk Enterprise Security, or Off-Site Backup Storage) degrade only their respective integration group and the `integrations` component. **Optional integration failures never mark the overall application `unhealthy` and never fail `/api/ready`.**

## 3. Backup & Disaster Recovery Posture Monitoring

SoVaEye explicitly tracks and never conflates the five distinct lifecycle stages of backup durability:

1. **Last Local Backup Created**: Timestamp of the newest local backup artifact.
2. **Last Local Backup Verified**: Timestamp of the newest complete Stage 9A backup carrying a verified SHA-256 manifest.
3. **Last Off-Site Replication**: Timestamp of the latest completed upload to S3-compatible off-site storage.
4. **Last Remote Copy Verified**: Timestamp when remote metadata, manifest, and downloaded SHA-256 parity verification succeeded.
5. **Last Completed Restore**: Timestamp of the latest completed controlled database restore.

Backup freshness compares the age of the latest verified local backup against `rpoMaxAgeHours` (default `24h`, warning at 75%, breach above 100%).

## 4. Background Worker Observability

SoVaEye collects sanitized operational telemetry for six workers without exposing raw payloads, credentials, or stack traces:

- `webhook_delivery_worker` (Stage 8O-A `DeliveryWorker`) — heartbeat tracked via `lastPollAt`.
- `backup_scheduler` (Stage 9B `BackupScheduler`) — heartbeat tracked via `lastHeartbeatAt`.
- `backup_replication_worker` (Stage 9B `BackupReplicationManager`) — tracks in-progress replication, pending queue, consecutive failures, and sanitized error category.
- `restore_coordinator` (Stage 9A `BackupRestoreCoordinator`) — tracks active write-frozen restores, recent failures/rollbacks, and startup recoveries.
- `assessment_executor` (`AssessmentLifecycleManager`) — tracks active concurrency and queued assessments.
- `simulation_executor` (`EnterpriseSimulationManager`) — tracks active simulation runs and startup recoveries.

When an enabled worker's heartbeat age exceeds `workerHeartbeatTimeoutSeconds` (default `180s`), its health transitions to `degraded` and triggers the `background_worker_stopped` alert rule.

## 5. Local CLI Verification

Administrators with shell access can inspect sanitized local operational health and backup/DR posture without exposing secrets:

```bash
npx tsx scripts/backup-cli.ts ops-health
```

## 6. RBAC & Security Boundaries

- `GET /api/health` and `GET /api/ready`: Unauthenticated minimal probes containing zero secrets, zero credentials, and zero sensitive internals.
- `GET /api/ops/health/summary`, `GET /api/ops/metrics`, `GET /api/ops/alerts`, `GET /api/ops/alerts/config`, `GET /api/ops/diagnostics`: Require `system.operations.view`.
- `PUT /api/ops/alerts/config`, `POST /api/ops/alerts/evaluate`, `POST /api/ops/alerts/:alertId/acknowledge`: Require `system.operations.manage`.
