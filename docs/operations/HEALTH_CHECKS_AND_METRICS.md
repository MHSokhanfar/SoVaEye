# SoVaEye Enterprise — Health Checks & Operational Metrics Reference (Stage 9C)

**Product:** SoVaEye Enterprise  
**Scope:** Liveness vs readiness probe semantics, unified health API schema, bounded historical metrics, and Prometheus exposition format.

## 1. Liveness vs. Readiness Probes

| Endpoint | Auth | HTTP Status | Purpose |
| --- | --- | --- | --- |
| `GET /api/health` | Unauthenticated | Always `200` while Node.js HTTP server responds | Process liveness probe (`{ status: "ok", state: "healthy", app, version, uptimeSeconds }`). Never exposes secrets or internals. |
| `GET /api/ready` | Unauthenticated | `200` when ready, `503` during shutdown, restore write-freeze, or DB outage | Traffic readiness probe (`{ ready, state, app, version, checks: { database, migrations, acceptingTraffic } }`). Optional integration failures do **not** flip readiness to `503`. |
| `GET /api/ops/health/summary` | `system.operations.view` | `200` | Full 11-component unified health snapshot, worker observability, backup/DR posture, storage utilization, and integration health. |
| `GET /api/ops/diagnostics` | `system.operations.view` | `200` | Detailed runtime diagnostics, SQLite table counts, memory usage, and recent audited failures. |

### Kubernetes / Reverse Proxy Guidance

- Configure **livenessProbe** against `GET /api/health`.
- Configure **readinessProbe** against `GET /api/ready`.
- Do **not** point unauthenticated infrastructure probes at `/api/ops/*` endpoints; those endpoints require authenticated RBAC sessions (`system.operations.view`).

## 2. Operational Metrics Endpoint

`GET /api/ops/metrics` (requires `system.operations.view`) returns bounded operational metrics without expensive full-table SQLite scans:

### JSON Format (Default)

Returns:

- `retentionBounds`: `{ maxHistoryPoints, currentHistoryPoints, maxAgeHours }` (defaults: `288` points, `168` hours).
- `current`:
  - `backupCountTotal`, `backupSuccessRatePercent`, `avgBackupDurationMs`, `lastBackupSizeBytes`
  - `replicationCountTotal`, `replicationSuccessRatePercent`, `avgReplicationDurationMs`
  - `restoreCountTotal`, `lastRestoreDurationMs`
  - `storageUsedBytes`, `storageCapacityBytes`, `storageUtilizationPercent`
  - `workerFailureCount`, `deliveryQueuedCount`, `deliveryDeadLetterCount`
  - `alertCountsBySeverity`: `{ critical, warning, info }`
- `history`: Ring-buffered array of `MetricsHistoryPoint` samples persisted atomically in `<backupDir>/.ops-metrics-history.json`.

### Prometheus Text Exposition Format

`GET /api/ops/metrics?format=prometheus` (requires `system.operations.view`) returns `Content-Type: text/plain; version=0.0.4; charset=utf-8` with the following sanitized gauges:

- `sovaeye_uptime_seconds`
- `sovaeye_overall_health_state` (`1=healthy`, `0.5=degraded`, `0=unhealthy`, `-1=disabled`)
- `sovaeye_component_health_state{component="...",state="..."}`
- `sovaeye_worker_running{worker="..."}`
- `sovaeye_worker_consecutive_failures{worker="..."}`
- `sovaeye_backup_storage_used_bytes`
- `sovaeye_backup_storage_utilization_percent`
- `sovaeye_backup_age_hours` (emitted when a verified local backup exists)
- `sovaeye_backup_success_rate_percent` (emitted when scheduled backup runs exist)
- `sovaeye_replication_success_rate_percent` (emitted when replication runs exist)
- `sovaeye_delivery_dead_letter_total`
- `sovaeye_active_alerts{severity="critical|warning|info"}`

No credentials, URLs, hostnames, tokens, or error messages are ever emitted in Prometheus labels or values.

## 3. Bounded Retention Guarantees

- Historical metrics are stored in `<backupDir>/.ops-metrics-history.json` and pruned on every load and save by both maximum sample count (`maxHistoryPoints`) and maximum age (`maxAgeHours`).
- No new unbounded SQLite tables are created; SQLite schema remains at `v12`.
- Periodic sampling runs every 5 minutes (configurable via runtime options) and is cleanly cancelled during graceful runtime shutdown.
