# SoVaEye Enterprise — Alerting & Incident Management Guide (Stage 9C)

**Product:** SoVaEye Enterprise  
**Scope:** Configurable operational alert rules, deduplication, cooldown enforcement, DeliveryEngine webhook routing, incident lifecycle, and secret redaction.

## 1. Alerting Architecture

Stage 9C alerting is implemented in `src/ops/operationalAlerting.ts` and reuses the existing Stage 8O-A Webhook Delivery Engine (`DeliveryEngine`) for all outbound alert notifications:

- **No parallel webhook sender**: Outbound alert webhooks are enqueued into `DeliveryEngine.enqueue()` as `generic_https_webhook` deliveries with `eventType = ops.alert.<ruleId>`.
- **Inherited security & reliability controls**: Every configured alert destination URL is validated through `DeliveryEndpointSecurity` (HTTPS-only, no embedded credentials, strict `SOVAEYE_DELIVERY_ALLOWED_HOSTS` enforcement, DNS pinning, SSRF rejection, redirects disabled, bounded retries with exponential backoff, and dead-letter auditing).
- **Zero retry loops outside DeliveryEngine**: Alert evaluation never runs an inline retry loop.
- **Durable bounded incident ledger**: Active alerts and incident history are stored atomically in `<backupDir>/.ops-alerts-ledger.json` (max 120 alert records and 250 incident entries), surviving server restarts and database restores without causing unbounded SQLite growth.

## 2. Supported Operational Alert Rules (11)

| Rule ID | Default Severity | Trigger Condition |
| --- | --- | --- |
| `scheduled_backup_failed` | `critical` | Most recent scheduled backup run(s) failed or were interrupted. |
| `backup_schedule_missed` | `warning` | Enabled schedule has an elapsed unexecuted slot pending recovery. |
| `backup_rpo_exceeded` | `critical` | Latest verified local backup age exceeds `rpoMaxAgeHours`. |
| `remote_replication_failed` | `critical` | Latest off-site replication failed or was interrupted (local backup preserved). |
| `remote_verification_failed` | `critical` | Off-site backup failed remote checksum, manifest, or size verification. |
| `storage_capacity_exceeded` | `warning` / `critical` | Local backup storage exceeds `storageWarnPercent` (warning) or `storageCriticalPercent` (critical). |
| `restore_failed_or_rolled_back` | `critical` | Most recent database restore failed or rolled back. |
| `background_worker_stopped` | `critical` / `warning` | Enabled background worker stopped (`critical`) or heartbeat expired (`warning`). |
| `database_health_failed` | `critical` | SQLite database ping or migration check failed. |
| `secret_vault_unavailable` | `critical` / `warning` | `SOVAEYE_PROVIDER_SECRET_KEY` missing or invalid. |
| `critical_integration_degraded` | `warning` | Configured external integration group reporting degraded connectivity. |

## 3. Deduplication, Cooldown & Auto-Resolution

1. **Deduplication**: Alerts are fingerprinted by `<ruleId>:<resourceKey>`. Repeated evaluations while a condition persists increment `occurrenceCount` on the existing active alert rather than creating duplicate alerts.
2. **Cooldown Enforcement**: Within `cooldownSeconds` (default `900s`) of `lastDispatchedAt`, repeated evaluations suppress outbound webhook re-dispatch and increment `suppressedByCooldownCount`, preventing alert storms.
3. **Severity Escalation**: If an active alert escalates (for example, `storage_capacity_exceeded` transitioning from `warning` to `critical`), the escalation bypasses cooldown, dispatches immediately, and records an `escalated` incident entry.
4. **Auto-Resolution**: Once an evaluation confirms a condition has cleared, the active or acknowledged alert automatically transitions to `resolved` with a `resolvedAt` timestamp and incident timeline entry.

## 4. Operator Workflow & API Reference

- **Inspect active alerts & incidents**: `GET /api/ops/alerts` (`system.operations.view`)
- **Read thresholds & routing**: `GET /api/ops/alerts/config` (`system.operations.view`)
- **Update thresholds, rule severities & webhook URLs**: `PUT /api/ops/alerts/config` (`system.operations.manage`)
- **Trigger immediate evaluation**: `POST /api/ops/alerts/evaluate` (`system.operations.manage`)
- **Acknowledge active alert**: `POST /api/ops/alerts/:alertId/acknowledge` (`system.operations.manage`)

All configuration changes, alert triggers, and operator acknowledgements are written to the tamper-evident audit log (`ops.alert_config_updated`, `ops.alert_triggered`, `ops.alert_acknowledged`).

## 5. Payload Sanitization & Redaction

Before storing or enqueueing any alert, SoVaEye scrubs all titles, messages, and metadata values through `redactSecretString`, `redactSecretsInString`, and `redactRemoteStorageError`, strips multi-line stack traces, and masks sensitive field names (`password`, `secret`, `token`, `key`, `authorization`, `cookie`, `credential`, `bearer`) with `[REDACTED]`.
