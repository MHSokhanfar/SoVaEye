# Automated Backup Scheduling Operations Guide

This guide documents SoVaEye's Stage 9B durable automated backup scheduler, which extends the Stage 9A local SQLite WAL backup and retention engine (`src/ops/backupManager.ts`, `src/ops/backupRetention.ts`, `src/ops/restoreCoordinator.ts`) without replacing its snapshot format (`v2.0`) or SQLite schema (`v12`).

---

## 1. Architecture & Guarantees

| Capability | Implementation |
| --- | --- |
| **Schedule Cadence** | Daily or Weekly (`dayOfWeek` `0` = Sunday through `6` = Saturday), configurable `hour` (`0–23`), `minute` (`0–59`), and IANA `timezone` (e.g. `UTC`, `America/Los_Angeles`, `Europe/Berlin`) |
| **Durable Configuration** | Stored in SQLite `app_settings` (`backup_schedule_config_v1`) |
| **Durable Execution History** | Persisted atomically in `<backupDir>/.backup-schedule-history.json` (survives restarts and database rollbacks) |
| **Duplicate Scheduler Prevention** | Process-level singleton guard (`ACTIVE_SCHEDULERS_BY_DIR`) plus atomic host lock file `<backupDir>/.backup-scheduler-lock.json` (`SCHEDULER_DUPLICATE_INSTANCE`) |
| **Single-Flight Execution Lock** | Prevents overlapping scheduled executions; concurrent attempts record `skipped_locked` |
| **Restore Mutual Exclusion** | Skips scheduled runs (`skipped_restore_in_progress`) while a Stage 9A or Stage 9B restore is active; Stage 9A restore preflight also blocks while a scheduled backup or replication is active |
| **Missed-Schedule Recovery** | Configurable `missedRunPolicy`: `run_once_on_startup` (executes one catch-up snapshot if the latest scheduled slot elapsed while SoVaEye was offline) or `skip` |
| **Bounded Execution Timeout** | Configurable `executionTimeoutMs` (`10_000` ms – `600_000` ms; default `120_000` ms) |
| **Post-Backup Automation** | Optional sequential steps: (1) local retention enforcement, (2) off-site S3-compatible replication + remote verification, (3) independent remote retention enforcement |

> **Deployment Topology:** SoVaEye is designed for a single-instance Node.js process (`node server.ts`) with local POSIX SQLite WAL storage. Running multiple server processes against the same backup directory is rejected by the scheduler lock.

---

## 2. Configuration via Administration UI & API

### UI Path
Navigate to **Administration → Backup & Recovery → Automated Scheduling**.

### API Endpoints & RBAC

| Method | Endpoint | Required Permission(s) | Description |
| --- | --- | --- | --- |
| `GET` | `/api/ops/backups/schedule` | `backups.view` | Returns scheduler runtime status, next run timestamp, last successful run, and recent execution history |
| `PUT` | `/api/ops/backups/schedule` | `backups.create` + `system.operations.manage` | Validates IANA timezone and bounds, persists schedule, re-arms timer, records audit event |
| `POST` | `/api/ops/backups/schedule/run-now` | `backups.create` | Executes the full scheduled pipeline immediately (`manual_run_now`) |

### Configuration Schema (`PUT /api/ops/backups/schedule`)

```json
{
  "enabled": true,
  "frequency": "daily",
  "dayOfWeek": 0,
  "hour": 2,
  "minute": 30,
  "timezone": "UTC",
  "enforceLocalRetention": true,
  "replicateToRemote": true,
  "enforceRemoteRetention": false,
  "missedRunPolicy": "run_once_on_startup",
  "executionTimeoutMs": 120000
}
```

---

## 3. CLI Operations (`scripts/backup-cli.ts`)

```bash
# Inspect schedule status, next run, and last successful run
npx tsx scripts/backup-cli.ts schedule-status

# Execute the scheduled backup pipeline immediately (respects locks and restore exclusion)
npx tsx scripts/backup-cli.ts run-scheduled --label nightly-ops
```

---

## 4. Restart & Failure Behavior

1. **Interrupted Run Detection:** On startup, any history entry still marked `in_progress` is automatically reconciled to `interrupted` so operators have an accurate audit record of host crashes or forced restarts.
2. **Missed Slot Recovery:** When `enabled === true` and `missedRunPolicy === "run_once_on_startup"`, if the most recent scheduled slot elapsed without a recorded `succeeded` run for that `slotKey`, the scheduler runs one catch-up execution (`trigger: "missed_recovery"`). It never triggers a storm of backlogged runs.
3. **Replication Failure Isolation:** If local SQLite backup succeeds and passes Stage 9A verification, a subsequent remote upload or verification failure marks the scheduled run `failed` while **preserving the verified local backup on disk**.
4. **Audit Events:** Every schedule update, scheduled execution outcome, lock skip, and missed-schedule recovery writes structured audit records (excluding all secret material).
