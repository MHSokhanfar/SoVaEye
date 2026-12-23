# SoVaEye Enterprise — SQLite Database Failure Handling

SoVaEye Enterprise persists operational, IAM, compliance, remediation, delivery, and hash-chained audit records in a single-node **SQLite database in WAL mode** (`node:sqlite`, Schema v15).

---

## 1. Durability & Concurrency Configuration

- **Journal Mode:** `WAL` (`PRAGMA journal_mode = WAL`) — allows concurrent readers alongside a single writer and crash-safe replay of committed transactions.
- **Synchronous Mode:** `FULL` (`PRAGMA synchronous = FULL`) — prioritizes durability across unexpected power loss or host crashes.
- **Foreign Keys:** Enforced (`PRAGMA foreign_keys = ON`).
- **Busy Timeout:** Configured (`PRAGMA busy_timeout`) plus bounded application-level retry (`runInTransactionWithRetry`) for transient contention.

---

## 2. Structured SQLite Error Classification

All database errors captured by `DatabaseReliabilityMonitor` (`src/ops/reliability/databaseReliability.ts`) are classified deterministically into safe operational categories with sanitized messages:

| Category | Retryable? | Critical? | Operational Meaning & Behavior |
|---|---|---|---|
| `sqlite_busy` | Yes (bounded) | No | Transient writer lock contention. Retried with bounded jittered backoff (`runInTransactionWithRetry`). Escalates cleanly if retries exhaust. |
| `sqlite_locked` | Yes (bounded) | No | Table/shared-cache lock contention. Retried with bounded jittered backoff. |
| `sqlite_full` | No | Yes | Disk or database page limit full. Fails fast; never corrupts committed rows. Free disk space immediately. |
| `sqlite_readonly` | No | Yes | Filesystem permissions or read-only mount. Fails fast; check OS permissions and mount status. |
| `sqlite_corrupt` | No | Yes | Database page/B-tree corruption or malformed file. **Never auto-deleted or silently recreated.** Restore from verified backup. |
| `sqlite_ioerr` | No | Yes | Underlying disk I/O error. Check host storage health (`dmesg`, SMART) and prepare backup restore. |
| `sqlite_cantopen` | No | Yes | Missing directory, broken path, or permission denial on DB/WAL/SHM files. |
| `sqlite_constraint` | No | No | Integrity/uniqueness/foreign-key constraint violation; transaction rolled back cleanly. |
| `database_closed` | No | Yes | Operation attempted during shutdown or after close. |

---

## 3. Non-Destructive Integrity Policy

SoVaEye enforces a strict **zero silent data destruction** policy:
1. Readiness and Reliability telemetry run non-destructive integrity checks (`PRAGMA quick_check`).
2. If `integrityStatus === 'failed'` or `sqlite_corrupt` occurs:
   - The database status transitions to `unhealthy` and `/api/ready` fails.
   - SoVaEye **never** automatically deletes, truncates, or recreates `sovaeye.sqlite`.
3. Operators must preserve the damaged file (plus `-wal` and `-shm`) for forensic inspection and recover using a verified local or off-site backup via the Restore Coordinator.

---

## 4. Handling Specific Database Failures

### Elevated `busyRetriesSucceeded` / `slowOperationsCount`
- Inspect **SQLite Database Reliability & Contention** in **Reliability & Resilience**.
- Verify no external scripts or host backup agents are holding direct OS file locks on `sovaeye.sqlite`.
- Confirm WAL file size (`walFileSizeBytes`) is not growing unbounded due to a stalled long-running reader.

### `sqlite_full` (Disk Exhausted)
1. Stop triggering new assessments/backups.
2. Free host disk space on the data volume (prune old non-essential host logs or verify off-site replicated backups before applying retention).
3. Run `POST /api/admin/reliability/reconcile` after space is restored to confirm all 9 workflows and the audit hash chain are consistent.

### `sqlite_readonly` or `sqlite_cantopen`
1. Verify process UID/GID owns the data directory and `sovaeye.sqlite`, `sovaeye.sqlite-wal`, and `sovaeye.sqlite-shm`.
2. Verify the mount point has not remounted read-only due to kernel I/O errors.

### `sqlite_corrupt`
1. Stop SoVaEye gracefully (`SIGTERM`).
2. Copy `sovaeye.sqlite*` to a quarantine directory for forensics.
3. Restore the latest SHA-256 verified backup (local or replicated from S3-compatible off-site storage) following [Disaster Recovery Testing](./DISASTER_RECOVERY_TESTING.md).
4. Verify `audit_hash_chain` validity and schema version (`v15`) after startup.
