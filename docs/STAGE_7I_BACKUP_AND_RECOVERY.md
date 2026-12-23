# SoVaEye — Stage 7I Backup, Restore & Disaster Recovery Guide

## 1. What Is Backed Up vs. Explicitly Excluded

SoVaEye stores persistent operational state in an embedded SQLite WAL database (`SOVAEYE_DB_PATH`).

### Included in SQLite Backups
- `schema_migrations`: Applied schema version history.
- `operator_auth_config`: Claimed operator ID and salted `scrypt` password digest (if claimed).
- `operator_sessions`: Active/revoked session metadata indexed strictly by SHA-256 token digest.
- `connection_profiles`: Infrastructure connection profile definitions (secret-free).
- `credential_references`: Non-secret metadata for `environment_variable` and `none` credential references (env var names, allowed platforms, headers — **zero secret values**).
- `app_settings`: Non-secret server application settings.
- `assessments` & `assessment_findings`: Persisted sanitized Web/API assessment summaries, full sanitized JSON reports, and normalized findings.
- `audit_events`: Structured operational audit trail (secret-redacted).

### Explicitly Excluded from Disk & Backups (By Security Design)
1. **`ephemeral_memory` infrastructure credentials:** Held strictly in volatile server RAM, cleared on restart, and never written to SQLite or backups. Operators must re-enter ephemeral secrets after restart/restore (or migrate to `environment_variable` references managed by the host secret store).
2. **Environment variable secret values (`SOVAEYE_OPERATOR_PASSCODE`, `GEMINI_API_KEY`, target API tokens in `process.env`):** Back up separately via your enterprise secret manager / host configuration management.
3. **Raw bearer session tokens & plaintext passcodes:** Never stored in SQLite (only SHA-256 digests and salted `scrypt` hashes are persisted).

---

## 2. Creating a Verified Online Backup

Because SoVaEye runs SQLite in WAL mode, **never** copy the live `.sqlite` file with plain `cp` while the server is running (doing so can capture an inconsistent snapshot missing WAL pages).

### Method A — Authenticated API (Online WAL-Safe)
```bash
curl -sS -X POST http://127.0.0.1:3000/api/ops/backup \
  -H "Authorization: Bearer $OPERATOR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"label":"pre-upgrade"}'
```
Internally, `createDatabaseBackup()` (`src/ops/backupManager.ts`):
1. Uses Node 22's native `node:sqlite` `backup()` API (`sqlite3_backup_step`) to transfer pages consistently while live traffic continues.
2. Opens the newly created backup file read-only and verifies `PRAGMA integrity_check === 'ok'`, required tables, and `schema_migrations` version.
3. Computes the SHA-256 checksum and writes a paired `.manifest.json` inside `SOVAEYE_BACKUP_DIR`.
4. Records an `ops.backup_created` audit event.

### Method B — Sanitized Configuration Export (Zero Secrets)
```bash
curl -sS http://127.0.0.1:3000/api/ops/config-export \
  -H "Authorization: Bearer $OPERATOR_TOKEN" \
  -o sovaeye-config-export.json
```
Exports connection profiles, non-secret credential metadata references, and app settings with deep secret redaction applied.

---

## 3. Verifying Backup Integrity

Before trusting any backup for disaster recovery or off-host archival:
1. Verify file checksum against `manifest.sha256`:
   ```bash
   sha256sum /var/lib/sovaeye/backups/<backupId>.sqlite
   ```
2. Programmatic verification (`verifyDatabaseBackup(backupPath, expectedSha256)` in `src/ops/backupManager.ts`):
   - Confirms file existence and exact SHA-256 match.
   - Opens read-only and checks `PRAGMA integrity_check`.
   - Verifies all 9 required tables (`schema_migrations`, `operator_auth_config`, `operator_sessions`, `connection_profiles`, `credential_references`, `app_settings`, `assessments`, `assessment_findings`, `audit_events`) and `schemaVersion >= 1`.

---

## 4. Restore & Disaster Recovery Procedure

> **Critical Rule:** Always stop the SoVaEye server process cleanly (`SIGTERM`) BEFORE restoring `SOVAEYE_DB_PATH` so no live process holds open WAL/SHM locks.

1. **Stop SoVaEye:**
   Send `SIGTERM` and wait for graceful exit (verify no `node server.ts` process remains).
2. **Verify Backup & Restore Atomically:**
   Using `restoreDatabaseBackup(backupPath, targetDbPath, expectedSha256)` (e.g., via a one-line `npx tsx` command):
   ```bash
   npx tsx -e "
     import { restoreDatabaseBackup } from './src/ops/backupManager.ts';
     console.log(restoreDatabaseBackup(
       '/var/lib/sovaeye/backups/<backupId>.sqlite',
       '/var/lib/sovaeye/sovaeye.sqlite',
       '<expected-sha256>'
     ));
   "
   ```
   What `restoreDatabaseBackup()` guarantees:
   - Refuses to modify the target if the backup fails SHA-256 or `PRAGMA integrity_check`.
   - Copies the existing target DB to a `.pre-restore.<timestamp>.bak` rollback file first.
   - Removes stale `-wal` and `-shm` sidecar files so old WAL frames cannot shadow restored pages.
   - Copies the verified backup into place and opens it via `OperationalDatabase` to confirm post-restore `PRAGMA integrity_check === 'ok'`.
   - Automatically rolls back to `.pre-restore.<timestamp>.bak` if post-restore validation fails.
3. **Restart SoVaEye & Validate:**
   Start `node server.ts` and verify:
   - `GET /api/health` -> `200`
   - `GET /api/ready` -> `200 { ready: true }`
   - Operator login succeeds and `GET /api/ops/diagnostics` shows expected `tableCounts` and `schemaVersion`.
   - Re-populate any required `ephemeral_memory` credentials (if used).

---

## 5. Migration Failure & Rollback Strategy

- All migrations in `src/ops/database.ts` execute inside explicit `BEGIN IMMEDIATE ... COMMIT` transactions with automatic `ROLLBACK` on error.
- Because SQLite DDL rollback is transactional, a failed migration leaves the previous schema intact and prevents startup.
- **Downgrading to an earlier application version:** Do **not** run destructive down-migrations against a live database. Instead, stop SoVaEye, restore the pre-upgrade verified SQLite backup taken before the upgrade, and start the prior release version.

---

## 6. Retention & Controlled Deletion

- **Automatic Expiration:** Web/API assessments receive an `expires_at` timestamp (`created_at + SOVAEYE_RETENTION_DAYS`, default 30 days) and expired terminal records are purged automatically on boot (`purgeExpiredAssessments`).
- **On-Demand Deletion:** Operators can delete individual completed/failed/cancelled assessments via `DELETE /api/assessments/:id` (requires operator auth; refuses active `running`/`queued` assessments with `409`). Deleting an assessment cascades to `assessment_findings` while **preserving** `audit_events` (and recording an `assessment.deleted` audit event).
- **Backup File Retention:** Rotate off-host backup files in `SOVAEYE_BACKUP_DIR` according to organizational policy (e.g., daily backups retained 30 days, monthly snapshots 1 year).
