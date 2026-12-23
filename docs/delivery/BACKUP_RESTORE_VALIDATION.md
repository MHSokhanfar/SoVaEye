# SoVaEye v1.0.0 — Backup and Restore Validation Procedure

Every enterprise pilot installation should execute and verify at least one complete **backup + preflight + restore drill** before entering regular operation.

---

## 1. Local Online Backup Verification

1. Navigate to **Administration → Backup & Recovery**.
2. Click **Create Backup Now** (uses SQLite online WAL backup API without taking the server offline).
3. Verify the newly listed backup artifact shows:
   - Valid SHA-256 checksum
   - `PRAGMA integrity_check`: `ok`
   - Recorded schema version and byte size
4. Confirm the backup file exists on disk under `SOVAEYE_BACKUP_DIR` with restricted permissions (`0600` inside a `0700` directory).

CLI equivalent (optional):
```bash
SOVAEYE_DB_PATH=/var/lib/sovaeye/data/sovaeye.sqlite \
SOVAEYE_BACKUP_DIR=/var/lib/sovaeye/backups \
npx tsx scripts/backup-cli.ts list
```

---

## 2. Retention Policy Verification

1. In **Administration → Backup & Recovery**, confirm retention settings match your pilot policy (`SOVAEYE_BACKUP_MAX_COUNT`, `SOVAEYE_BACKUP_MAX_AGE_DAYS`, `SOVAEYE_BACKUP_MAX_TOTAL_BYTES`).
2. Confirm automated backup schedules execute and record clean heartbeat timestamps.

---

## 3. Off-Site S3 Replication Validation (When Enabled)

1. Verify `SOVAEYE_BACKUP_REMOTE_ENABLED=true` and endpoint uses `https://` with valid server-side credentials.
2. Trigger replication of a verified local backup snapshot.
3. Confirm the remote object SHA-256 digest matches the local artifact SHA-256 digest and no credentials appear in server logs or UI responses.

---

## 4. Transactional Restore Drill (Pilot Validation)

> **Important:** Perform restore drills during a scheduled maintenance window. Ensure `SOVAEYE_PROVIDER_SECRET_KEY` is safely backed up outside SQLite before restoring.

1. Record a verifiable marker (for example, create a temporary test role or note the latest audit log sequence number).
2. Trigger **Restore** from a verified local or remote backup in **Administration → Backup & Recovery**.
3. Review the **Restore Preflight Checks** (must all pass before confirmation):
   - SHA-256 artifact integrity verification
   - SQLite `PRAGMA integrity_check`
   - Schema version compatibility
   - IAM Super Admin consistency
   - SecretVault key compatibility
4. Confirm restore execution:
   - SoVaEye automatically creates a pre-restore local safety snapshot before replacing live data.
   - Post-restore, **zero** external integrations automatically reconnect until an administrator reviews and re-enables them.
5. Verify post-restore state:
   - Sign in as Super Admin.
   - Verify audit chain integrity in **Administration → Audit & Governance**.
   - Run **Administration → System Health → Overview → Run Full Health Check**.
   - Confirm encrypted AI provider/integration records decrypt cleanly (confirming `SOVAEYE_PROVIDER_SECRET_KEY` alignment).
