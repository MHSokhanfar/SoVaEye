# SoVaEye Enterprise — Disaster Recovery Runbook

**Audience:** Platform Administrators, SREs, and Incident Responders  
**Scope:** End-to-end recovery of SoVaEye Enterprise following data corruption, accidental destructive changes, host failure, encryption key rotation incidents, or interrupted upgrades.

---

## 1. Recovery Objectives & Prerequisites

Because SoVaEye stores operational state in local SQLite (`SOVAEYE_DB_PATH`) and local backups (`SOVAEYE_BACKUP_DIR`), actual **RPO (Recovery Point Objective)** and **RTO (Recovery Time Objective)** depend on your organization's external backup schedule and off-host archival cadence:

- **RPO:** Equals the time elapsed since the last verified backup copied off-host (e.g., hourly `systemd` timer → ≤ 1 hour RPO).
- **RTO:** Local in-place verified restore typically completes in seconds once the host is healthy; bare-metal/new-host rebuild requires provisioning Node.js 22+, restoring environment configuration (`SOVAEYE_PROVIDER_SECRET_KEY`, allowlists, CA bundles), placing the verified `.sqlite` + `.manifest.json`, and starting SoVaEye.

### Mandatory Off-Host Recovery Package
To guarantee full recoverability after total host loss, your external archival process must preserve **separately**:
1. **Verified SQLite snapshot & manifest:** `<backupId>.sqlite` and `<backupId>.manifest.json` from `SOVAEYE_BACKUP_DIR` (verify SHA-256 before archival).
2. **SecretVault Master Key(s) (stored separately in a privileged secret manager):** `SOVAEYE_PROVIDER_SECRET_KEY` (and `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` if mid-rotation).
3. **Host runtime configuration (non-secret / env template):** Outbound host/CIDR allowlists (`SOVAEYE_SPLUNK_ALLOWED_HOSTS`, `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS`, `SOVAEYE_SPLUNK_ES_ALLOWED_CIDRS`), custom TLS CA bundle path (`SOVAEYE_SPLUNK_ES_CA_CERT_PATH` / PEM bundle), and `NODE_ENV` / `PORT` / `SOVAEYE_DB_PATH` / `SOVAEYE_BACKUP_DIR`.

> **CRITICAL:** Never store `SOVAEYE_PROVIDER_SECRET_KEY` in the same archive or object storage bucket as SQLite backup files.

---

## 2. Disaster Scenarios & Step-by-Step Recovery Procedures

### Scenario A — Accidental Configuration / Data Loss (Live Server Healthy)
Use the built-in **Controlled Restore** workflow:
1. Ensure all active assessments and simulations have finished or been cancelled.
2. Sign in as **Super Admin** (`backups.restore` permission) and open **Administration → Backup & Recovery**.
3. Select the target verified snapshot and click **Restore**.
4. Review the automated **Pre-Restore Verification Checklist** (SHA-256, SQLite integrity, schema compatibility, IAM active Super Admin check, SecretVault key decryption check).
5. Type `CONFIRM_RESTORE` and click **Execute Verified Restore**.
6. Wait for the **Restore Completed & Verified** confirmation showing the automatic pre-restore recovery point filename and verified schema/integration summary.
7. If operator sessions changed in the restored snapshot, sign in again and confirm critical settings and audit log continuity.

---

### Scenario B — Live SQLite Database Corruption (Server Fails to Start)
If `OperationalDatabase` refuses startup with `DatabaseCorruptionError`:
1. **Stop the SoVaEye service** (`systemctl stop sovaeye`) so no process holds file locks on `SOVAEYE_DB_PATH`.
2. **Preserve forensic evidence** of the corrupted database and sidecars:
   ```bash
   mkdir -p /var/backups/sovaeye-forensics/$(date -u +%Y%m%dT%H%M%SZ)
   mv /var/lib/sovaeye/sovaeye.sqlite* /var/backups/sovaeye-forensics/$(date -u +%Y%m%dT%H%M%SZ)/
   ```
3. **Identify and verify the latest known-good backup** using the local CLI (with the same `SOVAEYE_PROVIDER_SECRET_KEY` loaded in the environment):
   ```bash
   SOVAEYE_BACKUP_DIR=/var/lib/sovaeye/backups \
     npx tsx scripts/backup-cli.ts list

   SOVAEYE_BACKUP_DIR=/var/lib/sovaeye/backups \
     npx tsx scripts/backup-cli.ts verify <latest_backup.sqlite>
   ```
   Confirm `"ok": true`, `"valid": true`, and `"compatible": true` under `secretVaultCompatibility`.
4. **Restore the verified snapshot cleanly** (ensure no stale `-wal` or `-shm` files exist alongside the target DB path):
   ```bash
   rm -f /var/lib/sovaeye/sovaeye.sqlite-wal /var/lib/sovaeye/sovaeye.sqlite-shm
   cp -p /var/lib/sovaeye/backups/<latest_backup.sqlite> /var/lib/sovaeye/sovaeye.sqlite
   chmod 600 /var/lib/sovaeye/sovaeye.sqlite
   ```
5. **Start SoVaEye** (`systemctl start sovaeye`) and verify `/api/ready` returns `200 OK` (`ready: true`).
6. **Confirm post-recovery health** via **Administration → Backup & Recovery** and **Audit & Governance**.

---

### Scenario C — Full Host Rebuild (Bare Metal / New VM / Container)
1. Provision a clean host with Node.js 22+ and deploy the matching or newer compatible SoVaEye release (schema compatibility requires runtime schema version ≥ backup `schemaVersion`).
2. Restore host environment configuration (`.env` / `systemd` `EnvironmentFile=` owned by root/service user, mode `0600`), including the **exact** `SOVAEYE_PROVIDER_SECRET_KEY` used when the backup was created.
3. Restore custom CA certificates if used for on-premises Splunk / Splunk ES TLS verification.
4. Retrieve the verified `<backupId>.sqlite` and `<backupId>.manifest.json` from off-host archival into `SOVAEYE_BACKUP_DIR`.
5. Run `npx tsx scripts/backup-cli.ts verify <fileName>` to confirm SHA-256 integrity, SQLite structure, IAM Super Admin presence, and SecretVault key decryption compatibility **before** starting the server.
6. Copy the verified `.sqlite` file to `SOVAEYE_DB_PATH` (mode `0600`, no `-wal`/`-shm` sidecars).
7. Start SoVaEye. Verify:
   - `GET /api/ready` returns `200 OK`.
   - Super Admin login succeeds.
   - AI Providers, Slack, Splunk HEC, and Splunk ES configurations appear with expected masked hints (note: SoVaEye does **not** initiate automatic external connections on restore; run manual connectivity tests only when authorized).

---

### Scenario D — SecretVault Key Mismatch or Key Rotation During Restore
If restore preflight or `backup-cli.ts verify` reports `SECRET_ENCRYPTION_KEY_MISSING`, `SECRET_ENCRYPTION_KEY_INVALID`, or `RESTORE_ENCRYPTION_KEY_MISMATCH`:
1. Inspect the reported `backupKeyFingerprints` vs. `activeKeyFingerprint` in the preflight output (these are non-reversible 16-hex-char SHA-256 prefixes of the 32-byte master keys).
2. Retrieve the matching historical 32-byte key from your organization's secret manager.
3. Configure it as `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` (while keeping your current key in `SOVAEYE_PROVIDER_SECRET_KEY`) or restore it to `SOVAEYE_PROVIDER_SECRET_KEY`.
4. Restart SoVaEye so the server loads the updated environment, then re-run **Verify** / **Preflight** to confirm `compatible: true`.
5. After restoring, re-encrypt stored integration credentials under the new primary key and retire `_PREVIOUS` once all records show the current key fingerprint.
6. **If the historical master key is permanently lost:** Encrypted rows cannot be decrypted. Do not bypass authentication—operators must restore to a fresh/recovered DB and re-register integration credentials with a newly generated `SOVAEYE_PROVIDER_SECRET_KEY` (`openssl rand -hex 32`).

---

### Scenario E — Application Restart or Crash During Restore
- If the server restarts unexpectedly while a restore is in flight, `BackupRestoreCoordinator` automatically inspects `SOVAEYE_BACKUP_DIR/.restore-history.json` on startup and transitions any lingering `in_progress` record to `failed` (`RESTORE_INTERRUPTED_BY_RESTART`).
- Check the **Recovery & Restore History** table (or `npx tsx scripts/backup-cli.ts history`) to identify the automatic **pre-restore recovery point** (`preRestoreFileName`).
- Run `verify` on both the live database (via `/api/ready`) and the pre-restore snapshot; restore the pre-restore snapshot if needed.

---

## 3. Recommended Production DR Drill Checklist

Perform quarterly in a non-production environment:
- [ ] Trigger backup via `scripts/backup-cli.ts create` or Administration UI.
- [ ] Verify SHA-256 and `PRAGMA integrity_check` via `scripts/backup-cli.ts verify`.
- [ ] Copy snapshot + manifest to an isolated recovery host with the same `SOVAEYE_PROVIDER_SECRET_KEY`.
- [ ] Confirm restore fails closed when `SOVAEYE_PROVIDER_SECRET_KEY` is intentionally omitted or wrong.
- [ ] Confirm restore succeeds with the valid key, Super Admin login works, audit history is intact, and zero unauthorized outbound requests are emitted during recovery verification.
- [ ] Record drill RPO/RTO timings and update operator contact procedures.
