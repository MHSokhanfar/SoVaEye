# SoVaEye Enterprise — Backup & Restore Operations Guide

**Document Scope:** Verified backup creation, verification, retention, and controlled restore procedures for SoVaEye Enterprise (SQLite WAL operational database, Format `v2.0`, Schema `v12`).

---

## 1. Architecture Overview

SoVaEye persists its operational state—IAM users/roles/permissions/sessions, assessments and findings, simulation runs, AI provider profiles, Slack/Splunk HEC/Splunk ES integration records, webhook delivery queues/dead-letter records, application settings, and append-only audit logs—in an embedded SQLite database configured in **Write-Ahead Logging (`WAL`)** mode (`PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;`).

### 1.1 WAL-Safe Online Atomic Backups
SoVaEye creates backups using Node.js 22's native `node:sqlite` online `backup()` API (`src/ops/backupManager.ts`), rather than raw file copies:

1. **Best-effort WAL checkpoint:** Runs `PRAGMA wal_checkpoint(PASSIVE)` to keep the WAL bounded without blocking concurrent readers.
2. **Staged snapshot write:** Copies pages into `<backupId>.sqlite.tmp` inside the confined backup directory (`SOVAEYE_BACKUP_DIR`, default `./data/backups`).
3. **Pre-commit verification:** Computes SHA-256, opens the staged file read-only, runs `PRAGMA integrity_check`, verifies all 26 required tables (`REQUIRED_TABLES`) and `schema_migrations`, inspects IAM consistency, and computes non-secret `SecretVault` encryption metadata.
4. **Atomic promotion:** Atomically renames `<backupId>.sqlite.tmp` to `<backupId>.sqlite` via `fs.renameSync`.
5. **Atomic manifest creation:** Atomically writes `<backupId>.manifest.json` containing:
   - `backupId`, `fileName`, `createdAt`, `label`
   - `formatVersion` (`2.0`), `appVersion` (`1.0.0`), `status` (`complete`)
   - `schemaVersion` (`12`), `walMode`, `sizeBytes`, `pagesTransferred`
   - `sha256`, `integrityCheck` (`ok`), `tableCounts`
   - `encryptionSummary` (AES-256-GCM encrypted record counts per table & key fingerprint prefixes only — **zero plaintext secrets or master keys**)
   - `excludedData` (explicit list of data excluded by design)

If a backup is interrupted by a crash, disk-full error (`ENOSPC`), or permission failure (`EACCES`/`EROFS`), the staging `.tmp` file is cleaned up or clearly surfaced as `partial` in inventory and **blocked from restore**.

---

## 2. What Is Included vs. Excluded

| Category | Included in SQLite Backup? | Security & Recovery Notes |
| --- | --- | --- |
| IAM users, roles, permissions, role mappings, bootstrap state | **Yes** | Passwords are stored strictly as salted `scrypt` digests; raw passwords never exist. |
| Active sessions (`iam_sessions`, `operator_sessions`) | **Yes** | Stored strictly as SHA-256 token digests; raw cookies/Bearer tokens are never persisted. |
| Assessments, findings, simulation runs, connection profiles | **Yes** | Complete operational history and non-secret profile metadata. |
| AI providers, Slack, Splunk HEC, Splunk ES integrations | **Yes (Ciphertext Only)** | Credentials are stored as AES-256-GCM ciphertext with per-record AAD. **Requires external `SOVAEYE_PROVIDER_SECRET_KEY`** to decrypt after restore. |
| Webhook delivery queue, attempts, dead-letter records | **Yes** | Background worker is paused during restore; no external deliveries are initiated during verification. |
| Audit events (`audit_events`) & App settings (`app_settings`) | **Yes** | Append-only audit log and persisted platform configuration / retention policy. |
| `SOVAEYE_PROVIDER_SECRET_KEY` & `_PREVIOUS` master keys | **NO (Excluded)** | Must be backed up separately in your organization's secret manager / HSM / vault. |
| Ephemeral infrastructure credentials (`ephemeral_memory`) | **NO (Excluded)** | Cleared on restart by design. |
| Environment variable secret values | **NO (Excluded)** | Only non-secret env var names are stored in `credential_references`. |

---

## 3. Creating & Verifying Backups

### 3.1 Via Administration Web UI
1. Sign in as a **Super Admin** or **Administrator** (requires `backups.create`).
2. Navigate to **Administration → Backup & Recovery**.
3. Enter a descriptive **Snapshot Label** (e.g., `pre-upgrade`, `daily-ops`) and click **Create Backup Now**.
4. Confirm the new snapshot appears at the top of **Stored Backup Inventory** marked **Latest Good** with `fmt v2.0` and a 64-character SHA-256 digest.
5. Click **Verify** on any snapshot to re-run SHA-256, `PRAGMA integrity_check`, schema compatibility, IAM consistency, and `SecretVault` decryption verification.

### 3.2 Via Authenticated REST API
```bash
# Create a verified backup (requires backups.create)
curl -sS -X POST https://<sovaeye-host>/api/ops/backup \
  -H "Authorization: Bearer <TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"label":"scheduled-daily"}'

# List backups, storage summary, retention policy & SecretVault status (requires backups.view)
curl -sS https://<sovaeye-host>/api/ops/backups \
  -H "Authorization: Bearer <TOKEN>"

# Verify a specific backup (requires backups.view or backups.restore)
curl -sS -X POST https://<sovaeye-host>/api/ops/backups/<fileName>/verify \
  -H "Authorization: Bearer <TOKEN>"

# Download verified backup artifact for off-host archival (requires backups.restore — Super Admin)
curl -sS -o <fileName> https://<sovaeye-host>/api/ops/backups/<fileName>/download \
  -H "Authorization: Bearer <TOKEN>"
```

### 3.3 Via Local Administrator CLI
SoVaEye includes a companion local CLI script (`scripts/backup-cli.ts`) that operates directly on `SOVAEYE_DB_PATH` and `SOVAEYE_BACKUP_DIR` without exposing secrets:

```bash
# List stored backups and storage summary
npx tsx scripts/backup-cli.ts list

# Create a verified online WAL backup
npx tsx scripts/backup-cli.ts create --label pre-maintenance

# Inspect manifest metadata and SecretVault key requirements
npx tsx scripts/backup-cli.ts inspect <fileName>

# Full integrity + SecretVault decryption compatibility check
npx tsx scripts/backup-cli.ts verify <fileName>

# Inspect durable restore history ledger
npx tsx scripts/backup-cli.ts history --limit 25
```

---

## 4. Retention & Storage Management

Retention policies are persisted in `app_settings` (`backup_retention_policy_v1`) with environment defaults:

| Environment Variable | Default | Bounds | Description |
| --- | --- | --- | --- |
| `SOVAEYE_BACKUP_DIR` | `./data/backups` | Host path | Confined local directory for `.sqlite` backups, `.manifest.json`, and `.restore-history.json`. |
| `SOVAEYE_BACKUP_RETENTION_ENABLED` | `true` | `true`/`false` | Enables retention enforcement when applied. |
| `SOVAEYE_BACKUP_MAX_COUNT` | `20` | `1–500` | Maximum number of retained local backups. |
| `SOVAEYE_BACKUP_MAX_AGE_DAYS` | `30` | `1–3650` | Maximum age of local backups before cleanup eligibility. |
| `SOVAEYE_BACKUP_MAX_TOTAL_BYTES` | `536870912` (512 MiB) | `1 MiB–100 GiB` | Maximum aggregate local backup directory bytes. |

### Mandatory Retention Safeguards
- **Latest Known-Good Protection:** Retention and manual `DELETE` **never** delete the single latest known-good verified complete backup—even if it exceeds age or storage caps, or if a newer backup attempt failed.
- **Active Restore Lock:** Retention and `DELETE` **never** delete any backup currently targeted by an active restore operation.
- **Confined Deletion:** Deleting a backup atomically removes both `<backupId>.sqlite` and `<backupId>.manifest.json` strictly within `SOVAEYE_BACKUP_DIR`, rejecting path traversal and symbolic links.

---

## 5. Controlled Restore Procedure

Restoring a database requires the **`backups.restore`** permission (**Super Admin** by default) and explicit confirmation (`"CONFIRM_RESTORE"`).

### 5.1 Pre-Restore Validation (Preflight)
Before mutating any live state, run `POST /api/ops/backups/:fileName/preflight` (automatic in the Web UI Restore Modal). Preflight verifies:
1. Live database is file-backed (not `:memory:`).
2. Zero active assessments or simulations are running (`409 RESTORE_BLOCKED_ACTIVE_JOBS` otherwise).
3. No other restore is currently in progress (`409 RESTORE_ALREADY_IN_PROGRESS`).
4. Target path is confined inside `SOVAEYE_BACKUP_DIR`, is not a symlink, and is not a partial `.tmp` artifact.
5. Companion manifest exists, is complete, and uses a supported format version (`1.0` or `2.0`).
6. SHA-256 checksum matches manifest digest.
7. SQLite `PRAGMA integrity_check` returns `ok`, all required tables exist, and `1 <= schemaVersion <= 12`.
8. IAM consistency: if bootstrapped, at least one active Super Admin exists.
9. `SecretVault` compatibility: if the snapshot contains encrypted credentials (`ai_providers`, `slack_integrations`, `splunk_integrations`, `splunk_es_integrations`), the active `SOVAEYE_PROVIDER_SECRET_KEY` (or `_PREVIOUS`) must authenticate and decrypt every stored ciphertext blob in-memory (plaintext is immediately discarded).

### 5.2 Atomic Restore Execution & Verification
When confirmed with `"CONFIRM_RESTORE"`:
1. Acquires single-flight restore lock and enables API maintenance freeze (`503 RESTORE_IN_PROGRESS` on API routes).
2. Pauses background webhook delivery worker.
3. Automatically creates a persistent **pre-restore recovery point** (`bkp-...-pre-restore-...sqlite`) in `SOVAEYE_BACKUP_DIR`.
4. Records an `in_progress` entry in the durable `SOVAEYE_BACKUP_DIR/.restore-history.json` ledger (survives database file swaps).
5. Closes live `OperationalDatabase`, stages backup file, removes stale `-wal`/`-shm` sidecars, and atomically replaces the SQLite file via `fs.renameSync`.
6. Reopens `OperationalDatabase` and runs **post-restore verification**:
   - `PRAGMA integrity_check`
   - Schema version check
   - IAM consistency check
   - `SecretVault` decryption check
   - Integration inventory count verification (**zero external network connections initiated**)
7. On **any** failure, atomically rolls back to the previous database file (falling back to the persistent pre-restore snapshot if needed), reopens the DB, records `rolled_back` in the ledger and `audit_events`, and releases the lock.
8. On success, updates the ledger to `succeeded`, records `ops.backup_restored` in the restored database's `audit_events`, resumes background workers, and returns the verified result.

---

## 6. Operational Limitations (Honest Scope)

- **Local Storage Only:** SoVaEye writes backups exclusively to the local filesystem directory (`SOVAEYE_BACKUP_DIR`). Built-in S3, GCS, Azure Blob, or remote off-host replication is **not** implemented in SoVaEye; administrators must replicate verified snapshots and manifests off-host using host-level encrypted backup tooling.
- **No Built-in Cron Scheduler:** Automated periodic backup execution must be scheduled externally via `systemd` timers or `cron` invoking `scripts/backup-cli.ts create` or `POST /api/ops/backup`.
- **Single-Node SQLite Architecture:** Restore operates on a single SoVaEye application node with an embedded SQLite database; multi-node active-active replication is not supported.
- **External Key Management Required:** `SOVAEYE_PROVIDER_SECRET_KEY` is never included in backups and is not integrated with an external KMS (`externalKmsIntegrated: false`). Losing the master key permanently prevents decrypting previously encrypted integration secrets.
