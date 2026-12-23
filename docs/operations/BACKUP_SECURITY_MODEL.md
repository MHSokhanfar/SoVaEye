# SoVaEye Enterprise — Backup & Recovery Security Model

**Classification:** Security Architecture & Governance Reference  
**Scope:** Threat model, cryptographic boundaries, IAM/RBAC controls, filesystem confinement, and audit guarantees for SoVaEye backup and recovery operations.

---

## 1. Security Principles

1. **Zero Secret Material in Backups, Manifests, Logs, or Exports:**
   - Master encryption keys (`SOVAEYE_PROVIDER_SECRET_KEY`, `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`) are supplied exclusively through server environment variables and are **never** written to SQLite, `.manifest.json`, `.restore-history.json`, config exports, HTTP responses, CLI output, or `audit_events`.
   - User passwords exist only as salted `scrypt` digests (`N=32768, r=8, p=1`).
   - Session tokens exist only as SHA-256 digests.
   - Ephemeral credentials (`ephemeral_memory`) are excluded from disk persistence entirely.
2. **Fail-Closed Cryptographic Verification:**
   - Every encrypted integration record (`ai_providers`, `slack_integrations`, `splunk_integrations`, `splunk_es_integrations`) uses **AES-256-GCM** with a fresh 12-byte IV and table+record-bound Associated Authenticated Data (AAD).
   - During restore preflight and execution, SoVaEye verifies that every encrypted record in the backup authenticates cleanly against the active `SOVAEYE_PROVIDER_SECRET_KEY` (or `_PREVIOUS`). Plaintext decrypted during authentication checks is discarded immediately in memory and never logged, stored, or returned.
   - Missing, malformed, or mismatched master keys block restore (`SECRET_ENCRYPTION_KEY_MISSING`, `SECRET_ENCRYPTION_KEY_INVALID`, `RESTORE_ENCRYPTION_KEY_MISMATCH`) so the runtime never silently boots into an unusable credential state.
3. **Strict Least-Privilege RBAC & Privilege-Escalation Prevention:**
   - Every backup and recovery API endpoint enforces server-side IAM authentication + RBAC permission checks (and CSRF verification for cookie-authenticated mutations).
   - `IamService` prevents any user from creating or editing custom roles containing permissions they do not hold, blocking self-granting of `backups.restore`.

---

## 2. Role & Permission Access Matrix

| Operation / Endpoint | Required Permission(s) | Super Admin | Administrator | Auditor | Security Mgr / SOC Analyst / Integration Op / Viewer |
| --- | --- | :---: | :---: | :---: | :---: |
| List inventory, storage summary & restore history (`GET /api/ops/backups`, `/restore-history`, `/retention`) | `backups.view` | Allowed | Allowed | Allowed (Read-Only) | Denied (`403`) |
| Verify backup integrity (`POST /api/ops/backups/:fileName/verify`) | `backups.view` or `backups.restore` | Allowed | Allowed | Allowed | Denied (`403`) |
| Preview retention policy (`POST /api/ops/backups/retention/apply` with `dryRun: true`) | `backups.view` | Allowed | Allowed | Allowed | Denied (`403`) |
| Create verified backup (`POST /api/ops/backup`) | `backups.create` | Allowed | Allowed | Denied (`403`) | Denied (`403`) |
| Update retention policy (`PUT /api/ops/backups/retention`) | `backups.create` + `system.operations.manage` | Allowed | Allowed | Denied (`403`) | Denied (`403`) |
| Restore preflight (`POST /api/ops/backups/:fileName/preflight`) | `backups.restore` | Allowed | Denied (`403`) | Denied (`403`) | Denied (`403`) |
| Execute confirmed restore (`POST /api/ops/backups/:fileName/restore` + `CONFIRM_RESTORE`) | `backups.restore` | Allowed | Denied (`403`) | Denied (`403`) | Denied (`403`) |
| Download raw SQLite backup (`GET /api/ops/backups/:fileName/download`) | `backups.restore` | Allowed | Denied (`403`) | Denied (`403`) | Denied (`403`) |
| Delete backup or enforce destructive retention (`DELETE /api/ops/backups/:fileName`, `apply` non-dry-run) | `backups.restore` | Allowed | Denied (`403`) | Denied (`403`) | Denied (`403`) |

> **Why is raw backup download restricted to `backups.restore`?**  
> Although raw secrets are never stored in plaintext, a SQLite snapshot contains salted password hashes, AES-256-GCM ciphertexts, vulnerability findings, and full audit trails. Restricting download to `backups.restore` enforces defense-in-depth against offline credential-cracking or sensitive finding exfiltration.

---

## 3. Filesystem Confinement & Integrity Controls

| Threat | Defense Implemented |
| --- | --- |
| **Directory Traversal (`../`, absolute paths, null bytes)** | `resolveBackupPath()` enforces strict filename allowlist (`^[a-zA-Z0-9._-]+$`), `path.basename` equality, and `resolvedTarget.startsWith(resolvedDir + path.sep)`. |
| **Symlink Escape Attacks** | `resolveBackupPath()`, `verifyDatabaseBackup()`, `listDatabaseBackups()`, and `removeBackupArtifactsConfined()` inspect `fs.lstatSync().isSymbolicLink()` and `fs.realpathSync()` containment, rejecting symlinks (`BACKUP_SYMLINK_REJECTED`). |
| **Backup Tampering or Bit-Rot** | SHA-256 digest recorded in atomic `.manifest.json` and validated before every restore; mismatches fail closed (`BACKUP_CHECKSUM_MISMATCH`). |
| **Partial / Interrupted Backup Promotion** | Backups write to `<backupId>.sqlite.tmp`, pass full integrity validation, and only then rename atomically to `.sqlite`. Any orphaned `.tmp` or manifest-less artifact is labeled `partial` and rejected by restore preflight. |
| **Schema Downgrade / Incompatible Upgrade** | Restore validates `1 <= schemaVersion <= LATEST_SUPPORTED_SCHEMA_VERSION` and supported `formatVersion` (`1.0`, `2.0`), rejecting future or corrupted schemas (`INCOMPATIBLE_SCHEMA_VERSION`, `UNSUPPORTED_BACKUP_FORMAT`). |
| **IAM Lockout via Restored Snapshot** | Preflight and post-restore checks verify that bootstrapped snapshots contain at least one active `super_admin` account (`IAM_INCONSISTENT_SNAPSHOT`). |
| **Concurrent / Duplicate Restore Corruption** | Single-flight lock rejects concurrent restores (`409 RESTORE_ALREADY_IN_PROGRESS`), pauses background delivery workers, freezes mutating API traffic (`503 RESTORE_IN_PROGRESS`), swaps via staged `fs.renameSync`, cleans `-wal`/`-shm` sidecars, and rolls back automatically on any failure. |
| **Accidental Loss of Last Recovery Point** | Retention enforcement and manual `DELETE` refuse to remove the latest known-good verified backup (`409 BACKUP_PROTECTED_LATEST_GOOD`) or any backup locked by an active restore (`409 BACKUP_LOCKED_BY_RESTORE`). |
| **Unintended External Side Effects on Restore** | Post-restore verification inspects integration metadata strictly locally against SQLite (`externalConnectionsInitiated: false`) and never auto-connects to Splunk, Splunk ES, Slack, or AI providers. |

---

## 4. Audit Logging & Non-Repudiation

Every backup, verification, download, deletion, retention change, preflight, and restore attempt emits structured, secret-redacted events to `audit_events`:

- `ops.backup_created` (success/failure, `fileName`, `formatVersion`, `schemaVersion`, `sha256`, `encryptedRecords`)
- `ops.backup_verified` (success/failure, `valid`, `secretVaultCompatible`, `errorCode`)
- `ops.backup_downloaded` (success, `fileName`, `sizeBytes`, `sha256`)
- `ops.backup_deleted` (success/failure, `fileName`, `freedBytes`)
- `ops.backup_retention_updated` / `ops.backup_retention_previewed` / `ops.backup_retention_applied`
- `ops.backup_restore_preflight` / `ops.backup_restore_denied` / `ops.backup_restore_blocked`
- `ops.backup_restored` / `ops.backup_restore_rolled_back` / `ops.backup_restore_failed`

In addition, `BackupRestoreCoordinator` writes an atomic durable ledger (`SOVAEYE_BACKUP_DIR/.restore-history.json`, mode `0600`) so the timeline of restore operations remains intact even when the SQLite database itself is rolled back to an older snapshot.

---

## 5. Host Hardening Recommendations

- Restrict OS permissions on `SOVAEYE_DB_PATH` and `SOVAEYE_BACKUP_DIR` to `0700` (directory) / `0600` (files) owned exclusively by the dedicated non-root `sovaeye` service account.
- Encrypt off-host backup archives at rest (e.g., KMS-encrypted object storage or LUKS/age-encrypted backup volumes) and enforce immutable/WORM retention where required by compliance.
- Store `SOVAEYE_PROVIDER_SECRET_KEY` in a separate enterprise secret vault with strict dual-control access and documented rotation procedures.
