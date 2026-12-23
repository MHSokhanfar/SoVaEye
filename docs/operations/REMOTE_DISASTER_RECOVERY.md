# Remote Disaster Recovery Runbook

This runbook covers recovering a SoVaEye Enterprise instance from an off-site S3-compatible backup artifact using Stage 9B's verified remote restore workflow, which delegates atomically to the Stage 9A `BackupRestoreCoordinator`.

---

## 1. Recovery Preconditions

Before initiating a remote disaster recovery restore:

1. **Super Admin Authorization:** Remote restore preflight and execution strictly require the `backups.restore` permission (Super Admin only).
2. **SecretVault Master Key Availability:** If the target backup contains encrypted integration or AI provider secrets (`requiresSecretVaultKey: true`), ensure the host environment provides the matching `SOVAEYE_PROVIDER_SECRET_KEY` (or `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`). Backups never include the master encryption key.
3. **Outbound Connectivity to S3 Endpoint:** Ensure the host can reach the configured HTTPS S3 endpoint with valid TLS trust (`SOVAEYE_BACKUP_REMOTE_CA_CERT_PATH` if using an internal enterprise CA) and valid credentials.
4. **No Active Conflicting Workloads:** Pause active assessments and wait for any in-flight scheduled backup or replication to finish. Stage 9A preflight automatically blocks if active workloads or replications are running.

---

## 2. Step-by-Step Remote Restore Procedure

### Step 1 — Inspect and Verify the Remote Artifact

Via **Administration → Backup & Recovery → Off-Site Storage & Remote DR**, or via CLI:

```bash
# List available off-site backups and local-vs-remote integrity status
npx tsx scripts/backup-cli.ts remote-list

# Perform full remote metadata + downloaded SHA-256 verification
npx tsx scripts/backup-cli.ts remote-verify <backupId>

# Inspect durable replication ledger
npx tsx scripts/backup-cli.ts replication-history --limit 25
```

Never restore an artifact that fails remote SHA-256 verification.

### Step 2 — Run Remote Restore Preflight

Click **Restore from Remote** on the verified remote backup row (or call `POST /api/ops/backups/remote/:backupId/preflight`).

SoVaEye performs the following checks automatically before touching the live database:
1. Verifies remote object identity and manifest availability.
2. Downloads the remote `.sqlite` artifact and `.manifest.json` into a restricted temporary staging directory (`0o700` permissions, inside `<backupDir>/.remote-restore-staging/`).
3. Verifies downloaded SHA-256 against both remote metadata and manifest SHA-256.
4. Runs full Stage 9A verification: SQLite `PRAGMA integrity_check`, backup format version (`v2.0`), schema compatibility (`v12`), IAM user/role/Super Admin consistency, and SecretVault decryption compatibility.
5. Cleans up temporary staging files immediately after preflight.

### Step 3 — Execute Controlled Atomic Restore

When preflight reports **Eligible for Remote Restore**:

1. Enter the explicit confirmation phrase `CONFIRM_RESTORE`.
2. Submit the restore (`POST /api/ops/backups/remote/:backupId/restore`).
3. SoVaEye:
   - Re-downloads and re-verifies the remote artifact into a fresh `0o700` staging directory.
   - Stages the verified artifact for atomic handoff to Stage 9A `BackupRestoreCoordinator`.
   - Pauses the webhook delivery worker and automated backup scheduler.
   - Creates an automatic local `pre-restore` safety snapshot of the current database.
   - Atomically swaps the live SQLite database, cleans stale `-wal`/`-shm` sidecars, and reopens the database.
   - Runs offline post-restore integrity, schema, IAM, and SecretVault verification.
   - Removes temporary staging artifacts and resumes runtime services.

If any step fails during swap or post-restore verification, Stage 9A automatically rolls back to the previous live database and records `rolled_back` in `.backup-restore-history.json`.

---

## 3. Post-Restore Isolation & Verification Checklist

- **Zero Automatic External Reconnections:** Post-restore verification is strictly offline (`externalConnectionsInitiated: false`). SoVaEye does **not** automatically send webhooks, connect to Splunk ES, or invoke AI providers after restore.
- **Manual Operator Validation Steps:**
  1. Confirm the restore entry appears as **Verified Succeeded** in **Administration → Backup & Recovery → Recovery & Restore History**.
  2. Sign in with an expected IAM Super Admin account and verify active roles/users.
  3. Confirm SecretVault status shows **Key Active** and matches the restored records.
  4. Manually test integrations (AI providers, Slack, Splunk HEC, Splunk ES read-only connectivity) only after confirming the restored host is authorized to communicate with those systems.
  5. Review **Automated Scheduling** and **Off-Site Storage** configuration to confirm the restored settings match the target recovery environment (for example, disable production replication on a staging DR drill host).

---

## 4. Cold-Host Recovery (Total Server Loss)

If the original SoVaEye host is completely lost:

1. Provision a clean host running Node.js `>= 22.5.0` with the matching SoVaEye release and protected environment file containing `SOVAEYE_PROVIDER_SECRET_KEY` and `SOVAEYE_BACKUP_S3_*`.
2. Start SoVaEye (`node --env-file=/etc/sovaeye/sovaeye.env server.ts`) and complete initial bootstrap Super Admin login (or restore directly to a freshly initialized database).
3. Open **Administration → Backup & Recovery → Off-Site Storage & Remote DR**, verify S3 connectivity via **Test Connection & Capabilities**, locate the latest **Verified Remote** snapshot, and execute **Restore from Remote**.
4. Verify the restored IAM accounts, audit trail, and integration inventory before re-enabling external traffic at the reverse proxy.
