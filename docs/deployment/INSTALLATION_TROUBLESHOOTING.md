# SoVaEye Enterprise — Installation & Configuration Troubleshooting Guide

Use this runbook to diagnose and resolve issues reported by **Administration → Installation & Config** or `POST /api/admin/installation/validate`.

---

## 1. Readiness Classification Is `Blocked`

Inspect `GET /api/admin/installation/readiness` or the **Blocking Issues** panel in **Administration → Installation & Config**. Common root causes:

### 1.1 `VAULT_MASTER_KEY_INVALID` / `VAULT_KEY_MISSING_WITH_ENCRYPTED_CONSUMERS`
- **Symptom:** SecretVault reports `misconfigured`; encrypted AI/Slack/Splunk credentials fail with HTTP `503` or decryption errors.
- **Cause:** `SOVAEYE_PROVIDER_SECRET_KEY` is missing, truncated, contains trailing whitespace/quotes, or is not exactly 32 bytes (`64` hex chars or `44`-char base64).
- **Resolution:**
  1. Generate or restore the exact 32-byte key (`openssl rand -hex 32` for new installs; retrieve escrowed key if encrypted records already exist).
  2. Export `SOVAEYE_PROVIDER_SECRET_KEY` in the server environment without quotes or trailing newlines.
  3. Restart SoVaEye and re-run **Run Local Validation**.

### 1.2 `DB_UNAVAILABLE` / `DB_INTEGRITY_FAILED`
- **Symptom:** Database readiness reports `unavailable` or `PRAGMA quick_check` failed.
- **Cause:** Corrupted SQLite file, disk full during WAL write, or unreadable file path.
- **Resolution:**
  1. Check disk space (`df -h`) and filesystem permissions on `SOVAEYE_DB_PATH` and its `-wal` / `-shm` sidecar files.
  2. Never run SQLite WAL over NFS/SMB shares; place `SOVAEYE_DB_PATH` on local POSIX storage.
  3. If corruption is confirmed, restore the latest verified backup via `scripts/backup-cli.ts` (see [Disaster Recovery Runbook](../operations/DISASTER_RECOVERY.md)).

### 1.3 `STORAGE_DIR_UNWRITABLE` / `STORAGE_DISK_SPACE_CRITICAL`
- **Symptom:** Data, backup, or restore-staging directory check fails, or available disk space is `< 100 MiB`.
- **Resolution:**
  1. Ensure the service account owns or has `rwx` access to both `dirname(SOVAEYE_DB_PATH)` and `SOVAEYE_BACKUP_DIR`.
  2. Free volume space or prune expired backups using retention enforcement in **Administration → Backup & Recovery** (`>= 512 MiB` free recommended).

### 1.4 `CFG_SPLUNK_PRIVATE_NET_MISSING_SCOPE` / `CFG_REMOTE_PRIVATE_NET_MISSING_SCOPE`
- **Symptom:** Private network SSRF opt-in triggers a blocking validation error.
- **Cause:** Enabling `SOVAEYE_*_ALLOW_PRIVATE_NETWORK=true` without specifying explicit `*_ALLOWED_HOSTS` or `*_ALLOWED_CIDRS` violates SoVaEye's SSRF defense-in-depth policy.
- **Resolution:** Add the exact internal hostnames or narrow IPv4 CIDRs (e.g., `/24`–`/32`), restart SoVaEye, and re-validate.

### 1.5 `CFG_PEM_BUNDLE_INVALID`
- **Symptom:** Custom CA certificate validation fails.
- **Cause:** The file path does not exist, lacks `-----BEGIN CERTIFICATE-----`, or accidentally includes a `PRIVATE KEY` block.
- **Resolution:** Point `SOVAEYE_*_CA_CERT_PATH` to a readable PEM file containing only public X.509 CA certificates, then restart.

### 1.6 `INSTALL_FIRST_RUN_INCOMPLETE`
- **Symptom:** Readiness blocked because Stage 9F setup or Super Admin provisioning is incomplete.
- **Resolution:** Complete the First-Run Setup Wizard in the browser, or run `npx tsx scripts/bootstrap-super-admin.ts` locally (see [First-Run Recovery Runbook](../operations/FIRST_RUN_RECOVERY.md)).

---

## 2. Readiness Classification Is `Ready with Warnings`

Core installation succeeded, but hardening items remain:
- **`OPS_NO_VERIFIED_BACKUP`:** Open **Administration → Backup & Recovery** and create + verify a baseline local backup.
- **`CFG_APP_URL_NOT_HTTPS` / `CFG_APP_URL_MISSING_PROD`:** Set `APP_URL=https://<your-domain>` and `SOVAEYE_TRUST_PROXY=1` behind your enterprise TLS reverse proxy, then restart.
- **`STORAGE_DISK_SPACE_LOW`:** Free disk space is between `100 MiB` and `512 MiB`; expand the volume or tighten backup retention.
- **`CFG_BOOTSTRAP_TOKEN_STILL_SET`:** Stage 9F setup is complete; remove `SOVAEYE_BOOTSTRAP_TOKEN` from the host environment on your next restart.

---

## 3. Explicit Integration Connectivity Check Failures

1. **HTTP `403` when clicking Test Connectivity:** Per-integration permissions are strictly enforced (`ai_providers.manage`, `integrations.manage`, `splunk.manage`, `splunk_es.manage`, `backups.restore` / `system.operations.manage`). Verify your IAM role assignments.
2. **TLS / Certificate Error:** Ensure internal endpoints use valid X.509 certificates signed by a CA listed in the integration's `*_CA_CERT_PATH` bundle; TLS verification cannot be bypassed.
3. **SSRF / Redirect Blocked:** Outbound integrations reject redirects (`3xx`) and private/link-local targets unless explicitly allowed by the integration's private-network opt-in and host/CIDR allowlist.
4. **Integration stuck at `Validated Locally`:** Local validation never performs outbound network calls. Click **Test Connectivity** explicitly to advance an integration to `Authentication Validated` or `Operational`.
