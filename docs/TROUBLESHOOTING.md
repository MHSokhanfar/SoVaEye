# SoVaEye Troubleshooting Guide

This guide covers common installation, authentication, database, integration, and operational diagnostics issues in **SoVaEye**.

---

## 1. Server Fails to Start in Production Mode

**Symptoms:** Server exits on startup when `NODE_ENV=production`.

**Common Causes & Fixes:**
- **Missing or short `SOVAEYE_BOOTSTRAP_TOKEN` on an uninitialized database:** Set a random token of at least 16 characters (`openssl rand -hex 24`) during initial onboarding, or complete CLI bootstrap first.
- **Database directory permissions or read-only filesystem:** Ensure the parent directory of `SOVAEYE_DB_PATH` exists and is writable by the service user (`chmod 700`).
- **SQLite WAL on network filesystem (NFS/SMB):** Move `SOVAEYE_DB_PATH` and `SOVAEYE_BACKUP_DIR` to local SSD/POSIX storage. SQLite WAL locking is unsafe on network mounts.

---

## 2. Sign-In Fails or Account Locked

**Symptoms:** Valid credentials return `401` or `423 Locked`, or session resets immediately after sign-in.

**Checks:**
- **Reverse Proxy HTTPS Headers:** When `NODE_ENV=production`, session cookies set the `Secure` attribute. Ensure your reverse proxy terminates TLS and forwards `X-Forwarded-Proto: https` and preserves `Set-Cookie`.
- **Progressive Lockout:** After repeated failed login attempts, the account enters a temporary lockout window. A Super Admin can unlock the account under **Administration → Users**.
- **Forgotten Password:** Issue a one-time reset token under **Administration → Users** and complete the flow via **Complete Password Reset** on the sign-in screen.

---

## 3. SecretVault Shows "Disabled" or Credential Save Fails

**Symptoms:** Saving an AI provider key or integration secret fails, or **Administration → Installation & Config** flags SecretVault as unavailable.

**Fix:**
1. Generate a valid 32-byte key:
   ```bash
   openssl rand -hex 32
   ```
2. Set `SOVAEYE_PROVIDER_SECRET_KEY` to the 64-character hex (or 44-character base64) value in your runtime environment.
3. Restart SoVaEye gracefully and re-verify in **Administration → Installation & Config**.

---

## 4. Outbound Webhooks, Slack, or Splunk Deliveries Rejected

**Symptoms:** Deliveries fail immediately with host-policy or allowlist errors.

**Explanation & Fix:**
All external webhook and Splunk destinations are **fail-closed by default** to prevent SSRF and unauthorized data egress.
- Add permitted HTTPS webhook hostnames to `SOVAEYE_DELIVERY_ALLOWED_HOSTS` (for example, `hooks.slack.com,splunk-hec.example.com`).
- For Splunk Enterprise Security REST endpoints, configure `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` (or internal host + RFC1918 CIDR allowlists plus optional PEM CA bundle via `SOVAEYE_SPLUNK_ES_CA_CERT_PATH`).
- Inspect failed deliveries and dead-letter errors in **Integrations → Webhook Delivery**.

---

## 5. High `SQLITE_BUSY` Count or Slow API Responses

**Symptoms:** **Administration → System Operations → Performance & Capacity** reports elevated p95 latency or database contention.

**Fixes:**
- Reduce `SOVAEYE_MAX_CONCURRENT_ASSESSMENTS` (default `3`) and `SOVAEYE_DELIVERY_WORKER_CONCURRENCY` (default `2`).
- Verify the database resides on local SSD storage with adequate free space (`>= 20%` free).
- Run **Administration → System Health → Overview → Run Self-Health Check** to inspect event-loop lag, WAL checkpoint health, and guided remediation steps.

---

## 6. Off-Site S3 Backup Verification or Restore Errors

**Symptoms:** Remote backup upload or remote restore preflight check fails.

**Checks:**
- Confirm `SOVAEYE_BACKUP_S3_ENDPOINT` uses `https://` and matches your S3 provider's path-style setting (`SOVAEYE_BACKUP_S3_FORCE_PATH_STYLE=true` for MinIO/Ceph/R2).
- If restoring to a fresh host, ensure `SOVAEYE_PROVIDER_SECRET_KEY` matches the key active when the backup was created (or set `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`).
- Verify the backup artifact does not exceed `SOVAEYE_BACKUP_REMOTE_MAX_TRANSFER_BYTES`.
