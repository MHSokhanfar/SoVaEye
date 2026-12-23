# SoVaEye v1.0.0 — Incident and Troubleshooting Guide

This guide provides structured first-response procedures for operational incidents and common failure modes on a single-node **SoVaEye** pilot deployment.

---

## 1. Triage Matrix

| Severity | Symptom | Immediate Action |
| :--- | :--- | :--- |
| **SEV-1 (Service Down)** | `/api/health` unreachable, service crash loop, or database integrity error | Inspect `journalctl -u sovaeye -n 100`, verify disk free space (`df -h`), do **not** delete `-wal`/`-shm` files while SQLite is open. Prepare verified backup restore if corruption is confirmed. |
| **SEV-2 (Security / Auth Incident)** | Suspected account compromise, unexpected Super Admin activity, or unauthorized config change | Immediately revoke sessions in **Administration → Sessions**, lock/reset affected accounts in **Administration → Users**, inspect **Administration → Audit & Governance**, and verify audit chain integrity. |
| **SEV-3 (Degraded Performance)** | Elevated API p95 latency, `SQLITE_BUSY` warnings, or event-loop lag | Inspect **Administration → System Operations → Performance & Capacity**, lower `SOVAEYE_MAX_CONCURRENT_ASSESSMENTS`, and run **Administration → System Health → Overview → Run Full Health Check**. |
| **SEV-4 (Integration / Delivery Failure)** | Outbound webhooks, Slack, Splunk HEC/ES, or off-site S3 deliveries failing | Inspect dead-letter queue in **Integrations → Webhook Delivery** and verify fail-closed host allowlists (`SOVAEYE_DELIVERY_ALLOWED_HOSTS`, `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS`) and TLS CA bundles. |

---

## 2. Common Failure Scenarios & Safe Remediation

### A. Startup Refused in `NODE_ENV=production`
- **Cause:** Uninitialized database without `SOVAEYE_BOOTSTRAP_TOKEN` (`>= 16` chars), unwritable `SOVAEYE_DB_PATH`, or invalid directory permissions.
- **Fix:** Provision `SOVAEYE_BOOTSTRAP_TOKEN` for first-run onboarding (or run `scripts/bootstrap-super-admin.ts`), verify `sovaeye:sovaeye` ownership and `0700` permissions on data/backup directories, and confirm local SSD storage (not NFS/SMB).

### B. Repeated 401/403 Responses or Immediate Session Drop After Sign-In
- **Cause:** Reverse proxy is not forwarding `X-Forwarded-Proto: https` or is stripping `Set-Cookie`, causing `Secure` cookies to be rejected.
- **Fix:** Verify reverse proxy TLS termination forwards `X-Forwarded-Proto: https` and preserves `Set-Cookie`. Check system clock synchronization (`timedatectl`).

### C. SecretVault Unavailable or Decryption Failure After Restore
- **Cause:** `SOVAEYE_PROVIDER_SECRET_KEY` is unset, malformed (must be 64 hex chars or 44 base64 chars), or does not match the key active when secrets were encrypted.
- **Fix:** Restore the exact matching 32-byte key from your enterprise secret manager (or supply the prior key via `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` during key rotation) and restart gracefully.

### D. `SQLITE_BUSY` or Disk Full Warnings
- **Cause:** Excess concurrent assessments, large unpruned WAL file, or insufficient local disk headroom (`< 20%`).
- **Fix:** Temporarily reduce `SOVAEYE_MAX_CONCURRENT_ASSESSMENTS` to `1`–`2`, enforce backup retention under **Administration → Backup & Recovery**, and expand local disk capacity.

### E. Suspected Secret Exposure or Compromise
1. Immediately rotate the exposed credential at the upstream provider (AI provider, Slack webhook, Splunk HEC/ES token, or S3 key).
2. Rotate `SOVAEYE_PROVIDER_SECRET_KEY` following the two-key rotation workflow in [Administration Guide](../ADMINISTRATION_GUIDE.md).
3. Revoke active sessions in **Administration → Sessions** and export the tamper-evident audit log for incident investigation.
