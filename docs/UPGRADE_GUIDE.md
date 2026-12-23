# SoVaEye Upgrade Guide

This guide outlines the safe upgrade procedure for single-node **SoVaEye** pilot deployments.

> **Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`

---

## 1. Pre-Upgrade Checklist

1. **Create and Verify a Local Online Backup:**
   - Open **Administration → Backup & Recovery**.
   - Click **Create Backup Now** and verify that `PRAGMA integrity_check` and SHA-256 verification succeed.
   - If off-site S3 replication is enabled, confirm the latest backup has replicated off-host.
2. **Back Up Your SecretVault Key Material:**
   - Confirm `SOVAEYE_PROVIDER_SECRET_KEY` is securely recorded in your enterprise secret manager (never stored inside SQLite).
3. **Review Release Notes & Environment Changes:**
   - Read [RELEASE_NOTES.md](./RELEASE_NOTES.md) and diff `.env.example` against your deployed environment configuration.
4. **Verify Active Workloads:**
   - Allow running Web/API assessments and queued webhook deliveries to finish or pause schedules during the maintenance window.

---

## 2. Executing the Upgrade

1. **Stop SoVaEye Gracefully:**
   Send `SIGTERM` (for example, `systemctl stop sovaeye`) so background workers drain cleanly and SQLite WAL checkpoints flush to the primary database file.
2. **Deploy the New Release Artifacts:**
   Update application files, install dependencies (`bun install --frozen-lockfile` or `npm install`), and verify or rebuild frontend assets (`npm run build`).
3. **Preserve Local State Directories:**
   Do **not** overwrite `SOVAEYE_DB_PATH` (`/var/lib/sovaeye/data/`) or `SOVAEYE_BACKUP_DIR` (`/var/lib/sovaeye/backups/`).
4. **Start SoVaEye:**
   Start the service (`systemctl start sovaeye`). Any forward SQLite schema migrations execute automatically inside transactional startup guards.

---

## 3. Post-Upgrade Verification

1. Confirm `GET /api/health` returns `200 OK`.
2. Sign in as a Super Admin and open **Administration → Installation & Config** to confirm zero blocking configuration errors.
3. Run **Administration → System Health → Overview → Run Self-Health Check**.
4. Open **Administration → System Health → Security Posture** to verify all security controls remain healthy.
5. Verify **Administration → Audit & Governance** confirms the hash-chained audit trail remains intact.

---

## 4. Rollback Procedure

If an upgrade encounters an unexpected issue:

1. Stop the upgraded process gracefully (`SIGTERM`).
2. Restore the previous application artifact version.
3. Restore the pre-upgrade SQLite backup snapshot (using the built-in transactional restore coordinator or your verified pre-upgrade backup artifact).
4. Restart the service and re-run the Post-Upgrade Verification checklist above.
