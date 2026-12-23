# SoVaEye v1.0.0 — Upgrade and Rollback Procedure

This runbook governs controlled single-node upgrades and verified rollbacks for **SoVaEye** enterprise pilot deployments.

---

## 1. Pre-Upgrade Preparation

1. Schedule a maintenance window and notify active users.
2. Verify the incoming release package before touching the host:
   - Confirm `sha256sum -c SHA256SUMS.txt` passes.
   - Verify detached GPG/Cosign signatures (for signed external releases).
   - Review `CHANGELOG.md`, `docs/RELEASE_NOTES.md`, and diff `.env.example` against `/etc/sovaeye/sovaeye.env`.
3. Create and verify a fresh online local backup in **Administration → Backup & Recovery** (and verify off-site S3 sync if enabled).
4. Record the exact filename and SHA-256 checksum of the pre-upgrade backup snapshot and archive the current `/opt/sovaeye` directory:
   ```bash
   sudo cp -a /opt/sovaeye /opt/sovaeye-previous-$(date +%Y%m%d%H%M)
   ```
5. Confirm `SOVAEYE_PROVIDER_SECRET_KEY` is securely backed up in your external secret manager.

---

## 2. Controlled Upgrade Execution

1. **Gracefully stop SoVaEye** (allows workers to drain and flushes SQLite WAL checkpoints):
   ```bash
   sudo systemctl stop sovaeye
   ```
   Confirm the process exited cleanly (`sudo systemctl status sovaeye`) before modifying files.
2. **Stage and unpack the new release** into `/opt/sovaeye` while preserving `/var/lib/sovaeye` and `/etc/sovaeye`:
   ```bash
   sudo rm -rf /opt/sovaeye/*
   sudo tar -xzf sovaeye-<new-version>.tar.gz -C /opt/sovaeye --strip-components=1
   sudo chown -R sovaeye:sovaeye /opt/sovaeye
   ```
3. **Install dependencies:**
   ```bash
   cd /opt/sovaeye
   sudo -u sovaeye bun install --frozen-lockfile   # or: sudo -u sovaeye npm install
   ```
4. **Apply any new required environment variables** to `/etc/sovaeye/sovaeye.env` (`chmod 600`).
5. **Start SoVaEye:**
   ```bash
   sudo systemctl start sovaeye
   ```
   Forward SQLite schema migrations run automatically inside startup guards.
6. **Verify post-upgrade health:**
   - `curl -fsS https://<your-sovaeye-host>/api/health` returns `200 OK`.
   - Run **Administration → System Health → Overview → Run Full Health Check**.
   - Verify **Administration → System Health → Security Posture** and **Audit & Governance** chain integrity.

---

## 3. Controlled Rollback Procedure

Execute rollback immediately if startup fails, schema migration aborts, or post-upgrade verification fails:

1. **Stop the upgraded service:**
   ```bash
   sudo systemctl stop sovaeye
   ```
2. **Restore the previous application directory:**
   ```bash
   sudo rm -rf /opt/sovaeye
   sudo mv /opt/sovaeye-previous-<timestamp> /opt/sovaeye
   sudo chown -R sovaeye:sovaeye /opt/sovaeye
   ```
3. **Restore the pre-upgrade SQLite database snapshot** (required if the newer version applied a forward schema migration):
   - Replace `/var/lib/sovaeye/data/sovaeye.sqlite` with the verified pre-upgrade backup artifact (removing stale `-wal` and `-shm` sidecar files while the service is stopped), ensuring `0600` permissions owned by `sovaeye:sovaeye`.
4. **Revert any `.env` changes** if needed, then start SoVaEye:
   ```bash
   sudo systemctl start sovaeye
   ```
5. **Re-run post-installation verification** (health endpoint, Super Admin sign-in, Self-Health Check, and Audit Trail integrity).
