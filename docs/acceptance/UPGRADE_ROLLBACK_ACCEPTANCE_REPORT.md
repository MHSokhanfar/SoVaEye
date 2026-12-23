# SoVaEye v1.0.0 — Upgrade & Rollback Acceptance Report

**Product:** SoVaEye (`v1.0.0`)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Validation Environment:** Isolated `/tmp` clean-room unpacked from untouched `release/sovaeye-1.0.0.tar.gz` (`Debian GNU/Linux 12`, `Node.js v22.24.0`, `Bun 1.4.5`, `NODE_ENV=production`)

---

## 1. Executive Summary

Both the documented in-place upgrade procedure (**`UPG-01`**) and the documented full application + database rollback procedure (**`UPG-02`**) were executed live in an isolated clean-room deployment and **PASSED**.

Because `v1.0.0` is the inaugural external release (no prior `v0.9.x` or subsequent `v1.1.0` package exists yet), live validation tested full directory swap + dependency reinstall + state preservation (`v1.0.0 → v1.0.0`) and rollback to an archived application directory plus verified pre-upgrade SQLite snapshot. Cross-version forward/backward schema migrations are explicitly recorded as **`NOT TESTED`** until future versions (`v1.0.1` / `v1.1.0`) exist.

---

## 2. Live Upgrade & Rollback Acceptance Matrix

| Test Case | Environment | Actual Execution Method | Expected Result | Observed Result | Status | Evidence | Residual Risk |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| **UPG-01: Documented In-Place Upgrade & State Preservation** | Debian 12 clean-room (`NODE_ENV=production`) | Created pre-upgrade verified SQLite backup → graceful `SIGTERM` stop → archived `/app` to `/app-prev` → unpacked fresh `release/sovaeye-1.0.0.tar.gz` into new `/app` → ran `bun install --frozen-lockfile` → restarted pointing to preserved `SOVAEYE_DB_PATH`, `SOVAEYE_BACKUP_DIR`, and env secrets | Clean startup (`/api/ready` `200`), SQLite schema intact, IAM users preserved, audit chain valid, health run succeeds (`201`) | `/api/ready` `200`, `pilot.superadmin` authenticated cleanly, audit chain verified `valid: true`, health check `POST /api/admin/health/runs` returned `201` | **PASS** | Live process logs + API responses | Same-version (`v1.0.0 → v1.0.0`) package swap validated; future releases with DDL changes will require forward-migration testing. |
| **UPG-02: Documented Application + Database Rollback** | Debian 12 clean-room (`NODE_ENV=production`) | After `UPG-01`, created post-upgrade marker user (`post.upgrade.marker`, confirmed users `["pilot.superadmin","post.upgrade.marker"]`) → graceful `SIGTERM` stop → restored archived `/app-prev` → replaced `sovaeye.sqlite` from pre-upgrade verified backup while removing `-wal`/`-shm` companion files → restarted server | Server boots cleanly on prior app bundle; `post.upgrade.marker` cleanly reverted (`["pilot.superadmin"]`); SQLite integrity & audit chain valid | Restarted cleanly (`/api/ready` `200`), `postRollbackUsers: ["pilot.superadmin"]`, `markerRemovedByRollback: true`, `PRAGMA integrity_check = ok`, audit chain `valid: true` (`7/7` records) | **PASS** | Live pre/post user lists + SQLite pragma + audit integrity JSON | All changes committed between the pre-upgrade backup and the rollback point are intentionally lost (RPO equals backup timestamp). |
| **UPG-03: Cross-Version Forward & Irreversible Schema Migration** | Future `v1.0.0 → v1.1.0` | Not executed (no `v1.1.0` artifact exists yet) | Forward migration applies cleanly; rollback requires pre-upgrade SQLite snapshot | Not executed | **NOT TESTED** | Inaugural `v1.0.0` release baseline | Must be tested prior to releasing any future version that modifies SQLite DDL. |

---

## 3. Mandatory Irreversible Migration & Rollback Limitations

1. **Always Take a Pre-Upgrade Verified Backup:** SQLite migrations in SoVaEye are forward-only (`CREATE TABLE` / `ALTER TABLE` / schema version markers). In-place downgrade of an already-migrated SQLite database file to an older application binary is **not supported**.
2. **Always Remove Companion WAL Files During Cold File Restore:** When replacing `sovaeye.sqlite` offline with a pre-upgrade backup file, administrators **must** delete `sovaeye.sqlite-wal` and `sovaeye.sqlite-shm` before starting the rolled-back binary to prevent stale WAL replay corruption.
3. **Preserve `SOVAEYE_PROVIDER_SECRET_KEY` Across Upgrades & Rollbacks:** Rotating or losing the 32-byte master key during an upgrade/rollback prevents decryption of previously vaulted provider/integration secrets.
4. **Single-Node Maintenance Window Required:** Because SoVaEye `v1.0.0` is single-node only, upgrades and rollbacks incur a brief planned maintenance window (typically 1–3 minutes).
