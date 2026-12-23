# SoVaEye v1.0.0 — Backup, Restore & Operational Recovery Acceptance Report

**Product:** SoVaEye (`v1.0.0`)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Validation Environment:** Isolated `/tmp` clean-room unpacked from untouched `release/sovaeye-1.0.0.tar.gz` (`Debian GNU/Linux 12`, `Node.js v22.24.0`, `NODE_ENV=production`)

---

## 1. Executive Summary

All **6/6** live operational recovery, backup integrity, fail-closed corruption defense, atomic restore, graceful `SIGTERM` restart, unexpected `SIGKILL` SQLite WAL crash recovery, and SecretVault key-loss degradation tests **PASSED** against the untouched `v1.0.0` release package.

---

## 2. Live Backup, Restore & Recovery Acceptance Matrix

| Test Case | Environment | Actual Execution Method | Expected Result | Observed Result | Status | Evidence | Residual Risk |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| **REC-01: Online SQLite WAL Backup & Disk Permissions** | Debian 12 clean-room (`NODE_ENV=production`) | `POST /api/ops/backup` (`label: "stage10a-baseline"`), `POST /api/ops/backups/:id/verify`, plus `stat -c '%a'` on backup dir & `.sqlite` file | Backup succeeds (`201`), verification returns `valid: true` (`200`), dir mode `0700`, file mode `0600` | Created `bkp-2026-12-19T10-46-40-166Z-stage10a-baseline-8b0155c2.sqlite` (`201`), verify returned `200` (`valid: true`), dir `700`, file `600` | **PASS** | Live API JSON + `stat` output | Local backup resides on same host unless off-site S3 replication is configured. |
| **REC-02: Corrupted Backup Restore Fail-Closed Rejection** | Debian 12 clean-room (`NODE_ENV=production`) | Created post-backup marker user (`post.backup.marker`), wrote corrupted `.sqlite` file into backup dir, attempted restore with `confirmPhrase: "CONFIRM_RESTORE"` | Restore rejected fail-closed (`400`) without touching live DB or marker user | Returned HTTP `400`; live DB and `post.backup.marker` remained completely intact | **PASS** | Live HTTP `400` + post-attempt user listing | None. |
| **REC-03: Verified Atomic Restore & Pre-Restore Safety Backup** | Debian 12 clean-room (`NODE_ENV=production`) | Ran restore preflight (`POST /api/ops/backups/:id/restore/preflight` → `200`) then atomic restore (`POST /api/ops/backups/:id/restore` with `confirmPhrase: "CONFIRM_RESTORE"`) against verified baseline backup | Preflight succeeds (`200`), restore succeeds (`200`), creates pre-restore safety snapshot, reverts post-backup `post.backup.marker`, preserves Super Admin | Restore returned `200`, pre-restore safety backup created on disk, `post.backup.marker` cleanly reverted, `pilot.superadmin` preserved | **PASS** | Live API responses + post-restore DB/user verification | Active sessions may require re-login after restore; single-node downtime during restore swap. |
| **REC-04: Graceful `SIGTERM` Shutdown & State Persistence** | Debian 12 clean-room (`NODE_ENV=production`) | Sent `SIGTERM` to process group, awaited clean exit, restarted server against same `SOVAEYE_DB_PATH` | Exits cleanly with code `0`, flushes WAL checkpoint, preserves all IAM & operational records | Exited with code `0`; restarted `/api/ready` `200`; `pilot.superadmin` login & DB state fully preserved | **PASS** | Process exit code `0` + post-restart readiness/auth check | Process supervisor should allow `TimeoutStopSec=30` for worker drain. |
| **REC-05: Unexpected `SIGKILL` Crash & SQLite WAL Recovery** | Debian 12 clean-room (`NODE_ENV=production`) | Sent `SIGKILL` to entire process group (`process.kill(-pid, 'SIGKILL')`), verified process termination, restarted server, queried SQLite `PRAGMA integrity_check` and `PRAGMA journal_mode` | Server restarts cleanly; SQLite WAL replays without corruption; `/api/ready` returns `200` | Restart succeeded (`/api/ready` `200`), `PRAGMA integrity_check = ok`, `PRAGMA journal_mode = wal` | **PASS** | Direct `node:sqlite` pragma checks + `/api/ready` `200` | In-flight non-committed HTTP requests at exact crash instant will fail and require client retry; `KillMode=control-group` required (`DEP-005`). |
| **REC-06: Missing `SOVAEYE_PROVIDER_SECRET_KEY` Fail-Closed Degradation** | Debian 12 clean-room (`NODE_ENV=production`) | Restarted server with `SOVAEYE_PROVIDER_SECRET_KEY` unset; queried `/api/ready`, `/api/admin/installation/status`, and `POST /api/admin/health/runs` | Server remains operational without crashing; SecretVault degrades fail-closed and surfaces explicit warning in installation status & self-health diagnostics | Server started (`/api/ready` `200`), installation status reported missing SecretVault key warning, self-health run flagged SecretVault degradation cleanly | **PASS** | Live status & health run JSON responses | Encrypted AI provider / integration secrets cannot be decrypted until original key is restored from external vault. |
| **REC-07: Live Off-Site S3-Compatible Replication** | External S3 / MinIO bucket | Not executed against a live external S3 endpoint in this container (covered only by automated loopback/unit tests in `src/ops/__tests__/`) | Verified snapshot upload, checksum match, and remote restore | Unit/mock tests pass; live external S3 bucket not tested in container | **NOT TESTED** | Automated suite passes; no live S3 target provisioned in validation container | Customer must run a live S3 replication drill during pilot onboarding if off-site DR is enabled. |

---

## 3. Operational Recovery Guidance Summary

1. **Backup Storage Isolation:** Maintain local backups under `0700` local SSD storage AND configure scheduled off-site replication to an encrypted S3-compatible bucket (or host-level snapshot backup) before storing irreplaceable operational records.
2. **Master Key Escrowing:** Store `SOVAEYE_PROVIDER_SECRET_KEY` in the organization's enterprise secret vault independently of SQLite backups.
3. **Offline Restore Discipline:** When restoring a SQLite snapshot manually while the service is stopped, always remove stale `sovaeye.sqlite-wal` and `sovaeye.sqlite-shm` companion files before starting SoVaEye (verified during `UPG-02`).
