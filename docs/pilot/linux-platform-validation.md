# SoVaEye v1.0.1 — Linux Platform Validation Report

**Classification:** Single-Node Linux Server Deployment (`Node.js >= 22` + Embedded SQLite WAL)  
**Assessment Scope:** Debian 12 (Validated) · Ubuntu Server 22.04 LTS (`NOT EXECUTED`) · Ubuntu Server 24.04 LTS (`NOT EXECUTED`) · AlmaLinux 9 (`NOT EXECUTED`)

---

## 1. Platform Validation Matrix

| Target OS | Architecture | Status | Observed Runtime / Notes |
|---|---|---|---|
| **Debian GNU/Linux 12 (bookworm)** | `x86_64` (`4.19.0-gvisor`) | **PASS** | Directly validated with clean-room `v1.0.1` tarball, Node.js `v22.24.0`, live Nginx TLS 1.2/1.3, POSIX `600` DB/backup permissions, `SIGTERM`/`SIGKILL` recovery, and `v1.0.0` ↔ `v1.0.1` upgrade/rollback. |
| **Ubuntu Server 22.04 LTS (Jammy)** | `x86_64` | **NOT EXECUTED** | No Ubuntu 22.04 host, VM, or container runtime (`docker`/`podman`) is available in this test environment. |
| **Ubuntu Server 24.04 LTS (Noble)** | `x86_64` | **NOT EXECUTED** | No Ubuntu 24.04 host, VM, or container runtime (`docker`/`podman`) is available in this test environment. |
| **AlmaLinux 9 (RHEL 9 compatible)** | `x86_64` | **NOT EXECUTED** | No AlmaLinux 9 host, VM, or SELinux-enforcing test environment is available in this test environment. |

---

## 2. Validated Platform Evidence — Debian 12 (bookworm)

### Host Specifications
- **OS:** `Debian GNU/Linux 12 (bookworm)`
- **Kernel:** `Linux localhost 4.19.0-gvisor #1 SMP x86_64`
- **CPU / Memory / Storage:** 4 vCPUs, 4,096 MiB RAM (0 MiB swap), 504 GiB root filesystem
- **Node.js:** `v22.24.0` (native `node:sqlite` supported)
- **Package Manager:** Bun `1.4.5` (and standard `npm ci --omit=dev` workflow documented for release tarball)

### Clean-Room Validation Results (`v1.0.1`)
1. **Tarball Extraction & Integrity:** Extracted `release/v1.0.1-rc1/sovaeye-1.0.1.tar.gz` (SHA-256 `a48e63bf7279f52a9f6d6472327eb7a9edacbcea0c90c9a6bb9d3bb6b5ef3b14`, 742 inner files) into an isolated `/tmp` directory.
2. **Production Configuration Enforcement:** Confirmed server starts cleanly with `NODE_ENV=production`, `SOVAEYE_TRUST_PROXY=loopback`, 64-hex `SOVAEYE_PROVIDER_SECRET_KEY`, and initial `SOVAEYE_BOOTSTRAP_TOKEN`. Confirmed startup fails closed when `NODE_ENV=production` lacks `SOVAEYE_PROVIDER_SECRET_KEY`.
3. **Cold Startup Timing:** `6,266 ms` via `tsx server.ts` on Debian 12 (4 vCPU).
4. **Filesystem Permissions:** SQLite database file created at POSIX mode `0600`; online backup archives created at POSIX mode `0600`.
5. **Bootstrap Token Hygiene:** Completed first-run Super Admin bootstrap, terminated cleanly via `SIGTERM` (`69 ms`), removed `SOVAEYE_BOOTSTRAP_TOKEN` from environment, and verified subsequent startup and login succeeded without bootstrap token present.
6. **Crash Recovery (`SIGKILL`):** Issued `SIGKILL` to running process, restarted cleanly (`31 ms` recovery startup), verified Super Admin authentication and hash-chained audit log integrity (`valid: true`).

---

## 3. Unexecuted Platform Playbook (Customer Pilot Onboarding)

Because Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, and AlmaLinux 9 are **`NOT EXECUTED`**, customer infrastructure teams deploying onto those distributions must run the following pre-pilot gate before admitting live pilot users:

### Prerequisites
- Install Node.js `22.x LTS` (required for built-in `node:sqlite`; system `libsqlite3` is not required).
- Verify dedicated non-root system user `sovaeye` with `umask 0077` and data/backup directories owned `sovaeye:sovaeye` at mode `0700`.
- On **AlmaLinux 9 (SELinux Enforcing)**:
  - Verify SELinux booleans for Nginx/Apache reverse proxy (`setsebool -P httpd_can_network_connect 1`).
  - Ensure `/var/lib/sovaeye` and `/var/backups/sovaeye` have appropriate `semanage fcontext` labels so the `sovaeye` service can read/write SQLite WAL sidecars (`-wal`, `-shm`) without AVC denials (`ausearch -m avc -ts recent`).

### Mandatory Verification Steps per Target Linux Host
1. Verify release checksum: `sha256sum -c SHA256SUMS.txt`.
2. Extract release tarball to `/opt/sovaeye` and install production dependencies from lockfile (`npm ci --omit=dev`).
3. Start under least-privilege `systemd` unit (see [`systemd-validation.md`](./systemd-validation.md)) behind TLS reverse proxy (see [`reverse-proxy-validation.md`](./reverse-proxy-validation.md)).
4. Confirm `GET /api/health` returns HTTP `200`, `version: 1.0.1`, and `GET /api/ready` returns `ready: true`.
5. Complete Super Admin bootstrap, remove `SOVAEYE_BOOTSTRAP_TOKEN`, restart service, and confirm DB and backup files have POSIX mode `0600`.
6. Execute online backup, preflight restore, and full restore verification before signing off on the host.
