# SoVaEye v1.0.0 — Stage 10B Cross-Platform Deployment Validation Report

**Product:** SoVaEye (`v1.0.0` baseline; candidate `v1.0.1` operational hardening patches verified separately in repository)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**External Vendor Appliance Validation:** `0/11` live commercial vendor environments validated  
**Stage 10B Overall Verdict:** **`Cross-Platform Validation — Passed with Documented Limitations.`**

---

## 1. Executive Summary

Stage 10B expanded operational and infrastructure-boundary validation of the **untouched Stage 9M release package (`release/sovaeye-1.0.0.tar.gz`)** without rebuilding or modifying any Stage 9M release artifact.

- **Verified by Actual Live Execution on Debian 12 (`bookworm`):**
  - Stage 9M release tarball, all 724 internal SHA-256 checksums, and CycloneDX SBOM integrity verified unchanged.
  - Stage 10A clean-room Debian 12 installation, IAM/RBAC, backup/restore, upgrade/rollback, and browser QA retained intact as historical evidence (`docs/acceptance/DEPLOYMENT_VALIDATION_REPORT.md`).
  - Real **Nginx `1.22.1` + OpenSSL `3.0.22` TLS 1.2/1.3 reverse proxy** deployment validated end-to-end against the untouched `v1.0.0` tarball (`PRX-01` through `PRX-08`).
  - Real **S3-compatible off-site backup HTTP API & SecretVault persistence** validated against the untouched `v1.0.0` tarball (`S3-01` through `S3-04`), plus **isolated local OpenSSL TLS 1.3 + AWS SigV4 protocol server** end-to-end replication, failure recovery, corruption rejection, credential rotation, and remote restore (`S3-05` through `S3-11`).
  - **Two narrowly scoped operational hardening findings** discovered during live testing (`OPS-10B-01` and `OPS-10B-02`) were implemented and verified as **candidate `v1.0.1` repository patches** with automated regression tests (`src/ops/stage10b.deploymentOperations.test.ts`), leaving the Stage 9M `v1.0.0` artifacts completely untouched.
- **Explicitly `NOT TESTED` (Environment Unavailable in Current Validation Host):**
  - **Ubuntu Server 22.04 LTS** — `NOT TESTED` (no Ubuntu VM, container runtime, Docker/Podman, LXC, or QEMU available in host sandbox).
  - **Ubuntu Server 24.04 LTS** — `NOT TESTED` (no Ubuntu VM or container runtime available).
  - **AlmaLinux 9** — `NOT TESTED` (no RHEL-family VM, container runtime, or SELinux host available).
  - **Live `systemd` PID 1 supervision, `journald`, and full host reboot** — `NOT TESTED` (`systemctl`/`journalctl` not installed; container PID 1 is `start.sh`).
  - **Apache HTTP Server (`httpd` / `apache2`)** — `NOT TESTED` (not installed).
  - **Live external AWS S3, MinIO, Ceph RGW, or Cloudflare R2** — `NOT TESTED` (no live external S3 credentials or MinIO binary available).

No unavailable operating system, daemon, or remote storage target was simulated into a `PASS`.

---

## 2. Preserved Stage 9M Release Baseline (Untouched)

Verified read-only before and after Stage 10B activities via `sha256sum -c`:

| Artifact | Size (Bytes) | SHA-256 Digest | Verification Status |
| --- | ---: | --- | --- |
| `release/sovaeye-1.0.0.tar.gz` | `4,685,350` | `d0b2d6ee621d6a2a635ada90e22ab16b5f15facd6732d7dccb9c6f2fae8fe68c` | `OK` (Untouched) |
| `release/sovaeye-1.0.0.cdx.json` | `304,781` | `b706661a6d4420c5357cf8f93ed3fe8b0637db4c97e44bec76395e450328c2de` | `OK` (Untouched) |
| Internal `SHA256SUMS.txt` entries | 724 files | Matches Stage 9M manifest (`0` missing, `0` modified) | `OK` (Untouched) |

### Historical Stage 10A Baseline Evidence Preserved
- **Debian 12 (`bookworm`) Clean-Room Acceptance (Stage 10A):** 29/29 live clean-room validation checks (tarball unpack, dependency install, production startup, IAM/RBAC, backup/restore, corruption refusal, upgrade/rollback, SIGTERM/SIGKILL WAL recovery, Desktop & Mobile Chromium 14 views) remain preserved verbatim under `docs/acceptance/DEPLOYMENT_VALIDATION_REPORT.md`, `IAM_SECURITY_ACCEPTANCE_REPORT.md`, `BACKUP_RESTORE_ACCEPTANCE_REPORT.md`, and `UPGRADE_ROLLBACK_ACCEPTANCE_REPORT.md`.

---

## 3. Host Environment & Available Tooling Inventory

| Property | Observed Value |
| --- | --- |
| Operating System | `Debian GNU/Linux 12 (bookworm)` |
| Kernel / Runtime Sandbox | `Linux localhost 4.19.0-gvisor x86_64` |
| PID 1 Process | `start.sh` (non-`systemd` container) |
| Node.js | `v22.24.0` |
| npm | `10.9.9` |
| Bun | `1.4.5` |
| Nginx | `nginx/1.22.1` (`/usr/sbin/nginx`, compiled with `OpenSSL 3.0.22`) |
| OpenSSL | `3.0.22` |
| Installed Network Interfaces | `lo` (`127.0.0.1/8`), link-local `eth1`/`eth2` (`169.254.x.x/32`) |
| Unavailable Tools / Runtimes | `systemctl`, `journalctl`, `apache2`, `httpd`, `caddy`, `haproxy`, `envoy`, `minio`, `docker`, `podman`, `lxc`, `systemd-nspawn`, `qemu-system-x86_64` |

---

## 4. Linux Distribution Validation Matrix

| Target Linux Distribution | Clean-Room Unpack & Lockfile Install | Runtime & SQLite WAL (`0700`/`0600`) | Real Nginx TLS Reverse Proxy | `systemd` & Host Reboot | Status | Evidence Basis |
| --- | --- | --- | --- | --- | --- | --- |
| **Debian 12 (`bookworm`)** | **PASS** (Stage 10A) | **PASS** (Stage 10A) | **PASS** (Stage 10B, Nginx `1.22.1` + OpenSSL `3.0.22`) | `NOT TESTED` (no `systemd` PID 1) | **PASS WITH LIMITATIONS** | Actual live execution on Debian 12 against untouched `release/sovaeye-1.0.0.tar.gz` |
| **Ubuntu Server 22.04 LTS** | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | **`NOT TESTED`** | Target OS / VM / container runtime unavailable in sandbox |
| **Ubuntu Server 24.04 LTS** | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | **`NOT TESTED`** | Target OS / VM / container runtime unavailable in sandbox |
| **AlmaLinux 9** | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | **`NOT TESTED`** | Target OS / VM / container runtime & SELinux unavailable in sandbox |

---

## 5. Stage 10B Findings & Candidate `v1.0.1` Patch Mapping

Two operational security and lifecycle findings were verified against the untouched `v1.0.0` tarball and remediated in repository source code as **candidate `v1.0.1` patches** (not silently injected into `release/sovaeye-1.0.0.tar.gz`):

| Finding ID | Severity | Observed Behavior in Untouched `v1.0.0` | Candidate `v1.0.1` Repository Fix | Automated Regression Proof |
| --- | --- | --- | --- | --- |
| **`OPS-10B-01`** | Medium | `isHttpsRequest()` and `isSecureRequest()` read `X-Forwarded-Proto: https` even when `SOVAEYE_TRUST_PROXY=false`, causing plain-HTTP direct-host responses to emit `Strict-Transport-Security` when spoofed (`PRX-06`). | Gated `X-Forwarded-Proto` inspection behind `isTrustProxyEnabled(env)` in `src/ops/security/httpSecurityMiddleware.ts` and `src/iam/rbacMiddleware.ts` while preserving `req.secure` and `NODE_ENV=production` `Secure` cookie defaults. | `src/ops/stage10b.deploymentOperations.test.ts` (`OPS-10B-01`: **PASS**) |
| **`OPS-10B-02`** | High (Operational Secret Hygiene) | `validateRuntimeConfig()` rejected `NODE_ENV=production` restarts if `SOVAEYE_BOOTSTRAP_TOKEN` was removed after Super Admin setup completion (`DEP-002` in Stage 10A), preventing operators from deleting the bootstrap token post-setup unless `SOVAEYE_OPERATOR_PASSCODE` was set. | Added deferred SQLite bootstrap verification in `src/ops/runtimeConfig.ts` and `src/ops/index.ts` so initialized production databases (`setupCompleted === true`) boot cleanly without `SOVAEYE_BOOTSTRAP_TOKEN` while fresh or unbootstrapped databases still fail closed; updated `CFG_BOOTSTRAP_TOKEN_LINGERING` in `src/ops/installation/configValidationEngine.ts`. | `src/ops/stage10b.deploymentOperations.test.ts` (`OPS-10B-02`: **PASS**) |

---

## 6. Evidence Index Across Stage 10B Reports

1. **Systemd & Lifecycle Supervision:** `docs/acceptance/SYSTEMD_ACCEPTANCE_REPORT.md`
2. **Real Reverse Proxy & TLS Boundary:** `docs/acceptance/REVERSE_PROXY_TLS_ACCEPTANCE.md`
3. **S3-Compatible Off-Site Backup Validation:** `docs/acceptance/S3_COMPATIBILITY_ACCEPTANCE.md`
4. **Secret Lifecycle & Bootstrap Review:** `docs/acceptance/SECRET_LIFECYCLE_REVIEW.md`
5. **Customer Platform Support Matrix:** `docs/delivery/PLATFORM_DEPLOYMENT_MATRIX.md`
6. **Verified vs. Unverified Deployment Profiles:** `docs/delivery/VERIFIED_DEPLOYMENT_PROFILES.md`

---

## 7. Stage 10B Acceptance Verdict

**`Cross-Platform Validation — Passed with Documented Limitations.`**

- **Supported for Controlled Enterprise Pilot Today:** Single-node **Debian 12 (`bookworm`)** with Node.js `v22.x`, Bun `1.4.x` (or npm lockfile workflow), embedded SQLite WAL (`0700`/`0600`), and **Nginx `1.22.1` + OpenSSL `3.0.22` TLS 1.2/1.3 reverse proxy** — with explicit customer-side acceptance required before enabling `systemd`, Ubuntu 22.04/24.04, AlmaLinux 9, Apache, or live external S3 providers.
