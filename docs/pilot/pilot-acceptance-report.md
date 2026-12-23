# SoVaEye v1.0.1 — Controlled Enterprise Pilot Acceptance Report

**Product:** SoVaEye Enterprise (`1.0.1`, Release Candidate `v1.0.1-rc2`)  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Stage:** Stage 10D — Controlled Enterprise Pilot Validation & Operational Acceptance

---

## Formal Acceptance Verdict

> **`Enterprise Pilot Validation Passed with Documented Limitations`**

SoVaEye v1.0.1 (`v1.0.1-rc2`) meets all executable functional, operational, security regression, backup/restore, upgrade/rollback, and single-node performance gates on Debian 12 behind live Nginx TLS 1.2/1.3. It is approved for **controlled, single-node enterprise pilot deployment** subject to the explicitly documented `NOT EXECUTED` environment boundaries and residual risks below.

---

## 1. Environments Validated vs. Not Executed

| Environment / Target | Status | Summary |
|---|---|---|
| **Debian GNU/Linux 12 (bookworm), x86_64, Node `v22.24.0`** | **PASS** | Clean-room tarball deployment, production fail-closed config, POSIX `0600` DB/backups, `SIGTERM` (`69 ms`), `SIGKILL` (`31 ms`), full benchmark, upgrade/rollback. |
| **Live Nginx TLS 1.2 / 1.3 Reverse Proxy** | **PASS** | Live `/usr/sbin/nginx`: HTTP `301` → HTTPS, HSTS present, `HttpOnly; Secure; SameSite=None; Partitioned` cookies, bootstrap/login/backup over HTTPS. |
| **Ubuntu Server 22.04 LTS** | **NOT EXECUTED** | Unavailable in host container (`docker`/`podman` absent). Customer pre-pilot checklist documented. |
| **Ubuntu Server 24.04 LTS** | **NOT EXECUTED** | Unavailable in host container. Customer pre-pilot checklist documented. |
| **AlmaLinux 9 (SELinux Enforcing)** | **NOT EXECUTED** | Unavailable in host container. SELinux context/boolean onboarding guidance documented. |
| **Native `systemd` / `journald` / Host Reboot** | **NOT EXECUTED** | Container PID 1 is `/bin/bash ./start.sh`; `systemctl`/`systemd-analyze` absent. Hardened unit & pilot checklist documented. |
| **Apache `httpd` Reverse Proxy** | **NOT EXECUTED** | Binary unavailable in host container. Reference TLS configuration documented. |

---

## 2. Real vs. Simulated Integrations (Strict Honesty Accounting)

- **Commercial Infrastructure Vendor Appliances:** **`0 / 11` live appliances validated (`NOT EXECUTED`)**. All 11 commercial adapters remain at Tier 2 (`locally_validated`) via deterministic unit/mock suites only.
- **External Object Storage (S3-Compatible Backups):**
  - **Tier 1 — Local S3 Protocol Simulation:** **`PASS`** (`16/16` tests covering SigV4 signing, checksums, retry, credential protection, SSRF guardrails).
  - **Tier 2 — Local S3 Service (MinIO/Ceph/s3rver):** **`NOT EXECUTED`**.
  - **Tier 3 — Commercial Cloud Object Storage (AWS S3/R2):** **`NOT EXECUTED`**.
- **Live Operator Visibility:** The new sanitized **Administration → Pilot Acceptance** view (`GET /api/admin/pilot-readiness`, RBAC-protected, `Cache-Control: no-store`) accurately reflects `0/11` commercial vendor validations and marks all unexecuted targets as `not_executed` without exposing secrets or host filesystem paths.

---

## 3. Automated Test Counts & Quality Gates

- **TypeScript Strict Check (`tsc --noEmit`):** **`PASS`** (`0` errors)
- **Production Frontend/Backend Build (`npm run build`):** **`PASS`**
- **Full Automated Test Suite:** **`646 / 646 PASS`**, **`0` failures** (including 643 Stage 7–10C baseline tests + 3 new Stage 10D Pilot Acceptance API/RBAC/sanitization tests).
- **Focused Security, Reliability, Backup, Vault & Self-Health Suites:**
  - Security + Operational + S3 Simulation + Pilot Acceptance: **`57 / 57 PASS`**
  - Performance + Self-Health Diagnostics: **`14 / 14 PASS`**

---

## 4. Security Findings & Assurance Summary

- **Dependency Audit (`bun audit`):** **`0` vulnerabilities** across **334** packages.
- **Security Regression Gate:** All **13** security controls verified (`PASS`) with **0 Critical** and **0 High** blockers (details in [`security-regression.md`](./security-regression.md)).
- **Explicit Assurance Limitation:** Internal security engineering verification only; **no independent third-party penetration test or compliance certification** has been conducted.

---

## 5. Single-Node Performance Baseline Summary

Measured directly on Debian 12 (`4 vCPU`, `4,096 MiB RAM`, `Node v22.24.0`, embedded SQLite WAL — full details in [`performance-baseline.md`](./performance-baseline.md)):

- **Runtime Init / Cold Start:** `56.95 ms` / `6,266 ms`
- **Auth (`scrypt-v1`, 20 logins):** `p50 = 146.58 ms`, `p95 = 170.27 ms`, `max = 170.27 ms`
- **Session Verification (200 checks):** `p50 = 0.51 ms`, `p95 = 0.92 ms`, `p99 = 1.33 ms`
- **Live HTTP `/api/health` (100 reqs):** `p50 = 1.58 ms`, `p95 = 3.62 ms`, `p99 = 36.48 ms`
- **Concurrent `/api/ready` Burst (20 parallel):** `24.11 ms` total (`20/20 HTTP 200`)
- **Hash-Chained Audit Writes (250 rows) / Verify (272 rows):** `117.97 ms` (`2,119.2 rec/s`) / `8.16 ms` (`valid: true`)
- **Self-Health Diagnostic / Unified Health Snapshot:** `85.49 ms` / `2.15 ms`
- **Webhook Queue (50 enqueue+claim):** `21.81 ms` (`2,292.4/s`)
- **Backup (`1.12 MB`) / Preflight / Atomic Restore:** `31.55 ms` / `11.29 ms` / `80.06 ms` (`0600` mode, `valid: true`)
- **Memory & DB Growth:** RSS `216.8 → 251.8 MiB`, Heap `60.7 MiB`, SQLite DB `+1.07 MiB`

---

## 6. Backup, Restore, Upgrade & Rollback Evidence

- **Online Backup & Guarded Restore:** Verified both in benchmark (`31.55 ms` backup / `80.06 ms` restore) and over live Nginx HTTPS (`58 ms` backup, `RESTORE_CONFIRMATION_REQUIRED` guard verified, DB/backup mode `0600`).
- **Crash Recovery:** Clean `SIGTERM` (`69 ms`) and abrupt `SIGKILL` recovery (`31 ms`) preserved Super Admin auth and audit hash-chain integrity (`valid: true`).
- **Clean-Room Upgrade & Rollback (`v1.0.0` → `v1.0.1-rc2` → `v1.0.0`):** Validated end-to-end in isolated temporary directories without altering historical `v1.0.0` or `v1.0.1-rc1` artifacts.

---

## 7. Release Artifact Integrity & Versioning Lineage

Historical artifacts remain untouched and verified `OK`:
- **`v1.0.0` Baseline (`release/SHA256SUMS.txt`):** `sovaeye-1.0.0.tar.gz` (`d0b2d6ee621d6a2a635ada90e22ab16b5f15facd6732d7dccb9c6f2fae8fe68c`), `sovaeye-1.0.0.cdx.json` (`b706661a6d4420c5357cf8f93ed3fe8b0637db4c97e44bec76395e450328c2de`) — **`OK`**
- **`v1.0.1-rc1` Stage 10C (`release/v1.0.1-rc1/SHA256SUMS.txt`):** `sovaeye-1.0.1.tar.gz` (`a48e63bf7279f52a9f6d6472327eb7a9edacbcea0c90c9a6bb9d3bb6b5ef3b14`), `sovaeye-1.0.1.cdx.json` (`4538d1466c0235e3fe2147216406d075f27e0b35e3d60c1a4d1ec564b0097cbf`) — **`OK`**
- **`v1.0.1-rc2` Stage 10D (`release/v1.0.1-rc2/SHA256SUMS.txt`):** Separate local, unsigned, unpublished Release Candidate incorporating the sanitized Pilot Acceptance API/dashboard and Stage 10D documentation suite.

---

## 8. Explicit Production-Readiness Limitations

SoVaEye v1.0.1 is **NOT** certified as **Production-Ready** for unrestricted general enterprise production. Promotion beyond controlled pilot requires closing the following gaps (tracked in [`residual-risks.md`](./residual-risks.md)):

1. **Single-Node Only:** Embedded SQLite WAL provides no multi-node high availability, clustering, or automatic failover (`RR-06`).
2. **Live External Storage Required:** Off-node disaster recovery against a real AWS S3 / MinIO / Ceph RGW / R2 bucket must be validated before storing critical production data (`RR-04`).
3. **Live Commercial Vendor Validation Required:** All `11/11` vendor adapters require staged read-only validation against real appliances (`RR-05`).
4. **Target Host OS, `systemd`, and Apache Validation Required:** Customer Linux VMs (Ubuntu 22.04/24.04, AlmaLinux 9, native `systemd`, Apache if used) must complete their onboarding checklists (`RR-01`, `RR-02`, `RR-03`).
5. **External Security Assurance & Artifact Signing:** Independent third-party penetration testing and cryptographic release signing/publishing are required before external GA (`RR-07`, `RR-08`).
