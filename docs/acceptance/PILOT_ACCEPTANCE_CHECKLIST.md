# SoVaEye v1.0.0 — Enterprise Pilot Acceptance Checklist

**Product:** SoVaEye (`v1.0.0`)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**External Vendor Appliance Validation:** `0/11` live commercial vendor environments validated  
**Acceptance Verdict:** **`Enterprise Pilot Acceptance — Passed with Documented Limitations.`**

---

## 1. Master Acceptance Verification Table

| Domain | Verification Item | Execution Scope | Status | Evidence Reference |
| :--- | :--- | :--- | :---: | :--- |
| **1. Release Baseline** | Outer SHA-256 verification of `release/sovaeye-1.0.0.tar.gz` and `release/sovaeye-1.0.0.cdx.json` | Untouched Stage 9M baseline | **PASS** | `DEPLOYMENT_VALIDATION_REPORT.md` §1 |
| **1. Release Baseline** | Inner `724/724` file SHA-256 manifest + CycloneDX 1.5 SBOM (`261` components, `0` vulns) + hygiene audit (`0` dev/secret leaks) | Untouched Stage 9M baseline | **PASS** | `DEPLOYMENT_VALIDATION_REPORT.md` §1 |
| **2. Clean-Room Install** | Unpack `release/sovaeye-1.0.0.tar.gz` + `bun install --frozen-lockfile` + `NODE_ENV=production` boot via `tsx` on Debian 12 | Isolated `/tmp` clean-room (Debian 12, Node `v22.24.0`) | **PASS** | `DEP-01`, `DEP-02`, `DEP-03B`, `DEP-04`, `DEP-05` |
| **2. Clean-Room Install** | Direct `node server.ts` startup without `tsx` | Isolated `/tmp` clean-room (Debian 12, Node `v22.24.0`) | **FAIL** *(Documented Workaround)* | `DEP-03A` / Finding `DEP-001` (`tsx` documented) |
| **2. Target Linux OSes** | Independent clean-room validation on Ubuntu Server 22.04 LTS, Ubuntu Server 24.04 LTS, AlmaLinux 9, live `systemd`, and live TLS reverse proxy | Not available in container host | **NOT TESTED** | `PLATFORM_COMPATIBILITY_MATRIX.md` §1–§3 |
| **3. IAM & Security** | Invalid bootstrap token rejected (`403`); permanent post-setup lock (`409`); fail-closed `401` on protected APIs; source browser disabled (`403`) | Isolated `/tmp` clean-room (`NODE_ENV=production`) | **PASS** | `IAM-01`, `IAM-01B`, `IAM-02` |
| **3. IAM & Security** | Salted `scrypt$N=32768,r=8,p=1` password hashes; `HttpOnly; Secure` cookies; mandatory `X-CSRF-Token` (`403` when missing); HTTP security headers | Isolated `/tmp` clean-room (`NODE_ENV=production`) | **PASS** | `IAM-03`, `IAM-04`, `IAM-05`, `SEC-01` |
| **3. IAM & Security** | Protected `Super Admin` role deletion blocked (`403`); last Super Admin delete/disable blocked (`409`); least-privilege RBAC (`pilot.viewer` `200`/`403`); instant session revocation (`401`); brute-force lockout (`423`) | Isolated `/tmp` clean-room (`NODE_ENV=production`) | **PASS** | `IAM-06`..`IAM-10` |
| **3. IAM & Security** | Hash-chained audit log integrity (`17/17` verified, `valid: true`); SecretVault active with zero plaintext secret leakage | Isolated `/tmp` clean-room (`NODE_ENV=production`) | **PASS** | `IAM-11`, `IAM-12` |
| **4. Operational Recovery** | Online SQLite WAL backup + verification (`valid: true`, `0700`/`0600` perms); corrupted backup restore rejected fail-closed (`400`); verified atomic restore + pre-restore safety backup | Isolated `/tmp` clean-room (`NODE_ENV=production`) | **PASS** | `REC-01`, `REC-02`, `REC-03` |
| **4. Operational Recovery** | Graceful `SIGTERM` exit (`code 0`); unexpected process-group `SIGKILL` crash WAL recovery (`integrity_check = ok`, `journal_mode = wal`); missing SecretVault key graceful fail-closed degradation | Isolated `/tmp` clean-room (`NODE_ENV=production`) | **PASS** | `REC-04`, `REC-05`, `REC-06` |
| **4. Off-Site DR** | Live S3-compatible off-site replication upload & remote restore drill | External S3 bucket not provisioned in container | **NOT TESTED** | `REC-07` (unit/mock tests only) |
| **5. Upgrade & Rollback** | Documented in-place upgrade (`UPG-01`) preserving IAM/DB/audit chain + full app & DB rollback (`UPG-02`) cleanly reverting post-upgrade state | Isolated `/tmp` clean-room (`NODE_ENV=production`) | **PASS** | `UPGRADE_ROLLBACK_ACCEPTANCE_REPORT.md` |
| **5. Cross-Version Migration** | Forward/backward migration across distinct release versions (`v1.0.0 → v1.1.0`) | No `v1.1.0` artifact exists yet | **NOT TESTED** | `UPG-03` |
| **6. Core Product Smoke** | Core enterprise APIs (health, security posture, performance, compliance, Slack, Splunk, offline simulation) + live Desktop (`1440×900`) & Mobile (`390×844`) Chromium walkthrough (`14` views, `0` console/page/5xx errors, `0` overflows, theme toggle, clean Sign Out) | Isolated `/tmp` clean-room + Headless Chromium | **PASS** | `SMK-01`, `SMK-02` |
| **6. External Vendors** | Live commercial vendor infrastructure validation (`11` adapters) | No live vendor lab | **NOT TESTED** (`0/11`) | Explicitly disclosed in UI & docs |
| **7. Automated Regression** | TypeScript strict typecheck (`tsc --noEmit`), Vite production build (`npm run build`), full unit/integration test suite (`636` tests), `bun audit` (`0` vulns), release hygiene check | Repository baseline | **PASS** | Final Stage 10A quality gates |

---

## 2. Customer Pre-Go-Live Sign-Off Requirements

Before admitting operational users onto a customer pilot host, the customer deployment team must complete and sign off on the items that could not be executed inside this validation container:

- [ ] Clean-room installation and `systemd` service verification on the customer's chosen target OS (**Ubuntu 22.04 LTS**, **Ubuntu 24.04 LTS**, or **AlmaLinux 9**).
- [ ] Live TLS 1.2/1.3 reverse proxy verification (Nginx/Caddy/Envoy) including `X-Forwarded-Proto: https` and standalone `X-Frame-Options: DENY` header injection (`DEP-003`).
- [ ] Offline detached GPG/Cosign signature verification once signed by the release authority.
- [ ] Live S3 off-site replication drill (if off-site backup replication is enabled for the pilot).
- [ ] Stakeholder written acknowledgement of `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL` classification, `0/11` live external vendor validation scope, and documented `v1.0.0` deployment workarounds (`DEP-001`, `DEP-002`).

**Acceptance Authority Sign-Off:** `___________________________`  **Date:** `__________`  
**Customer Pilot Sponsor Sign-Off:** `_________________________`  **Date:** `__________`
