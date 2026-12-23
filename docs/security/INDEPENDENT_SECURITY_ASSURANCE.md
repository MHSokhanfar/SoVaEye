# SoVaEye — Independent Security Assurance Assessment (Stage 10C)

> **Assessment Date:** 2026-12-19  
> **Target Release Candidate:** `SoVaEye v1.0.1` (`release/v1.0.1-rc1/`, local, unsigned, unpublished)  
> **Preserved Historical Baseline:** `SoVaEye v1.0.0` (`release/sovaeye-1.0.0.tar.gz`, unmodified)  
> **Author / Product Owner:** Mohammad Hossein Sokhanfar  
> **Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
> **External Commercial Vendor Validation Status:** `0/11` live external vendor environments validated  
> **Final Assurance Verdict:** **`Security Assurance Passed with Documented Limitations.`**

---

## 1. Scope & Assurance Boundary Disclosure

This document records an evidence-driven **internal security assurance assessment** of SoVaEye following Stages 9A–9M, Stage 10A (Debian 12 clean-room deployment validation), and Stage 10B (cross-platform operations and reverse-proxy validation).

### Explicit Distinction: Internal Assurance vs. Independent Third-Party Penetration Test

- **What this assessment IS:** A thorough, repository-wide internal code, architecture, configuration, dependency, cryptography, API, and browser security review backed by deterministic local exploit/regression tests (`src/ops/stage9k.securityHardening.test.ts`, `src/ops/stage10b.deploymentOperations.test.ts`, `src/ops/stage10c.securityAssurance.test.ts`) and clean-room `v1.0.0` → `v1.0.1` upgrade/rollback verification.
- **What this assessment IS NOT:** An independent third-party penetration test, external red-team exercise, formal SOC 2 / ISO 27001 / FedRAMP certification, or live validation against customer commercial vendor appliances (`0/11` live appliances tested).
- **Release Distribution Status:** The resulting `v1.0.1` Release Candidate artifacts under `release/v1.0.1-rc1/` are **local, unsigned, and unpublished**. No Git tags were created or pushed, and no artifacts were published to external registries.

---

## 2. Release Baseline & Controlled Diff Comparison

Historical Stage 9M `v1.0.0` artifacts remain completely unmodified and verified via `sha256sum -c release/SHA256SUMS.txt`:

| Artifact | Path | Size (Bytes) | SHA-256 Digest | Integrity Status |
|---|---|---|---|---|
| `v1.0.0` Release Archive | `release/sovaeye-1.0.0.tar.gz` | 4,685,350 | `d0b2d6ee621d6a2a635ada90e22ab16b5f15facd6732d7dccb9c6f2fae8fe68c` | Verified `OK` (Untouched) |
| `v1.0.0` CycloneDX 1.5 SBOM | `release/sovaeye-1.0.0.cdx.json` | 304,781 | `b706661a6d4420c5357cf8f93ed3fe8b0637db4c97e44bec76395e450328c2de` | Verified `OK` (Untouched) |
| `v1.0.0` Docs SBOM | `docs/release/sovaeye-1.0.0.cdx.json` | 304,781 | `9c61573b8894fdd44b646ec5862ef827c7674fcdf9dd4611adf860b1a5c09605` | Verified `OK` (Untouched) |

### Three-Way Comparison: `v1.0.0` → Stage 10B → `v1.0.1` RC

| Dimension | Original `v1.0.0` (Stage 9M) | Post-Stage 10B Repository | Proposed `v1.0.1` RC (Stage 10C) |
|---|---|---|---|
| **Runtime Dependencies (`bun.lock`)** | 334 audited packages (261 SBOM components; 0 vulns) | Identical (0 added/removed) | Identical (0 added/removed; 0 vulns) |
| **Non-Test Code Files Modified vs. `v1.0.0`** | Baseline | 5 files (`rbacMiddleware.ts`, `ops/index.ts`, `configValidationEngine.ts`, `runtimeConfig.ts`, `httpSecurityMiddleware.ts`) | 12 code/build files (Stage 10B + `SEC-10C-001`..`SEC-10C-005` + version bump + `--out-dir` packager) |
| **Conditional HSTS Behind Proxy** | Emitted HSTS on spoofed `X-Forwarded-Proto: https` even with `SOVAEYE_TRUST_PROXY=false` | Fixed (`SEC-10B-001`): gated on `SOVAEYE_TRUST_PROXY` | Hardened further (`SEC-10C-001`, `SEC-10C-002`): requires verified peer socket + right-to-left hop parsing |
| **Bootstrap Token Decommissioning** | Removing `SOVAEYE_BOOTSTRAP_TOKEN` after bootstrap broke production startup | Fixed (`SEC-10B-002`): lifecycle-aware validation once Super Admin exists | Independently verified across all 8 lifecycle states + clean-room `v1.0.0` → `v1.0.1` upgrade test |
| **Multi-Hop `X-Forwarded-*` Spoofing** | Leftmost IP/proto/host honored when `SOVAEYE_TRUST_PROXY` enabled | Same leftmost parsing | Hardened (`SEC-10C-002`): right-to-left hop extraction for `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host` |
| **Legacy Logout Route CSRF** | `POST /api/infrastructure/auth/logout` lacked auth/Origin/CSRF enforcement | Same | Hardened (`SEC-10C-003`): requires `requireAuth`, Origin + `X-CSRF-Token`, and clears session cookie |
| **Rate-Limit Memory / Correlation ID / Restore Mode** | Unbounded IP map; raw `x-correlation-id` on `/api/admin/health`; default umask on restored SQLite | Same | Hardened (`SEC-10C-004`, `SEC-10C-005`): bounded map, sanitized correlation ID, `0700`/`0600` restore permissions, explicit symlink skip |
| **Packaging Isolation** | Writes to `release/` | Same | Supports `--out-dir release/v1.0.1-rc1` preserving `release/sovaeye-1.0.0.*` untouched |

---

## 3. Independent Validation of Stage 10B Security Fixes

Both Stage 10B operational-security fixes were audited line-by-line and tested against adversarial boundary cases in `src/ops/stage10b.deploymentOperations.test.ts` and `src/ops/stage10c.securityAssurance.test.ts`:

### 3.1 `SEC-10B-001` / `OPS-10B-01` — Conditional HSTS Emission
- **Verified Behavior:** Direct plain-HTTP requests with spoofed `X-Forwarded-Proto: https` no longer emit `Strict-Transport-Security` when `SOVAEYE_TRUST_PROXY` is unset or `false`.
- **Edge Cases Discovered in Stage 10C:** Code review revealed two bypasses when `SOVAEYE_TRUST_PROXY` *was* enabled:
  1. Malformed values (e.g., `-1`, `0`, `10.0.0.0/33`, `garbage`) could pass through `parseTrustProxySetting` truthily without peer validation (`SEC-10C-001`).
  2. Multi-value `X-Forwarded-Proto: https, http` took index `0` (client-prepended) instead of the proxy-appended rightmost hop (`SEC-10C-002`).
- **Disposition:** Both Stage 10B behavior and the newly uncovered Stage 10C edge cases are now fixed and covered by automated regression tests.

### 3.2 `SEC-10B-002` / `OPS-10B-02` — Bootstrap Token Decommissioning Lifecycle
- **Verified Matrix (8/8 Scenarios Passed):**
  1. Fresh unbootstrapped DB + `NODE_ENV=production` + missing `SOVAEYE_BOOTSTRAP_TOKEN` → **fail-closed startup refusal**.
  2. Fresh unbootstrapped DB + `NODE_ENV=production` + weak/short token (`<24` chars) → **fail-closed startup refusal**.
  3. Fresh unbootstrapped DB + `NODE_ENV=production` + valid strong token (`>=24` chars) → **allowed**, first Super Admin created via `POST /api/auth/bootstrap`.
  4. Bootstrapped DB + `NODE_ENV=production` + `SOVAEYE_BOOTSTRAP_TOKEN` removed → **allowed** (safe decommissioning verified).
  5. Bootstrapped DB + `NODE_ENV=production` + residual `SOVAEYE_BOOTSTRAP_TOKEN` present → **allowed with decommissioning warning**, while `POST /api/auth/bootstrap` returns `409 IAM_ALREADY_BOOTSTRAPPED`.
  6. Bootstrapped DB + `NODE_ENV=production` + weak `SOVAEYE_BOOTSTRAP_TOKEN` still present → **blocked** (no silent weak-secret tolerance).
  7. Bootstrapped DB + `NODE_ENV=production` + missing `SOVAEYE_PROVIDER_SECRET_KEY` → **still fail-closed** (only bootstrap token relaxes post-bootstrap).
  8. Clean-room `v1.0.0` DB upgraded to `v1.0.1` with `SOVAEYE_BOOTSTRAP_TOKEN` removed → **clean boot, existing Super Admin login `200`, audit chain `valid: true`, bootstrap `409`**.

---

## 4. Security Architecture Review Summary

| Security Domain | Reviewed Components | Assessment Result |
|---|---|---|
| **Identity, Authentication & Sessions** | `src/iam/iamService.ts`, `src/iam/iamRouter.ts`, `src/iam/passwordHash.ts`, `src/iam/iamRepository.ts` | Strong `scrypt-v1` salted hashing (`N=16384, r=8, p=1`), `crypto.timingSafeEqual`, opaque 256-bit SHA-256-hashed session tokens, `HttpOnly` + `SameSite=Lax` + conditional `Secure` cookies, per-session CSRF tokens, progressive DB-persisted account lockouts. Remediated legacy logout CSRF (`SEC-10C-003`) and bounded per-IP rate-limiter map (`SEC-10C-004`). |
| **RBAC & Tenant/Resource Authorization** | `src/iam/rbacMiddleware.ts`, `src/iam/permissions.ts`, `server.ts` | 83 fine-grained permissions enforced server-side on operational, IAM, backup, DR, reliability, compliance, and integration endpoints. Role escalation prevented (`super_admin` assignment restricted; self-role modification blocked; cross-user session revocation blocked). |
| **Reverse Proxy, Origin & Transport Security** | `src/iam/rbacMiddleware.ts`, `src/ops/security/httpSecurityMiddleware.ts` | Strict CSP, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `X-Permitted-Cross-Domain-Policies: none`, `CORP: same-origin` on `/api/*`, `Cache-Control: no-store` on auth/IAM routes. Hardened proxy trust parsing, peer socket enforcement, and right-to-left hop parsing (`SEC-10C-001`, `SEC-10C-002`). |
| **Cryptography & Secret Management** | `src/ops/secretVault.ts`, `src/ops/auditLog.ts`, `src/ops/backupManager.ts` | AES-256-GCM authenticated encryption with per-record random 96-bit IVs, key-ID versioning, and AAD binding (`purpose`, `recordId`); key-rotation workflow supported. Tamper-evident SHA-256 hash-chained SQLite audit log with `BEFORE UPDATE`/`BEFORE DELETE` immutability triggers. |
| **Database & SQL Injection Defense** | `src/ops/database.ts`, `src/iam/iamRepository.ts`, `src/ops/selfHealthRepository.ts`, `src/ops/splunkEsMutationLedger.ts`, `src/ops/deliveryQueueRepository.ts` | 100% parameterized prepared statements across all SQLite queries; zero string-interpolated SQL inputs. WAL mode with busy-timeout retries and `0700`/`0600` POSIX permissions (extended to restored DB files in `SEC-10C-005`). |
| **Outbound Egress, SSRF & TLS** | `src/network/safeHttpClient.ts`, `src/network/ssrfGuard.ts`, `src/ops/webhookDeliveryEngine.ts`, `src/ai/providerRuntime.ts` | Fail-closed IPv4/IPv6 private/loopback/link-local/metadata blocking (`169.254.169.254`, `127.0.0.1`, `::1`, `fc00::/7`), DNS-resolved IP-pinned sockets defeating DNS rebinding, redirect re-validation, `rejectUnauthorized: true` on all operational clients. Only passive TLS inspection (`inspectPinnedTlsCertificate`) uses `rejectUnauthorized: false` solely to read peer X.509 metadata without transmitting credentials. |
| **File Handling, Backup & Archive Safety** | `src/ops/backupManager.ts`, `src/ops/sourcePathGuard.ts`, `server.ts` | Canonical `realpathSync` + `lstatSync` symlink rejection on source file routes, pre-restore snapshot safety, SHA-256 manifest verification, `0700`/`0600` restore permissions (`SEC-10C-005`), and explicit symlink skip in `listPythonFiles` (`SEC-10C-005`). |
| **Frontend XSS, Storage & Error Hygiene** | `src/components/*`, `src/App.tsx`, `src/ops/security/httpSecurityMiddleware.ts` | Zero active `dangerouslySetInnerHTML`/`innerHTML`/`eval` sinks in frontend components; zero auth tokens or secrets stored in `localStorage`/`sessionStorage`; global sanitized JSON error handler strips stack traces and internal paths. |
| **Supply Chain & Dependencies** | `package.json`, `bun.lock`, `docs/release/sovaeye-1.0.1.cdx.json` | `bun audit`: **0 known vulnerabilities** across 334 resolved packages. CycloneDX 1.5 SBOM covers 261 components (258 with SHA-512 lockfile digests, 0 undeclared licenses; 3 dual/copyleft notices documented in `THIRD_PARTY_NOTICES.md`). |

---

## 5. Stage 10C Security Findings Register

All five genuine security issues identified during Stage 10C review were remediated in code and locked with automated regression tests:

| Finding ID | Severity | Affected Component(s) | Root Cause & Security Evidence | Reproduction Summary | Remediation Implemented | Regression Test | Status |
|---|---|---|---|---|---|---|---|
| **SEC-10C-001** | **Medium** | `src/iam/rbacMiddleware.ts`, `src/ops/security/httpSecurityMiddleware.ts` | `parseTrustProxySetting` passed malformed tokens (e.g., `-1`, `0`, `10.0.0.0/33`, arbitrary strings) through truthily, and `isTrustedProxyPeer` was not enforced on `req.socket.remoteAddress`, allowing a direct-to-app attacker (bypassing a misconfigured firewall) or misconfigured env var to spoof `X-Forwarded-*` headers even when `SOVAEYE_TRUST_PROXY=loopback` or a proxy CIDR was configured. | Set `SOVAEYE_TRUST_PROXY=loopback` and send a direct request from `198.51.100.55` with `X-Forwarded-Proto: https` and `X-Forwarded-For: 192.0.2.10`; or set `SOVAEYE_TRUST_PROXY=-1` / `10.0.0.0/99`. Previously trusted spoofed headers. | Hardened `parseTrustProxySetting` to fail closed (`false`) on invalid/out-of-range values and malformed CIDRs; implemented and enforced `isTrustedProxyPeer(req, env)` validating `req.socket.remoteAddress` against `loopback`, `linklocal`, `uniquelocal`, exact IP, and IPv4 CIDR policies. | `src/ops/stage10c.securityAssurance.test.ts` (Suite 1) | **Fixed & Verified** |
| **SEC-10C-002** | **Medium** | `src/iam/rbacMiddleware.ts`, `src/ops/security/httpSecurityMiddleware.ts`, `src/ops/stage9k.securityHardening.test.ts` | When `SOVAEYE_TRUST_PROXY` was enabled, `X-Forwarded-Proto`, `X-Forwarded-For`, and `X-Forwarded-Host` parsed the **leftmost** comma-separated value (`[0]`), which an unauthenticated client can prepend before the reverse proxy appends its own value (e.g., `X-Forwarded-Proto: https, http` or `X-Forwarded-For: 1.2.3.4, <real-client>`). This allowed HSTS injection on plain-HTTP proxies, per-IP login rate-limit evasion, and audit IP spoofing. | Behind `SOVAEYE_TRUST_PROXY=1` (from trusted proxy peer `127.0.0.1`), send `X-Forwarded-Proto: https, http` and `X-Forwarded-For: 9.9.9.9, 203.0.113.77`. Previously evaluated as `https` and client IP `9.9.9.9`. | Added `resolveForwardedProto` and updated `extractRequestMeta` to extract rightmost proxy-appended values (or `entries[max(0, len - N)]` for numeric hop counts `N`), and validated rightmost `X-Forwarded-Host` with `VALID_HOST_PATTERN`. | `src/ops/stage10c.securityAssurance.test.ts` (Suite 2 & 5), `src/ops/stage9k.securityHardening.test.ts` | **Fixed & Verified** |
| **SEC-10C-003** | **Low** | `server.ts` (`POST /api/infrastructure/auth/logout`) | Legacy logout endpoint read the session token directly and revoked the session without `requireAuth`, Origin verification, or `X-CSRF-Token` validation, and did not emit `clearSessionCookie`. Cross-site requests could force-logout authenticated browser sessions (login/logout CSRF). | Send a cookie-authenticated `POST /api/infrastructure/auth/logout` without `X-CSRF-Token` (or from an untrusted `Origin`). Previously returned `200` and invalidated the session. | Protected `POST /api/infrastructure/auth/logout` with `rbacGuards.requireAuth({ allowMustChangePassword: true })`, passed `extractRequestMeta(req, process.env)` to session revocation audit metadata, and called `clearSessionCookie(req, res, process.env)`. | `src/ops/stage10c.securityAssurance.test.ts` (Suite 3) | **Fixed & Verified** |
| **SEC-10C-004** | **Low** | `src/iam/iamService.ts`, `src/iam/iamRouter.ts`, `server.ts` (`/api/admin/health`) | Three defense-in-depth gaps: (a) `checkIpRateLimit` in-memory `Map` lacked expired-entry pruning and hard size cap (memory growth under distributed IP spray); (b) `iamRouter.ts` routes called `extractRequestMeta(req)` without passing `env` (diverging proxy trust behavior in injected-env contexts); (c) `/api/admin/health` echoed raw `req.header('x-correlation-id')` instead of the sanitized correlation ID. | (a) Trigger >4,096 distinct client IPs against login rate limiter; (b) invoke IAM router with custom `env`; (c) send `x-correlation-id: bad\r\nheader` to `/api/admin/health`. | Added expired-bucket pruning (`>1024` entries) and hard-cap eviction (`4096` entries) to `checkIpRateLimit`; propagated `env` to all `extractRequestMeta(req, env)` calls in `iamRouter.ts`; switched `/api/admin/health` to sanitized `(req as IamAugmentedRequest).correlationId`. | `src/ops/stage10c.securityAssurance.test.ts` (Suite 4) | **Fixed & Verified** |
| **SEC-10C-005** | **Low** | `src/ops/backupManager.ts`, `server.ts` (`listPythonFiles`) | (a) `restoreDatabaseBackup` created target parent directories and replaced target/rollback SQLite files without explicitly enforcing owner-only `0700`/`0600` POSIX permissions; (b) `listPythonFiles` relied on `entry.isDirectory()` without explicitly skipping symlinks (`entry.isSymbolicLink()`) before reading file metadata. | (a) Restore a database backup under permissive process umask (`0022`) and inspect `statSync(dbPath).mode & 0o777`; (b) place a `.py` symlink inside the walked source tree. | Enforced `0o700` on restored parent directories and `0o600` on rollback, staged, and restored SQLite files in `restoreDatabaseBackup`; explicitly skipped `entry.isSymbolicLink()` and required `entry.isFile()` in `listPythonFiles`. | `src/ops/stage10c.securityAssurance.test.ts` (Suite 4) | **Fixed & Verified** |

---

## 6. Verification Summary & Remaining Limitations

- **Automated Regression Suite:** Full repository suite executed via `./node_modules/.bin/tsx --test` across all unit, integration, resilience, performance, self-health, security hardening, release engineering, Stage 10B, and Stage 10C suites.
- **Supply Chain Audit:** `bun audit` → `0` vulnerabilities across 334 packages; CycloneDX 1.5 SBOM generated and validated (`docs/release/sovaeye-1.0.1.cdx.json`).
- **Clean-Room Upgrade & Rollback:** Verified untouched `v1.0.0` tarball → `v1.0.1` RC tarball upgrade over the same SQLite WAL database (with `SOVAEYE_BOOTSTRAP_TOKEN` removed) and rollback back to `v1.0.0`.
- **Browser QA:** Live headless Chromium inspection of `http://localhost:3000` confirmed zero console/page errors, zero secrets/tokens in `localStorage`/`sessionStorage`, and full HTTP security header compliance.
- **Documented Limitations (Non-Blocking for Pilot Classification):**
  - Internal assurance only — no external third-party penetration test or formal compliance certification.
  - `0/11` live commercial vendor appliances validated (offline/stubbed adapters only).
  - Clean-room validation executed on Debian 12 Linux container; Ubuntu 22.04/24.04 LTS, AlmaLinux 9, native `systemd`, Apache `httpd`, and live external AWS S3 buckets remain untested in this environment.
  - Local `v1.0.1` RC artifacts are unsigned and unpublished.

**Final Assurance Verdict:** **`Security Assurance Passed with Documented Limitations.`**
