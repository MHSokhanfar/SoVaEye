# SoVaEye Enterprise — Stage 9K Security Audit Report

> **Audit Date:** 2026-12-18  
> **Scope:** Complete repository audit across Stages 7–9J (`server.ts`, `src/iam/*`, `src/ops/*`, `src/ai/*`, `src/network/*`, `src/integrations/*`, `src/compliance/*`, `src/scanners/*`, `src/components/*`, `package.json`, `bun.lock`).  
> **Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
> **External Validation Disclosure:** `0/11` external vendor environments validated. This report documents an internal defensive security engineering audit and automated local regression verification—not an independent penetration test or compliance certification (ISO 27001 / SOC 2 / NIST).

---

## 1. Executive Summary

A repository-wide defensive security audit was conducted across authentication, authorization (83 IAM permissions), HTTP/API security, SSRF/outbound transport, SecretVault AES-256-GCM cryptography, embedded SQLite/audit integrity, filesystem boundaries, frontend rendering, background worker reliability, Stage 9J guided remediation, and npm dependency supply chain (`bun audit`).

- **Confirmed Findings:** **7 total** — **0 Critical**, **2 High**, **4 Medium**, **1 Low**.
- **Remediation Status:** **7 / 7 remediated** in Stage 9K and verified via automated security regression tests (`src/ops/stage9k.securityHardening.test.ts`).
- **Dependency Audit (`bun audit` on `bun.lock`):** **0 vulnerabilities** across **334 checked packages**.
- **Residual Risks Tracked:** **5 documented residual risks** (single-node SQLite architecture, `0/11` live vendor validations, absence of native MFA/SSO, external TLS/proxy configuration dependency, in-memory IP rate-limit state).

---

## 2. Confirmed Findings Register

### SEC-001 — Unconditional Trust of `X-Forwarded-For` and `X-Forwarded-Host` Headers
- **Severity:** High
- **Category:** Authentication, Rate Limiting & CSRF Origin Validation
- **Status:** Remediated
- **Affected Surface:** `src/iam/rbacMiddleware.ts` (`extractRequestMeta`), `server.ts`
- **Root Cause:** `server.ts` did not apply `SOVAEYE_TRUST_PROXY` to Express `trust proxy`, while `extractRequestMeta()` unconditionally trusted `x-forwarded-for` and `x-forwarded-host` even in direct-host deployments.
- **Exploitation Scenario:** An unauthenticated external attacker could rotate `X-Forwarded-For` per request to bypass per-IP login/bootstrap rate limiting and supply a spoofed `X-Forwarded-Host` matching an attacker `Origin` header to weaken cookie CSRF same-origin enforcement.
- **Remediation:** Exported `parseTrustProxySetting(env)` and `isTrustProxyEnabled(env)` from `src/iam/rbacMiddleware.ts`, wired `app.set('trust proxy', parseTrustProxySetting(process.env))` in `server.ts`, and gated `X-Forwarded-For`/`X-Forwarded-Host` parsing strictly behind `isTrustProxyEnabled(env)`.
- **Verification:** Automated regression tests in `src/ops/stage9k.securityHardening.test.ts` (Tests 1 & 2) verify spoofed headers are ignored by default and honored only when `SOVAEYE_TRUST_PROXY` is explicitly enabled.

### SEC-002 — Missing Global Express Error Handler Enabling Stack-Trace & Path Disclosure
- **Severity:** High
- **Category:** Error Handling & Information Disclosure
- **Status:** Remediated
- **Affected Surface:** `server.ts`, `src/ops/security/httpSecurityMiddleware.ts`
- **Root Cause:** No 4-argument Express error middleware `(err, req, res, next)` was registered in `server.ts`; malformed JSON payloads or oversized bodies fell through to Express/Vite default HTML error handlers disclosing stack traces and filesystem paths.
- **Exploitation Scenario:** Sending `Content-Type: application/json` with `{invalid` to any `/api/*` endpoint returned HTML stack traces exposing server paths and dependency structure.
- **Remediation:** Implemented `createGlobalErrorHandler()` in `src/ops/security/httpSecurityMiddleware.ts` and mounted it on `/api` before Vite/static middlewares (and as final fallback), returning sanitized JSON (`400 INVALID_JSON_BODY`, `413 PAYLOAD_TOO_LARGE`, `500 INTERNAL_SERVER_ERROR`) with `correlationId` and zero stack/path disclosure.
- **Verification:** Automated regression test in `src/ops/stage9k.securityHardening.test.ts` (Test 3).

### SEC-003 — Symlink Escape & Raw Error Disclosure in Source Browser Endpoints
- **Severity:** Medium
- **Category:** Filesystem & Path Traversal Containment
- **Status:** Remediated
- **Affected Surface:** `server.ts` (`/api/source/file`, `/api/source/download`), `src/ops/security/httpSecurityMiddleware.ts`
- **Root Cause:** `/api/source/file` called `fs.statSync()` (following symbolic links) without `lstatSync` or canonical `realpathSync` verification; `/api/source/download` returned unredacted `err.message`.
- **Exploitation Scenario:** If a symlink existed inside `SoVaEye/` pointing outside the repository root, an authorized user with `modules.view` could read arbitrary host files reachable by the Node.js process.
- **Remediation:** Created `resolveSafeSourcePath(rootDir, relativePath)` enforcing null-byte rejection, path prefix checks, `fs.lstatSync()` symlink rejection (`403 SOURCE_SYMLINK_FORBIDDEN`), and `fs.realpathSync()` containment; sanitized error responses on both routes.
- **Verification:** Automated regression test with live symlink escape fixture in `src/ops/stage9k.securityHardening.test.ts` (Test 4).

### SEC-004 — Missing CSP, HSTS, CORP, and Cross-Domain Policy Security Headers
- **Severity:** Medium
- **Category:** HTTP Security Headers & Browser Hardening
- **Status:** Remediated
- **Affected Surface:** `server.ts`, `src/ops/security/httpSecurityMiddleware.ts`
- **Root Cause:** Responses emitted `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`, but lacked `Content-Security-Policy`, `Strict-Transport-Security` (HTTPS), `Cross-Origin-Resource-Policy`, and `X-Permitted-Cross-Domain-Policies`.
- **Remediation:** Added `applySecurityResponseHeaders()` emitting strict API CSP (`default-src 'none'; frame-ancestors 'none'`) + `Cross-Origin-Resource-Policy: same-origin` on `/api/*`, iframe-compatible document CSP on frontend HTML routes, `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS requests, and `X-Permitted-Cross-Domain-Policies: none`.
- **Verification:** Automated header tests in `src/ops/stage9k.securityHardening.test.ts` (Test 3) plus live HTTP header verification and Chromium zero-CSP-violation QA.

### SEC-005 — Missing Query-Credential Rejection & Router-Level `Cache-Control: no-store` on Password Reset/Change Endpoints
- **Severity:** Medium
- **Category:** Authentication Transport Hygiene
- **Status:** Remediated
- **Affected Surface:** `src/iam/iamRouter.ts` (`/password-reset/complete`, `/change-password`, `createAuthRouter`, `createIamAdminRouter`)
- **Root Cause:** `/password-reset/complete` and `/change-password` omitted `assertNoCredentialsInQuery()` and `assertPlainJsonObject()`, and `Cache-Control: no-store` was set per-route on only a subset of auth routes.
- **Remediation:** Enforced router-level `Cache-Control: no-store` middleware on both `createAuthRouter` and `createIamAdminRouter`, and added `assertNoCredentialsInQuery(req.query)` + `assertPlainJsonObject(req.body)` to `/password-reset/complete` and `/change-password`.
- **Verification:** Automated regression test in `src/ops/stage9k.securityHardening.test.ts` (Test 2).

### SEC-006 — Default OS Umask File Permissions on SQLite Database & Local Backups
- **Severity:** Medium
- **Category:** Data-at-Rest Filesystem Hardening
- **Status:** Remediated
- **Affected Surface:** `src/ops/database.ts`, `src/ops/backupManager.ts`
- **Root Cause:** Database and backup directories/files relied on default OS umask (commonly `0755`/`0644`), potentially exposing SQLite database and backup snapshots to other local OS users on shared hosts.
- **Remediation:** Enforced `mode: 0o700` on database and backup directory creation and best-effort `fs.chmodSync(..., 0o600)` on SQLite DB/WAL/SHM files and committed local backup + manifest files.
- **Verification:** Automated POSIX mode-bit verification test in `src/ops/stage9k.securityHardening.test.ts` (Test 5).

### SEC-007 — Incorrect Request Property Lookup in Reliability Router Actor Attribution
- **Severity:** Low
- **Category:** Audit Attribution Integrity
- **Status:** Remediated
- **Affected Surface:** `src/ops/reliability/reliabilityRouter.ts` (`getActorId`)
- **Root Cause:** `getActorId` checked `req.iamAuth?.user?.username` instead of `req.iamActor?.username` (mitigated in `server.ts` only when `req.operatorId` happened to be populated).
- **Remediation:** Updated `getActorId` to read `req.iamActor?.username || req.iamActor?.userId || req.operatorId || 'admin'`.
- **Verification:** Automated audit-attribution test in `src/ops/stage9k.securityHardening.test.ts` (Test 6).

---

## 3. Verified Existing Safeguards & False-Positive Dispositions

- **All 83 IAM Permissions & Route Authorization:** Audited `server.ts` and all 7 modular routers (`iamRouter`, `complianceRouter`, `installationRouter`, `reliabilityRouter`, `performanceRouter`, `selfHealthRouter`, `splunkAdminRouter`). Only `/api/health` (minimal liveness) and `/api/ready` (readiness booleans) + pre-auth `/api/auth/{status,bootstrap*,login,password-reset/complete}` are unauthenticated; all operational/data/admin routes fail closed with `401`/`403`.
- **Frontend XSS Scan (`WorkbenchView.tsx:230`):** Flagged `banner.innerHTML` verified as a **false positive**—it is a static string literal inside `SAMPLE_CLIENT_SOURCE` used as sample input for the passive XSS code scanner. Zero `dangerouslySetInnerHTML` or live `innerHTML` sinks exist in React components.
- **HTML Report Export (`src/scanners/reportExport.ts`):** Verified `sanitizeReportForExport` (`redactSecretsDeep`) + `escapeHtml` applied to every field.
- **SSRF & TLS (`src/network/safeHttpClient.ts`, `src/ops/remoteStorageProvider.ts`):** Verified IP-pinned sockets, metadata/private IP blocking, redirect re-validation, and TLS 1.2+ certificate enforcement. The sole `rejectUnauthorized: false` occurs inside `inspectPinnedTlsCertificate()` solely to inspect expired/self-signed target certs without sending credentials.
- **SecretVault (`src/ai/secretVault.ts`):** Verified AES-256-GCM, 12-byte CSPRNG IV, 16-byte tag, mandatory AAD, key rotation, and fail-closed HTTP 503.
- **Dependency Audit (`bun audit`):** `0 vulnerabilities` across `334` packages in `bun.lock`. (Informational note: Vite/Tailwind/type packages listed in `dependencies` in `package.json` do not expose runtime vulnerabilities but may be moved to `devDependencies` in future packaging cleanup.)

---

## 4. Permission-to-Endpoint Domain Matrix (83 Permissions)

| Domain | Permission Keys | Protected API Surface |
|---|---|---|
| **Assessments & Scanners** | `assessments.view`, `assessments.run`, `assessments.cancel`, `assessments.export`, `modules.view`, `modules.configure` | `/api/assess*`, `/api/plugins*`, `/api/reports/*`, `/api/source/*` |
| **Infrastructure & Credentials** | `infrastructure.view`, `infrastructure.profiles.manage`, `infrastructure.credentials.manage`, `infrastructure.execute`, `simulations.view`, `simulations.run` | `/api/infrastructure/*`, `/api/simulations/*` |
| **IAM Users, Roles & Sessions** | `users.view`, `users.create`, `users.update`, `users.disable`, `users.delete`, `users.assign_roles`, `users.reset_password`, `users.sessions.manage`, `roles.view`, `roles.create`, `roles.update`, `roles.delete`, `roles.assign_permissions` | `/api/iam/users*`, `/api/iam/roles*`, `/api/iam/permissions`, `/api/iam/sessions*` |
| **AI & External Integrations** | `ai_providers.view`, `ai_providers.manage`, `ai.analyze`, `integrations.view`, `integrations.test`, `slack.manage`, `splunk.manage`, `splunk_es.manage`, `splunk_es.actions.propose`, `splunk_es.actions.approve`, `splunk_es.actions.execute`, `deliveries.view`, `deliveries.retry` | `/api/ai/*`, `/api/slack/*`, `/api/splunk/*`, `/api/splunk-es/*`, `/api/deliveries/*` |
| **Backups, DR & Operations** | `backups.view`, `backups.create`, `backups.verify`, `backups.restore`, `backups.delete`, `backups.schedule.manage`, `backups.remote.manage`, `settings.view`, `settings.manage`, `system.operations.view`, `system.operations.manage`, `observability.view`, `alerts.view`, `alerts.manage` | `/api/ops/backups*`, `/api/ops/diagnostics`, `/api/ops/metrics*`, `/api/ops/alerts*`, `/api/admin/installation/*`, `/api/admin/reliability/*`, `/api/admin/performance/*` |
| **Audit & Compliance** | `audit.view`, `audit.export`, `audit.verify`, `compliance.view`, `compliance.evaluate`, `compliance.evidence.manage`, `compliance.risk_acceptance.manage`, `compliance.remediation.manage`, `compliance.schedule.manage` | `/api/audit-events*`, `/api/compliance/*` |
| **Stage 9J Self-Health & Stage 9K Posture** | `health.view`, `health.run`, `health.diagnostics.view`, `health.history.view`, `health.schedules.manage`, `health.config.manage`, `health.remediation.execute` | `/api/admin/health/*` (including `/api/admin/health/security-posture`) |
