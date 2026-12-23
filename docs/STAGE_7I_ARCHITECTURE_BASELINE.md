# SoVaEye — Stage 7I Architecture & Operational Readiness Baseline

**Audit Date:** Pre-Stage 7I Implementation Baseline  
**Runtime Inspected:** Node.js `v22.23.5` (with native `node:sqlite` support), Express 4, React 19, Vite 6, TypeScript 5.8  
**Preserved Functional Baseline (Stage 7H):**
- **Web & API Security Scanner Catalog:** 19/19 implemented and verified (0 incomplete, 0 planned)
- **Enterprise Assessment Catalog:** 60/60 implemented and verified
- **Base Infrastructure Adapters:** 2/11 executable (`https_rest_baseline`, `offline_evidence_bundle`), 9/11 planned
- **Automated Test Baseline:** 313/313 passing tests across 28 test suites (`tsc --noEmit` clean, `vite build` clean)

---

## 1. Repository & Runtime Architecture Discovery

### 1.1 Entry Points & Startup Lifecycle
- **Single-process Node.js + Express backend (`server.ts`):**
  - Development entry: `npm run dev` -> `tsx server.ts` (mounts Vite dev middleware in-process).
  - Production entry: `npm run build` (`vite build` outputting `dist/`) followed by `npm run start` (`node server.ts`, serving static `dist/` assets alongside `/api/*`).
  - **Port binding:** Hardcoded `const PORT = 3000` in `server.ts`; no `process.env.PORT` override or startup environment validation.
  - **Shutdown lifecycle:** No `SIGTERM`/`SIGINT` signal handlers; no request draining; no clean resource teardown.
  - **Container / Service Packaging:** No `Dockerfile`, `docker-compose.yml`, Helm chart, or systemd unit files exist in the repository.

### 1.2 Frontend & Backend Separation
- **Frontend (`src/App.tsx`, `src/components/*`):** React SPA bundled by Vite. Fetches authoritative catalogs (`/api/plugins`, `/api/infrastructure/platforms`, `/api/infrastructure/adapters`, `/api/infrastructure/modules`).
- **Browser-Local Persistence Only (`window.localStorage`):**
  - `sovaeye_scan_history_v1`: Browser-local Web/API scan history snapshots.
  - `sovaeye_module_config_v1`: Browser-local disabled plugin IDs and per-module settings.
  - `sovaeye_scheduled_auth_v1`: Browser-local scheduled authorization record.
  - **Operator Session Token:** Held strictly in React JS memory (`InfrastructureView.tsx`, never written to `localStorage` or cookies).
- **Backend (`server.ts`, `src/scanners/*`, `src/infrastructure/*`, `src/network/safeHttpClient.ts`):**
  - Express HTTP API serving scanner execution, report export, AI analysis, infrastructure catalog/profiles/credentials/module execution, and repository source inspection.
  - All outbound HTTP/HTTPS assessment requests route through Stage 7C `safeHttpClient.ts` (SSRF protection, DNS IP pinning, protocol/port enforcement, private-range denial by default).

### 1.3 Persistence Mechanisms (Pre-Stage 7I — Strictly In-Memory on Backend)

| Data Domain | Pre-Stage 7I Storage Location | Survives Server Restart? | Contains Secrets? |
| :--- | :--- | :---: | :---: |
| Operator claimed passcode hash | In-memory fields in `OperatorAuthService` (`operatorAuth.ts`) | **No** | Derived `scrypt` hash only |
| Operator active sessions | In-memory `Map<rawToken, OperatorSession>` in `OperatorAuthService` | **No** | Raw bearer token held in Map key |
| Infrastructure connection profiles | In-memory `Map<id, profile>` in `ConnectionProfileStore` | **No** | No (credential refs only) |
| Infrastructure credential metadata (`environment_variable` / `none`) | In-memory `Map<id, entry>` in `CredentialManager` | **No** | Metadata only (env var names) |
| Infrastructure ephemeral secrets (`ephemeral_memory`) | In-memory `Map<id, entry>` in `CredentialManager` | **No (Intentional)** | Yes (ephemeral secret values) |
| Web & API assessment runs & findings | Not stored on server (returned inline JSON/SSE only; cached in browser `localStorage`) | **No** | Sanitized findings only |
| Operational audit events | Not implemented (ephemeral `console.log` / SSE logs only) | **No** | N/A |
| Scanner / application settings | Browser `localStorage` only (`sovaeye_module_config_v1`) | **No (server-side)** | No |

### 1.4 Authentication, Authorization & Route Protection Audit (Pre-Stage 7I)
- **Authentication Architecture:** Single-operator passcode model (`OperatorAuthService` in `src/infrastructure/operatorAuth.ts`) using Node `crypto.scryptSync` + `crypto.timingSafeEqual`, issuing 32-byte `base64url` Bearer tokens with 8-hour TTL. Supports env-configured passcode (`SOVAEYE_OPERATOR_PASSCODE`) or first-run claim (`/api/infrastructure/auth/claim`).
- **Authenticated Routes (protected by `requireInfrastructureOperator`):**
  - `/api/infrastructure/credentials` (`GET`, `POST`), `/api/infrastructure/credentials/:id` (`DELETE`), `/api/infrastructure/credentials/:id/rotate` (`POST`)
  - `/api/infrastructure/profiles` (`GET`, `POST`), `/api/infrastructure/profiles/:id` (`DELETE`)
  - `/api/infrastructure/connections/validate` (`POST`)
  - `/api/infrastructure/modules/validate-offline-bundle` (`POST`)
  - `/api/infrastructure/modules/:moduleId/execute` (`POST`)
- **Unauthenticated Routes (Gaps Identified):**
  - `/api/source/tree`, `/api/source/file`, `/api/source/download`: Publicly accessible even when `NODE_ENV=production` — exposes repository source tree unless gated.
  - `/api/assess`, `/api/assess/stream`, `/api/reports/export`, `/api/ai/analyze`, `/api/config/validate`: Unauthenticated even when `NODE_ENV=production` (acceptable for local preview mode, unsafe for pilot/production without opt-in/default production enforcement).
- **Security Controls Missing Pre-Stage 7I:**
  - No brute-force rate limiting or temporary lockout on `/api/infrastructure/auth/login` or `/api/infrastructure/auth/claim`.
  - Session tokens stored raw as `Map` keys rather than SHA-256 digests.
  - No Express HTTP security headers middleware (`X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store` on `/api/*`, `X-Powered-By` not disabled).

### 1.5 Assessment Execution, Secrets, Logging & Diagnostics (Pre-Stage 7I)
- **Assessment Execution:** `runAssessmentOrchestrator` executes scanners synchronously per HTTP request with no global concurrency ceiling, no duplicate active submission detection, no per-assessment overall timeout, no persisted lifecycle states (`queued`/`running`/`completed`/`failed`/`cancelled`/`timed_out`), and no server-side cancellation endpoint.
- **Secret Handling:** Good baseline hygiene in `src/infrastructure/secretRedaction.ts` and `src/reporting/reportSanitizer.ts` (redacts bearer tokens, API keys, PEM blocks, passwords, cookies from findings/exports). Frontend bundles contain no backend secrets. However, `server.ts` has no startup validation to refuse weak/missing passcodes in `NODE_ENV=production`.
- **Health & Diagnostics:** `GET /api/health` exists as a static JSON response (`{ status: 'ok', app: 'SoVaEye', version: '1.0.0' }`). No `/api/ready` readiness endpoint, no database health check, no shutdown draining status, and no operational metrics/diagnostics endpoint.

---

## 2. Pre-Stage 7I Capability Baseline Classification

Every operational readiness domain below is classified strictly against actual inspected source code prior to Stage 7I changes:

| # | Operational Readiness Area | Pre-Stage 7I Status | Evidence & Key Gaps |
| :-: | :--- | :--- | :--- |
| 1 | **Persistent Database & Migrations** | **Not implemented** | All backend state (`OperatorAuthService`, `ConnectionProfileStore`, `CredentialManager`) is strictly in-memory; Web/API assessments are never persisted server-side. No SQLite database or migration engine. |
| 2 | **Operator Authentication & Session Security** | **Partially implemented** | Strong `scryptSync` + `timingSafeEqual` + 32-byte Bearer token foundation exists, but sessions/claimed hash vanish on restart, raw tokens are stored as Map keys, and no brute-force lockout exists. |
| 3 | **API Authorization & Route Hardening** | **Partially implemented** | Infrastructure mutating/execution routes enforce `requireInfrastructureOperator`, but `/api/source/*` is open even in production and Web/API assessment/export routes lack production auth gating and security headers. |
| 4 | **Structured Persistent Audit Trail** | **Not implemented** | Only ephemeral `console.log` and transient SSE log events exist; no persistent append-only audit log table, correlation IDs, or query endpoint. |
| 5 | **Assessment Lifecycle & Concurrency Controls** | **Partially implemented** | Request-level `AbortController` on SSE disconnect and per-HTTP-request 9s timeout exist, but no persisted lifecycle states, bounded concurrency, duplicate detection, overall timeout, cancellation API, or crash-orphan recovery. |
| 6 | **Secret Redaction & Configuration Management** | **Implemented but not fully verified** | `secretRedaction.ts` and `reportSanitizer.ts` are tested for reports/infrastructure, but no runtime startup config validator, no sanitized config export, and no production passcode fail-fast check exist. |
| 7 | **Backup, Restore & Disaster Recovery** | **Not implemented** | No database exists to back up, no online backup mechanism, no integrity verification, and no restore workflow. |
| 8 | **Deployment Configuration & Startup Validation** | **Partially implemented** | `npm run build` / `npm run start` works, but `PORT` is hardcoded, `.env.example` lacks operational variables, and production startup does not validate required env vars. |
| 9 | **Graceful Shutdown & Crash Recovery** | **Not implemented** | No `SIGTERM`/`SIGINT` signal handlers, no traffic draining, no in-flight assessment cancellation on shutdown, and no orphaned-run recovery. |
| 10 | **Health, Readiness & Operational Diagnostics** | **Partially implemented** | Static `GET /api/health` exists, but no `/api/ready` readiness check, no DB probe, and no authenticated `/api/ops/diagnostics` endpoint. |
| 11 | **Data Retention & Controlled Deletion** | **Not implemented** | No server-side persisted assessment store, retention policy, or cascading deletion endpoint. |
| 12 | **Frontend Secret Isolation** | **Implemented and verified** | Operator tokens remain in React memory; API keys (`GEMINI_API_KEY`, etc.) remain server-side only (`vite.config.ts` does not inject server secrets into `dist/`). |
| 13 | **Multi-Tenant / Multi-User RBAC / SSO** | **Not applicable** | Explicitly out of scope for single-operator controlled pilot architecture (documented as a known limitation rather than invented partially). |
| 14 | **Container / Kubernetes / Cloud Secret KMS** | **Not applicable** | No Dockerfile, container manifests, or external KMS exist in repository; documented honestly as pilot deployment prerequisites rather than claimed as tested. |

---

## 3. Stage 7I Hardening Plan (Derived Directly From Baseline Gaps)

1. **Embedded SQLite Persistence & Migrations (`src/ops/database.ts`):** Leverage Node 22 built-in `node:sqlite` (`DatabaseSync`) with WAL mode, foreign keys, integrity checks, versioned schema migrations, transactional writes, retention purging, and startup orphan-run recovery.
2. **Backup & Restore (`src/ops/backupManager.ts`):** Consistent WAL-safe online backup via `node:sqlite` `backup()`, SHA-256 manifest + `PRAGMA integrity_check` verification, staged atomic restore with rollback safety, and secret-free configuration export.
3. **Auth, Session & Route Hardening (`src/infrastructure/operatorAuth.ts`, `server.ts`):** Persist claimed passcode hash and SHA-256-hashed sessions in SQLite, add sliding-window brute-force rate limiting/lockout, add Express HTTP security headers (iframe-safe), disable `/api/source/*` in production unless explicitly enabled + authenticated, and gate Web/API assessment/export routes in production mode while preserving local preview compatibility.
4. **Persistent Audit Trail (`src/ops/auditLog.ts`):** Append-only SQLite audit log with unique event IDs, UTC timestamps, actor, action, target, outcome, correlation ID, and deep secret redaction, exposed via authenticated read-only `GET /api/audit-events`.
5. **Assessment Lifecycle & Concurrency (`src/ops/assessmentManager.ts`):** Explicit persisted states (`queued`, `running`, `completed`, `failed`, `cancelled`, `timed_out`), bounded concurrency (`429`), duplicate active submission protection (`409`) & `Idempotency-Key` support, per-assessment timeout, server-side cancellation endpoint, guaranteed cleanup, and crash-orphan recovery.
6. **Runtime Config, Health/Readiness, Diagnostics & Graceful Shutdown (`src/ops/runtimeConfig.ts`, `server.ts`):** Startup env validation (fail-fast in `NODE_ENV=production` on missing/weak passcode), `/api/health` vs `/api/ready`, authenticated `/api/ops/diagnostics`, and clean `SIGTERM`/`SIGINT` shutdown draining.
7. **Security & Reliability Verification (`src/ops/stage7i.ops.test.ts`):** Automated verification across all 16 required operational security and reliability scenarios plus live server restart and UI/API smoke checks.
