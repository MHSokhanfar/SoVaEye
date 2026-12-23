# SoVaEye — Stage 7I Operational Readiness Assessment

**Release Readiness Classification:** **`Pilot-Ready`**  
*(Controlled Single-Operator / Single-Instance Enterprise Pilot Deployment — NOT `Production-Ready`)*

---

## 1. Classification Justification

SoVaEye has progressed from an in-memory functional prototype (`Functionally Validated` at Stage 7H) to **`Pilot-Ready`** for controlled, single-operator, single-instance enterprise pilot deployments:

- **Why `Pilot-Ready` is earned:**
  - Embedded SQLite operational persistence (`node:sqlite`, WAL mode, foreign keys, integrity checks, versioned schema migrations) verified across real server restarts (`restart_dev_server`) and automated tests.
  - Hardened single-operator authentication (`scryptSync` + `timingSafeEqual`), SHA-256-hashed persistent sessions with revocation and expiry, sliding-window brute-force lockout (`429` + `Retry-After`), iframe-safe HTTP security headers, and production route gating (disabling `/api/source/*` and enforcing auth across assessment/export routes when `NODE_ENV=production`).
  - Persistent append-only (via service/API) SQLite audit trail (`audit_events`) with correlation IDs and double-layered secret redaction.
  - Bounded assessment lifecycle manager (`queued`/`running`/`completed`/`failed`/`cancelled`/`timed_out`), concurrency ceiling (`429`), active duplicate rejection (`409`), idempotency replay, per-assessment timeout (`504`), server-side cancellation, guaranteed cleanup, and crash-orphan recovery on boot.
  - Verified WAL-safe SQLite online backup (`node:sqlite` `backup()`), SHA-256 manifest + `PRAGMA integrity_check`, atomic rollback-safe restore, and secret-free configuration export.
  - Fail-fast production startup config validation, separate `/api/health` (liveness) vs `/api/ready` (readiness) endpoints, authenticated `/api/ops/diagnostics`, and graceful `SIGTERM`/`SIGINT` shutdown draining.
  - **324/324** automated tests passing across **29** suites (`11` new Stage 7I security/reliability test groups + `313` preserved functional/scanner/enterprise tests), zero TypeScript errors, zero lint errors, clean Vite production bundle (`dist/`) with zero embedded secrets.

- **Why `Production-Ready` is deliberately NOT claimed:**
  - Single-operator passcode model only (no multi-user RBAC, SSO/OIDC/SAML, or multi-tenancy).
  - Single-node embedded SQLite only (no HA/clustered PostgreSQL, horizontal scaling, or multi-replica session sharing).
  - No built-in TLS termination (must run behind an enterprise TLS-terminating reverse proxy in pilot/production).
  - Ephemeral in-memory infrastructure credentials clear on restart (no external KMS/Vault integration).
  - Local SQLite audit log is append-only at the API layer, not cryptographically tamper-proof or forwarded to an external WORM SIEM.
  - No Dockerfile, Kubernetes manifests, load/soak testing, or external penetration test performed in this stage.

---

## 2. Preserved Functional Inventory (Unchanged)

| Subsystem | Total Catalog | Implemented (Verified) | Incomplete | Planned |
| :--- | :---: | :---: | :---: | :---: |
| **Web & API Security Scanners (`src/scanners/`)** | **19** | **19** | **0** | **0** |
| **Enterprise Assessment Modules (`src/infrastructure/modules/`)** | **60** | **60** | **0** | **0** |
| **Base Infrastructure Adapters (`src/infrastructure/`)** | **11** | **2** (`https_rest_baseline`, `offline_evidence_bundle`) | **0** | **9** |

---

## 3. Post-Stage 7I Operational Capability Matrix

| # | Operational Area | Pre-Stage 7I | Post-Stage 7I | Verification Evidence |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **Embedded SQLite Persistence & Migrations** | Not implemented | **Implemented and verified** | `src/ops/database.ts`, `stage7i.ops.test.ts` #1/#10, live restart test |
| 2 | **Operator Auth, Session Hashing & Brute-Force Lockout** | Partially implemented | **Implemented and verified** | `src/infrastructure/operatorAuth.ts`, `stage7i.ops.test.ts` #1–#4, live restart test |
| 3 | **API Authorization, Security Headers & Production Gates** | Partially implemented | **Implemented and verified** | `server.ts`, live 401 checks + header inspection |
| 4 | **Persistent Secret-Redacted Audit Trail** | Not implemented | **Implemented and verified** | `src/ops/auditLog.ts`, `stage7i.ops.test.ts` #4/#5, live `/api/audit-events` |
| 5 | **Assessment Lifecycle, Concurrency, Dedup & Cancellation** | Partially implemented | **Implemented and verified** | `src/ops/assessmentManager.ts`, `stage7i.ops.test.ts` #6–#9 |
| 6 | **Secret Isolation & Config Validation** | Implemented (partial) | **Implemented and verified** | `src/ops/runtimeConfig.ts`, `stage7i.ops.test.ts` #12/#16, `dist/` scan |
| 7 | **Online SQLite Backup, Verification & Atomic Restore** | Not implemented | **Implemented and verified** | `src/ops/backupManager.ts`, `stage7i.ops.test.ts` #11, live `POST /api/ops/backup` |
| 8 | **Graceful Shutdown & Crash-Orphan Recovery** | Not implemented | **Implemented and verified** | `src/ops/index.ts`, `server.ts`, `stage7i.ops.test.ts` #9/#13 |
| 9 | **Liveness (`/api/health`), Readiness (`/api/ready`) & Diagnostics** | Partially implemented | **Implemented and verified** | `server.ts`, `stage7i.ops.test.ts` #13/#14, live endpoint checks |
| 10 | **Assessment Retention & Controlled Deletion** | Not implemented | **Implemented and verified** | `src/ops/database.ts`, `src/ops/assessmentManager.ts`, `stage7i.ops.test.ts` #15 |
| 11 | **Multi-User RBAC / SSO / Multi-Tenancy** | Not applicable | **Not implemented (Deferred)** | Documented honestly in `STAGE_7I_SECURITY_LIMITATIONS.md` |
| 12 | **External KMS / Vault / HA Clustered DB / Container Packaging** | Not applicable | **Not implemented (Deferred)** | Documented honestly in `STAGE_7I_DEPLOYMENT_GUIDE.md` & `STAGE_7I_SECURITY_LIMITATIONS.md` |

---

## 4. Verification Summary

| Verification Gate | Command / Method | Result |
| :--- | :--- | :--- |
| TypeScript static check | `npx tsc --noEmit` | **Pass (0 errors)** |
| Stage 7I security & reliability tests | `npx --yes tsx --test src/ops/stage7i.ops.test.ts` | **11/11 passed (all 16 required scenarios covered)** |
| Full repository regression suite | `find src -name '*.test.ts' \| sort \| xargs npx --yes tsx --test` | **324/324 passed across 29 suites (0 failed)** |
| Production bundle build & secret scan | `compile_applet` (`vite build`) + `grep` on `dist/` | **Pass — zero secrets or server internals in `dist/`** |
| ESLint / syntax validation | `lint_applet` | **Pass (0 errors)** |
| Live API & real restart persistence | Claim -> create profile -> backup -> `restart_dev_server` -> verify session/profile/audit survived -> logout revokes (`401`) | **Pass** |
| Live headless browser check | Playwright Chromium on `http://localhost:3000` | **Pass (0 console errors, 0 warnings)** |
