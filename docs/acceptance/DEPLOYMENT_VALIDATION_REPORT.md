# SoVaEye v1.0.0 — Independent Deployment Validation Report

**Product:** SoVaEye (`v1.0.0`)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Validation Date:** 2026-12-19  
**Baseline Artifact Evaluated:** `release/sovaeye-1.0.0.tar.gz` (untouched Stage 9M release tarball)

---

## 1. Baseline Artifact Integrity & Hygiene Audit

Before any deployment testing, the existing Stage 9M release artifacts under `release/` were verified in place without rebuilding or modifying them:

| Artifact | Size (Bytes) | Verified SHA-256 Digest | Verification Result |
| :--- | :---: | :--- | :---: |
| `release/sovaeye-1.0.0.tar.gz` | `4,685,350` | `d0b2d6ee621d6a2a635ada90e22ab16b5f15facd6732d7dccb9c6f2fae8fe68c` | **PASS** (`sha256sum -c`: `OK`) |
| `release/sovaeye-1.0.0.cdx.json` | `304,781` | `b706661a6d4420c5357cf8f93ed3fe8b0637db4c97e44bec76395e450328c2de` | **PASS** (`sha256sum -c`: `OK`) |
| Inner Package Manifest (`SHA256SUMS.txt`) | `724` files | All `724` extracted files matched inner SHA-256 hashes | **PASS** (`sha256sum -c`: `724/724 OK`) |

- **CycloneDX 1.5 SBOM Audit:** `261` components, `377` dependency edges, `258` SHA-512 lockfile hashes, `0` undeclared licenses, `0` known vulnerabilities via `bun audit`.
- **Tarball Hygiene Audit:** `725` total archive entries (`724` product files + inner `SHA256SUMS.txt`). Confirmed **0** leaked `.env*` files, `data/` artifacts, `.sqlite` files, `node_modules/`, `*.test.ts`, `test_*.py`, `docs/STAGE_*.md`, `.playwright-cli/`, or internal workspace metadata. (`src/infrastructure/simulation/*` is part of the production Offline Simulation Lab feature.)
- **Untouched Baseline Guarantee:** `release/sovaeye-1.0.0.tar.gz`, `release/sovaeye-1.0.0.cdx.json`, and `release/SHA256SUMS.txt` were never regenerated or altered during Stage 10A.

---

## 2. Independent Clean-Room Deployment Test Results

All installation, API smoke, browser UI, and deployment security tests below were executed in isolated `/tmp/sovaeye-10a-*` clean-room directories unpacked directly from `release/sovaeye-1.0.0.tar.gz` (not from the development repository checkout) on `Debian GNU/Linux 12 (bookworm)` with `Node.js v22.24.0` and `Bun 1.4.5`.

| Test Case | Environment | Actual Execution Method | Expected Result | Observed Result | Status | Evidence | Residual Risk |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| **DEP-01: Release Unpack & Inner Checksum Verification** | Debian 12 clean-room (`/tmp`) | `tar -xzf release/sovaeye-1.0.0.tar.gz --strip-components=1` + `sha256sum -c SHA256SUMS.txt` | All packaged files extract cleanly and pass SHA-256 check | `724/724` files verified `OK`; zero corruption or extra dev files | **PASS** | Outer + inner `sha256sum -c` exit `0` | Detached GPG/Cosign signature still awaits offline release authority signing. |
| **DEP-02: Lockfile Dependency Installation** | Debian 12 clean-room, Bun `1.4.5` | `bun install --frozen-lockfile` inside unpacked tarball | Clean deterministic dependency install without network drift | `256` packages installed cleanly from bundled `bun.lock` | **PASS** | Exit code `0`, `bun audit` `0` vulns | Do not pass `--omit=dev` / `--production` in `v1.0.0` (`DEP-001`). |
| **DEP-03A: Direct `node server.ts` Startup** | Debian 12 clean-room, Node `v22.24.0` | `NODE_ENV=production node server.ts` | Server starts or fails clearly | Exited with `ERR_MODULE_NOT_FOUND` on `'./database'` import in `src/ops/index.ts` | **FAIL** | Captured Node 22 stderr stack trace (`DEP-001`) | Confirmed finding `DEP-001`; documented workaround (`tsx`) validated in `DEP-03B`. |
| **DEP-03B: `tsx` Production Startup & Probes** | Debian 12 clean-room, Node `v22.24.0` | `NODE_ENV=production ./node_modules/.bin/tsx server.ts` + `GET /api/health`, `GET /api/ready` | Server boots cleanly; health/readiness return `200` with SQLite WAL active | `/api/health` (`200`, `version: "1.0.0"`), `/api/ready` (`200`, `database: "ok"`, `migrations: "ok"`) | **PASS** | Live JSON responses on loopback port `3102` | Process supervisors must use `KillMode=control-group` (`DEP-005`). |
| **DEP-04: Fresh DB First-Run Bootstrap Gate** | Debian 12 clean-room (`NODE_ENV=production`) | `GET /api/auth/status` on empty SQLite DB | Reports `requiresBootstrap: true`, `bootstrapTokenRequired: true`, zero default accounts | Returned `requiresBootstrap: true` and blocked all protected APIs (`401`) | **PASS** | Live `GET /api/auth/status` response | None. |
| **DEP-05: First-Run Super Admin Onboarding** | Debian 12 clean-room (`NODE_ENV=production`) | `POST /api/auth/bootstrap` with valid `SOVAEYE_BOOTSTRAP_TOKEN` and strong password | Creates initial Super Admin (`201`), permanently closes first-run setup | Returned `201` (`pilot.superadmin`), subsequent `/api/auth/bootstrap` returned `409` | **PASS** | Live HTTP `201` + replay `409` (`IAM-01B`) | `SOVAEYE_BOOTSTRAP_TOKEN` must remain in `0600` env for `v1.0.0` restarts (`DEP-002`). |
| **DEP-06: Session Logout & Token Invalidation** | Debian 12 clean-room (`NODE_ENV=production`) | `POST /api/auth/logout` with valid `X-CSRF-Token`, followed by `GET /api/auth/me` | Logout returns `200`; immediately invalidates server-side session | `POST /api/auth/logout` returned `200`; subsequent `GET /api/auth/me` returned `401` | **PASS** | Live HTTP status codes | None. |
| **SMK-01: Core Enterprise API Smoke Suite** | Debian 12 clean-room (`NODE_ENV=production`) | Authenticated Super Admin requests across health, security posture, performance, compliance, Slack, Splunk, offline simulation, source browser | Core endpoints return `200`/`201`; `/api/source/tree` returns `403` when disabled | Health run `201`, security posture `200`, performance `200`, compliance controls `200`, Slack `200`, Splunk `200`, offline simulation `201`, `/api/source/tree` `403` | **PASS** | Live HTTP responses from isolated clean-room | Live external vendor adapters remain `0/11` validated. |
| **SMK-02: Live Desktop & Mobile Browser Walkthrough** | Debian 12 clean-room + Headless Chromium (`1440×900` & `390×844`) | `playwright-cli` against `http://localhost:3103–3105` (`NODE_ENV=production`): full 5-step Setup Wizard → 14 views (Overview, Assessments, Findings, Reports, Web & API, Enterprise Modules, Infrastructure, Simulation Lab, Audit Trail, Integrations, Administration + Security Posture) → Dark/Light theme → Mobile 390×844 → Sign Out | `0` console errors, `0` page errors, `0` 5xx responses, `0` horizontal overflows, `0` tokens in web storage/`document.cookie`, clean Sign Out | `completeUser: "pilot.browseradmin"`, `viewsCheckedCount: 14`, `overflowCount: 0`, `themeToggled: true`, `consoleErrorCount: 0`, `pageErrorCount: 0`, `serverErrorCount: 0`, `documentCookie: ""`, `sessionStorageKeys: []`, `afterSignOut: { hasAside: false, hasSignInHeading: true }` | **PASS** | Visual inspection of 6 Chromium captures (wizard, desktop dashboard, admin users, security posture dark/light, mobile drawer) + live telemetry JSON | Firefox/Safari/Edge not executed in container. |
| **DEP-07: Ubuntu 22.04 / 24.04 / AlmaLinux 9 & `systemd` Validation** | Target customer Linux OSes | Not executed — no VM/container/`systemd` runtime available in validation host | Clean install, `systemd` supervision, reverse proxy TLS | Not executed | **NOT TESTED** | Host audit confirmed missing `docker`/`podman`/`systemctl`/`qemu` | Must be executed by deployment engineer on target pilot host before go-live. |

---

## 3. Deployment Security Review (Section 7 Verification)

| Security Review Area | Environment | Actual Execution Method | Expected Result | Observed Result | Status | Residual Risk |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| **Secret Exposure Audit (Disk, Logs, Browser, APIs)** | Debian 12 clean-room + Chromium | Inspected `/api/admin/installation/status`, SQLite `iam_users`, browser `localStorage`, `sessionStorage`, `document.cookie` | Zero plaintext passwords, master keys, bootstrap tokens, or session tokens exposed | `iam_users.password_hash` stored as `scrypt$N=32768,r=8,p=1$...`; `document.cookie === ""`; `sessionStorage === []`; `localStorage` contains only UI prefs; zero secret values in status APIs | **PASS** | Env file `/etc/sovaeye/sovaeye.env` must strictly maintain `0600` ownership by `sovaeye:sovaeye`. |
| **HTTP Security Headers (`SEC-01`)** | Debian 12 clean-room (`NODE_ENV=production`) | `GET /api/health` and `/` with `X-Forwarded-Proto: https` | CSP, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `HSTS`, no `X-Powered-By` | All emitted cleanly (`Referrer-Policy: strict-origin-when-cross-origin`, `HSTS` present, `X-Powered-By` absent); `X-Frame-Options` intentionally omitted by app (`DEP-003`) | **PASS** | Standalone customer reverse proxies should inject `X-Frame-Options: DENY` (`DEP-003`). |
| **Cookie Attributes & CSRF Defense** | Debian 12 clean-room (`NODE_ENV=production`) | Inspected `Set-Cookie` header on login + tested state-changing `POST /api/ops/backup` without `X-CSRF-Token` | `HttpOnly`, `Secure` over HTTPS, mandatory CSRF rejection | `HttpOnly; Max-Age=28799; Secure; SameSite=None; Partitioned` emitted; missing CSRF rejected `403` | **PASS** | `SameSite=None; Partitioned` documented (`DEP-004`); optional `SameSite=Lax` toggle recommended for `v1.0.1`. |
| **File & Directory Permissions** | Debian 12 clean-room | `stat -c '%a'` on backup directory and generated `.sqlite` backups | Confined `0700` data/backup dirs and `0600` backup files | Backup directory `700`, created backup file `600` | **PASS** | Operator must enforce `0700` on `/etc/sovaeye` and `0600` on `/etc/sovaeye/sovaeye.env` during host setup. |
| **Source Browser & Fail-Closed Egress** | Debian 12 clean-room (`NODE_ENV=production`) | `GET /api/source/tree` with `SOVAEYE_ENABLE_SOURCE_BROWSER=false`; reviewed default allowlists | `/api/source/tree` returns `403`; outbound webhook/Splunk ES/S3 allowlists empty by default | `/api/source/tree` returned `403`; outbound allowlists fail-closed empty | **PASS** | None unless operator over-broadens egress allowlists. |

---

## 4. Verified Deployment Findings & Remediations

| Finding ID | Severity | Description | Verified Workaround / Remediation Applied in Stage 10A | Recommended v1.0.1 Engineering Follow-Up |
| :---: | :---: | :--- | :--- | :--- |
| **`DEP-001`** | **High** | Direct `node server.ts` on Node `v22.24.0` fails with `ERR_MODULE_NOT_FOUND` on extensionless `'./database'` import in `src/ops/index.ts`. In addition, `tsx` is listed under `devDependencies`. | Updated `docs/delivery/CUSTOMER_DEPLOYMENT_GUIDE.md` and `docs/INSTALLATION.md` to invoke `/opt/sovaeye/node_modules/.bin/tsx /opt/sovaeye/server.ts` and instruct installers not to pass `--omit=dev`/`--production` for `v1.0.0`. | Compile a standalone JS server entrypoint (`dist-server/server.js`) or move `tsx` to `dependencies`. |
| **`DEP-002`** | **High** | `validateRuntimeConfig` (`src/ops/index.ts:207`) requires `SOVAEYE_BOOTSTRAP_TOKEN` (`>= 16` chars) or `SOVAEYE_OPERATOR_PASSCODE` on every `NODE_ENV=production` startup, even after first-run setup is complete. Removing the token as previously documented prevented restart. | Verified via `IAM-01B` that `/api/auth/bootstrap` permanently returns `409 Conflict` once a Super Admin exists even when the token remains set. Updated all deployment, configuration, checklist, and handover docs to retain `SOVAEYE_BOOTSTRAP_TOKEN` inside `0600` `/etc/sovaeye/sovaeye.env` for `v1.0.0`. | Relax startup validation when an active Super Admin already exists in SQLite so the bootstrap token can be unset post-onboarding. |
| **`DEP-003`** | **Low** | Express omits `X-Frame-Options` (for embedded preview compatibility) and emits `Referrer-Policy: strict-origin-when-cross-origin` rather than `no-referrer`. | Updated deployment, security overview, and secure installation docs to accurately state emitted headers and instruct standalone customer reverse proxies to inject `X-Frame-Options: DENY`. | Add optional `SOVAEYE_FRAME_OPTIONS=DENY` env toggle defaulting to `DENY` in standalone deployments. |
| **`DEP-004`** | **Low** | Production cookies use `HttpOnly; Secure; SameSite=None; Partitioned` (CHIPS) and password hashes use `scrypt$N=32768,r=8,p=1` (stronger than the `N=16384` previously documented). | Aligned `docs/SECURITY_OVERVIEW.md`, `docs/INSTALLATION.md`, and `docs/delivery/SECURE_INSTALLATION_CHECKLIST.md` with observed runtime behavior. | Provide optional `SOVAEYE_COOKIE_SAMESITE=Lax` configuration for standalone non-embedded pilots. |
| **`DEP-005`** | **Low** | `tsx` spawns a child `node` process; sending `SIGKILL` only to the wrapper PID leaves the child Node process alive. | Added explicit `KillMode=control-group` to the `systemd` unit template in `docs/delivery/CUSTOMER_DEPLOYMENT_GUIDE.md` and verified process-group termination in `REC-05`. | Eliminated automatically once `DEP-001` compiles a direct Node JS server entrypoint. |

> **Baseline Integrity Note:** The documentation updates above were applied in the repository to correct customer guidance immediately without mutating the untouched Stage 9M baseline archive (`release/sovaeye-1.0.0.tar.gz`). They should be delivered alongside the customer handover docs or packaged in `v1.0.1`.
