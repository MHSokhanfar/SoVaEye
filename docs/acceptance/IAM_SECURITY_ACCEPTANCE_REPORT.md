# SoVaEye v1.0.0 — IAM & Security Acceptance Report

**Product:** SoVaEye (`v1.0.0`)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Validation Environment:** Isolated `/tmp` clean-room unpacked from untouched `release/sovaeye-1.0.0.tar.gz` (`Debian GNU/Linux 12`, `Node.js v22.24.0`, `NODE_ENV=production`, `SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS=true`, `SOVAEYE_ENABLE_SOURCE_BROWSER=false`)

---

## 1. Executive Summary

All **13/13** live IAM, authentication, RBAC, session governance, CSRF, audit-integrity, SecretVault, and HTTP security-header acceptance tests executed against the independently deployed `v1.0.0` release package **PASSED**. No privilege escalation, authentication bypass, plaintext credential persistence, or secret leakage was observed.

---

## 2. Live IAM & Security Acceptance Matrix

| Test Case | Environment | Actual Execution Method | Expected Result | Observed Result | Status | Evidence | Residual Risk |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| **IAM-01: Invalid Bootstrap Token Rejection** | Debian 12 clean-room (`NODE_ENV=production`) | `POST /api/auth/bootstrap` with incorrect `bootstrapToken` on fresh DB | Reject fail-closed (`403`) without creating user | Returned HTTP `403`; zero users persisted | **PASS** | Live HTTP response + DB user count `0` | None. |
| **IAM-01B: Permanent First-Run Bootstrap Lock** | Debian 12 clean-room (`NODE_ENV=production`) | Replayed `POST /api/auth/bootstrap` with the valid `SOVAEYE_BOOTSTRAP_TOKEN` after initial Super Admin creation | Permanently blocked (`409 Conflict`) even while token remains in env | Returned HTTP `409 Conflict`; existing Super Admin untouched | **PASS** | Live HTTP `409` response | Mitigates `DEP-002` safely while token stays in `0600` env file. |
| **IAM-02: Fail-Closed API Authentication** | Debian 12 clean-room (`NODE_ENV=production`) | Unauthenticated requests to `/api/assessments`, `/api/iam/users`, `/api/ops/backups`, `/api/admin/health/security-posture` + `/api/source/tree` | All protected APIs return `401`; disabled source browser returns `403` | All 4 protected APIs returned `401`; `/api/source/tree` returned `403` | **PASS** | Live HTTP status codes | None. |
| **IAM-03: Production Cookie Hardening & CSRF Issuance** | Debian 12 clean-room (`NODE_ENV=production`) | `POST /api/auth/login` with valid Super Admin credentials over `X-Forwarded-Proto: https` | Issues `HttpOnly`, `Secure` session cookie + per-session CSRF token | `Set-Cookie` contained `HttpOnly; Max-Age=28799; Secure; SameSite=None; Partitioned` + non-empty `csrfToken` in JSON | **PASS** | Captured `Set-Cookie` header + browser `document.cookie === ""` | `SameSite=None; Partitioned` relies on mandatory CSRF validation (`DEP-004`). |
| **IAM-04: Salted Memory-Hard Password Storage** | Debian 12 clean-room (`NODE_ENV=production`) | Direct SQLite inspection (`SELECT username, password_hash FROM iam_users`) | Salted `scrypt` digest stored; zero plaintext passwords | Stored as `scrypt$N=32768,r=8,p=1$<salt>$<hash>` (no plaintext) | **PASS** | Direct `node:sqlite` query against clean-room DB | None. |
| **IAM-05: CSRF Enforcement on State-Changing Routes** | Debian 12 clean-room (`NODE_ENV=production`) | Authenticated `POST /api/ops/backup` omitting `X-CSRF-Token` header | Rejected fail-closed (`403`) | Returned HTTP `403`; no backup created | **PASS** | Live HTTP `403` response | None. |
| **IAM-06: Protected System Role Deletion Prevention** | Debian 12 clean-room (`NODE_ENV=production`) | Authenticated Super Admin `DELETE /api/iam/roles/:superAdminRoleId` | Blocked (`403`) to prevent privilege model corruption | Returned HTTP `403`; `Super Admin` role intact | **PASS** | Live HTTP `403` response | None. |
| **IAM-07: Last Super Admin Safeguard** | Debian 12 clean-room (`NODE_ENV=production`) | Attempted `DELETE /api/iam/users/:id` and `POST /api/iam/users/:id/status` (`status: "disabled"`) on sole Super Admin | Both blocked (`409 Conflict`) to prevent permanent lockout | Delete returned `409`; disable returned `409`; account remained active | **PASS** | Live HTTP `409` responses | None. |
| **IAM-08: Least-Privilege RBAC Enforcement** | Debian 12 clean-room (`NODE_ENV=production`) | Provisioned `pilot.viewer` (`201`) with `Read-Only Viewer` role; logged in as `pilot.viewer` and tested `GET /api/assessments`, `GET /api/iam/users`, `POST /api/ops/backup` | Allowed `GET /api/assessments` (`200`); denied admin & backup routes (`403`) | `GET /api/assessments` `200`; `GET /api/iam/users` `403`; `POST /api/ops/backup` `403` | **PASS** | Live HTTP responses under viewer session | None. |
| **IAM-09: Immediate Administrative Session Revocation** | Debian 12 clean-room (`NODE_ENV=production`) | Super Admin revoked active `pilot.viewer` session via `DELETE /api/admin/sessions/:sessionId`, then viewer called `GET /api/auth/me` | Revocation succeeds (`200`); revoked session immediately fails (`401`) | Revoke returned `200`; viewer `GET /api/auth/me` immediately returned `401` | **PASS** | Live HTTP `200` → `401` sequence | None. |
| **IAM-10: Progressive Brute-Force Lockout** | Debian 12 clean-room (`NODE_ENV=production`) | Provisioned `pilot.locktest` and submitted repeated wrong passwords to `POST /api/auth/login` | Account locks after failure threshold with HTTP `423 Locked` | Triggered HTTP `423 Locked` after repeated invalid login attempts | **PASS** | Live HTTP `423` response | Single-node memory/DB rate limiting; reverse proxy rate limiting still recommended. |
| **IAM-11: Tamper-Evident Audit Chain Verification** | Debian 12 clean-room (`NODE_ENV=production`) | `GET /api/audit-events/integrity` after IAM, RBAC, lockout, and revocation events | Hash-chain verification passes with `valid: true` | Returned `200`, `valid: true`, `17/17` verified audit records | **PASS** | Live integrity JSON payload | Local DB tamper-detection; forward logs to external SIEM for off-host immutability. |
| **IAM-12: SecretVault Readiness & Zero Plaintext Leakage** | Debian 12 clean-room (`NODE_ENV=production`) | `GET /api/admin/installation/status` with 32-byte `SOVAEYE_PROVIDER_SECRET_KEY`; scanned full response body for secret/token substrings | Vault reported active (`200`) with zero plaintext key or bootstrap token in response | Returned `200`, vault active, `0` matches for raw secret key or bootstrap token | **PASS** | Live API payload grep check | Key loss renders encrypted provider secrets unrecoverable unless externally vaulted (`REC-06`). |
| **SEC-01: HTTP Security Headers Verification** | Debian 12 clean-room (`NODE_ENV=production`) | Inspected response headers on `/` and `/api/health` with `X-Forwarded-Proto: https` | CSP, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `HSTS`, no `X-Powered-By` | All expected headers verified present; `X-Powered-By` stripped | **PASS** | Live HTTP response header inspection | Reverse proxy should add `X-Frame-Options: DENY` for standalone deployments (`DEP-003`). |

---

## 3. Identity & Security Scope Limitations (Disclosed)

- **No Enterprise SSO / MFA in v1.0.0:** Native SAML 2.0, OIDC, LDAP, and WebAuthn/TOTP MFA are not included in `v1.0.0`. Pilot access must be restricted behind corporate VPN/Zero-Trust network boundaries.
- **No External Penetration Test or Formal Certification:** Security controls were verified via internal audit (Stage 9K), `636` automated tests, and Stage 10A live clean-room validation; no third-party penetration test or SOC 2/ISO 27001 certification has been performed.
