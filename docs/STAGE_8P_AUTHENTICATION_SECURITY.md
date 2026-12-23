# SoVaEye — Stage 8P: Authentication & Session Security Model

**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage:** Stage 8P — Enterprise Identity, Authentication, User Management & RBAC  
**Classification:** `Pilot-Ready`  

---

## 1. Password Storage & Policy (`src/iam/passwordPolicy.ts`)

### Memory-Hard KDF (`scrypt-v1`)
- **Algorithm:** Node.js native `crypto.scryptSync` (RFC 7914) with `N = 32768`, `r = 8`, `p = 1`, `keylen = 64` bytes (~32 MiB memory per derivation, `maxmem = 64 MiB`).
- **Rationale:** Node.js v22.23.5 does not ship native `crypto.argon2Sync`. `scrypt` (`N=32768, r=8, p=1`) is the strongest built-in memory-hard KDF in the standard Node.js runtime with zero native C++ build dependencies.
- **Per-Password Salt:** 32 bytes (`crypto.randomBytes(32)`) freshly generated for every hash.
- **Stored Format:** `scrypt$N=32768,r=8,p=1$<64-hex-salt>$<128-hex-digest>` with `password_version = 'scrypt-v1'`.
- **Constant-Time Verification:** `crypto.timingSafeEqual` on derived buffers; unknown usernames execute `verifyDummyPasswordConstantTime()` against a precomputed `scrypt-v1` dummy hash to mitigate username enumeration timing side channels.

### Enforced Complexity Policy
Every bootstrap, user creation, password change, and password reset enforces:
- Length: **12 to 128 characters** (`PASSWORD_MIN_LENGTH = 12`, `PASSWORD_MAX_LENGTH = 128`)
- At least one uppercase letter (`A–Z`), lowercase letter (`a–z`), numeric digit (`0–9`), and special symbol
- No leading or trailing whitespace
- Rejection of common weak passwords
- Rejection of passwords containing the user's `username` or `email` local-part (case-insensitive, >= 3 characters)
- Password change rejects reuse of the current password (`IAM_PASSWORD_REUSE`)

---

## 2. Session Lifecycle & Transport Security

### Token Generation & Storage
- **Session Token:** 32 random bytes encoded as `base64url` (`generateOpaqueToken(32)`). Only the **SHA-256 hex digest** (`token_hash`) is stored in SQLite `iam_sessions`. Raw session tokens are never stored in the database or logged.
- **CSRF Token:** 24 random bytes encoded as `base64url` (`generateOpaqueToken(24)`). Stored as SHA-256 (`csrf_token_hash`) in SQLite and cached in server memory per active session (with transparent rotation if the server restarts).
- **Session TTL:** Configurable via `SOVAEYE_SESSION_TTL_MINUTES` (default `480` minutes / 8 hours; bounded to `15..43200` minutes).

### Cookie & Header Protections (`src/iam/rbacMiddleware.ts`)
- **Browser Cookie (`sovaeye_session`):**
  - `HttpOnly; Path=/; Max-Age=<ttl>`
  - Over HTTPS or in `NODE_ENV=production`: `Secure; SameSite=None; Partitioned` (compatible with reverse proxies and preview iframes over TLS).
  - Over local HTTP development: `SameSite=Lax`.
- **Zero Client Storage:** Neither `sovaeye_session` nor `X-CSRF-Token` nor any password/reset token is ever written to `localStorage` or `sessionStorage`. On page reload, the browser automatically sends the `HttpOnly` cookie to `GET /api/auth/status`, which rehydrates the authenticated user and in-memory CSRF token.
- **CSRF & Origin Enforcement:** All state-changing HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) authenticated via cookie MUST supply a valid `X-CSRF-Token` header matching the session's `csrf_token_hash` (constant-time comparison) AND pass `Origin` header validation against `SOVAEYE_BOOTSTRAP_ALLOWED_ORIGINS` (or matching `Host` header when no allowlist is configured).
- **Bearer Auth for API Clients:** Programmatic API clients may authenticate using `Authorization: Bearer <token>`.

### Automatic Session Revocation
- Explicit logout (`POST /api/auth/logout`) revokes the active session and clears the `sovaeye_session` cookie.
- Self-service password rotation (`POST /api/auth/change-password`) revokes **all** prior sessions for the user and issues a fresh rotated session.
- Admin-initiated password reset (`POST /api/iam/users/:id/reset-password`) revokes all active sessions immediately and sets `must_change_password = 1`.
- Disabling an account (`POST /api/iam/users/:id/status` with `disabled`) immediately revokes all active sessions for that user.

---

## 3. Brute-Force Protection & Account Lockout

1. **Per-Account Lockout:** After **5 consecutive failed login attempts**, the account is locked for **15 minutes** (`ACCOUNT_LOCKOUT_MS = 900,000 ms`). Login attempts during lockout return HTTP `423 IAM_ACCOUNT_LOCKED` with `Retry-After` even if the correct password is supplied. Active sessions for locked accounts are also rejected. Administrators with `users.disable` can unlock accounts via `POST /api/iam/users/:id/status` (`{ status: 'active' }`).
2. **Per-IP Sliding-Window Rate Limiting:** Login and password-reset completion endpoints enforce a sliding-window limit of **25 attempts per 15-minute window per client IP**, returning HTTP `429 IAM_RATE_LIMITED` with a `Retry-After` header.
3. **Forced Password Rotation:** Accounts created with `mustChangePassword: true` can authenticate only to inspect `/api/auth/status`, `/api/auth/me`, `/api/auth/logout`, and `/api/auth/change-password`. Every other API endpoint fails closed with HTTP `403 PASSWORD_CHANGE_REQUIRED` until rotation completes.

---

## 4. Privilege Escalation & Governance Safeguards

- **No Privilege Escalation:** Non-Super-Admin users holding `roles.create`, `roles.assign_permissions`, or `users.assign_roles` cannot grant any permission key they do not already possess (`HTTP 403 IAM_PRIVILEGE_ESCALATION_DENIED`).
- **No Self-Elevation:** Non-Super-Admin users cannot modify their own role assignments (`HTTP 403 IAM_SELF_ELEVATION_DENIED`).
- **Super Admin Isolation:** Non-Super-Admin users cannot assign the `super_admin` role or edit, disable, delete, reset passwords, or revoke sessions for any Super Admin account.
- **Last-Super-Admin Protection:** The platform blocks disabling, deleting, or removing the `super_admin` role from the last active Super Admin (`HTTP 409 IAM_LAST_SUPER_ADMIN_PROTECTED`), and blocks users from disabling or deleting their own active account (`HTTP 409 IAM_SELF_ACTION_BLOCKED`).
- **Protected System Roles:** All 7 built-in system roles (`is_system = 1`, `is_protected = 1`) cannot be renamed, altered, or deleted (`HTTP 403 IAM_SYSTEM_ROLE_PROTECTED`); administrators must duplicate them to create customizable roles.

---

## 5. Auditability & Secret Scrubbing

- All authentication, bootstrap, password reset, user lifecycle, role lifecycle, session revocation, and `rbac.authorization.denied` events are recorded in SQLite `audit_logs` via `AuditLogService`.
- **Zero Secret Leakage:** Passwords, password hashes, session tokens, CSRF tokens, bootstrap tokens, and one-time reset tokens are never included in audit metadata, error responses, or CLI output (verified by automated leakage assertions in `src/iam/stage8p.iam.test.ts`).
- **Audit Export Safety:** `GET /api/audit-events/export?format=csv` neutralizes spreadsheet formula injection prefixes (`=`, `+`, `-`, `@`, tab, CR) on all exported CSV cells.

---

## 6. Known Limitations (`Pilot-Ready`)

- **No MFA:** Multi-factor authentication (TOTP/FIDO2) is not implemented in Stage 8P.
- **No External IdP:** SAML 2.0, OIDC SSO, LDAP/AD bind, and SCIM are not implemented.
- **Single-Node Rate Limit & CSRF Cache:** The IP sliding-window rate limiter and CSRF plaintext cache are process-local in-memory structures suited to single-instance SQLite pilot deployments.
- **TLS Termination:** In production deployments, SoVaEye must be deployed behind a TLS-terminating reverse proxy sending `X-Forwarded-Proto: https` so `Secure` cookies are enforced end-to-end.
