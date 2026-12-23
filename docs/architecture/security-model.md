# Security Architecture & Trust Boundaries

SoVaEye is built with defensive, fail-closed security boundaries across authentication, authorization, cryptography, network egress, storage, and export pipelines.

---

## Core Security Controls

1. **Authentication (`src/iam/iamService.ts`):**
   - Salted `scrypt-v1` password hashing (`~146 ms` p50 on 4 vCPU Debian 12) with strong password policy (12–128 chars, mixed case/digits/symbols, rejects username/email substrings).
   - Bounded per-IP brute-force rate limiting and progressive account lockout.
   - `HttpOnly`, `Path=/`, `SameSite` (`Secure; Partitioned` under HTTPS) session cookies with server-side session revocation.
2. **Authorization (RBAC — `src/iam/permissionCatalog.ts`, `src/iam/rbacMiddleware.ts`):**
   - 83 fine-grained permissions across 7 built-in system roles (`super_admin`, `administrator`, `security_manager`, `soc_analyst`, `integration_operator`, `auditor`, `viewer`) plus custom role support.
   - Fail-closed server-side enforcement (`401` unauthenticated, `403` insufficient permission) on all sensitive endpoints.
3. **CSRF, Origin & Proxy Trust (`src/iam/rbacMiddleware.ts`, `src/ops/security/`):**
   - Per-session CSRF tokens and strict `Origin` header verification on state-changing cookie-authenticated requests.
   - `parseTrustProxySetting` fails closed (`false`) on invalid tokens/CIDRs; right-to-left proxy hop extraction verifies `req.socket.remoteAddress` before trusting `X-Forwarded-Proto` or `X-Forwarded-For`.
   - Conditional `Strict-Transport-Security` emitted only on verified HTTPS traffic.
4. **Secret Protection (`src/ai/secretVault.ts`):**
   - AES-256-GCM authenticated encryption at rest keyed by `SOVAEYE_PROVIDER_SECRET_KEY` (64-hex / 32-byte key mandatory in production).
   - Automatic secret redaction (`redactSecretsDeep` / `redactSecretsInString`) across error responses, triage notes, logs, diagnostics, and exported reports.
5. **Network Egress & SSRF Protection (`src/network/safeHttpClient.ts`):**
   - Blocks non-HTTP(S) schemes, cloud metadata IPs (`169.254.169.254`), loopback/private RFC1918 targets unless explicitly allowlisted, DNS rebinding via IP-pinned transport, and redirect SSRF bypasses.
6. **Tamper-Evident Audit Logging (`src/ops/auditLog.ts`, `src/ops/auditIntegrity.ts`):**
   - Append-only SQLite triggers plus sequential SHA-256 hash chaining (`prev_hash` → `record_hash`) verifiable via `AuditLogService.verifyIntegrity()`.
7. **Safe Exports & Recovery (`src/scanners/reportExport.ts`, `src/ops/restoreCoordinator.ts`):**
   - All report, findings, and audit exports enforce `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
   - CSV exports neutralize OWASP formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`, whitespace-prefixed formulas).
   - Restores require preflight checksum/SQLite integrity checks, path traversal confinement, and explicit `CONFIRM_RESTORE` confirmation.

---

## Assurance Limitations

SoVaEye's security controls are verified via internal code review and automated regression tests (`649` tests, `0` known vulnerabilities across `334` dependencies). It has **not** undergone an independent third-party penetration test or compliance certification.
