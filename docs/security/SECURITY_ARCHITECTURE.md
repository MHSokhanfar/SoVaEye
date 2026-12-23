# SoVaEye Enterprise — Security Architecture

> **Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
> **External Vendor Validation:** `0/11` live external vendor infrastructure environments validated (all adapters verified locally via deterministic fixtures and loopback stubs).  
> **Audit Stage:** Stage 9K (Defensive Security Audit & Hardening). This document reflects internal security engineering review and automated local verification—not independent third-party penetration testing or formal compliance certification.

---

## 1. Architectural Overview & Deployment Topology

SoVaEye Enterprise operates as a single-node TypeScript/Node.js Express backend serving a React + Vite Single-Page Application (SPA) backed by an embedded SQLite database running in Write-Ahead Logging (`WAL`) mode (`PRAGMA foreign_keys = ON`, `PRAGMA synchronous = FULL`, `PRAGMA busy_timeout = 5000`).

```
[ Operator Browser / API Client ]
              │  HTTPS (TLS 1.2+ terminated at Reverse Proxy / ALB)
              ▼
[ Reverse Proxy / Enterprise Identity-Aware Proxy (Recommended) ]
              │  HTTP (loopback / private network; SOVAEYE_TRUST_PROXY=1)
              ▼
[ Express API + React SPA Server (server.ts, port 3000) ]
   ├── HTTP Security Headers (CSP, HSTS, CORP, nosniff, Referrer-Policy, Permissions-Policy)
   ├── Global Sanitized Error Handler (400/413/500 JSON, zero stack/path leaks)
   ├── Enterprise IAM & RBAC Middleware (83 permissions, HttpOnly Cookie + CSRF + Origin check)
   ├── Domain Routers (/api/auth, /api/iam, /api/admin/{installation,reliability,performance,health}, /api/compliance, /api/splunk*)
   ├── SecretVault (AES-256-GCM + AAD, 32-byte env master key, fail-closed 503)
   ├── SafeHttpClient & RemoteStorageProvider (DNS pinning, SSRF/metadata blocking, TLS 1.2+)
   └── Operational Runtime & Bounded Background Workers (Assessments, Webhook Delivery, Backups, Compliance, Observability)
              │
              ▼
[ Embedded SQLite WAL Database (0700 dir / 0600 files) ]
   ├── Enterprise IAM (scrypt password hashes, SHA-256 session token hashes, lockouts)
   ├── Append-Only Audit Log (SHA-256 hash chain + BEFORE UPDATE/DELETE triggers)
   ├── Encrypted Integration Credentials (AES-256-GCM ciphertext, IV, authTag, key fingerprint)
   └── Assessments, Compliance, Reliability, Self-Health & Backup Metadata
```

---

## 2. Core Trust Boundaries

1. **Client Browser ↔ Express API Boundary:** Untrusted input boundary. Enforces JSON payload size limits (`2mb`), plain-object validation, query-string credential rejection, HttpOnly session cookies, in-memory anti-CSRF tokens (`X-CSRF-Token`), strict `Origin` / `Host` verification (with `X-Forwarded-*` ignored unless `SOVAEYE_TRUST_PROXY` is explicitly enabled), and fail-closed RBAC across all 83 permissions.
2. **Reverse Proxy ↔ Node.js Process Boundary:** Proxy headers (`X-Forwarded-For`, `X-Forwarded-Host`) are ignored by default (`trust proxy = false`). Operators deploying behind Nginx, Envoy, or an enterprise load balancer must explicitly set `SOVAEYE_TRUST_PROXY` (e.g., `1` or a trusted CIDR) and restrict direct port 3000 access via host firewall rules.
3. **Application Process ↔ Outbound Targets & Integrations:** All outbound HTTP/HTTPS calls for scanners, AI providers, Slack, Splunk HEC, Splunk ES, generic webhooks, and S3-compatible off-site backups traverse `SafeHttpClient` or `RemoteStorageProvider` with DNS resolution pinning, private/loopback/link-local/cloud-metadata IP rejection (`169.254.169.254`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`), redirect target re-validation, bounded response size/timeouts, and TLS certificate validation (`rejectUnauthorized: true`, `TLSv1.2+`).
4. **Application Process ↔ Local Filesystem & SQLite Storage:** Database directory (`0700`) and SQLite/WAL/SHM/local backup files (`0600`) enforce owner-only POSIX access. Source browser (`/api/source/*`) and backup management endpoints enforce canonical `realpathSync` containment and `lstatSync` symlink rejection.
5. **Application Runtime ↔ Cryptographic Key Material:** `SOVAEYE_PROVIDER_SECRET_KEY` (32 bytes) is injected exclusively via process environment variables and never persisted to SQLite, backups, logs, or API responses.

---

## 3. Defense-in-Depth Control Summary

| Security Domain | Implemented Controls | Verification Status |
|---|---|---|
| **Identity & Authentication** | First-run DB-authoritative Super Admin onboarding (custom username, zero hardcoded defaults), Node `crypto.scrypt` password hashing with random salt, 12+ char complexity policy, account lockout, HttpOnly/Secure/SameSite session cookies, SHA-256 hashed session tokens, immediate revocation on logout/password rotation. | Code-reviewed + locally tested |
| **Authorization (RBAC)** | 83 granular permissions across 6 protected system roles + custom roles; fail-closed `requirePermission` / `requireAnyPermission` middleware; IDOR prevention on self-session revocation; privilege-escalation guard preventing non-Super Admins from assigning Super Admin; last Super Admin lockout/deletion protection; audited RBAC denial events. | Code-reviewed + locally tested |
| **API & Transport Hardening** | Strict API CSP (`default-src 'none'; frame-ancestors 'none'`), `Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `X-Permitted-Cross-Domain-Policies: none`, conditional HSTS on HTTPS, iframe-compatible document CSP, sanitized global error handler. | Code-reviewed + locally tested + live header verified |
| **Cryptography & Secrets** | `ProviderSecretVault` using AES-256-GCM, 12-byte CSPRNG IV, 16-byte auth tag, mandatory AAD context binding, key fingerprint tracking, dual-key zero-downtime rotation (`SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`), fail-closed HTTP 503 if unconfigured, deep secret redaction in reports and error logs. | Code-reviewed + locally tested |
| **Database & Audit Integrity** | Parameterized SQLite queries (`DatabaseSync`), WAL mode + `PRAGMA foreign_keys = ON`, `0700`/`0600` POSIX permissions, SHA-256 hash-chained `audit_events` table with SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers and fail-closed critical audit mode. | Code-reviewed + locally tested |
| **SSRF & Outbound Controls** | IP-pinned sockets preventing DNS rebinding, private/metadata IP rejection, per-hop redirect validation, server-side-only allowlists (client policy override keys rejected with HTTP 400). | Code-reviewed + locally tested |
| **Operational Safety** | Stage 9J guided remediation strictly limited to 6 allowlisted, explicit-approval, audited local actions; zero arbitrary shell or OS command execution endpoints; backup restore freezes API traffic (`503 RESTORE_IN_PROGRESS`) and validates backup integrity before swap. | Code-reviewed + locally tested |
