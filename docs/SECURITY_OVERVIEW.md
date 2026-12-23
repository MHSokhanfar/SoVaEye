# SoVaEye Security Architecture Overview

**SoVaEye** is designed as a defensive, non-destructive security assessment and governance platform with defense-in-depth controls enforced on the server.

> **Scope & Transparency Statement:**  
> Deployment Classification: `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`.  
> SoVaEye has undergone internal defensive security auditing and automated regression testing. It has **not** undergone an independent third-party penetration test or formal external compliance certification (such as SOC 2, ISO 27001, or FedRAMP).

---

## 1. Authentication & Session Security

- **Password Hashing:** Salted, memory-hard `scrypt` (`N=32768, r=8, p=1`, 64-byte derived key, stored as `scrypt$N=32768,r=8,p=1$...`) verified with constant-time `crypto.timingSafeEqual`.
- **Session Storage:** Opaque high-entropy session tokens stored in `HttpOnly` cookies (`Secure; SameSite=None; Partitioned` over HTTPS / `NODE_ENV=production`, or `SameSite=Lax` in local HTTP development), paired with mandatory per-session `X-CSRF-Token` validation. Zero credentials or session tokens are persisted in `localStorage` or `sessionStorage`.
- **CSRF Protection:** Per-session synchronizer CSRF tokens required on state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`).
- **Brute-Force Defense:** Rate limiting and progressive account lockout on repeated authentication failures.
- **First-Run Onboarding:** Production first-run Super Admin provisioning is gated by `SOVAEYE_BOOTSTRAP_TOKEN` (`>= 16` chars) and origin validation.

---

## 2. Authorization (RBAC)

- **Fail-Closed Enforcement:** Every protected API route requires an authenticated session and explicit permission check before executing business logic.
- **83 Fine-Grained Permissions:** Covers assessments, findings, reports, infrastructure, simulations, integrations, AI providers, users, roles, sessions, backups, audit logs, compliance controls, health diagnostics, and security posture.
- **No Frontend-Only Guards:** UI visibility mirrors permissions for ergonomics, while all authorization decisions are enforced server-side.

---

## 3. Secret Protection (SecretVault)

- **Envelope Encryption:** Stored AI provider API keys and integration secrets are encrypted at rest with **AES-256-GCM** using a 32-byte server-managed master key (`SOVAEYE_PROVIDER_SECRET_KEY`).
- **Zero Plaintext Persistence:** Master keys are never stored in SQLite. When no valid master key is configured, persistent credential storage fails closed.
- **Redaction by Default:** Secrets are redacted from API responses, operational metrics, diagnostic exports, and audit logs.

---

## 4. Network & Egress Security (SSRF & TLS)

- **Fail-Closed Allowlists:** Outbound webhook deliveries, Splunk HEC, Splunk ES, and off-site S3 replication require explicit host allowlists.
- **DNS Rebinding & SSRF Defense:** Hostnames are resolved and validated against loopback, link-local, RFC1918 private ranges, IPv6 unique-local/link-local ranges, and cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`) prior to IP-pinned HTTPS dispatch.
- **Strict TLS Verification:** `rejectUnauthorized: true` is enforced across outbound HTTPS clients. Internal enterprise CAs may be added via dedicated PEM CA bundle paths without disabling certificate validation.

---

## 5. HTTP Security Headers & Injection Defenses

- **Security Headers:** Express middleware applies `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, removes `X-Powered-By`, and applies conditional `Strict-Transport-Security` over HTTPS. Standalone reverse proxies should additionally set `X-Frame-Options: DENY` when iframe embedding is not used.
- **SQL Injection Prevention:** All SQLite queries use parameterized statements via `node:sqlite`.
- **Path & Archive Confinement:** Backup, restore, and source-browser paths use canonical path resolution and symlink rejection to prevent directory traversal.
- **CSV & Prototype Pollution Defenses:** Exported CSV cells neutralize formula prefixes (`=`, `+`, `-`, `@`, tab/CR), and user-supplied JSON payloads reject `__proto__`, `constructor`, and `prototype` keys.

---

## 6. Tamper-Evident Audit Logging

Administrative actions, authentication events, configuration changes, backup/restore operations, and compliance state transitions are recorded in a SHA-256 hash-chained audit trail verifiable on demand in **Administration → Audit & Governance**.

---

## 7. Security Posture Verification

Administrators with `system.health.view` can review live security hardening posture and automated control verification in **Administration → System Health → Security Posture**. Detailed internal audit reports are available in [`docs/security/`](./security/).
