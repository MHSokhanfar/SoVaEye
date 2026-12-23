# SoVaEye Enterprise — Threat Model

> **Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
> **Scope:** Full SoVaEye Enterprise web application, Express API, embedded SQLite WAL database, SecretVault, background workers, integration clients, backup/restore subsystem, and Stage 9J self-health remediation layer.

---

## 1. Protected Assets

1. **Super Admin & Operator Credentials / Sessions:** `iam_users` scrypt password hashes, `iam_sessions` SHA-256 token hashes, HttpOnly session cookies, one-time password reset tokens, and first-run bootstrap token (`SOVAEYE_BOOTSTRAP_TOKEN`).
2. **Integration Secrets & Master Key:** `SOVAEYE_PROVIDER_SECRET_KEY` (32-byte AES-256-GCM key) and encrypted credentials for AI Providers, Slack Webhooks, Splunk HEC, Splunk ES REST, and S3-compatible backup storage.
3. **Audit Log Integrity:** Append-only, SHA-256 hash-chained `audit_events` ledger providing non-repudiation and forensic traceability.
4. **Operational Database & Local/Off-Site Backups:** Embedded SQLite WAL database containing assessment findings, target profiles, compliance evaluations, risk acceptances, and IAM state.
5. **Host OS & Internal Network Reachability:** Host filesystem outside `SOVAEYE_ROOT` / `SOVAEYE_BACKUP_DIR` and internal RFC1918/loopback/cloud-metadata services reachable from the SoVaEye host.

---

## 2. Threat Actors (All 9 Required Profiles)

| # | Threat Actor | Capability & Access | Primary Objectives |
|---|---|---|---|
| 1 | **Unauthenticated External Attacker** | Network access to exposed HTTP(S) endpoints; no valid credentials. | Bypass authentication, brute-force logins via spoofed `X-Forwarded-For`, hijack unbootstrapped setup, trigger stack-trace leaks, probe SSRF. |
| 2 | **Compromised Low-Privilege User (Viewer / Auditor)** | Valid low-privilege session cookie or Bearer token. | Escalate privileges to Super Admin, bypass RBAC on admin/backup/remediation routes, revoke other users' sessions (IDOR), extract integration secrets. |
| 3 | **Malicious Delegated Administrator** | Valid session with partial admin permissions (e.g. `users.assign_roles`, `settings.manage`). | Self-elevate to Super Admin, disable last Super Admin, override server-side SSRF allowlists via client API payloads, execute unauthorized OS commands. |
| 4 | **Cross-Site / Malicious Browser Script Attacker (CSRF / XSS)** | Lures authenticated operator to malicious site or injects untrusted strings into scan targets/reports. | Forge state-changing requests via session cookie, execute arbitrary JS in HTML exports or SPA UI, exfiltrate tokens from browser storage. |
| 5 | **Malicious Scan Target / Untrusted External Server** | Controls HTTP responses, DNS records, redirects, or specs returned during a scan or integration test. | Perform DNS rebinding / HTTP 302 redirect to `169.254.169.254` or `127.0.0.1`, exhaust memory via huge responses/YAML bombs, inject XSS into scan findings. |
| 6 | **Compromised Upstream Integration Endpoint** | Controls an external AI provider, Slack, Splunk, or S3-compatible endpoint. | Return oversized payloads, malicious redirects, or error messages attempting to reflect credentials into logs or trigger worker stalls. |
| 7 | **Local Unprivileged Host User (Shared OS)** | Local shell account on the Linux host (not root, not SoVaEye service user). | Read embedded SQLite database, WAL/SHM files, or local backup snapshots to harvest password hashes, findings, and ciphertext. |
| 8 | **Tampering Insider / Post-Compromise Disk Attacker** | Brief privileged access to modify SQLite files or stored backups on disk. | Erase or alter `audit_events` rows to conceal malicious actions, or plant corrupted/tampered backup files for restore. |
| 9 | **Supply-Chain / Compromised Dependency** | Introduces vulnerable or malicious npm packages in `package.json` / `bun.lock`. | Achieve RCE, secret exfiltration, or DoS via transitive runtime dependencies. |

---

## 3. Trust Boundaries, Entry Points & Attack Surfaces

- **Entry Points:** `/api/health`, `/api/ready`, `/api/auth/*` (bootstrap, login, password reset, logout, me), `/api/iam/*`, `/api/assess*`, `/api/reports/*`, `/api/source/*`, `/api/ops/*`, `/api/admin/{installation,reliability,performance,health}/*`, `/api/compliance/*`, `/api/splunk*`, `/api/slack/*`, `/api/ai/*`, `/api/deliveries/*`.
- **Attack Surfaces:**
  1. Reverse-proxy header parsing (`X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`).
  2. JSON/YAML/OpenAPI parsing and Express error handling.
  3. Cookie/Bearer authentication, CSRF origin checks, and RBAC permission checks.
  4. Outbound HTTP requests (scanners, AI providers, Slack, Splunk, S3 backups).
  5. Filesystem operations (`/api/source/file`, `/api/source/download`, local SQLite DB, backup/restore staging).
  6. Cryptographic encryption/decryption and audit-chain verification.

---

## 4. Abuse Cases, Attack Chains & Mitigations

| Abuse Case / Attack Chain | Mitigating Controls | Residual Risk |
|---|---|---|
| **AC-1: Rate-Limit & CSRF Origin Bypass via Spoofed Proxy Headers** — External attacker rotates `X-Forwarded-For` to brute-force `/api/auth/login` and sets `X-Forwarded-Host: evil.test` to defeat same-origin checks. | **SEC-001 (Remediated):** `SOVAEYE_TRUST_PROXY` defaults to `false`; `extractRequestMeta` ignores `X-Forwarded-For` and `X-Forwarded-Host` unless trusted proxy is explicitly configured. Account lockout persists in SQLite. | In-memory IP rate limiter resets on process restart (**RR-005**); deploy edge proxy rate limiting. |
| **AC-2: Stack-Trace & Path Enumeration via Malformed JSON** — Attacker sends invalid JSON to `/api/*` to trigger Express HTML error pages revealing filesystem layout and module versions. | **SEC-002 (Remediated):** Global 4-argument Express error handler mounted before Vite/static middlewares returns sanitized JSON (`400`/`413`/`500`) with `correlationId` and zero stack/path leaks; `X-Powered-By` disabled. | None beyond standard HTTP status behavior. |
| **AC-3: Symlink Escape on Source Browser** — Compromised operator with `modules.view` requests a symlink inside `SoVaEye/` pointing to `/etc/passwd` or `.env`. | **SEC-003 (Remediated):** `resolveSafeSourcePath` rejects null bytes, `..` traversal, symbolic links (`lstatSync`), and any canonical `realpathSync` outside `SOVAEYE_ROOT`. | Read access to intended `SoVaEye/` Python source remains permitted for `modules.view` holders. |
| **AC-4: Privilege Escalation & Session IDOR** — Delegated user admin attempts to assign `super_admin` role, delete the last Super Admin, or revoke another user's session via `/api/auth/me/sessions/:id`. | `IamService` enforces strict self-only ownership on `/me/sessions/:id`, blocks non-Super Admins from assigning `super_admin`, protects immutable system roles, and refuses disabling/deleting the last active Super Admin. | Compromise of a Super Admin account yields full application control; mitigate via external SSO/MFA (**RR-003**). |
| **AC-5: SSRF & DNS Rebinding to Cloud Metadata** — Attacker submits scan target or webhook URL resolving to `169.254.169.254` or redirecting to `http://127.0.0.1:3000/api/...`, or supplies client-side `allowedHosts` overrides. | `SafeHttpClient` and `RemoteStorageProvider` pin resolved IPs at socket connect, block RFC1918/loopback/link-local/metadata ranges, re-validate every redirect hop, enforce TLS 1.2+, and routers reject client-supplied policy override keys (`400`). | If operators explicitly enable private-network allowlists for internal appliances, misconfigured CIDRs could expose adjacent internal hosts. |
| **AC-6: Local OS User Harvesting SQLite / Backups** — Unprivileged user on a shared Linux host reads `data/sovaeye.sqlite` or backup files. | **SEC-006 (Remediated):** Directory created with `0700`; SQLite DB, WAL, SHM, and local backup/manifest files hardened to `0600`. Integration secrets remain AES-256-GCM encrypted. | Root/privileged host compromise can still read files; mitigate with full-disk encryption and isolated service account (**RR-001**). |
| **AC-7: Stored XSS in Exported HTML Assessment Reports** — Malicious scan target injects `<script>` or `<svg onload=...>` in headers/paths rendered into exported HTML reports. | `renderReportHtml` runs `redactSecretsDeep` + `escapeHtml` on every interpolated field; React SPA uses zero `dangerouslySetInnerHTML` sinks; strict CSP headers active (**SEC-004**). | None confirmed. |
| **AC-8: Audit Log Tampering & Unauthorized Remediation** — Insider alters `audit_events` rows or attempts arbitrary shell execution via Stage 9J remediation API. | SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers block SQL mutation; SHA-256 hash chain detects direct-disk tampering via full verification (`allowCached: false`); Stage 9J allows only 6 allowlisted, explicit-approval local actions with zero shell execution. | Offline attacker with disk write access could rewrite entire chain if logs are not replicated off-host; forward audit events to external SIEM/WORM storage. |
