# SoVaEye — Updated Enterprise Threat Model (Stage 10C / v1.0.1 RC)

> **Last Updated:** 2026-12-19 (Stage 10C)  
> **Target Version:** `SoVaEye v1.0.1` Release Candidate  
> **Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
> **Architecture Scope:** Single-node Node.js/Express application serving React SPA + REST API backed by local SQLite WAL, encrypted SecretVault (`AES-256-GCM`), local/S3 backup replication, and outbound HTTP(S) scanners/integrations.

---

## 1. Security Boundaries & Trust Zones

1. **External Network / Browser Edge:** Untrusted clients and browsers reaching TLS-terminating reverse proxy (Nginx/Envoy/ALB) or direct HTTP in isolated dev environments.
2. **Reverse Proxy Trust Boundary:** Configured explicitly via `SOVAEYE_TRUST_PROXY` and enforced on socket peer address (`isTrustedProxyPeer`) + right-to-left hop parsing (`SEC-10C-001`, `SEC-10C-002`).
3. **Application Process & IAM/RBAC Boundary:** Express server enforcing cookie/Bearer auth, Origin + CSRF token validation, 83-permission RBAC, and sanitized JSON error responses.
4. **Outbound Egress & Integration Boundary:** `SafeHttpClient` + `ssrfGuard` enforcing private/loopback/metadata IP denial, DNS-to-IP socket pinning, redirect re-validation, and `rejectUnauthorized: true`.
5. **Host Filesystem & SQLite WAL Boundary:** Local OS user isolation with `0700` directories and `0600` database, WAL, SHM, and backup files (`SEC-006`, `SEC-10C-005`).
6. **Off-Site Backup / DR Storage Boundary:** Local snapshots and optional S3-compatible off-site replication carrying SQLite backups and SecretVault-encrypted credentials.

---

## 2. Threat Actor Analysis Matrix (8 Threat Actors)

### Actor 1: Unauthenticated Remote Attacker

| Attribute | Assessment |
|---|---|
| **Preconditions** | Network reachability to SoVaEye's HTTPS reverse proxy or exposed application port; no valid credentials or session cookies. |
| **Affected Assets** | Login/bootstrap endpoints, `/api/health`, `/api/ready`, static SPA assets, public error responses, application availability (CPU/memory). |
| **Security Boundary Crossed** | External Network → Reverse Proxy / Express HTTP Edge. |
| **Existing Controls** | Default-deny RBAC (`401`) across all operational/admin APIs; `scrypt-v1` password hashing + DB-persisted account lockouts; bounded in-memory per-IP login rate limiter (`SEC-10C-004`); fail-closed `SOVAEYE_TRUST_PROXY` peer verification and right-to-left `X-Forwarded-For` extraction (`SEC-10C-001`, `SEC-10C-002`); bootstrap endpoint permanently locked (`409`) once Super Admin exists (`SEC-10B-002`); strict CSP, `X-Frame-Options`, `CORP`, sanitized global error handler (`SEC-002`); query-string credential rejection (`SEC-005`). |
| **Residual Risk** | **Low–Medium.** Per-IP burst rate-limit counters reside in memory and reset on process restart (`RR-005`); no built-in distributed WAF or volumetric DDoS protection; credential stuffing against weak operator passwords remains possible if MFA is not enforced at an upstream identity proxy (`RR-003`). |
| **Recommended Mitigation** | Enforce reverse-proxy/WAF rate limiting on `/api/auth/*`, restrict direct access to port 3000 via host firewall, place behind enterprise VPN or SSO/MFA identity-aware proxy, and remove `SOVAEYE_BOOTSTRAP_TOKEN` immediately after initial setup. |

---

### Actor 2: Authenticated Low-Privilege User (e.g., `viewer` / Read-Only Analyst)

| Attribute | Assessment |
|---|---|
| **Preconditions** | Holds valid credentials or an active authenticated session assigned a non-administrative role (e.g., `viewer` or scoped analyst). |
| **Affected Assets** | Administrative IAM endpoints, backup/restore workflows, SecretVault credentials, webhook/SIEM/AI provider configs, other users' sessions, internal network targets via scanners, host filesystem via source explorer. |
| **Security Boundary Crossed** | Authenticated Session → RBAC Enforcement Layer, Outbound Egress Guard, Source Path Guard. |
| **Existing Controls** | Server-side enforcement of 83 granular RBAC permissions on every route; IDOR prevention blocking cross-user session revocation; delegated role-escalation checks preventing `super_admin` assignment or self-role elevation; `SafeHttpClient` + `ssrfGuard` blocking loopback, RFC1918, link-local, and cloud metadata IPs with IP-pinned sockets and redirect re-validation; canonical `realpathSync` + `lstatSync` symlink rejection on source routes (`SEC-003`, `SEC-10C-005`); CSRF Origin + `X-CSRF-Token` validation across state-changing routes including legacy logout (`SEC-10C-003`). |
| **Residual Risk** | **Low.** Users granted assessment-execution permissions can trigger outbound HTTP(S) requests to public domains or explicitly allowlisted targets; read-only users with visibility into findings may export authorized reports. |
| **Recommended Mitigation** | Apply strict least-privilege role assignment, periodically audit custom roles and active sessions, configure strict egress allowlists, and monitor `audit_events` for repeated `403` authorization denials. |

---

### Actor 3: Malicious Administrator (`super_admin` or Delegated Admin)

| Attribute | Assessment |
|---|---|
| **Preconditions** | Legitimate or hijacked high-privilege administrative credentials with IAM, integration, backup, or operational control permissions. |
| **Affected Assets** | All user accounts and roles, audit log integrity, backup/restore state, integration secrets, webhook/SIEM destinations, and self-health remediation actions. |
| **Security Boundary Crossed** | Administrative Control Plane → Application Integrity, Audit Trail, and Operational Continuity. |
| **Existing Controls** | Tamper-evident SHA-256 hash-chained `audit_events` table protected by SQLite `BEFORE UPDATE` and `BEFORE DELETE` immutability triggers; exact IAM username attribution on all admin, reliability, backup, and remediation actions (`SEC-007`); Stage 9J self-health remediation restricted to a strict safe allowlist requiring explicit approval (no arbitrary shell execution); SecretVault plaintext values are never returned in API list/read responses; no remote SQL execution or arbitrary filesystem write endpoints. |
| **Residual Risk** | **Medium.** A malicious Super Admin cannot edit audit rows via the API, but could disable external SIEM forwarding, create backdoor accounts, trigger disruptive restores, or—if also granted OS shell access—modify the local SQLite database file directly (breaking the hash chain, which is detectable on verification). |
| **Recommended Mitigation** | Ship audit logs continuously to an external append-only SIEM (Splunk HEC/ES or Webhook sink), separate OS/host administration from SoVaEye Super Admin roles, enforce dual-control change review for backup restores and role edits, and require external SSO + MFA for admin access. |

---

### Actor 4: Compromised Integration Credential (AI Provider, Slack, Splunk HEC/ES, Webhook Secret, S3 Key)

| Attribute | Assessment |
|---|---|
| **Preconditions** | Leakage or compromise of a third-party API token, webhook HMAC signing secret, Splunk HEC token, or S3 off-site DR credential used by SoVaEye. |
| **Affected Assets** | External AI providers (billing/abuse), Slack channels (spoofed alerts), Splunk indexes (forged telemetry/notable events), off-site S3 backup buckets, and confidentiality of alert payloads. |
| **Security Boundary Crossed** | External Integration Endpoint ↔ SoVaEye SecretVault / Outbound Clients. |
| **Existing Controls** | All stored integration secrets are encrypted at rest with AES-256-GCM (`SecretVault`) using per-record 96-bit IVs and AAD binding (`purpose`, `recordId`); secrets are redacted from logs, UI responses, health diagnostics, and error payloads; key rotation supported via `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`; outbound clients enforce TLS certificate validation (`rejectUnauthorized: true`) and fail-closed host allowlisting. |
| **Residual Risk** | **Medium.** Compromise of an external token allows abuse of the *external* service until rotated (e.g., reading S3 backups if the S3 key has `GetObject` rights, or injecting forged events into Splunk). SoVaEye cannot revoke third-party credentials autonomously. |
| **Recommended Mitigation** | Scope external credentials to strict least privilege (e.g., write-only `PutObject` on S3 DR buckets where feasible, index-scoped Splunk HEC tokens), rotate compromised tokens immediately in both the vendor portal and SoVaEye, and enable vendor-side audit alerting. |

---

### Actor 5: Malicious or Compromised Reverse Proxy

| Attribute | Assessment |
|---|---|
| **Preconditions** | Attacker compromises or misconfigures the upstream TLS-terminating reverse proxy positioned in front of SoVaEye, or reaches port 3000 directly from an IP within `SOVAEYE_TRUST_PROXY`. |
| **Affected Assets** | User credentials in transit, session cookies, CSRF `Origin` validation, client IP attribution (`X-Forwarded-For`), HTTPS scheme detection (`X-Forwarded-Proto`), and HSTS behavior. |
| **Security Boundary Crossed** | Reverse Proxy Trust Boundary → Express Middleware (`rbacMiddleware.ts`, `httpSecurityMiddleware.ts`). |
| **Existing Controls** | Fail-closed proxy trust parsing (`SEC-10C-001`) rejects invalid/overbroad configs; socket peer validation (`isTrustedProxyPeer`) ensures headers are ignored from untrusted peers; right-to-left hop parsing (`SEC-10C-002`) defeats client-prepended header spoofing when the proxy is honest; `SOVAEYE_ALLOWED_ORIGINS` strictly constrains valid browser origins; HSTS only emits when TLS is confirmed (`SEC-10B-001`). |
| **Residual Risk** | **High if the trusted proxy itself is compromised.** Any TLS-terminating proxy sees plaintext HTTP payloads, cookies, and login bodies in transit and is authoritative for forwarded headers by architectural necessity. |
| **Recommended Mitigation** | Harden and patch the reverse proxy host, restrict direct connectivity to SoVaEye port 3000 to the exact proxy IP/loopback (`SOVAEYE_TRUST_PROXY=loopback` or explicit single-host IP/CIDR), strip untrusted client `X-Forwarded-*` headers at the proxy edge, and configure explicit `SOVAEYE_ALLOWED_ORIGINS`. |

---

### Actor 6: Local Filesystem Attacker (Unprivileged Local OS User on the Host)

| Attribute | Assessment |
|---|---|
| **Preconditions** | Non-root shell or local process execution on the same Linux host running SoVaEye, under a different OS UID than the dedicated `sovaeye` service account. |
| **Affected Assets** | SQLite database (`data/*.sqlite`, `-wal`, `-shm`), local backups (`data/backups/*`), `.env` secrets (`SOVAEYE_PROVIDER_SECRET_KEY`, `SOVAEYE_BOOTSTRAP_TOKEN`), release staging files. |
| **Security Boundary Crossed** | Host OS DAC / POSIX File Permissions → Application Data & Secret Files. |
| **Existing Controls** | Application enforces owner-only `0700` directory modes and `0600` file modes on database files, WAL/SHM sidecars, created backups (`SEC-006`), and restored SQLite targets, staging files, and rollback snapshots (`SEC-10C-005`); deployment runbooks mandate a dedicated non-login `sovaeye` service user and `0600` `.env` ownership; source explorer rejects symlinks (`SEC-003`, `SEC-10C-005`). |
| **Residual Risk** | **Low (with proper host hardening); High if host root is compromised.** Embedded SQLite WAL is not full-database encrypted (SQLCipher) (`RR-001`), so a `root` user or anyone sharing the `sovaeye` UID can read operational tables and `.env` keys. |
| **Recommended Mitigation** | Run SoVaEye under an isolated dedicated OS service account, restrict `.env` and `data/` to `0600`/`0700`, mount `data/` on encrypted host storage (LUKS/dm-crypt or KMS-encrypted cloud volume), and harden OS privilege-escalation surfaces. |

---

### Actor 7: Compromised Application Process (RCE or Dependency Compromise Inside Node.js)

| Attribute | Assessment |
|---|---|
| **Preconditions** | Attacker achieves arbitrary JavaScript execution inside the Node.js runtime via an unpatched dependency vulnerability or future code defect. |
| **Affected Assets** | `process.env` secrets (`SOVAEYE_PROVIDER_SECRET_KEY`), full SQLite read/write access, active session records, outbound network access, local filesystem accessible to the `sovaeye` UID. |
| **Security Boundary Crossed** | Node.js Runtime Sandbox → Host OS, SecretVault Key Material, Local Database, and Network. |
| **Existing Controls** | Zero known vulnerabilities in `bun audit` across 334 packages; verified CycloneDX 1.5 SBOM with SHA-512 lockfile digests; no `eval`/`new Function` execution of user input; parameterized SQL queries; strict CSP limiting browser-side pivot; graceful shutdown and operational health telemetry. |
| **Residual Risk** | **High (inherent to single-process Node.js architectures).** Once code executes inside the Node.js process, it can read `SOVAEYE_PROVIDER_SECRET_KEY` from `process.env` and decrypt SecretVault rows or tamper with the local SQLite database. |
| **Recommended Mitigation** | Run the Node.js service with OS-level containment (dedicated unprivileged user, `systemd` sandboxing directives such as `NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateTmp=true`, egress firewalling), monitor dependency advisories against `sovaeye-1.0.1.cdx.json`, and replicate immutable audit logs off-host. |

---

### Actor 8: Backup Storage Compromise (Local Backup Volume or Off-Site S3 Bucket)

| Attribute | Assessment |
|---|---|
| **Preconditions** | Unauthorized read or write access to local backup directory or off-site S3-compatible DR bucket. |
| **Affected Assets** | Historical SQLite database snapshots (user metadata, `scrypt` password hashes, assessment findings, audit history, encrypted SecretVault blobs) and restore integrity (poisoned backup injection). |
| **Security Boundary Crossed** | Backup Storage → Confidentiality of Historical Data & Integrity of Restore Pipeline. |
| **Existing Controls** | Integration secrets inside SQLite backups remain AES-256-GCM encrypted under `SOVAEYE_PROVIDER_SECRET_KEY` (which is NOT stored inside the backup artifact); local backups enforce `0600` POSIX permissions (`SEC-006`, `SEC-10C-005`); backup artifacts carry SHA-256 checksum manifests validated prior to restore; restore workflow creates an automatic pre-restore safety snapshot (`0600`) and validates SQLite integrity (`PRAGMA integrity_check`) before cutover. |
| **Residual Risk** | **Medium.** Non-secret operational tables (assessment findings, usernames, `scrypt` hashes, audit events) inside unencrypted SQLite backups are readable if the backup volume/bucket lacks storage-layer encryption (`RR-001`). A write-capable attacker with bucket access could replace both a backup file and its manifest unless S3 Object Lock / immutability is enabled. |
| **Recommended Mitigation** | Enforce server-side KMS encryption (SSE-KMS) and S3 Object Lock (WORM/retention) on off-site DR buckets, store `SOVAEYE_PROVIDER_SECRET_KEY` strictly separate from backup storage (e.g., enterprise secret manager), restrict S3 IAM policies to least privilege, and verify checksums out-of-band before disaster recovery restores. |
