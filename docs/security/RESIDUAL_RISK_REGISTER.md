# SoVaEye Enterprise — Residual Risk Register

> **Last Reviewed:** 2026-12-19 (Stage 10C — `v1.0.1` Release Candidate Assessment)  
> **Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
> **External Vendor Validation Status:** `0/11` live external vendor environments validated.  
> **Assurance Scope:** Internal security assurance assessment (not an independent third-party penetration test).

This register transparently tracks residual risks that remain after Stage 9K, Stage 10B, and Stage 10C hardening due to architectural scope, deployment-environment dependencies, unsigned local release packaging, or absence of external live vendor / third-party testing. None of these items are hidden or overstated as "production-ready" or "certified".

---

## Active Residual Risks

| Risk ID | Severity | Category | Description & Impact | Compensating Controls / Operator Mitigation | Target Future Stage |
|---|---|---|---|---|---|
| **RR-001** | **Medium** | Architectural | **Single-Node Embedded SQLite WAL & Disk-Level Data at Rest:** Operational records (assessments, IAM `scrypt` hashes, audit events) live in a single-host SQLite WAL database without built-in SQLCipher full-DB encryption or external KMS envelope encryption. Integration secrets *are* AES-256-GCM encrypted via SecretVault (`SOVAEYE_PROVIDER_SECRET_KEY`). | Deploy on encrypted host volumes (LUKS/dm-crypt/EBS KMS), enforce `0700`/`0600` owner-only POSIX permissions (now enforced on creation **and** restore via `SEC-006` and `SEC-10C-005`), isolate service user, and run scheduled verified off-site backups with SSE-KMS. | Future HA / PostgreSQL + KMS stage |
| **RR-002** | **Medium** | External Validation | **Zero Live External Vendor Validations (`0/11` Adapters):** All 11 infrastructure adapters and SIEM/webhook integrations are verified against local deterministic fixtures and loopback stubs only; zero live customer vendor appliances have been validated. | Execute supervised staging validation against each target appliance (read-only first) before relying on operational findings or automated alerting in production. | Pilot Staging Validation |
| **RR-003** | **Medium** | Architectural | **Local Authentication Only (No Native OIDC/SAML SSO or MFA):** Enterprise IAM implements strong `scrypt-v1` hashing, lockout, `HttpOnly` sessions, CSRF protection, and 83-permission RBAC, but does not yet provide native TOTP/WebAuthn MFA or federated corporate SSO. | Front SoVaEye behind an enterprise identity-aware proxy (IAP) or corporate VPN enforcing SSO + phishing-resistant MFA, and enforce strong password rotation. | Future Enterprise SSO/MFA stage |
| **RR-004** | **Low** | Configuration-Dependent | **External TLS Termination & Reverse Proxy Trust Boundary:** Node.js listens on HTTP internally; HTTPS encryption, conditional HSTS emission (`SEC-10B-001`), and trusted `X-Forwarded-*` resolution (`SEC-10C-001`, `SEC-10C-002`) depend on properly configuring an upstream TLS reverse proxy plus `APP_URL`, `SOVAEYE_ALLOWED_ORIGINS`, and `SOVAEYE_TRUST_PROXY`. | Terminate TLS 1.2+ at Nginx/Envoy/ALB, restrict port 3000 to proxy-only traffic via host firewall, configure `SOVAEYE_TRUST_PROXY=loopback` or exact proxy IP/CIDR, strip client `X-Forwarded-*` headers at the proxy edge, and set explicit `SOVAEYE_ALLOWED_ORIGINS`. | Operator Deployment Checklist |
| **RR-005** | **Low** | Architectural | **In-Memory Per-IP Auth Rate Limiter Resets on Restart:** Account-level failed-login lockouts persist in SQLite, whereas per-IP burst rate-limit counters reside in bounded process memory (`SEC-10C-004`, max 4,096 buckets) and clear across restarts. | Configure edge rate limiting at the reverse proxy or WAF for `/api/auth/*` endpoints. | Future Distributed / Edge Gateway |
| **RR-006** | **Medium** | Assurance Boundary | **No Independent External Penetration Test or Formal Compliance Certification:** Stages 9K and 10C represent internal defensive code/architecture assurance and local automated regression testing—not an independent third-party penetration test, red-team exercise, or SOC 2 / ISO 27001 / NIST certification. | Engage an independent third-party security assessor prior to broad production rollout or regulated customer certification claims. | Pre-Production Governance |
| **RR-007** | **Low** | Platform Validation | **Untested Target Linux Distributions, Service Managers & Live Cloud DR:** Clean-room deployment and `v1.0.0` → `v1.0.1` upgrade tests ran on Debian 12 Linux without `systemd` PID 1, Apache `httpd`, Ubuntu 22.04/24.04 LTS, AlmaLinux 9, or live external S3 buckets. | Validate the `v1.0.1` release tarball on each target customer OS, `systemd` unit, reverse proxy stack, and staging S3 bucket during enterprise pilot onboarding. | Enterprise Pilot Onboarding |
| **RR-008** | **Low** | Release Distribution | **Unsigned & Unpublished Local Release Candidate (`v1.0.1` RC):** `release/v1.0.1-rc1/` includes deterministic SHA-256 manifests and a CycloneDX 1.5 SBOM, but is not cryptographically signed (GPG/Cosign/Sigstore) or published to an external artifact registry. | Verify SHA-256 checksums over an authenticated internal channel during pilot delivery; adopt cryptographic artifact signing (Cosign/GPG) and provenance attestations before external GA publication. | External GA Release Engineering |

---

## Closed / Mitigated Risks in Stage 10B & Stage 10C

| Historical Finding | Resolution Summary | Verification Evidence |
|---|---|---|
| `SEC-10B-001` / `OPS-10B-01` | Conditional HSTS gated on trusted proxy + verified peer + right-to-left hop parsing (`SEC-10C-001`, `SEC-10C-002`). | `src/ops/stage10b.deploymentOperations.test.ts`, `src/ops/stage10c.securityAssurance.test.ts` |
| `SEC-10B-002` / `OPS-10B-02` | Bootstrap token safe decommissioning after Super Admin creation while preserving unbootstrapped fail-closed enforcement. | 8-scenario lifecycle test + clean-room `v1.0.0` → `v1.0.1` upgrade verification |
| `SEC-10C-001`..`SEC-10C-005` | Fail-closed proxy trust parser & peer enforcement, right-to-left forwarded header extraction, CSRF-protected legacy logout, bounded rate-limit map & sanitized correlation ID, `0700`/`0600` restore permissions & symlink skip. | `src/ops/stage10c.securityAssurance.test.ts` (5/5 test suites passing) |
