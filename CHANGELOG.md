# Changelog

All notable product releases and changes to **SoVaEye** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.1] — Release Candidate (Security Assurance, Pilot Acceptance & Open-Source Release Engineering)

**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Release Status:** Local, unsigned, unpublished Release Candidate (`release/v1.0.1-rc3/`). Historical `v1.0.0`, `v1.0.1-rc1`, and `v1.0.1-rc2` artifacts remain unmodified.  
**Author:** Mohammad Hossein Sokhanfar

### Added

- **Standards-Based Report & Findings Exporters:** Added OASIS **SARIF 2.1.0** (`application/sarif+json`), OWASP formula-injection hardened **CSV**, and GitHub-Flavored **Markdown** exporters across `POST /api/reports/export`, `POST /api/findings/export`, `POST /api/simulation/runs/:id/export`, and `POST /api/config/validate`.
- **Persistent Findings Triage Workflow (SQLite Schema v18):** Added additive `finding_triage_states` migration (`src/ops/database.ts`), `FindingsTriageService`, RBAC-protected `GET/PUT /api/findings/triage` endpoints (`findings.view` / `findings.update`), secret-redacted remediation notes, hash-chained audit logging, and live triage controls in `FindingsView`.
- **Sanitized Pilot Acceptance Dashboard & API:** Added `GET /api/admin/pilot-readiness` (`Cache-Control: no-store`, RBAC-enforced, zero secret or host-path exposure) and **Administration → Pilot Acceptance** UI accurately distinguishing 5 integration validation tiers and `0/11` live commercial vendor status.
- **Open-Source Community & CI/CD Infrastructure:** Added `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `SUPPORT.md`, `ROADMAP.md`, GitHub issue/PR templates, SHA-pinned least-privilege GitHub Actions CI & release-check workflows, public architecture/developer/community docs under `docs/`, and pilot validation evidence under `docs/pilot/`.

### Changed

- **Report Export UX & Error Feedback:** Updated `ReportsView` with a unified `PageHeader`, 6-format export toolbar (`SARIF 2.1.0`, `Safe CSV`, `Markdown`, `HTML`, `PDF`, `JSON`), and explicit success/error feedback banners instead of silent HTTP export failures.
- **Public Documentation Alignment:** Updated `README.md`, architecture guides, and `SelfHealth` diagnostics to reflect verified `v1.0.1` capabilities, honest validation boundaries, and all 6 implemented report exporters.

### Security

- **Export Cache & MIME-Sniffing Hardening:** Enforced `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` across `/api/reports/export`, `/api/findings/export`, `/api/simulation/runs/:id/export`, `/api/audit/export`, and `/api/findings/triage`.
- **CSV Formula Injection Neutralization:** Hardened findings CSV export (`escapeCsvFormulaCell`) against leading `=`, `+`, `-`, `@`, tab, carriage-return, and whitespace-prefixed spreadsheet formula payloads.
- **Conditional HSTS Only Behind Explicitly Trusted Proxies (`SEC-10B-001` / `OPS-10B-01`):** Prevented `Strict-Transport-Security` header emission on direct plain-HTTP requests when a client spoofs `X-Forwarded-Proto: https` while `SOVAEYE_TRUST_PROXY` is disabled.
- **Bootstrap Token Safe Decommissioning Lifecycle (`SEC-10B-002` / `OPS-10B-02`):** Separated initial bootstrap token requirements from post-bootstrap steady-state startups so operators can safely remove `SOVAEYE_BOOTSTRAP_TOKEN` from production `.env` files once a Super Admin exists, while keeping fail-closed enforcement on unbootstrapped production databases.
- **Fail-Closed Proxy Trust Parsing & Peer Verification (`SEC-10C-001`):** Hardened `parseTrustProxySetting` to fail closed (`false`) on negative, zero, out-of-range, malformed CIDR, or invalid proxy tokens, and verified `req.socket.remoteAddress` against configured proxy peer ranges (`loopback`, `linklocal`, `uniquelocal`, exact IP, IPv4 CIDR) before honoring any `X-Forwarded-*` header.
- **Right-to-Left Proxy Hop Extraction (`SEC-10C-002`):** Resolved `X-Forwarded-Proto`, `X-Forwarded-For`, and `X-Forwarded-Host` from the rightmost trusted proxy hop rather than the leftmost client-controllable value, preventing HSTS spoofing, login rate-limit evasion, and audit IP spoofing across multi-hop proxies.
- **CSRF Protection on Legacy Logout Route (`SEC-10C-003`):** Enforced session authentication, Origin validation, CSRF token checks, and session-cookie clearing on `POST /api/infrastructure/auth/logout`.
- **Bounded Rate-Limit Memory, Env Propagation & Sanitized Health Correlation ID (`SEC-10C-004`):** Bounded per-IP login rate-limiter memory with expiration pruning and hard-cap eviction, propagated `env` consistently across IAM routers, and ensured `/api/admin/health` echoes only sanitized correlation IDs.
- **Restored Database Permissions & Source Tree Symlink Skip (`SEC-10C-005`):** Enforced owner-only `0700`/`0600` POSIX permissions on restored SQLite targets, staging files, and rollback snapshots, and explicitly skipped symlinks when enumerating Python source files.

### Documentation

- Added security assurance deliverables under `docs/security/`, controlled pilot validation reports under `docs/pilot/`, and public developer/architecture/community guides under `docs/architecture/`, `docs/development/`, and `docs/community/`.
- Generated updated CycloneDX 1.5 SBOM (`sovaeye-1.0.1.cdx.json`).

---

## [1.0.0] — Enterprise Pilot-Ready Release Candidate

**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Author:** Mohammad Hossein Sokhanfar

### Added

- **Brand Identity & Enterprise Design System**
  - Introduced the SoVaEye geometric optical-aperture emblem (`public/favicon.svg`, `public/brand/sovaeye-mark.svg`, `public/brand/sovaeye-logo-light.svg`, `public/brand/sovaeye-logo-dark.svg`) and reusable `<SoVaEyeLogo />` component across authentication, desktop sidebar, and mobile drawer.
  - Published [Brand Guidelines](./docs/BRAND_GUIDELINES.md) defining Light/Dark contrast tokens, typography, and iconography standards.
- **Security Assessment & Infrastructure Evaluation**
  - 19 Web & API non-destructive security scanners with SSRF, private-IP, and cloud-metadata egress guards.
  - 60 enterprise assessment modules across 8 infrastructure security domains.
  - 11 base infrastructure adapters (read-only transport and offline ingestion; live external vendor validation currently `0/11`).
  - Strictly offline Simulation Lab using synthetic fixtures isolated from live connection profiles.
  - Executive PDF, JSON, CSV, and ZIP evidence bundle export pipelines.
- **Enterprise IAM, RBAC & Audit Governance**
  - Multi-user authentication with salted `scrypt-v1` password hashing, `HttpOnly` + `SameSite=Lax` session cookies, per-session CSRF tokens, and progressive lockout protection.
  - 83 fine-grained RBAC permissions across built-in and custom enterprise roles.
  - Guided First-Run Setup Wizard and CLI bootstrap script for initial Super Admin provisioning.
  - Tamper-evident hash-chained audit logging with integrity verification and continuous compliance controls (50 controls with evidence snapshots and risk acceptance workflows).
- **Backup, Disaster Recovery & Operational Resilience**
  - Online transactional SQLite WAL backup, preflight validation, and atomic restore coordinator with automatic pre-restore safety snapshots.
  - Scheduled local backups, retention enforcement, and encrypted off-site S3-compatible disaster recovery replication.
  - Graceful lifecycle shutdown (`SIGTERM`/`SIGINT`), coordinated background worker draining, database busy-retry and contention telemetry, and circuit-breaker protection for external integrations.
- **Observability, Self-Health Diagnostics & Performance Engineering**
  - Real-time operational metrics, alert rule routing, and bounded event-loop/database/worker telemetry (`p50`/`p95`/`p99` API latencies, SQLite busy/lock counters, capacity profiles).
  - Centralized Installation & Configuration Readiness diagnostics and SecretVault status monitoring.
  - Self-Health Check engine with root-cause evidence, guided remediation playbooks, and unified Security Posture dashboard.
- **Integrations & Delivery Engine**
  - Durable SQLite-backed HTTPS Webhook Delivery Engine with fail-closed host allowlisting, IP-pinned TLS, bounded exponential retries, and dead-letter recovery.
  - Slack Incoming Webhooks, Splunk HEC (`useACK=0`), and Splunk Enterprise Security integration controls.
  - Encrypted multi-provider AI configuration (AES-256-GCM SecretVault with rotation support).
- **Security Hardening**
  - Strict HTTP security headers (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, conditional `HSTS`).
  - Fail-closed production environment enforcement, IP-pinned DNS/SSRF validation, prototype-pollution and CSV-formula injection neutralization, and symlink-safe archive/backup confinement.
- **Product Documentation & Release Hygiene**
  - Complete user-facing documentation suite in `docs/` (`GETTING_STARTED.md`, `INSTALLATION.md`, `CONFIGURATION.md`, `ADMINISTRATION_GUIDE.md`, `USER_GUIDE.md`, `SECURITY_OVERVIEW.md`, `TROUBLESHOOTING.md`, `UPGRADE_GUIDE.md`, `RELEASE_NOTES.md`, `PRODUCT_ARCHITECTURE.md`, `REPOSITORY_HYGIENE_REPORT.md`).
  - Release hygiene verifier and SHA-256 manifest generator (`scripts/prepare-release-manifest.ts`), MIT `LICENSE`, and `THIRD_PARTY_NOTICES.md`.

### Changed

- Standardized user-facing copy across all administration, health, integration, and security workspaces to remove internal development labels.
- Updated `package.json`, `index.html`, and `.env.example` with consistent SoVaEye product metadata and author attribution.
- Replaced generic outbound AI HTTP User-Agent string with `SoVaEye/1.0.0`.

### Removed

- Removed unreferenced temporary development image assets from `public/assets/`.
