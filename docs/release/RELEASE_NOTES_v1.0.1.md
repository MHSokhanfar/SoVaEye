# SoVaEye Release Notes — v1.0.1

**Release Version:** `1.0.1` (Local Unsigned Release Candidate — Not Yet Published Externally)  
**Product Owner & Author:** Mohammad Hossein Sokhanfar (`@MHSokhanfar`)  
**License:** MIT License (`LICENSE`, `THIRD_PARTY_NOTICES.md`)  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`

---

## Summary of Changes Since v1.0.0

### Security & Operational Hardening
- **Conditional HSTS & Multi-Hop Proxy Hardening (`SEC-10B-001`, `SEC-10C-001`, `SEC-10C-002`):** `Strict-Transport-Security` is emitted only on direct TLS connections or verified trusted-proxy connections using right-to-left hop parsing on `X-Forwarded-*` headers.
- **Bootstrap Token Lifecycle (`SEC-10B-002`):** `SOVAEYE_BOOTSTRAP_TOKEN` can be safely removed after initial Super Admin onboarding completes, while uninitialized databases continue to fail closed.
- **Legacy Logout CSRF Enforcement (`SEC-10C-003`):** `POST /api/infrastructure/auth/logout` enforces authentication, `Origin`, and `X-CSRF-Token`.
- **Export Cache & Content-Type Hardening (`SEC-10E-001`):** Sensitive report, findings, and audit export endpoints emit `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
- **Rate-Limit, Correlation ID & Restore Hardening (`SEC-10C-004`, `SEC-10C-005`):** Bounded in-memory rate-limit map, sanitized correlation IDs, owner-only `0700`/`0600` POSIX restore permissions, and explicit symlink skipping.

### Capabilities Added in v1.0.1
- **Standards-Based Report & Findings Exporters (6 Formats):** Added OASIS **SARIF 2.1.0**, OWASP formula-injection hardened **CSV**, and GitHub-Flavored **Markdown** alongside HTML, PDF, and JSON across `/api/reports/export`, `/api/findings/export`, and `/api/simulation/runs/:id/export`.
- **Persistent Findings Triage Workflow (SQLite Schema v18):** Added `finding_triage_states` table, `FindingsTriageService`, RBAC-protected `GET/PUT /api/findings/triage`, automatic secret redaction on notes/assignees, SHA-256 hash-chained audit logging, and live triage workflow in the Findings UI.
- **Open-Source Community & CI/CD Suite:** Added root community policies (`CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `SUPPORT.md`, `ROADMAP.md`), `.github/` templates, `CODEOWNERS` (`@MHSokhanfar`), `dependabot.yml`, and least-privilege 40-char SHA-pinned GitHub Actions workflows.

---

## Verified Local Baseline (`v1.0.1`)

- **Automated Tests:** `649 / 649` passing (`113` suites, `0` failures).
- **Dependency Audit:** `0` known vulnerabilities across `334` resolved packages (`bun audit`).
- **SBOM:** CycloneDX 1.5 JSON (`docs/release/sovaeye-1.0.1.cdx.json`, `261` components, `258` SHA-512 hashes, `0` undeclared licenses).
- **Latest Staged Release Candidate (`release/v1.0.1-rc4/`):**
  - `sovaeye-1.0.1.tar.gz` — SHA-256: `f7df5179edbb0f6bcc515df96ec458c940dac7560e10855743f2ed230d49f064` (`782` verified inner files, zero `metadata.json`).
  - `sovaeye-1.0.1.cdx.json` — SHA-256: `06b0c702979dcb474daf101015f3f2864682e79fbf8e4e5e824d8be797d27153`.

---

## Explicit Limitations & Unvalidated Boundaries

1. **Single-Node Architecture Only:** Embedded SQLite WAL on local POSIX storage. **No HA, no clustering, and no external PostgreSQL backend** in `v1.0.1`.
2. **External Commercial Vendor Validation (`0/11`):** All 11 base infrastructure adapters are verified via local unit/mock tests and offline fixtures; **0/11** have been validated against live commercial vendor appliances.
3. **Platform Validation Scope:** Validated on **Debian GNU/Linux 12 (bookworm)** with **Node.js 22.x** and live **Nginx TLS 1.2/1.3**. **Ubuntu 22.04/24.04 LTS**, **AlmaLinux 9**, native **`systemd`/`journald`**, **Apache `httpd`**, and **live external S3** (AWS S3/MinIO/Ceph/R2) remain `NOT EXECUTED`.
4. **External Security Assurance:** Internally audited and regression-tested; **not** independently penetration-tested or formally certified.
5. **Signing & Publication Status:** Staged release artifacts are **unsigned** and **unpublished**. See [`SIGNING_AND_VERIFICATION_GUIDE.md`](./SIGNING_AND_VERIFICATION_GUIDE.md) and [`docs/launch/GITHUB_RELEASE_v1.0.1.md`](../launch/GITHUB_RELEASE_v1.0.1.md).
