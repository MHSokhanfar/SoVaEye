<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="public/brand/sovaeye-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="public/brand/sovaeye-logo-light.svg" />
    <img alt="SoVaEye" src="public/brand/sovaeye-logo-light.svg" width="260" />
  </picture>
</p>

<h3 align="center">Open-Source Enterprise Defensive Security Assessment, Infrastructure Posture &amp; Governance Platform</h3>

<p align="center">
  <strong>Created and developed by Mohammad Hossein Sokhanfar</strong><br />
  <code>v1.0.1</code> · Enterprise Pilot-Ready (Single-Node Node.js + Embedded SQLite WAL) · MIT License
</p>

---

## What SoVaEye Does

**SoVaEye** is an authorized, defensive, non-destructive enterprise security assessment and governance platform built for security engineering, SOC, and infrastructure teams. It consolidates Web &amp; API security posture scanning, enterprise infrastructure configuration auditing, offline air-gapped simulation, multi-user IAM/RBAC, persistent findings triage, standards-based reporting (`SARIF 2.1.0`, `CSV`, `Markdown`, `HTML`, `PDF`, `JSON`), continuous compliance tracking, tamper-evident audit logging, online SQLite WAL backups, and self-health diagnostics in a single self-hosted Node.js application.

### Problems It Addresses
- **Fragmented security visibility:** Replaces scattered one-off scanner scripts with a unified, RBAC-governed assessment and evidence platform.
- **Unverifiable or noisy outputs:** Links findings to technical evidence, provenance (`live_target`, `simulation`, `offline_import`), and persistent triage states (`open`, `in_review`, `remediated`, `accepted_risk`, `false_positive`).
- **Operational fragility in self-hosted tools:** Ships with built-in fail-closed production startup checks, AES-256-GCM secret storage, SSRF egress guards, hash-chained audit logs, and atomic backup/restore tooling.

> **Honest Operational & Validation Scope**
> - **Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL` (no multi-node HA or active-active clustering in `v1.0.x`).
> - **Validated Environments:** Clean-room deployment, live Nginx TLS 1.2/1.3 reverse proxy, backup/restore, `SIGTERM`/`SIGKILL` recovery, and upgrade/rollback validated on **Debian GNU/Linux 12 (bookworm)** with **Node.js 22.x**.
> - **Not Yet Independently Executed:** Ubuntu Server 22.04/24.04 LTS, AlmaLinux 9, native `systemd`/`journald` host reboots, Apache `httpd`, live external S3 providers (AWS S3/MinIO/Ceph/R2 — local SigV4 protocol simulation passed `16/16`), and live commercial vendor appliances (**`0/11`** live appliances validated; all 11 adapters are locally unit/mock-verified).
> - **Security Assurance Scope:** Internally audited and verified with automated regression tests (`649` tests passing) and zero reported vulnerabilities across `334` resolved packages. **Not** independently certified or externally penetration-tested.
> - **Release Status:** Prepared locally as unsigned, unpublished Release Candidate (`v1.0.1-rc3`); not yet published externally to GitHub Releases.

---

## Major Capabilities

| Domain | Verified Codebase Scope | Highlights |
| :--- | :--- | :--- |
| **Web & API Security** | **19** native scanners | Non-destructive defensive checks (headers, TLS, CORS, cookies, XSS/SQLi/SSRF/JWT/GraphQL posture) with explicit authorization confirmation and SSRF/private-IP/metadata egress blocks. |
| **Enterprise Modules** | **60** assessment modules | Structured posture evaluations across 8 domains (Linux, Windows, AD/Identity, Cloud/M365, Containers/K8s, Network/Firewall, Storage/Backup, VMware). |
| **Infrastructure Adapters** | **11** base adapters | Read-only transport primitives (HTTPS REST, host-key-verified SSH, LDAPS, WinRM, offline ingestion). **`0/11`** validated against live commercial appliances. |
| **Findings & Triage** | SQLite Schema v18 | Consolidated deduplicated findings view, persistent triage workflow (`open`, `in_review`, `remediated`, `accepted_risk`, `false_positive`) with owner & secret-redacted notes, and hash-chained audit events. |
| **Standards-Based Exports** | **6** report formats | **OASIS SARIF 2.1.0** (`application/sarif+json`), OWASP formula-injection hardened **CSV**, GitHub-Flavored **Markdown**, sanitized **HTML**, **PDF**, and **JSON** (`Cache-Control: no-store`). |
| **Offline Simulation Lab** | Strictly offline | Deterministic assessments over synthetic fixtures isolated from real profiles with zero network egress and mandatory `evidence_origin: simulation` banners. |
| **Enterprise IAM & RBAC** | **83** permissions / **7** roles | Salted `scrypt-v1` password hashing, `HttpOnly` cookies, CSRF + Origin enforcement, progressive lockout, and guided First-Run Setup Wizard. |
| **Compliance & Audit** | **50** controls | SHA-256 hash-chained append-only audit log, continuous compliance evaluation, drift detection, evidence snapshots, and risk acceptance workflows. |
| **Backup, Health & Ops** | Online WAL + Self-Health | Online SQLite WAL backup, preflight + `CONFIRM_RESTORE` atomic restore, local S3 SigV4 replication client, guided Self-Health diagnostics, and sanitized **Pilot Acceptance** dashboard. |
| **Integrations** | Fail-closed egress | Durable SQLite Webhook Delivery Engine, Slack Incoming Webhooks, Splunk HEC (`useACK=0`), Splunk ES safeguards, and AES-256-GCM encrypted AI provider configuration. |

---

## Core Architecture

- **Runtime:** Node.js `>= 22.0.0` (built-in `node:sqlite`, `node:crypto`, `node:https`, `node:test`)
- **Backend:** Express REST API (`server.ts` + modular `src/ops/`, `src/iam/`, `src/scanners/`, `src/infrastructure/`, `src/compliance/`, `src/integrations/`, `src/ai/`) with fail-closed RBAC, hardened HTTP security headers (`CSP`, `X-Frame-Options`, `nosniff`, `Referrer-Policy`, conditional `HSTS`), and graceful shutdown draining
- **Frontend:** React 19 + TypeScript + Tailwind CSS v4 SPA (Light & Dark themes, responsive desktop and mobile navigation)
- **Persistence:** Embedded SQLite in WAL mode (Schema v18, owner-only `0600` POSIX permissions) on local POSIX storage

Detailed engineering documentation lives under [`docs/architecture/`](docs/architecture/overview.md).

---

## Supported Platforms

| Platform / Component | Validation Status | Notes |
| :--- | :--- | :--- |
| **Debian GNU/Linux 12 (bookworm), x86_64** | **Validated (`PASS`)** | Clean-room install, live Nginx TLS 1.2/1.3, backup/restore, `SIGTERM`/`SIGKILL` recovery, performance baseline |
| **Nginx TLS 1.2 / 1.3 Reverse Proxy** | **Validated (`PASS`)** | HTTP `301` redirect, HSTS, `HttpOnly; Secure` cookies, trusted proxy header verification |
| **Ubuntu Server 22.04 / 24.04 LTS** | **Not Executed** | Supported target architecture; host verification checklist in [`docs/pilot/linux-platform-validation.md`](docs/pilot/linux-platform-validation.md) |
| **AlmaLinux 9 (SELinux Enforcing)** | **Not Executed** | Host & SELinux verification checklist in [`docs/pilot/linux-platform-validation.md`](docs/pilot/linux-platform-validation.md) |
| **Native `systemd` / `journald` / Apache `httpd`** | **Not Executed** | Hardened unit & reference configs documented in [`docs/pilot/systemd-validation.md`](docs/pilot/systemd-validation.md) and [`docs/pilot/reverse-proxy-validation.md`](docs/pilot/reverse-proxy-validation.md) |
| **Live External S3 (AWS S3 / MinIO / Ceph / R2)** | **Not Executed** | Tier 1 Local S3 SigV4 protocol simulation passed (`16/16`); live bucket test checklist in [`docs/pilot/external-storage-validation.md`](docs/pilot/external-storage-validation.md) |

---

## Prerequisites & Quick Start

### Prerequisites
- **Node.js `>= 22.0.0`** (uses built-in `node:sqlite`; no external database server required)
- Local POSIX filesystem for SQLite WAL data and backup directories (avoid NFS/SMB mounts for SQLite WAL)

### Local Development Quick Start
```bash
# 1. Clone the repository and install dependencies
npm install

# 2. Copy the zero-secret environment template
cp .env.example .env

# 3. Start SoVaEye (http://localhost:3000)
npm run dev
```

Open `http://localhost:3000` to complete the **First-Run Setup Wizard** and provision your initial **Super Admin** account.

### Production-Style Single-Node Deployment
For pilot or internal production-style hosting (`NODE_ENV=production`, 64-hex `SOVAEYE_PROVIDER_SECRET_KEY`, initial `SOVAEYE_BOOTSTRAP_TOKEN` removed post-bootstrap, `SOVAEYE_TRUST_PROXY=loopback` behind Nginx TLS 1.2/1.3), follow [`docs/INSTALLATION.md`](docs/INSTALLATION.md) and [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md).

---

## Security Model & Known Limitations

- **Authentication & Authorization:** Salted `scrypt-v1` password hashing, `HttpOnly` session cookies, per-session CSRF tokens, Origin enforcement, progressive login lockout, and 83 least-privilege RBAC permissions.
- **Secret Protection:** AES-256-GCM `SecretVault` for AI/integration/S3 credentials; production startup fails closed when `SOVAEYE_PROVIDER_SECRET_KEY` is missing or weak; export and diagnostic endpoints emit `Cache-Control: no-store` and redact embedded secrets.
- **Network & File Safety:** Outbound HTTP requests pass through SSRF/DNS-pinning guards; CSV exports neutralize OWASP formula injection payloads; backup/restore paths enforce directory confinement and `CONFIRM_RESTORE` verification.
- **Known Limitations:** Single-node SQLite WAL topology only (no clustering/HA), `0/11` live commercial vendor appliances validated, no independent third-party penetration test or compliance certification yet. See [`docs/pilot/residual-risks.md`](docs/pilot/residual-risks.md) and [`SECURITY.md`](SECURITY.md).

---

## Product Screenshots

All screenshots are captured from a live running **SoVaEye** instance using non-sensitive local pilot data.

### Main Security Posture Dashboard
![SoVaEye Dashboard](docs/screenshots/02-main-dashboard.png)

| Sign-In & First-Run Onboarding | Self-Health Check & Readiness |
| :---: | :---: |
| ![SoVaEye Sign-In](docs/screenshots/01-login-and-setup.png) | ![SoVaEye System Health](docs/screenshots/03-system-health.png) |

| Security Posture & Hardening Summary | Performance & Capacity Telemetry |
| :---: | :---: |
| ![SoVaEye Security Posture](docs/screenshots/04-security-posture.png) | ![SoVaEye Performance](docs/screenshots/05-performance-capacity.png) |

| Infrastructure Assessment | Consolidated Security Findings |
| :---: | :---: |
| ![SoVaEye Infrastructure Assessment](docs/screenshots/06-infrastructure-assessment.png) | ![SoVaEye Findings](docs/screenshots/07-security-findings.png) |

| Administration — Roles & 83 RBAC Permissions | Integrations & CLI Tooling |
| :---: | :---: |
| ![SoVaEye RBAC](docs/screenshots/08-administration-rbac.png) | ![SoVaEye Integrations](docs/screenshots/09-integrations.png) |

---

## Testing & Verification Commands

```bash
npm run lint              # TypeScript static typecheck (tsc --noEmit)
npm run build             # Production frontend bundle into dist/
npm test                  # Full automated unit, integration, and security regression suite
npm run release:manifest  # Repository hygiene, secret scan, and dist/ SHA-256 verification
npm run release:sbom      # Generate and validate CycloneDX 1.5 SBOM
npm run release:package   # Build and verify reproducible local release tarball & SHA256SUMS
```

See [`docs/development/testing.md`](docs/development/testing.md) for test categories, coverage methodology, and security regression suites.

---

## Contributing, Community & Roadmap

External contributions, bug reports, security research, and real-world environment validation feedback are welcome:

- **Contributing Guide:** [`CONTRIBUTING.md`](CONTRIBUTING.md) & [`docs/development/local-setup.md`](docs/development/local-setup.md)
- **Public Roadmap:** [`ROADMAP.md`](ROADMAP.md)
- **Issue Triage & Release Process:** [`docs/community/issue-triage.md`](docs/community/issue-triage.md) & [`docs/community/release-process.md`](docs/community/release-process.md)
- **Security Vulnerability Reporting:** [`SECURITY.md`](SECURITY.md) *(please do **not** open public issues for exploitable vulnerabilities)*
- **Support & Discussions:** [`SUPPORT.md`](SUPPORT.md)
- **Code of Conduct:** [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)

---

## Documentation Index

| Category | Key Documents |
| :--- | :--- |
| **Operator Guides** | [Getting Started](docs/GETTING_STARTED.md) · [Installation](docs/INSTALLATION.md) · [Configuration](docs/CONFIGURATION.md) · [User Guide](docs/USER_GUIDE.md) · [Administration](docs/ADMINISTRATION_GUIDE.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Upgrade Guide](docs/UPGRADE_GUIDE.md) |
| **Architecture** | [Overview](docs/architecture/overview.md) · [Frontend](docs/architecture/frontend.md) · [Backend](docs/architecture/backend.md) · [Database](docs/architecture/database.md) · [Security Model](docs/architecture/security-model.md) · [Plugin System](docs/architecture/plugin-system.md) · [Scanner Engine](docs/architecture/scanner-engine.md) · [Integration Framework](docs/architecture/integration-framework.md) · [Assessment Lifecycle](docs/architecture/assessment-lifecycle.md) |
| **Pilot & Assurance** | [Pilot Acceptance Package](docs/pilot/README.md) · [Validation Matrix](docs/pilot/validation-matrix.md) · [Security Regression](docs/pilot/security-regression.md) · [Performance Baseline](docs/pilot/performance-baseline.md) · [Residual Risks](docs/pilot/residual-risks.md) |
| **Release & Governance** | [Changelog](CHANGELOG.md) · [Technical Debt Register](docs/community/technical-debt-register.md) · [Open-Source Readiness Report](docs/community/open-source-readiness-report.md) · [Third-Party Notices](THIRD_PARTY_NOTICES.md) |

---

## Author & License

**SoVaEye** is created and developed by **Mohammad Hossein Sokhanfar**.

- Licensed under the [MIT License](LICENSE).
- Open-source dependency attributions are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
