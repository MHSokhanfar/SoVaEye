# SoVaEye Public Roadmap & Release Cadence

This roadmap communicates the current implementation status, future engineering priorities, and release policies for **SoVaEye** transparently. Items are organized by maturity and validation state—without speculative calendar commitments.

**Current Architecture Baseline:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL` (`v1.0.1`). Multi-node high availability and external PostgreSQL are **not** implemented.

---

## 1. Released (`v1.0.0` – `v1.0.1`)

- **Core Defensive Assessment Platform:** 19 native Web & API security scanners, 60 enterprise infrastructure assessment modules across 8 domains, and 11 locally unit/mock-verified base infrastructure adapters.
- **Persistent Findings Triage Workflow (SQLite Schema v18):** `finding_triage_states` persistence (`open`, `in_review`, `remediated`, `accepted_risk`, `false_positive`), owner assignment, secret-redacted remediation notes, RBAC enforcement (`findings.view`/`findings.update`), and hash-chained audit events.
- **Standards-Based Report & Findings Exporters (6 Formats):** OASIS **SARIF 2.1.0**, OWASP formula-injection hardened **CSV**, GitHub-Flavored **Markdown**, sanitized **HTML**, **PDF**, and **JSON** with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
- **Enterprise IAM, RBAC & Governance:** 83 permissions across 7 system roles, salted `scrypt-v1` auth, `HttpOnly` sessions, CSRF + Origin enforcement, First-Run Setup Wizard, safe post-bootstrap `SOVAEYE_BOOTSTRAP_TOKEN` decommissioning, 50 compliance controls, drift detection, and SHA-256 hash-chained audit logs.
- **Operational Resilience & Diagnostics:** Online SQLite WAL backup, preflight + `CONFIRM_RESTORE` atomic restore with `0700`/`0600` POSIX permissions, local S3 SigV4 protocol client (`16/16` simulated), Self-Health diagnostics, and sanitized Pilot Acceptance dashboard.
- **Open-Source Release Engineering:** CycloneDX 1.5 SBOM (`261` components), SHA-256 release manifests, SHA-pinned least-privilege GitHub Actions CI/CD, community templates, and public architecture documentation.

---

## 2. In Progress

- **Public GitHub Launch Preparation (`Stage 10F`):** Final pre-publication security audit, Dependabot/CODEOWNERS/repository configuration checklist, signing readiness, and community activation workflow (awaiting maintainer launch authorization).
- **Server Modularization (`TD-001`):** Incrementally decomposing remaining inline route handlers in `server.ts` into domain Express routers (`src/routes/`) while preserving API contracts and full test coverage.
- **Expanded Deterministic Scanner Fixtures:** Broadening edge-case offline test coverage for GraphQL, JWT, and OpenAPI static posture analyzers.

---

## 3. Planned

- **Assessment Orchestration & Scheduling UX:** Multi-target assessment profiles with concurrency budgeting, pause/resume controls, and historical diff views.
- **Evidence Correlation & Deduplication Engine:** Linking Web/API findings with host, container, and identity configuration findings.
- **Expanded Compliance Framework Mappings:** Additional CIS Benchmarks, NIST SP 800-53 Rev. 5, and ISO/IEC 27001:2022 mappings backed strictly by real evidence IDs.
- **External Identity Federation (OIDC / SAML 2.0):** Optional enterprise SSO mapped cleanly to SoVaEye RBAC roles while retaining local break-glass Super Admin recovery.
- **Maintainer Cryptographic Release Signing:** Enabling offline hardware-backed GPG and/or Sigstore Cosign signatures on published GitHub Releases (`docs/release/SIGNING_AND_VERIFICATION_GUIDE.md`).

---

## 4. Under Consideration

- **External PostgreSQL Backend & Database Abstraction:** Optional PostgreSQL storage engine to support horizontal scaling and active-active HA in future major versions (not currently implemented).
- **Versioned Plugin SDK:** Sandboxed TypeScript SDK for community-maintained read-only scanners and compliance packs.
- **Approval-Gated Ticketing Webhooks:** Optional outbound integrations (Jira, ServiceNow, GitHub Issues) governed by explicit operator approval and egress allowlists.

---

## 5. Blocked by External Validation

The following areas are implemented locally (unit, mock, or protocol-simulated) and require real external environments or third-party engagement before promotion:

- **Live Commercial Infrastructure Vendor Appliances (`0/11` validated):** Read-only staging validation against Cisco, Palo Alto Networks, Fortinet, Check Point, Juniper, Arista, F5 BIG-IP, Splunk ES, Microsoft Defender/Sentinel, and CrowdStrike Falcon.
- **Live External S3 Object Storage:** End-to-end backup replication, checksum verification, and clean-host restore against live AWS S3, MinIO, Ceph RGW, or Cloudflare R2.
- **Cross-Distribution Linux, `systemd` & Apache `httpd` Live Testing:** Clean-room VM verification on Ubuntu Server 22.04 LTS, Ubuntu Server 24.04 LTS, AlmaLinux 9 (SELinux enforcing), native `systemd`/`journald` reboots, and Apache `httpd`.
- **Independent Third-Party Penetration Test & Compliance Certification:** External security assurance prior to declaring broad unrestricted production readiness.

---

## 6. Sustainable Release Cadence & Governance Policy

SoVaEye follows **Semantic Versioning (`MAJOR.MINOR.PATCH`)** with a quality-gated, sustainable release rhythm rather than arbitrary calendar deadlines:

| Release Type | Version Pattern | Trigger & Scope |
| :--- | :--- | :--- |
| **Patch Releases** | `v1.0.x` | Bug fixes, non-breaking security hardenings, dependency security updates, and documentation/packaging fixes. Cut as needed once verified by full CI, tests, and clean-room upgrade checks. |
| **Minor Releases** | `v1.x.0` | Backward-compatible new capabilities (scanners, modules, report formats, additive SQLite migrations, UX enhancements). Cut when a coherent set of roadmap items is complete and fully regression-tested. |
| **Major Releases** | `v2.0.0` | Architectural transitions or breaking API/storage changes (for example, introducing an external PostgreSQL backend or retiring deprecated endpoints). |
| **Security Releases** | Expedited `v1.x.y` | Coordinated privately per [`SECURITY.md`](SECURITY.md) for confirmed `P0` vulnerabilities; shipped with regression tests, updated CycloneDX SBOM, and a GitHub Security Advisory. |

### Breaking Change, Deprecation & Migration Policies

- **Breaking Change Policy:** Public REST APIs, environment variable semantics, and report export schemas remain backward-compatible within a major version (`v1.x`). Breaking changes are reserved for major releases unless an emergency `P0` security fix requires tightening an unsafe default (clearly called out in release notes).
- **Deprecation Policy:** Features, endpoints, or configuration variables scheduled for removal are marked deprecated in `CHANGELOG.md`, `docs/CONFIGURATION.md`, and release notes for at least **one full minor release** before removal.
- **Database Migration Policy:** SQLite schema upgrades within `v1.x` are strictly **additive**, executed transactionally on startup (`src/ops/database.ts`), and must preserve all prior records and the SHA-256 audit hash chain. Every release includes explicit pre-upgrade backup and rollback steps (`docs/UPGRADE_GUIDE.md`).

---

## Influencing the Roadmap

Community validation reports, bug reports, and ideas directly influence prioritization. Share proposals in **GitHub Discussions → Ideas** or open a structured **Feature Request** issue. See [`docs/community/issue-triage.md`](docs/community/issue-triage.md) for how items are triaged and prioritized.
