# SoVaEye v1.0.1 — Public Launch Announcements & Community Invitations

> **Attribution:** Created and developed by **Mohammad Hossein Sokhanfar** (`MIT License`).  
> **Staging Notice:** Prepared for maintainer review and manual publication after GitHub launch authorization. No external posts or GitHub publications have been executed.

---

## 1. GitHub Release Announcement (GitHub Discussions — General)

**Title:** Welcome to SoVaEye v1.0.1 — Open-Source Defensive Security Assessment & Governance Platform

Hello everyone,

Today we are opening **SoVaEye v1.0.1** to the cybersecurity and engineering community under the **MIT License**.

### Why SoVaEye Was Created
Security engineering, SOC, and infrastructure teams often end up gluing together ad-hoc scanner scripts, spreadsheets, and disconnected compliance checklists. Those workflows make it hard to enforce role-based access control, keep credentials safely encrypted, separate simulated tests from real observations, or trace how a finding moved from discovery to remediation.

SoVaEye was built to consolidate defensive security posture assessment and operational governance into a single, auditable, self-hosted Node.js application that teams can inspect, run locally, and extend.

### What Is Implemented Today (`v1.0.1`)
- **19 native non-destructive Web & API scanners** with explicit authorization confirmation and SSRF/metadata egress blocks.
- **60 enterprise infrastructure assessment modules** across 8 domains (Linux, Windows, AD/Identity, Cloud/M365, Containers/K8s, Network/Firewall, Storage/Backup, VMware) plus **11 locally tested base adapters**.
- **Persistent Findings Triage Workflow (SQLite Schema v18)** with RBAC permissions, owner assignment, automatic secret redaction on notes, and hash-chained audit logs.
- **Six Report & Findings Exporters:** OASIS **SARIF 2.1.0**, OWASP formula-injection hardened **CSV**, **Markdown**, sanitized **HTML**, **PDF**, and **JSON**.
- **Enterprise IAM & Governance:** 83 granular permissions across 7 system roles, salted `scrypt-v1` authentication, CSRF + Origin protection, 50 compliance controls, SHA-256 hash-chained audit logging, offline Simulation Lab, online SQLite WAL backup/restore, and Self-Health diagnostics.
- **Extensible Architecture:** Modular registries for scanners, enterprise assessment modules, compliance controls, infrastructure adapters, and CycloneDX 1.5 SBOM / SHA-256 release verification.

### What Remains Incomplete (Honest Boundaries)
We want to be completely transparent about where SoVaEye stands today:
- **Deployment classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`. Multi-node HA, clustering, and external PostgreSQL are **not** implemented.
- **Platform validation:** Clean-room deployment, live Nginx TLS 1.2/1.3, backup/restore, and upgrade/rollback have been validated on **Debian 12**. Ubuntu 22.04/24.04 LTS, AlmaLinux 9 (SELinux enforcing), native `systemd`, Apache `httpd`, and live external S3 targets remain unexecuted.
- **Commercial vendor appliances:** **0/11** commercial infrastructure adapters have been validated against live vendor hardware/appliances (all 11 are unit/mock-verified locally).
- **External assurance:** SoVaEye has `649` passing automated tests and `0` known dependency vulnerabilities across `334` packages, but has **not** undergone an independent third-party penetration test or compliance certification.

### How You Can Help
- Test deployment on Ubuntu 22.04/24.04, AlmaLinux 9, `systemd`, Apache `httpd`, or MinIO/S3 and share sanitized results in **Discussions → Deployment and Integration**.
- Validate read-only infrastructure adapters in lab environments.
- Review our security controls, submit bug reports, or help modularize `server.ts` (`ROADMAP.md`).
- Report security issues privately via `SECURITY.md`.

Thank you for checking out SoVaEye — feedback, scrutiny, and pull requests are genuinely welcome.

— **Mohammad Hossein Sokhanfar**

---

## 2. README Launch Introduction (Optional Top-of-README Launch Note)

```markdown
> **Public Open-Source Launch (`v1.0.1`):** SoVaEye is now open-source under the MIT License. We welcome security reviews, Linux/infrastructure validation reports, bug reports, and pull requests. Please review the documented single-node and validation boundaries below before pilot deployment, and report security vulnerabilities privately via [`SECURITY.md`](SECURITY.md).
```

---

## 3. Short LinkedIn Announcement

I am releasing **SoVaEye v1.0.1** as an open-source project under the MIT License.

I built SoVaEye to solve a practical gap I kept seeing in defensive security operations: teams rely on scattered scripts and spreadsheets to track Web/API checks, infrastructure posture, findings triage, and compliance evidence, often without proper RBAC, secret protection, or tamper-evident audit trails.

What is implemented in `v1.0.1` today:
- 19 native non-destructive Web & API security scanners with SSRF/egress guardrails
- 60 enterprise infrastructure assessment modules across 8 domains + offline Simulation Lab
- Persistent Findings Triage workflow (SQLite WAL Schema v18) with secret-redacted notes
- 6 report export formats: OASIS SARIF 2.1.0, formula-safe CSV, Markdown, HTML, PDF, and JSON
- 83-permission RBAC, hash-chained audit logs, 50 compliance controls, online backup/restore, and CycloneDX 1.5 SBOM verification

Just as important—what SoVaEye is NOT yet:
- It is a **single-node Node.js + embedded SQLite WAL** platform (Enterprise Pilot-Ready), not a clustered HA or PostgreSQL system.
- It has been validated on Debian 12 + Nginx TLS, while Ubuntu 22.04/24.04, AlmaLinux 9, native systemd, Apache, live external S3, and 11/11 live commercial vendor appliances still need real-world community/lab validation.
- It has 649 passing automated tests and 0 known dependency vulnerabilities, but has not had an independent third-party pentest or certification.

I am opening the codebase so security engineers, DevSecOps practitioners, and blue-team builders can inspect it, challenge its design, test it in real lab environments, and help shape where it goes next.

Repository & v1.0.1 Release: `<GITHUB_REPO_URL>`
Security Disclosures: See `SECURITY.md`

#Cybersecurity #OpenSource #AppSec #DevSecOps #BlueTeam #InfoSec #SARIF

---

## 4. Community Feedback Invitation (Pinned Discussion / Issue Welcome)

We value candid, evidence-based technical feedback over polite applause. If something in SoVaEye is confusing, fragile, incomplete, or insecure:

1. **Deployment & Environment Reports:** Tried running SoVaEye on Ubuntu 22.04/24.04, AlmaLinux 9, `systemd`, Apache, or behind an enterprise proxy? Share sanitized setup steps and friction points in **Discussions → Deployment and Integration**.
2. **Bug Reports:** File a structured **Bug Report** issue with OS, Node.js version, exact reproduction steps, and sanitized logs (never paste real API keys, tokens, or private target IPs).
3. **Feature & UX Proposals:** Open a topic in **Discussions → Ideas** or submit a **Feature Request** issue explaining the defensive use case and security impact.
4. **Security Vulnerabilities:** Do **not** open a public issue. Report privately using GitHub Private Vulnerability Reporting or email `mhusokhanfar@gmail.com` per [`SECURITY.md`](../../SECURITY.md).

---

## 5. Contribution Invitation

SoVaEye is designed to be extensible without requiring heavy external infrastructure to get started (`Node.js 22+`, zero external DB setup, `649` deterministic tests). High-impact areas for early contributors include:

- **Platform & Infrastructure Validation:** Running the checklists under `docs/pilot/` on Ubuntu LTS, AlmaLinux 9, `systemd`, Apache `httpd`, or MinIO/S3 and contributing verified configurations.
- **Scanner & Module Test Fixtures:** Expanding deterministic edge-case fixtures for Web/API scanners (`src/scanners/`) and enterprise modules (`src/infrastructure/`).
- **Architecture Modularization:** Helping decompose remaining route groups out of `server.ts` into `src/routes/` (`docs/community/technical-debt-register.md`).
- **Live Lab Adapter Verification:** Testing read-only adapters against staging network/security appliances and reporting schema/API deltas.
- **Documentation & Usability:** Improving operator guides, accessibility, and onboarding clarity.

Start with [`CONTRIBUTING.md`](../../CONTRIBUTING.md) and [`docs/development/local-setup.md`](../development/local-setup.md).
