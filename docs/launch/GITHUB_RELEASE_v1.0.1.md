# SoVaEye v1.0.1 — GitHub Release Notes (Staged Draft)

> **Staging Notice:** This release description is prepared for maintainer review prior to GitHub publication. Artifacts are currently **locally staged, unsigned, and unpublished**.
>
> **Author:** Mohammad Hossein Sokhanfar · **License:** MIT  
> **Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`

---

## Overview

**SoVaEye v1.0.1** is the initial public open-source release of SoVaEye, a self-hosted defensive enterprise security assessment, infrastructure posture, and governance platform built on Node.js 22+ and embedded SQLite WAL.

Compared to the initial `v1.0.0` pilot baseline, `v1.0.1` delivers hardened reverse-proxy and bootstrap security controls, standards-based **OASIS SARIF 2.1.0**, OWASP formula-safe **CSV**, and **Markdown** reporting exporters, a SQLite Schema v18 **Findings Triage Workflow**, and complete open-source community, CI/CD, and supply-chain verification infrastructure.

---

## What's Included in v1.0.1

### New Capabilities
- **Standards-Based Reporting (6 Formats):** Added OASIS **SARIF 2.1.0** (`application/sarif+json` with CWE tags, secret redaction, and simulation provenance), OWASP formula-injection hardened **CSV**, and GitHub-Flavored **Markdown** alongside HTML, PDF, and JSON across `/api/reports/export`, `/api/findings/export`, and `/api/simulation/runs/:id/export`.
- **Persistent Findings Triage Workflow (SQLite Schema v18):** Added `finding_triage_states` table, `FindingsTriageService`, RBAC-enforced `GET /api/findings/triage` (`findings.view`) and `PUT /api/findings/triage` (`findings.update`), automatic secret redaction on triage notes/assignees, SHA-256 hash-chained audit logging, and live triage UI inside the Findings workspace and detail drawer.
- **Core Platform Baseline:** 19 native non-destructive Web & API security scanners, 60 enterprise infrastructure assessment modules across 8 domains, 11 base infrastructure adapters (local unit/mock verified), 83 IAM permissions across 7 system roles, 50 compliance controls, offline Simulation Lab, online SQLite WAL backup/restore, local S3 SigV4 protocol client, Self-Health diagnostics, and Pilot Acceptance dashboard.

### Security & Operational Hardening Since v1.0.0
- **Conditional HSTS & Multi-Hop Proxy Hardening (`SEC-10B-001`, `SEC-10C-001`, `SEC-10C-002`):** `Strict-Transport-Security` is emitted only over direct TLS or verified trusted-proxy connections using right-to-left hop parsing on `X-Forwarded-*` headers.
- **Bootstrap Token Decommissioning (`SEC-10B-002`):** `SOVAEYE_BOOTSTRAP_TOKEN` can now be safely removed from the host environment file after first-run Super Admin setup completes, while uninitialized databases continue to fail closed.
- **Legacy Logout CSRF Protection (`SEC-10C-003`):** `POST /api/infrastructure/auth/logout` now enforces authentication, Origin, and `X-CSRF-Token`.
- **Export Cache & Sniffing Hardening (`SEC-10E-001`):** Sensitive report, findings, and audit export endpoints emit `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
- **Backup Restore & Rate-Limit Hardening (`SEC-10C-004`, `SEC-10C-005`):** Bounded in-memory rate-limit map, sanitized correlation IDs, `0700`/`0600` POSIX restore permissions, and explicit symlink skipping.

---

## Explicit Operational Scope & Known Limitations

Please review these boundaries carefully before deploying SoVaEye:

1. **Single-Node Architecture Only:** Uses embedded SQLite in WAL mode on local POSIX storage. **No high availability (HA), active-active clustering, or external PostgreSQL backend** is implemented in `v1.0.1`.
2. **Not Independently Certified or Externally Penetration-Tested:** Security validation reflects internal code audits and `649` automated regression tests (`0` known vulnerabilities across `334` resolved packages via `bun audit`). It is **not** a substitute for an independent third-party penetration test or compliance certification.
3. **Commercial Infrastructure Vendor Adapters (`0/11` Live Validated):** All 11 base infrastructure adapters are verified locally via unit/mock tests and offline fixtures; **0/11** have been validated against live commercial vendor appliances (Cisco, Palo Alto, Fortinet, Check Point, Juniper, Arista, F5, Splunk ES, Microsoft Defender/Sentinel, CrowdStrike).
4. **Unexecuted External Environments:**
   - **Validated (`PASS`):** Debian GNU/Linux 12 (`bookworm`, x86_64) clean-room deployment, live Nginx TLS 1.2/1.3 reverse proxy, backup/restore, `SIGTERM`/`SIGKILL` recovery, and `v1.0.0` ↔ `v1.0.1` upgrade/rollback.
   - **Not Executed:** Ubuntu Server 22.04 LTS, Ubuntu Server 24.04 LTS, AlmaLinux 9 (SELinux enforcing), native `systemd`/`journald` host reboots, Apache `httpd`, and live external S3 providers (AWS S3, MinIO, Ceph RGW, Cloudflare R2 — Tier 1 local S3 SigV4 protocol simulation passed `16/16`).
5. **Release Signing Status:** Staged release artifacts are **unsigned** in this environment; verify SHA-256 checksums below. See `docs/release/SIGNING_AND_VERIFICATION_GUIDE.md` for maintainer GPG/Cosign signing instructions.
6. **Known Non-Blocking Items:**
   - `server.ts` (~4,700 lines) and `src/ops/database.ts` remain tracked for incremental modularization (`docs/community/technical-debt-register.md`).
   - Production startup uses `./node_modules/.bin/tsx server.ts` (do not pass `--omit=dev` during installation unless pre-transpiled).

---

## Supported Platform Matrix

| Platform / Component | Status | Reference |
| :--- | :--- | :--- |
| Debian GNU/Linux 12 (bookworm), Node.js 22.x | **Validated (`PASS`)** | `docs/acceptance/DEPLOYMENT_VALIDATION_REPORT.md` |
| Nginx TLS 1.2 / 1.3 Reverse Proxy | **Validated (`PASS`)** | `docs/acceptance/REVERSE_PROXY_TLS_ACCEPTANCE.md` |
| Ubuntu Server 22.04 / 24.04 LTS | **Not Executed** | `docs/pilot/linux-platform-validation.md` |
| AlmaLinux 9 (SELinux Enforcing) | **Not Executed** | `docs/pilot/linux-platform-validation.md` |
| Native `systemd` / `journald` | **Not Executed** | `docs/pilot/systemd-validation.md` |
| Apache `httpd` Reverse Proxy | **Not Executed** | `docs/pilot/reverse-proxy-validation.md` |
| Live External S3 (AWS / MinIO / Ceph / R2) | **Not Executed** (Local SigV4 `16/16 PASS`) | `docs/pilot/external-storage-validation.md` |

---

## Release Artifacts & Integrity Verification

### Recommended Public Launch Archive (`release/v1.0.1-rc4/` — Sanitized Stage 10F Package, `metadata.json` Excluded)
- **Archive:** `sovaeye-1.0.1.tar.gz` (`4,829,990` bytes, `782` verified inner files)
  - SHA-256: `f7df5179edbb0f6bcc515df96ec458c940dac7560e10855743f2ed230d49f064`
- **CycloneDX 1.5 SBOM:** `sovaeye-1.0.1.cdx.json` (`304,781` bytes, `261` components, `258` SHA-512 lockfile hashes, `0` undeclared licenses)
  - SHA-256: `06b0c702979dcb474daf101015f3f2864682e79fbf8e4e5e824d8be797d27153`
- **Checksums:** `SHA256SUMS.txt`

### Preserved Stage 10E Candidate Reference (`release/v1.0.1-rc3/` — Untouched)
- **Archive:** `sovaeye-1.0.1.tar.gz` (`4,810,641` bytes, `774` verified inner files)
  - SHA-256: `85a61584d9d123d323844fd1b8e1dfa6eeae8150204766620836b2493afa6802`
- **CycloneDX 1.5 SBOM:** `sovaeye-1.0.1.cdx.json` (`304,781` bytes, `261` components)
  - SHA-256: `436b3b177d1ac5050d5e98c6469e2e38c49fc50e8310c934f8ee6230cf05bccc`

Verify integrity before installing:

```bash
sha256sum -c SHA256SUMS.txt
tar -xzf sovaeye-1.0.1.tar.gz
(cd sovaeye-1.0.1 && sha256sum -c SHA256SUMS.txt)
```

---

## Installation, Upgrade & Rollback Summary

### Fresh Installation (Linux, Node.js 22+)
1. Verify archive checksums and extract into `/opt/sovaeye`.
2. Install dependencies cleanly (`npm install` or `bun install --frozen-lockfile`; do not omit `tsx`).
3. Create an owner-only (`0600`) environment file from `.env.example` with a 32-byte `SOVAEYE_PROVIDER_SECRET_KEY` and one-time `SOVAEYE_BOOTSTRAP_TOKEN` (`>= 16` chars).
4. Start the service (`NODE_ENV=production ./node_modules/.bin/tsx server.ts`) behind a TLS-terminating reverse proxy with `SOVAEYE_TRUST_PROXY=loopback`.
5. Complete First-Run Super Admin onboarding at `/`, then remove `SOVAEYE_BOOTSTRAP_TOKEN` and restart cleanly.

Full guide: [`docs/INSTALLATION.md`](../INSTALLATION.md) and [`docs/delivery/CUSTOMER_DEPLOYMENT_GUIDE.md`](../delivery/CUSTOMER_DEPLOYMENT_GUIDE.md).

### Upgrading from v1.0.0 to v1.0.1
1. Take a verified online SQLite WAL backup (`POST /api/ops/backup`) and record its SHA-256 digest.
2. Stop the `v1.0.0` service gracefully (`SIGTERM`).
3. Extract `v1.0.1` into a sibling release directory, install dependencies, and point the service at the existing SQLite database.
4. Start `v1.0.1`; SQLite Schema v18 (`finding_triage_states`) applies automatically and additively without altering historical data or the audit hash chain.
5. Verify `/api/health`, audit chain integrity, and existing user sessions/findings.

### Rollback to v1.0.0
1. Stop `v1.0.1` (`SIGTERM`).
2. Restore the pre-upgrade `v1.0.0` SQLite backup taken before migration (Schema v17) if reverting across schema versions, and switch the deployment symlink back to `v1.0.0`.
3. Ensure `SOVAEYE_BOOTSTRAP_TOKEN` remains present in the `0600` env file when running `v1.0.0` (`DEP-002`).
4. Start `v1.0.0` and verify `/api/health` and audit log continuity.

Full procedure: [`docs/UPGRADE_GUIDE.md`](../UPGRADE_GUIDE.md) and [`docs/delivery/UPGRADE_AND_ROLLBACK_PROCEDURE.md`](../delivery/UPGRADE_AND_ROLLBACK_PROCEDURE.md).

---

## Security Disclosures & Community Feedback

- **Security vulnerabilities:** Please report privately via [`SECURITY.md`](../../SECURITY.md) — never in public issues.
- **Bug reports & feature requests:** Use the structured GitHub Issue forms.
- **Deployment reports & ideas:** Join GitHub Discussions (`Deployment and Integration`, `Ideas`, `Q&A`).
