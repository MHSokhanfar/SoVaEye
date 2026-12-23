# SoVaEye v1.0.0 — Enterprise Customer Handover Package

**Product:** SoVaEye (`v1.0.0`)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**External Vendor Appliance Validation:** `0/11` live commercial vendor environments validated  
**Stage 10A Acceptance Verdict:** **`Enterprise Pilot Acceptance — Passed with Documented Limitations.`**

---

## 1. Release Artifact Inventory (Untouched Stage 9M Baseline)

| Artifact Path | Purpose | Size | Verified SHA-256 Digest |
| :--- | :--- | :---: | :--- |
| `release/sovaeye-1.0.0.tar.gz` | Primary clean customer deployment archive (`724` product files + inner `SHA256SUMS.txt`, pre-built `dist/` frontend) | `4,685,350` bytes | `d0b2d6ee621d6a2a635ada90e22ab16b5f15facd6732d7dccb9c6f2fae8fe68c` |
| `release/sovaeye-1.0.0.cdx.json` | CycloneDX 1.5 SBOM (`261` components, `377` dependency edges, `258` SHA-512 lockfile hashes, `0` audit vulnerabilities) | `304,781` bytes | `b706661a6d4420c5357cf8f93ed3fe8b0637db4c97e44bec76395e450328c2de` |
| `release/SHA256SUMS.txt` | Authoritative top-level SHA-256 checksum manifest for release verification | — | Verified `OK` via `sha256sum -c` |

> **Artifact Signing Notice:** SHA-256 integrity verification is complete. Detached GPG / Cosign signatures must be generated offline by the designated release authority prior to external distribution (`docs/release/RELEASE_SIGNING_AND_VERIFICATION.md`). No temporary or fabricated signing keys were created.

---

## 2. Complete Customer Documentation & Acceptance Index

### A. Stage 10A Independent Acceptance Reports (`docs/acceptance/`)
1. [Platform Compatibility Matrix](./PLATFORM_COMPATIBILITY_MATRIX.md) — Verified Debian 12 clean-room matrix + explicit `NOT TESTED` status for Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, AlmaLinux 9, `systemd`, and TLS proxy.
2. [Independent Deployment Validation Report](./DEPLOYMENT_VALIDATION_REPORT.md) — Baseline integrity audit, clean-room deployment tests, Desktop/Mobile Chromium smoke telemetry, Deployment Security Review, and findings `DEP-001`–`DEP-005`.
3. [IAM & Security Acceptance Report](./IAM_SECURITY_ACCEPTANCE_REPORT.md) — Live verification of all `14` authentication, RBAC, CSRF, lockout, session revocation, audit chain, SecretVault, and security header controls.
4. [Backup, Restore & Operational Recovery Acceptance Report](./BACKUP_RESTORE_ACCEPTANCE_REPORT.md) — Live verification of online SQLite WAL backup, fail-closed corrupted restore rejection, atomic restore, `SIGTERM`, `SIGKILL` WAL crash recovery, and SecretVault key-loss degradation.
5. [Upgrade & Rollback Acceptance Report](./UPGRADE_ROLLBACK_ACCEPTANCE_REPORT.md) — Live in-place upgrade and full app + DB rollback verification plus irreversible migration constraints.
6. [Enterprise Pilot Acceptance Checklist](./PILOT_ACCEPTANCE_CHECKLIST.md) — Consolidated acceptance sign-off checklist distinguishing verified tests from customer pre-go-live checks.

### B. Operational Delivery Guides (`docs/delivery/` & `docs/`)
- [Customer Deployment Guide](../delivery/CUSTOMER_DEPLOYMENT_GUIDE.md) *(updated in Stage 10A for `DEP-001`, `DEP-002`, `DEP-003`, `DEP-005`)*
- [Secure Installation Checklist](../delivery/SECURE_INSTALLATION_CHECKLIST.md) *(updated in Stage 10A for `DEP-002`, `DEP-003`, `DEP-004`)*
- [Post-Installation Verification](../delivery/POST_INSTALLATION_VERIFICATION.md)
- [Backup & Restore Validation](../delivery/BACKUP_RESTORE_VALIDATION.md)
- [Upgrade & Rollback Procedure](../delivery/UPGRADE_AND_ROLLBACK_PROCEDURE.md)
- [Incident & Troubleshooting Guide](../delivery/INCIDENT_AND_TROUBLESHOOTING_GUIDE.md)
- [Administrator Handover Checklist](../delivery/ADMINISTRATOR_HANDOVER_CHECKLIST.md) *(updated in Stage 10A for `DEP-002`)*
- [Known Limitations & Residual Risks](../delivery/KNOWN_LIMITATIONS_AND_RESIDUAL_RISKS.md)
- [Installation Guide](../INSTALLATION.md), [Configuration Reference](../CONFIGURATION.md), [Security Architecture Overview](../SECURITY_OVERVIEW.md), [Licensing & Third-Party Notices](../../THIRD_PARTY_NOTICES.md)

---

## 3. Critical Operational Advisories for v1.0.0 Pilot Deployments

Deployment teams installing `sovaeye-1.0.0.tar.gz` **must** observe the following verified Stage 10A operational advisories (all reflected in the updated repository delivery documentation):

1. **Runtime Launch Command (`DEP-001` / `DEP-005`):** Launch SoVaEye via `/opt/sovaeye/node_modules/.bin/tsx /opt/sovaeye/server.ts` with `KillMode=control-group` in `systemd`, and do **not** install dependencies with `--omit=dev` or `--production` in `v1.0.0`. Direct `node server.ts` fails on extensionless TypeScript imports.
2. **Bootstrap Token Retention in `0600` Env File (`DEP-002`):** Keep `SOVAEYE_BOOTSTRAP_TOKEN` (`>= 16` chars) inside `/etc/sovaeye/sovaeye.env` (`chmod 600`, owned by `sovaeye:sovaeye`) across `v1.0.0` restarts; production startup checks require it. Once the initial Super Admin is provisioned, `/api/auth/bootstrap` is permanently locked in SQLite (`409 Conflict`).
3. **Reverse Proxy Hardening (`DEP-003`):** Configure your TLS 1.2/1.3 reverse proxy to send `X-Forwarded-Proto: https` and inject `X-Frame-Options: DENY` for standalone non-embedded deployments.

---

## 4. Residual Risks & Explicit Scope Boundaries

| Risk / Boundary | Classification | Mitigation / Ownership |
| :--- | :---: | :--- |
| **Target Customer Linux OSes Untested Locally** (Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, AlmaLinux 9, live `systemd`, live TLS proxy) | **Medium** | Customer deployment team executes pre-go-live validation on target pilot host using `CUSTOMER_DEPLOYMENT_GUIDE.md` & `PILOT_ACCEPTANCE_CHECKLIST.md`. |
| **Single-Node SQLite WAL Architecture** | **Architectural** | Accepted for controlled enterprise pilot scope; do not deploy across multiple nodes or NFS/SMB. |
| **No Native SSO / MFA in v1.0.0** | **Architectural** | Restrict access behind corporate VPN/Zero-Trust network perimeter and enforce strong passwords + lockout. |
| **External Commercial Vendor Appliances (`0/11` Live Validated)** | **Disclosed** | Offline Simulation Lab and unit/loopback coverage (`11/11`) are clearly separated from live vendor certification (`0/11`). |
| **No External Penetration Test or Formal Compliance Certification** | **Disclosed** | Internal Stage 9K security audit and Stage 10A clean-room validation completed; external pen-test remains a customer/post-pilot milestone. |
| **Unpackaged Doc Corrections vs Untouched `v1.0.0` Tarball** | **Low** | Stage 9M baseline `release/sovaeye-1.0.0.tar.gz` was preserved untouched; deliver updated `docs/delivery/*` and `docs/acceptance/*` alongside the tarball, and remediate `DEP-001`–`DEP-004` in code for `v1.0.1`. |

---

## 5. Final Enterprise Pilot Acceptance Verdict

**Verdict:** **`Enterprise Pilot Acceptance — Passed with Documented Limitations.`**

- **Basis for Approval:** Untouched Stage 9M release tarball verified (`724/724` SHA-256 checksums, CycloneDX 1.5 SBOM, `0` audit vulnerabilities, `0` dev/secret leaks); `29/29` live API/IAM/recovery/upgrade/rollback tests passed in isolated Debian 12 clean-room (`NODE_ENV=production`); live Chromium desktop (`1440×900`) and mobile (`390×844`) smoke walkthrough passed (`14` views, `0` console/page/5xx errors, `0` horizontal overflows); verified deployment findings (`DEP-001`–`DEP-005`) documented with validated workarounds.
- **Documented Limitations:** Target OS validation on Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, AlmaLinux 9, live `systemd`, live TLS reverse proxy, and live external S3 replication remain `NOT TESTED` in this container and require customer pre-go-live sign-off; live external vendor adapters remain `0/11`; detached release signing remains pending offline release authority execution.
