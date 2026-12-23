# SoVaEye v1.0.0 — Known Limitations and Residual Risks

This document provides transparent operational boundaries and residual risk disclosures for enterprise architecture review and customer sign-off.

**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Owner & Developer:** Mohammad Hossein Sokhanfar

---

## 1. Architectural & Functional Limitations

| Area | Current v1.0.0 Scope | Out of Scope / Future Roadmap |
| :--- | :--- | :--- |
| **Deployment Topology** | Single-node Node.js `>= 22` process with embedded SQLite WAL on local POSIX disk. | Active-active / active-passive multi-node HA clustering and horizontal worker scaling. |
| **Database Engine** | Embedded SQLite (`node:sqlite`, WAL mode). Recommended ceiling `< 2 GB` database with active retention. | External PostgreSQL, MySQL, or managed cloud RDBMS backends. |
| **Enterprise Identity** | Built-in multi-user IAM (`scrypt-v1`, `HttpOnly` cookies, CSRF, lockout, 83 RBAC permissions). | External SSO (SAML 2.0, OIDC, LDAP/Active Directory) and hardware MFA / WebAuthn. |
| **External Vendor Validation** | **11/11** base infrastructure adapters implemented, unit-tested, and verified with mock/loopback & offline fixtures. | Live external commercial vendor validation currently stands at **`0/11`**. Customers must pilot read-only adapters cautiously and validate offline ingestion first. |
| **Security Assurance** | Internal defensive security audit + automated regression test suite (`636` tests). | Independent third-party penetration test and formal external certifications (SOC 2, ISO 27001, FedRAMP). |
| **Release Signatures** | Reproducible package builder, CycloneDX 1.5 SBOM, SHA-256 manifests, and GPG/Cosign signing workflow ready. | External cryptographic signing and public GitHub release publication occur only upon authorized external release execution. |

---

## 2. Tracked Residual Risks & Customer Mitigations

| Risk ID | Risk Description | Severity | Customer Mitigation Required |
| :--- | :--- | :---: | :--- |
| **RR-01** | **Single Point of Failure (Single-Node):** Host hardware failure or OS outage makes SoVaEye unavailable until recovered on a replacement host. | Medium | Enable scheduled local backups + off-site S3-compatible replication (`SOVAEYE_BACKUP_REMOTE_ENABLED=true`) and test restore drills per [Backup & Restore Validation](./BACKUP_RESTORE_VALIDATION.md). |
| **RR-02** | **No Built-In Hardware MFA / SSO:** Account security relies on strong password policy, lockout, and network perimeter controls. | Medium | Restrict SoVaEye behind corporate VPN / Zero-Trust access proxy (with corporate SSO/MFA at the edge) and minimize `Super Admin` assignments. |
| **RR-03** | **Unvalidated Live Commercial Vendor Adapters (`0/11`):** Firmware/API differences on real commercial appliances may require adapter tuning. | Medium | Use strictly offline configuration ingestion and Simulation Lab first; test live read-only adapters only against non-production staging appliances with dedicated read-only service accounts. |
| **RR-04** | **SecretVault Key Loss:** Loss of `SOVAEYE_PROVIDER_SECRET_KEY` renders encrypted credentials inside SQLite backups unrecoverable. | High | Store `SOVAEYE_PROVIDER_SECRET_KEY` in an enterprise secret manager with controlled access and backup recovery. |
| **RR-05** | **Dual/Weak-Copyleft Third-Party Notices:** `jszip@3.10.2` is dual-licensed `(MIT OR GPL-3.0-or-later)` and build-time `lightningcss@1.33.0` is `MPL-2.0`. | Low | Elect MIT terms for `jszip`, preserve `THIRD_PARTY_NOTICES.md` and `sovaeye-1.0.0.cdx.json` in all distributions, and avoid modifying `lightningcss` source without adhering to MPL-2.0 file-level disclosure terms. |
| **RR-06** | **Lockfile Ecosystem Alignment:** Repository currently ships `bun.lock` (matching Bun) rather than `package-lock.json` (npm). | Low | Use `bun install --frozen-lockfile` for bit-exact lockfile installs, or generate and audit a pinned `package-lock.json` during internal CI packaging if standardizing strictly on `npm ci`. |
