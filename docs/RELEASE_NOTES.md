# SoVaEye Release Notes — v1.0.0

**Release Version:** `1.0.0` (Local Release Candidate — Not Yet Published Externally)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**License:** MIT License (with Third-Party Notices)  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`

---

## Release Highlights

SoVaEye `1.0.0` brings together the complete defensive assessment platform, multi-user Enterprise IAM/RBAC governance, operational resilience, performance telemetry, self-health diagnostics, security hardening, brand identity, and administrator documentation into a cohesive release-ready package.

### Core Capabilities Included

- **19/19 Web & API Non-Destructive Security Scanners** with explicit authorization confirmation and SSRF/private-IP/metadata egress blocks.
- **60/60 Enterprise Assessment Modules** spanning 8 security domains.
- **11/11 Base Infrastructure Adapters** with read-only transport primitives and offline configuration ingestion (**Live external vendor validation: `0/11`**).
- **Strictly Offline Simulation Lab** powered by synthetic fixtures isolated from real profiles.
- **Enterprise IAM & RBAC:** Multi-user authentication (`scrypt-v1`, `HttpOnly` cookies, CSRF tokens, progressive lockout), First-Run Setup Wizard, and **83 fine-grained permissions**.
- **Tamper-Evident Audit & Continuous Compliance:** Hash-chained audit logging, **50 compliance controls**, evidence snapshots, and risk acceptance governance.
- **Online Backup & Off-Site Disaster Recovery:** Transactional SQLite WAL backups, retention enforcement, off-site S3-compatible replication, and preflight-verified atomic restore.
- **Operational Resilience & Performance Engineering:** Graceful `SIGTERM`/`SIGINT` shutdown, coordinated worker draining, circuit breakers, latency percentiles (`p50`/`p95`/`p99`), event-loop lag, and capacity telemetry.
- **Self-Health Check & Security Posture Dashboard:** Automated internal subsystem diagnostics with evidence-backed guided remediation and unified security hardening posture.
- **Integrations:** Durable SQLite-backed HTTPS Webhook Delivery Engine, Slack Incoming Webhooks, Splunk HEC (`useACK=0`), Splunk ES safeguards, and AES-256-GCM SecretVault for multi-provider AI integrations.
- **Enterprise Brand Identity & Product Documentation:** Official geometric optical-aperture brand assets, polished Light/Dark enterprise UI, and complete operational documentation suite.

---

## Known Limitations & Honest Scope Boundaries

- **Single-Node Architecture Only:** SoVaEye runs on a single Node.js instance backed by embedded SQLite WAL. Multi-node HA clustering and external PostgreSQL/MySQL databases are planned for future major versions.
- **Live Vendor Validation (`0/11`):** Base infrastructure adapters have been tested with automated unit tests and synthetic/offline fixtures, not against live commercial vendor appliances.
- **Authentication Scope:** Enterprise SSO (SAML 2.0 / OIDC / LDAP) and hardware MFA/WebAuthn are not yet included in `1.0.0`.
- **Audit Classification:** Security controls have been verified through internal defensive security auditing and automated regression testing, not an external third-party penetration test or formal compliance certification.
- **Publication Status:** This release package is prepared and verified locally; external GitHub release publication, signed SBOM attestation, and container image publishing remain downstream release operations.
