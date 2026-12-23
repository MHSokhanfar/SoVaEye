# SoVaEye System Architecture Overview

**Version:** `1.0.1`  
**Topology:** Single-Node Node.js (`>= 22.0.0`) + Embedded SQLite WAL (Schema v18)  
**Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`

---

## High-Level Topology

SoVaEye runs as a self-contained Express + Vite/React application on a single Linux host, typically placed behind a TLS-terminating reverse proxy (Nginx TLS 1.2/1.3 validated; Apache `httpd` documented).

```text
[ Browser / API Client ]
          │ HTTPS (TLS 1.2/1.3)
          ▼
[ Reverse Proxy (Nginx / Apache) ]  ── SOVAEYE_TRUST_PROXY=loopback
          │ HTTP (127.0.0.1:3000)
          ▼
[ SoVaEye Express Server (server.ts) ]
  ├── Security Middleware (CSP, HSTS, Origin/CSRF, Correlation ID, RBAC Guards)
  ├── IAM & Session Engine (src/iam/) — scrypt-v1, 83 permissions, 7 system roles
  ├── Assessment & Scanner Runtime (src/scanners/, src/ops/assessmentManager.ts)
  ├── Enterprise Infrastructure & Offline Simulation (src/infrastructure/)
  ├── Findings Triage & Standards Exporters (SARIF 2.1.0, CSV, MD, HTML, PDF, JSON)
  ├── Compliance, Audit Integrity & Self-Health (src/compliance/, src/ops/health/)
  ├── Outbound Integrations & AI Runtime (src/integrations/, src/ai/, safeHttpClient)
  └── Embedded Persistence (src/ops/database.ts) ──► Local POSIX SQLite WAL (0600)
```

---

## Directory Structure

| Path | Responsibility |
| :--- | :--- |
| `server.ts` | Express application entry point, security headers, route registration, static/Vite mounting, graceful shutdown |
| `src/components/` | React 19 + Tailwind CSS v4 frontend workspaces (`Overview`, `Assessments`, `Findings`, `Reports`, `Administration`, `Integrations`, `Infrastructure`) |
| `src/iam/` | Authentication (`scrypt-v1`), session cookies, CSRF tokens, 83-permission RBAC catalog, middleware guards |
| `src/scanners/` | 19 native Web & API defensive scanners, spec safety, and 6-format report exporters (`reportExport.ts`) |
| `src/infrastructure/` | 60 enterprise assessment modules, 11 base infrastructure adapters, offline bundle validators, and air-gapped Simulation Lab |
| `src/compliance/` | 50 compliance controls, evidence mappings, drift evaluation, risk acceptance, and remediation tracking |
| `src/integrations/` | Durable SQLite Webhook Delivery Engine, Slack Incoming Webhooks, Splunk HEC & Splunk ES safeguards |
| `src/ai/` | AES-256-GCM `ProviderSecretVault` and server-side AI provider runtime |
| `src/network/` | `safeHttpClient.ts` enforcing SSRF, private-IP, cloud-metadata, redirect, and DNS-pinning egress rules |
| `src/ops/` | SQLite WAL database + v1–v18 migrations, hash-chained audit logs, backup/restore/S3 replication, Self-Health, Pilot Acceptance, and Findings Triage |
| `scripts/` | CLI utilities for backup, Super Admin bootstrap, release hygiene, CycloneDX 1.5 SBOM, and reproducible tarball packaging |

---

## Architectural Boundaries

- **Single-Writer Persistence:** SQLite WAL runs locally on POSIX storage (`0600` file permissions). Active-active multi-node clustering and NFS/SMB database mounts are **not** supported in `v1.0.x`.
- **Fail-Closed Egress:** Outbound scanner, webhook, AI, and S3 requests traverse `safeHttpClient` and host allowlists; offline simulation enforces zero network egress.
- **Honest Provenance:** All assessment outputs carry explicit `evidence_origin` (`live_target`, `simulation`, or `offline_import`) and live commercial vendor status remains transparently tracked (`0/11` validated).
