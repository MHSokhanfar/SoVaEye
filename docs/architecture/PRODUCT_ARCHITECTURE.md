# SoVaEye Product Architecture

**Product:** SoVaEye (`v1.0.0`)  
**Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`

---

## 1. High-Level System Architecture

```text
+-----------------------------------------------------------------------------+
|                        Enterprise Reverse Proxy (TLS)                       |
+--------------------------------------+--------------------------------------+
                                       | HTTPS -> HTTP (X-Forwarded-Proto)
                                       v
+-----------------------------------------------------------------------------+
|                     SoVaEye Single-Node Server (Node 22+)                   |
|                                                                             |
|  +------------------------------+    +-----------------------------------+  |
|  | React 19 + Tailwind v4 SPA   |    | Express REST API & Security Layer |  |
|  | (Built via Vite into dist/)  |<-->| CSP/HSTS · HttpOnly Cookie · CSRF |  |
|  | Light/Dark Enterprise UI     |    | 83-Permission Fail-Closed RBAC    |  |
|  +------------------------------+    +-----------------+-----------------+  |
|                                                        |                    |
|  +-----------------------------------------------------+-----------------+  |
|  |                     Core Domain & Operational Engines                 |  |
|  |  - Web/API Scanners (19) & Enterprise Assessment Modules (60)         |  |
|  |  - Base Infrastructure Adapters (11, read-only + offline ingestion)   |  |
|  |  - Offline Simulation Lab (synthetic fixtures, zero egress)           |  |
|  |  - SecretVault (AES-256-GCM envelope encryption via env master key)   |  |
|  |  - Audit Hash-Chain & Continuous Compliance Engine (50 controls)      |  |
|  |  - Self-Health Diagnostics, Security Posture & Performance Telemetry  |  |
|  |  - Transactional Online Backup, Retention & Off-Site S3 DR            |  |
|  +-----------------------------------------------------+-----------------+  |
|                                                        |                    |
|  +------------------------------+    +-----------------+-----------------+  |
|  | Coordinated Background Loops |    | Embedded SQLite (WAL Mode)        |  |
|  | - Webhook Delivery Engine    |<-->| Parameterized queries (node:sqlite)| |
|  | - Backup & Retention Worker  |    | Busy-timeout + atomic checkpoints |  |
|  | - Health & Metrics Collectors|    +-----------------------------------+  |
|  +---------------+--------------+                                           |
+------------------|----------------------------------------------------------+
                   | Fail-Closed Allowlists + IP-Pinned TLS (rejectUnauthorized=true)
                   v
    [ Approved Outbound Targets: Slack · Splunk HEC/ES · HTTPS Webhooks · S3 · AI ]
```

---

## 2. Repository Structure

| Path | Role |
| :--- | :--- |
| `server.ts` | Main Express server entry point, security headers, API route registration, and graceful lifecycle orchestration. |
| `src/components/` | React 19 UI workspaces (`AppShell`, `DashboardView`, `AdministrationView`, `IntegrationsView`, `InfrastructureView`, `FindingsView`, `ReportsView`, `SimulationLabView`, `auth/`). |
| `src/iam/` | Enterprise IAM, salted `scrypt-v1` password hashing, session/CSRF management, progressive lockout, and 83-permission RBAC engine. |
| `src/scanners/` & `src/modules/` | 19 non-destructive Web & API scanners and 60 enterprise assessment modules. |
| `src/infrastructure/` | 11 base infrastructure adapters, read-only transport primitives, and offline ingestion parsers. |
| `src/delivery/` & `src/integrations/` | Durable SQLite Webhook Delivery Engine, Slack Incoming Webhooks, Splunk HEC (`useACK=0`), and Splunk ES safeguards. |
| `src/ai/` | Multi-provider AI runtime and AES-256-GCM SecretVault integration. |
| `src/ops/` | Online backup/restore, off-site S3 DR, operational monitoring, alerts, audit/compliance, installation readiness, reliability, performance telemetry, self-health diagnostics, and security posture services. |
| `src/db/` | Embedded SQLite WAL connection management, schema migrations, and transactional wrappers. |
| `public/brand/` & `public/favicon.svg` | Official SoVaEye geometric aperture brand mark and light/dark SVG lockups. |
| `docs/` | Administrator, user, security, architecture, brand, and release documentation. |
| `scripts/` | CLI bootstrap and local release hygiene/checksum manifest scripts. |

---

## 3. Trust Boundaries & Data Flows

1. **Browser ↔ Server:** All API traffic requires an authenticated `HttpOnly` session cookie; state-changing calls require a valid per-session CSRF token. Zero secrets or tokens are placed in browser storage.
2. **Server ↔ Embedded SQLite WAL:** Parameterized queries with bounded busy retries. Master encryption key (`SOVAEYE_PROVIDER_SECRET_KEY`) never touches SQLite.
3. **Server ↔ Outbound Targets:** Every outbound assessment, webhook, AI provider, Splunk, and S3 request passes through strict URL/DNS validation, private-IP/metadata blocking (unless explicitly opt-in allowlisted with CIDR constraints), IP-pinned TLS, and strict certificate verification.
4. **Offline Simulation Boundary:** Simulation Lab executes exclusively in memory against bundled synthetic fixtures with zero network egress and zero mutation of live profiles.

---

## 4. Single-Node Capacity Envelope

SoVaEye `1.0.0` is sized for a single dedicated pilot node (2–4 vCPU, 2–4 GB RAM, local SSD):

- Recommended concurrent Web/API assessments: `1`–`3` (`SOVAEYE_MAX_CONCURRENT_ASSESSMENTS=3`)
- Recommended outbound webhook worker concurrency: `2` (`SOVAEYE_DELIVERY_WORKER_CONCURRENCY=2`)
- Target SQLite database size for single-node WAL comfort: `< 2 GB` with active retention policies enabled.
