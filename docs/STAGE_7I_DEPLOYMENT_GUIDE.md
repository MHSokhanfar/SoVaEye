# SoVaEye — Stage 7I Controlled Enterprise Pilot Deployment Guide

## 1. Supported Pilot Topology

SoVaEye is validated for a **single-instance, single-operator controlled pilot deployment** running on Node.js `v22.5+` (verified on `v22.23.5`) behind an enterprise TLS-terminating reverse proxy (e.g., Nginx, Envoy, Caddy, or internal ALB):

```
[Authorized Operator Browser]
            │ HTTPS (TLS 1.2/1.3)
            ▼
[Enterprise Reverse Proxy]  (terminates TLS, restricts source IPs / VPN, enforces HSTS)
            │ HTTP (loopback / private network, port 3000)
            ▼
[SoVaEye Node.js Server (`node server.ts`)]
            │
            ├── Embedded SQLite WAL DB (`SOVAEYE_DB_PATH`, local SSD with 0600 perms)
            └── Verified Online Backups (`SOVAEYE_BACKUP_DIR`, synced off-host)
```

> **Note:** No `Dockerfile`, Kubernetes manifests, or clustered multi-replica deployment topologies are packaged or tested in this release. Do **not** point multiple SoVaEye processes at the same SQLite file on a network filesystem (NFS/SMB).

---

## 2. Prerequisites

- **Runtime:** Node.js `>= 22.5.0` (required for built-in `node:sqlite` `DatabaseSync` and `backup()` API).
- **Build & Run Tooling:** `npm ci` (or `npm install`), `npm run build` (`vite build`), and `npm run start` (`node server.ts`).
- **Filesystem:** Dedicated local directory (e.g., `/var/lib/sovaeye`) owned exclusively by a non-root service account (`chmod 700 /var/lib/sovaeye`).
- **Reverse Proxy:** Must terminate HTTPS, set `X-Forwarded-For` (if desired), enforce network/VPN allowlisting, and disable proxy buffering on `/api/assess/stream` (SSE).

---

## 3. Environment Configuration

Copy `.env.example` or inject environment variables directly through your service manager (e.g., systemd `EnvironmentFile` with `chmod 600`):

| Variable | Required in Production? | Default | Validation / Behavior |
| :--- | :---: | :--- | :--- |
| `NODE_ENV` | **Yes** (`production`) | `development` | Enables fail-fast startup validation, static `dist/` serving, and default production auth/source gates. |
| `PORT` | No | `3000` | Integer `1–65535`. |
| `SOVAEYE_OPERATOR_PASSCODE` | **Yes** (`>= 12` chars) | *(unset)* | Server startup **refuses to boot** in `NODE_ENV=production` if unset or `< 12` characters. |
| `SOVAEYE_DB_PATH` | Recommended | `./data/sovaeye.sqlite` | Cannot be `:memory:` in production. Must reside on local POSIX storage supporting WAL locking. |
| `SOVAEYE_BACKUP_DIR` | Recommended | `./data/backups` | Confined directory where `POST /api/ops/backup` writes verified `.sqlite` + `.manifest.json` backups. |
| `SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS` | No | `true` (prod) / `false` (dev) | Enforces operator Bearer auth on `/api/assess`, `/api/assess/stream`, `/api/reports/export`, `/api/ai/analyze`, and `/api/config/validate`. |
| `SOVAEYE_ENABLE_SOURCE_BROWSER` | No | `false` (prod) / `true` (dev) | Disables `/api/source/*` in production (`403 SOURCE_BROWSER_DISABLED`). Even if explicitly enabled in production, requires operator auth. |
| `SOVAEYE_MAX_CONCURRENT_ASSESSMENTS` | No | `3` | Integer `1–20`. Excess simultaneous requests return `429 TOO_MANY_CONCURRENT_ASSESSMENTS`. |
| `SOVAEYE_ASSESSMENT_TIMEOUT_MS` | No | `60000` | Integer `5000–600000` ms. Enforces overall per-assessment deadline (`504 ASSESSMENT_TIMEOUT`). |
| `SOVAEYE_RETENTION_DAYS` | No | `30` | Integer `1–3650`. Completed assessments expire after this period and are purged on boot. |
| `GEMINI_API_KEY` | Optional | *(unset)* | Server-side only; required only if operators use `/api/ai/analyze`. Never exposed to frontend. |

---

## 4. Build, Startup & Upgrade Procedure

### Initial Build & Verification
```bash
npm ci
npm run build
NODE_ENV=production \
PORT=3000 \
SOVAEYE_DB_PATH=/var/lib/sovaeye/sovaeye.sqlite \
SOVAEYE_BACKUP_DIR=/var/lib/sovaeye/backups \
SOVAEYE_OPERATOR_PASSCODE='<high-entropy-passcode-min-12-chars>' \
npm run start
```

### Startup Behavior
On boot, `createOperationalRuntime()` executes in strict order:
1. Validates environment variables (`validateRuntimeConfig`). Fails fast with exit code 1 on invalid production config.
2. Opens SQLite (`WAL`, `foreign_keys=ON`, `busy_timeout=5000`, `synchronous=FULL`) and runs `PRAGMA quick_check`. Refuses startup if database corruption is detected.
3. Applies pending transactional schema migrations recorded in `schema_migrations`.
4. Transitions any orphaned `queued`/`running` assessments from an abrupt crash to `failed` (`INTERRUPTED_BY_RESTART`).
5. Purges terminal assessments past their `expires_at` retention timestamp (findings cascade; `audit_events` are retained).
6. Records a `server.started` audit event.

### Safe Upgrade Procedure
1. Create a verified backup before upgrading: `POST /api/ops/backup` (authenticated).
2. Copy the `.sqlite` and `.manifest.json` files off-host and confirm the SHA-256 checksum.
3. Stop the running process cleanly with `SIGTERM` (never `SIGKILL` unless hung past 10s).
4. Deploy the new release artifacts and run `npm ci && npm run build`.
5. Start the updated server and verify `GET /api/health` (`200`), `GET /api/ready` (`200`), and `GET /api/ops/diagnostics` (`200` with valid operator token).

---

## 5. Health Checks, Monitoring & Graceful Shutdown

- **Liveness Probe (`GET /api/health`):** Unauthenticated lightweight check returning `{ status: "ok", app: "SoVaEye", version: "1.0.0", uptimeSeconds }`. Use for process liveness checks only.
- **Readiness Probe (`GET /api/ready`):** Unauthenticated check verifying SQLite connectivity (`SELECT 1`), applied migrations, and `!isShuttingDown()`. Returns `200` when ready and `503` during shutdown or database unavailability. Never exposes secrets or OS paths.
- **Operational Diagnostics (`GET /api/ops/diagnostics`):** Requires `Authorization: Bearer <token>`. Returns database schema version & table counts, active/max concurrency, assessment counts by lifecycle state, scanner failure counts, active session count, audit summary, uptime, and memory RSS/heap MB.
- **Audit Log Inspection (`GET /api/audit-events`):** Requires `Authorization: Bearer <token>`. Supports `?action=`, `?outcome=`, `?correlationId=`, `?limit=`, `?offset=`. Read-only (no modify/delete APIs).
- **Graceful Shutdown (`SIGTERM` / `SIGINT`):**
  1. Immediately flips readiness to `false` (`/api/ready` returns `503`, new API requests receive `503 SERVER_SHUTTING_DOWN`).
  2. Stops accepting new TCP connections (`httpServer.close()`).
  3. Cancels and drains active assessments cleanly via `AbortController`.
  4. Persists a `server.shutdown` audit event, runs `PRAGMA wal_checkpoint(TRUNCATE)`, closes SQLite cleanly, and exits `0`.

---

## 6. Related Integration & Configuration Guides

* [Splunk ES 8.x On-Premises Deployment & Runtime Configuration Guide](integrations/SPLUNK_ES_8_ON_PREMISES.md)
* [Splunk ES Environment Variables Reference](configuration/SPLUNK_ES_ENVIRONMENT_VARIABLES.md)
* [Secret Management & Security Model](STAGE_8N1_SECRET_MANAGEMENT_SECURITY.md)

