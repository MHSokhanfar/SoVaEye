# SoVaEye Configuration Reference

SoVaEye is configured via environment variables (loaded from the process environment or `.env` in local development) and database-persisted operational settings managed through **Administration**.

All environment variables are templated in [`.env.example`](../.env.example). Never commit `.env` files or secret values to version control.

---

## 1. Core Runtime & Persistence

| Variable | Default | Description |
| :--- | :--- | :--- |
| `NODE_ENV` | `development` | Set to `production` for enterprise pilot hosting to enforce strict startup, cookie, and bootstrap guards. |
| `PORT` | `3000` | HTTP listen port for Express + frontend assets. |
| `SOVAEYE_DB_PATH` | `./data/sovaeye.sqlite` | Path to the embedded SQLite WAL database file. Must reside on local POSIX storage. |
| `SOVAEYE_BACKUP_DIR` | `./data/backups` | Confined directory for local online SQLite backups (`0700` permissions enforced). |
| `SOVAEYE_RETENTION_DAYS` | `30` | Retention window in days for completed Web/API assessment records. |

---

## 2. IAM, Bootstrap & Session Security

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SOVAEYE_BOOTSTRAP_TOKEN` | _(unset)_ | Required on `NODE_ENV=production` startup (`>= 16` chars) to authorize first-run Super Admin onboarding. Keep in `0600` env file for `v1.0.0` restarts (bootstrap endpoint permanently locks with `409` once initial Super Admin exists). |
| `SOVAEYE_BOOTSTRAP_ALLOWED_ORIGINS` | _(same host)_ | Optional comma-separated list of permitted `Origin` headers during first-run setup. |
| `SOVAEYE_SESSION_TTL_MINUTES` | `480` | Session lifetime in minutes (`15`–`43200`). |
| `SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS` | `true` | Enforces fail-closed IAM/RBAC authentication across protected APIs. |
| `SOVAEYE_ENABLE_SOURCE_BROWSER` | `false` in prod | Controls read-only `/api/source/*` explorer routes. Disabled by default in production. |

---

## 3. SecretVault & AI Provider Policy

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SOVAEYE_PROVIDER_SECRET_KEY` | _(unset)_ | 32-byte (256-bit) master key (`64` hex chars or `44`-char base64) for AES-256-GCM encryption of stored credentials. Never persisted in SQLite. |
| `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` | _(unset)_ | Optional prior 32-byte key used strictly during zero-downtime key rotation. |
| `SOVAEYE_ALLOW_LAN_OLLAMA` | `false` | Allows RFC1918 LAN targets for local Ollama endpoints when explicitly set to `true`. Default restricts Ollama to loopback. |
| `SOVAEYE_ALLOWED_AI_PROVIDER_HOSTS` | _(unset)_ | Optional comma-separated enterprise AI gateway hostnames permitted for cloud AI providers. |
| `GEMINI_API_KEY` | _(unset)_ | Optional server-side API key for executive summary generation when using Google Gemini. |

---

## 4. Assessment Concurrency & Resource Bounds

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SOVAEYE_MAX_CONCURRENT_ASSESSMENTS` | `3` | Maximum simultaneous Web/API assessment runs (`1`–`20`). |
| `SOVAEYE_ASSESSMENT_TIMEOUT_MS` | `60000` | Overall per-assessment timeout in milliseconds (`5000`–`600000`). |
| `SOVAEYE_MAX_FINDING_EVENTS_PER_ASSESSMENT` | `1000` | Ceiling for operational finding events per assessment (`1`–`10000`). Truncation is explicitly audited. |
| `SOVAEYE_FINDING_EVENT_CHUNK_SIZE` | `25` | Async batch size for emitting operational finding events (`1`–`250`). |

---

## 5. Local Backup Retention & Off-Site S3 Replication

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SOVAEYE_BACKUP_RETENTION_ENABLED` | `true` | Enables retention policy enforcement on local backups. |
| `SOVAEYE_BACKUP_MAX_COUNT` | `20` | Maximum retained local SQLite backup files (`1`–`500`). |
| `SOVAEYE_BACKUP_MAX_AGE_DAYS` | `30` | Maximum age of retained local backups (`1`–`3650`). |
| `SOVAEYE_BACKUP_MAX_TOTAL_BYTES` | `536870912` | Aggregate byte cap for local backup directory (512 MiB default). |
| `SOVAEYE_BACKUP_REMOTE_ENABLED` | `false` | Enables server-side off-site S3-compatible backup replication. |
| `SOVAEYE_BACKUP_S3_ENDPOINT` | _(unset)_ | HTTPS-only S3-compatible endpoint URL. |
| `SOVAEYE_BACKUP_S3_REGION` | `us-east-1` | SigV4 signing region. |
| `SOVAEYE_BACKUP_S3_BUCKET` | _(unset)_ | Target S3 bucket for verified backup snapshots. |
| `SOVAEYE_BACKUP_S3_PREFIX` | `sovaeye-backups` | Object key prefix inside the bucket. |
| `SOVAEYE_BACKUP_S3_FORCE_PATH_STYLE` | `true` | Uses path-style URLs for MinIO/Ceph/R2/local S3 compatibility. |
| `SOVAEYE_BACKUP_S3_ACCESS_KEY_ID` | _(unset)_ | Server-side S3 access key (never exposed to browser or logs). |
| `SOVAEYE_BACKUP_S3_SECRET_ACCESS_KEY` | _(unset)_ | Server-side S3 secret key (never exposed to browser or logs). |
| `SOVAEYE_BACKUP_S3_SESSION_TOKEN` | _(unset)_ | Optional temporary STS token. |
| `SOVAEYE_BACKUP_REMOTE_CA_CERT_PATH` | _(unset)_ | Optional server-managed PEM CA bundle for internal S3 TLS verification. |
| `SOVAEYE_BACKUP_REMOTE_ALLOW_PRIVATE_NETWORK` | `false` | Explicit opt-in for RFC1918 S3 endpoints (requires host and CIDR allowlists). |
| `SOVAEYE_BACKUP_REMOTE_ALLOWED_HOSTS` | _(unset)_ | Approved internal S3 hostnames or suffixes. |
| `SOVAEYE_BACKUP_REMOTE_ALLOWED_CIDRS` | _(unset)_ | Approved RFC1918 IPv4 CIDRs for internal S3 hosts. |
| `SOVAEYE_BACKUP_REMOTE_MAX_TRANSFER_BYTES` | `268435456` | Single-object transfer size limit (256 MiB default). |

---

## 6. Outbound Webhook & Splunk ES Allowlists (Fail-Closed)

All external webhook and Splunk Enterprise Security connections are **denied by default** until explicitly allowlisted:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SOVAEYE_DELIVERY_WORKER_ENABLED` | `true` | Enables the background webhook delivery worker. |
| `SOVAEYE_DELIVERY_WORKER_CONCURRENCY` | `2` | Maximum concurrent outbound webhook requests (`1`–`10`). |
| `SOVAEYE_DELIVERY_ALLOWED_HOSTS` | _(empty — fail-closed)_ | Comma-separated permitted HTTPS hosts (`hooks.example.com` or `.example.com`). |
| `SOVAEYE_DELIVERY_MAX_ATTEMPTS` | `5` | Automatic exponential retry attempts before dead-letter (`1`–`10`). |
| `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` | _(empty — fail-closed)_ | Approved public HTTPS Splunk ES hostnames. |
| `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` | _(empty)_ | Approved on-premises internal Splunk ES hostnames (requires private CIDRs). |
| `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` | _(empty)_ | Approved RFC1918 IPv4 CIDRs for internal Splunk ES endpoints. |
| `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` | `8089,443` | Permitted TCP ports for Splunk ES REST endpoints. |
| `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` | _(unset)_ | Optional PEM CA bundle augmenting Node's default root CAs (`rejectUnauthorized` remains `true`). |

---

## 7. Live Configuration Validation

Use **Administration → Installation & Config** in the web UI (or `GET /api/admin/installation/status`) to inspect active configuration status, secret readiness (without ever exposing plaintext values), and pre-deployment warnings.
