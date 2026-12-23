# SoVaEye Enterprise — Configuration Reference

This reference documents every operational setting recognized by SoVaEye's Stage 9G Configuration Validation Engine (`src/ops/installation/configValidationEngine.ts`), organized by management source and operational domain.

---

## 1. Configuration Management Classifications

| Classification | Controlled By | Applies On | Editable in Browser? |
|---|---|---|---|
| **Environment-Managed** | Host process / systemd / secret manager | Server restart | **No** (read-only status & redacted display) |
| **SecretVault-Managed** | Server env master key + SQLite encrypted blobs | Master key on restart; credentials via authoritative admin tabs | **Master key: No** · Integration credentials via dedicated RBAC tabs |
| **Database-Managed** | SQLite `app_settings` & dedicated config tables | Immediate (no restart required) | **Yes** via authoritative tabs (Platform Config, Backup & Recovery, Integrations) |
| **Runtime-Discovered** | Node.js & SQLite runtime inspection | Observed live | **No** (informational only) |

> **Security Invariant:** Secret environment variables are **never** returned in raw form by any API, UI table, or audit event. Present secrets display only as `Configured (redacted)`.

---

## 2. Environment-Managed Settings by Domain

### 2.1 Application Runtime

| Variable | Required | Format / Bounds | Default | Restart | Purpose |
|---|---|---|---|---|---|
| `NODE_ENV` | No | `development` \| `production` \| `test` | `development` | Yes | Selects runtime security posture (fail-fast production checks). |
| `PORT` | No | Integer `1–65535` | `3000` | Yes | Local TCP port bound by Express. |
| `SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS` | No | Boolean (`true`/`false`) | `true` | Yes | Enforces fail-closed IAM authentication across protected APIs. |
| `SOVAEYE_ENABLE_SOURCE_BROWSER` | No | Boolean (`true`/`false`) | `false` (prod) | Yes | Controls `/api/source` access (keep `false` in production). |
| `SOVAEYE_SESSION_TTL_MINUTES` | No | Integer `15–43200` | `480` | Yes | IAM session cookie TTL in minutes. |
| `SOVAEYE_MAX_CONCURRENT_ASSESSMENTS` | No | Integer `1–20` | `3` | Yes | Caps simultaneous active security scans. |
| `SOVAEYE_ASSESSMENT_TIMEOUT_MS` | No | Integer `10000–3600000` | `300000` | Yes | Per-assessment execution timeout in milliseconds. |
| `SOVAEYE_RETENTION_DAYS` | No | Integer `1–3650` | `90` | Yes | Assessment record retention window. |
| `SOVAEYE_BOOTSTRAP_TOKEN` | Prod (before setup) | Secret string (`>= 16` chars) | Unset | Yes | One-time token protecting production Stage 9F first-run setup; remove after setup completes. |

### 2.2 Database & Storage

| Variable | Required | Format / Bounds | Default | Restart | Purpose |
|---|---|---|---|---|---|
| `SOVAEYE_DB_PATH` | No | File path (not `:memory:` in prod) | `./data/sovaeye.sqlite` | Yes | Primary SQLite database file path (WAL mode). |
| `SOVAEYE_BACKUP_DIR` | No | Directory path | `./data/backups` | Yes | Local backup archive and restore-staging parent directory. |

### 2.3 SecretVault & Encryption

| Variable | Required | Format / Bounds | Default | Restart | Purpose |
|---|---|---|---|---|---|
| `SOVAEYE_PROVIDER_SECRET_KEY` | Yes (prod / encrypted consumers) | 32-byte key (`64` hex or `44`-char base64) | Unset | Yes | Primary AES-256-GCM master key for SecretVault. |
| `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` | No | 32-byte key (`64` hex or `44`-char base64) | Unset | Yes | Optional previous master key for zero-downtime key rotation. |

### 2.4 AI Providers

| Variable | Required | Format / Bounds | Default | Restart | Purpose |
|---|---|---|---|---|---|
| `GEMINI_API_KEY` | No | Secret API key | Unset | Yes | Optional fallback Gemini key if no DB-managed AI provider is configured. |
| `SOVAEYE_AI_ALLOW_PRIVATE_ENDPOINTS` | No | Boolean | `false` | Yes | Opt-in for self-hosted/internal LLM endpoints (requires allowlist if enabled). |

### 2.5 Webhook Delivery Engine

| Variable | Required | Format / Bounds | Default | Restart | Purpose |
|---|---|---|---|---|---|
| `SOVAEYE_DELIVERY_WORKER_ENABLED` | No | Boolean | `true` | Yes | Enables the background asynchronous webhook delivery worker. |
| `SOVAEYE_DELIVERY_ALLOWED_HOSTS` | No | Comma-separated hostnames | Unset | Yes | Explicit outbound SSRF hostname allowlist for webhook destinations. |
| `SOVAEYE_DELIVERY_TIMEOUT_MS` | No | Integer `1000–60000` | `10000` | Yes | Outbound HTTP request timeout per delivery attempt. |
| `SOVAEYE_DELIVERY_MAX_ATTEMPTS` | No | Integer `1–10` | `5` | Yes | Maximum retry attempts before moving a delivery to dead-letter. |

### 2.6 Splunk HEC Integration

| Variable | Required | Format / Bounds | Default | Restart | Purpose |
|---|---|---|---|---|---|
| `SOVAEYE_SPLUNK_ALLOW_PRIVATE_NETWORK` | No | Boolean | `false` | Yes | Opt-in for RFC1918 Splunk HEC hosts (requires host or CIDR allowlist). |
| `SOVAEYE_SPLUNK_ALLOWED_HOSTS` | Conditional | Comma-separated hostnames | Unset | Yes | Allowed Splunk HEC hostnames when private network opt-in is active. |
| `SOVAEYE_SPLUNK_ALLOWED_CIDRS` | Conditional | Comma-separated IPv4 CIDRs | Unset | Yes | Allowed Splunk HEC IPv4 CIDRs (narrower than `/24` recommended). |
| `SOVAEYE_SPLUNK_CA_CERT_PATH` | No | Existing PEM file path (certs only) | Unset | Yes | Custom enterprise CA bundle for internal Splunk HEC TLS certificates. |

### 2.7 Splunk ES REST Integration (Read-Only)

| Variable | Required | Format / Bounds | Default | Restart | Purpose |
|---|---|---|---|---|---|
| `SOVAEYE_SPLUNK_ES_ALLOW_PRIVATE_NETWORK` | No | Boolean | `false` | Yes | Opt-in for RFC1918 Splunk ES REST management hosts (requires allowlist). |
| `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` | Conditional | Comma-separated hostnames | Unset | Yes | Allowed Splunk ES hostnames when private network opt-in is active. |
| `SOVAEYE_SPLUNK_ES_ALLOWED_CIDRS` | Conditional | Comma-separated IPv4 CIDRs | Unset | Yes | Allowed Splunk ES IPv4 CIDRs. |
| `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` | No | Comma-separated TCP ports | `8089,443` | Yes | Allowed Splunk ES management ports. |
| `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` | No | Existing PEM file path (certs only) | Unset | Yes | Custom enterprise CA bundle for Splunk ES REST TLS verification. |

### 2.8 External Object Storage (S3-Compatible Off-Site Backups)

| Variable | Required | Format / Bounds | Default | Restart | Purpose |
|---|---|---|---|---|---|
| `SOVAEYE_BACKUP_REMOTE_ENABLED` | No | Boolean | `false` | Yes | Enables off-site S3-compatible backup replication. |
| `SOVAEYE_BACKUP_S3_ENDPOINT` | Conditional | `https://...` URL | Unset | Yes | S3-compatible object storage endpoint URL. |
| `SOVAEYE_BACKUP_S3_BUCKET` | Conditional | Bucket name | Unset | Yes | Target S3 bucket for replicated backup archives. |
| `SOVAEYE_BACKUP_S3_ACCESS_KEY_ID` | Conditional | Secret string | Unset | Yes | S3 access key ID (required when remote replication is enabled). |
| `SOVAEYE_BACKUP_S3_SECRET_ACCESS_KEY` | Conditional | Secret string | Unset | Yes | S3 secret access key (required when remote replication is enabled). |
| `SOVAEYE_BACKUP_REMOTE_ALLOW_PRIVATE_NETWORK` | No | Boolean | `false` | Yes | Opt-in for private MinIO / on-prem S3 endpoints (requires allowlist). |
| `SOVAEYE_BACKUP_REMOTE_ALLOWED_HOSTS` | Conditional | Comma-separated hostnames | Unset | Yes | Allowed private S3 hostnames. |
| `SOVAEYE_BACKUP_REMOTE_ALLOWED_CIDRS` | Conditional | Comma-separated IPv4 CIDRs | Unset | Yes | Allowed private S3 IPv4 CIDRs. |
| `SOVAEYE_BACKUP_REMOTE_CA_CERT_PATH` | No | Existing PEM file path (certs only) | Unset | Yes | Custom CA bundle for private S3 TLS verification. |

### 2.9 TLS & Reverse Proxy

| Variable | Required | Format / Bounds | Default | Restart | Purpose |
|---|---|---|---|---|---|
| `APP_URL` | Recommended (prod) | `https://...` URL | Unset | Yes | Canonical public HTTPS URL used in notification links and origin validation. |
| `SOVAEYE_TRUST_PROXY` | Recommended (behind proxy) | Hop count (`1`), `loopback`, or subnet | Unset | Yes | Configures Express reverse-proxy trust for accurate client IP & HTTPS detection. |
| `SOVAEYE_BOOTSTRAP_ALLOWED_ORIGINS` | Optional (behind proxy) | Comma-separated `https://` origins | Unset | Yes | Explicit Origin allowlist for reverse-proxied Stage 9F first-run setup. |

---

## 3. Cross-Setting Dependency Rules Enforced Automatically

1. **Private-network SSRF opt-in without allowlist (Blocking Error):** Setting `SOVAEYE_SPLUNK_ALLOW_PRIVATE_NETWORK=true`, `SOVAEYE_SPLUNK_ES_ALLOW_PRIVATE_NETWORK=true`, or `SOVAEYE_BACKUP_REMOTE_ALLOW_PRIVATE_NETWORK=true` without an explicit corresponding `*_ALLOWED_HOSTS` or `*_ALLOWED_CIDRS` produces a blocking configuration error.
2. **Paired S3 credentials (Blocking Error):** Setting only `SOVAEYE_BACKUP_REMOTE_ACCESS_KEY_ID` or only `SOVAEYE_BACKUP_REMOTE_SECRET_ACCESS_KEY` produces a blocking error.
3. **SecretVault key with encrypted consumers (Blocking Error):** Running without a valid `SOVAEYE_PROVIDER_SECRET_KEY` when encrypted integration credentials exist in SQLite produces a blocking error.
4. **Private key inside PEM CA bundle (Blocking Error):** Any `*_CA_CERT_PATH` file containing a `PRIVATE KEY` block or missing `-----BEGIN CERTIFICATE-----` is rejected.
5. **In-memory SQLite in production (Blocking Error):** Setting `SOVAEYE_DB_PATH=:memory:` when `NODE_ENV=production` is blocked.
