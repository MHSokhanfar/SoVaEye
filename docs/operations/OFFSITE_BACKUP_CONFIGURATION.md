# Off-Site Backup Storage Configuration Guide

This guide describes how to configure, secure, and verify SoVaEye's Stage 9B off-site backup replication using S3-compatible object storage (`src/ops/remoteStorageProvider.ts` and `src/ops/backupReplication.ts`).

---

## 1. Supported Provider & Honest Scope Boundary

SoVaEye implements a provider-neutral `RemoteBackupStorageProvider` abstraction with one production-oriented provider: **S3-compatible object storage (`s3_compatible`)** signed with **AWS Signature Version 4 (SigV4)** over Node.js native `node:https`.

### Verified vs. Environment-Dependent Capabilities

- **Implemented & Verified via Deterministic Mock Harness:** SigV4 request signing, HTTPS-only enforcement, TLS certificate verification, SSRF & DNS-rebinding defense, redirect blocking, unique immutable object key generation, conditional anti-overwrite checks (`HeadObject` + `If-None-Match: *`), SHA-256 verification on upload/download, capability probing (`?versioning` and `?object-lock`), Object Lock / Legal Hold preservation during remote retention, bounded retries, and interrupted replication recovery.
- **Not Live-Validated Against Third-Party Clouds in This Repository:** SoVaEye has **not** executed live integration tests against AWS S3, MinIO, Cloudflare R2, Ceph RGW, or Backblaze B2 inside this repository build. Operators must run `Test Connection & Capabilities` and a controlled replication + verification cycle against their target tenant before relying on it for production DR.
- **Provider Capability Differences:** Not all S3-compatible servers implement Bucket Versioning, Object Lock, or conditional `If-None-Match: *` identically. SoVaEye probes capabilities at runtime and reports `enabled`, `suspended`, `disabled`, `unsupported`, or `unknown` honestly rather than assuming support.

---

## 2. Security Controls

| Control | Enforcement |
| --- | --- |
| **Transport Encryption** | Strict `https://` only (`REMOTE_TLS_REQUIRED` rejects plaintext `http://`). TLS `>= 1.2` and `rejectUnauthorized: true` are permanently enforced (`REMOTE_TLS_VERIFICATION_FAILED`). |
| **Custom Enterprise CA Bundle** | Optional server-managed PEM bundle via `SOVAEYE_BACKUP_REMOTE_CA_CERT_PATH` (never user-uploadable through the API). |
| **SSRF & DNS-Rebinding Protection** | Every outbound request resolves DNS through `resolveAndValidateTarget()`, pins the validated IP on the HTTPS socket, and blocks loopback (`127.0.0.0/8`, `::1`), link-local / cloud metadata (`169.254.169.254`), and private RFC1918 networks by default (`REMOTE_SSRF_BLOCKED`). |
| **Private On-Prem S3 (e.g. Internal MinIO)** | Requires explicit opt-in (`allowPrivateNetwork: true`) **and** explicit `allowedInternalHosts` / `allowedPrivateIpv4Cidrs` allowlists (or `SOVAEYE_BACKUP_REMOTE_ALLOWED_INTERNAL_HOSTS` / `SOVAEYE_BACKUP_REMOTE_ALLOWED_PRIVATE_CIDRS`). |
| **Redirect Blocking** | HTTP `3xx` redirects are strictly blocked (`REMOTE_REDIRECT_BLOCKED`) so signed headers or destinations can never be redirected. |
| **Immutability / Anti-Overwrite** | Every replicated backup uses unique keys `<prefix>/<backupId>/<fileName>` and `<prefix>/<backupId>/<fileName>.manifest.json`, verified via `HeadObject` pre-check and `If-None-Match: *` (`REMOTE_OBJECT_ALREADY_EXISTS`). |
| **Credential Protection** | Credentials are sourced from host environment variables (`SOVAEYE_BACKUP_S3_*`) or encrypted at rest via `ProviderSecretVault` (AES-256-GCM with AAD `sovaeye:backup_remote:v1:s3_compatible`). Credentials are never logged, echoed in API responses, displayed in UI, or accepted as CLI arguments. |

---

## 3. Environment Variables

Define these in your host's protected environment file (never commit real secrets; see `.env.example`):

| Variable | Purpose |
| --- | --- |
| `SOVAEYE_BACKUP_S3_ENDPOINT` | HTTPS endpoint URL (e.g. `https://s3.us-east-1.amazonaws.com` or `https://minio.corp.example:9000`) |
| `SOVAEYE_BACKUP_S3_REGION` | SigV4 signing region (default `us-east-1`) |
| `SOVAEYE_BACKUP_S3_BUCKET` | Target bucket name |
| `SOVAEYE_BACKUP_S3_PREFIX` | Object key prefix (default `sovaeye-backups`) |
| `SOVAEYE_BACKUP_S3_ACCESS_KEY_ID` | IAM / service account Access Key ID (preferred over DB storage) |
| `SOVAEYE_BACKUP_S3_SECRET_ACCESS_KEY` | IAM / service account Secret Access Key |
| `SOVAEYE_BACKUP_S3_SESSION_TOKEN` | Optional temporary STS session token |
| `SOVAEYE_BACKUP_S3_FORCE_PATH_STYLE` | `true` (default, recommended for MinIO/self-hosted S3) or `false` (virtual-hosted style) |
| `SOVAEYE_BACKUP_REMOTE_CA_CERT_PATH` | Optional path to server-managed PEM CA certificate bundle |
| `SOVAEYE_BACKUP_REMOTE_ALLOW_PRIVATE_NETWORK` | `true` to allow approved internal S3 endpoints (default `false`) |
| `SOVAEYE_BACKUP_REMOTE_ALLOWED_INTERNAL_HOSTS` | Comma-separated approved internal S3 hostnames |
| `SOVAEYE_BACKUP_REMOTE_ALLOWED_PRIVATE_CIDRS` | Comma-separated approved private IPv4 CIDRs (prefer `/32`) |
| `SOVAEYE_BACKUP_REMOTE_CONNECT_TIMEOUT_MS` | TCP/TLS connect timeout in ms (default `10000`) |
| `SOVAEYE_BACKUP_REMOTE_REQUEST_TIMEOUT_MS` | Transfer request timeout in ms (default `60000`) |
| `SOVAEYE_BACKUP_REMOTE_MAX_TRANSFER_BYTES` | Maximum upload/download size in bytes (default `268435456` / 256 MiB) |

> **SecretVault Key Dependency:** Off-site backups still exclude `SOVAEYE_PROVIDER_SECRET_KEY`. Store the SecretVault master key (and any previous rotation key) in your enterprise secrets manager independently of the S3 backup bucket.

---

## 4. Recommended Least-Privilege Bucket Policy

Grant the SoVaEye backup service principal only the minimal actions scoped to `<bucket>/<prefix>/*`:

- `s3:ListBucket` (scoped to `s3:prefix`: `<prefix>/*`)
- `s3:GetBucketVersioning`, `s3:GetBucketObjectLockConfiguration` (capability detection)
- `s3:PutObject`, `s3:GetObject`, `s3:HeadObject` (replication, verification, and DR restore)
- `s3:GetObjectRetention`, `s3:GetObjectLegalHold` (Object Lock safety checks during remote retention)
- `s3:DeleteObject` (only if SoVaEye remote retention cleanup is enabled; omit if enforcing strict append-only WORM storage)

---

## 5. Strict 9-Step Replication Lifecycle

1. Verify local Stage 9A backup integrity (`SHA-256`, manifest `v2.0`, SQLite `PRAGMA integrity_check`).
2. Mark backup `eligible` in durable `.backup-replication-ledger.json`.
3. Upload `.sqlite` artifact using unique immutable key with anti-overwrite enforcement (`uploading`).
4. Upload companion `.manifest.json` using unique immutable key.
5. Verify remote object metadata, size, and SHA-256 via remote read-back (`verifying`).
6. Mark replication `verified` **only** after remote checksum verification matches local SHA-256.
7. Preserve the local backup unconditionally regardless of remote outcome.
8. Bound retries via `maxRetryAttempts` (default `3`); failures never loop indefinitely.
9. Reconcile any `uploading` or `verifying` ledger entries to `interrupted` on restart so operators can inspect and trigger a controlled retry.

---

## 6. Independent Remote Retention Policy

Configure under **Administration → Backup & Recovery → Off-Site Storage & Remote DR** or `PUT /api/ops/backups/remote/retention`:

- Always protects the **latest verified known-good remote backup**.
- Always protects any backup currently targeted by an active recovery operation.
- Inspects `x-amz-object-lock-mode`, `x-amz-object-lock-retain-until-date`, and `x-amz-object-lock-legal-hold`; locked or legal-hold objects are **skipped and reported**, never force-deleted.
- Fails safely if remote capabilities or object inventory cannot be fetched.
- On versioned buckets, `DeleteObject` creates a delete marker while prior versions remain governed by bucket lifecycle rules; SoVaEye displays this explicitly in retention reports.
- Dry-run preview (`dryRun: true`) requires `backups.view`; destructive enforcement (`dryRun: false`) requires Super Admin (`backups.restore`).
