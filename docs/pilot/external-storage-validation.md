# SoVaEye v1.0.1 — External Backup Storage Validation Report

**Strict Honesty Separation:** This report strictly distinguishes between **Local S3 Protocol Simulation** (`PASS`), **Local S3 Service** (`NOT EXECUTED`), and **Commercial Cloud S3-Compatible Providers** (`NOT EXECUTED`). Local protocol simulation MUST NEVER be equated with live cloud object storage validation.

---

## 1. Three-Tier Storage Validation Status

| Tier | Target Description | Status | Observed Evidence |
|---|---|---|---|
| **Tier 1 — Local Protocol Simulation** | Loopback mock S3 HTTP server validating SigV4 request signing, PUT/GET/HEAD/LIST, SHA-256 verification, retry/backoff, credential redaction, and SSRF protection | **PASS** | `16/16` S3/ops protocol tests passing (`stage10b.deploymentOperations.test.ts`, `stage9b.backup.test.ts`, `safeHttpClient.test.ts`) |
| **Tier 2 — Local S3-Compatible Service** | Self-hosted `MinIO`, `Ceph RGW`, or `s3rver` running locally | **NOT EXECUTED** | `minio`, `s3rver`, `docker`, and `podman` are unavailable in the test host environment |
| **Tier 3 — Commercial Cloud Object Storage** | Live `AWS S3`, `Cloudflare R2`, `Azure Blob S3 Gateway`, or enterprise Ceph cluster | **NOT EXECUTED** | No external cloud credentials, buckets, or outbound internet S3 targets are provisioned in this environment |

---

## 2. What Tier 1 (Local Protocol Simulation) Verified

The following behaviors of SoVaEye's S3 backup transport and local backup engine were directly verified:

1. **AWS Signature Version 4 (`SigV4`) Construction:** Deterministic canonical request, signed headers, SHA-256 payload hash, and HMAC-SHA256 signing key derivation.
2. **Online SQLite WAL Backup Integrity:** Atomic SQLite backup creation without halting live reads, POSIX mode `0600`, manifest metadata generation, and SHA-256 checksum calculation.
3. **Coordinated Restore Safety:**
   - Preflight verification (`ready: true` on valid archive; rejects corrupt or truncated archives before touching live DB).
   - Mandatory confirmation phrase guard (`CONFIRM_RESTORE`); missing or wrong phrase fails closed with `RESTORE_CONFIRMATION_REQUIRED`.
   - Atomic rollback-safe restore preserving POSIX `0600` permissions and post-restore audit hash-chain verification (`valid: true`).
4. **SecretVault Credential Protection:** S3 access keys and secret keys are encrypted at rest via AES-256-GCM (`SecretVault`) and never logged or exposed via `/api/admin/pilot-readiness` or error responses.
5. **SSRF & Outbound Guardrails:** `safeHttpClient` enforces protocol allowlists, blocks link-local/metadata IP ranges (`169.254.169.254`, RFC1918 when disallowed), and prevents redirect-based SSRF bypasses.

---

## 3. Pilot Pre-Flight Requirement for Off-Node Disaster Recovery

Single-node local disk backups do **not** protect against host hardware failure, storage volume corruption, or ransomware encrypting the local VM. Before admitting production-sensitive pilot data, the customer infrastructure team must execute a live Tier 2 or Tier 3 validation:

1. Provision a dedicated, versioned, server-side-encrypted (SSE-S3 or SSE-KMS) bucket with least-privilege IAM permissions (`s3:PutObject`, `s3:GetObject`, `s3:HeadObject`, `s3:ListBucket` scoped to the SoVaEye prefix).
2. Configure the S3 target in SoVaEye Administration (credentials stored encrypted via `SecretVault`).
3. Trigger an on-demand online backup and confirm the encrypted archive + manifest appear in the bucket with matching SHA-256 digest.
4. On a clean standby Debian/Linux host, pull the backup archive from the bucket, execute preflight validation, complete `CONFIRM_RESTORE`, and verify Super Admin login and audit chain integrity (`valid: true`).
5. Document bucket lifecycle/retention and Object Lock (WORM) policies as part of the pilot DR sign-off.
