# SoVaEye v1.0.0 — Stage 10B S3-Compatible Off-Site Backup Acceptance Report

**Product:** SoVaEye (`v1.0.0` untouched baseline)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Local API + Isolated HTTPS TLS 1.3 / SigV4 Protocol Validation:** **PASS (`S3-01` – `S3-11`)**  
**Live Commercial / Hosted S3 Storage Validation (AWS S3, MinIO, Ceph RGW, Cloudflare R2):** **`NOT TESTED`**

---

## 1. Strict Honesty Boundary — Three Validation Tiers

To avoid conflating local protocol validation with live cloud/object-storage certification, Stage 10B separates S3 evidence into three distinct tiers:

1. **Tier 1 — Live SoVaEye HTTP Admin API, SSRF & SecretVault Validation (`S3-01` – `S3-04`):**
   - Executed live against an untouched running instance of `release/sovaeye-1.0.0.tar.gz` over HTTP + real SQLite persistence + real AES-256-GCM `ProviderSecretVault`.
2. **Tier 2 — Isolated Local HTTPS TLS 1.3 + AWS SigV4 S3 Protocol Server (`S3-05` – `S3-11`):**
   - Executed against untouched `release/sovaeye-1.0.0.tar.gz` using real OpenSSL 3.0.22 Root CA / SAN leaf certificates, real `SOVAEYE_BACKUP_REMOTE_CA_CERT_PATH` loading, real `defaultRemoteBinaryTransport` (`https.request` with `rejectUnauthorized: true`, `minVersion: 'TLSv1.2'`, TLS SNI `s3.pilot.example.com`), and real AWS Signature Version 4 verification (`22` verified SigV4 requests).
   - *Sandbox Harness Disclosure:* Because the container has no RFC1918 network interface (only `127.0.0.1` and link-local `169.254.x.x`), the test harness resolved `s3.pilot.example.com` to `10.20.30.40` (validated by real `resolveAndValidateTarget` against `allowedPrivateIpv4Cidrs: ['10.20.30.0/24']`) and then redirected only the TCP loopback dial target to `127.0.0.1` inside `defaultRemoteBinaryTransport`, while keeping TLS SNI, X.509 SAN validation, CA bundle enforcement, and SigV4 authentication 100% real. Live SSRF rejection of `127.0.0.1` and `169.254.169.254` was verified independently without any harness override (`S3-04`).
3. **Tier 3 — Live External S3-Compatible Object Storage Providers:**
   - **AWS S3:** **`NOT TESTED`**
   - **MinIO:** **`NOT TESTED`** (`minio` binary not installed; no external MinIO server reachable)
   - **Ceph RGW / Cloudflare R2 / Wasabi / Backblaze B2:** **`NOT TESTED`**

---

## 2. Detailed Validation Results (`S3-01` – `S3-11`)

| Test ID | Tier | Scenario | Observed Evidence (Untouched `v1.0.0`) | Status |
| --- | --- | --- | --- | --- |
| `S3-01` | Tier 1 (Live API) | Plaintext `http://` S3 endpoint refusal | `PUT /api/ops/backups/remote/config` with `http://s3.pilot.internal:9000` rejected fail-closed with `HTTP 400`, `code: "REMOTE_TLS_REQUIRED"` | **PASS** |
| `S3-02` | Tier 1 (Live API) | HTTPS config + credentials persistence & sanitized status | Saved HTTPS endpoint + credentials returned `200`, `credentialSource: "secret_vault"`, `accessKeyHint: "AKIA••••KEY1"`, `tlsCaBundleConfigured: true`, `tlsVerificationEnforced: true` (zero plaintext secret echoed) | **PASS** |
| `S3-03` | Tier 1 (SQLite Audit) | Direct SQLite `app_settings` secret-at-rest inspection | Direct SQLite read confirmed `plaintextSecretLeaked: false`, `plaintextAccessKeyLeaked: false`, `hasEncryptedCiphertext: true` (AES-256-GCM ciphertext with `REMOTE_CREDENTIALS_AAD_CONTEXT`) | **PASS** |
| `S3-04` | Tier 1 (Live API) | Live SSRF protection against loopback & cloud metadata | `https://127.0.0.1:9443` and `https://169.254.169.254` both blocked fail-closed with `errorCode: "REMOTE_SSRF_BLOCKED"` | **PASS** |
| `S3-05` | Tier 2 (Local TLS 1.3) | CA bundle safety & untrusted certificate rejection | (a) `loadRemoteBackupCaBundle` rejected a PEM file containing a private key (`/must not contain private key/i`); (b) Rogue self-signed server cert rejected fail-closed with `reachable: false`, `tlsVerified: false`, `errorCode: "REMOTE_TLS_VERIFICATION_FAILED"` | **PASS** |
| `S3-06` | Tier 2 (Local TLS 1.3) | Invalid AWS SigV4 credential rejection | Wrong secret key against trusted TLS server returned `tlsVerified: true`, `bucketAccessible: false`, `errorCode: "REMOTE_ACCESS_DENIED"` (`HTTP 403`) | **PASS** |
| `S3-07` | Tier 2 (Local TLS 1.3) | Trusted CA + valid SigV4 capability discovery | Negotiated **`TLSv1.3`**; verified `reachable: true`, `tlsVerified: true`, `bucketAccessible: true`, `versioningStatus: "enabled"`, `objectLockStatus: "disabled"` (honest reporting — does not assume Object Lock) | **PASS** |
| `S3-08` | Tier 2 (Local TLS 1.3) | Mid-upload TCP drop, local preservation & retry recovery | Attempt 1 socket destroy failed cleanly (`REMOTE_CONNECTION_FAILED`), local backup remained intact on disk (`localPreserved: true`), ledger recorded `failed`; retry via `existingReplicationId` succeeded (`status: "verified"`, `attempts: 2`, `remoteVersionId: "v1"`, read-back `remoteSha256 === localSha256`) | **PASS** |
| `S3-09` | Tier 2 (Local TLS 1.3) | Corrupted remote object detection on restore | Flipping 1 byte of the stored remote SQLite object caused `executeRemoteRestore` to fail closed with `code: "REMOTE_SHA256_MISMATCH"` without touching the live database | **PASS** |
| `S3-10` | Tier 2 (Local TLS 1.3) | S3 credential rotation without data loss | Rotating server credentials caused old stored key to fail with `REMOTE_ACCESS_DENIED`; updating SecretVault credentials immediately restored `bucketAccessible: true` and preserved access to existing backups | **PASS** |
| `S3-11` | Tier 2 (Local TLS 1.3) | End-to-end remote restore after local backup deletion | After deleting local backup files, `executeRemoteRestore` downloaded via TLS 1.3 + SigV4, verified SHA-256, restored SQLite (`restored: true`, `source: "remote"`), recovered sentinel audit record `stage10b.s3.sentinel`, and verified `auditLog.verifyIntegrity()` = `true` | **PASS** |

---

## 3. Live External S3 Compatibility Matrix

| Storage Target | Path-Style / Virtual-Host | AWS SigV4 | TLS 1.2/1.3 & Custom CA | Live Validation Status |
| --- | --- | --- | --- | --- |
| Isolated Local HTTPS S3 Protocol Harness | Path-style (`forcePathStyle: true`) | Verified (`22` requests) | Verified (`TLSv1.3` + custom CA) | **PASS (Protocol Validation Only)** |
| **Amazon Web Services S3** | Supported in code | Implemented | Implemented | **`NOT TESTED`** |
| **MinIO (Self-Hosted)** | Supported in code (`forcePathStyle: true`) | Implemented | Implemented (`SOVAEYE_BACKUP_REMOTE_CA_CERT_PATH`) | **`NOT TESTED`** |
| **Ceph RGW / Cloudflare R2 / Other S3** | Supported in code | Implemented | Implemented | **`NOT TESTED`** |

---

## 4. Required Customer Pilot Pre-Production Check for Live S3

Before relying on off-site backups against AWS S3, MinIO, or Ceph RGW in a customer pilot, the customer operations team must execute:
1. Configure dedicated least-privilege bucket IAM credentials (`s3:ListBucket`, `s3:GetBucketVersioning`, `s3:GetObject`, `s3:PutObject`, `s3:HeadObject`; deny `s3:DeleteBucket` and bucket-policy changes).
2. Enable S3 Bucket Versioning (and Object Lock where supported) on the target bucket.
3. Run `POST /api/ops/backups/remote/test-connection`, replicate a test backup, verify `status: "verified"`, and perform one non-production disaster-recovery restore drill from the remote bucket.
