# SoVaEye v1.0.0 — Stage 10B Secret Lifecycle & Bootstrap Security Review

**Product:** SoVaEye (`v1.0.0` untouched baseline + candidate `v1.0.1` `OPS-10B-02` fix)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Review Status:** **COMPLETED — Candidate `v1.0.1` Hardening Verified (`OPS-10B-02`)**

---

## 1. Secret Inventory & Lifecycle Matrix

| Secret / Material | Storage Location | Encryption / Protection | Persisted in SQLite? | Rotation / Removal Path | Failure Mode on Loss / Compromise |
| --- | --- | --- | --- | --- | --- |
| **`SOVAEYE_BOOTSTRAP_TOKEN`** | Host env file (`/etc/sovaeye/sovaeye.env`, `0600`) | Constant-time `timingSafeEqualStrings` validation; `>= 16` chars enforced | **Never** (only one-way `setup_completed` state recorded in SQLite) | **In `v1.0.0`:** Must remain in `0600` env file across restarts (`DEP-002`); `/api/auth/bootstrap` is permanently locked (`409`) post-setup. **In candidate `v1.0.1` (`OPS-10B-02`):** Safely removable immediately after first-run Super Admin setup completes; production restarts succeed without it while fresh/wiped DBs still fail closed. | Compromise after setup has zero bootstrap effect because `/api/auth/bootstrap` is permanently locked in SQLite; removal in `v1.0.0` blocks restart until restored (fixed in `v1.0.1`). |
| **`SOVAEYE_PROVIDER_SECRET_KEY`** *(+ optional `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`)* | Host env file (`0600`) + customer secret manager backup | 32-byte (64-hex or 44-base64) AES-256-GCM master key with per-record random IV & AAD context binding (`ProviderSecretVault`) | **Never** | Dual-key rotation supported via `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` -> re-save credentials -> remove `_PREVIOUS` -> restart. | Fail-closed degradation: encrypted AI provider, Slack, Splunk HEC/ES, and S3 records cannot be decrypted; core IAM, assessments, and local backups stay operational until original key is restored or credentials re-entered. |
| **Database Credentials** | N/A (embedded single-node SQLite WAL) | Host POSIX filesystem permissions: `0700` data/backup directories, `0600` `.sqlite`, `-wal`, `-shm`, `.manifest.json` (`SEC-006`) | N/A | OS user confinement (`sovaeye:sovaeye`) + full-disk encryption (LUKS/cloud KMS) at host layer. | Compromise of host root or `sovaeye` OS account exposes SQLite file (encrypted integration secrets remain protected by `SOVAEYE_PROVIDER_SECRET_KEY`; user passwords remain hashed with `scrypt`). |
| **S3 Off-Site Backup Credentials** (`accessKeyId`, `secretAccessKey`, optional `sessionToken`) | Env vars OR AES-256-GCM encrypted blob in SQLite `app_settings` (`REMOTE_CREDENTIALS_AAD_CONTEXT`) | Encrypted at rest via `ProviderSecretVault`; masked hint only (`AKIA••••KEY1`) in APIs; SigV4 headers & keys scrubbed by `redactRemoteStorageError` | Encrypted ciphertext only (`S3-03` verified zero plaintext) | Zero-downtime rotation via `PUT /api/ops/backups/remote/config` (`S3-10` verified). | Invalid/revoked key fails closed (`REMOTE_ACCESS_DENIED`), preserving local backups and replication ledger history. |
| **User Passwords & Session / CSRF Secrets** | Passwords: `iam_users` (`scrypt` + per-user salt); Sessions: `iam_sessions` (SHA-256 hash of opaque random token); CSRF: per-session token bound in server memory/session record | `HttpOnly; Secure; SameSite=None; Partitioned` cookies over HTTPS (`PRX-03`); zero browser `localStorage`/`sessionStorage` token storage; `Cache-Control: no-store` on all `/api/*` responses | Password & session hashes only (never raw passwords or raw bearer/cookie tokens) | Immediate revocation via logout, session revoke, password change, or admin disable; 8h default TTL. | Revoked/expired tokens fail closed (`401 AUTH_REQUIRED`). |
| **TLS Private Keys** | Reverse proxy layer only (e.g., `/etc/nginx/ssl/sovaeye.key`, `0600` owned by `root`) | Terminated at Nginx/reverse proxy; never read by SoVaEye. `loadRemoteBackupCaBundle` and `loadServerManagedSplunkEsCaBundle` explicitly reject PEM files containing `-----BEGIN ... PRIVATE KEY-----` (`S3-05a`). | **Never** | Standard PKI/ACME renewal + `nginx -t && systemctl reload nginx` (zero SoVaEye restart required). | Reverse proxy refuses invalid/expired certificates; outbound S3/Splunk clients reject untrusted/mismatched certificates fail-closed (`REMOTE_TLS_VERIFICATION_FAILED`). |

---

## 2. Deep-Dive Finding: `OPS-10B-02` (`SOVAEYE_BOOTSTRAP_TOKEN` Post-Setup Lifecycle)

### Root Cause in Untouched `v1.0.0`
In `release/sovaeye-1.0.0.tar.gz`, `validateRuntimeConfig()` (`src/ops/runtimeConfig.ts:138–147`) ran unconditionally before SQLite opened and rejected `NODE_ENV=production` startup whenever both `SOVAEYE_BOOTSTRAP_TOKEN` and `SOVAEYE_OPERATOR_PASSCODE` were absent — even if the persistent SQLite database already had an active Super Admin (`setupCompleted === true`, `requiresBootstrap === false`).

As a consequence:
- Stage 10A documented workaround `DEP-002` (retaining `SOVAEYE_BOOTSTRAP_TOKEN` in the `0600` env file after first-run setup).
- Even though `/api/auth/bootstrap` stayed permanently locked (`409`), keeping a one-time bootstrap secret in a long-lived production environment file is suboptimal secret hygiene and conflicted with the operator guidance in `CFG_BOOTSTRAP_TOKEN_LINGERING`.

### Candidate `v1.0.1` Fix (Implemented & Verified)
1. **`src/ops/runtimeConfig.ts`:** Added `RuntimeConfigValidationOptions` (`allowDeferredBootstrapTokenCheck`, `setupCompleted`) while keeping standalone `validateRuntimeConfig({ NODE_ENV: 'production' })` strictly fail-closed by default.
2. **`src/ops/index.ts` (`createOperationalRuntime`):**
   - If `NODE_ENV=production` and neither `SOVAEYE_BOOTSTRAP_TOKEN` nor `SOVAEYE_OPERATOR_PASSCODE` is set:
     - **No SQLite file on disk (fresh install or wiped DB):** Fails closed **immediately before creating any database file**.
     - **SQLite file exists on disk:** Opens SQLite and `IamService`, evaluates `iamService.getBootstrapStatus()`, and if `requiresBootstrap === true || !setupCompleted`, **immediately closes SQLite and throws the exact fail-closed error**.
     - **SQLite file exists AND `setupCompleted === true && requiresBootstrap === false`:** Permits clean production startup without `SOVAEYE_BOOTSTRAP_TOKEN`.
3. **`src/ops/installation/configValidationEngine.ts`:** Removed the legacy production suppression on `CFG_BOOTSTRAP_TOKEN_LINGERING` so Installation & Config accurately advises production operators to remove `SOVAEYE_BOOTSTRAP_TOKEN` once first-run setup is permanently locked.

### Verified Security Invariants (`src/ops/stage10b.deploymentOperations.test.ts`)
| Check | Scenario | Result |
| --- | --- | --- |
| `SEC-LIFE-01` | Fresh `NODE_ENV=production` startup without `SOVAEYE_BOOTSTRAP_TOKEN` fails closed and creates no SQLite file | **PASS** |
| `SEC-LIFE-02` | Existing unbootstrapped SQLite DB file in `NODE_ENV=production` without `SOVAEYE_BOOTSTRAP_TOKEN` fails closed | **PASS** |
| `SEC-LIFE-03` | Fresh `NODE_ENV=production` startup with `SOVAEYE_BOOTSTRAP_TOKEN` succeeds; browser/API Super Admin bootstrap completes (`201`) and flags `CFG_BOOTSTRAP_TOKEN_LINGERING` | **PASS** |
| `SEC-LIFE-04` | Restarting initialized DB in `NODE_ENV=production` with `SOVAEYE_BOOTSTRAP_TOKEN` **removed** boots cleanly, keeps `/api/auth/bootstrap` permanently locked (`409`), allows Super Admin login (`200`), and clears `CFG_BOOTSTRAP_TOKEN_LINGERING` | **PASS** |
| `SEC-LIFE-05` | Backup + atomic restore preserves permanent bootstrap lock (`409`) without `SOVAEYE_BOOTSTRAP_TOKEN` | **PASS** |
| `SEC-LIFE-06` | Wiping SQLite DB while `SOVAEYE_BOOTSTRAP_TOKEN` is absent causes next `NODE_ENV=production` startup to fail closed again | **PASS** |

---

## 3. Environment & Log Leakage Safeguards Verified

- Zero secrets written to `stdout`/`stderr` during startup, shutdown, error responses, or diagnostics (`GET /api/ops/diagnostics`, `GET /api/admin/health/security-posture`, `GET /api/admin/installation/status`).
- Malformed JSON, oversized payloads (`> 2 MB`), and unhandled exceptions return sanitized JSON (`INVALID_JSON_BODY`, `PAYLOAD_TOO_LARGE`, `INTERNAL_SERVER_ERROR`) without stack traces or file paths (`SEC-002`).
- Credentials passed in URL query strings on login, password reset, or password change routes are rejected with `400 IAM_CREDENTIALS_IN_URL_PROHIBITED` (`SEC-005`).
- All outbound SigV4, Slack, Splunk, and AI provider errors pass through secret redaction helpers before persistence or API return.
