# SoVaEye — Stage 8N.1 Secret Management & Security Model

**Product:** SoVaEye  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Operational Classification:** `Pilot-Ready` (Environment-Managed Master Key — External KMS NOT Integrated)

---

## 1. Threat Model & Core Security Invariants

AI provider API keys grant billable and privileged access to third-party or internal LLM endpoints. Stage 8N.1 enforces the following non-negotiable security invariants:

1. **Zero Plaintext Persistence:** API keys are never written to SQLite in plaintext, never embedded in `.env.example` or source code, and never silently downgraded to plaintext storage.
2. **Fail-Closed Encryption Vault:** If `SOVAEYE_PROVIDER_SECRET_KEY` is unset or fails strict 32-byte key validation, every attempt to store an encrypted API key fails closed with HTTP `503` (`SECRET_ENCRYPTION_KEY_MISSING` or `SECRET_ENCRYPTION_KEY_INVALID`).
3. **Master Key Strictly Outside SQLite:** The encryption master key is supplied solely via server environment variables and is never stored in SQLite tables, backups, config exports, or diagnostic endpoints.
4. **Zero Browser Storage of Secrets:** Operator bearer tokens remain strictly in React memory (`OperatorAuthContext`). AI API keys are never stored in `localStorage`, `sessionStorage`, IndexedDB, or URL query parameters, and Edit modals never pre-fill previously saved secrets.
5. **Zero Secret Return in APIs, Logs, Audits, or Exports:** Public provider DTOs return only `hasApiKey`, a non-reversible masked hint (`sk-proj-••••4321`), and a 16-hex SHA-256 master-key fingerprint.

---

## 2. Cryptographic Construction (`src/ai/secretVault.ts`)

| Property | Implementation |
| --- | --- |
| Cipher | **AES-256-GCM** (`crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 })`) |
| Key Length | Exactly **32 bytes (256 bits)**, validated from 64-char hex or canonical 44-char base64/base64url |
| Nonce / IV | Fresh **12-byte (96-bit) CSPRNG IV** (`crypto.randomBytes(12)`) generated uniquely on every encryption call |
| Authentication Tag | **16-byte (128-bit)** GCM tag stored separately in `api_key_auth_tag` |
| AAD Context Binding | Per-record UTF-8 AAD `sovaeye:ai_provider:v1:<providerId>:<providerType>` prevents cross-row ciphertext swapping |
| Tamper Handling | Any modification to ciphertext, IV, auth tag, or AAD raises `SecretVaultError('SECRET_DECRYPTION_FAILED')` |
| Key Fingerprint | First 16 hex characters of `SHA-256(keyBytes)` for rotation tracking only |
| External KMS | **Not integrated** (`externalKmsIntegrated: false`, explicitly surfaced in API and UI) |

---

## 3. Master Key Provisioning & Zero-Downtime Rotation

Generate a valid 256-bit key outside the repository:

```bash
openssl rand -hex 32
```

Set in the server environment (never commit to Git):

```bash
SOVAEYE_PROVIDER_SECRET_KEY=<64-hex-chars-or-44-char-base64>
```

### Rotating the Master Key Without Downtime

1. Copy the existing key value into `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`.
2. Assign a newly generated 32-byte key to `SOVAEYE_PROVIDER_SECRET_KEY`.
3. Restart SoVaEye; `ProviderSecretVault.decryptSecret()` transparently authenticates primary key first, then falls back to `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` (`usedPreviousKey: true`).
4. Trigger `POST /api/ai-providers/rotate-keys` (or click **Rotate Keys** in `Administration` → `AI Providers`) to re-encrypt all stored rows under the new primary key with fresh 12-byte IVs.
5. Remove `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` once rotation reports `failedIds: []`.

---

## 4. Defense-in-Depth Secret Redaction

- **`src/infrastructure/credentialManager.ts` (`redactSecretString`):** Extended to scrub raw AI provider key prefixes (`sk-...`, `sk-ant-...`, `sk-proj-...`, `xai-...`, `AIza...`) across logs, findings, and audit metadata in addition to existing Bearer tokens, passwords, cookies, and multi-line PEM blocks.
- **`src/ai/providerClient.ts` (`sanitizeErrorText`):** Strips both explicit runtime `apiKey` substrings and AI provider key regex patterns before surfacing or storing any probe error message (capped at 320 characters).
- **`src/ops/backupManager.ts`:**
  - `exportSanitizedConfiguration()` exports only non-secret AI provider metadata (`id`, `name`, `providerType`, `baseUrl`, `model`, `enabled`, `isDefault`, `hasApiKey`, `healthStatus`) — never `api_key_ciphertext`, `api_key_iv`, `api_key_auth_tag`, or plaintext keys.
  - Database backups (`sovaeye.sqlite` snapshots) contain encrypted ciphertext columns only; master keys are explicitly listed in `BACKUP_EXCLUDED_DATA` and never included in backup files.

---

## 5. Honest Security Limitations (`Pilot-Ready`)

1. **No External KMS / HSM:** Key material resides in server environment variables (`process.env`). Full KMS/envelope-encryption integration (AWS KMS, GCP Cloud KMS, HashiCorp Vault) is deferred to post-pilot production hardening.
2. **Single-Operator Trust Boundary:** Any authenticated operator session can manage AI providers, view diagnostics, and initiate verified restores; multi-user RBAC and SSO/OIDC are not yet implemented.
3. **Backup Decryption Dependency:** Restoring a SQLite backup containing encrypted provider credentials requires the matching `SOVAEYE_PROVIDER_SECRET_KEY` (or `_PREVIOUS`) to remain available in the server environment.

---

## 6. Related Integration & Configuration Guides

* [Splunk ES 8.x On-Premises Deployment & Runtime Configuration Guide](integrations/SPLUNK_ES_8_ON_PREMISES.md)
* [Splunk ES Environment Variables Reference](configuration/SPLUNK_ES_ENVIRONMENT_VARIABLES.md)
* [Controlled Enterprise Pilot Deployment Guide](STAGE_7I_DEPLOYMENT_GUIDE.md)

