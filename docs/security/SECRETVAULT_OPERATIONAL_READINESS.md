# SoVaEye Enterprise — SecretVault Operational Readiness & Key Management

## 1. Architecture Summary

SoVaEye protects persisted integration credentials using `ProviderSecretVault` (`src/ai/secretVault.ts`):

- **Cipher:** `AES-256-GCM` authenticated encryption with fresh 12-byte CSPRNG IVs and 16-byte authentication tags.
- **Context Binding (AAD):** Every encrypted blob binds record-specific Associated Authenticated Data (integration/provider ID and type) so ciphertext cannot be transplanted across records.
- **Master Key Source:** Server environment variable `SOVAEYE_PROVIDER_SECRET_KEY` (32 bytes encoded as 64 hex characters or 44-character base64).
- **Zero-Downtime Key Rotation:** Optional `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` allows decrypting previously encrypted records while encrypting new/updated records under the primary key.
- **Fail-Closed Guarantee:** Plaintext persistence of integration secrets is strictly prohibited. If `SOVAEYE_PROVIDER_SECRET_KEY` is missing or malformed, encryption and decryption operations fail closed (`HTTP 503`).
- **External KMS Boundary:** SecretVault does **not** currently integrate with an external KMS or HSM (`externalKmsIntegrated: false`).

---

## 2. Encrypted Credential Consumers

SecretVault encrypts credentials stored in SQLite for:

1. **AI Providers** — Provider API keys (`ai_providers`)
2. **Slack Webhooks** — Incoming webhook URLs (`slack_integrations`)
3. **Splunk HEC** — HTTP Event Collector tokens (`splunk_integrations`)
4. **Splunk ES REST (Read-Only)** — Splunk ES bearer/session credentials (`splunk_es_integrations`)

> **Note:** S3-compatible off-site backup credentials (`SOVAEYE_BACKUP_S3_ACCESS_KEY_ID` and `SOVAEYE_BACKUP_S3_SECRET_ACCESS_KEY`) can be supplied via the server environment or encrypted via SecretVault.

---

## 3. Generating and Escrowing the Master Key

Generate a cryptographically random 32-byte key on a trusted administrative host:

```bash
openssl rand -hex 32
```

Operational requirements:
1. Inject `SOVAEYE_PROVIDER_SECRET_KEY` through a root-protected host environment file (`chmod 600`) or secret-injection agent (e.g., HashiCorp Vault Agent, systemd credentials).
2. **Escrow an encrypted offline recovery copy** in your enterprise password/secret vault **separately from SQLite backup storage**.
3. Never place `SOVAEYE_PROVIDER_SECRET_KEY` inside `SOVAEYE_BACKUP_DIR` or commit it to Git.

---

## 4. Verifying Operational Readiness (Stage 9G)

Inspect SecretVault posture safely in **Administration → Installation & Config → SecretVault & Encryption** or via `GET /api/admin/installation/status`:

- `encryptionConfigured`: Whether `SOVAEYE_PROVIDER_SECRET_KEY` is present in the process environment.
- `masterKeyAvailable`: Whether the key decoded cleanly to exactly 32 bytes.
- `encryptionValidationStatus`: `valid` | `invalid` | `not_configured`.
- `persistentEncryptedStorageAvailable`: Whether new integration credentials can be persisted.
- `keyRotationReadiness`: `rotation_key_loaded` | `ready_for_rotation` | `unavailable`.
- `encryptedConsumersCount`: Count of stored records depending on SecretVault decryption.

No master key bytes, plaintext credentials, or ciphertext blobs are ever exposed by APIs, UI, or audit logs.

---

## 5. Key Rotation Procedure

1. Generate a new 32-byte key (`openssl rand -hex 32`).
2. Move the existing key value to `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`.
3. Set `SOVAEYE_PROVIDER_SECRET_KEY` to the newly generated key.
4. Restart the SoVaEye server (`npm run start` or systemd restart).
5. Verify **Administration → Installation & Config → SecretVault & Encryption** shows `Key Rotation State: Rotation Key Loaded`.
6. Re-save or rotate credentials for active integrations so they re-encrypt under the new primary key.
7. Once all active credentials are re-encrypted (and you no longer need to restore older pre-rotation SQLite backups using only the live env), remove `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` and restart.

---

## 6. Disaster Recovery & Key-Loss Limitations

- **SQLite backups intentionally exclude `SOVAEYE_PROVIDER_SECRET_KEY`.**
- Restoring a Stage 9A/9B backup onto a new host requires supplying the **same** `SOVAEYE_PROVIDER_SECRET_KEY` (or placing it in `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`) that encrypted the backed-up records.
- **If the master key is permanently lost:** Core assessments, IAM users/roles, compliance snapshots, remediation records, and audit logs remain intact after SQLite restore, **but encrypted AI provider, Slack, Splunk HEC, and Splunk ES credentials cannot be decrypted** and must be re-entered by an authorized administrator.
