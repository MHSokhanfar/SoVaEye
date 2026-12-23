# SoVaEye — Storage & Backup Security Assessment (Stage 8J — 60/60 Enterprise Catalog Complete)

**Status:** Stage 8J Complete — **4 / 4** Storage & Backup modules implemented offline (**100%**); **0** planned Storage & Backup modules remain.  
**Enterprise Catalog Progression:** **60 / 60** operational modules (**100%**), **0** partial, **0** planned, **0** unsupported.  
**Preserved Separate Catalogs:** Web/API Scanners **13 / 19** executable · Stage 8A Base Infrastructure Adapters **2 / 11** executable.

---

## 1. Authoritative Storage & Backup Module Inventory (4 / 4 Operational)

| # | Module ID | Stage | Status | Execution Support | Primary Control IDs | Evidence Section |
|---|---|---|---|---|---|---|
| 1 | `storage_backup_immutability` | 8J | **`implemented`** | `offline` supported · `remote`/`agent` planned (`HTTP 501`) | `STORAGE-BACKUP-000` .. `STORAGE-BACKUP-006` | `modules.backupImmutability` |
| 2 | `storage_admin_plane_mfa_rbac` | 8J | **`implemented`** | `offline` supported · `remote`/`agent` planned (`HTTP 501`) | `STORAGE-ADMIN-000` .. `STORAGE-ADMIN-005` | `modules.adminPlane` |
| 3 | `storage_encryption_at_rest_transit` | 8J | **`implemented`** | `offline` supported · `remote`/`agent` planned (`HTTP 501`) | `STORAGE-ENC-000` .. `STORAGE-ENC-005` | `modules.encryption` |
| 4 | `storage_nas_export_acl_exposure` | 8J | **`implemented`** | `offline` supported · `remote`/`agent` planned (`HTTP 501`) | `STORAGE-NAS-000` .. `STORAGE-NAS-005` | `modules.nasExports` |

---

## 2. Dedicated Offline Evidence Bundle Architecture (`v1.0.0`)

- **Primary Schema ID:** `sovaeye.storage_backup.offline_bundle` (`v1.0.0`)
- **Backward-Compatible Legacy Contract IDs Accepted:** `sovaeye.storage.backup_immutability`, `sovaeye.storage.admin_mfa_rbac`, `sovaeye.storage.encryption`, `sovaeye.storage.nas_exports`.
- **Maximum Bundle Size:** **512 KB** (`524,288` bytes), routed through Stage 8A `validateAndParseOfflineSnapshot()` (`json` only, prototype-pollution key stripping for `__proto__`/`constructor`/`prototype`, binary/shebang rejection, SHA-256 integrity hashing).
- **Bounded Collections:**
  - `repositories` (max `150`), `backupJobs` (max `200`)
  - `adminAccounts` (max `200`), `managementInterfaces` (max `100`)
  - `volumes` (max `250`), `tlsEndpoints` (max `100`)
  - `nfsExports` (max `200`), `smbShares` (max `200`)
  - `collectionErrors` (max `200`)
- **Scope, Identity & Cross-Domain Enforcement:**
  - Requires explicit storage/backup target identity (`applianceId`, `clusterName`, `hostIdentifier`, or `domainName` + `platform` and `displayName`), `collectedAt` timestamp (staleness flagged after `168h`), and `collector.readOnly === true`.
  - Rejects non-Storage bundles (Linux, Windows, AD, VMware, Network, Kubernetes, Cloud & Microsoft 365) with `CROSS_PLATFORM_BUNDLE_REJECTED`.
  - Binds declared storage target/cluster/host/scope tokens to the authorized `targetHost` / `authorizationScope`, failing closed with `STORAGE_SCOPE_MISMATCH` (`HTTP 400`) on cross-target bundle reuse.
- **Recursive Secret & Key Material Redaction (`bundleSchema.ts` & `credentialManager.ts`):**
  - Automatically scrubs passwords, API tokens, client secrets, PEM private keys, PKCS#12/RSA/EC headers, encryption/master/KMIP/volume/LUKS keys, MFA TOTP seeds, recovery codes, Bearer/Basic headers, and inline `smb://`/`nfs://`/`https://` credentials while preserving non-secret boolean/numeric/label metadata keys (`keyRotationEnabled`, `keyRotationPolicyDays`, `mfaRequiredForAdmins`, `smbEncryptionEnabled`, `anonymousAccessAllowed`, etc.).
  - Records `SENSITIVE_MATERIAL_REDACTED` in `collectionErrors` and `secretLeakRedacted: true` in validation summaries whenever leaked secret patterns are scrubbed.

---

## 3. Security Evaluation Scope & Configuration-vs-Runtime Boundaries

### A. `storage_backup_immutability` (`STORAGE-BACKUP-000` .. `STORAGE-BACKUP-006`)
- `STORAGE-BACKUP-001`: Backup repository immutability, WORM / S3 Object Lock / SafeMode mode (`compliance` vs `governance` vs `time_locked`), minimum immutable retention days (configurable `minImmutableDays`, default `14`), deletion protection, clock tamper lock, and restricted admin override.
- `STORAGE-BACKUP-002`: Critical backup job coverage on immutable repositories, offsite/air-gap copy posture, secondary replication copy, and RPO/RTO metadata.
- `STORAGE-BACKUP-003`: Backup administrative separation from production AD / storage cluster admins and domain isolation.
- `STORAGE-BACKUP-004`: Automated restore verification configuration (`SureBackup`/recovery drill scheduling), age, and last recorded status.
- `STORAGE-BACKUP-005`: Snapshot locking configuration and repository lock metadata.
- `STORAGE-BACKUP-006`: **Mandatory Configuration-vs-Runtime Boundary (`warning`)** — explicitly warns that configuration metadata alone never proves runtime ransomware resilience, deletion resistance against hardware/IPMI/root compromise, or successful bare-metal restoration unless independently verified (`runtimeDeletionResistanceVerified` / `runtimeRestoreVerified`).

### B. `storage_admin_plane_mfa_rbac` (`STORAGE-ADMIN-000` .. `STORAGE-ADMIN-005`)
- `STORAGE-ADMIN-001`: Storage & backup admin console MFA enforcement (`mfaRequiredForAdmins`, phishing-resistant MFA posture, bounded break-glass exceptions).
- `STORAGE-ADMIN-002`: Four-eyes / dual approval / Multi-Admin Verification (MAV) for destructive operations and WORM/retention reductions.
- `STORAGE-ADMIN-003`: Role separation (security officer vs backup/storage admin), production credential isolation, shared admin accounts (`sharedAdminAccountsCount`), dormant admin accounts, over-privileged service accounts, and periodic access review age (configurable `maxAccessReviewAgeDays`, default `90`).
- `STORAGE-ADMIN-004`: Dedicated out-of-band management network posture (zero public internet exposure, TLS-only admin endpoints, no telnet/HTTP) and privileged session auditing.
- `STORAGE-ADMIN-005`: **Mandatory Configuration-vs-Runtime Boundary (`warning`)** — explicitly distinguishes exported admin policy metadata from live authentication enforcement or MFA token bypass testing.

### C. `storage_encryption_at_rest_transit` (`STORAGE-ENC-000` .. `STORAGE-ENC-005`)
- `STORAGE-ENC-001`: Volume, backup archive, and snapshot encryption-at-rest (`AES-256-XTS` / strong symmetric ciphers).
- `STORAGE-ENC-002`: KMS architecture (`external_kmip` / external HSM vs onboard key manager, configurable `requireExternalKms` default `false`), KMIP/Vault HA, key-manager separation from volume admins, key rotation policy & age (configurable `maxKeyRotationAgeDays` default `365`), and strict confirmation that `keyMaterialExcluded` metadata never includes raw key material.
- `STORAGE-ENC-003`: Replication, management API, and KMIP transport encryption (`TLS 1.2` / `TLS 1.3`, strong cipher suites, certificate verification).
- `STORAGE-ENC-004`: Key custody isolation and backup archive crypto metadata consistency.
- `STORAGE-ENC-005`: **Mandatory Configuration-vs-Runtime Boundary (`warning`)** — explicitly notes that control-plane metadata does not verify cryptographic block ciphertext or physical hardware entropy.

### D. `storage_nas_export_acl_exposure` (`STORAGE-NAS-000` .. `STORAGE-NAS-005`)
- `STORAGE-NAS-001`: NFS export scope & root privilege hygiene — flags wildcard/world exports (`*`, `0.0.0.0/0`, `::/0`), `no_root_squash` (`rootSquashEnabled === false`), and broad CIDR exposure.
- `STORAGE-NAS-002`: SMB share access permissions — flags anonymous access, Guest login, `Everyone` write/read, unencrypted/unsigned SMB shares, and `Access-Based Enumeration` posture.
- `STORAGE-NAS-003`: Legacy protocol exposure — flags SMBv1 enabled, NFSv3 global usage without Kerberos (`krb5`/`krb5i`/`krb5p`), and weak/unauthenticated NFS `AUTH_SYS`.
- `STORAGE-NAS-004`: SMB encryption (configurable `requireSmbEncryption` default `true`) and SMB signing enforcement.
- `STORAGE-NAS-005`: **Mandatory Metadata-Only NAS Boundary (`warning`)** — confirms share payloads and file contents were never mounted or read (`shareContentsRead === false`), and live network packet/ACL enforcement is unverified offline.

---

## 4. Read-Only Collector & Execution Boundaries

- **Collector Script:** `collectors/storage/sovaeye-storage-backup-collector.ps1` (`v1.0.0`)
- **Strict Read-Only Safeguards:** Uses only read-only Windows/SMB/Veeam/ONTAP/AWS CLI read metadata cmdlets (`Get-SmbServerConfiguration`, `Get-SmbShare`, `Get-SmbShareAccess`, `Get-VBRBackupRepository`, `Get-NcVol`, etc.); gracefully marks unavailable subsystems as `unavailable` + `collectionErrors`; enforces a `491,520`-byte cap (`<= 512 KB`); and guarantees `readOnly = $true`, `shareContentsRead = $false`, `keyMaterialExcluded = $true`.
- **Fail-Closed Execution Gates:**
  - Unauthenticated API access -> `HTTP 401 AUTHENTICATION_REQUIRED`.
  - Mutating `operationMode` -> `HTTP 403 READ_ONLY_VIOLATION`.
  - `remote` or `agent` execution -> `HTTP 501 EXECUTION_METHOD_NOT_IMPLEMENTED`.
  - Missing or `unavailable` evidence sections -> `insufficient_evidence` (`0` `pass` findings emitted).
