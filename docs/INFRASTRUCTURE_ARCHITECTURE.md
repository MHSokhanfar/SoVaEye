# SoVaEye — Unified Infrastructure Assessment Architecture (Stage 8A)

## 1. Architectural Overview & Integration Strategy

Stage 8A establishes SoVaEye's modular **Infrastructure Assessment Framework** under `src/infrastructure/` alongside — and without replacing or competing with — the existing Web/API `ScannerRegistry` (`src/scanners/`).

- **Existing Web/API Engine (`src/scanners/`):** Preserved untouched (13 executable passive web scanners — 10 verified + 3 Stage 7A baseline-incomplete — plus 6 planned modules = 19 total, orchestrated via `POST /api/assess` and `POST /api/assess/stream`; see `docs/WEB_API_SCANNER_AUDIT.md`).
- **New Infrastructure Framework (`src/infrastructure/`):** Provides platform-family taxonomy, adapter registration & discovery, reusable transport interfaces, server-side connection profiles, credential reference management, operator session protection, explicit read-only authorization enforcement, staged connection validation, and normalized evidence/finding models compatible with SoVaEye's existing `Finding` contract (`src/types/sovaeye.ts`).
- **Single Outbound Network Safety Boundary (`src/network/safeHttpClient.ts`):** All outbound infrastructure network traffic routes exclusively through SoVaEye's Stage 7C IP-pinned `resolveAndValidateTarget()` and `safeHttpRequest()`. Direct `fetch()`, `dns.lookup()`, or unpinned raw sockets are prohibited.

---

## 2. Core Components (`src/infrastructure/`)

| Module | Responsibility |
|---|---|
| `types.ts` | Canonical TypeScript interfaces: `InfrastructureAsset`, `InfrastructurePlatform`, `InfrastructureAdapter`, `PlannedInfrastructureAdapter`, `InfrastructureConnection`, `InfrastructureConnectionProfile`, `InfrastructureCredentialReference`, `InfrastructureAssessmentContext`, `InfrastructureEvidence`, `InfrastructureFinding`, `InfrastructureCapability`, `InfrastructureExecutionResult`, `InfrastructureAuthorization`, `ValidationStageResult`, `ConnectionValidationResult`. |
| `catalog.ts` | Defines all 9 target `PLATFORM_FAMILIES`, the 2 genuinely implemented adapters (`https_rest_baseline`, `offline_evidence_bundle`), and the 9 explicitly non-executable `PLANNED_INFRASTRUCTURE_ADAPTERS`. |
| `registry.ts` | Authoritative `InfrastructureAdapterRegistry`. Enforces duplicate adapter ID rejection (`DuplicateAdapterError`), validates adapter definitions/schemas, exposes platform and adapter discovery metadata, and guarantees `getExecutable()` returns `undefined` for planned or unavailable adapters. |
| `authorization.ts` | Enforces explicit `InfrastructureAuthorization` records (`targetScope`, `platformScope`, `allowedConnectionMethods`, `permittedOperations`, `expiresAt`, `authorizingIdentity`, `operationMode: 'read_only'`) and blocks any mutating, remediation, or shell execution operation with `READ_ONLY_VIOLATION`. |
| `credentialManager.ts` | Server-side `CredentialManager` managing credential references (`environment_variable` and `ephemeral_memory` backends), rotation, deletion, authorization-gated secret resolution (`resolveForAuthorizedUse`), and recursive secret redaction (`redactSecretsInObject`, `redactSecretString`). |
| `validators/profileValidator.ts` | Validates connection profile payloads with field-level `fieldErrors`, blocks private/loopback/link-local/cloud-metadata/reserved IPs & hostnames, forbids raw secrets in profiles, enforces TLS verification and SSH host-key pinning, enforces read-only operations, and prevents silent `authorizationScope` expansion on updates. |
| `connectionProfiles.ts` | Server-side `ConnectionProfileStore` (`create`, `list`, `get`, `update`, `delete`, `recordValidationStatus`). |
| `adapterManager.ts` | Central `InfrastructureAdapterManager` orchestrating backend authorization checks, planned-adapter `NOT_IMPLEMENTED` responses, unsupported-transport rejection, server-side credential resolution, adapter invocation, and profile validation status updates. |
| `operatorAuth.ts` | `OperatorAuthService` gating sensitive infrastructure API routes (`credentials`, `profiles`, `connections/validate`) with server-verified opaque Bearer tokens (8-hour TTL, `scrypt` + `timingSafeEqual`). |
| `evidence.ts` | `createInfrastructureEvidence()` builds integrity-hashed (`sha256`) and secret-scrubbed `InfrastructureEvidence` records. |
| `normalizer.ts` | `normalizeInfrastructureFinding()` refuses evidence-free findings, computes deterministic 16-character SHA-256 fingerprints, and projects findings losslessly onto SoVaEye's existing `Finding` contract via `toSoVaEyeFinding()`. |
| `index.ts` | Public exports and default singleton instances wired into `server.ts`. |

---

## 3. Adapter Lifecycle & Implemented vs. Planned Status

Every registered adapter explicitly declares `implementationStatus` and `executable`:

1. **Implemented & Executable (`executable: true`):**
   - `https_rest_baseline` (`cloud_platforms`, transport: `https_rest`) — Performs staged read-only HTTPS/REST connection validation and bounded secret-scrubbed metadata collection strictly via `HttpsRestTransport` (`safeHttpClient.ts`).
   - `offline_evidence_bundle` (`security_products`, transport: `offline_snapshot`) — Performs zero-network offline configuration/evidence validation and ingestion strictly via `validateAndParseOfflineSnapshot()`.
2. **Planned & Non-Executable (`executable: false`, `implementationStatus: 'planned'`):**
   - `windows_host_audit` (`windows` — planned transports: `winrm`, `offline_snapshot`)
   - `linux_host_audit` (`linux` — planned transports: `ssh`, `offline_snapshot`)
   - `vmware_esxi_vcenter` (`vmware` — planned transports: `https_rest`, `offline_snapshot`)
   - `network_device_audit` (`network_devices` — planned transports: `ssh`, `https_rest`, `offline_snapshot`)
   - `container_orchestration_audit` (`containers_orchestration` — planned transports: `https_rest`, `offline_snapshot`)
   - `cloud_posture_audit` (`cloud_platforms` — planned transports: `https_rest`, `offline_snapshot`)
   - `storage_backup_audit` (`storage_backup` — planned transports: `https_rest`, `offline_snapshot`)
   - `identity_infra_audit` (`identity_infrastructure` — planned transports: `https_rest`, `offline_snapshot`)
   - `security_product_audit` (`security_products` — planned transports: `https_rest`, `offline_snapshot`)

Attempting to validate or execute a planned adapter returns HTTP `501` / `overallStatus: 'not_implemented'` / `code: 'NOT_IMPLEMENTED'` with the adapter's `unavailableReason`. Planned adapters can never silently execute or fabricate results.

---

## 4. Transport Architecture (`src/infrastructure/transports/`)

- **`httpsRestTransport.ts` (Implemented):** Enforces `https://`, delegates DNS resolution + IP pinning + per-hop redirect validation + TLS certificate verification + byte limits + timeouts + `AbortSignal` entirely to `src/network/safeHttpClient.ts`. Injects `Authorization: Bearer ...` or custom API-key headers strictly in server memory.
- **`offlineSnapshotTransport.ts` (Implemented):** Zero network I/O and zero filesystem writes. Enforces a 512 KB cap, extension allowlist (`.json`, `.yaml`, `.yml`, `.txt`, `.conf`), explicit executable extension blocklist (`.sh`, `.ps1`, `.exe`, `.py`, `.js`, etc.), strict path-traversal rejection (`..`, `/`, `\`, `:`, null bytes), shebang/ELF/PE binary signature rejection, `js-yaml` `JSON_SCHEMA` safe parsing, prototype-pollution key stripping (`__proto__`, `constructor`, `prototype`), and SHA-256 digest computation.
- **`sshTransport.ts` (Planned Architecture & Validator):** Defines `SshTransportConfig` and `validateSshTransportConfig()` enforcing strict SHA-256 host key pinning (`strictHostKeyChecking: true`, `allowUnknownHostKeys: false`) and bounded timeouts. `PlannedSshTransport.connect()` explicitly throws `NOT_IMPLEMENTED` (501).
- **`winrmTransport.ts` (Planned Architecture & Validator):** Defines `WinRmTransportConfig` and `validateWinRmTransportConfig()` enforcing HTTPS (port 5986) and TLS server certificate validation. `PlannedWinRmTransport.connect()` explicitly throws `NOT_IMPLEMENTED` (501).

---

## 5. Credential Storage Design, Operator Auth & Limitations

- **Zero Plaintext Exposure:** Credential secrets are never stored in browser `localStorage`/`sessionStorage`, never returned in `GET/POST /api/infrastructure/credentials` responses, never embedded in connection profiles, and recursively scrubbed from evidence and findings.
- **Supported Credential Storage Backends in Stage 8A:**
  1. `environment_variable`: References a server environment variable name (e.g., `SOVAEYE_CLOUD_API_TOKEN`); the secret never transits the browser UI.
  2. `ephemeral_memory`: Stored strictly in Node.js server process memory for the active server session; cleared on server restart and never written to disk.
- **Documented Limitation (Honest Lifecycle):** SoVaEye does not yet have a provisioned external KMS/Vault or encrypted database. Persistent encrypted secret storage is explicitly deferred until a real secret manager or KMS-backed database is provisioned.
- **Operator Session Guard (`OperatorAuthService`):** Sensitive infrastructure endpoints (`credentials`, `profiles`, `connections/validate`) require `Authorization: Bearer <token>` verified server-side. The passcode is configured via `process.env.SOVAEYE_OPERATOR_PASSCODE` (recommended for shared deployments) or claimed once atomically on first run in local preview memory (hashed with `scrypt`, verified via `timingSafeEqual`). Bearer tokens are held strictly in React component memory — never in `localStorage`. Multi-user RBAC / SSO is explicitly documented as a prerequisite for multi-tenant production deployments.

---

## 6. Authorization Flow & Read-Only Boundary

Every connection test and evidence collection call requires an explicit `InfrastructureAuthorization` object verified server-side **before** resolving credentials or initiating any transport call:
1. `operationMode` must equal `'read_only'`.
2. Requested operation and every entry in `permittedOperations` must pass `ALLOWED_READONLY_OPERATIONS` (`validate_connection`, `identify_platform`, `collect_readonly_metadata`, `collect_readonly_config`, `ingest_offline_snapshot`); any write/modify/firewall/shell/PowerShell/remediation keyword triggers `READ_ONLY_VIOLATION` (`403`).
3. `expiresAt` must be a valid future ISO-8601 timestamp (`AUTHORIZATION_EXPIRED`).
4. `targetScope`, `platformScope`, `allowedConnectionMethods`, and `permittedOperations` must match the profile and requested operation (`AUTHORIZATION_*_MISMATCH`).
5. Updating an existing connection profile cannot silently alter `authorizationScope`.

---

## 7. Staged Connection Validation Model

`POST /api/infrastructure/connections/validate` returns a structured `ConnectionValidationResult` across 6 distinct stages:
1. `configuration` — Profile schema, TLS enforcement, transport compatibility, and authorization checks.
2. `credential` — Authorized server-side credential reference resolution.
3. `reachability` — IP-pinned HTTPS connectivity (or offline snapshot validation) with measured latency only when actually executed.
4. `authentication` — Distinguishes `passed` (authenticated 2xx/403), `failed` (401 Unauthorized), and `unverified` (no credential provided); never equates HTTP reachability with authentication success.
5. `platform_identification` — Populates `platformIdentity` only from trustworthy verified response JSON/headers or offline snapshot metadata; marks `unverified` (`null`) otherwise.
6. `permissions` — Verifies read-only access (403 -> `INSUFFICIENT_PERMISSIONS`, non-2xx -> `UNEXPECTED_HTTP_STATUS`).

---

## 8. API Contracts (`server.ts`)

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /api/infrastructure/platforms` | Public catalog | Returns all 9 platform families with adapter counts. |
| `GET /api/infrastructure/adapters` | Public catalog | Returns all 11 adapter metadata records (`implementedCount`, `plannedCount`, `executableCount`). |
| `GET /api/infrastructure/auth/status` | Public status | Returns operator auth mode (`env_passcode`, `claimed_memory`, `unclaimed_first_run`) and RBAC limitation note. |
| `POST /api/infrastructure/auth/claim` | First-run only | Atomically claims initial in-memory operator passcode when `SOVAEYE_OPERATOR_PASSCODE` is unset (`409` if already configured/claimed). |
| `POST /api/infrastructure/auth/login` | Passcode | Verifies operator passcode and issues opaque 8-hour Bearer token. |
| `POST /api/infrastructure/auth/logout` | Bearer | Revokes active operator Bearer session. |
| `GET /api/infrastructure/credentials` | Operator Bearer | Lists credential reference metadata (never secret values). |
| `POST /api/infrastructure/credentials` | Operator Bearer | Creates an `ephemeral_memory` or `environment_variable` credential reference. |
| `POST /api/infrastructure/credentials/:id/rotate` | Operator Bearer | Rotates an `ephemeral_memory` secret value. |
| `DELETE /api/infrastructure/credentials/:id` | Operator Bearer | Deletes a credential reference and clears ephemeral memory. |
| `GET /api/infrastructure/profiles` | Operator Bearer | Lists server-side connection profiles. |
| `POST /api/infrastructure/profiles` | Operator Bearer | Validates and creates a connection profile (returns `fieldErrors` on `400`). |
| `PUT /api/infrastructure/profiles/:id` | Operator Bearer | Updates a profile while blocking `authorizationScope` expansion. |
| `DELETE /api/infrastructure/profiles/:id` | Operator Bearer | Deletes a connection profile. |
| `POST /api/infrastructure/connections/validate` | Operator Bearer | Enforces authorization + read-only mode and runs staged connection validation (`200` on pass, `403` on auth/scope failure, `501` on planned adapter, `422` on connection/auth/permission failure). |
| `GET /api/infrastructure/modules` | Public catalog | Returns versioned 60-module enterprise catalog (`catalogVersion`, separated `metrics`, `domains`, filtered `modules` via `?domain=`, `?platformFamily=`, `?status=`, `?executionMethod=`, `?q=`). |
| `GET /api/infrastructure/modules/:id` | Public catalog | Returns a single module descriptor and `executionEligibility` (`{ eligible, reason }`, `404` if unknown). |
| `POST /api/infrastructure/modules/validate-offline-bundle` | Operator Bearer | Validates a Linux (`sovaeye.linux.offline_bundle` v1.0.0/v1.1.0), Windows (`sovaeye.windows.offline_bundle` v1.0.0/v1.1.0/v1.2.0), Active Directory (`sovaeye.ad_identity.offline_bundle` v1.0.0/v1.1.0), Enterprise IdP (`sovaeye.idp.sso_mfa` v1.0.0), or VMware (`sovaeye.vmware.offline_bundle` v1.0.0) offline evidence bundle via Stage 8A hardened `validateAndParseOfflineSnapshot()` (dispatched by optional `platformFamily` or `schemaId`, with strict cross-platform rejection), returning detected platform/vCenter/ESXi/domain/OS/provider metadata, SHA-256, available module sections, conflict counts, and secret-redaction status. |
| `POST /api/infrastructure/modules/:id/execute` | Operator Bearer | Invokes `defaultAssessmentModuleRunner.execute()` enforcing the 9-step read-only lifecycle using either a saved `profileId` or validated `offlineTarget` for offline bundles (`401` unauthenticated, `403` auth/read-only failure, `404` unknown module/profile, `501` planned module or planned execution method such as remote SSH/WinRM/agent, `200` completed or `insufficient_evidence`). |

---

## 9. Enterprise Assessment Module Architecture (`src/infrastructure/modules/`)

Building on Stage 8A without replacing `src/scanners/` or `src/infrastructure/` adapters, SoVaEye defines a versioned, machine-readable **60-module enterprise assessment architecture** targeting a long-term minimum of **50 genuinely implemented, independently testable modules** (see `docs/ASSESSMENT_MODULE_ROADMAP.md` for the full 60-module inventory across 8 domains).

### Core Module Files
- `src/infrastructure/modules/types.ts` — Versioned `AssessmentModuleDescriptor` (`ASSESSMENT_CATALOG_VERSION = '1.0.0'`), strict 4-state `AssessmentModuleStatus` (`implemented | partial | planned | unsupported`), `AssessmentExecutionMethod` (`remote | offline | agent`), `AssessmentControlFinding`, `AssessmentCollectionError`, `AssessmentStatusMetrics`, and `ExecutableAssessmentModule`.
- `src/infrastructure/modules/registry.ts` — Authoritative `AssessmentModuleRegistry` enforcing unique module IDs (`DuplicateAssessmentModuleError`), preventing any module from claiming `implemented` or `executable: true` without a registered `ExecutableAssessmentModule` handler (`InvalidAssessmentModuleError`), returning `undefined` from `getExecutable()` for non-implemented modules, and computing strictly separated `AssessmentStatusMetrics` (`operationalModuleCount` counts **only** `implemented` modules).
- `src/infrastructure/modules/catalogSystems.ts`, `catalogEnterprise.ts`, `catalog.ts`, `linux/`, `windows/`, `ad/` — Machine-readable catalog defining all **60** enterprise modules across 8 domains (12 Windows, 10 Linux, 10 AD/Identity, 6 VMware, 8 Network/Firewall, 5 Containers/Kubernetes, 5 Cloud/M365, 4 Storage/Backup). As of Stage 8E.2, **32** enterprise modules are registered as genuinely `implemented` (`executable: true`) for `offline` evidence bundles — all **12 Windows Security modules** (`sovaeye.windows.offline_bundle` v1.0.0–v1.2.0), all **10 Linux Security modules** (`sovaeye.linux.offline_bundle` v1.0.0–v1.1.0), and all **10 Active Directory & Identity modules** (`sovaeye.ad_identity.offline_bundle` v1.0.0–v1.1.0 and `sovaeye.idp.sso_mfa` v1.0.0) — while `remote` SSH/WinRM/LDAPS/HTTPS REST and `agent` remain strictly `planned`, and the remaining **28** catalog modules across VMware, Network/Firewall, Containers/Kubernetes, Cloud/M365, and Storage/Backup remain `implementationStatus: 'planned'`, `executable: false`, `testCoverageStatus: 'contract_only'`.
- `src/infrastructure/modules/runner.ts` — Shared `AssessmentModuleRunner` executing the mandatory **9-step assessment lifecycle**:
  1. `asset_scope_validation` — Validates asset identity, authorization scope, and platform family match.
  2. `authorization_validation` — Invokes Stage 8A `validateInfrastructureAuthorization()` enforcing non-expiration, target/platform/transport scope, and `operationMode === 'read_only'`.
  3. `transport_selection` — Verifies the module is genuinely `implemented` (otherwise returns `status: 'not_implemented'`, `code: 'NOT_IMPLEMENTED'`), verifies the requested execution method (`remote` / `offline` / `agent`) is explicitly `supported`, verifies profile transport compatibility, and resolves credential references strictly server-side.
  4. `evidence_collection` — Collects only required read-only evidence via `ExecutableAssessmentModule.collectReadOnlyEvidence()`.
  5. `evidence_validation` — Validates evidence schemas and detects missing required evidence specs.
  6. `security_checks` — Runs deterministic checks only when valid evidence is present.
  7. `finding_generation` — Normalizes findings via `normalizeAssessmentControlFinding()`, refusing any `pass`/`fail`/`warning` lacking verified collected `evidenceReferences`, scrubbing resolved secrets, and computing deterministic 16-character SHA-256 fingerprints.
  8. `error_recording` — Records explicit `MISSING_REQUIRED_EVIDENCE` collection errors and `createInsufficientEvidenceFinding()` (`resultStatus: 'insufficient_evidence'`, `evidenceQuality: 'missing'`) whenever required evidence is absent. **Missing evidence is never evaluated as PASS.**
  9. `result_assembly` — Assembles `AssessmentModuleExecutionResult` and projects control findings onto SoVaEye's existing `Finding` contract via `projectControlFindingToSoVaEye()`.

---

## 10. Security Boundaries & Planned Subsequent Stages

- **No Generic Command Execution API:** SoVaEye deliberately exposes zero arbitrary remote shell, SSH command, or PowerShell execution endpoints. Future platform modules will invoke strictly allowlisted, read-only typed collectors or offline snapshot parsers.
- **Agent Execution Explicitly Deferred:** All host/cloud/virtualization/storage domains mark `agent` as `planned` until an authenticated, signed, integrity-verified collector protocol is designed; closed network appliances (`network_firewall`) explicitly mark `agent` as `unsupported`.
- **Planned Delivery Waves:** See `docs/ASSESSMENT_MODULE_ROADMAP.md` Section 4 for the phased implementation plan from 0/60 to ≥ 50/60 genuinely implemented, independently tested enterprise assessment modules.

