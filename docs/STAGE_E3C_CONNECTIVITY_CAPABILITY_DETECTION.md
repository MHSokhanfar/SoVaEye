# SoVaEye — Stage E3-C: Splunk Enterprise Security Connectivity & Capability Detection

**Stage:** Stage E3-C (Splunk Enterprise Security Connectivity & Capability Detection)  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Status:** Implemented (Backend Connectivity, Dual ES 7.x/8.x Adapters, Multi-Signal Deployment Detection, Capability Registry, RBAC APIs, Migration v10)

> **Validation Boundary Notice:** Automated tests in Stage E3-C validate connectivity, TLS/CA handshakes, version detection, deployment detection, capability classification, and RBAC enforcement against deterministic mock Splunk ES fixtures and local ephemeral OpenSSL HTTPS servers. **Stage E3-C has NOT been validated against a live Splunk Enterprise Security 7.x/8.x or live Splunk Cloud tenant.**

---

## 1. Architecture Overview

Stage E3-C builds directly on Stage E3-B (`src/integrations/splunk/es/splunkEsSecurity.ts`), Stage 7C (`src/network/safeHttpClient.ts`), Stage 8P IAM/RBAC, and the shared `ProviderSecretVault` (AES-256-GCM) without modifying or coupling into the existing Splunk HEC integration (`splunk_integrations`).

### Module Layout (`src/integrations/splunk/es/`)
- `types.ts` — Domain models, capability/version/deployment result contracts, and `SplunkEsError`.
- `splunkEsSecurity.ts` — Reused Stage E3-B security policy engine (separate ES allowlists, capability-based API paths, query validation, method authorization).
- `splunkEsCredentialResolver.ts` — Token format validation, non-reversible masking, isolated per-integration AAD builder, and on-demand SQLite + `ProviderSecretVault` decryption.
- `splunkEsRepository.ts` — Persistent SQLite repository for Migration v10 `splunk_es_integrations`.
- `splunkEsRestClient.ts` — Stage E3-C read-only REST client wrapping Stage 7C `safeHttpRequest` with concurrency limits, bounded timeouts/sizes, and sanitized HTTP/TLS/DNS error classification.
- `splunkEsVersionDetector.ts` — Evidence-based Splunk platform and Splunk ES version detector.
- `splunkEsDeploymentDetector.ts` — Multi-signal On-Premises / Cloud / Unknown deployment detector.
- `splunkEsCapabilityRegistry.ts` — 12-capability registry, Version × Deployment compatibility matrix, and non-bypassable Cloud restriction layer.
- `adapters/`
  - `types.ts` — Shared `SplunkEsAdapter` contract and strict payload-schema validators.
  - `splunkEs7Adapter.ts` — Splunk ES 7.x discovery adapter.
  - `splunkEs8Adapter.ts` — Splunk ES 8.x Mission Control-aware discovery adapter.
  - `splunkEsDiscoveryOnlyAdapter.ts` — Restricted discovery-only adapter for unknown/unsupported versions.
- `splunkEsConnectionTest.ts` — 14-step strictly read-only connection test & capability discovery workflow.
- `splunkEsIntegrationService.ts` — Orchestration service with sliding-window rate limits and sanitized audit events.
- `splunkEsAdminRouter.ts` — Stage 8P RBAC-protected Express API router mounted at `/api/integrations/splunk-es`.

---

## 2. Database Schema & Migration v10

Migration `v10` (`v10_splunk_es_integrations_schema` in `src/ops/database.ts`) is purely additive and leaves Migrations `v1`–`v9` untouched. It creates a dedicated table `splunk_es_integrations`, strictly separated from HEC's `splunk_integrations`.

### Key Columns & Constraints
- **Identity & Lifecycle:** `id` (`splkes_<uuid>`), `name` (`UNIQUE COLLATE NOCASE`), `description`, `enabled` (`0|1`), `created_by`, `updated_by`, `created_at`, `updated_at`.
- **Configuration:** `deployment_type` (`on_prem | cloud | unknown`), `configured_version_family` (`es_7x | es_8x | unknown`), `endpoint_url`, `endpoint_host`, `endpoint_port` (`1..65535`), `destination_scope` (`approved_public_https | approved_internal_https`), `custom_ca_enabled` (`0|1`, boolean only — CA paths are never stored in SQLite).
- **Encrypted Credentials:** `authentication_type` (`bearer_token | splunk_token`), `encrypted_credentials`, `credential_iv`, `credential_auth_tag`, `credential_key_version`, `credential_key_fingerprint`, `credential_masked_hint`, `credential_updated_at`.
- **Sanitized Discovery State:** `connection_status`, `detected_product`, `detected_splunk_version`, `detected_version`, `detected_version_family`, `detection_confidence`, `detected_deployment_type`, `detected_adapter`, `detected_capabilities_json`, `detection_evidence_json`, `last_connection_test_at`, `last_successful_connection_at`, `last_test_latency_ms`, `last_error_code`, `last_error_message` (scrubbed, max 300 chars), `last_error_at`.
- **Indexes:** `enabled`, `endpoint_host`, `connection_status`, `created_at DESC`.

---

## 3. Credential Encryption & AAD Separation

- **Approved Authentication Schemes:** Only token-based schemes (`bearer_token` -> `Authorization: Bearer <token>`, `splunk_token` -> `Authorization: Splunk <token>`) are accepted. Username/password storage is prohibited and rejected with HTTP `400`.
- **Token Validation:** Rejects empty strings, tokens outside `16–4096` printable ASCII characters, whitespace/control chars, accidentally pasted scheme prefixes (`Bearer `, `Splunk `, `Basic `), and PEM private keys.
- **Encryption at Rest:** Uses the existing `ProviderSecretVault` (AES-256-GCM with `SOVAEYE_PROVIDER_SECRET_KEY` and zero-downtime rotation via `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`). Fails closed with HTTP `503` if the vault key is unconfigured.
- **Cryptographic AAD Separation:**
  - **Splunk ES AAD:** `splunk_es_integration:<integrationId>:auth:<authenticationType>:v1`
  - **Splunk HEC AAD:** `splunk_integration:<integrationId>:hec_token`
  - Swapping ciphertext between HEC and ES, between two ES integrations, or across auth schemes fails GCM tag verification (`SECRET_DECRYPTION_FAILED`).
- **Rotation & Non-Exposure:** Credential rotation replaces ciphertext/IV/tag atomically without exposing the previous secret. Public repository projections (`PUBLIC_ES_SELECT_COLUMNS`) never select ciphertext, IV, auth tag, or plaintext.

---

## 4. Secure REST Client (`SplunkEsRestClient`)

Every outbound Splunk ES request passes through E3-B `validateSplunkEsRequestPolicy` + `buildSafeHttpOptionsForSplunkEsRequest` + Stage 7C `safeHttpRequest`:
1. **Stage E3-C Read-Only Enforcement:** Only `GET` / `HEAD` against the 7 approved discovery operations (`es_server_info`, `es_current_context`, `es_app_inspect_es_suite`, `es_app_inspect_missioncontrol`, `es_correlation_searches_list`, `es_mc_findings_list`, `es_mc_investigations_list`) are allowed. All mutating or SPL-dispatching operations fail closed (`403 SPLUNK_ES_OPERATION_DEFERRED_IN_E3C`). Request bodies are prohibited in E3-C.
2. **HTTPS, DNS Pinning & TLS:** Enforces HTTPS, server-managed ES host/CIDR/port allowlists, DNS A/AAAA pinning, `rejectUnauthorized: true`, and zero redirects (`followRedirects: false`, `3xx` rejected as `endpoint_blocked`).
3. **Scoped Custom CA:** Uses the verified `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` trust handle only when `customCaEnabled === true`. If `customCaEnabled === true` while the server CA env var is unset, the client fails closed (`503 SPLUNK_ES_CA_NOT_CONFIGURED` -> `tls_failed`).
4. **Resource Bounds:** Bounded timeouts (`500 ms–15,000 ms`, default `8,000 ms`), bounded response sizes (`4 KiB–256 KiB`, default `200 KiB`, fail-closed `truncateOnLimit: false`), and per-integration concurrency caps (default `2` concurrent requests; excess fails with `429 SPLUNK_ES_CONCURRENCY_LIMITED`).
5. **Sanitized Status Classification:** Classifies `200/201/204`, `3xx`, `400`, `401`, `403`, `404`, `405`, `429`, `500/502/503/504`, plus TLS, DNS, timeout, and policy blocks without exposing raw remote response bodies or tokens.

---

## 5. Dual ES 7.x & ES 8.x Adapter Responsibilities & Compatibility Matrix

| ES Family | Deployment | Adapter ID | Cloud Restricted | Behavior in Stage E3-C |
|---|---|---|---|---|
| `es_7x` | `on_prem` | `es7_adapter` | No | Marks Mission Control v2 capabilities `unsupported`; probes read-only `saved/searches`; classifies notable/incident review/write capabilities from `current-context` without executing SPL or writes. |
| `es_8x` | `on_prem` | `es8_adapter` | No | Independently probes Mission Control v2 `findings` & `investigations` (`count=1`) with strict JSON schema verification, plus `saved/searches`; keeps write/operational capabilities deferred. |
| `es_7x` | `cloud` | `es7_cloud_restricted` | Yes | ES 7.x adapter plus non-bypassable Splunk Cloud deployment restrictions (disallows internal custom CA, annotates Cloud ACS/management API constraints). |
| `es_8x` | `cloud` | `es8_cloud_restricted` | Yes | ES 8.x adapter plus non-bypassable Splunk Cloud deployment restrictions. |
| `unknown` | Any | `discovery_only` | Yes (fail-safe) | Restricted discovery-only mode; never assumes ES 7.x or ES 8.x; keeps ES operational capabilities strictly `unknown` or `not_tested`. |

---

## 6. Evidence-Based Version Detection

`detectSplunkEsVersionFromEvidence` evaluates `/services/server/info`, `/services/apps/local/SplunkEnterpriseSecuritySuite`, and `/services/apps/local/missioncontrol`:
- **Never infers ES version from Splunk Enterprise version:** If `SplunkEnterpriseSecuritySuite` returns `404`, `403`, or malformed metadata, `versionFamily` remains `'unknown'` even when Splunk Enterprise is `9.x`.
- **Never treats Mission Control presence alone as ES 8.x:** Without confirmed ES app version `8.x`, `versionFamily` remains `'unknown'`.
- **Unsupported Major Versions:** ES `<7.x` or `>8.x` sets `unsupportedVersion: true` and `versionFamily: 'unknown'`.
- **Conflict Handling:** Disabled ES app (`disabled: true`) refuses adapter activation (`unknown`); ES 7.x paired with enabled `missioncontrol` downgrades confidence to `medium` and logs an explicit conflict.

---

## 7. Multi-Signal On-Premises & Cloud Deployment Detection

`detectSplunkEsDeploymentFromEvidence` evaluates server metadata (`instance_type`, `is_cloud`, `license_labels`, `product_type`, `isFree`), endpoint scope (`approved_internal_https` vs. `approved_public_https`), custom CA usage, API restriction posture, and the operator hint (`configuredDeploymentType`):
- Operator hints are **never** treated as authoritative proof.
- Hostname suffixes (e.g., `*.splunkcloud.com`) alone are **never** sufficient proof (prevents hostname-only false positives).
- When server evidence conflicts with an operator hint (e.g., operator hints `on_prem` while server reports `instance_type: "cloud"`), server evidence wins, the conflict is recorded, and Cloud restrictions apply non-bypassably.
- Insufficient evidence preserves `detectedDeploymentType: 'unknown'` and **never** silently falls back to `on_prem`.
- Unsupported Splunk editions (`isFree: true`, `lite_free`) set `unsupportedDeployment: true`.

---

## 8. Capability Registry Semantics

Twelve capabilities are tracked (`rest_connectivity`, `version_detection`, `es_version_detection`, `notable_read`, `incident_review_read`, `legacy_notable_update`, `mission_control_findings_read`, `mission_control_investigations_read`, `correlation_search_read`, `correlation_search_deploy`, `rba_support`, `custom_ca_support`) using 6 explicit statuses: `supported`, `unsupported`, `unknown`, `not_tested`, `requires_permission`, `deferred`.

### Fail-Closed Activation Rules
- HTTP `200` alone **never** marks a capability `supported`: responses must pass strict structural validation (`entry[]` for Splunk REST endpoints; `items[]` / `findings[]` / `investigations[]` / `entry[]` for Mission Control v2). Empty `{}` or malformed payloads resolve to `unknown`.
- Write/operational capabilities (`legacy_notable_update`, `correlation_search_deploy`, `rba_support`) are guarded in `finalizeCapabilitySet` so they can **never** report `supported` in Stage E3-C.
- `unknown` is never treated as `supported`.

---

## 9. Authenticated API Routes & Stage 8P RBAC

Mounted at `/api/integrations/splunk-es` using Stage 8P `RbacGuards` (no legacy `useOperatorAuth()`):

| Method & Path | Required Permission | Purpose |
|---|---|---|
| `GET /api/integrations/splunk-es` | `splunk_es.view` | List integrations, vault status, ES network policy summary, compatibility matrix |
| `GET /api/integrations/splunk-es/:id` | `splunk_es.view` | Get sanitized integration details (zero credentials) |
| `GET /api/integrations/splunk-es/:id/capabilities` | `splunk_es.view` | Get sanitized capability & health report |
| `POST /api/integrations/splunk-es` | `splunk_es.manage` | Create ES integration (strict schema, rejects CA paths/TLS flags/passwords) |
| `PUT /api/integrations/splunk-es/:id` | `splunk_es.manage` | Update ES integration (optional rate-limited credential rotation) |
| `POST /api/integrations/splunk-es/:id/rotate-credential` | `splunk_es.manage` | Rate-limited credential rotation (`429` + `Retry-After`) |
| `POST /api/integrations/splunk-es/:id/enable` | `splunk_es.manage` | Enable integration |
| `POST /api/integrations/splunk-es/:id/disable` | `splunk_es.manage` | Disable integration |
| `PATCH /api/integrations/splunk-es/:id/enabled` | `splunk_es.manage` | Toggle enabled boolean |
| `POST /api/integrations/splunk-es/:id/test` | `splunk_es.manage` | Rate-limited read-only connection test & capability discovery |
| `DELETE /api/integrations/splunk-es/:id` | `splunk_es.manage` | Delete integration |

- **Reserved Permissions:** `splunk_es.notables.view`, `splunk_es.notables.manage`, `splunk_es.rba.manage`, `splunk_es.correlation_searches.view`, and `splunk_es.correlation_searches.deploy` grant **no** operational functionality in E3-C and cannot access management routes.
- **No HEC Inheritance:** Holding `splunk.manage` does not grant access to any `/api/integrations/splunk-es` route.

---

## 10. Connection Test Workflow & Outcomes

`SplunkEsConnectionTestService.runConnectionTest` executes strictly read-only `GET` checks:
1. Validates integration configuration, server-managed ES allowlists, DNS pinning, custom CA availability, and decrypts credentials on demand.
2. Probes `/services/server/info`, `/services/authentication/current-context`, `/services/apps/local/SplunkEnterpriseSecuritySuite`, and `/services/apps/local/missioncontrol`.
3. Runs evidence-based version & deployment detection, selects the compatibility-matrix adapter, and executes adapter read-only probes (`saved/searches?count=1`, and for ES 8.x `findings?count=1` & `investigations?count=1`).
4. Applies non-bypassable Cloud restrictions, persists sanitized metadata into `splunk_es_integrations`, records audit events, and returns one of 11 distinct outcomes:
   `connected`, `authentication_failed`, `permission_denied`, `unsupported_version`, `unsupported_deployment`, `partially_detected`, `endpoint_blocked`, `tls_failed`, `dns_failed`, `timeout`, `unavailable`.

---

## 11. Audit Events

All lifecycle and discovery actions emit secret-scrubbed governance records via `AuditLogService` (`targetResource: "splunk_es_integration:<id>"`):
- `splunk_es_integration.created`
- `splunk_es_integration.updated`
- `splunk_es_integration.enabled` / `splunk_es_integration.disabled`
- `splunk_es_integration.credential_rotated`
- `splunk_es_integration.connection_test.initiated`
- `splunk_es_integration.connection_test.succeeded`
- `splunk_es_integration.connection_test.failed`
- `splunk_es_integration.capability_detection.completed`
- `splunk_es_integration.deleted`

---

## 12. Security Limitations & Known Compatibility Gaps

1. **No Live Splunk Validation:** All verification in Stage E3-C uses deterministic mock Splunk REST payloads and an ephemeral local OpenSSL CA HTTPS server. Live tenant testing against real Splunk Enterprise Security 7.x, 8.x, and Splunk Cloud (Victoria / Classic stacks) has not yet been performed.
2. **Splunk Cloud Token & ACS Variation:** Splunk Cloud stacks vary in how management port `8089` and app-inspection REST endpoints are exposed depending on ACS IP allowlists and role capabilities; restricted tenants may legitimately return `partially_detected` or `requires_permission` for app inspection.
3. **In-Memory Rate Limiting & Concurrency Tracking:** Connection-test/rotation rate limits and per-integration concurrency semaphores are process-local in-memory structures (appropriate for single-node SoVaEye SQLite deployments).
4. **No Username/Password Session Exchange:** Only Bearer and Splunk authentication tokens are supported; `/services/auth/login` credential exchange is intentionally excluded.

---

## 13. Verified Test Results (Mock & Local OpenSSL Fixtures)

- **Pre-change baseline (Stage E3-B):** `467/467` tests passing across `60` suites (`0` failures, `0` skipped).
- **Stage E3-C test suite (`src/integrations/splunk/es/stageE3c.connectivityCapability.test.ts`):** `8/8` comprehensive tests passing across `5` suites (`0` failures), verified against deterministic mock Splunk fixtures and a real local OpenSSL internal CA HTTPS server.
- **Full repository regression suite:** `475/475` tests passing across `65` suites (`0` failures, `0` skipped), plus clean `tsc --noEmit` and Vite production build (`npm run build`).

---

## 14. Deferred to Stage E3-D and Later

- **Stage E3-D:** Operational Notable / Mission Control Finding retrieval, creation, and Incident Review synchronization.
- **Stage E3-E:** Correlation Search lifecycle & deployment (`splunk_es.correlation_searches.deploy`), Risk-Based Alerting (RBA) risk event delivery, and ES Delivery Providers (`splunk_es_notable`, `splunk_es_risk_hec`).
- **Stage E3-G:** Splunk Enterprise Security Administration UI built on Stage 8P IAM session context and the `/api/integrations/splunk-es` API contract delivered in Stage E3-C.
