# SoVaEye — Stage 8O-C Phase D: Splunk HEC Integration Management API & Enterprise Administration UI

**Product:** SoVaEye (Product Owner & Developer: Mohammad Hossein Sokhanfar)  
**Stage:** 8O-C — Splunk Enterprise / Splunk ES Integration (Phase D: Integration Management Control Plane)  
**Status:** COMPLETE (Phases A, B, C, and D Complete; Phase E Explicitly Deferred)  
**Product Classification:** `Pilot-Ready` (unchanged)  
**Real Splunk Enterprise / Splunk Cloud Verification:** `NOT VERIFIED` (verified strictly via deterministic unit/integration tests, local self-signed TLS server, and isolated local browser E2E testing)

---

## 1. Scope Summary & Strict Phase Boundaries

Stage 8O-C Phase D delivers the **administrative control plane** for managing encrypted Splunk HTTP Event Collector (HEC) integrations across backend persistence, operator-authenticated REST APIs, and the Enterprise Administration UI.

### Delivered in Phase D
- **Encrypted Integration Persistence & CRUD (`src/integrations/splunk/splunkIntegrationRepository.ts`):** Parameterized SQLite CRUD over Migration v6 (`splunk_integrations`) reusing `ProviderSecretVault` (AES-256-GCM) with per-integration AAD (`splunk_integration:<id>:hec_token`), zero plaintext secrets in public queries or database files, omit-token preservation on edit, fresh-IV token rotation, and strict `useACK=0` enforcement.
- **Integration Management Service (`src/integrations/splunk/splunkIntegrationService.ts`):** Coordinates validation, Phase B server-side destination classification, `SplunkHecProvider` registration on the shared Stage 8O-A `DeliveryEngine`, controlled HEC connectivity testing, integration-scoped read-only delivery history, and structured secret-free audit events (`splunk_integration.*`).
- **Controlled HEC Connectivity Test (`SplunkHecProvider.sendConnectionTest` in `src/integrations/splunk/splunkHecProvider.ts`):** Sends a synthetic `integration.connection_test` event (`sourcetype: "sovaeye:security:healthcheck"`) strictly through Stage 7C `safeHttpRequest` with DNS IP pinning, strict TLS verification (`rejectUnauthorized: true`), disabled redirects (`followRedirects: false`), server network policy enforcement, disabled-state preservation, and zero operational finding creation.
- **Operator-Authenticated Admin REST API (`src/integrations/splunk/splunkAdminRouter.ts`, mounted in `server.ts`):** 10 operator-authenticated endpoints under `/api/integrations/splunk*` plus real Splunk HEC posture in `/api/admin/integrations`. Rejects client-supplied private-network policy overrides (`HTTP 400 SPLUNK_SERVER_POLICY_ONLY`).
- **Enterprise Administration UI (`src/components/integrations/SplunkIntegrationTab.tsx`):** Accessible from both **Administration → Splunk HEC** (`AdministrationView.tsx`) and **Integrations → Splunk HEC** (`IntegrationsView.tsx`), with audit filtering wired in `AuditGovernanceTab.tsx`.

### Explicitly Deferred (NOT Implemented in Phase D)
- **Phase E Operational Event Fan-Out:** No automatic subscriptions or event fan-out from assessments, findings, or infrastructure runs to Splunk HEC.
- **CIM / Splunk ES Notable Events:** No Splunk Common Information Model (CIM) field mapping or Splunk ES Notable Event creation.
- **Indexer Acknowledgment (`useACK=1`):** Strictly fixed to `useACK=0`; attempts to enable `indexerAckEnabled: true` are rejected with HTTP `400`.
- **Browser Network Policy Mutation:** Private host/CIDR allowlists are strictly read-only from server environment configuration (`SOVAEYE_SPLUNK_ALLOWED_*`) and cannot be edited from the API or browser UI.
- **Arbitrary Event Publishing:** No GUI form to publish arbitrary custom events into Splunk.
- **New Database Migrations:** Reused existing Migration v6 (`splunk_integrations`) without adding a new schema version.

---

## 2. Architecture & Component Map

| Layer | File | Responsibility |
| --- | --- | --- |
| **Delivery Queue Extension** | `src/integrations/delivery/types.ts`, `src/integrations/delivery/deliveryQueueRepository.ts` | Added optional parameterized `createdAfter` / `createdBefore` ISO-8601 UTC date-range filters to `listDeliveries()`. |
| **Types & Contracts** | `src/integrations/splunk/types.ts` | Added `CreateSplunkIntegrationInput`, `UpdateSplunkIntegrationInput`, `SplunkConnectionTestResult`, and `SplunkAdminStatusSummary`. |
| **HEC Transport Test** | `src/integrations/splunk/splunkHecProvider.ts` | Added `sendConnectionTest(...)` reusing Phase B destination classification, Phase C response classification, and Stage 7C `safeHttpRequest`. |
| **Repository & Resolver** | `src/integrations/splunk/splunkIntegrationRepository.ts` | Parameterized SQLite CRUD + `SplunkCredentialResolver` implementation using `ProviderSecretVault` AES-256-GCM encryption. |
| **Management Service** | `src/integrations/splunk/splunkIntegrationService.ts` | Orchestrates CRUD, enable/disable, token rotation, controlled test execution, scoped delivery history (`splunk-hec://<id>`), and audit recording. |
| **Admin Express Router** | `src/integrations/splunk/splunkAdminRouter.ts` | Authenticated Express router enforcing `requireOperator`, server-only network policy guard, input/pagination validation, and secret scrubbing. |
| **Runtime & Server Wiring** | `src/ops/index.ts`, `server.ts` | Instantiates `SplunkIntegrationService` on `OperationalRuntime`, registers `SplunkHecProvider` on `DeliveryEngine`, mounts `/api/integrations/splunk`, updates `/api/admin/integrations`. |
| **Enterprise UI** | `src/components/integrations/SplunkIntegrationTab.tsx`, `src/components/AdministrationView.tsx`, `src/components/IntegrationsView.tsx`, `src/components/admin/IntegrationsAdminTab.tsx`, `src/components/admin/AuditGovernanceTab.tsx`, `src/components/admin/adminTypes.ts` | Complete dark-first dual-theme administrative UI, read-only policy display, masked token entry/rotation, inline test diagnostics, scoped read-only delivery history + slide-over inspection drawer, and audit filter. |

---

## 3. Credential Encryption & Secret Protection

- **Single Vault Reuse:** Reuses Stage 8N.1 `ProviderSecretVault` (`src/ai/secretVault.ts`) with AES-256-GCM authenticated encryption, fresh 12-byte random IVs per write, 16-byte authentication tags, and per-integration Additional Authenticated Data (`splunk_integration:<id>:hec_token`).
- **Fail-Closed Posture:** When `SOVAEYE_PROVIDER_SECRET_KEY` is missing or invalid, create/rotate/test operations fail closed with HTTP `503` (`SECRET_VAULT_UNAVAILABLE`), and the UI displays an explicit warning banner (`data-testid="splunk-vault-warning"`). Key rotation via `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` continues to work transparently.
- **Edit vs. Rotate Semantics:**
  - Updating metadata (`name`, `description`, `hecEndpointUrl`, `targetIndex`, `defaultSource`, `hostOverride`, `enabled`) while omitting `hecToken` preserves the existing encrypted token untouched.
  - Providing a new `hecToken` encrypts it with a fresh IV, updates the masked hint (`••••-xxxx`), and resets `lastTestStatus` to `untested` so operators must re-verify the rotated credential.
- **Zero Plaintext Exposure:**
  - Public SQLite queries (`SELECT`) never return ciphertext, IV, or auth tag.
  - API responses return only `hecTokenMaskedHint` (e.g., `••••-6666`) and `hecTokenConfigured: true`.
  - Browser input uses `type="password"` with `autoComplete="new-password"`, is never prefilled on edit, is cleared immediately on submit/close, and is never written to `localStorage` or `sessionStorage`.
  - Error responses, stored `last_test_error`, and audit log entries are scrubbed through `scrubSplunkSecrets`.

---

## 4. Server-Managed Network Policy & Controlled HEC Testing

### Server-Only Outbound Policy
Splunk destinations are validated strictly against server environment configuration:
- `SOVAEYE_SPLUNK_ALLOWED_HOSTS` — Approved Public HTTPS hostnames (must resolve exclusively to public routable IPs).
- `SOVAEYE_SPLUNK_ALLOWED_INTERNAL_HOSTS` + `SOVAEYE_SPLUNK_ALLOWED_PRIVATE_CIDRS` — Narrowly scoped RFC1918 IPv4 internal destinations (explicitly opt-in; loopback, link-local, cloud metadata `169.254.169.254`, CGNAT, IPv6 ULA, and raw IP literals remain unconditionally blocked).
- Any API request containing network-policy fields (`allowedHosts`, `allowedInternalHosts`, `allowedPrivateIpv4Cidrs`, `allowPrivateNetwork`, `destinationScope`, etc.) is rejected with HTTP `400` (`SPLUNK_SERVER_POLICY_ONLY`).

### Controlled Connection Test (`POST /api/integrations/splunk/:id/test`)
- Executes strictly through Stage 7C `safeHttpRequest` with DNS resolution pinning, `rejectUnauthorized: true`, and `followRedirects: false`.
- Sends a minimal synthetic healthcheck event (`event_type: "integration.connection_test"`, `sourcetype: "sovaeye:security:healthcheck"`, `indexer_ack_mode: "useACK=0"`).
- Preserves the integration's `enabled` state (testing a disabled integration does not enable it).
- Does **not** enqueue an operational delivery job and does **not** create `assessment_findings` rows.
- Explicitly communicates `useACK=0` semantics: HTTP `200` with Splunk HEC JSON `{"code": 0}` confirms HEC endpoint acceptance only and does not confirm Splunk indexing or searchability.

---

## 5. Authenticated REST API Contracts & Auth Model

All endpoints under `/api/integrations/splunk` require operator authentication via `requireInfrastructureOperator` (`Authorization: Bearer <token>`, HTTP `401 AUTHENTICATION_REQUIRED` when missing, malformed, or revoked).

| Method & Path | Purpose |
| --- | --- |
| `GET /api/integrations/splunk` | List integrations (public metadata + masked token hint), `vaultStatus`, read-only `networkPolicy`, and status `summary`. |
| `POST /api/integrations/splunk` | Validate destination/token, enforce `useACK=0`, encrypt HEC token via `ProviderSecretVault`, persist integration, emit `splunk_integration.created`. |
| `GET /api/integrations/splunk/:id` | Retrieve single integration metadata (no secret fields). |
| `PUT /api/integrations/splunk/:id` | Update metadata, optionally rotate HEC token (preserving existing encrypted token when omitted), emit `splunk_integration.updated` / `splunk_integration.token_rotated`. |
| `POST /api/integrations/splunk/:id/enable` | Enable integration, emit `splunk_integration.enabled`. |
| `POST /api/integrations/splunk/:id/disable` | Disable integration, emit `splunk_integration.disabled`. |
| `PATCH /api/integrations/splunk/:id/enabled` | Explicitly set `enabled: boolean`. |
| `DELETE /api/integrations/splunk/:id` | Permanently delete integration and encrypted token, cancel queued deliveries for `splunk-hec://<id>`, emit `splunk_integration.deleted`. |
| `POST /api/integrations/splunk/:id/test` | Run controlled Stage 7C HEC connectivity test, persist honest test status, emit `splunk_integration.test_started` + `test_succeeded` / `test_failed`. |
| `GET /api/integrations/splunk/:id/deliveries` | Read-only delivery history strictly scoped to `providerType = 'splunk_hec'` and `destinationRef = 'splunk-hec://<id>'`, with `status`, `from`/`to` UTC date range, and `limit`/`offset` pagination. |

### Authentication & CSRF Architecture (Honest Limitations)
- SoVaEye uses a **single-operator salted-scrypt authentication model** (`multiUserRbacAvailable: false`). Multi-user RBAC, SSO/OIDC, and external KMS are not implemented in this `Pilot-Ready` build.
- Operator tokens are kept strictly in browser memory (`OperatorAuthContext`) and transmitted exclusively via explicit `Authorization: Bearer <token>` headers (not ambient session cookies), avoiding cookie-based CSRF exposure while enforcing strict `401` checks on every administrative route.

---

## 6. Honest Status Taxonomy & Delivery History Isolation

- **Honest Status Indicators:** An enabled integration is **never** displayed as green/verified merely because `enabled === true`. Statuses explicitly distinguish: `untested`, `test_successful` (with `useACK=0` disclaimer), `invalid_token`, `token_disabled`, `invalid_configuration`, `tls_error`, `ssrf_blocked`, `redirect_rejected`, `timeout`, `network_error`, `hec_error`, and `vault_unavailable`.
- **Scoped Read-Only Delivery History:** `GET /api/integrations/splunk/:id/deliveries` enforces strict server-side scoping to `destination_ref = 'splunk-hec://<id>'` on the shared Stage 8O-A `webhook_deliveries` table. Deliveries belonging to other Splunk integrations, Slack, or Generic Webhooks can never appear. Operators can filter by status and UTC date range, paginate, and open the read-only `Splunk Delivery Inspection` drawer to review attempt timelines and redacted payloads.

---

## 7. Verification Results

### Automated Tests & Static Checks
| Check | Result | Notes |
| --- | --- | --- |
| `npx tsc --noEmit` (`npm run lint`) | **PASS (0 errors)** | Clean across all backend, frontend, and test files. |
| `vite build` (`compile_applet`) | **PASS** | Clean production frontend bundle. |
| Stage 8O-C Phase D tests (`src/integrations/splunk/stage8oc.admin.test.ts`) | **5 / 5 PASS** | Covers CRUD/encryption/restart persistence, fail-closed validation/vault/`useACK=1`, all controlled HEC test scenarios (200+code 0, code 6, 401, 403, 302 redirect, timeout, DNS failure, policy block, secret scrubbing, real local self-signed TLS rejection, loopback SSRF block), and Admin REST API auth/policy-smuggling/audit/delivery-isolation. |
| Stage 8O-C Phase C tests | **8 / 8 PASS** | Zero regressions. |
| Stage 8O-C Phase B tests | **8 / 8 PASS** | Zero regressions. |
| Stage 8O-B Slack tests | **7 / 7 PASS** | Zero regressions. |
| Stage 8O-A Delivery Engine tests | **12 / 12 PASS** | Zero regressions. |
| Stage 7C `safeHttpClient` tests | **16 / 16 PASS** | Zero regressions. |
| **Full Repository Test Suite** | **420 / 420 PASS** | 49 suites, 0 failed, 0 skipped (`npx tsx --test`). |

### Headless Chromium Browser E2E Verification (`playwright-cli`)
Verified live against real production `server.ts` + SQLite WAL + built `dist/` bundle across Desktop (`1440×900`) and Mobile (`390×844`):
- Unauthenticated access to **Administration → Splunk HEC** and **Integrations → Splunk HEC** renders clean authentication gates (`admin-auth-gate`, `splunk-auth-gate`) and receives `HTTP 401 AUTHENTICATION_REQUIRED` from `/api/integrations/splunk`.
- Operator sign-in, Vault Ready posture (`splunk-vault-ready`), and read-only Server Network Policy (`splunk-hec.example.com`) verified.
- Validation rejection of non-HTTPS URL (`http://...`) surfaces inline error (`splunk-form-error`) cleanly.
- Create integration, password-masked token input (`type="password"`), masked hint (`••••-6666`), and **0** plaintext tokens in DOM, `localStorage`, or `sessionStorage`.
- Controlled **Test Connection** invokes real Stage 7C transport, renders a single structured `Connection Test Result` panel with `useACK=0` delivery semantics note and honest failure diagnostics.
- **Edit without token** preserves existing encrypted token; **Rotate token** immediately updates masked hint (`••••-ffff`) and resets test status to `Untested`.
- **Enable/Disable** toggle updates cleanly; **Delete** requires explicit `ConfirmDialog` confirmation.
- **Integration-Scoped Delivery History** displays strictly `splunk-hec://<id>` deliveries, blocks cross-integration deliveries (`deliv-splunk-other-99` absent), opens `Splunk Delivery Inspection` drawer with redacted payload, and renders with **zero horizontal overflow** (`scrollWidth <= innerWidth`) on both Desktop (`1440×900`) and Mobile (`390×844`), **0** page errors, and **0** unexpected console errors.
- **Real Splunk Enterprise / Splunk Cloud workspace verification:** **NOT VERIFIED** (no external Splunk instance exists in the isolated build environment).
