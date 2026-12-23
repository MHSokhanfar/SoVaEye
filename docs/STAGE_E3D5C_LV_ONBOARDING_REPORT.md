# SoVaEye — Stage E3-D5C-LV-ONBOARD: Approved Tenant Runtime Onboarding Report

**Product:** SoVaEye Enterprise  
**Integration:** Splunk Enterprise Security 8.x  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Inspection Timestamp (UTC):** `2026-12-14T10:33:47.908Z`  
**Final Status:** **`BLOCKED — SECRET OR ENVIRONMENT CONFIGURATION MISSING`**

---

## Executive Separation of States

| Layer | Current Status | Details |
| --- | --- | --- |
| **1. External Tenant Availability** | **AVAILABLE & APPROVED** | Non-production Splunk ES 8.x tenant exists externally and is explicitly approved by the Product Owner for read-only validation. |
| **2. SoVaEye Runtime Onboarding** | **BLOCKED (CONFIG MISSING)** | This SoVaEye runtime lacks `SOVAEYE_PROVIDER_SECRET_KEY` (SecretVault master key), scoped outbound host/CIDR allowlists (`SOVAEYE_SPLUNK_ES_ALLOWED_*`), and operator-submitted integration registration in `splunk_es_integrations` (`0` rows). |
| **3. Live Connectivity Validation** | **NOT EXECUTED (`0` LIVE REQUESTS)** | Halted before registration and connectivity test per Sections 3–4; zero network traffic sent to the shared Splunk tenant. |

---

## 1. Runtime Configuration Readiness & Existing Implementation Truth

Verified directly against the live runtime (`ProviderSecretVault.getStatus()`, `loadSplunkEsTrustedNetworkPolicy()`, `summarizeSplunkEsNetworkPolicy()`) and source modules (`src/ai/secretVault.ts`, `src/integrations/splunk/es/splunkEsSecurity.ts`, `src/integrations/splunk/es/splunkEsAdminRouter.ts`, `src/integrations/splunk/es/splunkEsCredentialResolver.ts`, `src/components/admin/IntegrationsAdminTab.tsx`, `server.ts`, `src/ops/index.ts`):

| Environment Variable | Required? | Exact Accepted Format (Code-Verified) | Currently Configured? | Passes Existing Validation? |
| --- | --- | --- | --- | --- |
| **`SOVAEYE_PROVIDER_SECRET_KEY`** | **Required** *(no default)* | Exactly `32` bytes encoded as `64` hex chars (`^[0-9a-fA-F]{64}$`) or `43–44` canonical base64 chars (`^[A-Za-z0-9+/=_-]{43,44}$`). Optional rotation companion: `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`. | **NO** | **NO** — `ProviderSecretVault` reports `configured: false, valid: false` and fails closed (`HTTP 503`). |
| **`SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS`** | **Required for Splunk Cloud / public endpoints** | Comma-separated exact public FQDNs or dot-prefixed suffixes (e.g., `<stack>.splunkcloud.com`). Rejects raw IP literals, loopback/metadata hosts, and `.internal`/`.local`/`.localdomain`. | **NO** | Empty parse (`allowedPublicHosts: []`); **blocks all public Splunk ES destinations**. |
| **`SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`** | **Required for On-Premises private endpoints** | Comma-separated exact internal FQDNs or dot-prefixed suffixes. **Must** be paired with `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`. Rejects raw IP literals and loopback/metadata hosts. | **NO** | Empty parse (`allowedInternalHosts: []`); **blocks all private destinations** (`privateDestinationsEnabled: false`). |
| **`SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`** | **Required when internal hosts are configured (On-Premises)** | Comma-separated RFC 1918 IPv4 CIDRs (`/8`–`/32` strictly inside `10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`). Rejects loopback, link-local/metadata, public IPs, and IPv6. | **NO** | Empty parse (`allowedPrivateIpv4Cidrs: []`). |
| **`SOVAEYE_SPLUNK_ES_ALLOWED_PORTS`** | **Optional** *(defaults to `[8089, 443]`)* | Comma-separated TCP port integers `1..65535` (`^\d{1,5}$`). | **NO** *(default active)* | **YES (Default)** — resolves to `[8089, 443]`. |
| **`SOVAEYE_SPLUNK_ES_CA_CERT_PATH`** | **Optional** *(On-Premises internal PKI only; unsupported on Cloud)* | Server filesystem path to a regular PEM file (`1 byte–2 MB`, valid `crypto.X509Certificate` blocks only, zero private keys). | **NO** | Empty parse (`customCaConfigured: false`; system root CAs only). |

- **Additional Verified Runtime Endpoints & RBAC:**
  - **Registration API (`server.ts:2254`):** `POST /api/integrations/splunk-es` (requires Stage 8P `splunk_es.manage`; rejects client-supplied allowlists/CA paths/TLS flags/passwords with `400 SPLUNK_ES_FORBIDDEN_FIELD`).
  - **Administration UI (`src/components/admin/IntegrationsAdminTab.tsx:293–296`):** **Administration → Integrations** displays `splunk_es_rest` health/status and points to `/api/integrations/splunk-es` (onboarding uses the authenticated `/api/integrations/splunk-es` API).
  - **Credential Encryption (`src/integrations/splunk/es/splunkEsCredentialResolver.ts`):** AES-256-GCM via `ProviderSecretVault` with isolated per-integration AAD `splunk_es_integration:<id>:auth:<authenticationType>:v1` (`bearer_token` or `splunk_token`, `16–4096` printable ASCII chars, no scheme prefix, never reusing HEC tokens).
  - **Connectivity Test Endpoint (`src/integrations/splunk/es/splunkEsAdminRouter.ts:354`):** `POST /api/integrations/splunk-es/:id/test` (requires `splunk_es.manage`, rate-limited `6/min`, strict TLS `rejectUnauthorized: true`, redirects blocked).
  - **Read-Only Capability & Investigation Permissions:** `splunk_es.view` (capability report), `splunk_es.investigations.view` (read-only Investigation/Notes retrieval).

---

## 2. Missing Environment Prerequisites

1. **`SOVAEYE_PROVIDER_SECRET_KEY`** is unset in the SoVaEye server runtime (blocks all SecretVault encryption/persistence).
2. **Scoped Outbound Host/CIDR Allowlist Variables** are unset for the approved tenant:
   - If the approved tenant is **Splunk ES 8.x On-Premises**: `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` + `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` (plus `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` if internal PKI is used).
   - If the approved tenant is **Splunk Cloud ES 8.x**: `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` (and Splunk Cloud ACS `search-api` IP allowlisting on the tenant side).
3. **Authorized Operator Input via `/api/integrations/splunk-es`:** Real tenant `endpointUrl`, `deploymentType`, `authenticationType`, `customCaEnabled`, and dedicated least-privilege `credentialToken` have not yet been submitted by an authorized operator holding `splunk_es.manage`.

*(Per Section 3 & Section 4, no production keys or synthetic credentials were generated or invented, and no security controls were weakened.)*

---

## 3. SecretVault Readiness

- **Algorithm & Isolation:** `aes-256-gcm`, `keySource: 'environment_variable'`, `externalKmsIntegrated: false`, distinct AAD `splunk_es_integration:<id>:auth:<authenticationType>:v1`.
- **Current Runtime State:** **NOT READY** (`configured: false`, `valid: false`, `persistentStorageEnabled: false`, `keyFingerprint: null`). Fails closed (`HTTP 503`) until a valid 32-byte `SOVAEYE_PROVIDER_SECRET_KEY` is provided in the host environment.
- **Single Credential Store Preserved:** No second credential storage mechanism was introduced.

---

## 4. Integration Registration Status

- **`data/sovaeye.sqlite` → `splunk_es_integrations`:** **`0` rows registered** (`PRAGMA query_only = ON`, checked `2026-12-14T10:33:47.908Z`).
- **Registration State:** **NOT REGISTERED** (blocked on SecretVault master key, host allowlist variables, and authorized operator submission through `/api/integrations/splunk-es`).

---

## 5. Sanitized Connectivity Result

- **Connectivity Test Executed:** **NO** (skipped because prerequisites in Sections 3–4 are not yet configured in this runtime).
- **HTTP Status / Latency / Error Classification:** `NOT EXECUTED`.

---

## 6. Number of Live Requests

- **Total Live Splunk HTTP Requests Sent:** **`0`**

---

## 7. Resource Consumption Observations

- **Shared Splunk Tenant Impact:** **Zero** (`0` requests, `0` searches, `0` retries, `0` parallel calls).
- **Local Verification Footprint:** Single lightweight read-only Node/SQLite runtime inspection (~1s); zero test storms or benchmarks executed.

---

## 8. Mutation Safeguard Verification

All four Investigation mutation safeguards remain **CLOSED** (`ZERO_INSECURE_DEFAULTS` verified across `server.ts` and `src/integrations/splunk/`):

1. **Capability Registry (`splunkEsCapabilityRegistry.ts`):** `mission_control_investigation_update` forced to `deferred` (+ Cloud limitation notice on Cloud).
2. **Mutation Router (`server.ts:2254`, `splunkEsAdminRouter.ts`, `splunkEsInvestigationMutationRouter.ts`):** `enableDeferredInvestigationWriteRoutes` omitted → `false` (write/reconcile `POST` routes unmounted → `404`).
3. **Mutation Service (`src/ops/index.ts:188–195`, `splunkEsInvestigationMutationService.ts`):** `allowDeferredWriteForTesting` defaults to `false` (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).
4. **REST Mutation Client (`splunkEsRestClient.ts:710`):** `liveVerifiedWriteGateOpen` evaluates to `false` (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).

Stage **E3-D5D** remains **NOT STARTED**; zero state-changing Splunk operations were executed.

---

## 9. Outstanding Operator Actions (Exact Sequence to Complete Runtime Onboarding)

1. **Host Infrastructure Operator — Inject Required Runtime Environment Variables** (via secure host secret manager / container runtime config, never committed to source control or logs):
   - Set `SOVAEYE_PROVIDER_SECRET_KEY` to an operator-managed 32-byte key (`64` hex chars or `43–44` canonical base64 chars).
   - Set scoped outbound allowlists matching ONLY the approved non-production Splunk ES 8.x tenant:
     - **On-Premises:** `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`, `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`, optional `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS`, and (if internal PKI) `SOVAEYE_SPLUNK_ES_CA_CERT_PATH`.
     - **Splunk Cloud:** `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` and optional `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` (with ACS `search-api` IP allowlist confirmed).
   - Restart the SoVaEye server process so `ProviderSecretVault` and `loadSplunkEsTrustedNetworkPolicy()` load the configured variables.
2. **Authorized SoVaEye Operator (`splunk_es.manage`) — Register Integration via SecretVault API:**
   - Submit the real non-production tenant parameters and dedicated least-privilege bearer token directly to `POST /api/integrations/splunk-es` (without logging or saving the token in shell history/files) and confirm `HTTP 201` with masked hint (`••••XXXX`).
3. **Authorized SoVaEye Operator (`splunk_es.manage`) — Execute Single Connectivity Test:**
   - Execute `POST /api/integrations/splunk-es/:id/test` **once** and record sanitized status, latency, detected version/deployment, and capability output.
4. **Product Owner Gate — Authorize Full R2 Sequence:**
   - Only after single-shot connectivity succeeds, proceed with the minimal-request Stage **E3-D5C-LV-R2** Investigation & Notes read-only validation under existing read-only authorization and resource constraints.

---

## Final Status

`BLOCKED — SECRET OR ENVIRONMENT CONFIGURATION MISSING`
