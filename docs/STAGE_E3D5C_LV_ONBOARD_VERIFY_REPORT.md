# SoVaEye — Stage E3-D5C-LV-ONBOARD-VERIFY: Runtime Readiness & Single Connectivity Verification Report

**Product:** SoVaEye Enterprise  
**Integration:** Approved Non-Production Splunk ES 8.x  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Inspection Timestamp (UTC):** `2026-12-15T13:32:52.147Z`  
**Final Status:** **`BLOCKED — OPERATOR CONFIGURATION STILL REQUIRED`**

---

## Executive Separation: External Tenant vs. Local Runtime vs. Live Observations

| Layer | Observed State | Notes |
| --- | --- | --- |
| **External Splunk ES 8.x Tenant** | **AVAILABLE & APPROVED** | Approved non-production tenant exists externally; **not** reported as unavailable. |
| **SoVaEye Runtime Readiness (Local Inspection)** | **BLOCKED (OPERATOR CONFIG PENDING)** | SoVaEye server is running (`127.0.0.1:3000` `/api/health` → `HTTP 200`), but host env vars (`SOVAEYE_PROVIDER_SECRET_KEY`, `SOVAEYE_SPLUNK_ES_ALLOWED_*`) are still unset and `splunk_es_integrations` contains `0` rows. |
| **Live Splunk Observations** | **NOT EXECUTED (`0` LIVE REQUESTS)** | Stopped at Section 2 Mandatory Preflight before issuing `POST /api/integrations/splunk-es/:id/test`. |

---

## 1. Environment Readiness & Allowlist Validation Result

Inspected directly via `loadSplunkEsTrustedNetworkPolicy(process.env)` and `summarizeSplunkEsNetworkPolicy()` without exposing any secrets:

| Check / Environment Variable | Configured? | Validator Result |
| --- | --- | --- |
| Local SoVaEye Server Process (`GET http://127.0.0.1:3000/api/health`) | Running (`HTTP 200`, `uptimeSeconds: 216`) | Healthy; `.env` and `.env.local` absent |
| `SOVAEYE_PROVIDER_SECRET_KEY` | **NO** | **FAIL** — Required 32-byte key missing (`HTTP 503` fail-closed) |
| `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` | **NO** *(optional)* | Not configured |
| `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` | **NO** | `allowedPublicHosts: []` — all public/Cloud ES destinations blocked |
| `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` | **NO** | `allowedInternalHosts: []` — all internal On-Premises destinations blocked |
| `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` | **NO** | `allowedPrivateIpv4Cidrs: []` (`privateDestinationsEnabled: false`) |
| `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` | **NO** *(optional)* | Default active: `[8089, 443]` |
| `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` | **NO** *(optional)* | `customCaConfigured: false` (system root CAs only) |
| Strict TLS & Redirect Policy | Active | `tlsVerificationRequired: true`, `redirectsAllowed: false` |

---

## 2. SecretVault Validation Result

Verified directly via `ProviderSecretVault.getStatus()`:

- **`configured`:** `false`
- **`valid`:** `false`
- **`persistentStorageEnabled`:** `false`
- **`algorithm`:** `aes-256-gcm` (`keySource: 'environment_variable'`, `envVarName: 'SOVAEYE_PROVIDER_SECRET_KEY'`)
- **`keyFingerprint`:** `null`
- **Sanitized Error:** `SOVAEYE_PROVIDER_SECRET_KEY is not set. Configure a 32-byte key (64 hex chars or 44-char base64) in the server environment...`

---

## 3. Integration Registration Result & Deployment Type

Inspected `./data/sovaeye.sqlite` using strictly read-only access (`PRAGMA query_only = ON`) querying non-secret metadata columns only (zero encrypted credential/IV/authTag columns queried or exported):

- **`splunk_es_integrations` Row Count:** **`0`** (`[]`)
- **Deployment Type:** **UNREGISTERED IN RUNTIME** (no integration row present to identify On-Premises vs. Splunk Cloud target).
- **Required Operator Action:** An authorized operator holding `splunk_es.manage` must configure the host environment variables above, restart the SoVaEye server process, and complete integration registration through **Administration → Integrations** (`/api/integrations/splunk-es`) using the existing authenticated SecretVault workflow. No fake integration or credential was fabricated.

---

## 4. Single Connectivity-Test, TLS, Authentication, ES Version & Capability Results (Live Observations)

| Live Validation Item | Result |
| --- | --- |
| **Single Connectivity Test (`POST /api/integrations/splunk-es/:id/test`)** | **NOT EXECUTED** (halted at Section 2 Mandatory Preflight) |
| **Number of Live Splunk Requests Sent** | **`0`** |
| **Live TLS Certificate & Hostname Verification** | **NOT EXECUTED** (`ZERO_INSECURE_DEFAULTS` verified in local code) |
| **Live Authentication Result** | **NOT EXECUTED** |
| **Detected Deployment Type & ES Version** | **NOT AVAILABLE (NOT EXECUTED)** |
| **Sanitized Capability Detection Output** | **NOT AVAILABLE (NOT EXECUTED)** |
| **Sanitized Live Errors** | **NONE** (zero outbound network requests attempted) |

---

## 5. Mutation Safeguard Status (Local Code Verification)

All four Investigation mutation safeguards remain **CLOSED** (`ZERO_INSECURE_DEFAULTS` verified across `server.ts` and `src/integrations/splunk/`):

1. **Capability Registry (`splunkEsCapabilityRegistry.ts`):** `mission_control_investigation_update` remains forced to `deferred` (+ Cloud limitation notice on Cloud).
2. **Mutation Router (`server.ts:2254`, `splunkEsAdminRouter.ts`, `splunkEsInvestigationMutationRouter.ts`):** `enableDeferredInvestigationWriteRoutes` remains `false` (routes unmounted → `404`).
3. **Mutation Service (`src/ops/index.ts:188–195`, `splunkEsInvestigationMutationService.ts`):** `allowDeferredWriteForTesting` remains `false` (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).
4. **REST Mutation Client (`splunkEsRestClient.ts:710`):** `liveVerifiedWriteGateOpen` remains `false` (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).

Zero Splunk state-changing operations occurred, and Stage **E3-D5D** has **not** started.

---

## 6. Remaining Blockers (Operator Configuration Checklist)

1. **Set `SOVAEYE_PROVIDER_SECRET_KEY`** (32-byte hex or base64 key) in the SoVaEye server runtime environment so `ProviderSecretVault.getStatus()` reports `configured: true, valid: true`.
2. **Set Scoped Outbound Allowlist Env Vars** for the approved non-production ES 8.x deployment:
   - **On-Premises:** `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` + `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` (+ `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` if internal PKI).
   - **Splunk Cloud:** `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` (with ACS `search-api` IP allowlist confirmed).
3. **Restart the SoVaEye Server Process** so the running process loads the updated environment.
4. **Register the Approved Non-Production Integration** via the existing authenticated Administration → Integrations workflow (`/api/integrations/splunk-es`, `splunk_es.manage`) using a dedicated least-privilege bearer token.

Once those four operator actions are complete, re-running Stage E3-D5C-LV-ONBOARD-VERIFY will execute the single connectivity test (`POST /api/integrations/splunk-es/:id/test`).

---

## Final Status

`BLOCKED — OPERATOR CONFIGURATION STILL REQUIRED`
