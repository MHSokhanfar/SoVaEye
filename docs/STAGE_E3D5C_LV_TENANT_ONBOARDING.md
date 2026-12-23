# SoVaEye — Stage E3-D5C-LV-OPS: Authorized Tenant Onboarding & Live Validation Preparation

**Stage:** E3-D5C-LV-OPS (Operational Onboarding Only)  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Final Status:** **`BLOCKED — LIVE TENANT REQUIRED`**  
**Source Code / Schema / RBAC / Gate Changes:** **NONE**

```text
Mutation Activation: NOT AUTHORIZED
Production Mutation Execution: DISABLED
Live Mutation Requests: ZERO
Separate Product Owner Approval Required: YES
```

---

## 1. Environment Identity

Direct non-secret inspection of `data/sovaeye.sqlite`, `.env`, and runtime environment variables confirmed that **no authorized non-production Splunk ES 8.x environment has been supplied or configured**:

| Environment Check | Observed State | Status |
| --- | --- | --- |
| `splunk_es_integrations` rows in `data/sovaeye.sqlite` | `0` | No tenant onboarded |
| SecretVault master key (`SOVAEYE_PROVIDER_SECRET_KEY`) | Unset | Required before onboarding |
| Outbound allowlist env vars (`SOVAEYE_SPLUNK_ES_ALLOWED_*`) | Unset | Required before onboarding |
| Custom CA path env var (`SOVAEYE_SPLUNK_ES_CA_CERT_PATH`) | Unset | Optional (On-Premises internal PKI only) |
| `.env` Splunk / Vault entries | `0` | None configured |
| Authorized Non-Production ES 8.x Tenant Available | **NO** | **BLOCKED — LIVE TENANT REQUIRED** |

Per Section 2 (*Tenant Availability Gate*), zero simulated integrations were created, zero fake credentials were inserted, zero connectivity results were fabricated, and zero runtime source code was modified.

---

## 2. Deployment Type (Independent Environment Tracking)

| Property | Splunk ES 8.x On-Premises | Splunk Cloud with Splunk ES 8.x |
| --- | --- | --- |
| **Onboarded Integration ID** | `NONE` | `NONE` |
| **Target Environment Classification** | `NOT PROVIDED` | `NOT PROVIDED` |
| **Deployment Type** | `on_prem` — `NOT ONBOARDED` | `cloud` — `NOT ONBOARDED` |
| **Splunk / ES Version** | `NOT TESTED — UNAVAILABLE` | `NOT TESTED — UNAVAILABLE` |
| **Expected Adapter (Post-Discovery)** | `es8_adapter` | `es8_cloud_restricted` |
| **Cloud REST API Availability** | `N/A` | **UNVERIFIED (NOT ASSUMED)** |

---

## 3. Connectivity Test Evidence

- **Actual Live Connectivity Test (`POST /api/admin/integrations/splunk-es/:id/test`):** **NOT EXECUTED** (`0` live HTTP requests sent; `0` real HTTP status codes observed).
- **Distinction from Local Automated Tests:** Prior local automated verification (`529/529` repository tests, including `16/16` Stage E3-D5C and `8/8` Stage E3-C local unit/mock/OpenSSL-loopback tests) validates local code paths only and does **not** constitute live Splunk connectivity evidence.

---

## 4. Authentication Result

- **Live Authentication Status:** **NOT TESTED — LIVE TENANT REQUIRED**.
- **Supported Onboarding Policy (Ready Once Tenant Is Provided):** Token-only authentication (`bearer_token` or `splunk_token`) encrypted via SecretVault; username/password credentials and Splunk HEC token reuse remain strictly prohibited.

---

## 5. TLS Verification Result

- **Live TLS / Certificate Chain / Hostname / DNS Pinning / Redirect Verification:** **NOT TESTED — LIVE TENANT REQUIRED**.
- **Active Security Posture Verified:** Strict TLS verification (`rejectUnauthorized: true`), Stage 7C DNS pinning, and redirect rejection (`SPLUNK_ES_REDIRECT_BLOCKED`) remain enforced with `ZERO_INSECURE_DEFAULTS` under `src/integrations/splunk/`.

---

## 6. Service-Account Permission Scope

- **Remote Splunk Service-Account Scope:** **NOT TESTED — LIVE TENANT REQUIRED**.
- **Required Least-Privilege Scope Upon Onboarding:** Read-only discovery (`/services/server/info`, `/services/apps/local`) and authorized read-only Mission Control Investigation & Notes endpoints (`/servicesNS/nobody/missioncontrol/public/v2/investigations*`) without `admin`, `sc_admin`, or state-changing privileges.

---

## 7. SecretVault Integration Status

- **Authoritative Credential Store:** Existing SoVaEye `ProviderSecretVault` (AES-256-GCM with per-integration AAD `splunk_es_integration:<id>:auth:<authenticationType>:v1`), exposed exclusively through SoVaEye Administration (`POST /api/admin/integrations/splunk-es` and `POST /api/admin/integrations/splunk-es/:id/rotate-credential`). No second credential-storage mechanism was introduced.
- **Current Operational State:** **NOT PROVISIONED** (`SOVAEYE_PROVIDER_SECRET_KEY` is not yet set in the runtime environment and `0` Splunk ES integrations exist in `data/sovaeye.sqlite`).
- **Operator Onboarding Reference:** Follow `docs/STAGE_E3D5C_ENVIRONMENT_READINESS.md` Section 2 once an authorized non-production tenant is available.

---

## 8. Capability Detection Results

- **Actual Live Capability Detection:** **NOT EXECUTED — LIVE TENANT REQUIRED**.
- **All Four Mutation Safeguards Verified Closed (`ZERO_INSECURE_DEFAULTS`):**
  1. **Capability Registry (`splunkEsCapabilityRegistry.ts`):** `mission_control_investigation_update` remains forced to `deferred` (with Cloud limitation notice applied on Cloud deployments).
  2. **Mutation Router (`splunkEsAdminRouter.ts` / `splunkEsInvestigationMutationRouter.ts`):** `enableDeferredInvestigationWriteRoutes` defaults to `false` (write/reconcile `POST` routes unmounted → `404`).
  3. **Mutation Service (`splunkEsIntegrationService.ts` / `splunkEsInvestigationMutationService.ts`):** `allowDeferredWriteForTesting` defaults to `false` (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).
  4. **REST Mutation Client (`splunkEsRestClient.ts`):** `liveVerifiedWriteGateOpen` remains closed (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).

---

## 9. Outstanding Blockers

1. **No Authorized Non-Production Splunk ES 8.x Tenant Supplied:** Neither an On-Premises ES 8.x instance nor a Splunk Cloud ES 8.x stack is configured or reachable.
2. **Host Runtime Environment Prerequisites Unset:** `SOVAEYE_PROVIDER_SECRET_KEY` and scoped outbound allowlist variables (`SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` / `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` / `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` / `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS`, plus `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` if On-Premises internal PKI is used) are not provisioned yet.
3. **Splunk Cloud REST & ACS Allowlist Unverified:** Independent verification on an actual Splunk Cloud ES 8.x tenant (including ACS `search-api` IP allowlisting) remains pending.
4. **Pre-Live Technical Watchpoints Pending Live Read-Only Evidence:** Investigation ID `@` character grammar (`splunkEsSecurity.ts`) and raw ID vs. display label representation for `status`/`disposition` (`splunkEsInvestigationService.ts` / `splunkEsInvestigationMutationService.ts`) remain intentionally unchanged until live Stage E3-D5C-LV-R2 evidence is captured.

---

## 10. Read-Only Validation Readiness Decision

**Final Status:** **`BLOCKED — LIVE TENANT REQUIRED`**

Stage **E3-D5C-LV-R2** (*Live Investigation API Read-Only Validation*) cannot begin until an authorized non-production Splunk ES 8.x tenant (On-Premises and/or Splunk Cloud) is provisioned through SoVaEye's authenticated SecretVault administration workflow and passes read-only connectivity verification.

---

## Mandatory Stop Gate

- `mission_control_investigation_update` remains **deferred**.
- All four Mutation safeguards remain **closed**.
- `liveVerifiedWriteGateOpen` remains **closed**.
- Zero state-changing requests were executed; Stage E3-D5D has **not** started; Production Readiness is **not** claimed.

`Mutation Activation: NOT AUTHORIZED`

`Production Mutation Execution: DISABLED`

`Live Mutation Requests: ZERO`

`Separate Product Owner Approval Required: YES`
