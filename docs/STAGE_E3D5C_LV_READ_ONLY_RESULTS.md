# SoVaEye — Stage E3-D5C-LV-R1: Live Splunk ES 8.x Read-Only Validation Results

**Stage:** E3-D5C-LV-R1 (Strictly Read-Only)  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Final Decision:** **`BLOCKED — LIVE TENANT UNAVAILABLE`**  
**Runtime Code / Schema / RBAC / Gate Changes:** **NONE**

```text
Live Validation: READ-ONLY ONLY
Mutation Activation: NOT AUTHORIZED
Production Mutation Execution: DISABLED
E3-D5D: NOT STARTED
Separate Product Owner Approval Required: YES
```

---

## A. Environment Information (Mandatory Environment Gate Inspection)

Direct non-secret inspection of `data/sovaeye.sqlite`, `.env`, and runtime environment variables confirmed that **no authorized non-production Splunk ES 8.x environment is configured or reachable**:

| Property | Observed State (On-Premises ES 8.x) | Observed State (Splunk Cloud ES 8.x) |
| --- | --- | --- |
| **`splunk_es_integrations` rows in `data/sovaeye.sqlite`** | `0` | `0` |
| **SecretVault & ES Allowlist env keys configured** | `0` (`SOVAEYE_PROVIDER_SECRET_KEY`, `SOVAEYE_SPLUNK_ES_ALLOWED_*`, `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` unset; `.env` empty) | `0` |
| **Splunk Version** | `NOT TESTED — UNAVAILABLE` | `NOT TESTED — UNAVAILABLE` |
| **Splunk ES Version** | `NOT TESTED — UNAVAILABLE` | `NOT TESTED — UNAVAILABLE` |
| **Deployment Type** | `on_prem` — `NOT TESTED` | `cloud` — `NOT TESTED` |
| **Authentication Type** | `NOT TESTED — UNAVAILABLE` | `NOT TESTED — UNAVAILABLE` |
| **Service Account Permission Scope** | `NOT TESTED — UNAVAILABLE` | `NOT TESTED — UNAVAILABLE` |
| **Connectivity Result** | **BLOCKED — LIVE TENANT UNAVAILABLE** | **BLOCKED — LIVE TENANT UNAVAILABLE** |

Per Section 2 (*Mandatory Environment Gate — Stop Condition*), live network testing was halted immediately. Zero simulated live responses, fabricated HTTP statuses, or inferred compatibility claims were produced.

---

## B. Live API Compatibility Matrix

No live HTTP requests were issued because the Environment Gate stopped before live dispatch. All live columns remain strictly `NOT EXECUTED`:

| Endpoint | HTTP Method | Live HTTP Status | Live Response Behavior | Required SoVaEye Permission | Non-Sensitive Evidence | Compatibility Result |
| --- | --- | --- | --- | --- | --- | --- |
| `/services/server/info` | `GET` | `NOT EXECUTED` | `NOT TESTED` | `splunk_es.view` | Environment Gate halted (`0` integrations) | **BLOCKED — LIVE TENANT UNAVAILABLE** |
| `/services/apps/local` | `GET` | `NOT EXECUTED` | `NOT TESTED` | `splunk_es.view` | Environment Gate halted (`0` integrations) | **BLOCKED — LIVE TENANT UNAVAILABLE** |
| `/servicesNS/nobody/missioncontrol/public/v2/investigations` | `GET` | `NOT EXECUTED` | `NOT TESTED` | `splunk_es.investigations.view` OR `splunk_es.notables.view` | Environment Gate halted (`0` integrations) | **BLOCKED — LIVE TENANT UNAVAILABLE** |
| `/servicesNS/nobody/missioncontrol/public/v2/investigations/{id}` | `GET` | `NOT EXECUTED` | `NOT TESTED` | `splunk_es.investigations.view` OR `splunk_es.notables.view` | Environment Gate halted (`0` integrations) | **BLOCKED — LIVE TENANT UNAVAILABLE** |
| `/servicesNS/nobody/missioncontrol/public/v2/investigations/{id}/notes` *(E3-D5B read-only regression)* | `GET` | `NOT EXECUTED` | `NOT TESTED` | `splunk_es.investigations.view` OR `splunk_es.notables.view` | Environment Gate halted (`0` integrations) | **BLOCKED — LIVE TENANT UNAVAILABLE** |

*(Prohibited live methods — `POST` for Investigation updates, `PUT`, `PATCH`, `DELETE` — were never attempted and remain disabled.)*

---

## C. Investigation Field Matrix

No live Splunk ES 8.x Investigation payloads were retrieved; field formats are **not** inferred:

| Field | Live Raw Value Format | Live Display Label | Live Data Type | Observed Live Values | Validation Result |
| --- | --- | --- | --- | --- | --- |
| `status` | `UNVERIFIED LIVE` | `UNVERIFIED LIVE` | `UNVERIFIED LIVE` | `NONE (NOT EXECUTED)` | **NOT TESTED — LIVE TENANT REQUIRED** |
| `status_label` | `UNVERIFIED LIVE` | `UNVERIFIED LIVE` | `UNVERIFIED LIVE` | `NONE (NOT EXECUTED)` | **NOT TESTED — LIVE TENANT REQUIRED** |
| `disposition` | `UNVERIFIED LIVE` | `UNVERIFIED LIVE` | `UNVERIFIED LIVE` | `NONE (NOT EXECUTED)` | **NOT TESTED — LIVE TENANT REQUIRED** |
| `disposition_label` | `UNVERIFIED LIVE` | `UNVERIFIED LIVE` | `UNVERIFIED LIVE` | `NONE (NOT EXECUTED)` | **NOT TESTED — LIVE TENANT REQUIRED** |
| `urgency` | `UNVERIFIED LIVE` | `UNVERIFIED LIVE` | `UNVERIFIED LIVE` | `NONE (NOT EXECUTED)` | **NOT TESTED — LIVE TENANT REQUIRED** |
| `owner` | `UNVERIFIED LIVE` | `UNVERIFIED LIVE` | `UNVERIFIED LIVE` | `NONE (NOT EXECUTED)` | **NOT TESTED — LIVE TENANT REQUIRED** |
| `sensitivity` | `UNVERIFIED LIVE` | `UNVERIFIED LIVE` | `UNVERIFIED LIVE` | `NONE (NOT EXECUTED)` | **NOT TESTED — LIVE TENANT REQUIRED** |

Normalization (`splunkEsInvestigationService.ts`) and canonical lifecycle validation (`splunkEsInvestigationMutationService.ts`) remain **unchanged** pending live evidence.

---

## D. Identifier Validation (`@` Watchpoint)

| Check | Result |
| --- | --- |
| **Actual Live Investigation ID Pattern** | `NOT OBSERVED — LIVE TENANT UNAVAILABLE` |
| **Whether `@` Is Present in Live ES 8.x IDs** | `UNVERIFIED LIVE` |
| **Read-Only Retrieval Compatibility** | `UNVERIFIED LIVE` |
| **Changes Made to `SAFE_SPLUNK_RESOURCE_SEGMENT` / `validateSplunkEsInvestigationId()`** | **NONE** (remains fail-closed rejecting `@`, `@@notable@@`, and path metacharacters) |
| **Recommended Remediation** | None at this time. Do **not** modify `SAFE_SPLUNK_RESOURCE_SEGMENT` or `validateSplunkEsInvestigationId()` speculatively; re-evaluate only if real ES 8.x read-only responses demonstrate legitimate `@`-containing Investigation IDs while preserving ES 7.x `@@notable@@` rejection. |

---

## E. Security Validation

| Security Control | Local / Source Verification | Live Splunk ES 8.x Verification |
| --- | --- | --- |
| **TLS & Custom CA Validation** | **PASS (Local OpenSSL HTTPS Harness):** Trusted custom CA succeeds; untrusted self-signed fails closed; `ZERO_INSECURE_DEFAULTS` (`rejectUnauthorized: false` absent under `src/integrations/splunk/`). | **NOT TESTED — LIVE TENANT UNAVAILABLE** |
| **Authentication (Token-Only SecretVault)** | **PASS (Local Unit & Mock):** `bearer_token`/`splunk_token` AES-256-GCM with per-integration AAD; username/password rejected. | **NOT TESTED — LIVE TENANT UNAVAILABLE** |
| **Authorization (Option A Independent RBAC)** | **PASS (Local Express + Stage 8P IAM):** `splunk_es.investigations.view` independent from `splunk_es.investigations.manage`; `splunk_es.notables.view` backward-compatible on reads; `splunk_es.notables.manage` denied on investigation ledger/mutations (`403`). Production roles untouched. | **NOT TESTED — LIVE TENANT UNAVAILABLE** |
| **Redirect Blocking** | **PASS (Local Mock):** HTTP `302` fails closed (`SPLUNK_ES_REDIRECT_BLOCKED`). | **NOT TESTED — LIVE TENANT UNAVAILABLE** |
| **DNS Pinning & Host/Port/IP Restrictions** | **PASS (Stage 7C Safe HTTP Client):** Server-managed allowlists, RFC 1918 IPv4 CIDR scoping, loopback/metadata blocking enforced. | **NOT TESTED — LIVE TENANT UNAVAILABLE** |
| **Secret & Raw Note Redaction** | **PASS (Local Unit & Mock):** Zero tokens/secrets or raw note bodies persisted to `audit_events`, `splunk_es_mutation_requests`, or `splunk_es_mutation_events`. | **NOT TESTED — LIVE TENANT UNAVAILABLE** |
| **Four Mutation Safeguards** | **ALL 4 CONFIRMED CLOSED:**<br>1. **Capability Registry:** `mission_control_investigation_update` forced to `deferred` (with Cloud limitation notice via E3-D5C-LV-PRE).<br>2. **Mutation Router:** `enableDeferredInvestigationWriteRoutes` defaults `false` (unmounted → `404`).<br>3. **Mutation Service:** `allowDeferredWriteForTesting` defaults `false` (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).<br>4. **REST Mutation Client:** `liveVerifiedWriteGateOpen !== true` fails closed (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`). | **CLOSED (Zero Live Requests Sent)** |

---

## F. Regression Results (Strictly Separated by Category)

Local unit tests, local mock integration tests, and actual live read-only Splunk tests are reported separately and never combined:

| Suite / Check | 1. Local Unit Tests | 2. Local Mock Integration / Local TLS / Express RBAC Tests | 3. Actual Live Read-Only Splunk Tests | Failures / Skipped |
| --- | --- | --- | --- | --- |
| **Stage E3-D5C** (`stageE3d5c.investigationTriageMutations.test.ts` — 16 tests / 9 suites) | **5 / 5 passed** (Suites 1, 2, 4) | **11 / 11 passed** (Suites 3, 5, 6, 7, 8) | **0 / 0 (`NOT RUN`)** | 0 failed, 0 skipped |
| **Stage E3-D5B** (`stageE3d5b.investigationNotes.test.ts` — 13 tests / 7 suites) | **5 / 5 passed** (Suites 1, 3) | **8 / 8 passed** (Suites 2, 4, 5, 6) | **0 / 0 (`NOT RUN`)** | 0 failed, 0 skipped |
| **Stage E3-D3** (`stageE3d3.controlledMutations.test.ts` — 12 tests / 6 suites) | **3 / 3 passed** (Suite 1, Suite 5.3) | **9 / 9 passed** (Suites 2, 3, 4, 5.1–5.2) | **0 / 0 (`NOT RUN`)** | 0 failed, 0 skipped |
| **Stage E3-C** (`stageE3c.connectivityCapability.test.ts` — 8 tests / 5 suites) | **4 / 4 passed** (Suites 1, 3) | **4 / 4 passed** (Suites 2, 4, 5) | **0 / 0 (`NOT RUN`)** | 0 failed, 0 skipped |
| **Full Repository Automated Suite** (`src/**/*.test.ts`) | **529 / 529 passed across 88 suites** *(local unit + mock suites only)* | *(included in 529 local/mock total; zero live Splunk tests)* | **0 / 0 (`NOT RUN`)** | 0 failed, 0 skipped, 0 cancelled |
| **TypeScript Type-Check** (`tsc --noEmit`) | **PASS (0 errors)** | — | — | 0 errors |
| **Production Build** (`vite build`) | **PASS (succeeded)** | — | — | 0 errors |

---

## G. Environment-Specific Results

1. **Splunk ES 8.x On-Premises:** **NOT TESTED — BLOCKED (LIVE TENANT UNAVAILABLE).** No configured On-Premises ES 8.x integration exists in `data/sovaeye.sqlite`, and no internal host/CIDR/CA policy is configured.
2. **Splunk Cloud with Splunk ES 8.x:** **NOT TESTED — BLOCKED (LIVE TENANT UNAVAILABLE).** No configured Splunk Cloud ES 8.x integration exists, and Splunk Cloud REST / ACS `search-api` IP allowlisting and Mission Control Public v2 availability remain unverified. Cloud compatibility is **not** claimed.

---

## H. Final Decision

`BLOCKED — LIVE TENANT UNAVAILABLE`

---

## Mandatory Stop Gate

All four Mutation safeguards remain closed, `mission_control_investigation_update` remains deferred, mutation routes remain unmounted, `liveVerifiedWriteGateOpen` remains closed, zero state-changing requests were sent, zero runtime code was modified, and production readiness is **not** claimed.

`Live Validation: READ-ONLY ONLY`

`Mutation Activation: NOT AUTHORIZED`

`Production Mutation Execution: DISABLED`

`E3-D5D: NOT STARTED`

`Separate Product Owner Approval Required: YES`
