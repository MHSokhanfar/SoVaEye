# SoVaEye — Stage E3-D5C-LV-R2: Resource-Constrained Live Read-Only Investigation Validation Report

**Product:** SoVaEye Enterprise  
**Integration:** Splunk Enterprise Security 8.x  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Execution Mode:** Resource-Constrained Read-Only Live Validation  
**Preflight Inspection Timestamp (UTC):** `2026-12-14T09:13:30.231Z`  
**Number of Live Splunk Requests Actually Sent:** **`0`**  
**Final Decision:** **`BLOCKED — TENANT OR PERMISSIONS ISSUE`**

---

## 1. Preflight Verification Results (`2026-12-14T09:13:30.231Z`)

Read-only (`PRAGMA query_only = ON`) inspection of `./data/sovaeye.sqlite`, workspace files, `.env`/`.env.local`, and host environment variables halted execution **before any network request was sent**:

| # | Preflight Requirement (Section 3) | Observed State in Current Runtime | Result |
| --- | --- | --- | --- |
| 1 | Configured integration corresponds to approved non-production ES 8.x tenant | `splunk_es_integrations` contains **`0` rows** (`splunk_integrations` HEC also `0` rows) | **FAIL (BLOCKED)** |
| 2 | Deployment type independently identified (`on_prem` vs `cloud`) | No integration record present to identify deployment target | **FAIL (BLOCKED)** |
| 3 | SecretVault resolves configured credential | `SOVAEYE_PROVIDER_SECRET_KEY` is **unset**; `0` encrypted ES credentials exist | **FAIL (BLOCKED)** |
| 4 | Required host & outbound allowlists configured | `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS`, `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`, `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`, `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS`, and `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` are **all unset**; no `.env`/`.env.local` file exists | **FAIL (BLOCKED)** |
| 5 | TLS verification enabled (`rejectUnauthorized: true`) | Verified enabled (`ZERO_INSECURE_DEFAULTS` under `server.ts` & `src/integrations/splunk/`) | **PASS (LOCAL CODE)** |
| 6 | Redirects remain disabled | Verified disabled in `SplunkEsRestClient` & Stage 7C policy | **PASS (LOCAL CODE)** |
| 7 | Service-account permissions restricted | Cannot verify live (no integration / token onboarded) | **NOT TESTED (BLOCKED)** |
| 8 | All four Investigation mutation safeguards closed | Verified closed across all 4 layers; `liveVerifiedWriteGateOpen` remains `false` | **PASS (LOCAL CODE)** |

Because Preflight items 1–4 failed in this runtime container, **zero outbound requests** were sent, zero mock integrations were created, zero credentials were fabricated, and zero security controls were modified.

---

## 2. Live Validation Sequence Results (Steps 1–6)

| Step | Operation | Executed? | Live Requests Sent | UTC Timestamp | Observed Result / Sanitized Classification |
| --- | --- | --- | --- | --- | --- |
| **Step 1** | Connectivity Test (`POST /api/integrations/splunk-es/:id/test`) | **NO** | `0` | `2026-12-14T09:13:30Z` | **NOT EXECUTED** — Blocked at Preflight (`0` integrations in `splunk_es_integrations`; SecretVault & allowlists unset). |
| **Step 2** | Authentication & TLS Verification | **NO** | `0` | `2026-12-14T09:13:30Z` | **NOT EXECUTED** — Blocked at Preflight. |
| **Step 3** | ES Version & Capability Detection | **NO** | `0` | `2026-12-14T09:13:30Z` | **NOT EXECUTED** — Blocked at Preflight. |
| **Step 4** | Investigation List (1 minimal page) | **NO** | `0` | `2026-12-14T09:13:30Z` | **NOT EXECUTED** — Blocked at Preflight. |
| **Step 5** | Investigation Detail (1 Investigation) | **NO** | `0` | `2026-12-14T09:13:30Z` | **NOT EXECUTED** — Blocked at Preflight. |
| **Step 6** | Notes Retrieval (same Investigation, read-only) | **NO** | `0` | `2026-12-14T09:13:30Z` | **NOT EXECUTED** — Blocked at Preflight. |

- **Total Live Requests Actually Sent:** **`0`**
- **Resource-Related Warnings / Errors:** **None** (zero load placed on any external Splunk tenant).

---

## 3. Required Live Validation Fields (Honest Non-Fabricated Summary)

- **Deployment Type:** `UNCONFIGURED` (neither On-Premises ES 8.x nor Splunk Cloud ES 8.x is onboarded in `data/sovaeye.sqlite`).
- **ES Version:** `NOT DETECTED (NOT EXECUTED)`.
- **Connectivity Result:** `NOT EXECUTED — BLOCKED AT PREFLIGHT`.
- **Authentication Result:** `NOT EXECUTED — BLOCKED AT PREFLIGHT`.
- **TLS Verification Result:** `NOT EXECUTED LIVE` (strict TLS verified in local OpenSSL HTTPS tests; zero `rejectUnauthorized: false` in `server.ts` / `src/integrations/splunk/`).
- **Service-Account Permission Observations:** `NOT EXECUTED LIVE`.
- **Capability Detection Results:** `NOT EXECUTED LIVE` (`mission_control_investigation_update` remains forced `deferred` in local registry with Cloud limitation notice on Cloud).
- **Investigation List / Detail Results:** `NOT EXECUTED`.
- **Investigation ID Grammar Findings (`@` Watchpoint):** `NOT OBSERVED LIVE` (`SAFE_SPLUNK_RESOURCE_SEGMENT` and `validateSplunkEsInvestigationId()` remain untouched and fail-closed).
- **Raw vs. Normalized Field Mappings (`status`, `disposition`, `urgency`, `owner`, `sensitivity`):** `NOT OBSERVED LIVE` (existing normalization in `splunkEsInvestigationService.ts` remains untouched).
- **Notes Retrieval Results:** `NOT EXECUTED` (Stage E3-D5B remains strictly read-only; zero raw note bodies or PII collected).

---

## 4. Four-Category Separated Evidence & Relevant Regression Results

Per Section 7 & Section 8, evidence is strictly separated into four categories and only the relevant lightweight Splunk ES regression suites were run:

### Category 1 — Actual Live Splunk Observations
- **Requests Sent:** `0` (`0` passed, `0` failed) — halted at Section 3 Preflight Verification.

### Category 2 — Local Automated Unit / Migration / Policy Tests (Relevant Suites Only)
| Suite | Local Unit Tests Passed | Failed / Skipped |
| --- | --- | --- |
| **Stage E3-D5C** (`stageE3d5c.investigationTriageMutations.test.ts`, Suites 1, 2, 4) | **5 / 5 passed** | `0` failed, `0` skipped |
| **Stage E3-D5B** (`stageE3d5b.investigationNotes.test.ts`, Suites 1, 3) | **5 / 5 passed** | `0` failed, `0` skipped |
| **Stage E3-C** (`stageE3c.connectivityCapability.test.ts`, Suites 1, 3) | **4 / 4 passed** | `0` failed, `0` skipped |
| **Total (Category 2)** | **14 / 14 passed** | `0` failed, `0` skipped |

### Category 3 — Mock-Based Integration / Local OpenSSL TLS / Express RBAC Tests (Relevant Suites Only)
| Suite | Mock / Local-TLS / RBAC Tests Passed | Failed / Skipped |
| --- | --- | --- |
| **Stage E3-D5C** (`stageE3d5c.investigationTriageMutations.test.ts`, Suites 3, 5, 6, 7, 8) | **11 / 11 passed** | `0` failed, `0` skipped |
| **Stage E3-D5B** (`stageE3d5b.investigationNotes.test.ts`, Suites 2, 4, 5, 6) | **8 / 8 passed** | `0` failed, `0` skipped |
| **Stage E3-C** (`stageE3c.connectivityCapability.test.ts`, Suites 2, 4, 5) | **4 / 4 passed** | `0` failed, `0` skipped |
| **Total (Category 3)** | **23 / 23 passed** | `0` failed, `0` skipped |

*(Combined relevant lightweight regression run: `37 / 37` local+mock tests across `21` suites passed in ~11.5s; full 529-test suite was not re-run needlessly per Section 8 resource-conservation guidance.)*

### Category 4 — Unverified Assumptions & Limitations
1. Real ES 8.x Investigation ID syntax (whether `@` appears in legitimate live IDs) remains unverified.
2. Real ES 8.x `GET /public/v2/investigations/{id}` raw vs. display representations of `status`, `disposition`, `urgency`, `owner`, and `sensitivity` remain unverified.
3. Real Splunk Cloud REST (`8089`) and Mission Control Public v2 availability under ACS `search-api` IP allowlisting remain unverified (never inferred from On-Premises or mock tests).
4. Real Splunk ES 8.x Notes endpoint (`GET .../investigations/{id}/notes`) response structure and tenant permission behavior remain unverified.

---

## 5. Mutation Safeguards & Remaining Blockers

### All Four Investigation Mutation Safeguards Confirmed Closed
1. **Capability Registry (`splunkEsCapabilityRegistry.ts`):** `mission_control_investigation_update` forced to `deferred`.
2. **Mutation Router (`server.ts:2254`, `splunkEsAdminRouter.ts`, `splunkEsInvestigationMutationRouter.ts`):** `enableDeferredInvestigationWriteRoutes` remains `false` (routes unmounted → `404`).
3. **Mutation Service (`src/ops/index.ts:188–195`, `splunkEsInvestigationMutationService.ts`):** `allowDeferredWriteForTesting` remains `false` (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).
4. **REST Mutation Client (`splunkEsRestClient.ts`):** `liveVerifiedWriteGateOpen` remains `false` (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).

### Remaining Blockers Preventing Live R2 Execution in This Runtime
1. **No Splunk ES Integration Record in `data/sovaeye.sqlite`:** Although the external non-production tenant is available externally, it has not yet been registered in this SoVaEye instance's `splunk_es_integrations` table (`0` rows).
2. **Required Host Environment Variables Unset in This Runtime:**
   - `SOVAEYE_PROVIDER_SECRET_KEY` (32-byte SecretVault master key) is unset.
   - `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` (Cloud/public) or `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` + `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` (On-Premises) are unset.
   - Optional `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` (if On-Premises internal PKI) is unset.

Once the host environment variables are injected into this SoVaEye runtime and the operator registers the approved non-production tenant through `/api/integrations/splunk-es` (SecretVault), Steps 1–6 can execute sequentially in minimal-request read-only mode.

---

## Final Decision

`BLOCKED — TENANT OR PERMISSIONS ISSUE`

Execution is **STOPPED**. Zero live requests were sent, zero security gates were changed, Investigation mutations remain disabled/unauthorized, and Stage E3-D5D has not started.
