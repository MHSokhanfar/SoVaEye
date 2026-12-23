# Stage E3-D5C-LV-R2 — Splunk ES 8.x On-Premises Controlled Live Read-Only Validation Report

**Product:** SoVaEye Enterprise Security Assessment Platform  
**Workstream:** Splunk Enterprise Security 8.x On-Premises Integration  
**Stage:** `E3-D5C-LV-R2` (Controlled Live Read-Only Validation)  
**Validation Timestamp (UTC):** `2026-12-15T16:35:40Z`  
**Authorization Scope:** Strictly read-only, sequential, resource-constrained validation (zero mutations)  
**Final Readiness Decision:** **`BLOCKED — OPERATOR CONFIGURATION INCOMPLETE`**

---

## 1. Executive Summary

Live read-only validation of SoVaEye's Splunk Enterprise Security (ES) 8.x On-Premises integration could **not** execute because mandatory preconditions were not met:

1. **No Sanitized Operator Execution Record Supplied:** Neither the request nor Section 7 of `docs/deployment/SPLUNK_ES_ONPREM_ADMIN_HANDOFF.md` contains a completed operator onboarding execution record.
2. **Local Runtime Onboarding Not Yet Applied:** In the active SoVaEye runtime (`tsx server.ts`, PIDs `1293`/`1294`/`1306`), `SOVAEYE_PROVIDER_SECRET_KEY` and all `SOVAEYE_SPLUNK_ES_*` outbound allowlist/CA environment variables remain unset (`false`).
3. **No Registered Splunk ES Integration:** Read-only inspection (`PRAGMA query_only = ON`) of `data/sovaeye.sqlite` confirmed **`0` rows** in `splunk_es_integrations`.

In strict compliance with the Mandatory Preconditions stop rule, **zero outbound HTTP requests were sent to any Splunk tenant**. This report does **not** claim the external Splunk ES 8.x On-Premises tenant is unavailable — the external tenant is approved and available, while local SoVaEye operator configuration and sanitized onboarding evidence remain pending.

All four Investigation mutation safeguards remain strictly **closed**. No source code, database schema, RBAC rule, security policy, or mutation gate was modified.

---

## 2. Validation Preconditions

| # | Mandatory Precondition | Status | Evidence Source & Verification Detail |
| --- | --- | --- | --- |
| 1 | Sanitized operator execution record supplied by user | **BLOCKED** | Not supplied in prompt; `docs/deployment/SPLUNK_ES_ONPREM_ADMIN_HANDOFF.md` Section 7 still contains unfilled template placeholders (`handoffRecordPopulated: false`). |
| 2 | SecretVault configured and valid | **BLOCKED** | Boolean presence check (no values inspected) confirms `SOVAEYE_PROVIDER_SECRET_KEY` is unset (`false`) in shell and running `server.ts` processes (`PIDs 1293/1294/1306`). SecretVault fails closed (`HTTP 503`). |
| 3 | Outbound allowlists / private CIDR / TLS CA configured for On-Prem | **BLOCKED** | `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`, `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`, `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS`, `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS`, and `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` are all unset (`false`) in running `server.ts` processes. |
| 4 | Splunk ES integration registered and enabled | **BLOCKED** | Read-only SQLite query (`data/sovaeye.sqlite`, `PRAGMA query_only = ON`, excluding all secret columns) returned `0` rows in `splunk_es_integrations`. |
| 5 | Prior connectivity test succeeded | **BLOCKED** | Cannot be confirmed (`0` registered integrations; no sanitized operator execution record supplied). |
| 6 | Configured deployment confirmed as Splunk ES 8.x On-Prem | **BLOCKED** | Cannot be confirmed (`0` registered integrations; no live connectivity/discovery result). |

Because Preconditions 1–6 failed closed, execution stopped immediately before any live network call.

---

## 3. Sanitized Environment Profile

*All values below reflect sanitized metadata and boolean presence checks only. No secret values, keys, tokens, passwords, private keys, or unredacted environment files were inspected, logged, or requested.*

| Dimension | Verified State | Evidence Basis |
| --- | --- | --- |
| **External Target Tenant** | Approved non-production Splunk ES 8.x On-Premises (not contacted in this run) | Product Owner authorization |
| **Local Runtime Process** | `tsx server.ts --port 3000 --host 0.0.0.0` (PIDs `1293`, `1294`, `1306`) | Read-only `/proc` inspection (`2026-12-15T16:35:40Z`) |
| **`SOVAEYE_PROVIDER_SECRET_KEY` Present** | `false` | Boolean presence check on `/proc/<pid>/environ` |
| **`SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` Present** | `false` | Boolean presence check on `/proc/<pid>/environ` |
| **`SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` Present** | `false` | Boolean presence check on `/proc/<pid>/environ` |
| **`SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` Present** | `false` | Boolean presence check on `/proc/<pid>/environ` |
| **`SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` Present** | `false` | Boolean presence check on `/proc/<pid>/environ` |
| **`SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` Present** | `false` *(default `8089,443`)* | Boolean presence check on `/proc/<pid>/environ` |
| **`SOVAEYE_SPLUNK_ES_CA_CERT_PATH` Present** | `false` | Boolean presence check on `/proc/<pid>/environ` |
| **Database (`data/sovaeye.sqlite`)** | Exists; `splunk_es_integrations`: `0` rows; `splunk_es_mutation_requests`: `0` rows; `splunk_es_mutation_events`: `0` rows | Read-only SQLite query (`PRAGMA query_only = ON`) |
| **Live Outbound Splunk Requests Sent** | **`0`** | Preflight stop gate enforced |

---

## 4. Operations Executed and Results

No live operations were executed because mandatory preconditions were incomplete.

| # | Authorized Operation | Validation Status | Timestamp (UTC) | Deployment Type / Detected ES Version | HTTP Outcome / Status | Capability Result & Evidence Source | Sanitized Error Classification | Evidence Origin |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Connectivity Test (`POST /api/integrations/splunk-es/:id/test`) | **BLOCKED** | Not executed (`2026-12-15T16:35:40Z` preflight stop) | Unverified (not connected) | N/A (`0` requests sent) | Not executed — halted at mandatory preflight gate | `OPERATOR_CONFIGURATION_INCOMPLETE` (missing SecretVault key, allowlists, integration record, and execution record) | None (halted before network) |
| 2 | Capability Discovery (`GET /api/integrations/splunk-es/:id/capabilities`) | **NOT TESTED** | Not executed | Unverified | N/A | Blocked by Operation 1 | Blocked upstream | None |
| 3 | Investigation List (single minimal page) | **NOT TESTED** | Not executed | Unverified | N/A | Blocked by Operation 1 | Blocked upstream | None |
| 4 | Investigation Detail (single ID from list) | **NOT TESTED** | Not executed | Unverified | N/A | Blocked by Operation 1 | Blocked upstream | None |
| 5 | Investigation Notes Retrieval (optional, same ID) | **NOT TESTED** | Not executed | Unverified | N/A | Blocked by Operation 1 | Blocked upstream | None |

---

## 5. Capability Matrix

*Distinction enforced strictly: local unit/mock coverage is **never** presented as live verification.*

| Capability | Live Validation Status | Local / Mock Status | Notes |
| --- | --- | --- | --- |
| Connectivity & Server Info (`/services/server/info`) | **NOT TESTED** (`BLOCKED`) | LOCAL/MOCK VERIFIED | Awaiting operator host configuration & registration |
| Auth Context (`/services/authentication/current-context`) | **NOT TESTED** (`BLOCKED`) | LOCAL/MOCK VERIFIED | Awaiting operator host configuration & registration |
| ES 8.x App & Version Detection (`SplunkEnterpriseSecuritySuite`) | **NOT TESTED** (`BLOCKED`) | LOCAL/MOCK VERIFIED | Awaiting operator host configuration & registration |
| Mission Control App Detection (`missioncontrol`) | **NOT TESTED** (`BLOCKED`) | LOCAL/MOCK VERIFIED | Awaiting operator host configuration & registration |
| Mission Control v2 Findings (Read-Only) | **NOT TESTED** (`BLOCKED`) | LOCAL/MOCK VERIFIED | Out of minimal scope unless returned during discovery probe |
| Mission Control v2 Investigations List & Detail (Read-Only) | **NOT TESTED** (`BLOCKED`) | LOCAL/MOCK VERIFIED | Blocked by incomplete operator preconditions |
| Mission Control v2 Investigation Notes (Read-Only) | **NOT TESTED** (`BLOCKED`) | LOCAL/MOCK VERIFIED | Blocked by incomplete operator preconditions |
| `mission_control_investigation_update` (Write) | **NOT TESTED** (`DEFERRED` / CLOSED) | LOCAL/MOCK VERIFIED (safeguard closed) | Strictly prohibited in this stage; remains `deferred` |

---

## 6. Investigation List / Detail Evidence

* **Status:** **NOT TESTED (`BLOCKED`)**
* **Live Evidence Collected:** None (`0` live requests executed).
* **Reason:** Mandatory preconditions (SecretVault configuration, outbound allowlist/CIDR configuration, registered enabled ES 8.x integration, and sanitized operator execution record) were not satisfied prior to live validation.

---

## 7. Notes Retrieval Evidence

* **Status:** **NOT TESTED (`BLOCKED`)**
* **Live Evidence Collected:** None (`0` live requests executed).
* **Reason:** Depends on successful connectivity, capability discovery, and Investigation list/detail retrieval, all of which remain blocked pending operator runtime onboarding.

---

## 8. Compatibility Watchpoints

All four watchpoints remain **unverified against the live tenant** and require direct live evidence before any implementation decision is considered:

| # | Watchpoint | Current Code Behavior (Verified Read-Only) | Live Validation Status | Live Finding / Action |
| --- | --- | --- | --- | --- |
| 1 | **Investigation IDs containing `@`** | `SAFE_SPLUNK_RESOURCE_SEGMENT` (`[A-Za-z0-9][A-Za-z0-9._:-]{0,127}`) in `src/integrations/splunk/es/splunkEsSecurity.ts` does not allow `@` in Investigation ID path segments. | **NOT TESTED** | No live Investigation IDs observed yet. Validation rules were **not** relaxed. |
| 2 | **Raw `status` / `disposition` codes vs. display labels** | SoVaEye preserves returned fields without assuming unverified ES 8.x display-label-to-code mappings. | **NOT TESTED** | Live API payload shape for `status` and `disposition` remains unverified. No mappings inferred. |
| 3 | **Investigation Notes retrieval behavior** | `GET /servicesNS/nobody/missioncontrol/public/v2/investigations/{id}/notes` implemented read-only (`es_mc_investigation_notes_list`). | **NOT TESTED** | Live endpoint response shape, pagination, and service-account permission behavior remain unverified. |
| 4 | **Cloud-related metadata** | Target is On-Premises ES 8.x (`on_prem` / `es8_adapter`). | **NOT TESTED** | Not applicable / no live metadata observed yet. |

---

## 9. Security and Mutation Gate Verification

Verified directly against runtime source code at `2026-12-15T16:35:40Z` (zero source, schema, RBAC, or policy changes made):

| # | Investigation Mutation Safeguard | Verified Runtime State | Authoritative Source Code Location |
| --- | --- | --- | --- |
| 1 | `mission_control_investigation_update` | **`deferred`** (CLOSED) | `src/integrations/splunk/es/adapters/splunkEs8Adapter.ts` |
| 2 | `enableDeferredInvestigationWriteRoutes` | **`false`** / omitted (CLOSED) | `server.ts:2253-2259`, `src/integrations/splunk/es/splunkEsAdminRouter.ts:404-405` |
| 3 | `allowDeferredInvestigationWriteForTesting` | **`false`** / omitted (CLOSED) | `src/ops/index.ts`, `src/integrations/splunk/es/splunkEsInvestigationMutationService.ts` |
| 4 | `liveVerifiedWriteGateOpen` | **`false`** (CLOSED) | `src/integrations/splunk/es/splunkEsInvestigationMutationService.ts:1035`, `src/integrations/splunk/es/splunkEsRestClient.ts:710` |

* **Database Mutation Ledger Verification:** `splunk_es_mutation_requests` = `0` rows; `splunk_es_mutation_events` = `0` rows.
* **Secret Hygiene Attestation:** Zero secrets requested, inspected, logged, generated, or exported.
* **Stage E3-D5D Status:** Not started and not authorized.

---

## 10. Errors, Limitations, and Unverified Items

### Exact Blockers Preventing Live Validation
1. **Sanitized Operator Execution Record Missing:** The executing administrator has not yet supplied the completed sanitized execution record (Section 7 of `docs/deployment/SPLUNK_ES_ONPREM_ADMIN_HANDOFF.md`) confirming onboarding completion on the target SoVaEye runtime.
2. **SoVaEye Runtime Environment Unconfigured:** `SOVAEYE_PROVIDER_SECRET_KEY`, `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`, `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`, and (if internal PKI is used) `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` are not loaded in the running SoVaEye server process.
3. **No Registered Splunk ES Integration:** `splunk_es_integrations` contains `0` rows; no enabled On-Premises ES 8.x integration exists to test.

### Unverified Items Remaining
* Live TLS handshake and internal CA chain verification against the approved On-Premises ES 8.x Search Head.
* Live service-account token authentication and effective Splunk RBAC permissions.
* Live version/deployment detection (`es_8x`, `on_prem`, `es8_adapter`) and Mission Control v2 capability report.
* Live Investigation list, Investigation detail, and Investigation Notes response shapes and Watchpoints 1–3.

### Recommended Next Action
1. Have the authorized system administrator execute `docs/deployment/SPLUNK_ES_ONPREM_ADMIN_HANDOFF.md` and `docs/deployment/SPLUNK_ES_ONPREM_OPERATOR_RUNBOOK.md` on the host running SoVaEye (configure the protected `0600` environment file, run `scripts/validate-splunk-es-onprem-config.sh --env-file ...`, restart SoVaEye, register the approved ES 8.x On-Prem integration via `/api/integrations/splunk-es`, and run the single connectivity test).
2. Provide the **sanitized** execution record (Section 7 of the handoff — never sharing `SOVAEYE_PROVIDER_SECRET_KEY`, tokens, passwords, private keys, or unredacted env files) and confirm whether live validation is to be executed inside this runtime or from the operator's onboarded SoVaEye host.
3. Re-run Stage `E3-D5C-LV-R2` once all mandatory preconditions are satisfied. Do **not** proceed to Stage `E3-D5D` or modify any mutation gate until live read-only validation succeeds and receives explicit Product Owner authorization.

---

## 11. Final Readiness Decision

**`BLOCKED — OPERATOR CONFIGURATION INCOMPLETE`**
