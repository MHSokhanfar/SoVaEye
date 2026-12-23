# SoVaEye — Stage E3-D5C-LV-WAIT: Tenant Readiness Acceptance Checklist

**Product:** SoVaEye Enterprise Security Assessment Platform  
**Workstream:** Splunk Enterprise Security 8.x Integration (Read-Only R2 Readiness)  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Companion Package:** `docs/STAGE_E3D5C_LV_TENANT_HANDOFF.md`

> **Evidence Rule:** **NEVER** mark any status below as verified without recorded, sanitized, real-environment evidence. Do **not** substitute mock test results for live evidence, and do **not** record tokens, credentials, `Authorization` headers, private keys, raw sensitive Note content, or unnecessary PII.

---

## 1. Current Baseline Snapshot (Verified `2026-12-14T08:12:13Z`)

| Deployment Target | Current Readiness State | `splunk_es_integrations` Rows | Live Requests Executed | Mutation Safeguards |
| --- | --- | --- | --- | --- |
| **Splunk ES 8.x On-Premises** | **Not provisioned** | `0` | `0` | All 4 Closed (`DISABLED`) |
| **Splunk Cloud with Splunk ES 8.x** | **Not provisioned** | `0` | `0` | All 4 Closed (`DISABLED`) |

---

## 2. Independent Readiness Progression Matrix

Track **Splunk ES 8.x On-Premises** and **Splunk Cloud with Splunk ES 8.x** completely independently. Advance one stage at a time only after capturing required sanitized evidence.

| # | Readiness Stage | Mandatory Exit Evidence Required | On-Premises ES 8.x Status (`[ ]` / Date / Evidence Ref) | Splunk Cloud ES 8.x Status (`[ ]` / Date / Evidence Ref) |
| --- | --- | --- | --- | --- |
| **0** | **Not provisioned** | Starting state — no authorized non-production tenant configured in SoVaEye. | `[x]` **Current State** (`0` integrations) | `[x]` **Current State** (`0` integrations) |
| **1** | **Provisioned** | Authorized non-production ES `8.x` tenant allocated; host env vars set (`SOVAEYE_PROVIDER_SECRET_KEY`, scoped `SOVAEYE_SPLUNK_ES_ALLOWED_*`, optional On-Prem `SOVAEYE_SPLUNK_ES_CA_CERT_PATH`); least-privilege token issued; integration registered via `POST /api/integrations/splunk-es` (`splkes_...`, masked hint `••••XXXX`). *(Cloud also requires Splunk Cloud Admin written confirmation of REST availability & ACS `search-api` IP allowlisting.)* | `[ ]` Pending | `[ ]` Pending |
| **2** | **Connectivity verified** | `POST /api/integrations/splunk-es/:id/test` succeeds over strict HTTPS (`rejectUnauthorized: true`), DNS pinning passes, custom CA verified (if On-Prem internal PKI) or public CA verified (Cloud), zero `3xx` redirects, latency & UTC timestamp recorded. | `[ ]` Pending | `[ ]` Pending |
| **3** | **Authentication verified** | Token-only auth (`bearer_token` or `splunk_token`) authenticates cleanly against `/services/server/info` and `/services/apps/local`; `es_8x` version & deployment type (`on_prem` / `cloud`) detected; zero credentials in logs/audit. | `[ ]` Pending | `[ ]` Pending |
| **4** | **Read-only permissions verified** | Remote service account verified least-privilege (no `admin`/`sc_admin`/write grants); `GET /api/integrations/splunk-es/:id/capabilities` recorded; `mission_control_investigation_update` confirmed **`deferred`**; SoVaEye Option A RBAC verified (`splunk_es.investigations.view` passes reads; `splunk_es.notables.manage` receives `403` on investigation ledger; `POST .../mutations` returns `404`). | `[ ]` Pending | `[ ]` Pending |
| **5** | **Investigation retrieval verified** | *(Requires Product Owner authorization for R2)* Live `GET /api/integrations/splunk-es/:id/investigations` and `GET .../investigations/:investigationId` return `200`; Investigation ID grammar (`@` presence/absence) and raw vs. normalized `status`/`status_label`/`disposition`/`disposition_label`/`urgency`/`owner`/`sensitivity` recorded. | `[ ]` Pending | `[ ]` Pending |
| **6** | **Notes retrieval verified** | *(Requires Product Owner authorization for R2; where supported/authorized)* Live `GET /api/integrations/splunk-es/:id/investigations/:investigationId/notes` (Stage E3-D5B) returns `200` (or documented tenant restriction); response structure & `attachmentCount` recorded; zero raw Note bodies or PII in `audit_events` or report. | `[ ]` Pending | `[ ]` Pending |
| **7** | **Fully validated** | Stages 1–6 completed with archived sanitized evidence in `docs/STAGE_E3D5C_LV_R2_READ_ONLY_VALIDATION.md`, zero remote state changes confirmed, all four Mutation safeguards verified closed, and Product Owner review recorded. *(Read-only validation only — does NOT authorize mutation activation.)* | `[ ]` Pending | `[ ]` Pending |

---

## 3. Administrator Sign-Off & Sanitized Evidence Reference

*(Fill per environment once Stage 1–4 handoff is ready; attach sanitized metadata only — zero secrets.)*

| Field | On-Premises ES 8.x | Splunk Cloud ES 8.x |
| --- | --- | --- |
| **Environment Administrator Name / Team** | `PENDING` | `PENDING` |
| **Non-Production Authorization Reference** | `PENDING` | `PENDING` |
| **SoVaEye Integration ID (`splkes_...`)** | `PENDING` | `PENDING` |
| **Masked Token Hint (`••••XXXX` only)** | `PENDING` | `PENDING` |
| **Detected Splunk / ES / MC Versions** | `PENDING` | `PENDING` |
| **TLS Mode & Custom CA Fingerprint (if On-Prem)** | `PENDING` | `Public CA only (N/A)` |
| **ACS `search-api` IP Allowlist Confirmed** | `N/A` | `PENDING` |
| **Designated Non-Production Test Investigation ID** | `PENDING` | `PENDING` |
| **Highest Verified Readiness Stage (0–7)** | `0 — Not provisioned` | `0 — Not provisioned` |
| **Active Blockers (Sanitized Error Code / Owner)** | `Awaiting authorized non-production tenant` | `Awaiting authorized non-production tenant & Cloud REST/ACS confirmation` |

---

## 4. Non-Negotiable Safeguards Confirmation

- [x] Capability Registry: `mission_control_investigation_update` remains `deferred`.
- [x] Mutation Router: `enableDeferredInvestigationWriteRoutes` remains `false` (unmounted → `404`).
- [x] Mutation Service: `allowDeferredWriteForTesting` remains `false` (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).
- [x] REST Mutation Client: `liveVerifiedWriteGateOpen` remains `false` (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).
- [x] Zero live Splunk requests executed; zero mutation activation authorized; Stage E3-D5D not started; production readiness not claimed.
