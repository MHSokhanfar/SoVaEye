# SoVaEye — Stage E3-D5A: Splunk ES Investigation & Notes Architecture Discovery

- **Stage:** E3-D5A (Read-Only Architecture & Capability Discovery)
- **Status:** Discovery Complete — Awaiting Product Owner Authorization for Next Phase
- **Product Owner:** Mohammad Hossein Sokhanfar
- **Scope Boundary:** Strictly read-only architecture discovery. Zero code changes, zero database migrations, zero IAM/RBAC changes, zero UI changes, zero modifications to Stage E3-D3 mutation behavior, and zero live Splunk tenant interactions.
- **Repository Baseline Verified:**
  - SQLite Schema Version: `v11` (`splunk_es_mutation_requests` ledger active; `v9` 7 `splunk_es.*` IAM permissions; `v10` `splunk_es_integrations`)
  - Stage 8P IAM Permissions: `62` total (`7` in `splunk_es` domain)
  - Test Baseline (Post-E3-D4): `500/500` tests passing across `72` suites
  - Architecture Boundary: Splunk HEC (`splunk_integrations`) remains 100% isolated from Splunk ES REST (`splunk_es_integrations`)

---

## Evidence Provenance & Honesty Legend

Every technical statement in this document is explicitly classified so that no assumption or unverified schema is mistaken for live-tested behavior:

| Label | Meaning |
| --- | --- |
| **[Repo-Verified]** | Directly verified in the SoVaEye codebase during Stage E3-D5A inspection. |
| **[Splunk-Doc]** | Documented in official Splunk Enterprise Security 7.x / 8.x / Splunk Cloud documentation (`help.splunk.com`). |
| **[Unverified / Live-Gate]** | Referenced at high level or inferred across minor releases, but exact HTTP verb, JSON payload schema, response envelope, error codes, or Splunk Cloud availability **must** be verified against a live Splunk ES tenant / tenant-served OpenAPI spec prior to write implementation. |
| **[Unsupported / Out-of-Scope]** | Explicitly deprecated by Splunk, architecturally unsafe, or outside safe controlled operations. |

> **Critical Validation Disclaimer:** **No live Splunk ES 7.x On-Premises, Splunk ES 8.x On-Premises, or Splunk Cloud tenant was accessed or tested during Stage E3-D5A.** All remote Splunk API behaviors documented below are derived from official Splunk documentation and existing repository architecture, and must undergo live tenant validation before enabling production mutations.

---

## 1. Existing SoVaEye Splunk ES Architecture Review **[Repo-Verified]**

Inspection of the current Splunk ES subsystem (`src/integrations/splunk/es/*`, `src/iam/*`, `src/ops/database.ts`, and prior stage docs E3-D1 through E3-D3) establishes the exact foundation and constraints inherited by Stage E3-D5:

### 1.1 Services, Adapters & Routers
- **Dual-Adapter Architecture (`src/integrations/splunk/es/adapters/`):**
  - `SplunkEs7Adapter` (`splunkEs7Adapter.ts`): Targets ES 7.x (`notable_update`, `incident_review`, `reviewstatuses`, `search/jobs/export`). Marks all Mission Control capabilities (`mission_control_findings_read`, `mission_control_findings_update`, `mission_control_investigations_read`, `mission_control_investigation_update`) as `unsupported`.
  - `SplunkEs8Adapter` (`splunkEs8Adapter.ts`): Targets ES 8.x Mission Control Public v2 (`/servicesNS/nobody/missioncontrol/public/v2/findings`, `/investigations`). Preserves ES 7.x compatibility readbacks where applicable.
  - `SplunkEsDiscoveryOnlyAdapter`: Fail-closed fallback when version/deployment is unconfirmed. All operational reads and writes are blocked.
- **Read-Only Operational Retrieval (Stage E3-D2):**
  - `SplunkEsInvestigationService` (`splunkEsInvestigationService.ts`, 405 lines) **already implements** ES 8.x read-only investigation listing (`GET /servicesNS/nobody/missioncontrol/public/v2/investigations`) and single-investigation detail retrieval (`GET /servicesNS/nobody/missioncontrol/public/v2/investigations/{id}`).
  - Mounted on `splunkEsOperationalRouter.ts` at:
    - `GET /api/integrations/splunk-es/:id/investigations`
    - `GET /api/integrations/splunk-es/:id/investigations/:investigationId`
  - Currently guarded by `splunk_es.notables.view`.
  - Normalized fields currently extracted: `investigationId`, `name`, `description`, `status`, `urgency`, `sensitivity`, `owner`, `disposition`, `createdAt`, `updatedAt`, `findingCount`, `findingIds`, `additionalAttributes`.
  - ES 7.x integrations are rejected with `422` (`unsupported` capability) on investigation routes.
  - **Notes:** Zero read or write endpoints exist anywhere in SoVaEye today.
- **Controlled Mutation Subsystem (Stage E3-D3 — DO NOT MODIFY):**
  - `SplunkEsMutationService` (`splunkEsMutationService.ts`) & `splunkEsMutationRouter.ts` handle **strictly**:
    - `POST /api/integrations/splunk-es/:id/notables/:notableId/triage` (ES 7.x `es_legacy_notable_update`)
    - `POST /api/integrations/splunk-es/:id/findings/:findingId/triage` (ES 8.x `es_mc_finding_update_post`)
  - Explicitly blocks `comment`, `comments`, `note`, `notes`, `attachments`, `files`, `delete`, `archive` via `PROHIBITED_MUTATION_BODY_KEYS` (`splunkEsMutationRouter.ts`, `splunkEsMutationService.ts`).
  - Uses `SplunkEsRestClient.executeControlledMutationRequest()`, which is hard-locked to:
    - Only 2 operation IDs (`es_legacy_notable_update`, `es_mc_finding_update_post`)
    - HTTP method `POST` only
    - `64 KiB` max request body / `256 KiB` max response body
    - Per-integration concurrency limit (default `2`)
    - **Zero automatic retries**
    - Explicit `dispatchedUncertain` classification on timeout / `504` / socket drop after dispatch.

### 1.2 Security Policies, Capability Registry & Database Constraints
- **Endpoint Security Policies (`src/integrations/splunk/es/splunkEsSecurity.ts`):**
  - Contains `22` canonical `SPLUNK_ES_OPERATION_POLICIES`.
  - `es_mc_investigations_list` (`GET`) and `es_mc_investigation_get` (`GET`) exist and are active for E3-D2.
  - **Verb Mismatch Gap:** `es_mc_investigation_update` currently allows only `PUT`/`PATCH`, whereas Splunk ES 8.x Mission Control Public v2 uses `POST` for updates (the exact mismatch resolved for findings in E3-D3 via `es_mc_finding_update_post`).
  - **Missing Policies:** No policies exist for:
    - ES 8.x investigation creation (`POST .../public/v2/investigations`)
    - ES 8.x investigation update via `POST` (`POST .../public/v2/investigations/{id}`)
    - ES 8.x investigation finding association (`POST .../public/v2/investigations/{id}/findings`)
    - ES 8.x investigation notes read/create (`GET` / `POST .../public/v2/investigations/{id}/notes`)
    - ES 8.x finding notes read/create (`GET` / `POST .../public/v2/findings/{id}/notes` — unverified)
    - ES 7.x notable comment reading (`GET /servicesNS/nobody/SA-ThreatIntelligence/storage/collections/data/incident_review`) or appending (`comment` on `notable_update`).
  - **Subpath Guard Interaction:** `RESERVED_SPLUNK_RESOURCE_SUBPATHS` (`splunkEsSecurity.ts` line 271) intentionally includes `'notes'` so `/investigations/notes` cannot masquerade as a 1-segment `{id}`. Any future 2-segment sub-resource regex (`/investigations/{id}/notes`) must be added as a distinct policy pattern without relaxing the 1-segment guard.
- **Capability Registry (`src/integrations/splunk/es/splunkEsCapabilityRegistry.ts`):**
  - Defines `19` canonical capabilities.
  - `mission_control_investigation_update` is currently hard-forced to `'deferred'` inside `finalizeCapabilitySet()` (lines 348–361).
  - No capabilities exist yet for investigation creation, investigation notes read/write, finding notes read/write, or ES 7.x notable comments read/write.
- **Database Schema Constraint (`src/ops/database.ts` lines 694–731):**
  - Migration `v11` (`splunk_es_mutation_requests`) enforces:
    ```sql
    target_type TEXT NOT NULL CHECK (target_type IN ('notable', 'finding'))
    ```
  - **Impact:** Reusing the E3-D3 mutation ledger for investigations or notes will require an additive `v12` migration (either a dedicated companion ledger table such as `splunk_es_case_mutation_requests` or a non-destructive table rebuild preserving all `v11` rows) so E3-D3 ledger compatibility is never broken.
- **IAM Permissions (`src/iam/types.ts`, `src/iam/permissionCatalog.ts`, Migration `v9`):**
  - Current 7 `splunk_es.*` permissions: `splunk_es.view`, `splunk_es.manage`, `splunk_es.notables.view`, `splunk_es.notables.manage`, `splunk_es.rba.manage`, `splunk_es.correlation_searches.view`, `splunk_es.correlation_searches.deploy`.
  - Default role mappings:
    - `super_admin`: all 7 `splunk_es.*`
    - `integration_operator`: `splunk_es.view`, `splunk_es.manage`
    - `soc_analyst`: `splunk_es.view`, `splunk_es.notables.view` (read-only; no `notables.manage` by default)
    - `administrator`, `security_manager`, `auditor`, `viewer`: none of `splunk_es.*` by default.

---

## 2. ES 7.x / ES 8.x / Splunk Cloud Compatibility Matrix

Splunk ES 7.x and ES 8.x **do not** share a common Investigation or Notes architecture. ES 7.x uses the legacy **Investigations Workbench** backed by deprecated `/services/storage/investigation/*` KV Store handlers and flat **Incident Review comments** (`notable_update` + `incident_review` KV Store). ES 8.x replaces both with **Mission Control Public v2** structured Investigations and structured Notes (`title` + `content`).

| Functional Domain | ES 7.x On-Premises | ES 7.x Splunk Cloud | ES 8.x On-Premises | ES 8.x Splunk Cloud |
| --- | --- | --- | --- | --- |
| **Investigation List & Detail (Read)** | Legacy `/services/storage/investigation/investigation` only (**Deprecated in ES 8.x**; non-standard KV Store ACLs) **[Splunk-Doc / Unverified]** | Restricted; requires port `8089` Cloud allowlist + admin/KV ACLs; **Deprecated** **[Splunk-Doc / Unverified]** | Supported via `GET .../missioncontrol/public/v2/investigations` & `/{id}` (**Implemented in E3-D2**) **[Repo-Verified / Splunk-Doc]** | Supported where Search Tier REST (`8089` / ACS IP allowlist) & JWT Bearer auth are enabled **[Splunk-Doc / Unverified]** |
| **Investigation Update (Status / Owner / Urgency / Disposition / Sensitivity)** | Legacy KV Store framework only (**Deprecated — Do NOT build new write automation on deprecated API**) **[Unsupported]** | **Unsupported** (deprecated + Cloud KV Store ACL restrictions) | Documented via `POST .../missioncontrol/public/v2/investigations/{id}` (exact verb/fields require live OpenAPI check) **[Splunk-Doc / Live-Gate]** | Documented via same v2 API, gated on Cloud REST enablement & rate limits **[Splunk-Doc / Live-Gate]** |
| **Investigation Create** | Legacy KV Store only (**Deprecated**) **[Unsupported]** | **Unsupported** | Documented via `POST .../missioncontrol/public/v2/investigations` **[Splunk-Doc / Live-Gate]** | Documented via same v2 API, gated on Cloud REST enablement **[Splunk-Doc / Live-Gate]** |
| **Attach Findings to Investigation** | Legacy `investigation_event` (**Deprecated**) **[Unsupported]** | **Unsupported** | Documented via `POST .../missioncontrol/public/v2/investigations/{id}/findings` **[Splunk-Doc / Live-Gate]** | Documented via same v2 API, gated on Cloud REST enablement **[Splunk-Doc / Live-Gate]** |
| **Investigation Notes (Read)** | Legacy `note_event` under `/services/storage/investigation/investigation_event` (**Deprecated**) **[Unsupported]** | **Unsupported** | Documented via `GET .../missioncontrol/public/v2/investigations/{id}/notes` **[Splunk-Doc / Live-Gate]** | Documented via same v2 API, gated on Cloud REST enablement **[Splunk-Doc / Live-Gate]** |
| **Investigation Notes (Create / Append)** | Legacy `note_event` (**Deprecated**) **[Unsupported]** | **Unsupported** | Documented via `POST .../missioncontrol/public/v2/investigations/{id}/notes` (`title`, `content`) **[Splunk-Doc / Live-Gate]** | Documented via same v2 API, gated on Cloud REST enablement **[Splunk-Doc / Live-Gate]** |
| **Investigation Notes (Update / Delete)** | **Unsupported / Prohibited** | **Unsupported / Prohibited** | API exists (`POST` update, `DELETE` remove) **[Splunk-Doc]**, but **Prohibited in SoVaEye** to preserve forensic/audit immutability | **Prohibited in SoVaEye** |
| **Finding-Related Notes (Read / Append)** | **No structured "Notes" entity.** ES 7.x has flat Notable **Comments** only: read via `SA-ThreatIntelligence` `incident_review` KV Store (requires KV read ACLs) and append via `POST /services/notable_update` `comment` field **[Splunk-Doc / Live-Gate]** | Cloud KV Store REST reads & `notable_update` gated on Cloud `8089` enablement & role ACLs **[Unverified / Live-Gate]** | Mission Control notes are **investigation/case-mapped**. Reference lists `findings/{id}/notes` AND `investigations/{id}/notes`, **but calling `/investigations/{id}/notes` with an unmapped standalone finding/notable ID returns `MC_01202`** ("No investigation found mapped to this display id") **[Splunk-Doc / Live-Gate]** | Same `MC_01202` mapping behavior + Cloud REST constraints **[Splunk-Doc / Live-Gate]** |
| **Note Attachments / File Uploads** | **Out of Scope / Prohibited** | **Out of Scope / Prohibited** | **Out of Scope / Prohibited** (binary upload, XSS/malware/SSRF surface) | **Out of Scope / Prohibited** |

### Cloud-Specific Restrictions Summary **[Splunk-Doc / Live-Gate]**
1. **Management Port `8089` Access:** On Splunk Cloud Platform, outbound REST calls to port `8089` on the Search Tier are **not** open by default; tenants must explicitly configure IP allowlists via Admin Config Service (ACS) or Splunk Support (and certain single-instance vs. clustered stacks use distinct REST hostnames).
2. **Authentication Method:** Splunk Cloud mandates Splunk Authentication Tokens (`Authorization: Bearer <JWT>`) rather than legacy session keys or username/password basic auth. SoVaEye's existing `splunk_es_integrations.authentication_type = 'bearer_token'` already aligns with this requirement **[Repo-Verified]**.
3. **KV Store Direct Access Restrictions:** On both ES 7.x and ES 8.x Cloud, direct `/servicesNS/.../storage/collections/data/*` endpoints frequently enforce tighter ACLs (`admin` or explicit `enforce_es_permissions` mappings) than public Mission Control v2 endpoints.
4. **Rate Limits & Timeouts:** Splunk Cloud imposes tighter reverse-proxy timeouts and API throttling (`429`) than self-hosted On-Premises search heads, amplifying the risk of post-dispatch uncertain timeouts (`504`) during non-idempotent `POST` note/investigation creation.

---

## 3. Verified API Endpoints, Methods & Schemas

### 3.1 Splunk ES 8.x — Mission Control Public v2 Investigations & Notes

Base Namespace: `https://<host>:<port>/servicesNS/nobody/missioncontrol/public/v2`

| Operation | Method & Path | Evidence Status | Documented Request / Query Surface | Notes & Live-Validation Gaps |
| --- | --- | --- | --- | --- |
| **List Investigations** | `GET /investigations` | **[Repo-Verified / Splunk-Doc]** | Query filters (`count`, `offset`, `urgency`, `status`, `owner`, `search_format=true` for SPL `\| rest`) | Already implemented in `SplunkEsInvestigationService` (E3-D2). Pagination & filter semantics vary slightly across ES 8.0–8.2. |
| **Get Investigation Detail** | `GET /investigations/{id}` | **[Repo-Verified / Splunk-Doc]** | Path param `{id}` (strictly validated; must reject reserved subpaths) | Already implemented in E3-D2. Returns `name`, `description`, `status`, `urgency`, `sensitivity`, `owner`, `disposition`, finding references, timestamps. |
| **Create Investigation** | `POST /investigations` | **[Splunk-Doc / Live-Gate]** | JSON body: `name` (required); optional `description`, `owner`, `status`, `urgency`, `sensitivity`, `disposition`, `finding_ids` / `investigation_type` | **Live-Gate:** Must confirm exact required vs. optional fields, allowed `sensitivity` / `disposition` enum keys (string labels vs. numeric IDs), and response ID field name (`id` vs `investigation_id`) from target ES 8.x OpenAPI spec. |
| **Update Investigation** | `POST /investigations/{id}` *(existing `splunkEsSecurity.ts` has `PUT`/`PATCH` — mismatch!)* | **[Splunk-Doc / Live-Gate]** | JSON body: partial subset of `status`, `owner`, `urgency`, `disposition`, `sensitivity`, `name`, `description` | **Live-Gate:** Confirm whether target ES 8.x release accepts `POST` (matching `public_v2_update_investigation` & findings update behavior) vs `PUT`/`PATCH`, whether partial updates preserve omitted fields, and whether `status`/`disposition` require numeric IDs or labels. |
| **Attach Findings to Investigation** | `POST /investigations/{id}/findings` | **[Splunk-Doc / Live-Gate]** | JSON body containing finding ID(s) / finding group ID(s) | **Live-Gate:** Exact payload key (`finding_ids` vs `ids` vs `findings`) and idempotency when re-adding an already attached finding must be verified on live ES 8.x. |
| **List Investigation Notes** | `GET /investigations/{id}/notes` | **[Splunk-Doc / Live-Gate]** | Path param `{id}`; pagination params (`count`/`limit`/`offset`) | **Live-Gate:** Confirm exact response envelope (`items` vs `notes` vs `entry`), note object fields (`note_id`/`id`, `title`, `content`, `author`/`create_user`, `create_time`, `update_time`), and maximum returned body size. |
| **Create Investigation Note** | `POST /investigations/{id}/notes` | **[Splunk-Doc / Live-Gate]** | JSON body: `{ "title": "<string>", "content": "<string>" }` | **Live-Gate:** Confirm whether `title` is mandatory or optional, max character limits for `title` and `content`, supported markdown/plaintext format, and whether response returns the created `note_id`. |
| **List / Create Finding Notes** | `GET` / `POST /findings/{id}/notes` *(or mapped via `/investigations/{id}/notes`)* | **[Unverified / Live-Gate]** | Summary docs reference notes on findings and investigations; however, Splunk Knowledge Base / docs document error `MC_01202` when a finding/display ID has no mapped investigation. | **CRITICAL LIVE-GATE:** Do **NOT** assume standalone unpromoted findings accept notes via `/investigations/{id}/notes`, and do **NOT** assume `/findings/{id}/notes` is available on all ES 8.0–8.2 builds without live OpenAPI verification. |
| **Update / Delete Note** | `POST /investigations/{id}/notes/{note_id}` / `DELETE .../notes/{note_id}` | **[Splunk-Doc]** / **[Unsupported in SoVaEye]** | Exists in ES 8.x API Reference (`public_v2_update_note`, `public_v2_delete_note`). | **Intentionally Excluded** from SoVaEye to enforce append-only audit integrity and prevent destructive evidence tampering. |

#### Investigation Field Validation & Lifecycle Nuances **[Splunk-Doc / Live-Gate]**
- **Status Lifecycle:** Splunk ES default investigation statuses are `New`, `In Progress`, `Pending`, `Resolved`, `Closed`, **but Splunk tenants routinely customize statuses and transitions via `reviewstatuses`**. SoVaEye MUST NEVER hardcode static status IDs; it must validate requested transitions against the tenant's dynamically discovered `reviewstatuses` catalog (reusing Stage E3-D2's `reviewStatuses` discovery).
- **Urgency & Sensitivity:** Urgency typically uses `{informational, low, medium, high, critical}` (or `unknown`). Sensitivity reflects data/asset confidentiality (`white`/`green`/`amber`/`red` TLP or tenant-defined sensitivity levels — **unverified exact enum**, requires live OpenAPI validation).
- **Disposition:** Tenant-configurable outcome classification (e.g., `True Positive - Suspicious Activity`, `Benign Positive - Suspicious But Expected`, `False Positive - Incorrect Analytic Logic`, `Undetermined`). Must be validated against tenant-supported values rather than hardcoded strings.
- **Owner Assignment:** Must validate assignee against tenant-recognized analyst usernames (and handle `unassigned` explicitly) to avoid silent remote rejections or orphaned assignments.

### 3.2 Splunk ES 7.x — Legacy Architecture & Why Parity Cannot Be Assumed

| Operation | Legacy ES 7.x Endpoint | Evidence Status | Architectural Verdict for SoVaEye |
| --- | --- | --- | --- |
| **Legacy Investigations (`investigation`, `investigation_event`, `note_event`, `investigation_lead`)** | `/services/storage/investigation/{object}` and `/services/storage/investigation/{object}/{id}` | **[Splunk-Doc / Deprecated in ES 8.x]** | **DEFER / DO NOT IMPLEMENT WRITES.** Splunk deprecated and replaced the legacy Investigations Workbench in ES 8.x. Its KV Store collections have inconsistent role/ACL visibility (`admin`-gated in many deployments) and lack modern validation/schema stability. |
| **Notable Event Comments (Read)** | `GET /servicesNS/nobody/SA-ThreatIntelligence/storage/collections/data/incident_review?query={"rule_id":"..."}` *(or `incident_id`)* | **[Splunk-Doc / Live-Gate]** | **Optional Future Read-Only Support (Phase E3-D5B+)** ONLY if live ES 7.x testing confirms standard `ess_analyst` tokens can read the `incident_review` KV Store collection without `admin` privileges and with strict query parameterization (no KV Store query injection!). |
| **Notable Event Comments (Append)** | `POST /services/notable_update` (`ruleUIDs`, `comment`, optional `status`/`urgency`/`newOwner`) | **[Splunk-Doc / Live-Gate]** | **Strictly Distinct From ES 8.x Notes.** Note that Stage E3-D3 **intentionally prohibited** `comment` on `notable_update` to prevent uncontrolled text writes. If ES 7.x notable comments are ever authorized later, they MUST be modeled as a distinct, append-only `es_legacy_notable_comment_append` operation—never conflated with ES 8.x Investigation Notes—and must NEVER alter existing E3-D3 triage behavior. |

---

## 4. Required Permissions (Remote Splunk & SoVaEye Stage 8P RBAC)

### 4.1 Remote Splunk Capabilities Required **[Splunk-Doc / Live-Gate]**

| Environment / Operation | Documented Remote Splunk Role | Documented Remote Splunk Capabilities | Live-Tenant Verification Required |
| --- | --- | --- | --- |
| **ES 8.x Investigations Read** | `ess_analyst` (or custom role inheriting `ess_user` + MC read) | `mc_investigation_read` *(where enabled)*, KV Store read ACLs on `mc_incidents` / Mission Control app permissions | Confirm minimum read-only capability set on ES 8.0 / 8.1 / 8.2 without granting `ess_admin`. |
| **ES 8.x Investigations Update / Create** | `ess_analyst` | `edit_notable_events`, `manage_your_investigations` / `manage_all_investigations`, `mc_investigation_write` *(where enabled)* | Confirm whether creating an investigation or reassigning another analyst's investigation requires `manage_all_investigations` vs `manage_your_investigations`. |
| **ES 8.x Notes Read / Create** | `ess_analyst` | Investigation read/write + `edit_notable_events` + Mission Control KV Store ACLs (`enforce_es_permissions`) | Confirm whether a distinct note capability exists on ES 8.2+ or if `mc_investigation_write` / `edit_notable_events` governs notes. |
| **ES 7.x Notable Comments Append** | `ess_analyst` | `edit_notable_events` | Confirm whether `comment`-only POST to `/services/notable_update` succeeds without passing `status`/`urgency`/`newOwner`. |
| **ES 7.x Notable Comments Read (`incident_review` KV Store)** | `ess_analyst` or `ess_admin` *(tenant-dependent)* | Read ACL on `SA-ThreatIntelligence` `incident_review` KV Store collection | **High variance:** many ES 7.x tenants restrict direct KV Store REST endpoints to `ess_admin` / `admin`. Never require `admin` tokens for SoVaEye operational accounts. |

### 4.2 SoVaEye Stage 8P IAM / RBAC Analysis & Recommendation **[Repo-Verified]**

Currently, SoVaEye has 7 `splunk_es.*` permissions (`v9`), and E3-D2 temporarily attached `GET /investigations` to `splunk_es.notables.view`. Expanding into Investigation mutations, Investigation creation, and Notes introduces materially higher blast radius than notable triage (case creation, cross-finding ownership changes, free-text analyst annotations).

**Recommended Product Owner Decision — Two RBAC Options:**

| Option | Permission Structure | Default Role Grants | Trade-Offs |
| --- | --- | --- | --- |
| **Option A (Recommended — Granular Least Privilege)** | Add 3 additive permissions in a future migration: `splunk_es.investigations.view`, `splunk_es.investigations.manage`, `splunk_es.notes.create` *(or `splunk_es.investigations.notes.create`)* | - `super_admin`: all<br>- `soc_analyst`: `splunk_es.investigations.view` only (read-only by default, matching `notables.view`)<br>- `security_manager` / custom SOC Lead role: opt-in for `.manage` / `.notes.create`<br>- `integration_operator`, `administrator`, `auditor`, `viewer`: **none** | Cleanly separates: (1) reading cases & notes, (2) appending analyst notes (lower risk), and (3) mutating/creating investigations (higher risk). Zero escalation to existing roles. Requires additive IAM migration (62 -> 65 permissions). |
| **Option B (Reuse Existing E3-B Permissions)** | Gate read on `splunk_es.notables.view` and all investigation/note writes on `splunk_es.notables.manage` | Unchanged from `v9` (`super_admin` only for `notables.manage`) | Zero IAM schema change, **but** violates least privilege: an operator permitted to append a triage note would automatically gain permission to create/close entire investigations and triage notables. |

**Recommendation:** Adopt **Option A** (with backward-compatible OR-check fallback only if needed during transition, or clean separation explicitly approved by Product Owner). Note: **No IAM permissions are added during Stage E3-D5A.**

---

## 5. Read / Write Capability Matrix (Proposed Target State)

Using SoVaEye's canonical `SplunkEsCapabilityStatus` vocabulary (`supported`, `unsupported`, `permission_denied`, `unverified`, `deferred`):

| Canonical Capability Key (Existing / Proposed) | ES 7.x On-Prem | ES 7.x Cloud | ES 8.x On-Prem | ES 8.x Cloud | Detection Method (Strictly Passive) |
| --- | --- | --- | --- | --- | --- |
| `mission_control_investigations_read` *(Existing)* | `unsupported` | `unsupported` | `supported` / `permission_denied` | `supported` / `permission_denied` / `unverified` | Existing `GET .../public/v2/investigations?count=1` |
| `mission_control_investigation_update` *(Existing — currently `deferred`)* | `unsupported` | `unsupported` | `unverified` *(gated until live OpenAPI + operator opt-in)* | `unverified` *(gated until live OpenAPI + Cloud check)* | Passive: requires `investigations_read = supported` + confirmed ES 8.x + non-destructive capability check (NO synthetic writes) |
| `mission_control_investigation_create` *(Proposed)* | `unsupported` | `unsupported` | `deferred` / `unverified` | `deferred` / `unverified` | Passive only; **no synthetic create probes ever** |
| `mission_control_investigation_notes_read` *(Proposed)* | `unsupported` | `unsupported` | `unverified` -> `supported` / `permission_denied` | `unverified` -> `supported` / `permission_denied` | Passive: only probed on an existing investigation ID during explicit read or OpenAPI metadata check |
| `mission_control_investigation_notes_write` *(Proposed)* | `unsupported` | `unsupported` | `unverified` *(gated on live verification)* | `unverified` *(gated on live verification)* | Passive only; **never send test notes during connection test** |
| `mission_control_finding_notes_read` *(Proposed)* | `unsupported` | `unsupported` | `unverified` *(pending `MC_01202` / OpenAPI verification)* | `unverified` | Passive only |
| `mission_control_finding_notes_write` *(Proposed)* | `unsupported` | `unsupported` | `deferred` / `unverified` | `deferred` / `unverified` | Passive only |
| `legacy_notable_comments_read` *(Proposed — Optional)* | `unverified` *(KV Store ACL dependent)* | `unverified` | `unsupported` *(use MC notes)* | `unsupported` | Passive `GET` with `limit=1` on `incident_review` KV Store (if authorized) |
| `legacy_notable_comments_append` *(Proposed — Optional)* | `deferred` *(separate from E3-D3 triage)* | `deferred` | `unsupported` | `unsupported` | Passive only |
| `notes_update` / `notes_delete` / `note_attachments` | `unsupported` | `unsupported` | `unsupported` *(Policy-Prohibited)* | `unsupported` *(Policy-Prohibited)* | Permanently blocked in `splunkEsSecurity.ts` |

---

## 6. Security Risks, Reliability Analysis & Mitigations

### 6.1 Author Attribution & Service Account Impersonation Risk **[High]**
- **Risk:** SoVaEye authenticates to Splunk ES using a shared integration service-account token (`bearer_token` / `splunk_token`). Consequently, any note created or investigation modified via the API will appear inside Splunk Mission Control with `author = <SoVaEye service account>`, obscuring which human SoVaEye IAM user performed the action.
- **Mitigation:**
  1. Always persist the true authenticated SoVaEye IAM `actorId`, `username`, `role`, and `correlationId` in SoVaEye's tamper-evident `audit_events` and mutation ledger.
  2. For append-only Notes, optionally prepend a deterministic, non-sensitive attribution header (e.g., `[SoVaEye Operator: <username> | Ref: <short-correlation-id>]`) controlled by a server-side policy so Splunk SOC analysts can trace human provenance AND reconcile uncertain timeouts—never trusting client-supplied author fields.

### 6.2 Append-Only Duplicate Prevention & Non-Idempotent Writes **[Critical]**
- **Risk:** Unlike E3-D3 triage updates (setting `status = "In Progress"` is naturally idempotent), **creating a note (`POST .../notes`) and creating an investigation (`POST .../investigations`) are non-idempotent append/create operations**. Double-clicks, client retries, or network timeouts after Splunk commits the write can create duplicate notes or duplicate cases.
- **Mitigation:**
  1. **Mandatory `Idempotency-Key` Header:** Required on every write request (same strict format & validation as E3-D3).
  2. **Persist-Before-Dispatch Ledger (`v12` additive schema):** Reserve `(integration_id, idempotency_key)` with a canonical SHA-256 `request_fingerprint` inside a SQLite `BEGIN IMMEDIATE` transaction **before** outbound HTTP dispatch. Reusing a key with an altered payload returns `409 Conflict`. Replaying a succeeded key returns the cached sanitized receipt without re-dispatching.
  3. **Zero Automatic Retries:** Preserve `SplunkEsRestClient`'s strict zero-retry rule on all mutation transport paths.
  4. **Short-Window Duplicate Content Guard (Notes):** Before dispatching a new note (even with a fresh `Idempotency-Key`), hash `(integration_id, target_id, normalized_title, normalized_content)` and reject identical duplicate note submissions within a configurable cooldown window (e.g., 60 seconds) unless explicitly overridden, preventing UI double-submission spam.

### 6.3 Read-Before-Write & Stale-State / Concurrency Handling **[High]**
- **For Investigation Updates (`POST /investigations/{id}`):**
  - Enforce the full E3-D3 **read-before-write + `expectedState` drift detection** pattern: fetch live investigation via `GET /investigations/{id}`, verify target exists (`404` fail-closed), compare `expectedState` (`status`, `owner`, `urgency`, `disposition`, `sensitivity`, and/or `updatedAt` timestamp) against live remote state, and abort with `409 Conflict` on drift before dispatching any write.
  - Validate requested `status` / `disposition` / `urgency` against tenant-discovered metadata; reject unknown values fail-closed.
  - Enforce per-integration concurrency cap (max `2` in-flight mutations) and reject concurrent overlapping writes to the same `(integration_id, investigation_id)` while a `pending`/`dispatched` ledger row exists.
- **For Note Creation (`POST /investigations/{id}/notes`):**
  - Enforce **read-before-write existence & state check**: fetch `GET /investigations/{id}` first to confirm the investigation actually exists, is addressable by this integration, and is not a standalone unmapped finding ID (avoiding `MC_01202` errors and verifying target validity before writing).
  - Do NOT require full field-level `expectedState` for appending a note (since another analyst changing `urgency` should not block adding an investigation note), unless the operator optionally passes `expectedStatus` (e.g., refuse adding notes to a `Closed` investigation if policy requires).
- **For Investigation Creation (`POST /investigations`):**
  - No prior investigation exists to read; enforce pre-flight capability verification, strict schema validation, optional `finding_ids` existence check (when linking findings), and mandatory idempotency ledger reservation.

### 6.4 Timeout & Uncertain-Dispatch Reconciliation **[Critical]**
- **Risk:** If a `POST` times out (`ETIMEDOUT` / `504` / socket hangup) after bytes leave SoVaEye, the mutation enters `uncertain_timeout` / `reconciliation_required` (and server crashes leave `dispatched` rows recovered on startup to `reconciliation_required`).
- **Mitigation:**
  - **Investigation Updates:** Identical to E3-D3 — operator invokes explicit `reconcile` endpoint which performs a read-only `GET /investigations/{id}` and verifies whether all requested fields now match remote state (`reconciled` vs `reconciliation_required`).
  - **Append-Only Notes:** Read-back reconciliation queries `GET /investigations/{id}/notes` (bounded page size) and checks whether a note created after `dispatched_at` contains the deterministic non-sensitive SoVaEye reference tag (`Ref: <correlationId-prefix>`) or exact `(title, content_sha256)` match. If matched -> transition to `reconciled` and record remote `note_id`; if NOT matched or ambiguous -> remain `reconciliation_required` for manual analyst confirmation (**NEVER auto-retry**).
  - **Investigation Creation:** Read-back searches recent investigations created after `dispatched_at` matching the exact normalized `name` / reference tag; if ambiguous -> remain `reconciliation_required` (**NEVER auto-retry**).

### 6.5 Content Injection, Payload Abuse & Audit Minimization **[High]**
- **Risk:** Free-text fields (`note.title`, `note.content`, `investigation.name`, `investigation.description`) introduce four distinct risks absent from E3-D3 enum triage:
  1. **Stored XSS / HTML / Markdown Injection** when rendered in Splunk Mission Control or SoVaEye UI.
  2. **Secret / PII Leakage into Audit Logs & SQLite Ledger:** Analysts frequently paste API keys, Bearer tokens, stack traces, or customer PII into incident notes. Storing raw note bodies in `audit_events` or the mutation ledger violates audit minimization and creates a secondary secret/PII exposure surface.
  3. **Payload Exhaustion / DoS:** Oversized note content or unbounded `GET .../notes` responses exhausting memory.
  4. **SPL / KV Store Query Injection:** If ES 7.x `incident_review` KV Store queries are ever added, unsanitized `rule_id` interpolation into JSON `query={...}` could inject Mongo/KV Store operators (`$ne`, `$regex`).
- **Mitigation:**
  1. **Strict Input Sanitization & Bounds:** Reject NUL bytes and non-printable control characters; enforce tight byte/character caps (e.g., `title <= 200` chars, `content <= 8,192` chars, `name <= 200` chars, `description <= 4,000` chars — well under the `64 KiB` transport ceiling); strip/reject raw `<script>` / active HTML tags; render read-back notes strictly as escaped plain text (never `dangerouslySetInnerHTML`).
  2. **Audit Minimization & Secret Redaction:** NEVER persist raw `note.content`, `note.title`, or `investigation.description` inside `audit_events` or the mutation ledger. Persist **only**: `contentSha256`, `contentLengthBytes`, `titleLengthChars`, `targetId`, `remoteNoteId`, `actorId`, `correlationId`, and `scrubSplunkSecrets()`-sanitized error summaries.
  3. **Bounded Reads:** Cap `GET .../notes` to `256 KiB` response size and bounded pagination (`count <= 50` per request), truncating oversized individual note bodies safely with an explicit `truncated: true` indicator.
  4. **Safe Query Serialization:** For any future KV Store query param, validate `rule_id` against strict allowlist regex and serialize JSON via `JSON.stringify({ rule_id: validatedId })` — never string concatenation.

### 6.6 Fail-Closed Security Controls **[Critical]**
Every operation MUST fail closed before outbound dispatch if any of the following hold:
- Integration is disabled, unverified, or `detected_version_family === 'unknown'`.
- ES 7.x integration is targeted for any Mission Control investigation or note route (`422`).
- Required capability status is not `supported` (`unsupported`, `permission_denied`, `unverified`, or `deferred` -> hard reject).
- Target ID fails strict path-segment regex or matches `RESERVED_SPLUNK_RESOURCE_SUBPATHS`.
- Request includes any prohibited body key (`delete`, `attachments`, `files`, `author`, `create_user`, raw SPL, or arbitrary unknown keys -> strict allowlist rejection).
- HTTP method is anything other than the policy-pinned method (`GET` for reads; `POST` for verified v2 writes; `DELETE` permanently blocked).
- Splunk returns `MC_01202` (unmapped finding/display ID): fail closed with an explicit, actionable diagnostic explaining that the finding is not mapped to an ES 8.x investigation—never silently auto-create an investigation.

### 6.7 Capability Detection Without Synthetic Writes **[High]**
- Connection tests and capability probes MUST remain **100% read-only and non-mutating**.
- Never create a "test investigation" or "test note" to detect write support.
- Write capabilities (`mission_control_investigation_update`, `mission_control_investigation_notes_write`, `mission_control_investigation_create`) must remain `unverified` or `deferred` until:
  1. Live ES 8.x OpenAPI verification confirms exact HTTP verbs, paths, and payload schemas; AND
  2. Passive detection confirms ES 8.x + Mission Control reachability + read access, paired with an explicit integration-level policy gate (opt-in write enablement).

---

## 7. Recommended Phased Implementation Plan (Proposed — Not Started)

To uphold defense-in-depth and avoid shipping unverified write contracts, Stage E3-D5 should be split into **three gated, incremental sub-stages** after Product Owner approval:

### Pre-Implementation Gate (Required Before E3-D5B/C/D Writes)
1. **Product Owner RBAC Decision:** Confirm Option A (3 additive `splunk_es.investigations.*` / `notes` permissions) vs. Option B (reuse `notables.*`).
2. **Live ES 8.x OpenAPI / Tenant Verification (for Writes):** Capture the actual OpenAPI specification or verified curl transcript from a target Splunk ES 8.x tenant (On-Prem and/or Cloud) confirming:
   - Exact HTTP verb (`POST` vs `PUT`/`PATCH`) and partial-update semantics for `/public/v2/investigations/{id}`.
   - Exact schema & required fields for `POST /public/v2/investigations/{id}/notes` and `GET /public/v2/investigations/{id}/notes`.
   - Whether `/public/v2/findings/{id}/notes` exists independently or requires investigation promotion (`MC_01202`).
   - Exact `sensitivity`, `disposition`, and `status` enum encodings.

### Phase E3-D5B — Read-Only Investigation Notes & Metadata Enrichment (Lowest Risk)
- **Scope:**
  - Add allowlisted `GET` policy `es_mc_investigation_notes_list` (`/servicesNS/nobody/missioncontrol/public/v2/investigations/{id}/notes`) in `splunkEsSecurity.ts` without relaxing the 1-segment `RESERVED_SPLUNK_RESOURCE_SUBPATHS` guard.
  - Extend `SplunkEsRestClient.executeOperationalReadRequest()` for read-only notes retrieval (strict `256 KiB` cap, bounded pagination).
  - Add `SplunkEsInvestigationService.listInvestigationNotes()` with XSS-safe plain-text normalization and secret scrubbing.
  - Add passive capability `mission_control_investigation_notes_read` (ES 8.x only; `unsupported` on ES 7.x).
  - Expose `GET /api/integrations/splunk-es/:id/investigations/:investigationId/notes` (read-only).
  - Zero database schema changes; zero write paths; zero E3-D3 impact.

### Phase E3-D5C — Controlled ES 8.x Investigation Triage Updates (Medium Risk)
- **Prerequisites:** Live OpenAPI verification of `POST /investigations/{id}` + Product Owner RBAC sign-off.
- **Scope:**
  - Additive Migration `v12`: Add Option A IAM permissions (if approved) and extend ledger support cleanly for `'investigation'` targets without modifying existing `v11` E3-D3 rows.
  - Fix `es_mc_investigation_update` HTTP verb policy in `splunkEsSecurity.ts` to match live-verified verb (`POST`) and restrict allowlisted fields (`status`, `owner`, `urgency`, `disposition`, `sensitivity` — deferring free-text `name`/`description` edits initially).
  - Implement read-before-write (`GET /investigations/{id}`), `expectedState` drift checks, dynamic `reviewstatuses` validation, idempotency ledger reservation, zero-retry transport, and read-back reconciliation.
  - Promote `mission_control_investigation_update` out of hardcoded `deferred` behind fail-closed ES 8.x capability gates.

### Phase E3-D5D — Controlled Investigation Notes Append & Optional Investigation Creation (Higher Risk)
- **Prerequisites:** E3-D5B & E3-D5C complete + live verification of `POST .../investigations/{id}/notes` and `POST .../investigations`.
- **Scope:**
  - Append-only Investigation Notes creation (`POST /api/integrations/splunk-es/:id/investigations/:investigationId/notes`) with:
    - Strict input sanitization, length caps, and HTML rejection
    - Mandatory `Idempotency-Key` + short-window duplicate content hash guard
    - Read-before-write investigation existence check (explicit `MC_01202` fail-closed handling)
    - Deterministic actor attribution & audit minimization (hash + length only in `audit_events` & ledger; zero raw note body logging)
    - Safe read-back reconciliation via non-sensitive correlation reference tag (never auto-retried).
  - Optional (separate sub-gate): Controlled ES 8.x Investigation creation (`POST .../investigations`) and finding attachment (`POST .../investigations/{id}/findings`), only if explicitly prioritized by Product Owner.

---

## 8. Explicitly Unsupported, Deferred, or Unverified Capabilities

To prevent unsafe assumptions or scope creep, the following capabilities are **explicitly marked unsupported, prohibited, or unverified**:

1. **No Live Splunk Tenant Validation Performed (All Environments):** Exact ES 8.0 / 8.1 / 8.2 JSON request/response envelopes, minor-version field names, error codes, and Splunk Cloud ACS `8089` behavior remain **[Unverified / Live-Gate]** until verified against a real tenant or tenant OpenAPI export.
2. **ES 7.x Legacy Investigations (`/services/storage/investigation/*`):** **[Unsupported]** — deprecated by Splunk in ES 8.x, fragile KV Store ACL model, incompatible with Mission Control v2.
3. **Note Editing (`POST .../notes/{note_id}`) & Note Deletion (`DELETE .../notes/{note_id}`):** **[Prohibited / Unsupported in SoVaEye]** — violates append-only forensic and compliance audit trail requirements.
4. **Note Attachments / File Uploads (`files` / `investigation_attachment`):** **[Prohibited / Out of Scope]** — introduces binary upload, malware handling, memory exhaustion, and storage security risks.
5. **Standalone ES 8.x Finding Notes (`/findings/{id}/notes`):** **[Unverified / Deferred]** — must not be implemented until live ES 8.x testing confirms whether unpromoted findings support notes independently or fail with `MC_01202`.
6. **ES 7.x Notable Comments Read (`incident_review` KV Store) & Append (`notable_update` `comment`):** **[Deferred / Unverified]** — structurally distinct from ES 8.x Investigation Notes; KV Store read ACLs vary widely across ES 7.x tenants, and `comment` remains intentionally blocked on E3-D3 `notable_update` triage routes.
7. **Bulk / Batch Investigation Updates or Mass Note Creation:** **[Unsupported]** — violates controlled single-target mutation blast-radius limits established in E3-D3.
8. **Merging Splunk HEC with Splunk ES REST:** **[Permanently Prohibited]** — HEC ingestion and ES REST management remain strictly isolated security and credential boundaries.

---

## 9. Product Owner Decision Checklist (Before Authorizing E3-D5B)

1. **RBAC Strategy:** Approve **Option A** (3 additive granular permissions: `splunk_es.investigations.view`, `splunk_es.investigations.manage`, `splunk_es.notes.create`) or **Option B** (reuse `splunk_es.notables.view` / `splunk_es.notables.manage`)?
2. **Next Phase Authorization:** Proceed with **Stage E3-D5B (Read-Only ES 8.x Investigation Notes)** first while collecting live ES 8.x OpenAPI verification for E3-D5C/D5D writes?
3. **ES 7.x Notable Comments:** Confirm that ES 7.x legacy Investigations remain permanently out of scope, and confirm whether ES 7.x read-only Notable Comments (`incident_review` KV Store) should be deferred or evaluated separately.
4. **Note Attribution Format:** Approve prepending a standardized non-sensitive SoVaEye operator attribution header (`[SoVaEye Operator: <username> | Ref: <short-id>]`) to remote ES 8.x notes when authenticating via a shared service-account token?
