# SoVaEye — Stage E3-D1
## Splunk ES Notable & Mission Control Operational Workflows — Architecture Discovery & API Compatibility Analysis

- **Stage:** Stage E3-D1 (Read-Only Architecture Discovery — Zero Application Code Modified)
- **Product Owner:** Mohammad Hossein Sokhanfar
- **Repository Baseline Verified:** Stage E3-C COMPLETE — Schema Version `10`, `475/475` tests passing across `65` suites (`0` failures, `0` skipped)
- **Target Environments:** Splunk Enterprise Security 7.x, Splunk Enterprise Security 8.x (Mission Control), Splunk Enterprise On-Premises, Splunk Cloud
- **Validation Boundary:** This document strictly distinguishes **Repository-Verified Facts**, **Officially Documented API Behavior**, **Mock-Tested Behavior**, **Live-Environment-Verified Behavior (None in E3-D1)**, and **Unverified Assumptions / Open Unknowns**.

---

## 1. Executive Summary

Stage E3-D1 evaluates SoVaEye's existing Stage E3-B/E3-C Splunk Enterprise Security foundation and official Splunk Enterprise Security 7.x / 8.x REST API documentation to produce an actionable, fail-closed architectural blueprint for future Notable Event, Mission Control Finding, and Mission Control Investigation operational workflows (Stages E3-D2 through E3-D5).

### Headline Architectural Findings

1. **Fundamental Paradigm Split Between ES 7.x and ES 8.x:**
   - **Splunk ES 7.x** has **no direct `GET /services/notables` REST endpoint**. Raw notable events are stored statelessly in the `notable` index while analyst triage state (`status`, `owner`, `urgency`, `comment`, `disposition`) resides in the `incident_review` KV Store collection (`SA-ThreatIntelligence`). Read retrieval requires bounded, server-authored Splunk search jobs (`/services/search/jobs` → `/{sid}` → `/{sid}/results`), and mutations use `POST /services/notable_update`.
   - **Splunk ES 8.x (Mission Control)** deprecates `/services/notable_update` (retaining only a compatibility redirect/KV-store fallback with documented behavioral caveats) and introduces Mission Control Public v2 REST endpoints under `/servicesNS/nobody/missioncontrol/public/v2/findings` and `/servicesNS/nobody/missioncontrol/public/v2/investigations` (plus sub-resources such as `/investigations/{id}/notes` and `/investigations/{id}/unarchive`).

2. **Four Critical Policy Gaps Identified in Existing Stage E3-B Allowlists (`splunkEsSecurity.ts`):**
   - **HTTP Verb Mismatch on ES 8.x Updates:** `es_mc_finding_update` and `es_mc_investigation_update` currently permit only `['PUT', 'PATCH']`, whereas official Splunk ES 8.x API Reference documents **`POST`** for updating findings and investigations by ID (and batch updates).
   - **Missing App-Scoped ES 7.x Search Namespace:** `es_search_job_create_readonly` matches only `/services/search/jobs`, whereas ES 7.x macros (`` `notable` ``, `` `incident_review` ``) commonly require app-scoped dispatch (`/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs`) or explicit app context.
   - **Missing Sub-Resource & Metadata Operations:** No allowlist policies currently exist for ES 8.x notes (`/public/v2/investigations/{id}/notes`), `/public/v2/findings/query`, or ES 7.x review status/disposition metadata discovery (`reviewstatuses.conf` / `incident_review` metadata).
   - **Dynamic Identifier Regex Gap:** `SAFE_SPLUNK_RESOURCE_SEGMENT` (`[A-Za-z0-9][A-Za-z0-9._:-]{0,127}`) excludes `@`, which appears in Splunk ES composite notable IDs (`<rule_id>@@notable@@<guid>`).

3. **Zero Live Splunk Tenant Validation to Date:**
   - All existing Stage E3-C tests validate against deterministic mock payloads and a local OpenSSL CA HTTPS server. Exact ES 8.x minor-version OpenAPI schemas (exact query parameter names `limit` vs. `count`, exact `POST` vs. `PATCH` update body fields, and error codes such as `MC_0050`, `MC_0206`, `MC_01202`) must be verified against a target instance's live OpenAPI spec before enabling production write mutations.

4. **Readiness Determination:** **`COMPLETE — READY WITH CONDITIONS`** (ready to proceed to read-only Stage E3-D2 upon Product Owner approval; write Stages E3-D3/E3-D4 gated on OpenAPI schema confirmation and Product Owner RBAC decision for Investigations).

---

## 2. Repository Architecture Discovery

All findings in this section are **Repository-Verified Facts** from direct source inspection (zero code modified).

### 2.1 Inspected Source Files & Responsibilities

| File Path | Verified Responsibility |
|---|---|
| `src/integrations/splunk/es/splunkEsSecurity.ts` | Stage E3-B security policy foundation: server-managed host/CIDR/port/CA allowlists (`SOVAEYE_SPLUNK_ES_*`), 19 canonical operation policies (`SPLUNK_ES_OPERATION_POLICIES`), prohibited query parameter list (`search`, `spl`, `q`, `eval`, `dispatch`, etc.), reserved subpath guards (`export`, `oneshot`, `control`, `_reload`), and `buildSafeHttpOptionsForSplunkEsRequest`. |
| `src/integrations/splunk/es/splunkEsRestClient.ts` | Stage E3-C read-only REST client: enforces `STAGE_E3C_ALLOWED_READ_ONLY_OPERATIONS` (7 `GET`/`HEAD` ops only, zero request body), routes 100% of calls through `safeHttpRequest`, enforces custom CA fail-closed checks, redirect blocking (`3xx -> endpoint_blocked`), 500–15000ms timeouts, 4KB–256KB response caps, per-integration concurrency semaphore (default 2), and drops raw error JSON bodies on non-2xx responses. |
| `src/integrations/splunk/es/splunkEsVersionDetector.ts` | Evidence-based Splunk & ES version detector parsing `/services/server/info`, `/services/apps/local/SplunkEnterpriseSecuritySuite`, and `/services/apps/local/missioncontrol`. Never infers ES version from Splunk Enterprise version; flags disabled ES apps and ES 7.x + enabled MC conflicts. |
| `src/integrations/splunk/es/splunkEsDeploymentDetector.ts` | Multi-signal On-Premises vs. Cloud vs. Unknown detector. Treats operator `deploymentType` as non-authoritative hint, prevents hostname-only false positives, lets authoritative server metadata override conflicting hints, never coerces `unknown` to `on_prem`, and applies Cloud restrictions fail-safely. |
| `src/integrations/splunk/es/splunkEsCapabilityRegistry.ts` | Authoritative 12-capability registry (`SPLUNK_ES_CAPABILITY_DEFINITIONS`), Version × Deployment compatibility matrix, `selectSplunkEsAdapterId`, non-bypassable `applySplunkCloudRestrictionsToCapabilities`, and `finalizeCapabilitySet` (hard guardrail preventing deferred write capabilities from being marked `supported`). |
| `src/integrations/splunk/es/adapters/types.ts` | `SplunkEsAdapter` interface (`baseAdapterFamily`, `discoverCapabilities`), `parseSplunkCurrentContext`, `hasValidSplunkEntryArray`, `hasValidMissionControlCollectionPayload`, shared foundation capability builder, and shared read-only correlation search probe. |
| `src/integrations/splunk/es/adapters/splunkEs7Adapter.ts` | ES 7.x discovery adapter: marks MC v2 capabilities `unsupported`, probes read-only `saved/searches?count=1`, classifies `notable_read`, `incident_review_read`, `legacy_notable_update`, `correlation_search_deploy` from `current-context` capabilities without executing SPL or writes. |
| `src/integrations/splunk/es/adapters/splunkEs8Adapter.ts` | ES 8.x discovery adapter: probes read-only MC v2 `findings?count=1` and `investigations?count=1` with strict collection schema validation plus `saved/searches?count=1`; keeps write capabilities strictly `deferred`. |
| `src/integrations/splunk/es/adapters/splunkEsDiscoveryOnlyAdapter.ts` | Fail-closed restricted adapter for `unknown` or unsupported ES versions; keeps all operational capabilities strictly `unknown` or `not_tested`. |
| `src/integrations/splunk/es/splunkEsConnectionTest.ts` | Read-only connection test orchestrator producing 11 distinct outcomes (`connected`, `authentication_failed`, `permission_denied`, `unsupported_version`, `unsupported_deployment`, `partially_detected`, `endpoint_blocked`, `tls_failed`, `dns_failed`, `timeout`, `unavailable`) and persisting sanitized metadata only. |
| `src/integrations/splunk/es/splunkEsCredentialResolver.ts` | Token-only auth validation (`bearer_token` / `splunk_token`; username/password rejected), strict printable-ASCII token bounds (16–4096 chars), non-reversible masking (`••••XXXX`), and isolated per-integration AAD (`splunk_es_integration:<id>:auth:<authType>:v1`). |
| `src/integrations/splunk/es/splunkEsRepository.ts` | SQLite repository for `splunk_es_integrations` (Migration v10) with explicit secret-free `PUBLIC_ES_SELECT_COLUMNS` projection, unique case-insensitive name enforcement, in-place credential rotation, and sanitized discovery persistence. |
| `src/integrations/splunk/es/splunkEsIntegrationService.ts` | Orchestrates ES CRUD, credential rotation, connection testing, in-memory sliding-window rate limiters (6 tests/min, 5 rotations/min), and 9 secret-scrubbed `AuditLogService` governance events. |
| `src/integrations/splunk/es/splunkEsAdminRouter.ts` | Express router mounted at `/api/integrations/splunk-es` guarded exclusively by Stage 8P `RbacGuards` (`splunk_es.view` / `splunk_es.manage`), strict JSON key allowlists, forbidden client key rejection (CA paths, TLS flags, allowlists, username/password), and `Retry-After` on 429. |
| `src/integrations/splunk/es/types.ts` | Canonical Stage E3-C domain types, 12 capability names, 6 capability statuses, 5 adapter IDs, 11 connection outcomes, and `SplunkEsError`. |
| `src/network/safeHttpClient.ts` | Stage 7C + E3-B outbound HTTP security boundary: DNS resolution + IP pinning, SSRF/private-CIDR blocking, strict TLS (`rejectUnauthorized: true`), unforgeable `WeakMap`-backed `ScopedTlsCaTrustHandle` (`SOVAEYE_SPLUNK_ES_CA_CERT_PATH`), redirect enforcement, and scoped `PUT`/`PATCH` method authorization (`scope: 'splunk_es_rest'`). |
| `src/iam/permissionCatalog.ts` | Stage 8P + Migration v9 catalog of 62 permissions including 7 `splunk_es.*` permissions and least-privilege system role mappings (`super_admin`, `integration_operator`, `soc_analyst`, `administrator`, `security_manager`, `auditor`, `viewer`). |
| `src/iam/rbacMiddleware.ts` | Session Bearer + HttpOnly cookie authentication, CSRF/Origin validation for cookie-based mutating requests, fail-closed `requirePermission` / `requireAnyPermission` guards, and actor attribution (`iamActor.username`). |
| `src/ops/database.ts` | SQLite migration engine currently at schema version `10` (`v10_splunk_es_integrations_schema`), completely isolated from `splunk_integrations` (HEC). |
| `src/ops/auditLog.ts` | Append-only `audit_events` persistence with dual-pass secret redaction (`redactSecretsInObject` + `redactSecretsDeep`), `actorId`, `action`, `targetResource`, `outcome`, `correlationId`, and `metadata`. |

### 2.2 Key Architectural Invariants Verified in Current Code
- **HEC Isolation:** Splunk HEC (`splunk_integrations`, AAD `splunk_integration:<id>:hec_token`, RBAC `splunk.manage`) shares zero tables, zero credentials, zero routers, and zero permissions with Splunk ES.
- **Read-Only Lock:** `SplunkEsRestClient.executeReadOnlyRequest` strictly blocks non-`GET`/`HEAD` methods, any non-empty request body, and any operation outside `STAGE_E3C_ALLOWED_READ_ONLY_OPERATIONS`.
- **Non-Bypassable Cloud Policy:** `selectSplunkEsAdapterId` + `applySplunkCloudRestrictionsToCapabilities` execute after adapter probing so an operator's `on_prem` hint can never bypass Cloud restrictions when server evidence indicates Cloud or ambiguous Cloud signals.
- **Test Conventions:** Node built-in `node:test` + `node:assert/strict` executed via `npx --yes tsx --test`, using in-memory/temp SQLite, deterministic `DnsResolverAdapter` + `PinnedTransportAdapter` mocks, and ephemeral local OpenSSL HTTPS servers for TLS verification.

---

## 3. Existing Extension Points for Stage E3-D

Future E3-D phases should extend — **never bypass or weaken** — these verified architectural seams:

1. **Operation Policy Registry (`src/integrations/splunk/es/splunkEsSecurity.ts`):**
   - Extend `SPLUNK_ES_OPERATION_POLICIES` with version-verified operations (app-scoped ES 7.x search jobs, ES 8.x `POST` update routes, ES 8.x notes routes, ES 7.x review-status metadata read) and refine `SAFE_SPLUNK_RESOURCE_SEGMENT` carefully for verified ID formats without permitting path traversal or reserved sub-endpoints.
2. **Scoped REST Client Execution Methods (`src/integrations/splunk/es/splunkEsRestClient.ts`):**
   - Keep `executeReadOnlyRequest()` locked to E3-C discovery (`GET`/`HEAD`, zero body).
   - Add two strictly separated operational methods in later stages:
     - **E3-D2:** `executeBoundedSearchRead()` (for server-authored ES 7.x search job lifecycle: `POST` form-encoded search dispatch → bounded polling `GET` → paginated `GET /results`) and expanded read-only Mission Control `GET` allowlist (`es_mc_findings_list`, `es_mc_finding_get`, `es_mc_investigations_list`, `es_mc_investigation_get`, `es_mc_investigation_notes_list`).
     - **E3-D3/E3-D4:** `executeAuthorizedMutation()` requiring explicit mutation operation ID, validated allowlisted payload, per-integration mutation concurrency/rate control, and hard 64 KB request body cap.
3. **Dual Version Adapters (`src/integrations/splunk/es/adapters/`):**
   - Extend `SplunkEsAdapter` (or introduce companion `SplunkEsOperationalAdapter` implemented by `SplunkEs7Adapter` and `SplunkEs8Adapter`, while `SplunkEsDiscoveryOnlyAdapter` always fails closed with `409 SPLUNK_ES_ADAPTER_DISCOVERY_ONLY`) so callers interact with normalized SoVaEye domain models (`NormalizedEsNotable`, `NormalizedEsFinding`, `NormalizedEsInvestigation`, `EsStatusTransitionRequest`) instead of raw version-specific Splunk payloads.
4. **Cloud Restriction Layer (`splunkEsCapabilityRegistry.ts` & operational service preflight):**
   - Enforce Cloud preflight checks on every operational call (e.g., disallowing On-Prem-only internal CA expectations, enforcing Cloud-safe pagination/timeout bounds, and honoring `cloudRestrictionsApplied` from persisted detection state).
5. **Dedicated Operational Express Router (separate from `splunkEsAdminRouter.ts`):**
   - Keep `/api/integrations/splunk-es` for integration administration (`splunk_es.view` / `splunk_es.manage`).
   - Mount operational workflows under `/api/integrations/splunk-es/:id/notables`, `/findings`, and `/investigations` guarded by `splunk_es.notables.view` / `splunk_es.notables.manage` (and future investigation permissions if approved).
6. **Additive Persistence (Future Migration v11+):**
   - Store idempotency keys, optimistic state snapshots, correlation links between SoVaEye findings and Splunk ES notable/finding/investigation IDs, and uncertain-mutation reconciliation records in dedicated additive tables without altering `splunk_es_integrations` credential columns.

---

## 4. Official API Documentation References

All API statements below are grounded in official Splunk documentation (`help.splunk.com` / `docs.splunk.com`). Because Splunk ES 8.x ships dynamic version-locked OpenAPI specifications per release, exact field-level JSON schemas for ES 8.x minor releases must be confirmed against the target instance's embedded OpenAPI reference (`https://<es-host>:8089/en-US/help?prefix=api-reference`).

| Topic | Primary Official Source | Verification Confidence |
|---|---|---|
| ES 7.x Notable Update (`POST /services/notable_update`) | Splunk Enterprise Security API Reference — Notable Event / Incident Review REST endpoint (`help.splunk.com`, `services/notable_update`) | **High** (path, method, core params, `edit_notable_events` capability, JSON `success`/`success_count`/`failure_count` response) |
| ES 7.x Review Statuses & Transitions | Splunk Enterprise Security Admin Manual — `reviewstatuses.conf`, `edit_reviewstatuses`, `transition_reviewstatus-<x>_to_<y>` (`help.splunk.com`) | **High** (role transition enforcement & `MC_0206` / transition-denied semantics) |
| ES 7.x Search Jobs Retrieval (`POST /services/search/jobs`, `GET .../{sid}`, `GET .../{sid}/results`) | Splunk Enterprise REST API Reference Manual — Search endpoints (`help.splunk.com`, `search/jobs`) & ES Incident Review `notable` / `incident_review` KV Store architecture | **High** (asynchronous SID lifecycle, `dispatchState=DONE`, `offset`/`count`/`output_mode=json`) |
| ES 8.x Deprecation of `/services/notable_update` | Splunk Enterprise Security 8.x Release Notes & API Migration Guidance (`help.splunk.com`) | **High** (officially deprecated; redirected to MC backend with KV-store fallback `send_es_field_updates_to_mc` and error code differences like `MC_01202`) |
| ES 8.x Mission Control Public v2 Findings (`.../missioncontrol/public/v2/findings`) | Splunk Enterprise Security 8 API Reference — Findings & OpenAPI Reference (`help.splunk.com`) | **Medium-High** (base path, `GET` list, `GET .../findings/query`, `POST` create/bulk/update, `POST .../{id}/attachments` documented; exact single-item `GET`/`POST` JSON schemas vary by ES 8.x minor release) |
| ES 8.x Mission Control Public v2 Investigations (`.../missioncontrol/public/v2/investigations`) | Splunk Enterprise Security 8 API Reference — Investigation & Notes (`help.splunk.com`) | **Medium-High** (base path, `GET` list, `POST` create, `POST .../{id}` field updates, `GET`/`POST`/`DELETE .../{id}/notes`, `POST .../{id}/unarchive` documented; exact JSON schema requires target OpenAPI confirmation) |
| ES 8.x Mission Control Capabilities (`mc_*`, `edit_notable_events`) | Splunk Enterprise Security 8 Admin Manual — Configure users and roles / Mission Control capabilities (`help.splunk.com`) | **Medium-High** (`edit_notable_events`, `edit_reviewstatuses`, `transition_reviewstatus-*`, `mc_*` KV store/API capabilities documented; exact per-endpoint capability mapping requires live ES 8.x OpenAPI verification) |
| Splunk Cloud REST API & ACS Restrictions | Splunk Cloud Platform REST API User Manual & Admin Config Service (ACS) Manual (`help.splunk.com`) | **High** (port 8089 search-tier-only, default-closed IP allowlist managed via Web/ACS `access/search-api/ipallowlists` or GovCloud ticket, JWT Bearer token required, no REST API on free trials) |

---

## 5. Endpoint Compatibility Matrix

> **Honesty Rule:** Every endpoint below explicitly states its **Evidence Source**, **Confidence Level**, and **Current SoVaEye Status**. Any path or schema detail that could not be verified from public official documentation is explicitly marked **`UNKNOWN`** rather than invented.

| # | HTTP Method | Endpoint Path | Purpose | ES Version | Deployment Type | Required Splunk Permissions / Capabilities | Required / Core Request Parameters | Expected Response Structure | Mode | Existing E3-B Policy Status | Evidence Source & Confidence |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `POST` | `/services/search/jobs` *(or app-scoped `/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs`)* | Dispatch bounded, server-authored read-only notable query job | ES 7.x (primary); ES 8.x (fallback/legacy) | On-Prem & Cloud (port 8089 allowlist required on Cloud) | `search` + read access to `notable` index and `incident_review` KV Store (`SA-ThreatIntelligence`) | Form body: server-authored `search` (never user SPL), `earliest_time`, `latest_time`, `exec_mode=normal`, `max_count`, `output_mode=json` | JSON `{ "sid": "<job_sid>" }` | Read-only (job creation side-effect; zero ES data mutation) | Partial (`es_search_job_create_readonly` lacks app-scoped path) | Official Splunk REST API Manual (`help.splunk.com`) — **High** |
| 2 | `GET` | `/services/search/jobs/{sid}` | Poll asynchronous search job completion (`dispatchState`, `isDone`) | ES 7.x; ES 8.x (fallback) | On-Prem & Cloud | `search` (job owner) | Query: `output_mode=json` | Splunk `entry[0].content.{isDone, dispatchState, resultCount, isFailed}` | Read-only | Present (`es_search_job_status`) | Official Splunk REST API Manual (`help.splunk.com`) — **High** |
| 3 | `GET` | `/services/search/jobs/{sid}/results` | Retrieve paginated notable rows (`notable` + `incident_review` fields) | ES 7.x; ES 8.x (fallback) | On-Prem & Cloud | `search` (job owner) | Query: `output_mode=json`, `count` (1..1000), `offset` (>=0) | JSON `{ "results": [ { "event_id", "rule_name", "status", "urgency", "owner", "disposition", ... } ] }` | Read-only | Present (`es_search_job_results`) | Official Splunk REST API Manual (`help.splunk.com`) — **High** |
| 4 | `GET` | `/services/configs/conf-reviewstatuses` *(or `reviewstatuses_lookup` via bounded search)* | Discover tenant-specific review status IDs, labels, and allowed transitions | ES 7.x (and ES 8.x transition config) | On-Prem (verified); Cloud (`requires_permission` / ACS-dependent) | `list_settings` / read access to `SA-ThreatIntelligence` `reviewstatuses.conf` | Query: `output_mode=json` | Splunk `entry[]` with status stanzas (`label`, `default`, `end`, `hidden`) | Read-only | **Missing** (must add in E3-D2/D3 if used) | Official Splunk ES `reviewstatuses.conf` docs (`help.splunk.com`) — **Medium-High** (Cloud visibility requires live verification) |
| 5 | `POST` | `/services/notable_update` | Update ES 7.x notable status, urgency, owner, disposition, or add comment | ES 7.x (primary); **Deprecated** in ES 8.x (redirect/fallback) | On-Prem & Cloud (subject to ES role & Cloud port 8089 allowlist) | `edit_notable_events` + `transition_reviewstatus-<from>_to_<to>` (`ess_analyst`/`ess_admin`) | Form body: `ruleUIDs` (required; `searchID` must be forbidden by SoVaEye for blast-radius safety), `output_mode=json`, plus >=1 of `status`, `urgency`, `newOwner`, `comment`, `disposition` | JSON `{ "success": boolean, "message": string, "success_count": number, "failure_count": number, "details": object }` | **Mutating** | Present (`es_legacy_notable_update`) | Official Splunk ES API Reference (`help.splunk.com`) — **High** |
| 6 | `GET` | `/servicesNS/nobody/missioncontrol/public/v2/findings` | List / filter ES 8.x Mission Control findings | ES 8.x only (`unsupported` in ES 7.x) | On-Prem & Cloud | Mission Control finding read capability (e.g., `mc_*` / `ess_analyst`) — exact per-endpoint capability mapping requires ES 8.x OpenAPI verification | Query: filters (`urgency`, `status`, `owner`, `earliest`, `latest`) + pagination (`limit`/`offset`/`count` — exact parameter names vary by ES 8.x build; verify against OpenAPI) | JSON collection payload (`items` / `findings` / pagination metadata — exact envelope requires live ES 8.x OpenAPI verification) | Read-only | Present (`es_mc_findings_list`; mock-probed only in E3-C) | Official Splunk ES 8 API Reference (`help.splunk.com`) — **Medium-High** |
| 7 | `GET` | `/servicesNS/nobody/missioncontrol/public/v2/findings/{id}` *(or `/public/v2/findings/query`)* | Retrieve detailed single ES 8.x finding by ID | ES 8.x only | On-Prem & Cloud | Mission Control finding read capability (`ess_analyst` / `mc_*`) | Path `{id}` (UUID or composite finding ID — exact format & query endpoint `findings/query` require live ES 8.x OpenAPI verification) | Single finding JSON object (**exact field schema: `UNKNOWN` until verified against live ES 8.x OpenAPI**) | Read-only | Partial (`es_mc_finding_get` exists; `/findings/query` missing; `@` in IDs not yet allowed) | Official Splunk ES 8 API Reference (`help.splunk.com`) — **Medium** |
| 8 | `POST` *(verify if `PATCH`/`PUT` also accepted)* | `/servicesNS/nobody/missioncontrol/public/v2/findings/{id}` *(and bulk update route: `UNKNOWN` exact path)* | Update ES 8.x finding fields (status, urgency, owner, disposition) | ES 8.x only | On-Prem & Cloud | `edit_notable_events` + `transition_reviewstatus-*` + Mission Control write capabilities | JSON body with allowlisted triage fields (`status`, `urgency`, `owner`, `disposition`) — **exact JSON property names & enum types: `UNKNOWN` until verified against live ES 8.x OpenAPI** | Updated finding / status JSON (**exact response schema: `UNKNOWN` until verified against live ES 8.x OpenAPI**) | **Mutating** | **MISMATCH:** `es_mc_finding_update` allows only `PUT`/`PATCH`, NOT `POST`! | Official Splunk ES 8 API Reference (`help.splunk.com`) — **Medium** (HTTP `POST` confirmed; exact body schema requires OpenAPI spec) |
| 9 | `POST` | `/servicesNS/nobody/missioncontrol/public/v2/findings` | Create manual finding (deferred / out of scope for initial triage-update phase) | ES 8.x only | On-Prem & Cloud | `edit_notable_events` / MC finding create capability | JSON finding creation payload (**exact required fields: `UNKNOWN` until verified against live ES 8.x OpenAPI**) | Created finding ID / JSON object | **Mutating** | Present (`es_mc_finding_create`) | Official Splunk ES 8 API Reference (`help.splunk.com`) — **Medium** |
| 10 | `GET` | `/servicesNS/nobody/missioncontrol/public/v2/investigations` | List / filter ES 8.x Mission Control investigations (cases) | ES 8.x only (`unsupported` in ES 7.x) | On-Prem & Cloud | `mc_investigation_read` / `ess_analyst` (exact role capabilities vary by custom role mapping to `mc_incidents` KV Store) | Query: filters (`urgency`, `status`, `owner`, `earliest`, `latest`) + pagination (`limit`/`offset`/`count` — verify exact names in ES 8.x OpenAPI) | JSON collection payload (`items` / `investigations` — exact envelope requires live ES 8.x OpenAPI verification) | Read-only | Present (`es_mc_investigations_list`; mock-probed only in E3-C) | Official Splunk ES 8 API Reference (`help.splunk.com`) — **Medium-High** |
| 11 | `GET` | `/servicesNS/nobody/missioncontrol/public/v2/investigations/{id}` | Retrieve single ES 8.x investigation details | ES 8.x only | On-Prem & Cloud | `mc_investigation_read` / `ess_analyst` | Path `{id}` (GUID / display ID) | Investigation detail JSON (**exact schema: `UNKNOWN` until verified against live ES 8.x OpenAPI**) | Read-only | Present (`es_mc_investigation_get`) | Official Splunk ES 8 API Reference (`help.splunk.com`) — **Medium** |
| 12 | `POST` *(verify if `PATCH`/`PUT` also accepted)* | `/servicesNS/nobody/missioncontrol/public/v2/investigations/{id}` | Update ES 8.x investigation fields (`status`, `disposition`, `urgency`, `owner`) | ES 8.x only | On-Prem & Cloud | Mission Control investigation write + `edit_reviewstatuses` / `transition_reviewstatus-*` | JSON body with allowlisted fields (`status`, `disposition`, `urgency`, `owner`) — **exact JSON schema: `UNKNOWN` until verified against live ES 8.x OpenAPI** | Updated investigation JSON (**exact schema: `UNKNOWN` until verified against live ES 8.x OpenAPI**) | **Mutating** | **MISMATCH:** `es_mc_investigation_update` allows only `PUT`/`PATCH`, NOT `POST`! | Official Splunk ES 8 API Reference (`help.splunk.com`) — **Medium** |
| 13 | `GET` / `POST` | `/servicesNS/nobody/missioncontrol/public/v2/investigations/{id}/notes` | Retrieve or append analyst notes on an ES 8.x investigation (`DELETE .../notes/{note_id}` intentionally excluded) | ES 8.x only | On-Prem & Cloud | MC investigation read/write capabilities (exact note capability names: `UNKNOWN` until verified against ES 8.x OpenAPI) | `GET`: pagination; `POST`: JSON note title/content (**exact JSON keys: `UNKNOWN` until verified against live ES 8.x OpenAPI**) | Notes array (`GET`) or created note metadata (`POST`) | Read (`GET`) / **Mutating** (`POST`) | **Missing** (not yet in `SPLUNK_ES_OPERATION_POLICIES`) | Official Splunk ES 8 API Reference (`help.splunk.com`) — **Medium-High** (path & verbs verified; exact body keys require OpenAPI confirmation) |
| 14 | `GET` / `POST` | `/servicesNS/nobody/missioncontrol/public/v2/findings/{id}/notes` | Retrieve or append notes directly on an ES 8.x finding | **`UNKNOWN`** (verify whether notes attach at finding level or investigation level in target ES 8.x release) | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | Not present | Unverified — marked `UNKNOWN` pending live ES 8.x OpenAPI inspection |
| 15 | `POST` | `/servicesNS/nobody/missioncontrol/public/v2/investigations/{id}/unarchive` | Restore an archived ES 8.x investigation (explicitly deferred out of initial E3-D scope) | ES 8.x only | On-Prem & Cloud | MC investigation write capability | Query: `earliest`, `latest` | JSON confirmation | **Mutating** | Not present (deferred) | Official Splunk ES 8 API Reference (`help.splunk.com`) — **Medium-High** |

---

## 6. Capability Compatibility Matrix (Section 4C)

> **Evidence Discipline:** Only the six canonical statuses (`supported`, `unsupported`, `requires_permission`, `unknown`, `not_tested`, `deferred`) are used. No operational capability is marked `supported` solely from theoretical documentation because **zero live Splunk ES tenants have been validated yet** and **Stage E3-C strictly defers operational read/write execution**.

| Capability | ES 7.x On-Prem | ES 7.x Cloud | ES 8.x On-Prem | ES 8.x Cloud |
|---|---|---|---|---|
| **Notable read** | `deferred` | `deferred` | `deferred` | `deferred` |
| **Notable details** | `deferred` | `deferred` | `deferred` | `deferred` |
| **Notable status update** | `deferred` | `deferred` | `deferred` | `deferred` |
| **Finding read** | `unsupported` | `unsupported` | `not_tested` | `not_tested` |
| **Finding update** | `unsupported` | `unsupported` | `deferred` | `deferred` |
| **Investigation read** | `unsupported` | `unsupported` | `not_tested` | `not_tested` |
| **Investigation update** | `unsupported` | `unsupported` | `deferred` | `deferred` |

### Matrix Evidence & Status Rationale
- **ES 7.x On-Prem & ES 7.x Cloud — `Notable read`, `Notable details`, `Notable status update` (`deferred`):**
  - *Documented API capability:* Officially supported in Splunk ES 7.x via server-authored search jobs (`/services/search/jobs` + `notable`/`incident_review`) for reads and `POST /services/notable_update` for updates.
  - *Why `deferred` (not `supported`):* Stage E3-C intentionally prohibits SPL dispatch and write mutations (`SplunkEs7Adapter` marks these `deferred` when `current-context` shows `search`/`edit_notable_events`, or `requires_permission` when absent), and no live ES 7.x tenant has been tested. On Splunk Cloud, availability additionally depends on Search Head port-8089 IP allowlist and Bearer JWT token scope.
- **ES 7.x On-Prem & ES 7.x Cloud — `Finding read`, `Finding update`, `Investigation read`, `Investigation update` (`unsupported`):**
  - *Evidence:* Mission Control Public v2 endpoints (`/servicesNS/nobody/missioncontrol/public/v2/...`) do not exist in Splunk ES 7.x (`SplunkEs7Adapter` explicitly marks Mission Control capabilities `unsupported`).
- **ES 8.x On-Prem & ES 8.x Cloud — `Notable read`, `Notable details`, `Notable status update` (`deferred`):**
  - *Documented API capability:* In ES 8.x, legacy notables are unified into Mission Control Findings, and `/services/notable_update` is **officially deprecated** (forwarding to Mission Control with a KV Store fallback and different error semantics like `MC_01202`). `SplunkEs8Adapter` should route operational workflows to Mission Control Findings/Investigations rather than defaulting to deprecated legacy endpoints.
- **ES 8.x On-Prem & ES 8.x Cloud — `Finding read`, `Investigation read` (`not_tested`):**
  - *Why `not_tested` (not `supported`):* While Stage E3-C implemented mock-tested discovery probes (`GET .../public/v2/findings?count=1` and `GET .../public/v2/investigations?count=1`), **live Splunk ES 8.x On-Premises and Cloud environments have not been tested**, and full operational pagination/filtering/detail retrieval is deferred to Stage E3-D2.
- **ES 8.x On-Prem & ES 8.x Cloud — `Finding update`, `Investigation update` (`deferred`):**
  - *Why `deferred` (not `supported`):* All write mutations are strictly blocked in Stage E3-C, `splunkEsSecurity.ts` currently mismatches ES 8.x's documented `POST` update method, and exact ES 8.x JSON body/response schemas require verification against a live ES 8.x OpenAPI spec before implementation in E3-D3/E3-D4.

---

## 7. Splunk ES 7.x vs. ES 8.x Architectural Differences

| Dimension | Splunk ES 7.x | Splunk ES 8.x (Mission Control) | Architectural Implication for SoVaEye |
|---|---|---|---|
| **Primary Triage Entity** | Notable Event (`notable` index + `incident_review` KV Store) | Finding (unified notable/risk finding) + Investigation (case container) | SoVaEye needs a normalized read model that preserves entity kind (`notable` vs. `finding` vs. `investigation`) without pretending they have identical lifecycles. |
| **Read Mechanism** | Asynchronous Search Job (`POST /services/search/jobs` → poll `/{sid}` → `GET /{sid}/results`) using server-authored SPL template | Synchronous REST `GET /servicesNS/nobody/missioncontrol/public/v2/findings` & `/investigations` | `SplunkEs7Adapter` must enforce strict job-poll timeouts, bounded result caps, and zero client SPL; `SplunkEs8Adapter` uses direct REST pagination. |
| **Identifier Format** | Composite `ruleUID` / `event_id`: `<rule_id>@@notable@@<guid>` | Mission Control GUID / display ID (and mapped finding IDs; legacy `@@` IDs may trigger `MC_01202` if misused) | Adapter-specific ID validation regexes are required; never cross-feed an ES 7.x `ruleUID` into an ES 8.x investigation route without explicit mapping. |
| **Mutation Endpoint & Verb** | `POST /services/notable_update` (form-encoded body) | `POST` (OpenAPI-verified) to `/public/v2/findings/{id}` & `/public/v2/investigations/{id}` (JSON body); `/services/notable_update` is **deprecated** | `SplunkEs8Adapter` must NOT rely on `/services/notable_update`. Update `splunkEsSecurity.ts` allowlists in E3-D3 after OpenAPI verification. |
| **Comments vs. Notes** | Single `comment` string field submitted inside `POST /services/notable_update` (appended to `incident_review` history) | Dedicated first-class **Notes** sub-resources (`/public/v2/investigations/{id}/notes` `GET`/`POST`/`DELETE`) | Separate analyst note/comment modeling; keep `DELETE` disabled in SoVaEye to preserve forensic audit integrity. |
| **Status & Disposition Encoding** | Numeric status IDs from `reviewstatuses.conf` (e.g., `1..5`, tenant-customizable) and `disposition:<n>` tags | Named/structured status & disposition values governed by Mission Control + `reviewstatuses.conf` | Never hardcode static numeric-to-label assumptions without tenant discovery or explicit adapter translation + failure on unknown codes. |
| **Splunk Role Capabilities** | `search`, `edit_notable_events`, `edit_reviewstatuses`, `transition_reviewstatus-<x>_to_<y>` (`ess_analyst`) | Above plus granular `mc_*` capabilities (e.g., `mc_investigation_read`, `mc_incidents` KV Store permissions) | Capability discovery must distinguish read vs. write vs. transition permissions (`requires_permission`) rather than assuming `ess_analyst` grants all v2 writes. |
| **Error Semantics** | Standard Splunk REST messages + `success_count`/`failure_count` | Mission Control error codes (e.g., `MC_0050`, `MC_0206` transition denied, `MC_01202` ID mismatch) | Adapter error normalizer must map Splunk & `MC_*` codes cleanly into sanitized SoVaEye error categories without leaking raw payloads. |

---

## 8. On-Premises vs. Splunk Cloud Restrictions

| Constraint Area | Splunk Enterprise On-Premises | Splunk Cloud Platform | Mandatory SoVaEye Enforcement |
|---|---|---|---|
| **Management Port & Tier** | Customer-managed search head port (typically `8089` or approved HTTPS reverse proxy `443`) | **Port `8089` on Search Tier only** (`https://<stack>.splunkcloud.com:8089`); indexers/forwarders inaccessible | Keep `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` server-managed (`8089, 443`); reject arbitrary ports. |
| **Network Ingress / IP Allowlist** | Enterprise firewall / RFC1918 private CIDR via `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` & `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` | Port `8089` **closed by default**; SoVaEye egress IP must be explicitly added to **Search Head API Access IP Allowlist** (Splunk Web, ACS `access/search-api/ipallowlists`, or support ticket for GovCloud/FedRAMP) | Surface clear diagnostic guidance when Cloud returns timeout/403 without leaking internal network topology. |
| **TLS & Custom CA** | Supports optional server-managed internal enterprise CA (`SOVAEYE_SPLUNK_ES_CA_CERT_PATH`) with `rejectUnauthorized: true` | **Public CA only**; custom enterprise CA bundles are unsupported | Retain non-bypassable `cloudRestrictionsApplied` forcing `custom_ca_support: 'unsupported'` on Cloud. |
| **Authentication** | Bearer JWT token or Splunk session token (`bearer_token` / `splunk_token`) | **Bearer JWT token required** (issued via Settings > Tokens; native/LDAP/SAML token rules apply); free trials have **no REST API access** | Prefer `bearer_token` for Cloud; reject `isFree` / trial instances as `unsupported_deployment`. |
| **Admin / Config Endpoints** | `/services/apps/local/*` and `/services/configs/conf-reviewstatuses` generally accessible with role permissions | Some management/config endpoints may return HTTP `403` under managed Cloud/ACS governance; direct app/config writes restricted | Treat HTTP `403` on metadata/config endpoints gracefully (`requires_permission` / `partially_detected`) rather than crashing operational reads. |
| **Rate Limits & Search Concurrency** | Search head CPU/concurrency limits (`max_concurrent_searches`) | Stricter managed stack concurrency & API throttling on shared search tier | Enforce strict per-integration concurrency caps (max 2 reads, max 1 mutation per target) and respect `Retry-After` on HTTP `429`. |

---

## 9. Capability Registry Extension Proposal

All 12 existing Stage E3-C capability names in `SPLUNK_ES_CAPABILITY_NAMES` MUST remain **100% intact** for backward compatibility. For Stages E3-D2 through E3-D4, propose **additive** capability entries:

| Capability Name | Status | Scope / Stage | Required SoVaEye Permission | Purpose |
|---|---|---|---|---|
| *(Existing 12 Stage E3-C capabilities)* | **Preserved verbatim** | E3-C | Existing mappings | Zero breaking changes to persisted `detected_capabilities_json` rows in Migration v10. |
| `notable_details_read` *(additive)* | Proposed | E3-D2 | `splunk_es.notables.view` | Confirms bounded single-notable detail & `incident_review` history retrieval (ES 7.x search job). |
| `review_statuses_read` *(additive)* | Proposed | E3-D2 / E3-D3 | `splunk_es.notables.view` | Confirms tenant status/transition metadata discovery (`reviewstatuses.conf` / lookup) so UI/API never guesses custom numeric status IDs. |
| `mission_control_findings_write` *(additive)* | Proposed | E3-D3 | `splunk_es.notables.manage` | Represents verified ability to update ES 8.x Mission Control finding fields (evaluated from `current-context` + ES 8.x detection; never probed destructively during connection tests!). |
| `mission_control_investigations_write` *(additive)* | Proposed | E3-D4 | `splunk_es.notables.manage` *(or `splunk_es.investigations.manage` if approved)* | Represents verified posture for ES 8.x Mission Control investigation updates (never probed destructively). |
| `mission_control_notes_write` *(additive)* | Proposed | E3-D4 | `splunk_es.notables.manage` *(or `splunk_es.investigations.manage` if approved)* | Represents posture for appending analyst notes to ES 8.x investigations. |

**Discovery Safety Invariant:** Write capabilities (`legacy_notable_update`, `mission_control_findings_write`, `mission_control_investigations_write`, `mission_control_notes_write`) MUST **never** be tested by issuing synthetic mutations during connection tests. In E3-D3+, they may transition from `deferred` to `requires_permission` / `unknown` / `supported` strictly via read-only `current-context` capability inspection + read-endpoint verification + adapter/Cloud policy evaluation (and live execution telemetry).

---

## 10. IAM and RBAC Requirements

*(No IAM files, permissions, or role mappings are modified in Stage E3-D1.)*

### 10.1 Assessment of Existing Seven `splunk_es.*` Permissions
Verified in `src/iam/permissionCatalog.ts` and Migration v9:
- `splunk_es.view` & `splunk_es.manage`: Integration configuration, credentials, connection tests (`integration_operator`, `super_admin`; `soc_analyst` holds `splunk_es.view` only).
- `splunk_es.notables.view`: *"View correlated Splunk ES Notable Events, Mission Control Findings, and read-only Incident Review statuses."* Held by `super_admin` and `soc_analyst`.
- `splunk_es.notables.manage`: *"Dispatch Notable Events or Findings and perform authorized Incident Review triage operations in Splunk ES."* Held by `super_admin` ONLY by default (requires explicit custom-role or admin assignment for analysts/SOAR operators).
- `splunk_es.rba.manage`, `splunk_es.correlation_searches.view`, `splunk_es.correlation_searches.deploy`: Strictly segregated to later E3-E+ stages.

### 10.2 Authorization Matrix for Proposed E3-D Operations

| Operational Action | Required SoVaEye Permission | Must NEVER Be Granted By |
|---|---|---|
| List / filter Notables (ES 7.x) or Findings (ES 8.x) | `splunk_es.notables.view` | `splunk.manage`, `splunk_es.manage` alone, `integrations.view` |
| View Notable / Finding details & review status catalog | `splunk_es.notables.view` | `splunk.manage`, `splunk_es.manage` alone |
| Update Notable status / urgency / owner / disposition / comment (ES 7.x) | `splunk_es.notables.manage` | `splunk_es.notables.view`, `splunk_es.manage`, `splunk.manage` |
| Update Finding status / urgency / owner / disposition (ES 8.x) | `splunk_es.notables.manage` | `splunk_es.notables.view`, `splunk_es.manage`, `splunk.manage` |
| List / inspect Mission Control Investigations & Notes (ES 8.x) | `splunk_es.notables.view` *(or additive `splunk_es.investigations.view`)* | `splunk.manage`, `splunk_es.manage` alone |
| Update Mission Control Investigation / Append Notes (ES 8.x) | `splunk_es.notables.manage` *(or additive `splunk_es.investigations.manage` — see below)* | `splunk_es.notables.view`, `splunk_es.manage`, `splunk.manage` |
| Delete Notes / Delete or Unarchive Investigations | **Prohibited in E3-D** (out of scope; preserve forensic immutability) | All roles |

### 10.3 Are the Existing Seven Permissions Sufficient? (Additive IAM Decision)
- **Sufficient for E3-D2 (Read-Only Retrieval) and E3-D3 (Notable/Finding Triage Updates):** **YES.** `splunk_es.notables.view` and `splunk_es.notables.manage` were already explicitly designed and worded for Notable Events, Mission Control Findings, and Incident Review triage, with clean separation between read and write AND zero inheritance from `splunk.manage` or `splunk_es.manage`.
- **Condition / Product Owner Decision Required Before E3-D4 (Mission Control Investigations):** Mission Control Investigations aggregate multiple findings, notes, and case-closure state. Enterprises frequently allow Tier-1 SOC analysts to triage individual findings (`splunk_es.notables.manage`) while reserving multi-finding case closure/modification for Tier-2/Incident Commanders. Before E3-D4, the Product Owner should choose:
  - **Option A (Recommended for Enterprise Least Privilege):** Add two additive permissions in a future Migration v11 (`splunk_es.investigations.view`, `splunk_es.investigations.manage`) mapped to `super_admin` (both) and `soc_analyst` (`view` only).
  - **Option B (Minimal Permission Surface):** Reuse `splunk_es.notables.view` and `splunk_es.notables.manage` for Investigations as well.

---

## 11. Security Architecture

Every Stage E3-D operational workflow MUST enforce all 12 defense-in-depth invariants:

1. **Zero Permission Inheritance:** Operational endpoints check `guards.requirePermission('splunk_es.notables.view')` (reads) or `guards.requirePermission('splunk_es.notables.manage')` (mutations). Holders of `splunk.manage` (HEC) or `splunk_es.manage` (connector config) without explicit notable permissions receive HTTP `403`.
2. **Separate Read/Write Client Boundaries:** `SplunkEsRestClient.executeReadOnlyRequest` remains permanently locked to `GET`/`HEAD` discovery. Operational reads and writes go through distinct methods that re-verify `operation.requiredPermission` against the caller's authorized intent and require `integration.enabled === true` AND `integration.detectedAdapter !== 'discovery_only'`.
3. **100% Stage 7C Safe HTTP Client Transport:** Every request passes through `validateSplunkEsRequestPolicy` → `buildSafeHttpOptionsForSplunkEsRequest` → `safeHttpRequest`:
   - `rejectUnauthorized: true` unconditionally enforced.
   - Server-managed internal CA (`SOVAEYE_SPLUNK_ES_CA_CERT_PATH`) via unforgeable `WeakMap` handle only (disabled on Splunk Cloud).
   - DNS resolution + IP pinning + SSRF/loopback/metadata/private-CIDR enforcement.
   - HTTP `3xx` redirects blocked fail-closed (`endpoint_blocked`).
   - Bounded response caps (<= 256 KB per page) and request body caps (<= 64 KB).
4. **Zero Arbitrary SPL Injection (ES 7.x Search Jobs):**
   - Clients NEVER pass raw SPL strings, macros, or search clauses.
   - SoVaEye constructs ES 7.x search strings strictly from **server-authored static templates** with strictly typed, allowlist-validated filter parameters:
     - `earliest` / `latest`: validated against `SAFE_TIME_SPEC_PATTERN` and clamped to a bounded window (e.g., max 30 days).
     - `status` / `urgency` / `disposition`: strict allowlist/numeric regex (`^[A-Za-z0-9_.:-]{1,64}$`).
     - `owner`: strict Splunk username regex (`^[A-Za-z0-9._@-]{1,64}$`).
     - `eventId` (`ruleUID`): strict composite regex (`^[A-Za-z0-9._:@-]{8,160}$`) with double-quote/backslash/pipe/semicolon/backtick/newline characters **rejected outright** (never merely escaped!).
   - Search job dispatch enforces `max_time` (e.g., 30s), `auto_cancel` (e.g., 60s), `max_count` (e.g., 500), and read-only SPL (no `| outputlookup`, `| collect`, `| sendalert`, `| delete`, `| script`, `| rest`).
5. **Zero Arbitrary Endpoint Paths:** Every request path is constructed server-side from canonical templates and validated against `SPLUNK_ES_OPERATION_POLICIES` with reserved subpath blocking (`export`, `oneshot`, `control`, `_reload`, `_acl`, `dispatch`).
6. **Blast-Radius Restriction on `notable_update`:** SoVaEye MUST strictly forbid `searchID` in `POST /services/notable_update` and require explicit bounded `ruleUIDs` (single ID per operational update, or strictly capped small batch <= 10 if batch triage is ever added), preventing accidental bulk modification of thousands of notables.
7. **Strict Request Field Allowlists & Input Validation:** Reject unknown JSON fields, forbidden client fields (TLS/CA/allowlist/auth overrides), control characters, oversized comments/notes (e.g., max 4,000 chars, stripped of raw control bytes), and prototype-pollution keys (`__proto__`, `constructor`, `prototype`).
8. **Zero Credential Exposure:** ES tokens are decrypted solely inside `SplunkEsRestClient` at transport dispatch time, scrubbed from all errors/headers/audit metadata via `scrubSplunkSecrets` + `scrubSplunkSecretsInObject`, and raw non-2xx remote response bodies are never parsed or returned to clients.
9. **Server-Side Cloud Policy Enforcement:** Cloud restrictions (`cloudRestrictionsApplied`) are enforced server-side from persisted detection metadata and cannot be overridden by request body fields or `on_prem` operator hints.
10. **CSRF & Session Security:** All mutating browser requests using HttpOnly session cookies automatically enforce Stage 8P Origin/CSRF validation via `rbacMiddleware.ts`.
11. **Per-Integration & Per-Actor Rate Limiting:** Separate sliding-window rate limits for operational reads (e.g., 30/min per actor/integration) and mutations (e.g., 15/min per actor/integration) returning HTTP `429` with `Retry-After`.
12. **Integration State Preflight:** Disabled integrations (`enabled=false`), untested integrations (`connectionStatus='untested'`), failed connections, or `discovery_only` adapters fail closed with HTTP `409 Conflict` rather than attempting operational calls blindly.

---

## 12. Mutation Safety Design

*(Design specification only — NOT implemented in Stage E3-D1.)*

### 12.1 Idempotency & Duplicate Request Protection
- Every SoVaEye mutation API endpoint (`POST` / `PATCH`) MUST require or accept an `Idempotency-Key` HTTP header (UUIDv4 / safe ASCII token, 16–128 chars; mandatory for automated/API callers and generated per user click in future UI).
- Persist idempotency records in a future additive SQLite table (`splunk_es_mutation_requests`, Migration v11+) keyed by `(integration_id, idempotency_key)` storing:
  - `request_hash_sha256` (canonical JSON hash of target entity ID + requested changes),
  - `actor_id`, `operation_type`, `target_entity_id`,
  - `state` (`in_progress | succeeded | failed_retryable | failed_terminal | uncertain_timeout`),
  - `before_snapshot_json`, `after_snapshot_json`, `sanitized_response_json`, `created_at`, `expires_at` (24-hour retention).
- **Replay Semantics:**
  - Same key + same `request_hash_sha256` + `succeeded` → return cached sanitized response (`200 OK`, `X-Idempotency-Replayed: true`) without re-calling Splunk.
  - Same key + different `request_hash_sha256` → fail closed with `409 SPLUNK_ES_IDEMPOTENCY_CONFLICT`.
  - Same key + `in_progress` → return `409 SPLUNK_ES_MUTATION_IN_PROGRESS`.
  - Same key + `uncertain_timeout` → **DO NOT automatically replay**! Return `409 SPLUNK_ES_MUTATION_UNCERTAIN` with reconciliation guidance (requiring read-back verification first).

### 12.2 Pre-Read Verification & Optimistic Concurrency / State Drift Protection
- Neither ES 7.x `POST /services/notable_update` nor documented ES 8.x `POST` finding updates guarantee native HTTP `If-Match` / ETag enforcement across all versions.
- Therefore, SoVaEye MUST implement **Application-Level Pre-Read Verification**:
  1. Require the caller to supply `expectedCurrentStatus` (and optionally `expectedCurrentOwner` / `expectedCurrentUrgency`) on status/assignment transitions, OR explicitly capture a fresh read-before-write snapshot immediately prior to mutation.
  2. Fetch current remote state immediately before dispatching the mutation (`beforeSnapshot`).
  3. **Remote State Drift Check:** If the caller supplied `expectedCurrentStatus` and remote state differs (e.g., another SOC analyst already moved the notable from `New` to `Resolved`), abort fail-closed with **`409 SPLUNK_ES_REMOTE_STATE_CONFLICT`** containing the sanitized current remote state so the operator can re-evaluate instead of silently overwriting a colleague's triage!
  4. **No-Op Detection:** If remote state already matches all requested field values (and no new comment/note was supplied), return a sanitized no-op result without issuing a redundant write.

### 12.3 Protection Against Unauthorized Status Transitions
- Enforce two layers of transition validation:
  1. **SoVaEye Pre-Validation:** Reject unknown/empty status values, enforce tenant-discovered status definitions where `review_statuses_read` is available, and block closing/resolving without a non-empty audit justification (`comment` / `reason`) when configured by policy.
  2. **Splunk-Authoritative Enforcement:** Splunk ES enforces `reviewstatuses.conf` `[transitioner:<role>]` and `transition_reviewstatus-<x>_to_<y>` capabilities server-side. If Splunk rejects a transition (e.g., HTTP `403`, `400`, or `MC_0206` "transition not allowed"), SoVaEye MUST classify it cleanly as `403 SPLUNK_ES_TRANSITION_NOT_ALLOWED` (non-retryable) and record a `denied` audit event — never attempting fallback status hops!

### 12.4 Retry Classification & Timeout-After-Uncertain-Mutation Handling
- **Strictly Retryable (Read operations ONLY):** Transient network resets, HTTP `429` (honoring `Retry-After`), HTTP `502`/`503`/`504`, search-job polling `RUNNING`/`QUEUED`.
- **NEVER Auto-Retry Mutations After Dispatch:** Once a mutating HTTP request (`POST`/`PUT`/`PATCH`) has been transmitted over the socket:
  - `400`/`401`/`403`/`404`/`409`/`422` → **Terminal failure** (`failed_terminal`). Do not retry.
  - **Socket timeout / ECONNRESET / 504 after write dispatch** → Mark mutation record **`uncertain_timeout`**!
    1. Immediately perform **one bounded read-only verification fetch** of the target entity (`reconcileAfterTimeout`).
    2. If the read-back confirms all requested state fields now match the desired target state (and timestamp advanced), mark `reconciled_succeeded` and record an audit event noting timeout-then-reconciled verification.
    3. If the read-back still shows the prior state OR read-back fails, leave state as **`uncertain_timeout`**, return HTTP **`504 SPLUNK_ES_MUTATION_OUTCOME_UNCERTAIN`** with the `mutationRequestId` and safe current-state summary, and require explicit human/operator verification before re-submitting with a new idempotency key.
  - Note on Comments/Notes: Because comments/notes are non-idempotent append operations, a timeout during comment/note creation MUST NEVER be auto-retried; reconcile by checking latest note/comment timestamp/hash or escalate as `uncertain_timeout`.

### 12.5 Before/After State Recording & Safe Attribution
- Record sanitized `beforeState` (status, urgency, owner, disposition, updatedAt) and `afterState` (from post-mutation response or bounded read-back) in both the mutation ledger and `AuditLogService` metadata.
- **Actor Attribution:** Every Splunk ES comment/note dispatched by SoVaEye (where supported) should include a clean, structured SoVaEye attribution prefix (e.g., `[SoVaEye actor=<username> corr=<correlationId>]`) because Splunk authenticates the shared integration service-account token rather than individual SoVaEye users! Never include email addresses if unnecessary, session tokens, or internal secrets in remote comments.

---

## 13. Audit Event Design

All Stage E3-D operational reads (sensitive/filtered queries) and mutations will emit secret-scrubbed governance events through existing `AuditLogService` (`targetResource: "splunk_es_integration:<integrationId>"`, with entity identifier and sanitized diffs in `metadata`):

| Audit Action | Trigger | Outcome Values | Sanitized Metadata Fields |
|---|---|---|---|
| `splunk_es.notables.queried` | Bounded ES 7.x notable list/detail read | `success`, `failure`, `denied`, `timed_out` | `adapter`, `queryKind` (`list`\|`detail`), `timeWindowHours`, `resultCount`, `latencyMs`, `errorCode` (never raw event payload PII) |
| `splunk_es.findings.queried` | ES 8.x MC findings list/detail read | `success`, `failure`, `denied`, `timed_out` | `adapter`, `queryKind`, `resultCount`, `latencyMs`, `errorCode` |
| `splunk_es.investigations.queried` | ES 8.x MC investigations/notes read | `success`, `failure`, `denied`, `timed_out` | `adapter`, `queryKind`, `resultCount`, `latencyMs`, `errorCode` |
| `splunk_es.notable.update.initiated` | ES 7.x notable mutation preflight passed | `success` | `mutationRequestId`, `idempotencyKeyHash`, `targetEntityId`, `requestedFields` (keys + sanitized enum values), `beforeState` |
| `splunk_es.notable.update.succeeded` | ES 7.x notable mutation confirmed | `success` | `mutationRequestId`, `targetEntityId`, `beforeState`, `afterState`, `reconciledAfterTimeout`, `latencyMs` |
| `splunk_es.notable.update.failed` | ES 7.x notable mutation failed/rejected/uncertain | `failure`, `denied`, `timed_out` | `mutationRequestId`, `targetEntityId`, `errorCode`, `uncertainOutcome`, `beforeState`, `latencyMs` |
| `splunk_es.finding.update.initiated` / `.succeeded` / `.failed` | ES 8.x MC finding mutation lifecycle | `success`, `failure`, `denied`, `timed_out` | Same structured before/after & idempotency schema as notable updates |
| `splunk_es.investigation.update.initiated` / `.succeeded` / `.failed` | ES 8.x MC investigation mutation lifecycle | `success`, `failure`, `denied`, `timed_out` | Same structured before/after & idempotency schema |
| `splunk_es.investigation.note.added` / `.failed` | ES 8.x MC analyst note appended | `success`, `failure`, `denied`, `timed_out` | `mutationRequestId`, `investigationId`, `noteId`, `noteLengthChars` (never store sensitive raw note body if policy restricts; always scrub secrets) |
| `splunk_es.mutation.conflict_detected` | Remote state drift or idempotency conflict (HTTP 409) | `denied` | `targetEntityId`, `conflictType` (`remote_state_drift`\|`idempotency_mismatch`\|`in_progress`), `expectedStatus`, `actualStatus` |

**Audit Redaction Invariant:** All metadata passes through both `scrubSplunkSecretsInObject()` and `AuditLogService`'s dual redaction pipeline (`redactSecretsInObject` + `redactSecretsDeep`). Authorization headers, Bearer/Splunk tokens, and raw Splunk error bodies are never written to `audit_events`.

---

## 14. Proposed E3-D2 through E3-D5 Implementation Sequence

| Phase | Title | Scope | Key Preconditions / Exit Gate |
|---|---|---|---|
| **Stage E3-D2** | **Read-Only Notable, Finding & Investigation Retrieval** | Add app-scoped ES 7.x search-job read policy + server-authored parameterized notable search templates (zero user SPL); add ES 8.x `findings` / `findings/{id}` / `investigations` / `investigations/{id}` / `notes` read adapters + `review_statuses_read` discovery; expose read-only `/api/integrations/splunk-es/:id/{notables,findings,investigations}` guarded by `splunk_es.notables.view`; add read audit events + comprehensive mock tests. | Product Owner approval of E3-D1 discovery. Zero write endpoints enabled. |
| **Stage E3-D3** | **Controlled Notable & Finding Triage Mutations + Idempotency Ledger** | Additive Migration v11 (`splunk_es_mutation_requests` idempotency/reconciliation ledger); update `splunkEsSecurity.ts` with OpenAPI-verified ES 8.x `POST` update policies; implement pre-read drift checks, timeout reconciliation, actor-attributed comments, and `splunk_es.notables.manage`-guarded status/urgency/owner/disposition updates for ES 7.x (`notable_update`) & ES 8.x (`findings/{id}`); emit full before/after audit trails. | **Gate:** Verification of exact ES 8.x OpenAPI finding-update schema (HTTP method + JSON field names + status/disposition encoding). |
| **Stage E3-D4** | **Mission Control Investigations & Notes Operations** | Implement ES 8.x Investigation field updates and append-only Investigation Notes (`POST .../investigations/{id}/notes`), keeping `DELETE` out of scope; apply Product Owner RBAC decision (either additive `splunk_es.investigations.*` permissions or `splunk_es.notables.*`); full mock + error-code (`MC_0206`, `MC_01202`) test suite. | **Gate:** Product Owner RBAC decision (Option A vs. Option B) + verified ES 8.x Investigation & Notes OpenAPI schemas. |
| **Stage E3-D5** | **Staging / Live Interoperability Verification & Hardening** | Run structured interoperability verification checklist against real/staging Splunk ES 7.x On-Prem, ES 8.x On-Prem, and Splunk Cloud tenants (capture exact OpenAPI specs, verify `reviewstatuses.conf` transition enforcement, ACS port-8089 allowlist error UX, and pagination edge cases); update capability matrix from `not_tested`/`deferred` to live-verified `supported` strictly per tested environment. | **Gate:** Access to authorized staging Splunk ES 7.x / 8.x / Cloud test environments (no production credentials in repo). |

*(Note: Correlation Search deployment and RBA remain in Stage E3-E; Splunk ES Administration & Triage UI remains in Stage E3-G.)*

---

## 15. Risks, Unknowns, and Dependencies

### 15.1 Unverified Assumptions & Explicit Unknowns
1. **ES 8.x Version-Specific OpenAPI Schemas (`UNKNOWN` at field level):** Exact JSON property names, pagination parameter precedence (`limit` vs. `count`), single-finding GET vs. `/findings/query` behavior, and exact `POST` update request/response bodies vary across ES 8.0–8.6 minor builds and are published dynamically inside each ES 8.x search head's OpenAPI spec.
2. **ES 8.x Finding-Level Notes Endpoint (`UNKNOWN`):** Official search results verified `/public/v2/investigations/{id}/notes`, while finding-level `/public/v2/findings/{id}/notes` could not be confirmed from public docs and must be checked in live ES 8.x OpenAPI before designing finding notes.
3. **Exact `mc_*` Capability-to-Endpoint Mapping (`UNKNOWN` exact matrix):** While `edit_notable_events`, `edit_reviewstatuses`, `transition_reviewstatus-*`, and `mc_investigation_read` are documented, exact granular `mc_*` capabilities required per v2 endpoint vary by ES 8.x release and custom role configuration.
4. **Splunk Cloud `conf-reviewstatuses` REST Accessibility (`UNVERIFIED LIVE`):** Whether non-admin Splunk Cloud service accounts can read `/services/configs/conf-reviewstatuses` directly over port 8089 vs. querying `reviewstatuses_lookup` via bounded search requires live Splunk Cloud validation.
5. **No Native Optimistic Concurrency Token:** Neither ES 7.x `notable_update` nor documented ES 8.x `POST` update routes guarantee HTTP `ETag`/`If-Match` conflict detection; SoVaEye's application-level pre-read check narrows but cannot eliminate a sub-second race window between read and write.

### 15.2 Technical Risks & Mitigations
- **Risk — Policy/Verb Mismatch (`PUT`/`PATCH` vs. `POST`):** Existing `splunkEsSecurity.ts` permits only `PUT`/`PATCH` on ES 8.x update paths; attempting E3-D3 without updating those policies against the real OpenAPI spec would cause immediate HTTP `405` failures. *Mitigation:* Verify ES 8.x OpenAPI before E3-D3 and update `SPLUNK_ES_OPERATION_POLICIES` surgically.
- **Risk — ES 7.x Search Job Resource Exhaustion:** Unbounded searches or slow polling could exhaust Splunk search-head concurrency quotas, especially on Splunk Cloud. *Mitigation:* Enforce strict max time window, `max_count`, `max_time`, `auto_cancel`, per-integration concurrency semaphore, and server-authored SPL templates only.
- **Risk — Duplicate Triage Mutations on Network Timeouts:** Blind retries after 504/socket reset could duplicate comments/notes or overwrite subsequent analyst edits. *Mitigation:* Mandatory `Idempotency-Key` ledger + read-back reconciliation + `uncertain_timeout` escalation.
- **Risk — Custom Tenant Status IDs:** Hardcoding `1=New..5=Closed` breaks organizations with customized `reviewstatuses.conf`. *Mitigation:* Discover tenant status definitions dynamically (`review_statuses_read`) and fail closed on unrecognized status IDs.

---

## 16. Explicit Go/No-Go Recommendation

- **Recommendation:** **CONDITIONAL GO (`COMPLETE — READY WITH CONDITIONS`)**
  - **GO for Stage E3-D2 (Read-Only Notable, Finding & Investigation Retrieval)** upon explicit Product Owner approval — zero mutation risk, reuses existing `splunk_es.notables.view` RBAC permission, and can proceed immediately with mock + OpenSSL contract testing while keeping all write paths fail-closed.
  - **CONDITIONAL GATE for Stages E3-D3 and E3-D4 (Write/Mutation Operations):** Require (1) capture/verification of the target ES 8.x OpenAPI specification for exact `POST` update payloads, pagination parameters, and notes routes, (2) surgical update of the four identified Stage E3-B allowlist gaps in `splunkEsSecurity.ts`, and (3) explicit Product Owner decision on Mission Control Investigation RBAC (reuse `splunk_es.notables.*` vs. additive `splunk_es.investigations.*`).
  - **NO-GO for Production Write Enablement Without Live/Staging Verification:** Never promote any capability from `not_tested`/`deferred` to production-verified `supported` without executing Stage E3-D5 against authorized staging Splunk ES 7.x, ES 8.x, and Splunk Cloud instances.

---

*Stage E3-D1 stops here. No application code, migrations, IAM permissions, or tests were modified. Awaiting explicit Product Owner (Mohammad Hossein Sokhanfar) review and approval before beginning Stage E3-D2.*
