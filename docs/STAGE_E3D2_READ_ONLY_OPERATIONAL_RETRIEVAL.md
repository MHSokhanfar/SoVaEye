# SoVaEye — Stage E3-D2: Read-Only Notable, Finding & Investigation Retrieval

**Stage:** E3-D2 (Read-Only Operational Data Retrieval)  
**Status:** Implemented & Verified Against Automated Test Suite (Mock + Local OpenSSL TLS; Live Splunk ES Validation Pending)  
**Database Schema Version:** 10 (Unchanged — zero new migrations)  
**IAM Permissions Modified:** None (Uses existing Stage E3-B `splunk_es.notables.view`)  

---

## 1. Purpose & Strict Scope Boundary

Stage E3-D2 delivers the first operational, strictly read-only retrieval layer for Splunk Enterprise Security within SoVaEye while preserving all security boundaries from Stages 7C, 8P, E3-B, and E3-C.

### Implemented in Stage E3-D2
1. **Splunk ES 7.x Read-Only Notable List Retrieval** via bounded, asynchronous, server-authored search jobs (`POST /servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs`, bounded `GET .../jobs/{sid}` status polling, bounded `GET .../jobs/{sid}/results`, and automatic `DELETE .../jobs/{sid}` cleanup on timeout/failure/abort).
2. **Splunk ES 7.x Read-Only Notable Detail Retrieval** for a strictly validated composite `notableId` (`event_id`).
3. **Splunk ES 7.x Incident Review Status Metadata Discovery** via `GET /servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses` preserving remote status IDs and labels without hardcoding numeric status IDs.
4. **Splunk ES 8.x Mission Control Findings List & Detail Retrieval** via `GET /servicesNS/nobody/missioncontrol/public/v2/findings` and `GET /servicesNS/nobody/missioncontrol/public/v2/findings/{id}` with strict fail-closed JSON schema validation.
5. **Splunk ES 8.x Mission Control Investigations List & Detail Retrieval** via `GET /servicesNS/nobody/missioncontrol/public/v2/investigations` and `GET /servicesNS/nobody/missioncontrol/public/v2/investigations/{id}` with strict fail-closed JSON schema validation.
6. **Authenticated, RBAC-Guarded Express Endpoints** under `/api/integrations/splunk-es` requiring exclusively `splunk_es.notables.view`.
7. **Logical Governance Audit Logging** (one logical audit event per user operation; never per internal search poll) and per-actor/integration read rate limiting.
8. **Additive Capability Registry Updates** (`notable_details_read`, `review_statuses_read`, `mission_control_finding_details_read`, `mission_control_investigation_details_read`) preserving all 12 Stage E3-C capabilities and keeping all write capabilities deferred.

### Explicitly Deferred Beyond Stage E3-D2
- All Notable, Finding, Investigation, and Note write/mutation operations (`es_legacy_notable_update`, `es_mc_finding_create`, `es_mc_finding_update`, `es_mc_investigation_update`, `PUT`/`PATCH` mutations).
- Correlation Search deployment/upsert/deletion (`es_correlation_search_upsert`, `es_correlation_search_delete`).
- Risk-Based Alerting (RBA) risk dispatch.
- Mutation ledger persistence and database migrations (schema remains at v10).
- Frontend UI views and Stage E3-D3 write workflows.

---

## 2. Architecture & Component Map

| Module | Path | Responsibility |
| --- | --- | --- |
| Security & Policy Allowlist | `src/integrations/splunk/es/splunkEsSecurity.ts` | Capability-based path/method/query allowlists, app-scoped search job policies, `es_search_job_cancel_readonly` (`DELETE`), `es_review_statuses_read` (`GET`), composite notable ID / SID / server-authored search payload validators. |
| Types & Data Contracts | `src/integrations/splunk/es/types.ts` | 16 canonical capability names and normalized read-only contracts (`SplunkEsNormalizedNotable`, `SplunkEsNotableDetail`, `SplunkEsReviewStatusRecord`, `SplunkEsNormalizedFinding`, `SplunkEsNormalizedInvestigation`). |
| Capability Registry | `src/integrations/splunk/es/splunkEsCapabilityRegistry.ts` | Additive capability definitions, Cloud restriction annotations, and fail-closed write capability deferral guardrail. |
| Adapters | `src/integrations/splunk/es/adapters/splunkEs7Adapter.ts`, `splunkEs8Adapter.ts`, `splunkEsDiscoveryOnlyAdapter.ts` | Version-specific read-only discovery (`review_statuses_read` probe in ES 7.x; honest `not_tested` for ES 8.x detail endpoints until live retrieval; `unknown`/`not_tested` in discovery-only mode). |
| Operational Read Transport | `src/integrations/splunk/es/splunkEsRestClient.ts` | `executeOperationalReadRequest()` gated by `STAGE_E3D2_ALLOWED_OPERATIONAL_READ_OPERATIONS`, enabled-state check, server-authored form-body validation, concurrency caps, Stage 7C Safe HTTP Client, DNS pinning, strict TLS, and zero raw error body forwarding. |
| Shared Validation Helpers | `src/integrations/splunk/es/splunkEsReadHelpers.ts` | Fail-closed integration posture checks, 30-day bounded time windows, pagination bounds (`count` 1..100, `offset` 0..10,000), allowlisted filters, remote error translation, and secret-free attribute normalization. |
| ES 7.x Notable Service | `src/integrations/splunk/es/splunkEsNotableService.ts` | Server-authored static ``search `notable` `` templates, bounded async search job lifecycle, strict schema validation, and best-effort `DELETE` job cleanup on timeout/failure/abort. |
| ES 7.x Review Status Service | `src/integrations/splunk/es/splunkEsReviewStatusService.ts` | Dynamic `conf-reviewstatuses` retrieval and `entry[]` schema validation. |
| ES 8.x Finding Service | `src/integrations/splunk/es/splunkEsFindingService.ts` | Mission Control v2 findings list and detail retrieval with strict collection and single-object schema validation. |
| ES 8.x Investigation Service | `src/integrations/splunk/es/splunkEsInvestigationService.ts` | Mission Control v2 investigations list and detail retrieval with strict collection and single-object schema validation. |
| Integration Facade | `src/integrations/splunk/es/splunkEsIntegrationService.ts` | Exposes 7 audited, rate-limited operational read methods emitting one logical audit record per user operation. |
| Operational HTTP Router | `src/integrations/splunk/es/splunkEsOperationalRouter.ts` | 7 strictly read-only `GET` endpoints mounted under `/api/integrations/splunk-es`, guarded exclusively by `splunk_es.notables.view`. |

---

## 3. Authenticated SoVaEye API Endpoints

All endpoints are mounted under `/api/integrations/splunk-es` and require an authenticated Stage 8P session holding **`splunk_es.notables.view`**. Neither `splunk.manage`, `splunk_es.manage`, nor `splunk_es.view` grants access.

| Method & Path | Target ES Family | Required Permission | Remote Splunk ES Operation(s) |
| --- | --- | --- | --- |
| `GET /:id/notables` | ES 7.x (`es7_adapter`, `es7_cloud_restricted`) | `splunk_es.notables.view` | `POST /servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs`, `GET .../jobs/{sid}`, `GET .../jobs/{sid}/results`, (`DELETE .../jobs/{sid}` on timeout/error) |
| `GET /:id/notables/:notableId` | ES 7.x | `splunk_es.notables.view` | Same bounded search job lifecycle filtered by strictly validated composite `event_id` |
| `GET /:id/review-statuses` | ES 7.x | `splunk_es.notables.view` | `GET /servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses` |
| `GET /:id/findings` | ES 8.x (`es8_adapter`, `es8_cloud_restricted`) | `splunk_es.notables.view` | `GET /servicesNS/nobody/missioncontrol/public/v2/findings` |
| `GET /:id/findings/:findingId` | ES 8.x | `splunk_es.notables.view` | `GET /servicesNS/nobody/missioncontrol/public/v2/findings/{id}` |
| `GET /:id/investigations` | ES 8.x | `splunk_es.notables.view` | `GET /servicesNS/nobody/missioncontrol/public/v2/investigations` |
| `GET /:id/investigations/:investigationId` | ES 8.x | `splunk_es.notables.view` | `GET /servicesNS/nobody/missioncontrol/public/v2/investigations/{id}` |

---

## 4. Security & Abuse-Resistance Guarantees

1. **Zero Arbitrary SPL & Zero Client SID Control:** Prohibited query keys (`spl`, `search`, `q`, `query`, `sid`, `searchId`, `eval`, `command`, `cmd`, `exec`, `script`, `dispatch`, `apiPath`, `endpointUrl`) are rejected with HTTP 403 at the HTTP router. Every ES 7.x search body is server-authored and double-checked at the transport boundary by `validateSplunkEsReadOnlySearchFormBody()`, which blocks dangerous SPL commands (`outputlookup`, `collect`, `delete`, `sendalert`, `script`, `rest`, `eval`, subsearches, extra macros).
2. **Bounded Execution & Resource Protection:** Time windows are bounded to a maximum of 30 days (default `-24h` to `now`). Page sizes are bounded to `1..100` (`offset` `0..10,000`). Search jobs specify `max_time=20`, `auto_cancel=30`, `max_count<=500`, `status_buckets=0`, bounded poll attempts, total wall-clock timeout, and automatic `DELETE .../jobs/{sid}` cleanup on timeout/failure/abort.
3. **Zero Mutation Exposure:** `STAGE_E3D2_ALLOWED_OPERATIONAL_READ_OPERATIONS` excludes all write operations (`es_legacy_notable_update`, `es_mc_finding_create`, `es_mc_finding_update`, `es_mc_investigation_update`, `es_correlation_search_upsert`, `es_correlation_search_delete`). `PUT` and `PATCH` are unconditionally rejected. No mutation Express routes are mounted.
4. **Fail-Closed Posture & Schema Validation:** Disabled integrations (`409`), unverified or `discovery_only` integrations (`409`), ES 7.x/8.x family mismatches (`422`), `unsupported` capabilities (`422`), and `requires_permission` capabilities (`403`) fail closed before outbound HTTP calls. HTTP 200 responses with empty `{}` or missing required structures fail closed with `502 SPLUNK_ES_MALFORMED_RESPONSE`.
5. **Transport & Secret Hygiene:** Every outbound request routes through Stage E3-B policies and Stage 7C `safeHttpRequest` (HTTPS only, `rejectUnauthorized: true`, server-managed CA trust via `SOVAEYE_SPLUNK_ES_CA_CERT_PATH`, DNS pinning, zero redirects, response size limits, per-integration concurrency caps). Plaintext tokens, `Authorization` headers, and raw remote error bodies are never returned or logged.
6. **HEC Isolation:** Existing Splunk HEC transport, credentials, allowlists, fan-out, and Delivery Engine remain completely untouched and independent.

---

## 5. Governance Audit Events

One logical `AuditLogService` event is recorded per user read operation (never per internal search poll):

- `splunk_es.notables.queried`
- `splunk_es.notable.detail_viewed`
- `splunk_es.review_statuses.queried`
- `splunk_es.findings.queried`
- `splunk_es.finding.detail_viewed`
- `splunk_es.investigations.queried`
- `splunk_es.investigation.detail_viewed`

Each record captures `actorId`, `integrationId`, `correlationId`, `outcome` (`success` | `failure` | `denied`), `adapter`, `versionFamily`, `deploymentType`, `returnedCount` or resource identifier, `latencyMs`, and safe `errorCode` — scrubbed via `scrubSplunkSecretsInObject`.

---

## 6. Verification Scope & Live Environment Caveats

- **Verified Automatically:** Mocked Splunk ES 7.x On-Premises, Splunk ES 8.x On-Premises, Splunk ES 8.x Cloud, real local OpenSSL TLS handshake with server-managed custom CA bundle + untrusted certificate rejection, Stage 8P RBAC isolation over Express HTTP, rate limiting, concurrency caps, redirect/oversize rejection, timeout job cleanup, and full regression across E3-B, E3-C, HEC, and IAM suites.
- **Not Yet Live-Validated:** Live connectivity against production or sandbox Splunk ES 7.x On-Premises, Splunk ES 7.x Cloud, Splunk ES 8.x On-Premises, and Splunk ES 8.x Cloud instances has **not** been performed in this environment. In particular, exact field-level JSON schemas for ES 8.x `GET /findings/{id}` and `GET /investigations/{id}` across minor ES 8.x releases should be verified against a live Splunk ES 8.x tenant before Stage E3-D3 mutation workflows rely on additional detail fields.
