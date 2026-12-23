# SoVaEye — Stage E3-D5B: Read-Only ES 8.x Investigation Notes Retrieval

**Stage:** E3-D5B  
**Status:** COMPLETE (Automated & Local TLS Verified — Live Tenant Validation Pending)  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Scope:** Strictly read-only retrieval of Splunk Enterprise Security 8.x Mission Control Investigation Notes (`GET /servicesNS/nobody/missioncontrol/public/v2/investigations/{id}/notes`)

---

## 1. Executive Summary & Strict Scope Boundaries

Stage E3-D5B implements secure, auditable, strictly read-only retrieval of Investigation Notes through the Splunk ES 8.x Mission Control Public v2 REST API, integrated cleanly into SoVaEye's existing Stage 7C, Stage 8P, Stage E3-B, Stage E3-C, and Stage E3-D2 architecture without introducing any parallel integration framework.

### Enforced Scope Boundaries (Non-Negotiable)

| Control / Boundary | Status | Verification |
| :--- | :--- | :--- |
| Strictly Read-Only (`GET` only) | Enforced | `es_mc_investigation_notes_list` allows `GET` exclusively; `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` are blocked fail-closed at policy, REST transport, and Express routing layers |
| Note creation / editing / deletion | **Not Implemented** | Explicitly out of scope; deferred pending Product Owner approval |
| Investigation creation / updates | **Not Implemented** | Explicitly out of scope; deferred to Stage E3-D5C+ |
| ES 7.x legacy investigation workflows | **Unchanged / Blocked** | `SplunkEs7Adapter` marks `mission_control_investigation_notes_read` as `unsupported`; service rejects ES 7.x with HTTP `422 SPLUNK_ES_VERSION_FAMILY_MISMATCH` |
| Database schema & Migration v11 | **Unchanged** | Schema remains at v11; zero new tables, zero edits to Migration v11, zero note bodies persisted in SQLite |
| Stage 8P IAM permission catalog | **Unchanged** | Reuses existing `splunk_es.notables.view` (consistent with E3-D2 investigation reads); zero IAM schema mutations |
| Stage E3-D3 controlled mutations | **Unchanged** | `STAGE_E3D3_ALLOWED_MUTATION_OPERATIONS`, mutation router, and `splunk_es_mutation_requests` ledger untouched |
| Splunk HEC independence | **Preserved** | Zero coupling between Splunk HEC and Splunk ES REST integrations |

---

## 2. Implemented Components

| File | Role in Stage E3-D5B |
| :--- | :--- |
| `src/integrations/splunk/es/splunkEsSecurity.ts` | Registered `es_mc_investigation_notes_list` as strictly `GET`-only under canonical capability group `mission_control_findings_investigations` with `requiredPermission: 'splunk_es.notables.view'`, allowlisted query params (`count`, `limit`, `offset`), and extended `validateSplunkEsApiPath()` to reject reserved investigation segments (e.g. `notes`, `_acl`, `bulk`, traversal) fail-closed |
| `src/integrations/splunk/es/splunkEsRestClient.ts` | Allowlisted `es_mc_investigation_notes_list` in `STAGE_E3D2_ALLOWED_OPERATIONAL_READ_OPERATIONS` with an explicit fail-closed `method !== 'GET'` guard (even rejecting `HEAD`); left `STAGE_E3D3_ALLOWED_MUTATION_OPERATIONS` completely untouched |
| `src/integrations/splunk/es/types.ts` | Added canonical capability #20 (`mission_control_investigation_notes_read`) to `SPLUNK_ES_CAPABILITY_NAMES`, plus `SplunkEsInvestigationNotesQuery`, `SplunkEsNormalizedInvestigationNote`, and `SplunkEsInvestigationNotesResponse` |
| `src/integrations/splunk/es/splunkEsCapabilityRegistry.ts` | Registered `mission_control_investigation_notes_read` (`operationalInStageE3D5B: true`, `requiredPermission: 'splunk_es.notables.view'`) and included it in `applySplunkCloudRestrictionsToCapabilities()` |
| `src/integrations/splunk/es/adapters/splunkEs7Adapter.ts` | Reports `mission_control_investigation_notes_read` as `unsupported` |
| `src/integrations/splunk/es/adapters/splunkEs8Adapter.ts` | Reports `mission_control_investigation_notes_read` honestly as `not_tested`, `requires_permission`, or `unsupported` — never `supported` from documentation alone |
| `src/integrations/splunk/es/adapters/splunkEsDiscoveryOnlyAdapter.ts` | Reports `mission_control_investigation_notes_read` as `not_tested` |
| `src/integrations/splunk/es/splunkEsInvestigationNotesService.ts` | New dedicated read-only service implementing strict OpenAPI schema validation (`validateAndNormalizeInvestigationNotesPayload()`), safe normalization, secret scrubbing, bounded timeout/response size, and fail-closed posture enforcement |
| `src/integrations/splunk/es/splunkEsIntegrationService.ts` | Instantiated `investigationNotesService` and exposed `listInvestigationNotes()` with metadata-only audit logging (`splunk_es.investigation_notes.queried`) |
| `src/integrations/splunk/es/splunkEsOperationalRouter.ts` | Mounted `GET /api/integrations/splunk-es/:id/investigations/:investigationId/notes` guarded by Stage 8P `splunk_es.notables.view` with strict `count` / `offset` query allowlisting |
| `src/integrations/splunk/es/index.ts` & `src/integrations/splunk/index.ts` | Re-exported `splunkEsInvestigationNotesService.ts` symbols |
| `src/integrations/splunk/es/stageE3d5b.investigationNotes.test.ts` | Dedicated 13-test / 7-suite automated verification harness including real OpenSSL TLS custom CA validation and Express Stage 8P RBAC testing |

---

## 3. API Endpoint Contract

### 3.1 SoVaEye Backend Route

```http
GET /api/integrations/splunk-es/:id/investigations/:investigationId/notes?count=25&offset=0
Authorization: Bearer <Stage-8P-Session-Token>
```

- **HTTP Method:** `GET` only (`POST`, `PUT`, `PATCH`, `DELETE` are not mounted and return HTTP `404`).
- **Required Permission:** `splunk_es.notables.view` (server-side Stage 8P RBAC; unauthenticated returns `401`, missing permission returns `403`).
- **Path Parameters:**
  - `:id` — SoVaEye Splunk ES integration identifier.
  - `:investigationId` — Strictly validated via `validateSplunkEsInvestigationId()`: rejects empty/whitespace strings, length > 128, path traversal (`..`, `/`, `%2f`), ES 7.x `@@` notable keys, control characters, and reserved Mission Control segments (`notes`, `_acl`, `bulk`, etc.) with HTTP `400` before any outbound network call is made.
- **Query Parameters (Strict Allowlist):**
  - `count` — Optional positive integer (clamped/validated via E3-D2 pagination validator).
  - `offset` — Optional non-negative integer.
  - Prohibited SPL/injection parameters (`spl`, `search`, `earliest_time`, etc.) return HTTP `403`; any unknown query parameter returns HTTP `400`.

### 3.2 Remote Target Endpoint

```http
GET /servicesNS/nobody/missioncontrol/public/v2/investigations/{id}/notes?count=<n>&offset=<n>
```

- Dispatched exclusively through `SplunkEsRestClient.executeOperationalReadRequest()` using operation ID `es_mc_investigation_notes_list`.
- Inherits all Stage 7C and Stage E3-B protections:
  - HTTPS-only allowlisted target host & port
  - DNS resolution & IP pinning (SSRF / rebinding protection)
  - Strict TLS certificate validation (system trust store or server-managed custom CA bundle; untrusted self-signed certificates fail closed with `502 SPLUNK_ES_TLS_FAILED`)
  - Redirects strictly disabled (`502 SPLUNK_ES_REDIRECT_BLOCKED`, zero follow-up requests)
  - Bounded timeout (`10,000 ms`, `504 SPLUNK_ES_TIMEOUT`)
  - Bounded response size (`200,000 bytes`, `502 SPLUNK_ES_RESPONSE_TOO_LARGE`)

---

## 4. Verified OpenAPI Schema, Validation & Normalization

### 4.1 Documented Splunk ES 8.x OpenAPI Specification

Per Splunk Enterprise Security 8.x Mission Control Public v2 REST API documentation (`public_v2_get_notes_from_investigation`):

```json
{
  "items": [
    {
      "note_id": "e258bd11-5e59-491a-b070-5d5d1af7cedd",
      "title": "Example Note Title",
      "content": "Text content of the investigation note",
      "create_time": 1761639950.3005178,
      "update_time": 1761639950.3005178,
      "author": { "username": "developer" },
      "ai_generated": false,
      "files": [],
      "source_type": "Incident"
    }
  ],
  "total": 1
}
```

### 4.2 Fail-Closed Validation Rules (`validateAndNormalizeInvestigationNotesPayload`)

Any response violating the verified schema is rejected fail-closed with HTTP `502 SPLUNK_ES_MALFORMED_RESPONSE`:

- Rejects empty response bodies (`""`, whitespace), invalid JSON, non-object JSON roots, and empty objects (`{}`).
- Rejects legacy Splunk Atom/EAI wrappers (`{ "entry": [] }`) lacking an `items` array.
- Rejects non-array `items` or any non-object element inside `items`.
- Rejects invalid `total` / `total_count` / `totalCount` (must be a non-negative integer when present).
- Requires every note item to carry a non-empty string `note_id` (or `id`) of at most 128 characters after control-character stripping.
- Validates strict field types for optional fields (`title`, `content`, `author`, `create_time`, `update_time`, `ai_generated`, `files`, `source_type`) — malformed types fail closed rather than silently coercing arbitrary data.

### 4.3 Defensive Normalization & Data Minimization

- **Timestamps:** Converts Unix epoch float/integer seconds (`create_time`, `update_time`) or ISO strings to normalized ISO-8601 UTC strings.
- **Secret Redaction:** Scrubs embedded Splunk tokens/credentials from note `title`, `content`, and error messages via `scrubSplunkSecrets()`.
- **Bounded Text Fields:** Caps `title` to 256 characters and `content` to 8,192 characters (`contentTruncated: true` when truncated) to prevent memory/UI abuse.
- **Attachment Safety:** Never downloads, proxies, or returns remote attachment URLs or binary payloads; reports `attachmentCount` (count of `files` array entries) only.

### 4.4 Clearly Marked Unverified Live-Tenant Nuances

Because no live Splunk ES 8.x instance was queried during Stage E3-D5B, the following minor-release behaviors remain **documented-only / unverified against a live tenant**:

1. Whether specific ES 8.x minor releases enforce `limit` versus `count` pagination parameters on `/public/v2/investigations/{id}/notes` (both `count`, `limit`, and `offset` are allowlisted in policy, and the service currently passes `count` and `offset`).
2. Whether certain ES 8.x tenants omit `total` on paginated note listings (handled safely: `total` is typed `number | null`, and `hasMore` falls back cleanly to `notes.length === count`).
3. Exact remote Splunk role capabilities required on customer-customized Splunk Cloud vs On-Premises ES 8.x roles (Splunk HTTP `403` is mapped cleanly to `SPLUNK_ES_REMOTE_PERMISSION_REQUIRED`).

---

## 5. Capability Detection & Compatibility Matrix

Canonical capability #20 (`mission_control_investigation_notes_read`) distinguishes observed runtime evidence from API documentation and **never marks the capability `supported` solely because the endpoint is documented**.

| Target Environment | Connection Test Outcome for `mission_control_investigation_notes_read` | Runtime Retrieval Behavior |
| :--- | :--- | :--- |
| **Splunk ES 8.x On-Premises** (MC investigations list probe = HTTP 200) | `not_tested` (cannot probe `/investigations/{id}/notes` during generic connection test without a known investigation ID) | Allowed once integration is enabled & verified as `es_8x` (with `mission_control_investigation_notes_read` not marked `unsupported`/`deferred`/`requires_permission`) |
| **Splunk ES 8.x Splunk Cloud** (MC investigations list probe = HTTP 200) | `not_tested` (with Cloud advisory restrictions applied via `applySplunkCloudRestrictionsToCapabilities()`) | Allowed once verified as `es_8x` and subject to Splunk Cloud ACS/stack allowlist policies |
| **Splunk ES 8.x** (MC investigations list probe = HTTP 403) | `requires_permission` | Blocked fail-closed (`403 SPLUNK_ES_REMOTE_PERMISSION_REQUIRED`) |
| **Splunk ES 8.x** (MC investigations list probe = HTTP 404/405) | `unsupported` | Blocked fail-closed (`422 SPLUNK_ES_CAPABILITY_UNSUPPORTED`) |
| **Splunk ES 7.x On-Premises / Cloud** | `unsupported` | Blocked fail-closed (`422 SPLUNK_ES_VERSION_FAMILY_MISMATCH`) |
| **Discovery-Only / Untested Integration** | `not_tested` | Blocked fail-closed (`409 SPLUNK_ES_CAPABILITY_UNVERIFIED`) |
| **Disabled Integration** | Preserved from last test | Blocked fail-closed (`409 SPLUNK_ES_INTEGRATION_DISABLED`) |

---

## 6. Authorization, Privacy & Audit Governance

### 6.1 Stage 8P RBAC Enforcement

- Read-only notes retrieval reuses existing permission `splunk_es.notables.view` via `guards.requirePermission('splunk_es.notables.view')`, matching Stage E3-D2 `GET /investigations` and `GET /investigations/:investigationId`.
- Users holding `splunk_es.view`, `splunk_es.manage`, or `splunk.manage` without `splunk_es.notables.view` receive HTTP `403`.
- Granular investigation/note write permissions (such as `splunk_es.investigations.manage` or `splunk_es.notes.create`) remain deferred pending explicit Product Owner authorization prior to Stage E3-D5C.

### 6.2 Metadata-Only Audit Logging

Every notes retrieval emits an audit record under action `splunk_es.investigation_notes.queried` recording **metadata only**:

- Logged: `actorId`, `correlationId`, `outcome`, `integrationId`, `investigationId`, `count`, `offset`, `adapter`, `versionFamily`, `deploymentType`, `returnedCount`, `totalCount`, `latencyMs`.
- **Never logged:** Raw note `content`, note `title`, note `author`, attachments, Splunk bearer tokens, passwords, or raw upstream response bodies.

---

## 7. Automated Verification Evidence

All verification was executed locally after final code edits with zero skipped or weakened tests:

1. **Stage E3-D5B Dedicated Test Suite (`src/integrations/splunk/es/stageE3d5b.investigationNotes.test.ts`):**
   - **13 / 13 tests passed across 7 suites** (0 failed, 0 skipped).
   - Verified coverage:
     - Strictly `GET`-only security policy and REST client allowlist (blocking `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`).
     - Strict path/ID validation rejecting reserved segments (`notes`, `_acl`, `bulk`), traversal (`../`, `%2f`), ES 7.x `@@` keys, and finding-notes / single-note paths before outbound I/O.
     - Capability detection honesty (`supported` vs `unsupported` vs `not_tested` vs `requires_permission` vs `deferred`).
     - OpenAPI schema validation & normalization (valid payloads, epoch-to-ISO conversion, `attachmentCount`-only handling, content truncation, embedded secret scrubbing, empty/malformed/legacy response rejection).
     - ES 7.x, untested/discovery-only, disabled, and capability-unsupported fail-closed blocks.
     - Timeout (`504`), network failure with sanitized token-free error (`502`), HTTP 302 redirect rejection (`502 SPLUNK_ES_REDIRECT_BLOCKED` with zero follow-up calls), and response-size ceiling (`502 SPLUNK_ES_RESPONSE_TOO_LARGE`).
     - Real OpenSSL TLS certificate verification: succeeds against loopback HTTPS server signed by server-managed custom CA and fails closed (`502 SPLUNK_ES_TLS_FAILED`) against untrusted self-signed certificate.
     - Express API route & Stage 8P RBAC enforcement: `401` unauthenticated, `403` missing `splunk_es.notables.view`, `200` authorized analyst, `403` prohibited SPL param, `400` unknown param, `404` for unmounted write verbs.
     - Metadata-only audit log verification (asserting zero raw note content, title, author, or Splunk token in `audit_events`) and zero rows written to `splunk_es_mutation_requests`.
2. **Full Repository Regression Suite (`npx tsx --test $(find src -name '*.test.ts' | sort)`):**
   - **513 / 513 tests passed across 79 suites** (0 failed, 0 skipped, 0 cancelled) — preserving all Stage E3-B, E3-C, E3-D2, E3-D3, E3-D4, Stage 7C, Stage 8P, and scanner test suites.
3. **TypeScript Type Check & Production Build:**
   - Verified with `npm run lint` (`tsc --noEmit`) and `npm run build` (`vite build`).

---

## 8. Explicit Limitations & Non-Live-Validated Disclaimer

> **IMPORTANT — NO LIVE SPLUNK TENANT VALIDATION PERFORMED:**  
> No real Splunk Enterprise Security 8.x On-Premises instance or Splunk Cloud tenant was connected or queried during Stage E3-D5B. All HTTP, OpenAPI schema, capability, and real-OpenSSL TLS tests were executed against local loopback/mock harnesses modeled on official Splunk ES 8.x Mission Control Public v2 OpenAPI documentation (`public_v2_get_notes_from_investigation`). Live validation against a customer/staging Splunk ES 8.x tenant is required before declaring production tenant compatibility.

---

## 9. Stop Gate

Stage **E3-D5B** is complete. Work stops here pending explicit Product Owner authorization before initiating **Stage E3-D5C** or any write/mutation workflow for Investigations or Notes.
