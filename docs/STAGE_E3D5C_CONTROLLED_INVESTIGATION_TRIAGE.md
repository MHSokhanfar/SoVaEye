# SoVaEye — Stage E3-D5C: Controlled ES 8.x Investigation Triage Updates

**Stage:** E3-D5C  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Write Capability Status:** **DEFERRED & DISABLED IN PRODUCTION** (Pending Live Splunk ES 8.x Tenant Validation & Explicit Product Owner Activation)  
**Database Schema Version:** v12 (Additive)  
**IAM Permission Count:** 64 total (9 `splunk_es.*` permissions)  

---

## 1. Executive Summary & Live-Tenant Gate Disclosure

Stage E3-D5C implements the verified architecture, independent Option A Investigation RBAC permissions, additive Migration v12 persistence (extended mutation ledger + append-only event log), controlled single-investigation triage mutation service, and automated test suite for Splunk Enterprise Security 8.x Mission Control Investigation triage updates.

### Critical Production Posture Notice

- **Live Splunk ES 8.x Validation Status:** No live Splunk ES 8.x On-Premises or Splunk Cloud tenant was available in this environment.
- **Fail-Closed Default Gate:** In strict compliance with Section 1 (*Mandatory Pre-Implementation Gate*), the write capability **`mission_control_investigation_update` remains DEFERRED and DISABLED by default**:
  - `SplunkEsCapabilityRegistry` forces `mission_control_investigation_update` to `status: 'deferred'`.
  - `SplunkEsIntegrationService` defaults `allowDeferredInvestigationWriteForTesting` to `false` (fails closed with HTTP `422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).
  - `SplunkEsRestClient.executeInvestigationMutationRequest()` requires `liveVerifiedWriteGateOpen === true` (fails closed with HTTP `422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).
  - `createSplunkEsAdminRouter()` defaults `enableDeferredInvestigationWriteRoutes` to `false`, leaving `POST /:id/investigations/:investigationId/mutations` and `POST /:id/investigations/:investigationId/mutations/:mutationId/reconcile` **unmounted (HTTP `404`)** in production.
- **No Production-Readiness Claim:** This stage is **not** declared live-tenant operational until verified against a real Splunk ES 8.x tenant (On-Premises and/or Splunk Cloud) and explicitly activated by the Product Owner.
- **Existing Stages Preserved:** Stages 7C, 8P, E3-B, E3-C, E3-D2, E3-D3 (Notable & Finding mutations + Migration v11), E3-D4 (Admin UX & AI Providers), E3-D5A, and E3-D5B (Read-Only Investigation Notes) remain untouched and backward-compatible.

---

## 2. Official OpenAPI Verification Evidence

Verified against official Splunk Enterprise Security 8.x Mission Control Public v2 REST API documentation (`help.splunk.com`):

| Property | Verified Specification |
| --- | --- |
| **Operation** | *Update certain fields of an investigation by id* |
| **HTTP Method & Path** | `POST /servicesNS/nobody/missioncontrol/public/v2/investigations/{id}` |
| **Request Content-Type** | `application/json` |
| **Allowed Triage Fields (5)** | `status`, `owner`, `urgency`, `disposition`, `sensitivity` (flat bounded strings only) |
| **Explicitly Excluded Fields** | `name`, `description`, `notes`, `note`, `comment`, `comments`, `files`, `attachments`, `finding_ids`, `bulk`, `delete`, `archive`, `unarchive`, `spl`, `search` |
| **Supported Target Families** | Splunk ES 8.x On-Premises & Splunk ES 8.x Cloud (only after live tenant verification) |
| **Unsupported Target Families** | Splunk ES 7.x Legacy Investigations (strictly rejected with HTTP `422`) |

> **Note:** Exact tenant-specific status IDs/labels, custom workflow transitions, and Cloud-tier role capability nuances must still be validated against a live Splunk ES 8.x tenant prior to lifting the deferred gate.

---

## 3. RBAC — Independent Investigation Permissions (Option A)

Added via additive Migration v12 and registered in `src/iam/types.ts` and `src/iam/permissionCatalog.ts`:

| Permission Key | Sensitivity | Default Role Assignment | Purpose |
| --- | --- | --- | --- |
| `splunk_es.investigations.view` | Standard (`false`) | `super_admin`, `soc_analyst` | Read-only access to ES 8.x investigations, investigation notes, and per-investigation mutation ledger |
| `splunk_es.investigations.manage` | Sensitive (`true`) | `super_admin` only | Controlled single-investigation triage updates (requires `splunk_es.investigations.view` as well for mandatory pre-read) |

### Separation-of-Duties Invariants

- **`administrator`**, **`security_manager`**, **`integration_operator`**, **`auditor`**, and **`viewer`** receive **neither** permission by default.
- **`splunk_es.notables.manage`** does **NOT** grant investigation mutation access (strictly returns HTTP `403`).
- **`splunk.manage`** (HEC) and **`splunk_es.manage`** (ES connectivity config) do **NOT** grant investigation read or mutation access.
- **Dual-Permission Write Enforcement:** When write routes are enabled for authorized testing or future post-validation activation, `POST /:id/investigations/:investigationId/mutations` and `POST .../reconcile` enforce **both** `splunk_es.investigations.view` (mandatory pre-read) **and** `splunk_es.investigations.manage` (mutation).
- **Read Backward Compatibility:** `GET /:id/investigations`, `GET /:id/investigations/:investigationId`, and `GET /:id/investigations/:investigationId/notes` accept `splunk_es.investigations.view` OR `splunk_es.notables.view` to preserve existing E3-D2 and E3-D5B workflows.

---

## 4. Additive Database Migration v12 & Rollback Safety

Implemented in `src/ops/database.ts` (`v12_splunk_es_investigation_triage_rbac_and_ledger`), leaving Migration v11 untouched:

1. **IAM Seeding (`INSERT OR IGNORE`):** Seeds `splunk_es.investigations.view` and `splunk_es.investigations.manage` and maps them to `role_sys_super_admin` (both) and `role_sys_soc_analyst` (`view` only), preserving all custom roles and user assignments.
2. **Mutation Ledger Extension (`splunk_es_mutation_requests`):** Atomically rebuilds the table inside SQLite's migration transaction to widen `CHECK (target_type IN ('notable', 'finding', 'investigation'))`, preserving 100% of existing v11 `notable` and `finding` rows, foreign keys, `UNIQUE(integration_id, idempotency_key)`, status enum constraints, and indexes, plus adds `idx_splunk_es_mutations_inflight_target` for atomic per-target concurrency locking.
3. **Append-Only Event Ledger (`splunk_es_mutation_events`):** Records immutable lifecycle transitions (`claimed`, `before_state_captured`, `dispatched`, `succeeded`, `rejected`, `failed`, `uncertain_timeout`, `reconciliation_started`, `reconciled`, `reconciliation_required`, `recovered_on_startup`) protected by the `BEFORE UPDATE` immutability trigger `trg_splunk_es_mutation_events_no_update`.
4. **Transactional Rollback Safety:** Executed atomically inside `OperationalDatabase` migration transaction; any failure rolls back cleanly to schema v11 with zero partial tables or permissions.
5. **Startup Crash Recovery (`recoverOrphanedSplunkEsMutations`):** Transitions orphaned `dispatched` mutations (`notable`, `finding`, `investigation`) to `reconciliation_required` (never auto-retrying) and orphaned `pending` rows to `failed`, appending `'recovered_on_startup'` records into `splunk_es_mutation_events`.

---

## 5. Mutation Lifecycle, Validation & Reconciliation Architecture

Implemented in `src/integrations/splunk/es/splunkEsInvestigationMutationService.ts`, `splunkEsMutationLedger.ts`, `splunkEsSecurity.ts`, `splunkEsRestClient.ts`, and `splunkEsInvestigationMutationRouter.ts`:

1. **Deferred Gate Check:** Fails closed (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`) unless explicitly unlocked.
2. **Single-Target Validation:** Rejects reserved segments (`notes`, `findings`, `bulk`), path traversal, ES 7.x `@@` keys, comma-separated bulk lists, and control characters (`400`).
3. **Strict 5-Field Allowlist & Body Guard:** Validates `expectedState`, `changes` (`status`, `owner`, `urgency`, `disposition`, `sensitivity` only), and optional `reason` (`<= 500` chars). Prohibited keys (`name`, `description`, `notes`, `comment`, `files`, `attachments`, `finding_ids`, `bulk`, `delete`, `archive`, `spl`, `search`) return `403`. Transport-layer `validateSplunkEs8InvestigationUpdateJsonBody()` enforces flat JSON `<= 8 KiB`.
4. **Verified ES 8.x Posture Enforcement:** Rejects disabled (`409`), untested/discovery-only (`409`), and ES 7.x (`422`) integrations.
5. **SHA-256 Idempotency & Atomic Per-Target Concurrency Lock:** `claimExclusiveTargetOrGet()` atomically checks `(integration_id, idempotency_key)` for exact replay (`200 idempotentReplay: true`) or payload mismatch (`409 SPLUNK_ES_IDEMPOTENCY_CONFLICT`), and blocks concurrent in-flight (`pending`/`dispatched`) mutations on the same investigation (`409 SPLUNK_ES_TARGET_MUTATION_CONFLICT`).
6. **Mandatory Authoritative Pre-Read & Drift Detection:** Performs read-only `GET /public/v2/investigations/{id}` before dispatch, extracts minimized triage state, and compares against `expectedState`. Any drift aborts before dispatch with `409 SPLUNK_ES_STALE_STATE_CONFLICT`.
7. **Canonical Lifecycle Transition Validation:** Enforces canonical transitions (`New -> In Progress|Pending|Resolved|Closed`, `In Progress -> Pending|Resolved|Closed`, `Pending -> In Progress|Resolved|Closed`, `Resolved -> In Progress|Closed`, `Closed -> In Progress` requiring non-empty `reason`). Invalid/no-op/unknown transitions fail closed with `422 SPLUNK_ES_INVALID_LIFECYCLE_TRANSITION`.
8. **Single Dispatch, Zero Automatic Retries & Authoritative Verification:** Dispatches at most one `POST` over Stage 7C pinned HTTPS with strict TLS validation and redirect rejection (`502 SPLUNK_ES_REDIRECT_BLOCKED`). Non-authoritative `200` responses (e.g., empty `{}`), `504` responses, and dispatch timeouts (`dispatchedUncertain: true`) trigger bounded read-only `GET` verification—never falsely reporting success and never automatically retrying `POST`. Unresolved outcomes return `202` (`reconciliation_required`) for explicit read-only reconciliation (`reconcileInvestigationMutation`).
9. **Secret & Content Redaction:** Credentials, bearer tokens, and prohibited raw note/content fields are scrubbed and stripped before writing to `audit_events`, `splunk_es_mutation_requests`, and `splunk_es_mutation_events`.

---

## 6. Verification Results (Local Automated Suite Only — Not Live Splunk)

All automated checks below were executed against local unit, SQLite migration, Express RBAC, stateful mock ES 8.x, and local OpenSSL TLS test harnesses:

- **Stage E3-D5C Test Suite (`stageE3d5c.investigationTriageMutations.test.ts`):** `15/15` passing across `9` suites (`0` failed, `0` skipped).
- **Full Repository Regression Suite:** `528/528` passing across `88` suites (`0` failed, `0` skipped).
- **TypeScript Type-Check & Production Build:** Verified via `lint_applet` and `compile_applet`.

### Scope Exclusions Confirmed Untouched

- No ES 7.x legacy investigation mutations
- No Investigation Notes creation, editing, or deletion (Stage E3-D5B remains strictly read-only)
- No bulk investigation updates or investigation deletion
- No bidirectional sync or automatic post-dispatch write retries
- No modifications to Migration v11, E3-D3 notable/finding mutation behavior, or Splunk HEC
- No Stage E3-D5D work started (awaiting explicit Product Owner authorization)
