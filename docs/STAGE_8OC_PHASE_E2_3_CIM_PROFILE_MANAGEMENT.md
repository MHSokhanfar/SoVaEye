# SoVaEye — Stage 8O-C Phase E2-3: Per-Integration CIM Profile Management & Administration

**Product:** SoVaEye Enterprise Defensive Security Assessment Platform  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage:** Stage 8O-C Phase E2-3 — Per-Integration CIM Profile Management & Administration  
**Product Operational Classification:** `Pilot-Ready` (unchanged)  
**Live Splunk Runtime / Remote TA / Live CIM Data Model Verification:** `NOT VERIFIED`

---

## 1. Executive Summary & Scope Boundaries

Stage 8O-C Phase E2-3 introduces persistent, independently configurable Splunk Common Information Model (CIM) mapping profiles for every Splunk HTTP Event Collector (HEC) integration in SoVaEye, complete with fail-closed validation, enqueue-time delivery queue snapshotting, authenticated management REST APIs, governance audit logging, and an integration-scoped Administration UI.

### Implemented in Phase E2-3
- **Additive SQLite Migration v7** (`v7_splunk_cim_mapping_profile`) adding `cim_mapping_profile` (default `'canonical_only'`, SQL `CHECK` constrained to `('canonical_only', 'cim_5x_v1')`) and `cim_profile_updated_at` to `splunk_integrations` without altering Migrations v1–v6 or mutating encrypted credentials.
- **Strictly Per-Integration Configuration & Runtime Isolation**: Each Splunk HEC integration independently selects `canonical_only` or `cim_5x_v1`. No global CIM toggle or shared mutable profile state exists.
- **Enqueue-Time Queue Snapshot Semantics**: `SplunkEventFanoutService` snapshots each integration's active `cimMappingProfile` into immutable delivery metadata at enqueue time, guaranteeing that retries, backoff delays, manual retries, and process/database restarts preserve the exact profile under which the delivery was originally enqueued.
- **Authenticated REST API**: `PUT /api/integrations/splunk/:id/cim-profile` protected by `requireInfrastructureOperator` (HTTP `401` when unauthenticated), rejecting unknown/malformed profiles (`400 SPLUNK_INVALID_CIM_PROFILE`), client network-policy overrides (`400 SPLUNK_SERVER_POLICY_ONLY`), and unknown integration IDs (`404`), plus honest `cimMetadata` surfaced in `GET /api/integrations/splunk`.
- **Governance Audit Logging**: Secret-free `splunk.cim_profile.updated` audit events emitted on both successful updates and rejected update attempts, with correlation ID propagation and dedicated filtering in **Audit & Governance**.
- **Integration-Scoped Administration UI**: Per-integration CIM badge on every Splunk integration row, dedicated **Per-Integration CIM Mapping Profile** panel in `SplunkIntegrationTab.tsx`, honest 5-indicator status/compatibility strip, explicit TA requirement warning banner for `cim_5x_v1`, `ConfirmDialog` confirmation before applying changes, duplicate-submission protection, and authoritative server refresh.

### Explicitly Out of Scope (Deferred to Phases E3 & E4 — NOT Started)
- Splunk Enterprise Security (ES) Notable Events, Correlation Searches, Risk-Based Alerting (RBA), Risk Modifiers, or Incident Review workflows (Phase E3).
- Activation of the CIM **Vulnerabilities** dataset (remains scaffolded/deferred from Phase E2-1B).
- Splunk HEC Indexer Acknowledgment (`useACK=1`) and ACK polling (Phase E4; `useACK=0` remains strictly enforced).
- Splunk Cloud deployment, Splunkbase submission, remote TA installation, or live Splunk Enterprise CIM Data Model Acceleration verification.
- New delivery engines, parallel queues, retry workers, new operational event types, or a global CIM profile selector.

---

## 2. Database Schema & Migration v7

Migration v7 is implemented additively in `src/ops/database.ts` (`v7_splunk_cim_mapping_profile`):

```sql
ALTER TABLE splunk_integrations
  ADD COLUMN cim_mapping_profile TEXT NOT NULL DEFAULT 'canonical_only'
  CHECK (cim_mapping_profile IN ('canonical_only', 'cim_5x_v1'));

ALTER TABLE splunk_integrations
  ADD COLUMN cim_profile_updated_at TEXT;
```

### Backward Compatibility & Integrity Guarantees
- **Existing Migrations Unchanged**: Migrations v1 through v6 remain untouched.
- **Upgrading v6 → v7**: Pre-existing `splunk_integrations` rows automatically inherit `cim_mapping_profile = 'canonical_only'` and `cim_profile_updated_at = NULL`, preserving 100% backward-compatible canonical-only payloads until an operator explicitly opts an integration into `cim_5x_v1`.
- **Encrypted Credentials Untouched**: Neither Migration v7 nor `SplunkIntegrationRepository.updateCimMappingProfile()` reads, re-encrypts, or modifies `encrypted_hec_token`, `token_iv`, `token_auth_tag`, `token_key_fingerprint`, `token_hint`, or `last_test_status`.
- **Database-Level Fail-Closed Enforcement**: Any direct attempt to insert or update an unsupported value in `cim_mapping_profile` fails at the SQLite `CHECK` constraint level.
- **Transactional Atomic Updates**: `updateCimMappingProfile(id, rawProfile)` executes inside an explicit `BEGIN IMMEDIATE` / `COMMIT` transaction (with `ROLLBACK` on failure), updating only `cim_mapping_profile`, `cim_profile_updated_at`, and `updated_at`.

---

## 3. Supported CIM Mapping Profiles

Profiles are validated fail-closed via `validateExplicitCimMappingProfile(raw)` in `src/integrations/splunk/splunkIntegrationRepository.ts`:

| Profile ID | Default | Behavior | Applicable Event Types |
| --- | --- | --- | --- |
| `canonical_only` | **Yes** | Emits canonical SoVaEye HEC payloads with zero `event.cim` object. Fully backward compatible with Stage 8O-C Phases B–E1. | All 6 operational event types + `integration.connection_test` |
| `cim_5x_v1` | Opt-in per integration | Preserves all root canonical SoVaEye fields untouched while appending collision-free `event.cim` mapping for CIM 5.x **Alerts** (`TA_SoVaEye_CIM` v`1.0.0` required in Splunk for search-time extraction and `alert` tagging). | **Alerts CIM:** `finding.created`, `finding.severity_changed`<br>**Strictly `CUSTOM_ONLY`:** `assessment.completed`, `assessment.failed`, `infrastructure.assessment_completed`, `delivery.dead_lettered`, `integration.connection_test` |

Any missing, `null`, empty, non-string, or unrecognized profile identifier is rejected fail-closed with HTTP `400` and error code `SPLUNK_INVALID_CIM_PROFILE`.

---

## 4. Per-Integration Runtime Isolation & Enqueue-Time Queue Snapshot Semantics

### Fan-Out Isolation (`src/integrations/splunk/splunkEventFanout.ts`)
When a verified SoVaEye operational event fires, `SplunkEventFanoutService.fanoutEvent()` processes every matching enabled Splunk integration independently:
1. Resolves the integration's live persisted profile via `resolveCimMappingProfile(integration.cimMappingProfile)`.
2. Deep-clones the minimized canonical payload per integration (`structuredClone(minimized.data)`) so no object reference is shared across integrations.
3. Pre-validates normalization using `normalizeSoVaEyeEventForSplunk(..., { cimMappingProfile: effectiveCimProfile })` to verify the 64 KB payload cap and secret scrubbing under that integration's active profile.
4. Snapshots `cimMappingProfile: effectiveCimProfile` into the immutable `metadata` object serialized inside `webhook_deliveries.payload_json`.
5. Computes deterministic idempotency keys via `buildSplunkFanoutIdempotencyKey(...)` strictly independent of `cimMappingProfile`, preventing duplicate enqueue storms when an operator switches profiles.

### Delivery Resolution Precedence (`src/integrations/splunk/splunkHecProvider.ts`)
`SplunkHecProvider` is instantiated once on the shared Stage 8O-A `DeliveryEngine` and resolves the effective profile deterministically per delivery attempt via `resolveEffectiveCimProfile(envelope, config)`:
1. **Enqueue-Time Snapshot (`envelope.metadata.cimMappingProfile`)**: If present, validated fail-closed (`SPLUNK_INVALID_CIM_PROFILE`). Preserves the exact profile active when the event was enqueued across transient HTTP 5xx retries, exponential backoff, manual retries, and process/SQLite restarts. A corrupted or unknown snapshot fails closed rather than silently falling back.
2. **Authoritative Database Config (`config.cimMappingProfile`)**: When no enqueue-time snapshot exists (for example, direct legacy/programmatic deliveries), resolves the integration's persisted `cim_mapping_profile` from `SqliteSplunkCredentialResolver`, validated fail-closed.
3. **Explicit Constructor Override (Test/Legacy Compatibility Only)**: Only when a caller explicitly passes `cimMappingProfile` to `new SplunkHecProvider({ cimMappingProfile })` (unused in production `SplunkIntegrationService`), that override applies when no enqueue-time snapshot is present, keeping 100% of Phase E2-1B unit tests backward compatible.

Post-decryption token rescrubbing preserves the resolved `normalizationOptions` so switching profiles never weakens token redaction.

---

## 5. Authenticated REST API Contract

All routes live under `/api/integrations/splunk` (`src/integrations/splunk/splunkAdminRouter.ts`) and require a valid operator session (`requireInfrastructureOperator`, HTTP `401` when unauthenticated).

### `GET /api/integrations/splunk`
Returns each integration's public summary including:
- `cimMappingProfile`: `'canonical_only' | 'cim_5x_v1'`
- `cimProfileUpdatedAt`: ISO-8601 UTC timestamp or `null`

Also returns `cimMetadata` (`SplunkCimCompatibilitySummary`):
```json
{
  "defaultProfile": "canonical_only",
  "supportedProfiles": ["canonical_only", "cim_5x_v1"],
  "taPackageName": "TA_SoVaEye_CIM",
  "taPackageVersion": "1.0.0",
  "taLocalPackageAvailable": true,
  "taInstalledInSplunkStatus": "not_verified",
  "liveCimValidationStatus": "not_verified",
  "alertsMappedEvents": ["finding.created", "finding.severity_changed"],
  "customOnlyEvents": [
    "assessment.completed",
    "assessment.failed",
    "infrastructure.assessment_completed",
    "delivery.dead_lettered",
    "integration.connection_test"
  ]
}
```
`taLocalPackageAvailable` reflects local filesystem presence of `splunk/TA_SoVaEye_CIM/default/app.conf` only. `taInstalledInSplunkStatus` and `liveCimValidationStatus` always honestly report `'not_verified'` because SoVaEye does not inspect remote Splunk instances or verify live Data Model Acceleration.

### `PUT /api/integrations/splunk/:id/cim-profile`
Updates a single integration's persisted CIM mapping profile.

**Request Body:**
```json
{
  "cimMappingProfile": "cim_5x_v1"
}
```

**Success Response (`200 OK`):**
```json
{
  "success": true,
  "integrationId": "splunk_...",
  "profile": "cim_5x_v1",
  "previousProfile": "canonical_only",
  "changed": true,
  "updatedAt": "2026-12-09T...",
  "integration": { "...secret-free SplunkIntegrationRecord..." }
}
```

**Error Responses (Fail-Closed):**
- `401 Unauthorized`: Missing, malformed, or invalid operator Bearer token.
- `400 SPLUNK_INVALID_BODY`: Non-object JSON body.
- `400 SPLUNK_SERVER_POLICY_ONLY`: Client attempted to inject server-managed network policy fields (e.g., `allowedHosts`, `allowPrivateIps`, `destinationPolicy`).
- `400 SPLUNK_INVALID_CIM_PROFILE`: Missing, `null`, empty, non-string, or unrecognized `cimMappingProfile`.
- `404 SPLUNK_INTEGRATION_NOT_FOUND`: Unknown integration ID.

Zero raw HEC tokens, ciphertexts, IVs, or auth tags are ever returned by any endpoint.

---

## 6. Governance Audit Logging

`SplunkIntegrationService.updateCimMappingProfile()` writes secret-free governance audit records to `AuditLogService` (`src/ops/auditLog.ts`):
- **Action:** `splunk.cim_profile.updated`
- **On Success (`outcome: 'success'`):** Emits exactly one audit entry containing `integrationId`, `integrationName`, `previousProfile`, `newProfile`, `changed`, `updatedAt`, `actorId`, and safe `correlationId` (propagated from `res.locals.correlationId` or `x-correlation-id`).
- **On Rejection (`outcome: 'failure'`):** Emits a secret-free failure audit entry recording `integrationId`, sanitized `errorCode`, `actorId`, and `correlationId` (never echoing raw secrets or arbitrary untrusted strings).
- **Generic Update Parity:** If `PUT /api/integrations/splunk/:id` changes `cimMappingProfile`, it also emits `splunk.cim_profile.updated`.
- **Audit UI Filter:** Added `Splunk CIM Profile Changes (splunk.*)` to `src/components/admin/AuditGovernanceTab.tsx`.

---

## 7. Administration UI & Honest Compatibility Indicators

Implemented in `src/components/integrations/SplunkIntegrationTab.tsx` (mounted in both **Integrations → Splunk HEC** and **Administration → Splunk HEC**):
- **Strictly Integration-Scoped Controls**: Every row displays a per-integration CIM badge (`CIM: Canonical Only` or `CIM: CIM 5.x v1 (Alerts)`), and the **Per-Integration CIM Mapping Profile** panel (`data-testid="splunk-cim-profile-panel"`) operates solely on the currently selected integration. No global CIM selector exists.
- **Honest 5-Column Compatibility Strip**:
  1. `Profile Configured` (`Canonical Only` / `CIM 5.x v1`)
  2. `Integration Status` (`Enabled` / `Disabled`)
  3. `Local TA Package` (`Available (v1.0.0)` / `Unavailable`)
  4. `TA Installed in Splunk` (`Not verified`)
  5. `Live Splunk CIM Validation` (`Not verified`)
- **Explicit TA Requirement Warning**: Selecting `cim_5x_v1` displays `data-testid="splunk-cim-ta-warning"` reminding operators that `TA_SoVaEye_CIM` v`1.0.0` must be installed on Splunk Search Heads for CIM Alerts extraction and tagging, and that non-finding events remain `CUSTOM_ONLY`.
- **Explicit Confirmation & Race Protection**: Applying a profile change requires confirmation through `ConfirmDialog`, disables controls during submission (`cimSubmitting`), refreshes authoritative state via `loadOverview()`, and displays a persistent feedback banner (cleared only when switching selected integrations).

---

## 8. Security Invariants Preserved

- **Stage 7C Transport Security**: `SplunkHecProvider` continues to use `safeHttpRequest` with DNS/IP pinning, SSRF destination validation, strict TLS (`rejectUnauthorized: true`), and `followRedirects: false`.
- **Server-Only Network Policy**: `SPLUNK_SERVER_POLICY_ONLY` continues to block client-supplied host/CIDR/policy overrides on all Splunk write endpoints, including `PUT /:id/cim-profile`.
- **Secret Vault Isolation**: `ProviderSecretVault` AES-256-GCM credentials are never exposed in API payloads, audit logs, DOM markup, `localStorage`, or `sessionStorage`, and are never mutated during CIM profile changes.
- **Strict `useACK=0`**: No HEC indexer acknowledgment channel headers or polling are introduced.
- **Fail-Closed Defaults**: New integrations and migrated v6 records default strictly to `canonical_only`; unknown profile IDs and corrupted queue snapshots fail closed.

---

## 9. Operational Rollback & Profile Revert Procedure

1. **Immediate Per-Integration Revert (Zero Downtime):**
   - In **Integrations → Splunk HEC** (or **Administration → Splunk HEC**), select the affected integration, choose **Canonical Only (`canonical_only`)**, and confirm via the dialog; **or** call:
     ```http
     PUT /api/integrations/splunk/<integrationId>/cim-profile
     Authorization: Bearer <operator-token>
     Content-Type: application/json

     {"cimMappingProfile":"canonical_only"}
     ```
   - All newly enqueued events immediately return to canonical-only HEC output (`event.cim` omitted). Previously queued deliveries finish under their enqueue-time snapshot.
   - HEC tokens, integration enablement state, subscriptions, and last connection test status remain unaffected.
2. **Database Recovery:**
   - Standard Stage 7I SQLite WAL backups (`POST /api/ops/backup`) capture `splunk_integrations` including `cim_mapping_profile` and `cim_profile_updated_at`. Restoring a pre-v7 backup cleanly re-runs additive Migration v7 on startup with all rows defaulting to `canonical_only`.

---

## 10. Verification Results & Honest Accounting

### Automated Tests
- **Phase E2-3 Suite (`src/integrations/splunk/stage8oc.e2_3.test.ts`):** **4 / 4 PASS**
  1. Database Migration v7 (fresh DB, v6 → v7 upgrade preserving AES-256-GCM token columns byte-for-byte, default `'canonical_only'`, SQLite `CHECK` constraint rejection, persistence across DB restart, atomic rollback).
  2. Authenticated REST API & Governance Audit (`401` unauth/invalid token, `GET` overview `cimMetadata`, `PUT /:id/cim-profile` switch & revert, `400` invalid/missing/malformed/policy-override, `404` unknown ID, cross-integration isolation, zero secret leakage, exact single `splunk.cim_profile.updated` success audit + secret-free failure audit).
  3. Three-Integration Concurrent Runtime Isolation (`A = canonical_only`, `B = cim_5x_v1`, `C = canonical_only` receiving identical finding via one shared `SplunkHecProvider`, plus `assessment.completed` remaining `CUSTOM_ONLY` on B, and token redaction across all 3).
  4. Enqueue-Time Queue Snapshot & Restart Recovery (enqueue under `canonical_only` → HTTP 503 retry → switch to `cim_5x_v1` → idempotency dedup verification → SQLite close/reopen → retry delivers original `canonical_only` → new Event #2 delivers `cim_5x_v1` → revert to `canonical_only` → Event #3 delivers canonical-only → corrupted snapshot fails closed).
- **All Stage 8O-C Splunk Suites:** **50 / 50 PASS** across 6 test files (`stage8oc.security.test.ts`, `stage8oc.hecProvider.test.ts`, `stage8oc.admin.test.ts`, `stage8oc.fanout.test.ts`, `stage8oc.e2_1a.test.ts`, `stage8oc.cim.test.ts`, `stage8oc.ta.test.ts`, `stage8oc.e2_3.test.ts`).
- **Full Repository Regression Suite:** **449 / 449 PASS** across **54 suites** (`0` failed, `0` cancelled, `0` skipped).
- **TypeScript & Production Build:** `npx tsc --noEmit` (`0` errors) and `vite build` (`PASS`).
- **Pre-Existing Baseline Test Adjustment Note:** Two assertions in `src/integrations/splunk/stage8oc.security.test.ts` (lines 974 & 1028) previously checked strict equality `getSchemaVersion() === 6` and were updated to forward-compatible `getSchemaVersion() >= 6` (matching earlier Stage 8M/8N-1/8O-A/8O-B schema-version checks) to accommodate Migration v7.
- **Workspace Git Note:** The development workspace did not contain a `.git` repository (`git status` unavailable).

### Live Headless Chromium Browser E2E (Local Express + SQLite WAL + Built `dist/`)
- **Unauthenticated State:** `splunk-auth-gate` visible; `splunk-cim-profile-panel` hidden.
- **Desktop (`1440×900`):** `overflowX: false` (`1440/1440`), `0` unexpected console errors, `secretInDom: false`, `secretInLocalStorage: false`, `secretInSessionStorage: false`. Verified default `canonical_only`, honest `Not verified` indicators, TA warning banner toggle, `ConfirmDialog` confirmation, switching Integration A `canonical_only` → `cim_5x_v1` while Integration B remained `canonical_only`, reverting Integration A → `canonical_only`, and simulated HTTP `400` error banner handling.
- **Mobile (`390×844`):** `overflowX: false` (`390/390`).
- **Visual Review Fix:** Caught and fixed a missing space after `CUSTOM_ONLY.` in the `cim_5x_v1` radio card copy.

### Honest Verification Tier Classification
| Tier | Status | Details |
| --- | --- | --- |
| **Implemented** | Complete | Migration v7, repository, service, REST API, fan-out snapshot, provider precedence, audit trail, Administration UI. |
| **Unit-tested** | Verified | Profile validation, precedence logic, normalizer & CIM engine compatibility. |
| **Integration-tested** | Verified | Real SQLite WAL DB migrations/restarts, real Express router + auth middleware, real Stage 8O-A `DeliveryEngine` + `SplunkEventFanoutService` + `SplunkHecProvider`. |
| **Browser E2E-tested** | Verified | Real headless Chromium on Desktop (`1440×900`) and Mobile (`390×844`) against live Express + SQLite WAL + `dist/`. |
| **Mock-tested** | Verified | Local mocked HTTP/HEC transport responses (including HTTP 503 retry simulation and simulated UI 400 error check). |
| **Live Splunk verified** | **NONE** | Zero deliveries to a live Splunk Enterprise or Splunk Cloud HEC endpoint were performed. |
| **Not verified** | Explicit | Remote `TA_SoVaEye_CIM` installation in Splunk, live Splunk Search Head CIM Alerts extraction, live CIM Data Model Acceleration (`tstats`), Splunk ES Notable Events / RBA, and `useACK=1`. |
