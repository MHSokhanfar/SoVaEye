# Stage E3-D3 — Controlled Notable & Mission Control Finding Triage Mutations

**Platform:** SoVaEye Enterprise Defensive Security Platform  
**Stage:** E3-D3 (Controlled Single-Entity Triage Mutations)  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Schema Version:** 11 (Additive Migration v11)

---

## 1. Scope & Architectural Boundary

Stage E3-D3 introduces a fail-closed, idempotent, auditable mutation layer for:

1. **Splunk ES 7.x Single-Notable Triage Updates** via `POST /services/notable_update`.
2. **Splunk ES 8.x Mission Control Single-Finding Triage Updates** via `POST /servicesNS/nobody/missioncontrol/public/v2/findings/{findingId}`.
3. **Persistent SQLite Mutation Idempotency & Reconciliation Ledger** (`splunk_es_mutation_requests`, Migration v11).
4. **Controlled Mutation Transport & Policy Enforcement** separated permanently from all read-only paths.
5. **Stage 8P RBAC-Protected Express APIs** for mutation execution and ledger inspection.

### Explicitly Deferred Beyond Stage E3-D3
The following capabilities remain **unimplemented and strictly blocked** in Stage E3-D3:
- Mission Control Investigation updates (`mission_control_investigation_update` remains `deferred`; no route mounted; transport operation blocked).
- Investigation notes CRUD.
- Risk-Based Alerting (RBA) operations (`rba_support` remains `deferred`).
- Correlation Search deployment (`correlation_search_deploy` remains `deferred`).
- Bulk/mass updates (`searchID`, multi-`ruleUIDs`, batch IDs are unconditionally rejected).
- Bidirectional sync, arbitrary SPL execution, general-purpose REST proxy, and Splunk ES GUI.

---

## 2. Database Schema — Additive Migration v11

Migration `v11_splunk_es_mutation_requests_ledger` in `src/ops/database.ts` adds `splunk_es_mutation_requests` without altering any existing IAM, HEC, or ES tables:

- **Idempotency Uniqueness:** `UNIQUE (integration_id, idempotency_key)` guarantees atomic duplicate detection at the SQLite layer.
- **Foreign Key Cascade:** `integration_id REFERENCES splunk_es_integrations(id) ON DELETE CASCADE`.
- **Canonical Request Fingerprint:** SHA-256 over canonical sorted JSON (`integrationId`, `targetType`, `targetId`, `expectedState`, `changes`). Reusing a key with a mismatched payload returns `409 SPLUNK_ES_IDEMPOTENCY_CONFLICT`.
- **Lifecycle State Machine (`CHECK` constraint):**
  - `pending` -> persisted before remote dispatch; on crash/restart transitions to `failed` (`INTERRUPTED_BEFORE_DISPATCH`).
  - `dispatched` -> persisted immediately before sending the outbound POST; on crash/restart transitions to `reconciliation_required` (`INTERRUPTED_AFTER_DISPATCH`) with zero automatic write retry.
  - `succeeded` -> remote returned unambiguous confirmation; minimized before/after state recorded.
  - `failed` -> pre-dispatch failure or unambiguous remote rejection.
  - `rejected` -> pre-mutation validation or state-drift rejection before dispatch.
  - `uncertain_timeout` -> transient post-dispatch timeout/504 state immediately followed by a single bounded read-back check.
  - `reconciled` -> read-back confirmed authoritative remote state matches all requested changes (`HTTP 200`).
  - `reconciliation_required` -> remote state could not confirm the requested changes (`HTTP 202 Accepted`); subsequent idempotent replays perform read-back only and never re-dispatch the write POST.
- **Zero Plaintext Secrets:** All persisted text fields (`reason`, `error_message`, `reconciliation_summary`, JSON snapshots) are scrubbed via `scrubSplunkSecrets` / `scrubSplunkSecretsInObject`.

---

## 3. Transport & Security Controls

### Permanent Read-Only Path Isolation (`src/integrations/splunk/es/splunkEsRestClient.ts`)
- `executeReadOnlyRequest()` and `executeOperationalReadRequest()` remain permanently read-only and reject all mutation operations.
- `executeControlledMutationRequest()` is strictly allowlisted to only two Stage E3-D3 operations:
  - `es_legacy_notable_update` (`POST /services/notable_update`, form-encoded)
  - `es_mc_finding_update_post` (`POST /servicesNS/nobody/missioncontrol/public/v2/findings/{id}`, JSON)
- `es_mc_investigation_update`, `PUT`/`PATCH` proxy calls, redirects (`3xx`), TLS bypass, and untrusted internal IPs remain blocked via Stage 7C Safe HTTP Client + Stage E3-B policies.

### ES 7.x Notable Mutation Rules (`src/integrations/splunk/es/splunkEsMutationService.ts`)
1. Integration must be enabled, connected, non-discovery-only, and detected as `es_7` with `notable_update === 'supported'`.
2. Pre-mutation state read via `SplunkEsNotableService.getNotableDetail()` verifies target existence and matches caller `expectedState` (`409 SPLUNK_ES_STATE_DRIFT_CONFLICT` on drift).
3. Dynamic tenant review status verification via `SplunkEsReviewStatusService.listReviewStatuses()` (`conf-reviewstatuses`): no hardcoded status IDs; disabled/missing statuses and disallowed status transitions are rejected (`422`).
4. Form payload validator (`validateSplunkEs7NotableUpdateFormBody`) enforces strictly one validated `ruleUIDs`, prohibits `searchID`, prohibits duplicate/unknown keys, requires `output_mode=json`, and caps payload size at 8,192 bytes.
5. Ambiguous HTTP 200 responses (empty `{}` or `success: false`) fail closed rather than falsely claiming success.

### ES 8.x Mission Control Finding Mutation Rules
1. Integration must be enabled, connected, non-discovery-only, detected as `es_8` with a concrete detected ES `8.x` minor version (`8.x.y`), and `mission_control_finding_update === 'supported'`.
2. Pre-mutation state read via `SplunkEsFindingService.getFindingDetail()` verifies target existence and matches caller `expectedState`.
3. Flat JSON payload validator (`validateSplunkEs8FindingUpdateJsonBody`) strictly allowlists `status`, `urgency`, `owner`, `disposition` only (rejects nested objects, `comment`, `notes`, `investigationId`, and unknown keys; max 8,192 bytes).
4. Cloud deployments surface explicit Splunk Cloud limitations and disallow custom CA bundles.
5. Ambiguous HTTP 200 responses (empty `{}` or `MC_*` error payloads) fail closed.

---

## 4. Authenticated RBAC API Surface

Mounted under `/api/integrations/splunk-es` via `src/integrations/splunk/es/splunkEsMutationRouter.ts`:

| Method & Path | Required Permission | Success Status | Purpose |
|---|---|---|---|
| `POST /:id/notables/:notableId/mutations` | `splunk_es.notables.manage` | `200` / `202` | Execute controlled ES 7.x single-notable triage mutation (`Idempotency-Key` header required) |
| `POST /:id/findings/:findingId/mutations` | `splunk_es.notables.manage` | `200` / `202` | Execute controlled ES 8.x single Mission Control Finding mutation (`Idempotency-Key` header required) |
| `GET /:id/mutations` | `splunk_es.notables.view` or `splunk_es.notables.manage` | `200` | List persisted mutation ledger entries with strict query filtering (`status`, `targetType`, `targetId`, `limit`, `offset`) |
| `GET /:id/mutations/:mutationId` | `splunk_es.notables.view` or `splunk_es.notables.manage` | `200` | Inspect single mutation ledger entry and reconciliation status |

- Fails closed: `401` unauthenticated, `403` missing permission (`splunk.manage`, `splunk_es.view`, and `splunk_es.manage` alone never grant access).
- Dedicated per-actor/per-integration sliding-window mutation rate limiter returns `429` with `Retry-After` and records a `splunk_es.mutation.rejected` audit event.

---

## 5. Audit Lifecycle Events

Every mutation emits minimized, secret-scrubbed records through `AuditLogService`:
- `splunk_es.mutation.requested`
- `splunk_es.mutation.rejected`
- `splunk_es.mutation.dispatched`
- `splunk_es.mutation.succeeded`
- `splunk_es.mutation.failed`
- `splunk_es.mutation.timed_out`
- `splunk_es.mutation.reconciliation_started`
- `splunk_es.mutation.reconciled`
- `splunk_es.mutation.reconciliation_unresolved`

---

## 6. Verification & Live Validation Status

- **Automated Verification:** Verified with mocked ES 7.x / ES 8.x / Cloud transports, SQLite v10->v11 migration and crash-recovery tests, real Stage 8P Express RBAC integration tests, and real local OpenSSL self-signed TLS fail-closed handshake tests.
- **Not Yet Live-Validated:** Live production/staging Splunk ES 7.x On-Premises, Splunk ES 8.x On-Premises, and Splunk Cloud Mission Control tenants have **not** been tested against real customer instances. Before enabling production mutations on ES 8.x, validate the exact OpenAPI schema of `POST /servicesNS/nobody/missioncontrol/public/v2/findings/{id}` against the target ES 8.x minor release.
