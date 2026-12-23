# SoVaEye — Stage 8O-A: Enterprise Webhook Delivery Engine Architecture

**Product:** SoVaEye  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage:** Stage 8O-A — Enterprise Webhook Delivery Engine  
**Operational Classification:** `Pilot-Ready` (Controlled single-operator, single-instance enterprise pilot; NOT `Production-Ready`)

---

## 1. Purpose & Scope

Stage 8O-A introduces a persistent, security-hardened outbound webhook delivery engine inside the existing SoVaEye Express + SQLite WAL runtime (`src/integrations/delivery/`). It establishes the shared delivery foundation for outbound operational notifications while strictly limiting implemented transport execution in Stage 8O-A to the **Generic HTTPS Webhook** provider (`generic_https_webhook`).

### Explicit Scope Boundaries

- **Implemented in Stage 8O-A:**
  - Persistent SQLite delivery queue and chronological attempt history (Migration v4).
  - Normalized event envelope schema (`schemaVersion: "1.0.0"`) with recursive secret redaction and SHA-256 payload hashing.
  - Fail-closed destination endpoint security and SSRF/DNS-rebinding/TLS-hardened dispatch via Stage 7C `safeHttpRequest`.
  - Explicit 7-state lifecycle state machine (`DeliveryStatusManager`).
  - Bounded background worker with atomic SQLite claiming, retry/backoff/jitter, `Retry-After` handling, dead-letter escalation, manual retry, cancellation, startup orphan recovery, retention purging, and graceful shutdown.
  - Secret-free operational audit integration (`AuditLogService`).
  - Operator-authenticated Express REST APIs (`/api/integrations/deliveries*`, `/api/integrations/delivery-stats`, `/api/integrations/delivery-health`).
  - Live administration and integrations GUI (`WebhookDeliveryTab.tsx`) integrated in both **Administration → Webhook Delivery** and **Integrations → Webhook Delivery Engine**.
- **Explicitly NOT Implemented in Stage 8O-A:**
  - **Slack**, **Splunk HTTP Event Collector (HEC)**, and **Microsoft Sentinel** provider adapters are planned for subsequent stages (`PLANNED_FUTURE_DELIVERY_PROVIDERS`) and are cleanly rejected with HTTP `400` (`DELIVERY_PROVIDER_PLANNED_UNAVAILABLE` / `unsupported_provider`).
  - Outbound webhook authentication headers (`Authorization`, HMAC signing secrets, mTLS client certificates) are not implemented in Stage 8O-A.
  - Multi-node distributed queue coordination, external message brokers, multi-user RBAC, and external KMS integration are out of scope for the `Pilot-Ready` build.

---

## 2. Component Inventory (`src/integrations/delivery/`)

| Module | Primary Responsibility |
| --- | --- |
| `types.ts` | Canonical TypeScript domain types: 7 `DeliveryLifecycleStatus` values, 21 `DeliveryFailureCategory` values, `NormalizedEventEnvelope` (`1.0.0`), `DeliveryRecord`, `DeliveryAttemptRecord`, `DeliveryRecordDetail`, `DeliveryProvider` interface, `DeliveryHealthReport`, `DeliveryStats`, and `DeliveryError`. |
| `deliveryConfig.ts` | Bounded environment loader (`loadDeliveryEngineConfig`) parsing all 11 `SOVAEYE_DELIVERY_*` variables with strict numeric clamps and hardcoded invariants (`redirectsEnabled: false`, `tlsVerifyEnabled: true`). |
| `deliveryEndpointSecurity.ts` | Pre-enqueue and pre-dispatch URL validation: HTTPS-only, no credentials/fragments, no raw IPv4/IPv6 literals, prohibited loopback/private/metadata/single-label hostnames, sensitive query parameter rejection, fail-closed `SOVAEYE_DELIVERY_ALLOWED_HOSTS` matching, and sanitized `destinationRef` generation. |
| `deliveryPayloadValidator.ts` | Validates, normalizes, and redacts inbound event payloads into `NormalizedEventEnvelope` (`productId: "SoVaEye"`, `schemaVersion: "1.0.0"`), enforcing depth (`<= 12`), node count (`<= 500`), string length (`<= 8192`), byte size (`<= maxPayloadBytes`), prototype-pollution bans, circular-reference guards, and SHA-256 digest calculation. |
| `deliveryStatusManager.ts` | Enforces the explicit 7-state lifecycle transition matrix (`ALLOWED_TRANSITIONS`), throwing HTTP `409` (`DELIVERY_INVALID_STATE_TRANSITION`) on illegal state changes. |
| `deliveryRetryPolicy.ts` | Separates retryable vs. non-retryable failure categories, computes bounded exponential backoff with `[0.75x..1.25x]` jitter, safely parses and clamps `Retry-After` headers, and decides transitions (`retry_scheduled`, `dead_letter`, `permanently_failed`, `cancelled`). |
| `deliveryQueueRepository.ts` | Transactional SQLite repository (`BEGIN IMMEDIATE`) providing idempotent enqueueing, atomic batch claiming with per-claim tokens, attempt recording + state transitions, manual retry, cancellation, paginated filtered listing, detail hydration, aggregate stats, startup orphan recovery, and retention purging. |
| `genericHttpsWebhookProvider.ts` | Concrete `DeliveryProvider` (`generic_https_webhook`) dispatching JSON `POST` requests exclusively through Stage 7C `safeHttpRequest` with IP pinning, strict TLS, zero redirects, bounded response reads, and structured HTTP/network error classification. |
| `deliveryAuditService.ts` | Emits secret-free structured audit events (`delivery.created`, `delivery.started`, `delivery.succeeded`, `delivery.failed`, `delivery.retried`, `delivery.cancelled`, `delivery.dead_lettered`, `delivery.config_updated`) into `AuditLogService`. |
| `deliveryWorker.ts` | Non-blocking, concurrency-bounded background worker using non-overlapping `setTimeout` polling (`.unref()` on idle poll timer), `nudge()` wake-ups, per-delivery `AbortController` cancellation, and bounded graceful `stop(timeoutMs)` draining. |
| `deliveryEngine.ts` | Top-level facade coordinating validation, security policy, provider resolution, repository persistence, worker execution, audit logging, health reporting, and sanitized configuration snapshots. |
| `index.ts` | Barrel module exporting all Stage 8O-A classes, types, and helpers. |

---

## 3. Seven-State Delivery Lifecycle

Every persisted delivery record resides in exactly one of seven lifecycle states enforced both in TypeScript (`DeliveryStatusManager`) and at the database layer via a SQLite `CHECK` constraint:

```
                 +----------------------------------------------+
                 |              manualRetry() (operator)        |
                 v                                              |
[enqueue] --> queued ----(claim)----> processing --------+------+
                 |                     |  |  |  |        |
                 | (cancel)            |  |  |  |        +--> dead_letter
                 v                     |  |  |  +-----------> permanently_failed
             cancelled <---------------+  |  +--------------> delivered (terminal, final)
                 ^                        |
                 | (cancel)               v
                 +---------------- retry_scheduled --(due & claim)--> processing
```

| State | Terminal? | Description |
| --- | --- | --- |
| `queued` | No | Accepted by policy, persisted in SQLite, awaiting worker claim. |
| `processing` | No | Atomically claimed by a worker with a unique `claim_token`; HTTP dispatch in flight. |
| `retry_scheduled` | No | Transient failure occurred with attempts remaining; eligible for claim once `next_retry_at <= now`. |
| `delivered` | Yes (Final) | Destination responded with HTTP `2xx`; cannot transition further. |
| `dead_letter` | Yes (Retryable) | Retryable failures exhausted `max_attempts`; preserved for inspection and operator manual retry. |
| `permanently_failed` | Yes (Retryable) | Non-retryable failure (e.g., HTTP `400`/`401`/`403`, TLS error, redirect, SSRF policy block); preserved for operator inspection and optional manual retry. |
| `cancelled` | Yes (Retryable) | Cancelled by operator while `queued`, `retry_scheduled`, or `processing` (aborts in-flight HTTP call); eligible for manual re-queue. |

---

## 4. Persistent SQLite Schema (Migration v4)

Defined in `src/ops/database.ts` (`version: 4`, `name: 'v4_webhook_delivery_engine_schema'`), backward-compatible with Migrations v1–v3 and running under `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`, `PRAGMA journal_mode = WAL`, and `PRAGMA synchronous = FULL` (file-backed DBs).

### 4.1 Table `webhook_deliveries`

| Column | Type / Constraint | Purpose |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | Unique delivery ID (`dlv_<32 hex>`). |
| `provider_type` | `TEXT NOT NULL` | Provider identifier (`generic_https_webhook`). |
| `destination_url` | `TEXT NOT NULL` | Validated canonical HTTPS URL (no embedded credentials, no sensitive query keys). |
| `destination_host` | `TEXT NOT NULL` | Lowercased validated hostname. |
| `destination_ref` | `TEXT NOT NULL` | Query-stripped `https://<host>[:port]<path>` reference for UI/audit display. |
| `event_id` | `TEXT NOT NULL` | Caller-supplied or generated `evt_<32 hex>` correlation identifier. |
| `event_type` | `TEXT NOT NULL` | Event type identifier (`2..128` safe chars). |
| `severity` | `TEXT` | Optional `critical`, `high`, `medium`, `low`, or `info`. |
| `schema_version` | `TEXT NOT NULL` | Envelope schema version (`1.0.0`). |
| `payload_json` | `TEXT NOT NULL` | Serialized, redacted `NormalizedEventEnvelope` JSON. |
| `payload_sha256` | `TEXT NOT NULL` | Hex SHA-256 digest of `payload_json`. |
| `payload_bytes` | `INTEGER NOT NULL` | UTF-8 byte length of `payload_json`. |
| `status` | `TEXT NOT NULL CHECK (...)` | One of the 7 lifecycle states. |
| `attempt_count` | `INTEGER NOT NULL DEFAULT 0` | Completed attempt count for the current execution cycle. |
| `max_attempts` | `INTEGER NOT NULL` | Configured attempt cap (`1..10`). |
| `idempotency_key` | `TEXT UNIQUE` | Optional caller-provided deduplication key enforced at DB level. |
| `created_at`, `updated_at` | `TEXT NOT NULL` | UTC ISO-8601 timestamps. |
| `next_retry_at`, `last_attempt_at`, `completed_at` | `TEXT` | Lifecycle scheduling and completion timestamps. |
| `last_http_status` | `INTEGER` | Last observed HTTP status code (if any). |
| `failure_category` | `TEXT` | Normalized failure category from the latest unsuccessful attempt. |
| `last_error_message` | `TEXT` | Sanitized human-readable summary of the latest failure. |
| `worker_id`, `claim_token`, `claimed_at` | `TEXT` | Atomic worker ownership fields while in `processing`. |
| `created_by` | `TEXT` | Authenticated operator ID that enqueued the delivery. |

**Indexes on `webhook_deliveries`:**
- `idx_webhook_deliveries_status_retry (status, next_retry_at, created_at)` — supports fast worker polling and retry scheduling.
- `idx_webhook_deliveries_created_at (created_at DESC)` — supports paginated newest-first listing.
- `idx_webhook_deliveries_provider_event (provider_type, event_type)` — supports filtered administrative queries.

### 4.2 Table `webhook_delivery_attempts`

| Column | Type / Constraint | Purpose |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | Attempt ID (`att_<32 hex>`). |
| `delivery_id` | `TEXT NOT NULL REFERENCES webhook_deliveries(id) ON DELETE CASCADE` | Parent delivery foreign key (cascades on retention purge). |
| `attempt_number` | `INTEGER NOT NULL` | Monotonically increasing chronological attempt number (preserved across manual retries). |
| `worker_id` | `TEXT NOT NULL` | Worker instance identifier (`wrk_<12 hex>`). |
| `started_at`, `completed_at` | `TEXT NOT NULL` | UTC ISO-8601 attempt timing timestamps. |
| `duration_ms` | `INTEGER NOT NULL` | Attempt latency in milliseconds. |
| `http_status` | `INTEGER` | Observed HTTP response code or `NULL` for transport/policy failures. |
| `outcome` | `TEXT NOT NULL CHECK (...)` | `delivered`, `retry_scheduled`, `dead_letter`, `permanently_failed`, or `cancelled`. |
| `failure_category` | `TEXT` | Normalized category or `NULL` on success. |
| `error_message` | `TEXT` | Sanitized failure summary or `NULL`. |
| `retry_after_seconds` | `INTEGER` | Parsed `Retry-After` hint in seconds when supplied on HTTP `429`/`5xx`. |

**Index on `webhook_delivery_attempts`:**
- `idx_webhook_delivery_attempts_delivery (delivery_id, attempt_number ASC)`.

---

## 5. Provider Abstraction & Future Extension Boundaries

`DeliveryProvider` (`types.ts`) defines the strict contract for all outbound delivery adapters:

```ts
export interface DeliveryProvider {
  readonly providerType: DeliveryProviderType;
  readonly displayName: string;
  deliver(request: DeliveryProviderRequest): Promise<DeliveryProviderResult>;
}
```

- `DeliveryEngine` registers `GenericHttpsWebhookProvider` (`generic_https_webhook`) in its internal provider map.
- Future stages (e.g., Stage 8O-B+) can implement `slack`, `splunk_hec`, and `microsoft_sentinel` providers against this same `DeliveryProvider` interface, inheriting SQLite persistence, retry/dead-letter handling, audit logging, and Stage 7C `safeHttpRequest` SSRF/TLS controls without modifying the core queue or worker.

---

## 6. Runtime Integration, Startup Maintenance & Graceful Shutdown

Wired inside `createOperationalRuntime()` (`src/ops/index.ts`):

1. **Initialization:** Instantiates `DeliveryEngine` using `loadDeliveryEngineConfig(env)` against the shared `OperationalDatabase` and `AuditLogService`.
2. **Startup Maintenance (`runStartupMaintenance`):**
   - Calls `recoverOrphanedProcessing()` to recover any deliveries left in `processing` by a prior unexpected crash/restart.
   - Calls `purgeExpiredDeliveries(config.retentionDays)` to prune terminal deliveries (`delivered`, `dead_letter`, `cancelled`, `permanently_failed`) older than the retention window (cascading attempt rows).
   - Records `recoveredDeliveryOrphansOnBoot`, `purgedDeliveryExpiredOnBoot`, `deliveryWorkerEnabled`, and `deliveryAllowedHostsCount` inside the `server.started` audit event.
3. **Worker Boot:** Starts the non-blocking background worker loop only if `SOVAEYE_DELIVERY_WORKER_ENABLED` is `true` (default `true`).
4. **Diagnostics:** Exposes `delivery.health`, `delivery.stats`, and `delivery.config` in `runtime.getDiagnostics()` and `/api/admin/platform-config` / `/api/admin/integrations`.
5. **Graceful Shutdown (`runtime.shutdown`):** Executes `deliveryEngine.stopWorker(4000)` in parallel with assessment cancellation **before** writing the `server.shutdown` audit event (recording `deliveryWorkerDrained` and `deliveryWorkerAborted`) and calling `db.close()`.

---

## 7. Environment Configuration Reference

All 11 environment variables are documented in `.env.example` with zero secrets:

| Environment Variable | Default | Allowed Bounds | Behavior |
| --- | --- | --- | --- |
| `SOVAEYE_DELIVERY_WORKER_ENABLED` | `true` | boolean (`true`/`false`) | Enables or disables background queue polling. |
| `SOVAEYE_DELIVERY_WORKER_CONCURRENCY` | `2` | `1..10` | Maximum concurrent in-flight outbound HTTPS requests. |
| `SOVAEYE_DELIVERY_POLL_INTERVAL_MS` | `2000` | `100..60000` ms | Idle poll interval between SQLite claim checks. |
| `SOVAEYE_DELIVERY_REQUEST_TIMEOUT_MS` | `10000` | `500..30000` ms | Per-attempt outbound HTTPS timeout. |
| `SOVAEYE_DELIVERY_MAX_ATTEMPTS` | `5` | `1..10` | Default maximum delivery attempts before dead-lettering. |
| `SOVAEYE_DELIVERY_BASE_BACKOFF_MS` | `2000` | `100..60000` ms | Initial exponential backoff base delay. |
| `SOVAEYE_DELIVERY_MAX_BACKOFF_MS` | `300000` | `1000..3600000` ms | Ceiling for backoff and `Retry-After` clamping (`>= baseBackoffMs`). |
| `SOVAEYE_DELIVERY_MAX_PAYLOAD_BYTES` | `65536` | `1024..65536` bytes | Maximum serialized normalized envelope size. |
| `SOVAEYE_DELIVERY_MAX_RESPONSE_BYTES` | `32768` | `1024..65536` bytes | Maximum outbound HTTP response body bytes accepted. |
| `SOVAEYE_DELIVERY_RETENTION_DAYS` | `30` | `1..365` days | Terminal delivery retention window purged at boot. |
| `SOVAEYE_DELIVERY_ALLOWED_HOSTS` | *(empty — fail-closed)* | Comma-separated hostnames or `.suffix.domain` | Explicit outbound destination host allowlist. When empty, all enqueues/dispatches are rejected. |
