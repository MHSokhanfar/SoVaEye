# SoVaEye — Stage 8O-A: Delivery Retry, Concurrency & Crash Recovery

**Product:** SoVaEye  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage:** Stage 8O-A — Enterprise Webhook Delivery Engine  
**Operational Classification:** `Pilot-Ready`

---

## 1. Delivery Semantics (Truthful At-Least-Once Guarantee)

The SoVaEye Webhook Delivery Engine provides **at-least-once outbound delivery** paired with **caller-supplied idempotency keys**:

- **Inbound Enqueue Deduplication:** When `idempotencyKey` is supplied on `POST /api/integrations/deliveries`, SQLite enforces uniqueness via `idempotency_key TEXT UNIQUE` inside a `BEGIN IMMEDIATE` transaction. Duplicate enqueue requests with the same `idempotencyKey` return the existing delivery record with HTTP `200` and `deduplicated: true` without creating a second queue item.
- **Outbound Receiver Deduplication Headers:** Every outbound HTTPS request includes `X-SoVaEye-Delivery-Id`, `X-SoVaEye-Event-Id`, `X-SoVaEye-Attempt`, and (when present) `X-SoVaEye-Idempotency-Key`.
- **No Remote Exactly-Once Claim:** Network timeouts, proxy drops after remote ingestion, or sudden process crashes between remote `2xx` reception and local SQLite commit can cause a delivery to be re-attempted after restart or retry. **Remote webhook receivers must deduplicate on `X-SoVaEye-Idempotency-Key` / `X-SoVaEye-Delivery-Id`; exactly-once remote delivery is explicitly NOT claimed.**

---

## 2. Seven-State Transition Matrix (`DeliveryStatusManager`)

| From State | Allowed Next States | Invalid Transitions |
| --- | --- | --- |
| `queued` | `processing`, `cancelled` | All others (`409 DELIVERY_INVALID_STATE_TRANSITION`) |
| `processing` | `delivered`, `retry_scheduled`, `dead_letter`, `permanently_failed`, `cancelled` | `queued` |
| `retry_scheduled` | `processing`, `cancelled` | All others |
| `dead_letter` | `queued` (via operator `manualRetry`) | All others |
| `permanently_failed` | `queued` (via operator `manualRetry`) | All others |
| `cancelled` | `queued` (via operator `manualRetry`) | All others |
| `delivered` | *(none — final terminal state)* | All transitions rejected (`409`) |

---

## 3. Failure Classification: Retryable vs. Non-Retryable (`DeliveryRetryPolicy`)

### 3.1 Retryable Failure Categories (8 Categories)

Failures in these categories transition to `retry_scheduled` while `attemptCount < maxAttempts`, or escalate to `dead_letter` once `attemptCount >= maxAttempts`:

| Category | Trigger |
| --- | --- |
| `network_timeout` | Outbound request exceeded `requestTimeoutMs` (`SafeNetworkError: REQUEST_TIMEOUT`). |
| `connection_refused` | Destination TCP port refused connection (`ECONNREFUSED`). |
| `connection_failed` | Transient TCP/connection failure or outbound concurrency limit (`CONNECTION_FAILED`, `CONNECTION_LIMIT_EXCEEDED`). |
| `dns_failure` | Hostname DNS lookup failed (`DNS_RESOLUTION_FAILED`). |
| `http_408` | Destination returned HTTP `408 Request Timeout`. |
| `http_429` | Destination returned HTTP `429 Too Many Requests` (honors clamped `Retry-After`). |
| `http_5xx` | Destination returned HTTP `500..599` (honors clamped `Retry-After`). |
| `interrupted_by_restart` | Delivery was in `processing` during an ungraceful crash/restart and recovered on boot. |

### 3.2 Non-Retryable Failure Categories (13 Categories)

Failures in these categories (other than `worker_cancelled` → `cancelled`) transition **immediately** to `permanently_failed` without consuming further automatic retries:

| Category | Trigger |
| --- | --- |
| `invalid_destination` | Malformed URL, port, credentials, or sensitive query parameters. |
| `invalid_payload` | Payload failed schema, depth, complexity, prototype-pollution, or byte-size rules. |
| `unsupported_provider` | Unregistered or planned-unavailable provider (`slack`, `splunk_hec`, `microsoft_sentinel`). |
| `ssrf_policy_rejected` | HTTP scheme, IP literal, private/loopback/metadata DNS resolution, pinned IP mismatch, or unallowlisted host. |
| `redirect_rejected` | Destination returned HTTP `3xx` or attempted redirect. |
| `tls_validation_failed` | Self-signed, expired, untrusted CA, or hostname-mismatched TLS certificate. |
| `http_400` | Destination returned HTTP `400 Bad Request`. |
| `http_401` | Destination returned HTTP `401 Unauthorized`. |
| `http_403` | Destination returned HTTP `403 Forbidden`. |
| `http_4xx` | Any other non-retryable HTTP `4xx` response (e.g., `404`, `422`). |
| `response_too_large` | Response body exceeded `maxResponseBytes` (`32 KB` default). |
| `worker_cancelled` | Operator cancelled delivery while in flight (`AbortController` abort) → transitions to `cancelled`. |
| `unknown_error` | Unclassified internal error (fails safely without infinite retry loops). |

---

## 4. Exponential Backoff, Bounded Jitter & `Retry-After` Clamping

Computed deterministically by `DeliveryRetryPolicy.computeNextDelayMs(attemptNumber, retryAfterSeconds)`:

1. **Exponential Curve:**
   $$\text{rawExponential} = \min\big(\text{maxBackoffMs},\; \text{baseBackoffMs} \times 2^{\min(20,\; \max(0,\; \text{attemptNumber} - 1))}\big)$$
2. **Symmetric Bounded Jitter (`[0.75x .. 1.25x]`):**
   $$\text{delayMs} = \text{clamp}\big(\text{round}(\text{rawExponential} \times (0.75 + 0.5 \times r)),\; \text{baseBackoffMs},\; \text{maxBackoffMs}\big)$$
   where $r \in [0, 1]$ (injectable `randomFn` for deterministic testing).
3. **`Retry-After` Header Handling (`parseRetryAfterSeconds`):**
   - Parsed on HTTP `429` and `5xx` responses; supports both integer delta-seconds (e.g., `Retry-After: 5`) and RFC HTTP-date values (e.g., `Wed, 21 Oct 2026 07:28:00 GMT`).
   - Invalid, negative, or non-numeric headers are safely ignored (`null`).
   - Raw parsed values are capped at `86400` seconds (24 hours) and then clamped to `maxBackoffMs` (default `300000` ms / 5 minutes).
   - Final delay uses `Math.max(jitteredBackoffMs, clampedRetryAfterMs)` so server rate-limit signals are respected without permitting unbounded queue stalling.

---

## 5. Dead-Letter Escalation & Operator Manual Retry

- **Automatic Dead-Letter Escalation:** When a retryable attempt fails and `attemptCount >= maxAttempts`, the delivery transitions to `dead_letter` (`next_retry_at = NULL`, `completed_at = now`) and emits both `delivery.failed` and `delivery.dead_lettered` audit events.
- **Manual Retry (`POST /api/integrations/deliveries/:id/retry`):**
  - Permitted for `dead_letter`, `permanently_failed`, and `cancelled` deliveries; rejected with HTTP `409` (`DELIVERY_RETRY_NOT_ALLOWED`) for `delivered`, `queued`, `processing`, or `retry_scheduled`.
  - Transitions status back to `queued`, clears `next_retry_at`, `completed_at`, `worker_id`, `claim_token`, and `claimed_at`, and resets `attempt_count = 0` for the fresh retry budget.
  - **Preserves Full Chronological Attempt History:** Existing rows in `webhook_delivery_attempts` are never deleted; new attempts continue incrementing `attempt_number` monotonically (`MAX(attempt_number) + 1`) so operators always see the complete historical timeline.
  - Emits `delivery.retried` audit event and calls `worker.nudge()`.

---

## 6. Bounded Worker Concurrency & Atomic Claiming

- **Concurrency Ceiling:** `DeliveryWorker` tracks active requests in `inFlightControllers` and only requests `availableSlots = config.workerConcurrency - inFlightControllers.size` (default `2`, bounded `1..10`).
- **Atomic SQLite Claim (`claimNextDeliveries`):**
  - Executes inside a `BEGIN IMMEDIATE` SQLite transaction.
  - Selects up to `limit` rows where `status = 'queued'` OR (`status = 'retry_scheduled'` AND `next_retry_at <= nowIso`), ordered by `COALESCE(next_retry_at, created_at) ASC, created_at ASC`.
  - Atomically updates each claimed row to `status = 'processing'`, stamps `worker_id`, `claimed_at`, and a fresh cryptographic `claim_token` (`clm_<32 hex>`), and returns the rows with their monotonic `nextAttemptNumber`.
  - Even if two workers poll the same SQLite database simultaneously, `BEGIN IMMEDIATE` serialization guarantees a delivery row is claimed by at most one worker per cycle.
- **Stale-Claim & Concurrent-Cancel Safety (`recordAttemptAndTransition`):**
  - Verifies `status === 'processing'` and matching `claim_token` inside a transaction before updating the parent row.
  - If an operator cancelled the delivery while the HTTP request was in flight, the attempt is still logged for auditability (`wasAlreadyCancelled: true`) while preserving the `cancelled` terminal state on the parent row.

---

## 7. Cancellation, Graceful Shutdown & Restart Orphan Recovery

### 7.1 Operator Cancellation (`POST /api/integrations/deliveries/:id/cancel`)

- Eligible states: `queued`, `retry_scheduled`, and `processing`.
- Marks the SQLite row `cancelled` immediately, clears claim metadata, calls `worker.abortDelivery(id)` to fire the active `AbortController` signal (aborting the in-flight HTTPS socket), and logs `delivery.cancelled`.

### 7.2 Graceful Shutdown (`DeliveryWorker.stop(timeoutMs)`)

1. Sets `stopping = true`, `running = false`, and clears any pending `pollTimer` so no new batches are claimed.
2. If in-flight promises exist, awaits `Promise.allSettled(inFlightPromises)` up to `timeoutMs` (`4000` ms during `runtime.shutdown()`).
3. If the drain deadline expires before all requests finish, aborts every remaining `AbortController`, waits up to `500` ms for cleanup/DB commit, and returns `{ drained, aborted }`.
4. `runtime.shutdown()` awaits `deliveryEngine.stopWorker(4000)` **before** recording `server.shutdown` and calling `db.close()`.

### 7.3 Startup Orphan Recovery & Retention Purge (`runStartupMaintenance`)

Executed automatically on every server boot before starting the worker:

- **Orphan Recovery (`recoverOrphanedProcessing`):**
  - Queries all `webhook_deliveries` rows stuck in `status = 'processing'` (from a sudden `SIGKILL`, OOM, or power loss).
  - Records a synthetic `webhook_delivery_attempts` entry (`worker_id = 'system:recovery'`, `failure_category = 'interrupted_by_restart'`).
  - Increments `attempt_count`: if `nextAttemptCount >= max_attempts`, escalates the row to `dead_letter`; otherwise transitions it to `retry_scheduled` with `next_retry_at = nowIso` so the worker re-processes it promptly.
- **Retention Purge (`purgeExpiredDeliveries`):**
  - Deletes terminal deliveries (`delivered`, `dead_letter`, `cancelled`, `permanently_failed`) whose `COALESCE(completed_at, updated_at) < cutoffIso` (`now - retentionDays`, default `30` days). Associated `webhook_delivery_attempts` rows are removed automatically via `ON DELETE CASCADE`.
