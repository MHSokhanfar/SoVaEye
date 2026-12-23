# SoVaEye — Stage 8O-C Phase E1: Operational Event Fan-out to Splunk HEC

**Product:** SoVaEye  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Stage:** 8O-C — Splunk HEC Integration (Phase E1: Operational Event Fan-out)  
**Product Classification:** `Pilot-Ready` (Unchanged)  
**Real Splunk Enterprise / Splunk Cloud Verification:** `NOT VERIFIED` (Deterministic automated tests and local headless Chromium checks only)

---

## 1. Scope & Explicit Boundaries

Phase E1 connects real, verified SoVaEye operational event producers to the existing **Stage 8O-C Phase C `SplunkHecProvider`** (`providerType = 'splunk_hec'`) through the existing **Stage 8O-A `DeliveryEngine`** without introducing a parallel queue, worker, scheduler, credential vault, database migration, or HTTP client.

### Explicitly Implemented in Phase E1
- Dedicated `SplunkEventFanoutService` (`src/integrations/splunk/splunkEventFanout.ts`).
- Live, fail-closed SQLite subscription matching (`SplunkIntegrationRepository.listEnabledForEvent`, `parseStrictStoredSubscriptions`).
- Immediate subscription updates (`SplunkIntegrationRepository.updateSubscriptions`, `SplunkIntegrationService.updateSubscriptions`, authenticated `PUT /api/integrations/splunk/:id/subscriptions`).
- Single authoritative operational event wiring in `src/ops/index.ts` and `server.ts` preserving Stage 8O-B Slack and Stage 8O-A Generic HTTPS Webhook behavior unchanged.
- Canonical allowlist payload minimization, pre-enqueue Phase B normalization + secret scrubbing + `SPLUNK_MAX_PAYLOAD_BYTES` (64 KB) enforcement, deterministic SHA-256 idempotency keys, dead-letter recursion prevention, per-integration failure isolation, and secret-free operational audit events.

### Explicitly Out of Scope (Not Implemented in Phase E1)
- Splunk Common Information Model (CIM) field mapping (deferred to Phase E2+).
- Splunk Enterprise Security (ES) Notable Event creation or Risk-Based Alerting (RBA).
- Splunk HEC Indexer Acknowledgment (`useACK=1`, channel polling, or ACK confirmation).
- Splunk dashboards, saved searches, or detection rules.
- Live external Splunk Enterprise or Splunk Cloud connectivity tests.
- New SQLite migrations (SQLite schema remains at Migration v6).

---

## 2. Verified SoVaEye Operational Event Producers

All six cataloged events from Phase B (`src/integrations/splunk/splunkEventCatalog.ts`) are wired to real backend producers:

| Event Type | Canonical Splunk Sourcetype | Authoritative Producer Location | Producer `eventId` Format | Runtime Hook Path |
| --- | --- | --- | --- | --- |
| `finding.created` | `sovaeye:security:finding` | `AssessmentLifecycleManager.execute()` (`src/ops/assessmentManager.ts`) | `${assessmentId}:fnd:${idx}:${findingId}` (≤100 chars) | `assessmentManager.setEventListener` → `dispatchOperationalEvent` |
| `finding.severity_changed` | `sovaeye:security:finding` | `AssessmentLifecycleManager.execute()` (`src/ops/assessmentManager.ts`) | `${assessmentId}:sev:${idx}:${findingId}` (≤100 chars) | `assessmentManager.setEventListener` → `dispatchOperationalEvent` |
| `assessment.completed` | `sovaeye:security:assessment` | `AssessmentLifecycleManager.execute()` (`src/ops/assessmentManager.ts`) | `${assessmentId}:completed` | `assessmentManager.setEventListener` → `dispatchOperationalEvent` |
| `assessment.failed` | `sovaeye:security:assessment` | `AssessmentLifecycleManager.execute()` (`src/ops/assessmentManager.ts`) | `${assessmentId}:timeout` or `${assessmentId}:failed` | `assessmentManager.setEventListener` → `dispatchOperationalEvent` |
| `infrastructure.assessment_completed` | `sovaeye:security:infrastructure` | `POST /api/infrastructure/connections/collect` (`server.ts`) | `${runId}:completed` | `runtime.dispatchOperationalEvent(...)` |
| `delivery.dead_lettered` | `sovaeye:security:delivery` | `DeliveryWorker.executeClaimedDelivery()` (`src/integrations/delivery/deliveryWorker.ts`) | `${delivery.id}:dead_letter` | `deliveryEngine.setDeadLetterListener` → `dispatchOperationalEvent` |

Unknown or uncataloged event types are rejected cleanly (`ignoredReason: 'unverified_event'`) with zero queued deliveries.

---

## 3. Fan-out Architecture & Authoritative Runtime Registration

```
Real SoVaEye Producers
  ├── AssessmentLifecycleManager (finding.created, finding.severity_changed, assessment.completed, assessment.failed)
  ├── POST /api/infrastructure/connections/collect (infrastructure.assessment_completed)
  └── DeliveryWorker dead-letter callback (delivery.dead_lettered)
            │
            ▼ (ONE authoritative listener registered in createOperationalRuntime)
  dispatchOperationalEvent(input)  [src/ops/index.ts]
    ├── try { slackIntegrations.dispatchEvent(...) } catch { isolated }
    └── try { splunkEventFanout.fanoutEvent(...) } catch { isolated }
                  │
                  ▼
      SplunkEventFanoutService [src/integrations/splunk/splunkEventFanout.ts]
        1. Verify eventType against Phase B catalog (isVerifiedSplunkEvent)
        2. Enforce Dead-Letter Recursion Guard (evaluateSplunkDeadLetterLoopGuard)
        3. Query SQLite live (repository.listEnabledForEvent — fail-closed)
        4. Minimize payload to canonical producer allowlist (minimizeEventPayloadForSplunk)
        5. Enforce minSeverity threshold for finding.* events
        6. Compute deterministic SHA-256 idempotencyKey per (integrationId, eventType, sourceEventId)
        7. Pre-validate via Phase B normalizeSoVaEyeEventForSplunk (scrubbing + 64 KB cap)
        8. Enqueue via Stage 8O-A DeliveryEngine.enqueueForProvider(providerType='splunk_hec', destinationUrl='splunk-hec://<id>')
                  │
                  ▼
      Stage 8O-A DeliveryEngine & DeliveryWorker
        └── SplunkHecProvider (Stage 8O-C Phase C)
              └── Stage 7C safeHttpRequest (IP-pinned, strict TLS, redirects disabled, useACK=0)
```

### Runtime Lifecycle & Shutdown Cleanup
- `createOperationalRuntime()` (`src/ops/index.ts`) registers **exactly one** `assessmentManager.setEventListener(...)` and **exactly one** `deliveryEngine.setDeadLetterListener(...)` binding to `dispatchOperationalEvent`. No module-level global side-effect listeners exist.
- On `runtime.shutdown()`, both listeners are explicitly detached (`assessmentManager.setEventListener(undefined)` and `deliveryEngine.setDeadLetterListener(undefined)`) before draining active assessments and stopping the delivery worker.
- Diagnostics (`getDiagnostics()`) expose `splunkEventFanout: splunkEventFanout.getDiagnosticsSummary()` with non-secret counters (`totalEventsProcessed`, `totalEnqueued`, `totalDeduplicated`, `totalFailed`, `totalLoopGuarded`, `lastDispatchedAt`, `lastEventType`).

---

## 4. Subscription Semantics & Fail-Closed Matching

- **Live SQLite Evaluation:** `SplunkIntegrationRepository.listEnabledForEvent(eventType)` reads directly from `splunk_integrations WHERE enabled = 1 AND indexer_ack_enabled = 0`. There is no stale in-memory subscription cache.
- **Fail-Closed Parsing (`parseStrictStoredSubscriptions`):** If `subscriptions_json` is missing, empty (`[]`), malformed JSON, not an array, or contains any non-string or unknown/unverified event name, the row fails closed (`null`) and receives **zero** deliveries.
- **Severity Filtering:** For `finding.created` and `finding.severity_changed`, each matching integration's `minSeverity` is checked via Phase B `meetsSplunkSeverityThreshold(event.severity, integration.minSeverity)`. Skipped integrations are recorded as `outcome: 'skipped_severity'`.
- **Immediate Subscription Updates:** Calling `SplunkIntegrationService.updateSubscriptions(...)` or authenticated `PUT /api/integrations/splunk/:id/subscriptions` validates events via Phase B `validateSplunkSubscriptions`, rejects client-supplied network policy keys (`HTTP 400 SPLUNK_SERVER_POLICY_ONLY`), persists to SQLite, records `splunk_integration.subscriptions_updated` in the audit trail, and takes effect immediately on the next event without restart.

---

## 5. Idempotency Strategy & Deterministic Fallback Characteristics

Each `(integrationId, eventType, sourceEventId)` delivery computes:

```
splk:<sanitizedIntegrationId(<=24)>:<shortEventCode>:<sha256("sovaeye-splunk-idem-v1\0" + integrationId + "\0" + eventType + "\0" + sourceEventId)[0..40]>
```

- **Satisfies Stage 8O-A `SAFE_IDEMPOTENCY_KEY_PATTERN`:** Strictly matches `/^[a-zA-Z0-9._:/-]{1,128}$/` (max length ~75 characters).
- **Zero Prefix-Truncation Collision:** Because the SHA-256 hash covers the full untruncated tuple, distinct long `sourceEventId` values sharing a long common prefix produce distinct keys.
- **Multi-Integration Independence:** The same operational event fanned out to Integration A and Integration B produces two distinct idempotency keys and two independent `webhook_deliveries` rows.
- **Persistence Across Retries & Restarts:** Enforced by the SQLite `UNIQUE(idempotency_key)` constraint in `webhook_deliveries`. Replaying a source event — including after process restart or manual retry of a dead-lettered delivery — returns `{ deduplicated: true }` with the existing delivery ID.
- **Deterministic Fallback When `eventId` Is Omitted:** All 6 verified producers supply deterministic `eventId` values. If an internal caller omits `eventId`, `resolveDeterministicSourceEventId()` hashes `(eventType, eventTimestamp, canonicalSortedMinimizedData)` using SHA-256 (`det_<32-hex>`) rather than generating a random UUID. *Known characteristic:* Two genuinely distinct callers that omit both `eventId` and `eventTimestamp` with identical canonical data fields would collapse to the same fallback ID; all production producers therefore supply explicit per-occurrence deterministic `eventId`s.

---

## 6. Integration Lifecycle Behavior

- **Enabled + Subscribed:** Receives independent queued deliveries for matching operational events.
- **Disabled (`enabled = false`):** Immediately excluded by `listEnabledForEvent` — receives zero new deliveries.
- **Deleted (`deleteIntegration`):** Immediately removed from SQLite so no new deliveries can match, and existing queued/scheduled deliveries targeting `splunk-hec://<id>` are cancelled via existing Phase D policy (`deliveryEngine.cancelPendingForDestination`).
- **Process Restart:** SQLite WAL persists all integrations, encrypted HEC tokens, subscriptions, and delivery idempotency keys; reopening the database restores fan-out cleanly with a single runtime listener and no duplicate deliveries.

---

## 7. Dead-Letter Recursion Prevention Policy

`evaluateSplunkDeadLetterLoopGuard()` runs **before** any repository lookup or enqueue:

1. **All `splunk_hec` Dead-Letter Events Excluded:** Any `delivery.dead_lettered` event whose `providerType === 'splunk_hec'` OR whose `destinationUrl` / `destinationRef` begins with `splunk-hec://` is unconditionally blocked (`ignoredReason: 'loop_guard_splunk_dead_letter'`). This prevents both direct self-loops (`Splunk A -> dead_letter -> Splunk A`) and cross-integration amplification loops (`Splunk A -> dead_letter -> Splunk B -> dead_letter -> Splunk A`).
2. **Nested Dead-Letter Chains Excluded:** Any `delivery.dead_lettered` event whose `originalEventType === 'delivery.dead_lettered'` is unconditionally blocked (`ignoredReason: 'loop_guard_nested_dead_letter'`).
3. **Non-Splunk Dead-Letter Events Preserved:** Dead-lettered `generic_https_webhook` or `slack_incoming_webhook` deliveries remain eligible for Splunk integrations explicitly subscribed to `delivery.dead_lettered`.
4. **No Duplicate Dead-Letter Notifications After Manual Retry or Restart:** `DeliveryWorker` emits deterministic `eventId = "${delivery.id}:dead_letter"`, which maps to a stable idempotency key per Splunk integration across manual retries and restarts.

---

## 8. Data Minimization, Secret Scrubbing & Transport Field Isolation

- **Canonical Allowlist Minimization (`minimizeEventPayloadForSplunk`):** Only allowlisted fields emitted by the 6 verified producers are copied into the queued event payload; raw HTTP headers, credential objects, encryption envelopes, unbounded auxiliary fields, and non-allowlisted metadata keys are stripped before enqueuing.
- **Transport Field Override Immunity:** Any `index`, `source`, `sourcetype`, `host`, `destinationUrl`, `allowedHosts`, or `integrationId` supplied inside event `data` or `metadata` is stripped or overwritten from the trusted SQLite integration row and Phase B event catalog.
- **Pre-Enqueue Normalization & Size Cap:** Every delivery is validated through Phase B `normalizeSoVaEyeEventForSplunk` before calling `deliveryEngine.enqueueForProvider`, enforcing prototype-pollution rejection, recursive `scrubSplunkSecrets` redaction, and the `SPLUNK_MAX_PAYLOAD_BYTES` (64 KB) byte ceiling.
- **Zero Secret Storage or Emission:** HEC tokens remain encrypted at rest in `splunk_integrations` (`ProviderSecretVault` AES-256-GCM) and are decrypted lazily only inside `SplunkHecProvider` immediately prior to outbound `safeHttpRequest`. No plaintext tokens appear in `webhook_deliveries`, `webhook_delivery_attempts`, `audit_events`, fan-out summaries, or error messages.

---

## 9. Retry, Delivery Semantics & Failure Isolation

- **Existing Stage 8O-A Engine Only:** All Splunk fan-out deliveries use Stage 8O-A `DeliveryEngine`, `DeliveryWorker`, `DeliveryRetryPolicy` (exponential backoff + jitter + clamped `Retry-After`), and `dead_letter` escalation.
- **Per-Integration Isolation:** Fan-out iterates integrations inside independent `try/catch` blocks; an error enqueuing or normalizing for Integration A records `outcome: 'failed'` and a secret-free `splunk_fanout.enqueue_failed` audit event without preventing Integration B from succeeding.
- **Producer & Cross-Provider Isolation:** `dispatchOperationalEvent` wraps Slack dispatch and Splunk fan-out in independent `try/catch` blocks, and `SplunkEventFanoutService.fanoutEvent` never throws to callers. A Splunk repository error, vault error, or HEC outage cannot break `AssessmentLifecycleManager`, `DeliveryWorker`, `POST /api/infrastructure/connections/collect`, Slack notifications, or Generic HTTPS webhooks.

---

## 10. Automated Verification Summary

- **Phase E1 Test Suite (`src/integrations/splunk/stage8oc.fanout.test.ts`):** `10 / 10` PASS covering all 24 required Phase E1 test scenarios (all 6 event types and sourcetypes, real `AssessmentLifecycleManager` lifecycle hooks, multi-integration & severity filtering, per-integration failure isolation, deterministic idempotency + fallback + long shared-prefix non-collision, dynamic subscription updates via service & authenticated `PUT /:id/subscriptions`, disable/delete cancellation, fail-closed corrupted DB rows & unknown event rejection, minimization + secret scrubbing + 64 KB size cap + prototype-pollution rejection + transport-field immunity, self/cross-integration/nested dead-letter loop guard + non-Splunk dead-letter fan-out, manual-retry & restart deduplication, and Slack/Generic Webhook/Assessment resilience).
- **Regression Baselines:**
  - Stage 7C (`src/network/safeHttpClient.test.ts`): `16 / 16` PASS
  - Stage 8O-A (`src/integrations/delivery/stage8oa.delivery.test.ts`): `12 / 12` PASS
  - Stage 8O-B (`src/integrations/slack/stage8ob.slack.test.ts`): `7 / 7` PASS
  - Stage 8O-C Phase B (`src/integrations/splunk/stage8oc.security.test.ts`): `8 / 8` PASS
  - Stage 8O-C Phase C (`src/integrations/splunk/stage8oc.provider.test.ts`): `8 / 8` PASS
  - Stage 8O-C Phase D (`src/integrations/splunk/stage8oc.admin.test.ts`): `5 / 5` PASS
  - Stage 8O-C Phase E1 (`src/integrations/splunk/stage8oc.fanout.test.ts`): `10 / 10` PASS
  - **Full Repository Suite:** `430 / 430` PASS (50 suites, 0 failed, 0 skipped)
- **Static & Build Verification:** `tsc --noEmit` (`npm run lint`) = `0` errors; `vite build` = PASS; live headless Chromium check against `http://localhost:3000` = `0` console errors, `0` warnings, `0` horizontal overflow.

---

## 11. Known Limitations & Unverified Capabilities

1. **No Live Splunk Enterprise / Splunk Cloud Testing:** All tests used deterministic mocked DNS/transports (and local self-signed TLS in Phases C/D). End-to-end ingestion into a live customer Splunk Enterprise or Splunk Cloud cluster is **NOT VERIFIED**.
2. **At-Least-Once Delivery (`useACK=0`):** Stage 8O-A provides at-least-once delivery with `X-SoVaEye-Idempotency-Key` and `useACK=0` (HTTP 200 + HEC `code: 0` confirms HEC receipt, not indexer disk commit). Exactly-once remote ingestion and `useACK=1` polling are not implemented.
3. **No CIM / Splunk ES Integration Yet:** Normalized payloads use SoVaEye's canonical schema (`sovaeye:security:*`) and do **not** claim Splunk CIM compliance, Splunk ES Notable Event creation, or Risk-Based Alerting.
4. **Single-Node SQLite Architecture:** Fan-out and delivery coordination remain bounded to SoVaEye's single-node SQLite WAL runtime (`Pilot-Ready`).
