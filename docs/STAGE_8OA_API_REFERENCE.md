# SoVaEye — Stage 8O-A: Webhook Delivery Engine API Reference

**Product:** SoVaEye  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage:** Stage 8O-A — Enterprise Webhook Delivery Engine  
**Operational Classification:** `Pilot-Ready`

---

## 1. Authentication & Common Error Envelope

All 7 webhook delivery endpoints are mounted in `server.ts` and require a valid SoVaEye operator Bearer session obtained from `POST /api/infrastructure/auth/login` or `POST /api/infrastructure/auth/claim`.

- **Required Header:** `Authorization: Bearer <operator-session-token>`
- **Unauthenticated / Expired Session Response (`HTTP 401`):**
  ```json
  {
    "error": "Operator authentication required.",
    "code": "OPERATOR_AUTH_REQUIRED"
  }
  ```
- **Delivery Engine Error Envelope (`400`, `403`, `404`, `409`, `500`):**
  ```json
  {
    "error": "Human-readable sanitized message.",
    "code": "DELIVERY_HOST_NOT_ALLOWLISTED",
    "failureCategory": "ssrf_policy_rejected"
  }
  ```
  (`failureCategory` is omitted when not applicable, e.g., pagination/state-transition errors.)

---

## 2. Endpoint Reference

### 2.1 `GET /api/integrations/deliveries`

Returns a paginated, newest-first list of persisted delivery records with optional filters.

- **Query Parameters:**
  | Parameter | Type | Default | Constraints |
  | --- | --- | --- | --- |
  | `status` | string | *(all)* | Must be one of `queued`, `processing`, `delivered`, `retry_scheduled`, `dead_letter`, `cancelled`, `permanently_failed`. |
  | `providerType` | string | *(all)* | Trimmed, max 64 chars (e.g., `generic_https_webhook`). |
  | `eventType` | string | *(all)* | Trimmed, max 128 chars (exact match). |
  | `limit` | integer | `25` | Finite number in `1..100` (floored). |
  | `offset` | integer | `0` | Finite number `>= 0` (floored). |

- **Success Response (`HTTP 200`):**
  ```json
  {
    "deliveries": [
      {
        "id": "dlv_f13090faff8e4e01be1ce53cac54201d",
        "providerType": "generic_https_webhook",
        "destinationUrl": "https://hooks.example.com/events",
        "destinationHost": "hooks.example.com",
        "destinationRef": "https://hooks.example.com/events",
        "eventId": "evt_d0c8c11698374921bd9364e9df178c3f",
        "eventType": "assessment.completed",
        "severity": "info",
        "schemaVersion": "1.0.0",
        "payloadSha256": "9abbcbc10d6d7b13...",
        "payloadBytes": 331,
        "status": "queued",
        "attemptCount": 0,
        "maxAttempts": 5,
        "idempotencyKey": "run-2026-001",
        "createdAt": "2026-12-06T10:00:00.000Z",
        "updatedAt": "2026-12-06T10:00:00.000Z",
        "nextRetryAt": null,
        "lastAttemptAt": null,
        "lastHttpStatus": null,
        "failureCategory": null,
        "lastErrorMessage": null,
        "completedAt": null,
        "createdBy": "operator@sovaeye.local"
      }
    ],
    "total": 1,
    "limit": 25,
    "offset": 0
  }
  ```
- **Error Status Codes:** `400` (`DELIVERY_INVALID_FILTER`, `DELIVERY_INVALID_PAGINATION`), `401`, `500` (`DELIVERY_INTERNAL_ERROR`).

---

### 2.2 `GET /api/integrations/deliveries/:id`

Returns full details for a single delivery, including the redacted `payloadPreview` JSON envelope and chronological `attempts` array.

- **Path Parameters:** `id` (non-empty string, max 128 chars).
- **Success Response (`HTTP 200`):**
  ```json
  {
    "delivery": {
      "id": "dlv_f13090faff8e4e01be1ce53cac54201d",
      "providerType": "generic_https_webhook",
      "destinationUrl": "https://hooks.example.com/alerts/dead-letter",
      "destinationHost": "hooks.example.com",
      "destinationRef": "https://hooks.example.com/alerts/dead-letter",
      "eventId": "evt_d0c8c11698374921bd9364e9df178c3f",
      "eventType": "finding.critical.detected",
      "severity": "critical",
      "schemaVersion": "1.0.0",
      "payloadSha256": "9abbcbc10d6d7b13...",
      "payloadBytes": 331,
      "status": "dead_letter",
      "attemptCount": 2,
      "maxAttempts": 2,
      "idempotencyKey": "e2e-dlq-seed-001",
      "createdAt": "2026-12-06T10:00:00.000Z",
      "updatedAt": "2026-12-06T10:00:07.240Z",
      "nextRetryAt": null,
      "lastAttemptAt": "2026-12-06T10:00:07.240Z",
      "lastHttpStatus": 503,
      "failureCategory": "http_5xx",
      "lastErrorMessage": "Destination returned transient server error (HTTP 503).",
      "completedAt": "2026-12-06T10:00:07.240Z",
      "createdBy": "operator@sovaeye.local",
      "payloadPreview": {
        "eventId": "evt_d0c8c11698374921bd9364e9df178c3f",
        "eventType": "finding.critical.detected",
        "eventTimestamp": "2026-12-06T10:00:00.000Z",
        "productId": "SoVaEye",
        "severity": "critical",
        "metadata": {},
        "data": { "findingId": "FND-8OA-001", "apiKey": "[REDACTED]" },
        "schemaVersion": "1.0.0"
      },
      "attempts": [
        {
          "id": "att_...",
          "deliveryId": "dlv_f13090faff8e4e01be1ce53cac54201d",
          "attemptNumber": 1,
          "workerId": "wrk_...",
          "startedAt": "2026-12-06T10:00:01.000Z",
          "completedAt": "2026-12-06T10:00:01.180Z",
          "durationMs": 180,
          "httpStatus": 429,
          "outcome": "retry_scheduled",
          "failureCategory": "http_429",
          "errorMessage": "Destination rate-limited webhook delivery (HTTP 429 Too Many Requests).",
          "retryAfterSeconds": 5
        }
      ]
    }
  }
  ```
- **Error Status Codes:** `400` (`DELIVERY_INVALID_ID`), `401`, `404` (`DELIVERY_NOT_FOUND`), `500`.

---

### 2.3 `POST /api/integrations/deliveries`

Validates destination security and event payload structure, redacts secrets, persists the delivery to SQLite, audits `delivery.created`, and nudges the background worker.

- **Request Body (JSON object):**
  | Field | Required | Type | Constraints |
  | --- | --- | --- | --- |
  | `destinationUrl` | Yes | string | Valid `https://` URL (`<= 2048` chars), no IP literals, no credentials/fragments/sensitive query keys, host must match `SOVAEYE_DELIVERY_ALLOWED_HOSTS`. |
  | `eventType` | Yes | string | `2..128` chars matching `/^[a-zA-Z0-9][a-zA-Z0-9._:-]{1,127}$/`. |
  | `data` | Yes | object | Plain JSON object (depth `<= 12`, nodes `<= 500`, no prototype-pollution keys, total envelope `<= maxPayloadBytes`). |
  | `providerType` | No | string | Defaults to `"generic_https_webhook"`. Planned providers (`slack`, `splunk_hec`, `microsoft_sentinel`) return `400 DELIVERY_PROVIDER_PLANNED_UNAVAILABLE`. |
  | `eventId` | No | string | Optional `1..128` safe chars; auto-generated (`evt_<32 hex>`) if omitted. |
  | `eventTimestamp` | No | string | Optional ISO-8601 timestamp; defaults to current UTC time. |
  | `severity` | No | string \| null | One of `critical`, `high`, `medium`, `low`, `info`, or `null`. |
  | `metadata` | No | object | Optional plain JSON object (same safety and redaction rules as `data`). |
  | `idempotencyKey` | No | string \| null | Optional `1..128` chars matching `/^[a-zA-Z0-9._:/-]{1,128}$/`. |
  | `maxAttempts` | No | integer | Optional integer `1..10`; defaults to `SOVAEYE_DELIVERY_MAX_ATTEMPTS` (`5`). |

- **Success Responses:**
  - **New Delivery Created (`HTTP 201`):** `{ "delivery": { ... }, "deduplicated": false }`
  - **Existing Idempotency Key Matched (`HTTP 200`):** `{ "delivery": { ... }, "deduplicated": true }`
- **Error Status Codes:**
  - `400`: `DELIVERY_INVALID_BODY`, `DELIVERY_PROVIDER_PLANNED_UNAVAILABLE`, `DELIVERY_UNSUPPORTED_PROVIDER`, `DELIVERY_INVALID_DESTINATION`, `DELIVERY_HTTPS_REQUIRED`, `DELIVERY_EMBEDDED_CREDENTIALS_FORBIDDEN`, `DELIVERY_FRAGMENT_FORBIDDEN`, `DELIVERY_INVALID_PORT`, `DELIVERY_CREDENTIAL_IN_URL_FORBIDDEN`, `DELIVERY_INVALID_EVENT_TYPE`, `DELIVERY_INVALID_EVENT_ID`, `DELIVERY_INVALID_TIMESTAMP`, `DELIVERY_INVALID_SEVERITY`, `DELIVERY_INVALID_DATA`, `DELIVERY_INVALID_METADATA`, `DELIVERY_INVALID_IDEMPOTENCY_KEY`, `DELIVERY_INVALID_MAX_ATTEMPTS`, `DELIVERY_PAYLOAD_PROTOTYPE_POLLUTION`, `DELIVERY_PAYLOAD_TOO_DEEP`, `DELIVERY_PAYLOAD_TOO_COMPLEX`, `DELIVERY_PAYLOAD_TOO_LARGE`, `DELIVERY_PAYLOAD_CIRCULAR`, `DELIVERY_PAYLOAD_NON_JSON_NUMBER`, `DELIVERY_PAYLOAD_NON_JSON_VALUE`, `DELIVERY_PAYLOAD_INVALID_OBJECT`.
  - `401`: Unauthenticated.
  - `403`: `DELIVERY_SSRF_BLOCKED`, `DELIVERY_HOST_NOT_ALLOWLISTED`.
  - `500`: `DELIVERY_INTERNAL_ERROR`.

---

### 2.4 `POST /api/integrations/deliveries/:id/retry`

Manually re-queues a `dead_letter`, `permanently_failed`, or `cancelled` delivery back to `queued`, resetting `attemptCount` to `0` while preserving all historical attempt records.

- **Request Body:** None required.
- **Success Response (`HTTP 200`):** `{ "delivery": { ... } }` (with `status: "queued"`).
- **Error Status Codes:** `401`, `404` (`DELIVERY_NOT_FOUND`), `409` (`DELIVERY_RETRY_NOT_ALLOWED`, `DELIVERY_INVALID_STATE_TRANSITION`), `500`.

---

### 2.5 `POST /api/integrations/deliveries/:id/cancel`

Cancels a `queued`, `retry_scheduled`, or `processing` delivery and aborts any active in-flight HTTP request for that delivery.

- **Request Body (Optional JSON object):**
  ```json
  { "reason": "Cancelled by operator via API." }
  ```
  (`reason` is trimmed and truncated to `240` characters; defaults to `"Cancelled by operator via API."`.)
- **Success Response (`HTTP 200`):** `{ "delivery": { ... } }` (with `status: "cancelled"`).
- **Error Status Codes:** `401`, `404` (`DELIVERY_NOT_FOUND`), `409` (`DELIVERY_CANCEL_NOT_ALLOWED`, `DELIVERY_INVALID_STATE_TRANSITION`), `500`.

---

### 2.6 `GET /api/integrations/delivery-stats`

Returns live SQLite aggregate counts and 24-hour counters.

- **Success Response (`HTTP 200`):**
  ```json
  {
    "stats": {
      "total": 18,
      "countsByStatus": {
        "queued": 17,
        "processing": 0,
        "delivered": 0,
        "retry_scheduled": 0,
        "dead_letter": 1,
        "cancelled": 0,
        "permanently_failed": 0
      },
      "deadLetterCount": 1,
      "activeInFlight": 0,
      "last24HoursDelivered": 0,
      "last24HoursFailed": 1,
      "deliverySemantics": "at_least_once_with_idempotency_key"
    }
  }
  ```
- **Error Status Codes:** `401`, `500`.

---

### 2.7 `GET /api/integrations/delivery-health`

Returns live background worker health and the sanitized (secret-free) delivery engine configuration.

- **Success Response (`HTTP 200`):**
  ```json
  {
    "health": {
      "status": "healthy",
      "workerEnabled": true,
      "workerRunning": true,
      "workerId": "wrk_a1b2c3d4e5f6",
      "inFlightCount": 0,
      "maxConcurrency": 2,
      "pollIntervalMs": 2000,
      "lastPollAt": "2026-12-06T11:51:40.000Z",
      "lastProcessedAt": null,
      "recoveredOrphansOnBoot": 0,
      "purgedExpiredOnBoot": 0,
      "allowedHostsConfiguredCount": 0,
      "queuedCount": 0,
      "retryScheduledCount": 0,
      "deadLetterCount": 0,
      "deliverySemanticsNote": "At-least-once outbound delivery with idempotency keys (X-SoVaEye-Idempotency-Key). Remote receivers must deduplicate; exactly-once remote delivery is not claimed."
    },
    "config": {
      "workerEnabled": true,
      "workerConcurrency": 2,
      "pollIntervalMs": 2000,
      "requestTimeoutMs": 10000,
      "maxAttempts": 5,
      "baseBackoffMs": 2000,
      "maxBackoffMs": 300000,
      "maxPayloadBytes": 65536,
      "maxResponseBytes": 32768,
      "retentionDays": 30,
      "allowedHosts": [],
      "redirectsEnabled": false,
      "tlsVerifyEnabled": true
    }
  }
  ```
- **Error Status Codes:** `401`, `500`.

---

## 3. Related Administrative Endpoints Updated

- `GET /api/admin/platform-config` — exposes sanitized Stage 8O-A `deliveryEngine` runtime settings in the read-only environment tier.
- `GET /api/admin/integrations` — reports `generic_https_webhook` with live operational status and explicitly marks `slack_splunk_sentinel` as `planned` (not implemented in Stage 8O-A).
- `GET /api/ops/diagnostics` — includes `delivery: { health, stats, config }`.
