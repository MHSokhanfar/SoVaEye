# SoVaEye — Stage 8O-B: Enterprise Slack Integration Architecture

**Product:** SoVaEye  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage:** Stage 8O-B — Enterprise Slack Integration (Incoming Webhooks)  
**Operational Classification:** `Pilot-Ready`

---

## 1. Architectural Scope and Boundaries

Stage 8O-B delivers a persistent, authenticated **Enterprise Slack Integration** built directly on top of the Stage 8O-A **Enterprise Webhook Delivery Engine** (`src/integrations/delivery/`) and the Stage 8N.1 **ProviderSecretVault** (`src/ai/secretVault.ts`).

### Implemented in Stage 8O-B
- **Delivery mechanism:** Slack Incoming Webhooks only (`providerType = 'slack_incoming_webhook'`).
- **Zero duplicated infrastructure:** Reuses the existing Stage 8O-A SQLite delivery queue (`webhook_deliveries`, `webhook_delivery_attempts`), background `DeliveryWorker`, exponential backoff + jitter + `Retry-After` `DeliveryRetryPolicy`, dead-letter escalation, startup orphan recovery, and `ProviderSecretVault` AES-256-GCM encryption.
- **Operator-authenticated REST APIs:** 10 `/api/integrations/slack*` endpoints in `server.ts` enforcing `requireInfrastructureOperator(req, res)`.
- **Enterprise GUI:** `SlackIntegrationTab.tsx` mounted under **Integrations → Slack Integration** (`IntegrationsView.tsx`), with audit filtering in `AuditGovernanceTab.tsx`.

### Explicitly Out of Scope in Stage 8O-B
- Slack OAuth, Bot Tokens (`xoxb-*`), Slack Socket Mode, slash commands, interactive modals, or broad Slack workspace permissions.
- Splunk HEC and Microsoft Sentinel provider adapters (remain planned for Stage 8O-C+ and continue returning HTTP `400 unsupported_provider` on raw enqueue).
- Multi-node HA clustering, external KMS/HSM vaults, or multi-user RBAC/SSO.

---

## 2. Module Layout (`src/integrations/slack/`)

| File | Responsibility |
| --- | --- |
| `types.ts` | Canonical `SLACK_PROVIDER_TYPE = 'slack_incoming_webhook'`, `SLACK_SUBSCRIBABLE_EVENT_TYPES` (6 verified events), `SlackConnectionTestStatus` (10 states), `SlackIntegrationRecord` (public metadata DTO), `SlackBlockKitPayload`, and `SlackIntegrationError`. |
| `slackSecurity.ts` | Strict URL validation (`validateSlackWebhookUrl`), approved host allowlist (`ALLOWED_SLACK_WEBHOOK_HOSTS = Set(['hooks.slack.com'])`), path validation (`/services/T.../B.../<token>`), non-reversible masking (`maskSlackWebhookUrl`), logical destination helpers (`slack-integration://<id>`), per-integration AAD builder (`buildSlackSecretAad`), secret scrubbing (`scrubSlackSecrets`), and optional app deep-link validation (`validateOptionalAppBaseUrl`). |
| `slackEventCatalog.ts` | Authoritative 6-event catalog (`SOVAEYE_SLACK_EVENT_CATALOG`), subscription allowlist & deduplication (`validateEventSubscriptions`), severity threshold validation (`validateMinSeverity`), and severity comparison (`meetsSeverityThreshold`). |
| `slackMessageFormatter.ts` | Dedicated Slack Block Kit builders for findings, completed assessments, failed assessments, infrastructure assessments, delivery failures, and connectivity tests, plus `escapeSlackMrkdwn()`, `sanitizeSlackPlainText()`, and `enforcePayloadByteLimit()` (`MAX_SLACK_PAYLOAD_BYTES = 32_768`). |
| `slackWebhookProvider.ts` | Implements Stage 8O-A `DeliveryProvider` (`SlackIncomingWebhookProvider`). Resolves encrypted webhook URLs on demand via `SlackCredentialResolver`, formats Block Kit payloads, dispatches exclusively through Stage 7C `safeHttpRequest()`, and classifies HTTP/network/TLS outcomes. |
| `slackIntegrationRepository.ts` | SQLite persistence for `slack_integrations` (Migration v5), AES-256-GCM encryption/decryption via `ProviderSecretVault`, public masked projections (`PUBLIC_SELECT_COLUMNS`), CRUD, test metadata recording, and event-subscription queries. |
| `slackIntegrationService.ts` | Orchestration layer registering `SlackIncomingWebhookProvider` onto `DeliveryEngine`, executing audited CRUD and connectivity tests, dispatching verified SoVaEye events into `DeliveryEngine.enqueueForProvider()` with loop protection and idempotency keys, and querying Slack-scoped delivery history. |
| `index.ts` | Barrel exports consumed by `src/ops/index.ts` and `server.ts`. |
| `stage8ob.slack.test.ts` | 7 comprehensive automated unit, security, TLS, event-hook, formatter, and authenticated Express API integration tests. |

---

## 3. Core Components

### 3.1 `SlackIntegrationService` (`src/integrations/slack/slackIntegrationService.ts`)
- Constructed inside `createOperationalRuntime()` (`src/ops/index.ts`) using the shared `OperationalDatabase`, `ProviderSecretVault`, `AuditLogService`, and `DeliveryEngine`.
- Immediately registers `this.provider` (`SlackIncomingWebhookProvider`) via `this.deliveryEngine.registerProvider(this.provider)`.
- Enforces secret-free auditing on every lifecycle mutation (`slack_integration.created`, `updated`, `secret_rotated`, `enabled`, `disabled`, `subscriptions_updated`, `deleted`, `tested`).
- On integration deletion (`deleteIntegration()`), performs best-effort cancellation of any `queued` or `retry_scheduled` deliveries targeting `slack-integration://<id>`.
- Exposes `dispatchEvent()` to validate event membership, enforce the `delivery.dead_lettered` recursion loop guard, filter by enabled state + subscription + `minSeverity`, construct deterministic idempotency keys (`slack:<integrationId>:<eventType>:<eventId>`, capped at 128 chars), and call `deliveryEngine.enqueueForProvider()`.

### 3.2 `SlackIntegrationRepository` (`src/integrations/slack/slackIntegrationRepository.ts`)
- Implements `SlackCredentialResolver` so `SlackIncomingWebhookProvider` resolves decrypted webhook URLs strictly at dispatch/test time in server memory.
- Encrypts webhook URLs on `create()` and secret-rotating `update()` via `ProviderSecretVault.encryptSecret()` using per-integration AAD (`slack_integration:<id>:slack_incoming_webhook`).
- Public queries (`list()`, `getById()`, `listEnabledForEvent()`) select only `PUBLIC_SELECT_COLUMNS` — ciphertext, IV, and auth tag columns are never projected into API responses.

### 3.3 `SlackIncomingWebhookProvider` (`src/integrations/slack/slackWebhookProvider.ts`)
- Implements the Stage 8O-A `DeliveryProvider` interface (`providerType = 'slack_incoming_webhook'`).
- Parses `request.destinationUrl` strictly as `slack-integration://<id>` via `parseSlackLogicalDestination()`.
- Decrypts the Slack webhook URL on demand, verifies the integration still exists and is enabled, deserializes the persisted `NormalizedEventEnvelope`, builds the Block Kit payload via `formatSlackMessageForEnvelope()`, and dispatches through `safeHttpRequest()`.
- Updates `last_delivery_at` on HTTP `200` with body `"ok"`.
- Also provides `sendConnectionTest()` for synchronous operator-initiated connectivity checks via `POST /api/integrations/slack/:id/test`.

### 3.4 Stage 8O-A `DeliveryEngine` Integration
- `DeliveryEngine.enqueueForProvider()` allows registered internal providers like `SlackIntegrationService` to enqueue logical destination records without storing plaintext webhook secrets in `webhook_deliveries`.
  - `destination_url`: `slack-integration://<id>`
  - `destination_host`: `hooks.slack.com`
  - `destination_ref`: `https://hooks.slack.com/services/••••<last4>`
- Raw `POST /api/integrations/deliveries` requests attempting to pass `providerType: 'slack_incoming_webhook'` are rejected with HTTP `400 DELIVERY_USE_SLACK_INTEGRATION_API` (directing operators to `/api/integrations/slack`), while legacy planned names (`slack`, `splunk_hec`, `microsoft_sentinel`) continue to return HTTP `400 unsupported_provider`.
- The Stage 8O-A `DeliveryWorker` claims `slack_incoming_webhook` rows atomically (`BEGIN IMMEDIATE`), delegates dispatch to `SlackIncomingWebhookProvider.deliver()`, applies exponential backoff + jitter + `Retry-After` on transient failures, escalates exhausted deliveries to `dead_letter`, and recovers interrupted rows across restarts.

---

## 4. SQLite Migration v5 (`src/ops/database.ts`)

Migration v5 (`v5_slack_integrations_schema`) adds the `slack_integrations` table alongside existing Stage 7I–8O-A tables while preserving full backward compatibility:

```sql
CREATE TABLE IF NOT EXISTS slack_integrations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  channel_label TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  webhook_url_ciphertext TEXT NOT NULL,
  webhook_url_iv TEXT NOT NULL,
  webhook_url_auth_tag TEXT NOT NULL,
  webhook_url_key_fingerprint TEXT NOT NULL,
  webhook_url_masked_hint TEXT NOT NULL,
  webhook_url_updated_at TEXT NOT NULL,
  subscriptions_json TEXT NOT NULL DEFAULT '[]',
  min_severity TEXT NOT NULL DEFAULT 'low'
    CHECK (min_severity IN ('critical', 'high', 'medium', 'low', 'info')),
  app_base_url TEXT,
  last_test_status TEXT NOT NULL DEFAULT 'untested',
  last_tested_at TEXT,
  last_test_http_status INTEGER,
  last_test_latency_ms INTEGER,
  last_test_error TEXT,
  last_delivery_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  created_by TEXT
);

CREATE INDEX IF NOT EXISTS idx_slack_integrations_enabled
  ON slack_integrations (enabled);
CREATE INDEX IF NOT EXISTS idx_slack_integrations_created_at
  ON slack_integrations (created_at DESC);
```

No plaintext webhook URL column exists anywhere in SQLite.

---

## 5. Event Producer Wiring & End-to-End Flow

### 5.1 Real Backend Producers
Every event in `SOVAEYE_SLACK_EVENT_CATALOG` is wired directly to an active SoVaEye runtime producer (zero catalog-only placeholders):

1. **`AssessmentLifecycleManager` (`src/ops/assessmentManager.ts`)** → listener registered in `src/ops/index.ts:156-168`:
   - `finding.created`
   - `finding.severity_changed`
   - `assessment.completed`
   - `assessment.failed`
2. **`POST /api/infrastructure/connections/collect` (`server.ts:3731`)**:
   - `infrastructure.assessment_completed` (emitted on `result.status === 'completed'`)
3. **`DeliveryWorker` (`src/integrations/delivery/deliveryWorker.ts`)** → dead-letter listener registered in `src/ops/index.ts:170-191`:
   - `delivery.dead_lettered` (loop-guarded so dead-lettered Slack deliveries never trigger recursive Slack alerts)

### 5.2 End-to-End Event-to-Delivery Sequence

```text
Backend Event Producer (AssessmentLifecycleManager / Infra Collect / DeliveryWorker)
  │
  ▼
SlackIntegrationService.dispatchEvent()
  ├── Validate eventType ∈ SOVAEYE_SLACK_EVENT_CATALOG
  ├── Loop guard: drop delivery.dead_lettered when data.providerType === 'slack_incoming_webhook'
  ├── Query enabled slack_integrations subscribed to eventType
  ├── Filter finding.* events against integration.minSeverity
  └── DeliveryEngine.enqueueForProvider()
        ├── Persist normalized envelope (v1.0.0) with logical URI slack-integration://<id>
        ├── Persist masked destination_ref (never plaintext URL)
        └── Deduplicate via idempotency_key (slack:<id>:<eventType>:<eventId>)
  │
  ▼
Stage 8O-A DeliveryWorker (atomic SQLite BEGIN IMMEDIATE claim)
  │
  ▼
SlackIncomingWebhookProvider.deliver()
  ├── Resolve & decrypt webhook URL via ProviderSecretVault (AES-256-GCM + per-integration AAD)
  ├── Verify integration exists & remains enabled
  ├── Build sanitized Slack Block Kit JSON payload (<= 32 KB)
  ├── Dispatch HTTPS POST via Stage 7C safeHttpRequest() (IP-pinned, strict TLS, no redirects)
  └── Classify response (HTTP 200 "ok" -> delivered; 4xx -> permanently_failed; 429/5xx/timeout -> retry_scheduled -> dead_letter)
```

---

## 6. Authenticated REST API Surface (`server.ts`)

All 10 endpoints require a valid operator Bearer session via `requireInfrastructureOperator(req, res)` (returning HTTP `401` unauthenticated):

| Method & Path | Purpose |
| --- | --- |
| `GET /api/integrations/slack` | List masked Slack integrations, `ProviderSecretVault` status, verified event catalog, and delivery semantics note |
| `GET /api/integrations/slack/events` | Return authoritative `SOVAEYE_SLACK_EVENT_CATALOG` |
| `GET /api/integrations/slack/deliveries` | Paginated Slack delivery history (`providerType = 'slack_incoming_webhook'`) with optional `integrationId`, `status`, and `eventType` filters |
| `POST /api/integrations/slack` | Validate, encrypt via AES-256-GCM, and persist a new Slack integration (`201`) |
| `GET /api/integrations/slack/:id` | Retrieve single masked Slack integration metadata |
| `PUT /api/integrations/slack/:id` | Update metadata and/or rotate encrypted Slack webhook URL |
| `PATCH /api/integrations/slack/:id/enabled` | Enable or disable a Slack integration |
| `PUT /api/integrations/slack/:id/subscriptions` | Update verified event subscriptions and `minSeverity` |
| `DELETE /api/integrations/slack/:id` | Permanently delete integration + ciphertext and cancel pending queued deliveries |
| `POST /api/integrations/slack/:id/test` | Decrypt in-memory and execute a synchronous connectivity test via `SlackIncomingWebhookProvider.sendConnectionTest()` |
