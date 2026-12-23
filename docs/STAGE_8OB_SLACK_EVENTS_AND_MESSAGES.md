# SoVaEye — Stage 8O-B: Slack Events & Block Kit Messages

**Product:** SoVaEye  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage:** Stage 8O-B — Enterprise Slack Integration (Incoming Webhooks)  
**Operational Classification:** `Pilot-Ready`

---

## 1. Verified Event Catalog (`SOVAEYE_SLACK_EVENT_CATALOG`)

Every subscribable event in `src/integrations/slack/slackEventCatalog.ts` corresponds to a real, active backend event producer. Unrecognized or duplicate subscription names are rejected with HTTP `400` (`SLACK_INVALID_EVENT_SUBSCRIPTION` / `SLACK_DUPLICATE_EVENT_SUBSCRIPTION`).

| Event Type | Category | Actual Backend Producer | Supports `minSeverity`? | Block Kit Builder |
| --- | --- | --- | --- | --- |
| `finding.created` | `findings` | `AssessmentLifecycleManager.execute()` (`src/ops/assessmentManager.ts:668`) → `src/ops/index.ts:156-168` | **Yes** | `buildFindingSlackMessage()` |
| `finding.severity_changed` | `findings` | `AssessmentLifecycleManager.execute()` (`src/ops/assessmentManager.ts:646`) comparing fingerprints against `loadPreviousTargetFindingSeverities()` → `src/ops/index.ts:156-168` | **Yes** | `buildFindingSlackMessage()` |
| `assessment.completed` | `assessments` | `AssessmentLifecycleManager.execute()` (`src/ops/assessmentManager.ts:616`) → `src/ops/index.ts:156-168` | No | `buildAssessmentCompletedSlackMessage()` |
| `assessment.failed` | `assessments` | `AssessmentLifecycleManager.execute()` (`src/ops/assessmentManager.ts:481, 722, 799`) on error or timeout → `src/ops/index.ts:156-168` | No | `buildAssessmentFailedSlackMessage()` |
| `infrastructure.assessment_completed` | `infrastructure` | `POST /api/infrastructure/connections/collect` (`server.ts:3731`) when `result.status === 'completed'` | No | `buildInfrastructureAssessmentSlackMessage()` |
| `delivery.dead_lettered` | `delivery` | `DeliveryWorker` via `deliveryEngine.setDeadLetterListener()` (`src/ops/index.ts:170-191`) | No | `buildDeliveryFailureSlackMessage()` |

Default subscriptions for newly created Slack integrations when omitted: `['finding.created', 'assessment.completed', 'assessment.failed']` (`DEFAULT_SLACK_SUBSCRIPTIONS` in `slackIntegrationRepository.ts`).

---

## 2. Severity Threshold Filtering

`meetsSeverityThreshold(eventSeverity, minSeverity)` (`slackEventCatalog.ts:75-81, 159-167`) enforces the following numeric ranking strictly on `finding.created` and `finding.severity_changed`:

- `critical` (`5`) > `high` (`4`) > `medium` (`3`) > `low` (`2`) > `info` (`1`)

When a finding event's severity rank is strictly less than the integration's `minSeverity`, `SlackIntegrationService.dispatchEvent()` skips enqueuing for that integration (`skippedCount += 1`) without affecting other integrations subscribed at lower thresholds. Assessment, infrastructure, and dead-letter events bypass finding-severity filtering once subscribed.

---

## 3. Event Payloads & Block Kit Message Structure

All Block Kit payloads are formatted on demand inside `SlackIncomingWebhookProvider.deliver()` from the Stage 8O-A `NormalizedEventEnvelope` (`schemaVersion: "1.0.0"`) via `formatSlackMessageForEnvelope()` (`src/integrations/slack/slackMessageFormatter.ts`).

Every message includes:
- Top-level plain-text `text` fallback (`<= 280` chars) for Slack desktop/mobile notifications and accessibility.
- `header` block (`plain_text`, `emoji: false`, `<= 148` chars).
- Structured `section` fields (`<= 10` fields, each value `<= 300` chars) populated **only** from fields actually present in the event payload (no fabricated placeholders).
- Optional HTTPS deep-link (`<url|View ... in SoVaEye>`) when a valid `appBaseUrl` (or `APP_URL`) is configured.
- `divider` and `context` footer containing `eventType` and `eventId`.

### 3.1 `finding.created` & `finding.severity_changed`
- **Header:** `[CRITICAL|HIGH|MEDIUM|LOW|INFO] Security Finding — SoVaEye` (or `Finding Severity Changed — SoVaEye`).
- **Fields:** `Severity` (shows `PREVIOUS -> CURRENT` on severity change), `Affected Asset`, `Finding ID`, `Assessment ID`, `Scanner / Module`, `Detected At (UTC)`.
- **Additional section:** `*Risk Summary:*` (`<= 900` chars) when present; context footer notes `"Sensitive raw evidence and credentials are excluded."`
- **Deep-link:** `<appBaseUrl>/?tab=findings&findingId=...&assessmentId=...`

### 3.2 `assessment.completed`
- **Header:** `Security Assessment Completed — SoVaEye`
- **Fields:** `Target Asset`, `Assessment ID`, `Scan Profile`, `Total Findings`, `Duration`, `Completed At (UTC)`.
- **Additional section:** `*Severity Breakdown:*` (`CRITICAL: N | HIGH: N | MEDIUM: N | LOW: N | INFO: N`) when `severityCounts` is present.
- **Deep-link:** `<appBaseUrl>/?tab=reports&assessmentId=...`

### 3.3 `assessment.failed`
- **Header:** `Security Assessment Failed — SoVaEye`
- **Fields:** `Target Asset`, `Assessment ID`, `Error Code`, `Timestamp (UTC)`.
- **Additional section:** `*Failure Summary:*` (`<= 600` chars) with secret redaction.
- **Deep-link:** `<appBaseUrl>/?tab=assessments&assessmentId=...`

### 3.4 `infrastructure.assessment_completed`
- **Header:** `Infrastructure Assessment Summary — SoVaEye`
- **Fields:** `Target / Profile`, `Adapter`, `Run ID`, `Status`, `Findings`, `Evidence Records`, `Completed At (UTC)`.
- **Additional section:** `*Risk Summary:*` (`<= 700` chars) when present; context footer notes `"Read-only assessment summary; raw credentials/logs excluded."`
- **Deep-link:** `<appBaseUrl>/?tab=infrastructure&runId=...`

### 3.5 `delivery.dead_lettered`
- **Header:** `Outbound Delivery Failure Alert — SoVaEye`
- **Fields:** `Delivery ID`, `Provider`, `Original Event`, `Destination Host`, `Failure Category`, `Attempts`, `Timestamp (UTC)`.
- **Additional section:** `*Failure Detail:*` (`<= 500` chars) when present.
- **Deep-link:** `<appBaseUrl>/?tab=integrations`

### 3.6 Connectivity Test (`buildConnectionTestSlackMessage`)
- **Header:** `SoVaEye Slack Webhook Connectivity Test`
- **Fields:** `Integration`, `Channel Label` (if set), `Tested At (UTC)`, `Classification: Pilot-Ready`.

---

## 4. Sanitization, Secret Redaction & Size Bounds

1. **Mrkdwn & Mention Injection Neutralization (`escapeSlackMrkdwn` & `sanitizeSlackPlainText`):**
   - Runs `redactSecretString()` (`src/infrastructure/credentialManager.ts`) and `redactSecretsInString()` (`src/scanners/modules/specSafety.ts`) first to scrub PEM private keys, Bearer/Basic tokens, API keys (`sk-`, `xai-`, `AIza`), credentials in URLs, NTLM hashes, BitLocker keys, and Slack webhook URLs.
   - Strips control characters (`\x00-\x1F`, `\x7F`).
   - Escapes `&` → `&amp;`, `<` → `&lt;`, and `>` → `&gt;` in both Block Kit `mrkdwn` sections AND top-level `text` fallback / `plain_text` headers, preventing spoofed links (`<https://evil.example|Click>`) and forced workspace mentions (`<!channel>`, `<!here>`, `<!everyone>`, `<@U...>`).
2. **Strict 32 KB Payload Byte Cap (`MAX_SLACK_PAYLOAD_BYTES = 32_768`):**
   - `enforcePayloadByteLimit()` checks `Buffer.byteLength(JSON.stringify(payload), 'utf8')` and deterministically trims trailing non-header blocks until strictly `<= 32,768` bytes.
3. **Deduplication & Idempotency:**
   - Each enqueued delivery uses `idempotencyKey = slack:<integrationId>:<eventType>:<sanitizedEventId>` (capped at 128 chars), preventing duplicate rows on identical event re-emission.

---

## 5. Delivery Loop Protection

When a non-Slack webhook (for example a Stage 8O-A `generic_https_webhook`) exhausts all automatic retries and enters `dead_letter`, `DeliveryWorker` invokes `deliveryEngine.setDeadLetterListener()` (`src/ops/index.ts:170-191`), emitting `delivery.dead_lettered` to subscribed Slack integrations.

To prevent infinite notification recursion when a Slack webhook itself fails and dead-letters, `SlackIntegrationService.dispatchEvent()` (`slackIntegrationService.ts:377-389`) enforces a hard loop guard:

```ts
if (
  eventType === 'delivery.dead_lettered' &&
  String(input.data?.providerType ?? '') === SLACK_PROVIDER_TYPE
) {
  return {
    eventType,
    enqueuedCount: 0,
    deduplicatedCount: 0,
    skippedCount: 0,
    deliveryIds: [],
    ignoredReason: 'loop_guard_self_delivery',
  };
}
```

This guarantees dead-lettered Slack deliveries never enqueue secondary Slack alerts.
