# SoVaEye — Stage 8O-B: Enterprise Slack Integration Configuration Guide

**Product:** SoVaEye  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage:** Stage 8O-B — Enterprise Slack Integration (Incoming Webhooks)  
**Operational Classification:** `Pilot-Ready`

---

## 1. Prerequisites & Required Environment Variables

Before configuring Slack integrations in SoVaEye, ensure the server environment defines the required secrets and delivery worker settings (see `.env.example`):

| Variable | Required | Purpose & Format |
| --- | --- | --- |
| `SOVAEYE_PROVIDER_SECRET_KEY` | **Required** | 32-byte master key for AES-256-GCM encryption via `ProviderSecretVault` (64 hex chars or 44-char base64, e.g. `openssl rand -hex 32`). Without a valid key, SoVaEye **fails closed** with HTTP `503` and refuses to store Slack webhook URLs. |
| `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` | Optional | Previous 32-byte master key enabling zero-downtime decryption during master-key rotation. |
| `SOVAEYE_OPERATOR_PASSCODE` | Strongly recommended (Required in `NODE_ENV=production`) | Single-operator passcode (`>= 12` chars in production) protecting all `/api/integrations/slack*` endpoints. |
| `APP_URL` | Optional | Default HTTPS SoVaEye base URL (e.g. `https://sovaeye.internal.example.com`) used for deep-links inside Slack Block Kit messages when an integration does not set its own `appBaseUrl`. |
| `SOVAEYE_DELIVERY_WORKER_ENABLED` | Optional (default: `true`) | Enables the Stage 8O-A background delivery worker that dispatches queued Slack notifications. |
| `SOVAEYE_DELIVERY_MAX_ATTEMPTS` | Optional (default: `5`) | Maximum automatic delivery attempts before escalating transient Slack failures (`429`, `5xx`, timeouts) to `dead_letter`. |
| `SOVAEYE_DELIVERY_REQUEST_TIMEOUT_MS` | Optional (default: `10000`) | Outbound HTTPS timeout per Slack webhook POST attempt. |

> **Note on `SOVAEYE_DELIVERY_ALLOWED_HOSTS`:** Stage 8O-A's `SOVAEYE_DELIVERY_ALLOWED_HOSTS` allowlist applies to Generic HTTPS Webhooks (`generic_https_webhook`). Stage 8O-B Slack integrations independently enforce the dedicated Slack host allowlist (`hooks.slack.com` only) inside `validateSlackWebhookUrl()` and `SlackIncomingWebhookProvider`.

---

## 2. Creating an Incoming Webhook in Slack

SoVaEye Stage 8O-B uses **Slack Incoming Webhooks** only (no OAuth Workspace App install or Bot Token scopes required):

1. Open [Slack App Management](https://api.slack.com/apps) as an authorized workspace administrator and create or select a dedicated notification app (e.g., `SoVaEye Security Alerts`).
2. Under **Features → Incoming Webhooks**, toggle **Activate Incoming Webhooks** to **On**.
3. Click **Add New Webhook to Workspace**, select the destination channel (for example `#secops-alerts`), and click **Allow**.
4. Copy the generated webhook URL matching the official format:
   `https://hooks.slack.example/services/REDACTED/REDACTED/REDACTED`
5. Treat the URL as a secret credential. Never commit it to source control, tickets, or screenshots.

---

## 3. Configuring a Slack Integration in the SoVaEye GUI

1. Open SoVaEye and navigate to **Governance → Integrations → Slack Integration**.
2. If unauthenticated, click **Sign In as Operator** on the authentication gate and authenticate via `OperatorAuthModal`.
3. Verify the green **AES-256-GCM SecretVault Active** posture banner is shown (if an amber fail-closed banner is displayed, configure `SOVAEYE_PROVIDER_SECRET_KEY` on the server and restart before proceeding).
4. Click **Add Slack Webhook** and provide:
   - **Integration Name** (required, max 120 chars, e.g. `Security Operations Alerts`).
   - **Channel Label** (optional display-only metadata, max 80 chars, e.g. `#secops-alerts`; Slack determines the actual channel from the webhook URL).
   - **Slack Incoming Webhook URL (Secret)** (required, strictly `https://hooks.slack.com/services/T.../B.../...`).
   - **Minimum Finding Severity** (`critical`, `high`, `medium`, `low`, or `info`; applies to `finding.created` and `finding.severity_changed`).
   - **Optional SoVaEye App Base URL** (`https://...`; `http://` is only accepted for `localhost`/`127.0.0.1`).
   - **Verified SoVaEye Event Subscriptions** (defaults to `finding.created`, `assessment.completed`, `assessment.failed`).
   - **Enable delivery immediately** checkbox.
5. Click **Create & Encrypt Webhook**.
   - SoVaEye encrypts the URL in SQLite (`slack_integrations`), clears the plaintext form input, and renders only the masked hint (`https://hooks.slack.com/services/••••<last4>`).

---

## 4. Managing Event Subscriptions & Operational Controls

- **Update subscriptions:** Click **Events** on any integration row to open the Event Subscriptions modal, select any combination of the 6 verified SoVaEye events, adjust `Minimum Finding Severity`, and click **Save Subscriptions** (`PUT /api/integrations/slack/:id/subscriptions`).
- **Enable / Disable:** Click **Disable** or **Enable** (`PATCH /api/integrations/slack/:id/enabled`). Disabled integrations do not enqueue new events, and any in-flight delivery worker attempt targeting a disabled integration stops cleanly (`worker_cancelled`).
- **Rotate Webhook URL or Edit Metadata:** Click **Edit** (`PUT /api/integrations/slack/:id`). Leave the webhook URL input blank to keep the existing encrypted URL, or enter a replacement `https://hooks.slack.com/services/...` URL to re-encrypt with a fresh 12-byte IV, reset `lastTestStatus` to `untested`, and record a `slack_integration.secret_rotated` audit event.
- **Delete Integration:** Click **Delete** and confirm in `ConfirmDialog` (`DELETE /api/integrations/slack/:id`). SoVaEye deletes the row and ciphertext permanently and cancels any `queued` or `retry_scheduled` deliveries targeting that integration.
- **Inspect / Retry / Cancel Deliveries:** Use **Recent Slack Delivery History** below the integrations panel to filter by status, click **Inspect** to view attempt history and the sanitized normalized event envelope, click **Retry** on `dead_letter` / `permanently_failed` / `cancelled` deliveries, or click **Cancel** on `queued` / `retry_scheduled` / `processing` deliveries.

---

## 5. Testing Connectivity

1. Click **Test** on a configured Slack integration row (`POST /api/integrations/slack/:id/test`).
2. SoVaEye decrypts the webhook URL in server memory and sends a Block Kit connectivity verification message (`SoVaEye Slack Webhook Connectivity Test`) via `safeHttpRequest`.
3. Outcomes recorded on the integration row and in `audit_logs` (`slack_integration.tested`):
   - **Test Verified (`test_successful`):** Slack responded HTTP `200` with body `"ok"`.
   - **Failure statuses:** `invalid_webhook`, `rate_limited`, `server_error`, `tls_error`, `timeout`, `redirect_rejected`, `ssrf_blocked`, or `network_error` — along with HTTP status (if any), latency in ms, and a secret-scrubbed error summary.
4. **Delivery Semantics Reminder:** HTTP `200 "ok"` confirms Slack's Incoming Webhook endpoint acknowledged ingestion. It does not guarantee a user viewed the message or that the channel is unmuted/active.

---

## 6. Troubleshooting Common Errors

| Symptom / Error Code | Likely Cause | Recommended Action |
| --- | --- | --- |
| HTTP `503` `SECRET_ENCRYPTION_KEY_MISSING` or `SECRET_ENCRYPTION_KEY_INVALID` | `SOVAEYE_PROVIDER_SECRET_KEY` is unset or not a valid 32-byte hex/base64 key | Generate via `openssl rand -hex 32`, configure in server environment, and restart SoVaEye |
| HTTP `400` `SLACK_WEBHOOK_HTTPS_REQUIRED` or `SLACK_WEBHOOK_URL_INVALID` | Non-HTTPS scheme, query params, fragment, or malformed `/services/T.../B.../...` path | Copy the exact Incoming Webhook URL from Slack App settings without extra query parameters |
| HTTP `403` `SLACK_WEBHOOK_DESTINATION_REJECTED` | Host is not `hooks.slack.com`, custom port specified, or raw IP address entered | Only official `https://hooks.slack.com/services/...` endpoints are permitted |
| Test status `invalid_webhook` (HTTP `400`/`401`/`403`/`404`/`410`) | Revoked Slack webhook, archived channel, or malformed token | Generate a new Incoming Webhook in Slack and rotate the URL via **Edit** |
| Test status `rate_limited` (HTTP `429`) | Slack per-channel rate limit exceeded | Delivery Engine automatically honors clamped `Retry-After`; consider raising `minSeverity` (e.g. `high` or `critical`) |
| Test status `tls_error` (`tls_validation_failed`) | Outbound HTTPS proxy injecting untrusted/self-signed TLS certificate | Ensure corporate CA trust is properly configured in Node (`NODE_EXTRA_CA_CERTS`); SoVaEye never disables TLS verification |
| Test status `redirect_rejected` (HTTP `3xx`) | Network proxy/captive portal redirecting `hooks.slack.com` | Allow direct HTTPS egress to `hooks.slack.com:443` |
| HTTP `500` `SECRET_DECRYPTION_FAILED` | `SOVAEYE_PROVIDER_SECRET_KEY` changed without keeping old key in `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` | Restore original key or set `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` to the prior key and re-save each integration |

---

## 7. Secret Rotation & Backup Considerations

### Master Key Rotation (`SOVAEYE_PROVIDER_SECRET_KEY`)
1. Generate a new 32-byte key (`openssl rand -hex 32`).
2. Move the existing key into `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` and set the new key in `SOVAEYE_PROVIDER_SECRET_KEY`.
3. Restart SoVaEye. Existing Slack integrations continue decrypting seamlessly via `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`.
4. Re-encrypt each Slack integration (rotate or re-save its webhook URL via **Edit** / `PUT /api/integrations/slack/:id`) so all rows adopt the new `webhook_url_key_fingerprint`.
5. Remove `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` once all integrations have been re-encrypted.

### Backup & Recovery
- SoVaEye's online SQLite backup (`Administration → Backup & Recovery`) backs up `slack_integrations` containing **only encrypted ciphertext/IV/auth tags** — never plaintext webhook URLs and never `SOVAEYE_PROVIDER_SECRET_KEY`.
- Store `SOVAEYE_PROVIDER_SECRET_KEY` in a separate secure secret store outside the SQLite backup directory so restoring a SQLite backup succeeds while protecting backup artifacts at rest.
