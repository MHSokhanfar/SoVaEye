# SoVaEye — Stage 8O-B: Enterprise Slack Integration Security Model

**Product:** SoVaEye  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage:** Stage 8O-B — Enterprise Slack Integration (Incoming Webhooks)  
**Operational Classification:** `Pilot-Ready`

---

## 1. Threat Model & Least-Privilege Scope

Slack Incoming Webhook URLs are bearer secrets: anyone possessing the full URL (`https://hooks.slack.com/services/T.../B.../<secret>`) can post messages to the bound Slack channel. Stage 8O-B applies defense-in-depth across storage, memory, transport, logging, and UI rendering, while deliberately avoiding Slack OAuth or Bot Token (`xoxb-*`) workspace-wide scopes.

---

## 2. Encryption at Rest (`ProviderSecretVault`)

Slack webhook URLs are encrypted strictly via the existing `ProviderSecretVault` (`src/ai/secretVault.ts`) — no separate or weaker secret storage engine is used.

| Property | Actual Implementation |
| --- | --- |
| Cipher algorithm | Authenticated **AES-256-GCM** (`crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 })`) |
| Master key source | Environment variable `SOVAEYE_PROVIDER_SECRET_KEY` (32 bytes encoded as 64 hex chars or 44-char base64); never stored in SQLite |
| Zero-downtime key rotation | Supported via `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` (`decryptSecret()` attempts primary key first, then falls back to previous key if configured) |
| Initialization vector (IV) | Fresh 12-byte CSPRNG IV per encryption (`crypto.randomBytes(12)`) stored hex-encoded in `webhook_url_iv` |
| Authentication tag | 16-byte GCM tag stored hex-encoded in `webhook_url_auth_tag` |
| Per-integration AAD | `buildSlackSecretAad(id)` → `slack_integration:<id>:slack_incoming_webhook` (`src/integrations/slack/slackSecurity.ts`), preventing cross-row ciphertext substitution |
| Fail-closed behavior | Throws `SecretVaultError` (HTTP `503`) if `SOVAEYE_PROVIDER_SECRET_KEY` is missing or malformed; plaintext fallback storage is strictly prohibited |
| External KMS status | `externalKmsIntegrated: false` (honestly reported in vault status and UI) |

### Stored Columns in `slack_integrations` (Migration v5)
- `webhook_url_ciphertext` (hex)
- `webhook_url_iv` (24 hex chars / 12 bytes)
- `webhook_url_auth_tag` (32 hex chars / 16 bytes)
- `webhook_url_key_fingerprint` (first 16 hex chars of SHA-256 of master key)
- `webhook_url_masked_hint` (`https://hooks.slack.com/services/••••<last4>`)

### Zero Plaintext Persistence in Queue Tables
When `SlackIntegrationService.dispatchEvent()` enqueues a delivery into Stage 8O-A `webhook_deliveries`:
- `destination_url` stores only the logical identifier `slack-integration://<id>`.
- `destination_host` stores `hooks.slack.com`.
- `destination_ref` stores only the masked hint `https://hooks.slack.com/services/••••<last4>`.

---

## 3. URL Masking, API Projection & Secret Redaction

1. **Non-reversible masking (`maskSlackWebhookUrl()` in `src/integrations/slack/slackSecurity.ts`):**
   - Strips workspace ID (`T...`), app/bot ID (`B...`), and the secret token body, retaining only the final 4 characters (`https://hooks.slack.com/services/••••<last4>`).
2. **Strict public SQL projection (`PUBLIC_SELECT_COLUMNS` & `mapPublicRow()` in `slackIntegrationRepository.ts`):**
   - API endpoints return `SlackIntegrationRecord` containing only `hasWebhookUrl: true` and `webhookUrlMaskedHint`. Plaintext URLs and encrypted blobs are never returned to the browser.
3. **Global log/audit redaction (`src/infrastructure/credentialManager.ts:288-291`):**
   - `redactSecretString()` scrubs `/https:\/\/hooks\.slack(?:-gov)?\.com\/services\/[A-Za-z0-9/_-]+/gi` to `[REDACTED_SLACK_WEBHOOK_URL]` automatically inside `AuditLogService.record()`.
4. **Error & Slack message scrubbing:**
   - `scrubSlackSecrets()` (`slackSecurity.ts`) removes both the exact known URL and Slack webhook regex matches from test errors, delivery errors, and `last_test_error`.
   - `escapeSlackMrkdwn()` and `sanitizeSlackPlainText()` (`slackMessageFormatter.ts`) run both `redactSecretString()` and `redactSecretsInString()` (`src/scanners/modules/specSafety.ts`) on all event fields before emitting Block Kit JSON.
5. **Browser storage hygiene:**
   - Operator Bearer tokens are held exclusively in React memory (`OperatorAuthContext.tsx`).
   - Slack webhook URLs are cleared from modal form state immediately on save/close (`SlackIntegrationTab.tsx`) and never written to `localStorage` or `sessionStorage`.

---

## 4. Destination Validation, SSRF & Outbound Transport Security

### Strict Destination Validation (`validateSlackWebhookUrl()` in `slackSecurity.ts`)
Every submitted or stored Slack webhook URL is validated before persistence and again before outbound dispatch:
- Maximum length: `512` characters; no whitespace or control characters (`\r`, `\n`, `\0`).
- **HTTPS only** (`parsed.protocol === 'https:'`; `http://`, `file://`, `ftp://`, etc. rejected with HTTP `400 SLACK_WEBHOOK_HTTPS_REQUIRED`).
- Embedded credentials (`user:pass@`), URL query parameters (`?...`), and URL fragments (`#...`) rejected with HTTP `400`.
- Custom TCP ports (anything other than default HTTPS `443`) rejected with HTTP `403`.
- Raw IPv4/IPv6 literals rejected with HTTP `403`.
- **Approved host allowlist:** Strictly `ALLOWED_SLACK_WEBHOOK_HOSTS = new Set(['hooks.slack.com'])`. Arbitrary third-party hosts, subdomains (`evil.hooks.slack.com`), `localhost`, loopback, private RFC1918, and cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`) are rejected with HTTP `403 SLACK_WEBHOOK_DESTINATION_REJECTED`.
- **Path format enforcement:** Must match `/^\/services\/T[A-Z0-9]{6,32}\/B[A-Z0-9]{6,32}\/[A-Za-z0-9]{16,128}$/`.

### Stage 7C `safeHttpClient` Enforcement (`slackWebhookProvider.ts:344-362`)
All outbound Slack POSTs execute exclusively through `safeHttpRequest()`:
- **DNS resolution + IP pinning:** Blocks private, loopback, link-local, carrier-grade NAT, and metadata IPs at resolution time to defeat DNS rebinding.
- **Domain scope:** `allowedDomains: ['hooks.slack.com']`.
- **Strict TLS verification:** `rejectUnauthorized: true` (verified against a real local self-signed `https.createServer` returning `tls_validation_failed` → `permanently_failed`).
- **Redirect rejection:** `followRedirects: false`, `maxRedirects: 0`, `allowProtocolDowngrade: false`; HTTP `3xx` responses classify as `redirect_rejected` (non-retryable).
- **Bounded timeout & response bytes:** Uses `deliveryEngine.config.requestTimeoutMs` and `deliveryEngine.config.maxResponseBytes` with `truncateOnLimit: false`.

---

## 5. Payload Limits, Mrkdwn Injection Defense & Reliability Controls

- **32 KB Block Kit byte cap:** `MAX_SLACK_PAYLOAD_BYTES = 32_768` (`slackMessageFormatter.ts:14`), enforced by `enforcePayloadByteLimit()` which deterministically trims trailing non-header blocks before dispatch.
- **Slack mrkdwn / mention injection defense:** Both `escapeSlackMrkdwn()` and `sanitizeSlackPlainText()` escape `&` → `&amp;`, `<` → `&lt;`, and `>` → `&gt;`, neutralizing spoofed links (`<https://evil.example|Click>`) and forced channel notifications (`<!channel>`, `<!here>`, `<!everyone>`, `<@U...>`).
- **Optional App Base URL validation:** `validateOptionalAppBaseUrl()` rejects `javascript:`, `data:`, embedded credentials, query strings, fragments, and non-HTTPS remote URLs.
- **Retry & Dead-Letter Policy (Stage 8O-A Shared Engine):**
  - **Success:** Strictly HTTP `200` with response body `"ok"` (HTTP `2xx` with non-`"ok"` body is treated as `invalid_webhook` / non-retryable).
  - **Non-retryable (`permanently_failed` immediately):** HTTP `3xx` (`redirect_rejected`), `400`, `401`, `403`, `404`, `410`, other `4xx`, `tls_validation_failed`, `ssrf_policy_rejected`, `invalid_destination`, `invalid_payload`, `response_too_large`.
  - **Retryable (`retry_scheduled` → `dead_letter` after `maxAttempts`):** HTTP `408`, `429` (honoring clamped `Retry-After`), `5xx`, `network_timeout`, `dns_failure`, `connection_refused`, `connection_failed`.
- **Recursion / Infinite-Loop Guard:** `SlackIntegrationService.dispatchEvent()` ignores `delivery.dead_lettered` whenever `data.providerType === 'slack_incoming_webhook'`.

---

## 6. Authentication & Authorization

- All 10 `/api/integrations/slack*` endpoints enforce `requireInfrastructureOperator(req, res)` (HTTP `401` unauthenticated).
- Operator sessions use the Stage 7I single-operator salted `scrypt` authentication model with SHA-256-hashed sessions and sliding-window brute-force lockout (`429` + `Retry-After`).

---

## 7. Known Security Limitations & Operational Responsibilities (`Pilot-Ready`)

1. **No External KMS/HSM:** Master encryption key management relies on `SOVAEYE_PROVIDER_SECRET_KEY` in the server environment (`externalKmsIntegrated: false`). Operators must protect server process environment variables and host access.
2. **Single-Operator Auth Model:** Multi-user RBAC, per-role Slack administration permissions, and enterprise SSO (OIDC/SAML) are not implemented in this `Pilot-Ready` release.
3. **Slack Ingestion Semantics:** HTTP `200 "ok"` confirms Slack's webhook endpoint accepted the payload for ingestion; it does not prove a user read the message or that the channel is unmuted. Delivery semantics are **at-least-once** via the Stage 8O-A SQLite queue.
4. **Secret Rotation Hygiene:** Losing `SOVAEYE_PROVIDER_SECRET_KEY` renders persisted `slack_integrations` ciphertext unrecoverable; operators must back up the master key separately from SQLite database backups (`data/backups/`).
5. **External Workspace Verification:** Real Slack workspace delivery has **NOT** been verified from the isolated build environment (`Real Slack workspace verification: NOT VERIFIED`). Operators should run `Test` after deploying to an environment with authorized egress to `https://hooks.slack.com`.
