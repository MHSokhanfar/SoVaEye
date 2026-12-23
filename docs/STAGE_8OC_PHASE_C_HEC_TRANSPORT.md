# Stage 8O-C Phase C — Splunk HEC Transport Provider & Delivery Engine Integration

**Product:** SoVaEye  
**Stage:** 8O-C — Splunk Enterprise / Splunk ES Integration (Phase C)  
**Product Classification:** Pilot-Ready (unchanged)  
**Scope:** Transport provider and Delivery Engine registration only (no Admin API routes, GUI, operational fan-out, CIM mapping, ES Notable Events, or HEC ACK polling).

---

## 1. Provider Architecture and Registration

Stage 8O-C Phase C implements a dedicated Splunk HTTP Event Collector (HEC) transport provider on top of the existing Stage 8O-A Enterprise Webhook Delivery Engine:

- **Provider Implementation:** `SplunkHecProvider` (`src/integrations/splunk/splunkHecProvider.ts`) implements the existing `DeliveryProvider` interface with `providerType = 'splunk_hec'`.
- **Credential & Config Resolver:** `SqliteSplunkCredentialResolver` (`src/integrations/splunk/splunkCredentialResolver.ts`) reads non-secret integration configuration from the existing SQLite `splunk_integrations` table (Migration v6) using parameterized queries and decrypts the HEC token on demand through `ProviderSecretVault`.
- **Provider Registry Integration:**
  - `DeliveryProviderType` and `SUPPORTED_DELIVERY_PROVIDER_TYPES` (`src/integrations/delivery/types.ts`) include `'splunk_hec'`.
  - Direct raw-URL enqueueing via `DeliveryEngine.enqueue({ providerType: 'splunk_hec', ... })` is explicitly rejected (`unsupported_provider`, HTTP 400) so plaintext HEC tokens and arbitrary URLs can never bypass `ProviderSecretVault` or `splunk_integrations`.
  - Splunk deliveries enter the existing Stage 8O-A queue solely through `DeliveryEngine.enqueueForProvider()` using the non-secret logical destination `splunk-hec://<integrationId>`.
  - `createOperationalRuntime()` (`src/ops/index.ts`) instantiates and registers `SplunkHecProvider` onto the single shared `DeliveryEngine` alongside `GenericHttpsWebhookProvider` and `SlackIncomingWebhookProvider`. No parallel queue, worker, retry scheduler, or credential vault was created.

---

## 2. HEC Request Construction

`SplunkHecProvider.deliver()` parses the persisted Stage 8O-A `NormalizedEventEnvelope`, validates `eventTimestamp`, and builds the canonical Phase B HEC event envelope via `normalizeSoVaEyeEventForSplunk()`:

- **Envelope Fields:**
  - `time`: Numeric Unix epoch timestamp in **seconds** (millisecond precision, guarded against accidental epoch-millisecond values `> 9_999_999_999`).
  - `host`: Included only when explicitly configured (`host_override`) and valid; omitted otherwise.
  - `source`: Validated `default_source` (defaults to `'sovaeye'`).
  - `sourcetype`: Stable Phase B event sourcetype (`sovaeye:security:finding`, `sovaeye:security:assessment`, `sovaeye:security:infrastructure`, `sovaeye:security:delivery`).
  - `index`: Included only when explicitly configured (`target_index`) and valid; omitted otherwise.
  - `event`: Canonical normalized SoVaEye event object with prototype-pollution rejection and recursive secret scrubbing.
- **Size & Isolation Controls:**
  - Enforces the 64 KB (`65,536` bytes) normalized payload limit before outbound transmission.
  - Transport-controlled fields (`hecEndpointUrl`, `destinationScope`, `hecToken`, `integrationId`, `deliveryId`, `idempotencyKey`, `targetIndex`, `defaultSource`, `hostOverride`) are sourced strictly from SQLite configuration and `DeliveryProviderRequest` metadata—event payload data cannot override them.
- **Configuration Mode (`useACK=0`):**
  - Phase C supports `useACK=0` only and never sends `X-Splunk-Request-Channel`.
  - Records with `indexer_ack_enabled = 1` are rejected permanently (`invalid_destination`).

---

## 3. Credential Retrieval and Protection

- **Lazy Decryption:** `SplunkHecProvider.deliver()` validates the logical destination format, database record existence, enabled state, `useACK=0`, server-side network policy, and normalized payload **before** calling `decryptHecToken(integrationId)`.
- **Vault Binding:** `SqliteSplunkCredentialResolver.decryptHecToken()` uses the existing AES-256-GCM `ProviderSecretVault` with per-integration AAD (`splunk_integration:<id>:hec_token`).
- **Header-Only Authentication:** The decrypted HEC token is validated for printable ASCII characters (preventing header injection) and sent exclusively in `Authorization: Splunk <token>`.
- **Zero Secret Leakage:**
  - Plaintext HEC tokens never enter URLs, query strings, `webhook_deliveries`, `webhook_delivery_attempts`, `audit_events`, or `DeliveryProviderResult`.
  - If an outbound serialized body ever contains the active HEC token string, it is re-normalized with `knownSecretsToScrub: [hecToken]`.
  - All provider error messages pass through `scrubSplunkSecrets(..., hecToken)` backed by `redactSecretString()`.

---

## 4. Secure HTTP Transport

Every outbound HEC request executes exclusively through Stage 7C `safeHttpRequest` (`src/network/safeHttpClient.ts`). Native `fetch`, Axios, raw sockets, and direct `http`/`https` calls are never used by the provider:

- **HTTPS Only & Strict TLS:** `https://` only with `rejectUnauthorized: true`, hostname SNI verification, and no TLS bypass or insecure fallback.
- **No Redirects:** `followRedirects: false`, `maxRedirects: 0`, `allowProtocolDowngrade: false`, and any 3xx HTTP status is classified as non-retryable `redirect_rejected`.
- **Server-Side Policy Only:** `loadSplunkTrustedNetworkPolicy(env)` reads `SOVAEYE_SPLUNK_ALLOWED_HOSTS`, `SOVAEYE_SPLUNK_ALLOWED_INTERNAL_HOSTS`, and `SOVAEYE_SPLUNK_ALLOWED_PRIVATE_CIDRS` from trusted server environment variables on every attempt. Payload fields never influence network policy.
- **Scoped Private-Network Separation:**
  - `public_https` integrations always pass `privateNetworkPolicy: undefined` and can never resolve to private RFC1918 addresses.
  - `approved_internal_https` integrations pass a `ScopedPrivateNetworkPolicy` only when both the DB record and current server policy classify the host as approved internal with explicit RFC1918 IPv4 CIDRs.
  - Loopback, link-local, cloud metadata, unapproved private ranges, and private IPv6 ULA remain unconditionally blocked.
  - DNS A/AAAA validation, IP pinning, and socket peer IP verification remain active on every request.

---

## 5. Error Classification and Retry Behavior

`SplunkHecProvider` maps transport and HEC outcomes onto the existing Stage 8O-A `DeliveryFailureCategory` and `DeliveryRetryPolicy` without introducing internal retry loops:

| Condition | Failure Category | Retryable (Stage 8O-A Policy) | Notes |
| --- | --- | --- | --- |
| Network timeout / HTTP 408 | `network_timeout` / `http_408` | Yes | Exponential backoff with jitter; escalates to `dead_letter` at `maxAttempts`. |
| DNS resolution failure | `dns_failure` | Yes | Transient DNS retry. |
| Connection refused / failed | `connection_refused` / `connection_failed` | Yes | Transient socket/concurrency retry. |
| HTTP 429 Too Many Requests | `http_429` | Yes | Parses `Retry-After` (delta-seconds or HTTP-date), clamped by `DeliveryRetryPolicy.maxBackoffMs`. |
| HTTP 5xx / HEC code 8 or 9 | `http_5xx` | Yes | Parses `Retry-After` when present (e.g., HTTP 503 Server Busy). |
| TLS certificate validation error | `tls_validation_failed` | No (`permanently_failed`) | Strict TLS failure is never retried blindly. |
| SSRF / host / CIDR / IPv6 ULA / scope policy rejection | `ssrf_policy_rejected` | No (`permanently_failed`) | Fail-closed security boundary. |
| HTTP 3xx redirect | `redirect_rejected` | No (`permanently_failed`) | Redirects disabled. |
| HTTP 401 / HEC code 2, 3, 4 | `http_401` | No (`permanently_failed`) | Invalid or missing HEC token. |
| HTTP 403 / HEC code 1, 16 | `http_403` | No (`permanently_failed`) | Token disabled or forbidden. |
| HTTP 400 / malformed HEC JSON / non-zero config HEC codes (5–7, 10–15) | `http_400` | No (`permanently_failed`) | Invalid request, index, or non-HEC response. |
| HTTP 404 / HTTP 413 / other 4xx | `http_4xx` | No (`permanently_failed`) | Invalid endpoint or oversized payload. |
| Invalid logical destination, missing config, `useACK=1`, undecryptable vault credential | `invalid_destination` | No (`permanently_failed`) | Permanent configuration/credential error. |
| Invalid JSON, malformed timestamp, >64 KB payload | `invalid_payload` | No (`permanently_failed`) | Permanent payload error. |
| Disabled integration or worker abort | `worker_cancelled` | No (`cancelled`) | Halts cleanly without retry. |

---

## 6. HEC Acceptance Semantics & At-Least-Once Delivery Limitation

- **HEC Acceptance (`useACK=0`):** HTTP `200` with valid JSON containing integer `"code": 0` confirms only that the remote Splunk HEC endpoint accepted the event payload. It does **not** guarantee that the event has been indexed, committed to disk, or made searchable in Splunk.
- **At-Least-Once Delivery:** SoVaEye reuses the Stage 8O-A persistent queue and `idempotency_key` deduplication for queue insertion. Exactly-once remote ingestion is **not** claimed. If a network timeout or socket drop occurs after Splunk HEC accepts an event but before SoVaEye receives the HTTP 200 response, a subsequent retry can deliver a duplicate event. SoVaEye does not claim Splunk-side deduplication.

---

## 7. Test Coverage

Automated verification is implemented in `src/integrations/splunk/stage8oc.provider.test.ts` using controlled local fixtures, in-memory SQLite, `ProviderSecretVault`, a local self-signed OpenSSL HTTPS server, and mocked DNS/pinned transports routed through Stage 7C `safeHttpRequest` (zero live external Splunk calls):

- HEC envelope structure, Unix seconds timestamp, optional `host`/`index`, stable sourcetypes, `useACK=0`, and transport-field isolation.
- `Authorization: Splunk <token>` header format and verified token absence from URL, body, queue rows, attempt history, audit logs, and error strings.
- Lazy `ProviderSecretVault` decryption, wrong key, and tampered GCM auth tag failures.
- Public HTTPS, approved internal RFC1918 HTTPS, and blocked private/loopback/metadata/IPv6-ULA/out-of-CIDR/unlisted hosts.
- Real self-signed TLS certificate rejection via `defaultPinnedTransport` and HTTP 302 redirect rejection.
- Independent HTTP + HEC JSON response validation (`200+code:0`, `200+non-zero`, malformed JSON, missing `code`, `400`, `401`, `403`, `404`, `408`, `429+Retry-After`, `500`/`503+Retry-After` retry and `dead_letter`).
- Timeout, connection refused/failed, DNS failure, and secret scrubbing in error diagnostics.
- Invalid destination, unknown ID, disabled integration, raw `enqueue()` guard, malformed timestamp, >64 KB payload, and idempotency deduplication.
- Co-registered runtime verification proving Generic HTTPS Webhook and Slack Incoming Webhook continue functioning without private-policy bleed.

---

## 8. Explicitly Unverified Capabilities (Deferred / Out of Scope for Phase C)

- Live connectivity against a real Splunk Cloud or on-premises Splunk Enterprise HEC deployment.
- Splunk administration REST API routes, operator GUI/dashboard screens, and connection test endpoints (deferred to Phase D+).
- Operational event fan-out and automatic subscription routing into Splunk HEC (deferred to Phase D+).
- Splunk Common Information Model (CIM) field mapping and Splunk Enterprise Security (ES) Notable Event creation.
- Splunk HEC indexer acknowledgment (`useACK=1` / `/services/collector/ack`) polling.
