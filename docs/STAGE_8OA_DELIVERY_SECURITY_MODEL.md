# SoVaEye — Stage 8O-A: Enterprise Webhook Delivery Security Model

**Product:** SoVaEye  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage:** Stage 8O-A — Enterprise Webhook Delivery Engine  
**Operational Classification:** `Pilot-Ready`

---

## 1. Security Posture Summary

The SoVaEye Webhook Delivery Engine is engineered with a **fail-closed, defense-in-depth** security posture across five layers:

1. **Destination Policy & SSRF Prevention** (`DeliveryEndpointSecurity`)
2. **IP-Pinned Outbound Transport & Strict TLS** (Stage 7C `safeHttpRequest`)
3. **Payload Structural Safety & Recursive Secret Redaction** (`DeliveryPayloadValidator`)
4. **Authenticated Control Plane & Secret-Free Auditing** (`OperatorAuthService`, `DeliveryAuditService`)
5. **Browser & Storage Security Hygiene** (`WebhookDeliveryTab.tsx`, `OperatorAuthContext.tsx`)

---

## 2. Fail-Closed Destination Policy & SSRF Prevention

Every destination URL is validated **twice** — once at enqueue time (`DeliveryEngine.enqueue`) and again immediately before each outbound network attempt (`GenericHttpsWebhookProvider.deliver`) so allowlist revocations take effect immediately even for previously queued rows.

### Enforced Destination Invariants (`src/integrations/delivery/deliveryEndpointSecurity.ts`)

| Control | Enforcement | Error / Status |
| --- | --- | --- |
| **HTTPS Only** | Rejects `http:`, `file:`, `ftp:`, `javascript:`, and any non-`https:` scheme. | HTTP `400` `DELIVERY_HTTPS_REQUIRED` (`ssrf_policy_rejected`) |
| **Max Length & Control Chars** | Rejects URLs `> 2048` characters or containing `\r`, `\n`, or `\0`. | HTTP `400` `DELIVERY_INVALID_DESTINATION` |
| **No Embedded Credentials** | Rejects URLs containing `username` or `password` (`https://user:pass@...`). | HTTP `400` `DELIVERY_EMBEDDED_CREDENTIALS_FORBIDDEN` |
| **No URL Fragments** | Rejects URLs containing `#fragment`. | HTTP `400` `DELIVERY_FRAGMENT_FORBIDDEN` |
| **No Raw IP Literals** | Rejects all IPv4 and IPv6 literals (`net.isIP(hostname) !== 0`), including loopback (`127.0.0.1`, `::1`), private RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local/cloud metadata (`169.254.169.254`, `fe80::/10`), and raw public IPs. | HTTP `403` `DELIVERY_SSRF_BLOCKED` (`ssrf_policy_rejected`) |
| **Prohibited Internal Hostnames** | Explicitly blocks `localhost`, `localhost.localdomain`, `ip6-localhost`, `ip6-loopback`, `metadata`, `metadata.goog`, `metadata.google.internal`, `metadata.azure.internal`, `instance-data`, `instance-data.ec2.internal`, suffixes `.localhost`, `.local`, `.localdomain`, `.internal`, `.arpa`, `.home.arpa`, and all single-label hostnames (e.g., `redis`, `intranet`). | HTTP `403` `DELIVERY_SSRF_BLOCKED` (`ssrf_policy_rejected`) |
| **Secret-Bearing Query Param Rejection** | Rejects query parameter names matching `api_key`, `apikey`, `token`, `access_token`, `secret`, `password`, `passwd`, `auth`, `authorization`, `signature`, `sig`, `credential`, `bearer`, `private_key` so secrets are never persisted in SQLite. | HTTP `400` `DELIVERY_CREDENTIAL_IN_URL_FORBIDDEN` |
| **Fail-Closed Host Allowlist** | When `SOVAEYE_DELIVERY_ALLOWED_HOSTS` is empty or unset, **all** destinations are rejected. Supports exact hostnames (`hooks.example.com`) and explicit subdomain suffixes (`.example.com`, matching `hooks.example.com` but NOT `evil-example.com` or bare `example.com`). | HTTP `403` `DELIVERY_HOST_NOT_ALLOWLISTED` (`ssrf_policy_rejected`) |
| **Sanitized Display Reference** | Generates `destinationRef = https://<host>[:port]<path>` stripping all query strings for UI tables, detail drawers, and audit metadata. | Persisted alongside canonical URL |

---

## 3. IP-Pinned Transport, DNS Rebinding Protection & Strict TLS

`GenericHttpsWebhookProvider` never invokes raw `fetch`, `http.request`, or `https.request`. Every outbound request executes exclusively through Stage 7C **`safeHttpRequest`** (`src/network/safeHttpClient.ts`) with locked options:

- **Zero-TOCTOU IP Pinning & DNS Rebinding Protection:** `safeHttpRequest` resolves DNS records prior to socket creation, validates **every** resolved IPv4/IPv6 address against `classifyIpAddress()` (blocking loopback, private RFC1918, CGNAT `100.64.0.0/10`, link-local/metadata `169.254.0.0/16`, multicast, unspecified, and IPv4-mapped IPv6 bypasses), and pins the TCP socket directly to the verified public IP while preserving the validated hostname for TLS SNI and the `Host` header. A second DNS lookup during connection cannot rebind to an internal IP.
- **Strict TLS Verification (`rejectUnauthorized: true`):** Certificate trust validation and hostname verification are hardcoded on (`tlsVerifyEnabled: true`) and cannot be disabled by environment variables or API inputs. Self-signed certificates (`SELF_SIGNED_CERT_IN_CHAIN`), untrusted roots (`UNABLE_TO_VERIFY_LEAF_SIGNATURE`), expired/not-yet-valid certs, and hostname mismatches are rejected immediately as non-retryable `tls_validation_failed`.
- **Redirects Strictly Disabled:** `followRedirects: false`, `maxRedirects: 0`, and `allowProtocolDowngrade: false`. Any HTTP `3xx` response is classified as non-retryable `redirect_rejected` to prevent open-redirect SSRF or HTTPS→HTTP downgrade attacks.
- **Bounded Network I/O:** Both `timeoutMs` (`500..30000` ms, default `10000` ms) and `maxResponseBytes` (`1024..65536` bytes, default `32768` bytes, `truncateOnLimit: false`) are strictly enforced; oversized responses fail non-retryably as `response_too_large`.
- **No Credential Transmission in Stage 8O-A:** Outbound headers are restricted to `Content-Type`, `Accept`, `User-Agent: SoVaEye-WebhookEngine/1.0.0`, `X-SoVaEye-Delivery-Id`, `X-SoVaEye-Event-Id`, `X-SoVaEye-Event-Type`, `X-SoVaEye-Schema-Version`, `X-SoVaEye-Attempt`, and optional `X-SoVaEye-Idempotency-Key`. No `Authorization` header or secret material is transmitted.

---

## 4. Payload Validation & Recursive Secret Redaction

Before a delivery row is inserted into SQLite (`src/integrations/delivery/deliveryPayloadValidator.ts`), the entire event envelope undergoes strict structural validation and scrubbing:

- **Envelope Schema Enforcement:** Validates `eventType` (`/^[a-zA-Z0-9][a-zA-Z0-9._:-]{1,127}$/`), `eventId` (`<= 128` safe chars or auto-generated `evt_<32 hex>`), ISO-8601 `eventTimestamp`, optional `severity` (`critical|high|medium|low|info`), and plain-object `data` / `metadata`.
- **Prototype-Pollution Prevention:** Inspects keys via `Object.getOwnPropertyNames(value)` (catching parsed JSON `"__proto__"` keys) and rejects `__proto__`, `constructor`, and `prototype` with HTTP `400` `DELIVERY_PAYLOAD_PROTOTYPE_POLLUTION`.
- **Structural DoS & Non-JSON Guards:** Enforces maximum nesting depth (`12`), maximum JSON node count (`500`), maximum string length (`8192` chars with truncation marker), maximum UTF-8 byte size (`<= maxPayloadBytes`, max `64 KB`), circular-reference detection via `WeakSet`, and rejects `NaN`, `Infinity`, `undefined`, sparse arrays, functions, symbols, `BigInt`, and non-plain objects.
- **Recursive Secret Redaction:**
  - Any object property matching `SENSITIVE_FIELD_NAME_PATTERN` (`password`, `passphrase`, `passcode`, `secret`, `token`, `api_key`, `apikey`, `auth`, `authorization`, `credential`, `private_key`, `bearer`, `cookie`, `session_id`, `client_secret`, `signing_key`, `webhook_secret`, `access_key`, `refresh_token`, `x-api-key`, `set-cookie`) is replaced with `"[REDACTED]"` before persistence or dispatch.
  - Every string value is scrubbed through both `redactSecretString()` (credential/key/PEM patterns) and `redactSecretsInString()` (spec/token patterns).
- **Integrity Digest:** Stores `payload_sha256` alongside the redacted serialized `payload_json`.

---

## 5. Authentication, Authorization & Audit Security

- **Operator Authentication Required:** All 7 `/api/integrations/deliveries*`, `/api/integrations/delivery-stats`, and `/api/integrations/delivery-health` endpoints enforce `requireInfrastructureOperator(req, res)` using SoVaEye's existing single-operator salted `scrypt` + SHA-256-hashed bearer session architecture (`OperatorAuthService`). Unauthenticated or invalid requests receive HTTP `401`.
- **In-Memory Browser Sessions Only:** The frontend (`OperatorAuthContext` + `WebhookDeliveryTab`) keeps operator bearer tokens strictly in React memory; zero bearer tokens, operator passcodes, or webhook secrets are stored in `localStorage` or `sessionStorage`.
- **Secret-Free Operational Auditing:** `DeliveryAuditService` records 8 action types (`delivery.created`, `delivery.started`, `delivery.succeeded`, `delivery.failed`, `delivery.retried`, `delivery.cancelled`, `delivery.dead_lettered`, `delivery.config_updated`) containing only non-sensitive metadata (`deliveryId`, `providerType`, `destinationHost`, `destinationRef`, `eventId`, `eventType`, `payloadBytes`, `payloadSha256`, `idempotencyKeyPresent`, `httpStatus`, `durationMs`, `failureCategory`, `nextStatus`). It never logs raw payloads, query parameters, or credentials.

---

## 6. Explicit Security Limitations (`Pilot-Ready`)

Consistent with SoVaEye's `Pilot-Ready` classification, the following limitations are documented honestly and must be addressed before `Production-Ready` promotion:

1. **Single-Operator Access Model:** All authenticated operators share a single-operator administrative privilege tier; granular multi-user RBAC, SSO/OIDC/SAML, and dual-control approval for allowlist changes are not implemented.
2. **Environment-Managed Allowlist:** `SOVAEYE_DELIVERY_ALLOWED_HOSTS` is configured at server startup via environment variables rather than an external policy service or signed control plane.
3. **No Webhook Receiver Authentication / HMAC Signing Yet:** Stage 8O-A intentionally omits outbound `Authorization` headers, HMAC request signing secrets, and mutual TLS (mTLS) client certificates; receivers cannot yet cryptographically verify SoVaEye request authenticity beyond network/TLS controls.
4. **Single-Node SQLite Queue:** Queue persistence and worker claiming operate within a single SoVaEye instance backed by local SQLite WAL; multi-node active-active high availability is not supported.
5. **No External Network Validation in Build Environment:** Real third-party production webhook endpoints (Slack, Splunk HEC, Microsoft Sentinel, or external customer receivers) have not been tested from this isolated environment.
