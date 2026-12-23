# SoVaEye — Stage 8N.1 AI Provider Architecture

**Product:** SoVaEye  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Stage:** 8N.1 — AI Provider Management & Enterprise Administration  
**Operational Classification:** `Pilot-Ready` (Single-Operator, Single-Node SQLite WAL)

---

## 1. Architectural Overview

Stage 8N.1 introduces a centralized, operator-authenticated **AI Provider Management** subsystem (`src/ai/`) backed by SQLite schema Migration v3 (`ai_providers` table) and surfaced inside the **Enterprise Administration** workspace (`Administration` → `AI Providers`).

The architecture strictly separates provider metadata, authenticated encryption, outbound SSRF/TLS network validation, CRUD/lifecycle governance, and UI presentation:

| Module | Responsibility |
| --- | --- |
| `src/ai/providerCatalog.ts` | Authoritative static metadata definitions (`AI_PROVIDER_DEFINITIONS`, `MANAGED_AI_PROVIDER_TYPES`) for all 5 supported provider adapters (`openai`, `anthropic`, `xai`, `gemini`, `ollama`). Contains zero API keys or execution logic. |
| `src/ai/secretVault.ts` | Server-side AES-256-GCM authenticated encryption vault (`ProviderSecretVault`, `SecretVaultError`, `buildMaskedSecretHint`). Reads 32-byte key material exclusively from `SOVAEYE_PROVIDER_SECRET_KEY` (plus optional `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` for zero-downtime key rotation). |
| `src/ai/providerClient.ts` | Strict URL/SSRF/TLS validation (`validateProviderBaseUrl`) and lightweight authenticated connectivity + model-discovery probes (`testAiProviderConnectivity`) reusing `safeHttpRequest` and `classifyIpAddress` from `src/network/safeHttpClient.ts`. |
| `src/ai/providerService.ts` | Persistent provider lifecycle manager (`AiProviderService`, `ProviderValidationError`) implementing CRUD, encrypted credential storage, default-provider guards, draft connectivity testing, model discovery caching, master key rotation, and append-only audit logging. |
| `src/ai/index.ts` | Barrel export unifying all Stage 8N.1 AI provider interfaces and services. |
| `src/ops/database.ts` | SQLite Migration v3 (`v3_ai_providers_schema`) adding the `ai_providers` table and indices without altering existing v1/v2 operational tables. |
| `server.ts` | Operator-authenticated REST endpoints under `/api/ai-providers/*` enforcing `requireInfrastructureOperator` (HTTP `401` when unauthenticated). |
| `src/components/admin/AiProvidersTab.tsx` | Full GUI management workflow for configuring, testing, inspecting, rotating, enabling/disabling, defaulting, and deleting multiple simultaneous providers. |

---

## 2. Supported AI Provider Matrix

| Provider ID | Display Name | Auth Mechanism | Default Endpoint | Lightweight Connectivity Probe | API Key Required | Model Discovery | Local Policy |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `openai` | OpenAI | `Authorization: Bearer <API_KEY>` | `https://api.openai.com` | `GET /v1/models` | Yes | Yes (`data[].id`) | Cloud HTTPS only |
| `anthropic` | Anthropic Claude | `x-api-key: <API_KEY>` + `anthropic-version: 2023-06-01` | `https://api.anthropic.com` | `GET /v1/models` | Yes | Yes (`data[].id`) | Cloud HTTPS only |
| `xai` | xAI Grok | `Authorization: Bearer <API_KEY>` | `https://api.x.ai` | `GET /v1/models` | Yes | Yes (`data[].id`) | Cloud HTTPS only |
| `gemini` | Google Gemini | `x-goog-api-key: <API_KEY>` (header-only, never query string) | `https://generativelanguage.googleapis.com` | `GET /v1beta/models` | Yes | Yes (`models[].name`) | Cloud HTTPS only |
| `ollama` | Ollama (Local) | Optional `Authorization: Bearer <TOKEN>` | `http://127.0.0.1:11434` | `GET /api/tags` | No | Yes (`models[].name`) | Loopback by default; RFC1918 LAN only via `SOVAEYE_ALLOW_LAN_OLLAMA=true` |

---

## 3. Outbound Network Security & SSRF Enforcement

- **Cloud Providers (`openai`, `anthropic`, `xai`, `gemini`):**
  - Strictly require `https://` with valid TLS certificate verification (`rejectUnauthorized: true`).
  - Strictly forbid IP literals, embedded URL credentials (`user:pass@host`), query strings, URL fragments, cloud metadata hosts (`169.254.169.254`, `metadata.google.internal`, `0.0.0.0`, `::`), and unauthorized domains.
  - Only permit each provider's authoritative default domain unless an administrator explicitly whitelists an enterprise HTTPS gateway via `SOVAEYE_ALLOWED_AI_PROVIDER_HOSTS`.
  - All outbound cloud requests execute through `safeHttpRequest` (`src/network/safeHttpClient.ts`) with DNS IP pinning and private/loopback/metadata IP blocking.
- **Local Provider (`ollama`):**
  - Narrowly scoped exception limited exclusively to `providerType === 'ollama'`.
  - Defaults to loopback destinations (`127.0.0.1`, `localhost`, `::1`).
  - Non-loopback private RFC1918 IPv4 endpoints (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) are blocked by default and allowed only when `SOVAEYE_ALLOW_LAN_OLLAMA=true` is configured on the server (`classifyIpAddress(host).reason === 'private_rfc1918'`).
  - Cloud metadata (`169.254.0.0/16`), unspecified (`0.0.0.0`), and arbitrary public internet destinations are **always** rejected even when LAN Ollama is enabled.

---

## 4. Connectivity Verification Semantics (10 Status States & 5 Checks)

Connectivity tests perform real, bounded, read-only HTTP/HTTPS requests (2–60 s timeout, 256 KB response cap) and return 5 explicit verification checks (`configurationValid`, `providerReachable`, `authenticationSuccessful`, `modelAvailable`, `testSuccessful`) plus 10 distinct health statuses:

- `untested` — Saved configuration not yet verified.
- `test_successful` — Reachable, authenticated, and configured model found in discovered catalog.
- `model_unavailable` — Authenticated cleanly, but configured model ID was not found in provider catalog.
- `invalid_credentials` — HTTP `401` / `403` authentication or permission failure.
- `rate_limited` — HTTP `429` rate limit or quota exceeded.
- `provider_unavailable` — HTTP `5xx` upstream failure.
- `unsupported_endpoint` — HTTP `404` / `405` or non-allowlisted endpoint host.
- `timeout` — Request exceeded configured timeout window.
- `config_invalid` — Missing required API key, invalid URL, or decryption failure.
- `connection_failed` — DNS, TCP, TLS certificate validation failure, or malformed JSON response.

---

## 5. Multi-Provider & Default Governance Rules

- Multiple providers (including multiple entries of the same vendor with different endpoints/models) can be stored and tested simultaneously.
- At most one provider can be marked `isDefault: true` (enforced atomically inside SQLite transactions).
- **Default Safety Guards (HTTP `409`):**
  - A disabled provider cannot be set as default (`DISABLED_PROVIDER_CANNOT_BE_DEFAULT`).
  - A provider whose last connectivity test failed cannot be set as default (`FAILED_PROVIDER_CANNOT_BE_DEFAULT`).
  - Disabling the current default provider automatically clears its `is_default` flag.

---

## 6. REST API Inventory (All Operator-Authenticated)

All routes return HTTP `401` without a valid in-memory operator Bearer token:

- `GET /api/ai-providers/catalog` — Static provider catalog definitions and vault status.
- `GET /api/ai-providers` — List sanitized provider views, summary KPIs, vault status, and catalog.
- `GET /api/ai-providers/:id` — Retrieve single sanitized provider view.
- `POST /api/ai-providers` — Validate, encrypt key via AES-256-GCM (fail-closed `503` if key missing), and create provider.
- `PUT /api/ai-providers/:id` — Update metadata, replace encrypted key, or explicitly clear stored key.
- `DELETE /api/ai-providers/:id` — Delete provider record and emit audit entry.
- `POST /api/ai-providers/:id/enabled` — Enable or disable provider (clears default if disabled).
- `POST /api/ai-providers/:id/default` — Promote enabled, non-failed provider to active default.
- `POST /api/ai-providers/:id/test` — Run live authenticated connectivity + model probe and persist result.
- `POST /api/ai-providers/:id/refresh-models` — Re-run live model catalog discovery and refresh cached model list.
- `POST /api/ai-providers/test-draft` — Test unsaved Add/Edit modal configuration without persisting secrets to SQLite.
- `POST /api/ai-providers/rotate-keys` — Re-encrypt stored provider credentials from `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` to `SOVAEYE_PROVIDER_SECRET_KEY`.
