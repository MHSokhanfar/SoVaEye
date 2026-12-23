# SoVaEye — Stage E3-D4
## Administration UX Consolidation & Complete AI Provider Management

**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage:** E3-D4 (Authorized)  
**Baseline Prior to E3-D4:** Stage E3-D3 complete (494/494 tests across 72 suites, SQLite schema v11, 62 Stage 8P IAM permissions, clean `tsc --noEmit` & production build)  

---

## 1. Pre-Implementation Discovery: Current-State Architecture & Duplication Audit

Before modifying application code, a full inspection of the navigation shell, frontend workspaces, backend routes, and AI provider subsystem identified the following structural duplications and functional gaps.

### 1.1 Duplicated Navigation & Management Surfaces (Before E3-D4)

| Capability | Administration (`AdministrationView.tsx`) | Integrations & CLI Tooling (`IntegrationsView.tsx`) | Duplication / Defect Impact |
|---|---|---|---|
| **Splunk HEC & CIM Profiles** | `splunk_hec` tab → `<SplunkIntegrationTab />` | `splunk` tab → `<SplunkIntegrationTab />` | **Exact duplicate** mounted in both top-level workspaces. |
| **Webhook Delivery Engine** | `webhook_delivery` tab → `<WebhookDeliveryTab />` | `deliveries` tab → `<WebhookDeliveryTab />` | **Exact duplicate** mounted in both top-level workspaces. |
| **Integration Status Matrix** | `integrations_admin` tab → `<IntegrationsAdminTab />` (`/api/admin/integrations`) | `catalog` tab → Hardcoded static "Enterprise Integration Readiness Matrix" | **Two conflicting status views**: one dynamic, one hardcoded/stale; neither reflected Splunk ES REST distinctly. |
| **AI Provider Configuration** | `ai_providers` tab → `<AiProvidersTab />` (AES-256-GCM SecretVault, CRUD, tests) | `catalog` tab → Static `AI_PROVIDER_CATALOG` grid toggling client-side `selectedProvider` | Confusing split: selecting a card in Integrations did not configure server credentials or runtime execution. |
| **Slack Incoming Webhooks** | Not configurable (only listed as status row) | `slack` tab → `<SlackIntegrationTab />` | Split between status in Administration and configuration in Integrations. |
| **Splunk ES REST API (Stages E3-B/C/D2/D3)** | Not represented in status inventory | Not represented in status inventory | Implemented at `/api/integrations/splunk-es` with 7 granular `splunk_es.*` permissions, strictly separate from Splunk HEC, yet invisible in integration inventory. |

### 1.2 AI Provider Subsystem Gaps (Before E3-D4)

Inspection of `src/ai/providerCatalog.ts`, `src/ai/providerClient.ts`, `src/ai/providerService.ts`, `src/ai/secretVault.ts`, `server.ts`, and `src/components/admin/AiProvidersTab.tsx` revealed:

1. **No Runtime Configuration Consumption (`POST /api/ai/analyze`):**
   - `server.ts` (`POST /api/ai/analyze`) hardcoded `process.env.GEMINI_API_KEY` and `gemini-4-hydrogen` via `@google/genai`, completely bypassing `AiProviderService`.
   - Configuring OpenAI, Anthropic, xAI/Grok, Google Gemini, or Ollama in Administration → AI Providers had zero effect on SoVaEye's runtime report summarization endpoint.
2. **Missing Runtime Resolution & Diagnostics API:**
   - `AiProviderService` lacked a server-side runtime resolver, multi-provider completion adapter, and comprehensive diagnostics endpoint (`GET /api/ai-providers/diagnostics`) showing active runtime resolution, SecretVault posture, outbound SSRF/LAN network policy, and per-provider coverage across all 5 vendors.
3. **Deprecated Gemini Model Suggestion:**
   - `providerCatalog.ts` still listed deprecated `gemini-2.0-flash` in `gemini.suggestedModels`.
4. **Incomplete UI RBAC Gating & Diagnostics UX:**
   - `AiProvidersTab.tsx` did not gate write/test/rotate controls on `hasPermission('ai_providers.manage')`, showing active mutation buttons to read-only `ai_providers.view` users.
   - `AiProvidersTab.tsx` lacked a live Runtime Consumption & Security Policy diagnostics view, provider-type coverage quick-launch, and clean hairline dashboard layout without nested card sandwiches or static metadata pills.

---

## 2. Target Authoritative Information Architecture (Zero Duplication)

Stage E3-D4 establishes **one authoritative configuration location** for every integration and governance control while preserving backward compatibility and strict architectural separation between Splunk HEC and Splunk ES REST.

### 2.1 Authoritative Workspace Ownership Map

| Domain / Integration | Authoritative Workspace | Authoritative Tab | Backend API Boundary |
|---|---|---|---|
| **Users, Roles, Sessions** | `Administration` | `Users`, `Roles & Permissions`, `Sessions` | `/api/iam/*`, `/api/admin/sessions` |
| **AI Providers (OpenAI, Anthropic, xAI/Grok, Google Gemini, Ollama)** | `Administration` | `AI Providers` | `/api/ai-providers/*` + runtime `POST /api/ai/analyze` |
| **Platform Config, System Ops, Backups, Audit Governance** | `Administration` | `Platform Config`, `System Operations`, `Backup & Recovery`, `Audit & Governance` | `/api/admin/*`, `/api/ops/*`, `/api/audit/*` |
| **Integration Status Inventory** | `Integrations` | `Integration Status` | `GET /api/admin/integrations` (live unified status with contextual deep-links) |
| **Slack Incoming Webhooks** | `Integrations` | `Slack Webhooks` | `/api/integrations/slack/*` |
| **Splunk HEC & CIM Profiles** | `Integrations` | `Splunk HEC` | `/api/integrations/splunk/*` (strictly independent of Splunk ES REST) |
| **Splunk ES REST (ES 7.x / 8.x, On-Prem & Cloud)** | `Integrations` (Status & API boundary) | Reported distinctly in `Integration Status` | `/api/integrations/splunk-es/*` (NEVER merged with Splunk HEC; Stage E3-B/C/D2/D3 boundary preserved) |
| **Generic HTTPS Webhook Delivery Engine** | `Integrations` | `Webhook Delivery` | `/api/integrations/deliveries/*` |
| **Python CLI & Source Distribution + CLI YAML Target** | `Integrations` | `Python CLI & Source` | `/api/source/*` |

### 2.2 Explicit Non-Merge Guarantee: Splunk HEC vs. Splunk ES REST

- **Splunk HEC** (`src/integrations/splunk/` — `/api/integrations/splunk/*`, `splunk.manage`, `splunk.cim_profile.manage`, `splunk_integrations` table) handles outbound HEC event ingestion and CIM 5.x mapping.
- **Splunk ES REST** (`src/integrations/splunk/es/` — `/api/integrations/splunk-es/*`, 7 `splunk_es.*` permissions, `splunk_es_integrations` table, Stage E3-B CA bundle + scoped PUT/PATCH, ES 7.x / ES 8.x dual adapters) handles Splunk Enterprise Security management/triage REST APIs.
- Stage E3-D4 **does not merge** their data models, credential vaults, routers, permissions, or UI surfaces. They appear as distinct integration entries with separate operational status and boundaries.

---

## 3. Complete AI Provider Architecture (All 5 Providers)

### 3.1 Supported Providers

1. **OpenAI** — HTTPS `Authorization: Bearer <API_KEY>`, `GET /v1/models` probe, `POST /v1/chat/completions` JSON runtime execution.
2. **Anthropic Claude** — HTTPS `x-api-key` + `anthropic-version: 2023-06-01`, `GET /v1/models` probe, `POST /v1/messages` runtime execution.
3. **xAI / Grok** — HTTPS `Authorization: Bearer <API_KEY>`, `GET /v1/models` probe, `POST /v1/chat/completions` runtime execution.
4. **Google Gemini** — HTTPS `x-goog-api-key` header (never query string), `GET /v1beta/models` probe, `POST /v1beta/models/{model}:generateContent` JSON runtime execution. Curated models updated to active non-deprecated Gemini models (`gemini-2.5-flash`, `gemini-2.5-pro`, `gemini-4-hydrogen`, `gemini-4-neon`, `gemini-3.5-flash-lite`).
5. **Ollama (Local / Optional RFC1918 LAN)** — Optional Bearer auth, `GET /api/tags` probe, `POST /api/chat` (`stream: false`, `format: 'json'`) runtime execution. Loopback-only by default (`127.0.0.1`, `localhost`, `::1`); RFC1918 LAN permitted only when `SOVAEYE_ALLOW_LAN_OLLAMA=true`; cloud metadata and public internet always blocked.

### 3.2 Security & Runtime Resolution Controls

- **SecretVault (AES-256-GCM):** API keys are encrypted with random 12-byte IVs and provider-bound AAD (`sovaeye:ai_provider:v1:{id}:{type}`), fail-closed when `SOVAEYE_PROVIDER_SECRET_KEY` is absent/invalid, never stored in plaintext SQLite, never returned in API responses or audit logs, and support zero-downtime rotation via `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS`.
- **Stage 8P RBAC:**
  - Read/list/diagnostics routes require `ai_providers.view`.
  - Create/update/delete/enable/default/test/refresh-models/rotate-keys routes require `ai_providers.manage`.
  - Report AI summarization (`POST /api/ai/analyze`) requires `findings.update`.
- **Deterministic Fail-Closed Runtime Resolution (`src/ai/providerRuntime.ts`):**
  1. If an explicit `providerId` is requested, it must exist, be enabled, have valid credentials (if required), and not be in a failed health state.
  2. Otherwise, if an enabled managed default provider (`isDefault = true`) is configured in `AiProviderService`:
     - If its health status is failed (anything other than `test_successful` or `untested`), resolution fails closed (`DEFAULT_PROVIDER_UNHEALTHY`) rather than silently switching to another provider.
     - If required credentials are missing or cannot be decrypted, resolution fails closed (`PROVIDER_CREDENTIALS_UNAVAILABLE`).
     - Otherwise, SoVaEye executes strictly against that managed provider with its configured model, timeout, max output tokens, temperature, and top-p.
  3. Only when **no** managed default provider exists does runtime fall back to server-side `GEMINI_API_KEY` (`source: 'legacy_env_gemini'`) for backward compatibility.
  4. All outbound runtime requests enforce `validateProviderBaseUrl`, `rejectUnauthorized: true`, redirect blocking, bounded timeouts, bounded response sizes, and error secret redaction.

---

## 4. Implemented Files & Architectural Summary

### 4.1 Backend & Runtime Consumption
- `src/ai/providerCatalog.ts`: Added `completionEndpointDescription` and `runtimeExecutionSupported: true` across all 5 providers; updated Google Gemini curated models to active non-deprecated models (`gemini-2.5-flash`, `gemini-2.5-pro`, `gemini-4-hydrogen`, `gemini-4-neon`, `gemini-3.5-flash-lite`).
- `src/ai/providerRuntime.ts` *(new)*: Deterministic fail-closed runtime resolution (`inspectAiRuntimeResolution`, `resolveAiRuntimeExecutionTarget`), safe JSON extraction (`parseJsonFromModelText`), and 5-provider JSON completion adapter (`executeAiProviderJsonCompletion`) enforcing HTTPS/TLS, SSRF/redirect blocking, bounded response caps, and error secret redaction.
- `src/ai/providerService.ts`: Added server-internal `resolveDecryptedCredential()`, `isLoopbackTestFixtureAllowed()`, `getNetworkPolicySummary()`, and `getDiagnostics()`.
- `src/ai/index.ts`: Exported runtime resolution and execution modules.
- `server.ts`:
  - Added `GET /api/ai-providers/diagnostics` (`ai_providers.view`).
  - Enhanced `GET /api/ai-providers` to return live `diagnostics`.
  - Upgraded `POST /api/ai/analyze` (`findings.update`) to consume `resolveAiRuntimeExecutionTarget` and `executeAiProviderJsonCompletion` across OpenAI, Anthropic, xAI/Grok, Google Gemini, and Ollama with `ai_provider.runtime_analyze` audit logging (zero plaintext secrets).
  - Updated `GET /api/admin/integrations` to report live AI runtime status, independent Splunk HEC status, and a strictly separate unmerged `enterprise_splunk_es_rest_integration` entry backed by `splunkEsIntegrations.listIntegrations()`.

### 4.2 Administration & Integrations UX Consolidation + AI Provider Management UI
- `src/utils/dashboardMetrics.ts`: Added authoritative non-overlapping ownership constants (`ADMINISTRATION_AUTHORITATIVE_TABS`, `INTEGRATIONS_AUTHORITATIVE_TABS`, `AUTHORITATIVE_INTEGRATION_OWNERSHIP`) asserting zero tab overlap and separate Splunk HEC vs. Splunk ES REST API boundaries.
- `src/components/AdministrationView.tsx`: Consolidated to 8 authoritative tabs (`users`, `roles`, `sessions`, `ai_providers`, `platform_config`, `system_ops`, `backup_recovery`, `audit_governance`), removing duplicated `splunk_hec`, `webhook_delivery`, and `integrations_admin` tabs and adding a direct `Integrations & CLI` cross-link.
- `src/components/IntegrationsView.tsx`: Consolidated to 5 authoritative tabs (`overview`, `slack`, `splunk_hec`, `deliveries`, `cli_source`), replacing the stale hardcoded readiness matrix with live status inventory and isolating Python CLI YAML target selection inside `cli_source`.
- `src/components/admin/IntegrationsAdminTab.tsx`: Refactored into the live Integration Status & Architecture Inventory mounted exclusively inside `Integrations → Integration Status` with contextual deep-links and distinct Splunk HEC vs. Splunk ES REST visibility.
- `src/components/AppShell.tsx` & `src/App.tsx`: Wired `adminInitialTab` and `integrationInitialTab` deep-linking so cross-workspace actions land directly on the target authoritative tab.
- `src/components/admin/adminTypes.ts`, `src/components/admin/AiProviderDiagnosticsPanel.tsx` *(new)*, `src/components/admin/AiProviderFormModal.tsx` *(new)*, `src/components/admin/AiProvidersTab.tsx`: Delivered complete 5-provider management UI with Stage 8P RBAC gating (`ai_providers.view` read-only vs. `ai_providers.manage` full CRUD/test/rotate), write-only AES-256-GCM key replacement/clearing, curated + discovered + custom model IDs, 5-check connectivity breakdown, SecretVault posture & key rotation, and live Runtime Consumption & Security Diagnostics.

---

## 5. Verification Results & Explicit Honesty Boundary

### 5.1 Mock / Local Verification (Executed & Passing)
All automated, build, and local browser checks passed after the final code edit:

| Gate | Command / Environment | Verified Result |
|---|---|---|
| **Full Regression Test Suite** | `npx --yes tsx --test $(find src -name '*.test.ts' \| sort)` | **500 / 500 tests passing** across **72 suites** (`0` failed, `0` skipped, zero pre-existing tests removed) |
| **New Stage E3-D4 Tests** | `src/ai/stageE3d4.aiProvidersRuntime.test.ts` (5 tests) + `src/utils/dashboardMetrics.test.ts` (1 test) | Verified all 5 provider adapters over local loopback mock HTTP servers (exact auth headers & secret redaction), deterministic fail-closed runtime resolution, Stage 8P `ai_providers.view` vs. `ai_providers.manage` RBAC enforcement, and zero Administration/Integrations tab overlap |
| **TypeScript Validation** | `tsc --noEmit` (`lint_applet`) | **0 errors** |
| **Production Build** | Vite production bundle (`compile_applet`) | **Build succeeded** |
| **Live Browser — Desktop (`1440×900`)** | Headless Chromium via `playwright-cli` against `http://localhost:3000` | Verified Super Admin bootstrap & sign-in, 8 non-duplicated Administration tabs, 5 non-duplicated Integrations tabs, distinct Splunk HEC vs. Splunk ES REST inventory entries, deep-linking (`Manage AI Providers` → `Administration → AI Providers`), live Ollama provider create → connectivity probe diagnostic failure (`ECONNREFUSED`) → audited delete, and balanced single-line KPI layout. **Console: 0 errors, 0 warnings.** |
| **Live Browser — Mobile (`390×844`)** | Headless Chromium via `playwright-cli` against `http://localhost:3000` | Verified responsive reflow across `Administration → AI Providers` and `Integrations & CLI Tooling` with **`innerWidth: 390, scrollWidth: 390` (`0` horizontal overflow)**, tappable controls, and **0 console errors**. |

### 5.2 Real External Provider Verification (Explicitly NOT Executed)
- **Live external AI vendor APIs (OpenAI, Anthropic, xAI/Grok, Google Gemini)** and **external Ollama daemons** were **NOT** tested with real operator/vendor accounts or external credentials in this isolated environment.
- All 5 AI provider transport adapters, authentication headers, error handling, secret redaction, and JSON response parsers were verified strictly against **local loopback mock HTTP fixtures** in `src/ai/stageE3d4.aiProvidersRuntime.test.ts`, and local live UI probing verified fail-closed reachability diagnostics (`ECONNREFUSED` on `http://127.0.0.1:11434`).
- Real external vendor verification requires an operator to configure `SOVAEYE_PROVIDER_SECRET_KEY` (32-byte master key) and supply authorized credentials for each target vendor (or run a local/LAN Ollama instance) and execute live connectivity probes in `Administration → AI Providers`.

### 5.3 Stage Boundary Confirmation
- **Stage E3-D4 is COMPLETE.**
- **Stage E3-D5** and unrelated roadmap items have **not** been started and await Product Owner review and authorization.

