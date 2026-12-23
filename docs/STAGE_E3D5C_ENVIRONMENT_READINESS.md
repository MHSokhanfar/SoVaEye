# SoVaEye — Stage E3-D5C-ENV: Live Environment Readiness & Operator Preparation

**Stage:** E3-D5C-ENV  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Document Purpose:** Operational prerequisites, SecretVault configuration procedure, read-only preflight checklist, and live evidence collection template for the pending **Stage E3-D5C-LV** live validation.  
**Scope Notice:** Documentation and environment preparation only. No runtime code, database schemas, IAM/RBAC rules, or mutation execution gates were modified.

```text
Environment Preparation: COMPLETED
Live Splunk Validation: BLOCKED UNTIL AUTHORIZED TENANT IS AVAILABLE
Mutation Activation: NOT AUTHORIZED
Production Mutation Execution: DISABLED
Stage E3-D5D: NOT STARTED
```

---

## 1. Independent Environment Prerequisites

Splunk ES 8.x On-Premises and Splunk Cloud with Splunk ES 8.x **must be prepared and validated independently**. Readiness or successful read-only validation in one environment does **not** prove compatibility in the other.

### 1A. Splunk Enterprise Security 8.x On-Premises

| Prerequisite Area | Requirement | Notes & Current Implementation Alignment |
| --- | --- | --- |
| **Target Classification** | Dedicated authorized **non-production / staging / lab** Splunk ES 8.x instance | Production or business-critical SOC environments must not be used for initial validation. |
| **Splunk & ES Versions** | Splunk Enterprise compatible with Splunk ES `8.x` (exact `major.minor.patch` to be recorded via `/services/server/info` and `/services/apps/local`) | SoVaEye requires verified `es_8x` detection (`es8_adapter`). ES `7.x` deployments are strictly out of scope and fail closed (`422`). |
| **Network Connectivity** | Outbound TCP/HTTPS from SoVaEye server to the Splunk ES Search Head management port (typically `8089` or reverse-proxied `443`) | Configure server-side allowlists via `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`, `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` (RFC 1918 IPv4 only), and `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` (default `8089,443`). Loopback, link-local, metadata, and private IPv6 destinations are unconditionally blocked. |
| **DNS & TLS Requirements** | Resolvable FQDN (not raw blocked/metadata hostnames) with HTTPS enabled, valid SAN/CN matching the configured hostname, and strict TLS verification (`rejectUnauthorized: true`) | Stage 7C pinned-IP HTTPS enforces DNS pinning and blocks all HTTP `3xx` redirects (`SPLUNK_ES_REDIRECT_BLOCKED`). TLS verification can never be disabled. |
| **Certificate & Custom CA** | Publicly trusted CA certificate **or** enterprise internal PKI root/intermediate CA PEM bundle mounted on the SoVaEye host | For internal PKI, set server-side `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` to a regular PEM file (`1 byte–2 MB`, valid X.509 certificates only, zero private key material) and set `customCaEnabled: true` on the integration. Client-supplied CA paths/bundles are rejected (`400 SPLUNK_ES_FORBIDDEN_FIELD`). |
| **REST API Availability** | Splunk management REST API reachable (`GET /services/server/info`, `GET /services/apps/local`) with JSON output support | Must return valid structured payloads (empty HTTP `200` bodies fail closed). |
| **IP Allowlisting** | Enterprise firewall / host-based ACL permitting SoVaEye server egress IP(s) to the ES Search Head management port | No public internet exposure required when private CIDR + internal host allowlists are configured server-side. |
| **Authentication** | Dedicated non-human service account using Splunk token-based authentication (`bearer_token` → `Authorization: Bearer`, or `splunk_token` → `Authorization: Splunk`) | Username/password and session-key storage are prohibited (`400 SPLUNK_ES_FORBIDDEN_FIELD` / `SPLUNK_ES_AUTH_TYPE_UNSUPPORTED`). Token must be `16–4096` printable ASCII characters without spaces or scheme prefixes. |
| **Minimum Service-Account Permissions** | Least-privilege Splunk role permitting: (1) REST discovery (`server/info`, `apps/local`), (2) Mission Control Investigation read (`GET /investigations`, `GET /investigations/{id}`), and (3) Mission Control Investigation Notes read (`GET /investigations/{id}/notes`) | Do **not** grant Splunk `admin`, `sc_admin`, arbitrary SPL write/dispatch, or bulk/delete capabilities. Inspect effective remote write capabilities only passively during Stage E3-D5C-LV; do **not** execute state-changing calls. |
| **Required Mission Control API Access** | Mission Control app installed and enabled (`missioncontrol`), exposing Public v2 read endpoints under `/servicesNS/nobody/missioncontrol/public/v2/investigations*` | Live endpoint availability, exact investigation ID grammar, and field formats (`status`, `owner`, `urgency`, `disposition`, `sensitivity`) must be verified live and are not assumed. |
| **Environment Restrictions** | No Splunk configuration changes, no SPL ad-hoc searches outside existing read-only contracts, and no Investigation/Note modifications during validation | Rate limits enforced by SoVaEye: connection tests `6/min`, credential rotations `5/min`, operational reads `30/min`. |

---

### 1B. Splunk Cloud with Splunk ES 8.x

> **Critical Prerequisite Notice:** Do **not** assume Splunk Cloud REST API or Mission Control Public v2 availability. Splunk Cloud management REST access depends on tenant stack configuration, Admin Config Service (ACS) IP allowlisting, token permissions, and Splunk Cloud tier policies, and must be verified explicitly on an actual authorized Splunk Cloud ES 8.x stack.

| Prerequisite Area | Requirement | Notes & Current Implementation Alignment |
| --- | --- | --- |
| **Target Classification** | Dedicated authorized **non-production / staging / sandbox** Splunk Cloud stack running Splunk ES `8.x` | Must be validated separately from On-Premises. |
| **Splunk & ES Versions** | Splunk Cloud Platform with Splunk ES `8.x` detected via `/services/server/info` and `/services/apps/local` | SoVaEye assigns `es8_cloud_restricted` when Cloud deployment signals are detected; Cloud restrictions are non-bypassable. |
| **Network Connectivity** | Outbound HTTPS from SoVaEye server to the tenant's Splunk Cloud management REST endpoint (typically `https://<stack>.splunkcloud.com:8089` or tenant-approved HTTPS port) | Configure server-side `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` (e.g., exact tenant FQDN or scoped `.splunkcloud.com`) and `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` (default `8089,443`). |
| **DNS & TLS Requirements** | Public DNS resolution to Splunk Cloud management endpoint with valid public CA TLS certificate chain and exact hostname match | Strict TLS verification (`rejectUnauthorized: true`), DNS IP pinning, and zero-redirect enforcement apply identically. |
| **Certificate & Custom CA** | **Public CA trust only** (`customCaEnabled: false`) | `applySplunkCloudRestrictionsToCapabilities()` explicitly marks `custom_ca_support` as `unsupported` for Splunk Cloud deployments. |
| **REST API Availability Prerequisites** | Management-plane REST API (`8089` or Cloud-exposed REST gateway) explicitly enabled and reachable on the tenant stack | If Splunk Cloud blocks direct management REST or Mission Control Public v2 paths on the target stack, document exact HTTP status/behavior and keep Cloud marked incompatible/blocked. |
| **IP Allowlisting (ACS)** | SoVaEye egress IP/CIDR explicitly added to the Splunk Cloud **Search Head API (`search-api`) IP allowlist** via ACS / Splunk Cloud Admin | Without ACS `search-api` IP allowlisting, management REST connections will time out or be refused before authentication. |
| **Authentication** | Splunk Cloud authentication token (`bearer_token` or `splunk_token`) issued for a dedicated least-privilege service account with bounded expiration | Username/password authentication is strictly prohibited. Token lifecycle and expiry must be managed in Splunk Cloud and rotated in SoVaEye via SecretVault. |
| **Minimum Service-Account Permissions** | Least-privilege Splunk Cloud ES role with REST discovery and read-only Mission Control Investigation & Notes visibility | Do **not** use `sc_admin` or broad administrative tokens. Confirm whether tenant Cloud RBAC imposes additional restrictions on Mission Control Public v2. |
| **Required Mission Control API Access** | Verified tenant access to `/servicesNS/nobody/missioncontrol/public/v2/investigations`, `/investigations/{id}`, and `/investigations/{id}/notes` | Capability reports explicitly attach the Cloud limitation notice (`"Splunk Cloud REST API availability depends on tenant IP allowlist, bearer token scope, and ACS configuration."`) to all Mission Control capabilities, including deferred `mission_control_investigation_update`. |
| **Environment Restrictions** | Direct saved-search/app deployment APIs are restricted on Splunk Cloud; ACS/private-app governance applies; `mission_control_investigation_update` remains strictly `deferred` | Never claim Splunk Cloud compatibility prior to live evidence capture on a real Splunk Cloud ES 8.x stack. |

---

## 2. SecretVault Configuration Procedure (Operator Workflow)

SoVaEye uses a **single authoritative encrypted credential store** (`ProviderSecretVault` + AES-256-GCM per-integration ciphertext columns in `splunk_es_integrations` bound with AAD `splunk_es_integration:<id>:auth:<authenticationType>:v1`). **Do not introduce any second credential-storage mechanism.**

### Mandatory Secret Hygiene Rules

- **Never** request, paste, or store plaintext tokens or passwords in source code, `.env` files, documentation, chat messages, issue tickets, terminal command history, logs, or screenshots.
- **Never** reuse Splunk HEC tokens for Splunk ES REST integrations (HEC and ES REST are architecturally and cryptographically isolated with distinct AAD contexts).
- **Never** supply `Authorization: Bearer ...` or `Splunk ...` prefixes in the token field — SoVaEye validates raw token strings (`16–4096` printable ASCII characters) and constructs the outbound `Authorization` header strictly in memory at request time.

### Step 1: Verify Host-Level SecretVault & Outbound Network Policy Prerequisites

Before an operator configures an integration through the authenticated UI/API, infrastructure administrators must confirm on the SoVaEye host (via secure secret manager / runtime environment injection, never committed files):

1. `SOVAEYE_PROVIDER_SECRET_KEY` is provisioned (valid 32-byte key; SecretVault fails closed with HTTP `503` if missing or malformed).
2. Outbound host/CIDR/port allowlists are explicitly scoped to the authorized non-production Splunk ES 8.x target:
   - **On-Premises:** `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`, `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`, `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS`, and (if internal PKI) `SOVAEYE_SPLUNK_ES_CA_CERT_PATH`.
   - **Splunk Cloud:** `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` and `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS`.

### Step 2: Provision the Test Integration via Authenticated SecretVault Workflow

1. Sign in to SoVaEye with an authorized operator account holding `splunk_es.manage` (note: `splunk.manage` for HEC does **not** grant Splunk ES access; `splunk_es.investigations.manage` is **not** required for integration setup).
2. Navigate to **Integrations → Splunk Enterprise Security (REST)** in the authenticated admin interface (backed by `POST /api/admin/integrations/splunk-es`).
3. Create a clearly labeled non-production test integration with:
   - `name`: e.g. `ES8-OnPrem-Staging-Validation` or `ES8-Cloud-Sandbox-Validation`
   - `deploymentType`: `on_prem` or `cloud` (server evidence still overrides conflicting hints during discovery)
   - `configuredVersionFamily`: `es_8x`
   - `endpointUrl`: `https://<authorized-es8-host>:<port>`
   - `authenticationType`: `bearer_token` or `splunk_token`
   - `credentialToken`: operator-supplied raw service-account token entered directly into the masked secret input (encrypted immediately in memory via AES-256-GCM before SQLite persistence; only the last-4 masked hint `••••XXXX` is ever returned or displayed)
   - `customCaEnabled`: `true` (On-Premises internal PKI only, with `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` set) or `false` (public CA / Splunk Cloud)
   - `enabled`: `true`
4. Confirm the API response (`201 Created`) contains **no** plaintext token, ciphertext, IV, or auth tag.

### Step 3: Safe Read-Only Connectivity & Capability Verification

1. Trigger **Test Connection** (`POST /api/admin/integrations/splunk-es/:id/test`, requires `splunk_es.manage`, rate-limited to `6/min`).
   - Executes strictly read-only `GET`/`HEAD` discovery calls (`/services/server/info`, `/services/apps/local`, and read-only Mission Control collection validation). Zero mutations are executed.
2. Inspect the persisted capability report (`GET /api/admin/integrations/splunk-es/:id/capabilities`, requires `splunk_es.view`):
   - Confirm `detectedVersionFamily === 'es_8x'`, expected `detectedDeploymentType` (`on_prem` or `cloud`), and expected adapter (`es8_adapter` or `es8_cloud_restricted`).
   - Confirm `mission_control_investigation_update` remains **`status: 'deferred'`** (and carries the Cloud limitation notice on Cloud deployments).

### Step 4: Credential Rotation & Revocation

- **Routine or Incident Rotation:**
  1. Issue a new bounded-lifetime token for the service account in Splunk ES.
  2. In SoVaEye (**Integrations → Splunk ES → Rotate Credential**, backed by `POST /api/admin/integrations/splunk-es/:id/rotate-credential`, requires `splunk_es.manage`, rate-limited `5/min`), submit the replacement token (`{ "credentialToken": "<entered-via-masked-UI>", "authenticationType": "bearer_token" | "splunk_token" }`).
  3. SoVaEye re-encrypts with a fresh AES-256-GCM IV and per-integration AAD, updates the masked hint, and logs a secret-free rotation event to `audit_events`.
  4. Run `POST /api/admin/integrations/splunk-es/:id/test` to confirm connectivity with the new token.
  5. Immediately revoke the superseded token inside Splunk ES.
- **Emergency Revocation / Teardown:**
  1. Immediately disable the integration in SoVaEye via `POST /api/admin/integrations/splunk-es/:id/disable` (or `PATCH /api/admin/integrations/splunk-es/:id/enabled` with `{ "enabled": false }`).
  2. Revoke/delete the token inside Splunk ES / Splunk Cloud.
  3. If the validation integration is no longer needed, remove it via `DELETE /api/admin/integrations/splunk-es/:id` (purges encrypted credentials from `splunk_es_integrations` while preserving sanitized audit history).
- **Master Vault Key Rotation (Host Ops):** Supported without downtime via `SOVAEYE_PROVIDER_SECRET_KEY` + `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` per Stage 8N1 SecretVault governance.

---

## 3. Read-Only Preflight Checklist (Before Starting Stage E3-D5C-LV)

Each check explicitly distinguishes **Mandatory** prerequisites from **Optional** environment capabilities. **Do not proceed to live Stage E3-D5C-LV validation if any Mandatory item fails.**

| # | Area | Priority | Verification Step | Pass Criteria |
| --- | --- | --- | --- | --- |
| **1** | **Authorized Non-Production Tenant** | **Mandatory** | Confirm written authorization and non-production status for target Splunk ES 8.x On-Premises and/or Cloud stack, plus a known test Investigation ID | Target is non-production; Product Owner / environment owner approval recorded; test Investigation will **not** be modified. |
| **2** | **SecretVault Readiness** | **Mandatory** | Verify `SOVAEYE_PROVIDER_SECRET_KEY` is active and test integration was created through SoVaEye's SecretVault UI/API | Integration saved (`201`), masked hint (`••••XXXX`) shown, zero plaintext tokens in config, DB plaintext columns, env files, or logs. |
| **3** | **Outbound Network & DNS Policy** | **Mandatory** | Verify host/CIDR/port allowlists (`SOVAEYE_SPLUNK_ES_ALLOWED_*`) match only the authorized ES 8.x endpoint | DNS resolves to expected IP(s); Stage 7C pinning succeeds; no wildcard/broad public allowlist left open. |
| **4** | **TLS Trust & Redirect Blocking** | **Mandatory** | Verify HTTPS certificate chain validation (public CA, or server-managed `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` on On-Premises) and redirect rejection | Connection test succeeds with `rejectUnauthorized: true`; any `3xx` response fails closed (`SPLUNK_ES_REDIRECT_BLOCKED`). |
| **5** | **Custom Enterprise CA Bundle** | **Optional** *(On-Premises internal PKI only; unsupported on Cloud)* | Verify `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` points to valid PEM certificates (no private keys) and `customCaEnabled: true` | `custom_ca_support` reports `supported` on On-Premises; remains `unsupported` on Splunk Cloud. |
| **6** | **Authentication & Least-Privilege Remote Account** | **Mandatory** | Execute `POST /api/admin/integrations/splunk-es/:id/test` | Authentication succeeds (`200` on discovery endpoints) without `admin`/`sc_admin` privileges; invalid/revoked token returns `401 SPLUNK_ES_AUTH_FAILED`. |
| **7** | **ES Version & Deployment Detection** | **Mandatory** | Inspect `testResult` and `GET /api/admin/integrations/splunk-es/:id/capabilities` | `detectedVersionFamily === 'es_8x'`, accurate `on_prem` vs `cloud` detection, adapter is `es8_adapter` or `es8_cloud_restricted`. |
| **8** | **Read-Only Investigation Retrieval** | **Mandatory** | Execute `GET /api/admin/integrations/splunk-es/:id/investigations?count=5` and `GET /api/admin/integrations/splunk-es/:id/investigations/:investigationId` with an account holding `splunk_es.investigations.view` | Returns `200`, bounded normalized response, matching real Splunk ES fields without altering remote data. |
| **9** | **Read-Only Investigation Notes (Stage E3-D5B)** | **Optional** *(Recommended Regression Check)* | Execute `GET /api/admin/integrations/splunk-es/:id/investigations/:investigationId/notes?count=5` | Returns `200` (or clean fail-closed status if tenant restricts notes); zero raw Note bodies persisted to `audit_events`. |
| **10** | **SoVaEye RBAC Verification (Option A)** | **Mandatory** | Verify `splunk_es.investigations.view` permits read-only Investigation/ledger retrieval; confirm `splunk_es.investigations.manage` is **NOT** granted unnecessarily to non-admin roles (`soc_analyst`, `administrator`, `viewer`, etc.) and `splunk_es.notables.manage` does **not** grant investigation ledger/mutation access | Positive reads succeed (`200`); unauthorized actors receive `401`/`403`; production role assignments remain untouched. |
| **11** | **Audit Visibility & Secret Redaction** | **Mandatory** | Inspect `audit_events` generated by connection test and read-only retrieval | Events record actor, correlation ID, outcome, and target metadata with **zero** raw bearer/splunk tokens, headers, or raw sensitive note content. |
| **12** | **Fail-Closed Mutation Safeguards (All 4 Layers)** | **Mandatory** | Confirm `mission_control_investigation_update.status === 'deferred'` in capability report and `POST /api/admin/integrations/splunk-es/:id/investigations/:investigationId/mutations` returns `404` | All 4 layers verified closed: (1) Capability Registry `deferred`, (2) Router unmounted `404`, (3) Service default `allowDeferredWriteForTesting = false` (`422`), (4) REST client `liveVerifiedWriteGateOpen !== true` (`422`). |

---

## 4. Live Evidence Collection Template (For Stage E3-D5C-LV Execution)

> **Strict Privacy & Security Rule:** **NEVER** record credentials, bearer/splunk tokens, `Authorization` headers, cookies, private keys, raw sensitive Note content, sensitive Investigation descriptions, or unnecessary personal information (PII) in this template or attached logs. Record **structural metadata, status codes, field names, and value formats only**.

### 4.1 Environment Identification

| Field | On-Premises ES 8.x Record | Splunk Cloud ES 8.x Record |
| --- | --- | --- |
| Validation Date (UTC) | `YYYY-MM-DDTHH:MM:SSZ` | `YYYY-MM-DDTHH:MM:SSZ` |
| Operator / QA Reviewer | `<name / role>` | `<name / role>` |
| Non-Production Tenant Identifier (non-sensitive alias) | `<alias>` | `<alias>` |
| Splunk Platform Version (`/services/server/info`) | `<version>` | `<version>` |
| Splunk ES Version (`/services/apps/local`) | `<8.x.y>` | `<8.x.y>` |
| Mission Control App Version | `<version>` | `<version>` |
| Detected Deployment Type & Adapter | `on_prem` / `es8_adapter` | `cloud` / `es8_cloud_restricted` |
| Auth Scheme Used (`bearer_token` / `splunk_token`) | `<scheme>` | `<scheme>` |
| Masked Token Hint (`••••XXXX` only) | `••••____` | `••••____` |
| SoVaEye Integration ID | `splkes_...` | `splkes_...` |

### 4.2 TLS, Certificate & Transport Verification

| Check | On-Premises Evidence | Splunk Cloud Evidence |
| --- | --- | --- |
| Target Port Used (`8089` / `443`) | `<port>` | `<port>` |
| TLS Mode (`system_ca` / `custom_ca`) | `<mode>` | `system_ca` (custom CA unsupported) |
| Custom CA Bundle SHA-256 Fingerprint (from policy summary, if applicable) | `<sha256 or N/A>` | `N/A` |
| Certificate Chain & Hostname Verification Result | `PASS / FAIL` | `PASS / FAIL` |
| DNS Pinning & Private/Public Scope Classification | `<classification>` | `<classification>` |
| Redirect Rejection Behavior (if encountered) | `No redirect / Blocked 502` | `No redirect / Blocked 502` |
| ACS `search-api` IP Allowlist Confirmed | `N/A` | `YES / NO` |

### 4.3 Read-Only API Endpoint & Response Metadata Log

*(Only `GET`/`HEAD` operations permitted during read-only validation; zero state-changing calls.)*

| Endpoint Path | HTTP Method | Live HTTP Status | Response `Content-Type` | Payload Shape Summary (Keys Only — No Sensitive Values) | Latency (ms) | Bounded Size OK? | SoVaEye Correlation ID |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `/services/server/info` | `GET` | `___` | `___` | `entry[].content.{version,instance_type,...}` | `___` | `Y/N` | `___` |
| `/services/apps/local` | `GET` | `___` | `___` | `entry[].{name,content.version,...}` | `___` | `Y/N` | `___` |
| `/servicesNS/nobody/missioncontrol/public/v2/investigations` | `GET` | `___` | `___` | `items[] / investigations[] / paging` | `___` | `Y/N` | `___` |
| `/servicesNS/nobody/missioncontrol/public/v2/investigations/{id}` | `GET` | `___` | `___` | `<observed top-level & object keys>` | `___` | `Y/N` | `___` |
| `/servicesNS/nobody/missioncontrol/public/v2/investigations/{id}/notes` | `GET` | `___` | `___` | `<observed note container & item keys only — NO note text>` | `___` | `Y/N` | `___` |

### 4.4 Investigation Identifier Format Observation (Watchpoint #1)

| Observation | Recorded Value (Redacted / Pattern Only) |
| --- | --- |
| Example ID Character Pattern / Length (e.g., UUIDv4 `36` chars, alphanumeric, etc.) | `<pattern & length>` |
| Contains `@` or `@@`? | `YES / NO` *(If YES, record exact syntactic pattern without sensitive context)* |
| Accepted by current `validateSplunkEsInvestigationId()` (`SAFE_SPLUNK_RESOURCE_SEGMENT`)? | `YES / NO (400 SPLUNK_ES_INVALID_IDENTIFIER)` |

### 4.5 Raw vs. Display Field Value Observation (Watchpoint #2)

*(Record field types, raw ID vs. label formats, and tenant enumerations only — omit any sensitive free-text values or PII.)*

| Proposed Mutable Field | Observed Raw Key(s) in Splunk JSON | Observed Raw Value Format / Type (e.g., `"2"` vs `"In Progress"`) | Observed Display Label Key & Value (e.g., `status_label: "In Progress"`) | Tenant-Supported Enumeration / Constraints (if discoverable read-only) | Normalized SoVaEye Output Matches Raw Semantics? |
| --- | --- | --- | --- | --- | --- |
| `status` | `<key(s)>` | `<type & format>` | `<label key & example>` | `<allowed values/IDs>` | `YES / NO / MISMATCH` |
| `owner` | `<key(s)>` | `<type & format>` | `<label or N/A>` | `<username/unassigned format>` | `YES / NO / MISMATCH` |
| `urgency` | `<key(s)>` | `<type & format>` | `<label or N/A>` | `<allowed enum>` | `YES / NO / MISMATCH` |
| `disposition` | `<key(s)>` | `<type & format>` | `<label key & example>` | `<allowed values/IDs>` | `YES / NO / MISMATCH` |
| `sensitivity` | `<key(s)>` | `<type & format>` | `<label or N/A>` | `<allowed values>` | `YES / NO / MISMATCH` |
| `updatedAt` *(drift timestamp)* | `<key(s)>` | `<epoch vs ISO-8601>` | `N/A` | `<precision>` | `YES / NO / MISMATCH` |

### 4.6 Permission, Audit & Fail-Closed Confirmation

| Verification Item | Result (`PASS / FAIL`) | Non-Sensitive Evidence / Notes |
| --- | --- | --- |
| Remote Splunk service account least-privilege scope verified | `___` | `<role name / capabilities summary only>` |
| SoVaEye `splunk_es.investigations.view` read-only retrieval | `___` | `HTTP 200` |
| SoVaEye `splunk_es.notables.manage` denied on investigation ledger | `___` | `HTTP 403` |
| SoVaEye `audit_events` populated with zero secrets & zero raw Note bodies | `___` | `<audit event IDs / action names>` |
| `mission_control_investigation_update` status remains `deferred` | `___` | `<capability report status + limitations>` |
| `POST .../investigations/:investigationId/mutations` returns `404` (unmounted) | `___` | `HTTP 404` |
| Real Investigation data modified during validation | **MUST BE `NO`** | `Confirmed zero state-changing requests sent` |

---

## 5. Outstanding Dependencies, Watchpoints & Blockers

1. **Primary Blocker — No Authorized Live Splunk ES 8.x Tenant Provisioned:** Neither a non-production Splunk ES 8.x On-Premises instance nor a Splunk Cloud ES 8.x sandbox is currently configured in SoVaEye (`0` rows in `splunk_es_integrations`).
2. **Independent Cloud Verification Dependency:** Splunk Cloud REST availability (`search-api` ACS IP allowlisting, token permissions, and Mission Control Public v2 endpoint reachability) remains unverified until an authorized Splunk Cloud ES 8.x stack is connected.
3. **Pre-Live Technical Watchpoints Retained (Unchanged by Design):**
   - **Investigation ID `@` Handling (`splunkEsSecurity.ts`):** `validateSplunkEsInvestigationId()` continues rejecting `@` fail-closed until live ES 8.x investigation ID syntax is observed.
   - **Raw ID vs. Display Label for `status` & `disposition` (`splunkEsInvestigationService.ts` / `splunkEsInvestigationMutationService.ts`):** Current normalization and canonical transition rules remain unchanged until live ES 8.x responses confirm whether IDs or labels are required.
4. **Activation Governance Blocker:** Even after live read-only validation succeeds, opening any mutation gate requires a separate Product Owner review and explicit activation authorization.

---

## Mandatory Stop Gate

`Environment Preparation: COMPLETED`

`Live Splunk Validation: BLOCKED UNTIL AUTHORIZED TENANT IS AVAILABLE`

`Mutation Activation: NOT AUTHORIZED`

`Production Mutation Execution: DISABLED`

`Stage E3-D5D: NOT STARTED`
