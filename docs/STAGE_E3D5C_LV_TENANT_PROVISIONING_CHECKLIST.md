# SoVaEye — Stage E3-D5C-LV-OPS-R2: Splunk ES 8.x Tenant Provisioning Checklist

**Stage:** E3-D5C-LV-OPS-R2 (Operational Documentation Only)  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Status:** `DOCUMENTATION COMPLETE — WAITING FOR TENANT PROVISIONING`  
**Verified Baseline State:** `0` rows in `splunk_es_integrations` (`data/sovaeye.sqlite`); `SOVAEYE_PROVIDER_SECRET_KEY`, `SOVAEYE_SPLUNK_ES_ALLOWED_*`, and `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` unset; `0` live HTTP requests executed; `529/529` local/mock tests passing; all four Investigation mutation safeguards closed; Stage E3-D5D not started.

---

## 1. Tenant Provisioning Requirements

Provision and validate **Splunk ES 8.x On-Premises** and **Splunk Cloud with Splunk ES 8.x** independently. Never infer compatibility or REST API availability for one deployment type from the other.

### 1A. Splunk Enterprise Security 8.x On-Premises

- [ ] **Authorized Non-Production Target:** Dedicated staging, QA, or lab Splunk Enterprise instance running Splunk Enterprise Security `8.x` (never a production SOC environment).
- [ ] **Splunk & ES Apps Active:** `SplunkEnterpriseSecuritySuite` (`8.x`) and `missioncontrol` installed and enabled on the Search Head.
- [ ] **Management REST Reachability:** HTTPS management endpoint reachable from the SoVaEye host (typically port `8089`, or reverse-proxied `443`) with `/services/server/info`, `/services/apps/local`, and `/servicesNS/nobody/missioncontrol/public/v2/investigations*` accessible.
- [ ] **DNS & Private IP Scope:** Target uses an FQDN resolving strictly to approved RFC 1918 IPv4 address(es) (`10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`). Raw IP literals, loopback, link-local, metadata addresses, and private IPv6 destinations are rejected by SoVaEye.
- [ ] **TLS Certificate Chain:** Valid HTTPS server certificate with SAN/CN matching the configured hostname. If signed by an enterprise internal PKI, obtain the PEM-encoded root/intermediate CA certificate bundle (certificates only — **zero** private key material) for server-side mounting on the SoVaEye host.
- [ ] **Dedicated Test Investigation:** At least one explicitly approved non-production Investigation exists for strictly read-only `GET` list/detail (and optional Notes) inspection.
- [ ] **Least-Privilege Service Account & Token:** Dedicated non-human Splunk ES account with token authentication enabled (`Bearer` or `Splunk` token), scoped strictly to read/discovery operations (no write/mutation or admin roles).

### 1B. Splunk Cloud with Splunk ES 8.x

> **Do Not Assume Cloud REST Availability:** Direct management REST API (`8089`) and Mission Control Public v2 access on Splunk Cloud depend on tenant stack tier, Admin Config Service (ACS) allowlists, and token configuration. Confirm every item below explicitly with the Splunk Cloud Administrator before onboarding.

- [ ] **Authorized Non-Production Stack:** Dedicated sandbox/staging Splunk Cloud stack running Splunk ES `8.x` with written authorization for read-only validation.
- [ ] **REST API Availability Confirmed with Splunk Cloud Admin:** Written confirmation from the Splunk Cloud Administrator that:
  1. Management REST API access (e.g., `https://<stack>.splunkcloud.com:8089` or approved Cloud REST host/port) is enabled on this stack.
  2. Mission Control Public v2 read endpoints (`/servicesNS/nobody/missioncontrol/public/v2/investigations*`) are reachable over that REST interface.
- [ ] **ACS / IP Allowlist Confirmed with Splunk Cloud Admin:** SoVaEye host static egress IP(s)/CIDR(s) added to the Splunk Cloud **Search Head API (`search-api`) IP allowlist** via ACS or Splunk Cloud Admin portal (required before TCP/TLS handshake succeeds).
- [ ] **Public DNS & Public CA TLS:** Target FQDN resolves via public DNS and presents a valid certificate chain signed by a standard public CA. (`customCaEnabled` MUST be `false`; `custom_ca_support` is marked `unsupported` for Splunk Cloud by `applySplunkCloudRestrictionsToCapabilities()`.)
- [ ] **Bounded-Lifetime Cloud Auth Token:** Splunk Cloud authentication token issued for a dedicated least-privilege read-only service account (no `sc_admin`, no write/mutation capabilities, defined expiry/rotation schedule).
- [ ] **Dedicated Test Investigation:** At least one non-production Investigation identified for strictly read-only inspection.

---

## 2. SoVaEye Host Configuration (Code-Verified Formats & Validation Rules)

All six variables below are strictly **server-managed host environment variables**. SoVaEye rejects any client API attempt to supply host allowlists, CIDRs, ports, or CA paths (`HTTP 400 SPLUNK_ES_FORBIDDEN_FIELD`).

Values below are verified directly against `src/ai/secretVault.ts`, `src/integrations/splunk/es/splunkEsSecurity.ts`, and `src/network/safeHttpClient.ts`:

| Environment Variable | Purpose | Exact Accepted Format | Exact Validation Rules & Defaults (Code-Verified) |
| --- | --- | --- | --- |
| **`SOVAEYE_PROVIDER_SECRET_KEY`** | Master AES-256-GCM encryption key for `ProviderSecretVault` (encrypts Splunk ES tokens in SQLite). *(Optional companion: `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` for zero-downtime key rotation.)* | **Exactly 32 bytes** encoded as either:<br>• `64` hexadecimal chars (`^[0-9a-fA-F]{64}$`), **or**<br>• `43–44` char standard/URL-safe base64 decoding canonically to `32` bytes (`^[A-Za-z0-9+/=_-]{43,44}$`). | **Required (no default).** Fails closed (`HTTP 503`) if unset or malformed. Generated safely on host via `openssl rand -hex 32` (never committed to `.env` or source control). |
| **`SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS`** | Comma-separated allowlist of **public** Splunk ES hostnames or domain suffixes (e.g., Splunk Cloud stack FQDN or `.splunkcloud.com`). | Comma-separated exact FQDNs (`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`) or dot-prefixed domain suffixes (`^\.[a-z0-9]...`). Lowercased, trimmed, trailing dots stripped, deduplicated. | **Default:** empty `[]` (all public hosts blocked until explicitly allowlisted).<br>• Rejects raw IP literals (`400 SPLUNK_ES_INVALID_NETWORK_POLICY`).<br>• Rejects loopback/cloud-metadata namespaces (`localhost`, `.localhost`, `.arpa`, `.home.arpa`, `.google.internal`, `.azure.internal`, `.ec2.internal`, `.compute.internal`, `.metadata.internal`, `metadata*`, `instance-data*`).<br>• Rejects internal-only suffixes (`.internal`, `.local`, `.localdomain`) — those MUST use `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`.<br>• Suffix rule `.example.com` matches subdomains (`es.example.com`) only, not bare `example.com`. |
| **`SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`** | Comma-separated allowlist of **internal/private On-Premises** Splunk ES hostnames or dot-prefixed suffixes (supports `.internal`, `.local`, `.localdomain`, and enterprise private domains). | Same comma-separated exact FQDN or dot-prefixed suffix grammar as `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS`. | **Default:** empty `[]` (private destinations disabled).<br>• Rejects raw IP literals (`400 SPLUNK_ES_INVALID_NETWORK_POLICY`).<br>• Rejects loopback/cloud-metadata namespaces.<br>• **Mandatory pairing rule:** Whenever non-empty, `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` **MUST** contain at least one valid RFC 1918 IPv4 CIDR (`loadSplunkEsTrustedNetworkPolicy()` throws `400 SPLUNK_ES_INVALID_NETWORK_POLICY` otherwise).<br>• Private IP literals remain disabled (`allowApprovedPrivateIpLiterals: false`). |
| **`SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS`** | Comma-separated allowlist of approved **RFC 1918 IPv4 CIDR blocks** that internal Splunk ES hostnames are permitted to resolve to (paired with `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS`). | Comma-separated `IPv4/prefix` blocks (`prefix` integer `8..32`, no leading zeros) whose entire network-to-broadcast range lies strictly inside a single RFC 1918 parent block:<br>• `10.0.0.0/8`<br>• `172.16.0.0/12`<br>• `192.168.0.0/16` | **Default:** empty `[]`.<br>• Normalized to canonical network base `baseIp/prefixLength` and deduplicated.<br>• Rejects loopback (`127.0.0.0/8`), link-local/metadata (`169.254.0.0/16`), `0.0.0.0/0`, CGNAT, public IPs, IPv6, and malformed masks (`400 SPLUNK_ES_INVALID_NETWORK_POLICY`).<br>• During DNS resolution, **all** resolved A/AAAA records are checked; any disallowed record fails closed. |
| **`SOVAEYE_SPLUNK_ES_ALLOWED_PORTS`** | Comma-separated list of permitted outbound HTTPS TCP ports for Splunk ES REST requests. | Comma-separated integers `1..65535` (`^\d{1,5}$`), deduplicated. | **Default when unset or empty:** `[8089, 443]` (`SPLUNK_ES_DEFAULT_ALLOWED_PORTS`).<br>• Rejects non-numeric values or ports outside `1..65535` (`400 SPLUNK_ES_INVALID_NETWORK_POLICY`). |
| **`SOVAEYE_SPLUNK_ES_CA_CERT_PATH`** | Optional server-local filesystem path to an enterprise internal PKI PEM CA certificate bundle for On-Premises ES (`customCaEnabled: true`). | Absolute or resolvable path to a **regular file** containing one or more PEM `-----BEGIN CERTIFICATE----- ... -----END CERTIFICATE-----` blocks (comments starting with `#` and blank lines allowed). | **Default when unset/empty:** `configured: false` (system root CAs only).<br>• Fails closed (`500 SPLUNK_ES_INVALID_CA_CONFIG` / `INVALID_TLS_CA_CONFIG`) if path contains `\r`, `\n`, or `\0`; file is missing, unreadable, or not a regular file; size is `<= 0` or `> 2,097,152` bytes (`2 MB`); file contains any `-----BEGIN ... PRIVATE KEY-----` block; file contains non-certificate/non-comment residual lines; or any block fails Node `crypto.X509Certificate` parsing.<br>• Augments Node's trust store **only** for explicitly authorized Splunk ES requests while keeping `rejectUnauthorized: true` unconditionally enforced.<br>• Not applicable to Splunk Cloud. |

> **Isolation Guarantee:** These Splunk ES variables are completely separate from Splunk HEC allowlist variables (`splunk_es` never inherits HEC network policy or credentials).

---

## 3. Service Account Permissions (Least-Privilege Read-Only Only)

### 3A. Remote Splunk ES 8.x Service Account Checklist

- [ ] **Discovery Access:** Permission to call `GET /services/server/info` and `GET /services/apps/local` (read-only metadata for platform version, deployment signals, `SplunkEnterpriseSecuritySuite`, and `missioncontrol` version).
- [ ] **Mission Control Investigation Read Access:** Permission to call `GET /servicesNS/nobody/missioncontrol/public/v2/investigations` and `GET /servicesNS/nobody/missioncontrol/public/v2/investigations/{id}`.
- [ ] **Mission Control Investigation Notes Read Access *(where supported)*:** Permission to call `GET /servicesNS/nobody/missioncontrol/public/v2/investigations/{id}/notes` (strictly read-only).
- [ ] **Explicitly NOT Granted on Remote Account:**
  - No `admin` or `sc_admin` role.
  - No Investigation create, update, close, assign, or delete permissions.
  - No Notes create, edit, or delete permissions.
  - No Notable/Finding write permissions or saved-search/correlation-search write permissions.
  - No arbitrary SPL write/output capabilities (`outputlookup`, `collect`, `delete`, etc.).

### 3B. SoVaEye Stage 8P RBAC Operator Checklist

- [ ] **Integration Onboarding & Connectivity Test Actor:** Holds `splunk_es.manage` and `splunk_es.view` (note: `splunk.manage` for HEC does **not** grant Splunk ES access).
- [ ] **Read-Only Investigation & Notes Validation Actor:** Holds `splunk_es.investigations.view` (optionally verify backward compatibility with `splunk_es.notables.view` on read routes).
- [ ] **Explicitly NOT Granted Unnecessarily:** Do **not** grant `splunk_es.investigations.manage` to analyst/operator validation accounts, and do **not** modify production user roles. Confirm `splunk_es.notables.manage` alone receives `403` on investigation ledger/mutation routes.

---

## 4. SecretVault Onboarding Procedure

SoVaEye has **one authoritative credential-storage workflow**: `ProviderSecretVault` (AES-256-GCM with per-integration AAD `splunk_es_integration:<id>:auth:<authenticationType>:v1` stored in `splunk_es_integrations`). **Do not create any second credential store.**

### Current Administration UI & Authenticated API Boundary (Code-Verified)

- In the SoVaEye Administration UI (**Administration → Integrations**, `src/components/admin/IntegrationsAdminTab.tsx`), the Splunk ES REST row (`splunk_es_rest`) displays integration health/status and points to the authoritative authenticated API boundary: **`/api/integrations/splunk-es`** (mounted in `server.ts:2254` with Stage 8P `rbacGuards` and `enableDeferredInvestigationWriteRoutes` omitted → `false`).
- Operator onboarding is executed via authenticated HTTPS requests to **`/api/integrations/splunk-es`** using a Stage 8P session token for an actor holding `splunk_es.manage`:

1. **Create Splunk ES Integration (`POST /api/integrations/splunk-es`):**
   - **Allowed JSON fields only (`ALLOWED_CREATE_KEYS`):**
     - `name` *(string, descriptive non-production label)*
     - `description` *(optional string)*
     - `enabled` *(boolean, `true`)*
     - `deploymentType` *(`"on_prem"` or `"cloud"`)*
     - `configuredVersionFamily` *(`"es_8x"`)*
     - `endpointUrl` *(`"https://<allowlisted-host>:<allowlisted-port>"`)*
     - `authenticationType` *(`"bearer_token"` or `"splunk_token"` — default `"bearer_token"`; username/password prohibited)*
     - `credentialToken` *(raw token string: `16–4096` printable ASCII chars, no whitespace, no `"Bearer "`/`"Splunk "`/`"Basic "` prefix, no PEM private keys)*
     - `customCaEnabled` *(`true` for On-Premises internal PKI with `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` set; `false` for public CA / Splunk Cloud)*
   - **Secret Handling During Submission:** Pipe or inject the token from an authorized secret manager/interactive prompt directly into the request body without writing it to shell history (`HISTCONTROL=ignorespace` / non-logged file descriptor), `.env` files, scripts, tickets, docs, screenshots, or logs.
   - **Expected Result:** `HTTP 201 Created` returning integration metadata with masked hint (`••••XXXX`) only — zero plaintext token, ciphertext, IV, or authTag.
2. **Verify Status in Administration UI:** Confirm the `splunk_es_rest` row in **Administration → Integrations** reflects the onboarded integration without exposing secrets.
3. **Credential Rotation (`POST /api/integrations/splunk-es/:id/rotate-credential`):**
   - Allowed JSON keys: `credentialToken`, optional `authenticationType` (rate-limited `5/min`, requires `splunk_es.manage`).
   - Re-encrypts with a fresh 12-byte IV and AAD binding; immediately verify with `POST .../test`, then revoke the previous token in Splunk ES.
4. **Revocation / Decommissioning:**
   - Disable immediately via `POST /api/integrations/splunk-es/:id/disable` (or `PATCH /api/integrations/splunk-es/:id/enabled` `{ "enabled": false }`), revoke the token in Splunk ES, and remove the validation integration via `DELETE /api/integrations/splunk-es/:id` when no longer needed.

---

## 5. Sequential Connectivity & Read-Only Validation Checklist (For R2 Execution)

Execute strictly in order **only after** Sections 1–4 are complete. Stop immediately upon any stop condition; never fabricate results or bypass errors.

| Step | Check | Authoritative SoVaEye Endpoint & Required Permission | Expected Evidence to Record (Sanitized Only) | Stop Condition |
| --- | --- | --- | --- | --- |
| **5.1** | **DNS, Hostname & Outbound Policy Verification** | `POST /api/integrations/splunk-es/:id/test` (`splunk_es.manage`, rate limit `6/min`) | Integration passes host/CIDR/port allowlist validation and Stage 7C pinned DNS resolution without `SPLUNK_ES_PROHIBITED_*`, `SPLUNK_ES_INVALID_NETWORK_POLICY`, or `SPLUNK_ES_PINNED_IP_MISMATCH`. | **STOP** on any DNS failure, blocked IP/CIDR, or allowlist rejection. Do **not** widen allowlists to wildcards or disable pinning. |
| **5.2** | **TLS Certificate & Redirect Verification** | `POST /api/integrations/splunk-es/:id/test` (`splunk_es.manage`) | Handshake succeeds with `rejectUnauthorized: true` (public CA or verified `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` SHA-256 fingerprint); zero `3xx` redirects (`SPLUNK_ES_REDIRECT_BLOCKED`). | **STOP** on any TLS/hostname/CA error or `3xx` redirect. Never disable TLS verification. |
| **5.3** | **Authentication Verification** | `POST /api/integrations/splunk-es/:id/test` (`splunk_es.manage`) | Authenticated discovery succeeds (`connectionStatus: 'connected'`, latency recorded); zero `401 SPLUNK_ES_AUTH_FAILED` or `403 SPLUNK_ES_PERMISSION_DENIED`; zero tokens in responses or `audit_events`. | **STOP** on `401`/`403` or any secret leakage in diagnostics/audit logs. |
| **5.4** | **ES Version & Deployment Detection** | `POST /api/integrations/splunk-es/:id/test` + `GET /api/integrations/splunk-es/:id` (`splunk_es.view`) | Evidence-based `detectedVersionFamily === 'es_8x'`, exact Splunk & ES `8.x.y` version strings, accurate `detectedDeploymentType` (`on_prem` or `cloud`), and adapter (`es8_adapter` or `es8_cloud_restricted`). | **STOP** if `es_7x`, `unknown`, `discovery_only`, or deployment mismatch occurs. |
| **5.5** | **Read-Only Capability Discovery & Safeguard Check** | `GET /api/integrations/splunk-es/:id/capabilities` (`splunk_es.view`) | Record exact capability statuses (`supported`, `unsupported`, `requires_permission`, `deferred`, `not_tested`). Confirm `mission_control_investigation_update` is **`deferred`** (and carries the Cloud limitation notice if `cloud`) and `POST /api/integrations/splunk-es/:id/investigations/<id>/mutations` returns `404`. | **STOP** if `mission_control_investigation_update` is not `deferred`, if write routes are mounted, or if Mission Control read capabilities are `unsupported`/`requires_permission`. |
| **5.6** | **Investigation List & Single-Detail Read-Only Retrieval** | `GET /api/integrations/splunk-es/:id/investigations?count=5` and `GET /api/integrations/splunk-es/:id/investigations/:investigationId` (`splunk_es.investigations.view`) | `HTTP 200`, bounded normalized payload. Record: (a) actual Investigation ID grammar & whether `@` appears (Watchpoint #1), (b) raw vs. normalized `status`, `status_label`, `disposition`, `disposition_label`, `urgency`, `owner`, `sensitivity`, `updatedAt` (Watchpoint #2), (c) pagination metadata. | **STOP** if `400 SPLUNK_ES_INVALID_IDENTIFIER` rejects a legitimate live ES 8.x ID, if schema validation fails closed, or if `401`/`403`/`404` occurs. Document exact sanitized evidence before proposing any code change. |
| **5.7** | **Read-Only Notes Retrieval *(where supported & authorized)*** | `GET /api/integrations/splunk-es/:id/investigations/:investigationId/notes?count=5` (`splunk_es.investigations.view`) | `HTTP 200` (or documented tenant restriction status), verified response structure, `attachmentCount` metadata only. Confirm **zero** raw Note bodies or PII appear in `audit_events` or validation reports. | **STOP** on unexpected `5xx`, schema failure, or any raw note content appearing in `audit_events`. Never attempt note writes. |

---

## 6. Security Restrictions (Non-Negotiable)

The following actions are **strictly prohibited** during tenant provisioning and Stage E3-D5C-LV-R2:

1. **Never** disable TLS verification (`rejectUnauthorized: false` is prohibited).
2. **Never** weaken outbound host, RFC 1918 CIDR, port, or redirect restrictions (no `*` wildcards, no raw private IP literals, no metadata/loopback access).
3. **Never** reuse Splunk HEC tokens, HEC endpoints, or HEC allowlists for Splunk ES REST.
4. **Never** create fake/mock integrations, insert synthetic credentials into `data/sovaeye.sqlite`, or simulate live validation results.
5. **Never** send any state-changing Splunk API request (`POST` for Investigation updates, `PUT`, `PATCH`, `DELETE`), modify Notables/Findings/Investigations, or create/edit/delete Notes.
6. **Never** open any of the four Investigation mutation safeguards:
   - Layer 1 (`splunkEsCapabilityRegistry.ts`): `mission_control_investigation_update` remains `deferred`.
   - Layer 2 (`server.ts:2254` / `splunkEsAdminRouter.ts`): `enableDeferredInvestigationWriteRoutes` remains `false` (routes unmounted → `404`).
   - Layer 3 (`splunkEsInvestigationMutationService.ts`): `allowDeferredWriteForTesting` remains `false` (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).
   - Layer 4 (`splunkEsRestClient.ts`): `liveVerifiedWriteGateOpen` remains closed (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`).
7. **Never** start Stage E3-D5D or claim production readiness.

---

## 7. Acceptance Criteria (Per-Environment Independent Sign-Off)

Complete this matrix **separately** for **Splunk ES 8.x On-Premises** and **Splunk Cloud with Splunk ES 8.x**. Do **not** mark any tier validated without captured, non-sensitive live evidence:

| Tier | Milestone | Required Live Evidence | On-Premises ES 8.x | Splunk Cloud ES 8.x |
| --- | --- | --- | --- | --- |
| **1** | **Environment Provisioned** | Non-production ES 8.x tenant approved; host SecretVault & allowlist env vars active; integration onboarded via `POST /api/integrations/splunk-es` (`splunk_es_integrations` row present, masked hint only). *(Cloud also requires written ACS `search-api` allowlist & REST confirmation.)* | `PENDING` | `PENDING` |
| **2** | **Connectivity Verified** | `POST /api/integrations/splunk-es/:id/test` succeeds with verified DNS pinning, strict TLS (and valid custom CA SHA-256 on On-Premises if used), zero redirects, and evidence-based `es_8x` + deployment detection. | `PENDING` | `PENDING` |
| **3** | **Read-Only Permissions Verified** | Least-privilege remote service account succeeds on discovery/read endpoints without admin/write roles; SoVaEye Option A RBAC verified (`splunk_es.investigations.view` passes reads; `splunk_es.notables.manage` denied `403` on investigation ledger; `audit_events` clean of secrets). | `PENDING` | `PENDING` |
| **4** | **Investigation Retrieval Verified** | Live `GET .../investigations` and `GET .../investigations/:investigationId` return `200`; Investigation ID grammar (`@` watchpoint) and raw vs. display `status`/`disposition`/`urgency`/`owner`/`sensitivity` mappings recorded. | `PENDING` | `PENDING` |
| **5** | **Notes Retrieval Verified** | Live `GET .../investigations/:investigationId/notes` (Stage E3-D5B) returns `200` (or cleanly documented tenant restriction) with zero raw Note content in `audit_events` or reports. | `PENDING` | `PENDING` |
| **6** | **Fully Validated for R2 Read-Only Scope** | Tiers 1–5 complete for the target deployment type, all four Mutation safeguards verified closed, zero remote state modified, and sanitized live evidence archived in `docs/STAGE_E3D5C_LV_R2_READ_ONLY_VALIDATION.md`. *(Still does NOT authorize mutation activation.)* | `PENDING` | `PENDING` |
