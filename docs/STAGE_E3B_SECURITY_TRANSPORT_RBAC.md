# SoVaEye — Stage E3-B: Splunk ES Security, Transport & RBAC Foundation

**Stage:** Stage E3-B (Splunk Enterprise Security Integration — Security, Transport & RBAC Foundation)  
**Product Owner:** Mohammad Hossein Sokhanfar  
**Status:** Implemented Foundation (Security Policy, Safe Transport Extensions, RBAC & Migration v9)

---

## 1. Scope & Non-Goals

Stage E3-B establishes the production security, transport, redaction, loop-prevention, and RBAC foundation required for future Splunk Enterprise Security (Splunk ES 7.x and ES 8.x, On-Premises and Splunk Cloud) integration phases while keeping the existing Splunk HEC integration (`Stage 8O-C`) 100% intact and isolated.

### Implemented in Stage E3-B
1. **Safe HTTP Client Extensions** (`src/network/safeHttpClient.ts`):
   - Explicitly scoped `PUT` and `PATCH` method authorization (fail-closed by default).
   - Server-managed internal CA bundle validation and scoped per-request TLS trust handles (`SOVAEYE_SPLUNK_ES_CA_CERT_PATH`) with `rejectUnauthorized: true` enforced unconditionally.
2. **Splunk ES Security Policy Engine** (`src/integrations/splunk/es/splunkEsSecurity.ts`):
   - Separate server-managed ES network allowlists (`SOVAEYE_SPLUNK_ES_ALLOWED_*`), independent from HEC allowlists.
   - HTTPS enforcement, DNS A/AAAA resolution validation, mixed-answer rejection, IPv6 ULA/loopback/link-local/metadata blocking, and zero-TOCTOU IP pinning.
   - Capability-based REST API path allowlist across five explicit categories, per-operation HTTP method policies, and strict query parameter validation (rejecting raw SPL and arbitrary `/services/*` access).
3. **Seven Granular Splunk ES RBAC Permissions & Additive Migration v9** (`src/iam/types.ts`, `src/iam/permissionCatalog.ts`, `src/iam/iamRepository.ts`, `src/ops/database.ts`):
   - Domain `splunk_es` with 7 least-privilege permissions and strict separation of duties.
   - Additive, idempotent `v9_splunk_es_rbac_permissions` database migration preserving Migrations v1–v8 and all existing IAM users/roles.
4. **Expanded Secret Redaction** (`src/infrastructure/credentialManager.ts`, `src/scanners/modules/specSafety.ts`, `src/integrations/splunk/splunkSecurity.ts`):
   - Redaction for `Authorization: Bearer`, `Authorization: Splunk`, XML `<sessionKey>`, JSON/KV session keys and ES tokens, JWTs, API tokens, and multiline PEM private keys.
5. **Dead-Letter Loop Protection** (`src/integrations/splunk/splunkSecurity.ts`, `src/integrations/splunk/splunkEventFanout.ts`, `src/integrations/delivery/types.ts`):
   - Reserved future ES provider identifiers (`splunk_es_notable`, `splunk_es_risk_hec`) protected against recursive dead-letter amplification, plus fail-closed unknown provider handling.

### Explicit Non-Goals (Deferred to Stage E3-C and Later)
The following capabilities are **NOT** implemented in Stage E3-B and must not be assumed to exist yet:
- Splunk ES REST client or runtime HTTP execution against Splunk ES endpoints (`enabledInStageE3B: false` on all operation policies).
- Splunk ES integration CRUD APIs or database tables (e.g., `splunk_es_integrations`, ES credential vault records).
- Splunk ES 7.x vs. ES 8.x runtime capability detector.
- Notable creation, Incident Review bi-directional sync, Correlation Search deployment, Risk-Based Alerting (RBA) dispatch, or Splunk ES Delivery Providers.
- Splunk ES Administration UI screens or frontend changes.

---

## 2. New Security Policies (`src/integrations/splunk/es/splunkEsSecurity.ts`)

Splunk ES REST API communication is isolated from Splunk HEC (`SOVAEYE_SPLUNK_ALLOWED_*`) behind a dedicated set of server-managed environment variables:

| Environment Variable | Purpose | Default (Fail-Closed) |
|---|---|---|
| `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` | Comma-separated approved public/cloud ES management hostnames or domain suffixes (e.g., `es.example.com,.splunkcloud.com`) | Empty (all hosts blocked) |
| `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` | Comma-separated approved internal/on-prem ES hostnames or suffixes (e.g., `splunk-es.corp.internal`) | Empty (all internal hosts blocked) |
| `SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS` | Comma-separated RFC1918 IPv4 CIDRs allowed when paired with `SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS` (e.g., `10.20.0.0/16`) | Empty (all private IPs blocked) |
| `SOVAEYE_SPLUNK_ES_ALLOWED_PORTS` | Comma-separated allowed ES management ports (`1–65535`) | `8089,443` |
| `SOVAEYE_SPLUNK_ES_CA_CERT_PATH` | Absolute server filesystem path to PEM-encoded internal enterprise CA certificate bundle | Unset (Node default public CA store only) |

### Endpoint & Network Validation Rules
- **Scheme:** `https:` is unconditionally required; `http:` and all other schemes are rejected.
- **Credentials & URL Hygiene:** Embedded username/password (`https://user:pass@...`), query strings, fragments, and non-root base paths are rejected.
- **Prohibited Targets:** Loopback (`127.0.0.0/8`, `::1`), link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`, `metadata.azure.internal`, etc.), IPv6 ULA (`fc00::/7`), CGNAT (`100.64.0.0/10`), multicast, and literal IP URLs are blocked unconditionally.
- **DNS Validation & Zero-TOCTOU Pinning:** `resolveAndValidateSplunkEsEndpoint` resolves both `A` and `AAAA` records, validates every returned IP against the ES private/public policy, rejects mixed public+private or disallowed answers, and pins the validated IP for downstream transport.

### Capability-Based REST API Allowlist
Paths are **never** allowed merely because they start with `/services/` or `/servicesNS/`. Every path is checked against strict traversal/encoding rules, reserved sub-endpoint blocks (e.g., `/services/search/jobs/export`, `/services/search/jobs/oneshot`, `/services/search/jobs/control`, `saved/searches/_reload`, `saved/searches/_acl`), and one of five capability categories:

| Capability Category | Operation IDs | Allowed HTTP Methods | Required RBAC Permission |
|---|---|---|---|
| `connectivity_discovery` | `es_server_info`, `es_current_context`, `es_app_inspect_es_suite`, `es_app_inspect_missioncontrol` | `GET` (and `HEAD` where supported) | `splunk_es.view` |
| `notable_read_search` | `es_search_job_create_readonly`, `es_search_job_status`, `es_search_job_results` | `POST` (create), `GET`/`HEAD` (status), `GET` (results) | `splunk_es.notables.view` |
| `notable_incident_review` | `es_legacy_notable_update` | `POST` | `splunk_es.notables.manage` |
| `correlation_search_admin` | `es_correlation_searches_list`, `es_correlation_search_get`, `es_correlation_search_upsert`, `es_correlation_search_delete` | `GET`/`HEAD` (list/get), `POST` (upsert), `DELETE` (delete) | `splunk_es.correlation_searches.view` (read), `splunk_es.correlation_searches.deploy` (write/delete) |
| `mission_control_findings_investigations` | `es_mc_findings_list`, `es_mc_finding_get`, `es_mc_finding_create`, `es_mc_finding_update`, `es_mc_investigations_list`, `es_mc_investigation_get`, `es_mc_investigation_create`, `es_mc_investigation_update` | `GET`/`HEAD` (read), `POST` (create), `PUT`/`PATCH` (update) | `splunk_es.notables.view` (read), `splunk_es.notables.manage` (create/update) |

### Query Parameter Policy
- Strict per-operation key allowlist (`output_mode=json` enforced where required, bounded `count`/`offset`, validated time specs, safe token/ID lists).
- Prohibited keys (`search`, `spl`, `q`, `query`, `eval`, `command`, `cmd`, `exec`, `script`, `dispatch`, `__proto__`, `constructor`, `prototype`) are rejected with `403 SPLUNK_ES_QUERY_PARAM_PROHIBITED`.

---

## 3. Custom Internal CA Configuration (`SOVAEYE_SPLUNK_ES_CA_CERT_PATH`)

Enterprise on-premises Splunk ES management endpoints (`:8089`) frequently present TLS certificates signed by an internal enterprise PKI rather than a public root CA.

### Design & Security Guarantees
1. **Server-Managed Only:** The CA bundle path is read exclusively from `process.env.SOVAEYE_SPLUNK_ES_CA_CERT_PATH` via `loadServerManagedSplunkEsCaBundle(env)`. Untrusted API request bodies, query parameters, and database rows cannot supply CA paths, inline PEM strings, or TLS flags.
2. **Strict Validation (Fail-Closed):**
   - Path must exist, be a regular file (directories/sockets rejected), and be between `1 byte` and `2 MiB`.
   - Any `PRIVATE KEY` PEM block (`BEGIN ... PRIVATE KEY`) causes immediate rejection (`INVALID_TLS_CA_CONFIG`) to prevent accidental key disclosure.
   - File must contain one or more strictly formatted `-----BEGIN CERTIFICATE----- ... -----END CERTIFICATE-----` blocks with zero malformed residual content.
   - Every certificate block is parsed and validated using Node's `new crypto.X509Certificate(pem)`.
3. **Unforgeable Per-Request Trust Handle:**
   - `loadServerManagedSplunkEsCaBundle` returns a frozen `ScopedTlsCaTrustHandle` backed by a module-private `WeakMap` inside `src/network/safeHttpClient.ts`.
   - Forged/plain objects passed as `tlsCaTrustHandle` are rejected with `TLS_CA_NOT_AUTHORIZED`.
4. **Scoped Augmentation, Never Global Replacement:**
   - Inside `defaultPinnedTransport`, verified ES handles configure `ca: [...tls.rootCertificates, ...verifiedCa.certificates]` strictly for that outbound request.
   - `process.env.NODE_EXTRA_CA_CERTS` and Node's global TLS agent are never mutated.
   - Custom CA handles are **never** inherited across HTTP redirect hops.
5. **Strict Certificate Verification:**
   - `rejectUnauthorized: true` is enforced unconditionally across all requests, including custom CA requests. Hostname/SAN mismatches and untrusted self-signed certificates always fail TLS verification.

---

## 4. `PUT` and `PATCH` Authorization Model (`src/network/safeHttpClient.ts`)

Splunk ES 8.x Mission Control REST APIs require `PUT` and `PATCH` for updating findings and investigations.

- **Default Behavior Preserved:** `GET`, `HEAD`, `OPTIONS`, `POST`, and `DELETE` work as before. `PUT` and `PATCH` are **blocked by default** with `SafeNetworkError('METHOD_NOT_AUTHORIZED')`.
- **Explicit Server-Side Authorization:** Callers must pass `methodAuthorization: { scope: 'splunk_es_rest', allowedMethods: [...] }` generated by server-side Splunk ES policy helpers (`validateSplunkEsRequestPolicy` / `buildSafeHttpOptionsForSplunkEsRequest`).
- **Invariant Preservation on `PUT`/`PATCH`:**
  - Redirects are never followed (`followRedirects` forced off for `PUT`/`PATCH`).
  - Header injection sanitization rejects CR/LF/NUL in all header names and values.
  - All SSRF, DNS rebinding, private-network policy, timeout, and 64 KB response body cap protections apply identically.
  - HTTP method authorization never bypasses IAM/RBAC permission enforcement.

---

## 5. Granular Splunk ES RBAC Permissions & System Role Mapping

Stage E3-B adds 7 granular permissions under the `splunk_es` domain, bringing the total permission catalog from **55** to **62** permissions across **15** domains.

### New Permissions (`SPLUNK_ES_PERMISSION_KEYS`)

| Permission Key | Sensitive | Purpose |
|---|---|---|
| `splunk_es.view` | No | View Splunk ES configuration metadata, capability posture, and connection health |
| `splunk_es.manage` | Yes | Create, update, enable/disable, test, and delete Splunk ES integrations and credentials |
| `splunk_es.notables.view` | No | View Splunk ES notable events and Mission Control findings/investigations |
| `splunk_es.notables.manage` | Yes | Create or update Splunk ES notables, Incident Review status/disposition, or Mission Control findings/investigations |
| `splunk_es.rba.manage` | Yes | Manage Risk-Based Alerting (RBA) risk-scoring profiles and risk event dispatch settings |
| `splunk_es.correlation_searches.view` | No | View Splunk ES correlation search definitions and deployment status in read-only mode |
| `splunk_es.correlation_searches.deploy` | Yes | Deploy, modify, or remove Splunk ES correlation searches (highest-privilege ES operation) |

### System Role Mapping Matrix (Least Privilege)

| System Role | Total Perms | Granted `splunk_es.*` Permissions | Rationale |
|---|---:|---|---|
| `super_admin` | 62 | All 7 (`splunk_es.*`) | Full platform governance; sole default holder of `splunk_es.correlation_searches.deploy` |
| `administrator` | 53 | **None (0)** | Explicit separation of duties: holding `splunk.manage` (HEC) does **not** automatically inherit `splunk_es.manage` or `splunk_es.correlation_searches.deploy` |
| `integration_operator` | 15 | `splunk_es.view`, `splunk_es.manage` | Manages Splunk ES connector connectivity/lifecycle only; cannot deploy correlation searches, alter RBA, or mutate notables |
| `soc_analyst` | 17 | `splunk_es.view`, `splunk_es.notables.view` | Read-only triage visibility into ES posture and notables/findings; no mutation or deployment privileges |
| `security_manager` | 20 | **None (0)** | No automatic ES REST privilege escalation; grantable via explicit custom role if desired |
| `auditor` | 17 | **None (0)** | Audit review remains read-only over platform audit logs without ES REST access |
| `viewer` | 10 | **None (0)** | Read-only platform viewer without ES access |

---

## 6. Database Migration v9 (`v9_splunk_es_rbac_permissions`)

- **Schema Version Upgrade:** `v8` (`v8_enterprise_iam_rbac`) -> `v9` (`v9_splunk_es_rbac_permissions`) in `src/ops/database.ts`.
- **Additive & Idempotent:** Uses `INSERT OR IGNORE` for the 7 `iam_permissions` rows and foreign-key-safe `INSERT OR IGNORE ... SELECT ... FROM iam_roles WHERE id = ...` for default system role mappings (`role_sys_super_admin`, `role_sys_integration_operator`, `role_sys_soc_analyst`).
- **Zero Impact on Existing Data:** Migrations v1–v8 are completely untouched. Existing users, passwords, sessions, custom roles (including custom HEC roles holding `splunk.manage`), and Splunk HEC configurations remain untouched.
- **No Premature Tables:** No `splunk_es_integrations` or ES credential tables are created in Stage E3-B.
- **Rollback Considerations:** Because Migration v9 is purely additive into existing IAM tables, rolling back application binaries to a v8 build does not break schema compatibility; if a manual downgrade of v9 data is ever required, deleting `iam_role_permissions` and `iam_permissions` rows where `permission_key LIKE 'splunk_es.%'` (or `domain = 'splunk_es'`) and removing version `9` from `schema_migrations` cleanly restores v8 state.

---

## 7. Secret Redaction Coverage

Secret scrubbing has been extended across `src/infrastructure/credentialManager.ts`, `src/scanners/modules/specSafety.ts`, and `src/integrations/splunk/splunkSecurity.ts`:
- `Authorization: Bearer <token>` and `Authorization: Splunk <token>` (case-insensitive header names and schemes).
- Splunk XML `<sessionKey>...</sessionKey>` responses.
- JSON and key-value secrets: `sessionKey`, `session_key`, `splunk_session_key`, `splunk_es_token`, `es_api_token`, `api_token`, `x-api-key`, `authorization`, `pem_key`.
- Standalone JWTs (`eyJ... . eyJ... . ...`) and multiline PEM private key blocks (`-----BEGIN [RSA|EC|OPENSSH|ENCRYPTED] PRIVATE KEY----- ... -----END ... PRIVATE KEY-----`).
- Preserves existing HEC token redaction (`Splunk <uuid>`, `hec_token`) and benign diagnostic text (status codes, integration IDs, correlation IDs, timestamps).

---

## 8. Dead-Letter Loop Protection

The canonical guard `evaluateSplunkDeadLetterLoopGuard` now lives in `src/integrations/splunk/splunkSecurity.ts` (re-exported by `src/integrations/splunk/splunkEventFanout.ts` and `src/integrations/splunk/index.ts`):

- **Reserved Future ES Provider Types:** `splunk_es_notable` and `splunk_es_risk_hec` are registered in `SPLUNK_ES_RESERVED_PROVIDER_TYPES` and `PLANNED_FUTURE_DELIVERY_PROVIDERS` (explicitly **excluded** from `SUPPORTED_DELIVERY_PROVIDER_TYPES` in E3-B).
- **ES Target Channel Blocking:** Whenever `targetChannel` is `splunk_es_notable` or `splunk_es_risk_hec`, **any** `delivery.dead_lettered` event is unconditionally blocked (`loop_guard_splunk_es_dead_letter`) to prevent infinite notable/risk amplification.
- **HEC Target Channel Blocking:** Dead-letters originating from `splunk_hec`, `splunk_es_notable`, `splunk_es_risk_hec`, any `splunk_*` provider, or `splunk-hec://` / `splunk-es://` / `splunk-es-notable://` / `splunk-es-risk://` destinations are blocked (`loop_guard_splunk_dead_letter`).
- **Nested & Unknown Provider Fail-Closed:** Nested dead-letters (`eventType === 'delivery.dead_lettered'`) are blocked (`loop_guard_nested_dead_letter`). Missing or unknown provider types fail closed (`loop_guard_unknown_provider_dead_letter`).
- **Preserved Behavior:** Non-Splunk dead-letters from `slack_incoming_webhook` and `generic_https_webhook` continue to flow to `splunk_hec` normally.

---

## 9. Operational Configuration Examples

### Example A: Splunk Enterprise On-Premises (Internal PKI CA, Port 8089)
```bash
SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS="splunk-es-sh01.corp.internal,.soc.corp.internal"
SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS="10.24.0.0/16"
SOVAEYE_SPLUNK_ES_ALLOWED_PORTS="8089"
SOVAEYE_SPLUNK_ES_CA_CERT_PATH="/etc/sovaeye/certs/enterprise-root-ca.pem"
```

### Example B: Splunk Cloud Platform (Public CA, Port 8089 or 443)
```bash
SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS="myorg.splunkcloud.com"
SOVAEYE_SPLUNK_ES_ALLOWED_PORTS="8089,443"
# Leave SOVAEYE_SPLUNK_ES_CA_CERT_PATH unset to use Node's default public CA bundle
```

---

## 10. Verified Test Results

- **Pre-change repository baseline:** `456/456` tests passing across `55` suites (`0` failures, `0` skipped).
- **Stage E3-B test suite (`src/integrations/splunk/es/stageE3b.securityFoundation.test.ts`):** `11/11` tests passing across `5` suites (`0` failures), including real ephemeral OpenSSL internal CA TLS handshake and hostname mismatch verification, DNS A/AAAA pinning & mixed-answer rejection, capability-based API path/method/query enforcement, secret redaction matrix, Migration v9 fresh/upgrade verification, fail-closed Express RBAC middleware enforcement, and dead-letter loop protection.
- **Post-change full repository regression suite:** `467/467` tests passing across `60` suites (`0` failures, `0` skipped).

---

## 11. Known Limitations & Deferred Work

- **No Runtime ES Connectivity Yet:** All 20 operations in `SPLUNK_ES_OPERATION_POLICIES` remain marked `enabledInStageE3B: false`. Actual HTTP transport execution, authentication token/session management, and retry semantics will be introduced in Stage E3-C+.
- **CA Bundle Reload Behavior:** `loadServerManagedSplunkEsCaBundle` reads from disk on invocation; caching and rotation lifecycle management will be coordinated with the ES REST client in Stage E3-C.
- **Deferred to E3-C and Beyond:**
  - Stage E3-C: Splunk ES REST Client, ES integration persistence/CRUD APIs, SecretVault credential boundary, and ES 7.x / 8.x Capability Detector.
  - Stage E3-D+: Notable creation, Incident Review bi-directional sync, RBA risk event delivery, Correlation Search lifecycle management, and Splunk ES Administration UI.
