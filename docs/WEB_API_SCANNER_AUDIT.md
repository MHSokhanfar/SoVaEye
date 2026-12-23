# SoVaEye — Web & API Security Scanner Source-Code Audit

**Audit Date:** 2026-12-02 *(Updated after Stage 7H QA & End-to-End Hardening: 2026-12-03)*  
**Audit Scope:** Web & API Security Scanner Subsystem (`src/scanners/`, `src/network/safeHttpClient.ts`, `server.ts`, Web/API GUI views, legacy `SoVaEye/sovaeye/scanners/`)  
**Scope Boundary:** Strictly separate from the **60-module Enterprise Assessment Catalog** (`src/infrastructure/modules/`, **60/60** implemented) and the **11 Base Infrastructure Adapters** (`src/infrastructure/`, **2/11** implemented). Enterprise and Adapter module counts, IDs, and statuses were **not modified**.

---

## 1. Executive Audit Summary & Discrepancy Root Cause

### 1.1 Headline Totals (Post-Stage 7H QA-Hardened Authoritative Source-Code Verification)

| Metric | Count | Authoritative Source |
|---|---:|---|
| **Total Web/API Catalog Entries** | **19** | `defaultScannerRegistry` in `src/scanners/catalog.ts` |
| **`implemented_and_verified`** | **19** | All 19 executable native TS scanners (`13` Stage 7A–7D + `2` Stage 7E: `api_security`, `graphql_security` + `2` Stage 7F: `sql_injection_posture`, `xss_posture` + `2` Stage 7G: `command_injection_posture`, `file_upload_security`) hardened & validated in Stage 7H across `registry.test.ts`, `stage7b.test.ts`, `audit.test.ts`, `stage7d.test.ts`, `apiSecurity.test.ts`, `graphqlSecurity.test.ts`, `stage7e.integration.test.ts`, `sqlInjectionPosture.test.ts`, `xssPosture.test.ts`, `stage7f.integration.test.ts`, `commandInjectionPosture.test.ts`, `fileUploadSecurity.test.ts`, `stage7g.integration.test.ts`, and `stage7h.qa.test.ts` (see `docs/WEB_API_SCANNER_QA_REPORT_STAGE7H.md`) |
| **`implemented_but_incomplete`** | **0** | All baselines upgraded to verified scanners |
| **`registered_but_not_executable`** | **0** | Zero broken/phantom executable registrations |
| **`planned`** | **0** | `PLANNED_SCANNER_MODULES` is empty — all 19 authoritative Web/API scanners are implemented and executable |
| **`missing_or_orphaned`** | **0** | All 14 legacy Python CLI scanners (`14` migrated, `0` planned) + `5` net-new Stage 7B TS scanners reconcile cleanly (`14 + 5 = 19`) |

*Note on API Compatibility:* All **19** executable scanners report `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, and `auditClassification: 'implemented_and_verified'` on `GET /api/plugins` (`count: 19`, `executableCount: 19`, `implementedCount: 19`, `verifiedCount: 19`, `incompleteCount: 0`, `plannedCount: 0`).

### 1.2 Historical Discrepancy Root Cause & Current Catalog Ordering

During the pre-Stage 7D audit, reports stated 19 catalog entries with 13 executable and 6 planned while a scrolled GUI screenshot showed `DNS Security Posture` (`Implemented`) above 6 `Planned` rows. Both reflected the deterministic insertion order of `createDefaultScannerRegistry()` (`IMPLEMENTED_NATIVE_SCANNERS` first, `PLANNED_SCANNER_MODULES` last). Following Stage 7G:

1. **Deterministic Insertion Ordering (`src/scanners/catalog.ts`, `src/scanners/registry.ts`):**  
   `createDefaultScannerRegistry()` registers all `19` `IMPLEMENTED_NATIVE_SCANNERS` in authoritative order (rows `#1` through `#19`, ending with `sql_injection_posture`, `xss_posture`, `command_injection_posture`, and `file_upload_security`), with `0` entries in `PLANNED_SCANNER_MODULES`.
2. **Backend API Source (`server.ts`):**  
   `GET /api/plugins` returns `defaultScannerRegistry.listPluginApiDescriptors()`, preserving `orderedIds` verbatim (`count: 19`, `executableCount: 19`, `implementedCount: 19`, `verifiedCount: 19`, `incompleteCount: 0`, `plannedCount: 0`).
3. **Frontend Rendering (`src/App.tsx`, `src/components/WorkbenchView.tsx`, `src/components/PluginsView.tsx`):**  
   Both `WorkbenchView` and `PluginsView` render rows directly from `plugins` fetched from `GET /api/plugins`, with zero static fallback, zero legacy catalog override, and zero feature flags.

### 1.3 Static Catalog Sync (`src/utils/assessmentUtils.ts`)

`BUILTIN_MODULES` in `src/utils/assessmentUtils.ts` is kept strictly aligned in exact ID order with `defaultScannerRegistry.listPluginApiDescriptors()` (`19` implemented + `0` planned), enforced by `src/scanners/audit.test.ts`. Synthetic baseline history fixtures reflect all 19 implemented scanners in `scanners_executed` and `0` in `scanners_unavailable`.

---

## 2. Source-Code Pipeline Trace

1. **Registry & Schema Validation (`src/scanners/registry.ts`):**
   - Enforces unique IDs (`DuplicateScannerError`), strict ID regex `/^[a-z][a-z0-9_]{1,63}$/`, required metadata validation (`InvalidScannerDefinitionError`), and alias resolution (`custom_security_txt_policy` -> `security_txt_policy`).
   - `get(id)` returns an executable `ScannerPlugin` **only** from `executableScanners`; `plannedDescriptors` are excluded from `executableModules` in `resolveEnabledModules()` and placed in `unavailableIds`.
   - `validateModuleSettings()` checks types (`boolean`, `number`, `string`, `enum`, `string_list`), bounds (`min`, `max`, `maxLength`, `maxItems`, `pattern`), rejects unknown fields, and blocks prototype pollution keys (`__proto__`, `constructor`, `prototype`).
2. **Pre-Run Gate & Authorization (`src/scanners/orchestrator.ts:184-287`, `src/scanners/authorization.ts`):**
   - `prepareAssessmentPlan()` validates request syntax, profile (`passive` | `standard`), module selection (`EMPTY_SCANNER_SELECTION` -> HTTP `400`), manual `authorizationConfirmed === true` (`403 AUTHORIZATION_REQUIRED`) **or** full `ScheduledAuthorizationRecord` validation (target hostname/path prefix, non-expired ISO timestamp, `allowedProfile`, `permittedModules`), and per-module `configurationSchema` **before** calling target DNS/IP validation or HTTP I/O.
3. **Central Snapshot Collection (`server.ts:76-316`, `src/scanners/orchestrator.ts:356-524`):**
   - `sandbox.sovaeye.local` runs an in-process synthetic HTTP/security.txt/OPTIONS fixture with zero outbound I/O (`tlsCertificate.available = false`, `dnsSnapshot.available = false` so no fake TLS/DNS results are fabricated).
   - Live public targets run `assertSafePublicUrl()` -> `resolveAndValidateTarget()`, then fetch bounded single-origin read-only snapshots centrally (`fetchValidatedPublicResponse`, optional `fetchValidatedSecurityTxt`, `fetchValidatedHttpMethods`, `inspectValidatedTlsCertificate`, `inspectValidatedDnsRecords`).
4. **Execution, Per-Scanner Fault Isolation, & Normalization (`src/scanners/orchestrator.ts:532-692`, `src/scanners/normalizer.ts`):**
   - Only `plan.selection.executableModules` run. Each module executes inside an isolated `try/catch` (added during this audit so one scanner exception logs and populates `scanners_failed` without aborting the entire assessment or losing findings from healthy scanners).
   - `normalizeFinding()` assigns module identity (`scanner_name`, `module_id`, `module_version`), deterministic 16-char SHA-256 `fingerprint`, and `deduplicateAndSortFindings()` sorts by severity descending.

---

## 3. Implementation Quality & Coverage Audit (All 19 Executable Scanners)

### 3.1 Stage 7G Final Verified Scanners (2 Scanners — `command_injection_posture` & `file_upload_security`)

| Scanner ID | Stage 7G Verified Scope | Finding IDs & Key Safeguards |
|---|---|---|
| `command_injection_posture` (`src/scanners/modules/commandInjectionPostureScanner.ts`) | Strictly passive/static assessment over observed HTTP responses, supplied/discovered OpenAPI 3.x / Swagger 2.0 specs (`specSafety.ts` bounded parser), and supplied `clientSourceEvidence`. Covers POSIX/Windows CMD/PowerShell/Python `subprocess`/Node `child_process`/Go `os/exec`/Java `ProcessBuilder`/OS `uid=`/`gid=` error disclosures (`CMDI-001`, suppressing HTTP 200 documentation examples), unconstrained OpenAPI & URL command/system-utility parameters (`CMDI-002`, silent on `enum`, IPv4/IPv6/UUID, or anchored shell-safe regex), documented shell/process/CLI utility interfaces (`CMDI-003`, resistant to CQRS and negated descriptions), static source process-execution sinks with comment stripping, constant-only skipping, safe `execFile`/`shell: false` exclusion, and untrusted input correlation (`CMDI-004`), invalid/oversized/prototype-polluted/external-`$ref` specs (`CMDI-005`), and honest `insufficient_evidence` (`CMDI-006`). | `CMDI-001`..`CMDI-006` (6 unique IDs). Strictly `passive` (`passiveOnly: true`, `riskLevel: 'Low'`); zero OS command execution, zero shell metacharacters/payloads/time delays/OOB callbacks, zero direct network or `child_process` calls in `src/scanners/`; secrets/tokens strictly redacted. |
| `file_upload_security` (`src/scanners/modules/fileUploadSecurityScanner.ts`) | Strictly passive/static assessment over OpenAPI `multipart/form-data` / `application/octet-stream` / `format: binary|byte` / Swagger 2.0 `type: file`, HTML `<input type="file">` forms (`responses[]` & `crawl.forms`), and upload middleware source evidence (`multer`, `formidable`, `busboy`, `multiparty`). Covers missing/wildcard/dangerous MIME or extension allowlists (`FILEUP-001`), missing or excessive (`> 100 MB`) upload size bounds (`FILEUP-002`), unconstrained filename/path parameters & unsafe `originalname` path joining (`FILEUP-003`), public storage/webroot serving/unauthenticated retrieval & active SVG/HTML serving without `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff` (`FILEUP-004`), unauthenticated upload operations (`security: []` or missing security) and HTTP/CSRF-missing HTML upload forms (`FILEUP-005`), missing malware scanning/quarantine or magic-byte content-type consistency indicators (`FILEUP-006`), malformed/oversized/prototype-polluted/external-`$ref` specs (`FILEUP-007`), and honest `insufficient_evidence` (`FILEUP-008`). | `FILEUP-001`..`FILEUP-008` (8 unique IDs). Strictly `passive` (`passiveOnly: true`, `riskLevel: 'Low'`); zero file uploads, zero executable/web-shell/polyglot payloads, zero live path-traversal probes, zero direct network or `FormData` calls in `src/scanners/`; hardened upload spec produces zero risk findings; secrets strictly redacted. |

### 3.2 Stage 7F Verified Scanners (2 Scanners — `sql_injection_posture` & `xss_posture`)

| Scanner ID | Stage 7F Verified Scope | Finding IDs & Key Safeguards |
|---|---|---|
| `sql_injection_posture` (`src/scanners/modules/sqlInjectionPostureScanner.ts`) | Strictly passive/static assessment over observed HTTP responses and supplied/discovered OpenAPI 3.x / Swagger 2.0 specs (`specSafety.ts` bounded parser: `<= 512 KB`, depth `<= 32`, prototype-pollution & external `$ref` blocking). Covers database-specific SQL error signatures (MySQL/MariaDB, PostgreSQL, MSSQL, Oracle, SQLite, SQLSTATE; skips generic 500s & doc examples), risky raw-query/clause/filter/sort parameter design, unconstrained DB-facing OpenAPI query/path/header/body inputs, DB driver/ORM/header/error-schema disclosure, malformed/oversized/external-`$ref` spec warnings, and honest `insufficient_evidence` when no SQL-facing evidence exists. | `SQLI-001`..`SQLI-006` (6 unique IDs). Strictly `passive` (`passiveOnly: true`); zero SQL syntax payloads, zero timing probes, zero DB extraction/mutations; zero direct network calls in `src/scanners/`; DB URIs/tokens/API keys strictly redacted. |
| `xss_posture` (`src/scanners/modules/xssPostureScanner.ts`) | Passive + optional `standard`-profile inert alphanumeric reflection assessment over observed HTTP responses, inline scripts, supplied `clientSourceEvidence` / `storedContentSamples`, and opt-in `xssCanarySnapshot`. Covers context-aware reflection classification (`html_text`, `html_attribute_quoted`, `html_attribute_unquoted`, `html_event_handler`, `url_attribute`, `javascript_string`, `javascript_code`, `json_or_plain_text`), unencoded metacharacter reflection (`XSS-001`, silent on HTML-encoded output), context-sensitive encoding & inert alphanumeric canary warnings (`XSS-002`, explicitly noting reflection does not prove executable XSS), static DOM sinks (`innerHTML`, `outerHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html`, `eval`) with source-to-sink correlation and `DOMPurify`/comment filtering (`XSS-003`), read-only stored-content/unescaped-template indicators (`XSS-004`), non-duplicating standalone CSP fallback (`XSS-005`, suppressed whenever `security_headers` is active + orchestrator defense-in-depth), and honest `insufficient_evidence` (`XSS-006`). | `XSS-001`..`XSS-006` (6 unique IDs). Zero direct network calls in `src/scanners/`; optional inert canary in `server.ts` strictly gated to `standard` profile + `enableInertCanaryProbe: true`, max 3 IP-pinned GETs via `safeHttpRequest`, strictly matching `/^[a-z0-9]{12,24}$/` (zero HTML/JS/metacharacters); zero persistent submissions. |

### 3.2 Stage 7E Verified Scanners (2 Scanners — `api_security` & `graphql_security`)

| Scanner ID | Stage 7E Verified Scope | Finding IDs & Key Safeguards |
|---|---|---|
| `api_security` (`src/scanners/modules/apiSecurityScanner.ts`) | Hybrid offline/passive + optional `standard`-profile bounded read-only OpenAPI 3.x (JSON/YAML) & Swagger 2.0 assessment (`specSafety.ts` bounded parser: `<= 512 KB`, depth `<= 32`, `<= 15,000` nodes, `js-yaml` `JSON_SCHEMA`, prototype-pollution & external `$ref` blocking). Covers public spec/Swagger UI/ReDoc exposure, missing/inconsistent/weak auth, embedded secret & weak JWT redaction (reusing `inspectJwtTokensInText`), static BOLA/BFLA review warnings with explicit runtime limitations, request/pagination validation, sensitive response fields, JSON error/stacktrace disclosure, deprecation/versioning, rate-limit contracts/headers, and honest `insufficient_evidence` when no API evidence exists. | `API-SEC-001`..`API-SEC-016` (16 unique IDs). Zero direct network calls in `src/scanners/`; optional bounded discovery in `server.ts` (`<= 3` read-only GETs via IP-pinned `safeHttpRequest` in `standard` profile only); zero raw secrets in output; zero duplication of `security_headers`/`cors_security`/`cookie_security`. |
| `graphql_security` (`src/scanners/modules/graphqlSecurityScanner.ts`) | Hybrid offline/passive + optional `standard`-profile bounded read-only GraphQL security assessment over SDL, Introspection JSON, sample queries, observed responses, and gateway config. Covers confirmed introspection/IDE exposure (never fabricated on schema-only input), malformed/oversized/prototype-pollution validation, recursive type cycles & deep queries, unbounded `[Object]` list fields, gateway depth/complexity config vs `insufficient_evidence`, sensitive fields & admin queries, sensitive mutations without auth directives (zero mutations sent), object/field auth gap warnings, error disclosure (`Did you mean`, stack traces, SQL/ORM), batching & alias amplification, HTTP method/content-type/rate-limit posture, and honest `insufficient_evidence` when no GraphQL evidence exists. | `GRAPHQL-SEC-001`..`GRAPHQL-SEC-012` (12 unique IDs). Zero mutations ever executed; zero direct network calls in `src/scanners/`; optional bounded discovery in `server.ts` (`<= 2` read-only `OPTIONS`/`GET {__typename}` requests via IP-pinned `safeHttpRequest` in `standard` profile only). |

### 3.2 Formerly `implemented_but_incomplete` — Upgraded to `implemented_and_verified` in Stage 7D (3 Scanners)

| Scanner ID | Stage 7D Verified Passive Scope | Finding IDs & Key Safeguards |
|---|---|---|
| `security_headers` (`src/scanners/modules/securityHeadersScanner.ts`) | Multi-response (`responses[]`) + separate redirect-hop (`redirectResponses[]`) inspection across HSTS (missing/malformed/short `max-age`/`includeSubDomains`), enforced CSP vs `Content-Security-Policy-Report-Only`, `X-Content-Type-Options`, `X-Frame-Options` & CSP `frame-ancestors` conflicts, `Referrer-Policy`, `Permissions-Policy`, `COOP`/`CORP`/`COEP`, sensitive-page `Cache-Control`, legacy headers (`X-XSS-Protection`, `Public-Key-Pins`, `Expect-CT`), and conflicting duplicate headers (`headerValues`). | `HDR-001..008`, `HDR-009` (fallback only when `cors_security` is disabled), `HDR-010..022`. Zero duplicate firing with `CORS-001`. |
| `sensitive_info_exposure` (`src/scanners/modules/sensitiveInfoExposureScanner.ts`) | Bounded multi-response (`<= 200 KB`/body) and redirect-hop passive inspection for runtime disclosure headers, versioned/OS `Server` banners (silent on bare `nginx`), high-confidence secrets (PEM private keys, AWS `AKIA`/`ASIA`, GitHub PATs, Stripe live keys, Slack tokens, Google API keys, DB URIs with credentials), suspicious secret assignments & redirect tokens (placeholder-filtered), stack traces, DB errors, internal RFC1918/private hosts (version-string filtered), filesystem paths, and source maps/directory listings/`.env` dumps. | `EXP-HDR-001..002`, `EXP-KEY-001`, `EXP-SEC-001`, `EXP-TRACE-001`, `EXP-DB-001`, `EXP-IP-001`, `EXP-PATH-001`, `EXP-DBG-001`. **Strict redaction**: raw secrets/tokens never appear in findings or evidence. |
| `websocket_security` (`src/scanners/modules/websocketSecurityScanner.ts`) | Multi-response + `crawl.websocketEndpoints` discovery with HTML comment stripping, plaintext `ws://` detection, strictly redacted WS query token detection, passive HTTP `101`/upgrade handshake header inspection (`ACAO`, handshake `Set-Cookie`, `Vary: Origin`/subprotocol), and explicit `WS-INSUFFICIENT` (`result_status: 'insufficient_evidence'`) when `wss://` or WS hints are observed without a captured handshake. | `WS-TLS-001`, `WS-AUTH-001`, `WS-CORS-001`, `WS-CK-001`, `WS-PROTO-001`, `WS-INSUFFICIENT`. Never fabricates Origin/auth enforcement claims without handshake evidence. |

### 3.3 `implemented_and_verified` (10 Stage 7B Scanners — Hardened in Stage 7D)

All 10 scanners below inspect structured evidence deterministically, avoid placeholder findings, honor `AbortSignal`, support typed schema-validated configuration (`Registry + UI`), and pass dedicated unit tests (`src/scanners/stage7b.test.ts`):

- **`jwt_security` (`jwtSecurityScanner.ts`):** Searches all `responses[]`, decodes base64url headers/payloads safely, **redacts raw JWT values via `redactJwt()`**, detects `alg:none`/weak algorithms, missing `exp`, sensitive payload claims, and `localStorage`/`sessionStorage` token storage writes. Also exports `inspectJwtTokensInText()` reused by `api_security`.
- **`auth_posture` (`authPostureScanner.ts`):** Inspects `responses[]` & `crawl.forms` for cleartext HTTP/GET password forms (`AUTH-001`, `AUTH-002`), missing CSRF token indicators on forms (`AUTH-003`), insecure session cookie flags (`AUTH-004`), Basic Auth over HTTP (`AUTH-005`), insecure auth-page `Cache-Control` (`AUTH-006`), and weak autocomplete (`AUTH-007`).
- **`ssrf_posture` (`ssrfPostureScanner.ts`):** Passively flags URL-fetching query/form parameters (`url`, `callback`, `redirect_uri`, `webhook`, etc. + user `customParameterNames`), third-party fetch URLs, and webhook/proxy/fetch API path hints (`SSRF-001..003`).
- **`file_inclusion_posture` (`fileInclusionPostureScanner.ts`):** Passively flags filesystem error disclosures (`ENOENT`, PHP stream/open_basedir, Java `FileNotFoundException`, .NET/Python errors, absolute OS paths) and file/template/download query parameters (`LFI-001..003`).
- **`security_txt_policy` (`securityTxtPolicyScanner.ts`, alias `custom_security_txt_policy`):** Parses RFC 9116 `security.txt`, validates `Contact` schemes, `Expires` syntax/expiry/horizon (`>365d`), `Canonical`, unknown fields, and emits `SECTXT-000` when snapshot is absent.
- **`cookie_security` (`cookieSecurityScanner.ts` + `cookieParsing.ts`):** Parses multi-cookie headers accurately (preserving commas inside `Expires=`), detects missing `Secure`, missing `HttpOnly`, missing/`None` `SameSite`, and `__Host-`/`__Secure-` prefix violations (`CK-001..005`).
- **`cors_security` (`corsSecurityScanner.ts`):** Flags wildcard+credentials (`CORS-001`), arbitrary/untrusted origin reflection against `trustedOrigins` (`CORS-002`), `null` origin (`CORS-003`), missing `Vary: Origin` / wildcard-without-creds (`CORS-004`), and `http://` origin trust on HTTPS (`CORS-005`).
- **`http_methods_security` (`httpMethodsSecurityScanner.ts`):** Evaluates read-only `OPTIONS` `Allow` / `Public` / `Access-Control-Allow-Methods` metadata for `TRACE`/`TRACK` (`METH-001`), dangerous WebDAV/PUT/DELETE methods (`METH-002`), non-baseline methods (`METH-003`), and optional `Allow` disclosure (`METH-004`).
- **`tls_certificate_security` (`tlsCertificateSecurityScanner.ts`):** Evaluates `TlsCertificateSnapshot` for unavailable evidence (`TLS-INSUFFICIENT`), expired/not-yet-valid/expiring-soon certs (`TLS-001`), trust/self-signed/SAN hostname mismatch (`TLS-002`), weak SHA-1/MD5 signatures (`TLS-003`), SSL/TLS < 1.2 or below `minimumTlsVersion` (`TLS-004`), and missing cert metadata (`TLS-005`).
- **`dns_security_posture` (`dnsSecurityPostureScanner.ts`):** Evaluates `DnsSecuritySnapshot` (bounded to validated hostname + up to 5 validated DKIM selectors; zero brute-force enumeration) for unavailable evidence (`DNS-INSUFFICIENT`), missing/weak/permissive/over-limit SPF (`DNS-001..002`), missing/weak DMARC (`DNS-003..004`), missing DKIM for known selectors (`DNS-005`), and missing CAA (`DNS-006`).

---

## 4. Stage 7C Networking & Security Safety Audit

1. **Zero Direct Socket / Fetch / Process Calls Inside `src/scanners/`:**  
   Automated static audit (`src/scanners/audit.test.ts` & `src/scanners/stage7g.integration.test.ts`) verifies **0 calls** to `fetch()`, `http.request`, `https.request`, `net.connect`, `tls.connect`, `dns.*`, `child_process`, or `FormData` across all `src/scanners/` modules (all 19 executable scanners + shared helpers). All scanners consume strictly pre-fetched, orchestrator-provided snapshots and user-supplied evidence.
2. **Authoritative Network Guard (`src/network/safeHttpClient.ts`):**
   - Validates URL syntax, scheme (`http:` / `https:` only), strips embedded credentials, resolves DNS `A`/`AAAA` records upfront, blocks loopback, RFC1918 private, CGNAT (`100.64.0.0/10`), link-local / cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `.internal`, `.local`, `metadata.google.internal`), IPv4-mapped IPv6 (`::ffff:`), NAT64 (`64:ff9b::`), Teredo (`2001::`), and multicast/reserved ranges.
   - Pins outbound HTTP/HTTPS/TLS connections to the prevalidated IP via a custom `lookup` hook while preserving original SNI (`servername`) and `Host` header (mitigating DNS rebinding).
   - Validates every HTTP redirect hop (`followRedirects`, `maxRedirects: 5`, `allowProtocolDowngrade: false`, `allowedDomains` scope check) and enforces byte limits (`maxResponseBytes`) and timeouts (`timeoutMs` + `AbortSignal`).
   - Enforces `rejectUnauthorized: true` for live HTTPS requests while allowing pinned TLS metadata inspection to read cert chain authorization errors safely.
   - Stage 7E & Stage 7F bounded read-only auxiliary probes (`fetchValidatedApiDiscovery` <= 3 GETs, `fetchValidatedGraphqlDiscovery` <= 2 `OPTIONS`/`GET {__typename}` requests, `fetchValidatedXssCanary` <= 3 inert alphanumeric GETs matching `/^[a-z0-9]{12,24}$/`) execute exclusively in `server.ts` through `safeHttpRequest`, gated on `profile === 'standard'`, `!isSandbox`, and explicit module opt-in configuration.
3. **DNS Helper Review (`server.ts`):**  
   `inspectValidatedDnsRecords()` calls `dns.resolveTxt` and `dns.resolveCaa` directly (outside `safeHttpClient.ts`) rather than establishing network sockets. It runs **only after** `assertSafePublicUrl()`, strips brackets/zone IDs, skips raw IP literals (`net.isIP(domain)`), limits lookups via `withDnsTimeout(..., 4000)`, restricts DKIM queries to max 5 schema-validated selectors matching `/^[a-zA-Z0-9._-]{1,63}$/`, and never performs zone transfers or dictionary brute-forcing.
4. **Error Sanitization (`server.ts`, `src/scanners/orchestrator.ts`):**  
   `/api/assess` and `/api/assess/stream` map unexpected backend exceptions via `sanitizeAssessmentError()` to generic public messages (preventing stack-trace or internal network leakage), while individual scanner throws isolate cleanly into `scanners_failed` with first-line bounded messages (`<= 200` chars).

---

## 5. Active & Interactive Safety Model (Enforced Across All 19 Web/API Scanners)

All **19** Web & API Security scanners (including Stage 7G's `command_injection_posture` and `file_upload_security`) enforce these non-negotiable engineering boundaries:

1. **Profile Separation (`passive` vs `standard`):**
   - `passive`: Zero mutating or parameter-fuzzing probes; inspects only existing primary/crawled GET responses, headers, forms, OpenAPI specs, and error strings.
   - `standard`: Permits strictly bounded, non-destructive **read-only verification probes** only when `executionMode` explicitly declares `active_safe` (e.g., `xss_posture` harmless alphanumeric reflection canary; `graphql_security` single read-only `__schema` query type summary; `api_security` bounded read-only GET on standard spec paths `/openapi.json`, `/swagger.json`).
2. **Strict Non-Exploitation Guarantee:**
   - **Prohibited payloads:** Zero SQL syntax injection (`' OR 1=1`, `UNION SELECT`, `SLEEP()`), zero OS shell command execution (`; id`, `| whoami`, backticks), zero script execution payloads (`<script>`, `onerror=`), zero file upload POST/multipart writes, zero brute-force endpoint discovery, and zero SSRF callback URLs.
3. **Authorization & Target Scope Pinning:**
   - Must execute strictly inside `ScannerOrchestrator` after `validateScheduledAuthorization` / explicit `authorizationConfirmed === true` and `resolveAndValidateTarget()` IP pinning. All auxiliary requests (`safeHttpRequest`) must pin `allowedDomains`, disable protocol downgrades, and enforce an aggregate **per-run request budget** (`<= 25` total requests, `<= 150 KB` response cap per auxiliary fetch, `<= 5s` per request).
4. **Evidence Redaction & Honest Reporting:**
   - Redact reflected secrets, bearer headers, cookies, or PII from probe evidence; never label absent evidence or blocked probes (`403`/`429`) as "not vulnerable" (`Insufficient Evidence` / `Informational Observation` only).

---

## 6. Registry, Backend API, Utils & GUI Reconciliations Applied in This Audit

- **Scanner Completeness & Audit Metadata (`src/types/sovaeye.ts`, `src/scanners/types.ts`, `src/scanners/registry.ts`, `server.ts`):**
  - Added additive `completeness` (`'verified' | 'incomplete' | 'planned' | 'unavailable'`), `completenessNote`, `auditClassification`, and `aliases` to registry & `/api/plugins` responses, plus `verifiedCount: 10` and `incompleteCount: 3` top-level counts alongside preserved `executableCount: 13`, `implementedCount: 13`, and `plannedCount: 6`.
- **Orchestrator Fault Isolation & Outcome Tracking (`src/scanners/orchestrator.ts`):**
  - Wrapped `scanner.execute(context)` in per-scanner `try/catch` to populate `scanners_failed` without crashing the scan; added `scanners_insufficient_evidence`, `scanners_disabled`, `scanners_profile_skipped`, and `scanner_outcomes` to `scan_statistics`.
- **Static Catalog Sync (`src/utils/assessmentUtils.ts`):**
  - Updated `BUILTIN_MODULES` from 14 stale Python entries to the canonical 19 Web/API catalog entries and separated `scanners_executed` (13) from `scanners_unavailable` (6) on synthetic baseline fixtures.
- **Web/API GUI Clarity (`WorkbenchView.tsx`, `PluginsView.tsx`, `DomainOverview.tsx`):**
  - Distinguished `Implemented (Verified)` vs `Implemented (Incomplete)` (with baseline scope note), renamed `PluginsView` `Enabled` column header to `Policy Toggle`, clarified `Disabled by Policy (Operator)` / `Disabled by Policy (Profile)` vs `Non-Executable (Planned)` reasons, and surfaced `Failed` / `Insufficient Evidence` / `Policy Skipped` / `Planned` counts in the Workbench execution snapshot.

---

## 7. Audit Functional Corrections — Resolved in Stage 7D

All deferred finding-quality issues identified in the initial audit have now been implemented and verified by `src/scanners/stage7d.test.ts`:

1. **Duplicate CORS Finding Resolved (`CORS-001` vs `HDR-009`):**  
   `cors_security` is the authoritative owner of wildcard+credentials CORS (`CORS-001`). `security_headers` suppresses `HDR-009` whenever `cors_security` is active in `context.activeScannerIds`, and `ScannerOrchestrator` enforces defense-in-depth suppression when both exist for the same `affected_url`. `HDR-009` remains as an automatic fallback if an operator disables `cors_security`.
2. **All Finding ID Collisions Eliminated (Automated Verification):**  
   Split every reused finding ID across all 13 scanners: `CORS-004` (missing `Vary: Origin`) vs `CORS-006` (unverified credentialed origin); `SECTXT-004` (expired) vs `SECTXT-004B` (expiring soon); `SECTXT-005` (malformed/Canonical) vs `SECTXT-006` (HTML returned), `SECTXT-007` (invalid Contact), `SECTXT-008` (invalid Expires); `TLS-001` (expired) vs `TLS-001B` (expiring soon) vs `TLS-001C` (not yet valid); `TLS-005` (missing fields) vs `TLS-005B` (unparseable date); `TLS-006` (weak signature algorithm) and `TLS-007` (weak negotiated cipher suite); `DNS-002` (weak/permissive SPF) vs `DNS-007` (multiple SPF) vs `DNS-008` (CAA lookup error/timeout). An automated collision check in `stage7d.test.ts` asserts 100% uniqueness across all 13 `*Scanner.ts` modules.
3. **Explicit `insufficient_evidence` in `http_methods_security`:**  
   When `httpMethods` snapshot fails/omits headers and primary `Allow`/`Public`/`Access-Control-Allow-Methods` metadata is absent, `http_methods_security` emits `METH-INSUFFICIENT` (`result_status: 'insufficient_evidence'`) with explicit limitations rather than silently returning `[]`.
4. **Edge-Case Hardening in `jwt_security`, `tls_certificate_security`, and `dns_security_posture`:**
   - `jwt_security`: Added expired `exp` (`JWT-006`), future `nbf` (`JWT-007`), invalid non-numeric timestamps (`JWT-008`), optional/malformed `iss`/`aud` (`JWT-009`), malformed segment resilience, and explicit passive non-verified cryptographic signature `limitations`.
   - `tls_certificate_security`: Evaluates weak/legacy/non-PFS negotiated ciphers (`TLS-007`) only when `cipherName` is actually observed (never fabricated when absent).
   - `dns_security_posture`: Separates CAA query errors/timeouts (`DNS-008`, `result_status: 'insufficient_evidence'`) from confirmed missing CAA (`DNS-006`), and checks bounded 1-hop parent-domain CAA inheritance (`parentCaaRecords`) in `server.ts` to avoid false positives on subdomains.
5. **Normalized Finding Contract & GUI Visibility:**  
   Standardized `result_status` (`pass | fail | warning | insufficient_evidence | not_applicable`), `evidence_references`, bounded `redacted_evidence_excerpt`, and `limitations` across `normalizer.ts`, `ReportsView.tsx`, HTML exports, and `WorkbenchView.tsx` / `PluginsView.tsx`.
6. **Honest Remaining Limitations (Post-Stage 7G — 19/19 Complete):**  
   All 19 verified Web & API scanners operate strictly within non-destructive passive or bounded read-only boundaries (zero OS command execution or shell metacharacter payloads, zero file uploads or executable/web-shell/polyglot tests, zero live path-traversal probes, zero SQL syntax payloads or time-delay probes, zero executable XSS payloads or persistent stored-XSS submissions, zero active BOLA/BFLA object tampering, zero GraphQL mutations, zero cryptographic JWT signature verification, zero active WebSocket CSWSH Origin-spoofing handshakes, zero active TLS cipher enumeration beyond negotiated peer cipher, and zero deep subdomain/DNSSEC chain validation). Static OpenAPI, HTML form, and source-code findings explicitly distinguish documented/observed indicators from live runtime server-side enforcement verification.
