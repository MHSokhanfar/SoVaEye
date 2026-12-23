# SoVaEye — Web & API Security Scanner Implementation Roadmap

**Current State (Post-Stage 7G — Complete):** 19 Catalog Scanners (**19** `implemented_and_verified`, **0** `implemented_but_incomplete`, **0** `planned`, **0** `missing_or_orphaned`)  
**Prerequisite Architecture:** Stage 7C IP-pinned `src/network/safeHttpClient.ts`, `ScannerRegistry` (`src/scanners/registry.ts`), `ScannerOrchestrator` (`src/scanners/orchestrator.ts`)  
**Separation Invariant:** Strictly scoped to `src/scanners/` Web/API modules; never alters Enterprise (`60/60`) or Base Infrastructure Adapters (`2/11`).

---

## Stage Summary & Priority Sequence

| Stage | Target Deliverable | Scanners Covered | Execution Mode Boundary |
|---|---|---|---|
| **Stage 7C.R (Completed)** | Catalog, API, GUI, & Fault-Isolation Reconciliation | Registry, `WorkbenchView`, `PluginsView`, `assessmentUtils` | Metadata & error-isolation reconciliation only |
| **Stage 7D (Completed)** | Incomplete Baseline Hardening, Finding Quality & Deduplication | `security_headers`, `sensitive_info_exposure`, `websocket_security` + all 6 deferred audit fixes (`cors`, `security_txt`, `http_methods`, `jwt`, `tls`, `dns`) + finding normalization | Strictly passive multi-response & redirect-hop snapshot evaluation with secret redaction |
| **Stage 7E (Completed)** | API & GraphQL Security Implementation | `api_security`, `graphql_security` | Hybrid: offline/passive spec, SDL, introspection, & response analysis + optional `standard`-profile bounded read-only IP-pinned discovery (`safeHttpClient.ts`) |
| **Stage 7F (Completed)** | SQL Injection & Cross-Site Scripting Security | `sql_injection_posture`, `xss_posture` | Strictly passive SQLi error/schema analysis; passive XSS context/DOM-sink/stored-indicator analysis + optional `standard`-profile inert alphanumeric canary (`safeHttpClient.ts`) |
| **Stage 7G (Completed)** | Command Injection & File Upload Security | `command_injection_posture`, `file_upload_security` | Strictly passive/static OpenAPI, response, HTML form, and source-code inspection |

---

## Stage 7C.R — Catalog, Registry, API, & GUI Reconciliation (Completed in Audit)

- Reconciled `ScannerRegistry` / `/api/plugins` / `WorkbenchView` / `PluginsView` / `DomainOverview` to distinguish `implemented_and_verified` (10) from `implemented_but_incomplete` (3) and `planned` (6) without changing `executableCount: 13`.
- Renamed `PluginsView` misleading `Enabled` column to `Policy Toggle` and clarified `Disabled by Policy (Operator)` vs `Disabled by Policy (Profile)` vs `Non-Executable (Planned)`.
- Added per-scanner `try/catch` fault isolation (`scanners_failed`) and `insufficient_evidence` / `scanner_outcomes` telemetry to `executeAssessmentPlan()`.
- Reconciled `BUILTIN_MODULES` in `src/utils/assessmentUtils.ts` with the 19-module catalog.

---

## Stage 7E — `api_security` & `graphql_security` (Completed)

### Delivered Components
1. **Shared Bounded Parser & Redactor (`src/scanners/modules/specSafety.ts`):**
   - Enforces `<= 512 KB` input size cap, max nesting depth `32`, max `15,000` object nodes, max `1,000` collection items, max `50` YAML aliases, `js-yaml` `JSON_SCHEMA` safe parsing (rejecting `!!js/*` tags), prototype-pollution key rejection (`__proto__`, `constructor`, `prototype`), local-only `#/` `$ref` validation, and secret/URL/JWT redaction helpers.
2. **`api_security` (`src/scanners/modules/apiSecurityScanner.ts` — `API-SEC-001`..`API-SEC-016`):**
   - Evaluates OpenAPI 3.x (JSON/YAML) and Swagger 2.0 specifications, observed HTTP responses, and optional `standard`-profile server-side bounded read-only discovery (`fetchValidatedApiDiscovery`, max 3 GETs to `/openapi.json`, `/swagger.json`, `/v3/api-docs` via IP-pinned `safeHttpClient.ts`). Covers spec/Swagger UI exposure, malformed specs, blocked external `$ref`, missing/weak/query auth, embedded secret & weak JWT redaction (reusing `inspectJwtTokensInText`), static BOLA/BFLA review warnings, schema/pagination/sensitive-response/error-schema/JSON-error/deprecation/rate-limit checks, and honest `API-SEC-016` (`insufficient_evidence`).
3. **`graphql_security` (`src/scanners/modules/graphqlSecurityScanner.ts` — `GRAPHQL-SEC-001`..`GRAPHQL-SEC-012`):**
   - Evaluates GraphQL SDL, Introspection JSON, sample queries, observed responses, gateway config, and optional `standard`-profile server-side bounded read-only discovery (`fetchValidatedGraphqlDiscovery`, max 2 requests: `OPTIONS /graphql` + `GET /graphql?query=%7B__typename%7D` via IP-pinned `safeHttpClient.ts`). Zero GraphQL mutations ever sent; never fabricates introspection or gateway depth-limit findings from schema-only inputs; emits honest `GRAPHQL-SEC-012` (`insufficient_evidence`) when no GraphQL evidence is present.
4. **GUI, Orchestrator, & Test Coverage:**
   - Added collapsible **API & GraphQL Specification Evidence (Optional)** panel in `WorkbenchView.tsx` with sample OpenAPI YAML and GraphQL SDL + Gateway Config loaders, wired into `/api/assess` and `/api/assess/stream`, and verified with `apiSecurity.test.ts`, `graphqlSecurity.test.ts`, `stage7e.integration.test.ts`, `audit.test.ts`, and `stage7d.test.ts` (**15/19** executable, **4** planned).

---

## Stage 7F — `sql_injection_posture` & `xss_posture` (Completed)

### Delivered Components
1. **`sql_injection_posture` (`src/scanners/modules/sqlInjectionPostureScanner.ts` — `SQLI-001`..`SQLI-006`, `passive`, `passiveOnly: true`):**
   - Passively inspects `responses[]` and supplied/discovered OpenAPI 3.x / Swagger 2.0 specs (`specSafety.ts`) for database-specific SQL error signatures (MySQL/MariaDB, PostgreSQL, MSSQL, Oracle, SQLite, SQLSTATE; skips generic 500s & doc examples), risky raw-query/clause/filter/sort parameters, unconstrained DB-facing OpenAPI query/path/header/body inputs, database engine/ORM/header/error-schema disclosure, malformed/oversized/external-`$ref` spec gaps, and honest `SQLI-006` (`insufficient_evidence`). Zero SQL payloads, zero time delays, zero DB extraction/mutations, and strict DB URI/token/API-key redaction.
2. **`xss_posture` (`src/scanners/modules/xssPostureScanner.ts` — `XSS-001`..`XSS-006`, `hybrid`, `passiveOnly: false`):**
   - Context-aware reflection classifier (`classifyReflectionContext`), unencoded metacharacter reflection (`XSS-001`, zero false positives on HTML-encoded output), context-sensitive encoding & inert alphanumeric canary reflections (`XSS-002`, explicitly noting reflection does not prove executable XSS), static DOM sinks with comment stripping, statement-scoped `DOMPurify` filtering, and untrusted-source correlation (`XSS-003`), read-only stored-content & unescaped-template indicators (`XSS-004`, zero persistent submissions), standalone non-duplicating CSP fallback (`XSS-005`, suppressed whenever `security_headers` is active + orchestrator defense-in-depth), and honest `XSS-006` (`insufficient_evidence`).
   - Server-side `fetchValidatedXssCanary` in `server.ts` is strictly gated to `profile === 'standard' && !isSandbox && enableInertCanaryProbe === true`, bounded to `<= 3` read-only IP-pinned GETs via `safeHttpRequest` using strictly lowercase alphanumeric markers matching `/^[a-z0-9]{12,24}$/`.
3. **GUI, Orchestrator, & Test Coverage:**
   - Extended Workbench evidence drawer (`WorkbenchView.tsx`, `App.tsx`) with **Client-Side Source & Stored-Content Evidence** and sample loader (`Load Sample Client Source`), plus query/filter/sort parameters in the sample OpenAPI YAML; verified with `sqlInjectionPosture.test.ts`, `xssPosture.test.ts`, `stage7f.integration.test.ts`, `audit.test.ts`, and `stage7d.test.ts` (**17/19** executable, **2** planned).

---

## Stage 7G — `command_injection_posture` & `file_upload_security` (Completed)

### Delivered Components
1. **`command_injection_posture` (`src/scanners/modules/commandInjectionPostureScanner.ts` — `CMDI-001`..`CMDI-006`, `passive`, `passiveOnly: true`):**
   - Strictly passive/static inspection of observed HTTP responses, supplied/discovered OpenAPI 3.x / Swagger 2.0 specs (`specSafety.ts`), and supplied source evidence. Covers POSIX/Windows CMD/PowerShell/Python `subprocess`/Node `child_process`/Go `os/exec`/Java `ProcessBuilder`/OS `uid=`/`gid=` error disclosures (`CMDI-001`), unconstrained command/system-utility parameters with allowlist/regex/UUID/IP false-positive filtering (`CMDI-002`), documented shell/process/CLI utility endpoints with CQRS/negation filtering (`CMDI-003`), static source process sinks with comment stripping, safe `execFile`/`shell: false` exclusion, and untrusted-input correlation (`CMDI-004`), invalid/oversized/prototype-polluted/external-`$ref` specs (`CMDI-005`), and honest `insufficient_evidence` (`CMDI-006`). Zero OS command execution, zero shell metacharacters/payloads/time delays/OOB callbacks.
2. **`file_upload_security` (`src/scanners/modules/fileUploadSecurityScanner.ts` — `FILEUP-001`..`FILEUP-008`, `passive`, `passiveOnly: true`):**
   - Strictly passive/static inspection of OpenAPI `multipart/form-data`/`application/octet-stream`/`format: binary|byte`/Swagger 2.0 `type: file`, HTML `<input type="file">` forms, and upload middleware source (`multer`, `formidable`, `busboy`, `multiparty`). Covers missing/wildcard/dangerous MIME or extension allowlists (`FILEUP-001`), missing or excessive (`> 100 MB`) size limits (`FILEUP-002`), unconstrained filename/path parameters & unsafe `originalname` path joins (`FILEUP-003`), public/webroot storage, unauthenticated retrieval, and active SVG/HTML serving without `Content-Disposition: attachment` + `nosniff` (`FILEUP-004`), unauthenticated upload operations & HTTP/CSRF-missing HTML upload forms (`FILEUP-005`), missing malware scanning/quarantine or magic-byte consistency indicators (`FILEUP-006`), malformed/unsafe specs (`FILEUP-007`), and honest `insufficient_evidence` (`FILEUP-008`). Zero file uploads, zero executable/web-shell/polyglot payloads, zero live path-traversal probes.
3. **GUI, Catalog, & Test Coverage:**
   - Completed authoritative **19/19** Web & API Security scanner catalog (`0` planned, `0` incomplete); enriched Workbench sample OpenAPI YAML and source evidence with diagnostic/upload endpoints & middleware patterns; verified with `commandInjectionPosture.test.ts`, `fileUploadSecurity.test.ts`, `stage7g.integration.test.ts`, cross-catalog finding-ID uniqueness checks across all 19 `*Scanner.ts` files, full regression suite, live API checks, and Playwright browser verification.

---

## Stage 7D — Incomplete Baseline Hardening & Finding Quality (Completed)

### Delivered Improvements
1. **Hardened `security_headers` (`implemented_and_verified`):** Multi-response + redirect-hop evaluation, Report-Only vs enforced CSP, HSTS depth/malformed/max-age, `X-Frame-Options` & `frame-ancestors` conflicts, `Referrer-Policy`, `Permissions-Policy`, `COOP`/`CORP`/`COEP`, sensitive-page `Cache-Control`, legacy headers, duplicate header conflicts via `headerValues`, and CORS deduplication (`HDR-009` suppressed when `cors_security` is active).
2. **Hardened `sensitive_info_exposure` (`implemented_and_verified`):** Bounded (`<= 200 KB`) multi-response & redirect-hop passive inspection for runtime headers, versioned `Server` banners, strictly redacted high-confidence secrets & suspicious assignments/redirect tokens, stack traces, DB errors, internal RFC1918/private hosts, filesystem paths, and debug/source-map/directory-listing exposure.
3. **Hardened `websocket_security` (`implemented_and_verified`):** Multi-response & `crawl.websocketEndpoints` inspection, HTML comment stripping, strictly redacted WS query tokens, observed HTTP `101` handshake analysis (`WS-CORS-001`, `WS-CK-001`, `WS-PROTO-001`), and explicit `WS-INSUFFICIENT` (`result_status: 'insufficient_evidence'`) when `wss://` is seen without a captured handshake.
4. **Resolved All Deferred Audit Functional Corrections:** Zero finding ID collisions across all 13 scanners (enforced by automated test), `METH-INSUFFICIENT` in `http_methods_security`, JWT `exp`/`nbf`/invalid-timestamp/`iss`/`aud`/signature-limitation checks, TLS weak cipher (`TLS-007`) without fabricating absent cipher metadata, and DNS CAA error/timeout (`DNS-008`) + 1-hop parent-domain CAA inheritance (`parentCaaRecords`).
5. **Standardized Finding Normalization & GUI Visibility:** Added `result_status`, `evidence_references`, `redacted_evidence_excerpt`, and `limitations` across `normalizer.ts`, `ReportsView.tsx`, HTML exports, `WorkbenchView.tsx`, and `PluginsView.tsx`.
6. **Stage 7D Verified Baseline (Superseded by Stage 7E 15/19 above):** Completed 13/19 verified Web/API scanners (`0` incomplete) prior to Stage 7E.
