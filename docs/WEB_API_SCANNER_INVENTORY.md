# SoVaEye — Authoritative Web & API Security Scanner Inventory

**Audit Baseline Date:** 2026-12-03 *(Stage 7H QA-Hardened & Verified — 19/19 Complete; see `docs/WEB_API_SCANNER_QA_REPORT_STAGE7H.md`)*  
**Registry Source:** `src/scanners/catalog.ts` (`defaultScannerRegistry`) & `src/scanners/modules/*`  
**Classification Vocabulary (Strict):**  
- `implemented_and_verified` (**19**)  
- `implemented_but_incomplete` (**0**)  
- `registered_but_not_executable` (**0**)  
- `planned` (**0**)  
- `missing_or_orphaned` (**0**)  

*(Strictly separate from the **60/60** Enterprise Assessment Catalog under `src/infrastructure/modules/` and the **2/11** Base Infrastructure Adapters under `src/infrastructure/`.)*

---

## 1. Summary Inventory Table (All 19 Registered Web/API Scanners)

| # | Scanner ID | Display Name | Classification | Source File / Status | Mode | Safe Profile(s) | Executable |
|---:|---|---|---|---|---|---|:---:|
| 1 | `security_headers` | HTTP Security Headers | `implemented_and_verified` | `src/scanners/modules/securityHeadersScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 2 | `sensitive_info_exposure` | Sensitive Information Exposure | `implemented_and_verified` | `src/scanners/modules/sensitiveInfoExposureScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 3 | `websocket_security` | WebSocket Security | `implemented_and_verified` | `src/scanners/modules/websocketSecurityScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 4 | `jwt_security` | JWT Security | `implemented_and_verified` | `src/scanners/modules/jwtSecurityScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 5 | `auth_posture` | Authentication Posture | `implemented_and_verified` | `src/scanners/modules/authPostureScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 6 | `ssrf_posture` | SSRF Posture | `implemented_and_verified` | `src/scanners/modules/ssrfPostureScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 7 | `file_inclusion_posture` | File Inclusion & Path Traversal Posture | `implemented_and_verified` | `src/scanners/modules/fileInclusionPostureScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 8 | `security_txt_policy` | RFC 9116 security.txt Policy | `implemented_and_verified` | `src/scanners/modules/securityTxtPolicyScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 9 | `cookie_security` | Cookie & Session Attribute Security | `implemented_and_verified` | `src/scanners/modules/cookieSecurityScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 10 | `cors_security` | CORS Policy Security | `implemented_and_verified` | `src/scanners/modules/corsSecurityScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 11 | `http_methods_security` | HTTP Methods Security | `implemented_and_verified` | `src/scanners/modules/httpMethodsSecurityScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 12 | `tls_certificate_security` | TLS Certificate Security | `implemented_and_verified` | `src/scanners/modules/tlsCertificateSecurityScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 13 | `dns_security_posture` | DNS Security Posture | `implemented_and_verified` | `src/scanners/modules/dnsSecurityPostureScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 14 | `api_security` | API Security | `implemented_and_verified` | `src/scanners/modules/apiSecurityScanner.ts` | `hybrid` | `passive`, `standard` | Yes |
| 15 | `graphql_security` | GraphQL Security | `implemented_and_verified` | `src/scanners/modules/graphqlSecurityScanner.ts` | `hybrid` | `passive`, `standard` | Yes |
| 16 | `sql_injection_posture` | SQL Injection Posture | `implemented_and_verified` | `src/scanners/modules/sqlInjectionPostureScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 17 | `xss_posture` | XSS Posture | `implemented_and_verified` | `src/scanners/modules/xssPostureScanner.ts` | `hybrid` | `passive`, `standard` | Yes |
| 18 | `command_injection_posture` | Command Injection Posture | `implemented_and_verified` | `src/scanners/modules/commandInjectionPostureScanner.ts` | `passive` | `passive`, `standard` | Yes |
| 19 | `file_upload_security` | File Upload Security | `implemented_and_verified` | `src/scanners/modules/fileUploadSecurityScanner.ts` | `passive` | `passive`, `standard` | Yes |

---

## 2. Detailed Per-Scanner Authoritative Inventory

### 1. `security_headers` — HTTP Security Headers
- **Classification:** `implemented_and_verified` *(Upgraded in Stage 7D)*
- **Category:** `HTTP Security Headers` | **Source File:** `src/scanners/modules/securityHeadersScanner.ts` (`v1.0.0`)
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`, visible in `/api/plugins`, Workbench, and Plugins.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `minHstsMaxAgeSeconds` (`15768000`, `86400..63072000`), `requireHstsIncludeSubDomains` (`false`), `auditOptionalIsolationHeaders` (`false`)
- **Actual Security Checks:** Multi-response (`responses[]`) + separate redirect-hop (`redirectResponses[]`) checks for missing/permissive/malformed/Report-Only CSP (`HDR-001`, `HDR-002`, `HDR-012`, `HDR-013`), HSTS missing/invalid/short/redirect-hop (`HDR-003`, `HDR-010`, `HDR-011`, `HDR-021`, `HDR-022`), `X-Content-Type-Options` (`HDR-004`), `X-Frame-Options` & `frame-ancestors` missing/malformed/conflicting (`HDR-005`, `HDR-014`), `Referrer-Policy` (`HDR-006`, `HDR-007`), `Permissions-Policy` (`HDR-008`, optional `HDR-018`), `COOP`/`CORP`/`COEP` (`HDR-019`, optional `HDR-020`), sensitive-response `Cache-Control` (`HDR-015`), legacy headers (`HDR-016`), duplicate header conflicts (`HDR-017`), and fallback credentialed wildcard CORS (`HDR-009` only when `cors_security` is disabled).
- **Evidence Inputs Used:** `context.responses[]` (`headers`, `headerValues`), `context.redirectResponses[]`, `context.activeScannerIds`
- **Finding Output Format:** `NormalizedAssessmentFinding` (`HDR-001..022`) with `result_status`, `evidence_references`, `limitations`.
- **Stage 7C / Safety Compliance:** Purely passive snapshot inspection; 0 network calls.
- **Tests:** `src/scanners/registry.test.ts`, `src/scanners/stage7d.test.ts`.

### 2. `sensitive_info_exposure` — Sensitive Information Exposure
- **Classification:** `implemented_and_verified` *(Upgraded in Stage 7D)*
- **Category:** `Sensitive Information Exposure` | **Source File:** `src/scanners/modules/sensitiveInfoExposureScanner.ts` (`v2.0.0`)
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `maxFindingsPerResponse` (`10`, `1..25`), `inspectServerBanners` (`true`)
- **Actual Security Checks:** Multi-response bounded (`<= 200 KB`) & redirect-hop passive inspection for runtime headers (`EXP-HDR-001`), versioned/OS `Server` banners (`EXP-HDR-002`, silent on bare `nginx`), high-confidence redacted secrets (`EXP-KEY-001`), suspicious secret assignments & redirect query tokens (`EXP-SEC-001`, placeholder-filtered), stack traces (`EXP-TRACE-001`), database errors (`EXP-DB-001`), internal RFC1918/private hosts (`EXP-IP-001`, version-string filtered), server filesystem paths (`EXP-PATH-001`), and source maps / directory listings / `.env` dumps (`EXP-DBG-001`).
- **Evidence Inputs Used:** `context.responses[]` (`headers`, `body`), `context.redirectResponses[]`
- **Finding Output Format:** `NormalizedAssessmentFinding` (`EXP-*`) with strict redaction (`redacted_evidence_excerpt`, zero raw secret storage).
- **Stage 7C / Safety Compliance:** Purely passive; 0 network calls; strict secret redaction verified by automated tests.
- **Tests:** `src/scanners/registry.test.ts`, `src/scanners/stage7d.test.ts`.

### 3. `websocket_security` — WebSocket Security
- **Classification:** `implemented_and_verified` *(Upgraded in Stage 7D)*
- **Category:** `WebSocket` | **Source File:** `src/scanners/modules/websocketSecurityScanner.ts` (`v2.0.0`)
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `maxFindingsPerPage` (`number`, default `3`, range `1..20`)
- **Actual Security Checks:** Multi-response + `crawl.websocketEndpoints` scanning with HTML comment stripping; plaintext `ws://` (`WS-TLS-001`), strictly redacted WS query tokens (`WS-AUTH-001`), observed HTTP `101`/upgrade handshake inspection (`WS-CORS-001`, `WS-CK-001`, `WS-PROTO-001`), and explicit `WS-INSUFFICIENT` (`result_status: 'insufficient_evidence'`) when `wss://`/hints are observed without a captured handshake.
- **Evidence Inputs Used:** `context.responses[]`, `context.crawl?.websocketEndpoints`
- **Finding Output Format:** `NormalizedAssessmentFinding` (`WS-TLS-001`, `WS-AUTH-001`, `WS-CORS-001`, `WS-CK-001`, `WS-PROTO-001`, `WS-INSUFFICIENT`) + redacted `discoveredEndpoints`.
- **Stage 7C / Safety Compliance:** Purely passive; 0 network calls; never fabricates Origin/auth validation claims.
- **Tests:** `src/scanners/registry.test.ts`, `src/scanners/stage7d.test.ts`.

### 4. `jwt_security` — JWT Security
- **Classification:** `implemented_and_verified` *(Hardened in Stage 7D)*
- **Category:** `JWT Security` | **Source File:** `src/scanners/modules/jwtSecurityScanner.ts` (`v1.0.0`)
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `maxTokensPerResponse` (`10`, `1..25`), `flagMissingExpiration` (`true`), `requireIssuerAndAudience` (`false`), `sensitiveClaimNames` (`string_list`, max 20)
- **Actual Security Checks:** Decodes exposed JWTs in `responses[]` headers/bodies, **redacts tokens via `redactJwt()`**, detects exposure (`JWT-001`), weak/`none` alg (`JWT-002`/`JWT-003`), missing `exp`, sensitive claims (`JWT-004`), browser Web Storage writes (`JWT-005`), expired `exp` (`JWT-006`), future `nbf` (`JWT-007`), invalid non-numeric timestamps (`JWT-008`), and invalid/missing `iss`/`aud` (`JWT-009`). Every finding explicitly notes cryptographic signature verification was not performed.
- **Evidence Inputs Used:** `context.responses[]` headers & bodies
- **Finding Output Format:** `NormalizedAssessmentFinding` (`JWT-001..009`, redacted previews only).
- **Stage 7C / Safety Compliance:** Purely passive; 0 network calls; strict token redaction.
- **Tests:** `src/scanners/stage7b.test.ts`, `src/scanners/stage7d.test.ts`.

### 5. `auth_posture` — Authentication Posture
- **Classification:** `implemented_and_verified`
- **Category:** `Authentication and Authorization` | **Source File:** `src/scanners/modules/authPostureScanner.ts` (`v1.0.0`)
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `flagMissingCsrf` (`true`), `loginPathHints` (`string_list`, max 10)
- **Actual Security Checks:** Inspects password/auth forms, headers, and cookies for HTTP login (`AUTH-001`), GET password submission (`AUTH-002`), missing anti-CSRF inputs (`AUTH-003`), weak session cookies (`AUTH-004`), HTTP Basic auth (`AUTH-005`), permissive auth caching (`AUTH-006`), and insecure autocomplete (`AUTH-007`).
- **Evidence Inputs Used:** `context.responses[]`, `context.crawl?.forms`
- **Finding Output Format:** `NormalizedAssessmentFinding` (`AUTH-001..007`).
- **Stage 7C / Safety Compliance:** Purely passive; 0 network calls.
- **Tests:** `src/scanners/stage7b.test.ts`.
- **Gaps / Notes:** `AUTH-004` session cookie check partially overlaps with `cookie_security` (`CK-001..003`).

### 6. `ssrf_posture` — SSRF Posture
- **Classification:** `implemented_and_verified`
- **Category:** `SSRF` | **Source File:** `src/scanners/modules/ssrfPostureScanner.ts` (`v1.0.0`)
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `maxFindingsPerResponse` (`10`, `1..25`), `customParameterNames` (`string_list`, max 15)
- **Actual Security Checks:** Passively flags URL-fetching query/form parameters, embedded URL parameter values, and webhook/proxy/fetch endpoints (`SSRF-001..003`).
- **Evidence Inputs Used:** `context.responses[]`, `context.discoveredEndpoints`, `context.crawl`
- **Finding Output Format:** `NormalizedAssessmentFinding` (`SSRF-001..003`).
- **Stage 7C / Safety Compliance:** Purely passive; zero outbound callback probes.
- **Tests:** `src/scanners/stage7b.test.ts`.

### 7. `file_inclusion_posture` — File Inclusion & Path Traversal Posture
- **Classification:** `implemented_and_verified`
- **Category:** `File Inclusion and Path Traversal` | **Source File:** `src/scanners/modules/fileInclusionPostureScanner.ts` (`v1.0.0`)
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `maxFindingsPerResponse` (`10`, `1..25`), `customPathParameters` (`string_list`, max 15)
- **Actual Security Checks:** Passively flags filesystem error/absolute path leaks (`ENOENT`, PHP/Java/.NET/Python file errors) and file/template/download query parameters (`LFI-001..003`).
- **Evidence Inputs Used:** `context.responses[]`
- **Finding Output Format:** `NormalizedAssessmentFinding` (`LFI-001..003`).
- **Stage 7C / Safety Compliance:** Purely passive; zero `../` traversal payloads.
- **Tests:** `src/scanners/stage7b.test.ts`.

### 8. `security_txt_policy` — RFC 9116 security.txt Policy
- **Classification:** `implemented_and_verified` *(Hardened in Stage 7D)*
- **Category:** `Security Disclosure Posture` | **Source File:** `src/scanners/modules/securityTxtPolicyScanner.ts` (`v1.0.0`)
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`, alias `custom_security_txt_policy`.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `expirationWarningDays` (`30`, `1..180`), `requireCanonical` (`false`)
- **Actual Security Checks:** Parses RFC 9116 directives from central `SecurityTxtSnapshot`; handles missing snapshot (`SECTXT-000`), missing file (`SECTXT-001`), missing `Contact` (`SECTXT-002`), missing `Expires` (`SECTXT-003`), expired (`SECTXT-004`) vs expiring soon (`SECTXT-004B`), malformed/missing `Canonical` (`SECTXT-005`), HTML returned (`SECTXT-006`), invalid `Contact` URI (`SECTXT-007`), and invalid `Expires` (`SECTXT-008`).
- **Evidence Inputs Used:** `context.securityTxt` (fetched centrally via `fetchValidatedSecurityTxt()` using Stage 7C `safeHttpClient.ts`)
- **Finding Output Format:** `NormalizedAssessmentFinding` (`SECTXT-000..008`, `SECTXT-004B`).
- **Stage 7C / Safety Compliance:** Central single-origin IP-pinned `GET /.well-known/security.txt` & `/security.txt`.
- **Tests:** `src/scanners/stage7b.test.ts`, `src/scanners/stage7d.test.ts`.

### 9. `cookie_security` — Cookie & Session Attribute Security
- **Classification:** `implemented_and_verified`
- **Category:** `Cookie Security` | **Source File:** `src/scanners/modules/cookieSecurityScanner.ts` + `src/scanners/modules/cookieParsing.ts` (`v1.0.0`)
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `strictSameSitePolicy` (`enum`: `'Lax' | 'Strict'`, default `'Lax'`), `checkNonSessionCookies` (`true`)
- **Actual Security Checks:** Splits `Set-Cookie` headers safely (handling commas inside `Expires=`), detects missing `Secure` (`CK-001`), missing `HttpOnly` (`CK-002`), weak/missing `SameSite` (`CK-003`), `__Host-`/`__Secure-` prefix violations (`CK-004`), and insecure session cookies (`CK-005`).
- **Evidence Inputs Used:** `context.responses[].setCookieHeaders` & headers
- **Finding Output Format:** `NormalizedAssessmentFinding` (`CK-001..005`).
- **Stage 7C / Safety Compliance:** Purely passive; cookie values are not echoed in raw plaintext (`cookieName` + flags only).
- **Tests:** `src/scanners/stage7b.test.ts`.

### 10. `cors_security` — CORS Policy Security
- **Classification:** `implemented_and_verified` *(Hardened in Stage 7D)*
- **Category:** `CORS Security` | **Source File:** `src/scanners/modules/corsSecurityScanner.ts` (`v1.0.0`)
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `trustedOrigins` (`string_list`, max 15), `flagNullOrigin` (`true`)
- **Actual Security Checks:** Authoritative owner of `ACAO: *` + `ACAC: true` (`CORS-001`), untrusted specific origin (`CORS-002`), `null` origin (`CORS-003`), missing `Vary: Origin` (`CORS-004`), HTTP origin on HTTPS target (`CORS-005`), and unverified credentialed specific origin (`CORS-006`).
- **Evidence Inputs Used:** `context.responses[]` headers
- **Finding Output Format:** `NormalizedAssessmentFinding` (`CORS-001..006`).
- **Stage 7C / Safety Compliance:** Purely passive; zero spoofed-Origin probe requests.
- **Tests:** `src/scanners/stage7b.test.ts`, `src/scanners/stage7d.test.ts`.

### 11. `http_methods_security` — HTTP Methods Security
- **Classification:** `implemented_and_verified` *(Hardened in Stage 7D)*
- **Category:** `HTTP Methods Security` | **Source File:** `src/scanners/modules/httpMethodsSecurityScanner.ts` (`v1.0.0`)
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `allowedMethodsBaseline` (`['GET','HEAD','OPTIONS','POST']`, max 10), `flagOptionsDisclosure` (`false`)
- **Actual Security Checks:** Emits explicit `METH-INSUFFICIENT` (`result_status: 'insufficient_evidence'`) when `Allow`/`Public`/`Access-Control-Allow-Methods` metadata is unavailable; flags `TRACE`/`TRACK` (`METH-001`), risky `PUT`/`DELETE`/`CONNECT`/WebDAV methods (`METH-002`), unexpected methods vs baseline (`METH-003`), and optional `Allow` disclosure (`METH-004`).
- **Evidence Inputs Used:** `context.httpMethods` (fetched centrally via Stage 7C IP-pinned read-only `OPTIONS`), `context.primaryResponse.headers`
- **Finding Output Format:** `NormalizedAssessmentFinding` (`METH-001..004`, `METH-INSUFFICIENT`).
- **Stage 7C / Safety Compliance:** Strictly read-only `OPTIONS` via `safeHttpClient.ts`; zero mutating verbs (`PUT`/`DELETE`) ever sent.
- **Tests:** `src/scanners/stage7b.test.ts`, `src/scanners/stage7d.test.ts`.

### 12. `tls_certificate_security` — TLS Certificate Security
- **Classification:** `implemented_and_verified` *(Hardened in Stage 7D)*
- **Category:** `TLS Security` | **Source File:** `src/scanners/modules/tlsCertificateSecurityScanner.ts` (`v1.0.0`)
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `expiryWarningDays` (`30`, `7..180`), `minimumTlsVersion` (`enum`: `'TLSv1.2' | 'TLSv1.3'`, default `'TLSv1.2'`)
- **Actual Security Checks:** Handles unavailable snapshot (`TLS-INSUFFICIENT`), expired (`TLS-001`), expiring soon (`TLS-001B`), not yet valid (`TLS-001C`), trust/self-signed/SAN mismatch (`TLS-002`), weak protocol (`TLS-004`), missing cert metadata (`TLS-005`) vs unparseable dates (`TLS-005B`), weak signature algorithm (`TLS-006`), and weak/legacy/non-PFS negotiated cipher suite (`TLS-007`, evaluated strictly when `cipherName` is observed).
- **Evidence Inputs Used:** `context.tlsCertificate` (collected centrally via IP-pinned `inspectPinnedTlsCertificate()` in `safeHttpClient.ts`)
- **Finding Output Format:** `NormalizedAssessmentFinding` (`TLS-001/001B/001C`, `TLS-002..007`, `TLS-005B`, `TLS-INSUFFICIENT`).
- **Stage 7C / Safety Compliance:** IP-pinned SNI-preserving TLS handshake via `safeHttpClient.ts`.
- **Tests:** `src/scanners/stage7b.test.ts`, `src/scanners/stage7d.test.ts`.

### 13. `dns_security_posture` — DNS Security Posture
- **Classification:** `implemented_and_verified` *(Hardened in Stage 7D)*
- **Category:** `DNS Security` | **Source File:** `src/scanners/modules/dnsSecurityPostureScanner.ts` (`v1.0.0`)
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `expectedDmarcPolicy` (`'quarantine' | 'reject'`, default `'quarantine'`), `dkimSelectors` (`string_list`, max 5, regex `^[a-zA-Z0-9._-]{1,63}$`), `expectedOrganizationDomain` (`string`)
- **Actual Security Checks:** Handles unavailable snapshot (`DNS-INSUFFICIENT`), missing SPF (`DNS-001`), weak/permissive SPF (`DNS-002`), multiple SPF records (`DNS-007`), missing/weak DMARC (`DNS-003..004`), missing DKIM for configured selectors (`DNS-005`), confirmed missing CAA (`DNS-006`, honoring 1-hop parent-domain `parentCaaRecords` inheritance), and CAA query error/timeout (`DNS-008`, `result_status: 'insufficient_evidence'`).
- **Evidence Inputs Used:** `context.dnsSnapshot` (collected centrally via `inspectValidatedDnsRecords()` in `server.ts` after `assertSafePublicUrl()`)
- **Finding Output Format:** `NormalizedAssessmentFinding` (`DNS-001..008`, `DNS-INSUFFICIENT`).
- **Stage 7C / Safety Compliance:** Prevalidated domain only; 4000ms bounded `dns.resolveTxt`/`resolveCaa` (+ bounded 1-hop parent CAA); zero subdomain/selector brute-forcing.
- **Tests:** `src/scanners/stage7b.test.ts`, `src/scanners/stage7d.test.ts`.

### 14. `api_security` — API Security
- **Classification:** `implemented_and_verified` *(Implemented in Stage 7E)*
- **Category:** `API Security` | **Source File:** `src/scanners/modules/apiSecurityScanner.ts` (`v1.0.0`) + `src/scanners/modules/specSafety.ts`
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`, visible in `/api/plugins`, Workbench (with API Specification evidence drawer), and Plugins.
- **Execution Mode / Profile / Risk:** `hybrid` | `['passive', 'standard']` | `Low` (`passiveOnly: false`)
- **Configuration Parameters:** `enableBoundedSpecDiscovery` (`false`), `flagMissingRateLimitHeaders` (`true`), `flagDeprecatedEndpoints` (`true`), `maxSpecBytes` (`524288`, `4096..524288`)
- **Actual Security Checks:** Bounded OpenAPI 3.x (JSON/YAML) & Swagger 2.0 specification parsing (`<= 512 KB`, depth `<= 32`, `<= 15,000` nodes, `js-yaml` `JSON_SCHEMA`, prototype-pollution & external `$ref` rejection), public OpenAPI/Swagger UI/ReDoc exposure (`API-SEC-001`), malformed/oversized spec validation (`API-SEC-002`), blocked external `$ref` (`API-SEC-003`), missing/inconsistent auth & `security: []` overrides (`API-SEC-004`), weak/query-param auth schemes & cleartext `http://` servers (`API-SEC-005`), embedded secret & weak JWT redaction (`API-SEC-006`, reusing `inspectJwtTokensInText`), static BOLA path-ID review warning (`API-SEC-007`), static BFLA admin/privileged review warning (`API-SEC-008`), missing request body schemas / unconstrained `additionalProperties` / wildcards (`API-SEC-009`), missing collection pagination bounds (`API-SEC-010`), sensitive response property modeling (`API-SEC-011`), missing error schemas (`API-SEC-012`), verbose JSON error/stacktrace disclosure (`API-SEC-013`), deprecated/unversioned endpoints (`API-SEC-014`), missing rate-limit headers/429 contracts (`API-SEC-015`), and explicit `insufficient_evidence` (`API-SEC-016`) when no API specification or API evidence is available.
- **Evidence Inputs Used:** `context.apiSpecification`, `context.apiDiscovery` (server-side bounded read-only `safeHttpRequest` in `standard` profile when enabled), `context.responses[]`
- **Finding Output Format:** `NormalizedAssessmentFinding` (`API-SEC-001`..`API-SEC-016`) with `result_status`, `evidence_references`, redacted `redacted_evidence_excerpt`, and explicit `limitations`.
- **Stage 7C / Safety Compliance:** Zero direct network calls in `src/scanners/`; external `$ref` URLs never fetched; optional discovery capped at `<= 3` read-only GETs through IP-pinned `safeHttpClient.ts`; zero raw secrets echoed.
- **Tests:** `src/scanners/apiSecurity.test.ts`, `src/scanners/stage7e.integration.test.ts`, `src/scanners/audit.test.ts`, `src/scanners/stage7d.test.ts`.

### 15. `graphql_security` — GraphQL Security
- **Classification:** `implemented_and_verified` *(Implemented in Stage 7E)*
- **Category:** `GraphQL` | **Source File:** `src/scanners/modules/graphqlSecurityScanner.ts` (`v1.0.0`) + `src/scanners/modules/specSafety.ts`
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`, visible in `/api/plugins`, Workbench (with GraphQL Schema & Gateway Config evidence drawer), and Plugins.
- **Execution Mode / Profile / Risk:** `hybrid` | `['passive', 'standard']` | `Low` (`passiveOnly: false`)
- **Configuration Parameters:** `enableBoundedEndpointDiscovery` (`false`), `maxRecommendedQueryDepth` (`6`, `2..20`), `maxRecommendedAliases` (`5`, `2..50`), `maxSchemaBytes` (`524288`, `4096..524288`)
- **Actual Security Checks:** Bounded SDL & Introspection JSON parsing (`<= 512 KB`, depth `<= 32`, prototype-pollution protection), confirmed introspection / GraphiQL / Playground exposure (`GRAPHQL-SEC-001`, never fabricated on schema-only input), malformed/oversized schema or JSON (`GRAPHQL-SEC-002`), recursive type cycles & deep sample queries (`GRAPHQL-SEC-003`), unbounded `[Object]` list fields without pagination (`GRAPHQL-SEC-004`), gateway depth/complexity/cost-limit enforcement posture (`GRAPHQL-SEC-005`, emits `insufficient_evidence` when gateway config is absent), sensitive field names & admin queries (`GRAPHQL-SEC-006`), sensitive mutations lacking auth directives (`GRAPHQL-SEC-007`, zero mutations ever executed), object/field authorization boundary warnings (`GRAPHQL-SEC-008`), GraphQL error disclosure including `Did you mean` suggestions, stack traces, and SQL/ORM errors (`GRAPHQL-SEC-009`), batching & alias amplification risk (`GRAPHQL-SEC-010`), HTTP method/content-type/rate-limit posture (`GRAPHQL-SEC-011`), and explicit `insufficient_evidence` (`GRAPHQL-SEC-012`) when no GraphQL evidence is available.
- **Evidence Inputs Used:** `context.graphqlEvidence` (`schemaSdl`, `introspectionJson`, `sampleQueries`, `observedResponses`, `gatewayConfig`), `context.graphqlDiscovery` (server-side bounded read-only `OPTIONS` + `GET {__typename}` via `safeHttpRequest` in `standard` profile when enabled), `context.responses[]`
- **Finding Output Format:** `NormalizedAssessmentFinding` (`GRAPHQL-SEC-001`..`GRAPHQL-SEC-012`) with `result_status`, `evidence_references`, redacted `redacted_evidence_excerpt`, and explicit `limitations`.
- **Stage 7C / Safety Compliance:** Zero GraphQL mutations ever sent; zero direct network calls in `src/scanners/`; optional discovery capped at `<= 2` read-only requests through IP-pinned `safeHttpClient.ts`; zero raw secrets echoed.
- **Tests:** `src/scanners/graphqlSecurity.test.ts`, `src/scanners/stage7e.integration.test.ts`, `src/scanners/audit.test.ts`, `src/scanners/stage7d.test.ts`.

### 16. `sql_injection_posture` — SQL Injection Posture
- **Classification:** `implemented_and_verified` *(Implemented in Stage 7F)*
- **Category:** `SQL Injection` | **Source File:** `src/scanners/modules/sqlInjectionPostureScanner.ts` (`v1.0.0`) + `src/scanners/modules/specSafety.ts`
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`, visible in `/api/plugins`, Workbench (with OpenAPI Specification evidence drawer), and Plugins.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `inspectOpenApiSpecs` (`true`), `inspectResponseErrors` (`true`), `flagUnconstrainedQueryParams` (`true`), `maxSpecBytes` (`524288`, `4096..524288`)
- **Actual Security Checks:** Database-specific SQL error signatures across MySQL/MariaDB, PostgreSQL, MSSQL, Oracle, SQLite, and SQLSTATE with generic-500 and documentation-example filtering (`SQLI-001`), risky raw-query/clause/filter/sort/search parameter design across OpenAPI & observed URLs (`SQLI-002`), unconstrained user-controlled string/untyped inputs on DB-facing OpenAPI operations (`SQLI-003`), database engine/driver/ORM/version header & body disclosure plus verbose OpenAPI DB error schemas (`SQLI-004`), malformed/oversized/prototype-polluted/external-`$ref` OpenAPI validation gaps (`SQLI-005`), and honest `insufficient_evidence` (`SQLI-006`) when no SQL-facing evidence is present.
- **Evidence Inputs Used:** `context.apiSpecification`, `context.apiDiscovery`, `context.responses[]`
- **Finding Output Format:** `NormalizedAssessmentFinding` (`SQLI-001`..`SQLI-006`) with `result_status`, `evidence_references`, redacted `redacted_evidence_excerpt` (DB URIs/tokens/API keys stripped), and explicit `limitations`.
- **Stage 7C / Safety Compliance:** Strictly passive/static; zero SQL payloads, zero time delays, zero DB extraction/enumeration/mutations, zero direct network calls in `src/scanners/`.
- **Tests:** `src/scanners/sqlInjectionPosture.test.ts`, `src/scanners/stage7f.integration.test.ts`, `src/scanners/audit.test.ts`, `src/scanners/stage7d.test.ts`.

### 17. `xss_posture` — XSS Posture
- **Classification:** `implemented_and_verified` *(Implemented in Stage 7F)*
- **Category:** `Cross-Site Scripting (XSS)` | **Source File:** `src/scanners/modules/xssPostureScanner.ts` (`v1.0.0`) + `src/scanners/modules/specSafety.ts`
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`, visible in `/api/plugins`, Workbench (with Client-Side Source & Stored-Content Evidence drawer), and Plugins.
- **Execution Mode / Profile / Risk:** `hybrid` | `['passive', 'standard']` | `Medium` (`passiveOnly: false`)
- **Configuration Parameters:** `enableInertCanaryProbe` (`false`), `inspectDomSinks` (`true`), `inspectStoredContentIndicators` (`true`), `maxSourceBytes` (`524288`, `4096..524288`)
- **Actual Security Checks:** Context-aware reflection classifier (`html_text`, `html_attribute_quoted`, `html_attribute_unquoted`, `html_event_handler`, `url_attribute`, `javascript_string`, `javascript_code`, `json_or_plain_text`), unencoded HTML/script/attribute/URL metacharacter reflection (`XSS-001`, silent on HTML-encoded output), context-sensitive encoding concerns & inert alphanumeric canary reflections (`XSS-002`, explicitly noting reflection does not prove executable XSS), static DOM sink inspection (`innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`, `$.html`, `eval`, `new Function`, dynamic `location`) with comment stripping, statement-scoped `DOMPurify` exclusion, and untrusted DOM source correlation (`XSS-003`), read-only stored-content/unescaped-template indicators (`XSS-004`, zero persistent submissions), standalone non-duplicating CSP fallback (`XSS-005`, suppressed when `security_headers` is active + orchestrator defense-in-depth), and honest `insufficient_evidence` (`XSS-006`).
- **Evidence Inputs Used:** `context.responses[]`, `context.clientSourceEvidence`, `context.xssCanarySnapshot` (server-side bounded `<= 3` read-only GETs via IP-pinned `safeHttpRequest` strictly under `standard` profile + explicit `enableInertCanaryProbe: true` using `/^[a-z0-9]{12,24}$/` markers), `context.activeScannerIds`
- **Finding Output Format:** `NormalizedAssessmentFinding` (`XSS-001`..`XSS-006`) with `result_status`, `evidence_references`, redacted `redacted_evidence_excerpt`, and explicit `limitations`.
- **Stage 7C / Safety Compliance:** Zero direct network calls in `src/scanners/`; zero `<script>`, quote, or event-handler probe payloads; zero persistent form submissions; inert marker strictly validated against `/^[a-z0-9]{12,24}$/`.
- **Tests:** `src/scanners/xssPosture.test.ts`, `src/scanners/stage7f.integration.test.ts`, `src/scanners/audit.test.ts`, `src/scanners/stage7d.test.ts`.

### 18. `command_injection_posture` — Command Injection Posture
- **Classification:** `implemented_and_verified` *(Implemented in Stage 7G)*
- **Category:** `Command Injection` | **Source File:** `src/scanners/modules/commandInjectionPostureScanner.ts` (`v1.0.0`) + `src/scanners/modules/specSafety.ts`
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`, visible in `/api/plugins`, Workbench (with OpenAPI Specification & Source Evidence drawer), and Plugins.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `inspectOpenApiSpecs` (`true`), `inspectResponseErrors` (`true`), `inspectSourceEvidence` (`true`), `maxSpecBytes` (`524288`, `4096..524288`)
- **Actual Security Checks:** POSIX shell, Windows CMD/PowerShell, Python `subprocess`, Node `child_process`, Go `os/exec`, Java `ProcessBuilder`, and OS `uid=`/`gid=` error disclosures (`CMDI-001`, suppressing HTTP 200 documentation examples), unconstrained OpenAPI & URL command/system-utility parameters (`CMDI-002`, silent on `enum`, IPv4/IPv6/UUID, or anchored shell-safe regex), documented shell/process/CLI utility interfaces (`CMDI-003`, resistant to CQRS/negated descriptions), static source process-execution sinks with comment stripping, constant-only skipping, safe `execFile`/`shell: false` exclusion, and untrusted request-input correlation (`CMDI-004`), malformed/oversized/prototype-polluted/external-`$ref` OpenAPI validation gaps (`CMDI-005`), and honest `insufficient_evidence` (`CMDI-006`) when no command-execution evidence is present.
- **Evidence Inputs Used:** `context.apiSpecification`, `context.apiDiscovery`, `context.responses[]`, `context.clientSourceEvidence`
- **Finding Output Format:** `NormalizedAssessmentFinding` (`CMDI-001`..`CMDI-006`) with `result_status`, `evidence_references`, redacted `redacted_evidence_excerpt`, and explicit `limitations`.
- **Stage 7C / Safety Compliance:** Strictly passive/static; zero OS command execution, zero shell metacharacters/payloads/time delays/OOB callbacks, zero direct network or `child_process` calls in `src/scanners/`; secrets strictly redacted.
- **Tests:** `src/scanners/commandInjectionPosture.test.ts`, `src/scanners/stage7g.integration.test.ts`, `src/scanners/audit.test.ts`, `src/scanners/registry.test.ts`.

### 19. `file_upload_security` — File Upload Security
- **Classification:** `implemented_and_verified` *(Implemented in Stage 7G)*
- **Category:** `File Upload` | **Source File:** `src/scanners/modules/fileUploadSecurityScanner.ts` (`v1.0.0`) + `src/scanners/modules/specSafety.ts`
- **Registry / API / UI Status:** `executable: true`, `implementationStatus: 'implemented'`, `completeness: 'verified'`, `enabledByDefault: true`, visible in `/api/plugins`, Workbench (with OpenAPI Specification & Source Evidence drawer), and Plugins.
- **Execution Mode / Profile / Risk:** `passive` | `['passive', 'standard']` | `Low` (`passiveOnly: true`)
- **Configuration Parameters:** `inspectOpenApiSpecs` (`true`), `inspectHtmlForms` (`true`), `inspectSourceEvidence` (`true`), `maxSpecBytes` (`524288`, `4096..524288`)
- **Actual Security Checks:** Discovers upload surfaces from OpenAPI `multipart/form-data` / `application/octet-stream` / `format: binary|byte` / Swagger 2.0 `type: file`, HTML `<input type="file">` forms (`responses[]` & `crawl.forms`), and upload middleware source (`multer`, `formidable`, `busboy`, `multiparty`). Covers missing/wildcard/dangerous MIME or extension allowlists (`FILEUP-001`), missing or excessive (`> 100 MB`) upload size constraints (`FILEUP-002`), unconstrained filename/path parameters & unsafe `originalname` path joining (`FILEUP-003`), public storage/webroot serving/unauthenticated retrieval & active SVG/HTML serving without `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff` (`FILEUP-004`), unauthenticated upload operations (`security: []` or missing security) and HTTP/CSRF-missing HTML upload forms (`FILEUP-005`), missing malware scanning/quarantine or magic-byte content-type consistency indicators (`FILEUP-006`), malformed/oversized/prototype-polluted/external-`$ref` specs (`FILEUP-007`), and honest `insufficient_evidence` (`FILEUP-008`) when no file upload surface is observed. Hardened benign upload specs produce zero risk findings.
- **Evidence Inputs Used:** `context.apiSpecification`, `context.apiDiscovery`, `context.responses[]`, `context.crawl?.forms`, `context.clientSourceEvidence`
- **Finding Output Format:** `NormalizedAssessmentFinding` (`FILEUP-001`..`FILEUP-008`) with `result_status`, `evidence_references`, redacted `redacted_evidence_excerpt`, and explicit `limitations`.
- **Stage 7C / Safety Compliance:** Strictly passive/static; zero file uploads, zero executable/web-shell/polyglot tests, zero live path-traversal probes, zero direct network or `FormData` calls in `src/scanners/`; secrets strictly redacted.
- **Tests:** `src/scanners/fileUploadSecurity.test.ts`, `src/scanners/stage7g.integration.test.ts`, `src/scanners/audit.test.ts`, `src/scanners/registry.test.ts`.

---

## 3. Legacy Python Scanner Reconciliation Mapping (`0 missing_or_orphaned`)

Every file in `SoVaEye/sovaeye/scanners/*.py` and `SoVaEye/sovaeye/plugins/custom/` maps cleanly to the native TypeScript catalog:

| Legacy Python Module (`SoVaEye/sovaeye/`) | Native TS Catalog ID | Current Classification | Notes |
|---|---|---|---|
| `scanners/security_headers.py` | `security_headers` | `implemented_and_verified` | Hardened in Stage 7D |
| `scanners/sensitive_info_exposure.py` | `sensitive_info_exposure` | `implemented_and_verified` | Hardened in Stage 7D |
| `scanners/websocket_security.py` | `websocket_security` | `implemented_and_verified` | Hardened in Stage 7D |
| `scanners/jwt_security.py` | `jwt_security` | `implemented_and_verified` | Stage 7B + Stage 7D edge cases |
| `scanners/auth_posture.py` | `auth_posture` | `implemented_and_verified` | Stage 7B |
| `scanners/ssrf_posture.py` | `ssrf_posture` | `implemented_and_verified` | Stage 7B |
| `scanners/file_inclusion_posture.py` | `file_inclusion_posture` | `implemented_and_verified` | Stage 7B |
| `plugins/custom/security_txt_policy.py` | `security_txt_policy` *(alias: `custom_security_txt_policy`)* | `implemented_and_verified` | Stage 7B + Stage 7D granular IDs |
| `scanners/api_security.py` | `api_security` | `implemented_and_verified` | Implemented in Stage 7E |
| `scanners/graphql_security.py` | `graphql_security` | `implemented_and_verified` | Implemented in Stage 7E |
| `scanners/sql_injection_posture.py` | `sql_injection_posture` | `implemented_and_verified` | Implemented in Stage 7F |
| `scanners/xss_posture.py` | `xss_posture` | `implemented_and_verified` | Implemented in Stage 7F |
| `scanners/command_injection_posture.py` | `command_injection_posture` | `implemented_and_verified` | Implemented in Stage 7G |
| `scanners/file_upload_security.py` | `file_upload_security` | `implemented_and_verified` | Implemented in Stage 7G |
| *(Net-new in Stage 7B)* | `cookie_security`, `cors_security`, `http_methods_security`, `tls_certificate_security`, `dns_security_posture` | `implemented_and_verified` (5) | Stage 7B + Stage 7D hardening |
