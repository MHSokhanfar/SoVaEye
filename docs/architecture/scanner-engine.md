# Web & API Scanner Engine Architecture

The scanner engine (`src/scanners/`) executes non-destructive, authorization-gated Web & API security posture assessments and produces normalized, evidence-linked reports.

---

## Execution Pipeline

1. **Authorization & Scope Validation:** Requests require explicit `authorizationConfirmed: true`, valid `http://` or `https://` target URL, and RBAC permission (`assessments.create` / `assessments.run`).
2. **Safe Egress Transport (`src/network/safeHttpClient.ts`):** Every outbound probe passes through DNS-pinned SSRF checks blocking cloud metadata endpoints (`169.254.169.254`), unauthorized private/loopback IP ranges, invalid schemes, and unsafe redirect chains.
3. **Structured Input Safety (`src/scanners/modules/specSafety.ts`):** Uploaded OpenAPI specs, GraphQL schemas, gateway configs, and client source snippets are bounded in byte size, parsed safely without prototype pollution, and sanitized before evaluation.
4. **Native Scanner Execution (`src/scanners/modules/`):** All 19 scanners run with bounded timeouts and record explicit execution outcomes:
   - `executed` (evaluated with observable evidence)
   - `insufficient_evidence` (e.g., optional OpenAPI/GraphQL spec not supplied)
   - `failed` (transport/runtime error captured cleanly without crashing the whole run)
   - `skipped` (disabled by operator profile)
5. **Normalization & Multi-Format Export (`src/scanners/reportExport.ts`):**
   - Deep secret redaction (`sanitizeReportForExport`) runs before any export leaves the server.
   - Supported formats: **OASIS SARIF 2.1.0**, OWASP formula-injection hardened **CSV**, GitHub-Flavored **Markdown**, sanitized **HTML**, **PDF**, and **JSON**.
   - Every export emits `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
