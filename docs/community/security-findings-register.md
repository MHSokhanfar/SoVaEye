# Updated Security Findings & Hardening Register

This register tracks security-relevant findings identified during Stage 10E's open-source pre-publication security review (building on Stage 9K, Stage 10B, Stage 10C, and Stage 10D).

**Assurance Boundary:** Internal security engineering review and automated regression testing only. **Not** an independent third-party penetration test or compliance certification.

---

## Stage 10E Security Review Results

| Finding ID | Severity | Domain | Finding Description | Status | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SEC-10E-001` | **Medium** | HTTP Cache / Export Privacy | Sensitive vulnerability reports (`/api/reports/export`, `/api/simulation/runs/:id/export`) and audit log exports (`/api/audit/export`) did not explicitly set `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, risking proxy/browser caching or MIME sniffing. | **Fixed** | Added `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` across all report, findings, triage, simulation, and audit exports in `server.ts`. |
| `SEC-10E-002` | **Medium** | Export Injection Safety | Newly introduced CSV findings export required strict defense against spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`, including whitespace-prefixed formulas) and embedded secret leakage. | **Mitigated & Verified** | Implemented `escapeCsvFormulaCell` + `sanitizeReportForExport` in `src/scanners/reportExport.ts`; verified via `stage10e.openSourceCapabilities.test.ts` Test 2. |
| `SEC-10E-003` | **Medium** | User Input & Secret Hygiene in Triage Notes | Persistent finding triage notes (`PUT /api/findings/triage`) could inadvertently store credentials pasted by analysts or accept unbounded payloads / invalid status values. | **Mitigated & Verified** | Enforced strict status allowlist, length caps (`findingKey <= 512`, `assignee <= 120`, `notes <= 2000`), parameterized SQLite queries, automatic `redactSecretsInString` on notes/assignee, RBAC (`findings.update`), and hash-chained `finding.triage_updated` audit events (`stage10e.openSourceCapabilities.test.ts` Test 3). |
| `SEC-10E-004` | **Low** | Supply-Chain CI Hardening | Public GitHub repository lacked SHA-pinned, least-privilege GitHub Actions workflows and secret-leak checks on PRs. | **Fixed** | Added `.github/workflows/ci.yml` and `.github/workflows/release-verification.yml` with `permissions: contents: read`, immutable 40-char commit SHAs, `persist-credentials: false`, secret-pattern check, CycloneDX SBOM check, and zero auto-publishing. |
| `SEC-10E-005` | **Low** | DOM Sink Verification | Repository-wide grep for `dangerouslySetInnerHTML` and `innerHTML` confirmed zero unsafe DOM sinks in application UI (`src/components/WorkbenchView.tsx:230` is a static sample string inside a scanner demonstration fixture, not executed DOM code; all other matches are XSS scanner regexes and tests). | **Verified Safe** | Inspected all 17 `innerHTML` / 2 `dangerouslySetInnerHTML` grep hits; zero unsafe React DOM injection surfaces exist. |
| `SEC-10E-006` | **Low** | Dependency Vulnerability Posture | Re-verified lockfile packages for known CVEs. | **Clean (`0` CVEs)** | `bun audit`: `0` vulnerabilities across `334` resolved packages. |

---

## Remaining Open Security Assurance Items

- **Independent External Penetration Test (`RR-07`):** Still required before certifying unrestricted general enterprise production readiness.
- **Cryptographic Release Signing (`RR-08`):** Local candidates (`v1.0.1-rc3`) remain unsigned until maintainer key/Cosign publication authorization is granted.
- **Live Target Infrastructure & Vendor Verification (`RR-01` – `RR-05`):** Ubuntu 22.04/24.04, AlmaLinux 9 SELinux, native `systemd`, Apache `httpd`, live external S3, and `0/11` live commercial vendor appliances remain `NOT EXECUTED`.
