# Compliance Dashboard & Executive Reporting Guide

## 1. Consolidated Governance UI

Compliance governance is consolidated inside the authoritative **Administration → Audit & Governance** workspace (eliminating duplicate navigation items) with four RBAC-gated sub-tabs:

1. **Compliance Overview** (`compliance.view`): Versioned framework cards (`ISO/IEC 27001:2022`, `NIST CSF 2.0`, `CIS Controls v8.1`), strict compliance vs. evidence coverage KPIs, freshness window selection (`7 / 30 / 90` days), on-demand deterministic evaluations (`compliance.assess`), and persisted snapshot exports (`compliance.export`).
2. **Controls & Evidence** (`compliance.view`): Filterable control catalog showing automation support (`Full Automated`, `Partial + Manual Review`, `Manual Only`), mapped scanner/module/operational sources, traceable evidence IDs, gaps, and inline manual attestation recording (`compliance.assess`).
3. **Risk Acceptances** (`compliance.view` / `risk_acceptance.request` / `risk_acceptance.approve`): Exception request submission, Separation-of-Duties approval/rejection/revocation controls, self-approval block indicators, expiration tracking, and withdrawal controls.
4. **Immutable Audit Trail** (`audit.view` / `audit.verify` / `audit.export`): Hash-chain verification panel, category/actor/outcome/date filtering, sequence numbers, cryptographic hashes, and sanitized JSON/CSV audit export.

## 2. Export Formats & API Contract

Persisted evaluation snapshots can be exported via:

```http
GET /api/compliance/evaluations/:evaluationId/export?format=pdf|html|json
```

Requires the `compliance.export` permission. Every export triggers a fail-closed critical audit event (`compliance.report.exported`).

| Format | Content-Type | Characteristics |
| --- | --- | --- |
| **PDF** | `application/pdf` | Multi-page executive & technical report generated server-side via `pdfkit` with disclaimer, formulas, evidence distinction, risk acceptances, and control breakdown. |
| **HTML** | `text/html; charset=utf-8` | Standalone printable report with strict HTML entity escaping (`escapeHtml`) preventing XSS injection from untrusted finding titles, target URLs, or notes. |
| **JSON** | `application/json; charset=utf-8` | Machine-readable `sovaeye.compliance.report.v1` schema for GRC ingestion and archival. |

## 3. Mandatory Report Sections & Integrity Guarantees

Every exported report (PDF, HTML, and JSON) strictly includes:

1. **Non-Certification Disclaimer & Framework Licensing Notice**
2. **Explicit Scoring Formulas** (`strictComplianceFormula` and `evidenceCoverageFormula`) and methodology note
3. **Evidence Reliability Distinction**:
   - Verified technical evidence (direct automated)
   - Manual governance attestations
   - Inferred / partial mappings
   - Simulated non-authoritative evidence (explicitly excluded from compliance)
   - Missing & stale evidence counts
   - Manual-only (non-automatable) controls
4. **Risk Acceptances & Expired Exceptions Table** (explicitly confirming active exceptions do not mask failed technical status)
5. **Control-by-Control Traceability Matrix** with evidence IDs, timestamps, freshness age, rationale, and gaps
6. **Deep Secret Redaction**: All report payloads pass through `redactSecretsDeep` prior to rendering.
