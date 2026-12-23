# SoVaEye User Guide

This guide explains how security analysts, engineers, and auditors use **SoVaEye** to run authorized defensive assessments, evaluate infrastructure posture, inspect findings, and export executive reports.

---

## 1. Workspace Overview

SoVaEye's sidebar groups capabilities into three clear sections:

- **Operations:**
  - **Overview** — Executive dashboard summarizing posture score, severity distribution, recent assessments, and operational status.
  - **Security Assessments** — Launch, monitor, and review authorized Web & API security assessments.
  - **Findings** — Filter, triage, and inspect detailed findings with evidence, severity, and remediation guidance.
  - **Reports** — Generate and download executive PDF, JSON, CSV, and ZIP evidence bundles.
- **Security Catalogs:**
  - **Web & API Security** — Inspect all 19 non-destructive Web & API security scanners.
  - **Enterprise Modules** — Browse all 60 enterprise assessment modules across 8 security domains.
  - **Infrastructure** — Manage authorized infrastructure connection profiles, run read-only assessments, or ingest offline configuration exports.
  - **Simulation Lab** — Run strictly offline assessments against synthetic fixtures for training, workflow validation, and rule verification.
- **Governance:**
  - **Audit Trail** — Review tamper-evident activity records (requires `audit.view`).
  - **Integrations** — Manage Slack webhooks, Splunk HEC / ES destinations, outbound webhook deliveries, and CLI tooling.
  - **Administration** — Manage health, operations, installation readiness, IAM/RBAC, backups, and compliance.
  - **Settings** — Manage personal preferences, theme (Light/Dark), and account security settings.

---

## 2. Running an Authorized Web & API Assessment

1. Navigate to **Security Assessments** and start a new assessment.
2. Enter the authorized target URL (`https://` recommended).
3. Select the assessment profile and desired Web & API scanners (up to all 19 non-destructive checks covering TLS/headers, CORS, cookie flags, auth posture, API exposure, GraphQL/OpenAPI hygiene, rate-limit indicators, and security metadata).
4. Confirm explicit authorization before launching. SoVaEye automatically enforces SSRF, loopback, private-IP, and cloud-metadata egress blocks.
5. Monitor real-time progress and inspect completed findings directly in **Findings** or generate a deliverable in **Reports**.

---

## 3. Infrastructure Assessment & Offline Ingestion

SoVaEye provides **60 enterprise assessment modules** and **11 base infrastructure adapters** spanning Network, Identity, Cloud, Kubernetes, Linux/Windows Hosts, Databases, Storage, and SIEM domains.

- **Important Disclosure:** All 11 adapters are engineered with read-only transport primitives and offline ingestion parsers; live external vendor appliance validation currently stands at **`0/11`**. Always test offline ingestion or Simulation Lab profiles before pointing an adapter at an authorized pilot target.
- **Offline Ingestion:** Upload sanitized configuration snapshots (YAML/JSON/text exports) for completely air-gapped posture analysis with zero outbound network traffic.

---

## 4. Offline Simulation Lab

Open **Simulation Lab** to run repeatable, deterministic assessments using bundled synthetic fixtures:

- Executes strictly offline with zero outbound sockets.
- Never modifies real infrastructure connection profiles or vendor verification counters.
- Ideal for onboarding new analysts, demonstrating report workflows, and validating compliance mappings.

---

## 5. Triaging Findings & Exporting Reports

1. Open **Findings** and filter by severity (`Critical`, `High`, `Medium`, `Low`, `Info`), domain, or assessment run.
2. Review evidence snippets, affected asset details, compliance mappings, and defensive remediation recommendations.
3. Open **Reports** to export:
   - **Executive PDF Report** (server-generated via PDFKit)
   - **Structured JSON / CSV** (with CSV formula-injection protection)
   - **ZIP Evidence Bundle** (packaged archive with checksums)

---

## 6. Switching Themes & Profile Security

- Use the sun/moon toggle in the top bar to switch seamlessly between **Dark** and **Light** themes.
- Click your username in the top-right corner to open **Profile & Security Settings**, rotate your password, or sign out cleanly.
