# Assessment, Findings & Triage Lifecycle

Every assessment in SoVaEye follows an auditable, deterministic lifecycle from creation through evidence capture, findings deduplication, operator triage, and standards-based export.

---

## Lifecycle Stages

```text
[1. Scope & Authorization]  ──►  [2. Queued / Running]  ──►  [3. Evidence Capture]
                                         │                            │
                                    (Cancel / Timeout)                ▼
                                         │                   [4. Normalized Report]
                                         ▼                            │
                                  [Cancelled / Failed]                ├──► 6-Format Export (SARIF, CSV, MD, HTML, PDF, JSON)
                                                                      ├──► Compliance Control Evaluation (50 controls)
                                                                      └──► Consolidated Findings & SQLite v18 Triage
```

1. **Creation & Concurrency Management (`src/ops/assessmentManager.ts`):**
   - Tracks persistent assessment rows in SQLite (`queued`, `running`, `completed`, `failed`, `cancelled`) with bounded concurrency and crash-orphan recovery on startup.
2. **Evidence Provenance Tagging:**
   - Live target scans carry `evidence_origin: live_target`.
   - Air-gapped offline bundle evaluations carry `evidence_origin: offline_import`.
   - Offline Simulation Lab runs carry `evidence_origin: simulation` with mandatory warning banners propagated across UI, HTML, Markdown, CSV, and SARIF 2.1.0 outputs.
3. **Findings Consolidation & Triage (`src/utils/dashboardMetrics.ts`, `src/ops/findingsTriageService.ts`):**
   - Findings across recorded assessments are deduplicated by stable finding key (`finding_id + target + scanner`) while preserving `firstDetected`, `lastObserved`, and `occurrences`.
   - Authorized operators (`findings.update`) persist triage decisions (`open`, `in_review`, `remediated`, `accepted_risk`, `false_positive`), assigned owner, and secret-redacted remediation notes in SQLite (`finding_triage_states`, Schema v18), emitting tamper-evident `finding.triage_updated` audit records.
4. **Retention & Export:**
   - Expired assessments are purged per configured retention policy on boot; findings and reports can be exported on demand with RBAC checks (`reports.export` / `findings.export`) and `Cache-Control: no-store`.
