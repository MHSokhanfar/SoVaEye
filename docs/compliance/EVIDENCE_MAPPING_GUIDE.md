# Evidence Mapping & Traceability Guide

## 1. Many-to-Many Evidence Graph

SoVaEye maps technical scanners, enterprise assessment modules, operational platform telemetry, and manual attestations to controls across ISO/IEC 27001:2022, NIST CSF 2.0, and CIS Controls v8.1 inside `src/compliance/controlMappings.ts`.

Each mapping preserves:

- `sourceType`: `web_scanner` | `enterprise_module` | `platform_operational` | `manual_attestation`
- `sourceId`: Exact SoVaEye scanner name, enterprise module ID, or operational telemetry signal ID
- `relationship`: `direct` | `partial` | `supporting`
- `evidenceKind`: `automated` | `manual`
- `confidence`: `high` | `medium` | `low`
- `rationale`: Human-readable justification explaining why the source supports—and where it cannot fully prove—the mapped control.

## 2. Supported Evidence Sources

### A. Web & API Scanners (19 Scanners)
References exact scanner names from `src/scanners/registry.ts`, including:
- `TLS Certificate Security` → `ISO A.8.24`, `NIST PR.DS-02`, `CIS-3.10`
- `Authentication & Session Posture`, `Cookie Security`, `JWT Security` → `ISO A.8.5`, `NIST PR.AA-03`, `CIS-5.2`
- `HTTP Security Headers`, `HTTP Methods Security` → `ISO A.8.9`, `NIST PR.PS-01`, `CIS-4.1`, `CIS-4.8`
- `SQL Injection Posture`, `XSS Posture`, `Command Injection Posture`, `SSRF Posture`, `API Security`, `GraphQL Security`, `WebSocket Security`, `File Upload Security` → `ISO A.8.26`, `NIST ID.RA-01`, `CIS-16.11`
- `Sensitive Information Exposure`, `File Inclusion & Path Traversal Posture` → `ISO A.8.12`, `NIST ID.RA-01`
- `CORS Security`, `DNS Security Posture`, `RFC 9116 security.txt Policy` → supporting mappings only (`ISO A.8.20`, `ISO A.5.24`, `NIST RS.MA-01`).

### B. Enterprise Assessment Modules (60 Modules)
References exact module IDs from `src/infrastructure/assessmentModuleCatalog.ts` across Windows, Linux, Active Directory, IdP, Kubernetes, Cloud/M365, VMware, Network, and Storage/Backup domains (e.g., `ad_privileged_group_hygiene`, `idp_sso_mfa_conditional_access`, `win_bitlocker_volume_encryption`, `k8s_rbac_least_privilege`, `storage_backup_immutability`, `net_firewall_any_any_rules`).

### C. Live SoVaEye Platform Operational Telemetry (Stages 9A–9D)
- `audit_trail_integrity`: Live cryptographic verification of SQLite `audit_events` hash chain (`ISO A.8.15`, `NIST PR.PS-04`, `CIS-8.2`).
- `iam_rbac_governance`: Live Enterprise IAM initialization & RBAC posture (`ISO A.5.15`, `NIST PR.AA-01`, `NIST PR.AA-05`, `CIS-5.4`).
- `backup_recovery_posture`: Verified local SQLite backups and freshness vs RPO (`ISO A.8.13`, `NIST RC.RP-01`, `CIS-11.2`).
- `remote_backup_replication`: Stage 9B off-site backup replication and independent remote integrity check (`ISO A.8.13`, `NIST RC.RP-01`, `CIS-11.4`).
- `operational_monitoring_health`: Stage 9C unified health and alerting telemetry (`NIST DE.CM-01`).

### D. Manual Governance Attestations
Recorded via `POST /api/compliance/manual-evidence` (`compliance.assess`) and stored in `compliance_manual_evidence` with reviewer identity, timestamp, evidence references (e.g., ticket/policy IDs), and optional expiration timestamp.

## 3. Evidence Reliability Tiers & Simulation Isolation

Every evaluated evidence item carries an explicit `reliabilityTier`:

1. **`verified_technical`**: Direct automated evidence from completed non-simulated assessments or live operational telemetry.
2. **`manual_assessment`**: Human governance attestation recorded in `compliance_manual_evidence`.
3. **`inferred_partial`**: Automated `partial` or `supporting` mapping that contributes context without independently proving full compliance.
4. **`simulated_non_authoritative`**: Evidence sourced from `simulation_runs` when `includeSimulated: true` is explicitly requested. **Simulated evidence NEVER yields a `compliant` outcome** and degrades to `insufficient_evidence` (or `non_compliant` if failed).

## 4. Evidence Freshness Decay

Evaluations accept `evidenceFreshnessMaxDays` (default `30`, range `1–365`). Any evidence item whose collection timestamp exceeds the threshold—or manual attestation past its `expiresAt`—is marked `stale`. If all authoritative evidence for a control is stale, the control deterministically evaluates to `insufficient_evidence`.
