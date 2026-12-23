# SoVaEye — Stage 8N.1 Enterprise Administration Feature Matrix

**Product:** SoVaEye  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Workspace Location:** Sidebar → `Governance` → `Administration` (`AdministrationView.tsx`)  
**Authentication Gate:** Enforced via `OperatorAuthContext` (`PermissionDeniedState` when unauthenticated; all backing APIs enforce HTTP `401`).

---

## 1. Seven-Tab Control Plane Matrix

| Tab | Component | Backend Endpoints | Implementation Status | Key Controls & Honest Guardrails |
| --- | --- | --- | --- | --- |
| **A. AI Providers** | `src/components/admin/AiProvidersTab.tsx` | `GET/POST/PUT/DELETE /api/ai-providers*`, `.../test`, `.../refresh-models`, `.../enabled`, `.../default`, `/test-draft`, `/rotate-keys` | **Implemented & Verified** | Fail-closed vault status banner, KPI strip, multi-provider inventory, Add/Edit modal (never prefills secret), draft & saved live connectivity probes, 5-step diagnostics, discovered model badges, default guard (`409`), key rotation, `ConfirmDialog` delete. |
| **B. Operator & Sessions** | `src/components/admin/SessionsAdminTab.tsx` | `GET /api/admin/sessions`, `DELETE /api/admin/sessions/:sessionId`, `POST /api/admin/sessions/revoke-others` | **Implemented & Verified** | Explicit **Single-Operator Authentication Model** notice (never fabricates RBAC/SSO/multi-user), auth mode & lockout telemetry (`429` failure buckets), active session table showing 12-char SHA-256 session ID prefix only (never raw Bearer token), expiration countdown, single-session revoke & revoke-other-sessions actions. |
| **C. Platform Config** | `src/components/admin/PlatformConfigTab.tsx` | `GET /api/admin/platform-config`, `PATCH /api/admin/platform-config` | **Implemented & Verified** | Strictly separates 4 tiers: (1) **Editable** (`organizationDisplayName`, `defaultAssessmentProfile`, `defaultReportFormat` persisted to SQLite `app_settings`), (2) **Environment-Managed** (read-only view of server env flags), (3) **Read-Only System Invariants** (SQLite WAL, schema v3, catalog counts, AES-256-GCM), and (4) **Planned / Unsupported** (SSO/SAML, RBAC, External KMS, Multi-Node HA). Server rejects edits to non-editable keys with HTTP `400 SETTING_NOT_EDITABLE`. |
| **D. System Operations** | `src/components/admin/SystemOperationsTab.tsx` | `GET /api/health`, `GET /api/ready`, `GET /api/ops/diagnostics` | **Implemented & Verified** | Live liveness/readiness indicators, SQLite WAL mode & Schema v3 health, row counts across all 10 tables (including `ai_providers`), assessment & simulation concurrency, active sessions, AI provider health summary, process RSS/heap memory & uptime, latest verified backup, and recent operational failures (redacted). |
| **E. Backup & Recovery** | `src/components/admin/BackupRecoveryTab.tsx` | `GET /api/ops/backups`, `POST /api/ops/backup`, `POST /api/ops/backups/:fileName/verify`, `POST /api/ops/backups/:fileName/restore` | **Implemented & Verified** | On-demand WAL-safe SQLite snapshot creation with SHA-256 manifest, backup history table, SHA-256 + `PRAGMA integrity_check` verification, path-traversal protection (`resolveBackupPath`), and guarded Restore modal requiring exact typed phrase `CONFIRM_RESTORE` (rejects restore while assessments are active). |
| **F. Audit & Governance** | `src/components/admin/AuditGovernanceTab.tsx` | `GET /api/audit-events` (enhanced parameterized filters) | **Implemented & Verified** | Server-side parameterized filtering by Event Category (`actionPrefix`, e.g., `ai_provider.`, `auth.`, `ops.`, `admin.`), Outcome (`success`/`failure`/`denied`), Actor ID, Target Resource, and UTC From/To range, pagination, expandable secret-redacted metadata JSON. |
| **G. Integrations** | `src/components/admin/IntegrationsAdminTab.tsx` | `GET /api/admin/integrations` | **Implemented & Verified** | Explicit 6-state integration status taxonomy (`Connected`, `Connection Failed`, `Configured`, `Implemented (Not Configured)`, `Planned`, `Unsupported`) covering configured AI providers, local/cloud adapters, and planned SIEM/SOAR/SSO integrations, with direct jump to AI Providers tab. |

---

## 2. Preserved Stage 8N Navigation & Catalogs

Adding `Administration` under `Governance` in `AppShell.tsx` preserved **100%** of the 11 pre-existing Stage 8N workspaces (`Overview`, `Security Assessments`, `Findings`, `Reports`, `Web & API Security`, `Enterprise Modules`, `Infrastructure`, `Simulation Lab`, `Audit Trail`, `Integrations`, `Settings`) plus added a direct `Manage AI Providers` shortcut inside `IntegrationsView.tsx`.

Authoritative catalogs remain completely intact:
- **19 / 19** Web & API Security Scanners (`implemented_and_verified`)
- **60 / 60** Enterprise Assessment Modules across 8 domains
- **11 / 11** Base Infrastructure Adapters (`Real vendor verified: 0/11`, `Staging verified: 0/11`)
- **Stage 8M** offline simulation provenance (`evidence_origin: 'simulation'`)
