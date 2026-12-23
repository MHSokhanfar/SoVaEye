# SoVaEye — Stage 8N Page Implementation Matrix

**Product:** SoVaEye | **Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Authoritative Catalogs Preserved:** 19/19 Web & API Scanners · 60/60 Enterprise Assessment Modules · 11/11 Base Infrastructure Adapters (`Real vendor verified: 0/11`) · `Pilot-Ready`

| # | Workspace | Nav ID | Primary Component(s) | Live Backend / Data Backing | Status |
|---|---|---|---|---|---|
| 1 | **Overview** | `overview` | `OverviewDashboardView.tsx`, `FindingsTrendChart.tsx`, `dashboardMetrics.ts` | Live `scanHistory`, `/api/plugins`, `/api/infrastructure/catalog`, `/api/infrastructure/adapters`, `/api/assessments`, `/api/simulation/runs` | Complete & Verified |
| 2 | **Security Assessments** | `assessments` | `SecurityAssessmentsView.tsx`, `WorkbenchView.tsx`, `HistoryView.tsx`, `ComparisonView.tsx` | `POST /api/scan/stream` (with `AbortController` cancel), `GET /api/assessments`, `POST /api/assessments/:id/cancel`, `DELETE /api/assessments/:id`, local scan history & diff | Complete & Verified |
| 3 | **Web & API Security** | `web_api` | `PluginsView.tsx`, `DynamicModuleConfigForm.tsx` | `GET /api/plugins` (19/19 `implemented_and_verified`), per-module schema validation, per-scanner `Last Run` execution outcomes & finding counts | Complete & Verified |
| 4 | **Enterprise Modules** | `enterprise_modules` | `InfrastructureView.tsx` (`sectionMode="enterprise_modules"`), `DomainOverview.tsx`, `DomainDetailView.tsx`, 8 `Offline*AssessmentPanel.tsx` | `GET /api/infrastructure/catalog` (60/60 modules across 8 domains), `POST /api/infrastructure/modules/validate-offline-bundle`, offline collectors | Complete & Verified |
| 5 | **Infrastructure** | `infrastructure` | `InfrastructureView.tsx` (`sectionMode="infrastructure"`), `PlatformCatalogTab.tsx`, `ConnectionProfilesTab.tsx`, `ConnectionTestingTab.tsx` | `GET /api/infrastructure/adapters` (11/11 implemented, separated 6-tier verification `Real vendor verified: 0/11`), `/api/infrastructure/profiles*`, `/api/infrastructure/connections/*` | Complete & Verified |
| 6 | **Simulation Lab** | `simulation` | `InfrastructureView.tsx` (`sectionMode="simulation"`), `SimulationTab.tsx` | All 12 `/api/simulation/*` endpoints (5 environments, 24 fault scenarios, 12-check integrity validation, HTML/PDF/JSON export, `ConfirmDialog` on destructive reset, explicit simulation warning banner) | Complete & Verified |
| 7 | **Findings** | `findings` | `FindingsView.tsx`, `Overlay.tsx` (`Drawer`) | Consolidated deduplicated findings from recorded assessments & active report, search/severity/status/category/origin filters, pagination, slide-over inspection Drawer (evidence, impact, remediation, references, zero fabricated CVSS) | Complete & Verified |
| 8 | **Reports** | `reports` | `ReportsView.tsx`, `FindingsTrendChart.tsx` | Active & recorded report switcher strip, simulation provenance banner, HTML/PDF/JSON downloads (`POST /api/report/export` & simulation exports) | Complete & Verified |
| 9 | **Audit Trail** | `audit` | `AuditTrailView.tsx` | Operator-authenticated `GET /api/audit-events` (`eventId`, `timestampUtc`, `actorId`, `action`, `targetResource`, `outcome`, redacted `metadata`, `summary.byOutcome`), outcome/action/search filters, pagination | Complete & Verified |
| 10 | **Integrations** | `integrations` | `IntegrationsView.tsx`, `SourceExplorerView.tsx` | CLI AI Provider target configuration (`ollama`, `openai`, `anthropic`, `xai`, `gemini`, `none`), transparent Implemented vs Planned integration status matrix (zero fake connectors), Python CLI source explorer & ZIP export | Complete & Verified |
| 11 | **Settings** | `settings` | `SettingsView.tsx`, `ConfigView.tsx` | Dark/Light theme switcher, in-memory operator session controls, authorized recurring scan schedule & YAML validator (`POST /api/config/validate`), live Diagnostics & Backups (`GET /api/health`, `GET /api/ready`, `GET /api/ops/diagnostics`, `POST /api/ops/backup`, `GET /api/ops/config-export`) | Complete & Verified |

## Legacy Route Compatibility

Legacy `NavTab` aliases (`workbench`, `history`, `comparison`, `plugins`, `configuration`, `source`) are cleanly resolved via `resolveCanonicalNavTab()` in `src/utils/dashboardMetrics.ts` (unit-tested) so deep links and cross-workspace actions continue working without regressions.
