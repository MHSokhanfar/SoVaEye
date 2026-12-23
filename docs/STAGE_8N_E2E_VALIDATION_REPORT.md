# SoVaEye — Stage 8N End-to-End Validation Report

**Environment:** Local Express + Vite dev server (`http://127.0.0.1:3000`) with live SQLite WAL persistence  
**Browser:** Headless Chromium via Playwright CLI (`playwright-cli`)  
**Automated Test Suite:** `node:test` via `tsx` + TypeScript (`tsc --noEmit`) + ESLint + Vite production build

---

## 1. Automated Verification Summary

| Check | Command / Tool | Outcome | Details |
|---|---|---|---|
| TypeScript Type Check | `npx tsc --noEmit` | **PASS (0 errors)** | Caught and resolved 4 type mismatches in `PluginsView.tsx` (`scan_statistics.scanner_outcomes`) and `dashboardMetrics.ts` (`m.domain`, `m.implementationStatus`) |
| Full Unit & Integration Suite | `find src -name '*.test.ts' \| sort \| xargs npx --yes tsx --test` | **PASS (371 / 371)** | 48 suites, 0 failed, 0 skipped (368 existing Stage 7A–8M tests + 3 new `src/utils/dashboardMetrics.test.ts` tests) |
| Production Build | `compile_applet` (`vite build`) | **PASS** | Clean frontend production bundle |
| Static Lint Check | `lint_applet` (`npm run lint`) | **PASS** | Zero lint errors |

---

## 2. Browser End-to-End Flow Verification (Rounds 1–3)

| Flow | Verification Steps Executed in Chromium | Result |
|---|---|---|
| **Initial Load & Theme Switch** | Loaded Overview in Dark Theme default (`html.dark`), verified KPI strip (`19/19`, `60/60`, `11/11`, `0/11` real vendor verified, `Pilot-Ready`), Recharts SVGs, toggled Light Theme (`r1-overview-light-1440.png`), toggled back to Dark Theme | **PASS** |
| **Shell & Help/Docs Modal** | Collapsed sidebar (`252px → 68px`), re-expanded, opened Help/Docs modal (`role="dialog"`), verified `Mohammad Hossein Sokhanfar` & `Pilot-Ready` guardrails, closed via `Escape` | **PASS** |
| **11-Workspace Navigation** | Navigated sequentially through all 11 sidebar workspaces (`overview`, `assessments`, `web_api`, `enterprise_modules`, `infrastructure`, `simulation`, `findings`, `reports`, `audit`, `integrations`, `settings`) | **PASS** |
| **Findings Inspection Drawer** | Opened Findings workspace, clicked `Details` on a finding, verified slide-over `Drawer` rendered summary, severity, evidence JSON, impact, remediation, and references (`r1-findings-drawer-1440.png`) | **PASS** |
| **In-Memory Operator Auth** | Verified unauthenticated `Audit Trail` gate (`audit-auth-required`); authenticated via TopBar modal; verified `localStorage` contains only non-secret UI keys (`sovaeye_theme_v1`, `sovaeye_sidebar_collapsed_v1`, `sovaeye_module_config_v1`, `sovaeye_scan_history_v1`) and `sessionStorage` is empty (`tokenLeaked: false`) | **PASS** |
| **Live Audit Trail** | Loaded authenticated `GET /api/audit-events`, verified 20 paginated rows, real timestamps (`12/4/2026, 10:45:11 PM`, zero `Invalid Date`), real outcome summary KPIs (`Total`, `Successful`, `Failed`, `Denied`), and zero React key warnings (`r2-audit-1440.png`) | **PASS** |
| **Simulation Lab & ConfirmDialog** | Verified `SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE` banner, executed `env_small_enterprise` baseline simulation, confirmed simulated artifacts & `evidence_origin: simulation`, clicked `Reset Simulation State` and verified `ConfirmDialog` opened cleanly (`r1-simulation-1440.png`) | **PASS** |
| **Settings Diagnostics** | Switched to `Diagnostics & Backups` tab, confirmed live `/api/health` (`Healthy`), `/api/ready` (`Ready`), `/api/ops/diagnostics` SQLite WAL payload, and backup/config export controls (`r2-settings-1440.png`) | **PASS** |
| **Responsive & Mobile Drawer** | Verified `scrollWidth === innerWidth` (`overflow: false`) across `1440px`, `1280px`, `768px`, and `390px` (all **11/11** workspaces at `390px`) with mobile drawer navigation | **PASS** |
| **Browser Console & Page Errors** | Checked `playwright-cli console error` after full walkthrough | **PASS (0 Errors, 0 Warnings)** |

---

## 3. Defects Caught & Resolved During Browser E2E

1. **`AuditTrailView.tsx` Schema Alignment & React Key Warning:**
   - Round 1 console check caught missing React `key` warnings on `AuditTrailView` rows because `/api/audit-events` returns `eventId`, `timestampUtc`, and `summary.byOutcome` rather than `id`, `timestamp`, and top-level outcome counts. Fixed and re-verified in Round 2 (0 console errors, accurate timestamps and KPI counters).
2. **Dark-Theme Opacity Surface Contrast (18 files):**
   - Round 1 visual screenshot (`r1-webapi-1440.png`) caught unpaired `bg-slate-50/70` containers in dark mode. Fixed across all 18 files and re-verified in Round 2 (`r2-webapi-1440.png`).
3. **Mobile 390px Header Truncation & Overview Grid Overflow:**
   - Fixed compact mobile operator button in `AppShell.tsx` and added `min-w-0` on `OverviewDashboardView.tsx` grid tracks. Re-verified in Round 3 (`overflow: false` across all 11/11 workspaces at `390×844`).
4. **Settings Diagnostics Literal Backticks:**
   - Removed raw markdown backticks from `Service Health` and `Readiness & SQLite Migrations` panel headers (`r2-settings-1440.png`).
