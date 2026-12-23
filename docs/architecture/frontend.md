# Frontend Architecture

SoVaEye's user interface is a React 19 + TypeScript + Tailwind CSS v4 Single-Page Application compiled with Vite (`vite.config.ts`) into `dist/` and served directly by Express (`server.ts`).

---

## Core Modules

| File / Folder | Responsibility |
| :--- | :--- |
| `src/main.tsx` | React root mounting, theme initialization, and `<OperatorAuthProvider>` wrapping |
| `src/App.tsx` | Top-level authenticated workspace router, shared scan history state, live assessment runner, and 6-format report export handler |
| `src/context/OperatorAuthContext.tsx` | Session hydration (`/api/auth/status`), CSRF header attachment, RBAC permission helpers (`hasPermission`, `hasAnyPermission`), and logout handling |
| `src/context/ThemeContext.tsx` | Light/Dark theme persistence and root class toggling |
| `src/components/AppShell.tsx` | Responsive desktop sidebar + mobile navigation drawer, top bar, and workspace framing |
| `src/components/ui/` | Reusable design-system primitives (`PageHeader`, `Button`, `DataTableContainer`, `Drawer`, `Tabs`, `StatMetric`, `EmptyState`, `ErrorState`, `LoadingSkeleton`) |
| `src/components/FindingsView.tsx` | Deduplicated cross-run findings table, persistent SQLite triage drawer (`GET/PUT /api/findings/triage`), and filtered SARIF 2.1.0 / Safe CSV export |
| `src/components/ReportsView.tsx` | Assessment report viewer, simulation warning banner, 6-format export toolbar, and optional AI evidence interpretation |
| `src/components/AdministrationView.tsx` | Tabbed control plane (`Users`, `Roles`, `Sessions`, `AI Providers`, `Platform Config`, `Installation & Config`, `System Operations`, `System Health`, `Pilot Acceptance`, `Backup & Recovery`, `Audit & Governance`) |
| `src/utils/dashboardMetrics.ts` | Pure, unit-tested aggregation, deduplication, canonical tab ownership, and honest `0/11` vendor accounting |

---

## UX & Security Design Principles

- **Zero Client-Side Secret Storage:** Session authentication uses `HttpOnly` cookies issued by the backend; neither `localStorage` nor `sessionStorage` stores session tokens, API keys, or vault secrets.
- **Permission-Aware Rendering:** Navigation items, Administration tabs, triage editors (`findings.update`), and export controls (`findings.export` / `reports.export`) reflect server-granted permissions while backend routes always enforce authorization independently.
- **Explicit State Feedback:** Async mutations and report exports display clear loading, success (`role="status"`), empty, and error (`role="alert"`) states rather than failing silently.
- **Strict Provenance Separation:** Any report or finding with `evidence_origin: simulation` renders unmistakable simulation warning banners so synthetic data is never confused with real target evidence.
