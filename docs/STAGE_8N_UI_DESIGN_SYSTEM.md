# SoVaEye — Stage 8N UI Design System & Enterprise Architecture

**Product:** SoVaEye  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Stage:** Stage 8N — Enterprise GUI Redesign & UX Modernization  
**Operational Classification:** `Pilot-Ready` (Single-Operator, Read-Only Security Assessment Platform)

---

## 1. Visual Philosophy & Enterprise Direction

SoVaEye uses a refined **dark-first** security operations aesthetic engineered for long-duration analyst sessions, high signal-to-noise information density, and immediate severity scanning — paired with a synchronized high-contrast **light theme** toggled cleanly via Tailwind CSS v4 class-based dark mode (`@custom-variant dark (&:where(.dark, .dark *));`) with zero `!important` inversion hacks.

Key visual principles:
- **Restrained Accent Discipline:** Neutral dark navy/slate surfaces (`#0B1120` canvas, `#0D1424` secondary bar/sidebar, `#111827` primary panels, `#161F30` interactive surfaces) allow primary cobalt actions (`#2563EB`) and semantic severity indicators to stand out unambiguously.
- **No Unnecessary Decorative Clutter:** Removed heavy left accent strips, decorative status dots in table cells, fake notification badges, and ungrounded telemetry cards.
- **Honest Provenance & Verification Visibility:** Simulation evidence carries explicit amber provenance framing (`SIMULATED ENVIRONMENT — NOT REAL CUSTOMER EVIDENCE` + `evidence_origin: simulation`), and external vendor verification is strictly displayed as `0/11` across Overview, Infrastructure, and Help/Docs surfaces.

---

## 2. Color & Semantic Token System (`src/index.css`)

| Token | Dark Theme (Default) | Light Theme | Usage |
|---|---|---|---|
| `--sv-bg-canvas` | `#0B1120` | `#F8FAFC` | Application viewport background |
| `--sv-bg-surface` | `#111827` | `#FFFFFF` | Primary cards, panels, tables, modals |
| `--sv-bg-elevated` | `#161F30` | `#F1F5F9` | Recessed headers, inputs, code blocks |
| `--sv-border-subtle` | `#1E293B` | `#E2E8F0` | Panel & table hairlines (`1px solid`) |
| `--sv-border-strong` | `#334155` | `#CBD5E1` | Interactive control borders & focus boundaries |
| `--sv-text-primary` | `#F1F5F9` | `#0F172A` | Headings, metric figures, table titles |
| `--sv-text-secondary` | `#94A3B8` | `#475569` | Descriptions, metadata, table body copy |
| `--sv-accent-primary` | `#3B82F6` / `#2563EB` | `#2563EB` | Primary action buttons, active nav rail |

### Severity Palette (WCAG AA Compliant in Both Themes)
- **Critical:** Red (`text-red-600 dark:text-red-400`, chart `#DC2626`)
- **High:** Orange (`text-orange-600 dark:text-orange-400`, chart `#EA580C`)
- **Medium:** Amber (`text-amber-600 dark:text-amber-400`, chart `#D97706`)
- **Low:** Blue (`text-blue-600 dark:text-blue-400`, chart `#2563EB`)
- **Informational:** Slate (`text-slate-600 dark:text-slate-400`, chart `#64748B`)

---

## 3. Typography & Hierarchy

- **Display / Headings:** `Plus Jakarta Sans`, `Inter`, system sans (`text-wrap: balance` on headings).
- **Body / UI Controls:** `DM Sans`, `Inter`, system sans (`14px` base body, `12px–13px` dense enterprise tables).
- **Technical Identifiers / Timestamps / JSON / CWE / URLs:** `JetBrains Mono`, `ui-monospace` with `.tabular-nums` (`font-variant-numeric: tabular-nums`) on all KPI counters, timestamps, and table columns to prevent numeric jitter.

---

## 4. Reusable Component Library (`src/components/ui/`)

| Module | Exported Primitives | Purpose |
|---|---|---|
| `Button.tsx` | `Button` | Variants: `primary`, `secondary`, `ghost`, `danger`, `subtle`; sizes `xs`/`sm`/`md`; loading spinner & icon slots |
| `FormControls.tsx` | `Input`, `Select`, `SearchInput` | Accessible labeled inputs (`min-h-[40px]`), clearable search input, dark/light focus rings |
| `Surface.tsx` | `Panel`, `PanelHeader`, `StatMetric`, `Breadcrumbs`, `PageHeader` | Consistent page titles, contextual breadcrumbs, KPI cards, and bordered containers |
| `Status.tsx` | `StatusIndicator`, `Badge`, `SeverityLabel`, `ProgressBar`, `Tooltip` | Semantic status text, compact tags, severity labels, and horizontal verification bars |
| `Overlay.tsx` | `Modal`, `ConfirmDialog`, `Drawer`, `DropdownMenu` | Escape-to-close, backdrop click dismissal, `role="dialog"`, `aria-modal="true"`, slide-over finding inspection |
| `DataDisplay.tsx` | `Tabs`, `DataTableContainer`, `Pagination`, `LoadingSkeleton`, `EmptyState`, `ErrorState`, `PermissionDeniedState` | Uniform tab bars, overflow-safe tables, paginated lists, and honest empty/error/auth-gate states |

---

## 5. Application Shell & State Contexts

- **`src/context/ThemeContext.tsx`:** Dark-first default (`dark`), persists only non-secret UI theme choice (`sovaeye_theme_v1`) in `localStorage`.
- **`src/context/OperatorAuthContext.tsx`:** Shared in-memory operator session context. Bearer tokens reside strictly in JavaScript memory (never written to `localStorage`, `sessionStorage`, or `document.cookie`), synchronizing auth status seamlessly across TopBar, Overview, Assessments Queue, Infrastructure, Simulation Lab, Audit Trail, and Settings.
- **`src/components/AppShell.tsx`:**
  - Collapsible desktop sidebar (`252px` expanded / `68px` collapsed, persisted in `sovaeye_sidebar_collapsed_v1`) with 3 groups (`Operations`, `Security Catalogs`, `Governance`) covering all 11 workspaces.
  - Responsive mobile slide-over drawer (`< 1024px`) with Escape/backdrop dismissal.
  - Sticky Top Application Bar (`56px`) with group/workspace breadcrumb, Operator Session trigger, Theme Switcher, and Help/Docs modal trigger.
