# SoVaEye — Stage 8N Accessibility & Usability Audit Report

**Target Baseline:** WCAG 2.1 Level AA  
**Verification Method:** Automated DOM semantic inspection in Chromium + keyboard navigation check + visual contrast audit across both Dark and Light themes.

---

## 1. Semantic Structure & Landmarks

| Check | Result | Verification Evidence |
|---|---|---|
| Document language attribute | **Pass** | `<html lang="en">` verified in DOM |
| Landmark regions | **Pass** | `<header>` (1), `<nav>` (1 desktop / drawer), `<main>` (1) present on every workspace |
| Heading hierarchy | **Pass** | Exactly one `<h1>` per active workspace (`h1Count: 1`), structured `<h2>`/`<h3>` panel headings |
| Button accessible labels | **Pass** | `buttonsWithoutLabel: 0` — every icon-only control (theme toggle, help modal, sidebar collapse, mobile menu, drawer close) carries an explicit `aria-label` |
| Modal & Drawer semantics | **Pass** | `role="dialog"`, `aria-modal="true"`, `aria-labelledby`, and `Escape` key dismissal verified on Help/Docs, Operator Auth, Findings Drawer, and ConfirmDialog |
| Reduced motion support | **Pass** | `@media (prefers-reduced-motion: reduce)` rule defined in `src/index.css` |
| Keyboard focus visibility | **Pass** | High-contrast `:focus-visible` outline (`2px solid #3B82F6`, `2px` offset) defined globally in `src/index.css` |

---

## 2. Color Contrast & Theme Audit

### Contrast Defects Found & Resolved During Visual Inspection
1. **Unpaired Opacity Surface Classes in Dark Theme (18 component files):**
   - *Observed (Round 1 screenshot `r1-webapi-1440.png`):* Metadata panels and module configuration cards using Tailwind opacity-modified light backgrounds (`bg-slate-50/70`, `bg-slate-50/60`, `bg-slate-50/80`, `bg-slate-50/40`, `bg-slate-100/90`, `bg-red-50/40`) lacked paired `dark:bg-*` classes, causing light-grey containers with light slate text in Dark Theme.
   - *Fix:* Paired every single opacity-modified light surface across all 18 affected components (`PluginsView.tsx`, `DynamicModuleConfigForm.tsx`, `ConfigView.tsx`, `ReportsView.tsx`, `WorkbenchView.tsx`, `HistoryView.tsx`, `ConnectionProfilesTab.tsx`, `DomainDetailView.tsx`, `EnterpriseCatalogSummary.tsx`, `PlatformCatalogTab.tsx`, and all 8 `Offline*AssessmentPanel.tsx` modules) with explicit dark-surface tokens (`dark:bg-[#0D1424]`, `dark:bg-slate-800/60`, `dark:bg-red-950/25`).
   - *Re-verified:* Round 2 screenshot `r2-webapi-1440.png` confirmed crisp `#F1F5F9` / `#CBD5E1` text contrast over `#0D1424` dark panels.
2. **Disabled Button Contrast in Dark Theme (`WorkbenchView.tsx`):**
   - *Observed (Round 2 screenshot `r2-assessments-1440.png`):* Disabled `Run Assessment` button used `disabled:bg-slate-300` without dark-mode pairing.
   - *Fix:* Added `dark:disabled:bg-slate-800 dark:disabled:text-slate-500` for balanced dark-theme contrast.

---

## 3. Non-Color Indicators & Honest Feedback

- Severity states pair explicit text labels (`Critical`, `High`, `Medium`, `Low`, `Informational`) with color cues — never color alone.
- Destructive operations (`Reset Simulation State`, SQLite assessment deletion) require explicit `ConfirmDialog` confirmation before execution.
- Auth-protected sections (`Audit Trail`, `SQLite Run Queue`, `Protected Runtime Diagnostics`, `Simulation Lab`) render explicit `PermissionDeniedState` prompts with direct one-click operator sign-in rather than silent failures or raw HTTP 401 errors.

---

## 4. Known Accessibility Limitations

- Complex data tables on mobile (`390px`) rely on contained horizontal scrolling (`overflow-x-auto`) rather than stacked card transformations; future enhancement may introduce dedicated narrow-viewport row cards for high-column tables.
- Focus trapping inside `Modal`/`Drawer` relies on Escape dismissal and keyboard tab flow without a dedicated third-party focus-trap dependency; adding full sentinel tab-cycle trapping is tracked as a future polish enhancement.
