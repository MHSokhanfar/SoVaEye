# SoVaEye — Stage 8N Responsive Validation Report

**Tooling:** Headless Chromium via Playwright CLI (`playwright-cli`)  
**Method:** Automated viewport resize + DOM overflow measurement (`document.documentElement.scrollWidth <= window.innerWidth`) + visual screenshot inspection across desktop, laptop, tablet, and mobile viewports.

---

## 1. Breakpoint Summary Matrix

| Viewport | Device Class | Navigation Shell | Horizontal Overflow Check | Visual Audit Result |
|---|---|---|---|---|
| **1440 × 900** | Desktop Widescreen | Expanded 252px sidebar (collapsible to 68px) + Top Bar | `scrollWidth === 1440` (`overflow: false`) across **11/11** workspaces | Pass — balanced 12-col KPI/chart grids and inspector layouts |
| **1280 × 800** | Standard Laptop | Expanded/collapsible sidebar + Top Bar | `scrollWidth === 1280` (`overflow: false`) across core workspaces | Pass — clean chart scaling, zero header crowding |
| **768 × 1024** | Tablet Portrait | Slide-over mobile drawer (`mobile-nav-open-btn`) + Top Bar | `scrollWidth === 768` (`overflow: false`) across core workspaces | Pass — 2-column KPI grid, full-width charts, drawer opens/closes cleanly |
| **390 × 844** | Mobile Phone | Slide-over mobile drawer (`mobile-nav-open-btn`) + compact Top Bar | `scrollWidth === 390` (`overflow: false`) across **11/11** workspaces | Pass — single-column stacking, readable workspace title, tables scroll inside container |

---

## 2. Per-Workspace 390×844 Mobile Verification Measurements

| Workspace | `scrollWidth` | `innerWidth` | `overflow` | Mobile Navigation |
|---|---:|---:|---|---|
| Overview | 390 | 390 | `false` | Drawer navigation verified |
| Security Assessments | 390 | 390 | `false` | Drawer navigation verified |
| Web & API Security | 390 | 390 | `false` | Drawer navigation verified |
| Enterprise Modules | 390 | 390 | `false` | Drawer navigation verified |
| Infrastructure | 390 | 390 | `false` | Drawer navigation verified |
| Simulation Lab | 390 | 390 | `false` | Drawer navigation verified |
| Findings | 390 | 390 | `false` | Drawer navigation verified |
| Reports | 390 | 390 | `false` | Drawer navigation verified |
| Audit Trail | 390 | 390 | `false` | Drawer navigation verified |
| Integrations | 390 | 390 | `false` | Drawer navigation verified |
| Settings | 390 | 390 | `false` | Drawer navigation verified |

---

## 3. Responsive Defects Caught & Fixed During Browser Validation

1. **Mobile 390px Top Bar Title Truncation (`AppShell.tsx`):**
   - *Observed (Round 1):* When signed in as `security-operator@org.local`, the email badge consumed horizontal space in the 390px header, truncating `Overview` to `Ov...`.
   - *Fix:* Rendered compact `Operator` / `Sign In` label on `< sm` viewports while preserving the full operator identifier in `title`, `aria-label`, and on `sm+` viewports. Re-verified in Round 2 (`Overview` width `65px`, fully legible).
2. **Overview 390px Grid Table Overflow (`OverviewDashboardView.tsx`):**
   - *Observed (Round 2):* `Overview` reported `scrollWidth: 678` at `390px` because CSS grid children defaulted to `min-width: auto`, allowing the Recent Findings table to widen the grid track past `390px`.
   - *Fix:* Added `min-w-0` to all `xl:col-span-5` and `xl:col-span-7` grid items so `overflow-x-auto` table containers constrain cleanly inside the viewport. Re-verified in Round 3 (`scrollWidth: 390`, `overflow: false` across all 11/11 workspaces).
