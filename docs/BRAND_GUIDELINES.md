# SoVaEye Brand & Visual Identity Guidelines

> **Product Name:** SoVaEye  
> **Ownership & Attribution:** Created and developed by **Mohammad Hossein Sokhanfar**.

---

## 1. Brand Concept & Symbolism

The **SoVaEye** emblem represents **defensive visibility, optical precision, and engineering reliability**. Built from a clean geometric aperture enclosing a calibrated iris and vertical reticle ticks inside a deep-slate rounded container, it avoids generic cybersecurity clichés (padlocks, ornate shields, glowing circuits, or neon gradients).

### Brand Asset Inventory

| Asset | Path | Usage |
|---|---|---|
| **Application Favicon** | `public/favicon.svg` | Browser tabs, bookmarks, and desktop shortcuts (`32×32` scalable SVG). |
| **Standalone Mark** | `public/brand/sovaeye-mark.svg` | Collapsed sidebar, square badges, documentation headers (`64×64` scalable SVG). |
| **Primary Lockup (Light Surface)** | `public/brand/sovaeye-logo-light.svg` | Light-mode documents, white/slate-50 surfaces, printed/PDF reports. |
| **Primary Lockup (Dark Surface)** | `public/brand/sovaeye-logo-dark.svg` | Dark-mode interfaces, README dark headers, deep-slate surfaces. |
| **React Brand Component** | `src/components/ui/SoVaEyeLogo.tsx` | Shared UI component (`variant="mark" | "lockup"`, `size="sm" | "md" | "lg"`). |

---

## 2. Color System (60-30-10 Enterprise Discipline)

| Role | Light Theme | Dark Theme | Usage |
|---|---|---|---|
| **Canvas (60%)** | `#F8FAFC` (`slate-50`) | `#0B1120` | Primary application backdrop. |
| **Surface / Panel (30%)** | `#FFFFFF` | `#111827` | Cards, panels, tables, navigation shell. |
| **Subtle Surface** | `#F1F5F9` (`slate-100`) | `#161F30` | Table headers, segmented controls, code strips. |
| **Hairline Border** | `#E2E8F0` (`slate-200`) | `#1F2937` (`slate-800`) | Structural 1px boundaries (single elevation). |
| **Primary Accent (10%)** | `#2563EB` (`blue-600`) | `#3B82F6` (`blue-500`) | Primary buttons, active navigation, focus rings. |
| **Semantic — Nominal / Pass** | `#16A34A` / `#059669` | `#34D399` | Verified checks, healthy status, remediated items. |
| **Semantic — Warning / Degraded** | `#D97706` | `#FBBF24` | Attention required, pilot validation scope, warnings. |
| **Semantic — Critical / Error** | `#DC2626` | `#F87171` | Confirmed Critical findings, failures, destructive confirmations. |

---

## 3. Typography & Tabular Discipline

- **Display, Headings & Navigation:** `Plus Jakarta Sans` (`600`–`700`, tight tracking, `text-wrap: balance` on headings).
- **Body & Operational Copy:** `DM Sans` (`400`–`500`, `13px`–`15px` dense scannability, optical `+0.01em` tracking in dark mode).
- **Metrics, IDs, Timestamps & Evidence:** `JetBrains Mono` with `font-variant-numeric: tabular-nums`.

---

## 4. Iconography, Spacing & Usage Rules

- **Iconography:** Lucide stroke icons (`1.75px`–`2px`) reserved strictly for functional interactive affordances, navigation items, and semantic status reinforcement (never paired with Hue-only status or decorative pulsing dots).
- **Spacing & Elevation:** Single-elevation flat panels with `1px` borders; minimum `16px` container padding; avoid nested card sandwiches or thick left accent stripes.
- **Clearspace:** Maintain at least `0.5×` the emblem height around the logo mark. Never distort proportions, rotate the emblem, apply drop-shadow glow filters, or attach third-party AI tool branding.
