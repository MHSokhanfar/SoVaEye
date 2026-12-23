# Stage 9J — Self-Health Check Operations & API Runbook

This operational runbook covers IAM permissions, API endpoints, scheduling, Stage 9C alerting integration, and day-to-day administration via **Administration → System Health**.

---

## 1. IAM Permissions & Role Matrix (83 Total Permissions)

Stage 9J adds **7 granular `health.*` permissions** to the authoritative IAM catalog (`76 → 83` total permissions):

| Permission Key | Description | `super_admin` | `admin` | `security_analyst` | `auditor` | `viewer` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `health.view` | View self-health overview, component summary, and check catalog | Yes | Yes | Yes | Yes | No |
| `health.run` | Trigger on-demand full or category-scoped self-health check runs | Yes | Yes | No | No | No |
| `health.diagnostics.view` | View detailed diagnostic findings, sanitized evidence, and remediation guidance | Yes | Yes | Yes | Yes | No |
| `health.history.view` | View historical health-check runs and compare runs for regressions/recoveries | Yes | Yes | Yes | Yes | No |
| `health.remediation.execute` | Execute explicitly approved, allowlisted safe remediation actions and re-verify | Yes | Yes | No | No | No |
| `health.schedule.manage` | Configure scheduled self-health check intervals and category scope | Yes | Yes | No | No | No |
| `health.config.manage` | Configure self-health timeouts, concurrency limits, and warning/critical thresholds | Yes | Yes | No | No | No |

---

## 2. Authenticated Admin API Reference (`/api/admin/health`)

All endpoints require an authenticated Enterprise IAM session (HttpOnly cookie or Bearer token), enforce strict RBAC permissions, return `Cache-Control: no-store`, and require `X-CSRF-Token` on mutating requests (`POST`/`PUT`).

| Method & Path | Required Permission | Purpose |
| :--- | :--- | :--- |
| `GET /api/admin/health/overview` | `health.view` | Consolidated health state, Stage 9G readiness synthesis, category summaries, open findings counts, recent regressions/recoveries, and schedule state. |
| `GET /api/admin/health/checks` | `health.view` | Lists all 21 registered read-only checks (supports optional `?category=`). |
| `GET /api/admin/health/runs/active` | `health.view` | Returns currently running self-health execution status, if any. |
| `POST /api/admin/health/runs` | `health.run` | Triggers an on-demand full or category-scoped run (`{ categories?: [...] }`). Returns `409 Conflict` if a run is already active. |
| `GET /api/admin/health/runs` | `health.history.view` | Bounded paginated run history (`limit` 1–100, `offset` 0–10000; filters: `triggerType`, `status`, `overallState`). |
| `GET /api/admin/health/runs/compare` | `health.history.view` | Compares two historical runs (`?baseRunId=...&targetRunId=...`) for regressions, recoveries, and persistent issues. |
| `GET /api/admin/health/runs/:runId` | `health.history.view` | Retrieves full run metadata and all per-check results for a specific run. |
| `GET /api/admin/health/diagnostics` | `health.diagnostics.view` | Bounded paginated diagnostic findings (filters: `status`, `severity`, `category`, `search`). |
| `GET /api/admin/health/diagnostics/:findingId` | `health.diagnostics.view` | Retrieves full evidence, hypothesis flag, impact, and remediation guidance for one finding. |
| `GET /api/admin/health/schedule` | `health.view` | Retrieves scheduled execution interval, enabled state, category scope, and `nextScheduledRunAt`. |
| `PUT /api/admin/health/schedule` | `health.schedule.manage` | Updates schedule enabled flag, interval (`5–1440` minutes), and category scope (audited). |
| `GET /api/admin/health/config` | `health.view` | Retrieves timeout, concurrency, and threshold configuration. |
| `PUT /api/admin/health/config` | `health.config.manage` | Updates `defaultTimeoutMs` (`500–30000`), `maxConcurrency` (`1–8`), and numeric thresholds (audited). |
| `GET /api/admin/health/remediation` | `health.diagnostics.view` or `health.view` | Lists the 6 allowlisted remediation actions, open advisory findings, and recent remediation execution history. |
| `POST /api/admin/health/remediation/execute` | `health.remediation.execute` | Executes an allowlisted action with mandatory `{ actionId, approved: true, approvalNote, findingId?, params? }`. |
| `POST /api/admin/health/remediation/:executionId/verify` | `health.remediation.execute` or `health.run` | Re-runs the action's verification health check and updates verification metadata. |

---

## 3. Scheduled Execution & Threshold Tuning

- Scheduled self-health checks run inside the existing Stage 9C **`observability_sla_loop`** without creating an extra timer or background thread.
- Default schedule: **enabled**, every **60 minutes**, across all 9 domains, with `defaultTimeoutMs = 5000` and `maxConcurrency = 4`.
- Configurable thresholds include:
  - `walSizeWarningBytes` (default `67108864` / 64 MiB)
  - `memoryWarningPercent` (default `80%`) and `memoryCriticalPercent` (default `92%`)
  - `eventLoopLagWarningMs` (default `100 ms`) and `eventLoopLagCriticalMs` (default `250 ms`)
  - `backupMaxAgeHours` (default `24` hours)
  - `webhookQueueWarningDepth` (default `50`)

---

## 4. Stage 9C Alerting Integration (Duplicate-Free)

- Stage 9J integrates with Stage 9C `AlertingService` while preserving the exact Stage 9C rule catalog (`ALL_OPERATIONAL_ALERT_RULE_IDS.length === 19`).
- Only **Critical** and **High** health findings emit Stage 9C operational alerts, deduplicated by `self_health:<findingKey>` so repeated scheduled runs do not spam duplicate alerts while an issue remains open.
- When a subsequent health run verifies the underlying check back to `healthy`, the corresponding finding transitions to `recovered`.

---

## 5. Administration → System Health UI Guide

Authorized administrators access Stage 9J via **Administration → System Health**, organized into four focused sub-tabs:

1. **Overview:** Displays overall health status, Stage 9G deployment readiness synthesis (including `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL` and `0/11 live external vendor verified` posture), component distribution across all 9 domains, **Run Full Health Check**, category-scoped quick runs, recent regressions/recoveries, and top actionable findings.
2. **Diagnostics:** Searchable and filterable table of active/historical findings by status (`open`, `recovered`, `remediated`, `all`), severity, and domain. Expanding any finding reveals structured sanitized evidence, observed vs. hypothesis cause badge, operational impact, step-by-step remediation guidance, and a direct link to approve an allowlisted remediation action when eligible.
3. **History:** Paginated run log, side-by-side **Run Comparison** (regressions, recoveries, persistent issues), and inline **Schedule & Threshold Configuration** controls (for users with `health.schedule.manage` / `health.config.manage`).
4. **Remediation:** Displays the 6 strictly allowlisted remediation actions with risk level, reversibility, and preconditions, an explicit **Approval Confirmation Modal** (requiring checkbox acknowledgement + audit note before execution), and a live **Remediation Execution & Verification History** table with one-click **Re-Verify**.
