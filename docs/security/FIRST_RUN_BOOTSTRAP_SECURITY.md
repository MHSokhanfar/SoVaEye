# SoVaEye Enterprise — First-Run Bootstrap Security Architecture

This document explains the threat model, database invariants, HTTP controls, and audit guarantees protecting SoVaEye Enterprise during first-run setup and Super Admin onboarding.

## 1. Threat Model & Mitigations

| Threat | Mitigation Implemented in SoVaEye |
| --- | --- |
| **Hardcoded / default credentials** | Zero default usernames or passwords exist in backend code, migrations, or UI components. The username input starts empty and must be explicitly chosen by the deploying administrator. |
| **Post-setup bootstrap replay** | Once `setup_completed = 1`, both `POST /api/auth/bootstrap/validate` and `POST /api/auth/bootstrap` unconditionally reject requests with HTTP `409 Conflict` (`IAM_ALREADY_BOOTSTRAPPED`). |
| **Setup state downgrade / tampering** | SQLite schema v15 enforces two database-level triggers on `system_setup_state`: `trg_system_setup_state_no_revert` (aborts any UPDATE attempting to change `setup_completed = 1` back to `0` or change `setup_status` away from `'completed'`) and `trg_system_setup_state_no_delete` (aborts row deletion). |
| **Concurrent bootstrap race condition** | Protected at two layers: an in-process mutual-exclusion guard (`bootstrapInFlight` → HTTP `409 IAM_BOOTSTRAP_IN_PROGRESS`) and an atomic SQLite `BEGIN IMMEDIATE` transaction that re-checks both `iam_bootstrap_state`, `system_setup_state`, and `COUNT(iam_users)` before inserting. |
| **Privilege escalation / role tampering** | Any bootstrap request containing `role`, `roleId`, `roleIds`, `roles`, `permissions`, `isSuperAdmin`, or `systemRole` is rejected with HTTP `400 Bad Request` (`IAM_BOOTSTRAP_ROLE_IMMUTABLE`). Role binding is hardcoded server-side to `SUPER_ADMIN_ROLE_ID`. |
| **Unauthorized public internet bootstrap** | In `NODE_ENV=production`, HTTP bootstrap requires a pre-shared server `SOVAEYE_BOOTSTRAP_TOKEN` (minimum 16 characters, verified with timing-safe SHA-256 comparison via `crypto.timingSafeEqual`). When unconfigured in production, HTTP bootstrap returns HTTP `503 Service Unavailable` (`IAM_BOOTSTRAP_TOKEN_REQUIRED`) and directs the operator to local CLI bootstrap. |
| **Cross-site bootstrap forgery (CSRF / Origin abuse)** | Bootstrap endpoints enforce strict `Origin` header validation against the server host and `SOVAEYE_ALLOWED_ORIGINS` (`HTTP 403 IAM_ORIGIN_DENIED`). |
| **Credential leakage via URL query parameters** | Query strings on bootstrap, login, and password-reset endpoints are inspected for sensitive keys (`password`, `confirmPassword`, `bootstrapToken`, `token`, `secret`, `resetToken`, `newPassword`, `currentPassword`) and rejected with HTTP `400 Bad Request` (`IAM_CREDENTIALS_IN_URL_PROHIBITED`). |
| **Brute-force / automated abuse** | Dedicated per-IP sliding-window rate limiters guard both `/api/auth/bootstrap/validate` (30 requests / 15 min) and `/api/auth/bootstrap` (12 attempts / 15 min), returning HTTP `429 Too Many Requests` (`IAM_RATE_LIMITED`). |
| **Sensitive response caching** | All `/api/auth/status`, `/api/auth/bootstrap/validate`, and `/api/auth/bootstrap` responses emit `Cache-Control: no-store`. |
| **Browser credential exposure** | Sessions use `HttpOnly`, `SameSite=Lax` (and `Secure` in production/HTTPS) cookies. Anti-CSRF tokens are held strictly in React memory. Neither passwords, tokens, nor session IDs are written to `localStorage`, `sessionStorage`, or DOM text after submission. |

## 2. Authoritative Setup State Persistence

Setup state is tracked across two synchronized SQLite tables (schema v15):

* `iam_bootstrap_state` (`id = 1`): Retains Stage 8P bootstrap compatibility (`bootstrapped`, `bootstrapped_at`, `bootstrapped_by_user_id`, `bootstrap_method`).
* `system_setup_state` (`id = 1`): Authoritative Stage 9F setup lifecycle record:
  * `setup_status`: `'pending' | 'in_progress' | 'completed'`
  * `setup_completed`: `0 | 1`
  * `setup_completed_at`: ISO-8601 UTC timestamp
  * `setup_version`: `'9F-v1'`
  * `initialized_by_user_id`: Initial Super Admin UUID
  * `initialization_method`: `'web_ui' | 'cli' | 'api' | 'legacy_reconciled'`
  * `interrupted_recovery_count`: Count of clean recoveries from interrupted `in_progress` states with zero users

First-run setup is considered **incomplete** ONLY when ALL three conditions hold:
1. `system_setup_state.setup_completed = 0` and `setup_status !== 'completed'`
2. `iam_bootstrap_state.bootstrapped = 0`
3. `SELECT COUNT(*) FROM iam_users` equals `0`

If **any** user exists in `iam_users` (even if setup metadata was incomplete due to an external interruption or pre-v15 database), SoVaEye **fails closed**: startup reconciliation marks setup `completed`, locks bootstrap permanently, and logs an `iam.bootstrap.reconciled` audit event.

## 3. Audit Trail Guarantees

Every first-run setup lifecycle event is recorded in the immutable, hash-chained `audit_events` table with strict sanitization:

* `iam.bootstrap.completed` — Successful Super Admin provisioning (includes normalized `username`, `userId`, `method`, `setupVersion`; **never** includes password, hash, or bootstrap token).
* `iam.bootstrap.failed` — Rejected bootstrap attempt due to validation failure, invalid token, or role-tampering attempt (includes `code`, `reason`, sanitized username).
* `iam.bootstrap.denied` — Attempt to access bootstrap after setup completion, with missing production token, or under rate-limit exhaustion.
* `iam.bootstrap.reconciled` — Startup reconciliation event when recovering from an interrupted `in_progress` state or locking an existing deployment with incomplete setup metadata.
