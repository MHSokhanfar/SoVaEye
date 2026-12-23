# SoVaEye Enterprise — First-Run Setup Recovery & Troubleshooting Runbook

This operational runbook covers safe recovery procedures when initial installation or first-run Super Admin onboarding is interrupted, blocked, or fails validation.

## 1. Automatic Startup Reconciliation (Fail-Closed Design)

On every server startup, `IamService` invokes `IamRepository.reconcileSetupState()` immediately after database migrations complete. The reconciliation logic guarantees deterministic, fail-closed recovery across all interruption scenarios:

### Scenario A: Browser Closed, Network Dropped, or Server Restarted Mid-Wizard (Before Account Creation)
* **State:** `iam_users` count is `0`, `iam_bootstrap_state.bootstrapped = 0`, and `system_setup_state.setup_status` is `'pending'` or `'in_progress'`.
* **Automatic Recovery:** If `setup_status` was `'in_progress'` with zero users, reconciliation safely resets `setup_status` back to `'pending'`, increments `interrupted_recovery_count`, and records an `iam.bootstrap.reconciled` audit entry.
* **Operator Action:** Re-open the SoVaEye URL in the browser and complete the 5-step First-Run Setup Wizard normally. No partial user or dangling role assignment exists because account creation runs inside a single atomic SQLite `BEGIN IMMEDIATE` transaction.

### Scenario B: Crash Immediately After Database Commit (Before Browser Received Step 5 Response)
* **State:** The atomic transaction committed the Super Admin user, role assignment, and `setup_completed = 1`, or a user row exists in `iam_users` while `system_setup_state` was not yet finalized.
* **Automatic Recovery:** Because at least one user exists in `iam_users`, reconciliation **fails closed**: it marks both `iam_bootstrap_state.bootstrapped = 1` and `system_setup_state.setup_status = 'completed'`, preventing any second bootstrap attempt, and records an `iam.bootstrap.reconciled` audit entry.
* **Operator Action:** Reload the browser. SoVaEye opens the standard **Sign In** screen. Authenticate with the Super Admin username and password you submitted.

### Scenario C: Validation Error During Step 2 / Step 3
* **State:** No database writes occur during `POST /api/auth/bootstrap/validate` or when `POST /api/auth/bootstrap` rejects invalid input.
* **Operator Action:** Review the specific field error displayed by the wizard (e.g., reserved username, weak password, mismatched confirmation, or invalid `SOVAEYE_BOOTSTRAP_TOKEN`), correct the field, and retry.

## 2. Common HTTP Error Codes & Resolution

| HTTP Status | Error Code | Cause | Resolution |
| --- | --- | --- | --- |
| `400` | `IAM_INVALID_USERNAME` | Username failed format rules or matched a reserved system/route identifier. | Choose a custom username (3–64 chars, letters/digits/`._-`, starting with letter/digit, not reserved). |
| `400` | `IAM_RESERVED_USERNAME` | Username matched a reserved system or route identifier. | Choose a custom administrator username (e.g., `secops.lead`). |
| `400` | `IAM_PASSWORD_POLICY_VIOLATION` | Password failed length, character class, username-substring, or common-pattern checks. | Supply a strong 12+ char password with uppercase, lowercase, number, and symbol. |
| `400` | `IAM_PASSWORD_MISMATCH` | `confirmPassword` did not match `password`. | Re-enter both password fields carefully (use Show/Hide toggle to verify). |
| `400` | `IAM_BOOTSTRAP_ROLE_IMMUTABLE` | Client payload attempted to specify role or permission fields. | Remove role/permission fields; initial role is fixed server-side to `super_admin`. |
| `400` | `IAM_CREDENTIALS_IN_URL_PROHIBITED` | Sensitive credential parameter was passed in URL query string. | Submit credentials strictly in the HTTPS JSON POST request body. |
| `503` | `IAM_BOOTSTRAP_TOKEN_REQUIRED` | Running in `NODE_ENV=production` without `SOVAEYE_BOOTSTRAP_TOKEN` set. | Either configure a 16+ char `SOVAEYE_BOOTSTRAP_TOKEN` in the protected env file and restart, OR run `npx tsx scripts/bootstrap-super-admin.ts` locally on the server. |
| `403` | `IAM_BOOTSTRAP_TOKEN_INVALID` | Supplied bootstrap token did not match `SOVAEYE_BOOTSTRAP_TOKEN`. | Verify the token value configured in the server runtime environment. |
| `403` | `IAM_ORIGIN_DENIED` | Request `Origin` header did not match the server host or `SOVAEYE_ALLOWED_ORIGINS`. | Add the canonical reverse-proxy origin to `SOVAEYE_ALLOWED_ORIGINS` and restart. |
| `409` | `IAM_ALREADY_BOOTSTRAPPED` | Setup is already completed and permanently locked. | Sign in on the standard Login screen. Do not attempt to re-run bootstrap. |
| `409` | `IAM_BOOTSTRAP_IN_PROGRESS` | Another bootstrap request is concurrently executing. | Wait a moment and refresh `/api/auth/status` before taking further action. |
| `429` | `IAM_RATE_LIMITED` | Too many bootstrap attempts from the same IP within 15 minutes. | Wait until the 15-minute window clears or verify there is no automated scanner hitting the host. |

## 3. Recovering a Lost Super Admin Password After Setup

Setup completion is **irreversible by design** (enforced by SQLite triggers `trg_system_setup_state_no_revert` and `trg_system_setup_state_no_delete`). Never attempt to manually unlock `system_setup_state` on a live deployment.

If a Super Admin loses their password after setup:
1. **Preferred:** Have a second named Super Admin issue a single-use password reset token via **Administration → IAM → Users** and complete it via **Complete Password Reset** on the Login screen.
2. **Disaster Recovery Restore:** If no active Super Admin remains and the deployment must be recovered, restore the latest verified Stage 9A/9B backup following `docs/operations/DISASTER_RECOVERY.md`.
3. **Clean Re-Installation (Non-Production / Pre-Go-Live Only):** Stop SoVaEye, archive or remove the SQLite database files (`sovaeye.sqlite`, `sovaeye.sqlite-wal`, `sovaeye.sqlite-shm`), and start SoVaEye cleanly to re-enter First-Run Setup Mode.
