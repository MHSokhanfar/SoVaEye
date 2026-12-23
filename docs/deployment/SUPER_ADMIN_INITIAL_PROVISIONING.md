# SoVaEye Enterprise — Super Admin Initial Provisioning Reference

This document details both supported provisioning methods for the initial SoVaEye Enterprise Super Admin account: the **Browser First-Run Setup Wizard** and the **Local Server CLI Bootstrap**.

## Core Provisioning Invariants

Both provisioning paths delegate to the same `IamService.bootstrapSuperAdmin()` and `IamRepository.atomicBootstrapSuperAdmin()` transaction and enforce identical security invariants:

1. **Administrator-Chosen Username:** Username is supplied by the operator (`3–64` characters, normalized to lowercase, matching `^[a-z0-9][a-z0-9._-]{2,63}$`, excluding reserved system/route identifiers). No username is hardcoded.
2. **Server-Enforced Role Assignment:** The initial account is unconditionally bound to the built-in `super_admin` system role (`role_super_admin`) with full platform governance permissions (`76` IAM permissions). Any client attempt to submit `role`, `roleId`, `roleIds`, `roles`, `permissions`, or `isSuperAdmin` is rejected with HTTP `400 Bad Request` (`IAM_BOOTSTRAP_ROLE_IMMUTABLE`).
3. **Password Policy & Hashing:** Passwords must be 12–128 characters with uppercase, lowercase, digit, and symbol characters, must not contain the username, and are hashed with salted `scrypt-v1` (`N=16384, r=8, p=1`, 64-byte derived key, 16-byte random salt). Plaintext passwords are never stored, returned, or logged.
4. **Atomic Lock:** User creation, role assignment, `iam_bootstrap_state` update, and `system_setup_state` transition to `completed` occur inside a single `BEGIN IMMEDIATE` SQLite transaction.

## Method 1: Browser First-Run Setup Wizard (Interactive)

Recommended for interactive deployments where the administrator has protected HTTPS/localhost access to the SoVaEye web UI.

* **Development / Local Mode (`NODE_ENV !== 'production'`):** Open the SoVaEye URL and complete the 5-step wizard. If `SOVAEYE_BOOTSTRAP_TOKEN` is configured, it is still validated and required.
* **Production Mode (`NODE_ENV=production`):**
  1. Generate a high-entropy one-time bootstrap token (`openssl rand -hex 32`) and set `SOVAEYE_BOOTSTRAP_TOKEN` in the server environment before starting SoVaEye.
  2. Open the SoVaEye web interface over HTTPS from a restricted administrative network.
  3. Complete the 5-step wizard, entering your chosen username, strong password, and the `SOVAEYE_BOOTSTRAP_TOKEN`.
  4. Immediately unset `SOVAEYE_BOOTSTRAP_TOKEN` from the runtime environment after setup completes.

### Relevant HTTP Endpoints

| Endpoint | Method | Purpose | Post-Setup Behavior |
| --- | --- | --- | --- |
| `/api/auth/status` | `GET` | Authoritative setup & session status (`setupCompleted`, `setupStatus`, `requiresFirstRunSetup`, `usernamePolicy`, `passwordPolicy`) | Always available (`setupCompleted: true`, `requiresFirstRunSetup: false`) |
| `/api/auth/bootstrap/validate` | `POST` | Server-side validation of candidate username, password, confirmation, email, and bootstrap token without mutating state | Permanently locked — returns HTTP `409` (`IAM_ALREADY_BOOTSTRAPPED`) |
| `/api/auth/bootstrap` | `POST` | Atomically creates the initial Super Admin, locks setup state, writes sanitized audit entry, and sets `HttpOnly` session cookie | Permanently locked — returns HTTP `409` (`IAM_ALREADY_BOOTSTRAPPED`) |

## Method 2: Local Server CLI Bootstrap (Air-Gapped / Headless / Automation)

Recommended for headless servers, air-gapped environments, or hardened deployments where `SOVAEYE_BOOTSTRAP_TOKEN` is intentionally not configured for HTTP bootstrap.

Run on the host with access to the configured SQLite database file (`SOVAEYE_DB_PATH`):

```bash
SOVAEYE_BOOTSTRAP_USERNAME="secops.lead" \
SOVAEYE_BOOTSTRAP_DISPLAY_NAME="Security Operations Lead" \
SOVAEYE_BOOTSTRAP_EMAIL="secops.lead@example.org" \
SOVAEYE_BOOTSTRAP_PASSWORD="Your-Strong-Unique-Password!99" \
npx tsx scripts/bootstrap-super-admin.ts
```

Notes:
* `SOVAEYE_BOOTSTRAP_DISPLAY_NAME` and `SOVAEYE_BOOTSTRAP_EMAIL` are optional; if `SOVAEYE_BOOTSTRAP_DISPLAY_NAME` is omitted, it defaults to `SOVAEYE_BOOTSTRAP_USERNAME`.
* To avoid leaving passwords in shell history, prefer injecting `SOVAEYE_BOOTSTRAP_PASSWORD` from a protected root-only file (`chmod 0600`) or secret manager subshell, and clear it immediately after execution.
* Once the CLI script succeeds, `system_setup_state` is marked `completed` with `initialization_method = 'cli'`. The browser will immediately display the standard Login screen on next launch.

## Compatibility With Existing Deployments

Instances already initialized prior to schema v15 (Stage 8P bootstrap) do not need re-provisioning:

* Migration `v15_first_run_setup_state` detects existing rows in `iam_bootstrap_state` or `iam_users` and records `setup_status = 'completed'`, `setup_completed = 1`, `initialization_method = 'legacy_migrated'` (or preserves the original bootstrap method).
* Existing usernames (including `superadmin` if previously chosen), password hashes, roles, 76 IAM permissions, active sessions, and audit chains remain untouched.
