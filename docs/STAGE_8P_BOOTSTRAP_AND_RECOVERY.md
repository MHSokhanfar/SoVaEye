# SoVaEye — Stage 8P: Bootstrap & Account Recovery Guide

**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage:** Stage 8P — Enterprise Identity, Authentication, User Management & RBAC  

---

## 1. Initial Super Admin Bootstrap

SoVaEye ships with **zero hardcoded default accounts or passwords**. On first run against an unbootstrapped SQLite database (`iam_bootstrap_state.is_bootstrapped = 0`), the platform exposes a one-time Super Admin bootstrap flow that permanently locks immediately upon completion (`HTTP 409 IAM_ALREADY_BOOTSTRAPPED` on any subsequent attempt).

### Mode A — Local / Preview Web UI Bootstrap (`NODE_ENV != production`)
1. Open SoVaEye in a browser. The unauthenticated app renders the **Initial Super Admin Bootstrap** screen automatically.
2. Enter a username (3–64 characters), display name, optional email, and a strong password meeting the enforced policy (12–128 chars, uppercase, lowercase, digit, symbol, not containing username/email).
3. Submit **Initialize Super Admin & Sign In**. An atomic SQLite `BEGIN IMMEDIATE` transaction creates the Super Admin account, assigns `super_admin`, permanently sets `is_bootstrapped = 1`, records `iam.bootstrap.completed` in the audit trail, and sets an `HttpOnly` session cookie.

### Mode B — Production Web / API Bootstrap (`NODE_ENV=production`)
In production mode, public unauthenticated web bootstrap is **disabled by default (fail-closed HTTP `503 IAM_BOOTSTRAP_TOKEN_REQUIRED`)** unless an explicit one-time bootstrap secret is configured:
1. Configure server environment variables before starting SoVaEye:
   - `SOVAEYE_BOOTSTRAP_TOKEN` — strong secret of at least 16 characters (remove after bootstrap completes).
   - `SOVAEYE_BOOTSTRAP_ALLOWED_ORIGINS` (recommended) — comma-separated allowlist of trusted admin origins (e.g., `https://sovaeye.corp.internal`).
   - `SOVAEYE_DB_PATH` — persistent filesystem SQLite path (`:memory:` is rejected in production).
2. Complete bootstrap via the Web UI (entering the bootstrap token) or via `POST /api/auth/bootstrap` with header `X-Bootstrap-Token: <token>` and allowed `Origin`.
3. Immediately remove `SOVAEYE_BOOTSTRAP_TOKEN` from the server environment and restart the service.

### Mode C — Local CLI Bootstrap (Air-Gapped / Zero-Web Exposure)
For production environments where web bootstrap should never be opened, initialize the Super Admin directly against the SQLite database file using the local CLI script:

```bash
SOVAEYE_DB_PATH=/var/lib/sovaeye/sovaeye.sqlite \
SOVAEYE_BOOTSTRAP_USERNAME=platform.owner \
SOVAEYE_BOOTSTRAP_DISPLAY_NAME="Platform Owner" \
SOVAEYE_BOOTSTRAP_EMAIL=owner@organization.local \
SOVAEYE_BOOTSTRAP_PASSWORD='<strong-password>' \
npx tsx scripts/bootstrap-super-admin.ts
```

- The CLI script validates password strength, executes the same atomic transaction (`bootstrap_method = 'cli'`), creates **zero** browser sessions, and prints secret-free JSON confirmation to stdout (never echoing the password).
- Running the script a second time fails safely with `IAM_ALREADY_BOOTSTRAPPED`.

---

## 2. Routine User Onboarding & Forced Password Rotation

1. A Super Admin or Administrator (`users.create`) navigates to **Administration → Users → Create User**.
2. Assign one or more roles and keep **Require password change on first login** checked (default `true`).
3. Deliver the initial temporary credentials via an approved out-of-band channel.
4. When the user signs in, every operational API returns `HTTP 403 PASSWORD_CHANGE_REQUIRED` and the UI locks onto the **Mandatory Password Rotation** screen until the user sets a new strong password (which immediately rotates their session).

---

## 3. Password Reset & Account Unlock Procedures

### Admin-Initiated One-Time Password Reset (`users.reset_password`)
1. Navigate to **Administration → Users** and click **Reset** on the target user row (or call `POST /api/iam/users/:id/reset-password`).
2. SoVaEye immediately revokes all active sessions for the user, marks `must_change_password = 1`, stores only the SHA-256 hash of a 24-byte random one-time reset token in `iam_password_resets` (valid for **30 minutes**), and displays the token once in a modal.
3. Deliver the one-time token securely out-of-band to the user.
4. The user selects **Complete Password Reset** on the Sign In screen (or calls `POST /api/auth/password-reset/complete`), enters their username, the one-time reset token, and a new strong password.
5. The token is atomically marked `used_at` and cannot be replayed.

### Unlocking a Locked Account (`users.disable`)
- Accounts automatically unlock after **15 minutes**, or an administrator can immediately unlock an account from **Administration → Users → Unlock** (`POST /api/iam/users/:id/status` with `{ status: 'active' }`).

---

## 4. Disaster Recovery & Super Admin Continuity

- **Best Practice:** Maintain at least **two** active Super Admin accounts (e.g., primary owner + break-glass custodian stored in an enterprise vault) so administrative continuity is never dependent on a single person.
- **Last-Super-Admin Safeguard:** SoVaEye refuses to disable, delete, or demote the sole remaining active Super Admin (`HTTP 409 IAM_LAST_SUPER_ADMIN_PROTECTED`).
- **Database Backup Recovery:** Because IAM tables live in the same SQLite WAL database, verified online backups created via **Administration → Backup & Recovery** (`backups.create` / `backups.restore`) capture users, roles, permissions, and bootstrap state atomically alongside assessments and integrations.
- **Legacy Auth Note:** Setting `SOVAEYE_OPERATOR_PASSCODE` no longer unlocks legacy single-operator login (`POST /api/infrastructure/auth/claim` and `/login` permanently return `HTTP 410 LEGACY_AUTH_DISABLED`). All access requires an Enterprise IAM user account.
