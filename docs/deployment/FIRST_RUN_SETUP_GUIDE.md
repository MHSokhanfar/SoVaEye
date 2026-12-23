# SoVaEye Enterprise — First-Run Setup Guide

This guide describes the initial installation and first-run setup workflow for a freshly deployed SoVaEye Enterprise instance.

## Overview

When SoVaEye Enterprise starts against a fresh SQLite database with no provisioned IAM users and an incomplete `system_setup_state` record, the server automatically activates **First-Run Setup Mode** and presents the 5-step **First-Run Setup Wizard** in the browser.

First-run setup is designed to be:

* **Administrator-chosen:** The deploying administrator chooses their own Super Admin username and password. No username or password is ever hardcoded or pre-filled.
* **Authoritative and persistent:** Setup completion is recorded transactionally in SQLite (`system_setup_state` and `iam_bootstrap_state`, schema v15) with database-level immutability triggers preventing accidental reversion.
* **One-time:** Once the initial Super Admin account is created, the setup wizard and public bootstrap endpoints are permanently closed and return HTTP `409 Conflict` (`IAM_ALREADY_BOOTSTRAPPED`).
* **Backward compatible:** Upgrading an already initialized SoVaEye instance automatically reconciles `system_setup_state` to `completed` without modifying existing users, usernames, password hashes, roles, permissions, or active sessions.

## Prerequisites

1. **Runtime Environment:** Node.js `>= 22.5.0` (built-in `node:sqlite`) and a built application (`npm ci && npm run build`).
2. **Environment Configuration:** Prepare a protected environment file (for example, `chmod 0600 /etc/sovaeye/sovaeye.env`) containing required runtime variables from `.env.example`, including:
   * `SOVAEYE_SECRETVAULT_KEY` (required in production for encrypted credential storage)
   * `SOVAEYE_BOOTSTRAP_TOKEN` (required in `NODE_ENV=production` when completing setup through the browser wizard; must be at least 16 characters and removed from the environment after setup completes)
   * `SOVAEYE_ALLOWED_ORIGINS` (recommended behind a TLS-terminating reverse proxy to enforce strict `Origin` validation)
3. **Network Protection:** During initial installation, restrict access to the SoVaEye service to authorized administrative networks or localhost until the Super Admin account has been created.

## Step-by-Step Browser Setup Wizard

Launch SoVaEye (`node --env-file=/path/to/protected-sovaeye.env server.ts`) and open the application URL in a browser.

### Step 1 — Welcome & Prerequisites
* Confirms that this is a clean first-run instance with no pre-configured default credentials.
* Summarizes the single-use setup flow and displays whether a server `SOVAEYE_BOOTSTRAP_TOKEN` is required for your environment.
* Click **Begin Initial Setup** to proceed.

### Step 2 — Super Admin Account Configuration
Configure the initial Super Admin identity:
* **Super Admin Username (Required):** Choose a custom organization-aligned username (for example, `secops.lead` or `platform.owner`). Must be 3–64 characters, start with a letter or number, use letters, numbers, dots (`.`), underscores (`_`), or hyphens (`-`), and avoid reserved system/route identifiers (such as `root`, `system`, `api`, `auth`, `setup`, `bootstrap`).
* **Display Name (Optional):** Human-readable name displayed in the console and audit records. Defaults to the normalized username if omitted.
* **Email Address (Optional):** Optional enterprise contact email address.
* **Password & Confirm Password (Required):** Must meet the enforced server password policy:
  * 12–128 characters
  * At least one uppercase letter (`A–Z`)
  * At least one lowercase letter (`a–z`)
  * At least one numeric digit (`0–9`)
  * At least one special symbol (`!@#$%...`)
  * Must not contain the username or commonly breached patterns
  * Use the **Show/Hide** visibility toggles to verify entry safely.
* **Server Bootstrap Token (When Required):** Enter the one-time `SOVAEYE_BOOTSTRAP_TOKEN` configured on the server.
* **Fixed Role Notice:** The initial account is always provisioned with the system **Super Admin** role (`super_admin`) on the server. Role escalation or role selection is not exposed to the client.

### Step 3 — Security Validation
* Calls `POST /api/auth/bootstrap/validate` to validate username format/availability, password policy, confirmation match, email format, and bootstrap token configuration on the server without creating the account or logging sensitive fields.
* If any check fails, return to Step 2 with **Edit Account Details** to correct the highlighted issue.

### Step 4 — Review & Create
* Displays a sanitized confirmation summary of the account identity (`username`, `displayName`, `email`, fixed `Super Admin` role, `salted scrypt-v1` hashing). Password and bootstrap token values are never displayed.
* Review the details, check the explicit provisioning confirmation checkbox, and click **Create Super Admin Account**.
* The server executes an atomic SQLite transaction (`BEGIN IMMEDIATE`) that creates the user, assigns `super_admin`, sets `iam_bootstrap_state.bootstrapped = 1`, locks `system_setup_state.setup_status = 'completed'`, records a sanitized `iam.bootstrap.completed` audit event, and issues an `HttpOnly` session cookie.

### Step 5 — Setup Complete
* Confirms that initial setup is permanently locked and no credentials are displayed on screen.
* Choose **Continue to SoVaEye** to enter the authenticated platform immediately as your new Super Admin, or **Sign Out & Go to Login** to test standard sign-in directly.
* Subsequent browser reloads and server restarts will always open the standard Login screen (or resume an active session) and will never return to First-Run Setup.

## Post-Setup Checklist

1. **Remove `SOVAEYE_BOOTSTRAP_TOKEN`** from your environment file or systemd unit and restart SoVaEye cleanly so the bootstrap secret does not linger in process memory.
2. **Record the Super Admin credentials** in your organization's enterprise password manager / PAM vault.
3. **Provision named operator accounts** under **Administration → IAM** with least-privilege roles (`Security Admin`, `Compliance Officer`, `Integration Operator`, `SOC Analyst`, `Auditor`) instead of sharing the Super Admin account.
4. **Verify Backup & Recovery** settings under **Administration → Backup & Recovery** and store the `SOVAEYE_SECRETVAULT_KEY` backup securely off-host.
