# Getting Started with SoVaEye

**SoVaEye** is an authorized, defensive enterprise cybersecurity assessment, infrastructure posture evaluation, and governance platform created and developed by **Mohammad Hossein Sokhanfar**.

> **Operational Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
> **Live External Vendor Validation:** `0/11` external vendor appliances validated against live environments.

---

## Prerequisites

- **Node.js:** `>= 22.0.0` (uses the built-in `node:sqlite`, `node:crypto`, and `node:https` modules)
- **npm:** `>= 10.0.0`
- **Operating System:** Linux (recommended for pilot hosting) or macOS with POSIX file-permission support (`0700` / `0600`)
- **Resources (Pilot Baseline):** 2+ vCPU, 2–4 GB RAM, 10+ GB local SSD storage for SQLite WAL database and online backup snapshots

---

## Quick Start (Local Development or Evaluation)

1. **Install dependencies:**
   ```bash
   npm install
   ```

2. **Create a local environment file:**
   ```bash
   cp .env.example .env
   ```
   Optional: generate a 256-bit SecretVault encryption key if you plan to store encrypted AI provider or integration credentials:
   ```bash
   openssl rand -hex 32
   ```
   Set `SOVAEYE_PROVIDER_SECRET_KEY=<generated-64-hex-value>` in `.env`.

3. **Start SoVaEye:**
   ```bash
   npm run dev
   ```
   The server listens on `http://localhost:3000` by default.

4. **Complete First-Run Super Admin Onboarding:**
   - Open `http://localhost:3000` in your browser.
   - On a fresh database, SoVaEye launches the **First-Run Setup Wizard**.
   - Create the initial **Super Admin** account with a strong password (minimum 12 characters with uppercase, lowercase, numeric, and special symbol requirements).
   - Sign in immediately with your newly created Super Admin credentials.

   > For unattended or `NODE_ENV=production` deployments, see [Installation Guide](./INSTALLATION.md) for `SOVAEYE_BOOTSTRAP_TOKEN` and CLI bootstrap instructions.

---

## First 15 Minutes After Sign-In

1. **Inspect Installation & Configuration Readiness:**
   Navigate to **Administration → Installation & Config** to confirm SecretVault key status, database WAL mode, backup directory confinement, and host allowlists.
2. **Run a Self-Health Check:**
   Navigate to **Administration → System Health → Overview** and click **Run Self-Health Check** to verify runtime subsystems, worker heartbeats, and security posture.
3. **Explore Offline Simulation Safely:**
   Open **Simulation Lab** to execute strictly offline, synthetic-fixture infrastructure assessments without connecting to any live network appliance.
4. **Configure Additional Users & Least-Privilege Roles:**
   Open **Administration → Users** and **Administration → Roles & Permissions** to invite analysts, auditors, or read-only stakeholders using SoVaEye's 83 fine-grained RBAC permissions.
5. **Create Your First Verified Local Backup:**
   Open **Administration → Backup & Recovery** and create an online SQLite backup snapshot before running live authorized assessments.

---

## Next Steps

- [Installation Guide](./INSTALLATION.md) — Production-style single-node deployment, TLS reverse proxy, and systemd setup
- [Configuration Reference](./CONFIGURATION.md) — Complete environment variable and SecretVault reference
- [User Guide](./USER_GUIDE.md) — Running Web/API assessments, managing findings, and exporting executive reports
- [Administration Guide](./ADMINISTRATION_GUIDE.md) — RBAC, backups, disaster recovery, self-health, and compliance governance
