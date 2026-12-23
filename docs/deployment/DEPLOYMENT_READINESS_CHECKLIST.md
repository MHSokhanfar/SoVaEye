# SoVaEye Enterprise — Deployment Readiness Checklist

Use this checklist before promoting a SoVaEye Enterprise deployment into pilot or operational service.

---

## 1. Classification Gate

Verify via **Administration → Installation & Config** or `GET /api/admin/installation/readiness`:

| Classification | Meaning | Go-Live Gate |
|---|---|---|
| `blocked` | One or more blocking errors (DB unavailable/corrupt, incomplete Stage 9F setup, invalid config/SecretVault key, unwritable directory, or `< 100 MiB` free disk). | **Do Not Proceed** |
| `installation_ready` | Core installation prerequisites passed; baseline operational controls still pending. | **Pilot Setup Only** |
| `ready_with_warnings` | Core installation passed with non-blocking hardening warnings (e.g., no verified backup yet, non-HTTPS `APP_URL`, `< 512 MiB` free disk, or `NODE_ENV != production`). | **Review Warnings Before Pilot** |
| `operationally_ready` | Zero blocking errors, zero warnings, SQLite WAL + integrity verified, SecretVault key valid, verified local backup present, and background workers running. | **Ready for Enterprise Pilot** |

> **Honest Scope Reminder:** Achieving `operationally_ready` verifies local platform installation and operational readiness. Live external vendor adapter verification remains **`0/11`** (Splunk ES live tenant validation pending), and SoVaEye remains classified as **Enterprise Pilot-Ready**.

---

## 2. Core Installation Prerequisites (Blocking)

- [ ] **Runtime & Build:** Node.js `>= 22.5.0` (built-in `node:sqlite`) running `npm run build` output cleanly with `NODE_ENV=production`.
- [ ] **Database Accessibility & Integrity:** SQLite opens cleanly in **WAL mode**, migrations applied to **Schema v15**, and `PRAGMA quick_check` returns `ok`.
- [ ] **Directory Permissions:** Dedicated service account has read/write permissions on `SOVAEYE_DB_PATH` parent directory, `SOVAEYE_BACKUP_DIR`, restore staging parent, and OS temp directory.
- [ ] **Disk Capacity:** Volume holding data and backups has `>= 512 MiB` free space (hard block below `100 MiB`).
- [ ] **First-Run Setup & IAM:** Stage 9F First-Run Setup Wizard completed with an active, custom-named Super Admin account; `76` IAM permissions seeded.
- [ ] **Zero Blocking Configuration Errors:** `POST /api/admin/installation/validate` reports `blockingErrorsCount: 0`.

---

## 3. Security & SecretVault Controls

- [ ] **Fail-Closed Auth:** `SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS=true` and `SOVAEYE_ENABLE_SOURCE_BROWSER=false`.
- [ ] **TLS & Reverse Proxy:** `APP_URL` uses `https://`, `SOVAEYE_TRUST_PROXY` matches proxy hop count, and TLS terminates at an enterprise reverse proxy.
- [ ] **SecretVault Master Key:** `SOVAEYE_PROVIDER_SECRET_KEY` set to a valid 32-byte key (`64` hex chars or `44`-char base64) and escrowed securely outside the SQLite backup directory.
- [ ] **Bootstrap Cleanup:** `SOVAEYE_BOOTSTRAP_TOKEN` removed from host environment after Stage 9F setup completion.
- [ ] **Audit Integrity:** `GET /api/audit-events/integrity` reports an unbroken hash chain (`valid: true`).

---

## 4. Backup & Disaster Recovery Baseline

- [ ] **Baseline Local Backup:** At least one local backup created and verified (`SHA-256` + SQLite integrity check) in **Administration → Backup & Recovery**.
- [ ] **Retention & Schedule:** Local retention policy reviewed and automated daily/weekly backup schedule configured (Stage 9B).
- [ ] **Off-Site Replication (Optional):** If using S3-compatible off-site storage, configure endpoint, bucket, CA bundle (if private PKI), SSRF allowlist, and run explicit **Test Connectivity** to reach `operational` stage.
- [ ] **Key Escrow Confirmed:** Operators confirmed where `SOVAEYE_PROVIDER_SECRET_KEY` is backed up independently of SQLite backup files.

---

## 5. Optional External Integrations (Explicit Operator Verification)

External integrations are **not** contacted automatically on startup. Verify each configured integration explicitly:

- [ ] **AI Providers:** Configured in **Administration → AI Providers** and explicitly tested (`ai_providers.manage`).
- [ ] **Slack Webhooks:** Configured in **Integrations & CLI → Slack** and explicitly tested (`integrations.manage`).
- [ ] **Webhook Delivery Engine:** Worker running with explicit `SOVAEYE_DELIVERY_ALLOWED_HOSTS` allowlist and zero unresolved dead-letter items.
- [ ] **Splunk HEC:** Configured in **Integrations & CLI → Splunk HEC** with TLS CA bundle (if internal PKI) and explicitly tested (`splunk.manage`).
- [ ] **Splunk ES REST (Read-Only):** Configured in **Integrations & CLI → Splunk ES** only when onboarding a tenant; explicitly tested (`splunk_es.manage`).
- [ ] **S3-Compatible Backup Storage:** Configured in **Administration → Backup & Recovery** and explicitly tested (`backups.restore` or `system.operations.manage`).
