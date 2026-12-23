# SoVaEye Administration Guide

This guide describes day-to-day enterprise administration workflows in **SoVaEye**. All administrative workspaces are protected by server-enforced RBAC permissions.

---

## 1. Administration Navigation Map

The **Administration** workspace (`Administration` in the left navigation bar) organizes platform governance into 10 dedicated tabs with zero functional overlap with **Integrations**:

| Tab | Responsibility |
| :--- | :--- |
| **System Health** | Self-Health Check engine, component diagnostics, guided remediation playbooks, and unified **Security Posture** summary. |
| **System Operations** | Operational metrics, alert rules, reliability/circuit breakers, and **Performance & Capacity** telemetry (`p50`/`p95`/`p99` latency, event-loop lag, SQLite contention). |
| **Installation & Config** | Centralized readiness diagnostics, environment validation, SecretVault health, and deployment checklist. |
| **Users** | Create, edit, suspend, unlock, and issue one-time password reset tokens for enterprise user accounts. |
| **Roles & Permissions** | Inspect built-in roles and manage custom roles across all **83 fine-grained RBAC permissions**. |
| **Sessions** | Inspect active user sessions and revoke compromised or stale sessions immediately. |
| **AI Providers** | Configure encrypted AI provider credentials (OpenAI, Anthropic, Google Gemini, OpenRouter, Ollama) and test provider connectivity. |
| **Platform Config** | Configure operational defaults, assessment ceilings, and retention rules. |
| **Backup & Recovery** | Create online SQLite WAL backups, verify snapshot integrity, configure schedules/retention, manage off-site S3 replication, and execute transactional restores. |
| **Audit & Governance** | Inspect hash-chained audit logs, verify audit chain integrity, manage 50 continuous compliance controls, and review risk acceptance requests. |

---

## 2. User Lifecycle & RBAC Best Practices

1. **Enforce Least Privilege:** Reserve the `Super Admin` role for emergency break-glass and platform governance. Assign operational analysts, auditors, and read-only reviewers scoped roles.
2. **Account Lockout Recovery:** Accounts automatically lock temporarily after repeated failed sign-in attempts. Administrators with `users.manage` can inspect lock status and unlock verified users in **Administration → Users**.
3. **One-Time Password Resets:** Administrators never view plaintext user passwords. Issue a single-use reset token from **Administration → Users** and deliver it through an out-of-band corporate channel.
4. **Immediate Session Revocation:** Use **Administration → Sessions** to terminate active sessions immediately after offboarding or suspected credential compromise.

---

## 3. Backup, Retention & Disaster Recovery

SoVaEye uses online SQLite WAL backup APIs so backups complete without taking the platform offline:

1. **Local Online Backups:** Trigger on-demand snapshots or configure recurring schedules in **Administration → Backup & Recovery**. Every backup records a SHA-256 checksum, schema version, and integrity verification status.
2. **Off-Site S3 Replication:** When `SOVAEYE_BACKUP_REMOTE_ENABLED=true`, verified local backups can replicate to an HTTPS S3-compatible bucket. All uploads verify SHA-256 digests and respect bounded transfer size ceilings.
3. **Transactional Restore:** Before modifying the live database, SoVaEye runs preflight checks (checksum match, SQLite `PRAGMA integrity_check`, schema compatibility, IAM consistency, and SecretVault compatibility) and automatically captures a local pre-restore safety snapshot. Post-restore, external integrations do **not** automatically reconnect.

---

## 4. SecretVault Key Rotation

To rotate `SOVAEYE_PROVIDER_SECRET_KEY` without losing stored credentials:

1. Set `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` to the current 32-byte key.
2. Set `SOVAEYE_PROVIDER_SECRET_KEY` to a newly generated 32-byte key (`openssl rand -hex 32`).
3. Restart SoVaEye gracefully.
4. Re-encrypt stored secrets via the SecretVault rotation workflow and verify decryption in **Administration → Installation & Config**.
5. Remove `SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` once all records use the new key.

---

## 5. Self-Health Diagnostics & Performance Monitoring

- **System Health:** Run on-demand self-health checks to inspect database WAL health, disk capacity, worker heartbeats, SecretVault status, backup freshness, and security hardening controls. Each degraded check includes supporting evidence, likely root cause, operational impact, and safe remediation steps.
- **Performance & Capacity:** Track API `p50`/`p95`/`p99` latencies, throughput, `SQLITE_BUSY` frequency, event-loop lag, and RSS/heap usage. Stay within the single-node pilot capacity envelope documented in [Product Architecture](./architecture/PRODUCT_ARCHITECTURE.md).

---

## 6. Integrations Governance

Outbound integrations (**Slack Webhooks**, **Splunk HEC**, **Webhook Delivery Engine**, and **Python CLI & Source Explorer**) live exclusively in the **Integrations** workspace. All outbound webhook hosts remain fail-closed unless listed in `SOVAEYE_DELIVERY_ALLOWED_HOSTS` (or `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS` for Splunk ES).
