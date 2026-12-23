# SoVaEye Enterprise — Security Operations Runbook

> **Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`

---

## 1. Routine Security Verification Cadence

| Cadence | Task | Interface / Command |
|---|---|---|
| **Daily / Automated** | Run Stage 9J Self-Health Check & monitor Stage 9C operational alerts (including audit integrity, backup freshness, SecretVault status, worker heartbeats). | **Administration → System Health** (`/api/admin/health/runs`) |
| **Weekly** | Inspect **Administration → System Health → Security Posture** (`/api/admin/health/security-posture`) to verify runtime controls (`0600` DB permissions, audit chain valid, SecretVault configured, proxy/origin policy). | **Administration → System Health → Security Posture** |
| **Weekly** | Execute full cryptographic audit-chain verification (`allowCached: false`) and export signed/archived audit logs to external SIEM or WORM storage. | **Administration → Audit & Governance → Verify Integrity** (`POST /api/audit-events/verify`) |
| **Monthly** | Review active IAM users, roles, and sessions; disable dormant accounts; run `bun audit` against `bun.lock` and apply dependency security patches. | **Administration → Access Control** + `bun audit` |
| **Quarterly** | Perform SecretVault master key rotation (`SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS` workflow) and run an isolated restore drill from verified off-site backups. | See `docs/security/SECURITY_HARDENING_GUIDE.md` |

---

## 2. Incident Response Playbooks

### 2.1 Suspected Account or Session Compromise
1. Navigate to **Administration → Access Control → Sessions** (or call `POST /api/iam/users/:id/sessions/revoke-all`) to immediately revoke all active sessions for the affected user.
2. Disable the account (`POST /api/iam/users/:id/status` with `{"status":"disabled"}`) or trigger an administrative password reset (`POST /api/iam/users/:id/reset-password`, which revokes active sessions and enforces password change on next login).
3. Query `GET /api/audit-events?actorId=<username>` to inspect all actions performed during the window of exposure.
4. Run full audit integrity verification (`allowCached: false`) to confirm no audit tampering occurred.

### 2.2 Audit Chain Integrity Anomaly
1. Immediately treat any `valid: false` result from `verifyIntegrity({ allowCached: false })` as a high-severity host compromise indicator.
2. Preserve a forensic copy of `sovaeye.sqlite`, `sovaeye.sqlite-wal`, and `sovaeye.sqlite-shm` before taking recovery actions.
3. Compare against the most recent verified off-site backup manifest SHA-256 and external Splunk/SIEM audit trail.
4. Rotate `SOVAEYE_PROVIDER_SECRET_KEY` and all integration tokens (AI providers, Slack, Splunk HEC/ES, S3 credentials) after host containment.

### 2.3 Suspected Integration Secret Exposure
1. Revoke the exposed credential at the upstream provider (AI vendor, Slack workspace, Splunk HEC/ES, S3 IAM).
2. Update the integration record in SoVaEye with the newly issued secret (encrypted immediately via AES-256-GCM SecretVault).
3. If `SOVAEYE_PROVIDER_SECRET_KEY` itself may have been exposed, execute the full key-rotation procedure and re-encrypt all stored integration secrets.

### 2.4 Backup Restore & Recovery Integrity
1. Always verify the backup artifact (`POST /api/ops/backups/:fileName/verify`) before executing a restore.
2. Remember that restore freezes API traffic (`503 RESTORE_IN_PROGRESS`), takes an automatic pre-restore safety snapshot, validates SQLite `PRAGMA integrity_check` + SecretVault key compatibility, and rolls back automatically on failure.
