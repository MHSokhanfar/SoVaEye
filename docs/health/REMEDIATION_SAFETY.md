# Stage 9J — Guided Remediation Safety Model

Stage 9J enforces an **advisory-first, zero-surprise remediation model**. No health check run ever modifies operational state automatically. Every automated remediation action is strictly allowlisted, precondition-checked, explicitly administrator-approved, immutably audited, and verified afterward.

---

## 1. Core Safety Invariants

1. **Advisory Default:** Health checks only inspect and report. Findings default to advisory guidance (`mode: 'advisory'`).
2. **Strict Allowlist Only:** Only the 6 predefined, code-reviewed actions in `src/ops/health/remediationCatalog.ts` can be executed through `/api/admin/health/remediation/execute`. Unknown or non-allowlisted action IDs are rejected with HTTP `400` and recorded as `rejected` in the audit trail.
3. **Explicit Administrator Approval:** Every execution requires:
   - Authenticated session with `health.remediation.execute` RBAC permission (granted only to `super_admin` and `admin` by default).
   - Valid CSRF token (`X-CSRF-Token`) and same-origin verification for cookie sessions.
   - Explicit `approved: true` boolean confirmation and a non-empty `approvalNote` (`>= 4` characters).
4. **Precondition Validation Before Execution:** Every action evaluates deterministic preconditions first (e.g., verifying no database restore is in progress, verifying a target circuit breaker is actually `open` or `half_open`, verifying the database is open and writable). If any precondition fails, execution aborts safely with status `precondition_failed`.
5. **Post-Action Verification:** After execution completes, `SelfHealthService` automatically re-runs the associated read-only health check (`verificationCheckId`) to capture the post-action state (`healthy`, `degraded`, etc.) and updates linked findings to `remediated` only when verification confirms `healthy`. Operators can also trigger manual re-verification via `POST /api/admin/health/remediation/:executionId/verify`.
6. **Immutable SHA-256 Audit Trail:** Every remediation rejection, precondition failure, execution, and re-verification is written to the Stage 9D hash-chained `AuditLogService` (`health.remediation.executed`, `health.remediation.rejected`, `health.remediation.verified`).

---

## 2. Strictly Allowlisted Remediation Catalog (6 Actions)

| Action ID | Risk Level | Reversible | Preconditions Verified | Operational Effect | Verification Check |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `reconcile_stale_webhook_leases` | `low` | Yes | DB open; no active restore; stale processing leases detected or safe to scan | Reclaims expired webhook delivery leases so queued deliveries resume without duplicating completed records. | `workers.webhook_delivery` |
| `run_safe_state_reconciliation` | `low` | Yes | DB open; no active restore | Runs Stage 9H `StateReconciliationService` to reconcile orphaned assessment/simulation/compliance-run states safely. | `db.backup_restore_metadata` |
| `reset_open_circuit_breaker` | `medium` | Yes | Valid `integrationKey` in `VALID_ISOLATED_INTEGRATION_KEYS`; breaker currently `open` or `half_open` | Resets the selected integration circuit breaker to `closed` so outbound traffic can resume after upstream recovery. | `workers.circuit_breaker_posture` |
| `create_verified_baseline_backup` | `low` | Yes | DB open; no active restore; writable backup directory | Creates a fresh online SQLite backup (`createDatabaseBackup`) and immediately verifies its SHA-256 checksum and integrity (`verifyDatabaseBackup`). | `backup.policy_and_freshness` |
| `run_wal_passive_checkpoint` | `low` | Yes | DB open in WAL mode; no active restore | Executes non-blocking `PRAGMA wal_checkpoint(PASSIVE)` to flush WAL frames safely without blocking concurrent readers. | `db.wal_locks_and_storage` |
| `restart_stopped_delivery_worker` | `medium` | Yes | Runtime not shutting down; no active restore; delivery worker currently stopped | Restarts the stopped webhook delivery background loop via `WebhookDeliveryEngine.start()`. | `workers.webhook_delivery` |

---

## 3. Permanently Prohibited Actions

By design, Stage 9J **never** exposes or permits any of the following operations:

- Arbitrary OS shell command execution (`exec`, `spawn`, scripts, package installs).
- Silent or automated SQLite corruption repair (`DROP TABLE`, `DELETE`, `REINDEX`, `.recover`, or file replacement).
- Automatic database restore or backup deletion.
- Modification of IAM users, roles, permissions, sessions, or Super Admin credentials.
- Rotation, generation, or exposure of `SecretVault` master keys or plaintext credentials.
- Modification of Splunk ES security gates, SSRF allowlists, TLS verification settings, or CSRF/CORS rules.
- Automatic outbound traffic to unconfigured or disabled third-party vendors or AI providers.

---

## 4. Rollback & Recovery Expectations

- Because every allowlisted action is non-destructive and bounded, rollback is either unnecessary (e.g., passive WAL checkpoint, baseline backup creation) or immediate via existing controls (e.g., circuit breakers automatically re-open if upstream failures persist; delivery worker can be cleanly stopped on runtime shutdown).
- For any critical issue outside the 6 allowlisted actions (such as SQLite corruption, missing `SOVAEYE_SECRETS_MASTER_KEY`, or audit hash-chain mismatch), Stage 9J provides **advisory-only** guidance directing operators to the appropriate runbook (`docs/operations/DATABASE_FAILURE_HANDLING.md`, `docs/operations/DISASTER_RECOVERY.md`, or `docs/governance/ENTERPRISE_AUDIT_TRAIL.md`).
