# SoVaEye Enterprise — Disaster Recovery & Fault-Injection Testing Guide

This guide documents how to validate backup integrity, restore rollback safety, off-site replication recovery, and reliability fault tolerance in SoVaEye Enterprise.

---

## 1. Pre-Restore & DR Safety Guarantees

SoVaEye's Backup & Restore architecture (Stages 9A, 9B, and 9H) enforces the following invariants:
- **Partial artifact isolation:** Incomplete/interrupted backup files are never accepted as valid restore sources.
- **Manifest & SHA-256 verification:** Every local and off-site restore verifies backup manifest structure and SHA-256 file checksums before touching live data.
- **SecretVault key validation:** If encrypted credentials or vault material require the `SecretVault` master key and the key is unavailable or mismatched, restore aborts cleanly before replacing the live database.
- **Automatic rollback snapshot:** Before replacing the active SQLite database, the Restore Coordinator creates a pre-restore rollback snapshot. If an error occurs mid-restore, the coordinator restores the rollback snapshot and records the rollback outcome in `.restore-history.json`.
- **Single-flight restore locking:** Concurrent restore attempts are rejected while a restore is in progress, and `/api/ready` reports `restoreInProgress: true` (HTTP `503`).

---

## 2. Routine Operator DR Drill Procedure (Non-Production / Staging)

1. **Create & Verify a Fresh Local Backup:**
   - Navigate to **Administration → Backup & Recovery** and create a manual backup (or verify the latest scheduled backup).
   - Confirm `verified: true`, valid SHA-256 checksum, and Schema v15.
2. **Verify Off-Site Replication (When Configured):**
   - Trigger or inspect S3-compatible replication in **Backup & Recovery → Off-Site DR**.
   - Confirm remote object metadata and SHA-256 hash match the local manifest.
3. **Execute a Controlled Restore Drill (Staging Environment):**
   - Confirm `SecretVault` key availability (`SOVAEYE_VAULT_KEY` / configured key file).
   - Initiate restore from the verified backup.
   - Verify restore history records completion duration and `status: completed`.
4. **Post-Restore Verification Checklist:**
   - `GET /api/health` returns `200 OK` and `GET /api/ready` returns `200` (`ready: true`).
   - Open **Administration → System Operations → Reliability & Resilience**:
     - `database.integrityStatus === 'ok'` and `schemaVersion === 15`.
     - `consistency.auditChainValid === true` across all restored audit events.
     - All 9 workflows report `consistent` (or run **Run Safe Reconciliation** to reconcile any pre-backup in-flight states).
   - Confirm Super Admin authentication, RBAC roles (76 permissions), AI provider configurations, and compliance snapshots are intact.

---

## 3. Automated Deterministic Fault-Injection Verification (Test-Only)

Production builds **never** expose fault-injection API endpoints. Automated fault-injection tests run exclusively in the test harness (`src/ops/reliability/faultInjection.testHelper.ts` and `src/ops/stage9h.reliability.test.ts`).

### Running the Stage 9H Reliability & Fault-Injection Suite
```bash
npx --yes tsx --test src/ops/stage9h.reliability.test.ts
```

### Fault Categories Covered Deterministically
- **Lifecycle & Shutdown:** Startup/shutdown sequence, bounded drain summary, duplicate start prevention, partial-init safety.
- **Background Workers:** Stale processing lease expiration (`recoverStaleProcessingLeases`), bounded retries with jitter, dead-letter escalation without infinite loops or silent event loss.
- **SQLite Failures:** Transient `SQLITE_BUSY` / `SQLITE_LOCKED` retry recovery & exhaustion, interrupted transaction rollback, `SQLITE_FULL` / `SQLITE_READONLY` / `SQLITE_CORRUPT` classification without DB deletion, WAL durability.
- **Backup & Restore / Off-Site DR:** Partial backup exclusion, invalid manifest rejection, SHA-256 checksum mismatch rejection, remote S3 object unavailable & read-back hash mismatch, interrupted replication recovery, restore rollback on mid-restore failure, missing `SecretVault` key blocking restore.
- **Integration Isolation:** Circuit breaker `closed -> open -> half_open -> closed`, retry-storm suppression across timeout / `ECONNRESET` / HTTP 429 / HTTP 500, error sanitization, zero automatic retry of Splunk ES mutations, all 4 Splunk ES activation gates preserved.
- **Reconciliation & Security:** 9-workflow reconciliation, immutable audit hash-chain integrity, RBAC 401/403 enforcement, `Cache-Control: no-store`, and verification that zero fault-injection endpoints exist on the Express app.

---

## 4. Validation Classification Reminder

All automated fault-injection and DR tests run locally with deterministic mocks and local filesystem/SQLite storage. Real external vendor validation remains **`0/11`** until verified against customer-owned production/staging endpoints (Slack, Splunk HEC, Splunk ES, S3-compatible object storage, and AI providers).
