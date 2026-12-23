# Database & Migration Architecture

SoVaEye persists operational state using Node.js 22's built-in `node:sqlite` (`DatabaseSync`) in **Write-Ahead Logging (`WAL`)** mode (`src/ops/database.ts`).

---

## SQLite Configuration & Guardrails

- **Pragmas:** `journal_mode = WAL`, `foreign_keys = ON`, `synchronous = NORMAL`, `busy_timeout = 5000`.
- **Filesystem Security:** Database directory created with mode `0700`; database files, backups, and restored targets enforced at owner-only `0600` POSIX permissions.
- **Reliability Monitoring:** `DatabaseReliabilityMonitor` tracks busy retries, lock contention, and slow queries (`> 500 ms`) feeding directly into Self-Health diagnostics and Performance telemetry.
- **Startup Integrity Check:** Executes `PRAGMA quick_check` / integrity verification before accepting traffic.

---

## Schema Migration Strategy (v1 → v18)

Migrations are defined as an ordered, immutable array (`MIGRATIONS`) inside `src/ops/database.ts` and tracked in `schema_migrations`:

| Version Range | Domain Introduced |
| :--- | :--- |
| `v1` – `v3` | Core assessments, audit log with SHA-256 hash chain + append-only triggers, connection profiles, credentials |
| `v4` – `v8` | Enterprise simulation runs, AI providers + `SecretVault` storage, durable webhook delivery queue, Slack & Splunk HEC/ES integrations |
| `v9` – `v11` | Multi-user IAM (`iam_users`, `iam_roles`, `iam_permissions`, `iam_sessions`), 83 permissions, 7 system roles, first-run setup state |
| `v12` – `v15` | Automated backup schedules, off-site S3 replication, operational metrics/alerts, compliance controls, drift & risk acceptance |
| `v16` – `v17` | Performance indexes, Self-Health check runs, diagnostic findings, and allowlisted remediation execution ledger |
| `v18` | `finding_triage_states` table for persistent finding triage workflow (`open`, `in_review`, `remediated`, `accepted_risk`, `false_positive`) |

### Contributor Migration Rules
1. Every migration MUST be strictly additive (`CREATE TABLE IF NOT EXISTS`, `ALTER TABLE ... ADD COLUMN`, `INSERT OR IGNORE` / `ON CONFLICT`).
2. Never mutate or delete previously released migrations.
3. Never drop or weaken the `BEFORE UPDATE` / `BEFORE DELETE` append-only triggers on `audit_events`.
4. Always add unit tests verifying upgrade from prior schema state and post-migration `auditLog.verifyIntegrity().valid === true`.
