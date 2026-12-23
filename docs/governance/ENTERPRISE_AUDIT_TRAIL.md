# SoVaEye Enterprise Governance Audit Trail

## 1. Architecture Overview

SoVaEye maintains a unified, append-only, tamper-evident governance audit log persisted in SQLite (`audit_events`, schema v13). All security-sensitive domains—authentication, RBAC authorization denials, IAM administration, assessments, simulations, integration configuration, Splunk ES mutations, backup/restore/replication, operational alerting, compliance evaluations, and risk acceptance workflows—write through the single authoritative `AuditLogService` (`src/ops/auditLog.ts`).

No HTTP endpoint or service method exposes `UPDATE` or `DELETE` operations against historical audit events.

## 2. Cryptographic Hash Chain & Immutability

Every record inserted into `audit_events` receives:

- **`sequence_number`**: Strictly monotonic positive integer assigned inside an exclusive SQLite write transaction (`BEGIN IMMEDIATE`).
- **`prev_hash`**: The `record_hash` of sequence `N - 1`, or the canonical genesis anchor (`0000...0000`, 64 hex zeros) for sequence `1`.
- **`record_hash`**: SHA-256 hex digest computed over a canonical JSON payload (`src/ops/auditIntegrity.ts`) binding `sequenceNumber`, `eventId`, `timestampUtc`, `actorId`, `action`, `operationCategory`, `targetResource`, `targetType`, `targetId`, `outcome`, `authorizationDecision`, `sourceComponent`, `correlationId`, `beforeStateJson`, `afterStateJson`, `metadataJson`, and `prevHash`.

Database-level SQLite triggers enforce append-only semantics:

- `trg_audit_events_no_update`: Aborts any `UPDATE` on `audit_events`.
- `trg_audit_events_no_delete`: Aborts any `DELETE` on `audit_events`.

### Upgrade from Schema v12 to v13

During Migration v13 (`v13_enterprise_governance_compliance`), existing pre-v13 `audit_events` rows are atomically backfilled inside the migration transaction in physical insertion order (`rowid ASC`), chained sequentially from the genesis hash, indexed, and immediately sealed with the append-only triggers.

## 3. Fail-Closed Critical Persistence

Critical governance operations (RBAC changes, compliance evaluations, manual evidence attestations, compliance report exports, audit exports, and risk acceptance workflow transitions) invoke `auditLog.recordCritical()`.

If SQLite is unavailable or audit persistence fails, `AuditPersistenceError` is raised **before** committing the state transition, preventing unaudited governance mutations.

## 4. Secret Redaction Guarantee

Before hashing or persistence, `AuditLogService` scrubs all secret patterns (API keys, Bearer tokens, Splunk tokens, AWS/cloud secrets, private keys, password fields) across `targetResource`, `beforeState`, `afterState`, and `metadata` using `redactSecretsInObject` and `redactSecretsDeep`.

## 5. Integrity Verification API & Anomaly Detection

Authorized users holding the `audit.verify` permission can run full-chain verification via:

```http
GET /api/audit-events/integrity
```

`AuditLogService.verifyIntegrity()` scans all rows in physical insertion order (`rowid ASC`) and flags:

| Anomaly Kind | Severity | Condition Detected |
| --- | --- | --- |
| `invalid_genesis` | Critical | Sequence 1 does not reference the genesis `prev_hash`. |
| `sequence_gap` | Critical | Missing or deleted sequence numbers between adjacent records. |
| `reordered_sequence` | Critical | Out-of-order `sequence_number` relative to physical row order. |
| `missing_hash` | Critical | Missing or non-64-hex SHA-256 `record_hash`. |
| `broken_prev_hash` | Critical | Record `prev_hash` does not match the prior record's `record_hash`. |
| `hash_mismatch` | Critical | Recomputed SHA-256 digest differs from stored `record_hash` (tampered payload). |
| `timestamp_regression` | Warning | Record timestamp regresses by more than 5 minutes relative to prior row. |

## 6. Explicit Local SQLite Threat-Model Limitations

> **Important Security Boundary:** Tamper-evident SHA-256 hash chaining and SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers reliably detect in-band tampering, row deletion, and reordering through the application or accidental database edits. However, **local SQLite storage cannot protect against an attacker with unrestricted root or filesystem write access to the SoVaEye host**, who could drop triggers and recompute an entire replacement hash chain offline.
>
> For regulatory non-repudiation and strong external immutability, continuously forward SoVaEye audit events to an external WORM storage tier or immutable SIEM destination (e.g., Splunk HEC with index-level immutability) and archive periodic chain head hashes off-host.

## 7. Querying & Exporting

- **Query:** `GET /api/audit-events` (`audit.view`) — bounded pagination (`limit <= 500`), filterable by `action`, `actionPrefix`, `operationCategory`, `actorId`, `targetResource`, `outcome`, `correlationId`, `fromUtc`, and `toUtc`.
- **Export:** `GET /api/audit-events/export?format=json|csv` (`audit.export`) — bounded to 2,000 rows per export, CSV formula-injection neutralized (`=`, `+`, `-`, `@` prefixed), and audited via `audit.exported`.
