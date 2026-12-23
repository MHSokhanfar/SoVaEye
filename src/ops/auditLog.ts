import { randomUUID } from 'node:crypto';
import type { OperationalDatabase } from './database';
import {
  redactSecretsInObject,
  redactSecretString,
} from '../infrastructure/credentialManager';
import {
  redactSecretsDeep,
  redactSecretsInString,
} from '../scanners/modules/specSafety';
import {
  AUDIT_GENESIS_PREV_HASH,
  canonicalJsonStringify,
  computeAuditRecordHash,
  deriveAuthorizationDecision,
  deriveOperationCategory,
  deriveTargetTypeAndId,
  type AuditAuthorizationDecision,
  type AuditOperationCategory,
} from './auditIntegrity';

export type AuditOutcome =
  | 'success'
  | 'failure'
  | 'denied'
  | 'cancelled'
  | 'timed_out';

export type { AuditAuthorizationDecision, AuditOperationCategory };

export class AuditPersistenceError extends Error {
  readonly code = 'AUDIT_PERSISTENCE_FAILED';
  readonly statusCode = 500;
  constructor(message: string) {
    super(message);
    this.name = 'AuditPersistenceError';
  }
}

export interface AuditEventRecord {
  readonly sequenceNumber: number;
  readonly eventId: string;
  readonly timestampUtc: string;
  readonly actorId: string;
  readonly action: string;
  readonly operationCategory: AuditOperationCategory;
  readonly targetResource: string;
  readonly targetType: string;
  readonly targetId: string;
  readonly outcome: AuditOutcome;
  readonly authorizationDecision: AuditAuthorizationDecision;
  readonly sourceComponent: string;
  readonly correlationId: string;
  readonly beforeState: Record<string, unknown> | null;
  readonly afterState: Record<string, unknown> | null;
  readonly metadata: Record<string, unknown>;
  readonly prevHash: string;
  readonly recordHash: string;
}

export interface RecordAuditEventInput {
  readonly actorId?: string | null;
  readonly action: string;
  readonly operationCategory?: AuditOperationCategory;
  readonly targetResource: string;
  readonly targetType?: string;
  readonly targetId?: string;
  readonly outcome: AuditOutcome;
  readonly authorizationDecision?: AuditAuthorizationDecision;
  readonly sourceComponent?: string;
  readonly correlationId?: string | null;
  readonly beforeState?: Record<string, unknown> | null;
  readonly afterState?: Record<string, unknown> | null;
  readonly metadata?: Record<string, unknown>;
  /**
   * When true, any failure to persist the audit record throws AuditPersistenceError
   * (fail-closed) rather than silently returning an unpersisted record.
   */
  readonly critical?: boolean;
}

export interface AuditQueryOptions {
  readonly action?: string;
  readonly actionPrefix?: string;
  readonly operationCategory?: AuditOperationCategory;
  readonly authorizationDecision?: AuditAuthorizationDecision;
  readonly sourceComponent?: string;
  readonly actorId?: string;
  readonly targetResource?: string;
  readonly fromUtc?: string;
  readonly toUtc?: string;
  readonly outcome?: AuditOutcome;
  readonly correlationId?: string;
  readonly limit?: number;
  readonly offset?: number;
}

export type AuditIntegrityAnomalyKind =
  | 'invalid_genesis'
  | 'sequence_gap'
  | 'reordered_sequence'
  | 'missing_hash'
  | 'broken_prev_hash'
  | 'hash_mismatch'
  | 'timestamp_regression';

export interface AuditIntegrityAnomaly {
  readonly kind: AuditIntegrityAnomalyKind;
  readonly severity: 'critical' | 'warning';
  readonly eventId: string;
  readonly expectedSequence: number;
  readonly actualSequence: number | null;
  readonly message: string;
}

export interface AuditIntegrityVerificationResult {
  readonly valid: boolean;
  readonly checkedAtUtc: string;
  readonly totalRecords: number;
  readonly verifiedRecords: number;
  readonly firstSequence: number | null;
  readonly lastSequence: number | null;
  readonly chainHeadHash: string | null;
  readonly criticalAnomalyCount: number;
  readonly warningCount: number;
  readonly anomalies: AuditIntegrityAnomaly[];
  readonly limitations: string;
}

export const LOCAL_SQLITE_AUDIT_LIMITATIONS =
  'Tamper-evident SHA-256 hash chaining and SQLite BEFORE UPDATE/DELETE triggers detect in-band modification, deletion, and reordering of local audit rows. However, local SQLite storage cannot prevent an attacker with unrestricted root/filesystem access to the host from dropping triggers and regenerating an entire replacement chain offline. For regulatory non-repudiation, continuously forward audit events to an external WORM or immutable SIEM store.';

function sanitizeString(raw: string, maxLen = 256): string {
  return redactSecretsInString(redactSecretString(raw)).slice(0, maxLen);
}

function sanitizeRecordObject(
  input: Record<string, unknown> | null | undefined
): Record<string, unknown> | null {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  const pass1 = redactSecretsInObject(input);
  const pass2 = redactSecretsDeep(pass1);
  return pass2 && typeof pass2 === 'object' && !Array.isArray(pass2)
    ? (pass2 as Record<string, unknown>)
    : null;
}

function sanitizeMetadata(
  input: Record<string, unknown> | undefined
): Record<string, unknown> {
  return sanitizeRecordObject(input) ?? {};
}

function safeParseJsonObject(raw: string | null | undefined): Record<string, unknown> | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Structured, persistent, append-only, tamper-evident governance audit trail.
 *
 * Security notes:
 * - Persists directly into SQLite `audit_events` with SQLite BEFORE UPDATE / BEFORE DELETE triggers.
 * - Links every record into a strictly monotonic SHA-256 hash chain (`sequence_number`, `prev_hash`, `record_hash`).
 * - Scrubs all secret patterns from `targetResource`, `beforeState`, `afterState`, and `metadata` prior to hashing & storage.
 * - Supports fail-closed persistence (`critical: true`) for security-sensitive administrative and governance actions.
 * - Exposes zero update or delete APIs for historical records.
 */
export interface VerifyAuditIntegrityOptions {
  /**
   * When true (used ONLY for frequent read-only overview telemetry polls), allows
   * reusing a recently verified valid snapshot if an O(1) SQLite head check confirms
   * exact count, max sequence, max rowid, and tail record_hash/prev_hash match.
   * Explicit audits, compliance checks, and operator reconciliations ALWAYS run a full scan.
   */
  readonly allowCached?: boolean;
  readonly maxCacheAgeMs?: number;
}

export class AuditLogService {
  private readonly db: OperationalDatabase;
  private integrityCache: {
    readonly totalRecords: number;
    readonly maxSequence: number | null;
    readonly maxRowId: number | null;
    readonly headRecordHash: string | null;
    readonly headPrevHash: string | null;
    readonly verifiedAtMs: number;
    readonly result: AuditIntegrityVerificationResult;
  } | null = null;

  constructor(db: OperationalDatabase) {
    this.db = db;
  }

  record(input: RecordAuditEventInput): AuditEventRecord {
    const eventId = `aud_${randomUUID().replace(/-/g, '')}`;
    const timestampUtc = new Date().toISOString();
    const actorId = sanitizeString(
      String(input.actorId ?? '').trim() || 'anonymous',
      120
    );
    const action = sanitizeString(
      String(input.action ?? '').trim() || 'unknown_action',
      100
    );
    const operationCategory: AuditOperationCategory =
      input.operationCategory ?? deriveOperationCategory(action);
    const targetResource = sanitizeString(
      String(input.targetResource ?? '').trim() || 'unknown_target',
      256
    );
    const derivedTarget = deriveTargetTypeAndId(targetResource);
    const targetType = sanitizeString(
      String(input.targetType ?? '').trim() || derivedTarget.targetType,
      64
    );
    const targetId = sanitizeString(
      String(input.targetId ?? '').trim() || derivedTarget.targetId,
      192
    );
    const outcome: AuditOutcome = input.outcome;
    const authorizationDecision: AuditAuthorizationDecision =
      input.authorizationDecision ?? deriveAuthorizationDecision(action, outcome);
    const sourceComponent = sanitizeString(
      String(input.sourceComponent ?? '').trim() || 'sovaeye',
      96
    );
    const correlationId = sanitizeString(
      String(input.correlationId ?? '').trim() || randomUUID(),
      120
    );
    const beforeState = sanitizeRecordObject(input.beforeState);
    const afterState = sanitizeRecordObject(input.afterState);
    const metadata = sanitizeMetadata(input.metadata);

    const beforeStateJson = beforeState ? canonicalJsonStringify(beforeState) : null;
    const afterStateJson = afterState ? canonicalJsonStringify(afterState) : null;
    const metadataJson = canonicalJsonStringify(metadata);

    if (!this.db.isOpen()) {
      if (input.critical) {
        throw new AuditPersistenceError(
          `Critical audit write failed closed for action "${action}": operational database is closed.`
        );
      }
      const fallbackHash = computeAuditRecordHash({
        sequenceNumber: 0,
        eventId,
        timestampUtc,
        actorId,
        action,
        operationCategory,
        targetResource,
        targetType,
        targetId,
        outcome,
        authorizationDecision,
        sourceComponent,
        correlationId,
        beforeStateJson,
        afterStateJson,
        metadataJson,
        prevHash: AUDIT_GENESIS_PREV_HASH,
      });
      return {
        sequenceNumber: 0,
        eventId,
        timestampUtc,
        actorId,
        action,
        operationCategory,
        targetResource,
        targetType,
        targetId,
        outcome,
        authorizationDecision,
        sourceComponent,
        correlationId,
        beforeState,
        afterState,
        metadata,
        prevHash: AUDIT_GENESIS_PREV_HASH,
        recordHash: fallbackHash,
      };
    }

    try {
      const persisted = this.db.runInTransaction(() => {
        const conn = this.db.getConnection();
        const tail = conn
          .prepare(
            `SELECT sequence_number, record_hash
             FROM audit_events
             ORDER BY sequence_number DESC, rowid DESC
             LIMIT 1`
          )
          .get() as { sequence_number?: number | null; record_hash?: string | null } | undefined;

        const nextSequence = Number(tail?.sequence_number ?? 0) + 1;
        const prevHash =
          tail && tail.record_hash && tail.record_hash.trim()
            ? tail.record_hash.trim()
            : AUDIT_GENESIS_PREV_HASH;

        const recordHash = computeAuditRecordHash({
          sequenceNumber: nextSequence,
          eventId,
          timestampUtc,
          actorId,
          action,
          operationCategory,
          targetResource,
          targetType,
          targetId,
          outcome,
          authorizationDecision,
          sourceComponent,
          correlationId,
          beforeStateJson,
          afterStateJson,
          metadataJson,
          prevHash,
        });

        conn
          .prepare(
            `INSERT INTO audit_events (
               event_id, timestamp_utc, actor_id, action, target_resource, outcome,
               correlation_id, metadata_json, sequence_number, operation_category,
               target_type, target_id, authorization_decision, source_component,
               before_state_json, after_state_json, prev_hash, record_hash
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            eventId,
            timestampUtc,
            actorId,
            action,
            targetResource,
            outcome,
            correlationId,
            metadataJson,
            nextSequence,
            operationCategory,
            targetType,
            targetId,
            authorizationDecision,
            sourceComponent,
            beforeStateJson,
            afterStateJson,
            prevHash,
            recordHash
          );

        return { sequenceNumber: nextSequence, prevHash, recordHash };
      });

      this.integrityCache = null;

      return {
        sequenceNumber: persisted.sequenceNumber,
        eventId,
        timestampUtc,
        actorId,
        action,
        operationCategory,
        targetResource,
        targetType,
        targetId,
        outcome,
        authorizationDecision,
        sourceComponent,
        correlationId,
        beforeState,
        afterState,
        metadata,
        prevHash: persisted.prevHash,
        recordHash: persisted.recordHash,
      };
    } catch (err) {
      if (input.critical) {
        const reason = err instanceof Error ? err.message : 'unknown SQLite error';
        throw new AuditPersistenceError(
          `Critical governance audit persistence failed closed for "${action}": ${sanitizeString(reason, 180)}`
        );
      }
      throw err;
    }
  }

  /**
   * Convenience wrapper enforcing fail-closed persistence for security-sensitive
   * governance operations (RBAC changes, compliance evaluations, risk acceptance
   * transitions, audit exports/verifications).
   */
  recordCritical(input: Omit<RecordAuditEventInput, 'critical'>): AuditEventRecord {
    return this.record({ ...input, critical: true });
  }

  list(options: AuditQueryOptions = {}): AuditEventRecord[] {
    if (!this.db.isOpen()) return [];
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (options.action) {
      clauses.push('action = ?');
      params.push(options.action);
    }
    if (options.actionPrefix) {
      clauses.push('action LIKE ?');
      params.push(`${options.actionPrefix}%`);
    }
    if (options.operationCategory) {
      clauses.push('operation_category = ?');
      params.push(options.operationCategory);
    }
    if (options.authorizationDecision) {
      clauses.push('authorization_decision = ?');
      params.push(options.authorizationDecision);
    }
    if (options.sourceComponent) {
      clauses.push('source_component LIKE ?');
      params.push(`%${options.sourceComponent}%`);
    }
    if (options.actorId) {
      clauses.push('actor_id LIKE ?');
      params.push(`%${options.actorId}%`);
    }
    if (options.targetResource) {
      clauses.push('target_resource LIKE ?');
      params.push(`%${options.targetResource}%`);
    }
    if (options.fromUtc) {
      clauses.push('timestamp_utc >= ?');
      params.push(options.fromUtc);
    }
    if (options.toUtc) {
      clauses.push('timestamp_utc <= ?');
      params.push(options.toUtc);
    }
    if (options.outcome) {
      clauses.push('outcome = ?');
      params.push(options.outcome);
    }
    if (options.correlationId) {
      clauses.push('correlation_id = ?');
      params.push(options.correlationId);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(1, Number(options.limit ?? 100) || 100), 500);
    const offset = Math.max(0, Number(options.offset ?? 0) || 0);

    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT sequence_number, event_id, timestamp_utc, actor_id, action, operation_category,
                target_resource, target_type, target_id, outcome, authorization_decision,
                source_component, correlation_id, before_state_json, after_state_json,
                metadata_json, prev_hash, record_hash
         FROM audit_events
         ${where}
         ORDER BY sequence_number DESC, rowid DESC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset) as Array<{
      sequence_number: number | null;
      event_id: string;
      timestamp_utc: string;
      actor_id: string;
      action: string;
      operation_category: AuditOperationCategory;
      target_resource: string;
      target_type: string;
      target_id: string;
      outcome: AuditOutcome;
      authorization_decision: AuditAuthorizationDecision;
      source_component: string;
      correlation_id: string;
      before_state_json: string | null;
      after_state_json: string | null;
      metadata_json: string;
      prev_hash: string;
      record_hash: string;
    }>;

    return rows.map((row) => ({
      sequenceNumber: Number(row.sequence_number ?? 0),
      eventId: row.event_id,
      timestampUtc: row.timestamp_utc,
      actorId: row.actor_id,
      action: row.action,
      operationCategory: row.operation_category ?? deriveOperationCategory(row.action),
      targetResource: row.target_resource,
      targetType: row.target_type ?? 'resource',
      targetId: row.target_id ?? '',
      outcome: row.outcome,
      authorizationDecision: row.authorization_decision ?? 'not_applicable',
      sourceComponent: row.source_component ?? 'sovaeye',
      correlationId: row.correlation_id,
      beforeState: safeParseJsonObject(row.before_state_json),
      afterState: safeParseJsonObject(row.after_state_json),
      metadata: safeParseJsonObject(row.metadata_json) ?? {},
      prevHash: row.prev_hash ?? '',
      recordHash: row.record_hash ?? '',
    }));
  }

  /**
   * Verifies the entire local SHA-256 governance audit hash chain in physical insertion order
   * (rowid ASC) to detect modified payloads, missing/deleted sequence numbers, reordered rows,
   * broken prev_hash links, and invalid genesis anchors.
   */
  verifyIntegrity(
    options: VerifyAuditIntegrityOptions = {}
  ): AuditIntegrityVerificationResult {
    const checkedAtMs = Date.now();
    const checkedAtUtc = new Date(checkedAtMs).toISOString();
    if (!this.db.isOpen()) {
      this.integrityCache = null;
      return {
        valid: false,
        checkedAtUtc,
        totalRecords: 0,
        verifiedRecords: 0,
        firstSequence: null,
        lastSequence: null,
        chainHeadHash: null,
        criticalAnomalyCount: 1,
        warningCount: 0,
        anomalies: [
          {
            kind: 'missing_hash',
            severity: 'critical',
            eventId: 'database',
            expectedSequence: 1,
            actualSequence: null,
            message: 'Operational database is closed; audit integrity could not be verified.',
          },
        ],
        limitations: LOCAL_SQLITE_AUDIT_LIMITATIONS,
      };
    }

    const conn = this.db.getConnection();
    const maxCacheAgeMs = Math.max(1000, Math.min(60_000, options.maxCacheAgeMs ?? 30_000));
    if (
      options.allowCached === true &&
      this.integrityCache &&
      this.integrityCache.result.valid &&
      checkedAtMs - this.integrityCache.verifiedAtMs <= maxCacheAgeMs
    ) {
      const statsRow = conn
        .prepare(
          `SELECT COUNT(*) AS cnt, MAX(sequence_number) AS max_seq, MAX(rowid) AS max_rowid
           FROM audit_events`
        )
        .get() as
        | { cnt?: number; max_seq?: number | null; max_rowid?: number | null }
        | undefined;
      const headRow = conn
        .prepare(
          `SELECT prev_hash, record_hash
           FROM audit_events
           ORDER BY rowid DESC
           LIMIT 1`
        )
        .get() as { prev_hash?: string | null; record_hash?: string | null } | undefined;

      const cnt = Number(statsRow?.cnt ?? 0);
      const maxSeq =
        statsRow?.max_seq !== undefined && statsRow?.max_seq !== null
          ? Number(statsRow.max_seq)
          : null;
      const maxRowId =
        statsRow?.max_rowid !== undefined && statsRow?.max_rowid !== null
          ? Number(statsRow.max_rowid)
          : null;
      const headRecordHash = headRow?.record_hash ?? null;
      const headPrevHash = headRow?.prev_hash ?? null;

      if (
        cnt === this.integrityCache.totalRecords &&
        maxSeq === this.integrityCache.maxSequence &&
        maxRowId === this.integrityCache.maxRowId &&
        headRecordHash === this.integrityCache.headRecordHash &&
        headPrevHash === this.integrityCache.headPrevHash
      ) {
        return {
          ...this.integrityCache.result,
          checkedAtUtc,
        };
      }
    }

    const rows = conn
      .prepare(
        `SELECT rowid, sequence_number, event_id, timestamp_utc, actor_id, action,
                operation_category, target_resource, target_type, target_id, outcome,
                authorization_decision, source_component, correlation_id,
                before_state_json, after_state_json, metadata_json, prev_hash, record_hash
         FROM audit_events
         ORDER BY rowid ASC`
      )
      .all() as Array<{
      rowid: number;
      sequence_number: number | null;
      event_id: string;
      timestamp_utc: string;
      actor_id: string;
      action: string;
      operation_category: string;
      target_resource: string;
      target_type: string;
      target_id: string;
      outcome: string;
      authorization_decision: string;
      source_component: string;
      correlation_id: string;
      before_state_json: string | null;
      after_state_json: string | null;
      metadata_json: string;
      prev_hash: string;
      record_hash: string;
    }>;

    const anomalies: AuditIntegrityAnomaly[] = [];
    let expectedSequence = 1;
    let expectedPrevHash = AUDIT_GENESIS_PREV_HASH;
    let verifiedRecords = 0;
    let prevTimestampMs: number | null = null;
    let lastSequenceSeen: number | null = null;

    for (const row of rows) {
      const actualSeq =
        typeof row.sequence_number === 'number' ? row.sequence_number : null;
      let rowHasCriticalError = false;

      if (actualSeq === null) {
        rowHasCriticalError = true;
        anomalies.push({
          kind: 'sequence_gap',
          severity: 'critical',
          eventId: row.event_id,
          expectedSequence,
          actualSequence: null,
          message: `Audit event "${row.event_id}" is missing a monotonic sequence_number.`,
        });
      } else if (lastSequenceSeen !== null && actualSeq <= lastSequenceSeen) {
        rowHasCriticalError = true;
        anomalies.push({
          kind: 'reordered_sequence',
          severity: 'critical',
          eventId: row.event_id,
          expectedSequence,
          actualSequence: actualSeq,
          message: `Audit event "${row.event_id}" has out-of-order sequence_number ${actualSeq} after ${lastSequenceSeen}.`,
        });
      } else if (actualSeq !== expectedSequence) {
        rowHasCriticalError = true;
        anomalies.push({
          kind: actualSeq < expectedSequence ? 'reordered_sequence' : 'sequence_gap',
          severity: 'critical',
          eventId: row.event_id,
          expectedSequence,
          actualSequence: actualSeq,
          message:
            actualSeq > expectedSequence
              ? `Missing audit record(s) detected: expected sequence ${expectedSequence} but found ${actualSeq} on "${row.event_id}".`
              : `Reordered audit record detected: expected sequence ${expectedSequence} but found ${actualSeq} on "${row.event_id}".`,
        });
      }

      if (expectedSequence === 1 && row.prev_hash !== AUDIT_GENESIS_PREV_HASH) {
        rowHasCriticalError = true;
        anomalies.push({
          kind: 'invalid_genesis',
          severity: 'critical',
          eventId: row.event_id,
          expectedSequence,
          actualSequence: actualSeq,
          message: `First audit record "${row.event_id}" does not anchor to GENESIS prev_hash.`,
        });
      } else if (expectedSequence > 1 && row.prev_hash !== expectedPrevHash) {
        rowHasCriticalError = true;
        anomalies.push({
          kind: 'broken_prev_hash',
          severity: 'critical',
          eventId: row.event_id,
          expectedSequence,
          actualSequence: actualSeq,
          message: `Broken hash-chain link at sequence ${actualSeq ?? expectedSequence} ("${row.event_id}"): prev_hash does not match preceding record_hash.`,
        });
      }

      if (!row.record_hash || row.record_hash.trim().length !== 64) {
        rowHasCriticalError = true;
        anomalies.push({
          kind: 'missing_hash',
          severity: 'critical',
          eventId: row.event_id,
          expectedSequence,
          actualSequence: actualSeq,
          message: `Audit event "${row.event_id}" has missing or malformed SHA-256 record_hash.`,
        });
      } else {
        const recomputed = computeAuditRecordHash({
          sequenceNumber: actualSeq ?? expectedSequence,
          eventId: row.event_id,
          timestampUtc: row.timestamp_utc,
          actorId: row.actor_id,
          action: row.action,
          operationCategory: row.operation_category,
          targetResource: row.target_resource,
          targetType: row.target_type,
          targetId: row.target_id,
          outcome: row.outcome,
          authorizationDecision: row.authorization_decision,
          sourceComponent: row.source_component,
          correlationId: row.correlation_id,
          beforeStateJson: row.before_state_json,
          afterStateJson: row.after_state_json,
          metadataJson: row.metadata_json,
          prevHash: row.prev_hash,
        });
        if (recomputed !== row.record_hash) {
          rowHasCriticalError = true;
          anomalies.push({
            kind: 'hash_mismatch',
            severity: 'critical',
            eventId: row.event_id,
            expectedSequence,
            actualSequence: actualSeq,
            message: `Tampered audit record detected at sequence ${actualSeq ?? expectedSequence} ("${row.event_id}"): recomputed SHA-256 digest does not match stored record_hash.`,
          });
        }
      }

      const tsMs = Date.parse(row.timestamp_utc);
      if (
        Number.isFinite(tsMs) &&
        prevTimestampMs !== null &&
        prevTimestampMs - tsMs > 5 * 60 * 1000
      ) {
        anomalies.push({
          kind: 'timestamp_regression',
          severity: 'warning',
          eventId: row.event_id,
          expectedSequence,
          actualSequence: actualSeq,
          message: `Timestamp regression > 5 minutes detected at sequence ${actualSeq ?? expectedSequence} ("${row.event_id}").`,
        });
      }
      if (Number.isFinite(tsMs)) {
        prevTimestampMs = tsMs;
      }

      if (!rowHasCriticalError) {
        verifiedRecords += 1;
      }

      if (actualSeq !== null) {
        lastSequenceSeen = actualSeq;
        expectedSequence = actualSeq + 1;
      } else {
        expectedSequence += 1;
      }
      expectedPrevHash = row.record_hash || expectedPrevHash;
    }

    const criticalAnomalyCount = anomalies.filter((a) => a.severity === 'critical').length;
    const warningCount = anomalies.filter((a) => a.severity === 'warning').length;
    const firstRow = rows[0];
    const lastRow = rows[rows.length - 1];

    const result: AuditIntegrityVerificationResult = {
      valid: criticalAnomalyCount === 0,
      checkedAtUtc,
      totalRecords: rows.length,
      verifiedRecords,
      firstSequence: firstRow?.sequence_number ?? null,
      lastSequence: lastRow?.sequence_number ?? null,
      chainHeadHash: lastRow?.record_hash ?? null,
      criticalAnomalyCount,
      warningCount,
      anomalies: anomalies.slice(0, 100),
      limitations: LOCAL_SQLITE_AUDIT_LIMITATIONS,
    };

    if (result.valid) {
      this.integrityCache = {
        totalRecords: rows.length,
        maxSequence: lastRow?.sequence_number ?? null,
        maxRowId: lastRow?.rowid ?? null,
        headRecordHash: lastRow?.record_hash ?? null,
        headPrevHash: lastRow?.prev_hash ?? null,
        verifiedAtMs: checkedAtMs,
        result,
      };
    } else {
      this.integrityCache = null;
    }

    return result;
  }

  getSummary(): {
    total: number;
    byOutcome: Record<string, number>;
    byCategory: Record<string, number>;
    latestSequence: number | null;
    chainHeadHash: string | null;
  } {
    if (!this.db.isOpen()) {
      return {
        total: 0,
        byOutcome: {},
        byCategory: {},
        latestSequence: null,
        chainHeadHash: null,
      };
    }
    const conn = this.db.getConnection();
    const outcomeRows = conn
      .prepare('SELECT outcome, COUNT(*) AS cnt FROM audit_events GROUP BY outcome')
      .all() as Array<{ outcome: string; cnt: number }>;
    const byOutcome: Record<string, number> = {};
    let total = 0;
    for (const row of outcomeRows) {
      const cnt = Number(row.cnt ?? 0);
      byOutcome[row.outcome] = cnt;
      total += cnt;
    }

    const catRows = conn
      .prepare(
        'SELECT operation_category, COUNT(*) AS cnt FROM audit_events GROUP BY operation_category'
      )
      .all() as Array<{ operation_category: string; cnt: number }>;
    const byCategory: Record<string, number> = {};
    for (const row of catRows) {
      byCategory[row.operation_category || 'general'] = Number(row.cnt ?? 0);
    }

    const tail = conn
      .prepare(
        `SELECT sequence_number, record_hash
         FROM audit_events
         ORDER BY sequence_number DESC, rowid DESC
         LIMIT 1`
      )
      .get() as { sequence_number?: number | null; record_hash?: string | null } | undefined;

    return {
      total,
      byOutcome,
      byCategory,
      latestSequence: tail?.sequence_number ?? null,
      chainHeadHash: tail?.record_hash ?? null,
    };
  }
}
