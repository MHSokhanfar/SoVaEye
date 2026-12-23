import { createHash, randomBytes } from 'node:crypto';
import type { OperationalDatabase } from '../../../ops/database.ts';
import {
  scrubSplunkSecrets,
  scrubSplunkSecretsInObject,
} from '../splunkSecurity.ts';
import type {
  SplunkEsAdapterId,
  SplunkEsMutationEventRecord,
  SplunkEsMutationEventType,
  SplunkEsMutationListQuery,
  SplunkEsMutationListResponse,
  SplunkEsMutationRecord,
  SplunkEsMutationStateSnapshot,
  SplunkEsMutationStatus,
  SplunkEsMutationTargetType,
} from './types.ts';

interface MutationRequestRow {
  id: string;
  integration_id: string;
  idempotency_key: string;
  request_fingerprint: string;
  target_type: SplunkEsMutationTargetType;
  target_id: string;
  adapter_id: SplunkEsAdapterId;
  operation_id: string;
  actor_id: string;
  correlation_id: string;
  reason: string | null;
  requested_changes_json: string;
  expected_state_json: string;
  before_state_json: string | null;
  after_state_json: string | null;
  status: SplunkEsMutationStatus;
  remote_http_status: number | null;
  remote_request_id: string | null;
  error_code: string | null;
  error_message: string | null;
  reconciliation_attempts: number;
  reconciliation_summary: string | null;
  created_at: string;
  updated_at: string;
  dispatched_at: string | null;
  completed_at: string | null;
}

export interface ClaimMutationRequestInput {
  readonly integrationId: string;
  readonly idempotencyKey: string;
  readonly requestFingerprint: string;
  readonly targetType: SplunkEsMutationTargetType;
  readonly targetId: string;
  readonly adapterId: SplunkEsAdapterId;
  readonly operationId: string;
  readonly actorId: string;
  readonly correlationId: string;
  readonly reason: string | null;
  readonly requestedChanges: Readonly<Record<string, string>>;
  readonly expectedState: SplunkEsMutationStateSnapshot;
}

export type ClaimMutationResult =
  | { readonly outcome: 'claimed'; readonly record: SplunkEsMutationRecord }
  | { readonly outcome: 'existing'; readonly record: SplunkEsMutationRecord }
  | { readonly outcome: 'conflict'; readonly record: SplunkEsMutationRecord };

export type ClaimExclusiveTargetResult =
  | ClaimMutationResult
  | { readonly outcome: 'target_in_flight'; readonly conflictingRecord: SplunkEsMutationRecord };

interface MutationEventRow {
  id: string;
  mutation_id: string;
  integration_id: string;
  target_type: SplunkEsMutationTargetType;
  target_id: string;
  event_type: SplunkEsMutationEventType;
  from_status: SplunkEsMutationStatus | null;
  to_status: SplunkEsMutationStatus;
  actor_id: string;
  correlation_id: string;
  summary: string | null;
  metadata_json: string | null;
  created_at: string;
}

const PROHIBITED_EVENT_METADATA_KEYS = new Set([
  'notecontent',
  'note_content',
  'notebody',
  'note_body',
  'rawcontent',
  'raw_content',
  'content',
  'body',
  'notes',
  'password',
  'token',
  'authorization',
  'secret',
]);

function canonicalizeValue(val: unknown): unknown {
  if (val === null || typeof val !== 'object') {
    return val;
  }
  if (Array.isArray(val)) {
    return val.map(canonicalizeValue);
  }
  const obj = val as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(obj).sort()) {
    if (obj[key] !== undefined) {
      sorted[key] = canonicalizeValue(obj[key]);
    }
  }
  return sorted;
}

/**
 * Computes a deterministic SHA-256 fingerprint for a mutation request so that
 * reusing an idempotency key with any altered target, expectedState, or changes
 * fails closed with HTTP 409 conflict.
 */
export function computeMutationRequestFingerprint(payload: {
  readonly integrationId: string;
  readonly targetType: SplunkEsMutationTargetType;
  readonly targetId: string;
  readonly expectedState: SplunkEsMutationStateSnapshot;
  readonly changes: Readonly<Record<string, string>>;
}): string {
  const canonical = JSON.stringify(canonicalizeValue(payload));
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function safeParseJson<T>(raw: string | null, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function sanitizeOptionalString(
  raw: string | null | undefined,
  maxLength = 512
): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  return scrubSplunkSecrets(trimmed).slice(0, maxLength);
}

function sanitizeJsonForStorage(value: unknown): string {
  const scrubbed = scrubSplunkSecretsInObject(value);
  return JSON.stringify(scrubbed);
}

function mapRowToRecord(row: MutationRequestRow): SplunkEsMutationRecord {
  return {
    id: row.id,
    integrationId: row.integration_id,
    idempotencyKey: row.idempotency_key,
    requestFingerprint: row.request_fingerprint,
    targetType: row.target_type,
    targetId: row.target_id,
    adapterId: row.adapter_id,
    operationId: row.operation_id,
    actorId: row.actor_id,
    correlationId: row.correlation_id,
    reason: row.reason,
    requestedChanges: Object.freeze(
      safeParseJson<Record<string, string>>(row.requested_changes_json, {})
    ),
    expectedState: Object.freeze(
      safeParseJson<SplunkEsMutationStateSnapshot>(row.expected_state_json, {})
    ),
    beforeState: row.before_state_json
      ? Object.freeze(
          safeParseJson<SplunkEsMutationStateSnapshot>(row.before_state_json, {})
        )
      : null,
    afterState: row.after_state_json
      ? Object.freeze(
          safeParseJson<SplunkEsMutationStateSnapshot>(row.after_state_json, {})
        )
      : null,
    status: row.status,
    remoteHttpStatus: row.remote_http_status,
    remoteRequestId: row.remote_request_id,
    errorCode: row.error_code,
    errorMessage: row.error_message,
    reconciliationAttempts: Number(row.reconciliation_attempts ?? 0),
    reconciliationSummary: row.reconciliation_summary,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    dispatchedAt: row.dispatched_at,
    completedAt: row.completed_at,
  };
}

function mapEventRowToRecord(row: MutationEventRow): SplunkEsMutationEventRecord {
  return {
    id: row.id,
    mutationId: row.mutation_id,
    integrationId: row.integration_id,
    targetType: row.target_type,
    targetId: row.target_id,
    eventType: row.event_type,
    fromStatus: row.from_status,
    toStatus: row.to_status,
    actorId: row.actor_id,
    correlationId: row.correlation_id,
    summary: row.summary,
    metadata: row.metadata_json
      ? Object.freeze(safeParseJson<Record<string, unknown>>(row.metadata_json, {}))
      : null,
    createdAt: row.created_at,
  };
}

function stripProhibitedEventMetadata(
  raw: Record<string, unknown> | null | undefined
): Record<string, unknown> | null {
  if (!raw) return null;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (PROHIBITED_EVENT_METADATA_KEYS.has(k.toLowerCase())) {
      continue;
    }
    out[k] = v;
  }
  return Object.keys(out).length > 0 ? out : null;
}

/**
 * Stage E3-D3 Persistent SQLite Mutation Idempotency & Reconciliation Ledger.
 *
 * Security & reliability guarantees:
 * - Backed by Migration v11 `splunk_es_mutation_requests` with UNIQUE(integration_id, idempotency_key).
 * - Atomic transactional claim prevents concurrent duplicate dispatches for the same idempotency key.
 * - Request fingerprint mismatch on an existing idempotency key returns `conflict` (HTTP 409).
 * - Persists minimized, secret-scrubbed snapshots and metadata only; never stores credentials or raw error bodies.
 * - Uses strictly parameterized prepared statements.
 */
export class SplunkEsMutationLedger {
  private readonly db: OperationalDatabase;

  constructor(db: OperationalDatabase) {
    this.db = db;
  }

  claimOrGet(input: ClaimMutationRequestInput): ClaimMutationResult {
    return this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const existing = conn
        .prepare(
          `SELECT * FROM splunk_es_mutation_requests
           WHERE integration_id = ? AND idempotency_key = ?`
        )
        .get(input.integrationId, input.idempotencyKey) as
        | MutationRequestRow
        | undefined;

      if (existing) {
        const mapped = mapRowToRecord(existing);
        if (existing.request_fingerprint !== input.requestFingerprint) {
          return { outcome: 'conflict', record: mapped };
        }
        return { outcome: 'existing', record: mapped };
      }

      const id = `esmut_${randomBytes(12).toString('hex')}`;
      const nowIso = new Date().toISOString();
      const safeActor =
        sanitizeOptionalString(input.actorId, 120) ?? 'anonymous';
      const safeCorrelation =
        sanitizeOptionalString(input.correlationId, 128) ?? id;
      const safeReason = sanitizeOptionalString(input.reason, 500);

      conn
        .prepare(
          `INSERT INTO splunk_es_mutation_requests (
             id, integration_id, idempotency_key, request_fingerprint,
             target_type, target_id, adapter_id, operation_id,
             actor_id, correlation_id, reason,
             requested_changes_json, expected_state_json,
             status, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`
        )
        .run(
          id,
          input.integrationId,
          input.idempotencyKey,
          input.requestFingerprint,
          input.targetType,
          input.targetId,
          input.adapterId,
          input.operationId,
          safeActor,
          safeCorrelation,
          safeReason,
          sanitizeJsonForStorage(input.requestedChanges),
          sanitizeJsonForStorage(input.expectedState),
          nowIso,
          nowIso
        );

      const inserted = conn
        .prepare('SELECT * FROM splunk_es_mutation_requests WHERE id = ?')
        .get(id) as unknown as MutationRequestRow;

      return { outcome: 'claimed', record: mapRowToRecord(inserted) };
    });
  }

  /**
   * Stage E3-D5C atomic claim with per-target concurrency protection:
   * - Reuses identical idempotency key semantics (`existing` on matching SHA-256 fingerprint,
   *   `conflict` on mismatched fingerprint).
   * - Rejects new claims for the same `(integration_id, target_type, target_id)` whenever
   *   another mutation is currently `pending` or `dispatched` (`target_in_flight`).
   * - Atomically appends a `'claimed'` row to `splunk_es_mutation_events`.
   */
  claimExclusiveTargetOrGet(
    input: ClaimMutationRequestInput
  ): ClaimExclusiveTargetResult {
    return this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const existing = conn
        .prepare(
          `SELECT * FROM splunk_es_mutation_requests
           WHERE integration_id = ? AND idempotency_key = ?`
        )
        .get(input.integrationId, input.idempotencyKey) as
        | MutationRequestRow
        | undefined;

      if (existing) {
        const mapped = mapRowToRecord(existing);
        if (existing.request_fingerprint !== input.requestFingerprint) {
          return { outcome: 'conflict', record: mapped };
        }
        return { outcome: 'existing', record: mapped };
      }

      const inFlight = conn
        .prepare(
          `SELECT * FROM splunk_es_mutation_requests
           WHERE integration_id = ?
             AND target_type = ?
             AND target_id = ?
             AND status IN ('pending', 'dispatched')
           ORDER BY created_at DESC
           LIMIT 1`
        )
        .get(input.integrationId, input.targetType, input.targetId) as
        | MutationRequestRow
        | undefined;

      if (inFlight) {
        return {
          outcome: 'target_in_flight',
          conflictingRecord: mapRowToRecord(inFlight),
        };
      }

      const id = `esmut_${randomBytes(12).toString('hex')}`;
      const nowIso = new Date().toISOString();
      const safeActor =
        sanitizeOptionalString(input.actorId, 120) ?? 'anonymous';
      const safeCorrelation =
        sanitizeOptionalString(input.correlationId, 128) ?? id;
      const safeReason = sanitizeOptionalString(input.reason, 500);

      conn
        .prepare(
          `INSERT INTO splunk_es_mutation_requests (
             id, integration_id, idempotency_key, request_fingerprint,
             target_type, target_id, adapter_id, operation_id,
             actor_id, correlation_id, reason,
             requested_changes_json, expected_state_json,
             status, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`
        )
        .run(
          id,
          input.integrationId,
          input.idempotencyKey,
          input.requestFingerprint,
          input.targetType,
          input.targetId,
          input.adapterId,
          input.operationId,
          safeActor,
          safeCorrelation,
          safeReason,
          sanitizeJsonForStorage(input.requestedChanges),
          sanitizeJsonForStorage(input.expectedState),
          nowIso,
          nowIso
        );

      const inserted = conn
        .prepare('SELECT * FROM splunk_es_mutation_requests WHERE id = ?')
        .get(id) as unknown as MutationRequestRow;

      this.insertEventRow(conn, {
        mutationId: id,
        integrationId: input.integrationId,
        targetType: input.targetType,
        targetId: input.targetId,
        eventType: 'claimed',
        fromStatus: null,
        toStatus: 'pending',
        actorId: safeActor,
        correlationId: safeCorrelation,
        summary: `Atomically claimed ${input.targetType} mutation intent before dispatch.`,
        metadata: {
          operationId: input.operationId,
          requestFingerprint: input.requestFingerprint,
          changeKeys: Object.keys(input.requestedChanges).sort(),
        },
        createdAt: nowIso,
      });

      return { outcome: 'claimed', record: mapRowToRecord(inserted) };
    });
  }

  /**
   * Appends an immutable lifecycle event row to `splunk_es_mutation_events`.
   * Strictly scrubs secrets and strips any prohibited raw note/body fields.
   */
  appendEvent(input: {
    readonly mutation: SplunkEsMutationRecord;
    readonly eventType: SplunkEsMutationEventType;
    readonly fromStatus: SplunkEsMutationStatus | null;
    readonly toStatus: SplunkEsMutationStatus;
    readonly actorId?: string | null;
    readonly correlationId?: string | null;
    readonly summary?: string | null;
    readonly metadata?: Record<string, unknown> | null;
  }): SplunkEsMutationEventRecord {
    const conn = this.db.getConnection();
    const nowIso = new Date().toISOString();
    return this.insertEventRow(conn, {
      mutationId: input.mutation.id,
      integrationId: input.mutation.integrationId,
      targetType: input.mutation.targetType,
      targetId: input.mutation.targetId,
      eventType: input.eventType,
      fromStatus: input.fromStatus,
      toStatus: input.toStatus,
      actorId:
        sanitizeOptionalString(input.actorId, 120) ?? input.mutation.actorId,
      correlationId:
        sanitizeOptionalString(input.correlationId, 128) ??
        input.mutation.correlationId,
      summary: sanitizeOptionalString(input.summary, 512),
      metadata: input.metadata ?? null,
      createdAt: nowIso,
    });
  }

  listEvents(
    integrationId: string,
    mutationId: string
  ): readonly SplunkEsMutationEventRecord[] {
    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT * FROM splunk_es_mutation_events
         WHERE integration_id = ? AND mutation_id = ?
         ORDER BY created_at ASC, rowid ASC`
      )
      .all(integrationId, mutationId) as unknown as MutationEventRow[];
    return Object.freeze(rows.map(mapEventRowToRecord));
  }

  private insertEventRow(
    conn: ReturnType<OperationalDatabase['getConnection']>,
    input: {
      readonly mutationId: string;
      readonly integrationId: string;
      readonly targetType: SplunkEsMutationTargetType;
      readonly targetId: string;
      readonly eventType: SplunkEsMutationEventType;
      readonly fromStatus: SplunkEsMutationStatus | null;
      readonly toStatus: SplunkEsMutationStatus;
      readonly actorId: string;
      readonly correlationId: string;
      readonly summary: string | null;
      readonly metadata: Record<string, unknown> | null;
      readonly createdAt: string;
    }
  ): SplunkEsMutationEventRecord {
    const id = `esmev_${randomBytes(12).toString('hex')}`;
    const cleanedMeta = stripProhibitedEventMetadata(input.metadata);
    const metaJson = cleanedMeta ? sanitizeJsonForStorage(cleanedMeta) : null;
    conn
      .prepare(
        `INSERT INTO splunk_es_mutation_events (
           id, mutation_id, integration_id, target_type, target_id,
           event_type, from_status, to_status, actor_id, correlation_id,
           summary, metadata_json, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.mutationId,
        input.integrationId,
        input.targetType,
        input.targetId,
        input.eventType,
        input.fromStatus,
        input.toStatus,
        input.actorId,
        input.correlationId,
        input.summary,
        metaJson,
        input.createdAt
      );
    const inserted = conn
      .prepare('SELECT * FROM splunk_es_mutation_events WHERE id = ?')
      .get(id) as unknown as MutationEventRow;
    return mapEventRowToRecord(inserted);
  }

  saveBeforeState(
    mutationId: string,
    beforeState: SplunkEsMutationStateSnapshot
  ): SplunkEsMutationRecord {
    const nowIso = new Date().toISOString();
    const conn = this.db.getConnection();
    conn
      .prepare(
        `UPDATE splunk_es_mutation_requests
         SET before_state_json = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(sanitizeJsonForStorage(beforeState), nowIso, mutationId);
    return this.mustGetById(mutationId);
  }

  markDispatched(mutationId: string): SplunkEsMutationRecord {
    return this.db.runInTransaction(() => {
      const nowIso = new Date().toISOString();
      const conn = this.db.getConnection();
      const res = conn
        .prepare(
          `UPDATE splunk_es_mutation_requests
           SET status = 'dispatched',
               dispatched_at = ?,
               updated_at = ?
           WHERE id = ? AND status = 'pending'`
        )
        .run(nowIso, nowIso, mutationId);
      if (Number(res.changes ?? 0) !== 1) {
        throw new Error(
          `Cannot transition mutation "${mutationId}" to dispatched because it is not in pending status.`
        );
      }
      return this.mustGetById(mutationId);
    });
  }

  markSucceeded(
    mutationId: string,
    params: {
      readonly afterState?: SplunkEsMutationStateSnapshot | null;
      readonly remoteHttpStatus?: number | null;
      readonly remoteRequestId?: string | null;
    }
  ): SplunkEsMutationRecord {
    const nowIso = new Date().toISOString();
    const conn = this.db.getConnection();
    conn
      .prepare(
        `UPDATE splunk_es_mutation_requests
         SET status = 'succeeded',
             after_state_json = COALESCE(?, after_state_json),
             remote_http_status = COALESCE(?, remote_http_status),
             remote_request_id = COALESCE(?, remote_request_id),
             error_code = NULL,
             error_message = NULL,
             updated_at = ?,
             completed_at = ?
         WHERE id = ?`
      )
      .run(
        params.afterState ? sanitizeJsonForStorage(params.afterState) : null,
        params.remoteHttpStatus ?? null,
        sanitizeOptionalString(params.remoteRequestId, 160),
        nowIso,
        nowIso,
        mutationId
      );
    return this.mustGetById(mutationId);
  }

  markFailed(
    mutationId: string,
    params: {
      readonly errorCode: string;
      readonly errorMessage: string;
      readonly remoteHttpStatus?: number | null;
      readonly remoteRequestId?: string | null;
    }
  ): SplunkEsMutationRecord {
    const nowIso = new Date().toISOString();
    const conn = this.db.getConnection();
    conn
      .prepare(
        `UPDATE splunk_es_mutation_requests
         SET status = 'failed',
             remote_http_status = COALESCE(?, remote_http_status),
             remote_request_id = COALESCE(?, remote_request_id),
             error_code = ?,
             error_message = ?,
             updated_at = ?,
             completed_at = ?
         WHERE id = ?`
      )
      .run(
        params.remoteHttpStatus ?? null,
        sanitizeOptionalString(params.remoteRequestId, 160),
        sanitizeOptionalString(params.errorCode, 100) ?? 'SPLUNK_ES_MUTATION_FAILED',
        sanitizeOptionalString(params.errorMessage, 512) ??
          'Splunk ES mutation failed.',
        nowIso,
        nowIso,
        mutationId
      );
    return this.mustGetById(mutationId);
  }

  markRejected(
    mutationId: string,
    params: {
      readonly errorCode: string;
      readonly errorMessage: string;
      readonly beforeState?: SplunkEsMutationStateSnapshot | null;
    }
  ): SplunkEsMutationRecord {
    const nowIso = new Date().toISOString();
    const conn = this.db.getConnection();
    conn
      .prepare(
        `UPDATE splunk_es_mutation_requests
         SET status = 'rejected',
             before_state_json = COALESCE(?, before_state_json),
             error_code = ?,
             error_message = ?,
             updated_at = ?,
             completed_at = ?
         WHERE id = ?`
      )
      .run(
        params.beforeState ? sanitizeJsonForStorage(params.beforeState) : null,
        sanitizeOptionalString(params.errorCode, 100) ??
          'SPLUNK_ES_MUTATION_REJECTED',
        sanitizeOptionalString(params.errorMessage, 512) ??
          'Splunk ES mutation was rejected prior to dispatch.',
        nowIso,
        nowIso,
        mutationId
      );
    return this.mustGetById(mutationId);
  }

  markUncertainTimeout(
    mutationId: string,
    params: {
      readonly errorCode: string;
      readonly errorMessage: string;
      readonly remoteHttpStatus?: number | null;
    }
  ): SplunkEsMutationRecord {
    const nowIso = new Date().toISOString();
    const conn = this.db.getConnection();
    conn
      .prepare(
        `UPDATE splunk_es_mutation_requests
         SET status = 'uncertain_timeout',
             remote_http_status = COALESCE(?, remote_http_status),
             error_code = ?,
             error_message = ?,
             updated_at = ?
         WHERE id = ?`
      )
      .run(
        params.remoteHttpStatus ?? null,
        sanitizeOptionalString(params.errorCode, 100) ??
          'SPLUNK_ES_MUTATION_TIMEOUT',
        sanitizeOptionalString(params.errorMessage, 512) ??
          'Splunk ES mutation timed out after dispatch; remote state is uncertain.',
        nowIso,
        mutationId
      );
    return this.mustGetById(mutationId);
  }

  markReconciliationRequired(
    mutationId: string,
    params: {
      readonly summary: string;
      readonly incrementAttempt?: boolean;
      readonly observedState?: SplunkEsMutationStateSnapshot | null;
    }
  ): SplunkEsMutationRecord {
    const nowIso = new Date().toISOString();
    const conn = this.db.getConnection();
    const inc = params.incrementAttempt === false ? 0 : 1;
    conn
      .prepare(
        `UPDATE splunk_es_mutation_requests
         SET status = 'reconciliation_required',
             reconciliation_attempts = reconciliation_attempts + ?,
             reconciliation_summary = ?,
             after_state_json = COALESCE(?, after_state_json),
             updated_at = ?
         WHERE id = ?`
      )
      .run(
        inc,
        sanitizeOptionalString(params.summary, 512),
        params.observedState ? sanitizeJsonForStorage(params.observedState) : null,
        nowIso,
        mutationId
      );
    return this.mustGetById(mutationId);
  }

  markReconciled(
    mutationId: string,
    params: {
      readonly afterState: SplunkEsMutationStateSnapshot;
      readonly summary: string;
    }
  ): SplunkEsMutationRecord {
    const nowIso = new Date().toISOString();
    const conn = this.db.getConnection();
    conn
      .prepare(
        `UPDATE splunk_es_mutation_requests
         SET status = 'reconciled',
             after_state_json = ?,
             reconciliation_attempts = reconciliation_attempts + 1,
             reconciliation_summary = ?,
             error_code = NULL,
             error_message = NULL,
             updated_at = ?,
             completed_at = ?
         WHERE id = ?`
      )
      .run(
        sanitizeJsonForStorage(params.afterState),
        sanitizeOptionalString(params.summary, 512),
        nowIso,
        nowIso,
        mutationId
      );
    return this.mustGetById(mutationId);
  }

  getById(
    integrationId: string,
    mutationId: string
  ): SplunkEsMutationRecord | null {
    const row = this.db
      .getConnection()
      .prepare(
        `SELECT * FROM splunk_es_mutation_requests
         WHERE integration_id = ? AND id = ?`
      )
      .get(integrationId, mutationId) as MutationRequestRow | undefined;
    return row ? mapRowToRecord(row) : null;
  }

  getByIdempotencyKey(
    integrationId: string,
    idempotencyKey: string
  ): SplunkEsMutationRecord | null {
    const row = this.db
      .getConnection()
      .prepare(
        `SELECT * FROM splunk_es_mutation_requests
         WHERE integration_id = ? AND idempotency_key = ?`
      )
      .get(integrationId, idempotencyKey) as MutationRequestRow | undefined;
    return row ? mapRowToRecord(row) : null;
  }

  list(
    integrationId: string,
    query: SplunkEsMutationListQuery = {}
  ): SplunkEsMutationListResponse {
    const conn = this.db.getConnection();
    const clauses: string[] = ['integration_id = ?'];
    const params: Array<string | number> = [integrationId];

    if (query.status) {
      clauses.push('status = ?');
      params.push(query.status);
    }
    if (query.targetType) {
      clauses.push('target_type = ?');
      params.push(query.targetType);
    }
    if (query.targetId) {
      clauses.push('target_id = ?');
      params.push(query.targetId);
    }

    const where = `WHERE ${clauses.join(' AND ')}`;
    const limit = Math.max(1, Math.min(100, Math.floor(query.limit ?? 25)));
    const offset = Math.max(0, Math.min(10_000, Math.floor(query.offset ?? 0)));

    const totalRow = conn
      .prepare(`SELECT COUNT(*) AS cnt FROM splunk_es_mutation_requests ${where}`)
      .get(...params) as { cnt?: number } | undefined;
    const total = Number(totalRow?.cnt ?? 0);

    const rows = conn
      .prepare(
        `SELECT * FROM splunk_es_mutation_requests
         ${where}
         ORDER BY created_at DESC, rowid DESC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset) as unknown as MutationRequestRow[];

    return {
      integrationId,
      mutations: Object.freeze(rows.map(mapRowToRecord)),
      total,
      limit,
      offset,
    };
  }

  private mustGetById(mutationId: string): SplunkEsMutationRecord {
    const row = this.db
      .getConnection()
      .prepare('SELECT * FROM splunk_es_mutation_requests WHERE id = ?')
      .get(mutationId) as MutationRequestRow | undefined;
    if (!row) {
      throw new Error(`Splunk ES mutation ledger row "${mutationId}" not found.`);
    }
    return mapRowToRecord(row);
  }
}
