import crypto from 'node:crypto';
import type { OperationalDatabase } from '../../ops/database.ts';
import { DeliveryStatusManager } from './deliveryStatusManager.ts';
import {
  DELIVERY_LIFECYCLE_STATUSES,
  DeliveryError,
  type DeliveryAttemptRecord,
  type DeliveryEventSeverity,
  type DeliveryFailureCategory,
  type DeliveryLifecycleStatus,
  type DeliveryListFilters,
  type DeliveryListPage,
  type DeliveryProviderType,
  type DeliveryRecord,
  type DeliveryRecordDetail,
  type DeliveryStats,
} from './types.ts';

interface RawDeliveryRow {
  id: string;
  provider_type: string;
  destination_url: string;
  destination_host: string;
  destination_ref: string;
  event_id: string;
  event_type: string;
  severity: string | null;
  schema_version: string;
  payload_json: string;
  payload_sha256: string;
  payload_bytes: number;
  status: string;
  attempt_count: number;
  max_attempts: number;
  idempotency_key: string | null;
  created_at: string;
  updated_at: string;
  next_retry_at: string | null;
  last_attempt_at: string | null;
  last_http_status: number | null;
  failure_category: string | null;
  last_error_message: string | null;
  completed_at: string | null;
  worker_id: string | null;
  claim_token: string | null;
  claimed_at: string | null;
  created_by: string | null;
}

interface RawAttemptRow {
  id: string;
  delivery_id: string;
  attempt_number: number;
  worker_id: string;
  started_at: string;
  completed_at: string;
  duration_ms: number;
  http_status: number | null;
  outcome: string;
  failure_category: string | null;
  error_message: string | null;
  retry_after_seconds: number | null;
}

export interface ClaimedDelivery {
  readonly delivery: DeliveryRecord;
  readonly payloadJson: string;
  readonly claimToken: string;
  readonly nextAttemptNumber: number;
}

export interface CreateDeliveryRowInput {
  readonly providerType: DeliveryProviderType;
  readonly destinationUrl: string;
  readonly destinationHost: string;
  readonly destinationRef: string;
  readonly eventId: string;
  readonly eventType: string;
  readonly severity: DeliveryEventSeverity | null;
  readonly schemaVersion: string;
  readonly payloadJson: string;
  readonly payloadSha256: string;
  readonly payloadBytes: number;
  readonly maxAttempts: number;
  readonly idempotencyKey: string | null;
  readonly createdBy: string | null;
  readonly nowIso?: string;
}

export interface RecordAttemptTransitionInput {
  readonly deliveryId: string;
  readonly claimToken: string;
  readonly workerId: string;
  readonly attemptNumber: number;
  readonly startedAt: string;
  readonly completedAt: string;
  readonly durationMs: number;
  readonly httpStatus: number | null;
  readonly outcome: DeliveryAttemptRecord['outcome'];
  readonly nextStatus: DeliveryLifecycleStatus;
  readonly nextRetryAt: string | null;
  readonly failureCategory: DeliveryFailureCategory | null;
  readonly errorMessage: string | null;
  readonly retryAfterSeconds: number | null;
}

function mapDeliveryRow(row: RawDeliveryRow): DeliveryRecord {
  return {
    id: row.id,
    providerType: row.provider_type as DeliveryProviderType,
    destinationUrl: row.destination_url,
    destinationHost: row.destination_host,
    destinationRef: row.destination_ref,
    eventId: row.event_id,
    eventType: row.event_type,
    severity: (row.severity as DeliveryEventSeverity | null) ?? null,
    schemaVersion: row.schema_version,
    payloadSha256: row.payload_sha256,
    payloadBytes: Number(row.payload_bytes),
    status: row.status as DeliveryLifecycleStatus,
    attemptCount: Number(row.attempt_count),
    maxAttempts: Number(row.max_attempts),
    idempotencyKey: row.idempotency_key ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    nextRetryAt: row.next_retry_at ?? null,
    lastAttemptAt: row.last_attempt_at ?? null,
    lastHttpStatus:
      row.last_http_status === null || row.last_http_status === undefined
        ? null
        : Number(row.last_http_status),
    failureCategory: (row.failure_category as DeliveryFailureCategory | null) ?? null,
    lastErrorMessage: row.last_error_message ?? null,
    completedAt: row.completed_at ?? null,
    createdBy: row.created_by ?? null,
  };
}

function mapAttemptRow(row: RawAttemptRow): DeliveryAttemptRecord {
  return {
    id: row.id,
    deliveryId: row.delivery_id,
    attemptNumber: Number(row.attempt_number),
    workerId: row.worker_id,
    startedAt: row.started_at,
    completedAt: row.completed_at,
    durationMs: Number(row.duration_ms),
    httpStatus:
      row.http_status === null || row.http_status === undefined
        ? null
        : Number(row.http_status),
    outcome: row.outcome as DeliveryAttemptRecord['outcome'],
    failureCategory: (row.failure_category as DeliveryFailureCategory | null) ?? null,
    errorMessage: row.error_message ?? null,
    retryAfterSeconds:
      row.retry_after_seconds === null || row.retry_after_seconds === undefined
        ? null
        : Number(row.retry_after_seconds),
  };
}

/**
 * Persistent SQLite repository for webhook deliveries and attempt history.
 * Uses transactional BEGIN IMMEDIATE blocks for atomic worker claiming,
 * idempotency deduplication, state transitions, and restart orphan recovery.
 */
export class DeliveryQueueRepository {
  private readonly db: OperationalDatabase;
  private readonly statusManager: DeliveryStatusManager;

  constructor(
    db: OperationalDatabase,
    statusManager = new DeliveryStatusManager()
  ) {
    this.db = db;
    this.statusManager = statusManager;
  }

  enqueue(input: CreateDeliveryRowInput): {
    delivery: DeliveryRecord;
    deduplicated: boolean;
  } {
    const nowIso = input.nowIso ?? new Date().toISOString();
    const id = `dlv_${crypto.randomUUID().replace(/-/g, '')}`;

    try {
      return this.db.runInTransaction(() => {
        const conn = this.db.getConnection();

        if (input.idempotencyKey) {
          const existing = conn
            .prepare(
              'SELECT * FROM webhook_deliveries WHERE idempotency_key = ?'
            )
            .get(input.idempotencyKey) as RawDeliveryRow | undefined;
          if (existing) {
            return {
              delivery: mapDeliveryRow(existing),
              deduplicated: true,
            };
          }
        }

        conn
          .prepare(
            `INSERT INTO webhook_deliveries (
               id, provider_type, destination_url, destination_host, destination_ref,
               event_id, event_type, severity, schema_version,
               payload_json, payload_sha256, payload_bytes,
               status, attempt_count, max_attempts, idempotency_key,
               created_at, updated_at, next_retry_at, last_attempt_at,
               last_http_status, failure_category, last_error_message, completed_at,
               worker_id, claim_token, claimed_at, created_by
             ) VALUES (
               ?, ?, ?, ?, ?,
               ?, ?, ?, ?,
               ?, ?, ?,
               'queued', 0, ?, ?,
               ?, ?, NULL, NULL,
               NULL, NULL, NULL, NULL,
               NULL, NULL, NULL, ?
             )`
          )
          .run(
            id,
            input.providerType,
            input.destinationUrl,
            input.destinationHost,
            input.destinationRef,
            input.eventId,
            input.eventType,
            input.severity,
            input.schemaVersion,
            input.payloadJson,
            input.payloadSha256,
            input.payloadBytes,
            input.maxAttempts,
            input.idempotencyKey,
            nowIso,
            nowIso,
            input.createdBy
          );

        const created = conn
          .prepare('SELECT * FROM webhook_deliveries WHERE id = ?')
          .get(id) as unknown as RawDeliveryRow;
        return {
          delivery: mapDeliveryRow(created),
          deduplicated: false,
        };
      });
    } catch (err) {
      // Handle race on UNIQUE(idempotency_key)
      const message = err instanceof Error ? err.message : String(err);
      if (input.idempotencyKey && /UNIQUE constraint failed/i.test(message)) {
        const existing = this.db
          .getConnection()
          .prepare('SELECT * FROM webhook_deliveries WHERE idempotency_key = ?')
          .get(input.idempotencyKey) as RawDeliveryRow | undefined;
        if (existing) {
          return {
            delivery: mapDeliveryRow(existing),
            deduplicated: true,
          };
        }
      }
      throw err;
    }
  }

  /**
   * Atomically claims up to `limit` due deliveries (`queued` or due `retry_scheduled`)
   * inside a `BEGIN IMMEDIATE` transaction so concurrent workers never double-claim.
   */
  claimNextDeliveries(
    workerId: string,
    limit: number,
    nowIso = new Date().toISOString()
  ): ClaimedDelivery[] {
    if (!this.db.isOpen() || limit <= 0) return [];
    const safeLimit = Math.max(1, Math.min(50, Math.floor(limit)));

    return this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const candidates = conn
        .prepare(
          `SELECT id
           FROM webhook_deliveries
           WHERE status = 'queued'
              OR (status = 'retry_scheduled' AND (next_retry_at IS NULL OR next_retry_at <= ?))
           ORDER BY COALESCE(next_retry_at, created_at) ASC, created_at ASC
           LIMIT ?`
        )
        .all(nowIso, safeLimit) as Array<{ id: string }>;

      const claimed: ClaimedDelivery[] = [];
      for (const cand of candidates) {
        const claimToken = `clm_${crypto.randomUUID().replace(/-/g, '')}`;
        const updateRes = conn
          .prepare(
            `UPDATE webhook_deliveries
             SET status = 'processing',
                 worker_id = ?,
                 claim_token = ?,
                 claimed_at = ?,
                 updated_at = ?
             WHERE id = ?
               AND status IN ('queued', 'retry_scheduled')`
          )
          .run(workerId, claimToken, nowIso, nowIso, cand.id);

        if (Number(updateRes.changes ?? 0) !== 1) {
          continue;
        }

        const row = conn
          .prepare('SELECT * FROM webhook_deliveries WHERE id = ?')
          .get(cand.id) as RawDeliveryRow | undefined;
        if (!row) continue;

        const maxAttemptRow = conn
          .prepare(
            'SELECT COALESCE(MAX(attempt_number), 0) AS max_num FROM webhook_delivery_attempts WHERE delivery_id = ?'
          )
          .get(cand.id) as { max_num?: number } | undefined;
        const nextAttemptNumber = Number(maxAttemptRow?.max_num ?? 0) + 1;

        claimed.push({
          delivery: mapDeliveryRow(row),
          payloadJson: row.payload_json,
          claimToken,
          nextAttemptNumber,
        });
      }

      return claimed;
    });
  }

  recordAttemptAndTransition(input: RecordAttemptTransitionInput): {
    delivery: DeliveryRecord;
    attempt: DeliveryAttemptRecord;
    wasAlreadyCancelled: boolean;
  } {
    const attemptId = `att_${crypto.randomUUID().replace(/-/g, '')}`;
    return this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const current = conn
        .prepare('SELECT * FROM webhook_deliveries WHERE id = ?')
        .get(input.deliveryId) as RawDeliveryRow | undefined;
      if (!current) {
        throw new DeliveryError(
          'DELIVERY_NOT_FOUND',
          404,
          `Delivery "${input.deliveryId}" not found.`
        );
      }

      const wasAlreadyCancelled =
        current.status === 'cancelled' || current.claim_token !== input.claimToken;

      const recordedOutcome: DeliveryAttemptRecord['outcome'] = wasAlreadyCancelled
        ? 'cancelled'
        : input.outcome;
      const recordedCategory: DeliveryFailureCategory | null = wasAlreadyCancelled
        ? 'worker_cancelled'
        : input.failureCategory;
      const recordedError: string | null = wasAlreadyCancelled
        ? current.last_error_message ?? 'Delivery was cancelled while in-flight.'
        : input.errorMessage;

      conn
        .prepare(
          `INSERT INTO webhook_delivery_attempts (
             id, delivery_id, attempt_number, worker_id,
             started_at, completed_at, duration_ms, http_status,
             outcome, failure_category, error_message, retry_after_seconds
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          attemptId,
          input.deliveryId,
          input.attemptNumber,
          input.workerId,
          input.startedAt,
          input.completedAt,
          Math.max(0, Math.round(input.durationMs)),
          input.httpStatus,
          recordedOutcome,
          recordedCategory,
          recordedError ? recordedError.slice(0, 500) : null,
          input.retryAfterSeconds
        );

      if (!wasAlreadyCancelled) {
        this.statusManager.assertTransition(
          current.status as DeliveryLifecycleStatus,
          input.nextStatus
        );
        const isTerminal = this.statusManager.isTerminal(input.nextStatus);
        const newAttemptCount = Number(current.attempt_count) + 1;
        conn
          .prepare(
            `UPDATE webhook_deliveries
             SET status = ?,
                 attempt_count = ?,
                 updated_at = ?,
                 next_retry_at = ?,
                 last_attempt_at = ?,
                 last_http_status = ?,
                 failure_category = ?,
                 last_error_message = ?,
                 completed_at = ?,
                 worker_id = NULL,
                 claim_token = NULL,
                 claimed_at = NULL
             WHERE id = ? AND claim_token = ?`
          )
          .run(
            input.nextStatus,
            newAttemptCount,
            input.completedAt,
            input.nextStatus === 'retry_scheduled' ? input.nextRetryAt : null,
            input.completedAt,
            input.httpStatus,
            input.nextStatus === 'delivered' ? null : input.failureCategory,
            input.nextStatus === 'delivered'
              ? null
              : input.errorMessage
                ? input.errorMessage.slice(0, 500)
                : null,
            isTerminal ? input.completedAt : null,
            input.deliveryId,
            input.claimToken
          );
      }

      const updatedRow = conn
        .prepare('SELECT * FROM webhook_deliveries WHERE id = ?')
        .get(input.deliveryId) as unknown as RawDeliveryRow;
      const attemptRow = conn
        .prepare('SELECT * FROM webhook_delivery_attempts WHERE id = ?')
        .get(attemptId) as unknown as RawAttemptRow;

      return {
        delivery: mapDeliveryRow(updatedRow),
        attempt: mapAttemptRow(attemptRow),
        wasAlreadyCancelled,
      };
    });
  }

  manualRetry(
    id: string,
    nowIso = new Date().toISOString()
  ): { delivery: DeliveryRecord; previousStatus: DeliveryLifecycleStatus } {
    return this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const row = conn
        .prepare('SELECT * FROM webhook_deliveries WHERE id = ?')
        .get(id) as RawDeliveryRow | undefined;
      if (!row) {
        throw new DeliveryError(
          'DELIVERY_NOT_FOUND',
          404,
          `Delivery "${id}" not found.`
        );
      }

      const currentStatus = row.status as DeliveryLifecycleStatus;
      if (!this.statusManager.isManualRetryEligible(currentStatus)) {
        throw new DeliveryError(
          'DELIVERY_RETRY_NOT_ELIGIBLE',
          409,
          `Delivery in status "${currentStatus}" is not eligible for manual retry. Only dead_letter, permanently_failed, or cancelled deliveries can be manually retried.`
        );
      }

      this.statusManager.assertTransition(currentStatus, 'queued');

      conn
        .prepare(
          `UPDATE webhook_deliveries
           SET status = 'queued',
               attempt_count = 0,
               next_retry_at = NULL,
               completed_at = NULL,
               failure_category = NULL,
               last_error_message = NULL,
               worker_id = NULL,
               claim_token = NULL,
               claimed_at = NULL,
               updated_at = ?
           WHERE id = ?`
        )
        .run(nowIso, id);

      const updated = conn
        .prepare('SELECT * FROM webhook_deliveries WHERE id = ?')
        .get(id) as unknown as RawDeliveryRow;

      return {
        delivery: mapDeliveryRow(updated),
        previousStatus: currentStatus,
      };
    });
  }

  cancelDelivery(
    id: string,
    reason = 'Cancelled by operator.',
    nowIso = new Date().toISOString()
  ): { delivery: DeliveryRecord; previousStatus: DeliveryLifecycleStatus } {
    return this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const row = conn
        .prepare('SELECT * FROM webhook_deliveries WHERE id = ?')
        .get(id) as RawDeliveryRow | undefined;
      if (!row) {
        throw new DeliveryError(
          'DELIVERY_NOT_FOUND',
          404,
          `Delivery "${id}" not found.`
        );
      }

      const currentStatus = row.status as DeliveryLifecycleStatus;
      if (!this.statusManager.isCancelEligible(currentStatus)) {
        throw new DeliveryError(
          'DELIVERY_CANCEL_NOT_ELIGIBLE',
          409,
          `Delivery in terminal status "${currentStatus}" cannot be cancelled.`
        );
      }

      this.statusManager.assertTransition(currentStatus, 'cancelled');

      conn
        .prepare(
          `UPDATE webhook_deliveries
           SET status = 'cancelled',
               failure_category = 'worker_cancelled',
               last_error_message = ?,
               completed_at = ?,
               next_retry_at = NULL,
               worker_id = NULL,
               claim_token = NULL,
               claimed_at = NULL,
               updated_at = ?
           WHERE id = ?`
        )
        .run(reason.slice(0, 500), nowIso, nowIso, id);

      const updated = conn
        .prepare('SELECT * FROM webhook_deliveries WHERE id = ?')
        .get(id) as unknown as RawDeliveryRow;

      return {
        delivery: mapDeliveryRow(updated),
        previousStatus: currentStatus,
      };
    });
  }

  /**
   * Recovers rows stuck in `processing` after an abrupt server restart.
   * Re-schedules for immediate retry if attempts remain, or moves to `dead_letter`.
   */
  recoverOrphanedProcessing(nowIso = new Date().toISOString()): number {
    if (!this.db.isOpen()) return 0;
    return this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const orphans = conn
        .prepare(
          `SELECT id, attempt_count, max_attempts
           FROM webhook_deliveries
           WHERE status = 'processing'`
        )
        .all() as Array<{
        id: string;
        attempt_count: number;
        max_attempts: number;
      }>;

      for (const row of orphans) {
        const attempts = Number(row.attempt_count);
        const maxAttempts = Number(row.max_attempts);
        if (attempts >= maxAttempts) {
          conn
            .prepare(
              `UPDATE webhook_deliveries
               SET status = 'dead_letter',
                   failure_category = 'interrupted_by_restart',
                   last_error_message = 'Delivery was interrupted by server restart after reaching maximum attempts and moved to dead-letter queue.',
                   completed_at = ?,
                   next_retry_at = NULL,
                   worker_id = NULL,
                   claim_token = NULL,
                   claimed_at = NULL,
                   updated_at = ?
               WHERE id = ? AND status = 'processing'`
            )
            .run(nowIso, nowIso, row.id);
        } else {
          conn
            .prepare(
              `UPDATE webhook_deliveries
               SET status = 'retry_scheduled',
                   next_retry_at = ?,
                   failure_category = 'interrupted_by_restart',
                   last_error_message = 'Delivery was interrupted by server restart while processing and has been scheduled for recovery retry.',
                   worker_id = NULL,
                   claim_token = NULL,
                   claimed_at = NULL,
                   updated_at = ?
               WHERE id = ? AND status = 'processing'`
            )
            .run(nowIso, nowIso, row.id);
        }
      }

      return orphans.length;
    });
  }

  /**
   * Stage 9H: Expires stale `processing` leases older than `leaseTtlMs` without
   * touching actively executing fresh deliveries. Re-schedules for retry when
   * attempts remain, or escalates to `dead_letter` when `attempt_count >= max_attempts`.
   */
  recoverStaleProcessingLeases(
    leaseTtlMs: number,
    nowIso = new Date().toISOString()
  ): number {
    if (!this.db.isOpen()) return 0;
    const safeLeaseMs = Math.max(10_000, leaseTtlMs);
    const nowMs = Date.parse(nowIso);
    const cutoffIso = new Date(
      (Number.isFinite(nowMs) ? nowMs : Date.now()) - safeLeaseMs
    ).toISOString();

    return this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const staleRows = conn
        .prepare(
          `SELECT id, attempt_count, max_attempts
           FROM webhook_deliveries
           WHERE status = 'processing'
             AND (claimed_at IS NULL OR claimed_at <= ?)`
        )
        .all(cutoffIso) as Array<{
        id: string;
        attempt_count: number;
        max_attempts: number;
      }>;

      for (const row of staleRows) {
        const attempts = Number(row.attempt_count);
        const maxAttempts = Number(row.max_attempts);
        if (attempts >= maxAttempts) {
          conn
            .prepare(
              `UPDATE webhook_deliveries
               SET status = 'dead_letter',
                   failure_category = 'network_timeout',
                   last_error_message = 'Delivery processing lease expired after reaching maximum attempts; moved to dead-letter queue.',
                   completed_at = ?,
                   next_retry_at = NULL,
                   worker_id = NULL,
                   claim_token = NULL,
                   claimed_at = NULL,
                   updated_at = ?
               WHERE id = ? AND status = 'processing'`
            )
            .run(nowIso, nowIso, row.id);
        } else {
          conn
            .prepare(
              `UPDATE webhook_deliveries
               SET status = 'retry_scheduled',
                   next_retry_at = ?,
                   failure_category = 'network_timeout',
                   last_error_message = 'Delivery processing lease expired; re-scheduled within bounded retry limit.',
                   worker_id = NULL,
                   claim_token = NULL,
                   claimed_at = NULL,
                   updated_at = ?
               WHERE id = ? AND status = 'processing'`
            )
            .run(nowIso, nowIso, row.id);
        }
      }

      return staleRows.length;
    });
  }

  purgeExpiredDeliveries(
    retentionDays: number,
    nowIso = new Date().toISOString()
  ): number {
    if (!this.db.isOpen()) return 0;
    const safeDays = Math.max(1, Math.min(365, Math.floor(retentionDays)));
    const cutoffMs = Date.parse(nowIso) - safeDays * 24 * 60 * 60 * 1000;
    const cutoffIso = new Date(cutoffMs).toISOString();

    const result = this.db
      .getConnection()
      .prepare(
        `DELETE FROM webhook_deliveries
         WHERE status IN ('delivered', 'dead_letter', 'cancelled', 'permanently_failed')
           AND COALESCE(completed_at, updated_at) < ?`
      )
      .run(cutoffIso);

    return Number(result.changes ?? 0);
  }

  getById(id: string): DeliveryRecord | null {
    if (!this.db.isOpen()) return null;
    const row = this.db
      .getConnection()
      .prepare('SELECT * FROM webhook_deliveries WHERE id = ?')
      .get(id) as RawDeliveryRow | undefined;
    return row ? mapDeliveryRow(row) : null;
  }

  getDeliveryDetail(id: string): DeliveryRecordDetail | null {
    if (!this.db.isOpen()) return null;
    const conn = this.db.getConnection();
    const row = conn
      .prepare('SELECT * FROM webhook_deliveries WHERE id = ?')
      .get(id) as RawDeliveryRow | undefined;
    if (!row) return null;

    const attempts = conn
      .prepare(
        `SELECT * FROM webhook_delivery_attempts
         WHERE delivery_id = ?
         ORDER BY attempt_number ASC, started_at ASC`
      )
      .all(id) as unknown as RawAttemptRow[];

    let payloadPreview: Record<string, unknown> = {};
    try {
      const parsed = JSON.parse(row.payload_json);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        payloadPreview = parsed as Record<string, unknown>;
      }
    } catch {
      payloadPreview = {};
    }

    return {
      ...mapDeliveryRow(row),
      payloadPreview,
      attempts: attempts.map(mapAttemptRow),
    };
  }

  listDeliveries(filters: DeliveryListFilters = {}): DeliveryListPage {
    if (!this.db.isOpen()) {
      return { deliveries: [], total: 0, limit: 25, offset: 0 };
    }

    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (filters.status) {
      clauses.push('status = ?');
      params.push(filters.status);
    }
    if (filters.providerType) {
      clauses.push('provider_type = ?');
      params.push(filters.providerType);
    }
    if (filters.eventType) {
      clauses.push('event_type LIKE ?');
      params.push(`%${filters.eventType}%`);
    }
    if (filters.destinationUrl) {
      clauses.push('destination_url = ?');
      params.push(filters.destinationUrl);
    }
    if (filters.createdAfter) {
      clauses.push('created_at >= ?');
      params.push(filters.createdAfter);
    }
    if (filters.createdBefore) {
      clauses.push('created_at <= ?');
      params.push(filters.createdBefore);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.max(1, Math.min(100, Number(filters.limit ?? 25)));
    const offset = Math.max(0, Number(filters.offset ?? 0));

    const conn = this.db.getConnection();
    const countRow = conn
      .prepare(`SELECT COUNT(*) AS cnt FROM webhook_deliveries ${where}`)
      .get(...params) as { cnt?: number } | undefined;
    const total = Number(countRow?.cnt ?? 0);

    const rows = conn
      .prepare(
        `SELECT * FROM webhook_deliveries
         ${where}
         ORDER BY created_at DESC, rowid DESC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset) as unknown as RawDeliveryRow[];

    return {
      deliveries: rows.map(mapDeliveryRow),
      total,
      limit,
      offset,
    };
  }

  getStats(activeInFlight = 0): DeliveryStats {
    const countsByStatus: Record<DeliveryLifecycleStatus, number> = {
      queued: 0,
      processing: 0,
      delivered: 0,
      retry_scheduled: 0,
      dead_letter: 0,
      cancelled: 0,
      permanently_failed: 0,
    };

    if (!this.db.isOpen()) {
      return {
        total: 0,
        countsByStatus,
        deadLetterCount: 0,
        activeInFlight,
        last24HoursDelivered: 0,
        last24HoursFailed: 0,
        deliverySemantics: 'at_least_once_with_idempotency_key',
      };
    }

    const conn = this.db.getConnection();
    const rows = conn
      .prepare(
        'SELECT status, COUNT(*) AS cnt FROM webhook_deliveries GROUP BY status'
      )
      .all() as Array<{ status: string; cnt: number }>;

    let total = 0;
    for (const row of rows) {
      const cnt = Number(row.cnt ?? 0);
      total += cnt;
      if (
        (DELIVERY_LIFECYCLE_STATUSES as readonly string[]).includes(row.status)
      ) {
        countsByStatus[row.status as DeliveryLifecycleStatus] = cnt;
      }
    }

    const cutoff24h = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    const delivered24hRow = conn
      .prepare(
        `SELECT COUNT(*) AS cnt FROM webhook_deliveries
         WHERE status = 'delivered' AND completed_at >= ?`
      )
      .get(cutoff24h) as { cnt?: number } | undefined;
    const failed24hRow = conn
      .prepare(
        `SELECT COUNT(*) AS cnt FROM webhook_deliveries
         WHERE status IN ('dead_letter', 'permanently_failed') AND updated_at >= ?`
      )
      .get(cutoff24h) as { cnt?: number } | undefined;

    return {
      total,
      countsByStatus,
      deadLetterCount: countsByStatus.dead_letter,
      activeInFlight,
      last24HoursDelivered: Number(delivered24hRow?.cnt ?? 0),
      last24HoursFailed: Number(failed24hRow?.cnt ?? 0),
      deliverySemantics: 'at_least_once_with_idempotency_key',
    };
  }
}
