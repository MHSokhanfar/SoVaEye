import type { AuditLogService, AuditOutcome } from '../../ops/auditLog.ts';
import type {
  DeliveryFailureCategory,
  DeliveryLifecycleStatus,
  DeliveryRecord,
} from './types.ts';

export type DeliveryAuditAction =
  | 'delivery.created'
  | 'delivery.started'
  | 'delivery.succeeded'
  | 'delivery.failed'
  | 'delivery.retried'
  | 'delivery.cancelled'
  | 'delivery.dead_lettered'
  | 'delivery.config_updated';

/**
 * Emits structured, secret-free operational audit events for the delivery engine.
 * Never logs credentials, authorization headers, or full sensitive payloads.
 */
export class DeliveryAuditService {
  private readonly auditLog: AuditLogService;

  constructor(auditLog: AuditLogService) {
    this.auditLog = auditLog;
  }

  private emit(params: {
    action: DeliveryAuditAction;
    actorId?: string | null;
    targetResource: string;
    outcome: AuditOutcome;
    correlationId?: string | null;
    metadata?: Record<string, unknown>;
  }): void {
    try {
      this.auditLog.record({
        actorId: params.actorId ?? 'system:delivery_worker',
        action: params.action,
        targetResource: params.targetResource,
        outcome: params.outcome,
        correlationId: params.correlationId ?? undefined,
        metadata: params.metadata ?? {},
      });
    } catch {
      // Audit logging should never crash background delivery processing
    }
  }

  recordCreated(
    delivery: DeliveryRecord,
    actorId: string | null,
    deduplicated: boolean
  ): void {
    this.emit({
      action: 'delivery.created',
      actorId: actorId ?? 'operator',
      targetResource: `delivery:${delivery.id}`,
      outcome: 'success',
      correlationId: delivery.eventId,
      metadata: {
        deliveryId: delivery.id,
        providerType: delivery.providerType,
        destinationHost: delivery.destinationHost,
        destinationRef: delivery.destinationRef,
        eventId: delivery.eventId,
        eventType: delivery.eventType,
        payloadBytes: delivery.payloadBytes,
        payloadSha256: delivery.payloadSha256,
        idempotencyKeyPresent: Boolean(delivery.idempotencyKey),
        deduplicated,
      },
    });
  }

  recordStarted(
    delivery: DeliveryRecord,
    workerId: string,
    attemptNumber: number
  ): void {
    this.emit({
      action: 'delivery.started',
      actorId: `worker:${workerId}`,
      targetResource: `delivery:${delivery.id}`,
      outcome: 'success',
      correlationId: delivery.eventId,
      metadata: {
        deliveryId: delivery.id,
        providerType: delivery.providerType,
        destinationHost: delivery.destinationHost,
        eventType: delivery.eventType,
        attemptNumber,
        maxAttempts: delivery.maxAttempts,
      },
    });
  }

  recordSucceeded(
    delivery: DeliveryRecord,
    workerId: string,
    attemptNumber: number,
    httpStatus: number | null,
    durationMs: number
  ): void {
    this.emit({
      action: 'delivery.succeeded',
      actorId: `worker:${workerId}`,
      targetResource: `delivery:${delivery.id}`,
      outcome: 'success',
      correlationId: delivery.eventId,
      metadata: {
        deliveryId: delivery.id,
        providerType: delivery.providerType,
        destinationHost: delivery.destinationHost,
        eventType: delivery.eventType,
        attemptNumber,
        httpStatus,
        durationMs,
      },
    });
  }

  recordFailed(params: {
    delivery: DeliveryRecord;
    workerId: string;
    attemptNumber: number;
    httpStatus: number | null;
    durationMs: number;
    failureCategory: DeliveryFailureCategory;
    nextStatus: DeliveryLifecycleStatus;
    nextRetryAt: string | null;
    errorMessage: string | null;
  }): void {
    const outcome: AuditOutcome =
      params.failureCategory === 'network_timeout' ? 'timed_out' : 'failure';
    this.emit({
      action: 'delivery.failed',
      actorId: `worker:${params.workerId}`,
      targetResource: `delivery:${params.delivery.id}`,
      outcome,
      correlationId: params.delivery.eventId,
      metadata: {
        deliveryId: params.delivery.id,
        providerType: params.delivery.providerType,
        destinationHost: params.delivery.destinationHost,
        eventType: params.delivery.eventType,
        attemptNumber: params.attemptNumber,
        httpStatus: params.httpStatus,
        durationMs: params.durationMs,
        failureCategory: params.failureCategory,
        nextStatus: params.nextStatus,
        nextRetryAt: params.nextRetryAt,
        errorMessage: params.errorMessage,
      },
    });

    if (params.nextStatus === 'dead_letter') {
      this.emit({
        action: 'delivery.dead_lettered',
        actorId: `worker:${params.workerId}`,
        targetResource: `delivery:${params.delivery.id}`,
        outcome: 'failure',
        correlationId: params.delivery.eventId,
        metadata: {
          deliveryId: params.delivery.id,
          providerType: params.delivery.providerType,
          destinationHost: params.delivery.destinationHost,
          eventType: params.delivery.eventType,
          attemptCount: params.attemptNumber,
          maxAttempts: params.delivery.maxAttempts,
          failureCategory: params.failureCategory,
          httpStatus: params.httpStatus,
        },
      });
    }
  }

  recordManualRetry(
    delivery: DeliveryRecord,
    previousStatus: DeliveryLifecycleStatus,
    actorId: string | null
  ): void {
    this.emit({
      action: 'delivery.retried',
      actorId: actorId ?? 'operator',
      targetResource: `delivery:${delivery.id}`,
      outcome: 'success',
      correlationId: delivery.eventId,
      metadata: {
        deliveryId: delivery.id,
        providerType: delivery.providerType,
        destinationHost: delivery.destinationHost,
        eventType: delivery.eventType,
        previousStatus,
        nextStatus: delivery.status,
      },
    });
  }

  recordCancelled(
    delivery: DeliveryRecord,
    previousStatus: DeliveryLifecycleStatus,
    actorId: string | null,
    reason: string
  ): void {
    this.emit({
      action: 'delivery.cancelled',
      actorId: actorId ?? 'operator',
      targetResource: `delivery:${delivery.id}`,
      outcome: 'cancelled',
      correlationId: delivery.eventId,
      metadata: {
        deliveryId: delivery.id,
        providerType: delivery.providerType,
        destinationHost: delivery.destinationHost,
        eventType: delivery.eventType,
        previousStatus,
        reason,
      },
    });
  }

  recordConfigUpdated(
    actorId: string | null,
    summary: Record<string, unknown>
  ): void {
    this.emit({
      action: 'delivery.config_updated',
      actorId: actorId ?? 'operator',
      targetResource: 'sovaeye:delivery_engine_config',
      outcome: 'success',
      metadata: summary,
    });
  }
}
