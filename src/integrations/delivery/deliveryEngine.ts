import type { AuditLogService } from '../../ops/auditLog.ts';
import type { OperationalDatabase } from '../../ops/database.ts';
import type {
  DnsResolverAdapter,
  PinnedTransportAdapter,
} from '../../network/safeHttpClient.ts';
import { DeliveryAuditService } from './deliveryAuditService.ts';
import { loadDeliveryEngineConfig } from './deliveryConfig.ts';
import { DeliveryEndpointSecurity } from './deliveryEndpointSecurity.ts';
import { DeliveryPayloadValidator } from './deliveryPayloadValidator.ts';
import { DeliveryQueueRepository } from './deliveryQueueRepository.ts';
import { DeliveryRetryPolicy } from './deliveryRetryPolicy.ts';
import { DeliveryStatusManager } from './deliveryStatusManager.ts';
import {
  DeliveryWorker,
  type DeadLetterEventListener,
} from './deliveryWorker.ts';
import { GenericHttpsWebhookProvider } from './genericHttpsWebhookProvider.ts';
import {
  DeliveryError,
  PLANNED_FUTURE_DELIVERY_PROVIDERS,
  SUPPORTED_DELIVERY_PROVIDER_TYPES,
  type DeliveryEngineConfig,
  type DeliveryHealthReport,
  type DeliveryListFilters,
  type DeliveryListPage,
  type DeliveryProvider,
  type DeliveryProviderType,
  type DeliveryRecord,
  type DeliveryRecordDetail,
  type DeliveryStats,
  type EnqueueDeliveryInput,
  type EnqueueDeliveryResult,
  type EnqueueProviderDeliveryInput,
} from './types.ts';

const SAFE_IDEMPOTENCY_KEY_PATTERN = /^[a-zA-Z0-9._:/-]{1,128}$/;

export interface DeliveryEngineOptions {
  readonly db: OperationalDatabase;
  readonly auditLog: AuditLogService;
  readonly config?: DeliveryEngineConfig;
  readonly env?: Record<string, string | undefined>;
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
  readonly randomFn?: () => number;
  readonly workerId?: string;
}

/**
 * Top-level facade for the SoVaEye Enterprise Webhook Delivery Engine (Stage 8O-A).
 *
 * Coordinates destination security, normalized payload validation & redaction,
 * persistent SQLite queue lifecycle, idempotency deduplication, bounded worker
 * processing, restart orphan recovery, retention purging, and operational auditing.
 *
 * Semantics note: Provides at-least-once outbound delivery with idempotency keys
 * (`X-SoVaEye-Idempotency-Key` + `X-SoVaEye-Delivery-Id`). Remote webhook receivers
 * must deduplicate using those headers; exactly-once remote delivery is not claimed.
 */
export class DeliveryEngine {
  readonly config: DeliveryEngineConfig;
  readonly endpointSecurity: DeliveryEndpointSecurity;
  readonly payloadValidator: DeliveryPayloadValidator;
  readonly retryPolicy: DeliveryRetryPolicy;
  readonly statusManager: DeliveryStatusManager;
  readonly repository: DeliveryQueueRepository;
  readonly audit: DeliveryAuditService;
  readonly worker: DeliveryWorker;

  private readonly providers = new Map<DeliveryProviderType, DeliveryProvider>();
  private recoveredOrphansOnBoot = 0;
  private purgedExpiredOnBoot = 0;

  constructor(options: DeliveryEngineOptions) {
    this.config =
      options.config ?? loadDeliveryEngineConfig(options.env ?? process.env);
    this.endpointSecurity = new DeliveryEndpointSecurity(
      this.config.allowedHosts
    );
    this.payloadValidator = new DeliveryPayloadValidator(
      this.config.maxPayloadBytes
    );
    this.retryPolicy = new DeliveryRetryPolicy({
      baseBackoffMs: this.config.baseBackoffMs,
      maxBackoffMs: this.config.maxBackoffMs,
      randomFn: options.randomFn,
    });
    this.statusManager = new DeliveryStatusManager();
    this.repository = new DeliveryQueueRepository(
      options.db,
      this.statusManager
    );
    this.audit = new DeliveryAuditService(options.auditLog);

    const genericHttpsProvider = new GenericHttpsWebhookProvider({
      endpointSecurity: this.endpointSecurity,
      dnsResolver: options.dnsResolver,
      transport: options.transport,
    });
    this.providers.set(genericHttpsProvider.providerType, genericHttpsProvider);

    this.worker = new DeliveryWorker({
      workerId: options.workerId,
      repository: this.repository,
      retryPolicy: this.retryPolicy,
      audit: this.audit,
      getProvider: (type) => this.providers.get(type),
      config: this.config,
    });
  }

  /**
   * Executes startup maintenance: recovers orphaned `processing` rows from prior
   * crash/restart and purges terminal deliveries older than `retentionDays`.
   */
  runStartupMaintenance(nowIso = new Date().toISOString()): {
    recoveredOrphans: number;
    purgedExpired: number;
  } {
    this.recoveredOrphansOnBoot =
      this.repository.recoverOrphanedProcessing(nowIso);
    this.purgedExpiredOnBoot = this.repository.purgeExpiredDeliveries(
      this.config.retentionDays,
      nowIso
    );
    return {
      recoveredOrphans: this.recoveredOrphansOnBoot,
      purgedExpired: this.purgedExpiredOnBoot,
    };
  }

  recoverStaleProcessingLeases(
    leaseTtlMs = Math.max(120_000, this.config.requestTimeoutMs * 4),
    nowIso = new Date().toISOString()
  ): number {
    return this.repository.recoverStaleProcessingLeases(leaseTtlMs, nowIso);
  }

  startWorker(): void {
    this.worker.start();
  }

  async stopWorker(
    timeoutMs = 3_500
  ): Promise<{ drained: number; aborted: number }> {
    return this.worker.stop(timeoutMs);
  }

  async processBatchOnce(nowIso?: string): Promise<number> {
    return this.worker.processBatchOnce(nowIso);
  }

  registerProvider(provider: DeliveryProvider): void {
    this.providers.set(provider.providerType, provider);
  }

  getProvider(providerType: DeliveryProviderType): DeliveryProvider | undefined {
    return this.providers.get(providerType);
  }

  setDeadLetterListener(listener: DeadLetterEventListener | undefined): void {
    this.worker.setDeadLetterListener(listener);
  }

  private resolveProviderType(rawProviderType?: string): DeliveryProviderType {
    const cleaned = (rawProviderType ?? 'generic_https_webhook')
      .trim()
      .toLowerCase();
    if (cleaned === 'generic_https_webhook') {
      return 'generic_https_webhook';
    }
    if (cleaned === 'slack_incoming_webhook') {
      throw new DeliveryError(
        'DELIVERY_USE_SLACK_INTEGRATION_API',
        400,
        'Slack Incoming Webhook deliveries must be configured via /api/integrations/slack so webhook URLs remain encrypted in SecretVault.',
        'unsupported_provider'
      );
    }
    if (cleaned === 'splunk_hec') {
      throw new DeliveryError(
        'DELIVERY_USE_SPLUNK_INTEGRATION_PROVIDER',
        400,
        'Splunk HEC deliveries must use a configured Splunk integration (splunk-hec://<id>) via enqueueForProvider so HEC tokens remain encrypted in SecretVault.',
        'unsupported_provider'
      );
    }
    if (
      (PLANNED_FUTURE_DELIVERY_PROVIDERS as readonly string[]).includes(cleaned)
    ) {
      throw new DeliveryError(
        'DELIVERY_PROVIDER_PLANNED_UNAVAILABLE',
        400,
        `Provider "${cleaned}" is not directly enqueueable via /api/integrations/deliveries. Use "generic_https_webhook" or configured integrations.`,
        'unsupported_provider'
      );
    }
    throw new DeliveryError(
      'DELIVERY_UNSUPPORTED_PROVIDER',
      400,
      `Unsupported delivery provider "${cleaned}". Supported providers: ${SUPPORTED_DELIVERY_PROVIDER_TYPES.join(', ')}.`,
      'unsupported_provider'
    );
  }

  enqueue(
    input: EnqueueDeliveryInput,
    actorId: string | null = null
  ): EnqueueDeliveryResult {
    const providerType = this.resolveProviderType(input?.providerType);
    const destination = this.endpointSecurity.validateDestination(
      input?.destinationUrl
    );
    return this.enqueueForProvider(
      {
        providerType,
        destinationUrl: destination.canonicalUrl,
        destinationHost: destination.hostname,
        destinationRef: destination.destinationRef,
        eventType: input.eventType,
        eventId: input.eventId,
        eventTimestamp: input.eventTimestamp,
        severity: input.severity,
        metadata: input.metadata,
        data: input.data,
        idempotencyKey: input.idempotencyKey,
        maxAttempts: input.maxAttempts,
      },
      actorId
    );
  }

  /**
   * Enqueues a normalized event for any registered internal DeliveryProvider
   * (e.g. `generic_https_webhook` or encrypted `slack_incoming_webhook`).
   * Callers for secret-backed providers must supply a non-secret logical
   * `destinationUrl` and masked `destinationRef` so secrets never enter SQLite.
   */
  enqueueForProvider(
    input: EnqueueProviderDeliveryInput,
    actorId: string | null = null
  ): EnqueueDeliveryResult {
    if (!this.providers.has(input.providerType)) {
      throw new DeliveryError(
        'DELIVERY_UNSUPPORTED_PROVIDER',
        400,
        `Delivery provider "${input.providerType}" is not registered.`,
        'unsupported_provider'
      );
    }

    const validatedPayload = this.payloadValidator.validateAndNormalize({
      providerType: input.providerType,
      destinationUrl: input.destinationUrl,
      eventType: input.eventType,
      eventId: input.eventId,
      eventTimestamp: input.eventTimestamp,
      severity: input.severity,
      metadata: input.metadata,
      data: input.data,
      idempotencyKey: input.idempotencyKey,
      maxAttempts: input.maxAttempts,
    });

    let idempotencyKey: string | null = null;
    if (
      input.idempotencyKey !== undefined &&
      input.idempotencyKey !== null &&
      String(input.idempotencyKey).trim() !== ''
    ) {
      const candidate = String(input.idempotencyKey).trim();
      if (!SAFE_IDEMPOTENCY_KEY_PATTERN.test(candidate)) {
        throw new DeliveryError(
          'DELIVERY_INVALID_IDEMPOTENCY_KEY',
          400,
          'idempotencyKey must be 1-128 characters using letters, numbers, dots, underscores, colons, slashes, or hyphens.',
          'invalid_payload'
        );
      }
      idempotencyKey = candidate;
    }

    let maxAttempts = this.config.maxAttempts;
    if (input.maxAttempts !== undefined && input.maxAttempts !== null) {
      const parsed = Number(input.maxAttempts);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 10) {
        throw new DeliveryError(
          'DELIVERY_INVALID_MAX_ATTEMPTS',
          400,
          'maxAttempts must be an integer between 1 and 10.',
          'invalid_payload'
        );
      }
      maxAttempts = parsed;
    }

    const result = this.repository.enqueue({
      providerType: input.providerType,
      destinationUrl: input.destinationUrl,
      destinationHost: input.destinationHost,
      destinationRef: input.destinationRef,
      eventId: validatedPayload.envelope.eventId,
      eventType: validatedPayload.envelope.eventType,
      severity: validatedPayload.envelope.severity ?? null,
      schemaVersion: validatedPayload.envelope.schemaVersion,
      payloadJson: validatedPayload.payloadJson,
      payloadSha256: validatedPayload.payloadSha256,
      payloadBytes: validatedPayload.payloadBytes,
      maxAttempts,
      idempotencyKey,
      createdBy: actorId,
    });

    this.audit.recordCreated(result.delivery, actorId, result.deduplicated);

    if (!result.deduplicated) {
      this.worker.nudge();
    }

    return result;
  }

  listDeliveries(filters?: DeliveryListFilters): DeliveryListPage {
    return this.repository.listDeliveries(filters);
  }

  getDeliveryDetail(id: string): DeliveryRecordDetail | null {
    return this.repository.getDeliveryDetail(id);
  }

  manualRetry(id: string, actorId: string | null = null): DeliveryRecord {
    const { delivery, previousStatus } = this.repository.manualRetry(id);
    this.audit.recordManualRetry(delivery, previousStatus, actorId);
    this.worker.nudge();
    return delivery;
  }

  cancelDelivery(
    id: string,
    actorId: string | null = null,
    reason = 'Cancelled by operator.'
  ): DeliveryRecord {
    const { delivery, previousStatus } = this.repository.cancelDelivery(
      id,
      reason
    );
    // Abort any in-flight HTTP call for this delivery immediately
    this.worker.abortDelivery(id);
    this.audit.recordCancelled(delivery, previousStatus, actorId, reason);
    return delivery;
  }

  getStats(): DeliveryStats {
    return this.repository.getStats(this.worker.getInFlightCount());
  }

  getHealth(): DeliveryHealthReport {
    const workerHealth = this.worker.getHealth();
    const stats = this.getStats();

    let status: DeliveryHealthReport['status'] = 'healthy';
    if (!this.config.workerEnabled) {
      status = 'disabled';
    } else if (!workerHealth.workerRunning) {
      status = 'degraded';
    }

    return {
      status,
      workerEnabled: this.config.workerEnabled,
      workerRunning: workerHealth.workerRunning,
      workerId: workerHealth.workerId,
      inFlightCount: workerHealth.inFlightCount,
      maxConcurrency: workerHealth.maxConcurrency,
      pollIntervalMs: workerHealth.pollIntervalMs,
      lastPollAt: workerHealth.lastPollAt,
      lastProcessedAt: workerHealth.lastProcessedAt,
      recoveredOrphansOnBoot: this.recoveredOrphansOnBoot,
      purgedExpiredOnBoot: this.purgedExpiredOnBoot,
      allowedHostsConfiguredCount: this.config.allowedHosts.length,
      queuedCount: stats.countsByStatus.queued,
      retryScheduledCount: stats.countsByStatus.retry_scheduled,
      deadLetterCount: stats.deadLetterCount,
      deliverySemanticsNote:
        'At-least-once outbound delivery with idempotency keys (X-SoVaEye-Idempotency-Key). Remote receivers must deduplicate; exactly-once remote delivery is not claimed.',
    };
  }

  getSanitizedConfig(): DeliveryEngineConfig {
    return {
      ...this.config,
      allowedHosts: [...this.config.allowedHosts],
    };
  }
}
