import crypto from 'node:crypto';
import type { DeliveryAuditService } from './deliveryAuditService.ts';
import type {
  ClaimedDelivery,
  DeliveryQueueRepository,
} from './deliveryQueueRepository.ts';
import type { DeliveryRetryPolicy } from './deliveryRetryPolicy.ts';
import type {
  DeliveryEngineConfig,
  DeliveryFailureCategory,
  DeliveryProvider,
  DeliveryProviderType,
  DeliveryRecord,
} from './types.ts';

export type DeadLetterEventListener = (
  delivery: DeliveryRecord,
  failureCategory: DeliveryFailureCategory
) => void;

export interface DeliveryWorkerOptions {
  readonly workerId?: string;
  readonly repository: DeliveryQueueRepository;
  readonly retryPolicy: DeliveryRetryPolicy;
  readonly audit: DeliveryAuditService;
  readonly getProvider: (
    providerType: DeliveryProviderType
  ) => DeliveryProvider | undefined;
  readonly config: DeliveryEngineConfig;
  readonly onDeadLettered?: DeadLetterEventListener;
}

export interface DeliveryWorkerHealthSnapshot {
  readonly workerId: string;
  readonly workerRunning: boolean;
  readonly inFlightCount: number;
  readonly maxConcurrency: number;
  readonly pollIntervalMs: number;
  readonly lastPollAt: string | null;
  readonly lastProcessedAt: string | null;
}

/**
 * Bounded, non-blocking background worker for persistent outbound webhook deliveries.
 *
 * Operational invariants:
 * - Never exceeds `workerConcurrency` active outbound requests.
 * - Uses non-overlapping `setTimeout` scheduling with `.unref()` so Node event loop shutdown is clean.
 * - Supports targeted in-flight cancellation via `AbortController`.
 * - Graceful `stop(timeoutMs)` stops scheduling, aborts remaining work after drain deadline, and awaits completion.
 */
export class DeliveryWorker {
  readonly workerId: string;
  private readonly repository: DeliveryQueueRepository;
  private readonly retryPolicy: DeliveryRetryPolicy;
  private readonly audit: DeliveryAuditService;
  private readonly getProvider: (
    providerType: DeliveryProviderType
  ) => DeliveryProvider | undefined;
  private readonly config: DeliveryEngineConfig;

  private running = false;
  private stopping = false;
  private pollTimer: ReturnType<typeof setTimeout> | null = null;
  private pollingNow = false;
  private readonly inFlightControllers = new Map<string, AbortController>();
  private readonly inFlightPromises = new Set<Promise<void>>();
  private lastPollAt: string | null = null;
  private lastProcessedAt: string | null = null;
  private onDeadLettered?: DeadLetterEventListener;

  constructor(options: DeliveryWorkerOptions) {
    this.workerId =
      options.workerId ?? `wrk_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
    this.repository = options.repository;
    this.retryPolicy = options.retryPolicy;
    this.audit = options.audit;
    this.getProvider = options.getProvider;
    this.config = options.config;
    this.onDeadLettered = options.onDeadLettered;
  }

  setDeadLetterListener(listener: DeadLetterEventListener | undefined): void {
    this.onDeadLettered = listener;
  }

  start(): void {
    if (this.running || !this.config.workerEnabled) return;
    this.running = true;
    this.stopping = false;
    this.scheduleNextPoll(10);
  }

  isRunning(): boolean {
    return this.running && !this.stopping;
  }

  getInFlightCount(): number {
    return this.inFlightControllers.size;
  }

  getHealth(): DeliveryWorkerHealthSnapshot {
    return {
      workerId: this.workerId,
      workerRunning: this.isRunning(),
      inFlightCount: this.inFlightControllers.size,
      maxConcurrency: this.config.workerConcurrency,
      pollIntervalMs: this.config.pollIntervalMs,
      lastPollAt: this.lastPollAt,
      lastProcessedAt: this.lastProcessedAt,
    };
  }

  /**
   * Aborts an in-flight delivery attempt immediately if currently executed by this worker.
   */
  abortDelivery(deliveryId: string): boolean {
    const controller = this.inFlightControllers.get(deliveryId);
    if (!controller) return false;
    controller.abort();
    return true;
  }

  /**
   * Nudges the worker to poll immediately when new work is enqueued or retried.
   */
  nudge(): void {
    if (!this.running || this.stopping) return;
    if (this.inFlightControllers.size >= this.config.workerConcurrency) return;
    if (this.pollTimer) {
      clearTimeout(this.pollTimer);
      this.pollTimer = null;
    }
    this.scheduleNextPoll(5);
  }

  /**
   * Claims and executes up to available concurrency slots once.
   * Useful both for the background loop and deterministic test execution.
   */
  async processBatchOnce(nowIso = new Date().toISOString()): Promise<number> {
    if (this.stopping) return 0;
    const availableSlots =
      this.config.workerConcurrency - this.inFlightControllers.size;
    if (availableSlots <= 0) return 0;

    this.lastPollAt = nowIso;
    let claimed: ClaimedDelivery[];
    try {
      claimed = this.repository.claimNextDeliveries(
        this.workerId,
        availableSlots,
        nowIso
      );
    } catch {
      return 0;
    }

    if (claimed.length === 0) return 0;

    const batchPromises: Promise<void>[] = [];
    for (const item of claimed) {
      const task = this.executeClaimedDelivery(item);
      this.inFlightPromises.add(task);
      const tracked = task.finally(() => {
        this.inFlightPromises.delete(task);
      });
      batchPromises.push(tracked);
    }

    await Promise.allSettled(batchPromises);
    return claimed.length;
  }

  private scheduleNextPoll(delayMs: number): void {
    if (!this.running || this.stopping) return;
    if (this.pollTimer) {
      clearTimeout(this.pollTimer);
      this.pollTimer = null;
    }
    this.pollTimer = setTimeout(() => {
      this.pollTimer = null;
      void this.runPollTick();
    }, delayMs);
    if (typeof this.pollTimer.unref === 'function') {
      this.pollTimer.unref();
    }
  }

  private async runPollTick(): Promise<void> {
    if (!this.running || this.stopping || this.pollingNow) return;
    this.pollingNow = true;
    try {
      const processed = await this.processBatchOnce();
      if (this.running && !this.stopping) {
        // If a full batch was processed, poll promptly again; otherwise wait pollIntervalMs
        const nextDelay =
          processed >= this.config.workerConcurrency
            ? Math.min(250, this.config.pollIntervalMs)
            : this.config.pollIntervalMs;
        this.scheduleNextPoll(nextDelay);
      }
    } finally {
      this.pollingNow = false;
    }
  }

  private async executeClaimedDelivery(item: ClaimedDelivery): Promise<void> {
    const { delivery, payloadJson, claimToken, nextAttemptNumber } = item;
    const controller = new AbortController();
    this.inFlightControllers.set(delivery.id, controller);

    const startedAtMs = Date.now();
    const startedAt = new Date(startedAtMs).toISOString();
    this.audit.recordStarted(delivery, this.workerId, nextAttemptNumber);

    try {
      const provider = this.getProvider(delivery.providerType);
      if (!provider) {
        const completedAt = new Date().toISOString();
        const result = this.repository.recordAttemptAndTransition({
          deliveryId: delivery.id,
          claimToken,
          workerId: this.workerId,
          attemptNumber: nextAttemptNumber,
          startedAt,
          completedAt,
          durationMs: Math.max(0, Date.now() - startedAtMs),
          httpStatus: null,
          outcome: 'permanently_failed',
          nextStatus: 'permanently_failed',
          nextRetryAt: null,
          failureCategory: 'unsupported_provider',
          errorMessage: `Delivery provider "${delivery.providerType}" is not registered or unsupported.`,
          retryAfterSeconds: null,
        });
        if (!result.wasAlreadyCancelled) {
          this.audit.recordFailed({
            delivery: result.delivery,
            workerId: this.workerId,
            attemptNumber: nextAttemptNumber,
            httpStatus: null,
            durationMs: result.attempt.durationMs,
            failureCategory: 'unsupported_provider',
            nextStatus: 'permanently_failed',
            nextRetryAt: null,
            errorMessage: result.attempt.errorMessage,
          });
        }
        return;
      }

      const providerResult = await provider.deliver({
        deliveryId: delivery.id,
        destinationUrl: delivery.destinationUrl,
        destinationHost: delivery.destinationHost,
        eventId: delivery.eventId,
        eventType: delivery.eventType,
        schemaVersion: delivery.schemaVersion,
        idempotencyKey: delivery.idempotencyKey,
        attemptNumber: nextAttemptNumber,
        payloadJson,
        timeoutMs: this.config.requestTimeoutMs,
        maxResponseBytes: this.config.maxResponseBytes,
        signal: controller.signal,
      });

      const completedAtMs = Date.now();
      const completedAt = new Date(completedAtMs).toISOString();
      this.lastProcessedAt = completedAt;

      if (providerResult.success) {
        const saved = this.repository.recordAttemptAndTransition({
          deliveryId: delivery.id,
          claimToken,
          workerId: this.workerId,
          attemptNumber: nextAttemptNumber,
          startedAt,
          completedAt,
          durationMs: providerResult.durationMs,
          httpStatus: providerResult.httpStatus,
          outcome: 'delivered',
          nextStatus: 'delivered',
          nextRetryAt: null,
          failureCategory: null,
          errorMessage: null,
          retryAfterSeconds: null,
        });
        if (!saved.wasAlreadyCancelled) {
          this.audit.recordSucceeded(
            saved.delivery,
            this.workerId,
            nextAttemptNumber,
            providerResult.httpStatus,
            providerResult.durationMs
          );
        }
        return;
      }

      const failureCategory: DeliveryFailureCategory =
        providerResult.failureCategory ?? 'unknown_error';
      const newAttemptCount = delivery.attemptCount + 1;
      const decision = this.retryPolicy.decideNextAction({
        attemptCount: newAttemptCount,
        maxAttempts: delivery.maxAttempts,
        failureCategory,
        retryAfterSeconds: providerResult.retryAfterSeconds,
        nowMs: completedAtMs,
      });

      const saved = this.repository.recordAttemptAndTransition({
        deliveryId: delivery.id,
        claimToken,
        workerId: this.workerId,
        attemptNumber: nextAttemptNumber,
        startedAt,
        completedAt,
        durationMs: providerResult.durationMs,
        httpStatus: providerResult.httpStatus,
        outcome: decision.nextStatus,
        nextStatus: decision.nextStatus,
        nextRetryAt: decision.nextRetryAt,
        failureCategory,
        errorMessage: providerResult.errorMessage,
        retryAfterSeconds: providerResult.retryAfterSeconds,
      });

      if (!saved.wasAlreadyCancelled) {
        this.audit.recordFailed({
          delivery: saved.delivery,
          workerId: this.workerId,
          attemptNumber: nextAttemptNumber,
          httpStatus: providerResult.httpStatus,
          durationMs: providerResult.durationMs,
          failureCategory,
          nextStatus: decision.nextStatus,
          nextRetryAt: decision.nextRetryAt,
          errorMessage: providerResult.errorMessage,
        });
        if (decision.nextStatus === 'dead_letter' && this.onDeadLettered) {
          try {
            this.onDeadLettered(saved.delivery, failureCategory);
          } catch {
            // Listener failures must never disrupt the background delivery worker
          }
        }
      }
    } catch {
      // Defensive catch so unexpected repository/provider errors never crash the background loop
      try {
        const completedAtMs = Date.now();
        const completedAt = new Date(completedAtMs).toISOString();
        const decision = this.retryPolicy.decideNextAction({
          attemptCount: delivery.attemptCount + 1,
          maxAttempts: delivery.maxAttempts,
          failureCategory: 'unknown_error',
          retryAfterSeconds: null,
          nowMs: completedAtMs,
        });
        this.repository.recordAttemptAndTransition({
          deliveryId: delivery.id,
          claimToken,
          workerId: this.workerId,
          attemptNumber: nextAttemptNumber,
          startedAt,
          completedAt,
          durationMs: Math.max(0, completedAtMs - startedAtMs),
          httpStatus: null,
          outcome: decision.nextStatus,
          nextStatus: decision.nextStatus,
          nextRetryAt: decision.nextRetryAt,
          failureCategory: 'unknown_error',
          errorMessage: 'Unexpected worker exception during delivery execution.',
          retryAfterSeconds: null,
        });
      } catch {
        // Ignore secondary failure during shutdown/DB close
      }
    } finally {
      this.inFlightControllers.delete(delivery.id);
    }
  }

  /**
   * Stops scheduling new polls, waits for in-flight deliveries up to `timeoutMs`,
   * then aborts any stragglers cleanly.
   */
  async stop(timeoutMs = 3_500): Promise<{ drained: number; aborted: number }> {
    this.stopping = true;
    this.running = false;
    if (this.pollTimer) {
      clearTimeout(this.pollTimer);
      this.pollTimer = null;
    }

    const initialInFlight = this.inFlightPromises.size;
    if (initialInFlight === 0) {
      return { drained: 0, aborted: 0 };
    }

    let timer: ReturnType<typeof setTimeout> | null = null;
    let aborted = 0;

    const allDone = Promise.allSettled(Array.from(this.inFlightPromises));
    const timeoutReached = new Promise<'timeout'>((resolve) => {
      timer = setTimeout(() => resolve('timeout'), Math.max(50, timeoutMs));
    });

    const winner = await Promise.race([
      allDone.then(() => 'drained' as const),
      timeoutReached,
    ]);
    if (timer) clearTimeout(timer);

    if (winner === 'timeout') {
      aborted = this.inFlightControllers.size;
      for (const controller of this.inFlightControllers.values()) {
        controller.abort();
      }
      let settleTimer: ReturnType<typeof setTimeout> | null = null;
      await Promise.race([
        allDone,
        new Promise<void>((resolve) => {
          settleTimer = setTimeout(resolve, 500);
        }),
      ]);
      if (settleTimer) clearTimeout(settleTimer);
    }

    return {
      drained: Math.max(0, initialInFlight - aborted),
      aborted,
    };
  }
}
