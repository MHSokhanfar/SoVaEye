import type {
  DeliveryFailureCategory,
  DeliveryLifecycleStatus,
} from './types.ts';

const RETRYABLE_CATEGORIES: ReadonlySet<DeliveryFailureCategory> = new Set([
  'network_timeout',
  'connection_refused',
  'connection_failed',
  'dns_failure',
  'http_408',
  'http_429',
  'http_5xx',
  'interrupted_by_restart',
]);

const NON_RETRYABLE_CATEGORIES: ReadonlySet<DeliveryFailureCategory> = new Set([
  'invalid_destination',
  'invalid_payload',
  'unsupported_provider',
  'ssrf_policy_rejected',
  'redirect_rejected',
  'tls_validation_failed',
  'http_400',
  'http_401',
  'http_403',
  'http_4xx',
  'response_too_large',
  'worker_cancelled',
  'unknown_error',
]);

const MAX_PARSED_RETRY_AFTER_SECONDS = 86_400; // 24h raw parse ceiling before maxBackoffMs clamp

export interface RetryPolicyOptions {
  readonly baseBackoffMs?: number;
  readonly maxBackoffMs?: number;
  readonly randomFn?: () => number;
}

export interface RetryDecisionInput {
  readonly attemptCount: number;
  readonly maxAttempts: number;
  readonly failureCategory: DeliveryFailureCategory;
  readonly retryAfterSeconds: number | null;
  readonly nowMs?: number;
}

export interface RetryDecision {
  readonly retryable: boolean;
  readonly nextStatus: Extract<
    DeliveryLifecycleStatus,
    'retry_scheduled' | 'dead_letter' | 'permanently_failed' | 'cancelled'
  >;
  readonly nextRetryAt: string | null;
  readonly delayMs: number | null;
}

/**
 * Safely parses an HTTP Retry-After header (delta-seconds or HTTP-date).
 * Returns clamped integer seconds or null when missing/invalid.
 */
export function parseRetryAfterSeconds(
  rawHeader: string | undefined | null,
  nowMs = Date.now()
): number | null {
  if (!rawHeader || typeof rawHeader !== 'string') return null;
  const trimmed = rawHeader.trim();
  if (!trimmed) return null;

  if (/^\d+$/.test(trimmed)) {
    const parsed = Number.parseInt(trimmed, 10);
    if (!Number.isFinite(parsed) || parsed < 0) return null;
    return Math.min(MAX_PARSED_RETRY_AFTER_SECONDS, parsed);
  }

  const parsedDateMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedDateMs)) return null;
  const deltaSec = Math.ceil((parsedDateMs - nowMs) / 1000);
  if (deltaSec <= 0) return 0;
  return Math.min(MAX_PARSED_RETRY_AFTER_SECONDS, deltaSec);
}

/**
 * Governs retry eligibility, bounded exponential backoff with jitter,
 * safe Retry-After handling, and dead-letter escalation.
 */
export class DeliveryRetryPolicy {
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly randomFn: () => number;

  constructor(options: RetryPolicyOptions = {}) {
    this.baseBackoffMs = Math.max(100, options.baseBackoffMs ?? 2_000);
    this.maxBackoffMs = Math.max(
      this.baseBackoffMs,
      options.maxBackoffMs ?? 300_000
    );
    this.randomFn = options.randomFn ?? Math.random;
  }

  isRetryable(category: DeliveryFailureCategory): boolean {
    if (NON_RETRYABLE_CATEGORIES.has(category)) return false;
    return RETRYABLE_CATEGORIES.has(category);
  }

  computeNextDelayMs(
    attemptNumber: number,
    retryAfterSeconds: number | null = null
  ): number {
    const expFactor = Math.pow(2, Math.max(0, Math.min(20, attemptNumber - 1)));
    const rawExponential = Math.min(
      this.maxBackoffMs,
      this.baseBackoffMs * expFactor
    );

    // Bounded symmetric jitter [0.75x .. 1.25x] around exponential curve, clamped within [base, max]
    const rand = Math.max(0, Math.min(1, this.randomFn()));
    const jitterMultiplier = 0.75 + rand * 0.5;
    let delayMs = Math.round(rawExponential * jitterMultiplier);
    delayMs = Math.max(this.baseBackoffMs, Math.min(this.maxBackoffMs, delayMs));

    if (
      retryAfterSeconds !== null &&
      Number.isFinite(retryAfterSeconds) &&
      retryAfterSeconds > 0
    ) {
      const retryAfterMs = Math.min(
        this.maxBackoffMs,
        Math.round(retryAfterSeconds * 1000)
      );
      delayMs = Math.max(delayMs, retryAfterMs);
    }

    return Math.max(this.baseBackoffMs, Math.min(this.maxBackoffMs, delayMs));
  }

  decideNextAction(input: RetryDecisionInput): RetryDecision {
    if (input.failureCategory === 'worker_cancelled') {
      return {
        retryable: false,
        nextStatus: 'cancelled',
        nextRetryAt: null,
        delayMs: null,
      };
    }

    if (!this.isRetryable(input.failureCategory)) {
      return {
        retryable: false,
        nextStatus: 'permanently_failed',
        nextRetryAt: null,
        delayMs: null,
      };
    }

    if (input.attemptCount >= input.maxAttempts) {
      return {
        retryable: false,
        nextStatus: 'dead_letter',
        nextRetryAt: null,
        delayMs: null,
      };
    }

    const nowMs = input.nowMs ?? Date.now();
    const delayMs = this.computeNextDelayMs(
      input.attemptCount,
      input.retryAfterSeconds
    );
    return {
      retryable: true,
      nextStatus: 'retry_scheduled',
      nextRetryAt: new Date(nowMs + delayMs).toISOString(),
      delayMs,
    };
  }
}
