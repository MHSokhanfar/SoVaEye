import {
  DeliveryError,
  TERMINAL_DELIVERY_STATUSES,
  type DeliveryLifecycleStatus,
} from './types.ts';

const ALLOWED_TRANSITIONS: Record<
  DeliveryLifecycleStatus,
  ReadonlySet<DeliveryLifecycleStatus>
> = {
  queued: new Set<DeliveryLifecycleStatus>(['processing', 'cancelled']),
  processing: new Set<DeliveryLifecycleStatus>([
    'delivered',
    'retry_scheduled',
    'dead_letter',
    'permanently_failed',
    'cancelled',
  ]),
  retry_scheduled: new Set<DeliveryLifecycleStatus>(['processing', 'cancelled']),
  dead_letter: new Set<DeliveryLifecycleStatus>(['queued']),
  permanently_failed: new Set<DeliveryLifecycleStatus>(['queued']),
  cancelled: new Set<DeliveryLifecycleStatus>(['queued']),
  delivered: new Set<DeliveryLifecycleStatus>([]),
};

const MANUAL_RETRY_ELIGIBLE_STATUSES: ReadonlySet<DeliveryLifecycleStatus> =
  new Set(['dead_letter', 'permanently_failed', 'cancelled']);

const CANCEL_ELIGIBLE_STATUSES: ReadonlySet<DeliveryLifecycleStatus> = new Set([
  'queued',
  'retry_scheduled',
  'processing',
]);

/**
 * Enforces explicit lifecycle transitions across all 7 delivery states.
 */
export class DeliveryStatusManager {
  canTransition(
    from: DeliveryLifecycleStatus,
    to: DeliveryLifecycleStatus
  ): boolean {
    return ALLOWED_TRANSITIONS[from]?.has(to) ?? false;
  }

  assertTransition(
    from: DeliveryLifecycleStatus,
    to: DeliveryLifecycleStatus
  ): void {
    if (!this.canTransition(from, to)) {
      throw new DeliveryError(
        'DELIVERY_INVALID_STATE_TRANSITION',
        409,
        `Delivery cannot transition from "${from}" to "${to}".`
      );
    }
  }

  isTerminal(status: DeliveryLifecycleStatus): boolean {
    return TERMINAL_DELIVERY_STATUSES.has(status);
  }

  isManualRetryEligible(status: DeliveryLifecycleStatus): boolean {
    return MANUAL_RETRY_ELIGIBLE_STATUSES.has(status);
  }

  isCancelEligible(status: DeliveryLifecycleStatus): boolean {
    return CANCEL_ELIGIBLE_STATUSES.has(status);
  }
}
