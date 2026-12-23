import type { DeliveryEventSeverity } from '../delivery/types.ts';
import {
  SLACK_SUBSCRIBABLE_EVENT_TYPES,
  SlackIntegrationError,
  type SlackEventCatalogEntry,
  type SlackEventType,
} from './types.ts';

/**
 * Authoritative catalog of verified SoVaEye operational events that may be
 * subscribed to by Enterprise Slack Integrations.
 * Every entry maps directly to an actual event producer in the SoVaEye backend.
 */
export const SOVAEYE_SLACK_EVENT_CATALOG: readonly SlackEventCatalogEntry[] = [
  {
    eventType: 'finding.created',
    label: 'Security Finding Created',
    category: 'findings',
    description:
      'Emitted when a completed assessment persists a verified security finding meeting the integration severity threshold.',
    producerSource: 'AssessmentLifecycleManager (src/ops/assessmentManager.ts)',
    supportsMinSeverity: true,
  },
  {
    eventType: 'finding.severity_changed',
    label: 'Finding Severity Changed',
    category: 'findings',
    description:
      'Emitted when a recurring finding on the same target changes severity relative to the previous completed assessment.',
    producerSource: 'AssessmentLifecycleManager (src/ops/assessmentManager.ts)',
    supportsMinSeverity: true,
  },
  {
    eventType: 'assessment.completed',
    label: 'Assessment Completed',
    category: 'assessments',
    description:
      'Emitted when a Web/API security assessment completes and its findings summary is persisted to SQLite.',
    producerSource: 'AssessmentLifecycleManager (src/ops/assessmentManager.ts)',
    supportsMinSeverity: false,
  },
  {
    eventType: 'assessment.failed',
    label: 'Assessment Failed',
    category: 'assessments',
    description:
      'Emitted when a Web/API security assessment fails or exceeds its configured execution timeout.',
    producerSource: 'AssessmentLifecycleManager (src/ops/assessmentManager.ts)',
    supportsMinSeverity: false,
  },
  {
    eventType: 'infrastructure.assessment_completed',
    label: 'Infrastructure Assessment Completed',
    category: 'infrastructure',
    description:
      'Emitted when an authorized read-only infrastructure adapter collection run completes.',
    producerSource: 'POST /api/infrastructure/connections/collect (server.ts)',
    supportsMinSeverity: false,
  },
  {
    eventType: 'delivery.dead_lettered',
    label: 'Webhook Delivery Dead-Lettered',
    category: 'delivery',
    description:
      'Emitted when a non-Slack outbound webhook delivery exhausts all automatic retries and enters the dead-letter queue (loop-guarded).',
    producerSource: 'DeliveryWorker / DeliveryEngine (src/integrations/delivery/)',
    supportsMinSeverity: false,
  },
] as const;

const VALID_EVENT_SET: ReadonlySet<string> = new Set(
  SLACK_SUBSCRIBABLE_EVENT_TYPES
);

export const SEVERITY_RANK: Readonly<Record<DeliveryEventSeverity, number>> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const VALID_SEVERITY_SET: ReadonlySet<string> = new Set(
  Object.keys(SEVERITY_RANK)
);

export function isVerifiedSoVaEyeEvent(eventType: string): eventType is SlackEventType {
  return VALID_EVENT_SET.has(eventType);
}

/**
 * Validates that every requested subscription exists in the verified SoVaEye
 * event catalog and rejects duplicate event registrations cleanly.
 */
export function validateEventSubscriptions(
  rawSubscriptions: unknown
): SlackEventType[] {
  if (!Array.isArray(rawSubscriptions)) {
    throw new SlackIntegrationError(
      'SLACK_INVALID_SUBSCRIPTIONS',
      400,
      'subscriptions must be an array of verified SoVaEye event types.'
    );
  }

  const seen = new Set<string>();
  const validated: SlackEventType[] = [];

  for (const item of rawSubscriptions) {
    if (typeof item !== 'string' || !item.trim()) {
      throw new SlackIntegrationError(
        'SLACK_INVALID_EVENT_SUBSCRIPTION',
        400,
        'Each event subscription must be a non-empty string.'
      );
    }
    const cleaned = item.trim();
    if (!isVerifiedSoVaEyeEvent(cleaned)) {
      throw new SlackIntegrationError(
        'SLACK_INVALID_EVENT_SUBSCRIPTION',
        400,
        `Event "${cleaned}" is not a verified SoVaEye event. Supported events: ${SLACK_SUBSCRIBABLE_EVENT_TYPES.join(', ')}.`
      );
    }
    if (seen.has(cleaned)) {
      throw new SlackIntegrationError(
        'SLACK_DUPLICATE_EVENT_SUBSCRIPTION',
        400,
        `Duplicate event subscription "${cleaned}" is not permitted.`
      );
    }
    seen.add(cleaned);
    validated.push(cleaned);
  }

  return validated;
}

export function validateMinSeverity(raw: unknown): DeliveryEventSeverity {
  if (raw === undefined || raw === null || raw === '') return 'low';
  if (typeof raw !== 'string') {
    throw new SlackIntegrationError(
      'SLACK_INVALID_SEVERITY',
      400,
      'minSeverity must be one of critical, high, medium, low, or info.'
    );
  }
  const normalized = raw.trim().toLowerCase();
  if (!VALID_SEVERITY_SET.has(normalized)) {
    throw new SlackIntegrationError(
      'SLACK_INVALID_SEVERITY',
      400,
      `Invalid minSeverity "${raw}". Expected one of: critical, high, medium, low, info.`
    );
  }
  return normalized as DeliveryEventSeverity;
}

export function meetsSeverityThreshold(
  eventSeverity: DeliveryEventSeverity | null | undefined,
  minSeverity: DeliveryEventSeverity
): boolean {
  if (!eventSeverity) return true;
  const evRank = SEVERITY_RANK[eventSeverity] ?? 1;
  const minRank = SEVERITY_RANK[minSeverity] ?? 2;
  return evRank >= minRank;
}
