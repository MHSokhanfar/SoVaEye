import type { DeliveryEventSeverity } from '../delivery/types.ts';
import {
  SPLUNK_SUBSCRIBABLE_EVENT_TYPES,
  SplunkIntegrationError,
  type SplunkDefaultSourcetype,
  type SplunkEventCatalogEntry,
  type SplunkEventType,
  type SplunkNormalizedSeverity,
} from './types.ts';

/**
 * Authoritative catalog of verified SoVaEye operational events that may be
 * forwarded to Splunk HEC. Every entry maps directly to an actual verified
 * event producer in the SoVaEye backend.
 */
export const SOVAEYE_SPLUNK_EVENT_CATALOG: readonly SplunkEventCatalogEntry[] = [
  {
    eventType: 'finding.created',
    label: 'Security Finding Created',
    category: 'findings',
    description:
      'Emitted when a completed assessment persists a verified security finding meeting the configured severity threshold.',
    producerSource: 'AssessmentLifecycleManager (src/ops/assessmentManager.ts)',
    defaultSourcetype: 'sovaeye:security:finding',
    supportsMinSeverity: true,
  },
  {
    eventType: 'finding.severity_changed',
    label: 'Finding Severity Changed',
    category: 'findings',
    description:
      'Emitted when a recurring finding on the same target changes severity relative to the previous completed assessment.',
    producerSource: 'AssessmentLifecycleManager (src/ops/assessmentManager.ts)',
    defaultSourcetype: 'sovaeye:security:finding',
    supportsMinSeverity: true,
  },
  {
    eventType: 'assessment.completed',
    label: 'Assessment Completed',
    category: 'assessments',
    description:
      'Emitted when a Web/API security assessment completes and its findings summary is persisted to SQLite.',
    producerSource: 'AssessmentLifecycleManager (src/ops/assessmentManager.ts)',
    defaultSourcetype: 'sovaeye:security:assessment',
    supportsMinSeverity: false,
  },
  {
    eventType: 'assessment.failed',
    label: 'Assessment Failed',
    category: 'assessments',
    description:
      'Emitted when a Web/API security assessment fails or exceeds its configured execution timeout.',
    producerSource: 'AssessmentLifecycleManager (src/ops/assessmentManager.ts)',
    defaultSourcetype: 'sovaeye:security:assessment',
    supportsMinSeverity: false,
  },
  {
    eventType: 'infrastructure.assessment_completed',
    label: 'Infrastructure Assessment Completed',
    category: 'infrastructure',
    description:
      'Emitted when an authorized read-only infrastructure adapter collection run completes.',
    producerSource: 'POST /api/infrastructure/connections/collect (server.ts)',
    defaultSourcetype: 'sovaeye:security:infrastructure',
    supportsMinSeverity: false,
  },
  {
    eventType: 'delivery.dead_lettered',
    label: 'Webhook Delivery Dead-Lettered',
    category: 'delivery',
    description:
      'Emitted when a non-Splunk outbound delivery exhausts all automatic retries and enters the dead-letter queue (loop-guarded).',
    producerSource: 'DeliveryWorker / DeliveryEngine (src/integrations/delivery/)',
    defaultSourcetype: 'sovaeye:security:delivery',
    supportsMinSeverity: false,
  },
] as const;

const EVENT_CATALOG_BY_TYPE: ReadonlyMap<SplunkEventType, SplunkEventCatalogEntry> =
  new Map(SOVAEYE_SPLUNK_EVENT_CATALOG.map((entry) => [entry.eventType, entry]));

const VALID_EVENT_SET: ReadonlySet<string> = new Set(
  SPLUNK_SUBSCRIBABLE_EVENT_TYPES
);

export const SPLUNK_SEVERITY_RANK: Readonly<Record<SplunkNormalizedSeverity, number>> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  informational: 1,
};

const DELIVERY_SEVERITY_RANK: Readonly<Record<DeliveryEventSeverity, number>> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const VALID_MIN_SEVERITIES: ReadonlySet<string> = new Set(
  Object.keys(DELIVERY_SEVERITY_RANK)
);

export function isVerifiedSplunkEvent(
  eventType: string
): eventType is SplunkEventType {
  return VALID_EVENT_SET.has(eventType);
}

export function getDefaultSourcetypeForEvent(
  eventType: SplunkEventType | 'integration.connection_test'
): SplunkDefaultSourcetype {
  if (eventType === 'integration.connection_test') {
    return 'sovaeye:security:healthcheck';
  }
  const entry = EVENT_CATALOG_BY_TYPE.get(eventType);
  return entry ? entry.defaultSourcetype : 'sovaeye:security:assessment';
}

/**
 * Normalizes SoVaEye severity strings consistently to:
 * `critical` | `high` | `medium` | `low` | `informational`.
 */
export function normalizeSplunkSeverity(
  raw: unknown
): SplunkNormalizedSeverity {
  if (typeof raw !== 'string') return 'informational';
  const cleaned = raw.trim().toLowerCase();
  switch (cleaned) {
    case 'critical':
    case 'crit':
      return 'critical';
    case 'high':
      return 'high';
    case 'medium':
    case 'med':
    case 'moderate':
      return 'medium';
    case 'low':
      return 'low';
    case 'info':
    case 'informational':
    case 'information':
    default:
      return 'informational';
  }
}

export function validateSplunkSubscriptions(
  rawSubscriptions: unknown
): SplunkEventType[] {
  if (!Array.isArray(rawSubscriptions)) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_SUBSCRIPTIONS',
      400,
      'subscriptions must be an array of verified SoVaEye event types.'
    );
  }

  const seen = new Set<string>();
  const validated: SplunkEventType[] = [];

  for (const item of rawSubscriptions) {
    if (typeof item !== 'string' || !item.trim()) {
      throw new SplunkIntegrationError(
        'SPLUNK_INVALID_EVENT_SUBSCRIPTION',
        400,
        'Each Splunk event subscription must be a non-empty string.'
      );
    }
    const cleaned = item.trim();
    if (!isVerifiedSplunkEvent(cleaned)) {
      throw new SplunkIntegrationError(
        'SPLUNK_INVALID_EVENT_SUBSCRIPTION',
        400,
        `Event "${cleaned}" is not a verified SoVaEye event. Supported events: ${SPLUNK_SUBSCRIBABLE_EVENT_TYPES.join(', ')}.`
      );
    }
    if (seen.has(cleaned)) {
      throw new SplunkIntegrationError(
        'SPLUNK_DUPLICATE_EVENT_SUBSCRIPTION',
        400,
        `Duplicate Splunk event subscription "${cleaned}" is not permitted.`
      );
    }
    seen.add(cleaned);
    validated.push(cleaned);
  }

  return validated;
}

export function validateSplunkMinSeverity(
  raw: unknown
): DeliveryEventSeverity {
  if (raw === undefined || raw === null || raw === '') return 'low';
  if (typeof raw !== 'string') {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_SEVERITY',
      400,
      'minSeverity must be one of critical, high, medium, low, or info.'
    );
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'informational') return 'info';
  if (!VALID_MIN_SEVERITIES.has(normalized)) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_SEVERITY',
      400,
      `Invalid minSeverity "${raw}". Expected one of: critical, high, medium, low, info.`
    );
  }
  return normalized as DeliveryEventSeverity;
}

export function meetsSplunkSeverityThreshold(
  eventSeverity: DeliveryEventSeverity | SplunkNormalizedSeverity | null | undefined,
  minSeverity: DeliveryEventSeverity
): boolean {
  if (!eventSeverity) return true;
  const normalizedEvent = normalizeSplunkSeverity(eventSeverity);
  const normalizedMin = normalizeSplunkSeverity(minSeverity);
  return SPLUNK_SEVERITY_RANK[normalizedEvent] >= SPLUNK_SEVERITY_RANK[normalizedMin];
}
