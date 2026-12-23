import { createHash } from 'node:crypto';
import type { AuditLogService } from '../../ops/auditLog.ts';
import type { DeliveryEngine } from '../delivery/deliveryEngine.ts';
import {
  DeliveryError,
  type DeliveryEventSeverity,
  type NormalizedEventEnvelope,
} from '../delivery/types.ts';
import { resolveCimMappingProfile } from './cim/index.ts';
import {
  isVerifiedSplunkEvent,
  meetsSplunkSeverityThreshold,
} from './splunkEventCatalog.ts';
import {
  SPLUNK_MAX_PAYLOAD_BYTES,
  normalizeSoVaEyeEventForSplunk,
} from './splunkEventNormalizer.ts';
import type { SplunkIntegrationRepository } from './splunkIntegrationRepository.ts';
import {
  SPLUNK_LOGICAL_DEST_PREFIX,
  buildSplunkLogicalDestination,
  evaluateSplunkDeadLetterLoopGuard,
  scrubSplunkSecrets,
  type SplunkDeadLetterLoopGuardReason,
} from './splunkSecurity.ts';

export { evaluateSplunkDeadLetterLoopGuard };
import {
  SPLUNK_EVENT_SCHEMA_VERSION,
  SPLUNK_HEC_PROVIDER_TYPE,
  SplunkIntegrationError,
  type SplunkEventType,
  type SplunkIntegrationRecord,
} from './types.ts';

export interface SplunkFanoutEventInput {
  readonly eventType: string;
  readonly eventId?: string;
  readonly eventTimestamp?: string;
  readonly severity?: DeliveryEventSeverity | null;
  readonly metadata?: Record<string, unknown>;
  readonly data: Record<string, unknown>;
  readonly actorId?: string | null;
}

export interface SplunkFanoutPerIntegrationOutcome {
  readonly integrationId: string;
  readonly outcome: 'enqueued' | 'deduplicated' | 'skipped_severity' | 'failed';
  readonly deliveryId: string | null;
  readonly idempotencyKey: string | null;
  readonly errorCategory: string | null;
}

export interface SplunkFanoutSummary {
  readonly eventType: string;
  readonly sourceEventId: string | null;
  readonly usedDeterministicFallbackEventId: boolean;
  readonly eligibleIntegrationCount: number;
  readonly enqueuedCount: number;
  readonly deduplicatedCount: number;
  readonly skippedCount: number;
  readonly failedCount: number;
  readonly deliveryIds: readonly string[];
  readonly outcomes: readonly SplunkFanoutPerIntegrationOutcome[];
  readonly timestamp: string;
  readonly ignoredReason:
    | null
    | 'unverified_event'
    | SplunkDeadLetterLoopGuardReason
    | 'no_matching_integrations';
}

export interface SplunkFanoutDiagnosticsSummary {
  readonly totalEventsProcessed: number;
  readonly totalEnqueued: number;
  readonly totalDeduplicated: number;
  readonly totalFailed: number;
  readonly totalLoopGuarded: number;
  readonly lastDispatchedAt: string | null;
  readonly lastEventType: string | null;
}

export interface SplunkEventFanoutServiceOptions {
  readonly repository: SplunkIntegrationRepository;
  readonly deliveryEngine: DeliveryEngine;
  readonly auditLog?: AuditLogService;
  readonly maxPayloadBytes?: number;
}

const SHORT_EVENT_CODE: Readonly<Record<SplunkEventType, string>> = {
  'finding.created': 'fc',
  'finding.severity_changed': 'fsc',
  'assessment.completed': 'ac',
  'assessment.failed': 'af',
  'infrastructure.assessment_completed': 'iac',
  'delivery.dead_lettered': 'ddl',
};

/**
 * Canonical allowlisted fields per verified SoVaEye event producer.
 * Data minimization: only fields produced by verified SoVaEye producers and
 * consumed by the Phase B normalizer are forwarded into the Stage 8O-A queue.
 * Transport overrides (`index`, `source`, `host`, `sourcetype`, `destinationUrl`,
 * `allowedHosts`, etc.), raw request headers, encryption envelopes, and arbitrary
 * unvetted fields are strictly excluded.
 */
const CANONICAL_DATA_FIELDS_BY_EVENT: Readonly<
  Record<SplunkEventType, readonly string[]>
> = {
  'finding.created': [
    'assessmentId',
    'findingId',
    'fingerprint',
    'ruleId',
    'title',
    'severity',
    'category',
    'scannerName',
    'affectedUrl',
    'targetUrl',
    'description',
    'remediation',
    'confidence',
    'evidence',
    'tags',
    'cvssScore',
    'cvssVector',
    'cweIds',
    'owaspCategories',
    'detectedAt',
    'moduleVersion',
  ],
  'finding.severity_changed': [
    'assessmentId',
    'findingId',
    'fingerprint',
    'ruleId',
    'title',
    'severity',
    'previousSeverity',
    'category',
    'scannerName',
    'affectedUrl',
    'targetUrl',
    'description',
    'remediation',
    'confidence',
    'evidence',
    'tags',
    'cvssScore',
    'cvssVector',
    'cweIds',
    'owaspCategories',
    'detectedAt',
    'moduleVersion',
  ],
  'assessment.completed': [
    'assessmentId',
    'targetUrl',
    'profile',
    'durationMs',
    'findingsCount',
    'severityCounts',
    'scannersExecutedCount',
    'scannersFailedCount',
    'completedAt',
    'findingEventsProduced',
    'findingEventsTruncated',
    'findingEventsComplete',
    'maxFindingEventsLimit',
  ],
  'assessment.failed': [
    'assessmentId',
    'targetUrl',
    'profile',
    'durationMs',
    'errorCode',
    'errorMessage',
    'timedOut',
  ],
  'infrastructure.assessment_completed': [
    'runId',
    'profileId',
    'profileName',
    'targetHost',
    'assetId',
    'adapterId',
    'platformFamily',
    'vendor',
    'port',
    'operation',
    'status',
    'evidenceCount',
    'findingsCount',
    'severityCounts',
    'completedAt',
  ],
  'delivery.dead_lettered': [
    'deliveryId',
    'providerType',
    'destinationRef',
    'originalEventType',
    'attemptCount',
    'maxAttempts',
    'failureCategory',
    'httpStatus',
    'errorMessage',
  ],
};

const ALLOWED_METADATA_KEYS = new Set(['correlationId', 'source']);

const PROTOTYPE_POLLUTION_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Deterministic canonical JSON serialization with sorted keys for stable hashing.
 */
function canonicalStableStringify(value: unknown, depth = 0): string {
  if (depth > 8 || value === null || value === undefined) {
    return 'null';
  }
  const t = typeof value;
  if (t === 'boolean' || t === 'number' || t === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value
      .slice(0, 100)
      .map((item) => canonicalStableStringify(item, depth + 1))
      .join(',')}]`;
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value)
      .filter((k) => !PROTOTYPE_POLLUTION_KEYS.has(k) && value[k] !== undefined)
      .sort();
    return `{${keys
      .map(
        (k) =>
          `${JSON.stringify(k)}:${canonicalStableStringify(value[k], depth + 1)}`
      )
      .join(',')}}`;
  }
  return 'null';
}

/**
 * Resolves a stable, non-random source event identifier.
 * All 6 verified SoVaEye producers supply deterministic `eventId` values.
 * If an internal caller omits `eventId`, computes a deterministic SHA-256
 * fingerprint from `(eventType, eventTimestamp, canonicalData)` rather than
 * generating a random value so duplicate deliveries remain deduplicated.
 */
export function resolveDeterministicSourceEventId(params: {
  readonly eventType: SplunkEventType;
  readonly eventId?: string;
  readonly eventTimestamp?: string;
  readonly minimizedData: Record<string, unknown>;
}): { readonly eventId: string; readonly usedFallback: boolean } {
  if (typeof params.eventId === 'string' && params.eventId.trim().length > 0) {
    return {
      eventId: params.eventId.trim().slice(0, 128),
      usedFallback: false,
    };
  }
  const digest = createHash('sha256')
    .update('sovaeye-splunk-evt-fallback-v1\0')
    .update(params.eventType)
    .update('\0')
    .update(String(params.eventTimestamp ?? ''))
    .update('\0')
    .update(canonicalStableStringify(params.minimizedData))
    .digest('hex')
    .slice(0, 32);
  return {
    eventId: `det_${digest}`,
    usedFallback: true,
  };
}

/**
 * Builds a deterministic, collision-resistant idempotency key for the tuple
 * `(integrationId, eventType, sourceEventId)` that strictly satisfies the
 * Stage 8O-A DeliveryEngine pattern `/^[a-zA-Z0-9._:/-]{1,128}$/`.
 *
 * Uses SHA-256 over the full tuple so long source event IDs with shared prefixes
 * never silently truncate to the same key. Never uses random values.
 */
export function buildSplunkFanoutIdempotencyKey(
  integrationId: string,
  eventType: SplunkEventType,
  sourceEventId: string
): string {
  const cleanIntegrationId = integrationId
    .trim()
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .slice(0, 24);
  const shortCode = SHORT_EVENT_CODE[eventType] ?? 'evt';
  const tupleHash = createHash('sha256')
    .update('sovaeye-splunk-idem-v1\0')
    .update(integrationId.trim())
    .update('\0')
    .update(eventType)
    .update('\0')
    .update(sourceEventId.trim())
    .digest('hex')
    .slice(0, 40);
  return `splk:${cleanIntegrationId}:${shortCode}:${tupleHash}`;
}

// Dead-letter loop guard is canonically implemented in `./splunkSecurity.ts`
// and re-exported above to cover both Splunk HEC and reserved Splunk ES channels.

/**
 * Minimizes event `data` and `metadata` strictly to canonical allowlisted fields
 * supported by the verified producer and Phase B normalizer.
 * Rejects prototype-pollution keys and strips non-canonical fields (such as raw
 * HTTP headers, credentials, encryption envelopes, or transport override keys).
 */
export function minimizeEventPayloadForSplunk(
  eventType: SplunkEventType,
  rawData: unknown,
  rawMetadata?: unknown
): {
  readonly data: Record<string, unknown>;
  readonly metadata: Record<string, unknown>;
} {
  if (!isPlainObject(rawData)) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_EVENT_DATA',
      400,
      'Operational event data must be a plain JSON object.'
    );
  }

  for (const key of Object.keys(rawData)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      throw new SplunkIntegrationError(
        'SPLUNK_PAYLOAD_PROTOTYPE_POLLUTION',
        400,
        `Prohibited key "${key}" rejected in Splunk event data.`
      );
    }
  }

  const allowedFields = CANONICAL_DATA_FIELDS_BY_EVENT[eventType];
  const minimizedData: Record<string, unknown> = {};
  for (const field of allowedFields) {
    if (
      Object.prototype.hasOwnProperty.call(rawData, field) &&
      rawData[field] !== undefined
    ) {
      minimizedData[field] = rawData[field];
    }
  }

  const minimizedMeta: Record<string, unknown> = {};
  if (isPlainObject(rawMetadata)) {
    for (const key of Object.keys(rawMetadata)) {
      if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
        throw new SplunkIntegrationError(
          'SPLUNK_PAYLOAD_PROTOTYPE_POLLUTION',
          400,
          `Prohibited key "${key}" rejected in Splunk event metadata.`
        );
      }
      if (ALLOWED_METADATA_KEYS.has(key) && typeof rawMetadata[key] === 'string') {
        const trimmed = rawMetadata[key].trim();
        if (trimmed) {
          minimizedMeta[key] = scrubSplunkSecrets(trimmed).slice(0, 160);
        }
      }
    }
  }

  return { data: minimizedData, metadata: minimizedMeta };
}

function classifySanitizedErrorCategory(err: unknown): string {
  if (err instanceof SplunkIntegrationError) {
    return err.code;
  }
  if (err instanceof DeliveryError) {
    return err.failureCategory ?? err.code;
  }
  return 'fanout_enqueue_error';
}

/**
 * Dedicated Operational Event Fan-out Service for Splunk HEC (Stage 8O-C Phase E1).
 *
 * Responsibilities:
 * - Receives real operational events from authoritative SoVaEye producers.
 * - Reads enabled, subscribed Splunk integrations directly from SQLite (zero stale cache;
 *   disabled, unsubscribed, deleted, empty, or invalid subscriptions fail closed).
 * - Enforces dead-letter recursion prevention.
 * - Minimizes event fields, validates & scrubs payloads using the Phase B normalizer
 *   (including payload byte-size cap and secret scrubbing) before enqueuing.
 * - Enqueues independent deliveries into the existing Stage 8O-A `DeliveryEngine`
 *   using `providerType: 'splunk_hec'` and logical destination `splunk-hec://<id>`.
 * - Isolates failures per integration so one integration failure never blocks other
 *   integrations or disrupts the originating business operation.
 * - Emits secret-free structured operational audit records.
 *
 * Non-goals (Phase E1 boundary):
 * - Does NOT create a parallel delivery queue, worker, scheduler, or HTTP transport.
 * - Does NOT implement CIM field mapping, Splunk ES Notable Events, or `useACK=1`.
 */
export class SplunkEventFanoutService {
  private readonly repository: SplunkIntegrationRepository;
  private readonly deliveryEngine: DeliveryEngine;
  private readonly auditLog?: AuditLogService;
  private readonly maxPayloadBytes: number;

  private totalEventsProcessed = 0;
  private totalEnqueued = 0;
  private totalDeduplicated = 0;
  private totalFailed = 0;
  private totalLoopGuarded = 0;
  private lastDispatchedAt: string | null = null;
  private lastEventType: string | null = null;

  constructor(options: SplunkEventFanoutServiceOptions) {
    this.repository = options.repository;
    this.deliveryEngine = options.deliveryEngine;
    this.auditLog = options.auditLog;
    this.maxPayloadBytes = Math.min(
      SPLUNK_MAX_PAYLOAD_BYTES,
      Math.max(1_024, options.maxPayloadBytes ?? SPLUNK_MAX_PAYLOAD_BYTES)
    );
  }

  getDiagnosticsSummary(): SplunkFanoutDiagnosticsSummary {
    return {
      totalEventsProcessed: this.totalEventsProcessed,
      totalEnqueued: this.totalEnqueued,
      totalDeduplicated: this.totalDeduplicated,
      totalFailed: this.totalFailed,
      totalLoopGuarded: this.totalLoopGuarded,
      lastDispatchedAt: this.lastDispatchedAt,
      lastEventType: this.lastEventType,
    };
  }

  /**
   * Fans out a verified SoVaEye operational event to all eligible enabled Splunk
   * integrations subscribed to `eventType`. Never throws to callers; failures are
   * isolated per integration and captured in the returned summary and audit log.
   */
  fanoutEvent(input: SplunkFanoutEventInput): SplunkFanoutSummary {
    const timestamp = new Date().toISOString();
    const rawEventType = String(input?.eventType ?? '').trim();

    if (!isVerifiedSplunkEvent(rawEventType)) {
      return {
        eventType: rawEventType,
        sourceEventId:
          typeof input?.eventId === 'string' && input.eventId.trim()
            ? input.eventId.trim().slice(0, 128)
            : null,
        usedDeterministicFallbackEventId: false,
        eligibleIntegrationCount: 0,
        enqueuedCount: 0,
        deduplicatedCount: 0,
        skippedCount: 0,
        failedCount: 0,
        deliveryIds: [],
        outcomes: [],
        timestamp,
        ignoredReason: 'unverified_event',
      };
    }

    const eventType: SplunkEventType = rawEventType;
    const rawDataObj = isPlainObject(input?.data) ? input.data : {};

    // Dead-letter recursion prevention MUST run before querying integrations or enqueuing.
    const loopGuardReason = evaluateSplunkDeadLetterLoopGuard(
      eventType,
      rawDataObj
    );
    if (loopGuardReason) {
      this.totalLoopGuarded += 1;
      this.safeAuditRecord({
        actorId: input.actorId ?? 'system:splunk-fanout',
        action: 'splunk_fanout.loop_guarded',
        targetResource: `splunk_fanout:${eventType}`,
        outcome: 'denied',
        metadata: {
          eventType,
          sourceEventId:
            typeof input.eventId === 'string' ? input.eventId.slice(0, 128) : null,
          reason: loopGuardReason,
          failedProviderType:
            typeof rawDataObj.providerType === 'string'
              ? rawDataObj.providerType
              : null,
          timestamp,
        },
      });
      return {
        eventType,
        sourceEventId:
          typeof input.eventId === 'string' && input.eventId.trim()
            ? input.eventId.trim().slice(0, 128)
            : null,
        usedDeterministicFallbackEventId: false,
        eligibleIntegrationCount: 0,
        enqueuedCount: 0,
        deduplicatedCount: 0,
        skippedCount: 0,
        failedCount: 0,
        deliveryIds: [],
        outcomes: [],
        timestamp,
        ignoredReason: loopGuardReason,
      };
    }

    // Live SQLite read — disabled, unsubscribed, deleted, empty, or invalid subscriptions fail closed.
    let matching: SplunkIntegrationRecord[] = [];
    try {
      matching = this.repository.listEnabledForEvent(eventType);
    } catch {
      matching = [];
    }

    if (matching.length === 0) {
      return {
        eventType,
        sourceEventId:
          typeof input.eventId === 'string' && input.eventId.trim()
            ? input.eventId.trim().slice(0, 128)
            : null,
        usedDeterministicFallbackEventId: false,
        eligibleIntegrationCount: 0,
        enqueuedCount: 0,
        deduplicatedCount: 0,
        skippedCount: 0,
        failedCount: 0,
        deliveryIds: [],
        outcomes: [],
        timestamp,
        ignoredReason: 'no_matching_integrations',
      };
    }

    this.totalEventsProcessed += 1;
    this.lastDispatchedAt = timestamp;
    this.lastEventType = eventType;

    // Minimize event payload strictly to allowlisted canonical fields before per-integration work.
    let minimized: {
      readonly data: Record<string, unknown>;
      readonly metadata: Record<string, unknown>;
    };
    try {
      minimized = minimizeEventPayloadForSplunk(
        eventType,
        input.data,
        input.metadata
      );
    } catch (err) {
      const errorCategory = classifySanitizedErrorCategory(err);
      const outcomes: SplunkFanoutPerIntegrationOutcome[] = matching.map(
        (integration) => ({
          integrationId: integration.id,
          outcome: 'failed',
          deliveryId: null,
          idempotencyKey: null,
          errorCategory,
        })
      );
      this.totalFailed += outcomes.length;
      this.safeAuditRecord({
        actorId: input.actorId ?? 'system:splunk-fanout',
        action: 'splunk_fanout.enqueue_failed',
        targetResource: `splunk_fanout:${eventType}`,
        outcome: 'failure',
        metadata: {
          eventType,
          sourceEventId:
            typeof input.eventId === 'string' ? input.eventId.slice(0, 128) : null,
          eligibleIntegrationCount: matching.length,
          enqueuedCount: 0,
          failedCount: outcomes.length,
          errorCategory,
          timestamp,
        },
      });
      return {
        eventType,
        sourceEventId:
          typeof input.eventId === 'string' && input.eventId.trim()
            ? input.eventId.trim().slice(0, 128)
            : null,
        usedDeterministicFallbackEventId: false,
        eligibleIntegrationCount: matching.length,
        enqueuedCount: 0,
        deduplicatedCount: 0,
        skippedCount: 0,
        failedCount: outcomes.length,
        deliveryIds: [],
        outcomes,
        timestamp,
        ignoredReason: null,
      };
    }

    const resolvedEventId = resolveDeterministicSourceEventId({
      eventType,
      eventId: input.eventId,
      eventTimestamp: input.eventTimestamp,
      minimizedData: minimized.data,
    });
    const eventTimestamp =
      typeof input.eventTimestamp === 'string' && input.eventTimestamp.trim()
        ? input.eventTimestamp.trim()
        : timestamp;

    let enqueuedCount = 0;
    let deduplicatedCount = 0;
    let skippedCount = 0;
    let failedCount = 0;
    const deliveryIds: string[] = [];
    const outcomes: SplunkFanoutPerIntegrationOutcome[] = [];

    for (const integration of matching) {
      if (
        (eventType === 'finding.created' ||
          eventType === 'finding.severity_changed') &&
        !meetsSplunkSeverityThreshold(input.severity, integration.minSeverity)
      ) {
        skippedCount += 1;
        outcomes.push({
          integrationId: integration.id,
          outcome: 'skipped_severity',
          deliveryId: null,
          idempotencyKey: null,
          errorCategory: null,
        });
        continue;
      }

      const idempotencyKey = buildSplunkFanoutIdempotencyKey(
        integration.id,
        eventType,
        resolvedEventId.eventId
      );

      try {
        // Resolve the integration's live persisted CIM mapping profile (fail-closed if invalid)
        // and snapshot it into the immutable Stage 8O-A queued envelope metadata so retries
        // deterministically preserve the enqueue-time profile even if the integration's profile
        // is changed afterwards. Idempotency keys remain strictly independent of CIM profile.
        const effectiveCimProfile = resolveCimMappingProfile(
          integration.cimMappingProfile
        );

        // Isolate per-integration event data to prevent any cross-integration mutation.
        const isolatedData = structuredClone(minimized.data);

        // Pre-validate normalization, CIM mapping enrichment, recursive secret scrubbing,
        // prototype-pollution guards, and SPLUNK_MAX_PAYLOAD_BYTES limit BEFORE persisting
        // anything to the Stage 8O-A queue. Transport-controlled fields originate strictly
        // from the trusted SQLite integration record, never from event data.
        const candidateEnvelope: NormalizedEventEnvelope = {
          schemaVersion: SPLUNK_EVENT_SCHEMA_VERSION,
          eventId: resolvedEventId.eventId,
          eventType,
          eventTimestamp,
          productId: 'SoVaEye',
          severity: input.severity ?? null,
          metadata: {
            ...minimized.metadata,
            integrationId: integration.id,
            cimMappingProfile: effectiveCimProfile,
          },
          data: isolatedData,
        };

        normalizeSoVaEyeEventForSplunk(candidateEnvelope, {
          integrationId: integration.id,
          idempotencyKey,
          targetIndex: integration.targetIndex,
          defaultSource: integration.defaultSource,
          hostOverride: integration.hostOverride,
          maxPayloadBytes: this.maxPayloadBytes,
          cimMappingProfile: effectiveCimProfile,
        });

        const enqueued = this.deliveryEngine.enqueueForProvider(
          {
            providerType: SPLUNK_HEC_PROVIDER_TYPE,
            destinationUrl: buildSplunkLogicalDestination(integration.id),
            destinationHost: integration.hecEndpointHost,
            destinationRef: integration.hecEndpointUrl,
            eventType,
            eventId: resolvedEventId.eventId,
            eventTimestamp,
            severity: input.severity ?? null,
            metadata: {
              ...minimized.metadata,
              integrationId: integration.id,
              cimMappingProfile: effectiveCimProfile,
            },
            data: isolatedData,
            idempotencyKey,
          },
          input.actorId ?? 'system:splunk-fanout'
        );

        deliveryIds.push(enqueued.delivery.id);
        if (enqueued.deduplicated) {
          deduplicatedCount += 1;
          this.totalDeduplicated += 1;
          outcomes.push({
            integrationId: integration.id,
            outcome: 'deduplicated',
            deliveryId: enqueued.delivery.id,
            idempotencyKey,
            errorCategory: null,
          });
        } else {
          enqueuedCount += 1;
          this.totalEnqueued += 1;
          outcomes.push({
            integrationId: integration.id,
            outcome: 'enqueued',
            deliveryId: enqueued.delivery.id,
            idempotencyKey,
            errorCategory: null,
          });
        }
      } catch (err) {
        // Strict per-integration failure isolation: never abort remaining integrations.
        const errorCategory = classifySanitizedErrorCategory(err);
        failedCount += 1;
        this.totalFailed += 1;
        outcomes.push({
          integrationId: integration.id,
          outcome: 'failed',
          deliveryId: null,
          idempotencyKey,
          errorCategory,
        });
        this.safeAuditRecord({
          actorId: input.actorId ?? 'system:splunk-fanout',
          action: 'splunk_fanout.enqueue_failed',
          targetResource: `splunk_integration:${integration.id}`,
          outcome: 'failure',
          correlationId:
            typeof minimized.metadata.correlationId === 'string'
              ? minimized.metadata.correlationId
              : null,
          metadata: {
            eventType,
            sourceEventId: resolvedEventId.eventId,
            integrationId: integration.id,
            errorCategory,
            timestamp,
          },
        });
      }
    }

    if (enqueuedCount > 0 || failedCount > 0) {
      this.safeAuditRecord({
        actorId: input.actorId ?? 'system:splunk-fanout',
        action: 'splunk_fanout.dispatched',
        targetResource: `splunk_fanout:${eventType}`,
        outcome: failedCount > 0 && enqueuedCount === 0 ? 'failure' : 'success',
        correlationId:
          typeof minimized.metadata.correlationId === 'string'
            ? minimized.metadata.correlationId
            : null,
        metadata: {
          eventType,
          sourceEventId: resolvedEventId.eventId,
          eligibleIntegrationCount: matching.length,
          enqueuedCount,
          deduplicatedCount,
          skippedCount,
          failedCount,
          deliveryIds: deliveryIds.slice(0, 20),
          integrationIds: matching.map((m) => m.id).slice(0, 20),
          timestamp,
        },
      });
    }

    return {
      eventType,
      sourceEventId: resolvedEventId.eventId,
      usedDeterministicFallbackEventId: resolvedEventId.usedFallback,
      eligibleIntegrationCount: matching.length,
      enqueuedCount,
      deduplicatedCount,
      skippedCount,
      failedCount,
      deliveryIds,
      outcomes,
      timestamp,
      ignoredReason: null,
    };
  }

  private safeAuditRecord(params: {
    readonly actorId: string | null;
    readonly action: string;
    readonly targetResource: string;
    readonly outcome: 'success' | 'failure' | 'denied';
    readonly correlationId?: string | null;
    readonly metadata?: Record<string, unknown>;
  }): void {
    if (!this.auditLog) return;
    try {
      this.auditLog.record(params);
    } catch {
      // Operational audit failures must never disrupt event fan-out or producers
    }
  }
}
