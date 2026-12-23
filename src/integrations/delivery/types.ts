export type DeliveryLifecycleStatus =
  | 'queued'
  | 'processing'
  | 'delivered'
  | 'retry_scheduled'
  | 'dead_letter'
  | 'cancelled'
  | 'permanently_failed';

export const DELIVERY_LIFECYCLE_STATUSES: readonly DeliveryLifecycleStatus[] = [
  'queued',
  'processing',
  'delivered',
  'retry_scheduled',
  'dead_letter',
  'cancelled',
  'permanently_failed',
] as const;

export const TERMINAL_DELIVERY_STATUSES: ReadonlySet<DeliveryLifecycleStatus> =
  new Set([
    'delivered',
    'dead_letter',
    'cancelled',
    'permanently_failed',
  ]);

export type DeliveryProviderType =
  | 'generic_https_webhook'
  | 'slack_incoming_webhook'
  | 'splunk_hec';

export const SUPPORTED_DELIVERY_PROVIDER_TYPES: readonly DeliveryProviderType[] =
  ['generic_https_webhook', 'slack_incoming_webhook', 'splunk_hec'] as const;

export const PLANNED_FUTURE_DELIVERY_PROVIDERS = [
  'slack',
  'microsoft_sentinel',
  'splunk_es_notable',
  'splunk_es_risk_hec',
] as const;

export type DeliveryEventSeverity =
  | 'critical'
  | 'high'
  | 'medium'
  | 'low'
  | 'info';

export type DeliveryFailureCategory =
  | 'network_timeout'
  | 'connection_refused'
  | 'connection_failed'
  | 'dns_failure'
  | 'tls_validation_failed'
  | 'redirect_rejected'
  | 'ssrf_policy_rejected'
  | 'invalid_destination'
  | 'invalid_payload'
  | 'unsupported_provider'
  | 'http_400'
  | 'http_401'
  | 'http_403'
  | 'http_408'
  | 'http_429'
  | 'http_4xx'
  | 'http_5xx'
  | 'response_too_large'
  | 'worker_cancelled'
  | 'interrupted_by_restart'
  | 'unknown_error';

export const NORMALIZED_EVENT_SCHEMA_VERSION = '1.0.0' as const;

export interface NormalizedEventEnvelope {
  readonly eventId: string;
  readonly eventType: string;
  readonly eventTimestamp: string;
  readonly productId: 'SoVaEye';
  readonly severity?: DeliveryEventSeverity | null;
  readonly metadata: Record<string, unknown>;
  readonly data: Record<string, unknown>;
  readonly schemaVersion: typeof NORMALIZED_EVENT_SCHEMA_VERSION;
}

export interface DeliveryRecord {
  readonly id: string;
  readonly providerType: DeliveryProviderType;
  readonly destinationUrl: string;
  readonly destinationHost: string;
  readonly destinationRef: string;
  readonly eventId: string;
  readonly eventType: string;
  readonly severity: DeliveryEventSeverity | null;
  readonly schemaVersion: string;
  readonly payloadSha256: string;
  readonly payloadBytes: number;
  readonly status: DeliveryLifecycleStatus;
  readonly attemptCount: number;
  readonly maxAttempts: number;
  readonly idempotencyKey: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly nextRetryAt: string | null;
  readonly lastAttemptAt: string | null;
  readonly lastHttpStatus: number | null;
  readonly failureCategory: DeliveryFailureCategory | null;
  readonly lastErrorMessage: string | null;
  readonly completedAt: string | null;
  readonly createdBy: string | null;
}

export interface DeliveryAttemptRecord {
  readonly id: string;
  readonly deliveryId: string;
  readonly attemptNumber: number;
  readonly workerId: string;
  readonly startedAt: string;
  readonly completedAt: string;
  readonly durationMs: number;
  readonly httpStatus: number | null;
  readonly outcome:
    | 'delivered'
    | 'retry_scheduled'
    | 'dead_letter'
    | 'permanently_failed'
    | 'cancelled';
  readonly failureCategory: DeliveryFailureCategory | null;
  readonly errorMessage: string | null;
  readonly retryAfterSeconds: number | null;
}

export interface DeliveryRecordDetail extends DeliveryRecord {
  readonly payloadPreview: Record<string, unknown>;
  readonly attempts: readonly DeliveryAttemptRecord[];
}

export interface EnqueueDeliveryInput {
  readonly providerType?: string;
  readonly destinationUrl: string;
  readonly eventType: string;
  readonly eventId?: string;
  readonly eventTimestamp?: string;
  readonly severity?: DeliveryEventSeverity | null;
  readonly metadata?: Record<string, unknown>;
  readonly data: Record<string, unknown>;
  readonly idempotencyKey?: string | null;
  readonly maxAttempts?: number;
}

export interface EnqueueDeliveryResult {
  readonly delivery: DeliveryRecord;
  readonly deduplicated: boolean;
}

export interface EnqueueProviderDeliveryInput {
  readonly providerType: DeliveryProviderType;
  /** Non-secret logical destination reference (never a plaintext secret URL for Slack). */
  readonly destinationUrl: string;
  readonly destinationHost: string;
  readonly destinationRef: string;
  readonly eventType: string;
  readonly eventId?: string;
  readonly eventTimestamp?: string;
  readonly severity?: DeliveryEventSeverity | null;
  readonly metadata?: Record<string, unknown>;
  readonly data: Record<string, unknown>;
  readonly idempotencyKey?: string | null;
  readonly maxAttempts?: number;
}

export interface DeliveryListFilters {
  readonly status?: DeliveryLifecycleStatus;
  readonly providerType?: string;
  readonly eventType?: string;
  readonly destinationUrl?: string;
  readonly createdAfter?: string;
  readonly createdBefore?: string;
  readonly limit?: number;
  readonly offset?: number;
}

export interface DeliveryListPage {
  readonly deliveries: readonly DeliveryRecord[];
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
}

export interface DeliveryStats {
  readonly total: number;
  readonly countsByStatus: Record<DeliveryLifecycleStatus, number>;
  readonly deadLetterCount: number;
  readonly activeInFlight: number;
  readonly last24HoursDelivered: number;
  readonly last24HoursFailed: number;
  readonly deliverySemantics: 'at_least_once_with_idempotency_key';
}

export interface DeliveryEngineConfig {
  readonly workerEnabled: boolean;
  readonly workerConcurrency: number;
  readonly pollIntervalMs: number;
  readonly requestTimeoutMs: number;
  readonly maxAttempts: number;
  readonly baseBackoffMs: number;
  readonly maxBackoffMs: number;
  readonly maxPayloadBytes: number;
  readonly maxResponseBytes: number;
  readonly retentionDays: number;
  readonly allowedHosts: readonly string[];
  readonly redirectsEnabled: false;
  readonly tlsVerifyEnabled: true;
}

export interface DeliveryHealthReport {
  readonly status: 'healthy' | 'degraded' | 'disabled';
  readonly workerEnabled: boolean;
  readonly workerRunning: boolean;
  readonly workerId: string;
  readonly inFlightCount: number;
  readonly maxConcurrency: number;
  readonly pollIntervalMs: number;
  readonly lastPollAt: string | null;
  readonly lastProcessedAt: string | null;
  readonly recoveredOrphansOnBoot: number;
  readonly purgedExpiredOnBoot: number;
  readonly allowedHostsConfiguredCount: number;
  readonly queuedCount: number;
  readonly retryScheduledCount: number;
  readonly deadLetterCount: number;
  readonly deliverySemanticsNote: string;
}

export interface DeliveryProviderRequest {
  readonly deliveryId: string;
  readonly destinationUrl: string;
  readonly destinationHost: string;
  readonly eventId: string;
  readonly eventType: string;
  readonly schemaVersion: string;
  readonly idempotencyKey: string | null;
  readonly attemptNumber: number;
  readonly payloadJson: string;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
  readonly signal?: AbortSignal;
}

export interface DeliveryProviderResult {
  readonly success: boolean;
  readonly httpStatus: number | null;
  readonly durationMs: number;
  readonly failureCategory: DeliveryFailureCategory | null;
  readonly errorMessage: string | null;
  readonly retryAfterSeconds: number | null;
}

export interface DeliveryProvider {
  readonly providerType: DeliveryProviderType;
  readonly displayName: string;
  deliver(request: DeliveryProviderRequest): Promise<DeliveryProviderResult>;
}

export class DeliveryError extends Error {
  readonly code: string;
  readonly statusCode: number;
  readonly failureCategory?: DeliveryFailureCategory;

  constructor(
    code: string,
    statusCode: number,
    message: string,
    failureCategory?: DeliveryFailureCategory
  ) {
    super(message);
    this.name = 'DeliveryError';
    this.code = code;
    this.statusCode = statusCode;
    this.failureCategory = failureCategory;
  }
}
