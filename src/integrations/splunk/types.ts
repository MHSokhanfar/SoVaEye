import type { SecretVaultStatus } from '../../ai/secretVault.ts';
import type { DeliveryEventSeverity } from '../delivery/types.ts';
import type {
  CimEventEnrichment,
  CimMappingProfileId,
  CimMappingProfileSpec,
} from './cim/types.ts';

export const SPLUNK_HEC_PROVIDER_TYPE = 'splunk_hec' as const;

export const SPLUNK_EVENT_SCHEMA_VERSION = '1.0.0' as const;

export const SPLUNK_SUBSCRIBABLE_EVENT_TYPES = [
  'finding.created',
  'finding.severity_changed',
  'assessment.completed',
  'assessment.failed',
  'infrastructure.assessment_completed',
  'delivery.dead_lettered',
] as const;

export type SplunkEventType = (typeof SPLUNK_SUBSCRIBABLE_EVENT_TYPES)[number];

export type SplunkNormalizedSeverity =
  | 'critical'
  | 'high'
  | 'medium'
  | 'low'
  | 'informational';

export type SplunkDefaultSourcetype =
  | 'sovaeye:security:finding'
  | 'sovaeye:security:assessment'
  | 'sovaeye:security:infrastructure'
  | 'sovaeye:security:delivery'
  | 'sovaeye:security:healthcheck';

export type SplunkDestinationScope =
  | 'public_https'
  | 'approved_internal_https';

export type SplunkDestinationClassification =
  | SplunkDestinationScope
  | 'rejected';

export type SplunkConnectionTestStatus =
  | 'untested'
  | 'test_successful'
  | 'invalid_token'
  | 'token_disabled'
  | 'invalid_configuration'
  | 'invalid_endpoint'
  | 'payload_too_large'
  | 'rate_limited'
  | 'server_busy'
  | 'server_error'
  | 'tls_error'
  | 'timeout'
  | 'redirect_rejected'
  | 'ssrf_blocked'
  | 'network_error';

export interface SplunkEventCatalogEntry {
  readonly eventType: SplunkEventType;
  readonly label: string;
  readonly category: 'findings' | 'assessments' | 'infrastructure' | 'delivery';
  readonly description: string;
  readonly producerSource: string;
  readonly defaultSourcetype: SplunkDefaultSourcetype;
  readonly supportsMinSeverity: boolean;
}

export interface SplunkNormalizedAsset {
  readonly host?: string;
  readonly url?: string;
  readonly asset_id?: string;
  readonly profile_id?: string;
  readonly profile_name?: string;
  readonly adapter_id?: string;
  readonly platform?: string;
  readonly platform_family?: string;
  readonly vendor?: string;
  readonly port?: number;
}

/**
 * Canonical normalized SoVaEye event payload destined for the Splunk HEC `event` field.
 * Optional fields remain omitted when not produced by the underlying SoVaEye event source.
 * Never includes HEC tokens or credentials.
 */
export interface SplunkNormalizedEvent {
  readonly event_id: string;
  readonly event_type: SplunkEventType | 'integration.connection_test';
  readonly event_time: string;
  readonly event_version: typeof SPLUNK_EVENT_SCHEMA_VERSION;
  readonly product: 'SoVaEye';
  readonly integration_id?: string;
  readonly delivery_id?: string;
  readonly idempotency_key?: string;
  readonly correlation_id?: string;
  readonly assessment_id?: string;
  readonly finding_id?: string;
  readonly rule_id?: string;
  readonly target?: string;
  readonly asset?: SplunkNormalizedAsset;
  readonly severity: SplunkNormalizedSeverity;
  readonly severity_rank: number;
  readonly category: string;
  readonly title: string;
  readonly description?: string;
  readonly evidence?: Record<string, unknown> | string;
  readonly remediation?: string;
  readonly source_module: string;
  readonly confidence?: 'high' | 'medium' | 'low';
  readonly tags: readonly string[];
  readonly details?: Record<string, unknown>;
  readonly cim?: CimEventEnrichment;
}

/**
 * Splunk HTTP Event Collector JSON envelope for `POST /services/collector/event`.
 */
export interface SplunkHecEnvelope {
  readonly time: number;
  readonly host?: string;
  readonly source: string;
  readonly sourcetype: string;
  readonly index?: string;
  readonly event: SplunkNormalizedEvent;
}

/**
 * Sanitized Splunk HEC integration metadata representation.
 * NEVER includes the plaintext HEC token or raw AES-256-GCM ciphertext/IV/authTag.
 */
export interface SplunkIntegrationRecord {
  readonly id: string;
  readonly providerType: typeof SPLUNK_HEC_PROVIDER_TYPE;
  readonly name: string;
  readonly description: string | null;
  readonly enabled: boolean;
  readonly hecEndpointUrl: string;
  readonly hecEndpointHost: string;
  readonly destinationScope: SplunkDestinationScope;
  readonly hasHecToken: boolean;
  readonly hecTokenMaskedHint: string;
  readonly hecTokenKeyFingerprint: string;
  readonly hecTokenUpdatedAt: string;
  readonly targetIndex: string | null;
  readonly defaultSource: string;
  readonly defaultSourcetypePrefix: string;
  readonly hostOverride: string | null;
  readonly subscriptions: readonly SplunkEventType[];
  readonly minSeverity: DeliveryEventSeverity;
  readonly indexerAckEnabled: boolean;
  readonly cimMappingProfile: CimMappingProfileId;
  readonly cimProfileUpdatedAt: string | null;
  readonly lastTestStatus: SplunkConnectionTestStatus;
  readonly lastTestedAt: string | null;
  readonly lastTestHttpStatus: number | null;
  readonly lastTestHecCode: number | null;
  readonly lastTestLatencyMs: number | null;
  readonly lastTestError: string | null;
  readonly lastDeliveryAt: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly createdBy: string | null;
}

export interface SplunkCimCompatibilitySummary {
  readonly mappingEngineVersion: string;
  readonly cimSpecVersion: string;
  readonly defaultProfile: CimMappingProfileId;
  readonly availableProfiles: readonly CimMappingProfileSpec[];
  readonly supportedDatasets: readonly string[];
  readonly supportedEventTypes: readonly SplunkEventType[];
  readonly customOnlyEventTypes: readonly SplunkEventType[];
  readonly taPackageId: string;
  readonly taVersion: string;
  readonly taLocalPackageAvailable: boolean;
  readonly taInstalledInSplunkStatus: 'not_verified';
  readonly liveCimValidationStatus: 'not_verified';
  readonly compatibilityNote: string;
}

export interface UpdateSplunkCimProfileResult {
  readonly integrationId: string;
  readonly profile: CimMappingProfileId;
  readonly previousProfile: CimMappingProfileId;
  readonly changed: boolean;
  readonly updatedAt: string;
  readonly integration: SplunkIntegrationRecord;
}

export interface SplunkNetworkPolicySummary {
  readonly tlsVerificationRequired: true;
  readonly redirectsAllowed: false;
  readonly allowedPublicHosts: readonly string[];
  readonly allowedInternalHosts: readonly string[];
  readonly allowedPrivateIpv4Cidrs: readonly string[];
  readonly privateDestinationsEnabled: boolean;
}

export interface SplunkIntegrationsOverview {
  readonly integrations: readonly SplunkIntegrationRecord[];
  readonly vault: SecretVaultStatus;
  readonly eventCatalog: readonly SplunkEventCatalogEntry[];
  readonly networkPolicy: SplunkNetworkPolicySummary;
  readonly deliverySemanticsNote: string;
  readonly cimMetadata: SplunkCimCompatibilitySummary;
}

export interface CreateSplunkIntegrationInput {
  readonly name: string;
  readonly description?: string | null;
  readonly enabled?: boolean;
  readonly hecEndpointUrl: string;
  readonly hecToken: string;
  readonly targetIndex?: string | null;
  readonly defaultSource?: string | null;
  readonly defaultSourcetypePrefix?: string | null;
  readonly hostOverride?: string | null;
  readonly subscriptions?: readonly string[];
  readonly minSeverity?: string;
  readonly indexerAckEnabled?: boolean;
  readonly useACK?: boolean | number;
  readonly cimMappingProfile?: string;
}

export interface UpdateSplunkIntegrationInput {
  readonly name?: string;
  readonly description?: string | null;
  readonly enabled?: boolean;
  readonly hecEndpointUrl?: string;
  readonly hecToken?: string | null;
  readonly targetIndex?: string | null;
  readonly defaultSource?: string | null;
  readonly defaultSourcetypePrefix?: string | null;
  readonly hostOverride?: string | null;
  readonly subscriptions?: readonly string[];
  readonly minSeverity?: string;
  readonly indexerAckEnabled?: boolean;
  readonly useACK?: boolean | number;
  readonly cimMappingProfile?: string;
}

export interface SplunkConnectionTestResult {
  readonly integrationId: string;
  readonly status: SplunkConnectionTestStatus;
  readonly success: boolean;
  readonly httpStatus: number | null;
  readonly hecCode: number | null;
  readonly latencyMs: number;
  readonly testedAt: string;
  readonly destinationScope: SplunkDestinationScope | null;
  readonly message: string;
  readonly failureCategory: string | null;
  readonly acknowledgmentNote: string;
}

export interface SplunkAdminStatusSummary {
  readonly total: number;
  readonly enabled: number;
  readonly verified: number;
  readonly failed: number;
  readonly untested: number;
  readonly status:
    | 'connected'
    | 'configured'
    | 'connection_failed'
    | 'implemented_not_configured';
}

export class SplunkIntegrationError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, statusCode: number, message: string) {
    super(message);
    this.name = 'SplunkIntegrationError';
    this.code = code;
    this.statusCode = statusCode;
  }
}
