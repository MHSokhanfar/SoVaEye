import type { SecretVaultStatus } from '../../../ai/secretVault.ts';
import type { PermissionKey } from '../../../iam/types.ts';
import { SplunkIntegrationError } from '../types.ts';
import type {
  SplunkEsDestinationScope,
  SplunkEsNetworkPolicySummary,
} from './splunkEsSecurity.ts';

export const SPLUNK_ES_DEPLOYMENT_TYPES = ['on_prem', 'cloud', 'unknown'] as const;
export type SplunkEsDeploymentType = (typeof SPLUNK_ES_DEPLOYMENT_TYPES)[number];

export const SPLUNK_ES_VERSION_FAMILIES = ['es_7x', 'es_8x', 'unknown'] as const;
export type SplunkEsVersionFamily = (typeof SPLUNK_ES_VERSION_FAMILIES)[number];

export const SPLUNK_ES_AUTHENTICATION_TYPES = [
  'bearer_token',
  'splunk_token',
] as const;
export type SplunkEsAuthenticationType =
  (typeof SPLUNK_ES_AUTHENTICATION_TYPES)[number];

export const SPLUNK_ES_DETECTION_CONFIDENCE_LEVELS = [
  'high',
  'medium',
  'low',
  'none',
] as const;
export type SplunkEsDetectionConfidence =
  (typeof SPLUNK_ES_DETECTION_CONFIDENCE_LEVELS)[number];

export const SPLUNK_ES_ADAPTER_IDS = [
  'es7_adapter',
  'es8_adapter',
  'es7_cloud_restricted',
  'es8_cloud_restricted',
  'discovery_only',
] as const;
export type SplunkEsAdapterId = (typeof SPLUNK_ES_ADAPTER_IDS)[number];

export const SPLUNK_ES_CONNECTION_OUTCOMES = [
  'connected',
  'authentication_failed',
  'permission_denied',
  'unsupported_version',
  'unsupported_deployment',
  'partially_detected',
  'endpoint_blocked',
  'tls_failed',
  'dns_failed',
  'timeout',
  'unavailable',
] as const;
export type SplunkEsConnectionOutcome =
  (typeof SPLUNK_ES_CONNECTION_OUTCOMES)[number];

export type SplunkEsConnectionStatus = 'untested' | SplunkEsConnectionOutcome;

export const SPLUNK_ES_CAPABILITY_NAMES = [
  'rest_connectivity',
  'version_detection',
  'es_version_detection',
  'notable_read',
  'notable_details_read',
  'review_statuses_read',
  'incident_review_read',
  'legacy_notable_update',
  'notable_update',
  'mission_control_findings_read',
  'mission_control_finding_details_read',
  'mission_control_finding_update',
  'mission_control_investigations_read',
  'mission_control_investigation_details_read',
  'mission_control_investigation_notes_read',
  'mission_control_investigation_update',
  'correlation_search_read',
  'correlation_search_deploy',
  'rba_support',
  'custom_ca_support',
] as const;
export type SplunkEsCapabilityName = (typeof SPLUNK_ES_CAPABILITY_NAMES)[number];

export const SPLUNK_ES_CAPABILITY_STATUSES = [
  'supported',
  'unsupported',
  'unknown',
  'not_tested',
  'requires_permission',
  'deferred',
] as const;
export type SplunkEsCapabilityStatus =
  (typeof SPLUNK_ES_CAPABILITY_STATUSES)[number];

export interface SplunkEsCapabilityResult {
  readonly capability: SplunkEsCapabilityName;
  readonly status: SplunkEsCapabilityStatus;
  readonly evidence: readonly string[];
  readonly checkedAt: string;
  readonly requiredPermission: PermissionKey | null;
  readonly adapter: SplunkEsAdapterId;
  readonly limitations: readonly string[];
}

export interface SplunkEsVersionDetectionResult {
  readonly detectedProduct: string | null;
  readonly detectedSplunkVersion: string | null;
  readonly detectedEsVersion: string | null;
  readonly versionFamily: SplunkEsVersionFamily;
  readonly unsupportedVersion: boolean;
  readonly detectionConfidence: SplunkEsDetectionConfidence;
  readonly detectionEvidence: readonly string[];
  readonly detectionTimestamp: string;
}

export interface SplunkEsDeploymentDetectionResult {
  readonly configuredDeploymentType: SplunkEsDeploymentType;
  readonly detectedDeploymentType: SplunkEsDeploymentType;
  readonly unsupportedDeployment: boolean;
  readonly detectionConfidence: SplunkEsDetectionConfidence;
  readonly detectionEvidence: readonly string[];
  readonly cloudRestrictionsApplied: boolean;
  readonly detectionTimestamp: string;
}

export interface SplunkEsCompatibilityMatrixEntry {
  readonly versionFamily: SplunkEsVersionFamily;
  readonly deploymentType: SplunkEsDeploymentType;
  readonly adapterId: SplunkEsAdapterId;
  readonly cloudRestricted: boolean;
  readonly summary: string;
}

/**
 * Public, secret-free persisted Splunk ES integration record returned by repositories and APIs.
 * NEVER includes plaintext credentials or raw AES-256-GCM ciphertext/IV/authTag.
 */
export interface SplunkEsIntegrationRecord {
  readonly id: string;
  readonly name: string;
  readonly description: string | null;
  readonly enabled: boolean;
  readonly deploymentType: SplunkEsDeploymentType;
  readonly configuredVersionFamily: SplunkEsVersionFamily;
  readonly endpointUrl: string;
  readonly endpointHost: string;
  readonly endpointPort: number;
  readonly destinationScope: SplunkEsDestinationScope;
  readonly authenticationType: SplunkEsAuthenticationType;
  readonly hasCredentials: true;
  readonly credentialKeyVersion: number;
  readonly credentialKeyFingerprint: string;
  readonly credentialMaskedHint: string;
  readonly credentialUpdatedAt: string;
  readonly customCaEnabled: boolean;
  readonly connectionStatus: SplunkEsConnectionStatus;
  readonly detectedProduct: string | null;
  readonly detectedSplunkVersion: string | null;
  readonly detectedVersion: string | null;
  readonly detectedVersionFamily: SplunkEsVersionFamily;
  readonly detectionConfidence: SplunkEsDetectionConfidence;
  readonly detectedDeploymentType: SplunkEsDeploymentType;
  readonly detectedAdapter: SplunkEsAdapterId | null;
  readonly detectedCapabilities: readonly SplunkEsCapabilityResult[];
  readonly detectionEvidence: readonly string[];
  readonly lastConnectionTestAt: string | null;
  readonly lastSuccessfulConnectionAt: string | null;
  readonly lastTestLatencyMs: number | null;
  readonly lastErrorCode: string | null;
  readonly lastErrorMessage: string | null;
  readonly lastErrorAt: string | null;
  readonly createdBy: string | null;
  readonly updatedBy: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface CreateSplunkEsIntegrationInput {
  readonly name: string;
  readonly description?: string | null;
  readonly enabled?: boolean;
  readonly deploymentType?: SplunkEsDeploymentType;
  readonly configuredVersionFamily?: SplunkEsVersionFamily;
  readonly endpointUrl: string;
  readonly authenticationType?: SplunkEsAuthenticationType;
  readonly credentialToken: string;
  readonly customCaEnabled?: boolean;
}

export interface UpdateSplunkEsIntegrationInput {
  readonly name?: string;
  readonly description?: string | null;
  readonly enabled?: boolean;
  readonly deploymentType?: SplunkEsDeploymentType;
  readonly configuredVersionFamily?: SplunkEsVersionFamily;
  readonly endpointUrl?: string;
  readonly authenticationType?: SplunkEsAuthenticationType;
  readonly credentialToken?: string | null;
  readonly customCaEnabled?: boolean;
}

export interface RotateSplunkEsCredentialInput {
  readonly credentialToken: string;
  readonly authenticationType?: SplunkEsAuthenticationType;
}

export interface SplunkEsConnectionTestResult {
  readonly integrationId: string;
  readonly outcome: SplunkEsConnectionOutcome;
  readonly connected: boolean;
  readonly testedAt: string;
  readonly latencyMs: number;
  readonly adapter: SplunkEsAdapterId;
  readonly cloudRestrictionsApplied: boolean;
  readonly versionDetection: SplunkEsVersionDetectionResult;
  readonly deploymentDetection: SplunkEsDeploymentDetectionResult;
  readonly capabilities: readonly SplunkEsCapabilityResult[];
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
  readonly readOnlyVerified: true;
  readonly liveSplunkValidationNote: string;
}

export interface SplunkEsCapabilityReport {
  readonly integrationId: string;
  readonly integrationName: string;
  readonly enabled: boolean;
  readonly connectionStatus: SplunkEsConnectionStatus;
  readonly configuredDeploymentType: SplunkEsDeploymentType;
  readonly detectedDeploymentType: SplunkEsDeploymentType;
  readonly configuredVersionFamily: SplunkEsVersionFamily;
  readonly detectedVersionFamily: SplunkEsVersionFamily;
  readonly detectedProduct: string | null;
  readonly detectedSplunkVersion: string | null;
  readonly detectedEsVersion: string | null;
  readonly detectionConfidence: SplunkEsDetectionConfidence;
  readonly detectedAdapter: SplunkEsAdapterId | null;
  readonly customCaEnabled: boolean;
  readonly lastConnectionTestAt: string | null;
  readonly lastSuccessfulConnectionAt: string | null;
  readonly lastErrorCode: string | null;
  readonly lastErrorMessage: string | null;
  readonly capabilities: readonly SplunkEsCapabilityResult[];
  readonly detectionEvidence: readonly string[];
}

export interface SplunkEsIntegrationsOverview {
  readonly integrations: readonly SplunkEsIntegrationRecord[];
  readonly vault: SecretVaultStatus;
  readonly networkPolicy: SplunkEsNetworkPolicySummary;
  readonly compatibilityMatrix: readonly SplunkEsCompatibilityMatrixEntry[];
  readonly stageBoundaryNote: string;
}

export interface SplunkEsAdminStatusSummary {
  readonly totalCount: number;
  readonly enabledCount: number;
  readonly connectedCount: number;
  readonly failingCount: number;
  readonly status: 'not_configured' | 'healthy' | 'degraded' | 'disabled';
}

export type SplunkEsHttpErrorCategory =
  | 'invalid_request'
  | 'authentication_failed'
  | 'permission_denied'
  | 'not_found'
  | 'method_not_allowed'
  | 'rate_limited'
  | 'remote_unavailable'
  | 'tls_failed'
  | 'dns_failed'
  | 'endpoint_blocked'
  | 'timeout'
  | 'concurrency_limited'
  | 'response_invalid';

export class SplunkEsError extends SplunkIntegrationError {
  readonly category: SplunkEsHttpErrorCategory | 'validation' | 'not_found';
  readonly remoteHttpStatus: number | null;
  readonly retryAfterSeconds: number | null;
  readonly dispatchedUncertain: boolean;

  constructor(
    code: string,
    statusCode: number,
    message: string,
    options: {
      readonly category?: SplunkEsHttpErrorCategory | 'validation' | 'not_found';
      readonly remoteHttpStatus?: number | null;
      readonly retryAfterSeconds?: number | null;
      readonly dispatchedUncertain?: boolean;
    } = {}
  ) {
    super(code, statusCode, message);
    this.name = 'SplunkEsError';
    this.category = options.category ?? 'validation';
    this.remoteHttpStatus = options.remoteHttpStatus ?? null;
    this.retryAfterSeconds = options.retryAfterSeconds ?? null;
    this.dispatchedUncertain = options.dispatchedUncertain === true;
  }
}

// ============================================================================
// Stage E3-D2 — Read-Only Notable, Review Status, Finding & Investigation Types
// ============================================================================

export type SplunkEsSortDirection = 'asc' | 'desc';

export interface SplunkEsPaginationMeta {
  readonly count: number;
  readonly offset: number;
  readonly returned: number;
  readonly total: number | null;
  readonly hasMore: boolean;
}

export interface SplunkEsOperationalReadMeta {
  readonly integrationId: string;
  readonly adapter: SplunkEsAdapterId;
  readonly versionFamily: SplunkEsVersionFamily;
  readonly deploymentType: SplunkEsDeploymentType;
  readonly cloudRestrictionsApplied: boolean;
  readonly readOnly: true;
  readonly retrievedAt: string;
  readonly latencyMs: number;
  readonly limitations: readonly string[];
}

export interface SplunkEsNormalizedNotable {
  readonly notableId: string;
  readonly eventId: string;
  readonly ruleName: string | null;
  readonly ruleTitle: string | null;
  readonly ruleDescription: string | null;
  readonly statusId: string | null;
  readonly statusLabel: string | null;
  readonly statusGroup: string | null;
  readonly urgency: string | null;
  readonly severity: string | null;
  readonly owner: string | null;
  readonly disposition: string | null;
  readonly securityDomain: string | null;
  readonly source: string | null;
  readonly sourcetype: string | null;
  readonly host: string | null;
  readonly time: string | null;
  readonly src: string | null;
  readonly dest: string | null;
  readonly user: string | null;
  readonly rawFieldCount: number;
}

export interface SplunkEsNotableDetail extends SplunkEsNormalizedNotable {
  readonly index: string | null;
  readonly comment: string | null;
  readonly tags: readonly string[];
  readonly additionalAttributes: Readonly<Record<string, string | number | boolean | null>>;
}

export interface SplunkEsNotableListQuery {
  readonly earliest?: string;
  readonly latest?: string;
  readonly count?: number;
  readonly offset?: number;
  readonly status?: string;
  readonly urgency?: string;
  readonly owner?: string;
  readonly sortDir?: SplunkEsSortDirection;
}

export interface SplunkEsNotableListResponse {
  readonly notables: readonly SplunkEsNormalizedNotable[];
  readonly pagination: SplunkEsPaginationMeta;
  readonly appliedFilters: Readonly<Record<string, string | number>>;
  readonly meta: SplunkEsOperationalReadMeta;
}

export interface SplunkEsNotableDetailResponse {
  readonly notable: SplunkEsNotableDetail;
  readonly meta: SplunkEsOperationalReadMeta;
}

export interface SplunkEsReviewStatusRecord {
  readonly statusId: string;
  readonly stanzaName: string;
  readonly label: string;
  readonly description: string | null;
  readonly statusType: string | null;
  readonly disabled: boolean;
  readonly isDefault: boolean;
  readonly isEnd: boolean;
  readonly hidden: boolean;
  readonly selected: boolean;
  readonly allowedTransitions: readonly string[];
}

export interface SplunkEsReviewStatusListResponse {
  readonly reviewStatuses: readonly SplunkEsReviewStatusRecord[];
  readonly total: number;
  readonly meta: SplunkEsOperationalReadMeta;
}

export interface SplunkEsNormalizedFinding {
  readonly findingId: string;
  readonly title: string | null;
  readonly description: string | null;
  readonly ruleName: string | null;
  readonly status: string | null;
  readonly statusId: string | null;
  readonly urgency: string | null;
  readonly severity: string | null;
  readonly owner: string | null;
  readonly disposition: string | null;
  readonly securityDomain: string | null;
  readonly source: string | null;
  readonly createdAt: string | null;
  readonly updatedAt: string | null;
  readonly entitySummary: Readonly<{
    readonly src: string | null;
    readonly dest: string | null;
    readonly user: string | null;
    readonly host: string | null;
  }>;
  readonly additionalAttributes: Readonly<Record<string, string | number | boolean | null>>;
}

export interface SplunkEsFindingListQuery {
  readonly earliest?: string;
  readonly latest?: string;
  readonly count?: number;
  readonly offset?: number;
  readonly status?: string;
  readonly urgency?: string;
  readonly owner?: string;
  readonly sortDir?: SplunkEsSortDirection;
  readonly ids?: string;
}

export interface SplunkEsFindingListResponse {
  readonly findings: readonly SplunkEsNormalizedFinding[];
  readonly pagination: SplunkEsPaginationMeta;
  readonly appliedFilters: Readonly<Record<string, string | number>>;
  readonly meta: SplunkEsOperationalReadMeta;
}

export interface SplunkEsFindingDetailResponse {
  readonly finding: SplunkEsNormalizedFinding;
  readonly meta: SplunkEsOperationalReadMeta;
}

export interface SplunkEsNormalizedInvestigation {
  readonly investigationId: string;
  readonly name: string | null;
  readonly description: string | null;
  readonly status: string | null;
  readonly urgency: string | null;
  readonly sensitivity: string | null;
  readonly owner: string | null;
  readonly disposition: string | null;
  readonly createdAt: string | null;
  readonly updatedAt: string | null;
  readonly findingCount: number | null;
  readonly findingIds: readonly string[];
  readonly additionalAttributes: Readonly<Record<string, string | number | boolean | null>>;
}

export interface SplunkEsInvestigationListQuery {
  readonly earliest?: string;
  readonly latest?: string;
  readonly count?: number;
  readonly offset?: number;
  readonly status?: string;
  readonly urgency?: string;
  readonly owner?: string;
  readonly sortDir?: SplunkEsSortDirection;
  readonly ids?: string;
}

export interface SplunkEsInvestigationListResponse {
  readonly investigations: readonly SplunkEsNormalizedInvestigation[];
  readonly pagination: SplunkEsPaginationMeta;
  readonly appliedFilters: Readonly<Record<string, string | number>>;
  readonly meta: SplunkEsOperationalReadMeta;
}

export interface SplunkEsInvestigationDetailResponse {
  readonly investigation: SplunkEsNormalizedInvestigation;
  readonly meta: SplunkEsOperationalReadMeta;
}

// ============================================================================
// Stage E3-D5B — Read-Only ES 8.x Mission Control Investigation Notes Types
// ============================================================================

export interface SplunkEsInvestigationNotesQuery {
  readonly count?: number;
  readonly offset?: number;
}

export interface SplunkEsNormalizedInvestigationNote {
  readonly noteId: string;
  readonly title: string | null;
  readonly content: string;
  readonly contentTruncated: boolean;
  readonly author: string | null;
  readonly createdAt: string | null;
  readonly updatedAt: string | null;
  readonly aiGenerated: boolean | null;
  readonly sourceType: string | null;
  readonly attachmentCount: number;
}

export interface SplunkEsInvestigationNotesResponse {
  readonly investigationId: string;
  readonly notes: readonly SplunkEsNormalizedInvestigationNote[];
  readonly pagination: SplunkEsPaginationMeta;
  readonly meta: SplunkEsOperationalReadMeta;
}

// ============================================================================
// Stage E3-D3 — Controlled Notable & Mission Control Finding Mutation Types
// ============================================================================

export const SPLUNK_ES_MUTATION_TARGET_TYPES = [
  'notable',
  'finding',
  'investigation',
] as const;
export type SplunkEsMutationTargetType =
  (typeof SPLUNK_ES_MUTATION_TARGET_TYPES)[number];

export const SPLUNK_ES_MUTATION_STATUSES = [
  'pending',
  'dispatched',
  'succeeded',
  'failed',
  'rejected',
  'uncertain_timeout',
  'reconciliation_required',
  'reconciled',
] as const;
export type SplunkEsMutationStatus = (typeof SPLUNK_ES_MUTATION_STATUSES)[number];

/**
 * Minimized, sanitized triage state snapshot stored in the mutation ledger and
 * before/after audit records (never stores raw events, secrets, or tokens).
 */
export interface SplunkEsMutationStateSnapshot {
  readonly statusId?: string | null;
  readonly status?: string | null;
  readonly statusLabel?: string | null;
  readonly urgency?: string | null;
  readonly owner?: string | null;
  readonly disposition?: string | null;
  readonly sensitivity?: string | null;
  readonly updatedAt?: string | null;
  readonly comment?: string | null;
}

/**
 * Strictly allowlisted writable triage changes for ES 7.x Notable updates
 * via POST /services/notable_update.
 */
export interface SplunkEs7NotableMutationChanges {
  readonly statusId?: string;
  readonly urgency?: string;
  readonly owner?: string;
  readonly disposition?: string;
  readonly comment?: string;
}

/**
 * Strictly allowlisted writable triage changes for ES 8.x Mission Control Finding updates
 * via POST /servicesNS/nobody/missioncontrol/public/v2/findings/{id}.
 */
export interface SplunkEs8FindingMutationChanges {
  readonly status?: string;
  readonly urgency?: string;
  readonly owner?: string;
  readonly disposition?: string;
}

export interface SplunkEsNotableMutationInput {
  readonly idempotencyKey: string;
  readonly expectedState: SplunkEsMutationStateSnapshot;
  readonly changes: SplunkEs7NotableMutationChanges;
  readonly reason?: string;
  /** Optional bounded read-verification search window (defaults to -30d..now). */
  readonly earliest?: string;
  readonly latest?: string;
}

export interface SplunkEsFindingMutationInput {
  readonly idempotencyKey: string;
  readonly expectedState: SplunkEsMutationStateSnapshot;
  readonly changes: SplunkEs8FindingMutationChanges;
  readonly reason?: string;
}

/**
 * Persisted, secret-free record in `splunk_es_mutation_requests` (Migration v11).
 */
export interface SplunkEsMutationRecord {
  readonly id: string;
  readonly integrationId: string;
  readonly idempotencyKey: string;
  readonly requestFingerprint: string;
  readonly targetType: SplunkEsMutationTargetType;
  readonly targetId: string;
  readonly adapterId: SplunkEsAdapterId;
  readonly operationId: string;
  readonly actorId: string;
  readonly correlationId: string;
  readonly reason: string | null;
  readonly requestedChanges: Readonly<Record<string, string>>;
  readonly expectedState: SplunkEsMutationStateSnapshot;
  readonly beforeState: SplunkEsMutationStateSnapshot | null;
  readonly afterState: SplunkEsMutationStateSnapshot | null;
  readonly status: SplunkEsMutationStatus;
  readonly remoteHttpStatus: number | null;
  readonly remoteRequestId: string | null;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
  readonly reconciliationAttempts: number;
  readonly reconciliationSummary: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly dispatchedAt: string | null;
  readonly completedAt: string | null;
}

export interface SplunkEsMutationExecutionResult {
  readonly httpStatus: 200 | 202;
  readonly mutation: SplunkEsMutationRecord;
  readonly idempotentReplay: boolean;
  readonly reconciliationRequired: boolean;
  readonly limitations: readonly string[];
}

export interface SplunkEsMutationListQuery {
  readonly status?: SplunkEsMutationStatus;
  readonly targetType?: SplunkEsMutationTargetType;
  readonly targetId?: string;
  readonly limit?: number;
  readonly offset?: number;
}

export interface SplunkEsMutationListResponse {
  readonly integrationId: string;
  readonly mutations: readonly SplunkEsMutationRecord[];
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
}

// ============================================================================
// Stage E3-D5C — Controlled ES 8.x Investigation Triage Mutation Types
// ============================================================================

/**
 * Strictly allowlisted writable triage fields for ES 8.x Mission Control Investigation
 * updates via `POST /servicesNS/nobody/missioncontrol/public/v2/investigations/{id}`.
 * Free-text fields (name, description), notes, comments, attachments, finding_ids,
 * bulk fields, and deletion are strictly excluded.
 */
export interface SplunkEs8InvestigationMutationChanges {
  readonly status?: string;
  readonly owner?: string;
  readonly urgency?: string;
  readonly disposition?: string;
  readonly sensitivity?: string;
}

export interface SplunkEsInvestigationMutationInput {
  readonly idempotencyKey: string;
  readonly expectedState: SplunkEsMutationStateSnapshot;
  readonly changes: SplunkEs8InvestigationMutationChanges;
  readonly reason?: string;
}

export const SPLUNK_ES_MUTATION_EVENT_TYPES = [
  'claimed',
  'before_state_captured',
  'dispatched',
  'succeeded',
  'failed',
  'rejected',
  'uncertain_timeout',
  'reconciliation_started',
  'reconciliation_required',
  'reconciled',
  'recovered_on_startup',
] as const;
export type SplunkEsMutationEventType =
  (typeof SPLUNK_ES_MUTATION_EVENT_TYPES)[number];

/**
 * Append-only mutation lifecycle event stored in `splunk_es_mutation_events` (Migration v12).
 * Never stores raw note bodies or credentials.
 */
export interface SplunkEsMutationEventRecord {
  readonly id: string;
  readonly mutationId: string;
  readonly integrationId: string;
  readonly targetType: SplunkEsMutationTargetType;
  readonly targetId: string;
  readonly eventType: SplunkEsMutationEventType;
  readonly fromStatus: SplunkEsMutationStatus | null;
  readonly toStatus: SplunkEsMutationStatus;
  readonly actorId: string;
  readonly correlationId: string;
  readonly summary: string | null;
  readonly metadata: Readonly<Record<string, unknown>> | null;
  readonly createdAt: string;
}

export interface SplunkEsInvestigationMutationDetailResponse {
  readonly mutation: SplunkEsMutationRecord;
  readonly events: readonly SplunkEsMutationEventRecord[];
}
