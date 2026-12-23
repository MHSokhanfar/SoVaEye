import type {
  ConfidenceLevel,
  Finding,
  ScannerConfigurationSchema,
  Severity,
} from '../../types/sovaeye.ts';
import type {
  ConnectionMethod,
  InfrastructureAsset,
  InfrastructureAuthorization,
  InfrastructureConnectionProfile,
  InfrastructureEvidence,
  OfflineSnapshotInput,
  PlatformFamilyId,
  ResolvedCredentialSecret,
} from '../types.ts';

export const ASSESSMENT_CATALOG_VERSION = '1.0.0';
export const TARGET_MINIMUM_IMPLEMENTED_MODULES = 50;
export const TARGET_CATALOG_MODULES = 60;

/**
 * Strict module implementation status model.
 * Only `implemented` modules are counted toward operational module totals.
 */
export type AssessmentModuleStatus =
  | 'implemented'
  | 'partial'
  | 'planned'
  | 'unsupported';

export type AssessmentExecutionMethod = 'remote' | 'agent' | 'offline';

export type AssessmentPlatformDomain =
  | 'windows_security'
  | 'linux_security'
  | 'ad_identity'
  | 'vmware_virtualization'
  | 'network_firewall'
  | 'containers_kubernetes'
  | 'cloud_m365'
  | 'storage_backup';

export type AssessmentTestCoverageStatus =
  | 'unit_and_integration'
  | 'unit_only'
  | 'contract_only'
  | 'none';

export type AssessmentFindingResultStatus =
  | 'fail'
  | 'pass'
  | 'warning'
  | 'not_applicable'
  | 'not_assessed'
  | 'insufficient_evidence'
  | 'collection_error'
  | 'error';

export type AssessmentEvidenceQuality = 'verified' | 'partial' | 'missing';

export interface DetectedPlatformMetadata {
  readonly distribution?: string;
  readonly distributionId?: string;
  readonly distributionVersion?: string;
  readonly kernelVersion?: string;
  readonly architecture?: string;
  readonly hostIdentifier?: string;
  readonly supportedDistribution?: boolean;
  readonly supportNote?: string;
}

export type AssessmentLifecycleStage =
  | 'asset_scope_validation'
  | 'authorization_validation'
  | 'transport_selection'
  | 'evidence_collection'
  | 'evidence_validation'
  | 'security_checks'
  | 'finding_generation'
  | 'error_recording'
  | 'result_assembly';

export interface AssessmentDomainDefinition {
  readonly id: AssessmentPlatformDomain;
  readonly name: string;
  readonly platformFamily: PlatformFamilyId;
  readonly targetCount: number;
  readonly description: string;
}

export interface ExecutionMethodSupport {
  readonly method: AssessmentExecutionMethod;
  readonly status: 'supported' | 'planned' | 'unsupported';
  readonly protocolOrMechanism: string;
  readonly notes: string;
}

export interface RequiredEvidenceSpec {
  readonly id: string;
  readonly name: string;
  readonly source: string;
  readonly required: boolean;
  readonly description: string;
}

export interface EvidenceSchemaSpec {
  readonly schemaId: string;
  readonly version: string;
  readonly format: 'json' | 'yaml' | 'structured_api';
  readonly maxBytes: number;
}

export interface AuthoritativeReference {
  readonly title: string;
  readonly authority: string;
  readonly document?: string;
}

export interface AssessmentModuleDescriptor {
  readonly id: string;
  readonly catalogVersion: string;
  readonly name: string;
  readonly description: string;
  readonly domain: AssessmentPlatformDomain;
  readonly platformFamily: PlatformFamilyId;
  readonly technology: string;
  readonly assessmentObjectives: readonly string[];
  readonly securityControlCategories: readonly string[];
  readonly requiredEvidence: readonly RequiredEvidenceSpec[];
  readonly executionMethods: readonly ExecutionMethodSupport[];
  readonly requiredPermissions: readonly string[];
  readonly requiredAuthorizationScopes: readonly string[];
  readonly transportRequirements: readonly ConnectionMethod[];
  readonly evidenceSchema: EvidenceSchemaSpec;
  readonly configurationSchema: ScannerConfigurationSchema;
  readonly implementationStatus: AssessmentModuleStatus;
  readonly executable: boolean;
  readonly testCoverageStatus: AssessmentTestCoverageStatus;
  readonly knownLimitations: readonly string[];
  readonly references: readonly AuthoritativeReference[];
  readonly unavailableReason?: string;
}

export interface DomainStatusBreakdown {
  readonly domain: AssessmentPlatformDomain;
  readonly name: string;
  readonly targetCount: number;
  readonly total: number;
  readonly implemented: number;
  readonly partial: number;
  readonly planned: number;
  readonly unsupported: number;
}

export interface AssessmentStatusMetrics {
  readonly catalogVersion: string;
  readonly totalCatalogModules: number;
  readonly operationalModuleCount: number;
  readonly implementedModules: number;
  readonly partialModules: number;
  readonly plannedModules: number;
  readonly unsupportedModules: number;
  readonly targetMinimumImplemented: number;
  readonly catalogTarget: number;
  readonly byDomain: readonly DomainStatusBreakdown[];
}

export interface AssessmentCollectionError {
  readonly code: string;
  readonly stage: AssessmentLifecycleStage;
  readonly message: string;
  readonly evidenceId?: string;
  readonly recoverable: boolean;
  readonly timestamp: string;
}

export interface AssessmentControlFinding {
  readonly findingId: string;
  readonly moduleId: string;
  readonly controlId: string;
  readonly title: string;
  readonly severity: Severity;
  readonly resultStatus: AssessmentFindingResultStatus;
  readonly evidenceReferences: readonly string[];
  readonly evidenceSource: string;
  readonly evidenceTimestamp: string;
  readonly technicalExplanation: string;
  readonly riskAndImpact: string;
  readonly remediationGuidance: string;
  readonly confidence: ConfidenceLevel;
  readonly evidenceQuality: AssessmentEvidenceQuality;
  readonly benchmarkMapping?: readonly string[];
  readonly fingerprint: string;
}

export interface AssessmentControlFindingDraft {
  readonly findingId?: string;
  readonly moduleId: string;
  readonly controlId: string;
  readonly title: string;
  readonly severity: Severity;
  readonly resultStatus: AssessmentFindingResultStatus;
  readonly evidenceReferences: readonly string[];
  readonly evidenceSource: string;
  readonly evidenceTimestamp?: string;
  readonly technicalExplanation: string;
  readonly riskAndImpact: string;
  readonly remediationGuidance: string;
  readonly confidence: ConfidenceLevel;
  readonly evidenceQuality?: AssessmentEvidenceQuality;
  readonly benchmarkMapping?: readonly string[];
}

export interface AssessmentLifecycleStepTrace {
  readonly step: number;
  readonly stage: AssessmentLifecycleStage;
  readonly status: 'completed' | 'failed' | 'skipped' | 'not_implemented';
  readonly message: string;
}

export interface AssessmentModuleExecutionContext {
  readonly module: AssessmentModuleDescriptor;
  readonly asset: InfrastructureAsset;
  readonly profile: InfrastructureConnectionProfile;
  readonly authorization: InfrastructureAuthorization;
  readonly executionMethod: AssessmentExecutionMethod;
  readonly credentialSecret: ResolvedCredentialSecret | null;
  readonly moduleSettings: Readonly<Record<string, unknown>>;
  readonly offlineSnapshot?: OfflineSnapshotInput;
  readonly signal: AbortSignal;
}

export interface CollectedEvidenceBatch {
  readonly evidence: readonly InfrastructureEvidence[];
  readonly providedEvidenceSpecIds: readonly string[];
  readonly errors: readonly AssessmentCollectionError[];
}

export interface ValidatedEvidenceBatch {
  readonly valid: boolean;
  readonly normalizedEvidence: readonly InfrastructureEvidence[];
  readonly missingRequiredEvidenceIds: readonly string[];
  readonly errors: readonly AssessmentCollectionError[];
}

/**
 * Shared contract every genuinely implemented assessment module MUST satisfy.
 * Modules are never marked `implemented` unless registered with this interface
 * and backed by deterministic tests.
 */
export interface ExecutableAssessmentModule {
  readonly id: string;
  readonly implementationStatus: 'implemented';
  collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch>;
  validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<ValidatedEvidenceBatch>;
  evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<readonly AssessmentControlFindingDraft[]>;
}

export interface AssessmentModuleExecutionResult {
  readonly moduleId: string;
  readonly assetId: string;
  readonly executionMethod: AssessmentExecutionMethod;
  readonly status: 'completed' | 'insufficient_evidence' | 'failed' | 'not_implemented';
  readonly code: string;
  readonly message: string;
  readonly lifecycleTrace: readonly AssessmentLifecycleStepTrace[];
  readonly evidence: readonly InfrastructureEvidence[];
  readonly missingRequiredEvidenceIds: readonly string[];
  readonly findings: readonly AssessmentControlFinding[];
  readonly soVaEyeFindings: readonly Finding[];
  readonly collectionErrors: readonly AssessmentCollectionError[];
  readonly limitations: readonly string[];
  readonly platformMetadata?: DetectedPlatformMetadata;
  readonly startedAt: string;
  readonly completedAt: string;
}
