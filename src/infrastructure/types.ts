import type {
  ConfidenceLevel,
  Finding,
  ScannerConfigurationSchema,
  Severity,
  VerificationStatus,
} from '../types/sovaeye.ts';

export type PlatformFamilyId =
  | 'windows'
  | 'linux'
  | 'vmware'
  | 'network_devices'
  | 'containers_orchestration'
  | 'cloud_platforms'
  | 'storage_backup'
  | 'identity_infrastructure'
  | 'security_products';

export type ConnectionMethod =
  | 'https_rest'
  | 'offline_snapshot'
  | 'ssh'
  | 'winrm'
  | 'ldaps';

export type AdapterImplementationStatus =
  | 'implemented'
  | 'partially_implemented'
  | 'planned'
  | 'unavailable';

export type AdapterExecutionStatus =
  | 'configuration_valid'
  | 'connection_successful'
  | 'authentication_successful'
  | 'collection_successful'
  | 'insufficient_evidence'
  | 'unsupported'
  | 'connection_failed';

export type AdapterVerificationTier =
  | 'not_tested'
  | 'mock_verified'
  | 'loopback_verified'
  | 'staging_verified'
  | 'vendor_verified'
  | 'unsupported';

export interface AdapterVerificationStatus {
  readonly verificationTier?: AdapterVerificationTier;
  readonly unitTested: boolean;
  readonly mockIntegrationTested: boolean;
  readonly loopbackIntegrationTested?: boolean;
  readonly stagingVerified?: boolean;
  readonly realVendorIntegrationTested: boolean;
  readonly lastSuccessfulValidationAt?: string | null;
  readonly supportedVendorVersions?: readonly string[];
  readonly externalVerificationNote: string;
}

export interface AdapterPartialError {
  readonly code: string;
  readonly resource: string;
  readonly message: string;
  readonly httpStatus?: number;
}

export type CredentialCategory =
  | 'ssh_password'
  | 'ssh_private_key'
  | 'windows_integrated'
  | 'windows_username_password'
  | 'api_token'
  | 'api_key'
  | 'oauth2_client_credentials'
  | 'certificate'
  | 'none';

export type CredentialStorageBackend = 'ephemeral_memory' | 'environment_variable';

export type InfrastructureOperation =
  | 'validate_connection'
  | 'identify_platform'
  | 'collect_readonly_metadata'
  | 'collect_readonly_config'
  | 'ingest_offline_snapshot';

export type AuthorizationOperationMode = 'read_only';

export interface InfrastructurePlatform {
  readonly id: PlatformFamilyId;
  readonly name: string;
  readonly description: string;
  readonly supportedConnectionMethods: readonly ConnectionMethod[];
  readonly exampleProducts: readonly string[];
  readonly adapterCount?: number;
  readonly implementedAdapterCount?: number;
  readonly plannedAdapterCount?: number;
}

export interface InfrastructureCapability {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly operation: InfrastructureOperation;
  readonly readOnly: true;
  readonly supportedMethods: readonly ConnectionMethod[];
}

export interface InfrastructureAsset {
  readonly id: string;
  readonly name: string;
  readonly platformFamily: PlatformFamilyId;
  readonly product?: string;
  readonly productVersion?: string;
  readonly targetAddress: string;
  readonly connectionMethod: ConnectionMethod;
  readonly tags?: readonly string[];
  readonly environment?: 'production' | 'staging' | 'development' | 'lab' | 'unknown';
}

export interface InfrastructureCredentialReference {
  readonly id: string;
  readonly label: string;
  readonly category: CredentialCategory;
  readonly storageBackend: CredentialStorageBackend;
  readonly envVarName?: string;
  readonly headerName?: string;
  readonly username?: string;
  readonly allowedPlatforms: readonly PlatformFamilyId[];
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly rotatedAt?: string;
  readonly hasSecretConfigured: boolean;
}

export interface TlsVerificationSettings {
  readonly verifyCertificates: boolean;
  readonly allowSelfSigned: false;
  readonly expectedServerName?: string;
}

export interface SshHostKeyReference {
  readonly algorithm: 'ssh-ed25519' | 'ecdsa-sha2-nistp256' | 'rsa-sha2-512' | 'rsa-sha2-256';
  readonly fingerprintSha256: string;
  readonly enrolledAt: string;
  readonly strictHostKeyChecking: true;
}

export type ConnectionProfileStatus =
  | 'unverified'
  | 'verified'
  | 'validation_failed'
  | 'not_implemented'
  | 'disabled';

export interface InfrastructureConnectionProfile {
  readonly id: string;
  readonly displayName: string;
  readonly platformFamily: PlatformFamilyId;
  readonly adapterId: string;
  readonly targetHost: string;
  readonly basePath?: string;
  readonly connectionMethod: ConnectionMethod;
  readonly port?: number;
  readonly vendor?: string;
  readonly adapterConfig?: Readonly<Record<string, string | number | boolean>>;
  readonly credentialRefId: string | null;
  readonly tlsSettings: TlsVerificationSettings;
  readonly sshHostKeyRef?: SshHostKeyReference | null;
  readonly connectionTimeoutMs: number;
  readonly allowedOperations: readonly InfrastructureOperation[];
  readonly authorizationScope: string;
  readonly status: ConnectionProfileStatus;
  readonly lastValidatedAt?: string | null;
  readonly lastValidationSummary?: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface InfrastructureAuthorization {
  readonly id: string;
  readonly targetScope: string;
  readonly platformScope: readonly PlatformFamilyId[];
  readonly allowedConnectionMethods: readonly ConnectionMethod[];
  readonly permittedOperations: readonly InfrastructureOperation[];
  readonly expiresAt: string;
  readonly authorizingIdentity: string;
  readonly operationMode: AuthorizationOperationMode;
  readonly ticketOrReference?: string;
  readonly createdAt: string;
}

export interface InfrastructureConnection {
  readonly connectionId: string;
  readonly profileId: string;
  readonly adapterId: string;
  readonly connectionMethod: ConnectionMethod;
  readonly targetHost: string;
  readonly establishedAt: string;
  readonly verifiedAddress?: string;
  readonly readOnly: true;
  close(): Promise<void>;
}

export type EvidenceOrigin = 'simulation' | 'live_target' | 'offline_import';

export interface InfrastructureEvidence {
  readonly evidenceId: string;
  readonly assetId: string;
  readonly adapterId: string;
  readonly collectionMethod: ConnectionMethod;
  readonly collectedAt: string;
  readonly sourceType: 'api_response' | 'offline_snapshot' | 'platform_metadata' | 'config_document';
  readonly evidenceType: string;
  readonly content: Record<string, unknown>;
  readonly integrity: {
    readonly algorithm: 'sha256';
    readonly digest: string;
    readonly byteLength: number;
  };
  readonly sourceMetadata?: Record<string, string | number | boolean>;
  readonly evidence_origin?: EvidenceOrigin;
}

export interface InfrastructureFinding {
  readonly id: string;
  readonly assetId: string;
  readonly platform: PlatformFamilyId;
  readonly adapterId: string;
  readonly ruleId: string;
  readonly title: string;
  readonly category: string;
  readonly severity: Severity;
  readonly confidence: ConfidenceLevel;
  readonly status: VerificationStatus;
  readonly description: string;
  readonly evidenceReferences: readonly string[];
  readonly remediationGuidance: string;
  readonly complianceReferences: readonly string[];
  readonly detectedAt: string;
  readonly fingerprint: string;
  readonly affectedTarget: string;
  readonly cvssScore?: number | null;
  readonly cweIds?: readonly string[];
  readonly evidence_origin?: EvidenceOrigin;
}

export type ValidationStageName =
  | 'configuration'
  | 'credential'
  | 'reachability'
  | 'authentication'
  | 'platform_identification'
  | 'permissions';

export type ValidationStageOutcome =
  | 'passed'
  | 'failed'
  | 'skipped'
  | 'not_implemented'
  | 'unverified';

export interface ValidationStageResult {
  readonly stage: ValidationStageName;
  readonly status: ValidationStageOutcome;
  readonly code: string;
  readonly message: string;
  readonly latencyMs?: number;
}

export interface VerifiedPlatformIdentity {
  readonly platformFamily: PlatformFamilyId;
  readonly product: string;
  readonly version?: string;
  readonly evidenceSource: string;
}

export interface ConnectionValidationResult {
  readonly success: boolean;
  readonly overallStatus: 'passed' | 'failed' | 'not_implemented';
  readonly executionStatus?: AdapterExecutionStatus;
  readonly failedStage: ValidationStageName | null;
  readonly code: string;
  readonly message: string;
  readonly latencyMs: number | null;
  readonly platformIdentity: VerifiedPlatformIdentity | null;
  readonly stages: readonly ValidationStageResult[];
  readonly limitations?: readonly string[];
  readonly timestamp: string;
  readonly profileId?: string;
  readonly adapterId: string;
}

export interface OfflineSnapshotInput {
  readonly filename: string;
  readonly contentType?: string;
  readonly rawContent: string;
  readonly collectedAt?: string;
  readonly sourceLabel?: string;
}

export interface InfrastructureAssessmentContext {
  readonly asset: InfrastructureAsset;
  readonly profile: InfrastructureConnectionProfile;
  readonly authorization: InfrastructureAuthorization;
  readonly credentialSecret: ResolvedCredentialSecret | null;
  readonly offlineSnapshot?: OfflineSnapshotInput;
  readonly signal: AbortSignal;
  readonly operation: InfrastructureOperation;
}

export interface ResolvedCredentialSecret {
  readonly referenceId: string;
  readonly category: CredentialCategory;
  readonly username?: string;
  readonly headerName?: string;
  readonly secretValue: string;
}

export interface InfrastructureExecutionResult {
  readonly adapterId: string;
  readonly assetId: string;
  readonly status: 'completed' | 'failed' | 'not_implemented';
  readonly executionStatus?: AdapterExecutionStatus;
  readonly evidence: readonly InfrastructureEvidence[];
  readonly findings: readonly InfrastructureFinding[];
  readonly soVaEyeFindings: readonly Finding[];
  readonly platformIdentity?: VerifiedPlatformIdentity | null;
  readonly limitations?: readonly string[];
  readonly partialErrors?: readonly AdapterPartialError[];
  readonly startedAt: string;
  readonly completedAt: string;
  readonly errorCode?: string;
  readonly errorMessage?: string;
}

export interface InfrastructureAdapterMetadata {
  readonly id: string;
  readonly displayName: string;
  readonly description: string;
  readonly version: string;
  readonly platformFamily: PlatformFamilyId;
  readonly supportedProducts: readonly string[];
  readonly supportedVendors?: readonly string[];
  readonly supportedProtocols?: readonly string[];
  readonly supportedConnectionMethods: readonly ConnectionMethod[];
  readonly requiredPermissions: readonly string[];
  readonly capabilities: readonly InfrastructureCapability[];
  readonly configurationSchema: ScannerConfigurationSchema;
  readonly requiredCredentialCategories: readonly CredentialCategory[];
  readonly supportsReadOnly: boolean;
  readonly implementationStatus: AdapterImplementationStatus;
  readonly executable: boolean;
  readonly unavailableReason?: string;
  readonly collectionLimitations?: readonly string[];
  readonly verificationStatus?: AdapterVerificationStatus;
}

export interface InfrastructureAdapter extends Omit<InfrastructureAdapterMetadata, 'executable'> {
  readonly implementationStatus: 'implemented' | 'partially_implemented';
  validateConnection(
    context: InfrastructureAssessmentContext
  ): Promise<ConnectionValidationResult>;
  collectEvidence(
    context: InfrastructureAssessmentContext
  ): Promise<InfrastructureExecutionResult>;
}

export interface PlannedInfrastructureAdapter
  extends Omit<InfrastructureAdapterMetadata, 'executable'> {
  readonly implementationStatus: 'planned' | 'unavailable';
  readonly unavailableReason: string;
}
