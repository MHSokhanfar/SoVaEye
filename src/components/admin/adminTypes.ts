export type ManagedAiProviderType =
  | 'openai'
  | 'anthropic'
  | 'xai'
  | 'gemini'
  | 'ollama';

export type ProviderConnectionStatus =
  | 'untested'
  | 'test_successful'
  | 'invalid_credentials'
  | 'rate_limited'
  | 'provider_unavailable'
  | 'unsupported_endpoint'
  | 'timeout'
  | 'model_unavailable'
  | 'config_invalid'
  | 'connection_failed';

export interface AiProviderModelOption {
  id: string;
  label: string;
}

export interface AiProviderDefinitionDto {
  type: ManagedAiProviderType;
  displayName: string;
  vendor: string;
  description: string;
  requiresApiKey: boolean;
  isLocalProvider: boolean;
  defaultBaseUrl: string;
  allowedDefaultHosts: string[];
  supportsCustomBaseUrl: boolean;
  supportsModelDiscovery: boolean;
  supportsCustomModelId: boolean;
  supportsMaxOutputTokens: boolean;
  supportsTemperature: boolean;
  supportsTopP: boolean;
  defaultModel: string;
  suggestedModels: AiProviderModelOption[];
  defaultTimeoutMs: number;
  defaultMaxOutputTokens: number;
  authHeaderDescription: string;
  connectivityProbeDescription: string;
  completionEndpointDescription?: string;
  runtimeExecutionSupported?: boolean;
}

export interface SecretVaultStatusDto {
  configured: boolean;
  valid: boolean;
  algorithm: 'aes-256-gcm';
  keySource: 'environment_variable';
  envVarName: 'SOVAEYE_PROVIDER_SECRET_KEY';
  externalKmsIntegrated: false;
  persistentStorageEnabled: boolean;
  keyFingerprint: string | null;
  previousKeyConfigured: boolean;
  configurationError: string | null;
}

export interface ProviderConnectivityChecksDto {
  configurationValid: boolean;
  providerReachable: boolean;
  authenticationSuccessful: boolean;
  modelAvailable: boolean | null;
  testSuccessful: boolean;
}

export interface ProviderConnectivityResultDto {
  status: ProviderConnectionStatus;
  checks: ProviderConnectivityChecksDto;
  httpStatus: number | null;
  latencyMs: number;
  testedEndpoint: string | null;
  discoveredModels: string[];
  selectedModelFound: boolean | null;
  message: string;
  errorCode: string | null;
  testedAt: string;
}

export interface ManagedAiProviderDto {
  id: string;
  name: string;
  providerType: ManagedAiProviderType;
  baseUrl: string;
  model: string;
  customModelId: string | null;
  timeoutMs: number;
  maxOutputTokens: number;
  parameters: {
    temperature?: number | null;
    topP?: number | null;
  };
  enabled: boolean;
  isDefault: boolean;
  hasApiKey: boolean;
  apiKeyMaskedHint: string | null;
  apiKeyFingerprint: string | null;
  apiKeyUpdatedAt: string | null;
  healthStatus: ProviderConnectionStatus;
  lastChecks: ProviderConnectivityChecksDto | null;
  lastTestedAt: string | null;
  lastSuccessAt: string | null;
  lastErrorCode: string | null;
  lastErrorMessage: string | null;
  lastLatencyMs: number | null;
  discoveredModels: string[];
  createdAt: string;
  updatedAt: string;
}

export interface AiProvidersSummaryDto {
  total: number;
  enabled: number;
  healthy: number;
  failed: number;
  untested: number;
  defaultProviderId: string | null;
  defaultProviderName: string | null;
  vault: SecretVaultStatusDto;
}

export type AiRuntimeSourceDto = 'managed_provider' | 'legacy_env_gemini' | 'none';

export interface AiRuntimeResolutionStatusDto {
  ready: boolean;
  source: AiRuntimeSourceDto;
  providerId: string | null;
  providerName: string | null;
  providerType: ManagedAiProviderType | null;
  model: string | null;
  baseUrl: string | null;
  healthStatus: ProviderConnectionStatus | 'legacy_env' | 'unconfigured';
  reasonCode: string;
  reason: string;
  legacyGeminiEnvConfigured: boolean;
}

export interface AiProviderNetworkPolicyDto {
  cloudHttpsEnforced: true;
  tlsVerificationEnforced: true;
  redirectsDisabled: true;
  ollamaLoopbackDefault: true;
  ollamaLanAllowed: boolean;
  extraAllowedCloudHosts: string[];
}

export interface AiProviderTypeCoverageDto {
  configured: number;
  enabled: number;
  healthy: number;
  failed: number;
}

export interface AiProviderDiagnosticsDto {
  summary: AiProvidersSummaryDto;
  vault: SecretVaultStatusDto;
  networkPolicy: AiProviderNetworkPolicyDto;
  providersByType: Record<ManagedAiProviderType, AiProviderTypeCoverageDto>;
  runtime: AiRuntimeResolutionStatusDto;
  verificationNotice: string;
}

export interface AdminSessionDto {
  sessionId: string;
  operatorId: string;
  issuedAt: string;
  expiresAt: string;
  remainingSeconds: number;
  status: 'active' | 'expired' | 'revoked';
  isCurrent: boolean;
  clientFingerprint: string | null;
}

export interface AdminSessionDiagnosticsDto {
  status: {
    mode: 'env_passcode' | 'claimed_persistent' | 'claimed_memory' | 'unclaimed_first_run';
    passcodeConfigured: boolean;
    persistentSessions: boolean;
    multiUserRbacAvailable: false;
    limitationNote: string;
  };
  sessionTtlSeconds: number;
  maxFailedAttempts: number;
  lockoutWindowSeconds: number;
  lockoutDurationSeconds: number;
  activeSessionCount: number;
  activeLockoutCount: number;
  recentFailureBuckets: Array<{
    clientKey: string;
    recentFailures: number;
    locked: boolean;
    lockedUntil: string | null;
  }>;
}

export interface PlatformConfigDto {
  classification: string;
  editable: {
    organizationDisplayName: string;
    defaultAssessmentProfile: 'passive' | 'standard';
    defaultReportFormat: 'html' | 'pdf' | 'json';
  };
  environmentManaged: {
    nodeEnv: string;
    port: number;
    maxConcurrentAssessments: number;
    assessmentTimeoutMs: number;
    retentionDays: number;
    requireAuthForAllApis: boolean;
    enableSourceBrowser: boolean;
    operatorPasscodeConfigured: boolean;
    providerSecretKeyConfigured: boolean;
    providerSecretKeyValid: boolean;
    ollamaLanEnabled: boolean;
    extraAllowedAiHostsCount: number;
    deliveryWorkerEnabled?: boolean;
    deliveryWorkerConcurrency?: number;
    deliveryAllowedHostsCount?: number;
    deliveryMaxAttempts?: number;
    deliveryRequestTimeoutMs?: number;
    deliveryRetentionDays?: number;
  };
  readOnlySystem: {
    storageEngine: string;
    schemaVersion: number;
    simulationConcurrencyLimit: number;
    simulationBannerEnforced: boolean;
    webApiScanners: string;
    enterpriseModules: string;
    baseInfrastructureAdapters: string;
    secretEncryptionAlgorithm: string;
    webhookDeliveryEngine?: string;
    configuredAiProvidersCount: number;
    defaultAiProvider: string | null;
  };
  plannedOrUnsupported: Array<{
    id: string;
    name: string;
    status: 'planned' | 'unsupported';
    note: string;
  }>;
}

export interface BackupEncryptionSummaryDto {
  algorithm: 'aes-256-gcm';
  keySource: 'environment_variable';
  masterKeyIncluded: false;
  requiresSecretVaultKey: boolean;
  keyFingerprints: string[];
  encryptedRecordCounts: {
    aiProvidersEncrypted: number;
    slackIntegrationsEncrypted: number;
    splunkHecIntegrationsEncrypted: number;
    splunkEsIntegrationsEncrypted: number;
    totalEncryptedRecords: number;
  };
  notice: string;
}

export interface BackupSecretVaultCompatibilityDto {
  checked: boolean;
  compatible: boolean;
  requiresSecretVaultKey: boolean;
  vaultConfigured: boolean;
  vaultValid: boolean;
  activeKeyFingerprint: string | null;
  previousKeyConfigured: boolean;
  backupKeyFingerprints: string[];
  encryptedRecordCounts: {
    aiProvidersEncrypted: number;
    slackIntegrationsEncrypted: number;
    splunkHecIntegrationsEncrypted: number;
    splunkEsIntegrationsEncrypted: number;
    totalEncryptedRecords: number;
  };
  decryptedVerifiedCount: number;
  usedPreviousKeyCount: number;
  failedDecryptionCount: number;
  errorCode: string | null;
  message: string;
}

export interface BackupEntryDto {
  backupId: string;
  fileName: string;
  createdAt: string;
  formatVersion?: string | null;
  appVersion?: string | null;
  status?: 'complete' | 'partial';
  schemaVersion: number | null;
  sizeBytes: number;
  sha256: string | null;
  hasManifest: boolean;
  isLatestKnownGood?: boolean;
  isRestoreLocked?: boolean;
  requiresSecretVaultKey?: boolean;
  encryptedRecordCount?: number;
  manifest: {
    backupId: string;
    fileName: string;
    createdAt: string;
    formatVersion?: string;
    appVersion?: string;
    status?: 'complete' | 'partial';
    walMode?: string;
    label?: string;
    schemaVersion: number;
    sizeBytes: number;
    pagesTransferred: number;
    sha256: string;
    integrityCheck: 'ok';
    tableCounts: Record<string, number>;
    encryptionSummary?: BackupEncryptionSummaryDto;
    excludedData: string[];
  } | null;
}

export interface BackupStorageSummaryDto {
  totalBackups: number;
  completeBackups: number;
  partialBackups: number;
  totalBytes: number;
  latestKnownGoodBackupId: string | null;
  latestKnownGoodFileName: string | null;
  latestKnownGoodCreatedAt: string | null;
  restoreInProgress: boolean;
  activeRestoreFileName: string | null;
}

export interface BackupSecretVaultStatusDto {
  configured: boolean;
  valid: boolean;
  keyFingerprint: string | null;
  previousKeyConfigured: boolean;
  algorithm: string;
  externalKmsIntegrated: boolean;
  configurationError: string | null;
}

export interface BackupRetentionPolicyDto {
  enabled: boolean;
  maxBackupCount: number;
  maxBackupAgeDays: number;
  maxTotalBytes: number;
  updatedAt: string | null;
  updatedBy: string | null;
}

export interface BackupRetentionEvaluationDto {
  evaluatedAt: string;
  policy: BackupRetentionPolicyDto;
  dryRun: boolean;
  protectedBackupIds: string[];
  deletedFiles: string[];
  retainedCount: number;
  freedBytes: number;
  remainingBytes: number;
  skippedReasons: Array<{ fileName: string; reason: string }>;
}

export interface RestorePreflightCheckItemDto {
  id: string;
  label: string;
  status: 'pass' | 'warn' | 'fail';
  message: string;
  code?: string;
}

export interface RestorePreflightDto {
  ready: boolean;
  fileName: string;
  backupId: string;
  checkedAt: string;
  sha256: string | null;
  formatVersion: string | null;
  schemaVersion: number | null;
  currentSchemaVersion: number | null;
  checks: RestorePreflightCheckItemDto[];
  secretVaultCompatibility: BackupSecretVaultCompatibilityDto | null;
  iamConsistency: {
    valid: boolean;
    bootstrapped: boolean;
    totalUsers: number;
    activeSuperAdmins: number;
    totalRoles: number;
    totalPermissions: number;
    message: string;
  } | null;
  blockers: string[];
  warnings: string[];
}

export interface RestoreHistoryEntryDto {
  restoreId: string;
  backupId: string;
  fileName: string;
  actorId: string;
  correlationId: string;
  status: 'in_progress' | 'succeeded' | 'failed' | 'rolled_back' | 'blocked';
  startedAt: string;
  completedAt: string | null;
  preRestoreBackupId: string | null;
  preRestoreFileName: string | null;
  restoredSchemaVersion: number | null;
  restoredSha256: string | null;
  secretVaultCompatible: boolean | null;
  errorCode: string | null;
  errorMessage: string | null;
}

// ============================================================================
// Stage 9B — Automated Backup Scheduling & Off-Site Disaster Recovery DTOs
// ============================================================================

export type BackupScheduleFrequencyDto = 'daily' | 'weekly';
export type MissedSchedulePolicyDto = 'run_once_on_startup' | 'skip';
export type ReplicationLifecycleStatusDto =
  | 'eligible'
  | 'uploading'
  | 'verifying'
  | 'verified'
  | 'failed'
  | 'interrupted';

export type RemoteCapabilityTriStateDto =
  | 'enabled'
  | 'suspended'
  | 'disabled'
  | 'unsupported'
  | 'unknown';

export interface BackupScheduleConfigDto {
  enabled: boolean;
  frequency: BackupScheduleFrequencyDto;
  dayOfWeek: number;
  hour: number;
  minute: number;
  timezone: string;
  enforceLocalRetention: boolean;
  replicateToRemote: boolean;
  enforceRemoteRetention: boolean;
  missedRunPolicy: MissedSchedulePolicyDto;
  executionTimeoutMs: number;
  updatedAt: string | null;
  updatedBy: string | null;
}

export interface ScheduledBackupRunDto {
  runId: string;
  trigger: 'scheduled' | 'missed_recovery' | 'manual_run_now' | 'cli';
  actorId: string;
  slotKey: string | null;
  status:
    | 'in_progress'
    | 'succeeded'
    | 'failed'
    | 'skipped_locked'
    | 'skipped_restore_in_progress'
    | 'interrupted';
  startedAt: string;
  completedAt: string | null;
  backupId: string | null;
  fileName: string | null;
  localSha256: string | null;
  localRetentionDeleted: number;
  replicationAttempted: boolean;
  replicationStatus: ReplicationLifecycleStatusDto | null;
  remoteRetentionDeleted: number;
  errorCode: string | null;
  errorMessage: string | null;
}

export interface BackupSchedulerStatusDto {
  running: boolean;
  inProgress: boolean;
  activeRunId: string | null;
  config: BackupScheduleConfigDto;
  nextScheduledRunAt: string | null;
  lastRun: ScheduledBackupRunDto | null;
  lastSuccessfulRun: ScheduledBackupRunDto | null;
  missedSchedulePending: boolean;
  recoveredInterruptedRunsOnBoot: number;
}

export interface RemoteProviderCapabilitiesDto {
  providerType: 's3_compatible';
  providerLabel: string;
  checkedAt: string;
  reachable: boolean;
  bucketAccessible: boolean;
  versioningStatus: RemoteCapabilityTriStateDto;
  objectLockStatus: RemoteCapabilityTriStateDto;
  conditionalPutSupported: boolean;
  tlsVerified: boolean;
  unsupportedNotes: string[];
  errorCode?: string;
  errorMessage?: string;
}

export interface RemoteStorageStatusDto {
  enabled: boolean;
  configured: boolean;
  providerType: 's3_compatible';
  endpointUrl: string;
  region: string;
  bucket: string;
  prefix: string;
  forcePathStyle: boolean;
  allowPrivateNetwork: boolean;
  allowedInternalHosts: string[];
  allowedPrivateIpv4Cidrs: string[];
  connectTimeoutMs: number;
  requestTimeoutMs: number;
  maxTransferBytes: number;
  maxRetryAttempts: number;
  credentialsConfigured: boolean;
  credentialSource: 'environment_variable' | 'secret_vault' | 'none';
  accessKeyHint: string | null;
  tlsCaBundleConfigured: boolean;
  tlsVerificationEnforced: true;
  configurationError: string | null;
  capabilities: RemoteProviderCapabilitiesDto | null;
  updatedAt: string | null;
  updatedBy: string | null;
}

export interface RemoteBackupEntryDto {
  backupId: string;
  fileName: string;
  artifactKey: string;
  manifestKey: string;
  hasManifestObject: boolean;
  sizeBytes: number;
  createdAt: string;
  lastModified: string | null;
  remoteSha256: string | null;
  formatVersion: string | null;
  schemaVersion: number | null;
  verified: boolean;
  verifiedAt: string | null;
  isLatestKnownGood: boolean;
  objectLockMode: string | null;
  objectLockRetainUntilDate: string | null;
  objectLockLegalHoldStatus: string | null;
  replicationStatus: ReplicationLifecycleStatusDto | 'remote_only';
  localPresent: boolean;
  manifest: BackupEntryDto['manifest'];
}

export interface RemoteBackupVerificationDto {
  backupId: string;
  fileName: string;
  artifactKey: string;
  manifestKey: string;
  valid: boolean;
  checkedAt: string;
  remoteSizeBytes: number | null;
  expectedSha256: string | null;
  remoteMetadataSha256: string | null;
  downloadedSha256: string | null;
  manifestPresent: boolean;
  schemaVersion: number | null;
  formatVersion: string | null;
  objectLockMode: string | null;
  objectLockRetainUntilDate: string | null;
  errorCode: string | null;
  errorMessage: string | null;
}

export interface ReplicationRecordDto {
  replicationId: string;
  backupId: string;
  fileName: string;
  localSha256: string;
  artifactKey: string;
  manifestKey: string;
  status: ReplicationLifecycleStatusDto;
  attempts: number;
  maxAttempts: number;
  startedAt: string;
  updatedAt: string;
  completedAt: string | null;
  verifiedAt: string | null;
  remoteSha256: string | null;
  remoteSizeBytes: number | null;
  remoteEtag: string | null;
  remoteVersionId: string | null;
  localPreserved: boolean;
  actorId: string;
  errorCode: string | null;
  errorMessage: string | null;
}

export interface RemoteRetentionPolicyDto {
  enabled: boolean;
  maxBackupCount: number;
  maxBackupAgeDays: number;
  maxTotalBytes: number;
  updatedAt: string | null;
  updatedBy: string | null;
}

export interface RemoteRetentionEvaluationDto {
  evaluatedAt: string;
  policy: RemoteRetentionPolicyDto;
  dryRun: boolean;
  capabilities: RemoteProviderCapabilitiesDto;
  protectedBackupIds: string[];
  deletedBackups: string[];
  lockedSkippedBackups: Array<{
    backupId: string;
    fileName: string;
    reason: string;
  }>;
  skippedReasons: Array<{ fileName: string; reason: string }>;
  retainedCount: number;
  freedBytes: number;
  remainingBytes: number;
  versioningNotice: string;
}

export interface RemoteRestorePreflightDto {
  ready: boolean;
  source: 'remote';
  backupId: string;
  fileName: string;
  artifactKey: string;
  manifestKey: string;
  checkedAt: string;
  downloadedBytes: number | null;
  downloadedSha256: string | null;
  remoteVerification: RemoteBackupVerificationDto | null;
  localVerification: {
    valid: boolean;
    sha256: string;
    schemaVersion: number | null;
    formatVersion: string | null;
    missingTables: string[];
    integrityDetails: string[];
    error?: string;
  } | null;
  stage9aPreflight: RestorePreflightDto | null;
  blockers: string[];
  warnings: string[];
}

export interface AdminIntegrationDto {
  id: string;
  name: string;
  category: string;
  type: string;
  status:
    | 'connected'
    | 'connection_failed'
    | 'configured'
    | 'implemented_not_configured'
    | 'planned'
    | 'unsupported';
  detail: string;
  lastCheckedAt: string | null;
  errorMessage: string | null;
}

export type DeliveryLifecycleStatusDto =
  | 'queued'
  | 'processing'
  | 'delivered'
  | 'retry_scheduled'
  | 'dead_letter'
  | 'cancelled'
  | 'permanently_failed';

export interface DeliveryRecordDto {
  id: string;
  providerType: string;
  destinationUrl: string;
  destinationHost: string;
  destinationRef: string;
  eventId: string;
  eventType: string;
  severity: string | null;
  schemaVersion: string;
  payloadSha256: string;
  payloadBytes: number;
  status: DeliveryLifecycleStatusDto;
  attemptCount: number;
  maxAttempts: number;
  idempotencyKey: string | null;
  createdAt: string;
  updatedAt: string;
  nextRetryAt: string | null;
  lastAttemptAt: string | null;
  lastHttpStatus: number | null;
  failureCategory: string | null;
  lastErrorMessage: string | null;
  completedAt: string | null;
  createdBy: string | null;
}

export interface DeliveryAttemptDto {
  id: string;
  deliveryId: string;
  attemptNumber: number;
  workerId: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  httpStatus: number | null;
  outcome:
    | 'delivered'
    | 'retry_scheduled'
    | 'dead_letter'
    | 'permanently_failed'
    | 'cancelled';
  failureCategory: string | null;
  errorMessage: string | null;
  retryAfterSeconds: number | null;
}

export interface DeliveryRecordDetailDto extends DeliveryRecordDto {
  payloadPreview: Record<string, unknown>;
  attempts: DeliveryAttemptDto[];
}

export interface DeliveryStatsDto {
  total: number;
  countsByStatus: Record<DeliveryLifecycleStatusDto, number>;
  deadLetterCount: number;
  activeInFlight: number;
  last24HoursDelivered: number;
  last24HoursFailed: number;
  deliverySemantics: string;
}

export interface DeliveryHealthDto {
  status: 'healthy' | 'degraded' | 'disabled';
  workerEnabled: boolean;
  workerRunning: boolean;
  workerId: string;
  inFlightCount: number;
  maxConcurrency: number;
  pollIntervalMs: number;
  lastPollAt: string | null;
  lastProcessedAt: string | null;
  recoveredOrphansOnBoot: number;
  purgedExpiredOnBoot: number;
  allowedHostsConfiguredCount: number;
  queuedCount: number;
  retryScheduledCount: number;
  deadLetterCount: number;
  deliverySemanticsNote: string;
}

export interface DeliveryConfigDto {
  workerEnabled: boolean;
  workerConcurrency: number;
  pollIntervalMs: number;
  requestTimeoutMs: number;
  maxAttempts: number;
  baseBackoffMs: number;
  maxBackoffMs: number;
  maxPayloadBytes: number;
  maxResponseBytes: number;
  retentionDays: number;
  allowedHosts: string[];
  redirectsEnabled: false;
  tlsVerifyEnabled: true;
}

export type SlackConnectionTestStatusDto =
  | 'untested'
  | 'test_successful'
  | 'invalid_webhook'
  | 'rate_limited'
  | 'server_error'
  | 'tls_error'
  | 'timeout'
  | 'redirect_rejected'
  | 'ssrf_blocked'
  | 'network_error';

export interface SlackEventCatalogEntryDto {
  eventType: string;
  label: string;
  category: 'findings' | 'assessments' | 'infrastructure' | 'delivery';
  description: string;
  producerSource: string;
  supportsMinSeverity: boolean;
}

export interface SlackIntegrationDto {
  id: string;
  providerType: 'slack_incoming_webhook';
  name: string;
  channelLabel: string | null;
  enabled: boolean;
  hasWebhookUrl: boolean;
  webhookUrlMaskedHint: string;
  webhookUrlKeyFingerprint: string;
  webhookUrlUpdatedAt: string;
  subscriptions: string[];
  minSeverity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  appBaseUrl: string | null;
  lastTestStatus: SlackConnectionTestStatusDto;
  lastTestedAt: string | null;
  lastTestHttpStatus: number | null;
  lastTestLatencyMs: number | null;
  lastTestError: string | null;
  lastDeliveryAt: string | null;
  createdAt: string;
  updatedAt: string;
  createdBy: string | null;
}

export interface SlackConnectionTestResultDto {
  integrationId: string;
  status: SlackConnectionTestStatusDto;
  success: boolean;
  httpStatus: number | null;
  latencyMs: number;
  testedAt: string;
  message: string;
  failureCategory: string | null;
  acknowledgmentNote: string;
}

export interface SlackIntegrationsOverviewDto {
  integrations: SlackIntegrationDto[];
  vault: SecretVaultStatusDto;
  eventCatalog: SlackEventCatalogEntryDto[];
  deliverySemanticsNote: string;
}

export type SplunkConnectionTestStatusDto =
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

export type SplunkDestinationScopeDto =
  | 'public_https'
  | 'approved_internal_https';

export interface SplunkEventCatalogEntryDto {
  eventType: string;
  label: string;
  category: 'findings' | 'assessments' | 'infrastructure' | 'delivery';
  description: string;
  producerSource: string;
  defaultSourcetype: string;
  supportsMinSeverity: boolean;
}

export interface SplunkNetworkPolicySummaryDto {
  tlsVerificationRequired: true;
  redirectsAllowed: false;
  allowedPublicHosts: string[];
  allowedInternalHosts: string[];
  allowedPrivateIpv4Cidrs: string[];
  privateDestinationsEnabled: boolean;
}

export type SplunkCimMappingProfileDto = 'canonical_only' | 'cim_5x_v1';

export interface SplunkCimProfileSpecDto {
  id: SplunkCimMappingProfileDto;
  label: string;
  description: string;
  cimSpecVersion: string | null;
  enabledDatasets: string[];
  enrichesEvents: boolean;
  isDefault: boolean;
}

export interface SplunkCimCompatibilitySummaryDto {
  mappingEngineVersion: string;
  cimSpecVersion: string;
  defaultProfile: SplunkCimMappingProfileDto;
  availableProfiles: SplunkCimProfileSpecDto[];
  supportedDatasets: string[];
  supportedEventTypes: string[];
  customOnlyEventTypes: string[];
  taPackageId: string;
  taVersion: string;
  taLocalPackageAvailable: boolean;
  taInstalledInSplunkStatus: 'not_verified';
  liveCimValidationStatus: 'not_verified';
  compatibilityNote: string;
}

export interface SplunkIntegrationDto {
  id: string;
  providerType: 'splunk_hec';
  name: string;
  description: string | null;
  enabled: boolean;
  hecEndpointUrl: string;
  hecEndpointHost: string;
  destinationScope: SplunkDestinationScopeDto;
  hasHecToken: boolean;
  hecTokenMaskedHint: string;
  hecTokenKeyFingerprint: string;
  hecTokenUpdatedAt: string;
  targetIndex: string | null;
  defaultSource: string;
  defaultSourcetypePrefix: string;
  hostOverride: string | null;
  subscriptions: string[];
  minSeverity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  indexerAckEnabled: boolean;
  cimMappingProfile: SplunkCimMappingProfileDto;
  cimProfileUpdatedAt: string | null;
  lastTestStatus: SplunkConnectionTestStatusDto;
  lastTestedAt: string | null;
  lastTestHttpStatus: number | null;
  lastTestHecCode: number | null;
  lastTestLatencyMs: number | null;
  lastTestError: string | null;
  lastDeliveryAt: string | null;
  createdAt: string;
  updatedAt: string;
  createdBy: string | null;
}

export interface SplunkConnectionTestResultDto {
  integrationId: string;
  status: SplunkConnectionTestStatusDto;
  success: boolean;
  httpStatus: number | null;
  hecCode: number | null;
  latencyMs: number;
  testedAt: string;
  destinationScope: SplunkDestinationScopeDto | null;
  message: string;
  failureCategory: string | null;
  acknowledgmentNote: string;
}

export interface SplunkIntegrationsOverviewDto {
  integrations: SplunkIntegrationDto[];
  vault: SecretVaultStatusDto;
  eventCatalog: SplunkEventCatalogEntryDto[];
  networkPolicy: SplunkNetworkPolicySummaryDto;
  deliverySemanticsNote: string;
  cimMetadata?: SplunkCimCompatibilitySummaryDto;
}

// ============================================================================
// Stage 8P — Enterprise IAM, Authentication, User Management & RBAC DTOs
// ============================================================================

export type IamUserStatusDto = 'active' | 'disabled' | 'locked';

export interface IamRoleBadgeDto {
  id: string;
  name: string;
  slug: string;
  isSystem: boolean;
}

export interface IamPermissionDto {
  key: string;
  domain: string;
  name: string;
  description: string;
  isSensitive: boolean;
}

export interface IamRoleSummaryDto {
  id: string;
  name: string;
  slug: string;
  description: string;
  isSystem: boolean;
  isProtected: boolean;
  permissionCount: number;
  userCount: number;
  createdAt: string;
  updatedAt: string;
  createdBy: string | null;
}

export interface IamRoleDetailDto extends IamRoleSummaryDto {
  permissions: string[];
}

export interface IamUserSummaryDto {
  id: string;
  username: string;
  email: string | null;
  displayName: string;
  status: IamUserStatusDto;
  mustChangePassword: boolean;
  failedLoginAttempts: number;
  lockedUntil: string | null;
  lastLoginAt: string | null;
  lastLoginIp: string | null;
  passwordChangedAt: string;
  createdAt: string;
  updatedAt: string;
  createdBy: string | null;
  roles: IamRoleBadgeDto[];
  isSuperAdmin: boolean;
  activeSessionCount: number;
}

export interface IamUserDetailDto extends IamUserSummaryDto {
  permissions: string[];
}

export interface IamSessionSummaryDto {
  id: string;
  userId: string;
  username: string;
  displayName: string;
  issuedAt: string;
  expiresAt: string;
  lastSeenAt: string;
  revokedAt: string | null;
  revokedReason: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  authMethod: string;
  isActive: boolean;
  isCurrent: boolean;
}

export interface IamUsernamePolicyDto {
  minLength: number;
  maxLength: number;
  patternDescription: string;
}

export interface IamPasswordPolicyDto {
  minLength: number;
  maxLength: number;
  requireUppercase: boolean;
  requireLowercase: boolean;
  requireNumber: boolean;
  requireSymbol: boolean;
}

export interface BootstrapValidationResponseDto {
  valid: boolean;
  normalizedUsername: string | null;
  normalizedDisplayName: string | null;
  normalizedEmail: string | null;
  assignedRole: {
    slug: 'super_admin';
    name: 'Super Admin';
  };
  fieldErrors: {
    username?: string;
    displayName?: string;
    email?: string;
    password?: string;
    confirmPassword?: string;
    bootstrapToken?: string;
  };
  errors: string[];
  passwordStrength: {
    score: 0 | 1 | 2 | 3 | 4;
    label: 'Weak' | 'Fair' | 'Good' | 'Strong';
    checks: Array<{
      id: string;
      label: string;
      passed: boolean;
    }>;
  };
}

export interface IamAuthenticatedUserDto {
  userId: string;
  username: string;
  email: string | null;
  displayName: string;
  status: IamUserStatusDto;
  mustChangePassword: boolean;
  sessionId: string;
  sessionExpiresAt: string;
  roles: IamRoleBadgeDto[];
  permissions: string[];
  isSuperAdmin: boolean;
  authTransport: 'cookie' | 'bearer';
}

export interface IamAuthStatusDto {
  authenticated: boolean;
  bootstrapped: boolean;
  requiresBootstrap: boolean;
  setupCompleted?: boolean;
  setupStatus?: 'pending' | 'in_progress' | 'completed';
  setupCompletedAt?: string | null;
  requiresFirstRunSetup?: boolean;
  interruptedRecoveryCount?: number;
  bootstrapTokenRequired: boolean;
  bootstrapTokenConfigured: boolean;
  productionMode: boolean;
  usernamePolicy?: IamUsernamePolicyDto;
  passwordPolicy: IamPasswordPolicyDto;
  sessionTtlMinutes: number;
  user: IamAuthenticatedUserDto | null;
  csrfToken: string | null;
}

export interface IamAuthDiagnosticsDto {
  bootstrapped: boolean;
  totalUsers: number;
  activeUsers: number;
  totalRoles: number;
  customRoles: number;
  totalPermissions: number;
  activeSessionCount: number;
  passwordHashAlgorithm: 'scrypt-v1';
  sessionTtlMinutes: number;
  mfaSupported: false;
  ssoSupported: false;
}

export interface AdminPasswordResetResultDto {
  userId: string;
  username: string;
  resetToken: string;
  expiresAt: string;
  mustChangePassword: boolean;
  revokedSessions: number;
}

// ============================================================================
// Stage 9C — Enterprise Operational Monitoring, Alerting & Observability DTOs
// ============================================================================

export type OperationalHealthStateDto =
  | 'healthy'
  | 'degraded'
  | 'unhealthy'
  | 'unknown'
  | 'disabled';

export type AdminDrilldownTargetDto =
  | 'system_ops'
  | 'backup_recovery'
  | 'installation_config'
  | 'ai_providers'
  | 'sessions'
  | 'platform_config'
  | 'audit_governance'
  | 'integrations';

export interface ComponentHealthCheckDto {
  id: string;
  label: string;
  state: OperationalHealthStateDto;
  critical: boolean;
  summary: string;
  checkedAt: string;
  drilldownTarget: AdminDrilldownTargetDto;
  details: Record<string, string | number | boolean | null>;
}

export interface WorkerObservabilityDto {
  workerId: string;
  label: string;
  state: 'running' | 'idle' | 'busy' | 'stopped' | 'degraded' | 'disabled';
  healthState: OperationalHealthStateDto;
  enabled: boolean;
  running: boolean;
  lastHeartbeatAt: string | null;
  heartbeatAgeSeconds: number | null;
  heartbeatStale: boolean;
  lastSuccessAt: string | null;
  consecutiveFailures: number;
  currentWorkload: number;
  maxConcurrency: number;
  queueDepth: number;
  lastProcessingDurationMs: number | null;
  lastErrorCategory: string | null;
  recoveredOnBoot: number;
}

export interface BackupMonitoringPostureDto {
  evaluatedAt: string;
  local: {
    totalBackups: number;
    completeBackups: number;
    partialBackups: number;
    lastBackupCreatedAt: string | null;
    lastBackupVerifiedAt: string | null;
    lastBackupId: string | null;
    lastBackupFileName: string | null;
    latestKnownGoodBackupId: string | null;
    latestKnownGoodFileName: string | null;
    latestKnownGoodCreatedAt: string | null;
    backupAgeHours: number | null;
    rpoTargetHours: number;
    rpoBreached: boolean;
    rpoWarning: boolean;
    storageUsedBytes: number;
    storageCapacityBytes: number;
    storageUtilizationPercent: number;
    storageThresholdState: OperationalHealthStateDto;
  };
  scheduler: {
    enabled: boolean;
    running: boolean;
    inProgress: boolean;
    frequency: string;
    timezone: string;
    nextScheduledBackupAt: string | null;
    lastScheduledRunAt: string | null;
    lastScheduledRunStatus: string | null;
    lastSuccessfulScheduledBackupAt: string | null;
    missedSchedulePending: boolean;
    consecutiveScheduledFailures: number;
    interruptedRunsCount: number;
  };
  replication: {
    enabled: boolean;
    configured: boolean;
    inProgress: boolean;
    lastReplicatedAt: string | null;
    lastRemoteVerifiedAt: string | null;
    latestKnownGoodRemoteBackupId: string | null;
    latestKnownGoodRemoteFileName: string | null;
    pendingQueueCount: number;
    failedAttemptsCount: number;
    interruptedCount: number;
    consecutiveFailures: number;
    lastErrorCategory: string | null;
  };
  recovery: {
    restoreInProgress: boolean;
    activeRestoreFileName: string | null;
    lastRestoreCompletedAt: string | null;
    lastRestoreStatus: string | null;
    recentFailedOrRolledBackCount: number;
    interruptedRestoresOnBoot: number;
  };
}

export interface IntegrationHealthEntryDto {
  id: string;
  label: string;
  optional: boolean;
  configuredCount: number;
  enabledCount: number;
  healthyCount: number;
  degradedCount: number;
  state: OperationalHealthStateDto;
  summary: string;
  lastCheckedAt: string | null;
  drilldownTarget: AdminDrilldownTargetDto;
}

export interface UnifiedHealthSnapshotDto {
  evaluatedAt: string;
  app: string;
  version: string;
  uptimeSeconds: number;
  overallState: OperationalHealthStateDto;
  liveness: {
    alive: true;
    state: 'healthy';
    uptimeSeconds: number;
  };
  readiness: {
    ready: boolean;
    state: OperationalHealthStateDto;
    checks: {
      database: 'ok' | 'unavailable';
      migrations: 'ok' | 'uninitialized';
      acceptingTraffic: boolean;
    };
  };
  components: ComponentHealthCheckDto[];
  workers: WorkerObservabilityDto[];
  backupPosture: BackupMonitoringPostureDto;
  integrations: IntegrationHealthEntryDto[];
  storage: {
    backupUsedBytes: number;
    backupCapacityBytes: number;
    utilizationPercent: number;
    warnPercent: number;
    criticalPercent: number;
    state: OperationalHealthStateDto;
    databaseSizeBytes: number | null;
  };
  summaryCounts: {
    healthy: number;
    degraded: number;
    unhealthy: number;
    unknown: number;
    disabled: number;
  };
}

export type AlertSeverityDto = 'info' | 'warning' | 'critical';

export interface OperationalAlertRuleConfigDto {
  enabled: boolean;
  severity: AlertSeverityDto;
}

export interface OperationalAlertConfigDto {
  enabled: boolean;
  cooldownSeconds: number;
  rpoMaxAgeHours: number;
  storageWarnPercent: number;
  storageCriticalPercent: number;
  workerHeartbeatTimeoutSeconds: number;
  webhookDestinationUrls: string[];
  rules: Record<string, OperationalAlertRuleConfigDto>;
  updatedAt: string | null;
  updatedBy: string | null;
}

export interface AlertDeliveryRefDto {
  deliveryId: string;
  destinationRef: string;
  status: string;
  enqueuedAt: string;
  errorCategory: string | null;
}

export interface OperationalAlertRecordDto {
  alertId: string;
  fingerprint: string;
  ruleId: string;
  severity: AlertSeverityDto;
  status: 'active' | 'acknowledged' | 'resolved';
  componentId: string;
  title: string;
  message: string;
  correlationId: string;
  firstTriggeredAt: string;
  lastTriggeredAt: string;
  lastDispatchedAt: string | null;
  resolvedAt: string | null;
  acknowledgedAt: string | null;
  acknowledgedBy: string | null;
  occurrenceCount: number;
  suppressedByCooldownCount: number;
  deliveries: AlertDeliveryRefDto[];
  metadata: Record<string, string | number | boolean | null>;
}

export interface OperationalIncidentRecordDto {
  incidentId: string;
  alertId: string;
  ruleId: string;
  severity: AlertSeverityDto;
  action: string;
  timestamp: string;
  correlationId: string;
  summary: string;
  actorId: string | null;
}

export interface OperationalAlertsOverviewDto {
  evaluatedAt: string;
  activeCount: number;
  criticalActiveCount: number;
  warningActiveCount: number;
  infoActiveCount: number;
  acknowledgedCount: number;
  activeAlerts: OperationalAlertRecordDto[];
  recentIncidents: OperationalIncidentRecordDto[];
  config: OperationalAlertConfigDto;
}

export interface MetricsHistoryPointDto {
  timestamp: string;
  overallState: OperationalHealthStateDto;
  backupSuccessRatePercent: number | null;
  replicationSuccessRatePercent: number | null;
  avgBackupDurationMs: number | null;
  lastBackupSizeBytes: number | null;
  avgReplicationDurationMs: number | null;
  lastRestoreDurationMs: number | null;
  storageUsedBytes: number;
  storageUtilizationPercent: number;
  workerFailureCount: number;
  activeAlertsCritical: number;
  activeAlertsWarning: number;
  activeAlertsInfo: number;
  deliveryDeadLetterCount: number;
}

export interface OperationalMetricsSnapshotDto {
  collectedAt: string;
  retentionBounds: {
    maxHistoryPoints: number;
    currentHistoryPoints: number;
    maxAgeHours: number;
  };
  current: {
    backupCountTotal: number;
    backupSuccessRatePercent: number | null;
    avgBackupDurationMs: number | null;
    lastBackupSizeBytes: number | null;
    replicationCountTotal: number;
    replicationSuccessRatePercent: number | null;
    avgReplicationDurationMs: number | null;
    restoreCountTotal: number;
    lastRestoreDurationMs: number | null;
    storageUsedBytes: number;
    storageCapacityBytes: number;
    storageUtilizationPercent: number;
    workerFailureCount: number;
    deliveryQueuedCount: number;
    deliveryDeadLetterCount: number;
    alertCountsBySeverity: {
      critical: number;
      warning: number;
      info: number;
    };
  };
  history: MetricsHistoryPointDto[];
}

export type {
  ConfigDomainId,
  ConfigDomainValidationSummary,
  ConfigManagementSource,
  ConfigSettingStatus,
  ConfigValidationIssue,
  ConfigValidationReport,
  ConfigValidationSeverity,
  DatabaseStorageReadiness,
  DirectoryCheckResult,
  InstallationComponentState,
  InstallationComponentStatus,
  InstallationReadinessAssessment,
  InstallationReadinessClassification,
  InstallationStatusSnapshot,
  IntegrationConnectivityTestRequest,
  IntegrationConnectivityTestResponse,
  IntegrationReadinessEntry,
  IntegrationReadinessStage,
  IntegrationTargetReadiness,
  IntegrationTypeId,
  ReadinessCriterionResult,
  SecretVaultReadiness,
  TlsReverseProxyPosture,
} from '../../ops/installation/types';

export type {
  ApplicationLifecyclePhase,
  ApplicationLifecycleSnapshot,
  CircuitBreakerSnapshot,
  CircuitBreakerState,
  ConsistencyWorkflowKey,
  DatabaseReliabilityMetrics,
  DegradedComponentNotice,
  IntegrationFailureCategory,
  IsolatedIntegrationKey,
  ReconciliationRunReport,
  RecoveryEventRecord,
  ReliabilityHealthStatus,
  ReliabilityOverviewSnapshot,
  ReliabilityWorkerKey,
  ReliabilityWorkerStatus,
  ResourcePressureSnapshot,
  ShutdownDrainSummary,
  SqliteFailureCategory,
  StartupComponentOutcome,
  WorkflowConsistencyStatus,
} from '../../ops/reliability/types';

export type {
  CapacityWarning,
  CpuMemoryTelemetry,
  DatabasePerformanceSnapshot,
  EndpointPerformanceMetrics,
  EventLoopLagMetrics,
  LatencyPercentiles,
  MemoryTrendPoint,
  PerformanceHealthStatus,
  PerformanceMeasurementBounds,
  PerformanceOverviewSnapshot,
  RuntimeHardwareContext,
  WorkerPerformanceEntry,
  WorkloadCategory,
  WorkloadDurationSummary,
} from '../../ops/performance/types';

export type {
  AllowlistedRemediationActionDefinition,
  CheckResultSeverity,
  DiagnosticFindingStatus,
  DiagnosticRemediationStatus,
  DiagnosticSeverity,
  HealthCheckCategory,
  HealthCheckRunDetail,
  HealthCheckRunRecord,
  HealthCheckScheduleConfig,
  HealthCheckThresholds,
  HealthDiagnosticFinding,
  HealthRunComparison,
  HealthRunStatus,
  HealthRunSummaryCounts,
  HealthRunTriggerType,
  HealthStateTransition,
  NormalizedHealthCheckResult,
  ReadinessSynthesis,
  RegisteredHealthCheckMetadata,
  RemediationExecutionRecord,
  RemediationExecutionStatus,
  RemediationGuidance,
  RemediationMode,
  RemediationRiskLevel,
  SelfHealthOverviewSnapshot,
  SelfHealthState,
} from '../../ops/health/types';

export type {
  LiveSecurityControlCheck,
  ResidualRiskItem,
  SecurityAuditFindingRecord,
  SecurityFindingSeverity,
  SecurityFindingStatus,
  SecurityPostureSnapshot,
} from '../../ops/security/securityPostureService';

