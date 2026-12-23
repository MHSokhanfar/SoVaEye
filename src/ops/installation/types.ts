/**
 * Stage 9G — Enterprise Installation, Configuration & Deployment Management Types
 *
 * Explicit state vocabularies and sanitized DTO contracts.
 * Security invariant: no type in this module may carry plaintext secrets,
 * master encryption keys, raw credentials, or unredacted environment values.
 */

export type InstallationComponentState =
  | 'ready'
  | 'configured'
  | 'not_configured'
  | 'misconfigured'
  | 'unavailable'
  | 'requires_attention'
  | 'not_applicable';

export type InstallationReadinessClassification =
  | 'installation_ready'
  | 'operationally_ready'
  | 'ready_with_warnings'
  | 'blocked';

export type IntegrationReadinessStage =
  | 'not_configured'
  | 'configuration_present'
  | 'validated_locally'
  | 'connectivity_tested'
  | 'authentication_validated'
  | 'operational';

export type ConfigManagementSource =
  | 'environment_managed'
  | 'database_managed'
  | 'secret_vault_managed'
  | 'runtime_discovered';

export type ConfigDomainId =
  | 'application_runtime'
  | 'database_storage'
  | 'secret_vault'
  | 'backup_dr'
  | 'ai_providers'
  | 'webhook_delivery'
  | 'splunk_hec'
  | 'splunk_es'
  | 'external_object_storage'
  | 'tls_reverse_proxy';

export type ConfigValidationSeverity = 'error' | 'warning';

export interface ConfigValidationIssue {
  readonly id: string;
  readonly domain: ConfigDomainId;
  readonly severity: ConfigValidationSeverity;
  readonly settingKey: string | null;
  readonly code: string;
  readonly title: string;
  readonly message: string;
  readonly remediation: string;
  readonly restartRequired: boolean;
}

export interface ConfigSettingStatus {
  readonly key: string;
  readonly domain: ConfigDomainId;
  readonly source: ConfigManagementSource;
  readonly required: boolean;
  readonly isSecret: boolean;
  readonly present: boolean;
  readonly validationState: 'valid' | 'warning' | 'invalid' | 'default' | 'unset';
  readonly purpose: string;
  readonly expectedFormat: string;
  readonly safeDisplayValue: string | null;
  readonly restartRequired: boolean;
  readonly guidance: string;
}

export interface ConfigDomainValidationSummary {
  readonly domain: ConfigDomainId;
  readonly label: string;
  readonly state: InstallationComponentState;
  readonly blockingCount: number;
  readonly warningCount: number;
  readonly checkedSettingsCount: number;
  readonly summary: string;
}

export interface ConfigValidationReport {
  readonly validatedAt: string;
  readonly valid: boolean;
  readonly blockingErrorsCount: number;
  readonly warningsCount: number;
  readonly issues: readonly ConfigValidationIssue[];
  readonly domains: readonly ConfigDomainValidationSummary[];
  readonly settings: readonly ConfigSettingStatus[];
}

export interface DirectoryCheckResult {
  readonly id: string;
  readonly label: string;
  readonly path: string;
  readonly exists: boolean;
  readonly readable: boolean;
  readonly writable: boolean;
  readonly state: InstallationComponentState;
  readonly message: string;
}

export interface DatabaseStorageReadiness {
  readonly checkedAt: string;
  readonly state: InstallationComponentState;
  readonly accessible: boolean;
  readonly integrityOk: boolean;
  readonly integritySummary: string;
  readonly storageMode: 'sqlite_wal' | 'sqlite_other' | 'memory' | 'unavailable';
  readonly journalMode: string | null;
  readonly walModeEnabled: boolean;
  readonly schemaVersion: number | null;
  readonly databasePath: string;
  readonly databaseSizeBytes: number | null;
  readonly availableDiskBytes: number | null;
  readonly totalDiskBytes: number | null;
  readonly diskSpaceState: InstallationComponentState;
  readonly directories: readonly DirectoryCheckResult[];
  readonly pathConsistencyOk: boolean;
  readonly issues: readonly ConfigValidationIssue[];
}

export interface SecretVaultReadiness {
  readonly checkedAt: string;
  readonly state: InstallationComponentState;
  readonly encryptionConfigured: boolean;
  readonly masterKeyAvailable: boolean;
  readonly encryptionValidationStatus: 'valid' | 'invalid' | 'not_configured';
  readonly persistentEncryptedStorageAvailable: boolean;
  readonly keyRotationReadiness: 'rotation_key_loaded' | 'ready_for_rotation' | 'unavailable';
  readonly algorithm: 'aes-256-gcm';
  readonly aadBindingEnabled: true;
  readonly externalKmsIntegrated: false;
  readonly encryptedConsumersCount: number;
  readonly encryptedConsumersBreakdown: {
    readonly aiProviders: number;
    readonly slackIntegrations: number;
    readonly splunkHecIntegrations: number;
    readonly splunkEsIntegrations: number;
  };
  readonly recoveryLimitations: readonly string[];
  readonly issues: readonly ConfigValidationIssue[];
}

export type IntegrationTypeId =
  | 'ai_providers'
  | 'slack_webhooks'
  | 'webhook_delivery'
  | 'splunk_hec'
  | 'splunk_es_rest'
  | 's3_backup_storage';

export interface IntegrationTargetReadiness {
  readonly id: string;
  readonly name: string;
  readonly enabled: boolean;
  readonly stage: IntegrationReadinessStage;
  readonly state: InstallationComponentState;
  readonly localValidationSummary: string;
  readonly lastTestedAt: string | null;
  readonly lastTestOutcome: 'success' | 'failure' | 'untested';
  readonly lastErrorSummary: string | null;
  readonly testable: boolean;
}

export interface IntegrationReadinessEntry {
  readonly type: IntegrationTypeId;
  readonly label: string;
  readonly state: InstallationComponentState;
  readonly stage: IntegrationReadinessStage;
  readonly stageLabel: string;
  readonly configuredCount: number;
  readonly enabledCount: number;
  readonly operationalCount: number;
  readonly supportsLiveConnectivityTest: boolean;
  readonly requiredPermissionToTest: string;
  readonly authoritativeLocation: {
    readonly workspace: 'administration' | 'integrations';
    readonly tabId: string;
    readonly label: string;
  };
  readonly lastValidatedAt: string | null;
  readonly summary: string;
  readonly remediation: string | null;
  readonly targets: readonly IntegrationTargetReadiness[];
}

export interface InstallationComponentStatus {
  readonly id: string;
  readonly label: string;
  readonly category: 'core' | 'storage' | 'security' | 'backup' | 'integrations' | 'runtime';
  readonly state: InstallationComponentState;
  readonly summary: string;
  readonly lastCheckedAt: string;
  readonly authoritativeLocation: {
    readonly workspace: 'administration' | 'integrations';
    readonly tabId: string;
    readonly label: string;
  } | null;
  readonly remediation: string | null;
  readonly details: Readonly<Record<string, string | number | boolean | null>>;
}

export interface TlsReverseProxyPosture {
  readonly state: InstallationComponentState;
  readonly nodeEnv: string;
  readonly appUrlConfigured: boolean;
  readonly appUrlUsesHttps: boolean;
  readonly trustProxyConfigured: boolean;
  readonly bootstrapOriginAllowlistConfigured: boolean;
  readonly customCaBundles: {
    readonly splunkHecConfigured: boolean;
    readonly splunkEsConfigured: boolean;
    readonly remoteBackupConfigured: boolean;
  };
  readonly tlsVerificationEnforced: true;
  readonly summary: string;
}

export interface InstallationStatusSnapshot {
  readonly generatedAt: string;
  readonly lastLocalValidationAt: string | null;
  readonly applicationVersion: string;
  readonly productClassification: 'Pilot-Ready';
  readonly schemaVersion: number | null;
  readonly nodeVersion: string;
  readonly uptimeSeconds: number;
  readonly initialization: {
    readonly state: InstallationComponentState;
    readonly firstRunSetupCompleted: boolean;
    readonly setupStatus: 'pending' | 'in_progress' | 'completed';
    readonly setupCompletedAt: string | null;
    readonly superAdminProvisioned: boolean;
    readonly activeSuperAdminCount: number;
    readonly totalUsersCount: number;
    readonly totalPermissionsCount: number;
  };
  readonly databaseAndStorage: DatabaseStorageReadiness;
  readonly secretVault: SecretVaultReadiness;
  readonly backupAndRecovery: {
    readonly state: InstallationComponentState;
    readonly localBackupCount: number;
    readonly verifiedBackupCount: number;
    readonly latestBackupAt: string | null;
    readonly latestVerifiedBackupAt: string | null;
    readonly restoreReadinessState: InstallationComponentState;
    readonly restoreInProgress: boolean;
    readonly schedulerEnabled: boolean;
    readonly remoteReplicationEnabled: boolean;
    readonly remoteStorageConfigured: boolean;
    readonly summary: string;
  };
  readonly backgroundWorkers: {
    readonly state: InstallationComponentState;
    readonly totalWorkers: number;
    readonly runningWorkers: number;
    readonly workers: readonly {
      readonly id: string;
      readonly label: string;
      readonly enabled: boolean;
      readonly running: boolean;
      readonly state: string;
      readonly summary: string;
    }[];
  };
  readonly tlsAndReverseProxy: TlsReverseProxyPosture;
  readonly integrations: readonly IntegrationReadinessEntry[];
  readonly components: readonly InstallationComponentStatus[];
  readonly platformCatalogDisclosure: {
    readonly webApiScanners: string;
    readonly enterpriseModules: string;
    readonly infrastructureAdapters: string;
    readonly externalVendorVerifiedCount: number;
    readonly totalAdaptersCount: number;
    readonly complianceControlsCount: number;
    readonly iamPermissionsCount: number;
    readonly disclosureNote: string;
  };
}

export interface ReadinessCriterionResult {
  readonly id: string;
  readonly label: string;
  readonly requiredFor: 'installation_ready' | 'operationally_ready';
  readonly passed: boolean;
  readonly blocking: boolean;
  readonly state: InstallationComponentState;
  readonly evidence: string;
  readonly remediation: string | null;
}

export interface InstallationReadinessAssessment {
  readonly assessedAt: string;
  readonly classification: InstallationReadinessClassification;
  readonly classificationLabel: string;
  readonly summary: string;
  readonly isInstallationReady: boolean;
  readonly isOperationallyReady: boolean;
  readonly blockingIssuesCount: number;
  readonly warningsCount: number;
  readonly blockingIssues: readonly ConfigValidationIssue[];
  readonly warnings: readonly ConfigValidationIssue[];
  readonly criteria: readonly ReadinessCriterionResult[];
  readonly vendorVerificationDisclosure: string;
}

export interface IntegrationConnectivityTestRequest {
  readonly integrationType: IntegrationTypeId;
  readonly targetId?: string;
}

export interface IntegrationConnectivityTestResponse {
  readonly testedAt: string;
  readonly integrationType: IntegrationTypeId;
  readonly targetId: string | null;
  readonly targetName: string;
  readonly executedExternalCheck: boolean;
  readonly reachable: boolean;
  readonly authenticated: boolean;
  readonly stage: IntegrationReadinessStage;
  readonly state: InstallationComponentState;
  readonly summary: string;
  readonly errorCode: string | null;
  readonly remediation: string | null;
}
