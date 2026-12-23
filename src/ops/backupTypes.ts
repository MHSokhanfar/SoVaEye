import type { DatabaseTableCounts } from './database';

export const BACKUP_FORMAT_VERSION = '2.0' as const;
export const SUPPORTED_BACKUP_FORMAT_VERSIONS: readonly string[] = ['1.0', '2.0'] as const;
export const SOVAEYE_APP_VERSION = '1.0.1' as const;
export const BACKUP_RETENTION_SETTINGS_KEY = 'backup_retention_policy_v1' as const;
export const RESTORE_HISTORY_LEDGER_FILE = '.restore-history.json' as const;

export type BackupArtifactStatus = 'complete' | 'partial';

export interface BackupEncryptionTableCounts {
  readonly aiProvidersEncrypted: number;
  readonly slackIntegrationsEncrypted: number;
  readonly splunkHecIntegrationsEncrypted: number;
  readonly splunkEsIntegrationsEncrypted: number;
  readonly totalEncryptedRecords: number;
}

export interface BackupEncryptionSummary {
  readonly algorithm: 'aes-256-gcm';
  readonly keySource: 'environment_variable';
  readonly masterKeyIncluded: false;
  readonly requiresSecretVaultKey: boolean;
  readonly keyFingerprints: readonly string[];
  readonly encryptedRecordCounts: BackupEncryptionTableCounts;
  readonly notice: string;
}

export interface BackupManifest {
  backupId: string;
  fileName: string;
  createdAt: string;
  formatVersion?: string;
  appVersion?: string;
  status?: BackupArtifactStatus;
  walMode?: string;
  label?: string;
  schemaVersion: number;
  sizeBytes: number;
  pagesTransferred: number;
  sha256: string;
  integrityCheck: 'ok';
  tableCounts: DatabaseTableCounts;
  encryptionSummary?: BackupEncryptionSummary;
  excludedData: readonly string[];
}

export interface SecretVaultCompatibilityCheck {
  readonly checked: boolean;
  readonly compatible: boolean;
  readonly requiresSecretVaultKey: boolean;
  readonly vaultConfigured: boolean;
  readonly vaultValid: boolean;
  readonly activeKeyFingerprint: string | null;
  readonly previousKeyConfigured: boolean;
  readonly backupKeyFingerprints: readonly string[];
  readonly encryptedRecordCounts: BackupEncryptionTableCounts;
  readonly decryptedVerifiedCount: number;
  readonly usedPreviousKeyCount: number;
  readonly failedDecryptionCount: number;
  readonly errorCode: string | null;
  readonly message: string;
}

export interface IamConsistencyCheck {
  readonly valid: boolean;
  readonly bootstrapped: boolean;
  readonly totalUsers: number;
  readonly activeSuperAdmins: number;
  readonly totalRoles: number;
  readonly totalPermissions: number;
  readonly message: string;
}

export interface BackupVerificationResult {
  valid: boolean;
  sha256: string;
  schemaVersion: number | null;
  formatVersion: string | null;
  status: BackupArtifactStatus;
  schemaCompatible: boolean;
  missingTables: string[];
  integrityDetails: string[];
  encryptionSummary?: BackupEncryptionSummary;
  secretVaultCompatibility?: SecretVaultCompatibilityCheck;
  iamConsistency?: IamConsistencyCheck;
  errorCode?: string;
  error?: string;
}

export interface BackupListEntry {
  backupId: string;
  fileName: string;
  createdAt: string;
  formatVersion: string | null;
  appVersion: string | null;
  status: BackupArtifactStatus;
  schemaVersion: number | null;
  sizeBytes: number;
  sha256: string | null;
  hasManifest: boolean;
  isLatestKnownGood: boolean;
  isRestoreLocked: boolean;
  requiresSecretVaultKey: boolean;
  encryptedRecordCount: number;
  manifest: BackupManifest | null;
}

export interface RestorePreflightCheckItem {
  readonly id: string;
  readonly label: string;
  readonly status: 'pass' | 'warn' | 'fail';
  readonly message: string;
  readonly code?: string;
}

export interface RestorePreflightResult {
  readonly ready: boolean;
  readonly fileName: string;
  readonly backupId: string;
  readonly checkedAt: string;
  readonly sha256: string | null;
  readonly formatVersion: string | null;
  readonly schemaVersion: number | null;
  readonly currentSchemaVersion: number | null;
  readonly checks: readonly RestorePreflightCheckItem[];
  readonly secretVaultCompatibility: SecretVaultCompatibilityCheck | null;
  readonly iamConsistency: IamConsistencyCheck | null;
  readonly blockers: readonly string[];
  readonly warnings: readonly string[];
}

export interface PostRestoreVerificationSummary {
  readonly integrityOk: boolean;
  readonly schemaVersion: number;
  readonly iamConsistency: IamConsistencyCheck;
  readonly secretVaultCompatibility: SecretVaultCompatibilityCheck;
  readonly integrationCounts: {
    readonly aiProviders: number;
    readonly slackIntegrations: number;
    readonly splunkHecIntegrations: number;
    readonly splunkEsIntegrations: number;
    readonly connectionProfiles: number;
    readonly pendingWebhookDeliveries: number;
  };
  readonly externalConnectionsInitiated: false;
}

export type RestoreExecutionStatus =
  | 'in_progress'
  | 'succeeded'
  | 'failed'
  | 'rolled_back'
  | 'blocked';

export interface RestoreHistoryEntry {
  readonly restoreId: string;
  readonly backupId: string;
  readonly fileName: string;
  readonly actorId: string;
  readonly correlationId: string;
  readonly status: RestoreExecutionStatus;
  readonly startedAt: string;
  readonly completedAt: string | null;
  readonly preRestoreBackupId: string | null;
  readonly preRestoreFileName: string | null;
  readonly restoredSchemaVersion: number | null;
  readonly restoredSha256: string | null;
  readonly secretVaultCompatible: boolean | null;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
  readonly postRestoreSummary?: PostRestoreVerificationSummary | null;
}

export interface BackupRetentionPolicy {
  readonly enabled: boolean;
  readonly maxBackupCount: number;
  readonly maxBackupAgeDays: number;
  readonly maxTotalBytes: number;
  readonly updatedAt: string | null;
  readonly updatedBy: string | null;
}

export interface BackupRetentionPolicyInput {
  enabled?: boolean;
  maxBackupCount?: number;
  maxBackupAgeDays?: number;
  maxTotalBytes?: number;
}

export interface BackupRetentionEvaluationResult {
  readonly evaluatedAt: string;
  readonly policy: BackupRetentionPolicy;
  readonly dryRun: boolean;
  readonly protectedBackupIds: readonly string[];
  readonly deletedFiles: readonly string[];
  readonly retainedCount: number;
  readonly freedBytes: number;
  readonly remainingBytes: number;
  readonly skippedReasons: readonly { fileName: string; reason: string }[];
}

export interface BackupStorageSummary {
  readonly totalBackups: number;
  readonly completeBackups: number;
  readonly partialBackups: number;
  readonly totalBytes: number;
  readonly latestKnownGoodBackupId: string | null;
  readonly latestKnownGoodFileName: string | null;
  readonly latestKnownGoodCreatedAt: string | null;
  readonly restoreInProgress: boolean;
  readonly activeRestoreFileName: string | null;
}

export class BackupOperationError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, statusCode: number, message: string) {
    super(message);
    this.name = 'BackupOperationError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export const DEFAULT_BACKUP_RETENTION_POLICY: BackupRetentionPolicy = {
  enabled: true,
  maxBackupCount: 20,
  maxBackupAgeDays: 30,
  maxTotalBytes: 512 * 1024 * 1024, // 512 MiB default cap
  updatedAt: null,
  updatedBy: null,
};
