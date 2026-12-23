import type {
  BackupManifest,
  BackupRetentionEvaluationResult,
  BackupVerificationResult,
  RestorePreflightResult,
} from './backupTypes';

export const BACKUP_SCHEDULE_SETTINGS_KEY = 'backup_schedule_config_v1' as const;
export const BACKUP_REMOTE_CONFIG_SETTINGS_KEY =
  'backup_remote_storage_config_v1' as const;
export const BACKUP_REMOTE_CREDENTIALS_SETTINGS_KEY =
  'backup_remote_storage_credentials_v1' as const;
export const BACKUP_REMOTE_RETENTION_SETTINGS_KEY =
  'backup_remote_retention_policy_v1' as const;

export const BACKUP_SCHEDULE_HISTORY_FILE = '.backup-schedule-history.json' as const;
export const BACKUP_REPLICATION_LEDGER_FILE =
  '.backup-replication-ledger.json' as const;
export const BACKUP_SCHEDULER_LOCK_FILE = '.backup-scheduler-lock.json' as const;
export const REMOTE_RESTORE_STAGING_DIR = '.remote-restore-staging' as const;

export const REMOTE_CREDENTIALS_AAD_CONTEXT =
  'sovaeye:backup_remote:v1:s3_compatible' as const;

export type BackupScheduleFrequency = 'daily' | 'weekly';
export type MissedSchedulePolicy = 'run_once_on_startup' | 'skip';

export interface BackupScheduleConfig {
  readonly enabled: boolean;
  readonly frequency: BackupScheduleFrequency;
  /** 0 = Sunday .. 6 = Saturday (used when frequency === 'weekly') */
  readonly dayOfWeek: number;
  /** 0..23 in configured IANA timezone */
  readonly hour: number;
  /** 0..59 in configured IANA timezone */
  readonly minute: number;
  /** Valid IANA timezone string, e.g. 'UTC', 'America/Los_Angeles' */
  readonly timezone: string;
  readonly enforceLocalRetention: boolean;
  readonly replicateToRemote: boolean;
  readonly enforceRemoteRetention: boolean;
  readonly missedRunPolicy: MissedSchedulePolicy;
  readonly executionTimeoutMs: number;
  readonly updatedAt: string | null;
  readonly updatedBy: string | null;
}

export interface BackupScheduleConfigInput {
  enabled?: boolean;
  frequency?: BackupScheduleFrequency;
  dayOfWeek?: number;
  hour?: number;
  minute?: number;
  timezone?: string;
  enforceLocalRetention?: boolean;
  replicateToRemote?: boolean;
  enforceRemoteRetention?: boolean;
  missedRunPolicy?: MissedSchedulePolicy;
  executionTimeoutMs?: number;
}

export const DEFAULT_BACKUP_SCHEDULE_CONFIG: BackupScheduleConfig = {
  enabled: false,
  frequency: 'daily',
  dayOfWeek: 0,
  hour: 2,
  minute: 0,
  timezone: 'UTC',
  enforceLocalRetention: true,
  replicateToRemote: false,
  enforceRemoteRetention: false,
  missedRunPolicy: 'run_once_on_startup',
  executionTimeoutMs: 120_000,
  updatedAt: null,
  updatedBy: null,
};

export type ScheduledBackupRunTrigger =
  | 'scheduled'
  | 'missed_recovery'
  | 'manual_run_now'
  | 'cli';

export type ScheduledBackupRunStatus =
  | 'in_progress'
  | 'succeeded'
  | 'failed'
  | 'skipped_locked'
  | 'skipped_restore_in_progress'
  | 'interrupted';

export interface ScheduledBackupRunRecord {
  readonly runId: string;
  readonly trigger: ScheduledBackupRunTrigger;
  readonly actorId: string;
  readonly slotKey: string | null;
  readonly status: ScheduledBackupRunStatus;
  readonly startedAt: string;
  readonly completedAt: string | null;
  readonly backupId: string | null;
  readonly fileName: string | null;
  readonly localSha256: string | null;
  readonly localRetentionDeleted: number;
  readonly replicationAttempted: boolean;
  readonly replicationStatus: ReplicationLifecycleStatus | null;
  readonly remoteRetentionDeleted: number;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
}

export interface BackupSchedulerStatus {
  readonly running: boolean;
  readonly inProgress: boolean;
  readonly activeRunId: string | null;
  readonly config: BackupScheduleConfig;
  readonly nextScheduledRunAt: string | null;
  readonly lastRun: ScheduledBackupRunRecord | null;
  readonly lastSuccessfulRun: ScheduledBackupRunRecord | null;
  readonly missedSchedulePending: boolean;
  readonly recoveredInterruptedRunsOnBoot: number;
}

export type RemoteBackupProviderType = 's3_compatible';

export interface RemoteBackupStorageConfig {
  readonly enabled: boolean;
  readonly providerType: RemoteBackupProviderType;
  readonly endpointUrl: string;
  readonly region: string;
  readonly bucket: string;
  readonly prefix: string;
  readonly forcePathStyle: boolean;
  readonly allowPrivateNetwork: boolean;
  readonly allowedInternalHosts: readonly string[];
  readonly allowedPrivateIpv4Cidrs: readonly string[];
  readonly connectTimeoutMs: number;
  readonly requestTimeoutMs: number;
  readonly maxTransferBytes: number;
  readonly maxRetryAttempts: number;
  readonly updatedAt: string | null;
  readonly updatedBy: string | null;
}

export interface RemoteBackupStorageConfigInput {
  enabled?: boolean;
  endpointUrl?: string;
  region?: string;
  bucket?: string;
  prefix?: string;
  forcePathStyle?: boolean;
  allowPrivateNetwork?: boolean;
  allowedInternalHosts?: string[];
  allowedPrivateIpv4Cidrs?: string[];
  connectTimeoutMs?: number;
  requestTimeoutMs?: number;
  maxTransferBytes?: number;
  maxRetryAttempts?: number;
  accessKeyId?: string;
  secretAccessKey?: string;
  sessionToken?: string;
  clearStoredCredentials?: boolean;
}

export const DEFAULT_REMOTE_STORAGE_CONFIG: RemoteBackupStorageConfig = {
  enabled: false,
  providerType: 's3_compatible',
  endpointUrl: '',
  region: 'us-east-1',
  bucket: '',
  prefix: 'sovaeye-backups',
  forcePathStyle: true,
  allowPrivateNetwork: false,
  allowedInternalHosts: [],
  allowedPrivateIpv4Cidrs: [],
  connectTimeoutMs: 10_000,
  requestTimeoutMs: 60_000,
  maxTransferBytes: 256 * 1024 * 1024, // 256 MiB bounded transfer cap
  maxRetryAttempts: 3,
  updatedAt: null,
  updatedBy: null,
};

export interface RemoteCredentialsMaterial {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken?: string;
  readonly source: 'environment_variable' | 'secret_vault';
}

export interface SanitizedRemoteStorageStatus {
  readonly enabled: boolean;
  readonly configured: boolean;
  readonly providerType: RemoteBackupProviderType;
  readonly endpointUrl: string;
  readonly region: string;
  readonly bucket: string;
  readonly prefix: string;
  readonly forcePathStyle: boolean;
  readonly allowPrivateNetwork: boolean;
  readonly allowedInternalHosts: readonly string[];
  readonly allowedPrivateIpv4Cidrs: readonly string[];
  readonly connectTimeoutMs: number;
  readonly requestTimeoutMs: number;
  readonly maxTransferBytes: number;
  readonly maxRetryAttempts: number;
  readonly credentialsConfigured: boolean;
  readonly credentialSource: 'environment_variable' | 'secret_vault' | 'none';
  readonly accessKeyHint: string | null;
  readonly tlsCaBundleConfigured: boolean;
  readonly tlsVerificationEnforced: true;
  readonly configurationError: string | null;
  readonly capabilities: RemoteProviderCapabilities | null;
  readonly updatedAt: string | null;
  readonly updatedBy: string | null;
}

export type RemoteCapabilityTriState =
  | 'enabled'
  | 'suspended'
  | 'disabled'
  | 'unsupported'
  | 'unknown';

export interface RemoteProviderCapabilities {
  readonly providerType: RemoteBackupProviderType;
  readonly providerLabel: string;
  readonly checkedAt: string;
  readonly reachable: boolean;
  readonly bucketAccessible: boolean;
  readonly versioningStatus: RemoteCapabilityTriState;
  readonly objectLockStatus: RemoteCapabilityTriState;
  readonly conditionalPutSupported: boolean;
  readonly tlsVerified: boolean;
  readonly unsupportedNotes: readonly string[];
  readonly errorCode?: string;
  readonly errorMessage?: string;
}

export interface RemoteObjectMetadata {
  readonly key: string;
  readonly sizeBytes: number;
  readonly etag: string | null;
  readonly lastModified: string | null;
  readonly contentType: string | null;
  readonly versionId: string | null;
  readonly objectLockMode: string | null;
  readonly objectLockRetainUntilDate: string | null;
  readonly objectLockLegalHoldStatus: string | null;
  readonly customMetadata: Readonly<Record<string, string>>;
}

export interface RemoteObjectListItem {
  readonly key: string;
  readonly sizeBytes: number;
  readonly etag: string | null;
  readonly lastModified: string | null;
}

export interface RemoteBackupEntry {
  readonly backupId: string;
  readonly fileName: string;
  readonly artifactKey: string;
  readonly manifestKey: string;
  readonly hasManifestObject: boolean;
  readonly sizeBytes: number;
  readonly createdAt: string;
  readonly lastModified: string | null;
  readonly remoteSha256: string | null;
  readonly formatVersion: string | null;
  readonly schemaVersion: number | null;
  readonly verified: boolean;
  readonly verifiedAt: string | null;
  readonly isLatestKnownGood: boolean;
  readonly objectLockMode: string | null;
  readonly objectLockRetainUntilDate: string | null;
  readonly objectLockLegalHoldStatus: string | null;
  readonly replicationStatus: ReplicationLifecycleStatus | 'remote_only';
  readonly localPresent: boolean;
  readonly manifest: BackupManifest | null;
}

export interface RemoteBackupVerificationResult {
  readonly backupId: string;
  readonly fileName: string;
  readonly artifactKey: string;
  readonly manifestKey: string;
  readonly valid: boolean;
  readonly checkedAt: string;
  readonly remoteSizeBytes: number | null;
  readonly expectedSha256: string | null;
  readonly remoteMetadataSha256: string | null;
  readonly downloadedSha256: string | null;
  readonly manifestPresent: boolean;
  readonly schemaVersion: number | null;
  readonly formatVersion: string | null;
  readonly objectLockMode: string | null;
  readonly objectLockRetainUntilDate: string | null;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
}

export type ReplicationLifecycleStatus =
  | 'eligible'
  | 'uploading'
  | 'verifying'
  | 'verified'
  | 'failed'
  | 'interrupted';

export interface ReplicationRecord {
  readonly replicationId: string;
  readonly backupId: string;
  readonly fileName: string;
  readonly localSha256: string;
  readonly artifactKey: string;
  readonly manifestKey: string;
  readonly status: ReplicationLifecycleStatus;
  readonly attempts: number;
  readonly maxAttempts: number;
  readonly startedAt: string;
  readonly updatedAt: string;
  readonly completedAt: string | null;
  readonly verifiedAt: string | null;
  readonly remoteSha256: string | null;
  readonly remoteSizeBytes: number | null;
  readonly remoteEtag: string | null;
  readonly remoteVersionId: string | null;
  readonly localPreserved: boolean;
  readonly actorId: string;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
}

export interface RemoteRetentionPolicy {
  readonly enabled: boolean;
  readonly maxBackupCount: number;
  readonly maxBackupAgeDays: number;
  readonly maxTotalBytes: number;
  readonly updatedAt: string | null;
  readonly updatedBy: string | null;
}

export interface RemoteRetentionPolicyInput {
  enabled?: boolean;
  maxBackupCount?: number;
  maxBackupAgeDays?: number;
  maxTotalBytes?: number;
}

export const DEFAULT_REMOTE_RETENTION_POLICY: RemoteRetentionPolicy = {
  enabled: false,
  maxBackupCount: 30,
  maxBackupAgeDays: 90,
  maxTotalBytes: 2 * 1024 * 1024 * 1024, // 2 GiB
  updatedAt: null,
  updatedBy: null,
};

export interface RemoteRetentionEvaluationResult {
  readonly evaluatedAt: string;
  readonly policy: RemoteRetentionPolicy;
  readonly dryRun: boolean;
  readonly capabilities: RemoteProviderCapabilities;
  readonly protectedBackupIds: readonly string[];
  readonly deletedBackups: readonly string[];
  readonly lockedSkippedBackups: readonly {
    backupId: string;
    fileName: string;
    reason: string;
  }[];
  readonly skippedReasons: readonly { fileName: string; reason: string }[];
  readonly retainedCount: number;
  readonly freedBytes: number;
  readonly remainingBytes: number;
  readonly versioningNotice: string;
}

export interface RemoteRestorePreflightResult {
  readonly ready: boolean;
  readonly source: 'remote';
  readonly backupId: string;
  readonly fileName: string;
  readonly artifactKey: string;
  readonly manifestKey: string;
  readonly checkedAt: string;
  readonly downloadedBytes: number | null;
  readonly downloadedSha256: string | null;
  readonly remoteVerification: RemoteBackupVerificationResult | null;
  readonly localVerification: BackupVerificationResult | null;
  readonly stage9aPreflight: RestorePreflightResult | null;
  readonly blockers: readonly string[];
  readonly warnings: readonly string[];
}

export type LocalRetentionEvaluationResult = BackupRetentionEvaluationResult;
