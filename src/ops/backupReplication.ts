import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { OperationalDatabase } from './database';
import type { AuditLogService } from './auditLog';
import {
  ProviderSecretVault,
  SecretVaultError,
  type EncryptedSecretBlob,
} from '../ai/secretVault';
import type { DnsResolverAdapter } from '../network/safeHttpClient';
import {
  computeFileSha256,
  listDatabaseBackups,
  resolveBackupPath,
  verifyDatabaseBackup,
} from './backupManager';
import { writeFileAtomically } from './backupRetention';
import type {
  BackupRestoreCoordinator,
  ControlledRestoreResult,
} from './restoreCoordinator';
import {
  BackupOperationError,
  type BackupManifest,
} from './backupTypes';
import {
  BACKUP_REMOTE_CONFIG_SETTINGS_KEY,
  BACKUP_REMOTE_CREDENTIALS_SETTINGS_KEY,
  BACKUP_REMOTE_RETENTION_SETTINGS_KEY,
  BACKUP_REPLICATION_LEDGER_FILE,
  DEFAULT_REMOTE_RETENTION_POLICY,
  DEFAULT_REMOTE_STORAGE_CONFIG,
  REMOTE_CREDENTIALS_AAD_CONTEXT,
  REMOTE_RESTORE_STAGING_DIR,
  type RemoteBackupEntry,
  type RemoteBackupStorageConfig,
  type RemoteBackupStorageConfigInput,
  type RemoteBackupVerificationResult,
  type RemoteCredentialsMaterial,
  type RemoteProviderCapabilities,
  type RemoteRestorePreflightResult,
  type RemoteRetentionEvaluationResult,
  type RemoteRetentionPolicy,
  type RemoteRetentionPolicyInput,
  type ReplicationRecord,
  type SanitizedRemoteStorageStatus,
} from './backupStage9bTypes';
import {
  loadRemoteBackupCaBundle,
  maskAccessKeyHint,
  redactRemoteStorageError,
  S3CompatibleBackupProvider,
  validateRemoteEndpointConfig,
  type RemoteBackupStorageProvider,
  type RemoteBinaryTransportAdapter,
} from './remoteStorageProvider';

const MAX_REPLICATION_LEDGER_ENTRIES = 300;
const MIN_REMOTE_RETENTION_COUNT = 1;
const MAX_REMOTE_RETENTION_COUNT = 1000;
const MIN_REMOTE_RETENTION_AGE_DAYS = 1;
const MAX_REMOTE_RETENTION_AGE_DAYS = 3650;
const MIN_REMOTE_RETENTION_BYTES = 1 * 1024 * 1024;
const MAX_REMOTE_RETENTION_BYTES = 1024 * 1024 * 1024 * 1024; // 1 TiB

interface StoredEncryptedRemoteCredentials {
  readonly accessKeyHint: string;
  readonly blob: EncryptedSecretBlob;
  readonly updatedAt: string;
  readonly updatedBy: string;
}

export interface BackupReplicationManagerDeps {
  readonly db: OperationalDatabase;
  readonly backupDir: string;
  readonly auditLog: AuditLogService;
  readonly vault: ProviderSecretVault;
  readonly restoreCoordinator?: BackupRestoreCoordinator;
  readonly envProvider?: () => Record<string, string | undefined>;
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: RemoteBinaryTransportAdapter;
  readonly providerFactory?: (
    config: RemoteBackupStorageConfig,
    credentials: RemoteCredentialsMaterial
  ) => RemoteBackupStorageProvider;
  readonly nowProvider?: () => Date;
}

function parseCsvEnv(raw: string | undefined): string[] {
  if (!raw || !raw.trim()) return [];
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseEnvBool(raw: string | undefined, fallback: boolean): boolean {
  if (!raw || !raw.trim()) return fallback;
  const v = raw.trim().toLowerCase();
  if (v === 'true' || v === '1' || v === 'yes') return true;
  if (v === 'false' || v === '0' || v === 'no') return false;
  return fallback;
}

function parseEnvBoundedInt(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number
): number {
  if (!raw || !/^\d+$/.test(raw.trim())) return fallback;
  const n = Number.parseInt(raw.trim(), 10);
  return n >= min && n <= max ? n : fallback;
}

function parseBoundedIntInput(
  raw: unknown,
  field: string,
  min: number,
  max: number
): number {
  if (typeof raw !== 'number' || !Number.isInteger(raw) || raw < min || raw > max) {
    throw new BackupOperationError(
      'REMOTE_CONFIG_INVALID',
      400,
      `${field} must be an integer between ${min} and ${max}.`
    );
  }
  return raw;
}

function getReplicationLedgerPath(backupDir: string): string {
  const resolvedDir = path.resolve(backupDir);
  const ledgerPath = path.resolve(resolvedDir, BACKUP_REPLICATION_LEDGER_FILE);
  if (!ledgerPath.startsWith(resolvedDir + path.sep)) {
    throw new BackupOperationError(
      'INVALID_BACKUP_DIR',
      400,
      'Replication ledger path escapes backup directory.'
    );
  }
  return ledgerPath;
}

export function listReplicationLedger(
  backupDir: string,
  limit = 100
): ReplicationRecord[] {
  const ledgerPath = getReplicationLedgerPath(backupDir);
  if (!fs.existsSync(ledgerPath)) return [];
  try {
    const lstat = fs.lstatSync(ledgerPath);
    if (lstat.isSymbolicLink()) return [];
    const parsed = JSON.parse(fs.readFileSync(ledgerPath, 'utf8'));
    if (!Array.isArray(parsed)) return [];
    const safeLimit = Math.max(1, Math.min(MAX_REPLICATION_LEDGER_ENTRIES, limit));
    return (parsed as ReplicationRecord[]).slice(0, safeLimit);
  } catch {
    return [];
  }
}

export function upsertReplicationRecord(
  backupDir: string,
  record: ReplicationRecord
): ReplicationRecord {
  const ledgerPath = getReplicationLedgerPath(backupDir);
  fs.mkdirSync(path.dirname(ledgerPath), { recursive: true });
  const existing = listReplicationLedger(backupDir, MAX_REPLICATION_LEDGER_ENTRIES);
  const filtered = existing.filter((r) => r.replicationId !== record.replicationId);
  const next = [record, ...filtered].slice(0, MAX_REPLICATION_LEDGER_ENTRIES);
  writeFileAtomically(ledgerPath, JSON.stringify(next, null, 2));
  return record;
}

/**
 * Reconciles interrupted replication records after an abrupt crash or server restart.
 */
export function recoverInterruptedReplications(backupDir: string): number {
  const ledgerPath = getReplicationLedgerPath(backupDir);
  if (!fs.existsSync(ledgerPath)) return 0;
  const existing = listReplicationLedger(backupDir, MAX_REPLICATION_LEDGER_ENTRIES);
  let recovered = 0;
  const nowIso = new Date().toISOString();
  const updated = existing.map((rec) => {
    if (rec.status !== 'uploading' && rec.status !== 'verifying') return rec;
    recovered += 1;
    return {
      ...rec,
      status: 'interrupted' as const,
      updatedAt: nowIso,
      completedAt: nowIso,
      errorCode: rec.errorCode ?? 'REPLICATION_INTERRUPTED_BY_RESTART',
      errorMessage:
        rec.errorMessage ??
        'Application restarted while off-site replication was in progress. Local backup was preserved; run verify or retry explicitly.',
    };
  });
  if (recovered > 0) {
    writeFileAtomically(ledgerPath, JSON.stringify(updated, null, 2));
  }
  return recovered;
}

export function buildRemoteBackupKeys(
  prefix: string,
  backupId: string,
  fileName: string
): { readonly artifactKey: string; readonly manifestKey: string } {
  const cleanPrefix = (prefix || 'sovaeye-backups').replace(/^\/+|\/+$/g, '');
  const safeBackupId = path.basename(backupId).replace(/[^a-zA-Z0-9._-]/g, '');
  const safeFileName = path.basename(fileName).replace(/[^a-zA-Z0-9._-]/g, '');
  if (!safeBackupId || !safeFileName || safeBackupId === '.' || safeBackupId === '..') {
    throw new BackupOperationError(
      'INVALID_BACKUP_NAME',
      400,
      'Invalid backup identifier for remote object key construction.'
    );
  }
  return {
    artifactKey: `${cleanPrefix}/${safeBackupId}/${safeFileName}`,
    manifestKey: `${cleanPrefix}/${safeBackupId}/${safeBackupId}.manifest.json`,
  };
}

export function getDefaultRemoteStorageConfigFromEnv(
  env: Record<string, string | undefined> = process.env
): RemoteBackupStorageConfig {
  const endpointUrl = (env.SOVAEYE_BACKUP_S3_ENDPOINT ?? '').trim();
  const bucket = (env.SOVAEYE_BACKUP_S3_BUCKET ?? '').trim();
  const region =
    (env.SOVAEYE_BACKUP_S3_REGION ?? '').trim() || DEFAULT_REMOTE_STORAGE_CONFIG.region;
  const prefix =
    (env.SOVAEYE_BACKUP_S3_PREFIX ?? '').trim().replace(/^\/+|\/+$/g, '') ||
    DEFAULT_REMOTE_STORAGE_CONFIG.prefix;

  const envEnabled = parseEnvBool(
    env.SOVAEYE_BACKUP_REMOTE_ENABLED,
    Boolean(endpointUrl && bucket)
  );

  return {
    enabled: envEnabled,
    providerType: 's3_compatible',
    endpointUrl,
    region,
    bucket,
    prefix,
    forcePathStyle: parseEnvBool(
      env.SOVAEYE_BACKUP_S3_FORCE_PATH_STYLE,
      DEFAULT_REMOTE_STORAGE_CONFIG.forcePathStyle
    ),
    allowPrivateNetwork: parseEnvBool(
      env.SOVAEYE_BACKUP_REMOTE_ALLOW_PRIVATE_NETWORK,
      false
    ),
    allowedInternalHosts: parseCsvEnv(env.SOVAEYE_BACKUP_REMOTE_ALLOWED_HOSTS),
    allowedPrivateIpv4Cidrs: parseCsvEnv(env.SOVAEYE_BACKUP_REMOTE_ALLOWED_CIDRS),
    connectTimeoutMs: parseEnvBoundedInt(
      env.SOVAEYE_BACKUP_REMOTE_CONNECT_TIMEOUT_MS,
      DEFAULT_REMOTE_STORAGE_CONFIG.connectTimeoutMs,
      1_000,
      60_000
    ),
    requestTimeoutMs: parseEnvBoundedInt(
      env.SOVAEYE_BACKUP_REMOTE_REQUEST_TIMEOUT_MS,
      DEFAULT_REMOTE_STORAGE_CONFIG.requestTimeoutMs,
      5_000,
      300_000
    ),
    maxTransferBytes: parseEnvBoundedInt(
      env.SOVAEYE_BACKUP_REMOTE_MAX_TRANSFER_BYTES,
      DEFAULT_REMOTE_STORAGE_CONFIG.maxTransferBytes,
      1 * 1024 * 1024,
      2 * 1024 * 1024 * 1024
    ),
    maxRetryAttempts: parseEnvBoundedInt(
      env.SOVAEYE_BACKUP_REMOTE_MAX_RETRIES,
      DEFAULT_REMOTE_STORAGE_CONFIG.maxRetryAttempts,
      1,
      5
    ),
    updatedAt: null,
    updatedBy: null,
  };
}

/**
 * Manages Stage 9B off-site backup replication, remote verification, independent remote retention,
 * and remote disaster recovery staging through the authoritative Stage 9A RestoreCoordinator.
 */
export class BackupReplicationManager {
  private readonly deps: BackupReplicationManagerDeps;
  private readonly envProvider: () => Record<string, string | undefined>;
  private readonly nowProvider: () => Date;
  private cachedCapabilities: RemoteProviderCapabilities | null = null;
  private activeReplicationBackupId: string | null = null;
  private activeRemoteRestoreBackupId: string | null = null;
  readonly recoveredInterruptedReplicationsOnBoot: number;

  constructor(deps: BackupReplicationManagerDeps) {
    this.deps = deps;
    this.envProvider = deps.envProvider ?? (() => process.env);
    this.nowProvider = deps.nowProvider ?? (() => new Date());
    this.recoveredInterruptedReplicationsOnBoot = recoverInterruptedReplications(
      deps.backupDir
    );
  }

  isReplicationInProgress(): boolean {
    return this.activeReplicationBackupId !== null;
  }

  getActiveReplicationBackupId(): string | null {
    return this.activeReplicationBackupId;
  }

  getActiveRemoteRestoreBackupId(): string | null {
    return this.activeRemoteRestoreBackupId;
  }

  getRemoteStorageConfig(): RemoteBackupStorageConfig {
    const env = this.envProvider();
    const fallback = getDefaultRemoteStorageConfigFromEnv(env);
    if (!this.deps.db.isOpen()) return fallback;
    const stored = this.deps.db.getSetting<Partial<RemoteBackupStorageConfig>>(
      BACKUP_REMOTE_CONFIG_SETTINGS_KEY
    );
    if (!stored || typeof stored !== 'object') return fallback;

    return {
      enabled: typeof stored.enabled === 'boolean' ? stored.enabled : fallback.enabled,
      providerType: 's3_compatible',
      endpointUrl:
        typeof stored.endpointUrl === 'string' ? stored.endpointUrl : fallback.endpointUrl,
      region: typeof stored.region === 'string' && stored.region ? stored.region : fallback.region,
      bucket: typeof stored.bucket === 'string' ? stored.bucket : fallback.bucket,
      prefix:
        typeof stored.prefix === 'string' && stored.prefix
          ? stored.prefix.replace(/^\/+|\/+$/g, '')
          : fallback.prefix,
      forcePathStyle:
        typeof stored.forcePathStyle === 'boolean'
          ? stored.forcePathStyle
          : fallback.forcePathStyle,
      allowPrivateNetwork:
        typeof stored.allowPrivateNetwork === 'boolean'
          ? stored.allowPrivateNetwork
          : fallback.allowPrivateNetwork,
      allowedInternalHosts: Array.isArray(stored.allowedInternalHosts)
        ? stored.allowedInternalHosts.filter((s): s is string => typeof s === 'string')
        : fallback.allowedInternalHosts,
      allowedPrivateIpv4Cidrs: Array.isArray(stored.allowedPrivateIpv4Cidrs)
        ? stored.allowedPrivateIpv4Cidrs.filter((s): s is string => typeof s === 'string')
        : fallback.allowedPrivateIpv4Cidrs,
      connectTimeoutMs:
        typeof stored.connectTimeoutMs === 'number'
          ? stored.connectTimeoutMs
          : fallback.connectTimeoutMs,
      requestTimeoutMs:
        typeof stored.requestTimeoutMs === 'number'
          ? stored.requestTimeoutMs
          : fallback.requestTimeoutMs,
      maxTransferBytes:
        typeof stored.maxTransferBytes === 'number'
          ? stored.maxTransferBytes
          : fallback.maxTransferBytes,
      maxRetryAttempts:
        typeof stored.maxRetryAttempts === 'number'
          ? stored.maxRetryAttempts
          : fallback.maxRetryAttempts,
      updatedAt: typeof stored.updatedAt === 'string' ? stored.updatedAt : null,
      updatedBy: typeof stored.updatedBy === 'string' ? stored.updatedBy : null,
    };
  }

  private resolveCredentials(): {
    readonly credentials: RemoteCredentialsMaterial | null;
    readonly source: 'environment_variable' | 'secret_vault' | 'none';
    readonly hint: string | null;
    readonly error: string | null;
  } {
    const env = this.envProvider();
    const envAccess = (env.SOVAEYE_BACKUP_S3_ACCESS_KEY_ID ?? '').trim();
    const envSecret = (env.SOVAEYE_BACKUP_S3_SECRET_ACCESS_KEY ?? '').trim();
    const envSession = (env.SOVAEYE_BACKUP_S3_SESSION_TOKEN ?? '').trim() || undefined;

    if (envAccess && envSecret) {
      return {
        credentials: {
          accessKeyId: envAccess,
          secretAccessKey: envSecret,
          sessionToken: envSession,
          source: 'environment_variable',
        },
        source: 'environment_variable',
        hint: maskAccessKeyHint(envAccess),
        error: null,
      };
    }

    if (this.deps.db.isOpen()) {
      const stored = this.deps.db.getSetting<StoredEncryptedRemoteCredentials>(
        BACKUP_REMOTE_CREDENTIALS_SETTINGS_KEY
      );
      if (stored && stored.blob) {
        try {
          const decrypted = this.deps.vault.decryptSecret(
            stored.blob,
            REMOTE_CREDENTIALS_AAD_CONTEXT
          );
          const parsed = JSON.parse(decrypted.plaintext) as {
            accessKeyId?: string;
            secretAccessKey?: string;
            sessionToken?: string;
          };
          if (parsed.accessKeyId && parsed.secretAccessKey) {
            return {
              credentials: {
                accessKeyId: parsed.accessKeyId,
                secretAccessKey: parsed.secretAccessKey,
                sessionToken: parsed.sessionToken || undefined,
                source: 'secret_vault',
              },
              source: 'secret_vault',
              hint: stored.accessKeyHint || maskAccessKeyHint(parsed.accessKeyId),
              error: null,
            };
          }
          return {
            credentials: null,
            source: 'secret_vault',
            hint: stored.accessKeyHint ?? null,
            error: 'Stored encrypted remote credentials payload is incomplete.',
          };
        } catch (err) {
          return {
            credentials: null,
            source: 'secret_vault',
            hint: stored.accessKeyHint ?? null,
            error:
              err instanceof SecretVaultError
                ? err.message
                : 'Unable to decrypt stored remote storage credentials via SecretVault.',
          };
        }
      }
    }

    return {
      credentials: null,
      source: 'none',
      hint: null,
      error:
        'Remote backup storage credentials are not configured (set SOVAEYE_BACKUP_S3_ACCESS_KEY_ID / SOVAEYE_BACKUP_S3_SECRET_ACCESS_KEY or save encrypted credentials via SecretVault).',
    };
  }

  getSanitizedRemoteStatus(): SanitizedRemoteStorageStatus {
    const config = this.getRemoteStorageConfig();
    const env = this.envProvider();
    const credState = this.resolveCredentials();

    let tlsCaBundleConfigured = false;
    let configError: string | null = null;
    try {
      const ca = loadRemoteBackupCaBundle(env);
      tlsCaBundleConfigured = ca.configured;
    } catch (err) {
      configError =
        err instanceof Error ? err.message : 'Invalid remote CA certificate bundle.';
    }

    let endpointValid = false;
    if (config.endpointUrl || config.bucket) {
      try {
        validateRemoteEndpointConfig({
          endpointUrl: config.endpointUrl,
          region: config.region,
          bucket: config.bucket,
          prefix: config.prefix,
        });
        endpointValid = true;
      } catch (err) {
        if (!configError) {
          configError = err instanceof Error ? err.message : 'Invalid remote endpoint configuration.';
        }
      }
    }

    if (!configError && config.enabled && !credState.credentials) {
      configError = credState.error;
    }

    return {
      enabled: config.enabled,
      configured: Boolean(endpointValid && credState.credentials && !configError),
      providerType: 's3_compatible',
      endpointUrl: config.endpointUrl,
      region: config.region,
      bucket: config.bucket,
      prefix: config.prefix,
      forcePathStyle: config.forcePathStyle,
      allowPrivateNetwork: config.allowPrivateNetwork,
      allowedInternalHosts: config.allowedInternalHosts,
      allowedPrivateIpv4Cidrs: config.allowedPrivateIpv4Cidrs,
      connectTimeoutMs: config.connectTimeoutMs,
      requestTimeoutMs: config.requestTimeoutMs,
      maxTransferBytes: config.maxTransferBytes,
      maxRetryAttempts: config.maxRetryAttempts,
      credentialsConfigured: Boolean(credState.credentials),
      credentialSource: credState.source,
      accessKeyHint: credState.hint,
      tlsCaBundleConfigured,
      tlsVerificationEnforced: true,
      configurationError: configError,
      capabilities: this.cachedCapabilities,
      updatedAt: config.updatedAt,
      updatedBy: config.updatedBy,
    };
  }

  updateRemoteStorageConfig(
    input: RemoteBackupStorageConfigInput,
    actorId: string
  ): SanitizedRemoteStorageStatus {
    if (!input || typeof input !== 'object') {
      throw new BackupOperationError(
        'REMOTE_CONFIG_INVALID',
        400,
        'Remote storage configuration payload must be an object.'
      );
    }

    const current = this.getRemoteStorageConfig();
    const nextEndpoint =
      input.endpointUrl !== undefined ? input.endpointUrl.trim() : current.endpointUrl;
    const nextRegion =
      input.region !== undefined ? input.region.trim() : current.region;
    const nextBucket =
      input.bucket !== undefined ? input.bucket.trim() : current.bucket;
    const nextPrefix =
      input.prefix !== undefined
        ? input.prefix.trim().replace(/^\/+|\/+$/g, '') || 'sovaeye-backups'
        : current.prefix;
    const nextEnabled =
      input.enabled !== undefined ? Boolean(input.enabled) : current.enabled;

    if (nextEnabled || nextEndpoint || nextBucket) {
      validateRemoteEndpointConfig({
        endpointUrl: nextEndpoint,
        region: nextRegion,
        bucket: nextBucket,
        prefix: nextPrefix,
      });
    }

    const nextConfig: RemoteBackupStorageConfig = {
      enabled: nextEnabled,
      providerType: 's3_compatible',
      endpointUrl: nextEndpoint,
      region: nextRegion,
      bucket: nextBucket,
      prefix: nextPrefix,
      forcePathStyle:
        input.forcePathStyle !== undefined
          ? Boolean(input.forcePathStyle)
          : current.forcePathStyle,
      allowPrivateNetwork:
        input.allowPrivateNetwork !== undefined
          ? Boolean(input.allowPrivateNetwork)
          : current.allowPrivateNetwork,
      allowedInternalHosts:
        input.allowedInternalHosts !== undefined
          ? input.allowedInternalHosts
              .filter((s): s is string => typeof s === 'string')
              .map((s) => s.trim())
              .filter(Boolean)
          : current.allowedInternalHosts,
      allowedPrivateIpv4Cidrs:
        input.allowedPrivateIpv4Cidrs !== undefined
          ? input.allowedPrivateIpv4Cidrs
              .filter((s): s is string => typeof s === 'string')
              .map((s) => s.trim())
              .filter(Boolean)
          : current.allowedPrivateIpv4Cidrs,
      connectTimeoutMs:
        input.connectTimeoutMs !== undefined
          ? parseBoundedIntInput(input.connectTimeoutMs, 'connectTimeoutMs', 1_000, 60_000)
          : current.connectTimeoutMs,
      requestTimeoutMs:
        input.requestTimeoutMs !== undefined
          ? parseBoundedIntInput(input.requestTimeoutMs, 'requestTimeoutMs', 5_000, 300_000)
          : current.requestTimeoutMs,
      maxTransferBytes:
        input.maxTransferBytes !== undefined
          ? parseBoundedIntInput(
              input.maxTransferBytes,
              'maxTransferBytes',
              1 * 1024 * 1024,
              2 * 1024 * 1024 * 1024
            )
          : current.maxTransferBytes,
      maxRetryAttempts:
        input.maxRetryAttempts !== undefined
          ? parseBoundedIntInput(input.maxRetryAttempts, 'maxRetryAttempts', 1, 5)
          : current.maxRetryAttempts,
      updatedAt: this.nowProvider().toISOString(),
      updatedBy: actorId,
    };

    // Handle encrypted credentials update via SecretVault (never plaintext)
    if (input.clearStoredCredentials) {
      this.deps.db.setSetting(BACKUP_REMOTE_CREDENTIALS_SETTINGS_KEY, null, actorId);
    } else if (
      input.accessKeyId !== undefined ||
      input.secretAccessKey !== undefined ||
      input.sessionToken !== undefined
    ) {
      const accessKeyId = (input.accessKeyId ?? '').trim();
      const secretAccessKey = (input.secretAccessKey ?? '').trim();
      const sessionToken = (input.sessionToken ?? '').trim() || undefined;
      if (!accessKeyId || !secretAccessKey) {
        throw new BackupOperationError(
          'REMOTE_CREDENTIALS_INVALID',
          400,
          'Both accessKeyId and secretAccessKey must be provided together when updating remote credentials.'
        );
      }
      const encryptedBlob = this.deps.vault.encryptSecret(
        JSON.stringify({ accessKeyId, secretAccessKey, sessionToken }),
        REMOTE_CREDENTIALS_AAD_CONTEXT
      );
      const record: StoredEncryptedRemoteCredentials = {
        accessKeyHint: maskAccessKeyHint(accessKeyId) ?? '••••',
        blob: encryptedBlob,
        updatedAt: this.nowProvider().toISOString(),
        updatedBy: actorId,
      };
      this.deps.db.setSetting(BACKUP_REMOTE_CREDENTIALS_SETTINGS_KEY, record, actorId);
    }

    this.deps.db.setSetting(BACKUP_REMOTE_CONFIG_SETTINGS_KEY, nextConfig, actorId);
    this.cachedCapabilities = null;

    this.deps.auditLog.record({
      actorId,
      action: 'ops.backup_remote_config_updated',
      targetResource: 'backup:remote_storage',
      outcome: 'success',
      correlationId: `remote-cfg-${Date.now()}`,
      metadata: {
        enabled: nextConfig.enabled,
        providerType: nextConfig.providerType,
        endpointUrl: nextConfig.endpointUrl,
        region: nextConfig.region,
        bucket: nextConfig.bucket,
        prefix: nextConfig.prefix,
        forcePathStyle: nextConfig.forcePathStyle,
        allowPrivateNetwork: nextConfig.allowPrivateNetwork,
        credentialsUpdated: Boolean(input.accessKeyId || input.clearStoredCredentials),
      },
    });

    return this.getSanitizedRemoteStatus();
  }

  createProvider(requireEnabled = true): RemoteBackupStorageProvider {
    const config = this.getRemoteStorageConfig();
    if (requireEnabled && !config.enabled) {
      throw new BackupOperationError(
        'REMOTE_STORAGE_DISABLED',
        409,
        'Off-site remote backup storage is currently disabled.'
      );
    }

    validateRemoteEndpointConfig({
      endpointUrl: config.endpointUrl,
      region: config.region,
      bucket: config.bucket,
      prefix: config.prefix,
    });

    const credState = this.resolveCredentials();
    if (!credState.credentials) {
      throw new BackupOperationError(
        'REMOTE_CREDENTIALS_UNAVAILABLE',
        503,
        credState.error ??
          'Remote storage credentials are unavailable; failing closed and preserving local backups.'
      );
    }

    if (this.deps.providerFactory) {
      return this.deps.providerFactory(config, credState.credentials);
    }

    const caBundle = loadRemoteBackupCaBundle(this.envProvider());
    return new S3CompatibleBackupProvider({
      config,
      credentials: credState.credentials,
      caCertificates: caBundle.certificates,
      dnsResolver: this.deps.dnsResolver,
      transport: this.deps.transport,
      nowProvider: this.nowProvider,
    });
  }

  async testConnectionAndCapabilities(
    actorId: string,
    correlationId = `remote-cap-${Date.now()}`
  ): Promise<RemoteProviderCapabilities> {
    const provider = this.createProvider(false);
    const caps = await provider.detectCapabilities();
    this.cachedCapabilities = caps;

    this.deps.auditLog.record({
      actorId,
      action: 'ops.backup_remote_capabilities_checked',
      targetResource: 'backup:remote_storage',
      outcome: caps.reachable && caps.bucketAccessible ? 'success' : 'failure',
      correlationId,
      metadata: {
        providerType: caps.providerType,
        reachable: caps.reachable,
        bucketAccessible: caps.bucketAccessible,
        versioningStatus: caps.versioningStatus,
        objectLockStatus: caps.objectLockStatus,
        tlsVerified: caps.tlsVerified,
        errorCode: caps.errorCode ?? null,
      },
    });

    return caps;
  }

  getReplicationHistory(limit = 50): ReplicationRecord[] {
    return listReplicationLedger(this.deps.backupDir, limit);
  }

  /**
   * Executes the strict 9-step Stage 9B replication lifecycle for a verified local Stage 9A backup:
   * 1. Verify local backup manifest, SHA-256, SQLite integrity, and schema.
   * 2. Mark eligible & upload SQLite + manifest using immutable unique keys (no overwrite).
   * 3. Inspect remote object metadata and download+verify integrity checksums.
   * 4. Mark `verified` ONLY after remote verification succeeds.
   * 5. Preserve local backup at all times and record failures/retries durably.
   */
  async replicateLocalBackup(options: {
    readonly fileName: string;
    readonly actorId: string;
    readonly correlationId?: string;
    readonly existingReplicationId?: string;
    readonly signal?: AbortSignal;
  }): Promise<ReplicationRecord> {
    const { fileName, actorId, existingReplicationId, signal } = options;
    const correlationId = options.correlationId ?? `repl-${Date.now()}`;

    if (this.activeReplicationBackupId !== null) {
      throw new BackupOperationError(
        'REPLICATION_ALREADY_IN_PROGRESS',
        409,
        `Another off-site replication is currently in progress (${this.activeReplicationBackupId}).`
      );
    }

    // Step 1-2: Verify local backup integrity BEFORE marking eligible for replication
    const backupPath = resolveBackupPath(this.deps.backupDir, fileName);
    const localBackups = listDatabaseBackups(this.deps.backupDir, { includePartial: true });
    const matched = localBackups.find((b) => b.fileName === fileName);
    if (!matched || matched.status !== 'complete' || !matched.hasManifest || !matched.manifest) {
      throw new BackupOperationError(
        'REPLICATION_LOCAL_ARTIFACT_INCOMPLETE',
        400,
        `Refusing to replicate "${fileName}": only complete Stage 9A backups with verified manifests are eligible.`
      );
    }

    const localVerification = verifyDatabaseBackup(backupPath, matched.manifest.sha256, {
      vault: this.deps.vault,
      manifest: matched.manifest,
    });
    if (!localVerification.valid) {
      throw new BackupOperationError(
        'REPLICATION_LOCAL_VERIFICATION_FAILED',
        400,
        `Refusing to replicate "${fileName}": local integrity check failed (${localVerification.error ?? 'corrupt artifact'}).`
      );
    }

    const config = this.getRemoteStorageConfig();
    const provider = this.createProvider(true);
    const { artifactKey, manifestKey } = buildRemoteBackupKeys(
      config.prefix,
      matched.backupId,
      matched.fileName
    );

    const existingRecords = listReplicationLedger(
      this.deps.backupDir,
      MAX_REPLICATION_LEDGER_ENTRIES
    );
    const priorRecord = existingReplicationId
      ? existingRecords.find((r) => r.replicationId === existingReplicationId)
      : existingRecords.find((r) => r.backupId === matched.backupId);

    if (priorRecord && priorRecord.status === 'verified') {
      return priorRecord;
    }

    const nextAttempts = (priorRecord?.attempts ?? 0) + 1;
    const maxAttempts = priorRecord?.maxAttempts ?? config.maxRetryAttempts;
    if (nextAttempts > maxAttempts) {
      throw new BackupOperationError(
        'REPLICATION_MAX_RETRIES_EXCEEDED',
        409,
        `Bounded retry limit (${maxAttempts}) reached for "${fileName}". Inspect remote failure before creating a new snapshot.`
      );
    }

    const replicationId =
      priorRecord?.replicationId ??
      `rep_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    const startedAt = priorRecord?.startedAt ?? this.nowProvider().toISOString();

    // Acquire single-flight replication lock
    this.activeReplicationBackupId = matched.backupId;

    const persistState = (
      patch: Partial<ReplicationRecord> & { status: ReplicationRecord['status'] }
    ): ReplicationRecord => {
      const rec: ReplicationRecord = {
        replicationId,
        backupId: matched.backupId,
        fileName: matched.fileName,
        localSha256: matched.manifest!.sha256,
        artifactKey,
        manifestKey,
        status: patch.status,
        attempts: nextAttempts,
        maxAttempts,
        startedAt,
        updatedAt: this.nowProvider().toISOString(),
        completedAt: patch.completedAt ?? null,
        verifiedAt: patch.verifiedAt ?? null,
        remoteSha256: patch.remoteSha256 ?? null,
        remoteSizeBytes: patch.remoteSizeBytes ?? null,
        remoteEtag: patch.remoteEtag ?? null,
        remoteVersionId: patch.remoteVersionId ?? null,
        localPreserved: true,
        actorId,
        errorCode: patch.errorCode ?? null,
        errorMessage: patch.errorMessage ?? null,
      };
      return upsertReplicationRecord(this.deps.backupDir, rec);
    };

    try {
      // Step 3: Mark eligible then uploading
      persistState({ status: 'eligible' });
      persistState({ status: 'uploading' });

      const sqliteBytes = fs.readFileSync(backupPath);
      const manifestPath = resolveBackupPath(
        this.deps.backupDir,
        `${matched.backupId}.manifest.json`
      );
      const manifestBytes = fs.readFileSync(manifestPath);
      const manifestSha256 = crypto
        .createHash('sha256')
        .update(manifestBytes)
        .digest('hex');

      // Step 4: Upload SQLite artifact and companion manifest (never silently overwrite)
      let artifactUpload: {
        sizeBytes: number;
        etag: string | null;
        versionId: string | null;
      };
      const existingArtifactHead = await provider.headObject(artifactKey, signal);
      if (existingArtifactHead) {
        // If this is a retry of a previously failed/interrupted replication and the remote object
        // already matches our exact SHA-256 and byte length, proceed to verification rather than overwriting;
        // otherwise fail closed with REMOTE_OBJECT_ALREADY_EXISTS to prevent silent overwrite!
        if (
          priorRecord &&
          existingArtifactHead.sizeBytes === sqliteBytes.length &&
          existingArtifactHead.customMetadata['sovaeye-sha256'] === matched.manifest.sha256
        ) {
          artifactUpload = {
            sizeBytes: existingArtifactHead.sizeBytes,
            etag: existingArtifactHead.etag,
            versionId: existingArtifactHead.versionId,
          };
        } else {
          throw new BackupOperationError(
            'REMOTE_OBJECT_ALREADY_EXISTS',
            409,
            `Remote object "${artifactKey}" already exists; silent overwrite is prohibited.`
          );
        }
      } else {
        artifactUpload = await provider.uploadObject({
          key: artifactKey,
          body: sqliteBytes,
          contentType: 'application/vnd.sqlite3',
          sha256: matched.manifest.sha256,
          metadata: {
            'sovaeye-backup-id': matched.backupId,
            'sovaeye-format-version': matched.manifest.formatVersion ?? '2.0',
            'sovaeye-schema-version': String(matched.manifest.schemaVersion),
          },
          allowOverwrite: false,
          signal,
        });
      }

      const existingManifestHead = await provider.headObject(manifestKey, signal);
      if (!existingManifestHead) {
        await provider.uploadObject({
          key: manifestKey,
          body: manifestBytes,
          contentType: 'application/json',
          sha256: manifestSha256,
          metadata: {
            'sovaeye-backup-id': matched.backupId,
            'sovaeye-artifact-sha256': matched.manifest.sha256,
          },
          allowOverwrite: false,
          signal,
        });
      }

      // Step 5: Verify remote object metadata AND integrity checksum
      persistState({
        status: 'verifying',
        remoteSizeBytes: artifactUpload.sizeBytes,
        remoteEtag: artifactUpload.etag,
        remoteVersionId: artifactUpload.versionId,
      });

      const remoteVerification = await this.verifyRemoteBackup({
        backupId: matched.backupId,
        fileName: matched.fileName,
        expectedSha256: matched.manifest.sha256,
        verifyContentDownload: true,
        actorId,
        correlationId,
        signal,
      });

      if (!remoteVerification.valid) {
        throw new BackupOperationError(
          remoteVerification.errorCode ?? 'REMOTE_VERIFICATION_FAILED',
          502,
          remoteVerification.errorMessage ??
            'Uploaded backup failed post-upload remote integrity verification.'
        );
      }

      // Step 6: Mark replication verified ONLY after verification succeeds
      const nowIso = this.nowProvider().toISOString();
      const verifiedRecord = persistState({
        status: 'verified',
        completedAt: nowIso,
        verifiedAt: nowIso,
        remoteSha256: remoteVerification.downloadedSha256 ?? remoteVerification.remoteMetadataSha256,
        remoteSizeBytes: remoteVerification.remoteSizeBytes ?? artifactUpload.sizeBytes,
        remoteEtag: artifactUpload.etag,
        remoteVersionId: artifactUpload.versionId,
      });

      this.deps.auditLog.record({
        actorId,
        action: 'ops.backup_replicated',
        targetResource: `backup:${matched.backupId}`,
        outcome: 'success',
        correlationId,
        metadata: {
          replicationId,
          fileName: matched.fileName,
          artifactKey,
          manifestKey,
          attempts: nextAttempts,
          sha256: matched.manifest.sha256,
          sizeBytes: verifiedRecord.remoteSizeBytes,
          remoteVersionId: verifiedRecord.remoteVersionId,
        },
      });

      return verifiedRecord;
    } catch (err) {
      const errorCode =
        err instanceof BackupOperationError ? err.code : 'REMOTE_REPLICATION_FAILED';
      const errorMessage = redactRemoteStorageError(
        err instanceof Error ? err.message : 'Off-site backup replication failed.'
      );
      const nowIso = this.nowProvider().toISOString();
      persistState({
        status: 'failed',
        completedAt: nowIso,
        errorCode,
        errorMessage,
      });

      this.deps.auditLog.record({
        actorId,
        action: 'ops.backup_replication_failed',
        targetResource: `backup:${matched.backupId}`,
        outcome: 'failure',
        correlationId,
        metadata: {
          replicationId,
          fileName: matched.fileName,
          artifactKey,
          attempts: nextAttempts,
          maxAttempts,
          errorCode,
          error: errorMessage,
          localPreserved: true,
        },
      });

      if (err instanceof BackupOperationError) {
        throw new BackupOperationError(err.code, err.statusCode, errorMessage);
      }
      throw new BackupOperationError(errorCode, 502, errorMessage);
    } finally {
      this.activeReplicationBackupId = null;
    }
  }

  /**
   * Verifies a remote backup's existence, manifest integrity, metadata SHA-256, and optionally
   * downloads the full SQLite object into bounded memory to verify exact byte-for-byte SHA-256 parity.
   */
  async verifyRemoteBackup(options: {
    readonly backupId: string;
    readonly fileName?: string;
    readonly expectedSha256?: string;
    readonly verifyContentDownload?: boolean;
    readonly actorId?: string;
    readonly correlationId?: string;
    readonly signal?: AbortSignal;
  }): Promise<RemoteBackupVerificationResult> {
    const config = this.getRemoteStorageConfig();
    const provider = this.createProvider(false);
    const checkedAt = this.nowProvider().toISOString();

    const fileName = options.fileName ?? `${options.backupId}.sqlite`;
    const { artifactKey, manifestKey } = buildRemoteBackupKeys(
      config.prefix,
      options.backupId,
      fileName
    );

    const head = await provider.headObject(artifactKey, options.signal);
    if (!head) {
      return {
        backupId: options.backupId,
        fileName,
        artifactKey,
        manifestKey,
        valid: false,
        checkedAt,
        remoteSizeBytes: null,
        expectedSha256: options.expectedSha256 ?? null,
        remoteMetadataSha256: null,
        downloadedSha256: null,
        manifestPresent: false,
        schemaVersion: null,
        formatVersion: null,
        objectLockMode: null,
        objectLockRetainUntilDate: null,
        errorCode: 'REMOTE_OBJECT_NOT_FOUND',
        errorMessage: `Remote backup artifact "${artifactKey}" does not exist.`,
      };
    }

    let manifest: BackupManifest | null = null;
    let manifestPresent = false;
    try {
      const mDownload = await provider.downloadObject(manifestKey, {
        maxBytes: 1024 * 1024,
        signal: options.signal,
      });
      manifest = JSON.parse(mDownload.body.toString('utf8')) as BackupManifest;
      manifestPresent = true;
    } catch {
      return {
        backupId: options.backupId,
        fileName,
        artifactKey,
        manifestKey,
        valid: false,
        checkedAt,
        remoteSizeBytes: head.sizeBytes,
        expectedSha256: options.expectedSha256 ?? null,
        remoteMetadataSha256: head.customMetadata['sovaeye-sha256'] ?? null,
        downloadedSha256: null,
        manifestPresent: false,
        schemaVersion: null,
        formatVersion: null,
        objectLockMode: head.objectLockMode,
        objectLockRetainUntilDate: head.objectLockRetainUntilDate,
        errorCode: 'REMOTE_MANIFEST_MISSING_OR_INVALID',
        errorMessage: `Remote companion manifest "${manifestKey}" is missing or malformed.`,
      };
    }

    const expectedSha = options.expectedSha256 ?? manifest.sha256 ?? null;
    const metaSha = head.customMetadata['sovaeye-sha256'] ?? null;

    if (!expectedSha || !/^[0-9a-f]{64}$/i.test(expectedSha)) {
      return {
        backupId: options.backupId,
        fileName,
        artifactKey,
        manifestKey,
        valid: false,
        checkedAt,
        remoteSizeBytes: head.sizeBytes,
        expectedSha256: expectedSha,
        remoteMetadataSha256: metaSha,
        downloadedSha256: null,
        manifestPresent,
        schemaVersion: manifest.schemaVersion ?? null,
        formatVersion: manifest.formatVersion ?? null,
        objectLockMode: head.objectLockMode,
        objectLockRetainUntilDate: head.objectLockRetainUntilDate,
        errorCode: 'REMOTE_MANIFEST_SHA_MISSING',
        errorMessage: 'Remote manifest does not contain a valid SHA-256 digest.',
      };
    }

    if (head.sizeBytes !== manifest.sizeBytes) {
      return {
        backupId: options.backupId,
        fileName,
        artifactKey,
        manifestKey,
        valid: false,
        checkedAt,
        remoteSizeBytes: head.sizeBytes,
        expectedSha256: expectedSha,
        remoteMetadataSha256: metaSha,
        downloadedSha256: null,
        manifestPresent,
        schemaVersion: manifest.schemaVersion ?? null,
        formatVersion: manifest.formatVersion ?? null,
        objectLockMode: head.objectLockMode,
        objectLockRetainUntilDate: head.objectLockRetainUntilDate,
        errorCode: 'REMOTE_SIZE_MISMATCH',
        errorMessage: `Remote artifact size (${head.sizeBytes} bytes) does not match manifest (${manifest.sizeBytes} bytes).`,
      };
    }

    if (metaSha && metaSha.toLowerCase() !== expectedSha.toLowerCase()) {
      return {
        backupId: options.backupId,
        fileName,
        artifactKey,
        manifestKey,
        valid: false,
        checkedAt,
        remoteSizeBytes: head.sizeBytes,
        expectedSha256: expectedSha,
        remoteMetadataSha256: metaSha,
        downloadedSha256: null,
        manifestPresent,
        schemaVersion: manifest.schemaVersion ?? null,
        formatVersion: manifest.formatVersion ?? null,
        objectLockMode: head.objectLockMode,
        objectLockRetainUntilDate: head.objectLockRetainUntilDate,
        errorCode: 'REMOTE_METADATA_SHA_MISMATCH',
        errorMessage: 'Remote object SHA-256 metadata does not match manifest checksum.',
      };
    }

    let downloadedSha256: string | null = null;
    if (options.verifyContentDownload !== false) {
      const dl = await provider.downloadObject(artifactKey, {
        maxBytes: config.maxTransferBytes,
        signal: options.signal,
      });
      downloadedSha256 = dl.sha256;
      if (downloadedSha256.toLowerCase() !== expectedSha.toLowerCase()) {
        return {
          backupId: options.backupId,
          fileName,
          artifactKey,
          manifestKey,
          valid: false,
          checkedAt,
          remoteSizeBytes: head.sizeBytes,
          expectedSha256: expectedSha,
          remoteMetadataSha256: metaSha,
          downloadedSha256,
          manifestPresent,
          schemaVersion: manifest.schemaVersion ?? null,
          formatVersion: manifest.formatVersion ?? null,
          objectLockMode: head.objectLockMode,
          objectLockRetainUntilDate: head.objectLockRetainUntilDate,
          errorCode: 'REMOTE_SHA256_MISMATCH',
          errorMessage:
            'Downloaded remote SQLite artifact SHA-256 does not match manifest checksum.',
        };
      }
    }

    if (options.actorId) {
      this.deps.auditLog.record({
        actorId: options.actorId,
        action: 'ops.backup_remote_verified',
        targetResource: `remote-backup:${options.backupId}`,
        outcome: 'success',
        correlationId: options.correlationId ?? `remote-ver-${Date.now()}`,
        metadata: {
          artifactKey,
          remoteSizeBytes: head.sizeBytes,
          sha256: downloadedSha256 ?? expectedSha,
          objectLockMode: head.objectLockMode,
        },
      });
    }

    // Update existing ledger entry if present and verified
    const existingLedger = listReplicationLedger(
      this.deps.backupDir,
      MAX_REPLICATION_LEDGER_ENTRIES
    );
    const matchRec = existingLedger.find((r) => r.backupId === options.backupId);
    if (matchRec && matchRec.status !== 'verified' && downloadedSha256) {
      upsertReplicationRecord(this.deps.backupDir, {
        ...matchRec,
        status: 'verified',
        updatedAt: checkedAt,
        completedAt: checkedAt,
        verifiedAt: checkedAt,
        remoteSha256: downloadedSha256,
        remoteSizeBytes: head.sizeBytes,
        errorCode: null,
        errorMessage: null,
      });
    }

    return {
      backupId: options.backupId,
      fileName,
      artifactKey,
      manifestKey,
      valid: true,
      checkedAt,
      remoteSizeBytes: head.sizeBytes,
      expectedSha256: expectedSha,
      remoteMetadataSha256: metaSha,
      downloadedSha256,
      manifestPresent,
      schemaVersion: manifest.schemaVersion ?? null,
      formatVersion: manifest.formatVersion ?? null,
      objectLockMode: head.objectLockMode,
      objectLockRetainUntilDate: head.objectLockRetainUntilDate,
      errorCode: null,
      errorMessage: null,
    };
  }

  /**
   * Lists remote backups under the configured prefix, pairing `.sqlite` and `.manifest.json`
   * objects and cross-referencing with local inventory and durable replication ledger.
   * Never marks a remote backup as verified unless verified in the ledger or explicitly inspected.
   */
  async listRemoteBackups(signal?: AbortSignal): Promise<RemoteBackupEntry[]> {
    const config = this.getRemoteStorageConfig();
    const provider = this.createProvider(false);
    const cleanPrefix = `${config.prefix.replace(/^\/+|\/+$/g, '')}/`;
    const objects = await provider.listObjects(cleanPrefix, { signal });

    const localBackups = listDatabaseBackups(this.deps.backupDir, { includePartial: true });
    const localIds = new Set(localBackups.map((b) => b.backupId));
    const ledger = listReplicationLedger(
      this.deps.backupDir,
      MAX_REPLICATION_LEDGER_ENTRIES
    );
    const ledgerByBackupId = new Map<string, ReplicationRecord>();
    for (const rec of ledger) {
      if (!ledgerByBackupId.has(rec.backupId)) {
        ledgerByBackupId.set(rec.backupId, rec);
      }
    }

    const byBackupId = new Map<
      string,
      {
        artifactKey?: string;
        fileName?: string;
        sizeBytes?: number;
        lastModified?: string | null;
        manifestKey?: string;
      }
    >();

    for (const obj of objects) {
      const rel = obj.key.startsWith(cleanPrefix) ? obj.key.slice(cleanPrefix.length) : obj.key;
      const parts = rel.split('/').filter(Boolean);
      if (parts.length < 2) continue;
      const backupId = parts[0];
      const leaf = parts[parts.length - 1];
      const slot = byBackupId.get(backupId) ?? {};
      if (leaf.endsWith('.sqlite')) {
        slot.artifactKey = obj.key;
        slot.fileName = leaf;
        slot.sizeBytes = obj.sizeBytes;
        slot.lastModified = obj.lastModified;
      } else if (leaf.endsWith('.manifest.json')) {
        slot.manifestKey = obj.key;
      }
      byBackupId.set(backupId, slot);
    }

    const entries: RemoteBackupEntry[] = [];
    for (const [backupId, slot] of byBackupId.entries()) {
      if (!slot.artifactKey || !slot.fileName) continue;
      const ledgerRec = ledgerByBackupId.get(backupId);
      let manifest: BackupManifest | null = null;
      if (slot.manifestKey) {
        try {
          const dl = await provider.downloadObject(slot.manifestKey, {
            maxBytes: 512 * 1024,
            signal,
          });
          manifest = JSON.parse(dl.body.toString('utf8')) as BackupManifest;
        } catch {
          manifest = null;
        }
      }

      const verified = Boolean(ledgerRec?.status === 'verified' && ledgerRec.verifiedAt);
      entries.push({
        backupId,
        fileName: slot.fileName,
        artifactKey: slot.artifactKey,
        manifestKey:
          slot.manifestKey ??
          buildRemoteBackupKeys(config.prefix, backupId, slot.fileName).manifestKey,
        hasManifestObject: Boolean(slot.manifestKey && manifest),
        sizeBytes: slot.sizeBytes ?? manifest?.sizeBytes ?? 0,
        createdAt: manifest?.createdAt ?? slot.lastModified ?? new Date(0).toISOString(),
        lastModified: slot.lastModified ?? null,
        remoteSha256: ledgerRec?.remoteSha256 ?? manifest?.sha256 ?? null,
        formatVersion: manifest?.formatVersion ?? null,
        schemaVersion: manifest?.schemaVersion ?? null,
        verified,
        verifiedAt: ledgerRec?.verifiedAt ?? null,
        isLatestKnownGood: false,
        objectLockMode: null,
        objectLockRetainUntilDate: null,
        objectLockLegalHoldStatus: null,
        replicationStatus: ledgerRec?.status ?? 'remote_only',
        localPresent: localIds.has(backupId),
        manifest,
      });
    }

    entries.sort((a, b) => b.createdAt.localeCompare(a.createdAt));

    // Mark newest verified remote backup (with manifest) as latest known-good remote recovery point
    const latestGood =
      entries.find((e) => e.verified && e.hasManifestObject) ??
      entries.find((e) => e.hasManifestObject && Boolean(e.remoteSha256));
    if (latestGood) {
      const idx = entries.indexOf(latestGood);
      entries[idx] = { ...latestGood, isLatestKnownGood: true };
    }

    return entries;
  }

  getRemoteRetentionPolicy(): RemoteRetentionPolicy {
    if (!this.deps.db.isOpen()) return DEFAULT_REMOTE_RETENTION_POLICY;
    const stored = this.deps.db.getSetting<Partial<RemoteRetentionPolicy>>(
      BACKUP_REMOTE_RETENTION_SETTINGS_KEY
    );
    if (!stored || typeof stored !== 'object') return DEFAULT_REMOTE_RETENTION_POLICY;
    return {
      enabled:
        typeof stored.enabled === 'boolean'
          ? stored.enabled
          : DEFAULT_REMOTE_RETENTION_POLICY.enabled,
      maxBackupCount:
        typeof stored.maxBackupCount === 'number' &&
        stored.maxBackupCount >= MIN_REMOTE_RETENTION_COUNT &&
        stored.maxBackupCount <= MAX_REMOTE_RETENTION_COUNT
          ? stored.maxBackupCount
          : DEFAULT_REMOTE_RETENTION_POLICY.maxBackupCount,
      maxBackupAgeDays:
        typeof stored.maxBackupAgeDays === 'number' &&
        stored.maxBackupAgeDays >= MIN_REMOTE_RETENTION_AGE_DAYS &&
        stored.maxBackupAgeDays <= MAX_REMOTE_RETENTION_AGE_DAYS
          ? stored.maxBackupAgeDays
          : DEFAULT_REMOTE_RETENTION_POLICY.maxBackupAgeDays,
      maxTotalBytes:
        typeof stored.maxTotalBytes === 'number' &&
        stored.maxTotalBytes >= MIN_REMOTE_RETENTION_BYTES &&
        stored.maxTotalBytes <= MAX_REMOTE_RETENTION_BYTES
          ? stored.maxTotalBytes
          : DEFAULT_REMOTE_RETENTION_POLICY.maxTotalBytes,
      updatedAt: typeof stored.updatedAt === 'string' ? stored.updatedAt : null,
      updatedBy: typeof stored.updatedBy === 'string' ? stored.updatedBy : null,
    };
  }

  updateRemoteRetentionPolicy(
    input: RemoteRetentionPolicyInput,
    actorId: string
  ): RemoteRetentionPolicy {
    const current = this.getRemoteRetentionPolicy();
    const next: RemoteRetentionPolicy = {
      enabled: input.enabled !== undefined ? Boolean(input.enabled) : current.enabled,
      maxBackupCount:
        input.maxBackupCount !== undefined
          ? parseBoundedIntInput(
              input.maxBackupCount,
              'maxBackupCount',
              MIN_REMOTE_RETENTION_COUNT,
              MAX_REMOTE_RETENTION_COUNT
            )
          : current.maxBackupCount,
      maxBackupAgeDays:
        input.maxBackupAgeDays !== undefined
          ? parseBoundedIntInput(
              input.maxBackupAgeDays,
              'maxBackupAgeDays',
              MIN_REMOTE_RETENTION_AGE_DAYS,
              MAX_REMOTE_RETENTION_AGE_DAYS
            )
          : current.maxBackupAgeDays,
      maxTotalBytes:
        input.maxTotalBytes !== undefined
          ? parseBoundedIntInput(
              input.maxTotalBytes,
              'maxTotalBytes',
              MIN_REMOTE_RETENTION_BYTES,
              MAX_REMOTE_RETENTION_BYTES
            )
          : current.maxTotalBytes,
      updatedAt: this.nowProvider().toISOString(),
      updatedBy: actorId,
    };
    this.deps.db.setSetting(BACKUP_REMOTE_RETENTION_SETTINGS_KEY, next, actorId);
    this.deps.auditLog.record({
      actorId,
      action: 'ops.backup_remote_retention_updated',
      targetResource: 'backup:remote_retention_policy',
      outcome: 'success',
      correlationId: `remote-ret-cfg-${Date.now()}`,
      metadata: {
        enabled: next.enabled,
        maxBackupCount: next.maxBackupCount,
        maxBackupAgeDays: next.maxBackupAgeDays,
        maxTotalBytes: next.maxTotalBytes,
      },
    });
    return next;
  }

  /**
   * Independent remote retention evaluation and optional enforcement:
   * - Requires verified provider reachability & capabilities first (fails safely if unavailable).
   * - Protects the latest known-good recoverable remote backup and any active recovery target.
   * - Respects Object Lock retention & legal hold metadata.
   * - Never assumes deletion is permanent/immediate when bucket versioning is enabled or unknown.
   */
  async evaluateRemoteRetention(options: {
    readonly dryRun: boolean;
    readonly actorId: string;
    readonly correlationId?: string;
    readonly nowMs?: number;
    readonly signal?: AbortSignal;
  }): Promise<RemoteRetentionEvaluationResult> {
    const nowMs = options.nowMs ?? this.nowProvider().getTime();
    const evaluatedAt = new Date(nowMs).toISOString();
    const policy = this.getRemoteRetentionPolicy();
    const provider = this.createProvider(false);

    // Must verify capabilities before evaluating/enforcing remote retention
    const capabilities = await provider.detectCapabilities(options.signal);
    this.cachedCapabilities = capabilities;
    if (!capabilities.reachable || !capabilities.bucketAccessible) {
      throw new BackupOperationError(
        'REMOTE_METADATA_UNAVAILABLE',
        503,
        capabilities.errorMessage ??
          'Remote storage capabilities and metadata are unavailable; refusing remote retention evaluation.'
      );
    }

    const remoteBackups = await this.listRemoteBackups(options.signal);

    const versioningNotice =
      capabilities.versioningStatus === 'enabled'
        ? 'Remote bucket versioning is ENABLED: DELETE calls create delete markers and prior object versions remain governed by bucket lifecycle policies rather than immediate permanent purge.'
        : capabilities.versioningStatus === 'disabled'
          ? 'Remote bucket versioning is disabled; object deletion removes the current object key subject to provider retention rules.'
          : 'Remote bucket versioning status is unverified/unsupported; do not assume deletion is immediate or permanent without verifying provider lifecycle settings.';

    const protectedBackupIds: string[] = [];
    const protectedSet = new Set<string>();

    const latestKnownGood = remoteBackups.find((b) => b.isLatestKnownGood);
    if (latestKnownGood) {
      protectedSet.add(latestKnownGood.backupId);
      protectedBackupIds.push(latestKnownGood.backupId);
    }

    if (this.activeRemoteRestoreBackupId) {
      protectedSet.add(this.activeRemoteRestoreBackupId);
      if (!protectedBackupIds.includes(this.activeRemoteRestoreBackupId)) {
        protectedBackupIds.push(this.activeRemoteRestoreBackupId);
      }
    }

    if (this.activeReplicationBackupId) {
      protectedSet.add(this.activeReplicationBackupId);
      if (!protectedBackupIds.includes(this.activeReplicationBackupId)) {
        protectedBackupIds.push(this.activeReplicationBackupId);
      }
    }

    if (!policy.enabled) {
      const totalBytes = remoteBackups.reduce((s, b) => s + b.sizeBytes, 0);
      return {
        evaluatedAt,
        policy,
        dryRun: options.dryRun,
        capabilities,
        protectedBackupIds,
        deletedBackups: [],
        lockedSkippedBackups: [],
        skippedReasons: [
          { fileName: '*', reason: 'Remote retention policy is currently disabled.' },
        ],
        retainedCount: remoteBackups.length,
        freedBytes: 0,
        remainingBytes: totalBytes,
        versioningNotice,
      };
    }

    const sortedNewestFirst = [...remoteBackups].sort((a, b) =>
      b.createdAt.localeCompare(a.createdAt)
    );
    const ageCutoffMs = nowMs - policy.maxBackupAgeDays * 24 * 60 * 60 * 1000;
    const candidates = new Map<string, RemoteBackupEntry>();
    const skippedReasons: Array<{ fileName: string; reason: string }> = [];

    // Pass 1: age
    for (const b of sortedNewestFirst) {
      const createdMs = Date.parse(b.createdAt);
      if (Number.isFinite(createdMs) && createdMs < ageCutoffMs) {
        if (protectedSet.has(b.backupId)) {
          skippedReasons.push({
            fileName: b.fileName,
            reason:
              b.backupId === this.activeRemoteRestoreBackupId
                ? 'Protected: active remote recovery target'
                : 'Protected: latest known-good remote backup cannot be deleted',
          });
        } else {
          candidates.set(b.backupId, b);
        }
      }
    }

    // Pass 2: count
    const afterAge = sortedNewestFirst.filter((b) => !candidates.has(b.backupId));
    if (afterAge.length > policy.maxBackupCount) {
      let excess = afterAge.length - policy.maxBackupCount;
      for (let i = afterAge.length - 1; i >= 0 && excess > 0; i--) {
        const c = afterAge[i];
        if (protectedSet.has(c.backupId)) {
          skippedReasons.push({
            fileName: c.fileName,
            reason: 'Protected: latest known-good or active recovery remote backup',
          });
          continue;
        }
        candidates.set(c.backupId, c);
        excess -= 1;
      }
    }

    // Pass 3: total bytes
    const afterCount = sortedNewestFirst.filter((b) => !candidates.has(b.backupId));
    let runningBytes = afterCount.reduce((s, b) => s + b.sizeBytes, 0);
    if (runningBytes > policy.maxTotalBytes) {
      for (let i = afterCount.length - 1; i >= 0 && runningBytes > policy.maxTotalBytes; i--) {
        const c = afterCount[i];
        if (protectedSet.has(c.backupId)) {
          skippedReasons.push({
            fileName: c.fileName,
            reason: 'Protected: latest known-good or active recovery remote backup',
          });
          continue;
        }
        candidates.set(c.backupId, c);
        runningBytes -= c.sizeBytes;
      }
    }

    const deletedBackups: string[] = [];
    const lockedSkippedBackups: Array<{
      backupId: string;
      fileName: string;
      reason: string;
    }> = [];
    let freedBytes = 0;

    for (const candidate of candidates.values()) {
      // Inspect object metadata to respect Object Lock / legal hold
      const head = await provider.headObject(candidate.artifactKey, options.signal);
      if (!head) continue;

      const legalHoldOn =
        (head.objectLockLegalHoldStatus ?? '').toUpperCase() === 'ON';
      const retainUntilMs = head.objectLockRetainUntilDate
        ? Date.parse(head.objectLockRetainUntilDate)
        : NaN;
      const retentionLocked = Number.isFinite(retainUntilMs) && retainUntilMs > nowMs;

      if (legalHoldOn || retentionLocked) {
        lockedSkippedBackups.push({
          backupId: candidate.backupId,
          fileName: candidate.fileName,
          reason: legalHoldOn
            ? 'Object Lock Legal Hold is ON'
            : `Object Lock ${head.objectLockMode ?? 'RETENTION'} active until ${head.objectLockRetainUntilDate}`,
        });
        continue;
      }

      if (options.dryRun) {
        deletedBackups.push(candidate.fileName);
        freedBytes += candidate.sizeBytes;
      } else {
        try {
          await provider.deleteObject(candidate.artifactKey, options.signal);
          if (candidate.hasManifestObject) {
            await provider.deleteObject(candidate.manifestKey, options.signal);
          }
          deletedBackups.push(candidate.fileName);
          freedBytes += candidate.sizeBytes;
        } catch (err) {
          if (
            err instanceof BackupOperationError &&
            err.code === 'REMOTE_OBJECT_LOCKED_OR_DENIED'
          ) {
            lockedSkippedBackups.push({
              backupId: candidate.backupId,
              fileName: candidate.fileName,
              reason: err.message,
            });
          } else {
            throw err;
          }
        }
      }
    }

    const deletedSet = new Set(deletedBackups);
    const retained = sortedNewestFirst.filter((b) => !deletedSet.has(b.fileName));
    const remainingBytes = retained.reduce((s, b) => s + b.sizeBytes, 0);

    this.deps.auditLog.record({
      actorId: options.actorId,
      action: options.dryRun
        ? 'ops.backup_remote_retention_previewed'
        : 'ops.backup_remote_retention_applied',
      targetResource: 'backup:remote_retention_policy',
      outcome: 'success',
      correlationId: options.correlationId ?? `remote-ret-${Date.now()}`,
      metadata: {
        dryRun: options.dryRun,
        deletedCount: deletedBackups.length,
        deletedBackups,
        lockedSkippedCount: lockedSkippedBackups.length,
        protectedBackupIds,
        retainedCount: retained.length,
        freedBytes,
        versioningStatus: capabilities.versioningStatus,
        objectLockStatus: capabilities.objectLockStatus,
      },
    });

    return {
      evaluatedAt,
      policy,
      dryRun: options.dryRun,
      capabilities,
      protectedBackupIds,
      deletedBackups,
      lockedSkippedBackups,
      skippedReasons,
      retainedCount: retained.length,
      freedBytes,
      remainingBytes,
      versioningNotice,
    };
  }

  /**
   * Downloads a remote backup into a restricted temporary directory (`0o700`), validates manifest,
   * SHA-256, format, schema, IAM, and SecretVault compatibility, and runs Stage 9A restore preflight.
   * Never modifies the live database.
   */
  async preflightRemoteRestore(options: {
    readonly backupId: string;
    readonly fileName?: string;
    readonly actorId: string;
    readonly correlationId?: string;
    readonly signal?: AbortSignal;
  }): Promise<RemoteRestorePreflightResult> {
    const checkedAt = this.nowProvider().toISOString();
    const config = this.getRemoteStorageConfig();
    const provider = this.createProvider(false);
    const fileName = options.fileName ?? `${options.backupId}.sqlite`;
    const { artifactKey, manifestKey } = buildRemoteBackupKeys(
      config.prefix,
      options.backupId,
      fileName
    );

    const stagingRoot = path.resolve(this.deps.backupDir, REMOTE_RESTORE_STAGING_DIR);
    const stageId = `preflight_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    const stageDir = path.resolve(stagingRoot, stageId);
    const blockers: string[] = [];
    const warnings: string[] = [];

    this.activeRemoteRestoreBackupId = options.backupId;
    try {
      fs.mkdirSync(stageDir, { recursive: true, mode: 0o700 });

      const remoteVerification = await this.verifyRemoteBackup({
        backupId: options.backupId,
        fileName,
        verifyContentDownload: false,
        signal: options.signal,
      });

      if (!remoteVerification.valid) {
        blockers.push(
          remoteVerification.errorMessage ?? 'Remote backup metadata/manifest check failed.'
        );
        return {
          ready: false,
          source: 'remote',
          backupId: options.backupId,
          fileName,
          artifactKey,
          manifestKey,
          checkedAt,
          downloadedBytes: null,
          downloadedSha256: null,
          remoteVerification,
          localVerification: null,
          stage9aPreflight: null,
          blockers,
          warnings,
        };
      }

      // Download manifest & SQLite artifact into restricted staging dir
      const manifestDl = await provider.downloadObject(manifestKey, {
        maxBytes: 1024 * 1024,
        signal: options.signal,
      });
      const manifest = JSON.parse(manifestDl.body.toString('utf8')) as BackupManifest;

      const artifactDl = await provider.downloadObject(artifactKey, {
        maxBytes: config.maxTransferBytes,
        signal: options.signal,
      });

      const stagedSqlitePath = resolveBackupPath(stageDir, fileName);
      const stagedManifestPath = resolveBackupPath(
        stageDir,
        `${options.backupId}.manifest.json`
      );
      fs.writeFileSync(stagedSqlitePath, artifactDl.body, { mode: 0o600 });
      fs.writeFileSync(stagedManifestPath, manifestDl.body, { mode: 0o600 });

      const diskSha256 = computeFileSha256(stagedSqlitePath);
      if (diskSha256 !== manifest.sha256) {
        blockers.push(
          `Downloaded remote backup SHA-256 (${diskSha256.slice(0, 16)}…) does not match manifest (${manifest.sha256.slice(0, 16)}…).`
        );
      }

      const localVerification = verifyDatabaseBackup(stagedSqlitePath, manifest.sha256, {
        vault: this.deps.vault,
        manifest,
      });
      if (!localVerification.valid) {
        blockers.push(
          localVerification.error ?? 'Staged remote backup failed SQLite/schema/IAM verification.'
        );
      }
      if (
        localVerification.secretVaultCompatibility &&
        !localVerification.secretVaultCompatibility.compatible
      ) {
        blockers.push(localVerification.secretVaultCompatibility.message);
      }

      // Also check Stage 9A coordinator preflight conditions (DB persistent, no active restore/jobs)
      let stage9aPreflight = null;
      if (this.deps.restoreCoordinator) {
        if (this.deps.restoreCoordinator.isRestoreInProgress()) {
          blockers.push(
            `Another restore is currently in progress (${this.deps.restoreCoordinator.getActiveRestoreFileName()}).`
          );
        }
        // Run Stage 9A preflight directly against the staged directory using preflightBackupRestore
        const { preflightBackupRestore } = await import('./backupManager');
        stage9aPreflight = preflightBackupRestore({
          backupDir: stageDir,
          fileName,
          currentDb: this.deps.db,
          vault: this.deps.vault,
          activeRestoreFileName: this.deps.restoreCoordinator.getActiveRestoreFileName(),
        });
        for (const b of stage9aPreflight.blockers) {
          if (!blockers.includes(b)) blockers.push(b);
        }
        for (const w of stage9aPreflight.warnings) {
          if (!warnings.includes(w)) warnings.push(w);
        }
      }

      const ready = blockers.length === 0;
      this.deps.auditLog.record({
        actorId: options.actorId,
        action: 'ops.backup_remote_restore_preflight',
        targetResource: `remote-backup:${options.backupId}`,
        outcome: ready ? 'success' : 'failure',
        correlationId: options.correlationId ?? `remote-pf-${Date.now()}`,
        metadata: {
          artifactKey,
          ready,
          downloadedBytes: artifactDl.body.length,
          downloadedSha256: diskSha256,
          blockersCount: blockers.length,
        },
      });

      return {
        ready,
        source: 'remote',
        backupId: options.backupId,
        fileName,
        artifactKey,
        manifestKey,
        checkedAt,
        downloadedBytes: artifactDl.body.length,
        downloadedSha256: diskSha256,
        remoteVerification: {
          ...remoteVerification,
          downloadedSha256: diskSha256,
        },
        localVerification,
        stage9aPreflight,
        blockers,
        warnings,
      };
    } finally {
      this.activeRemoteRestoreBackupId = null;
      try {
        fs.rmSync(stageDir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup of restricted staging directory
      }
    }
  }

  /**
   * Executes a controlled disaster recovery restore from an off-site backup:
   * 1. Validates explicit `CONFIRM_RESTORE` phrase.
   * 2. Downloads into a restricted `0o700` staging directory & verifies SHA-256 + manifest + schema + SecretVault.
   * 3. Atomically stages the verified artifact into `backupDir` (preserving local verified backups).
   * 4. Delegates 100% of live database swap, worker pause, automatic pre-restore snapshot,
   *    offline post-restore verification (0 external connections), and rollback to the Stage 9A
   *    `BackupRestoreCoordinator`.
   */
  async executeRemoteRestore(options: {
    readonly backupId: string;
    readonly fileName?: string;
    readonly confirmPhrase: string;
    readonly actorId: string;
    readonly correlationId?: string;
    readonly signal?: AbortSignal;
  }): Promise<
    ControlledRestoreResult & {
      readonly source: 'remote';
      readonly artifactKey: string;
    }
  > {
    if (!this.deps.restoreCoordinator) {
      throw new BackupOperationError(
        'RESTORE_COORDINATOR_UNAVAILABLE',
        500,
        'Stage 9A restore coordinator is required to execute remote restore.'
      );
    }

    if (options.confirmPhrase.trim() !== 'CONFIRM_RESTORE') {
      throw new BackupOperationError(
        'RESTORE_CONFIRMATION_REQUIRED',
        400,
        'Explicit confirmation phrase "CONFIRM_RESTORE" is required to restore a remote database backup.'
      );
    }

    const config = this.getRemoteStorageConfig();
    const provider = this.createProvider(false);
    const fileName = options.fileName ?? `${options.backupId}.sqlite`;
    const { artifactKey, manifestKey } = buildRemoteBackupKeys(
      config.prefix,
      options.backupId,
      fileName
    );

    const stagingRoot = path.resolve(this.deps.backupDir, REMOTE_RESTORE_STAGING_DIR);
    const stageId = `restore_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    const stageDir = path.resolve(stagingRoot, stageId);

    this.activeRemoteRestoreBackupId = options.backupId;
    try {
      fs.mkdirSync(stageDir, { recursive: true, mode: 0o700 });

      const manifestDl = await provider.downloadObject(manifestKey, {
        maxBytes: 1024 * 1024,
        signal: options.signal,
      });
      const manifest = JSON.parse(manifestDl.body.toString('utf8')) as BackupManifest;

      const artifactDl = await provider.downloadObject(artifactKey, {
        maxBytes: config.maxTransferBytes,
        signal: options.signal,
      });

      const stagedSqlitePath = resolveBackupPath(stageDir, fileName);
      const stagedManifestPath = resolveBackupPath(
        stageDir,
        `${options.backupId}.manifest.json`
      );
      fs.writeFileSync(stagedSqlitePath, artifactDl.body, { mode: 0o600 });
      fs.writeFileSync(stagedManifestPath, manifestDl.body, { mode: 0o600 });

      const diskSha256 = computeFileSha256(stagedSqlitePath);
      if (diskSha256 !== manifest.sha256) {
        throw new BackupOperationError(
          'REMOTE_SHA256_MISMATCH',
          400,
          'Downloaded remote backup SHA-256 mismatch; aborting restore before touching live database.'
        );
      }

      const verification = verifyDatabaseBackup(stagedSqlitePath, manifest.sha256, {
        vault: this.deps.vault,
        manifest,
      });
      if (!verification.valid) {
        throw new BackupOperationError(
          verification.errorCode ?? 'REMOTE_RESTORE_VERIFICATION_FAILED',
          400,
          verification.error ?? 'Downloaded remote backup failed integrity verification.'
        );
      }
      if (
        verification.secretVaultCompatibility &&
        !verification.secretVaultCompatibility.compatible
      ) {
        throw new BackupOperationError(
          verification.secretVaultCompatibility.errorCode ??
            'RESTORE_ENCRYPTION_KEY_MISMATCH',
          409,
          verification.secretVaultCompatibility.message
        );
      }

      // Place verified remote artifact cleanly inside backupDir so Stage 9A RestoreCoordinator
      // executes its full preflight + pre-restore snapshot + worker pause + atomic swap + rollback.
      const localTargetSqlite = resolveBackupPath(this.deps.backupDir, fileName);
      const localTargetManifest = resolveBackupPath(
        this.deps.backupDir,
        `${options.backupId}.manifest.json`
      );

      if (fs.existsSync(localTargetSqlite)) {
        const existingSha = computeFileSha256(localTargetSqlite);
        if (existingSha !== manifest.sha256) {
          throw new BackupOperationError(
            'LOCAL_CONFLICT_DURING_REMOTE_STAGE',
            409,
            `A different local file named "${fileName}" already exists in backup directory; refusing to overwrite.`
          );
        }
      } else {
        fs.mkdirSync(this.deps.backupDir, { recursive: true });
        const tmpSqlite = `${localTargetSqlite}.remote-stage.${process.pid}.tmp`;
        fs.copyFileSync(stagedSqlitePath, tmpSqlite);
        fs.renameSync(tmpSqlite, localTargetSqlite);
      }

      if (!fs.existsSync(localTargetManifest)) {
        writeFileAtomically(localTargetManifest, manifestDl.body.toString('utf8'));
      }

      const restoreCorrelationId =
        options.correlationId ?? `remote-rest-${Date.now()}`;
      // Delegate unconditionally to Stage 9A BackupRestoreCoordinator
      const result = await this.deps.restoreCoordinator.executeRestore({
        fileName,
        confirmPhrase: options.confirmPhrase,
        actorId: options.actorId,
        correlationId: restoreCorrelationId,
      });

      this.deps.auditLog.record({
        actorId: options.actorId,
        action: 'ops.backup_remote_restored',
        targetResource: `remote-backup:${options.backupId}`,
        outcome: 'success',
        correlationId: restoreCorrelationId,
        metadata: {
          restoreId: result.restoreId,
          artifactKey,
          fileName: result.fileName,
          preRestoreFileName: result.preRestoreFileName,
          schemaVersion: result.schemaVersion,
          sha256: result.sha256,
          externalConnectionsInitiated: false,
        },
      });

      return {
        ...result,
        source: 'remote',
        artifactKey,
      };
    } finally {
      this.activeRemoteRestoreBackupId = null;
      try {
        fs.rmSync(stageDir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup
      }
    }
  }
}
