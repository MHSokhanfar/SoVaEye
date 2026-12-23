import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { backup as sqliteBackup, DatabaseSync } from 'node:sqlite';
import {
  MIGRATIONS,
  OperationalDatabase,
  REQUIRED_TABLES,
} from './database';
import { redactSecretsInObject } from '../infrastructure/credentialManager';
import {
  ProviderSecretVault,
  type EncryptedSecretBlob,
} from '../ai/secretVault';
import {
  BACKUP_FORMAT_VERSION,
  BackupOperationError,
  SOVAEYE_APP_VERSION,
  SUPPORTED_BACKUP_FORMAT_VERSIONS,
  type BackupArtifactStatus,
  type BackupEncryptionSummary,
  type BackupEncryptionTableCounts,
  type BackupListEntry,
  type BackupManifest,
  type BackupStorageSummary,
  type BackupVerificationResult,
  type IamConsistencyCheck,
  type PostRestoreVerificationSummary,
  type RestorePreflightCheckItem,
  type RestorePreflightResult,
  type SecretVaultCompatibilityCheck,
} from './backupTypes';
import {
  removeBackupArtifactsConfined,
  writeFileAtomically,
} from './backupRetention';

export type {
  BackupArtifactStatus,
  BackupEncryptionSummary,
  BackupEncryptionTableCounts,
  BackupListEntry,
  BackupManifest,
  BackupStorageSummary,
  BackupVerificationResult,
  IamConsistencyCheck,
  PostRestoreVerificationSummary,
  RestorePreflightCheckItem,
  RestorePreflightResult,
  SecretVaultCompatibilityCheck,
};

export interface SanitizedConfigExport {
  exportedAt: string;
  schemaVersion: number;
  notice: string;
  excludedSecrets: readonly string[];
  connectionProfiles: Array<Record<string, unknown>>;
  credentialReferences: Array<Record<string, unknown>>;
  aiProviders: Array<Record<string, unknown>>;
  appSettings: Record<string, unknown>;
}

export const LATEST_SUPPORTED_SCHEMA_VERSION =
  MIGRATIONS[MIGRATIONS.length - 1]?.version ?? 12;

export const BACKUP_EXCLUDED_DATA = [
  'ephemeral_memory infrastructure credentials (cleared on restart by design)',
  'environment variable secret values (only non-secret env variable names are stored)',
  'raw bearer session tokens (only SHA-256 token digests are persisted)',
  'plaintext operator passcodes and IAM passwords (only salted scrypt password digests are persisted)',
  'SecretVault master encryption keys SOVAEYE_PROVIDER_SECRET_KEY / SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS (never stored in SQLite or manifests; required externally to decrypt stored integration/AI provider credentials)',
] as const;

export function computeFileSha256(filePath: string): string {
  const hash = crypto.createHash('sha256');
  const buf = fs.readFileSync(filePath);
  hash.update(buf);
  return hash.digest('hex');
}

/**
 * Resolves a filename strictly within backupDir to prevent directory traversal and symlink escape.
 */
export function resolveBackupPath(backupDir: string, fileName: string): string {
  if (typeof fileName !== 'string' || fileName.length === 0 || fileName.includes('\0')) {
    throw new BackupOperationError('INVALID_BACKUP_NAME', 400, 'Invalid backup file name.');
  }
  const cleanName = path.basename(fileName);
  if (
    !cleanName ||
    cleanName !== fileName ||
    cleanName === '.' ||
    cleanName === '..' ||
    !/^[a-zA-Z0-9._-]+$/.test(cleanName)
  ) {
    throw new BackupOperationError('INVALID_BACKUP_NAME', 400, 'Invalid backup file name.');
  }
  const resolvedDir = path.resolve(backupDir);
  const resolvedTarget = path.resolve(resolvedDir, cleanName);
  if (
    resolvedTarget !== resolvedDir &&
    !resolvedTarget.startsWith(resolvedDir + path.sep)
  ) {
    throw new BackupOperationError(
      'BACKUP_PATH_ESCAPE',
      400,
      'Backup target escapes backup directory.'
    );
  }

  // Symlink containment check if file already exists on disk
  if (fs.existsSync(resolvedTarget)) {
    const lstat = fs.lstatSync(resolvedTarget);
    if (lstat.isSymbolicLink()) {
      throw new BackupOperationError(
        'BACKUP_SYMLINK_REJECTED',
        400,
        'Symbolic links are not permitted inside the backup directory.'
      );
    }
    const realDir = fs.existsSync(resolvedDir) ? fs.realpathSync(resolvedDir) : resolvedDir;
    const realTarget = fs.realpathSync(resolvedTarget);
    if (realTarget !== realDir && !realTarget.startsWith(realDir + path.sep)) {
      throw new BackupOperationError(
        'BACKUP_PATH_ESCAPE',
        400,
        'Resolved backup target escapes confined backup directory.'
      );
    }
  }

  return resolvedTarget;
}

function getExistingTableNames(db: DatabaseSync): Set<string> {
  const tableRows = db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
    .all() as Array<{ name: string }>;
  return new Set(tableRows.map((r) => r.name));
}

function inspectEncryptionFromConnection(
  db: DatabaseSync,
  vault?: ProviderSecretVault
): {
  summary: BackupEncryptionSummary;
  compatibility: SecretVaultCompatibilityCheck;
} {
  const tables = getExistingTableNames(db);
  const fingerprints = new Set<string>();

  type EncryptedProbeRecord = {
    table: string;
    id: string;
    blob: EncryptedSecretBlob;
    aad: string;
  };
  const probes: EncryptedProbeRecord[] = [];

  let aiProvidersEncrypted = 0;
  let slackIntegrationsEncrypted = 0;
  let splunkHecIntegrationsEncrypted = 0;
  let splunkEsIntegrationsEncrypted = 0;

  if (tables.has('ai_providers')) {
    const rows = db
      .prepare(
        `SELECT id, provider_type, api_key_ciphertext, api_key_iv, api_key_auth_tag, api_key_fingerprint
         FROM ai_providers
         WHERE api_key_ciphertext IS NOT NULL AND api_key_ciphertext != ''`
      )
      .all() as Array<{
      id: string;
      provider_type: string;
      api_key_ciphertext: string;
      api_key_iv: string | null;
      api_key_auth_tag: string | null;
      api_key_fingerprint: string | null;
    }>;
    aiProvidersEncrypted = rows.length;
    for (const r of rows) {
      if (r.api_key_fingerprint) fingerprints.add(r.api_key_fingerprint);
      probes.push({
        table: 'ai_providers',
        id: r.id,
        aad: `sovaeye:ai_provider:v1:${r.id}:${r.provider_type}`,
        blob: {
          version: 1,
          algorithm: 'aes-256-gcm',
          keyFingerprint: r.api_key_fingerprint ?? '',
          ivHex: r.api_key_iv ?? '',
          authTagHex: r.api_key_auth_tag ?? '',
          ciphertextHex: r.api_key_ciphertext,
        },
      });
    }
  }

  if (tables.has('slack_integrations')) {
    const rows = db
      .prepare(
        `SELECT id, webhook_url_ciphertext, webhook_url_iv, webhook_url_auth_tag, webhook_url_key_fingerprint
         FROM slack_integrations
         WHERE webhook_url_ciphertext IS NOT NULL AND webhook_url_ciphertext != ''`
      )
      .all() as Array<{
      id: string;
      webhook_url_ciphertext: string;
      webhook_url_iv: string;
      webhook_url_auth_tag: string;
      webhook_url_key_fingerprint: string;
    }>;
    slackIntegrationsEncrypted = rows.length;
    for (const r of rows) {
      if (r.webhook_url_key_fingerprint) fingerprints.add(r.webhook_url_key_fingerprint);
      probes.push({
        table: 'slack_integrations',
        id: r.id,
        aad: `slack_integration:${r.id}:slack_incoming_webhook`,
        blob: {
          version: 1,
          algorithm: 'aes-256-gcm',
          keyFingerprint: r.webhook_url_key_fingerprint ?? '',
          ivHex: r.webhook_url_iv ?? '',
          authTagHex: r.webhook_url_auth_tag ?? '',
          ciphertextHex: r.webhook_url_ciphertext,
        },
      });
    }
  }

  if (tables.has('splunk_integrations')) {
    const rows = db
      .prepare(
        `SELECT id, hec_token_ciphertext, hec_token_iv, hec_token_auth_tag, hec_token_key_fingerprint
         FROM splunk_integrations
         WHERE hec_token_ciphertext IS NOT NULL AND hec_token_ciphertext != ''`
      )
      .all() as Array<{
      id: string;
      hec_token_ciphertext: string;
      hec_token_iv: string;
      hec_token_auth_tag: string;
      hec_token_key_fingerprint: string;
    }>;
    splunkHecIntegrationsEncrypted = rows.length;
    for (const r of rows) {
      if (r.hec_token_key_fingerprint) fingerprints.add(r.hec_token_key_fingerprint);
      probes.push({
        table: 'splunk_integrations',
        id: r.id,
        aad: `splunk_integration:${r.id}:hec_token`,
        blob: {
          version: 1,
          algorithm: 'aes-256-gcm',
          keyFingerprint: r.hec_token_key_fingerprint ?? '',
          ivHex: r.hec_token_iv ?? '',
          authTagHex: r.hec_token_auth_tag ?? '',
          ciphertextHex: r.hec_token_ciphertext,
        },
      });
    }
  }

  if (tables.has('splunk_es_integrations')) {
    const rows = db
      .prepare(
        `SELECT id, authentication_type, encrypted_credentials, credential_iv, credential_auth_tag, credential_key_fingerprint
         FROM splunk_es_integrations
         WHERE encrypted_credentials IS NOT NULL AND encrypted_credentials != ''`
      )
      .all() as Array<{
      id: string;
      authentication_type: string;
      encrypted_credentials: string;
      credential_iv: string;
      credential_auth_tag: string;
      credential_key_fingerprint: string;
    }>;
    splunkEsIntegrationsEncrypted = rows.length;
    for (const r of rows) {
      if (r.credential_key_fingerprint) fingerprints.add(r.credential_key_fingerprint);
      probes.push({
        table: 'splunk_es_integrations',
        id: r.id,
        aad: `splunk_es_integration:${r.id}:auth:${r.authentication_type}:v1`,
        blob: {
          version: 1,
          algorithm: 'aes-256-gcm',
          keyFingerprint: r.credential_key_fingerprint ?? '',
          ivHex: r.credential_iv ?? '',
          authTagHex: r.credential_auth_tag ?? '',
          ciphertextHex: r.encrypted_credentials,
        },
      });
    }
  }

  const totalEncryptedRecords =
    aiProvidersEncrypted +
    slackIntegrationsEncrypted +
    splunkHecIntegrationsEncrypted +
    splunkEsIntegrationsEncrypted;

  const encryptedRecordCounts: BackupEncryptionTableCounts = {
    aiProvidersEncrypted,
    slackIntegrationsEncrypted,
    splunkHecIntegrationsEncrypted,
    splunkEsIntegrationsEncrypted,
    totalEncryptedRecords,
  };

  const backupKeyFingerprints = [...fingerprints].sort();
  const requiresSecretVaultKey = totalEncryptedRecords > 0;

  const summary: BackupEncryptionSummary = {
    algorithm: 'aes-256-gcm',
    keySource: 'environment_variable',
    masterKeyIncluded: false,
    requiresSecretVaultKey,
    keyFingerprints: backupKeyFingerprints,
    encryptedRecordCounts,
    notice: requiresSecretVaultKey
      ? `Contains ${totalEncryptedRecords} AES-256-GCM encrypted credential record(s). Master key SOVAEYE_PROVIDER_SECRET_KEY is never stored in backups and must be supplied externally to restore or use encrypted integrations.`
      : 'No AES-256-GCM encrypted integration credentials are stored in this snapshot. Master encryption keys are never included in backups.',
  };

  const effectiveVault = vault ?? new ProviderSecretVault();
  const vaultStatus = effectiveVault.getStatus();

  if (!requiresSecretVaultKey) {
    return {
      summary,
      compatibility: {
        checked: true,
        compatible: true,
        requiresSecretVaultKey: false,
        vaultConfigured: vaultStatus.configured,
        vaultValid: vaultStatus.valid,
        activeKeyFingerprint: vaultStatus.keyFingerprint,
        previousKeyConfigured: vaultStatus.previousKeyConfigured,
        backupKeyFingerprints,
        encryptedRecordCounts,
        decryptedVerifiedCount: 0,
        usedPreviousKeyCount: 0,
        failedDecryptionCount: 0,
        errorCode: null,
        message: 'Snapshot contains no encrypted integration secrets; SecretVault key is not required to restore this snapshot.',
      },
    };
  }

  if (!vaultStatus.valid && !vaultStatus.previousKeyConfigured) {
    const errorCode = vaultStatus.configured
      ? 'SECRET_ENCRYPTION_KEY_INVALID'
      : 'SECRET_ENCRYPTION_KEY_MISSING';
    return {
      summary,
      compatibility: {
        checked: true,
        compatible: false,
        requiresSecretVaultKey: true,
        vaultConfigured: vaultStatus.configured,
        vaultValid: vaultStatus.valid,
        activeKeyFingerprint: vaultStatus.keyFingerprint,
        previousKeyConfigured: vaultStatus.previousKeyConfigured,
        backupKeyFingerprints,
        encryptedRecordCounts,
        decryptedVerifiedCount: 0,
        usedPreviousKeyCount: 0,
        failedDecryptionCount: totalEncryptedRecords,
        errorCode,
        message:
          vaultStatus.configured
            ? `SOVAEYE_PROVIDER_SECRET_KEY is invalid. Snapshot has ${totalEncryptedRecords} encrypted credential record(s) (key fingerprint(s): ${backupKeyFingerprints.join(', ') || 'unknown'}). Configure a valid 32-byte key before restoring.`
            : `SOVAEYE_PROVIDER_SECRET_KEY is not configured. Snapshot has ${totalEncryptedRecords} encrypted credential record(s) (key fingerprint(s): ${backupKeyFingerprints.join(', ') || 'unknown'}). Restore is blocked to prevent unreadable credentials.`,
      },
    };
  }

  let decryptedVerifiedCount = 0;
  let usedPreviousKeyCount = 0;
  let failedDecryptionCount = 0;

  for (const probe of probes) {
    try {
      // Authenticate & verify GCM tag in-memory only; immediately discard plaintext without logging/returning.
      const res = effectiveVault.decryptSecret(probe.blob, probe.aad);
      decryptedVerifiedCount += 1;
      if (res.usedPreviousKey) {
        usedPreviousKeyCount += 1;
      }
    } catch {
      failedDecryptionCount += 1;
    }
  }

  if (failedDecryptionCount > 0) {
    return {
      summary,
      compatibility: {
        checked: true,
        compatible: false,
        requiresSecretVaultKey: true,
        vaultConfigured: vaultStatus.configured,
        vaultValid: vaultStatus.valid,
        activeKeyFingerprint: vaultStatus.keyFingerprint,
        previousKeyConfigured: vaultStatus.previousKeyConfigured,
        backupKeyFingerprints,
        encryptedRecordCounts,
        decryptedVerifiedCount,
        usedPreviousKeyCount,
        failedDecryptionCount,
        errorCode: 'RESTORE_ENCRYPTION_KEY_MISMATCH',
        message: `SecretVault key mismatch: ${failedDecryptionCount} of ${totalEncryptedRecords} encrypted credential record(s) could not be authenticated with the active SOVAEYE_PROVIDER_SECRET_KEY (${vaultStatus.keyFingerprint ?? 'none'}). Backup key fingerprint(s): ${backupKeyFingerprints.join(', ') || 'unknown'}. Supply the original key via SOVAEYE_PROVIDER_SECRET_KEY or SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS.`,
      },
    };
  }

  return {
    summary,
    compatibility: {
      checked: true,
      compatible: true,
      requiresSecretVaultKey: true,
      vaultConfigured: vaultStatus.configured,
      vaultValid: vaultStatus.valid,
      activeKeyFingerprint: vaultStatus.keyFingerprint,
      previousKeyConfigured: vaultStatus.previousKeyConfigured,
      backupKeyFingerprints,
      encryptedRecordCounts,
      decryptedVerifiedCount,
      usedPreviousKeyCount,
      failedDecryptionCount: 0,
      errorCode: null,
      message:
        usedPreviousKeyCount > 0
          ? `Verified all ${decryptedVerifiedCount} encrypted credential record(s) (${usedPreviousKeyCount} decrypted via SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS; re-encrypt with current primary key after restore).`
          : `Verified all ${decryptedVerifiedCount} encrypted credential record(s) against active SecretVault key (${vaultStatus.keyFingerprint}).`,
    },
  };
}

export function inspectIamConsistencyFromConnection(
  db: DatabaseSync
): IamConsistencyCheck {
  const tables = getExistingTableNames(db);
  if (
    !tables.has('iam_users') ||
    !tables.has('iam_roles') ||
    !tables.has('iam_permissions') ||
    !tables.has('iam_user_roles') ||
    !tables.has('iam_bootstrap_state')
  ) {
    return {
      valid: false,
      bootstrapped: false,
      totalUsers: 0,
      activeSuperAdmins: 0,
      totalRoles: 0,
      totalPermissions: 0,
      message: 'IAM tables are missing from snapshot.',
    };
  }

  const bootstrapRow = db
    .prepare('SELECT is_bootstrapped FROM iam_bootstrap_state WHERE id = 1')
    .get() as { is_bootstrapped?: number } | undefined;
  const bootstrapped = Boolean(bootstrapRow?.is_bootstrapped);

  const totalUsers = Number(
    (
      db.prepare('SELECT COUNT(*) AS c FROM iam_users').get() as { c?: number }
    )?.c ?? 0
  );
  const totalRoles = Number(
    (
      db.prepare('SELECT COUNT(*) AS c FROM iam_roles').get() as { c?: number }
    )?.c ?? 0
  );
  const totalPermissions = Number(
    (
      db.prepare('SELECT COUNT(*) AS c FROM iam_permissions').get() as { c?: number }
    )?.c ?? 0
  );

  const activeSuperAdmins = Number(
    (
      db
        .prepare(
          `SELECT COUNT(DISTINCT u.id) AS c
           FROM iam_users u
           INNER JOIN iam_user_roles ur ON ur.user_id = u.id
           INNER JOIN iam_roles r ON r.id = ur.role_id
           WHERE u.status = 'active' AND r.slug = 'super_admin'`
        )
        .get() as { c?: number }
    )?.c ?? 0
  );

  if (bootstrapped && (totalRoles === 0 || totalPermissions === 0)) {
    return {
      valid: false,
      bootstrapped,
      totalUsers,
      activeSuperAdmins,
      totalRoles,
      totalPermissions,
      message: 'IAM role or permission catalog is empty in bootstrapped snapshot.',
    };
  }

  if (bootstrapped && activeSuperAdmins < 1) {
    return {
      valid: false,
      bootstrapped,
      totalUsers,
      activeSuperAdmins,
      totalRoles,
      totalPermissions,
      message:
        'Snapshot is marked bootstrapped but contains zero active Super Admin accounts; restoring would lock out administration.',
    };
  }

  if (!bootstrapped && totalUsers > 0 && (totalRoles === 0 || totalPermissions === 0)) {
    return {
      valid: false,
      bootstrapped,
      totalUsers,
      activeSuperAdmins,
      totalRoles,
      totalPermissions,
      message: 'Snapshot has IAM users without a valid role/permission catalog.',
    };
  }

  return {
    valid: true,
    bootstrapped,
    totalUsers,
    activeSuperAdmins,
    totalRoles,
    totalPermissions,
    message: bootstrapped
      ? `IAM consistent: ${totalUsers} user(s), ${activeSuperAdmins} active Super Admin(s), ${totalRoles} roles, ${totalPermissions} permissions.`
      : `IAM consistent (pre-bootstrap state): ${totalRoles} roles, ${totalPermissions} permissions.`,
  };
}

/**
 * Inspects SecretVault compatibility for a backup file on disk (read-only).
 */
export function inspectBackupSecretVaultCompatibility(
  backupPath: string,
  vault?: ProviderSecretVault
): {
  summary: BackupEncryptionSummary;
  compatibility: SecretVaultCompatibilityCheck;
} {
  let db: DatabaseSync | null = null;
  try {
    db = new DatabaseSync(backupPath, { readOnly: true });
    return inspectEncryptionFromConnection(db, vault);
  } finally {
    try {
      db?.close();
    } catch {
      // Ignore close error
    }
  }
}

/**
 * Creates a WAL-safe, atomic, consistent SQLite online backup using Node 22's native
 * `node:sqlite` backup API:
 * 1. Stages into `<backupId>.sqlite.tmp` so interrupted writes never appear as complete backups.
 * 2. Verifies SQLite `PRAGMA integrity_check`, required tables, schema version, and SHA-256.
 * 3. Atomically renames staged file to `<backupId>.sqlite`.
 * 4. Atomically writes `<backupId>.manifest.json` with format v2.0 metadata and encryption summary.
 */
export async function createDatabaseBackup(
  opDb: OperationalDatabase,
  backupDir: string,
  label = 'manual',
  options?: {
    vault?: ProviderSecretVault;
    simulateWriteError?: Error;
  }
): Promise<{ backupPath: string; manifestPath: string; manifest: BackupManifest }> {
  if (!opDb.isOpen()) {
    throw new BackupOperationError(
      'DATABASE_CLOSED',
      503,
      'Cannot create backup while database is closed.'
    );
  }

  const resolvedDir = path.resolve(backupDir);
  fs.mkdirSync(resolvedDir, { recursive: true, mode: 0o700 });

  const safeLabel = label.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 24) || 'manual';
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const randomSuffix = crypto.randomBytes(4).toString('hex');
  const backupId = `bkp-${stamp}-${safeLabel}-${randomSuffix}`;
  const fileName = `${backupId}.sqlite`;
  const stagingFileName = `${backupId}.sqlite.tmp`;
  const backupPath = resolveBackupPath(resolvedDir, fileName);
  const stagingPath = resolveBackupPath(resolvedDir, stagingFileName);
  const manifestPath = resolveBackupPath(resolvedDir, `${backupId}.manifest.json`);

  let pagesTransferred = 0;
  try {
    if (options?.simulateWriteError) {
      throw options.simulateWriteError;
    }

    // Best-effort PASSIVE WAL checkpoint before online snapshot to keep WAL bounded without blocking readers
    if (!opDb.isMemory) {
      try {
        opDb.getConnection().exec('PRAGMA wal_checkpoint(PASSIVE);');
      } catch {
        // Non-fatal: sqliteBackup still produces a WAL-consistent snapshot
      }
    }

    pagesTransferred = await sqliteBackup(opDb.getConnection(), stagingPath, {
      rate: 100,
    });

    const verification = verifyDatabaseBackup(stagingPath, undefined, {
      vault: options?.vault,
    });
    if (!verification.valid) {
      throw new BackupOperationError(
        'BACKUP_VERIFICATION_FAILED',
        500,
        `Backup integrity verification failed: ${verification.error ?? verification.integrityDetails.join('; ')}`
      );
    }

    // Atomically commit the verified snapshot from .sqlite.tmp -> .sqlite
    fs.renameSync(stagingPath, backupPath);

    const stat = fs.statSync(backupPath);
    let walMode = 'unknown';
    try {
      const modeRow = opDb
        .getConnection()
        .prepare('PRAGMA journal_mode;')
        .get() as { journal_mode?: string } | undefined;
      walMode = String(modeRow?.journal_mode ?? 'unknown');
    } catch {
      walMode = 'unknown';
    }

    const manifest: BackupManifest = {
      backupId,
      fileName,
      createdAt: new Date().toISOString(),
      formatVersion: BACKUP_FORMAT_VERSION,
      appVersion: SOVAEYE_APP_VERSION,
      status: 'complete',
      walMode,
      label: safeLabel,
      schemaVersion: verification.schemaVersion ?? opDb.getSchemaVersion(),
      sizeBytes: stat.size,
      pagesTransferred,
      sha256: verification.sha256,
      integrityCheck: 'ok',
      tableCounts: opDb.getTableCounts(),
      encryptionSummary: verification.encryptionSummary,
      excludedData: BACKUP_EXCLUDED_DATA,
    };

    writeFileAtomically(manifestPath, JSON.stringify(manifest, null, 2));
    for (const filePath of [backupPath, manifestPath]) {
      try {
        fs.chmodSync(filePath, 0o600);
      } catch {
        // Non-fatal on filesystems that do not support POSIX chmod
      }
    }

    return { backupPath, manifestPath, manifest };
  } catch (err) {
    // Clean up any partial staging file so it does not masquerade as a valid backup
    try {
      if (fs.existsSync(stagingPath)) {
        fs.unlinkSync(stagingPath);
      }
    } catch {
      // Ignore secondary cleanup error
    }
    if (err instanceof BackupOperationError) {
      throw err;
    }
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOSPC') {
      throw new BackupOperationError(
        'BACKUP_DISK_FULL',
        507,
        'Insufficient disk space to complete verified database backup.'
      );
    }
    if (code === 'EACCES' || code === 'EPERM' || code === 'EROFS') {
      throw new BackupOperationError(
        'BACKUP_PERMISSION_DENIED',
        500,
        'Backup directory is not writable due to filesystem permission or read-only storage error.'
      );
    }
    throw err;
  }
}

/**
 * Lists stored SQLite backup files (including detecting incomplete/partial `.sqlite.tmp` or
 * manifest-less files) within the confined backup directory, sorted newest first.
 */
export function listDatabaseBackups(
  backupDir: string,
  options?: {
    activeRestoreFileName?: string | null;
    includePartial?: boolean;
  }
): BackupListEntry[] {
  const resolvedDir = path.resolve(backupDir);
  if (!fs.existsSync(resolvedDir)) return [];

  const activeRestoreFileName = options?.activeRestoreFileName ?? null;
  const includePartial = options?.includePartial ?? true;

  const entries = fs.readdirSync(resolvedDir, { withFileTypes: true });
  const rawResults: BackupListEntry[] = [];

  for (const entry of entries) {
    if (entry.isSymbolicLink() || !entry.isFile()) continue;
    const isCompleteCandidate = entry.name.endsWith('.sqlite');
    const isPartialStaging = entry.name.endsWith('.sqlite.tmp');
    if (!isCompleteCandidate && !(includePartial && isPartialStaging)) continue;

    let backupPath: string;
    try {
      backupPath = resolveBackupPath(resolvedDir, entry.name);
    } catch {
      continue;
    }

    const stat = fs.statSync(backupPath);
    const backupId = entry.name.replace(/\.sqlite(?:\.tmp)?$/, '');
    const manifestName = `${backupId}.manifest.json`;
    let manifest: BackupManifest | null = null;
    if (isCompleteCandidate) {
      try {
        const manifestPath = resolveBackupPath(resolvedDir, manifestName);
        if (fs.existsSync(manifestPath)) {
          const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
          if (parsed && typeof parsed === 'object' && typeof parsed.sha256 === 'string') {
            manifest = parsed as BackupManifest;
          }
        }
      } catch {
        manifest = null;
      }
    }

    const status: BackupArtifactStatus =
      isPartialStaging || !manifest || manifest.status === 'partial'
        ? 'partial'
        : 'complete';

    const formatVersion = manifest
      ? (manifest.formatVersion ?? '1.0')
      : null;

    rawResults.push({
      backupId: manifest?.backupId ?? backupId,
      fileName: entry.name,
      createdAt: manifest?.createdAt ?? stat.mtime.toISOString(),
      formatVersion,
      appVersion: manifest?.appVersion ?? null,
      status,
      schemaVersion: manifest?.schemaVersion ?? null,
      sizeBytes: stat.size,
      sha256: manifest?.sha256 ?? null,
      hasManifest: manifest !== null,
      isLatestKnownGood: false,
      isRestoreLocked: activeRestoreFileName === entry.name,
      requiresSecretVaultKey: Boolean(manifest?.encryptionSummary?.requiresSecretVaultKey),
      encryptedRecordCount:
        manifest?.encryptionSummary?.encryptedRecordCounts?.totalEncryptedRecords ?? 0,
      manifest,
    });
  }

  rawResults.sort((a, b) => b.createdAt.localeCompare(a.createdAt));

  // Mark the single newest complete backup with valid manifest + SHA-256 as latestKnownGood
  const latestGoodIdx = rawResults.findIndex(
    (item) => item.status === 'complete' && item.hasManifest && Boolean(item.sha256)
  );
  if (latestGoodIdx >= 0) {
    rawResults[latestGoodIdx] = {
      ...rawResults[latestGoodIdx],
      isLatestKnownGood: true,
    };
  }

  return rawResults;
}

export function getBackupStorageSummary(
  backupDir: string,
  options?: { activeRestoreFileName?: string | null }
): BackupStorageSummary {
  const backups = listDatabaseBackups(backupDir, {
    activeRestoreFileName: options?.activeRestoreFileName,
    includePartial: true,
  });
  const complete = backups.filter((b) => b.status === 'complete');
  const partial = backups.filter((b) => b.status === 'partial');
  const latestGood = backups.find((b) => b.isLatestKnownGood) ?? null;
  const totalBytes = backups.reduce((sum, b) => sum + b.sizeBytes, 0);

  return {
    totalBackups: backups.length,
    completeBackups: complete.length,
    partialBackups: partial.length,
    totalBytes,
    latestKnownGoodBackupId: latestGood?.backupId ?? null,
    latestKnownGoodFileName: latestGood?.fileName ?? null,
    latestKnownGoodCreatedAt: latestGood?.createdAt ?? null,
    restoreInProgress: Boolean(options?.activeRestoreFileName),
    activeRestoreFileName: options?.activeRestoreFileName ?? null,
  };
}

/**
 * Verifies a SQLite backup file by checking SHA-256 (if expected), format version compatibility,
 * SQLite PRAGMA integrity_check, required schema tables, schema version compatibility,
 * IAM consistency, and SecretVault encryption compatibility.
 */
export function verifyDatabaseBackup(
  backupPath: string,
  expectedSha256?: string,
  options?: {
    vault?: ProviderSecretVault;
    manifest?: BackupManifest | null;
    maxSupportedSchemaVersion?: number;
  }
): BackupVerificationResult {
  const maxSchema = options?.maxSupportedSchemaVersion ?? LATEST_SUPPORTED_SCHEMA_VERSION;
  const manifestFormat = options?.manifest
    ? (options.manifest.formatVersion ?? '1.0')
    : null;

  if (backupPath.endsWith('.tmp') && !options?.manifest && expectedSha256) {
    // Only reject .tmp if caller explicitly treated it as a restore target with expectedSha256
    return {
      valid: false,
      sha256: '',
      schemaVersion: null,
      formatVersion: manifestFormat,
      status: 'partial',
      schemaCompatible: false,
      missingTables: [],
      integrityDetails: [],
      errorCode: 'BACKUP_INCOMPLETE_PARTIAL',
      error: 'Backup file is an incomplete staging artifact (.tmp) and cannot be restored.',
    };
  }

  if (!fs.existsSync(backupPath)) {
    return {
      valid: false,
      sha256: '',
      schemaVersion: null,
      formatVersion: manifestFormat,
      status: 'partial',
      schemaCompatible: false,
      missingTables: [...REQUIRED_TABLES],
      integrityDetails: [],
      errorCode: 'BACKUP_NOT_FOUND',
      error: 'Backup file does not exist.',
    };
  }

  try {
    const lstat = fs.lstatSync(backupPath);
    if (lstat.isSymbolicLink()) {
      return {
        valid: false,
        sha256: '',
        schemaVersion: null,
        formatVersion: manifestFormat,
        status: 'partial',
        schemaCompatible: false,
        missingTables: [],
        integrityDetails: [],
        errorCode: 'BACKUP_SYMLINK_REJECTED',
        error: 'Refusing to verify symbolic link backup target.',
      };
    }
  } catch (err) {
    return {
      valid: false,
      sha256: '',
      schemaVersion: null,
      formatVersion: manifestFormat,
      status: 'partial',
      schemaCompatible: false,
      missingTables: [],
      integrityDetails: [],
      errorCode: 'BACKUP_IO_ERROR',
      error: err instanceof Error ? err.message : String(err),
    };
  }

  if (
    manifestFormat !== null &&
    !SUPPORTED_BACKUP_FORMAT_VERSIONS.includes(manifestFormat)
  ) {
    return {
      valid: false,
      sha256: '',
      schemaVersion: null,
      formatVersion: manifestFormat,
      status: 'partial',
      schemaCompatible: false,
      missingTables: [],
      integrityDetails: [],
      errorCode: 'UNSUPPORTED_BACKUP_FORMAT',
      error: `Unsupported backup format version "${manifestFormat}". Supported versions: ${SUPPORTED_BACKUP_FORMAT_VERSIONS.join(', ')}.`,
    };
  }

  const sha256 = computeFileSha256(backupPath);
  if (expectedSha256 && sha256 !== expectedSha256) {
    return {
      valid: false,
      sha256,
      schemaVersion: null,
      formatVersion: manifestFormat,
      status: 'partial',
      schemaCompatible: false,
      missingTables: [],
      integrityDetails: [],
      errorCode: 'BACKUP_CHECKSUM_MISMATCH',
      error: 'Backup SHA-256 checksum mismatch.',
    };
  }

  let db: DatabaseSync | null = null;
  try {
    db = new DatabaseSync(backupPath, { readOnly: true });
    const rows = db.prepare('PRAGMA integrity_check;').all() as Array<{
      integrity_check?: string;
    }>;
    const integrityDetails = rows
      .map((r) => String(r.integrity_check ?? ''))
      .filter(Boolean);
    const integrityOk =
      integrityDetails.length === 1 && integrityDetails[0] === 'ok';

    const existingTables = getExistingTableNames(db);
    const missingTables = REQUIRED_TABLES.filter((t) => !existingTables.has(t));

    let schemaVersion: number | null = null;
    if (existingTables.has('schema_migrations')) {
      const versionRow = db
        .prepare('SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations')
        .get() as { version?: number };
      schemaVersion = Number(versionRow?.version ?? 0);
    }

    const schemaCompatible =
      schemaVersion !== null && schemaVersion >= 1 && schemaVersion <= maxSchema;

    const { summary: encryptionSummary, compatibility: secretVaultCompatibility } =
      inspectEncryptionFromConnection(db, options?.vault);

    const iamConsistency = inspectIamConsistencyFromConnection(db);

    const valid = integrityOk && missingTables.length === 0 && schemaCompatible;
    let errorCode: string | undefined;
    let error: string | undefined;
    if (!integrityOk) {
      errorCode = 'SQLITE_INTEGRITY_FAILED';
      error = `PRAGMA integrity_check failed: ${integrityDetails.join('; ')}`;
    } else if (missingTables.length > 0) {
      errorCode = 'MISSING_REQUIRED_TABLES';
      error = `Missing required tables: ${missingTables.join(', ')}`;
    } else if (schemaVersion === null || schemaVersion < 1) {
      errorCode = 'INVALID_SCHEMA_VERSION';
      error = 'Invalid or uninitialized schema version.';
    } else if (schemaVersion > maxSchema) {
      errorCode = 'INCOMPATIBLE_SCHEMA_VERSION';
      error = `Backup schema version v${schemaVersion} is newer than this SoVaEye runtime (max supported v${maxSchema}). Upgrade SoVaEye before restoring.`;
    }

    return {
      valid,
      sha256,
      schemaVersion,
      formatVersion: manifestFormat,
      status: valid ? 'complete' : 'partial',
      schemaCompatible,
      missingTables,
      integrityDetails,
      encryptionSummary,
      secretVaultCompatibility,
      iamConsistency,
      errorCode,
      error,
    };
  } catch (err) {
    return {
      valid: false,
      sha256,
      schemaVersion: null,
      formatVersion: manifestFormat,
      status: 'partial',
      schemaCompatible: false,
      missingTables: [...REQUIRED_TABLES],
      integrityDetails: [],
      errorCode: 'SQLITE_OPEN_OR_CORRUPT',
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    try {
      db?.close();
    } catch {
      // Ignore close error
    }
  }
}

/**
 * Runs complete, non-destructive pre-restore validation checks and returns structured results
 * without modifying the live database or initiating any external connections.
 */
export function preflightBackupRestore(options: {
  backupDir: string;
  fileName: string;
  currentDb: OperationalDatabase;
  vault?: ProviderSecretVault;
  activeJobsCount?: number;
  activeRestoreFileName?: string | null;
}): RestorePreflightResult {
  const {
    backupDir,
    fileName,
    currentDb,
    vault,
    activeJobsCount = 0,
    activeRestoreFileName = null,
  } = options;

  const checkedAt = new Date().toISOString();
  const checks: RestorePreflightCheckItem[] = [];
  const blockers: string[] = [];
  const warnings: string[] = [];
  const currentSchemaVersion = currentDb.isOpen() ? currentDb.getSchemaVersion() : null;

  const pushCheck = (item: RestorePreflightCheckItem) => {
    checks.push(item);
    if (item.status === 'fail') blockers.push(item.message);
    if (item.status === 'warn') warnings.push(item.message);
  };

  // 1. Runtime & concurrency preconditions
  if (currentDb.isMemory) {
    pushCheck({
      id: 'runtime_storage',
      label: 'Persistent Database Target',
      status: 'fail',
      code: 'RESTORE_UNSUPPORTED_IN_MEMORY',
      message: 'Restore is unsupported when running with an in-memory SQLite database.',
    });
  } else {
    pushCheck({
      id: 'runtime_storage',
      label: 'Persistent Database Target',
      status: 'pass',
      message: 'Live SQLite database is file-backed and eligible for atomic replacement.',
    });
  }

  if (activeRestoreFileName) {
    pushCheck({
      id: 'restore_lock',
      label: 'Single-Flight Restore Lock',
      status: 'fail',
      code: 'RESTORE_ALREADY_IN_PROGRESS',
      message: `Another restore is currently in progress (${activeRestoreFileName}).`,
    });
  } else {
    pushCheck({
      id: 'restore_lock',
      label: 'Single-Flight Restore Lock',
      status: 'pass',
      message: 'No concurrent restore is currently active.',
    });
  }

  if (activeJobsCount > 0) {
    pushCheck({
      id: 'active_workloads',
      label: 'Active Workloads Idle',
      status: 'fail',
      code: 'RESTORE_BLOCKED_ACTIVE_JOBS',
      message: `${activeJobsCount} active assessment or simulation job(s) running. Wait or cancel active runs before restoring.`,
    });
  } else {
    pushCheck({
      id: 'active_workloads',
      label: 'Active Workloads Idle',
      status: 'pass',
      message: 'Zero active assessments or simulations running.',
    });
  }

  // 2. Confined path & partial artifact detection
  let backupPath: string;
  try {
    backupPath = resolveBackupPath(backupDir, fileName);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid backup file name.';
    pushCheck({
      id: 'path_confinement',
      label: 'Path Confinement & Artifact Safety',
      status: 'fail',
      code: err instanceof BackupOperationError ? err.code : 'INVALID_BACKUP_NAME',
      message: msg,
    });
    return {
      ready: false,
      fileName,
      backupId: fileName.replace(/\.sqlite(?:\.tmp)?$/, ''),
      checkedAt,
      sha256: null,
      formatVersion: null,
      schemaVersion: null,
      currentSchemaVersion,
      checks,
      secretVaultCompatibility: null,
      iamConsistency: null,
      blockers,
      warnings,
    };
  }

  if (fileName.endsWith('.tmp')) {
    pushCheck({
      id: 'path_confinement',
      label: 'Path Confinement & Artifact Safety',
      status: 'fail',
      code: 'BACKUP_INCOMPLETE_PARTIAL',
      message: 'Target file is a partial staging artifact (.tmp) from an interrupted backup.',
    });
    return {
      ready: false,
      fileName,
      backupId: fileName.replace(/\.sqlite\.tmp$/, ''),
      checkedAt,
      sha256: null,
      formatVersion: null,
      schemaVersion: null,
      currentSchemaVersion,
      checks,
      secretVaultCompatibility: null,
      iamConsistency: null,
      blockers,
      warnings,
    };
  }

  pushCheck({
    id: 'path_confinement',
    label: 'Path Confinement & Artifact Safety',
    status: 'pass',
    message: 'Backup path is confined to backup directory and is not a symlink.',
  });

  // 3. Manifest & format version validation
  const backupId = fileName.replace(/\.sqlite$/, '');
  const manifestFileName = `${backupId}.manifest.json`;
  let manifest: BackupManifest | null = null;
  let manifestParseError: string | null = null;
  try {
    const manifestPath = resolveBackupPath(backupDir, manifestFileName);
    if (fs.existsSync(manifestPath)) {
      const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      if (parsed && typeof parsed === 'object' && typeof parsed.sha256 === 'string') {
        manifest = parsed as BackupManifest;
      } else {
        manifestParseError = 'Companion manifest is missing required fields (sha256).';
      }
    }
  } catch (err) {
    manifestParseError = err instanceof Error ? err.message : 'Failed to parse backup manifest.';
  }

  if (!manifest) {
    pushCheck({
      id: 'manifest_validation',
      label: 'Manifest & Format Compatibility',
      status: 'fail',
      code: 'MANIFEST_MISSING_OR_INVALID',
      message:
        manifestParseError ??
        'Companion manifest file is missing; unverified or partial backup cannot be restored automatically.',
    });
  } else {
    const fmt = manifest.formatVersion ?? '1.0';
    if (!SUPPORTED_BACKUP_FORMAT_VERSIONS.includes(fmt)) {
      pushCheck({
        id: 'manifest_validation',
        label: 'Manifest & Format Compatibility',
        status: 'fail',
        code: 'UNSUPPORTED_BACKUP_FORMAT',
        message: `Unsupported backup format version "${fmt}". Supported versions: ${SUPPORTED_BACKUP_FORMAT_VERSIONS.join(', ')}.`,
      });
    } else if (manifest.status === 'partial') {
      pushCheck({
        id: 'manifest_validation',
        label: 'Manifest & Format Compatibility',
        status: 'fail',
        code: 'BACKUP_INCOMPLETE_PARTIAL',
        message: 'Manifest marks this backup as partial/incomplete.',
      });
    } else {
      pushCheck({
        id: 'manifest_validation',
        label: 'Manifest & Format Compatibility',
        status: 'pass',
        message: `Manifest verified (format v${fmt}, app ${manifest.appVersion ?? 'legacy'}).`,
      });
    }
  }

  // 4. SHA-256, SQLite integrity, schema, IAM, and SecretVault verification
  const verification = verifyDatabaseBackup(backupPath, manifest?.sha256, {
    vault,
    manifest,
  });

  if (verification.errorCode === 'BACKUP_CHECKSUM_MISMATCH') {
    pushCheck({
      id: 'sha256_checksum',
      label: 'SHA-256 Integrity Checksum',
      status: 'fail',
      code: 'BACKUP_CHECKSUM_MISMATCH',
      message: 'Backup SHA-256 checksum does not match manifest digest (file tampered or corrupted).',
    });
  } else if (manifest?.sha256 && verification.sha256 === manifest.sha256) {
    pushCheck({
      id: 'sha256_checksum',
      label: 'SHA-256 Integrity Checksum',
      status: 'pass',
      message: `SHA-256 verified (${verification.sha256.slice(0, 16)}…).`,
    });
  } else if (!manifest) {
    pushCheck({
      id: 'sha256_checksum',
      label: 'SHA-256 Integrity Checksum',
      status: 'fail',
      code: 'MANIFEST_MISSING_OR_INVALID',
      message: 'Cannot verify SHA-256 checksum without a valid manifest digest.',
    });
  }

  if (verification.valid) {
    pushCheck({
      id: 'sqlite_integrity',
      label: 'SQLite Structure & Schema Compatibility',
      status: 'pass',
      message: `PRAGMA integrity_check passed; schema v${verification.schemaVersion} is compatible with runtime (max v${LATEST_SUPPORTED_SCHEMA_VERSION}).`,
    });
  } else if (
    verification.errorCode !== 'BACKUP_CHECKSUM_MISMATCH' &&
    verification.errorCode !== 'UNSUPPORTED_BACKUP_FORMAT'
  ) {
    pushCheck({
      id: 'sqlite_integrity',
      label: 'SQLite Structure & Schema Compatibility',
      status: 'fail',
      code: verification.errorCode ?? 'SQLITE_INTEGRITY_FAILED',
      message: verification.error ?? 'SQLite structure or schema compatibility verification failed.',
    });
  }

  // 5. IAM consistency
  if (verification.iamConsistency) {
    pushCheck({
      id: 'iam_consistency',
      label: 'IAM & Super Admin Consistency',
      status: verification.iamConsistency.valid ? 'pass' : 'fail',
      code: verification.iamConsistency.valid ? undefined : 'IAM_INCONSISTENT_SNAPSHOT',
      message: verification.iamConsistency.message,
    });
  }

  // 6. SecretVault encryption key compatibility
  if (verification.secretVaultCompatibility) {
    const sv = verification.secretVaultCompatibility;
    pushCheck({
      id: 'secret_vault_compatibility',
      label: 'SecretVault Encryption Compatibility',
      status: sv.compatible ? (sv.usedPreviousKeyCount > 0 ? 'warn' : 'pass') : 'fail',
      code: sv.errorCode ?? undefined,
      message: sv.message,
    });
  }

  return {
    ready: blockers.length === 0,
    fileName,
    backupId: manifest?.backupId ?? backupId,
    checkedAt,
    sha256: verification.sha256 || null,
    formatVersion: verification.formatVersion,
    schemaVersion: verification.schemaVersion,
    currentSchemaVersion,
    checks,
    secretVaultCompatibility: verification.secretVaultCompatibility ?? null,
    iamConsistency: verification.iamConsistency ?? null,
    blockers,
    warnings,
  };
}

/**
 * Verifies the live reopened database post-restore without initiating any external network connections.
 */
export function verifyPostRestoreDatabase(
  opDb: OperationalDatabase,
  vault?: ProviderSecretVault
): PostRestoreVerificationSummary {
  const integrity = opDb.runIntegrityCheck();
  const schemaVersion = opDb.getSchemaVersion();
  const conn = opDb.getConnection();
  const iamConsistency = inspectIamConsistencyFromConnection(conn);
  const { compatibility: secretVaultCompatibility } =
    inspectEncryptionFromConnection(conn, vault);
  const counts = opDb.getTableCounts();

  let pendingWebhookDeliveries = 0;
  try {
    const row = conn
      .prepare(
        "SELECT COUNT(*) AS c FROM webhook_deliveries WHERE status IN ('pending', 'retrying', 'delivering')"
      )
      .get() as { c?: number } | undefined;
    pendingWebhookDeliveries = Number(row?.c ?? 0);
  } catch {
    pendingWebhookDeliveries = 0;
  }

  return {
    integrityOk: integrity.ok,
    schemaVersion,
    iamConsistency,
    secretVaultCompatibility,
    integrationCounts: {
      aiProviders: counts.ai_providers,
      slackIntegrations: counts.slack_integrations,
      splunkHecIntegrations: counts.splunk_integrations,
      splunkEsIntegrations: counts.splunk_es_integrations,
      connectionProfiles: counts.connection_profiles,
      pendingWebhookDeliveries,
    },
    externalConnectionsInitiated: false,
  };
}

/**
 * Restores a verified SQLite backup onto targetDbPath atomically:
 * 1. Verifies backup integrity, schema compatibility, optional SHA-256, and optional SecretVault compatibility.
 * 2. Preserves an atomic rollback copy of any existing target DB (including checkpointed state).
 * 3. Stages the backup into a same-directory temporary file, removes stale `-wal`/`-shm` sidecars,
 *    and atomically replaces `targetDbPath` via `fs.renameSync`.
 * 4. Opens and validates the restored database (integrity, schema, IAM, SecretVault), rolling back
 *    atomically to the previous database state on ANY error.
 *
 * Caller MUST close any active OperationalDatabase handles on targetDbPath prior to calling.
 */
export function restoreDatabaseBackup(
  backupPath: string,
  targetDbPath: string,
  expectedSha256?: string,
  options?: {
    vault?: ProviderSecretVault;
    manifest?: BackupManifest | null;
    enforceSecretVaultCompatibility?: boolean;
    /** Test-only fault injection hook executed after swapping file and before finalizing commit */
    onBeforeCommitTestHook?: () => void;
  }
): {
  restored: boolean;
  schemaVersion: number;
  sha256: string;
  postRestoreSummary: PostRestoreVerificationSummary;
} {
  const verification = verifyDatabaseBackup(backupPath, expectedSha256, {
    vault: options?.vault,
    manifest: options?.manifest,
  });
  if (!verification.valid) {
    throw new BackupOperationError(
      verification.errorCode ?? 'BACKUP_INVALID',
      400,
      `Refusing to restore invalid backup: ${verification.error ?? 'verification failed'}`
    );
  }

  if (
    options?.enforceSecretVaultCompatibility &&
    verification.secretVaultCompatibility &&
    !verification.secretVaultCompatibility.compatible
  ) {
    throw new BackupOperationError(
      verification.secretVaultCompatibility.errorCode ?? 'RESTORE_ENCRYPTION_KEY_MISMATCH',
      409,
      verification.secretVaultCompatibility.message
    );
  }

  if (verification.iamConsistency && !verification.iamConsistency.valid) {
    throw new BackupOperationError(
      'IAM_INCONSISTENT_SNAPSHOT',
      409,
      verification.iamConsistency.message
    );
  }

  const resolvedTarget = path.resolve(targetDbPath);
  fs.mkdirSync(path.dirname(resolvedTarget), { recursive: true, mode: 0o700 });

  const nonce = `${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
  const rollbackPath = `${resolvedTarget}.pre-restore.${nonce}.bak`;
  const stagedTargetPath = `${resolvedTarget}.restore-stage.${nonce}.tmp`;
  const hadExistingTarget = fs.existsSync(resolvedTarget);

  const tryChmod600 = (filePath: string): void => {
    try {
      fs.chmodSync(filePath, 0o600);
    } catch {
      // Non-fatal on filesystems that do not support POSIX chmod
    }
  };

  if (hadExistingTarget) {
    fs.copyFileSync(resolvedTarget, rollbackPath);
    tryChmod600(rollbackPath);
  }

  const removeSidecars = (basePath: string): void => {
    for (const suffix of ['-wal', '-shm']) {
      const sidecar = `${basePath}${suffix}`;
      if (fs.existsSync(sidecar)) {
        fs.unlinkSync(sidecar);
      }
    }
  };

  try {
    // Stage copy first, then atomically rename over targetDbPath after cleaning sidecars
    fs.copyFileSync(backupPath, stagedTargetPath);
    tryChmod600(stagedTargetPath);
    removeSidecars(resolvedTarget);
    fs.renameSync(stagedTargetPath, resolvedTarget);
    tryChmod600(resolvedTarget);

    if (options?.onBeforeCommitTestHook) {
      options.onBeforeCommitTestHook();
    }

    // Open and validate the restored database before committing
    const probe = new OperationalDatabase({ dbPath: resolvedTarget });
    let postRestoreSummary: PostRestoreVerificationSummary;
    try {
      postRestoreSummary = verifyPostRestoreDatabase(probe, options?.vault);
    } finally {
      probe.close();
    }

    if (!postRestoreSummary.integrityOk) {
      throw new BackupOperationError(
        'POST_RESTORE_INTEGRITY_FAILED',
        500,
        'Restored database failed post-restore integrity check.'
      );
    }
    if (!postRestoreSummary.iamConsistency.valid) {
      throw new BackupOperationError(
        'POST_RESTORE_IAM_INCONSISTENT',
        500,
        postRestoreSummary.iamConsistency.message
      );
    }
    if (
      options?.enforceSecretVaultCompatibility &&
      !postRestoreSummary.secretVaultCompatibility.compatible
    ) {
      throw new BackupOperationError(
        postRestoreSummary.secretVaultCompatibility.errorCode ?? 'POST_RESTORE_SECRET_MISMATCH',
        500,
        postRestoreSummary.secretVaultCompatibility.message
      );
    }

    if (hadExistingTarget && fs.existsSync(rollbackPath)) {
      fs.unlinkSync(rollbackPath);
    }

    return {
      restored: true,
      schemaVersion: postRestoreSummary.schemaVersion,
      sha256: verification.sha256,
      postRestoreSummary,
    };
  } catch (err) {
    // Roll back atomically to previous database state on ANY restore failure
    try {
      if (fs.existsSync(stagedTargetPath)) {
        fs.unlinkSync(stagedTargetPath);
      }
      removeSidecars(resolvedTarget);
      if (hadExistingTarget && fs.existsSync(rollbackPath)) {
        fs.renameSync(rollbackPath, resolvedTarget);
      }
    } catch {
      // Preserve original error
    }
    throw err;
  }
}

/**
 * Safely deletes a backup file and its companion manifest from backupDir,
 * blocking deletion of the latest known-good backup or any active restore target.
 */
export function deleteDatabaseBackup(options: {
  backupDir: string;
  fileName: string;
  activeRestoreFileName?: string | null;
  allowDeleteLatestKnownGood?: boolean;
}): {
  deleted: boolean;
  fileName: string;
  freedBytes: number;
  deletedManifest: boolean;
} {
  const {
    backupDir,
    fileName,
    activeRestoreFileName = null,
    allowDeleteLatestKnownGood = false,
  } = options;

  const targetPath = resolveBackupPath(backupDir, fileName);
  if (!fs.existsSync(targetPath)) {
    throw new BackupOperationError(
      'BACKUP_NOT_FOUND',
      404,
      `Backup file "${fileName}" does not exist.`
    );
  }

  if (activeRestoreFileName && activeRestoreFileName === fileName) {
    throw new BackupOperationError(
      'BACKUP_LOCKED_BY_RESTORE',
      409,
      `Cannot delete "${fileName}" because it is currently locked by an active restore operation.`
    );
  }

  const backups = listDatabaseBackups(backupDir, {
    activeRestoreFileName,
    includePartial: true,
  });
  const entry = backups.find((b) => b.fileName === fileName);
  if (entry?.isLatestKnownGood && !allowDeleteLatestKnownGood) {
    throw new BackupOperationError(
      'BACKUP_PROTECTED_LATEST_GOOD',
      409,
      `Cannot delete "${fileName}" because it is the latest known-good verified backup. Create a newer verified backup first.`
    );
  }

  const removed = removeBackupArtifactsConfined(backupDir, fileName, resolveBackupPath);
  return {
    deleted: removed.deletedSqlite,
    fileName,
    freedBytes: removed.freedBytes,
    deletedManifest: removed.deletedManifest,
  };
}

/**
 * Exports non-secret configuration (connection profiles, environment-variable credential
 * metadata references, and application settings) with deep secret redaction applied.
 */
export function exportSanitizedConfiguration(
  opDb: OperationalDatabase
): SanitizedConfigExport {
  const db = opDb.getConnection();

  const profileRows = db
    .prepare(
      'SELECT json_payload FROM connection_profiles ORDER BY created_at ASC'
    )
    .all() as Array<{ json_payload: string }>;
  const connectionProfiles = profileRows.map((row) => {
    try {
      return redactSecretsInObject(JSON.parse(row.json_payload)) as Record<string, unknown>;
    } catch {
      return {};
    }
  });

  const credRows = db
    .prepare(
      `SELECT id, label, category, storage_backend, env_var_name, header_name, username,
              allowed_platforms_json, created_at, updated_at, rotated_at
       FROM credential_references
       ORDER BY created_at ASC`
    )
    .all() as Array<Record<string, unknown>>;

  const credentialReferences = credRows.map((row) =>
    redactSecretsInObject({
      id: row.id,
      label: row.label,
      category: row.category,
      storageBackend: row.storage_backend,
      envVarName: row.env_var_name ?? undefined,
      headerName: row.header_name ?? undefined,
      username: row.username ?? undefined,
      allowedPlatforms: (() => {
        try {
          return JSON.parse(String(row.allowed_platforms_json ?? '[]'));
        } catch {
          return [];
        }
      })(),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      rotatedAt: row.rotated_at ?? undefined,
    }) as Record<string, unknown>
  );

  let aiProviders: Array<Record<string, unknown>> = [];
  try {
    const providerRows = db
      .prepare(
        `SELECT id, name, provider_type, base_url, model, custom_model_id,
                timeout_ms, max_output_tokens, enabled, is_default,
                api_key_masked_hint, health_status, last_tested_at, last_success_at,
                created_at, updated_at
         FROM ai_providers
         ORDER BY created_at ASC`
      )
      .all() as Array<Record<string, unknown>>;
    aiProviders = providerRows.map((row) =>
      redactSecretsInObject({
        id: row.id,
        name: row.name,
        providerType: row.provider_type,
        baseUrl: row.base_url,
        model: row.model,
        customModelId: row.custom_model_id ?? undefined,
        timeoutMs: row.timeout_ms,
        maxOutputTokens: row.max_output_tokens,
        enabled: Boolean(row.enabled),
        isDefault: Boolean(row.is_default),
        hasApiKey: Boolean(row.api_key_masked_hint),
        healthStatus: row.health_status,
        lastTestedAt: row.last_tested_at ?? undefined,
        lastSuccessAt: row.last_success_at ?? undefined,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
      }) as Record<string, unknown>
    );
  } catch {
    aiProviders = [];
  }

  const appSettings = redactSecretsInObject(opDb.listSettings()) as Record<string, unknown>;

  return {
    exportedAt: new Date().toISOString(),
    schemaVersion: opDb.getSchemaVersion(),
    notice:
      'Sanitized configuration export. Contains metadata and environment-variable references only; zero plaintext secrets, encrypted API keys, ephemeral credentials, or session tokens.',
    excludedSecrets: BACKUP_EXCLUDED_DATA,
    connectionProfiles,
    credentialReferences,
    aiProviders,
    appSettings,
  };
}
