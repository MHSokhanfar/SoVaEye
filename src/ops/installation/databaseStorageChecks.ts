import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { OperationalDatabase } from '../database';
import type {
  ConfigValidationIssue,
  DatabaseStorageReadiness,
  DirectoryCheckResult,
  InstallationComponentState,
} from './types';

export const MIN_BLOCKING_DISK_BYTES = 100 * 1024 * 1024; // 100 MiB
export const MIN_WARNING_DISK_BYTES = 512 * 1024 * 1024; // 512 MiB

export interface StorageCheckFsAdapter {
  existsSync(targetPath: string): boolean;
  statSync(targetPath: string): { size: number; isDirectory(): boolean };
  accessSync(targetPath: string, mode: number): void;
  statfsSync?: (targetPath: string) => { bsize: number; bavail: number; blocks: number };
}

const DEFAULT_FS_ADAPTER: StorageCheckFsAdapter = {
  existsSync: (p) => fs.existsSync(p),
  statSync: (p) => fs.statSync(p),
  accessSync: (p, m) => fs.accessSync(p, m),
  statfsSync: typeof fs.statfsSync === 'function' ? (p) => fs.statfsSync(p) : undefined,
};

export interface DatabaseStorageCheckOptions {
  readonly db: OperationalDatabase;
  readonly dbPath: string;
  readonly backupDir: string;
  readonly isProduction: boolean;
  readonly tempDir?: string;
  readonly fsAdapter?: StorageCheckFsAdapter;
  readonly nowIso?: string;
}

function checkDirectoryAccess(
  id: string,
  label: string,
  targetDir: string,
  fsAdapter: StorageCheckFsAdapter,
  options: { optionalIfParentWritable?: boolean } = {}
): DirectoryCheckResult {
  const normalized = path.resolve(targetDir);
  if (!fsAdapter.existsSync(normalized)) {
    if (options.optionalIfParentWritable) {
      const parent = path.dirname(normalized);
      let parentWritable = false;
      if (fsAdapter.existsSync(parent)) {
        try {
          fsAdapter.accessSync(parent, fs.constants.R_OK | fs.constants.W_OK);
          parentWritable = true;
        } catch {
          parentWritable = false;
        }
      }
      if (parentWritable) {
        return {
          id,
          label,
          path: normalized,
          exists: false,
          readable: true,
          writable: true,
          state: 'ready',
          message: 'Staging directory is created on demand inside writable backup parent directory.',
        };
      }
    }
    return {
      id,
      label,
      path: normalized,
      exists: false,
      readable: false,
      writable: false,
      state: 'unavailable',
      message: 'Directory does not exist.',
    };
  }

  let isDir = false;
  try {
    isDir = fsAdapter.statSync(normalized).isDirectory();
  } catch {
    return {
      id,
      label,
      path: normalized,
      exists: true,
      readable: false,
      writable: false,
      state: 'unavailable',
      message: 'Path exists but cannot be inspected.',
    };
  }

  if (!isDir) {
    return {
      id,
      label,
      path: normalized,
      exists: true,
      readable: false,
      writable: false,
      state: 'misconfigured',
      message: 'Configured path is a file rather than a directory.',
    };
  }

  let readable = false;
  let writable = false;
  try {
    fsAdapter.accessSync(normalized, fs.constants.R_OK);
    readable = true;
  } catch {
    readable = false;
  }
  try {
    fsAdapter.accessSync(normalized, fs.constants.W_OK);
    writable = true;
  } catch {
    writable = false;
  }

  if (!readable || !writable) {
    return {
      id,
      label,
      path: normalized,
      exists: true,
      readable,
      writable,
      state: 'misconfigured',
      message: `Insufficient permissions (readable: ${readable ? 'yes' : 'no'}, writable: ${writable ? 'yes' : 'no'}).`,
    };
  }

  return {
    id,
    label,
    path: normalized,
    exists: true,
    readable: true,
    writable: true,
    state: 'ready',
    message: 'Accessible (read/write verified).',
  };
}

/**
 * Performs non-destructive database connectivity, SQLite integrity, WAL mode,
 * directory permission, disk capacity, and path consistency checks.
 */
export function inspectDatabaseAndStorage(
  options: DatabaseStorageCheckOptions
): DatabaseStorageReadiness {
  const checkedAt = options.nowIso ?? new Date().toISOString();
  const fsAdapter = options.fsAdapter ?? DEFAULT_FS_ADAPTER;
  const issues: ConfigValidationIssue[] = [];
  let seq = 0;
  const addIssue = (issue: Omit<ConfigValidationIssue, 'id'>) => {
    seq += 1;
    issues.push({ id: `db_storage_${seq}`, ...issue });
  };

  // 1. Database accessibility, integrity, schema, and WAL mode
  const dbOpen = options.db.isOpen();
  const accessible = dbOpen && options.db.ping();
  let integrityOk = false;
  let integritySummary = 'Database is unavailable; integrity check could not run.';
  let journalMode: string | null = null;
  let schemaVersion: number | null = null;

  if (accessible) {
    try {
      schemaVersion = options.db.getSchemaVersion();
      const conn = options.db.getConnection();
      const quickRow = conn.prepare('PRAGMA quick_check').get() as
        | { quick_check?: string }
        | undefined;
      const quickResult = String(quickRow?.quick_check ?? '').toLowerCase();
      integrityOk = quickResult === 'ok';
      integritySummary = integrityOk
        ? 'SQLite PRAGMA quick_check passed (ok).'
        : `SQLite PRAGMA quick_check reported an integrity error: ${quickResult || 'unknown'}.`;

      const jmRow = conn.prepare('PRAGMA journal_mode').get() as
        | { journal_mode?: string }
        | undefined;
      journalMode = jmRow?.journal_mode ? String(jmRow.journal_mode).toLowerCase() : null;
    } catch {
      integrityOk = false;
      integritySummary = 'SQLite integrity query failed unexpectedly.';
    }
  }

  if (!accessible) {
    addIssue({
      domain: 'database_storage',
      severity: 'error',
      settingKey: 'SOVAEYE_DB_PATH',
      code: 'DB_UNAVAILABLE',
      title: 'SQLite database is unavailable',
      message: 'SoVaEye cannot reach or ping its SQLite operational database.',
      remediation: 'Verify SOVAEYE_DB_PATH exists, check POSIX ownership/permissions, and inspect host disk health.',
      restartRequired: true,
    });
  } else if (!integrityOk) {
    addIssue({
      domain: 'database_storage',
      severity: 'error',
      settingKey: 'SOVAEYE_DB_PATH',
      code: 'DB_INTEGRITY_FAILED',
      title: 'SQLite database integrity verification failed',
      message: integritySummary,
      remediation: 'Stop writes immediately and restore the latest verified Stage 9A/9B backup following docs/operations/DISASTER_RECOVERY.md.',
      restartRequired: true,
    });
  }

  const isMemory = options.db.isMemory || options.dbPath === ':memory:';
  const walModeEnabled = journalMode === 'wal';
  const storageMode: DatabaseStorageReadiness['storageMode'] = !accessible
    ? 'unavailable'
    : isMemory
      ? 'memory'
      : walModeEnabled
        ? 'sqlite_wal'
        : 'sqlite_other';

  if (accessible && isMemory && !options.isProduction) {
    addIssue({
      domain: 'database_storage',
      severity: 'warning',
      settingKey: 'SOVAEYE_DB_PATH',
      code: 'DB_MEMORY_MODE_ACTIVE',
      title: 'Running with ephemeral in-memory SQLite database',
      message: 'SOVAEYE_DB_PATH is ":memory:". Operational records and IAM accounts will not persist across restarts.',
      remediation: 'Set SOVAEYE_DB_PATH to a persistent local file path before pilot deployment.',
      restartRequired: true,
    });
  } else if (accessible && !isMemory && !walModeEnabled) {
    addIssue({
      domain: 'database_storage',
      severity: 'warning',
      settingKey: 'SOVAEYE_DB_PATH',
      code: 'DB_WAL_NOT_ACTIVE',
      title: 'SQLite WAL journal mode is not active',
      message: `Expected SQLite journal_mode=wal for reliable online backups; observed "${journalMode ?? 'unknown'}".`,
      remediation: 'Ensure the SQLite database resides on a local POSIX filesystem supporting WAL mode (not NFS/SMB).',
      restartRequired: false,
    });
  }

  // 2. Database file size & directory checks
  let databaseSizeBytes: number | null = null;
  const directories: DirectoryCheckResult[] = [];
  const dbDir = isMemory ? null : path.dirname(path.resolve(options.dbPath));
  const resolvedBackupDir = path.resolve(options.backupDir);
  const restoreStagingDir = path.join(resolvedBackupDir, '.restore-staging');
  const tempDir = path.resolve(options.tempDir ?? os.tmpdir());

  if (!isMemory) {
    try {
      const resolvedDb = path.resolve(options.dbPath);
      if (fsAdapter.existsSync(resolvedDb)) {
        databaseSizeBytes = fsAdapter.statSync(resolvedDb).size;
      }
    } catch {
      databaseSizeBytes = null;
    }

    if (dbDir) {
      const dbDirCheck = checkDirectoryAccess('db_directory', 'Database Data Directory', dbDir, fsAdapter);
      directories.push(dbDirCheck);
      if (dbDirCheck.state !== 'ready') {
        addIssue({
          domain: 'database_storage',
          severity: 'error',
          settingKey: 'SOVAEYE_DB_PATH',
          code: 'STORAGE_DB_DIR_INACCESSIBLE',
          title: 'Database data directory is missing or not writable',
          message: `${dbDirCheck.label} (${dbDirCheck.path}): ${dbDirCheck.message}`,
          remediation: 'Create the directory and grant read/write ownership to the SoVaEye service user (chmod 0700).',
          restartRequired: true,
        });
      }
    }
  }

  const backupDirCheck = checkDirectoryAccess(
    'backup_directory',
    'Backup Directory',
    resolvedBackupDir,
    fsAdapter
  );
  directories.push(backupDirCheck);
  if (backupDirCheck.state !== 'ready') {
    addIssue({
      domain: 'database_storage',
      severity: 'error',
      settingKey: 'SOVAEYE_BACKUP_DIR',
      code: 'STORAGE_BACKUP_DIR_INACCESSIBLE',
      title: 'Backup directory is missing or not writable',
      message: `${backupDirCheck.label} (${backupDirCheck.path}): ${backupDirCheck.message}`,
      remediation: 'Create SOVAEYE_BACKUP_DIR and ensure the SoVaEye service user has read/write permissions.',
      restartRequired: false,
    });
  }

  const stagingDirCheck = checkDirectoryAccess(
    'restore_staging_directory',
    'Restore Staging Directory',
    restoreStagingDir,
    fsAdapter,
    { optionalIfParentWritable: true }
  );
  directories.push(stagingDirCheck);
  if (stagingDirCheck.state !== 'ready') {
    addIssue({
      domain: 'database_storage',
      severity: 'warning',
      settingKey: 'SOVAEYE_BACKUP_DIR',
      code: 'STORAGE_STAGING_DIR_INACCESSIBLE',
      title: 'Restore staging location is not writable',
      message: `${stagingDirCheck.label}: ${stagingDirCheck.message}`,
      remediation: 'Ensure the backup directory is writable so restore verification can stage candidate databases safely.',
      restartRequired: false,
    });
  }

  const tempDirCheck = checkDirectoryAccess(
    'temp_directory',
    'Temporary Storage Directory',
    tempDir,
    fsAdapter
  );
  directories.push(tempDirCheck);
  if (tempDirCheck.state !== 'ready') {
    addIssue({
      domain: 'database_storage',
      severity: 'warning',
      settingKey: null,
      code: 'STORAGE_TEMP_DIR_INACCESSIBLE',
      title: 'System temporary directory is not writable',
      message: `${tempDirCheck.label} (${tempDirCheck.path}): ${tempDirCheck.message}`,
      remediation: 'Verify host /tmp or TMPDIR permissions for the SoVaEye service user.',
      restartRequired: false,
    });
  }

  // 3. Storage path consistency
  let pathConsistencyOk = true;
  if (!isMemory && dbDir) {
    const resolvedDbFile = path.resolve(options.dbPath);
    if (resolvedBackupDir === resolvedDbFile) {
      pathConsistencyOk = false;
      addIssue({
        domain: 'database_storage',
        severity: 'error',
        settingKey: 'SOVAEYE_BACKUP_DIR',
        code: 'STORAGE_PATH_COLLISION',
        title: 'Backup directory collides with SQLite database file path',
        message: 'SOVAEYE_BACKUP_DIR cannot point to the exact SQLite database file path.',
        remediation: 'Configure SOVAEYE_BACKUP_DIR to a separate directory and restart.',
        restartRequired: true,
      });
    } else if (resolvedDbFile.startsWith(resolvedBackupDir + path.sep)) {
      pathConsistencyOk = false;
      addIssue({
        domain: 'database_storage',
        severity: 'warning',
        settingKey: 'SOVAEYE_DB_PATH',
        code: 'STORAGE_DB_INSIDE_BACKUP_DIR',
        title: 'Database file is stored inside the backup directory',
        message: 'Placing the live SQLite database inside SOVAEYE_BACKUP_DIR risks confusion with backup archives.',
        remediation: 'Store SOVAEYE_DB_PATH outside SOVAEYE_BACKUP_DIR.',
        restartRequired: true,
      });
    }
  }

  // 4. Available disk space inspection
  let availableDiskBytes: number | null = null;
  let totalDiskBytes: number | null = null;
  let diskSpaceState: InstallationComponentState = 'unavailable';

  const probePath =
    dbDir && fsAdapter.existsSync(dbDir)
      ? dbDir
      : fsAdapter.existsSync(resolvedBackupDir)
        ? resolvedBackupDir
        : tempDir;

  if (fsAdapter.statfsSync && fsAdapter.existsSync(probePath)) {
    try {
      const statfs = fsAdapter.statfsSync(probePath);
      const avail = Number(statfs.bavail) * Number(statfs.bsize);
      const total = Number(statfs.blocks) * Number(statfs.bsize);
      if (Number.isFinite(avail) && avail >= 0) {
        availableDiskBytes = avail;
        totalDiskBytes = Number.isFinite(total) && total > 0 ? total : null;
        if (avail < MIN_BLOCKING_DISK_BYTES) {
          diskSpaceState = 'unavailable';
          addIssue({
            domain: 'database_storage',
            severity: 'error',
            settingKey: 'SOVAEYE_DB_PATH',
            code: 'STORAGE_DISK_SPACE_CRITICAL',
            title: 'Critically low available disk space',
            message: `Only ${Math.round(avail / (1024 * 1024))} MiB free on storage volume (minimum 100 MiB required for safe SQLite WAL and backup operations).`,
            remediation: 'Free disk space or expand the storage volume immediately before running assessments or backups.',
            restartRequired: false,
          });
        } else if (avail < MIN_WARNING_DISK_BYTES) {
          diskSpaceState = 'requires_attention';
          addIssue({
            domain: 'database_storage',
            severity: 'warning',
            settingKey: 'SOVAEYE_DB_PATH',
            code: 'STORAGE_DISK_SPACE_LOW',
            title: 'Low available disk space',
            message: `Available disk space is ${Math.round(avail / (1024 * 1024))} MiB (recommended minimum 512 MiB).`,
            remediation: 'Review backup retention policies or expand local storage capacity.',
            restartRequired: false,
          });
        } else {
          diskSpaceState = 'ready';
        }
      }
    } catch {
      diskSpaceState = 'unavailable';
    }
  }

  const hasBlocking = issues.some((i) => i.severity === 'error');
  const hasWarnings = issues.some((i) => i.severity === 'warning');

  const state: InstallationComponentState =
    !accessible || !integrityOk
      ? 'unavailable'
      : hasBlocking
        ? 'misconfigured'
        : hasWarnings
          ? 'requires_attention'
          : 'ready';

  return {
    checkedAt,
    state,
    accessible,
    integrityOk,
    integritySummary,
    storageMode,
    journalMode,
    walModeEnabled,
    schemaVersion,
    databasePath: isMemory ? ':memory:' : path.resolve(options.dbPath),
    databaseSizeBytes,
    availableDiskBytes,
    totalDiskBytes,
    diskSpaceState,
    directories,
    pathConsistencyOk,
    issues,
  };
}
