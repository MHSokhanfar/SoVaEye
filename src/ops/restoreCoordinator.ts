import crypto from 'node:crypto';
import type { OperationalDatabase } from './database';
import type { AuditLogService } from './auditLog';
import { ProviderSecretVault } from '../ai/secretVault';
import {
  createDatabaseBackup,
  listDatabaseBackups,
  preflightBackupRestore,
  resolveBackupPath,
  restoreDatabaseBackup,
  verifyPostRestoreDatabase,
} from './backupManager';
import {
  listRestoreHistory,
  recoverInterruptedRestoreHistory,
  upsertRestoreHistoryEntry,
} from './backupRetention';
import {
  BackupOperationError,
  type PostRestoreVerificationSummary,
  type RestoreHistoryEntry,
  type RestorePreflightResult,
} from './backupTypes';

export interface ControlledRestoreRequest {
  readonly fileName: string;
  readonly confirmPhrase: string;
  readonly actorId: string;
  readonly correlationId: string;
  readonly onBeforeCommitTestHook?: () => void;
}

export interface ControlledRestoreResult {
  readonly restored: true;
  readonly restoreId: string;
  readonly fileName: string;
  readonly backupId: string;
  readonly schemaVersion: number;
  readonly sha256: string;
  readonly preRestoreBackupId: string | null;
  readonly preRestoreFileName: string | null;
  readonly postRestoreSummary: PostRestoreVerificationSummary;
  readonly note: string;
}

export interface BackupRestoreCoordinatorDeps {
  readonly db: OperationalDatabase;
  readonly backupDir: string;
  readonly auditLog: AuditLogService;
  readonly vault?: ProviderSecretVault;
  readonly getActiveWorkloadCount?: () => number;
  readonly pauseBackgroundWorkers?: () => Promise<void>;
  readonly resumeBackgroundWorkers?: () => void;
}

/**
 * Coordinates single-flight, write-frozen, audited database restores:
 * - Prevents concurrent/duplicate restores via an in-process exclusive lock (409).
 * - Runs full non-destructive preflight checks before touching the live DB.
 * - Automatically creates a persistent pre-restore recovery point in `backupDir`.
 * - Pauses background workers during swap and restores them afterwards.
 * - Atomically replaces the SQLite database, cleans WAL/SHM sidecars, reopens `OperationalDatabase`,
 *   verifies post-restore integrity + IAM + SecretVault + integration counts (without external calls).
 * - Automatically rolls back on failure and records every attempt in both the durable
 *   `backupDir/.restore-history.json` ledger and SQLite `audit_events`.
 */
export class BackupRestoreCoordinator {
  private readonly deps: BackupRestoreCoordinatorDeps;
  private activeRestoreFileName: string | null = null;
  private activeRestoreId: string | null = null;
  readonly recoveredInterruptedRestoresOnBoot: number;

  constructor(deps: BackupRestoreCoordinatorDeps) {
    this.deps = deps;
    this.recoveredInterruptedRestoresOnBoot = recoverInterruptedRestoreHistory(
      deps.backupDir
    );
  }

  isRestoreInProgress(): boolean {
    return this.activeRestoreFileName !== null;
  }

  getActiveRestoreFileName(): string | null {
    return this.activeRestoreFileName;
  }

  getActiveRestoreId(): string | null {
    return this.activeRestoreId;
  }

  getRestoreHistory(limit = 50): RestoreHistoryEntry[] {
    return listRestoreHistory(this.deps.backupDir, limit);
  }

  preflight(fileName: string): RestorePreflightResult {
    return preflightBackupRestore({
      backupDir: this.deps.backupDir,
      fileName,
      currentDb: this.deps.db,
      vault: this.deps.vault,
      activeJobsCount: this.deps.getActiveWorkloadCount?.() ?? 0,
      activeRestoreFileName: this.activeRestoreFileName,
    });
  }

  async executeRestore(
    request: ControlledRestoreRequest
  ): Promise<ControlledRestoreResult> {
    const {
      fileName,
      confirmPhrase,
      actorId,
      correlationId,
      onBeforeCommitTestHook,
    } = request;

    if (confirmPhrase.trim() !== 'CONFIRM_RESTORE') {
      this.deps.auditLog.record({
        actorId,
        action: 'ops.backup_restore_denied',
        targetResource: `backup:${fileName}`,
        outcome: 'denied',
        correlationId,
        metadata: { reason: 'MISSING_CONFIRMATION_PHRASE' },
      });
      throw new BackupOperationError(
        'RESTORE_CONFIRMATION_REQUIRED',
        400,
        'Explicit confirmation phrase "CONFIRM_RESTORE" is required to restore a database backup.'
      );
    }

    if (this.activeRestoreFileName !== null) {
      this.deps.auditLog.record({
        actorId,
        action: 'ops.backup_restore_denied',
        targetResource: `backup:${fileName}`,
        outcome: 'denied',
        correlationId,
        metadata: {
          reason: 'RESTORE_ALREADY_IN_PROGRESS',
          activeRestoreFileName: this.activeRestoreFileName,
        },
      });
      throw new BackupOperationError(
        'RESTORE_ALREADY_IN_PROGRESS',
        409,
        `A restore operation is already in progress (${this.activeRestoreFileName}). Duplicate restore requests are blocked.`
      );
    }

    const preflight = this.preflight(fileName);
    const restoreId = `rst_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    const startedAt = new Date().toISOString();

    if (!preflight.ready) {
      const firstFailed = preflight.checks.find((c) => c.status === 'fail');
      const errorCode = firstFailed?.code ?? 'RESTORE_PREFLIGHT_FAILED';
      const errorMessage = preflight.blockers[0] ?? 'Restore preflight validation failed.';

      upsertRestoreHistoryEntry(this.deps.backupDir, {
        restoreId,
        backupId: preflight.backupId,
        fileName,
        actorId,
        correlationId,
        status: 'blocked',
        startedAt,
        completedAt: new Date().toISOString(),
        preRestoreBackupId: null,
        preRestoreFileName: null,
        restoredSchemaVersion: preflight.schemaVersion,
        restoredSha256: preflight.sha256,
        secretVaultCompatible: preflight.secretVaultCompatibility?.compatible ?? null,
        errorCode,
        errorMessage,
        postRestoreSummary: null,
      });

      this.deps.auditLog.record({
        actorId,
        action: 'ops.backup_restore_blocked',
        targetResource: `backup:${fileName}`,
        outcome: 'failure',
        correlationId,
        metadata: {
          restoreId,
          errorCode,
          blockers: preflight.blockers.slice(0, 5),
        },
      });

      const statusCode =
        errorCode === 'RESTORE_UNSUPPORTED_IN_MEMORY' ||
        errorCode === 'RESTORE_BLOCKED_ACTIVE_JOBS' ||
        errorCode === 'RESTORE_ALREADY_IN_PROGRESS' ||
        errorCode === 'RESTORE_ENCRYPTION_KEY_MISMATCH' ||
        errorCode === 'SECRET_ENCRYPTION_KEY_MISSING' ||
        errorCode === 'SECRET_ENCRYPTION_KEY_INVALID' ||
        errorCode === 'IAM_INCONSISTENT_SNAPSHOT'
          ? 409
          : 400;

      throw new BackupOperationError(errorCode, statusCode, errorMessage);
    }

    // Acquire exclusive single-flight lock before mutating any state
    this.activeRestoreFileName = fileName;
    this.activeRestoreId = restoreId;

    let preRestoreBackupId: string | null = null;
    let preRestoreFileName: string | null = null;
    let workersPaused = false;

    try {
      // Record in-progress state in durable ledger before pausing/swapping
      upsertRestoreHistoryEntry(this.deps.backupDir, {
        restoreId,
        backupId: preflight.backupId,
        fileName,
        actorId,
        correlationId,
        status: 'in_progress',
        startedAt,
        completedAt: null,
        preRestoreBackupId: null,
        preRestoreFileName: null,
        restoredSchemaVersion: preflight.schemaVersion,
        restoredSha256: preflight.sha256,
        secretVaultCompatible: preflight.secretVaultCompatibility?.compatible ?? null,
        errorCode: null,
        errorMessage: null,
        postRestoreSummary: null,
      });

      // Pause background workers (e.g., webhook delivery engine) so no writes collide during swap
      if (this.deps.pauseBackgroundWorkers) {
        await this.deps.pauseBackgroundWorkers();
        workersPaused = true;
      }

      // Create automatic persistent pre-restore recovery point in backupDir
      const preRestoreSnapshot = await createDatabaseBackup(
        this.deps.db,
        this.deps.backupDir,
        'pre-restore',
        { vault: this.deps.vault }
      );
      preRestoreBackupId = preRestoreSnapshot.manifest.backupId;
      preRestoreFileName = preRestoreSnapshot.manifest.fileName;

      // Resolve target backup path & manifest
      const backupPath = resolveBackupPath(this.deps.backupDir, fileName);
      const backups = listDatabaseBackups(this.deps.backupDir, {
        activeRestoreFileName: fileName,
      });
      const matched = backups.find((b) => b.fileName === fileName);

      // Close live DB, execute atomic swap + verification, reopen live DB
      this.deps.db.close();
      const restored = restoreDatabaseBackup(
        backupPath,
        this.deps.db.dbPath,
        matched?.sha256 ?? preflight.sha256 ?? undefined,
        {
          vault: this.deps.vault,
          manifest: matched?.manifest ?? null,
          enforceSecretVaultCompatibility: true,
          onBeforeCommitTestHook,
        }
      );

      this.deps.db.reopen();
      const livePostSummary = verifyPostRestoreDatabase(
        this.deps.db,
        this.deps.vault
      );

      if (!livePostSummary.integrityOk || !livePostSummary.iamConsistency.valid) {
        throw new BackupOperationError(
          'POST_RESTORE_LIVE_VERIFICATION_FAILED',
          500,
          'Reopened live database failed post-restore verification.'
        );
      }

      const completedAt = new Date().toISOString();
      upsertRestoreHistoryEntry(this.deps.backupDir, {
        restoreId,
        backupId: preflight.backupId,
        fileName,
        actorId,
        correlationId,
        status: 'succeeded',
        startedAt,
        completedAt,
        preRestoreBackupId,
        preRestoreFileName,
        restoredSchemaVersion: livePostSummary.schemaVersion,
        restoredSha256: restored.sha256,
        secretVaultCompatible: livePostSummary.secretVaultCompatibility.compatible,
        errorCode: null,
        errorMessage: null,
        postRestoreSummary: livePostSummary,
      });

      this.deps.auditLog.record({
        actorId,
        action: 'ops.backup_restored',
        targetResource: `backup:${fileName}`,
        outcome: 'success',
        correlationId,
        metadata: {
          restoreId,
          backupId: preflight.backupId,
          fileName,
          preRestoreBackupId,
          preRestoreFileName,
          schemaVersion: livePostSummary.schemaVersion,
          sha256: restored.sha256,
          secretVaultCompatible: livePostSummary.secretVaultCompatibility.compatible,
          integrationCounts: livePostSummary.integrationCounts,
          externalConnectionsInitiated: false,
        },
      });

      return {
        restored: true,
        restoreId,
        fileName,
        backupId: preflight.backupId,
        schemaVersion: livePostSummary.schemaVersion,
        sha256: restored.sha256,
        preRestoreBackupId,
        preRestoreFileName,
        postRestoreSummary: livePostSummary,
        note: `SQLite database restored and verified (schema v${livePostSummary.schemaVersion}, WAL integrity OK, zero external connections initiated). Pre-restore recovery point saved as ${preRestoreFileName}.`,
      };
    } catch (err) {
      // Ensure live DB is reopened (restoreDatabaseBackup already rolled back file on error)
      let rolledBack = false;
      try {
        if (!this.deps.db.isOpen()) {
          this.deps.db.reopen();
          rolledBack = this.deps.db.runIntegrityCheck().ok;
        } else {
          rolledBack = true;
        }
      } catch {
        // Attempt recovery from persistent pre-restore backup if primary rollback failed
        if (preRestoreFileName) {
          try {
            const prePath = resolveBackupPath(this.deps.backupDir, preRestoreFileName);
            restoreDatabaseBackup(prePath, this.deps.db.dbPath, undefined, {
              vault: this.deps.vault,
            });
            this.deps.db.reopen();
            rolledBack = true;
          } catch {
            rolledBack = false;
          }
        }
      }

      const errorCode =
        err instanceof BackupOperationError ? err.code : 'BACKUP_RESTORE_FAILED';
      const errorMessage =
        err instanceof Error ? err.message : 'Backup restore failed and was rolled back.';

      upsertRestoreHistoryEntry(this.deps.backupDir, {
        restoreId,
        backupId: preflight.backupId,
        fileName,
        actorId,
        correlationId,
        status: rolledBack ? 'rolled_back' : 'failed',
        startedAt,
        completedAt: new Date().toISOString(),
        preRestoreBackupId,
        preRestoreFileName,
        restoredSchemaVersion: null,
        restoredSha256: null,
        secretVaultCompatible: preflight.secretVaultCompatibility?.compatible ?? null,
        errorCode,
        errorMessage,
        postRestoreSummary: null,
      });

      try {
        if (this.deps.db.isOpen()) {
          this.deps.auditLog.record({
            actorId,
            action: rolledBack
              ? 'ops.backup_restore_rolled_back'
              : 'ops.backup_restore_failed',
            targetResource: `backup:${fileName}`,
            outcome: 'failure',
            correlationId,
            metadata: {
              restoreId,
              preRestoreBackupId,
              errorCode,
              error: errorMessage,
            },
          });
        }
      } catch {
        // Ignore secondary audit failure
      }

      if (err instanceof BackupOperationError) {
        throw err;
      }
      throw new BackupOperationError(errorCode, 400, errorMessage);
    } finally {
      this.activeRestoreFileName = null;
      this.activeRestoreId = null;
      if (workersPaused && this.deps.resumeBackgroundWorkers) {
        try {
          this.deps.resumeBackgroundWorkers();
        } catch {
          // Non-fatal
        }
      }
    }
  }
}
