#!/usr/bin/env tsx
/**
 * SoVaEye Stage 9A/9B — Local Administrator Backup, Scheduling & Off-Site CLI
 *
 * Companion to scripts/bootstrap-super-admin.ts. Never prints secret values or master keys,
 * and never accepts storage credentials via CLI arguments (use environment variables or SecretVault).
 *
 * Commands:
 *   npx tsx scripts/backup-cli.ts list
 *   npx tsx scripts/backup-cli.ts create [--label <name>]
 *   npx tsx scripts/backup-cli.ts inspect <fileName>
 *   npx tsx scripts/backup-cli.ts verify <fileName>
 *   npx tsx scripts/backup-cli.ts history [--limit <n>]
 *   npx tsx scripts/backup-cli.ts schedule-status
 *   npx tsx scripts/backup-cli.ts run-scheduled [--label <name>]
 *   npx tsx scripts/backup-cli.ts remote-list
 *   npx tsx scripts/backup-cli.ts remote-verify <backupId> [--file <fileName>]
 *   npx tsx scripts/backup-cli.ts replication-history [--limit <n>]
 *
 * Environment variables:
 *   SOVAEYE_DB_PATH                    (defaults to ./data/sovaeye.sqlite)
 *   SOVAEYE_BACKUP_DIR                 (defaults to ./data/backups)
 *   SOVAEYE_PROVIDER_SECRET_KEY        (optional; verifies SecretVault compatibility / decrypts stored S3 creds)
 *   SOVAEYE_BACKUP_S3_ENDPOINT         (optional; HTTPS S3-compatible endpoint)
 *   SOVAEYE_BACKUP_S3_BUCKET           (optional; remote backup bucket)
 *   SOVAEYE_BACKUP_S3_REGION           (optional; default us-east-1)
 *   SOVAEYE_BACKUP_S3_ACCESS_KEY_ID    (optional; never passed as CLI arg)
 *   SOVAEYE_BACKUP_S3_SECRET_ACCESS_KEY(optional; never passed as CLI arg)
 */
import path from 'node:path';
import { OperationalDatabase } from '../src/ops/database';
import { AuditLogService } from '../src/ops/auditLog';
import {
  createDatabaseBackup,
  getBackupStorageSummary,
  listDatabaseBackups,
  resolveBackupPath,
  verifyDatabaseBackup,
} from '../src/ops/backupManager';
import { listRestoreHistory } from '../src/ops/backupRetention';
import { BackupRestoreCoordinator } from '../src/ops/restoreCoordinator';
import {
  BackupReplicationManager,
  listReplicationLedger,
} from '../src/ops/backupReplication';
import {
  BackupScheduler,
  computeNextScheduledRun,
  getBackupScheduleConfig,
  listScheduledBackupHistory,
} from '../src/ops/backupScheduler';
import { ProviderSecretVault } from '../src/ai/secretVault';

function printUsage(): void {
  console.error(
    [
      'Usage: npx tsx scripts/backup-cli.ts <command> [options]',
      '',
      'Local Commands (Stage 9A):',
      '  list                                 List stored local backups and storage summary',
      '  create [--label <name>]              Create a verified online SQLite WAL backup',
      '  inspect <fileName>                   Inspect backup manifest and encryption dependencies',
      '  verify <fileName>                    Verify SHA-256, SQLite integrity, schema, IAM, and SecretVault',
      '  history [--limit <n>]                List durable restore history entries',
      '',
      'Scheduling & Off-Site DR Commands (Stage 9B):',
      '  schedule-status                      Show persisted schedule configuration, next run, and recent runs',
      '  run-scheduled [--label <name>]       Execute a scheduled-backup-equivalent operation safely',
      '  remote-list                          List remote backups and sanitized remote storage status',
      '  remote-verify <backupId> [--file f]  Verify remote object metadata, manifest, and SHA-256 integrity',
      '  replication-history [--limit <n>]    Inspect durable off-site replication history ledger',
      '',
      'Operational Observability Commands (Stage 9C):',
      '  ops-health                           Inspect sanitized local health, SecretVault, backup RPO, and DR posture',
    ].join('\n')
  );
}

function rejectCredentialCliFlags(args: string[]): void {
  const forbiddenFlags = [
    '--access-key',
    '--secret-key',
    '--secret-access-key',
    '--session-token',
    '--password',
    '--token',
  ];
  for (const arg of args) {
    const lower = arg.toLowerCase();
    if (forbiddenFlags.some((f) => lower === f || lower.startsWith(`${f}=`))) {
      throw new Error(
        'Refusing to accept credentials via command-line arguments. Provision storage credentials via host environment variables or SecretVault.'
      );
    }
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const command = (args[0] ?? '').trim().toLowerCase();

  const dbPath = path.resolve(
    (process.env.SOVAEYE_DB_PATH ?? '').trim() ||
      path.resolve(process.cwd(), 'data', 'sovaeye.sqlite')
  );
  const backupDir = path.resolve(
    (process.env.SOVAEYE_BACKUP_DIR ?? '').trim() ||
      path.resolve(process.cwd(), 'data', 'backups')
  );
  const vault = new ProviderSecretVault(() => process.env);

  if (!command || command === '--help' || command === '-h') {
    printUsage();
    process.exit(command ? 0 : 1);
  }

  try {
    rejectCredentialCliFlags(args);

    if (command === 'list') {
      const backups = listDatabaseBackups(backupDir, { includePartial: true });
      const summary = getBackupStorageSummary(backupDir);
      console.log(
        JSON.stringify(
          {
            ok: true,
            summary,
            backups: backups.map((b) => ({
              backupId: b.backupId,
              fileName: b.fileName,
              status: b.status,
              formatVersion: b.formatVersion,
              appVersion: b.appVersion,
              schemaVersion: b.schemaVersion,
              sizeBytes: b.sizeBytes,
              createdAt: b.createdAt,
              sha256Prefix: b.sha256 ? b.sha256.slice(0, 16) : null,
              isLatestKnownGood: b.isLatestKnownGood,
              requiresSecretVaultKey: b.requiresSecretVaultKey,
              encryptedRecordCount: b.encryptedRecordCount,
            })),
          },
          null,
          2
        )
      );
      return;
    }

    if (command === 'history') {
      let limit = 25;
      const idx = args.indexOf('--limit');
      if (idx >= 0 && args[idx + 1] && /^\d+$/.test(args[idx + 1])) {
        limit = Math.max(1, Math.min(200, Number.parseInt(args[idx + 1], 10)));
      }
      const history = listRestoreHistory(backupDir, limit);
      console.log(JSON.stringify({ ok: true, count: history.length, history }, null, 2));
      return;
    }

    if (command === 'replication-history') {
      let limit = 25;
      const idx = args.indexOf('--limit');
      if (idx >= 0 && args[idx + 1] && /^\d+$/.test(args[idx + 1])) {
        limit = Math.max(1, Math.min(200, Number.parseInt(args[idx + 1], 10)));
      }
      const history = listReplicationLedger(backupDir, limit);
      console.log(JSON.stringify({ ok: true, count: history.length, history }, null, 2));
      return;
    }

    if (command === 'schedule-status') {
      const db = new OperationalDatabase({ dbPath });
      try {
        const config = getBackupScheduleConfig(db);
        const history = listScheduledBackupHistory(backupDir, 10);
        const nextScheduledRunAt = computeNextScheduledRun(config, new Date());
        console.log(
          JSON.stringify(
            {
              ok: true,
              schedule: {
                config,
                nextScheduledRunAt,
                lastRun: history[0] ?? null,
                lastSuccessfulRun:
                  history.find((h) => h.status === 'succeeded') ?? null,
                recentRuns: history,
              },
            },
            null,
            2
          )
        );
      } finally {
        db.close();
      }
      return;
    }

    if (command === 'run-scheduled') {
      let label: string | undefined;
      const idx = args.indexOf('--label');
      if (idx >= 0 && args[idx + 1]) {
        label = args[idx + 1].trim() || undefined;
      }
      const db = new OperationalDatabase({ dbPath });
      try {
        const auditLog = new AuditLogService(db);
        const coordinator = new BackupRestoreCoordinator({
          db,
          backupDir,
          auditLog,
          vault,
        });
        const replicationManager = new BackupReplicationManager({
          db,
          backupDir,
          auditLog,
          vault,
          restoreCoordinator: coordinator,
        });
        const scheduler = new BackupScheduler({
          db,
          backupDir,
          auditLog,
          vault,
          restoreCoordinator: coordinator,
          replicationManager,
        });
        const run = await scheduler.executeScheduledRun({
          trigger: 'cli',
          actorId: 'cli:local-admin',
          label,
        });
        console.log(
          JSON.stringify(
            {
              ok: run.status === 'succeeded',
              run,
            },
            null,
            2
          )
        );
        if (run.status !== 'succeeded') {
          process.exit(2);
        }
      } finally {
        db.close();
      }
      return;
    }

    if (command === 'remote-list' || command === 'remote-verify') {
      const db = new OperationalDatabase({ dbPath });
      try {
        const auditLog = new AuditLogService(db);
        const replicationManager = new BackupReplicationManager({
          db,
          backupDir,
          auditLog,
          vault,
        });
        const status = replicationManager.getSanitizedRemoteStatus();
        if (command === 'remote-list') {
          if (!status.configured) {
            console.log(
              JSON.stringify(
                {
                  ok: false,
                  remoteStatus: status,
                  error:
                    status.configurationError ??
                    'Remote backup storage is not configured.',
                },
                null,
                2
              )
            );
            process.exit(2);
          }
          const remoteBackups = await replicationManager.listRemoteBackups();
          console.log(
            JSON.stringify(
              {
                ok: true,
                remoteStatus: status,
                count: remoteBackups.length,
                backups: remoteBackups.map((b) => ({
                  backupId: b.backupId,
                  fileName: b.fileName,
                  artifactKey: b.artifactKey,
                  sizeBytes: b.sizeBytes,
                  createdAt: b.createdAt,
                  verified: b.verified,
                  verifiedAt: b.verifiedAt,
                  isLatestKnownGood: b.isLatestKnownGood,
                  replicationStatus: b.replicationStatus,
                  localPresent: b.localPresent,
                  sha256Prefix: b.remoteSha256 ? b.remoteSha256.slice(0, 16) : null,
                })),
              },
              null,
              2
            )
          );
          return;
        }

        const backupId = (args[1] ?? '').trim();
        if (!backupId) {
          console.error('Missing <backupId> argument for "remote-verify".');
          process.exit(1);
        }
        let fileName: string | undefined;
        const fileIdx = args.indexOf('--file');
        if (fileIdx >= 0 && args[fileIdx + 1]) {
          fileName = args[fileIdx + 1].trim() || undefined;
        }
        const verification = await replicationManager.verifyRemoteBackup({
          backupId,
          fileName,
          verifyContentDownload: true,
          actorId: 'cli:local-admin',
        });
        console.log(
          JSON.stringify(
            {
              ok: verification.valid,
              verification,
            },
            null,
            2
          )
        );
        if (!verification.valid) {
          process.exit(2);
        }
      } finally {
        db.close();
      }
      return;
    }

    if (command === 'inspect' || command === 'verify') {
      const fileName = (args[1] ?? '').trim();
      if (!fileName) {
        console.error(`Missing <fileName> argument for "${command}".`);
        process.exit(1);
      }
      const backupPath = resolveBackupPath(backupDir, fileName);
      const backups = listDatabaseBackups(backupDir, { includePartial: true });
      const entry = backups.find((b) => b.fileName === fileName);

      if (command === 'inspect') {
        console.log(
          JSON.stringify(
            {
              ok: true,
              fileName,
              entry: entry ?? null,
              secretVaultStatus: {
                configured: vault.getStatus().configured,
                valid: vault.getStatus().valid,
                keyFingerprint: vault.getStatus().keyFingerprint,
                previousKeyConfigured: vault.getStatus().previousKeyConfigured,
              },
            },
            null,
            2
          )
        );
        return;
      }

      const verification = verifyDatabaseBackup(
        backupPath,
        entry?.sha256 ?? undefined,
        {
          vault,
          manifest: entry?.manifest ?? null,
        }
      );
      console.log(
        JSON.stringify(
          {
            ok: verification.valid && (verification.secretVaultCompatibility?.compatible ?? true),
            fileName,
            verification,
          },
          null,
          2
        )
      );
      if (!verification.valid) {
        process.exit(2);
      }
      return;
    }

    if (command === 'create') {
      let label = 'cli';
      const idx = args.indexOf('--label');
      if (idx >= 0 && args[idx + 1]) {
        label = args[idx + 1].trim() || 'cli';
      }
      const db = new OperationalDatabase({ dbPath });
      try {
        const { manifest } = await createDatabaseBackup(db, backupDir, label, {
          vault,
        });
        console.log(
          JSON.stringify(
            {
              ok: true,
              message: 'Verified SQLite WAL backup created successfully.',
              manifest,
            },
            null,
            2
          )
        );
      } finally {
        db.close();
      }
      return;
    }

    if (command === 'ops-health') {
      const db = new OperationalDatabase({ dbPath });
      try {
        const dbOk = db.ping();
        const schemaVersion = dbOk ? db.getSchemaVersion() : null;
        const vaultStatus = vault.getStatus();
        const storage = getBackupStorageSummary(backupDir);
        const scheduleCfg = getBackupScheduleConfig(db);
        const scheduleHist = listScheduledBackupHistory(backupDir, 10);
        const repHist = listReplicationLedger(backupDir, 10);
        const restoreHist = listRestoreHistory(backupDir, 10);

        const latestCreated = storage.latestKnownGoodCreatedAt;
        const backupAgeHours =
          latestCreated && Number.isFinite(Date.parse(latestCreated))
            ? Math.max(
                0,
                Math.round(((Date.now() - Date.parse(latestCreated)) / 3_600_000) * 100) / 100
              )
            : null;
        const latestVerifiedRep = repHist.find((r) => r.status === 'verified') ?? null;

        console.log(
          JSON.stringify(
            {
              ok: dbOk,
              checkedAt: new Date().toISOString(),
              database: {
                status: dbOk ? 'healthy' : 'unhealthy',
                schemaVersion,
              },
              secretVault: {
                configured: vaultStatus.configured,
                valid: vaultStatus.valid,
                previousKeyConfigured: vaultStatus.previousKeyConfigured,
                keyFingerprint: vaultStatus.keyFingerprint,
              },
              localBackups: {
                totalBackups: storage.totalBackups,
                completeBackups: storage.completeBackups,
                partialBackups: storage.partialBackups,
                totalBytes: storage.totalBytes,
                latestKnownGoodBackupId: storage.latestKnownGoodBackupId,
                latestKnownGoodCreatedAt: storage.latestKnownGoodCreatedAt,
                backupAgeHours,
              },
              scheduler: {
                enabled: scheduleCfg.enabled,
                frequency: scheduleCfg.frequency,
                timezone: scheduleCfg.timezone,
                nextScheduledRunAt: computeNextScheduledRun(scheduleCfg, new Date()),
                lastRunStatus: scheduleHist[0]?.status ?? null,
              },
              replication: {
                recentRecords: repHist.length,
                lastRemoteVerifiedAt: latestVerifiedRep?.verifiedAt ?? null,
                latestKnownGoodRemoteBackupId: latestVerifiedRep?.backupId ?? null,
                failedCount: repHist.filter((r) => r.status === 'failed').length,
              },
              recovery: {
                recentRestores: restoreHist.length,
                lastRestoreStatus: restoreHist[0]?.status ?? null,
                lastRestoreCompletedAt:
                  restoreHist.find((r) => r.status === 'succeeded')?.completedAt ?? null,
              },
            },
            null,
            2
          )
        );
      } finally {
        db.close();
      }
      return;
    }

    console.error(`Unknown command: "${command}"`);
    printUsage();
    process.exit(1);
  } catch (err) {
    console.error(
      JSON.stringify({
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      })
    );
    process.exit(1);
  }
}

void main();
