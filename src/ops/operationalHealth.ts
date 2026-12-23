import fs from 'node:fs';
import type { OperationalDatabase } from './database';
import type { ProviderSecretVault } from '../ai/secretVault';
import type { AiProviderService } from '../ai/providerService';
import type { DeliveryEngine } from '../integrations/delivery/index';
import type { SlackIntegrationService } from '../integrations/slack/index';
import type {
  SplunkEsIntegrationService,
  SplunkIntegrationService,
} from '../integrations/splunk/index';
import type { AssessmentLifecycleManager } from './assessmentManager';
import type { EnterpriseSimulationManager } from '../infrastructure/index';
import type { BackupRestoreCoordinator } from './restoreCoordinator';
import type { BackupReplicationManager } from './backupReplication';
import type { BackupScheduler } from './backupScheduler';
import {
  getBackupStorageSummary,
  listDatabaseBackups,
} from './backupManager';
import { DEFAULT_BACKUP_RETENTION_POLICY } from './backupTypes';
import { getBackupRetentionPolicy } from './backupRetention';
import {
  DEFAULT_OPERATIONAL_ALERT_CONFIG,
  type BackupMonitoringPosture,
  type ComponentHealthCheck,
  type IntegrationHealthEntry,
  type OperationalAlertConfig,
  type OperationalHealthState,
  type UnifiedHealthSnapshot,
  type WorkerObservabilityRecord,
  type WorkerOperationalState,
} from './observabilityTypes';

export interface OperationalHealthDeps {
  readonly db: OperationalDatabase;
  readonly backupDir: string;
  readonly startedAtMs: number;
  readonly isShuttingDown: () => boolean;
  readonly secretVault: ProviderSecretVault;
  readonly aiProviders: AiProviderService;
  readonly deliveryEngine: DeliveryEngine;
  readonly slackIntegrations: SlackIntegrationService;
  readonly splunkIntegrations: SplunkIntegrationService;
  readonly splunkEsIntegrations: SplunkEsIntegrationService;
  readonly backupRestoreCoordinator: BackupRestoreCoordinator;
  readonly backupReplicationManager: BackupReplicationManager;
  readonly backupScheduler: BackupScheduler;
  readonly assessmentManager: AssessmentLifecycleManager;
  readonly simulationManager: EnterpriseSimulationManager;
  readonly recoveredOrphansOnBoot: number;
  readonly recoveredSimulationOrphansOnBoot: number;
  readonly getAlertConfig?: () => OperationalAlertConfig;
  readonly nowProvider?: () => Date;
}

function sanitizeErrorCategory(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const cleaned = raw
    .trim()
    .replace(/[^a-zA-Z0-9._:-]/g, '_')
    .slice(0, 64);
  return cleaned.length > 0 ? cleaned : null;
}

function durationMsBetween(startedAt: string | null, completedAt: string | null): number | null {
  if (!startedAt || !completedAt) return null;
  const s = Date.parse(startedAt);
  const e = Date.parse(completedAt);
  if (!Number.isFinite(s) || !Number.isFinite(e) || e < s) return null;
  return Math.round(e - s);
}

function countLeadingFailures<T>(
  records: readonly T[],
  isFailure: (item: T) => boolean,
  isSuccess: (item: T) => boolean
): number {
  let count = 0;
  for (const item of records) {
    if (isSuccess(item)) break;
    if (isFailure(item)) count += 1;
  }
  return count;
}

/**
 * Authoritative Stage 9C Unified Operational Health, Backup/DR Posture,
 * Integration Health, and Background Worker Observability service.
 *
 * Security & correctness invariants:
 * - Never exposes credentials, tokens, master keys, raw payloads, or stack traces.
 * - Optional integration degradation NEVER marks the entire application `unhealthy`.
 * - Explicitly separates backup created / backup verified / backup replicated /
 *   remote copy verified / restore completed states.
 */
export class OperationalHealthService {
  private readonly deps: OperationalHealthDeps;
  private readonly nowProvider: () => Date;

  constructor(deps: OperationalHealthDeps) {
    this.deps = deps;
    this.nowProvider = deps.nowProvider ?? (() => new Date());
  }

  getUnifiedHealth(): UnifiedHealthSnapshot {
    const now = this.nowProvider();
    const nowMs = now.getTime();
    const nowIso = now.toISOString();
    const uptimeSeconds = Math.max(0, Math.floor((nowMs - this.deps.startedAtMs) / 1000));
    const alertCfg =
      this.deps.getAlertConfig?.() ?? DEFAULT_OPERATIONAL_ALERT_CONFIG;

    // 1. Core Readiness & Database Integrity
    const dbOpen = this.deps.db.isOpen();
    const dbOk = dbOpen && this.deps.db.ping();
    const schemaVersion = dbOk ? this.deps.db.getSchemaVersion() : null;
    const migrationsOk = dbOk && schemaVersion !== null && schemaVersion >= 1;
    const restoreInProgress = this.deps.backupRestoreCoordinator.isRestoreInProgress();
    const shuttingDown = this.deps.isShuttingDown();
    const acceptingTraffic = !shuttingDown && !restoreInProgress;
    const ready = dbOk && migrationsOk && acceptingTraffic;

    let databaseSizeBytes: number | null = null;
    if (!this.deps.db.isMemory && this.deps.db.dbPath) {
      try {
        if (fs.existsSync(this.deps.db.dbPath)) {
          databaseSizeBytes = fs.statSync(this.deps.db.dbPath).size;
        }
      } catch {
        databaseSizeBytes = null;
      }
    }

    // 2. Backup, Scheduler, Replication, and Restore Posture
    const localBackups = listDatabaseBackups(this.deps.backupDir, {
      activeRestoreFileName: this.deps.backupRestoreCoordinator.getActiveRestoreFileName(),
      includePartial: true,
    });
    const storageSummary = getBackupStorageSummary(this.deps.backupDir, {
      activeRestoreFileName: this.deps.backupRestoreCoordinator.getActiveRestoreFileName(),
    });
    const retentionPolicy = dbOk
      ? getBackupRetentionPolicy(this.deps.db)
      : DEFAULT_BACKUP_RETENTION_POLICY;
    const storageCapacityBytes = Math.max(
      1,
      retentionPolicy.maxTotalBytes || DEFAULT_BACKUP_RETENTION_POLICY.maxTotalBytes
    );
    const storageUtilizationPercent =
      Math.round((storageSummary.totalBytes / storageCapacityBytes) * 1000) / 10;

    let storageState: OperationalHealthState = 'healthy';
    if (storageUtilizationPercent >= alertCfg.storageCriticalPercent) {
      storageState = 'unhealthy';
    } else if (storageUtilizationPercent >= alertCfg.storageWarnPercent) {
      storageState = 'degraded';
    }

    const latestAnyBackup = localBackups[0] ?? null;
    const verifiedCompleteBackups = localBackups.filter(
      (b) => b.status === 'complete' && b.hasManifest && Boolean(b.sha256)
    );
    const latestVerifiedBackup = verifiedCompleteBackups[0] ?? null;

    const latestKnownGoodCreatedAt =
      latestVerifiedBackup?.createdAt ?? storageSummary.latestKnownGoodCreatedAt;
    let backupAgeHours: number | null = null;
    if (latestKnownGoodCreatedAt) {
      const parsedMs = Date.parse(latestKnownGoodCreatedAt);
      if (Number.isFinite(parsedMs)) {
        backupAgeHours = Math.max(
          0,
          Math.round(((nowMs - parsedMs) / (1000 * 60 * 60)) * 100) / 100
        );
      }
    }

    const rpoTargetHours = alertCfg.rpoMaxAgeHours;
    const rpoBreached =
      backupAgeHours !== null && backupAgeHours > rpoTargetHours;
    const rpoWarning =
      backupAgeHours !== null &&
      !rpoBreached &&
      backupAgeHours >= rpoTargetHours * 0.75;

    const schedulerStatus = this.deps.backupScheduler.getStatus();
    const scheduleHistory = this.deps.backupScheduler.getHistory(50);
    const consecutiveScheduledFailures = countLeadingFailures(
      scheduleHistory,
      (r) => r.status === 'failed' || r.status === 'interrupted',
      (r) => r.status === 'succeeded'
    );
    const interruptedScheduledRuns = scheduleHistory.filter(
      (r) => r.status === 'interrupted'
    ).length;

    const remoteStatus = this.deps.backupReplicationManager.getSanitizedRemoteStatus();
    const replicationHistory = this.deps.backupReplicationManager.getReplicationHistory(100);
    const latestVerifiedReplication =
      replicationHistory.find((r) => r.status === 'verified') ?? null;
    const latestCompletedReplication =
      replicationHistory.find(
        (r) => r.status === 'verified' || r.status === 'verifying'
      ) ?? null;
    const pendingReplicationCount = replicationHistory.filter(
      (r) => r.status === 'eligible' || r.status === 'uploading' || r.status === 'verifying'
    ).length;
    const failedReplicationCount = replicationHistory.filter(
      (r) => r.status === 'failed'
    ).length;
    const interruptedReplicationCount = replicationHistory.filter(
      (r) => r.status === 'interrupted'
    ).length;
    const consecutiveReplicationFailures = countLeadingFailures(
      replicationHistory,
      (r) => r.status === 'failed' || r.status === 'interrupted',
      (r) => r.status === 'verified'
    );
    const latestFailedReplication =
      replicationHistory.find(
        (r) => r.status === 'failed' || r.status === 'interrupted'
      ) ?? null;

    const restoreHistory = this.deps.backupRestoreCoordinator.getRestoreHistory(50);
    const lastSucceededRestore =
      restoreHistory.find((r) => r.status === 'succeeded') ?? null;
    const recentFailedOrRolledBackRestores = restoreHistory.filter(
      (r) => r.status === 'failed' || r.status === 'rolled_back'
    );

    const backupPosture: BackupMonitoringPosture = {
      evaluatedAt: nowIso,
      local: {
        totalBackups: storageSummary.totalBackups,
        completeBackups: storageSummary.completeBackups,
        partialBackups: storageSummary.partialBackups,
        lastBackupCreatedAt: latestAnyBackup?.createdAt ?? null,
        lastBackupVerifiedAt: latestVerifiedBackup?.createdAt ?? null,
        lastBackupId: latestAnyBackup?.backupId ?? null,
        lastBackupFileName: latestAnyBackup?.fileName ?? null,
        latestKnownGoodBackupId: storageSummary.latestKnownGoodBackupId,
        latestKnownGoodFileName: storageSummary.latestKnownGoodFileName,
        latestKnownGoodCreatedAt,
        backupAgeHours,
        rpoTargetHours,
        rpoBreached,
        rpoWarning,
        storageUsedBytes: storageSummary.totalBytes,
        storageCapacityBytes,
        storageUtilizationPercent,
        storageThresholdState: storageState,
      },
      scheduler: {
        enabled: schedulerStatus.config.enabled,
        running: schedulerStatus.running,
        inProgress: schedulerStatus.inProgress,
        frequency: schedulerStatus.config.frequency,
        timezone: schedulerStatus.config.timezone,
        nextScheduledBackupAt: schedulerStatus.nextScheduledRunAt,
        lastScheduledRunAt: schedulerStatus.lastRun?.startedAt ?? null,
        lastScheduledRunStatus: schedulerStatus.lastRun?.status ?? null,
        lastSuccessfulScheduledBackupAt:
          schedulerStatus.lastSuccessfulRun?.completedAt ??
          schedulerStatus.lastSuccessfulRun?.startedAt ??
          null,
        missedSchedulePending: schedulerStatus.missedSchedulePending,
        consecutiveScheduledFailures,
        interruptedRunsCount: interruptedScheduledRuns,
      },
      replication: {
        enabled: remoteStatus.enabled,
        configured: remoteStatus.configured,
        inProgress: this.deps.backupReplicationManager.isReplicationInProgress(),
        lastReplicatedAt: latestCompletedReplication?.completedAt ?? latestCompletedReplication?.updatedAt ?? null,
        lastRemoteVerifiedAt: latestVerifiedReplication?.verifiedAt ?? null,
        latestKnownGoodRemoteBackupId: latestVerifiedReplication?.backupId ?? null,
        latestKnownGoodRemoteFileName: latestVerifiedReplication?.fileName ?? null,
        pendingQueueCount: pendingReplicationCount,
        failedAttemptsCount: failedReplicationCount,
        interruptedCount: interruptedReplicationCount,
        consecutiveFailures: consecutiveReplicationFailures,
        lastErrorCategory: sanitizeErrorCategory(latestFailedReplication?.errorCode),
      },
      recovery: {
        restoreInProgress,
        activeRestoreFileName:
          this.deps.backupRestoreCoordinator.getActiveRestoreFileName(),
        lastRestoreCompletedAt: lastSucceededRestore?.completedAt ?? null,
        lastRestoreStatus: restoreHistory[0]?.status ?? null,
        recentFailedOrRolledBackCount: recentFailedOrRolledBackRestores.length,
        interruptedRestoresOnBoot:
          this.deps.backupRestoreCoordinator.recoveredInterruptedRestoresOnBoot,
      },
    };

    // 3. Background Worker Observability (with Heartbeat Expiration Detection)
    const heartbeatLimitSec = Math.max(30, alertCfg.workerHeartbeatTimeoutSeconds);
    const workers = this.collectWorkers(
      nowMs,
      heartbeatLimitSec,
      backupPosture,
      scheduleHistory,
      replicationHistory,
      restoreHistory
    );

    // 4. SecretVault Readiness
    const vaultStatus = this.deps.secretVault.getStatus();
    let encryptedRecordsExist = false;
    if (dbOk) {
      try {
        const counts = this.deps.db.getTableCounts();
        encryptedRecordsExist =
          (counts.ai_providers ?? 0) > 0 ||
          (counts.slack_integrations ?? 0) > 0 ||
          (counts.splunk_integrations ?? 0) > 0 ||
          (counts.splunk_es_integrations ?? 0) > 0;
      } catch {
        encryptedRecordsExist = false;
      }
    }
    let vaultState: OperationalHealthState = 'healthy';
    let vaultSummary = 'SecretVault AES-256-GCM master key configured and valid.';
    if (!vaultStatus.configured) {
      vaultState = encryptedRecordsExist ? 'unhealthy' : 'degraded';
      vaultSummary = encryptedRecordsExist
        ? 'SOVAEYE_PROVIDER_SECRET_KEY is missing while encrypted integration records exist.'
        : 'SOVAEYE_PROVIDER_SECRET_KEY is not configured; encrypted credential storage is disabled.';
    } else if (!vaultStatus.valid) {
      vaultState = 'unhealthy';
      vaultSummary =
        'SOVAEYE_PROVIDER_SECRET_KEY is invalid; SecretVault cannot encrypt or decrypt secrets.';
    }

    // 5. Integration Health (Optional — failure NEVER marks entire app unhealthy)
    const integrations = this.collectIntegrations(dbOk, remoteStatus);
    const configuredIntegrations = integrations.filter((i) => i.state !== 'disabled');
    const degradedIntegrations = configuredIntegrations.filter(
      (i) => i.state === 'degraded' || i.state === 'unhealthy'
    );
    let integrationsComponentState: OperationalHealthState = 'disabled';
    let integrationsSummary = 'No optional external integrations are currently configured.';
    if (configuredIntegrations.length > 0) {
      if (degradedIntegrations.length > 0) {
        integrationsComponentState = 'degraded';
        integrationsSummary = `${degradedIntegrations.length} of ${configuredIntegrations.length} configured optional integration group(s) degraded (${degradedIntegrations.map((i) => i.label).join(', ')}). Core platform remains operational.`;
      } else {
        integrationsComponentState = 'healthy';
        integrationsSummary = `All ${configuredIntegrations.length} configured integration group(s) reporting healthy or ready.`;
      }
    }

    // 6. Build the 11 Unified Health Components
    const deliveryWorker = workers.find((w) => w.workerId === 'webhook_delivery_worker')!;
    const schedulerWorker = workers.find((w) => w.workerId === 'backup_scheduler')!;

    const anyWorkerUnhealthy = workers.some((w) => w.healthState === 'unhealthy');
    const anyWorkerDegraded = workers.some((w) => w.healthState === 'degraded');
    const backgroundWorkersState: OperationalHealthState = anyWorkerUnhealthy
      ? 'unhealthy'
      : anyWorkerDegraded
        ? 'degraded'
        : 'healthy';

    let backupSchedulerState: OperationalHealthState = 'disabled';
    let backupSchedulerSummary = 'Automated backup scheduling is disabled.';
    if (schedulerStatus.config.enabled) {
      if (!schedulerStatus.running) {
        backupSchedulerState = 'unhealthy';
        backupSchedulerSummary =
          'Backup schedule is enabled but the BackupScheduler worker is stopped.';
      } else if (schedulerWorker.heartbeatStale) {
        backupSchedulerState = 'degraded';
        backupSchedulerSummary =
          'BackupScheduler heartbeat is stale beyond the configured threshold.';
      } else if (consecutiveScheduledFailures > 0) {
        backupSchedulerState = 'degraded';
        backupSchedulerSummary = `Last ${consecutiveScheduledFailures} scheduled backup run(s) failed or were interrupted.`;
      } else if (schedulerStatus.missedSchedulePending) {
        backupSchedulerState = 'degraded';
        backupSchedulerSummary =
          'A scheduled backup window was missed and is pending recovery.';
      } else {
        backupSchedulerState = 'healthy';
        backupSchedulerSummary = schedulerStatus.nextScheduledRunAt
          ? `Scheduler active (${schedulerStatus.config.frequency}); next run at ${schedulerStatus.nextScheduledRunAt}.`
          : `Scheduler active (${schedulerStatus.config.frequency}).`;
      }
    }

    let backupFreshnessState: OperationalHealthState = 'healthy';
    let backupFreshnessSummary = 'Latest verified local backup is within the configured RPO.';
    if (!latestVerifiedBackup) {
      backupFreshnessState = 'degraded';
      backupFreshnessSummary =
        'No verified local backup exists yet; create or schedule a baseline backup.';
    } else if (rpoBreached) {
      backupFreshnessState = 'degraded';
      backupFreshnessSummary = `Latest verified local backup is ${backupAgeHours}h old, exceeding RPO target of ${rpoTargetHours}h.`;
    } else if (rpoWarning) {
      backupFreshnessState = 'degraded';
      backupFreshnessSummary = `Latest verified local backup is ${backupAgeHours}h old (approaching ${rpoTargetHours}h RPO target).`;
    } else {
      backupFreshnessSummary = `Latest verified local backup (${latestVerifiedBackup.backupId}) is ${backupAgeHours ?? 0}h old (RPO target ${rpoTargetHours}h).`;
    }

    let replicationComponentState: OperationalHealthState = 'disabled';
    let replicationSummary = 'Off-site remote backup replication is disabled.';
    if (remoteStatus.enabled) {
      if (!remoteStatus.configured) {
        replicationComponentState = 'degraded';
        replicationSummary =
          'Remote backup storage is enabled but configuration or credentials are incomplete.';
      } else if (consecutiveReplicationFailures > 0) {
        replicationComponentState = 'degraded';
        replicationSummary = `Recent off-site replication failed (${consecutiveReplicationFailures} consecutive failure(s), category: ${backupPosture.replication.lastErrorCategory ?? 'unknown'}).`;
      } else if (interruptedReplicationCount > 0 && !latestVerifiedReplication) {
        replicationComponentState = 'degraded';
        replicationSummary = `${interruptedReplicationCount} interrupted replication(s) detected; verify or retry explicitly.`;
      } else if (latestVerifiedReplication) {
        replicationComponentState = 'healthy';
        replicationSummary = `Latest off-site backup (${latestVerifiedReplication.backupId}) verified at ${latestVerifiedReplication.verifiedAt}.`;
      } else {
        replicationComponentState = 'healthy';
        replicationSummary =
          'Remote storage configured and ready; awaiting first off-site replication.';
      }
    }

    let recoveryComponentState: OperationalHealthState = 'healthy';
    let recoverySummary = latestVerifiedBackup
      ? `Restore coordinator ready with verified recovery point (${latestVerifiedBackup.backupId}).`
      : 'Restore coordinator idle; no verified local recovery point recorded yet.';
    if (restoreInProgress) {
      recoveryComponentState = 'degraded';
      recoverySummary = `Database restore currently in progress (${backupPosture.recovery.activeRestoreFileName ?? 'active'}); traffic write-frozen.`;
    } else if (
      restoreHistory[0] &&
      (restoreHistory[0].status === 'failed' || restoreHistory[0].status === 'rolled_back')
    ) {
      recoveryComponentState = 'degraded';
      recoverySummary = `Most recent restore attempt (${restoreHistory[0].restoreId}) ended in status "${restoreHistory[0].status}".`;
    } else if (backupPosture.recovery.interruptedRestoresOnBoot > 0) {
      recoveryComponentState = 'degraded';
      recoverySummary = `${backupPosture.recovery.interruptedRestoresOnBoot} interrupted restore record(s) reconciled on startup.`;
    }

    const readinessState: OperationalHealthState = ready
      ? 'healthy'
      : restoreInProgress
        ? 'degraded'
        : 'unhealthy';

    const components: ComponentHealthCheck[] = [
      {
        id: 'process_liveness',
        label: 'Process Liveness',
        state: 'healthy',
        critical: true,
        summary: `Node.js runtime responsive (uptime ${uptimeSeconds}s).`,
        checkedAt: nowIso,
        drilldownTarget: 'system_ops',
        details: {
          uptimeSeconds,
          shuttingDown,
        },
      },
      {
        id: 'application_readiness',
        label: 'Application Readiness',
        state: readinessState,
        critical: true,
        summary: ready
          ? 'Accepting requests with verified SQLite connectivity and migrations.'
          : restoreInProgress
            ? 'Temporarily write-frozen during controlled database restore.'
            : 'Application is not ready to serve traffic.',
        checkedAt: nowIso,
        drilldownTarget: 'system_ops',
        details: {
          ready,
          acceptingTraffic,
          database: dbOk ? 'ok' : 'unavailable',
          migrations: migrationsOk ? 'ok' : 'uninitialized',
        },
      },
      {
        id: 'database_integrity',
        label: 'Database Integrity',
        state: dbOk && migrationsOk ? 'healthy' : 'unhealthy',
        critical: true,
        summary:
          dbOk && migrationsOk
            ? `SQLite (${this.deps.db.isMemory ? 'memory' : 'WAL'}) online at schema v${schemaVersion}.`
            : 'SQLite database is unavailable or schema is uninitialized.',
        checkedAt: nowIso,
        drilldownTarget: 'system_ops',
        details: {
          open: dbOpen,
          pingOk: dbOk,
          schemaVersion,
          storageMode: this.deps.db.isMemory ? 'memory' : 'sqlite_wal',
          sizeBytes: databaseSizeBytes,
        },
      },
      {
        id: 'background_workers',
        label: 'Background Workers',
        state: backgroundWorkersState,
        critical: true,
        summary:
          backgroundWorkersState === 'healthy'
            ? `All active background workers healthy (Delivery worker: ${deliveryWorker.state}, Scheduler: ${schedulerWorker.state}).`
            : backgroundWorkersState === 'unhealthy'
              ? 'One or more enabled background workers are stopped.'
              : 'One or more background workers report stale heartbeats or recent failures.',
        checkedAt: nowIso,
        drilldownTarget: 'system_ops',
        details: {
          totalWorkers: workers.length,
          runningCount: workers.filter((w) => w.running).length,
          staleHeartbeatCount: workers.filter((w) => w.heartbeatStale).length,
        },
      },
      {
        id: 'backup_scheduler',
        label: 'Backup Scheduler',
        state: backupSchedulerState,
        critical: false,
        summary: backupSchedulerSummary,
        checkedAt: nowIso,
        drilldownTarget: 'backup_recovery',
        details: {
          enabled: schedulerStatus.config.enabled,
          running: schedulerStatus.running,
          missedSchedulePending: schedulerStatus.missedSchedulePending,
          consecutiveFailures: consecutiveScheduledFailures,
          nextScheduledRunAt: schedulerStatus.nextScheduledRunAt,
        },
      },
      {
        id: 'backup_freshness',
        label: 'Backup Freshness & RPO',
        state: backupFreshnessState,
        critical: false,
        summary: backupFreshnessSummary,
        checkedAt: nowIso,
        drilldownTarget: 'backup_recovery',
        details: {
          completeBackups: storageSummary.completeBackups,
          backupAgeHours,
          rpoTargetHours,
          rpoBreached,
        },
      },
      {
        id: 'remote_replication',
        label: 'Off-Site Replication',
        state: replicationComponentState,
        critical: false,
        summary: replicationSummary,
        checkedAt: nowIso,
        drilldownTarget: 'backup_recovery',
        details: {
          enabled: remoteStatus.enabled,
          configured: remoteStatus.configured,
          pendingQueueCount: pendingReplicationCount,
          failedAttemptsCount: failedReplicationCount,
          interruptedCount: interruptedReplicationCount,
        },
      },
      {
        id: 'storage_capacity',
        label: 'Backup Storage Capacity',
        state: storageState,
        critical: true,
        summary: `Local backup storage at ${storageUtilizationPercent}% of configured cap (${storageSummary.totalBytes} / ${storageCapacityBytes} bytes).`,
        checkedAt: nowIso,
        drilldownTarget: 'backup_recovery',
        details: {
          usedBytes: storageSummary.totalBytes,
          capacityBytes: storageCapacityBytes,
          utilizationPercent: storageUtilizationPercent,
          warnPercent: alertCfg.storageWarnPercent,
          criticalPercent: alertCfg.storageCriticalPercent,
        },
      },
      {
        id: 'secret_vault',
        label: 'SecretVault Readiness',
        state: vaultState,
        critical: encryptedRecordsExist || (vaultStatus.configured && !vaultStatus.valid),
        summary: vaultSummary,
        checkedAt: nowIso,
        drilldownTarget: 'platform_config',
        details: {
          configured: vaultStatus.configured,
          valid: vaultStatus.valid,
          previousKeyConfigured: vaultStatus.previousKeyConfigured,
          keyFingerprint: vaultStatus.keyFingerprint,
        },
      },
      {
        id: 'integrations',
        label: 'External Integrations',
        state: integrationsComponentState,
        critical: false,
        summary: integrationsSummary,
        checkedAt: nowIso,
        drilldownTarget: 'integrations',
        details: {
          configuredGroups: configuredIntegrations.length,
          degradedGroups: degradedIntegrations.length,
        },
      },
      {
        id: 'recovery_subsystem',
        label: 'Recovery Subsystem',
        state: recoveryComponentState,
        critical: false,
        summary: recoverySummary,
        checkedAt: nowIso,
        drilldownTarget: 'backup_recovery',
        details: {
          restoreInProgress,
          recentFailedOrRolledBackCount: recentFailedOrRolledBackRestores.length,
          hasVerifiedLocalRecoveryPoint: Boolean(latestVerifiedBackup),
          hasVerifiedRemoteRecoveryPoint: Boolean(latestVerifiedReplication),
        },
      },
    ];

    // 7. Compute Overall Unified Health State
    // Optional integration failures NEVER drive overallState to 'unhealthy'.
    const hasCriticalUnhealthy = components.some(
      (c) => c.critical && c.state === 'unhealthy'
    );
    const hasAnyDegradedOrNonCriticalUnhealthy = components.some(
      (c) => c.state === 'degraded' || (!c.critical && c.state === 'unhealthy')
    );
    const hasAnyUnknown = components.some((c) => c.state === 'unknown');

    let overallState: OperationalHealthState = 'healthy';
    if (hasCriticalUnhealthy) {
      overallState = 'unhealthy';
    } else if (hasAnyDegradedOrNonCriticalUnhealthy) {
      overallState = 'degraded';
    } else if (hasAnyUnknown) {
      overallState = 'unknown';
    }

    const summaryCounts = {
      healthy: components.filter((c) => c.state === 'healthy').length,
      degraded: components.filter((c) => c.state === 'degraded').length,
      unhealthy: components.filter((c) => c.state === 'unhealthy').length,
      unknown: components.filter((c) => c.state === 'unknown').length,
      disabled: components.filter((c) => c.state === 'disabled').length,
    };

    return {
      evaluatedAt: nowIso,
      app: 'SoVaEye',
      version: '1.0.1',
      uptimeSeconds,
      overallState,
      liveness: {
        alive: true,
        state: 'healthy',
        uptimeSeconds,
      },
      readiness: {
        ready,
        state: readinessState,
        checks: {
          database: dbOk ? 'ok' : 'unavailable',
          migrations: migrationsOk ? 'ok' : 'uninitialized',
          acceptingTraffic,
        },
      },
      components,
      workers,
      backupPosture,
      integrations,
      storage: {
        backupUsedBytes: storageSummary.totalBytes,
        backupCapacityBytes: storageCapacityBytes,
        utilizationPercent: storageUtilizationPercent,
        warnPercent: alertCfg.storageWarnPercent,
        criticalPercent: alertCfg.storageCriticalPercent,
        state: storageState,
        databaseSizeBytes,
      },
      summaryCounts,
    };
  }

  private collectWorkers(
    nowMs: number,
    heartbeatTimeoutSeconds: number,
    backupPosture: BackupMonitoringPosture,
    scheduleHistory: ReturnType<BackupScheduler['getHistory']>,
    replicationHistory: ReturnType<BackupReplicationManager['getReplicationHistory']>,
    restoreHistory: ReturnType<BackupRestoreCoordinator['getRestoreHistory']>
  ): WorkerObservabilityRecord[] {
    const workers: WorkerObservabilityRecord[] = [];

    // 1. Webhook Delivery Worker
    const dHealth = this.deps.deliveryEngine.getHealth();
    const dStats = this.deps.deliveryEngine.getStats();
    const dHeartbeat = dHealth.lastPollAt;
    const dHeartbeatAgeSec =
      dHeartbeat && Number.isFinite(Date.parse(dHeartbeat))
        ? Math.max(0, Math.round((nowMs - Date.parse(dHeartbeat)) / 1000))
        : null;
    const dHeartbeatStale =
      dHealth.workerEnabled &&
      dHealth.workerRunning &&
      dHeartbeatAgeSec !== null &&
      dHeartbeatAgeSec > heartbeatTimeoutSeconds;

    let dState: WorkerOperationalState = 'running';
    let dHealthState: OperationalHealthState = 'healthy';
    if (!dHealth.workerEnabled) {
      dState = 'disabled';
      dHealthState = 'disabled';
    } else if (!dHealth.workerRunning) {
      dState = 'stopped';
      dHealthState = 'unhealthy';
    } else if (dHeartbeatStale) {
      dState = 'degraded';
      dHealthState = 'degraded';
    } else if (dHealth.deadLetterCount > 0) {
      dState = 'degraded';
      dHealthState = 'degraded';
    } else if (dHealth.inFlightCount > 0) {
      dState = 'busy';
    } else {
      dState = 'running';
    }

    workers.push({
      workerId: 'webhook_delivery_worker',
      label: 'Webhook Delivery Worker',
      state: dState,
      healthState: dHealthState,
      enabled: dHealth.workerEnabled,
      running: dHealth.workerRunning,
      lastHeartbeatAt: dHeartbeat,
      heartbeatAgeSeconds: dHeartbeatAgeSec,
      heartbeatStale: dHeartbeatStale,
      lastSuccessAt: dHealth.lastProcessedAt,
      consecutiveFailures: dHealth.deadLetterCount,
      currentWorkload: dHealth.inFlightCount,
      maxConcurrency: dHealth.maxConcurrency,
      queueDepth: dHealth.queuedCount + dHealth.retryScheduledCount,
      lastProcessingDurationMs: null,
      lastErrorCategory:
        dHealth.deadLetterCount > 0
          ? 'DELIVERY_DEAD_LETTER'
          : dStats.last24HoursFailed > 0
            ? 'DELIVERY_RETRY_FAILURES'
            : null,
      recoveredOnBoot: dHealth.recoveredOrphansOnBoot,
    });

    // 2. Backup Scheduler Worker
    const schedRunning = this.deps.backupScheduler.isRunning();
    const schedConfig = this.deps.backupScheduler.getConfig();
    const schedHeartbeat = this.deps.backupScheduler.getLastHeartbeatAt();
    const schedHeartbeatAgeSec =
      schedHeartbeat && Number.isFinite(Date.parse(schedHeartbeat))
        ? Math.max(0, Math.round((nowMs - Date.parse(schedHeartbeat)) / 1000))
        : null;
    const schedHeartbeatStale =
      schedConfig.enabled &&
      schedRunning &&
      schedHeartbeatAgeSec !== null &&
      schedHeartbeatAgeSec > heartbeatTimeoutSeconds;

    let schedState: WorkerOperationalState = 'idle';
    let schedHealthState: OperationalHealthState = 'healthy';
    if (!schedConfig.enabled) {
      schedState = schedRunning ? 'idle' : 'disabled';
      schedHealthState = 'disabled';
    } else if (!schedRunning) {
      schedState = 'stopped';
      schedHealthState = 'unhealthy';
    } else if (schedHeartbeatStale) {
      schedState = 'degraded';
      schedHealthState = 'degraded';
    } else if (backupPosture.scheduler.consecutiveScheduledFailures > 0) {
      schedState = 'degraded';
      schedHealthState = 'degraded';
    } else if (this.deps.backupScheduler.isBackupInProgress()) {
      schedState = 'busy';
    } else {
      schedState = 'running';
    }

    const lastSchedRun = scheduleHistory[0] ?? null;
    workers.push({
      workerId: 'backup_scheduler',
      label: 'Backup Scheduler',
      state: schedState,
      healthState: schedHealthState,
      enabled: schedConfig.enabled,
      running: schedRunning,
      lastHeartbeatAt: schedHeartbeat,
      heartbeatAgeSeconds: schedHeartbeatAgeSec,
      heartbeatStale: schedHeartbeatStale,
      lastSuccessAt: backupPosture.scheduler.lastSuccessfulScheduledBackupAt,
      consecutiveFailures: backupPosture.scheduler.consecutiveScheduledFailures,
      currentWorkload: this.deps.backupScheduler.isBackupInProgress() ? 1 : 0,
      maxConcurrency: 1,
      queueDepth: backupPosture.scheduler.missedSchedulePending ? 1 : 0,
      lastProcessingDurationMs: lastSchedRun
        ? durationMsBetween(lastSchedRun.startedAt, lastSchedRun.completedAt)
        : null,
      lastErrorCategory: sanitizeErrorCategory(lastSchedRun?.errorCode),
      recoveredOnBoot: this.deps.backupScheduler.recoveredInterruptedRunsOnBoot,
    });

    // 3. Backup Replication Worker
    const repEnabled = backupPosture.replication.enabled;
    const repInProgress = backupPosture.replication.inProgress;
    const lastRep = replicationHistory[0] ?? null;
    let repState: WorkerOperationalState = 'disabled';
    let repHealthState: OperationalHealthState = 'disabled';
    if (repEnabled) {
      if (repInProgress) {
        repState = 'busy';
        repHealthState = 'healthy';
      } else if (
        !backupPosture.replication.configured ||
        backupPosture.replication.consecutiveFailures > 0
      ) {
        repState = 'degraded';
        repHealthState = 'degraded';
      } else {
        repState = 'idle';
        repHealthState = 'healthy';
      }
    }

    workers.push({
      workerId: 'backup_replication_worker',
      label: 'Backup Replication Worker',
      state: repState,
      healthState: repHealthState,
      enabled: repEnabled,
      running: repEnabled,
      lastHeartbeatAt: lastRep?.updatedAt ?? null,
      heartbeatAgeSeconds:
        lastRep?.updatedAt && Number.isFinite(Date.parse(lastRep.updatedAt))
          ? Math.max(0, Math.round((nowMs - Date.parse(lastRep.updatedAt)) / 1000))
          : null,
      heartbeatStale: false,
      lastSuccessAt: backupPosture.replication.lastRemoteVerifiedAt,
      consecutiveFailures: backupPosture.replication.consecutiveFailures,
      currentWorkload: repInProgress ? 1 : 0,
      maxConcurrency: 1,
      queueDepth: backupPosture.replication.pendingQueueCount,
      lastProcessingDurationMs: lastRep
        ? durationMsBetween(lastRep.startedAt, lastRep.completedAt)
        : null,
      lastErrorCategory: backupPosture.replication.lastErrorCategory,
      recoveredOnBoot:
        this.deps.backupReplicationManager.recoveredInterruptedReplicationsOnBoot,
    });

    // 4. Restore Coordinator
    const restoreBusy = this.deps.backupRestoreCoordinator.isRestoreInProgress();
    const lastRestore = restoreHistory[0] ?? null;
    const restoreConsecutiveFailures = countLeadingFailures(
      restoreHistory,
      (r) => r.status === 'failed' || r.status === 'rolled_back',
      (r) => r.status === 'succeeded'
    );
    const restoreState: WorkerOperationalState = restoreBusy
      ? 'busy'
      : restoreConsecutiveFailures > 0
        ? 'degraded'
        : 'idle';
    const restoreHealthState: OperationalHealthState =
      restoreBusy || restoreConsecutiveFailures > 0 ? 'degraded' : 'healthy';

    workers.push({
      workerId: 'restore_coordinator',
      label: 'Restore Coordinator',
      state: restoreState,
      healthState: restoreHealthState,
      enabled: true,
      running: true,
      lastHeartbeatAt: lastRestore?.completedAt ?? lastRestore?.startedAt ?? null,
      heartbeatAgeSeconds: null,
      heartbeatStale: false,
      lastSuccessAt: backupPosture.recovery.lastRestoreCompletedAt,
      consecutiveFailures: restoreConsecutiveFailures,
      currentWorkload: restoreBusy ? 1 : 0,
      maxConcurrency: 1,
      queueDepth: 0,
      lastProcessingDurationMs: lastRestore
        ? durationMsBetween(lastRestore.startedAt, lastRestore.completedAt)
        : null,
      lastErrorCategory: sanitizeErrorCategory(lastRestore?.errorCode),
      recoveredOnBoot:
        this.deps.backupRestoreCoordinator.recoveredInterruptedRestoresOnBoot,
    });

    // 5. Assessment Execution Manager
    const activeAssessments = this.deps.assessmentManager.getActiveCount();
    const maxAssessments = this.deps.assessmentManager.getMaxConcurrent();
    const assessCounts: Record<string, number> = this.deps.db.isOpen()
      ? this.deps.assessmentManager.getStatusCounts()
      : {};
    workers.push({
      workerId: 'assessment_executor',
      label: 'Assessment Execution Manager',
      state: activeAssessments > 0 ? 'busy' : 'idle',
      healthState: this.deps.db.isOpen() ? 'healthy' : 'unhealthy',
      enabled: true,
      running: this.deps.db.isOpen(),
      lastHeartbeatAt: new Date(nowMs).toISOString(),
      heartbeatAgeSeconds: 0,
      heartbeatStale: false,
      lastSuccessAt: null,
      consecutiveFailures: 0,
      currentWorkload: activeAssessments,
      maxConcurrency: maxAssessments,
      queueDepth: assessCounts.queued ?? 0,
      lastProcessingDurationMs: null,
      lastErrorCategory: null,
      recoveredOnBoot: this.deps.recoveredOrphansOnBoot,
    });

    // 6. Simulation Execution Manager
    const activeSims = this.deps.simulationManager.getActiveCount();
    const maxSims = this.deps.simulationManager.getMaxConcurrent();
    workers.push({
      workerId: 'simulation_executor',
      label: 'Simulation Execution Manager',
      state: activeSims > 0 ? 'busy' : 'idle',
      healthState: this.deps.db.isOpen() ? 'healthy' : 'unhealthy',
      enabled: true,
      running: this.deps.db.isOpen(),
      lastHeartbeatAt: new Date(nowMs).toISOString(),
      heartbeatAgeSeconds: 0,
      heartbeatStale: false,
      lastSuccessAt: null,
      consecutiveFailures: 0,
      currentWorkload: activeSims,
      maxConcurrency: maxSims,
      queueDepth: 0,
      lastProcessingDurationMs: null,
      lastErrorCategory: null,
      recoveredOnBoot: this.deps.recoveredSimulationOrphansOnBoot,
    });

    return workers;
  }

  private collectIntegrations(
    dbOk: boolean,
    remoteStatus: ReturnType<BackupReplicationManager['getSanitizedRemoteStatus']>
  ): IntegrationHealthEntry[] {
    const entries: IntegrationHealthEntry[] = [];

    // AI Providers
    if (dbOk) {
      const aiSummary = this.deps.aiProviders.getSummary();
      let aiState: OperationalHealthState = 'disabled';
      let aiText = 'No managed AI providers configured.';
      if (aiSummary.total > 0) {
        if (aiSummary.enabled === 0) {
          aiState = 'disabled';
          aiText = `${aiSummary.total} provider(s) registered, none enabled.`;
        } else if (aiSummary.failed > 0) {
          aiState = 'degraded';
          aiText = `${aiSummary.failed} of ${aiSummary.enabled} enabled AI provider(s) reporting failed health checks.`;
        } else {
          aiState = 'healthy';
          aiText = `${aiSummary.enabled} AI provider(s) enabled (${aiSummary.healthy} verified).`;
        }
      }
      entries.push({
        id: 'ai_providers',
        label: 'AI Providers',
        optional: true,
        configuredCount: aiSummary.total,
        enabledCount: aiSummary.enabled,
        healthyCount: aiSummary.healthy,
        degradedCount: aiSummary.failed,
        state: aiState,
        summary: aiText,
        lastCheckedAt: null,
        drilldownTarget: 'ai_providers',
      });

      // Slack
      const slackSummary = this.deps.slackIntegrations.getAdminStatusSummary();
      let slackState: OperationalHealthState = 'disabled';
      let slackText = 'No Slack integrations configured.';
      if (slackSummary.total > 0) {
        if (slackSummary.enabled === 0) {
          slackState = 'disabled';
          slackText = `${slackSummary.total} Slack integration(s) disabled.`;
        } else if (slackSummary.failed > 0) {
          slackState = 'degraded';
          slackText = `${slackSummary.failed} Slack integration(s) reported connectivity errors.`;
        } else {
          slackState = 'healthy';
          slackText = `${slackSummary.enabled} Slack integration(s) enabled (${slackSummary.verified} verified).`;
        }
      }
      entries.push({
        id: 'slack',
        label: 'Slack Webhooks',
        optional: true,
        configuredCount: slackSummary.total,
        enabledCount: slackSummary.enabled,
        healthyCount: slackSummary.verified,
        degradedCount: slackSummary.failed,
        state: slackState,
        summary: slackText,
        lastCheckedAt: null,
        drilldownTarget: 'integrations',
      });

      // Splunk HEC
      const splunkSummary = this.deps.splunkIntegrations.getAdminStatusSummary();
      let splunkState: OperationalHealthState = 'disabled';
      let splunkText = 'No Splunk HEC integrations configured.';
      if (splunkSummary.total > 0) {
        if (splunkSummary.enabled === 0) {
          splunkState = 'disabled';
          splunkText = `${splunkSummary.total} Splunk HEC destination(s) disabled.`;
        } else if (splunkSummary.failed > 0) {
          splunkState = 'degraded';
          splunkText = `${splunkSummary.failed} Splunk HEC destination(s) reported errors.`;
        } else {
          splunkState = 'healthy';
          splunkText = `${splunkSummary.enabled} Splunk HEC destination(s) enabled (${splunkSummary.verified} verified).`;
        }
      }
      entries.push({
        id: 'splunk_hec',
        label: 'Splunk HEC',
        optional: true,
        configuredCount: splunkSummary.total,
        enabledCount: splunkSummary.enabled,
        healthyCount: splunkSummary.verified,
        degradedCount: splunkSummary.failed,
        state: splunkState,
        summary: splunkText,
        lastCheckedAt: null,
        drilldownTarget: 'integrations',
      });

      // Splunk ES REST
      const esSummary = this.deps.splunkEsIntegrations.getAdminStatusSummary();
      let esState: OperationalHealthState = 'disabled';
      let esText = 'No Splunk ES REST integrations configured.';
      if (esSummary.totalCount > 0) {
        if (esSummary.enabledCount === 0) {
          esState = 'disabled';
          esText = `${esSummary.totalCount} Splunk ES integration(s) disabled.`;
        } else if (esSummary.failingCount > 0) {
          esState = 'degraded';
          esText = `${esSummary.failingCount} Splunk ES integration(s) reported connectivity failures.`;
        } else {
          esState = 'healthy';
          esText = `${esSummary.enabledCount} Splunk ES integration(s) enabled (${esSummary.connectedCount} connected).`;
        }
      }
      entries.push({
        id: 'splunk_es',
        label: 'Splunk Enterprise Security',
        optional: true,
        configuredCount: esSummary.totalCount,
        enabledCount: esSummary.enabledCount,
        healthyCount: esSummary.connectedCount,
        degradedCount: esSummary.failingCount,
        state: esState,
        summary: esText,
        lastCheckedAt: null,
        drilldownTarget: 'integrations',
      });
    }

    // Remote Off-Site Backup Storage
    let remoteState: OperationalHealthState = 'disabled';
    let remoteText = 'Off-site remote backup storage is disabled.';
    if (remoteStatus.enabled) {
      if (!remoteStatus.configured || remoteStatus.configurationError) {
        remoteState = 'degraded';
        remoteText = 'Off-site backup storage enabled with incomplete configuration or credentials.';
      } else if (
        remoteStatus.capabilities &&
        (!remoteStatus.capabilities.reachable || !remoteStatus.capabilities.bucketAccessible)
      ) {
        remoteState = 'degraded';
        remoteText = 'Off-site backup storage failed last connectivity capability check.';
      } else {
        remoteState = 'healthy';
        remoteText = `Off-site S3-compatible backup storage configured (${remoteStatus.bucket || 'bucket set'}).`;
      }
    }
    entries.push({
      id: 'remote_backup_storage',
      label: 'Off-Site Backup Storage',
      optional: true,
      configuredCount: remoteStatus.configured ? 1 : 0,
      enabledCount: remoteStatus.enabled ? 1 : 0,
      healthyCount: remoteState === 'healthy' ? 1 : 0,
      degradedCount: remoteState === 'degraded' ? 1 : 0,
      state: remoteState,
      summary: remoteText,
      lastCheckedAt: remoteStatus.capabilities?.checkedAt ?? null,
      drilldownTarget: 'backup_recovery',
    });

    return entries;
  }
}
