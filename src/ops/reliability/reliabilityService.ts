/**
 * Stage 9H — Authoritative Enterprise Reliability & Resilience Service.
 *
 * Unifies:
 * - Application lifecycle state machine & startup/shutdown drain summaries.
 * - All 8 background worker heartbeats, concurrency, queues, and stale-heartbeat detection.
 * - SQLite database reliability metrics (busy/lock retries, slow ops, WAL, integrity).
 * - External integration failure isolation & circuit breakers (6 integrations).
 * - Safe 9-workflow data consistency inspection & operator reconciliation.
 * - Resource pressure & operational degradation posture (memory, disk, queues).
 * - Bounded recovery event timeline backed by immutable hash-chained audit logging.
 */

import crypto from 'node:crypto';
import type { OperationalDatabase } from '../database';
import type { AuditLogService } from '../auditLog';
import type { ProviderSecretVault } from '../../ai/secretVault';
import type { IamService } from '../../iam/index';
import type { AssessmentLifecycleManager } from '../assessmentManager';
import type { EnterpriseSimulationManager } from '../../infrastructure/index';
import type { AiProviderService } from '../../ai/providerService';
import type { DeliveryEngine } from '../../integrations/delivery/index';
import type { SlackIntegrationService } from '../../integrations/slack/index';
import type {
  SplunkEsIntegrationService,
  SplunkIntegrationService,
} from '../../integrations/splunk/index';
import type { BackupRestoreCoordinator } from '../restoreCoordinator';
import type { BackupReplicationManager } from '../backupReplication';
import type { BackupScheduler } from '../backupScheduler';
import type { ComplianceScheduler, RemediationService } from '../../compliance/index';
import {
  inspectDatabaseAndStorage,
  type StorageCheckFsAdapter,
} from '../installation/databaseStorageChecks';
import { listDatabaseBackups } from '../backupManager';
import { CircuitBreakerRegistry } from './circuitBreaker';
import { inspectDatabaseReliability } from './databaseReliability';
import { RecoveryReconciliationEngine } from './reconciliationEngine';
import type {
  ApplicationLifecyclePhase,
  ApplicationLifecycleSnapshot,
  CircuitBreakerSnapshot,
  DegradedComponentNotice,
  IsolatedIntegrationKey,
  ReconciliationRunReport,
  RecoveryEventRecord,
  ReliabilityHealthStatus,
  ReliabilityOverviewSnapshot,
  ReliabilityWorkerStatus,
  ResourcePressureSnapshot,
  ShutdownDrainSummary,
  StartupComponentOutcome,
} from './types';

const MAX_RECOVERY_EVENTS = 100;
const DEFAULT_MEMORY_WARN_RSS_MB = 768;
const DEFAULT_MEMORY_CRITICAL_RSS_MB = 1536;
const DEFAULT_WEBHOOK_BACKPRESSURE_THRESHOLD = 100;

export interface ObservabilityLoopTelemetry {
  readonly enabled: boolean;
  readonly running: boolean;
  readonly inProgress: boolean;
  readonly intervalMs: number;
  readonly lastHeartbeatAt: string | null;
  readonly lastSuccessAt: string | null;
  readonly consecutiveFailures: number;
  readonly lastErrorSummary: string | null;
}

export interface ReliabilityServiceDeps {
  readonly db: OperationalDatabase;
  readonly backupDir: string;
  readonly auditLog: AuditLogService;
  readonly iamService: IamService;
  readonly secretVault: ProviderSecretVault;
  readonly aiProviders: AiProviderService;
  readonly deliveryEngine: DeliveryEngine;
  readonly slackIntegrations: SlackIntegrationService;
  readonly splunkIntegrations: SplunkIntegrationService;
  readonly splunkEsIntegrations: SplunkEsIntegrationService;
  readonly backupRestoreCoordinator: BackupRestoreCoordinator;
  readonly backupReplicationManager: BackupReplicationManager;
  readonly backupScheduler: BackupScheduler;
  readonly complianceScheduler: ComplianceScheduler;
  readonly remediationService: RemediationService;
  readonly assessmentManager: AssessmentLifecycleManager;
  readonly simulationManager: EnterpriseSimulationManager;
  readonly circuitBreakers: CircuitBreakerRegistry;
  readonly startedAt: string;
  readonly startedAtMs: number;
  readonly isShuttingDown: () => boolean;
  readonly getObservabilityLoopTelemetry: () => ObservabilityLoopTelemetry;
  readonly bootRecoveryTotals: ApplicationLifecycleSnapshot['bootRecoveryTotals'];
  readonly startupComponents: readonly StartupComponentOutcome[];
  readonly fsAdapter?: StorageCheckFsAdapter;
  readonly nowProvider?: () => Date;
  readonly memoryUsageProvider?: () => { rss: number; heapUsed: number; heapTotal: number };
  readonly thresholds?: {
    readonly memoryWarnRssMb?: number;
    readonly memoryCriticalRssMb?: number;
    readonly webhookBackpressureThreshold?: number;
  };
}

function heartbeatAgeSeconds(iso: string | null, nowMs: number): number | null {
  if (!iso) return null;
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return null;
  return Math.max(0, Math.floor((nowMs - parsed) / 1000));
}

export class ReliabilityService {
  private readonly deps: ReliabilityServiceDeps;
  private readonly nowProvider: () => Date;
  private readonly memoryUsageProvider: () => { rss: number; heapUsed: number; heapTotal: number };
  private readonly reconciliationEngine: RecoveryReconciliationEngine;
  private readonly recoveryEvents: RecoveryEventRecord[] = [];
  private lifecyclePhase: ApplicationLifecyclePhase = 'running';
  private lastShutdownSummary: ShutdownDrainSummary | null = null;
  private lastReconciliationReport: ReconciliationRunReport | null = null;

  constructor(deps: ReliabilityServiceDeps) {
    this.deps = deps;
    this.nowProvider = deps.nowProvider ?? (() => new Date());
    this.memoryUsageProvider = deps.memoryUsageProvider ?? (() => process.memoryUsage());
    this.reconciliationEngine = new RecoveryReconciliationEngine({
      db: deps.db,
      backupDir: deps.backupDir,
      auditLog: deps.auditLog,
      iamService: deps.iamService,
      secretVault: deps.secretVault,
      aiProviders: deps.aiProviders,
      deliveryEngine: deps.deliveryEngine,
      slackIntegrations: deps.slackIntegrations,
      splunkIntegrations: deps.splunkIntegrations,
      splunkEsIntegrations: deps.splunkEsIntegrations,
      backupRestoreCoordinator: deps.backupRestoreCoordinator,
      backupReplicationManager: deps.backupReplicationManager,
      backupScheduler: deps.backupScheduler,
      complianceScheduler: deps.complianceScheduler,
      remediationService: deps.remediationService,
      nowProvider: this.nowProvider,
      onRecoveryEvent: (event) => this.recordRecoveryEvent(event),
    });

    // Seed boot recovery timeline entries for any orphans recovered during startup
    this.seedBootRecoveryEvents();
  }

  private seedBootRecoveryEvents(): void {
    const totals = this.deps.bootRecoveryTotals;
    const add = (
      workflow: RecoveryEventRecord['workflow'],
      action: string,
      count: number,
      summary: string
    ) => {
      if (count <= 0) return;
      this.recordRecoveryEvent({
        eventId: `boot_${workflow}_${crypto.randomBytes(3).toString('hex')}`,
        timestamp: this.deps.startedAt,
        trigger: 'boot',
        actorId: 'system:boot-recovery',
        workflow,
        action,
        affectedCount: count,
        outcome: 'reconciled',
        summary,
      });
    };

    add(
      'lifecycle',
      'recover_orphaned_assessments',
      totals.assessments,
      `Marked ${totals.assessments} interrupted assessment(s) as failed on startup.`
    );
    add(
      'lifecycle',
      'recover_orphaned_simulations',
      totals.simulations,
      `Marked ${totals.simulations} interrupted simulation run(s) as failed on startup.`
    );
    add(
      'webhook_delivery',
      'recover_orphaned_deliveries',
      totals.webhookDeliveries,
      `Re-queued or dead-lettered ${totals.webhookDeliveries} interrupted webhook delivery(ies) on startup.`
    );
    add(
      'splunk_es_mutations',
      'recover_orphaned_splunk_es_mutations',
      totals.splunkEsDispatchedReconciliationRequired + totals.splunkEsPendingFailed,
      `Marked ${totals.splunkEsDispatchedReconciliationRequired} dispatched mutation(s) for read-back reconciliation and ${totals.splunkEsPendingFailed} pre-dispatch pending mutation(s) as failed.`
    );
    add(
      'backup_and_restore',
      'recover_interrupted_restores',
      totals.interruptedRestores,
      `Reconciled ${totals.interruptedRestores} interrupted restore ledger record(s) on startup.`
    );
    add(
      'backup_and_restore',
      'recover_interrupted_scheduled_backups',
      totals.interruptedScheduledBackups,
      `Reconciled ${totals.interruptedScheduledBackups} interrupted scheduled backup record(s) on startup.`
    );
    add(
      'offsite_replication',
      'recover_interrupted_replications',
      totals.interruptedReplications,
      `Reconciled ${totals.interruptedReplications} interrupted off-site replication record(s) on startup.`
    );
    add(
      'compliance_runs',
      'recover_interrupted_compliance_runs',
      totals.interruptedComplianceRuns,
      `Reconciled ${totals.interruptedComplianceRuns} interrupted compliance evaluation run(s) on startup.`
    );
  }

  recordRecoveryEvent(event: RecoveryEventRecord): void {
    this.recoveryEvents.unshift(event);
    if (this.recoveryEvents.length > MAX_RECOVERY_EVENTS) {
      this.recoveryEvents.length = MAX_RECOVERY_EVENTS;
    }
  }

  setLifecyclePhase(phase: ApplicationLifecyclePhase): void {
    this.lifecyclePhase = phase;
  }

  recordShutdownSummary(summary: ShutdownDrainSummary): void {
    this.lastShutdownSummary = summary;
    this.lifecyclePhase = 'stopped';
    this.recordRecoveryEvent({
      eventId: `shdn_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
      timestamp: summary.completedAt,
      trigger: 'shutdown',
      actorId: 'system:lifecycle',
      workflow: 'lifecycle',
      action: 'graceful_shutdown',
      affectedCount: summary.cancelledAssessments + summary.cancelledSimulations,
      outcome: summary.timedOut ? 'failed' : 'reconciled',
      summary: `Graceful shutdown (${summary.reason}) completed in ${summary.durationMs}ms${summary.timedOut ? ' (bounded timeout reached)' : ''}.`,
    });
  }

  getCircuitBreakers(): CircuitBreakerRegistry {
    return this.deps.circuitBreakers;
  }

  getWorkerStatuses(): ReliabilityWorkerStatus[] {
    const now = this.nowProvider();
    const nowMs = now.getTime();
    const dbOpen = this.deps.db.isOpen();
    const dHealth = dbOpen
      ? this.deps.deliveryEngine.getHealth()
      : {
          workerRunning: false,
          lastPollAt: null,
          lastProcessedAt: null,
          inFlightCount: 0,
          queuedCount: 0,
          processingCount: 0,
          retryScheduledCount: 0,
          deadLetterCount: 0,
          deliveredLast24h: 0,
          permanentlyFailedCount: 0,
        };
    const dCfg = this.deps.deliveryEngine.config;
    const dAge = heartbeatAgeSeconds(dHealth.lastPollAt, nowMs);
    const dStaleThreshold = Math.max(60, Math.ceil((dCfg.pollIntervalMs / 1000) * 6));
    const dStale = dCfg.workerEnabled && dHealth.workerRunning && dAge !== null && dAge > dStaleThreshold;

    const bSched = this.deps.backupScheduler.getStatus();
    const bHistory = this.deps.backupScheduler.getHistory(25);
    const bFailedCount = bHistory.filter(
      (r) => r.status === 'failed' || r.status === 'interrupted'
    ).length;
    const bConsecFailures = (() => {
      let c = 0;
      for (const r of bHistory) {
        if (r.status === 'succeeded') break;
        if (r.status === 'failed' || r.status === 'interrupted') c += 1;
      }
      return c;
    })();

    const repStatus = this.deps.backupReplicationManager.getSanitizedRemoteStatus();
    const repHistory = this.deps.backupReplicationManager.getReplicationHistory(50);
    const repPending = repHistory.filter(
      (r) => r.status === 'eligible' || r.status === 'uploading' || r.status === 'verifying'
    ).length;
    const repFailed = repHistory.filter(
      (r) => r.status === 'failed' || r.status === 'interrupted'
    ).length;

    const restoreHistory = this.deps.backupRestoreCoordinator.getRestoreHistory(25);
    const restoreFailed = restoreHistory.filter(
      (r) => r.status === 'failed' || r.status === 'rolled_back'
    ).length;
    const restoreInProgress = this.deps.backupRestoreCoordinator.isRestoreInProgress();

    const compStatus = dbOpen
      ? this.deps.complianceScheduler.getStatus()
      : {
          running: false,
          activeEvaluationsCount: 0,
          maxConcurrentEvaluations: 1,
          totalSchedules: 0,
          enabledSchedules: 0,
          schedulesWithMissedRuns: 0,
          recoveredInterruptedOnBoot: 0,
          lastTickAt: null,
        };
    const compRuns = dbOpen
      ? this.deps.complianceScheduler.listRuns(undefined, 25)
      : [];
    const compFailed = compRuns.filter(
      (r) => r.status === 'failed' || r.status === 'interrupted'
    ).length;

    const obsLoop = this.deps.getObservabilityLoopTelemetry();
    const obsAge = heartbeatAgeSeconds(obsLoop.lastHeartbeatAt, nowMs);
    const obsStale =
      obsLoop.enabled &&
      obsLoop.running &&
      obsAge !== null &&
      obsAge > Math.max(120, Math.ceil((obsLoop.intervalMs / 1000) * 3));

    const activeAssessments = this.deps.assessmentManager.getActiveCount();
    const maxAssessments = this.deps.assessmentManager.getMaxConcurrent();
    const activeSimulations = this.deps.simulationManager.getActiveCount();
    const maxSimulations = this.deps.simulationManager.getMaxConcurrent();

    const workers: ReliabilityWorkerStatus[] = [
      {
        workerKey: 'webhook_delivery_worker',
        label: 'Webhook Delivery Worker',
        enabled: dCfg.workerEnabled,
        running: dHealth.workerRunning,
        state: !dCfg.workerEnabled
          ? 'disabled'
          : !dHealth.workerRunning
            ? 'stopped'
            : dStale || dHealth.deadLetterCount > 0
              ? 'degraded'
              : dHealth.inFlightCount > 0
                ? 'busy'
                : 'running',
        health: !dCfg.workerEnabled
          ? 'disabled'
          : !dHealth.workerRunning
            ? 'unhealthy'
            : dStale || dHealth.deadLetterCount > 0
              ? 'degraded'
              : 'healthy',
        inFlightCount: dHealth.inFlightCount,
        maxConcurrency: dCfg.workerConcurrency,
        queueDepth: dHealth.queuedCount + dHealth.retryScheduledCount,
        failedOrDeadLetterCount: dHealth.deadLetterCount,
        consecutiveFailures: 0,
        lastHeartbeatAt: dHealth.lastPollAt,
        heartbeatAgeSeconds: dAge,
        heartbeatStale: dStale,
        lastSuccessAt: dHealth.lastProcessedAt,
        lastErrorSummary:
          dHealth.deadLetterCount > 0
            ? `${dHealth.deadLetterCount} dead-letter delivery(ies) awaiting operator review.`
            : null,
        recoveredOnBootCount: this.deps.bootRecoveryTotals.webhookDeliveries,
        supportsLeaseExpiration: true,
        note: 'Bounded concurrency, exponential backoff with jitter, dead-letter queue, and lease-expiration sweep.',
      },
      {
        workerKey: 'backup_scheduler',
        label: 'Automated Backup Scheduler',
        enabled: bSched.config.enabled,
        running: bSched.running,
        state: !bSched.running
          ? 'stopped'
          : bSched.inProgress
            ? 'busy'
            : bConsecFailures > 0 || bSched.missedSchedulePending
              ? 'degraded'
              : bSched.config.enabled
                ? 'running'
                : 'idle',
        health: !bSched.running
          ? 'degraded'
          : bConsecFailures >= 2
            ? 'unhealthy'
            : bConsecFailures > 0 || bSched.missedSchedulePending
              ? 'degraded'
              : 'healthy',
        inFlightCount: bSched.inProgress ? 1 : 0,
        maxConcurrency: 1,
        queueDepth: bSched.missedSchedulePending ? 1 : 0,
        failedOrDeadLetterCount: bFailedCount,
        consecutiveFailures: bConsecFailures,
        lastHeartbeatAt:
          bSched.lastRun?.completedAt ?? bSched.lastRun?.startedAt ?? this.deps.startedAt,
        heartbeatAgeSeconds: heartbeatAgeSeconds(
          bSched.lastRun?.completedAt ?? bSched.lastRun?.startedAt ?? this.deps.startedAt,
          nowMs
        ),
        heartbeatStale: false,
        lastSuccessAt:
          bSched.lastSuccessfulRun?.completedAt ??
          bSched.lastSuccessfulRun?.startedAt ??
          null,
        lastErrorSummary:
          bConsecFailures > 0
            ? `${bConsecFailures} consecutive scheduled backup failure(s).`
            : bSched.missedSchedulePending
              ? 'Missed backup schedule detected; pending recovery execution.'
              : null,
        recoveredOnBootCount: this.deps.bootRecoveryTotals.interruptedScheduledBackups,
        supportsLeaseExpiration: true,
        note: 'Single-node lease file, missed-schedule recovery, and atomic backup creation.',
      },
      {
        workerKey: 'backup_replication_worker',
        label: 'Off-Site S3 Replication Worker',
        enabled: repStatus.enabled,
        running: repStatus.enabled && repStatus.configured,
        state: !repStatus.enabled
          ? 'disabled'
          : this.deps.backupReplicationManager.isReplicationInProgress()
            ? 'busy'
            : repFailed > 0 || Boolean(repStatus.configurationError)
              ? 'degraded'
              : 'idle',
        health: !repStatus.enabled
          ? 'disabled'
          : Boolean(repStatus.configurationError)
            ? 'unhealthy'
            : repFailed > 0
              ? 'degraded'
              : 'healthy',
        inFlightCount: this.deps.backupReplicationManager.isReplicationInProgress() ? 1 : 0,
        maxConcurrency: 1,
        queueDepth: repPending,
        failedOrDeadLetterCount: repFailed,
        consecutiveFailures: 0,
        lastHeartbeatAt: repHistory[0]?.updatedAt ?? null,
        heartbeatAgeSeconds: heartbeatAgeSeconds(repHistory[0]?.updatedAt ?? null, nowMs),
        heartbeatStale: false,
        lastSuccessAt:
          repHistory.find((r) => r.status === 'verified')?.verifiedAt ?? null,
        lastErrorSummary: repStatus.configurationError ?? null,
        recoveredOnBootCount: this.deps.bootRecoveryTotals.interruptedReplications,
        supportsLeaseExpiration: false,
        note: 'Verifies local integrity before upload and read-back SHA-256 after upload; never auto-retries uncertain remote state.',
      },
      {
        workerKey: 'restore_coordinator',
        label: 'Backup Restore Coordinator',
        enabled: true,
        running: true,
        state: restoreInProgress ? 'busy' : restoreFailed > 0 ? 'degraded' : 'idle',
        health: restoreFailed > 0 ? 'degraded' : 'healthy',
        inFlightCount: restoreInProgress ? 1 : 0,
        maxConcurrency: 1,
        queueDepth: 0,
        failedOrDeadLetterCount: restoreFailed,
        consecutiveFailures: 0,
        lastHeartbeatAt: restoreHistory[0]?.startedAt ?? this.deps.startedAt,
        heartbeatAgeSeconds: heartbeatAgeSeconds(
          restoreHistory[0]?.startedAt ?? this.deps.startedAt,
          nowMs
        ),
        heartbeatStale: false,
        lastSuccessAt:
          restoreHistory.find((r) => r.status === 'succeeded')?.completedAt ?? null,
        lastErrorSummary:
          restoreFailed > 0
            ? `${restoreFailed} recent failed, rolled-back, or interrupted restore attempt(s) in ledger.`
            : null,
        recoveredOnBootCount: this.deps.bootRecoveryTotals.interruptedRestores,
        supportsLeaseExpiration: false,
        note: 'Single-flight exclusive restore lock with automatic pre-restore snapshot and rollback protection.',
      },
      {
        workerKey: 'compliance_scheduler',
        label: 'Continuous Compliance Scheduler',
        enabled: true,
        running: compStatus.running,
        state: !compStatus.running
          ? 'stopped'
          : compStatus.activeEvaluationsCount > 0
            ? 'busy'
            : compFailed > 0
              ? 'degraded'
              : 'running',
        health: !compStatus.running
          ? 'degraded'
          : compFailed > 0
            ? 'degraded'
            : 'healthy',
        inFlightCount: compStatus.activeEvaluationsCount,
        maxConcurrency: compStatus.maxConcurrentEvaluations,
        queueDepth: 0,
        failedOrDeadLetterCount: compFailed,
        consecutiveFailures: 0,
        lastHeartbeatAt: compStatus.lastTickAt ?? this.deps.startedAt,
        heartbeatAgeSeconds: heartbeatAgeSeconds(
          compStatus.lastTickAt ?? this.deps.startedAt,
          nowMs
        ),
        heartbeatStale: false,
        lastSuccessAt:
          compRuns.find((r) => r.status === 'completed')?.completedAt ?? null,
        lastErrorSummary:
          compFailed > 0
            ? `${compFailed} failed or interrupted compliance evaluation run(s).`
            : null,
        recoveredOnBootCount: this.deps.bootRecoveryTotals.interruptedComplianceRuns,
        supportsLeaseExpiration: false,
        note: 'Durable SQLite run state with interrupted-run recovery on restart.',
      },
      {
        workerKey: 'observability_sla_loop',
        label: 'Monitoring & Remediation SLA Loop',
        enabled: obsLoop.enabled,
        running: obsLoop.running,
        state: !obsLoop.enabled
          ? 'disabled'
          : !obsLoop.running
            ? 'stopped'
            : obsLoop.inProgress
              ? 'busy'
              : obsLoop.consecutiveFailures > 0 || obsStale
                ? 'degraded'
                : 'running',
        health: !obsLoop.enabled
          ? 'disabled'
          : !obsLoop.running
            ? 'degraded'
            : obsLoop.consecutiveFailures >= 3 || obsStale
              ? 'degraded'
              : 'healthy',
        inFlightCount: obsLoop.inProgress ? 1 : 0,
        maxConcurrency: 1,
        queueDepth: 0,
        failedOrDeadLetterCount: obsLoop.consecutiveFailures,
        consecutiveFailures: obsLoop.consecutiveFailures,
        lastHeartbeatAt: obsLoop.lastHeartbeatAt ?? this.deps.startedAt,
        heartbeatAgeSeconds: obsAge,
        heartbeatStale: obsStale,
        lastSuccessAt: obsLoop.lastSuccessAt,
        lastErrorSummary: obsLoop.lastErrorSummary,
        recoveredOnBootCount: 0,
        supportsLeaseExpiration: false,
        note: 'Non-overlapping interval loop evaluating remediation SLAs, operational alerts, and metrics snapshots.',
      },
      {
        workerKey: 'assessment_executor',
        label: 'Web/API Assessment Executor',
        enabled: true,
        running: !this.deps.isShuttingDown(),
        state: activeAssessments > 0 ? 'busy' : 'idle',
        health: 'healthy',
        inFlightCount: activeAssessments,
        maxConcurrency: maxAssessments,
        queueDepth: 0,
        failedOrDeadLetterCount: 0,
        consecutiveFailures: 0,
        lastHeartbeatAt: this.deps.startedAt,
        heartbeatAgeSeconds: heartbeatAgeSeconds(this.deps.startedAt, nowMs),
        heartbeatStale: false,
        lastSuccessAt: null,
        lastErrorSummary: null,
        recoveredOnBootCount: this.deps.bootRecoveryTotals.assessments,
        supportsLeaseExpiration: false,
        note: `Bounded concurrency (${maxAssessments}), hard per-assessment timeout, and graceful cancellation on shutdown.`,
      },
      {
        workerKey: 'simulation_executor',
        label: 'Enterprise Simulation Executor',
        enabled: true,
        running: !this.deps.isShuttingDown(),
        state: activeSimulations > 0 ? 'busy' : 'idle',
        health: 'healthy',
        inFlightCount: activeSimulations,
        maxConcurrency: maxSimulations,
        queueDepth: 0,
        failedOrDeadLetterCount: 0,
        consecutiveFailures: 0,
        lastHeartbeatAt: this.deps.startedAt,
        heartbeatAgeSeconds: heartbeatAgeSeconds(this.deps.startedAt, nowMs),
        heartbeatStale: false,
        lastSuccessAt: null,
        lastErrorSummary: null,
        recoveredOnBootCount: this.deps.bootRecoveryTotals.simulations,
        supportsLeaseExpiration: false,
        note: 'Offline deterministic simulation worker isolated from production assessment records.',
      },
    ];

    return workers;
  }

  getResourcePressure(): ResourcePressureSnapshot {
    const nowIso = this.nowProvider().toISOString();
    const mem = this.memoryUsageProvider();
    const rssMb = Math.round((mem.rss / (1024 * 1024)) * 10) / 10;
    const heapUsedMb = Math.round((mem.heapUsed / (1024 * 1024)) * 10) / 10;
    const heapTotalMb = Math.round((mem.heapTotal / (1024 * 1024)) * 10) / 10;

    const warnRssMb = this.deps.thresholds?.memoryWarnRssMb ?? DEFAULT_MEMORY_WARN_RSS_MB;
    const criticalRssMb =
      this.deps.thresholds?.memoryCriticalRssMb ?? DEFAULT_MEMORY_CRITICAL_RSS_MB;
    const memStatus: ReliabilityHealthStatus =
      rssMb >= criticalRssMb ? 'unhealthy' : rssMb >= warnRssMb ? 'degraded' : 'healthy';

    const storageCheck = inspectDatabaseAndStorage({
      db: this.deps.db,
      dbPath: this.deps.db.dbPath,
      backupDir: this.deps.backupDir,
      isProduction: process.env.NODE_ENV === 'production',
      fsAdapter: this.deps.fsAdapter,
      nowIso,
    });

    const diskStatus: ReliabilityHealthStatus =
      storageCheck.diskSpaceState === 'unavailable' ||
      storageCheck.diskSpaceState === 'misconfigured'
        ? 'unhealthy'
        : storageCheck.diskSpaceState === 'requires_attention'
          ? 'degraded'
          : 'healthy';
    const availableMb =
      storageCheck.availableDiskBytes !== null
        ? Math.round((storageCheck.availableDiskBytes / (1024 * 1024)) * 10) / 10
        : null;
    const diskIssue = storageCheck.issues.find((i) =>
      i.code.startsWith('STORAGE_DISK_SPACE')
    );
    const diskSummary =
      diskIssue?.message ??
      (availableMb !== null
        ? `${availableMb} MiB available on database/backup filesystem.`
        : 'Disk space telemetry unavailable.');

    const dHealth = this.deps.db.isOpen()
      ? this.deps.deliveryEngine.getHealth()
      : {
          queuedCount: 0,
          retryScheduledCount: 0,
          deadLetterCount: 0,
        };
    const backpressureThreshold =
      this.deps.thresholds?.webhookBackpressureThreshold ??
      DEFAULT_WEBHOOK_BACKPRESSURE_THRESHOLD;
    const webhookPending = dHealth.queuedCount + dHealth.retryScheduledCount;
    const activeAssessments = this.deps.assessmentManager.getActiveCount();
    const maxAssessments = this.deps.assessmentManager.getMaxConcurrent();
    const activeSimulations = this.deps.simulationManager.getActiveCount();
    const maxSimulations = this.deps.simulationManager.getMaxConcurrent();

    const queueStatus: ReliabilityHealthStatus =
      webhookPending >= backpressureThreshold * 5
        ? 'unhealthy'
        : webhookPending >= backpressureThreshold ||
            dHealth.deadLetterCount > 0 ||
            activeAssessments >= maxAssessments
          ? 'degraded'
          : 'healthy';

    const degradedReasons: string[] = [];
    if (memStatus !== 'healthy') {
      degradedReasons.push(
        `Process RSS memory (${rssMb} MiB) exceeded ${memStatus === 'unhealthy' ? 'critical' : 'warning'} threshold (${memStatus === 'unhealthy' ? criticalRssMb : warnRssMb} MiB).`
      );
    }
    if (diskStatus !== 'healthy') {
      degradedReasons.push(diskSummary);
    }
    if (webhookPending >= backpressureThreshold) {
      degradedReasons.push(
        `Webhook delivery queue depth (${webhookPending}) reached backpressure warning threshold (${backpressureThreshold}); events remain durably queued without silent discard.`
      );
    }
    if (dHealth.deadLetterCount > 0) {
      degradedReasons.push(
        `${dHealth.deadLetterCount} webhook delivery(ies) reside in dead-letter queue for operator review.`
      );
    }
    if (activeAssessments >= maxAssessments && maxAssessments > 0) {
      degradedReasons.push(
        `Web/API assessment concurrency limit reached (${activeAssessments}/${maxAssessments}); additional requests return bounded 429/backpressure.`
      );
    }

    const overallStatus: ReliabilityHealthStatus =
      memStatus === 'unhealthy' || diskStatus === 'unhealthy' || queueStatus === 'unhealthy'
        ? 'unhealthy'
        : memStatus === 'degraded' || diskStatus === 'degraded' || queueStatus === 'degraded'
          ? 'degraded'
          : 'healthy';

    return {
      evaluatedAt: nowIso,
      overallStatus,
      memory: {
        rssMb,
        heapUsedMb,
        heapTotalMb,
        warnRssMb,
        criticalRssMb,
        status: memStatus,
      },
      disk: {
        availableBytes: storageCheck.availableDiskBytes,
        totalBytes: storageCheck.totalDiskBytes,
        availableMb,
        status: diskStatus,
        summary: diskSummary,
      },
      queues: {
        webhookQueuedCount: dHealth.queuedCount,
        webhookRetryScheduledCount: dHealth.retryScheduledCount,
        webhookDeadLetterCount: dHealth.deadLetterCount,
        webhookBackpressureThreshold: backpressureThreshold,
        activeAssessments,
        maxConcurrentAssessments: maxAssessments,
        activeSimulations,
        maxConcurrentSimulations: maxSimulations,
        status: queueStatus,
        eventsSilentlyDiscarded: 0,
      },
      degradedReasons,
    };
  }

  inspectConsistency(): ReconciliationRunReport {
    return this.reconciliationEngine.inspectConsistency();
  }

  runSafeReconciliation(input: {
    readonly actorId: string;
    readonly correlationId: string;
    readonly staleDeliveryLeaseMs?: number;
  }): ReconciliationRunReport {
    const report = this.reconciliationEngine.run({
      trigger: 'operator_reconcile',
      actorId: input.actorId,
      correlationId: input.correlationId,
      dryRun: false,
      staleDeliveryLeaseMs: input.staleDeliveryLeaseMs,
    });
    this.lastReconciliationReport = report;
    this.recordRecoveryEvent({
      eventId: `reconcile_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
      timestamp: report.executedAt,
      trigger: 'operator_reconcile',
      actorId: input.actorId,
      workflow: 'lifecycle',
      action: 'safe_reconciliation_sweep',
      affectedCount: report.totalReconciled,
      outcome: report.totalReconciled > 0 ? 'reconciled' : 'noop',
      summary: `Safe 9-workflow reconciliation (${report.runId}) completed: ${report.totalReconciled} reconciled, ${report.totalOrphansDetected} orphan(s) detected, audit chain ${report.auditChainValid ? 'valid' : 'attention required'} (0 external writes auto-retried).`,
    });
    return report;
  }

  resetCircuitBreaker(input: {
    readonly integrationKey: IsolatedIntegrationKey;
    readonly actorId: string;
    readonly correlationId: string;
  }): CircuitBreakerSnapshot {
    const snapshot = this.deps.circuitBreakers.reset(input.integrationKey);
    const nowIso = this.nowProvider().toISOString();

    this.recordRecoveryEvent({
      eventId: `cbres_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
      timestamp: nowIso,
      trigger: 'operator_reconcile',
      actorId: input.actorId,
      workflow: 'circuit_breaker',
      action: 'circuit_breaker_reset',
      affectedCount: 1,
      outcome: 'reconciled',
      summary: `Operator reset circuit breaker for "${snapshot.label}" to closed state (no outbound call initiated).`,
    });

    if (this.deps.db.isOpen()) {
      try {
        this.deps.auditLog.record({
          actorId: input.actorId,
          action: 'ops.reliability.circuit_breaker_reset',
          targetResource: `integration:${input.integrationKey}`,
          outcome: 'success',
          correlationId: input.correlationId,
          metadata: {
            integrationKey: input.integrationKey,
            state: snapshot.state,
          },
        });
      } catch {
        // Best-effort audit
      }
    }

    return snapshot;
  }

  getOverview(): ReliabilityOverviewSnapshot {
    const now = this.nowProvider();
    const nowIso = now.toISOString();
    const uptimeSeconds = Math.max(0, Math.floor((now.getTime() - this.deps.startedAtMs) / 1000));
    const shuttingDown = this.deps.isShuttingDown();
    const restoreInProgress = this.deps.backupRestoreCoordinator.isRestoreInProgress();

    const database = inspectDatabaseReliability(this.deps.db);
    const workers = this.getWorkerStatuses();
    const circuitBreakers = this.deps.circuitBreakers.listSnapshots();
    const consistency = this.inspectConsistency();
    const resources = this.getResourcePressure();

    const localBackups = listDatabaseBackups(this.deps.backupDir, {
      includePartial: true,
    });
    const verifiedLocalBackups = localBackups.filter(
      (b) => b.status === 'complete' && b.hasManifest && Boolean(b.sha256)
    ).length;
    const partialBackups = localBackups.filter((b) => b.status !== 'complete').length;
    const schedHistory = this.deps.backupScheduler.getHistory(50);
    const failedScheduledRuns = schedHistory.filter(
      (r) => r.status === 'failed' || r.status === 'interrupted'
    ).length;
    const repHistory = this.deps.backupReplicationManager.getReplicationHistory(100);
    const failedReplications = repHistory.filter((r) => r.status === 'failed').length;
    const interruptedReplications = repHistory.filter((r) => r.status === 'interrupted').length;
    const restoreHistory = this.deps.backupRestoreCoordinator.getRestoreHistory(50);
    const failedOrRolledBackRestores = restoreHistory.filter(
      (r) => r.status === 'failed' || r.status === 'rolled_back'
    ).length;

    const backupStatus: ReliabilityHealthStatus =
      failedOrRolledBackRestores > 0 || failedScheduledRuns > 0 || interruptedReplications > 0
        ? 'degraded'
        : verifiedLocalBackups === 0
          ? 'degraded'
          : 'healthy';

    const degradedComponents: DegradedComponentNotice[] = [];
    if (database.status !== 'healthy') {
      degradedComponents.push({
        component: 'SQLite Operational Database',
        severity: database.status === 'unhealthy' ? 'critical' : 'warning',
        status: database.status,
        reason:
          database.lastErrorSummary ??
          (!database.open || !database.pingOk
            ? 'Database connection unavailable.'
            : database.integrityStatus === 'failed'
              ? 'PRAGMA quick_check integrity failure.'
              : `Lock contention (${database.busyEventsCount}) or slow operations (${database.slowOperationsCount}) observed.`),
        diagnosticGuidance:
          database.status === 'unhealthy'
            ? 'Stop writes, preserve the SQLite file and WAL/SHM sidecars, and restore from the latest verified Stage 9A/9B backup.'
            : 'Monitor concurrent write activity and verify storage latency on local POSIX storage.',
        drilldownTarget: 'installation_config',
      });
    }

    if (backupStatus !== 'healthy') {
      degradedComponents.push({
        component: 'Backup & Disaster Recovery',
        severity: 'warning',
        status: backupStatus,
        reason:
          verifiedLocalBackups === 0
            ? 'No verified local baseline backup exists yet.'
            : `${failedOrRolledBackRestores} failed/rolled-back restore(s), ${failedScheduledRuns} failed schedule(s), or ${interruptedReplications} interrupted replication(s) detected.`,
        diagnosticGuidance:
          verifiedLocalBackups === 0
            ? 'Create and verify an initial baseline backup in Administration -> Backup & Recovery before pilot or production operations.'
            : 'Inspect backup, schedule, replication, and restore history in Administration -> Backup & Recovery.',
        drilldownTarget: 'backup_recovery',
      });
    }

    for (const worker of workers) {
      if (worker.health === 'degraded' || worker.health === 'unhealthy') {
        degradedComponents.push({
          component: worker.label,
          severity: worker.health === 'unhealthy' ? 'critical' : 'warning',
          status: worker.health,
          reason:
            worker.lastErrorSummary ??
            (worker.heartbeatStale
              ? `Worker heartbeat stale (${worker.heartbeatAgeSeconds}s).`
              : `Worker state is ${worker.state}.`),
          diagnosticGuidance:
            worker.workerKey === 'webhook_delivery_worker'
              ? 'Inspect dead-letter deliveries in Integrations & CLI or run Safe Reconciliation for expired leases.'
              : worker.workerKey === 'backup_scheduler' ||
                  worker.workerKey === 'backup_replication_worker' ||
                  worker.workerKey === 'restore_coordinator'
                ? 'Inspect backup, schedule, replication, and restore logs in Administration → Backup & Recovery.'
                : 'Inspect worker state and run Safe Reconciliation if orphaned runs exist.',
          drilldownTarget:
            worker.workerKey === 'webhook_delivery_worker'
              ? 'integrations'
              : worker.workerKey === 'backup_scheduler' ||
                  worker.workerKey === 'backup_replication_worker' ||
                  worker.workerKey === 'restore_coordinator'
                ? 'backup_recovery'
                : 'system_ops',
        });
      }
    }

    for (const cb of circuitBreakers) {
      if (cb.state !== 'closed') {
        degradedComponents.push({
          component: `${cb.label} (Circuit ${cb.state.toUpperCase()})`,
          severity: 'warning',
          status: 'degraded',
          reason:
            cb.lastErrorSummary ??
            `${cb.consecutiveFailures} consecutive upstream failure(s) (${cb.lastFailureCategory}); retry storms suppressed.`,
          diagnosticGuidance:
            'Confirm upstream service health, then allow half-open cooldown recovery or reset the circuit breaker explicitly.',
          drilldownTarget:
            cb.integrationKey === 'ai_providers'
              ? 'ai_providers'
              : cb.integrationKey === 's3_backup_storage'
                ? 'backup_recovery'
                : 'integrations',
        });
      }
    }

    if (!consistency.auditChainValid) {
      degradedComponents.push({
        component: 'Immutable Audit Hash Chain',
        severity: 'critical',
        status: 'unhealthy',
        reason: 'Cryptographic hash-chain verification failed.',
        diagnosticGuidance:
          'Preserve the database for forensic analysis and compare against verified backup snapshots; never rewrite audit records.',
        drilldownTarget: 'audit_governance',
      });
    }

    if (resources.overallStatus !== 'healthy') {
      for (const reason of resources.degradedReasons) {
        degradedComponents.push({
          component: 'Host & Queue Resources',
          severity: resources.overallStatus === 'unhealthy' ? 'critical' : 'warning',
          status: resources.overallStatus,
          reason,
          diagnosticGuidance:
            'Verify host memory, persistent volume free space, and outbound webhook queue depth.',
          drilldownTarget: 'installation_config',
        });
      }
    }

    const overallStatus: ReliabilityHealthStatus =
      database.status === 'unhealthy' ||
      !consistency.auditChainValid ||
      resources.overallStatus === 'unhealthy'
        ? 'unhealthy'
        : degradedComponents.length > 0 ||
            consistency.overallStatus !== 'consistent' ||
            backupStatus !== 'healthy'
          ? 'degraded'
          : 'healthy';

    const effectivePhase: ApplicationLifecyclePhase = shuttingDown
      ? 'draining'
      : this.lifecyclePhase === 'stopped'
        ? 'stopped'
        : overallStatus === 'unhealthy' || overallStatus === 'degraded'
          ? 'degraded'
          : 'running';

    const lifecycle: ApplicationLifecycleSnapshot = {
      phase: effectivePhase,
      startedAt: this.deps.startedAt,
      uptimeSeconds,
      shuttingDown,
      acceptingTraffic: !shuttingDown && !restoreInProgress && database.pingOk,
      restoreInProgress,
      nodeVersion: process.version,
      singleNodeMode: true,
      startupComponents: this.deps.startupComponents,
      bootRecoveryTotals: this.deps.bootRecoveryTotals,
      lastShutdownSummary: this.lastShutdownSummary,
    };

    return {
      evaluatedAt: nowIso,
      overallStatus,
      classification: 'Enterprise Pilot-Ready',
      singleNodeNotice:
        'Single-node SQLite WAL runtime. Reliability controls provide local fault isolation, bounded retries, and crash reconciliation without claiming multi-node HA or zero-downtime failover.',
      lifecycle,
      database,
      workers,
      circuitBreakers,
      consistency: this.lastReconciliationReport && this.lastReconciliationReport.executedAt === consistency.executedAt
        ? this.lastReconciliationReport
        : consistency,
      resources,
      backupAndRecoverySummary: {
        status: backupStatus,
        totalLocalBackups: localBackups.length,
        verifiedLocalBackups,
        partialBackups,
        failedScheduledRuns,
        failedReplications,
        interruptedReplications,
        failedOrRolledBackRestores,
        restoreInProgress,
        summary:
          verifiedLocalBackups === 0
            ? 'No verified local backup exists yet; create and verify a baseline backup in Backup & Recovery.'
            : `${verifiedLocalBackups} verified local backup(s) available (${partialBackups} partial excluded; ${failedOrRolledBackRestores} failed/rolled-back restore(s) in history).`,
      },
      degradedComponents,
      recentRecoveryEvents: this.recoveryEvents.slice(0, 30),
    };
  }
}
