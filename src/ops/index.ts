import fs from 'node:fs';
import path from 'node:path';
import { OperationalDatabase } from './database';
import { AuditLogService } from './auditLog';
import { AssessmentLifecycleManager } from './assessmentManager';
import {
  PRODUCTION_BOOTSTRAP_AUTH_ERROR,
  validateRuntimeConfig,
  type ValidatedRuntimeConfig,
} from './runtimeConfig';
import {
  createDefaultInfrastructureRegistry,
  defaultAssessmentModuleRegistry,
  CredentialManager,
  ConnectionProfileStore,
  InfrastructureAdapterManager,
  OperatorAuthService,
  AssessmentModuleRunner,
  EnterpriseSimulationManager,
} from '../infrastructure/index';
import { AiProviderService } from '../ai/providerService';
import { ProviderSecretVault } from '../ai/secretVault';
import {
  DeliveryEngine,
  loadDeliveryEngineConfig,
} from '../integrations/delivery/index';
import { SlackIntegrationService } from '../integrations/slack/index';
import {
  SplunkEsIntegrationService,
  SplunkEventFanoutService,
  SplunkIntegrationService,
  type SplunkFanoutEventInput,
} from '../integrations/splunk/index';
import type {
  DnsResolverAdapter,
  PinnedTransportAdapter,
} from '../network/safeHttpClient';
import { listDatabaseBackups } from './backupManager';
import { BackupRestoreCoordinator } from './restoreCoordinator';
import { BackupReplicationManager } from './backupReplication';
import { BackupScheduler } from './backupScheduler';
import type { RemoteBinaryTransportAdapter } from './remoteStorageProvider';
import { IamService } from '../iam/index';
import { OperationalMetricsService } from './operationalMetrics';
import { OperationalHealthService } from './operationalHealth';
import { OperationalAlertService } from './operationalAlerting';
import type {
  AlertEvaluationResult,
  OperationalMetricsSnapshot,
  UnifiedHealthSnapshot,
} from './observabilityTypes';

import {
  ComplianceDriftService,
  ComplianceEvaluationService,
  ComplianceScheduler,
  RemediationService,
  RiskAcceptanceService,
} from '../compliance/index';
import {
  InstallationConfigService,
  type StorageCheckFsAdapter,
} from './installation/index';
import {
  CircuitBreakerRegistry,
  ReliabilityService,
  type ObservabilityLoopTelemetry,
  type ShutdownDrainSummary,
  type StartupComponentOutcome,
} from './reliability/index';
import {
  PerformanceCollector,
  PerformanceService,
} from './performance/index';
import { SelfHealthService } from './health/index';
import { SecurityPostureService } from './security/index';
import { FindingsTriageService } from './findingsTriageService';

export * from './database';
export * from './auditIntegrity';
export * from './auditLog';
export * from './assessmentManager';
export * from './backupTypes';
export * from './backupRetention';
export * from './backupManager';
export * from './restoreCoordinator';
export * from './backupStage9bTypes';
export * from './remoteStorageProvider';
export * from './backupReplication';
export * from './backupScheduler';
export * from './observabilityTypes';
export * from './operationalMetrics';
export * from './operationalHealth';
export * from './operationalAlerting';
export * from './runtimeConfig';
export * from './installation/index';
export * from './reliability/index';
export * from './performance/index';
export * from './health/index';
export * from './security/index';
export * from './pilotReadinessService';
export * from './findingsTriageService';

export interface OperationalRuntime {
  readonly config: ValidatedRuntimeConfig;
  readonly db: OperationalDatabase;
  readonly auditLog: AuditLogService;
  readonly iamService: IamService;
  readonly operatorAuth: OperatorAuthService;
  readonly credentialManager: CredentialManager;
  readonly connectionProfiles: ConnectionProfileStore;
  readonly adapterManager: InfrastructureAdapterManager;
  readonly assessmentModuleRunner: AssessmentModuleRunner;
  readonly assessmentManager: AssessmentLifecycleManager;
  readonly simulationManager: EnterpriseSimulationManager;
  readonly aiProviders: AiProviderService;
  readonly secretVault: ProviderSecretVault;
  readonly backupRestoreCoordinator: BackupRestoreCoordinator;
  readonly backupReplicationManager: BackupReplicationManager;
  readonly backupScheduler: BackupScheduler;
  readonly operationalMetrics: OperationalMetricsService;
  readonly operationalHealth: OperationalHealthService;
  readonly operationalAlerting: OperationalAlertService;
  readonly riskAcceptanceService: RiskAcceptanceService;
  readonly complianceService: ComplianceEvaluationService;
  readonly driftService: ComplianceDriftService;
  readonly complianceScheduler: ComplianceScheduler;
  readonly remediationService: RemediationService;
  readonly installationConfig: InstallationConfigService;
  readonly circuitBreakers: CircuitBreakerRegistry;
  readonly reliabilityService: ReliabilityService;
  readonly performanceCollector: PerformanceCollector;
  readonly performanceService: PerformanceService;
  readonly selfHealthService: SelfHealthService;
  readonly securityPostureService: SecurityPostureService;
  readonly findingsTriageService: FindingsTriageService;
  readonly deliveryEngine: DeliveryEngine;
  readonly slackIntegrations: SlackIntegrationService;
  readonly splunkIntegrations: SplunkIntegrationService;
  readonly splunkEsIntegrations: SplunkEsIntegrationService;
  readonly splunkEventFanout: SplunkEventFanoutService;
  readonly dispatchOperationalEvent: (input: SplunkFanoutEventInput) => void;
  readonly startedAt: string;
  readonly startedAtMs: number;
  readonly recoveredOrphansOnBoot: number;
  readonly recoveredSimulationOrphansOnBoot: number;
  readonly recoveredDeliveryOrphansOnBoot: number;
  readonly recoveredHealthRunsOnBoot: number;
  readonly recoveredSplunkEsMutationsOnBoot: {
    readonly markedReconciliationRequired: number;
    readonly markedFailedPreDispatch: number;
  };
  readonly purgedExpiredOnBoot: number;
  isShuttingDown: () => boolean;
  getReadiness: () => {
    ready: boolean;
    checks: {
      database: 'ok' | 'unavailable';
      migrations: 'ok' | 'uninitialized';
      acceptingTraffic: boolean;
    };
  };
  getUnifiedHealth: () => UnifiedHealthSnapshot;
  getOperationalMetrics: (recordPoint?: boolean) => OperationalMetricsSnapshot;
  evaluateOperationalAlerts: (options?: {
    readonly actorId?: string;
    readonly correlationId?: string;
    readonly recordMetricsPoint?: boolean;
  }) => AlertEvaluationResult;
  getDiagnostics: () => Record<string, unknown>;
  shutdown: (reason?: string) => Promise<{ cancelledAssessments: number }>;
}

/**
 * Bootstraps the SoVaEye operational runtime:
 * 1. Validates runtime configuration (fail-fast in production on invalid/missing secrets).
 * 2. Opens embedded SQLite database, verifies integrity, runs schema migrations.
 * 3. Recovers any orphaned running/queued assessments and simulation runs from prior crash/restart.
 * 4. Purges expired assessments per retention policy.
 * 5. Hydrates persistent OperatorAuthService, ConnectionProfileStore, and non-secret
 *    CredentialManager references.
 * 6. Records a structured `server.started` audit event.
 */
export interface CreateOperationalRuntimeOptions {
  readonly slackDnsResolver?: DnsResolverAdapter;
  readonly slackTransport?: PinnedTransportAdapter;
  readonly splunkDnsResolver?: DnsResolverAdapter;
  readonly splunkTransport?: PinnedTransportAdapter;
  readonly splunkEsDnsResolver?: DnsResolverAdapter;
  readonly splunkEsTransport?: PinnedTransportAdapter;
  readonly remoteBackupDnsResolver?: DnsResolverAdapter;
  readonly remoteBackupTransport?: RemoteBinaryTransportAdapter;
  readonly enableBackupScheduler?: boolean;
  readonly enableComplianceScheduler?: boolean;
  readonly enableObservabilityLoop?: boolean;
  readonly observabilityIntervalMs?: number;
  readonly installationFsAdapter?: StorageCheckFsAdapter;
  readonly circuitBreakers?: CircuitBreakerRegistry;
  readonly reliabilityThresholds?: {
    readonly memoryWarnRssMb?: number;
    readonly memoryCriticalRssMb?: number;
    readonly webhookBackpressureThreshold?: number;
  };
  readonly memoryUsageProvider?: () => { rss: number; heapUsed: number; heapTotal: number };
  readonly enablePerformanceMonitors?: boolean;
}

export function createOperationalRuntime(
  env: Record<string, string | undefined> = process.env,
  options: CreateOperationalRuntimeOptions = {}
): OperationalRuntime {
  const rawDbPath = (env.SOVAEYE_DB_PATH ?? '').trim();
  const candidateDiskDbPath =
    rawDbPath === ':memory:'
      ? null
      : path.resolve(
          rawDbPath || path.resolve(process.cwd(), 'data', 'sovaeye.sqlite')
        );
  const existingDiskDbPresent =
    candidateDiskDbPath !== null && fs.existsSync(candidateDiskDbPath);

  const validation = validateRuntimeConfig(env, {
    allowDeferredBootstrapTokenCheck: existingDiskDbPresent,
  });
  if (!validation.valid || !validation.config) {
    throw new Error(
      `Invalid SoVaEye runtime configuration:\n- ${validation.errors.join('\n- ')}`
    );
  }
  const config = validation.config;
  const startedAtMs = Date.now();
  const startedAt = new Date(startedAtMs).toISOString();

  const startupComponents: StartupComponentOutcome[] = [];
  const recordStartupComponent = (
    component: string,
    critical: boolean,
    status: StartupComponentOutcome['status'],
    message: string
  ) => {
    startupComponents.push({
      component,
      critical,
      status,
      message,
      initializedAt: new Date().toISOString(),
    });
  };

  const db = new OperationalDatabase({ dbPath: config.dbPath });
  recordStartupComponent(
    'sqlite_database',
    true,
    'initialized',
    `SQLite opened in ${db.isMemory ? 'memory' : 'WAL'} mode (Schema v${db.getSchemaVersion()}).`
  );
  const auditLog = new AuditLogService(db);
  const findingsTriageService = new FindingsTriageService(db, auditLog);
  const iamService = new IamService({ db, auditLog, env });

  // OPS-10B-02: Fail closed if production DB is still unbootstrapped without a bootstrap token
  const bootStatus = iamService.getBootstrapStatus();
  if (
    config.deferredBootstrapTokenCheck &&
    (bootStatus.requiresBootstrap || !bootStatus.setupCompleted)
  ) {
    db.close();
    throw new Error(
      `Invalid SoVaEye runtime configuration:\n- ${PRODUCTION_BOOTSTRAP_AUTH_ERROR}`
    );
  }

  const recoveredOrphansOnBoot = db.recoverOrphanedAssessments(startedAt);
  const recoveredSimulationOrphansOnBoot = db.recoverOrphanedSimulations(startedAt);
  const recoveredHealthRunsOnBoot = db.recoverInterruptedHealthRuns(startedAt);
  const recoveredSplunkEsMutationsOnBoot =
    db.recoverOrphanedSplunkEsMutations(startedAt);
  const purgedExpiredOnBoot = db.purgeExpiredAssessments(startedAt);

  const operatorAuth = new OperatorAuthService({ db });
  const infraRegistry = createDefaultInfrastructureRegistry();
  const credentialManager = new CredentialManager({ db });
  const connectionProfiles = new ConnectionProfileStore({
    registry: infraRegistry,
    credentials: credentialManager,
    db,
  });
  const adapterManager = new InfrastructureAdapterManager({
    registry: infraRegistry,
    credentials: credentialManager,
    profiles: connectionProfiles,
  });
  const assessmentModuleRunner = new AssessmentModuleRunner({
    registry: defaultAssessmentModuleRegistry,
    credentials: credentialManager,
  });
  const assessmentManager = new AssessmentLifecycleManager({
    db,
    auditLog,
    maxConcurrent: config.maxConcurrentAssessments,
    assessmentTimeoutMs: config.assessmentTimeoutMs,
    retentionDays: config.retentionDays,
    maxFindingEvents: config.maxFindingEventsPerAssessment,
    findingEventChunkSize: config.findingEventChunkSize,
  });
  const simulationManager = new EnterpriseSimulationManager({
    db,
    auditLog,
  });
  const aiProviders = new AiProviderService({
    db,
    auditLog,
    env,
  });
  const deliveryEngine = new DeliveryEngine({
    db,
    auditLog,
    config: loadDeliveryEngineConfig(env),
    env,
  });
  const sharedSecretVault = new ProviderSecretVault(() => env);
  const slackIntegrations = new SlackIntegrationService({
    db,
    vault: sharedSecretVault,
    auditLog,
    deliveryEngine,
    dnsResolver: options.slackDnsResolver,
    transport: options.slackTransport,
    defaultAppBaseUrl: env.APP_URL ?? null,
  });
  const splunkIntegrations = new SplunkIntegrationService({
    db,
    vault: sharedSecretVault,
    auditLog,
    deliveryEngine,
    envProvider: () => env,
    dnsResolver: options.splunkDnsResolver,
    transport: options.splunkTransport,
  });
  const splunkEsIntegrations = new SplunkEsIntegrationService({
    db,
    vault: sharedSecretVault,
    auditLog,
    envProvider: () => env,
    dnsResolver: options.splunkEsDnsResolver,
    transport: options.splunkEsTransport,
  });
  const splunkEventFanout = new SplunkEventFanoutService({
    repository: splunkIntegrations.repository,
    deliveryEngine,
    auditLog,
  });

  /**
   * Single authoritative operational event dispatcher (Stage 8O-B Slack + Stage 8O-C Phase E1 Splunk).
   * Isolates Slack and Splunk fan-out in independent try/catch blocks so a failure in either
   * integration never affects the other or disrupts the originating business operation.
   */
  const dispatchOperationalEvent = (input: SplunkFanoutEventInput): void => {
    try {
      slackIntegrations.dispatchEvent({
        eventType: input.eventType,
        eventId: input.eventId,
        eventTimestamp: input.eventTimestamp,
        severity: input.severity,
        actorId: input.actorId,
        metadata: input.metadata,
        data: input.data,
      });
    } catch {
      // Slack dispatch failures must never disrupt Splunk fan-out or originating operations
    }

    try {
      splunkEventFanout.fanoutEvent(input);
    } catch {
      // Splunk fan-out failures must never disrupt Slack dispatch or originating operations
    }
  };

  // Wire verified SoVaEye event producers through one authoritative runtime subscription
  assessmentManager.setEventListener((event) => {
    dispatchOperationalEvent({
      eventType: event.eventType,
      eventId: event.eventId,
      severity: event.severity,
      actorId: event.actorId,
      metadata: {
        correlationId: event.correlationId,
        source: 'AssessmentLifecycleManager',
      },
      data: event.data,
    });
  });

  deliveryEngine.setDeadLetterListener((delivery, failureCategory) => {
    dispatchOperationalEvent({
      eventType: 'delivery.dead_lettered',
      eventId: `${delivery.id}:dead_letter`,
      severity: 'high',
      actorId: 'system:delivery-worker',
      metadata: {
        source: 'DeliveryWorker',
      },
      data: {
        deliveryId: delivery.id,
        providerType: delivery.providerType,
        destinationRef: delivery.destinationRef,
        ...(delivery.providerType === 'splunk_hec'
          ? { destinationUrl: delivery.destinationUrl }
          : {}),
        originalEventType: delivery.eventType,
        attemptCount: delivery.attemptCount,
        maxAttempts: delivery.maxAttempts,
        failureCategory,
        httpStatus: delivery.lastHttpStatus,
        errorMessage: delivery.lastErrorMessage,
      },
    });
  });

  const deliveryBootMaintenance = deliveryEngine.runStartupMaintenance(startedAt);
  const recoveredDeliveryOrphansOnBoot = deliveryBootMaintenance.recoveredOrphans;
  if (deliveryEngine.config.workerEnabled) {
    deliveryEngine.startWorker();
  }

  auditLog.record({
    actorId: 'system',
    action: 'server.started',
    targetResource: 'sovaeye:runtime',
    outcome: 'success',
    correlationId: 'boot',
    metadata: {
      nodeEnv: config.nodeEnv,
      schemaVersion: db.getSchemaVersion(),
      recoveredOrphansOnBoot,
      recoveredSimulationOrphansOnBoot,
      recoveredDeliveryOrphansOnBoot,
      recoveredSplunkEsDispatchedMutationsOnBoot:
        recoveredSplunkEsMutationsOnBoot.markedReconciliationRequired,
      recoveredSplunkEsPendingMutationsOnBoot:
        recoveredSplunkEsMutationsOnBoot.markedFailedPreDispatch,
      purgedExpiredOnBoot,
      purgedDeliveryExpiredOnBoot: deliveryBootMaintenance.purgedExpired,
      deliveryWorkerEnabled: deliveryEngine.config.workerEnabled,
      deliveryAllowedHostsCount: deliveryEngine.config.allowedHosts.length,
      maxConcurrentAssessments: config.maxConcurrentAssessments,
      assessmentTimeoutMs: config.assessmentTimeoutMs,
      retentionDays: config.retentionDays,
      requireAuthForAllApis: config.requireAuthForAllApis,
      enableSourceBrowser: config.enableSourceBrowser,
    },
  });

  let backupSchedulerRef: BackupScheduler | null = null;
  let backupReplicationRef: BackupReplicationManager | null = null;
  let complianceSchedulerRef: ComplianceScheduler | null = null;

  const backupRestoreCoordinator = new BackupRestoreCoordinator({
    db,
    backupDir: config.backupDir,
    auditLog,
    vault: sharedSecretVault,
    getActiveWorkloadCount: () =>
      assessmentManager.getActiveCount() +
      simulationManager.getActiveCount() +
      (backupSchedulerRef?.isBackupInProgress() ? 1 : 0) +
      (backupReplicationRef?.isReplicationInProgress() ? 1 : 0) +
      (complianceSchedulerRef?.getActiveCount() ?? 0),
    pauseBackgroundWorkers: async () => {
      if (deliveryEngine.config.workerEnabled) {
        await deliveryEngine.stopWorker(4000);
      }
      if (backupSchedulerRef?.isRunning()) {
        await backupSchedulerRef.stop(4000);
      }
      if (complianceSchedulerRef?.isRunning()) {
        await complianceSchedulerRef.stop(4000);
      }
    },
    resumeBackgroundWorkers: () => {
      if (deliveryEngine.config.workerEnabled && !shuttingDown) {
        deliveryEngine.startWorker();
      }
      if (
        backupSchedulerRef &&
        !backupSchedulerRef.isRunning() &&
        !db.isMemory &&
        options.enableBackupScheduler !== false &&
        !shuttingDown
      ) {
        try {
          backupSchedulerRef.start();
        } catch {
          // Non-fatal if another scheduler owns the directory
        }
      }
      if (
        complianceSchedulerRef &&
        !complianceSchedulerRef.isRunning() &&
        !db.isMemory &&
        options.enableComplianceScheduler !== false &&
        !shuttingDown
      ) {
        try {
          complianceSchedulerRef.start();
        } catch {
          // Non-fatal on restore resume
        }
      }
    },
  });

  const backupReplicationManager = new BackupReplicationManager({
    db,
    backupDir: config.backupDir,
    auditLog,
    vault: sharedSecretVault,
    restoreCoordinator: backupRestoreCoordinator,
    envProvider: () => env,
    dnsResolver: options.remoteBackupDnsResolver,
    transport: options.remoteBackupTransport,
  });
  backupReplicationRef = backupReplicationManager;

  const backupScheduler = new BackupScheduler({
    db,
    backupDir: config.backupDir,
    auditLog,
    vault: sharedSecretVault,
    restoreCoordinator: backupRestoreCoordinator,
    replicationManager: backupReplicationManager,
  });
  backupSchedulerRef = backupScheduler;

  if (!db.isMemory && options.enableBackupScheduler !== false) {
    try {
      backupScheduler.start();
      recordStartupComponent(
        'backup_scheduler',
        false,
        'initialized',
        'Automated backup scheduler loop started.'
      );
    } catch {
      recordStartupComponent(
        'backup_scheduler',
        false,
        'degraded',
        'Backup scheduler deferred (backup directory lease held by another instance).'
      );
    }
  } else {
    recordStartupComponent(
      'backup_scheduler',
      false,
      'disabled',
      'Automated backup scheduler disabled for this runtime configuration.'
    );
  }

  let shuttingDown = false;
  let shutdownPromise: Promise<{ cancelledAssessments: number }> | null = null;
  let observabilityTimer: ReturnType<typeof setInterval> | null = null;
  let observabilityInProgress = false;
  let observabilityLastHeartbeatAt: string | null = null;
  let observabilityLastSuccessAt: string | null = null;
  let observabilityConsecutiveFailures = 0;
  let observabilityLastErrorSummary: string | null = null;
  const observabilityLoopEnabled = !db.isMemory && options.enableObservabilityLoop !== false;
  const observabilityLoopIntervalMs = Math.max(
    30_000,
    options.observabilityIntervalMs ?? 300_000
  );

  const operationalMetrics = new OperationalMetricsService({
    backupDir: config.backupDir,
  });

  const operationalAlerting = new OperationalAlertService({
    db,
    backupDir: config.backupDir,
    auditLog,
    deliveryEngine,
    backupReplicationManager,
    backupRestoreCoordinator,
  });

  const operationalHealth = new OperationalHealthService({
    db,
    backupDir: config.backupDir,
    startedAtMs,
    isShuttingDown: () => shuttingDown,
    secretVault: sharedSecretVault,
    aiProviders,
    deliveryEngine,
    slackIntegrations,
    splunkIntegrations,
    splunkEsIntegrations,
    backupRestoreCoordinator,
    backupReplicationManager,
    backupScheduler,
    assessmentManager,
    simulationManager,
    recoveredOrphansOnBoot,
    recoveredSimulationOrphansOnBoot,
    getAlertConfig: () => operationalAlerting.getConfig(),
  });

  const getUnifiedHealth = (): UnifiedHealthSnapshot =>
    operationalHealth.getUnifiedHealth();

  const riskAcceptanceService = new RiskAcceptanceService({
    db,
    auditLog,
  });
  // Reconcile any approved risk acceptances whose expiration passed while offline
  const expiredRiskAcceptancesOnBoot = riskAcceptanceService.reconcileExpired(startedAt);

  const complianceService = new ComplianceEvaluationService({
    db,
    auditLog,
    iamService,
    riskAcceptanceService,
    backupDir: config.backupDir,
    backupReplicationManager,
    getUnifiedHealth,
  });

  const emitStage9eAlert = (input: Parameters<OperationalAlertService['recordDomainAlert']>[0]) => {
    try {
      operationalAlerting.recordDomainAlert(input);
    } catch {
      // Operational alert emission must never break compliance or remediation persistence
    }
  };

  const driftService = new ComplianceDriftService({
    db,
    auditLog,
    emitAlert: emitStage9eAlert,
  });

  const complianceScheduler = new ComplianceScheduler({
    db,
    auditLog,
    complianceService,
    driftService,
    emitAlert: emitStage9eAlert,
  });
  complianceSchedulerRef = complianceScheduler;
  const recoveredComplianceRunsOnBoot = complianceScheduler.recoverInterruptedRuns();

  if (!db.isMemory && options.enableComplianceScheduler !== false) {
    try {
      complianceScheduler.start();
      recordStartupComponent(
        'compliance_scheduler',
        false,
        'initialized',
        'Continuous compliance scheduler loop started.'
      );
    } catch {
      recordStartupComponent(
        'compliance_scheduler',
        false,
        'degraded',
        'Continuous compliance scheduler failed to start; core runtime remains available.'
      );
    }
  } else {
    recordStartupComponent(
      'compliance_scheduler',
      false,
      'disabled',
      'Continuous compliance scheduler disabled for this runtime configuration.'
    );
  }

  recordStartupComponent(
    'webhook_delivery_worker',
    false,
    deliveryEngine.config.workerEnabled ? 'initialized' : 'disabled',
    deliveryEngine.config.workerEnabled
      ? 'Outbound webhook delivery worker active.'
      : 'Outbound webhook delivery worker disabled by configuration.'
  );

  const remediationService = new RemediationService({
    db,
    auditLog,
    complianceService,
    driftService,
    riskAcceptanceService,
    emitAlert: emitStage9eAlert,
  });

  const installationConfig = new InstallationConfigService({
    config,
    envProvider: () => env,
    db,
    auditLog,
    iamService,
    secretVault: sharedSecretVault,
    aiProviders,
    deliveryEngine,
    slackIntegrations,
    splunkIntegrations,
    splunkEsIntegrations,
    backupRestoreCoordinator,
    backupReplicationManager,
    backupScheduler,
    complianceScheduler,
    operationalHealth,
    startedAtMs,
    fsAdapter: options.installationFsAdapter,
  });

  const circuitBreakers = options.circuitBreakers ?? new CircuitBreakerRegistry();

  const getObservabilityLoopTelemetry = (): ObservabilityLoopTelemetry => ({
    enabled: observabilityLoopEnabled,
    running: observabilityTimer !== null && !shuttingDown,
    inProgress: observabilityInProgress,
    intervalMs: observabilityLoopIntervalMs,
    lastHeartbeatAt: observabilityLastHeartbeatAt,
    lastSuccessAt: observabilityLastSuccessAt,
    consecutiveFailures: observabilityConsecutiveFailures,
    lastErrorSummary: observabilityLastErrorSummary,
  });

  const reliabilityService = new ReliabilityService({
    db,
    backupDir: config.backupDir,
    auditLog,
    iamService,
    secretVault: sharedSecretVault,
    aiProviders,
    deliveryEngine,
    slackIntegrations,
    splunkIntegrations,
    splunkEsIntegrations,
    backupRestoreCoordinator,
    backupReplicationManager,
    backupScheduler,
    complianceScheduler,
    remediationService,
    assessmentManager,
    simulationManager,
    circuitBreakers,
    startedAt,
    startedAtMs,
    isShuttingDown: () => shuttingDown,
    getObservabilityLoopTelemetry,
    bootRecoveryTotals: {
      assessments: recoveredOrphansOnBoot,
      simulations: recoveredSimulationOrphansOnBoot,
      webhookDeliveries: recoveredDeliveryOrphansOnBoot,
      splunkEsDispatchedReconciliationRequired:
        recoveredSplunkEsMutationsOnBoot.markedReconciliationRequired,
      splunkEsPendingFailed:
        recoveredSplunkEsMutationsOnBoot.markedFailedPreDispatch,
      interruptedRestores: backupRestoreCoordinator.recoveredInterruptedRestoresOnBoot,
      interruptedComplianceRuns: recoveredComplianceRunsOnBoot,
      interruptedReplications: backupReplicationManager.recoveredInterruptedReplicationsOnBoot,
      interruptedScheduledBackups: backupScheduler.getStatus().recoveredInterruptedRunsOnBoot,
      expiredRiskAcceptances:
        typeof expiredRiskAcceptancesOnBoot === 'number' ? expiredRiskAcceptancesOnBoot : 0,
    },
    startupComponents,
    fsAdapter: options.installationFsAdapter,
    memoryUsageProvider: options.memoryUsageProvider,
    thresholds: options.reliabilityThresholds,
  });

  const performanceCollector = new PerformanceCollector({
    startedAtMs,
    enableEventLoopMonitor: options.enablePerformanceMonitors !== false,
    enablePeriodicSampling: !db.isMemory && options.enablePerformanceMonitors !== false,
    memoryUsageProvider: options.memoryUsageProvider,
  });

  const performanceService = new PerformanceService({
    collector: performanceCollector,
    db,
    reliabilityService,
    deliveryEngine,
    startedAtMs,
    thresholds: {
      memoryWarnRssMb: options.reliabilityThresholds?.memoryWarnRssMb,
      memoryCriticalRssMb: options.reliabilityThresholds?.memoryCriticalRssMb,
      webhookQueueWarnDepth: options.reliabilityThresholds?.webhookBackpressureThreshold,
    },
  });

  const selfHealthService = new SelfHealthService({
    db,
    backupDir: config.backupDir,
    auditLog,
    iamService,
    secretVault: sharedSecretVault,
    aiProviders,
    deliveryEngine,
    slackIntegrations,
    splunkIntegrations,
    splunkEsIntegrations,
    backupRestoreCoordinator,
    backupReplicationManager,
    backupScheduler,
    assessmentManager,
    simulationManager,
    adapterManager,
    operationalHealth,
    installationConfig,
    reliabilityService,
    circuitBreakers,
    performanceService,
    operationalAlerting,
    isShuttingDown: () => shuttingDown,
    startedAtMs,
  });

  const securityPostureService = new SecurityPostureService({
    db,
    auditLog,
    iamService,
    secretVault: sharedSecretVault,
    config,
    env,
  });

  const getOperationalMetrics = (recordPoint = false): OperationalMetricsSnapshot => {
    const health = getUnifiedHealth();
    const localBackups = listDatabaseBackups(config.backupDir, {
      includePartial: false,
    });
    const dHealth = deliveryEngine.getHealth();
    return operationalMetrics.buildSnapshot(
      {
        health,
        scheduledRuns: backupScheduler.getHistory(50),
        replicationRecords: backupReplicationManager.getReplicationHistory(100),
        restoreHistory: backupRestoreCoordinator.getRestoreHistory(50),
        backupSizesBytes: localBackups.map((b) => b.sizeBytes),
        deliveryQueuedCount: dHealth.queuedCount + dHealth.retryScheduledCount,
        deliveryDeadLetterCount: dHealth.deadLetterCount,
        activeAlertsBySeverity: operationalAlerting.getActiveSeverityCounts(),
      },
      recordPoint
    );
  };

  const evaluateOperationalAlerts = (
    evalOpts: {
      readonly actorId?: string;
      readonly correlationId?: string;
      readonly recordMetricsPoint?: boolean;
    } = {}
  ): AlertEvaluationResult => {
    const health = getUnifiedHealth();
    const result = operationalAlerting.evaluateAndDispatch(health, {
      actorId: evalOpts.actorId,
      correlationId: evalOpts.correlationId,
    });
    if (evalOpts.recordMetricsPoint !== false) {
      getOperationalMetrics(true);
    }
    return result;
  };

  if (observabilityLoopEnabled) {
    observabilityLastHeartbeatAt = startedAt;
    observabilityTimer = setInterval(() => {
      if (shuttingDown || !db.isOpen() || observabilityInProgress) return;
      observabilityInProgress = true;
      const tickIso = new Date().toISOString();
      observabilityLastHeartbeatAt = tickIso;
      const tickStartMs = Date.now();
      try {
        deliveryEngine.recoverStaleProcessingLeases(undefined, tickIso);
        remediationService.evaluateSlas({
          actorId: 'system:observability-loop',
        });
        evaluateOperationalAlerts({
          actorId: 'system:observability-loop',
          recordMetricsPoint: true,
        });
        void selfHealthService.runScheduledTickIfDue().catch(() => {
          // Scheduled self-health check failures are isolated and never disrupt the observability loop
        });
        observabilityLastSuccessAt = new Date().toISOString();
        observabilityConsecutiveFailures = 0;
        observabilityLastErrorSummary = null;
        performanceCollector.recordWorkloadExecution(
          'worker_tick',
          Date.now() - tickStartMs,
          'success'
        );
      } catch (err) {
        observabilityConsecutiveFailures += 1;
        observabilityLastErrorSummary =
          err instanceof Error ? err.message.slice(0, 180) : 'Observability loop failure';
        performanceCollector.recordWorkloadExecution(
          'worker_tick',
          Date.now() - tickStartMs,
          'failure'
        );
      } finally {
        observabilityInProgress = false;
      }
    }, observabilityLoopIntervalMs);
    observabilityTimer.unref?.();
    recordStartupComponent(
      'observability_sla_loop',
      false,
      'initialized',
      `Monitoring and SLA evaluation loop active (${Math.round(observabilityLoopIntervalMs / 1000)}s interval).`
    );
  } else {
    recordStartupComponent(
      'observability_sla_loop',
      false,
      'disabled',
      'Periodic observability loop disabled for this runtime configuration.'
    );
  }

  const getReadiness = () => {
    const dbOk = db.ping();
    const migrationsOk = dbOk && db.getSchemaVersion() >= 1;
    const acceptingTraffic = !shuttingDown && !backupRestoreCoordinator.isRestoreInProgress();
    const ready = dbOk && migrationsOk && acceptingTraffic;
    return {
      ready,
      checks: {
        database: (dbOk ? 'ok' : 'unavailable') as 'ok' | 'unavailable',
        migrations: (migrationsOk ? 'ok' : 'uninitialized') as 'ok' | 'uninitialized',
        acceptingTraffic,
      },
    };
  };

  const getDiagnostics = () => {
    const mem = process.memoryUsage();
    const readiness = getReadiness();
    return {
      app: 'SoVaEye',
      version: '1.0.1',
      nodeEnv: config.nodeEnv,
      startedAt,
      uptimeSeconds: Math.floor((Date.now() - startedAtMs) / 1000),
      readiness,
      database: {
        status: readiness.checks.database,
        schemaVersion: db.isOpen() ? db.getSchemaVersion() : null,
        storageMode: db.isMemory ? 'memory' : 'sqlite_wal',
        tableCounts: db.isOpen() ? db.getTableCounts() : null,
      },
      assessments: {
        activeCount: assessmentManager.getActiveCount(),
        maxConcurrent: assessmentManager.getMaxConcurrent(),
        retentionDays: assessmentManager.getRetentionDays(),
        statusCounts: assessmentManager.getStatusCounts(),
        scannerFailureCounts: assessmentManager.getScannerFailureCounts(),
        recoveredOrphansOnBoot,
        purgedExpiredOnBoot,
      },
      simulation: {
        activeCount: simulationManager.getActiveCount(),
        maxConcurrent: simulationManager.getMaxConcurrent(),
        persistedRuns: simulationManager.listRuns(50).length,
        recoveredOrphansOnBoot: recoveredSimulationOrphansOnBoot,
      },
      auth: {
        mode: 'enterprise_iam_rbac',
        iam: iamService.getAuthDiagnostics(),
        activeSessions: iamService.getAuthDiagnostics().activeSessionCount,
        legacyOperatorMode: operatorAuth.getStatus().mode,
        requireAuthForAllApis: true,
        enableSourceBrowser: config.enableSourceBrowser,
      },
      aiProviders: aiProviders.getSummary(),
      delivery: {
        health: deliveryEngine.getHealth(),
        stats: deliveryEngine.getStats(),
        config: deliveryEngine.getSanitizedConfig(),
      },
      slackIntegrations: slackIntegrations.getAdminStatusSummary(),
      splunkIntegrations: splunkIntegrations.getAdminStatusSummary(),
      splunkEsIntegrations: {
        ...splunkEsIntegrations.getAdminStatusSummary(),
        recoveredMutationsOnBoot: recoveredSplunkEsMutationsOnBoot,
      },
      splunkEventFanout: splunkEventFanout.getDiagnosticsSummary(),
      backups: (() => {
        const list = listDatabaseBackups(config.backupDir);
        return {
          totalCount: list.length,
          latest: list[0]
            ? {
                backupId: list[0].backupId,
                fileName: list[0].fileName,
                createdAt: list[0].createdAt,
                sizeBytes: list[0].sizeBytes,
                schemaVersion: list[0].schemaVersion,
              }
            : null,
        };
      })(),
      recentOperationalErrors: auditLog
        .list({ outcome: 'failure', limit: 8 })
        .map((ev) => ({
          eventId: ev.eventId,
          timestampUtc: ev.timestampUtc,
          actorId: ev.actorId,
          action: ev.action,
          targetResource: ev.targetResource,
        })),
      audit: auditLog.getSummary(),
      memoryMb: {
        rss: Math.round((mem.rss / (1024 * 1024)) * 10) / 10,
        heapUsed: Math.round((mem.heapUsed / (1024 * 1024)) * 10) / 10,
        heapTotal: Math.round((mem.heapTotal / (1024 * 1024)) * 10) / 10,
      },
    };
  };

  const shutdown = (reason = 'SIGTERM'): Promise<{ cancelledAssessments: number }> => {
    if (shutdownPromise) return shutdownPromise;
    shuttingDown = true;
    reliabilityService.setLifecyclePhase('draining');
    const shutdownStartMs = Date.now();
    const shutdownStartedAt = new Date(shutdownStartMs).toISOString();

    if (observabilityTimer) {
      clearInterval(observabilityTimer);
      observabilityTimer = null;
    }
    selfHealthService.cancelActiveRun();
    performanceCollector.stop();
    // Detach operational event listeners cleanly on shutdown to prevent post-shutdown fan-out
    assessmentManager.setEventListener(undefined);
    deliveryEngine.setDeadLetterListener(undefined);

    const stopWithOutcome = async (
      workerName: string,
      fn: () => Promise<unknown>,
      timeoutMs = 4000
    ): Promise<{
      readonly worker: string;
      readonly drained: boolean;
      readonly timedOut: boolean;
      readonly error: string | null;
      readonly value: unknown;
    }> => {
      let timer: ReturnType<typeof setTimeout> | null = null;
      try {
        const result = await Promise.race([
          fn().then((value) => ({ timedOut: false as const, value })),
          new Promise<{ timedOut: true; value: undefined }>((resolve) => {
            timer = setTimeout(() => resolve({ timedOut: true, value: undefined }), timeoutMs);
            timer.unref?.();
          }),
        ]);
        if (timer) clearTimeout(timer);
        return {
          worker: workerName,
          drained: !result.timedOut,
          timedOut: result.timedOut,
          error: result.timedOut ? `Timed out after ${timeoutMs}ms` : null,
          value: result.value,
        };
      } catch (err) {
        if (timer) clearTimeout(timer);
        return {
          worker: workerName,
          drained: false,
          timedOut: false,
          error: err instanceof Error ? err.message.slice(0, 160) : 'Worker shutdown error',
          value: undefined,
        };
      }
    };

    shutdownPromise = (async () => {
      const [assessOutcome, deliveryOutcome, backupOutcome, complianceOutcome] = await Promise.all([
        stopWithOutcome(
          'assessment_executor',
          () => assessmentManager.cancelAllActive(`SERVER_SHUTDOWN:${reason}`, 4000),
          4500
        ),
        stopWithOutcome(
          'webhook_delivery_worker',
          () => deliveryEngine.stopWorker(4000),
          4500
        ),
        stopWithOutcome(
          'backup_scheduler',
          () => backupScheduler.stop(4000),
          4500
        ),
        stopWithOutcome(
          'compliance_scheduler',
          () => complianceScheduler.stop(4000),
          4500
        ),
      ]);

      const cancelledAssessments =
        typeof assessOutcome.value === 'number' ? assessOutcome.value : 0;
      const deliveryShutdown =
        (deliveryOutcome.value as { drained: number; aborted: number } | undefined) ?? {
          drained: 0,
          aborted: 0,
        };
      const workersStopped = [
        assessOutcome,
        deliveryOutcome,
        backupOutcome,
        complianceOutcome,
      ].map(({ worker, drained, timedOut, error }) => ({
        worker,
        drained,
        timedOut,
        error,
      }));
      const anyTimedOut = workersStopped.some((w) => w.timedOut);

      let databaseClosed = false;
      if (db.isOpen()) {
        try {
          auditLog.record({
            actorId: 'system',
            action: 'server.shutdown',
            targetResource: 'sovaeye:runtime',
            outcome: anyTimedOut ? 'timed_out' : 'success',
            correlationId: 'shutdown',
            metadata: {
              reason,
              cancelledAssessments,
              deliveryWorkerDrained: deliveryShutdown.drained,
              deliveryWorkerAborted: deliveryShutdown.aborted,
              anyWorkerTimedOut: anyTimedOut,
              uptimeSeconds: Math.floor((Date.now() - startedAtMs) / 1000),
            },
          });
        } catch {
          // Best-effort shutdown audit
        }
        db.close();
        databaseClosed = true;
      }

      const completedAtMs = Date.now();
      const summary: ShutdownDrainSummary = {
        reason,
        startedAt: shutdownStartedAt,
        completedAt: new Date(completedAtMs).toISOString(),
        durationMs: Math.max(0, completedAtMs - shutdownStartMs),
        timedOut: anyTimedOut,
        cancelledAssessments,
        cancelledSimulations: 0,
        workersStopped,
        databaseClosed,
      };
      reliabilityService.recordShutdownSummary(summary);
      return { cancelledAssessments };
    })();
    return shutdownPromise;
  };

  return {
    config,
    db,
    auditLog,
    iamService,
    operatorAuth,
    credentialManager,
    connectionProfiles,
    adapterManager,
    assessmentModuleRunner,
    assessmentManager,
    simulationManager,
    aiProviders,
    secretVault: sharedSecretVault,
    backupRestoreCoordinator,
    backupReplicationManager,
    backupScheduler,
    operationalMetrics,
    operationalHealth,
    operationalAlerting,
    riskAcceptanceService,
    complianceService,
    driftService,
    complianceScheduler,
    remediationService,
    installationConfig,
    circuitBreakers,
    reliabilityService,
    performanceCollector,
    performanceService,
    selfHealthService,
    securityPostureService,
    findingsTriageService,
    deliveryEngine,
    slackIntegrations,
    splunkIntegrations,
    splunkEsIntegrations,
    splunkEventFanout,
    dispatchOperationalEvent,
    startedAt,
    startedAtMs,
    recoveredOrphansOnBoot,
    recoveredSimulationOrphansOnBoot,
    recoveredDeliveryOrphansOnBoot,
    recoveredHealthRunsOnBoot,
    recoveredSplunkEsMutationsOnBoot,
    purgedExpiredOnBoot,
    isShuttingDown: () => shuttingDown,
    getReadiness,
    getUnifiedHealth,
    getOperationalMetrics,
    evaluateOperationalAlerts,
    getDiagnostics,
    shutdown,
  };
}
