/**
 * Stage 9H — Enterprise Reliability, Resilience & Fault-Tolerance Engineering Types.
 *
 * Defines structured failure classification, lifecycle state machines, database
 * reliability telemetry, circuit-breaker states, reconciliation reports, resource
 * pressure degradation posture, and unified reliability overview DTOs.
 */

export type ApplicationLifecyclePhase =
  | 'initializing'
  | 'starting_workers'
  | 'running'
  | 'degraded'
  | 'draining'
  | 'stopped'
  | 'failed';

export type ReliabilityHealthStatus =
  | 'healthy'
  | 'degraded'
  | 'unhealthy'
  | 'disabled';

export type SqliteFailureCategory =
  | 'sqlite_busy'
  | 'sqlite_locked'
  | 'sqlite_full'
  | 'sqlite_readonly'
  | 'sqlite_corrupt'
  | 'sqlite_ioerr'
  | 'sqlite_cantopen'
  | 'sqlite_constraint'
  | 'database_closed'
  | 'unknown_database_error';

export interface ClassifiedDatabaseError {
  readonly category: SqliteFailureCategory;
  readonly retryable: boolean;
  readonly critical: boolean;
  readonly sanitizedMessage: string;
  readonly remediation: string;
}

export interface DatabaseReliabilityMetrics {
  readonly open: boolean;
  readonly pingOk: boolean;
  readonly schemaVersion: number | null;
  readonly storageMode: 'sqlite_wal' | 'memory';
  readonly journalMode: string;
  readonly synchronousMode: string;
  readonly busyTimeoutMs: number;
  readonly totalTransactions: number;
  readonly busyEventsCount: number;
  readonly busyRetriesSucceeded: number;
  readonly busyRetriesExhausted: number;
  readonly slowOperationsCount: number;
  readonly slowThresholdMs: number;
  readonly maxObservedOperationMs: number;
  readonly writeErrorsCount: number;
  readonly lastErrorCategory: SqliteFailureCategory | null;
  readonly lastErrorAt: string | null;
  readonly lastErrorSummary: string | null;
  readonly walFileSizeBytes: number | null;
  readonly shmFilePresent: boolean;
  readonly integrityStatus: 'ok' | 'failed' | 'unavailable';
  readonly status: ReliabilityHealthStatus;
}

export type CircuitBreakerState = 'closed' | 'open' | 'half_open';

export type IntegrationFailureCategory =
  | 'none'
  | 'network_timeout'
  | 'connection_reset'
  | 'connection_refused'
  | 'dns_failure'
  | 'tls_error'
  | 'ssrf_blocked'
  | 'rate_limited_429'
  | 'server_error_5xx'
  | 'client_error_4xx'
  | 'auth_failure'
  | 'remote_unavailable'
  | 'integrity_mismatch'
  | 'unknown_error';

export type IsolatedIntegrationKey =
  | 'ai_providers'
  | 'slack_webhooks'
  | 'webhook_delivery'
  | 'splunk_hec'
  | 'splunk_es_rest'
  | 's3_backup_storage';

export interface CircuitBreakerSnapshot {
  readonly integrationKey: IsolatedIntegrationKey;
  readonly label: string;
  readonly state: CircuitBreakerState;
  readonly failureThreshold: number;
  readonly cooldownMs: number;
  readonly consecutiveFailures: number;
  readonly totalFailures: number;
  readonly totalSuccesses: number;
  readonly rejectedWhileOpenCount: number;
  readonly lastFailureCategory: IntegrationFailureCategory;
  readonly lastFailureAt: string | null;
  readonly lastSuccessAt: string | null;
  readonly openedAt: string | null;
  readonly nextProbeAt: string | null;
  readonly lastErrorSummary: string | null;
  readonly retryStormSuppressed: boolean;
}

export type ReliabilityWorkerKey =
  | 'webhook_delivery_worker'
  | 'backup_scheduler'
  | 'backup_replication_worker'
  | 'restore_coordinator'
  | 'compliance_scheduler'
  | 'observability_sla_loop'
  | 'assessment_executor'
  | 'simulation_executor';

export interface ReliabilityWorkerStatus {
  readonly workerKey: ReliabilityWorkerKey;
  readonly label: string;
  readonly enabled: boolean;
  readonly running: boolean;
  readonly state: 'running' | 'idle' | 'busy' | 'degraded' | 'stopped' | 'disabled';
  readonly health: ReliabilityHealthStatus;
  readonly inFlightCount: number;
  readonly maxConcurrency: number;
  readonly queueDepth: number;
  readonly failedOrDeadLetterCount: number;
  readonly consecutiveFailures: number;
  readonly lastHeartbeatAt: string | null;
  readonly heartbeatAgeSeconds: number | null;
  readonly heartbeatStale: boolean;
  readonly lastSuccessAt: string | null;
  readonly lastErrorSummary: string | null;
  readonly recoveredOnBootCount: number;
  readonly supportsLeaseExpiration: boolean;
  readonly note: string;
}

export interface StartupComponentOutcome {
  readonly component: string;
  readonly critical: boolean;
  readonly status: 'initialized' | 'degraded' | 'disabled' | 'failed';
  readonly message: string;
  readonly initializedAt: string;
}

export interface ShutdownDrainSummary {
  readonly reason: string;
  readonly startedAt: string;
  readonly completedAt: string;
  readonly durationMs: number;
  readonly timedOut: boolean;
  readonly cancelledAssessments: number;
  readonly cancelledSimulations: number;
  readonly workersStopped: readonly {
    readonly worker: string;
    readonly drained: boolean;
    readonly timedOut: boolean;
    readonly error: string | null;
  }[];
  readonly databaseClosed: boolean;
}

export interface ApplicationLifecycleSnapshot {
  readonly phase: ApplicationLifecyclePhase;
  readonly startedAt: string;
  readonly uptimeSeconds: number;
  readonly shuttingDown: boolean;
  readonly acceptingTraffic: boolean;
  readonly restoreInProgress: boolean;
  readonly nodeVersion: string;
  readonly singleNodeMode: true;
  readonly startupComponents: readonly StartupComponentOutcome[];
  readonly bootRecoveryTotals: {
    readonly assessments: number;
    readonly simulations: number;
    readonly webhookDeliveries: number;
    readonly splunkEsDispatchedReconciliationRequired: number;
    readonly splunkEsPendingFailed: number;
    readonly interruptedRestores: number;
    readonly interruptedComplianceRuns: number;
    readonly interruptedReplications: number;
    readonly interruptedScheduledBackups: number;
    readonly expiredRiskAcceptances: number;
  };
  readonly lastShutdownSummary: ShutdownDrainSummary | null;
}

export type ConsistencyWorkflowKey =
  | 'backup_and_restore'
  | 'webhook_delivery'
  | 'offsite_replication'
  | 'compliance_runs'
  | 'remediation_cases'
  | 'splunk_es_mutations'
  | 'audit_hash_chain'
  | 'first_run_setup'
  | 'integration_configurations';

export interface WorkflowConsistencyStatus {
  readonly workflow: ConsistencyWorkflowKey;
  readonly label: string;
  readonly status: 'consistent' | 'attention_required' | 'inconsistent';
  readonly orphanedInProgressCount: number;
  readonly pendingOperatorActionCount: number;
  readonly reconciledCount: number;
  readonly autoRetriedExternalWrites: 0;
  readonly summary: string;
  readonly guidance: string | null;
}

export interface RecoveryEventRecord {
  readonly eventId: string;
  readonly timestamp: string;
  readonly trigger: 'boot' | 'operator_reconcile' | 'worker_sweep' | 'shutdown';
  readonly actorId: string;
  readonly workflow: ConsistencyWorkflowKey | 'lifecycle' | 'circuit_breaker';
  readonly action: string;
  readonly affectedCount: number;
  readonly outcome: 'reconciled' | 'detected' | 'noop' | 'failed';
  readonly summary: string;
}

export interface ReconciliationRunReport {
  readonly runId: string;
  readonly executedAt: string;
  readonly trigger: 'boot' | 'operator_reconcile';
  readonly actorId: string;
  readonly dryRun: boolean;
  readonly overallStatus: 'consistent' | 'attention_required' | 'inconsistent';
  readonly totalOrphansDetected: number;
  readonly totalReconciled: number;
  readonly workflows: readonly WorkflowConsistencyStatus[];
  readonly auditChainValid: boolean;
  readonly auditChainCheckedEvents: number;
}

export interface ResourcePressureSnapshot {
  readonly evaluatedAt: string;
  readonly overallStatus: ReliabilityHealthStatus;
  readonly memory: {
    readonly rssMb: number;
    readonly heapUsedMb: number;
    readonly heapTotalMb: number;
    readonly warnRssMb: number;
    readonly criticalRssMb: number;
    readonly status: ReliabilityHealthStatus;
  };
  readonly disk: {
    readonly availableBytes: number | null;
    readonly totalBytes: number | null;
    readonly availableMb: number | null;
    readonly status: ReliabilityHealthStatus;
    readonly summary: string;
  };
  readonly queues: {
    readonly webhookQueuedCount: number;
    readonly webhookRetryScheduledCount: number;
    readonly webhookDeadLetterCount: number;
    readonly webhookBackpressureThreshold: number;
    readonly activeAssessments: number;
    readonly maxConcurrentAssessments: number;
    readonly activeSimulations: number;
    readonly maxConcurrentSimulations: number;
    readonly status: ReliabilityHealthStatus;
    readonly eventsSilentlyDiscarded: 0;
  };
  readonly degradedReasons: readonly string[];
}

export interface DegradedComponentNotice {
  readonly component: string;
  readonly severity: 'warning' | 'critical';
  readonly status: ReliabilityHealthStatus;
  readonly reason: string;
  readonly diagnosticGuidance: string;
  readonly drilldownTarget:
    | 'system_ops'
    | 'backup_recovery'
    | 'installation_config'
    | 'ai_providers'
    | 'audit_governance'
    | 'integrations';
}

export interface ReliabilityOverviewSnapshot {
  readonly evaluatedAt: string;
  readonly overallStatus: ReliabilityHealthStatus;
  readonly classification: 'Enterprise Pilot-Ready';
  readonly singleNodeNotice: string;
  readonly lifecycle: ApplicationLifecycleSnapshot;
  readonly database: DatabaseReliabilityMetrics;
  readonly workers: readonly ReliabilityWorkerStatus[];
  readonly circuitBreakers: readonly CircuitBreakerSnapshot[];
  readonly consistency: ReconciliationRunReport;
  readonly resources: ResourcePressureSnapshot;
  readonly backupAndRecoverySummary: {
    readonly status: ReliabilityHealthStatus;
    readonly totalLocalBackups: number;
    readonly verifiedLocalBackups: number;
    readonly partialBackups: number;
    readonly failedScheduledRuns: number;
    readonly failedReplications: number;
    readonly interruptedReplications: number;
    readonly failedOrRolledBackRestores: number;
    readonly restoreInProgress: boolean;
    readonly summary: string;
  };
  readonly degradedComponents: readonly DegradedComponentNotice[];
  readonly recentRecoveryEvents: readonly RecoveryEventRecord[];
}
