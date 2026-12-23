/**
 * Stage 9C — Enterprise Operational Monitoring, Alerting & Observability Types.
 *
 * Defines the authoritative unified health model, backup & DR monitoring posture,
 * background worker observability snapshots, alerting configuration & lifecycle,
 * and bounded historical operational metrics.
 */

export type OperationalHealthState =
  | 'healthy'
  | 'degraded'
  | 'unhealthy'
  | 'unknown'
  | 'disabled';

export type ComponentHealthId =
  | 'process_liveness'
  | 'application_readiness'
  | 'database_integrity'
  | 'background_workers'
  | 'backup_scheduler'
  | 'backup_freshness'
  | 'remote_replication'
  | 'storage_capacity'
  | 'secret_vault'
  | 'integrations'
  | 'recovery_subsystem'
  | 'compliance_operations'
  | 'remediation_workflow';

export type AdminDrilldownTarget =
  | 'system_ops'
  | 'backup_recovery'
  | 'ai_providers'
  | 'sessions'
  | 'platform_config'
  | 'audit_governance'
  | 'integrations';

export interface ComponentHealthCheck {
  readonly id: ComponentHealthId;
  readonly label: string;
  readonly state: OperationalHealthState;
  readonly critical: boolean;
  readonly summary: string;
  readonly checkedAt: string;
  readonly drilldownTarget: AdminDrilldownTarget;
  readonly details: Record<string, string | number | boolean | null>;
}

export type WorkerId =
  | 'webhook_delivery_worker'
  | 'backup_scheduler'
  | 'backup_replication_worker'
  | 'restore_coordinator'
  | 'assessment_executor'
  | 'simulation_executor';

export type WorkerOperationalState =
  | 'running'
  | 'idle'
  | 'busy'
  | 'stopped'
  | 'degraded'
  | 'disabled';

export interface WorkerObservabilityRecord {
  readonly workerId: WorkerId;
  readonly label: string;
  readonly state: WorkerOperationalState;
  readonly healthState: OperationalHealthState;
  readonly enabled: boolean;
  readonly running: boolean;
  readonly lastHeartbeatAt: string | null;
  readonly heartbeatAgeSeconds: number | null;
  readonly heartbeatStale: boolean;
  readonly lastSuccessAt: string | null;
  readonly consecutiveFailures: number;
  readonly currentWorkload: number;
  readonly maxConcurrency: number;
  readonly queueDepth: number;
  readonly lastProcessingDurationMs: number | null;
  readonly lastErrorCategory: string | null;
  readonly recoveredOnBoot: number;
}

/**
 * Backup & Replication posture explicitly separates:
 * - backup created
 * - backup verified
 * - backup replicated
 * - remote copy verified
 * - restore completed
 * so no operational state is ever conflated.
 */
export interface BackupMonitoringPosture {
  readonly evaluatedAt: string;
  readonly local: {
    readonly totalBackups: number;
    readonly completeBackups: number;
    readonly partialBackups: number;
    readonly lastBackupCreatedAt: string | null;
    readonly lastBackupVerifiedAt: string | null;
    readonly lastBackupId: string | null;
    readonly lastBackupFileName: string | null;
    readonly latestKnownGoodBackupId: string | null;
    readonly latestKnownGoodFileName: string | null;
    readonly latestKnownGoodCreatedAt: string | null;
    readonly backupAgeHours: number | null;
    readonly rpoTargetHours: number;
    readonly rpoBreached: boolean;
    readonly rpoWarning: boolean;
    readonly storageUsedBytes: number;
    readonly storageCapacityBytes: number;
    readonly storageUtilizationPercent: number;
    readonly storageThresholdState: OperationalHealthState;
  };
  readonly scheduler: {
    readonly enabled: boolean;
    readonly running: boolean;
    readonly inProgress: boolean;
    readonly frequency: string;
    readonly timezone: string;
    readonly nextScheduledBackupAt: string | null;
    readonly lastScheduledRunAt: string | null;
    readonly lastScheduledRunStatus: string | null;
    readonly lastSuccessfulScheduledBackupAt: string | null;
    readonly missedSchedulePending: boolean;
    readonly consecutiveScheduledFailures: number;
    readonly interruptedRunsCount: number;
  };
  readonly replication: {
    readonly enabled: boolean;
    readonly configured: boolean;
    readonly inProgress: boolean;
    readonly lastReplicatedAt: string | null;
    readonly lastRemoteVerifiedAt: string | null;
    readonly latestKnownGoodRemoteBackupId: string | null;
    readonly latestKnownGoodRemoteFileName: string | null;
    readonly pendingQueueCount: number;
    readonly failedAttemptsCount: number;
    readonly interruptedCount: number;
    readonly consecutiveFailures: number;
    readonly lastErrorCategory: string | null;
  };
  readonly recovery: {
    readonly restoreInProgress: boolean;
    readonly activeRestoreFileName: string | null;
    readonly lastRestoreCompletedAt: string | null;
    readonly lastRestoreStatus: string | null;
    readonly recentFailedOrRolledBackCount: number;
    readonly interruptedRestoresOnBoot: number;
  };
}

export interface IntegrationHealthEntry {
  readonly id: 'ai_providers' | 'slack' | 'splunk_hec' | 'splunk_es' | 'remote_backup_storage';
  readonly label: string;
  readonly optional: boolean;
  readonly configuredCount: number;
  readonly enabledCount: number;
  readonly healthyCount: number;
  readonly degradedCount: number;
  readonly state: OperationalHealthState;
  readonly summary: string;
  readonly lastCheckedAt: string | null;
  readonly drilldownTarget: AdminDrilldownTarget;
}

export interface UnifiedHealthSnapshot {
  readonly evaluatedAt: string;
  readonly app: string;
  readonly version: string;
  readonly uptimeSeconds: number;
  readonly overallState: OperationalHealthState;
  readonly liveness: {
    readonly alive: true;
    readonly state: 'healthy';
    readonly uptimeSeconds: number;
  };
  readonly readiness: {
    readonly ready: boolean;
    readonly state: OperationalHealthState;
    readonly checks: {
      readonly database: 'ok' | 'unavailable';
      readonly migrations: 'ok' | 'uninitialized';
      readonly acceptingTraffic: boolean;
    };
  };
  readonly components: readonly ComponentHealthCheck[];
  readonly workers: readonly WorkerObservabilityRecord[];
  readonly backupPosture: BackupMonitoringPosture;
  readonly integrations: readonly IntegrationHealthEntry[];
  readonly storage: {
    readonly backupUsedBytes: number;
    readonly backupCapacityBytes: number;
    readonly utilizationPercent: number;
    readonly warnPercent: number;
    readonly criticalPercent: number;
    readonly state: OperationalHealthState;
    readonly databaseSizeBytes: number | null;
  };
  readonly summaryCounts: {
    readonly healthy: number;
    readonly degraded: number;
    readonly unhealthy: number;
    readonly unknown: number;
    readonly disabled: number;
  };
}

// ============================================================================
// Alerting & Incident Management Types
// ============================================================================

export type AlertSeverity = 'info' | 'warning' | 'critical';

export type OperationalAlertRuleId =
  | 'scheduled_backup_failed'
  | 'backup_schedule_missed'
  | 'backup_rpo_exceeded'
  | 'remote_replication_failed'
  | 'remote_verification_failed'
  | 'storage_capacity_exceeded'
  | 'restore_failed_or_rolled_back'
  | 'background_worker_stopped'
  | 'database_health_failed'
  | 'secret_vault_unavailable'
  | 'critical_integration_degraded'
  | 'compliance_schedule_missed'
  | 'compliance_drift_detected'
  | 'critical_control_regression'
  | 'remediation_overdue'
  | 'remediation_sla_breached'
  | 'remediation_verification_failed'
  | 'remediation_case_reopened'
  | 'risk_acceptance_expired';

export const STAGE_9E_DOMAIN_ALERT_RULE_IDS: readonly OperationalAlertRuleId[] = [
  'compliance_schedule_missed',
  'compliance_drift_detected',
  'critical_control_regression',
  'remediation_overdue',
  'remediation_sla_breached',
  'remediation_verification_failed',
  'remediation_case_reopened',
  'risk_acceptance_expired',
] as const;

export const ALL_OPERATIONAL_ALERT_RULE_IDS: readonly OperationalAlertRuleId[] = [
  'scheduled_backup_failed',
  'backup_schedule_missed',
  'backup_rpo_exceeded',
  'remote_replication_failed',
  'remote_verification_failed',
  'storage_capacity_exceeded',
  'restore_failed_or_rolled_back',
  'background_worker_stopped',
  'database_health_failed',
  'secret_vault_unavailable',
  'critical_integration_degraded',
  ...STAGE_9E_DOMAIN_ALERT_RULE_IDS,
] as const;

export interface OperationalAlertRuleConfig {
  readonly enabled: boolean;
  readonly severity: AlertSeverity;
}

export interface OperationalAlertConfig {
  readonly enabled: boolean;
  readonly cooldownSeconds: number;
  readonly rpoMaxAgeHours: number;
  readonly storageWarnPercent: number;
  readonly storageCriticalPercent: number;
  readonly workerHeartbeatTimeoutSeconds: number;
  readonly webhookDestinationUrls: readonly string[];
  readonly rules: Record<OperationalAlertRuleId, OperationalAlertRuleConfig>;
  readonly updatedAt: string | null;
  readonly updatedBy: string | null;
}

export interface OperationalAlertConfigInput {
  readonly enabled?: boolean;
  readonly cooldownSeconds?: number;
  readonly rpoMaxAgeHours?: number;
  readonly storageWarnPercent?: number;
  readonly storageCriticalPercent?: number;
  readonly workerHeartbeatTimeoutSeconds?: number;
  readonly webhookDestinationUrls?: readonly string[];
  readonly rules?: Partial<
    Record<OperationalAlertRuleId, Partial<OperationalAlertRuleConfig>>
  >;
}

export type AlertLifecycleStatus = 'active' | 'acknowledged' | 'resolved';

export interface AlertDeliveryRef {
  readonly deliveryId: string;
  readonly destinationRef: string;
  readonly status: string;
  readonly enqueuedAt: string;
  readonly errorCategory: string | null;
}

export interface OperationalAlertRecord {
  readonly alertId: string;
  readonly fingerprint: string;
  readonly ruleId: OperationalAlertRuleId;
  readonly severity: AlertSeverity;
  readonly status: AlertLifecycleStatus;
  readonly componentId: ComponentHealthId;
  readonly title: string;
  readonly message: string;
  readonly correlationId: string;
  readonly firstTriggeredAt: string;
  readonly lastTriggeredAt: string;
  readonly lastDispatchedAt: string | null;
  readonly resolvedAt: string | null;
  readonly acknowledgedAt: string | null;
  readonly acknowledgedBy: string | null;
  readonly occurrenceCount: number;
  readonly suppressedByCooldownCount: number;
  readonly deliveries: readonly AlertDeliveryRef[];
  readonly metadata: Record<string, string | number | boolean | null>;
}

export interface OperationalIncidentRecord {
  readonly incidentId: string;
  readonly alertId: string;
  readonly ruleId: OperationalAlertRuleId;
  readonly severity: AlertSeverity;
  readonly action: 'triggered' | 'escalated' | 'acknowledged' | 'resolved' | 'delivery_enqueued' | 'delivery_rejected';
  readonly timestamp: string;
  readonly correlationId: string;
  readonly summary: string;
  readonly actorId: string | null;
}

export interface AlertEvaluationResult {
  readonly evaluatedAt: string;
  readonly triggeredCount: number;
  readonly deduplicatedCount: number;
  readonly cooldownSuppressedCount: number;
  readonly resolvedCount: number;
  readonly dispatchedDeliveriesCount: number;
  readonly activeAlerts: readonly OperationalAlertRecord[];
}

export interface OperationalAlertsOverview {
  readonly evaluatedAt: string;
  readonly activeCount: number;
  readonly criticalActiveCount: number;
  readonly warningActiveCount: number;
  readonly infoActiveCount: number;
  readonly acknowledgedCount: number;
  readonly activeAlerts: readonly OperationalAlertRecord[];
  readonly recentIncidents: readonly OperationalIncidentRecord[];
  readonly config: OperationalAlertConfig;
}

// ============================================================================
// Bounded Operational Metrics & Historical Trends Types
// ============================================================================

export interface MetricsHistoryPoint {
  readonly timestamp: string;
  readonly overallState: OperationalHealthState;
  readonly backupSuccessRatePercent: number | null;
  readonly replicationSuccessRatePercent: number | null;
  readonly avgBackupDurationMs: number | null;
  readonly lastBackupSizeBytes: number | null;
  readonly avgReplicationDurationMs: number | null;
  readonly lastRestoreDurationMs: number | null;
  readonly storageUsedBytes: number;
  readonly storageUtilizationPercent: number;
  readonly workerFailureCount: number;
  readonly activeAlertsCritical: number;
  readonly activeAlertsWarning: number;
  readonly activeAlertsInfo: number;
  readonly deliveryDeadLetterCount: number;
}

export interface OperationalMetricsSnapshot {
  readonly collectedAt: string;
  readonly retentionBounds: {
    readonly maxHistoryPoints: number;
    readonly currentHistoryPoints: number;
    readonly maxAgeHours: number;
  };
  readonly current: {
    readonly backupCountTotal: number;
    readonly backupSuccessRatePercent: number | null;
    readonly avgBackupDurationMs: number | null;
    readonly lastBackupSizeBytes: number | null;
    readonly replicationCountTotal: number;
    readonly replicationSuccessRatePercent: number | null;
    readonly avgReplicationDurationMs: number | null;
    readonly restoreCountTotal: number;
    readonly lastRestoreDurationMs: number | null;
    readonly storageUsedBytes: number;
    readonly storageCapacityBytes: number;
    readonly storageUtilizationPercent: number;
    readonly workerFailureCount: number;
    readonly deliveryQueuedCount: number;
    readonly deliveryDeadLetterCount: number;
    readonly alertCountsBySeverity: {
      readonly critical: number;
      readonly warning: number;
      readonly info: number;
    };
  };
  readonly history: readonly MetricsHistoryPoint[];
}

export const OPS_ALERT_CONFIG_SETTINGS_KEY = 'ops_observability_alert_config_v1';
export const OPS_ALERTS_LEDGER_FILE = '.ops-alerts-ledger.json';
export const OPS_METRICS_HISTORY_FILE = '.ops-metrics-history.json';

export const DEFAULT_OPERATIONAL_ALERT_CONFIG: OperationalAlertConfig = {
  enabled: true,
  cooldownSeconds: 900,
  rpoMaxAgeHours: 24,
  storageWarnPercent: 80,
  storageCriticalPercent: 95,
  workerHeartbeatTimeoutSeconds: 180,
  webhookDestinationUrls: [],
  rules: {
    scheduled_backup_failed: { enabled: true, severity: 'critical' },
    backup_schedule_missed: { enabled: true, severity: 'warning' },
    backup_rpo_exceeded: { enabled: true, severity: 'critical' },
    remote_replication_failed: { enabled: true, severity: 'critical' },
    remote_verification_failed: { enabled: true, severity: 'critical' },
    storage_capacity_exceeded: { enabled: true, severity: 'warning' },
    restore_failed_or_rolled_back: { enabled: true, severity: 'critical' },
    background_worker_stopped: { enabled: true, severity: 'critical' },
    database_health_failed: { enabled: true, severity: 'critical' },
    secret_vault_unavailable: { enabled: true, severity: 'critical' },
    critical_integration_degraded: { enabled: true, severity: 'warning' },
    compliance_schedule_missed: { enabled: true, severity: 'warning' },
    compliance_drift_detected: { enabled: true, severity: 'warning' },
    critical_control_regression: { enabled: true, severity: 'critical' },
    remediation_overdue: { enabled: true, severity: 'warning' },
    remediation_sla_breached: { enabled: true, severity: 'critical' },
    remediation_verification_failed: { enabled: true, severity: 'warning' },
    remediation_case_reopened: { enabled: true, severity: 'warning' },
    risk_acceptance_expired: { enabled: true, severity: 'warning' },
  },
  updatedAt: null,
  updatedBy: null,
};
