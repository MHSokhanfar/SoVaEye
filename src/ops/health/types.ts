/**
 * Stage 9J — Enterprise Self-Health Check, Diagnostics & Guided Remediation Types.
 *
 * Explicitly separates three integrated operational responsibilities:
 * 1. Health Check   — Is this component functioning safely right now?
 * 2. Readiness Check — Is this component configured and validated for its intended role? (Stage 9G)
 * 3. Diagnostics    — What is wrong, what evidence supports it, what is the likely cause
 *                     (explicitly marked when a hypothesis), what is the impact, and how to remediate safely?
 */

import type { PermissionKey } from '../../iam/types';

export type SelfHealthState =
  | 'healthy'
  | 'degraded'
  | 'unhealthy'
  | 'unknown'
  | 'disabled'
  | 'not_applicable'
  | 'timed_out';

export type HealthCheckCategory =
  | 'application_api'
  | 'database_persistence'
  | 'background_workers'
  | 'assessment_engine'
  | 'ai_providers'
  | 'external_integrations'
  | 'backup_dr'
  | 'secret_vault'
  | 'storage_capacity';

export const ALL_HEALTH_CHECK_CATEGORIES: readonly HealthCheckCategory[] = [
  'application_api',
  'database_persistence',
  'background_workers',
  'assessment_engine',
  'ai_providers',
  'external_integrations',
  'backup_dr',
  'secret_vault',
  'storage_capacity',
] as const;

export type DiagnosticSeverity = 'Critical' | 'High' | 'Medium' | 'Low';
export type CheckResultSeverity = DiagnosticSeverity | 'Info';

export type IntegrationMaturityStage =
  | 'not_configured'
  | 'configuration_present'
  | 'locally_validated'
  | 'connectivity_tested'
  | 'authentication_validated'
  | 'operational'
  | 'degraded'
  | 'failed'
  | 'unknown';

export type RemediationRiskLevel = 'low' | 'medium' | 'high';
export type RemediationMode = 'advisory_manual' | 'allowlisted_automated';

export interface RemediationGuidance {
  readonly mode: RemediationMode;
  readonly actionId: string | null;
  readonly title: string;
  readonly summary: string;
  readonly steps: readonly string[];
  readonly requiredPermissions: readonly PermissionKey[];
  readonly expectedImpact: string;
  readonly prerequisites: readonly string[];
  readonly riskLevel: RemediationRiskLevel;
  readonly reversibility: string;
  readonly verificationMethod: string;
}

export interface HealthCheckThresholds {
  readonly dbSizeWarnMb: number;
  readonly dbSizeCriticalMb: number;
  readonly walSizeWarnMb: number;
  readonly walSizeCriticalMb: number;
  readonly memoryWarnRssMb: number;
  readonly memoryCriticalRssMb: number;
  readonly eventLoopWarnP95Ms: number;
  readonly eventLoopCriticalP95Ms: number;
  readonly webhookQueueWarnDepth: number;
  readonly webhookQueueCriticalDepth: number;
  readonly storageWarnPercent: number;
  readonly storageCriticalPercent: number;
  readonly workerHeartbeatTimeoutSeconds: number;
  readonly backupRpoWarnFactor: number;
}

export const DEFAULT_HEALTH_CHECK_THRESHOLDS: HealthCheckThresholds = {
  dbSizeWarnMb: 1024,
  dbSizeCriticalMb: 2048,
  walSizeWarnMb: 64,
  walSizeCriticalMb: 256,
  memoryWarnRssMb: 768,
  memoryCriticalRssMb: 1536,
  eventLoopWarnP95Ms: 100,
  eventLoopCriticalP95Ms: 250,
  webhookQueueWarnDepth: 100,
  webhookQueueCriticalDepth: 500,
  storageWarnPercent: 75,
  storageCriticalPercent: 90,
  workerHeartbeatTimeoutSeconds: 180,
  backupRpoWarnFactor: 0.75,
};

export interface HealthCheckExecutionContext {
  readonly runId: string;
  readonly correlationId: string;
  readonly now: Date;
  readonly signal: AbortSignal;
  readonly thresholds: HealthCheckThresholds;
}

export interface HealthCheckHandlerOutput {
  readonly state: SelfHealthState;
  readonly severity?: CheckResultSeverity;
  readonly summary: string;
  readonly evidence?: Record<string, unknown>;
  readonly measuredValues?: Record<string, string | number | boolean | null | undefined>;
  readonly likelyCause?: string | null;
  readonly causeIsHypothesis?: boolean;
  readonly operationalImpact?: string | null;
  readonly remediation?: RemediationGuidance | null;
  readonly errorSummary?: string | null;
}

export interface HealthCheckDefinition {
  readonly checkId: string;
  readonly component: string;
  readonly category: HealthCheckCategory;
  readonly title: string;
  readonly description: string;
  readonly readOnly: boolean;
  readonly defaultTimeoutMs: number;
  readonly critical: boolean;
  readonly requiredPermission?: PermissionKey;
  readonly alertRuleId?: string;
  readonly execute: (
    ctx: HealthCheckExecutionContext
  ) => Promise<HealthCheckHandlerOutput> | HealthCheckHandlerOutput;
}

export interface RegisteredHealthCheckMetadata {
  readonly checkId: string;
  readonly component: string;
  readonly category: HealthCheckCategory;
  readonly title: string;
  readonly description: string;
  readonly readOnly: boolean;
  readonly defaultTimeoutMs: number;
  readonly critical: boolean;
  readonly requiredPermission: PermissionKey | null;
}

export interface NormalizedHealthCheckResult {
  readonly id: string;
  readonly runId: string;
  readonly checkId: string;
  readonly component: string;
  readonly category: HealthCheckCategory;
  readonly state: SelfHealthState;
  readonly severity: CheckResultSeverity;
  readonly readOnly: boolean;
  readonly durationMs: number;
  readonly executedAt: string;
  readonly summary: string;
  readonly evidence: Record<string, unknown>;
  readonly measuredValues: Record<string, string | number | boolean | null>;
  readonly likelyCause: string | null;
  readonly causeIsHypothesis: boolean;
  readonly operationalImpact: string | null;
  readonly remediation: RemediationGuidance | null;
  readonly errorSummary: string | null;
}

export type HealthRunTriggerType = 'manual' | 'scheduled' | 'category';
export type HealthRunStatus = 'running' | 'completed' | 'failed' | 'cancelled';

export interface HealthRunSummaryCounts {
  readonly total: number;
  readonly healthy: number;
  readonly degraded: number;
  readonly unhealthy: number;
  readonly unknown: number;
  readonly disabled: number;
  readonly not_applicable: number;
  readonly timed_out: number;
}

export interface HealthCheckRunRecord {
  readonly id: string;
  readonly triggerType: HealthRunTriggerType;
  readonly triggeredBy: string;
  readonly categories: readonly HealthCheckCategory[];
  readonly status: HealthRunStatus;
  readonly overallState: SelfHealthState;
  readonly startedAt: string;
  readonly completedAt: string | null;
  readonly durationMs: number | null;
  readonly summaryCounts: HealthRunSummaryCounts;
  readonly regressionCount: number;
  readonly recoveryCount: number;
  readonly correlationId: string;
  readonly errorSummary: string | null;
}

export interface HealthCheckRunDetail extends HealthCheckRunRecord {
  readonly results: readonly NormalizedHealthCheckResult[];
}

export type DiagnosticFindingStatus = 'open' | 'recovered' | 'remediated';
export type DiagnosticRemediationStatus =
  | 'advisory_pending'
  | 'manual_required'
  | 'eligible_for_approved_action'
  | 'remediation_succeeded'
  | 'remediation_failed'
  | 'verified_recovered';

export interface HealthDiagnosticFinding {
  readonly id: string;
  readonly findingKey: string;
  readonly checkId: string;
  readonly component: string;
  readonly category: HealthCheckCategory;
  readonly currentState: SelfHealthState;
  readonly severity: DiagnosticSeverity;
  readonly status: DiagnosticFindingStatus;
  readonly firstDetectedAt: string;
  readonly lastDetectedAt: string;
  readonly recoveredAt: string | null;
  readonly occurrenceCount: number;
  readonly lastRunId: string;
  readonly evidenceSummary: string;
  readonly measuredValues: Record<string, string | number | boolean | null>;
  readonly likelyCause: string;
  readonly causeIsHypothesis: boolean;
  readonly operationalImpact: string;
  readonly recommendedRemediation: RemediationGuidance;
  readonly remediationStatus: DiagnosticRemediationStatus;
  readonly relatedRunIds: readonly string[];
  readonly updatedAt: string;
}

export interface HealthStateTransition {
  readonly checkId: string;
  readonly component: string;
  readonly category: HealthCheckCategory;
  readonly previousState: SelfHealthState | null;
  readonly currentState: SelfHealthState;
  readonly transitionType: 'regression' | 'recovery' | 'persistent_issue' | 'changed' | 'unchanged';
  readonly previousSeverity: CheckResultSeverity | null;
  readonly currentSeverity: CheckResultSeverity;
  readonly summary: string;
}

export interface HealthRunComparison {
  readonly baseRun: HealthCheckRunRecord;
  readonly targetRun: HealthCheckRunRecord;
  readonly regressions: readonly HealthStateTransition[];
  readonly recoveries: readonly HealthStateTransition[];
  readonly persistentIssues: readonly HealthStateTransition[];
  readonly transitions: readonly HealthStateTransition[];
}

export interface HealthCheckScheduleConfig {
  readonly scheduleEnabled: boolean;
  readonly intervalMinutes: number;
  readonly categories: readonly HealthCheckCategory[];
  readonly defaultTimeoutMs: number;
  readonly maxConcurrency: number;
  readonly thresholds: HealthCheckThresholds;
  readonly lastScheduledRunAt: string | null;
  readonly nextScheduledRunAt: string | null;
  readonly updatedAt: string;
  readonly updatedBy: string;
}

export interface AllowlistedRemediationActionDefinition {
  readonly actionId: string;
  readonly title: string;
  readonly description: string;
  readonly applicableCheckIds: readonly string[];
  readonly requiredPermission: PermissionKey;
  readonly riskLevel: RemediationRiskLevel;
  readonly expectedImpact: string;
  readonly prerequisites: readonly string[];
  readonly reversibility: string;
  readonly rollbackGuidance: string;
  readonly verificationCheckId: string;
  readonly verificationMethod: string;
}

export type RemediationExecutionStatus =
  | 'approved'
  | 'executing'
  | 'succeeded'
  | 'failed'
  | 'rolled_back'
  | 'rejected';

export interface RemediationExecutionRecord {
  readonly id: string;
  readonly actionId: string;
  readonly findingId: string | null;
  readonly checkId: string;
  readonly status: RemediationExecutionStatus;
  readonly requestedBy: string;
  readonly approvedBy: string;
  readonly approvalNote: string;
  readonly preconditionResult: {
    readonly passed: boolean;
    readonly summary: string;
    readonly details: Record<string, unknown>;
  };
  readonly executionResult: {
    readonly executed: boolean;
    readonly summary: string;
    readonly details: Record<string, unknown>;
  };
  readonly verificationResult: {
    readonly verified: boolean;
    readonly checkStateAfter: SelfHealthState | null;
    readonly summary: string;
    readonly verifiedAt: string | null;
  };
  readonly rollbackGuidance: string;
  readonly startedAt: string;
  readonly completedAt: string | null;
  readonly correlationId: string;
}

export interface ReadinessSynthesis {
  readonly deploymentClassification: 'Enterprise Pilot-Ready';
  readonly deploymentTopology: 'Single-Node Node.js + Embedded SQLite WAL';
  readonly overallReadinessState: string;
  readonly setupCompleted: boolean;
  readonly secretVaultReady: boolean;
  readonly backupConfigured: boolean;
  readonly blockingIssuesCount: number;
  readonly warningsCount: number;
  readonly externalVendorVerificationPosture: string;
}

export interface SelfHealthOverviewSnapshot {
  readonly evaluatedAt: string;
  readonly overallHealthState: SelfHealthState;
  readonly readiness: ReadinessSynthesis;
  readonly activeRun: {
    readonly running: boolean;
    readonly runId: string | null;
    readonly startedAt: string | null;
    readonly triggeredBy: string | null;
    readonly categories: readonly HealthCheckCategory[];
  };
  readonly latestRun: HealthCheckRunRecord | null;
  readonly componentDistribution: HealthRunSummaryCounts;
  readonly categorySummaries: readonly {
    readonly category: HealthCheckCategory;
    readonly total: number;
    readonly healthy: number;
    readonly degraded: number;
    readonly unhealthy: number;
    readonly disabledOrNa: number;
    readonly unknownOrTimedOut: number;
    readonly worstState: SelfHealthState;
  }[];
  readonly openFindingsCounts: {
    readonly total: number;
    readonly critical: number;
    readonly high: number;
    readonly medium: number;
    readonly low: number;
  };
  readonly topActionableFindings: readonly HealthDiagnosticFinding[];
  readonly recentRegressions: readonly HealthStateTransition[];
  readonly recentRecoveries: readonly HealthStateTransition[];
  readonly schedule: HealthCheckScheduleConfig;
  readonly registeredChecksCount: number;
}
