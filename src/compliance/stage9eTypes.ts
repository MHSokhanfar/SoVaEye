import type {
  ComplianceFrameworkId,
  ControlOutcome,
  RiskAcceptanceRecord,
} from './types';

// ============================================================================
// 1. Continuous Compliance Assessment Scheduling
// ============================================================================

export type ComplianceScheduleInterval = 'daily' | 'weekly' | 'monthly';

export type ComplianceScheduleRunTrigger = 'scheduled' | 'manual' | 'missed_recovery';

export type ComplianceScheduleRunStatus =
  | 'running'
  | 'completed'
  | 'failed'
  | 'missed'
  | 'cancelled'
  | 'interrupted';

export interface ComplianceScheduleRecord {
  readonly id: string;
  readonly name: string;
  readonly frameworkId: ComplianceFrameworkId;
  readonly scopeLabel: string;
  readonly scopeAssessmentId: string | null;
  readonly scopeTargetUrl: string | null;
  readonly interval: ComplianceScheduleInterval;
  readonly timezone: string;
  readonly dayOfWeek: number; // 0 = Sunday .. 6 = Saturday
  readonly dayOfMonth: number; // 1..31 (clamped to month's last day)
  readonly hour: number; // 0..23
  readonly minute: number; // 0..59
  readonly evidenceFreshnessMaxDays: number;
  readonly enabled: boolean;
  readonly lastRunAt: string | null;
  readonly lastSuccessfulEvaluationId: string | null;
  readonly lastSuccessfulAt: string | null;
  readonly lastSlotKey: string | null;
  readonly nextRunAt: string | null;
  readonly missedScheduleCount: number;
  readonly consecutiveFailures: number;
  readonly createdBy: string;
  readonly updatedBy: string;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly version: number;
}

export interface CreateComplianceScheduleInput {
  readonly name: string;
  readonly frameworkId: ComplianceFrameworkId;
  readonly scopeLabel?: string;
  readonly scopeAssessmentId?: string | null;
  readonly scopeTargetUrl?: string | null;
  readonly interval: ComplianceScheduleInterval;
  readonly timezone?: string;
  readonly dayOfWeek?: number;
  readonly dayOfMonth?: number;
  readonly hour?: number;
  readonly minute?: number;
  readonly evidenceFreshnessMaxDays?: number;
  readonly enabled?: boolean;
}

export interface UpdateComplianceScheduleInput {
  readonly name?: string;
  readonly scopeLabel?: string;
  readonly scopeAssessmentId?: string | null;
  readonly scopeTargetUrl?: string | null;
  readonly interval?: ComplianceScheduleInterval;
  readonly timezone?: string;
  readonly dayOfWeek?: number;
  readonly dayOfMonth?: number;
  readonly hour?: number;
  readonly minute?: number;
  readonly evidenceFreshnessMaxDays?: number;
  readonly enabled?: boolean;
  readonly expectedVersion?: number;
}

export interface ComplianceScheduleRunRecord {
  readonly id: string;
  readonly scheduleId: string;
  readonly frameworkId: ComplianceFrameworkId;
  readonly slotKey: string;
  readonly triggerType: ComplianceScheduleRunTrigger;
  readonly status: ComplianceScheduleRunStatus;
  readonly evaluationId: string | null;
  readonly driftEventsDetected: number;
  readonly criticalRegressionsDetected: number;
  readonly startedAt: string;
  readonly completedAt: string | null;
  readonly errorMessage: string | null;
  readonly correlationId: string;
  readonly actorId: string;
}

export interface ComplianceSchedulerStatus {
  readonly running: boolean;
  readonly activeEvaluationsCount: number;
  readonly maxConcurrentEvaluations: number;
  readonly totalSchedules: number;
  readonly enabledSchedules: number;
  readonly schedulesWithMissedRuns: number;
  readonly recoveredInterruptedOnBoot: number;
  readonly lastTickAt: string | null;
}

// ============================================================================
// 2. Compliance Drift Detection
// ============================================================================

export type ComplianceDriftType =
  | 'regression_to_partial'
  | 'critical_control_regression'
  | 'regression_to_insufficient'
  | 'partial_to_non_compliant'
  | 'remediation_recovery'
  | 'evidence_freshness_degradation'
  | 'newly_unsupported_control'
  | 'expired_risk_acceptance'
  | 'expired_manual_attestation'
  | 'missing_evidence_reference';

export type ComplianceDriftSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface ComplianceDriftEvent {
  readonly id: string;
  readonly previousEvaluationId: string;
  readonly newEvaluationId: string;
  readonly frameworkId: ComplianceFrameworkId;
  readonly controlId: string;
  readonly driftType: ComplianceDriftType;
  readonly previousOutcome: ControlOutcome;
  readonly newOutcome: ControlOutcome;
  readonly severity: ComplianceDriftSeverity;
  readonly reason: string;
  readonly evidenceReferences: readonly string[];
  readonly previousEvidenceCount: number;
  readonly newEvidenceCount: number;
  readonly detectedAt: string;
  readonly correlationId: string;
  readonly acknowledgedAt: string | null;
  readonly acknowledgedBy: string | null;
}

// ============================================================================
// 3. Enterprise Remediation Workflow, Independent Verification & SLA
// ============================================================================

export type RemediationSourceType =
  | 'finding'
  | 'control'
  | 'drift_event'
  | 'assessment_evidence'
  | 'expired_risk_acceptance';

export type RemediationPriority = 'critical' | 'high' | 'medium' | 'low';

export type RemediationSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type RemediationStatus =
  | 'open'
  | 'assigned'
  | 'in_progress'
  | 'pending_review'
  | 'verified'
  | 'rejected'
  | 'reopened'
  | 'cancelled';

export interface RemediationSupportingEvidence {
  readonly id: string;
  readonly summary: string;
  readonly referenceUri: string | null;
  readonly evidenceType: 'configuration_proof' | 'scan_retest' | 'ticket_reference' | 'attestation_doc' | 'log_excerpt';
  readonly addedBy: string;
  readonly addedAt: string;
}

export interface RemediationHistoryEntry {
  readonly id: string;
  readonly remediationId: string;
  readonly action:
    | 'created'
    | 'assigned'
    | 'reassigned'
    | 'progress_updated'
    | 'evidence_added'
    | 'submitted_for_review'
    | 'verification_passed'
    | 'verification_failed'
    | 'rejected'
    | 'reopened'
    | 'cancelled'
    | 'sla_breached'
    | 'escalated'
    | 'reminder_sent'
    | 'self_verification_blocked';
  readonly fromStatus: RemediationStatus | null;
  readonly toStatus: RemediationStatus;
  readonly actorUserId: string;
  readonly actorUsername: string;
  readonly fromOwner: string | null;
  readonly toOwner: string | null;
  readonly notes: string | null;
  readonly metadata: Record<string, unknown>;
  readonly correlationId: string;
  readonly createdAt: string;
}

export interface RemediationVerificationRecord {
  readonly id: string;
  readonly remediationId: string;
  readonly verifierUserId: string;
  readonly verifierUsername: string;
  readonly decision: 'verified' | 'failed';
  readonly underlyingCheckType:
    | 'compliance_control_evaluation'
    | 'assessment_finding_state'
    | 'manual_evidence_and_control';
  readonly underlyingStatePassed: boolean;
  readonly evaluationId: string | null;
  readonly controlOutcomeObserved: ControlOutcome | null;
  readonly findingStatusObserved: string | null;
  readonly supportingEvidenceCount: number;
  readonly rationale: string;
  readonly correlationId: string;
  readonly verifiedAt: string;
}

export interface RemediationCaseRecord {
  readonly id: string;
  readonly sourceType: RemediationSourceType;
  readonly sourceId: string;
  readonly frameworkId: ComplianceFrameworkId | null;
  readonly controlId: string | null;
  readonly findingId: string | null;
  readonly assessmentId: string | null;
  readonly driftEventId: string | null;
  readonly riskAcceptanceId: string | null;
  readonly title: string;
  readonly description: string;
  readonly recommendedAction: string;
  readonly businessImpact: string;
  readonly priority: RemediationPriority;
  readonly severity: RemediationSeverity;
  readonly status: RemediationStatus;
  readonly ownerUserId: string | null;
  readonly ownerUsername: string | null;
  readonly createdByUserId: string;
  readonly createdByUsername: string;
  readonly approvalRequired: boolean;
  readonly supportingEvidence: readonly RemediationSupportingEvidence[];
  readonly closureNotes: string | null;
  readonly dueAt: string;
  readonly slaTargetHours: number;
  readonly slaBreached: boolean;
  readonly slaBreachedAt: string | null;
  readonly escalationLevel: number;
  readonly lastReminderAt: string | null;
  readonly lastEscalatedAt: string | null;
  readonly reopenCount: number;
  readonly verifiedByUserId: string | null;
  readonly verifiedByUsername: string | null;
  readonly verifiedAt: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly version: number;
  readonly isOverdue: boolean;
  readonly history?: readonly RemediationHistoryEntry[];
  readonly verifications?: readonly RemediationVerificationRecord[];
}

export interface CreateRemediationCaseInput {
  readonly sourceType: RemediationSourceType;
  readonly sourceId: string;
  readonly frameworkId?: ComplianceFrameworkId | null;
  readonly controlId?: string | null;
  readonly findingId?: string | null;
  readonly assessmentId?: string | null;
  readonly driftEventId?: string | null;
  readonly riskAcceptanceId?: string | null;
  readonly title: string;
  readonly description: string;
  readonly recommendedAction: string;
  readonly businessImpact: string;
  readonly priority: RemediationPriority;
  readonly severity?: RemediationSeverity;
  readonly ownerUserId?: string | null;
  readonly ownerUsername?: string | null;
  readonly dueAt?: string | null;
  readonly approvalRequired?: boolean;
}

export interface AssignRemediationInput {
  readonly ownerUserId: string;
  readonly ownerUsername: string;
  readonly notes?: string;
  readonly expectedVersion?: number;
}

export interface UpdateRemediationProgressInput {
  readonly status?: 'in_progress' | 'pending_review' | 'cancelled';
  readonly closureNotes?: string;
  readonly notes?: string;
  readonly addEvidence?: {
    readonly summary: string;
    readonly referenceUri?: string | null;
    readonly evidenceType?: RemediationSupportingEvidence['evidenceType'];
  };
  readonly expectedVersion?: number;
}

export interface VerifyRemediationInput {
  readonly decision: 'verified' | 'failed';
  readonly rationale: string;
  readonly evidenceFreshnessMaxDays?: number;
  readonly expectedVersion?: number;
}

export interface ReopenRemediationInput {
  readonly reason: string;
  readonly expectedVersion?: number;
}

// ============================================================================
// 4. Remediation SLA Policies & Breach Tracking
// ============================================================================

export interface RemediationEscalationLevel {
  readonly level: number;
  readonly afterOverdueHours: number;
  readonly targetRole: string;
}

export interface RemediationSlaPolicy {
  readonly priority: RemediationPriority;
  readonly targetHours: number;
  readonly reminderBeforeHours: number;
  readonly escalationLevels: readonly RemediationEscalationLevel[];
  readonly autoEscalateOnBreach: boolean;
  readonly updatedAt: string;
  readonly updatedBy: string;
  readonly version: number;
}

export interface UpdateRemediationSlaPolicyInput {
  readonly targetHours: number;
  readonly reminderBeforeHours: number;
  readonly escalationLevels?: readonly RemediationEscalationLevel[];
  readonly autoEscalateOnBreach?: boolean;
  readonly expectedVersion?: number;
}

export interface RemediationSlaBreachRecord {
  readonly id: string;
  readonly remediationId: string;
  readonly priority: RemediationPriority;
  readonly breachType: 'reminder' | 'overdue' | 'sla_breached' | 'escalation';
  readonly escalationLevel: number;
  readonly dueAt: string;
  readonly detectedAt: string;
  readonly ownerUsername: string | null;
  readonly summary: string;
  readonly correlationId: string;
}

export interface SlaEvaluationSummary {
  readonly evaluatedAt: string;
  readonly inspectedOpenCases: number;
  readonly newlyOverdueCount: number;
  readonly newlyEscalatedCount: number;
  readonly remindersIssuedCount: number;
  readonly expiredRiskAcceptancesCount: number;
  readonly breaches: readonly RemediationSlaBreachRecord[];
}

// ============================================================================
// 5. Control History & Management Overview Views
// ============================================================================

export interface ControlHistoryPoint {
  readonly evaluationId: string;
  readonly evaluatedAt: string;
  readonly evaluatedBy: string;
  readonly outcome: ControlOutcome;
  readonly failedEvidenceCount: number;
  readonly passedEvidenceCount: number;
  readonly staleEvidenceCount: number;
  readonly manualEvidenceCount: number;
  readonly evidenceIds: readonly string[];
  readonly rationale: string;
}

export interface ControlGovernanceHistory {
  readonly frameworkId: ComplianceFrameworkId;
  readonly controlId: string;
  readonly evaluatedOutcomes: readonly ControlHistoryPoint[];
  readonly driftEvents: readonly ComplianceDriftEvent[];
  readonly remediationCases: readonly RemediationCaseRecord[];
  readonly riskAcceptances: readonly RiskAcceptanceRecord[];
}

export interface ComplianceTrendPoint {
  readonly evaluationId: string;
  readonly frameworkId: ComplianceFrameworkId;
  readonly evaluatedAt: string;
  readonly strictCompliancePercent: number;
  readonly evidenceCoveragePercent: number;
  readonly compliantCount: number;
  readonly nonCompliantCount: number;
  readonly partialCount: number;
}

export interface ManagementGovernanceOverview {
  readonly generatedAt: string;
  readonly nonCertificationDisclaimer: string;
  readonly complianceTrends: readonly ComplianceTrendPoint[];
  readonly criticalRegressions: readonly ComplianceDriftEvent[];
  readonly recentDriftCount: number;
  readonly highRiskOverdueRemediations: readonly RemediationCaseRecord[];
  readonly remediationMetrics: {
    readonly totalCases: number;
    readonly openCases: number;
    readonly pendingReviewCases: number;
    readonly overdueCases: number;
    readonly reopenedCases: number;
    readonly verifiedCases: number;
    readonly verifiedRemediationRatePercent: number;
    readonly slaCompliancePercent: number;
    readonly byPriority: Record<RemediationPriority, number>;
  };
  readonly riskAcceptancesApproachingExpiration: readonly RiskAcceptanceRecord[];
  readonly expiredRiskAcceptancesCount: number;
  readonly schedulerStatus: ComplianceSchedulerStatus;
}

// ============================================================================
// 6. Stage 9E Operational Alert Sink (wired to Stage 9C OperationalAlertService)
// ============================================================================

export type Stage9eAlertEventKind =
  | 'compliance_schedule_missed'
  | 'compliance_drift_detected'
  | 'critical_control_regression'
  | 'remediation_overdue'
  | 'remediation_sla_breached'
  | 'remediation_verification_failed'
  | 'remediation_case_reopened'
  | 'risk_acceptance_expired';

export interface Stage9eAlertEmitInput {
  readonly ruleId: Stage9eAlertEventKind;
  readonly resourceKey: string;
  readonly severityOverride?: 'info' | 'warning' | 'critical';
  readonly title: string;
  readonly message: string;
  readonly correlationId: string;
  readonly actorId?: string;
  readonly metadata?: Record<string, unknown>;
}

export type Stage9eAlertEmitter = (input: Stage9eAlertEmitInput) => void;
