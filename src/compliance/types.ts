export type ComplianceFrameworkId =
  | 'iso_27001_2022'
  | 'nist_csf_2_0'
  | 'cis_controls_v8_1';

export type FrameworkLicensingStatus =
  | 'us_public_domain_with_attribution'
  | 'identifiers_and_original_summaries_only';

export type ControlOutcome =
  | 'compliant'
  | 'partially_compliant'
  | 'non_compliant'
  | 'not_assessed'
  | 'not_applicable'
  | 'insufficient_evidence';

export type ControlCoverageStatus =
  | 'full_automated'
  | 'partial_automated_manual_required'
  | 'manual_only';

export type MappingSourceType =
  | 'web_scanner'
  | 'enterprise_module'
  | 'platform_operational'
  | 'manual_attestation';

export type MappingRelationship = 'direct' | 'partial' | 'supporting';
export type MappingConfidence = 'high' | 'medium' | 'low';
export type EvidenceKind = 'automated' | 'manual';

export interface ComplianceFrameworkDefinition {
  readonly id: ComplianceFrameworkId;
  readonly name: string;
  readonly shortName: string;
  readonly version: string;
  readonly publisher: string;
  readonly releaseYear: number;
  readonly officialReferenceUrl: string;
  readonly licensingStatus: FrameworkLicensingStatus;
  readonly licensingNotice: string;
  readonly description: string;
  readonly categories: readonly string[];
}

export interface ComplianceControlDefinition {
  readonly frameworkId: ComplianceFrameworkId;
  readonly frameworkVersion: string;
  readonly controlId: string;
  readonly title: string;
  readonly originalSummary: string;
  readonly category: string;
  readonly subcategory?: string;
  readonly implementationGroup?: 'IG1' | 'IG2' | 'IG3';
  readonly assessmentObjective: string;
  readonly requiredEvidenceTypes: readonly string[];
  readonly automationSupport: ControlCoverageStatus;
  readonly requiresManualReview: boolean;
  readonly referenceIdentifiers: readonly string[];
}

export interface ControlEvidenceMapping {
  readonly mappingId: string;
  readonly frameworkId: ComplianceFrameworkId;
  readonly controlId: string;
  readonly sourceType: MappingSourceType;
  readonly sourceId: string;
  readonly sourceLabel: string;
  readonly relationship: MappingRelationship;
  readonly evidenceKind: EvidenceKind;
  readonly confidence: MappingConfidence;
  readonly rationale: string;
}

export type ManualEvidenceStatus =
  | 'verified'
  | 'failed'
  | 'not_applicable'
  | 'insufficient_evidence';

export interface ManualEvidenceRecord {
  readonly id: string;
  readonly frameworkId: ComplianceFrameworkId;
  readonly controlId: string;
  readonly status: ManualEvidenceStatus;
  readonly summary: string;
  readonly evidenceReferences: readonly string[];
  readonly reviewerId: string;
  readonly reviewerName: string;
  readonly collectedAt: string;
  readonly expiresAt: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface CreateManualEvidenceInput {
  readonly frameworkId: ComplianceFrameworkId;
  readonly controlId: string;
  readonly status: ManualEvidenceStatus;
  readonly summary: string;
  readonly evidenceReferences?: readonly string[];
  readonly collectedAt?: string;
  readonly expiresAt?: string | null;
}

export type RiskExceptionType =
  | 'risk_acceptance'
  | 'control_exception'
  | 'compensating_control';

export type RiskAcceptanceStatus =
  | 'pending_approval'
  | 'approved'
  | 'rejected'
  | 'expired'
  | 'revoked'
  | 'withdrawn';

export interface RiskAcceptanceReviewEntry {
  readonly id: string;
  readonly riskAcceptanceId: string;
  readonly action:
    | 'requested'
    | 'approved'
    | 'rejected'
    | 'revoked'
    | 'withdrawn'
    | 'expired'
    | 'self_approval_blocked';
  readonly fromStatus: RiskAcceptanceStatus | null;
  readonly toStatus: RiskAcceptanceStatus;
  readonly actorUserId: string;
  readonly actorUsername: string;
  readonly notes: string | null;
  readonly correlationId: string;
  readonly createdAt: string;
}

export interface RiskAcceptanceRecord {
  readonly id: string;
  readonly exceptionType: RiskExceptionType;
  readonly frameworkId: ComplianceFrameworkId;
  readonly controlId: string;
  readonly assessmentId: string | null;
  readonly findingId: string | null;
  readonly targetScope: string | null;
  readonly riskOwner: string;
  readonly businessJustification: string;
  readonly compensatingControls: string | null;
  readonly status: RiskAcceptanceStatus;
  readonly requesterUserId: string;
  readonly requesterUsername: string;
  readonly approverUserId: string | null;
  readonly approverUsername: string | null;
  readonly decisionRationale: string | null;
  readonly expiresAt: string;
  readonly reviewDate: string;
  readonly requestedAt: string;
  readonly decidedAt: string | null;
  readonly updatedAt: string;
  readonly version: number;
  readonly reviews?: readonly RiskAcceptanceReviewEntry[];
}

export interface CreateRiskAcceptanceInput {
  readonly exceptionType: RiskExceptionType;
  readonly frameworkId: ComplianceFrameworkId;
  readonly controlId: string;
  readonly assessmentId?: string | null;
  readonly findingId?: string | null;
  readonly targetScope?: string | null;
  readonly riskOwner: string;
  readonly businessJustification: string;
  readonly compensatingControls?: string | null;
  readonly expiresAt: string;
  readonly reviewDate: string;
}

export interface RiskAcceptanceDecisionInput {
  readonly decisionRationale: string;
  readonly expectedVersion?: number;
}

export type EvidenceReliabilityTier =
  | 'verified_technical'
  | 'manual_assessment'
  | 'inferred_partial'
  | 'simulated_non_authoritative';

export interface EvaluatedEvidenceItem {
  readonly evidenceId: string;
  readonly mappingId: string;
  readonly sourceType: MappingSourceType;
  readonly sourceId: string;
  readonly sourceLabel: string;
  readonly relationship: MappingRelationship;
  readonly evidenceKind: EvidenceKind;
  readonly reliabilityTier: EvidenceReliabilityTier;
  readonly assessmentId: string | null;
  readonly findingId: string | null;
  readonly targetUrl: string | null;
  readonly result: 'pass' | 'fail' | 'warning' | 'insufficient_evidence' | 'not_applicable';
  readonly severity: string | null;
  readonly collectedAt: string;
  readonly freshness: 'fresh' | 'stale';
  readonly ageDays: number;
  readonly summary: string;
}

export interface ControlEvaluationResult {
  readonly frameworkId: ComplianceFrameworkId;
  readonly frameworkVersion: string;
  readonly controlId: string;
  readonly title: string;
  readonly category: string;
  readonly outcome: ControlOutcome;
  readonly automationSupport: ControlCoverageStatus;
  readonly requiresManualReview: boolean;
  readonly lastAssessedAt: string | null;
  readonly rationale: string;
  readonly missingEvidence: readonly string[];
  readonly evidenceItems: readonly EvaluatedEvidenceItem[];
  readonly failedEvidenceCount: number;
  readonly passedEvidenceCount: number;
  readonly staleEvidenceCount: number;
  readonly manualEvidenceCount: number;
  readonly hasActiveRiskAcceptance: boolean;
  readonly hasExpiredRiskAcceptance: boolean;
  readonly activeRiskAcceptanceIds: readonly string[];
  readonly expiredRiskAcceptanceIds: readonly string[];
  readonly authoritativeSource: 'deterministic_engine';
}

export interface ComplianceEvaluationSummary {
  readonly frameworkId: ComplianceFrameworkId;
  readonly frameworkName: string;
  readonly frameworkVersion: string;
  readonly totalControls: number;
  readonly applicableControls: number;
  readonly assessedControls: number;
  readonly unassessedControls: number;
  readonly countsByOutcome: Readonly<Record<ControlOutcome, number>>;
  readonly evidenceCoveragePercent: number;
  readonly evidenceCoverageFormula: string;
  readonly strictCompliancePercent: number;
  readonly strictComplianceFormula: string;
  readonly evidenceDistinction: {
    readonly verifiedTechnicalItems: number;
    readonly manualAssessmentItems: number;
    readonly inferredPartialItems: number;
    readonly simulatedNonAuthoritativeItems: number;
    readonly controlsWithMissingEvidence: number;
    readonly unsupportedManualOnlyControls: number;
    readonly controlsWithActiveRiskAcceptance: number;
    readonly controlsWithExpiredRiskAcceptance: number;
    readonly controlsWithStaleEvidence: number;
  };
  readonly methodologyNote: string;
  readonly nonCertificationDisclaimer: string;
}

export interface ComplianceEvaluationSnapshot {
  readonly id: string;
  readonly frameworkId: ComplianceFrameworkId;
  readonly frameworkVersion: string;
  readonly scopeLabel: string;
  readonly scopeAssessmentId: string | null;
  readonly scopeTargetUrl: string | null;
  readonly evidenceFreshnessMaxDays: number;
  readonly includeSimulated: boolean;
  readonly evaluatedBy: string;
  readonly correlationId: string;
  readonly evaluatedAt: string;
  readonly summary: ComplianceEvaluationSummary;
  readonly controls: readonly ControlEvaluationResult[];
  readonly riskAcceptances: readonly RiskAcceptanceRecord[];
}

export interface RunComplianceEvaluationOptions {
  readonly frameworkId: ComplianceFrameworkId;
  readonly scopeLabel?: string;
  readonly assessmentId?: string | null;
  readonly targetUrl?: string | null;
  readonly evidenceFreshnessMaxDays?: number;
  readonly includeSimulated?: boolean;
  readonly evaluatedBy: string;
  readonly correlationId: string;
}

export class ComplianceError extends Error {
  readonly code: string;
  readonly statusCode: number;
  readonly details?: Record<string, unknown>;

  constructor(
    code: string,
    message: string,
    statusCode = 400,
    details?: Record<string, unknown>
  ) {
    super(message);
    this.name = 'ComplianceError';
    this.code = code;
    this.statusCode = statusCode;
    this.details = details;
  }
}
