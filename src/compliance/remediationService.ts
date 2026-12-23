import { randomUUID } from 'node:crypto';
import type { OperationalDatabase } from '../ops/database';
import type { AuditLogService } from '../ops/auditLog';
import { redactSecretString } from '../infrastructure/credentialManager';
import { redactSecretsInString } from '../scanners/modules/specSafety';
import { getControlDefinition, getFrameworkById } from './frameworkCatalog';
import {
  NON_CERTIFICATION_DISCLAIMER,
  type ComplianceEvaluationService,
} from './evaluationEngine';
import type { GovernanceActor, RiskAcceptanceService } from './riskAcceptanceService';
import type { ComplianceDriftService } from './driftDetectionService';
import {
  ComplianceError,
  type ComplianceFrameworkId,
  type ControlOutcome,
} from './types';
import type {
  AssignRemediationInput,
  ComplianceSchedulerStatus,
  ControlGovernanceHistory,
  CreateRemediationCaseInput,
  ManagementGovernanceOverview,
  RemediationCaseRecord,
  RemediationEscalationLevel,
  RemediationHistoryEntry,
  RemediationPriority,
  RemediationSeverity,
  RemediationSlaBreachRecord,
  RemediationSlaPolicy,
  RemediationSourceType,
  RemediationStatus,
  RemediationSupportingEvidence,
  RemediationVerificationRecord,
  ReopenRemediationInput,
  SlaEvaluationSummary,
  Stage9eAlertEmitter,
  UpdateRemediationProgressInput,
  UpdateRemediationSlaPolicyInput,
  VerifyRemediationInput,
} from './stage9eTypes';

const VALID_SOURCE_TYPES = new Set<RemediationSourceType>([
  'finding',
  'control',
  'drift_event',
  'assessment_evidence',
  'expired_risk_acceptance',
]);

const VALID_PRIORITIES = new Set<RemediationPriority>([
  'critical',
  'high',
  'medium',
  'low',
]);

const VALID_SEVERITIES = new Set<RemediationSeverity>([
  'critical',
  'high',
  'medium',
  'low',
  'info',
]);

const VALID_EVIDENCE_TYPES = new Set<RemediationSupportingEvidence['evidenceType']>([
  'configuration_proof',
  'scan_retest',
  'ticket_reference',
  'attestation_doc',
  'log_excerpt',
]);

const ACTIVE_REMEDIATION_STATUSES: readonly RemediationStatus[] = [
  'open',
  'assigned',
  'in_progress',
  'pending_review',
  'reopened',
];

function sanitizeText(raw: string, maxLen = 1500): string {
  return redactSecretsInString(redactSecretString(String(raw ?? '').trim())).slice(0, maxLen);
}

function sanitizeOptionalText(
  raw: string | null | undefined,
  maxLen = 1500
): string | null {
  if (raw === null || raw === undefined) return null;
  const cleaned = sanitizeText(raw, maxLen);
  return cleaned.length > 0 ? cleaned : null;
}

function safeParseJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

interface RemediationCaseRow {
  id: string;
  source_type: string;
  source_id: string;
  framework_id: string | null;
  control_id: string | null;
  finding_id: string | null;
  assessment_id: string | null;
  drift_event_id: string | null;
  risk_acceptance_id: string | null;
  title: string;
  description: string;
  recommended_action: string;
  business_impact: string;
  priority: string;
  severity: string;
  status: string;
  owner_user_id: string | null;
  owner_username: string | null;
  created_by_user_id: string;
  created_by_username: string;
  approval_required: number;
  supporting_evidence_json: string;
  closure_notes: string | null;
  due_at: string;
  sla_target_hours: number;
  sla_breached: number;
  sla_breached_at: string | null;
  escalation_level: number;
  last_reminder_at: string | null;
  last_escalated_at: string | null;
  reopen_count: number;
  verified_by_user_id: string | null;
  verified_by_username: string | null;
  verified_at: string | null;
  created_at: string;
  updated_at: string;
  version: number;
}

interface RemediationHistoryRow {
  id: string;
  remediation_id: string;
  action: string;
  from_status: string | null;
  to_status: string;
  actor_user_id: string;
  actor_username: string;
  from_owner: string | null;
  to_owner: string | null;
  notes: string | null;
  metadata_json: string;
  correlation_id: string;
  created_at: string;
}

interface RemediationVerificationRow {
  id: string;
  remediation_id: string;
  verifier_user_id: string;
  verifier_username: string;
  decision: string;
  underlying_check_type: string;
  underlying_state_passed: number;
  evaluation_id: string | null;
  control_outcome_observed: string | null;
  finding_status_observed: string | null;
  supporting_evidence_count: number;
  rationale: string;
  correlation_id: string;
  verified_at: string;
}

interface SlaPolicyRow {
  priority: string;
  target_hours: number;
  reminder_before_hours: number;
  escalation_levels_json: string;
  auto_escalate_on_breach: number;
  updated_at: string;
  updated_by: string;
  version: number;
}

interface SlaBreachRow {
  id: string;
  remediation_id: string;
  priority: string;
  breach_type: string;
  escalation_level: number;
  due_at: string;
  detected_at: string;
  owner_username: string | null;
  summary: string;
  correlation_id: string;
}

function mapHistoryRow(row: RemediationHistoryRow): RemediationHistoryEntry {
  return {
    id: row.id,
    remediationId: row.remediation_id,
    action: row.action as RemediationHistoryEntry['action'],
    fromStatus: (row.from_status as RemediationStatus | null) ?? null,
    toStatus: row.to_status as RemediationStatus,
    actorUserId: row.actor_user_id,
    actorUsername: row.actor_username,
    fromOwner: row.from_owner,
    toOwner: row.to_owner,
    notes: row.notes,
    metadata: safeParseJson<Record<string, unknown>>(row.metadata_json, {}),
    correlationId: row.correlation_id,
    createdAt: row.created_at,
  };
}

function mapVerificationRow(row: RemediationVerificationRow): RemediationVerificationRecord {
  return {
    id: row.id,
    remediationId: row.remediation_id,
    verifierUserId: row.verifier_user_id,
    verifierUsername: row.verifier_username,
    decision: row.decision as 'verified' | 'failed',
    underlyingCheckType:
      row.underlying_check_type as RemediationVerificationRecord['underlyingCheckType'],
    underlyingStatePassed: Boolean(row.underlying_state_passed),
    evaluationId: row.evaluation_id,
    controlOutcomeObserved: (row.control_outcome_observed as ControlOutcome | null) ?? null,
    findingStatusObserved: row.finding_status_observed,
    supportingEvidenceCount: Number(row.supporting_evidence_count ?? 0),
    rationale: row.rationale,
    correlationId: row.correlation_id,
    verifiedAt: row.verified_at,
  };
}

function mapSlaPolicyRow(row: SlaPolicyRow): RemediationSlaPolicy {
  const levels = safeParseJson<RemediationEscalationLevel[]>(row.escalation_levels_json, []);
  return {
    priority: row.priority as RemediationPriority,
    targetHours: Number(row.target_hours),
    reminderBeforeHours: Number(row.reminder_before_hours),
    escalationLevels: Array.isArray(levels) ? levels : [],
    autoEscalateOnBreach: Boolean(row.auto_escalate_on_breach),
    updatedAt: row.updated_at,
    updatedBy: row.updated_by,
    version: Number(row.version ?? 1),
  };
}

function mapSlaBreachRow(row: SlaBreachRow): RemediationSlaBreachRecord {
  return {
    id: row.id,
    remediationId: row.remediation_id,
    priority: row.priority as RemediationPriority,
    breachType: row.breach_type as RemediationSlaBreachRecord['breachType'],
    escalationLevel: Number(row.escalation_level ?? 0),
    dueAt: row.due_at,
    detectedAt: row.detected_at,
    ownerUsername: row.owner_username,
    summary: row.summary,
    correlationId: row.correlation_id,
  };
}

function mapCaseRow(
  row: RemediationCaseRow,
  nowMs: number,
  details?: {
    readonly history?: readonly RemediationHistoryEntry[];
    readonly verifications?: readonly RemediationVerificationRecord[];
  }
): RemediationCaseRecord {
  const status = row.status as RemediationStatus;
  const isTerminal = status === 'verified' || status === 'cancelled';
  const dueMs = Date.parse(row.due_at);
  const isOverdue = !isTerminal && Number.isFinite(dueMs) && nowMs > dueMs;
  const supportingEvidence = safeParseJson<RemediationSupportingEvidence[]>(
    row.supporting_evidence_json,
    []
  );
  return {
    id: row.id,
    sourceType: row.source_type as RemediationSourceType,
    sourceId: row.source_id,
    frameworkId: (row.framework_id as ComplianceFrameworkId | null) ?? null,
    controlId: row.control_id,
    findingId: row.finding_id,
    assessmentId: row.assessment_id,
    driftEventId: row.drift_event_id,
    riskAcceptanceId: row.risk_acceptance_id,
    title: row.title,
    description: row.description,
    recommendedAction: row.recommended_action,
    businessImpact: row.business_impact,
    priority: row.priority as RemediationPriority,
    severity: row.severity as RemediationSeverity,
    status,
    ownerUserId: row.owner_user_id,
    ownerUsername: row.owner_username,
    createdByUserId: row.created_by_user_id,
    createdByUsername: row.created_by_username,
    approvalRequired: Boolean(row.approval_required),
    supportingEvidence: Array.isArray(supportingEvidence) ? supportingEvidence : [],
    closureNotes: row.closure_notes,
    dueAt: row.due_at,
    slaTargetHours: Number(row.sla_target_hours),
    slaBreached: Boolean(row.sla_breached),
    slaBreachedAt: row.sla_breached_at,
    escalationLevel: Number(row.escalation_level ?? 0),
    lastReminderAt: row.last_reminder_at,
    lastEscalatedAt: row.last_escalated_at,
    reopenCount: Number(row.reopen_count ?? 0),
    verifiedByUserId: row.verified_by_user_id,
    verifiedByUsername: row.verified_by_username,
    verifiedAt: row.verified_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    version: Number(row.version ?? 1),
    isOverdue,
    ...(details?.history ? { history: details.history } : {}),
    ...(details?.verifications ? { verifications: details.verifications } : {}),
  };
}

export interface RemediationServiceDeps {
  readonly db: OperationalDatabase;
  readonly auditLog: AuditLogService;
  readonly complianceService: ComplianceEvaluationService;
  readonly driftService: ComplianceDriftService;
  readonly riskAcceptanceService: RiskAcceptanceService;
  readonly emitAlert?: Stage9eAlertEmitter;
  readonly nowProvider?: () => Date;
}

export interface ListRemediationCasesFilter {
  readonly status?: RemediationStatus;
  readonly priority?: RemediationPriority;
  readonly frameworkId?: ComplianceFrameworkId;
  readonly controlId?: string;
  readonly ownerUserId?: string;
  readonly overdueOnly?: boolean;
  readonly limit?: number;
  readonly offset?: number;
}

export interface VerifyRemediationResult {
  readonly remediationCase: RemediationCaseRecord;
  readonly verification: RemediationVerificationRecord;
  readonly passed: boolean;
  readonly failureReason: string | null;
}

/**
 * Stage 9E Enterprise Remediation Management, Independent Verification & SLA Service.
 *
 * Security & Governance Guarantees:
 * - Zero autonomous infrastructure changes: remediation is strictly human-executed and tracked.
 * - Every case must reference a traceable originating source (finding, control, drift_event,
 *   assessment_evidence, or expired_risk_acceptance).
 * - Strict Separation of Duties: remediation owner and creator can NEVER self-verify closure,
 *   even if they hold Super Admin privileges.
 * - Independent verification requires supporting evidence AND evaluates live underlying
 *   control or finding state — never accepts owner claims alone.
 * - Risk acceptance remains strictly separate from remediation closure; expired exceptions
 *   emit operational alerts and require reassessment or remediation.
 * - Optimistic locking (`version`), append-only history & verification logs, and fail-closed
 *   critical audit recording on every workflow mutation.
 */
export class RemediationService {
  private readonly db: OperationalDatabase;
  private readonly auditLog: AuditLogService;
  private readonly complianceService: ComplianceEvaluationService;
  private readonly driftService: ComplianceDriftService;
  private readonly riskAcceptanceService: RiskAcceptanceService;
  private emitAlert?: Stage9eAlertEmitter;
  private readonly nowProvider: () => Date;

  constructor(deps: RemediationServiceDeps) {
    this.db = deps.db;
    this.auditLog = deps.auditLog;
    this.complianceService = deps.complianceService;
    this.driftService = deps.driftService;
    this.riskAcceptanceService = deps.riskAcceptanceService;
    this.emitAlert = deps.emitAlert;
    this.nowProvider = deps.nowProvider ?? (() => new Date());
  }

  setAlertEmitter(emitter: Stage9eAlertEmitter | undefined): void {
    this.emitAlert = emitter;
  }

  // ============================================================================
  // 1. Traceable Remediation Case Creation & Ownership
  // ============================================================================

  createCase(
    actor: GovernanceActor,
    input: CreateRemediationCaseInput,
    correlationId: string = randomUUID()
  ): RemediationCaseRecord {
    if (!VALID_SOURCE_TYPES.has(input.sourceType)) {
      throw new ComplianceError(
        'TRACEABLE_SOURCE_REQUIRED',
        'sourceType must be one of finding, control, drift_event, assessment_evidence, or expired_risk_acceptance.',
        400
      );
    }

    const sourceId = sanitizeText(input.sourceId, 160);
    if (sourceId.length < 2) {
      throw new ComplianceError(
        'TRACEABLE_SOURCE_REQUIRED',
        'A valid originating sourceId is required; untraceable orphan remediation cases are prohibited.',
        400
      );
    }

    let frameworkId: ComplianceFrameworkId | null = input.frameworkId ?? null;
    let controlId: string | null = sanitizeOptionalText(input.controlId, 80);
    let findingId: string | null = sanitizeOptionalText(input.findingId, 160);
    let assessmentId: string | null = sanitizeOptionalText(input.assessmentId, 160);
    let driftEventId: string | null = sanitizeOptionalText(input.driftEventId, 160);
    let riskAcceptanceId: string | null = sanitizeOptionalText(input.riskAcceptanceId, 160);

    // Validate & enrich source traceability by sourceType
    if (input.sourceType === 'control') {
      if (!frameworkId || !controlId) {
        throw new ComplianceError(
          'TRACEABLE_SOURCE_REQUIRED',
          'Remediation cases linked to a compliance control require both frameworkId and controlId.',
          400
        );
      }
    } else if (input.sourceType === 'drift_event') {
      driftEventId = driftEventId ?? sourceId;
      const drift = this.driftService.getDriftById(driftEventId);
      if (!drift) {
        throw new ComplianceError(
          'DRIFT_NOT_FOUND',
          `Referenced drift event "${driftEventId}" does not exist.`,
          400
        );
      }
      frameworkId = frameworkId ?? drift.frameworkId;
      controlId = controlId ?? drift.controlId;
    } else if (input.sourceType === 'expired_risk_acceptance') {
      riskAcceptanceId = riskAcceptanceId ?? sourceId;
      const ra = this.riskAcceptanceService.getById(riskAcceptanceId, false);
      if (!ra) {
        throw new ComplianceError(
          'RISK_ACCEPTANCE_NOT_FOUND',
          `Referenced risk acceptance "${riskAcceptanceId}" does not exist.`,
          400
        );
      }
      frameworkId = frameworkId ?? ra.frameworkId;
      controlId = controlId ?? ra.controlId;
    } else if (input.sourceType === 'finding') {
      findingId = findingId ?? sourceId;
    } else if (input.sourceType === 'assessment_evidence') {
      assessmentId = assessmentId ?? sourceId;
    }

    if (frameworkId) {
      const fw = getFrameworkById(frameworkId);
      if (!fw) {
        throw new ComplianceError(
          'UNKNOWN_FRAMEWORK',
          `Compliance framework "${String(frameworkId)}" does not exist.`,
          400
        );
      }
      if (controlId) {
        const ctrl = getControlDefinition(frameworkId, controlId);
        if (!ctrl) {
          throw new ComplianceError(
            'UNKNOWN_CONTROL',
            `Control "${controlId}" does not exist in "${fw.shortName}".`,
            400
          );
        }
      }
    }

    const title = sanitizeText(input.title, 200);
    if (title.length < 5) {
      throw new ComplianceError(
        'INVALID_TITLE',
        'Remediation title is required (minimum 5 characters).',
        400
      );
    }
    const description = sanitizeText(input.description, 2500);
    if (description.length < 10) {
      throw new ComplianceError(
        'INVALID_DESCRIPTION',
        'Remediation description is required (minimum 10 characters).',
        400
      );
    }
    const recommendedAction = sanitizeText(input.recommendedAction, 2000);
    if (recommendedAction.length < 10) {
      throw new ComplianceError(
        'INVALID_RECOMMENDED_ACTION',
        'recommendedAction is required (minimum 10 characters).',
        400
      );
    }
    const businessImpact = sanitizeText(input.businessImpact, 1500);
    if (businessImpact.length < 5) {
      throw new ComplianceError(
        'INVALID_BUSINESS_IMPACT',
        'businessImpact is required (minimum 5 characters).',
        400
      );
    }

    if (!VALID_PRIORITIES.has(input.priority)) {
      throw new ComplianceError(
        'INVALID_PRIORITY',
        'priority must be one of critical, high, medium, or low.',
        400
      );
    }

    const severity: RemediationSeverity =
      input.severity && VALID_SEVERITIES.has(input.severity)
        ? input.severity
        : input.priority;

    const now = this.nowProvider();
    const nowIso = now.toISOString();
    const policy = this.getSlaPolicy(input.priority);
    const slaTargetHours = policy.targetHours;

    let dueAt: string;
    if (input.dueAt && String(input.dueAt).trim()) {
      const parsedDue = Date.parse(String(input.dueAt).trim());
      if (!Number.isFinite(parsedDue)) {
        throw new ComplianceError(
          'INVALID_DUE_DATE',
          'dueAt must be a valid ISO-8601 timestamp.',
          400
        );
      }
      dueAt = new Date(parsedDue).toISOString();
    } else {
      dueAt = new Date(now.getTime() + slaTargetHours * 60 * 60 * 1000).toISOString();
    }

    const ownerUserId = sanitizeOptionalText(input.ownerUserId, 120);
    const ownerUsername = sanitizeOptionalText(input.ownerUsername, 120);
    const hasOwner = Boolean(ownerUserId && ownerUsername);
    const initialStatus: RemediationStatus = hasOwner ? 'assigned' : 'open';
    const approvalRequired = input.approvalRequired !== false;
    const id = `rem_${randomUUID().replace(/-/g, '')}`;

    this.auditLog.recordCritical({
      actorId: actor.username,
      action: 'remediation.case.created',
      operationCategory: 'remediation',
      targetResource: `remediation_case:${id}`,
      targetType: 'remediation_case',
      targetId: id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:remediation',
      correlationId,
      beforeState: null,
      afterState: {
        id,
        sourceType: input.sourceType,
        sourceId,
        frameworkId,
        controlId,
        priority: input.priority,
        status: initialStatus,
        ownerUsername,
        dueAt,
      },
      metadata: {
        findingId,
        assessmentId,
        driftEventId,
        riskAcceptanceId,
        slaTargetHours,
      },
    });

    this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      conn
        .prepare(
          `INSERT INTO remediation_cases (
             id, source_type, source_id, framework_id, control_id, finding_id,
             assessment_id, drift_event_id, risk_acceptance_id,
             title, description, recommended_action, business_impact,
             priority, severity, status, owner_user_id, owner_username,
             created_by_user_id, created_by_username, approval_required,
             supporting_evidence_json, closure_notes, due_at, sla_target_hours,
             created_at, updated_at, version
           ) VALUES (
             ?, ?, ?, ?, ?, ?,
             ?, ?, ?,
             ?, ?, ?, ?,
             ?, ?, ?, ?, ?,
             ?, ?, ?,
             '[]', NULL, ?, ?,
             ?, ?, 1
           )`
        )
        .run(
          id,
          input.sourceType,
          sourceId,
          frameworkId,
          controlId,
          findingId,
          assessmentId,
          driftEventId,
          riskAcceptanceId,
          title,
          description,
          recommendedAction,
          businessImpact,
          input.priority,
          severity,
          initialStatus,
          hasOwner ? ownerUserId : null,
          hasOwner ? ownerUsername : null,
          actor.userId,
          actor.username,
          approvalRequired ? 1 : 0,
          dueAt,
          slaTargetHours,
          nowIso,
          nowIso
        );

      conn
        .prepare(
          `INSERT INTO remediation_history (
             id, remediation_id, action, from_status, to_status,
             actor_user_id, actor_username, from_owner, to_owner,
             notes, metadata_json, correlation_id, created_at
           ) VALUES (?, ?, 'created', NULL, ?, ?, ?, NULL, ?, ?, ?, ?, ?)`
        )
        .run(
          `remh_${randomUUID().replace(/-/g, '')}`,
          id,
          initialStatus,
          actor.userId,
          actor.username,
          hasOwner ? ownerUsername : null,
          `Created traceable remediation case linked to ${input.sourceType}:${sourceId}.`,
          JSON.stringify({ sourceType: input.sourceType, sourceId, slaTargetHours, dueAt }),
          correlationId,
          nowIso
        );

      if (hasOwner) {
        conn
          .prepare(
            `INSERT INTO remediation_history (
               id, remediation_id, action, from_status, to_status,
               actor_user_id, actor_username, from_owner, to_owner,
               notes, metadata_json, correlation_id, created_at
             ) VALUES (?, ?, 'assigned', 'open', 'assigned', ?, ?, NULL, ?, ?, ?, ?, ?)`
          )
          .run(
            `remh_${randomUUID().replace(/-/g, '')}`,
            id,
            actor.userId,
            actor.username,
            ownerUsername,
            `Initial owner assigned: ${ownerUsername}.`,
            JSON.stringify({ ownerUserId, ownerUsername }),
            correlationId,
            nowIso
          );
      }
    });

    return this.getCaseById(id, true)!;
  }

  assignCase(
    actor: GovernanceActor,
    id: string,
    input: AssignRemediationInput,
    correlationId: string = randomUUID()
  ): RemediationCaseRecord {
    const existing = this.getCaseById(id, false);
    if (!existing) {
      throw new ComplianceError(
        'REMEDIATION_NOT_FOUND',
        `Remediation case "${id}" was not found.`,
        404
      );
    }
    this.assertVersion(existing, input.expectedVersion);

    if (existing.status === 'verified' || existing.status === 'cancelled') {
      throw new ComplianceError(
        'INVALID_STATE_TRANSITION',
        `Cannot assign a remediation case in terminal status "${existing.status}". Reopen first if needed.`,
        409
      );
    }

    const ownerUserId = sanitizeText(input.ownerUserId, 120);
    const ownerUsername = sanitizeText(input.ownerUsername, 120);
    if (ownerUserId.length < 2 || ownerUsername.length < 2) {
      throw new ComplianceError(
        'INVALID_OWNER',
        'Both ownerUserId and ownerUsername are required.',
        400
      );
    }

    const nowIso = this.nowProvider().toISOString();
    const isReassign = Boolean(existing.ownerUserId);
    const nextStatus: RemediationStatus =
      existing.status === 'open' ? 'assigned' : existing.status;
    const notes =
      sanitizeOptionalText(input.notes, 800) ??
      (isReassign
        ? `Reassigned from ${existing.ownerUsername ?? 'unassigned'} to ${ownerUsername}.`
        : `Assigned to ${ownerUsername}.`);
    const nextVersion = existing.version + 1;

    this.auditLog.recordCritical({
      actorId: actor.username,
      action: isReassign ? 'remediation.case.reassigned' : 'remediation.case.assigned',
      operationCategory: 'remediation',
      targetResource: `remediation_case:${id}`,
      targetType: 'remediation_case',
      targetId: id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:remediation',
      correlationId,
      beforeState: {
        status: existing.status,
        ownerUsername: existing.ownerUsername,
        version: existing.version,
      },
      afterState: {
        status: nextStatus,
        ownerUsername,
        version: nextVersion,
      },
      metadata: { notes },
    });

    const changed = this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const res = conn
        .prepare(
          `UPDATE remediation_cases
           SET status = ?, owner_user_id = ?, owner_username = ?, updated_at = ?, version = ?
           WHERE id = ? AND version = ?`
        )
        .run(
          nextStatus,
          ownerUserId,
          ownerUsername,
          nowIso,
          nextVersion,
          id,
          existing.version
        );
      if (Number(res.changes ?? 0) === 0) return false;

      conn
        .prepare(
          `INSERT INTO remediation_history (
             id, remediation_id, action, from_status, to_status,
             actor_user_id, actor_username, from_owner, to_owner,
             notes, metadata_json, correlation_id, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          `remh_${randomUUID().replace(/-/g, '')}`,
          id,
          isReassign ? 'reassigned' : 'assigned',
          existing.status,
          nextStatus,
          actor.userId,
          actor.username,
          existing.ownerUsername,
          ownerUsername,
          notes,
          JSON.stringify({ fromOwnerUserId: existing.ownerUserId, toOwnerUserId: ownerUserId }),
          correlationId,
          nowIso
        );
      return true;
    });

    if (!changed) {
      throw new ComplianceError(
        'VERSION_CONFLICT',
        `Remediation case "${id}" was modified concurrently.`,
        409
      );
    }

    return this.getCaseById(id, true)!;
  }

  // ============================================================================
  // 2. Progress Updates, Evidence Attachment & Review Submission
  // ============================================================================

  updateProgress(
    actor: GovernanceActor,
    id: string,
    input: UpdateRemediationProgressInput,
    correlationId: string = randomUUID()
  ): RemediationCaseRecord {
    const existing = this.getCaseById(id, false);
    if (!existing) {
      throw new ComplianceError(
        'REMEDIATION_NOT_FOUND',
        `Remediation case "${id}" was not found.`,
        404
      );
    }
    this.assertVersion(existing, input.expectedVersion);

    if (existing.status === 'verified') {
      throw new ComplianceError(
        'INVALID_STATE_TRANSITION',
        'Verified remediation cases cannot be modified directly; reopen the case if regression occurred.',
        409
      );
    }

    const nowIso = this.nowProvider().toISOString();
    const evidenceList: RemediationSupportingEvidence[] = [...existing.supportingEvidence];
    let addedEvidenceItem: RemediationSupportingEvidence | null = null;

    if (input.addEvidence) {
      const summary = sanitizeText(input.addEvidence.summary, 1000);
      if (summary.length < 5) {
        throw new ComplianceError(
          'INVALID_EVIDENCE',
          'Supporting evidence summary must be at least 5 characters.',
          400
        );
      }
      const evidenceType =
        input.addEvidence.evidenceType && VALID_EVIDENCE_TYPES.has(input.addEvidence.evidenceType)
          ? input.addEvidence.evidenceType
          : 'configuration_proof';
      addedEvidenceItem = {
        id: `remev_${randomUUID().replace(/-/g, '')}`,
        summary,
        referenceUri: sanitizeOptionalText(input.addEvidence.referenceUri, 400),
        evidenceType,
        addedBy: actor.username,
        addedAt: nowIso,
      };
      evidenceList.push(addedEvidenceItem);
    }

    const targetStatus: RemediationStatus = input.status ?? existing.status;

    if (targetStatus !== existing.status) {
      if (targetStatus === 'in_progress') {
        const allowed: RemediationStatus[] = [
          'open',
          'assigned',
          'in_progress',
          'rejected',
          'reopened',
        ];
        if (!allowed.includes(existing.status)) {
          throw new ComplianceError(
            'INVALID_STATE_TRANSITION',
            `Cannot move remediation case from "${existing.status}" to "in_progress".`,
            409
          );
        }
      } else if (targetStatus === 'pending_review') {
        const allowed: RemediationStatus[] = [
          'open',
          'assigned',
          'in_progress',
          'rejected',
          'reopened',
        ];
        if (!allowed.includes(existing.status)) {
          throw new ComplianceError(
            'INVALID_STATE_TRANSITION',
            `Cannot submit remediation case from "${existing.status}" for independent review.`,
            409
          );
        }
        if (evidenceList.length === 0) {
          throw new ComplianceError(
            'SUPPORTING_EVIDENCE_REQUIRED',
            'At least one supporting evidence item must be attached before submitting a remediation case for independent verification.',
            400
          );
        }
      } else if (targetStatus === 'cancelled') {
        const cancelNote = sanitizeOptionalText(input.notes ?? input.closureNotes, 800);
        if (!cancelNote || cancelNote.length < 5) {
          throw new ComplianceError(
            'CANCELLATION_REASON_REQUIRED',
            'Cancelling a remediation case requires a documented reason (minimum 5 characters).',
            400
          );
        }
      } else {
        throw new ComplianceError(
          'INVALID_STATE_TRANSITION',
          `Unsupported progress transition to "${targetStatus}". Use the dedicated verify or reopen workflow.`,
          400
        );
      }
    }

    const closureNotes =
      input.closureNotes !== undefined
        ? sanitizeOptionalText(input.closureNotes, 2000)
        : existing.closureNotes;
    const notes = sanitizeOptionalText(input.notes, 1000);
    const nextVersion = existing.version + 1;

    const historyAction: RemediationHistoryEntry['action'] =
      targetStatus === 'pending_review' && existing.status !== 'pending_review'
        ? 'submitted_for_review'
        : targetStatus === 'cancelled'
          ? 'cancelled'
          : addedEvidenceItem && targetStatus === existing.status
            ? 'evidence_added'
            : 'progress_updated';

    this.auditLog.recordCritical({
      actorId: actor.username,
      action: `remediation.case.${historyAction}`,
      operationCategory: 'remediation',
      targetResource: `remediation_case:${id}`,
      targetType: 'remediation_case',
      targetId: id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:remediation',
      correlationId,
      beforeState: {
        status: existing.status,
        evidenceCount: existing.supportingEvidence.length,
        version: existing.version,
      },
      afterState: {
        status: targetStatus,
        evidenceCount: evidenceList.length,
        version: nextVersion,
      },
      metadata: {
        addedEvidenceId: addedEvidenceItem?.id ?? null,
        notes,
      },
    });

    const changed = this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const res = conn
        .prepare(
          `UPDATE remediation_cases
           SET status = ?, supporting_evidence_json = ?, closure_notes = ?,
               updated_at = ?, version = ?
           WHERE id = ? AND version = ?`
        )
        .run(
          targetStatus,
          JSON.stringify(evidenceList),
          closureNotes,
          nowIso,
          nextVersion,
          id,
          existing.version
        );
      if (Number(res.changes ?? 0) === 0) return false;

      conn
        .prepare(
          `INSERT INTO remediation_history (
             id, remediation_id, action, from_status, to_status,
             actor_user_id, actor_username, from_owner, to_owner,
             notes, metadata_json, correlation_id, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          `remh_${randomUUID().replace(/-/g, '')}`,
          id,
          historyAction,
          existing.status,
          targetStatus,
          actor.userId,
          actor.username,
          existing.ownerUsername,
          existing.ownerUsername,
          notes ??
            (addedEvidenceItem
              ? `Attached supporting evidence (${addedEvidenceItem.evidenceType}): ${addedEvidenceItem.summary.slice(0, 140)}`
              : `Updated remediation status to ${targetStatus}.`),
          JSON.stringify({
            addedEvidenceId: addedEvidenceItem?.id ?? null,
            evidenceCount: evidenceList.length,
          }),
          correlationId,
          nowIso
        );
      return true;
    });

    if (!changed) {
      throw new ComplianceError(
        'VERSION_CONFLICT',
        `Remediation case "${id}" was modified concurrently.`,
        409
      );
    }

    return this.getCaseById(id, true)!;
  }

  // ============================================================================
  // 3. Independent Remediation Verification & Strict Separation of Duties
  // ============================================================================

  verifyCase(
    actor: GovernanceActor,
    id: string,
    input: VerifyRemediationInput,
    correlationId: string = randomUUID()
  ): VerifyRemediationResult {
    const existing = this.getCaseById(id, false);
    if (!existing) {
      throw new ComplianceError(
        'REMEDIATION_NOT_FOUND',
        `Remediation case "${id}" was not found.`,
        404
      );
    }
    this.assertVersion(existing, input.expectedVersion);

    const nowIso = this.nowProvider().toISOString();

    // STRICT SEPARATION OF DUTIES:
    // Remediation owner and case creator can NEVER self-verify closure (even as Super Admin).
    const isOwner =
      (existing.ownerUserId !== null && existing.ownerUserId === actor.userId) ||
      (existing.ownerUsername !== null &&
        existing.ownerUsername.toLowerCase() === actor.username.toLowerCase());
    const isCreator =
      existing.createdByUserId === actor.userId ||
      existing.createdByUsername.toLowerCase() === actor.username.toLowerCase();

    if (isOwner || isCreator) {
      this.db.runInTransaction(() => {
        this.db
          .getConnection()
          .prepare(
            `INSERT INTO remediation_history (
               id, remediation_id, action, from_status, to_status,
               actor_user_id, actor_username, from_owner, to_owner,
               notes, metadata_json, correlation_id, created_at
             ) VALUES (?, ?, 'self_verification_blocked', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            `remh_${randomUUID().replace(/-/g, '')}`,
            id,
            existing.status,
            existing.status,
            actor.userId,
            actor.username,
            existing.ownerUsername,
            existing.ownerUsername,
            `Blocked self-verification attempt by "${actor.username}" (${isOwner ? 'remediation owner' : 'case creator'}). Independent verifier required.`,
            JSON.stringify({ isOwner, isCreator }),
            correlationId,
            nowIso
          );
      });

      this.auditLog.recordCritical({
        actorId: actor.username,
        action: 'remediation.self_verification_blocked',
        operationCategory: 'remediation',
        targetResource: `remediation_case:${id}`,
        targetType: 'remediation_case',
        targetId: id,
        outcome: 'denied',
        authorizationDecision: 'denied',
        sourceComponent: 'compliance:remediation',
        correlationId,
        beforeState: { status: existing.status, ownerUsername: existing.ownerUsername },
        afterState: { status: existing.status, ownerUsername: existing.ownerUsername },
        metadata: {
          reason: 'separation_of_duties_violation',
          isOwner,
          isCreator,
        },
      });

      throw new ComplianceError(
        'SELF_VERIFICATION_PROHIBITED',
        'Separation of Duties violation: a remediation owner or case creator cannot independently verify their own remediation closure (even with Super Admin privileges).',
        403,
        { remediationId: id, ownerUsername: existing.ownerUsername }
      );
    }

    if (existing.status !== 'pending_review') {
      throw new ComplianceError(
        'INVALID_STATE_TRANSITION',
        `Remediation case must be in "pending_review" status for independent verification (current status: "${existing.status}").`,
        409
      );
    }

    if (existing.supportingEvidence.length === 0) {
      throw new ComplianceError(
        'SUPPORTING_EVIDENCE_REQUIRED',
        'Remediation closure requires documented supporting evidence; owner claims alone are insufficient.',
        400
      );
    }

    if (input.decision !== 'verified' && input.decision !== 'failed') {
      throw new ComplianceError(
        'INVALID_VERIFICATION_DECISION',
        'Verification decision must be "verified" or "failed".',
        400
      );
    }

    const rationale = sanitizeText(input.rationale, 2000);
    if (rationale.length < 10) {
      throw new ComplianceError(
        'VERIFICATION_RATIONALE_REQUIRED',
        'Independent verification rationale is required (minimum 10 characters).',
        400
      );
    }

    // LIVE UNDERLYING STATE VERIFICATION (never trust owner claim alone!)
    let underlyingCheckType: RemediationVerificationRecord['underlyingCheckType'] =
      'manual_evidence_and_control';
    let underlyingStatePassed = false;
    let evaluationId: string | null = null;
    let controlOutcomeObserved: ControlOutcome | null = null;
    let findingStatusObserved: string | null = null;
    let autoFailureReason: string | null = null;

    if (existing.frameworkId && existing.controlId) {
      underlyingCheckType = 'compliance_control_evaluation';
      const latestPrevMeta = this.complianceService.listEvaluations({
        frameworkId: existing.frameworkId,
        limit: 1,
      })[0];
      const prevSnapshot = latestPrevMeta
        ? this.complianceService.getEvaluationById(latestPrevMeta.id)
        : null;

      const liveSnapshot = this.complianceService.evaluateFramework({
        frameworkId: existing.frameworkId,
        scopeLabel: `Remediation Verification (${existing.id})`,
        assessmentId: existing.assessmentId,
        evidenceFreshnessMaxDays: input.evidenceFreshnessMaxDays ?? 30,
        includeSimulated: false,
        evaluatedBy: actor.username,
        correlationId,
      });

      this.driftService.detectAndRecordDrift(prevSnapshot, liveSnapshot, {
        actorId: actor.username,
        correlationId,
      });

      evaluationId = liveSnapshot.id;
      const ctrl = liveSnapshot.controls.find((c) => c.controlId === existing.controlId);
      controlOutcomeObserved = ctrl?.outcome ?? 'not_assessed';
      underlyingStatePassed =
        controlOutcomeObserved === 'compliant' || controlOutcomeObserved === 'not_applicable';

      if (!underlyingStatePassed) {
        autoFailureReason = `Live deterministic compliance evaluation (${liveSnapshot.id}) observed control ${existing.controlId} in outcome "${controlOutcomeObserved}" (not compliant). Remediation cannot be verified closed while underlying control remains unresolved.`;
      }
    } else if (existing.findingId) {
      underlyingCheckType = 'assessment_finding_state';
      const findingCheck = this.evaluateUnderlyingFindingState(
        existing.findingId,
        existing.assessmentId
      );
      findingStatusObserved = findingCheck.observedStatus;
      underlyingStatePassed = findingCheck.resolved;
      if (!underlyingStatePassed) {
        autoFailureReason = `Underlying assessment finding "${existing.findingId}" is still active (${findingCheck.observedStatus}); re-assessment with zero active recurrence is required before closure.`;
      }
    } else {
      // Evidence-backed governance case without specific control/finding pointer:
      // requires >= 1 supporting evidence item AND verifier explicit decision.
      underlyingCheckType = 'manual_evidence_and_control';
      underlyingStatePassed = existing.supportingEvidence.length > 0;
    }

    const effectivePassed = input.decision === 'verified' && underlyingStatePassed;
    const recordedDecision: 'verified' | 'failed' = effectivePassed ? 'verified' : 'failed';
    const nextStatus: RemediationStatus = effectivePassed
      ? 'verified'
      : input.decision === 'failed'
        ? 'rejected'
        : 'in_progress'; // Failed live check returns case to actionable in_progress!
    const effectiveRationale =
      !effectivePassed && autoFailureReason
        ? `${rationale} | Automated Verification Gate: ${autoFailureReason}`
        : rationale;

    const verificationId = `remver_${randomUUID().replace(/-/g, '')}`;
    const nextVersion = existing.version + 1;

    this.auditLog.recordCritical({
      actorId: actor.username,
      action: effectivePassed
        ? 'remediation.verification.passed'
        : 'remediation.verification.failed',
      operationCategory: 'remediation',
      targetResource: `remediation_case:${id}`,
      targetType: 'remediation_case',
      targetId: id,
      outcome: effectivePassed ? 'success' : 'failure',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:remediation_verifier',
      correlationId,
      beforeState: {
        status: existing.status,
        version: existing.version,
      },
      afterState: {
        status: nextStatus,
        decision: recordedDecision,
        underlyingStatePassed,
        controlOutcomeObserved,
        findingStatusObserved,
        evaluationId,
        version: nextVersion,
      },
      metadata: {
        verificationId,
        verifierUsername: actor.username,
        supportingEvidenceCount: existing.supportingEvidence.length,
        failureReason: autoFailureReason,
      },
    });

    const changed = this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const res = conn
        .prepare(
          `UPDATE remediation_cases
           SET status = ?,
               verified_by_user_id = ?,
               verified_by_username = ?,
               verified_at = ?,
               updated_at = ?,
               version = ?
           WHERE id = ? AND status = 'pending_review' AND version = ?`
        )
        .run(
          nextStatus,
          effectivePassed ? actor.userId : null,
          effectivePassed ? actor.username : null,
          effectivePassed ? nowIso : null,
          nowIso,
          nextVersion,
          id,
          existing.version
        );
      if (Number(res.changes ?? 0) === 0) return false;

      conn
        .prepare(
          `INSERT INTO remediation_verifications (
             id, remediation_id, verifier_user_id, verifier_username, decision,
             underlying_check_type, underlying_state_passed, evaluation_id,
             control_outcome_observed, finding_status_observed,
             supporting_evidence_count, rationale, correlation_id, verified_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          verificationId,
          id,
          actor.userId,
          actor.username,
          recordedDecision,
          underlyingCheckType,
          underlyingStatePassed ? 1 : 0,
          evaluationId,
          controlOutcomeObserved,
          findingStatusObserved,
          existing.supportingEvidence.length,
          effectiveRationale,
          correlationId,
          nowIso
        );

      conn
        .prepare(
          `INSERT INTO remediation_history (
             id, remediation_id, action, from_status, to_status,
             actor_user_id, actor_username, from_owner, to_owner,
             notes, metadata_json, correlation_id, created_at
           ) VALUES (?, ?, ?, 'pending_review', ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          `remh_${randomUUID().replace(/-/g, '')}`,
          id,
          effectivePassed ? 'verification_passed' : 'verification_failed',
          nextStatus,
          actor.userId,
          actor.username,
          existing.ownerUsername,
          existing.ownerUsername,
          effectiveRationale.slice(0, 800),
          JSON.stringify({
            verificationId,
            underlyingCheckType,
            underlyingStatePassed,
            evaluationId,
            controlOutcomeObserved,
            findingStatusObserved,
          }),
          correlationId,
          nowIso
        );

      return true;
    });

    if (!changed) {
      throw new ComplianceError(
        'VERSION_CONFLICT',
        `Remediation case "${id}" changed concurrently during verification.`,
        409
      );
    }

    if (!effectivePassed && this.emitAlert) {
      this.emitAlert({
        ruleId: 'remediation_verification_failed',
        resourceKey: `${id}:${verificationId}`,
        severityOverride: existing.priority === 'critical' ? 'critical' : 'warning',
        title: `Remediation Verification Failed: ${existing.title}`,
        message:
          autoFailureReason ??
          `Independent verifier "${actor.username}" rejected remediation case ${id} and returned it to "${nextStatus}".`,
        correlationId,
        actorId: actor.username,
        metadata: {
          remediationId: id,
          verificationId,
          priority: existing.priority,
          returnedStatus: nextStatus,
          controlId: existing.controlId,
          controlOutcomeObserved,
        },
      });
    }

    const updatedCase = this.getCaseById(id, true)!;
    const verificationRow = this.db
      .getConnection()
      .prepare('SELECT * FROM remediation_verifications WHERE id = ?')
      .get(verificationId) as unknown as RemediationVerificationRow;

    return {
      remediationCase: updatedCase,
      verification: mapVerificationRow(verificationRow),
      passed: effectivePassed,
      failureReason: effectivePassed ? null : autoFailureReason ?? rationale,
    };
  }

  // ============================================================================
  // 4. Reopen Case (Retains Complete Prior History & Verifications)
  // ============================================================================

  reopenCase(
    actor: GovernanceActor,
    id: string,
    input: ReopenRemediationInput,
    correlationId: string = randomUUID()
  ): RemediationCaseRecord {
    const existing = this.getCaseById(id, false);
    if (!existing) {
      throw new ComplianceError(
        'REMEDIATION_NOT_FOUND',
        `Remediation case "${id}" was not found.`,
        404
      );
    }
    this.assertVersion(existing, input.expectedVersion);

    if (
      existing.status !== 'verified' &&
      existing.status !== 'rejected' &&
      existing.status !== 'cancelled'
    ) {
      throw new ComplianceError(
        'INVALID_STATE_TRANSITION',
        `Only verified, rejected, or cancelled remediation cases can be reopened (current status: "${existing.status}").`,
        409
      );
    }

    const reason = sanitizeText(input.reason, 1500);
    if (reason.length < 10) {
      throw new ComplianceError(
        'REOPEN_REASON_REQUIRED',
        'A documented reason (minimum 10 characters) is required to reopen a remediation case.',
        400
      );
    }

    const nowIso = this.nowProvider().toISOString();
    const nextReopenCount = existing.reopenCount + 1;
    const nextVersion = existing.version + 1;

    this.auditLog.recordCritical({
      actorId: actor.username,
      action: 'remediation.case.reopened',
      operationCategory: 'remediation',
      targetResource: `remediation_case:${id}`,
      targetType: 'remediation_case',
      targetId: id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:remediation',
      correlationId,
      beforeState: {
        status: existing.status,
        reopenCount: existing.reopenCount,
        version: existing.version,
      },
      afterState: {
        status: 'reopened',
        reopenCount: nextReopenCount,
        version: nextVersion,
      },
      metadata: { reason },
    });

    const changed = this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const res = conn
        .prepare(
          `UPDATE remediation_cases
           SET status = 'reopened',
               reopen_count = ?,
               verified_by_user_id = NULL,
               verified_by_username = NULL,
               verified_at = NULL,
               updated_at = ?,
               version = ?
           WHERE id = ? AND version = ?`
        )
        .run(nextReopenCount, nowIso, nextVersion, id, existing.version);
      if (Number(res.changes ?? 0) === 0) return false;

      conn
        .prepare(
          `INSERT INTO remediation_history (
             id, remediation_id, action, from_status, to_status,
             actor_user_id, actor_username, from_owner, to_owner,
             notes, metadata_json, correlation_id, created_at
           ) VALUES (?, ?, 'reopened', ?, 'reopened', ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          `remh_${randomUUID().replace(/-/g, '')}`,
          id,
          existing.status,
          actor.userId,
          actor.username,
          existing.ownerUsername,
          existing.ownerUsername,
          reason,
          JSON.stringify({ reopenCount: nextReopenCount, previousStatus: existing.status }),
          correlationId,
          nowIso
        );
      return true;
    });

    if (!changed) {
      throw new ComplianceError(
        'VERSION_CONFLICT',
        `Remediation case "${id}" was modified concurrently.`,
        409
      );
    }

    if (this.emitAlert) {
      this.emitAlert({
        ruleId: 'remediation_case_reopened',
        resourceKey: `${id}:reopen:${nextReopenCount}`,
        severityOverride:
          existing.priority === 'critical' || existing.priority === 'high'
            ? 'warning'
            : 'info',
        title: `Remediation Case Reopened (#${nextReopenCount}): ${existing.title}`,
        message: `Remediation case ${id} was reopened from "${existing.status}" by ${actor.username}: ${reason.slice(0, 200)}`,
        correlationId,
        actorId: actor.username,
        metadata: {
          remediationId: id,
          reopenCount: nextReopenCount,
          previousStatus: existing.status,
          priority: existing.priority,
        },
      });
    }

    return this.getCaseById(id, true)!;
  }

  // ============================================================================
  // 5. Querying Cases & Metrics
  // ============================================================================

  getCaseById(id: string, includeDetails = true): RemediationCaseRecord | null {
    if (!this.db.isOpen()) return null;
    const row = this.db
      .getConnection()
      .prepare('SELECT * FROM remediation_cases WHERE id = ?')
      .get(id) as unknown as RemediationCaseRow | undefined;
    if (!row) return null;

    const nowMs = this.nowProvider().getTime();
    if (!includeDetails) {
      return mapCaseRow(row, nowMs);
    }

    const historyRows = this.db
      .getConnection()
      .prepare(
        `SELECT * FROM remediation_history
         WHERE remediation_id = ?
         ORDER BY created_at ASC, rowid ASC`
      )
      .all(id) as unknown as RemediationHistoryRow[];

    const verificationRows = this.db
      .getConnection()
      .prepare(
        `SELECT * FROM remediation_verifications
         WHERE remediation_id = ?
         ORDER BY verified_at DESC, rowid DESC`
      )
      .all(id) as unknown as RemediationVerificationRow[];

    return mapCaseRow(row, nowMs, {
      history: historyRows.map(mapHistoryRow),
      verifications: verificationRows.map(mapVerificationRow),
    });
  }

  listCases(filter: ListRemediationCasesFilter = {}): RemediationCaseRecord[] {
    if (!this.db.isOpen()) return [];
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (filter.status) {
      clauses.push('status = ?');
      params.push(filter.status);
    }
    if (filter.priority) {
      clauses.push('priority = ?');
      params.push(filter.priority);
    }
    if (filter.frameworkId) {
      clauses.push('framework_id = ?');
      params.push(filter.frameworkId);
    }
    if (filter.controlId) {
      clauses.push('control_id = ?');
      params.push(filter.controlId);
    }
    if (filter.ownerUserId) {
      clauses.push('owner_user_id = ?');
      params.push(filter.ownerUserId);
    }
    if (filter.overdueOnly) {
      clauses.push("status NOT IN ('verified', 'cancelled') AND due_at < ?");
      params.push(this.nowProvider().toISOString());
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.max(1, Math.min(200, Math.floor(filter.limit ?? 100)));
    const offset = Math.max(0, Math.floor(filter.offset ?? 0));

    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT * FROM remediation_cases ${where}
         ORDER BY
           CASE status
             WHEN 'pending_review' THEN 1
             WHEN 'reopened' THEN 2
             WHEN 'in_progress' THEN 3
             WHEN 'assigned' THEN 4
             WHEN 'open' THEN 5
             WHEN 'rejected' THEN 6
             ELSE 7
           END ASC,
           due_at ASC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset) as unknown as RemediationCaseRow[];

    const nowMs = this.nowProvider().getTime();
    return rows.map((r) => mapCaseRow(r, nowMs));
  }

  getMetrics(): ManagementGovernanceOverview['remediationMetrics'] {
    const all = this.listCases({ limit: 200 });
    const byPriority: Record<RemediationPriority, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    };

    let openCases = 0;
    let pendingReviewCases = 0;
    let overdueCases = 0;
    let reopenedCases = 0;
    let verifiedCases = 0;
    let nonCancelledCases = 0;
    let withinSlaCases = 0;

    for (const c of all) {
      if (c.status !== 'verified' && c.status !== 'cancelled') {
        openCases += 1;
        byPriority[c.priority] += 1;
      }
      if (c.status === 'pending_review') pendingReviewCases += 1;
      if (c.isOverdue) overdueCases += 1;
      if (c.status === 'reopened' || c.reopenCount > 0) reopenedCases += 1;
      if (c.status === 'verified') verifiedCases += 1;
      if (c.status !== 'cancelled') {
        nonCancelledCases += 1;
        if (!c.slaBreached && !c.isOverdue) {
          withinSlaCases += 1;
        }
      }
    }

    const verifiedRemediationRatePercent =
      nonCancelledCases > 0
        ? Math.round((verifiedCases / nonCancelledCases) * 1000) / 10
        : 0;
    const slaCompliancePercent =
      nonCancelledCases > 0
        ? Math.round((withinSlaCases / nonCancelledCases) * 1000) / 10
        : 100;

    return {
      totalCases: all.length,
      openCases,
      pendingReviewCases,
      overdueCases,
      reopenedCases,
      verifiedCases,
      verifiedRemediationRatePercent,
      slaCompliancePercent,
      byPriority,
    };
  }

  // ============================================================================
  // 6. Configurable SLA Policies, Escalation & Risk Acceptance Expiration
  // ============================================================================

  listSlaPolicies(): RemediationSlaPolicy[] {
    if (!this.db.isOpen()) return [];
    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT * FROM remediation_sla_policies
         ORDER BY CASE priority
           WHEN 'critical' THEN 1
           WHEN 'high' THEN 2
           WHEN 'medium' THEN 3
           ELSE 4
         END ASC`
      )
      .all() as unknown as SlaPolicyRow[];
    return rows.map(mapSlaPolicyRow);
  }

  getSlaPolicy(priority: RemediationPriority): RemediationSlaPolicy {
    const row = this.db
      .getConnection()
      .prepare('SELECT * FROM remediation_sla_policies WHERE priority = ?')
      .get(priority) as unknown as SlaPolicyRow | undefined;
    if (row) return mapSlaPolicyRow(row);
    // Fallback defaults if policy row absent
    const fallbackHours: Record<RemediationPriority, number> = {
      critical: 24,
      high: 72,
      medium: 168,
      low: 336,
    };
    return {
      priority,
      targetHours: fallbackHours[priority],
      reminderBeforeHours: Math.max(1, Math.floor(fallbackHours[priority] / 4)),
      escalationLevels: [{ level: 1, afterOverdueHours: 0, targetRole: 'security_manager' }],
      autoEscalateOnBreach: true,
      updatedAt: this.nowProvider().toISOString(),
      updatedBy: 'default',
      version: 1,
    };
  }

  updateSlaPolicy(
    priority: RemediationPriority,
    actorUsername: string,
    input: UpdateRemediationSlaPolicyInput,
    correlationId: string = randomUUID()
  ): RemediationSlaPolicy {
    if (!VALID_PRIORITIES.has(priority)) {
      throw new ComplianceError(
        'INVALID_PRIORITY',
        'priority must be critical, high, medium, or low.',
        400
      );
    }

    const existing = this.getSlaPolicy(priority);
    if (
      input.expectedVersion !== undefined &&
      input.expectedVersion !== existing.version
    ) {
      throw new ComplianceError(
        'VERSION_CONFLICT',
        `SLA policy "${priority}" was modified concurrently (expected v${input.expectedVersion}, actual v${existing.version}).`,
        409
      );
    }

    const targetHours = Math.floor(Number(input.targetHours));
    if (!Number.isFinite(targetHours) || targetHours < 1 || targetHours > 8760) {
      throw new ComplianceError(
        'INVALID_SLA_TARGET',
        'targetHours must be an integer between 1 and 8760.',
        400
      );
    }

    const reminderBeforeHours = Math.floor(Number(input.reminderBeforeHours));
    if (
      !Number.isFinite(reminderBeforeHours) ||
      reminderBeforeHours < 0 ||
      reminderBeforeHours >= targetHours
    ) {
      throw new ComplianceError(
        'INVALID_SLA_REMINDER',
        'reminderBeforeHours must be >= 0 and strictly less than targetHours.',
        400
      );
    }

    const escalationLevels: RemediationEscalationLevel[] =
      input.escalationLevels !== undefined
        ? input.escalationLevels
            .map((lvl, idx) => ({
              level: Math.max(1, Math.floor(Number(lvl.level ?? idx + 1))),
              afterOverdueHours: Math.max(0, Math.floor(Number(lvl.afterOverdueHours ?? 0))),
              targetRole: sanitizeText(String(lvl.targetRole ?? 'security_manager'), 80),
            }))
            .sort((a, b) => a.level - b.level)
        : [...existing.escalationLevels];

    const autoEscalateOnBreach =
      input.autoEscalateOnBreach !== undefined
        ? Boolean(input.autoEscalateOnBreach)
        : existing.autoEscalateOnBreach;

    const nowIso = this.nowProvider().toISOString();
    const nextVersion = existing.version + 1;

    this.auditLog.recordCritical({
      actorId: actorUsername,
      action: 'remediation.sla_policy.updated',
      operationCategory: 'remediation',
      targetResource: `remediation_sla_policy:${priority}`,
      targetType: 'remediation_sla_policy',
      targetId: priority,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:remediation_sla',
      correlationId,
      beforeState: {
        targetHours: existing.targetHours,
        reminderBeforeHours: existing.reminderBeforeHours,
        autoEscalateOnBreach: existing.autoEscalateOnBreach,
        version: existing.version,
      },
      afterState: {
        targetHours,
        reminderBeforeHours,
        autoEscalateOnBreach,
        escalationLevelsCount: escalationLevels.length,
        version: nextVersion,
      },
    });

    const res = this.db
      .getConnection()
      .prepare(
        `UPDATE remediation_sla_policies
         SET target_hours = ?, reminder_before_hours = ?, escalation_levels_json = ?,
             auto_escalate_on_breach = ?, updated_at = ?, updated_by = ?, version = ?
         WHERE priority = ? AND version = ?`
      )
      .run(
        targetHours,
        reminderBeforeHours,
        JSON.stringify(escalationLevels),
        autoEscalateOnBreach ? 1 : 0,
        nowIso,
        actorUsername,
        nextVersion,
        priority,
        existing.version
      );

    if (Number(res.changes ?? 0) === 0) {
      throw new ComplianceError(
        'VERSION_CONFLICT',
        `SLA policy "${priority}" was modified concurrently.`,
        409
      );
    }

    return this.getSlaPolicy(priority);
  }

  listSlaBreaches(filter: {
    readonly remediationId?: string;
    readonly limit?: number;
  } = {}): RemediationSlaBreachRecord[] {
    if (!this.db.isOpen()) return [];
    const safeLimit = Math.max(1, Math.min(200, Math.floor(filter.limit ?? 50)));
    const rows = filter.remediationId
      ? (this.db
          .getConnection()
          .prepare(
            `SELECT * FROM remediation_sla_breaches
             WHERE remediation_id = ?
             ORDER BY detected_at DESC
             LIMIT ?`
          )
          .all(filter.remediationId, safeLimit) as unknown as SlaBreachRow[])
      : (this.db
          .getConnection()
          .prepare(
            `SELECT * FROM remediation_sla_breaches
             ORDER BY detected_at DESC
             LIMIT ?`
          )
          .all(safeLimit) as unknown as SlaBreachRow[]);
    return rows.map(mapSlaBreachRow);
  }

  /**
   * Evaluates all open remediation cases against configured SLA policies (reminders,
   * overdue detection, durable SLA breach records, escalation levels) AND reconciles
   * newly expired risk acceptances so governance alerts fire reliably without ever
   * converting risk acceptance into remediation closure.
   */
  evaluateSlas(options: {
    readonly nowDate?: Date;
    readonly actorId?: string;
    readonly correlationId?: string;
  } = {}): SlaEvaluationSummary {
    const now = options.nowDate ?? this.nowProvider();
    const nowMs = now.getTime();
    const nowIso = now.toISOString();
    const actorId = options.actorId ?? 'system:remediation-sla';
    const correlationId = options.correlationId ?? `sla-${randomUUID().slice(0, 8)}`;

    if (!this.db.isOpen()) {
      return {
        evaluatedAt: nowIso,
        inspectedOpenCases: 0,
        newlyOverdueCount: 0,
        newlyEscalatedCount: 0,
        remindersIssuedCount: 0,
        expiredRiskAcceptancesCount: 0,
        breaches: [],
      };
    }

    // 1. Reconcile expired risk acceptances & emit risk_acceptance_expired alerts
    const expiringApproved = this.db
      .getConnection()
      .prepare(
        `SELECT id, framework_id, control_id, risk_owner, expires_at
         FROM compliance_risk_acceptances
         WHERE status = 'approved' AND expires_at <= ?`
      )
      .all(nowIso) as Array<{
      id: string;
      framework_id: string;
      control_id: string;
      risk_owner: string;
      expires_at: string;
    }>;

    const expiredRiskAcceptancesCount = this.riskAcceptanceService.reconcileExpired(nowIso);
    if (expiredRiskAcceptancesCount > 0 && this.emitAlert) {
      for (const ra of expiringApproved) {
        this.emitAlert({
          ruleId: 'risk_acceptance_expired',
          resourceKey: `${ra.id}`,
          severityOverride: 'warning',
          title: `Risk Acceptance Expired: ${ra.control_id} (${ra.framework_id})`,
          message: `Approved risk acceptance ${ra.id} (owner: ${ra.risk_owner}) expired at ${ra.expires_at}. Reassessment or remediation workflow is required; exception never constitutes remediation closure.`,
          correlationId,
          actorId,
          metadata: {
            riskAcceptanceId: ra.id,
            frameworkId: ra.framework_id,
            controlId: ra.control_id,
            riskOwner: ra.risk_owner,
            expiresAt: ra.expires_at,
          },
        });
      }
    }

    // 2. Inspect active remediation cases against priority SLA policies
    const policies = new Map<RemediationPriority, RemediationSlaPolicy>(
      this.listSlaPolicies().map((p) => [p.priority, p])
    );

    const placeholders = ACTIVE_REMEDIATION_STATUSES.map(() => '?').join(', ');
    const openRows = this.db
      .getConnection()
      .prepare(
        `SELECT * FROM remediation_cases
         WHERE status IN (${placeholders})
         ORDER BY due_at ASC`
      )
      .all(...ACTIVE_REMEDIATION_STATUSES) as unknown as RemediationCaseRow[];

    const openCases = openRows.map((r) => mapCaseRow(r, nowMs));
    const createdBreaches: RemediationSlaBreachRecord[] = [];
    let newlyOverdueCount = 0;
    let newlyEscalatedCount = 0;
    let remindersIssuedCount = 0;

    for (const c of openCases) {
      const policy = policies.get(c.priority) ?? this.getSlaPolicy(c.priority);
      const dueMs = Date.parse(c.dueAt);
      if (!Number.isFinite(dueMs)) continue;

      const hoursRemaining = (dueMs - nowMs) / (60 * 60 * 1000);

      // A. Pre-deadline assignment reminder
      if (
        hoursRemaining > 0 &&
        policy.reminderBeforeHours > 0 &&
        hoursRemaining <= policy.reminderBeforeHours &&
        !c.lastReminderAt
      ) {
        const breachId = `remb_${randomUUID().replace(/-/g, '')}`;
        const summary = `Assignment reminder: ${c.priority.toUpperCase()} remediation "${c.title}" is due in ${Math.max(1, Math.round(hoursRemaining))}h (${c.dueAt}).`;
        this.db.runInTransaction(() => {
          const conn = this.db.getConnection();
          conn
            .prepare(
              `UPDATE remediation_cases
               SET last_reminder_at = ?, updated_at = ?
               WHERE id = ?`
            )
            .run(nowIso, nowIso, c.id);
          conn
            .prepare(
              `INSERT INTO remediation_sla_breaches (
                 id, remediation_id, priority, breach_type, escalation_level,
                 due_at, detected_at, owner_username, summary, correlation_id
               ) VALUES (?, ?, ?, 'reminder', ?, ?, ?, ?, ?, ?)`
            )
            .run(
              breachId,
              c.id,
              c.priority,
              c.escalationLevel,
              c.dueAt,
              nowIso,
              c.ownerUsername,
              summary,
              correlationId
            );
          conn
            .prepare(
              `INSERT INTO remediation_history (
                 id, remediation_id, action, from_status, to_status,
                 actor_user_id, actor_username, from_owner, to_owner,
                 notes, metadata_json, correlation_id, created_at
               ) VALUES (?, ?, 'reminder_sent', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
            )
            .run(
              `remh_${randomUUID().replace(/-/g, '')}`,
              c.id,
              c.status,
              c.status,
              actorId,
              actorId,
              c.ownerUsername,
              c.ownerUsername,
              summary,
              JSON.stringify({ hoursRemaining: Math.round(hoursRemaining * 10) / 10 }),
              correlationId,
              nowIso
            );
        });
        remindersIssuedCount += 1;
        createdBreaches.push({
          id: breachId,
          remediationId: c.id,
          priority: c.priority,
          breachType: 'reminder',
          escalationLevel: c.escalationLevel,
          dueAt: c.dueAt,
          detectedAt: nowIso,
          ownerUsername: c.ownerUsername,
          summary,
          correlationId,
        });
      }

      // B. Overdue & SLA Breach detection + Escalation
      if (nowMs > dueMs) {
        const overdueHours = (nowMs - dueMs) / (60 * 60 * 1000);
        let currentEscalationLevel = c.escalationLevel;

        if (!c.slaBreached) {
          const breachId = `remb_${randomUUID().replace(/-/g, '')}`;
          const summary = `SLA breached: ${c.priority.toUpperCase()} remediation "${c.title}" passed deadline ${c.dueAt} (${Math.round(overdueHours * 10) / 10}h overdue).`;

          this.db.runInTransaction(() => {
            const conn = this.db.getConnection();
            conn
              .prepare(
                `UPDATE remediation_cases
                 SET sla_breached = 1, sla_breached_at = ?, updated_at = ?
                 WHERE id = ?`
              )
              .run(nowIso, nowIso, c.id);
            conn
              .prepare(
                `INSERT INTO remediation_sla_breaches (
                   id, remediation_id, priority, breach_type, escalation_level,
                   due_at, detected_at, owner_username, summary, correlation_id
                 ) VALUES (?, ?, ?, 'sla_breached', ?, ?, ?, ?, ?, ?)`
              )
              .run(
                breachId,
                c.id,
                c.priority,
                currentEscalationLevel,
                c.dueAt,
                nowIso,
                c.ownerUsername,
                summary,
                correlationId
              );
            conn
              .prepare(
                `INSERT INTO remediation_history (
                   id, remediation_id, action, from_status, to_status,
                   actor_user_id, actor_username, from_owner, to_owner,
                   notes, metadata_json, correlation_id, created_at
                 ) VALUES (?, ?, 'sla_breached', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
              )
              .run(
                `remh_${randomUUID().replace(/-/g, '')}`,
                c.id,
                c.status,
                c.status,
                actorId,
                actorId,
                c.ownerUsername,
                c.ownerUsername,
                summary,
                JSON.stringify({ dueAt: c.dueAt, overdueHours: Math.round(overdueHours * 10) / 10 }),
                correlationId,
                nowIso
              );
          });

          this.auditLog.record({
            actorId,
            action: 'remediation.sla.breached',
            operationCategory: 'remediation',
            targetResource: `remediation_case:${c.id}`,
            targetType: 'remediation_case',
            targetId: c.id,
            outcome: 'failure',
            authorizationDecision: 'not_applicable',
            sourceComponent: 'compliance:remediation_sla',
            correlationId,
            metadata: {
              priority: c.priority,
              dueAt: c.dueAt,
              overdueHours: Math.round(overdueHours * 10) / 10,
              ownerUsername: c.ownerUsername,
            },
          });

          if (this.emitAlert) {
            this.emitAlert({
              ruleId: 'remediation_overdue',
              resourceKey: `${c.id}`,
              severityOverride: c.priority === 'critical' || c.priority === 'high' ? 'critical' : 'warning',
              title: `Remediation Overdue (${c.priority.toUpperCase()}): ${c.title}`,
              message: summary,
              correlationId,
              actorId,
              metadata: {
                remediationId: c.id,
                priority: c.priority,
                dueAt: c.dueAt,
                ownerUsername: c.ownerUsername,
              },
            });
            this.emitAlert({
              ruleId: 'remediation_sla_breached',
              resourceKey: `${c.id}:breach`,
              severityOverride: c.priority === 'critical' ? 'critical' : 'warning',
              title: `Remediation SLA Breached: ${c.title}`,
              message: summary,
              correlationId,
              actorId,
              metadata: {
                remediationId: c.id,
                priority: c.priority,
                slaTargetHours: c.slaTargetHours,
                dueAt: c.dueAt,
              },
            });
          }

          newlyOverdueCount += 1;
          createdBreaches.push({
            id: breachId,
            remediationId: c.id,
            priority: c.priority,
            breachType: 'sla_breached',
            escalationLevel: currentEscalationLevel,
            dueAt: c.dueAt,
            detectedAt: nowIso,
            ownerUsername: c.ownerUsername,
            summary,
            correlationId,
          });
        }

        // Escalation level progression
        if (policy.autoEscalateOnBreach && policy.escalationLevels.length > 0) {
          let targetEsc: RemediationEscalationLevel | null = null;
          for (const lvl of policy.escalationLevels) {
            if (overdueHours >= lvl.afterOverdueHours) {
              if (!targetEsc || lvl.level > targetEsc.level) {
                targetEsc = lvl;
              }
            }
          }
          if (targetEsc && targetEsc.level > currentEscalationLevel) {
            currentEscalationLevel = targetEsc.level;
            const escBreachId = `remb_${randomUUID().replace(/-/g, '')}`;
            const escSummary = `Escalated to Level ${targetEsc.level} (${targetEsc.targetRole}): "${c.title}" is ${Math.round(overdueHours * 10) / 10}h past SLA deadline.`;

            this.db.runInTransaction(() => {
              const conn = this.db.getConnection();
              conn
                .prepare(
                  `UPDATE remediation_cases
                   SET escalation_level = ?, last_escalated_at = ?, updated_at = ?
                   WHERE id = ?`
                )
                .run(currentEscalationLevel, nowIso, nowIso, c.id);
              conn
                .prepare(
                  `INSERT INTO remediation_sla_breaches (
                     id, remediation_id, priority, breach_type, escalation_level,
                     due_at, detected_at, owner_username, summary, correlation_id
                   ) VALUES (?, ?, ?, 'escalation', ?, ?, ?, ?, ?, ?)`
                )
                .run(
                  escBreachId,
                  c.id,
                  c.priority,
                  currentEscalationLevel,
                  c.dueAt,
                  nowIso,
                  c.ownerUsername,
                  escSummary,
                  correlationId
                );
              conn
                .prepare(
                  `INSERT INTO remediation_history (
                     id, remediation_id, action, from_status, to_status,
                     actor_user_id, actor_username, from_owner, to_owner,
                     notes, metadata_json, correlation_id, created_at
                   ) VALUES (?, ?, 'escalated', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
                )
                .run(
                  `remh_${randomUUID().replace(/-/g, '')}`,
                  c.id,
                  c.status,
                  c.status,
                  actorId,
                  actorId,
                  c.ownerUsername,
                  c.ownerUsername,
                  escSummary,
                  JSON.stringify({
                    escalationLevel: currentEscalationLevel,
                    targetRole: targetEsc.targetRole,
                  }),
                  correlationId,
                  nowIso
                );
            });

            if (this.emitAlert) {
              this.emitAlert({
                ruleId: 'remediation_sla_breached',
                resourceKey: `${c.id}:esc:${currentEscalationLevel}`,
                severityOverride: 'critical',
                title: `Remediation Escalated L${currentEscalationLevel} (${targetEsc.targetRole}): ${c.title}`,
                message: escSummary,
                correlationId,
                actorId,
                metadata: {
                  remediationId: c.id,
                  escalationLevel: currentEscalationLevel,
                  targetRole: targetEsc.targetRole,
                  priority: c.priority,
                },
              });
            }

            newlyEscalatedCount += 1;
            createdBreaches.push({
              id: escBreachId,
              remediationId: c.id,
              priority: c.priority,
              breachType: 'escalation',
              escalationLevel: currentEscalationLevel,
              dueAt: c.dueAt,
              detectedAt: nowIso,
              ownerUsername: c.ownerUsername,
              summary: escSummary,
              correlationId,
            });
          }
        }
      }
    }

    return {
      evaluatedAt: nowIso,
      inspectedOpenCases: openCases.length,
      newlyOverdueCount,
      newlyEscalatedCount,
      remindersIssuedCount,
      expiredRiskAcceptancesCount,
      breaches: createdBreaches,
    };
  }

  // ============================================================================
  // 7. Control Governance History & Management Overview
  // ============================================================================

  getControlHistory(
    frameworkId: ComplianceFrameworkId,
    controlId: string
  ): ControlGovernanceHistory {
    const fw = getFrameworkById(frameworkId);
    if (!fw) {
      throw new ComplianceError(
        'UNKNOWN_FRAMEWORK',
        `Compliance framework "${String(frameworkId)}" does not exist.`,
        404
      );
    }
    const ctrl = getControlDefinition(frameworkId, controlId);
    if (!ctrl) {
      throw new ComplianceError(
        'UNKNOWN_CONTROL',
        `Control "${controlId}" does not exist in "${fw.shortName}".`,
        404
      );
    }

    const evaluatedOutcomes = this.driftService.getControlEvaluationHistory(
      frameworkId,
      controlId,
      30
    );
    const driftEvents = this.driftService.listDriftEvents({
      frameworkId,
      controlId,
      limit: 50,
    });
    const remediationCases = this.listCases({
      frameworkId,
      controlId,
      limit: 50,
    });
    const riskAcceptances = this.riskAcceptanceService.listRequests({
      frameworkId,
      controlId,
      limit: 50,
      includeReviews: true,
    });

    return {
      frameworkId,
      controlId,
      evaluatedOutcomes,
      driftEvents,
      remediationCases,
      riskAcceptances,
    };
  }

  getManagementOverview(
    schedulerStatus: ComplianceSchedulerStatus
  ): ManagementGovernanceOverview {
    const now = this.nowProvider();
    const nowMs = now.getTime();
    const nowIso = now.toISOString();
    const thirtyDaysLaterMs = nowMs + 30 * 24 * 60 * 60 * 1000;

    this.riskAcceptanceService.reconcileExpired(nowIso);

    const complianceTrends = this.driftService.getComplianceTrends(undefined, 30);
    const allRecentDrift = this.driftService.listDriftEvents({ limit: 50 });
    const criticalRegressions = allRecentDrift
      .filter(
        (d) =>
          d.severity === 'critical' ||
          d.driftType === 'critical_control_regression' ||
          d.driftType === 'partial_to_non_compliant'
      )
      .slice(0, 15);

    const overdueCases = this.listCases({ overdueOnly: true, limit: 100 });
    const highRiskOverdueRemediations = overdueCases
      .filter((c) => c.priority === 'critical' || c.priority === 'high')
      .slice(0, 15);

    const approvedRiskAcceptances = this.riskAcceptanceService.listRequests({
      status: 'approved',
      limit: 100,
    });
    const riskAcceptancesApproachingExpiration = approvedRiskAcceptances.filter((ra) => {
      const expMs = Date.parse(ra.expiresAt);
      return Number.isFinite(expMs) && expMs > nowMs && expMs <= thirtyDaysLaterMs;
    });

    const raCounts = this.riskAcceptanceService.getSummaryCounts();

    return {
      generatedAt: nowIso,
      nonCertificationDisclaimer: NON_CERTIFICATION_DISCLAIMER,
      complianceTrends,
      criticalRegressions,
      recentDriftCount: allRecentDrift.length,
      highRiskOverdueRemediations,
      remediationMetrics: this.getMetrics(),
      riskAcceptancesApproachingExpiration,
      expiredRiskAcceptancesCount: Number(raCounts.expired ?? 0),
      schedulerStatus,
    };
  }

  // ============================================================================
  // Helpers
  // ============================================================================

  private assertVersion(
    existing: RemediationCaseRecord,
    expectedVersion: number | undefined
  ): void {
    if (expectedVersion !== undefined && Number(expectedVersion) !== existing.version) {
      throw new ComplianceError(
        'VERSION_CONFLICT',
        `Remediation case "${existing.id}" was modified concurrently (expected v${expectedVersion}, actual v${existing.version}).`,
        409,
        {
          remediationId: existing.id,
          expectedVersion,
          actualVersion: existing.version,
          currentStatus: existing.status,
        }
      );
    }
  }

  private evaluateUnderlyingFindingState(
    findingId: string,
    assessmentId: string | null
  ): { readonly resolved: boolean; readonly observedStatus: string } {
    if (!this.db.isOpen()) {
      return { resolved: false, observedStatus: 'database_unavailable' };
    }
    const conn = this.db.getConnection();
    const row = assessmentId
      ? (conn
          .prepare(
            `SELECT af.status, af.result_status, af.scanner_name, a.target_url, a.completed_at
             FROM assessment_findings af
             JOIN assessments a ON a.id = af.assessment_id
             WHERE af.finding_id = ? AND af.assessment_id = ?
             ORDER BY a.completed_at DESC
             LIMIT 1`
          )
          .get(findingId, assessmentId) as
          | {
              status: string;
              result_status: string;
              scanner_name: string;
              target_url: string;
              completed_at: string | null;
            }
          | undefined)
      : (conn
          .prepare(
            `SELECT af.status, af.result_status, af.scanner_name, a.target_url, a.completed_at
             FROM assessment_findings af
             JOIN assessments a ON a.id = af.assessment_id
             WHERE af.finding_id = ?
             ORDER BY a.completed_at DESC
             LIMIT 1`
          )
          .get(findingId) as
          | {
              status: string;
              result_status: string;
              scanner_name: string;
              target_url: string;
              completed_at: string | null;
            }
          | undefined);

    if (!row) {
      // No active failing finding row exists in assessment_findings
      return { resolved: true, observedStatus: 'no_active_finding_record' };
    }

    const isStillFailing =
      row.result_status === 'fail' ||
      row.status === 'vulnerable' ||
      row.status === 'potential';

    if (!isStillFailing) {
      return {
        resolved: true,
        observedStatus: `${row.status}/${row.result_status}`,
      };
    }

    // Check whether a NEWER completed assessment on the same target executed the same scanner
    // with zero failing findings for that scanner!
    if (row.completed_at) {
      const newerAssessment = conn
        .prepare(
          `SELECT id, scanners_executed_json
           FROM assessments
           WHERE target_url = ? AND status = 'completed' AND completed_at > ?
           ORDER BY completed_at DESC
           LIMIT 5`
        )
        .all(row.target_url, row.completed_at) as Array<{
        id: string;
        scanners_executed_json: string | null;
      }>;

      for (const newer of newerAssessment) {
        const executed = safeParseJson<string[]>(newer.scanners_executed_json, []);
        if (!executed.includes(row.scanner_name)) continue;
        const stillFailingCountRow = conn
          .prepare(
            `SELECT COUNT(*) AS cnt
             FROM assessment_findings
             WHERE assessment_id = ? AND scanner_name = ?
               AND (result_status = 'fail' OR status IN ('vulnerable', 'potential'))`
          )
          .get(newer.id, row.scanner_name) as { cnt?: number } | undefined;
        if (Number(stillFailingCountRow?.cnt ?? 0) === 0) {
          return {
            resolved: true,
            observedStatus: `retested_clean_in_${newer.id}`,
          };
        }
      }
    }

    return {
      resolved: false,
      observedStatus: `active:${row.status}/${row.result_status}`,
    };
  }
}
