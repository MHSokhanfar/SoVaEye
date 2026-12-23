import { randomUUID } from 'node:crypto';
import type { OperationalDatabase } from '../ops/database';
import type { AuditLogService } from '../ops/auditLog';
import { redactSecretString } from '../infrastructure/credentialManager';
import { redactSecretsInString } from '../scanners/modules/specSafety';
import { getControlDefinition, getFrameworkById } from './frameworkCatalog';
import {
  ComplianceError,
  type ComplianceFrameworkId,
  type CreateRiskAcceptanceInput,
  type RiskAcceptanceDecisionInput,
  type RiskAcceptanceRecord,
  type RiskAcceptanceReviewEntry,
  type RiskAcceptanceStatus,
  type RiskExceptionType,
} from './types';

export interface GovernanceActor {
  readonly userId: string;
  readonly username: string;
}

export interface ListRiskAcceptancesFilter {
  readonly frameworkId?: ComplianceFrameworkId;
  readonly controlId?: string;
  readonly status?: RiskAcceptanceStatus;
  readonly exceptionType?: RiskExceptionType;
  readonly limit?: number;
  readonly offset?: number;
  readonly includeReviews?: boolean;
}

const VALID_EXCEPTION_TYPES = new Set<RiskExceptionType>([
  'risk_acceptance',
  'control_exception',
  'compensating_control',
]);

const MAX_EXCEPTION_DURATION_MS = 365 * 24 * 60 * 60 * 1000;

function sanitizeText(raw: string, maxLen = 1500): string {
  return redactSecretsInString(redactSecretString(String(raw ?? '').trim())).slice(0, maxLen);
}

function sanitizeOptionalText(raw: string | null | undefined, maxLen = 1500): string | null {
  if (raw === null || raw === undefined) return null;
  const cleaned = sanitizeText(raw, maxLen);
  return cleaned.length > 0 ? cleaned : null;
}

function parseStrictIsoDate(value: string, fieldName: string): Date {
  const trimmed = String(value ?? '').trim();
  if (!trimmed) {
    throw new ComplianceError(
      'INVALID_DATE',
      `${fieldName} is required and must be a valid ISO-8601 timestamp.`,
      400
    );
  }
  const ms = Date.parse(trimmed);
  if (!Number.isFinite(ms)) {
    throw new ComplianceError(
      'INVALID_DATE',
      `${fieldName} is not a valid ISO-8601 date/timestamp.`,
      400
    );
  }
  return new Date(ms);
}

interface RiskAcceptanceRow {
  id: string;
  exception_type: RiskExceptionType;
  framework_id: ComplianceFrameworkId;
  control_id: string;
  assessment_id: string | null;
  finding_id: string | null;
  target_scope: string | null;
  risk_owner: string;
  business_justification: string;
  compensating_controls: string | null;
  status: RiskAcceptanceStatus;
  requester_user_id: string;
  requester_username: string;
  approver_user_id: string | null;
  approver_username: string | null;
  decision_rationale: string | null;
  expires_at: string;
  review_date: string;
  requested_at: string;
  decided_at: string | null;
  updated_at: string;
  version: number;
}

interface ReviewRow {
  id: string;
  risk_acceptance_id: string;
  action: RiskAcceptanceReviewEntry['action'];
  from_status: RiskAcceptanceStatus | null;
  to_status: RiskAcceptanceStatus;
  actor_user_id: string;
  actor_username: string;
  notes: string | null;
  correlation_id: string;
  created_at: string;
}

function mapReviewRow(row: ReviewRow): RiskAcceptanceReviewEntry {
  return {
    id: row.id,
    riskAcceptanceId: row.risk_acceptance_id,
    action: row.action,
    fromStatus: row.from_status,
    toStatus: row.to_status,
    actorUserId: row.actor_user_id,
    actorUsername: row.actor_username,
    notes: row.notes,
    correlationId: row.correlation_id,
    createdAt: row.created_at,
  };
}

function mapRiskAcceptanceRow(
  row: RiskAcceptanceRow,
  reviews?: readonly RiskAcceptanceReviewEntry[]
): RiskAcceptanceRecord {
  return {
    id: row.id,
    exceptionType: row.exception_type,
    frameworkId: row.framework_id,
    controlId: row.control_id,
    assessmentId: row.assessment_id,
    findingId: row.finding_id,
    targetScope: row.target_scope,
    riskOwner: row.risk_owner,
    businessJustification: row.business_justification,
    compensatingControls: row.compensating_controls,
    status: row.status,
    requesterUserId: row.requester_user_id,
    requesterUsername: row.requester_username,
    approverUserId: row.approver_user_id,
    approverUsername: row.approver_username,
    decisionRationale: row.decision_rationale,
    expiresAt: row.expires_at,
    reviewDate: row.review_date,
    requestedAt: row.requested_at,
    decidedAt: row.decided_at,
    updatedAt: row.updated_at,
    version: Number(row.version),
    ...(reviews ? { reviews } : {}),
  };
}

function summarizeForAudit(record: {
  id: string;
  exceptionType: RiskExceptionType;
  frameworkId: ComplianceFrameworkId;
  controlId: string;
  status: RiskAcceptanceStatus;
  riskOwner: string;
  requesterUsername: string;
  approverUsername: string | null;
  expiresAt: string;
  reviewDate: string;
  version: number;
}): Record<string, unknown> {
  return {
    id: record.id,
    exceptionType: record.exceptionType,
    frameworkId: record.frameworkId,
    controlId: record.controlId,
    status: record.status,
    riskOwner: record.riskOwner,
    requesterUsername: record.requesterUsername,
    approverUsername: record.approverUsername,
    expiresAt: record.expiresAt,
    reviewDate: record.reviewDate,
    version: record.version,
  };
}

/**
 * Governance-controlled Risk Acceptance, Control Exception, and Compensating Control workflow.
 *
 * Security invariants:
 * - Strict Separation of Duties: a requester can NEVER approve or reject their own request,
 *   even if they hold Super Admin privileges.
 * - Mandatory finite expiration (<= 365 days) and review date; indefinite exceptions are rejected.
 * - Transactional optimistic locking via `version` prevents conflicting concurrent transitions.
 * - Every decision appends an immutable review entry (`compliance_risk_acceptance_reviews`) and
 *   a fail-closed critical audit trail event (`auditLog.recordCritical`).
 * - Automatic expiration (`reconcileExpired`) transitions expired approvals to `'expired'`,
 *   returning affected controls to unresolved status.
 */
export class RiskAcceptanceService {
  private readonly db: OperationalDatabase;
  private readonly auditLog: AuditLogService;

  constructor(deps: { readonly db: OperationalDatabase; readonly auditLog: AuditLogService }) {
    this.db = deps.db;
    this.auditLog = deps.auditLog;
  }

  reconcileExpired(nowIso = new Date().toISOString()): number {
    if (!this.db.isOpen()) return 0;
    const conn = this.db.getConnection();
    const expiredRows = conn
      .prepare(
        `SELECT *
         FROM compliance_risk_acceptances
         WHERE status = 'approved' AND expires_at <= ?`
      )
      .all(nowIso) as unknown as RiskAcceptanceRow[];

    if (expiredRows.length === 0) return 0;

    let transitioned = 0;
    for (const row of expiredRows) {
      const updated = this.db.runInTransaction(() => {
        const res = conn
          .prepare(
            `UPDATE compliance_risk_acceptances
             SET status = 'expired',
                 updated_at = ?,
                 version = version + 1
             WHERE id = ? AND status = 'approved' AND version = ?`
          )
          .run(nowIso, row.id, row.version);

        if (Number(res.changes) === 0) return false;

        conn
          .prepare(
            `INSERT INTO compliance_risk_acceptance_reviews (
               id, risk_acceptance_id, action, from_status, to_status,
               actor_user_id, actor_username, notes, correlation_id, created_at
             ) VALUES (?, ?, 'expired', 'approved', 'expired', 'system:compliance', 'system:compliance', ?, ?, ?)`
          )
          .run(
            `rar_${randomUUID().replace(/-/g, '')}`,
            row.id,
            `Automatically expired at ${nowIso} (expiration threshold ${row.expires_at}). Control returns to unresolved compliance status.`,
            `expire_${row.id}`,
            nowIso
          );
        return true;
      });

      if (updated) {
        transitioned += 1;
        this.auditLog.record({
          actorId: 'system:compliance',
          action: 'risk_acceptance.expired',
          operationCategory: 'governance_risk_acceptance',
          targetResource: `risk_acceptance:${row.id}`,
          targetType: 'risk_acceptance',
          targetId: row.id,
          outcome: 'success',
          authorizationDecision: 'not_applicable',
          sourceComponent: 'compliance:risk_acceptance',
          correlationId: `expire_${row.id}`,
          beforeState: summarizeForAudit(mapRiskAcceptanceRow(row)),
          afterState: summarizeForAudit({
            ...mapRiskAcceptanceRow(row),
            status: 'expired',
            version: Number(row.version) + 1,
          }),
          metadata: {
            frameworkId: row.framework_id,
            controlId: row.control_id,
            expiresAt: row.expires_at,
          },
        });
      }
    }

    return transitioned;
  }

  createRequest(
    actor: GovernanceActor,
    input: CreateRiskAcceptanceInput,
    correlationId: string = randomUUID()
  ): RiskAcceptanceRecord {
    const now = new Date();
    const nowIso = now.toISOString();

    if (!VALID_EXCEPTION_TYPES.has(input.exceptionType)) {
      throw new ComplianceError(
        'INVALID_EXCEPTION_TYPE',
        'exceptionType must be one of risk_acceptance, control_exception, or compensating_control.',
        400
      );
    }

    const framework = getFrameworkById(input.frameworkId);
    if (!framework) {
      throw new ComplianceError(
        'UNKNOWN_FRAMEWORK',
        `Compliance framework "${String(input.frameworkId)}" is not registered.`,
        400
      );
    }

    const control = getControlDefinition(input.frameworkId, input.controlId);
    if (!control) {
      throw new ComplianceError(
        'UNKNOWN_CONTROL',
        `Control "${String(input.controlId)}" does not exist in framework "${framework.shortName}".`,
        400
      );
    }

    const riskOwner = sanitizeText(input.riskOwner, 160);
    if (riskOwner.length < 2) {
      throw new ComplianceError(
        'INVALID_RISK_OWNER',
        'riskOwner is required (minimum 2 characters).',
        400
      );
    }

    const businessJustification = sanitizeText(input.businessJustification, 2000);
    if (businessJustification.length < 15) {
      throw new ComplianceError(
        'INVALID_JUSTIFICATION',
        'businessJustification is required and must be at least 15 characters.',
        400
      );
    }

    const compensatingControls = sanitizeOptionalText(input.compensatingControls, 2000);
    if (
      input.exceptionType === 'compensating_control' &&
      (!compensatingControls || compensatingControls.length < 10)
    ) {
      throw new ComplianceError(
        'COMPENSATING_CONTROLS_REQUIRED',
        'compensatingControls description (minimum 10 characters) is mandatory for compensating_control records.',
        400
      );
    }

    const expiresAtDate = parseStrictIsoDate(input.expiresAt, 'expiresAt');
    if (expiresAtDate.getTime() <= now.getTime()) {
      throw new ComplianceError(
        'EXPIRATION_MUST_BE_FUTURE',
        'expiresAt must be strictly in the future; expired or immediate exceptions cannot be created.',
        400
      );
    }
    if (expiresAtDate.getTime() - now.getTime() > MAX_EXCEPTION_DURATION_MS) {
      throw new ComplianceError(
        'EXPIRATION_EXCEEDS_MAX_DURATION',
        'Indefinite or multi-year risk acceptances are prohibited; expiresAt must be within 365 days.',
        400
      );
    }

    const reviewDate = parseStrictIsoDate(input.reviewDate, 'reviewDate');
    if (reviewDate.getTime() <= now.getTime()) {
      throw new ComplianceError(
        'REVIEW_DATE_MUST_BE_FUTURE',
        'reviewDate must be strictly in the future.',
        400
      );
    }
    if (reviewDate.getTime() > expiresAtDate.getTime()) {
      throw new ComplianceError(
        'REVIEW_DATE_AFTER_EXPIRATION',
        'reviewDate must be on or before expiresAt.',
        400
      );
    }

    const id = `ra_${randomUUID().replace(/-/g, '')}`;
    const assessmentId = sanitizeOptionalText(input.assessmentId, 128);
    const findingId = sanitizeOptionalText(input.findingId, 128);
    const targetScope = sanitizeOptionalText(input.targetScope, 256);
    const expiresAtIso = expiresAtDate.toISOString();
    const reviewDateIso = reviewDate.toISOString();

    const newRecordSummary = {
      id,
      exceptionType: input.exceptionType,
      frameworkId: input.frameworkId,
      controlId: input.controlId,
      status: 'pending_approval' as const,
      riskOwner,
      requesterUsername: actor.username,
      approverUsername: null,
      expiresAt: expiresAtIso,
      reviewDate: reviewDateIso,
      version: 1,
    };

    // Fail-closed critical governance audit BEFORE committing state mutation
    this.auditLog.recordCritical({
      actorId: actor.username,
      action: 'risk_acceptance.requested',
      operationCategory: 'governance_risk_acceptance',
      targetResource: `risk_acceptance:${id}`,
      targetType: 'risk_acceptance',
      targetId: id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:risk_acceptance',
      correlationId,
      beforeState: null,
      afterState: summarizeForAudit(newRecordSummary),
      metadata: {
        exceptionType: input.exceptionType,
        frameworkId: input.frameworkId,
        controlId: input.controlId,
        assessmentId,
        findingId,
        targetScope,
      },
    });

    this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      conn
        .prepare(
          `INSERT INTO compliance_risk_acceptances (
             id, exception_type, framework_id, control_id, assessment_id, finding_id,
             target_scope, risk_owner, business_justification, compensating_controls,
             status, requester_user_id, requester_username, approver_user_id,
             approver_username, decision_rationale, expires_at, review_date,
             requested_at, decided_at, updated_at, version
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_approval', ?, ?, NULL, NULL, NULL, ?, ?, ?, NULL, ?, 1)`
        )
        .run(
          id,
          input.exceptionType,
          input.frameworkId,
          input.controlId,
          assessmentId,
          findingId,
          targetScope,
          riskOwner,
          businessJustification,
          compensatingControls,
          actor.userId,
          actor.username,
          expiresAtIso,
          reviewDateIso,
          nowIso,
          nowIso
        );

      conn
        .prepare(
          `INSERT INTO compliance_risk_acceptance_reviews (
             id, risk_acceptance_id, action, from_status, to_status,
             actor_user_id, actor_username, notes, correlation_id, created_at
           ) VALUES (?, ?, 'requested', NULL, 'pending_approval', ?, ?, ?, ?, ?)`
        )
        .run(
          `rar_${randomUUID().replace(/-/g, '')}`,
          id,
          actor.userId,
          actor.username,
          businessJustification.slice(0, 500),
          correlationId,
          nowIso
        );
    });

    return this.getById(id, true)!;
  }

  approveRequest(
    actor: GovernanceActor,
    id: string,
    input: RiskAcceptanceDecisionInput,
    correlationId: string = randomUUID()
  ): RiskAcceptanceRecord {
    return this.decideRequest(actor, id, 'approved', input, correlationId);
  }

  rejectRequest(
    actor: GovernanceActor,
    id: string,
    input: RiskAcceptanceDecisionInput,
    correlationId: string = randomUUID()
  ): RiskAcceptanceRecord {
    return this.decideRequest(actor, id, 'rejected', input, correlationId);
  }

  private decideRequest(
    actor: GovernanceActor,
    id: string,
    targetStatus: 'approved' | 'rejected',
    input: RiskAcceptanceDecisionInput,
    correlationId: string
  ): RiskAcceptanceRecord {
    const nowIso = new Date().toISOString();
    this.reconcileExpired(nowIso);

    const existing = this.getRowById(id);
    if (!existing) {
      throw new ComplianceError(
        'RISK_ACCEPTANCE_NOT_FOUND',
        `Risk acceptance record "${id}" was not found.`,
        404
      );
    }

    if (
      input.expectedVersion !== undefined &&
      Number(input.expectedVersion) !== Number(existing.version)
    ) {
      throw new ComplianceError(
        'CONCURRENT_STATE_TRANSITION',
        `Risk acceptance "${id}" was modified concurrently (expected version ${input.expectedVersion}, actual version ${existing.version}).`,
        409,
        {
          riskAcceptanceId: id,
          expectedVersion: input.expectedVersion,
          actualVersion: existing.version,
          currentStatus: existing.status,
        }
      );
    }

    if (existing.status !== 'pending_approval') {
      throw new ComplianceError(
        'INVALID_STATE_TRANSITION',
        `Cannot transition risk acceptance "${id}" from "${existing.status}" to "${targetStatus}".`,
        409,
        { riskAcceptanceId: id, currentStatus: existing.status }
      );
    }

    // Strict Separation of Duties (SoD): requester can NEVER approve or reject own request,
    // even if the user is a Super Admin.
    const sameUser =
      existing.requester_user_id === actor.userId ||
      existing.requester_username.toLowerCase() === actor.username.toLowerCase();

    if (sameUser) {
      this.db.runInTransaction(() => {
        this.db
          .getConnection()
          .prepare(
            `INSERT INTO compliance_risk_acceptance_reviews (
               id, risk_acceptance_id, action, from_status, to_status,
               actor_user_id, actor_username, notes, correlation_id, created_at
             ) VALUES (?, ?, 'self_approval_blocked', 'pending_approval', 'pending_approval', ?, ?, ?, ?, ?)`
          )
          .run(
            `rar_${randomUUID().replace(/-/g, '')}`,
            id,
            actor.userId,
            actor.username,
            `Blocked self-${targetStatus === 'approved' ? 'approval' : 'rejection'} attempt by requester "${actor.username}".`,
            correlationId,
            nowIso
          );
      });

      this.auditLog.recordCritical({
        actorId: actor.username,
        action: 'risk_acceptance.self_approval_blocked',
        operationCategory: 'governance_risk_acceptance',
        targetResource: `risk_acceptance:${id}`,
        targetType: 'risk_acceptance',
        targetId: id,
        outcome: 'denied',
        authorizationDecision: 'denied',
        sourceComponent: 'compliance:risk_acceptance',
        correlationId,
        beforeState: summarizeForAudit(mapRiskAcceptanceRow(existing)),
        afterState: summarizeForAudit(mapRiskAcceptanceRow(existing)),
        metadata: {
          attemptedTransition: targetStatus,
          requesterUserId: existing.requester_user_id,
          actorUserId: actor.userId,
          reason: 'separation_of_duties_violation',
        },
      });

      throw new ComplianceError(
        'SEPARATION_OF_DUTIES_VIOLATION',
        'Self-approval is strictly prohibited: a different authorized approver must review this risk acceptance request.',
        403,
        { riskAcceptanceId: id, requesterUsername: existing.requester_username }
      );
    }

    if (targetStatus === 'approved' && Date.parse(existing.expires_at) <= Date.now()) {
      throw new ComplianceError(
        'REQUEST_ALREADY_EXPIRED',
        'Cannot approve a risk acceptance request whose expiration date has already passed.',
        409
      );
    }

    const decisionRationale = sanitizeText(input.decisionRationale, 2000);
    if (decisionRationale.length < 10) {
      throw new ComplianceError(
        'DECISION_RATIONALE_REQUIRED',
        'decisionRationale is required (minimum 10 characters).',
        400
      );
    }

    const beforeSummary = summarizeForAudit(mapRiskAcceptanceRow(existing));
    const afterSummary = summarizeForAudit({
      ...mapRiskAcceptanceRow(existing),
      status: targetStatus,
      approverUsername: actor.username,
      version: Number(existing.version) + 1,
    });

    // Fail-closed critical governance audit BEFORE committing state mutation
    this.auditLog.recordCritical({
      actorId: actor.username,
      action: targetStatus === 'approved' ? 'risk_acceptance.approved' : 'risk_acceptance.rejected',
      operationCategory: 'governance_risk_acceptance',
      targetResource: `risk_acceptance:${id}`,
      targetType: 'risk_acceptance',
      targetId: id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:risk_acceptance',
      correlationId,
      beforeState: beforeSummary,
      afterState: afterSummary,
      metadata: {
        frameworkId: existing.framework_id,
        controlId: existing.control_id,
        decisionRationale: decisionRationale.slice(0, 300),
      },
    });

    const changed = this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const res = conn
        .prepare(
          `UPDATE compliance_risk_acceptances
           SET status = ?,
               approver_user_id = ?,
               approver_username = ?,
               decision_rationale = ?,
               decided_at = ?,
               updated_at = ?,
               version = version + 1
           WHERE id = ? AND status = 'pending_approval' AND version = ?`
        )
        .run(
          targetStatus,
          actor.userId,
          actor.username,
          decisionRationale,
          nowIso,
          nowIso,
          id,
          existing.version
        );

      if (Number(res.changes) === 0) return false;

      conn
        .prepare(
          `INSERT INTO compliance_risk_acceptance_reviews (
             id, risk_acceptance_id, action, from_status, to_status,
             actor_user_id, actor_username, notes, correlation_id, created_at
           ) VALUES (?, ?, ?, 'pending_approval', ?, ?, ?, ?, ?, ?)`
        )
        .run(
          `rar_${randomUUID().replace(/-/g, '')}`,
          id,
          targetStatus,
          targetStatus,
          actor.userId,
          actor.username,
          decisionRationale.slice(0, 500),
          correlationId,
          nowIso
        );

      return true;
    });

    if (!changed) {
      throw new ComplianceError(
        'CONCURRENT_STATE_TRANSITION',
        `Risk acceptance "${id}" changed state concurrently; please reload and retry.`,
        409
      );
    }

    return this.getById(id, true)!;
  }

  revokeRequest(
    actor: GovernanceActor,
    id: string,
    input: RiskAcceptanceDecisionInput,
    correlationId: string = randomUUID()
  ): RiskAcceptanceRecord {
    const nowIso = new Date().toISOString();
    this.reconcileExpired(nowIso);

    const existing = this.getRowById(id);
    if (!existing) {
      throw new ComplianceError(
        'RISK_ACCEPTANCE_NOT_FOUND',
        `Risk acceptance record "${id}" was not found.`,
        404
      );
    }

    if (
      input.expectedVersion !== undefined &&
      Number(input.expectedVersion) !== Number(existing.version)
    ) {
      throw new ComplianceError(
        'CONCURRENT_STATE_TRANSITION',
        `Risk acceptance "${id}" was modified concurrently.`,
        409
      );
    }

    if (existing.status !== 'approved') {
      throw new ComplianceError(
        'INVALID_STATE_TRANSITION',
        `Only approved risk acceptances can be revoked (current status: "${existing.status}").`,
        409
      );
    }

    const rationale = sanitizeText(input.decisionRationale, 2000);
    if (rationale.length < 10) {
      throw new ComplianceError(
        'DECISION_RATIONALE_REQUIRED',
        'Revocation rationale is required (minimum 10 characters).',
        400
      );
    }

    this.auditLog.recordCritical({
      actorId: actor.username,
      action: 'risk_acceptance.revoked',
      operationCategory: 'governance_risk_acceptance',
      targetResource: `risk_acceptance:${id}`,
      targetType: 'risk_acceptance',
      targetId: id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:risk_acceptance',
      correlationId,
      beforeState: summarizeForAudit(mapRiskAcceptanceRow(existing)),
      afterState: summarizeForAudit({
        ...mapRiskAcceptanceRow(existing),
        status: 'revoked',
        version: Number(existing.version) + 1,
      }),
      metadata: {
        frameworkId: existing.framework_id,
        controlId: existing.control_id,
        rationale: rationale.slice(0, 300),
      },
    });

    const changed = this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const res = conn
        .prepare(
          `UPDATE compliance_risk_acceptances
           SET status = 'revoked',
               decision_rationale = ?,
               updated_at = ?,
               version = version + 1
           WHERE id = ? AND status = 'approved' AND version = ?`
        )
        .run(rationale, nowIso, id, existing.version);

      if (Number(res.changes) === 0) return false;

      conn
        .prepare(
          `INSERT INTO compliance_risk_acceptance_reviews (
             id, risk_acceptance_id, action, from_status, to_status,
             actor_user_id, actor_username, notes, correlation_id, created_at
           ) VALUES (?, ?, 'revoked', 'approved', 'revoked', ?, ?, ?, ?, ?)`
        )
        .run(
          `rar_${randomUUID().replace(/-/g, '')}`,
          id,
          actor.userId,
          actor.username,
          rationale.slice(0, 500),
          correlationId,
          nowIso
        );
      return true;
    });

    if (!changed) {
      throw new ComplianceError(
        'CONCURRENT_STATE_TRANSITION',
        `Risk acceptance "${id}" changed state concurrently.`,
        409
      );
    }

    return this.getById(id, true)!;
  }

  withdrawRequest(
    actor: GovernanceActor,
    id: string,
    input: { readonly reason?: string; readonly expectedVersion?: number },
    correlationId: string = randomUUID()
  ): RiskAcceptanceRecord {
    const nowIso = new Date().toISOString();
    const existing = this.getRowById(id);
    if (!existing) {
      throw new ComplianceError(
        'RISK_ACCEPTANCE_NOT_FOUND',
        `Risk acceptance record "${id}" was not found.`,
        404
      );
    }

    if (
      existing.requester_user_id !== actor.userId &&
      existing.requester_username.toLowerCase() !== actor.username.toLowerCase()
    ) {
      throw new ComplianceError(
        'WITHDRAW_FORBIDDEN',
        'Only the original requester may withdraw a pending risk acceptance request.',
        403
      );
    }

    if (
      input.expectedVersion !== undefined &&
      Number(input.expectedVersion) !== Number(existing.version)
    ) {
      throw new ComplianceError(
        'CONCURRENT_STATE_TRANSITION',
        `Risk acceptance "${id}" was modified concurrently.`,
        409
      );
    }

    if (existing.status !== 'pending_approval') {
      throw new ComplianceError(
        'INVALID_STATE_TRANSITION',
        `Only pending_approval requests can be withdrawn (current status: "${existing.status}").`,
        409
      );
    }

    const reason = sanitizeOptionalText(input.reason, 500) ?? 'Withdrawn by requester.';

    this.auditLog.recordCritical({
      actorId: actor.username,
      action: 'risk_acceptance.withdrawn',
      operationCategory: 'governance_risk_acceptance',
      targetResource: `risk_acceptance:${id}`,
      targetType: 'risk_acceptance',
      targetId: id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:risk_acceptance',
      correlationId,
      beforeState: summarizeForAudit(mapRiskAcceptanceRow(existing)),
      afterState: summarizeForAudit({
        ...mapRiskAcceptanceRow(existing),
        status: 'withdrawn',
        version: Number(existing.version) + 1,
      }),
      metadata: {
        frameworkId: existing.framework_id,
        controlId: existing.control_id,
        reason,
      },
    });

    const changed = this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      const res = conn
        .prepare(
          `UPDATE compliance_risk_acceptances
           SET status = 'withdrawn',
               updated_at = ?,
               version = version + 1
           WHERE id = ? AND status = 'pending_approval' AND version = ?`
        )
        .run(nowIso, id, existing.version);
      if (Number(res.changes) === 0) return false;

      conn
        .prepare(
          `INSERT INTO compliance_risk_acceptance_reviews (
             id, risk_acceptance_id, action, from_status, to_status,
             actor_user_id, actor_username, notes, correlation_id, created_at
           ) VALUES (?, ?, 'withdrawn', 'pending_approval', 'withdrawn', ?, ?, ?, ?, ?)`
        )
        .run(
          `rar_${randomUUID().replace(/-/g, '')}`,
          id,
          actor.userId,
          actor.username,
          reason,
          correlationId,
          nowIso
        );
      return true;
    });

    if (!changed) {
      throw new ComplianceError(
        'CONCURRENT_STATE_TRANSITION',
        `Risk acceptance "${id}" changed state concurrently.`,
        409
      );
    }

    return this.getById(id, true)!;
  }

  getById(id: string, includeReviews = true): RiskAcceptanceRecord | null {
    if (!this.db.isOpen()) return null;
    this.reconcileExpired();
    const row = this.getRowById(id);
    if (!row) return null;
    const reviews = includeReviews ? this.listReviews(id) : undefined;
    return mapRiskAcceptanceRow(row, reviews);
  }

  listRequests(filter: ListRiskAcceptancesFilter = {}): RiskAcceptanceRecord[] {
    if (!this.db.isOpen()) return [];
    this.reconcileExpired();

    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (filter.frameworkId) {
      clauses.push('framework_id = ?');
      params.push(filter.frameworkId);
    }
    if (filter.controlId) {
      clauses.push('control_id = ?');
      params.push(filter.controlId);
    }
    if (filter.status) {
      clauses.push('status = ?');
      params.push(filter.status);
    }
    if (filter.exceptionType) {
      clauses.push('exception_type = ?');
      params.push(filter.exceptionType);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(1, Number(filter.limit ?? 100) || 100), 250);
    const offset = Math.max(0, Number(filter.offset ?? 0) || 0);

    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT *
         FROM compliance_risk_acceptances
         ${where}
         ORDER BY updated_at DESC, requested_at DESC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset) as unknown as RiskAcceptanceRow[];

    return rows.map((row) =>
      mapRiskAcceptanceRow(
        row,
        filter.includeReviews ? this.listReviews(row.id) : undefined
      )
    );
  }

  getSummaryCounts(): Record<RiskAcceptanceStatus, number> {
    const counts: Record<RiskAcceptanceStatus, number> = {
      pending_approval: 0,
      approved: 0,
      rejected: 0,
      expired: 0,
      revoked: 0,
      withdrawn: 0,
    };
    if (!this.db.isOpen()) return counts;
    this.reconcileExpired();
    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT status, COUNT(*) AS cnt
         FROM compliance_risk_acceptances
         GROUP BY status`
      )
      .all() as Array<{ status: RiskAcceptanceStatus; cnt: number }>;

    for (const r of rows) {
      if (r.status in counts) {
        counts[r.status] = Number(r.cnt ?? 0);
      }
    }
    return counts;
  }

  private getRowById(id: string): RiskAcceptanceRow | null {
    if (!this.db.isOpen()) return null;
    const row = this.db
      .getConnection()
      .prepare('SELECT * FROM compliance_risk_acceptances WHERE id = ?')
      .get(id) as RiskAcceptanceRow | undefined;
    return row ?? null;
  }

  private listReviews(riskAcceptanceId: string): RiskAcceptanceReviewEntry[] {
    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT *
         FROM compliance_risk_acceptance_reviews
         WHERE risk_acceptance_id = ?
         ORDER BY created_at ASC, rowid ASC`
      )
      .all(riskAcceptanceId) as unknown as ReviewRow[];
    return rows.map(mapReviewRow);
  }
}
