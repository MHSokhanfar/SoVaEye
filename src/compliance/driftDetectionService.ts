import { randomUUID } from 'node:crypto';
import type { OperationalDatabase } from '../ops/database';
import type { AuditLogService } from '../ops/auditLog';
import type {
  ComplianceEvaluationSnapshot,
  ComplianceFrameworkId,
  ControlEvaluationResult,
  ControlOutcome,
  EvaluatedEvidenceItem,
} from './types';
import { ComplianceError } from './types';
import type {
  ComplianceDriftEvent,
  ComplianceDriftSeverity,
  ComplianceDriftType,
  ComplianceTrendPoint,
  ControlHistoryPoint,
  Stage9eAlertEmitter,
} from './stage9eTypes';

const DRIFT_CAVEAT_NOTE =
  'Note: A changed compliance status or score alone does not establish a confirmed security incident; inspect underlying evidence references before escalating.';

function isAuthoritativeEvidence(item: EvaluatedEvidenceItem): boolean {
  return item.reliabilityTier !== 'simulated_non_authoritative';
}

function getAuthoritativeEvidenceIds(control: ControlEvaluationResult): string[] {
  return control.evidenceItems
    .filter(isAuthoritativeEvidence)
    .map((e) => e.evidenceId);
}

function makeDriftEvent(params: {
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
}): ComplianceDriftEvent {
  return {
    id: `cdrift_${randomUUID().replace(/-/g, '')}`,
    previousEvaluationId: params.previousEvaluationId,
    newEvaluationId: params.newEvaluationId,
    frameworkId: params.frameworkId,
    controlId: params.controlId,
    driftType: params.driftType,
    previousOutcome: params.previousOutcome,
    newOutcome: params.newOutcome,
    severity: params.severity,
    reason: params.reason,
    evidenceReferences: Array.from(new Set(params.evidenceReferences)).slice(0, 40),
    previousEvidenceCount: params.previousEvidenceCount,
    newEvidenceCount: params.newEvidenceCount,
    detectedAt: params.detectedAt,
    correlationId: params.correlationId,
    acknowledgedAt: null,
    acknowledgedBy: null,
  };
}

/**
 * Pure, deterministic compliance drift detector comparing two consecutive
 * persisted Stage 9D ComplianceEvaluationSnapshots.
 *
 * Strictly excludes `simulated_non_authoritative` evidence items so simulation
 * runs can never fabricate compliance recovery or mask regressions.
 */
export function computeComplianceDrift(
  previous: ComplianceEvaluationSnapshot,
  current: ComplianceEvaluationSnapshot,
  detectedAt: string = new Date().toISOString(),
  correlationId: string = randomUUID()
): ComplianceDriftEvent[] {
  if (previous.frameworkId !== current.frameworkId) {
    return [];
  }
  if (previous.id === current.id) {
    return [];
  }

  const prevByControl = new Map<string, ControlEvaluationResult>();
  for (const ctrl of previous.controls) {
    prevByControl.set(ctrl.controlId, ctrl);
  }

  const events: ComplianceDriftEvent[] = [];

  for (const currCtrl of current.controls) {
    const prevCtrl = prevByControl.get(currCtrl.controlId);
    if (!prevCtrl) continue;

    const prevAuthEvidence = prevCtrl.evidenceItems.filter(isAuthoritativeEvidence);
    const currAuthEvidence = currCtrl.evidenceItems.filter(isAuthoritativeEvidence);
    const prevEvidenceIds = getAuthoritativeEvidenceIds(prevCtrl);
    const currEvidenceIds = getAuthoritativeEvidenceIds(currCtrl);
    const currEvidenceIdSet = new Set(currEvidenceIds);
    const combinedEvidenceRefs = Array.from(new Set([...prevEvidenceIds, ...currEvidenceIds]));

    // 1. Outcome transitions
    if (prevCtrl.outcome !== currCtrl.outcome) {
      if (prevCtrl.outcome === 'compliant' && currCtrl.outcome === 'non_compliant') {
        events.push(
          makeDriftEvent({
            previousEvaluationId: previous.id,
            newEvaluationId: current.id,
            frameworkId: current.frameworkId,
            controlId: currCtrl.controlId,
            driftType: 'critical_control_regression',
            previousOutcome: prevCtrl.outcome,
            newOutcome: currCtrl.outcome,
            severity: 'critical',
            reason: `Control ${currCtrl.controlId} (${currCtrl.title}) regressed directly from compliant to non_compliant (${currCtrl.failedEvidenceCount} failed authoritative evidence item(s)). ${DRIFT_CAVEAT_NOTE}`,
            evidenceReferences: combinedEvidenceRefs,
            previousEvidenceCount: prevAuthEvidence.length,
            newEvidenceCount: currAuthEvidence.length,
            detectedAt,
            correlationId,
          })
        );
      } else if (
        prevCtrl.outcome === 'compliant' &&
        currCtrl.outcome === 'partially_compliant'
      ) {
        events.push(
          makeDriftEvent({
            previousEvaluationId: previous.id,
            newEvaluationId: current.id,
            frameworkId: current.frameworkId,
            controlId: currCtrl.controlId,
            driftType: 'regression_to_partial',
            previousOutcome: prevCtrl.outcome,
            newOutcome: currCtrl.outcome,
            severity: 'high',
            reason: `Control ${currCtrl.controlId} (${currCtrl.title}) regressed from compliant to partially_compliant. ${DRIFT_CAVEAT_NOTE}`,
            evidenceReferences: combinedEvidenceRefs,
            previousEvidenceCount: prevAuthEvidence.length,
            newEvidenceCount: currAuthEvidence.length,
            detectedAt,
            correlationId,
          })
        );
      } else if (
        prevCtrl.outcome === 'compliant' &&
        currCtrl.outcome === 'insufficient_evidence'
      ) {
        events.push(
          makeDriftEvent({
            previousEvaluationId: previous.id,
            newEvaluationId: current.id,
            frameworkId: current.frameworkId,
            controlId: currCtrl.controlId,
            driftType: 'regression_to_insufficient',
            previousOutcome: prevCtrl.outcome,
            newOutcome: currCtrl.outcome,
            severity: 'high',
            reason: `Control ${currCtrl.controlId} (${currCtrl.title}) degraded from compliant to insufficient_evidence (freshness window or required attestations no longer satisfied). ${DRIFT_CAVEAT_NOTE}`,
            evidenceReferences: combinedEvidenceRefs,
            previousEvidenceCount: prevAuthEvidence.length,
            newEvidenceCount: currAuthEvidence.length,
            detectedAt,
            correlationId,
          })
        );
      } else if (
        prevCtrl.outcome === 'partially_compliant' &&
        currCtrl.outcome === 'non_compliant'
      ) {
        events.push(
          makeDriftEvent({
            previousEvaluationId: previous.id,
            newEvaluationId: current.id,
            frameworkId: current.frameworkId,
            controlId: currCtrl.controlId,
            driftType: 'partial_to_non_compliant',
            previousOutcome: prevCtrl.outcome,
            newOutcome: currCtrl.outcome,
            severity: 'critical',
            reason: `Control ${currCtrl.controlId} (${currCtrl.title}) worsened from partially_compliant to non_compliant (${currCtrl.failedEvidenceCount} failing evidence item(s)). ${DRIFT_CAVEAT_NOTE}`,
            evidenceReferences: combinedEvidenceRefs,
            previousEvidenceCount: prevAuthEvidence.length,
            newEvidenceCount: currAuthEvidence.length,
            detectedAt,
            correlationId,
          })
        );
      } else if (
        prevCtrl.outcome === 'non_compliant' &&
        currCtrl.outcome === 'compliant'
      ) {
        // Guardrail: never claim recovery unless backed by fresh non-simulated evidence
        const hasAuthoritativePass = currAuthEvidence.some(
          (item) => item.result === 'pass' && item.freshness === 'fresh'
        );
        if (hasAuthoritativePass) {
          events.push(
            makeDriftEvent({
              previousEvaluationId: previous.id,
              newEvaluationId: current.id,
              frameworkId: current.frameworkId,
              controlId: currCtrl.controlId,
              driftType: 'remediation_recovery',
              previousOutcome: prevCtrl.outcome,
              newOutcome: currCtrl.outcome,
              severity: 'info',
              reason: `Control ${currCtrl.controlId} (${currCtrl.title}) recovered from non_compliant to compliant based on fresh authoritative evidence.`,
              evidenceReferences: currEvidenceIds,
              previousEvidenceCount: prevAuthEvidence.length,
              newEvidenceCount: currAuthEvidence.length,
              detectedAt,
              correlationId,
            })
          );
        }
      } else if (
        prevCtrl.outcome !== 'not_assessed' &&
        currCtrl.outcome === 'not_assessed'
      ) {
        events.push(
          makeDriftEvent({
            previousEvaluationId: previous.id,
            newEvaluationId: current.id,
            frameworkId: current.frameworkId,
            controlId: currCtrl.controlId,
            driftType: 'newly_unsupported_control',
            previousOutcome: prevCtrl.outcome,
            newOutcome: currCtrl.outcome,
            severity: 'medium',
            reason: `Control ${currCtrl.controlId} (${currCtrl.title}) transitioned from ${prevCtrl.outcome} to not_assessed and currently lacks authoritative assessment coverage. ${DRIFT_CAVEAT_NOTE}`,
            evidenceReferences: prevEvidenceIds,
            previousEvidenceCount: prevAuthEvidence.length,
            newEvidenceCount: currAuthEvidence.length,
            detectedAt,
            correlationId,
          })
        );
      }
    }

    // 2. Evidence freshness degradation (authoritative items only)
    const prevStaleAuth = prevAuthEvidence.filter((e) => e.freshness === 'stale').length;
    const currStaleAuth = currAuthEvidence.filter((e) => e.freshness === 'stale').length;
    const prevFreshAuth = prevAuthEvidence.filter((e) => e.freshness === 'fresh').length;
    const currFreshAuth = currAuthEvidence.filter((e) => e.freshness === 'fresh').length;
    if (currStaleAuth > prevStaleAuth || (prevFreshAuth > 0 && currFreshAuth === 0 && currStaleAuth > 0)) {
      const staleRefs = currAuthEvidence
        .filter((e) => e.freshness === 'stale')
        .map((e) => e.evidenceId);
      events.push(
        makeDriftEvent({
          previousEvaluationId: previous.id,
          newEvaluationId: current.id,
          frameworkId: current.frameworkId,
          controlId: currCtrl.controlId,
          driftType: 'evidence_freshness_degradation',
          previousOutcome: prevCtrl.outcome,
          newOutcome: currCtrl.outcome,
          severity: currCtrl.outcome === 'insufficient_evidence' ? 'high' : 'medium',
          reason: `Evidence freshness degraded for control ${currCtrl.controlId} (${currStaleAuth} stale authoritative item(s), up from ${prevStaleAuth}; freshness window ${current.evidenceFreshnessMaxDays}d). ${DRIFT_CAVEAT_NOTE}`,
          evidenceReferences: staleRefs,
          previousEvidenceCount: prevAuthEvidence.length,
          newEvidenceCount: currAuthEvidence.length,
          detectedAt,
          correlationId,
        })
      );
    }

    // 3. Newly expired risk acceptances
    const prevExpiredRaSet = new Set(prevCtrl.expiredRiskAcceptanceIds);
    const newlyExpiredRaIds = currCtrl.expiredRiskAcceptanceIds.filter(
      (id) => !prevExpiredRaSet.has(id)
    );
    if (newlyExpiredRaIds.length > 0) {
      events.push(
        makeDriftEvent({
          previousEvaluationId: previous.id,
          newEvaluationId: current.id,
          frameworkId: current.frameworkId,
          controlId: currCtrl.controlId,
          driftType: 'expired_risk_acceptance',
          previousOutcome: prevCtrl.outcome,
          newOutcome: currCtrl.outcome,
          severity: 'high',
          reason: `${newlyExpiredRaIds.length} risk acceptance exception(s) expired on control ${currCtrl.controlId} (${newlyExpiredRaIds.join(', ')}); reassessment or remediation workflow is required.`,
          evidenceReferences: newlyExpiredRaIds,
          previousEvidenceCount: prevAuthEvidence.length,
          newEvidenceCount: currAuthEvidence.length,
          detectedAt,
          correlationId,
        })
      );
    }

    // 4. Expired or lost manual attestations
    const prevFreshManual = prevAuthEvidence.filter(
      (e) => e.evidenceKind === 'manual' && e.freshness === 'fresh' && e.result === 'pass'
    );
    const currFreshManual = currAuthEvidence.filter(
      (e) => e.evidenceKind === 'manual' && e.freshness === 'fresh' && e.result === 'pass'
    );
    if (prevFreshManual.length > 0 && currFreshManual.length < prevFreshManual.length) {
      const lostManualIds = prevFreshManual
        .filter((e) => !currFreshManual.some((c) => c.evidenceId === e.evidenceId))
        .map((e) => e.evidenceId);
      events.push(
        makeDriftEvent({
          previousEvaluationId: previous.id,
          newEvaluationId: current.id,
          frameworkId: current.frameworkId,
          controlId: currCtrl.controlId,
          driftType: 'expired_manual_attestation',
          previousOutcome: prevCtrl.outcome,
          newOutcome: currCtrl.outcome,
          severity: currCtrl.requiresManualReview ? 'high' : 'medium',
          reason: `Previously valid manual attestation(s) expired or were superseded on control ${currCtrl.controlId} (${lostManualIds.join(', ') || 'manual_attestation'}).`,
          evidenceReferences: lostManualIds,
          previousEvidenceCount: prevFreshManual.length,
          newEvidenceCount: currFreshManual.length,
          detectedAt,
          correlationId,
        })
      );
    }

    // 5. Missing or removed authoritative evidence references
    const removedEvidenceIds = prevEvidenceIds.filter((id) => !currEvidenceIdSet.has(id));
    if (removedEvidenceIds.length > 0 && currAuthEvidence.length < prevAuthEvidence.length) {
      events.push(
        makeDriftEvent({
          previousEvaluationId: previous.id,
          newEvaluationId: current.id,
          frameworkId: current.frameworkId,
          controlId: currCtrl.controlId,
          driftType: 'missing_evidence_reference',
          previousOutcome: prevCtrl.outcome,
          newOutcome: currCtrl.outcome,
          severity: 'medium',
          reason: `${removedEvidenceIds.length} authoritative evidence reference(s) previously supporting control ${currCtrl.controlId} are no longer present in evaluation ${current.id}. ${DRIFT_CAVEAT_NOTE}`,
          evidenceReferences: removedEvidenceIds,
          previousEvidenceCount: prevAuthEvidence.length,
          newEvidenceCount: currAuthEvidence.length,
          detectedAt,
          correlationId,
        })
      );
    }
  }

  return events;
}

interface DriftRow {
  id: string;
  previous_evaluation_id: string;
  new_evaluation_id: string;
  framework_id: string;
  control_id: string;
  drift_type: string;
  previous_outcome: string;
  new_outcome: string;
  severity: string;
  reason: string;
  evidence_references_json: string;
  previous_evidence_count: number;
  new_evidence_count: number;
  detected_at: string;
  correlation_id: string;
  acknowledged_at: string | null;
  acknowledged_by: string | null;
}

function mapDriftRow(row: DriftRow): ComplianceDriftEvent {
  let evidenceReferences: string[] = [];
  try {
    const parsed = JSON.parse(row.evidence_references_json);
    if (Array.isArray(parsed)) {
      evidenceReferences = parsed.map((v) => String(v));
    }
  } catch {
    evidenceReferences = [];
  }
  return {
    id: row.id,
    previousEvaluationId: row.previous_evaluation_id,
    newEvaluationId: row.new_evaluation_id,
    frameworkId: row.framework_id as ComplianceFrameworkId,
    controlId: row.control_id,
    driftType: row.drift_type as ComplianceDriftType,
    previousOutcome: row.previous_outcome as ControlOutcome,
    newOutcome: row.new_outcome as ControlOutcome,
    severity: row.severity as ComplianceDriftSeverity,
    reason: row.reason,
    evidenceReferences,
    previousEvidenceCount: Number(row.previous_evidence_count ?? 0),
    newEvidenceCount: Number(row.new_evidence_count ?? 0),
    detectedAt: row.detected_at,
    correlationId: row.correlation_id,
    acknowledgedAt: row.acknowledged_at,
    acknowledgedBy: row.acknowledged_by,
  };
}

export interface ComplianceDriftServiceDeps {
  readonly db: OperationalDatabase;
  readonly auditLog: AuditLogService;
  readonly emitAlert?: Stage9eAlertEmitter;
}

export class ComplianceDriftService {
  private readonly db: OperationalDatabase;
  private readonly auditLog: AuditLogService;
  private emitAlert?: Stage9eAlertEmitter;

  constructor(deps: ComplianceDriftServiceDeps) {
    this.db = deps.db;
    this.auditLog = deps.auditLog;
    this.emitAlert = deps.emitAlert;
  }

  setAlertEmitter(emitter: Stage9eAlertEmitter | undefined): void {
    this.emitAlert = emitter;
  }

  /**
   * Compares a newly persisted compliance evaluation snapshot against the immediately
   * preceding snapshot for the same framework (and scope label), persists detected drift
   * events transactionally, records audit entries, and emits Stage 9C operational alerts.
   */
  detectAndRecordDrift(
    previous: ComplianceEvaluationSnapshot | null,
    current: ComplianceEvaluationSnapshot,
    options: {
      readonly actorId: string;
      readonly correlationId: string;
    }
  ): ComplianceDriftEvent[] {
    if (!previous) return [];
    const detectedAt = new Date().toISOString();
    const events = computeComplianceDrift(
      previous,
      current,
      detectedAt,
      options.correlationId
    );
    if (events.length === 0) return [];

    this.db.runInTransaction(() => {
      const stmt = this.db.getConnection().prepare(
        `INSERT INTO compliance_drift_events (
           id, previous_evaluation_id, new_evaluation_id, framework_id, control_id,
           drift_type, previous_outcome, new_outcome, severity, reason,
           evidence_references_json, previous_evidence_count, new_evidence_count,
           detected_at, correlation_id
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      for (const ev of events) {
        stmt.run(
          ev.id,
          ev.previousEvaluationId,
          ev.newEvaluationId,
          ev.frameworkId,
          ev.controlId,
          ev.driftType,
          ev.previousOutcome,
          ev.newOutcome,
          ev.severity,
          ev.reason,
          JSON.stringify(ev.evidenceReferences),
          ev.previousEvidenceCount,
          ev.newEvidenceCount,
          ev.detectedAt,
          ev.correlationId
        );
      }
    });

    const criticalCount = events.filter(
      (e) =>
        e.driftType === 'critical_control_regression' ||
        e.driftType === 'partial_to_non_compliant'
    ).length;

    this.auditLog.recordCritical({
      actorId: options.actorId,
      action: 'compliance.drift.detected',
      operationCategory: 'compliance_governance',
      targetResource: `compliance_evaluation:${current.id}`,
      targetType: 'compliance_evaluation',
      targetId: current.id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:drift_engine',
      correlationId: options.correlationId,
      beforeState: { evaluationId: previous.id },
      afterState: {
        evaluationId: current.id,
        driftEventsCount: events.length,
        criticalRegressionsCount: criticalCount,
      },
      metadata: {
        frameworkId: current.frameworkId,
        previousEvaluationId: previous.id,
        newEvaluationId: current.id,
        controlIds: Array.from(new Set(events.map((e) => e.controlId))).slice(0, 20),
      },
    });

    // Emit operational alerts via Stage 9C OperationalAlertService
    if (this.emitAlert) {
      for (const ev of events) {
        if (
          ev.driftType === 'critical_control_regression' ||
          ev.driftType === 'partial_to_non_compliant'
        ) {
          this.emitAlert({
            ruleId: 'critical_control_regression',
            resourceKey: `${ev.frameworkId}:${ev.controlId}`,
            severityOverride: 'critical',
            title: `Critical Control Regression: ${ev.controlId} (${ev.frameworkId})`,
            message: ev.reason,
            correlationId: options.correlationId,
            actorId: options.actorId,
            metadata: {
              driftId: ev.id,
              frameworkId: ev.frameworkId,
              controlId: ev.controlId,
              previousOutcome: ev.previousOutcome,
              newOutcome: ev.newOutcome,
              previousEvaluationId: ev.previousEvaluationId,
              newEvaluationId: ev.newEvaluationId,
            },
          });
        } else if (ev.driftType !== 'remediation_recovery') {
          this.emitAlert({
            ruleId: 'compliance_drift_detected',
            resourceKey: `${ev.frameworkId}:${ev.controlId}:${ev.driftType}`,
            severityOverride: ev.severity === 'high' ? 'warning' : 'info',
            title: `Compliance Drift (${ev.driftType}): ${ev.controlId}`,
            message: ev.reason,
            correlationId: options.correlationId,
            actorId: options.actorId,
            metadata: {
              driftId: ev.id,
              frameworkId: ev.frameworkId,
              controlId: ev.controlId,
              driftType: ev.driftType,
              previousOutcome: ev.previousOutcome,
              newOutcome: ev.newOutcome,
            },
          });
        }
      }
    }

    return events;
  }

  listDriftEvents(filter: {
    readonly frameworkId?: ComplianceFrameworkId;
    readonly controlId?: string;
    readonly severity?: ComplianceDriftSeverity;
    readonly driftType?: ComplianceDriftType;
    readonly unacknowledgedOnly?: boolean;
    readonly limit?: number;
    readonly offset?: number;
  } = {}): ComplianceDriftEvent[] {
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
    if (filter.severity) {
      clauses.push('severity = ?');
      params.push(filter.severity);
    }
    if (filter.driftType) {
      clauses.push('drift_type = ?');
      params.push(filter.driftType);
    }
    if (filter.unacknowledgedOnly) {
      clauses.push('acknowledged_at IS NULL');
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.max(1, Math.min(200, Math.floor(filter.limit ?? 50)));
    const offset = Math.max(0, Math.floor(filter.offset ?? 0));

    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT * FROM compliance_drift_events ${where}
         ORDER BY detected_at DESC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset) as unknown as DriftRow[];

    return rows.map(mapDriftRow);
  }

  getDriftById(id: string): ComplianceDriftEvent | null {
    const row = this.db
      .getConnection()
      .prepare('SELECT * FROM compliance_drift_events WHERE id = ?')
      .get(id) as unknown as DriftRow | undefined;
    return row ? mapDriftRow(row) : null;
  }

  acknowledgeDrift(
    id: string,
    actorUsername: string,
    correlationId: string = randomUUID()
  ): ComplianceDriftEvent {
    const existing = this.getDriftById(id);
    if (!existing) {
      throw new ComplianceError(
        'DRIFT_NOT_FOUND',
        `Compliance drift event "${id}" not found.`,
        404
      );
    }
    const nowIso = new Date().toISOString();
    this.db
      .getConnection()
      .prepare(
        `UPDATE compliance_drift_events
         SET acknowledged_at = ?, acknowledged_by = ?
         WHERE id = ?`
      )
      .run(nowIso, actorUsername, id);

    this.auditLog.recordCritical({
      actorId: actorUsername,
      action: 'compliance.drift.acknowledged',
      operationCategory: 'compliance_governance',
      targetResource: `compliance_drift:${id}`,
      targetType: 'compliance_drift',
      targetId: id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:drift_engine',
      correlationId,
      beforeState: { acknowledgedAt: existing.acknowledgedAt },
      afterState: { acknowledgedAt: nowIso, acknowledgedBy: actorUsername },
      metadata: {
        frameworkId: existing.frameworkId,
        controlId: existing.controlId,
        driftType: existing.driftType,
      },
    });

    return this.getDriftById(id)!;
  }

  /**
   * Builds chronological compliance posture trend points from persisted evaluations.
   */
  getComplianceTrends(
    frameworkId?: ComplianceFrameworkId,
    limit = 30
  ): ComplianceTrendPoint[] {
    const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
    const rows = frameworkId
      ? (this.db
          .getConnection()
          .prepare(
            `SELECT id, framework_id, evaluated_at, summary_json
             FROM compliance_evaluations
             WHERE framework_id = ?
             ORDER BY evaluated_at DESC
             LIMIT ?`
          )
          .all(frameworkId, safeLimit) as Array<{
          id: string;
          framework_id: string;
          evaluated_at: string;
          summary_json: string;
        }>)
      : (this.db
          .getConnection()
          .prepare(
            `SELECT id, framework_id, evaluated_at, summary_json
             FROM compliance_evaluations
             ORDER BY evaluated_at DESC
             LIMIT ?`
          )
          .all(safeLimit) as Array<{
          id: string;
          framework_id: string;
          evaluated_at: string;
          summary_json: string;
        }>);

    return rows
      .reverse()
      .map((r) => {
        try {
          const summary = JSON.parse(r.summary_json) as {
            strictCompliancePercent?: number;
            evidenceCoveragePercent?: number;
            countsByOutcome?: Record<string, number>;
          };
          return {
            evaluationId: r.id,
            frameworkId: r.framework_id as ComplianceFrameworkId,
            evaluatedAt: r.evaluated_at,
            strictCompliancePercent: Number(summary.strictCompliancePercent ?? 0),
            evidenceCoveragePercent: Number(summary.evidenceCoveragePercent ?? 0),
            compliantCount: Number(summary.countsByOutcome?.compliant ?? 0),
            nonCompliantCount: Number(summary.countsByOutcome?.non_compliant ?? 0),
            partialCount: Number(summary.countsByOutcome?.partially_compliant ?? 0),
          };
        } catch {
          return {
            evaluationId: r.id,
            frameworkId: r.framework_id as ComplianceFrameworkId,
            evaluatedAt: r.evaluated_at,
            strictCompliancePercent: 0,
            evidenceCoveragePercent: 0,
            compliantCount: 0,
            nonCompliantCount: 0,
            partialCount: 0,
          };
        }
      });
  }

  /**
   * Builds per-control historical evaluation points across persisted snapshots.
   */
  getControlEvaluationHistory(
    frameworkId: ComplianceFrameworkId,
    controlId: string,
    limit = 30
  ): ControlHistoryPoint[] {
    const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT id, evaluated_at, evaluated_by, controls_json
         FROM compliance_evaluations
         WHERE framework_id = ?
         ORDER BY evaluated_at DESC
         LIMIT ?`
      )
      .all(frameworkId, safeLimit) as Array<{
      id: string;
      evaluated_at: string;
      evaluated_by: string;
      controls_json: string;
    }>;

    const points: ControlHistoryPoint[] = [];
    for (const row of rows) {
      try {
        const controls = JSON.parse(row.controls_json) as ControlEvaluationResult[];
        const match = controls.find((c) => c.controlId === controlId);
        if (!match) continue;
        points.push({
          evaluationId: row.id,
          evaluatedAt: row.evaluated_at,
          evaluatedBy: row.evaluated_by,
          outcome: match.outcome,
          failedEvidenceCount: match.failedEvidenceCount,
          passedEvidenceCount: match.passedEvidenceCount,
          staleEvidenceCount: match.staleEvidenceCount,
          manualEvidenceCount: match.manualEvidenceCount,
          evidenceIds: match.evidenceItems
            .filter(isAuthoritativeEvidence)
            .map((e) => e.evidenceId),
          rationale: match.rationale,
        });
      } catch {
        // Ignore malformed snapshot row
      }
    }
    return points;
  }
}
