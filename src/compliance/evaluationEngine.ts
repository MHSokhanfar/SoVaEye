import { randomUUID } from 'node:crypto';
import type { OperationalDatabase } from '../ops/database';
import type { AuditLogService } from '../ops/auditLog';
import type { IamService } from '../iam/index';
import type { BackupReplicationManager } from '../ops/backupReplication';
import type { UnifiedHealthSnapshot } from '../ops/observabilityTypes';
import { listDatabaseBackups } from '../ops/backupManager';
import { redactSecretString } from '../infrastructure/credentialManager';
import { redactSecretsInString } from '../scanners/modules/specSafety';
import {
  COMPLIANCE_FRAMEWORKS,
  getControlDefinition,
  getControlsByFramework,
  getFrameworkById,
} from './frameworkCatalog';
import { getMappingsForControl } from './controlMappings';
import type { GovernanceActor, RiskAcceptanceService } from './riskAcceptanceService';
import {
  ComplianceError,
  type ComplianceEvaluationSnapshot,
  type ComplianceEvaluationSummary,
  type ComplianceFrameworkId,
  type ControlEvaluationResult,
  type ControlOutcome,
  type CreateManualEvidenceInput,
  type EvaluatedEvidenceItem,
  type ManualEvidenceRecord,
  type ManualEvidenceStatus,
  type RiskAcceptanceRecord,
  type RunComplianceEvaluationOptions,
} from './types';

export const NON_CERTIFICATION_DISCLAIMER =
  'SoVaEye provides evidence-backed technical and governance compliance posture evaluations based on observed telemetry, assessment findings, and recorded manual attestations. This output is NOT a formal regulatory certification, legal attestation, or independent third-party audit opinion (e.g., ISO/IEC 27001 accreditation).';

export const EVALUATION_METHODOLOGY_NOTE =
  'Deterministic rule-based evaluation: (1) Automated findings from completed non-simulated assessments and platform operational telemetry are mapped to versioned controls; (2) Stale evidence exceeding the configured freshness threshold degrades to insufficient_evidence; (3) Simulation outputs are tagged simulated_non_authoritative and never yield compliant; (4) Controls requiring manual review cannot attain compliant without fresh manual attestation; (5) Active risk acceptances are explicitly tracked and never silently convert failed controls to compliant.';

const VALID_MANUAL_STATUSES = new Set<ManualEvidenceStatus>([
  'verified',
  'failed',
  'not_applicable',
  'insufficient_evidence',
]);

function sanitizeText(raw: string, maxLen = 2000): string {
  return redactSecretsInString(redactSecretString(String(raw ?? '').trim())).slice(0, maxLen);
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function computeAgeDays(collectedAtIso: string, nowMs: number): number {
  const ts = Date.parse(collectedAtIso);
  if (!Number.isFinite(ts)) return 9999;
  return Math.max(0, Math.floor((nowMs - ts) / (24 * 60 * 60 * 1000)));
}

interface CompletedAssessmentRow {
  id: string;
  target_url: string;
  completed_at: string | null;
  created_at: string;
  scanners_executed_json: string | null;
  scanners_failed_json: string | null;
}

interface AssessmentFindingRow {
  assessment_id: string;
  finding_id: string;
  scanner_name: string;
  category: string;
  severity: string;
  status: string;
  result_status: string;
  affected_url: string;
  title: string;
}

interface SimulationRunRow {
  run_id: string;
  environment_id: string;
  scenario_id: string;
  status: string;
  completed_at: string | null;
  started_at: string;
  evidence_json: string;
}

interface ManualEvidenceRow {
  id: string;
  framework_id: ComplianceFrameworkId;
  control_id: string;
  status: ManualEvidenceStatus;
  summary: string;
  evidence_references_json: string;
  reviewer_id: string;
  reviewer_name: string;
  collected_at: string;
  expires_at: string | null;
  created_at: string;
  updated_at: string;
}

interface EvaluationRow {
  id: string;
  framework_id: ComplianceFrameworkId;
  framework_version: string;
  scope_label: string;
  scope_assessment_id: string | null;
  scope_target_url: string | null;
  evidence_freshness_max_days: number;
  include_simulated: number;
  evaluated_by: string;
  correlation_id: string;
  evaluated_at: string;
  summary_json: string;
  controls_json: string;
}

function mapManualEvidenceRow(row: ManualEvidenceRow): ManualEvidenceRecord {
  const refs = safeJsonParse<unknown>(row.evidence_references_json, []);
  return {
    id: row.id,
    frameworkId: row.framework_id,
    controlId: row.control_id,
    status: row.status,
    summary: row.summary,
    evidenceReferences: Array.isArray(refs) ? refs.map((r) => String(r)) : [],
    reviewerId: row.reviewer_id,
    reviewerName: row.reviewer_name,
    collectedAt: row.collected_at,
    expiresAt: row.expires_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export interface ComplianceServiceDependencies {
  readonly db: OperationalDatabase;
  readonly auditLog: AuditLogService;
  readonly iamService: IamService;
  readonly riskAcceptanceService: RiskAcceptanceService;
  readonly backupDir: string;
  readonly backupReplicationManager?: BackupReplicationManager;
  readonly getUnifiedHealth?: () => UnifiedHealthSnapshot;
}

interface PlatformSignalEvaluation {
  readonly result: 'pass' | 'fail' | 'warning' | 'insufficient_evidence';
  readonly severity: string | null;
  readonly collectedAt: string;
  readonly summary: string;
  readonly evidenceId: string;
}

export interface FrameworkPostureOverviewItem {
  readonly frameworkId: ComplianceFrameworkId;
  readonly name: string;
  readonly shortName: string;
  readonly version: string;
  readonly licensingStatus: string;
  readonly totalControls: number;
  readonly latestEvaluation: {
    readonly id: string;
    readonly evaluatedAt: string;
    readonly scopeLabel: string;
    readonly evidenceFreshnessMaxDays: number;
    readonly strictCompliancePercent: number;
    readonly evidenceCoveragePercent: number;
    readonly countsByOutcome: Readonly<Record<ControlOutcome, number>>;
    readonly controlsWithActiveRiskAcceptance: number;
    readonly controlsWithStaleEvidence: number;
  } | null;
}

export interface ComplianceOverviewPosture {
  readonly generatedAt: string;
  readonly frameworks: readonly FrameworkPostureOverviewItem[];
  readonly riskAcceptanceCounts: Readonly<Record<string, number>>;
  readonly manualEvidenceCount: number;
  readonly auditChainSummary: {
    readonly total: number;
    readonly latestSequence: number | null;
    readonly chainHeadHash: string | null;
  };
  readonly nonCertificationDisclaimer: string;
}

/**
 * Deterministic, evidence-backed Compliance Evaluation Service.
 *
 * - Never delegates compliance determinations to an LLM or heuristic score.
 * - Strictly distinguishes verified technical evidence, manual assessments, inferred/partial
 *   mappings, simulated non-authoritative evidence, missing/stale evidence, and accepted risks.
 * - Persists immutable evaluation snapshots into `compliance_evaluations`.
 */
export class ComplianceEvaluationService {
  private readonly db: OperationalDatabase;
  private readonly auditLog: AuditLogService;
  private readonly iamService: IamService;
  private readonly riskAcceptanceService: RiskAcceptanceService;
  private readonly backupDir: string;
  private readonly backupReplicationManager?: BackupReplicationManager;
  private readonly getUnifiedHealth?: () => UnifiedHealthSnapshot;

  constructor(deps: ComplianceServiceDependencies) {
    this.db = deps.db;
    this.auditLog = deps.auditLog;
    this.iamService = deps.iamService;
    this.riskAcceptanceService = deps.riskAcceptanceService;
    this.backupDir = deps.backupDir;
    this.backupReplicationManager = deps.backupReplicationManager;
    this.getUnifiedHealth = deps.getUnifiedHealth;
  }

  recordManualEvidence(
    actor: GovernanceActor,
    input: CreateManualEvidenceInput,
    correlationId: string = randomUUID()
  ): ManualEvidenceRecord {
    const nowIso = new Date().toISOString();
    const framework = getFrameworkById(input.frameworkId);
    if (!framework) {
      throw new ComplianceError(
        'UNKNOWN_FRAMEWORK',
        `Compliance framework "${String(input.frameworkId)}" does not exist.`,
        400
      );
    }
    const control = getControlDefinition(input.frameworkId, input.controlId);
    if (!control) {
      throw new ComplianceError(
        'UNKNOWN_CONTROL',
        `Control "${String(input.controlId)}" does not exist in "${framework.shortName}".`,
        400
      );
    }
    if (!VALID_MANUAL_STATUSES.has(input.status)) {
      throw new ComplianceError(
        'INVALID_MANUAL_STATUS',
        'Manual evidence status must be one of verified, failed, not_applicable, or insufficient_evidence.',
        400
      );
    }

    const summary = sanitizeText(input.summary, 2000);
    if (summary.length < 10) {
      throw new ComplianceError(
        'INVALID_EVIDENCE_SUMMARY',
        'Manual attestation summary is required (minimum 10 characters).',
        400
      );
    }

    const collectedAt = input.collectedAt ? new Date(Date.parse(input.collectedAt)) : new Date();
    if (!Number.isFinite(collectedAt.getTime())) {
      throw new ComplianceError(
        'INVALID_COLLECTED_AT',
        'collectedAt must be a valid ISO-8601 timestamp.',
        400
      );
    }

    let expiresAtIso: string | null = null;
    if (input.expiresAt) {
      const exp = new Date(Date.parse(input.expiresAt));
      if (!Number.isFinite(exp.getTime())) {
        throw new ComplianceError(
          'INVALID_EXPIRES_AT',
          'expiresAt must be a valid ISO-8601 timestamp.',
          400
        );
      }
      expiresAtIso = exp.toISOString();
    }

    const evidenceReferences = (input.evidenceReferences ?? [])
      .map((ref) => sanitizeText(String(ref), 300))
      .filter((ref) => ref.length > 0)
      .slice(0, 20);

    const id = `mev_${randomUUID().replace(/-/g, '')}`;

    // Fail-closed critical governance audit before committing attestation
    this.auditLog.recordCritical({
      actorId: actor.username,
      action: 'compliance.manual_evidence.recorded',
      operationCategory: 'compliance_governance',
      targetResource: `compliance_control:${input.frameworkId}:${input.controlId}`,
      targetType: 'compliance_manual_evidence',
      targetId: id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:evaluation_engine',
      correlationId,
      beforeState: null,
      afterState: {
        id,
        frameworkId: input.frameworkId,
        controlId: input.controlId,
        status: input.status,
        collectedAt: collectedAt.toISOString(),
        expiresAt: expiresAtIso,
        referenceCount: evidenceReferences.length,
      },
      metadata: {
        frameworkId: input.frameworkId,
        controlId: input.controlId,
        status: input.status,
      },
    });

    this.db.runInTransaction(() => {
      this.db
        .getConnection()
        .prepare(
          `INSERT INTO compliance_manual_evidence (
             id, framework_id, control_id, status, summary, evidence_references_json,
             reviewer_id, reviewer_name, collected_at, expires_at, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          id,
          input.frameworkId,
          input.controlId,
          input.status,
          summary,
          JSON.stringify(evidenceReferences),
          actor.userId,
          actor.username,
          collectedAt.toISOString(),
          expiresAtIso,
          nowIso,
          nowIso
        );
    });

    const row = this.db
      .getConnection()
      .prepare('SELECT * FROM compliance_manual_evidence WHERE id = ?')
      .get(id) as unknown as ManualEvidenceRow;
    return mapManualEvidenceRow(row);
  }

  listManualEvidence(
    filter: {
      readonly frameworkId?: ComplianceFrameworkId;
      readonly controlId?: string;
      readonly limit?: number;
      readonly offset?: number;
    } = {}
  ): ManualEvidenceRecord[] {
    if (!this.db.isOpen()) return [];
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

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(1, Number(filter.limit ?? 100) || 100), 250);
    const offset = Math.max(0, Number(filter.offset ?? 0) || 0);

    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT *
         FROM compliance_manual_evidence
         ${where}
         ORDER BY collected_at DESC, created_at DESC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset) as unknown as ManualEvidenceRow[];

    return rows.map(mapManualEvidenceRow);
  }

  evaluateFramework(options: RunComplianceEvaluationOptions): ComplianceEvaluationSnapshot {
    const framework = getFrameworkById(options.frameworkId);
    if (!framework) {
      throw new ComplianceError(
        'UNKNOWN_FRAMEWORK',
        `Compliance framework "${String(options.frameworkId)}" is not registered.`,
        400
      );
    }

    const nowMs = Date.now();
    const evaluatedAt = new Date(nowMs).toISOString();
    const freshnessMaxDays = Math.min(
      Math.max(1, Number(options.evidenceFreshnessMaxDays ?? 30) || 30),
      365
    );
    const includeSimulated = Boolean(options.includeSimulated);
    const scopeAssessmentId = options.assessmentId?.trim() || null;
    const scopeTargetUrl = options.targetUrl?.trim() || null;
    const scopeLabel = sanitizeText(
      options.scopeLabel?.trim() ||
        (scopeAssessmentId
          ? `Assessment ${scopeAssessmentId}`
          : scopeTargetUrl
            ? `Target ${scopeTargetUrl}`
            : 'Enterprise Platform & Latest Completed Assessments'),
      200
    );

    // 1. Reconcile expired risk acceptances before evaluation so expired exceptions never linger
    this.riskAcceptanceService.reconcileExpired(evaluatedAt);

    const allRiskAcceptances = this.riskAcceptanceService.listRequests({
      frameworkId: options.frameworkId,
      limit: 250,
      includeReviews: false,
    });

    // 2. Load completed non-simulated assessments + findings in scope
    const assessments = this.loadScopedAssessments(scopeAssessmentId, scopeTargetUrl);
    const findingsByAssessment = this.loadFindingsForAssessments(assessments.map((a) => a.id));

    // 3. Optionally load simulation runs (strictly tagged simulated_non_authoritative)
    const simulationModules = includeSimulated
      ? this.loadLatestSimulationModules()
      : new Map<string, { runId: string; status: string; collectedAt: string; summary: string }>();

    // 4. Evaluate live platform operational signals once per evaluation snapshot
    const platformSignals = this.collectPlatformOperationalSignals(evaluatedAt, freshnessMaxDays);

    // 5. Load manual evidence for this framework
    const manualEvidenceRows = this.listManualEvidence({
      frameworkId: options.frameworkId,
      limit: 250,
    });

    const controls = getControlsByFramework(options.frameworkId);
    const evaluatedControls: ControlEvaluationResult[] = [];

    for (const control of controls) {
      const mappings = getMappingsForControl(options.frameworkId, control.controlId);
      const evidenceItems: EvaluatedEvidenceItem[] = [];
      const missingEvidence: string[] = [];

      // Collect automated evidence per mapping
      for (const mapping of mappings) {
        if (mapping.sourceType === 'web_scanner') {
          const item = this.resolveWebScannerEvidence(
            mapping,
            assessments,
            findingsByAssessment,
            nowMs,
            freshnessMaxDays
          );
          if (item) {
            evidenceItems.push(item);
          } else {
            missingEvidence.push(
              `No completed assessment executed "${mapping.sourceId}" (${mapping.relationship} mapping).`
            );
          }
        } else if (mapping.sourceType === 'enterprise_module') {
          const item = this.resolveEnterpriseModuleEvidence(
            mapping,
            assessments,
            findingsByAssessment,
            simulationModules,
            nowMs,
            freshnessMaxDays
          );
          if (item) {
            evidenceItems.push(item);
          } else {
            missingEvidence.push(
              `No live enterprise module evidence collected for "${mapping.sourceId}" (${mapping.sourceLabel}).`
            );
          }
        } else if (mapping.sourceType === 'platform_operational') {
          const sig = platformSignals.get(mapping.sourceId);
          if (sig) {
            const ageDays = computeAgeDays(sig.collectedAt, nowMs);
            evidenceItems.push({
              evidenceId: sig.evidenceId,
              mappingId: mapping.mappingId,
              sourceType: mapping.sourceType,
              sourceId: mapping.sourceId,
              sourceLabel: mapping.sourceLabel,
              relationship: mapping.relationship,
              evidenceKind: 'automated',
              reliabilityTier:
                mapping.relationship === 'direct' ? 'verified_technical' : 'inferred_partial',
              assessmentId: null,
              findingId: null,
              targetUrl: null,
              result: sig.result,
              severity: sig.severity,
              collectedAt: sig.collectedAt,
              freshness: ageDays > freshnessMaxDays ? 'stale' : 'fresh',
              ageDays,
              summary: sig.summary,
            });
          } else {
            missingEvidence.push(`Operational telemetry signal "${mapping.sourceId}" unavailable.`);
          }
        }
      }

      // Collect manual attestations for this control
      const controlManuals = manualEvidenceRows.filter((m) => m.controlId === control.controlId);
      const latestManual = controlManuals[0] ?? null;
      if (latestManual) {
        const ageDays = computeAgeDays(latestManual.collectedAt, nowMs);
        const expiredByDate =
          latestManual.expiresAt !== null && Date.parse(latestManual.expiresAt) <= nowMs;
        const isStale = expiredByDate || ageDays > freshnessMaxDays;
        const mappedResult: EvaluatedEvidenceItem['result'] =
          latestManual.status === 'verified'
            ? 'pass'
            : latestManual.status === 'failed'
              ? 'fail'
              : latestManual.status === 'not_applicable'
                ? 'not_applicable'
                : 'insufficient_evidence';

        evidenceItems.push({
          evidenceId: latestManual.id,
          mappingId: `manual_${control.frameworkId}_${control.controlId}`,
          sourceType: 'manual_attestation',
          sourceId: 'manual_attestation',
          sourceLabel: `Manual Attestation by ${latestManual.reviewerName}`,
          relationship: 'direct',
          evidenceKind: 'manual',
          reliabilityTier: 'manual_assessment',
          assessmentId: null,
          findingId: null,
          targetUrl: null,
          result: mappedResult,
          severity: mappedResult === 'fail' ? 'high' : null,
          collectedAt: latestManual.collectedAt,
          freshness: isStale ? 'stale' : 'fresh',
          ageDays,
          summary: expiredByDate
            ? `[EXPIRED ${latestManual.expiresAt}] ${latestManual.summary}`
            : latestManual.summary,
        });
      } else if (control.requiresManualReview || control.automationSupport === 'manual_only') {
        missingEvidence.push(
          `Manual governance attestation required (${control.requiredEvidenceTypes.join(', ')}).`
        );
      }

      // Match active & expired risk acceptances for this control
      const controlExceptions = allRiskAcceptances.filter(
        (r) => r.controlId === control.controlId
      );
      const activeExceptions = controlExceptions.filter((r) => r.status === 'approved');
      const expiredExceptions = controlExceptions.filter((r) => r.status === 'expired');

      // Deterministic outcome derivation
      const { outcome, rationale } = this.determineControlOutcome(
        control,
        mappings,
        evidenceItems,
        activeExceptions,
        expiredExceptions,
        freshnessMaxDays
      );

      const lastAssessedAt =
        evidenceItems.length > 0
          ? evidenceItems
              .map((e) => e.collectedAt)
              .sort()
              .reverse()[0] ?? null
          : null;

      evaluatedControls.push({
        frameworkId: control.frameworkId,
        frameworkVersion: control.frameworkVersion,
        controlId: control.controlId,
        title: control.title,
        category: control.category,
        outcome,
        automationSupport: control.automationSupport,
        requiresManualReview: control.requiresManualReview,
        lastAssessedAt,
        rationale,
        missingEvidence,
        evidenceItems,
        failedEvidenceCount: evidenceItems.filter((e) => e.result === 'fail').length,
        passedEvidenceCount: evidenceItems.filter((e) => e.result === 'pass').length,
        staleEvidenceCount: evidenceItems.filter((e) => e.freshness === 'stale').length,
        manualEvidenceCount: evidenceItems.filter((e) => e.evidenceKind === 'manual').length,
        hasActiveRiskAcceptance: activeExceptions.length > 0,
        hasExpiredRiskAcceptance: expiredExceptions.length > 0,
        activeRiskAcceptanceIds: activeExceptions.map((r) => r.id),
        expiredRiskAcceptanceIds: expiredExceptions.map((r) => r.id),
        authoritativeSource: 'deterministic_engine',
      });
    }

    const summary = this.buildSummary(framework, evaluatedControls);
    const id = `ceval_${randomUUID().replace(/-/g, '')}`;

    // Fail-closed critical governance audit before committing snapshot
    this.auditLog.recordCritical({
      actorId: options.evaluatedBy,
      action: 'compliance.evaluation.completed',
      operationCategory: 'compliance_governance',
      targetResource: `compliance_evaluation:${id}`,
      targetType: 'compliance_evaluation',
      targetId: id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:evaluation_engine',
      correlationId: options.correlationId,
      beforeState: null,
      afterState: {
        evaluationId: id,
        frameworkId: framework.id,
        frameworkVersion: framework.version,
        strictCompliancePercent: summary.strictCompliancePercent,
        evidenceCoveragePercent: summary.evidenceCoveragePercent,
        countsByOutcome: summary.countsByOutcome,
      },
      metadata: {
        frameworkId: framework.id,
        scopeLabel,
        scopeAssessmentId,
        scopeTargetUrl,
        evidenceFreshnessMaxDays: freshnessMaxDays,
        includeSimulated,
      },
    });

    this.db.runInTransaction(() => {
      this.db
        .getConnection()
        .prepare(
          `INSERT INTO compliance_evaluations (
             id, framework_id, framework_version, scope_label, scope_assessment_id,
             scope_target_url, evidence_freshness_max_days, include_simulated,
             evaluated_by, correlation_id, evaluated_at, summary_json, controls_json
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          id,
          framework.id,
          framework.version,
          scopeLabel,
          scopeAssessmentId,
          scopeTargetUrl,
          freshnessMaxDays,
          includeSimulated ? 1 : 0,
          options.evaluatedBy,
          options.correlationId,
          evaluatedAt,
          JSON.stringify(summary),
          JSON.stringify(evaluatedControls)
        );
    });

    return {
      id,
      frameworkId: framework.id,
      frameworkVersion: framework.version,
      scopeLabel,
      scopeAssessmentId,
      scopeTargetUrl,
      evidenceFreshnessMaxDays: freshnessMaxDays,
      includeSimulated,
      evaluatedBy: options.evaluatedBy,
      correlationId: options.correlationId,
      evaluatedAt,
      summary,
      controls: evaluatedControls,
      riskAcceptances: allRiskAcceptances,
    };
  }

  listEvaluations(
    filter: {
      readonly frameworkId?: ComplianceFrameworkId;
      readonly limit?: number;
      readonly offset?: number;
    } = {}
  ): Array<{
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
  }> {
    if (!this.db.isOpen()) return [];
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (filter.frameworkId) {
      clauses.push('framework_id = ?');
      params.push(filter.frameworkId);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(1, Number(filter.limit ?? 30) || 30), 100);
    const offset = Math.max(0, Number(filter.offset ?? 0) || 0);

    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT id, framework_id, framework_version, scope_label, scope_assessment_id,
                scope_target_url, evidence_freshness_max_days, include_simulated,
                evaluated_by, correlation_id, evaluated_at, summary_json
         FROM compliance_evaluations
         ${where}
         ORDER BY evaluated_at DESC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset) as unknown as Array<Omit<EvaluationRow, 'controls_json'>>;

    return rows.map((row) => ({
      id: row.id,
      frameworkId: row.framework_id,
      frameworkVersion: row.framework_version,
      scopeLabel: row.scope_label,
      scopeAssessmentId: row.scope_assessment_id,
      scopeTargetUrl: row.scope_target_url,
      evidenceFreshnessMaxDays: Number(row.evidence_freshness_max_days),
      includeSimulated: Boolean(row.include_simulated),
      evaluatedBy: row.evaluated_by,
      correlationId: row.correlation_id,
      evaluatedAt: row.evaluated_at,
      summary: safeJsonParse<ComplianceEvaluationSummary>(
        row.summary_json,
        {} as ComplianceEvaluationSummary
      ),
    }));
  }

  getEvaluationById(id: string): ComplianceEvaluationSnapshot | null {
    if (!this.db.isOpen()) return null;
    const row = this.db
      .getConnection()
      .prepare('SELECT * FROM compliance_evaluations WHERE id = ?')
      .get(id) as EvaluationRow | undefined;
    if (!row) return null;

    const riskAcceptances = this.riskAcceptanceService.listRequests({
      frameworkId: row.framework_id,
      limit: 250,
      includeReviews: true,
    });

    return {
      id: row.id,
      frameworkId: row.framework_id,
      frameworkVersion: row.framework_version,
      scopeLabel: row.scope_label,
      scopeAssessmentId: row.scope_assessment_id,
      scopeTargetUrl: row.scope_target_url,
      evidenceFreshnessMaxDays: Number(row.evidence_freshness_max_days),
      includeSimulated: Boolean(row.include_simulated),
      evaluatedBy: row.evaluated_by,
      correlationId: row.correlation_id,
      evaluatedAt: row.evaluated_at,
      summary: safeJsonParse<ComplianceEvaluationSummary>(
        row.summary_json,
        {} as ComplianceEvaluationSummary
      ),
      controls: safeJsonParse<ControlEvaluationResult[]>(row.controls_json, []),
      riskAcceptances,
    };
  }

  getOverviewPosture(): ComplianceOverviewPosture {
    this.riskAcceptanceService.reconcileExpired();
    const frameworks: FrameworkPostureOverviewItem[] = COMPLIANCE_FRAMEWORKS.map((fw) => {
      const controls = getControlsByFramework(fw.id);
      const latest = this.listEvaluations({ frameworkId: fw.id, limit: 1 })[0] ?? null;
      return {
        frameworkId: fw.id,
        name: fw.name,
        shortName: fw.shortName,
        version: fw.version,
        licensingStatus: fw.licensingStatus,
        totalControls: controls.length,
        latestEvaluation: latest
          ? {
              id: latest.id,
              evaluatedAt: latest.evaluatedAt,
              scopeLabel: latest.scopeLabel,
              evidenceFreshnessMaxDays: latest.evidenceFreshnessMaxDays,
              strictCompliancePercent: latest.summary.strictCompliancePercent,
              evidenceCoveragePercent: latest.summary.evidenceCoveragePercent,
              countsByOutcome: latest.summary.countsByOutcome,
              controlsWithActiveRiskAcceptance:
                latest.summary.evidenceDistinction.controlsWithActiveRiskAcceptance,
              controlsWithStaleEvidence:
                latest.summary.evidenceDistinction.controlsWithStaleEvidence,
            }
          : null,
      };
    });

    const manualCountRow = this.db.isOpen()
      ? (this.db
          .getConnection()
          .prepare('SELECT COUNT(*) AS cnt FROM compliance_manual_evidence')
          .get() as { cnt?: number } | undefined)
      : undefined;

    const auditSummary = this.auditLog.getSummary();

    return {
      generatedAt: new Date().toISOString(),
      frameworks,
      riskAcceptanceCounts: this.riskAcceptanceService.getSummaryCounts(),
      manualEvidenceCount: Number(manualCountRow?.cnt ?? 0),
      auditChainSummary: {
        total: auditSummary.total,
        latestSequence: auditSummary.latestSequence,
        chainHeadHash: auditSummary.chainHeadHash,
      },
      nonCertificationDisclaimer: NON_CERTIFICATION_DISCLAIMER,
    };
  }

  private loadScopedAssessments(
    assessmentId: string | null,
    targetUrl: string | null
  ): CompletedAssessmentRow[] {
    if (!this.db.isOpen()) return [];
    const clauses: string[] = ["status = 'completed'"];
    const params: string[] = [];

    if (assessmentId) {
      clauses.push('id = ?');
      params.push(assessmentId);
    }
    if (targetUrl) {
      clauses.push('target_url = ?');
      params.push(targetUrl);
    }

    return this.db
      .getConnection()
      .prepare(
        `SELECT id, target_url, completed_at, created_at,
                scanners_executed_json, scanners_failed_json
         FROM assessments
         WHERE ${clauses.join(' AND ')}
         ORDER BY COALESCE(completed_at, created_at) DESC
         LIMIT 50`
      )
      .all(...params) as unknown as CompletedAssessmentRow[];
  }

  private loadFindingsForAssessments(
    assessmentIds: readonly string[]
  ): Map<string, AssessmentFindingRow[]> {
    const map = new Map<string, AssessmentFindingRow[]>();
    if (!this.db.isOpen() || assessmentIds.length === 0) return map;

    const placeholders = assessmentIds.map(() => '?').join(', ');
    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT assessment_id, finding_id, scanner_name, category, severity,
                status, result_status, affected_url, title
         FROM assessment_findings
         WHERE assessment_id IN (${placeholders})`
      )
      .all(...assessmentIds) as unknown as AssessmentFindingRow[];

    for (const row of rows) {
      const list = map.get(row.assessment_id) ?? [];
      list.push(row);
      map.set(row.assessment_id, list);
    }
    return map;
  }

  private loadLatestSimulationModules(): Map<
    string,
    { runId: string; status: string; collectedAt: string; summary: string }
  > {
    const out = new Map<
      string,
      { runId: string; status: string; collectedAt: string; summary: string }
    >();
    if (!this.db.isOpen()) return out;

    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT run_id, environment_id, scenario_id, status, completed_at, started_at, evidence_json
         FROM simulation_runs
         WHERE status IN ('completed', 'completed_with_faults')
         ORDER BY COALESCE(completed_at, started_at) DESC
         LIMIT 10`
      )
      .all() as unknown as SimulationRunRow[];

    for (const row of rows) {
      const parsed = safeJsonParse<unknown>(row.evidence_json, null);
      const items: Array<Record<string, unknown>> = Array.isArray(parsed)
        ? (parsed as Array<Record<string, unknown>>)
        : parsed && typeof parsed === 'object' && Array.isArray((parsed as { modules?: unknown }).modules)
          ? ((parsed as { modules: Array<Record<string, unknown>> }).modules)
          : [];

      const collectedAt = row.completed_at ?? row.started_at;
      for (const item of items) {
        const modId = String(item.moduleId ?? item.module_id ?? '').trim();
        if (!modId || out.has(modId)) continue;
        out.set(modId, {
          runId: row.run_id,
          status: String(item.status ?? 'pass'),
          collectedAt,
          summary: `Simulated run ${row.run_id} (${row.environment_id}/${row.scenario_id}) — non-authoritative evidence.`,
        });
      }
    }
    return out;
  }

  private collectPlatformOperationalSignals(
    evaluatedAt: string,
    freshnessMaxDays: number
  ): Map<string, PlatformSignalEvaluation> {
    const map = new Map<string, PlatformSignalEvaluation>();

    // 1. Audit trail cryptographic integrity (Stage 9D)
    const integrity = this.auditLog.verifyIntegrity();
    map.set('audit_trail_integrity', {
      evidenceId: `op_audit_integrity_${integrity.lastSequence ?? 0}`,
      result:
        integrity.totalRecords === 0
          ? 'insufficient_evidence'
          : integrity.valid
            ? 'pass'
            : 'fail',
      severity: integrity.valid ? null : 'critical',
      collectedAt: integrity.checkedAtUtc,
      summary: integrity.valid
        ? `Audit hash chain verified intact across ${integrity.verifiedRecords}/${integrity.totalRecords} records (head seq ${integrity.lastSequence ?? 0}).`
        : `Audit hash chain integrity failure: ${integrity.criticalAnomalyCount} critical anomaly(ies) detected across ${integrity.totalRecords} records.`,
    });

    // 2. Enterprise IAM & RBAC governance posture (Stage 8P + Stage 9D)
    const authDiag = this.iamService.getAuthDiagnostics();
    const iamHealthy = Boolean(authDiag.bootstrapped && authDiag.activeUsers > 0);
    map.set('iam_rbac_governance', {
      evidenceId: `op_iam_rbac_${authDiag.activeUsers}`,
      result: iamHealthy ? 'pass' : 'fail',
      severity: iamHealthy ? null : 'high',
      collectedAt: evaluatedAt,
      summary: iamHealthy
        ? `Enterprise IAM active with ${authDiag.activeUsers} active user(s), ${authDiag.totalRoles} roles, and ${authDiag.totalPermissions} RBAC permissions enforced.`
        : 'Enterprise IAM is not bootstrapped with an active administrative account.',
    });

    // 3. Verified Local Backup & RPO Posture (Stage 9A / 9C)
    const backups = listDatabaseBackups(this.backupDir, { includePartial: false });
    if (backups.length === 0) {
      map.set('backup_recovery_posture', {
        evidenceId: 'op_backup_none',
        result: 'insufficient_evidence',
        severity: 'medium',
        collectedAt: evaluatedAt,
        summary: 'No verified local SQLite backups exist yet in the configured backup directory.',
      });
    } else {
      const latest = backups[0]!;
      const ageDays = computeAgeDays(latest.createdAt, Date.parse(evaluatedAt));
      const fresh = ageDays <= freshnessMaxDays;
      map.set('backup_recovery_posture', {
        evidenceId: `op_backup_${latest.backupId}`,
        result: fresh ? 'pass' : 'fail',
        severity: fresh ? null : 'high',
        collectedAt: latest.createdAt,
        summary: fresh
          ? `Latest verified local backup ${latest.backupId} created ${latest.createdAt} (${backups.length} backup(s) retained).`
          : `Latest local backup ${latest.backupId} is ${ageDays} days old, exceeding the ${freshnessMaxDays}-day freshness target.`,
      });
    }

    // 4. Off-Site Backup Replication & Remote Verification (Stage 9B)
    if (this.backupReplicationManager) {
      const cfg = this.backupReplicationManager.getRemoteStorageConfig();
      const history = this.backupReplicationManager.getReplicationHistory(10);
      if (!cfg.enabled) {
        map.set('remote_backup_replication', {
          evidenceId: 'op_remote_replication_disabled',
          result: 'insufficient_evidence',
          severity: 'medium',
          collectedAt: evaluatedAt,
          summary:
            'Off-site backup replication is currently disabled; configure Stage 9B remote target for off-site resilience evidence.',
        });
      } else if (history.length === 0) {
        map.set('remote_backup_replication', {
          evidenceId: 'op_remote_replication_no_runs',
          result: 'insufficient_evidence',
          severity: 'medium',
          collectedAt: evaluatedAt,
          summary: 'Off-site replication is enabled, but no replication records exist yet.',
        });
      } else {
        const latest = history[0]!;
        const verified =
          latest.status === 'verified' || Boolean(latest.verifiedAt);
        map.set('remote_backup_replication', {
          evidenceId: `op_remote_rep_${latest.replicationId}`,
          result: verified ? 'pass' : 'fail',
          severity: verified ? null : 'high',
          collectedAt: latest.completedAt ?? latest.startedAt,
          summary: verified
            ? `Off-site backup ${latest.backupId} replicated and independently verified (${cfg.providerType}).`
            : `Latest off-site replication (${latest.replicationId}) ended with status "${latest.status}".`,
        });
      }
    }

    // 5. Operational Health & Alerting Telemetry (Stage 9C)
    if (this.getUnifiedHealth) {
      const health = this.getUnifiedHealth();
      map.set('operational_monitoring_health', {
        evidenceId: `op_health_${health.evaluatedAt}`,
        result:
          health.overallState === 'healthy'
            ? 'pass'
            : health.overallState === 'degraded'
              ? 'warning'
              : 'fail',
        severity:
          health.overallState === 'unhealthy'
            ? 'high'
            : health.overallState === 'degraded'
              ? 'medium'
              : null,
        collectedAt: health.evaluatedAt,
        summary: `Unified operational health status is "${health.overallState}" (${health.components.length} monitored subsystems).`,
      });
    }

    return map;
  }

  private resolveWebScannerEvidence(
    mapping: ReturnType<typeof getMappingsForControl>[number],
    assessments: readonly CompletedAssessmentRow[],
    findingsByAssessment: Map<string, AssessmentFindingRow[]>,
    nowMs: number,
    freshnessMaxDays: number
  ): EvaluatedEvidenceItem | null {
    for (const assessment of assessments) {
      const executed = safeJsonParse<string[]>(assessment.scanners_executed_json, []);
      const failed = safeJsonParse<Array<string | { scanner?: string; name?: string }>>(
        assessment.scanners_failed_json,
        []
      );
      const failedNames = failed.map((f) =>
        typeof f === 'string' ? f : String(f.scanner ?? f.name ?? '')
      );
      const findings = (findingsByAssessment.get(assessment.id) ?? []).filter(
        (f) => f.scanner_name === mapping.sourceId
      );

      const wasExecuted = executed.includes(mapping.sourceId);
      const wasFailed = failedNames.includes(mapping.sourceId);

      if (!wasExecuted && !wasFailed && findings.length === 0) {
        continue;
      }

      const collectedAt = assessment.completed_at ?? assessment.created_at;
      const ageDays = computeAgeDays(collectedAt, nowMs);
      const freshness: 'fresh' | 'stale' = ageDays > freshnessMaxDays ? 'stale' : 'fresh';
      const reliabilityTier =
        mapping.relationship === 'direct' ? 'verified_technical' : 'inferred_partial';

      if (wasFailed) {
        return {
          evidenceId: `${assessment.id}:${mapping.sourceId}:error`,
          mappingId: mapping.mappingId,
          sourceType: 'web_scanner',
          sourceId: mapping.sourceId,
          sourceLabel: mapping.sourceLabel,
          relationship: mapping.relationship,
          evidenceKind: 'automated',
          reliabilityTier,
          assessmentId: assessment.id,
          findingId: null,
          targetUrl: assessment.target_url,
          result: 'insufficient_evidence',
          severity: null,
          collectedAt,
          freshness,
          ageDays,
          summary: `Scanner "${mapping.sourceId}" encountered an execution error during assessment ${assessment.id}.`,
        };
      }

      const failingFindings = findings.filter(
        (f) =>
          f.result_status === 'fail' ||
          f.status === 'vulnerable' ||
          f.status === 'potential'
      );

      if (failingFindings.length > 0) {
        const severityOrder: Record<string, number> = {
          critical: 5,
          high: 4,
          medium: 3,
          low: 2,
          info: 1,
        };
        const worst = [...failingFindings].sort(
          (a, b) =>
            (severityOrder[b.severity.toLowerCase()] ?? 0) -
            (severityOrder[a.severity.toLowerCase()] ?? 0)
        )[0]!;

        return {
          evidenceId: `${assessment.id}:${worst.finding_id}`,
          mappingId: mapping.mappingId,
          sourceType: 'web_scanner',
          sourceId: mapping.sourceId,
          sourceLabel: mapping.sourceLabel,
          relationship: mapping.relationship,
          evidenceKind: 'automated',
          reliabilityTier,
          assessmentId: assessment.id,
          findingId: worst.finding_id,
          targetUrl: assessment.target_url,
          result: 'fail',
          severity: worst.severity.toLowerCase(),
          collectedAt,
          freshness,
          ageDays,
          summary: `${failingFindings.length} failing finding(s) from "${mapping.sourceId}" on ${assessment.target_url} (top: ${worst.title}).`,
        };
      }

      return {
        evidenceId: `${assessment.id}:${mapping.sourceId}:pass`,
        mappingId: mapping.mappingId,
        sourceType: 'web_scanner',
        sourceId: mapping.sourceId,
        sourceLabel: mapping.sourceLabel,
        relationship: mapping.relationship,
        evidenceKind: 'automated',
        reliabilityTier,
        assessmentId: assessment.id,
        findingId: null,
        targetUrl: assessment.target_url,
        result: 'pass',
        severity: null,
        collectedAt,
        freshness,
        ageDays,
        summary: `Scanner "${mapping.sourceId}" completed on ${assessment.target_url} with zero failing findings.`,
      };
    }

    return null;
  }

  private resolveEnterpriseModuleEvidence(
    mapping: ReturnType<typeof getMappingsForControl>[number],
    assessments: readonly CompletedAssessmentRow[],
    findingsByAssessment: Map<string, AssessmentFindingRow[]>,
    simulationModules: Map<
      string,
      { runId: string; status: string; collectedAt: string; summary: string }
    >,
    nowMs: number,
    freshnessMaxDays: number
  ): EvaluatedEvidenceItem | null {
    // 1. Prefer live non-simulated assessment findings referencing this enterprise module ID
    for (const assessment of assessments) {
      const executed = safeJsonParse<string[]>(assessment.scanners_executed_json, []);
      const findings = (findingsByAssessment.get(assessment.id) ?? []).filter(
        (f) => f.scanner_name === mapping.sourceId || f.category === mapping.sourceId
      );
      if (!executed.includes(mapping.sourceId) && findings.length === 0) continue;

      const collectedAt = assessment.completed_at ?? assessment.created_at;
      const ageDays = computeAgeDays(collectedAt, nowMs);
      const freshness: 'fresh' | 'stale' = ageDays > freshnessMaxDays ? 'stale' : 'fresh';
      const failing = findings.filter(
        (f) =>
          f.result_status === 'fail' ||
          f.status === 'vulnerable' ||
          f.status === 'potential'
      );

      return {
        evidenceId: failing[0]
          ? `${assessment.id}:${failing[0].finding_id}`
          : `${assessment.id}:${mapping.sourceId}:pass`,
        mappingId: mapping.mappingId,
        sourceType: 'enterprise_module',
        sourceId: mapping.sourceId,
        sourceLabel: mapping.sourceLabel,
        relationship: mapping.relationship,
        evidenceKind: 'automated',
        reliabilityTier:
          mapping.relationship === 'direct' ? 'verified_technical' : 'inferred_partial',
        assessmentId: assessment.id,
        findingId: failing[0]?.finding_id ?? null,
        targetUrl: assessment.target_url,
        result: failing.length > 0 ? 'fail' : 'pass',
        severity: failing[0]?.severity.toLowerCase() ?? null,
        collectedAt,
        freshness,
        ageDays,
        summary:
          failing.length > 0
            ? `Enterprise module "${mapping.sourceId}" recorded ${failing.length} failing finding(s).`
            : `Enterprise module "${mapping.sourceId}" passed with zero failing findings.`,
      };
    }

    // 2. Optional simulation evidence (strictly non-authoritative, NEVER yields compliant)
    const sim = simulationModules.get(mapping.sourceId);
    if (sim) {
      const ageDays = computeAgeDays(sim.collectedAt, nowMs);
      const isFail = sim.status.toLowerCase() === 'fail' || sim.status.toLowerCase() === 'failed';
      return {
        evidenceId: `sim:${sim.runId}:${mapping.sourceId}`,
        mappingId: mapping.mappingId,
        sourceType: 'enterprise_module',
        sourceId: mapping.sourceId,
        sourceLabel: mapping.sourceLabel,
        relationship: mapping.relationship,
        evidenceKind: 'automated',
        reliabilityTier: 'simulated_non_authoritative',
        assessmentId: null,
        findingId: null,
        targetUrl: null,
        result: isFail ? 'fail' : 'insufficient_evidence',
        severity: isFail ? 'medium' : null,
        collectedAt: sim.collectedAt,
        freshness: ageDays > freshnessMaxDays ? 'stale' : 'fresh',
        ageDays,
        summary: sim.summary,
      };
    }

    return null;
  }

  private determineControlOutcome(
    control: ReturnType<typeof getControlsByFramework>[number],
    mappings: ReturnType<typeof getMappingsForControl>,
    evidenceItems: readonly EvaluatedEvidenceItem[],
    activeExceptions: readonly RiskAcceptanceRecord[],
    expiredExceptions: readonly RiskAcceptanceRecord[],
    freshnessMaxDays: number
  ): { outcome: ControlOutcome; rationale: string } {
    const exceptionNote =
      activeExceptions.length > 0
        ? ` Active risk acceptance(s) on record (${activeExceptions.map((e) => `${e.id} exp ${e.expiresAt.slice(0, 10)}`).join(', ')}) — tracked transparently without overriding compliance status.`
        : expiredExceptions.length > 0
          ? ` Prior risk acceptance(s) expired (${expiredExceptions.map((e) => e.id).join(', ')}); control is unresolved until remediated or re-approved.`
          : '';

    if (evidenceItems.length === 0) {
      return {
        outcome: 'not_assessed',
        rationale:
          control.automationSupport === 'manual_only'
            ? `Manual-only control has no recorded attestation yet.${exceptionNote}`
            : `No assessment, operational, or manual evidence has been collected for this control yet.${exceptionNote}`,
      };
    }

    const authoritativeItems = evidenceItems.filter(
      (e) => e.reliabilityTier !== 'simulated_non_authoritative'
    );
    const simulatedOnly = authoritativeItems.length === 0;
    if (simulatedOnly) {
      return {
        outcome: 'insufficient_evidence',
        rationale: `Only simulated non-authoritative evidence exists; simulation outputs never establish compliance.${exceptionNote}`,
      };
    }

    const freshAuthoritative = authoritativeItems.filter((e) => e.freshness === 'fresh');
    if (freshAuthoritative.length === 0) {
      return {
        outcome: 'insufficient_evidence',
        rationale: `All ${authoritativeItems.length} collected evidence item(s) are stale (older than ${freshnessMaxDays} days or expired). Re-assess to establish current compliance.${exceptionNote}`,
      };
    }

    const freshFails = freshAuthoritative.filter((e) => e.result === 'fail');
    const freshManualNA = freshAuthoritative.find(
      (e) => e.evidenceKind === 'manual' && e.result === 'not_applicable'
    );

    if (freshManualNA && freshFails.length === 0) {
      return {
        outcome: 'not_applicable',
        rationale: `Marked Not Applicable via fresh manual governance attestation (${freshManualNA.evidenceId}).${exceptionNote}`,
      };
    }

    if (freshFails.length > 0) {
      return {
        outcome: 'non_compliant',
        rationale: `${freshFails.length} fresh failing evidence item(s) detected (${freshFails.map((f) => f.sourceId).join(', ')}).${exceptionNote}`,
      };
    }

    const freshPasses = freshAuthoritative.filter((e) => e.result === 'pass');
    const freshWarnings = freshAuthoritative.filter((e) => e.result === 'warning');
    const freshManualPass = freshPasses.some((e) => e.evidenceKind === 'manual');
    const freshDirectAutoPass = freshPasses.filter(
      (e) => e.evidenceKind === 'automated' && e.relationship === 'direct'
    );

    if (freshPasses.length === 0) {
      return {
        outcome: 'insufficient_evidence',
        rationale: `Collected evidence is inconclusive or reported warnings without verified passing controls.${exceptionNote}`,
      };
    }

    if (control.automationSupport === 'manual_only') {
      if (freshManualPass) {
        return {
          outcome: 'compliant',
          rationale: `Verified via fresh manual governance attestation.${exceptionNote}`,
        };
      }
      return {
        outcome: 'insufficient_evidence',
        rationale: `Manual-only control requires a fresh verified manual attestation.${exceptionNote}`,
      };
    }

    if (
      control.automationSupport === 'partial_automated_manual_required' ||
      control.requiresManualReview
    ) {
      const hasAutoDirectMapping = mappings.some(
        (m) => m.evidenceKind === 'automated' && m.relationship === 'direct'
      );
      if (freshManualPass && (!hasAutoDirectMapping || freshDirectAutoPass.length > 0) && freshWarnings.length === 0) {
        return {
          outcome: 'compliant',
          rationale: `Both required technical evidence and fresh manual governance attestation passed.${exceptionNote}`,
        };
      }
      return {
        outcome: 'partially_compliant',
        rationale: freshManualPass
          ? `Fresh manual attestation passed, but mapped automated technical checks are incomplete or degraded.${exceptionNote}`
          : `Automated technical checks passed (${freshPasses.length}), but mandatory manual governance attestation is still required for full compliance.${exceptionNote}`,
      };
    }

    // Full-automated control: verify whether all direct automated mappings passed
    const directAutoMappings = mappings.filter(
      (m) => m.evidenceKind === 'automated' && m.relationship === 'direct'
    );
    const directPassedIds = new Set(freshDirectAutoPass.map((e) => e.sourceId));
    const allDirectPassed =
      directAutoMappings.length > 0 &&
      directAutoMappings.every((m) => directPassedIds.has(m.sourceId));

    if (allDirectPassed && freshWarnings.length === 0) {
      return {
        outcome: 'compliant',
        rationale: `All ${directAutoMappings.length} direct automated technical evidence source(s) passed within the ${freshnessMaxDays}-day freshness window.${exceptionNote}`,
      };
    }

    return {
      outcome: 'partially_compliant',
      rationale: `${freshPasses.length} automated evidence source(s) passed, but ${Math.max(0, directAutoMappings.length - directPassedIds.size)} direct mapped source(s) remain uncollected or warning.${exceptionNote}`,
    };
  }

  private buildSummary(
    framework: NonNullable<ReturnType<typeof getFrameworkById>>,
    controls: readonly ControlEvaluationResult[]
  ): ComplianceEvaluationSummary {
    const countsByOutcome: Record<ControlOutcome, number> = {
      compliant: 0,
      partially_compliant: 0,
      non_compliant: 0,
      not_assessed: 0,
      not_applicable: 0,
      insufficient_evidence: 0,
    };

    let verifiedTechnicalItems = 0;
    let manualAssessmentItems = 0;
    let inferredPartialItems = 0;
    let simulatedNonAuthoritativeItems = 0;
    let controlsWithMissingEvidence = 0;
    let unsupportedManualOnlyControls = 0;
    let controlsWithActiveRiskAcceptance = 0;
    let controlsWithExpiredRiskAcceptance = 0;
    let controlsWithStaleEvidence = 0;

    for (const c of controls) {
      countsByOutcome[c.outcome] += 1;
      if (c.missingEvidence.length > 0) controlsWithMissingEvidence += 1;
      if (c.automationSupport === 'manual_only') unsupportedManualOnlyControls += 1;
      if (c.hasActiveRiskAcceptance) controlsWithActiveRiskAcceptance += 1;
      if (c.hasExpiredRiskAcceptance) controlsWithExpiredRiskAcceptance += 1;
      if (c.staleEvidenceCount > 0) controlsWithStaleEvidence += 1;

      for (const item of c.evidenceItems) {
        if (item.reliabilityTier === 'verified_technical') verifiedTechnicalItems += 1;
        else if (item.reliabilityTier === 'manual_assessment') manualAssessmentItems += 1;
        else if (item.reliabilityTier === 'inferred_partial') inferredPartialItems += 1;
        else if (item.reliabilityTier === 'simulated_non_authoritative') {
          simulatedNonAuthoritativeItems += 1;
        }
      }
    }

    const totalControls = controls.length;
    const applicableControls = Math.max(0, totalControls - countsByOutcome.not_applicable);
    const assessedControls =
      countsByOutcome.compliant +
      countsByOutcome.partially_compliant +
      countsByOutcome.non_compliant;
    const unassessedControls =
      countsByOutcome.not_assessed + countsByOutcome.insufficient_evidence;

    const evidenceCoveragePercent =
      applicableControls > 0
        ? Math.round((assessedControls / applicableControls) * 1000) / 10
        : 0;
    const strictCompliancePercent =
      applicableControls > 0
        ? Math.round((countsByOutcome.compliant / applicableControls) * 1000) / 10
        : 0;

    return {
      frameworkId: framework.id,
      frameworkName: framework.name,
      frameworkVersion: framework.version,
      totalControls,
      applicableControls,
      assessedControls,
      unassessedControls,
      countsByOutcome,
      evidenceCoveragePercent,
      evidenceCoverageFormula:
        '(compliant + partially_compliant + non_compliant) / (total_controls - not_applicable) * 100',
      strictCompliancePercent,
      strictComplianceFormula:
        'compliant / (total_controls - not_applicable) * 100 (partial, insufficient, unassessed, and risk-accepted failed controls score 0%)',
      evidenceDistinction: {
        verifiedTechnicalItems,
        manualAssessmentItems,
        inferredPartialItems,
        simulatedNonAuthoritativeItems,
        controlsWithMissingEvidence,
        unsupportedManualOnlyControls,
        controlsWithActiveRiskAcceptance,
        controlsWithExpiredRiskAcceptance,
        controlsWithStaleEvidence,
      },
      methodologyNote: EVALUATION_METHODOLOGY_NOTE,
      nonCertificationDisclaimer: NON_CERTIFICATION_DISCLAIMER,
    };
  }
}
