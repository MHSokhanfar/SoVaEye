/**
 * Stage 9J — Parameterized SQLite Repository for Self-Health Check Runs,
 * Check Results, Diagnostic Findings Lifecycle, Schedule/Thresholds Config,
 * and Guided Remediation Execution History.
 */

import type { OperationalDatabase } from '../database';
import {
  DEFAULT_HEALTH_CHECK_THRESHOLDS,
  type CheckResultSeverity,
  type DiagnosticFindingStatus,
  type DiagnosticRemediationStatus,
  type DiagnosticSeverity,
  type HealthCheckCategory,
  type HealthCheckRunDetail,
  type HealthCheckRunRecord,
  type HealthCheckScheduleConfig,
  type HealthCheckThresholds,
  type HealthDiagnosticFinding,
  type HealthRunStatus,
  type HealthRunSummaryCounts,
  type HealthRunTriggerType,
  type NormalizedHealthCheckResult,
  type RemediationExecutionRecord,
  type RemediationExecutionStatus,
  type RemediationGuidance,
  type SelfHealthState,
} from './types';

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw || typeof raw !== 'string') return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

const EMPTY_COUNTS: HealthRunSummaryCounts = {
  total: 0,
  healthy: 0,
  degraded: 0,
  unhealthy: 0,
  unknown: 0,
  disabled: 0,
  not_applicable: 0,
  timed_out: 0,
};

export class SelfHealthRepository {
  private readonly db: OperationalDatabase;

  constructor(db: OperationalDatabase) {
    this.db = db;
  }

  // =========================================================================
  // Health Check Runs & Results
  // =========================================================================

  insertRunStarted(run: {
    readonly id: string;
    readonly triggerType: HealthRunTriggerType;
    readonly triggeredBy: string;
    readonly categories: readonly HealthCheckCategory[];
    readonly startedAt: string;
    readonly correlationId: string;
  }): void {
    const conn = this.db.getConnection();
    conn
      .prepare(
        `INSERT INTO health_check_runs (
           id, trigger_type, triggered_by, categories_json, status, overall_state,
           started_at, completed_at, duration_ms, summary_counts_json,
           regression_count, recovery_count, correlation_id, error_summary
         ) VALUES (?, ?, ?, ?, 'running', 'unknown', ?, NULL, NULL, ?, 0, 0, ?, NULL)`
      )
      .run(
        run.id,
        run.triggerType,
        run.triggeredBy,
        JSON.stringify(run.categories),
        run.startedAt,
        JSON.stringify(EMPTY_COUNTS),
        run.correlationId
      );
  }

  completeRunWithResults(input: {
    readonly runId: string;
    readonly status: HealthRunStatus;
    readonly overallState: SelfHealthState;
    readonly completedAt: string;
    readonly durationMs: number;
    readonly summaryCounts: HealthRunSummaryCounts;
    readonly regressionCount: number;
    readonly recoveryCount: number;
    readonly errorSummary: string | null;
    readonly results: readonly NormalizedHealthCheckResult[];
  }): void {
    this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      conn
        .prepare(
          `UPDATE health_check_runs
           SET status = ?,
               overall_state = ?,
               completed_at = ?,
               duration_ms = ?,
               summary_counts_json = ?,
               regression_count = ?,
               recovery_count = ?,
               error_summary = ?
           WHERE id = ?`
        )
        .run(
          input.status,
          input.overallState,
          input.completedAt,
          input.durationMs,
          JSON.stringify(input.summaryCounts),
          input.regressionCount,
          input.recoveryCount,
          input.errorSummary,
          input.runId
        );

      const insertRes = conn.prepare(
        `INSERT INTO health_check_results (
           id, run_id, check_id, component, category, state, severity, read_only,
           duration_ms, executed_at, summary, evidence_json, measured_values_json,
           likely_cause, cause_is_hypothesis, operational_impact, remediation_json, error_summary
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );

      for (const r of input.results) {
        insertRes.run(
          r.id,
          r.runId,
          r.checkId,
          r.component,
          r.category,
          r.state,
          r.severity,
          r.readOnly ? 1 : 0,
          r.durationMs,
          r.executedAt,
          r.summary,
          JSON.stringify(r.evidence),
          JSON.stringify(r.measuredValues),
          r.likelyCause,
          r.causeIsHypothesis ? 1 : 0,
          r.operationalImpact,
          JSON.stringify(r.remediation ?? {}),
          r.errorSummary
        );
      }
    });
  }

  private mapRunRow(row: Record<string, unknown>): HealthCheckRunRecord {
    return {
      id: String(row.id),
      triggerType: row.trigger_type as HealthRunTriggerType,
      triggeredBy: String(row.triggered_by),
      categories: safeJsonParse<HealthCheckCategory[]>(row.categories_json as string, []),
      status: row.status as HealthRunStatus,
      overallState: row.overall_state as SelfHealthState,
      startedAt: String(row.started_at),
      completedAt: row.completed_at ? String(row.completed_at) : null,
      durationMs: row.duration_ms !== null && row.duration_ms !== undefined ? Number(row.duration_ms) : null,
      summaryCounts: {
        ...EMPTY_COUNTS,
        ...safeJsonParse<Partial<HealthRunSummaryCounts>>(row.summary_counts_json as string, {}),
      },
      regressionCount: Number(row.regression_count ?? 0),
      recoveryCount: Number(row.recovery_count ?? 0),
      correlationId: String(row.correlation_id),
      errorSummary: row.error_summary ? String(row.error_summary) : null,
    };
  }

  private mapResultRow(row: Record<string, unknown>): NormalizedHealthCheckResult {
    const rawRem = safeJsonParse<Record<string, unknown>>(row.remediation_json as string, {});
    const remediation: RemediationGuidance | null =
      rawRem && typeof rawRem.title === 'string'
        ? (rawRem as unknown as RemediationGuidance)
        : null;
    return {
      id: String(row.id),
      runId: String(row.run_id),
      checkId: String(row.check_id),
      component: String(row.component),
      category: row.category as HealthCheckCategory,
      state: row.state as SelfHealthState,
      severity: row.severity as CheckResultSeverity,
      readOnly: Number(row.read_only ?? 1) === 1,
      durationMs: Number(row.duration_ms ?? 0),
      executedAt: String(row.executed_at),
      summary: String(row.summary),
      evidence: safeJsonParse<Record<string, unknown>>(row.evidence_json as string, {}),
      measuredValues: safeJsonParse<Record<string, string | number | boolean | null>>(
        row.measured_values_json as string,
        {}
      ),
      likelyCause: row.likely_cause ? String(row.likely_cause) : null,
      causeIsHypothesis: Number(row.cause_is_hypothesis ?? 0) === 1,
      operationalImpact: row.operational_impact ? String(row.operational_impact) : null,
      remediation,
      errorSummary: row.error_summary ? String(row.error_summary) : null,
    };
  }

  getRunById(runId: string): HealthCheckRunDetail | null {
    const conn = this.db.getConnection();
    const row = conn
      .prepare('SELECT * FROM health_check_runs WHERE id = ?')
      .get(runId) as Record<string, unknown> | undefined;
    if (!row) return null;
    const resultsRows = conn
      .prepare(
        'SELECT * FROM health_check_results WHERE run_id = ? ORDER BY category ASC, check_id ASC'
      )
      .all(runId) as Record<string, unknown>[];
    return {
      ...this.mapRunRow(row),
      results: resultsRows.map((r) => this.mapResultRow(r)),
    };
  }

  getLatestCompletedRun(excludeRunId?: string): HealthCheckRunDetail | null {
    const conn = this.db.getConnection();
    const row = excludeRunId
      ? (conn
          .prepare(
            `SELECT * FROM health_check_runs
             WHERE status = 'completed' AND id != ?
             ORDER BY started_at DESC, rowid DESC LIMIT 1`
          )
          .get(excludeRunId) as Record<string, unknown> | undefined)
      : (conn
          .prepare(
            `SELECT * FROM health_check_runs
             WHERE status = 'completed'
             ORDER BY started_at DESC, rowid DESC LIMIT 1`
          )
          .get() as Record<string, unknown> | undefined);
    if (!row) return null;
    return this.getRunById(String(row.id));
  }

  listRuns(filters?: {
    readonly triggerType?: HealthRunTriggerType;
    readonly status?: HealthRunStatus;
    readonly overallState?: SelfHealthState;
    readonly limit?: number;
    readonly offset?: number;
  }): { readonly total: number; readonly items: HealthCheckRunRecord[] } {
    const conn = this.db.getConnection();
    const clauses: string[] = [];
    const params: (string | number)[] = [];

    if (filters?.triggerType) {
      clauses.push('trigger_type = ?');
      params.push(filters.triggerType);
    }
    if (filters?.status) {
      clauses.push('status = ?');
      params.push(filters.status);
    }
    if (filters?.overallState) {
      clauses.push('overall_state = ?');
      params.push(filters.overallState);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.max(1, Math.min(100, filters?.limit ?? 20));
    const offset = Math.max(0, filters?.offset ?? 0);

    const totalRow = conn
      .prepare(`SELECT COUNT(*) AS cnt FROM health_check_runs ${where}`)
      .get(...params) as { cnt?: number } | undefined;
    const rows = conn
      .prepare(
        `SELECT * FROM health_check_runs ${where}
         ORDER BY started_at DESC, rowid DESC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset) as Record<string, unknown>[];

    return {
      total: Number(totalRow?.cnt ?? 0),
      items: rows.map((r) => this.mapRunRow(r)),
    };
  }

  // =========================================================================
  // Diagnostic Findings Lifecycle
  // =========================================================================

  private mapFindingRow(row: Record<string, unknown>): HealthDiagnosticFinding {
    return {
      id: String(row.id),
      findingKey: String(row.finding_key),
      checkId: String(row.check_id),
      component: String(row.component),
      category: row.category as HealthCheckCategory,
      currentState: row.current_state as SelfHealthState,
      severity: row.severity as DiagnosticSeverity,
      status: row.status as DiagnosticFindingStatus,
      firstDetectedAt: String(row.first_detected_at),
      lastDetectedAt: String(row.last_detected_at),
      recoveredAt: row.recovered_at ? String(row.recovered_at) : null,
      occurrenceCount: Number(row.occurrence_count ?? 1),
      lastRunId: String(row.last_run_id),
      evidenceSummary: String(row.evidence_summary),
      measuredValues: safeJsonParse<Record<string, string | number | boolean | null>>(
        row.measured_values_json as string,
        {}
      ),
      likelyCause: String(row.likely_cause),
      causeIsHypothesis: Number(row.cause_is_hypothesis ?? 1) === 1,
      operationalImpact: String(row.operational_impact),
      recommendedRemediation: safeJsonParse<RemediationGuidance>(
        row.recommended_remediation_json as string,
        {
          mode: 'advisory_manual',
          actionId: null,
          title: 'Inspect Diagnostics',
          summary: 'Review component telemetry and operational logs.',
          steps: [],
          requiredPermissions: ['health.diagnostics.view'],
          expectedImpact: 'Read-only investigation.',
          prerequisites: [],
          riskLevel: 'low',
          reversibility: 'Read-only.',
          verificationMethod: 'Re-run health check.',
        }
      ),
      remediationStatus: row.remediation_status as DiagnosticRemediationStatus,
      relatedRunIds: safeJsonParse<string[]>(row.related_run_ids_json as string, []),
      updatedAt: String(row.updated_at),
    };
  }

  getFindingByKey(findingKey: string): HealthDiagnosticFinding | null {
    const conn = this.db.getConnection();
    const row = conn
      .prepare('SELECT * FROM health_diagnostic_findings WHERE finding_key = ?')
      .get(findingKey) as Record<string, unknown> | undefined;
    return row ? this.mapFindingRow(row) : null;
  }

  getFindingById(findingId: string): HealthDiagnosticFinding | null {
    const conn = this.db.getConnection();
    const row = conn
      .prepare('SELECT * FROM health_diagnostic_findings WHERE id = ?')
      .get(findingId) as Record<string, unknown> | undefined;
    return row ? this.mapFindingRow(row) : null;
  }

  upsertOpenFinding(input: {
    readonly id: string;
    readonly findingKey: string;
    readonly checkId: string;
    readonly component: string;
    readonly category: HealthCheckCategory;
    readonly currentState: SelfHealthState;
    readonly severity: DiagnosticSeverity;
    readonly detectedAt: string;
    readonly runId: string;
    readonly evidenceSummary: string;
    readonly measuredValues: Record<string, string | number | boolean | null>;
    readonly likelyCause: string;
    readonly causeIsHypothesis: boolean;
    readonly operationalImpact: string;
    readonly recommendedRemediation: RemediationGuidance;
    readonly remediationStatus: DiagnosticRemediationStatus;
  }): { readonly finding: HealthDiagnosticFinding; readonly isNewOrReopened: boolean } {
    const existing = this.getFindingByKey(input.findingKey);
    const conn = this.db.getConnection();

    if (!existing) {
      conn
        .prepare(
          `INSERT INTO health_diagnostic_findings (
             id, finding_key, check_id, component, category, current_state, severity,
             status, first_detected_at, last_detected_at, recovered_at, occurrence_count,
             last_run_id, evidence_summary, measured_values_json, likely_cause,
             cause_is_hypothesis, operational_impact, recommended_remediation_json,
             remediation_status, related_run_ids_json, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, NULL, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          input.id,
          input.findingKey,
          input.checkId,
          input.component,
          input.category,
          input.currentState,
          input.severity,
          input.detectedAt,
          input.detectedAt,
          input.runId,
          input.evidenceSummary,
          JSON.stringify(input.measuredValues),
          input.likelyCause,
          input.causeIsHypothesis ? 1 : 0,
          input.operationalImpact,
          JSON.stringify(input.recommendedRemediation),
          input.remediationStatus,
          JSON.stringify([input.runId]),
          input.detectedAt
        );
      return { finding: this.getFindingByKey(input.findingKey)!, isNewOrReopened: true };
    }

    const wasClosed = existing.status !== 'open';
    const related = [input.runId, ...existing.relatedRunIds.filter((id) => id !== input.runId)].slice(
      0,
      20
    );
    conn
      .prepare(
        `UPDATE health_diagnostic_findings
         SET current_state = ?,
             severity = ?,
             status = 'open',
             last_detected_at = ?,
             recovered_at = NULL,
             occurrence_count = ?,
             last_run_id = ?,
             evidence_summary = ?,
             measured_values_json = ?,
             likely_cause = ?,
             cause_is_hypothesis = ?,
             operational_impact = ?,
             recommended_remediation_json = ?,
             remediation_status = ?,
             related_run_ids_json = ?,
             updated_at = ?
         WHERE finding_key = ?`
      )
      .run(
        input.currentState,
        input.severity,
        input.detectedAt,
        existing.occurrenceCount + 1,
        input.runId,
        input.evidenceSummary,
        JSON.stringify(input.measuredValues),
        input.likelyCause,
        input.causeIsHypothesis ? 1 : 0,
        input.operationalImpact,
        JSON.stringify(input.recommendedRemediation),
        input.remediationStatus,
        JSON.stringify(related),
        input.detectedAt,
        input.findingKey
      );
    return { finding: this.getFindingByKey(input.findingKey)!, isNewOrReopened: wasClosed };
  }

  markFindingRecovered(
    findingKey: string,
    recoveredAt: string,
    runId: string,
    newState: SelfHealthState = 'healthy'
  ): HealthDiagnosticFinding | null {
    const existing = this.getFindingByKey(findingKey);
    if (!existing || existing.status !== 'open') return null;
    const related = [runId, ...existing.relatedRunIds.filter((id) => id !== runId)].slice(0, 20);
    const conn = this.db.getConnection();
    conn
      .prepare(
        `UPDATE health_diagnostic_findings
         SET status = 'recovered',
             current_state = ?,
             recovered_at = ?,
             last_run_id = ?,
             remediation_status = 'verified_recovered',
             related_run_ids_json = ?,
             updated_at = ?
         WHERE finding_key = ?`
      )
      .run(newState, recoveredAt, runId, JSON.stringify(related), recoveredAt, findingKey);
    return this.getFindingByKey(findingKey);
  }

  updateFindingRemediationStatus(
    findingId: string,
    remediationStatus: DiagnosticRemediationStatus,
    statusOverride?: DiagnosticFindingStatus,
    updatedAt = new Date().toISOString()
  ): void {
    const conn = this.db.getConnection();
    if (statusOverride) {
      conn
        .prepare(
          `UPDATE health_diagnostic_findings
           SET remediation_status = ?, status = ?, recovered_at = CASE WHEN ? IN ('recovered', 'remediated') THEN ? ELSE recovered_at END, updated_at = ?
           WHERE id = ?`
        )
        .run(remediationStatus, statusOverride, statusOverride, updatedAt, updatedAt, findingId);
    } else {
      conn
        .prepare(
          `UPDATE health_diagnostic_findings
           SET remediation_status = ?, updated_at = ?
           WHERE id = ?`
        )
        .run(remediationStatus, updatedAt, findingId);
    }
  }

  listFindings(filters?: {
    readonly status?: DiagnosticFindingStatus | 'all';
    readonly severity?: DiagnosticSeverity;
    readonly category?: HealthCheckCategory;
    readonly component?: string;
    readonly checkId?: string;
    readonly q?: string;
    readonly limit?: number;
    readonly offset?: number;
  }): { readonly total: number; readonly items: HealthDiagnosticFinding[] } {
    const conn = this.db.getConnection();
    const clauses: string[] = [];
    const params: (string | number)[] = [];

    if (filters?.status && filters.status !== 'all') {
      clauses.push('status = ?');
      params.push(filters.status);
    }
    if (filters?.severity) {
      clauses.push('severity = ?');
      params.push(filters.severity);
    }
    if (filters?.category) {
      clauses.push('category = ?');
      params.push(filters.category);
    }
    if (filters?.component) {
      clauses.push('component = ?');
      params.push(filters.component);
    }
    if (filters?.checkId) {
      clauses.push('check_id = ?');
      params.push(filters.checkId);
    }
    if (filters?.q && filters.q.trim()) {
      const pattern = `%${filters.q.trim().toLowerCase()}%`;
      clauses.push(
        '(LOWER(check_id) LIKE ? OR LOWER(component) LIKE ? OR LOWER(evidence_summary) LIKE ? OR LOWER(likely_cause) LIKE ?)'
      );
      params.push(pattern, pattern, pattern, pattern);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.max(1, Math.min(100, filters?.limit ?? 50));
    const offset = Math.max(0, filters?.offset ?? 0);

    const totalRow = conn
      .prepare(`SELECT COUNT(*) AS cnt FROM health_diagnostic_findings ${where}`)
      .get(...params) as { cnt?: number } | undefined;

    const rows = conn
      .prepare(
        `SELECT * FROM health_diagnostic_findings ${where}
         ORDER BY
           CASE status WHEN 'open' THEN 0 ELSE 1 END ASC,
           CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END ASC,
           last_detected_at DESC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset) as Record<string, unknown>[];

    return {
      total: Number(totalRow?.cnt ?? 0),
      items: rows.map((r) => this.mapFindingRow(r)),
    };
  }

  // =========================================================================
  // Schedule & Threshold Configuration
  // =========================================================================

  getConfig(): HealthCheckScheduleConfig {
    const conn = this.db.getConnection();
    const row = conn
      .prepare('SELECT * FROM health_check_config WHERE id = 1')
      .get() as Record<string, unknown> | undefined;

    if (!row) {
      return {
        scheduleEnabled: true,
        intervalMinutes: 15,
        categories: [],
        defaultTimeoutMs: 4000,
        maxConcurrency: 4,
        thresholds: { ...DEFAULT_HEALTH_CHECK_THRESHOLDS },
        lastScheduledRunAt: null,
        nextScheduledRunAt: null,
        updatedAt: new Date().toISOString(),
        updatedBy: 'default',
      };
    }

    const storedThresholds = safeJsonParse<Partial<HealthCheckThresholds>>(
      row.thresholds_json as string,
      {}
    );
    return {
      scheduleEnabled: Number(row.schedule_enabled ?? 1) === 1,
      intervalMinutes: Number(row.interval_minutes ?? 15),
      categories: safeJsonParse<HealthCheckCategory[]>(row.categories_json as string, []),
      defaultTimeoutMs: Number(row.default_timeout_ms ?? 4000),
      maxConcurrency: Number(row.max_concurrency ?? 4),
      thresholds: {
        ...DEFAULT_HEALTH_CHECK_THRESHOLDS,
        ...storedThresholds,
      },
      lastScheduledRunAt: row.last_scheduled_run_at ? String(row.last_scheduled_run_at) : null,
      nextScheduledRunAt: row.next_scheduled_run_at ? String(row.next_scheduled_run_at) : null,
      updatedAt: String(row.updated_at),
      updatedBy: String(row.updated_by),
    };
  }

  updateConfig(input: {
    readonly scheduleEnabled?: boolean;
    readonly intervalMinutes?: number;
    readonly categories?: readonly HealthCheckCategory[];
    readonly defaultTimeoutMs?: number;
    readonly maxConcurrency?: number;
    readonly thresholds?: Partial<HealthCheckThresholds>;
    readonly lastScheduledRunAt?: string | null;
    readonly nextScheduledRunAt?: string | null;
    readonly updatedBy: string;
  }): HealthCheckScheduleConfig {
    const current = this.getConfig();
    const scheduleEnabled = input.scheduleEnabled ?? current.scheduleEnabled;
    const intervalMinutes = Math.max(
      5,
      Math.min(1440, Math.round(input.intervalMinutes ?? current.intervalMinutes))
    );
    const categories = input.categories ?? current.categories;
    const defaultTimeoutMs = Math.max(
      500,
      Math.min(30_000, Math.round(input.defaultTimeoutMs ?? current.defaultTimeoutMs))
    );
    const maxConcurrency = Math.max(
      1,
      Math.min(8, Math.round(input.maxConcurrency ?? current.maxConcurrency))
    );
    const thresholds: HealthCheckThresholds = {
      ...current.thresholds,
      ...(input.thresholds ?? {}),
    };
    const nowIso = new Date().toISOString();
    const lastScheduledRunAt =
      input.lastScheduledRunAt !== undefined
        ? input.lastScheduledRunAt
        : current.lastScheduledRunAt;
    const nextScheduledRunAt =
      input.nextScheduledRunAt !== undefined
        ? input.nextScheduledRunAt
        : scheduleEnabled
          ? new Date(Date.now() + intervalMinutes * 60_000).toISOString()
          : null;

    this.db
      .getConnection()
      .prepare(
        `UPDATE health_check_config
         SET schedule_enabled = ?,
             interval_minutes = ?,
             categories_json = ?,
             default_timeout_ms = ?,
             max_concurrency = ?,
             thresholds_json = ?,
             last_scheduled_run_at = ?,
             next_scheduled_run_at = ?,
             updated_at = ?,
             updated_by = ?
         WHERE id = 1`
      )
      .run(
        scheduleEnabled ? 1 : 0,
        intervalMinutes,
        JSON.stringify(categories),
        defaultTimeoutMs,
        maxConcurrency,
        JSON.stringify(thresholds),
        lastScheduledRunAt,
        nextScheduledRunAt,
        nowIso,
        input.updatedBy
      );

    return this.getConfig();
  }

  // =========================================================================
  // Remediation Execution Ledger
  // =========================================================================

  private mapRemediationRow(row: Record<string, unknown>): RemediationExecutionRecord {
    return {
      id: String(row.id),
      actionId: String(row.action_id),
      findingId: row.finding_id ? String(row.finding_id) : null,
      checkId: String(row.check_id),
      status: row.status as RemediationExecutionStatus,
      requestedBy: String(row.requested_by),
      approvedBy: String(row.approved_by),
      approvalNote: String(row.approval_note),
      preconditionResult: safeJsonParse(row.precondition_result_json as string, {
        passed: false,
        summary: '',
        details: {},
      }),
      executionResult: safeJsonParse(row.execution_result_json as string, {
        executed: false,
        summary: '',
        details: {},
      }),
      verificationResult: safeJsonParse(row.verification_result_json as string, {
        verified: false,
        checkStateAfter: null,
        summary: '',
        verifiedAt: null,
      }),
      rollbackGuidance: String(row.rollback_guidance),
      startedAt: String(row.started_at),
      completedAt: row.completed_at ? String(row.completed_at) : null,
      correlationId: String(row.correlation_id),
    };
  }

  insertRemediationExecution(record: RemediationExecutionRecord): void {
    this.db
      .getConnection()
      .prepare(
        `INSERT INTO health_remediation_executions (
           id, action_id, finding_id, check_id, status, requested_by, approved_by,
           approval_note, precondition_result_json, execution_result_json,
           verification_result_json, rollback_guidance, started_at, completed_at, correlation_id
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        record.id,
        record.actionId,
        record.findingId,
        record.checkId,
        record.status,
        record.requestedBy,
        record.approvedBy,
        record.approvalNote,
        JSON.stringify(record.preconditionResult),
        JSON.stringify(record.executionResult),
        JSON.stringify(record.verificationResult),
        record.rollbackGuidance,
        record.startedAt,
        record.completedAt,
        record.correlationId
      );
  }

  updateRemediationVerification(
    executionId: string,
    verificationResult: RemediationExecutionRecord['verificationResult']
  ): RemediationExecutionRecord | null {
    this.db
      .getConnection()
      .prepare(
        `UPDATE health_remediation_executions
         SET verification_result_json = ?
         WHERE id = ?`
      )
      .run(JSON.stringify(verificationResult), executionId);
    return this.getRemediationExecutionById(executionId);
  }

  getRemediationExecutionById(executionId: string): RemediationExecutionRecord | null {
    const row = this.db
      .getConnection()
      .prepare('SELECT * FROM health_remediation_executions WHERE id = ?')
      .get(executionId) as Record<string, unknown> | undefined;
    return row ? this.mapRemediationRow(row) : null;
  }

  listRemediationExecutions(options?: {
    readonly limit?: number;
    readonly offset?: number;
  }): { readonly total: number; readonly items: RemediationExecutionRecord[] } {
    const conn = this.db.getConnection();
    const limit = Math.max(1, Math.min(100, options?.limit ?? 30));
    const offset = Math.max(0, options?.offset ?? 0);
    const totalRow = conn
      .prepare('SELECT COUNT(*) AS cnt FROM health_remediation_executions')
      .get() as { cnt?: number } | undefined;
    const rows = conn
      .prepare(
        `SELECT * FROM health_remediation_executions
         ORDER BY started_at DESC, rowid DESC
         LIMIT ? OFFSET ?`
      )
      .all(limit, offset) as Record<string, unknown>[];
    return {
      total: Number(totalRow?.cnt ?? 0),
      items: rows.map((r) => this.mapRemediationRow(r)),
    };
  }
}
