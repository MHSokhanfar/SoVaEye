/**
 * Stage 9J — Authoritative Enterprise Self-Health Check, Diagnostics & Guided Remediation Service.
 *
 * Integrates seamlessly with:
 * - Stage 9C OperationalHealthService & OperationalAlertService (duplicate-free alert emission)
 * - Stage 9G InstallationConfigService (Readiness synthesis)
 * - Stage 9H ReliabilityService & CircuitBreakerRegistry (worker & DB reliability, safe reconciliation)
 * - Stage 9I PerformanceService (runtime capacity & latency metrics)
 * - Immutable hash-chained AuditLogService
 */

import crypto from 'node:crypto';
import type { AuditLogService } from '../auditLog';
import type { OperationalAlertService } from '../operationalAlerting';
import type { OperationalAlertRuleId, AlertSeverity } from '../observabilityTypes';
import { HealthCheckRegistry, computeOverallHealthState, computeSummaryCounts } from './healthCheckRegistry';
import { registerBuiltInHealthChecks, type BuiltInHealthCheckDeps } from './builtInChecks';
import { SelfHealthRepository } from './selfHealthRepository';
import {
  ALLOWLISTED_ACTION_MAP,
  ALLOWLISTED_REMEDIATION_ACTIONS,
  evaluateRemediationPreconditions,
  executeAllowlistedRemediationAction,
} from './remediationCatalog';
import { redactDiagnosticString, sanitizeDiagnosticObject } from './secretSanitizer';
import {
  ALL_HEALTH_CHECK_CATEGORIES,
  type AllowlistedRemediationActionDefinition,
  type DiagnosticSeverity,
  type HealthCheckCategory,
  type HealthCheckRunDetail,
  type HealthCheckRunRecord,
  type HealthCheckScheduleConfig,
  type HealthCheckThresholds,
  type HealthDiagnosticFinding,
  type HealthRunComparison,
  type HealthRunTriggerType,
  type HealthStateTransition,
  type NormalizedHealthCheckResult,
  type ReadinessSynthesis,
  type RegisteredHealthCheckMetadata,
  type RemediationExecutionRecord,
  type SelfHealthOverviewSnapshot,
  type SelfHealthState,
} from './types';

export interface SelfHealthServiceDeps extends BuiltInHealthCheckDeps {
  readonly operationalAlerting: OperationalAlertService;
  readonly nowProvider?: () => Date;
}

const STATE_RANK: Record<SelfHealthState, number> = {
  healthy: 0,
  not_applicable: 0,
  disabled: 0,
  unknown: 1,
  degraded: 2,
  timed_out: 3,
  unhealthy: 4,
};

function isActionableState(state: SelfHealthState): boolean {
  return state === 'degraded' || state === 'unhealthy' || state === 'timed_out' || state === 'unknown';
}

function toDiagnosticSeverity(
  state: SelfHealthState,
  rawSeverity: NormalizedHealthCheckResult['severity']
): DiagnosticSeverity {
  if (rawSeverity === 'Critical' || rawSeverity === 'High' || rawSeverity === 'Medium' || rawSeverity === 'Low') {
    return rawSeverity;
  }
  if (state === 'unhealthy') return 'High';
  if (state === 'degraded' || state === 'timed_out') return 'Medium';
  return 'Low';
}

function mapDiagnosticToAlertSeverity(severity: DiagnosticSeverity): AlertSeverity {
  if (severity === 'Critical') return 'critical';
  if (severity === 'High' || severity === 'Medium') return 'warning';
  return 'info';
}

export function compareHealthRunDetails(
  baseRun: HealthCheckRunDetail,
  targetRun: HealthCheckRunDetail
): HealthRunComparison {
  const baseByCheck = new Map(baseRun.results.map((r) => [r.checkId, r]));
  const transitions: HealthStateTransition[] = [];
  const regressions: HealthStateTransition[] = [];
  const recoveries: HealthStateTransition[] = [];
  const persistentIssues: HealthStateTransition[] = [];

  for (const current of targetRun.results) {
    const prev = baseByCheck.get(current.checkId) ?? null;
    const prevState = prev?.state ?? null;
    const prevRank = prevState ? STATE_RANK[prevState] : 0;
    const currRank = STATE_RANK[current.state];

    let transitionType: HealthStateTransition['transitionType'] = 'unchanged';
    if (prevState === null) {
      transitionType = isActionableState(current.state) ? 'regression' : 'changed';
    } else if (currRank > prevRank && isActionableState(current.state)) {
      transitionType = 'regression';
    } else if (currRank < prevRank && isActionableState(prevState) && !isActionableState(current.state)) {
      transitionType = 'recovery';
    } else if (isActionableState(current.state) && isActionableState(prevState)) {
      transitionType = 'persistent_issue';
    } else if (prevState !== current.state) {
      transitionType = 'changed';
    }

    const entry: HealthStateTransition = {
      checkId: current.checkId,
      component: current.component,
      category: current.category,
      previousState: prevState,
      currentState: current.state,
      transitionType,
      previousSeverity: prev?.severity ?? null,
      currentSeverity: current.severity,
      summary: current.summary,
    };

    transitions.push(entry);
    if (transitionType === 'regression') regressions.push(entry);
    else if (transitionType === 'recovery') recoveries.push(entry);
    else if (transitionType === 'persistent_issue') persistentIssues.push(entry);
  }

  const stripResults = (run: HealthCheckRunDetail): HealthCheckRunRecord => {
    const { results: _ignored, ...rec } = run;
    return rec;
  };

  return {
    baseRun: stripResults(baseRun),
    targetRun: stripResults(targetRun),
    regressions,
    recoveries,
    persistentIssues,
    transitions,
  };
}

export class HealthCheckConflictError extends Error {
  readonly code = 'HEALTH_RUN_IN_PROGRESS';
  readonly activeRunId: string;

  constructor(activeRunId: string) {
    super(`A self-health check run (${activeRunId}) is already in progress.`);
    this.name = 'HealthCheckConflictError';
    this.activeRunId = activeRunId;
  }
}

export class SelfHealthService {
  readonly registry: HealthCheckRegistry;
  readonly repository: SelfHealthRepository;
  private readonly deps: SelfHealthServiceDeps;
  private readonly auditLog: AuditLogService;
  private readonly nowProvider: () => Date;

  private activeRun: {
    readonly runId: string;
    readonly startedAt: string;
    readonly triggeredBy: string;
    readonly categories: readonly HealthCheckCategory[];
    readonly controller: AbortController;
  } | null = null;

  constructor(deps: SelfHealthServiceDeps) {
    this.deps = deps;
    this.auditLog = deps.auditLog;
    this.nowProvider = deps.nowProvider ?? (() => new Date());
    this.registry = new HealthCheckRegistry();
    this.repository = new SelfHealthRepository(deps.db);
    registerBuiltInHealthChecks(this.registry, deps);
  }

  getActiveRunStatus() {
    if (!this.activeRun) {
      return {
        running: false,
        runId: null,
        startedAt: null,
        triggeredBy: null,
        categories: [] as HealthCheckCategory[],
      };
    }
    return {
      running: true,
      runId: this.activeRun.runId,
      startedAt: this.activeRun.startedAt,
      triggeredBy: this.activeRun.triggeredBy,
      categories: [...this.activeRun.categories],
    };
  }

  cancelActiveRun(): boolean {
    if (!this.activeRun) return false;
    this.activeRun.controller.abort();
    return true;
  }

  listRegisteredChecks(categories?: readonly HealthCheckCategory[]): RegisteredHealthCheckMetadata[] {
    return this.registry.listMetadata(categories);
  }

  getScheduleAndConfig(): HealthCheckScheduleConfig {
    return this.repository.getConfig();
  }

  updateSchedule(input: {
    readonly scheduleEnabled?: boolean;
    readonly intervalMinutes?: number;
    readonly categories?: readonly HealthCheckCategory[];
    readonly actorId: string;
    readonly correlationId?: string;
  }): HealthCheckScheduleConfig {
    const correlationId = input.correlationId ?? crypto.randomUUID();
    const before = this.repository.getConfig();
    const updated = this.repository.updateConfig({
      scheduleEnabled: input.scheduleEnabled,
      intervalMinutes: input.intervalMinutes,
      categories: input.categories,
      updatedBy: input.actorId,
    });
    this.auditLog.record({
      actorId: input.actorId,
      action: 'health.schedule.updated',
      targetResource: 'sovaeye:health_check_schedule',
      outcome: 'success',
      correlationId,
      beforeState: {
        scheduleEnabled: before.scheduleEnabled,
        intervalMinutes: before.intervalMinutes,
        categories: before.categories,
      },
      afterState: {
        scheduleEnabled: updated.scheduleEnabled,
        intervalMinutes: updated.intervalMinutes,
        categories: updated.categories,
        nextScheduledRunAt: updated.nextScheduledRunAt,
      },
    });
    return updated;
  }

  updateConfig(input: {
    readonly defaultTimeoutMs?: number;
    readonly maxConcurrency?: number;
    readonly thresholds?: Partial<HealthCheckThresholds>;
    readonly actorId: string;
    readonly correlationId?: string;
  }): HealthCheckScheduleConfig {
    const correlationId = input.correlationId ?? crypto.randomUUID();
    const before = this.repository.getConfig();
    const updated = this.repository.updateConfig({
      defaultTimeoutMs: input.defaultTimeoutMs,
      maxConcurrency: input.maxConcurrency,
      thresholds: input.thresholds,
      updatedBy: input.actorId,
    });
    this.auditLog.record({
      actorId: input.actorId,
      action: 'health.config.updated',
      targetResource: 'sovaeye:health_check_config',
      outcome: 'success',
      correlationId,
      beforeState: {
        defaultTimeoutMs: before.defaultTimeoutMs,
        maxConcurrency: before.maxConcurrency,
        thresholds: before.thresholds,
      },
      afterState: {
        defaultTimeoutMs: updated.defaultTimeoutMs,
        maxConcurrency: updated.maxConcurrency,
        thresholds: updated.thresholds,
      },
    });
    return updated;
  }

  /**
   * Executes a full or category-scoped self-health check run with overlap protection,
   * persistence, regression/recovery detection, finding lifecycle updates, and
   * duplicate-free alert emission via Stage 9C OperationalAlertService.
   */
  async executeHealthCheckRun(options: {
    readonly triggerType: HealthRunTriggerType;
    readonly triggeredBy: string;
    readonly categories?: readonly HealthCheckCategory[];
    readonly checkIds?: readonly string[];
    readonly correlationId?: string;
    readonly signal?: AbortSignal;
  }): Promise<HealthCheckRunDetail> {
    if (this.activeRun) {
      throw new HealthCheckConflictError(this.activeRun.runId);
    }

    const now = this.nowProvider();
    const startMs = now.getTime();
    const startedAt = now.toISOString();
    const runId = `hrun_${startMs}_${crypto.randomBytes(4).toString('hex')}`;
    const correlationId = options.correlationId ?? `corr_${runId}`;
    const config = this.repository.getConfig();
    const categories =
      options.categories && options.categories.length > 0 ? [...options.categories] : [];
    const controller = new AbortController();

    if (options.signal) {
      if (options.signal.aborted) controller.abort();
      else options.signal.addEventListener('abort', () => controller.abort(), { once: true });
    }

    this.activeRun = {
      runId,
      startedAt,
      triggeredBy: options.triggeredBy,
      categories,
      controller,
    };

    const previousRun = this.repository.getLatestCompletedRun();
    this.repository.insertRunStarted({
      id: runId,
      triggerType: options.triggerType,
      triggeredBy: options.triggeredBy,
      categories,
      startedAt,
      correlationId,
    });

    try {
      const exec = await this.registry.executeChecks({
        runId,
        correlationId,
        categories: categories.length > 0 ? categories : undefined,
        checkIds: options.checkIds,
        maxConcurrency: config.maxConcurrency,
        defaultTimeoutMs: config.defaultTimeoutMs,
        thresholds: config.thresholds,
        now,
        parentSignal: controller.signal,
      });

      const completedAt = this.nowProvider().toISOString();
      const durationMs = Math.max(0, Date.now() - startMs);
      const runStatus = controller.signal.aborted ? 'cancelled' : 'completed';

      // Compare against previous completed run for regression/recovery counts
      let regressionCount = 0;
      let recoveryCount = 0;
      if (previousRun) {
        const provisionalTarget: HealthCheckRunDetail = {
          id: runId,
          triggerType: options.triggerType,
          triggeredBy: options.triggeredBy,
          categories,
          status: runStatus,
          overallState: exec.overallState,
          startedAt,
          completedAt,
          durationMs,
          summaryCounts: exec.summaryCounts,
          regressionCount: 0,
          recoveryCount: 0,
          correlationId,
          errorSummary: null,
          results: exec.results,
        };
        const comparison = compareHealthRunDetails(previousRun, provisionalTarget);
        regressionCount = comparison.regressions.length;
        recoveryCount = comparison.recoveries.length;
      }

      this.repository.completeRunWithResults({
        runId,
        status: runStatus,
        overallState: exec.overallState,
        completedAt,
        durationMs,
        summaryCounts: exec.summaryCounts,
        regressionCount,
        recoveryCount,
        errorSummary: null,
        results: exec.results,
      });

      // Update persistent diagnostic findings lifecycle + duplicate-free alerting
      this.reconcileDiagnosticFindingsAndAlerts(exec.results, runId, completedAt, correlationId);

      if (options.triggerType === 'scheduled') {
        const nextIso = new Date(
          Date.now() + config.intervalMinutes * 60_000
        ).toISOString();
        this.repository.updateConfig({
          lastScheduledRunAt: completedAt,
          nextScheduledRunAt: config.scheduleEnabled ? nextIso : null,
          updatedBy: 'system:health-scheduler',
        });
      }

      this.auditLog.record({
        actorId: options.triggeredBy,
        action: 'health.check.run',
        targetResource: `health_run:${runId}`,
        outcome: 'success',
        correlationId,
        metadata: {
          triggerType: options.triggerType,
          categories,
          overallState: exec.overallState,
          durationMs,
          checksCount: exec.results.length,
          regressionCount,
          recoveryCount,
        },
      });

      return this.repository.getRunById(runId)!;
    } catch (err) {
      const completedAt = this.nowProvider().toISOString();
      const durationMs = Math.max(0, Date.now() - startMs);
      const safeErr = redactDiagnosticString(
        err instanceof Error ? err.message : String(err),
        200
      );
      this.repository.completeRunWithResults({
        runId,
        status: 'failed',
        overallState: 'unknown',
        completedAt,
        durationMs,
        summaryCounts: computeSummaryCounts([]),
        regressionCount: 0,
        recoveryCount: 0,
        errorSummary: safeErr,
        results: [],
      });
      this.auditLog.record({
        actorId: options.triggeredBy,
        action: 'health.check.run',
        targetResource: `health_run:${runId}`,
        outcome: 'failure',
        correlationId,
        metadata: { errorSummary: safeErr },
      });
      throw err;
    } finally {
      this.activeRun = null;
    }
  }

  private reconcileDiagnosticFindingsAndAlerts(
    results: readonly NormalizedHealthCheckResult[],
    runId: string,
    timestampIso: string,
    correlationId: string
  ): void {
    for (const res of results) {
      const findingKey = `check:${res.checkId}`;
      if (isActionableState(res.state)) {
        const severity = toDiagnosticSeverity(res.state, res.severity);
        const remediation = res.remediation ?? {
          mode: 'advisory_manual' as const,
          actionId: null,
          title: `Investigate ${res.component}`,
          summary: res.summary,
          steps: [
            `Inspect component "${res.component}" evidence and runtime telemetry.`,
            'Re-run the category health check after resolving the root cause.',
          ],
          requiredPermissions: ['health.diagnostics.view' as const],
          expectedImpact: 'Read-only investigation.',
          prerequisites: [],
          riskLevel: 'low' as const,
          reversibility: 'Read-only.',
          verificationMethod: `Re-run ${res.checkId} and verify healthy state.`,
        };

        const remediationStatus =
          remediation.mode === 'allowlisted_automated' && remediation.actionId
            ? 'eligible_for_approved_action'
            : 'advisory_pending';

        const { finding, isNewOrReopened } = this.repository.upsertOpenFinding({
          id: `hdf_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`,
          findingKey,
          checkId: res.checkId,
          component: res.component,
          category: res.category,
          currentState: res.state,
          severity,
          detectedAt: timestampIso,
          runId,
          evidenceSummary: res.summary,
          measuredValues: res.measuredValues,
          likelyCause:
            res.likelyCause ??
            'Hypothesis: component health check crossed a warning or error threshold.',
          causeIsHypothesis: res.causeIsHypothesis,
          operationalImpact:
            res.operationalImpact ??
            `Operational posture for "${res.component}" is ${res.state}.`,
          recommendedRemediation: remediation,
          remediationStatus,
        });

        // Emit Stage 9C alert ONLY for Critical/High findings; Stage 9C fingerprint
        // deduplication (`ruleId:self_health:${findingKey}`) prevents duplicate alerts
        // for the same unresolved finding across repeated runs.
        if ((severity === 'Critical' || severity === 'High') && isNewOrReopened) {
          const checkDef = this.registry.get(res.checkId);
          const ruleId = (checkDef?.alertRuleId ?? 'database_health_failed') as OperationalAlertRuleId;
          try {
            this.deps.operationalAlerting.recordDomainAlert({
              ruleId,
              resourceKey: `self_health:${finding.findingKey}`,
              severityOverride: mapDiagnosticToAlertSeverity(severity),
              title: `[Self-Health] ${checkDef?.title ?? res.checkId} (${res.state})`,
              message: res.summary,
              correlationId,
              actorId: 'system:self-health',
              metadata: {
                findingId: finding.id,
                checkId: res.checkId,
                component: res.component,
                severity,
                state: res.state,
              },
            });
          } catch {
            // Alert dispatch failure must never fail health check persistence
          }
        }
      } else {
        // Check returned healthy, disabled, or not_applicable -> mark open finding recovered
        this.repository.markFindingRecovered(findingKey, timestampIso, runId, res.state);
      }
    }
  }

  /**
   * Invoked safely inside the existing Stage 9H/9C `observability_sla_loop` tick
   * (zero second worker framework, zero unmanaged timers, strict overlap guard).
   */
  async runScheduledTickIfDue(nowOverride?: Date): Promise<HealthCheckRunDetail | null> {
    if (this.deps.isShuttingDown() || !this.deps.db.isOpen() || this.activeRun) {
      return null;
    }
    const cfg = this.repository.getConfig();
    if (!cfg.scheduleEnabled) return null;

    const nowMs = (nowOverride ?? this.nowProvider()).getTime();
    const dueMs = cfg.nextScheduledRunAt ? Date.parse(cfg.nextScheduledRunAt) : 0;
    if (cfg.lastScheduledRunAt && Number.isFinite(dueMs) && nowMs < dueMs) {
      return null;
    }

    return this.executeHealthCheckRun({
      triggerType: 'scheduled',
      triggeredBy: 'system:health-scheduler',
      categories: cfg.categories.length > 0 ? cfg.categories : undefined,
      correlationId: `sched_health_${nowMs}`,
    });
  }

  getReadinessSynthesis(): ReadinessSynthesis {
    const inst = this.deps.installationConfig.getInstallationStatus();
    const readiness = this.deps.installationConfig.assessReadiness();
    const vault = this.deps.secretVault.getStatus();
    const backupDirWritable = inst.databaseAndStorage.directories.some(
      (d) => (d.id === 'backup_dir' || d.id === 'backups') && d.writable
    );
    return {
      deploymentClassification: 'Enterprise Pilot-Ready',
      deploymentTopology: 'Single-Node Node.js + Embedded SQLite WAL',
      overallReadinessState: readiness.classification,
      setupCompleted: inst.initialization.firstRunSetupCompleted,
      secretVaultReady: vault.configured && vault.valid,
      backupConfigured:
        backupDirWritable ||
        inst.backupAndRecovery.state === 'ready' ||
        inst.backupAndRecovery.state === 'configured',
      blockingIssuesCount: readiness.blockingIssuesCount,
      warningsCount: readiness.warningsCount,
      externalVendorVerificationPosture: '0/11 live external vendor verified',
    };
  }

  getOverview(): SelfHealthOverviewSnapshot {
    const nowIso = this.nowProvider().toISOString();
    const latestRunDetail = this.repository.getLatestCompletedRun();
    const prevRunDetail = latestRunDetail
      ? this.repository.getLatestCompletedRun(latestRunDetail.id)
      : null;

    const comparison =
      latestRunDetail && prevRunDetail
        ? compareHealthRunDetails(prevRunDetail, latestRunDetail)
        : null;

    const openFindings = this.repository.listFindings({ status: 'open', limit: 100 });
    const critical = openFindings.items.filter((f) => f.severity === 'Critical').length;
    const high = openFindings.items.filter((f) => f.severity === 'High').length;
    const medium = openFindings.items.filter((f) => f.severity === 'Medium').length;
    const low = openFindings.items.filter((f) => f.severity === 'Low').length;

    const results = latestRunDetail?.results ?? [];
    const componentDistribution = latestRunDetail
      ? latestRunDetail.summaryCounts
      : computeSummaryCounts([]);

    const categorySummaries = ALL_HEALTH_CHECK_CATEGORIES.map((category) => {
      const catRes = results.filter((r) => r.category === category);
      const healthy = catRes.filter((r) => r.state === 'healthy').length;
      const degraded = catRes.filter((r) => r.state === 'degraded').length;
      const unhealthy = catRes.filter((r) => r.state === 'unhealthy').length;
      const disabledOrNa = catRes.filter(
        (r) => r.state === 'disabled' || r.state === 'not_applicable'
      ).length;
      const unknownOrTimedOut = catRes.filter(
        (r) => r.state === 'unknown' || r.state === 'timed_out'
      ).length;
      const worstState =
        catRes.length === 0
          ? 'unknown'
          : computeOverallHealthState(catRes, this.registry.getCriticalCheckIds());
      return {
        category,
        total: catRes.length,
        healthy,
        degraded,
        unhealthy,
        disabledOrNa,
        unknownOrTimedOut,
        worstState,
      };
    });

    const latestRunRecord: HealthCheckRunRecord | null = latestRunDetail
      ? (() => {
          const { results: _ignored, ...rec } = latestRunDetail;
          return rec;
        })()
      : null;

    return {
      evaluatedAt: nowIso,
      overallHealthState: latestRunDetail ? latestRunDetail.overallState : 'unknown',
      readiness: this.getReadinessSynthesis(),
      activeRun: this.getActiveRunStatus(),
      latestRun: latestRunRecord,
      componentDistribution,
      categorySummaries,
      openFindingsCounts: {
        total: openFindings.total,
        critical,
        high,
        medium,
        low,
      },
      topActionableFindings: openFindings.items.slice(0, 10),
      recentRegressions: comparison?.regressions ?? [],
      recentRecoveries: comparison?.recoveries ?? [],
      schedule: this.repository.getConfig(),
      registeredChecksCount: this.registry.listMetadata().length,
    };
  }

  compareRuns(baseRunId: string, targetRunId: string): HealthRunComparison | null {
    const base = this.repository.getRunById(baseRunId);
    const target = this.repository.getRunById(targetRunId);
    if (!base || !target) return null;
    return compareHealthRunDetails(base, target);
  }

  listRemediationCatalog(): {
    readonly allowlistedActions: readonly AllowlistedRemediationActionDefinition[];
    readonly openAdvisoryFindings: readonly HealthDiagnosticFinding[];
    readonly recentExecutions: readonly RemediationExecutionRecord[];
  } {
    const open = this.repository.listFindings({ status: 'open', limit: 50 });
    const history = this.repository.listRemediationExecutions({ limit: 30 });
    return {
      allowlistedActions: ALLOWLISTED_REMEDIATION_ACTIONS,
      openAdvisoryFindings: open.items,
      recentExecutions: history.items,
    };
  }

  /**
   * Executes an allowlisted safe remediation action with mandatory explicit
   * administrator approval, precondition validation, audit logging, and post-action
   * health check verification.
   */
  async executeApprovedRemediation(input: {
    readonly actionId: string;
    readonly findingId?: string | null;
    readonly approved: boolean;
    readonly approvalNote: string;
    readonly actorId: string;
    readonly correlationId?: string;
    readonly params?: Record<string, unknown>;
  }): Promise<RemediationExecutionRecord> {
    const correlationId = input.correlationId ?? crypto.randomUUID();
    const startedAt = this.nowProvider().toISOString();
    const execId = `hrem_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    const actionDef = ALLOWLISTED_ACTION_MAP.get(input.actionId);
    const note = redactDiagnosticString(input.approvalNote || '', 260);
    const finding = input.findingId ? this.repository.getFindingById(input.findingId) : null;
    const checkId = finding?.checkId ?? actionDef?.verificationCheckId ?? 'unknown';

    // 1. Explicit approval & allowlist enforcement
    if (!actionDef || !input.approved || note.length < 4) {
      const rejectReason = !actionDef
        ? `Action "${input.actionId}" is not allowlisted for automated remediation.`
        : !input.approved
          ? 'Explicit administrator approval (approved=true) is required.'
          : 'A concise approval note (>= 4 characters) is required for auditability.';

      const rejectedRecord: RemediationExecutionRecord = {
        id: execId,
        actionId: redactDiagnosticString(input.actionId, 80),
        findingId: finding?.id ?? null,
        checkId,
        status: 'rejected',
        requestedBy: input.actorId,
        approvedBy: input.actorId,
        approvalNote: note || '[MISSING_APPROVAL_NOTE]',
        preconditionResult: {
          passed: false,
          summary: rejectReason,
          details: { allowlisted: Boolean(actionDef), explicitApproval: Boolean(input.approved) },
        },
        executionResult: {
          executed: false,
          summary: 'Remediation was rejected before execution.',
          details: {},
        },
        verificationResult: {
          verified: false,
          checkStateAfter: null,
          summary: 'Not executed.',
          verifiedAt: null,
        },
        rollbackGuidance: actionDef?.rollbackGuidance ?? 'No state change occurred.',
        startedAt,
        completedAt: this.nowProvider().toISOString(),
        correlationId,
      };
      this.repository.insertRemediationExecution(rejectedRecord);
      this.auditLog.record({
        actorId: input.actorId,
        action: 'health.remediation.rejected',
        targetResource: `health_remediation:${execId}`,
        outcome: 'denied',
        correlationId,
        metadata: { actionId: input.actionId, reason: rejectReason },
      });
      return rejectedRecord;
    }

    // 2. Precondition validation
    const precond = evaluateRemediationPreconditions(
      actionDef.actionId,
      {
        db: this.deps.db,
        backupDir: this.deps.backupDir,
        deliveryEngine: this.deps.deliveryEngine,
        backupRestoreCoordinator: this.deps.backupRestoreCoordinator,
        reliabilityService: this.deps.reliabilityService,
        circuitBreakers: this.deps.circuitBreakers,
      },
      input.params
    );

    if (!precond.passed) {
      const blockedRecord: RemediationExecutionRecord = {
        id: execId,
        actionId: actionDef.actionId,
        findingId: finding?.id ?? null,
        checkId,
        status: 'rejected',
        requestedBy: input.actorId,
        approvedBy: input.actorId,
        approvalNote: note,
        preconditionResult: {
          passed: false,
          summary: precond.summary,
          details: sanitizeDiagnosticObject(precond.details) as Record<string, unknown>,
        },
        executionResult: {
          executed: false,
          summary: 'Precondition check failed; action safely aborted with zero state changes.',
          details: {},
        },
        verificationResult: {
          verified: false,
          checkStateAfter: null,
          summary: 'Preconditions not satisfied.',
          verifiedAt: null,
        },
        rollbackGuidance: actionDef.rollbackGuidance,
        startedAt,
        completedAt: this.nowProvider().toISOString(),
        correlationId,
      };
      this.repository.insertRemediationExecution(blockedRecord);
      this.auditLog.record({
        actorId: input.actorId,
        action: 'health.remediation.rejected',
        targetResource: `health_remediation:${execId}`,
        outcome: 'failure',
        correlationId,
        metadata: { actionId: actionDef.actionId, preconditionSummary: precond.summary },
      });
      return blockedRecord;
    }

    // 3. Execute strictly allowlisted action
    const outcome = await executeAllowlistedRemediationAction(
      actionDef.actionId,
      {
        db: this.deps.db,
        backupDir: this.deps.backupDir,
        deliveryEngine: this.deps.deliveryEngine,
        backupRestoreCoordinator: this.deps.backupRestoreCoordinator,
        reliabilityService: this.deps.reliabilityService,
        circuitBreakers: this.deps.circuitBreakers,
      },
      {
        actorId: input.actorId,
        correlationId,
        params: input.params,
      }
    );

    // 4. Post-action verification by re-executing the target health check
    const verifyCheckDef = this.registry.get(actionDef.verificationCheckId);
    let verificationResult: RemediationExecutionRecord['verificationResult'] = {
      verified: false,
      checkStateAfter: null,
      summary: 'Verification check unavailable.',
      verifiedAt: null,
    };

    if (verifyCheckDef) {
      const checkRes = await this.registry.executeSingleCheck(verifyCheckDef, {
        runId: `verify_${execId}`,
        correlationId,
        now: this.nowProvider(),
        thresholds: this.repository.getConfig().thresholds,
      });
      const verified = checkRes.state === 'healthy' || checkRes.state === 'not_applicable' || checkRes.state === 'disabled';
      verificationResult = {
        verified,
        checkStateAfter: checkRes.state,
        summary: checkRes.summary,
        verifiedAt: checkRes.executedAt,
      };
    }

    const finalStatus: RemediationExecutionRecord['status'] = outcome.succeeded
      ? 'succeeded'
      : 'failed';
    const completedAt = this.nowProvider().toISOString();

    const record: RemediationExecutionRecord = {
      id: execId,
      actionId: actionDef.actionId,
      findingId: finding?.id ?? null,
      checkId,
      status: finalStatus,
      requestedBy: input.actorId,
      approvedBy: input.actorId,
      approvalNote: note,
      preconditionResult: {
        passed: true,
        summary: precond.summary,
        details: sanitizeDiagnosticObject(precond.details) as Record<string, unknown>,
      },
      executionResult: {
        executed: outcome.executed,
        summary: redactDiagnosticString(outcome.summary, 260),
        details: sanitizeDiagnosticObject(outcome.details) as Record<string, unknown>,
      },
      verificationResult,
      rollbackGuidance: actionDef.rollbackGuidance,
      startedAt,
      completedAt,
      correlationId,
    };

    this.repository.insertRemediationExecution(record);

    if (finding) {
      if (outcome.succeeded && verificationResult.verified) {
        this.repository.updateFindingRemediationStatus(
          finding.id,
          'verified_recovered',
          'remediated',
          completedAt
        );
      } else if (outcome.succeeded) {
        this.repository.updateFindingRemediationStatus(
          finding.id,
          'remediation_succeeded',
          undefined,
          completedAt
        );
      } else {
        this.repository.updateFindingRemediationStatus(
          finding.id,
          'remediation_failed',
          undefined,
          completedAt
        );
      }
    }

    this.auditLog.record({
      actorId: input.actorId,
      action: 'health.remediation.executed',
      targetResource: `health_remediation:${execId}`,
      outcome: outcome.succeeded ? 'success' : 'failure',
      correlationId,
      metadata: {
        actionId: actionDef.actionId,
        findingId: finding?.id ?? null,
        checkId,
        approvalNote: note,
        executionSummary: record.executionResult.summary,
        verifiedAfter: verificationResult.verified,
        checkStateAfter: verificationResult.checkStateAfter,
      },
    });

    return record;
  }

  async reverifyRemediationExecution(input: {
    readonly executionId: string;
    readonly actorId: string;
    readonly correlationId?: string;
  }): Promise<RemediationExecutionRecord | null> {
    const correlationId = input.correlationId ?? crypto.randomUUID();
    const existing = this.repository.getRemediationExecutionById(input.executionId);
    if (!existing) return null;
    const actionDef = ALLOWLISTED_ACTION_MAP.get(existing.actionId);
    const checkDef = this.registry.get(actionDef?.verificationCheckId ?? existing.checkId);
    if (!checkDef) return existing;

    const checkRes = await this.registry.executeSingleCheck(checkDef, {
      runId: `reverify_${existing.id}`,
      correlationId,
      now: this.nowProvider(),
      thresholds: this.repository.getConfig().thresholds,
    });
    const verified =
      checkRes.state === 'healthy' ||
      checkRes.state === 'disabled' ||
      checkRes.state === 'not_applicable';

    const updated = this.repository.updateRemediationVerification(existing.id, {
      verified,
      checkStateAfter: checkRes.state,
      summary: checkRes.summary,
      verifiedAt: checkRes.executedAt,
    });

    if (existing.findingId && verified) {
      this.repository.updateFindingRemediationStatus(
        existing.findingId,
        'verified_recovered',
        'remediated'
      );
    }

    this.auditLog.record({
      actorId: input.actorId,
      action: 'health.remediation.verified',
      targetResource: `health_remediation:${existing.id}`,
      outcome: verified ? 'success' : 'failure',
      correlationId: input.correlationId,
      metadata: {
        actionId: existing.actionId,
        checkStateAfter: checkRes.state,
        verified,
      },
    });

    return updated;
  }
}
