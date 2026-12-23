/**
 * Stage 9J — Modular, Extensible Self-Health Check Registry & Bounded Executor.
 *
 * Guarantees:
 * - Deterministic check IDs, bounded per-check timeouts with AbortSignal cancellation.
 * - Individual check failure isolation (a throwing/timing-out check never aborts other checks).
 * - Bounded concurrency pool (1..8, default 4).
 * - Automatic result normalization, severity derivation, and recursive secret sanitization.
 */

import crypto from 'node:crypto';
import {
  DEFAULT_HEALTH_CHECK_THRESHOLDS,
  type CheckResultSeverity,
  type HealthCheckCategory,
  type HealthCheckDefinition,
  type HealthCheckThresholds,
  type HealthRunSummaryCounts,
  type NormalizedHealthCheckResult,
  type RegisteredHealthCheckMetadata,
  type RemediationGuidance,
  type SelfHealthState,
} from './types';
import {
  redactDiagnosticString,
  sanitizeDiagnosticObject,
  sanitizeErrorMessage,
  sanitizeMeasuredValues,
} from './secretSanitizer';

export function deriveDefaultSeverity(
  state: SelfHealthState,
  critical: boolean
): CheckResultSeverity {
  if (state === 'unhealthy') return critical ? 'Critical' : 'High';
  if (state === 'timed_out') return critical ? 'High' : 'Medium';
  if (state === 'degraded') return critical ? 'High' : 'Medium';
  if (state === 'unknown') return 'Low';
  return 'Info';
}

export function computeSummaryCounts(
  results: readonly NormalizedHealthCheckResult[]
): HealthRunSummaryCounts {
  const counts = {
    total: results.length,
    healthy: 0,
    degraded: 0,
    unhealthy: 0,
    unknown: 0,
    disabled: 0,
    not_applicable: 0,
    timed_out: 0,
  };
  for (const r of results) {
    counts[r.state] += 1;
  }
  return counts;
}

export function computeOverallHealthState(
  results: readonly NormalizedHealthCheckResult[],
  criticalCheckIds: ReadonlySet<string>
): SelfHealthState {
  if (results.length === 0) return 'unknown';
  const hasCriticalUnhealthy = results.some(
    (r) => criticalCheckIds.has(r.checkId) && r.state === 'unhealthy'
  );
  if (hasCriticalUnhealthy) return 'unhealthy';

  const hasCriticalTimedOut = results.some(
    (r) => criticalCheckIds.has(r.checkId) && r.state === 'timed_out'
  );
  if (hasCriticalTimedOut) return 'degraded';

  const hasAnyDegradedOrNonCriticalFailure = results.some(
    (r) =>
      r.state === 'degraded' ||
      r.state === 'timed_out' ||
      (!criticalCheckIds.has(r.checkId) && r.state === 'unhealthy')
  );
  if (hasAnyDegradedOrNonCriticalFailure) return 'degraded';

  const hasAnyUnknown = results.some((r) => r.state === 'unknown');
  if (hasAnyUnknown) return 'unknown';

  const hasAnyHealthy = results.some((r) => r.state === 'healthy');
  if (hasAnyHealthy) return 'healthy';

  if (results.every((r) => r.state === 'disabled')) return 'disabled';
  if (results.every((r) => r.state === 'not_applicable' || r.state === 'disabled')) {
    return 'not_applicable';
  }
  return 'healthy';
}

function sanitizeRemediationGuidance(
  guidance: RemediationGuidance | null | undefined
): RemediationGuidance | null {
  if (!guidance) return null;
  return {
    mode: guidance.mode,
    actionId: guidance.actionId ?? null,
    title: redactDiagnosticString(guidance.title, 140),
    summary: redactDiagnosticString(guidance.summary, 280),
    steps: guidance.steps.slice(0, 10).map((s) => redactDiagnosticString(s, 220)),
    requiredPermissions: [...guidance.requiredPermissions],
    expectedImpact: redactDiagnosticString(guidance.expectedImpact, 220),
    prerequisites: guidance.prerequisites.slice(0, 8).map((p) => redactDiagnosticString(p, 180)),
    riskLevel: guidance.riskLevel,
    reversibility: redactDiagnosticString(guidance.reversibility, 200),
    verificationMethod: redactDiagnosticString(guidance.verificationMethod, 200),
  };
}

export class HealthCheckRegistry {
  private readonly checks = new Map<string, HealthCheckDefinition>();

  register(def: HealthCheckDefinition): void {
    if (!def.checkId || !def.checkId.trim()) {
      throw new Error('HealthCheckDefinition requires a non-empty stable checkId.');
    }
    if (this.checks.has(def.checkId)) {
      throw new Error(`Duplicate health checkId registered: ${def.checkId}`);
    }
    this.checks.set(def.checkId, def);
  }

  unregister(checkId: string): boolean {
    return this.checks.delete(checkId);
  }

  get(checkId: string): HealthCheckDefinition | undefined {
    return this.checks.get(checkId);
  }

  listMetadata(categories?: readonly HealthCheckCategory[]): RegisteredHealthCheckMetadata[] {
    const catSet = categories && categories.length > 0 ? new Set(categories) : null;
    return Array.from(this.checks.values())
      .filter((c) => !catSet || catSet.has(c.category))
      .map((c) => ({
        checkId: c.checkId,
        component: c.component,
        category: c.category,
        title: c.title,
        description: c.description,
        readOnly: c.readOnly,
        defaultTimeoutMs: c.defaultTimeoutMs,
        critical: c.critical,
        requiredPermission: c.requiredPermission ?? null,
      }));
  }

  listDefinitions(options?: {
    readonly categories?: readonly HealthCheckCategory[];
    readonly checkIds?: readonly string[];
  }): HealthCheckDefinition[] {
    const catSet =
      options?.categories && options.categories.length > 0
        ? new Set(options.categories)
        : null;
    const idSet =
      options?.checkIds && options.checkIds.length > 0 ? new Set(options.checkIds) : null;

    return Array.from(this.checks.values()).filter((c) => {
      if (catSet && !catSet.has(c.category)) return false;
      if (idSet && !idSet.has(c.checkId)) return false;
      return true;
    });
  }

  getCriticalCheckIds(): Set<string> {
    const set = new Set<string>();
    for (const def of this.checks.values()) {
      if (def.critical) set.add(def.checkId);
    }
    return set;
  }

  async executeSingleCheck(
    def: HealthCheckDefinition,
    options: {
      readonly runId: string;
      readonly correlationId: string;
      readonly now?: Date;
      readonly timeoutMs?: number;
      readonly thresholds?: HealthCheckThresholds;
      readonly parentSignal?: AbortSignal;
    }
  ): Promise<NormalizedHealthCheckResult> {
    const startMs = Date.now();
    const now = options.now ?? new Date();
    const timeoutMs = Math.max(
      50,
      Math.min(30_000, options.timeoutMs ?? def.defaultTimeoutMs)
    );
    const controller = new AbortController();
    let timedOut = false;

    const onParentAbort = () => controller.abort();
    if (options.parentSignal) {
      if (options.parentSignal.aborted) {
        controller.abort();
      } else {
        options.parentSignal.addEventListener('abort', onParentAbort, { once: true });
      }
    }

    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    timer.unref?.();

    const resultId = `hcr_${startMs}_${crypto.randomBytes(4).toString('hex')}`;

    try {
      const executionPromise = Promise.resolve().then(() =>
        def.execute({
          runId: options.runId,
          correlationId: options.correlationId,
          now,
          signal: controller.signal,
          thresholds: options.thresholds ?? DEFAULT_HEALTH_CHECK_THRESHOLDS,
        })
      );

      const timeoutPromise = new Promise<never>((_, reject) => {
        controller.signal.addEventListener(
          'abort',
          () => {
            reject(
              new Error(
                timedOut
                  ? `Health check "${def.checkId}" timed out after ${timeoutMs}ms.`
                  : `Health check "${def.checkId}" was cancelled before completion.`
              )
            );
          },
          { once: true }
        );
      });

      const raw = await Promise.race([executionPromise, timeoutPromise]);
      const durationMs = Math.max(0, Date.now() - startMs);
      const state: SelfHealthState = raw.state;
      const severity = raw.severity ?? deriveDefaultSeverity(state, def.critical);

      return {
        id: resultId,
        runId: options.runId,
        checkId: def.checkId,
        component: def.component,
        category: def.category,
        state,
        severity,
        readOnly: def.readOnly,
        durationMs,
        executedAt: new Date().toISOString(),
        summary: redactDiagnosticString(raw.summary || `${def.title} completed (${state}).`, 320),
        evidence: (sanitizeDiagnosticObject(raw.evidence ?? {}) as Record<string, unknown>) ?? {},
        measuredValues: sanitizeMeasuredValues(raw.measuredValues),
        likelyCause: raw.likelyCause ? redactDiagnosticString(raw.likelyCause, 300) : null,
        causeIsHypothesis: raw.causeIsHypothesis ?? true,
        operationalImpact: raw.operationalImpact
          ? redactDiagnosticString(raw.operationalImpact, 300)
          : null,
        remediation: sanitizeRemediationGuidance(raw.remediation),
        errorSummary: raw.errorSummary ? redactDiagnosticString(raw.errorSummary, 220) : null,
      };
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startMs);
      const safeErr = sanitizeErrorMessage(err);
      const state: SelfHealthState = timedOut ? 'timed_out' : 'unknown';
      const severity = deriveDefaultSeverity(state, def.critical);

      return {
        id: resultId,
        runId: options.runId,
        checkId: def.checkId,
        component: def.component,
        category: def.category,
        state,
        severity,
        readOnly: def.readOnly,
        durationMs,
        executedAt: new Date().toISOString(),
        summary: timedOut
          ? `${def.title} exceeded its ${timeoutMs}ms bounded execution timeout.`
          : `${def.title} could not be evaluated due to an isolated check execution error.`,
        evidence: {
          checkId: def.checkId,
          isolatedFailure: true,
          timedOut,
          timeoutMs,
        },
        measuredValues: {
          durationMs,
          timeoutMs,
          timedOut,
        },
        likelyCause: timedOut
          ? 'Hypothesis: event-loop saturation, SQLite lock contention, or slow local filesystem I/O delayed check completion.'
          : 'Hypothesis: an unexpected internal runtime error prevented collecting check evidence; check isolation preserved all other results.',
        causeIsHypothesis: true,
        operationalImpact: timedOut
          ? `Health visibility for "${def.component}" is temporarily delayed; other health checks remain unaffected.`
          : `Diagnostic evidence for "${def.component}" is unavailable for this run; underlying service state requires manual verification.`,
        remediation: {
          mode: 'advisory_manual',
          actionId: null,
          title: 'Inspect Runtime Diagnostics & Retry Check',
          summary: 'Review System Operations telemetry and re-run this category health check.',
          steps: [
            'Inspect Administration → System Operations → Performance & Capacity for event-loop lag or SQLite lock contention.',
            'Re-run the affected category health check once host resource pressure subsides.',
            'If repeated timeouts persist, increase defaultTimeoutMs cautiously within documented bounds.',
          ],
          requiredPermissions: ['health.run', 'system.operations.view'],
          expectedImpact: 'Read-only diagnostic verification with no service disruption.',
          prerequisites: ['Authenticated administrator session'],
          riskLevel: 'low',
          reversibility: 'Read-only check; no state mutation.',
          verificationMethod: 'Re-run the health check and confirm state returns to healthy.',
        },
        errorSummary: safeErr,
      };
    } finally {
      clearTimeout(timer);
      if (options.parentSignal) {
        options.parentSignal.removeEventListener('abort', onParentAbort);
      }
    }
  }

  /**
   * Executes selected health checks with bounded concurrency and per-check isolation.
   */
  async executeChecks(options: {
    readonly runId: string;
    readonly correlationId: string;
    readonly categories?: readonly HealthCheckCategory[];
    readonly checkIds?: readonly string[];
    readonly maxConcurrency?: number;
    readonly defaultTimeoutMs?: number;
    readonly thresholds?: HealthCheckThresholds;
    readonly now?: Date;
    readonly parentSignal?: AbortSignal;
  }): Promise<{
    readonly results: NormalizedHealthCheckResult[];
    readonly summaryCounts: HealthRunSummaryCounts;
    readonly overallState: SelfHealthState;
  }> {
    const selected = this.listDefinitions({
      categories: options.categories,
      checkIds: options.checkIds,
    });
    const concurrency = Math.max(1, Math.min(8, options.maxConcurrency ?? 4));
    const results: NormalizedHealthCheckResult[] = new Array(selected.length);
    let nextIndex = 0;

    const worker = async () => {
      while (true) {
        const idx = nextIndex;
        nextIndex += 1;
        if (idx >= selected.length) return;
        const def = selected[idx];
        results[idx] = await this.executeSingleCheck(def, {
          runId: options.runId,
          correlationId: options.correlationId,
          now: options.now,
          timeoutMs: options.defaultTimeoutMs
            ? Math.min(def.defaultTimeoutMs, options.defaultTimeoutMs)
            : def.defaultTimeoutMs,
          thresholds: options.thresholds,
          parentSignal: options.parentSignal,
        });
      }
    };

    const workers: Promise<void>[] = [];
    for (let i = 0; i < Math.min(concurrency, selected.length); i += 1) {
      workers.push(worker());
    }
    await Promise.all(workers);

    const summaryCounts = computeSummaryCounts(results);
    const overallState = computeOverallHealthState(results, this.getCriticalCheckIds());
    return { results, summaryCounts, overallState };
  }
}
