import { randomUUID } from 'node:crypto';
import type { OperationalDatabase } from './database';
import type { AuditLogService } from './auditLog';
import {
  redactSecretsInObject,
  redactSecretString,
} from '../infrastructure/credentialManager';
import {
  redactSecretsDeep,
  redactSecretsInString,
} from '../scanners/modules/specSafety';
import { buildFindingEventData } from './eventProducerHelpers';

export type AssessmentLifecycleState =
  | 'queued'
  | 'running'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'timed_out';

export interface PersistedAssessmentSummary {
  readonly id: string;
  readonly correlationId: string;
  readonly idempotencyKey: string | null;
  readonly targetUrl: string;
  readonly profile: string;
  readonly status: AssessmentLifecycleState;
  readonly actorId: string | null;
  readonly createdAt: string;
  readonly startedAt: string | null;
  readonly completedAt: string | null;
  readonly durationMs: number | null;
  readonly findingsCount: number;
  readonly severityCounts: Record<string, number>;
  readonly scannersExecuted: string[];
  readonly scannersFailed: string[];
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
  readonly expiresAt: string | null;
}

export interface PersistedAssessmentDetail extends PersistedAssessmentSummary {
  readonly report: Record<string, unknown> | null;
}

export class AssessmentLifecycleError extends Error {
  readonly code: string;
  readonly statusCode: number;
  readonly existingAssessmentId?: string;

  constructor(
    code: string,
    statusCode: number,
    message: string,
    existingAssessmentId?: string
  ) {
    super(message);
    this.name = 'AssessmentLifecycleError';
    this.code = code;
    this.statusCode = statusCode;
    this.existingAssessmentId = existingAssessmentId;
  }
}

export interface AssessmentLifecycleHookEvent {
  readonly eventType:
    | 'finding.created'
    | 'finding.severity_changed'
    | 'assessment.completed'
    | 'assessment.failed';
  readonly eventId: string;
  readonly severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | null;
  readonly actorId: string;
  readonly correlationId: string;
  readonly data: Record<string, unknown>;
}

export interface AssessmentFindingEventSummary {
  readonly totalFindings: number;
  readonly producedCount: number;
  readonly createdCount: number;
  readonly severityChangedCount: number;
  readonly unchangedSkippedCount: number;
  readonly truncatedCount: number;
  readonly complete: boolean;
  readonly maxFindingEventsLimit: number;
}

export interface AssessmentLifecycleManagerOptions {
  readonly db: OperationalDatabase;
  readonly auditLog: AuditLogService;
  readonly maxConcurrent?: number;
  readonly assessmentTimeoutMs?: number;
  readonly retentionDays?: number;
  readonly maxFindingEvents?: number;
  readonly findingEventChunkSize?: number;
  readonly onEvent?: (event: AssessmentLifecycleHookEvent) => void;
}

interface ActiveRunHandle {
  readonly id: string;
  readonly normalizedTargetKey: string;
  readonly profile: string;
  readonly idempotencyKey: string | null;
  readonly controller: AbortController;
  readonly timeoutHandle: ReturnType<typeof setTimeout>;
  timedOut: boolean;
  cancelledByOperator: boolean;
  settledPromise: Promise<void>;
  resolveSettled: () => void;
}

export interface AssessmentExecutionResult {
  readonly assessmentId: string;
  readonly status: AssessmentLifecycleState;
  readonly replayedFromIdempotencyKey: boolean;
  readonly report: Record<string, unknown>;
  readonly findingEventSummary?: AssessmentFindingEventSummary;
}

function normalizeTargetKey(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl.trim());
    parsed.username = '';
    parsed.password = '';
    parsed.hash = '';
    return `${parsed.protocol}//${parsed.host.toLowerCase()}${parsed.pathname.replace(/\/+$/, '') || '/'}`;
  } catch {
    return rawUrl.trim().toLowerCase().slice(0, 256);
  }
}

function sanitizeTargetUrlForStorage(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.username || parsed.password) {
      parsed.username = '';
      parsed.password = '';
    }
    return redactSecretsInString(redactSecretString(parsed.toString())).slice(0, 512);
  } catch {
    return redactSecretsInString(redactSecretString(rawUrl.trim())).slice(0, 512);
  }
}

function sanitizeReportPayload(report: Record<string, unknown>): Record<string, unknown> {
  return redactSecretsDeep(redactSecretsInObject(report));
}

function computeSeverityCounts(findings: Array<Record<string, unknown>>): Record<string, number> {
  const counts: Record<string, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of findings) {
    const sev = String(f.severity ?? 'info').toLowerCase();
    counts[sev] = (counts[sev] ?? 0) + 1;
  }
  return counts;
}

/**
 * Coordinates Web & API assessment lifecycle states, bounded concurrency,
 * duplicate active submission rejection, idempotency-key replay, per-assessment
 * timeouts, server-side cancellation, guaranteed cleanup, and SQLite persistence.
 */
export class AssessmentLifecycleManager {
  private readonly db: OperationalDatabase;
  private readonly auditLog: AuditLogService;
  private readonly maxConcurrent: number;
  private readonly assessmentTimeoutMs: number;
  private readonly retentionDays: number;
  private readonly maxFindingEvents: number;
  private readonly findingEventChunkSize: number;

  private readonly activeRuns = new Map<string, ActiveRunHandle>();
  private readonly scannerFailureCounts = new Map<string, number>();
  private eventListener?: (event: AssessmentLifecycleHookEvent) => void;

  constructor(options: AssessmentLifecycleManagerOptions) {
    this.db = options.db;
    this.auditLog = options.auditLog;
    this.maxConcurrent = Math.max(1, options.maxConcurrent ?? 3);
    this.assessmentTimeoutMs = Math.max(1000, options.assessmentTimeoutMs ?? 60_000);
    this.retentionDays = Math.max(1, options.retentionDays ?? 30);
    this.maxFindingEvents = Math.min(
      10_000,
      Math.max(1, Math.floor(options.maxFindingEvents ?? 1_000))
    );
    this.findingEventChunkSize = Math.min(
      250,
      Math.max(1, Math.floor(options.findingEventChunkSize ?? 25))
    );
    this.eventListener = options.onEvent;
  }

  setEventListener(
    listener: ((event: AssessmentLifecycleHookEvent) => void) | undefined
  ): void {
    this.eventListener = listener;
  }

  private emitEventSafe(event: AssessmentLifecycleHookEvent): void {
    if (!this.eventListener) return;
    try {
      this.eventListener(event);
    } catch {
      // Event notification dispatch must never interfere with assessment execution
    }
  }

  private loadPreviousTargetFindingSeverities(
    normalizedTargetKey: string,
    excludeAssessmentId: string
  ): Map<string, string> {
    const map = new Map<string, string>();
    if (!this.db.isOpen()) return map;
    try {
      const prev = this.db
        .getConnection()
        .prepare(
          `SELECT id
           FROM assessments
           WHERE normalized_target_key = ? AND status = 'completed' AND id != ?
           ORDER BY completed_at DESC, rowid DESC
           LIMIT 1`
        )
        .get(normalizedTargetKey, excludeAssessmentId) as { id: string } | undefined;
      if (!prev) return map;
      const rows = this.db
        .getConnection()
        .prepare(
          `SELECT fingerprint, severity
           FROM assessment_findings
           WHERE assessment_id = ?`
        )
        .all(prev.id) as Array<{ fingerprint: string; severity: string }>;
      for (const r of rows) {
        if (r.fingerprint) {
          map.set(r.fingerprint, String(r.severity || 'info').toLowerCase());
        }
      }
    } catch {
      // Non-fatal lookup
    }
    return map;
  }

  getActiveCount(): number {
    return this.activeRuns.size;
  }

  getMaxConcurrent(): number {
    return this.maxConcurrent;
  }

  getRetentionDays(): number {
    return this.retentionDays;
  }

  getScannerFailureCounts(): Record<string, number> {
    return Object.fromEntries(this.scannerFailureCounts.entries());
  }

  /**
   * Executes an assessment work function under full lifecycle governance:
   * - Idempotency-key replay (for already completed assessments)
   * - Active duplicate rejection (same target+profile or same idempotencyKey currently running)
   * - Concurrency limit enforcement (HTTP 429)
   * - Timeout & cancellation propagation via AbortSignal
   * - Transactional SQLite persistence of sanitized report & findings
   * - Guaranteed cleanup in `finally`
   */
  async execute(params: {
    targetUrl: string;
    profile: string;
    actorId: string;
    correlationId: string;
    idempotencyKey?: string | null;
    externalSignal?: AbortSignal;
    runner: (context: {
      assessmentId: string;
      signal: AbortSignal;
    }) => Promise<Record<string, unknown>>;
  }): Promise<AssessmentExecutionResult> {
    const safeTargetUrl = sanitizeTargetUrlForStorage(params.targetUrl);
    const normalizedTargetKey = normalizeTargetKey(params.targetUrl);
    const cleanProfile = String(params.profile || 'passive').trim();
    const cleanIdempotencyKey =
      params.idempotencyKey && params.idempotencyKey.trim().length > 0
        ? params.idempotencyKey.trim().slice(0, 128)
        : null;

    // 1. Check active runs for duplicate idempotency key or duplicate active target+profile
    for (const run of this.activeRuns.values()) {
      if (cleanIdempotencyKey && run.idempotencyKey === cleanIdempotencyKey) {
        this.auditLog.record({
          actorId: params.actorId,
          action: 'assessment.duplicate_rejected',
          targetResource: safeTargetUrl,
          outcome: 'denied',
          correlationId: params.correlationId,
          metadata: {
            reason: 'idempotency_key_in_progress',
            existingAssessmentId: run.id,
          },
        });
        throw new AssessmentLifecycleError(
          'DUPLICATE_ASSESSMENT_IN_PROGRESS',
          409,
          `An assessment with the same idempotency key is already running (${run.id}).`,
          run.id
        );
      }
      if (
        run.normalizedTargetKey === normalizedTargetKey &&
        run.profile === cleanProfile
      ) {
        this.auditLog.record({
          actorId: params.actorId,
          action: 'assessment.duplicate_rejected',
          targetResource: safeTargetUrl,
          outcome: 'denied',
          correlationId: params.correlationId,
          metadata: {
            reason: 'target_profile_in_progress',
            profile: cleanProfile,
            existingAssessmentId: run.id,
          },
        });
        throw new AssessmentLifecycleError(
          'DUPLICATE_ASSESSMENT_IN_PROGRESS',
          409,
          `An assessment for this target and profile is already running (${run.id}). Wait for it to finish or cancel it first.`,
          run.id
        );
      }
    }

    // 2. Check persisted completed idempotency key replay
    if (cleanIdempotencyKey && this.db.isOpen()) {
      const existing = this.db
        .getConnection()
        .prepare(
          `SELECT id, status, report_json
           FROM assessments
           WHERE idempotency_key = ? AND status = 'completed' AND report_json IS NOT NULL
           ORDER BY created_at DESC LIMIT 1`
        )
        .get(cleanIdempotencyKey) as
        | { id: string; status: AssessmentLifecycleState; report_json: string }
        | undefined;

      if (existing) {
        try {
          const parsedReport = JSON.parse(existing.report_json) as Record<string, unknown>;
          return {
            assessmentId: existing.id,
            status: existing.status,
            replayedFromIdempotencyKey: true,
            report: parsedReport,
          };
        } catch {
          // Proceed with fresh execution if cached JSON was unreadable
        }
      }
    }

    // 3. Enforce bounded concurrency ceiling
    if (this.activeRuns.size >= this.maxConcurrent) {
      this.auditLog.record({
        actorId: params.actorId,
        action: 'assessment.concurrency_limit_hit',
        targetResource: safeTargetUrl,
        outcome: 'denied',
        correlationId: params.correlationId,
        metadata: {
          activeCount: this.activeRuns.size,
          maxConcurrent: this.maxConcurrent,
        },
      });
      throw new AssessmentLifecycleError(
        'TOO_MANY_CONCURRENT_ASSESSMENTS',
        429,
        `Maximum concurrent assessment limit (${this.maxConcurrent}) reached. Please retry after an active assessment completes.`
      );
    }

    // 4. Create queued -> running record & AbortController
    const assessmentId = `asmt_${randomUUID().replace(/-/g, '').slice(0, 20)}`;
    const createdAt = new Date().toISOString();
    const startedMs = Date.now();
    const expiresAt = new Date(
      startedMs + this.retentionDays * 24 * 60 * 60 * 1000
    ).toISOString();

    if (this.db.isOpen()) {
      this.db
        .getConnection()
        .prepare(
          `INSERT INTO assessments (
             id, correlation_id, idempotency_key, target_url, normalized_target_key,
             profile, status, actor_id, created_at, started_at, expires_at
           ) VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?, NULL, ?)`
        )
        .run(
          assessmentId,
          params.correlationId,
          cleanIdempotencyKey,
          safeTargetUrl,
          normalizedTargetKey,
          cleanProfile,
          params.actorId,
          createdAt,
          expiresAt
        );
    }

    const controller = new AbortController();
    let resolveSettled!: () => void;
    const settledPromise = new Promise<void>((resolve) => {
      resolveSettled = resolve;
    });

    const handle: ActiveRunHandle = {
      id: assessmentId,
      normalizedTargetKey,
      profile: cleanProfile,
      idempotencyKey: cleanIdempotencyKey,
      controller,
      timedOut: false,
      cancelledByOperator: false,
      settledPromise,
      resolveSettled,
      timeoutHandle: setTimeout(() => {
        handle.timedOut = true;
        controller.abort(new Error('ASSESSMENT_TIMEOUT'));
      }, this.assessmentTimeoutMs),
    };

    const onExternalAbort = (): void => {
      controller.abort(params.externalSignal?.reason ?? new Error('CLIENT_DISCONNECTED'));
    };
    if (params.externalSignal) {
      if (params.externalSignal.aborted) {
        onExternalAbort();
      } else {
        params.externalSignal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }

    this.activeRuns.set(assessmentId, handle);

    const startedAt = new Date().toISOString();
    if (this.db.isOpen()) {
      this.db
        .getConnection()
        .prepare(`UPDATE assessments SET status = 'running', started_at = ? WHERE id = ?`)
        .run(startedAt, assessmentId);
    }

    this.auditLog.record({
      actorId: params.actorId,
      action: 'assessment.started',
      targetResource: `assessment:${assessmentId}`,
      outcome: 'success',
      correlationId: params.correlationId,
      metadata: {
        targetUrl: safeTargetUrl,
        profile: cleanProfile,
      },
    });

    try {
      const rawReport = await params.runner({
        assessmentId,
        signal: controller.signal,
      });

      const durationMs = Math.max(0, Date.now() - startedMs);
      const completedAt = new Date().toISOString();

      // Determine if aborted/timed out even if runner returned partial report
      if (handle.timedOut) {
        this.markTerminalFailure(
          assessmentId,
          'timed_out',
          completedAt,
          durationMs,
          'ASSESSMENT_TIMEOUT',
          `Assessment exceeded the configured timeout of ${this.assessmentTimeoutMs}ms.`
        );
        this.auditLog.record({
          actorId: params.actorId,
          action: 'assessment.timed_out',
          targetResource: `assessment:${assessmentId}`,
          outcome: 'timed_out',
          correlationId: params.correlationId,
          metadata: { durationMs, timeoutMs: this.assessmentTimeoutMs },
        });
        this.emitEventSafe({
          eventType: 'assessment.failed',
          eventId: `${assessmentId}:timeout`,
          severity: 'high',
          actorId: params.actorId,
          correlationId: params.correlationId,
          data: {
            assessmentId,
            targetUrl: safeTargetUrl,
            profile: cleanProfile,
            durationMs,
            errorCode: 'ASSESSMENT_TIMEOUT',
            errorMessage: `Assessment exceeded the configured timeout of ${this.assessmentTimeoutMs}ms.`,
            timedOut: true,
          },
        });
        throw new AssessmentLifecycleError(
          'ASSESSMENT_TIMEOUT',
          504,
          `Assessment timed out after ${this.assessmentTimeoutMs}ms.`
        );
      }

      if (controller.signal.aborted) {
        this.markTerminalFailure(
          assessmentId,
          'cancelled',
          completedAt,
          durationMs,
          handle.cancelledByOperator ? 'CANCELLED_BY_OPERATOR' : 'CLIENT_CANCELLED',
          handle.cancelledByOperator
            ? 'Assessment was cancelled by operator request.'
            : 'Assessment was cancelled because the caller disconnected or server shut down.'
        );
        this.auditLog.record({
          actorId: params.actorId,
          action: 'assessment.cancelled',
          targetResource: `assessment:${assessmentId}`,
          outcome: 'cancelled',
          correlationId: params.correlationId,
          metadata: { durationMs, cancelledByOperator: handle.cancelledByOperator },
        });
        throw new AssessmentLifecycleError(
          'ASSESSMENT_CANCELLED',
          499,
          'Assessment was cancelled.'
        );
      }

      const sanitizedReport = sanitizeReportPayload({
        ...rawReport,
        assessment_id: assessmentId,
        correlation_id: params.correlationId,
      });

      const findings = Array.isArray(sanitizedReport.findings)
        ? (sanitizedReport.findings as Array<Record<string, unknown>>)
        : [];
      const severityCounts = computeSeverityCounts(findings);
      const statsObj =
        sanitizedReport.scan_statistics &&
        typeof sanitizedReport.scan_statistics === 'object'
          ? (sanitizedReport.scan_statistics as Record<string, unknown>)
          : {};
      const scannersExecuted = Array.isArray(sanitizedReport.scanners_executed)
        ? sanitizedReport.scanners_executed.map(String)
        : Array.isArray(statsObj.scanners_executed)
          ? statsObj.scanners_executed.map(String)
          : [];
      const scannersFailed = Array.isArray(sanitizedReport.scanners_failed)
        ? sanitizedReport.scanners_failed.map(String)
        : Array.isArray(statsObj.scanners_failed)
          ? statsObj.scanners_failed.map(String)
          : [];

      for (const failedScanner of scannersFailed) {
        this.scannerFailureCounts.set(
          failedScanner,
          (this.scannerFailureCounts.get(failedScanner) ?? 0) + 1
        );
      }

      const previousSeverities = this.loadPreviousTargetFindingSeverities(
        normalizedTargetKey,
        assessmentId
      );

      this.persistCompletedAssessment(
        assessmentId,
        completedAt,
        durationMs,
        findings,
        severityCounts,
        scannersExecuted,
        scannersFailed,
        sanitizedReport
      );

      this.auditLog.record({
        actorId: params.actorId,
        action: 'assessment.completed',
        targetResource: `assessment:${assessmentId}`,
        outcome: 'success',
        correlationId: params.correlationId,
        metadata: {
          targetUrl: safeTargetUrl,
          profile: cleanProfile,
          durationMs,
          findingsCount: findings.length,
          scannersExecutedCount: scannersExecuted.length,
          scannersFailedCount: scannersFailed.length,
        },
      });

      const normalizeSev = (
        raw: unknown
      ): 'critical' | 'high' | 'medium' | 'low' | 'info' => {
        const s = String(raw ?? 'info').toLowerCase();
        if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') {
          return s;
        }
        return 'info';
      };

      const highestSev: 'critical' | 'high' | 'medium' | 'low' | 'info' =
        (severityCounts.critical ?? 0) > 0
          ? 'critical'
          : (severityCounts.high ?? 0) > 0
            ? 'high'
            : (severityCounts.medium ?? 0) > 0
              ? 'medium'
              : (severityCounts.low ?? 0) > 0
                ? 'low'
                : 'info';

      // Build deterministic finding operational events across all findings up to the
      // explicit configurable operational safety ceiling (default 1,000; never silently
      // truncated at 50). Unchanged findings from prior runs on the same target are
      // intentionally skipped per delta semantics and counted separately from truncation.
      const pendingFindingEvents: AssessmentLifecycleHookEvent[] = [];
      let createdCount = 0;
      let severityChangedCount = 0;
      let unchangedSkippedCount = 0;
      let truncatedCount = 0;

      for (let idx = 0; idx < findings.length; idx++) {
        const f = findings[idx];
        const fingerprint =
          String(f.fingerprint ?? '').trim() ||
          `${String(f.id ?? 'finding')}:${idx}`;
        const findingId = String(f.id ?? `finding_${idx}`).slice(0, 120);
        const sev = normalizeSev(f.severity);
        const prevSev = previousSeverities.get(fingerprint);

        if (prevSev && prevSev === sev) {
          unchangedSkippedCount += 1;
          continue;
        }

        if (pendingFindingEvents.length >= this.maxFindingEvents) {
          truncatedCount += 1;
          continue;
        }

        if (prevSev && prevSev !== sev) {
          severityChangedCount += 1;
          pendingFindingEvents.push({
            eventType: 'finding.severity_changed',
            eventId: `${assessmentId}:sev:${idx}:${findingId}`.slice(0, 100),
            severity: sev,
            actorId: params.actorId,
            correlationId: params.correlationId,
            data: buildFindingEventData({
              assessmentId,
              findingId,
              fingerprint,
              severity: sev,
              previousSeverity: prevSev,
              safeTargetUrl,
              finding: f,
            }),
          });
        } else {
          createdCount += 1;
          pendingFindingEvents.push({
            eventType: 'finding.created',
            eventId: `${assessmentId}:fnd:${idx}:${findingId}`.slice(0, 100),
            severity: sev,
            actorId: params.actorId,
            correlationId: params.correlationId,
            data: buildFindingEventData({
              assessmentId,
              findingId,
              fingerprint,
              severity: sev,
              safeTargetUrl,
              finding: f,
            }),
          });
        }
      }

      const findingEventSummary: AssessmentFindingEventSummary = {
        totalFindings: findings.length,
        producedCount: pendingFindingEvents.length,
        createdCount,
        severityChangedCount,
        unchangedSkippedCount,
        truncatedCount,
        complete: truncatedCount === 0,
        maxFindingEventsLimit: this.maxFindingEvents,
      };

      if (truncatedCount > 0) {
        this.auditLog.record({
          actorId: params.actorId,
          action: 'assessment.finding_events_truncated',
          targetResource: `assessment:${assessmentId}`,
          outcome: 'success',
          correlationId: params.correlationId,
          metadata: {
            totalFindings: findings.length,
            producedCount: pendingFindingEvents.length,
            truncatedCount,
            maxFindingEventsLimit: this.maxFindingEvents,
          },
        });
      }

      this.emitEventSafe({
        eventType: 'assessment.completed',
        eventId: `${assessmentId}:completed`,
        severity: highestSev,
        actorId: params.actorId,
        correlationId: params.correlationId,
        data: {
          assessmentId,
          targetUrl: safeTargetUrl,
          profile: cleanProfile,
          durationMs,
          findingsCount: findings.length,
          severityCounts,
          scannersExecutedCount: scannersExecuted.length,
          scannersFailedCount: scannersFailed.length,
          completedAt,
          findingEventsProduced: findingEventSummary.producedCount,
          findingEventsTruncated: findingEventSummary.truncatedCount,
          findingEventsComplete: findingEventSummary.complete,
          maxFindingEventsLimit: findingEventSummary.maxFindingEventsLimit,
        },
      });

      // Emit finding events in deterministic, bounded chunks yielding to the event loop
      // between chunks so large assessments (>100 findings) never block concurrent I/O
      // while still passing every event through the existing Stage 8O-A DeliveryEngine.
      for (let offset = 0; offset < pendingFindingEvents.length; offset += this.findingEventChunkSize) {
        const end = Math.min(offset + this.findingEventChunkSize, pendingFindingEvents.length);
        for (let i = offset; i < end; i++) {
          this.emitEventSafe(pendingFindingEvents[i]!);
        }
        if (end < pendingFindingEvents.length) {
          await new Promise<void>((resolve) => setImmediate(resolve));
        }
      }

      return {
        assessmentId,
        status: 'completed',
        replayedFromIdempotencyKey: false,
        report: sanitizedReport,
        findingEventSummary,
      };
    } catch (err) {
      if (err instanceof AssessmentLifecycleError) {
        throw err;
      }

      const durationMs = Math.max(0, Date.now() - startedMs);
      const completedAt = new Date().toISOString();

      if (handle.timedOut) {
        this.markTerminalFailure(
          assessmentId,
          'timed_out',
          completedAt,
          durationMs,
          'ASSESSMENT_TIMEOUT',
          `Assessment exceeded the configured timeout of ${this.assessmentTimeoutMs}ms.`
        );
        this.auditLog.record({
          actorId: params.actorId,
          action: 'assessment.timed_out',
          targetResource: `assessment:${assessmentId}`,
          outcome: 'timed_out',
          correlationId: params.correlationId,
          metadata: { durationMs },
        });
        this.emitEventSafe({
          eventType: 'assessment.failed',
          eventId: `${assessmentId}:timeout`,
          severity: 'high',
          actorId: params.actorId,
          correlationId: params.correlationId,
          data: {
            assessmentId,
            targetUrl: safeTargetUrl,
            profile: cleanProfile,
            durationMs,
            errorCode: 'ASSESSMENT_TIMEOUT',
            errorMessage: `Assessment exceeded the configured timeout of ${this.assessmentTimeoutMs}ms.`,
            timedOut: true,
          },
        });
        throw new AssessmentLifecycleError(
          'ASSESSMENT_TIMEOUT',
          504,
          `Assessment timed out after ${this.assessmentTimeoutMs}ms.`
        );
      }

      if (controller.signal.aborted) {
        this.markTerminalFailure(
          assessmentId,
          'cancelled',
          completedAt,
          durationMs,
          handle.cancelledByOperator ? 'CANCELLED_BY_OPERATOR' : 'CLIENT_CANCELLED',
          'Assessment was cancelled before completion.'
        );
        this.auditLog.record({
          actorId: params.actorId,
          action: 'assessment.cancelled',
          targetResource: `assessment:${assessmentId}`,
          outcome: 'cancelled',
          correlationId: params.correlationId,
          metadata: { durationMs, cancelledByOperator: handle.cancelledByOperator },
        });
        throw new AssessmentLifecycleError(
          'ASSESSMENT_CANCELLED',
          499,
          'Assessment was cancelled.'
        );
      }

      const safeErrMessage = redactSecretsInString(
        redactSecretString(err instanceof Error ? err.message : 'Assessment failed')
      ).slice(0, 300);
      const errCode =
        err && typeof err === 'object' && 'code' in err && typeof (err as { code?: unknown }).code === 'string'
          ? String((err as { code: string }).code).slice(0, 64)
          : 'ASSESSMENT_FAILED';

      this.markTerminalFailure(
        assessmentId,
        'failed',
        completedAt,
        durationMs,
        errCode,
        safeErrMessage
      );

      this.auditLog.record({
        actorId: params.actorId,
        action: 'assessment.failed',
        targetResource: `assessment:${assessmentId}`,
        outcome: 'failure',
        correlationId: params.correlationId,
        metadata: {
          durationMs,
          errorCode: errCode,
          errorMessage: safeErrMessage,
        },
      });

      this.emitEventSafe({
        eventType: 'assessment.failed',
        eventId: `${assessmentId}:failed`,
        severity: 'high',
        actorId: params.actorId,
        correlationId: params.correlationId,
        data: {
          assessmentId,
          targetUrl: safeTargetUrl,
          profile: cleanProfile,
          durationMs,
          errorCode: errCode,
          errorMessage: safeErrMessage,
          timedOut: false,
        },
      });

      throw err;
    } finally {
      clearTimeout(handle.timeoutHandle);
      if (params.externalSignal) {
        params.externalSignal.removeEventListener('abort', onExternalAbort);
      }
      this.activeRuns.delete(assessmentId);
      handle.resolveSettled();
    }
  }

  cancel(
    assessmentId: string,
    actorId: string,
    correlationId: string
  ): { cancelled: boolean; status: AssessmentLifecycleState | 'not_found' } {
    const active = this.activeRuns.get(assessmentId);
    if (active) {
      active.cancelledByOperator = true;
      active.controller.abort(new Error('CANCELLED_BY_OPERATOR'));
      this.auditLog.record({
        actorId,
        action: 'assessment.cancel_requested',
        targetResource: `assessment:${assessmentId}`,
        outcome: 'cancelled',
        correlationId,
      });
      return { cancelled: true, status: 'cancelled' };
    }

    const persisted = this.getAssessment(assessmentId);
    if (!persisted) {
      return { cancelled: false, status: 'not_found' };
    }
    return { cancelled: false, status: persisted.status };
  }

  async cancelAllActive(reason = 'SERVER_SHUTDOWN', waitTimeoutMs = 5000): Promise<number> {
    const handles = Array.from(this.activeRuns.values());
    if (handles.length === 0) return 0;
    for (const handle of handles) {
      handle.controller.abort(new Error(reason));
    }
    await Promise.race([
      Promise.allSettled(handles.map((h) => h.settledPromise)),
      new Promise<void>((resolve) => setTimeout(resolve, waitTimeoutMs)),
    ]);
    return handles.length;
  }

  listAssessments(options: {
    status?: AssessmentLifecycleState;
    limit?: number;
    offset?: number;
  } = {}): PersistedAssessmentSummary[] {
    if (!this.db.isOpen()) return [];
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (options.status) {
      clauses.push('status = ?');
      params.push(options.status);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(1, Number(options.limit ?? 50)), 200);
    const offset = Math.max(0, Number(options.offset ?? 0));

    const rows = this.db
      .getConnection()
      .prepare(
        `SELECT id, correlation_id, idempotency_key, target_url, profile, status, actor_id,
                created_at, started_at, completed_at, duration_ms, findings_count,
                severity_counts_json, scanners_executed_json, scanners_failed_json,
                error_code, error_message, expires_at
         FROM assessments
         ${where}
         ORDER BY created_at DESC, rowid DESC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset) as Array<Record<string, unknown>>;

    return rows.map((row) => this.mapSummaryRow(row));
  }

  getAssessment(assessmentId: string): PersistedAssessmentDetail | null {
    if (!this.db.isOpen()) return null;
    const row = this.db
      .getConnection()
      .prepare(
        `SELECT id, correlation_id, idempotency_key, target_url, profile, status, actor_id,
                created_at, started_at, completed_at, duration_ms, findings_count,
                severity_counts_json, scanners_executed_json, scanners_failed_json,
                error_code, error_message, expires_at, report_json
         FROM assessments
         WHERE id = ?`
      )
      .get(assessmentId) as Record<string, unknown> | undefined;

    if (!row) return null;
    const summary = this.mapSummaryRow(row);
    let report: Record<string, unknown> | null = null;
    if (typeof row.report_json === 'string' && row.report_json.length > 0) {
      try {
        report = JSON.parse(row.report_json) as Record<string, unknown>;
      } catch {
        report = null;
      }
    }
    return { ...summary, report };
  }

  deleteAssessment(
    assessmentId: string,
    actorId: string,
    correlationId: string
  ): { deleted: boolean; reason?: 'running' | 'not_found' } {
    if (this.activeRuns.has(assessmentId)) {
      return { deleted: false, reason: 'running' };
    }
    const existing = this.getAssessment(assessmentId);
    if (!existing) {
      return { deleted: false, reason: 'not_found' };
    }
    if (existing.status === 'queued' || existing.status === 'running') {
      return { deleted: false, reason: 'running' };
    }

    const deleted = this.db.deleteAssessment(assessmentId);
    if (deleted) {
      this.auditLog.record({
        actorId,
        action: 'assessment.deleted',
        targetResource: `assessment:${assessmentId}`,
        outcome: 'success',
        correlationId,
        metadata: {
          previousStatus: existing.status,
          findingsRemoved: existing.findingsCount,
        },
      });
    }
    return { deleted };
  }

  getStatusCounts(): Record<AssessmentLifecycleState, number> {
    const counts: Record<AssessmentLifecycleState, number> = {
      queued: 0,
      running: 0,
      completed: 0,
      failed: 0,
      cancelled: 0,
      timed_out: 0,
    };
    if (!this.db.isOpen()) return counts;
    const rows = this.db
      .getConnection()
      .prepare('SELECT status, COUNT(*) AS cnt FROM assessments GROUP BY status')
      .all() as Array<{ status: AssessmentLifecycleState; cnt: number }>;
    for (const row of rows) {
      if (row.status in counts) {
        counts[row.status] = Number(row.cnt ?? 0);
      }
    }
    return counts;
  }

  private persistCompletedAssessment(
    assessmentId: string,
    completedAt: string,
    durationMs: number,
    findings: Array<Record<string, unknown>>,
    severityCounts: Record<string, number>,
    scannersExecuted: string[],
    scannersFailed: string[],
    sanitizedReport: Record<string, unknown>
  ): void {
    if (!this.db.isOpen()) return;
    this.db.runInTransaction(() => {
      const conn = this.db.getConnection();
      conn
        .prepare(
          `UPDATE assessments
           SET status = 'completed',
               completed_at = ?,
               duration_ms = ?,
               findings_count = ?,
               severity_counts_json = ?,
               scanners_executed_json = ?,
               scanners_failed_json = ?,
               report_json = ?
           WHERE id = ?`
        )
        .run(
          completedAt,
          durationMs,
          findings.length,
          JSON.stringify(severityCounts),
          JSON.stringify(scannersExecuted),
          JSON.stringify(scannersFailed),
          JSON.stringify(sanitizedReport),
          assessmentId
        );

      const insertFinding = conn.prepare(
        `INSERT OR REPLACE INTO assessment_findings (
           assessment_id, fingerprint, finding_id, scanner_name, category,
           severity, status, result_status, affected_url, title, finding_json
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );

      findings.forEach((f, idx) => {
        const fingerprint =
          String(f.fingerprint ?? '').trim() ||
          `${String(f.id ?? 'finding')}:${idx}`;
        insertFinding.run(
          assessmentId,
          fingerprint.slice(0, 160),
          String(f.id ?? `finding_${idx}`).slice(0, 120),
          String(f.scanner_name ?? 'unknown').slice(0, 80),
          String(f.category ?? 'General').slice(0, 80),
          String(f.severity ?? 'info').slice(0, 24),
          String(f.status ?? 'needs_review').slice(0, 32),
          String(f.result_status ?? 'INCONCLUSIVE').slice(0, 32),
          String(f.affected_url ?? '').slice(0, 512),
          String(f.title ?? 'Untitled finding').slice(0, 240),
          JSON.stringify(f)
        );
      });
    });
  }

  private markTerminalFailure(
    assessmentId: string,
    status: 'failed' | 'cancelled' | 'timed_out',
    completedAt: string,
    durationMs: number,
    errorCode: string,
    errorMessage: string
  ): void {
    if (!this.db.isOpen()) return;
    try {
      this.db
        .getConnection()
        .prepare(
          `UPDATE assessments
           SET status = ?,
               completed_at = ?,
               duration_ms = ?,
               error_code = ?,
               error_message = ?
           WHERE id = ?`
        )
        .run(status, completedAt, durationMs, errorCode, errorMessage, assessmentId);
    } catch {
      // Avoid masking original error if DB is closing during shutdown
    }
  }

  private mapSummaryRow(row: Record<string, unknown>): PersistedAssessmentSummary {
    const parseJson = <T>(raw: unknown, fallback: T): T => {
      if (typeof raw !== 'string' || !raw) return fallback;
      try {
        return JSON.parse(raw) as T;
      } catch {
        return fallback;
      }
    };
    return {
      id: String(row.id),
      correlationId: String(row.correlation_id ?? ''),
      idempotencyKey: row.idempotency_key ? String(row.idempotency_key) : null,
      targetUrl: String(row.target_url ?? ''),
      profile: String(row.profile ?? 'passive'),
      status: String(row.status) as AssessmentLifecycleState,
      actorId: row.actor_id ? String(row.actor_id) : null,
      createdAt: String(row.created_at ?? ''),
      startedAt: row.started_at ? String(row.started_at) : null,
      completedAt: row.completed_at ? String(row.completed_at) : null,
      durationMs: row.duration_ms !== null && row.duration_ms !== undefined ? Number(row.duration_ms) : null,
      findingsCount: Number(row.findings_count ?? 0),
      severityCounts: parseJson<Record<string, number>>(row.severity_counts_json, {}),
      scannersExecuted: parseJson<string[]>(row.scanners_executed_json, []),
      scannersFailed: parseJson<string[]>(row.scanners_failed_json, []),
      errorCode: row.error_code ? String(row.error_code) : null,
      errorMessage: row.error_message ? String(row.error_message) : null,
      expiresAt: row.expires_at ? String(row.expires_at) : null,
    };
  }
}
