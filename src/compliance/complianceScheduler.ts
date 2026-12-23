import { randomUUID } from 'node:crypto';
import type { OperationalDatabase } from '../ops/database';
import type { AuditLogService } from '../ops/auditLog';
import { isValidIanaTimezone } from '../ops/backupScheduler';
import { getFrameworkById } from './frameworkCatalog';
import type { ComplianceEvaluationService } from './evaluationEngine';
import type { ComplianceDriftService } from './driftDetectionService';
import {
  ComplianceError,
  type ComplianceEvaluationSnapshot,
  type ComplianceFrameworkId,
} from './types';
import type {
  ComplianceDriftEvent,
  ComplianceScheduleInterval,
  ComplianceScheduleRecord,
  ComplianceScheduleRunRecord,
  ComplianceScheduleRunStatus,
  ComplianceScheduleRunTrigger,
  ComplianceSchedulerStatus,
  CreateComplianceScheduleInput,
  Stage9eAlertEmitter,
  UpdateComplianceScheduleInput,
} from './stage9eTypes';

const WEEKDAY_MAP: Record<string, number> = {
  Sun: 0,
  Mon: 1,
  Tue: 2,
  Wed: 3,
  Thu: 4,
  Fri: 5,
  Sat: 6,
};

interface ZonedParts {
  readonly year: number;
  readonly month: number;
  readonly day: number;
  readonly hour: number;
  readonly minute: number;
  readonly dayOfWeek: number;
}

function getZonedParts(date: Date, timezone: string): ZonedParts {
  const fmt = new Intl.DateTimeFormat('en-US', {
    timeZone: timezone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    weekday: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  });
  const parts = fmt.formatToParts(date);
  const get = (type: string) => parts.find((p) => p.type === type)?.value ?? '0';
  const rawHour = Number.parseInt(get('hour'), 10);
  return {
    year: Number.parseInt(get('year'), 10),
    month: Number.parseInt(get('month'), 10),
    day: Number.parseInt(get('day'), 10),
    hour: rawHour === 24 ? 0 : rawHour,
    minute: Number.parseInt(get('minute'), 10),
    dayOfWeek: WEEKDAY_MAP[get('weekday')] ?? 0,
  };
}

function daysInMonth(year: number, month1Based: number): number {
  return new Date(Date.UTC(year, month1Based, 0)).getUTCDate();
}

export function formatComplianceSlotKey(
  parts: ZonedParts,
  timezone: string
): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${parts.year}-${pad(parts.month)}-${pad(parts.day)}T${pad(parts.hour)}:${pad(parts.minute)}@${timezone}`;
}

function matchesComplianceSlot(
  parts: ZonedParts,
  spec: Pick<
    ComplianceScheduleRecord,
    'interval' | 'dayOfWeek' | 'dayOfMonth' | 'hour' | 'minute'
  >
): boolean {
  if (parts.hour !== spec.hour || parts.minute !== spec.minute) return false;
  if (spec.interval === 'weekly') {
    return parts.dayOfWeek === spec.dayOfWeek;
  }
  if (spec.interval === 'monthly') {
    const maxDay = daysInMonth(parts.year, parts.month);
    const effectiveDay = Math.min(spec.dayOfMonth, maxDay);
    return parts.day === effectiveDay;
  }
  return true;
}

/**
 * Pure IANA timezone next-run calculator supporting daily, weekly, and monthly
 * compliance intervals (with month-end clamping for 29th/30th/31st).
 */
export function computeNextComplianceRun(
  spec: Pick<
    ComplianceScheduleRecord,
    'enabled' | 'interval' | 'timezone' | 'dayOfWeek' | 'dayOfMonth' | 'hour' | 'minute'
  >,
  fromDate: Date = new Date()
): string | null {
  if (!spec.enabled || !isValidIanaTimezone(spec.timezone)) return null;
  const startMs = Math.floor(fromDate.getTime() / 60_000) * 60_000 + 60_000;
  const maxDays = spec.interval === 'monthly' ? 35 : spec.interval === 'weekly' ? 9 : 2;
  const limitMs = startMs + maxDays * 24 * 60 * 60 * 1000;

  let cursorMs = startMs;
  while (cursorMs <= limitMs) {
    const parts = getZonedParts(new Date(cursorMs), spec.timezone);
    if (matchesComplianceSlot(parts, spec)) {
      return new Date(cursorMs).toISOString();
    }
    if (parts.minute !== spec.minute) {
      const deltaMin = (spec.minute - parts.minute + 60) % 60 || 1;
      cursorMs += deltaMin * 60_000;
    } else if (parts.hour !== spec.hour) {
      // Advance 30 min steps to remain DST-safe across half-hour offset zones
      cursorMs += 30 * 60_000;
    } else {
      // Hour & minute match, wrong day — advance 12 hours to scan quickly
      cursorMs += 12 * 60 * 60 * 1000;
    }
  }
  return null;
}

/**
 * Computes the most recent elapsed schedule slot at or before `atDate`.
 */
export function computeLatestElapsedComplianceSlot(
  spec: Pick<
    ComplianceScheduleRecord,
    'enabled' | 'interval' | 'timezone' | 'dayOfWeek' | 'dayOfMonth' | 'hour' | 'minute'
  >,
  atDate: Date = new Date()
): { readonly slotAtIso: string; readonly slotKey: string } | null {
  if (!spec.enabled || !isValidIanaTimezone(spec.timezone)) return null;
  const endMs = Math.floor(atDate.getTime() / 60_000) * 60_000;
  const lookbackDays = spec.interval === 'monthly' ? 35 : spec.interval === 'weekly' ? 9 : 2;
  const minMs = endMs - lookbackDays * 24 * 60 * 60 * 1000;

  let cursorMs = endMs;
  while (cursorMs >= minMs) {
    const parts = getZonedParts(new Date(cursorMs), spec.timezone);
    if (matchesComplianceSlot(parts, spec)) {
      return {
        slotAtIso: new Date(cursorMs).toISOString(),
        slotKey: formatComplianceSlotKey(parts, spec.timezone),
      };
    }
    if (parts.minute !== spec.minute) {
      const backMin = (parts.minute - spec.minute + 60) % 60 || 1;
      cursorMs -= backMin * 60_000;
    } else if (parts.hour !== spec.hour) {
      cursorMs -= 30 * 60_000;
    } else {
      cursorMs -= 12 * 60 * 60 * 1000;
    }
  }
  return null;
}

interface ScheduleRow {
  id: string;
  name: string;
  framework_id: string;
  scope_label: string;
  scope_assessment_id: string | null;
  scope_target_url: string | null;
  interval: string;
  timezone: string;
  day_of_week: number;
  day_of_month: number;
  hour: number;
  minute: number;
  evidence_freshness_max_days: number;
  enabled: number;
  last_run_at: string | null;
  last_successful_evaluation_id: string | null;
  last_successful_at: string | null;
  last_slot_key: string | null;
  next_run_at: string | null;
  missed_schedule_count: number;
  consecutive_failures: number;
  created_by: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
  version: number;
}

interface ScheduleRunRow {
  id: string;
  schedule_id: string;
  framework_id: string;
  slot_key: string;
  trigger_type: string;
  status: string;
  evaluation_id: string | null;
  drift_events_detected: number;
  critical_regressions_detected: number;
  started_at: string;
  completed_at: string | null;
  error_message: string | null;
  correlation_id: string;
  actor_id: string;
}

function mapScheduleRow(row: ScheduleRow): ComplianceScheduleRecord {
  return {
    id: row.id,
    name: row.name,
    frameworkId: row.framework_id as ComplianceFrameworkId,
    scopeLabel: row.scope_label,
    scopeAssessmentId: row.scope_assessment_id,
    scopeTargetUrl: row.scope_target_url,
    interval: row.interval as ComplianceScheduleInterval,
    timezone: row.timezone,
    dayOfWeek: Number(row.day_of_week),
    dayOfMonth: Number(row.day_of_month),
    hour: Number(row.hour),
    minute: Number(row.minute),
    evidenceFreshnessMaxDays: Number(row.evidence_freshness_max_days),
    enabled: Boolean(row.enabled),
    lastRunAt: row.last_run_at,
    lastSuccessfulEvaluationId: row.last_successful_evaluation_id,
    lastSuccessfulAt: row.last_successful_at,
    lastSlotKey: row.last_slot_key,
    nextRunAt: row.next_run_at,
    missedScheduleCount: Number(row.missed_schedule_count ?? 0),
    consecutiveFailures: Number(row.consecutive_failures ?? 0),
    createdBy: row.created_by,
    updatedBy: row.updated_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    version: Number(row.version ?? 1),
  };
}

function mapScheduleRunRow(row: ScheduleRunRow): ComplianceScheduleRunRecord {
  return {
    id: row.id,
    scheduleId: row.schedule_id,
    frameworkId: row.framework_id as ComplianceFrameworkId,
    slotKey: row.slot_key,
    triggerType: row.trigger_type as ComplianceScheduleRunTrigger,
    status: row.status as ComplianceScheduleRunStatus,
    evaluationId: row.evaluation_id,
    driftEventsDetected: Number(row.drift_events_detected ?? 0),
    criticalRegressionsDetected: Number(row.critical_regressions_detected ?? 0),
    startedAt: row.started_at,
    completedAt: row.completed_at,
    errorMessage: row.error_message,
    correlationId: row.correlation_id,
    actorId: row.actor_id,
  };
}

export interface ComplianceSchedulerDeps {
  readonly db: OperationalDatabase;
  readonly auditLog: AuditLogService;
  readonly complianceService: ComplianceEvaluationService;
  readonly driftService: ComplianceDriftService;
  readonly emitAlert?: Stage9eAlertEmitter;
  readonly maxConcurrentEvaluations?: number;
  readonly tickIntervalMs?: number;
  readonly nowProvider?: () => Date;
}

export interface ExecutedScheduleResult {
  readonly run: ComplianceScheduleRunRecord;
  readonly evaluation: ComplianceEvaluationSnapshot | null;
  readonly driftEvents: readonly ComplianceDriftEvent[];
  readonly skippedDuplicate: boolean;
}

/**
 * Stage 9E Continuous Compliance Scheduler.
 *
 * - Persists recurring schedules and per-slot execution records in SQLite (restart-safe).
 * - Prevents duplicate execution via in-memory active-slot tracking AND SQLite `UNIQUE(schedule_id, slot_key)`.
 * - Enforces bounded evaluation concurrency and graceful cancellation on shutdown.
 * - Reuses the authoritative deterministic Stage 9D `ComplianceEvaluationService.runEvaluation()`
 *   verbatim — never alters compliance scoring or conclusions.
 * - Automatically executes Stage 9E drift detection comparing consecutive persisted snapshots.
 */
export class ComplianceScheduler {
  private readonly db: OperationalDatabase;
  private readonly auditLog: AuditLogService;
  private readonly complianceService: ComplianceEvaluationService;
  private readonly driftService: ComplianceDriftService;
  private emitAlert?: Stage9eAlertEmitter;
  private readonly maxConcurrentEvaluations: number;
  private readonly tickIntervalMs: number;
  private readonly nowProvider: () => Date;

  private timer: ReturnType<typeof setInterval> | null = null;
  private running = false;
  private stopping = false;
  private readonly activeSlots = new Set<string>();
  private readonly activePromises = new Set<Promise<unknown>>();
  private recoveredInterruptedOnBoot = 0;
  private lastTickAt: string | null = null;

  constructor(deps: ComplianceSchedulerDeps) {
    this.db = deps.db;
    this.auditLog = deps.auditLog;
    this.complianceService = deps.complianceService;
    this.driftService = deps.driftService;
    this.emitAlert = deps.emitAlert;
    this.maxConcurrentEvaluations = Math.max(
      1,
      Math.min(8, Math.floor(deps.maxConcurrentEvaluations ?? 2))
    );
    this.tickIntervalMs = Math.max(5_000, Math.floor(deps.tickIntervalMs ?? 60_000));
    this.nowProvider = deps.nowProvider ?? (() => new Date());
  }

  setAlertEmitter(emitter: Stage9eAlertEmitter | undefined): void {
    this.emitAlert = emitter;
  }

  /**
   * Startup crash recovery: converts any prior `running` rows to `interrupted` so
   * interrupted slots never block future schedules or silently hang.
   */
  recoverInterruptedRuns(): number {
    if (!this.db.isOpen()) return 0;
    const nowIso = this.nowProvider().toISOString();
    const res = this.db
      .getConnection()
      .prepare(
        `UPDATE compliance_schedule_runs
         SET status = 'interrupted',
             completed_at = ?,
             error_message = COALESCE(error_message, 'Process restarted while scheduled compliance evaluation was running.')
         WHERE status = 'running'`
      )
      .run(nowIso);
    const count = Number(res.changes ?? 0);
    this.recoveredInterruptedOnBoot += count;
    if (count > 0) {
      try {
        this.auditLog.record({
          actorId: 'system:compliance-scheduler',
          action: 'compliance.schedule.interrupted_recovered',
          operationCategory: 'compliance_scheduling',
          targetResource: 'compliance_scheduler:boot',
          outcome: 'success',
          correlationId: 'boot',
          metadata: { recoveredCount: count },
        });
      } catch {
        // Non-fatal boot audit
      }
    }
    return count;
  }

  start(): void {
    if (this.running) return;
    this.stopping = false;
    this.running = true;
    this.recoverInterruptedRuns();
    this.timer = setInterval(() => {
      if (this.stopping || !this.db.isOpen()) return;
      void this.tick();
    }, this.tickIntervalMs);
    this.timer.unref?.();
  }

  async stop(timeoutMs = 4000): Promise<{ readonly drained: boolean; readonly remaining: number }> {
    this.stopping = true;
    this.running = false;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    if (this.activePromises.size === 0) {
      return { drained: true, remaining: 0 };
    }
    const waitAll = Promise.allSettled(Array.from(this.activePromises));
    const timerPromise = new Promise<'timeout'>((resolve) =>
      setTimeout(() => resolve('timeout'), Math.max(100, timeoutMs))
    );
    const race = await Promise.race([waitAll.then(() => 'done' as const), timerPromise]);
    return {
      drained: race === 'done',
      remaining: this.activePromises.size,
    };
  }

  isRunning(): boolean {
    return this.running;
  }

  getActiveCount(): number {
    return this.activePromises.size;
  }

  getStatus(): ComplianceSchedulerStatus {
    const schedules = this.db.isOpen() ? this.listSchedules() : [];
    return {
      running: this.running,
      activeEvaluationsCount: this.activePromises.size,
      maxConcurrentEvaluations: this.maxConcurrentEvaluations,
      totalSchedules: schedules.length,
      enabledSchedules: schedules.filter((s) => s.enabled).length,
      schedulesWithMissedRuns: schedules.filter((s) => s.missedScheduleCount > 0).length,
      recoveredInterruptedOnBoot: this.recoveredInterruptedOnBoot,
      lastTickAt: this.lastTickAt,
    };
  }

  // ============================================================================
  // Schedule CRUD
  // ============================================================================

  createSchedule(
    actorUsername: string,
    input: CreateComplianceScheduleInput,
    correlationId: string = randomUUID()
  ): ComplianceScheduleRecord {
    const name = String(input.name ?? '').trim();
    if (name.length < 3 || name.length > 140) {
      throw new ComplianceError(
        'INVALID_SCHEDULE_NAME',
        'Schedule name must be between 3 and 140 characters.',
        400
      );
    }
    const framework = getFrameworkById(input.frameworkId);
    if (!framework) {
      throw new ComplianceError(
        'UNKNOWN_FRAMEWORK',
        `Compliance framework "${String(input.frameworkId)}" does not exist.`,
        400
      );
    }
    const interval = input.interval;
    if (interval !== 'daily' && interval !== 'weekly' && interval !== 'monthly') {
      throw new ComplianceError(
        'INVALID_INTERVAL',
        'Schedule interval must be daily, weekly, or monthly.',
        400
      );
    }
    const timezone = String(input.timezone ?? 'UTC').trim() || 'UTC';
    if (!isValidIanaTimezone(timezone)) {
      throw new ComplianceError(
        'INVALID_TIMEZONE',
        `Invalid IANA timezone "${timezone}".`,
        400
      );
    }
    const dayOfWeek = Math.max(0, Math.min(6, Math.floor(input.dayOfWeek ?? 1)));
    const dayOfMonth = Math.max(1, Math.min(31, Math.floor(input.dayOfMonth ?? 1)));
    const hour = Math.max(0, Math.min(23, Math.floor(input.hour ?? 2)));
    const minute = Math.max(0, Math.min(59, Math.floor(input.minute ?? 0)));
    const evidenceFreshnessMaxDays = Math.max(
      1,
      Math.min(365, Math.floor(input.evidenceFreshnessMaxDays ?? 30))
    );
    const enabled = input.enabled !== false;
    const scopeLabel = String(input.scopeLabel ?? 'Enterprise Wide').trim().slice(0, 140) || 'Enterprise Wide';
    const scopeAssessmentId = input.scopeAssessmentId ? String(input.scopeAssessmentId).trim() : null;
    const scopeTargetUrl = input.scopeTargetUrl ? String(input.scopeTargetUrl).trim().slice(0, 300) : null;

    const now = this.nowProvider();
    const nowIso = now.toISOString();
    const nextRunAt = computeNextComplianceRun(
      { enabled, interval, timezone, dayOfWeek, dayOfMonth, hour, minute },
      now
    );
    const id = `csched_${randomUUID().replace(/-/g, '')}`;

    this.auditLog.recordCritical({
      actorId: actorUsername,
      action: 'compliance.schedule.created',
      operationCategory: 'compliance_scheduling',
      targetResource: `compliance_schedule:${id}`,
      targetType: 'compliance_schedule',
      targetId: id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:scheduler',
      correlationId,
      beforeState: null,
      afterState: {
        id,
        name,
        frameworkId: framework.id,
        interval,
        timezone,
        enabled,
        evidenceFreshnessMaxDays,
        nextRunAt,
      },
      metadata: { scopeLabel, scopeAssessmentId },
    });

    this.db.runInTransaction(() => {
      this.db
        .getConnection()
        .prepare(
          `INSERT INTO compliance_schedules (
             id, name, framework_id, scope_label, scope_assessment_id, scope_target_url,
             interval, timezone, day_of_week, day_of_month, hour, minute,
             evidence_freshness_max_days, enabled, next_run_at,
             created_by, updated_by, created_at, updated_at, version
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`
        )
        .run(
          id,
          name,
          framework.id,
          scopeLabel,
          scopeAssessmentId,
          scopeTargetUrl,
          interval,
          timezone,
          dayOfWeek,
          dayOfMonth,
          hour,
          minute,
          evidenceFreshnessMaxDays,
          enabled ? 1 : 0,
          nextRunAt,
          actorUsername,
          actorUsername,
          nowIso,
          nowIso
        );
    });

    return this.getScheduleById(id)!;
  }

  updateSchedule(
    id: string,
    actorUsername: string,
    input: UpdateComplianceScheduleInput,
    correlationId: string = randomUUID()
  ): ComplianceScheduleRecord {
    const existing = this.getScheduleById(id);
    if (!existing) {
      throw new ComplianceError(
        'SCHEDULE_NOT_FOUND',
        `Compliance schedule "${id}" was not found.`,
        404
      );
    }
    if (
      input.expectedVersion !== undefined &&
      input.expectedVersion !== existing.version
    ) {
      throw new ComplianceError(
        'VERSION_CONFLICT',
        `Compliance schedule "${id}" was modified concurrently (expected v${input.expectedVersion}, actual v${existing.version}).`,
        409
      );
    }

    const name = input.name !== undefined ? String(input.name).trim() : existing.name;
    if (name.length < 3 || name.length > 140) {
      throw new ComplianceError(
        'INVALID_SCHEDULE_NAME',
        'Schedule name must be between 3 and 140 characters.',
        400
      );
    }
    const interval = input.interval ?? existing.interval;
    if (interval !== 'daily' && interval !== 'weekly' && interval !== 'monthly') {
      throw new ComplianceError(
        'INVALID_INTERVAL',
        'Schedule interval must be daily, weekly, or monthly.',
        400
      );
    }
    const timezone = input.timezone !== undefined ? String(input.timezone).trim() : existing.timezone;
    if (!isValidIanaTimezone(timezone)) {
      throw new ComplianceError('INVALID_TIMEZONE', `Invalid IANA timezone "${timezone}".`, 400);
    }
    const dayOfWeek =
      input.dayOfWeek !== undefined
        ? Math.max(0, Math.min(6, Math.floor(input.dayOfWeek)))
        : existing.dayOfWeek;
    const dayOfMonth =
      input.dayOfMonth !== undefined
        ? Math.max(1, Math.min(31, Math.floor(input.dayOfMonth)))
        : existing.dayOfMonth;
    const hour =
      input.hour !== undefined ? Math.max(0, Math.min(23, Math.floor(input.hour))) : existing.hour;
    const minute =
      input.minute !== undefined
        ? Math.max(0, Math.min(59, Math.floor(input.minute)))
        : existing.minute;
    const evidenceFreshnessMaxDays =
      input.evidenceFreshnessMaxDays !== undefined
        ? Math.max(1, Math.min(365, Math.floor(input.evidenceFreshnessMaxDays)))
        : existing.evidenceFreshnessMaxDays;
    const enabled = input.enabled !== undefined ? Boolean(input.enabled) : existing.enabled;
    const scopeLabel =
      input.scopeLabel !== undefined
        ? String(input.scopeLabel).trim().slice(0, 140) || 'Enterprise Wide'
        : existing.scopeLabel;
    const scopeAssessmentId =
      input.scopeAssessmentId !== undefined
        ? input.scopeAssessmentId
          ? String(input.scopeAssessmentId).trim()
          : null
        : existing.scopeAssessmentId;
    const scopeTargetUrl =
      input.scopeTargetUrl !== undefined
        ? input.scopeTargetUrl
          ? String(input.scopeTargetUrl).trim().slice(0, 300)
          : null
        : existing.scopeTargetUrl;

    const now = this.nowProvider();
    const nowIso = now.toISOString();
    const nextRunAt = computeNextComplianceRun(
      { enabled, interval, timezone, dayOfWeek, dayOfMonth, hour, minute },
      now
    );
    const nextVersion = existing.version + 1;

    this.auditLog.recordCritical({
      actorId: actorUsername,
      action: 'compliance.schedule.updated',
      operationCategory: 'compliance_scheduling',
      targetResource: `compliance_schedule:${id}`,
      targetType: 'compliance_schedule',
      targetId: id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:scheduler',
      correlationId,
      beforeState: {
        name: existing.name,
        interval: existing.interval,
        timezone: existing.timezone,
        enabled: existing.enabled,
        version: existing.version,
      },
      afterState: {
        name,
        interval,
        timezone,
        enabled,
        evidenceFreshnessMaxDays,
        nextRunAt,
        version: nextVersion,
      },
    });

    const res = this.db
      .getConnection()
      .prepare(
        `UPDATE compliance_schedules
         SET name = ?, scope_label = ?, scope_assessment_id = ?, scope_target_url = ?,
             interval = ?, timezone = ?, day_of_week = ?, day_of_month = ?,
             hour = ?, minute = ?, evidence_freshness_max_days = ?, enabled = ?,
             next_run_at = ?, updated_by = ?, updated_at = ?, version = ?
         WHERE id = ? AND version = ?`
      )
      .run(
        name,
        scopeLabel,
        scopeAssessmentId,
        scopeTargetUrl,
        interval,
        timezone,
        dayOfWeek,
        dayOfMonth,
        hour,
        minute,
        evidenceFreshnessMaxDays,
        enabled ? 1 : 0,
        nextRunAt,
        actorUsername,
        nowIso,
        nextVersion,
        id,
        existing.version
      );

    if (Number(res.changes ?? 0) === 0) {
      throw new ComplianceError(
        'VERSION_CONFLICT',
        `Compliance schedule "${id}" was modified concurrently.`,
        409
      );
    }
    return this.getScheduleById(id)!;
  }

  deleteSchedule(
    id: string,
    actorUsername: string,
    correlationId: string = randomUUID()
  ): void {
    const existing = this.getScheduleById(id);
    if (!existing) {
      throw new ComplianceError(
        'SCHEDULE_NOT_FOUND',
        `Compliance schedule "${id}" was not found.`,
        404
      );
    }

    this.auditLog.recordCritical({
      actorId: actorUsername,
      action: 'compliance.schedule.deleted',
      operationCategory: 'compliance_scheduling',
      targetResource: `compliance_schedule:${id}`,
      targetType: 'compliance_schedule',
      targetId: id,
      outcome: 'success',
      authorizationDecision: 'allowed',
      sourceComponent: 'compliance:scheduler',
      correlationId,
      beforeState: {
        name: existing.name,
        frameworkId: existing.frameworkId,
        interval: existing.interval,
      },
      afterState: null,
    });

    this.db
      .getConnection()
      .prepare('DELETE FROM compliance_schedules WHERE id = ?')
      .run(id);
  }

  getScheduleById(id: string): ComplianceScheduleRecord | null {
    const row = this.db
      .getConnection()
      .prepare('SELECT * FROM compliance_schedules WHERE id = ?')
      .get(id) as unknown as ScheduleRow | undefined;
    return row ? mapScheduleRow(row) : null;
  }

  listSchedules(frameworkId?: ComplianceFrameworkId): ComplianceScheduleRecord[] {
    const rows = frameworkId
      ? (this.db
          .getConnection()
          .prepare(
            'SELECT * FROM compliance_schedules WHERE framework_id = ? ORDER BY created_at DESC'
          )
          .all(frameworkId) as unknown as ScheduleRow[])
      : (this.db
          .getConnection()
          .prepare('SELECT * FROM compliance_schedules ORDER BY created_at DESC')
          .all() as unknown as ScheduleRow[]);
    return rows.map(mapScheduleRow);
  }

  listRuns(scheduleId?: string, limit = 50): ComplianceScheduleRunRecord[] {
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    const rows = scheduleId
      ? (this.db
          .getConnection()
          .prepare(
            `SELECT * FROM compliance_schedule_runs
             WHERE schedule_id = ?
             ORDER BY started_at DESC
             LIMIT ?`
          )
          .all(scheduleId, safeLimit) as unknown as ScheduleRunRow[])
      : (this.db
          .getConnection()
          .prepare(
            `SELECT * FROM compliance_schedule_runs
             ORDER BY started_at DESC
             LIMIT ?`
          )
          .all(safeLimit) as unknown as ScheduleRunRow[]);
    return rows.map(mapScheduleRunRow);
  }

  // ============================================================================
  // Scheduling Tick, Missed-Schedule Detection & Duplicate-Safe Execution
  // ============================================================================

  /**
   * Evaluates all enabled schedules at `atDate` (defaults to `nowProvider()`),
   * detects missed schedule slots, respects concurrency caps, and executes due evaluations.
   */
  async tick(atDate: Date = this.nowProvider()): Promise<ExecutedScheduleResult[]> {
    if (this.stopping || !this.db.isOpen()) return [];
    this.lastTickAt = atDate.toISOString();
    const enabledSchedules = this.listSchedules().filter((s) => s.enabled);
    const results: ExecutedScheduleResult[] = [];

    for (const schedule of enabledSchedules) {
      if (this.stopping) break;
      if (this.activePromises.size >= this.maxConcurrentEvaluations) {
        break;
      }

      const elapsed = computeLatestElapsedComplianceSlot(schedule, atDate);
      if (!elapsed) continue;

      // Never trigger a slot that occurred strictly before the schedule was created
      if (Date.parse(elapsed.slotAtIso) < Date.parse(schedule.createdAt)) {
        continue;
      }

      // Already recorded (completed, running, missed, failed) for this exact slot
      const existingSlot = this.db
        .getConnection()
        .prepare(
          'SELECT id FROM compliance_schedule_runs WHERE schedule_id = ? AND slot_key = ?'
        )
        .get(schedule.id, elapsed.slotKey) as { id?: string } | undefined;
      if (existingSlot?.id) {
        continue;
      }

      const lagMs = atDate.getTime() - Date.parse(elapsed.slotAtIso);
      const isMissed = lagMs > Math.max(this.tickIntervalMs * 2, 120_000);

      if (isMissed) {
        this.recordMissedScheduleSignal(schedule, elapsed.slotKey, elapsed.slotAtIso, atDate);
      }

      const promise = this.executeScheduleSlot(schedule, {
        slotKey: elapsed.slotKey,
        triggerType: isMissed ? 'missed_recovery' : 'scheduled',
        actorId: 'system:compliance-scheduler',
        correlationId: `csched-${randomUUID().slice(0, 8)}`,
        atDate,
      });

      this.activePromises.add(promise);
      try {
        const res = await promise;
        results.push(res);
      } finally {
        this.activePromises.delete(promise);
      }
    }

    return results;
  }

  /**
   * Manually triggers an immediate run of a persisted schedule (uses unique manual slot key).
   */
  async triggerScheduleNow(
    scheduleId: string,
    actorUsername: string,
    correlationId: string = randomUUID()
  ): Promise<ExecutedScheduleResult> {
    const schedule = this.getScheduleById(scheduleId);
    if (!schedule) {
      throw new ComplianceError(
        'SCHEDULE_NOT_FOUND',
        `Compliance schedule "${scheduleId}" was not found.`,
        404
      );
    }
    if (this.activePromises.size >= this.maxConcurrentEvaluations) {
      throw new ComplianceError(
        'SCHEDULER_CONCURRENCY_LIMIT',
        `Compliance scheduler concurrency limit (${this.maxConcurrentEvaluations}) reached. Retry shortly.`,
        429
      );
    }
    const now = this.nowProvider();
    const slotKey = `manual:${now.toISOString()}:${randomUUID().slice(0, 6)}`;
    const promise = this.executeScheduleSlot(schedule, {
      slotKey,
      triggerType: 'manual',
      actorId: actorUsername,
      correlationId,
      atDate: now,
    });
    this.activePromises.add(promise);
    try {
      return await promise;
    } finally {
      this.activePromises.delete(promise);
    }
  }

  private recordMissedScheduleSignal(
    schedule: ComplianceScheduleRecord,
    slotKey: string,
    slotAtIso: string,
    atDate: Date
  ): void {
    const nowIso = atDate.toISOString();
    const correlationId = `missed-${randomUUID().slice(0, 8)}`;
    this.db
      .getConnection()
      .prepare(
        `UPDATE compliance_schedules
         SET missed_schedule_count = missed_schedule_count + 1,
             updated_at = ?
         WHERE id = ?`
      )
      .run(nowIso, schedule.id);

    this.auditLog.record({
      actorId: 'system:compliance-scheduler',
      action: 'compliance.schedule.missed_detected',
      operationCategory: 'compliance_scheduling',
      targetResource: `compliance_schedule:${schedule.id}`,
      targetType: 'compliance_schedule',
      targetId: schedule.id,
      outcome: 'failure',
      authorizationDecision: 'not_applicable',
      sourceComponent: 'compliance:scheduler',
      correlationId,
      metadata: {
        scheduleName: schedule.name,
        frameworkId: schedule.frameworkId,
        slotKey,
        scheduledSlotAt: slotAtIso,
        detectedAt: nowIso,
      },
    });

    if (this.emitAlert) {
      this.emitAlert({
        ruleId: 'compliance_schedule_missed',
        resourceKey: `${schedule.id}:${slotKey}`,
        severityOverride: 'warning',
        title: `Compliance Schedule Missed: ${schedule.name}`,
        message: `Scheduled ${schedule.interval} evaluation for ${schedule.frameworkId} missed slot ${slotKey} (scheduled ${slotAtIso}); initiating restart-safe catch-up evaluation.`,
        correlationId,
        actorId: 'system:compliance-scheduler',
        metadata: {
          scheduleId: schedule.id,
          frameworkId: schedule.frameworkId,
          slotKey,
          slotAtIso,
        },
      });
    }
  }

  private async executeScheduleSlot(
    schedule: ComplianceScheduleRecord,
    opts: {
      readonly slotKey: string;
      readonly triggerType: ComplianceScheduleRunTrigger;
      readonly actorId: string;
      readonly correlationId: string;
      readonly atDate: Date;
    }
  ): Promise<ExecutedScheduleResult> {
    const activeKey = `${schedule.id}::${opts.slotKey}`;
    if (this.activeSlots.has(activeKey)) {
      const existingRow = this.db
        .getConnection()
        .prepare(
          'SELECT * FROM compliance_schedule_runs WHERE schedule_id = ? AND slot_key = ?'
        )
        .get(schedule.id, opts.slotKey) as unknown as ScheduleRunRow | undefined;
      return {
        run: existingRow
          ? mapScheduleRunRow(existingRow)
          : {
              id: 'duplicate_skipped',
              scheduleId: schedule.id,
              frameworkId: schedule.frameworkId,
              slotKey: opts.slotKey,
              triggerType: opts.triggerType,
              status: 'running',
              evaluationId: null,
              driftEventsDetected: 0,
              criticalRegressionsDetected: 0,
              startedAt: opts.atDate.toISOString(),
              completedAt: null,
              errorMessage: null,
              correlationId: opts.correlationId,
              actorId: opts.actorId,
            },
        evaluation: null,
        driftEvents: [],
        skippedDuplicate: true,
      };
    }

    this.activeSlots.add(activeKey);
    const runId = `csrun_${randomUUID().replace(/-/g, '')}`;
    const startedAt = opts.atDate.toISOString();

    try {
      // Atomic slot claim guarded by SQLite UNIQUE(schedule_id, slot_key)
      try {
        this.db
          .getConnection()
          .prepare(
            `INSERT INTO compliance_schedule_runs (
               id, schedule_id, framework_id, slot_key, trigger_type, status,
               started_at, correlation_id, actor_id
             ) VALUES (?, ?, ?, ?, ?, 'running', ?, ?, ?)`
          )
          .run(
            runId,
            schedule.id,
            schedule.frameworkId,
            opts.slotKey,
            opts.triggerType,
            startedAt,
            opts.correlationId,
            opts.actorId
          );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.toLowerCase().includes('unique')) {
          const existingRow = this.db
            .getConnection()
            .prepare(
              'SELECT * FROM compliance_schedule_runs WHERE schedule_id = ? AND slot_key = ?'
            )
            .get(schedule.id, opts.slotKey) as unknown as ScheduleRunRow | undefined;
          return {
            run: existingRow
              ? mapScheduleRunRow(existingRow)
              : {
                  id: runId,
                  scheduleId: schedule.id,
                  frameworkId: schedule.frameworkId,
                  slotKey: opts.slotKey,
                  triggerType: opts.triggerType,
                  status: 'completed',
                  evaluationId: null,
                  driftEventsDetected: 0,
                  criticalRegressionsDetected: 0,
                  startedAt,
                  completedAt: startedAt,
                  errorMessage: null,
                  correlationId: opts.correlationId,
                  actorId: opts.actorId,
                },
            evaluation: null,
            driftEvents: [],
            skippedDuplicate: true,
          };
        }
        throw err;
      }

      if (this.stopping) {
        const cancelledAt = this.nowProvider().toISOString();
        this.db
          .getConnection()
          .prepare(
            `UPDATE compliance_schedule_runs
             SET status = 'cancelled', completed_at = ?, error_message = 'Scheduler stopping before evaluation started.'
             WHERE id = ?`
          )
          .run(cancelledAt, runId);
        const cancelledRow = this.db
          .getConnection()
          .prepare('SELECT * FROM compliance_schedule_runs WHERE id = ?')
          .get(runId) as unknown as ScheduleRunRow;
        return {
          run: mapScheduleRunRow(cancelledRow),
          evaluation: null,
          driftEvents: [],
          skippedDuplicate: false,
        };
      }

      // Capture immediately preceding snapshot for this framework BEFORE running the new evaluation
      const latestMeta = this.complianceService.listEvaluations({
        frameworkId: schedule.frameworkId,
        limit: 1,
      })[0];
      const previousEvaluation = latestMeta
        ? this.complianceService.getEvaluationById(latestMeta.id)
        : null;

      // Strictly reuse Stage 9D deterministic evaluation engine verbatim (includeSimulated: false)
      const evaluation = this.complianceService.evaluateFramework({
        frameworkId: schedule.frameworkId,
        scopeLabel: schedule.scopeLabel,
        assessmentId: schedule.scopeAssessmentId,
        targetUrl: schedule.scopeTargetUrl,
        evidenceFreshnessMaxDays: schedule.evidenceFreshnessMaxDays,
        includeSimulated: false,
        evaluatedBy: opts.actorId,
        correlationId: opts.correlationId,
      });

      const driftEvents = this.driftService.detectAndRecordDrift(
        previousEvaluation,
        evaluation,
        {
          actorId: opts.actorId,
          correlationId: opts.correlationId,
        }
      );

      const criticalCount = driftEvents.filter(
        (d) =>
          d.driftType === 'critical_control_regression' ||
          d.driftType === 'partial_to_non_compliant'
      ).length;

      const completedAt = this.nowProvider().toISOString();
      const nextRunAt = computeNextComplianceRun(schedule, this.nowProvider());

      this.db.runInTransaction(() => {
        this.db
          .getConnection()
          .prepare(
            `UPDATE compliance_schedule_runs
             SET status = 'completed',
                 evaluation_id = ?,
                 drift_events_detected = ?,
                 critical_regressions_detected = ?,
                 completed_at = ?
             WHERE id = ?`
          )
          .run(evaluation.id, driftEvents.length, criticalCount, completedAt, runId);

        this.db
          .getConnection()
          .prepare(
            `UPDATE compliance_schedules
             SET last_run_at = ?,
                 last_successful_evaluation_id = ?,
                 last_successful_at = ?,
                 last_slot_key = ?,
                 next_run_at = ?,
                 consecutive_failures = 0,
                 updated_at = ?
             WHERE id = ?`
          )
          .run(
            completedAt,
            evaluation.id,
            completedAt,
            opts.slotKey,
            nextRunAt,
            completedAt,
            schedule.id
          );
      });

      const finalRow = this.db
        .getConnection()
        .prepare('SELECT * FROM compliance_schedule_runs WHERE id = ?')
        .get(runId) as unknown as ScheduleRunRow;

      return {
        run: mapScheduleRunRow(finalRow),
        evaluation,
        driftEvents,
        skippedDuplicate: false,
      };
    } catch (err) {
      const errorMessage = err instanceof Error ? err.message : String(err);
      const failedAt = this.nowProvider().toISOString();
      const nextRunAt = computeNextComplianceRun(schedule, this.nowProvider());

      this.db.runInTransaction(() => {
        this.db
          .getConnection()
          .prepare(
            `UPDATE compliance_schedule_runs
             SET status = 'failed',
                 completed_at = ?,
                 error_message = ?
             WHERE id = ?`
          )
          .run(failedAt, errorMessage.slice(0, 500), runId);

        this.db
          .getConnection()
          .prepare(
            `UPDATE compliance_schedules
             SET last_run_at = ?,
                 next_run_at = ?,
                 consecutive_failures = consecutive_failures + 1,
                 updated_at = ?
             WHERE id = ?`
          )
          .run(failedAt, nextRunAt, failedAt, schedule.id);
      });

      this.auditLog.record({
        actorId: opts.actorId,
        action: 'compliance.schedule.run_failed',
        operationCategory: 'compliance_scheduling',
        targetResource: `compliance_schedule:${schedule.id}`,
        targetType: 'compliance_schedule',
        targetId: schedule.id,
        outcome: 'failure',
        authorizationDecision: 'allowed',
        sourceComponent: 'compliance:scheduler',
        correlationId: opts.correlationId,
        metadata: {
          runId,
          slotKey: opts.slotKey,
          errorMessage: errorMessage.slice(0, 300),
        },
      });

      const failedRow = this.db
        .getConnection()
        .prepare('SELECT * FROM compliance_schedule_runs WHERE id = ?')
        .get(runId) as unknown as ScheduleRunRow;

      return {
        run: mapScheduleRunRow(failedRow),
        evaluation: null,
        driftEvents: [],
        skippedDuplicate: false,
      };
    } finally {
      this.activeSlots.delete(activeKey);
    }
  }
}
