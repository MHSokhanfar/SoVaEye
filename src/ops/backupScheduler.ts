import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { OperationalDatabase } from './database';
import type { AuditLogService } from './auditLog';
import type { ProviderSecretVault } from '../ai/secretVault';
import {
  createDatabaseBackup,
  listDatabaseBackups,
  resolveBackupPath,
} from './backupManager';
import {
  applyBackupRetentionPolicy,
  getBackupRetentionPolicy,
  writeFileAtomically,
} from './backupRetention';
import type { BackupRestoreCoordinator } from './restoreCoordinator';
import type { BackupReplicationManager } from './backupReplication';
import { BackupOperationError } from './backupTypes';
import {
  BACKUP_SCHEDULE_HISTORY_FILE,
  BACKUP_SCHEDULE_SETTINGS_KEY,
  BACKUP_SCHEDULER_LOCK_FILE,
  DEFAULT_BACKUP_SCHEDULE_CONFIG,
  type BackupScheduleConfig,
  type BackupScheduleConfigInput,
  type BackupSchedulerStatus,
  type ScheduledBackupRunRecord,
  type ScheduledBackupRunTrigger,
} from './backupStage9bTypes';

const MAX_SCHEDULE_HISTORY_ENTRIES = 200;
const MIN_EXECUTION_TIMEOUT_MS = 10_000;
const MAX_EXECUTION_TIMEOUT_MS = 600_000;

/**
 * In-process singleton guard keyed by canonical `backupDir` so duplicate independent
 * scheduler instances can never run against the same backup directory.
 */
const ACTIVE_SCHEDULERS_BY_DIR = new Set<string>();

interface SchedulerLeaseFile {
  readonly instanceId: string;
  readonly pid: number;
  readonly acquiredAt: string;
  readonly heartbeatAt: string;
}

export function isValidIanaTimezone(timezone: string): boolean {
  if (typeof timezone !== 'string' || !timezone.trim() || timezone.length > 80) {
    return false;
  }
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: timezone.trim() }).format(new Date());
    return true;
  } catch {
    return false;
  }
}

interface ZonedDateParts {
  readonly year: number;
  readonly month: number;
  readonly day: number;
  readonly hour: number;
  readonly minute: number;
  readonly dayOfWeek: number; // 0 = Sun .. 6 = Sat
}

const WEEKDAY_MAP: Record<string, number> = {
  Sun: 0,
  Mon: 1,
  Tue: 2,
  Wed: 3,
  Thu: 4,
  Fri: 5,
  Sat: 6,
};

function getZonedDateParts(date: Date, timezone: string): ZonedDateParts {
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

export function formatSlotKey(parts: ZonedDateParts, timezone: string): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${parts.year}-${pad(parts.month)}-${pad(parts.day)}T${pad(parts.hour)}:${pad(parts.minute)}@${timezone}`;
}

function matchesScheduleSlot(
  parts: ZonedDateParts,
  config: Pick<BackupScheduleConfig, 'frequency' | 'dayOfWeek' | 'hour' | 'minute'>
): boolean {
  if (parts.hour !== config.hour || parts.minute !== config.minute) {
    return false;
  }
  if (config.frequency === 'weekly' && parts.dayOfWeek !== config.dayOfWeek) {
    return false;
  }
  return true;
}

/**
 * Computes the next scheduled UTC ISO timestamp strictly after `fromDate` in the configured IANA timezone.
 */
export function computeNextScheduledRun(
  config: BackupScheduleConfig,
  fromDate: Date = new Date()
): string | null {
  if (!config.enabled || !isValidIanaTimezone(config.timezone)) return null;
  // Walk minute-by-minute from next whole minute, jumping by 1 hour when minute doesn't match
  // (max 8 days = 11,520 minutes, typically < 200 iterations because we align minutes first).
  const startMs = Math.floor(fromDate.getTime() / 60_000) * 60_000 + 60_000;
  const maxDays = config.frequency === 'weekly' ? 8 : 2;
  const limitMs = startMs + maxDays * 24 * 60 * 60 * 1000;

  let cursorMs = startMs;
  while (cursorMs <= limitMs) {
    const parts = getZonedDateParts(new Date(cursorMs), config.timezone);
    if (matchesScheduleSlot(parts, config)) {
      return new Date(cursorMs).toISOString();
    }
    if (parts.minute !== config.minute) {
      const deltaMin = (config.minute - parts.minute + 60) % 60 || 1;
      cursorMs += deltaMin * 60_000;
    } else {
      // Advance 60 minutes (or 30 for half-hour DST zones)
      cursorMs += 30 * 60_000;
    }
  }
  return null;
}

/**
 * Computes the most recent scheduled slot at or before `atDate` (within the past 8 days).
 */
export function computeLatestElapsedSlot(
  config: BackupScheduleConfig,
  atDate: Date = new Date()
): { readonly slotAtIso: string; readonly slotKey: string } | null {
  if (!config.enabled || !isValidIanaTimezone(config.timezone)) return null;
  const endMs = Math.floor(atDate.getTime() / 60_000) * 60_000;
  const lookbackDays = config.frequency === 'weekly' ? 8 : 2;
  const minMs = endMs - lookbackDays * 24 * 60 * 60 * 1000;

  let cursorMs = endMs;
  while (cursorMs >= minMs) {
    const parts = getZonedDateParts(new Date(cursorMs), config.timezone);
    if (matchesScheduleSlot(parts, config)) {
      return {
        slotAtIso: new Date(cursorMs).toISOString(),
        slotKey: formatSlotKey(parts, config.timezone),
      };
    }
    if (parts.minute !== config.minute) {
      const backMin = (parts.minute - config.minute + 60) % 60 || 1;
      cursorMs -= backMin * 60_000;
    } else {
      cursorMs -= 30 * 60_000;
    }
  }
  return null;
}

function getScheduleHistoryPath(backupDir: string): string {
  const resolvedDir = path.resolve(backupDir);
  const p = path.resolve(resolvedDir, BACKUP_SCHEDULE_HISTORY_FILE);
  if (!p.startsWith(resolvedDir + path.sep)) {
    throw new BackupOperationError(
      'INVALID_BACKUP_DIR',
      400,
      'Schedule history file escapes backup directory.'
    );
  }
  return p;
}

function getSchedulerLockPath(backupDir: string): string {
  const resolvedDir = path.resolve(backupDir);
  const p = path.resolve(resolvedDir, BACKUP_SCHEDULER_LOCK_FILE);
  if (!p.startsWith(resolvedDir + path.sep)) {
    throw new BackupOperationError(
      'INVALID_BACKUP_DIR',
      400,
      'Scheduler lock file escapes backup directory.'
    );
  }
  return p;
}

export function listScheduledBackupHistory(
  backupDir: string,
  limit = 50
): ScheduledBackupRunRecord[] {
  const historyPath = getScheduleHistoryPath(backupDir);
  if (!fs.existsSync(historyPath)) return [];
  try {
    const lstat = fs.lstatSync(historyPath);
    if (lstat.isSymbolicLink()) return [];
    const parsed = JSON.parse(fs.readFileSync(historyPath, 'utf8'));
    if (!Array.isArray(parsed)) return [];
    const safeLimit = Math.max(1, Math.min(MAX_SCHEDULE_HISTORY_ENTRIES, limit));
    return (parsed as ScheduledBackupRunRecord[]).slice(0, safeLimit);
  } catch {
    return [];
  }
}

export function upsertScheduledBackupRun(
  backupDir: string,
  entry: ScheduledBackupRunRecord
): ScheduledBackupRunRecord {
  const historyPath = getScheduleHistoryPath(backupDir);
  fs.mkdirSync(path.dirname(historyPath), { recursive: true });
  const existing = listScheduledBackupHistory(backupDir, MAX_SCHEDULE_HISTORY_ENTRIES);
  const filtered = existing.filter((r) => r.runId !== entry.runId);
  const next = [entry, ...filtered].slice(0, MAX_SCHEDULE_HISTORY_ENTRIES);
  writeFileAtomically(historyPath, JSON.stringify(next, null, 2));
  return entry;
}

export function recoverInterruptedScheduledRuns(backupDir: string): number {
  const historyPath = getScheduleHistoryPath(backupDir);
  if (!fs.existsSync(historyPath)) return 0;
  const existing = listScheduledBackupHistory(backupDir, MAX_SCHEDULE_HISTORY_ENTRIES);
  let recovered = 0;
  const nowIso = new Date().toISOString();
  const updated = existing.map((r) => {
    if (r.status !== 'in_progress') return r;
    recovered += 1;
    return {
      ...r,
      status: 'interrupted' as const,
      completedAt: nowIso,
      errorCode: r.errorCode ?? 'SCHEDULED_BACKUP_INTERRUPTED_BY_RESTART',
      errorMessage:
        r.errorMessage ??
        'Application restarted while a scheduled backup run was in progress.',
    };
  });
  if (recovered > 0) {
    writeFileAtomically(historyPath, JSON.stringify(updated, null, 2));
  }
  return recovered;
}

export function getBackupScheduleConfig(
  db: OperationalDatabase
): BackupScheduleConfig {
  if (!db.isOpen()) return DEFAULT_BACKUP_SCHEDULE_CONFIG;
  const stored = db.getSetting<Partial<BackupScheduleConfig>>(
    BACKUP_SCHEDULE_SETTINGS_KEY
  );
  if (!stored || typeof stored !== 'object') return DEFAULT_BACKUP_SCHEDULE_CONFIG;

  return {
    enabled:
      typeof stored.enabled === 'boolean'
        ? stored.enabled
        : DEFAULT_BACKUP_SCHEDULE_CONFIG.enabled,
    frequency:
      stored.frequency === 'daily' || stored.frequency === 'weekly'
        ? stored.frequency
        : DEFAULT_BACKUP_SCHEDULE_CONFIG.frequency,
    dayOfWeek:
      typeof stored.dayOfWeek === 'number' &&
      Number.isInteger(stored.dayOfWeek) &&
      stored.dayOfWeek >= 0 &&
      stored.dayOfWeek <= 6
        ? stored.dayOfWeek
        : DEFAULT_BACKUP_SCHEDULE_CONFIG.dayOfWeek,
    hour:
      typeof stored.hour === 'number' &&
      Number.isInteger(stored.hour) &&
      stored.hour >= 0 &&
      stored.hour <= 23
        ? stored.hour
        : DEFAULT_BACKUP_SCHEDULE_CONFIG.hour,
    minute:
      typeof stored.minute === 'number' &&
      Number.isInteger(stored.minute) &&
      stored.minute >= 0 &&
      stored.minute <= 59
        ? stored.minute
        : DEFAULT_BACKUP_SCHEDULE_CONFIG.minute,
    timezone:
      typeof stored.timezone === 'string' && isValidIanaTimezone(stored.timezone)
        ? stored.timezone
        : DEFAULT_BACKUP_SCHEDULE_CONFIG.timezone,
    enforceLocalRetention:
      typeof stored.enforceLocalRetention === 'boolean'
        ? stored.enforceLocalRetention
        : DEFAULT_BACKUP_SCHEDULE_CONFIG.enforceLocalRetention,
    replicateToRemote:
      typeof stored.replicateToRemote === 'boolean'
        ? stored.replicateToRemote
        : DEFAULT_BACKUP_SCHEDULE_CONFIG.replicateToRemote,
    enforceRemoteRetention:
      typeof stored.enforceRemoteRetention === 'boolean'
        ? stored.enforceRemoteRetention
        : DEFAULT_BACKUP_SCHEDULE_CONFIG.enforceRemoteRetention,
    missedRunPolicy:
      stored.missedRunPolicy === 'run_once_on_startup' ||
      stored.missedRunPolicy === 'skip'
        ? stored.missedRunPolicy
        : DEFAULT_BACKUP_SCHEDULE_CONFIG.missedRunPolicy,
    executionTimeoutMs:
      typeof stored.executionTimeoutMs === 'number' &&
      stored.executionTimeoutMs >= MIN_EXECUTION_TIMEOUT_MS &&
      stored.executionTimeoutMs <= MAX_EXECUTION_TIMEOUT_MS
        ? stored.executionTimeoutMs
        : DEFAULT_BACKUP_SCHEDULE_CONFIG.executionTimeoutMs,
    updatedAt: typeof stored.updatedAt === 'string' ? stored.updatedAt : null,
    updatedBy: typeof stored.updatedBy === 'string' ? stored.updatedBy : null,
  };
}

export function updateBackupScheduleConfig(
  db: OperationalDatabase,
  input: BackupScheduleConfigInput,
  actorId: string,
  now: Date = new Date()
): BackupScheduleConfig {
  if (!input || typeof input !== 'object') {
    throw new BackupOperationError(
      'INVALID_SCHEDULE_CONFIG',
      400,
      'Backup schedule payload must be a JSON object.'
    );
  }
  const current = getBackupScheduleConfig(db);

  if (
    input.frequency !== undefined &&
    input.frequency !== 'daily' &&
    input.frequency !== 'weekly'
  ) {
    throw new BackupOperationError(
      'INVALID_SCHEDULE_CONFIG',
      400,
      'Schedule frequency must be "daily" or "weekly".'
    );
  }
  if (
    input.dayOfWeek !== undefined &&
    (!Number.isInteger(input.dayOfWeek) || input.dayOfWeek < 0 || input.dayOfWeek > 6)
  ) {
    throw new BackupOperationError(
      'INVALID_SCHEDULE_CONFIG',
      400,
      'dayOfWeek must be an integer between 0 (Sunday) and 6 (Saturday).'
    );
  }
  if (
    input.hour !== undefined &&
    (!Number.isInteger(input.hour) || input.hour < 0 || input.hour > 23)
  ) {
    throw new BackupOperationError(
      'INVALID_SCHEDULE_CONFIG',
      400,
      'hour must be an integer between 0 and 23.'
    );
  }
  if (
    input.minute !== undefined &&
    (!Number.isInteger(input.minute) || input.minute < 0 || input.minute > 59)
  ) {
    throw new BackupOperationError(
      'INVALID_SCHEDULE_CONFIG',
      400,
      'minute must be an integer between 0 and 59.'
    );
  }
  if (input.timezone !== undefined && !isValidIanaTimezone(input.timezone)) {
    throw new BackupOperationError(
      'INVALID_SCHEDULE_CONFIG',
      400,
      `Invalid IANA timezone "${input.timezone}".`
    );
  }
  if (
    input.missedRunPolicy !== undefined &&
    input.missedRunPolicy !== 'run_once_on_startup' &&
    input.missedRunPolicy !== 'skip'
  ) {
    throw new BackupOperationError(
      'INVALID_SCHEDULE_CONFIG',
      400,
      'missedRunPolicy must be "run_once_on_startup" or "skip".'
    );
  }
  if (
    input.executionTimeoutMs !== undefined &&
    (!Number.isInteger(input.executionTimeoutMs) ||
      input.executionTimeoutMs < MIN_EXECUTION_TIMEOUT_MS ||
      input.executionTimeoutMs > MAX_EXECUTION_TIMEOUT_MS)
  ) {
    throw new BackupOperationError(
      'INVALID_SCHEDULE_CONFIG',
      400,
      `executionTimeoutMs must be an integer between ${MIN_EXECUTION_TIMEOUT_MS} and ${MAX_EXECUTION_TIMEOUT_MS}.`
    );
  }

  const next: BackupScheduleConfig = {
    enabled: input.enabled !== undefined ? Boolean(input.enabled) : current.enabled,
    frequency: input.frequency ?? current.frequency,
    dayOfWeek: input.dayOfWeek ?? current.dayOfWeek,
    hour: input.hour ?? current.hour,
    minute: input.minute ?? current.minute,
    timezone: input.timezone ? input.timezone.trim() : current.timezone,
    enforceLocalRetention:
      input.enforceLocalRetention !== undefined
        ? Boolean(input.enforceLocalRetention)
        : current.enforceLocalRetention,
    replicateToRemote:
      input.replicateToRemote !== undefined
        ? Boolean(input.replicateToRemote)
        : current.replicateToRemote,
    enforceRemoteRetention:
      input.enforceRemoteRetention !== undefined
        ? Boolean(input.enforceRemoteRetention)
        : current.enforceRemoteRetention,
    missedRunPolicy: input.missedRunPolicy ?? current.missedRunPolicy,
    executionTimeoutMs: input.executionTimeoutMs ?? current.executionTimeoutMs,
    updatedAt: now.toISOString(),
    updatedBy: actorId,
  };

  db.setSetting(BACKUP_SCHEDULE_SETTINGS_KEY, next, actorId);
  return next;
}

export interface BackupSchedulerDeps {
  readonly db: OperationalDatabase;
  readonly backupDir: string;
  readonly auditLog: AuditLogService;
  readonly vault: ProviderSecretVault;
  readonly restoreCoordinator: BackupRestoreCoordinator;
  readonly replicationManager: BackupReplicationManager;
  readonly pollIntervalMs?: number;
  readonly nowProvider?: () => Date;
}

/**
 * Single authoritative durable backup scheduler for SoVaEye Stage 9B:
 * - Prevents duplicate scheduler instances for the same `backupDir`.
 * - Persists schedule configuration in SQLite `app_settings` and execution history
 *   in atomic `backupDir/.backup-schedule-history.json`.
 * - Uses a single-flight lock and strict mutual exclusion with `BackupRestoreCoordinator`.
 * - Detects missed schedules across restarts and recovers safely when configured.
 * - Enforces bounded execution timeouts and never reports a failed backup/replication as successful.
 */
export class BackupScheduler {
  private readonly deps: BackupSchedulerDeps;
  private readonly canonicalBackupDir: string;
  private readonly instanceId: string;
  private readonly pollIntervalMs: number;
  private readonly nowProvider: () => Date;
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private activeRunId: string | null = null;
  private activeRunPromise: Promise<ScheduledBackupRunRecord> | null = null;
  private lastHeartbeatAt: string | null = null;
  readonly recoveredInterruptedRunsOnBoot: number;

  constructor(deps: BackupSchedulerDeps) {
    this.deps = deps;
    this.canonicalBackupDir = path.resolve(deps.backupDir);
    this.instanceId = `sched_${process.pid}_${crypto.randomBytes(4).toString('hex')}`;
    this.pollIntervalMs = Math.max(5_000, deps.pollIntervalMs ?? 30_000);
    this.nowProvider = deps.nowProvider ?? (() => new Date());
    this.recoveredInterruptedRunsOnBoot = recoverInterruptedScheduledRuns(
      deps.backupDir
    );
  }

  isRunning(): boolean {
    return this.running;
  }

  getLastHeartbeatAt(): string | null {
    return this.lastHeartbeatAt;
  }

  getPollIntervalMs(): number {
    return this.pollIntervalMs;
  }

  isBackupInProgress(): boolean {
    return this.activeRunId !== null;
  }

  getActiveRunId(): string | null {
    return this.activeRunId;
  }

  getConfig(): BackupScheduleConfig {
    return getBackupScheduleConfig(this.deps.db);
  }

  updateConfig(
    input: BackupScheduleConfigInput,
    actorId: string,
    correlationId = `sched-cfg-${Date.now()}`
  ): BackupScheduleConfig {
    const updated = updateBackupScheduleConfig(
      this.deps.db,
      input,
      actorId,
      this.nowProvider()
    );
    this.deps.auditLog.record({
      actorId,
      action: 'ops.backup_schedule_updated',
      targetResource: 'backup:schedule_config',
      outcome: 'success',
      correlationId,
      metadata: {
        enabled: updated.enabled,
        frequency: updated.frequency,
        dayOfWeek: updated.dayOfWeek,
        hour: updated.hour,
        minute: updated.minute,
        timezone: updated.timezone,
        enforceLocalRetention: updated.enforceLocalRetention,
        replicateToRemote: updated.replicateToRemote,
        enforceRemoteRetention: updated.enforceRemoteRetention,
        missedRunPolicy: updated.missedRunPolicy,
        executionTimeoutMs: updated.executionTimeoutMs,
      },
    });
    return updated;
  }

  getHistory(limit = 50): ScheduledBackupRunRecord[] {
    return listScheduledBackupHistory(this.deps.backupDir, limit);
  }

  hasMissedSchedule(atDate: Date = this.nowProvider()): {
    readonly missed: boolean;
    readonly slotKey: string | null;
    readonly slotAtIso: string | null;
  } {
    const config = this.getConfig();
    if (!config.enabled || config.missedRunPolicy === 'skip') {
      return { missed: false, slotKey: null, slotAtIso: null };
    }
    const latestSlot = computeLatestElapsedSlot(config, atDate);
    if (!latestSlot) {
      return { missed: false, slotKey: null, slotAtIso: null };
    }

    // Do not treat slots prior to when the schedule was last configured as missed
    if (config.updatedAt && latestSlot.slotAtIso < config.updatedAt) {
      return { missed: false, slotKey: null, slotAtIso: null };
    }

    const history = this.getHistory(MAX_SCHEDULE_HISTORY_ENTRIES);
    const alreadyHandled = history.some(
      (r) =>
        r.slotKey === latestSlot.slotKey &&
        (r.status === 'succeeded' || r.status === 'in_progress')
    );

    if (alreadyHandled) {
      return { missed: false, slotKey: null, slotAtIso: null };
    }

    // Only consider missed if slot is at least 1 minute in the past
    const elapsedMs = atDate.getTime() - Date.parse(latestSlot.slotAtIso);
    if (elapsedMs < 60_000) {
      return { missed: false, slotKey: null, slotAtIso: null };
    }

    return {
      missed: true,
      slotKey: latestSlot.slotKey,
      slotAtIso: latestSlot.slotAtIso,
    };
  }

  getStatus(): BackupSchedulerStatus {
    const config = this.getConfig();
    const now = this.nowProvider();
    const history = this.getHistory(50);
    const lastRun = history[0] ?? null;
    const lastSuccessfulRun = history.find((r) => r.status === 'succeeded') ?? null;
    const missedInfo = this.hasMissedSchedule(now);

    return {
      running: this.running,
      inProgress: this.activeRunId !== null,
      activeRunId: this.activeRunId,
      config,
      nextScheduledRunAt: computeNextScheduledRun(config, now),
      lastRun,
      lastSuccessfulRun,
      missedSchedulePending: missedInfo.missed,
      recoveredInterruptedRunsOnBoot: this.recoveredInterruptedRunsOnBoot,
    };
  }

  /**
   * Starts the single authoritative scheduler loop.
   * Refuses duplicate scheduler instances targeting the same `backupDir`.
   */
  start(): void {
    if (this.running) return;
    if (ACTIVE_SCHEDULERS_BY_DIR.has(this.canonicalBackupDir)) {
      throw new BackupOperationError(
        'SCHEDULER_DUPLICATE_INSTANCE',
        409,
        `A BackupScheduler instance is already active for backup directory "${this.canonicalBackupDir}". Duplicate scheduler instances are prohibited.`
      );
    }

    ACTIVE_SCHEDULERS_BY_DIR.add(this.canonicalBackupDir);
    this.running = true;
    this.writeLeaseHeartbeat();

    // Perform startup missed-schedule check immediately (non-blocking if due)
    void this.evaluateTick(true);

    this.timer = setInterval(() => {
      this.writeLeaseHeartbeat();
      void this.evaluateTick(false);
    }, this.pollIntervalMs);
    this.timer.unref?.();
  }

  async stop(waitMs = 4_000): Promise<{ drained: boolean }> {
    if (!this.running) return { drained: true };
    this.running = false;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }

    let drained = true;
    if (this.activeRunPromise) {
      await Promise.race([
        this.activeRunPromise.catch(() => undefined),
        new Promise<void>((resolve) =>
          setTimeout(() => {
            drained = false;
            resolve();
          }, waitMs)
        ),
      ]);
    }

    ACTIVE_SCHEDULERS_BY_DIR.delete(this.canonicalBackupDir);
    this.releaseLeaseFile();
    return { drained };
  }

  private writeLeaseHeartbeat(): void {
    const nowIso = this.nowProvider().toISOString();
    this.lastHeartbeatAt = nowIso;
    try {
      const lockPath = getSchedulerLockPath(this.deps.backupDir);
      const payload: SchedulerLeaseFile = {
        instanceId: this.instanceId,
        pid: process.pid,
        acquiredAt: nowIso,
        heartbeatAt: nowIso,
      };
      writeFileAtomically(lockPath, JSON.stringify(payload, null, 2));
    } catch {
      // Non-fatal if backupDir not writable yet
    }
  }

  private releaseLeaseFile(): void {
    try {
      const lockPath = getSchedulerLockPath(this.deps.backupDir);
      if (fs.existsSync(lockPath)) {
        const current = JSON.parse(fs.readFileSync(lockPath, 'utf8')) as Partial<SchedulerLeaseFile>;
        if (current.instanceId === this.instanceId) {
          fs.unlinkSync(lockPath);
        }
      }
    } catch {
      // Ignore cleanup error
    }
  }

  /**
   * Evaluates whether a scheduled slot or missed-schedule catch-up is due now.
   * Exposed publicly so deterministic tests can trigger ticks without waiting on real clocks.
   */
  async evaluateTick(isStartupCheck = false): Promise<ScheduledBackupRunRecord | null> {
    this.lastHeartbeatAt = this.nowProvider().toISOString();
    if (!this.deps.db.isOpen()) return null;
    const config = this.getConfig();
    if (!config.enabled) return null;

    const now = this.nowProvider();
    const latestSlot = computeLatestElapsedSlot(config, now);
    if (!latestSlot) return null;

    if (config.updatedAt && latestSlot.slotAtIso < config.updatedAt) {
      return null;
    }

    const history = this.getHistory(MAX_SCHEDULE_HISTORY_ENTRIES);
    const alreadyRanForSlot = history.some(
      (r) =>
        r.slotKey === latestSlot.slotKey &&
        (r.status === 'succeeded' || r.status === 'in_progress')
    );
    if (alreadyRanForSlot) {
      return null;
    }

    const elapsedMs = now.getTime() - Date.parse(latestSlot.slotAtIso);
    const isMissed = elapsedMs >= 60_000;

    if (isMissed) {
      if (config.missedRunPolicy !== 'run_once_on_startup') {
        return null;
      }
      // Run missed recovery on startup check or first evaluation tick
      return this.executeScheduledRun({
        trigger: isStartupCheck ? 'missed_recovery' : 'missed_recovery',
        actorId: 'system:backup-scheduler',
        slotKey: latestSlot.slotKey,
        correlationId: `sched-missed-${Date.now()}`,
      });
    }

    return this.executeScheduledRun({
      trigger: 'scheduled',
      actorId: 'system:backup-scheduler',
      slotKey: latestSlot.slotKey,
      correlationId: `sched-run-${Date.now()}`,
    });
  }

  /**
   * Executes one scheduled-backup-equivalent run under single-flight exclusion, restore mutual
   * exclusion, and bounded timeout. Never silently marks a failed backup or replication as succeeded.
   */
  async executeScheduledRun(options: {
    readonly trigger: ScheduledBackupRunTrigger;
    readonly actorId: string;
    readonly slotKey?: string | null;
    readonly correlationId?: string;
    readonly label?: string;
  }): Promise<ScheduledBackupRunRecord> {
    const startedAt = this.nowProvider().toISOString();
    const runId = `srun_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    const correlationId = options.correlationId ?? runId;
    const config = this.getConfig();

    // 1. Refuse overlap with active restore
    if (this.deps.restoreCoordinator.isRestoreInProgress()) {
      const skipped: ScheduledBackupRunRecord = {
        runId,
        trigger: options.trigger,
        actorId: options.actorId,
        slotKey: options.slotKey ?? null,
        status: 'skipped_restore_in_progress',
        startedAt,
        completedAt: this.nowProvider().toISOString(),
        backupId: null,
        fileName: null,
        localSha256: null,
        localRetentionDeleted: 0,
        replicationAttempted: false,
        replicationStatus: null,
        remoteRetentionDeleted: 0,
        errorCode: 'RESTORE_IN_PROGRESS',
        errorMessage: `Skipped backup because restore is in progress (${this.deps.restoreCoordinator.getActiveRestoreFileName()}).`,
      };
      upsertScheduledBackupRun(this.deps.backupDir, skipped);
      return skipped;
    }

    // 2. Enforce single-flight execution lock (prevent overlapping backup jobs)
    if (this.activeRunId !== null) {
      const skipped: ScheduledBackupRunRecord = {
        runId,
        trigger: options.trigger,
        actorId: options.actorId,
        slotKey: options.slotKey ?? null,
        status: 'skipped_locked',
        startedAt,
        completedAt: this.nowProvider().toISOString(),
        backupId: null,
        fileName: null,
        localSha256: null,
        localRetentionDeleted: 0,
        replicationAttempted: false,
        replicationStatus: null,
        remoteRetentionDeleted: 0,
        errorCode: 'SCHEDULED_BACKUP_ALREADY_RUNNING',
        errorMessage: `Another scheduled backup run (${this.activeRunId}) is already in progress.`,
      };
      upsertScheduledBackupRun(this.deps.backupDir, skipped);
      return skipped;
    }

    this.activeRunId = runId;

    const runCore = async (): Promise<ScheduledBackupRunRecord> => {
      const controller = new AbortController();
      let timeoutHandle: NodeJS.Timeout | undefined;
      const timeoutPromise = new Promise<never>((_resolve, reject) => {
        timeoutHandle = setTimeout(() => {
          controller.abort();
          reject(
            new BackupOperationError(
              'SCHEDULED_BACKUP_TIMEOUT',
              504,
              `Scheduled backup execution exceeded bounded timeout (${config.executionTimeoutMs} ms).`
            )
          );
        }, config.executionTimeoutMs);
        timeoutHandle.unref?.();
      });

      const inProgressRecord: ScheduledBackupRunRecord = {
        runId,
        trigger: options.trigger,
        actorId: options.actorId,
        slotKey: options.slotKey ?? null,
        status: 'in_progress',
        startedAt,
        completedAt: null,
        backupId: null,
        fileName: null,
        localSha256: null,
        localRetentionDeleted: 0,
        replicationAttempted: false,
        replicationStatus: null,
        remoteRetentionDeleted: 0,
        errorCode: null,
        errorMessage: null,
      };
      upsertScheduledBackupRun(this.deps.backupDir, inProgressRecord);

      let backupId: string | null = null;
      let fileName: string | null = null;
      let localSha256: string | null = null;
      let localRetentionDeleted = 0;
      let replicationAttempted = false;
      let replicationStatus: ScheduledBackupRunRecord['replicationStatus'] = null;
      let remoteRetentionDeleted = 0;

      const workPromise = (async (): Promise<ScheduledBackupRunRecord> => {
        // Step A: Create verified Stage 9A local WAL backup
        const label =
          options.label ??
          (options.trigger === 'missed_recovery'
            ? 'scheduled-recovery'
            : options.trigger === 'manual_run_now'
              ? 'scheduled-manual'
              : options.trigger === 'cli'
                ? 'scheduled-cli'
                : `scheduled-${config.frequency}`);

        const created = await createDatabaseBackup(
          this.deps.db,
          this.deps.backupDir,
          label,
          { vault: this.deps.vault }
        );
        backupId = created.manifest.backupId;
        fileName = created.manifest.fileName;
        localSha256 = created.manifest.sha256;

        // Step B: Optional off-site replication (performed BEFORE local retention so local backup
        // is strictly preserved until remote verification succeeds!)
        if (config.replicateToRemote) {
          replicationAttempted = true;
          const repRec = await this.deps.replicationManager.replicateLocalBackup({
            fileName,
            actorId: options.actorId,
            correlationId,
            signal: controller.signal,
          });
          replicationStatus = repRec.status;
          if (repRec.status !== 'verified') {
            throw new BackupOperationError(
              repRec.errorCode ?? 'REMOTE_REPLICATION_NOT_VERIFIED',
              502,
              repRec.errorMessage ??
                'Off-site replication did not reach verified state.'
            );
          }
        }

        // Step C: Optional local retention enforcement (protects latest known-good)
        if (config.enforceLocalRetention) {
          const localPolicy = getBackupRetentionPolicy(this.deps.db);
          if (localPolicy.enabled) {
            const activeRestoreFileName =
              this.deps.restoreCoordinator.getActiveRestoreFileName();
            const backups = listDatabaseBackups(this.deps.backupDir, {
              activeRestoreFileName,
              includePartial: true,
            });
            const localEval = applyBackupRetentionPolicy({
              backupDir: this.deps.backupDir,
              backups,
              policy: localPolicy,
              resolveConfined: resolveBackupPath,
              activeRestoreFileName,
              dryRun: false,
            });
            localRetentionDeleted = localEval.deletedFiles.length;
          }
        }

        // Step D: Optional remote retention enforcement (independent policy, capability-checked)
        if (config.replicateToRemote && config.enforceRemoteRetention) {
          const remotePolicy = this.deps.replicationManager.getRemoteRetentionPolicy();
          if (remotePolicy.enabled) {
            const remoteEval = await this.deps.replicationManager.evaluateRemoteRetention({
              dryRun: false,
              actorId: options.actorId,
              correlationId,
              signal: controller.signal,
            });
            remoteRetentionDeleted = remoteEval.deletedBackups.length;
          }
        }

        const succeeded: ScheduledBackupRunRecord = {
          runId,
          trigger: options.trigger,
          actorId: options.actorId,
          slotKey: options.slotKey ?? null,
          status: 'succeeded',
          startedAt,
          completedAt: this.nowProvider().toISOString(),
          backupId,
          fileName,
          localSha256,
          localRetentionDeleted,
          replicationAttempted,
          replicationStatus,
          remoteRetentionDeleted,
          errorCode: null,
          errorMessage: null,
        };
        upsertScheduledBackupRun(this.deps.backupDir, succeeded);

        this.deps.auditLog.record({
          actorId: options.actorId,
          action: 'ops.backup_scheduled_run',
          targetResource: `backup:${backupId}`,
          outcome: 'success',
          correlationId,
          metadata: {
            runId,
            trigger: options.trigger,
            slotKey: options.slotKey ?? null,
            fileName,
            localSha256,
            localRetentionDeleted,
            replicationAttempted,
            replicationStatus,
            remoteRetentionDeleted,
          },
        });

        return succeeded;
      })();

      try {
        return await Promise.race([workPromise, timeoutPromise]);
      } catch (err) {
        const errorCode =
          err instanceof BackupOperationError ? err.code : 'SCHEDULED_BACKUP_FAILED';
        const errorMessage =
          err instanceof Error ? err.message : 'Scheduled backup execution failed.';
        const failed: ScheduledBackupRunRecord = {
          runId,
          trigger: options.trigger,
          actorId: options.actorId,
          slotKey: options.slotKey ?? null,
          status: 'failed',
          startedAt,
          completedAt: this.nowProvider().toISOString(),
          backupId,
          fileName,
          localSha256,
          localRetentionDeleted,
          replicationAttempted,
          replicationStatus: replicationAttempted ? replicationStatus ?? 'failed' : null,
          remoteRetentionDeleted,
          errorCode,
          errorMessage,
        };
        upsertScheduledBackupRun(this.deps.backupDir, failed);

        try {
          if (this.deps.db.isOpen()) {
            this.deps.auditLog.record({
              actorId: options.actorId,
              action: 'ops.backup_scheduled_run',
              targetResource: backupId ? `backup:${backupId}` : 'backup:scheduler',
              outcome: 'failure',
              correlationId,
              metadata: {
                runId,
                trigger: options.trigger,
                slotKey: options.slotKey ?? null,
                fileName,
                replicationAttempted,
                errorCode,
                error: errorMessage,
              },
            });
          }
        } catch {
          // Best-effort audit
        }

        return failed;
      } finally {
        if (timeoutHandle) clearTimeout(timeoutHandle);
        this.activeRunId = null;
        this.activeRunPromise = null;
      }
    };

    this.activeRunPromise = runCore();
    return this.activeRunPromise;
  }
}
