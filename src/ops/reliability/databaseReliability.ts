/**
 * Stage 9H — SQLite Database Reliability, Error Classification & Bounded Busy Retry.
 *
 * Provides:
 * - Structured classification of SQLite operational errors (BUSY, LOCKED, FULL,
 *   READONLY, CORRUPT, IOERR, CANTOPEN, CONSTRAINT, CLOSED).
 * - Bounded synchronous retry handling for transient SQLITE_BUSY / SQLITE_LOCKED
 *   contention (never retries corruption, disk full, read-only, or constraints).
 * - Slow-operation and lock-contention telemetry for operational monitoring.
 * - Non-destructive WAL / integrity status inspection (never deletes or repairs
 *   a damaged database automatically).
 */

import fs from 'node:fs';
import type {
  ClassifiedDatabaseError,
  DatabaseReliabilityMetrics,
  ReliabilityHealthStatus,
  SqliteFailureCategory,
} from './types';

function sanitizeDbErrorMessage(raw: string): string {
  return raw
    .replace(/(password|secret|token|key|authorization)\s*[:=]\s*\S+/gi, '$1=[REDACTED]')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 240);
}

/**
 * Classifies an error thrown by node:sqlite into an explicit failure category
 * with safe operator guidance.
 */
export function classifySqliteError(err: unknown): ClassifiedDatabaseError {
  const rawMessage = err instanceof Error ? err.message : String(err ?? 'Unknown database error');
  const codeField =
    typeof err === 'object' && err !== null && 'code' in err
      ? String((err as { code?: unknown }).code ?? '')
      : '';
  const combined = `${codeField} ${rawMessage}`;
  const sanitized = sanitizeDbErrorMessage(rawMessage);

  if (/DATABASE_CORRUPTED|SQLITE_CORRUPT|malformed|not a database|disk image/i.test(combined)) {
    return {
      category: 'sqlite_corrupt',
      retryable: false,
      critical: true,
      sanitizedMessage: sanitized || 'SQLite database corruption detected.',
      remediation:
        'Stop writes immediately, preserve the damaged SQLite file and WAL/SHM sidecars for forensics, and restore from the latest verified Stage 9A/9B backup. Never delete or auto-repair in place.',
    };
  }

  if (/SQLITE_BUSY|database is locked|SQLITE_BUSY_SNAPSHOT|SQLITE_BUSY_RECOVERY/i.test(combined)) {
    return {
      category: 'sqlite_busy',
      retryable: true,
      critical: false,
      sanitizedMessage: sanitized || 'SQLite database temporarily busy due to concurrent write lock.',
      remediation:
        'Verify no external process is holding an exclusive lock on the SQLite database file and inspect concurrent write workloads.',
    };
  }

  if (/SQLITE_LOCKED|table is locked/i.test(combined)) {
    return {
      category: 'sqlite_locked',
      retryable: true,
      critical: false,
      sanitizedMessage: sanitized || 'SQLite table temporarily locked.',
      remediation:
        'Retry after brief backoff; inspect long-running transactions or overlapping administrative operations.',
    };
  }

  if (/SQLITE_FULL|ENOSPC|database or disk is full|no space left/i.test(combined)) {
    return {
      category: 'sqlite_full',
      retryable: false,
      critical: true,
      sanitizedMessage: sanitized || 'Insufficient disk space for SQLite database write.',
      remediation:
        'Free disk space on the persistent data volume immediately, prune old backup archives via retention policy if needed, and verify database integrity before resuming writes.',
    };
  }

  if (/SQLITE_READONLY|EROFS|attempt to write a readonly database|read-only file system/i.test(combined)) {
    return {
      category: 'sqlite_readonly',
      retryable: false,
      critical: true,
      sanitizedMessage: sanitized || 'SQLite database or filesystem is read-only.',
      remediation:
        'Verify POSIX file/directory ownership and write permissions (chmod 0700 dir / 0600 file) and check host storage mount health.',
    };
  }

  if (/SQLITE_IOERR|EIO|disk I\/O error/i.test(combined)) {
    return {
      category: 'sqlite_ioerr',
      retryable: false,
      critical: true,
      sanitizedMessage: sanitized || 'Underlying storage I/O error during SQLite operation.',
      remediation:
        'Check host block storage health and kernel logs; ensure SQLite is stored on local POSIX storage rather than unreliable network mounts.',
    };
  }

  if (/SQLITE_CANTOPEN|ENOENT|EACCES|unable to open database/i.test(combined)) {
    return {
      category: 'sqlite_cantopen',
      retryable: false,
      critical: true,
      sanitizedMessage: sanitized || 'Unable to open SQLite database file.',
      remediation:
        'Confirm SOVAEYE_DB_PATH points to an accessible directory with read/write permissions for the service user.',
    };
  }

  if (/SQLITE_CONSTRAINT|UNIQUE constraint|FOREIGN KEY constraint|CHECK constraint/i.test(combined)) {
    return {
      category: 'sqlite_constraint',
      retryable: false,
      critical: false,
      sanitizedMessage: sanitized || 'SQLite integrity constraint rejected the write.',
      remediation:
        'Inspect the conflicting record or idempotency key; existing committed data was preserved.',
    };
  }

  if (/OperationalDatabase is closed|database is not open/i.test(combined)) {
    return {
      category: 'database_closed',
      retryable: false,
      critical: true,
      sanitizedMessage: sanitized || 'Database connection is closed.',
      remediation:
        'Check whether a restore or graceful shutdown is in progress; restart the server if closed unexpectedly.',
    };
  }

  return {
    category: 'unknown_database_error',
    retryable: false,
    critical: false,
    sanitizedMessage: sanitized || 'Unexpected SQLite operational error.',
    remediation:
      'Review sanitized operational logs and verify SQLite PRAGMA quick_check status.',
  };
}

export class ClassifiedSqliteOperationError extends Error {
  readonly category: SqliteFailureCategory;
  readonly retryable: boolean;
  readonly critical: boolean;
  readonly remediation: string;
  readonly attempts: number;

  constructor(classified: ClassifiedDatabaseError, attempts: number, cause?: unknown) {
    super(classified.sanitizedMessage);
    this.name = 'ClassifiedSqliteOperationError';
    this.category = classified.category;
    this.retryable = classified.retryable;
    this.critical = classified.critical;
    this.remediation = classified.remediation;
    this.attempts = attempts;
    if (cause !== undefined) {
      (this as { cause?: unknown }).cause = cause;
    }
  }
}

export interface BusyRetryOptions {
  readonly maxAttempts?: number;
  readonly baseDelayMs?: number;
  readonly maxDelayMs?: number;
  readonly sleepSync?: (ms: number) => void;
  readonly randomFn?: () => number;
}

/**
 * Bounded synchronous sleep using Atomics.wait on a private SharedArrayBuffer
 * (zero busy-wait CPU burn) with safe fallback if SharedArrayBuffer is unavailable.
 */
function defaultSleepSync(ms: number): void {
  const clamped = Math.max(1, Math.min(250, Math.round(ms)));
  try {
    const sab = new SharedArrayBuffer(4);
    const view = new Int32Array(sab);
    Atomics.wait(view, 0, 0, clamped);
  } catch {
    const end = Date.now() + clamped;
    while (Date.now() < end) {
      // Short bounded fallback
    }
  }
}

export interface DatabaseReliabilityMonitorOptions {
  readonly slowThresholdMs?: number;
  readonly busyTimeoutMs?: number;
  readonly nowProvider?: () => Date;
}

/**
 * Tracks SQLite operational reliability metrics (transactions, busy/lock retries,
 * slow operations, and last classified error) without exposing sensitive payloads.
 */
export class DatabaseReliabilityMonitor {
  private readonly slowThresholdMs: number;
  private readonly busyTimeoutMs: number;
  private readonly nowProvider: () => Date;

  private totalTransactions = 0;
  private busyEventsCount = 0;
  private busyRetriesSucceeded = 0;
  private busyRetriesExhausted = 0;
  private slowOperationsCount = 0;
  private maxObservedOperationMs = 0;
  private writeErrorsCount = 0;
  private lastErrorCategory: SqliteFailureCategory | null = null;
  private lastErrorAt: string | null = null;
  private lastErrorSummary: string | null = null;

  constructor(options: DatabaseReliabilityMonitorOptions = {}) {
    this.slowThresholdMs = Math.max(50, options.slowThresholdMs ?? 500);
    this.busyTimeoutMs = Math.max(100, options.busyTimeoutMs ?? 5000);
    this.nowProvider = options.nowProvider ?? (() => new Date());
  }

  recordTransactionCompleted(durationMs: number): void {
    this.totalTransactions += 1;
    const rounded = Math.max(0, Math.round(durationMs));
    if (rounded > this.maxObservedOperationMs) {
      this.maxObservedOperationMs = rounded;
    }
    if (rounded >= this.slowThresholdMs) {
      this.slowOperationsCount += 1;
    }
  }

  recordError(err: unknown): ClassifiedDatabaseError {
    const classified = classifySqliteError(err);
    this.writeErrorsCount += 1;
    if (classified.category === 'sqlite_busy' || classified.category === 'sqlite_locked') {
      this.busyEventsCount += 1;
    }
    this.lastErrorCategory = classified.category;
    this.lastErrorAt = this.nowProvider().toISOString();
    this.lastErrorSummary = classified.sanitizedMessage;
    return classified;
  }

  /**
   * Executes a synchronous SQLite operation (typically a transaction) with bounded
   * retry ONLY on transient SQLITE_BUSY / SQLITE_LOCKED contention.
   */
  executeWithBusyRetry<T>(fn: () => T, options: BusyRetryOptions = {}): T {
    const maxAttempts = Math.max(1, Math.min(8, options.maxAttempts ?? 4));
    const baseDelayMs = Math.max(5, Math.min(200, options.baseDelayMs ?? 15));
    const maxDelayMs = Math.max(baseDelayMs, Math.min(500, options.maxDelayMs ?? 150));
    const sleepSync = options.sleepSync ?? defaultSleepSync;
    const randomFn = options.randomFn ?? Math.random;

    const opStart = Date.now();
    let attempt = 0;
    let sawBusy = false;

    while (attempt < maxAttempts) {
      attempt += 1;
      try {
        const result = fn();
        this.recordTransactionCompleted(Date.now() - opStart);
        if (sawBusy) {
          this.busyRetriesSucceeded += 1;
        }
        return result;
      } catch (err) {
        const classified = classifySqliteError(err);
        if (classified.retryable && attempt < maxAttempts) {
          sawBusy = true;
          this.busyEventsCount += 1;
          const exp = baseDelayMs * Math.pow(2, attempt - 1);
          const jitter = 0.75 + Math.max(0, Math.min(1, randomFn())) * 0.5;
          const delayMs = Math.min(maxDelayMs, Math.round(exp * jitter));
          sleepSync(delayMs);
          continue;
        }

        this.writeErrorsCount += 1;
        if (classified.retryable) {
          this.busyEventsCount += 1;
          this.busyRetriesExhausted += 1;
        }
        this.lastErrorCategory = classified.category;
        this.lastErrorAt = this.nowProvider().toISOString();
        this.lastErrorSummary = classified.sanitizedMessage;
        throw err;
      }
    }

    throw new Error('Unexpected exit from bounded SQLite busy retry loop.');
  }

  getCounters() {
    return {
      slowThresholdMs: this.slowThresholdMs,
      busyTimeoutMs: this.busyTimeoutMs,
      totalTransactions: this.totalTransactions,
      busyEventsCount: this.busyEventsCount,
      busyRetriesSucceeded: this.busyRetriesSucceeded,
      busyRetriesExhausted: this.busyRetriesExhausted,
      slowOperationsCount: this.slowOperationsCount,
      maxObservedOperationMs: this.maxObservedOperationMs,
      writeErrorsCount: this.writeErrorsCount,
      lastErrorCategory: this.lastErrorCategory,
      lastErrorAt: this.lastErrorAt,
      lastErrorSummary: this.lastErrorSummary,
    };
  }
}

export interface InspectableDatabaseLike {
  readonly dbPath: string;
  readonly isMemory: boolean;
  isOpen(): boolean;
  ping(): boolean;
  getSchemaVersion(): number;
  getConnection(): {
    prepare(sql: string): { get(...args: unknown[]): unknown };
  };
  getReliabilityMonitor(): DatabaseReliabilityMonitor;
}

const quickCheckCache = new WeakMap<
  DatabaseReliabilityMonitor,
  { checkedAtMs: number; writeErrorsCount: number; status: 'ok' | 'failed' }
>();

/**
 * Non-destructive inspection of SQLite reliability metrics, WAL sidecar status,
 * quick_check integrity, and lock/error counters.
 */
export function inspectDatabaseReliability(
  db: InspectableDatabaseLike,
  options: { readonly forceQuickCheck?: boolean } = {}
): DatabaseReliabilityMetrics {
  const monitor = db.getReliabilityMonitor();
  const counters = monitor.getCounters();
  const open = db.isOpen();
  const pingOk = open && db.ping();
  const schemaVersion = pingOk ? db.getSchemaVersion() : null;

  let journalMode = db.isMemory ? 'memory' : 'unknown';
  let synchronousMode = db.isMemory ? 'off' : 'unknown';
  let integrityStatus: 'ok' | 'failed' | 'unavailable' = 'unavailable';

  if (pingOk) {
    try {
      const conn = db.getConnection();
      const jm = conn.prepare('PRAGMA journal_mode;').get() as
        | { journal_mode?: string }
        | undefined;
      if (jm?.journal_mode) journalMode = String(jm.journal_mode).toLowerCase();

      const syncRow = conn.prepare('PRAGMA synchronous;').get() as
        | { synchronous?: number | string }
        | undefined;
      if (syncRow?.synchronous !== undefined) {
        const val = Number(syncRow.synchronous);
        synchronousMode =
          val === 2 ? 'FULL' : val === 1 ? 'NORMAL' : val === 3 ? 'EXTRA' : String(syncRow.synchronous);
      }

      const nowMs = Date.now();
      const cached = quickCheckCache.get(monitor);
      if (
        !options.forceQuickCheck &&
        cached &&
        cached.status === 'ok' &&
        cached.writeErrorsCount === counters.writeErrorsCount &&
        nowMs - cached.checkedAtMs <= 5_000
      ) {
        integrityStatus = 'ok';
      } else {
        const qc = conn.prepare('PRAGMA quick_check;').get() as
          | { quick_check?: string }
          | undefined;
        integrityStatus = qc?.quick_check === 'ok' ? 'ok' : 'failed';
        quickCheckCache.set(monitor, {
          checkedAtMs: nowMs,
          writeErrorsCount: counters.writeErrorsCount,
          status: integrityStatus,
        });
      }
    } catch {
      integrityStatus = 'failed';
      quickCheckCache.delete(monitor);
    }
  }

  let walFileSizeBytes: number | null = null;
  let shmFilePresent = false;
  if (!db.isMemory && db.dbPath) {
    try {
      const walPath = `${db.dbPath}-wal`;
      if (fs.existsSync(walPath)) {
        walFileSizeBytes = fs.statSync(walPath).size;
      } else {
        walFileSizeBytes = 0;
      }
      shmFilePresent = fs.existsSync(`${db.dbPath}-shm`);
    } catch {
      walFileSizeBytes = null;
    }
  }

  let status: ReliabilityHealthStatus = 'healthy';
  if (!open || !pingOk || integrityStatus === 'failed') {
    status = 'unhealthy';
  } else if (
    counters.busyRetriesExhausted > 0 ||
    counters.lastErrorCategory === 'sqlite_full' ||
    counters.lastErrorCategory === 'sqlite_readonly' ||
    counters.lastErrorCategory === 'sqlite_corrupt' ||
    counters.lastErrorCategory === 'sqlite_ioerr'
  ) {
    status = 'unhealthy';
  } else if (
    counters.slowOperationsCount > 0 ||
    counters.busyEventsCount > 0 ||
    (!db.isMemory && journalMode !== 'wal')
  ) {
    status = 'degraded';
  }

  return {
    open,
    pingOk,
    schemaVersion,
    storageMode: db.isMemory ? 'memory' : 'sqlite_wal',
    journalMode,
    synchronousMode,
    busyTimeoutMs: counters.busyTimeoutMs,
    totalTransactions: counters.totalTransactions,
    busyEventsCount: counters.busyEventsCount,
    busyRetriesSucceeded: counters.busyRetriesSucceeded,
    busyRetriesExhausted: counters.busyRetriesExhausted,
    slowOperationsCount: counters.slowOperationsCount,
    slowThresholdMs: counters.slowThresholdMs,
    maxObservedOperationMs: counters.maxObservedOperationMs,
    writeErrorsCount: counters.writeErrorsCount,
    lastErrorCategory: counters.lastErrorCategory,
    lastErrorAt: counters.lastErrorAt,
    lastErrorSummary: counters.lastErrorSummary,
    walFileSizeBytes,
    shmFilePresent,
    integrityStatus,
    status,
  };
}
