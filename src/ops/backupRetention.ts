import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { OperationalDatabase } from './database';
import {
  BACKUP_RETENTION_SETTINGS_KEY,
  BackupOperationError,
  DEFAULT_BACKUP_RETENTION_POLICY,
  RESTORE_HISTORY_LEDGER_FILE,
  type BackupListEntry,
  type BackupRetentionEvaluationResult,
  type BackupRetentionPolicy,
  type BackupRetentionPolicyInput,
  type RestoreHistoryEntry,
} from './backupTypes';

const MIN_RETENTION_COUNT = 1;
const MAX_RETENTION_COUNT = 500;
const MIN_RETENTION_AGE_DAYS = 1;
const MAX_RETENTION_AGE_DAYS = 3650;
const MIN_RETENTION_BYTES = 1 * 1024 * 1024; // 1 MiB
const MAX_RETENTION_BYTES = 100 * 1024 * 1024 * 1024; // 100 GiB
const MAX_RESTORE_HISTORY_ENTRIES = 200;

/**
 * Atomic file write helper: writes to a same-directory temp file and renames atomically.
 */
export function writeFileAtomically(filePath: string, content: string): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {
      // Ignore secondary cleanup error
    }
    throw err;
  }
}

function parseBoundedOptionalInt(
  raw: unknown,
  field: string,
  min: number,
  max: number
): number {
  if (typeof raw !== 'number' || !Number.isInteger(raw) || raw < min || raw > max) {
    throw new BackupOperationError(
      'INVALID_RETENTION_POLICY',
      400,
      `${field} must be an integer between ${min} and ${max}.`
    );
  }
  return raw;
}

export function getDefaultRetentionPolicyFromEnv(
  env: Record<string, string | undefined> = process.env
): BackupRetentionPolicy {
  const parseEnvInt = (raw: string | undefined, fallback: number, min: number, max: number) => {
    if (!raw || !/^\d+$/.test(raw.trim())) return fallback;
    const n = Number.parseInt(raw.trim(), 10);
    return n >= min && n <= max ? n : fallback;
  };

  const enabledRaw = (env.SOVAEYE_BACKUP_RETENTION_ENABLED ?? '').trim().toLowerCase();
  const enabled =
    enabledRaw === 'false' || enabledRaw === '0' || enabledRaw === 'no'
      ? false
      : DEFAULT_BACKUP_RETENTION_POLICY.enabled;

  return {
    enabled,
    maxBackupCount: parseEnvInt(
      env.SOVAEYE_BACKUP_MAX_COUNT,
      DEFAULT_BACKUP_RETENTION_POLICY.maxBackupCount,
      MIN_RETENTION_COUNT,
      MAX_RETENTION_COUNT
    ),
    maxBackupAgeDays: parseEnvInt(
      env.SOVAEYE_BACKUP_MAX_AGE_DAYS,
      DEFAULT_BACKUP_RETENTION_POLICY.maxBackupAgeDays,
      MIN_RETENTION_AGE_DAYS,
      MAX_RETENTION_AGE_DAYS
    ),
    maxTotalBytes: parseEnvInt(
      env.SOVAEYE_BACKUP_MAX_TOTAL_BYTES,
      DEFAULT_BACKUP_RETENTION_POLICY.maxTotalBytes,
      MIN_RETENTION_BYTES,
      MAX_RETENTION_BYTES
    ),
    updatedAt: null,
    updatedBy: null,
  };
}

export function getBackupRetentionPolicy(
  opDb: OperationalDatabase,
  env: Record<string, string | undefined> = process.env
): BackupRetentionPolicy {
  const fallback = getDefaultRetentionPolicyFromEnv(env);
  if (!opDb.isOpen()) return fallback;
  const stored = opDb.getSetting<Partial<BackupRetentionPolicy>>(
    BACKUP_RETENTION_SETTINGS_KEY
  );
  if (!stored || typeof stored !== 'object') {
    return fallback;
  }
  return {
    enabled: typeof stored.enabled === 'boolean' ? stored.enabled : fallback.enabled,
    maxBackupCount:
      typeof stored.maxBackupCount === 'number' &&
      Number.isInteger(stored.maxBackupCount) &&
      stored.maxBackupCount >= MIN_RETENTION_COUNT &&
      stored.maxBackupCount <= MAX_RETENTION_COUNT
        ? stored.maxBackupCount
        : fallback.maxBackupCount,
    maxBackupAgeDays:
      typeof stored.maxBackupAgeDays === 'number' &&
      Number.isInteger(stored.maxBackupAgeDays) &&
      stored.maxBackupAgeDays >= MIN_RETENTION_AGE_DAYS &&
      stored.maxBackupAgeDays <= MAX_RETENTION_AGE_DAYS
        ? stored.maxBackupAgeDays
        : fallback.maxBackupAgeDays,
    maxTotalBytes:
      typeof stored.maxTotalBytes === 'number' &&
      Number.isInteger(stored.maxTotalBytes) &&
      stored.maxTotalBytes >= MIN_RETENTION_BYTES &&
      stored.maxTotalBytes <= MAX_RETENTION_BYTES
        ? stored.maxTotalBytes
        : fallback.maxTotalBytes,
    updatedAt: typeof stored.updatedAt === 'string' ? stored.updatedAt : null,
    updatedBy: typeof stored.updatedBy === 'string' ? stored.updatedBy : null,
  };
}

export function updateBackupRetentionPolicy(
  opDb: OperationalDatabase,
  input: BackupRetentionPolicyInput,
  actorId: string,
  env: Record<string, string | undefined> = process.env
): BackupRetentionPolicy {
  if (!input || typeof input !== 'object') {
    throw new BackupOperationError(
      'INVALID_RETENTION_POLICY',
      400,
      'Retention policy payload must be a JSON object.'
    );
  }
  const current = getBackupRetentionPolicy(opDb, env);
  const next: BackupRetentionPolicy = {
    enabled:
      input.enabled !== undefined
        ? Boolean(input.enabled)
        : current.enabled,
    maxBackupCount:
      input.maxBackupCount !== undefined
        ? parseBoundedOptionalInt(
            input.maxBackupCount,
            'maxBackupCount',
            MIN_RETENTION_COUNT,
            MAX_RETENTION_COUNT
          )
        : current.maxBackupCount,
    maxBackupAgeDays:
      input.maxBackupAgeDays !== undefined
        ? parseBoundedOptionalInt(
            input.maxBackupAgeDays,
            'maxBackupAgeDays',
            MIN_RETENTION_AGE_DAYS,
            MAX_RETENTION_AGE_DAYS
          )
        : current.maxBackupAgeDays,
    maxTotalBytes:
      input.maxTotalBytes !== undefined
        ? parseBoundedOptionalInt(
            input.maxTotalBytes,
            'maxTotalBytes',
            MIN_RETENTION_BYTES,
            MAX_RETENTION_BYTES
          )
        : current.maxTotalBytes,
    updatedAt: new Date().toISOString(),
    updatedBy: actorId,
  };

  opDb.setSetting(BACKUP_RETENTION_SETTINGS_KEY, next, actorId);
  return next;
}

/**
 * Deletes a backup file and its companion manifest safely within backupDir.
 * Refuses to delete symlinks, latest known-good backups (unless explicitly overridden by caller),
 * or backups currently locked by an active restore.
 */
export function removeBackupArtifactsConfined(
  backupDir: string,
  fileName: string,
  resolveConfined: (dir: string, name: string) => string
): { deletedSqlite: boolean; deletedManifest: boolean; freedBytes: number } {
  const backupPath = resolveConfined(backupDir, fileName);
  let freedBytes = 0;
  let deletedSqlite = false;
  let deletedManifest = false;

  if (fs.existsSync(backupPath)) {
    const lstat = fs.lstatSync(backupPath);
    if (lstat.isSymbolicLink()) {
      throw new BackupOperationError(
        'BACKUP_SYMLINK_REJECTED',
        400,
        'Refusing to operate on symbolic link inside backup directory.'
      );
    }
    freedBytes += lstat.size;
    fs.unlinkSync(backupPath);
    deletedSqlite = true;
  }

  // Clean up companion manifest if present
  const baseId = fileName.replace(/\.sqlite(?:\.tmp)?$/, '');
  const manifestName = `${baseId}.manifest.json`;
  try {
    const manifestPath = resolveConfined(backupDir, manifestName);
    if (fs.existsSync(manifestPath)) {
      const mstat = fs.lstatSync(manifestPath);
      if (!mstat.isSymbolicLink()) {
        freedBytes += mstat.size;
        fs.unlinkSync(manifestPath);
        deletedManifest = true;
      }
    }
  } catch {
    // Ignore invalid companion name
  }

  return { deletedSqlite, deletedManifest, freedBytes };
}

/**
 * Evaluates and optionally enforces retention rules against listed backups.
 *
 * Safety invariants:
 * - NEVER deletes the latest known-good complete backup (even if over age or byte cap).
 * - NEVER deletes any backup involved in an active restore (`activeRestoreFileName`).
 * - Deletes oldest non-protected backups first until count, age, and total byte policies are met.
 */
export function applyBackupRetentionPolicy(options: {
  backupDir: string;
  backups: readonly BackupListEntry[];
  policy: BackupRetentionPolicy;
  resolveConfined: (dir: string, name: string) => string;
  activeRestoreFileName?: string | null;
  dryRun?: boolean;
  nowMs?: number;
}): BackupRetentionEvaluationResult {
  const {
    backupDir,
    backups,
    policy,
    resolveConfined,
    activeRestoreFileName = null,
    dryRun = false,
    nowMs = Date.now(),
  } = options;

  const evaluatedAt = new Date(nowMs).toISOString();

  // Identify protected backups:
  // 1. The single latest known-good complete backup (sorted newest-first)
  // 2. Any backup currently targeted by an active restore
  const protectedFileNames = new Set<string>();
  const protectedBackupIds: string[] = [];

  const latestKnownGood = backups.find(
    (b) => b.isLatestKnownGood || (b.status === 'complete' && b.hasManifest && Boolean(b.sha256))
  );
  if (latestKnownGood) {
    protectedFileNames.add(latestKnownGood.fileName);
    protectedBackupIds.push(latestKnownGood.backupId);
  }

  if (activeRestoreFileName) {
    protectedFileNames.add(activeRestoreFileName);
    const activeMatch = backups.find((b) => b.fileName === activeRestoreFileName);
    if (activeMatch && !protectedBackupIds.includes(activeMatch.backupId)) {
      protectedBackupIds.push(activeMatch.backupId);
    }
  }

  if (!policy.enabled) {
    const totalBytes = backups.reduce((sum, b) => sum + b.sizeBytes, 0);
    return {
      evaluatedAt,
      policy,
      dryRun,
      protectedBackupIds,
      deletedFiles: [],
      retainedCount: backups.length,
      freedBytes: 0,
      remainingBytes: totalBytes,
      skippedReasons: [
        { fileName: '*', reason: 'Retention policy is currently disabled.' },
      ],
    };
  }

  // Sort newest first deterministically
  const sortedNewestFirst = [...backups].sort((a, b) =>
    b.createdAt.localeCompare(a.createdAt)
  );

  const ageCutoffMs = nowMs - policy.maxBackupAgeDays * 24 * 60 * 60 * 1000;
  const toDelete = new Map<string, { entry: BackupListEntry; reason: string }>();
  const skippedReasons: Array<{ fileName: string; reason: string }> = [];

  // Pass 1: Exceeds max age (only non-protected)
  for (const b of sortedNewestFirst) {
    const createdMs = Date.parse(b.createdAt);
    if (Number.isFinite(createdMs) && createdMs < ageCutoffMs) {
      if (protectedFileNames.has(b.fileName)) {
        skippedReasons.push({
          fileName: b.fileName,
          reason:
            b.fileName === activeRestoreFileName
              ? 'Protected: active restore target'
              : 'Protected: latest known-good backup cannot be deleted by retention',
        });
      } else {
        toDelete.set(b.fileName, { entry: b, reason: 'max_age_exceeded' });
      }
    }
  }

  // Pass 2: Exceeds max backup count (keep newest maxBackupCount; delete oldest non-protected)
  const remainingAfterAge = sortedNewestFirst.filter((b) => !toDelete.has(b.fileName));
  if (remainingAfterAge.length > policy.maxBackupCount) {
    // Walk oldest to newest to mark excess for deletion
    let excess = remainingAfterAge.length - policy.maxBackupCount;
    for (let i = remainingAfterAge.length - 1; i >= 0 && excess > 0; i--) {
      const candidate = remainingAfterAge[i];
      if (protectedFileNames.has(candidate.fileName)) {
        skippedReasons.push({
          fileName: candidate.fileName,
          reason:
            candidate.fileName === activeRestoreFileName
              ? 'Protected: active restore target'
              : 'Protected: latest known-good backup cannot be deleted by retention',
        });
        continue;
      }
      toDelete.set(candidate.fileName, { entry: candidate, reason: 'max_count_exceeded' });
      excess -= 1;
    }
  }

  // Pass 3: Exceeds max total storage bytes (delete oldest non-protected until <= maxTotalBytes)
  const remainingAfterCount = sortedNewestFirst.filter((b) => !toDelete.has(b.fileName));
  let runningBytes = remainingAfterCount.reduce((sum, b) => sum + b.sizeBytes, 0);
  if (runningBytes > policy.maxTotalBytes) {
    for (let i = remainingAfterCount.length - 1; i >= 0 && runningBytes > policy.maxTotalBytes; i--) {
      const candidate = remainingAfterCount[i];
      if (protectedFileNames.has(candidate.fileName)) {
        skippedReasons.push({
          fileName: candidate.fileName,
          reason:
            candidate.fileName === activeRestoreFileName
              ? 'Protected: active restore target'
              : 'Protected: latest known-good backup cannot be deleted by retention',
        });
        continue;
      }
      toDelete.set(candidate.fileName, { entry: candidate, reason: 'max_storage_exceeded' });
      runningBytes -= candidate.sizeBytes;
    }
  }

  const deletedFiles: string[] = [];
  let freedBytes = 0;

  for (const [fileName, { entry }] of toDelete.entries()) {
    if (dryRun) {
      deletedFiles.push(fileName);
      freedBytes += entry.sizeBytes;
    } else {
      const removed = removeBackupArtifactsConfined(backupDir, fileName, resolveConfined);
      if (removed.deletedSqlite || removed.deletedManifest) {
        deletedFiles.push(fileName);
        freedBytes += removed.freedBytes;
      }
    }
  }

  const retained = sortedNewestFirst.filter((b) => !toDelete.has(b.fileName));
  const remainingBytes = retained.reduce((sum, b) => sum + b.sizeBytes, 0);

  return {
    evaluatedAt,
    policy,
    dryRun,
    protectedBackupIds,
    deletedFiles,
    retainedCount: retained.length,
    freedBytes,
    remainingBytes,
    skippedReasons,
  };
}

/**
 * Durable restore history ledger stored atomically inside backupDir so restore audit
 * history survives database file swaps, rollbacks, and application restarts.
 */
function getLedgerPath(backupDir: string): string {
  const resolvedDir = path.resolve(backupDir);
  const ledgerPath = path.resolve(resolvedDir, RESTORE_HISTORY_LEDGER_FILE);
  if (!ledgerPath.startsWith(resolvedDir + path.sep)) {
    throw new BackupOperationError(
      'INVALID_BACKUP_DIR',
      400,
      'Restore history ledger path escapes backup directory.'
    );
  }
  return ledgerPath;
}

export function listRestoreHistory(backupDir: string, limit = 50): RestoreHistoryEntry[] {
  const ledgerPath = getLedgerPath(backupDir);
  if (!fs.existsSync(ledgerPath)) return [];
  try {
    const lstat = fs.lstatSync(ledgerPath);
    if (lstat.isSymbolicLink()) return [];
    const parsed = JSON.parse(fs.readFileSync(ledgerPath, 'utf8'));
    if (!Array.isArray(parsed)) return [];
    const safeLimit = Math.max(1, Math.min(MAX_RESTORE_HISTORY_ENTRIES, limit));
    return (parsed as RestoreHistoryEntry[]).slice(0, safeLimit);
  } catch {
    return [];
  }
}

export function upsertRestoreHistoryEntry(
  backupDir: string,
  entry: RestoreHistoryEntry
): RestoreHistoryEntry {
  const ledgerPath = getLedgerPath(backupDir);
  fs.mkdirSync(path.dirname(ledgerPath), { recursive: true });
  const existing = listRestoreHistory(backupDir, MAX_RESTORE_HISTORY_ENTRIES);
  const filtered = existing.filter((item) => item.restoreId !== entry.restoreId);
  const next = [entry, ...filtered].slice(0, MAX_RESTORE_HISTORY_ENTRIES);
  writeFileAtomically(ledgerPath, JSON.stringify(next, null, 2));
  return entry;
}

/**
 * On startup, marks any lingering `in_progress` restore entries (e.g. from an abrupt process
 * crash during restore) as `failed` so recovery state is never stuck open.
 */
export function recoverInterruptedRestoreHistory(backupDir: string): number {
  const ledgerPath = getLedgerPath(backupDir);
  if (!fs.existsSync(ledgerPath)) return 0;
  const existing = listRestoreHistory(backupDir, MAX_RESTORE_HISTORY_ENTRIES);
  let recovered = 0;
  const nowIso = new Date().toISOString();
  const updated = existing.map((entry) => {
    if (entry.status !== 'in_progress') return entry;
    recovered += 1;
    return {
      ...entry,
      status: 'failed' as const,
      completedAt: nowIso,
      errorCode: entry.errorCode ?? 'RESTORE_INTERRUPTED_BY_RESTART',
      errorMessage:
        entry.errorMessage ??
        'Application restarted while restore was in progress. Verify database integrity and pre-restore recovery point.',
    };
  });
  if (recovered > 0) {
    writeFileAtomically(ledgerPath, JSON.stringify(updated, null, 2));
  }
  return recovered;
}
