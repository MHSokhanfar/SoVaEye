import path from 'node:path';

export interface ValidatedRuntimeConfig {
  readonly nodeEnv: string;
  readonly isProduction: boolean;
  readonly port: number;
  readonly dbPath: string;
  readonly backupDir: string;
  readonly maxConcurrentAssessments: number;
  readonly assessmentTimeoutMs: number;
  readonly retentionDays: number;
  readonly maxFindingEventsPerAssessment: number;
  readonly findingEventChunkSize: number;
  readonly requireAuthForAllApis: boolean;
  readonly enableSourceBrowser: boolean;
  readonly operatorPasscodeConfigured: boolean;
  readonly deferredBootstrapTokenCheck?: boolean;
  readonly warnings: readonly string[];
}

export interface RuntimeConfigValidationOptions {
  /**
   * When true, permits createOperationalRuntime to defer the missing production
   * bootstrap-token check until after SQLite + IamService open so already-initialized
   * databases (setupCompleted === true) can safely remove SOVAEYE_BOOTSTRAP_TOKEN
   * while unbootstrapped databases still fail closed before serving traffic (OPS-10B-02).
   */
  readonly allowDeferredBootstrapTokenCheck?: boolean;
  readonly setupCompleted?: boolean;
}

export interface RuntimeConfigValidationResult {
  readonly valid: boolean;
  readonly errors: readonly string[];
  readonly warnings: readonly string[];
  readonly config?: ValidatedRuntimeConfig;
}

export const PRODUCTION_BOOTSTRAP_AUTH_ERROR =
  'SOVAEYE_BOOTSTRAP_TOKEN (>= 16 chars) or SOVAEYE_OPERATOR_PASSCODE must be configured in production (NODE_ENV=production).' as const;

const MIN_PRODUCTION_PASSCODE_LENGTH = 12;

function parseBoundedInt(
  raw: string | undefined,
  name: string,
  defaultValue: number,
  min: number,
  max: number,
  errors: string[]
): number {
  if (raw === undefined || raw.trim() === '') return defaultValue;
  if (!/^\d+$/.test(raw.trim())) {
    errors.push(`${name} must be a positive integer between ${min} and ${max}.`);
    return defaultValue;
  }
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) {
    errors.push(`${name} must be between ${min} and ${max} (got ${parsed}).`);
    return defaultValue;
  }
  return parsed;
}

function parseBooleanFlag(
  raw: string | undefined,
  defaultValue: boolean
): boolean {
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const lowered = raw.trim().toLowerCase();
  if (lowered === 'true' || lowered === '1' || lowered === 'yes') return true;
  if (lowered === 'false' || lowered === '0' || lowered === 'no') return false;
  return defaultValue;
}

/**
 * Validates runtime environment configuration before server startup.
 *
 * Security invariants:
 * - In `NODE_ENV=production`, refuses startup on uninitialized installs unless
 *   `SOVAEYE_BOOTSTRAP_TOKEN` (>= 16 chars) or `SOVAEYE_OPERATOR_PASSCODE` (>= 12 chars)
 *   is configured.
 * - After first-run Super Admin setup is permanently completed in persistent SQLite,
 *   `SOVAEYE_BOOTSTRAP_TOKEN` may be safely removed from the environment (OPS-10B-02).
 * - Never returns secret values (only booleans / sanitized non-secret limits).
 */
export function validateRuntimeConfig(
  env: Record<string, string | undefined> = process.env,
  options: RuntimeConfigValidationOptions = {}
): RuntimeConfigValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  const nodeEnv = (env.NODE_ENV ?? 'development').trim() || 'development';
  const isProduction = nodeEnv === 'production';

  const port = parseBoundedInt(env.PORT, 'PORT', 3000, 1, 65535, errors);
  const maxConcurrentAssessments = parseBoundedInt(
    env.SOVAEYE_MAX_CONCURRENT_ASSESSMENTS,
    'SOVAEYE_MAX_CONCURRENT_ASSESSMENTS',
    3,
    1,
    20,
    errors
  );
  const assessmentTimeoutMs = parseBoundedInt(
    env.SOVAEYE_ASSESSMENT_TIMEOUT_MS,
    'SOVAEYE_ASSESSMENT_TIMEOUT_MS',
    60_000,
    5_000,
    600_000,
    errors
  );
  const retentionDays = parseBoundedInt(
    env.SOVAEYE_RETENTION_DAYS,
    'SOVAEYE_RETENTION_DAYS',
    30,
    1,
    3650,
    errors
  );
  const maxFindingEventsPerAssessment = parseBoundedInt(
    env.SOVAEYE_MAX_FINDING_EVENTS_PER_ASSESSMENT,
    'SOVAEYE_MAX_FINDING_EVENTS_PER_ASSESSMENT',
    1_000,
    1,
    10_000,
    errors
  );
  const findingEventChunkSize = parseBoundedInt(
    env.SOVAEYE_FINDING_EVENT_CHUNK_SIZE,
    'SOVAEYE_FINDING_EVENT_CHUNK_SIZE',
    25,
    1,
    250,
    errors
  );

  const rawDbPath = (env.SOVAEYE_DB_PATH ?? '').trim();
  const dbPath =
    rawDbPath === ':memory:'
      ? ':memory:'
      : path.resolve(
          rawDbPath || path.resolve(process.cwd(), 'data', 'sovaeye.sqlite')
        );

  const rawBackupDir = (env.SOVAEYE_BACKUP_DIR ?? '').trim();
  const backupDir = path.resolve(
    rawBackupDir || path.resolve(process.cwd(), 'data', 'backups')
  );

  const rawPasscode = (env.SOVAEYE_OPERATOR_PASSCODE ?? '').trim();
  const operatorPasscodeConfigured = rawPasscode.length > 0;
  const rawBootstrapToken = (env.SOVAEYE_BOOTSTRAP_TOKEN ?? '').trim();
  const bootstrapTokenConfigured = rawBootstrapToken.length >= 16;
  let deferredBootstrapTokenCheck = false;

  if (isProduction) {
    if (operatorPasscodeConfigured && rawPasscode.length < MIN_PRODUCTION_PASSCODE_LENGTH) {
      errors.push(
        `SOVAEYE_OPERATOR_PASSCODE must be at least ${MIN_PRODUCTION_PASSCODE_LENGTH} characters in production.`
      );
    } else if (!operatorPasscodeConfigured && !bootstrapTokenConfigured && !options.setupCompleted) {
      if (options.allowDeferredBootstrapTokenCheck && dbPath !== ':memory:') {
        deferredBootstrapTokenCheck = true;
      } else {
        errors.push(PRODUCTION_BOOTSTRAP_AUTH_ERROR);
      }
    }
    if (dbPath === ':memory:') {
      errors.push(
        'SOVAEYE_DB_PATH cannot be ":memory:" in production (data would be lost on restart).'
      );
    }
  } else if (!operatorPasscodeConfigured && !bootstrapTokenConfigured) {
    warnings.push(
      'Neither SOVAEYE_BOOTSTRAP_TOKEN nor SOVAEYE_OPERATOR_PASSCODE is set; first-run Super Admin bootstrap will be used in development/preview mode.'
    );
  }

  const requireAuthForAllApis = parseBooleanFlag(
    env.SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS,
    isProduction
  );

  const enableSourceBrowser = parseBooleanFlag(
    env.SOVAEYE_ENABLE_SOURCE_BROWSER,
    !isProduction
  );

  if (isProduction && !requireAuthForAllApis) {
    warnings.push(
      'SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS is explicitly disabled in production; assessment endpoints will remain unauthenticated.'
    );
  }

  if (errors.length > 0) {
    return { valid: false, errors, warnings };
  }

  return {
    valid: true,
    errors: [],
    warnings,
    config: {
      nodeEnv,
      isProduction,
      port,
      dbPath,
      backupDir,
      maxConcurrentAssessments,
      assessmentTimeoutMs,
      retentionDays,
      maxFindingEventsPerAssessment,
      findingEventChunkSize,
      requireAuthForAllApis,
      enableSourceBrowser,
      operatorPasscodeConfigured,
      deferredBootstrapTokenCheck,
      warnings,
    },
  };
}
