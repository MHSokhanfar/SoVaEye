import type { AuditLogService } from '../ops/auditLog';
import type { OperationalDatabase } from '../ops/database';
import { IamRepository, IamUserRow } from './iamRepository';
import {
  evaluatePasswordPolicy,
  generateOpaqueToken,
  getPasswordPolicySummary,
  getUsernamePolicySummary,
  hashPassword,
  hashTokenSha256,
  PASSWORD_HASH_VERSION,
  slugifyRoleName,
  timingSafeEqualStrings,
  validateBootstrapUsername,
  validateDisplayName,
  validateEmail,
  validatePasswordStrength,
  validateRoleName,
  validateUsername,
  verifyDummyPasswordConstantTime,
  verifyPassword,
} from './passwordPolicy';
import {
  isValidPermissionKey,
  SUPER_ADMIN_ROLE_ID,
  SUPER_ADMIN_ROLE_SLUG,
} from './permissionCatalog';
import {
  AdminPasswordResetResult,
  BootstrapRequest,
  BootstrapStatusResponse,
  BootstrapValidationFieldErrors,
  BootstrapValidationResponse,
  CompletePasswordResetRequest,
  CreateRoleRequest,
  CreateUserRequest,
  DuplicateRoleRequest,
  IamAuthDiagnostics,
  IamAuthenticatedActor,
  IamBootstrapMethod,
  IamError,
  IamRoleDetail,
  IamSessionSummary,
  IamUserDetail,
  IamUserStatus,
  IamUserSummary,
  IssuedSessionResult,
  LoginRequest,
  PermissionDefinition,
  PermissionKey,
  UpdateRoleRequest,
  UpdateUserRequest,
} from './types';

export interface IamServiceOptions {
  db: OperationalDatabase;
  auditLog: AuditLogService;
  env?: NodeJS.ProcessEnv;
}

export interface RequestMeta {
  ipAddress?: string | null;
  userAgent?: string | null;
  origin?: string | null;
  host?: string | null;
  correlationId?: string;
}

const DEFAULT_SESSION_TTL_MINUTES = 480;
const MIN_SESSION_TTL_MINUTES = 15;
const MAX_SESSION_TTL_MINUTES = 43200;
const MAX_FAILED_LOGIN_ATTEMPTS = 5;
const ACCOUNT_LOCKOUT_MS = 15 * 60 * 1000;
const IP_RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;
const IP_RATE_LIMIT_MAX_ATTEMPTS = 25;
const BOOTSTRAP_RATE_LIMIT_MAX_ATTEMPTS = 12;
const BOOTSTRAP_VALIDATE_RATE_LIMIT_MAX_ATTEMPTS = 30;
const PASSWORD_RESET_TTL_MS = 30 * 60 * 1000;

const FORBIDDEN_BOOTSTRAP_FIELDS = [
  'role',
  'roleId',
  'roleIds',
  'roles',
  'permissions',
  'isSuperAdmin',
  'status',
  'mustChangePassword',
  'createdBy',
] as const;

export class IamService {
  readonly repo: IamRepository;
  private readonly auditLog: AuditLogService;
  private readonly env: NodeJS.ProcessEnv;
  // In-memory CSRF token cache keyed by sessionId so browser reloads can recover
  // the CSRF token from authenticated /api/auth/status or /api/auth/me without web storage.
  private readonly sessionCsrfCache = new Map<string, string>();
  // In-memory sliding-window IP rate limiter for login, bootstrap, & reset endpoints.
  private readonly ipAttemptBuckets = new Map<string, number[]>();
  // In-process mutual-exclusion guard preventing overlapping async/sync bootstrap attempts.
  private bootstrapInFlight = false;

  constructor(options: IamServiceOptions) {
    this.repo = new IamRepository(options.db);
    this.auditLog = options.auditLog;
    this.env = options.env ?? process.env;
    this.repo.seedCatalogIfNeeded();
    const reconciled = this.repo.reconcileSetupState();
    if (reconciled.reconciled) {
      this.audit(
        'system',
        'iam.bootstrap.reconciled',
        'iam:setup_state',
        'success',
        {
          reason: reconciled.reason,
          setupCompleted: reconciled.state.setupCompleted,
          setupStatus: reconciled.state.setupStatus,
          interruptedRecoveryCount: reconciled.state.interruptedRecoveryCount,
        }
      );
    }
  }

  private isProduction(): boolean {
    return (this.env.NODE_ENV ?? '').trim().toLowerCase() === 'production';
  }

  getSessionTtlMinutes(): number {
    const raw = Number(this.env.SOVAEYE_SESSION_TTL_MINUTES ?? '');
    if (!Number.isFinite(raw) || raw <= 0) {
      return DEFAULT_SESSION_TTL_MINUTES;
    }
    return Math.max(
      MIN_SESSION_TTL_MINUTES,
      Math.min(MAX_SESSION_TTL_MINUTES, Math.floor(raw))
    );
  }

  private getBootstrapToken(): string | null {
    const token = (this.env.SOVAEYE_BOOTSTRAP_TOKEN ?? '').trim();
    return token.length > 0 ? token : null;
  }

  getAllowedOrigins(): string[] {
    const raw = (this.env.SOVAEYE_BOOTSTRAP_ALLOWED_ORIGINS ?? '').trim();
    if (!raw) return [];
    return raw
      .split(',')
      .map((s) => s.trim().replace(/\/+$/, '').toLowerCase())
      .filter(Boolean);
  }

  private assertOriginAllowed(origin: string | null | undefined, host: string | null | undefined): void {
    if (!origin) return;
    const normalizedOrigin = origin.trim().replace(/\/+$/, '').toLowerCase();
    const allowlist = this.getAllowedOrigins();
    if (allowlist.length > 0) {
      if (!allowlist.includes(normalizedOrigin)) {
        throw new IamError(
          'IAM_ORIGIN_DENIED',
          'Request origin is not permitted by SOVAEYE_BOOTSTRAP_ALLOWED_ORIGINS.',
          403
        );
      }
      return;
    }

    if (!host) return;
    try {
      const parsed = new URL(normalizedOrigin);
      const expectedHost = host.trim().toLowerCase();
      if (parsed.host.toLowerCase() !== expectedHost) {
        throw new IamError(
          'IAM_ORIGIN_DENIED',
          'Cross-origin request rejected: Origin header does not match server Host.',
          403
        );
      }
    } catch (err) {
      if (err instanceof IamError) throw err;
      throw new IamError('IAM_ORIGIN_DENIED', 'Invalid Origin header.', 403);
    }
  }

  private checkIpRateLimit(
    bucketKey: string,
    nowMs = Date.now(),
    maxAttempts = IP_RATE_LIMIT_MAX_ATTEMPTS
  ): void {
    const cutoff = nowMs - IP_RATE_LIMIT_WINDOW_MS;
    if (this.ipAttemptBuckets.size > 1024) {
      for (const [key, timestamps] of this.ipAttemptBuckets.entries()) {
        const active = timestamps.filter((ts) => ts > cutoff);
        if (active.length === 0) {
          this.ipAttemptBuckets.delete(key);
        } else {
          this.ipAttemptBuckets.set(key, active);
        }
      }
      while (this.ipAttemptBuckets.size > 4096) {
        const oldestKey = this.ipAttemptBuckets.keys().next().value;
        if (oldestKey === undefined) break;
        this.ipAttemptBuckets.delete(oldestKey);
      }
    }
    const existing = this.ipAttemptBuckets.get(bucketKey) ?? [];
    const recent = existing.filter((ts) => ts > cutoff);
    if (recent.length >= maxAttempts) {
      const oldest = recent[0] ?? nowMs;
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((oldest + IP_RATE_LIMIT_WINDOW_MS - nowMs) / 1000)
      );
      this.ipAttemptBuckets.set(bucketKey, recent);
      throw new IamError(
        'IAM_RATE_LIMITED',
        'Too many attempts from this address. Please wait before retrying.',
        429,
        { retryAfterSeconds }
      );
    }
    recent.push(nowMs);
    this.ipAttemptBuckets.set(bucketKey, recent);
  }

  private clearIpRateLimit(bucketKey: string): void {
    this.ipAttemptBuckets.delete(bucketKey);
  }

  private audit(
    actorId: string,
    action: string,
    targetResource: string,
    outcome: 'success' | 'failure' | 'denied',
    metadata: Record<string, unknown>,
    correlationId?: string
  ): void {
    try {
      this.auditLog.record({
        actorId,
        action,
        targetResource,
        outcome,
        correlationId,
        metadata,
      });
    } catch {
      // Never allow audit logging issues to break security rejection paths
    }
  }

  // --- Bootstrap & First-Run Setup ---

  getBootstrapStatus(): BootstrapStatusResponse {
    const state = this.repo.getBootstrapState();
    const token = this.getBootstrapToken();
    const productionMode = this.isProduction();
    const bootstrapTokenConfigured = Boolean(token && token.length >= 16);
    const bootstrapTokenRequired = productionMode || Boolean(token);

    return {
      bootstrapped: state.isBootstrapped,
      requiresBootstrap: !state.isBootstrapped,
      setupCompleted: state.setupCompleted,
      setupStatus: state.setupStatus,
      setupCompletedAt: state.setupCompletedAt,
      requiresFirstRunSetup: !state.setupCompleted,
      interruptedRecoveryCount: state.interruptedRecoveryCount,
      bootstrapTokenRequired,
      bootstrapTokenConfigured,
      productionMode,
      usernamePolicy: getUsernamePolicySummary(),
      passwordPolicy: getPasswordPolicySummary(),
      sessionTtlMinutes: this.getSessionTtlMinutes(),
    };
  }

  private assertNoPrivilegeEscalationFields(
    rawPayload: Record<string, unknown> | undefined,
    method: IamBootstrapMethod,
    meta: RequestMeta
  ): void {
    if (!rawPayload) return;
    const forbiddenFound = FORBIDDEN_BOOTSTRAP_FIELDS.filter(
      (field) => Object.prototype.hasOwnProperty.call(rawPayload, field) && rawPayload[field] !== undefined
    );
    if (forbiddenFound.length > 0) {
      this.audit(
        'anonymous',
        'iam.bootstrap.denied',
        'iam:bootstrap',
        'denied',
        {
          reason: 'privilege_escalation_field_rejected',
          rejectedFields: forbiddenFound,
          method,
          ipAddress: meta.ipAddress ?? null,
        },
        meta.correlationId
      );
      throw new IamError(
        'IAM_BOOTSTRAP_ROLE_IMMUTABLE',
        'Initial administrator role and account privileges are assigned automatically by the server and cannot be overridden.',
        400
      );
    }
  }

  /**
   * Server-side pre-flight validation for Step 3 of the First-Run Setup Wizard.
   * Strictly disabled once initial setup is complete to prevent post-setup probing
   * or username enumeration. Never returns secrets or internal error traces.
   */
  validateBootstrapCandidate(
    request: BootstrapRequest,
    method: IamBootstrapMethod,
    meta: RequestMeta = {},
    rawPayload?: Record<string, unknown>
  ): BootstrapValidationResponse {
    const state = this.repo.getBootstrapState();
    if (state.isBootstrapped || state.setupCompleted) {
      this.audit(
        'anonymous',
        'iam.bootstrap.denied',
        'iam:bootstrap:validate',
        'denied',
        { reason: 'already_bootstrapped', method, ipAddress: meta.ipAddress ?? null },
        meta.correlationId
      );
      throw new IamError(
        'IAM_ALREADY_BOOTSTRAPPED',
        'SoVaEye initial setup has already been completed and is permanently disabled.',
        409
      );
    }

    if (method !== 'cli') {
      const ipKey = `bootstrap_validate:${(meta.ipAddress ?? 'unknown').trim()}`;
      try {
        this.checkIpRateLimit(ipKey, Date.now(), BOOTSTRAP_VALIDATE_RATE_LIMIT_MAX_ATTEMPTS);
      } catch (err) {
        this.audit(
          'anonymous',
          'iam.bootstrap.denied',
          'iam:bootstrap:validate',
          'denied',
          { reason: 'rate_limited', method, ipAddress: meta.ipAddress ?? null },
          meta.correlationId
        );
        throw err;
      }

      try {
        this.assertOriginAllowed(meta.origin, meta.host);
      } catch (err) {
        this.audit(
          'anonymous',
          'iam.bootstrap.denied',
          'iam:bootstrap:validate',
          'denied',
          { reason: 'origin_denied', method, ipAddress: meta.ipAddress ?? null },
          meta.correlationId
        );
        throw err;
      }
    }

    this.assertNoPrivilegeEscalationFields(rawPayload, method, meta);

    const fieldErrors: BootstrapValidationFieldErrors = {};
    const errors: string[] = [];

    let normalizedUsername: string | null = null;
    try {
      normalizedUsername = validateBootstrapUsername(request.username);
    } catch (err) {
      const msg = err instanceof IamError ? err.message : 'Invalid username.';
      fieldErrors.username = msg;
      errors.push(msg);
    }

    let normalizedDisplayName: string | null = null;
    const rawDisplay =
      typeof request.displayName === 'string' ? request.displayName.trim() : '';
    if (rawDisplay) {
      try {
        normalizedDisplayName = validateDisplayName(rawDisplay);
      } catch (err) {
        const msg = err instanceof IamError ? err.message : 'Invalid display name.';
        fieldErrors.displayName = msg;
        errors.push(msg);
      }
    } else if (normalizedUsername) {
      normalizedDisplayName = normalizedUsername;
    }

    let normalizedEmail: string | null = null;
    if (request.email !== undefined && request.email !== null && String(request.email).trim()) {
      try {
        normalizedEmail = validateEmail(request.email);
      } catch (err) {
        const msg = err instanceof IamError ? err.message : 'Invalid email address.';
        fieldErrors.email = msg;
        errors.push(msg);
      }
    }

    const strength = evaluatePasswordPolicy(request.password, {
      username: normalizedUsername,
      email: normalizedEmail,
    });
    if (!strength.valid) {
      const msg =
        strength.violations.length > 0
          ? `Password does not meet security requirements: ${strength.violations.join(', ')}.`
          : 'Password is required.';
      fieldErrors.password = msg;
      errors.push(msg);
    }

    if (request.confirmPassword !== undefined) {
      if (typeof request.confirmPassword !== 'string' || request.confirmPassword !== request.password) {
        const msg = 'Password confirmation does not match.';
        fieldErrors.confirmPassword = msg;
        errors.push(msg);
      }
    }

    if (method !== 'cli') {
      const configuredToken = this.getBootstrapToken();
      if (this.isProduction() && (!configuredToken || configuredToken.length < 16)) {
        const msg =
          'Production web setup requires SOVAEYE_BOOTSTRAP_TOKEN (>= 16 characters) or local CLI provisioning.';
        fieldErrors.bootstrapToken = msg;
        errors.push(msg);
      } else if (configuredToken) {
        const provided =
          typeof request.bootstrapToken === 'string'
            ? request.bootstrapToken.trim()
            : '';
        if (!provided || !timingSafeEqualStrings(provided, configuredToken)) {
          const msg = 'A valid server setup authorization token is required.';
          fieldErrors.bootstrapToken = msg;
          errors.push(msg);
        }
      }
    }

    return {
      valid: errors.length === 0,
      normalizedUsername,
      normalizedDisplayName,
      normalizedEmail,
      assignedRole: {
        slug: 'super_admin',
        name: 'Super Admin',
      },
      fieldErrors,
      errors,
      passwordStrength: {
        score: strength.score,
        label: strength.label,
        checks: strength.checks,
      },
    };
  }

  bootstrapSuperAdmin(
    request: BootstrapRequest,
    method: IamBootstrapMethod,
    meta: RequestMeta = {},
    rawPayload?: Record<string, unknown>
  ): IssuedSessionResult {
    const state = this.repo.getBootstrapState();
    if (state.isBootstrapped || state.setupCompleted) {
      this.audit(
        'anonymous',
        'iam.bootstrap.denied',
        'iam:bootstrap',
        'denied',
        { reason: 'already_bootstrapped', method, ipAddress: meta.ipAddress ?? null },
        meta.correlationId
      );
      throw new IamError(
        'IAM_ALREADY_BOOTSTRAPPED',
        'SoVaEye initial setup has already been completed and is permanently disabled.',
        409
      );
    }

    if (this.bootstrapInFlight) {
      this.audit(
        'anonymous',
        'iam.bootstrap.denied',
        'iam:bootstrap',
        'denied',
        { reason: 'concurrent_bootstrap_in_progress', method, ipAddress: meta.ipAddress ?? null },
        meta.correlationId
      );
      throw new IamError(
        'IAM_BOOTSTRAP_IN_PROGRESS',
        'Initial setup is already in progress. Please wait a moment and check setup status.',
        409
      );
    }

    this.bootstrapInFlight = true;
    const ipKey = `bootstrap:${(meta.ipAddress ?? 'unknown').trim()}`;

    try {
      if (method !== 'cli') {
        try {
          this.checkIpRateLimit(ipKey, Date.now(), BOOTSTRAP_RATE_LIMIT_MAX_ATTEMPTS);
        } catch (err) {
          this.audit(
            'anonymous',
            'iam.bootstrap.denied',
            'iam:bootstrap',
            'denied',
            { reason: 'rate_limited', method, ipAddress: meta.ipAddress ?? null },
            meta.correlationId
          );
          throw err;
        }

        try {
          this.assertOriginAllowed(meta.origin, meta.host);
        } catch (err) {
          this.audit(
            'anonymous',
            'iam.bootstrap.denied',
            'iam:bootstrap',
            'denied',
            { reason: 'origin_denied', method, ipAddress: meta.ipAddress ?? null },
            meta.correlationId
          );
          throw err;
        }

        const configuredToken = this.getBootstrapToken();
        if (this.isProduction()) {
          if (!configuredToken || configuredToken.length < 16) {
            this.audit(
              'anonymous',
              'iam.bootstrap.denied',
              'iam:bootstrap',
              'denied',
              { reason: 'production_bootstrap_token_missing', method },
              meta.correlationId
            );
            throw new IamError(
              'IAM_BOOTSTRAP_TOKEN_REQUIRED',
              'Production web bootstrap requires SOVAEYE_BOOTSTRAP_TOKEN (>= 16 characters) or local CLI execution (scripts/bootstrap-super-admin.ts).',
              503
            );
          }
        }

        if (configuredToken) {
          const provided =
            typeof request.bootstrapToken === 'string'
              ? request.bootstrapToken.trim()
              : '';
          if (!provided || !timingSafeEqualStrings(provided, configuredToken)) {
            this.audit(
              'anonymous',
              'iam.bootstrap.denied',
              'iam:bootstrap',
              'denied',
              { reason: 'invalid_bootstrap_token', method, ipAddress: meta.ipAddress ?? null },
              meta.correlationId
            );
            throw new IamError(
              'IAM_BOOTSTRAP_TOKEN_INVALID',
              'A valid SOVAEYE_BOOTSTRAP_TOKEN is required to initialize the first Super Admin.',
              403
            );
          }
        }
      }

      this.assertNoPrivilegeEscalationFields(rawPayload, method, meta);

      let username: string;
      let displayName: string;
      let email: string | null;
      let password: string;

      try {
        username = validateBootstrapUsername(request.username);
        const rawDisplay =
          typeof request.displayName === 'string' ? request.displayName.trim() : '';
        displayName = rawDisplay ? validateDisplayName(rawDisplay) : username;
        email = validateEmail(request.email);
        if (
          request.confirmPassword !== undefined &&
          (typeof request.confirmPassword !== 'string' ||
            request.confirmPassword !== request.password)
        ) {
          throw new IamError(
            'IAM_PASSWORD_MISMATCH',
            'Password and confirmation password do not match.',
            400
          );
        }
        password = validatePasswordStrength(request.password, { username, email });
      } catch (err) {
        this.audit(
          'anonymous',
          'iam.bootstrap.failed',
          'iam:bootstrap',
          'failure',
          {
            reason: err instanceof IamError ? err.code : 'validation_failed',
            method,
            ipAddress: meta.ipAddress ?? null,
          },
          meta.correlationId
        );
        throw err;
      }

      const passwordHash = hashPassword(password);
      const nowIso = new Date().toISOString();

      let userRow: IamUserRow;
      try {
        userRow = this.repo.atomicBootstrapSuperAdmin({
          username,
          email,
          displayName,
          passwordHash,
          passwordVersion: PASSWORD_HASH_VERSION,
          method,
          nowIso,
        });
      } catch (err) {
        this.audit(
          'anonymous',
          'iam.bootstrap.failed',
          'iam:bootstrap',
          err instanceof IamError && err.statusCode === 409 ? 'denied' : 'failure',
          {
            reason: err instanceof IamError ? err.code : 'transaction_failed',
            method,
            ipAddress: meta.ipAddress ?? null,
          },
          meta.correlationId
        );
        throw err;
      }

      this.clearIpRateLimit(ipKey);
      this.clearIpRateLimit(`bootstrap_validate:${(meta.ipAddress ?? 'unknown').trim()}`);

      this.audit(
        userRow.username,
        'iam.bootstrap.completed',
        `iam:user:${userRow.id}`,
        'success',
        {
          userId: userRow.id,
          username: userRow.username,
          method,
          assignedRole: SUPER_ADMIN_ROLE_SLUG,
          setupCompleted: true,
          ipAddress: meta.ipAddress ?? null,
        },
        meta.correlationId
      );

      return this.issueSessionForUser(userRow, meta, 'bootstrap', 'cookie');
    } finally {
      this.bootstrapInFlight = false;
    }
  }

  // --- Authentication & Sessions ---

  private issueSessionForUser(
    userRow: IamUserRow,
    meta: RequestMeta,
    authMethod: string,
    transport: 'cookie' | 'bearer' = 'cookie'
  ): IssuedSessionResult {
    const nowMs = Date.now();
    const ttlMs = this.getSessionTtlMinutes() * 60 * 1000;
    const issuedAt = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + ttlMs).toISOString();

    const sessionToken = generateOpaqueToken(32);
    const csrfToken = generateOpaqueToken(24);
    const tokenHash = hashTokenSha256(sessionToken);
    const csrfTokenHash = hashTokenSha256(csrfToken);

    const session = this.repo.createSession({
      userId: userRow.id,
      tokenHash,
      csrfTokenHash,
      issuedAt,
      expiresAt,
      ipAddress: meta.ipAddress ?? null,
      userAgent: meta.userAgent ?? null,
      authMethod,
    });

    this.sessionCsrfCache.set(session.id, csrfToken);

    const actor = this.buildAuthenticatedActor(userRow, session.id, expiresAt, transport);
    return {
      actor,
      sessionToken,
      csrfToken,
      sessionId: session.id,
      expiresAt,
    };
  }

  private buildAuthenticatedActor(
    userRow: IamUserRow,
    sessionId: string,
    sessionExpiresAt: string,
    authTransport: 'cookie' | 'bearer'
  ): IamAuthenticatedActor {
    const roles = this.repo.getUserRoles(userRow.id);
    const permissions = this.repo.getUserPermissions(userRow.id);
    const isSuperAdmin = roles.some((r) => r.slug === SUPER_ADMIN_ROLE_SLUG);

    return {
      userId: userRow.id,
      username: userRow.username,
      email: userRow.email,
      displayName: userRow.display_name,
      status: userRow.status,
      mustChangePassword: Number(userRow.must_change_password) === 1,
      sessionId,
      sessionExpiresAt,
      roles,
      permissions,
      isSuperAdmin,
      authTransport,
    };
  }

  login(request: LoginRequest, meta: RequestMeta = {}): IssuedSessionResult {
    const state = this.repo.getBootstrapState();
    if (!state.isBootstrapped) {
      throw new IamError(
        'IAM_NOT_BOOTSTRAPPED',
        'SoVaEye has not been initialized yet. Complete first-run Super Admin bootstrap before signing in.',
        503
      );
    }

    const ipKey = `login:${(meta.ipAddress ?? 'unknown').trim()}`;
    const nowMs = Date.now();
    this.checkIpRateLimit(ipKey, nowMs);

    const identifier =
      typeof request.username === 'string' ? request.username.trim() : '';
    const password = typeof request.password === 'string' ? request.password : '';
    if (!identifier || !password) {
      verifyDummyPasswordConstantTime(password);
      throw new IamError(
        'IAM_INVALID_CREDENTIALS',
        'Invalid username or password.',
        401
      );
    }

    const userRow = this.repo.getUserRowByUsernameOrEmail(identifier);
    if (!userRow) {
      verifyDummyPasswordConstantTime(password);
      this.audit(
        'anonymous',
        'iam.auth.login.failed',
        'iam:auth',
        'failure',
        { reason: 'unknown_user', ipAddress: meta.ipAddress ?? null },
        meta.correlationId
      );
      throw new IamError(
        'IAM_INVALID_CREDENTIALS',
        'Invalid username or password.',
        401
      );
    }

    // Check active account lockout before credential verification
    if (userRow.locked_until) {
      const lockUntilMs = Date.parse(userRow.locked_until);
      if (Number.isFinite(lockUntilMs) && lockUntilMs > nowMs) {
        const retryAfterSeconds = Math.max(
          1,
          Math.ceil((lockUntilMs - nowMs) / 1000)
        );
        verifyDummyPasswordConstantTime(password);
        this.audit(
          userRow.username,
          'iam.auth.login.locked',
          `iam:user:${userRow.id}`,
          'denied',
          {
            userId: userRow.id,
            lockedUntil: userRow.locked_until,
            ipAddress: meta.ipAddress ?? null,
          },
          meta.correlationId
        );
        throw new IamError(
          'IAM_ACCOUNT_LOCKED',
          'Account is temporarily locked due to repeated failed sign-in attempts. Try again later or contact an administrator.',
          423,
          { retryAfterSeconds }
        );
      }
    }

    const passwordValid = verifyPassword(password, userRow.password_hash);
    if (!passwordValid) {
      const lockResult = this.repo.recordFailedLoginAttempt(
        userRow.id,
        MAX_FAILED_LOGIN_ATTEMPTS,
        ACCOUNT_LOCKOUT_MS,
        nowMs
      );
      this.audit(
        userRow.username,
        lockResult.lockedUntil ? 'iam.auth.login.locked' : 'iam.auth.login.failed',
        `iam:user:${userRow.id}`,
        'failure',
        {
          userId: userRow.id,
          failedAttempts: lockResult.attempts,
          lockedUntil: lockResult.lockedUntil,
          ipAddress: meta.ipAddress ?? null,
        },
        meta.correlationId
      );
      if (lockResult.lockedUntil) {
        throw new IamError(
          'IAM_ACCOUNT_LOCKED',
          'Account temporarily locked after repeated failed sign-in attempts.',
          423,
          { retryAfterSeconds: Math.ceil(ACCOUNT_LOCKOUT_MS / 1000) }
        );
      }
      throw new IamError(
        'IAM_INVALID_CREDENTIALS',
        'Invalid username or password.',
        401
      );
    }

    if (userRow.status === 'disabled') {
      this.audit(
        userRow.username,
        'iam.auth.login.failed',
        `iam:user:${userRow.id}`,
        'denied',
        {
          userId: userRow.id,
          reason: 'account_disabled',
          ipAddress: meta.ipAddress ?? null,
        },
        meta.correlationId
      );
      throw new IamError(
        'IAM_ACCOUNT_DISABLED',
        'This account has been disabled by an administrator.',
        403
      );
    }

    const nowIso = new Date(nowMs).toISOString();
    this.repo.recordSuccessfulLogin(userRow.id, meta.ipAddress ?? null, nowIso);
    this.clearIpRateLimit(ipKey);

    const freshUser = this.repo.getUserRowById(userRow.id) ?? userRow;
    const issued = this.issueSessionForUser(freshUser, meta, 'password', 'cookie');

    this.audit(
      freshUser.username,
      'iam.auth.login.succeeded',
      `iam:user:${freshUser.id}`,
      'success',
      {
        userId: freshUser.id,
        sessionId: issued.sessionId,
        mustChangePassword: issued.actor.mustChangePassword,
        ipAddress: meta.ipAddress ?? null,
      },
      meta.correlationId
    );

    return issued;
  }

  authenticateToken(
    rawToken: string,
    transport: 'cookie' | 'bearer'
  ): IamAuthenticatedActor | null {
    if (!rawToken || rawToken.length < 16) return null;
    const tokenHash = hashTokenSha256(rawToken);
    const session = this.repo.getSessionByTokenHash(tokenHash);
    if (!session) return null;

    const nowIso = new Date().toISOString();
    if (session.revoked_at !== null || session.expires_at <= nowIso) {
      this.sessionCsrfCache.delete(session.id);
      return null;
    }

    const userRow = this.repo.getUserRowById(session.user_id);
    if (!userRow || userRow.status === 'disabled') {
      return null;
    }

    // Also block sessions for currently locked accounts
    if (userRow.status === 'locked' && userRow.locked_until && userRow.locked_until > nowIso) {
      return null;
    }

    this.repo.touchSession(session.id, nowIso);
    return this.buildAuthenticatedActor(
      userRow,
      session.id,
      session.expires_at,
      transport
    );
  }

  /**
   * Returns the CSRF token for an active authenticated session. If the server
   * restarted and lost the in-memory CSRF token, transparently rotates a new
   * CSRF token and updates its SHA-256 hash in SQLite so the user's session
   * stays seamlessly usable without storing secrets in browser storage.
   */
  getOrIssueCsrfTokenForSession(sessionId: string): string {
    const cached = this.sessionCsrfCache.get(sessionId);
    if (cached) return cached;

    const freshToken = generateOpaqueToken(24);
    const hash = hashTokenSha256(freshToken);
    this.repo.updateSessionCsrfHash(sessionId, hash);
    this.sessionCsrfCache.set(sessionId, freshToken);
    return freshToken;
  }

  validateCsrfToken(sessionId: string, providedToken: string | null | undefined): boolean {
    if (!providedToken || typeof providedToken !== 'string') return false;
    const session = this.repo.getSessionById(sessionId);
    if (!session || session.revoked_at !== null) return false;
    const providedHash = hashTokenSha256(providedToken.trim());
    return timingSafeEqualStrings(providedHash, session.csrf_token_hash);
  }

  logout(actor: IamAuthenticatedActor, meta: RequestMeta = {}): void {
    const nowIso = new Date().toISOString();
    this.repo.revokeSessionById(actor.sessionId, 'user_logout', nowIso);
    this.sessionCsrfCache.delete(actor.sessionId);
    this.audit(
      actor.username,
      'iam.auth.logout',
      `iam:session:${actor.sessionId}`,
      'success',
      {
        userId: actor.userId,
        sessionId: actor.sessionId,
        ipAddress: meta.ipAddress ?? null,
      },
      meta.correlationId
    );
  }

  changeOwnPassword(
    actor: IamAuthenticatedActor,
    currentPassword: string,
    newPassword: string,
    meta: RequestMeta = {}
  ): IssuedSessionResult {
    const userRow = this.repo.getUserRowById(actor.userId);
    if (!userRow) {
      throw new IamError('IAM_USER_NOT_FOUND', 'User account not found.', 404);
    }

    if (!verifyPassword(currentPassword, userRow.password_hash)) {
      this.audit(
        actor.username,
        'iam.auth.password_changed',
        `iam:user:${actor.userId}`,
        'failure',
        { reason: 'current_password_invalid', ipAddress: meta.ipAddress ?? null },
        meta.correlationId
      );
      throw new IamError(
        'IAM_INVALID_CURRENT_PASSWORD',
        'Current password is incorrect.',
        401
      );
    }

    const validatedNew = validatePasswordStrength(newPassword, {
      username: userRow.username,
      email: userRow.email,
    });
    if (verifyPassword(validatedNew, userRow.password_hash)) {
      throw new IamError(
        'IAM_PASSWORD_REUSE',
        'New password must be different from your current password.',
        400
      );
    }

    const nowIso = new Date().toISOString();
    const newHash = hashPassword(validatedNew);
    this.repo.updateUserPassword(
      userRow.id,
      newHash,
      PASSWORD_HASH_VERSION,
      false,
      nowIso
    );

    // Revoke ALL existing sessions (including current) and issue a fresh rotated session
    const revokedCount = this.repo.revokeAllSessionsForUser(
      userRow.id,
      'password_changed',
      nowIso
    );
    this.sessionCsrfCache.delete(actor.sessionId);

    const updatedUser = this.repo.getUserRowById(userRow.id)!;
    const rotated = this.issueSessionForUser(
      updatedUser,
      meta,
      'password_change',
      actor.authTransport
    );

    this.audit(
      actor.username,
      'iam.auth.password_changed',
      `iam:user:${actor.userId}`,
      'success',
      {
        userId: actor.userId,
        revokedSessions: revokedCount,
        newSessionId: rotated.sessionId,
        ipAddress: meta.ipAddress ?? null,
      },
      meta.correlationId
    );

    return rotated;
  }

  updateOwnProfile(
    actor: IamAuthenticatedActor,
    patch: { displayName?: string; email?: string | null },
    meta: RequestMeta = {}
  ): IamUserDetail {
    const userRow = this.repo.getUserRowById(actor.userId);
    if (!userRow) {
      throw new IamError('IAM_USER_NOT_FOUND', 'User account not found.', 404);
    }

    const nextDisplayName =
      patch.displayName !== undefined
        ? validateDisplayName(patch.displayName)
        : undefined;
    const nextEmail =
      patch.email !== undefined ? validateEmail(patch.email) : undefined;

    if (nextEmail && this.repo.emailExists(nextEmail, actor.userId)) {
      throw new IamError(
        'IAM_EMAIL_IN_USE',
        'That email address is already assigned to another account.',
        409
      );
    }

    const updated = this.repo.updateUserProfile(actor.userId, {
      displayName: nextDisplayName,
      email: nextEmail,
      updatedAt: new Date().toISOString(),
    });
    if (!updated) {
      throw new IamError('IAM_USER_NOT_FOUND', 'User account not found.', 404);
    }

    this.audit(
      actor.username,
      'iam.profile.updated',
      `iam:user:${actor.userId}`,
      'success',
      {
        userId: actor.userId,
        updatedFields: Object.keys(patch).filter(
          (k) => (patch as Record<string, unknown>)[k] !== undefined
        ),
      },
      meta.correlationId
    );

    return this.repo.toUserDetail(updated);
  }

  completePasswordReset(
    request: CompletePasswordResetRequest,
    meta: RequestMeta = {}
  ): IssuedSessionResult {
    const ipKey = `reset:${(meta.ipAddress ?? 'unknown').trim()}`;
    this.checkIpRateLimit(ipKey);

    const identifier =
      typeof request.username === 'string' ? request.username.trim() : '';
    const rawResetToken =
      typeof request.resetToken === 'string' ? request.resetToken.trim() : '';

    if (!identifier || !rawResetToken) {
      throw new IamError(
        'IAM_INVALID_RESET_TOKEN',
        'Username and one-time reset token are required.',
        400
      );
    }

    const userRow = this.repo.getUserRowByUsernameOrEmail(identifier);
    if (!userRow || userRow.status === 'disabled') {
      throw new IamError(
        'IAM_INVALID_RESET_TOKEN',
        'Password reset token is invalid or has expired.',
        400
      );
    }

    const validatedPassword = validatePasswordStrength(request.newPassword, {
      username: userRow.username,
      email: userRow.email,
    });

    const nowIso = new Date().toISOString();
    const consumed = this.repo.consumePasswordResetToken(
      userRow.id,
      hashTokenSha256(rawResetToken),
      nowIso
    );
    if (!consumed) {
      this.audit(
        userRow.username,
        'iam.auth.password_reset.completed',
        `iam:user:${userRow.id}`,
        'failure',
        { reason: 'invalid_or_expired_token', ipAddress: meta.ipAddress ?? null },
        meta.correlationId
      );
      throw new IamError(
        'IAM_INVALID_RESET_TOKEN',
        'Password reset token is invalid or has expired.',
        400
      );
    }

    const newHash = hashPassword(validatedPassword);
    this.repo.updateUserPassword(
      userRow.id,
      newHash,
      PASSWORD_HASH_VERSION,
      false,
      nowIso
    );
    const revokedSessions = this.repo.revokeAllSessionsForUser(
      userRow.id,
      'password_reset_completed',
      nowIso
    );

    const refreshed = this.repo.getUserRowById(userRow.id)!;
    const issued = this.issueSessionForUser(refreshed, meta, 'password_reset', 'cookie');

    this.audit(
      refreshed.username,
      'iam.auth.password_reset.completed',
      `iam:user:${refreshed.id}`,
      'success',
      {
        userId: refreshed.id,
        revokedSessions,
        ipAddress: meta.ipAddress ?? null,
      },
      meta.correlationId
    );

    return issued;
  }

  // --- Privilege Escalation Guards ---

  private assertCanGrantPermissions(
    actor: IamAuthenticatedActor,
    requestedPermissions: readonly PermissionKey[],
    contextDescription: string
  ): void {
    if (actor.isSuperAdmin) return;
    const held = new Set<string>(actor.permissions);
    const escalated = requestedPermissions.filter((perm) => !held.has(perm));
    if (escalated.length > 0) {
      throw new IamError(
        'IAM_PRIVILEGE_ESCALATION_DENIED',
        `Privilege escalation denied: you cannot ${contextDescription} with permissions you do not hold (${escalated.join(', ')}).`,
        403,
        { details: { escalatedPermissions: escalated } }
      );
    }
  }

  private assertCanAssignRoles(
    actor: IamAuthenticatedActor,
    roleIds: readonly string[],
    targetUserId?: string
  ): void {
    if (!Array.isArray(roleIds) || roleIds.length === 0) {
      throw new IamError(
        'IAM_ROLES_REQUIRED',
        'At least one valid role must be assigned to a user.',
        400
      );
    }

    if (targetUserId && targetUserId === actor.userId && !actor.isSuperAdmin) {
      throw new IamError(
        'IAM_SELF_ELEVATION_DENIED',
        'You cannot modify your own role assignments.',
        403
      );
    }

    const uniqueRoleIds = Array.from(new Set(roleIds));
    for (const roleId of uniqueRoleIds) {
      const role = this.repo.getRoleRowById(roleId);
      if (!role) {
        throw new IamError(
          'IAM_ROLE_NOT_FOUND',
          `Role '${roleId}' does not exist.`,
          404
        );
      }
      if (role.slug === SUPER_ADMIN_ROLE_SLUG && !actor.isSuperAdmin) {
        throw new IamError(
          'IAM_PRIVILEGE_ESCALATION_DENIED',
          'Only a Super Admin may assign the Super Admin role.',
          403
        );
      }
      const rolePerms = this.repo.getRolePermissions(role.id);
      this.assertCanGrantPermissions(
        actor,
        rolePerms,
        `assign role '${role.name}'`
      );
    }
  }

  private assertNotTargetingSuperAdminAsNonSuperAdmin(
    actor: IamAuthenticatedActor,
    targetUserId: string
  ): void {
    if (actor.isSuperAdmin) return;
    const targetRoles = this.repo.getUserRoles(targetUserId);
    if (targetRoles.some((r) => r.slug === SUPER_ADMIN_ROLE_SLUG)) {
      throw new IamError(
        'IAM_PRIVILEGE_ESCALATION_DENIED',
        'Only a Super Admin may modify, disable, reset, or manage sessions for a Super Admin account.',
        403
      );
    }
  }

  // --- User Management ---

  listUsers(filter?: {
    search?: string;
    status?: IamUserStatus;
    roleId?: string;
  }): IamUserSummary[] {
    return this.repo.listUsers(filter);
  }

  getUserById(userId: string): IamUserDetail {
    const row = this.repo.getUserRowById(userId);
    if (!row) {
      throw new IamError('IAM_USER_NOT_FOUND', 'User account not found.', 404);
    }
    return this.repo.toUserDetail(row);
  }

  createUser(
    actor: IamAuthenticatedActor,
    request: CreateUserRequest,
    meta: RequestMeta = {}
  ): IamUserDetail {
    const username = validateUsername(request.username);
    const displayName = validateDisplayName(request.displayName);
    const email = validateEmail(request.email);
    const password = validatePasswordStrength(request.password, { username, email });
    const roleIds = Array.from(new Set(request.roleIds ?? []));
    const status: 'active' | 'disabled' =
      request.status === 'disabled' ? 'disabled' : 'active';
    const mustChangePassword = request.mustChangePassword !== false;

    this.assertCanAssignRoles(actor, roleIds);

    if (this.repo.usernameExists(username)) {
      throw new IamError(
        'IAM_USERNAME_IN_USE',
        `Username '${username}' is already taken.`,
        409
      );
    }
    if (email && this.repo.emailExists(email)) {
      throw new IamError(
        'IAM_EMAIL_IN_USE',
        `Email '${email}' is already assigned to another user.`,
        409
      );
    }

    const nowIso = new Date().toISOString();
    const created = this.repo.createUser({
      username,
      email,
      displayName,
      passwordHash: hashPassword(password),
      passwordVersion: PASSWORD_HASH_VERSION,
      status,
      mustChangePassword,
      roleIds,
      createdBy: actor.username,
      nowIso,
    });

    const detail = this.repo.toUserDetail(created, nowIso);
    this.audit(
      actor.username,
      'iam.user.created',
      `iam:user:${detail.id}`,
      'success',
      {
        targetUserId: detail.id,
        targetUsername: detail.username,
        status: detail.status,
        mustChangePassword: detail.mustChangePassword,
        roleSlugs: detail.roles.map((r) => r.slug),
      },
      meta.correlationId
    );
    return detail;
  }

  updateUser(
    actor: IamAuthenticatedActor,
    targetUserId: string,
    request: UpdateUserRequest,
    meta: RequestMeta = {}
  ): IamUserDetail {
    const existing = this.repo.getUserRowById(targetUserId);
    if (!existing) {
      throw new IamError('IAM_USER_NOT_FOUND', 'User account not found.', 404);
    }
    this.assertNotTargetingSuperAdminAsNonSuperAdmin(actor, targetUserId);

    const nextDisplayName =
      request.displayName !== undefined
        ? validateDisplayName(request.displayName)
        : undefined;
    const nextEmail =
      request.email !== undefined ? validateEmail(request.email) : undefined;

    if (nextEmail && this.repo.emailExists(nextEmail, targetUserId)) {
      throw new IamError(
        'IAM_EMAIL_IN_USE',
        `Email '${nextEmail}' is already assigned to another user.`,
        409
      );
    }

    const updated = this.repo.updateUserProfile(targetUserId, {
      displayName: nextDisplayName,
      email: nextEmail,
      mustChangePassword:
        typeof request.mustChangePassword === 'boolean'
          ? request.mustChangePassword
          : undefined,
      updatedAt: new Date().toISOString(),
    });
    if (!updated) {
      throw new IamError('IAM_USER_NOT_FOUND', 'User account not found.', 404);
    }

    const detail = this.repo.toUserDetail(updated);
    this.audit(
      actor.username,
      'iam.user.updated',
      `iam:user:${detail.id}`,
      'success',
      {
        targetUserId: detail.id,
        targetUsername: detail.username,
        mustChangePassword: detail.mustChangePassword,
      },
      meta.correlationId
    );
    return detail;
  }

  setUserStatus(
    actor: IamAuthenticatedActor,
    targetUserId: string,
    newStatus: 'active' | 'disabled',
    meta: RequestMeta = {}
  ): IamUserDetail {
    const existing = this.repo.getUserRowById(targetUserId);
    if (!existing) {
      throw new IamError('IAM_USER_NOT_FOUND', 'User account not found.', 404);
    }
    this.assertNotTargetingSuperAdminAsNonSuperAdmin(actor, targetUserId);

    if (newStatus === 'disabled') {
      if (targetUserId === actor.userId) {
        throw new IamError(
          'IAM_SELF_ACTION_BLOCKED',
          'You cannot disable your own active account.',
          409
        );
      }
      const targetRoles = this.repo.getUserRoles(targetUserId);
      const targetIsSuperAdmin = targetRoles.some(
        (r) => r.slug === SUPER_ADMIN_ROLE_SLUG
      );
      if (targetIsSuperAdmin && this.repo.countActiveSuperAdmins(targetUserId) === 0) {
        throw new IamError(
          'IAM_LAST_SUPER_ADMIN_PROTECTED',
          'Cannot disable the last active Super Admin account.',
          409
        );
      }
    }

    const nowIso = new Date().toISOString();
    const updated = this.repo.updateUserStatus(
      targetUserId,
      newStatus,
      nowIso,
      newStatus === 'active'
    );
    if (!updated) {
      throw new IamError('IAM_USER_NOT_FOUND', 'User account not found.', 404);
    }

    let revokedSessions = 0;
    if (newStatus === 'disabled') {
      revokedSessions = this.repo.revokeAllSessionsForUser(
        targetUserId,
        'account_disabled',
        nowIso
      );
    }

    const detail = this.repo.toUserDetail(updated, nowIso);
    this.audit(
      actor.username,
      'iam.user.status_changed',
      `iam:user:${detail.id}`,
      'success',
      {
        targetUserId: detail.id,
        targetUsername: detail.username,
        previousStatus: existing.status,
        newStatus,
        revokedSessions,
      },
      meta.correlationId
    );
    return detail;
  }

  assignUserRoles(
    actor: IamAuthenticatedActor,
    targetUserId: string,
    roleIds: string[],
    meta: RequestMeta = {}
  ): IamUserDetail {
    const existing = this.repo.getUserRowById(targetUserId);
    if (!existing) {
      throw new IamError('IAM_USER_NOT_FOUND', 'User account not found.', 404);
    }
    this.assertNotTargetingSuperAdminAsNonSuperAdmin(actor, targetUserId);

    const uniqueRoleIds = Array.from(new Set(roleIds ?? []));
    this.assertCanAssignRoles(actor, uniqueRoleIds, targetUserId);

    const previousRoles = this.repo.getUserRoles(targetUserId);
    const wasSuperAdmin = previousRoles.some(
      (r) => r.slug === SUPER_ADMIN_ROLE_SLUG
    );
    const willBeSuperAdmin = uniqueRoleIds.includes(SUPER_ADMIN_ROLE_ID);

    if (
      wasSuperAdmin &&
      !willBeSuperAdmin &&
      this.repo.countActiveSuperAdmins(targetUserId) === 0
    ) {
      throw new IamError(
        'IAM_LAST_SUPER_ADMIN_PROTECTED',
        'Cannot remove the Super Admin role from the last active Super Admin account.',
        409
      );
    }

    const nowIso = new Date().toISOString();
    this.repo.replaceUserRoles(targetUserId, uniqueRoleIds, actor.username, nowIso);
    const detail = this.repo.toUserDetail(
      this.repo.getUserRowById(targetUserId)!,
      nowIso
    );

    this.audit(
      actor.username,
      'iam.user.roles_updated',
      `iam:user:${detail.id}`,
      'success',
      {
        targetUserId: detail.id,
        targetUsername: detail.username,
        previousRoles: previousRoles.map((r) => r.slug),
        newRoles: detail.roles.map((r) => r.slug),
      },
      meta.correlationId
    );
    return detail;
  }

  adminResetUserPassword(
    actor: IamAuthenticatedActor,
    targetUserId: string,
    meta: RequestMeta = {}
  ): AdminPasswordResetResult {
    const existing = this.repo.getUserRowById(targetUserId);
    if (!existing) {
      throw new IamError('IAM_USER_NOT_FOUND', 'User account not found.', 404);
    }
    this.assertNotTargetingSuperAdminAsNonSuperAdmin(actor, targetUserId);

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + PASSWORD_RESET_TTL_MS).toISOString();
    const resetToken = generateOpaqueToken(24);
    const tokenHash = hashTokenSha256(resetToken);

    this.repo.createPasswordReset({
      userId: existing.id,
      tokenHash,
      expiresAt,
      createdBy: actor.username,
      nowIso,
    });

    this.repo.updateUserProfile(existing.id, {
      mustChangePassword: true,
      updatedAt: nowIso,
    });
    const revokedSessions = this.repo.revokeAllSessionsForUser(
      existing.id,
      'admin_password_reset',
      nowIso
    );

    this.audit(
      actor.username,
      'iam.auth.password_reset.requested',
      `iam:user:${existing.id}`,
      'success',
      {
        targetUserId: existing.id,
        targetUsername: existing.username,
        expiresAt,
        revokedSessions,
      },
      meta.correlationId
    );

    return {
      userId: existing.id,
      username: existing.username,
      resetToken,
      expiresAt,
      mustChangePassword: true,
      revokedSessions,
    };
  }

  deleteUser(
    actor: IamAuthenticatedActor,
    targetUserId: string,
    meta: RequestMeta = {}
  ): void {
    const existing = this.repo.getUserRowById(targetUserId);
    if (!existing) {
      throw new IamError('IAM_USER_NOT_FOUND', 'User account not found.', 404);
    }
    if (targetUserId === actor.userId) {
      throw new IamError(
        'IAM_SELF_ACTION_BLOCKED',
        'You cannot delete your own active account.',
        409
      );
    }
    this.assertNotTargetingSuperAdminAsNonSuperAdmin(actor, targetUserId);

    const targetRoles = this.repo.getUserRoles(targetUserId);
    if (
      targetRoles.some((r) => r.slug === SUPER_ADMIN_ROLE_SLUG) &&
      this.repo.countActiveSuperAdmins(targetUserId) === 0
    ) {
      throw new IamError(
        'IAM_LAST_SUPER_ADMIN_PROTECTED',
        'Cannot delete the last active Super Admin account.',
        409
      );
    }

    this.repo.deleteUser(targetUserId);
    this.audit(
      actor.username,
      'iam.user.deleted',
      `iam:user:${existing.id}`,
      'success',
      {
        targetUserId: existing.id,
        targetUsername: existing.username,
      },
      meta.correlationId
    );
  }

  // --- Roles & Permissions ---

  listPermissions(): PermissionDefinition[] {
    return this.repo.listPermissions();
  }

  listRoles(): IamRoleDetail[] {
    return this.repo.listRoles();
  }

  getRoleById(roleId: string): IamRoleDetail {
    const row = this.repo.getRoleRowById(roleId);
    if (!row) {
      throw new IamError('IAM_ROLE_NOT_FOUND', 'Role not found.', 404);
    }
    return this.repo.toRoleDetail(row);
  }

  private validatePermissionList(raw: unknown): PermissionKey[] {
    if (!Array.isArray(raw)) {
      throw new IamError(
        'IAM_INVALID_PERMISSIONS',
        'Permissions must be provided as an array of permission keys.',
        400
      );
    }
    const unique: PermissionKey[] = [];
    const seen = new Set<string>();
    for (const item of raw) {
      if (typeof item !== 'string' || !isValidPermissionKey(item)) {
        throw new IamError(
          'IAM_INVALID_PERMISSIONS',
          `Unknown permission key: '${String(item)}'.`,
          400
        );
      }
      if (!seen.has(item)) {
        seen.add(item);
        unique.push(item);
      }
    }
    return unique;
  }

  createRole(
    actor: IamAuthenticatedActor,
    request: CreateRoleRequest,
    meta: RequestMeta = {}
  ): IamRoleDetail {
    const name = validateRoleName(request.name);
    const slug = slugifyRoleName(name);
    const description =
      typeof request.description === 'string'
        ? request.description.trim().slice(0, 400)
        : '';
    const permissions = this.validatePermissionList(request.permissions ?? []);

    this.assertCanGrantPermissions(
      actor,
      permissions,
      `create role '${name}'`
    );

    if (this.repo.roleNameOrSlugExists(name, slug)) {
      throw new IamError(
        'IAM_ROLE_ALREADY_EXISTS',
        `A role named '${name}' or slug '${slug}' already exists.`,
        409
      );
    }

    const created = this.repo.createRole({
      name,
      slug,
      description,
      permissions,
      createdBy: actor.username,
      nowIso: new Date().toISOString(),
    });

    this.audit(
      actor.username,
      'iam.role.created',
      `iam:role:${created.id}`,
      'success',
      {
        roleId: created.id,
        roleName: created.name,
        slug: created.slug,
        permissionCount: created.permissions.length,
      },
      meta.correlationId
    );
    return created;
  }

  duplicateRole(
    actor: IamAuthenticatedActor,
    sourceRoleId: string,
    request: DuplicateRoleRequest,
    meta: RequestMeta = {}
  ): IamRoleDetail {
    const source = this.repo.getRoleRowById(sourceRoleId);
    if (!source) {
      throw new IamError('IAM_ROLE_NOT_FOUND', 'Source role not found.', 404);
    }
    const sourcePerms = this.repo.getRolePermissions(source.id);
    this.assertCanGrantPermissions(
      actor,
      sourcePerms,
      `duplicate role '${source.name}'`
    );

    const name = validateRoleName(request.name);
    const slug = slugifyRoleName(name);
    if (this.repo.roleNameOrSlugExists(name, slug)) {
      throw new IamError(
        'IAM_ROLE_ALREADY_EXISTS',
        `A role named '${name}' or slug '${slug}' already exists.`,
        409
      );
    }

    const description =
      typeof request.description === 'string' && request.description.trim().length > 0
        ? request.description.trim().slice(0, 400)
        : `Duplicated from ${source.name}. ${source.description}`.slice(0, 400);

    const created = this.repo.createRole({
      name,
      slug,
      description,
      permissions: sourcePerms,
      createdBy: actor.username,
      nowIso: new Date().toISOString(),
    });

    this.audit(
      actor.username,
      'iam.role.duplicated',
      `iam:role:${created.id}`,
      'success',
      {
        sourceRoleId: source.id,
        sourceRoleSlug: source.slug,
        newRoleId: created.id,
        newRoleName: created.name,
        permissionCount: created.permissions.length,
      },
      meta.correlationId
    );
    return created;
  }

  updateRole(
    actor: IamAuthenticatedActor,
    roleId: string,
    request: UpdateRoleRequest,
    meta: RequestMeta = {}
  ): IamRoleDetail {
    const existing = this.repo.getRoleRowById(roleId);
    if (!existing) {
      throw new IamError('IAM_ROLE_NOT_FOUND', 'Role not found.', 404);
    }
    if (Number(existing.is_system) === 1 || Number(existing.is_protected) === 1) {
      throw new IamError(
        'IAM_SYSTEM_ROLE_PROTECTED',
        `Built-in system role '${existing.name}' is protected and cannot be modified. Duplicate it to create a customized role.`,
        403
      );
    }

    const name =
      request.name !== undefined ? validateRoleName(request.name) : existing.name;
    const slug = request.name !== undefined ? slugifyRoleName(name) : existing.slug;
    const description =
      request.description !== undefined
        ? String(request.description).trim().slice(0, 400)
        : existing.description;

    if (this.repo.roleNameOrSlugExists(name, slug, roleId)) {
      throw new IamError(
        'IAM_ROLE_ALREADY_EXISTS',
        `Another role named '${name}' or slug '${slug}' already exists.`,
        409
      );
    }

    const updated = this.repo.updateRoleMetadata(roleId, {
      name,
      slug,
      description,
      nowIso: new Date().toISOString(),
    })!;

    this.audit(
      actor.username,
      'iam.role.updated',
      `iam:role:${updated.id}`,
      'success',
      {
        roleId: updated.id,
        roleName: updated.name,
        slug: updated.slug,
      },
      meta.correlationId
    );
    return updated;
  }

  updateRolePermissions(
    actor: IamAuthenticatedActor,
    roleId: string,
    permissionsRaw: unknown,
    meta: RequestMeta = {}
  ): IamRoleDetail {
    const existing = this.repo.getRoleRowById(roleId);
    if (!existing) {
      throw new IamError('IAM_ROLE_NOT_FOUND', 'Role not found.', 404);
    }
    if (Number(existing.is_system) === 1 || Number(existing.is_protected) === 1) {
      throw new IamError(
        'IAM_SYSTEM_ROLE_PROTECTED',
        `Built-in system role '${existing.name}' permissions are immutable. Duplicate it to customize permissions.`,
        403
      );
    }

    const permissions = this.validatePermissionList(permissionsRaw);
    this.assertCanGrantPermissions(
      actor,
      permissions,
      `update permissions for role '${existing.name}'`
    );

    const previousPermissions = this.repo.getRolePermissions(roleId);
    const updated = this.repo.replaceRolePermissions(
      roleId,
      permissions,
      actor.username,
      new Date().toISOString()
    )!;

    this.audit(
      actor.username,
      'iam.role.permissions_updated',
      `iam:role:${updated.id}`,
      'success',
      {
        roleId: updated.id,
        roleName: updated.name,
        previousCount: previousPermissions.length,
        newCount: updated.permissions.length,
      },
      meta.correlationId
    );
    return updated;
  }

  deleteRole(
    actor: IamAuthenticatedActor,
    roleId: string,
    meta: RequestMeta = {}
  ): void {
    const existing = this.repo.getRoleRowById(roleId);
    if (!existing) {
      throw new IamError('IAM_ROLE_NOT_FOUND', 'Role not found.', 404);
    }
    if (Number(existing.is_system) === 1 || Number(existing.is_protected) === 1) {
      throw new IamError(
        'IAM_SYSTEM_ROLE_PROTECTED',
        `Built-in system role '${existing.name}' is protected and cannot be deleted.`,
        403
      );
    }
    const assignedUsers = this.repo.getRoleUserCount(roleId);
    if (assignedUsers > 0) {
      throw new IamError(
        'IAM_ROLE_IN_USE',
        `Role '${existing.name}' is currently assigned to ${assignedUsers} user(s). Reassign those users before deleting the role.`,
        409
      );
    }

    this.repo.deleteRole(roleId);
    this.audit(
      actor.username,
      'iam.role.deleted',
      `iam:role:${existing.id}`,
      'success',
      {
        roleId: existing.id,
        roleName: existing.name,
        slug: existing.slug,
      },
      meta.correlationId
    );
  }

  // --- Session Management ---

  listSessions(
    actor: IamAuthenticatedActor,
    options: { userId?: string; includeRevoked?: boolean } = {}
  ): IamSessionSummary[] {
    return this.repo.listSessions({
      userId: options.userId,
      includeRevoked: options.includeRevoked,
      currentSessionId: actor.sessionId,
    });
  }

  revokeSession(
    actor: IamAuthenticatedActor,
    sessionId: string,
    meta: RequestMeta = {},
    allowSelfOnly = false
  ): void {
    const session = this.repo.getSessionById(sessionId);
    if (!session) {
      throw new IamError('IAM_SESSION_NOT_FOUND', 'Session not found.', 404);
    }

    if (allowSelfOnly && session.user_id !== actor.userId) {
      throw new IamError(
        'RBAC_PERMISSION_DENIED',
        'You may only revoke your own sessions from your profile.',
        403
      );
    }

    if (!allowSelfOnly && session.user_id !== actor.userId) {
      this.assertNotTargetingSuperAdminAsNonSuperAdmin(actor, session.user_id);
    }

    const nowIso = new Date().toISOString();
    this.repo.revokeSessionById(
      sessionId,
      session.user_id === actor.userId ? 'self_revoked' : `revoked_by_${actor.username}`,
      nowIso
    );
    this.sessionCsrfCache.delete(sessionId);

    this.audit(
      actor.username,
      'iam.session.revoked',
      `iam:session:${sessionId}`,
      'success',
      {
        sessionId,
        targetUserId: session.user_id,
        selfAction: session.user_id === actor.userId,
      },
      meta.correlationId
    );
  }

  revokeAllUserSessions(
    actor: IamAuthenticatedActor,
    targetUserId: string,
    meta: RequestMeta = {},
    excludeCurrent = false
  ): number {
    const target = this.repo.getUserRowById(targetUserId);
    if (!target) {
      throw new IamError('IAM_USER_NOT_FOUND', 'User account not found.', 404);
    }
    if (targetUserId !== actor.userId) {
      this.assertNotTargetingSuperAdminAsNonSuperAdmin(actor, targetUserId);
    }

    const nowIso = new Date().toISOString();
    const count = this.repo.revokeAllSessionsForUser(
      targetUserId,
      targetUserId === actor.userId ? 'self_revoke_all' : `revoked_by_${actor.username}`,
      nowIso,
      excludeCurrent ? actor.sessionId : undefined
    );

    this.audit(
      actor.username,
      'iam.session.revoked',
      `iam:user:${targetUserId}`,
      'success',
      {
        targetUserId,
        targetUsername: target.username,
        revokedCount: count,
        excludeCurrent,
      },
      meta.correlationId
    );

    return count;
  }

  getAuthDiagnostics(): IamAuthDiagnostics {
    const bootstrap = this.repo.getBootstrapState();
    const stats = this.repo.getStats();
    return {
      bootstrapped: bootstrap.isBootstrapped,
      totalUsers: stats.totalUsers,
      activeUsers: stats.activeUsers,
      totalRoles: stats.totalRoles,
      customRoles: stats.customRoles,
      totalPermissions: stats.totalPermissions,
      activeSessionCount: stats.activeSessionCount,
      passwordHashAlgorithm: PASSWORD_HASH_VERSION,
      sessionTtlMinutes: this.getSessionTtlMinutes(),
      mfaSupported: false,
      ssoSupported: false,
    };
  }
}
