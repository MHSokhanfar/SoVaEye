import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'crypto';
import type { OperationalDatabase } from '../ops/database';

export interface OperatorSession {
  readonly token: string;
  readonly operatorId: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
}

export interface OperatorAuthStatus {
  readonly mode:
    | 'env_passcode'
    | 'claimed_persistent'
    | 'claimed_memory'
    | 'unclaimed_first_run';
  readonly passcodeConfigured: boolean;
  readonly persistentSessions: boolean;
  readonly multiUserRbacAvailable: false;
  readonly limitationNote: string;
}

export interface OperatorAuthServiceOptions {
  readonly db?: OperationalDatabase;
  readonly sessionTtlMs?: number;
  readonly maxFailedAttempts?: number;
  readonly lockoutWindowMs?: number;
  readonly lockoutDurationMs?: number;
}

interface StoredHash {
  readonly saltHex: string;
  readonly digestHex: string;
}

interface RateLimitState {
  failures: number[];
  lockedUntilMs: number;
}

const DEFAULT_SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours
const MIN_PASSCODE_LENGTH = 8;
const DEFAULT_MAX_FAILED_ATTEMPTS = 5;
const DEFAULT_LOCKOUT_WINDOW_MS = 5 * 60 * 1000; // 5 minutes
const DEFAULT_LOCKOUT_DURATION_MS = 60 * 1000; // 60 seconds

function deriveScrypt(passcode: string, saltHex: string): Buffer {
  return scryptSync(passcode, saltHex, 32);
}

function hashPasscode(passcode: string): StoredHash {
  const saltHex = randomBytes(16).toString('hex');
  const digestHex = deriveScrypt(passcode, saltHex).toString('hex');
  return { saltHex, digestHex };
}

function verifyPasscodeHash(passcode: string, stored: StoredHash): boolean {
  const actual = deriveScrypt(passcode, stored.saltHex);
  const expected = Buffer.from(stored.digestHex, 'hex');
  if (actual.length !== expected.length) return false;
  return timingSafeEqual(actual, expected);
}

export function hashSessionToken(rawToken: string): string {
  return createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

/**
 * Server-side Operator Session Guard protecting sensitive Infrastructure,
 * Operational, and (in production) Assessment APIs for single-operator pilot
 * deployments.
 *
 * Security & persistence properties:
 * - Reads `process.env.SOVAEYE_OPERATOR_PASSCODE` when configured (overrides any
 *   claimed passcode).
 * - Persists claimed salted scrypt hash and SHA-256-hashed sessions in SQLite
 *   when initialized with an OperationalDatabase (never stores plaintext passcodes
 *   or raw bearer tokens).
 * - Enforces sliding-window brute-force lockout per client key.
 * - Explicitly revokes logged-out sessions in both memory and SQLite.
 */
export class OperatorAuthService {
  private readonly db: OperationalDatabase | null;
  private readonly sessionTtlMs: number;
  private readonly maxFailedAttempts: number;
  private readonly lockoutWindowMs: number;
  private readonly lockoutDurationMs: number;

  private claimedHash: StoredHash | null = null;
  private claimedOperatorId: string | null = null;
  // Indexed strictly by SHA-256 token hash (never raw bearer token)
  private readonly sessions = new Map<
    string,
    { operatorId: string; issuedAtMs: number; expiresAtMs: number }
  >();
  private readonly rateLimits = new Map<string, RateLimitState>();

  constructor(options: OperatorAuthServiceOptions = {}) {
    this.db = options.db ?? null;
    this.sessionTtlMs = options.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS;
    this.maxFailedAttempts =
      options.maxFailedAttempts ?? DEFAULT_MAX_FAILED_ATTEMPTS;
    this.lockoutWindowMs = options.lockoutWindowMs ?? DEFAULT_LOCKOUT_WINDOW_MS;
    this.lockoutDurationMs =
      options.lockoutDurationMs ?? DEFAULT_LOCKOUT_DURATION_MS;

    if (this.db && this.db.isOpen()) {
      this.hydrateFromDatabase();
    }
  }

  private hydrateFromDatabase(): void {
    if (!this.db || !this.db.isOpen()) return;
    const conn = this.db.getConnection();
    const row = conn
      .prepare(
        'SELECT operator_id, salt_hex, digest_hex FROM operator_auth_config WHERE id = 1'
      )
      .get() as
      | { operator_id: string; salt_hex: string; digest_hex: string }
      | undefined;
    if (row) {
      this.claimedOperatorId = row.operator_id;
      this.claimedHash = {
        saltHex: row.salt_hex,
        digestHex: row.digest_hex,
      };
    }
    this.purgeExpiredSessions();
  }

  private getConfiguredEnvPasscode(): string | null {
    const raw = process.env.SOVAEYE_OPERATOR_PASSCODE;
    return raw && raw.trim().length > 0 ? raw.trim() : null;
  }

  private checkRateLimit(clientKey: string): void {
    const now = Date.now();
    const state = this.rateLimits.get(clientKey);
    if (!state) return;
    if (state.lockedUntilMs > now) {
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((state.lockedUntilMs - now) / 1000)
      );
      throw Object.assign(
        new Error(
          `Too many failed authentication attempts. Retry after ${retryAfterSeconds} seconds.`
        ),
        {
          code: 'AUTH_RATE_LIMITED',
          statusCode: 429,
          retryAfterSeconds,
        }
      );
    }
  }

  private recordFailedAttempt(clientKey: string): void {
    const now = Date.now();
    const state = this.rateLimits.get(clientKey) ?? {
      failures: [],
      lockedUntilMs: 0,
    };
    state.failures = state.failures.filter(
      (ts) => now - ts <= this.lockoutWindowMs
    );
    state.failures.push(now);
    if (state.failures.length >= this.maxFailedAttempts) {
      state.lockedUntilMs = now + this.lockoutDurationMs;
      state.failures = [];
    }
    this.rateLimits.set(clientKey, state);
  }

  private clearFailedAttempts(clientKey: string): void {
    this.rateLimits.delete(clientKey);
  }

  getStatus(): OperatorAuthStatus {
    const envPasscode = this.getConfiguredEnvPasscode();
    const persistent = Boolean(this.db && this.db.isOpen());
    if (envPasscode) {
      return {
        mode: 'env_passcode',
        passcodeConfigured: true,
        persistentSessions: persistent,
        multiUserRbacAvailable: false,
        limitationNote:
          'Protected by single-operator server passcode (SOVAEYE_OPERATOR_PASSCODE). Multi-user RBAC and SSO are not implemented in this controlled pilot build.',
      };
    }
    if (this.claimedHash) {
      return {
        mode: persistent ? 'claimed_persistent' : 'claimed_memory',
        passcodeConfigured: true,
        persistentSessions: persistent,
        multiUserRbacAvailable: false,
        limitationNote: persistent
          ? 'Protected by a persisted claimed operator passcode (salted scrypt digest). Set SOVAEYE_OPERATOR_PASSCODE in production environments.'
          : 'Protected by an in-memory claimed operator passcode for this server session. Set SOVAEYE_OPERATOR_PASSCODE in server environment secrets before sharing or deploying.',
      };
    }
    return {
      mode: 'unclaimed_first_run',
      passcodeConfigured: false,
      persistentSessions: persistent,
      multiUserRbacAvailable: false,
      limitationNote:
        'Operator APIs require authentication. Claim an operator passcode below or configure SOVAEYE_OPERATOR_PASSCODE on the server.',
    };
  }

  claimInitialPasscode(
    operatorId: string,
    passcode: string,
    clientKey = 'default'
  ): OperatorSession {
    this.checkRateLimit(clientKey);
    if (this.getConfiguredEnvPasscode()) {
      throw Object.assign(
        new Error(
          'Operator passcode is managed by server environment configuration (SOVAEYE_OPERATOR_PASSCODE).'
        ),
        { code: 'PASSCODE_ALREADY_CONFIGURED', statusCode: 409 }
      );
    }
    if (this.claimedHash) {
      throw Object.assign(
        new Error(
          'Operator passcode has already been claimed. Sign in instead.'
        ),
        { code: 'PASSCODE_ALREADY_CLAIMED', statusCode: 409 }
      );
    }
    const cleanOperator = String(operatorId ?? '').trim().slice(0, 80);
    if (!cleanOperator) {
      throw Object.assign(
        new Error('Operator identity (name or email) is required.'),
        {
          code: 'INVALID_OPERATOR_ID',
          statusCode: 400,
        }
      );
    }
    const cleanPass = String(passcode ?? '');
    if (cleanPass.length < MIN_PASSCODE_LENGTH || cleanPass.length > 128) {
      throw Object.assign(
        new Error(
          `Operator passcode must be between ${MIN_PASSCODE_LENGTH} and 128 characters.`
        ),
        { code: 'WEAK_PASSCODE', statusCode: 400 }
      );
    }

    const hashed = hashPasscode(cleanPass);
    const nowIso = new Date().toISOString();

    if (this.db && this.db.isOpen()) {
      this.db
        .getConnection()
        .prepare(
          `INSERT INTO operator_auth_config (id, operator_id, salt_hex, digest_hex, claimed_at, updated_at)
           VALUES (1, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             operator_id = excluded.operator_id,
             salt_hex = excluded.salt_hex,
             digest_hex = excluded.digest_hex,
             updated_at = excluded.updated_at`
        )
        .run(
          cleanOperator,
          hashed.saltHex,
          hashed.digestHex,
          nowIso,
          nowIso
        );
    }

    this.claimedHash = hashed;
    this.claimedOperatorId = cleanOperator;
    this.clearFailedAttempts(clientKey);
    return this.issueSession(cleanOperator, clientKey);
  }

  login(
    operatorId: string,
    passcode: string,
    clientKey = 'default'
  ): OperatorSession {
    this.checkRateLimit(clientKey);

    const cleanOperator =
      String(operatorId ?? '').trim().slice(0, 80) ||
      this.claimedOperatorId ||
      'operator';
    const cleanPass = String(passcode ?? '');
    if (!cleanPass) {
      this.recordFailedAttempt(clientKey);
      throw Object.assign(new Error('Operator passcode is required.'), {
        code: 'INVALID_CREDENTIALS',
        statusCode: 401,
      });
    }

    const envPasscode = this.getConfiguredEnvPasscode();
    let matched = false;
    if (envPasscode) {
      const a = Buffer.from(cleanPass, 'utf8');
      const b = Buffer.from(envPasscode, 'utf8');
      // Compare fixed-length scrypt digests to prevent length timing leaks
      const salt = 'sovaeye-env-passcode-v1';
      const da = deriveScrypt(cleanPass, salt);
      const db = deriveScrypt(envPasscode, salt);
      matched = a.length === b.length && timingSafeEqual(da, db);
    } else if (this.claimedHash) {
      matched = verifyPasscodeHash(cleanPass, this.claimedHash);
    } else {
      throw Object.assign(
        new Error(
          'No operator passcode configured yet. Complete initial operator setup first.'
        ),
        { code: 'OPERATOR_SETUP_REQUIRED', statusCode: 403 }
      );
    }

    if (!matched) {
      this.recordFailedAttempt(clientKey);
      throw Object.assign(new Error('Invalid operator passcode.'), {
        code: 'INVALID_CREDENTIALS',
        statusCode: 401,
      });
    }

    this.clearFailedAttempts(clientKey);
    return this.issueSession(cleanOperator, clientKey);
  }

  verifyBearerHeader(
    authHeader: string | undefined
  ): { operatorId: string } | null {
    if (!authHeader || typeof authHeader !== 'string') return null;
    const match = /^Bearer\s+([A-Za-z0-9_-]{32,128})$/.exec(authHeader.trim());
    if (!match) return null;
    const tokenHash = hashSessionToken(match[1]);
    const nowMs = Date.now();

    const cached = this.sessions.get(tokenHash);
    if (cached) {
      if (nowMs > cached.expiresAtMs) {
        this.sessions.delete(tokenHash);
        this.deleteSessionFromDb(tokenHash);
        return null;
      }
      return { operatorId: cached.operatorId };
    }

    if (this.db && this.db.isOpen()) {
      const row = this.db
        .getConnection()
        .prepare(
          `SELECT operator_id, issued_at_ms, expires_at_ms, revoked_at_ms
           FROM operator_sessions
           WHERE token_hash = ?`
        )
        .get(tokenHash) as
        | {
            operator_id: string;
            issued_at_ms: number;
            expires_at_ms: number;
            revoked_at_ms: number | null;
          }
        | undefined;

      if (!row || row.revoked_at_ms !== null) {
        return null;
      }
      if (nowMs > Number(row.expires_at_ms)) {
        this.deleteSessionFromDb(tokenHash);
        return null;
      }
      this.sessions.set(tokenHash, {
        operatorId: row.operator_id,
        issuedAtMs: Number(row.issued_at_ms),
        expiresAtMs: Number(row.expires_at_ms),
      });
      return { operatorId: row.operator_id };
    }

    return null;
  }

  logoutBearerHeader(authHeader: string | undefined): {
    revoked: boolean;
    operatorId?: string;
  } {
    if (!authHeader) return { revoked: false };
    const match = /^Bearer\s+([A-Za-z0-9_-]{32,128})$/.exec(authHeader.trim());
    if (!match) return { revoked: false };
    const tokenHash = hashSessionToken(match[1]);
    const cached = this.sessions.get(tokenHash);
    this.sessions.delete(tokenHash);

    let revoked = Boolean(cached);
    let operatorId = cached?.operatorId;

    if (this.db && this.db.isOpen()) {
      const conn = this.db.getConnection();
      if (!operatorId) {
        const row = conn
          .prepare(
            'SELECT operator_id FROM operator_sessions WHERE token_hash = ? AND revoked_at_ms IS NULL'
          )
          .get(tokenHash) as { operator_id?: string } | undefined;
        operatorId = row?.operator_id;
      }
      const res = conn
        .prepare(
          'UPDATE operator_sessions SET revoked_at_ms = ? WHERE token_hash = ? AND revoked_at_ms IS NULL'
        )
        .run(Date.now(), tokenHash);
      if (Number(res.changes ?? 0) > 0) {
        revoked = true;
      }
    }

    return { revoked, operatorId };
  }

  purgeExpiredSessions(nowMs = Date.now()): number {
    let removed = 0;
    for (const [tokenHash, entry] of this.sessions.entries()) {
      if (nowMs > entry.expiresAtMs) {
        this.sessions.delete(tokenHash);
        removed += 1;
      }
    }
    if (this.db && this.db.isOpen()) {
      const res = this.db
        .getConnection()
        .prepare(
          'DELETE FROM operator_sessions WHERE expires_at_ms <= ? OR revoked_at_ms IS NOT NULL'
        )
        .run(nowMs);
      removed = Math.max(removed, Number(res.changes ?? 0));
    }
    return removed;
  }

  getActiveSessionCount(nowMs = Date.now()): number {
    if (this.db && this.db.isOpen()) {
      const row = this.db
        .getConnection()
        .prepare(
          'SELECT COUNT(*) AS cnt FROM operator_sessions WHERE revoked_at_ms IS NULL AND expires_at_ms > ?'
        )
        .get(nowMs) as { cnt?: number };
      return Number(row?.cnt ?? 0);
    }
    let count = 0;
    for (const entry of this.sessions.values()) {
      if (nowMs <= entry.expiresAtMs) count += 1;
    }
    return count;
  }

  /**
   * Lists active and recently issued sessions using strictly redacted session ID prefixes
   * (first 12 hex chars of SHA-256 token digest; NEVER returns raw bearer tokens).
   */
  listSessions(
    currentAuthHeader?: string,
    nowMs = Date.now()
  ): Array<{
    sessionId: string;
    operatorId: string;
    issuedAt: string;
    expiresAt: string;
    remainingSeconds: number;
    status: 'active' | 'expired' | 'revoked';
    isCurrent: boolean;
    clientFingerprint: string | null;
  }> {
    let currentHash: string | null = null;
    if (currentAuthHeader && typeof currentAuthHeader === 'string') {
      const match = /^Bearer\s+([A-Za-z0-9_-]{32,128})$/.exec(
        currentAuthHeader.trim()
      );
      if (match) currentHash = hashSessionToken(match[1]);
    }

    if (this.db && this.db.isOpen()) {
      const rows = this.db
        .getConnection()
        .prepare(
          `SELECT token_hash, operator_id, issued_at_ms, expires_at_ms, revoked_at_ms, client_fingerprint
           FROM operator_sessions
           ORDER BY issued_at_ms DESC
           LIMIT 50`
        )
        .all() as Array<{
        token_hash: string;
        operator_id: string;
        issued_at_ms: number;
        expires_at_ms: number;
        revoked_at_ms: number | null;
        client_fingerprint: string | null;
      }>;

      return rows.map((row) => {
        const expMs = Number(row.expires_at_ms);
        const status: 'active' | 'expired' | 'revoked' =
          row.revoked_at_ms !== null
            ? 'revoked'
            : nowMs > expMs
              ? 'expired'
              : 'active';
        return {
          sessionId: row.token_hash.slice(0, 12),
          operatorId: row.operator_id,
          issuedAt: new Date(Number(row.issued_at_ms)).toISOString(),
          expiresAt: new Date(expMs).toISOString(),
          remainingSeconds:
            status === 'active' ? Math.max(0, Math.floor((expMs - nowMs) / 1000)) : 0,
          status,
          isCurrent: currentHash !== null && row.token_hash === currentHash,
          clientFingerprint: row.client_fingerprint,
        };
      });
    }

    const out: Array<{
      sessionId: string;
      operatorId: string;
      issuedAt: string;
      expiresAt: string;
      remainingSeconds: number;
      status: 'active' | 'expired' | 'revoked';
      isCurrent: boolean;
      clientFingerprint: string | null;
    }> = [];
    for (const [tokenHash, entry] of this.sessions.entries()) {
      const status = nowMs > entry.expiresAtMs ? 'expired' : 'active';
      out.push({
        sessionId: tokenHash.slice(0, 12),
        operatorId: entry.operatorId,
        issuedAt: new Date(entry.issuedAtMs).toISOString(),
        expiresAt: new Date(entry.expiresAtMs).toISOString(),
        remainingSeconds:
          status === 'active'
            ? Math.max(0, Math.floor((entry.expiresAtMs - nowMs) / 1000))
            : 0,
        status,
        isCurrent: currentHash !== null && tokenHash === currentHash,
        clientFingerprint: null,
      });
    }
    return out.sort((a, b) => b.issuedAt.localeCompare(a.issuedAt));
  }

  /**
   * Revokes a specific session by its redacted 12-char sessionId prefix.
   */
  revokeSessionById(
    sessionIdPrefix: string,
    currentAuthHeader?: string
  ): { revoked: boolean; revokedCurrent: boolean } {
    const cleanPrefix = String(sessionIdPrefix ?? '').trim().toLowerCase();
    if (!/^[0-9a-f]{12}$/.test(cleanPrefix)) {
      return { revoked: false, revokedCurrent: false };
    }

    let currentHash: string | null = null;
    if (currentAuthHeader) {
      const match = /^Bearer\s+([A-Za-z0-9_-]{32,128})$/.exec(
        currentAuthHeader.trim()
      );
      if (match) currentHash = hashSessionToken(match[1]);
    }

    let revoked = false;
    let revokedCurrent = false;

    for (const tokenHash of Array.from(this.sessions.keys())) {
      if (tokenHash.startsWith(cleanPrefix)) {
        this.sessions.delete(tokenHash);
        revoked = true;
        if (currentHash === tokenHash) revokedCurrent = true;
      }
    }

    if (this.db && this.db.isOpen()) {
      const conn = this.db.getConnection();
      const rows = conn
        .prepare(
          'SELECT token_hash FROM operator_sessions WHERE token_hash LIKE ? AND revoked_at_ms IS NULL'
        )
        .all(`${cleanPrefix}%`) as Array<{ token_hash: string }>;
      const nowMs = Date.now();
      for (const r of rows) {
        conn
          .prepare(
            'UPDATE operator_sessions SET revoked_at_ms = ? WHERE token_hash = ? AND revoked_at_ms IS NULL'
          )
          .run(nowMs, r.token_hash);
        revoked = true;
        if (currentHash === r.token_hash) revokedCurrent = true;
      }
    }

    return { revoked, revokedCurrent };
  }

  /**
   * Revokes all active operator sessions EXCEPT the caller's current session.
   */
  revokeOtherSessions(currentAuthHeader: string | undefined): number {
    if (!currentAuthHeader) return 0;
    const match = /^Bearer\s+([A-Za-z0-9_-]{32,128})$/.exec(
      currentAuthHeader.trim()
    );
    if (!match) return 0;
    const currentHash = hashSessionToken(match[1]);
    let revokedCount = 0;

    for (const tokenHash of Array.from(this.sessions.keys())) {
      if (tokenHash !== currentHash) {
        this.sessions.delete(tokenHash);
        revokedCount += 1;
      }
    }

    if (this.db && this.db.isOpen()) {
      const res = this.db
        .getConnection()
        .prepare(
          'UPDATE operator_sessions SET revoked_at_ms = ? WHERE token_hash != ? AND revoked_at_ms IS NULL'
        )
        .run(Date.now(), currentHash);
      revokedCount = Math.max(revokedCount, Number(res.changes ?? 0));
    }

    return revokedCount;
  }

  /**
   * Returns single-operator authentication diagnostics including active lockout windows
   * and recent sliding-window login failures (never exposing passcodes or tokens).
   */
  getAuthDiagnostics(nowMs = Date.now()): {
    status: OperatorAuthStatus;
    sessionTtlSeconds: number;
    maxFailedAttempts: number;
    lockoutWindowSeconds: number;
    lockoutDurationSeconds: number;
    activeSessionCount: number;
    activeLockoutCount: number;
    recentFailureBuckets: Array<{
      clientKey: string;
      recentFailures: number;
      locked: boolean;
      lockedUntil: string | null;
    }>;
  } {
    const recentFailureBuckets: Array<{
      clientKey: string;
      recentFailures: number;
      locked: boolean;
      lockedUntil: string | null;
    }> = [];
    let activeLockoutCount = 0;

    for (const [clientKey, state] of this.rateLimits.entries()) {
      const recent = state.failures.filter(
        (ts) => nowMs - ts <= this.lockoutWindowMs
      );
      const locked = state.lockedUntilMs > nowMs;
      if (locked) activeLockoutCount += 1;
      if (recent.length > 0 || locked) {
        recentFailureBuckets.push({
          clientKey,
          recentFailures: recent.length,
          locked,
          lockedUntil: locked ? new Date(state.lockedUntilMs).toISOString() : null,
        });
      }
    }

    return {
      status: this.getStatus(),
      sessionTtlSeconds: Math.floor(this.sessionTtlMs / 1000),
      maxFailedAttempts: this.maxFailedAttempts,
      lockoutWindowSeconds: Math.floor(this.lockoutWindowMs / 1000),
      lockoutDurationSeconds: Math.floor(this.lockoutDurationMs / 1000),
      activeSessionCount: this.getActiveSessionCount(nowMs),
      activeLockoutCount,
      recentFailureBuckets,
    };
  }

  private deleteSessionFromDb(tokenHash: string): void {
    if (!this.db || !this.db.isOpen()) return;
    try {
      this.db
        .getConnection()
        .prepare('DELETE FROM operator_sessions WHERE token_hash = ?')
        .run(tokenHash);
    } catch {
      // Non-fatal cleanup
    }
  }

  private issueSession(
    operatorId: string,
    clientFingerprint = 'default'
  ): OperatorSession {
    const token = randomBytes(32).toString('base64url');
    const tokenHash = hashSessionToken(token);
    const nowMs = Date.now();
    const expiresAtMs = nowMs + this.sessionTtlMs;

    this.sessions.set(tokenHash, {
      operatorId,
      issuedAtMs: nowMs,
      expiresAtMs,
    });

    if (this.db && this.db.isOpen()) {
      this.db
        .getConnection()
        .prepare(
          `INSERT INTO operator_sessions (token_hash, operator_id, issued_at_ms, expires_at_ms, revoked_at_ms, client_fingerprint)
           VALUES (?, ?, ?, ?, NULL, ?)`
        )
        .run(
          tokenHash,
          operatorId,
          nowMs,
          expiresAtMs,
          clientFingerprint.slice(0, 120)
        );
    }

    return {
      token,
      operatorId,
      issuedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  }
}

