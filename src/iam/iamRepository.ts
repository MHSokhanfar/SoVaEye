import crypto from 'node:crypto';
import type { OperationalDatabase } from '../ops/database';
import {
  PERMISSION_CATALOG,
  SUPER_ADMIN_ROLE_ID,
  SUPER_ADMIN_ROLE_SLUG,
  SYSTEM_ROLES,
} from './permissionCatalog';
import {
  IamBootstrapMethod,
  IamBootstrapStateRecord,
  IamError,
  IamRoleDetail,
  IamRoleSummary,
  IamSessionSummary,
  IamUserDetail,
  IamUserStatus,
  IamUserSummary,
  PermissionDefinition,
  PermissionKey,
} from './types';

export interface IamUserRow {
  id: string;
  username: string;
  email: string | null;
  display_name: string;
  password_hash: string;
  password_version: string;
  status: IamUserStatus;
  must_change_password: number;
  failed_login_attempts: number;
  locked_until: string | null;
  last_login_at: string | null;
  last_login_ip: string | null;
  password_changed_at: string;
  created_at: string;
  updated_at: string;
  created_by: string | null;
}

export interface IamRoleRow {
  id: string;
  name: string;
  slug: string;
  description: string;
  is_system: number;
  is_protected: number;
  created_at: string;
  updated_at: string;
  created_by: string | null;
}

export interface IamSessionRow {
  id: string;
  user_id: string;
  token_hash: string;
  csrf_token_hash: string;
  issued_at: string;
  expires_at: string;
  last_seen_at: string;
  revoked_at: string | null;
  revoked_reason: string | null;
  ip_address: string | null;
  user_agent: string | null;
  auth_method: string;
}

export interface IamPasswordResetRow {
  id: string;
  user_id: string;
  token_hash: string;
  expires_at: string;
  used_at: string | null;
  created_by: string;
  created_at: string;
}

export class IamRepository {
  constructor(private readonly db: OperationalDatabase) {}

  /**
   * Idempotently seeds all 62 permissions and 7 protected built-in system roles.
   * Ensures protected system roles always retain their canonical permission set.
   */
  seedCatalogIfNeeded(nowIso = new Date().toISOString()): void {
    const conn = this.db.getConnection();
    this.db.runInTransaction(() => {
      const upsertPerm = conn.prepare(
        `INSERT INTO iam_permissions (key, domain, name, description, is_sensitive)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET
           domain = excluded.domain,
           name = excluded.name,
           description = excluded.description,
           is_sensitive = excluded.is_sensitive`
      );
      for (const perm of PERMISSION_CATALOG) {
        upsertPerm.run(
          perm.key,
          perm.domain,
          perm.name,
          perm.description,
          perm.isSensitive ? 1 : 0
        );
      }

      const upsertRole = conn.prepare(
        `INSERT INTO iam_roles (id, name, slug, description, is_system, is_protected, created_at, updated_at, created_by)
         VALUES (?, ?, ?, ?, 1, 1, ?, ?, 'system')
         ON CONFLICT(id) DO UPDATE SET
           name = excluded.name,
           slug = excluded.slug,
           description = excluded.description,
           is_system = 1,
           is_protected = 1`
      );
      const deleteRolePerms = conn.prepare(
        'DELETE FROM iam_role_permissions WHERE role_id = ?'
      );
      const insertRolePerm = conn.prepare(
        `INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
         VALUES (?, ?, ?, 'system')`
      );

      for (const role of SYSTEM_ROLES) {
        upsertRole.run(
          role.id,
          role.name,
          role.slug,
          role.description,
          nowIso,
          nowIso
        );
        deleteRolePerms.run(role.id);
        for (const permKey of role.permissions) {
          insertRolePerm.run(role.id, permKey, nowIso);
        }
      }

      conn.exec(
        'INSERT OR IGNORE INTO iam_bootstrap_state (id, is_bootstrapped) VALUES (1, 0);'
      );
      conn.exec(
        `INSERT OR IGNORE INTO system_setup_state (
          id, setup_status, setup_completed, setup_version, interrupted_recovery_count, updated_at
        ) VALUES (1, 'pending', 0, '1.0', 0, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));`
      );
    });
  }

  /**
   * Reconciles authoritative setup state on startup or after an interrupted setup.
   *
   * Safety guarantees:
   * - If any IAM user exists OR iam_bootstrap_state.is_bootstrapped = 1 while
   *   system_setup_state is incomplete, immediately locks setup as completed
   *   (fail-closed; existing users, usernames, passwords, roles, permissions, and
   *   sessions are never modified).
   * - If system_setup_state was left in 'in_progress' with zero IAM users and
   *   is_bootstrapped = 0 (e.g., process crash prior to commit), safely resets
   *   setup_status back to 'pending' and records an interrupted recovery event.
   */
  reconcileSetupState(nowIso = new Date().toISOString()): {
    reconciled: boolean;
    reason: 'none' | 'locked_existing_installation' | 'recovered_interrupted_setup' | 'synced_bootstrap_flag';
    state: IamBootstrapStateRecord;
  } {
    const conn = this.db.getConnection();
    let reason:
      | 'none'
      | 'locked_existing_installation'
      | 'recovered_interrupted_setup'
      | 'synced_bootstrap_flag' = 'none';

    this.db.runInTransaction(() => {
      conn.exec(
        'INSERT OR IGNORE INTO iam_bootstrap_state (id, is_bootstrapped) VALUES (1, 0);'
      );
      conn.exec(
        `INSERT OR IGNORE INTO system_setup_state (
          id, setup_status, setup_completed, setup_version, interrupted_recovery_count, updated_at
        ) VALUES (1, 'pending', 0, '1.0', 0, '${nowIso.replace(/'/g, "''")}');`
      );

      const bsRow = conn
        .prepare(
          `SELECT is_bootstrapped, bootstrapped_at, bootstrapped_user_id, bootstrap_method
           FROM iam_bootstrap_state WHERE id = 1`
        )
        .get() as
        | {
            is_bootstrapped?: number;
            bootstrapped_at?: string | null;
            bootstrapped_user_id?: string | null;
            bootstrap_method?: IamBootstrapMethod | null;
          }
        | undefined;

      const setupRow = conn
        .prepare(
          `SELECT setup_status, setup_completed, setup_completed_at, initialized_by_user_id,
                  initialization_method, interrupted_recovery_count
           FROM system_setup_state WHERE id = 1`
        )
        .get() as
        | {
            setup_status?: 'pending' | 'in_progress' | 'completed';
            setup_completed?: number;
            setup_completed_at?: string | null;
            initialized_by_user_id?: string | null;
            initialization_method?: 'web_ui' | 'cli' | 'api' | 'legacy_reconciled' | null;
            interrupted_recovery_count?: number;
          }
        | undefined;

      const userCountRow = conn
        .prepare('SELECT COUNT(*) AS cnt FROM iam_users')
        .get() as { cnt?: number } | undefined;
      const hasUsers = Number(userCountRow?.cnt ?? 0) > 0;
      const bsFlag = Number(bsRow?.is_bootstrapped ?? 0) === 1;
      const setupFlag = Number(setupRow?.setup_completed ?? 0) === 1;

      if ((bsFlag || hasUsers) && !setupFlag) {
        let resolvedUserId = bsRow?.bootstrapped_user_id ?? setupRow?.initialized_by_user_id ?? null;
        if (!resolvedUserId && hasUsers) {
          const firstAdmin = conn
            .prepare(
              `SELECT u.id FROM iam_users u
               LEFT JOIN iam_user_roles ur ON ur.user_id = u.id
               LEFT JOIN iam_roles r ON r.id = ur.role_id AND r.slug = ?
               ORDER BY CASE WHEN r.id IS NOT NULL THEN 0 ELSE 1 END, u.created_at ASC
               LIMIT 1`
            )
            .get(SUPER_ADMIN_ROLE_SLUG) as { id?: string } | undefined;
          resolvedUserId = firstAdmin?.id ?? null;
        }
        const completedAt = bsRow?.bootstrapped_at ?? setupRow?.setup_completed_at ?? nowIso;
        const initMethod =
          bsRow?.bootstrap_method ?? setupRow?.initialization_method ?? 'legacy_reconciled';
        const incrementRecovery = hasUsers && !bsFlag ? 1 : 0;

        conn
          .prepare(
            `UPDATE system_setup_state
             SET setup_status = 'completed',
                 setup_completed = 1,
                 setup_completed_at = COALESCE(setup_completed_at, ?),
                 initialized_by_user_id = COALESCE(initialized_by_user_id, ?),
                 initialization_method = COALESCE(initialization_method, ?),
                 interrupted_recovery_count = interrupted_recovery_count + ?,
                 last_reconciled_at = ?,
                 updated_at = ?
             WHERE id = 1`
          )
          .run(completedAt, resolvedUserId, initMethod, incrementRecovery, nowIso, nowIso);

        if (!bsFlag) {
          conn
            .prepare(
              `UPDATE iam_bootstrap_state
               SET is_bootstrapped = 1,
                   bootstrapped_at = COALESCE(bootstrapped_at, ?),
                   bootstrapped_user_id = COALESCE(bootstrapped_user_id, ?)
               WHERE id = 1`
            )
            .run(completedAt, resolvedUserId);
        }

        reason = 'locked_existing_installation';
      } else if (setupFlag && !bsFlag) {
        const completedAt = setupRow?.setup_completed_at ?? nowIso;
        conn
          .prepare(
            `UPDATE iam_bootstrap_state
             SET is_bootstrapped = 1,
                 bootstrapped_at = COALESCE(bootstrapped_at, ?),
                 bootstrapped_user_id = COALESCE(bootstrapped_user_id, ?)
             WHERE id = 1`
          )
          .run(completedAt, setupRow?.initialized_by_user_id ?? null);
        conn
          .prepare(
            `UPDATE system_setup_state
             SET last_reconciled_at = ?, updated_at = ?
             WHERE id = 1`
          )
          .run(nowIso, nowIso);
        reason = 'synced_bootstrap_flag';
      } else if (!bsFlag && !hasUsers && !setupFlag && setupRow?.setup_status === 'in_progress') {
        conn
          .prepare(
            `UPDATE system_setup_state
             SET setup_status = 'pending',
                 interrupted_recovery_count = interrupted_recovery_count + 1,
                 last_reconciled_at = ?,
                 updated_at = ?
             WHERE id = 1`
          )
          .run(nowIso, nowIso);
        reason = 'recovered_interrupted_setup';
      }
    });

    return {
      reconciled: reason !== 'none',
      reason,
      state: this.getBootstrapState(),
    };
  }

  getBootstrapState(): IamBootstrapStateRecord {
    const conn = this.db.getConnection();
    const row = conn
      .prepare(
        `SELECT is_bootstrapped, bootstrapped_at, bootstrapped_user_id, bootstrap_method
         FROM iam_bootstrap_state WHERE id = 1`
      )
      .get() as
      | {
          is_bootstrapped?: number;
          bootstrapped_at?: string | null;
          bootstrapped_user_id?: string | null;
          bootstrap_method?: IamBootstrapMethod | null;
        }
      | undefined;

    const setupRow = conn
      .prepare(
        `SELECT setup_status, setup_completed, setup_completed_at, setup_version,
                initialized_by_user_id, initialization_method,
                interrupted_recovery_count, last_reconciled_at
         FROM system_setup_state WHERE id = 1`
      )
      .get() as
      | {
          setup_status?: 'pending' | 'in_progress' | 'completed';
          setup_completed?: number;
          setup_completed_at?: string | null;
          setup_version?: string;
          initialized_by_user_id?: string | null;
          initialization_method?: 'web_ui' | 'cli' | 'api' | 'legacy_reconciled' | null;
          interrupted_recovery_count?: number;
          last_reconciled_at?: string | null;
        }
      | undefined;

    const userCountRow = conn
      .prepare('SELECT COUNT(*) AS cnt FROM iam_users')
      .get() as { cnt?: number } | undefined;
    const hasUsers = Number(userCountRow?.cnt ?? 0) > 0;
    const isBootstrapped =
      Number(row?.is_bootstrapped ?? 0) === 1 ||
      Number(setupRow?.setup_completed ?? 0) === 1 ||
      hasUsers;

    const setupStatus = isBootstrapped
      ? 'completed'
      : setupRow?.setup_status === 'in_progress'
      ? 'in_progress'
      : 'pending';

    return {
      isBootstrapped,
      bootstrappedAt: row?.bootstrapped_at ?? setupRow?.setup_completed_at ?? null,
      bootstrappedUserId: row?.bootstrapped_user_id ?? setupRow?.initialized_by_user_id ?? null,
      bootstrapMethod: row?.bootstrap_method ?? null,
      setupStatus,
      setupCompleted: isBootstrapped,
      setupCompletedAt: setupRow?.setup_completed_at ?? row?.bootstrapped_at ?? null,
      setupVersion: setupRow?.setup_version ?? '1.0',
      initializationMethod:
        setupRow?.initialization_method ?? row?.bootstrap_method ?? (isBootstrapped ? 'legacy_reconciled' : null),
      interruptedRecoveryCount: Number(setupRow?.interrupted_recovery_count ?? 0),
      lastReconciledAt: setupRow?.last_reconciled_at ?? null,
    };
  }

  /**
   * Atomically creates the initial Super Admin account and permanently locks bootstrap
   * and system_setup_state in a single BEGIN IMMEDIATE SQLite transaction.
   * Concurrent callers cannot create two initial Super Admins, and any database failure
   * rolls back completely leaving zero partial user accounts.
   */
  atomicBootstrapSuperAdmin(input: {
    username: string;
    email: string | null;
    displayName: string;
    passwordHash: string;
    passwordVersion: string;
    method: IamBootstrapMethod;
    nowIso: string;
  }): IamUserRow {
    const conn = this.db.getConnection();
    return this.db.runInTransaction(() => {
      const stateRow = conn
        .prepare('SELECT is_bootstrapped FROM iam_bootstrap_state WHERE id = 1')
        .get() as { is_bootstrapped?: number } | undefined;
      const setupRow = conn
        .prepare('SELECT setup_completed FROM system_setup_state WHERE id = 1')
        .get() as { setup_completed?: number } | undefined;
      const userCount = conn
        .prepare('SELECT COUNT(*) AS cnt FROM iam_users')
        .get() as { cnt?: number } | undefined;

      if (
        Number(stateRow?.is_bootstrapped ?? 0) === 1 ||
        Number(setupRow?.setup_completed ?? 0) === 1 ||
        Number(userCount?.cnt ?? 0) > 0
      ) {
        throw new IamError(
          'IAM_ALREADY_BOOTSTRAPPED',
          'SoVaEye initial setup has already been completed and is permanently disabled.',
          409
        );
      }

      const userId = `usr_${crypto.randomBytes(12).toString('hex')}`;
      conn
        .prepare(
          `INSERT INTO iam_users (
            id, username, email, display_name, password_hash, password_version,
            status, must_change_password, failed_login_attempts, locked_until,
            last_login_at, last_login_ip, password_changed_at, created_at, updated_at, created_by
          ) VALUES (?, ?, ?, ?, ?, ?, 'active', 0, 0, NULL, NULL, NULL, ?, ?, ?, 'bootstrap')`
        )
        .run(
          userId,
          input.username,
          input.email,
          input.displayName,
          input.passwordHash,
          input.passwordVersion,
          input.nowIso,
          input.nowIso,
          input.nowIso
        );

      conn
        .prepare(
          `INSERT INTO iam_user_roles (user_id, role_id, assigned_at, assigned_by)
           VALUES (?, ?, ?, 'bootstrap')`
        )
        .run(userId, SUPER_ADMIN_ROLE_ID, input.nowIso);

      conn
        .prepare(
          `UPDATE iam_bootstrap_state
           SET is_bootstrapped = 1,
               bootstrapped_at = ?,
               bootstrapped_user_id = ?,
               bootstrap_method = ?
           WHERE id = 1`
        )
        .run(input.nowIso, userId, input.method);

      conn
        .prepare(
          `UPDATE system_setup_state
           SET setup_status = 'completed',
               setup_completed = 1,
               setup_completed_at = ?,
               initialized_by_user_id = ?,
               initialization_method = ?,
               updated_at = ?
           WHERE id = 1`
        )
        .run(input.nowIso, userId, input.method, input.nowIso);

      const created = conn
        .prepare('SELECT * FROM iam_users WHERE id = ?')
        .get(userId) as unknown as IamUserRow;
      return created;
    });
  }

  getUserRowById(userId: string): IamUserRow | null {
    const conn = this.db.getConnection();
    const row = conn
      .prepare('SELECT * FROM iam_users WHERE id = ?')
      .get(userId) as unknown as IamUserRow | undefined;
    return row ?? null;
  }

  getUserRowByUsernameOrEmail(identifier: string): IamUserRow | null {
    const conn = this.db.getConnection();
    const normalized = identifier.trim();
    const row = conn
      .prepare(
        `SELECT * FROM iam_users
         WHERE username = ? COLLATE NOCASE
            OR (email IS NOT NULL AND email = ? COLLATE NOCASE)
         LIMIT 1`
      )
      .get(normalized, normalized) as unknown as IamUserRow | undefined;
    return row ?? null;
  }

  usernameExists(username: string, excludeUserId?: string): boolean {
    const conn = this.db.getConnection();
    if (excludeUserId) {
      const row = conn
        .prepare(
          'SELECT 1 AS hit FROM iam_users WHERE username = ? COLLATE NOCASE AND id != ? LIMIT 1'
        )
        .get(username, excludeUserId) as { hit?: number } | undefined;
      return row?.hit === 1;
    }
    const row = conn
      .prepare('SELECT 1 AS hit FROM iam_users WHERE username = ? COLLATE NOCASE LIMIT 1')
      .get(username) as { hit?: number } | undefined;
    return row?.hit === 1;
  }

  emailExists(email: string, excludeUserId?: string): boolean {
    const conn = this.db.getConnection();
    if (excludeUserId) {
      const row = conn
        .prepare(
          'SELECT 1 AS hit FROM iam_users WHERE email = ? COLLATE NOCASE AND id != ? LIMIT 1'
        )
        .get(email, excludeUserId) as { hit?: number } | undefined;
      return row?.hit === 1;
    }
    const row = conn
      .prepare('SELECT 1 AS hit FROM iam_users WHERE email = ? COLLATE NOCASE LIMIT 1')
      .get(email) as { hit?: number } | undefined;
    return row?.hit === 1;
  }

  createUser(input: {
    username: string;
    email: string | null;
    displayName: string;
    passwordHash: string;
    passwordVersion: string;
    status: 'active' | 'disabled';
    mustChangePassword: boolean;
    roleIds: string[];
    createdBy: string;
    nowIso: string;
  }): IamUserRow {
    const conn = this.db.getConnection();
    return this.db.runInTransaction(() => {
      const userId = `usr_${crypto.randomBytes(12).toString('hex')}`;
      conn
        .prepare(
          `INSERT INTO iam_users (
            id, username, email, display_name, password_hash, password_version,
            status, must_change_password, failed_login_attempts, locked_until,
            last_login_at, last_login_ip, password_changed_at, created_at, updated_at, created_by
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, NULL, ?, ?, ?, ?)`
        )
        .run(
          userId,
          input.username,
          input.email,
          input.displayName,
          input.passwordHash,
          input.passwordVersion,
          input.status,
          input.mustChangePassword ? 1 : 0,
          input.nowIso,
          input.nowIso,
          input.nowIso,
          input.createdBy
        );

      const assignStmt = conn.prepare(
        `INSERT OR IGNORE INTO iam_user_roles (user_id, role_id, assigned_at, assigned_by)
         VALUES (?, ?, ?, ?)`
      );
      for (const roleId of input.roleIds) {
        assignStmt.run(userId, roleId, input.nowIso, input.createdBy);
      }

      return conn
        .prepare('SELECT * FROM iam_users WHERE id = ?')
        .get(userId) as unknown as IamUserRow;
    });
  }

  updateUserProfile(
    userId: string,
    patch: {
      displayName?: string;
      email?: string | null;
      mustChangePassword?: boolean;
      updatedAt: string;
    }
  ): IamUserRow | null {
    const existing = this.getUserRowById(userId);
    if (!existing) return null;
    const conn = this.db.getConnection();
    const nextDisplayName =
      patch.displayName !== undefined ? patch.displayName : existing.display_name;
    const nextEmail = patch.email !== undefined ? patch.email : existing.email;
    const nextMustChange =
      patch.mustChangePassword !== undefined
        ? patch.mustChangePassword
          ? 1
          : 0
        : existing.must_change_password;

    conn
      .prepare(
        `UPDATE iam_users
         SET display_name = ?, email = ?, must_change_password = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(nextDisplayName, nextEmail, nextMustChange, patch.updatedAt, userId);

    return this.getUserRowById(userId);
  }

  updateUserStatus(
    userId: string,
    status: IamUserStatus,
    nowIso: string,
    resetLockout = false
  ): IamUserRow | null {
    const conn = this.db.getConnection();
    if (resetLockout) {
      conn
        .prepare(
          `UPDATE iam_users
           SET status = ?, failed_login_attempts = 0, locked_until = NULL, updated_at = ?
           WHERE id = ?`
        )
        .run(status, nowIso, userId);
    } else {
      conn
        .prepare(
          `UPDATE iam_users
           SET status = ?, updated_at = ?
           WHERE id = ?`
        )
        .run(status, nowIso, userId);
    }
    return this.getUserRowById(userId);
  }

  updateUserPassword(
    userId: string,
    passwordHash: string,
    passwordVersion: string,
    mustChangePassword: boolean,
    nowIso: string
  ): void {
    const conn = this.db.getConnection();
    conn
      .prepare(
        `UPDATE iam_users
         SET password_hash = ?,
             password_version = ?,
             must_change_password = ?,
             failed_login_attempts = 0,
             locked_until = NULL,
             status = CASE WHEN status = 'locked' THEN 'active' ELSE status END,
             password_changed_at = ?,
             updated_at = ?
         WHERE id = ?`
      )
      .run(
        passwordHash,
        passwordVersion,
        mustChangePassword ? 1 : 0,
        nowIso,
        nowIso,
        userId
      );
  }

  recordFailedLoginAttempt(
    userId: string,
    maxAttempts: number,
    lockoutMs: number,
    nowMs: number
  ): { attempts: number; lockedUntil: string | null } {
    const conn = this.db.getConnection();
    const nowIso = new Date(nowMs).toISOString();
    return this.db.runInTransaction(() => {
      const row = conn
        .prepare('SELECT failed_login_attempts, status FROM iam_users WHERE id = ?')
        .get(userId) as
        | { failed_login_attempts?: number; status?: IamUserStatus }
        | undefined;
      const nextAttempts = Number(row?.failed_login_attempts ?? 0) + 1;
      const shouldLock = nextAttempts >= maxAttempts;
      const lockedUntil = shouldLock ? new Date(nowMs + lockoutMs).toISOString() : null;
      const nextStatus: IamUserStatus =
        row?.status === 'disabled'
          ? 'disabled'
          : shouldLock
          ? 'locked'
          : 'active';

      conn
        .prepare(
          `UPDATE iam_users
           SET failed_login_attempts = ?,
               locked_until = ?,
               status = ?,
               updated_at = ?
           WHERE id = ?`
        )
        .run(nextAttempts, lockedUntil, nextStatus, nowIso, userId);

      return { attempts: nextAttempts, lockedUntil };
    });
  }

  recordSuccessfulLogin(userId: string, ipAddress: string | null, nowIso: string): void {
    const conn = this.db.getConnection();
    conn
      .prepare(
        `UPDATE iam_users
         SET failed_login_attempts = 0,
             locked_until = NULL,
             status = CASE WHEN status = 'locked' THEN 'active' ELSE status END,
             last_login_at = ?,
             last_login_ip = ?,
             updated_at = ?
         WHERE id = ?`
      )
      .run(nowIso, ipAddress, nowIso, userId);
  }

  deleteUser(userId: string): boolean {
    const conn = this.db.getConnection();
    const res = conn.prepare('DELETE FROM iam_users WHERE id = ?').run(userId);
    return Number(res.changes ?? 0) > 0;
  }

  replaceUserRoles(
    userId: string,
    roleIds: string[],
    assignedBy: string,
    nowIso: string
  ): void {
    const conn = this.db.getConnection();
    this.db.runInTransaction(() => {
      conn.prepare('DELETE FROM iam_user_roles WHERE user_id = ?').run(userId);
      const insertStmt = conn.prepare(
        `INSERT OR IGNORE INTO iam_user_roles (user_id, role_id, assigned_at, assigned_by)
         VALUES (?, ?, ?, ?)`
      );
      for (const roleId of roleIds) {
        insertStmt.run(userId, roleId, nowIso, assignedBy);
      }
      conn
        .prepare('UPDATE iam_users SET updated_at = ? WHERE id = ?')
        .run(nowIso, userId);
    });
  }

  getUserRoles(
    userId: string
  ): Array<{ id: string; name: string; slug: string; isSystem: boolean }> {
    const conn = this.db.getConnection();
    const rows = conn
      .prepare(
        `SELECT r.id, r.name, r.slug, r.is_system
         FROM iam_roles r
         INNER JOIN iam_user_roles ur ON ur.role_id = r.id
         WHERE ur.user_id = ?
         ORDER BY r.is_system DESC, r.name ASC`
      )
      .all(userId) as unknown as Array<{
      id: string;
      name: string;
      slug: string;
      is_system: number;
    }>;

    return rows.map((r) => ({
      id: r.id,
      name: r.name,
      slug: r.slug,
      isSystem: Number(r.is_system) === 1,
    }));
  }

  getUserPermissions(userId: string): PermissionKey[] {
    const conn = this.db.getConnection();
    const rows = conn
      .prepare(
        `SELECT DISTINCT rp.permission_key
         FROM iam_user_roles ur
         INNER JOIN iam_role_permissions rp ON rp.role_id = ur.role_id
         WHERE ur.user_id = ?
         ORDER BY rp.permission_key ASC`
      )
      .all(userId) as unknown as Array<{ permission_key: PermissionKey }>;
    return rows.map((r) => r.permission_key);
  }

  countActiveSuperAdmins(excludeUserId?: string): number {
    const conn = this.db.getConnection();
    if (excludeUserId) {
      const row = conn
        .prepare(
          `SELECT COUNT(DISTINCT u.id) AS cnt
           FROM iam_users u
           INNER JOIN iam_user_roles ur ON ur.user_id = u.id
           INNER JOIN iam_roles r ON r.id = ur.role_id
           WHERE r.slug = ?
             AND u.status = 'active'
             AND u.id != ?`
        )
        .get(SUPER_ADMIN_ROLE_SLUG, excludeUserId) as { cnt?: number } | undefined;
      return Number(row?.cnt ?? 0);
    }
    const row = conn
      .prepare(
        `SELECT COUNT(DISTINCT u.id) AS cnt
         FROM iam_users u
         INNER JOIN iam_user_roles ur ON ur.user_id = u.id
         INNER JOIN iam_roles r ON r.id = ur.role_id
         WHERE r.slug = ?
           AND u.status = 'active'`
      )
      .get(SUPER_ADMIN_ROLE_SLUG) as { cnt?: number } | undefined;
    return Number(row?.cnt ?? 0);
  }

  getActiveSessionCountForUser(userId: string, nowIso = new Date().toISOString()): number {
    const conn = this.db.getConnection();
    const row = conn
      .prepare(
        `SELECT COUNT(*) AS cnt FROM iam_sessions
         WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?`
      )
      .get(userId, nowIso) as { cnt?: number } | undefined;
    return Number(row?.cnt ?? 0);
  }

  toUserSummary(row: IamUserRow, nowIso = new Date().toISOString()): IamUserSummary {
    const roles = this.getUserRoles(row.id);
    const isSuperAdmin = roles.some((r) => r.slug === SUPER_ADMIN_ROLE_SLUG);
    return {
      id: row.id,
      username: row.username,
      email: row.email,
      displayName: row.display_name,
      status: row.status,
      mustChangePassword: Number(row.must_change_password) === 1,
      failedLoginAttempts: Number(row.failed_login_attempts ?? 0),
      lockedUntil: row.locked_until,
      lastLoginAt: row.last_login_at,
      lastLoginIp: row.last_login_ip,
      passwordChangedAt: row.password_changed_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      createdBy: row.created_by,
      roles,
      isSuperAdmin,
      activeSessionCount: this.getActiveSessionCountForUser(row.id, nowIso),
    };
  }

  toUserDetail(row: IamUserRow, nowIso = new Date().toISOString()): IamUserDetail {
    return {
      ...this.toUserSummary(row, nowIso),
      permissions: this.getUserPermissions(row.id),
    };
  }

  listUsers(filter?: {
    search?: string;
    status?: IamUserStatus;
    roleId?: string;
  }): IamUserSummary[] {
    const conn = this.db.getConnection();
    const clauses: string[] = [];
    const params: Array<string> = [];

    if (filter?.status) {
      clauses.push('u.status = ?');
      params.push(filter.status);
    }
    if (filter?.search?.trim()) {
      const like = `%${filter.search.trim()}%`;
      clauses.push(
        '(u.username LIKE ? COLLATE NOCASE OR u.display_name LIKE ? COLLATE NOCASE OR COALESCE(u.email, \'\') LIKE ? COLLATE NOCASE)'
      );
      params.push(like, like, like);
    }
    if (filter?.roleId?.trim()) {
      clauses.push(
        'EXISTS (SELECT 1 FROM iam_user_roles ur WHERE ur.user_id = u.id AND ur.role_id = ?)'
      );
      params.push(filter.roleId.trim());
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = conn
      .prepare(`SELECT u.* FROM iam_users u ${whereSql} ORDER BY u.created_at ASC`)
      .all(...params) as unknown as IamUserRow[];
    const nowIso = new Date().toISOString();
    return rows.map((row) => this.toUserSummary(row, nowIso));
  }

  // --- Roles & Permissions ---

  listPermissions(): PermissionDefinition[] {
    const conn = this.db.getConnection();
    const rows = conn
      .prepare(
        'SELECT key, domain, name, description, is_sensitive FROM iam_permissions ORDER BY domain ASC, key ASC'
      )
      .all() as unknown as Array<{
      key: PermissionKey;
      domain: PermissionDefinition['domain'];
      name: string;
      description: string;
      is_sensitive: number;
    }>;

    return rows.map((r) => ({
      key: r.key,
      domain: r.domain,
      name: r.name,
      description: r.description,
      isSensitive: Number(r.is_sensitive) === 1,
    }));
  }

  getRoleRowById(roleId: string): IamRoleRow | null {
    const conn = this.db.getConnection();
    const row = conn
      .prepare('SELECT * FROM iam_roles WHERE id = ?')
      .get(roleId) as unknown as IamRoleRow | undefined;
    return row ?? null;
  }

  getRoleRowBySlug(slug: string): IamRoleRow | null {
    const conn = this.db.getConnection();
    const row = conn
      .prepare('SELECT * FROM iam_roles WHERE slug = ? COLLATE NOCASE')
      .get(slug) as unknown as IamRoleRow | undefined;
    return row ?? null;
  }

  roleNameOrSlugExists(name: string, slug: string, excludeRoleId?: string): boolean {
    const conn = this.db.getConnection();
    if (excludeRoleId) {
      const row = conn
        .prepare(
          `SELECT 1 AS hit FROM iam_roles
           WHERE (name = ? COLLATE NOCASE OR slug = ? COLLATE NOCASE)
             AND id != ?
           LIMIT 1`
        )
        .get(name, slug, excludeRoleId) as { hit?: number } | undefined;
      return row?.hit === 1;
    }
    const row = conn
      .prepare(
        `SELECT 1 AS hit FROM iam_roles
         WHERE name = ? COLLATE NOCASE OR slug = ? COLLATE NOCASE
         LIMIT 1`
      )
      .get(name, slug) as { hit?: number } | undefined;
    return row?.hit === 1;
  }

  getRolePermissions(roleId: string): PermissionKey[] {
    const conn = this.db.getConnection();
    const rows = conn
      .prepare(
        'SELECT permission_key FROM iam_role_permissions WHERE role_id = ? ORDER BY permission_key ASC'
      )
      .all(roleId) as unknown as Array<{ permission_key: PermissionKey }>;
    return rows.map((r) => r.permission_key);
  }

  getRoleUserCount(roleId: string): number {
    const conn = this.db.getConnection();
    const row = conn
      .prepare('SELECT COUNT(*) AS cnt FROM iam_user_roles WHERE role_id = ?')
      .get(roleId) as { cnt?: number } | undefined;
    return Number(row?.cnt ?? 0);
  }

  toRoleSummary(row: IamRoleRow): IamRoleSummary {
    const perms = this.getRolePermissions(row.id);
    return {
      id: row.id,
      name: row.name,
      slug: row.slug,
      description: row.description,
      isSystem: Number(row.is_system) === 1,
      isProtected: Number(row.is_protected) === 1,
      permissionCount: perms.length,
      userCount: this.getRoleUserCount(row.id),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      createdBy: row.created_by,
    };
  }

  toRoleDetail(row: IamRoleRow): IamRoleDetail {
    const permissions = this.getRolePermissions(row.id);
    return {
      id: row.id,
      name: row.name,
      slug: row.slug,
      description: row.description,
      isSystem: Number(row.is_system) === 1,
      isProtected: Number(row.is_protected) === 1,
      permissionCount: permissions.length,
      userCount: this.getRoleUserCount(row.id),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      createdBy: row.created_by,
      permissions,
    };
  }

  listRoles(): IamRoleDetail[] {
    const conn = this.db.getConnection();
    const rows = conn
      .prepare('SELECT * FROM iam_roles ORDER BY is_system DESC, name ASC')
      .all() as unknown as IamRoleRow[];
    return rows.map((r) => this.toRoleDetail(r));
  }

  createRole(input: {
    name: string;
    slug: string;
    description: string;
    permissions: PermissionKey[];
    createdBy: string;
    nowIso: string;
  }): IamRoleDetail {
    const conn = this.db.getConnection();
    const roleId = `role_cst_${crypto.randomBytes(10).toString('hex')}`;
    this.db.runInTransaction(() => {
      conn
        .prepare(
          `INSERT INTO iam_roles (id, name, slug, description, is_system, is_protected, created_at, updated_at, created_by)
           VALUES (?, ?, ?, ?, 0, 0, ?, ?, ?)`
        )
        .run(
          roleId,
          input.name,
          input.slug,
          input.description,
          input.nowIso,
          input.nowIso,
          input.createdBy
        );

      const insertPerm = conn.prepare(
        `INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
         VALUES (?, ?, ?, ?)`
      );
      for (const perm of input.permissions) {
        insertPerm.run(roleId, perm, input.nowIso, input.createdBy);
      }
    });

    const row = this.getRoleRowById(roleId)!;
    return this.toRoleDetail(row);
  }

  updateRoleMetadata(
    roleId: string,
    patch: { name: string; slug: string; description: string; nowIso: string }
  ): IamRoleDetail | null {
    const conn = this.db.getConnection();
    conn
      .prepare(
        `UPDATE iam_roles
         SET name = ?, slug = ?, description = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(patch.name, patch.slug, patch.description, patch.nowIso, roleId);
    const row = this.getRoleRowById(roleId);
    return row ? this.toRoleDetail(row) : null;
  }

  replaceRolePermissions(
    roleId: string,
    permissions: PermissionKey[],
    grantedBy: string,
    nowIso: string
  ): IamRoleDetail | null {
    const conn = this.db.getConnection();
    this.db.runInTransaction(() => {
      conn.prepare('DELETE FROM iam_role_permissions WHERE role_id = ?').run(roleId);
      const insertPerm = conn.prepare(
        `INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
         VALUES (?, ?, ?, ?)`
      );
      for (const perm of permissions) {
        insertPerm.run(roleId, perm, nowIso, grantedBy);
      }
      conn
        .prepare('UPDATE iam_roles SET updated_at = ? WHERE id = ?')
        .run(nowIso, roleId);
    });
    const row = this.getRoleRowById(roleId);
    return row ? this.toRoleDetail(row) : null;
  }

  deleteRole(roleId: string): boolean {
    const conn = this.db.getConnection();
    const res = conn.prepare('DELETE FROM iam_roles WHERE id = ?').run(roleId);
    return Number(res.changes ?? 0) > 0;
  }

  // --- Sessions ---

  createSession(input: {
    userId: string;
    tokenHash: string;
    csrfTokenHash: string;
    issuedAt: string;
    expiresAt: string;
    ipAddress: string | null;
    userAgent: string | null;
    authMethod?: string;
  }): IamSessionRow {
    const conn = this.db.getConnection();
    const id = `ses_${crypto.randomBytes(12).toString('hex')}`;
    conn
      .prepare(
        `INSERT INTO iam_sessions (
          id, user_id, token_hash, csrf_token_hash, issued_at, expires_at,
          last_seen_at, revoked_at, revoked_reason, ip_address, user_agent, auth_method
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?)`
      )
      .run(
        id,
        input.userId,
        input.tokenHash,
        input.csrfTokenHash,
        input.issuedAt,
        input.expiresAt,
        input.issuedAt,
        input.ipAddress,
        input.userAgent ? input.userAgent.slice(0, 256) : null,
        input.authMethod ?? 'password'
      );

    return conn
      .prepare('SELECT * FROM iam_sessions WHERE id = ?')
      .get(id) as unknown as IamSessionRow;
  }

  getSessionByTokenHash(tokenHash: string): IamSessionRow | null {
    const conn = this.db.getConnection();
    const row = conn
      .prepare('SELECT * FROM iam_sessions WHERE token_hash = ?')
      .get(tokenHash) as unknown as IamSessionRow | undefined;
    return row ?? null;
  }

  getSessionById(sessionId: string): IamSessionRow | null {
    const conn = this.db.getConnection();
    const row = conn
      .prepare('SELECT * FROM iam_sessions WHERE id = ?')
      .get(sessionId) as unknown as IamSessionRow | undefined;
    return row ?? null;
  }

  touchSession(sessionId: string, nowIso: string): void {
    const conn = this.db.getConnection();
    conn
      .prepare('UPDATE iam_sessions SET last_seen_at = ? WHERE id = ?')
      .run(nowIso, sessionId);
  }

  updateSessionCsrfHash(sessionId: string, csrfTokenHash: string): void {
    const conn = this.db.getConnection();
    conn
      .prepare('UPDATE iam_sessions SET csrf_token_hash = ? WHERE id = ?')
      .run(csrfTokenHash, sessionId);
  }

  revokeSessionById(sessionId: string, reason: string, nowIso: string): boolean {
    const conn = this.db.getConnection();
    const res = conn
      .prepare(
        `UPDATE iam_sessions
         SET revoked_at = ?, revoked_reason = ?
         WHERE id = ? AND revoked_at IS NULL`
      )
      .run(nowIso, reason, sessionId);
    return Number(res.changes ?? 0) > 0;
  }

  revokeAllSessionsForUser(
    userId: string,
    reason: string,
    nowIso: string,
    excludeSessionId?: string
  ): number {
    const conn = this.db.getConnection();
    if (excludeSessionId) {
      const res = conn
        .prepare(
          `UPDATE iam_sessions
           SET revoked_at = ?, revoked_reason = ?
           WHERE user_id = ? AND revoked_at IS NULL AND id != ?`
        )
        .run(nowIso, reason, userId, excludeSessionId);
      return Number(res.changes ?? 0);
    }
    const res = conn
      .prepare(
        `UPDATE iam_sessions
         SET revoked_at = ?, revoked_reason = ?
         WHERE user_id = ? AND revoked_at IS NULL`
      )
      .run(nowIso, reason, userId);
    return Number(res.changes ?? 0);
  }

  listSessions(options: {
    userId?: string;
    includeRevoked?: boolean;
    currentSessionId?: string;
    nowIso?: string;
  }): IamSessionSummary[] {
    const conn = this.db.getConnection();
    const nowIso = options.nowIso ?? new Date().toISOString();
    const clauses: string[] = [];
    const params: string[] = [];

    if (options.userId) {
      clauses.push('s.user_id = ?');
      params.push(options.userId);
    }
    if (!options.includeRevoked) {
      clauses.push('s.revoked_at IS NULL AND s.expires_at > ?');
      params.push(nowIso);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = conn
      .prepare(
        `SELECT s.*, u.username, u.display_name
         FROM iam_sessions s
         INNER JOIN iam_users u ON u.id = s.user_id
         ${whereSql}
         ORDER BY s.last_seen_at DESC
         LIMIT 250`
      )
      .all(...params) as unknown as Array<
      IamSessionRow & { username: string; display_name: string }
    >;

    return rows.map((row) => ({
      id: row.id,
      userId: row.user_id,
      username: row.username,
      displayName: row.display_name,
      issuedAt: row.issued_at,
      expiresAt: row.expires_at,
      lastSeenAt: row.last_seen_at,
      revokedAt: row.revoked_at,
      revokedReason: row.revoked_reason,
      ipAddress: row.ip_address,
      userAgent: row.user_agent,
      authMethod: row.auth_method,
      isActive: row.revoked_at === null && row.expires_at > nowIso,
      isCurrent: Boolean(options.currentSessionId && row.id === options.currentSessionId),
    }));
  }

  countActiveSessions(nowIso = new Date().toISOString()): number {
    const conn = this.db.getConnection();
    const row = conn
      .prepare(
        'SELECT COUNT(*) AS cnt FROM iam_sessions WHERE revoked_at IS NULL AND expires_at > ?'
      )
      .get(nowIso) as { cnt?: number } | undefined;
    return Number(row?.cnt ?? 0);
  }

  // --- Password Resets ---

  createPasswordReset(input: {
    userId: string;
    tokenHash: string;
    expiresAt: string;
    createdBy: string;
    nowIso: string;
  }): IamPasswordResetRow {
    const conn = this.db.getConnection();
    const id = `pwr_${crypto.randomBytes(12).toString('hex')}`;
    this.db.runInTransaction(() => {
      // Invalidate any previous unused reset tokens for this user
      conn
        .prepare(
          'UPDATE iam_password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL'
        )
        .run(input.nowIso, input.userId);
      conn
        .prepare(
          `INSERT INTO iam_password_resets (id, user_id, token_hash, expires_at, used_at, created_by, created_at)
           VALUES (?, ?, ?, ?, NULL, ?, ?)`
        )
        .run(
          id,
          input.userId,
          input.tokenHash,
          input.expiresAt,
          input.createdBy,
          input.nowIso
        );
    });
    return conn
      .prepare('SELECT * FROM iam_password_resets WHERE id = ?')
      .get(id) as unknown as IamPasswordResetRow;
  }

  consumePasswordResetToken(
    userId: string,
    tokenHash: string,
    nowIso: string
  ): IamPasswordResetRow | null {
    const conn = this.db.getConnection();
    return this.db.runInTransaction(() => {
      const row = conn
        .prepare(
          `SELECT * FROM iam_password_resets
           WHERE user_id = ?
             AND token_hash = ?
             AND used_at IS NULL
             AND expires_at > ?
           LIMIT 1`
        )
        .get(userId, tokenHash, nowIso) as unknown as IamPasswordResetRow | undefined;
      if (!row) return null;

      conn
        .prepare('UPDATE iam_password_resets SET used_at = ? WHERE id = ?')
        .run(nowIso, row.id);
      return row;
    });
  }

  // --- Diagnostics counts ---

  getStats(nowIso = new Date().toISOString()) {
    const conn = this.db.getConnection();
    const totalUsers = Number(
      (conn.prepare('SELECT COUNT(*) AS cnt FROM iam_users').get() as { cnt?: number })
        ?.cnt ?? 0
    );
    const activeUsers = Number(
      (
        conn
          .prepare("SELECT COUNT(*) AS cnt FROM iam_users WHERE status = 'active'")
          .get() as { cnt?: number }
      )?.cnt ?? 0
    );
    const totalRoles = Number(
      (conn.prepare('SELECT COUNT(*) AS cnt FROM iam_roles').get() as { cnt?: number })
        ?.cnt ?? 0
    );
    const customRoles = Number(
      (
        conn
          .prepare('SELECT COUNT(*) AS cnt FROM iam_roles WHERE is_system = 0')
          .get() as { cnt?: number }
      )?.cnt ?? 0
    );
    const totalPermissions = Number(
      (
        conn.prepare('SELECT COUNT(*) AS cnt FROM iam_permissions').get() as {
          cnt?: number;
        }
      )?.cnt ?? 0
    );
    const activeSessionCount = this.countActiveSessions(nowIso);
    return {
      totalUsers,
      activeUsers,
      totalRoles,
      customRoles,
      totalPermissions,
      activeSessionCount,
    };
  }
}
