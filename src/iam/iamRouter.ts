import { Router } from 'express';
import type { IamService } from './iamService';
import {
  clearSessionCookie,
  extractRequestMeta,
  handleIamError,
  IamAugmentedRequest,
  RbacGuards,
  resolveRequestActor,
  setSessionCookie,
} from './rbacMiddleware';
import { IamError, IamUserStatus } from './types';

export interface IamRouterDependencies {
  iamService: IamService;
  guards: RbacGuards;
  env?: NodeJS.ProcessEnv;
}

const SENSITIVE_QUERY_KEYS = [
  'password',
  'confirmPassword',
  'newPassword',
  'currentPassword',
  'bootstrapToken',
  'resetToken',
  'token',
] as const;

function assertNoCredentialsInQuery(query: Record<string, unknown>): void {
  const keys = Object.keys(query ?? {});
  const lowerKeys = new Set(keys.map((k) => k.toLowerCase()));
  for (const sensitive of SENSITIVE_QUERY_KEYS) {
    if (lowerKeys.has(sensitive.toLowerCase())) {
      throw new IamError(
        'IAM_CREDENTIALS_IN_URL_PROHIBITED',
        'Credentials and authorization tokens must never be sent in URL query parameters.',
        400
      );
    }
  }
}

function assertPlainJsonObject(body: unknown): Record<string, unknown> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new IamError(
      'IAM_INVALID_REQUEST_BODY',
      'Request payload must be a valid JSON object.',
      400
    );
  }
  return body as Record<string, unknown>;
}

export function createAuthRouter(deps: IamRouterDependencies): Router {
  const router = Router();
  const { iamService, guards } = deps;
  const env = deps.env ?? process.env;

  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  router.get('/bootstrap/status', (_req, res) => {
    try {
      res.json(iamService.getBootstrapStatus());
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.post('/bootstrap/validate', (req, res) => {
    try {
      assertNoCredentialsInQuery(req.query as Record<string, unknown>);
      const meta = extractRequestMeta(req, env);
      const body = assertPlainJsonObject(req.body);
      const validation = iamService.validateBootstrapCandidate(
        {
          username: typeof body.username === 'string' ? body.username : '',
          displayName:
            typeof body.displayName === 'string' ? body.displayName : undefined,
          email:
            body.email === undefined || body.email === null
              ? null
              : String(body.email),
          password: typeof body.password === 'string' ? body.password : '',
          confirmPassword:
            body.confirmPassword !== undefined
              ? String(body.confirmPassword)
              : undefined,
          bootstrapToken:
            typeof body.bootstrapToken === 'string'
              ? body.bootstrapToken
              : typeof req.headers['x-bootstrap-token'] === 'string'
              ? req.headers['x-bootstrap-token']
              : undefined,
        },
        'web_ui',
        meta,
        body
      );
      res.json(validation);
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.post('/bootstrap', (req, res) => {
    try {
      assertNoCredentialsInQuery(req.query as Record<string, unknown>);
      const meta = extractRequestMeta(req, env);
      const body = assertPlainJsonObject(req.body);
      const issued = iamService.bootstrapSuperAdmin(
        {
          username: typeof body.username === 'string' ? body.username : '',
          displayName:
            typeof body.displayName === 'string' ? body.displayName : undefined,
          email:
            body.email === undefined || body.email === null
              ? null
              : String(body.email),
          password: typeof body.password === 'string' ? body.password : '',
          confirmPassword:
            body.confirmPassword !== undefined
              ? String(body.confirmPassword)
              : undefined,
          bootstrapToken:
            typeof body.bootstrapToken === 'string'
              ? body.bootstrapToken
              : typeof req.headers['x-bootstrap-token'] === 'string'
              ? req.headers['x-bootstrap-token']
              : undefined,
        },
        'web_ui',
        meta,
        body
      );

      setSessionCookie(req, res, issued.sessionToken, issued.expiresAt, env);
      res.status(201).json({
        authenticated: true,
        setupCompleted: true,
        bootstrapped: true,
        user: issued.actor,
        sessionId: issued.sessionId,
        expiresAt: issued.expiresAt,
        csrfToken: issued.csrfToken,
      });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.get('/status', (req, res) => {
    try {
      res.setHeader('Cache-Control', 'no-store');
      const bootstrap = iamService.getBootstrapStatus();
      const actor = resolveRequestActor(req, iamService);
      if (!actor) {
        res.json({
          authenticated: false,
          bootstrapped: bootstrap.bootstrapped,
          requiresBootstrap: bootstrap.requiresBootstrap,
          setupCompleted: bootstrap.setupCompleted,
          setupStatus: bootstrap.setupStatus,
          setupCompletedAt: bootstrap.setupCompletedAt,
          requiresFirstRunSetup: bootstrap.requiresFirstRunSetup,
          interruptedRecoveryCount: bootstrap.interruptedRecoveryCount,
          bootstrapTokenRequired: bootstrap.bootstrapTokenRequired,
          bootstrapTokenConfigured: bootstrap.bootstrapTokenConfigured,
          productionMode: bootstrap.productionMode,
          usernamePolicy: bootstrap.usernamePolicy,
          passwordPolicy: bootstrap.passwordPolicy,
          sessionTtlMinutes: bootstrap.sessionTtlMinutes,
          user: null,
          csrfToken: null,
        });
        return;
      }

      const csrfToken = iamService.getOrIssueCsrfTokenForSession(actor.sessionId);
      res.json({
        authenticated: true,
        bootstrapped: bootstrap.bootstrapped,
        requiresBootstrap: false,
        setupCompleted: bootstrap.setupCompleted,
        setupStatus: bootstrap.setupStatus,
        setupCompletedAt: bootstrap.setupCompletedAt,
        requiresFirstRunSetup: false,
        interruptedRecoveryCount: bootstrap.interruptedRecoveryCount,
        bootstrapTokenRequired: bootstrap.bootstrapTokenRequired,
        bootstrapTokenConfigured: bootstrap.bootstrapTokenConfigured,
        productionMode: bootstrap.productionMode,
        usernamePolicy: bootstrap.usernamePolicy,
        passwordPolicy: bootstrap.passwordPolicy,
        sessionTtlMinutes: bootstrap.sessionTtlMinutes,
        user: actor,
        csrfToken,
      });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.post('/login', (req, res) => {
    try {
      assertNoCredentialsInQuery(req.query as Record<string, unknown>);
      const meta = extractRequestMeta(req, env);
      const body = assertPlainJsonObject(req.body);
      const issued = iamService.login(
        {
          username: String(body.username ?? ''),
          password: String(body.password ?? ''),
        },
        meta
      );

      setSessionCookie(req, res, issued.sessionToken, issued.expiresAt, env);
      res.json({
        authenticated: true,
        user: issued.actor,
        sessionId: issued.sessionId,
        expiresAt: issued.expiresAt,
        csrfToken: issued.csrfToken,
        // Returned for explicit API/CLI Bearer clients; browser UI relies on HttpOnly cookie + in-memory CSRF token.
        tokenType: 'Bearer',
        accessToken: issued.sessionToken,
      });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.post('/password-reset/complete', (req, res) => {
    try {
      assertNoCredentialsInQuery(req.query as Record<string, unknown>);
      const meta = extractRequestMeta(req, env);
      const body = assertPlainJsonObject(req.body);
      const issued = iamService.completePasswordReset(
        {
          username: String(body.username ?? ''),
          resetToken: String(body.resetToken ?? ''),
          newPassword: String(body.newPassword ?? ''),
        },
        meta
      );

      setSessionCookie(req, res, issued.sessionToken, issued.expiresAt, env);
      res.json({
        authenticated: true,
        user: issued.actor,
        sessionId: issued.sessionId,
        expiresAt: issued.expiresAt,
        csrfToken: issued.csrfToken,
      });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.post('/logout', guards.requireAuth({ allowMustChangePassword: true }), (req, res) => {
    try {
      const actor = (req as IamAugmentedRequest).iamActor!;
      iamService.logout(actor, extractRequestMeta(req, env));
      clearSessionCookie(req, res, env);
      res.json({ ok: true });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.get('/me', guards.requireAuth({ allowMustChangePassword: true }), (req, res) => {
    try {
      const actor = (req as IamAugmentedRequest).iamActor!;
      const csrfToken = iamService.getOrIssueCsrfTokenForSession(actor.sessionId);
      res.json({
        authenticated: true,
        user: actor,
        csrfToken,
      });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.patch('/me', guards.requireAuth(), (req, res) => {
    try {
      const actor = (req as IamAugmentedRequest).iamActor!;
      const body = (req.body ?? {}) as Record<string, unknown>;
      const updated = iamService.updateOwnProfile(
        actor,
        {
          displayName:
            body.displayName !== undefined ? String(body.displayName) : undefined,
          email:
            body.email === undefined
              ? undefined
              : body.email === null
              ? null
              : String(body.email),
        },
        extractRequestMeta(req, env)
      );
      res.json({ user: updated });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.post(
    '/change-password',
    guards.requireAuth({ allowMustChangePassword: true }),
    (req, res) => {
      try {
        assertNoCredentialsInQuery(req.query as Record<string, unknown>);
        const actor = (req as IamAugmentedRequest).iamActor!;
        const body = assertPlainJsonObject(req.body);
        const rotated = iamService.changeOwnPassword(
          actor,
          String(body.currentPassword ?? ''),
          String(body.newPassword ?? ''),
          extractRequestMeta(req, env)
        );
        setSessionCookie(req, res, rotated.sessionToken, rotated.expiresAt, env);
        res.json({
          ok: true,
          user: rotated.actor,
          sessionId: rotated.sessionId,
          expiresAt: rotated.expiresAt,
          csrfToken: rotated.csrfToken,
        });
      } catch (err) {
        handleIamError(res, err);
      }
    }
  );

  router.get('/me/sessions', guards.requireAuth(), (req, res) => {
    try {
      const actor = (req as IamAugmentedRequest).iamActor!;
      const sessions = iamService.listSessions(actor, {
        userId: actor.userId,
        includeRevoked: req.query.includeRevoked === 'true',
      });
      res.json({ sessions });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.delete('/me/sessions/:sessionId', guards.requireAuth(), (req, res) => {
    try {
      const actor = (req as IamAugmentedRequest).iamActor!;
      const sessionId = String(req.params.sessionId ?? '');
      iamService.revokeSession(actor, sessionId, extractRequestMeta(req, env), true);
      if (sessionId === actor.sessionId) {
        clearSessionCookie(req, res, env);
      }
      res.json({ ok: true, revokedSessionId: sessionId });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  return router;
}

export function createIamAdminRouter(deps: IamRouterDependencies): Router {
  const router = Router();
  const { iamService, guards } = deps;
  const env = deps.env ?? process.env;

  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // --- Users ---

  router.get('/users', guards.requirePermission('users.view'), (req, res) => {
    try {
      const search =
        typeof req.query.search === 'string' ? req.query.search : undefined;
      const statusRaw =
        typeof req.query.status === 'string' ? req.query.status : undefined;
      const status =
        statusRaw === 'active' || statusRaw === 'disabled' || statusRaw === 'locked'
          ? (statusRaw as IamUserStatus)
          : undefined;
      const roleId =
        typeof req.query.roleId === 'string' ? req.query.roleId : undefined;
      const users = iamService.listUsers({ search, status, roleId });
      res.json({ users, total: users.length });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.get('/users/:id', guards.requirePermission('users.view'), (req, res) => {
    try {
      const user = iamService.getUserById(String(req.params.id));
      res.json({ user });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.post('/users', guards.requirePermission('users.create'), (req, res) => {
    try {
      const actor = (req as IamAugmentedRequest).iamActor!;
      const body = (req.body ?? {}) as Record<string, unknown>;
      const roleIds = Array.isArray(body.roleIds)
        ? body.roleIds.map((r) => String(r))
        : [];
      const user = iamService.createUser(
        actor,
        {
          username: String(body.username ?? ''),
          displayName: String(body.displayName ?? ''),
          email:
            body.email === undefined || body.email === null
              ? null
              : String(body.email),
          password: String(body.password ?? ''),
          roleIds,
          mustChangePassword:
            typeof body.mustChangePassword === 'boolean'
              ? body.mustChangePassword
              : true,
          status: body.status === 'disabled' ? 'disabled' : 'active',
        },
        extractRequestMeta(req, env)
      );
      res.status(201).json({ user });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.patch('/users/:id', guards.requirePermission('users.update'), (req, res) => {
    try {
      const actor = (req as IamAugmentedRequest).iamActor!;
      const body = (req.body ?? {}) as Record<string, unknown>;
      const user = iamService.updateUser(
        actor,
        String(req.params.id),
        {
          displayName:
            body.displayName !== undefined ? String(body.displayName) : undefined,
          email:
            body.email === undefined
              ? undefined
              : body.email === null
              ? null
              : String(body.email),
          mustChangePassword:
            typeof body.mustChangePassword === 'boolean'
              ? body.mustChangePassword
              : undefined,
        },
        extractRequestMeta(req, env)
      );
      res.json({ user });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.post(
    '/users/:id/status',
    guards.requirePermission('users.disable'),
    (req, res) => {
      try {
        const actor = (req as IamAugmentedRequest).iamActor!;
        const body = (req.body ?? {}) as Record<string, unknown>;
        const nextStatus = body.status === 'disabled' ? 'disabled' : 'active';
        const user = iamService.setUserStatus(
          actor,
          String(req.params.id),
          nextStatus,
          extractRequestMeta(req, env)
        );
        res.json({ user });
      } catch (err) {
        handleIamError(res, err);
      }
    }
  );

  router.put(
    '/users/:id/roles',
    guards.requirePermission('users.assign_roles'),
    (req, res) => {
      try {
        const actor = (req as IamAugmentedRequest).iamActor!;
        const body = (req.body ?? {}) as Record<string, unknown>;
        const roleIds = Array.isArray(body.roleIds)
          ? body.roleIds.map((r) => String(r))
          : [];
        const user = iamService.assignUserRoles(
          actor,
          String(req.params.id),
          roleIds,
          extractRequestMeta(req, env)
        );
        res.json({ user });
      } catch (err) {
        handleIamError(res, err);
      }
    }
  );

  router.post(
    '/users/:id/reset-password',
    guards.requirePermission('users.reset_password'),
    (req, res) => {
      try {
        const actor = (req as IamAugmentedRequest).iamActor!;
        const result = iamService.adminResetUserPassword(
          actor,
          String(req.params.id),
          extractRequestMeta(req, env)
        );
        res.json({ reset: result });
      } catch (err) {
        handleIamError(res, err);
      }
    }
  );

  router.delete(
    '/users/:id',
    guards.requirePermission('users.delete'),
    (req, res) => {
      try {
        const actor = (req as IamAugmentedRequest).iamActor!;
        iamService.deleteUser(
          actor,
          String(req.params.id),
          extractRequestMeta(req, env)
        );
        res.json({ ok: true });
      } catch (err) {
        handleIamError(res, err);
      }
    }
  );

  // --- Roles & Permissions ---

  router.get('/permissions', guards.requirePermission('roles.view'), (_req, res) => {
    try {
      const permissions = iamService.listPermissions();
      res.json({ permissions, total: permissions.length });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.get('/roles', guards.requirePermission('roles.view'), (_req, res) => {
    try {
      const roles = iamService.listRoles();
      res.json({ roles, total: roles.length });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.get('/roles/:id', guards.requirePermission('roles.view'), (req, res) => {
    try {
      const role = iamService.getRoleById(String(req.params.id));
      res.json({ role });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.post('/roles', guards.requirePermission('roles.create'), (req, res) => {
    try {
      const actor = (req as IamAugmentedRequest).iamActor!;
      const body = (req.body ?? {}) as Record<string, unknown>;
      const role = iamService.createRole(
        actor,
        {
          name: String(body.name ?? ''),
          description:
            typeof body.description === 'string' ? body.description : '',
          permissions: Array.isArray(body.permissions)
            ? (body.permissions as never[])
            : [],
        },
        extractRequestMeta(req, env)
      );
      res.status(201).json({ role });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.post(
    '/roles/:id/duplicate',
    guards.requirePermission('roles.create'),
    (req, res) => {
      try {
        const actor = (req as IamAugmentedRequest).iamActor!;
        const body = (req.body ?? {}) as Record<string, unknown>;
        const role = iamService.duplicateRole(
          actor,
          String(req.params.id),
          {
            name: String(body.name ?? ''),
            description:
              typeof body.description === 'string' ? body.description : undefined,
          },
          extractRequestMeta(req, env)
        );
        res.status(201).json({ role });
      } catch (err) {
        handleIamError(res, err);
      }
    }
  );

  router.patch('/roles/:id', guards.requirePermission('roles.update'), (req, res) => {
    try {
      const actor = (req as IamAugmentedRequest).iamActor!;
      const body = (req.body ?? {}) as Record<string, unknown>;
      const role = iamService.updateRole(
        actor,
        String(req.params.id),
        {
          name: body.name !== undefined ? String(body.name) : undefined,
          description:
            body.description !== undefined ? String(body.description) : undefined,
        },
        extractRequestMeta(req, env)
      );
      res.json({ role });
    } catch (err) {
      handleIamError(res, err);
    }
  });

  router.put(
    '/roles/:id/permissions',
    guards.requirePermission('roles.assign_permissions'),
    (req, res) => {
      try {
        const actor = (req as IamAugmentedRequest).iamActor!;
        const body = (req.body ?? {}) as Record<string, unknown>;
        const role = iamService.updateRolePermissions(
          actor,
          String(req.params.id),
          body.permissions,
          extractRequestMeta(req, env)
        );
        res.json({ role });
      } catch (err) {
        handleIamError(res, err);
      }
    }
  );

  router.delete(
    '/roles/:id',
    guards.requirePermission('roles.delete'),
    (req, res) => {
      try {
        const actor = (req as IamAugmentedRequest).iamActor!;
        iamService.deleteRole(
          actor,
          String(req.params.id),
          extractRequestMeta(req, env)
        );
        res.json({ ok: true });
      } catch (err) {
        handleIamError(res, err);
      }
    }
  );

  // --- Sessions ---

  router.get(
    '/sessions',
    guards.requirePermission('users.sessions.manage'),
    (req, res) => {
      try {
        const actor = (req as IamAugmentedRequest).iamActor!;
        const userId =
          typeof req.query.userId === 'string' && req.query.userId.trim()
            ? req.query.userId.trim()
            : undefined;
        const includeRevoked = req.query.includeRevoked === 'true';
        const sessions = iamService.listSessions(actor, {
          userId,
          includeRevoked,
        });
        res.json({ sessions, total: sessions.length });
      } catch (err) {
        handleIamError(res, err);
      }
    }
  );

  router.delete(
    '/sessions/:sessionId',
    guards.requirePermission('users.sessions.manage'),
    (req, res) => {
      try {
        const actor = (req as IamAugmentedRequest).iamActor!;
        const sessionId = String(req.params.sessionId);
        iamService.revokeSession(
          actor,
          sessionId,
          extractRequestMeta(req, env),
          false
        );
        res.json({ ok: true, revokedSessionId: sessionId });
      } catch (err) {
        handleIamError(res, err);
      }
    }
  );

  router.post(
    '/users/:id/sessions/revoke-all',
    guards.requirePermission('users.sessions.manage'),
    (req, res) => {
      try {
        const actor = (req as IamAugmentedRequest).iamActor!;
        const excludeCurrent =
          Boolean((req.body as Record<string, unknown> | undefined)?.excludeCurrent);
        const revokedCount = iamService.revokeAllUserSessions(
          actor,
          String(req.params.id),
          extractRequestMeta(req, env),
          excludeCurrent
        );
        res.json({ ok: true, revokedCount });
      } catch (err) {
        handleIamError(res, err);
      }
    }
  );

  return router;
}
