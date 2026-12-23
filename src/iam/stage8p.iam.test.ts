import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import express from 'express';
import {
  OperationalDatabase,
  AuditLogService,
  createOperationalRuntime,
  type OperationalRuntime,
} from '../ops/index';
import {
  PASSWORD_MIN_LENGTH,
  hashPassword,
  verifyPassword,
  verifyDummyPasswordConstantTime,
  validatePasswordStrength,
  PERMISSION_CATALOG,
  IamRepository,
  IamService,
  createRbacGuards,
  createAuthRouter,
  createIamAdminRouter,
  IamError,
} from './index';
import { createSplunkAdminRouter } from '../integrations/splunk';
import type { PermissionKey } from './types';

function createTempDbPath(prefix: string): { dir: string; dbPath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `sovaeye-stage8p-${prefix}-`));
  return { dir, dbPath: path.join(dir, 'sovaeye.db') };
}

function cleanupTempDir(dir: string) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Ignore cleanup errors on tmpdir
  }
}

interface TestServerHarness {
  baseUrl: string;
  runtime: OperationalRuntime;
  db: OperationalDatabase;
  auditLog: AuditLogService;
  iamService: IamService;
  close: () => Promise<void>;
}

async function createTestHttpServer(options?: {
  dbPath?: string;
  env?: NodeJS.ProcessEnv;
}): Promise<TestServerHarness> {
  const testVaultKey = Buffer.alloc(32, 0x42).toString('base64');
  const env: NodeJS.ProcessEnv = {
    NODE_ENV: 'test',
    SOVAEYE_DB_PATH: options?.dbPath ?? ':memory:',
    SOVAEYE_SESSION_TTL_MINUTES: '60',
    SOVAEYE_PROVIDER_SECRET_KEY: testVaultKey,
    SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    SOVAEYE_SPLUNK_ALLOWED_HOSTS: 'hec.splunk.example.com',
    ...(options?.env ?? {}),
  };

  const runtime = createOperationalRuntime(env);
  const { db, auditLog, iamService, splunkIntegrations } = runtime;
  const guards = createRbacGuards(iamService, auditLog);

  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.use('/api/auth', createAuthRouter({ iamService, guards, env }));
  app.use('/api/iam', createIamAdminRouter({ iamService, guards, env }));

  const authorizeSync = (
    permission: PermissionKey,
    req: express.Request,
    res: express.Response
  ): { operatorId: string } | null => {
    let allowed = false;
    guards.requirePermission(permission)(req, res, () => {
      allowed = true;
    });
    if (!allowed) return null;
    const actor = (req as { iamActor?: { username: string } }).iamActor;
    return { operatorId: actor?.username ?? 'unknown' };
  };

  const splunkRouter = createSplunkAdminRouter({
    splunkIntegrations,
    requireOperator: (req, res) => authorizeSync('integrations.view', req, res),
    authorizePermission: authorizeSync,
  });
  app.use('/api/integrations/splunk', splunkRouter);

  // Representative protected module endpoints for RBAC matrix verification
  app.get('/api/assessments', guards.requirePermission('assessments.view'), (_req, res) => {
    res.json({ assessments: [] });
  });
  app.post('/api/assess', guards.requirePermission('assessments.execute'), (_req, res) => {
    res.json({ started: true });
  });
  app.get('/api/audit-events', guards.requirePermission('audit.view'), (_req, res) => {
    res.json({ events: auditLog.list({ limit: 100 }) });
  });
  app.get('/api/audit-events/export', guards.requirePermission('audit.export'), (_req, res) => {
    res.json({ exported: true, count: auditLog.list({ limit: 100 }).length });
  });
  app.post('/api/ops/backups/restore', guards.requirePermission('backups.restore'), (_req, res) => {
    res.json({ ok: true });
  });

  const server = await new Promise<http.Server>((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    baseUrl,
    runtime,
    db,
    auditLog,
    iamService,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await runtime.shutdown('test_complete');
    },
  };
}

function extractCookieValue(setCookieHeaders: string[], name: string): string | null {
  for (const raw of setCookieHeaders) {
    const firstPart = raw.split(';')[0]?.trim() ?? '';
    if (firstPart.startsWith(`${name}=`)) {
      return firstPart;
    }
  }
  return null;
}

function getSetCookies(resp: Response): string[] {
  const hdrs = resp.headers as unknown as { getSetCookie?: () => string[] };
  if (typeof hdrs.getSetCookie === 'function') {
    return hdrs.getSetCookie();
  }
  const single = resp.headers.get('set-cookie');
  return single ? [single] : [];
}

const STRONG_PW_A = 'SovaEye#Vault!2026Strong';
const STRONG_PW_B = 'SovaEye#Rotated!2026Strong';
const STRONG_PW_C = 'SovaEye#UserAcct!2026Pass';

describe('Stage 8P — Enterprise IAM, Authentication, User Management & RBAC', () => {
  it('1. Enforces strong password policy and salted scrypt-v1 hashing', () => {
    assert.equal(PASSWORD_MIN_LENGTH, 12);
    assert.throws(() => validatePasswordStrength('Short1!'), IamError);
    assert.throws(() => validatePasswordStrength('alllowercase1234!'), IamError);
    assert.throws(() => validatePasswordStrength('ALLUPPERCASE1234!'), IamError);
    assert.throws(() => validatePasswordStrength('NoDigitsHere!!!!'), IamError);
    assert.throws(() => validatePasswordStrength('NoSymbolsHere1234'), IamError);
    assert.throws(() => validatePasswordStrength('Password1234!'), IamError);
    assert.throws(
      () =>
        validatePasswordStrength('SovaEye#Owner!2026Strong', {
          username: 'owner.admin',
          email: 'owner@sovaeye.local',
        }),
      IamError
    );
    assert.equal(validatePasswordStrength(STRONG_PW_A), STRONG_PW_A);

    const h1 = hashPassword(STRONG_PW_A);
    const h2 = hashPassword(STRONG_PW_A);
    assert.ok(h1.startsWith('scrypt$N=32768,r=8,p=1$'));
    assert.notEqual(h1, h2, 'Each password hash must use a unique random salt');
    assert.equal(verifyPassword(STRONG_PW_A, h1), true);
    assert.equal(verifyPassword('WrongPassword!2026', h1), false);
    assert.equal(verifyPassword(STRONG_PW_A, 'malformed-hash'), false);
    assert.doesNotThrow(() => verifyDummyPasswordConstantTime('nonexistent-attempt'));
  });

  it('2. Runs Migrations v8/v9/v12, seeds 64 permissions & 7 protected system roles, and persists across reopen', () => {
    const { dir, dbPath } = createTempDbPath('migration-v8');
    try {
      const db1 = new OperationalDatabase({ dbPath });
      assert.ok(db1.getSchemaVersion() >= 12);

      const audit1 = new AuditLogService(db1);
      const iam1 = new IamService({ db: db1, auditLog: audit1, env: { NODE_ENV: 'test' } });

      assert.equal(PERMISSION_CATALOG.length, 83);

      const perms = iam1.listPermissions();
      assert.equal(perms.length, 83);

      const roles = iam1.listRoles();
      assert.equal(roles.length, 7);

      const superAdmin = iam1.getRoleById(roles.find((r) => r.slug === 'super_admin')!.id);
      assert.equal(superAdmin.permissions.length, 83);
      assert.equal(superAdmin.isSystem, true);
      assert.equal(superAdmin.isProtected, true);

      const adminRole = iam1.getRoleById(roles.find((r) => r.slug === 'administrator')!.id);
      assert.equal(adminRole.permissions.length, 70);
      assert.equal(adminRole.permissions.includes('users.delete'), false);
      assert.equal(adminRole.permissions.includes('backups.restore'), false);
      assert.equal(adminRole.permissions.includes('risk_acceptance.approve'), false);
      assert.equal(adminRole.permissions.includes('remediation.verify'), false);

      const counts = db1.getTableCounts();
      assert.equal(counts.iam_permissions, 83);
      assert.equal(counts.iam_roles, 7);
      assert.equal(counts.iam_bootstrap_state, 1);

      const bootstrapped = iam1.bootstrapSuperAdmin(
        {
          username: 'owner.admin',
          displayName: 'Platform Owner',
          email: 'owner@sovaeye.local',
          password: STRONG_PW_A,
        },
        'cli'
      );
      assert.equal(bootstrapped.actor.isSuperAdmin, true);
      db1.close();

      // Reopen same database file and confirm persistence
      const db2 = new OperationalDatabase({ dbPath });
      const audit2 = new AuditLogService(db2);
      const iam2 = new IamService({ db: db2, auditLog: audit2, env: { NODE_ENV: 'test' } });
      assert.equal(iam2.getBootstrapStatus().bootstrapped, true);
      assert.equal(iam2.getBootstrapStatus().requiresBootstrap, false);
      assert.equal(iam2.listUsers().length, 1);
      const actor = iam2.authenticateToken(bootstrapped.sessionToken, 'cookie');
      assert.ok(actor);
      assert.equal(actor.username, 'owner.admin');
      db2.close();
    } finally {
      cleanupTempDir(dir);
    }
  });

  it('3. Enforces secure bootstrap: token requirement, production fail-closed, origin allowlist, permanent lock, and local CLI script', async () => {
    // 3a. Production mode without SOVAEYE_BOOTSTRAP_TOKEN fails closed (503)
    const prodTmp = createTempDbPath('prod-no-token');
    const prodHarness = await createTestHttpServer({
      dbPath: prodTmp.dbPath,
      env: {
        NODE_ENV: 'production',
        SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS: 'true',
        SOVAEYE_OPERATOR_PASSCODE: 'LegacyCompatOnly!2026',
      },
    });
    try {
      const statusResp = await fetch(`${prodHarness.baseUrl}/api/auth/status`);
      const statusData = await statusResp.json();
      assert.equal(statusData.requiresBootstrap, true);
      assert.equal(statusData.bootstrapTokenRequired, true);
      assert.equal(statusData.bootstrapTokenConfigured, false);

      const deniedResp = await fetch(`${prodHarness.baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'superadmin',
          displayName: 'Owner',
          password: STRONG_PW_A,
        }),
      });
      assert.equal(deniedResp.status, 503);
    } finally {
      await prodHarness.close();
      cleanupTempDir(prodTmp.dir);
    }

    // 3b. Token + Origin allowlist + Weak Password + Permanent Lock
    const tokenTmp = createTempDbPath('prod-with-token');
    const tokenHarness = await createTestHttpServer({
      dbPath: tokenTmp.dbPath,
      env: {
        NODE_ENV: 'production',
        SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS: 'true',
        SOVAEYE_BOOTSTRAP_TOKEN: 'secret-bootstrap-token-2026',
        SOVAEYE_BOOTSTRAP_ALLOWED_ORIGINS: 'https://admin.sovaeye.internal',
      },
    });
    try {
      const badOrigin = await fetch(`${tokenHarness.baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://evil.example',
          'X-Bootstrap-Token': 'secret-bootstrap-token-2026',
        },
        body: JSON.stringify({
          username: 'superadmin',
          displayName: 'Owner',
          password: STRONG_PW_A,
        }),
      });
      assert.equal(badOrigin.status, 403);

      const badToken = await fetch(`${tokenHarness.baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://admin.sovaeye.internal',
          'X-Bootstrap-Token': 'wrong-token',
        },
        body: JSON.stringify({
          username: 'superadmin',
          displayName: 'Owner',
          password: STRONG_PW_A,
        }),
      });
      assert.equal(badToken.status, 403);

      const weakPw = await fetch(`${tokenHarness.baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://admin.sovaeye.internal',
          'X-Bootstrap-Token': 'secret-bootstrap-token-2026',
        },
        body: JSON.stringify({
          username: 'superadmin',
          displayName: 'Owner',
          password: 'weak',
        }),
      });
      assert.equal(weakPw.status, 400);

      const okResp = await fetch(`${tokenHarness.baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://admin.sovaeye.internal',
          'X-Bootstrap-Token': 'secret-bootstrap-token-2026',
        },
        body: JSON.stringify({
          username: 'superadmin',
          displayName: 'Platform Owner',
          email: 'owner@sovaeye.local',
          password: STRONG_PW_A,
        }),
      });
      assert.equal(okResp.status, 201);
      const okBody = await okResp.json();
      assert.equal(okBody.authenticated, true);
      assert.equal(okBody.user.isSuperAdmin, true);
      assert.equal(okBody.user.passwordHash, undefined);

      // Second bootstrap attempt permanently blocked (409)
      const secondResp = await fetch(`${tokenHarness.baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://admin.sovaeye.internal',
          'X-Bootstrap-Token': 'secret-bootstrap-token-2026',
        },
        body: JSON.stringify({
          username: 'secondadmin',
          displayName: 'Attacker',
          password: STRONG_PW_B,
        }),
      });
      assert.equal(secondResp.status, 409);
    } finally {
      await tokenHarness.close();
      cleanupTempDir(tokenTmp.dir);
    }

    // 3c. Local CLI bootstrap script executes safely without leaking password
    const { dir, dbPath } = createTempDbPath('cli-bootstrap');
    try {
      const output = execFileSync(
        'npx',
        ['tsx', 'scripts/bootstrap-super-admin.ts'],
        {
          cwd: process.cwd(),
          env: {
            ...process.env,
            SOVAEYE_DB_PATH: dbPath,
            SOVAEYE_BOOTSTRAP_USERNAME: 'cli_owner',
            SOVAEYE_BOOTSTRAP_DISPLAY_NAME: 'CLI Super Admin',
            SOVAEYE_BOOTSTRAP_EMAIL: 'cli@sovaeye.local',
            SOVAEYE_BOOTSTRAP_PASSWORD: STRONG_PW_A,
          },
          encoding: 'utf8',
          timeout: 30000,
        }
      );
      const cliResult = JSON.parse(output.trim());
      assert.equal(cliResult.ok, true);
      assert.equal(cliResult.username, 'cli_owner');
      assert.match(cliResult.message, /Super Admin account initialized/i);
      assert.equal(output.includes(STRONG_PW_A), false, 'CLI must never print password');

      const db = new OperationalDatabase({ dbPath });
      const repo = new IamRepository(db);
      assert.equal(repo.getBootstrapState().isBootstrapped, true);
      assert.equal(repo.getBootstrapState().bootstrapMethod, 'cli');
      assert.equal(repo.listSessions({ includeRevoked: false }).length, 0);
      db.close();
    } finally {
      cleanupTempDir(dir);
    }
  });

  it('4. Verifies HttpOnly cookie auth, CSRF enforcement, Bearer auth, lockout, IP rate limit, forced rotation, reset token, and logout', async () => {
    const harness = await createTestHttpServer();
    try {
      const bsResp = await fetch(`${harness.baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'superadmin',
          displayName: 'Super Admin',
          password: STRONG_PW_A,
        }),
      });
      assert.equal(bsResp.status, 201);
      const setCookies = getSetCookies(bsResp);
      assert.ok(setCookies.some((c) => c.includes('HttpOnly') && c.includes('sovaeye_session=')));
      const adminCookie = extractCookieValue(setCookies, 'sovaeye_session')!;
      assert.ok(adminCookie);
      const bsData = await bsResp.json();
      const adminCsrf = bsData.csrfToken as string;
      assert.ok(adminCsrf && adminCsrf.length >= 20);

      // Reload recovery: GET /api/auth/status with cookie returns user + csrfToken
      const reloadStatus = await fetch(`${harness.baseUrl}/api/auth/status`, {
        headers: { Cookie: adminCookie },
      });
      assert.equal(reloadStatus.status, 200);
      const reloadData = await reloadStatus.json();
      assert.equal(reloadData.authenticated, true);
      assert.equal(reloadData.user.username, 'superadmin');
      assert.equal(typeof reloadData.csrfToken, 'string');

      // Cookie-authenticated POST without CSRF token MUST fail 403
      const rolesResp = await fetch(`${harness.baseUrl}/api/iam/roles`, {
        headers: { Cookie: adminCookie },
      });
      const rolesData = await rolesResp.json();
      const analystRoleId = rolesData.roles.find(
        (r: { slug: string; id: string }) => r.slug === 'soc_analyst'
      ).id;

      const noCsrfResp = await fetch(`${harness.baseUrl}/api/iam/users`, {
        method: 'POST',
        headers: {
          Cookie: adminCookie,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          username: 'alice.soc',
          displayName: 'Alice SOC',
          password: STRONG_PW_C,
          roleIds: [analystRoleId],
          mustChangePassword: true,
        }),
      });
      assert.equal(noCsrfResp.status, 403);

      // Cookie-authenticated POST WITH valid CSRF token succeeds
      const createResp = await fetch(`${harness.baseUrl}/api/iam/users`, {
        method: 'POST',
        headers: {
          Cookie: adminCookie,
          'X-CSRF-Token': adminCsrf,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          username: 'alice.soc',
          displayName: 'Alice SOC',
          email: 'alice@sovaeye.local',
          password: STRONG_PW_C,
          roleIds: [analystRoleId],
          mustChangePassword: true,
        }),
      });
      assert.equal(createResp.status, 201);
      const aliceUser = (await createResp.json()).user;

      // Forced password change: login works, normal route returns 403 PASSWORD_CHANGE_REQUIRED
      const aliceLogin = await fetch(`${harness.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'alice.soc', password: STRONG_PW_C }),
      });
      assert.equal(aliceLogin.status, 200);
      const aliceLoginBody = await aliceLogin.json();
      const aliceCookie1 = extractCookieValue(getSetCookies(aliceLogin), 'sovaeye_session')!;
      const aliceBearer1 = aliceLoginBody.accessToken as string;
      assert.equal(aliceLoginBody.user.mustChangePassword, true);

      const blockedAssess = await fetch(`${harness.baseUrl}/api/assessments`, {
        headers: { Authorization: `Bearer ${aliceBearer1}` },
      });
      assert.equal(blockedAssess.status, 403);
      assert.equal((await blockedAssess.json()).code, 'PASSWORD_CHANGE_REQUIRED');

      // Change password rotates session and unlocks API
      const changePwResp = await fetch(`${harness.baseUrl}/api/auth/change-password`, {
        method: 'POST',
        headers: {
          Cookie: aliceCookie1,
          'X-CSRF-Token': aliceLoginBody.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          currentPassword: STRONG_PW_C,
          newPassword: STRONG_PW_B,
        }),
      });
      assert.equal(changePwResp.status, 200);
      const aliceCookie2 = extractCookieValue(getSetCookies(changePwResp), 'sovaeye_session')!;
      const changeBody = await changePwResp.json();
      assert.equal(changeBody.user.mustChangePassword, false);

      // Old bearer token revoked after password rotation
      const oldTokenResp = await fetch(`${harness.baseUrl}/api/assessments`, {
        headers: { Authorization: `Bearer ${aliceBearer1}` },
      });
      assert.equal(oldTokenResp.status, 401);

      // New cookie works
      const unlockedAssess = await fetch(`${harness.baseUrl}/api/assessments`, {
        headers: { Cookie: aliceCookie2 },
      });
      assert.equal(unlockedAssess.status, 200);

      // Admin one-time password reset token revokes Alice's sessions and works once
      const resetInitResp = await fetch(
        `${harness.baseUrl}/api/iam/users/${aliceUser.id}/reset-password`,
        {
          method: 'POST',
          headers: { Cookie: adminCookie, 'X-CSRF-Token': adminCsrf },
        }
      );
      assert.equal(resetInitResp.status, 200);
      const resetPayload = (await resetInitResp.json()).reset;
      assert.ok(resetPayload.resetToken && resetPayload.resetToken.length >= 24);
      assert.ok(resetPayload.revokedSessions >= 1);

      const postResetCheck = await fetch(`${harness.baseUrl}/api/assessments`, {
        headers: { Cookie: aliceCookie2 },
      });
      assert.equal(postResetCheck.status, 401);

      const resetComplete1 = await fetch(`${harness.baseUrl}/api/auth/password-reset/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'alice.soc',
          resetToken: resetPayload.resetToken,
          newPassword: 'SovaEye#AfterReset!2026',
        }),
      });
      assert.equal(resetComplete1.status, 200);
      const aliceCookie3 = extractCookieValue(getSetCookies(resetComplete1), 'sovaeye_session')!;
      const resetComplete1Body = await resetComplete1.json();

      // Reusing single-use token fails
      const resetComplete2 = await fetch(`${harness.baseUrl}/api/auth/password-reset/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'alice.soc',
          resetToken: resetPayload.resetToken,
          newPassword: 'SovaEye#ReuseAttempt!2026',
        }),
      });
      assert.ok(resetComplete2.status === 400 || resetComplete2.status === 401);

      // Logout revokes session
      const logoutResp = await fetch(`${harness.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: { Cookie: aliceCookie3, 'X-CSRF-Token': resetComplete1Body.csrfToken },
      });
      assert.equal(logoutResp.status, 200);
      const afterLogout = await fetch(`${harness.baseUrl}/api/assessments`, {
        headers: { Cookie: aliceCookie3 },
      });
      assert.equal(afterLogout.status, 401);

      // Disabled user cannot authenticate
      const disableResp = await fetch(
        `${harness.baseUrl}/api/iam/users/${aliceUser.id}/status`,
        {
          method: 'POST',
          headers: {
            Cookie: adminCookie,
            'X-CSRF-Token': adminCsrf,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ status: 'disabled' }),
        }
      );
      assert.equal(disableResp.status, 200);
      const disabledLogin = await fetch(`${harness.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'alice.soc',
          password: 'SovaEye#AfterReset!2026',
        }),
      });
      assert.equal(disabledLogin.status, 403);

      // Re-enable Alice and test per-account lockout (5 consecutive failed attempts -> 423)
      await fetch(`${harness.baseUrl}/api/iam/users/${aliceUser.id}/status`, {
        method: 'POST',
        headers: {
          Cookie: adminCookie,
          'X-CSRF-Token': adminCsrf,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ status: 'active' }),
      });

      for (let i = 0; i < 4; i++) {
        const failResp = await fetch(`${harness.baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'alice.soc', password: 'WrongPassword!2026' }),
        });
        assert.equal(failResp.status, 401);
      }
      const fifthFail = await fetch(`${harness.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'alice.soc', password: 'WrongPassword!2026' }),
      });
      assert.equal(fifthFail.status, 423);

      // Even correct password is blocked while locked
      const lockedCorrect = await fetch(`${harness.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'alice.soc',
          password: 'SovaEye#AfterReset!2026',
        }),
      });
      assert.equal(lockedCorrect.status, 423);

      // Per-IP rate limit triggers 429 with Retry-After after 25 attempts
      let hitRateLimit = false;
      for (let i = 0; i < 30; i++) {
        const r = await fetch(`${harness.baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Forwarded-For': '198.51.100.77',
          },
          body: JSON.stringify({ username: 'nobody', password: 'WrongPassword!2026' }),
        });
        if (r.status === 429) {
          hitRateLimit = true;
          assert.ok(Number(r.headers.get('retry-after')) > 0);
          break;
        }
      }
      assert.equal(hitRateLimit, true, 'Expected IP rate limiter to return HTTP 429');
    } finally {
      await harness.close();
    }
  });

  it('5. Enforces full 7-role RBAC matrix across IAM, Audit, Backups, Assessments, and Splunk HEC / CIM Profile routes', async () => {
    const harness = await createTestHttpServer();
    try {
      const superSession = harness.iamService.bootstrapSuperAdmin(
        { username: 'owner', displayName: 'Owner', password: STRONG_PW_A },
        'cli'
      );
      const roles = harness.iamService.listRoles();
      const roleIdBySlug = new Map(roles.map((r) => [r.slug, r.id]));

      const createAndLogin = async (username: string, slug: string) => {
        const created = harness.iamService.createUser(superSession.actor, {
          username,
          displayName: username,
          password: STRONG_PW_C,
          roleIds: [roleIdBySlug.get(slug)!],
          mustChangePassword: false,
        });
        const resp = await fetch(`${harness.baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, password: STRONG_PW_C }),
        });
        const data = await resp.json();
        return { user: created, bearer: data.accessToken as string };
      };

      const admin = await createAndLogin('u.admin', 'administrator');
      const manager = await createAndLogin('u.manager', 'security_manager');
      const analyst = await createAndLogin('u.analyst', 'soc_analyst');
      const intOp = await createAndLogin('u.intop', 'integration_operator');
      const auditor = await createAndLogin('u.auditor', 'auditor');
      const viewer = await createAndLogin('u.viewer', 'viewer');

      // Unauthenticated requests fail closed (401)
      assert.equal((await fetch(`${harness.baseUrl}/api/iam/users`)).status, 401);
      assert.equal((await fetch(`${harness.baseUrl}/api/integrations/splunk`)).status, 401);

      // Super Admin allowed backups.restore; Administrator denied backups.restore & users.delete
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/ops/backups/restore`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${superSession.sessionToken}` },
          })
        ).status,
        200
      );
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/ops/backups/restore`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${admin.bearer}` },
          })
        ).status,
        403
      );
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/iam/users/${viewer.user.id}`, {
            method: 'DELETE',
            headers: { Authorization: `Bearer ${admin.bearer}` },
          })
        ).status,
        403
      );

      // Integration Operator ALLOWED Splunk HEC create & CIM profile update, DENIED users.view
      const intOpUsers = await fetch(`${harness.baseUrl}/api/iam/users`, {
        headers: { Authorization: `Bearer ${intOp.bearer}` },
      });
      assert.equal(intOpUsers.status, 403);

      const createSplunk = await fetch(`${harness.baseUrl}/api/integrations/splunk`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${intOp.bearer}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: 'Prod Splunk HEC',
          hecEndpointUrl: 'https://hec.splunk.example.com:8088/services/collector/event',
          hecToken: '11111111-2222-3333-4444-555555555555',
          subscriptions: ['finding.created'],
          cimMappingProfile: 'canonical_only',
        }),
      });
      assert.equal(createSplunk.status, 201);
      const splunkId = (await createSplunk.json()).integration.id as string;

      const updateCimProfile = await fetch(
        `${harness.baseUrl}/api/integrations/splunk/${splunkId}/cim-profile`,
        {
          method: 'PUT',
          headers: {
            Authorization: `Bearer ${intOp.bearer}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ profile: 'cim_5x_v1' }),
        }
      );
      assert.equal(updateCimProfile.status, 200);

      // SOC Analyst DENIED Splunk CIM profile change, ALLOWED assessments.execute
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/integrations/splunk/${splunkId}/cim-profile`, {
            method: 'PUT',
            headers: {
              Authorization: `Bearer ${analyst.bearer}`,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({ profile: 'canonical_only' }),
          })
        ).status,
        403
      );
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/assess`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${analyst.bearer}` },
          })
        ).status,
        200
      );

      // Security Manager ALLOWED audit.view, DENIED users.view and users.create
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/audit-events`, {
            headers: { Authorization: `Bearer ${manager.bearer}` },
          })
        ).status,
        200
      );
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/iam/users`, {
            headers: { Authorization: `Bearer ${manager.bearer}` },
          })
        ).status,
        403
      );
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/iam/users`, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${manager.bearer}`,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({
              username: 'blocked.user',
              displayName: 'Blocked',
              password: STRONG_PW_C,
              roleIds: [roleIdBySlug.get('viewer')!],
            }),
          })
        ).status,
        403
      );

      // Auditor ALLOWED users.view and audit.export, DENIED users.create and assessments.execute
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/iam/users`, {
            headers: { Authorization: `Bearer ${auditor.bearer}` },
          })
        ).status,
        200
      );
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/audit-events/export`, {
            headers: { Authorization: `Bearer ${auditor.bearer}` },
          })
        ).status,
        200
      );
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/assess`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${auditor.bearer}` },
          })
        ).status,
        403
      );

      // Viewer ALLOWED assessments.view, DENIED assessments.execute, audit.view, integrations.view
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/assessments`, {
            headers: { Authorization: `Bearer ${viewer.bearer}` },
          })
        ).status,
        200
      );
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/assess`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${viewer.bearer}` },
          })
        ).status,
        403
      );
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/audit-events`, {
            headers: { Authorization: `Bearer ${viewer.bearer}` },
          })
        ).status,
        403
      );
      assert.equal(
        (
          await fetch(`${harness.baseUrl}/api/integrations/splunk`, {
            headers: { Authorization: `Bearer ${viewer.bearer}` },
          })
        ).status,
        403
      );
    } finally {
      await harness.close();
    }
  });

  it('6. Enforces custom role CRUD, system role protection, privilege-escalation prevention, and last-Super-Admin safeguards', () => {
    const db = new OperationalDatabase({ dbPath: ':memory:' });
    const auditLog = new AuditLogService(db);
    const iam = new IamService({ db, auditLog, env: { NODE_ENV: 'test' } });

    try {
      const superSession = iam.bootstrapSuperAdmin(
        { username: 'owner1', displayName: 'Owner 1', password: STRONG_PW_A },
        'cli'
      );
      const roles = iam.listRoles();
      const superRole = roles.find((r) => r.slug === 'super_admin')!;
      const adminRole = roles.find((r) => r.slug === 'administrator')!;
      const viewerRole = roles.find((r) => r.slug === 'viewer')!;

      // Protected system roles cannot be modified or deleted
      assert.throws(
        () => iam.updateRole(superSession.actor, viewerRole.id, { name: 'Hacked Viewer' }),
        (err: unknown) => err instanceof IamError && err.statusCode === 403
      );
      assert.throws(
        () =>
          iam.updateRolePermissions(superSession.actor, viewerRole.id, [
            'users.delete',
          ] as PermissionKey[]),
        (err: unknown) => err instanceof IamError && err.statusCode === 403
      );
      assert.throws(
        () => iam.deleteRole(superSession.actor, viewerRole.id),
        (err: unknown) => err instanceof IamError && err.statusCode === 403
      );

      // Custom role CRUD & duplication
      const dupRole = iam.duplicateRole(superSession.actor, viewerRole.id, {
        name: 'Custom SOC Reader',
        description: 'Cloned from Viewer',
      });
      assert.equal(dupRole.isSystem, false);
      assert.equal(dupRole.isProtected, false);

      const updatedPerms = iam.updateRolePermissions(superSession.actor, dupRole.id, [
        'assessments.view',
        'findings.view',
        'audit.view',
      ]);
      assert.equal(updatedPerms.permissions.includes('audit.view'), true);

      // Assign custom role -> deleting in-use custom role blocked (409)
      const tempUser = iam.createUser(superSession.actor, {
        username: 'custom.reader',
        displayName: 'Custom Reader',
        password: STRONG_PW_C,
        roleIds: [dupRole.id],
        mustChangePassword: false,
      });
      assert.throws(
        () => iam.deleteRole(superSession.actor, dupRole.id),
        (err: unknown) => err instanceof IamError && err.statusCode === 409
      );

      // Unassign custom role -> deletion succeeds
      iam.assignUserRoles(superSession.actor, tempUser.id, [viewerRole.id]);
      iam.deleteRole(superSession.actor, dupRole.id);
      assert.equal(
        iam.listRoles().some((r) => r.id === dupRole.id),
        false
      );

      // Privilege escalation prevention: Administrator lacks users.delete & backups.restore
      const adminUser = iam.createUser(superSession.actor, {
        username: 'org.admin',
        displayName: 'Org Admin',
        password: STRONG_PW_C,
        roleIds: [adminRole.id],
        mustChangePassword: false,
      });
      const adminSession = iam.login({ username: 'org.admin', password: STRONG_PW_C });

      assert.throws(
        () =>
          iam.createRole(adminSession.actor, {
            name: 'Escalated Role',
            permissions: ['users.view', 'users.delete'],
          }),
        (err: unknown) => err instanceof IamError && err.statusCode === 403
      );

      assert.throws(
        () => iam.assignUserRoles(adminSession.actor, tempUser.id, [superRole.id]),
        (err: unknown) => err instanceof IamError && err.statusCode === 403
      );

      assert.throws(
        () => iam.assignUserRoles(adminSession.actor, adminUser.id, [superRole.id]),
        (err: unknown) => err instanceof IamError && err.statusCode === 403
      );

      // Last-Super-Admin safeguards
      assert.throws(
        () => iam.setUserStatus(superSession.actor, superSession.actor.userId, 'disabled'),
        (err: unknown) => err instanceof IamError && err.statusCode === 409
      );
      assert.throws(
        () => iam.deleteUser(superSession.actor, superSession.actor.userId),
        (err: unknown) => err instanceof IamError && err.statusCode === 409
      );
      assert.throws(
        () => iam.assignUserRoles(superSession.actor, superSession.actor.userId, [adminRole.id]),
        (err: unknown) => err instanceof IamError && err.statusCode === 409
      );

      // Once a second active Super Admin exists, disabling the first is permitted
      const owner2 = iam.createUser(superSession.actor, {
        username: 'owner2',
        displayName: 'Owner 2',
        password: STRONG_PW_B,
        roleIds: [superRole.id],
        mustChangePassword: false,
      });
      const owner2Session = iam.login({ username: 'owner2', password: STRONG_PW_B });
      const disabledOwner1 = iam.setUserStatus(
        owner2Session.actor,
        superSession.actor.userId,
        'disabled'
      );
      assert.equal(disabledOwner1.status, 'disabled');
      assert.ok(owner2.isSuperAdmin);
    } finally {
      db.close();
    }
  });

  it('7. Records complete IAM & RBAC audit events with zero secret leakage', async () => {
    const harness = await createTestHttpServer();
    try {
      const bs = harness.iamService.bootstrapSuperAdmin(
        { username: 'audit.owner', displayName: 'Audit Owner', password: STRONG_PW_A },
        'web_ui'
      );
      const viewerRole = harness.iamService.listRoles().find((r) => r.slug === 'viewer')!;
      const created = harness.iamService.createUser(bs.actor, {
        username: 'audit.viewer',
        displayName: 'Audit Viewer',
        password: STRONG_PW_C,
        roleIds: [viewerRole.id],
        mustChangePassword: false,
      });
      const reset = harness.iamService.adminResetUserPassword(bs.actor, created.id);

      const loginResp = await fetch(`${harness.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'audit.owner', password: STRONG_PW_A }),
      });
      const loginBody = await loginResp.json();

      const viewer2 = harness.iamService.createUser(bs.actor, {
        username: 'audit.viewer2',
        displayName: 'Audit Viewer 2',
        password: STRONG_PW_C,
        roleIds: [viewerRole.id],
        mustChangePassword: false,
      });
      const viewer2Login = harness.iamService.login({
        username: viewer2.username,
        password: STRONG_PW_C,
      });
      const denied = await fetch(`${harness.baseUrl}/api/iam/users`, {
        headers: { Authorization: `Bearer ${viewer2Login.sessionToken}` },
      });
      assert.equal(denied.status, 403);

      const events = harness.auditLog.list({ limit: 200 });
      const actions = new Set(events.map((e) => e.action));
      assert.ok(actions.has('iam.bootstrap.completed'));
      assert.ok(actions.has('iam.user.created'));
      assert.ok(actions.has('iam.auth.password_reset.requested'));
      assert.ok(actions.has('iam.auth.login.succeeded'));
      assert.ok(actions.has('rbac.authorization.denied'));

      const serialized = JSON.stringify(events);
      const secretsToCheck = [
        STRONG_PW_A,
        STRONG_PW_C,
        bs.sessionToken,
        bs.csrfToken,
        reset.resetToken,
        loginBody.accessToken,
        viewer2Login.sessionToken,
      ];
      for (const secret of secretsToCheck) {
        assert.equal(
          serialized.includes(secret),
          false,
          'Audit log must never contain secret material'
        );
      }
    } finally {
      await harness.close();
    }
  });
});
