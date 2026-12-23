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
  PERMISSION_CATALOG,
  IamRepository,
  IamService,
  IamError,
  createRbacGuards,
  createAuthRouter,
  createIamAdminRouter,
  validateBootstrapUsername,
  evaluatePasswordPolicy,
} from './index';

function createTempDbPath(prefix: string): { dir: string; dbPath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `sovaeye-stage9f-${prefix}-`));
  return { dir, dbPath: path.join(dir, 'sovaeye.db') };
}

function cleanupTempDir(dir: string) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Ignore cleanup errors on tmpdir
  }
}

interface HttpTestHarness {
  baseUrl: string;
  runtime: OperationalRuntime;
  close: () => Promise<void>;
}

async function createHttpHarness(options?: {
  dbPath?: string;
  env?: NodeJS.ProcessEnv;
}): Promise<HttpTestHarness> {
  const testVaultKey = Buffer.alloc(32, 0x51).toString('base64');
  const env: NodeJS.ProcessEnv = {
    NODE_ENV: 'test',
    SOVAEYE_DB_PATH: options?.dbPath ?? ':memory:',
    SOVAEYE_SESSION_TTL_MINUTES: '60',
    SOVAEYE_PROVIDER_SECRET_KEY: testVaultKey,
    SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    ...(options?.env ?? {}),
  };

  const runtime = createOperationalRuntime(env);
  const guards = createRbacGuards(runtime.iamService, runtime.auditLog);

  const app = express();
  app.use(express.json({ limit: '1mb' }));
  app.use('/api/auth', createAuthRouter({ iamService: runtime.iamService, guards, env }));
  app.use('/api/iam', createIamAdminRouter({ iamService: runtime.iamService, guards, env }));

  const server = http.createServer(app);
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  assert(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    baseUrl,
    runtime,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await runtime.shutdown('test_cleanup');
    },
  };
}

function extractCookieHeader(resp: Response): string {
  const getSetCookie = (resp.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const cookies = typeof getSetCookie === 'function' ? getSetCookie.call(resp.headers) : [];
  if (cookies.length === 0) {
    const raw = resp.headers.get('set-cookie');
    if (raw) cookies.push(raw);
  }
  return cookies.map((c) => c.split(';')[0]).join('; ');
}

function getRawSetCookies(resp: Response): string[] {
  const getSetCookie = (resp.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  if (typeof getSetCookie === 'function') {
    return getSetCookie.call(resp.headers);
  }
  const raw = resp.headers.get('set-cookie');
  return raw ? [raw] : [];
}

describe('Stage 9F — Enterprise First-Run Setup Wizard & Super Admin Onboarding', () => {
  it('1. Fresh database detects first-run mode with accurate policy metadata and Cache-Control: no-store', async () => {
    const harness = await createHttpHarness();
    try {
      const resp = await fetch(`${harness.baseUrl}/api/auth/status`);
      assert.equal(resp.status, 200);
      assert.match(resp.headers.get('cache-control') ?? '', /no-store/i);

      const status = (await resp.json()) as Record<string, unknown>;
      assert.equal(status.authenticated, false);
      assert.equal(status.bootstrapped, false);
      assert.equal(status.requiresBootstrap, true);
      assert.equal(status.setupCompleted, false);
      assert.equal(status.setupStatus, 'pending');
      assert.equal(status.requiresFirstRunSetup, true);
      assert.equal(status.setupCompletedAt, null);
      assert.equal(status.interruptedRecoveryCount, 0);

      const usernamePolicy = status.usernamePolicy as { minLength: number; maxLength: number };
      assert.equal(usernamePolicy.minLength, 3);
      assert.equal(usernamePolicy.maxLength, 64);

      const passwordPolicy = status.passwordPolicy as { minLength: number; requireSymbol: boolean };
      assert.equal(passwordPolicy.minLength, 12);
      assert.equal(passwordPolicy.requireSymbol, true);
    } finally {
      await harness.close();
    }
  });

  it('2. Username & password policy helpers enforce reserved names, formatting, and strength scoring', () => {
    for (const reserved of ['root', 'SYSTEM', 'api', 'auth', 'bootstrap', 'setup', 'nobody', 'sovaeye']) {
      assert.throws(
        () => validateBootstrapUsername(reserved),
        (err: unknown) => err instanceof IamError && err.code === 'IAM_RESERVED_USERNAME',
        `Expected reserved username "${reserved}" to throw IAM_RESERVED_USERNAME`
      );
    }

    for (const bad of ['', 'ab', '-leading', 'has space', 'bad@char', 'bad..dots', 'trailing.', 'a'.repeat(65)]) {
      assert.throws(
        () => validateBootstrapUsername(bad),
        (err: unknown) => err instanceof IamError && err.code === 'IAM_INVALID_USERNAME',
        `Expected invalid username "${bad}" to throw IAM_INVALID_USERNAME`
      );
    }

    for (const good of ['SecOps.Lead', 'ciso_owner-01', 'platform.admin.eu']) {
      const normalized = validateBootstrapUsername(good);
      assert.equal(normalized, good);
    }

    const weak = evaluatePasswordPolicy('short', { username: 'secops.lead' });
    assert.equal(weak.valid, false);
    assert.equal(weak.label, 'Weak');

    const containsUsername = evaluatePasswordPolicy('MySecOps.Lead!2026', { username: 'secops.lead' });
    assert.equal(containsUsername.valid, false);
    assert.ok(containsUsername.violations.some((v) => /username/i.test(v)));

    const strong = evaluatePasswordPolicy('V@ult-Guard#9274!Delta', { username: 'secops.lead' });
    assert.equal(strong.valid, true);
    assert.equal(strong.label, 'Strong');
    assert.equal(strong.violations.length, 0);
  });

  it('3. Pre-submission validation endpoint (/api/auth/bootstrap/validate) checks fields without mutating state', async () => {
    const harness = await createHttpHarness();
    try {
      const badResp = await fetch(`${harness.baseUrl}/api/auth/bootstrap/validate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'root',
          email: 'not-an-email',
          password: 'weak',
          confirmPassword: 'different',
        }),
      });
      assert.equal(badResp.status, 200);
      assert.match(badResp.headers.get('cache-control') ?? '', /no-store/i);
      const badBody = (await badResp.json()) as {
        valid: boolean;
        fieldErrors: Record<string, string>;
        errors: string[];
      };
      assert.equal(badBody.valid, false);
      assert.ok(badBody.fieldErrors.username);
      assert.ok(badBody.fieldErrors.email);
      assert.ok(badBody.fieldErrors.password);
      assert.ok(badBody.fieldErrors.confirmPassword);

      const goodResp = await fetch(`${harness.baseUrl}/api/auth/bootstrap/validate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'SecOps.Lead',
          displayName: '',
          email: 'secops.lead@corp.example',
          password: 'V@ult-Guard#9274!Delta',
          confirmPassword: 'V@ult-Guard#9274!Delta',
        }),
      });
      assert.equal(goodResp.status, 200);
      const goodBody = (await goodResp.json()) as {
        valid: boolean;
        normalizedUsername: string;
        normalizedDisplayName: string;
        assignedRole: { slug: string; name: string };
        passwordStrength: { label: string; score: number };
      };
      assert.equal(goodBody.valid, true);
      assert.equal(goodBody.normalizedUsername, 'SecOps.Lead');
      assert.equal(goodBody.normalizedDisplayName, 'SecOps.Lead');
      assert.equal(goodBody.assignedRole.slug, 'super_admin');
      assert.equal(goodBody.passwordStrength.label, 'Strong');

      const statusResp = await fetch(`${harness.baseUrl}/api/auth/status`);
      const status = (await statusResp.json()) as { setupCompleted: boolean; requiresFirstRunSetup: boolean };
      assert.equal(status.setupCompleted, false);
      assert.equal(status.requiresFirstRunSetup, true);
    } finally {
      await harness.close();
    }
  });

  it('4. Custom Super Admin provisioning assigns super_admin server-side, hashes with scrypt-v1, sets HttpOnly cookie, and permanently locks bootstrap', async () => {
    const harness = await createHttpHarness();
    const secretPassword = 'C!so-ZeroTrust#8842$Prime';
    try {
      const resp = await fetch(`${harness.baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'secops.lead',
          email: 'secops.lead@enterprise.example',
          password: secretPassword,
          confirmPassword: secretPassword,
        }),
      });
      assert.equal(resp.status, 201);
      assert.match(resp.headers.get('cache-control') ?? '', /no-store/i);

      const rawCookies = getRawSetCookies(resp);
      assert.ok(rawCookies.some((c) => /HttpOnly/i.test(c) && /SameSite=Lax/i.test(c)));
      const cookieHeader = extractCookieHeader(resp);

      const payload = (await resp.json()) as {
        user: {
          userId: string;
          username: string;
          displayName: string;
          isSuperAdmin: boolean;
          roles: Array<{ slug: string }>;
          permissions: string[];
        };
        csrfToken: string;
        setupCompleted: boolean;
        bootstrapped: boolean;
      };
      assert.equal(payload.user.username, 'secops.lead');
      assert.equal(payload.user.displayName, 'secops.lead');
      assert.equal(payload.user.isSuperAdmin, true);
      assert.ok(payload.user.roles.some((r) => r.slug === 'super_admin'));
      assert.equal(payload.user.permissions.length, PERMISSION_CATALOG.length);
      assert.equal(payload.user.permissions.length, 83);
      assert.equal(payload.setupCompleted, true);
      assert.equal(payload.bootstrapped, true);
      assert.ok(payload.csrfToken.length >= 20);

      // Verify password stored as salted scrypt-v1 hash (never plaintext)
      const conn = harness.runtime.db.getConnection();
      const userRow = conn
        .prepare('SELECT password_hash, password_version, username FROM iam_users WHERE id = ?')
        .get(payload.user.userId) as { password_hash: string; password_version: string; username: string };
      assert.equal(userRow.username, 'secops.lead');
      assert.equal(userRow.password_version, 'scrypt-v1');
      assert.ok(userRow.password_hash.startsWith('scrypt$'));
      assert.equal(userRow.password_hash.includes(secretPassword), false);

      // Verify system_setup_state persisted
      const setupRow = conn
        .prepare('SELECT * FROM system_setup_state WHERE id = 1')
        .get() as Record<string, unknown>;
      assert.equal(setupRow.setup_status, 'completed');
      assert.equal(setupRow.setup_completed, 1);
      assert.equal(setupRow.initialized_by_user_id, payload.user.userId);
      assert.equal(setupRow.initialization_method, 'web_ui');

      // Replay bootstrap -> permanently 409
      const replayBootstrap = await fetch(`${harness.baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'another.admin',
          password: secretPassword,
          confirmPassword: secretPassword,
        }),
      });
      assert.equal(replayBootstrap.status, 409);
      const replayErr = (await replayBootstrap.json()) as { code: string };
      assert.equal(replayErr.code, 'IAM_ALREADY_BOOTSTRAPPED');

      // Replay validate -> permanently 409
      const replayValidate = await fetch(`${harness.baseUrl}/api/auth/bootstrap/validate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'another.admin',
          password: secretPassword,
          confirmPassword: secretPassword,
        }),
      });
      assert.equal(replayValidate.status, 409);

      // Logout and verify standard Login works with custom username
      const logoutResp = await fetch(`${harness.baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: { Cookie: cookieHeader, 'X-CSRF-Token': payload.csrfToken },
      });
      assert.equal(logoutResp.status, 200);

      const loginResp = await fetch(`${harness.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'secops.lead', password: secretPassword }),
      });
      assert.equal(loginResp.status, 200);
      const loginData = (await loginResp.json()) as { user: { username: string; isSuperAdmin: boolean } };
      assert.equal(loginData.user.username, 'secops.lead');
      assert.equal(loginData.user.isSuperAdmin, true);

      // Verify zero credential leakage in audit logs
      const auditRows = conn
        .prepare('SELECT action, metadata_json FROM audit_events')
        .all() as Array<{ action: string; metadata_json: string }>;
      assert.ok(auditRows.some((r) => r.action === 'iam.bootstrap.completed'));
      assert.ok(auditRows.some((r) => r.action === 'iam.bootstrap.denied'));
      const serialized = JSON.stringify(auditRows);
      assert.equal(serialized.includes(secretPassword), false);
    } finally {
      await harness.close();
    }
  });

  it('5. SQLite immutability triggers block reverting setup_completed or deleting system_setup_state', async () => {
    const harness = await createHttpHarness();
    try {
      const result = harness.runtime.iamService.bootstrapSuperAdmin(
        {
          username: 'platform.lead',
          password: 'S3cure!Trigger#Guard99',
        },
        'web_ui'
      );
      assert.equal(result.actor.username, 'platform.lead');

      const conn = harness.runtime.db.getConnection();
      assert.throws(() => {
        conn
          .prepare(`UPDATE system_setup_state SET setup_completed = 0, setup_status = 'pending' WHERE id = 1`)
          .run();
      }, /cannot revert/i);

      assert.throws(() => {
        conn.prepare(`DELETE FROM system_setup_state WHERE id = 1`).run();
      }, /cannot be deleted/i);
    } finally {
      await harness.close();
    }
  });

  it('6. Setup completion persists across server restarts and never reverts to first-run mode', async () => {
    const { dir, dbPath } = createTempDbPath('restart');
    const pw = 'R3start!Persist#Guard77';
    try {
      const boot1 = await createHttpHarness({ dbPath });
      try {
        const res = await fetch(`${boot1.baseUrl}/api/auth/bootstrap`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: 'infra.owner',
            displayName: 'Infrastructure Owner',
            password: pw,
            confirmPassword: pw,
          }),
        });
        assert.equal(res.status, 201);
      } finally {
        await boot1.close();
      }

      const boot2 = await createHttpHarness({ dbPath });
      try {
        const statusResp = await fetch(`${boot2.baseUrl}/api/auth/status`);
        const status = (await statusResp.json()) as {
          setupCompleted: boolean;
          setupStatus: string;
          requiresFirstRunSetup: boolean;
          requiresBootstrap: boolean;
        };
        assert.equal(status.setupCompleted, true);
        assert.equal(status.setupStatus, 'completed');
        assert.equal(status.requiresFirstRunSetup, false);
        assert.equal(status.requiresBootstrap, false);

        const row = boot2.runtime.db
          .getConnection()
          .prepare('SELECT initialization_method, setup_completed FROM system_setup_state WHERE id = 1')
          .get() as { initialization_method: string; setup_completed: number };
        assert.equal(row.setup_completed, 1);
        assert.equal(row.initialization_method, 'web_ui');

        const loginResp = await fetch(`${boot2.baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'infra.owner', password: pw }),
        });
        assert.equal(loginResp.status, 200);
      } finally {
        await boot2.close();
      }
    } finally {
      cleanupTempDir(dir);
    }
  });

  it('7. Concurrent bootstrap race allows strictly one Super Admin and rejects all competing requests with 409', async () => {
    const harness = await createHttpHarness();
    const pw = 'R@ce-Condition#Guard2026!';
    try {
      const attempts = Array.from({ length: 6 }, (_, i) =>
        fetch(`${harness.baseUrl}/api/auth/bootstrap`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: `race.admin.${i}`,
            password: pw,
            confirmPassword: pw,
          }),
        })
      );
      const responses = await Promise.all(attempts);
      const statuses = responses.map((r) => r.status);
      assert.equal(
        statuses.filter((s) => s === 201).length,
        1,
        `Expected exactly 1 bootstrap success, got statuses: ${statuses.join(',')}`
      );
      assert.equal(
        statuses.filter((s) => s === 409).length,
        5,
        `Expected 5 conflict rejections, got statuses: ${statuses.join(',')}`
      );

      const userCount = (
        harness.runtime.db.getConnection().prepare('SELECT COUNT(*) AS cnt FROM iam_users').get() as { cnt: number }
      ).cnt;
      assert.equal(userCount, 1);
    } finally {
      await harness.close();
    }
  });

  it('8. Interrupted setup recovery: cleanly resets in_progress with 0 users AND fails closed when users already exist', async () => {
    const { dir, dbPath } = createTempDbPath('recovery');
    try {
      // Case A: simulate crash leaving setup_status = 'in_progress' with 0 users
      const db1 = new OperationalDatabase({ dbPath });
      db1
        .getConnection()
        .prepare(`UPDATE system_setup_state SET setup_status = 'in_progress', setup_completed = 0 WHERE id = 1`)
        .run();
      db1.close();

      const bootA = await createHttpHarness({ dbPath });
      try {
        const statusResp = await fetch(`${bootA.baseUrl}/api/auth/status`);
        const status = (await statusResp.json()) as {
          setupStatus: string;
          setupCompleted: boolean;
          requiresFirstRunSetup: boolean;
        };
        assert.equal(status.setupStatus, 'pending');
        assert.equal(status.setupCompleted, false);
        assert.equal(status.requiresFirstRunSetup, true);

        const connA = bootA.runtime.db.getConnection();
        const row = connA
          .prepare('SELECT interrupted_recovery_count FROM system_setup_state WHERE id = 1')
          .get() as { interrupted_recovery_count: number };
        assert.equal(row.interrupted_recovery_count, 1);

        const recAudit = connA
          .prepare(`SELECT COUNT(*) AS cnt FROM audit_events WHERE action = 'iam.bootstrap.reconciled'`)
          .get() as { cnt: number };
        assert.ok(recAudit.cnt >= 1);

        // Insert a user directly while setup_status is still 'pending' to simulate inconsistent interrupted commit
        const superAdminRole = connA
          .prepare(`SELECT id FROM iam_roles WHERE slug = 'super_admin' LIMIT 1`)
          .get() as { id: string };
        const repo = new IamRepository(bootA.runtime.db);
        repo.createUser({
          username: 'existing.ops',
          displayName: 'Existing Ops',
          email: null,
          passwordHash: 'scrypt-v1$00$00',
          passwordVersion: 'scrypt-v1',
          status: 'active',
          mustChangePassword: false,
          roleIds: [superAdminRole.id],
          createdBy: 'recovery-test',
          nowIso: new Date().toISOString(),
        });
      } finally {
        await bootA.close();
      }

      // Case B: next boot sees existing user with incomplete setup metadata -> MUST FAIL CLOSED
      const bootB = await createHttpHarness({ dbPath });
      try {
        const statusResp = await fetch(`${bootB.baseUrl}/api/auth/status`);
        const status = (await statusResp.json()) as {
          setupStatus: string;
          setupCompleted: boolean;
          requiresFirstRunSetup: boolean;
        };
        assert.equal(status.setupStatus, 'completed');
        assert.equal(status.setupCompleted, true);
        assert.equal(status.requiresFirstRunSetup, false);

        const setupRow = bootB.runtime.db
          .getConnection()
          .prepare('SELECT initialization_method, setup_completed FROM system_setup_state WHERE id = 1')
          .get() as { initialization_method: string; setup_completed: number };
        assert.equal(setupRow.setup_completed, 1);
        assert.equal(setupRow.initialization_method, 'legacy_reconciled');

        const blocked = await fetch(`${bootB.baseUrl}/api/auth/bootstrap`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: 'attacker.admin',
            password: 'Att@cker-Password#999!',
            confirmPassword: 'Att@cker-Password#999!',
          }),
        });
        assert.equal(blocked.status, 409);
      } finally {
        await bootB.close();
      }
    } finally {
      cleanupTempDir(dir);
    }
  });

  it('9. Existing Stage 8P deployment compatibility: preserves existing user, password, roles, permissions, and active sessions without entering setup mode', async () => {
    const { dir, dbPath } = createTempDbPath('stage8p-compat');
    const legacyPw = 'Legacy8P!Admin#Pass2026';
    try {
      const boot1 = await createHttpHarness({ dbPath });
      let sessionCookie = '';
      try {
        const res = await fetch(`${boot1.baseUrl}/api/auth/bootstrap`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: 'superadmin',
            displayName: 'Legacy Platform Owner',
            password: legacyPw,
          }),
        });
        assert.equal(res.status, 201);
        sessionCookie = extractCookieHeader(res);

        // Roll back ONLY v15 migration artifact to simulate upgrading an already-initialized pre-v15 DB
        boot1.runtime.db.getConnection().exec(`
          DROP TRIGGER IF EXISTS trg_system_setup_state_no_revert;
          DROP TRIGGER IF EXISTS trg_system_setup_state_no_delete;
          DROP TABLE IF EXISTS system_setup_state;
          DELETE FROM schema_migrations WHERE version = 15;
        `);
      } finally {
        await boot1.close();
      }

      const boot2 = await createHttpHarness({ dbPath });
      try {
        const statusResp = await fetch(`${boot2.baseUrl}/api/auth/status`, {
          headers: { Cookie: sessionCookie },
        });
        assert.equal(statusResp.status, 200);
        const status = (await statusResp.json()) as {
          authenticated: boolean;
          setupCompleted: boolean;
          setupStatus: string;
          requiresFirstRunSetup: boolean;
          user: { username: string; displayName: string; isSuperAdmin: boolean; permissions: string[] };
        };
        assert.equal(status.setupCompleted, true);
        assert.equal(status.setupStatus, 'completed');
        assert.equal(status.requiresFirstRunSetup, false);
        assert.equal(status.authenticated, true);
        assert.equal(status.user.username, 'superadmin');
        assert.equal(status.user.displayName, 'Legacy Platform Owner');
        assert.equal(status.user.isSuperAdmin, true);
        assert.equal(status.user.permissions.length, 83);

        const setupRow = boot2.runtime.db
          .getConnection()
          .prepare('SELECT initialization_method, setup_completed FROM system_setup_state WHERE id = 1')
          .get() as { initialization_method: string; setup_completed: number };
        assert.equal(setupRow.setup_completed, 1);
        assert.ok(
          ['web_ui', 'legacy_migrated', 'reconciled_existing'].includes(setupRow.initialization_method),
          `Unexpected migrated initialization_method: ${setupRow.initialization_method}`
        );

        const loginResp = await fetch(`${boot2.baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'superadmin', password: legacyPw }),
        });
        assert.equal(loginResp.status, 200);
      } finally {
        await boot2.close();
      }
    } finally {
      cleanupTempDir(dir);
    }
  });

  it('10. Hardening: rejects role escalation, URL query credentials, foreign origins, missing/invalid production token, and enforces rate limiting', async () => {
    const prodToken = 'prod-bootstrap-token-9f-verification-secret-2026';
    const strongPw = 'H@rdened-Sec#9284!Prod';

    // 10a. Production mode without token configured -> 503 IAM_BOOTSTRAP_TOKEN_NOT_CONFIGURED
    const prodNoTokenDb = new OperationalDatabase({ dbPath: ':memory:' });
    const prodNoTokenAudit = new AuditLogService(prodNoTokenDb);
    const prodNoTokenEnv: NodeJS.ProcessEnv = { NODE_ENV: 'production' };
    const prodNoTokenIam = new IamService({
      db: prodNoTokenDb,
      auditLog: prodNoTokenAudit,
      env: prodNoTokenEnv,
    });
    const prodNoTokenGuards = createRbacGuards(prodNoTokenIam, prodNoTokenAudit);
    const prodApp = express();
    prodApp.use(express.json());
    prodApp.use('/api/auth', createAuthRouter({ iamService: prodNoTokenIam, guards: prodNoTokenGuards, env: prodNoTokenEnv }));
    const prodServer = http.createServer(prodApp);
    await new Promise<void>((resolve) => prodServer.listen(0, '127.0.0.1', () => resolve()));
    const prodAddr = prodServer.address();
    assert(prodAddr && typeof prodAddr === 'object');
    try {
      const r = await fetch(`http://127.0.0.1:${prodAddr.port}/api/auth/bootstrap`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'prod.admin', password: strongPw }),
      });
      assert.equal(r.status, 503);
      const err = (await r.json()) as { code: string };
      assert.equal(err.code, 'IAM_BOOTSTRAP_TOKEN_REQUIRED');
    } finally {
      await new Promise<void>((resolve) => prodServer.close(() => resolve()));
      prodNoTokenDb.close();
    }

    // 10b. Production mode with token configured
    const { dir, dbPath } = createTempDbPath('prod-hardening');
    const prodWithToken = await createHttpHarness({
      dbPath,
      env: {
        NODE_ENV: 'production',
        SOVAEYE_BOOTSTRAP_TOKEN: prodToken,
      },
    });
    try {
      // URL query credentials rejected
      const urlCreds = await fetch(
        `${prodWithToken.baseUrl}/api/auth/bootstrap?password=leaked&bootstrapToken=leaked`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'prod.admin', password: strongPw }),
        }
      );
      assert.equal(urlCreds.status, 400);
      assert.equal(((await urlCreds.json()) as { code: string }).code, 'IAM_CREDENTIALS_IN_URL_PROHIBITED');

      // Foreign Origin rejected
      const badOrigin = await fetch(`${prodWithToken.baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://evil.attacker.example',
        },
        body: JSON.stringify({
          username: 'prod.admin',
          password: strongPw,
          bootstrapToken: prodToken,
        }),
      });
      assert.equal(badOrigin.status, 403);
      assert.equal(((await badOrigin.json()) as { code: string }).code, 'IAM_ORIGIN_DENIED');

      // Privilege / role escalation rejected
      const roleTamper = await fetch(`${prodWithToken.baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'prod.admin',
          password: strongPw,
          bootstrapToken: prodToken,
          role: 'auditor',
        }),
      });
      assert.equal(roleTamper.status, 400);
      assert.equal(((await roleTamper.json()) as { code: string }).code, 'IAM_BOOTSTRAP_ROLE_IMMUTABLE');

      // Invalid bootstrap token rejected
      const wrongToken = await fetch(`${prodWithToken.baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'prod.admin',
          password: strongPw,
          bootstrapToken: 'wrong-secret-token-value-12345',
        }),
      });
      assert.equal(wrongToken.status, 403);
      assert.equal(((await wrongToken.json()) as { code: string }).code, 'IAM_BOOTSTRAP_TOKEN_INVALID');

      // Valid bootstrap token succeeds
      const ok = await fetch(`${prodWithToken.baseUrl}/api/auth/bootstrap`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'prod.owner',
          password: strongPw,
          confirmPassword: strongPw,
          bootstrapToken: prodToken,
        }),
      });
      assert.equal(ok.status, 201);

      // Confirm zero credential leakage in audit logs
      const logs = JSON.stringify(
        prodWithToken.runtime.db.getConnection().prepare('SELECT * FROM audit_events').all()
      );
      assert.equal(logs.includes(prodToken), false);
      assert.equal(logs.includes('wrong-secret-token-value-12345'), false);
      assert.equal(logs.includes(strongPw), false);
    } finally {
      await prodWithToken.close();
      cleanupTempDir(dir);
    }

    // 10c. Rate limiting on bootstrap endpoint -> 429 after 12 attempts
    const rateHarness = await createHttpHarness();
    try {
      let saw429 = false;
      for (let i = 0; i < 15; i += 1) {
        const res = await fetch(`${rateHarness.baseUrl}/api/auth/bootstrap`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: 'root',
            password: strongPw,
          }),
        });
        if (res.status === 429) {
          const body = (await res.json()) as { code: string };
          assert.equal(body.code, 'IAM_RATE_LIMITED');
          saw429 = true;
          break;
        }
      }
      assert.equal(saw429, true, 'Expected HTTP 429 IAM_RATE_LIMITED after excessive bootstrap attempts');
    } finally {
      await rateHarness.close();
    }
  });

  it('11. Local CLI bootstrap works with custom username and optional displayName, locking system_setup_state as cli', async () => {
    const { dir, dbPath } = createTempDbPath('cli');
    const cliPw = 'Cli-B00tstrap!Strong#9001';
    try {
      const stdout = execFileSync(
        process.execPath,
        ['--import', 'tsx', 'scripts/bootstrap-super-admin.ts'],
        {
          cwd: process.cwd(),
          env: {
            ...process.env,
            SOVAEYE_DB_PATH: dbPath,
            SOVAEYE_BOOTSTRAP_USERNAME: 'cli.secops',
            SOVAEYE_BOOTSTRAP_PASSWORD: cliPw,
          },
          encoding: 'utf8',
          timeout: 30000,
        }
      );
      assert.match(stdout, /cli\.secops/);
      assert.equal(stdout.includes(cliPw), false);

      const boot = await createHttpHarness({ dbPath });
      try {
        const statusResp = await fetch(`${boot.baseUrl}/api/auth/status`);
        const status = (await statusResp.json()) as {
          setupCompleted: boolean;
          requiresFirstRunSetup: boolean;
        };
        assert.equal(status.setupCompleted, true);
        assert.equal(status.requiresFirstRunSetup, false);

        const setupRow = boot.runtime.db
          .getConnection()
          .prepare('SELECT initialization_method, setup_completed FROM system_setup_state WHERE id = 1')
          .get() as { initialization_method: string; setup_completed: number };
        assert.equal(setupRow.setup_completed, 1);
        assert.equal(setupRow.initialization_method, 'cli');

        const loginResp = await fetch(`${boot.baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'cli.secops', password: cliPw }),
        });
        assert.equal(loginResp.status, 200);
      } finally {
        await boot.close();
      }
    } finally {
      cleanupTempDir(dir);
    }
  });
});
