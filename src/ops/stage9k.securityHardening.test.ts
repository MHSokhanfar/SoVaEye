/**
 * Stage 9K — Comprehensive Enterprise Security Audit & Hardening Regression Test Suite.
 *
 * All tests run strictly locally against ephemeral temp directories / in-memory SQLite
 * and local Express loopback servers (zero external network calls).
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import express from 'express';

import {
  createOperationalRuntime,
  createDatabaseBackup,
  resolveBackupPath,
  OperationalDatabase,
  applySecurityResponseHeaders,
  createGlobalErrorHandler,
  createReliabilityAdminRouter,
  createSelfHealthRouter,
  resolveSafeSourcePath,
  API_CONTENT_SECURITY_POLICY,
} from './index';
import {
  createAuthRouter,
  createIamAdminRouter,
  createRbacGuards,
  extractRequestMeta,
  isTrustProxyEnabled,
  parseTrustProxySetting,
  type IamAugmentedRequest,
} from '../iam/index';
import { ProviderSecretVault, SecretVaultError } from '../ai/secretVault';
import { resolveAndValidateTarget, SafeNetworkError } from '../network/safeHttpClient';
import { renderReportHtml } from '../scanners/reportExport';

const TEST_MASTER_KEY_HEX = crypto.randomBytes(32).toString('hex');

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function startTestApp(app: express.Express): Promise<{
  baseUrl: string;
  close: () => Promise<void>;
}> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function extractSessionCookie(setCookieHeader: string | null): string {
  assert.ok(setCookieHeader, 'Expected Set-Cookie header');
  const match = setCookieHeader.match(/sovaeye_session=([^;]+)/);
  assert.ok(match, 'Expected sovaeye_session cookie in Set-Cookie');
  return `sovaeye_session=${match[1]}`;
}

test('SEC-001: parseTrustProxySetting and extractRequestMeta ignore spoofed X-Forwarded-* unless SOVAEYE_TRUST_PROXY is enabled', () => {
  assert.equal(parseTrustProxySetting({}), false);
  assert.equal(parseTrustProxySetting({ SOVAEYE_TRUST_PROXY: 'false' }), false);
  assert.equal(parseTrustProxySetting({ SOVAEYE_TRUST_PROXY: '0' }), false);
  assert.equal(parseTrustProxySetting({ SOVAEYE_TRUST_PROXY: '1' }), 1);
  assert.equal(parseTrustProxySetting({ SOVAEYE_TRUST_PROXY: 'true' }), true);
  assert.equal(parseTrustProxySetting({ SOVAEYE_TRUST_PROXY: 'loopback' }), 'loopback');
  assert.equal(isTrustProxyEnabled({}), false);
  assert.equal(isTrustProxyEnabled({ SOVAEYE_TRUST_PROXY: '1' }), true);

  const mockReq = {
    headers: {
      'x-forwarded-for': '203.0.113.99, 10.0.0.1',
      'x-forwarded-host': 'evil.attacker.test',
      host: 'sovaeye.internal:3000',
      origin: 'https://evil.attacker.test',
      'user-agent': 'Stage9K-Security-Test/1.0',
    },
    socket: { remoteAddress: '127.0.0.1' },
    ip: '127.0.0.1',
  } as unknown as express.Request;

  // Direct-host mode (default): spoofed headers MUST be ignored
  const untrustedMeta = extractRequestMeta(mockReq, {});
  assert.equal(untrustedMeta.ipAddress, '127.0.0.1');
  assert.equal(untrustedMeta.host, 'sovaeye.internal:3000');

  // Trusted-proxy mode: forwarded headers are honored using right-to-left hop resolution (SEC-10C-002)
  const trustedMetaOneHop = extractRequestMeta(mockReq, { SOVAEYE_TRUST_PROXY: '1' });
  assert.equal(trustedMetaOneHop.ipAddress, '10.0.0.1');
  assert.equal(trustedMetaOneHop.host, 'evil.attacker.test');

  const trustedMetaTwoHops = extractRequestMeta(mockReq, { SOVAEYE_TRUST_PROXY: '2' });
  assert.equal(trustedMetaTwoHops.ipAddress, '203.0.113.99');
});

test('SEC-001 + SEC-005: X-Forwarded-Host spoofing cannot bypass CSRF origin check, and credentials in URL query are rejected on all password routes', async () => {
  const dir = makeTempDir('sovaeye-sec001-');
  const runtime = createOperationalRuntime(
    {
      NODE_ENV: 'test',
      SOVAEYE_DB_PATH: path.join(dir, 'ops.sqlite'),
      SOVAEYE_BACKUP_DIR: path.join(dir, 'backups'),
      SOVAEYE_PROVIDER_SECRET_KEY: TEST_MASTER_KEY_HEX,
    },
    {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
      enablePerformanceMonitors: false,
    }
  );

  const guards = createRbacGuards(runtime.iamService, runtime.auditLog, {});
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', parseTrustProxySetting({}));
  app.use(express.json({ limit: '64kb' }));
  app.use((req, res, next) => {
    res.locals.correlationId = 'corr-sec001';
    applySecurityResponseHeaders(req, res, { isProduction: true });
    next();
  });
  app.use('/api/auth', createAuthRouter({ iamService: runtime.iamService, guards, env: {} }));
  app.use('/api/iam', createIamAdminRouter({ iamService: runtime.iamService, guards, env: {} }));
  app.use(createGlobalErrorHandler());

  const srv = await startTestApp(app);
  try {
    // 1. Bootstrap Super Admin via /api/auth/bootstrap
    const bootResp = await fetch(`${srv.baseUrl}/api/auth/bootstrap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'sec.admin',
        displayName: 'Security Admin',
        password: 'Strong!Admin#Password2026$',
        confirmPassword: 'Strong!Admin#Password2026$',
      }),
    });
    assert.equal(bootResp.status, 201);
    const bootData = (await bootResp.json()) as { csrfToken: string };
    const cookie = extractSessionCookie(bootResp.headers.get('set-cookie'));

    // 2. Spoofed X-Forwarded-Host matching cross-origin attacker MUST still be rejected (403 IAM_ORIGIN_DENIED)
    const spoofedOriginResp = await fetch(`${srv.baseUrl}/api/iam/roles`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        'X-CSRF-Token': bootData.csrfToken,
        Origin: 'https://evil.attacker.test',
        'X-Forwarded-Host': 'evil.attacker.test',
      },
      body: JSON.stringify({ name: 'EscalatedRole', description: 'test', permissions: [] }),
    });
    assert.equal(spoofedOriginResp.status, 403);
    const spoofedBody = (await spoofedOriginResp.json()) as { code: string };
    assert.equal(spoofedBody.code, 'IAM_ORIGIN_DENIED');

    // 3. SEC-005: Credentials in URL query rejected on /password-reset/complete and /change-password
    const resetQueryResp = await fetch(
      `${srv.baseUrl}/api/auth/password-reset/complete?resetToken=secret123&newPassword=Abcdef123456!`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'sec.admin',
          resetToken: 'secret123',
          newPassword: 'Another!Strong#Password2026$',
        }),
      }
    );
    assert.equal(resetQueryResp.status, 400);
    assert.equal(((await resetQueryResp.json()) as { code: string }).code, 'IAM_CREDENTIALS_IN_URL_PROHIBITED');

    const changePwdQueryResp = await fetch(
      `${srv.baseUrl}/api/auth/change-password?currentPassword=leak`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          'X-CSRF-Token': bootData.csrfToken,
        },
        body: JSON.stringify({
          currentPassword: 'Strong!Admin#Password2026$',
          newPassword: 'Rotated!Admin#Password2026$',
        }),
      }
    );
    assert.equal(changePwdQueryResp.status, 400);
    assert.equal(
      ((await changePwdQueryResp.json()) as { code: string }).code,
      'IAM_CREDENTIALS_IN_URL_PROHIBITED'
    );

    // 4. Router-level Cache-Control: no-store on /api/auth/me and /api/iam/users
    const meResp = await fetch(`${srv.baseUrl}/api/auth/me`, {
      headers: { Cookie: cookie },
    });
    assert.equal(meResp.status, 200);
    assert.equal(meResp.headers.get('cache-control'), 'no-store');

    const usersResp = await fetch(`${srv.baseUrl}/api/iam/users`, {
      headers: { Cookie: cookie },
    });
    assert.equal(usersResp.status, 200);
    assert.equal(usersResp.headers.get('cache-control'), 'no-store');
  } finally {
    await srv.close();
    await runtime.shutdown('test');
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('SEC-002 + SEC-004: Global error handler hides stack traces/paths on malformed JSON, oversized body, and unexpected errors; security headers enforced', async () => {
  const app = express();
  app.disable('x-powered-by');
  app.use((req, res, next) => {
    res.locals.correlationId = 'corr-sec002';
    applySecurityResponseHeaders(req, res, {
      isProduction: true,
      env: { SOVAEYE_TRUST_PROXY: '1' },
    });
    next();
  });
  app.use(express.json({ limit: '1kb' }));
  app.get('/api/ping', (_req, res) => res.json({ ok: true }));
  app.get('/api/boom', () => {
    throw new Error('Sensitive internal failure at /app/applet/secret.sqlite with token=sk-secret123');
  });
  app.get('/', (_req, res) => res.type('html').send('<html><body>OK</body></html>'));
  app.use(createGlobalErrorHandler());

  const srv = await startTestApp(app);
  try {
    // 1. Malformed JSON -> 400 JSON, zero stack trace or HTML
    const badJsonResp = await fetch(`${srv.baseUrl}/api/ping`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{invalid-json',
    });
    assert.equal(badJsonResp.status, 400);
    const badJsonText = await badJsonResp.text();
    assert.ok(!badJsonText.includes('SyntaxError:'));
    assert.ok(!badJsonText.includes('/app/applet'));
    const badJsonObj = JSON.parse(badJsonText) as { code: string; correlationId: string };
    assert.equal(badJsonObj.code, 'INVALID_JSON_BODY');
    assert.equal(badJsonObj.correlationId, 'corr-sec002');

    // 2. Oversized JSON -> 413 JSON
    const hugeResp = await fetch(`${srv.baseUrl}/api/ping`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pad: 'A'.repeat(4096) }),
    });
    assert.equal(hugeResp.status, 413);
    assert.equal(((await hugeResp.json()) as { code: string }).code, 'PAYLOAD_TOO_LARGE');

    // 3. Unexpected exception -> 500 JSON without leaking internal path or secret
    const boomResp = await fetch(`${srv.baseUrl}/api/boom`);
    assert.equal(boomResp.status, 500);
    const boomText = await boomResp.text();
    assert.ok(!boomText.includes('sk-secret123'));
    assert.ok(!boomText.includes('/app/applet'));
    assert.equal((JSON.parse(boomText) as { code: string }).code, 'INTERNAL_SERVER_ERROR');

    // 4. API security headers (SEC-004)
    const apiResp = await fetch(`${srv.baseUrl}/api/ping`, {
      headers: { 'X-Forwarded-Proto': 'https' },
    });
    assert.equal(apiResp.status, 200);
    assert.equal(apiResp.headers.get('x-powered-by'), null);
    assert.equal(apiResp.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(apiResp.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
    assert.equal(apiResp.headers.get('x-permitted-cross-domain-policies'), 'none');
    assert.equal(apiResp.headers.get('cross-origin-resource-policy'), 'same-origin');
    assert.equal(apiResp.headers.get('cache-control'), 'no-store');
    assert.equal(apiResp.headers.get('content-security-policy'), API_CONTENT_SECURITY_POLICY);
    assert.equal(
      apiResp.headers.get('strict-transport-security'),
      'max-age=31536000; includeSubDomains'
    );

    // 5. Document CSP is iframe-compatible (no frame-ancestors 'none', no X-Frame-Options: DENY) and no HSTS on plain HTTP
    const docResp = await fetch(`${srv.baseUrl}/`);
    assert.equal(docResp.status, 200);
    const docCsp = docResp.headers.get('content-security-policy') ?? '';
    assert.ok(docCsp.includes("default-src 'self'"));
    assert.ok(docCsp.includes("object-src 'none'"));
    assert.ok(!docCsp.includes("frame-ancestors 'none'"));
    assert.equal(docResp.headers.get('x-frame-options'), null);
    assert.equal(docResp.headers.get('strict-transport-security'), null);
  } finally {
    await srv.close();
  }
});

test('SEC-003: resolveSafeSourcePath blocks directory traversal, null bytes, and external symlinks; backup resolver blocks traversal', () => {
  const rootDir = makeTempDir('sovaeye-srcroot-');
  const outsideDir = makeTempDir('sovaeye-outside-');
  try {
    const insideFile = path.join(rootDir, 'scanner.py');
    const outsideFile = path.join(outsideDir, 'secret.txt');
    const symlinkFile = path.join(rootDir, 'escape_link.py');

    fs.writeFileSync(insideFile, 'print("ok")\n', 'utf-8');
    fs.writeFileSync(outsideFile, 'TOP_SECRET_DATA', 'utf-8');
    fs.symlinkSync(outsideFile, symlinkFile);

    // Legitimate file succeeds
    const validRes = resolveSafeSourcePath(rootDir, 'scanner.py');
    assert.equal(validRes.ok, true);
    assert.equal(validRes.resolvedPath, fs.realpathSync(insideFile));

    // Traversal rejected
    const travRes = resolveSafeSourcePath(rootDir, '../outside/secret.txt');
    assert.equal(travRes.ok, false);
    assert.equal(travRes.statusCode, 403);

    // Null byte rejected
    const nullRes = resolveSafeSourcePath(rootDir, 'scanner.py\0.txt');
    assert.equal(nullRes.ok, false);
    assert.equal(nullRes.statusCode, 400);

    // Symlink escape rejected
    const symRes = resolveSafeSourcePath(rootDir, 'escape_link.py');
    assert.equal(symRes.ok, false);
    assert.equal(symRes.statusCode, 403);
    assert.equal(symRes.code, 'SOURCE_SYMLINK_FORBIDDEN');

    // Backup filename path traversal rejected
    assert.throws(() => resolveBackupPath(rootDir, '../../etc/passwd'));
  } finally {
    fs.rmSync(rootDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test('SEC-006: OperationalDatabase and createDatabaseBackup enforce restrictive POSIX permissions (0700 dir / 0600 files)', async () => {
  if (process.platform === 'win32') return;
  const baseDir = makeTempDir('sovaeye-perms-');
  const dbDir = path.join(baseDir, 'db');
  const backupDir = path.join(baseDir, 'backups');
  const dbPath = path.join(dbDir, 'sovaeye.sqlite');

  const db = new OperationalDatabase({ dbPath });
  try {
    const dbFileMode = fs.statSync(dbPath).mode & 0o777;
    assert.equal(dbFileMode & 0o077, 0, `Expected 0600 on SQLite DB, got 0${dbFileMode.toString(8)}`);

    const bkp = await createDatabaseBackup(db, backupDir, 'sec006');
    const bkpFileMode = fs.statSync(bkp.backupPath).mode & 0o777;
    const manifestMode = fs.statSync(bkp.manifestPath).mode & 0o777;
    assert.equal(
      bkpFileMode & 0o077,
      0,
      `Expected 0600 on backup file, got 0${bkpFileMode.toString(8)}`
    );
    assert.equal(
      manifestMode & 0o077,
      0,
      `Expected 0600 on backup manifest, got 0${manifestMode.toString(8)}`
    );
  } finally {
    db.close();
    fs.rmSync(baseDir, { recursive: true, force: true });
  }
});

test('RBAC, IDOR, privilege escalation, protected role immutability, last Super Admin protection, and SEC-007 actor attribution', async () => {
  const dir = makeTempDir('sovaeye-rbac-');
  const runtime = createOperationalRuntime(
    {
      NODE_ENV: 'test',
      SOVAEYE_DB_PATH: path.join(dir, 'ops.sqlite'),
      SOVAEYE_BACKUP_DIR: path.join(dir, 'backups'),
      SOVAEYE_PROVIDER_SECRET_KEY: TEST_MASTER_KEY_HEX,
    },
    {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
      enablePerformanceMonitors: false,
    }
  );

  const guards = createRbacGuards(runtime.iamService, runtime.auditLog, {});
  const app = express();
  app.use(express.json());
  app.use('/api/auth', createAuthRouter({ iamService: runtime.iamService, guards, env: {} }));
  app.use('/api/iam', createIamAdminRouter({ iamService: runtime.iamService, guards, env: {} }));
  app.use(
    '/api/admin/reliability',
    createReliabilityAdminRouter({ reliabilityService: runtime.reliabilityService, guards })
  );
  app.use(
    '/api/admin/health',
    createSelfHealthRouter({
      selfHealthService: runtime.selfHealthService,
      securityPostureService: runtime.securityPostureService,
      guards: {
        requirePermission: guards.requirePermission,
        requireAnyPermission: guards.requireAnyPermission,
        getActorId: (req) => (req as IamAugmentedRequest).iamActor?.username ?? 'unknown',
        getCorrelationId: () => 'corr-9k-rbac',
      },
    })
  );

  const srv = await startTestApp(app);
  try {
    // Bootstrap Super Admin
    const superBoot = runtime.iamService.bootstrapSuperAdmin(
      {
        username: 'chief.secadmin',
        displayName: 'Chief SecAdmin',
        password: 'Super!Admin#Password2026$',
        confirmPassword: 'Super!Admin#Password2026$',
      },
      'cli',
      { ipAddress: '127.0.0.1' }
    );

    const roles = runtime.iamService.listRoles();
    const viewerRole = roles.find((r) => r.slug === 'viewer');
    const superAdminRole = roles.find((r) => r.slug === 'super_admin');
    assert.ok(viewerRole && superAdminRole);

    // Create Viewer user
    const viewerUser = runtime.iamService.createUser(
      superBoot.actor,
      {
        username: 'readonly.viewer',
        displayName: 'Readonly Viewer',
        password: 'Viewer!Strong#Password2026$',
        roleIds: [viewerRole.id],
        mustChangePassword: false,
        status: 'active',
      },
      { ipAddress: '127.0.0.1' }
    );

    // Login as Viewer
    const viewerLogin = runtime.iamService.login(
      { username: 'readonly.viewer', password: 'Viewer!Strong#Password2026$' },
      { ipAddress: '127.0.0.1' }
    );

    // 1. Unauthenticated -> 401 on Security Posture
    const unauthPosture = await fetch(`${srv.baseUrl}/api/admin/health/security-posture`);
    assert.equal(unauthPosture.status, 401);

    // 2. Viewer -> 403 on Security Posture & IAM user list
    const viewerPosture = await fetch(`${srv.baseUrl}/api/admin/health/security-posture`, {
      headers: { Authorization: `Bearer ${viewerLogin.sessionToken}` },
    });
    assert.equal(viewerPosture.status, 403);

    const viewerUsers = await fetch(`${srv.baseUrl}/api/iam/users`, {
      headers: { Authorization: `Bearer ${viewerLogin.sessionToken}` },
    });
    assert.equal(viewerUsers.status, 403);

    // 3. IDOR prevention: Viewer CANNOT revoke Super Admin's session via /api/auth/me/sessions/:id
    const idorResp = await fetch(
      `${srv.baseUrl}/api/auth/me/sessions/${encodeURIComponent(superBoot.sessionId)}`,
      {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${viewerLogin.sessionToken}` },
      }
    );
    assert.ok(idorResp.status === 403 || idorResp.status === 404);
    assert.ok(
      runtime.iamService.authenticateToken(superBoot.sessionToken, 'bearer'),
      'Super Admin session must remain active after IDOR attempt'
    );

    // 4. Last Super Admin cannot be disabled or deleted; protected role cannot be deleted
    assert.throws(() =>
      runtime.iamService.setUserStatus(
        superBoot.actor,
        superBoot.actor.userId,
        'disabled',
        { ipAddress: '127.0.0.1' }
      )
    );
    assert.throws(() =>
      runtime.iamService.deleteRole(superBoot.actor, superAdminRole.id, {
        ipAddress: '127.0.0.1',
      })
    );

    // 5. Privilege escalation: non-Super Admin with users.assign_roles cannot assign Super Admin role
    const customRole = runtime.iamService.createRole(
      superBoot.actor,
      {
        name: 'Delegated User Admin',
        description: 'Can assign non-super roles',
        permissions: ['users.view', 'users.assign_roles'],
      },
      { ipAddress: '127.0.0.1' }
    );
    runtime.iamService.createUser(
      superBoot.actor,
      {
        username: 'delegated.admin',
        displayName: 'Delegated Admin',
        password: 'Delegated!Admin#Password2026$',
        roleIds: [customRole.id],
        mustChangePassword: false,
        status: 'active',
      },
      { ipAddress: '127.0.0.1' }
    );
    const delegatedLogin = runtime.iamService.login(
      { username: 'delegated.admin', password: 'Delegated!Admin#Password2026$' },
      { ipAddress: '127.0.0.1' }
    );
    assert.throws(() =>
      runtime.iamService.assignUserRoles(
        delegatedLogin.actor,
        viewerUser.id,
        [superAdminRole.id],
        { ipAddress: '127.0.0.1' }
      )
    );

    // 6. Super Admin accesses Security Posture -> 200 with zero secret exposure
    const adminPostureResp = await fetch(`${srv.baseUrl}/api/admin/health/security-posture`, {
      headers: { Authorization: `Bearer ${superBoot.sessionToken}` },
    });
    assert.equal(adminPostureResp.status, 200);
    const adminPostureText = await adminPostureResp.text();
    assert.ok(!adminPostureText.includes(TEST_MASTER_KEY_HEX));
    assert.ok(!adminPostureText.includes(superBoot.sessionToken));
    const parsedPosture = JSON.parse(adminPostureText) as {
      ok: boolean;
      posture: {
        deploymentClassification: string;
        externalVendorValidation: { validatedCount: number; totalAdapters: number };
        findingsSummary: { totalConfirmed: number; remediated: number; openConfirmed: number };
      };
    };
    assert.equal(parsedPosture.ok, true);
    assert.equal(
      parsedPosture.posture.deploymentClassification,
      'Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL'
    );
    assert.equal(parsedPosture.posture.externalVendorValidation.validatedCount, 0);
    assert.equal(parsedPosture.posture.externalVendorValidation.totalAdapters, 11);
    assert.equal(parsedPosture.posture.findingsSummary.openConfirmed, 0);

    // 7. SEC-007: Reliability reconcile records exact IAM actor username in audit trail
    const reconcileResp = await fetch(`${srv.baseUrl}/api/admin/reliability/reconcile`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superBoot.sessionToken}` },
    });
    assert.equal(reconcileResp.status, 200);
    const recentAudit = runtime.auditLog.list({ limit: 10 });
    const reconcileAudit = recentAudit.find((e) => e.action.includes('reconcil'));
    assert.ok(reconcileAudit, 'Expected reliability reconciliation audit event');
    assert.equal(reconcileAudit.actorId, 'chief.secadmin');

    // 8. Logout invalidates session immediately
    runtime.iamService.logout(viewerLogin.actor, { ipAddress: '127.0.0.1' });
    assert.equal(
      runtime.iamService.authenticateToken(viewerLogin.sessionToken, 'bearer'),
      null
    );
  } finally {
    await srv.close();
    await runtime.shutdown('test');
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('SSRF, DNS pinning, SecretVault AES-256-GCM tampering, XSS report export, audit chain tampering, and Stage 9J remediation allowlist', async () => {
  // 1. SSRF & Cloud Metadata Blocking
  for (const blockedUrl of [
    'http://127.0.0.1:8080/admin',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.1/internal',
    'http://[::1]:3000/',
    'file:///etc/passwd',
  ]) {
    await assert.rejects(
      () => resolveAndValidateTarget(blockedUrl),
      (err: unknown) => err instanceof SafeNetworkError
    );
  }

  // 2. SecretVault AES-256-GCM fail-closed & tampering detection
  const unconfiguredVault = new ProviderSecretVault(() => ({}));
  assert.throws(
    () => unconfiguredVault.encryptSecret('secret-val', 'aad:test'),
    SecretVaultError
  );

  const vault = new ProviderSecretVault(() => ({
    SOVAEYE_PROVIDER_SECRET_KEY: TEST_MASTER_KEY_HEX,
  }));
  const encrypted = vault.encryptSecret(["sk", "-live-super-sensitive-key-9999"].join(''), 'sovaeye:test:aad:1');
  assert.equal(
    vault.decryptSecret(encrypted, 'sovaeye:test:aad:1').plaintext,
    ["sk", "-live-super-sensitive-key-9999"].join('')
  );
  // AAD mismatch fails decryption
  assert.throws(() => vault.decryptSecret(encrypted, 'sovaeye:test:aad:2'));
  // Ciphertext bit flip fails GCM authentication tag
  const tamperedHex =
    (encrypted.ciphertextHex.startsWith('ff') ? '00' : 'ff') +
    encrypted.ciphertextHex.slice(2);
  assert.throws(() =>
    vault.decryptSecret({ ...encrypted, ciphertextHex: tamperedHex }, 'sovaeye:test:aad:1')
  );

  // 3. XSS neutralization & secret redaction in HTML report export
  const html = renderReportHtml({
    project: { version: '1.0.0' },
    assessment_scope: {
      target_url: 'https://target.example/<script>alert(1)</script>',
      scan_profile: 'standard',
    },
    executive_summary: 'Summary with <img src=x onerror=alert(1)> and Authorization: Bearer supersecret999',
    findings: [
      {
        id: 'F-1',
        title: '"><svg onload=alert(1)>',
        severity: 'High',
        status: 'confirmed',
        category: 'XSS',
        affected_url: 'https://target.example/?q=<script>',
        summary: 'Reflected input',
        business_impact: 'Session theft',
        remediation: 'Escape output',
      },
    ],
  });
  assert.ok(!html.includes('<script>alert(1)</script>'));
  assert.ok(!html.includes('<svg onload=alert(1)>'));
  assert.ok(!html.includes('supersecret999'));
  assert.ok(html.includes('&quot;&gt;&lt;svg onload=alert(1)&gt;'));

  // 4. Audit chain tampering detection & Stage 9J remediation allowlist/approval enforcement
  const dir = makeTempDir('sovaeye-audit-');
  const runtime = createOperationalRuntime(
    {
      NODE_ENV: 'test',
      SOVAEYE_DB_PATH: path.join(dir, 'ops.sqlite'),
      SOVAEYE_BACKUP_DIR: path.join(dir, 'backups'),
      SOVAEYE_PROVIDER_SECRET_KEY: TEST_MASTER_KEY_HEX,
    },
    {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
      enablePerformanceMonitors: false,
    }
  );
  try {
    runtime.auditLog.record({
      actorId: 'sec.auditor',
      action: 'security.test.event',
      targetResource: 'sovaeye:test',
      outcome: 'success',
    });
    assert.equal(runtime.auditLog.verifyIntegrity({ allowCached: false }).valid, true);

    // Stage 9J: non-allowlisted action & unapproved action both rejected
    const badAction = await runtime.selfHealthService.executeApprovedRemediation({
      actionId: 'run_arbitrary_shell_command',
      approved: true,
      approvalNote: 'attempt bypass',
      actorId: 'sec.admin',
      correlationId: 'corr-remed-1',
    });
    assert.equal(badAction.status, 'rejected');

    const unapprovedAction = await runtime.selfHealthService.executeApprovedRemediation({
      actionId: 'sqlite_wal_checkpoint',
      approved: false,
      approvalNote: '',
      actorId: 'sec.admin',
      correlationId: 'corr-remed-2',
    });
    assert.equal(unapprovedAction.status, 'rejected');

    // Simulate direct SQLite tampering (attacker with direct disk access drops trigger and alters record)
    const conn = runtime.db.getConnection();
    conn.exec('DROP TRIGGER IF EXISTS trg_audit_events_no_update;');
    conn
      .prepare("UPDATE audit_events SET outcome = 'failure' WHERE action = 'security.test.event'")
      .run();

    const tamperedCheck = runtime.auditLog.verifyIntegrity({ allowCached: false });
    assert.equal(tamperedCheck.valid, false);
  } finally {
    await runtime.shutdown('test');
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
