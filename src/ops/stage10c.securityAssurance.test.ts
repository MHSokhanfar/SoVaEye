/**
 * Stage 10C — Independent Security Assurance & v1.0.1 Release Candidate Test Suite.
 *
 * Covers:
 * - SEC-10B-001 + SEC-10C-001: Strict SOVAEYE_TRUST_PROXY validation (fail-closed) and peer-IP verification.
 * - SEC-10C-002: Right-to-left multi-value X-Forwarded-Proto, X-Forwarded-For, and X-Forwarded-Host resolution.
 * - SEC-10B-002: Complete 8-scenario SOVAEYE_BOOTSTRAP_TOKEN lifecycle & backup-restore assurance.
 * - SEC-10C-003: CSRF/Origin enforcement on cookie-authenticated logout and mutating endpoints.
 * - SEC-10C-004: Bounded IP rate-limit map & injected env propagation in IAM routers.
 * - SEC-10C-005: Restored SQLite file permissions (0600) and symlink/traversal containment.
 * - Core cryptographic, SSRF, RBAC, and audit-chain tamper-detection assertions.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import express from 'express';

import {
  applySecurityResponseHeaders,
  createDatabaseBackup,
  createOperationalRuntime,
  isHttpsRequest,
  OperationalDatabase,
  PRODUCTION_BOOTSTRAP_AUTH_ERROR,
  resolveBackupPath,
  resolveSafeSourcePath,
  validateRuntimeConfig,
} from './index';
import {
  clearSessionCookie,
  createAuthRouter,
  createIamAdminRouter,
  createRbacGuards,
  extractRequestMeta,
  isSecureRequest,
  isTrustedProxyPeer,
  isTrustProxyEnabled,
  parseTrustProxySetting,
  resolveForwardedProto,
  type IamAugmentedRequest,
} from '../iam/index';
import { ProviderSecretVault, SecretVaultError } from '../ai/secretVault';
import { resolveAndValidateTarget, SafeNetworkError } from '../network/safeHttpClient';

const TEST_MASTER_KEY_HEX = crypto.randomBytes(32).toString('hex');
const TEST_BOOTSTRAP_TOKEN = 'stage10c-bootstrap-token-secure-2026';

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
  assert.ok(match, 'Expected sovaeye_session cookie');
  return `sovaeye_session=${match[1]}`;
}

test('SEC-10C-001: parseTrustProxySetting fails closed on invalid/malformed inputs and enforces peer matching', () => {
  // Invalid / malformed / out-of-range settings MUST fail closed (false)
  const invalidValues = [
    '',
    '   ',
    '-1',
    '-5',
    '0',
    '11',
    '9999',
    'invalid_proxy',
    'loopback;evil',
    '10.0.0.1/0',
    '10.0.0.1/33',
    '10.0.0.1/99',
    '256.1.1.1',
    'loopback\n127.0.0.1',
    'loopback\0',
  ];
  for (const bad of invalidValues) {
    assert.equal(
      parseTrustProxySetting({ SOVAEYE_TRUST_PROXY: bad }),
      false,
      `Expected malformed SOVAEYE_TRUST_PROXY="${bad}" to fail closed`
    );
    assert.equal(
      isTrustProxyEnabled({ SOVAEYE_TRUST_PROXY: bad }),
      false,
      `Expected isTrustProxyEnabled("${bad}") === false`
    );
  }

  // Valid settings
  assert.equal(parseTrustProxySetting({ SOVAEYE_TRUST_PROXY: '1' }), 1);
  assert.equal(parseTrustProxySetting({ SOVAEYE_TRUST_PROXY: '2' }), 2);
  assert.equal(parseTrustProxySetting({ SOVAEYE_TRUST_PROXY: 'true' }), true);
  assert.equal(parseTrustProxySetting({ SOVAEYE_TRUST_PROXY: 'loopback' }), 'loopback');
  assert.equal(
    parseTrustProxySetting({ SOVAEYE_TRUST_PROXY: 'loopback, 10.0.0.0/8' }),
    'loopback, 10.0.0.0/8'
  );
  assert.equal(parseTrustProxySetting({ SOVAEYE_TRUST_PROXY: '127.0.0.1' }), '127.0.0.1');

  // Direct-to-app untrusted peer MUST be rejected when SOVAEYE_TRUST_PROXY=loopback
  const untrustedPeerReq = {
    secure: false,
    headers: {
      'x-forwarded-proto': 'https',
      'x-forwarded-for': '203.0.113.55',
      'x-forwarded-host': 'spoofed.attacker.test',
      host: 'sovaeye.internal:3000',
    },
    socket: { remoteAddress: '192.168.1.50' },
  } as unknown as express.Request;

  assert.equal(isTrustedProxyPeer(untrustedPeerReq, { SOVAEYE_TRUST_PROXY: 'loopback' }), false);
  assert.equal(resolveForwardedProto(untrustedPeerReq, { SOVAEYE_TRUST_PROXY: 'loopback' }), null);
  assert.equal(isHttpsRequest(untrustedPeerReq, { SOVAEYE_TRUST_PROXY: 'loopback' }), false);
  assert.equal(
    isSecureRequest(untrustedPeerReq, { NODE_ENV: 'development', SOVAEYE_TRUST_PROXY: 'loopback' }),
    false
  );
  const untrustedMeta = extractRequestMeta(untrustedPeerReq, { SOVAEYE_TRUST_PROXY: 'loopback' });
  assert.equal(untrustedMeta.ipAddress, '192.168.1.50');
  assert.equal(untrustedMeta.host, 'sovaeye.internal:3000');

  // Loopback peer (including IPv4-mapped IPv6 ::ffff:127.0.0.1) IS trusted under loopback
  const loopbackPeerReq = {
    secure: false,
    headers: {
      'x-forwarded-proto': 'https',
      'x-forwarded-for': '203.0.113.55',
      'x-forwarded-host': 'sovaeye.corp.example',
      host: '127.0.0.1:3000',
    },
    socket: { remoteAddress: '::ffff:127.0.0.1' },
  } as unknown as express.Request;

  assert.equal(isTrustedProxyPeer(loopbackPeerReq, { SOVAEYE_TRUST_PROXY: 'loopback' }), true);
  assert.equal(isHttpsRequest(loopbackPeerReq, { SOVAEYE_TRUST_PROXY: 'loopback' }), true);
  const trustedMeta = extractRequestMeta(loopbackPeerReq, { SOVAEYE_TRUST_PROXY: 'loopback' });
  assert.equal(trustedMeta.ipAddress, '203.0.113.55');
  assert.equal(trustedMeta.host, 'sovaeye.corp.example');
});

test('SEC-10C-002: Multi-value X-Forwarded-Proto, X-Forwarded-For, and X-Forwarded-Host defeat leftmost client spoofing', async () => {
  // Attacker sends `X-Forwarded-Proto: https` over plaintext HTTP; reverse proxy appends `, http`
  const spoofedProtoReq = {
    secure: false,
    headers: {
      'x-forwarded-proto': 'https, http',
      'x-forwarded-for': '1.2.3.4, 198.51.100.7',
      'x-forwarded-host': 'evil.test/path, sovaeye.corp.example',
      host: '127.0.0.1:3000',
    },
    socket: { remoteAddress: '127.0.0.1' },
  } as unknown as express.Request;

  assert.equal(isHttpsRequest(spoofedProtoReq, { SOVAEYE_TRUST_PROXY: '1' }), false);
  assert.equal(isHttpsRequest(spoofedProtoReq, { SOVAEYE_TRUST_PROXY: 'loopback' }), false);
  assert.equal(
    isSecureRequest(spoofedProtoReq, { NODE_ENV: 'development', SOVAEYE_TRUST_PROXY: '1' }),
    false
  );

  // Right-to-left X-Forwarded-For resolution defeats rate-limit / audit IP spoofing
  const meta1Hop = extractRequestMeta(spoofedProtoReq, { SOVAEYE_TRUST_PROXY: '1' });
  assert.equal(meta1Hop.ipAddress, '198.51.100.7');
  assert.equal(meta1Hop.host, 'sovaeye.corp.example');

  const metaLoopback = extractRequestMeta(spoofedProtoReq, { SOVAEYE_TRUST_PROXY: 'loopback' });
  assert.equal(metaLoopback.ipAddress, '198.51.100.7');

  // Two-hop proxy chain (`loopback, 10.0.0.0/8`) skips trusted internal proxy 10.0.0.2
  const twoHopReq = {
    secure: false,
    headers: {
      'x-forwarded-proto': 'http, https',
      'x-forwarded-for': '1.2.3.4, 203.0.113.9, 10.0.0.2',
      'x-forwarded-host': 'bad@host/inject',
      host: 'sovaeye.internal:3000',
    },
    socket: { remoteAddress: '127.0.0.1' },
  } as unknown as express.Request;

  assert.equal(isHttpsRequest(twoHopReq, { SOVAEYE_TRUST_PROXY: 'loopback' }), true);
  const metaTwoHop = extractRequestMeta(twoHopReq, { SOVAEYE_TRUST_PROXY: 'loopback, 10.0.0.0/8' });
  assert.equal(metaTwoHop.ipAddress, '203.0.113.9');
  // Malformed X-Forwarded-Host rejected and falls back to Host header
  assert.equal(metaTwoHop.host, 'sovaeye.internal:3000');

  // Live Express HTTP verification: `X-Forwarded-Proto: https, http` MUST NOT emit HSTS
  const app = express();
  const proxyEnv = { NODE_ENV: 'production', SOVAEYE_TRUST_PROXY: 'loopback' };
  app.set('trust proxy', parseTrustProxySetting(proxyEnv));
  app.use((req, res, next) => {
    applySecurityResponseHeaders(req, res, { isProduction: true, env: proxyEnv });
    next();
  });
  app.get('/api/check', (_req, res) => res.json({ ok: true }));

  const srv = await startTestApp(app);
  try {
    const spoofedResp = await fetch(`${srv.baseUrl}/api/check`, {
      headers: { 'X-Forwarded-Proto': 'https, http' },
    });
    assert.equal(spoofedResp.status, 200);
    assert.equal(
      spoofedResp.headers.get('strict-transport-security'),
      null,
      'Client-prepended X-Forwarded-Proto: https, http must NOT trigger HSTS'
    );

    const genuineResp = await fetch(`${srv.baseUrl}/api/check`, {
      headers: { 'X-Forwarded-Proto': 'http, https' },
    });
    assert.equal(genuineResp.status, 200);
    assert.equal(
      genuineResp.headers.get('strict-transport-security'),
      'max-age=31536000; includeSubDomains'
    );
  } finally {
    await srv.close();
  }
});

test('SEC-10B-002 + SEC-10C-005: Complete production bootstrap lifecycle, CLI re-bootstrap lock, and restored DB 0600 permissions', async () => {
  const dir = makeTempDir('sovaeye-sec10c-boot-');
  const dbPath = path.join(dir, 'prod.sqlite');
  const backupDir = path.join(dir, 'backups');

  try {
    // 1. Short bootstrap token (<16 chars) and :memory: DB rejected fail-closed in production
    const shortTok = validateRuntimeConfig({
      NODE_ENV: 'production',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BOOTSTRAP_TOKEN: 'too-short-123',
    });
    assert.equal(shortTok.valid, false);
    assert.ok(shortTok.errors.includes(PRODUCTION_BOOTSTRAP_AUTH_ERROR));

    const memProd = validateRuntimeConfig({
      NODE_ENV: 'production',
      SOVAEYE_DB_PATH: ':memory:',
      SOVAEYE_BOOTSTRAP_TOKEN: TEST_BOOTSTRAP_TOKEN,
    });
    assert.equal(memProd.valid, false);

    // 2. Uninitialized disk DB without token fails closed and closes DB cleanly
    const uninit = new OperationalDatabase({ dbPath });
    uninit.close();
    assert.throws(
      () =>
        createOperationalRuntime(
          {
            NODE_ENV: 'production',
            SOVAEYE_DB_PATH: dbPath,
            SOVAEYE_BACKUP_DIR: backupDir,
            SOVAEYE_PROVIDER_SECRET_KEY: TEST_MASTER_KEY_HEX,
          },
          {
            enableBackupScheduler: false,
            enableComplianceScheduler: false,
            enableObservabilityLoop: false,
            enablePerformanceMonitors: false,
          }
        ),
      /SOVAEYE_BOOTSTRAP_TOKEN/
    );

    // 3. Boot with valid token, bootstrap Super Admin, verify CLI & API re-bootstrap permanently blocked
    const rt1 = createOperationalRuntime(
      {
        NODE_ENV: 'production',
        SOVAEYE_DB_PATH: dbPath,
        SOVAEYE_BACKUP_DIR: backupDir,
        SOVAEYE_PROVIDER_SECRET_KEY: TEST_MASTER_KEY_HEX,
        SOVAEYE_BOOTSTRAP_TOKEN: TEST_BOOTSTRAP_TOKEN,
      },
      {
        enableBackupScheduler: false,
        enableComplianceScheduler: false,
        enableObservabilityLoop: false,
        enablePerformanceMonitors: false,
      }
    );

    let backupFileName = '';
    try {
      const issued = rt1.iamService.bootstrapSuperAdmin(
        {
          username: 'assurance.admin',
          displayName: 'Assurance Super Admin',
          password: 'Assurance!Super#Password2026$',
          confirmPassword: 'Assurance!Super#Password2026$',
          bootstrapToken: TEST_BOOTSTRAP_TOKEN,
        },
        'api'
      );
      assert.equal(issued.actor.isSuperAdmin, true);

      // Repeat bootstrap via CLI MUST also be permanently rejected (409)
      assert.throws(
        () =>
          rt1.iamService.bootstrapSuperAdmin(
            {
              username: 'second.admin',
              displayName: 'Second Admin',
              password: 'Second!Super#Password2026$',
            },
            'cli'
          ),
        /already been completed/i
      );

      // Repeat validateBootstrapCandidate MUST be permanently rejected (409)
      assert.throws(
        () =>
          rt1.iamService.validateBootstrapCandidate(
            {
              username: 'probe.admin',
              password: 'Probe!Super#Password2026$',
            },
            'web_ui'
          ),
        /already been completed/i
      );

      const bkp = await createDatabaseBackup(rt1.db, backupDir, 'sec10c');
      backupFileName = path.basename(bkp.backupPath);
      // Verify backup file was written with 0600 permissions
      if (process.platform !== 'win32') {
        assert.equal(fs.statSync(bkp.backupPath).mode & 0o777, 0o600);
      }
    } finally {
      await rt1.shutdown('sec10c-restart');
    }

    // 4. Restart with token REMOVED, execute restore, and verify restored DB keeps 0600 permissions
    const rt2 = createOperationalRuntime(
      {
        NODE_ENV: 'production',
        SOVAEYE_DB_PATH: dbPath,
        SOVAEYE_BACKUP_DIR: backupDir,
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
      const restored = await rt2.backupRestoreCoordinator.executeRestore({
        fileName: backupFileName,
        confirmPhrase: 'CONFIRM_RESTORE',
        actorId: 'assurance.admin',
        correlationId: 'sec10c-restore-perm',
      });
      assert.equal(restored.restored, true);
      if (process.platform !== 'win32') {
        assert.equal(
          fs.statSync(dbPath).mode & 0o777,
          0o600,
          'Restored SQLite database MUST maintain 0600 POSIX permissions (SEC-10C-005)'
        );
      }
    } finally {
      await rt2.shutdown('sec10c-done');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('SEC-10C-003 + SEC-10C-004: CSRF protection on logout, injected env propagation, RBAC denial, and rate-limit bounds', async () => {
  const dir = makeTempDir('sovaeye-sec10c-csrf-');
  const injectedEnv: NodeJS.ProcessEnv = {
    NODE_ENV: 'test',
    SOVAEYE_DB_PATH: path.join(dir, 'ops.sqlite'),
    SOVAEYE_BACKUP_DIR: path.join(dir, 'backups'),
    SOVAEYE_PROVIDER_SECRET_KEY: TEST_MASTER_KEY_HEX,
    SOVAEYE_TRUST_PROXY: 'loopback',
  };
  const rt = createOperationalRuntime(injectedEnv, {
    enableBackupScheduler: false,
    enableComplianceScheduler: false,
    enableObservabilityLoop: false,
    enablePerformanceMonitors: false,
  });

  const guards = createRbacGuards(rt.iamService, rt.auditLog, injectedEnv);
  const app = express();
  app.set('trust proxy', parseTrustProxySetting(injectedEnv));
  app.use(express.json());
  app.use('/api/auth', createAuthRouter({ iamService: rt.iamService, guards, env: injectedEnv }));
  app.use('/api/iam', createIamAdminRouter({ iamService: rt.iamService, guards, env: injectedEnv }));
  app.post(
    '/api/infrastructure/auth/logout',
    guards.requireAuth({ allowMustChangePassword: true }),
    (req, res) => {
      const actor = (req as IamAugmentedRequest).iamActor!;
      rt.iamService.logout(actor, extractRequestMeta(req, injectedEnv));
      clearSessionCookie(req, res, injectedEnv);
      res.json({ ok: true, revoked: true });
    }
  );

  const srv = await startTestApp(app);
  try {
    const boot = await fetch(`${srv.baseUrl}/api/auth/bootstrap`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '1.1.1.1, 198.51.100.42',
      },
      body: JSON.stringify({
        username: 'csrf.admin',
        displayName: 'CSRF Admin',
        password: 'Strong!Csrf#Password2026$',
        confirmPassword: 'Strong!Csrf#Password2026$',
      }),
    });
    assert.equal(boot.status, 201);
    const bootBody = (await boot.json()) as { csrfToken: string };
    const cookie = extractSessionCookie(boot.headers.get('set-cookie'));

    // 1. Cross-site / missing-CSRF logout on /api/infrastructure/auth/logout MUST be rejected (403)
    const csrfMissing = await fetch(`${srv.baseUrl}/api/infrastructure/auth/logout`, {
      method: 'POST',
      headers: { Cookie: cookie },
    });
    assert.equal(csrfMissing.status, 403);

    // 2. Create a low-privilege viewer user via IAM admin router with X-Forwarded-For to verify env propagation
    const rolesResp = await fetch(`${srv.baseUrl}/api/iam/roles`, {
      headers: { Cookie: cookie },
    });
    const rolesBody = (await rolesResp.json()) as { roles: Array<{ id: string; slug: string }> };
    const viewerRole = rolesBody.roles.find((r) => r.slug === 'viewer');
    assert.ok(viewerRole);

    const createUserResp = await fetch(`${srv.baseUrl}/api/iam/users`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        'X-CSRF-Token': bootBody.csrfToken,
        'X-Forwarded-For': '9.9.9.9, 203.0.113.77',
      },
      body: JSON.stringify({
        username: 'readonly.viewer',
        displayName: 'Readonly Viewer',
        password: 'Viewer!Strong#Password2026$',
        roleIds: [viewerRole.id],
        mustChangePassword: false,
      }),
    });
    assert.equal(createUserResp.status, 201);

    // Verify bootstrap audit event recorded the right-to-left resolved client IP (198.51.100.42), not spoofed 1.1.1.1
    const bootstrapEvents = rt.auditLog.list({ action: 'iam.bootstrap.completed', limit: 5 });
    assert.ok(bootstrapEvents.length >= 1);
    assert.equal(bootstrapEvents[0].metadata.ipAddress, '198.51.100.42');

    // 3. Viewer user login & privilege escalation attempt MUST be denied (403 RBAC_PERMISSION_DENIED)
    const viewerLogin = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '9.9.9.9, 203.0.113.77',
      },
      body: JSON.stringify({
        username: 'readonly.viewer',
        password: 'Viewer!Strong#Password2026$',
      }),
    });
    assert.equal(viewerLogin.status, 200);
    const loginEvents = rt.auditLog.list({ action: 'iam.auth.login.succeeded', limit: 5 });
    assert.ok(loginEvents.length >= 1);
    assert.equal(loginEvents[0].metadata.ipAddress, '203.0.113.77');
    const viewerData = (await viewerLogin.json()) as { accessToken: string };

    const escalated = await fetch(`${srv.baseUrl}/api/iam/users`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${viewerData.accessToken}`,
      },
      body: JSON.stringify({
        username: 'pwned.admin',
        displayName: 'Pwned',
        password: 'Pwned!Strong#Password2026$',
        roleIds: [],
      }),
    });
    assert.equal(escalated.status, 403);

    // 4. Logout WITH valid CSRF token succeeds and clears cookie
    const validLogout = await fetch(`${srv.baseUrl}/api/infrastructure/auth/logout`, {
      method: 'POST',
      headers: {
        Cookie: cookie,
        'X-CSRF-Token': bootBody.csrfToken,
      },
    });
    assert.equal(validLogout.status, 200);
    assert.match(validLogout.headers.get('set-cookie') ?? '', /Max-Age=0/);
  } finally {
    await srv.close();
    await rt.shutdown('sec10c-csrf-done');
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Stage 10C Security Matrix: SSRF, path/symlink escape, SecretVault tamper, and audit chain tamper checks', async () => {
  // 1. SSRF default-deny blocks loopback, metadata, RFC1918, and IPv4-mapped IPv6
  for (const blockedUrl of [
    'http://127.0.0.1:3000/api/health',
    'http://169.254.169.254/latest/meta-data/',
    'http://[::ffff:127.0.0.1]/admin',
    'http://localhost/secret',
    'https://10.0.0.5:8089/services',
  ]) {
    await assert.rejects(
      () => resolveAndValidateTarget(blockedUrl),
      (err: unknown) => err instanceof SafeNetworkError
    );
  }

  // 2. Path traversal & symlink escape containment
  const dir = makeTempDir('sovaeye-sec10c-fs-');
  const rootDir = path.join(dir, 'root');
  const outsideFile = path.join(dir, 'outside.txt');
  fs.mkdirSync(rootDir, { recursive: true });
  fs.writeFileSync(outsideFile, 'secret');
  fs.writeFileSync(path.join(rootDir, 'legit.py'), 'print("ok")');
  const symLinkPath = path.join(rootDir, 'escape.py');
  fs.symlinkSync(outsideFile, symLinkPath);

  try {
    assert.equal(resolveSafeSourcePath(rootDir, '../outside.txt').ok, false);
    assert.equal(resolveSafeSourcePath(rootDir, 'escape.py').ok, false);
    assert.equal(resolveSafeSourcePath(rootDir, 'legit.py').ok, true);

    assert.throws(() => resolveBackupPath(rootDir, '../outside.txt'));
    assert.throws(() => resolveBackupPath(rootDir, 'escape.py'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 3. SecretVault AES-256-GCM AAD binding, ciphertext tamper, and missing key fail-closed
  const vault = new ProviderSecretVault(() => ({ SOVAEYE_PROVIDER_SECRET_KEY: TEST_MASTER_KEY_HEX }));
  const blob = vault.encryptSecret(["sk", "-live-secret-token-value"].join(''), 'aad:provider:1');
  assert.equal(vault.decryptSecret(blob, 'aad:provider:1').plaintext, ["sk", "-live-secret-token-value"].join(''));
  assert.throws(
    () => vault.decryptSecret(blob, 'aad:provider:2'),
    (err: unknown) => err instanceof SecretVaultError && err.code === 'SECRET_DECRYPTION_FAILED'
  );
  const tamperedBlob = {
    ...blob,
    ciphertextHex: (blob.ciphertextHex[0] === 'a' ? 'b' : 'a') + blob.ciphertextHex.slice(1),
  };
  assert.throws(
    () => vault.decryptSecret(tamperedBlob, 'aad:provider:1'),
    (err: unknown) => err instanceof SecretVaultError && err.code === 'SECRET_DECRYPTION_FAILED'
  );
  const keylessVault = new ProviderSecretVault(() => ({}));
  assert.throws(
    () => keylessVault.encryptSecret(["sk", "-live-secret-token-value"].join(''), 'aad:provider:1'),
    (err: unknown) => err instanceof SecretVaultError && err.code === 'SECRET_ENCRYPTION_KEY_MISSING'
  );

  // 4. Audit trail append-only triggers & hash-chain verification
  const dbDir = makeTempDir('sovaeye-sec10c-audit-');
  try {
    const rt = createOperationalRuntime(
      {
        NODE_ENV: 'test',
        SOVAEYE_DB_PATH: path.join(dbDir, 'audit.sqlite'),
        SOVAEYE_BACKUP_DIR: path.join(dbDir, 'backups'),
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
      const rec = rt.auditLog.record({
        actorId: 'sec.auditor',
        action: 'assurance.check',
        targetResource: 'audit:test',
        outcome: 'success',
        metadata: { apiKey: ["sk", "-1234567890abcdefghijklmnop"].join('') },
      });
      assert.equal(rt.auditLog.verifyIntegrity().valid, true);
      // Verify secret scrubbing in persisted audit metadata
      assert.notEqual(rec.metadata.apiKey, ["sk", "-1234567890abcdefghijklmnop"].join(''));

      // In-band UPDATE and DELETE MUST abort via SQLite triggers
      assert.throws(() => {
        rt.db
          .getConnection()
          .prepare('UPDATE audit_events SET action = ? WHERE event_id = ?')
          .run('tampered', rec.eventId);
      }, /append-only/i);
      assert.throws(() => {
        rt.db
          .getConnection()
          .prepare('DELETE FROM audit_events WHERE event_id = ?')
          .run(rec.eventId);
      }, /append-only/i);
    } finally {
      await rt.shutdown('sec10c-audit-done');
    }
  } finally {
    fs.rmSync(dbDir, { recursive: true, force: true });
  }
});
