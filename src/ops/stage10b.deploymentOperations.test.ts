/**
 * Stage 10B — Cross-Platform Deployment & Production Operations Hardening Test Suite
 * (Candidate v1.0.1 Fixes: OPS-10B-01 & OPS-10B-02).
 *
 * Strictly local, offline, and deterministic (ephemeral temp directories & loopback HTTP).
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
  validateRuntimeConfig,
} from './index';
import {
  createAuthRouter,
  createRbacGuards,
  isSecureRequest,
  parseTrustProxySetting,
} from '../iam/index';

const TEST_MASTER_KEY_HEX = crypto.randomBytes(32).toString('hex');
const TEST_BOOTSTRAP_TOKEN = 'stage10b-bootstrap-token-secure-2026';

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

test('OPS-10B-01: X-Forwarded-Proto is ignored when SOVAEYE_TRUST_PROXY is disabled and honored when enabled', async () => {
  const spoofedReq = {
    secure: false,
    headers: { 'x-forwarded-proto': 'https' },
  } as unknown as express.Request;

  // Direct unit checks for isHttpsRequest
  assert.equal(isHttpsRequest(spoofedReq, {}), false);
  assert.equal(isHttpsRequest(spoofedReq, { SOVAEYE_TRUST_PROXY: 'false' }), false);
  assert.equal(isHttpsRequest(spoofedReq, { SOVAEYE_TRUST_PROXY: '0' }), false);
  assert.equal(isHttpsRequest(spoofedReq, { SOVAEYE_TRUST_PROXY: 'loopback' }), true);
  assert.equal(isHttpsRequest(spoofedReq, { SOVAEYE_TRUST_PROXY: '1' }), true);

  // Direct unit checks for isSecureRequest (cookie Secure attribute)
  assert.equal(isSecureRequest(spoofedReq, { NODE_ENV: 'development' }), false);
  assert.equal(
    isSecureRequest(spoofedReq, { NODE_ENV: 'development', SOVAEYE_TRUST_PROXY: 'false' }),
    false
  );
  assert.equal(
    isSecureRequest(spoofedReq, { NODE_ENV: 'development', SOVAEYE_TRUST_PROXY: 'loopback' }),
    true
  );
  // Production always enforces Secure session cookies even on internal loopback hop
  assert.equal(
    isSecureRequest(
      { secure: false, headers: {} } as unknown as express.Request,
      { NODE_ENV: 'production', SOVAEYE_TRUST_PROXY: 'false' }
    ),
    true
  );

  // Live HTTP middleware test: Direct-host mode (SOVAEYE_TRUST_PROXY=false) MUST NOT emit HSTS on spoofed X-Forwarded-Proto
  const directApp = express();
  directApp.set('trust proxy', parseTrustProxySetting({ SOVAEYE_TRUST_PROXY: 'false' }));
  directApp.use((req, res, next) => {
    applySecurityResponseHeaders(req, res, {
      isProduction: true,
      env: { NODE_ENV: 'production', SOVAEYE_TRUST_PROXY: 'false' },
    });
    next();
  });
  directApp.get('/api/ping', (_req, res) => res.json({ ok: true }));

  // Live HTTP middleware test: Trusted-proxy mode (SOVAEYE_TRUST_PROXY=loopback) MUST emit HSTS on X-Forwarded-Proto: https
  const proxiedApp = express();
  proxiedApp.set('trust proxy', parseTrustProxySetting({ SOVAEYE_TRUST_PROXY: 'loopback' }));
  proxiedApp.use((req, res, next) => {
    applySecurityResponseHeaders(req, res, {
      isProduction: true,
      env: { NODE_ENV: 'production', SOVAEYE_TRUST_PROXY: 'loopback' },
    });
    next();
  });
  proxiedApp.get('/api/ping', (_req, res) => res.json({ ok: true }));

  const directSrv = await startTestApp(directApp);
  const proxiedSrv = await startTestApp(proxiedApp);
  try {
    const directResp = await fetch(`${directSrv.baseUrl}/api/ping`, {
      headers: { 'X-Forwarded-Proto': 'https' },
    });
    assert.equal(directResp.status, 200);
    assert.equal(
      directResp.headers.get('strict-transport-security'),
      null,
      'Spoofed X-Forwarded-Proto must NOT trigger HSTS when SOVAEYE_TRUST_PROXY=false'
    );

    const proxiedResp = await fetch(`${proxiedSrv.baseUrl}/api/ping`, {
      headers: { 'X-Forwarded-Proto': 'https' },
    });
    assert.equal(proxiedResp.status, 200);
    assert.equal(
      proxiedResp.headers.get('strict-transport-security'),
      'max-age=31536000; includeSubDomains'
    );
  } finally {
    await directSrv.close();
    await proxiedSrv.close();
  }
});

test('OPS-10B-02: SOVAEYE_BOOTSTRAP_TOKEN is required for fresh/unbootstrapped production DBs and safely removable post-setup', async () => {
  const dir = makeTempDir('sovaeye-ops10b02-');
  const dbPath = path.join(dir, 'prod.sqlite');
  const backupDir = path.join(dir, 'backups');

  try {
    // 1. Standalone validateRuntimeConfig remains fail-closed in production without token
    const standalone = validateRuntimeConfig({
      NODE_ENV: 'production',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
    });
    assert.equal(standalone.valid, false);
    assert.ok(standalone.errors.includes(PRODUCTION_BOOTSTRAP_AUTH_ERROR));

    // 2. Fresh production runtime without SOVAEYE_BOOTSTRAP_TOKEN fails closed BEFORE creating DB file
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
    assert.equal(fs.existsSync(dbPath), false, 'Failed production boot must not leave behind an empty DB');

    // 3. Existing UNBOOTSTRAPPED SQLite DB file in production without token STILL fails closed
    const emptyDb = new OperationalDatabase({ dbPath });
    emptyDb.close();
    assert.equal(fs.existsSync(dbPath), true);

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

    // 4. Production startup WITH SOVAEYE_BOOTSTRAP_TOKEN succeeds and allows first-run Super Admin bootstrap
    const prodEnvWithToken = {
      NODE_ENV: 'production',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
      SOVAEYE_PROVIDER_SECRET_KEY: TEST_MASTER_KEY_HEX,
      SOVAEYE_BOOTSTRAP_TOKEN: TEST_BOOTSTRAP_TOKEN,
      APP_URL: 'https://sovaeye.pilot.example.com',
      SOVAEYE_TRUST_PROXY: 'loopback',
    };

    const rt1 = createOperationalRuntime(prodEnvWithToken, {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
      enablePerformanceMonitors: false,
    });

    let backupFileName = '';
    try {
      const guards1 = createRbacGuards(rt1.iamService, rt1.auditLog, prodEnvWithToken);
      const app1 = express();
      app1.use(express.json());
      app1.use('/api/auth', createAuthRouter({ iamService: rt1.iamService, guards: guards1, env: prodEnvWithToken }));
      const srv1 = await startTestApp(app1);
      try {
        const bootResp = await fetch(`${srv1.baseUrl}/api/auth/bootstrap`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: 'prod.superadmin',
            displayName: 'Production Super Admin',
            password: 'Strong!ProdAdmin#Password2026$',
            confirmPassword: 'Strong!ProdAdmin#Password2026$',
            bootstrapToken: TEST_BOOTSTRAP_TOKEN,
          }),
        });
        assert.equal(bootResp.status, 201);

        // Installation validation now flags CFG_BOOTSTRAP_TOKEN_LINGERING in production
        const cfgReportWithToken = rt1.installationConfig.getConfigurationValidation();
        assert.ok(
          cfgReportWithToken.issues.some((i) => i.code === 'CFG_BOOTSTRAP_TOKEN_LINGERING'),
          'Expected CFG_BOOTSTRAP_TOKEN_LINGERING warning while token remains in production env post-setup'
        );

        // Take a verified backup of the bootstrapped DB
        const bkp = await createDatabaseBackup(rt1.db, backupDir, 'ops10b02');
        backupFileName = path.basename(bkp.backupPath);
      } finally {
        await srv1.close();
      }
    } finally {
      await rt1.shutdown('ops10b02-restart');
    }

    // 5. Restart the SAME initialized DB in NODE_ENV=production with SOVAEYE_BOOTSTRAP_TOKEN REMOVED
    const prodEnvWithoutToken = {
      NODE_ENV: 'production',
      SOVAEYE_DB_PATH: dbPath,
      SOVAEYE_BACKUP_DIR: backupDir,
      SOVAEYE_PROVIDER_SECRET_KEY: TEST_MASTER_KEY_HEX,
      APP_URL: 'https://sovaeye.pilot.example.com',
      SOVAEYE_TRUST_PROXY: 'loopback',
    };

    const rt2 = createOperationalRuntime(prodEnvWithoutToken, {
      enableBackupScheduler: false,
      enableComplianceScheduler: false,
      enableObservabilityLoop: false,
      enablePerformanceMonitors: false,
    });
    try {
      assert.equal(rt2.iamService.getBootstrapStatus().requiresBootstrap, false);
      assert.equal(rt2.iamService.getBootstrapStatus().setupCompleted, true);
      const guards2 = createRbacGuards(rt2.iamService, rt2.auditLog, prodEnvWithoutToken);
      const app2 = express();
      app2.use(express.json());
      app2.use('/api/auth', createAuthRouter({ iamService: rt2.iamService, guards: guards2, env: prodEnvWithoutToken }));
      const srv2 = await startTestApp(app2);
      try {
        // Re-bootstrap attempt MUST remain permanently locked (409)
        const reBootResp = await fetch(`${srv2.baseUrl}/api/auth/bootstrap`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: 'attacker.admin',
            displayName: 'Attacker',
            password: 'Strong!Attacker#Password2026$',
            confirmPassword: 'Strong!Attacker#Password2026$',
          }),
        });
        assert.equal(reBootResp.status, 409);

        // Existing Super Admin login succeeds normally
        const loginResp = await fetch(`${srv2.baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: 'prod.superadmin',
            password: 'Strong!ProdAdmin#Password2026$',
          }),
        });
        assert.equal(loginResp.status, 200);

        // Installation validation no longer reports CFG_BOOTSTRAP_TOKEN_LINGERING
        const cfgReportNoToken = rt2.installationConfig.getConfigurationValidation();
        assert.equal(
          cfgReportNoToken.issues.some((i) => i.code === 'CFG_BOOTSTRAP_TOKEN_LINGERING'),
          false
        );

        // 6. Backup restore preserves permanent lock without SOVAEYE_BOOTSTRAP_TOKEN
        const restoreRes = await rt2.backupRestoreCoordinator.executeRestore({
          fileName: backupFileName,
          confirmPhrase: 'CONFIRM_RESTORE',
          actorId: 'prod.superadmin',
          correlationId: 'stage10b-restore-1',
        });
        assert.equal(restoreRes.restored, true);
        assert.equal(rt2.iamService.getBootstrapStatus().requiresBootstrap, false);
        assert.equal(rt2.iamService.getBootstrapStatus().setupCompleted, true);

        const postRestoreReBoot = await fetch(`${srv2.baseUrl}/api/auth/bootstrap`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: 'attacker2',
            displayName: 'Attacker 2',
            password: 'Strong!Attacker#Password2026$',
            confirmPassword: 'Strong!Attacker#Password2026$',
          }),
        });
        assert.equal(postRestoreReBoot.status, 409);
      } finally {
        await srv2.close();
      }
    } finally {
      await rt2.shutdown('ops10b02-wipe-check');
    }

    // 7. Wiping the SQLite database while token is removed causes next production boot to fail closed again
    for (const suffix of ['', '-wal', '-shm']) {
      const target = `${dbPath}${suffix}`;
      if (fs.existsSync(target)) fs.unlinkSync(target);
    }
    assert.throws(
      () =>
        createOperationalRuntime(prodEnvWithoutToken, {
          enableBackupScheduler: false,
          enableComplianceScheduler: false,
          enableObservabilityLoop: false,
          enablePerformanceMonitors: false,
        }),
      /SOVAEYE_BOOTSTRAP_TOKEN/
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
