import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import express from 'express';
import {
  createDatabaseBackup,
  createInstallationAdminRouter,
  createOperationalRuntime,
  inspectDatabaseAndStorage,
  runConfigurationValidation,
  type OperationalRuntime,
  type StorageCheckFsAdapter,
} from './index';
import {
  createAuthRouter,
  createRbacGuards,
} from '../iam/index';
import type {
  DnsResolverAdapter,
  PinnedTransportAdapter,
} from '../network/safeHttpClient';
import type { RemoteBinaryTransportAdapter } from './remoteStorageProvider';

const VALID_VAULT_KEY_PRIMARY =
  'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
const VALID_VAULT_KEY_PREVIOUS =
  '09f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a';
const SECRET_BOOTSTRAP_TOKEN = 'Sup3rS3cretBootstrapToken#9GTestValue!';
const SECRET_GEMINI_KEY = ["AI", "zaSyFakeSecretGeminiKeyForStage9GRedactionTest1234"].join('');
const SECRET_S3_ACCESS = 'AKIAFAKEACCESSKEY9G';
const SECRET_S3_SECRET = 'FakeS3SecretAccessKeyValueForStage9GRedaction9999';
const SECRET_SLACK_URL = ["https://hooks.slack.", "com/services/T000TEST/B000TEST/VerySecretSlackToken9G"].join('');
const SECRET_SPLUNK_TOKEN = 'splunk-hec-super-secret-token-9g-test-9999';

function makeTempWorkspace(prefix: string): {
  rootDir: string;
  dbPath: string;
  backupDir: string;
} {
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), `sovaeye-stage9g-${prefix}-`));
  const dataDir = path.join(rootDir, 'data');
  const backupDir = path.join(rootDir, 'backups');
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(backupDir, { recursive: true });
  return {
    rootDir,
    dbPath: path.join(dataDir, 'sovaeye.sqlite'),
    backupDir,
  };
}

function cleanupDir(dir: string) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Ignore tmp cleanup race
  }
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

interface MockNetSpy {
  slackCalls: number;
  splunkCalls: number;
  splunkEsCalls: number;
  remoteBackupCalls: number;
  slackShouldSucceed: boolean;
  splunkShouldSucceed: boolean;
  s3ShouldSucceed: boolean;
}

interface HttpHarness {
  baseUrl: string;
  runtime: OperationalRuntime;
  spy: MockNetSpy;
  close: () => Promise<void>;
}

async function createStage9gHarness(options: {
  dbPath: string;
  backupDir: string;
  env?: Record<string, string | undefined>;
  fsAdapter?: StorageCheckFsAdapter;
  bootstrapSuperAdmin?: boolean;
}): Promise<HttpHarness> {
  const spy: MockNetSpy = {
    slackCalls: 0,
    splunkCalls: 0,
    splunkEsCalls: 0,
    remoteBackupCalls: 0,
    slackShouldSucceed: true,
    splunkShouldSucceed: true,
    s3ShouldSucceed: true,
  };

  const mockPublicDns: DnsResolverAdapter = {
    resolve4: async () => ['93.184.216.34'],
    resolve6: async () => [],
  };

  const slackTransport: PinnedTransportAdapter = {
    request: async () => {
      spy.slackCalls += 1;
      if (!spy.slackShouldSucceed) {
        return {
          statusCode: 500,
          headers: { 'content-type': 'text/plain' },
          setCookieHeaders: [],
          body: 'slack_upstream_error',
          truncated: false,
          connectedAddress: '93.184.216.34',
          tlsVerified: true,
          latencyMs: 12,
        };
      }
      return {
        statusCode: 200,
        headers: { 'content-type': 'text/plain' },
        setCookieHeaders: [],
        body: 'ok',
        truncated: false,
        connectedAddress: '93.184.216.34',
        tlsVerified: true,
        latencyMs: 9,
      };
    },
  };

  const splunkTransport: PinnedTransportAdapter = {
    request: async () => {
      spy.splunkCalls += 1;
      if (!spy.splunkShouldSucceed) {
        return {
          statusCode: 403,
          headers: { 'content-type': 'application/json' },
          setCookieHeaders: [],
          body: JSON.stringify({ text: 'Invalid token', code: 4 }),
          truncated: false,
          connectedAddress: '93.184.216.34',
          tlsVerified: true,
          latencyMs: 15,
        };
      }
      return {
        statusCode: 200,
        headers: { 'content-type': 'application/json' },
        setCookieHeaders: [],
        body: JSON.stringify({ text: 'Success', code: 0 }),
        truncated: false,
        connectedAddress: '93.184.216.34',
        tlsVerified: true,
        latencyMs: 11,
      };
    },
  };

  const splunkEsTransport: PinnedTransportAdapter = {
    request: async () => {
      spy.splunkEsCalls += 1;
      return {
        statusCode: 401,
        headers: { 'content-type': 'application/json' },
        setCookieHeaders: [],
        body: JSON.stringify({ messages: [{ type: 'ERROR', text: 'Unauthorized' }] }),
        truncated: false,
        connectedAddress: '93.184.216.34',
        tlsVerified: true,
        latencyMs: 14,
      };
    },
  };

  const remoteBackupTransport: RemoteBinaryTransportAdapter = {
    request: async () => {
      spy.remoteBackupCalls += 1;
      if (!spy.s3ShouldSucceed) {
        throw new Error('ECONNREFUSED simulated remote S3 outage');
      }
      return {
        statusCode: 200,
        headers: {},
        body: Buffer.from('<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>', 'utf8'),
        tlsVerified: true,
      };
    },
  };

  const env: Record<string, string | undefined> = {
    NODE_ENV: 'test',
    SOVAEYE_DB_PATH: options.dbPath,
    SOVAEYE_BACKUP_DIR: options.backupDir,
    SOVAEYE_SESSION_TTL_MINUTES: '60',
    SOVAEYE_PROVIDER_SECRET_KEY: VALID_VAULT_KEY_PRIMARY,
    SOVAEYE_DELIVERY_WORKER_ENABLED: 'true',
    ...(options.env ?? {}),
  };

  const runtime = createOperationalRuntime(env, {
    slackDnsResolver: mockPublicDns,
    slackTransport,
    splunkDnsResolver: mockPublicDns,
    splunkTransport,
    splunkEsDnsResolver: mockPublicDns,
    splunkEsTransport,
    remoteBackupDnsResolver: mockPublicDns,
    remoteBackupTransport,
    enableBackupScheduler: true,
    enableComplianceScheduler: true,
    enableObservabilityLoop: false,
    installationFsAdapter: options.fsAdapter,
  });

  if (options.bootstrapSuperAdmin !== false) {
    runtime.iamService.bootstrapSuperAdmin(
      {
        username: 'install.super',
        displayName: 'Install Super Admin',
        email: 'install.super@sovaeye.local',
        password: 'SuperAdmin#Stage9G!2026',
        confirmPassword: 'SuperAdmin#Stage9G!2026',
        bootstrapToken: env.SOVAEYE_BOOTSTRAP_TOKEN,
      },
      'cli'
    );
  }

  const guards = createRbacGuards(runtime.iamService, runtime.auditLog);
  const app = express();
  app.use(express.json({ limit: '1mb' }));
  app.use('/api/auth', createAuthRouter({ iamService: runtime.iamService, guards, env }));
  app.use(
    '/api/admin/installation',
    createInstallationAdminRouter({
      installationConfig: runtime.installationConfig,
      guards,
    })
  );

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  assert(addr && typeof addr === 'object');

  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    runtime,
    spy,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await runtime.shutdown('stage9g_test_cleanup');
    },
  };
}

async function loginAs(
  baseUrl: string,
  username: string,
  password: string
): Promise<{ cookie: string; csrfToken: string }> {
  const res = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  assert.equal(res.status, 200, `Login for ${username} should succeed`);
  const cookie = extractCookieHeader(res);
  assert(cookie.includes('sovaeye_session='), 'Session cookie must be issued');
  const body = (await res.json()) as { csrfToken?: string };
  assert(body.csrfToken, 'CSRF token must be returned on login');
  return { cookie, csrfToken: body.csrfToken };
}

describe('Stage 9G — Enterprise Installation, Configuration & Deployment Management', () => {
  it('1 & 17. Rejects unauthenticated requests (401) and sets Cache-Control: no-store on all endpoints', async () => {
    const ws = makeTempWorkspace('unauth');
    const h = await createStage9gHarness({ dbPath: ws.dbPath, backupDir: ws.backupDir });
    try {
      const endpoints: Array<{ method: 'GET' | 'POST'; path: string; body?: unknown }> = [
        { method: 'GET', path: '/api/admin/installation/status' },
        { method: 'GET', path: '/api/admin/installation/validation' },
        { method: 'GET', path: '/api/admin/installation/readiness' },
        { method: 'POST', path: '/api/admin/installation/validate' },
        {
          method: 'POST',
          path: '/api/admin/installation/integrations/test',
          body: { integrationType: 'slack_webhooks' },
        },
      ];

      for (const ep of endpoints) {
        const res = await fetch(`${h.baseUrl}${ep.path}`, {
          method: ep.method,
          headers: ep.body ? { 'Content-Type': 'application/json' } : undefined,
          body: ep.body ? JSON.stringify(ep.body) : undefined,
        });
        assert.equal(res.status, 401, `${ep.method} ${ep.path} must return 401 unauthenticated`);
        assert.equal(
          res.headers.get('cache-control'),
          'no-store',
          `${ep.method} ${ep.path} must set Cache-Control: no-store`
        );
      }
    } finally {
      await h.close();
      cleanupDir(ws.rootDir);
    }
  });

  it('2. Enforces RBAC (403) across read, local validation, and per-integration connectivity test permissions', async () => {
    const ws = makeTempWorkspace('rbac');
    const h = await createStage9gHarness({ dbPath: ws.dbPath, backupDir: ws.backupDir });
    try {
      const superLogin = h.runtime.iamService.login({
        username: 'install.super',
        password: 'SuperAdmin#Stage9G!2026',
      });
      const superActor = superLogin.actor;

      // Create a custom role with zero installation/settings permissions
      const noAccessRole = h.runtime.iamService.createRole(superActor, {
        name: 'Restricted Viewer',
        description: 'No installation or integration permissions',
        permissions: ['assessments.view'],
      });
      h.runtime.iamService.createUser(superActor, {
        username: 'restricted.user',
        displayName: 'Restricted User',
        email: 'restricted.user@sovaeye.local',
        password: 'Restricted#User!2026',
        roleIds: [noAccessRole.id],
        mustChangePassword: false,
      });

      // Create a read-only installation inspector role (settings.view only)
      const readonlyRole = h.runtime.iamService.createRole(superActor, {
        name: 'Install Inspector',
        description: 'Can view installation status only',
        permissions: ['settings.view'],
      });
      h.runtime.iamService.createUser(superActor, {
        username: 'install.reader',
        displayName: 'Install Reader',
        email: 'install.reader@sovaeye.local',
        password: 'InstallReader#2026!',
        roleIds: [readonlyRole.id],
        mustChangePassword: false,
      });

      const restrictedAuth = await loginAs(h.baseUrl, 'restricted.user', 'Restricted#User!2026');
      const readerAuth = await loginAs(h.baseUrl, 'install.reader', 'InstallReader#2026!');

      // Restricted user gets 403 on GET endpoints
      for (const p of ['/status', '/validation', '/readiness']) {
        const res = await fetch(`${h.baseUrl}/api/admin/installation${p}`, {
          headers: { Cookie: restrictedAuth.cookie },
        });
        assert.equal(res.status, 403, `Restricted user must get 403 on ${p}`);
      }

      // Reader gets 200 on GET endpoints with Cache-Control: no-store
      for (const p of ['/status', '/validation', '/readiness']) {
        const res = await fetch(`${h.baseUrl}/api/admin/installation${p}`, {
          headers: { Cookie: readerAuth.cookie },
        });
        assert.equal(res.status, 200, `Reader with settings.view must get 200 on ${p}`);
        assert.equal(res.headers.get('cache-control'), 'no-store');
      }

      // Reader gets 403 on POST /validate (needs settings.manage or system.operations.manage)
      const valDenied = await fetch(`${h.baseUrl}/api/admin/installation/validate`, {
        method: 'POST',
        headers: {
          Cookie: readerAuth.cookie,
          'X-CSRF-Token': readerAuth.csrfToken,
          Origin: h.baseUrl,
        },
      });
      assert.equal(valDenied.status, 403);

      // Reader gets 403 on every per-integration test type
      for (const integrationType of [
        'ai_providers',
        'slack_webhooks',
        'webhook_delivery',
        'splunk_hec',
        'splunk_es_rest',
        's3_backup_storage',
      ]) {
        const testDenied = await fetch(`${h.baseUrl}/api/admin/installation/integrations/test`, {
          method: 'POST',
          headers: {
            Cookie: readerAuth.cookie,
            'X-CSRF-Token': readerAuth.csrfToken,
            Origin: h.baseUrl,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ integrationType }),
        });
        assert.equal(
          testDenied.status,
          403,
          `Reader without manage permission must get 403 for ${integrationType}`
        );
      }

      // Confirm zero outbound calls happened on denied attempts
      assert.equal(h.spy.slackCalls, 0);
      assert.equal(h.spy.splunkCalls, 0);
      assert.equal(h.spy.splunkEsCalls, 0);
      assert.equal(h.spy.remoteBackupCalls, 0);
    } finally {
      await h.close();
      cleanupDir(ws.rootDir);
    }
  });

  it('3 & 13. Redacts all secrets across APIs and audit logs AND performs zero external calls on startup or local validation', async () => {
    const ws = makeTempWorkspace('redaction');
    const h = await createStage9gHarness({
      dbPath: ws.dbPath,
      backupDir: ws.backupDir,
      env: {
        SOVAEYE_PROVIDER_SECRET_KEY: VALID_VAULT_KEY_PRIMARY,
        SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS: VALID_VAULT_KEY_PREVIOUS,
        SOVAEYE_BOOTSTRAP_TOKEN: SECRET_BOOTSTRAP_TOKEN,
        GEMINI_API_KEY: SECRET_GEMINI_KEY,
        SOVAEYE_BACKUP_S3_ACCESS_KEY_ID: SECRET_S3_ACCESS,
        SOVAEYE_BACKUP_S3_SECRET_ACCESS_KEY: SECRET_S3_SECRET,
        SOVAEYE_SPLUNK_ALLOWED_HOSTS: 'splunk.example.com',
      },
    });
    try {
      // Configure Slack & Splunk HEC with secret tokens
      h.runtime.slackIntegrations.createIntegration(
        {
          name: 'SOC Alerts',
          channelLabel: '#secops',
          webhookUrl: SECRET_SLACK_URL,
          enabled: true,
          subscriptions: ['assessment.completed'],
          minSeverity: 'high',
        },
        'install.super'
      );
      h.runtime.splunkIntegrations.createIntegration(
        {
          name: 'Corp Splunk HEC',
          hecEndpointUrl: 'https://splunk.example.com:8088/services/collector/event',
          hecToken: SECRET_SPLUNK_TOKEN,
          enabled: true,
          subscriptions: ['assessment.completed'],
          minSeverity: 'medium',
        },
        'install.super'
      );

      const superAuth = await loginAs(h.baseUrl, 'install.super', 'SuperAdmin#Stage9G!2026');

      const [statusRes, valRes, readyRes, runValRes] = await Promise.all([
        fetch(`${h.baseUrl}/api/admin/installation/status`, {
          headers: { Cookie: superAuth.cookie },
        }),
        fetch(`${h.baseUrl}/api/admin/installation/validation`, {
          headers: { Cookie: superAuth.cookie },
        }),
        fetch(`${h.baseUrl}/api/admin/installation/readiness`, {
          headers: { Cookie: superAuth.cookie },
        }),
        fetch(`${h.baseUrl}/api/admin/installation/validate`, {
          method: 'POST',
          headers: {
            Cookie: superAuth.cookie,
            'X-CSRF-Token': superAuth.csrfToken,
            Origin: h.baseUrl,
          },
        }),
      ]);

      assert.equal(statusRes.status, 200);
      assert.equal(valRes.status, 200);
      assert.equal(readyRes.status, 200);
      assert.equal(runValRes.status, 200);

      // Zero automatic external calls executed during boot, reads, or local validation!
      assert.equal(h.spy.slackCalls, 0);
      assert.equal(h.spy.splunkCalls, 0);
      assert.equal(h.spy.splunkEsCalls, 0);
      assert.equal(h.spy.remoteBackupCalls, 0);

      const allBodies = (
        await Promise.all([
          statusRes.text(),
          valRes.text(),
          readyRes.text(),
          runValRes.text(),
        ])
      ).join('\n');

      const auditDump = JSON.stringify(h.runtime.auditLog.list({ limit: 100 }));
      const combined = `${allBodies}\n${auditDump}`;

      for (const secret of [
        VALID_VAULT_KEY_PRIMARY,
        VALID_VAULT_KEY_PREVIOUS,
        SECRET_BOOTSTRAP_TOKEN,
        SECRET_GEMINI_KEY,
        SECRET_S3_ACCESS,
        SECRET_S3_SECRET,
        SECRET_SLACK_URL,
        SECRET_SPLUNK_TOKEN,
      ]) {
        assert.equal(
          combined.includes(secret),
          false,
          `Secret material must never appear in API responses or audit logs`
        );
      }

      // SecretVault rotation state should reflect loaded previous key
      const statusJson = JSON.parse(allBodies.split('\n')[0]) as ReturnType<
        typeof h.runtime.installationConfig.getInstallationStatus
      >;
      assert.equal(statusJson.secretVault.keyRotationReadiness, 'rotation_key_loaded');
      assert.equal(statusJson.secretVault.encryptedConsumersCount, 2);
      assert.equal(statusJson.secretVault.encryptedConsumersBreakdown.slackIntegrations, 1);
      assert.equal(statusJson.secretVault.encryptedConsumersBreakdown.splunkHecIntegrations, 1);

      // Configured but untested integrations must NOT claim operational/verified; max is validated_locally
      const slackEntry = statusJson.integrations.find((i) => i.type === 'slack_webhooks');
      const splunkEntry = statusJson.integrations.find((i) => i.type === 'splunk_hec');
      assert.equal(slackEntry?.stage, 'validated_locally');
      assert.equal(splunkEntry?.stage, 'validated_locally');
    } finally {
      await h.close();
      cleanupDir(ws.rootDir);
    }
  });

  it('4. Detects missing/invalid SecretVault master key in dev, invalid key, and missing key with encrypted consumers', async () => {
    const ws = makeTempWorkspace('vault-missing');
    // First seed an encrypted Slack integration with a valid key
    const h1 = await createStage9gHarness({
      dbPath: ws.dbPath,
      backupDir: ws.backupDir,
      env: { SOVAEYE_PROVIDER_SECRET_KEY: VALID_VAULT_KEY_PRIMARY },
    });
    h1.runtime.slackIntegrations.createIntegration(
      {
        name: 'SecOps Slack',
        webhookUrl: SECRET_SLACK_URL,
        enabled: true,
        subscriptions: ['assessment.completed'],
        minSeverity: 'high',
      },
      'install.super'
    );
    await h1.close();

    // Reopen same DB WITHOUT SOVAEYE_PROVIDER_SECRET_KEY -> must block because encrypted consumers > 0!
    const h2 = await createStage9gHarness({
      dbPath: ws.dbPath,
      backupDir: ws.backupDir,
      env: { SOVAEYE_PROVIDER_SECRET_KEY: '' },
      bootstrapSuperAdmin: false,
    });
    try {
      const status = h2.runtime.installationConfig.getInstallationStatus();
      const readiness = h2.runtime.installationConfig.assessReadiness();
      assert.equal(status.secretVault.state, 'misconfigured');
      assert.equal(status.secretVault.encryptedConsumersCount, 1);
      assert.equal(readiness.classification, 'blocked');
      assert(
        readiness.blockingIssues.some(
          (i) => i.code === 'VAULT_KEY_MISSING_WITH_ENCRYPTED_CONSUMERS'
        )
      );
    } finally {
      await h2.close();
    }

    // Reopen with malformed key -> must block!
    const h3 = await createStage9gHarness({
      dbPath: ws.dbPath,
      backupDir: ws.backupDir,
      env: { SOVAEYE_PROVIDER_SECRET_KEY: 'too-short-malformed-key' },
      bootstrapSuperAdmin: false,
    });
    try {
      const status = h3.runtime.installationConfig.getInstallationStatus();
      const readiness = h3.runtime.installationConfig.assessReadiness();
      assert.equal(status.secretVault.state, 'misconfigured');
      assert.equal(status.secretVault.encryptionValidationStatus, 'invalid');
      assert.equal(readiness.classification, 'blocked');
    } finally {
      await h3.close();
      cleanupDir(ws.rootDir);
    }

    // Fresh dev workspace with 0 encrypted consumers and no key -> warning, NOT blocked
    const wsClean = makeTempWorkspace('vault-dev-unset');
    const h4 = await createStage9gHarness({
      dbPath: wsClean.dbPath,
      backupDir: wsClean.backupDir,
      env: { NODE_ENV: 'development', SOVAEYE_PROVIDER_SECRET_KEY: '' },
    });
    try {
      const status = h4.runtime.installationConfig.getInstallationStatus();
      const readiness = h4.runtime.installationConfig.assessReadiness();
      assert.equal(status.secretVault.state, 'not_configured');
      assert.equal(readiness.isInstallationReady, true);
      assert.equal(readiness.classification, 'ready_with_warnings');
    } finally {
      await h4.close();
      cleanupDir(wsClean.rootDir);
    }
  });

  it('5. Validates invalid settings, cross-setting dependencies, PEM CA bundles, and restart-required flags', () => {
    const fakeFiles: Record<string, string> = {
      [path.resolve('/tmp/bad-ca-with-key.pem')]:
        ["-----BEGIN", " PRIVATE KEY-----\nMIIEv...\n-----END PRIVATE KEY-----\n"].join(''),
      [path.resolve('/tmp/valid-ca.pem')]:
        '-----BEGIN CERTIFICATE-----\nMIIBIjAN...\n-----END CERTIFICATE-----\n',
    };

    const report = runConfigurationValidation({
      env: {
        NODE_ENV: 'production',
        PORT: '99999',
        SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS: 'maybe',
        SOVAEYE_DB_PATH: ':memory:',
        SOVAEYE_SPLUNK_CA_CERT_PATH: '/tmp/bad-ca-with-key.pem',
        SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS: 'splunk-es.internal',
        SOVAEYE_SPLUNK_ES_CA_CERT_PATH: '/tmp/valid-ca.pem',
        SOVAEYE_BACKUP_REMOTE_ENABLED: 'true',
        SOVAEYE_BACKUP_S3_ACCESS_KEY_ID: SECRET_S3_ACCESS,
        SOVAEYE_BACKUP_REMOTE_ALLOW_PRIVATE_NETWORK: 'true',
      },
      setupCompleted: true,
      encryptedConsumersCount: 0,
      dbPath: ':memory:',
      backupDir: '/tmp/backups',
      existsSync: (p) => Boolean(fakeFiles[path.resolve(p)]),
      readFileSync: (p) => fakeFiles[path.resolve(p)] ?? '',
    });

    assert.equal(report.valid, false);
    assert(report.blockingErrorsCount >= 6, `Expected >= 6 blocking errors, got ${report.blockingErrorsCount}`);

    const codes = new Set(report.issues.map((i) => i.code));
    assert(codes.has('CFG_MEMORY_DB_IN_PRODUCTION'));
    assert(codes.has('CFG_SPLUNK_ES_INTERNAL_MISSING_CIDR'));
    assert(codes.has('CFG_REMOTE_BACKUP_MISSING_REQUIRED'));
    assert(codes.has('CFG_REMOTE_PRIVATE_NET_MISSING_SCOPE'));
    assert(report.issues.some((i) => i.domain === 'splunk_hec' && i.severity === 'error'));
    assert(report.issues.some((i) => i.domain === 'external_object_storage' && i.severity === 'error'));

    // Every env-managed setting carries restartRequired: true
    assert(
      report.settings
        .filter((s) => s.source === 'environment_managed')
        .every((s) => s.restartRequired === true)
    );
    // Secret S3 key must be redacted
    const s3AccessSetting = report.settings.find(
      (s) => s.key === 'SOVAEYE_BACKUP_S3_ACCESS_KEY_ID'
    );
    assert.equal(s3AccessSetting?.safeDisplayValue, 'Configured (redacted)');
  });

  it('6, 7, 8 & 9. Detects database unavailability, integrity failure, low/critical disk space, and unwritable directories', async () => {
    const ws = makeTempWorkspace('db-storage');
    const h = await createStage9gHarness({
      dbPath: ws.dbPath,
      backupDir: ws.backupDir,
    });
    try {
      // 8a. Low disk space warning (250 MiB)
      const lowDiskFs: StorageCheckFsAdapter = {
        existsSync: (p) => fs.existsSync(p),
        statSync: (p) => fs.statSync(p),
        accessSync: (p, m) => fs.accessSync(p, m),
        statfsSync: () => ({
          bsize: 4096,
          bavail: Math.floor((250 * 1024 * 1024) / 4096),
          blocks: Math.floor((10 * 1024 * 1024 * 1024) / 4096),
        }),
      };
      const lowCheck = inspectDatabaseAndStorage({
        db: h.runtime.db,
        dbPath: ws.dbPath,
        backupDir: ws.backupDir,
        isProduction: false,
        fsAdapter: lowDiskFs,
      });
      assert.equal(lowCheck.diskSpaceState, 'requires_attention');
      assert(lowCheck.issues.some((i) => i.code === 'STORAGE_DISK_SPACE_LOW' && i.severity === 'warning'));

      // 8b. Critical disk space blocking (40 MiB)
      const critDiskFs: StorageCheckFsAdapter = {
        existsSync: (p) => fs.existsSync(p),
        statSync: (p) => fs.statSync(p),
        accessSync: (p, m) => fs.accessSync(p, m),
        statfsSync: () => ({
          bsize: 4096,
          bavail: Math.floor((40 * 1024 * 1024) / 4096),
          blocks: Math.floor((10 * 1024 * 1024 * 1024) / 4096),
        }),
      };
      const critCheck = inspectDatabaseAndStorage({
        db: h.runtime.db,
        dbPath: ws.dbPath,
        backupDir: ws.backupDir,
        isProduction: false,
        fsAdapter: critDiskFs,
      });
      assert.equal(critCheck.diskSpaceState, 'unavailable');
      assert(
        critCheck.issues.some(
          (i) => i.code === 'STORAGE_DISK_SPACE_CRITICAL' && i.severity === 'error'
        )
      );

      // 9. Unwritable backup directory -> blocking
      const unwritableBackupFs: StorageCheckFsAdapter = {
        existsSync: (p) => fs.existsSync(p),
        statSync: (p) => fs.statSync(p),
        accessSync: (p, m) => {
          if (path.resolve(p).startsWith(path.resolve(ws.backupDir))) {
            throw new Error('EACCES');
          }
          fs.accessSync(p, m);
        },
        statfsSync: () => ({
          bsize: 4096,
          bavail: Math.floor((2 * 1024 * 1024 * 1024) / 4096),
          blocks: Math.floor((10 * 1024 * 1024 * 1024) / 4096),
        }),
      };
      const dirCheck = inspectDatabaseAndStorage({
        db: h.runtime.db,
        dbPath: ws.dbPath,
        backupDir: ws.backupDir,
        isProduction: false,
        fsAdapter: unwritableBackupFs,
      });
      assert(dirCheck.state === 'unavailable' || dirCheck.state === 'misconfigured');
      assert(dirCheck.issues.some((i) => i.severity === 'error'));

      // 7. Simulated DB integrity failure
      const failingIntegrityDb = Object.create(h.runtime.db) as typeof h.runtime.db;
      failingIntegrityDb.getConnection = (() => ({
        prepare: (sql: string) => ({
          get: () =>
            sql.includes('quick_check')
              ? { quick_check: 'row 42 missing from index' }
              : { journal_mode: 'wal' },
        }),
      })) as unknown as typeof h.runtime.db.getConnection;
      const corruptCheck = inspectDatabaseAndStorage({
        db: failingIntegrityDb,
        dbPath: ws.dbPath,
        backupDir: ws.backupDir,
        isProduction: false,
      });
      assert.equal(corruptCheck.integrityOk, false);
      assert.equal(corruptCheck.state, 'unavailable');
      assert(corruptCheck.issues.some((i) => i.code === 'DB_INTEGRITY_FAILED'));

      // 6. Database unavailable (closed) -> readiness blocked
      h.runtime.db.close();
      const closedStatus = h.runtime.installationConfig.getInstallationStatus();
      const closedReadiness = h.runtime.installationConfig.assessReadiness();
      assert.equal(closedStatus.databaseAndStorage.accessible, false);
      assert.equal(closedReadiness.classification, 'blocked');
    } finally {
      await h.close();
      cleanupDir(ws.rootDir);
    }
  });

  it('10, 11, 12 & 15. Handles unconfigured integrations, mock failures, mock successes, and preserves audit hash-chain integrity', async () => {
    const ws = makeTempWorkspace('integrations-test');
    const h = await createStage9gHarness({
      dbPath: ws.dbPath,
      backupDir: ws.backupDir,
      env: {
        SOVAEYE_BACKUP_S3_ACCESS_KEY_ID: SECRET_S3_ACCESS,
        SOVAEYE_BACKUP_S3_SECRET_ACCESS_KEY: SECRET_S3_SECRET,
        SOVAEYE_SPLUNK_ALLOWED_HOSTS: 'splunk.example.com',
      },
    });
    try {
      const superAuth = await loginAs(h.baseUrl, 'install.super', 'SuperAdmin#Stage9G!2026');
      const postHeaders = {
        Cookie: superAuth.cookie,
        'X-CSRF-Token': superAuth.csrfToken,
        Origin: h.baseUrl,
        'Content-Type': 'application/json',
      };

      // 10. Unconfigured Slack returns 404 cleanly
      const notFoundRes = await fetch(`${h.baseUrl}/api/admin/installation/integrations/test`, {
        method: 'POST',
        headers: postHeaders,
        body: JSON.stringify({ integrationType: 'slack_webhooks' }),
      });
      assert.equal(notFoundRes.status, 404);

      // Seed Slack, Splunk HEC, and S3 remote storage config
      const slack = h.runtime.slackIntegrations.createIntegration(
        {
          name: 'SOC Slack',
          webhookUrl: SECRET_SLACK_URL,
          enabled: true,
          subscriptions: ['assessment.completed'],
          minSeverity: 'high',
        },
        'install.super'
      );
      const splunk = h.runtime.splunkIntegrations.createIntegration(
        {
          name: 'SOC Splunk HEC',
          hecEndpointUrl: 'https://splunk.example.com:8088/services/collector/event',
          hecToken: SECRET_SPLUNK_TOKEN,
          enabled: true,
          subscriptions: ['assessment.completed'],
          minSeverity: 'medium',
        },
        'install.super'
      );
      h.runtime.backupReplicationManager.updateRemoteStorageConfig(
        {
          enabled: true,
          endpointUrl: 'https://s3.example.com',
          region: 'us-east-1',
          bucket: 'sovaeye-dr-backups',
          prefix: 'pilot',
        },
        'install.super'
      );

      // 11. Simulate Slack failure via deterministic mock transport
      h.spy.slackShouldSucceed = false;
      const slackFailRes = await fetch(`${h.baseUrl}/api/admin/installation/integrations/test`, {
        method: 'POST',
        headers: postHeaders,
        body: JSON.stringify({ integrationType: 'slack_webhooks', targetId: slack.id }),
      });
      assert.equal(slackFailRes.status, 200);
      const slackFailJson = (await slackFailRes.json()) as {
        authenticated: boolean;
        stage: string;
        state: string;
      };
      assert.equal(slackFailJson.authenticated, false);
      assert.equal(slackFailJson.stage, 'connectivity_tested');
      assert.equal(slackFailJson.state, 'requires_attention');
      assert.equal(h.spy.slackCalls, 1);

      // 12a. Simulate Slack & Splunk HEC & S3 success via deterministic mock transports
      h.spy.slackShouldSucceed = true;
      const slackOkRes = await fetch(`${h.baseUrl}/api/admin/installation/integrations/test`, {
        method: 'POST',
        headers: postHeaders,
        body: JSON.stringify({ integrationType: 'slack_webhooks', targetId: slack.id }),
      });
      assert.equal(slackOkRes.status, 200);
      const slackOkJson = (await slackOkRes.json()) as {
        authenticated: boolean;
        stage: string;
        state: string;
      };
      assert.equal(slackOkJson.authenticated, true);
      assert.equal(slackOkJson.stage, 'operational');
      assert.equal(slackOkJson.state, 'ready');

      const splunkOkRes = await fetch(`${h.baseUrl}/api/admin/installation/integrations/test`, {
        method: 'POST',
        headers: postHeaders,
        body: JSON.stringify({ integrationType: 'splunk_hec', targetId: splunk.id }),
      });
      assert.equal(splunkOkRes.status, 200);
      const splunkOkJson = (await splunkOkRes.json()) as {
        authenticated: boolean;
        stage: string;
      };
      assert.equal(splunkOkJson.authenticated, true);
      assert.equal(splunkOkJson.stage, 'operational');

      const s3OkRes = await fetch(`${h.baseUrl}/api/admin/installation/integrations/test`, {
        method: 'POST',
        headers: postHeaders,
        body: JSON.stringify({ integrationType: 's3_backup_storage' }),
      });
      assert.equal(s3OkRes.status, 200);
      const s3OkJson = (await s3OkRes.json()) as {
        authenticated: boolean;
        stage: string;
      };
      assert.equal(s3OkJson.authenticated, true);
      assert.equal(s3OkJson.stage, 'operational');

      // Verify webhook_delivery returns local-only check without external network call
      const whRes = await fetch(`${h.baseUrl}/api/admin/installation/integrations/test`, {
        method: 'POST',
        headers: postHeaders,
        body: JSON.stringify({ integrationType: 'webhook_delivery' }),
      });
      assert.equal(whRes.status, 200);
      const whJson = (await whRes.json()) as {
        executedExternalCheck: boolean;
        stage: string;
      };
      assert.equal(whJson.executedExternalCheck, false);
      assert.equal(whJson.stage, 'validated_locally');

      // 15. Verify immutable audit chain integrity remains 100% valid
      const integrity = h.runtime.auditLog.verifyIntegrity();
      assert.equal(integrity.valid, true);
      const installEvents = h.runtime.auditLog
        .list({ limit: 50 })
        .filter((e) => e.action === 'ops.installation_integration_test_executed');
      assert(installEvents.length >= 4);
    } finally {
      await h.close();
      cleanupDir(ws.rootDir);
    }
  });

  it('14 & 16. Transitions cleanly from blocked (pre-9F) -> ready_with_warnings -> operationally_ready after Stage 9F setup and Stage 9A verified backup', async () => {
    const ws = makeTempWorkspace('readiness-lifecycle');
    const h = await createStage9gHarness({
      dbPath: ws.dbPath,
      backupDir: ws.backupDir,
      bootstrapSuperAdmin: false,
      env: {
        NODE_ENV: 'production',
        APP_URL: 'https://sovaeye.corp.example',
        SOVAEYE_TRUST_PROXY: '1',
        SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS: 'true',
        SOVAEYE_ENABLE_SOURCE_BROWSER: 'false',
        SOVAEYE_PROVIDER_SECRET_KEY: VALID_VAULT_KEY_PRIMARY,
        SOVAEYE_BOOTSTRAP_TOKEN: SECRET_BOOTSTRAP_TOKEN,
      },
    });
    try {
      // Phase 1: Before Stage 9F setup -> blocked
      const beforeSetup = h.runtime.installationConfig.assessReadiness();
      assert.equal(beforeSetup.classification, 'blocked');
      assert(beforeSetup.blockingIssues.some((i) => i.code === 'INSTALL_FIRST_RUN_INCOMPLETE'));

      // Complete Stage 9F first-run setup
      h.runtime.iamService.bootstrapSuperAdmin(
        {
          username: 'pilot.admin',
          displayName: 'Pilot Super Admin',
          email: 'pilot.admin@sovaeye.local',
          password: 'PilotAdmin#Stage9G!2026',
          confirmPassword: 'PilotAdmin#Stage9G!2026',
          bootstrapToken: SECRET_BOOTSTRAP_TOKEN,
        },
        'cli'
      );

      // Phase 2: Setup done, no backup yet + bootstrap token still set -> ready_with_warnings
      const afterSetup = h.runtime.installationConfig.assessReadiness();
      assert.equal(afterSetup.isInstallationReady, true);
      assert.equal(afterSetup.classification, 'ready_with_warnings');
      assert(afterSetup.warnings.some((w) => w.code === 'OPS_NO_VERIFIED_BACKUP'));
    } finally {
      await h.close();
    }

    // Phase 3: Remove SOVAEYE_BOOTSTRAP_TOKEN after setup completion (OPS-10B-02) and create verified Stage 9A local backup -> operationally_ready!
    const hProd = await createStage9gHarness({
      dbPath: ws.dbPath,
      backupDir: ws.backupDir,
      bootstrapSuperAdmin: false,
      env: {
        NODE_ENV: 'production',
        APP_URL: 'https://sovaeye.corp.example',
        SOVAEYE_TRUST_PROXY: '1',
        SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS: 'true',
        SOVAEYE_ENABLE_SOURCE_BROWSER: 'false',
        SOVAEYE_PROVIDER_SECRET_KEY: VALID_VAULT_KEY_PRIMARY,
      },
    });
    try {
      await createDatabaseBackup(hProd.runtime.db, ws.backupDir, 'stage9g_baseline');

      const status = hProd.runtime.installationConfig.getInstallationStatus();
      const readiness = hProd.runtime.installationConfig.assessReadiness();

      assert.equal(status.productClassification, 'Pilot-Ready');
      assert.equal(status.platformCatalogDisclosure.externalVendorVerifiedCount, 0);
      assert.equal(status.platformCatalogDisclosure.totalAdaptersCount, 11);
      assert.equal(status.platformCatalogDisclosure.iamPermissionsCount, 83);
      assert.ok(status.schemaVersion !== null && status.schemaVersion >= 15);
      assert.equal(readiness.blockingIssuesCount, 0);
      assert.equal(readiness.warningsCount, 0);
      assert.equal(readiness.isInstallationReady, true);
      assert.equal(readiness.isOperationallyReady, true);
      assert.equal(readiness.classification, 'operationally_ready');
    } finally {
      await hProd.close();
      cleanupDir(ws.rootDir);
    }
  });
});
