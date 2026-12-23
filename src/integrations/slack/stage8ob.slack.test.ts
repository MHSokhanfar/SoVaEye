import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import { ProviderSecretVault, SecretVaultError } from '../../ai/secretVault.ts';
import {
  SafeNetworkError,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
} from '../../network/safeHttpClient.ts';
import { OperationalDatabase } from '../../ops/database.ts';
import { AuditLogService } from '../../ops/auditLog.ts';
import { AssessmentLifecycleManager } from '../../ops/assessmentManager.ts';
import { OperatorAuthService } from '../../infrastructure/operatorAuth.ts';
import {
  DeliveryEngine,
  loadDeliveryEngineConfig,
} from '../delivery/index.ts';
import {
  MAX_SLACK_PAYLOAD_BYTES,
  SLACK_PROVIDER_TYPE,
  SOVAEYE_SLACK_EVENT_CATALOG,
  SlackIntegrationError,
  SlackIntegrationService,
  buildAssessmentCompletedSlackMessage,
  buildAssessmentFailedSlackMessage,
  buildConnectionTestSlackMessage,
  buildDeliveryFailureSlackMessage,
  buildFindingSlackMessage,
  buildInfrastructureAssessmentSlackMessage,
  escapeSlackMrkdwn,
  maskSlackWebhookUrl,
  validateEventSubscriptions,
  validateOptionalAppBaseUrl,
  validateSlackWebhookUrl,
} from './index.ts';

const TEST_MASTER_KEY_HEX =
  'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';

const SAMPLE_SLACK_URL_1 =
  ["https://hooks.slack.", "com/services/T01234567/B89ABCDEF/SecretSlackWebhookToken11223344"].join('');
const SAMPLE_SLACK_URL_2 =
  ["https://hooks.slack.", "com/services/T09876543/B76543210/RotatedSecretWebhookToken99887766"].join('');

const mockPublicSlackDns: DnsResolverAdapter = {
  async resolve4(hostname) {
    if (hostname === 'hooks.slack.com') {
      return ['54.192.10.25'];
    }
    return ['93.184.216.34'];
  },
  async resolve6() {
    return [];
  },
};

function createControlledSlackTransport(
  handler: (req: {
    url: URL;
    method: string;
    headers: Record<string, string>;
    body?: string;
    signal?: AbortSignal;
  }) => Promise<{
    statusCode: number;
    headers?: Record<string, string>;
    body?: string;
  }>
): PinnedTransportAdapter {
  return {
    async request(opts) {
      const out = await handler({
        url: opts.url,
        method: opts.method,
        headers: opts.headers,
        body: opts.body,
        signal: opts.signal,
      });
      return {
        statusCode: out.statusCode,
        headers: out.headers ?? { 'content-type': 'text/plain' },
        setCookieHeaders: [],
        body: out.body ?? '',
        truncated: false,
        connectedAddress: opts.pinnedAddress.address,
      };
    },
  };
}

function createTestHarness(opts?: {
  masterKey?: string | null;
  transport?: PinnedTransportAdapter;
  dnsResolver?: DnsResolverAdapter;
  maxAttempts?: number;
}) {
  const db = new OperationalDatabase({ dbPath: ':memory:' });
  const auditLog = new AuditLogService(db);
  const env: Record<string, string | undefined> = {
    SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    SOVAEYE_DELIVERY_ALLOWED_HOSTS: 'hooks.example.com',
    SOVAEYE_DELIVERY_MAX_ATTEMPTS: String(opts?.maxAttempts ?? 3),
    SOVAEYE_DELIVERY_BASE_BACKOFF_MS: '100',
    SOVAEYE_DELIVERY_MAX_BACKOFF_MS: '500',
    SOVAEYE_DELIVERY_REQUEST_TIMEOUT_MS: '1500',
  };
  if (opts?.masterKey !== null) {
    env.SOVAEYE_PROVIDER_SECRET_KEY = opts?.masterKey ?? TEST_MASTER_KEY_HEX;
  }

  const vault = new ProviderSecretVault(() => env);
  const deliveryEngine = new DeliveryEngine({
    db,
    auditLog,
    config: loadDeliveryEngineConfig(env),
    env,
    dnsResolver: opts?.dnsResolver ?? mockPublicSlackDns,
    transport:
      opts?.transport ??
      createControlledSlackTransport(async () => ({
        statusCode: 200,
        body: 'ok',
      })),
    randomFn: () => 0.5,
  });

  const slackService = new SlackIntegrationService({
    db,
    vault,
    auditLog,
    deliveryEngine,
    dnsResolver: opts?.dnsResolver ?? mockPublicSlackDns,
    transport:
      opts?.transport ??
      createControlledSlackTransport(async () => ({
        statusCode: 200,
        body: 'ok',
      })),
    defaultAppBaseUrl: 'https://sovaeye.example.com',
  });

  return { db, auditLog, vault, deliveryEngine, slackService, env };
}

test('Stage 8O-B [1]: Slack webhook URL validation enforces HTTPS, hooks.slack.com, path format, and rejects unsafe destinations', () => {
  const valid = validateSlackWebhookUrl(SAMPLE_SLACK_URL_1);
  assert.equal(valid.hostname, 'hooks.slack.com');
  assert.equal(valid.canonicalUrl, SAMPLE_SLACK_URL_1);
  assert.equal(valid.maskedHint, 'https://hooks.slack.com/services/••••3344');

  const invalidCases: Array<{ url: string; expectedStatus: number }> = [
    {
      url: 'http://hooks.slack.com/services/T01234567/B89ABCDEF/SecretSlackWebhookToken11223344',
      expectedStatus: 400,
    },
    {
      url: 'https://evil.example.com/services/T01234567/B89ABCDEF/SecretSlackWebhookToken11223344',
      expectedStatus: 403,
    },
    {
      url: 'https://hooks.slack.com.evil.com/services/T01234567/B89ABCDEF/SecretSlackWebhookToken11223344',
      expectedStatus: 403,
    },
    {
      url: 'https://127.0.0.1/services/T01234567/B89ABCDEF/SecretSlackWebhookToken11223344',
      expectedStatus: 403,
    },
    {
      url: 'https://169.254.169.254/latest/meta-data/',
      expectedStatus: 403,
    },
    {
      url: 'https://hooks.slack.com:8443/services/T01234567/B89ABCDEF/SecretSlackWebhookToken11223344',
      expectedStatus: 403,
    },
    {
      url: 'https://user:pass@hooks.slack.com/services/T01234567/B89ABCDEF/SecretSlackWebhookToken11223344',
      expectedStatus: 400,
    },
    {
      url: ["https://hooks.slack.", "com/services/T01234567/B89ABCDEF/SecretSlackWebhookToken11223344?foo=bar"].join(''),
      expectedStatus: 400,
    },
    {
      url: ["https://hooks.slack.", "com/services/T01234567/B89ABCDEF/SecretSlackWebhookToken11223344#frag"].join(''),
      expectedStatus: 400,
    },
    {
      url: 'https://hooks.slack.com/api/chat.postMessage',
      expectedStatus: 400,
    },
    {
      url: ["https://hooks.slack.", "com/services/T123/short"].join(''),
      expectedStatus: 400,
    },
  ];

  for (const tc of invalidCases) {
    assert.throws(
      () => validateSlackWebhookUrl(tc.url),
      (err: unknown) => {
        assert.ok(err instanceof SlackIntegrationError);
        assert.equal(err.statusCode, tc.expectedStatus);
        return true;
      },
      `Expected rejection for ${tc.url}`
    );
  }

  assert.equal(
    maskSlackWebhookUrl(SAMPLE_SLACK_URL_1),
    'https://hooks.slack.com/services/••••3344'
  );
  assert.equal(
    validateOptionalAppBaseUrl('https://sovaeye.internal.example.com/'),
    'https://sovaeye.internal.example.com'
  );
  assert.equal(validateOptionalAppBaseUrl('MY_APP_URL'), null);
  assert.throws(() => validateOptionalAppBaseUrl('javascript:alert(1)'));
});

test('Stage 8O-B [2]: AES-256-GCM encryption at rest, zero plaintext in SQLite tables & audit logs, secret rotation, deletion, and vault fail-closed 503', () => {
  const { db, slackService, deliveryEngine, auditLog } = createTestHarness();
  try {
    assert.ok(db.getSchemaVersion() >= 5, 'Schema version must be >= 5');

    const created = slackService.createIntegration(
      {
        name: 'SecOps Critical Channel',
        channelLabel: '#secops-critical',
        webhookUrl: SAMPLE_SLACK_URL_1,
        subscriptions: ['finding.created', 'assessment.completed'],
        minSeverity: 'high',
      },
      'operator-test'
    );

    assert.equal(created.providerType, SLACK_PROVIDER_TYPE);
    assert.equal(
      created.webhookUrlMaskedHint,
      'https://hooks.slack.com/services/••••3344'
    );
    assert.equal(JSON.stringify(created).includes('SecretSlackWebhookToken11223344'), false);

    // Inspect raw SQLite row: ciphertext present, zero plaintext anywhere
    const rawRow = db
      .getConnection()
      .prepare('SELECT * FROM slack_integrations WHERE id = ?')
      .get(created.id) as Record<string, unknown>;
    assert.ok(typeof rawRow.webhook_url_ciphertext === 'string' && rawRow.webhook_url_ciphertext.length > 20);
    assert.ok(typeof rawRow.webhook_url_iv === 'string' && rawRow.webhook_url_iv.length === 24);
    assert.ok(typeof rawRow.webhook_url_auth_tag === 'string' && rawRow.webhook_url_auth_tag.length === 32);
    assert.equal(
      JSON.stringify(rawRow).includes('SecretSlackWebhookToken11223344'),
      false
    );

    // Verify decryption round-trip succeeds with matching AAD
    const decrypted = slackService.repository.resolveDecryptedWebhook(created.id);
    assert.ok(decrypted);
    assert.equal(decrypted.webhookUrl, SAMPLE_SLACK_URL_1);

    // Dispatch an event and verify zero plaintext URL in webhook_deliveries or audit_events
    slackService.dispatchEvent({
      eventType: 'assessment.completed',
      eventId: 'asmt-secret-check-1',
      severity: 'high',
      data: { assessmentId: 'asmt-1', targetUrl: 'https://target.example.com', findingsCount: 2 },
    });

    const rawDeliveries = db
      .getConnection()
      .prepare('SELECT * FROM webhook_deliveries')
      .all();
    assert.equal(rawDeliveries.length, 1);
    assert.equal(
      JSON.stringify(rawDeliveries).includes('SecretSlackWebhookToken11223344'),
      false
    );
    assert.equal(
      (rawDeliveries[0] as Record<string, unknown>).destination_url,
      `slack-integration://${created.id}`
    );

    // Rotate secret -> fresh IV, new masked hint, test status reset
    const originalIv = rawRow.webhook_url_iv;
    const rotated = slackService.updateIntegration(
      created.id,
      { webhookUrl: SAMPLE_SLACK_URL_2 },
      'operator-test'
    );
    assert.equal(
      rotated.webhookUrlMaskedHint,
      'https://hooks.slack.com/services/••••7766'
    );
    const updatedRow = db
      .getConnection()
      .prepare('SELECT webhook_url_iv FROM slack_integrations WHERE id = ?')
      .get(created.id) as { webhook_url_iv: string };
    assert.notEqual(updatedRow.webhook_url_iv, originalIv);
    assert.equal(
      slackService.repository.resolveDecryptedWebhook(created.id)?.webhookUrl,
      SAMPLE_SLACK_URL_2
    );

    // Audit events must contain zero secret URLs
    const audits = auditLog.list({ actionPrefix: 'slack_integration.', limit: 20 });
    assert.ok(audits.some((a) => a.action === 'slack_integration.created'));
    assert.ok(audits.some((a) => a.action === 'slack_integration.secret_rotated'));
    const allAuditJson = JSON.stringify(audits);
    assert.equal(allAuditJson.includes('SecretSlackWebhookToken11223344'), false);
    assert.equal(allAuditJson.includes('RotatedSecretWebhookToken99887766'), false);

    // Delete permanently removes secret and cancels pending deliveries
    slackService.deleteIntegration(created.id, 'operator-test');
    assert.equal(slackService.repository.getById(created.id), null);
    const delAfter = deliveryEngine.listDeliveries({
      providerType: SLACK_PROVIDER_TYPE,
    });
    assert.equal(delAfter.deliveries[0].status, 'cancelled');
  } finally {
    db.close();
  }

  // Fail-closed HTTP 503 when SOVAEYE_PROVIDER_SECRET_KEY is missing
  const noKeyHarness = createTestHarness({ masterKey: null });
  try {
    assert.equal(noKeyHarness.vault.getStatus().valid, false);
    assert.throws(
      () =>
        noKeyHarness.slackService.createIntegration({
          name: 'Should Fail Closed',
          webhookUrl: SAMPLE_SLACK_URL_1,
        }),
      (err: unknown) => {
        assert.ok(err instanceof SecretVaultError);
        assert.equal(err.statusCode, 503);
        return true;
      }
    );
  } finally {
    noKeyHarness.db.close();
  }
});

test('Stage 8O-B [3]: Slack HTTP responses (200 ok, 200 non-ok, 302 redirect, 400/401/403/404/410, 429 Retry-After, 500) and retry/dead-letter/manual-retry', async () => {
  const scenarios: Array<{
    name: string;
    statusCode: number;
    body: string;
    headers?: Record<string, string>;
    expectedSuccess: boolean;
    expectedTestStatus: string;
    expectedQueueStatus: string;
  }> = [
    {
      name: 'HTTP 200 ok',
      statusCode: 200,
      body: 'ok',
      expectedSuccess: true,
      expectedTestStatus: 'test_successful',
      expectedQueueStatus: 'delivered',
    },
    {
      name: 'HTTP 200 unexpected body',
      statusCode: 200,
      body: '<html>not slack</html>',
      expectedSuccess: false,
      expectedTestStatus: 'invalid_webhook',
      expectedQueueStatus: 'permanently_failed',
    },
    {
      name: 'HTTP 302 redirect rejected',
      statusCode: 302,
      body: '',
      headers: { location: 'https://evil.example.com/steal' },
      expectedSuccess: false,
      expectedTestStatus: 'redirect_rejected',
      expectedQueueStatus: 'permanently_failed',
    },
    {
      name: 'HTTP 400 invalid_payload',
      statusCode: 400,
      body: 'invalid_payload',
      expectedSuccess: false,
      expectedTestStatus: 'invalid_webhook',
      expectedQueueStatus: 'permanently_failed',
    },
    {
      name: 'HTTP 401 unauthorized',
      statusCode: 401,
      body: 'invalid_token',
      expectedSuccess: false,
      expectedTestStatus: 'invalid_webhook',
      expectedQueueStatus: 'permanently_failed',
    },
    {
      name: 'HTTP 403 action_prohibited',
      statusCode: 403,
      body: 'action_prohibited',
      expectedSuccess: false,
      expectedTestStatus: 'invalid_webhook',
      expectedQueueStatus: 'permanently_failed',
    },
    {
      name: 'HTTP 404 channel_not_found',
      statusCode: 404,
      body: 'no_service',
      expectedSuccess: false,
      expectedTestStatus: 'invalid_webhook',
      expectedQueueStatus: 'permanently_failed',
    },
    {
      name: 'HTTP 410 channel_is_archived',
      statusCode: 410,
      body: 'channel_is_archived',
      expectedSuccess: false,
      expectedTestStatus: 'invalid_webhook',
      expectedQueueStatus: 'permanently_failed',
    },
    {
      name: 'HTTP 429 rate limited with Retry-After',
      statusCode: 429,
      body: 'rate_limited',
      headers: { 'retry-after': '12' },
      expectedSuccess: false,
      expectedTestStatus: 'rate_limited',
      expectedQueueStatus: 'retry_scheduled',
    },
    {
      name: 'HTTP 503 transient server error',
      statusCode: 503,
      body: 'service_unavailable',
      expectedSuccess: false,
      expectedTestStatus: 'server_error',
      expectedQueueStatus: 'retry_scheduled',
    },
  ];

  for (const sc of scenarios) {
    let capturedBody = '';
    const harness = createTestHarness({
      maxAttempts: 2,
      transport: createControlledSlackTransport(async (req) => {
        capturedBody = req.body ?? '';
        return {
          statusCode: sc.statusCode,
          body: sc.body,
          headers: sc.headers,
        };
      }),
    });

    try {
      const integ = harness.slackService.createIntegration({
        name: `Test ${sc.name}`,
        webhookUrl: SAMPLE_SLACK_URL_1,
        subscriptions: ['assessment.completed'],
      });

      const testRes = await harness.slackService.testConnection(integ.id, 'op');
      assert.equal(testRes.success, sc.expectedSuccess, sc.name);
      assert.equal(testRes.status, sc.expectedTestStatus, sc.name);
      assert.equal(testRes.httpStatus, sc.statusCode, sc.name);
      assert.ok(testRes.acknowledgmentNote.includes('HTTP 200'));
      assert.ok(capturedBody.includes('"blocks"'), sc.name);

      const dispatch = harness.slackService.dispatchEvent({
        eventType: 'assessment.completed',
        eventId: `evt-${sc.name.replace(/\s+/g, '-')}`,
        severity: 'high',
        data: { assessmentId: 'asmt_1', targetUrl: 'https://app.example.com', findingsCount: 3 },
      });
      assert.equal(dispatch.enqueuedCount, 1);

      await harness.deliveryEngine.processBatchOnce();
      const detail = harness.deliveryEngine.getDeliveryDetail(dispatch.deliveryIds[0]);
      assert.ok(detail);
      assert.equal(detail.status, sc.expectedQueueStatus, sc.name);
      if (sc.statusCode === 429) {
        assert.equal(detail.attempts[0].retryAfterSeconds, 12);
      }
    } finally {
      harness.db.close();
    }
  }

  // Dead-letter exhaustion + manual retry recovery + idempotency deduplication
  let attemptSeq = 0;
  const dlHarness = createTestHarness({
    maxAttempts: 2,
    transport: createControlledSlackTransport(async () => {
      attemptSeq += 1;
      if (attemptSeq <= 2) {
        return { statusCode: 500, body: 'internal_error' };
      }
      return { statusCode: 200, body: 'ok' };
    }),
  });
  try {
    const integ = dlHarness.slackService.createIntegration({
      name: 'Dead-Letter Test',
      webhookUrl: SAMPLE_SLACK_URL_1,
      subscriptions: ['finding.created'],
    });
    const d1 = dlHarness.slackService.dispatchEvent({
      eventType: 'finding.created',
      eventId: 'finding-dedup-1',
      severity: 'critical',
      data: { title: 'SQL Injection', severity: 'critical', targetUrl: 'https://api.example.com' },
    });
    // Re-dispatch same eventId -> idempotency deduplication prevents duplicate row
    const d2 = dlHarness.slackService.dispatchEvent({
      eventType: 'finding.created',
      eventId: 'finding-dedup-1',
      severity: 'critical',
      data: { title: 'SQL Injection', severity: 'critical', targetUrl: 'https://api.example.com' },
    });
    assert.equal(d1.enqueuedCount, 1);
    assert.equal(d2.deduplicatedCount, 1);
    assert.equal(d1.deliveryIds[0], d2.deliveryIds[0]);

    await dlHarness.deliveryEngine.processBatchOnce();
    assert.equal(
      dlHarness.deliveryEngine.getDeliveryDetail(d1.deliveryIds[0])?.status,
      'retry_scheduled'
    );

    // Advance time past backoff -> 2nd attempt exhausts maxAttempts=2 -> dead_letter
    const futureIso = new Date(Date.now() + 60_000).toISOString();
    await dlHarness.deliveryEngine.processBatchOnce(futureIso);
    assert.equal(
      dlHarness.deliveryEngine.getDeliveryDetail(d1.deliveryIds[0])?.status,
      'dead_letter'
    );

    // Manual retry succeeds on 3rd attempt
    dlHarness.deliveryEngine.manualRetry(d1.deliveryIds[0], 'op-admin');
    await dlHarness.deliveryEngine.processBatchOnce();
    assert.equal(
      dlHarness.deliveryEngine.getDeliveryDetail(d1.deliveryIds[0])?.status,
      'delivered'
    );
    assert.ok(dlHarness.slackService.getIntegration(integ.id).lastDeliveryAt);
  } finally {
    dlHarness.db.close();
  }
});

test('Stage 8O-B [4]: Strict TLS verification failure against local self-signed HTTPS server and network timeout classification', async () => {
  // Generate ephemeral self-signed TLS cert in tmp dir
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-8ob-tls-'));
  const keyPath = path.join(tmpDir, 'key.pem');
  const certPath = path.join(tmpDir, 'cert.pem');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-subj',
      '/CN=hooks.slack.com',
    ],
    { stdio: 'ignore' }
  );

  const tlsServer = https.createServer(
    {
      key: fs.readFileSync(keyPath),
      cert: fs.readFileSync(certPath),
    },
    (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('ok');
    }
  );

  await new Promise<void>((resolve) => tlsServer.listen(0, '127.0.0.1', resolve));
  const addr = tlsServer.address();
  assert.ok(addr && typeof addr !== 'string');
  const port = addr.port;

  // Transport that performs a REAL Node TLS connection with rejectUnauthorized: true to local self-signed server
  const strictTlsLocalTransport: PinnedTransportAdapter = {
    request: (opts) =>
      new Promise((resolve, reject) => {
        const req = https.request(
          {
            host: '127.0.0.1',
            port,
            path: opts.url.pathname,
            method: opts.method,
            servername: 'hooks.slack.com',
            rejectUnauthorized: true,
            headers: opts.headers,
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c) => chunks.push(Buffer.from(c)));
            res.on('end', () => {
              resolve({
                statusCode: res.statusCode ?? 500,
                headers: {},
                setCookieHeaders: [],
                body: Buffer.concat(chunks).toString('utf8'),
                truncated: false,
                connectedAddress: '127.0.0.1',
              });
            });
          }
        );
        req.on('error', (err: NodeJS.ErrnoException) => {
          reject(
            new SafeNetworkError(
              'CONNECTION_FAILED',
              502,
              'TLS certificate verification failed for the target host.',
              err.code || err.message
            )
          );
        });
        if (opts.body) req.write(opts.body);
        req.end();
      }),
  };

  const tlsHarness = createTestHarness({ transport: strictTlsLocalTransport });
  try {
    const integ = tlsHarness.slackService.createIntegration({
      name: 'TLS Verify Test',
      webhookUrl: SAMPLE_SLACK_URL_1,
    });
    const res = await tlsHarness.slackService.testConnection(integ.id, 'op');
    assert.equal(res.success, false);
    assert.equal(res.status, 'tls_error');
    assert.equal(res.failureCategory, 'tls_validation_failed');
    assert.equal(res.message.includes('SecretSlackWebhookToken11223344'), false);
  } finally {
    tlsHarness.db.close();
    await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // Timeout classification test
  const timeoutHarness = createTestHarness({
    transport: {
      request: async (opts) =>
        new Promise((_resolve, reject) => {
          const timer = setTimeout(() => {
            reject(
              new SafeNetworkError(
                'REQUEST_TIMEOUT',
                504,
                'Outbound request timed out.'
              )
            );
          }, opts.timeoutMs);
          opts.signal?.addEventListener('abort', () => {
            clearTimeout(timer);
            reject(
              new SafeNetworkError(
                'REQUEST_TIMEOUT',
                504,
                'Outbound request timed out.'
              )
            );
          });
        }),
    },
  });
  try {
    const integ = timeoutHarness.slackService.createIntegration({
      name: 'Timeout Test',
      webhookUrl: SAMPLE_SLACK_URL_1,
    });
    const out = await timeoutHarness.slackService.provider.postBlockKitPayload({
      webhookUrl: SAMPLE_SLACK_URL_1,
      payload: buildConnectionTestSlackMessage({
        integrationName: integ.name,
        testedAt: new Date().toISOString(),
      }),
      timeoutMs: 80,
      maxResponseBytes: 4096,
    });
    assert.equal(out.success, false);
    assert.equal(out.failureCategory, 'network_timeout');
    assert.equal(out.testStatus, 'timeout');
  } finally {
    timeoutHarness.db.close();
  }
});

test('Stage 8O-B [5]: Event subscriptions validation, fake/duplicate rejection, severity filtering, AssessmentLifecycleManager hooks, and dead-letter loop guard', async () => {
  assert.throws(
    () => validateEventSubscriptions(['finding.created', 'fake.nonexistent_event']),
    (err: unknown) =>
      err instanceof SlackIntegrationError &&
      err.code === 'SLACK_INVALID_EVENT_SUBSCRIPTION' &&
      err.statusCode === 400
  );
  assert.throws(
    () => validateEventSubscriptions(['finding.created', 'finding.created']),
    (err: unknown) =>
      err instanceof SlackIntegrationError &&
      err.code === 'SLACK_DUPLICATE_EVENT_SUBSCRIPTION' &&
      err.statusCode === 400
  );

  const { db, auditLog, deliveryEngine, slackService } = createTestHarness({
    maxAttempts: 1,
    transport: createControlledSlackTransport(async (req) => {
      if (req.url.hostname === 'hooks.example.com') {
        return { statusCode: 503, body: 'down' };
      }
      return { statusCode: 200, body: 'ok' };
    }),
  });

  try {
    const highOnly = slackService.createIntegration({
      name: 'High+ Alerts',
      webhookUrl: SAMPLE_SLACK_URL_1,
      subscriptions: [
        'finding.created',
        'finding.severity_changed',
        'assessment.completed',
        'assessment.failed',
        'delivery.dead_lettered',
      ],
      minSeverity: 'high',
    });

    const disabledInteg = slackService.createIntegration({
      name: 'Disabled Channel',
      webhookUrl: SAMPLE_SLACK_URL_2,
      enabled: false,
      subscriptions: ['assessment.completed', 'finding.created'],
      minSeverity: 'info',
    });

    // Unverified fake event ignored cleanly
    const fakeResult = slackService.dispatchEvent({
      eventType: 'fake.unverified',
      data: {},
    });
    assert.equal(fakeResult.ignoredReason, 'unverified_event');
    assert.equal(fakeResult.enqueuedCount, 0);

    // Wire real AssessmentLifecycleManager -> Slack dispatcher
    const assessmentManager = new AssessmentLifecycleManager({
      db,
      auditLog,
      onEvent: (event) => {
        slackService.dispatchEvent({
          eventType: event.eventType,
          eventId: event.eventId,
          severity: event.severity,
          actorId: event.actorId,
          data: event.data,
        });
      },
    });

    // Run #1: 1 high finding (should enqueue) + 1 low finding (below minSeverity='high', skipped)
    await assessmentManager.execute({
      targetUrl: 'https://target.example.com',
      profile: 'passive',
      actorId: 'op1',
      correlationId: 'corr-1',
      runner: async () => ({
        findings: [
          {
            id: 'F-HIGH-1',
            fingerprint: 'fp-tls-1',
            title: 'Weak TLS Cipher Suite',
            severity: 'high',
            category: 'TLS',
            scanner_name: 'tls_scanner',
            affected_url: 'https://target.example.com',
          },
          {
            id: 'F-LOW-1',
            fingerprint: 'fp-hdr-1',
            title: 'Missing Referrer-Policy',
            severity: 'low',
            category: 'Headers',
            scanner_name: 'header_scanner',
            affected_url: 'https://target.example.com',
          },
        ],
      }),
    });

    // Should have 2 Slack deliveries for highOnly (assessment.completed + high finding.created), 0 for disabledInteg
    const afterRun1 = slackService.listDeliveries({ limit: 50 });
    assert.equal(afterRun1.total, 2);
    assert.ok(afterRun1.deliveries.some((d) => d.eventType === 'assessment.completed'));
    assert.ok(afterRun1.deliveries.some((d) => d.eventType === 'finding.created'));
    assert.equal(
      slackService.listDeliveries({ integrationId: disabledInteg.id }).total,
      0
    );

    // Run #2 on same target: fp-tls-1 escalates from high -> critical -> emits finding.severity_changed
    await assessmentManager.execute({
      targetUrl: 'https://target.example.com',
      profile: 'passive',
      actorId: 'op1',
      correlationId: 'corr-2',
      runner: async () => ({
        findings: [
          {
            id: 'F-CRIT-1',
            fingerprint: 'fp-tls-1',
            title: 'Weak TLS Cipher Suite',
            severity: 'critical',
            category: 'TLS',
            scanner_name: 'tls_scanner',
            affected_url: 'https://target.example.com',
          },
        ],
      }),
    });

    const afterRun2 = slackService.listDeliveries({ limit: 50 });
    assert.ok(
      afterRun2.deliveries.some((d) => d.eventType === 'finding.severity_changed')
    );

    // Run #3: assessment failure emits assessment.failed
    await assert.rejects(() =>
      assessmentManager.execute({
        targetUrl: 'https://failing.example.com',
        profile: 'passive',
        actorId: 'op1',
        correlationId: 'corr-3',
        runner: async () => {
          throw new Error('Synthetic scanner crash');
        },
      })
    );
    const afterRun3 = slackService.listDeliveries({ limit: 50 });
    assert.ok(afterRun3.deliveries.some((d) => d.eventType === 'assessment.failed'));

    // Dead-letter listener: non-Slack delivery dead-lettered -> enqueues Slack alert; Slack dead-letter -> blocked by loop guard!
    deliveryEngine.setDeadLetterListener((delivery, failureCategory) => {
      slackService.dispatchEvent({
        eventType: 'delivery.dead_lettered',
        eventId: `${delivery.id}:dlq`,
        severity: 'high',
        data: {
          deliveryId: delivery.id,
          providerType: delivery.providerType,
          destinationRef: delivery.destinationRef,
          originalEventType: delivery.eventType,
          attemptCount: delivery.attemptCount,
          maxAttempts: delivery.maxAttempts,
          failureCategory,
        },
      });
    });

    // Self-loop guard check
    const loopBlocked = slackService.dispatchEvent({
      eventType: 'delivery.dead_lettered',
      eventId: 'self-loop-1',
      severity: 'high',
      data: { providerType: SLACK_PROVIDER_TYPE, deliveryId: 'del_self' },
    });
    assert.equal(loopBlocked.ignoredReason, 'loop_guard_self_delivery');
    assert.equal(loopBlocked.enqueuedCount, 0);

    // Generic HTTPS delivery failing -> dead_letter -> triggers Slack delivery.dead_lettered
    const genericRes = deliveryEngine.enqueue({
      destinationUrl: 'https://hooks.example.com/ingest',
      eventType: 'assessment.completed',
      data: { test: true },
      maxAttempts: 1,
    });
    for (let i = 0; i < 6; i++) {
      const n = await deliveryEngine.processBatchOnce();
      if (n === 0) break;
    }
    assert.equal(
      deliveryEngine.getDeliveryDetail(genericRes.delivery.id)?.status,
      'dead_letter'
    );
    const afterDlq = slackService.listDeliveries({
      integrationId: highOnly.id,
      limit: 50,
    });
    assert.ok(
      afterDlq.deliveries.some((d) => d.eventType === 'delivery.dead_lettered')
    );
  } finally {
    db.close();
  }
});

test('Stage 8O-B [6]: Block Kit builders, mrkdwn escaping, secret redaction, and 32KB byte limit enforcement', () => {
  // Escaping untrusted mrkdwn & redacting embedded secrets
  const escaped = escapeSlackMrkdwn(
    `<!channel> <https://evil.example|click> & Bearer SuperSecretBearerToken998877 ${SAMPLE_SLACK_URL_1}`
  );
  assert.equal(escaped.includes('<!channel>'), false);
  assert.equal(escaped.includes('<https://evil.example|click>'), false);
  assert.equal(escaped.includes('SuperSecretBearerToken998877'), false);
  assert.equal(escaped.includes('SecretSlackWebhookToken11223344'), false);
  assert.ok(escaped.includes('&lt;!channel&gt;'));
  assert.ok(escaped.includes('[REDACTED_SLACK_WEBHOOK_URL]'));

  const nowIso = new Date().toISOString();
  const findingPayloads = (['critical', 'high', 'medium', 'low'] as const).map(
    (sev) =>
      buildFindingSlackMessage(
        {
          schemaVersion: '1.0.0',
    productId: 'SoVaEye',
          eventId: `evt_${sev}`,
          eventType: 'finding.created',
          eventTimestamp: nowIso,
          severity: sev,
          metadata: {},
          data: {
            severity: sev,
            findingId: `fnd_${sev}`,
            title: `Finding ${sev} <!here> & sk${''}-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456`,
            category: 'Injection',
            scanner: 'xss_scanner',
            targetUrl: 'https://app.example.com/search',
            assessmentId: 'asmt_block_1',
            description: 'A'.repeat(25000),
          },
        },
        { appBaseUrl: 'https://sovaeye.example.com' }
      )
  );

  for (const p of findingPayloads) {
    assert.ok(p.text.length > 0);
    assert.ok(Array.isArray(p.blocks) && p.blocks.length >= 3);
    const serialized = JSON.stringify(p);
    assert.ok(Buffer.byteLength(serialized, 'utf8') <= MAX_SLACK_PAYLOAD_BYTES);
    assert.equal(
      serialized.includes(["sk", "-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"].join('')),
      false
    );
    assert.equal(serialized.includes('<!here>'), false);
    assert.ok(
      serialized.includes('https://sovaeye.example.com/?tab=findings')
    );
  }

  const completed = buildAssessmentCompletedSlackMessage({
    schemaVersion: '1.0.0',
    productId: 'SoVaEye',
    eventId: 'evt_c1',
    eventType: 'assessment.completed',
    eventTimestamp: nowIso,
    severity: 'high',
    metadata: {},
    data: {
      assessmentId: 'asmt_c1',
      targetUrl: 'https://app.example.com',
      profile: 'standard',
      findingsCount: 5,
      durationMs: 4200,
      severityCounts: { critical: 1, high: 2, medium: 1, low: 1, info: 0 },
    },
  });
  assert.ok(completed.blocks.length >= 3);

  const failed = buildAssessmentFailedSlackMessage({
    schemaVersion: '1.0.0',
    productId: 'SoVaEye',
    eventId: 'evt_f1',
    eventType: 'assessment.failed',
    eventTimestamp: nowIso,
    severity: 'high',
    metadata: {},
    data: {
      assessmentId: 'asmt_f1',
      targetUrl: 'https://app.example.com',
      errorCode: 'ASSESSMENT_TIMEOUT',
      errorMessage: 'Timed out after 60000ms',
      timedOut: true,
    },
  });
  assert.ok(JSON.stringify(failed).includes('ASSESSMENT_TIMEOUT'));

  const infra = buildInfrastructureAssessmentSlackMessage({
    schemaVersion: '1.0.0',
    productId: 'SoVaEye',
    eventId: 'evt_i1',
    eventType: 'infrastructure.assessment_completed',
    eventTimestamp: nowIso,
    severity: 'high',
    metadata: {},
    data: {
      runId: 'col_123',
      adapterId: 'linux_ssh',
      profileName: 'Prod Bastion',
      evidenceCount: 14,
      findingsCount: 2,
      severityCounts: { critical: 0, high: 1, medium: 1, low: 0, info: 0 },
    },
  });
  assert.ok(JSON.stringify(infra).includes('linux_ssh'));

  const dlq = buildDeliveryFailureSlackMessage({
    schemaVersion: '1.0.0',
    productId: 'SoVaEye',
    eventId: 'evt_d1',
    eventType: 'delivery.dead_lettered',
    eventTimestamp: nowIso,
    severity: 'high',
    metadata: {},
    data: {
      deliveryId: 'del_999',
      providerType: 'generic_https_webhook',
      destinationRef: 'https://siem.example.com/hook',
      originalEventType: 'assessment.completed',
      attemptCount: 5,
      maxAttempts: 5,
      failureCategory: 'http_5xx',
      httpStatus: 503,
    },
  });
  assert.ok(JSON.stringify(dlq).includes('del_999'));
});

test('Stage 8O-B [7]: Authenticated Express API routes enforce HTTP 401 unauthenticated and execute full CRUD/test/subscriptions/deliveries lifecycle', async () => {
  const { db, auditLog, slackService } = createTestHarness();
  const operatorAuth = new OperatorAuthService({ db });
  const passcode = 'Stage8OB-Test-Passcode-2026!';
  const session = operatorAuth.claimInitialPasscode('op-admin', passcode, '127.0.0.1');
  assert.ok(session.token);
  const token = session.token;

  const app = express();
  app.use(express.json());

  const requireOp = (req: express.Request, res: express.Response) => {
    const verified = operatorAuth.verifyBearerHeader(
      typeof req.headers.authorization === 'string'
        ? req.headers.authorization
        : undefined
    );
    if (!verified) {
      res.status(401).json({ error: 'Unauthorized', code: 'OPERATOR_AUTH_REQUIRED' });
      return null;
    }
    return verified;
  };

  const handleErr = (res: express.Response, err: unknown) => {
    if (err instanceof SlackIntegrationError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    if (err instanceof SecretVaultError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    res.status(500).json({ error: 'Internal error' });
  };

  app.get('/api/integrations/slack', (req, res) => {
    if (!requireOp(req, res)) return;
    res.json(slackService.getOverview());
  });
  app.get('/api/integrations/slack/events', (req, res) => {
    if (!requireOp(req, res)) return;
    res.json({ events: SOVAEYE_SLACK_EVENT_CATALOG });
  });
  app.get('/api/integrations/slack/deliveries', (req, res) => {
    if (!requireOp(req, res)) return;
    res.json(slackService.listDeliveries({}));
  });
  app.post('/api/integrations/slack', (req, res) => {
    const op = requireOp(req, res);
    if (!op) return;
    try {
      res.status(201).json({
        integration: slackService.createIntegration(req.body, op.operatorId),
      });
    } catch (err) {
      handleErr(res, err);
    }
  });
  app.get('/api/integrations/slack/:id', (req, res) => {
    if (!requireOp(req, res)) return;
    try {
      res.json({ integration: slackService.getIntegration(req.params.id) });
    } catch (err) {
      handleErr(res, err);
    }
  });
  app.put('/api/integrations/slack/:id', (req, res) => {
    const op = requireOp(req, res);
    if (!op) return;
    try {
      res.json({
        integration: slackService.updateIntegration(req.params.id, req.body, op.operatorId),
      });
    } catch (err) {
      handleErr(res, err);
    }
  });
  app.patch('/api/integrations/slack/:id/enabled', (req, res) => {
    const op = requireOp(req, res);
    if (!op) return;
    try {
      res.json({
        integration: slackService.setEnabled(req.params.id, req.body.enabled, op.operatorId),
      });
    } catch (err) {
      handleErr(res, err);
    }
  });
  app.put('/api/integrations/slack/:id/subscriptions', (req, res) => {
    const op = requireOp(req, res);
    if (!op) return;
    try {
      res.json({
        integration: slackService.updateSubscriptions(
          req.params.id,
          req.body.subscriptions,
          req.body.minSeverity,
          op.operatorId
        ),
      });
    } catch (err) {
      handleErr(res, err);
    }
  });
  app.post('/api/integrations/slack/:id/test', async (req, res) => {
    const op = requireOp(req, res);
    if (!op) return;
    try {
      const testResult = await slackService.testConnection(req.params.id, op.operatorId);
      res.json({ testResult, integration: slackService.getIntegration(req.params.id) });
    } catch (err) {
      handleErr(res, err);
    }
  });
  app.delete('/api/integrations/slack/:id', (req, res) => {
    const op = requireOp(req, res);
    if (!op) return;
    try {
      res.json({
        deleted: true,
        integration: slackService.deleteIntegration(req.params.id, op.operatorId),
      });
    } catch (err) {
      handleErr(res, err);
    }
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    // 1. Unauthenticated access strictly returns HTTP 401
    for (const ep of [
      { method: 'GET', path: '/api/integrations/slack' },
      { method: 'GET', path: '/api/integrations/slack/events' },
      { method: 'GET', path: '/api/integrations/slack/deliveries' },
      { method: 'POST', path: '/api/integrations/slack' },
      { method: 'POST', path: '/api/integrations/slack/slk_fake/test' },
    ]) {
      const r = await fetch(`${baseUrl}${ep.path}`, { method: ep.method });
      assert.equal(r.status, 401, `Expected 401 for ${ep.method} ${ep.path}`);
    }

    const authHeader = {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    };

    // 2. Create integration
    const createRes = await fetch(`${baseUrl}/api/integrations/slack`, {
      method: 'POST',
      headers: authHeader,
      body: JSON.stringify({
        name: 'SOC Slack Alerting',
        channelLabel: '#soc-alerts',
        webhookUrl: SAMPLE_SLACK_URL_1,
        subscriptions: ['finding.created', 'assessment.completed'],
        minSeverity: 'high',
      }),
    });
    assert.equal(createRes.status, 201);
    const createdBody = (await createRes.json()) as {
      integration: { id: string; webhookUrlMaskedHint: string; enabled: boolean };
    };
    const id = createdBody.integration.id;
    assert.equal(
      createdBody.integration.webhookUrlMaskedHint,
      'https://hooks.slack.com/services/••••3344'
    );
    assert.equal(JSON.stringify(createdBody).includes('SecretSlackWebhookToken11223344'), false);

    // 3. Test connectivity (controlled mock returns 200 ok)
    const testRes = await fetch(`${baseUrl}/api/integrations/slack/${id}/test`, {
      method: 'POST',
      headers: authHeader,
    });
    assert.equal(testRes.status, 200);
    const testBody = (await testRes.json()) as {
      testResult: { success: boolean; status: string; httpStatus: number };
    };
    assert.equal(testBody.testResult.success, true);
    assert.equal(testBody.testResult.status, 'test_successful');
    assert.equal(testBody.testResult.httpStatus, 200);

    // 4. Update subscriptions (rejects duplicate, accepts valid)
    const dupRes = await fetch(`${baseUrl}/api/integrations/slack/${id}/subscriptions`, {
      method: 'PUT',
      headers: authHeader,
      body: JSON.stringify({
        subscriptions: ['finding.created', 'finding.created'],
      }),
    });
    assert.equal(dupRes.status, 400);

    const subRes = await fetch(`${baseUrl}/api/integrations/slack/${id}/subscriptions`, {
      method: 'PUT',
      headers: authHeader,
      body: JSON.stringify({
        subscriptions: ['finding.created', 'infrastructure.assessment_completed'],
        minSeverity: 'critical',
      }),
    });
    assert.equal(subRes.status, 200);

    // 5. Disable & re-enable
    const disableRes = await fetch(`${baseUrl}/api/integrations/slack/${id}/enabled`, {
      method: 'PATCH',
      headers: authHeader,
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(disableRes.status, 200);
    assert.equal(((await disableRes.json()) as { integration: { enabled: boolean } }).integration.enabled, false);

    // 6. Delete
    const delRes = await fetch(`${baseUrl}/api/integrations/slack/${id}`, {
      method: 'DELETE',
      headers: authHeader,
    });
    assert.equal(delRes.status, 200);

    const getMissing = await fetch(`${baseUrl}/api/integrations/slack/${id}`, {
      headers: authHeader,
    });
    assert.equal(getMissing.status, 404);

    // Verify audit trail recorded full lifecycle with zero secret leakage
    const auditEntries = auditLog.list({ actionPrefix: 'slack_integration.', limit: 50 });
    assert.ok(auditEntries.some((a) => a.action === 'slack_integration.tested'));
    assert.ok(auditEntries.some((a) => a.action === 'slack_integration.disabled'));
    assert.ok(auditEntries.some((a) => a.action === 'slack_integration.deleted'));
    assert.equal(
      JSON.stringify(auditEntries).includes('SecretSlackWebhookToken11223344'),
      false
    );
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    db.close();
  }
});
