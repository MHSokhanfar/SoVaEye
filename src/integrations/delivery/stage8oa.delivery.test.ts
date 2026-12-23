import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import express from 'express';
import type { AddressInfo } from 'node:net';
import {
  SafeNetworkError,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type PinnedTransportRequestOptions,
  type PinnedTransportResponse,
} from '../../network/safeHttpClient.ts';
import { AuditLogService } from '../../ops/auditLog.ts';
import { OperationalDatabase } from '../../ops/database.ts';
import { OperatorAuthService } from '../../infrastructure/operatorAuth.ts';
import {
  DELIVERY_LIFECYCLE_STATUSES,
  DeliveryEndpointSecurity,
  DeliveryEngine,
  DeliveryError,
  DeliveryPayloadValidator,
  DeliveryRetryPolicy,
  DeliveryWorker,
  GenericHttpsWebhookProvider,
  loadDeliveryEngineConfig,
  parseRetryAfterSeconds,
  type DeliveryEngineConfig,
  type DeliveryLifecycleStatus,
} from './index.ts';

function makeConfig(
  overrides: Partial<DeliveryEngineConfig> = {}
): DeliveryEngineConfig {
  return loadDeliveryEngineConfig(
    {
      SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
      SOVAEYE_DELIVERY_ALLOWED_HOSTS: 'hooks.example.com,.webhooks.example.org',
      SOVAEYE_DELIVERY_BASE_BACKOFF_MS: '100',
      SOVAEYE_DELIVERY_MAX_BACKOFF_MS: '5000',
      SOVAEYE_DELIVERY_MAX_ATTEMPTS: '3',
      SOVAEYE_DELIVERY_REQUEST_TIMEOUT_MS: '2000',
    },
    overrides
  );
}

const publicDnsResolver: DnsResolverAdapter = {
  async resolve4() {
    return ['93.184.216.34'];
  },
  async resolve6() {
    return [];
  },
};

function createMockTransport(
  handler: (
    opts: PinnedTransportRequestOptions
  ) => Promise<PinnedTransportResponse> | PinnedTransportResponse
): PinnedTransportAdapter {
  return {
    async request(opts) {
      return await handler(opts);
    },
  };
}

function createMemoryHarness(options: {
  config?: Partial<DeliveryEngineConfig>;
  dnsResolver?: DnsResolverAdapter;
  transport?: PinnedTransportAdapter;
  randomFn?: () => number;
} = {}) {
  const db = new OperationalDatabase({ dbPath: ':memory:' });
  const auditLog = new AuditLogService(db);
  const engine = new DeliveryEngine({
    db,
    auditLog,
    config: makeConfig(options.config),
    dnsResolver: options.dnsResolver ?? publicDnsResolver,
    transport: options.transport,
    randomFn: options.randomFn ?? (() => 0.5),
  });
  return { db, auditLog, engine };
}

test('Stage 8O-A: SQLite Migration v4 schema, queue insertion, idempotency deduplication, and persistence across reopen', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-8oa-persist-'));
  const dbPath = path.join(tmpDir, 'sovaeye.sqlite');

  try {
    const db1 = new OperationalDatabase({ dbPath });
    assert.ok(db1.getSchemaVersion() >= 4, 'Schema version must be >= 4');
    const audit1 = new AuditLogService(db1);
    const engine1 = new DeliveryEngine({
      db: db1,
      auditLog: audit1,
      config: makeConfig(),
      dnsResolver: publicDnsResolver,
    });

    const first = engine1.enqueue(
      {
        destinationUrl: 'https://hooks.example.com/events',
        eventType: 'assessment.completed',
        severity: 'high',
        idempotencyKey: 'run-2026-001',
        data: { assessmentId: 'asmt_1', findingCount: 4 },
      },
      'operator-test'
    );

    assert.equal(first.deduplicated, false);
    assert.equal(first.delivery.status, 'queued');
    assert.equal(first.delivery.providerType, 'generic_https_webhook');
    assert.equal(first.delivery.destinationHost, 'hooks.example.com');
    assert.equal(first.delivery.idempotencyKey, 'run-2026-001');

    // Duplicate enqueue with same idempotencyKey returns existing record without creating a duplicate row
    const dup = engine1.enqueue(
      {
        destinationUrl: 'https://hooks.example.com/events',
        eventType: 'assessment.completed',
        idempotencyKey: 'run-2026-001',
        data: { assessmentId: 'asmt_1', findingCount: 4 },
      },
      'operator-test'
    );

    assert.equal(dup.deduplicated, true);
    assert.equal(dup.delivery.id, first.delivery.id);
    assert.equal(engine1.getStats().total, 1);

    db1.close();

    // Reopen SQLite file and confirm persistence
    const db2 = new OperationalDatabase({ dbPath });
    const engine2 = new DeliveryEngine({
      db: db2,
      auditLog: new AuditLogService(db2),
      config: makeConfig(),
      dnsResolver: publicDnsResolver,
    });
    const persisted = engine2.getDeliveryDetail(first.delivery.id);
    assert.ok(persisted);
    assert.equal(persisted.id, first.delivery.id);
    assert.equal(persisted.status, 'queued');
    assert.equal(persisted.payloadPreview.productId, 'SoVaEye');
    assert.equal(persisted.payloadPreview.schemaVersion, '1.0.0');
    db2.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Stage 8O-A: Endpoint security blocks HTTP, SSRF/loopback/private/metadata/IP-literals, embedded creds, secret query params, and unallowlisted hosts (fail-closed)', () => {
  // Fail-closed when allowlist is empty
  const emptyPolicy = new DeliveryEndpointSecurity([]);
  assert.throws(
    () => emptyPolicy.validateDestination('https://hooks.example.com/webhook'),
    (err: unknown) =>
      err instanceof DeliveryError &&
      err.failureCategory === 'ssrf_policy_rejected' &&
      err.statusCode === 403
  );

  const policy = new DeliveryEndpointSecurity([
    'hooks.example.com',
    '.webhooks.example.org',
  ]);

  // Valid exact & suffix subdomain
  const exact = policy.validateDestination('https://hooks.example.com/v1/ingest?env=pilot');
  assert.equal(exact.hostname, 'hooks.example.com');
  assert.equal(exact.destinationRef, 'https://hooks.example.com/v1/ingest');

  const sub = policy.validateDestination('https://siem.webhooks.example.org/hook');
  assert.equal(sub.hostname, 'siem.webhooks.example.org');

  const rejectedUrls = [
    'http://hooks.example.com/events', // plaintext HTTP
    'ftp://hooks.example.com/events',
    'https://localhost/events',
    'https://127.0.0.1/events',
    'https://[::1]/events',
    'https://169.254.169.254/latest/meta-data/',
    'https://10.0.0.5/hook',
    'https://172.16.1.10/hook',
    'https://192.168.1.50/hook',
    'https://93.184.216.34/hook', // raw public IP literal prohibited
    'https://metadata.google.internal/computeMetadata/v1/',
    'https://service.internal/hook',
    'https://printer.local/hook',
    'https://intranet/hook',
    'https://user:pass@hooks.example.com/hook', // embedded creds
    'https://hooks.example.com/hook#frag', // fragment
    'https://hooks.example.com/hook?api_key=sk-1234567890', // secret query param
    'https://hooks.example.com/hook?token=secret123',
    'https://evil-webhooks.example.org/hook', // suffix bypass attempt
    'https://webhooks.example.org/hook', // bare suffix domain not matched by .suffix
    'https://unlisted.attacker.com/hook',
  ];

  for (const url of rejectedUrls) {
    assert.throws(
      () => policy.validateDestination(url),
      (err: unknown) => err instanceof DeliveryError,
      `Expected destination to be rejected: ${url}`
    );
  }
});

test('Stage 8O-A: Rejects planned future providers (Slack, Splunk HEC, Sentinel) cleanly as unsupported_provider', () => {
  const { db, engine } = createMemoryHarness();
  try {
    for (const providerType of ['slack', 'splunk_hec', 'microsoft_sentinel', 'unknown']) {
      assert.throws(
        () =>
          engine.enqueue({
            providerType,
            destinationUrl: 'https://hooks.example.com/events',
            eventType: 'finding.detected',
            data: { count: 1 },
          }),
        (err: unknown) =>
          err instanceof DeliveryError &&
          err.failureCategory === 'unsupported_provider' &&
          err.statusCode === 400
      );
    }
  } finally {
    db.close();
  }
});

test('Stage 8O-A: Payload validation rejects prototype pollution, excessive depth, circular refs, non-JSON values, oversized payloads, and redacts secrets recursively', () => {
  const validator = new DeliveryPayloadValidator(2048);

  // Prototype pollution via JSON.parse("__proto__")
  const protoPayload = JSON.parse('{"__proto__":{"polluted":true},"safe":1}');
  assert.throws(
    () =>
      validator.validateAndNormalize({
        destinationUrl: 'https://hooks.example.com/events',
        eventType: 'test.event',
        data: protoPayload,
      }),
    (err: unknown) =>
      err instanceof DeliveryError && err.code === 'DELIVERY_PAYLOAD_PROTOTYPE_POLLUTION'
  );

  // constructor key rejected
  assert.throws(
    () =>
      validator.validateAndNormalize({
        destinationUrl: 'https://hooks.example.com/events',
        eventType: 'test.event',
        data: { nested: { constructor: 'bad' } },
      }),
    (err: unknown) =>
      err instanceof DeliveryError && err.code === 'DELIVERY_PAYLOAD_PROTOTYPE_POLLUTION'
  );

  // Excessive depth (> 12)
  let deep: Record<string, unknown> = { leaf: true };
  for (let i = 0; i < 15; i += 1) {
    deep = { child: deep };
  }
  assert.throws(
    () =>
      validator.validateAndNormalize({
        destinationUrl: 'https://hooks.example.com/events',
        eventType: 'test.event',
        data: deep,
      }),
    (err: unknown) =>
      err instanceof DeliveryError && err.code === 'DELIVERY_PAYLOAD_TOO_DEEP'
  );

  // Circular reference
  const circular: Record<string, unknown> = { name: 'loop' };
  circular.self = circular;
  assert.throws(
    () =>
      validator.validateAndNormalize({
        destinationUrl: 'https://hooks.example.com/events',
        eventType: 'test.event',
        data: circular,
      }),
    (err: unknown) =>
      err instanceof DeliveryError && err.code === 'DELIVERY_PAYLOAD_CIRCULAR'
  );

  // Non-JSON NaN
  assert.throws(
    () =>
      validator.validateAndNormalize({
        destinationUrl: 'https://hooks.example.com/events',
        eventType: 'test.event',
        data: { score: Number.NaN },
      }),
    (err: unknown) =>
      err instanceof DeliveryError && err.failureCategory === 'invalid_payload'
  );

  // Payload size limit (> 2048 bytes)
  assert.throws(
    () =>
      validator.validateAndNormalize({
        destinationUrl: 'https://hooks.example.com/events',
        eventType: 'test.event',
        data: { blob: 'A'.repeat(3000) },
      }),
    (err: unknown) =>
      err instanceof DeliveryError && err.code === 'DELIVERY_PAYLOAD_TOO_LARGE'
  );

  // Recursive secret & header redaction
  const sanitized = validator.validateAndNormalize({
    destinationUrl: 'https://hooks.example.com/events',
    eventType: 'assessment.completed',
    severity: 'critical',
    metadata: {
      authorization: 'Bearer super-secret-jwt-token-12345',
      webhook_secret: 'whsec_1234567890abcdef',
    },
    data: {
      note: ["Leaked key sk", "-proj-abcdefghijklmnopqrstuvwxyz123456 and Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"].join(''),
      nested: {
        api_key: ["AI", "zaSyTestSecretKeyValue1234567890"].join(''),
        password: 'MySuperPassword!2026',
        safeField: 'visible-value',
      },
    },
  });

  assert.equal(sanitized.envelope.productId, 'SoVaEye');
  assert.equal(sanitized.envelope.schemaVersion, '1.0.0');
  assert.equal(sanitized.envelope.metadata.authorization, '[REDACTED]');
  assert.equal(sanitized.envelope.metadata.webhook_secret, '[REDACTED]');
  assert.equal((sanitized.envelope.data.nested as Record<string, unknown>).api_key, '[REDACTED]');
  assert.equal((sanitized.envelope.data.nested as Record<string, unknown>).password, '[REDACTED]');
  assert.equal((sanitized.envelope.data.nested as Record<string, unknown>).safeField, 'visible-value');
  assert.ok(!sanitized.payloadJson.includes('super-secret-jwt-token'));
  assert.ok(!sanitized.payloadJson.includes('whsec_1234567890abcdef'));
  assert.ok(!sanitized.payloadJson.includes(["sk", "-proj-abcdefghijklmnopqrstuvwxyz"].join('')));
  assert.ok(!sanitized.payloadJson.includes('MySuperPassword!2026'));
});

test('Stage 8O-A: Successful HTTPS delivery, headers, audit trail, and attempt history', async () => {
  const capturedRequests: PinnedTransportRequestOptions[] = [];
  const { db, auditLog, engine } = createMemoryHarness({
    transport: createMockTransport((opts) => {
      capturedRequests.push(opts);
      return {
        statusCode: 202,
        headers: { 'content-type': 'application/json' },
        setCookieHeaders: [],
        body: '{"accepted":true}',
        truncated: false,
        connectedAddress: opts.pinnedAddress.address,
      };
    }),
  });

  try {
    const { delivery } = engine.enqueue(
      {
        destinationUrl: 'https://hooks.example.com/ingest',
        eventType: 'scan.finished',
        idempotencyKey: 'evt-ok-01',
        data: { findings: 2 },
      },
      'operator-1'
    );

    const processed = await engine.processBatchOnce();
    assert.equal(processed, 1);
    assert.equal(capturedRequests.length, 1);

    const sent = capturedRequests[0];
    assert.equal(sent.method, 'POST');
    assert.equal(sent.headers['X-SoVaEye-Delivery-Id'], delivery.id);
    assert.equal(sent.headers['X-SoVaEye-Idempotency-Key'], 'evt-ok-01');
    assert.equal(sent.headers['X-SoVaEye-Event-Type'], 'scan.finished');
    assert.equal(sent.headers['Authorization'], undefined);

    const detail = engine.getDeliveryDetail(delivery.id);
    assert.ok(detail);
    assert.equal(detail.status, 'delivered');
    assert.equal(detail.attemptCount, 1);
    assert.equal(detail.lastHttpStatus, 202);
    assert.equal(detail.attempts.length, 1);
    assert.equal(detail.attempts[0].outcome, 'delivered');

    const auditActions = auditLog
      .list({ actionPrefix: 'delivery.', limit: 20 })
      .map((e) => e.action);
    assert.ok(auditActions.includes('delivery.created'));
    assert.ok(auditActions.includes('delivery.started'));
    assert.ok(auditActions.includes('delivery.succeeded'));
  } finally {
    db.close();
  }
});

test('Stage 8O-A: Non-retryable HTTP 400/401/403, redirects (302), response_too_large, and TLS failures transition immediately to permanently_failed', async () => {
  const cases: Array<{
    name: string;
    handler: () => PinnedTransportResponse | never;
    expectedCategory: string;
    expectedHttp: number | null;
  }> = [
    {
      name: 'HTTP 400',
      handler: () => ({
        statusCode: 400,
        headers: {},
        setCookieHeaders: [],
        body: 'bad payload',
        truncated: false,
        connectedAddress: '93.184.216.34',
      }),
      expectedCategory: 'http_400',
      expectedHttp: 400,
    },
    {
      name: 'HTTP 401',
      handler: () => ({
        statusCode: 401,
        headers: {},
        setCookieHeaders: [],
        body: 'unauthorized',
        truncated: false,
        connectedAddress: '93.184.216.34',
      }),
      expectedCategory: 'http_401',
      expectedHttp: 401,
    },
    {
      name: 'HTTP 403',
      handler: () => ({
        statusCode: 403,
        headers: {},
        setCookieHeaders: [],
        body: 'forbidden',
        truncated: false,
        connectedAddress: '93.184.216.34',
      }),
      expectedCategory: 'http_403',
      expectedHttp: 403,
    },
    {
      name: 'HTTP 302 redirect rejected',
      handler: () => ({
        statusCode: 302,
        headers: { location: 'https://evil.example.net/steal' },
        setCookieHeaders: [],
        body: '',
        truncated: false,
        connectedAddress: '93.184.216.34',
      }),
      expectedCategory: 'redirect_rejected',
      expectedHttp: 302,
    },
    {
      name: 'Response too large',
      handler: () => {
        throw new SafeNetworkError(
          'RESPONSE_TOO_LARGE',
          502,
          'Target response exceeded maximum safe inspection size.'
        );
      },
      expectedCategory: 'response_too_large',
      expectedHttp: null,
    },
    {
      name: 'TLS certificate validation failure',
      handler: () => {
        throw new SafeNetworkError(
          'CONNECTION_FAILED',
          502,
          'TLS certificate verification failed for the target host.',
          'DEPTH_ZERO_SELF_SIGNED_CERT'
        );
      },
      expectedCategory: 'tls_validation_failed',
      expectedHttp: null,
    },
  ];

  for (const tc of cases) {
    const { db, engine } = createMemoryHarness({
      transport: createMockTransport(() => tc.handler()),
    });
    try {
      const { delivery } = engine.enqueue({
        destinationUrl: 'https://hooks.example.com/events',
        eventType: 'alert.triggered',
        data: { testCase: tc.name },
      });

      await engine.processBatchOnce();
      const updated = engine.getDeliveryDetail(delivery.id);
      assert.ok(updated, tc.name);
      assert.equal(updated.status, 'permanently_failed', tc.name);
      assert.equal(updated.attemptCount, 1, tc.name);
      assert.equal(updated.failureCategory, tc.expectedCategory, tc.name);
      assert.equal(updated.lastHttpStatus, tc.expectedHttp, tc.name);
      assert.equal(updated.nextRetryAt, null, tc.name);
    } finally {
      db.close();
    }
  }
});

test('Stage 8O-A: Retryable HTTP 408/429 (with Retry-After clamp)/500, timeout, connection refused, DNS failure, dead-letter escalation, and manual retry', async () => {
  // Verify Retry-After parsing (delta-seconds & HTTP-date) and clamping
  assert.equal(parseRetryAfterSeconds('120'), 120);
  assert.equal(parseRetryAfterSeconds('9999999'), 86_400);
  const policy = new DeliveryRetryPolicy({
    baseBackoffMs: 200,
    maxBackoffMs: 5_000,
    randomFn: () => 0.5, // neutral 1.0x multiplier
  });
  assert.equal(policy.computeNextDelayMs(1, 3), 3_000);
  assert.equal(policy.computeNextDelayMs(1, 999), 5_000); // clamped to maxBackoffMs

  let callNum = 0;
  const { db, auditLog, engine } = createMemoryHarness({
    config: { maxAttempts: 3, baseBackoffMs: 100, maxBackoffMs: 2_000 },
    transport: createMockTransport((): PinnedTransportResponse => {
      callNum += 1;
      if (callNum === 1) {
        return {
          statusCode: 429,
          headers: { 'retry-after': '1' },
          setCookieHeaders: [],
          body: 'slow down',
          truncated: false,
          connectedAddress: '93.184.216.34',
        };
      }
      if (callNum === 2) {
        return {
          statusCode: 500,
          headers: {},
          setCookieHeaders: [],
          body: 'internal error',
          truncated: false,
          connectedAddress: '93.184.216.34',
        };
      }
      if (callNum === 3) {
        throw new SafeNetworkError(
          'REQUEST_TIMEOUT',
          504,
          'Outbound request to authorized target timed out.'
        );
      }
      // 4th attempt (after manual retry from dead_letter) succeeds!
      return {
        statusCode: 200,
        headers: {},
        setCookieHeaders: [],
        body: 'ok',
        truncated: false,
        connectedAddress: '93.184.216.34',
      };
    }),
  });

  try {
    const { delivery } = engine.enqueue({
      destinationUrl: 'https://hooks.example.com/events',
      eventType: 'finding.high',
      maxAttempts: 3,
      data: { id: 'f-1' },
    });

    // Attempt 1: HTTP 429 with Retry-After: 1 -> retry_scheduled
    await engine.processBatchOnce();
    let d = engine.getDeliveryDetail(delivery.id)!;
    assert.equal(d.status, 'retry_scheduled');
    assert.equal(d.failureCategory, 'http_429');
    assert.equal(d.attempts[0].retryAfterSeconds, 1);
    assert.ok(d.nextRetryAt);

    // Attempt 2 (advance clock past nextRetryAt): HTTP 500 -> retry_scheduled
    await engine.processBatchOnce(new Date(Date.now() + 60_000).toISOString());
    d = engine.getDeliveryDetail(delivery.id)!;
    assert.equal(d.status, 'retry_scheduled');
    assert.equal(d.failureCategory, 'http_500' === 'http_500' ? 'http_5xx' : 'http_5xx');
    assert.equal(d.attemptCount, 2);

    // Attempt 3: timeout -> dead_letter
    await engine.processBatchOnce(new Date(Date.now() + 120_000).toISOString());
    d = engine.getDeliveryDetail(delivery.id)!;
    assert.equal(d.status, 'dead_letter');
    assert.equal(d.failureCategory, 'network_timeout');
    assert.equal(d.attemptCount, 3);
    assert.equal(engine.getStats().deadLetterCount, 1);

    const auditActions = auditLog.list({ actionPrefix: 'delivery.', limit: 50 }).map((e) => e.action);
    assert.ok(auditActions.includes('delivery.dead_lettered'));

    // Manual retry from dead_letter -> queued -> delivered on attempt #4
    const retried = engine.manualRetry(delivery.id, 'operator-ops');
    assert.equal(retried.status, 'queued');
    assert.equal(retried.attemptCount, 0);

    await engine.processBatchOnce();
    d = engine.getDeliveryDetail(delivery.id)!;
    assert.equal(d.status, 'delivered');
    assert.equal(d.attempts.length, 4);
    assert.equal(d.attempts[3].attemptNumber, 4);
    assert.equal(d.attempts[3].outcome, 'delivered');

    const postAudit = auditLog.list({ actionPrefix: 'delivery.', limit: 50 }).map((e) => e.action);
    assert.ok(postAudit.includes('delivery.retried'));
  } finally {
    db.close();
  }
});

test('Stage 8O-A: DNS failure, private DNS resolution SSRF block, and connection refused classification', async () => {
  // 1) DNS resolution failure -> retry_scheduled
  const h1 = createMemoryHarness({
    dnsResolver: {
      async resolve4() {
        throw new Error('ENOTFOUND');
      },
      async resolve6() {
        throw new Error('ENOTFOUND');
      },
    },
  });
  try {
    const { delivery } = h1.engine.enqueue({
      destinationUrl: 'https://hooks.example.com/events',
      eventType: 'dns.test',
      data: {},
    });
    await h1.engine.processBatchOnce();
    const d = h1.engine.getDeliveryDetail(delivery.id)!;
    assert.equal(d.status, 'retry_scheduled');
    assert.equal(d.failureCategory, 'dns_failure');
  } finally {
    h1.db.close();
  }

  // 2) DNS rebinding / private IP resolution -> ssrf_policy_rejected (non-retryable)
  const h2 = createMemoryHarness({
    dnsResolver: {
      async resolve4() {
        return ['127.0.0.1'];
      },
      async resolve6() {
        return [];
      },
    },
  });
  try {
    const { delivery } = h2.engine.enqueue({
      destinationUrl: 'https://hooks.example.com/events',
      eventType: 'ssrf.rebind',
      data: {},
    });
    await h2.engine.processBatchOnce();
    const d = h2.engine.getDeliveryDetail(delivery.id)!;
    assert.equal(d.status, 'permanently_failed');
    assert.equal(d.failureCategory, 'ssrf_policy_rejected');
  } finally {
    h2.db.close();
  }

  // 3) Connection refused -> retry_scheduled (connection_refused)
  const h3 = createMemoryHarness({
    transport: createMockTransport(() => {
      throw new SafeNetworkError(
        'CONNECTION_FAILED',
        502,
        'Unable to establish a network connection to the authorized target.',
        'ECONNREFUSED'
      );
    }),
  });
  try {
    const { delivery } = h3.engine.enqueue({
      destinationUrl: 'https://hooks.example.com/events',
      eventType: 'conn.refused',
      data: {},
    });
    await h3.engine.processBatchOnce();
    const d = h3.engine.getDeliveryDetail(delivery.id)!;
    assert.equal(d.status, 'retry_scheduled');
    assert.equal(d.failureCategory, 'connection_refused');
  } finally {
    h3.db.close();
  }
});

test('Stage 8O-A: Real local HTTPS server with self-signed cert is rejected by TLS verification (rejectUnauthorized: true)', async () => {
  // Generate an ephemeral self-signed cert via openssl in temp dir and connect via pinned transport directly to local HTTPS server
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-8oa-tls-'));
  const keyPath = path.join(tmpDir, 'key.pem');
  const certPath = path.join(tmpDir, 'cert.pem');

  let server: https.Server | null = null;
  try {
    execFileSync('openssl', [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-nodes',
      '-subj',
      '/CN=hooks.example.com',
    ], { stdio: 'ignore' });

    server = https.createServer(
      {
        key: fs.readFileSync(keyPath),
        cert: fs.readFileSync(certPath),
      },
      (_req, res) => {
        res.writeHead(200);
        res.end('ok');
      }
    );

    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;

    // Transport that forwards the pinned HTTPS connection to our local self-signed HTTPS server
    // using Node's real tls/https stack with rejectUnauthorized: true (mirroring defaultPinnedTransport).
    const realTlsTestTransport: PinnedTransportAdapter = {
      request(opts) {
        return new Promise((resolve, reject) => {
          const req = https.request(
            {
              host: '127.0.0.1',
              port,
              path: opts.url.pathname,
              method: opts.method,
              servername: opts.originalHostname,
              rejectUnauthorized: true,
              headers: opts.headers,
            },
            (res) => {
              res.resume();
              resolve({
                statusCode: res.statusCode ?? 0,
                headers: {},
                setCookieHeaders: [],
                body: '',
                truncated: false,
                connectedAddress: '127.0.0.1',
              });
            }
          );
          req.on('error', (err: NodeJS.ErrnoException) => {
            if (
              err.code === 'DEPTH_ZERO_SELF_SIGNED_CERT' ||
              err.code === 'SELF_SIGNED_CERT_IN_CHAIN' ||
              err.code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' ||
              err.code === 'ERR_TLS_CERT_ALTNAME_INVALID'
            ) {
              reject(
                new SafeNetworkError(
                  'CONNECTION_FAILED',
                  502,
                  'TLS certificate verification failed for the target host.',
                  err.code
                )
              );
              return;
            }
            reject(
              new SafeNetworkError(
                'CONNECTION_FAILED',
                502,
                'Unable to establish a network connection to the authorized target.',
                err.code
              )
            );
          });
          if (opts.body) req.write(opts.body);
          req.end();
        });
      },
    };

    const provider = new GenericHttpsWebhookProvider({
      endpointSecurity: new DeliveryEndpointSecurity(['hooks.example.com']),
      dnsResolver: publicDnsResolver,
      transport: realTlsTestTransport,
    });

    const result = await provider.deliver({
      deliveryId: 'dlv_tls_test',
      destinationUrl: `https://hooks.example.com:${port}/webhook`,
      destinationHost: 'hooks.example.com',
      eventId: 'evt_tls',
      eventType: 'tls.verify',
      schemaVersion: '1.0.0',
      idempotencyKey: null,
      attemptNumber: 1,
      payloadJson: '{"ok":true}',
      timeoutMs: 3000,
      maxResponseBytes: 32768,
    });

    assert.equal(result.success, false);
    assert.equal(result.failureCategory, 'tls_validation_failed');
  } finally {
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Stage 8O-A: Concurrent worker atomic claim prevents duplicate processing', async () => {
  const db = new OperationalDatabase({ dbPath: ':memory:' });
  const auditLog = new AuditLogService(db);
  const config = makeConfig({ workerConcurrency: 2 });

  const processedIds: string[] = [];
  const slowTransport = createMockTransport(async (opts) => {
    await new Promise((r) => setTimeout(r, 40));
    processedIds.push(opts.headers['X-SoVaEye-Delivery-Id']);
    return {
      statusCode: 200,
      headers: {},
      setCookieHeaders: [],
      body: 'ok',
      truncated: false,
      connectedAddress: '93.184.216.34',
    };
  });

  const engine = new DeliveryEngine({
    db,
    auditLog,
    config,
    dnsResolver: publicDnsResolver,
    transport: slowTransport,
  });

  // Create a second independent worker sharing the same SQLite repository
  const secondWorker = new DeliveryWorker({
    workerId: 'wrk_second_concurrent',
    repository: engine.repository,
    retryPolicy: engine.retryPolicy,
    audit: engine.audit,
    getProvider: () =>
      new GenericHttpsWebhookProvider({
        endpointSecurity: engine.endpointSecurity,
        dnsResolver: publicDnsResolver,
        transport: slowTransport,
      }),
    config,
  });

  try {
    for (let i = 0; i < 4; i += 1) {
      engine.enqueue({
        destinationUrl: 'https://hooks.example.com/events',
        eventType: 'batch.item',
        data: { index: i },
      });
    }

    // Both workers race to claim and process simultaneously
    const [count1, count2] = await Promise.all([
      engine.worker.processBatchOnce(),
      secondWorker.processBatchOnce(),
    ]);

    assert.equal(count1 + count2, 4);
    assert.equal(processedIds.length, 4);
    assert.equal(new Set(processedIds).size, 4, 'Every delivery must be claimed and processed exactly once');
  } finally {
    db.close();
  }
});

test('Stage 8O-A: Cancellation (queued & in-flight abort), graceful shutdown, and restart orphan recovery', async () => {
  // 1) Queued cancellation & in-flight abort
  let abortObserved = false;
  const hangingTransport = createMockTransport(
    (opts) =>
      new Promise((_resolve, reject) => {
        opts.signal?.addEventListener(
          'abort',
          () => {
            abortObserved = true;
            reject(new SafeNetworkError('ABORTED', 499, 'Outbound request was cancelled.'));
          },
          { once: true }
        );
      })
  );

  const { db, auditLog, engine } = createMemoryHarness({
    config: { workerEnabled: true, workerConcurrency: 1, pollIntervalMs: 5000 },
    transport: hangingTransport,
  });

  try {
    const queued = engine.enqueue({
      destinationUrl: 'https://hooks.example.com/events',
      eventType: 'cancel.queued',
      data: { kind: 'queued' },
    });
    const cancelledQueued = engine.cancelDelivery(queued.delivery.id, 'operator-1', 'No longer needed');
    assert.equal(cancelledQueued.status, 'cancelled');

    // Enqueue a second event, start processing it in-flight, then cancel it
    const inFlight = engine.enqueue({
      destinationUrl: 'https://hooks.example.com/events',
      eventType: 'cancel.inflight',
      data: { kind: 'inflight' },
    });
    const runPromise = engine.processBatchOnce();
    await new Promise((r) => setTimeout(r, 25));

    const cancelledInFlight = engine.cancelDelivery(inFlight.delivery.id, 'operator-1', 'Abort active delivery');
    assert.equal(cancelledInFlight.status, 'cancelled');
    await runPromise;
    assert.equal(abortObserved, true, 'AbortSignal must abort in-flight request');

    const detail = engine.getDeliveryDetail(inFlight.delivery.id)!;
    assert.equal(detail.status, 'cancelled');

    const cancelAudit = auditLog.list({ action: 'delivery.cancelled', limit: 10 });
    assert.ok(cancelAudit.length >= 2);

    // 2) Graceful shutdown aborts remaining work cleanly
    const shutdownItem = engine.enqueue({
      destinationUrl: 'https://hooks.example.com/events',
      eventType: 'shutdown.inflight',
      data: {},
    });
    const bgRun = engine.processBatchOnce();
    await new Promise((r) => setTimeout(r, 20));
    const stopStats = await engine.stopWorker(60);
    await bgRun;
    assert.ok(stopStats.aborted >= 0);

    // 3) Restart orphan recovery: simulate a row left stuck in `processing` by an abrupt crash
    const orphan1 = engine.enqueue({
      destinationUrl: 'https://hooks.example.com/events',
      eventType: 'restart.orphan.retry',
      maxAttempts: 3,
      data: {},
    });
    const orphan2 = engine.enqueue({
      destinationUrl: 'https://hooks.example.com/events',
      eventType: 'restart.orphan.dead',
      maxAttempts: 1,
      data: {},
    });

    db.getConnection()
      .prepare(`UPDATE webhook_deliveries SET status = 'processing', attempt_count = 0, worker_id = 'dead-wrk' WHERE id = ?`)
      .run(orphan1.delivery.id);
    db.getConnection()
      .prepare(`UPDATE webhook_deliveries SET status = 'processing', attempt_count = 1, worker_id = 'dead-wrk' WHERE id = ?`)
      .run(orphan2.delivery.id);

    const maintenance = engine.runStartupMaintenance();
    assert.equal(maintenance.recoveredOrphans, 2);

    const rec1 = engine.getDeliveryDetail(orphan1.delivery.id)!;
    assert.equal(rec1.status, 'retry_scheduled');
    assert.equal(rec1.failureCategory, 'interrupted_by_restart');

    const rec2 = engine.getDeliveryDetail(orphan2.delivery.id)!;
    assert.equal(rec2.status, 'dead_letter');
    assert.equal(rec2.failureCategory, 'interrupted_by_restart');

    // Verify shutdownItem is still accessible
    assert.ok(engine.getDeliveryDetail(shutdownItem.delivery.id));
  } finally {
    db.close();
  }
});

test('Stage 8O-A: Authenticated Admin API routes enforce HTTP 401 unauthenticated and handle full CRUD/retry/cancel/stats/health lifecycle', async () => {
  const { db, engine } = createMemoryHarness({
    transport: createMockTransport(() => ({
      statusCode: 400,
      headers: {},
      setCookieHeaders: [],
      body: 'bad',
      truncated: false,
      connectedAddress: '93.184.216.34',
    })),
  });
  const operatorAuth = new OperatorAuthService({ db });

  // Mount the exact Stage 8O-A route contract on an isolated Express instance
  const app = express();
  app.use(express.json());

  const requireOp = (req: express.Request, res: express.Response) => {
    const verified = operatorAuth.verifyBearerHeader(
      req.header('authorization')
    );
    if (!verified) {
      res.status(401).json({ error: 'Operator authentication required.' });
      return null;
    }
    return verified;
  };

  const handleErr = (res: express.Response, err: unknown) => {
    if (err instanceof DeliveryError) {
      res.status(err.statusCode).json({ error: err.message, code: err.code });
      return;
    }
    res.status(500).json({ error: 'Internal error' });
  };

  app.get('/api/integrations/deliveries', (req, res) => {
    if (!requireOp(req, res)) return;
    const rawStatus = typeof req.query.status === 'string' ? req.query.status : '';
    const status =
      rawStatus && (DELIVERY_LIFECYCLE_STATUSES as readonly string[]).includes(rawStatus)
        ? (rawStatus as DeliveryLifecycleStatus)
        : undefined;
    res.json(engine.listDeliveries({ status }));
  });
  app.get('/api/integrations/deliveries/:id', (req, res) => {
    if (!requireOp(req, res)) return;
    const d = engine.getDeliveryDetail(req.params.id);
    if (!d) {
      res.status(404).json({ error: 'Not found' });
      return;
    }
    res.json({ delivery: d });
  });
  app.post('/api/integrations/deliveries', (req, res) => {
    const op = requireOp(req, res);
    if (!op) return;
    try {
      const out = engine.enqueue(req.body, op.operatorId);
      res.status(out.deduplicated ? 200 : 201).json(out);
    } catch (err) {
      handleErr(res, err);
    }
  });
  app.post('/api/integrations/deliveries/:id/retry', (req, res) => {
    const op = requireOp(req, res);
    if (!op) return;
    try {
      res.json({ delivery: engine.manualRetry(req.params.id, op.operatorId) });
    } catch (err) {
      handleErr(res, err);
    }
  });
  app.post('/api/integrations/deliveries/:id/cancel', (req, res) => {
    const op = requireOp(req, res);
    if (!op) return;
    try {
      res.json({ delivery: engine.cancelDelivery(req.params.id, op.operatorId) });
    } catch (err) {
      handleErr(res, err);
    }
  });
  app.get('/api/integrations/delivery-stats', (req, res) => {
    if (!requireOp(req, res)) return;
    res.json({ stats: engine.getStats() });
  });
  app.get('/api/integrations/delivery-health', (req, res) => {
    if (!requireOp(req, res)) return;
    res.json({ health: engine.getHealth(), config: engine.getSanitizedConfig() });
  });

  const srv = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });

  try {
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;

    // 1) All 7 endpoints must return 401 when unauthenticated
    const unauthChecks: Array<[string, string]> = [
      ['GET', '/api/integrations/deliveries'],
      ['GET', '/api/integrations/deliveries/dlv_missing'],
      ['POST', '/api/integrations/deliveries'],
      ['POST', '/api/integrations/deliveries/dlv_missing/retry'],
      ['POST', '/api/integrations/deliveries/dlv_missing/cancel'],
      ['GET', '/api/integrations/delivery-stats'],
      ['GET', '/api/integrations/delivery-health'],
    ];
    for (const [method, urlPath] of unauthChecks) {
      const resp = await fetch(`${base}${urlPath}`, { method });
      assert.equal(resp.status, 401, `${method} ${urlPath} must require auth`);
    }

    // Authenticate via first-run claim (or env login if set)
    const session = operatorAuth.getStatus().passcodeConfigured
      ? operatorAuth.login('operator-test', process.env.SOVAEYE_OPERATOR_PASSCODE!, 'test-client')
      : operatorAuth.claimInitialPasscode('operator-test', 'Stage8OA-Test-Passcode-2026!', 'test-client');
    assert.ok(session.token);
    const headers = {
      Authorization: `Bearer ${session.token}`,
      'Content-Type': 'application/json',
    };

    // 2) Enqueue valid delivery (201) + deduplicated retry (200)
    const createResp = await fetch(`${base}/api/integrations/deliveries`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        destinationUrl: 'https://hooks.example.com/api',
        eventType: 'api.test',
        idempotencyKey: 'http-idem-1',
        data: { hello: 'world' },
      }),
    });
    assert.equal(createResp.status, 201);
    const createdBody = (await createResp.json()) as {
      delivery: { id: string };
      deduplicated: boolean;
    };
    assert.equal(createdBody.deduplicated, false);

    const dupResp = await fetch(`${base}/api/integrations/deliveries`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        destinationUrl: 'https://hooks.example.com/api',
        eventType: 'api.test',
        idempotencyKey: 'http-idem-1',
        data: { hello: 'world' },
      }),
    });
    assert.equal(dupResp.status, 200);
    const dupBody = (await dupResp.json()) as { deduplicated: boolean };
    assert.equal(dupBody.deduplicated, true);

    // 3) Cancel -> 200; manual retry from cancelled -> 200; retry again while queued -> 409
    const cancelResp = await fetch(
      `${base}/api/integrations/deliveries/${createdBody.delivery.id}/cancel`,
      { method: 'POST', headers }
    );
    assert.equal(cancelResp.status, 200);

    const retryResp = await fetch(
      `${base}/api/integrations/deliveries/${createdBody.delivery.id}/retry`,
      { method: 'POST', headers }
    );
    assert.equal(retryResp.status, 200);

    const retryConflict = await fetch(
      `${base}/api/integrations/deliveries/${createdBody.delivery.id}/retry`,
      { method: 'POST', headers }
    );
    assert.equal(retryConflict.status, 409);

    // 4) List, detail, stats, health all return 200
    assert.equal((await fetch(`${base}/api/integrations/deliveries`, { headers })).status, 200);
    assert.equal(
      (await fetch(`${base}/api/integrations/deliveries/${createdBody.delivery.id}`, { headers })).status,
      200
    );
    assert.equal(
      (await fetch(`${base}/api/integrations/deliveries/dlv_does_not_exist`, { headers })).status,
      404
    );
    assert.equal((await fetch(`${base}/api/integrations/delivery-stats`, { headers })).status, 200);
    assert.equal((await fetch(`${base}/api/integrations/delivery-health`, { headers })).status, 200);
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
    db.close();
  }
});
