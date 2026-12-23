import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { ProviderSecretVault } from '../../ai/secretVault.ts';
import {
  SafeNetworkError,
  defaultPinnedTransport,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type PinnedTransportRequestOptions,
  type PinnedTransportResponse,
} from '../../network/safeHttpClient.ts';
import { AuditLogService } from '../../ops/auditLog.ts';
import { OperationalDatabase } from '../../ops/database.ts';
import { createOperationalRuntime } from '../../ops/index.ts';
import {
  DeliveryEngine,
  DeliveryError,
  loadDeliveryEngineConfig,
  type DeliveryEngineConfig,
} from '../delivery/index.ts';
import { SlackIntegrationService } from '../slack/index.ts';
import {
  SPLUNK_HEC_PROVIDER_TYPE,
  SPLUNK_MAX_PAYLOAD_BYTES,
  SplunkHecProvider,
  SqliteSplunkCredentialResolver,
  buildSplunkLogicalDestination,
  buildSplunkSecretAad,
  maskSplunkHecToken,
  type SplunkCredentialResolver,
} from './index.ts';

const TEST_VAULT_KEY_HEX =
  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const WRONG_VAULT_KEY_HEX =
  'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';
const TEST_HEC_TOKEN = '8f3c2d1a-4b5e-6f7a-8b9c-0d1e2f3a4b5c';
const TEST_SLACK_WEBHOOK_URL =
  ["https://hooks.slack.", "com/services/T00000001/B00000001/SuperSecretSlackToken12345"].join('');

function makeDeliveryConfig(
  overrides: Partial<DeliveryEngineConfig> = {}
): DeliveryEngineConfig {
  return loadDeliveryEngineConfig(
    {
      SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
      SOVAEYE_DELIVERY_ALLOWED_HOSTS: 'hooks.example.com',
      SOVAEYE_DELIVERY_BASE_BACKOFF_MS: '100',
      SOVAEYE_DELIVERY_MAX_BACKOFF_MS: '10000',
      SOVAEYE_DELIVERY_MAX_ATTEMPTS: '3',
      SOVAEYE_DELIVERY_REQUEST_TIMEOUT_MS: '2000',
    },
    overrides
  );
}

function makeDnsResolver(
  records: Record<string, { v4?: string[]; v6?: string[]; throwErr?: boolean }>
): DnsResolverAdapter {
  return {
    async resolve4(hostname: string): Promise<string[]> {
      const entry = records[hostname.toLowerCase()];
      if (!entry || entry.throwErr) {
        throw Object.assign(new Error(`ENOTFOUND ${hostname}`), {
          code: 'ENOTFOUND',
        });
      }
      return entry.v4 ?? [];
    },
    async resolve6(hostname: string): Promise<string[]> {
      const entry = records[hostname.toLowerCase()];
      if (!entry || entry.throwErr) {
        throw Object.assign(new Error(`ENOTFOUND ${hostname}`), {
          code: 'ENOTFOUND',
        });
      }
      return entry.v6 ?? [];
    },
  };
}

function makeMockTransport(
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

interface SeedSplunkIntegrationInput {
  readonly id?: string;
  readonly name?: string;
  readonly enabled?: boolean;
  readonly hecEndpointUrl?: string;
  readonly hecEndpointHost?: string;
  readonly destinationScope?: 'public_https' | 'approved_internal_https';
  readonly hecToken?: string;
  readonly targetIndex?: string | null;
  readonly defaultSource?: string;
  readonly hostOverride?: string | null;
  readonly indexerAckEnabled?: boolean;
}

function seedSplunkIntegration(
  db: OperationalDatabase,
  vault: ProviderSecretVault,
  input: SeedSplunkIntegrationInput = {}
): string {
  const id =
    input.id ?? `splk_${crypto.randomBytes(12).toString('hex')}`;
  const token = input.hecToken ?? TEST_HEC_TOKEN;
  const endpointUrl =
    input.hecEndpointUrl ??
    'https://hec.splunk.example.com:8088/services/collector/event';
  const endpointHost =
    input.hecEndpointHost ?? new URL(endpointUrl).hostname.toLowerCase();
  const scope = input.destinationScope ?? 'public_https';
  const encrypted = vault.encryptSecret(token, buildSplunkSecretAad(id));
  const now = new Date().toISOString();

  db.getConnection()
    .prepare(
      `INSERT INTO splunk_integrations (
        id, name, description, enabled,
        hec_endpoint_url, hec_endpoint_host, destination_scope,
        hec_token_ciphertext, hec_token_iv, hec_token_auth_tag,
        hec_token_key_fingerprint, hec_token_masked_hint, hec_token_updated_at,
        target_index, default_source, default_sourcetype_prefix, host_override,
        subscriptions_json, min_severity, indexer_ack_enabled,
        created_at, updated_at, created_by
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      id,
      input.name ?? 'Enterprise Splunk HEC',
      'Phase C Test Integration',
      input.enabled === false ? 0 : 1,
      endpointUrl,
      endpointHost,
      scope,
      encrypted.ciphertextHex,
      encrypted.ivHex,
      encrypted.authTagHex,
      encrypted.keyFingerprint,
      maskSplunkHecToken(token),
      now,
      input.targetIndex ?? null,
      input.defaultSource ?? 'sovaeye',
      'sovaeye:security',
      input.hostOverride ?? null,
      JSON.stringify(['finding.created', 'assessment.completed']),
      'low',
      input.indexerAckEnabled ? 1 : 0,
      now,
      now,
      'operator-test'
    );

  return id;
}

function createSplunkHarness(options: {
  env?: Record<string, string | undefined>;
  dnsResolver?: DnsResolverAdapter;
  transport?: PinnedTransportAdapter;
  vaultKeyHex?: string | null;
  deliveryConfig?: Partial<DeliveryEngineConfig>;
  randomFn?: () => number;
} = {}) {
  const db = new OperationalDatabase({ dbPath: ':memory:' });
  const auditLog = new AuditLogService(db);
  const env: Record<string, string | undefined> = {
    SOVAEYE_SPLUNK_ALLOWED_HOSTS: 'hec.splunk.example.com,.splunkcloud.example.com',
    SOVAEYE_SPLUNK_ALLOWED_INTERNAL_HOSTS: 'splunk-hec.corp.internal',
    SOVAEYE_SPLUNK_ALLOWED_PRIVATE_CIDRS: '10.20.4.0/24',
    ...options.env,
  };
  const vaultEnv: Record<string, string | undefined> =
    options.vaultKeyHex === null
      ? {}
      : { SOVAEYE_PROVIDER_SECRET_KEY: options.vaultKeyHex ?? TEST_VAULT_KEY_HEX };
  const vault = new ProviderSecretVault(() => vaultEnv);
  const resolver = new SqliteSplunkCredentialResolver(db, vault);
  const engine = new DeliveryEngine({
    db,
    auditLog,
    config: makeDeliveryConfig(options.deliveryConfig),
    dnsResolver: options.dnsResolver,
    transport: options.transport,
    randomFn: options.randomFn ?? (() => 0.5),
  });
  const provider = new SplunkHecProvider({
    credentialResolver: resolver,
    envProvider: () => env,
    dnsResolver:
      options.dnsResolver ??
      makeDnsResolver({
        'hec.splunk.example.com': { v4: ['93.184.216.34'] },
        'splunk-hec.corp.internal': { v4: ['10.20.4.15'] },
      }),
    transport: options.transport,
  });
  engine.registerProvider(provider);

  return { db, auditLog, vault, resolver, engine, provider, env };
}

async function drainQueue(engine: DeliveryEngine, maxBatches = 10): Promise<void> {
  for (let i = 0; i < maxBatches; i++) {
    const processed = await engine.processBatchOnce();
    if (processed === 0) break;
  }
}

test('Stage 8O-C Phase C [1]: Valid HEC request construction, Authorization header format, stable sourcetypes, useACK=0, transport field isolation, and zero token leakage', async () => {
  const captured: PinnedTransportRequestOptions[] = [];
  const harness = createSplunkHarness({
    transport: makeMockTransport((opts) => {
      captured.push(opts);
      return {
        statusCode: 200,
        headers: { 'content-type': 'application/json' },
        setCookieHeaders: [],
        body: '{"text":"Success","code":0}',
        truncated: false,
        connectedAddress: opts.pinnedAddress.address,
      };
    }),
  });

  try {
    // Integration A: minimal config (no index, no host override)
    const idMinimal = seedSplunkIntegration(harness.db, harness.vault, {
      name: 'Splunk Cloud Minimal',
      hecEndpointUrl: 'https://hec.splunk.example.com:8088/services/collector/event',
      destinationScope: 'public_https',
      targetIndex: null,
      hostOverride: null,
    });

    // Integration B: explicit index, custom source, host override
    const idFull = seedSplunkIntegration(harness.db, harness.vault, {
      name: 'Splunk Cloud Configured',
      hecEndpointUrl: 'https://hec.splunk.example.com:8088/services/collector/event',
      destinationScope: 'public_https',
      targetIndex: 'sec_sovaeye',
      defaultSource: 'sovaeye:prod',
      hostOverride: 'sovaeye-node-01.example.com',
    });

    // Integration C: indexer_ack_enabled = 1 MUST be rejected in Phase C (useACK=0 only)
    const idAck = seedSplunkIntegration(harness.db, harness.vault, {
      name: 'Splunk With ACK Enabled',
      indexerAckEnabled: true,
    });

    // Enqueue 4 distinct event families (finding, assessment, infrastructure, delivery)
    const enqFinding = harness.engine.enqueueForProvider(
      {
        providerType: SPLUNK_HEC_PROVIDER_TYPE,
        destinationUrl: buildSplunkLogicalDestination(idMinimal),
        destinationHost: 'hec.splunk.example.com',
        destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
        eventType: 'finding.created',
        eventId: 'evt_finding_001',
        eventTimestamp: '2026-12-07T04:15:30.250Z',
        severity: 'high',
        idempotencyKey: 'splunk-idem-finding-001',
        metadata: {
          // Attempt to override transport-controlled fields via payload metadata
          integrationId: 'splk_attacker_override_00000000',
          correlationId: 'corr-101',
        },
        data: {
          assessmentId: 'asmt_101',
          findingId: 'fnd_101',
          targetUrl: 'https://app.customer.example/login',
          category: 'Transport Security',
          title: 'Missing HSTS header',
          // Attempt to smuggle Splunk auth header inside event description (must be redacted before DB & wire)
          description: `Diagnostic leaked Authorization: Splunk ${TEST_HEC_TOKEN} in raw banner`,
          scannerName: 'security_headers',
          // Attempt to inject index/destination/token in data
          index: 'evil_index',
          destinationUrl: 'https://169.254.169.254/latest/meta-data/',
        },
      },
      'operator-test'
    );

    const enqAssessment = harness.engine.enqueueForProvider(
      {
        providerType: SPLUNK_HEC_PROVIDER_TYPE,
        destinationUrl: buildSplunkLogicalDestination(idFull),
        destinationHost: 'hec.splunk.example.com',
        destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
        eventType: 'assessment.completed',
        eventId: 'evt_asmt_002',
        eventTimestamp: '2026-12-07T04:16:00.000Z',
        severity: 'info',
        data: {
          assessmentId: 'asmt_102',
          targetUrl: 'https://api.customer.example',
          profile: 'standard',
          findingsCount: 3,
        },
      },
      'operator-test'
    );

    const enqInfra = harness.engine.enqueueForProvider(
      {
        providerType: SPLUNK_HEC_PROVIDER_TYPE,
        destinationUrl: buildSplunkLogicalDestination(idMinimal),
        destinationHost: 'hec.splunk.example.com',
        destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
        eventType: 'infrastructure.assessment_completed',
        eventId: 'evt_infra_003',
        eventTimestamp: '2026-12-07T04:17:00.000Z',
        severity: 'medium',
        data: {
          runId: 'run_003',
          profileId: 'prof_003',
          profileName: 'prod-k8s-east',
          adapterId: 'kubernetes_readonly',
          evidenceCount: 12,
          findingsCount: 2,
        },
      },
      'operator-test'
    );

    const enqDeadLetter = harness.engine.enqueueForProvider(
      {
        providerType: SPLUNK_HEC_PROVIDER_TYPE,
        destinationUrl: buildSplunkLogicalDestination(idMinimal),
        destinationHost: 'hec.splunk.example.com',
        destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
        eventType: 'delivery.dead_lettered',
        eventId: 'evt_dlq_004',
        eventTimestamp: '2026-12-07T04:18:00.000Z',
        severity: 'high',
        data: {
          deliveryId: 'dlv_orig_1',
          providerType: 'generic_https_webhook',
          destinationRef: 'https://hooks.example.com/events',
          failureCategory: 'http_5xx',
          attemptCount: 3,
          maxAttempts: 3,
        },
      },
      'operator-test'
    );

    const enqAckRejected = harness.engine.enqueueForProvider(
      {
        providerType: SPLUNK_HEC_PROVIDER_TYPE,
        destinationUrl: buildSplunkLogicalDestination(idAck),
        destinationHost: 'hec.splunk.example.com',
        destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
        eventType: 'assessment.completed',
        data: { assessmentId: 'asmt_ack', findingsCount: 0 },
      },
      'operator-test'
    );

    await drainQueue(harness.engine);

    assert.equal(captured.length, 4, 'Only the 4 useACK=0 deliveries should dispatch');

    // Verify useACK=1 delivery failed permanently without dispatching
    const ackDetail = harness.engine.getDeliveryDetail(enqAckRejected.delivery.id);
    assert.ok(ackDetail);
    assert.equal(ackDetail.status, 'permanently_failed');
    assert.equal(ackDetail.failureCategory, 'invalid_destination');
    assert.match(ackDetail.lastErrorMessage ?? '', /useACK=0/i);

    // Inspect first request (finding.created on minimal config)
    const req0 = captured[0]!;
    assert.equal(req0.method, 'POST');
    assert.equal(
      req0.url.toString(),
      'https://hec.splunk.example.com:8088/services/collector/event'
    );
    assert.equal(req0.url.search, '', 'Token must never be in query string');
    assert.equal(req0.headers.Authorization, `Splunk ${TEST_HEC_TOKEN}`);
    assert.equal(
      req0.headers['X-Splunk-Request-Channel'],
      undefined,
      'useACK=0 must not send X-Splunk-Request-Channel'
    );
    assert.equal(req0.headers['X-SoVaEye-Idempotency-Key'], 'splunk-idem-finding-001');
    assert.equal(req0.headers['X-SoVaEye-Delivery-Id'], enqFinding.delivery.id);
    assert.ok(req0.body);
    assert.equal(
      req0.body.includes(TEST_HEC_TOKEN),
      false,
      'HEC token must NEVER appear in outbound request body'
    );

    const env0 = JSON.parse(req0.body) as Record<string, unknown>;
    assert.equal(env0.time, 1796616930.25, 'HEC time must be Unix seconds, not milliseconds');
    assert.ok(
      typeof env0.time === 'number' && env0.time < 1e11,
      'HEC time must be Unix seconds'
    );
    assert.equal('host' in env0, false, 'Unconfigured host must be omitted');
    assert.equal('index' in env0, false, 'Unconfigured index must be omitted');
    assert.equal(env0.source, 'sovaeye');
    assert.equal(env0.sourcetype, 'sovaeye:security:finding');
    const innerEvent0 = env0.event as Record<string, unknown>;
    assert.equal(
      innerEvent0.integration_id,
      idMinimal,
      'Payload metadata must not override transport integration_id'
    );
    assert.equal(innerEvent0.delivery_id, enqFinding.delivery.id);
    assert.equal(innerEvent0.idempotency_key, 'splunk-idem-finding-001');

    // Inspect second request (assessment.completed on full config)
    const env1 = JSON.parse(captured[1]!.body!) as Record<string, unknown>;
    assert.equal(env1.sourcetype, 'sovaeye:security:assessment');
    assert.equal(env1.index, 'sec_sovaeye');
    assert.equal(env1.source, 'sovaeye:prod');
    assert.equal(env1.host, 'sovaeye-node-01.example.com');

    // Inspect third & fourth sourcetypes
    const env2 = JSON.parse(captured[2]!.body!) as Record<string, unknown>;
    assert.equal(env2.sourcetype, 'sovaeye:security:infrastructure');
    const env3 = JSON.parse(captured[3]!.body!) as Record<string, unknown>;
    assert.equal(env3.sourcetype, 'sovaeye:security:delivery');

    // Also verify provider-level scrubbing if raw unprefixed HEC token ever appears in payloadJson
    const bareTokenRes = await harness.provider.deliver({
      deliveryId: 'dlv_bare_scrub',
      destinationUrl: buildSplunkLogicalDestination(idMinimal),
      destinationHost: 'hec.splunk.example.com',
      eventId: 'evt_bare_scrub',
      eventType: 'finding.created',
      schemaVersion: '1.0.0',
      idempotencyKey: null,
      attemptNumber: 1,
      payloadJson: JSON.stringify({
        eventId: 'evt_bare_scrub',
        eventType: 'finding.created',
        eventTimestamp: '2026-12-07T04:19:00.000Z',
        productId: 'SoVaEye',
        severity: 'high',
        metadata: {},
        data: {
          findingId: 'fnd_bare',
          title: 'Bare token echo check',
          description: `Raw unprefixed token ${TEST_HEC_TOKEN} must be scrubbed from body`,
        },
        schemaVersion: '1.0.0',
      }),
      timeoutMs: 2000,
      maxResponseBytes: 16384,
    });
    assert.equal(bareTokenRes.success, true);
    assert.equal(captured[4]!.body!.includes(TEST_HEC_TOKEN), false);

    // Confirm all 4 queued deliveries are marked delivered and zero plaintext token exists in SQLite queue/attempts/audit
    for (const enq of [enqFinding, enqAssessment, enqInfra, enqDeadLetter]) {
      const detail = harness.engine.getDeliveryDetail(enq.delivery.id);
      assert.ok(detail);
      assert.equal(detail.status, 'delivered');
      assert.equal(detail.lastHttpStatus, 200);
      assert.equal(JSON.stringify(detail).includes(TEST_HEC_TOKEN), false);
    }

    const rawDeliveries = JSON.stringify(
      harness.db.getConnection().prepare('SELECT * FROM webhook_deliveries').all()
    );
    const rawAttempts = JSON.stringify(
      harness.db
        .getConnection()
        .prepare('SELECT * FROM webhook_delivery_attempts')
        .all()
    );
    const rawAudit = JSON.stringify(
      harness.db.getConnection().prepare('SELECT * FROM audit_events').all()
    );
    assert.equal(rawDeliveries.includes(TEST_HEC_TOKEN), false);
    assert.equal(rawAttempts.includes(TEST_HEC_TOKEN), false);
    assert.equal(rawAudit.includes(TEST_HEC_TOKEN), false);

    // Confirm last_delivery_at was updated on splunk_integrations
    const row = harness.db
      .getConnection()
      .prepare('SELECT last_delivery_at FROM splunk_integrations WHERE id = ?')
      .get(idMinimal) as { last_delivery_at: string | null };
    assert.ok(row.last_delivery_at);
  } finally {
    harness.db.close();
  }
});

test('Stage 8O-C Phase C [2]: Lazy ProviderSecretVault decryption, undecryptable/tampered/missing vault key rejection without secret leakage', async () => {
  // 1. Prove lazy decryption: decryptHecToken is NOT invoked when pre-dispatch checks fail
  let decryptCalls = 0;
  const spyDisabledId = 'splk_dead00000000000000000001';
  const spyBlockedId = 'splk_beef00000000000000000002';
  const spyResolver: SplunkCredentialResolver = {
    resolveIntegrationConfig(id: string) {
      if (id === spyDisabledId) {
        return {
          id,
          name: 'Disabled Splunk',
          enabled: false,
          hecEndpointUrl: 'https://hec.splunk.example.com:8088/services/collector/event',
          hecEndpointHost: 'hec.splunk.example.com',
          destinationScope: 'public_https',
          targetIndex: null,
          defaultSource: 'sovaeye',
          hostOverride: null,
          indexerAckEnabled: false,
        };
      }
      if (id === spyBlockedId) {
        return {
          id,
          name: 'Blocked Host Splunk',
          enabled: true,
          hecEndpointUrl: 'https://unapproved.attacker.example/services/collector/event',
          hecEndpointHost: 'unapproved.attacker.example',
          destinationScope: 'public_https',
          targetIndex: null,
          defaultSource: 'sovaeye',
          hostOverride: null,
          indexerAckEnabled: false,
        };
      }
      return null;
    },
    decryptHecToken() {
      decryptCalls += 1;
      return TEST_HEC_TOKEN;
    },
  };

  const spyProvider = new SplunkHecProvider({
    credentialResolver: spyResolver,
    envProvider: () => ({
      SOVAEYE_SPLUNK_ALLOWED_HOSTS: 'hec.splunk.example.com',
    }),
  });

  const disabledRes = await spyProvider.deliver({
    deliveryId: 'dlv_1',
    destinationUrl: buildSplunkLogicalDestination(spyDisabledId),
    destinationHost: 'hec.splunk.example.com',
    eventId: 'evt_1',
    eventType: 'assessment.completed',
    schemaVersion: '1.0.0',
    idempotencyKey: null,
    attemptNumber: 1,
    payloadJson: JSON.stringify({
      eventId: 'evt_1',
      eventType: 'assessment.completed',
      eventTimestamp: new Date().toISOString(),
      productId: 'SoVaEye',
      metadata: {},
      data: { assessmentId: 'a1' },
      schemaVersion: '1.0.0',
    }),
    timeoutMs: 2000,
    maxResponseBytes: 16384,
  });
  assert.equal(disabledRes.success, false);
  assert.equal(disabledRes.failureCategory, 'worker_cancelled');

  const blockedRes = await spyProvider.deliver({
    deliveryId: 'dlv_2',
    destinationUrl: buildSplunkLogicalDestination(spyBlockedId),
    destinationHost: 'unapproved.attacker.example',
    eventId: 'evt_2',
    eventType: 'assessment.completed',
    schemaVersion: '1.0.0',
    idempotencyKey: null,
    attemptNumber: 1,
    payloadJson: JSON.stringify({
      eventId: 'evt_2',
      eventType: 'assessment.completed',
      eventTimestamp: new Date().toISOString(),
      productId: 'SoVaEye',
      metadata: {},
      data: { assessmentId: 'a2' },
      schemaVersion: '1.0.0',
    }),
    timeoutMs: 2000,
    maxResponseBytes: 16384,
  });
  assert.equal(blockedRes.success, false);
  assert.equal(blockedRes.failureCategory, 'ssrf_policy_rejected');
  assert.equal(
    decryptCalls,
    0,
    'HEC token must NOT be decrypted when integration is disabled or policy-rejected'
  );

  // 2. Mismatched SecretVault key -> non-retryable invalid_destination -> permanently_failed
  const harness = createSplunkHarness({
    vaultKeyHex: TEST_VAULT_KEY_HEX,
  });
  try {
    const id = seedSplunkIntegration(harness.db, harness.vault);

    // Tamper auth tag in SQLite on a second record
    const tamperedId = seedSplunkIntegration(harness.db, harness.vault, {
      name: 'Tampered Token Record',
    });
    harness.db
      .getConnection()
      .prepare(
        `UPDATE splunk_integrations SET hec_token_auth_tag = '00000000000000000000000000000000' WHERE id = ?`
      )
      .run(tamperedId);

    // Swap provider to one backed by a wrong vault key
    const wrongVault = new ProviderSecretVault(() => ({
      SOVAEYE_PROVIDER_SECRET_KEY: WRONG_VAULT_KEY_HEX,
    }));
    const wrongKeyProvider = new SplunkHecProvider({
      credentialResolver: new SqliteSplunkCredentialResolver(
        harness.db,
        wrongVault
      ),
      envProvider: () => harness.env,
    });
    harness.engine.registerProvider(wrongKeyProvider);

    const enqWrongKey = harness.engine.enqueueForProvider({
      providerType: SPLUNK_HEC_PROVIDER_TYPE,
      destinationUrl: buildSplunkLogicalDestination(id),
      destinationHost: 'hec.splunk.example.com',
      destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
      eventType: 'assessment.completed',
      data: { assessmentId: 'asmt_wrong_key' },
    });
    await harness.engine.processBatchOnce();

    const wrongKeyDetail = harness.engine.getDeliveryDetail(enqWrongKey.delivery.id);
    assert.ok(wrongKeyDetail);
    assert.equal(wrongKeyDetail.status, 'permanently_failed');
    assert.equal(wrongKeyDetail.failureCategory, 'invalid_destination');
    assert.equal(
      (wrongKeyDetail.lastErrorMessage ?? '').includes(TEST_HEC_TOKEN),
      false
    );

    // Restore correct vault key and test tampered auth tag
    harness.engine.registerProvider(harness.provider);
    const enqTampered = harness.engine.enqueueForProvider({
      providerType: SPLUNK_HEC_PROVIDER_TYPE,
      destinationUrl: buildSplunkLogicalDestination(tamperedId),
      destinationHost: 'hec.splunk.example.com',
      destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
      eventType: 'assessment.completed',
      data: { assessmentId: 'asmt_tampered' },
    });
    await harness.engine.processBatchOnce();

    const tamperedDetail = harness.engine.getDeliveryDetail(enqTampered.delivery.id);
    assert.ok(tamperedDetail);
    assert.equal(tamperedDetail.status, 'permanently_failed');
    assert.equal(tamperedDetail.failureCategory, 'invalid_destination');
  } finally {
    harness.db.close();
  }
});

test('Stage 8O-C Phase C [3]: Public HTTPS handling, approved internal RFC1918 handling, and rejection of unapproved private/loopback/metadata/IPv6-ULA destinations', async () => {
  const dialedTargets: Array<{ host: string; ip: string }> = [];
  const harness = createSplunkHarness({
    dnsResolver: makeDnsResolver({
      'hec.splunk.example.com': { v4: ['93.184.216.34'] },
      'public-resolving-private.splunkcloud.example.com': { v4: ['10.20.4.15'] },
      'splunk-hec.corp.internal': { v4: ['10.20.4.15'] },
      'out-of-cidr.corp.internal': { v4: ['10.20.5.99'] },
      'loopback.corp.internal': { v4: ['127.0.0.1'] },
      'metadata.corp.internal': { v4: ['169.254.169.254'] },
      'ipv6ula.corp.internal': { v6: ['fd00:1234::1'] },
    }),
    env: {
      SOVAEYE_SPLUNK_ALLOWED_HOSTS: 'hec.splunk.example.com,.splunkcloud.example.com',
      SOVAEYE_SPLUNK_ALLOWED_INTERNAL_HOSTS:
        'splunk-hec.corp.internal,out-of-cidr.corp.internal,loopback.corp.internal,metadata.corp.internal,ipv6ula.corp.internal',
      SOVAEYE_SPLUNK_ALLOWED_PRIVATE_CIDRS: '10.20.4.0/24',
    },
    transport: makeMockTransport((opts) => {
      dialedTargets.push({
        host: opts.originalHostname,
        ip: opts.pinnedAddress.address,
      });
      return {
        statusCode: 200,
        headers: { 'content-type': 'application/json' },
        setCookieHeaders: [],
        body: '{"text":"Success","code":0}',
        truncated: false,
        connectedAddress: opts.pinnedAddress.address,
      };
    }),
  });

  try {
    // 1. Public HTTPS -> allowed & pinned to public IPv4
    const pubId = seedSplunkIntegration(harness.db, harness.vault, {
      hecEndpointUrl: 'https://hec.splunk.example.com:8088/services/collector/event',
      destinationScope: 'public_https',
    });

    // 2. Approved internal HTTPS -> allowed & pinned to approved RFC1918 IPv4 (10.20.4.15 in 10.20.4.0/24)
    const intId = seedSplunkIntegration(harness.db, harness.vault, {
      hecEndpointUrl: 'https://splunk-hec.corp.internal:8088/services/collector/event',
      destinationScope: 'approved_internal_https',
    });

    // 3. Public destination resolving to RFC1918 IP -> MUST be blocked (no private exception for public_https)
    const pubToPrivId = seedSplunkIntegration(harness.db, harness.vault, {
      hecEndpointUrl:
        'https://public-resolving-private.splunkcloud.example.com:8088/services/collector/event',
      destinationScope: 'public_https',
    });

    // 4. Internal host resolving to unapproved CIDR (10.20.5.99 outside 10.20.4.0/24)
    const outOfCidrId = seedSplunkIntegration(harness.db, harness.vault, {
      hecEndpointUrl: 'https://out-of-cidr.corp.internal:8088/services/collector/event',
      destinationScope: 'approved_internal_https',
    });

    // 5. Internal host resolving to loopback (127.0.0.1)
    const loopbackId = seedSplunkIntegration(harness.db, harness.vault, {
      hecEndpointUrl: 'https://loopback.corp.internal:8088/services/collector/event',
      destinationScope: 'approved_internal_https',
    });

    // 6. Internal host resolving to cloud metadata (169.254.169.254)
    const metadataId = seedSplunkIntegration(harness.db, harness.vault, {
      hecEndpointUrl: 'https://metadata.corp.internal:8088/services/collector/event',
      destinationScope: 'approved_internal_https',
    });

    // 7. Internal host resolving to private IPv6 ULA (fd00:1234::1)
    const ipv6UlaId = seedSplunkIntegration(harness.db, harness.vault, {
      hecEndpointUrl: 'https://ipv6ula.corp.internal:8088/services/collector/event',
      destinationScope: 'approved_internal_https',
    });

    // 8. Unlisted internal host (not in allowlist at all)
    const unlistedId = seedSplunkIntegration(harness.db, harness.vault, {
      hecEndpointUrl: 'https://unlisted.corp.internal:8088/services/collector/event',
      destinationScope: 'approved_internal_https',
    });

    const enqueueOne = (id: string, host: string) =>
      harness.engine.enqueueForProvider({
        providerType: SPLUNK_HEC_PROVIDER_TYPE,
        destinationUrl: buildSplunkLogicalDestination(id),
        destinationHost: host,
        destinationRef: `https://${host}:8088/services/collector/event`,
        eventType: 'assessment.completed',
        // Attempt to pass spoofed privateNetworkPolicy in payload — must be ignored
        data: {
          assessmentId: `asmt_${id}`,
          privateNetworkPolicy: {
            allowedInternalHosts: ['unlisted.corp.internal'],
            allowedPrivateIpv4Cidrs: ['10.0.0.0/8'],
          },
        },
      }).delivery.id;

    const dPub = enqueueOne(pubId, 'hec.splunk.example.com');
    const dInt = enqueueOne(intId, 'splunk-hec.corp.internal');
    const dPubToPriv = enqueueOne(
      pubToPrivId,
      'public-resolving-private.splunkcloud.example.com'
    );
    const dOutOfCidr = enqueueOne(outOfCidrId, 'out-of-cidr.corp.internal');
    const dLoopback = enqueueOne(loopbackId, 'loopback.corp.internal');
    const dMetadata = enqueueOne(metadataId, 'metadata.corp.internal');
    const dIpv6Ula = enqueueOne(ipv6UlaId, 'ipv6ula.corp.internal');
    const dUnlisted = enqueueOne(unlistedId, 'unlisted.corp.internal');

    for (let i = 0; i < 4; i++) {
      await harness.engine.processBatchOnce();
    }

    assert.equal(harness.engine.getDeliveryDetail(dPub)?.status, 'delivered');
    assert.equal(harness.engine.getDeliveryDetail(dInt)?.status, 'delivered');
    assert.deepEqual(dialedTargets, [
      { host: 'hec.splunk.example.com', ip: '93.184.216.34' },
      { host: 'splunk-hec.corp.internal', ip: '10.20.4.15' },
    ]);

    for (const rejectedId of [
      dPubToPriv,
      dOutOfCidr,
      dLoopback,
      dMetadata,
      dIpv6Ula,
      dUnlisted,
    ]) {
      const detail = harness.engine.getDeliveryDetail(rejectedId);
      assert.ok(detail);
      assert.equal(detail.status, 'permanently_failed');
      assert.equal(detail.failureCategory, 'ssrf_policy_rejected');
    }
  } finally {
    harness.db.close();
  }
});

test('Stage 8O-C Phase C [4]: Strict TLS certificate validation failure (real self-signed HTTPS server) and HTTP 3xx redirect rejection', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-8oc-c-tls-'));
  let tlsServer: https.Server | null = null;

  try {
    const keyPath = path.join(tmpDir, 'key.pem');
    const certPath = path.join(tmpDir, 'cert.pem');
    execFileSync(
      'openssl',
      [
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
        '/CN=hec.splunk.example.com',
      ],
      { stdio: 'pipe' }
    );

    tlsServer = https.createServer(
      {
        key: fs.readFileSync(keyPath),
        cert: fs.readFileSync(certPath),
      },
      (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"text":"Success","code":0}');
      }
    );
    await new Promise<void>((resolve) =>
      tlsServer!.listen(0, '127.0.0.1', resolve)
    );
    const port = (tlsServer.address() as AddressInfo).port;

    // Exercise real defaultPinnedTransport TLS verification through SplunkHecProvider -> safeHttpRequest
    // (redirecting the pinned socket connect in the local test adapter to the local self-signed HTTPS port
    // so Stage 7C's real https.request(..., { rejectUnauthorized: true }) runs end-to-end).
    const tlsHarness = createSplunkHarness({
      dnsResolver: makeDnsResolver({
        'hec.splunk.example.com': { v4: ['93.184.216.34'] },
      }),
      transport: {
        async request(opts) {
          return defaultPinnedTransport.request({
            ...opts,
            pinnedAddress: { address: '127.0.0.1', family: 4 },
            port,
          });
        },
      },
    });

    try {
      const tlsId = seedSplunkIntegration(tlsHarness.db, tlsHarness.vault, {
        hecEndpointUrl: `https://hec.splunk.example.com:${port}/services/collector/event`,
        destinationScope: 'public_https',
      });
      const enqTls = tlsHarness.engine.enqueueForProvider({
        providerType: SPLUNK_HEC_PROVIDER_TYPE,
        destinationUrl: buildSplunkLogicalDestination(tlsId),
        destinationHost: 'hec.splunk.example.com',
        destinationRef: `https://hec.splunk.example.com:${port}/services/collector/event`,
        eventType: 'assessment.completed',
        data: { assessmentId: 'asmt_tls_fail' },
      });

      await tlsHarness.engine.processBatchOnce();
      const tlsDetail = tlsHarness.engine.getDeliveryDetail(enqTls.delivery.id);
      assert.ok(tlsDetail);
      assert.equal(tlsDetail.status, 'permanently_failed');
      assert.equal(tlsDetail.failureCategory, 'tls_validation_failed');
      assert.equal(tlsDetail.attemptCount, 1, 'TLS failure must not retry');
    } finally {
      tlsHarness.db.close();
    }

    // Redirect rejection (302 & 307): must NOT follow redirects and must fail permanently
    let requestCalls = 0;
    const redirectHarness = createSplunkHarness({
      transport: makeMockTransport(() => {
        requestCalls += 1;
        return {
          statusCode: 302,
          headers: { location: 'https://attacker.example/steal-token' },
          setCookieHeaders: [],
          body: '',
          truncated: false,
          connectedAddress: '93.184.216.34',
        };
      }),
    });

    try {
      const redirId = seedSplunkIntegration(
        redirectHarness.db,
        redirectHarness.vault
      );
      const enqRedir = redirectHarness.engine.enqueueForProvider({
        providerType: SPLUNK_HEC_PROVIDER_TYPE,
        destinationUrl: buildSplunkLogicalDestination(redirId),
        destinationHost: 'hec.splunk.example.com',
        destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
        eventType: 'assessment.completed',
        data: { assessmentId: 'asmt_redir' },
      });

      await redirectHarness.engine.processBatchOnce();
      const redirDetail = redirectHarness.engine.getDeliveryDetail(
        enqRedir.delivery.id
      );
      assert.ok(redirDetail);
      assert.equal(requestCalls, 1, 'Must never follow redirects');
      assert.equal(redirDetail.status, 'permanently_failed');
      assert.equal(redirDetail.failureCategory, 'redirect_rejected');
      assert.equal(redirDetail.lastHttpStatus, 302);
    } finally {
      redirectHarness.db.close();
    }
  } finally {
    if (tlsServer) {
      await new Promise<void>((resolve) => tlsServer!.close(() => resolve()));
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Stage 8O-C Phase C [5]: Independent HTTP & HEC response classification (200+code:0, 200+non-zero, malformed JSON, 400/401/403/404/408/429+Retry-After/5xx retries & dead-letter)', async () => {
  const scenarios: Array<{
    name: string;
    statusCode: number;
    body: string;
    headers?: Record<string, string>;
    expectedStatus: 'delivered' | 'permanently_failed' | 'retry_scheduled';
    expectedCategory: string | null;
    expectedRetryAfter?: number | null;
  }> = [
    {
      name: 'HTTP 200 with HEC code 0',
      statusCode: 200,
      body: '{"text":"Success","code":0}',
      expectedStatus: 'delivered',
      expectedCategory: null,
    },
    {
      name: 'HTTP 200 with HEC code 1 (Token disabled)',
      statusCode: 200,
      body: '{"text":"Token disabled","code":1}',
      expectedStatus: 'permanently_failed',
      expectedCategory: 'http_403',
    },
    {
      name: 'HTTP 200 with HEC code 4 (Invalid token)',
      statusCode: 200,
      body: '{"text":"Invalid token","code":4}',
      expectedStatus: 'permanently_failed',
      expectedCategory: 'http_401',
    },
    {
      name: 'HTTP 200 with HEC code 7 (Incorrect index)',
      statusCode: 200,
      body: '{"text":"Incorrect index","code":7}',
      expectedStatus: 'permanently_failed',
      expectedCategory: 'http_400',
    },
    {
      name: 'HTTP 200 with HEC code 9 (Server is busy -> retryable)',
      statusCode: 200,
      body: '{"text":"Server is busy","code":9}',
      expectedStatus: 'retry_scheduled',
      expectedCategory: 'http_5xx',
    },
    {
      name: 'HTTP 200 with malformed JSON',
      statusCode: 200,
      body: '<html>not-splunk-hec</html>',
      expectedStatus: 'permanently_failed',
      expectedCategory: 'http_400',
    },
    {
      name: 'HTTP 200 with JSON missing integer code',
      statusCode: 200,
      body: '{"text":"Success"}',
      expectedStatus: 'permanently_failed',
      expectedCategory: 'http_400',
    },
    {
      name: 'HTTP 401 Unauthorized',
      statusCode: 401,
      body: '{"text":"Invalid authorization","code":3}',
      expectedStatus: 'permanently_failed',
      expectedCategory: 'http_401',
    },
    {
      name: 'HTTP 403 Forbidden',
      statusCode: 403,
      body: '{"text":"Invalid token","code":4}',
      expectedStatus: 'permanently_failed',
      expectedCategory: 'http_403',
    },
    {
      name: 'HTTP 400 Bad Request',
      statusCode: 400,
      body: '{"text":"Invalid data format","code":6}',
      expectedStatus: 'permanently_failed',
      expectedCategory: 'http_400',
    },
    {
      name: 'HTTP 404 Not Found',
      statusCode: 404,
      body: '{"text":"The requested URL was not found on this server."}',
      expectedStatus: 'permanently_failed',
      expectedCategory: 'http_4xx',
    },
    {
      name: 'HTTP 408 Request Timeout',
      statusCode: 408,
      body: '',
      expectedStatus: 'retry_scheduled',
      expectedCategory: 'http_408',
    },
    {
      name: 'HTTP 429 Rate Limited with Retry-After',
      statusCode: 429,
      body: '{"text":"Too many requests"}',
      headers: { 'retry-after': '5' },
      expectedStatus: 'retry_scheduled',
      expectedCategory: 'http_429',
      expectedRetryAfter: 5,
    },
    {
      name: 'HTTP 503 Server Busy with Retry-After',
      statusCode: 503,
      body: '{"text":"Server is busy","code":9}',
      headers: { 'retry-after': '3' },
      expectedStatus: 'retry_scheduled',
      expectedCategory: 'http_5xx',
      expectedRetryAfter: 3,
    },
  ];

  for (const sc of scenarios) {
    const harness = createSplunkHarness({
      transport: makeMockTransport(() => ({
        statusCode: sc.statusCode,
        headers: { 'content-type': 'application/json', ...(sc.headers ?? {}) },
        setCookieHeaders: [],
        body: sc.body,
        truncated: false,
        connectedAddress: '93.184.216.34',
      })),
    });

    try {
      const id = seedSplunkIntegration(harness.db, harness.vault);
      const enq = harness.engine.enqueueForProvider({
        providerType: SPLUNK_HEC_PROVIDER_TYPE,
        destinationUrl: buildSplunkLogicalDestination(id),
        destinationHost: 'hec.splunk.example.com',
        destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
        eventType: 'assessment.completed',
        data: { assessmentId: `asmt_${sc.statusCode}` },
      });

      await harness.engine.processBatchOnce();
      const detail = harness.engine.getDeliveryDetail(enq.delivery.id);
      assert.ok(detail, `Missing detail for ${sc.name}`);
      assert.equal(detail.status, sc.expectedStatus, `Status mismatch for ${sc.name}`);
      assert.equal(
        detail.failureCategory,
        sc.expectedCategory,
        `Category mismatch for ${sc.name}`
      );
      assert.equal(detail.lastHttpStatus, sc.statusCode, `HTTP status mismatch for ${sc.name}`);
      if (sc.expectedRetryAfter !== undefined) {
        assert.equal(
          detail.attempts[0]?.retryAfterSeconds,
          sc.expectedRetryAfter,
          `Retry-After mismatch for ${sc.name}`
        );
        // Confirm nextRetryAt reflects Retry-After (>= 5000ms for 5s when baseBackoff is 100ms)
        const scheduledDeltaMs =
          Date.parse(detail.nextRetryAt!) - Date.parse(detail.lastAttemptAt!);
        assert.ok(
          scheduledDeltaMs >= (sc.expectedRetryAfter ?? 0) * 1000 - 50,
          `Expected backoff >= Retry-After for ${sc.name}, got ${scheduledDeltaMs}ms`
        );
      }
    } finally {
      harness.db.close();
    }
  }

  // Verify HTTP 5xx exhausts maxAttempts=2 and transitions to dead_letter
  let fiveXxCount = 0;
  const dlqHarness = createSplunkHarness({
    deliveryConfig: { maxAttempts: 2, baseBackoffMs: 100, maxBackoffMs: 200 },
    transport: makeMockTransport(() => {
      fiveXxCount += 1;
      return {
        statusCode: 500,
        headers: { 'content-type': 'application/json' },
        setCookieHeaders: [],
        body: '{"text":"Internal server error","code":8}',
        truncated: false,
        connectedAddress: '93.184.216.34',
      };
    }),
  });
  try {
    const id = seedSplunkIntegration(dlqHarness.db, dlqHarness.vault);
    const enq = dlqHarness.engine.enqueueForProvider({
      providerType: SPLUNK_HEC_PROVIDER_TYPE,
      destinationUrl: buildSplunkLogicalDestination(id),
      destinationHost: 'hec.splunk.example.com',
      destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
      eventType: 'assessment.completed',
      maxAttempts: 2,
      data: { assessmentId: 'asmt_5xx_dlq' },
    });

    await dlqHarness.engine.processBatchOnce();
    const after1 = dlqHarness.engine.getDeliveryDetail(enq.delivery.id);
    assert.equal(after1?.status, 'retry_scheduled');
    assert.equal(after1?.attemptCount, 1);

    const futureIso = new Date(Date.now() + 60_000).toISOString();
    await dlqHarness.engine.processBatchOnce(futureIso);
    const after2 = dlqHarness.engine.getDeliveryDetail(enq.delivery.id);
    assert.equal(after2?.status, 'dead_letter');
    assert.equal(after2?.attemptCount, 2);
    assert.equal(fiveXxCount, 2);
  } finally {
    dlqHarness.db.close();
  }
});

test('Stage 8O-C Phase C [6]: Timeout, connection failure, DNS failure, and secret redaction in error messages and audit logs', async () => {
  const networkCases: Array<{
    name: string;
    err: SafeNetworkError;
    expectedCategory: string;
  }> = [
    {
      name: 'Network timeout',
      err: new SafeNetworkError(
        'REQUEST_TIMEOUT',
        504,
        `Request timed out with Authorization: Splunk ${TEST_HEC_TOKEN}`
      ),
      expectedCategory: 'network_timeout',
    },
    {
      name: 'Connection refused',
      err: new SafeNetworkError(
        'CONNECTION_FAILED',
        502,
        `Connection refused for Authorization: Splunk ${TEST_HEC_TOKEN}`,
        'ECONNREFUSED'
      ),
      expectedCategory: 'connection_refused',
    },
    {
      name: 'Generic connection failure',
      err: new SafeNetworkError(
        'CONNECTION_FAILED',
        502,
        `Socket hangup with Splunk ${TEST_HEC_TOKEN}`
      ),
      expectedCategory: 'connection_failed',
    },
  ];

  for (const nc of networkCases) {
    const harness = createSplunkHarness({
      transport: makeMockTransport(() => {
        throw nc.err;
      }),
    });
    try {
      const id = seedSplunkIntegration(harness.db, harness.vault);
      const enq = harness.engine.enqueueForProvider({
        providerType: SPLUNK_HEC_PROVIDER_TYPE,
        destinationUrl: buildSplunkLogicalDestination(id),
        destinationHost: 'hec.splunk.example.com',
        destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
        eventType: 'assessment.completed',
        data: { assessmentId: `asmt_${nc.expectedCategory}` },
      });

      await harness.engine.processBatchOnce();
      const detail = harness.engine.getDeliveryDetail(enq.delivery.id);
      assert.ok(detail);
      assert.equal(detail.status, 'retry_scheduled', `Expected retryable for ${nc.name}`);
      assert.equal(detail.failureCategory, nc.expectedCategory);
      assert.equal(
        (detail.lastErrorMessage ?? '').includes(TEST_HEC_TOKEN),
        false,
        `HEC token leaked in lastErrorMessage for ${nc.name}`
      );
      const auditDump = JSON.stringify(harness.auditLog.list({ limit: 20 }));
      assert.equal(
        auditDump.includes(TEST_HEC_TOKEN),
        false,
        `HEC token leaked in audit log for ${nc.name}`
      );
    } finally {
      harness.db.close();
    }
  }

  // DNS resolution failure -> retryable dns_failure
  const dnsHarness = createSplunkHarness({
    dnsResolver: makeDnsResolver({
      'hec.splunk.example.com': { throwErr: true },
    }),
  });
  try {
    const id = seedSplunkIntegration(dnsHarness.db, dnsHarness.vault);
    const enq = dnsHarness.engine.enqueueForProvider({
      providerType: SPLUNK_HEC_PROVIDER_TYPE,
      destinationUrl: buildSplunkLogicalDestination(id),
      destinationHost: 'hec.splunk.example.com',
      destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
      eventType: 'assessment.completed',
      data: { assessmentId: 'asmt_dns_fail' },
    });
    await dnsHarness.engine.processBatchOnce();
    const detail = dnsHarness.engine.getDeliveryDetail(enq.delivery.id);
    assert.equal(detail?.status, 'retry_scheduled');
    assert.equal(detail?.failureCategory, 'dns_failure');
  } finally {
    dnsHarness.db.close();
  }
});

test('Stage 8O-C Phase C [7]: Invalid integration ID, disabled integration, raw enqueue guard, payload size & timestamp validation, and idempotency deduplication', async () => {
  const harness = createSplunkHarness({
    transport: makeMockTransport(() => ({
      statusCode: 200,
      headers: { 'content-type': 'application/json' },
      setCookieHeaders: [],
      body: '{"text":"Success","code":0}',
      truncated: false,
      connectedAddress: '93.184.216.34',
    })),
  });

  try {
    // 1. Direct raw-URL enqueue for splunk_hec MUST be rejected cleanly
    assert.throws(
      () =>
        harness.engine.enqueue({
          providerType: SPLUNK_HEC_PROVIDER_TYPE,
          destinationUrl: 'https://hec.splunk.example.com:8088/services/collector/event',
          eventType: 'assessment.completed',
          data: { assessmentId: 'asmt_raw' },
        }),
      (err: unknown) =>
        err instanceof DeliveryError &&
        err.failureCategory === 'unsupported_provider' &&
        err.statusCode === 400
    );

    // 2. Invalid logical destination format -> permanently_failed (invalid_destination)
    const badDest = harness.engine.enqueueForProvider({
      providerType: SPLUNK_HEC_PROVIDER_TYPE,
      destinationUrl: 'https://hec.splunk.example.com:8088/services/collector/event',
      destinationHost: 'hec.splunk.example.com',
      destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
      eventType: 'assessment.completed',
      data: { assessmentId: 'asmt_bad_dest' },
    });

    // 3. Unknown integration ID -> permanently_failed (invalid_destination)
    const unknownDest = harness.engine.enqueueForProvider({
      providerType: SPLUNK_HEC_PROVIDER_TYPE,
      destinationUrl: 'splunk-hec://splk_deadbeefdeadbeefdeadbeef',
      destinationHost: 'hec.splunk.example.com',
      destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
      eventType: 'assessment.completed',
      data: { assessmentId: 'asmt_unknown' },
    });

    // 4. Disabled integration -> cancelled (worker_cancelled)
    const disabledId = seedSplunkIntegration(harness.db, harness.vault, {
      enabled: false,
      name: 'Disabled Splunk',
    });
    const disabledEnq = harness.engine.enqueueForProvider({
      providerType: SPLUNK_HEC_PROVIDER_TYPE,
      destinationUrl: buildSplunkLogicalDestination(disabledId),
      destinationHost: 'hec.splunk.example.com',
      destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
      eventType: 'assessment.completed',
      data: { assessmentId: 'asmt_disabled' },
    });

    await drainQueue(harness.engine);
    assert.equal(
      harness.engine.getDeliveryDetail(badDest.delivery.id)?.status,
      'permanently_failed'
    );
    assert.equal(
      harness.engine.getDeliveryDetail(badDest.delivery.id)?.failureCategory,
      'invalid_destination'
    );
    assert.equal(
      harness.engine.getDeliveryDetail(unknownDest.delivery.id)?.status,
      'permanently_failed'
    );
    assert.equal(
      harness.engine.getDeliveryDetail(unknownDest.delivery.id)?.failureCategory,
      'invalid_destination'
    );
    assert.equal(
      harness.engine.getDeliveryDetail(disabledEnq.delivery.id)?.status,
      'cancelled'
    );
    assert.equal(
      harness.engine.getDeliveryDetail(disabledEnq.delivery.id)?.failureCategory,
      'worker_cancelled'
    );

    // 5. Payload size (> 64 KB) and malformed timestamp validation directly against provider
    const validId = seedSplunkIntegration(harness.db, harness.vault);
    const invalidTsRes = await harness.provider.deliver({
      deliveryId: 'dlv_ts_bad',
      destinationUrl: buildSplunkLogicalDestination(validId),
      destinationHost: 'hec.splunk.example.com',
      eventId: 'evt_ts_bad',
      eventType: 'assessment.completed',
      schemaVersion: '1.0.0',
      idempotencyKey: null,
      attemptNumber: 1,
      payloadJson: JSON.stringify({
        eventId: 'evt_ts_bad',
        eventType: 'assessment.completed',
        eventTimestamp: 'not-a-valid-timestamp',
        productId: 'SoVaEye',
        metadata: {},
        data: { assessmentId: 'a_bad_ts' },
        schemaVersion: '1.0.0',
      }),
      timeoutMs: 2000,
      maxResponseBytes: 16384,
    });
    assert.equal(invalidTsRes.success, false);
    assert.equal(invalidTsRes.failureCategory, 'invalid_payload');

    // Construct an oversized normalized HEC payload exceeding 64 KB
    const oversizedFields: Record<string, string> = {};
    for (let i = 0; i < 25; i++) {
      oversizedFields[`blob_${i}`] = 'X'.repeat(3_500);
    }
    const oversizedRes = await harness.provider.deliver({
      deliveryId: 'dlv_oversized',
      destinationUrl: buildSplunkLogicalDestination(validId),
      destinationHost: 'hec.splunk.example.com',
      eventId: 'evt_oversized',
      eventType: 'finding.created',
      schemaVersion: '1.0.0',
      idempotencyKey: null,
      attemptNumber: 1,
      payloadJson: JSON.stringify({
        eventId: 'evt_oversized',
        eventType: 'finding.created',
        eventTimestamp: '2026-12-07T04:20:00.000Z',
        productId: 'SoVaEye',
        severity: 'high',
        metadata: {},
        data: {
          findingId: 'fnd_big',
          title: 'Oversized evidence test',
          evidence: oversizedFields,
        },
        schemaVersion: '1.0.0',
      }),
      timeoutMs: 2000,
      maxResponseBytes: 16384,
    });
    assert.equal(oversizedRes.success, false);
    assert.equal(oversizedRes.failureCategory, 'invalid_payload');
    assert.ok(SPLUNK_MAX_PAYLOAD_BYTES === 65_536);

    // 6. Existing Stage 8O-A idempotency deduplication works identically for Splunk HEC
    const first = harness.engine.enqueueForProvider({
      providerType: SPLUNK_HEC_PROVIDER_TYPE,
      destinationUrl: buildSplunkLogicalDestination(validId),
      destinationHost: 'hec.splunk.example.com',
      destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
      eventType: 'assessment.completed',
      idempotencyKey: 'splunk:dedup:001',
      data: { assessmentId: 'asmt_dedup' },
    });
    const second = harness.engine.enqueueForProvider({
      providerType: SPLUNK_HEC_PROVIDER_TYPE,
      destinationUrl: buildSplunkLogicalDestination(validId),
      destinationHost: 'hec.splunk.example.com',
      destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
      eventType: 'assessment.completed',
      idempotencyKey: 'splunk:dedup:001',
      data: { assessmentId: 'asmt_dedup' },
    });
    assert.equal(first.deduplicated, false);
    assert.equal(second.deduplicated, true);
    assert.equal(second.delivery.id, first.delivery.id);
  } finally {
    harness.db.close();
  }
});

test('Stage 8O-C Phase C [8]: Runtime registers SplunkHecProvider alongside Generic HTTPS Webhook and Slack Incoming Webhook without regression or private-policy bleed', async () => {
  const seenProviders: string[] = [];
  const runtime = createOperationalRuntime(
    {
      NODE_ENV: 'development',
      SOVAEYE_DB_PATH: ':memory:',
      SOVAEYE_OPERATOR_PASSCODE: 'test-passcode-1234',
      SOVAEYE_PROVIDER_SECRET_KEY: TEST_VAULT_KEY_HEX,
      SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
      SOVAEYE_DELIVERY_ALLOWED_HOSTS: 'hooks.example.com',
      SOVAEYE_SPLUNK_ALLOWED_HOSTS: 'hec.splunk.example.com',
      SOVAEYE_SPLUNK_ALLOWED_INTERNAL_HOSTS: 'splunk-hec.corp.internal',
      SOVAEYE_SPLUNK_ALLOWED_PRIVATE_CIDRS: '10.20.4.0/24',
    },
    {
      slackDnsResolver: makeDnsResolver({
        'hooks.slack.com': { v4: ['54.192.1.10'] },
      }),
      slackTransport: makeMockTransport((opts) => {
        seenProviders.push(`slack:${opts.originalHostname}:${opts.pinnedAddress.address}`);
        return {
          statusCode: 200,
          headers: { 'content-type': 'text/plain' },
          setCookieHeaders: [],
          body: 'ok',
          truncated: false,
          connectedAddress: opts.pinnedAddress.address,
        };
      }),
      splunkDnsResolver: makeDnsResolver({
        'splunk-hec.corp.internal': { v4: ['10.20.4.15'] },
      }),
      splunkTransport: makeMockTransport((opts) => {
        seenProviders.push(`splunk:${opts.originalHostname}:${opts.pinnedAddress.address}`);
        return {
          statusCode: 200,
          headers: { 'content-type': 'application/json' },
          setCookieHeaders: [],
          body: '{"text":"Success","code":0}',
          truncated: false,
          connectedAddress: opts.pinnedAddress.address,
        };
      }),
    }
  );

  try {
    // Verify all 3 providers are registered on the single shared DeliveryEngine
    assert.ok(runtime.deliveryEngine.getProvider('generic_https_webhook'));
    assert.ok(runtime.deliveryEngine.getProvider('slack_incoming_webhook'));
    assert.ok(runtime.deliveryEngine.getProvider('splunk_hec'));

    // Seed an approved internal Splunk integration & enqueue via enqueueForProvider
    const vault = new ProviderSecretVault(() => ({
      SOVAEYE_PROVIDER_SECRET_KEY: TEST_VAULT_KEY_HEX,
    }));
    const splunkId = seedSplunkIntegration(runtime.db, vault, {
      hecEndpointUrl: 'https://splunk-hec.corp.internal:8088/services/collector/event',
      destinationScope: 'approved_internal_https',
    });
    const splunkEnq = runtime.deliveryEngine.enqueueForProvider({
      providerType: SPLUNK_HEC_PROVIDER_TYPE,
      destinationUrl: buildSplunkLogicalDestination(splunkId),
      destinationHost: 'splunk-hec.corp.internal',
      destinationRef: 'https://splunk-hec.corp.internal:8088/services/collector/event',
      eventType: 'assessment.completed',
      data: { assessmentId: 'asmt_coexist_splunk' },
    });

    // Create Slack integration and dispatch an event through existing Stage 8O-B flow
    const slackCreated = runtime.slackIntegrations.createIntegration(
      {
        name: 'Coexistence Slack',
        webhookUrl: TEST_SLACK_WEBHOOK_URL,
        subscriptions: ['assessment.completed'],
      },
      'operator-test'
    );
    const slackDispatch = runtime.slackIntegrations.dispatchEvent({
      eventType: 'assessment.completed',
      eventId: 'evt_coexist_slack',
      severity: 'info',
      data: { assessmentId: 'asmt_coexist_slack', findingsCount: 1 },
    });
    assert.equal(slackDispatch.enqueuedCount, 1);

    // Generic webhook provider still rejects internal Splunk host (zero private-policy bleed)
    assert.throws(
      () =>
        runtime.deliveryEngine.enqueue({
          destinationUrl: 'https://splunk-hec.corp.internal:8088/services/collector/event',
          eventType: 'assessment.completed',
          data: { assessmentId: 'asmt_bleed_check' },
        }),
      (err: unknown) =>
        err instanceof DeliveryError &&
        err.failureCategory === 'ssrf_policy_rejected'
    );

    await runtime.deliveryEngine.processBatchOnce();

    assert.equal(
      runtime.deliveryEngine.getDeliveryDetail(splunkEnq.delivery.id)?.status,
      'delivered'
    );
    assert.equal(
      runtime.deliveryEngine.getDeliveryDetail(slackDispatch.deliveryIds[0]!)
        ?.status,
      'delivered'
    );
    assert.ok(seenProviders.includes('splunk:splunk-hec.corp.internal:10.20.4.15'));
    assert.ok(seenProviders.includes('slack:hooks.slack.com:54.192.1.10'));
    assert.ok(slackCreated.id.startsWith('slk_'));
  } finally {
    await runtime.shutdown('test_complete');
  }

  // Also verify GenericHttpsWebhookProvider standalone regression alongside SplunkHecProvider on one DeliveryEngine
  const db = new OperationalDatabase({ dbPath: ':memory:' });
  const auditLog = new AuditLogService(db);
  const vault = new ProviderSecretVault(() => ({
    SOVAEYE_PROVIDER_SECRET_KEY: TEST_VAULT_KEY_HEX,
  }));
  const called: string[] = [];
  const sharedTransport = makeMockTransport((opts) => {
    called.push(opts.originalHostname);
    const isSlack = opts.originalHostname === 'hooks.slack.com';
    return {
      statusCode: 200,
      headers: { 'content-type': isSlack ? 'text/plain' : 'application/json' },
      setCookieHeaders: [],
      body: isSlack ? 'ok' : '{"text":"Success","code":0}',
      truncated: false,
      connectedAddress: opts.pinnedAddress.address,
    };
  });
  const sharedDns = makeDnsResolver({
    'hooks.example.com': { v4: ['93.184.216.34'] },
    'hooks.slack.com': { v4: ['54.192.1.10'] },
    'hec.splunk.example.com': { v4: ['93.184.216.35'] },
  });

  try {
    const engine = new DeliveryEngine({
      db,
      auditLog,
      config: makeDeliveryConfig(),
      dnsResolver: sharedDns,
      transport: sharedTransport,
    });
    const slackSvc = new SlackIntegrationService({
      db,
      vault,
      auditLog,
      deliveryEngine: engine,
      dnsResolver: sharedDns,
      transport: sharedTransport,
    });
    const splunkProvider = new SplunkHecProvider({
      credentialResolver: new SqliteSplunkCredentialResolver(db, vault),
      envProvider: () => ({ SOVAEYE_SPLUNK_ALLOWED_HOSTS: 'hec.splunk.example.com' }),
      dnsResolver: sharedDns,
      transport: sharedTransport,
    });
    engine.registerProvider(splunkProvider);

    const genericEnq = engine.enqueue({
      destinationUrl: 'https://hooks.example.com/events',
      eventType: 'assessment.completed',
      data: { assessmentId: 'asmt_generic_ok' },
    });
    slackSvc.createIntegration({
      name: 'Regression Slack',
      webhookUrl: TEST_SLACK_WEBHOOK_URL,
      subscriptions: ['assessment.completed'],
    });
    const slackRes = slackSvc.dispatchEvent({
      eventType: 'assessment.completed',
      eventId: 'evt_reg_slack',
      data: { assessmentId: 'asmt_slack_ok' },
    });
    const splunkId = seedSplunkIntegration(db, vault);
    const splunkEnq = engine.enqueueForProvider({
      providerType: SPLUNK_HEC_PROVIDER_TYPE,
      destinationUrl: buildSplunkLogicalDestination(splunkId),
      destinationHost: 'hec.splunk.example.com',
      destinationRef: 'https://hec.splunk.example.com:8088/services/collector/event',
      eventType: 'assessment.completed',
      data: { assessmentId: 'asmt_splunk_ok' },
    });

    await drainQueue(engine);
    assert.equal(engine.getDeliveryDetail(genericEnq.delivery.id)?.status, 'delivered');
    assert.equal(engine.getDeliveryDetail(slackRes.deliveryIds[0]!)?.status, 'delivered');
    assert.equal(engine.getDeliveryDetail(splunkEnq.delivery.id)?.status, 'delivered');
    assert.ok(called.includes('hooks.example.com'));
    assert.ok(called.includes('hooks.slack.com'));
    assert.ok(called.includes('hec.splunk.example.com'));
  } finally {
    db.close();
  }
});
