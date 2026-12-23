import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import { ProviderSecretVault, SecretVaultError } from '../../ai/secretVault.ts';
import { OperatorAuthService } from '../../infrastructure/operatorAuth.ts';
import {
  SafeNetworkError,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type PinnedTransportRequestOptions,
  type PinnedTransportResponse,
} from '../../network/safeHttpClient.ts';
import { AuditLogService } from '../../ops/auditLog.ts';
import { OperationalDatabase } from '../../ops/database.ts';
import { DeliveryEngine } from '../delivery/deliveryEngine.ts';
import { loadDeliveryEngineConfig } from '../delivery/deliveryConfig.ts';
import { createSplunkAdminRouter } from './splunkAdminRouter.ts';
import { SplunkIntegrationService } from './splunkIntegrationService.ts';
import {
  SPLUNK_ALLOWED_HOSTS_ENV_VAR,
  SPLUNK_ALLOWED_INTERNAL_HOSTS_ENV_VAR,
  SPLUNK_ALLOWED_PRIVATE_CIDRS_ENV_VAR,
  buildSplunkLogicalDestination,
  loadSplunkTrustedNetworkPolicy,
} from './splunkSecurity.ts';
import { SPLUNK_HEC_PROVIDER_TYPE, SplunkIntegrationError } from './types.ts';

const TEST_VAULT_KEY_HEX = crypto.randomBytes(32).toString('hex');
const TEST_TOKEN_A = '11111111-2222-3333-4444-555555555555';
const TEST_TOKEN_B = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
const TEST_TOKEN_ROTATED = '99999999-8888-7777-6666-555555555555';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeTestEnv(
  overrides: Record<string, string | undefined> = {}
): Record<string, string | undefined> {
  return {
    SOVAEYE_PROVIDER_SECRET_KEY: TEST_VAULT_KEY_HEX,
    [SPLUNK_ALLOWED_HOSTS_ENV_VAR]: 'splunk-hec.example.com,.splunkcloud.example.com',
    [SPLUNK_ALLOWED_INTERNAL_HOSTS_ENV_VAR]: 'splunk-hec.corp.internal',
    [SPLUNK_ALLOWED_PRIVATE_CIDRS_ENV_VAR]: '10.20.0.0/16',
    SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    ...overrides,
  };
}

function makeMockDns(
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
    async request(opts: PinnedTransportRequestOptions) {
      return await handler(opts);
    },
  };
}

function createSplunkHarness(options?: {
  dbPath?: string;
  env?: Record<string, string | undefined>;
  dnsResolver?: DnsResolverAdapter;
  transport?: PinnedTransportAdapter;
}) {
  const env = options?.env ?? makeTestEnv();
  const db = new OperationalDatabase({ dbPath: options?.dbPath ?? ':memory:' });
  const vault = new ProviderSecretVault(() => env);
  const auditLog = new AuditLogService(db);
  const deliveryEngine = new DeliveryEngine({
    db,
    auditLog,
    config: loadDeliveryEngineConfig(env),
    env,
  });
  const service = new SplunkIntegrationService({
    db,
    vault,
    auditLog,
    deliveryEngine,
    envProvider: () => env,
    dnsResolver:
      options?.dnsResolver ??
      makeMockDns({
        'splunk-hec.example.com': { v4: ['93.184.216.34'] },
        'hec.splunkcloud.example.com': { v4: ['93.184.216.35'] },
        'splunk-hec.corp.internal': { v4: ['10.20.4.15'] },
      }),
    transport: options?.transport,
  });

  return { db, vault, auditLog, deliveryEngine, service, env };
}

function generateSelfSignedCert(dir: string): { key: string; cert: string } {
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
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
      '/CN=splunk-hec.example.com',
    ],
    { stdio: 'ignore' }
  );
  return {
    key: fs.readFileSync(keyPath, 'utf8'),
    cert: fs.readFileSync(certPath, 'utf8'),
  };
}

describe('Stage 8O-C Phase D — Splunk Integration Management, Security & Controlled HEC Testing', () => {
  // =========================================================================
  // 1. Service & Persistence Tests
  // =========================================================================

  it('1. CRUD lifecycle, encrypted AES-256-GCM persistence, zero plaintext on disk, and restart survival', () => {
    const tmpDir = makeTempDir('sovaeye-splunk-phase-d-');
    const dbPath = path.join(tmpDir, 'sovaeye-phase-d.sqlite');

    try {
      const h1 = createSplunkHarness({ dbPath });
      try {
        // Create public HTTPS integration
        const created = h1.service.createIntegration(
          {
            name: 'SOC Primary Splunk HEC',
            description: 'Primary Splunk Enterprise collector',
            hecEndpointUrl: 'https://splunk-hec.example.com:8088/',
            hecToken: TEST_TOKEN_A,
            targetIndex: 'security_events',
            defaultSource: 'sovaeye:prod',
            hostOverride: 'sovaeye-node-01',
            enabled: true,
          },
          'operator-admin'
        );

        assert.match(created.id, /^splk_[a-f0-9]{32}$/);
        assert.equal(created.providerType, SPLUNK_HEC_PROVIDER_TYPE);
        assert.equal(
          created.hecEndpointUrl,
          'https://splunk-hec.example.com:8088/services/collector/event'
        );
        assert.equal(created.hecEndpointHost, 'splunk-hec.example.com');
        assert.equal(created.destinationScope, 'public_https');
        assert.equal(created.hasHecToken, true);
        assert.equal(created.hecTokenMaskedHint, '••••-5555');
        assert.equal(created.indexerAckEnabled, false);
        assert.equal(created.lastTestStatus, 'untested');
        assert.equal(created.enabled, true);

        // Public record must never contain raw token or encrypted columns
        const serializedRecord = JSON.stringify(created);
        assert.ok(!serializedRecord.includes(TEST_TOKEN_A));
        assert.ok(!serializedRecord.includes('ciphertext'));
        assert.ok(!serializedRecord.includes('authTag'));

        // Create approved internal HTTPS integration
        const internalCreated = h1.service.createIntegration(
          {
            name: 'Internal Corp Splunk HEC',
            hecEndpointUrl:
              'https://splunk-hec.corp.internal:8088/services/collector/event',
            hecToken: TEST_TOKEN_B,
            enabled: false,
          },
          'operator-admin'
        );
        assert.equal(internalCreated.destinationScope, 'approved_internal_https');
        assert.equal(internalCreated.enabled, false);

        // Verify raw SQLite columns store AES-256-GCM ciphertext/IV/authTag, NEVER plaintext
        const rawRow = h1.db
          .getConnection()
          .prepare(
            `SELECT hec_token_ciphertext, hec_token_iv, hec_token_auth_tag, hec_token_masked_hint
             FROM splunk_integrations WHERE id = ?`
          )
          .get(created.id) as {
          hec_token_ciphertext: string;
          hec_token_iv: string;
          hec_token_auth_tag: string;
          hec_token_masked_hint: string;
        };
        assert.ok(rawRow.hec_token_ciphertext.length >= 32);
        assert.equal(rawRow.hec_token_iv.length, 24); // 12 bytes hex
        assert.equal(rawRow.hec_token_auth_tag.length, 32); // 16 bytes hex
        assert.ok(!rawRow.hec_token_ciphertext.includes(TEST_TOKEN_A));
        assert.equal(h1.service.repository.decryptHecToken(created.id), TEST_TOKEN_A);

        // Verify zero plaintext token anywhere in SQLite database files on disk
        h1.db.getConnection().exec('PRAGMA wal_checkpoint(TRUNCATE);');
        for (const file of fs.readdirSync(tmpDir)) {
          const bytes = fs.readFileSync(path.join(tmpDir, file));
          assert.ok(
            !bytes.includes(Buffer.from(TEST_TOKEN_A, 'utf8')),
            `Plaintext token A leaked into ${file}`
          );
          assert.ok(
            !bytes.includes(Buffer.from(TEST_TOKEN_B, 'utf8')),
            `Plaintext token B leaked into ${file}`
          );
        }

        // Update metadata omitting hecToken preserves existing encrypted token & IV
        const updatedMeta = h1.service.updateIntegration(
          created.id,
          {
            name: 'SOC Primary Splunk HEC (Renamed)',
            description: 'Updated description',
          },
          'operator-admin'
        );
        assert.equal(updatedMeta.name, 'SOC Primary Splunk HEC (Renamed)');
        assert.equal(updatedMeta.hecTokenMaskedHint, '••••-5555');
        const rawAfterMetaUpdate = h1.db
          .getConnection()
          .prepare(
            'SELECT hec_token_iv, hec_token_ciphertext FROM splunk_integrations WHERE id = ?'
          )
          .get(created.id) as { hec_token_iv: string; hec_token_ciphertext: string };
        assert.equal(rawAfterMetaUpdate.hec_token_iv, rawRow.hec_token_iv);
        assert.equal(
          rawAfterMetaUpdate.hec_token_ciphertext,
          rawRow.hec_token_ciphertext
        );
        assert.equal(h1.service.repository.decryptHecToken(created.id), TEST_TOKEN_A);

        // Rotate HEC token explicitly -> fresh IV, new masked hint, test status reset to untested
        h1.service.repository.recordTestResult(created.id, {
          status: 'test_successful',
          testedAt: new Date().toISOString(),
          httpStatus: 200,
          hecCode: 0,
          latencyMs: 12,
          errorMessage: null,
        });
        assert.equal(
          h1.service.getIntegration(created.id).lastTestStatus,
          'test_successful'
        );

        const rotated = h1.service.updateIntegration(
          created.id,
          { hecToken: TEST_TOKEN_ROTATED },
          'operator-admin'
        );
        assert.equal(rotated.hecTokenMaskedHint, '••••-5555');
        assert.equal(rotated.lastTestStatus, 'untested');
        const rawAfterRotate = h1.db
          .getConnection()
          .prepare(
            'SELECT hec_token_iv, hec_token_ciphertext FROM splunk_integrations WHERE id = ?'
          )
          .get(created.id) as { hec_token_iv: string; hec_token_ciphertext: string };
        assert.notEqual(rawAfterRotate.hec_token_iv, rawRow.hec_token_iv);
        assert.notEqual(
          rawAfterRotate.hec_token_ciphertext,
          rawRow.hec_token_ciphertext
        );
        assert.equal(
          h1.service.repository.decryptHecToken(created.id),
          TEST_TOKEN_ROTATED
        );

        // Enable / disable toggles
        const disabled = h1.service.setEnabled(created.id, false, 'operator-admin');
        assert.equal(disabled.enabled, false);
        const reEnabled = h1.service.setEnabled(created.id, true, 'operator-admin');
        assert.equal(reEnabled.enabled, true);

        // Enqueue a pending delivery for internalCreated, then delete internalCreated -> delivery cancelled
        const queuedForDelete = h1.deliveryEngine.enqueueForProvider(
          {
            providerType: SPLUNK_HEC_PROVIDER_TYPE,
            destinationUrl: buildSplunkLogicalDestination(internalCreated.id),
            destinationHost: internalCreated.hecEndpointHost,
            destinationRef: internalCreated.hecEndpointUrl,
            eventType: 'finding.created',
            eventId: 'evt_del_cancel_1',
            data: { title: 'Pending before delete' },
          },
          'operator-admin'
        );
        assert.equal(queuedForDelete.delivery.status, 'queued');

        const deleted = h1.service.deleteIntegration(
          internalCreated.id,
          'operator-admin'
        );
        assert.equal(deleted.id, internalCreated.id);
        assert.throws(
          () => h1.service.getIntegration(internalCreated.id),
          (err: unknown) =>
            err instanceof SplunkIntegrationError && err.statusCode === 404
        );
        const deliveryAfterDelete = h1.deliveryEngine.getDeliveryDetail(
          queuedForDelete.delivery.id
        );
        assert.equal(deliveryAfterDelete?.status, 'cancelled');
      } finally {
        h1.db.close();
      }

      // Reopen SQLite file (simulated server restart) and verify full persistence
      const h2 = createSplunkHarness({ dbPath });
      try {
        const persistedList = h2.service.listIntegrations();
        assert.equal(persistedList.length, 1);
        assert.equal(persistedList[0].name, 'SOC Primary Splunk HEC (Renamed)');
        assert.equal(
          h2.service.repository.decryptHecToken(persistedList[0].id),
          TEST_TOKEN_ROTATED
        );
      } finally {
        h2.db.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('2. Rejects invalid tokens, invalid endpoints, unauthorized private destinations, useACK=1, and unconfigured SecretVault', () => {
    const h = createSplunkHarness();
    try {
      // Invalid tokens
      assert.throws(
        () =>
          h.service.createIntegration({
            name: 'Bad Token Short',
            hecEndpointUrl: 'https://splunk-hec.example.com:8088',
            hecToken: 'short',
          }),
        (err: unknown) =>
          err instanceof SplunkIntegrationError &&
          err.code === 'SPLUNK_HEC_TOKEN_INVALID'
      );
      assert.throws(
        () =>
          h.service.createIntegration({
            name: 'Bad Token Prefix',
            hecEndpointUrl: 'https://splunk-hec.example.com:8088',
            hecToken: `Splunk ${TEST_TOKEN_A}`,
          }),
        (err: unknown) =>
          err instanceof SplunkIntegrationError &&
          err.code === 'SPLUNK_HEC_TOKEN_INVALID'
      );

      // Invalid endpoints (HTTP, arbitrary path, query string, raw IP literal)
      for (const badUrl of [
        'http://splunk-hec.example.com:8088/services/collector/event',
        'https://splunk-hec.example.com:8088/services/collector/raw',
        'https://splunk-hec.example.com:8088/services/collector/event?channel=1',
        'https://10.20.4.15:8088/services/collector/event',
        'https://169.254.169.254/services/collector/event',
      ]) {
        assert.throws(
          () =>
            h.service.createIntegration({
              name: 'Bad Endpoint',
              hecEndpointUrl: badUrl,
              hecToken: TEST_TOKEN_A,
            }),
          (err: unknown) => err instanceof SplunkIntegrationError,
          `Expected ${badUrl} to be rejected`
        );
      }

      // Unauthorized private destination (not in SOVAEYE_SPLUNK_ALLOWED_INTERNAL_HOSTS)
      assert.throws(
        () =>
          h.service.createIntegration({
            name: 'Unapproved Private',
            hecEndpointUrl:
              'https://unapproved.corp.internal:8088/services/collector/event',
            hecToken: TEST_TOKEN_A,
          }),
        (err: unknown) =>
          err instanceof SplunkIntegrationError &&
          err.code === 'SPLUNK_HOST_NOT_ALLOWLISTED'
      );

      // useACK=1 / indexerAckEnabled=true strictly rejected
      assert.throws(
        () =>
          h.service.createIntegration({
            name: 'Ack Enabled Rejected',
            hecEndpointUrl: 'https://splunk-hec.example.com:8088',
            hecToken: TEST_TOKEN_A,
            indexerAckEnabled: true,
          }),
        (err: unknown) =>
          err instanceof SplunkIntegrationError &&
          err.code === 'SPLUNK_USE_ACK_UNSUPPORTED'
      );
      assert.throws(
        () =>
          h.service.createIntegration({
            name: 'UseAck 1 Rejected',
            hecEndpointUrl: 'https://splunk-hec.example.com:8088',
            hecToken: TEST_TOKEN_A,
            useACK: 1,
          }),
        (err: unknown) =>
          err instanceof SplunkIntegrationError &&
          err.code === 'SPLUNK_USE_ACK_UNSUPPORTED'
      );
    } finally {
      h.db.close();
    }

    // Fail-closed when SOVAEYE_PROVIDER_SECRET_KEY is missing
    const hNoVault = createSplunkHarness({
      env: makeTestEnv({ SOVAEYE_PROVIDER_SECRET_KEY: '' }),
    });
    try {
      assert.throws(
        () =>
          hNoVault.service.createIntegration({
            name: 'No Vault Key',
            hecEndpointUrl: 'https://splunk-hec.example.com:8088',
            hecToken: TEST_TOKEN_A,
          }),
        (err: unknown) => err instanceof SecretVaultError && err.statusCode === 503
      );
    } finally {
      hNoVault.db.close();
    }
  });

  // =========================================================================
  // 2. Controlled HEC Connection Tests (All 12 Required Scenarios)
  // =========================================================================

  it('3. Controlled HEC connection tests: 200+code:0, non-zero HEC code, 401/403, redirect, timeout, DNS failure, policy rejection, disabled preservation, zero operational findings', async () => {
    const capturedRequests: PinnedTransportRequestOptions[] = [];
    let mockMode:
      | 'success'
      | 'hec_code_6'
      | 'auth_401'
      | 'token_disabled_403'
      | 'redirect_302'
      | 'timeout'
      | 'error_with_token_leak' = 'success';

    const transport = makeMockTransport(async (req) => {
      capturedRequests.push(req);
      if (mockMode === 'timeout') {
        throw new SafeNetworkError(
          'REQUEST_TIMEOUT',
          504,
          'Request timed out.',
          'Timed out contacting Splunk HEC'
        );
      }
      if (mockMode === 'error_with_token_leak') {
        throw new SafeNetworkError(
          'CONNECTION_FAILED',
          502,
          `Connection error echoing ${TEST_TOKEN_A}`,
          `Upstream refused Authorization: Splunk ${TEST_TOKEN_A}`
        );
      }
      const makeResp = (
        statusCode: number,
        body: string,
        headers: Record<string, string> = {}
      ): PinnedTransportResponse => ({
        statusCode,
        headers,
        setCookieHeaders: [],
        body,
        truncated: false,
        connectedAddress: '93.184.216.34',
      });
      switch (mockMode) {
        case 'success':
          return makeResp(200, JSON.stringify({ text: 'Success', code: 0 }));
        case 'hec_code_6':
          return makeResp(200, JSON.stringify({ text: 'Invalid data format', code: 6 }));
        case 'auth_401':
          return makeResp(401, JSON.stringify({ text: 'Invalid token', code: 4 }));
        case 'token_disabled_403':
          return makeResp(403, JSON.stringify({ text: 'Token disabled', code: 1 }));
        case 'redirect_302':
          return makeResp(302, '', { location: 'https://evil.example.net/steal' });
      }
    });

    const dynamicEnv = makeTestEnv();
    const h = createSplunkHarness({ env: dynamicEnv, transport });
    try {
      const integ = h.service.createIntegration(
        {
          name: 'Controlled Test HEC',
          hecEndpointUrl: 'https://splunk-hec.example.com:8088',
          hecToken: TEST_TOKEN_A,
          targetIndex: 'secops',
          defaultSource: 'sovaeye:test',
          enabled: false, // Deliberately disabled to verify test does NOT silently enable it!
        },
        'operator-admin'
      );

      // (a) HTTP 200 + code: 0 -> success, uses Stage 7C safeHttpRequest, synthetic healthcheck only, disabled stays false
      mockMode = 'success';
      const rOk = await h.service.testConnection(integ.id, 'operator-admin');
      assert.equal(rOk.success, true);
      assert.equal(rOk.status, 'test_successful');
      assert.equal(rOk.httpStatus, 200);
      assert.equal(rOk.hecCode, 0);
      assert.equal(rOk.destinationScope, 'public_https');
      assert.equal(h.service.getIntegration(integ.id).enabled, false);
      assert.equal(capturedRequests.length, 1);
      assert.equal(capturedRequests[0].pinnedAddress.address, '93.184.216.34');
      assert.equal(capturedRequests[0].headers['Authorization'], `Splunk ${TEST_TOKEN_A}`);
      assert.ok(!capturedRequests[0].url.toString().includes(TEST_TOKEN_A));
      const sentBody = JSON.parse(String(capturedRequests[0].body));
      assert.equal(sentBody.sourcetype, 'sovaeye:security:healthcheck');
      assert.equal(sentBody.index, 'secops');
      assert.equal(sentBody.source, 'sovaeye:test');
      assert.equal(sentBody.event.event_type, 'integration.connection_test');
      assert.equal(sentBody.event.details.indexer_ack_mode, 'useACK=0');
      assert.ok(!JSON.stringify(sentBody).includes(TEST_TOKEN_A));
      // Verify connection test did NOT enqueue operational delivery or create finding rows
      assert.equal(h.service.listDeliveriesForIntegration(integ.id).total, 0);
      const findingsRow = h.db
        .getConnection()
        .prepare('SELECT COUNT(*) AS cnt FROM assessment_findings')
        .get() as { cnt: number };
      assert.equal(findingsRow.cnt, 0);

      // (b) HTTP 200 + non-zero HEC code 6 -> failure
      mockMode = 'hec_code_6';
      const rCode6 = await h.service.testConnection(integ.id, 'operator-admin');
      assert.equal(rCode6.success, false);
      assert.equal(rCode6.status, 'invalid_configuration');
      assert.equal(rCode6.httpStatus, 200);
      assert.equal(rCode6.hecCode, 6);

      // (c) Auth failure HTTP 401 code 4 -> invalid_token
      mockMode = 'auth_401';
      const r401 = await h.service.testConnection(integ.id, 'operator-admin');
      assert.equal(r401.success, false);
      assert.equal(r401.status, 'invalid_token');
      assert.equal(r401.httpStatus, 401);
      assert.equal(r401.hecCode, 4);

      // (d) Token disabled HTTP 403 code 1 -> token_disabled
      mockMode = 'token_disabled_403';
      const r403 = await h.service.testConnection(integ.id, 'operator-admin');
      assert.equal(r403.success, false);
      assert.equal(r403.status, 'token_disabled');
      assert.equal(r403.httpStatus, 403);
      assert.equal(r403.hecCode, 1);

      // (e) Redirect HTTP 302 -> redirect_rejected
      mockMode = 'redirect_302';
      const r302 = await h.service.testConnection(integ.id, 'operator-admin');
      assert.equal(r302.success, false);
      assert.equal(r302.status, 'redirect_rejected');
      assert.equal(r302.failureCategory, 'redirect_rejected');

      // (f) Timeout -> timeout
      mockMode = 'timeout';
      const rTimeout = await h.service.testConnection(integ.id, 'operator-admin');
      assert.equal(rTimeout.success, false);
      assert.equal(rTimeout.status, 'timeout');
      assert.equal(rTimeout.failureCategory, 'network_timeout');

      // (g) Error echoing HEC token -> strictly scrubbed in response, DB, and audit log
      mockMode = 'error_with_token_leak';
      const rLeak = await h.service.testConnection(integ.id, 'operator-admin');
      assert.equal(rLeak.success, false);
      assert.ok(!JSON.stringify(rLeak).includes(TEST_TOKEN_A));
      assert.ok(
        !(h.service.getIntegration(integ.id).lastTestError ?? '').includes(
          TEST_TOKEN_A
        )
      );

      // (h) Server network policy rejection (host removed from server allowlist after creation)
      const countBeforePolicyBlock = capturedRequests.length;
      dynamicEnv[SPLUNK_ALLOWED_HOSTS_ENV_VAR] = 'other-approved.example.com';
      const rPolicy = await h.service.testConnection(integ.id, 'operator-admin');
      assert.equal(rPolicy.success, false);
      assert.equal(rPolicy.status, 'ssrf_blocked');
      assert.equal(rPolicy.failureCategory, 'ssrf_policy_rejected');
      assert.equal(capturedRequests.length, countBeforePolicyBlock); // Zero outbound socket call

      // Verify all audit events contain zero plaintext HEC tokens
      const auditEvents = h.auditLog.list({
        actionPrefix: 'splunk_integration.',
        limit: 100,
      });
      assert.ok(auditEvents.length >= 16);
      assert.ok(!JSON.stringify(auditEvents).includes(TEST_TOKEN_A));
    } finally {
      h.db.close();
    }

    // (i) DNS resolution failure
    const hDnsFail = createSplunkHarness({
      dnsResolver: makeMockDns({}),
      transport,
    });
    try {
      const integ = hDnsFail.service.createIntegration({
        name: 'DNS Failure HEC',
        hecEndpointUrl: 'https://splunk-hec.example.com:8088',
        hecToken: TEST_TOKEN_A,
      });
      const rDns = await hDnsFail.service.testConnection(integ.id, 'operator-admin');
      assert.equal(rDns.success, false);
      assert.equal(rDns.status, 'network_error');
      assert.equal(rDns.failureCategory, 'dns_failure');
    } finally {
      hDnsFail.db.close();
    }
  });

  it('4. Controlled HEC connection test enforces Stage 7C SSRF guard and rejects real self-signed TLS certificate', async () => {
    const certDir = makeTempDir('sovaeye-splunk-tls-test-');
    const { key, cert } = generateSelfSignedCert(certDir);

    const tlsServer = https.createServer({ key, cert }, (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ text: 'Success', code: 0 }));
    });

    await new Promise<void>((resolve) => tlsServer.listen(0, '127.0.0.1', resolve));
    const addr = tlsServer.address();
    assert.ok(addr && typeof addr === 'object');
    const port = addr.port;

    // 4a. DNS resolution to loopback 127.0.0.1 is blocked immediately by Stage 7C SSRF guard
    const hLoopback = createSplunkHarness({
      env: makeTestEnv({
        [SPLUNK_ALLOWED_HOSTS_ENV_VAR]: 'splunk-hec.example.com',
      }),
      dnsResolver: makeMockDns({
        'splunk-hec.example.com': { v4: ['127.0.0.1'] },
      }),
    });

    try {
      const integ = hLoopback.service.createIntegration({
        name: 'Loopback Rebinding Guard Test',
        hecEndpointUrl: `https://splunk-hec.example.com:${port}/services/collector/event`,
        hecToken: TEST_TOKEN_A,
      });
      const rebindRes = await hLoopback.service.testConnection(
        integ.id,
        'operator-admin'
      );
      assert.equal(rebindRes.success, false);
      assert.equal(rebindRes.status, 'ssrf_blocked');
      assert.equal(rebindRes.failureCategory, 'ssrf_policy_rejected');
    } finally {
      hLoopback.db.close();
    }

    // 4b. Real self-signed TLS certificate handshake fails closed with tls_error
    const hTls = createSplunkHarness({
      dnsResolver: makeMockDns({
        'splunk-hec.example.com': { v4: ['93.184.216.34'] },
      }),
      transport: makeMockTransport(async (req) => {
        return await new Promise<PinnedTransportResponse>((resolve, reject) => {
          const clientReq = https.request(
            {
              host: '127.0.0.1',
              port,
              path: req.url.pathname,
              method: req.method,
              servername: req.url.hostname,
              rejectUnauthorized: true,
              headers: req.headers,
            },
            (res) => {
              const chunks: Buffer[] = [];
              res.on('data', (c: Buffer) => chunks.push(c));
              res.on('end', () => {
                const body = Buffer.concat(chunks).toString('utf8');
                resolve({
                  statusCode: res.statusCode ?? 0,
                  headers: {},
                  setCookieHeaders: [],
                  body,
                  truncated: false,
                  connectedAddress: '93.184.216.34',
                });
              });
            }
          );
          clientReq.on('error', (err) => {
            reject(
              new SafeNetworkError(
                'CONNECTION_FAILED',
                502,
                'TLS certificate verification failed for the target server.',
                `TLS error: ${err.message}`
              )
            );
          });
          if (req.body) clientReq.write(req.body);
          clientReq.end();
        });
      }),
    });

    try {
      const integ = hTls.service.createIntegration({
        name: 'Self-Signed TLS Test',
        hecEndpointUrl: `https://splunk-hec.example.com:${port}/services/collector/event`,
        hecToken: TEST_TOKEN_A,
      });
      const tlsRes = await hTls.service.testConnection(integ.id, 'operator-admin');
      assert.equal(tlsRes.success, false);
      assert.equal(tlsRes.status, 'tls_error');
      assert.equal(tlsRes.failureCategory, 'tls_validation_failed');
      assert.ok(!JSON.stringify(tlsRes).includes(TEST_TOKEN_A));
    } finally {
      hTls.db.close();
      await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
      fs.rmSync(certDir, { recursive: true, force: true });
    }
  });

  // =========================================================================
  // 3. Authenticated Admin REST API Security & Isolation Tests
  // =========================================================================

  it('5. Authenticated Admin API enforces operator auth, rejects policy smuggling, hides secrets, audits actions, and isolates delivery history per integration', async () => {
    const h = createSplunkHarness({
      transport: makeMockTransport(() => ({
        statusCode: 200,
        headers: {},
        setCookieHeaders: [],
        body: JSON.stringify({ text: 'Success', code: 0 }),
        truncated: false,
        connectedAddress: '93.184.216.34',
      })),
    });
    const operatorAuth = new OperatorAuthService({ db: h.db });
    // Ensure isolated test does not depend on process.env.SOVAEYE_OPERATOR_PASSCODE
    const prevEnvPass = process.env.SOVAEYE_OPERATOR_PASSCODE;
    delete process.env.SOVAEYE_OPERATOR_PASSCODE;

    const app = express();
    app.use(express.json({ limit: '1mb' }));
    app.use(
      '/api/integrations/splunk',
      createSplunkAdminRouter({
        splunkIntegrations: h.service,
        requireOperator: (req, res) => {
          const session = operatorAuth.verifyBearerHeader(
            req.headers.authorization
          );
          if (!session) {
            h.auditLog.record({
              actorId: 'anonymous',
              action: 'auth.unauthorized_access',
              targetResource: `${req.method} ${req.originalUrl}`,
              outcome: 'denied',
            });
            res.status(401).json({
              error: 'Operator authentication required.',
              code: 'AUTHENTICATION_REQUIRED',
            });
            return null;
          }
          return session;
        },
      })
    );

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // 1. Unauthenticated requests rejected with 401
      const unauthGet = await fetch(`${baseUrl}/api/integrations/splunk`);
      assert.equal(unauthGet.status, 401);
      const unauthPost = await fetch(`${baseUrl}/api/integrations/splunk`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Unauth',
          hecEndpointUrl: 'https://splunk-hec.example.com:8088',
          hecToken: TEST_TOKEN_A,
        }),
      });
      assert.equal(unauthPost.status, 401);

      // 2. Invalid / forged Bearer token rejected with 401
      const badTokenRes = await fetch(`${baseUrl}/api/integrations/splunk`, {
        headers: { Authorization: 'Bearer forged-non-admin-token-1234567890abcdef' },
      });
      assert.equal(badTokenRes.status, 401);

      // 3. Authenticate as valid operator (single-operator model)
      const session = operatorAuth.claimInitialPasscode(
        'operator-admin',
        'AdminPhaseDPasscode!2026',
        '127.0.0.1'
      );
      const authHeaders = {
        Authorization: `Bearer ${session.token}`,
        'Content-Type': 'application/json',
      };

      // 4. Reject client-supplied network policy override (server policy only!)
      const policySmuggle = await fetch(`${baseUrl}/api/integrations/splunk`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          name: 'Smuggled Policy',
          hecEndpointUrl: 'https://splunk-hec.example.com:8088',
          hecToken: TEST_TOKEN_A,
          allowedPrivateIpv4Cidrs: ['10.0.0.0/8'],
        }),
      });
      assert.equal(policySmuggle.status, 400);
      const smuggleBody = (await policySmuggle.json()) as { code: string };
      assert.equal(smuggleBody.code, 'SPLUNK_SERVER_POLICY_ONLY');

      // 5. Reject useACK=1 via API
      const useAckRes = await fetch(`${baseUrl}/api/integrations/splunk`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          name: 'UseAck Rejected',
          hecEndpointUrl: 'https://splunk-hec.example.com:8088',
          hecToken: TEST_TOKEN_A,
          indexerAckEnabled: true,
        }),
      });
      assert.equal(useAckRes.status, 400);

      // 6. Create two integrations via API and verify secrets NEVER returned
      const createA = await fetch(`${baseUrl}/api/integrations/splunk`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          name: 'Splunk Alpha',
          hecEndpointUrl: 'https://splunk-hec.example.com:8088',
          hecToken: TEST_TOKEN_A,
          targetIndex: 'alpha_idx',
        }),
      });
      assert.equal(createA.status, 201);
      const rawCreateAText = await createA.text();
      assert.ok(!rawCreateAText.includes(TEST_TOKEN_A));
      assert.ok(!rawCreateAText.includes('hec_token_ciphertext'));
      const integA = JSON.parse(rawCreateAText).integration;

      const createB = await fetch(`${baseUrl}/api/integrations/splunk`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          name: 'Splunk Beta',
          hecEndpointUrl: 'https://hec.splunkcloud.example.com:8088',
          hecToken: TEST_TOKEN_B,
          targetIndex: 'beta_idx',
        }),
      });
      assert.equal(createB.status, 201);
      const integB = (await createB.json()).integration;

      // 7. List overview, get single, update metadata (preserving token), rotate token, enable/disable, test
      const overviewRes = await fetch(`${baseUrl}/api/integrations/splunk`, {
        headers: authHeaders,
      });
      assert.equal(overviewRes.status, 200);
      const overviewText = await overviewRes.text();
      assert.ok(!overviewText.includes(TEST_TOKEN_A));
      assert.ok(!overviewText.includes(TEST_TOKEN_B));
      const overview = JSON.parse(overviewText);
      assert.equal(overview.integrations.length, 2);
      assert.equal(overview.networkPolicy.tlsVerificationRequired, true);
      assert.equal(overview.networkPolicy.redirectsAllowed, false);

      const getARes = await fetch(
        `${baseUrl}/api/integrations/splunk/${integA.id}`,
        { headers: authHeaders }
      );
      assert.equal(getARes.status, 200);

      const putARes = await fetch(
        `${baseUrl}/api/integrations/splunk/${integA.id}`,
        {
          method: 'PUT',
          headers: authHeaders,
          body: JSON.stringify({
            name: 'Splunk Alpha Updated',
            hecToken: TEST_TOKEN_ROTATED,
          }),
        }
      );
      assert.equal(putARes.status, 200);
      const putAText = await putARes.text();
      assert.ok(!putAText.includes(TEST_TOKEN_ROTATED));
      assert.equal(JSON.parse(putAText).integration.name, 'Splunk Alpha Updated');

      const disableRes = await fetch(
        `${baseUrl}/api/integrations/splunk/${integA.id}/disable`,
        { method: 'POST', headers: authHeaders }
      );
      assert.equal(disableRes.status, 200);
      assert.equal((await disableRes.json()).integration.enabled, false);

      const enableRes = await fetch(
        `${baseUrl}/api/integrations/splunk/${integA.id}/enable`,
        { method: 'POST', headers: authHeaders }
      );
      assert.equal(enableRes.status, 200);
      assert.equal((await enableRes.json()).integration.enabled, true);

      const testRes = await fetch(
        `${baseUrl}/api/integrations/splunk/${integA.id}/test`,
        { method: 'POST', headers: authHeaders }
      );
      assert.equal(testRes.status, 200);
      const testText = await testRes.text();
      assert.ok(!testText.includes(TEST_TOKEN_ROTATED));
      const testBody = JSON.parse(testText);
      assert.equal(testBody.testResult.success, true);
      assert.equal(testBody.testResult.hecCode, 0);
      assert.equal(testBody.integration.lastTestStatus, 'test_successful');

      // 8. Strictly isolated delivery history per integration + status/date/pagination filters
      h.deliveryEngine.enqueueForProvider(
        {
          providerType: SPLUNK_HEC_PROVIDER_TYPE,
          destinationUrl: buildSplunkLogicalDestination(integA.id),
          destinationHost: integA.hecEndpointHost,
          destinationRef: integA.hecEndpointUrl,
          eventType: 'finding.created',
          eventId: 'evt_iso_a1',
          data: { title: 'Finding for Alpha' },
        },
        'operator-admin'
      );
      h.deliveryEngine.enqueueForProvider(
        {
          providerType: SPLUNK_HEC_PROVIDER_TYPE,
          destinationUrl: buildSplunkLogicalDestination(integB.id),
          destinationHost: integB.hecEndpointHost,
          destinationRef: integB.hecEndpointUrl,
          eventType: 'finding.created',
          eventId: 'evt_iso_b1',
          data: { title: 'Finding for Beta' },
        },
        'operator-admin'
      );

      const histARes = await fetch(
        `${baseUrl}/api/integrations/splunk/${integA.id}/deliveries?status=queued&limit=10&offset=0`,
        { headers: authHeaders }
      );
      assert.equal(histARes.status, 200);
      const histA = await histARes.json();
      assert.equal(histA.total, 1);
      assert.equal(histA.deliveries.length, 1);
      assert.equal(histA.deliveries[0].eventId, 'evt_iso_a1');

      const histBRes = await fetch(
        `${baseUrl}/api/integrations/splunk/${integB.id}/deliveries`,
        { headers: authHeaders }
      );
      assert.equal(histBRes.status, 200);
      const histB = await histBRes.json();
      assert.equal(histB.total, 1);
      assert.equal(histB.deliveries[0].eventId, 'evt_iso_b1');

      // Invalid date range rejected cleanly
      const badDateRes = await fetch(
        `${baseUrl}/api/integrations/splunk/${integA.id}/deliveries?from=2027-01-02T00:00:00Z&to=2027-01-01T00:00:00Z`,
        { headers: authHeaders }
      );
      assert.equal(badDateRes.status, 400);

      // 9. Delete integration via API
      const delRes = await fetch(
        `${baseUrl}/api/integrations/splunk/${integB.id}`,
        { method: 'DELETE', headers: authHeaders }
      );
      assert.equal(delRes.status, 200);
      assert.equal((await delRes.json()).deleted, true);

      // 10. Revoked session token is rejected with 401
      operatorAuth.logoutBearerHeader(authHeaders.Authorization);
      const afterRevokeRes = await fetch(`${baseUrl}/api/integrations/splunk`, {
        headers: authHeaders,
      });
      assert.equal(afterRevokeRes.status, 401);

      // 11. Verify structured audit trail covers every action and contains ZERO secrets
      const audits = h.auditLog.list({
        actionPrefix: 'splunk_integration.',
        limit: 100,
      });
      const actions = new Set(audits.map((a) => a.action));
      for (const expectedAction of [
        'splunk_integration.created',
        'splunk_integration.updated',
        'splunk_integration.token_rotated',
        'splunk_integration.disabled',
        'splunk_integration.enabled',
        'splunk_integration.connection_test_started',
        'splunk_integration.connection_test_completed',
        'splunk_integration.deleted',
      ]) {
        assert.ok(
          actions.has(expectedAction),
          `Expected audit action "${expectedAction}" to be recorded`
        );
      }
      const auditJson = JSON.stringify(audits);
      assert.ok(!auditJson.includes(TEST_TOKEN_A));
      assert.ok(!auditJson.includes(TEST_TOKEN_B));
      assert.ok(!auditJson.includes(TEST_TOKEN_ROTATED));

      // Verify loadSplunkTrustedNetworkPolicy remains untouched by any API call
      const policy = loadSplunkTrustedNetworkPolicy(h.env);
      assert.deepEqual(policy.allowedPrivateIpv4Cidrs.map((c) => c.raw), [
        '10.20.0.0/16',
      ]);
    } finally {
      if (prevEnvPass !== undefined) {
        process.env.SOVAEYE_OPERATOR_PASSCODE = prevEnvPass;
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
      h.db.close();
    }
  });
});
