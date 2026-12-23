import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import express from 'express';
import { ProviderSecretVault } from '../../ai/secretVault.ts';
import type {
  DnsResolverAdapter,
  PinnedTransportAdapter,
  PinnedTransportRequestOptions,
} from '../../network/safeHttpClient.ts';
import { AuditLogService } from '../../ops/auditLog.ts';
import { OperationalDatabase } from '../../ops/database.ts';
import { buildFindingEventData } from '../../ops/eventProducerHelpers.ts';
import { DeliveryEngine } from '../delivery/deliveryEngine.ts';
import { createSplunkAdminRouter } from './splunkAdminRouter.ts';
import {
  SplunkEventFanoutService,
  buildSplunkFanoutIdempotencyKey,
} from './splunkEventFanout.ts';
import {
  SplunkIntegrationRepository,
  validateExplicitCimMappingProfile,
} from './splunkIntegrationRepository.ts';
import { SplunkIntegrationService } from './splunkIntegrationService.ts';
import {
  buildSplunkSecretAad,
  loadSplunkTrustedNetworkPolicy,
  maskSplunkHecToken,
} from './splunkSecurity.ts';
import { SplunkIntegrationError } from './types.ts';

function makeVault(masterKeyHex: string): ProviderSecretVault {
  return new ProviderSecretVault(() => ({
    SOVAEYE_PROVIDER_SECRET_KEY: masterKeyHex,
  }));
}

function makeMockDns(hostMap: Record<string, string[]>): DnsResolverAdapter {
  const normalized: Record<string, string[]> = {};
  for (const [k, v] of Object.entries(hostMap)) {
    normalized[k.toLowerCase()] = v;
  }
  return {
    async resolve4(hostname: string): Promise<string[]> {
      return normalized[hostname.toLowerCase()] ?? [];
    },
    async resolve6(): Promise<string[]> {
      return [];
    },
  };
}

function makeFindingPayload(
  assessmentId: string,
  findingId: string,
  secretToVerifyScrubbed?: string
) {
  return buildFindingEventData({
    assessmentId,
    findingId,
    fingerprint:
      'a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff',
    severity: 'high',
    safeTargetUrl: 'https://portal.customer.example',
    finding: {
      id: findingId,
      title: 'Missing Content-Security-Policy Header',
      category: 'Security Headers',
      scanner_name: 'security_headers',
      module_id: 'security_headers',
      module_version: '1.3.0',
      affected_url: 'https://portal.customer.example/login',
      summary: secretToVerifyScrubbed
        ? `CSP header missing; Authorization: Splunk ${secretToVerifyScrubbed} must never leak.`
        : 'Content-Security-Policy header is absent from HTTPS responses.',
      remediation: 'Configure a strict Content-Security-Policy header.',
      confidence: 'High',
      cvss_score: 6.1,
      cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
      cwe_ids: ['CWE-693'],
      owasp_categories: ['A05:2021-Security Misconfiguration'],
      detected_at: '2026-12-09T10:00:00.000Z',
    },
  });
}

async function httpRequestJson(
  baseUrl: string,
  method: string,
  urlPath: string,
  options: {
    headers?: Record<string, string>;
    body?: string;
  } = {}
): Promise<{ status: number; json: Record<string, unknown>; text: string }> {
  const target = new URL(urlPath, baseUrl);
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: target.hostname,
        port: target.port,
        path: `${target.pathname}${target.search}`,
        method,
        headers: options.headers ?? {},
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json: Record<string, unknown> = {};
          try {
            json = JSON.parse(text) as Record<string, unknown>;
          } catch {
            // Non-JSON response
          }
          resolve({ status: res.statusCode ?? 0, json, text });
        });
      }
    );
    req.on('error', reject);
    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

describe('Stage 8O-C Phase E2-3 — Per-Integration CIM Profile Management & Administration', () => {
  it('1. Database Migration v7: fresh DB, v6 upgrade preserving encrypted tokens, defaults, CHECK constraint, restart persistence, and atomic rollback', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-8oc-e23-db-'));
    const masterKey = crypto.randomBytes(32).toString('hex');
    const vault = makeVault(masterKey);
    const policy = loadSplunkTrustedNetworkPolicy({
      SOVAEYE_SPLUNK_ALLOWED_HOSTS: 'splunk-hec.example.com',
    });

    try {
      // 1a. Fresh database initialization reaches schema version 7 cleanly
      const freshPath = path.join(tmpDir, 'fresh.sqlite');
      const freshDb = new OperationalDatabase({ dbPath: freshPath });
      assert.ok(freshDb.getSchemaVersion() >= 7);
      assert.equal(freshDb.runIntegrityCheck().ok, true);
      const cols = freshDb
        .getConnection()
        .prepare(`PRAGMA table_info(splunk_integrations)`)
        .all() as Array<{ name: string; dflt_value: string | null }>;
      const colNames = cols.map((c) => c.name);
      assert.ok(colNames.includes('cim_mapping_profile'));
      assert.ok(colNames.includes('cim_profile_updated_at'));
      freshDb.close();

      // 1b. Existing v6 database with two Splunk integrations + encrypted HEC tokens upgrades cleanly to v7
      const upgradePath = path.join(tmpDir, 'upgrade-v6-to-v7.sqlite');
      const seedDb = new OperationalDatabase({ dbPath: upgradePath });
      seedDb.close();

      // Roll back the seeded schema to pure v6 state to simulate a real pre-E2-3 SQLite file
      const rawV6 = new DatabaseSync(upgradePath);
      rawV6.exec('DROP TABLE splunk_integrations;');
      rawV6.exec('DELETE FROM schema_migrations WHERE version >= 7;');
      rawV6.exec(`
        CREATE TABLE splunk_integrations (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          description TEXT,
          enabled INTEGER NOT NULL DEFAULT 1,
          hec_endpoint_url TEXT NOT NULL,
          hec_endpoint_host TEXT NOT NULL,
          destination_scope TEXT NOT NULL CHECK (destination_scope IN ('public_https', 'approved_internal_https')),
          hec_token_ciphertext TEXT NOT NULL,
          hec_token_iv TEXT NOT NULL,
          hec_token_auth_tag TEXT NOT NULL,
          hec_token_key_fingerprint TEXT NOT NULL,
          hec_token_masked_hint TEXT NOT NULL,
          hec_token_updated_at TEXT NOT NULL,
          target_index TEXT,
          default_source TEXT NOT NULL DEFAULT 'sovaeye',
          default_sourcetype_prefix TEXT NOT NULL DEFAULT 'sovaeye:security',
          host_override TEXT,
          subscriptions_json TEXT NOT NULL DEFAULT '[]',
          min_severity TEXT NOT NULL DEFAULT 'low' CHECK (min_severity IN ('critical', 'high', 'medium', 'low', 'info')),
          indexer_ack_enabled INTEGER NOT NULL DEFAULT 0,
          last_test_status TEXT NOT NULL DEFAULT 'untested',
          last_tested_at TEXT,
          last_test_http_status INTEGER,
          last_test_hec_code INTEGER,
          last_test_latency_ms INTEGER,
          last_test_error TEXT,
          last_delivery_at TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          created_by TEXT
        );
      `);

      const existingId = 'splk_v6existing00112233445566';
      const existingToken = '11111111-2222-4333-8444-555555555555';
      const encrypted = vault.encryptSecret(
        existingToken,
        buildSplunkSecretAad(existingId)
      );
      const nowIso = '2026-12-08T12:00:00.000Z';
      rawV6
        .prepare(
          `INSERT INTO splunk_integrations (
            id, name, description, enabled, hec_endpoint_url, hec_endpoint_host,
            destination_scope, hec_token_ciphertext, hec_token_iv, hec_token_auth_tag,
            hec_token_key_fingerprint, hec_token_masked_hint, hec_token_updated_at,
            target_index, default_source, host_override, subscriptions_json, min_severity,
            last_test_status, created_at, updated_at, created_by
          ) VALUES (?, ?, ?, 1, ?, ?, 'public_https', ?, ?, ?, ?, ?, ?, 'sec_idx', 'sovaeye', NULL, '["finding.created"]', 'low', 'test_successful', ?, ?, 'admin')`
        )
        .run(
          existingId,
          'Legacy v6 Integration',
          'Pre-E2-3 Splunk HEC',
          'https://splunk-hec.example.com:8088/services/collector/event',
          'splunk-hec.example.com',
          encrypted.ciphertextHex,
          encrypted.ivHex,
          encrypted.authTagHex,
          encrypted.keyFingerprint,
          maskSplunkHecToken(existingToken),
          nowIso,
          nowIso,
          nowIso
        );
      rawV6.close();

      // Open via OperationalDatabase -> applies Migration v7 automatically
      const upgradedDb = new OperationalDatabase({ dbPath: upgradePath });
      assert.ok(upgradedDb.getSchemaVersion() >= 7);
      assert.equal(upgradedDb.runIntegrityCheck().ok, true);

      const repo = new SplunkIntegrationRepository({
        db: upgradedDb,
        vault,
        networkPolicy: policy,
      });

      // Migrated v6 row defaults strictly to canonical_only and preserves encrypted token intact
      const migrated = repo.getById(existingId);
      assert.ok(migrated);
      assert.equal(migrated.cimMappingProfile, 'canonical_only');
      assert.equal(migrated.cimProfileUpdatedAt, null);
      assert.equal(migrated.lastTestStatus, 'test_successful');
      assert.equal(repo.decryptHecToken(existingId), existingToken);

      const rawBeforeProfileUpdate = upgradedDb
        .getConnection()
        .prepare(
          'SELECT hec_token_ciphertext, hec_token_iv, hec_token_auth_tag FROM splunk_integrations WHERE id = ?'
        )
        .get(existingId) as Record<string, string>;
      assert.equal(
        rawBeforeProfileUpdate.hec_token_ciphertext,
        encrypted.ciphertextHex
      );

      // 1c. New integration creation defaults to canonical_only
      const created = repo.create(
        {
          name: 'New E2-3 Integration',
          hecEndpointUrl:
            'https://splunk-hec.example.com:8088/services/collector/event',
          hecToken: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
          subscriptions: ['finding.created'],
          minSeverity: 'low',
        },
        'operator-admin'
      );
      assert.equal(created.cimMappingProfile, 'canonical_only');
      assert.equal(created.cimProfileUpdatedAt, null);

      // 1d. Valid profile update updates ONLY profile + timestamps without altering token ciphertext or test status
      const updatedRes = repo.updateCimMappingProfile(existingId, 'cim_5x_v1');
      assert.equal(updatedRes.previousProfile, 'canonical_only');
      assert.equal(updatedRes.profile, 'cim_5x_v1');
      assert.equal(updatedRes.changed, true);
      assert.ok(updatedRes.record.cimProfileUpdatedAt);
      assert.equal(updatedRes.record.lastTestStatus, 'test_successful');
      assert.equal(repo.decryptHecToken(existingId), existingToken);

      const rawAfterProfileUpdate = upgradedDb
        .getConnection()
        .prepare(
          'SELECT hec_token_ciphertext, hec_token_iv, hec_token_auth_tag FROM splunk_integrations WHERE id = ?'
        )
        .get(existingId) as Record<string, string>;
      assert.deepEqual(rawAfterProfileUpdate, rawBeforeProfileUpdate);

      // 1e. Invalid profile rejection (repository validator + SQLite CHECK constraint)
      for (const invalid of [
        undefined,
        null,
        '',
        '   ',
        'cim_4x_v1',
        'CIM_5X_V1',
        'es_notable',
        123,
        {},
      ]) {
        assert.throws(
          () => validateExplicitCimMappingProfile(invalid),
          (err: unknown) =>
            err instanceof SplunkIntegrationError &&
            err.code === 'SPLUNK_INVALID_CIM_PROFILE' &&
            err.statusCode === 400
        );
        assert.throws(
          () => repo.updateCimMappingProfile(existingId, invalid),
          (err: unknown) =>
            err instanceof SplunkIntegrationError &&
            err.code === 'SPLUNK_INVALID_CIM_PROFILE' &&
            err.statusCode === 400
        );
      }

      assert.throws(() => {
        upgradedDb
          .getConnection()
          .prepare(
            `UPDATE splunk_integrations SET cim_mapping_profile = 'invalid_sql_profile' WHERE id = ?`
          )
          .run(existingId);
      }, /CHECK constraint failed/i);

      upgradedDb.close();

      // 1f. Persistence across database restart / reopen
      const reopenedDb = new OperationalDatabase({ dbPath: upgradePath });
      assert.ok(reopenedDb.getSchemaVersion() >= 7);
      const reopenedRepo = new SplunkIntegrationRepository({
        db: reopenedDb,
        vault,
        networkPolicy: policy,
      });
      assert.equal(
        reopenedRepo.getById(existingId)?.cimMappingProfile,
        'cim_5x_v1'
      );
      assert.equal(
        reopenedRepo.getById(created.id)?.cimMappingProfile,
        'canonical_only'
      );
      reopenedDb.close();

      // 1g. Rollback safety when a migration transaction fails mid-way
      const rollbackPath = path.join(tmpDir, 'rollback-v7.sqlite');
      const baseDb = new OperationalDatabase({ dbPath: rollbackPath });
      baseDb.close();

      // Simulate corrupted partial schema where cim_profile_updated_at already exists while version 7 was not recorded
      const rawCorrupt = new DatabaseSync(rollbackPath);
      rawCorrupt.exec('DELETE FROM schema_migrations WHERE version >= 7;');
      rawCorrupt.close();

      assert.throws(() => {
        new OperationalDatabase({ dbPath: rollbackPath });
      });

      // Confirm schema_migrations was NOT partially advanced to v7 on failure
      const inspectAfterFail = new DatabaseSync(rollbackPath);
      const maxVer = inspectAfterFail
        .prepare('SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations')
        .get() as { v: number };
      assert.equal(maxVer.v, 6);
      inspectAfterFail.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('2. Authenticated API, input/policy validation, cross-integration isolation, zero secret exposure, and governance audit logging', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-8oc-e23-api-'));
    const db = new OperationalDatabase({
      dbPath: path.join(tmpDir, 'sovaeye.sqlite'),
    });
    const masterKey = crypto.randomBytes(32).toString('hex');
    const vault = makeVault(masterKey);
    const auditLog = new AuditLogService(db);
    const policy = loadSplunkTrustedNetworkPolicy({
      SOVAEYE_SPLUNK_ALLOWED_HOSTS: 'splunk-api.example.com',
    });
    const deliveryEngine = new DeliveryEngine({
      db,
      auditLog,
      env: { SOVAEYE_DELIVERY_WORKER_ENABLED: 'false' },
    });
    const splunkService = new SplunkIntegrationService({
      db,
      vault,
      auditLog,
      deliveryEngine,
      networkPolicy: policy,
    });

    const tokenA = 'aaaa1111-2222-4333-8444-555566667777';
    const tokenB = 'bbbb1111-2222-4333-8444-555566667777';
    const intA = splunkService.createIntegration(
      {
        name: 'SOC Splunk A',
        hecEndpointUrl:
          'https://splunk-api.example.com:8088/services/collector/event',
        hecToken: tokenA,
        subscriptions: ['finding.created'],
      },
      'operator-admin'
    );
    const intB = splunkService.createIntegration(
      {
        name: 'SOC Splunk B',
        hecEndpointUrl:
          'https://splunk-api.example.com:8088/services/collector/event',
        hecToken: tokenB,
        subscriptions: ['finding.created'],
      },
      'operator-admin'
    );

    const validBearer = 'valid-operator-session-token';
    const app = express();
    app.use(express.json());
    app.use((err: unknown, _req: express.Request, res: express.Response, next: express.NextFunction) => {
      if (err && typeof err === 'object' && 'type' in err && (err as { type?: string }).type === 'entity.parse.failed') {
        res.status(400).json({ error: 'Malformed JSON body.', code: 'INVALID_JSON' });
        return;
      }
      next(err);
    });
    app.use(
      '/api/integrations/splunk',
      createSplunkAdminRouter({
        splunkIntegrations: splunkService,
        requireOperator: (req, res) => {
          const auth = String(req.headers.authorization ?? '');
          if (auth !== `Bearer ${validBearer}`) {
            res.status(401).json({ error: 'Unauthorized operator session.' });
            return null;
          }
          return { operatorId: 'operator-admin' };
        },
      })
    );

    const server = await new Promise<http.Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // 2a. Unauthenticated request -> 401
      const unauthRes = await httpRequestJson(
        baseUrl,
        'PUT',
        `/api/integrations/splunk/${intA.id}/cim-profile`,
        {
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ profile: 'cim_5x_v1' }),
        }
      );
      assert.equal(unauthRes.status, 401);

      // 2b. Invalid Bearer token -> 401
      const badTokenRes = await httpRequestJson(
        baseUrl,
        'PUT',
        `/api/integrations/splunk/${intA.id}/cim-profile`,
        {
          headers: {
            'Content-Type': 'application/json',
            Authorization: 'Bearer wrong-token',
          },
          body: JSON.stringify({ profile: 'cim_5x_v1' }),
        }
      );
      assert.equal(badTokenRes.status, 401);

      // 2c. GET overview includes honest cimMetadata (TA local available, remote & live validation not_verified)
      const overviewRes = await httpRequestJson(
        baseUrl,
        'GET',
        '/api/integrations/splunk',
        { headers: { Authorization: `Bearer ${validBearer}` } }
      );
      assert.equal(overviewRes.status, 200);
      assert.equal(overviewRes.text.includes(tokenA), false);
      assert.equal(overviewRes.text.includes(tokenB), false);
      const cimMeta = overviewRes.json.cimMetadata as Record<string, unknown>;
      assert.ok(cimMeta);
      assert.equal(cimMeta.taPackageId, 'TA_SoVaEye_CIM');
      assert.equal(cimMeta.taVersion, '1.0.0');
      assert.equal(cimMeta.taLocalPackageAvailable, true);
      assert.equal(cimMeta.taInstalledInSplunkStatus, 'not_verified');
      assert.equal(cimMeta.liveCimValidationStatus, 'not_verified');

      // 2d. Valid switch canonical_only -> cim_5x_v1 with correlation ID
      const switchToCim = await httpRequestJson(
        baseUrl,
        'PUT',
        `/api/integrations/splunk/${intA.id}/cim-profile`,
        {
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${validBearer}`,
            'X-Correlation-Id': 'corr-e23-switch-01',
          },
          body: JSON.stringify({ profile: 'cim_5x_v1' }),
        }
      );
      assert.equal(switchToCim.status, 200);
      assert.equal(switchToCim.json.success, true);
      assert.equal(switchToCim.json.integrationId, intA.id);
      assert.equal(switchToCim.json.profile, 'cim_5x_v1');
      assert.equal(switchToCim.json.previousProfile, 'canonical_only');
      assert.equal(switchToCim.json.changed, true);
      assert.equal(typeof switchToCim.json.updatedAt, 'string');
      // Zero secret or ciphertext leakage in response
      assert.equal(switchToCim.text.includes(tokenA), false);
      assert.equal(switchToCim.text.includes('hec_token_ciphertext'), false);
      assert.equal(switchToCim.text.includes('hecTokenCiphertext'), false);

      // Cross-integration isolation: Integration B remains canonical_only
      assert.equal(splunkService.getIntegration(intB.id).cimMappingProfile, 'canonical_only');

      // Verify exactly ONE audit record for that switch with full governance metadata & zero secrets
      const auditsAfterFirst = auditLog.list({
        actionPrefix: 'splunk.cim_profile.updated',
        correlationId: 'corr-e23-switch-01',
      });
      assert.equal(auditsAfterFirst.length, 1);
      const firstAudit = auditsAfterFirst[0]!;
      assert.equal(firstAudit.actorId, 'operator-admin');
      assert.equal(firstAudit.outcome, 'success');
      assert.equal(firstAudit.targetResource, `splunk_integration:${intA.id}`);
      assert.equal(firstAudit.correlationId, 'corr-e23-switch-01');
      assert.equal(firstAudit.metadata?.previousProfile, 'canonical_only');
      assert.equal(firstAudit.metadata?.newProfile, 'cim_5x_v1');
      assert.equal(firstAudit.metadata?.integrationId, intA.id);
      assert.equal(JSON.stringify(firstAudit).includes(tokenA), false);

      // 2e. Valid switch back cim_5x_v1 -> canonical_only
      const switchBack = await httpRequestJson(
        baseUrl,
        'PUT',
        `/api/integrations/splunk/${intA.id}/cim-profile`,
        {
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${validBearer}`,
            'X-Correlation-Id': 'corr-e23-switch-02',
          },
          body: JSON.stringify({ profile: 'canonical_only' }),
        }
      );
      assert.equal(switchBack.status, 200);
      assert.equal(switchBack.json.profile, 'canonical_only');
      assert.equal(switchBack.json.previousProfile, 'cim_5x_v1');

      // 2f. Unknown profile -> 400 + secret-free failure audit record
      const unknownProfileRes = await httpRequestJson(
        baseUrl,
        'PUT',
        `/api/integrations/splunk/${intA.id}/cim-profile`,
        {
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${validBearer}`,
            'X-Correlation-Id': 'corr-e23-bad-profile',
          },
          body: JSON.stringify({ profile: `bogus_${tokenA}` }),
        }
      );
      assert.equal(unknownProfileRes.status, 400);
      assert.equal(unknownProfileRes.json.code, 'SPLUNK_INVALID_CIM_PROFILE');
      assert.equal(unknownProfileRes.text.includes(tokenA), false);

      const failedAudits = auditLog.list({
        actionPrefix: 'splunk.cim_profile.updated',
        correlationId: 'corr-e23-bad-profile',
      });
      assert.equal(failedAudits.length, 1);
      assert.equal(failedAudits[0]!.outcome, 'failure');
      assert.equal(JSON.stringify(failedAudits[0]).includes(tokenA), false);

      // 2g. Missing / empty profile -> 400
      for (const payload of [{}, { profile: '' }, { profile: null }]) {
        const missingRes = await httpRequestJson(
          baseUrl,
          'PUT',
          `/api/integrations/splunk/${intA.id}/cim-profile`,
          {
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${validBearer}`,
            },
            body: JSON.stringify(payload),
          }
        );
        assert.equal(missingRes.status, 400);
        assert.equal(missingRes.json.code, 'SPLUNK_INVALID_CIM_PROFILE');
      }

      // 2h. Malformed JSON & non-object array body -> 400
      const malformedRes = await httpRequestJson(
        baseUrl,
        'PUT',
        `/api/integrations/splunk/${intA.id}/cim-profile`,
        {
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${validBearer}`,
          },
          body: '{"profile":',
        }
      );
      assert.equal(malformedRes.status, 400);

      const arrayBodyRes = await httpRequestJson(
        baseUrl,
        'PUT',
        `/api/integrations/splunk/${intA.id}/cim-profile`,
        {
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${validBearer}`,
          },
          body: JSON.stringify(['cim_5x_v1']),
        }
      );
      assert.equal(arrayBodyRes.status, 400);
      assert.equal(arrayBodyRes.json.code, 'SPLUNK_INVALID_BODY');

      // 2i. Forbidden client network-policy override -> 400 SPLUNK_SERVER_POLICY_ONLY
      const policyOverrideRes = await httpRequestJson(
        baseUrl,
        'PUT',
        `/api/integrations/splunk/${intA.id}/cim-profile`,
        {
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${validBearer}`,
          },
          body: JSON.stringify({
            profile: 'cim_5x_v1',
            allowedHosts: ['evil.example.com'],
          }),
        }
      );
      assert.equal(policyOverrideRes.status, 400);
      assert.equal(policyOverrideRes.json.code, 'SPLUNK_SERVER_POLICY_ONLY');

      // 2j. Non-existent integration ID -> 404
      const notFoundRes = await httpRequestJson(
        baseUrl,
        'PUT',
        '/api/integrations/splunk/splk_000000000000000000000000/cim-profile',
        {
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${validBearer}`,
          },
          body: JSON.stringify({ profile: 'cim_5x_v1' }),
        }
      );
      assert.equal(notFoundRes.status, 404);
      assert.equal(notFoundRes.json.code, 'SPLUNK_INTEGRATION_NOT_FOUND');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('3. Three-integration runtime isolation: A=canonical_only, B=cim_5x_v1, C=canonical_only receive identical finding without cross-contamination', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-8oc-e23-iso-'));
    const db = new OperationalDatabase({
      dbPath: path.join(tmpDir, 'sovaeye.sqlite'),
    });
    const masterKey = crypto.randomBytes(32).toString('hex');
    const vault = makeVault(masterKey);
    const auditLog = new AuditLogService(db);
    const policy = loadSplunkTrustedNetworkPolicy({
      SOVAEYE_SPLUNK_ALLOWED_HOSTS:
        'splunk-a.example.com,splunk-b.example.com,splunk-c.example.com',
    });
    const mockDns = makeMockDns({
      'splunk-a.example.com': ['93.184.216.11'],
      'splunk-b.example.com': ['93.184.216.12'],
      'splunk-c.example.com': ['93.184.216.13'],
    });

    const capturedByHost: Record<string, PinnedTransportRequestOptions[]> = {};
    const mockTransport: PinnedTransportAdapter = {
      async request(opts: PinnedTransportRequestOptions) {
        const host = opts.url.hostname.toLowerCase();
        capturedByHost[host] = capturedByHost[host] ?? [];
        capturedByHost[host].push(opts);
        return {
          statusCode: 200,
          headers: { 'content-type': 'application/json' },
          setCookieHeaders: [],
          body: JSON.stringify({ text: 'Success', code: 0 }),
          truncated: false,
          connectedAddress: opts.pinnedAddress.address,
        };
      },
    };

    const deliveryEngine = new DeliveryEngine({
      db,
      auditLog,
      env: { SOVAEYE_DELIVERY_WORKER_ENABLED: 'false' },
    });
    const splunkService = new SplunkIntegrationService({
      db,
      vault,
      auditLog,
      deliveryEngine,
      networkPolicy: policy,
      dnsResolver: mockDns,
      transport: mockTransport,
    });
    const fanout = new SplunkEventFanoutService({
      repository: splunkService.repository,
      deliveryEngine,
      auditLog,
    });

    try {
      const tokenA = '10000000-aaaa-4111-8111-111111111111';
      const tokenB = '20000000-bbbb-4222-8222-222222222222';
      const tokenC = '30000000-cccc-4333-8333-333333333333';

      const intA = splunkService.createIntegration(
        {
          name: 'Integration A (Canonical)',
          hecEndpointUrl:
            'https://splunk-a.example.com:8088/services/collector/event',
          hecToken: tokenA,
          subscriptions: ['finding.created', 'assessment.completed'],
          minSeverity: 'info',
          targetIndex: 'idx_a',
        },
        'operator-admin'
      );
      const intB = splunkService.createIntegration(
        {
          name: 'Integration B (CIM 5.x)',
          hecEndpointUrl:
            'https://splunk-b.example.com:8088/services/collector/event',
          hecToken: tokenB,
          subscriptions: ['finding.created', 'assessment.completed'],
          minSeverity: 'info',
          targetIndex: 'idx_b',
        },
        'operator-admin'
      );
      const intC = splunkService.createIntegration(
        {
          name: 'Integration C (Canonical)',
          hecEndpointUrl:
            'https://splunk-c.example.com:8088/services/collector/event',
          hecToken: tokenC,
          subscriptions: ['finding.created', 'assessment.completed'],
          minSeverity: 'info',
          targetIndex: 'idx_c',
        },
        'operator-admin'
      );

      // Enable cim_5x_v1 ONLY on Integration B
      splunkService.updateCimMappingProfile(
        intB.id,
        'cim_5x_v1',
        'operator-admin',
        'corr-iso-setup'
      );

      const findingData = makeFindingPayload('asmt_iso_01', 'HDR-005', tokenB);
      const fanoutRes = fanout.fanoutEvent({
        eventType: 'finding.created',
        eventId: 'asmt_iso_01:fnd:0:HDR-005',
        eventTimestamp: '2026-12-09T10:00:00.000Z',
        severity: 'high',
        metadata: {
          correlationId: 'corr-iso-finding',
          source: 'AssessmentLifecycleManager',
        },
        data: findingData,
      });

      assert.equal(fanoutRes.eligibleIntegrationCount, 3);
      assert.equal(fanoutRes.enqueuedCount, 3);
      assert.equal(fanoutRes.failedCount, 0);

      // Drain all 3 queued deliveries via the single shared SplunkHecProvider
      let processed = 0;
      for (let i = 0; i < 5; i += 1) {
        const count = await deliveryEngine.processBatchOnce();
        processed += count;
        if (count === 0) break;
      }
      assert.equal(processed, 3);

      const reqA = capturedByHost['splunk-a.example.com']?.[0];
      const reqB = capturedByHost['splunk-b.example.com']?.[0];
      const reqC = capturedByHost['splunk-c.example.com']?.[0];
      assert.ok(reqA && reqB && reqC);

      assert.equal(reqA.headers.Authorization, `Splunk ${tokenA}`);
      assert.equal(reqB.headers.Authorization, `Splunk ${tokenB}`);
      assert.equal(reqC.headers.Authorization, `Splunk ${tokenC}`);

      // Verify zero secret leakage across all 3 outbound payloads
      for (const req of [reqA, reqB, reqC]) {
        const raw = String(req.body ?? '');
        assert.equal(raw.includes(tokenA), false);
        assert.equal(raw.includes(tokenB), false);
        assert.equal(raw.includes(tokenC), false);
      }

      const wireA = JSON.parse(String(reqA.body));
      const wireB = JSON.parse(String(reqB.body));
      const wireC = JSON.parse(String(reqC.body));

      // Sourcetypes & indexes preserved strictly per integration
      assert.equal(wireA.sourcetype, 'sovaeye:security:finding');
      assert.equal(wireB.sourcetype, 'sovaeye:security:finding');
      assert.equal(wireC.sourcetype, 'sovaeye:security:finding');
      assert.equal(wireA.index, 'idx_a');
      assert.equal(wireB.index, 'idx_b');
      assert.equal(wireC.index, 'idx_c');

      // Integration A & C: canonical_only -> NO `cim` block
      assert.equal('cim' in wireA.event, false);
      assert.equal('cim' in wireC.event, false);

      // Integration B: cim_5x_v1 -> verified CIM Alerts block + intact canonical root fields
      assert.ok(wireB.event.cim);
      assert.equal(wireB.event.cim.profile, 'cim_5x_v1');
      assert.equal(wireB.event.cim.dataset, 'alerts');
      assert.equal(wireB.event.cim.cim_spec_version, '5.x');
      assert.equal(
        wireB.event.cim.fields.signature_id,
        'security_headers:HDR-005'
      );
      assert.equal(wireB.event.cim.fields.category, 'http_security_headers');
      assert.equal(wireB.event.cim.fields.severity, 'high');
      assert.equal(wireB.event.cim.fields.vendor, 'SoVaEye');
      assert.equal(wireB.event.cim.fields.product, 'SoVaEye');
      assert.ok(
        Array.isArray(wireB.event.cim.fields.tag) &&
          wireB.event.cim.fields.tag.includes('alert')
      );

      // Canonical fields match across A, B, C (no mutation / cross-contamination)
      assert.equal(wireA.event.event_id, 'asmt_iso_01:fnd:0:HDR-005');
      assert.equal(wireB.event.event_id, 'asmt_iso_01:fnd:0:HDR-005');
      assert.equal(wireC.event.event_id, 'asmt_iso_01:fnd:0:HDR-005');
      assert.equal(wireB.event.category, 'Security Headers');
      assert.equal(wireB.event.rule_id, 'security_headers:HDR-005');
      assert.equal(
        wireB.event.idempotency_key,
        buildSplunkFanoutIdempotencyKey(
          intB.id,
          'finding.created',
          'asmt_iso_01:fnd:0:HDR-005'
        )
      );

      // Operational event assessment.completed remains CUSTOM_ONLY even on Integration B (cim_5x_v1)
      fanout.fanoutEvent({
        eventType: 'assessment.completed',
        eventId: 'asmt_iso_01:completed',
        eventTimestamp: '2026-12-09T10:01:00.000Z',
        severity: 'info',
        data: {
          assessmentId: 'asmt_iso_01',
          targetUrl: 'https://portal.customer.example',
          profile: 'standard',
          findingsCount: 1,
        },
      });
      await deliveryEngine.processBatchOnce();
      const reqBCompleted = capturedByHost['splunk-b.example.com']?.[1];
      assert.ok(reqBCompleted);
      const wireBCompleted = JSON.parse(String(reqBCompleted.body));
      assert.equal(wireBCompleted.sourcetype, 'sovaeye:security:assessment');
      assert.equal('cim' in wireBCompleted.event, false);
    } finally {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('4. Queue & retry enqueue-time snapshot semantics: profile switch during retry preserves original snapshot, keeps idempotency stable, and applies new profile only to newly enqueued events', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-8oc-e23-q-'));
    const dbPath = path.join(tmpDir, 'sovaeye.sqlite');
    const masterKey = crypto.randomBytes(32).toString('hex');
    const vault = makeVault(masterKey);
    const policy = loadSplunkTrustedNetworkPolicy({
      SOVAEYE_SPLUNK_ALLOWED_HOSTS: 'splunk-retry.example.com',
    });
    const mockDns = makeMockDns({
      'splunk-retry.example.com': ['93.184.216.20'],
    });

    let failNextRequest = true;
    const deliveredEnvelopes: Array<Record<string, unknown>> = [];
    const mockTransport: PinnedTransportAdapter = {
      async request(opts: PinnedTransportRequestOptions) {
        if (failNextRequest) {
          failNextRequest = false;
          return {
            statusCode: 503,
            headers: { 'content-type': 'application/json' },
            setCookieHeaders: [],
            body: JSON.stringify({ text: 'Server is busy', code: 9 }),
            truncated: false,
            connectedAddress: opts.pinnedAddress.address,
          };
        }
        deliveredEnvelopes.push(
          JSON.parse(String(opts.body)) as Record<string, unknown>
        );
        return {
          statusCode: 200,
          headers: { 'content-type': 'application/json' },
          setCookieHeaders: [],
          body: JSON.stringify({ text: 'Success', code: 0 }),
          truncated: false,
          connectedAddress: opts.pinnedAddress.address,
        };
      },
    };

    const db1 = new OperationalDatabase({ dbPath });
    try {
      const audit1 = new AuditLogService(db1);
      const engine1 = new DeliveryEngine({
        db: db1,
        auditLog: audit1,
        env: {
          SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
          SOVAEYE_DELIVERY_BASE_BACKOFF_MS: '10',
        },
      });
      const service1 = new SplunkIntegrationService({
        db: db1,
        vault,
        auditLog: audit1,
        deliveryEngine: engine1,
        networkPolicy: policy,
        dnsResolver: mockDns,
        transport: mockTransport,
      });
      const fanout1 = new SplunkEventFanoutService({
        repository: service1.repository,
        deliveryEngine: engine1,
        auditLog: audit1,
      });

      const integration = service1.createIntegration(
        {
          name: 'Retry Snapshot Target',
          hecEndpointUrl:
            'https://splunk-retry.example.com:8088/services/collector/event',
          hecToken: '99999999-8888-4777-8666-555555555555',
          subscriptions: ['finding.created'],
          minSeverity: 'info',
        },
        'operator-admin'
      );
      assert.equal(integration.cimMappingProfile, 'canonical_only');

      // 1. Enqueue Event #1 while integration is canonical_only
      const event1Id = 'asmt_retry_01:fnd:0:HDR-005';
      const expectedIdem1 = buildSplunkFanoutIdempotencyKey(
        integration.id,
        'finding.created',
        event1Id
      );
      const fanout1Res = fanout1.fanoutEvent({
        eventType: 'finding.created',
        eventId: event1Id,
        eventTimestamp: '2026-12-09T11:00:00.000Z',
        severity: 'high',
        data: makeFindingPayload('asmt_retry_01', 'HDR-005'),
      });
      assert.equal(fanout1Res.enqueuedCount, 1);
      const delivery1Id = fanout1Res.deliveryIds[0]!;

      // 2. Attempt 1 hits transient HTTP 503 -> retry_scheduled
      await engine1.processBatchOnce();
      const afterAttempt1 = engine1.getDeliveryDetail(delivery1Id);
      assert.ok(afterAttempt1);
      assert.equal(afterAttempt1.status, 'retry_scheduled');
      assert.equal(afterAttempt1.attemptCount, 1);
      assert.equal(afterAttempt1.idempotencyKey, expectedIdem1);

      // 3. Operator switches integration to cim_5x_v1 while Event #1 is waiting to retry
      service1.updateCimMappingProfile(
        integration.id,
        'cim_5x_v1',
        'operator-admin',
        'corr-retry-switch'
      );

      // Re-emitting the same Event #1 after profile switch MUST deduplicate (no duplicate delivery!)
      const dupRes = fanout1.fanoutEvent({
        eventType: 'finding.created',
        eventId: event1Id,
        eventTimestamp: '2026-12-09T11:00:00.000Z',
        severity: 'high',
        data: makeFindingPayload('asmt_retry_01', 'HDR-005'),
      });
      assert.equal(dupRes.deduplicatedCount, 1);
      assert.equal(dupRes.enqueuedCount, 0);

      // Make retry immediately eligible and simulate full DB restart before retry executes
      db1
        .getConnection()
        .prepare(
          `UPDATE webhook_deliveries SET next_retry_at = ? WHERE id = ?`
        )
        .run('2020-01-01T00:00:00.000Z', delivery1Id);
      db1.close();

      // 4. Reopen DB after restart and execute retry attempt #2 + newly enqueued Event #2
      const db2 = new OperationalDatabase({ dbPath });
      try {
        const audit2 = new AuditLogService(db2);
        const engine2 = new DeliveryEngine({
          db: db2,
          auditLog: audit2,
          env: { SOVAEYE_DELIVERY_WORKER_ENABLED: 'false' },
        });
        const service2 = new SplunkIntegrationService({
          db: db2,
          vault,
          auditLog: audit2,
          deliveryEngine: engine2,
          networkPolicy: policy,
          dnsResolver: mockDns,
          transport: mockTransport,
        });
        const fanout2 = new SplunkEventFanoutService({
          repository: service2.repository,
          deliveryEngine: engine2,
          auditLog: audit2,
        });

        // Process retry for Event #1
        const retriedCount = await engine2.processBatchOnce();
        assert.equal(retriedCount, 1);
        const afterRetry = engine2.getDeliveryDetail(delivery1Id);
        assert.ok(afterRetry);
        assert.equal(afterRetry.status, 'delivered');
        assert.equal(afterRetry.attemptCount, 2);
        assert.equal(afterRetry.idempotencyKey, expectedIdem1);

        // Verify retry preserved the ORIGINAL enqueue-time canonical_only profile
        assert.equal(deliveredEnvelopes.length, 1);
        const retryEvent = deliveredEnvelopes[0]!.event as Record<
          string,
          unknown
        >;
        assert.equal(retryEvent.event_id, event1Id);
        assert.equal('cim' in retryEvent, false);

        // 5. Enqueue NEW Event #2 now that integration is cim_5x_v1
        const event2Id = 'asmt_retry_02:fnd:0:HDR-005';
        const fanout2Res = fanout2.fanoutEvent({
          eventType: 'finding.created',
          eventId: event2Id,
          eventTimestamp: '2026-12-09T11:05:00.000Z',
          severity: 'high',
          data: makeFindingPayload('asmt_retry_02', 'HDR-005'),
        });
        assert.equal(fanout2Res.enqueuedCount, 1);

        await engine2.processBatchOnce();
        assert.equal(deliveredEnvelopes.length, 2);
        const newEvent = deliveredEnvelopes[1]!.event as Record<
          string,
          unknown
        >;
        assert.equal(newEvent.event_id, event2Id);
        const cimBlock = newEvent.cim as Record<string, unknown>;
        assert.ok(cimBlock);
        assert.equal(cimBlock.profile, 'cim_5x_v1');
        assert.equal(cimBlock.dataset, 'alerts');

        // 6. Switch back to canonical_only and verify Event #3 delivers canonical-only again
        service2.updateCimMappingProfile(
          integration.id,
          'canonical_only',
          'operator-admin'
        );
        const event3Id = 'asmt_retry_03:fnd:0:HDR-005';
        fanout2.fanoutEvent({
          eventType: 'finding.created',
          eventId: event3Id,
          eventTimestamp: '2026-12-09T11:10:00.000Z',
          severity: 'high',
          data: makeFindingPayload('asmt_retry_03', 'HDR-005'),
        });
        await engine2.processBatchOnce();
        assert.equal(deliveredEnvelopes.length, 3);
        const revertedEvent = deliveredEnvelopes[2]!.event as Record<
          string,
          unknown
        >;
        assert.equal(revertedEvent.event_id, event3Id);
        assert.equal('cim' in revertedEvent, false);

        // 7. Corrupted/unknown snapshot in persisted delivery fails closed
        const badRes = await service2.provider.deliver({
          deliveryId: 'dlv_corrupted_profile',
          destinationUrl: `splunk-hec://${integration.id}`,
          destinationHost: 'splunk-retry.example.com',
          eventId: 'asmt_bad:fnd:0:HDR-005',
          eventType: 'finding.created',
          schemaVersion: '1.0.0',
          idempotencyKey: 'splk:bad:fc:001',
          attemptNumber: 1,
          payloadJson: JSON.stringify({
            schemaVersion: '1.0.0',
            eventId: 'asmt_bad:fnd:0:HDR-005',
            eventType: 'finding.created',
            eventTimestamp: '2026-12-09T11:15:00.000Z',
            productId: 'SoVaEye',
            severity: 'high',
            metadata: {
              integrationId: integration.id,
              cimMappingProfile: 'corrupted_unknown_profile',
            },
            data: makeFindingPayload('asmt_bad', 'HDR-005'),
          }),
          timeoutMs: 3000,
          maxResponseBytes: 16_384,
        });
        assert.equal(badRes.success, false);
        assert.equal(badRes.failureCategory, 'invalid_destination');
      } finally {
        db2.close();
      }
    } finally {
      if (db1.isOpen()) db1.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
