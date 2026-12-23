import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import { ProviderSecretVault } from '../../../ai/secretVault.ts';
import { IamService } from '../../../iam/iamService.ts';
import { createRbacGuards } from '../../../iam/rbacMiddleware.ts';
import {
  SafeNetworkError,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type PinnedTransportRequestOptions,
  type PinnedTransportResponse,
} from '../../../network/safeHttpClient.ts';
import { AuditLogService } from '../../../ops/auditLog.ts';
import { OperationalDatabase } from '../../../ops/database.ts';
import { createOperationalRuntime } from '../../../ops/index.ts';
import {
  SPLUNK_ES_ALLOWED_HOSTS_ENV_VAR,
  SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR,
  SPLUNK_ES_ALLOWED_PORTS_ENV_VAR,
  SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR,
  SPLUNK_ES_CA_CERT_PATH_ENV_VAR,
  SPLUNK_ES_CAPABILITY_NAMES,
  SplunkEsError,
  SplunkEsIntegrationService,
  SplunkEsMutationLedger,
  computeMutationRequestFingerprint,
  createSplunkEsAdminRouter,
  validateSplunkEs7NotableUpdateFormBody,
  validateSplunkEs8FindingUpdateJsonBody,
} from './index.ts';

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function createVaultEnv(
  extra: Record<string, string | undefined> = {}
): Record<string, string | undefined> {
  return {
    NODE_ENV: 'test',
    SOVAEYE_PROVIDER_SECRET_KEY: 'a'.repeat(64),
    [SPLUNK_ES_ALLOWED_HOSTS_ENV_VAR]: '.example.com,.splunkcloud.com',
    [SPLUNK_ES_ALLOWED_PORTS_ENV_VAR]: '8089,443',
    ...extra,
  };
}

function createDnsMock(
  records: Record<string, { v4?: string[]; v6?: string[] }>
): DnsResolverAdapter {
  return {
    async resolve4(hostname: string): Promise<string[]> {
      const entry = records[hostname.toLowerCase()];
      if (!entry?.v4 || entry.v4.length === 0) {
        const err = new Error(`ENOTFOUND ${hostname}`) as NodeJS.ErrnoException;
        err.code = 'ENOTFOUND';
        throw err;
      }
      return entry.v4;
    },
    async resolve6(hostname: string): Promise<string[]> {
      const entry = records[hostname.toLowerCase()];
      if (!entry?.v6 || entry.v6.length === 0) {
        const err = new Error(`ENODATA ${hostname}`) as NodeJS.ErrnoException;
        err.code = 'ENODATA';
        throw err;
      }
      return entry.v6;
    },
  };
}

interface RecordedRequest {
  readonly method: string;
  readonly hostname: string;
  readonly path: string;
  readonly query: string;
  readonly body: string;
  readonly headers: Record<string, string>;
}

type MockResponse = {
  status: number;
  body: unknown;
  headers?: Record<string, string>;
  rawBody?: string;
};

function createMockTransport(
  handler: (req: RecordedRequest) => MockResponse | Promise<MockResponse>
): { transport: PinnedTransportAdapter; requests: RecordedRequest[] } {
  const requests: RecordedRequest[] = [];
  const transport: PinnedTransportAdapter = {
    async request(
      opts: PinnedTransportRequestOptions
    ): Promise<PinnedTransportResponse> {
      const bodyStr = typeof opts.body === 'string' ? opts.body : '';
      const recorded: RecordedRequest = {
        method: opts.method,
        hostname: opts.url.hostname,
        path: opts.url.pathname,
        query: opts.url.search,
        body: bodyStr,
        headers: { ...opts.headers },
      };
      requests.push(recorded);

      const res = await handler(recorded);
      const payloadStr =
        res.rawBody !== undefined
          ? res.rawBody
          : typeof res.body === 'string'
            ? res.body
            : JSON.stringify(res.body);
      const byteLen = Buffer.byteLength(payloadStr, 'utf8');
      if (byteLen > opts.maxResponseBytes) {
        throw new SafeNetworkError(
          'RESPONSE_TOO_LARGE',
          502,
          'Response exceeded maximum safe response size.'
        );
      }
      return {
        statusCode: res.status,
        headers: {
          'content-type': 'application/json',
          ...(res.headers ?? {}),
        },
        setCookieHeaders: [],
        body: payloadStr,
        truncated: false,
        connectedAddress: opts.pinnedAddress.address,
      };
    },
  };
  return { transport, requests };
}

function es7ServerInfoPayload() {
  return {
    entry: [
      {
        name: 'server-info',
        content: {
          version: '9.2.1',
          product_type: 'enterprise',
          instance_type: 'download',
          serverName: 'es7-sh01.example.com',
        },
      },
    ],
  };
}

function es7AppPayload() {
  return {
    entry: [
      {
        name: 'SplunkEnterpriseSecuritySuite',
        content: {
          version: '7.3.2',
          label: 'Splunk Enterprise Security',
          disabled: false,
        },
      },
    ],
  };
}

function es8ServerInfoPayload(isCloud = false) {
  return {
    entry: [
      {
        name: 'server-info',
        content: {
          version: '9.3.1',
          product_type: 'enterprise',
          instance_type: isCloud ? 'cloud' : 'download',
          is_cloud: isCloud,
          serverName: isCloud ? 'sh1.tenant.splunkcloud.com' : 'es8-sh01.example.com',
        },
      },
    ],
  };
}

function es8AppPayload(version = '8.1.2') {
  return {
    entry: [
      {
        name: 'SplunkEnterpriseSecuritySuite',
        content: {
          version,
          label: 'Splunk Enterprise Security',
          disabled: false,
        },
      },
    ],
  };
}

function es7ReviewStatusesPayload() {
  return {
    entry: [
      {
        name: '1',
        content: {
          label: 'New',
          description: 'Untriaged notable event',
          default: true,
          end: false,
          disabled: false,
          selected: true,
          transitions: '2,3,5',
        },
      },
      {
        name: '2',
        content: {
          label: 'In Progress',
          description: 'Assigned to SOC analyst',
          default: false,
          end: false,
          disabled: false,
          selected: true,
          transitions: '3,4,5',
        },
      },
      {
        name: '3',
        content: {
          label: 'Pending',
          description: 'Awaiting external response',
          default: false,
          end: false,
          disabled: false,
          selected: true,
          transitions: '2,5',
        },
      },
      {
        name: '5',
        content: {
          label: 'Closed',
          description: 'Investigation closed',
          default: false,
          end: true,
          disabled: false,
          selected: true,
          transitions: '2',
        },
      },
      {
        name: '9',
        content: {
          label: 'Deprecated Legacy',
          description: 'Disabled review status',
          default: false,
          end: false,
          disabled: true,
          selected: false,
          transitions: '',
        },
      },
    ],
  };
}

interface Es7MockState {
  status: string;
  statusLabel: string;
  urgency: string;
  owner: string;
  disposition: string;
  comment: string;
}

function createEs7StatefulMock(options: {
  initialState?: Partial<Es7MockState>;
  onUpdate?: (
    req: RecordedRequest,
    state: Es7MockState,
    params: URLSearchParams
  ) => MockResponse | Promise<MockResponse>;
} = {}) {
  const state: Es7MockState = {
    status: '1',
    statusLabel: 'New',
    urgency: 'high',
    owner: 'unassigned',
    disposition: 'disposition:1',
    comment: 'Initial alert',
    ...options.initialState,
  };
  let jobCounter = 0;

  const { transport, requests } = createMockTransport(async (req) => {
    if (req.path === '/services/server/info') {
      return { status: 200, body: es7ServerInfoPayload() };
    }
    if (req.path === '/services/apps/local/SplunkEnterpriseSecuritySuite') {
      return { status: 200, body: es7AppPayload() };
    }
    if (req.path === '/services/apps/local/missioncontrol') {
      return { status: 404, body: { messages: [{ text: 'Not Found' }] } };
    }
    if (req.path === '/services/authentication/current-context') {
      return {
        status: 200,
        body: {
          entry: [
            {
              name: 'current-context',
              content: {
                username: 'sovaeye_es_svc',
                roles: ['ess_analyst', 'user'],
                capabilities: ['search', 'edit_notable_events', 'list_storage_passwords'],
              },
            },
          ],
        },
      };
    }
    if (
      req.path === '/services/configs/conf-reviewstatuses' ||
      req.path === '/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses'
    ) {
      return { status: 200, body: es7ReviewStatusesPayload() };
    }
    if (
      req.path === '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs' &&
      req.method === 'POST'
    ) {
      jobCounter += 1;
      return { status: 201, body: { sid: `es7_job_${jobCounter}` } };
    }
    if (
      /^\/servicesNS\/nobody\/SplunkEnterpriseSecuritySuite\/search\/jobs\/es7_job_\d+$/.test(
        req.path
      ) &&
      req.method === 'GET'
    ) {
      return {
        status: 200,
        body: {
          entry: [{ content: { isDone: true, dispatchState: 'DONE', resultCount: 1 } }],
        },
      };
    }
    if (
      /^\/servicesNS\/nobody\/SplunkEnterpriseSecuritySuite\/search\/jobs\/es7_job_\d+$/.test(
        req.path
      ) &&
      req.method === 'DELETE'
    ) {
      return { status: 200, body: { messages: [] } };
    }
    if (
      /^\/servicesNS\/nobody\/SplunkEnterpriseSecuritySuite\/search\/jobs\/es7_job_\d+\/results$/.test(
        req.path
      ) &&
      req.method === 'GET'
    ) {
      return {
        status: 200,
        body: {
          results: [
            {
              event_id: 'notable-uuid-7001@@notable@@abc123',
              rule_name: 'Brute Force Access Behavior Detected',
              rule_title: 'Brute Force on prod-bastion',
              rule_description: 'Multiple authentication failures detected',
              status: state.status,
              status_label: state.statusLabel,
              urgency: state.urgency,
              severity: 'high',
              owner: state.owner,
              disposition: state.disposition,
              disposition_label: 'Undetermined',
              security_domain: 'access',
              _time: '2026-04-12T10:00:00Z',
            },
          ],
        },
      };
    }
    if (req.path === '/services/notable_update' && req.method === 'POST') {
      const params = new URLSearchParams(req.body);
      if (options.onUpdate) {
        return options.onUpdate(req, state, params);
      }
      const nextStatus = params.get('status');
      if (nextStatus) {
        state.status = nextStatus;
        const labelMap: Record<string, string> = {
          '1': 'New',
          '2': 'In Progress',
          '3': 'Pending',
          '5': 'Closed',
        };
        state.statusLabel = labelMap[nextStatus] ?? nextStatus;
      }
      if (params.get('urgency')) state.urgency = params.get('urgency')!;
      if (params.get('newOwner')) state.owner = params.get('newOwner')!;
      if (params.get('disposition')) state.disposition = params.get('disposition')!;
      if (params.get('comment')) state.comment = params.get('comment')!;
      return {
        status: 200,
        headers: { 'x-request-id': 'splunk-es7-req-001' },
        body: {
          success: true,
          message: 'Updated 1 notable event.',
          updated: 1,
        },
      };
    }
    return { status: 404, body: { messages: [{ text: `Unhandled ${req.path}` }] } };
  });

  return { transport, requests, state };
}

interface Es8MockState {
  status: string;
  urgency: string;
  owner: string;
  disposition: string;
}

function createEs8StatefulMock(options: {
  isCloud?: boolean;
  esVersion?: string;
  initialState?: Partial<Es8MockState>;
  onUpdate?: (
    req: RecordedRequest,
    state: Es8MockState,
    parsedBody: Record<string, unknown>
  ) => MockResponse | Promise<MockResponse>;
} = {}) {
  const state: Es8MockState = {
    status: 'New',
    urgency: 'high',
    owner: 'unassigned',
    disposition: 'Undetermined',
    ...options.initialState,
  };
  const findingId = 'finding-mc-8001';

  const { transport, requests } = createMockTransport(async (req) => {
    if (req.path === '/services/server/info') {
      return { status: 200, body: es8ServerInfoPayload(options.isCloud ?? false) };
    }
    if (req.path === '/services/apps/local/SplunkEnterpriseSecuritySuite') {
      return { status: 200, body: es8AppPayload(options.esVersion ?? '8.1.2') };
    }
    if (req.path === '/services/apps/local/missioncontrol') {
      return {
        status: 200,
        body: { entry: [{ name: 'missioncontrol', content: { version: '8.1.2', disabled: false } }] },
      };
    }
    if (req.path === '/servicesNS/nobody/missioncontrol/public/v2/findings' && req.method === 'GET') {
      return {
        status: 200,
        body: {
          items: [
            {
              id: findingId,
              title: 'Suspicious PowerShell Execution',
              description: 'Encoded command executed on host',
              status: state.status,
              urgency: state.urgency,
              owner: state.owner,
              disposition: state.disposition,
              create_time: '2026-04-12T10:00:00Z',
              update_time: '2026-04-12T10:05:00Z',
            },
          ],
          total: 1,
        },
      };
    }
    if (
      req.path === `/servicesNS/nobody/missioncontrol/public/v2/findings/${findingId}` &&
      req.method === 'GET'
    ) {
      return {
        status: 200,
        body: {
          id: findingId,
          title: 'Suspicious PowerShell Execution',
          description: 'Encoded command executed on host',
          status: state.status,
          urgency: state.urgency,
          owner: state.owner,
          disposition: state.disposition,
          create_time: '2026-04-12T10:00:00Z',
          update_time: '2026-04-12T10:05:00Z',
        },
      };
    }
    if (
      req.path === `/servicesNS/nobody/missioncontrol/public/v2/findings/${findingId}` &&
      req.method === 'POST'
    ) {
      const parsedBody = JSON.parse(req.body || '{}') as Record<string, unknown>;
      if (options.onUpdate) {
        return options.onUpdate(req, state, parsedBody);
      }
      if (typeof parsedBody.status === 'string') state.status = parsedBody.status;
      if (typeof parsedBody.urgency === 'string') state.urgency = parsedBody.urgency;
      if (typeof parsedBody.owner === 'string') state.owner = parsedBody.owner;
      if (typeof parsedBody.disposition === 'string') {
        state.disposition = parsedBody.disposition;
      }
      return {
        status: 200,
        headers: { 'x-request-id': 'splunk-es8-req-001' },
        body: {
          id: findingId,
          status: state.status,
          urgency: state.urgency,
          owner: state.owner,
          disposition: state.disposition,
        },
      };
    }
    if (req.path === '/servicesNS/nobody/missioncontrol/public/v2/investigations' && req.method === 'GET') {
      return { status: 200, body: { items: [], total: 0 } };
    }
    if (req.path === '/services/authentication/current-context') {
      return {
        status: 200,
        body: {
          entry: [
            {
              name: 'current-context',
              content: {
                username: 'sovaeye_es8_svc',
                roles: ['ess_analyst', 'user'],
                capabilities: ['search', 'edit_notable_events'],
              },
            },
          ],
        },
      };
    }
    if (
      req.path === '/services/configs/conf-reviewstatuses' ||
      req.path === '/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses'
    ) {
      return { status: 200, body: es7ReviewStatusesPayload() };
    }
    return { status: 404, body: { messages: [{ text: `Unhandled ${req.path}` }] } };
  });

  return { transport, requests, state, findingId };
}

function createServiceHarness(options: {
  transport: PinnedTransportAdapter;
  envExtra?: Record<string, string | undefined>;
  dnsRecords?: Record<string, { v4?: string[]; v6?: string[] }>;
  mutationRateLimitMax?: number;
}) {
  const env = createVaultEnv(options.envExtra);
  const db = new OperationalDatabase({ dbPath: ':memory:' });
  const vault = new ProviderSecretVault(() => env);
  const auditLog = new AuditLogService(db);
  const dnsResolver = createDnsMock(
    options.dnsRecords ?? {
      'es7.example.com': { v4: ['93.184.216.34'] },
      'es8.example.com': { v4: ['93.184.216.35'] },
      'tenant.splunkcloud.com': { v4: ['93.184.216.36'] },
    }
  );
  const service = new SplunkEsIntegrationService({
    db,
    vault,
    auditLog,
    envProvider: () => env,
    dnsResolver,
    transport: options.transport,
    notablePollIntervalMs: 1,
    notableMaxPollAttempts: 3,
    mutationRateLimitMax: options.mutationRateLimitMax ?? 50,
  });
  return { db, vault, auditLog, service, env, dnsResolver };
}

describe('Stage E3-D3 — Controlled Notable & Mission Control Finding Triage Mutations', () => {
  // ==========================================================================
  // 1. Migration v11 & Persistent Mutation Ledger
  // ==========================================================================
  describe('Migration v11 & Persistent Mutation Ledger', () => {
    it('reaches schema v11 on fresh database and upgrades existing v10 DB preserving HEC, ES, and IAM rows', async () => {
      const tmpDir = createTempDir('sovaeye-e3d3-mig-');
      const dbPath = path.join(tmpDir, 'upgrade.db');
      const env = createVaultEnv({
        SOVAEYE_DB_PATH: dbPath,
        SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
        SOVAEYE_SPLUNK_ALLOWED_HOSTS: '.example.com',
      });

      try {
        const rt1 = createOperationalRuntime(env);
        assert.ok(rt1.db.getSchemaVersion() >= 11);
        assert.equal(rt1.db.getTableCounts().splunk_es_mutation_requests, 0);

        // Seed real HEC and ES integrations through production repositories
        rt1.splunkIntegrations.createIntegration(
          {
            name: 'Primary HEC',
            enabled: true,
            hecEndpointUrl: 'https://hec.example.com:8088/services/collector/event',
            hecToken: 'hec-token-upgrade-preserve-1234',
            targetIndex: 'main',
            defaultSource: 'sovaeye',
          },
          'admin'
        );
        rt1.splunkEsIntegrations.createIntegration(
          {
            name: 'ES 7 Cluster',
            deploymentType: 'on_prem',
            configuredVersionFamily: 'es_7x',
            endpointUrl: 'https://es7.example.com:8089',
            authenticationType: 'bearer_token',
            credentialToken: 'es-token-upgrade-preserve-9999',
          },
          'admin'
        );

        // Simulate a v10 database snapshot by dropping v11/v12 mutation tables and migration rows
        rt1.db
          .getConnection()
          .exec(
            'DROP TABLE IF EXISTS splunk_es_mutation_events; DROP TABLE splunk_es_mutation_requests; PRAGMA user_version = 10;'
          );
        rt1.db
          .getConnection()
          .prepare('DELETE FROM schema_migrations WHERE version >= 11')
          .run();
        const v10Row = rt1.db
          .getConnection()
          .prepare('SELECT MAX(version) AS v FROM schema_migrations')
          .get() as { v: number };
        assert.equal(v10Row.v, 10);
        await rt1.shutdown('SIMULATE_V10_UPGRADE');

        // Re-open database: v11+ migrations must apply cleanly without touching existing HEC/ES/IAM tables
        const db2 = new OperationalDatabase({ dbPath });
        assert.ok(db2.getSchemaVersion() >= 11);
        assert.equal(db2.getTableCounts().splunk_integrations, 1);
        assert.equal(db2.getTableCounts().splunk_es_integrations, 1);
        assert.equal(db2.getTableCounts().splunk_es_mutation_requests, 0);
        assert.ok(db2.getTableCounts().iam_permissions >= 62);
        db2.close();
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    it('enforces UNIQUE(integration_id, idempotency_key), deterministic SHA-256 fingerprints, secret scrubbing, and crash recovery', () => {
      const mock = createEs7StatefulMock();
      const { db, service } = createServiceHarness({ transport: mock.transport });
      const createdInt = service.createIntegration(
        {
          name: 'ES 7 Ledger Test',
          deploymentType: 'on_prem',
          configuredVersionFamily: 'es_7x',
          endpointUrl: 'https://es7.example.com:8089',
          authenticationType: 'bearer_token',
          credentialToken: 'es7-ledger-secret-token-1234',
        },
        'admin'
      );
      const esIntId = createdInt.id;

      const ledger = new SplunkEsMutationLedger(db);
      const fp1 = computeMutationRequestFingerprint({
        integrationId: esIntId,
        targetType: 'notable',
        targetId: 'notable-1',
        expectedState: { statusId: '1', owner: 'unassigned' },
        changes: { statusId: '2', owner: 'alice' },
      });
      const fp2 = computeMutationRequestFingerprint({
        integrationId: esIntId,
        targetType: 'notable',
        targetId: 'notable-1',
        expectedState: { owner: 'unassigned', statusId: '1' },
        changes: { owner: 'alice', statusId: '2' },
      });
      assert.equal(fp1, fp2, 'Fingerprint must be canonical regardless of key order');

      // Claim #1 -> claimed
      const c1 = ledger.claimOrGet({
        integrationId: esIntId,
        idempotencyKey: 'idem-key-00001',
        requestFingerprint: fp1,
        targetType: 'notable',
        targetId: 'notable-1',
        adapterId: 'es7_adapter',
        operationId: 'es_legacy_notable_update',
        actorId: 'analyst1',
        correlationId: 'corr-1',
        reason: 'Bearer SuperSecretTokenShouldBeScrubbed123456',
        requestedChanges: { statusId: '2', owner: 'alice' },
        expectedState: { statusId: '1', owner: 'unassigned' },
      });
      assert.equal(c1.outcome, 'claimed');
      assert.equal(c1.record.status, 'pending');
      assert.ok(
        !c1.record.reason?.includes('SuperSecretTokenShouldBeScrubbed123456'),
        'Ledger must scrub Bearer tokens before persisting'
      );

      // Duplicate claim with same key + same fingerprint -> existing
      const c2 = ledger.claimOrGet({
        integrationId: esIntId,
        idempotencyKey: 'idem-key-00001',
        requestFingerprint: fp1,
        targetType: 'notable',
        targetId: 'notable-1',
        adapterId: 'es7_adapter',
        operationId: 'es_legacy_notable_update',
        actorId: 'analyst1',
        correlationId: 'corr-2',
        reason: 'retry',
        requestedChanges: { statusId: '2', owner: 'alice' },
        expectedState: { statusId: '1', owner: 'unassigned' },
      });
      assert.equal(c2.outcome, 'existing');
      assert.equal(c2.record.id, c1.record.id);

      // Duplicate claim with same key + different fingerprint -> conflict
      const c3 = ledger.claimOrGet({
        integrationId: esIntId,
        idempotencyKey: 'idem-key-00001',
        requestFingerprint: 'f'.repeat(64),
        targetType: 'notable',
        targetId: 'notable-1',
        adapterId: 'es7_adapter',
        operationId: 'es_legacy_notable_update',
        actorId: 'analyst1',
        correlationId: 'corr-3',
        reason: 'different',
        requestedChanges: { statusId: '5' },
        expectedState: { statusId: '1' },
      });
      assert.equal(c3.outcome, 'conflict');

      // Create a second row and move it to 'dispatched' to test crash recovery
      const c4 = ledger.claimOrGet({
        integrationId: esIntId,
        idempotencyKey: 'idem-key-00002',
        requestFingerprint: fp1,
        targetType: 'notable',
        targetId: 'notable-2',
        adapterId: 'es7_adapter',
        operationId: 'es_legacy_notable_update',
        actorId: 'analyst1',
        correlationId: 'corr-4',
        reason: 'crash test',
        requestedChanges: { statusId: '2' },
        expectedState: { statusId: '1' },
      });
      assert.equal(c4.outcome, 'claimed');
      ledger.markDispatched(c4.record.id);

      const recovered = db.recoverOrphanedSplunkEsMutations(new Date().toISOString());
      assert.equal(recovered.markedReconciliationRequired, 1);
      assert.equal(recovered.markedFailedPreDispatch, 1);

      const pendingAfter = ledger.getById(esIntId, c1.record.id);
      const dispatchedAfter = ledger.getById(esIntId, c4.record.id);
      assert.equal(pendingAfter?.status, 'failed');
      assert.equal(pendingAfter?.errorCode, 'INTERRUPTED_BEFORE_DISPATCH');
      assert.equal(dispatchedAfter?.status, 'reconciliation_required');
      assert.equal(dispatchedAfter?.errorCode, 'INTERRUPTED_AFTER_DISPATCH');
      db.close();
    });
  });

  // ==========================================================================
  // 2. ES 7.x Controlled Notable Mutations
  // ==========================================================================
  describe('ES 7.x Controlled Single-Notable Triage Mutations', () => {
    it('executes single-notable triage update with dynamic conf-reviewstatuses check, before/after audit, and idempotent replay', async () => {
      const mock = createEs7StatefulMock();
      const { db, service, auditLog } = createServiceHarness({
        transport: mock.transport,
      });

      const integration = service.createIntegration(
        {
          name: 'ES 7 Production',
          deploymentType: 'on_prem',
          configuredVersionFamily: 'es_7x',
          endpointUrl: 'https://es7.example.com:8089',
          authenticationType: 'bearer_token',
          credentialToken: 'es7-super-secret-bearer-token-value-9999',
        },
        'admin'
      );
      await service.testConnection(integration.id, 'admin');

      // Capability registry must expose additive notable_update (honestly not_tested on discovery) and keep legacy/RBA deferred
      const report = service.getCapabilityReport(integration.id);
      const capMap = Object.fromEntries(report.capabilities.map((c) => [c.capability, c.status]));
      assert.equal(capMap.notable_update, 'not_tested');
      assert.equal(capMap.mission_control_finding_update, 'unsupported');
      assert.equal(capMap.mission_control_investigation_update, 'unsupported');
      assert.equal(capMap.legacy_notable_update, 'deferred');
      assert.equal(capMap.rba_support, 'deferred');
      assert.ok(
        capMap.correlation_search_deploy === 'deferred' ||
          capMap.correlation_search_deploy === 'requires_permission'
      );

      const requestCountBefore = mock.requests.length;
      const result = await service.mutateNotable(
        integration.id,
        'notable-uuid-7001@@notable@@abc123',
        {
          idempotencyKey: 'es7-triage-key-001',
          expectedState: {
            statusId: '1',
            urgency: 'high',
            owner: 'unassigned',
          },
          changes: {
            statusId: '2',
            urgency: 'critical',
            owner: 'soc_analyst',
            comment: 'Escalating brute force alert for active triage',
          },
          reason: 'Confirmed multi-host credential stuffing',
        },
        'soc_analyst',
        'corr-es7-001'
      );

      assert.equal(result.httpStatus, 200);
      assert.equal(result.idempotentReplay, false);
      assert.equal(result.reconciliationRequired, false);
      assert.equal(result.mutation.status, 'succeeded');
      assert.equal(result.mutation.targetType, 'notable');
      assert.equal(result.mutation.adapterId, 'es7_adapter');
      assert.equal(result.mutation.beforeState?.statusId, '1');
      assert.equal(result.mutation.afterState?.statusId, '2');
      assert.equal(result.mutation.afterState?.owner, 'soc_analyst');
      assert.equal(result.mutation.remoteHttpStatus, 200);

      // Verify wire payload sent to POST /services/notable_update
      const updateReqs = mock.requests
        .slice(requestCountBefore)
        .filter((r) => r.path === '/services/notable_update');
      assert.equal(updateReqs.length, 1);
      assert.equal(updateReqs[0].method, 'POST');
      const formParams = new URLSearchParams(updateReqs[0].body);
      assert.deepEqual(formParams.getAll('ruleUIDs'), ['notable-uuid-7001@@notable@@abc123']);
      assert.equal(formParams.get('searchID'), null);
      assert.equal(formParams.get('status'), '2');
      assert.equal(formParams.get('urgency'), 'critical');
      assert.equal(formParams.get('newOwner'), 'soc_analyst');
      assert.equal(formParams.get('output_mode'), 'json');

      // Replay with identical key and payload must NOT re-dispatch to Splunk
      const totalReqsBeforeReplay = mock.requests.length;
      const replay = await service.mutateNotable(
        integration.id,
        'notable-uuid-7001@@notable@@abc123',
        {
          idempotencyKey: 'es7-triage-key-001',
          expectedState: {
            statusId: '1',
            urgency: 'high',
            owner: 'unassigned',
          },
          changes: {
            statusId: '2',
            urgency: 'critical',
            owner: 'soc_analyst',
            comment: 'Escalating brute force alert for active triage',
          },
          reason: 'Confirmed multi-host credential stuffing',
        },
        'soc_analyst',
        'corr-es7-001-replay'
      );
      assert.equal(replay.httpStatus, 200);
      assert.equal(replay.idempotentReplay, true);
      assert.equal(replay.mutation.id, result.mutation.id);
      assert.equal(mock.requests.length, totalReqsBeforeReplay);

      // Reusing key with different payload must fail with 409 SPLUNK_ES_IDEMPOTENCY_CONFLICT
      await assert.rejects(
        () =>
          service.mutateNotable(
            integration.id,
            'notable-uuid-7001@@notable@@abc123',
            {
              idempotencyKey: 'es7-triage-key-001',
              expectedState: { statusId: '1' },
              changes: { statusId: '5' },
            },
            'soc_analyst'
          ),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.statusCode === 409 &&
          err.code === 'SPLUNK_ES_IDEMPOTENCY_CONFLICT'
      );

      // Verify minimized before/after audit trail and zero secret leakage
      const auditEvents = auditLog.list({ limit: 50 });
      const actions = auditEvents.map((e) => e.action);
      assert.ok(actions.includes('splunk_es.mutation.requested'));
      assert.ok(actions.includes('splunk_es.mutation.dispatched'));
      assert.ok(actions.includes('splunk_es.mutation.succeeded'));
      const serializedAudit = JSON.stringify(auditEvents);
      assert.ok(!serializedAudit.includes('es7-super-secret-bearer-token-value-9999'));
      db.close();
    });

    it('rejects invalid or disabled tenant review status IDs, disallowed status transitions, searchID/bulk payloads, and ambiguous HTTP 200 responses', async () => {
      let respondEmptyOk = false;
      const mock = createEs7StatefulMock({
        onUpdate: (_req, _state, params) => {
          if (respondEmptyOk) {
            return { status: 200, body: {} };
          }
          return {
            status: 200,
            body: { success: false, message: `Rejected status ${params.get('status')}` },
          };
        },
      });
      const { db, service } = createServiceHarness({ transport: mock.transport });
      const integration = service.createIntegration(
        {
          name: 'ES 7 Strict',
          deploymentType: 'on_prem',
          configuredVersionFamily: 'es_7x',
          endpointUrl: 'https://es7.example.com:8089',
          authenticationType: 'bearer_token',
          credentialToken: 'es7-secret-token-222222222',
        },
        'admin'
      );
      await service.testConnection(integration.id, 'admin');

      // 1. Disabled status ID '9' -> 422
      await assert.rejects(
        () =>
          service.mutateNotable(
            integration.id,
            'notable-uuid-7001@@notable@@abc123',
            {
              idempotencyKey: 'es7-disabled-status-1',
              expectedState: { statusId: '1' },
              changes: { statusId: '9' },
            },
            'analyst'
          ),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.statusCode === 422 &&
          err.code === 'SPLUNK_ES_INVALID_REVIEW_STATUS'
      );

      // 2. Non-existent status ID '99' -> 422
      await assert.rejects(
        () =>
          service.mutateNotable(
            integration.id,
            'notable-uuid-7001@@notable@@abc123',
            {
              idempotencyKey: 'es7-unknown-status-1',
              expectedState: { statusId: '1' },
              changes: { statusId: '99' },
            },
            'analyst'
          ),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.statusCode === 422 &&
          err.code === 'SPLUNK_ES_INVALID_REVIEW_STATUS'
      );

      // 3. Disallowed transition from '1' (allowed transitions: 2,3,5) -> '1' -> wait test with status '3' -> '1'
      mock.state.status = '3';
      mock.state.statusLabel = 'Pending';
      await assert.rejects(
        () =>
          service.mutateNotable(
            integration.id,
            'notable-uuid-7001@@notable@@abc123',
            {
              idempotencyKey: 'es7-bad-transition-1',
              expectedState: { statusId: '3' },
              changes: { statusId: '1' },
            },
            'analyst'
          ),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.statusCode === 422 &&
          err.code === 'SPLUNK_ES_TRANSITION_NOT_ALLOWED'
      );

      // 4. Form validator strictly blocks searchID and multiple ruleUIDs
      assert.throws(
        () =>
          validateSplunkEs7NotableUpdateFormBody(
            'ruleUIDs=notable-1&searchID=sid_12345&status=2&output_mode=json'
          ),
        (err: unknown) => (err as { code?: string }).code === 'SPLUNK_ES_MUTATION_PARAM_PROHIBITED'
      );
      assert.throws(
        () =>
          validateSplunkEs7NotableUpdateFormBody(
            'ruleUIDs=notable-1&ruleUIDs=notable-2&status=2&output_mode=json'
          ),
        (err: unknown) => (err as { code?: string }).code === 'SPLUNK_ES_MUTATION_DUPLICATE_PARAM'
      );

      // 5. Remote HTTP 200 with success:false -> fails closed (422)
      mock.state.status = '1';
      await assert.rejects(
        () =>
          service.mutateNotable(
            integration.id,
            'notable-uuid-7001@@notable@@abc123',
            {
              idempotencyKey: 'es7-remote-false-1',
              expectedState: { statusId: '1' },
              changes: { statusId: '2' },
            },
            'analyst'
          ),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.code === 'SPLUNK_ES_MUTATION_REJECTED_BY_REMOTE'
      );

      // 6. Remote HTTP 200 with empty `{}` -> fails closed (502)
      respondEmptyOk = true;
      await assert.rejects(
        () =>
          service.mutateNotable(
            integration.id,
            'notable-uuid-7001@@notable@@abc123',
            {
              idempotencyKey: 'es7-empty-200-1',
              expectedState: { statusId: '1' },
              changes: { statusId: '2' },
            },
            'analyst'
          ),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.statusCode === 502 &&
          err.code === 'SPLUNK_ES_MALFORMED_RESPONSE'
      );

      db.close();
    });
  });

  // ==========================================================================
  // 3. ES 8.x Controlled Mission Control Finding Mutations & Investigation Block
  // ==========================================================================
  describe('ES 8.x Controlled Mission Control Finding Mutations', () => {
    it('executes single Mission Control Finding mutation with flat allowlisted JSON, rejects prohibited fields, and enforces version/Cloud posture', async () => {
      const mock = createEs8StatefulMock({ isCloud: true, esVersion: '8.1.2' });
      const { db, service } = createServiceHarness({ transport: mock.transport });

      const integration = service.createIntegration(
        {
          name: 'ES 8 Cloud Tenant',
          deploymentType: 'cloud',
          configuredVersionFamily: 'es_8x',
          endpointUrl: 'https://tenant.splunkcloud.com:8089',
          authenticationType: 'bearer_token',
          credentialToken: 'es8-cloud-secret-token-777777',
        },
        'admin'
      );
      await service.testConnection(integration.id, 'admin');

      // Capability check: finding update honestly not_tested on discovery; investigation update strictly deferred
      const report = service.getCapabilityReport(integration.id);
      const capMap = Object.fromEntries(report.capabilities.map((c) => [c.capability, c.status]));
      assert.equal(capMap.mission_control_finding_update, 'not_tested');
      assert.equal(capMap.notable_update, 'unsupported');
      assert.equal(capMap.mission_control_investigation_update, 'deferred');

      // ES 7 notable mutation must fail closed on ES 8 integration
      await assert.rejects(
        () =>
          service.mutateNotable(
            integration.id,
            'notable-1',
            {
              idempotencyKey: 'wrong-version-notable-1',
              expectedState: { statusId: '1' },
              changes: { statusId: '2' },
            },
            'analyst'
          ),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          (err.statusCode === 409 || err.statusCode === 422) &&
          err.code === 'SPLUNK_ES_VERSION_FAMILY_MISMATCH'
      );

      // Happy-path Finding triage mutation
      const res = await service.mutateFinding(
        integration.id,
        mock.findingId,
        {
          idempotencyKey: 'es8-finding-key-001',
          expectedState: {
            status: 'New',
            urgency: 'high',
            owner: 'unassigned',
          },
          changes: {
            status: 'In Progress',
            urgency: 'critical',
            owner: 'tier2_responder',
            disposition: 'True Positive - Suspicious Activity',
          },
          reason: 'Verified suspicious PowerShell command line',
        },
        'tier2_responder',
        'corr-es8-001'
      );

      assert.equal(res.httpStatus, 200);
      assert.equal(res.idempotentReplay, false);
      assert.equal(res.mutation.status, 'succeeded');
      assert.equal(res.mutation.targetType, 'finding');
      assert.equal(res.mutation.adapterId, 'es8_cloud_restricted');
      assert.equal(res.mutation.beforeState?.status, 'New');
      assert.equal(res.mutation.afterState?.status, 'In Progress');
      assert.equal(res.mutation.afterState?.owner, 'tier2_responder');
      assert.ok(
        res.limitations.some((l) => l.toLowerCase().includes('splunk cloud')),
        'Cloud limitations must be explicitly surfaced'
      );

      // Verify wire payload sent to POST /public/v2/findings/{id}
      const postReqs = mock.requests.filter(
        (r) =>
          r.method === 'POST' &&
          r.path === `/servicesNS/nobody/missioncontrol/public/v2/findings/${mock.findingId}`
      );
      assert.equal(postReqs.length, 1);
      const wireJson = JSON.parse(postReqs[0].body) as Record<string, unknown>;
      assert.deepEqual(Object.keys(wireJson).sort(), [
        'disposition',
        'owner',
        'status',
        'urgency',
      ]);

      // Reject prohibited/nested fields in Finding update JSON validator
      assert.throws(
        () =>
          validateSplunkEs8FindingUpdateJsonBody(
            JSON.stringify({ status: 'In Progress', comment: 'not allowed on v2 findings' })
          ),
        (err: unknown) => (err as { code?: string }).code === 'SPLUNK_ES_MUTATION_PARAM_NOT_ALLOWED'
      );
      assert.throws(
        () =>
          validateSplunkEs8FindingUpdateJsonBody(
            JSON.stringify({ status: { nested: 'object' } })
          ),
        (err: unknown) => (err as { code?: string }).code === 'SPLUNK_ES_MUTATION_FIELD_INVALID'
      );

      // Transport-level permanent block on Investigation mutations in Stage E3-D3
      await assert.rejects(
        () =>
          service.restClient.executeControlledMutationRequest({
            integrationId: integration.id,
            method: 'POST',
            apiPath: '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv-1',
            operationId: 'es_mc_investigation_update',
            body: JSON.stringify({ status: 'Closed' }),
            contentType: 'application/json',
          }),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.statusCode === 403 &&
          err.code === 'SPLUNK_ES_MUTATION_OPERATION_NOT_PERMITTED'
      );

      // Permanent read-only guarantee: executeReadOnlyRequest and executeOperationalReadRequest reject mutations
      await assert.rejects(
        () =>
          service.restClient.executeReadOnlyRequest({
            integrationId: integration.id,
            method: 'POST',
            apiPath: '/services/notable_update',
            operationId: 'es_legacy_notable_update',
          }),
        (err: unknown) =>
          err instanceof SplunkEsError && err.statusCode === 403
      );
      await assert.rejects(
        () =>
          service.restClient.executeOperationalReadRequest({
            integrationId: integration.id,
            method: 'POST',
            apiPath: `/servicesNS/nobody/missioncontrol/public/v2/findings/${mock.findingId}`,
            operationId: 'es_mc_finding_update_post',
          }),
        (err: unknown) =>
          err instanceof SplunkEsError && err.statusCode === 403
      );

      db.close();
    });

    it('rejects ES 8.x Finding mutation when minor version is unverified or when remote returns empty {} or MC_* error', async () => {
      let mode: 'empty' | 'mc_error' = 'empty';
      const mock = createEs8StatefulMock({
        esVersion: '8.1.2',
        onUpdate: () => {
          if (mode === 'empty') {
            return { status: 200, body: {} };
          }
          return {
            status: 200,
            body: { code: 'MC_INVALID_STATUS', message: 'Status is invalid' },
          };
        },
      });
      const { db, service } = createServiceHarness({ transport: mock.transport });
      const integration = service.createIntegration(
        {
          name: 'ES 8 Strict',
          deploymentType: 'on_prem',
          configuredVersionFamily: 'es_8x',
          endpointUrl: 'https://es8.example.com:8089',
          authenticationType: 'bearer_token',
          credentialToken: 'es8-secret-token-888888',
        },
        'admin'
      );
      await service.testConnection(integration.id, 'admin');

      // Empty {} -> 502 SPLUNK_ES_AMBIGUOUS_MUTATION_RESPONSE
      await assert.rejects(
        () =>
          service.mutateFinding(
            integration.id,
            mock.findingId,
            {
              idempotencyKey: 'es8-empty-200-key',
              expectedState: { status: 'New' },
              changes: { status: 'In Progress' },
            },
            'analyst'
          ),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.statusCode === 502 &&
          err.code === 'SPLUNK_ES_MALFORMED_RESPONSE'
      );

      // MC_* error inside 200 -> 422 SPLUNK_ES_MUTATION_REJECTED_BY_REMOTE
      mode = 'mc_error';
      await assert.rejects(
        () =>
          service.mutateFinding(
            integration.id,
            mock.findingId,
            {
              idempotencyKey: 'es8-mc-error-key',
              expectedState: { status: 'New' },
              changes: { status: 'In Progress' },
            },
            'analyst'
          ),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.code === 'SPLUNK_ES_MUTATION_REJECTED_BY_REMOTE'
      );

      // Clear detected_version in DB to simulate unverified ES 8 minor version -> 409
      db.getConnection()
        .prepare('UPDATE splunk_es_integrations SET detected_version = NULL WHERE id = ?')
        .run(integration.id);
      await assert.rejects(
        () =>
          service.mutateFinding(
            integration.id,
            mock.findingId,
            {
              idempotencyKey: 'es8-unverified-ver-key',
              expectedState: { status: 'New' },
              changes: { status: 'In Progress' },
            },
            'analyst'
          ),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.statusCode === 409 &&
          err.code === 'SPLUNK_ES_VERSION_UNVERIFIED'
      );

      db.close();
    });
  });

  // ==========================================================================
  // 4. State Drift, Timeout Reconciliation (No Auto-Retry), & Real TLS Fail-Closed
  // ==========================================================================
  describe('State Drift, Uncertain Timeout Reconciliation, & Transport Security', () => {
    it('blocks mutation on expectedState drift (409) with zero write dispatch', async () => {
      const mock = createEs7StatefulMock({ initialState: { status: '2', owner: 'bob' } });
      const { db, service } = createServiceHarness({ transport: mock.transport });
      const integration = service.createIntegration(
        {
          name: 'ES 7 Drift',
          deploymentType: 'on_prem',
          configuredVersionFamily: 'es_7x',
          endpointUrl: 'https://es7.example.com:8089',
          authenticationType: 'bearer_token',
          credentialToken: 'es7-drift-token-123456',
        },
        'admin'
      );
      await service.testConnection(integration.id, 'admin');

      await assert.rejects(
        () =>
          service.mutateNotable(
            integration.id,
            'notable-uuid-7001@@notable@@abc123',
            {
              idempotencyKey: 'es7-drift-key-001',
              expectedState: { statusId: '1', owner: 'unassigned' },
              changes: { statusId: '2', owner: 'alice' },
            },
            'alice'
          ),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.statusCode === 409 &&
          err.code === 'SPLUNK_ES_STATE_DRIFT_CONFLICT'
      );

      const writeReqs = mock.requests.filter((r) => r.path === '/services/notable_update');
      assert.equal(writeReqs.length, 0, 'Must never dispatch write when pre-mutation state drifted');
      db.close();
    });

    it('performs zero auto-retries on timeout, reconciles to 200 when remote applied, or returns 202 reconciliation_required and replays read-only', async () => {
      let applyChangeBeforeTimeout = true;
      const mock = createEs8StatefulMock({
        onUpdate: (_req, state, parsedBody) => {
          if (applyChangeBeforeTimeout) {
            if (typeof parsedBody.status === 'string') state.status = parsedBody.status;
            if (typeof parsedBody.owner === 'string') state.owner = parsedBody.owner;
          }
          throw new SafeNetworkError(
            'REQUEST_TIMEOUT',
            504,
            'Upstream Splunk ES socket timed out after request dispatch.'
          );
        },
      });
      const { db, service, auditLog } = createServiceHarness({ transport: mock.transport });
      const integration = service.createIntegration(
        {
          name: 'ES 8 Timeout Test',
          deploymentType: 'on_prem',
          configuredVersionFamily: 'es_8x',
          endpointUrl: 'https://es8.example.com:8089',
          authenticationType: 'bearer_token',
          credentialToken: 'es8-timeout-token-123456',
        },
        'admin'
      );
      await service.testConnection(integration.id, 'admin');

      // Case A: Remote actually applied mutation before response timed out -> reconciled (200) with ZERO write retry
      const resA = await service.mutateFinding(
        integration.id,
        mock.findingId,
        {
          idempotencyKey: 'es8-timeout-reconciled-1',
          expectedState: { status: 'New', owner: 'unassigned' },
          changes: { status: 'In Progress', owner: 'alice' },
        },
        'alice'
      );
      assert.equal(resA.httpStatus, 200);
      assert.equal(resA.reconciliationRequired, false);
      assert.equal(resA.mutation.status, 'reconciled');
      assert.equal(resA.mutation.reconciliationAttempts, 1);

      const writeCountA = mock.requests.filter(
        (r) => r.method === 'POST' && r.path.endsWith(`/findings/${mock.findingId}`)
      ).length;
      assert.equal(writeCountA, 1, 'Must never auto-retry POST after uncertain timeout');

      // Case B: Remote did NOT apply before timeout -> reconciliation_required (202 Accepted)
      applyChangeBeforeTimeout = false;
      const resB = await service.mutateFinding(
        integration.id,
        mock.findingId,
        {
          idempotencyKey: 'es8-timeout-unresolved-1',
          expectedState: { status: 'In Progress', owner: 'alice' },
          changes: { status: 'Closed', owner: 'bob' },
        },
        'bob'
      );
      assert.equal(resB.httpStatus, 202);
      assert.equal(resB.reconciliationRequired, true);
      assert.equal(resB.mutation.status, 'reconciliation_required');

      const writeCountAfterB = mock.requests.filter(
        (r) => r.method === 'POST' && r.path.endsWith(`/findings/${mock.findingId}`)
      ).length;
      assert.equal(writeCountAfterB, 2);

      // Replaying the same Idempotency-Key while reconciliation_required must do read-back ONLY (zero POST retry)
      mock.state.status = 'Closed';
      mock.state.owner = 'bob';
      const replayB = await service.mutateFinding(
        integration.id,
        mock.findingId,
        {
          idempotencyKey: 'es8-timeout-unresolved-1',
          expectedState: { status: 'In Progress', owner: 'alice' },
          changes: { status: 'Closed', owner: 'bob' },
        },
        'bob'
      );
      assert.equal(replayB.httpStatus, 200);
      assert.equal(replayB.idempotentReplay, true);
      assert.equal(replayB.reconciliationRequired, false);
      assert.equal(replayB.mutation.status, 'reconciled');

      const writeCountAfterReplay = mock.requests.filter(
        (r) => r.method === 'POST' && r.path.endsWith(`/findings/${mock.findingId}`)
      ).length;
      assert.equal(
        writeCountAfterReplay,
        2,
        'Replay of reconciliation_required must NEVER re-dispatch write POST'
      );

      const auditActions = auditLog.list({ limit: 100 }).map((e) => e.action);
      assert.ok(auditActions.includes('splunk_es.mutation.timed_out'));
      assert.ok(auditActions.includes('splunk_es.mutation.reconciliation_started'));
      assert.ok(auditActions.includes('splunk_es.mutation.reconciled'));
      assert.ok(auditActions.includes('splunk_es.mutation.reconciliation_unresolved'));
      db.close();
    });

    it('blocks disabled integrations, blocks redirects, and fails closed on untrusted TLS against a local self-signed HTTPS server', async () => {
      // 1. Disabled integration & redirect rejection
      const redirectMock = createEs8StatefulMock({
        onUpdate: () => ({
          status: 302,
          headers: { location: 'https://evil.example.com/steal' },
          body: '',
        }),
      });
      const { db, service } = createServiceHarness({ transport: redirectMock.transport });
      const integration = service.createIntegration(
        {
          name: 'ES 8 Redirect & Disable',
          deploymentType: 'on_prem',
          configuredVersionFamily: 'es_8x',
          endpointUrl: 'https://es8.example.com:8089',
          authenticationType: 'bearer_token',
          credentialToken: 'es8-redir-token-123456',
        },
        'admin'
      );
      await service.testConnection(integration.id, 'admin');

      // Redirect 302 on mutation -> rejected
      await assert.rejects(
        () =>
          service.mutateFinding(
            integration.id,
            redirectMock.findingId,
            {
              idempotencyKey: 'es8-redirect-key-1',
              expectedState: { status: 'New' },
              changes: { status: 'In Progress' },
            },
            'analyst'
          ),
        (err: unknown) => err instanceof SplunkEsError && err.statusCode >= 400
      );

      // Disable integration -> 409
      service.setEnabled(integration.id, false, 'admin');
      await assert.rejects(
        () =>
          service.mutateFinding(
            integration.id,
            redirectMock.findingId,
            {
              idempotencyKey: 'es8-disabled-int-1',
              expectedState: { status: 'New' },
              changes: { status: 'In Progress' },
            },
            'analyst'
          ),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.statusCode === 409 &&
          err.code === 'SPLUNK_ES_INTEGRATION_DISABLED'
      );
      db.close();

      // 2. Real TLS verification against local OpenSSL self-signed HTTPS server
      const tmpDir = createTempDir('sovaeye-e3d3-tls-');
      const keyPath = path.join(tmpDir, 'server.key');
      const certPath = path.join(tmpDir, 'server.crt');
      let server: https.Server | null = null;
      try {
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
            '/CN=es-local.internal',
            '-addext',
            'subjectAltName=DNS:es-local.internal,IP:127.0.0.1',
          ],
          { stdio: 'ignore' }
        );

        server = https.createServer(
          {
            key: fs.readFileSync(keyPath),
            cert: fs.readFileSync(certPath),
          },
          (_req, res) => {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ id: 'finding-1', status: 'In Progress' }));
          }
        );

        await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
        const port = (server.address() as AddressInfo).port;

        // Without custom CA configured, real TLS handshake must fail closed
        const tlsEnv = createVaultEnv({
          [SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR]: 'es-local.internal',
          [SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR]: '10.42.0.0/16',
          [SPLUNK_ES_ALLOWED_PORTS_ENV_VAR]: `8089,443,${port}`,
          [SPLUNK_ES_CA_CERT_PATH_ENV_VAR]: undefined,
        });
        const realTlsLoopbackTransport: PinnedTransportAdapter = {
          request(opts: PinnedTransportRequestOptions): Promise<PinnedTransportResponse> {
            return new Promise<PinnedTransportResponse>((resolve, reject) => {
              const req = https.request(
                {
                  host: '127.0.0.1',
                  port: Number(opts.url.port),
                  path: `${opts.url.pathname}${opts.url.search}`,
                  method: opts.method,
                  headers: {
                    ...opts.headers,
                    Host: opts.url.host,
                  },
                  servername: opts.url.hostname,
                  rejectUnauthorized: true,
                },
                (res) => {
                  const chunks: Buffer[] = [];
                  res.on('data', (c: Buffer) => chunks.push(c));
                  res.on('end', () => {
                    resolve({
                      statusCode: res.statusCode ?? 500,
                      headers: {},
                      setCookieHeaders: [],
                      body: Buffer.concat(chunks).toString('utf8'),
                      truncated: false,
                      connectedAddress: opts.pinnedAddress.address,
                    });
                  });
                }
              );
              req.on('error', (err) => {
                reject(
                  new SafeNetworkError(
                    'CONNECTION_FAILED',
                    502,
                    `TLS certificate verification failed: ${err.message}`
                  )
                );
              });
              if (typeof opts.body === 'string' && opts.body.length > 0) {
                req.write(opts.body);
              }
              req.end();
            });
          },
        };
        const tlsDb = new OperationalDatabase({ dbPath: ':memory:' });
        const tlsService = new SplunkEsIntegrationService({
          db: tlsDb,
          vault: new ProviderSecretVault(() => tlsEnv),
          auditLog: new AuditLogService(tlsDb),
          envProvider: () => tlsEnv,
          dnsResolver: createDnsMock({ 'es-local.internal': { v4: ['10.42.1.10'] } }),
          transport: realTlsLoopbackTransport,
        });

        const tlsInt = tlsService.createIntegration(
          {
            name: 'Local Untrusted TLS',
            deploymentType: 'on_prem',
            configuredVersionFamily: 'es_8x',
            endpointUrl: `https://es-local.internal:${port}`,
            authenticationType: 'bearer_token',
            credentialToken: 'local-tls-secret-token-1234',
            customCaEnabled: false,
          },
          'admin'
        );

        await assert.rejects(
          () =>
            tlsService.restClient.executeControlledMutationRequest({
              integrationId: tlsInt.id,
              method: 'POST',
              apiPath: '/servicesNS/nobody/missioncontrol/public/v2/findings/finding-1',
              operationId: 'es_mc_finding_update_post',
              body: JSON.stringify({ status: 'In Progress' }),
              contentType: 'application/json',
            }),
          (err: unknown) =>
            err instanceof SplunkEsError && err.category === 'tls_failed'
        );
        tlsDb.close();
      } finally {
        if (server) {
          await new Promise<void>((resolve) => server!.close(() => resolve()));
        }
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  // ==========================================================================
  // 5. Express API, Stage 8P RBAC Enforcement, Rate Limits & Runtime Recovery
  // ==========================================================================
  describe('Express Mutation API, Stage 8P RBAC, Rate Limits & Runtime Boot Recovery', () => {
    it('enforces 401/403/200/429 RBAC isolation across roles, blocks Investigation mutation routes, and scrubs secrets', async () => {
      const mock = createEs7StatefulMock();
      const { db, service, auditLog, env } = createServiceHarness({
        transport: mock.transport,
        mutationRateLimitMax: 2,
      });

      const iam = new IamService({ db, auditLog, env });
      const superSession = iam.bootstrapSuperAdmin(
        {
          username: 'rootadmin',
          email: 'rootadmin@sovaeye.local',
          displayName: 'Root Admin',
          password: 'ValidStrongPassword#2026!',
        },
        'api'
      );

      // Create dedicated least-privilege roles to prove strict RBAC separation
      const viewerRole = iam.createRole(superSession.actor, {
        name: 'es_notables_viewer',
        description: 'Read-only notables viewer',
        permissions: ['splunk_es.notables.view'],
      });
      const managerRole = iam.createRole(superSession.actor, {
        name: 'es_config_manager',
        description: 'ES config manager without notables.manage',
        permissions: ['splunk_es.view', 'splunk_es.manage', 'splunk.manage'],
      });
      const responderRole = iam.createRole(superSession.actor, {
        name: 'es_notables_responder',
        description: 'ES notable triage responder',
        permissions: ['splunk_es.notables.manage'],
      });

      iam.createUser(superSession.actor, {
        username: 'viewer1',
        email: 'viewer1@sovaeye.local',
        displayName: 'Viewer One',
        password: 'ViewerStrongPassword#2026!',
        roleIds: [viewerRole.id],
        mustChangePassword: false,
      });
      iam.createUser(superSession.actor, {
        username: 'cfgmgr1',
        email: 'cfgmgr1@sovaeye.local',
        displayName: 'Config Manager One',
        password: 'CfgMgrStrongPassword#2026!',
        roleIds: [managerRole.id],
        mustChangePassword: false,
      });
      iam.createUser(superSession.actor, {
        username: 'responder1',
        email: 'responder1@sovaeye.local',
        displayName: 'Responder One',
        password: 'ResponderStrongPassword#2026!',
        roleIds: [responderRole.id],
        mustChangePassword: false,
      });

      const viewerToken = iam.login({
        username: 'viewer1',
        password: 'ViewerStrongPassword#2026!',
      }).sessionToken;
      const cfgMgrToken = iam.login({
        username: 'cfgmgr1',
        password: 'CfgMgrStrongPassword#2026!',
      }).sessionToken;
      const responderToken = iam.login({
        username: 'responder1',
        password: 'ResponderStrongPassword#2026!',
      }).sessionToken;

      const integration = service.createIntegration(
        {
          name: 'ES 7 RBAC Cluster',
          deploymentType: 'on_prem',
          configuredVersionFamily: 'es_7x',
          endpointUrl: 'https://es7.example.com:8089',
          authenticationType: 'bearer_token',
          credentialToken: 'es7-rbac-secret-token-should-never-leak',
        },
        'rootadmin'
      );
      await service.testConnection(integration.id, 'rootadmin');

      const guards = createRbacGuards(iam, auditLog);
      const app = express();
      app.use(express.json());
      app.use(
        '/api/integrations/splunk-es',
        createSplunkEsAdminRouter({ splunkEsIntegrations: service, guards })
      );

      const server = app.listen(0, '127.0.0.1');
      await new Promise<void>((resolve) => server.once('listening', resolve));
      const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

      try {
        const mutationUrl = `${baseUrl}/api/integrations/splunk-es/${integration.id}/notables/notable-uuid-7001@@notable@@abc123/mutations`;
        const ledgerUrl = `${baseUrl}/api/integrations/splunk-es/${integration.id}/mutations`;
        const payload = {
          expectedState: { statusId: '1', urgency: 'high', owner: 'unassigned' },
          changes: { statusId: '2', owner: 'responder1' },
          reason: 'Initial SOC triage',
        };

        // 1. Unauthenticated -> 401
        const unauthRes = await fetch(mutationUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'idempotency-key': 'rbac-unauth-1' },
          body: JSON.stringify(payload),
        });
        assert.equal(unauthRes.status, 401);

        // 2. splunk_es.notables.view -> 403 on POST mutation, 200 on GET ledger
        const viewerPost = await fetch(mutationUrl, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${viewerToken}`,
            'content-type': 'application/json',
            'idempotency-key': 'rbac-viewer-1',
          },
          body: JSON.stringify(payload),
        });
        assert.equal(viewerPost.status, 403);

        const viewerLedger = await fetch(ledgerUrl, {
          headers: { authorization: `Bearer ${viewerToken}` },
        });
        assert.equal(viewerLedger.status, 200);

        // 3. splunk_es.manage + splunk.manage WITHOUT splunk_es.notables.manage -> 403 on BOTH POST and GET ledger
        const cfgPost = await fetch(mutationUrl, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${cfgMgrToken}`,
            'content-type': 'application/json',
            'idempotency-key': 'rbac-cfgmgr-1',
          },
          body: JSON.stringify(payload),
        });
        assert.equal(cfgPost.status, 403);

        const cfgLedger = await fetch(ledgerUrl, {
          headers: { authorization: `Bearer ${cfgMgrToken}` },
        });
        assert.equal(cfgLedger.status, 403);

        // 4. Prohibited field searchID -> 403
        const badFieldRes = await fetch(mutationUrl, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${responderToken}`,
            'content-type': 'application/json',
            'idempotency-key': 'rbac-bad-field-1',
          },
          body: JSON.stringify({ ...payload, searchID: 'sid_mass_update' }),
        });
        assert.equal(badFieldRes.status, 403);

        // 5. Investigation mutation route MUST NOT exist (404)
        const invMutRes = await fetch(
          `${baseUrl}/api/integrations/splunk-es/${integration.id}/investigations/inv-1/mutations`,
          {
            method: 'POST',
            headers: {
              authorization: `Bearer ${responderToken}`,
              'content-type': 'application/json',
              'idempotency-key': 'rbac-inv-blocked-1',
            },
            body: JSON.stringify({ expectedState: { status: 'New' }, changes: { status: 'Closed' } }),
          }
        );
        assert.equal(invMutRes.status, 404);

        // 6. splunk_es.notables.manage -> 200 on POST mutation & 200 on GET detail
        const okPost = await fetch(mutationUrl, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${responderToken}`,
            'content-type': 'application/json',
            'idempotency-key': 'rbac-responder-ok-1',
          },
          body: JSON.stringify(payload),
        });
        assert.equal(okPost.status, 200);
        const okBody = (await okPost.json()) as { mutation: { id: string; status: string } };
        assert.equal(okBody.mutation.status, 'succeeded');
        assert.ok(!JSON.stringify(okBody).includes('es7-rbac-secret-token-should-never-leak'));

        const detailRes = await fetch(`${ledgerUrl}/${okBody.mutation.id}`, {
          headers: { authorization: `Bearer ${viewerToken}` },
        });
        assert.equal(detailRes.status, 200);

        // 7. Rate limit enforcement -> 429 with Retry-After header (limit=2; call #2 succeeds/replays, call #3 hits 429)
        const secondCall = await fetch(mutationUrl, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${responderToken}`,
            'content-type': 'application/json',
            'idempotency-key': 'rbac-responder-ok-1',
          },
          body: JSON.stringify(payload),
        });
        assert.equal(secondCall.status, 200);

        const rateLimited = await fetch(mutationUrl, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${responderToken}`,
            'content-type': 'application/json',
            'idempotency-key': 'rbac-responder-rate-3',
          },
          body: JSON.stringify(payload),
        });
        assert.equal(rateLimited.status, 429);
        assert.ok(Number(rateLimited.headers.get('retry-after')) >= 1);
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
        db.close();
      }
    });

    it('recovers orphaned dispatched Splunk ES mutations on operational runtime restart without affecting Splunk HEC', async () => {
      const tmpDir = createTempDir('sovaeye-e3d3-boot-');
      const dbPath = path.join(tmpDir, 'runtime.db');
      const env = createVaultEnv({
        SOVAEYE_DB_PATH: dbPath,
        SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
      });

      try {
        const runtime1 = createOperationalRuntime(env);
        const esInt = runtime1.splunkEsIntegrations.createIntegration(
          {
            name: 'Boot Recovery ES',
            deploymentType: 'on_prem',
            configuredVersionFamily: 'es_7x',
            endpointUrl: 'https://es7.example.com:8089',
            authenticationType: 'bearer_token',
            credentialToken: 'boot-recovery-secret-12345',
          },
          'admin'
        );
        const claimed = runtime1.splunkEsIntegrations.mutationLedger.claimOrGet({
          integrationId: esInt.id,
          idempotencyKey: 'boot-orphan-key-001',
          requestFingerprint: 'a'.repeat(64),
          targetType: 'notable',
          targetId: 'notable-orphan-1',
          adapterId: 'es7_adapter',
          operationId: 'es_legacy_notable_update',
          actorId: 'analyst',
          correlationId: 'corr-boot-1',
          reason: 'Simulate process crash mid-dispatch',
          requestedChanges: { statusId: '2' },
          expectedState: { statusId: '1' },
        });
        assert.equal(claimed.outcome, 'claimed');
        runtime1.splunkEsIntegrations.mutationLedger.markDispatched(claimed.record.id);
        await runtime1.shutdown('TEST_RESTART');

        // Restart runtime against same SQLite DB: dispatched mutation must become reconciliation_required
        const runtime2 = createOperationalRuntime(env);
        assert.equal(
          runtime2.recoveredSplunkEsMutationsOnBoot.markedReconciliationRequired,
          1
        );
        const recoveredRow = runtime2.splunkEsIntegrations.getMutation(
          esInt.id,
          claimed.record.id
        );
        assert.equal(recoveredRow.status, 'reconciliation_required');
        assert.equal(recoveredRow.errorCode, 'INTERRUPTED_AFTER_DISPATCH');

        // Confirm HEC subsystem remains completely operational and independent
        assert.equal(
          runtime2.splunkIntegrations.getAdminStatusSummary().status,
          'implemented_not_configured'
        );
        await runtime2.shutdown('TEST_COMPLETE');
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    it('exposes all additive Stage E3-D3 capabilities in SPLUNK_ES_CAPABILITY_NAMES', () => {
      assert.ok(SPLUNK_ES_CAPABILITY_NAMES.includes('notable_update'));
      assert.ok(SPLUNK_ES_CAPABILITY_NAMES.includes('mission_control_finding_update'));
      assert.ok(SPLUNK_ES_CAPABILITY_NAMES.includes('mission_control_investigation_update'));
      assert.ok(SPLUNK_ES_CAPABILITY_NAMES.length >= 19);
    });
  });
});
