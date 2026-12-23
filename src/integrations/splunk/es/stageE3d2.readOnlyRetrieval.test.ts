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
import { createRbacGuards } from '../../../iam/rbacMiddleware.ts';
import { IamService } from '../../../iam/iamService.ts';
import {
  SafeNetworkError,
  isVerifiedTlsCaTrustHandle,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type PinnedTransportRequestOptions,
  type PinnedTransportResponse,
} from '../../../network/safeHttpClient.ts';
import { AuditLogService } from '../../../ops/auditLog.ts';
import { OperationalDatabase } from '../../../ops/database.ts';
import {
  SPLUNK_ES_ALLOWED_HOSTS_ENV_VAR,
  SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR,
  SPLUNK_ES_ALLOWED_PORTS_ENV_VAR,
  SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR,
  SPLUNK_ES_CA_CERT_PATH_ENV_VAR,
  SPLUNK_ES_CAPABILITY_NAMES,
  SplunkEsError,
  SplunkEsIntegrationService,
  createSplunkEsAdminRouter,
  validateSplunkEsInvestigationId,
  validateSplunkEsNotableId,
  validateSplunkEsReadOnlySearchFormBody,
  validateSplunkEsSearchSid,
} from './index.ts';

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function createVaultEnv(extra: Record<string, string | undefined> = {}): Record<string, string | undefined> {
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

function createMockTransport(
  handler: (
    req: RecordedRequest
  ) =>
    | { status: number; body: unknown; headers?: Record<string, string>; rawBody?: string }
    | Promise<{ status: number; body: unknown; headers?: Record<string, string>; rawBody?: string }>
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
          disabled: false,
          label: 'Splunk Enterprise Security',
        },
      },
    ],
  };
}

function es8CloudServerInfoPayload() {
  return {
    entry: [
      {
        name: 'server-info',
        content: {
          version: '9.3.1',
          product_type: 'enterprise',
          instance_type: 'cloud',
          serverName: 'es8.splunkcloud.com',
        },
      },
    ],
  };
}

function es8AppPayload() {
  return {
    entry: [
      {
        name: 'SplunkEnterpriseSecuritySuite',
        content: {
          version: '8.0.2',
          disabled: false,
          label: 'Splunk Enterprise Security',
        },
      },
    ],
  };
}

function es8McAppPayload() {
  return {
    entry: [
      {
        name: 'missioncontrol',
        content: {
          version: '8.0.2',
          disabled: false,
        },
      },
    ],
  };
}

function currentContextPayload(capabilities: string[] = ['search', 'edit_notable_events']) {
  return {
    entry: [
      {
        name: 'current-context',
        content: {
          roles: ['ess_analyst'],
          capabilities,
        },
      },
    ],
  };
}

function reviewStatusesPayload() {
  return {
    entry: [
      {
        name: 'default',
        content: {
          disabled: false,
        },
      },
      {
        name: '1',
        content: {
          status: '1',
          label: 'New',
          description: 'Newly created notable event',
          status_type: 'notable',
          default: 'true',
          end: 'false',
          disabled: '0',
          transitions: '2,3,5',
        },
      },
      {
        name: 'custom_triage_42',
        content: {
          status: 'custom_triage_42',
          label: 'SOC Tier-2 Investigation',
          description: 'Escalated to Tier-2 analyst',
          status_type: 'notable',
          default: 'false',
          end: 'false',
          disabled: '0',
          transitions: '5',
        },
      },
    ],
  };
}

function generateTestCaAndServerCert(dir: string, sanHost: string): {
  caCertPath: string;
  serverKeyPath: string;
  serverCertPath: string;
  untrustedKeyPath: string;
  untrustedCertPath: string;
} {
  const caKeyPath = path.join(dir, 'ca.key.pem');
  const caCertPath = path.join(dir, 'ca.cert.pem');
  const serverKeyPath = path.join(dir, 'server.key.pem');
  const serverCsrPath = path.join(dir, 'server.csr.pem');
  const serverCertPath = path.join(dir, 'server.cert.pem');
  const extPath = path.join(dir, 'server.ext');
  const untrustedKeyPath = path.join(dir, 'untrusted.key.pem');
  const untrustedCertPath = path.join(dir, 'untrusted.cert.pem');

  fs.writeFileSync(
    extPath,
    `subjectAltName=DNS:${sanHost},IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n`
  );

  execFileSync('openssl', [
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-keyout',
    caKeyPath,
    '-out',
    caCertPath,
    '-days',
    '2',
    '-subj',
    '/CN=SoVaEye-Stage-E3D2-Test-CA',
  ]);

  execFileSync('openssl', [
    'req',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-keyout',
    serverKeyPath,
    '-out',
    serverCsrPath,
    '-subj',
    `/CN=${sanHost}`,
  ]);

  execFileSync('openssl', [
    'x509',
    '-req',
    '-in',
    serverCsrPath,
    '-CA',
    caCertPath,
    '-CAkey',
    caKeyPath,
    '-CAcreateserial',
    '-out',
    serverCertPath,
    '-days',
    '2',
    '-extfile',
    extPath,
  ]);

  execFileSync('openssl', [
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-keyout',
    untrustedKeyPath,
    '-out',
    untrustedCertPath,
    '-days',
    '2',
    '-subj',
    `/CN=${sanHost}`,
  ]);

  return {
    caCertPath,
    serverKeyPath,
    serverCertPath,
    untrustedKeyPath,
    untrustedCertPath,
  };
}

describe('Stage E3-D2 — Read-Only Notable, Finding & Investigation Retrieval', () => {
  it('preserves database schema at v10 (zero new migrations) and expands capability registry additively while keeping all write capabilities deferred', () => {
    const tmpDir = createTempDir('sovaeye-e3d2-schema-');
    const db = new OperationalDatabase({ dbPath: path.join(tmpDir, 'ops.sqlite') });
    try {
      const schemaVersion = db.getSchemaVersion();
      assert.ok(schemaVersion >= 10);
      assert.ok(SPLUNK_ES_CAPABILITY_NAMES.includes('notable_details_read'));
      assert.ok(SPLUNK_ES_CAPABILITY_NAMES.includes('review_statuses_read'));
      assert.ok(
        SPLUNK_ES_CAPABILITY_NAMES.includes('mission_control_finding_details_read')
      );
      assert.ok(
        SPLUNK_ES_CAPABILITY_NAMES.includes(
          'mission_control_investigation_details_read'
        )
      );
      assert.ok(SPLUNK_ES_CAPABILITY_NAMES.length >= 16);
    } finally {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces strict identifier and server-authored search payload validators', () => {
    // Valid composite notable ID & UUID
    assert.equal(
      validateSplunkEsNotableId(
        'rule_123@@notable@@f47ac10b-58cc-4372-a567-0e02b2c3d479'
      ),
      'rule_123@@notable@@f47ac10b-58cc-4372-a567-0e02b2c3d479'
    );
    assert.equal(
      validateSplunkEsInvestigationId('inv-2026-001_alpha'),
      'inv-2026-001_alpha'
    );
    assert.equal(validateSplunkEsSearchSid('1733900000.456'), '1733900000.456');

    // Reject SPL injection, quotes, pipes, backticks, path traversal, and reserved subpaths
    for (const badId of [
      'abc" | delete',
      'abc`notable`',
      '../etc/passwd',
      'foo/bar',
      'bulk',
      'notes',
      'attachments',
      'query',
      '_new',
      'id%2f..%2fadmin',
      'abc; drop table',
    ]) {
      assert.throws(() => validateSplunkEsNotableId(badId));
      assert.throws(() => validateSplunkEsInvestigationId(badId));
    }

    for (const badSid of ['export', 'oneshot', 'control', '../jobs', 'a', '123 456']) {
      assert.throws(() => validateSplunkEsSearchSid(badSid));
    }

    // Reject dangerous SPL commands and subsearches in search form bodies
    const makeBody = (search: string) =>
      new URLSearchParams({
        search,
        earliest_time: '-24h',
        latest_time: 'now',
        exec_mode: 'normal',
        max_time: '20',
        auto_cancel: '30',
        max_count: '50',
        output_mode: 'json',
      }).toString();

    assert.doesNotThrow(() =>
      validateSplunkEsReadOnlySearchFormBody(
        makeBody('search `notable` urgency="high" | sort 0 -_time | head 26')
      )
    );

    for (const badSpl of [
      'search index=_internal | head 10',
      'search `notable` | outputlookup evil.csv',
      'search `notable` | delete',
      'search `notable` | rest /services/authentication/users',
      'search `notable` | script python evil.py',
      'search `notable` [ search index=_audit ]',
      'search `notable` `second_macro`',
      'search `notable` | sendalert webhook',
      'search `notable` | collect index=summary',
    ]) {
      assert.throws(() =>
        validateSplunkEsReadOnlySearchFormBody(makeBody(badSpl))
      );
    }
  });

  it('retrieves ES 7.x notables (list & detail) and review statuses with bounded async polling, single logical audit events, and timeout cleanup', async () => {
    const tmpDir = createTempDir('sovaeye-e3d2-es7-');
    const db = new OperationalDatabase({ dbPath: path.join(tmpDir, 'ops.sqlite') });
    const env = createVaultEnv();
    const vault = new ProviderSecretVault(() => env);
    const auditLog = new AuditLogService(db);
    const dns = createDnsMock({ 'es7.example.com': { v4: ['93.184.216.34'] } });

    const secretToken = 'eyJhbGciOiJSUzI1NiJ9.es7-super-secret-read-token-999999';
    let pollCounter = 0;
    let hangSearchJob = false;
    let deletedSids: string[] = [];

    const { transport, requests } = createMockTransport((req) => {
      if (req.path === '/services/server/info') {
        return { status: 200, body: es7ServerInfoPayload() };
      }
      if (req.path === '/services/apps/local/SplunkEnterpriseSecuritySuite') {
        return { status: 200, body: es7AppPayload() };
      }
      if (req.path === '/services/apps/local/missioncontrol') {
        return { status: 404, body: { messages: [] } };
      }
      if (req.path === '/services/authentication/current-context') {
        return { status: 200, body: currentContextPayload() };
      }
      if (
        req.path ===
        '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches'
      ) {
        return { status: 200, body: { entry: [{ name: 'Access - Brute Force', content: {} }] } };
      }
      if (
        req.path ===
        '/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses'
      ) {
        return { status: 200, body: reviewStatusesPayload() };
      }
      if (
        req.method === 'POST' &&
        req.path === '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs'
      ) {
        pollCounter = 0;
        return { status: 201, body: { sid: '1733901234.888' } };
      }
      if (
        req.method === 'GET' &&
        req.path ===
          '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs/1733901234.888'
      ) {
        pollCounter += 1;
        const done = !hangSearchJob && pollCounter >= 3;
        return {
          status: 200,
          body: {
            entry: [
              {
                name: '1733901234.888',
                content: {
                  isDone: done,
                  isFailed: false,
                  dispatchState: done ? 'DONE' : 'RUNNING',
                  resultCount: done ? 2 : 0,
                },
              },
            ],
          },
        };
      }
      if (
        req.method === 'DELETE' &&
        req.path ===
          '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs/1733901234.888'
      ) {
        deletedSids.push('1733901234.888');
        return { status: 200, body: { deleted: true } };
      }
      if (
        req.method === 'GET' &&
        req.path ===
          '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs/1733901234.888/results'
      ) {
        return {
          status: 200,
          body: {
            results: [
              {
                _time: '2026-12-11T10:00:00.000Z',
                event_id: 'rule_brute@@notable@@11111111-2222-3333-4444-555555555555',
                rule_name: 'Access - Excessive Failed Logins',
                rule_title: 'Excessive Failed Logins on DC01',
                status: '1',
                status_label: 'New',
                urgency: 'high',
                severity: 'high',
                owner: 'soc.analyst',
                security_domain: 'access',
                src: '198.51.100.24',
                dest: 'dc01.corp.example',
                user: 'svc_backup',
                index: 'notable',
                comment: 'Initial triage note',
                tag: ['authentication', 'attack'],
              },
            ],
          },
        };
      }
      return { status: 404, body: {} };
    });

    try {
      const service = new SplunkEsIntegrationService({
        db,
        vault,
        auditLog,
        envProvider: () => env,
        dnsResolver: dns,
        transport,
        notablePollIntervalMs: 5,
        notableMaxPollAttempts: 4,
        notableTotalJobTimeoutMs: 2_000,
      });

      const integration = service.createIntegration(
        {
          name: 'ES 7.x Prod',
          deploymentType: 'on_prem',
          configuredVersionFamily: 'es_7x',
          endpointUrl: 'https://es7.example.com:8089',
          credentialToken: secretToken,
        },
        'admin.user'
      );

      // Fail closed BEFORE connection test verifies version/adapter
      await assert.rejects(
        () => service.listNotables(integration.id, {}, 'soc.viewer'),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.code === 'SPLUNK_ES_CAPABILITY_UNVERIFIED' &&
          err.statusCode === 409
      );

      // Run connection test -> detects ES 7.x + probes review_statuses_read
      const connRes = await service.testConnection(integration.id, 'admin.user');
      assert.equal(connRes.outcome, 'connected');
      assert.equal(connRes.adapter, 'es7_adapter');
      const capMap = Object.fromEntries(
        connRes.capabilities.map((c) => [c.capability, c.status])
      );
      assert.equal(capMap.review_statuses_read, 'supported');
      assert.equal(capMap.mission_control_findings_read, 'unsupported');
      assert.equal(capMap.mission_control_finding_details_read, 'unsupported');
      assert.equal(capMap.legacy_notable_update, 'deferred');

      // 1. List notables with allowlisted filters (runs 3 polls internally, emits ONE audit event)
      const listRes = await service.listNotables(
        integration.id,
        {
          earliest: '-24h',
          latest: 'now',
          count: 10,
          offset: 0,
          urgency: 'high',
          owner: 'soc.analyst',
          sortDir: 'desc',
        },
        'soc.viewer',
        'corr-notable-list-1'
      );

      assert.equal(listRes.notables.length, 1);
      assert.equal(
        listRes.notables[0].notableId,
        'rule_brute@@notable@@11111111-2222-3333-4444-555555555555'
      );
      assert.equal(listRes.notables[0].urgency, 'high');
      assert.equal(listRes.pagination.total, 2);
      assert.equal(listRes.pagination.hasMore, true);
      assert.equal(listRes.meta.adapter, 'es7_adapter');
      assert.equal(listRes.meta.readOnly, true);

      // Verify exactly ONE logical audit event for the 3-poll query and zero secrets leaked
      const notableAudits = auditLog
        .list({ action: 'splunk_es.notables.queried', limit: 20 })
        .filter((e) => e.outcome === 'success');
      assert.equal(notableAudits.length, 1);
      assert.equal(notableAudits[0].correlationId, 'corr-notable-list-1');
      assert.ok(!JSON.stringify(notableAudits).includes(secretToken));

      // Verify search job POST body used server-authored template
      const createJobReq = requests.find(
        (r) => r.method === 'POST' && r.path.endsWith('/search/jobs')
      );
      assert.ok(createJobReq);
      assert.ok(createJobReq.body.includes('search=%60notable%60') || createJobReq.body.includes('notable'));

      // 2. Single notable detail lookup with composite notable ID
      const detailRes = await service.getNotableDetail(
        integration.id,
        'rule_brute@@notable@@11111111-2222-3333-4444-555555555555',
        {},
        'soc.viewer'
      );
      assert.equal(detailRes.notable.comment, 'Initial triage note');
      assert.deepEqual([...detailRes.notable.tags], ['authentication', 'attack']);
      assert.equal(detailRes.notable.index, 'notable');

      // 3. Review status discovery preserves custom remote IDs & labels without hardcoding
      const statusRes = await service.listReviewStatuses(integration.id, 'soc.viewer');
      assert.equal(statusRes.total, 2);
      assert.equal(statusRes.reviewStatuses[0].statusId, '1');
      assert.equal(statusRes.reviewStatuses[0].label, 'New');
      assert.equal(statusRes.reviewStatuses[1].statusId, 'custom_triage_42');
      assert.equal(statusRes.reviewStatuses[1].label, 'SOC Tier-2 Investigation');
      assert.deepEqual([...statusRes.reviewStatuses[1].allowedTransitions], ['5']);

      // 4. Reject ES 8.x Mission Control endpoints on an ES 7.x integration fail-closed
      await assert.rejects(
        () => service.listFindings(integration.id, {}, 'soc.viewer'),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.code === 'SPLUNK_ES_VERSION_FAMILY_MISMATCH' &&
          err.statusCode === 422
      );

      // 5. Reject unbounded time window (> 30 days) and invalid pagination
      await assert.rejects(
        () =>
          service.listNotables(
            integration.id,
            { earliest: '-45d', latest: 'now' },
            'soc.viewer'
          ),
        (err: unknown) =>
          err instanceof SplunkEsError && err.code === 'SPLUNK_ES_TIME_RANGE_EXCEEDED'
      );
      await assert.rejects(
        () => service.listNotables(integration.id, { count: 250 }, 'soc.viewer'),
        (err: unknown) =>
          err instanceof SplunkEsError && err.code === 'SPLUNK_ES_INVALID_PAGINATION'
      );

      // 6. Polling timeout MUST trigger DELETE cleanup of temporary search job
      hangSearchJob = true;
      deletedSids = [];
      await assert.rejects(
        () => service.listNotables(integration.id, {}, 'soc.viewer'),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.code === 'SPLUNK_ES_SEARCH_JOB_TIMEOUT' &&
          err.statusCode === 504
      );
      assert.deepEqual(deletedSids, ['1733901234.888']);
    } finally {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('retrieves ES 8.x Mission Control findings & investigations (list & detail) with Cloud restrictions and fail-closed malformed response handling', async () => {
    const tmpDir = createTempDir('sovaeye-e3d2-es8-');
    const db = new OperationalDatabase({ dbPath: path.join(tmpDir, 'ops.sqlite') });
    const env = createVaultEnv();
    const vault = new ProviderSecretVault(() => env);
    const auditLog = new AuditLogService(db);
    const dns = createDnsMock({ 'es8.splunkcloud.com': { v4: ['93.184.216.88'] } });

    const token = 'eyJhbGciOiJSUzI1NiJ9.es8-cloud-secret-token-888888';
    let returnMalformedDetail = false;
    let returnMalformedList = false;

    const { transport } = createMockTransport((req) => {
      if (req.path === '/services/server/info') {
        return { status: 200, body: es8CloudServerInfoPayload() };
      }
      if (req.path === '/services/apps/local/SplunkEnterpriseSecuritySuite') {
        return { status: 200, body: es8AppPayload() };
      }
      if (req.path === '/services/apps/local/missioncontrol') {
        return { status: 200, body: es8McAppPayload() };
      }
      if (req.path === '/services/authentication/current-context') {
        return { status: 200, body: currentContextPayload() };
      }
      if (
        req.path ===
        '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches'
      ) {
        return { status: 200, body: { entry: [] } };
      }
      if (req.path === '/servicesNS/nobody/missioncontrol/public/v2/findings') {
        if (returnMalformedList) {
          return { status: 200, body: { unexpected: true } };
        }
        return {
          status: 200,
          body: {
            items: [
              {
                id: 'fnd_001@@notable@@aaaa-bbbb-cccc',
                rule_title: 'Suspicious PowerShell Encoded Command',
                rule_name: 'Endpoint - PowerShell Encoded',
                status: 'New',
                urgency: 'critical',
                severity: 'high',
                owner: 'tier2.analyst',
                src: '10.10.2.15',
                user: 'jdoe',
                created_at: '2026-12-11T09:15:00Z',
              },
            ],
            total: 1,
          },
        };
      }
      if (
        req.path ===
        '/servicesNS/nobody/missioncontrol/public/v2/findings/fnd_001@@notable@@aaaa-bbbb-cccc'
      ) {
        if (returnMalformedDetail) {
          return { status: 200, body: {} };
        }
        return {
          status: 200,
          body: {
            id: 'fnd_001@@notable@@aaaa-bbbb-cccc',
            rule_title: 'Suspicious PowerShell Encoded Command',
            description: 'Detected base64-encoded PowerShell execution',
            status: 'In Progress',
            urgency: 'critical',
            owner: 'tier2.analyst',
            host: 'ws-042.corp.example',
          },
        };
      }
      if (
        req.path === '/servicesNS/nobody/missioncontrol/public/v2/investigations'
      ) {
        return {
          status: 200,
          body: {
            items: [
              {
                id: 'inv-8001',
                name: 'Ransomware Precursor Investigation',
                status: 'Open',
                urgency: 'critical',
                sensitivity: 'amber',
                owner: 'ir.lead',
                finding_ids: ['fnd_001@@notable@@aaaa-bbbb-cccc'],
                created_at: '2026-12-11T09:30:00Z',
              },
            ],
            total: 1,
          },
        };
      }
      if (
        req.path ===
        '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv-8001'
      ) {
        if (returnMalformedDetail) {
          return { status: 200, body: {} };
        }
        return {
          status: 200,
          body: {
            investigation: {
              id: 'inv-8001',
              name: 'Ransomware Precursor Investigation',
              description: 'Correlated endpoint and identity alerts',
              status: 'Open',
              urgency: 'critical',
              sensitivity: 'amber',
              owner: 'ir.lead',
              finding_ids: ['fnd_001@@notable@@aaaa-bbbb-cccc'],
            },
          },
        };
      }
      return { status: 404, body: {} };
    });

    try {
      const service = new SplunkEsIntegrationService({
        db,
        vault,
        auditLog,
        envProvider: () => env,
        dnsResolver: dns,
        transport,
      });

      const integration = service.createIntegration(
        {
          name: 'ES 8.x Cloud',
          deploymentType: 'cloud',
          configuredVersionFamily: 'es_8x',
          endpointUrl: 'https://es8.splunkcloud.com:8089',
          credentialToken: token,
        },
        'admin.user'
      );

      const connRes = await service.testConnection(integration.id, 'admin.user');
      assert.equal(connRes.outcome, 'connected');
      assert.equal(connRes.adapter, 'es8_cloud_restricted');
      assert.equal(connRes.cloudRestrictionsApplied, true);

      // Detail capabilities must NOT be blindly marked `supported` from list probe alone
      const capMap = Object.fromEntries(
        connRes.capabilities.map((c) => [c.capability, c.status])
      );
      assert.equal(capMap.mission_control_findings_read, 'supported');
      assert.equal(capMap.mission_control_finding_details_read, 'not_tested');
      assert.equal(capMap.mission_control_investigations_read, 'supported');
      assert.equal(capMap.mission_control_investigation_details_read, 'not_tested');

      // 1. Findings list & detail
      const findingsRes = await service.listFindings(
        integration.id,
        { urgency: 'critical', count: 10 },
        'soc.viewer'
      );
      assert.equal(findingsRes.findings.length, 1);
      assert.equal(
        findingsRes.findings[0].findingId,
        'fnd_001@@notable@@aaaa-bbbb-cccc'
      );
      assert.equal(findingsRes.meta.cloudRestrictionsApplied, true);
      assert.equal(findingsRes.meta.adapter, 'es8_cloud_restricted');

      const findingDetail = await service.getFindingDetail(
        integration.id,
        'fnd_001@@notable@@aaaa-bbbb-cccc',
        'soc.viewer'
      );
      assert.equal(findingDetail.finding.status, 'In Progress');
      assert.equal(findingDetail.finding.entitySummary.host, 'ws-042.corp.example');

      // 2. Investigations list & detail
      const invList = await service.listInvestigations(
        integration.id,
        { count: 10 },
        'soc.viewer'
      );
      assert.equal(invList.investigations.length, 1);
      assert.equal(invList.investigations[0].investigationId, 'inv-8001');
      assert.equal(invList.investigations[0].findingCount, 1);

      const invDetail = await service.getInvestigationDetail(
        integration.id,
        'inv-8001',
        'soc.viewer'
      );
      assert.equal(invDetail.investigation.name, 'Ransomware Precursor Investigation');
      assert.equal(invDetail.investigation.sensitivity, 'amber');

      // 3. ES 7.x legacy notable endpoint MUST be blocked on ES 8.x integration
      await assert.rejects(
        () => service.listNotables(integration.id, {}, 'soc.viewer'),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.code === 'SPLUNK_ES_VERSION_FAMILY_MISMATCH' &&
          err.statusCode === 422
      );

      // 4. Malformed HTTP 200 `{}` MUST fail closed (never silently treated as valid/empty)
      returnMalformedDetail = true;
      await assert.rejects(
        () =>
          service.getFindingDetail(
            integration.id,
            'fnd_001@@notable@@aaaa-bbbb-cccc',
            'soc.viewer'
          ),
        (err: unknown) =>
          err instanceof SplunkEsError && err.code === 'SPLUNK_ES_MALFORMED_RESPONSE'
      );
      await assert.rejects(
        () => service.getInvestigationDetail(integration.id, 'inv-8001', 'soc.viewer'),
        (err: unknown) =>
          err instanceof SplunkEsError && err.code === 'SPLUNK_ES_MALFORMED_RESPONSE'
      );

      returnMalformedList = true;
      await assert.rejects(
        () => service.listFindings(integration.id, {}, 'soc.viewer'),
        (err: unknown) =>
          err instanceof SplunkEsError && err.code === 'SPLUNK_ES_MALFORMED_RESPONSE'
      );
    } finally {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces transport security: blocks all write operations, disabled integrations, redirects, oversized responses, and concurrency caps', async () => {
    const tmpDir = createTempDir('sovaeye-e3d2-sec-');
    const db = new OperationalDatabase({ dbPath: path.join(tmpDir, 'ops.sqlite') });
    const env = createVaultEnv();
    const vault = new ProviderSecretVault(() => env);
    const auditLog = new AuditLogService(db);
    const dns = createDnsMock({ 'es8.example.com': { v4: ['93.184.216.90'] } });

    const token = 'eyJhbGciOiJSUzI1NiJ9.es-security-test-token-777777';
    let mode: 'normal' | 'redirect' | 'oversized' | 'slow' = 'normal';
    let releaseSlow: (() => void) | null = null;

    const { transport } = createMockTransport(async (req) => {
      if (mode === 'redirect') {
        return {
          status: 302,
          headers: { location: 'https://attacker.example.com/steal' },
          body: {},
        };
      }
      if (mode === 'oversized') {
        return {
          status: 200,
          body: { items: [{ id: 'big', description: 'X'.repeat(40_000) }] },
        };
      }
      if (mode === 'slow' && req.path.includes('/findings')) {
        await new Promise<void>((resolve) => {
          releaseSlow = resolve;
        });
      }
      if (req.path === '/services/server/info') {
        return { status: 200, body: es7ServerInfoPayload() };
      }
      if (req.path === '/services/apps/local/SplunkEnterpriseSecuritySuite') {
        return { status: 200, body: es8AppPayload() };
      }
      if (req.path === '/services/apps/local/missioncontrol') {
        return { status: 200, body: es8McAppPayload() };
      }
      if (req.path === '/services/authentication/current-context') {
        return { status: 200, body: currentContextPayload() };
      }
      if (req.path === '/servicesNS/nobody/missioncontrol/public/v2/findings') {
        return { status: 200, body: { items: [] } };
      }
      if (
        req.path === '/servicesNS/nobody/missioncontrol/public/v2/investigations'
      ) {
        return { status: 200, body: { items: [] } };
      }
      return { status: 200, body: { entry: [] } };
    });

    try {
      const service = new SplunkEsIntegrationService({
        db,
        vault,
        auditLog,
        envProvider: () => env,
        dnsResolver: dns,
        transport,
        maxResponseBytes: 16_384,
        maxConcurrentPerIntegration: 1,
      });

      const integration = service.createIntegration(
        {
          name: 'ES 8.x Security Target',
          deploymentType: 'on_prem',
          configuredVersionFamily: 'es_8x',
          endpointUrl: 'https://es8.example.com:8089',
          credentialToken: token,
        },
        'admin'
      );
      await service.testConnection(integration.id, 'admin');

      // 1. All write operations unconditionally blocked at REST client boundary
      for (const writeCase of [
        {
          operationId: 'es_legacy_notable_update' as const,
          apiPath: '/services/notable_update',
          method: 'POST' as const,
        },
        {
          operationId: 'es_mc_finding_create' as const,
          apiPath: '/servicesNS/nobody/missioncontrol/public/v2/findings',
          method: 'POST' as const,
        },
        {
          operationId: 'es_mc_finding_update' as const,
          apiPath: '/servicesNS/nobody/missioncontrol/public/v2/findings/fnd-1',
          method: 'PATCH' as const,
        },
        {
          operationId: 'es_mc_investigation_update' as const,
          apiPath: '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv-1',
          method: 'PUT' as const,
        },
        {
          operationId: 'es_correlation_search_upsert' as const,
          apiPath: '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches',
          method: 'POST' as const,
        },
        {
          operationId: 'es_correlation_search_delete' as const,
          apiPath:
            '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches/Rule1',
          method: 'DELETE' as const,
        },
      ]) {
        await assert.rejects(
          () =>
            service.restClient.executeOperationalReadRequest({
              integrationId: integration.id,
              ...writeCase,
            }),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.code === 'SPLUNK_ES_OPERATION_NOT_PERMITTED_IN_E3D2' &&
            err.statusCode === 403
        );
      }

      // 2. Redirects blocked
      mode = 'redirect';
      await assert.rejects(
        () => service.listFindings(integration.id, {}, 'soc.viewer'),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          (err.code === 'SPLUNK_ES_REDIRECT_BLOCKED' ||
            err.code === 'SPLUNK_ES_REDIRECT_LIMIT_EXCEEDED')
      );

      // 3. Oversized responses rejected
      mode = 'oversized';
      await assert.rejects(
        () => service.listFindings(integration.id, {}, 'soc.viewer'),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.code === 'SPLUNK_ES_RESPONSE_TOO_LARGE'
      );

      // 4. Per-integration concurrency cap enforced
      mode = 'slow';
      const firstCall = service.listFindings(integration.id, {}, 'soc.viewer');
      await new Promise((r) => setTimeout(r, 15));
      await assert.rejects(
        () => service.listFindings(integration.id, {}, 'soc.viewer'),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.code === 'SPLUNK_ES_CONCURRENCY_LIMITED' &&
          err.statusCode === 429
      );
      if (releaseSlow) {
        (releaseSlow as () => void)();
      }
      await firstCall;

      // 5. Disabled integration blocked fail-closed
      mode = 'normal';
      service.setEnabled(integration.id, false, 'admin');
      await assert.rejects(
        () => service.listFindings(integration.id, {}, 'soc.viewer'),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.code === 'SPLUNK_ES_INTEGRATION_DISABLED' &&
          err.statusCode === 409
      );
    } finally {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('verifies real local OpenSSL TLS with server-managed custom CA bundle and rejects untrusted certificates', async () => {
    const tmpDir = createTempDir('sovaeye-e3d2-tls-');
    const sanHost = 'es-tls.corp.internal';
    const certs = generateTestCaAndServerCert(tmpDir, sanHost);

    const trustedServer = https.createServer(
      {
        key: fs.readFileSync(certs.serverKeyPath),
        cert: fs.readFileSync(certs.serverCertPath),
      },
      (req, res) => {
        res.setHeader('Content-Type', 'application/json');
        const pathname = (req.url ?? '/').split('?')[0];
        if (pathname === '/services/server/info') {
          res.end(JSON.stringify(es7ServerInfoPayload()));
          return;
        }
        if (pathname === '/services/apps/local/SplunkEnterpriseSecuritySuite') {
          res.end(JSON.stringify(es8AppPayload()));
          return;
        }
        if (pathname === '/services/apps/local/missioncontrol') {
          res.end(JSON.stringify(es8McAppPayload()));
          return;
        }
        if (pathname === '/services/authentication/current-context') {
          res.end(JSON.stringify(currentContextPayload()));
          return;
        }
        if (pathname === '/servicesNS/nobody/missioncontrol/public/v2/findings') {
          res.end(
            JSON.stringify({
              items: [{ id: 'tls-finding-1', title: 'Verified over TLS CA' }],
              total: 1,
            })
          );
          return;
        }
        if (
          pathname === '/servicesNS/nobody/missioncontrol/public/v2/investigations'
        ) {
          res.end(JSON.stringify({ items: [], total: 0 }));
          return;
        }
        res.end(JSON.stringify({ entry: [] }));
      }
    );

    const untrustedServer = https.createServer(
      {
        key: fs.readFileSync(certs.untrustedKeyPath),
        cert: fs.readFileSync(certs.untrustedCertPath),
      },
      (_req, res) => {
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ items: [] }));
      }
    );

    await new Promise<void>((resolve) => trustedServer.listen(0, '127.0.0.1', resolve));
    await new Promise<void>((resolve) => untrustedServer.listen(0, '127.0.0.1', resolve));

    const trustedPort = (trustedServer.address() as AddressInfo).port;
    const untrustedPort = (untrustedServer.address() as AddressInfo).port;

    const db = new OperationalDatabase({ dbPath: path.join(tmpDir, 'ops.sqlite') });
    const env = createVaultEnv({
      [SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR]: sanHost,
      [SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR]: '10.42.0.0/16',
      [SPLUNK_ES_ALLOWED_PORTS_ENV_VAR]: `${trustedPort},${untrustedPort}`,
      [SPLUNK_ES_CA_CERT_PATH_ENV_VAR]: certs.caCertPath,
    });
    const vault = new ProviderSecretVault(() => env);
    const auditLog = new AuditLogService(db);
    // DNS resolves to approved RFC1918 IP, while local loopback socket verifies real OpenSSL TLS handshake
    const dns = createDnsMock({ [sanHost]: { v4: ['10.42.1.10'] } });

    const trustedCaPem = fs.readFileSync(certs.caCertPath, 'utf8');
    const loopbackTlsTransport: PinnedTransportAdapter = {
      request(opts: PinnedTransportRequestOptions): Promise<PinnedTransportResponse> {
        if (opts.tlsCaTrust !== undefined) {
          assert.equal(isVerifiedTlsCaTrustHandle(opts.tlsCaTrust), true);
        }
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
              ca: opts.tlsCaTrust ? [trustedCaPem] : undefined,
            },
            (res) => {
              const chunks: Buffer[] = [];
              res.on('data', (c: Buffer) => chunks.push(c));
              res.on('end', () => {
                const hdrs: Record<string, string> = {};
                for (const [k, v] of Object.entries(res.headers)) {
                  if (typeof v === 'string') hdrs[k.toLowerCase()] = v;
                }
                resolve({
                  statusCode: res.statusCode ?? 500,
                  headers: hdrs,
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
                `TLS handshake error: ${err.message}`
              )
            );
          });
          if (opts.body) req.write(opts.body);
          req.end();
        });
      },
    };

    try {
      const service = new SplunkEsIntegrationService({
        db,
        vault,
        auditLog,
        envProvider: () => env,
        dnsResolver: dns,
        transport: loopbackTlsTransport,
      });

      const trustedRec = service.createIntegration(
        {
          name: 'ES8 Internal TLS CA',
          deploymentType: 'on_prem',
          configuredVersionFamily: 'es_8x',
          endpointUrl: `https://${sanHost}:${trustedPort}`,
          credentialToken: 'eyJhbGciOiJSUzI1NiJ9.tls-verified-token-123456',
          customCaEnabled: true,
        },
        'admin'
      );

      const connRes = await service.testConnection(trustedRec.id, 'admin');
      assert.equal(connRes.outcome, 'connected');
      const findingsRes = await service.listFindings(trustedRec.id, {}, 'soc.viewer');
      assert.equal(findingsRes.findings.length, 1);
      assert.equal(findingsRes.findings[0].findingId, 'tls-finding-1');

      // Untrusted self-signed cert MUST fail TLS verification even with custom CA enabled
      const untrustedRec = service.createIntegration(
        {
          name: 'ES8 Untrusted TLS',
          deploymentType: 'on_prem',
          configuredVersionFamily: 'es_8x',
          endpointUrl: `https://${sanHost}:${untrustedPort}`,
          credentialToken: 'eyJhbGciOiJSUzI1NiJ9.tls-untrusted-token-123456',
          customCaEnabled: true,
        },
        'admin'
      );
      const untrustedTest = await service.testConnection(untrustedRec.id, 'admin');
      assert.equal(untrustedTest.outcome, 'tls_failed');
    } finally {
      await new Promise<void>((resolve) => trustedServer.close(() => resolve()));
      await new Promise<void>((resolve) => untrustedServer.close(() => resolve()));
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces Stage 8P RBAC (splunk_es.notables.view only), rejects prohibited SPL/SID query params, blocks write routes, and enforces read rate limits over HTTP', async () => {
    const tmpDir = createTempDir('sovaeye-e3d2-http-');
    const db = new OperationalDatabase({ dbPath: path.join(tmpDir, 'ops.sqlite') });
    const env = createVaultEnv();
    const vault = new ProviderSecretVault(() => env);
    const auditLog = new AuditLogService(db);
    const iamService = new IamService({ db, auditLog, env });
    const guards = createRbacGuards(iamService, auditLog);
    const dns = createDnsMock({ 'es8.example.com': { v4: ['93.184.216.95'] } });

    const { transport } = createMockTransport((req) => {
      if (req.path === '/services/server/info') {
        return { status: 200, body: es7ServerInfoPayload() };
      }
      if (req.path === '/services/apps/local/SplunkEnterpriseSecuritySuite') {
        return { status: 200, body: es8AppPayload() };
      }
      if (req.path === '/services/apps/local/missioncontrol') {
        return { status: 200, body: es8McAppPayload() };
      }
      if (req.path === '/services/authentication/current-context') {
        return { status: 200, body: currentContextPayload() };
      }
      if (req.path === '/servicesNS/nobody/missioncontrol/public/v2/findings') {
        return {
          status: 200,
          body: { items: [{ id: 'fnd-http-1', title: 'RBAC Verified Finding' }], total: 1 },
        };
      }
      if (req.path === '/servicesNS/nobody/missioncontrol/public/v2/findings/fnd-http-1') {
        return {
          status: 200,
          body: { id: 'fnd-http-1', title: 'RBAC Verified Finding' },
        };
      }
      if (req.path === '/servicesNS/nobody/missioncontrol/public/v2/investigations') {
        return {
          status: 200,
          body: { items: [{ id: 'inv-http-1', name: 'RBAC Investigation' }], total: 1 },
        };
      }
      if (
        req.path === '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv-http-1'
      ) {
        return {
          status: 200,
          body: { id: 'inv-http-1', name: 'RBAC Investigation' },
        };
      }
      return { status: 200, body: { entry: [] } };
    });

    const service = new SplunkEsIntegrationService({
      db,
      vault,
      auditLog,
      envProvider: () => env,
      dnsResolver: dns,
      transport,
      operationalReadRateLimitMax: 4,
      operationalReadRateLimitWindowMs: 60_000,
    });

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
      // Bootstrap superadmin
      const superSession = iamService.bootstrapSuperAdmin(
        {
          username: 'root_operator',
          email: 'root@example.com',
          displayName: 'Super Admin',
          password: 'SovaEye#Bootstrap!2026Strong',
        },
        'api'
      );
      const superToken = superSession.sessionToken;

      // Create 4 distinct custom roles to verify strict non-inheritance of `splunk_es.notables.view`
      const roleHecOnly = iamService.createRole(superSession.actor, {
        name: 'HEC Manager Only',
        description: 'Only splunk.manage',
        permissions: ['splunk.manage'],
      });
      const roleEsManageOnly = iamService.createRole(superSession.actor, {
        name: 'ES Config Admin Only',
        description: 'Only splunk_es.view and splunk_es.manage',
        permissions: ['splunk_es.view', 'splunk_es.manage'],
      });
      const roleNotablesViewer = iamService.createRole(superSession.actor, {
        name: 'ES Notable Viewer',
        description: 'Only splunk_es.notables.view',
        permissions: ['splunk_es.notables.view'],
      });
      const roleViewer = iamService
        .listRoles()
        .find((r) => r.slug === 'viewer');
      assert.ok(roleViewer);

      const mkUserSession = (username: string, roleId: string): string => {
        iamService.createUser(superSession.actor, {
          username,
          email: `${username}@example.com`,
          displayName: username,
          password: 'SovaEye#Member!2026Strong',
          roleIds: [roleId],
          mustChangePassword: false,
        });
        const loginRes = iamService.login({
          username,
          password: 'SovaEye#Member!2026Strong',
        });
        return loginRes.sessionToken;
      };

      const hecToken = mkUserSession('hec_only_user', roleHecOnly.id);
      const esManageToken = mkUserSession('es_manage_only_user', roleEsManageOnly.id);
      const viewerToken = mkUserSession('viewer_user', roleViewer.id);
      const notablesViewToken = mkUserSession(
        'notables_viewer_user',
        roleNotablesViewer.id
      );

      // Create & test ES 8.x integration using superadmin
      const rec = service.createIntegration(
        {
          name: 'ES8 HTTP RBAC Target',
          deploymentType: 'on_prem',
          configuredVersionFamily: 'es_8x',
          endpointUrl: 'https://es8.example.com:8089',
          credentialToken: 'eyJhbGciOiJSUzI1NiJ9.http-rbac-secret-token-555555',
        },
        'root_operator'
      );
      await service.testConnection(rec.id, 'root_operator');

      const fetchApi = (
        method: string,
        subPath: string,
        token?: string,
        body?: unknown
      ) =>
        fetch(`${baseUrl}/api/integrations/splunk-es${subPath}`, {
          method,
          headers: {
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
            ...(body ? { 'Content-Type': 'application/json' } : {}),
          },
          ...(body ? { body: JSON.stringify(body) } : {}),
        });

      // 1. Unauthenticated -> 401
      assert.equal((await fetchApi('GET', `/${rec.id}/findings`)).status, 401);

      // 2. splunk.manage (HEC) -> 403
      assert.equal(
        (await fetchApi('GET', `/${rec.id}/findings`, hecToken)).status,
        403
      );

      // 3. splunk_es.manage + splunk_es.view (WITHOUT splunk_es.notables.view) -> 403
      assert.equal(
        (await fetchApi('GET', `/${rec.id}/findings`, esManageToken)).status,
        403
      );

      // 4. Viewer role (without splunk_es.notables.view) -> 403
      assert.equal(
        (await fetchApi('GET', `/${rec.id}/findings`, viewerToken)).status,
        403
      );

      // 5. User with ONLY splunk_es.notables.view -> 200 on findings list, finding detail, investigations list, investigation detail
      const okFindings = await fetchApi('GET', `/${rec.id}/findings`, notablesViewToken);
      assert.equal(okFindings.status, 200);
      const findingsBody = (await okFindings.json()) as {
        findings: Array<{ findingId: string }>;
      };
      assert.equal(findingsBody.findings[0].findingId, 'fnd-http-1');

      const okFindingDetail = await fetchApi(
        'GET',
        `/${rec.id}/findings/fnd-http-1`,
        notablesViewToken
      );
      assert.equal(okFindingDetail.status, 200);

      const okInvestigations = await fetchApi(
        'GET',
        `/${rec.id}/investigations`,
        notablesViewToken
      );
      assert.equal(okInvestigations.status, 200);

      const okInvestigationDetail = await fetchApi(
        'GET',
        `/${rec.id}/investigations/inv-http-1`,
        notablesViewToken
      );
      assert.equal(okInvestigationDetail.status, 200);

      // 6. Operational read rate limit triggers on 5th call (max=4) with Retry-After header
      const rateLimited = await fetchApi('GET', `/${rec.id}/findings`, notablesViewToken);
      assert.equal(rateLimited.status, 429);
      assert.ok(rateLimited.headers.get('retry-after'));

      // 7. Prohibited SPL/SID query parameters rejected with 403; unknown query params rejected with 400
      const splInject = await fetchApi(
        'GET',
        `/${rec.id}/findings?spl=index%3D_internal`,
        superToken
      );
      assert.equal(splInject.status, 403);
      const sidInject = await fetchApi(
        'GET',
        `/${rec.id}/notables?sid=1733900000.123`,
        superToken
      );
      assert.equal(sidInject.status, 403);
      const unknownParam = await fetchApi(
        'GET',
        `/${rec.id}/findings?unexpected_param=1`,
        superToken
      );
      assert.equal(unknownParam.status, 400);

      // 8. Reserved subpath / traversal identifier rejected with 400
      const badFindingId = await fetchApi(
        'GET',
        `/${rec.id}/findings/bulk`,
        superToken
      );
      assert.equal(badFindingId.status, 400);

      // 9. Zero write/mutation routes exist on operational resources
      assert.equal(
        (
          await fetchApi('POST', `/${rec.id}/findings`, superToken, {
            title: 'Blocked',
          })
        ).status,
        404
      );
      assert.equal(
        (
          await fetchApi('PATCH', `/${rec.id}/findings/fnd-http-1`, superToken, {
            status: 'Closed',
          })
        ).status,
        404
      );
      assert.equal(
        (
          await fetchApi(
            'PUT',
            `/${rec.id}/investigations/inv-http-1`,
            superToken,
            { status: 'Closed' }
          )
        ).status,
        404
      );
      assert.equal(
        (
          await fetchApi('POST', `/${rec.id}/notables`, superToken, {
            status: '2',
          })
        ).status,
        404
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
