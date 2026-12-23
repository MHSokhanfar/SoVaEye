import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import express from 'express';
import { ProviderSecretVault } from '../../../ai/secretVault.ts';
import { IamService } from '../../../iam/iamService.ts';
import {
  PERMISSION_CATALOG,
  SPLUNK_ES_PERMISSION_KEYS,
  SYSTEM_ROLES,
} from '../../../iam/permissionCatalog.ts';
import { createRbacGuards } from '../../../iam/rbacMiddleware.ts';
import {
  SafeNetworkError,
  isVerifiedTlsCaTrustHandle,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type PinnedTransportRequestOptions,
  type PinnedTransportResponse,
} from '../../../network/safeHttpClient.ts';
import { AuditLogService } from '../../../ops/auditLog.ts';
import { MIGRATIONS, OperationalDatabase } from '../../../ops/database.ts';
import {
  SPLUNK_ES_ALLOWED_HOSTS_ENV_VAR,
  SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR,
  SPLUNK_ES_ALLOWED_PORTS_ENV_VAR,
  SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR,
  SPLUNK_ES_CA_CERT_PATH_ENV_VAR,
  SPLUNK_ES_CAPABILITY_DEFINITIONS,
  SPLUNK_ES_OPERATION_POLICIES,
  SplunkEsError,
  SplunkEsIntegrationService,
  SplunkEsMutationLedger,
  applySplunkCloudRestrictionsToCapabilities,
  buildCapabilityResult,
  classifySplunkEsApiOperation,
  createSplunkEsAdminRouter,
  detectInvestigationStateDrift,
  evaluateInvestigationReconciliation,
  finalizeCapabilitySet,
  validateInvestigationExpectedState,
  validateInvestigationLifecycleTransition,
  validateInvestigationMutationChanges,
  validateSplunkEs8InvestigationUpdateJsonBody,
} from './index.ts';

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function createVaultEnv(
  extra: Record<string, string | undefined> = {}
): Record<string, string | undefined> {
  return {
    NODE_ENV: 'test',
    SOVAEYE_PROVIDER_SECRET_KEY: 'c'.repeat(64),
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

interface MockResponseSpec {
  readonly status: number;
  readonly body?: unknown;
  readonly rawBody?: string;
  readonly headers?: Record<string, string>;
  readonly throwError?: Error;
}

function createMockTransport(
  handler: (
    req: RecordedRequest
  ) => MockResponseSpec | Promise<MockResponseSpec>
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
      if (res.throwError) {
        throw res.throwError;
      }
      const payloadStr =
        res.rawBody !== undefined
          ? res.rawBody
          : typeof res.body === 'string'
            ? res.body
            : JSON.stringify(res.body ?? {});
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

function es8OnPremServerInfo() {
  return {
    entry: [
      {
        name: 'server-info',
        content: {
          version: '9.3.1',
          product_type: 'enterprise',
          instance_type: 'download',
          serverName: 'es8-sh01.example.com',
        },
      },
    ],
  };
}

function es8CloudServerInfo() {
  return {
    entry: [
      {
        name: 'server-info',
        content: {
          version: '9.3.2',
          product_type: 'enterprise',
          instance_type: 'cloud',
          serverName: 'stack.splunkcloud.com',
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

function es8AppPayload() {
  return {
    entry: [
      {
        name: 'SplunkEnterpriseSecuritySuite',
        content: {
          version: '8.2.0',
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
          version: '8.2.0',
          disabled: false,
          label: 'Splunk Mission Control',
        },
      },
    ],
  };
}

function currentContextPayload() {
  return {
    entry: [
      {
        name: 'current-context',
        content: {
          roles: ['ess_analyst'],
          capabilities: ['search', 'edit_notable_events'],
        },
      },
    ],
  };
}

interface RemoteInvestigationState {
  id: string;
  name: string;
  status: string;
  owner: string;
  urgency: string;
  disposition: string;
  sensitivity: string;
  update_time: string;
  create_time: string;
}

interface Es8InvestigationMockOptions {
  readonly deployment?: 'on_prem' | 'cloud';
  readonly initial?: Partial<RemoteInvestigationState>;
  readonly postMode?:
    | 'apply_and_return_200'
    | 'empty_200_no_apply'
    | 'timeout_after_apply'
    | 'timeout_no_apply'
    | 'http_504_after_apply'
    | 'http_504_no_apply'
    | 'redirect_302';
  readonly onPost?: (
    body: Record<string, unknown>,
    state: RemoteInvestigationState
  ) => MockResponseSpec | void;
}

function createEs8InvestigationStatefulMock(
  opts: Es8InvestigationMockOptions = {}
) {
  const deployment = opts.deployment ?? 'on_prem';
  const state: RemoteInvestigationState = {
    id: 'inv-e3d5c-1001',
    name: 'Suspicious Lateral Movement Investigation',
    status: 'New',
    owner: 'unassigned',
    urgency: 'high',
    disposition: 'disposition:6',
    sensitivity: 'Amber',
    create_time: '2026-12-12T08:00:00Z',
    update_time: '2026-12-12T09:00:00Z',
    ...(opts.initial ?? {}),
  };

  let postMode = opts.postMode ?? 'apply_and_return_200';
  let postCount = 0;
  let getDetailCount = 0;

  const { transport, requests } = createMockTransport((req) => {
    if (req.path === '/services/server/info') {
      return {
        status: 200,
        body:
          deployment === 'cloud'
            ? es8CloudServerInfo()
            : es8OnPremServerInfo(),
      };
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
      req.path === '/servicesNS/nobody/missioncontrol/public/v2/findings' &&
      req.method === 'GET'
    ) {
      return { status: 200, body: { items: [] } };
    }
    if (
      req.path === '/servicesNS/nobody/missioncontrol/public/v2/investigations' &&
      req.method === 'GET'
    ) {
      return { status: 200, body: { items: [state] } };
    }
    if (
      req.path ===
        `/servicesNS/nobody/missioncontrol/public/v2/investigations/${state.id}/notes` &&
      req.method === 'GET'
    ) {
      return {
        status: 200,
        body: {
          items: [
            {
              note_id: 'note-1',
              title: 'Private analyst note',
              content: 'CONFIDENTIAL_RAW_NOTE_BODY_SHOULD_NEVER_ENTER_AUDIT',
              create_time: 1761639950,
              author: { username: 'soc.lead' },
            },
          ],
        },
      };
    }
    if (
      req.path ===
        `/servicesNS/nobody/missioncontrol/public/v2/investigations/${state.id}` &&
      req.method === 'GET'
    ) {
      getDetailCount += 1;
      return { status: 200, body: { ...state } };
    }
    if (
      req.path ===
        `/servicesNS/nobody/missioncontrol/public/v2/investigations/${state.id}` &&
      req.method === 'POST'
    ) {
      postCount += 1;
      const parsed = req.body ? (JSON.parse(req.body) as Record<string, unknown>) : {};
      if (opts.onPost) {
        const custom = opts.onPost(parsed, state);
        if (custom) return custom;
      }
      if (postMode === 'redirect_302') {
        return {
          status: 302,
          headers: { location: 'https://evil.example.net/hijack' },
          body: {},
        };
      }
      if (postMode === 'empty_200_no_apply') {
        return { status: 200, body: {} };
      }
      if (postMode === 'timeout_after_apply') {
        applyChangesToState(state, parsed);
        return {
          status: 504,
          throwError: new SafeNetworkError(
            'REQUEST_TIMEOUT',
            504,
            'Upstream timed out after request dispatch.'
          ),
        };
      }
      if (postMode === 'timeout_no_apply') {
        return {
          status: 504,
          throwError: new SafeNetworkError(
            'REQUEST_TIMEOUT',
            504,
            'Upstream timed out after request dispatch.'
          ),
        };
      }
      if (postMode === 'http_504_after_apply') {
        applyChangesToState(state, parsed);
        return { status: 504, body: { message: 'Gateway Timeout' } };
      }
      if (postMode === 'http_504_no_apply') {
        return { status: 504, body: { message: 'Gateway Timeout' } };
      }
      applyChangesToState(state, parsed);
      return { status: 200, body: { ...state } };
    }
    return { status: 404, body: { message: `Unhandled mock path ${req.method} ${req.path}` } };
  });

  return {
    state,
    transport,
    requests,
    setPostMode(mode: NonNullable<Es8InvestigationMockOptions['postMode']>) {
      postMode = mode;
    },
    getPostCount: () => postCount,
    getDetailCount: () => getDetailCount,
    applyExternally: (patch: Partial<RemoteInvestigationState>) => {
      Object.assign(state, patch);
    },
  };
}

function applyChangesToState(
  state: RemoteInvestigationState,
  parsed: Record<string, unknown>
): void {
  if (typeof parsed.status === 'string') state.status = parsed.status;
  if (typeof parsed.owner === 'string') state.owner = parsed.owner;
  if (typeof parsed.urgency === 'string') state.urgency = parsed.urgency;
  if (typeof parsed.disposition === 'string') state.disposition = parsed.disposition;
  if (typeof parsed.sensitivity === 'string') state.sensitivity = parsed.sensitivity;
  state.update_time = '2026-12-12T10:00:00Z';
}

function createServiceHarness(opts: {
  readonly transport?: PinnedTransportAdapter;
  readonly envExtra?: Record<string, string | undefined>;
  readonly dnsRecords?: Record<string, { v4?: string[]; v6?: string[] }>;
  readonly allowDeferredInvestigationWriteForTesting?: boolean;
} = {}) {
  const dir = createTempDir('sovaeye-e3d5c-');
  const dbPath = path.join(dir, 'ops.sqlite');
  const env = createVaultEnv(opts.envExtra);
  const db = new OperationalDatabase({ dbPath });
  const auditLog = new AuditLogService(db);
  const vault = new ProviderSecretVault(() => env);
  const dnsResolver = createDnsMock(
    opts.dnsRecords ?? {
      'es8.example.com': { v4: ['93.184.216.80'] },
      'es7.example.com': { v4: ['93.184.216.70'] },
      'stack.splunkcloud.com': { v4: ['93.184.216.88'] },
    }
  );
  const service = new SplunkEsIntegrationService({
    db,
    vault,
    auditLog,
    envProvider: () => env,
    dnsResolver,
    transport: opts.transport,
    allowDeferredInvestigationWriteForTesting:
      opts.allowDeferredInvestigationWriteForTesting,
    mutationRateLimitMax: 100,
    operationalReadRateLimitMax: 200,
  });

  return {
    dir,
    dbPath,
    env,
    db,
    auditLog,
    vault,
    service,
    cleanup() {
      try {
        db.close();
      } catch {
        // ignore already-closed DB
      }
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

async function createConnectedEs8Integration(
  service: SplunkEsIntegrationService,
  opts: {
    readonly deployment?: 'on_prem' | 'cloud';
    readonly token?: string;
  } = {}
) {
  const deployment = opts.deployment ?? 'on_prem';
  const created = service.createIntegration(
    {
      name: deployment === 'cloud' ? 'ES 8 Cloud' : 'ES 8 On-Prem',
      enabled: true,
      deploymentType: deployment,
      configuredVersionFamily: 'es_8x',
      endpointUrl:
        deployment === 'cloud'
          ? 'https://stack.splunkcloud.com:8089'
          : 'https://es8.example.com:8089',
      authenticationType: 'bearer_token',
      credentialToken:
        opts.token ?? 'splunk-es8-secret-token-e3d5c-9876543210',
    },
    'super.admin'
  );
  const testResult = await service.testConnection(created.id, 'super.admin');
  assert.equal(testResult.outcome, 'connected');
  return created;
}

async function startExpressApp(app: express.Express): Promise<{
  baseUrl: string;
  close: () => Promise<void>;
}> {
  const server = await new Promise<ReturnType<express.Express['listen']>>(
    (resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    }
  );
  const addr = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

describe('Stage E3-D5C: Controlled ES 8.x Investigation Triage Updates', () => {
  // ==========================================================================
  // 1. Additive Migration v12, Immutability Trigger & Rollback Safety
  // ==========================================================================
  describe('1. Additive Migration v12, Ledger Extension & Rollback Safety', () => {
    it('reaches schema v12 on fresh DB, upgrades v11 DB preserving existing notable/finding rows, and enforces append-only event immutability', () => {
      const dir = createTempDir('sovaeye-e3d5c-mig12-');
      const dbPath = path.join(dir, 'upgrade-v11.sqlite');
      try {
        // A. Build a realistic v11 database directly from MIGRATIONS <= 11
        const rawV11 = new DatabaseSync(dbPath);
        rawV11.exec('PRAGMA foreign_keys = ON;');
        rawV11.exec(`
          CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
          );
        `);
        for (const m of MIGRATIONS.filter((x) => x.version <= 11)) {
          rawV11.exec(m.sql);
          rawV11
            .prepare(
              'INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)'
            )
            .run(m.version, m.name, '2026-12-11T00:00:00.000Z');
        }
        rawV11.exec('PRAGMA user_version = 11;');

        // Seed pre-v12 permissions, system roles, a custom role, an ES integration, and a v11 notable mutation row
        for (const p of PERMISSION_CATALOG.filter(
          (p) =>
            p.key !== 'splunk_es.investigations.view' &&
            p.key !== 'splunk_es.investigations.manage'
        )) {
          rawV11
            .prepare(
              'INSERT OR IGNORE INTO iam_permissions (key, domain, name, description, is_sensitive) VALUES (?, ?, ?, ?, ?)'
            )
            .run(p.key, p.domain, p.name, p.description, p.isSensitive ? 1 : 0);
        }
        for (const r of SYSTEM_ROLES) {
          rawV11
            .prepare(
              "INSERT OR IGNORE INTO iam_roles (id, name, slug, description, is_system, is_protected, created_at, updated_at, created_by) VALUES (?, ?, ?, ?, 1, 1, '2026-12-11T00:00:00Z', '2026-12-11T00:00:00Z', 'system')"
            )
            .run(r.id, r.name, r.slug, r.description);
        }
        rawV11
          .prepare(
            "INSERT INTO iam_roles (id, name, slug, description, is_system, is_protected, created_at, updated_at, created_by) VALUES ('role_custom_notables', 'Notables Only', 'notables_only', 'Custom role', 0, 0, '2026-12-11T00:00:00Z', '2026-12-11T00:00:00Z', 'owner')"
          )
          .run();
        rawV11
          .prepare(
            "INSERT INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by) VALUES ('role_custom_notables', 'splunk_es.notables.manage', '2026-12-11T00:00:00Z', 'owner')"
          )
          .run();
        rawV11
          .prepare(
            `INSERT INTO splunk_es_integrations (
              id, name, enabled, deployment_type, configured_version_family,
              endpoint_url, endpoint_host, endpoint_port, destination_scope,
              authentication_type, encrypted_credentials, credential_iv, credential_auth_tag,
              credential_key_version, credential_key_fingerprint, credential_masked_hint,
              credential_updated_at, custom_ca_enabled,
              connection_status, created_at, updated_at
            ) VALUES (
              'es-int-v11', 'Legacy v11 ES', 1, 'on_prem', 'es_7x',
              'https://es7.example.com:8089', 'es7.example.com', 8089, 'public_https',
              'bearer_token', 'enc', 'iv', 'tag', 1, 'fp', '****1234',
              '2026-12-11T00:00:00Z', 0,
              'connected', '2026-12-11T00:00:00Z', '2026-12-11T00:00:00Z'
            )`
          )
          .run();
        rawV11
          .prepare(
            `INSERT INTO splunk_es_mutation_requests (
              id, integration_id, target_type, target_id, idempotency_key, request_fingerprint,
              adapter_id, operation_id, actor_id, correlation_id,
              status, expected_state_json, requested_changes_json,
              created_at, updated_at
            ) VALUES (
              'mut-v11-existing', 'es-int-v11', 'notable', 'rule@@notable@@abc', 'idem-v11-existing-01',
              'fp-v11', 'es_7x_legacy', 'es_notable_update', 'soc.lead', 'corr-v11',
              'succeeded', '{"status":"1"}', '{"status":"2"}',
              '2026-12-11T00:00:00Z', '2026-12-11T00:00:00Z'
            )`
          )
          .run();
        rawV11.close();

        // B. Open with OperationalDatabase -> runs Migration v12 cleanly
        const upgradedDb = new OperationalDatabase({ dbPath });
        assert.ok(upgradedDb.getSchemaVersion() >= 12);

        const counts = upgradedDb.getTableCounts();
        assert.equal(counts.iam_permissions, 83);
        assert.equal(counts.splunk_es_mutation_requests, 1);
        assert.equal(counts.splunk_es_mutation_events, 0);

        // Existing v11 notable row must be preserved verbatim
        const preservedRow = upgradedDb
          .getConnection()
          .prepare('SELECT id, target_type, target_id, status FROM splunk_es_mutation_requests WHERE id = ?')
          .get('mut-v11-existing') as {
          id: string;
          target_type: string;
          target_id: string;
          status: string;
        };
        assert.deepEqual(
          { ...preservedRow },
          {
            id: 'mut-v11-existing',
            target_type: 'notable',
            target_id: 'rule@@notable@@abc',
            status: 'succeeded',
          }
        );

        // Custom role with splunk_es.notables.manage must NOT have gained investigation permissions
        const customPerms = (
          upgradedDb
            .getConnection()
            .prepare('SELECT permission_key FROM iam_role_permissions WHERE role_id = ?')
            .all('role_custom_notables') as Array<{ permission_key: string }>
        ).map((r) => r.permission_key);
        assert.deepEqual(customPerms, ['splunk_es.notables.manage']);

        // Confirm target_type = 'investigation' is now accepted while arbitrary target_type is rejected
        upgradedDb
          .getConnection()
          .prepare(
            `INSERT INTO splunk_es_mutation_requests (
              id, integration_id, target_type, target_id, idempotency_key, request_fingerprint,
              adapter_id, operation_id, actor_id, correlation_id,
              status, expected_state_json, requested_changes_json,
              created_at, updated_at
            ) VALUES (
              'mut-v12-inv', 'es-int-v11', 'investigation', 'inv-123', 'idem-v12-inv-0001',
              'fp-v12', 'es_8x_mission_control', 'es_mc_investigation_update_post', 'soc.lead', 'corr-v12',
              'pending', '{"status":"New"}', '{"status":"In Progress"}',
              '2026-12-12T00:00:00Z', '2026-12-12T00:00:00Z'
            )`
          )
          .run();

        assert.throws(() => {
          upgradedDb
            .getConnection()
            .prepare(
              `INSERT INTO splunk_es_mutation_requests (
                id, integration_id, target_type, target_id, idempotency_key, request_fingerprint,
                adapter_id, operation_id, actor_id, correlation_id,
                status, expected_state_json, requested_changes_json,
                created_at, updated_at
              ) VALUES (
                'mut-invalid', 'es-int-v11', 'note', 'note-1', 'idem-invalid-0001',
                'fp-inv', 'es_8x_mission_control', 'es_mc_investigation_update_post', 'soc.lead', 'corr-inv',
                'pending', '{}', '{}',
                '2026-12-12T00:00:00Z', '2026-12-12T00:00:00Z'
              )`
            )
            .run();
        });

        // Confirm append-only immutability trigger rejects UPDATE on splunk_es_mutation_events
        upgradedDb
          .getConnection()
          .prepare(
            `INSERT INTO splunk_es_mutation_events (
              id, mutation_id, integration_id, target_type, target_id,
              event_type, to_status, actor_id, correlation_id, summary, created_at
            ) VALUES (
              'evt-1', 'mut-v12-inv', 'es-int-v11', 'investigation', 'inv-123',
              'claimed', 'pending', 'soc.lead', 'corr-evt-1', 'Initial claim', '2026-12-12T00:00:00Z'
            )`
          )
          .run();

        assert.throws(
          () => {
            upgradedDb
              .getConnection()
              .prepare(
                "UPDATE splunk_es_mutation_events SET summary = 'tampered' WHERE id = 'evt-1'"
              )
              .run();
          },
          /append-only/i
        );

        upgradedDb.close();
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });

    it('rolls back Migration v12 atomically if an unexpected SQL error occurs mid-migration', () => {
      const dir = createTempDir('sovaeye-e3d5c-rollback-');
      const dbPath = path.join(dir, 'rollback.sqlite');
      try {
        const rawV11 = new DatabaseSync(dbPath);
        rawV11.exec('PRAGMA foreign_keys = ON;');
        rawV11.exec(`
          CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
          );
        `);
        for (const m of MIGRATIONS.filter((x) => x.version <= 11)) {
          rawV11.exec(m.sql);
          rawV11
            .prepare(
              'INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)'
            )
            .run(m.version, m.name, '2026-12-11T00:00:00.000Z');
        }
        // Inject a pre-existing conflicting table named splunk_es_mutation_requests_v12 to force Migration v12 failure
        rawV11.exec(
          'CREATE TABLE splunk_es_mutation_requests_v12 (conflict_col INTEGER);'
        );
        rawV11.close();

        assert.throws(() => new OperationalDatabase({ dbPath }));

        // Verify transaction rolled back cleanly: schema_migrations max version is still 11 and v12 permissions were NOT partially committed
        const verify = new DatabaseSync(dbPath);
        const maxVer = verify
          .prepare('SELECT MAX(version) AS v FROM schema_migrations')
          .get() as { v: number };
        assert.equal(maxVer.v, 11);
        const v12Perm = verify
          .prepare(
            "SELECT key FROM iam_permissions WHERE key = 'splunk_es.investigations.manage'"
          )
          .get();
        assert.equal(v12Perm, undefined);
        verify.close();
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });
  });

  // ==========================================================================
  // 2. Option A RBAC Permission Catalog, Role Isolation & Policy Registration
  // ==========================================================================
  describe('2. Option A Independent Investigation Permissions & Policy Registration', () => {
    it('enforces Option A role separation and registers POST /public/v2/investigations/{id} with splunk_es.investigations.manage', () => {
      assert.equal(SPLUNK_ES_PERMISSION_KEYS.length, 9);
      assert.equal(PERMISSION_CATALOG.length, 83);
      assert.ok(SPLUNK_ES_PERMISSION_KEYS.includes('splunk_es.investigations.view'));
      assert.ok(SPLUNK_ES_PERMISSION_KEYS.includes('splunk_es.investigations.manage'));

      const roleMap = new Map(SYSTEM_ROLES.map((r) => [r.slug, new Set(r.permissions)]));
      assert.equal(roleMap.get('super_admin')!.has('splunk_es.investigations.view'), true);
      assert.equal(roleMap.get('super_admin')!.has('splunk_es.investigations.manage'), true);

      assert.equal(roleMap.get('soc_analyst')!.has('splunk_es.investigations.view'), true);
      assert.equal(roleMap.get('soc_analyst')!.has('splunk_es.investigations.manage'), false);

      for (const slug of [
        'administrator',
        'security_manager',
        'integration_operator',
        'auditor',
        'viewer',
      ] as const) {
        assert.equal(
          roleMap.get(slug)!.has('splunk_es.investigations.view'),
          false,
          `${slug} must not have splunk_es.investigations.view`
        );
        assert.equal(
          roleMap.get(slug)!.has('splunk_es.investigations.manage'),
          false,
          `${slug} must not have splunk_es.investigations.manage`
        );
      }

      // Verify operation policy registration
      const postPolicy = SPLUNK_ES_OPERATION_POLICIES.es_mc_investigation_update_post;
      assert.ok(postPolicy);
      assert.equal(postPolicy.requiredPermission, 'splunk_es.investigations.manage');
      assert.deepEqual(postPolicy.allowedMethods, ['POST']);
      assert.equal(postPolicy.enabledInStageE3B, false);

      const classified = classifySplunkEsApiOperation(
        '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv-12345',
        'POST'
      );
      assert.equal(classified.allowed, true);
      assert.equal(classified.operationId, 'es_mc_investigation_update_post');
      assert.equal(classified.requiredPermission, 'splunk_es.investigations.manage');
    });
  });

  // ==========================================================================
  // 3. Deferred / Disabled Production Default Gate
  // ==========================================================================
  describe('3. Deferred & Disabled Production Default Gate', () => {
    it('keeps mission_control_investigation_update deferred in capability reports and fails closed on default service and router', async () => {
      const mock = createEs8InvestigationStatefulMock({ deployment: 'on_prem' });
      const harness = createServiceHarness({
        transport: mock.transport,
        // Deliberately omit allowDeferredInvestigationWriteForTesting -> defaults false
      });

      try {
        const integration = await createConnectedEs8Integration(harness.service);
        const capReport = harness.service.getCapabilityReport(integration.id);
        const updateCap = capReport.capabilities.find(
          (c) => c.capability === 'mission_control_investigation_update'
        );
        assert.ok(updateCap);
        assert.equal(updateCap.status, 'deferred');

        // Default service MUST fail closed with 422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED and zero POSTs
        await assert.rejects(
          () =>
            harness.service.mutateInvestigation(
              integration.id,
              'inv-e3d5c-1001',
              {
                idempotencyKey: 'idem-deferred-gate-001',
                expectedState: { status: 'New' },
                changes: { status: 'In Progress' },
              },
              'super.admin'
            ),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.statusCode === 422 &&
            err.code === 'SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED'
        );
        assert.equal(mock.getPostCount(), 0);

        // Default RestClient executeInvestigationMutationRequest MUST fail closed without liveVerifiedWriteGateOpen
        await assert.rejects(
          () =>
            harness.service.restClient.executeInvestigationMutationRequest({
              integrationId: integration.id,
              method: 'POST',
              apiPath:
                '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv-e3d5c-1001',
              operationId: 'es_mc_investigation_update_post',
              contentType: 'application/json',
              body: JSON.stringify({ status: 'In Progress' }),
              liveVerifiedWriteGateOpen: false,
            }),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.statusCode === 422 &&
            err.code === 'SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED'
        );
        assert.equal(mock.getPostCount(), 0);

        // Default admin router MUST NOT mount investigation write POST routes (404)
        const iam = new IamService({
          db: harness.db,
          auditLog: harness.auditLog,
          env: { NODE_ENV: 'test' },
        });
        const admin = iam.bootstrapSuperAdmin(
          {
            username: 'owner.e3d5c',
            displayName: 'Owner',
            email: 'owner@sovaeye.local',
            password: 'StrongPassword#2026!Valid',
          },
          'cli'
        );
        const guards = createRbacGuards(iam, harness.auditLog);
        const app = express();
        app.use(express.json());
        app.use(
          '/api/admin/integrations/splunk-es',
          createSplunkEsAdminRouter({
            splunkEsIntegrations: harness.service,
            guards,
            // enableDeferredInvestigationWriteRoutes omitted -> false
          })
        );

        const srv = await startExpressApp(app);
        try {
          const res = await fetch(
            `${srv.baseUrl}/api/admin/integrations/splunk-es/${integration.id}/investigations/inv-e3d5c-1001/mutations`,
            {
              method: 'POST',
              headers: {
                Authorization: `Bearer ${admin.sessionToken}`,
                'Content-Type': 'application/json',
                'Idempotency-Key': 'idem-default-404-01',
              },
              body: JSON.stringify({
                expectedState: { status: 'New' },
                changes: { status: 'In Progress' },
              }),
            }
          );
          assert.equal(res.status, 404);
          assert.equal(mock.getPostCount(), 0);
        } finally {
          await srv.close();
        }
      } finally {
        harness.cleanup();
      }
    });

    it('attaches Splunk Cloud REST availability limitation notice to deferred mission_control_investigation_update without changing non-Cloud metadata or executable state', async () => {
      const expectedCloudNotice =
        'Splunk Cloud REST API availability depends on tenant IP allowlist, bearer token scope, and ACS configuration.';
      const checkedAt = '2026-12-13T00:00:00.000Z';

      const baseDeferredUpdate = buildCapabilityResult({
        capability: 'mission_control_investigation_update',
        status: 'deferred',
        evidence: ['es8_adapter: mission_control_investigation_update deferred pending live validation.'],
        checkedAt,
        adapter: 'es8_cloud_restricted',
        limitations: [
          'Stage E3-D5C ES 8.x investigation write capability remains deferred and disabled pending live Splunk ES 8.x tenant verification.',
        ],
      });

      const baseOnPremUpdate = buildCapabilityResult({
        capability: 'mission_control_investigation_update',
        status: 'deferred',
        evidence: ['es8_adapter: mission_control_investigation_update deferred pending live validation.'],
        checkedAt,
        adapter: 'es8_adapter',
        limitations: [
          'Stage E3-D5C ES 8.x investigation write capability remains deferred and disabled pending live Splunk ES 8.x tenant verification.',
        ],
      });

      // 1. Cloud restrictions applied -> limitation notice is attached and status remains strictly deferred
      const cloudRestricted = applySplunkCloudRestrictionsToCapabilities(
        [baseDeferredUpdate],
        {
          cloudRestrictionsApplied: true,
          detectedDeploymentType: 'cloud',
        }
      );
      const cloudUpdateCap = cloudRestricted.find(
        (c) => c.capability === 'mission_control_investigation_update'
      );
      assert.ok(cloudUpdateCap);
      assert.equal(cloudUpdateCap.status, 'deferred');
      assert.equal(cloudUpdateCap.requiredPermission, 'splunk_es.investigations.manage');
      assert.ok(cloudUpdateCap.limitations.includes(expectedCloudNotice));
      // Idempotency / deduplication check if re-applied
      const cloudRestrictedTwice = applySplunkCloudRestrictionsToCapabilities(
        cloudRestricted,
        {
          cloudRestrictionsApplied: true,
          detectedDeploymentType: 'cloud',
        }
      );
      const twiceUpdateCap = cloudRestrictedTwice.find(
        (c) => c.capability === 'mission_control_investigation_update'
      );
      assert.ok(twiceUpdateCap);
      assert.equal(
        twiceUpdateCap.limitations.filter((l) => l === expectedCloudNotice).length,
        1
      );

      // Finalization MUST continue to preserve deferred status and limitation notice (never executable)
      const finalizedCloud = finalizeCapabilitySet(
        cloudRestricted,
        'es8_cloud_restricted',
        checkedAt
      );
      const finalizedCloudUpdate = finalizedCloud.find(
        (c) => c.capability === 'mission_control_investigation_update'
      );
      assert.ok(finalizedCloudUpdate);
      assert.equal(finalizedCloudUpdate.status, 'deferred');
      assert.ok(finalizedCloudUpdate.limitations.includes(expectedCloudNotice));

      // Capability registry definition itself remains strictly non-executable
      const def = SPLUNK_ES_CAPABILITY_DEFINITIONS.mission_control_investigation_update;
      assert.equal(def.operationalInStageE3C, false);
      assert.equal(def.operationalInStageE3D2, false);
      assert.equal(def.operationalInStageE3D3, false);
      assert.equal(def.requiredPermission, 'splunk_es.investigations.manage');
      assert.match(def.description, /DEFERRED and DISABLED/i);

      // 2. Non-Cloud (On-Premises) -> returns original limitations untouched without Cloud notice
      const nonCloudResult = applySplunkCloudRestrictionsToCapabilities(
        [baseOnPremUpdate],
        {
          cloudRestrictionsApplied: false,
          detectedDeploymentType: 'on_prem',
        }
      );
      const nonCloudUpdateCap = nonCloudResult.find(
        (c) => c.capability === 'mission_control_investigation_update'
      );
      assert.ok(nonCloudUpdateCap);
      assert.equal(nonCloudUpdateCap.status, 'deferred');
      assert.deepEqual(nonCloudUpdateCap.limitations, baseOnPremUpdate.limitations);
      assert.equal(
        nonCloudUpdateCap.limitations.some((l) => /Splunk Cloud REST API availability/i.test(l)),
        false
      );

      // 3. End-to-end ES 8.x Cloud vs. On-Premises discovery report verification (still fails closed on write)
      const cloudMock = createEs8InvestigationStatefulMock({ deployment: 'cloud' });
      const cloudHarness = createServiceHarness({ transport: cloudMock.transport });
      try {
        const cloudIntegration = await createConnectedEs8Integration(
          cloudHarness.service,
          { deployment: 'cloud' }
        );
        const cloudReport = cloudHarness.service.getCapabilityReport(cloudIntegration.id);
        const reportedCloudCap = cloudReport.capabilities.find(
          (c) => c.capability === 'mission_control_investigation_update'
        );
        assert.ok(reportedCloudCap);
        assert.equal(reportedCloudCap.status, 'deferred');
        assert.ok(reportedCloudCap.limitations.includes(expectedCloudNotice));

        // Ensure Cloud integration still fails closed on investigation mutation
        await assert.rejects(
          () =>
            cloudHarness.service.mutateInvestigation(
              cloudIntegration.id,
              'inv-e3d5c-1001',
              {
                idempotencyKey: 'idem-cloud-deferred-001',
                expectedState: { status: 'New' },
                changes: { status: 'In Progress' },
              },
              'super.admin'
            ),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.statusCode === 422 &&
            err.code === 'SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED'
        );
        assert.equal(cloudMock.getPostCount(), 0);
      } finally {
        cloudHarness.cleanup();
      }

      const onPremMock = createEs8InvestigationStatefulMock({ deployment: 'on_prem' });
      const onPremHarness = createServiceHarness({ transport: onPremMock.transport });
      try {
        const onPremIntegration = await createConnectedEs8Integration(
          onPremHarness.service,
          { deployment: 'on_prem' }
        );
        const onPremReport = onPremHarness.service.getCapabilityReport(onPremIntegration.id);
        const reportedOnPremCap = onPremReport.capabilities.find(
          (c) => c.capability === 'mission_control_investigation_update'
        );
        assert.ok(reportedOnPremCap);
        assert.equal(reportedOnPremCap.status, 'deferred');
        assert.equal(
          reportedOnPremCap.limitations.some((l) => /Splunk Cloud REST API availability/i.test(l)),
          false
        );
      } finally {
        onPremHarness.cleanup();
      }
    });
  });

  // ==========================================================================
  // 4. Pure Validation: Single-Target, Strict 5-Field Allowlist & Lifecycle
  // ==========================================================================
  describe('4. Pure Validation: Allowlist, Body Guard, Transitions & Drift', () => {
    it('enforces the verified 5-field allowlist and blocks prohibited or malformed fields', () => {
      const valid = validateInvestigationMutationChanges({
        status: 'In Progress',
        owner: 'analyst.jane',
        urgency: 'CRITICAL',
        disposition: 'disposition:1',
        sensitivity: 'Red',
      });
      assert.deepEqual(valid, {
        status: 'In Progress',
        owner: 'analyst.jane',
        urgency: 'critical',
        disposition: 'disposition:1',
        sensitivity: 'Red',
      });

      // Prohibited fields must fail closed with 403
      for (const badField of [
        'name',
        'description',
        'notes',
        'note',
        'comment',
        'comments',
        'files',
        'attachments',
        'finding_ids',
        'bulk',
        'delete',
        'archive',
        'spl',
        'search',
      ]) {
        assert.throws(
          () => validateInvestigationMutationChanges({ [badField]: 'x' }),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.statusCode === 403 &&
            err.code === 'SPLUNK_ES_PROHIBITED_MUTATION_FIELD',
          `Expected 403 for prohibited field ${badField}`
        );
      }

      // Unknown field -> 400
      assert.throws(
        () => validateInvestigationMutationChanges({ custom_field: 'abc' }),
        (err: unknown) => err instanceof SplunkEsError && err.statusCode === 400
      );

      // Nested object / array / empty changes -> 400
      assert.throws(
        () => validateInvestigationMutationChanges({}),
        (err: unknown) => err instanceof SplunkEsError && err.statusCode === 400
      );
      assert.throws(
        () => validateInvestigationMutationChanges({ status: { nested: 'In Progress' } }),
        (err: unknown) => err instanceof SplunkEsError && err.statusCode === 400
      );
      assert.throws(
        () => validateInvestigationMutationChanges({ owner: ['a', 'b'] }),
        (err: unknown) => err instanceof SplunkEsError && err.statusCode === 400
      );

      // Expected state validation
      const exp = validateInvestigationExpectedState({
        status: 'New',
        owner: null,
        updatedAt: '2026-12-12T09:00:00Z',
      });
      assert.equal(exp.status, 'New');
      assert.equal(exp.owner, null);
      assert.equal(exp.updatedAt, '2026-12-12T09:00:00Z');

      assert.throws(
        () => validateInvestigationExpectedState({}),
        (err: unknown) => err instanceof SplunkEsError && err.statusCode === 400
      );

      // Transport-layer JSON body allowlist validation
      assert.doesNotThrow(() =>
        validateSplunkEs8InvestigationUpdateJsonBody(
          JSON.stringify({
            status: 'In Progress',
            urgency: 'high',
          })
        )
      );
      assert.throws(() =>
        validateSplunkEs8InvestigationUpdateJsonBody(
          JSON.stringify({
            status: 'In Progress',
            notes: 'unauthorized',
          })
        )
      );
      assert.throws(() =>
        validateSplunkEs8InvestigationUpdateJsonBody(
          JSON.stringify({
            status: 'A'.repeat(9000),
          })
        )
      );
    });

    it('enforces canonical investigation status lifecycle transitions and reopen reason policy', () => {
      // Valid forward transitions
      assert.doesNotThrow(() =>
        validateInvestigationLifecycleTransition('New', 'In Progress', false)
      );
      assert.doesNotThrow(() =>
        validateInvestigationLifecycleTransition('In Progress', 'Pending', false)
      );
      assert.doesNotThrow(() =>
        validateInvestigationLifecycleTransition('Pending', 'Resolved', false)
      );
      assert.doesNotThrow(() =>
        validateInvestigationLifecycleTransition('Resolved', 'Closed', false)
      );
      // Reopen Closed -> In Progress WITH reason is allowed
      assert.doesNotThrow(() =>
        validateInvestigationLifecycleTransition(
          'Closed',
          'In Progress',
          true
        )
      );

      // Closed -> In Progress WITHOUT reason must fail closed (422)
      assert.throws(
        () => validateInvestigationLifecycleTransition('Closed', 'In Progress', false),
        (err: unknown) =>
          err instanceof SplunkEsError &&
          err.statusCode === 422 &&
          err.code === 'SPLUNK_ES_INVALID_LIFECYCLE_TRANSITION'
      );

      // Invalid backward / disallowed / no-op / unknown transitions -> 422
      for (const [from, to] of [
        ['Closed', 'New'],
        ['Resolved', 'New'],
        ['Closed', 'Resolved'],
        ['In Progress', 'New'],
        ['In Progress', 'In Progress'],
        ['New', 'ArbitraryUnverifiedStatus'],
      ]) {
        assert.throws(
          () => validateInvestigationLifecycleTransition(from, to, true),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.statusCode === 422 &&
            err.code === 'SPLUNK_ES_INVALID_LIFECYCLE_TRANSITION',
          `Expected 422 for transition ${from} -> ${to}`
        );
      }

      // Drift & reconciliation helpers
      const driftedFields = detectInvestigationStateDrift(
        { status: 'In Progress', owner: 'unassigned' },
        { status: 'New', owner: 'unassigned' }
      );
      assert.deepEqual(driftedFields, ['status']);

      const recon = evaluateInvestigationReconciliation(
        { status: 'In Progress', owner: 'analyst.jane', urgency: 'high' },
        { status: 'In Progress', owner: 'analyst.jane' }
      );
      assert.equal(recon.matched, true);
    });
  });

  // ==========================================================================
  // 5. Controlled Execution: Pre-Read, Drift, Idempotency, Lock & Lifecycle
  // ==========================================================================
  describe('5. Controlled ES 8.x Execution, Drift Detection, Idempotency & Concurrency', () => {
    it('executes single-investigation triage update with authoritative pre-read, read-back verification, append-only events, and idempotent replay', async () => {
      const mock = createEs8InvestigationStatefulMock({ deployment: 'on_prem' });
      const harness = createServiceHarness({
        transport: mock.transport,
        allowDeferredInvestigationWriteForTesting: true,
      });

      try {
        const integration = await createConnectedEs8Integration(harness.service);

        const res1 = await harness.service.mutateInvestigation(
          integration.id,
          'inv-e3d5c-1001',
          {
            idempotencyKey: 'idem-e3d5c-success-001',
            expectedState: {
              status: 'New',
              owner: 'unassigned',
              urgency: 'high',
            },
            changes: {
              status: 'In Progress',
              owner: 'soc.analyst1',
              urgency: 'critical',
              sensitivity: 'Red',
            },
            reason: 'Escalated after containment triage',
          },
          'soc.lead',
          'corr-e3d5c-001'
        );

        assert.equal(res1.httpStatus, 200);
        assert.equal(res1.idempotentReplay, false);
        assert.equal(res1.reconciliationRequired, false);
        assert.equal(res1.mutation.status, 'succeeded');
        assert.equal(res1.mutation.targetType, 'investigation');
        assert.equal(res1.mutation.targetId, 'inv-e3d5c-1001');
        assert.equal(res1.mutation.beforeState?.status, 'New');
        assert.equal(res1.mutation.afterState?.status, 'In Progress');
        assert.equal(res1.mutation.afterState?.owner, 'soc.analyst1');
        assert.equal(res1.mutation.afterState?.sensitivity, 'Red');
        assert.equal(mock.getPostCount(), 1);
        assert.ok(mock.getDetailCount() >= 1); // authoritative pre-read GET performed before POST

        // Verify append-only event trail
        const detail = harness.service.getInvestigationMutationDetail(
          integration.id,
          'inv-e3d5c-1001',
          res1.mutation.id
        );
        const eventTypes = detail.events.map((e) => e.eventType);
        assert.deepEqual(eventTypes, [
          'claimed',
          'before_state_captured',
          'dispatched',
          'succeeded',
        ]);

        // Exact idempotent replay returns 200 without dispatching a second POST
        const replay = await harness.service.mutateInvestigation(
          integration.id,
          'inv-e3d5c-1001',
          {
            idempotencyKey: 'idem-e3d5c-success-001',
            expectedState: {
              status: 'New',
              owner: 'unassigned',
              urgency: 'high',
            },
            changes: {
              status: 'In Progress',
              owner: 'soc.analyst1',
              urgency: 'critical',
              sensitivity: 'Red',
            },
            reason: 'Escalated after containment triage',
          },
          'soc.lead'
        );
        assert.equal(replay.httpStatus, 200);
        assert.equal(replay.idempotentReplay, true);
        assert.equal(replay.mutation.id, res1.mutation.id);
        assert.equal(mock.getPostCount(), 1);

        // Same Idempotency-Key with conflicting payload -> 409 SPLUNK_ES_IDEMPOTENCY_CONFLICT
        await assert.rejects(
          () =>
            harness.service.mutateInvestigation(
              integration.id,
              'inv-e3d5c-1001',
              {
                idempotencyKey: 'idem-e3d5c-success-001',
                expectedState: { status: 'New' },
                changes: { status: 'Closed' },
              },
              'soc.lead'
            ),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.statusCode === 409 &&
            err.code === 'SPLUNK_ES_IDEMPOTENCY_CONFLICT'
        );
        assert.equal(mock.getPostCount(), 1);
      } finally {
        harness.cleanup();
      }
    });

    it('rejects single-target violations, stale-state concurrent drift, and enforces per-target in-flight lock', async () => {
      const mock = createEs8InvestigationStatefulMock({ deployment: 'on_prem' });
      const harness = createServiceHarness({
        transport: mock.transport,
        allowDeferredInvestigationWriteForTesting: true,
      });

      try {
        const integration = await createConnectedEs8Integration(harness.service);

        // Invalid single-target IDs (bulk comma list, reserved segment, ES7 @@ key, traversal)
        for (const badId of [
          'inv-1,inv-2',
          'notes',
          'bulk',
          'rule@@notable@@123',
          '../findings/1',
        ]) {
          await assert.rejects(
            () =>
              harness.service.mutateInvestigation(
                integration.id,
                badId,
                {
                  idempotencyKey: `idem-bad-id-${badId.replace(/[^a-z0-9]/gi, 'x').slice(0, 12)}-001`,
                  expectedState: { status: 'New' },
                  changes: { status: 'In Progress' },
                },
                'soc.lead'
              ),
            (err: unknown) => err instanceof SplunkEsError && err.statusCode === 400
          );
        }
        assert.equal(mock.getPostCount(), 0);

        // Concurrent modification drift before write -> 409 SPLUNK_ES_STALE_STATE_CONFLICT, ZERO POSTs
        mock.applyExternally({ status: 'Pending', owner: 'other.analyst' });
        await assert.rejects(
          () =>
            harness.service.mutateInvestigation(
              integration.id,
              'inv-e3d5c-1001',
              {
                idempotencyKey: 'idem-e3d5c-drift-001',
                expectedState: { status: 'New', owner: 'unassigned' },
                changes: { status: 'In Progress' },
              },
              'soc.lead'
            ),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.statusCode === 409 &&
            err.code === 'SPLUNK_ES_STALE_STATE_CONFLICT'
        );
        assert.equal(mock.getPostCount(), 0);

        // Atomic per-target in-flight concurrency lock
        const ledger = new SplunkEsMutationLedger(harness.db);
        const claim1 = ledger.claimExclusiveTargetOrGet({
          integrationId: integration.id,
          targetType: 'investigation',
          targetId: 'inv-e3d5c-1001',
          adapterId: 'es8_adapter',
          idempotencyKey: 'idem-inflight-lock-001',
          requestFingerprint: 'fp-lock-1',
          operationId: 'es_mc_investigation_update_post',
          expectedState: { status: 'Pending' },
          requestedChanges: { status: 'Resolved' },
          actorId: 'soc.lead',
          correlationId: 'corr-lock-1',
          reason: null,
        });
        assert.equal(claim1.outcome, 'claimed');

        await assert.rejects(
          () =>
            harness.service.mutateInvestigation(
              integration.id,
              'inv-e3d5c-1001',
              {
                idempotencyKey: 'idem-inflight-lock-002',
                expectedState: { status: 'Pending' },
                changes: { status: 'Resolved' },
              },
              'soc.lead'
            ),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.statusCode === 409 &&
            err.code === 'SPLUNK_ES_TARGET_MUTATION_CONFLICT'
        );
        assert.equal(mock.getPostCount(), 0);
      } finally {
        harness.cleanup();
      }
    });
  });

  // ==========================================================================
  // 6. Uncertain Timeout, Non-Authoritative 200, Reconciliation & Crash Recovery
  // ==========================================================================
  describe('6. Uncertain Outcomes, Non-Authoritative 200, Reconciliation & Startup Recovery', () => {
    it('handles dispatch timeout and 504 with bounded read-back, zero automatic retry, and explicit read-only reconcile', async () => {
      const mock = createEs8InvestigationStatefulMock({
        deployment: 'cloud',
        postMode: 'timeout_no_apply',
      });
      const harness = createServiceHarness({
        transport: mock.transport,
        allowDeferredInvestigationWriteForTesting: true,
      });

      try {
        const integration = await createConnectedEs8Integration(harness.service, {
          deployment: 'cloud',
        });

        // 1. Timeout where remote did NOT apply yet -> 202 reconciliation_required, ZERO auto-retry POST
        const uncertain = await harness.service.mutateInvestigation(
          integration.id,
          'inv-e3d5c-1001',
          {
            idempotencyKey: 'idem-e3d5c-timeout-001',
            expectedState: { status: 'New' },
            changes: { status: 'In Progress', owner: 'cloud.analyst' },
          },
          'soc.lead'
        );
        assert.equal(uncertain.httpStatus, 202);
        assert.equal(uncertain.reconciliationRequired, true);
        assert.equal(uncertain.mutation.status, 'reconciliation_required');
        assert.equal(mock.getPostCount(), 1); // NEVER auto-retried POST!

        // 2. Remote eventually finishes applying the write; explicit reconcile runs read-only GET only
        mock.applyExternally({ status: 'In Progress', owner: 'cloud.analyst' });
        const reconciled = await harness.service.reconcileInvestigationMutation(
          integration.id,
          'inv-e3d5c-1001',
          uncertain.mutation.id,
          'soc.lead'
        );
        assert.equal(reconciled.httpStatus, 200);
        assert.equal(reconciled.reconciliationRequired, false);
        assert.equal(reconciled.mutation.status, 'reconciled');
        assert.equal(mock.getPostCount(), 1); // Still exactly 1 POST ever sent!

        const detail = harness.service.getInvestigationMutationDetail(
          integration.id,
          'inv-e3d5c-1001',
          uncertain.mutation.id
        );
        assert.ok(detail.events.some((e) => e.eventType === 'uncertain_timeout'));
        assert.ok(detail.events.some((e) => e.eventType === 'reconciliation_started'));
        assert.ok(detail.events.some((e) => e.eventType === 'reconciled'));

        // 3. HTTP 504 where remote DID apply -> immediate bounded read-back reconciles to 200 reconciled
        mock.setPostMode('http_504_after_apply');
        const res504 = await harness.service.mutateInvestigation(
          integration.id,
          'inv-e3d5c-1001',
          {
            idempotencyKey: 'idem-e3d5c-504-002',
            expectedState: { status: 'In Progress' },
            changes: { status: 'Resolved' },
          },
          'soc.lead'
        );
        assert.equal(res504.httpStatus, 200);
        assert.equal(res504.mutation.status, 'reconciled');
        assert.equal(mock.getPostCount(), 2);
      } finally {
        harness.cleanup();
      }
    });

    it('never reports success on a non-authoritative empty 200 without verified read-back', async () => {
      const mock = createEs8InvestigationStatefulMock({
        deployment: 'on_prem',
        postMode: 'empty_200_no_apply',
      });
      const harness = createServiceHarness({
        transport: mock.transport,
        allowDeferredInvestigationWriteForTesting: true,
      });

      try {
        const integration = await createConnectedEs8Integration(harness.service);
        const res = await harness.service.mutateInvestigation(
          integration.id,
          'inv-e3d5c-1001',
          {
            idempotencyKey: 'idem-e3d5c-empty200-001',
            expectedState: { status: 'New' },
            changes: { status: 'In Progress' },
          },
          'soc.lead'
        );

        assert.equal(res.httpStatus, 202);
        assert.equal(res.reconciliationRequired, true);
        assert.equal(res.mutation.status, 'reconciliation_required');
        assert.notEqual(res.mutation.status, 'succeeded');
        assert.equal(mock.getPostCount(), 1);
      } finally {
        harness.cleanup();
      }
    });

    it('recovers orphaned dispatched and pending investigation mutations on startup and appends recovered_on_startup events', async () => {
      const mock = createEs8InvestigationStatefulMock({ deployment: 'on_prem' });
      const harness = createServiceHarness({
        transport: mock.transport,
        allowDeferredInvestigationWriteForTesting: true,
      });

      try {
        const integration = await createConnectedEs8Integration(harness.service);
        const ledger = new SplunkEsMutationLedger(harness.db);

        const cDispatched = ledger.claimExclusiveTargetOrGet({
          integrationId: integration.id,
          targetType: 'investigation',
          targetId: 'inv-e3d5c-1001',
          adapterId: 'es8_adapter',
          idempotencyKey: 'idem-orphan-disp-001',
          requestFingerprint: 'fp-orphan-1',
          operationId: 'es_mc_investigation_update_post',
          expectedState: { status: 'New' },
          requestedChanges: { status: 'In Progress' },
          actorId: 'soc.lead',
          correlationId: 'corr-orphan-1',
          reason: null,
        });
        assert.equal(cDispatched.outcome, 'claimed');
        ledger.markDispatched(cDispatched.record.id);

        const cPending = ledger.claimExclusiveTargetOrGet({
          integrationId: integration.id,
          targetType: 'investigation',
          targetId: 'inv-e3d5c-9999',
          adapterId: 'es8_adapter',
          idempotencyKey: 'idem-orphan-pend-001',
          requestFingerprint: 'fp-orphan-2',
          operationId: 'es_mc_investigation_update_post',
          expectedState: { status: 'New' },
          requestedChanges: { urgency: 'high' },
          actorId: 'soc.lead',
          correlationId: 'corr-orphan-2',
          reason: null,
        });
        assert.equal(cPending.outcome, 'claimed');

        // Simulate crash + restart recovery
        const recovered = harness.db.recoverOrphanedSplunkEsMutations();
        assert.equal(recovered.markedReconciliationRequired, 1);
        assert.equal(recovered.markedFailedPreDispatch, 1);

        const dispDetail = harness.service.getInvestigationMutationDetail(
          integration.id,
          'inv-e3d5c-1001',
          cDispatched.record.id
        );
        assert.equal(dispDetail.mutation.status, 'reconciliation_required');
        assert.ok(
          dispDetail.events.some((e) => e.eventType === 'recovered_on_startup')
        );

        const pendDetail = harness.service.getInvestigationMutationDetail(
          integration.id,
          'inv-e3d5c-9999',
          cPending.record.id
        );
        assert.equal(pendDetail.mutation.status, 'failed');
        assert.ok(
          pendDetail.events.some((e) => e.eventType === 'recovered_on_startup')
        );

        // Now complete recovery of the orphaned dispatched mutation via read-only GET reconcile
        mock.applyExternally({ status: 'In Progress' });
        const reconciled = await harness.service.reconcileInvestigationMutation(
          integration.id,
          'inv-e3d5c-1001',
          cDispatched.record.id,
          'soc.lead'
        );
        assert.equal(reconciled.httpStatus, 200);
        assert.equal(reconciled.mutation.status, 'reconciled');
        assert.equal(mock.getPostCount(), 0); // Zero write calls during startup recovery + reconcile
      } finally {
        harness.cleanup();
      }
    });
  });

  // ==========================================================================
  // 7. ES 7.x Rejection, Disabled/Untested Posture, TLS, Redirects & Redaction
  // ==========================================================================
  describe('7. ES 7.x Rejection, Real TLS Validation, Redirect Blocking & Secret/Note Redaction', () => {
    it('rejects ES 7.x, untested, and disabled integrations fail-closed', async () => {
      const { transport } = createMockTransport((req) => {
        if (req.path === '/services/server/info') {
          return { status: 200, body: es8OnPremServerInfo() };
        }
        if (req.path === '/services/apps/local/SplunkEnterpriseSecuritySuite') {
          return { status: 200, body: es7AppPayload() };
        }
        if (req.path === '/services/authentication/current-context') {
          return { status: 200, body: currentContextPayload() };
        }
        if (req.path === '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/admin/reviewstatuses') {
          return { status: 200, body: { entry: [] } };
        }
        return { status: 404, body: {} };
      });

      const harness = createServiceHarness({
        transport,
        allowDeferredInvestigationWriteForTesting: true,
      });

      try {
        // A. Untested integration -> 409
        const untested = harness.service.createIntegration(
          {
            name: 'Untested ES 8',
            enabled: true,
            deploymentType: 'on_prem',
            configuredVersionFamily: 'es_8x',
            endpointUrl: 'https://es8.example.com:8089',
            authenticationType: 'bearer_token',
            credentialToken: 'token-untested-1234567890',
          },
          'admin'
        );
        await assert.rejects(
          () =>
            harness.service.mutateInvestigation(
              untested.id,
              'inv-1',
              {
                idempotencyKey: 'idem-untested-001',
                expectedState: { status: 'New' },
                changes: { status: 'In Progress' },
              },
              'admin'
            ),
          (err: unknown) => err instanceof SplunkEsError && err.statusCode === 409
        );

        // B. Disabled integration -> 409
        harness.service.setEnabled(untested.id, false, 'admin');
        await assert.rejects(
          () =>
            harness.service.mutateInvestigation(
              untested.id,
              'inv-1',
              {
                idempotencyKey: 'idem-disabled-001',
                expectedState: { status: 'New' },
                changes: { status: 'In Progress' },
              },
              'admin'
            ),
          (err: unknown) => err instanceof SplunkEsError && err.statusCode === 409
        );

        // C. Connected ES 7.x integration -> 422
        const es7 = harness.service.createIntegration(
          {
            name: 'Connected ES 7',
            enabled: true,
            deploymentType: 'on_prem',
            configuredVersionFamily: 'es_7x',
            endpointUrl: 'https://es7.example.com:8089',
            authenticationType: 'bearer_token',
            credentialToken: 'token-es7-1234567890',
          },
          'admin'
        );
        await harness.service.testConnection(es7.id, 'admin');
        await assert.rejects(
          () =>
            harness.service.mutateInvestigation(
              es7.id,
              'inv-1',
              {
                idempotencyKey: 'idem-es7-reject-001',
                expectedState: { status: 'New' },
                changes: { status: 'In Progress' },
              },
              'admin'
            ),
          (err: unknown) => err instanceof SplunkEsError && err.statusCode === 422
        );
      } finally {
        harness.cleanup();
      }
    });

    it('blocks HTTP 302 redirects and never leaks tokens or raw note content into audit_log or mutation events', async () => {
      const secretToken = 'splunk-es8-ultra-secret-token-xyz987654321';
      const mock = createEs8InvestigationStatefulMock({
        deployment: 'on_prem',
        postMode: 'redirect_302',
      });
      const harness = createServiceHarness({
        transport: mock.transport,
        allowDeferredInvestigationWriteForTesting: true,
      });

      try {
        const integration = await createConnectedEs8Integration(harness.service, {
          token: secretToken,
        });

        await assert.rejects(
          () =>
            harness.service.mutateInvestigation(
              integration.id,
              'inv-e3d5c-1001',
              {
                idempotencyKey: 'idem-redirect-001',
                expectedState: { status: 'New' },
                changes: { status: 'In Progress' },
                reason: `Investigating Authorization: Bearer ${secretToken}`,
              },
              'soc.lead'
            ),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.statusCode === 502 &&
            err.code === 'SPLUNK_ES_REDIRECT_BLOCKED'
        );

        // Also verify appendEvent strips prohibited raw note/token keys
        const ledger = new SplunkEsMutationLedger(harness.db);
        const list = ledger.list(integration.id);
        assert.equal(list.mutations.length, 1);
        const mut = list.mutations[0];
        const evt = ledger.appendEvent({
          mutation: mut,
          eventType: 'failed',
          fromStatus: 'failed',
          toStatus: 'failed',
          actorId: 'soc.lead',
          correlationId: 'corr-redact-check',
          summary: `Failed with token Bearer ${secretToken}`,
          metadata: {
            noteContent: 'RAW_NOTE_MUST_BE_STRIPPED',
            content: 'RAW_CONTENT_MUST_BE_STRIPPED',
            token: secretToken,
            safeKey: 'ok',
          },
        });
        assert.equal(evt.metadata?.noteContent, undefined);
        assert.equal(evt.metadata?.content, undefined);
        assert.equal(evt.metadata?.token, undefined);
        assert.equal(evt.metadata?.safeKey, 'ok');
        assert.equal(evt.summary?.includes(secretToken), false);

        // Scan entire audit_events & splunk_es_mutation_events & splunk_es_mutation_requests tables for zero secret leakage
        const rawAuditDump = JSON.stringify(
          harness.db.getConnection().prepare('SELECT * FROM audit_events').all()
        );
        const rawEventsDump = JSON.stringify(
          harness.db
            .getConnection()
            .prepare('SELECT * FROM splunk_es_mutation_events')
            .all()
        );
        const rawReqDump = JSON.stringify(
          harness.db
            .getConnection()
            .prepare('SELECT * FROM splunk_es_mutation_requests')
            .all()
        );
        for (const dump of [rawAuditDump, rawEventsDump, rawReqDump]) {
          assert.equal(dump.includes(secretToken), false);
          assert.equal(dump.includes('RAW_NOTE_MUST_BE_STRIPPED'), false);
          assert.equal(dump.includes('RAW_CONTENT_MUST_BE_STRIPPED'), false);
        }
      } finally {
        harness.cleanup();
      }
    });

    it('enforces real OpenSSL TLS certificate validation (trusted custom CA succeeds; untrusted self-signed fails closed)', async () => {
      const certDir = createTempDir('sovaeye-e3d5c-tls-');
      const caKey = path.join(certDir, 'ca.key');
      const caCert = path.join(certDir, 'ca.crt');
      const srvKey = path.join(certDir, 'server.key');
      const srvCsr = path.join(certDir, 'server.csr');
      const srvCert = path.join(certDir, 'server.crt');
      const extFile = path.join(certDir, 'san.ext');

      let httpsServer: https.Server | null = null;
      let harnessTrusted: ReturnType<typeof createServiceHarness> | null = null;
      let harnessUntrusted: ReturnType<typeof createServiceHarness> | null = null;

      try {
        execFileSync('openssl', [
          'req',
          '-x509',
          '-newkey',
          'rsa:2048',
          '-nodes',
          '-keyout',
          caKey,
          '-out',
          caCert,
          '-days',
          '1',
          '-subj',
          '/CN=SoVaEye Test Root CA',
        ]);
        execFileSync('openssl', [
          'req',
          '-newkey',
          'rsa:2048',
          '-nodes',
          '-keyout',
          srvKey,
          '-out',
          srvCsr,
          '-subj',
          '/CN=es8-tls.internal.local',
        ]);
        fs.writeFileSync(
          extFile,
          'subjectAltName=DNS:es8-tls.internal.local,IP:127.0.0.1\n'
        );
        execFileSync('openssl', [
          'x509',
          '-req',
          '-in',
          srvCsr,
          '-CA',
          caCert,
          '-CAkey',
          caKey,
          '-CAcreateserial',
          '-out',
          srvCert,
          '-days',
          '1',
          '-extfile',
          extFile,
        ]);

        const remoteState: RemoteInvestigationState = {
          id: 'inv-tls-1001',
          name: 'TLS Verification Investigation',
          status: 'New',
          owner: 'unassigned',
          urgency: 'medium',
          disposition: 'disposition:6',
          sensitivity: 'Amber',
          create_time: '2026-12-12T08:00:00Z',
          update_time: '2026-12-12T09:00:00Z',
        };

        httpsServer = https.createServer(
          {
            key: fs.readFileSync(srvKey),
            cert: fs.readFileSync(srvCert),
          },
          (req, res) => {
            const urlPath = (req.url ?? '/').split('?')[0];
            const chunks: Buffer[] = [];
            req.on('data', (c) => chunks.push(c));
            req.on('end', () => {
              const send = (code: number, obj: unknown) => {
                res.writeHead(code, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(obj));
              };
              if (urlPath === '/services/server/info') {
                return send(200, es8OnPremServerInfo());
              }
              if (urlPath === '/services/apps/local/SplunkEnterpriseSecuritySuite') {
                return send(200, es8AppPayload());
              }
              if (urlPath === '/services/apps/local/missioncontrol') {
                return send(200, es8McAppPayload());
              }
              if (urlPath === '/services/authentication/current-context') {
                return send(200, currentContextPayload());
              }
              if (urlPath === '/servicesNS/nobody/missioncontrol/public/v2/findings') {
                return send(200, { items: [] });
              }
              if (urlPath === '/servicesNS/nobody/missioncontrol/public/v2/investigations') {
                return send(200, { items: [remoteState] });
              }
              if (
                urlPath ===
                `/servicesNS/nobody/missioncontrol/public/v2/investigations/${remoteState.id}`
              ) {
                if (req.method === 'POST') {
                  const body = JSON.parse(
                    Buffer.concat(chunks).toString('utf8') || '{}'
                  ) as Record<string, unknown>;
                  applyChangesToState(remoteState, body);
                  return send(200, { ...remoteState });
                }
                return send(200, { ...remoteState });
              }
              return send(404, { message: 'not found' });
            });
          }
        );

        await new Promise<void>((resolve) =>
          httpsServer!.listen(0, '127.0.0.1', () => resolve())
        );
        const port = (httpsServer.address() as AddressInfo).port;

        const trustedCaPem = fs.readFileSync(caCert, 'utf8');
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
                    `TLS handshake failed: ${err.message}`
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

        const baseTlsEnv = {
          [SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR]: 'es8-tls.internal.local',
          [SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR]: '10.42.0.0/16',
          [SPLUNK_ES_ALLOWED_PORTS_ENV_VAR]: `${port}`,
          [SPLUNK_ES_CA_CERT_PATH_ENV_VAR]: caCert,
        };
        const dnsRecords = {
          'es8-tls.internal.local': { v4: ['10.42.1.25'] },
        };

        // A. Trusted server-managed custom CA -> succeeds end-to-end over real TLS!
        harnessTrusted = createServiceHarness({
          envExtra: baseTlsEnv,
          dnsRecords,
          transport: loopbackTlsTransport,
          allowDeferredInvestigationWriteForTesting: true,
        });
        const trustedInt = harnessTrusted.service.createIntegration(
          {
            name: 'ES8 Real TLS Trusted',
            enabled: true,
            deploymentType: 'on_prem',
            configuredVersionFamily: 'es_8x',
            endpointUrl: `https://es8-tls.internal.local:${port}`,
            authenticationType: 'bearer_token',
            credentialToken: 'real-tls-trusted-token-123456',
            customCaEnabled: true,
          },
          'super.admin'
        );
        const connRes = await harnessTrusted.service.testConnection(
          trustedInt.id,
          'super.admin'
        );
        assert.equal(connRes.outcome, 'connected');

        const mutRes = await harnessTrusted.service.mutateInvestigation(
          trustedInt.id,
          remoteState.id,
          {
            idempotencyKey: 'idem-real-tls-success-001',
            expectedState: { status: 'New' },
            changes: { status: 'In Progress', owner: 'tls.analyst' },
          },
          'super.admin'
        );
        assert.equal(mutRes.httpStatus, 200);
        assert.equal(mutRes.mutation.status, 'succeeded');
        assert.equal(remoteState.status, 'In Progress');

        // B. Untrusted self-signed cert (customCaEnabled: false) -> fails closed with TLS error!
        harnessUntrusted = createServiceHarness({
          envExtra: {
            [SPLUNK_ES_ALLOWED_INTERNAL_HOSTS_ENV_VAR]: 'es8-tls.internal.local',
            [SPLUNK_ES_ALLOWED_PRIVATE_CIDRS_ENV_VAR]: '10.42.0.0/16',
            [SPLUNK_ES_ALLOWED_PORTS_ENV_VAR]: `${port}`,
          },
          dnsRecords,
          transport: loopbackTlsTransport,
          allowDeferredInvestigationWriteForTesting: true,
        });
        const untrustedInt = harnessUntrusted.service.createIntegration(
          {
            name: 'ES8 Real TLS Untrusted',
            enabled: true,
            deploymentType: 'on_prem',
            configuredVersionFamily: 'es_8x',
            endpointUrl: `https://es8-tls.internal.local:${port}`,
            authenticationType: 'bearer_token',
            credentialToken: 'real-tls-untrusted-token-123456',
            customCaEnabled: false,
          },
          'super.admin'
        );
        const failConn = await harnessUntrusted.service.testConnection(
          untrustedInt.id,
          'super.admin'
        );
        assert.equal(failConn.outcome, 'tls_failed');
      } finally {
        harnessTrusted?.cleanup();
        harnessUntrusted?.cleanup();
        if (httpsServer) {
          await new Promise<void>((resolve) => httpsServer!.close(() => resolve()));
        }
        fs.rmSync(certDir, { recursive: true, force: true });
      }
    });
  });

  // ==========================================================================
  // 8. Express RBAC Route Enforcement (Option A Independent Permissions)
  // ==========================================================================
  describe('8. Express RBAC Route Enforcement (Option A Independent Permissions)', () => {
    it('enforces 401, strict view+manage for mutation, rejects notables.manage-only, and serves ledger + events detail', async () => {
      const mock = createEs8InvestigationStatefulMock({ deployment: 'on_prem' });
      const harness = createServiceHarness({
        transport: mock.transport,
        allowDeferredInvestigationWriteForTesting: true,
      });

      try {
        const integration = await createConnectedEs8Integration(harness.service);
        const iam = new IamService({
          db: harness.db,
          auditLog: harness.auditLog,
          env: { NODE_ENV: 'test' },
        });
        const superAdmin = iam.bootstrapSuperAdmin(
          {
            username: 'root.e3d5c',
            displayName: 'Platform Owner',
            email: 'owner.e3d5c@sovaeye.local',
            password: 'BlueTeamVault#9876!Alpha',
          },
          'cli'
        );

        // Create 4 custom test roles to verify exact Option A RBAC boundaries
        const rNotablesManageOnly = iam.createRole(superAdmin.actor, {
          name: 'e3d5c_notables_manage_only',
          description: 'Has notables.manage and notables.view but NO investigations.*',
          permissions: ['splunk_es.notables.view', 'splunk_es.notables.manage'],
        });
        const rInvViewOnly = iam.createRole(superAdmin.actor, {
          name: 'e3d5c_inv_view_only',
          description: 'Has investigations.view ONLY',
          permissions: ['splunk_es.investigations.view'],
        });
        const rInvManageOnly = iam.createRole(superAdmin.actor, {
          name: 'e3d5c_inv_manage_only',
          description: 'Has investigations.manage ONLY (missing view pre-read permission)',
          permissions: ['splunk_es.investigations.manage'],
        });
        const rInvFull = iam.createRole(superAdmin.actor, {
          name: 'e3d5c_inv_triage_operator',
          description: 'Has BOTH investigations.view AND investigations.manage',
          permissions: [
            'splunk_es.investigations.view',
            'splunk_es.investigations.manage',
          ],
        });

        let pwSeq = 1;
        const mkUserToken = (username: string, roleId: string): string => {
          const password = `CipherGuard#2026!Delta${pwSeq++}Zx`;
          iam.createUser(superAdmin.actor, {
            username,
            displayName: username,
            email: `${username}@sovaeye.local`,
            password,
            roleIds: [roleId],
            mustChangePassword: false,
          });
          const login = iam.login({ username, password });
          return login.sessionToken;
        };

        const tokenNotablesOnly = mkUserToken('notables.mgr', rNotablesManageOnly.id);
        const tokenViewOnly = mkUserToken('inv.viewer', rInvViewOnly.id);
        const tokenManageOnly = mkUserToken('inv.mgronly', rInvManageOnly.id);
        const tokenFull = mkUserToken('inv.operator', rInvFull.id);

        const guards = createRbacGuards(iam, harness.auditLog);
        const app = express();
        app.use(express.json());
        app.use(
          '/api/admin/integrations/splunk-es',
          createSplunkEsAdminRouter({
            splunkEsIntegrations: harness.service,
            guards,
            enableDeferredInvestigationWriteRoutes: true,
          })
        );

        const srv = await startExpressApp(app);
        const mutUrl = `${srv.baseUrl}/api/admin/integrations/splunk-es/${integration.id}/investigations/inv-e3d5c-1001/mutations`;
        const detailUrl = `${srv.baseUrl}/api/admin/integrations/splunk-es/${integration.id}/investigations/inv-e3d5c-1001`;
        const notesUrl = `${detailUrl}/notes`;
        const validPayload = JSON.stringify({
          expectedState: { status: 'New', owner: 'unassigned' },
          changes: { status: 'In Progress', owner: 'inv.operator' },
          reason: 'Triaged via authorized route',
        });

        try {
          // 1. Unauthenticated -> 401
          const res401 = await fetch(mutUrl, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'Idempotency-Key': 'idem-rbac-401-001',
            },
            body: validPayload,
          });
          assert.equal(res401.status, 401);

          // 2. splunk_es.notables.manage MUST NOT grant investigation mutation (403)
          const resNotables403 = await fetch(mutUrl, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${tokenNotablesOnly}`,
              'Content-Type': 'application/json',
              'Idempotency-Key': 'idem-rbac-notables-001',
            },
            body: validPayload,
          });
          assert.equal(resNotables403.status, 403);

          // 3. splunk_es.investigations.view ONLY -> 403 on write, 200 on read detail + notes
          const resViewWrite403 = await fetch(mutUrl, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${tokenViewOnly}`,
              'Content-Type': 'application/json',
              'Idempotency-Key': 'idem-rbac-viewonly-001',
            },
            body: validPayload,
          });
          assert.equal(resViewWrite403.status, 403);

          const resViewDetail200 = await fetch(detailUrl, {
            headers: { Authorization: `Bearer ${tokenViewOnly}` },
          });
          assert.equal(resViewDetail200.status, 200);

          const resViewNotes200 = await fetch(notesUrl, {
            headers: { Authorization: `Bearer ${tokenViewOnly}` },
          });
          assert.equal(resViewNotes200.status, 200);

          // 4. splunk_es.investigations.manage ONLY (missing .view for pre-read) -> 403!
          const resManageOnly403 = await fetch(mutUrl, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${tokenManageOnly}`,
              'Content-Type': 'application/json',
              'Idempotency-Key': 'idem-rbac-mgronly-001',
            },
            body: validPayload,
          });
          assert.equal(resManageOnly403.status, 403);
          assert.equal(mock.getPostCount(), 0);

          // 5. Missing Idempotency-Key -> 400
          const resMissingKey400 = await fetch(mutUrl, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${tokenFull}`,
              'Content-Type': 'application/json',
            },
            body: validPayload,
          });
          assert.equal(resMissingKey400.status, 400);

          // 6. Prohibited body key (`notes`) -> 403
          const resProhibited403 = await fetch(mutUrl, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${tokenFull}`,
              'Content-Type': 'application/json',
              'Idempotency-Key': 'idem-rbac-prohib-001',
            },
            body: JSON.stringify({
              expectedState: { status: 'New' },
              changes: { status: 'In Progress' },
              notes: 'blocked',
            }),
          });
          assert.equal(resProhibited403.status, 403);

          // 7. Authorized user with BOTH view + manage -> 200 succeeded
          const resOk = await fetch(mutUrl, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${tokenFull}`,
              'Content-Type': 'application/json',
              'Idempotency-Key': 'idem-rbac-full-001',
            },
            body: validPayload,
          });
          assert.equal(resOk.status, 200);
          const okBody = (await resOk.json()) as {
            mutation: { id: string; status: string; targetType: string };
          };
          assert.equal(okBody.mutation.status, 'succeeded');
          assert.equal(okBody.mutation.targetType, 'investigation');

          // 8. Ledger list & detail + events GET endpoints work for investigations.view and reject notables.manage-only
          const resLedgerList403 = await fetch(mutUrl, {
            headers: { Authorization: `Bearer ${tokenNotablesOnly}` },
          });
          assert.equal(resLedgerList403.status, 403);

          const resLedgerList200 = await fetch(mutUrl, {
            headers: { Authorization: `Bearer ${tokenViewOnly}` },
          });
          assert.equal(resLedgerList200.status, 200);
          const listBody = (await resLedgerList200.json()) as {
            mutations: Array<{ id: string }>;
          };
          assert.equal(listBody.mutations.length, 1);

          const resLedgerDetail200 = await fetch(
            `${mutUrl}/${okBody.mutation.id}`,
            {
              headers: { Authorization: `Bearer ${tokenViewOnly}` },
            }
          );
          assert.equal(resLedgerDetail200.status, 200);
          const detailBody = (await resLedgerDetail200.json()) as {
            mutation: { id: string };
            events: Array<{ eventType: string }>;
          };
          assert.equal(detailBody.mutation.id, okBody.mutation.id);
          assert.ok(detailBody.events.length >= 4);

          // 9. Explicit POST .../reconcile route works for uncertain mutation
          mock.setPostMode('timeout_no_apply');
          const resUncertain = await fetch(mutUrl, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${tokenFull}`,
              'Content-Type': 'application/json',
              'Idempotency-Key': 'idem-rbac-reconcile-002',
            },
            body: JSON.stringify({
              expectedState: { status: 'In Progress' },
              changes: { status: 'Resolved' },
            }),
          });
          assert.equal(resUncertain.status, 202);
          const uncBody = (await resUncertain.json()) as {
            mutation: { id: string; status: string };
          };
          assert.equal(uncBody.mutation.status, 'reconciliation_required');

          mock.applyExternally({ status: 'Resolved' });
          const resReconcile200 = await fetch(
            `${mutUrl}/${uncBody.mutation.id}/reconcile`,
            {
              method: 'POST',
              headers: { Authorization: `Bearer ${tokenFull}` },
            }
          );
          assert.equal(resReconcile200.status, 200);
          const recBody = (await resReconcile200.json()) as {
            mutation: { status: string };
          };
          assert.equal(recBody.mutation.status, 'reconciled');
        } finally {
          await srv.close();
        }
      } finally {
        harness.cleanup();
      }
    });
  });
});
