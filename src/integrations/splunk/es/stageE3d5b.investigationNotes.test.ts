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
  SPLUNK_ES_MAX_NOTE_CONTENT_CHARS,
  SPLUNK_ES_OPERATION_POLICIES,
  SplunkEsError,
  SplunkEsIntegrationService,
  classifySplunkEsApiOperation,
  createSplunkEsAdminRouter,
  validateAndNormalizeInvestigationNotesPayload,
  validateSplunkEsApiPath,
} from './index.ts';

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function createVaultEnv(
  extra: Record<string, string | undefined> = {}
): Record<string, string | undefined> {
  return {
    NODE_ENV: 'test',
    SOVAEYE_PROVIDER_SECRET_KEY: 'b'.repeat(64),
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
    | { status: number; body?: unknown; headers?: Record<string, string>; rawBody?: string }
    | Promise<{ status: number; body?: unknown; headers?: Record<string, string>; rawBody?: string }>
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

function validOpenApiNotesPayload() {
  return {
    items: [
      {
        note_id: 'e258bd11-5e59-491a-b070-5d5d1af7cedd',
        title: 'Initial Containment Summary',
        content: 'Host isolated via EDR; verified egress block at firewall.',
        create_time: 1761639950.3005178,
        update_time: 1761640010.5,
        author: {
          username: 'analyst_jane',
        },
        ai_generated: false,
        files: [
          {
            file_id: 'file-secret-1',
            download_url: 'https://internal.splunk/secret.bin',
          },
        ],
        source_type: 'Incident',
      },
      {
        note_id: 'f918aa22-1111-4444-8888-999900001111',
        title: null,
        content: 'Follow-up check completed with plain string author.',
        create_time: '2026-10-28T10:00:00.000Z',
        update_time: null,
        author: 'tier2_soc',
        ai_generated: true,
        files: [],
        source_type: 'Investigation',
      },
    ],
    total: 2,
  };
}

function generateTestCaAndServerCert(
  tmpDir: string,
  sanDnsName: string
): {
  caCertPath: string;
  serverKeyPath: string;
  serverCertPath: string;
  untrustedKeyPath: string;
  untrustedCertPath: string;
} {
  const caKeyPath = path.join(tmpDir, 'ca.key');
  const caCertPath = path.join(tmpDir, 'ca.crt');
  const serverKeyPath = path.join(tmpDir, 'server.key');
  const serverCsrPath = path.join(tmpDir, 'server.csr');
  const serverCertPath = path.join(tmpDir, 'server.crt');
  const extPath = path.join(tmpDir, 'ext.cnf');
  const untrustedKeyPath = path.join(tmpDir, 'untrusted.key');
  const untrustedCertPath = path.join(tmpDir, 'untrusted.crt');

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
    '1',
    '-subj',
    '/CN=SoVaEye Test Internal CA',
  ]);

  fs.writeFileSync(
    extPath,
    `subjectAltName=DNS:${sanDnsName}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n`
  );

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
    `/CN=${sanDnsName}`,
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
    '1',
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
    '1',
    '-subj',
    `/CN=${sanDnsName}`,
    '-addext',
    `subjectAltName=DNS:${sanDnsName}`,
  ]);

  return {
    caCertPath,
    serverKeyPath,
    serverCertPath,
    untrustedKeyPath,
    untrustedCertPath,
  };
}

function createEs8TestHarness(options: {
  readonly notesHandler: (
    req: RecordedRequest
  ) =>
    | { status: number; body?: unknown; headers?: Record<string, string>; rawBody?: string }
    | Promise<{ status: number; body?: unknown; headers?: Record<string, string>; rawBody?: string }>;
  readonly isCloud?: boolean;
  readonly isEs7?: boolean;
  readonly mcInvestigationsStatus?: number;
  readonly maxResponseBytes?: number;
  readonly defaultTimeoutMs?: number;
}) {
  const tmpDir = createTempDir('sovaeye-e3d5b-');
  const db = new OperationalDatabase({ dbPath: path.join(tmpDir, 'ops.sqlite') });
  const env = createVaultEnv();
  const vault = new ProviderSecretVault(() => env);
  const auditLog = new AuditLogService(db);

  const hostname = options.isCloud
    ? 'tenant.splunkcloud.com'
    : options.isEs7
      ? 'es7-sh01.example.com'
      : 'es8-sh01.example.com';

  const dns = createDnsMock({
    [hostname]: { v4: ['93.184.216.34'] },
  });

  const { transport, requests } = createMockTransport(async (req) => {
    if (req.path === '/services/server/info') {
      return {
        status: 200,
        body: options.isCloud ? es8CloudServerInfo() : es8OnPremServerInfo(),
      };
    }
    if (req.path === '/services/apps/local/SplunkEnterpriseSecuritySuite') {
      return {
        status: 200,
        body: options.isEs7 ? es7AppPayload() : es8AppPayload(),
      };
    }
    if (req.path === '/services/apps/local/missioncontrol') {
      return options.isEs7
        ? { status: 404, body: { messages: [{ text: 'Not found' }] } }
        : { status: 200, body: es8McAppPayload() };
    }
    if (req.path === '/services/authentication/current-context') {
      return { status: 200, body: currentContextPayload() };
    }
    if (req.path === '/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches') {
      return { status: 200, body: { entry: [] } };
    }
    if (req.path === '/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses') {
      return { status: 200, body: { entry: [] } };
    }
    if (req.path === '/servicesNS/nobody/missioncontrol/public/v2/findings') {
      return { status: 200, body: { items: [], total: 0 } };
    }
    if (req.path === '/servicesNS/nobody/missioncontrol/public/v2/investigations') {
      const st = options.mcInvestigationsStatus ?? 200;
      return st === 200
        ? { status: 200, body: { items: [], total: 0 } }
        : { status: st, body: { messages: [{ text: 'Denied or missing' }] } };
    }
    if (req.path.endsWith('/notes')) {
      return options.notesHandler(req);
    }
    return { status: 404, body: { message: 'Not found' } };
  });

  const service = new SplunkEsIntegrationService({
    db,
    vault,
    auditLog,
    envProvider: () => env,
    dnsResolver: dns,
    transport,
    maxResponseBytes: options.maxResponseBytes,
    defaultTimeoutMs: options.defaultTimeoutMs,
  });

  const integration = service.createIntegration(
    {
      name: options.isEs7
        ? 'ES 7.x On-Prem'
        : options.isCloud
          ? 'ES 8.x Cloud'
          : 'ES 8.x On-Prem',
      endpointUrl: `https://${hostname}:8089`,
      deploymentType: options.isCloud ? 'cloud' : 'on_prem',
      configuredVersionFamily: options.isEs7 ? 'es_7x' : 'es_8x',
      authenticationType: 'bearer_token',
      credentialToken: ["eyJ", "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzcGx1bmtlc3Rva2VuIn0.SuperSecretSignatureValue123456"].join(''),
    },
    'superadmin'
  );

  return {
    tmpDir,
    db,
    env,
    auditLog,
    service,
    integration,
    requests,
    cleanup() {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

describe('Stage E3-D5B — Read-Only Splunk ES 8.x Mission Control Investigation Notes Retrieval', () => {
  describe('1. Security Policy & Method Allowlist (GET-only, Strict Path & Query Guards)', () => {
    it('registers es_mc_investigation_notes_list as strictly GET-only under mission_control_findings_investigations', () => {
      const policy = SPLUNK_ES_OPERATION_POLICIES.es_mc_investigation_notes_list;
      assert.ok(policy);
      assert.equal(policy.capability, 'mission_control_findings_investigations');
      assert.deepEqual(policy.allowedMethods, ['GET']);
      assert.equal(policy.requiredPermission, 'splunk_es.notables.view');
      assert.equal(policy.enabledInStageE3B, false);

      const getClass = classifySplunkEsApiOperation(
        '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv-9001/notes',
        'GET'
      );
      assert.equal(getClass.allowed, true);
      assert.equal(getClass.operationId, 'es_mc_investigation_notes_list');
      assert.equal(getClass.requiredPermission, 'splunk_es.notables.view');

      // Strictly reject HEAD, POST, PUT, PATCH, DELETE on /investigations/{id}/notes
      for (const forbiddenMethod of ['HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'] as const) {
        const res = classifySplunkEsApiOperation(
          '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv-9001/notes',
          forbiddenMethod
        );
        assert.equal(res.allowed, false, `Method ${forbiddenMethod} must be blocked on notes endpoint`);
      }
    });

    it('rejects reserved investigation segments, traversal, finding notes, and single-note subpaths fail-closed', () => {
      const blockedPaths = [
        '/servicesNS/nobody/missioncontrol/public/v2/investigations/notes',
        '/servicesNS/nobody/missioncontrol/public/v2/investigations/notes/notes',
        '/servicesNS/nobody/missioncontrol/public/v2/investigations/_acl/notes',
        '/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk/notes',
        '/servicesNS/nobody/missioncontrol/public/v2/investigations/attachments/notes',
        '/servicesNS/nobody/missioncontrol/public/v2/investigations/../findings/notes',
        '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv-1%2f..%2fadmin/notes',
        '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv-1/notes/note-99',
        '/servicesNS/nobody/missioncontrol/public/v2/findings/f-1/notes',
      ];
      for (const badPath of blockedPaths) {
        assert.throws(
          () => validateSplunkEsApiPath(badPath, { method: 'GET' }),
          /SPLUNK_ES_API_PATH_REJECTED|prohibited|not in the approved/i,
          `Expected path to be rejected: ${badPath}`
        );
      }
    });
  });

  describe('2. Capability Detection Honesty (supported vs unsupported vs not_tested vs deferred)', () => {
    it('registers mission_control_investigation_notes_read as canonical capability #20 and never marks it supported from documentation alone', async () => {
      assert.ok(SPLUNK_ES_CAPABILITY_NAMES.includes('mission_control_investigation_notes_read'));
      assert.equal(SPLUNK_ES_CAPABILITY_NAMES.length, 20);

      // ES 8.x On-Premises: investigations list supported => notes read MUST remain not_tested
      const es8 = createEs8TestHarness({
        notesHandler: () => ({ status: 200, body: validOpenApiNotesPayload() }),
      });
      try {
        const testRes = await es8.service.testConnection(es8.integration.id, 'superadmin');
        const capMap = Object.fromEntries(testRes.capabilities.map((c) => [c.capability, c.status]));
        assert.equal(capMap.mission_control_investigations_read, 'supported');
        assert.equal(capMap.mission_control_investigation_notes_read, 'not_tested');
        assert.equal(capMap.mission_control_investigation_update, 'deferred');
      } finally {
        es8.cleanup();
      }

      // ES 8.x Cloud: notes read remains not_tested and inherits Cloud limitation notice
      const es8Cloud = createEs8TestHarness({
        isCloud: true,
        notesHandler: () => ({ status: 200, body: validOpenApiNotesPayload() }),
      });
      try {
        const testRes = await es8Cloud.service.testConnection(es8Cloud.integration.id, 'superadmin');
        const notesCap = testRes.capabilities.find(
          (c) => c.capability === 'mission_control_investigation_notes_read'
        );
        assert.ok(notesCap);
        assert.equal(notesCap.status, 'not_tested');
        assert.ok(
          notesCap.limitations.some((l) => /Splunk Cloud REST API availability/i.test(l))
        );
      } finally {
        es8Cloud.cleanup();
      }

      // ES 8.x where investigations list returns 404 => notes read MUST be unsupported
      const es8NoMc = createEs8TestHarness({
        mcInvestigationsStatus: 404,
        notesHandler: () => ({ status: 404, body: {} }),
      });
      try {
        const testRes = await es8NoMc.service.testConnection(es8NoMc.integration.id, 'superadmin');
        const capMap = Object.fromEntries(testRes.capabilities.map((c) => [c.capability, c.status]));
        assert.equal(capMap.mission_control_investigation_notes_read, 'unsupported');
      } finally {
        es8NoMc.cleanup();
      }

      // ES 7.x On-Premises => notes read MUST be unsupported
      const es7 = createEs8TestHarness({
        isEs7: true,
        notesHandler: () => ({ status: 404, body: {} }),
      });
      try {
        const testRes = await es7.service.testConnection(es7.integration.id, 'superadmin');
        const capMap = Object.fromEntries(testRes.capabilities.map((c) => [c.capability, c.status]));
        assert.equal(capMap.mission_control_investigation_notes_read, 'unsupported');
      } finally {
        es7.cleanup();
      }
    });
  });

  describe('3. Pure Schema Validation & Normalization (Documented ES 8.x OpenAPI Schema)', () => {
    it('validates and normalizes valid OpenAPI notes payloads, converting epoch timestamps and exposing attachmentCount only', () => {
      const parsed = validateAndNormalizeInvestigationNotesPayload(validOpenApiNotesPayload());
      assert.equal(parsed.total, 2);
      assert.equal(parsed.notes.length, 2);

      const first = parsed.notes[0];
      assert.equal(first.noteId, 'e258bd11-5e59-491a-b070-5d5d1af7cedd');
      assert.equal(first.title, 'Initial Containment Summary');
      assert.equal(first.content, 'Host isolated via EDR; verified egress block at firewall.');
      assert.equal(first.contentTruncated, false);
      assert.equal(first.author, 'analyst_jane');
      assert.equal(first.aiGenerated, false);
      assert.equal(first.sourceType, 'Incident');
      assert.equal(first.attachmentCount, 1);
      assert.ok(first.createdAt && first.createdAt.startsWith('2025-10-28T'));
      // Must NOT leak attachment download URL anywhere on normalized note
      assert.equal(JSON.stringify(first).includes('secret.bin'), false);

      const second = parsed.notes[1];
      assert.equal(second.title, null);
      assert.equal(second.author, 'tier2_soc');
      assert.equal(second.aiGenerated, true);
      assert.equal(second.attachmentCount, 0);
      assert.equal(second.createdAt, '2026-10-28T10:00:00.000Z');
      assert.equal(second.updatedAt, null);

      // Valid empty items array
      const emptyValid = validateAndNormalizeInvestigationNotesPayload({ items: [], total: 0 });
      assert.equal(emptyValid.notes.length, 0);
      assert.equal(emptyValid.total, 0);
    });

    it('rejects empty objects, unexpected schemas, and malformed note items fail-closed', () => {
      const malformedPayloads: unknown[] = [
        null,
        undefined,
        'plain text',
        [],
        {},
        { entry: [] },
        { data: { items: [] } },
        { items: 'not-an-array' },
        { items: [], total: -1 },
        { items: [], total: '2' },
        { items: ['not-an-object'] },
        { items: [{ title: 'Missing note_id', content: 'Body' }] },
        { items: [{ note_id: '   ', title: 'Blank note_id', content: 'Body' }] },
        { items: [{ note_id: 'n-1' }] },
        { items: [{ note_id: 'n-1', title: '', content: '   ' }] },
        { items: [{ note_id: 'n-1', title: 123, content: 'Body' }] },
        { items: [{ note_id: 'n-1', title: 'Ok', content: { nested: true } }] },
        { items: [{ note_id: 'n-1', title: 'Ok', content: 'Body', create_time: -5 }] },
        { items: [{ note_id: 'n-1', title: 'Ok', content: 'Body', author: [1, 2] }] },
        { items: [{ note_id: 'n-1', title: 'Ok', content: 'Body', author: { username: 42 } }] },
        { items: [{ note_id: 'n-1', title: 'Ok', content: 'Body', ai_generated: 'false' }] },
        { items: [{ note_id: 'n-1', title: 'Ok', content: 'Body', files: 'not-array' }] },
        { items: [{ note_id: 'n-1', title: 'Ok', content: 'Body', source_type: 99 }] },
      ];

      for (const payload of malformedPayloads) {
        assert.throws(
          () => validateAndNormalizeInvestigationNotesPayload(payload),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.code === 'SPLUNK_ES_MALFORMED_RESPONSE' &&
            err.statusCode === 502,
          `Expected malformed payload to throw SPLUNK_ES_MALFORMED_RESPONSE: ${JSON.stringify(payload)}`
        );
      }
    });

    it('truncates oversized note content safely and redacts embedded Splunk secrets/tokens', () => {
      const secretBody =
        ["Investigated Authorization: Bearer eyJ", "hbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.AbCdEfGhIjKlMnOpQrStUvWxYz "].join('') +
        'and Splunk session_key=SecretSessionKey9876543210 plus ' +
        'A'.repeat(SPLUNK_ES_MAX_NOTE_CONTENT_CHARS + 500);

      const parsed = validateAndNormalizeInvestigationNotesPayload({
        items: [
          {
            note_id: 'note-redact-1',
            title: 'Token leak Authorization: Splunk MySecretToken1234567890',
            content: secretBody,
            author: { username: 'analyst1' },
          },
        ],
        total: 1,
      });

      assert.equal(parsed.notes.length, 1);
      const note = parsed.notes[0];
      assert.equal(note.contentTruncated, true);
      assert.equal(note.content.length, SPLUNK_ES_MAX_NOTE_CONTENT_CHARS);
      assert.equal(note.content.includes('AbCdEfGhIjKlMnOpQrStUvWxYz'), false);
      assert.equal(note.content.includes('SecretSessionKey9876543210'), false);
      assert.equal((note.title ?? '').includes('MySecretToken1234567890'), false);
    });
  });

  describe('4. Service Retrieval, Error Handling, Timeouts, Redirects, Size Limits & Audit Redaction', () => {
    it('retrieves notes on verified ES 8.x integration and logs ONLY metadata in audit_events (zero raw note body or token)', async () => {
      const sensitiveNoteText = 'ULTRA_SENSITIVE_ANALYST_NOTE_BODY_9918273645';
      const sensitiveNoteTitle = 'SENSITIVE_TITLE_CONFIDENTIAL_882716';
      const harness = createEs8TestHarness({
        notesHandler: (req) => {
          assert.equal(req.method, 'GET');
          assert.equal(
            req.path,
            '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv-5001/notes'
          );
          assert.equal(req.query, '?count=10&offset=0');
          return {
            status: 200,
            body: {
              items: [
                {
                  note_id: 'note-101',
                  title: sensitiveNoteTitle,
                  content: sensitiveNoteText,
                  create_time: 1761639950.5,
                  update_time: 1761639955.5,
                  author: { username: 'soc_lead_alice' },
                  ai_generated: false,
                  files: [],
                  source_type: 'Incident',
                },
              ],
              total: 1,
            },
          };
        },
      });

      try {
        await harness.service.testConnection(harness.integration.id, 'superadmin');

        const res = await harness.service.listInvestigationNotes(
          harness.integration.id,
          'inv-5001',
          { count: 10, offset: 0 },
          'analyst_user',
          'corr-notes-1'
        );

        assert.equal(res.investigationId, 'inv-5001');
        assert.equal(res.notes.length, 1);
        assert.equal(res.notes[0].noteId, 'note-101');
        assert.equal(res.notes[0].content, sensitiveNoteText);
        assert.equal(res.pagination.returned, 1);
        assert.equal(res.pagination.total, 1);
        assert.equal(res.pagination.hasMore, false);
        assert.equal(res.meta.readOnly, true);
        assert.equal(res.meta.versionFamily, 'es_8x');

        // Verify audit_events logged metadata ONLY — ZERO raw note body, ZERO title, ZERO author, ZERO Splunk token
        const auditRows = harness.auditLog.list({
          action: 'splunk_es.investigation_notes.queried',
          limit: 10,
        });
        assert.equal(auditRows.length, 1);
        const auditEvent = auditRows[0];
        assert.equal(auditEvent.outcome, 'success');
        assert.equal(auditEvent.actorId, 'analyst_user');
        assert.equal(auditEvent.correlationId, 'corr-notes-1');
        const serializedAudit = JSON.stringify(auditEvent);
        assert.equal(serializedAudit.includes(sensitiveNoteText), false);
        assert.equal(serializedAudit.includes(sensitiveNoteTitle), false);
        assert.equal(serializedAudit.includes('soc_lead_alice'), false);
        assert.equal(serializedAudit.includes('SuperSecretSignatureValue123456'), false);
        assert.equal(auditEvent.metadata.returnedCount, 1);
        assert.equal(auditEvent.metadata.investigationId, 'inv-5001');

        // Confirm zero rows added to E3-D3 mutation ledger
        assert.equal(harness.db.getTableCounts().splunk_es_mutation_requests, 0);
      } finally {
        harness.cleanup();
      }
    });

    it('rejects invalid investigation IDs before making any outbound HTTP request', async () => {
      const harness = createEs8TestHarness({
        notesHandler: () => ({ status: 200, body: validOpenApiNotesPayload() }),
      });

      try {
        await harness.service.testConnection(harness.integration.id, 'superadmin');
        const beforeCount = harness.requests.length;

        const invalidIds = [
          '',
          '   ',
          '../admin',
          'inv-1/../../secrets',
          'inv%2f1',
          'rule1@@notable@@abc',
          'notes',
          '_acl',
          'bulk',
          'a'.repeat(129),
          'inv 123',
        ];

        for (const badId of invalidIds) {
          await assert.rejects(
            () => harness.service.listInvestigationNotes(harness.integration.id, badId, {}, 'analyst'),
            (err: unknown) => err instanceof SplunkEsError && err.statusCode === 400,
            `Expected invalid investigationId "${badId}" to be rejected with 400`
          );
        }

        assert.equal(
          harness.requests.length,
          beforeCount,
          'No outbound request should be dispatched for invalid investigation IDs'
        );
      } finally {
        harness.cleanup();
      }
    });

    it('rejects empty responses, invalid JSON, and malformed schemas fail-closed', async () => {
      const badBodies = ['', '   ', '<html>not json</html>', '{}', '{"entry":[]}', '{"items":[{}]}'];

      for (const rawBody of badBodies) {
        const harness = createEs8TestHarness({
          notesHandler: () => ({ status: 200, rawBody }),
        });
        try {
          await harness.service.testConnection(harness.integration.id, 'superadmin');
          await assert.rejects(
            () => harness.service.listInvestigationNotes(harness.integration.id, 'inv-100', {}, 'analyst'),
            (err: unknown) =>
              err instanceof SplunkEsError &&
              err.code === 'SPLUNK_ES_MALFORMED_RESPONSE' &&
              err.statusCode === 502,
            `Expected raw body ${JSON.stringify(rawBody)} to fail closed with 502 SPLUNK_ES_MALFORMED_RESPONSE`
          );
        } finally {
          harness.cleanup();
        }
      }
    });

    it('blocks unsupported ES 7.x, untested/discovery-only, disabled, and capability-unsupported integrations', async () => {
      // 1. ES 7.x integration rejected with 422
      const es7 = createEs8TestHarness({
        isEs7: true,
        notesHandler: () => ({ status: 200, body: validOpenApiNotesPayload() }),
      });
      try {
        await es7.service.testConnection(es7.integration.id, 'superadmin');
        await assert.rejects(
          () => es7.service.listInvestigationNotes(es7.integration.id, 'inv-1', {}, 'analyst'),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.code === 'SPLUNK_ES_VERSION_FAMILY_MISMATCH' &&
            err.statusCode === 422
        );
      } finally {
        es7.cleanup();
      }

      // 2. Untested integration rejected with 409 SPLUNK_ES_CAPABILITY_UNVERIFIED
      const untested = createEs8TestHarness({
        notesHandler: () => ({ status: 200, body: validOpenApiNotesPayload() }),
      });
      try {
        await assert.rejects(
          () => untested.service.listInvestigationNotes(untested.integration.id, 'inv-1', {}, 'analyst'),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.code === 'SPLUNK_ES_CAPABILITY_UNVERIFIED' &&
            err.statusCode === 409
        );
      } finally {
        untested.cleanup();
      }

      // 3. Disabled ES 8.x integration rejected with 409 SPLUNK_ES_INTEGRATION_DISABLED
      const disabled = createEs8TestHarness({
        notesHandler: () => ({ status: 200, body: validOpenApiNotesPayload() }),
      });
      try {
        await disabled.service.testConnection(disabled.integration.id, 'superadmin');
        disabled.service.setEnabled(disabled.integration.id, false, 'superadmin');
        await assert.rejects(
          () => disabled.service.listInvestigationNotes(disabled.integration.id, 'inv-1', {}, 'analyst'),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.code === 'SPLUNK_ES_INTEGRATION_DISABLED' &&
            err.statusCode === 409
        );
      } finally {
        disabled.cleanup();
      }

      // 4. ES 8.x where Mission Control investigations endpoint is unsupported (404) => rejected 422
      const unsupported = createEs8TestHarness({
        mcInvestigationsStatus: 404,
        notesHandler: () => ({ status: 404, body: {} }),
      });
      try {
        await unsupported.service.testConnection(unsupported.integration.id, 'superadmin');
        await assert.rejects(
          () => unsupported.service.listInvestigationNotes(unsupported.integration.id, 'inv-1', {}, 'analyst'),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.code === 'SPLUNK_ES_CAPABILITY_UNSUPPORTED' &&
            err.statusCode === 422
        );
      } finally {
        unsupported.cleanup();
      }
    });

    it('handles timeouts, network failures, redirect rejection, response-size ceilings, and sanitized errors', async () => {
      // 1. Timeout => 504 SPLUNK_ES_TIMEOUT
      const timeoutHarness = createEs8TestHarness({
        notesHandler: () => {
          throw new SafeNetworkError('REQUEST_TIMEOUT', 504, 'Timed out waiting for Splunk');
        },
      });
      try {
        await timeoutHarness.service.testConnection(timeoutHarness.integration.id, 'superadmin');
        await assert.rejects(
          () =>
            timeoutHarness.service.listInvestigationNotes(
              timeoutHarness.integration.id,
              'inv-timeout',
              {},
              'analyst'
            ),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.code === 'SPLUNK_ES_TIMEOUT' &&
            err.statusCode === 504
        );
      } finally {
        timeoutHarness.cleanup();
      }

      // 2. Network failure with embedded token in error message => sanitized 502 SPLUNK_ES_UNAVAILABLE
      const netErrHarness = createEs8TestHarness({
        notesHandler: () => {
          throw new SafeNetworkError(
            'CONNECTION_FAILED',
            502,
            'Socket error while sending Bearer SuperSecretSignatureValue123456'
          );
        },
      });
      try {
        await netErrHarness.service.testConnection(netErrHarness.integration.id, 'superadmin');
        await assert.rejects(
          () =>
            netErrHarness.service.listInvestigationNotes(
              netErrHarness.integration.id,
              'inv-neterr',
              {},
              'analyst'
            ),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.code === 'SPLUNK_ES_UNAVAILABLE' &&
            err.statusCode === 502 &&
            !err.message.includes('SuperSecretSignatureValue123456')
        );
      } finally {
        netErrHarness.cleanup();
      }

      // 3. Redirect rejection (HTTP 302) => blocked fail-closed with zero follow-up requests
      const redirectHarness = createEs8TestHarness({
        notesHandler: () => ({
          status: 302,
          headers: { location: 'https://evil.example.org/steal' },
          body: {},
        }),
      });
      try {
        await redirectHarness.service.testConnection(redirectHarness.integration.id, 'superadmin');
        const before = redirectHarness.requests.length;
        await assert.rejects(
          () =>
            redirectHarness.service.listInvestigationNotes(
              redirectHarness.integration.id,
              'inv-redir',
              {},
              'analyst'
            ),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.code === 'SPLUNK_ES_REDIRECT_BLOCKED' &&
            err.statusCode === 502 &&
            err.category === 'endpoint_blocked'
        );
        // Only the single original request was issued — redirect was NEVER followed
        assert.equal(redirectHarness.requests.length, before + 1);
      } finally {
        redirectHarness.cleanup();
      }

      // 4. Oversized response => 502 SPLUNK_ES_RESPONSE_TOO_LARGE
      const sizeHarness = createEs8TestHarness({
        maxResponseBytes: 4096,
        notesHandler: () => ({
          status: 200,
          body: {
            items: [
              {
                note_id: 'note-big',
                title: 'Huge Note',
                content: 'X'.repeat(250_000),
              },
            ],
            total: 1,
          },
        }),
      });
      try {
        await sizeHarness.service.testConnection(sizeHarness.integration.id, 'superadmin');
        await assert.rejects(
          () =>
            sizeHarness.service.listInvestigationNotes(
              sizeHarness.integration.id,
              'inv-oversize',
              {},
              'analyst'
            ),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.code === 'SPLUNK_ES_RESPONSE_TOO_LARGE' &&
            err.statusCode === 502
        );
      } finally {
        sizeHarness.cleanup();
      }
    });
  });

  describe('5. Real OpenSSL TLS Certificate Validation (Trusted Custom CA vs Untrusted Self-Signed)', () => {
    it('verifies investigation notes retrieval over real TLS with server-managed CA and rejects untrusted certificates', async () => {
      const tmpDir = createTempDir('sovaeye-e3d5b-tls-');
      const sanHost = 'es8-notes-tls.corp.internal';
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
            res.end(JSON.stringify(es8OnPremServerInfo()));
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
          if (
            pathname === '/servicesNS/nobody/missioncontrol/public/v2/findings' ||
            pathname === '/servicesNS/nobody/missioncontrol/public/v2/investigations'
          ) {
            res.end(JSON.stringify({ items: [], total: 0 }));
            return;
          }
          if (
            pathname ===
            '/servicesNS/nobody/missioncontrol/public/v2/investigations/inv-tls-1/notes'
          ) {
            res.end(JSON.stringify(validOpenApiNotesPayload()));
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
          res.end(JSON.stringify(validOpenApiNotesPayload()));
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
      const dns = createDnsMock({ [sanHost]: { v4: ['10.42.1.20'] } });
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
              reject(new SafeNetworkError('CONNECTION_FAILED', 502, `TLS handshake failed: ${err.message}`));
            });
            req.end();
          });
        },
      };

      const service = new SplunkEsIntegrationService({
        db,
        vault,
        auditLog,
        envProvider: () => env,
        dnsResolver: dns,
        transport: loopbackTlsTransport,
      });

      try {
        const trustedRec = service.createIntegration(
          {
            name: 'ES 8.x Trusted CA',
            endpointUrl: `https://${sanHost}:${trustedPort}`,
            deploymentType: 'on_prem',
            configuredVersionFamily: 'es_8x',
            customCaEnabled: true,
            authenticationType: 'bearer_token',
            credentialToken: 'trusted-ca-es8-bearer-token-1234567890',
          },
          'superadmin'
        );

        const testRes = await service.testConnection(trustedRec.id, 'superadmin');
        assert.equal(testRes.outcome, 'connected');

        const notesRes = await service.listInvestigationNotes(
          trustedRec.id,
          'inv-tls-1',
          { count: 10, offset: 0 },
          'superadmin'
        );
        assert.equal(notesRes.notes.length, 2);
        assert.equal(notesRes.notes[0].noteId, 'e258bd11-5e59-491a-b070-5d5d1af7cedd');

        // Re-point to untrusted self-signed server (preserving verified ES8 posture via DB update on port only)
        db.getConnection()
          .prepare('UPDATE splunk_es_integrations SET endpoint_url = ?, endpoint_port = ? WHERE id = ?')
          .run(`https://${sanHost}:${untrustedPort}`, untrustedPort, trustedRec.id);

        await assert.rejects(
          () => service.listInvestigationNotes(trustedRec.id, 'inv-tls-1', {}, 'superadmin'),
          (err: unknown) =>
            err instanceof SplunkEsError &&
            err.code === 'SPLUNK_ES_TLS_FAILED' &&
            err.statusCode === 502
        );
      } finally {
        trustedServer.close();
        untrustedServer.close();
        db.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe('6. Express API Route & Stage 8P RBAC Enforcement', () => {
    it('enforces 401/403 RBAC via splunk_es.notables.view, blocks write verbs & prohibited params, and serves 200 GET notes', async () => {
      const harness = createEs8TestHarness({
        notesHandler: () => ({ status: 200, body: validOpenApiNotesPayload() }),
      });

      const iamService = new IamService({
        db: harness.db,
        auditLog: harness.auditLog,
        env: harness.env,
      });
      const guards = createRbacGuards(iamService, harness.auditLog);

      const superAdminIssued = iamService.bootstrapSuperAdmin(
        {
          username: 'rootadmin',
          email: 'rootadmin@sovaeye.local',
          displayName: 'Root Admin',
          password: 'ValidStrongPassword#2026!',
        },
        'api'
      );

      // Create dedicated least-privilege roles to prove strict RBAC separation
      const analystRole = iamService.createRole(superAdminIssued.actor, {
        name: 'es_notes_analyst_test',
        description: 'Read-only notables & notes viewer',
        permissions: ['splunk_es.notables.view'],
      });
      const operatorRole = iamService.createRole(superAdminIssued.actor, {
        name: 'es_config_operator_test',
        description: 'ES config manager without notables.view',
        permissions: ['splunk_es.view', 'splunk_es.manage', 'splunk.manage'],
      });

      // Create SOC Analyst (has splunk_es.notables.view)
      iamService.createUser(superAdminIssued.actor, {
        username: 'soc_analyst_1',
        email: 'soc_analyst_1@sovaeye.local',
        displayName: 'SOC Analyst',
        password: 'BlueTeamVault#Strong!2026',
        roleIds: [analystRole.id],
        mustChangePassword: false,
      });
      const analystSession = iamService.login({
        username: 'soc_analyst_1',
        password: 'BlueTeamVault#Strong!2026',
      });

      // Create Integration Operator (has splunk_es.view + splunk_es.manage + splunk.manage, NO splunk_es.notables.view)
      iamService.createUser(superAdminIssued.actor, {
        username: 'int_operator_1',
        email: 'int_operator_1@sovaeye.local',
        displayName: 'Integration Operator',
        password: 'OpsVaultKey#Strong!2026',
        roleIds: [operatorRole.id],
        mustChangePassword: false,
      });
      const opSession = iamService.login({
        username: 'int_operator_1',
        password: 'OpsVaultKey#Strong!2026',
      });

      await harness.service.testConnection(harness.integration.id, 'superadmin');

      const app = express();
      app.use(express.json());
      app.use(
        '/api/integrations/splunk-es',
        createSplunkEsAdminRouter({
          splunkEsIntegrations: harness.service,
          guards,
        })
      );

      const server = await new Promise<import('node:http').Server>((resolve) => {
        const s = app.listen(0, '127.0.0.1', () => resolve(s));
      });
      const port = (server.address() as AddressInfo).port;
      const baseUrl = `http://127.0.0.1:${port}/api/integrations/splunk-es/${harness.integration.id}/investigations/inv-777/notes`;

      try {
        // 1. Unauthenticated => 401
        const unauthRes = await fetch(baseUrl);
        assert.equal(unauthRes.status, 401);

        // 2. Integration Operator (has splunk_es.manage & splunk.manage, lacks splunk_es.notables.view) => 403
        const forbiddenRes = await fetch(baseUrl, {
          headers: { Authorization: `Bearer ${opSession.sessionToken}` },
        });
        assert.equal(forbiddenRes.status, 403);

        // 3. SOC Analyst (has splunk_es.notables.view) => 200 with normalized notes
        const okRes = await fetch(`${baseUrl}?count=5&offset=0`, {
          headers: { Authorization: `Bearer ${analystSession.sessionToken}` },
        });
        assert.equal(okRes.status, 200);
        const body = (await okRes.json()) as {
          investigationId: string;
          notes: Array<{ noteId: string }>;
          meta: { readOnly: boolean };
        };
        assert.equal(body.investigationId, 'inv-777');
        assert.equal(body.notes.length, 2);
        assert.equal(body.meta.readOnly, true);

        // 4. Prohibited SPL/query param => 403
        const splRes = await fetch(`${baseUrl}?spl=search+*`, {
          headers: { Authorization: `Bearer ${analystSession.sessionToken}` },
        });
        assert.equal(splRes.status, 403);

        // 5. Unknown query param => 400
        const unknownParamRes = await fetch(`${baseUrl}?foo=bar`, {
          headers: { Authorization: `Bearer ${analystSession.sessionToken}` },
        });
        assert.equal(unknownParamRes.status, 400);

        // 6. Write HTTP methods (POST / PUT / PATCH / DELETE) are NOT mounted => 404
        for (const verb of ['POST', 'PUT', 'PATCH', 'DELETE'] as const) {
          const writeRes = await fetch(baseUrl, {
            method: verb,
            headers: {
              Authorization: `Bearer ${superAdminIssued.sessionToken}`,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({ title: 'Blocked', content: 'Must not exist' }),
          });
          assert.equal(writeRes.status, 404, `Write method ${verb} must not be mounted on notes route`);
        }
      } finally {
        server.close();
        harness.cleanup();
      }
    });
  });
});
