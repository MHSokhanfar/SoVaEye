import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import type {
  InfrastructureConnectionProfile,
  InfrastructureExecutionResult,
} from '../../infrastructure/types.ts';
import type {
  DnsResolverAdapter,
  PinnedTransportAdapter,
  PinnedTransportRequestOptions,
  PinnedTransportResponse,
} from '../../network/safeHttpClient.ts';
import {
  buildFindingEventData,
  buildInfrastructureAssessmentCompletedData,
  deriveStableFindingRuleId,
  extractSafeFindingDescription,
  extractVerifiedFindingMetadata,
  FINDING_EVIDENCE_MAX_BYTES,
  sanitizeBoundedFindingEvidence,
} from '../../ops/eventProducerHelpers.ts';
import { createOperationalRuntime } from '../../ops/index.ts';
import { normalizeFinding } from '../../scanners/normalizer.ts';
import type { ScannerFindingDraft } from '../../scanners/types.ts';
import {
  buildFindingSlackMessage,
  buildInfrastructureAssessmentSlackMessage,
} from '../slack/slackMessageFormatter.ts';
import {
  SPLUNK_ALLOWED_HOSTS_ENV_VAR,
  minimizeEventPayloadForSplunk,
  normalizeSoVaEyeEventForSplunk,
} from './index.ts';

const TEST_VAULT_KEY_HEX = crypto.randomBytes(32).toString('hex');
const TEST_HEC_TOKEN_A = '11111111-2222-3333-4444-555555555555';
const TEST_HEC_TOKEN_B = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
const TEST_SLACK_WEBHOOK_URL =
  ["https://hooks.slack.", "com/services/T01234567/B89ABCDEF/SecretSlackWebhookToken11223344"].join('');

function makeRuntimeEnv(
  overrides: Record<string, string | undefined> = {}
): Record<string, string | undefined> {
  return {
    NODE_ENV: 'test',
    SOVAEYE_DB_PATH: ':memory:',
    SOVAEYE_PROVIDER_SECRET_KEY: TEST_VAULT_KEY_HEX,
    [SPLUNK_ALLOWED_HOSTS_ENV_VAR]:
      'splunk-a.example.com,splunk-b.example.com',
    SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
    SOVAEYE_DELIVERY_ALLOWED_HOSTS: 'hooks.example.com',
    SOVAEYE_DELIVERY_MAX_ATTEMPTS: '2',
    SOVAEYE_DELIVERY_BASE_BACKOFF_MS: '50',
    SOVAEYE_DELIVERY_MAX_BACKOFF_MS: '100',
    SOVAEYE_DELIVERY_REQUEST_TIMEOUT_MS: '2000',
    ...overrides,
  };
}

function makeMockDns(): DnsResolverAdapter {
  const table: Record<string, string[]> = {
    'splunk-a.example.com': ['93.184.216.34'],
    'splunk-b.example.com': ['93.184.216.35'],
    'hooks.slack.com': ['54.192.10.25'],
  };
  return {
    async resolve4(hostname: string): Promise<string[]> {
      return table[hostname.toLowerCase()] ?? [];
    },
    async resolve6(): Promise<string[]> {
      return [];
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

function makeHecOk(opts: PinnedTransportRequestOptions): PinnedTransportResponse {
  return {
    statusCode: 200,
    headers: { 'content-type': 'application/json' },
    setCookieHeaders: [],
    body: JSON.stringify({ text: 'Success', code: 0 }),
    truncated: false,
    connectedAddress: opts.pinnedAddress.address,
  };
}

async function drainDeliveryQueue(
  runtime: ReturnType<typeof createOperationalRuntime>,
  maxRounds = 60
): Promise<number> {
  let total = 0;
  for (let i = 0; i < maxRounds; i++) {
    const processed = await runtime.deliveryEngine.processBatchOnce();
    total += processed;
    if (processed === 0) break;
  }
  return total;
}

describe('Stage 8O-C Phase E2-1A — Producer Accuracy & Data Integrity Remediation', () => {
  it('1. Finding description normalization: summary-only, description-only, both populated, both absent, whitespace-only, and sensitive text redaction', () => {
    // summary only (real NormalizedAssessmentFinding path)
    assert.equal(
      extractSafeFindingDescription({ summary: 'Missing HSTS header on HTTPS response.' }),
      'Missing HSTS header on HTTPS response.'
    );

    // description only (legacy fallback)
    assert.equal(
      extractSafeFindingDescription({ description: 'Legacy finding description.' }),
      'Legacy finding description.'
    );

    // both populated -> prefers non-empty summary
    assert.equal(
      extractSafeFindingDescription({
        summary: 'Canonical normalized summary.',
        description: 'Secondary legacy description.',
      }),
      'Canonical normalized summary.'
    );

    // both absent -> omitted (undefined, never fabricated)
    assert.equal(extractSafeFindingDescription({}), undefined);

    // empty and whitespace-only values
    assert.equal(
      extractSafeFindingDescription({ summary: '   \t\n ', description: 'Fallback text' }),
      'Fallback text'
    );
    assert.equal(
      extractSafeFindingDescription({ summary: 'Valid summary', description: '' }),
      'Valid summary'
    );
    assert.equal(
      extractSafeFindingDescription({ summary: '   ', description: '\n  ' }),
      undefined
    );

    // sensitive text redaction
    const rawSecretText = `Observed Authorization: Splunk ${TEST_HEC_TOKEN_A}, Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig123456, password=SuperSecretPassword99!, key=sk${''}-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456`;
    const redacted = extractSafeFindingDescription({ summary: rawSecretText });
    assert.ok(redacted);
    assert.equal(redacted.includes(TEST_HEC_TOKEN_A), false);
    assert.equal(redacted.includes('eyJhbGciOiJIUzI1NiJ9'), false);
    assert.equal(redacted.includes('SuperSecretPassword99!'), false);
    assert.equal(redacted.includes(["sk", "-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"].join('')), false);

    // buildFindingEventData explicitly omits description key when unavailable
    const omittedData = buildFindingEventData({
      assessmentId: 'asmt_desc_1',
      findingId: 'HDR-001',
      fingerprint: 'fp_desc_1',
      severity: 'medium',
      safeTargetUrl: 'https://portal.example.com',
      finding: {
        id: 'HDR-001',
        title: 'Missing Header',
        category: 'Security Headers',
        scanner_name: 'security_headers',
        summary: '   ',
        description: '',
      },
    });
    assert.equal('description' in omittedData, false);
  });

  it('2. Verified finding metadata preservation, bounded evidence sanitization, and strict anti-fabrication guarantees', async () => {
    const draft: ScannerFindingDraft = {
      id: 'METH-001',
      title: 'Diagnostic HTTP Method (TRACE) Advertised',
      category: 'HTTP Methods Security',
      severity: 'Medium',
      status: 'Confirmed',
      confidence: 'High',
      affected_url: 'https://api.customer.example/v1/status?token=supersecrettoken12345',
      summary: 'Server advertises diagnostic TRACE method in HTTP response metadata.',
      evidence: {
        advertised_trace_methods: ['TRACE'],
        allow_header: 'GET, HEAD, OPTIONS, TRACE',
        options_status_code: 200,
        authorization: `Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig123456`,
        cookie: 'session_id=raw-secret-cookie-value',
        hec_token: TEST_HEC_TOKEN_A,
        nested_note: `Leaked password=TopSecretPass123! and Splunk ${TEST_HEC_TOKEN_A}`,
      },
      business_impact: 'Enabled TRACE can echo headers.',
      remediation: 'Disable HTTP TRACE globally.',
      references: ['https://owasp.org/www-community/attacks/Cross_Site_Tracing'],
      cvss_score: 5.3,
      cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
      cwe_ids: ['CWE-693'],
      owasp_categories: ['A05:2021-Security Misconfiguration'],
      detected_at: '2026-12-08T10:15:30.000Z',
    };

    const normalizedFinding = normalizeFinding(
      draft,
      { id: 'http_methods_security', category: 'HTTP Methods Security', version: '1.2.0' },
      '2026-12-08T10:15:30.000Z'
    );

    assert.equal(normalizedFinding.rule_id, 'http_methods_security:METH-001');
    assert.ok(normalizedFinding.fingerprint);
    assert.notEqual(normalizedFinding.rule_id, normalizedFinding.fingerprint);

    const capturedBodies: string[] = [];
    const runtime = createOperationalRuntime(makeRuntimeEnv(), {
      splunkDnsResolver: makeMockDns(),
      splunkTransport: makeMockTransport((opts) => {
        capturedBodies.push(String(opts.body ?? ''));
        return makeHecOk(opts);
      }),
    });

    try {
      runtime.splunkIntegrations.createIntegration(
        {
          name: 'Metadata Verification HEC',
          hecEndpointUrl: 'https://splunk-a.example.com:8088',
          hecToken: TEST_HEC_TOKEN_A,
          subscriptions: ['finding.created'],
          minSeverity: 'info',
          enabled: true,
        },
        'operator-admin'
      );

      await runtime.assessmentManager.execute({
        targetUrl: 'https://api.customer.example',
        profile: 'standard',
        actorId: 'operator-admin',
        correlationId: 'corr-meta-1',
        runner: async () => ({
          findings: [normalizedFinding],
          scanners_executed: ['http_methods_security'],
          scanners_failed: [],
        }),
      });

      await drainDeliveryQueue(runtime);
      assert.equal(capturedBodies.length, 1);

      const rawWire = capturedBodies[0]!;
      assert.equal(rawWire.includes(TEST_HEC_TOKEN_A), false);
      assert.equal(rawWire.includes('raw-secret-cookie-value'), false);
      assert.equal(rawWire.includes('TopSecretPass123!'), false);
      assert.equal(rawWire.includes('supersecrettoken12345'), false);
      assert.equal(rawWire.includes('eyJhbGciOiJIUzI1NiJ9'), false);

      const envelope = JSON.parse(rawWire) as {
        sourcetype: string;
        event: {
          description?: string;
          rule_id?: string;
          confidence?: string;
          evidence?: Record<string, unknown>;
          details?: Record<string, unknown>;
        };
      };

      assert.equal(envelope.sourcetype, 'sovaeye:security:finding');
      assert.equal(
        envelope.event.description,
        'Server advertises diagnostic TRACE method in HTTP response metadata.'
      );
      assert.equal(envelope.event.rule_id, 'http_methods_security:METH-001');
      assert.equal(envelope.event.confidence, 'high');
      assert.equal(envelope.event.details?.cvss_score, 5.3);
      assert.equal(
        envelope.event.details?.cvss_vector,
        'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'
      );
      assert.deepEqual(envelope.event.details?.cwe_ids, ['CWE-693']);
      assert.deepEqual(envelope.event.details?.owasp_categories, [
        'A05:2021-Security Misconfiguration',
      ]);
      assert.equal(envelope.event.details?.detected_at, '2026-12-08T10:15:30.000Z');
      assert.equal(envelope.event.details?.module_version, '1.2.0');
      assert.equal(envelope.event.details?.finding_fingerprint, normalizedFinding.fingerprint);
      assert.equal('cve' in (envelope.event.details ?? {}), false, 'Must never fabricate CVE');
      assert.equal(envelope.event.evidence?.authorization, '[REDACTED]');
      assert.equal(envelope.event.evidence?.cookie, '[REDACTED]');
      assert.equal(envelope.event.evidence?.hec_token, '[REDACTED]');

      // Oversized evidence is strictly bounded to FINDING_EVIDENCE_MAX_BYTES
      const hugeEvidence: Record<string, unknown> = {};
      for (let i = 0; i < 40; i++) {
        hugeEvidence[`field_${i}`] = 'X'.repeat(400);
      }
      const bounded = sanitizeBoundedFindingEvidence(hugeEvidence);
      assert.ok(bounded);
      assert.equal(bounded._truncated, true);
      assert.ok(
        Buffer.byteLength(JSON.stringify(bounded), 'utf8') <= FINDING_EVIDENCE_MAX_BYTES
      );

      // Invalid/unverified metadata values are never derived or fabricated
      const emptyMeta = extractVerifiedFindingMetadata({
        severity: 'Critical',
        title: 'Potential SQL Injection (CWE-89 mentioned in prose)',
        cvss_score: null,
        cvss_vector: 'not-a-valid-vector',
        cwe_ids: ['INVALID-CWE', ''],
        confidence: 'super-certain',
        detected_at: 'not-a-date',
        module_version: 'bad version with spaces',
      });
      assert.equal(emptyMeta.cvssScore, undefined, 'Never derive CVSS from severity');
      assert.equal(emptyMeta.cvssVector, undefined);
      assert.equal(emptyMeta.cweIds, undefined, 'Never infer CWE from title');
      assert.equal(emptyMeta.confidence, undefined);
      assert.equal(emptyMeta.detectedAt, undefined);
      assert.equal(emptyMeta.moduleVersion, undefined);
      assert.equal(emptyMeta.ruleId, undefined);
    } finally {
      await runtime.shutdown('test');
    }
  });

  it('3. Stable scanner rule_id: consistent across repeated assessments and different instances, distinct from fingerprint, omitted when untrusted', () => {
    const plugin = {
      id: 'security_headers',
      category: 'Security Headers',
      version: '1.0.0',
    };

    const instanceA = normalizeFinding(
      {
        id: 'HDR-005',
        title: 'Missing X-Frame-Options or frame-ancestors',
        severity: 'Medium',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: 'https://app-a.example.com/login',
        summary: 'Clickjacking protection missing on /login.',
        evidence: { header: 'missing' },
        business_impact: 'Clickjacking exposure.',
        remediation: 'Add CSP frame-ancestors.',
        references: [],
        cvss_score: 4.3,
        cwe_ids: ['CWE-1021'],
      },
      plugin
    );

    const instanceB = normalizeFinding(
      {
        id: 'HDR-005',
        title: 'Missing X-Frame-Options or frame-ancestors',
        severity: 'Medium',
        status: 'Confirmed',
        confidence: 'High',
        affected_url: 'https://app-b.example.com/checkout',
        summary: 'Different description on /checkout.',
        evidence: { header: 'missing' },
        business_impact: 'Clickjacking exposure.',
        remediation: 'Add CSP frame-ancestors.',
        references: [],
        cvss_score: 4.3,
        cwe_ids: ['CWE-1021'],
      },
      plugin
    );

    // Different target URLs => different fingerprints, identical stable rule_id
    assert.notEqual(instanceA.fingerprint, instanceB.fingerprint);
    assert.equal(instanceA.rule_id, 'security_headers:HDR-005');
    assert.equal(instanceB.rule_id, 'security_headers:HDR-005');
    assert.notEqual(instanceA.rule_id, instanceA.fingerprint);

    // Explicit rule_id takes precedence when valid and distinct from fingerprint
    assert.equal(
      deriveStableFindingRuleId({
        explicitRuleId: 'CIS-WEB-HDR-005',
        moduleId: 'security_headers',
        checkId: 'HDR-005',
        fingerprint: 'fp_123',
      }),
      'CIS-WEB-HDR-005'
    );

    // Never treats fingerprint as rule_id
    assert.equal(
      deriveStableFindingRuleId({
        explicitRuleId: 'fp_same_as_rule',
        fingerprint: 'fp_same_as_rule',
      }),
      undefined
    );

    // Untrusted/ad-hoc finding IDs cleanly omit rule_id
    assert.equal(
      deriveStableFindingRuleId({
        moduleId: 'custom_scanner',
        checkId: 'finding_42',
        fingerprint: 'fp_42',
      }),
      undefined
    );
    assert.equal(
      deriveStableFindingRuleId({
        scannerName: 'unknown',
        checkId: 'HDR-005',
        fingerprint: 'fp_99',
      }),
      undefined
    );
  });

  it('4. Infrastructure asset-context correction: targetHost != profileName, missing targetHost, valid/missing assetId, platform/vendor, valid/invalid port, zero credential leakage, and Slack compatibility', () => {
    const baseProfile: InfrastructureConnectionProfile = {
      id: 'prof_esxi_prod_01',
      displayName: 'Prod ESXi Cluster (Primary)',
      platformFamily: 'vmware',
      adapterId: 'vmware_esxi_vcenter',
      targetHost: 'vcenter-01.corp.example',
      connectionMethod: 'https_rest',
      port: 443,
      vendor: 'VMware',
      adapterConfig: { secretHint: 'must-never-leak' },
      credentialRefId: 'cred_secret_ref_99',
      tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
      sshHostKeyRef: null,
      connectionTimeoutMs: 10_000,
      allowedOperations: ['collect_readonly_config'],
      authorizationScope: 'vcenter-01.corp.example',
      status: 'verified',
      createdAt: '2026-12-01T00:00:00.000Z',
      updatedAt: '2026-12-01T00:00:00.000Z',
    };

    const baseResult: InfrastructureExecutionResult = {
      adapterId: 'vmware_esxi_vcenter',
      assetId: 'asset_prof_esxi_prod_01',
      status: 'completed',
      evidence: [{ evidenceId: 'ev_1' } as never],
      findings: [{ id: 'f_1', severity: 'Medium' } as never],
      soVaEyeFindings: [],
      startedAt: '2026-12-08T10:00:00.000Z',
      completedAt: '2026-12-08T10:00:05.000Z',
    };

    // 4a. targetHost different from profileName, valid assetId, platformFamily, vendor, port
    const eventData = buildInfrastructureAssessmentCompletedData({
      runId: 'col_esxi_01',
      profile: baseProfile,
      result: baseResult,
      operation: 'collect_readonly_config',
      severityCounts: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
    });

    assert.equal(eventData.profileName, 'Prod ESXi Cluster (Primary)');
    assert.equal(eventData.targetHost, 'vcenter-01.corp.example');
    assert.equal(eventData.assetId, 'asset_prof_esxi_prod_01');
    assert.equal(eventData.platformFamily, 'vmware');
    assert.equal(eventData.vendor, 'VMware');
    assert.equal(eventData.port, 443);
    assert.equal('credentialRefId' in eventData, false);
    assert.equal('adapterConfig' in eventData, false);
    assert.equal('tlsSettings' in eventData, false);
    assert.equal(JSON.stringify(eventData).includes('must-never-leak'), false);
    assert.equal(JSON.stringify(eventData).includes('cred_secret_ref_99'), false);

    // Passes fan-out minimization & Splunk normalizer with exact asset fields
    const minimized = minimizeEventPayloadForSplunk(
      'infrastructure.assessment_completed',
      {
        ...eventData,
        credentialRefId: 'should_strip',
        adapterConfig: { token: 'should_strip' },
      }
    );
    assert.equal(minimized.data.targetHost, 'vcenter-01.corp.example');
    assert.equal(minimized.data.assetId, 'asset_prof_esxi_prod_01');
    assert.equal(minimized.data.platformFamily, 'vmware');
    assert.equal(minimized.data.vendor, 'VMware');
    assert.equal(minimized.data.port, 443);
    assert.equal('credentialRefId' in minimized.data, false);
    assert.equal('adapterConfig' in minimized.data, false);

    const normalized = normalizeSoVaEyeEventForSplunk({
      schemaVersion: '1.0.0',
      eventId: 'col_esxi_01:completed',
      eventType: 'infrastructure.assessment_completed',
      eventTimestamp: '2026-12-08T10:00:05.000Z',
      productId: 'SoVaEye',
      severity: 'medium',
      metadata: { source: 'InfrastructureAdapterManager' },
      data: minimized.data,
    });
    assert.equal(normalized.hecEnvelope.sourcetype, 'sovaeye:security:infrastructure');
    assert.equal(normalized.event.target, 'vcenter-01.corp.example');
    assert.equal(normalized.event.asset?.host, 'vcenter-01.corp.example');
    assert.equal(normalized.event.asset?.asset_id, 'asset_prof_esxi_prod_01');
    assert.equal(normalized.event.asset?.profile_id, 'prof_esxi_prod_01');
    assert.equal(normalized.event.asset?.profile_name, 'Prod ESXi Cluster (Primary)');
    assert.equal(normalized.event.asset?.platform, 'infrastructure');
    assert.equal(normalized.event.asset?.platform_family, 'vmware');
    assert.equal(normalized.event.asset?.vendor, 'VMware');
    assert.equal(normalized.event.asset?.port, 443);
    assert.equal(normalized.event.details?.profile_name, 'Prod ESXi Cluster (Primary)');
    assert.equal(normalized.event.details?.platform_family, 'vmware');
    assert.equal(normalized.event.details?.vendor, 'VMware');
    assert.equal(normalized.event.details?.port, 443);

    // 4b. Missing targetHost & missing/invalid assetId & invalid ports -> profileName MUST NEVER become asset.host
    const missingHostData = buildInfrastructureAssessmentCompletedData({
      runId: 'col_offline_02',
      profile: {
        ...baseProfile,
        displayName: 'Operator Label Only — Offline Bundle',
        targetHost: '   ',
        vendor: '   ',
        port: 70_000,
      },
      result: {
        ...baseResult,
        assetId: '',
      },
      operation: 'ingest_offline_snapshot',
      severityCounts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    });

    assert.equal('targetHost' in missingHostData, false);
    assert.equal('assetId' in missingHostData, false);
    assert.equal('vendor' in missingHostData, false);
    assert.equal('port' in missingHostData, false);
    assert.equal(missingHostData.profileName, 'Operator Label Only — Offline Bundle');

    const normalizedNoHost = normalizeSoVaEyeEventForSplunk({
      schemaVersion: '1.0.0',
      eventId: 'col_offline_02:completed',
      eventType: 'infrastructure.assessment_completed',
      eventTimestamp: '2026-12-08T10:00:05.000Z',
      productId: 'SoVaEye',
      severity: 'info',
      metadata: { source: 'InfrastructureAdapterManager' },
      data: {
        ...missingHostData,
        port: -1,
      },
    });
    assert.equal(
      normalizedNoHost.event.asset?.host,
      undefined,
      'profileName must NEVER become asset.host'
    );
    assert.equal(normalizedNoHost.event.asset?.asset_id, undefined);
    assert.equal(normalizedNoHost.event.asset?.port, undefined);
    assert.equal(
      normalizedNoHost.event.asset?.profile_name,
      'Operator Label Only — Offline Bundle'
    );
    assert.notEqual(
      normalizedNoHost.event.target,
      'Operator Label Only — Offline Bundle'
    );

    // Also verify invalid finite ports (0, negative, fractional, >65535) are omitted cleanly
    for (const badPort of [0, -22, 443.5, 65536]) {
      const out = normalizeSoVaEyeEventForSplunk({
        schemaVersion: '1.0.0',
        eventId: 'col_port_test',
        eventType: 'infrastructure.assessment_completed',
        eventTimestamp: '2026-12-08T10:00:05.000Z',
        productId: 'SoVaEye',
        severity: 'info',
        metadata: {},
        data: { ...eventData, port: badPort },
      });
      assert.equal(out.event.asset?.port, undefined);
    }
    // Non-finite NaN ports are omitted by the producer helper and rejected if sent raw to the Splunk normalizer
    const nanPortData = buildInfrastructureAssessmentCompletedData({
      runId: 'col_nan_port',
      profile: { ...baseProfile, port: Number.NaN },
      result: baseResult,
      operation: 'collect_readonly_config',
      severityCounts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    });
    assert.equal('port' in nanPortData, false);
    assert.throws(
      () =>
        normalizeSoVaEyeEventForSplunk({
          schemaVersion: '1.0.0',
          eventId: 'col_nan_port',
          eventType: 'infrastructure.assessment_completed',
          eventTimestamp: '2026-12-08T10:00:05.000Z',
          productId: 'SoVaEye',
          severity: 'info',
          metadata: {},
          data: { ...eventData, port: Number.NaN },
        }),
      /NaN or Infinity/
    );

    // 4c. Backward compatibility with Slack Block Kit formatter
    const slackMsg = buildInfrastructureAssessmentSlackMessage({
      schemaVersion: '1.0.0',
      productId: 'SoVaEye',
      eventId: 'col_esxi_01:completed',
      eventType: 'infrastructure.assessment_completed',
      eventTimestamp: '2026-12-08T10:00:05.000Z',
      severity: 'medium',
      metadata: {},
      data: eventData,
    });
    assert.ok(JSON.stringify(slackMsg).includes('Prod ESXi Cluster (Primary)'));
    assert.ok(JSON.stringify(slackMsg).includes('vmware_esxi_vcenter'));
  });

  it('5. Finding event completeness beyond 50-event cap: 0, 1, 50, 51, and 125 findings, deterministic IDs, idempotency, explicit truncation audit, and multi-integration isolation', async () => {
    const makeFindings = (count: number, severity: 'high' | 'low' = 'high') =>
      Array.from({ length: count }, (_, idx) => ({
        id: `HDR-${String(idx + 1).padStart(3, '0')}`,
        fingerprint: `fp_complete_${count}_${idx}`,
        title: `Security Finding #${idx + 1}`,
        severity,
        category: 'Security Headers',
        scanner_name: 'security_headers',
        module_id: 'security_headers',
        module_version: '1.0.0',
        affected_url: `https://scale.customer.example/path/${idx}`,
        summary: `Verified finding summary for item ${idx + 1}.`,
        confidence: 'High',
        cvss_score: severity === 'high' ? 7.5 : 2.6,
        cwe_ids: ['CWE-16'],
        detected_at: '2026-12-08T11:00:00.000Z',
      }));

    // 5a. Verify 0, 1, 50, 51, and 125 findings all emit completely without silent 50-event cap
    for (const count of [0, 1, 50, 51, 125]) {
      const capturedSplunk: PinnedTransportRequestOptions[] = [];
      const runtime = createOperationalRuntime(
        makeRuntimeEnv({
          SOVAEYE_MAX_FINDING_EVENTS_PER_ASSESSMENT: '1000',
          SOVAEYE_FINDING_EVENT_CHUNK_SIZE: '25',
        }),
        {
          splunkDnsResolver: makeMockDns(),
          splunkTransport: makeMockTransport((opts) => {
            capturedSplunk.push(opts);
            return makeHecOk(opts);
          }),
        }
      );

      try {
        runtime.splunkIntegrations.createIntegration(
          {
            name: `Splunk Scale ${count}`,
            hecEndpointUrl: 'https://splunk-a.example.com:8088',
            hecToken: TEST_HEC_TOKEN_A,
            subscriptions: ['assessment.completed', 'finding.created'],
            minSeverity: 'info',
            enabled: true,
          },
          'operator-admin'
        );

        const res = await runtime.assessmentManager.execute({
          targetUrl: `https://scale-${count}.customer.example`,
          profile: 'standard',
          actorId: 'operator-admin',
          correlationId: `corr-scale-${count}`,
          runner: async () => ({
            findings: makeFindings(count),
            scanners_executed: ['security_headers'],
            scanners_failed: [],
          }),
        });

        assert.equal(res.findingEventSummary?.totalFindings, count);
        assert.equal(res.findingEventSummary?.producedCount, count);
        assert.equal(res.findingEventSummary?.truncatedCount, 0);
        assert.equal(res.findingEventSummary?.complete, true);

        const drained = await drainDeliveryQueue(runtime, 80);
        assert.equal(drained, count + 1, `Expected ${count + 1} deliveries for ${count} findings`);
        assert.equal(capturedSplunk.length, count + 1);

        const deliveredFindingIds = new Set<string>();
        let completedEventPayload: Record<string, unknown> | null = null;
        for (const req of capturedSplunk) {
          const parsed = JSON.parse(String(req.body)) as {
            event: {
              event_id: string;
              event_type: string;
              finding_id?: string;
              rule_id?: string;
              description?: string;
              details?: Record<string, unknown>;
            };
          };
          if (parsed.event.event_type === 'assessment.completed') {
            completedEventPayload = parsed.event.details ?? {};
          } else if (parsed.event.event_type === 'finding.created') {
            deliveredFindingIds.add(parsed.event.event_id);
            assert.ok(parsed.event.description?.startsWith('Verified finding summary'));
            assert.ok(parsed.event.rule_id?.startsWith('security_headers:HDR-'));
          }
        }

        assert.equal(deliveredFindingIds.size, count, `All ${count} unique finding events must be delivered`);
        assert.equal(completedEventPayload?.finding_events_produced, count);
        assert.equal(completedEventPayload?.finding_events_truncated, 0);
        assert.equal(completedEventPayload?.finding_events_complete, true);
      } finally {
        await runtime.shutdown('test');
      }
    }

    // 5b. Deterministic event IDs, duplicate prevention / retry idempotency, and multi-integration isolation (Splunk A + Splunk B + Slack)
    const capturedA: string[] = [];
    const capturedB: string[] = [];
    const capturedSlack: string[] = [];

    const runtime = createOperationalRuntime(
      makeRuntimeEnv({
        SOVAEYE_MAX_FINDING_EVENTS_PER_ASSESSMENT: '1000',
        SOVAEYE_FINDING_EVENT_CHUNK_SIZE: '20',
      }),
      {
        splunkDnsResolver: makeMockDns(),
        splunkTransport: makeMockTransport((opts) => {
          if (opts.originalHostname === 'splunk-a.example.com') {
            capturedA.push(String(opts.body ?? ''));
            return makeHecOk(opts);
          }
          // Integration B fails with 403 Invalid Token (non-retryable -> dead_letter)
          capturedB.push(String(opts.body ?? ''));
          return {
            statusCode: 403,
            headers: { 'content-type': 'application/json' },
            setCookieHeaders: [],
            body: JSON.stringify({ text: 'Invalid token', code: 4 }),
            truncated: false,
            connectedAddress: opts.pinnedAddress.address,
          };
        }),
        slackDnsResolver: makeMockDns(),
        slackTransport: makeMockTransport((opts) => {
          capturedSlack.push(String(opts.body ?? ''));
          return {
            statusCode: 200,
            headers: { 'content-type': 'text/plain' },
            setCookieHeaders: [],
            body: 'ok',
            truncated: false,
            connectedAddress: opts.pinnedAddress.address,
          };
        }),
      }
    );

    try {
      const integA = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Splunk A Healthy',
          hecEndpointUrl: 'https://splunk-a.example.com:8088',
          hecToken: TEST_HEC_TOKEN_A,
          subscriptions: ['finding.created'],
          minSeverity: 'info',
          enabled: true,
        },
        'operator-admin'
      );
      const integB = runtime.splunkIntegrations.createIntegration(
        {
          name: 'Splunk B Failing Token',
          hecEndpointUrl: 'https://splunk-b.example.com:8088',
          hecToken: TEST_HEC_TOKEN_B,
          subscriptions: ['finding.created'],
          minSeverity: 'high',
          enabled: true,
        },
        'operator-admin'
      );
      runtime.slackIntegrations.createIntegration(
        {
          name: 'Slack High Alerts',
          webhookUrl: TEST_SLACK_WEBHOOK_URL,
          subscriptions: ['finding.created'],
          minSeverity: 'high',
          enabled: true,
        },
        'operator-admin'
      );

      // 55 high + 10 low = 65 findings
      const mixedFindings = [
        ...makeFindings(55, 'high'),
        ...makeFindings(10, 'low').map((f, i) => ({
          ...f,
          id: `HDR-LOW-${i + 1}`,
          fingerprint: `fp_low_${i}`,
        })),
      ];

      const execRes = await runtime.assessmentManager.execute({
        targetUrl: 'https://iso.customer.example',
        profile: 'standard',
        actorId: 'operator-admin',
        correlationId: 'corr-iso-1',
        runner: async () => ({
          findings: mixedFindings,
          scanners_executed: ['security_headers'],
          scanners_failed: [],
        }),
      });

      assert.equal(execRes.findingEventSummary?.producedCount, 65);
      await drainDeliveryQueue(runtime, 100);

      // Integration A received ALL 65 findings despite Integration B failing
      assert.equal(capturedA.length, 65);
      // Integration B attempted all 55 high findings and dead-lettered them cleanly
      assert.equal(capturedB.length, 55);
      // Slack received all 55 high findings unaffected by Splunk B failure
      assert.equal(capturedSlack.length, 55);

      const historyA = runtime.splunkIntegrations.listDeliveriesForIntegration(integA.id, {
        limit: 100,
      });
      const historyB = runtime.splunkIntegrations.listDeliveriesForIntegration(integB.id, {
        limit: 100,
      });
      assert.equal(historyA.total, 65);
      assert.ok(historyA.deliveries.every((d) => d.status === 'delivered'));
      assert.equal(historyB.total, 55);
      assert.ok(historyB.deliveries.every((d) => d.status === 'permanently_failed'));

      // Duplicate prevention: re-dispatching the exact same deterministic eventId deduplicates cleanly
      const replayEventId = `${execRes.assessmentId}:fnd:0:HDR-001`;
      const replaySummary = runtime.splunkEventFanout.fanoutEvent({
        eventType: 'finding.created',
        eventId: replayEventId,
        severity: 'high',
        data: {
          assessmentId: execRes.assessmentId,
          findingId: 'HDR-001',
          fingerprint: 'fp_complete_55_0',
          title: 'Security Finding #1',
          severity: 'high',
        },
      });
      assert.equal(replaySummary.enqueuedCount, 0);
      assert.equal(replaySummary.deduplicatedCount, 2);

      // Verify Slack Block Kit builder also benefits from the fixed finding description
      const sampleSlackBlock = buildFindingSlackMessage({
        schemaVersion: '1.0.0',
        productId: 'SoVaEye',
        eventId: replayEventId,
        eventType: 'finding.created',
        eventTimestamp: '2026-12-08T11:00:00.000Z',
        severity: 'high',
        metadata: {},
        data: buildFindingEventData({
          assessmentId: execRes.assessmentId,
          findingId: 'HDR-001',
          fingerprint: 'fp_complete_55_0',
          severity: 'high',
          safeTargetUrl: 'https://iso.customer.example',
          finding: mixedFindings[0]!,
        }),
      });
      assert.ok(
        JSON.stringify(sampleSlackBlock).includes('Verified finding summary for item 1.')
      );
    } finally {
      await runtime.shutdown('test');
    }

    // 5c. Explicit configurable safety cap never truncates silently (audits & flags assessment.completed)
    const capRuntime = createOperationalRuntime(
      makeRuntimeEnv({
        SOVAEYE_MAX_FINDING_EVENTS_PER_ASSESSMENT: '60',
        SOVAEYE_FINDING_EVENT_CHUNK_SIZE: '15',
      }),
      {
        splunkDnsResolver: makeMockDns(),
        splunkTransport: makeMockTransport(makeHecOk),
      }
    );

    try {
      const emittedEvents: Array<{ eventType: string; data: Record<string, unknown> }> = [];
      capRuntime.assessmentManager.setEventListener((evt) => {
        emittedEvents.push({ eventType: evt.eventType, data: evt.data });
      });

      const capRes = await capRuntime.assessmentManager.execute({
        targetUrl: 'https://cap.customer.example',
        profile: 'standard',
        actorId: 'operator-admin',
        correlationId: 'corr-cap-1',
        runner: async () => ({
          findings: makeFindings(75),
          scanners_executed: ['security_headers'],
          scanners_failed: [],
        }),
      });

      assert.equal(capRes.findingEventSummary?.totalFindings, 75);
      assert.equal(capRes.findingEventSummary?.producedCount, 60);
      assert.equal(capRes.findingEventSummary?.truncatedCount, 15);
      assert.equal(capRes.findingEventSummary?.complete, false);
      assert.equal(capRes.findingEventSummary?.maxFindingEventsLimit, 60);

      const completedEvt = emittedEvents.find(
        (e) => e.eventType === 'assessment.completed'
      );
      assert.ok(completedEvt);
      assert.equal(completedEvt.data.findingEventsProduced, 60);
      assert.equal(completedEvt.data.findingEventsTruncated, 15);
      assert.equal(completedEvt.data.findingEventsComplete, false);
      assert.equal(completedEvt.data.maxFindingEventsLimit, 60);

      const auditEvents = capRuntime.auditLog.list({
        action: 'assessment.finding_events_truncated',
        limit: 10,
      });
      assert.equal(auditEvents.length, 1);
      assert.equal(auditEvents[0]?.metadata?.truncatedCount, 15);
      assert.equal(auditEvents[0]?.metadata?.producedCount, 60);
    } finally {
      await capRuntime.shutdown('test');
    }
  });
});
