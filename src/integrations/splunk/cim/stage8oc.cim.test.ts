import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { ProviderSecretVault } from '../../../ai/secretVault.ts';
import type {
  DnsResolverAdapter,
  PinnedTransportAdapter,
  PinnedTransportRequestOptions,
} from '../../../network/safeHttpClient.ts';
import { OperationalDatabase } from '../../../ops/database.ts';
import { buildFindingEventData } from '../../../ops/eventProducerHelpers.ts';
import type { NormalizedEventEnvelope } from '../../delivery/types.ts';
import {
  SPLUNK_MAX_PAYLOAD_BYTES,
  normalizeSoVaEyeEventForSplunk,
} from '../splunkEventNormalizer.ts';
import { SplunkHecProvider } from '../splunkHecProvider.ts';
import { SplunkIntegrationRepository } from '../splunkIntegrationRepository.ts';
import {
  buildSplunkLogicalDestination,
  loadSplunkTrustedNetworkPolicy,
} from '../splunkSecurity.ts';
import {
  SPLUNK_EVENT_SCHEMA_VERSION,
  SplunkIntegrationError,
  type SplunkNormalizedEvent,
} from '../types.ts';
import {
  APPROVED_SOVAEYE_TO_CIM_CATEGORY,
  CIM_MAX_DESCRIPTION_LENGTH,
  CIM_MAX_SIGNATURE_LENGTH,
  CIM_MAX_TAGS,
  CimMappingEngine,
  CimMappingError,
  CimMappingRegistry,
  DEFAULT_CIM_MAPPING_PROFILE,
  DEFAULT_CIM_MAPPING_REGISTRY,
  extractValidatedFindingVulnerabilityMetadata,
  getCimMappingProfileSpec,
  mapCanonicalEvent,
  mapCanonicalSeverityToCimAlerts,
  resolveCimMappingProfile,
  validateCimAlertsCategory,
  validateCimConfidence,
  validateCimCvssScore,
  validateCimCvssVector,
  validateCimCweIds,
  validateCimDescription,
  validateCimEvidence,
  validateCimOwaspCategories,
  validateCimSignatureId,
  validateCimTags,
  validateCimTimestamp,
  type CimDatasetMapper,
} from './index.ts';

function makeCanonicalFindingEvent(
  overrides: Partial<SplunkNormalizedEvent> = {}
): SplunkNormalizedEvent {
  return {
    event_id: 'asmt_cim_01:fnd:0:METH-001',
    event_type: 'finding.created',
    event_time: '2026-12-09T08:00:00.000Z',
    event_version: SPLUNK_EVENT_SCHEMA_VERSION,
    product: 'SoVaEye',
    integration_id: 'splk_0123456789abcdef',
    delivery_id: 'dlv_cim_01',
    idempotency_key: 'splk:splk_0123456789abcdef:fc:1234567890abcdef',
    correlation_id: 'corr_cim_01',
    assessment_id: 'asmt_cim_01',
    finding_id: 'METH-001',
    rule_id: 'http_methods_security:METH-001',
    target: 'https://api.customer.example/',
    asset: {
      host: 'api.customer.example',
      url: 'https://api.customer.example/v1/trace',
      platform: 'web_api',
    },
    severity: 'medium',
    severity_rank: 3,
    category: 'HTTP Methods Security',
    title: 'HTTP TRACE Method Advertised',
    description:
      'Server advertises diagnostic TRACE method in HTTP response metadata.',
    evidence: {
      method: 'OPTIONS',
      allowHeader: 'GET, HEAD, OPTIONS, TRACE',
    },
    remediation: 'Disable HTTP TRACE at reverse proxy and origin server.',
    source_module: 'http_methods_security',
    confidence: 'high',
    tags: [
      'sovaeye',
      'security_finding',
      'finding_created',
      'http_methods_security',
    ],
    details: {
      finding_fingerprint:
        'a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff',
      cvss_score: 5.3,
      cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
      cwe_ids: ['CWE-693'],
      owasp_categories: ['A05:2021-Security Misconfiguration'],
      detected_at: '2026-12-09T08:00:00.000Z',
      module_version: '1.2.0',
    },
    ...overrides,
  };
}

function deepFreeze<T>(obj: T): T {
  if (obj === null || typeof obj !== 'object') return obj;
  Object.freeze(obj);
  for (const val of Object.values(obj as Record<string, unknown>)) {
    deepFreeze(val);
  }
  return obj;
}

describe('Stage 8O-C Phase E2-1B — Enterprise Splunk CIM Mapping Engine', () => {
  it('1. Mapping profiles: missing/empty defaults to canonical_only, explicit canonical_only & cim_5x_v1 work, unknown/invalid fail closed', () => {
    assert.equal(DEFAULT_CIM_MAPPING_PROFILE, 'canonical_only');
    assert.equal(resolveCimMappingProfile(undefined), 'canonical_only');
    assert.equal(resolveCimMappingProfile(null), 'canonical_only');
    assert.equal(resolveCimMappingProfile(''), 'canonical_only');
    assert.equal(resolveCimMappingProfile('   '), 'canonical_only');
    assert.equal(resolveCimMappingProfile('canonical_only'), 'canonical_only');
    assert.equal(resolveCimMappingProfile('  cim_5x_v1  '), 'cim_5x_v1');

    const canonicalSpec = getCimMappingProfileSpec('canonical_only');
    assert.equal(canonicalSpec.isDefault, true);
    assert.equal(canonicalSpec.enrichesEvents, false);
    assert.equal(canonicalSpec.cimSpecVersion, null);
    assert.deepEqual(canonicalSpec.enabledDatasets, []);

    const cimSpec = getCimMappingProfileSpec('cim_5x_v1');
    assert.equal(cimSpec.isDefault, false);
    assert.equal(cimSpec.enrichesEvents, true);
    assert.equal(cimSpec.cimSpecVersion, '5.x');
    assert.deepEqual(cimSpec.enabledDatasets, ['alerts']);

    // Unknown strings and invalid non-string configurations MUST fail closed
    for (const badProfile of [
      'cim_4x_v1',
      'CIM_5X_V1',
      'es_notable',
      'vulnerabilities',
      123,
      true,
      {},
      ['cim_5x_v1'],
    ]) {
      assert.throws(
        () => resolveCimMappingProfile(badProfile),
        (err: unknown) =>
          err instanceof CimMappingError &&
          err instanceof SplunkIntegrationError &&
          err.code === 'SPLUNK_INVALID_CIM_PROFILE' &&
          err.statusCode === 400
      );
    }

    // Default missing profile and explicit canonical_only return identical canonical events without `cim`
    const canonical = deepFreeze(makeCanonicalFindingEvent());
    const resMissing = mapCanonicalEvent(canonical, undefined);
    const resCanonical = mapCanonicalEvent(canonical, 'canonical_only');

    assert.equal(resMissing.profile, 'canonical_only');
    assert.equal(resMissing.classification, 'CANONICAL_ONLY');
    assert.equal(resMissing.mapped, false);
    assert.equal(resMissing.dataset, null);
    assert.equal(resMissing.cimFields, null);
    assert.equal('cim' in resMissing.event, false);
    assert.deepEqual(resMissing.event, canonical);
    assert.deepEqual(resCanonical.event, canonical);
  });

  it('2. Per-event mapping matrix: finding.created & finding.severity_changed map to CIM Alerts; all 4 non-finding events & healthcheck remain CUSTOM_ONLY', () => {
    // 2a. finding.created -> CIM Alerts
    const findingCreated = deepFreeze(makeCanonicalFindingEvent());
    const createdRes = mapCanonicalEvent(findingCreated, 'cim_5x_v1');

    assert.equal(createdRes.profile, 'cim_5x_v1');
    assert.equal(createdRes.classification, 'CIM_MAPPED');
    assert.equal(createdRes.mapped, true);
    assert.equal(createdRes.dataset, 'alerts');
    assert.ok(createdRes.event.cim);
    assert.equal(createdRes.event.cim.profile, 'cim_5x_v1');
    assert.equal(createdRes.event.cim.cim_spec_version, '5.x');
    assert.equal(createdRes.event.cim.dataset, 'alerts');
    assert.equal(createdRes.event.cim.fields.signature, 'HTTP TRACE Method Advertised');
    assert.equal(
      createdRes.event.cim.fields.signature_id,
      'http_methods_security:METH-001'
    );
    assert.equal(createdRes.event.cim.fields.severity, 'medium');
    assert.equal(
      createdRes.event.cim.fields.description,
      'Server advertises diagnostic TRACE method in HTTP response metadata.'
    );
    assert.equal(createdRes.event.cim.fields.vendor, 'SoVaEye');
    assert.equal(createdRes.event.cim.fields.product, 'SoVaEye');
    assert.equal(
      createdRes.event.cim.fields.category,
      'http_methods_misconfiguration'
    );
    assert.deepEqual(createdRes.event.cim.fields.tag, [
      'alert',
      'sovaeye',
      'security_finding',
      'finding_created',
      'http_methods_security',
    ]);

    // Explicitly omitted ambiguous fields MUST remain absent
    for (const forbidden of [
      'src',
      'dest',
      'user',
      'app',
      'cve',
      'change_type',
      'change_user',
    ]) {
      assert.equal(
        forbidden in createdRes.event.cim.fields,
        false,
        `CIM Alerts must NOT fabricate "${forbidden}"`
      );
    }

    // Original canonical fields at root MUST remain completely intact & unoverwritten
    assert.equal(createdRes.event.category, 'HTTP Methods Security');
    assert.equal(createdRes.event.severity, 'medium');
    assert.equal(createdRes.event.rule_id, 'http_methods_security:METH-001');
    assert.equal(createdRes.event.event_id, findingCreated.event_id);
    assert.equal(createdRes.event.idempotency_key, findingCreated.idempotency_key);
    assert.deepEqual(createdRes.event.tags, findingCreated.tags);
    assert.deepEqual(createdRes.event.details, findingCreated.details);

    // 2b. finding.severity_changed -> CIM Alerts (NEVER CIM Change)
    const sevChanged = deepFreeze(
      makeCanonicalFindingEvent({
        event_id: 'asmt_cim_02:fnd_sev:0:METH-001',
        event_type: 'finding.severity_changed',
        severity: 'high',
        severity_rank: 4,
        tags: ['sovaeye', 'security_finding', 'severity_changed', 'http_methods'],
        details: {
          finding_fingerprint:
            'a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff',
          previous_severity: 'medium',
        },
      })
    );
    const sevRes = mapCanonicalEvent(sevChanged, 'cim_5x_v1');
    assert.equal(sevRes.classification, 'CIM_MAPPED');
    assert.equal(sevRes.mapped, true);
    assert.equal(sevRes.dataset, 'alerts');
    assert.equal(sevRes.event.cim?.dataset, 'alerts');
    assert.equal(sevRes.event.cim?.fields.severity, 'high');
    assert.equal('change_type' in (sevRes.event.cim?.fields ?? {}), false);
    assert.equal('change_user' in (sevRes.event.cim?.fields ?? {}), false);
    assert.equal(sevRes.event.details?.previous_severity, 'medium');
    assert.ok(
      sevRes.omittedFields.some((f) => f.field === 'change_type'),
      'Must document change_type omission for finding.severity_changed'
    );

    // 2c. CUSTOM_ONLY events MUST NEVER receive CIM fields
    const customOnlyEvents: SplunkNormalizedEvent[] = [
      makeCanonicalFindingEvent({
        event_id: 'asmt_cim_01:completed',
        event_type: 'assessment.completed',
        category: 'assessment',
        title: 'Security Assessment Completed for api.customer.example',
      }),
      makeCanonicalFindingEvent({
        event_id: 'asmt_cim_01:failed',
        event_type: 'assessment.failed',
        category: 'assessment',
        severity: 'high',
        title: 'Security Assessment Failed for api.customer.example',
      }),
      makeCanonicalFindingEvent({
        event_id: 'col_esxi_01:completed',
        event_type: 'infrastructure.assessment_completed',
        category: 'infrastructure',
        title: 'Infrastructure Assessment Completed for vcenter-01.corp.example',
        asset: {
          host: 'vcenter-01.corp.example',
          asset_id: 'asset_prof_esxi_01',
          profile_id: 'prof_esxi_01',
          profile_name: 'Prod ESXi Cluster',
          platform: 'infrastructure',
          platform_family: 'vmware',
          vendor: 'VMware',
          port: 443,
        },
      }),
      makeCanonicalFindingEvent({
        event_id: 'dlv_dead_01',
        event_type: 'delivery.dead_lettered',
        category: 'delivery',
        severity: 'high',
        title: 'Outbound Delivery Dead-Lettered (http_5xx)',
      }),
      makeCanonicalFindingEvent({
        event_id: 'hec_test_01',
        event_type: 'integration.connection_test',
        category: 'healthcheck',
        severity: 'informational',
        title: 'SoVaEye Splunk HEC Connectivity Test',
      }),
    ];

    for (const evt of customOnlyEvents) {
      const frozen = deepFreeze(evt);
      const res = mapCanonicalEvent(frozen, 'cim_5x_v1');
      assert.equal(
        res.classification,
        'CUSTOM_ONLY',
        `Expected CUSTOM_ONLY for ${evt.event_type}`
      );
      assert.equal(res.mapped, false);
      assert.equal(res.dataset, null);
      assert.equal(res.cimFields, null);
      assert.equal('cim' in res.event, false);
      assert.deepEqual(res.event, frozen);
    }

    // 2d. Unrecognized event type -> UNSUPPORTED with zero CIM enrichment
    const unknownEvt = {
      ...makeCanonicalFindingEvent(),
      event_type: 'custom.unregistered_event',
    } as unknown as SplunkNormalizedEvent;
    const unknownRes = mapCanonicalEvent(unknownEvt, 'cim_5x_v1');
    assert.equal(unknownRes.classification, 'UNSUPPORTED');
    assert.equal(unknownRes.mapped, false);
    assert.equal('cim' in unknownRes.event, false);
  });

  it('3. Strict field validators: severity, descriptions, secrets, rule_id vs fingerprint, CVSS, CWE, OWASP, evidence, timestamps, bounds, and prototype pollution', () => {
    // 3a. Severity allowlist
    assert.equal(mapCanonicalSeverityToCimAlerts('critical'), 'critical');
    assert.equal(mapCanonicalSeverityToCimAlerts('HIGH'), 'high');
    assert.equal(mapCanonicalSeverityToCimAlerts('medium'), 'medium');
    assert.equal(mapCanonicalSeverityToCimAlerts('low'), 'low');
    assert.equal(mapCanonicalSeverityToCimAlerts('info'), 'informational');
    assert.equal(mapCanonicalSeverityToCimAlerts('informational'), 'informational');
    assert.equal(mapCanonicalSeverityToCimAlerts('urgent'), undefined);
    assert.equal(mapCanonicalSeverityToCimAlerts(''), undefined);
    assert.equal(mapCanonicalSeverityToCimAlerts(5), undefined);

    // 3b. Descriptions: missing, empty, sensitive redaction, oversized cap
    assert.equal(validateCimDescription(undefined), undefined);
    assert.equal(validateCimDescription('   \t\n  '), undefined);
    const activeToken = 'deadbeef-1111-2222-3333-444455556666';
    const scrubbedDesc = validateCimDescription(
      `Exposed Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig and token ${activeToken}`,
      [activeToken]
    );
    assert.ok(scrubbedDesc);
    assert.equal(scrubbedDesc.includes('eyJhbGciOiJIUzI1NiJ9'), false);
    assert.equal(scrubbedDesc.includes(activeToken), false);

    const longDesc = validateCimDescription('A'.repeat(CIM_MAX_DESCRIPTION_LENGTH + 500));
    assert.ok(longDesc);
    assert.ok(longDesc.length <= CIM_MAX_DESCRIPTION_LENGTH);
    assert.ok(longDesc.endsWith('...[truncated]'));

    // 3c. rule_id / signature_id: valid accepted, fingerprint & SHA-256 rejected
    const fp = 'a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff';
    assert.equal(
      validateCimSignatureId('security_headers:HDR-005', fp),
      'security_headers:HDR-005'
    );
    assert.equal(validateCimSignatureId(fp, fp), undefined);
    assert.equal(validateCimSignatureId(fp), undefined);
    assert.equal(validateCimSignatureId('has spaces invalid'), undefined);
    assert.equal(validateCimSignatureId(''), undefined);

    // 3d. Approved scanner categories mapped; arbitrary free-form omitted
    for (const [rawCat, expectedToken] of Object.entries(
      APPROVED_SOVAEYE_TO_CIM_CATEGORY
    )) {
      assert.equal(validateCimAlertsCategory(rawCat), expectedToken);
    }
    assert.equal(validateCimAlertsCategory('General'), undefined);
    assert.equal(validateCimAlertsCategory('Random Freeform Prose'), undefined);

    // 3e. CVSS boundaries & rejection (zero coercion)
    assert.equal(validateCimCvssScore(0), 0);
    assert.equal(validateCimCvssScore(5.34), 5.3);
    assert.equal(validateCimCvssScore(10), 10);
    assert.equal(validateCimCvssScore(-0.1), undefined);
    assert.equal(validateCimCvssScore(10.1), undefined);
    assert.equal(validateCimCvssScore(Number.NaN), undefined);
    assert.equal(validateCimCvssScore(Number.POSITIVE_INFINITY), undefined);
    assert.equal(validateCimCvssScore('7.5'), undefined);
    assert.equal(
      validateCimCvssVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
    );
    assert.equal(validateCimCvssVector('INVALID-VECTOR'), undefined);

    // 3f. CWE, OWASP, confidence, timestamps, tags bounds
    assert.deepEqual(validateCimCweIds(['cwe-79', 'CWE-79', 'INVALID', 'CWE-89']), [
      'CWE-79',
      'CWE-89',
    ]);
    assert.equal(validateCimCweIds(['NOT-A-CWE']), undefined);
    assert.deepEqual(
      validateCimOwaspCategories([
        'A03:2021-Injection',
        'A03:2021-Injection',
        '   ',
      ]),
      ['A03:2021-Injection']
    );
    assert.equal(validateCimConfidence('HIGH'), 'high');
    assert.equal(validateCimConfidence('certain'), undefined);
    assert.equal(
      validateCimTimestamp('2026-12-09T08:00:00Z'),
      '2026-12-09T08:00:00.000Z'
    );
    assert.equal(validateCimTimestamp('not-a-timestamp'), undefined);
    assert.equal(validateCimTimestamp('1969-12-31T23:59:59Z'), undefined);

    const manyTags = Array.from({ length: 30 }, (_, i) => `tag_${i}`);
    const boundedTags = validateCimTags(manyTags, ['alert', 'alert']);
    assert.ok(boundedTags);
    assert.equal(boundedTags.length, CIM_MAX_TAGS);
    assert.equal(boundedTags[0], 'alert');

    // 3g. Evidence sanitization & prototype pollution rejection
    const cleanEvidence = validateCimEvidence({
      header: 'X-Frame-Options',
      authorization: 'Bearer secret-token-val',
      cookie: 'session=abc',
    }) as Record<string, unknown>;
    assert.equal(cleanEvidence.header, 'X-Frame-Options');
    assert.equal(cleanEvidence.authorization, '[REDACTED]');
    assert.equal(cleanEvidence.cookie, '[REDACTED]');

    const pollutedEvidence = JSON.parse('{"__proto__":{"polluted":true},"ok":1}');
    assert.throws(
      () => validateCimEvidence(pollutedEvidence),
      (err: unknown) =>
        err instanceof CimMappingError &&
        err.code === 'SPLUNK_CIM_PROTOTYPE_POLLUTION'
    );

    // 3h. Missing metadata event omits optional CIM fields cleanly without fabrication
    const sparseFinding = makeCanonicalFindingEvent({
      rule_id: undefined,
      description: undefined,
      category: 'General',
      title: 'T'.repeat(CIM_MAX_SIGNATURE_LENGTH + 50),
      details: {
        finding_fingerprint: fp,
      },
    });
    const sparseRes = mapCanonicalEvent(sparseFinding, 'cim_5x_v1');
    assert.equal(sparseRes.mapped, true);
    assert.equal('signature_id' in (sparseRes.cimFields ?? {}), false);
    assert.equal('description' in (sparseRes.cimFields ?? {}), false);
    assert.equal('category' in (sparseRes.cimFields ?? {}), false);
    assert.ok(
      typeof sparseRes.cimFields?.signature === 'string' &&
        sparseRes.cimFields.signature.length <= CIM_MAX_SIGNATURE_LENGTH
    );

    // 3i. Invalid timestamp, prototype pollution, and circular reference fail closed in engine
    assert.throws(
      () =>
        mapCanonicalEvent(
          makeCanonicalFindingEvent({ event_time: 'not-a-valid-date' }),
          'cim_5x_v1'
        ),
      (err: unknown) =>
        err instanceof CimMappingError &&
        err.code === 'SPLUNK_CIM_INVALID_TIMESTAMP'
    );

    const pollutedEvent = JSON.parse(
      JSON.stringify(makeCanonicalFindingEvent())
    ) as Record<string, unknown>;
    pollutedEvent.details = JSON.parse('{"__proto__":{"admin":true}}');
    assert.throws(
      () =>
        mapCanonicalEvent(
          pollutedEvent as unknown as SplunkNormalizedEvent,
          'cim_5x_v1'
        ),
      (err: unknown) =>
        err instanceof CimMappingError &&
        err.code === 'SPLUNK_CIM_PROTOTYPE_POLLUTION'
    );

    const circularEvent = makeCanonicalFindingEvent() as unknown as Record<
      string,
      unknown
    >;
    const loop: Record<string, unknown> = {};
    loop.self = loop;
    circularEvent.details = loop;
    assert.throws(
      () =>
        mapCanonicalEvent(
          circularEvent as unknown as SplunkNormalizedEvent,
          'cim_5x_v1'
        ),
      (err: unknown) =>
        err instanceof CimMappingError &&
        err.code === 'SPLUNK_CIM_PAYLOAD_CIRCULAR'
    );

    // 3j. Vulnerabilities scaffold validates verified Phase E2-1A metadata without fabricating CVE/dest
    const vulnEval = extractValidatedFindingVulnerabilityMetadata(
      makeCanonicalFindingEvent()
    );
    assert.equal(vulnEval.metadata.cvss, 5.3);
    assert.deepEqual(vulnEval.metadata.cwe_ids, ['CWE-693']);
    assert.equal(vulnEval.metadata.signature_id, 'http_methods_security:METH-001');
    assert.equal('cve' in vulnEval.metadata, false);
    assert.equal('dest' in vulnEval.metadata, false);
    assert.ok(vulnEval.omittedFields.some((f) => f.field === 'cve'));
  });

  it('4. Determinism, immutability, untrusted cim-stripping, and registry extensibility without modifying event producers', () => {
    const input = deepFreeze(makeCanonicalFindingEvent());
    const run1 = mapCanonicalEvent(input, 'cim_5x_v1');
    const run2 = mapCanonicalEvent(input, 'cim_5x_v1');

    assert.equal(JSON.stringify(run1), JSON.stringify(run2));
    assert.notEqual(run1.event, input);
    assert.equal('cim' in input, false);

    // Caller-supplied spoofed `cim` property on input is stripped in canonical_only and CUSTOM_ONLY
    const spoofed = {
      ...makeCanonicalFindingEvent({
        event_type: 'assessment.completed',
        category: 'assessment',
      }),
      cim: {
        profile: 'cim_5x_v1',
        mapping_version: 'fake',
        cim_spec_version: '5.x',
        dataset: 'alerts',
        fields: { signature: 'spoofed' },
      },
    } as SplunkNormalizedEvent;
    const strippedCanonical = mapCanonicalEvent(spoofed, 'canonical_only');
    const strippedCustom = mapCanonicalEvent(spoofed, 'cim_5x_v1');
    assert.equal('cim' in strippedCanonical.event, false);
    assert.equal('cim' in strippedCustom.event, false);

    // Verify default registry lists alerts (enabled in cim_5x_v1) and vulnerabilities (deferred)
    const datasets = DEFAULT_CIM_MAPPING_REGISTRY.listDatasets();
    const alertsSummary = datasets.find((d) => d.dataset === 'alerts');
    const vulnSummary = datasets.find((d) => d.dataset === 'vulnerabilities');
    assert.ok(alertsSummary);
    assert.deepEqual(alertsSummary.enabledInProfiles, ['cim_5x_v1']);
    assert.ok(vulnSummary);
    assert.deepEqual(vulnSummary.enabledInProfiles, []);

    // Extensibility: register a custom dataset mapper on an isolated CimMappingRegistry instance
    const customMapper: CimDatasetMapper = {
      dataset: 'vulnerabilities',
      cimDataModelName: 'Vulnerabilities',
      cimSpecVersion: '5.x',
      mapperVersion: '2.0.0-test',
      supportedEventTypes: ['finding.created'],
      enabledInProfiles: ['cim_5x_v1'],
      map: (evt) => ({
        dataset: 'vulnerabilities',
        fields: { signature: evt.title, custom_ext_test: true },
        mappedFieldNames: ['signature', 'custom_ext_test'],
        omittedFields: [],
      }),
    };
    const customRegistry = new CimMappingRegistry([customMapper]);
    const customEngine = new CimMappingEngine(customRegistry);
    const extRes = customEngine.mapCanonicalEvent(input, 'cim_5x_v1');
    assert.equal(extRes.dataset, 'vulnerabilities');
    assert.equal(extRes.event.cim?.fields.custom_ext_test, true);
  });

  it('5. Pipeline integration: normalizeSoVaEyeEventForSplunk & SplunkHecProvider preserve canonical_only default, support opt-in cim_5x_v1, keep sourcetypes/idempotency/64KB limit/token redaction intact', async () => {
    const activeHecToken = 'a1b2c3d4-e5f6-47a8-9b0c-112233445566';
    const findingData = buildFindingEventData({
      assessmentId: 'asmt_pipe_01',
      findingId: 'HDR-005',
      fingerprint:
        '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff',
      severity: 'high',
      safeTargetUrl: 'https://portal.customer.example',
      finding: {
        id: 'HDR-005',
        title: 'Missing Content-Security-Policy Header',
        category: 'Security Headers',
        scanner_name: 'security_headers',
        module_id: 'security_headers',
        module_version: '1.0.0',
        affected_url: 'https://portal.customer.example/login',
        summary: `CSP header missing; leaked token ${activeHecToken} must be scrubbed.`,
        remediation: 'Configure a strict Content-Security-Policy header.',
        confidence: 'High',
        cvss_score: 6.1,
        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
        cwe_ids: ['CWE-693'],
        owasp_categories: ['A05:2021-Security Misconfiguration'],
        detected_at: '2026-12-09T08:10:00.000Z',
      },
    });

    const findingEnvelope: NormalizedEventEnvelope = {
      schemaVersion: '1.0.0',
      eventId: 'asmt_pipe_01:fnd:0:HDR-005',
      eventType: 'finding.created',
      eventTimestamp: '2026-12-09T08:10:00.000Z',
      productId: 'SoVaEye',
      severity: 'high',
      metadata: { correlationId: 'corr_pipe_01', source: 'AssessmentLifecycleManager' },
      data: findingData,
    };

    // 5a. Default normalizer remains canonical_only (zero `cim` field)
    const defaultOut = normalizeSoVaEyeEventForSplunk(findingEnvelope, {
      integrationId: 'splk_0123456789abcdef',
      deliveryId: 'dlv_pipe_01',
      idempotencyKey: 'splk:splk_0123456789abcdef:fc:deadbeef',
      knownSecretsToScrub: [activeHecToken],
    });
    assert.equal(defaultOut.hecEnvelope.sourcetype, 'sovaeye:security:finding');
    assert.equal('cim' in defaultOut.event, false);
    assert.equal(defaultOut.payloadJson.includes(activeHecToken), false);

    // 5b. Opt-in cim_5x_v1 enriches event.cim while preserving sourcetype, idempotency_key, canonical fields, and scrubbing token
    const cimOut = normalizeSoVaEyeEventForSplunk(findingEnvelope, {
      integrationId: 'splk_0123456789abcdef',
      deliveryId: 'dlv_pipe_01',
      idempotencyKey: 'splk:splk_0123456789abcdef:fc:deadbeef',
      knownSecretsToScrub: [activeHecToken],
      cimMappingProfile: 'cim_5x_v1',
    });
    assert.equal(cimOut.hecEnvelope.sourcetype, 'sovaeye:security:finding');
    assert.equal(cimOut.event.event_id, defaultOut.event.event_id);
    assert.equal(cimOut.event.idempotency_key, defaultOut.event.idempotency_key);
    assert.equal(cimOut.event.category, 'Security Headers');
    assert.equal(cimOut.event.cim?.profile, 'cim_5x_v1');
    assert.equal(cimOut.event.cim?.dataset, 'alerts');
    assert.equal(cimOut.event.cim?.fields.signature_id, 'security_headers:HDR-005');
    assert.equal(cimOut.event.cim?.fields.category, 'http_security_headers');
    assert.equal(cimOut.event.cim?.fields.severity, 'high');
    assert.equal(cimOut.payloadJson.includes(activeHecToken), false);
    assert.ok(cimOut.payloadBytes <= SPLUNK_MAX_PAYLOAD_BYTES);

    // Unknown profile fails closed inside normalizer
    assert.throws(
      () =>
        normalizeSoVaEyeEventForSplunk(findingEnvelope, {
          cimMappingProfile: 'bogus_profile',
        }),
      (err: unknown) =>
        err instanceof CimMappingError &&
        err.code === 'SPLUNK_INVALID_CIM_PROFILE'
    );

    // 5c. End-to-end SplunkHecProvider with mocked transport (default canonical_only vs opt-in cim_5x_v1)
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-8oc-cim-'));
    const db = new OperationalDatabase({ dbPath: path.join(tmpDir, 'sovaeye.sqlite') });
    try {
      const vaultKey = crypto.randomBytes(32).toString('hex');
      const vault = new ProviderSecretVault(() => ({
        SOVAEYE_PROVIDER_SECRET_KEY: vaultKey,
      }));
      const policy = loadSplunkTrustedNetworkPolicy({
        SOVAEYE_SPLUNK_ALLOWED_HOSTS: 'splunk-cim.example.com',
      });
      const repo = new SplunkIntegrationRepository({
        db,
        vault,
        networkPolicy: policy,
      });
      const integration = repo.create(
        {
          name: 'Splunk CIM Test Target',
          hecEndpointUrl: 'https://splunk-cim.example.com:8088/services/collector/event',
          hecToken: activeHecToken,
          subscriptions: ['finding.created', 'assessment.completed'],
          minSeverity: 'info',
          enabled: true,
          targetIndex: 'sovaeye_sec',
          defaultSource: 'sovaeye',
        },
        'operator-admin'
      );

      const resolver = repo;
      const mockDns: DnsResolverAdapter = {
        async resolve4(hostname: string): Promise<string[]> {
          return hostname.toLowerCase() === 'splunk-cim.example.com'
            ? ['93.184.216.34']
            : [];
        },
        async resolve6(): Promise<string[]> {
          return [];
        },
      };
      const captured: PinnedTransportRequestOptions[] = [];
      const mockTransport: PinnedTransportAdapter = {
        async request(opts: PinnedTransportRequestOptions) {
          captured.push(opts);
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

      // Invalid profile fails closed at SplunkHecProvider construction
      assert.throws(
        () =>
          new SplunkHecProvider({
            credentialResolver: resolver,
            networkPolicy: policy,
            dnsResolver: mockDns,
            transport: mockTransport,
            cimMappingProfile: 'invalid_profile',
          }),
        (err: unknown) =>
          err instanceof CimMappingError &&
          err.code === 'SPLUNK_INVALID_CIM_PROFILE'
      );

      const defaultProvider = new SplunkHecProvider({
        credentialResolver: resolver,
        networkPolicy: policy,
        dnsResolver: mockDns,
        transport: mockTransport,
      });

      const cimProvider = new SplunkHecProvider({
        credentialResolver: resolver,
        networkPolicy: policy,
        dnsResolver: mockDns,
        transport: mockTransport,
        cimMappingProfile: 'cim_5x_v1',
      });

      const baseReq = {
        deliveryId: 'dlv_cim_wire_01',
        destinationUrl: buildSplunkLogicalDestination(integration.id),
        destinationHost: 'splunk-cim.example.com',
        eventId: findingEnvelope.eventId,
        eventType: 'finding.created',
        schemaVersion: '1.0.0',
        idempotencyKey: 'splk:test:fc:001',
        attemptNumber: 1,
        payloadJson: JSON.stringify(findingEnvelope),
        timeoutMs: 3000,
        maxResponseBytes: 16_384,
      };

      const resDefault = await defaultProvider.deliver(baseReq);
      assert.equal(resDefault.success, true, resDefault.errorMessage ?? '');

      const resCimFinding = await cimProvider.deliver({
        ...baseReq,
        deliveryId: 'dlv_cim_wire_02',
      });
      assert.equal(resCimFinding.success, true, resCimFinding.errorMessage ?? '');

      const completedEnvelope: NormalizedEventEnvelope = {
        schemaVersion: '1.0.0',
        eventId: 'asmt_pipe_01:completed',
        eventType: 'assessment.completed',
        eventTimestamp: '2026-12-09T08:10:05.000Z',
        productId: 'SoVaEye',
        severity: 'info',
        metadata: { source: 'AssessmentLifecycleManager' },
        data: {
          assessmentId: 'asmt_pipe_01',
          targetUrl: 'https://portal.customer.example',
          profile: 'standard',
          findingsCount: 1,
        },
      };
      const resCimCompleted = await cimProvider.deliver({
        ...baseReq,
        deliveryId: 'dlv_cim_wire_03',
        eventId: completedEnvelope.eventId,
        eventType: 'assessment.completed',
        payloadJson: JSON.stringify(completedEnvelope),
      });
      assert.equal(resCimCompleted.success, true);

      assert.equal(captured.length, 3);
      for (const req of captured) {
        assert.equal(req.headers.Authorization, `Splunk ${activeHecToken}`);
        assert.equal(String(req.body ?? '').includes(activeHecToken), false);
      }

      const wireDefault = JSON.parse(String(captured[0]!.body));
      const wireCimFinding = JSON.parse(String(captured[1]!.body));
      const wireCimCompleted = JSON.parse(String(captured[2]!.body));

      assert.equal(wireDefault.sourcetype, 'sovaeye:security:finding');
      assert.equal('cim' in wireDefault.event, false);

      assert.equal(wireCimFinding.sourcetype, 'sovaeye:security:finding');
      assert.equal(wireCimFinding.event.category, 'Security Headers');
      assert.equal(wireCimFinding.event.cim.profile, 'cim_5x_v1');
      assert.equal(wireCimFinding.event.cim.dataset, 'alerts');
      assert.equal(
        wireCimFinding.event.cim.fields.signature_id,
        'security_headers:HDR-005'
      );
      assert.equal(
        wireCimFinding.event.cim.fields.category,
        'http_security_headers'
      );

      assert.equal(wireCimCompleted.sourcetype, 'sovaeye:security:assessment');
      assert.equal('cim' in wireCimCompleted.event, false);
    } finally {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
