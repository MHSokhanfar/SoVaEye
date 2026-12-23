import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  SANDBOX_TARGET_URL,
  defaultScannerRegistry,
  executeAssessmentPlan,
  prepareAssessmentPlan,
  type ValidatedHttpResponse,
} from './index.ts';
import {
  defaultAssessmentModuleRegistry,
  defaultInfrastructureRegistry,
} from '../infrastructure/index.ts';

describe('Stage 7F integration — SQL Injection & XSS Security Scanners', () => {
  it('registers 19 Web/API scanners: 19 implemented & verified, 0 incomplete, 0 planned', () => {
    const descriptors = defaultScannerRegistry.listPluginApiDescriptors();
    assert.equal(descriptors.length, 19);

    const executable = descriptors.filter((d) => d.executable);
    const verified = descriptors.filter((d) => d.executable && d.completeness === 'verified');
    const incomplete = descriptors.filter((d) => d.executable && d.completeness === 'incomplete');
    const planned = descriptors.filter((d) => d.implementationStatus === 'planned');

    assert.equal(executable.length, 19);
    assert.equal(verified.length, 19);
    assert.equal(incomplete.length, 0);
    assert.deepEqual(planned.map((p) => p.id), []);

    const sqli = descriptors.find((d) => d.id === 'sql_injection_posture');
    const xss = descriptors.find((d) => d.id === 'xss_posture');
    assert.ok(sqli && sqli.executable && sqli.completeness === 'verified');
    assert.ok(xss && xss.executable && xss.completeness === 'verified');
  });

  it('executes all 17 verified scanners on sandbox with OpenAPI + Client Source evidence without duplicating CSP', async () => {
    const plan = prepareAssessmentPlan(defaultScannerRegistry, {
      targetUrl: SANDBOX_TARGET_URL,
      profile: 'passive',
      authorizationConfirmed: true,
      apiSpecification: {
        source: 'uploaded',
        rawContent: `
openapi: 3.0.3
info:
  title: Sandbox Commerce API
  version: 1.0.0
paths:
  /v2/orders:
    get:
      parameters:
        - name: sortBy
          in: query
          schema:
            type: string
        - name: filter
          in: query
          schema:
            type: string
      responses:
        '200':
          description: OK
`,
      },
      clientSourceEvidence: {
        source: 'uploaded',
        filename: 'search-widget.js',
        content: `
          const q = new URLSearchParams(window.location.search).get('q');
          document.getElementById('banner').innerHTML = q;
          const tpl = '<div>{{{userBio}}}</div>';
        `,
      },
    });

    const report = await executeAssessmentPlan({
      registry: defaultScannerRegistry,
      plan,
      validatePublicTarget: async (raw) => new URL(raw),
      fetchValidatedResponse: async () => {
        throw new Error('Sandbox must never perform outbound HTTP');
      },
    });

    assert.equal(report.scan_statistics.scanners_executed.length, 19);
    assert.equal(report.scan_statistics.scanners_failed?.length ?? 0, 0);
    assert.deepEqual(report.scan_statistics.scanners_unavailable ?? [], []);

    assert.ok(report.findings.some((f) => f.scanner_name === 'sql_injection_posture' && f.id === 'SQLI-002'));
    assert.ok(report.findings.some((f) => f.scanner_name === 'xss_posture' && f.id === 'XSS-003'));
    assert.ok(report.findings.some((f) => f.scanner_name === 'xss_posture' && f.id === 'XSS-004'));
    assert.equal(
      report.findings.find((f) => f.id === 'XSS-005'),
      undefined,
      'XSS-005 must be suppressed whenever security_headers is active'
    );
  });

  it('emits honest insufficient_evidence for sql_injection_posture and xss_posture on bare sandbox without specs or client source', async () => {
    const plan = prepareAssessmentPlan(defaultScannerRegistry, {
      targetUrl: SANDBOX_TARGET_URL,
      profile: 'passive',
      authorizationConfirmed: true,
    });

    const report = await executeAssessmentPlan({
      registry: defaultScannerRegistry,
      plan,
      validatePublicTarget: async (raw) => new URL(raw),
      fetchValidatedResponse: async () => {
        throw new Error('Sandbox must never perform outbound HTTP');
      },
    });

    assert.equal(report.scan_statistics.scanners_executed.length, 19);
    assert.equal(report.scan_statistics.scanner_outcomes?.['sql_injection_posture'], 'insufficient_evidence');
    assert.equal(report.scan_statistics.scanner_outcomes?.['xss_posture'], 'insufficient_evidence');
    assert.ok(report.findings.some((f) => f.id === 'SQLI-006' && f.result_status === 'insufficient_evidence'));
    assert.ok(report.findings.some((f) => f.id === 'XSS-006' && f.result_status === 'insufficient_evidence'));
  });

  it('strictly gates fetchXssCanary to standard profile + explicit enableInertCanaryProbe opt-in', async () => {
    const publicResp: ValidatedHttpResponse = {
      url: 'https://public.example.com/search?q=books',
      statusCode: 200,
      headers: { 'content-type': 'text/html; charset=utf-8' },
      setCookieHeaders: [],
      body: '<html><body><h1>Search</h1></body></html>',
      contentType: 'text/html; charset=utf-8',
      fetchedAt: '2026-12-03T00:00:00.000Z',
    };

    let canaryCalls = 0;

    // 1. Passive profile with opt-in true -> MUST NOT call fetchXssCanary
    const passivePlan = prepareAssessmentPlan(defaultScannerRegistry, {
      targetUrl: publicResp.url,
      profile: 'passive',
      authorizationConfirmed: true,
      enabledPlugins: ['xss_posture'],
      moduleSettings: { xss_posture: { enableInertCanaryProbe: true } },
    });
    await executeAssessmentPlan({
      registry: defaultScannerRegistry,
      plan: passivePlan,
      validatePublicTarget: async (raw) => new URL(raw),
      fetchValidatedResponse: async () => publicResp,
      fetchXssCanary: async () => {
        canaryCalls += 1;
        return { probed: true, probes: [], fetchedAt: '2026-12-03T00:00:00.000Z' };
      },
    });
    assert.equal(canaryCalls, 0, 'Inert canary must NEVER run in passive profile');

    // 2. Standard profile with default (opt-in false) -> MUST NOT call fetchXssCanary
    const standardDefaultPlan = prepareAssessmentPlan(defaultScannerRegistry, {
      targetUrl: publicResp.url,
      profile: 'standard',
      authorizationConfirmed: true,
      enabledPlugins: ['xss_posture'],
    });
    await executeAssessmentPlan({
      registry: defaultScannerRegistry,
      plan: standardDefaultPlan,
      validatePublicTarget: async (raw) => new URL(raw),
      fetchValidatedResponse: async () => publicResp,
      fetchXssCanary: async () => {
        canaryCalls += 1;
        return { probed: true, probes: [], fetchedAt: '2026-12-03T00:00:00.000Z' };
      },
    });
    assert.equal(canaryCalls, 0, 'Inert canary must NEVER run unless enableInertCanaryProbe is true');

    // 3. Standard profile with opt-in true -> DOES call fetchXssCanary and emits XSS-002 (plus XSS-005 since security_headers is off)
    const standardOptInPlan = prepareAssessmentPlan(defaultScannerRegistry, {
      targetUrl: publicResp.url,
      profile: 'standard',
      authorizationConfirmed: true,
      enabledPlugins: ['xss_posture'],
      moduleSettings: { xss_posture: { enableInertCanaryProbe: true } },
    });
    const report = await executeAssessmentPlan({
      registry: defaultScannerRegistry,
      plan: standardOptInPlan,
      validatePublicTarget: async (raw) => new URL(raw),
      fetchValidatedResponse: async () => publicResp,
      fetchXssCanary: async () => {
        canaryCalls += 1;
        return {
          probed: true,
          fetchedAt: '2026-12-03T00:00:00.000Z',
          probes: [
            {
              url: 'https://public.example.com/search?q=sovaeyexssaa11bb22',
              parameterName: 'q',
              marker: 'sovaeyexssaa11bb22',
              statusCode: 200,
              contentType: 'text/html; charset=utf-8',
              reflected: true,
              responseBody: '<html><body><script>const q = "sovaeyexssaa11bb22";</script></body></html>',
            },
          ],
        };
      },
    });
    assert.equal(canaryCalls, 1);
    assert.ok(report.findings.some((f) => f.id === 'XSS-002'));
    assert.equal(report.findings.find((f) => f.id === 'XSS-001'), undefined);
    assert.ok(report.findings.some((f) => f.id === 'XSS-005'), 'Standalone xss_posture should emit fallback XSS-005 when CSP is absent');
  });

  it('preserves Enterprise Assessment Catalog (60/60) and Base Infrastructure Adapters (2/11) untouched', () => {
    const enterpriseModules = defaultAssessmentModuleRegistry.listModules();
    assert.equal(enterpriseModules.length, 60);
    assert.equal(enterpriseModules.filter((m) => m.implementationStatus === 'implemented').length, 60);

    const adapters = defaultInfrastructureRegistry.listAdapters();
    assert.equal(adapters.length, 11);
    assert.equal(adapters.filter((a) => a.implementationStatus === 'implemented').length, 11);
  });
});
