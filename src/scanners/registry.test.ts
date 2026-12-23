import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AssessmentRequestError,
  DuplicateScannerError,
  EmptyScannerSelectionError,
  IMPLEMENTED_NATIVE_SCANNERS,
  InvalidScannerDefinitionError,
  SANDBOX_TARGET_URL,
  ScannerRegistry,
  computeFindingFingerprint,
  createDefaultScannerRegistry,
  deduplicateAndSortFindings,
  executeAssessmentPlan,
  normalizeFinding,
  prepareAssessmentPlan,
  securityHeadersScanner,
  sensitiveInfoExposureScanner,
  websocketSecurityScanner,
  type AuthorizedTargetContext,
  type ScannerExecutionContext,
  type ScannerPlugin,
  type ValidatedHttpResponse,
} from './index.ts';
import {
  buildFindingsTrendData,
  buildSideBySideDiffRows,
  compareScanEntries,
  computeSeverityCounts,
} from '../utils/assessmentUtils.ts';
import type { ScanHistoryEntry } from '../types/sovaeye.ts';

function makeMockTarget(url = 'https://app.example.test/'): AuthorizedTargetContext {
  const parsedUrl = new URL(url);
  return {
    url: parsedUrl.toString(),
    parsedUrl,
    hostname: parsedUrl.hostname.toLowerCase(),
    protocol: parsedUrl.protocol === 'https:' ? 'https:' : 'http:',
    allowedDomains: [parsedUrl.hostname.toLowerCase()],
    authorizationConfirmed: true,
    isSandbox: false,
  };
}

function makeMockResponse(
  overrides: Partial<ValidatedHttpResponse> = {}
): ValidatedHttpResponse {
  return {
    url: overrides.url ?? 'https://app.example.test/',
    statusCode: overrides.statusCode ?? 200,
    headers: overrides.headers ?? {},
    body: overrides.body ?? '<html><body>Hello</body></html>',
    contentType: overrides.contentType ?? 'text/html; charset=utf-8',
    fetchedAt: overrides.fetchedAt ?? '2026-11-26T12:00:00.000Z',
  };
}

function makeExecutionContext(
  response: ValidatedHttpResponse,
  opts: {
    targetUrl?: string;
    moduleSettings?: Record<string, unknown>;
    signal?: AbortSignal;
  } = {}
): ScannerExecutionContext {
  const target = makeMockTarget(opts.targetUrl ?? response.url);
  return {
    target,
    primaryResponse: response,
    responses: [response],
    discoveredEndpoints: [{ url: response.url, method: 'GET', source: 'target' }],
    crawl: null,
    config: {
      profile: 'passive',
      passiveMode: true,
      readOnly: true,
      safeTestMode: true,
      maxDepth: 1,
      maxRequests: 1,
      requestTimeoutMs: 9000,
      moduleSettings: opts.moduleSettings ?? {},
    },
    signal: opts.signal ?? new AbortController().signal,
    log: () => undefined,
  };
}

test('ScannerRegistry registers valid modules, enforces deterministic order, and exposes authoritative metadata', () => {
  const registry = createDefaultScannerRegistry();
  const modules = registry.listModules();

  assert.equal(modules.length, 19);
  const implemented = modules.filter((m) => m.implementationStatus === 'implemented');
  const planned = modules.filter((m) => m.implementationStatus === 'planned');

  assert.equal(implemented.length, 19);
  assert.deepEqual(
    implemented.map((m) => m.id),
    IMPLEMENTED_NATIVE_SCANNERS.map((s) => s.id)
  );
  assert.equal(
    implemented.every((m) => m.executable === true),
    true
  );

  assert.equal(planned.length, 0);

  // All 19 implemented modules are returned by get(); unknown IDs return undefined
  assert.equal(registry.get('security_headers')?.id, 'security_headers');
  assert.equal(registry.get('jwt_security')?.id, 'jwt_security');
  assert.equal(registry.get('api_security')?.id, 'api_security');
  assert.equal(registry.get('graphql_security')?.id, 'graphql_security');
  assert.equal(registry.get('sql_injection_posture')?.id, 'sql_injection_posture');
  assert.equal(registry.get('xss_posture')?.id, 'xss_posture');
  assert.equal(registry.get('command_injection_posture')?.id, 'command_injection_posture');
  assert.equal(registry.get('file_upload_security')?.id, 'file_upload_security');
  assert.equal(registry.get('nonexistent_module'), undefined);

  // API descriptor preserves legacy GUI compatibility fields alongside Stage 7A/7B fields
  const apiList = registry.listPluginApiDescriptors();
  assert.equal(apiList.length, 19);
  const hdrApi = apiList.find((p) => p.id === 'security_headers');
  assert.ok(hdrApi);
  assert.equal(hdrApi.name, 'security_headers');
  assert.equal(hdrApi.displayName, 'HTTP Security Headers');
  assert.equal(hdrApi.executable, true);
  assert.equal(hdrApi.implementationStatus, 'implemented');
  assert.equal(hdrApi.passiveOnly, true);
  assert.equal(hdrApi.riskLevel, 'Low');
  assert.equal(hdrApi.executionMode, 'passive');
  assert.deepEqual(hdrApi.supportedProfiles, ['passive', 'standard']);
});

test('ScannerRegistry rejects duplicate IDs and invalid scanner definitions', () => {
  const registry = new ScannerRegistry();
  registry.register(securityHeadersScanner);

  assert.throws(() => registry.register(securityHeadersScanner), DuplicateScannerError);

  assert.throws(
    () =>
      registry.registerPlanned({
        id: 'security_headers',
        name: 'Duplicate',
        description: 'Duplicate planned entry',
        category: 'HTTP Security Headers',
        version: '1.0.0',
        enabledByDefault: false,
        passiveOnly: true,
        supportedProfiles: ['passive'],
        riskLevel: 'Low',
        executionMode: 'passive',
        configurationSchema: {},
        implementationStatus: 'planned',
        source: 'Built-in',
      }),
    DuplicateScannerError
  );

  assert.throws(
    () =>
      registry.register({
        ...securityHeadersScanner,
        id: 'Invalid-ID!',
      }),
    InvalidScannerDefinitionError
  );

  assert.throws(
    () =>
      registry.register({
        ...securityHeadersScanner,
        id: 'missing_exec',
        execute: null as unknown as ScannerPlugin['execute'],
      }),
    InvalidScannerDefinitionError
  );

  assert.throws(
    () =>
      registry.register({
        ...securityHeadersScanner,
        id: 'bad_profile',
        supportedProfiles: [] as unknown as ScannerPlugin['supportedProfiles'],
      }),
    InvalidScannerDefinitionError
  );
});

test('ScannerRegistry validates module settings and rejects unknown modules or forbidden keys', () => {
  const registry = createDefaultScannerRegistry();

  const defaultResult = registry.validateModuleSettings('websocket_security', undefined);
  assert.equal(defaultResult.valid, true);
  assert.equal(defaultResult.normalized.maxFindingsPerPage, 3);

  const validOverride = registry.validateModuleSettings('websocket_security', {
    maxFindingsPerPage: 5,
  });
  assert.equal(validOverride.valid, true);
  assert.equal(validOverride.normalized.maxFindingsPerPage, 5);

  const outOfRange = registry.validateModuleSettings('websocket_security', {
    maxFindingsPerPage: 99,
  });
  assert.equal(outOfRange.valid, false);
  assert.ok(outOfRange.errors.some((e) => e.includes('<= 20')));

  const unknownKey = registry.validateModuleSettings('websocket_security', {
    injected: true,
  });
  assert.equal(unknownKey.valid, false);

  const protoPayload = JSON.parse('{"__proto__":{"polluted":true}}');
  const protoResult = registry.validateModuleSettings('websocket_security', protoPayload);
  assert.equal(protoResult.valid, false);

  const unknownMod = registry.validateModuleSettings('does_not_exist', {});
  assert.equal(unknownMod.valid, false);
  assert.ok(unknownMod.errors[0].includes('Unknown scanner module'));
});

test('ScannerRegistry resolves enabled modules, reports unknown/unavailable IDs, and rejects zero enabled scanners', () => {
  const registry = createDefaultScannerRegistry();

  const resolved = registry.resolveEnabledModules({
    profile: 'passive',
    disabledModuleIds: ['sensitive_info_exposure', 'unknown_fake_scanner'],
  });

  assert.deepEqual(
    resolved.executableModules.map((m) => m.id),
    IMPLEMENTED_NATIVE_SCANNERS.map((s) => s.id).filter(
      (id) => id !== 'sensitive_info_exposure'
    )
  );
  assert.deepEqual(resolved.disabledIds, ['sensitive_info_exposure']);
  assert.deepEqual(resolved.unknownIds, ['unknown_fake_scanner']);
  assert.equal(resolved.unavailableIds.length, 0);

  assert.throws(
    () =>
      registry.resolveEnabledModules({
        profile: 'passive',
        disabledModuleIds: IMPLEMENTED_NATIVE_SCANNERS.map((s) => s.id),
      }),
    EmptyScannerSelectionError
  );
});

test('Orchestrator excludes disabled scanners BEFORE execution and never calls disabled scanner execute()', async () => {
  const registry = new ScannerRegistry();
  let executedCount = 0;
  let disabledExecutedCount = 0;

  const activeSpy: ScannerPlugin = {
    ...securityHeadersScanner,
    execute(ctx) {
      executedCount += 1;
      return securityHeadersScanner.execute(ctx);
    },
  };

  const disabledSpy: ScannerPlugin = {
    ...sensitiveInfoExposureScanner,
    execute(ctx) {
      disabledExecutedCount += 1;
      return sensitiveInfoExposureScanner.execute(ctx);
    },
  };

  registry.register(activeSpy);
  registry.register(disabledSpy);

  const plan = prepareAssessmentPlan(registry, {
    targetUrl: 'https://app.example.test/',
    profile: 'passive',
    authorizationConfirmed: true,
    disabledPlugins: ['sensitive_info_exposure'],
  });

  const report = await executeAssessmentPlan({
    registry,
    plan,
    validatePublicTarget: async (raw) => new URL(raw),
    fetchValidatedResponse: async () =>
      makeMockResponse({
        headers: { 'x-powered-by': 'Express 4.21' },
      }),
  });

  assert.equal(executedCount, 1);
  assert.equal(disabledExecutedCount, 0);
  assert.deepEqual(report.scan_statistics.scanners_executed, ['security_headers']);
  assert.deepEqual(report.scan_statistics.scanners_skipped, ['sensitive_info_exposure']);
  assert.equal(
    report.findings.some((f) => f.scanner_name === 'sensitive_info_exposure'),
    false
  );
});

test('Orchestrator rejects zero-enabled-scanner assessments BEFORE target safety validation or network fetch', async () => {
  const registry = createDefaultScannerRegistry();
  let safetyCalled = false;
  let fetchCalled = false;

  const runPipeline = async (payload: Parameters<typeof prepareAssessmentPlan>[1]) => {
    const plan = prepareAssessmentPlan(registry, payload);
    return executeAssessmentPlan({
      registry,
      plan,
      validatePublicTarget: async (raw) => {
        safetyCalled = true;
        return new URL(raw);
      },
      fetchValidatedResponse: async () => {
        fetchCalled = true;
        return makeMockResponse();
      },
    });
  };

  await assert.rejects(
    () =>
      runPipeline({
        targetUrl: 'https://app.example.test/',
        profile: 'passive',
        authorizationConfirmed: true,
        disabledPlugins: IMPLEMENTED_NATIVE_SCANNERS.map((s) => s.id),
      }),
    (err: unknown) =>
      err instanceof AssessmentRequestError &&
      err.statusCode === 400 &&
      err.code === 'EMPTY_SCANNER_SELECTION'
  );

  // Confirm missing authorization is rejected with 403 before scanner resolution or fetch
  await assert.rejects(
    () =>
      runPipeline({
        targetUrl: 'https://app.example.test/',
        profile: 'passive',
        authorizationConfirmed: false,
      }),
    (err: unknown) =>
      err instanceof AssessmentRequestError &&
      err.statusCode === 403 &&
      err.code === 'AUTHORIZATION_REQUIRED'
  );

  assert.equal(safetyCalled, false);
  assert.equal(fetchCalled, false);
});

test('Orchestrator honors AbortSignal and halts remaining scanners after cancellation', async () => {
  const registry = new ScannerRegistry();
  const abortController = new AbortController();
  let secondScannerRan = false;

  registry.register({
    ...securityHeadersScanner,
    execute(ctx) {
      abortController.abort();
      return securityHeadersScanner.execute(ctx);
    },
  });
  registry.register({
    ...sensitiveInfoExposureScanner,
    execute(ctx) {
      secondScannerRan = true;
      return sensitiveInfoExposureScanner.execute(ctx);
    },
  });

  const plan = prepareAssessmentPlan(registry, {
    targetUrl: 'https://app.example.test/',
    profile: 'passive',
    authorizationConfirmed: true,
  });

  const report = await executeAssessmentPlan({
    registry,
    plan,
    validatePublicTarget: async (raw) => new URL(raw),
    fetchValidatedResponse: async () =>
      makeMockResponse({ headers: { 'x-powered-by': 'Express' } }),
    signal: abortController.signal,
  });

  assert.equal(secondScannerRan, false);
  assert.deepEqual(report.scan_statistics.scanners_executed, ['security_headers']);
});

test('Migrated security_headers scanner detects expected missing/weak headers and passes hardened responses', async () => {
  const weakResp = makeMockResponse({
    url: 'https://app.example.test/',
    headers: {
      'content-type': 'text/html',
      'access-control-allow-origin': '*',
      'access-control-allow-credentials': 'true',
    },
  });
  const weakResult = await securityHeadersScanner.execute(makeExecutionContext(weakResp));
  const weakIds = weakResult.findings.map((f) => f.id);
  assert.deepEqual(
    weakIds.sort(),
    ['HDR-001', 'HDR-003', 'HDR-004', 'HDR-005', 'HDR-006', 'HDR-009'].sort()
  );

  const permissiveCspResp = makeMockResponse({
    url: 'https://app.example.test/',
    headers: {
      'content-security-policy': "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
    },
  });
  const permissiveResult = await securityHeadersScanner.execute(
    makeExecutionContext(permissiveCspResp)
  );
  assert.deepEqual(
    permissiveResult.findings.map((f) => f.id),
    ['HDR-002']
  );

  const hardenedResp = makeMockResponse({
    url: 'https://app.example.test/',
    headers: {
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'strict-origin-when-cross-origin',
    },
  });
  const hardenedResult = await securityHeadersScanner.execute(makeExecutionContext(hardenedResp));
  assert.equal(hardenedResult.findings.length, 0);
});

test('Migrated sensitive_info_exposure scanner detects X-Powered-By and stays silent when absent', async () => {
  const exposed = await sensitiveInfoExposureScanner.execute(
    makeExecutionContext(
      makeMockResponse({
        headers: { 'x-powered-by': 'Express 4.21' },
      })
    )
  );
  assert.equal(exposed.findings.length, 1);
  assert.equal(exposed.findings[0].id, 'EXP-HDR-001');
  assert.equal(exposed.findings[0].evidence['x-powered-by'], 'Express 4.21');

  const clean = await sensitiveInfoExposureScanner.execute(
    makeExecutionContext(makeMockResponse({ headers: { server: 'nginx' } }))
  );
  assert.equal(clean.findings.length, 0);
});

test('Migrated websocket_security scanner detects ws:// references, respects maxFindingsPerPage, and ignores wss://', async () => {
  const body = `
    <script>
      const a = "ws://app.example.test/one";
      const b = "ws://app.example.test/two";
      const c = "wss://app.example.test/secure";
      const d = "ws://app.example.test/three";
      const e = "ws://app.example.test/four";
    </script>
  `;
  const result = await websocketSecurityScanner.execute(
    makeExecutionContext(makeMockResponse({ body }), {
      moduleSettings: { maxFindingsPerPage: 2 },
    })
  );

  assert.equal(result.findings.length, 2);
  assert.equal(
    result.findings.every((f) => f.id === 'WS-TLS-001' && f.affected_url.startsWith('ws://')),
    true
  );
  assert.equal(result.discoveredEndpoints?.length, 5);
});

test('Finding normalization computes deterministic fingerprints, deduplicates, and preserves Stage 8 compatibility', async () => {
  const f1 = normalizeFinding(
    {
      id: 'HDR-001',
      title: 'Missing Content-Security-Policy (CSP) Header',
      severity: 'Medium',
      status: 'Confirmed',
      confidence: 'High',
      affected_url: 'https://app.example.test/',
      summary: 'No CSP header.',
      evidence: { observed_headers: [] },
      business_impact: 'Reduced browser defense-in-depth.',
      remediation: 'Add CSP.',
      references: ['https://owasp.org/'],
      cvss_score: 5.3,
    },
    securityHeadersScanner,
    '2026-11-26T12:00:00.000Z'
  );

  const f1Dup = normalizeFinding(
    {
      id: 'HDR-001',
      title: 'Missing Content-Security-Policy (CSP) Header',
      severity: 'Medium',
      status: 'Confirmed',
      confidence: 'High',
      affected_url: 'https://app.example.test/',
      summary: 'No CSP header.',
      evidence: { observed_headers: [] },
      business_impact: 'Reduced browser defense-in-depth.',
      remediation: 'Add CSP.',
      references: ['https://owasp.org/'],
      cvss_score: 5.3,
    },
    securityHeadersScanner,
    '2026-11-26T12:00:01.000Z'
  );

  assert.equal(f1.scanner_name, 'security_headers');
  assert.equal(f1.module_id, 'security_headers');
  assert.equal(f1.module_version, '1.0.0');
  assert.equal(f1.fingerprint.length, 16);
  assert.equal(
    f1.fingerprint,
    computeFindingFingerprint({
      id: f1.id,
      category: f1.category,
      title: f1.title,
      affected_url: f1.affected_url,
      scanner_name: f1.scanner_name,
    })
  );
  assert.equal(deduplicateAndSortFindings([f1, f1Dup]).length, 1);

  // Verify full orchestrator sandbox report integrates cleanly with existing Stage 8/GUI utilities
  const registry = createDefaultScannerRegistry();
  const plan1 = prepareAssessmentPlan(registry, {
    targetUrl: SANDBOX_TARGET_URL,
    profile: 'passive',
    authorizationConfirmed: true,
  });
  const report1 = await executeAssessmentPlan({
    registry,
    plan: plan1,
    validatePublicTarget: async () => {
      throw new Error('Sandbox must not invoke public DNS validator');
    },
    fetchValidatedResponse: async () => {
      throw new Error('Sandbox must not invoke outbound network fetch');
    },
  });

  assert.deepEqual(
    report1.scan_statistics.scanners_executed,
    IMPLEMENTED_NATIVE_SCANNERS.map((s) => s.id)
  );
  assert.equal(report1.scan_statistics.scanners_unavailable?.length, 0);
  assert.equal(report1.scan_statistics.requests_sent, 0);
  assert.deepEqual(
    computeSeverityCounts(report1.findings),
    report1.scan_statistics.severity_counts
  );

  const plan2 = prepareAssessmentPlan(registry, {
    targetUrl: SANDBOX_TARGET_URL,
    profile: 'passive',
    authorizationConfirmed: true,
    disabledPlugins: ['websocket_security'],
  });
  const report2 = await executeAssessmentPlan({
    registry,
    plan: plan2,
    validatePublicTarget: async () => {
      throw new Error('Sandbox must not invoke public DNS validator');
    },
    fetchValidatedResponse: async () => {
      throw new Error('Sandbox must not invoke outbound network fetch');
    },
  });

  const history: ScanHistoryEntry[] = [
    {
      id: 'scan-1',
      recordedAt: '2026-11-26T10:00:00.000Z',
      trigger: 'Manual',
      report: report1,
    },
    {
      id: 'scan-2',
      recordedAt: '2026-11-26T11:00:00.000Z',
      trigger: 'Manual',
      report: report2,
    },
  ];

  const diff = compareScanEntries(history[0], history[1]);
  assert.equal(
    diff.resolvedFindings.some((f) => f.id === 'WS-TLS-001'),
    true
  );
  const rows = buildSideBySideDiffRows(history[0], history[1]);
  assert.ok(rows.some((r) => r.findingId === 'WS-TLS-001' && r.status === 'resolved'));
  const trend = buildFindingsTrendData(history);
  assert.equal(trend.length, 2);
  assert.equal(trend[0].high - trend[1].high, 1);
});
