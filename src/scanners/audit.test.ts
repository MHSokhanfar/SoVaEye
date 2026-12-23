import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import {
  IMPLEMENTED_NATIVE_SCANNERS,
  PLANNED_SCANNER_MODULES,
  SANDBOX_TARGET_URL,
  ScannerRegistry,
  createDefaultScannerRegistry,
  executeAssessmentPlan,
  prepareAssessmentPlan,
  securityHeadersScanner,
  type ScannerPlugin,
} from './index.ts';
import { BUILTIN_MODULES, buildBaselineHistory } from '../utils/assessmentUtils.ts';
import { SafeNetworkError, resolveAndValidateTarget } from '../network/safeHttpClient.ts';
import {
  defaultAssessmentModuleRegistry,
  defaultInfrastructureRegistry,
} from '../infrastructure/index.ts';

test('Audit 1: Web/API Scanner catalog reconciles cleanly (19 verified, 0 incomplete, 0 planned = 19 total)', () => {
  const registry = createDefaultScannerRegistry();
  const apiDescriptors = registry.listPluginApiDescriptors();

  assert.equal(apiDescriptors.length, 19);
  assert.equal(IMPLEMENTED_NATIVE_SCANNERS.length, 19);
  assert.equal(PLANNED_SCANNER_MODULES.length, 0);

  const uniqueIds = new Set(apiDescriptors.map((p) => p.id));
  assert.equal(uniqueIds.size, 19);

  const verified = apiDescriptors.filter(
    (p) => p.auditClassification === 'implemented_and_verified'
  );
  const incomplete = apiDescriptors.filter(
    (p) => p.auditClassification === 'implemented_but_incomplete'
  );
  const regNotExec = apiDescriptors.filter(
    (p) => p.auditClassification === 'registered_but_not_executable'
  );
  const planned = apiDescriptors.filter((p) => p.auditClassification === 'planned');

  assert.equal(verified.length, 19);
  assert.equal(incomplete.length, 0);
  assert.equal(regNotExec.length, 0);
  assert.equal(planned.length, 0);

  for (const id of [
    'security_headers',
    'sensitive_info_exposure',
    'websocket_security',
    'api_security',
    'graphql_security',
    'sql_injection_posture',
    'xss_posture',
    'command_injection_posture',
    'file_upload_security',
  ]) {
    const item = apiDescriptors.find((p) => p.id === id);
    assert.ok(item, `Expected ${id} in catalog`);
    assert.equal(item.executable, true);
    assert.equal(item.implementationStatus, 'implemented');
    assert.equal(item.completeness, 'verified');
    assert.equal(item.auditClassification, 'implemented_and_verified');
  }

  // Verify exact ordering: #13-#19 verified (dns, api, graphql, sqli, xss, cmdi, file_upload)
  assert.equal(apiDescriptors[12]?.id, 'dns_security_posture');
  assert.equal(apiDescriptors[13]?.id, 'api_security');
  assert.equal(apiDescriptors[14]?.id, 'graphql_security');
  assert.equal(apiDescriptors[15]?.id, 'sql_injection_posture');
  assert.equal(apiDescriptors[16]?.id, 'xss_posture');
  assert.equal(apiDescriptors[17]?.id, 'command_injection_posture');
  assert.equal(apiDescriptors[18]?.id, 'file_upload_security');
  assert.equal(
    apiDescriptors.every((p) => p.executable && p.completeness === 'verified'),
    true
  );
});

test('Audit 2: Legacy static BUILTIN_MODULES and baseline history align with canonical 19-module Web/API catalog', () => {
  const registryIds = createDefaultScannerRegistry()
    .listPluginApiDescriptors()
    .map((p) => p.id);

  assert.equal(BUILTIN_MODULES.length, 19);
  assert.deepEqual(
    BUILTIN_MODULES.map((m) => m.name),
    registryIds
  );

  const history = buildBaselineHistory();
  assert.equal(history.length, 3);
  for (const entry of history) {
    assert.equal(entry.report.scan_statistics.scanners_executed.length, 19);
    assert.equal(entry.report.scan_statistics.scanners_unavailable?.length, 0);
  }
});

test('Audit 3: Orchestrator isolates per-scanner exceptions into scanners_failed without aborting healthy scanners', async () => {
  const registry = new ScannerRegistry();
  const failingScanner: ScannerPlugin = {
    ...securityHeadersScanner,
    id: 'faulty_test_scanner',
    name: 'Faulty Test Scanner',
    execute() {
      throw new Error('Unexpected parser crash\n    at internalStackLine:42');
    },
  };

  registry.register(failingScanner);
  registry.register(securityHeadersScanner);

  const plan = prepareAssessmentPlan(registry, {
    targetUrl: SANDBOX_TARGET_URL,
    profile: 'passive',
    authorizationConfirmed: true,
  });

  const logs: Array<{ level: string; message: string }> = [];
  const report = await executeAssessmentPlan({
    registry,
    plan,
    validatePublicTarget: async () => new URL(SANDBOX_TARGET_URL),
    fetchValidatedResponse: async () => {
      throw new Error('Sandbox must not make network calls');
    },
    log: (level, _stage, message) => logs.push({ level, message }),
  });

  assert.deepEqual(report.scan_statistics.scanners_executed, ['security_headers']);
  assert.equal(report.scan_statistics.scanners_failed?.length, 1);
  assert.equal(report.scan_statistics.scanners_failed?.[0].id, 'faulty_test_scanner');
  assert.equal(report.scan_statistics.scanners_failed?.[0].error, 'Unexpected parser crash');
  assert.equal(report.scan_statistics.scanner_outcomes?.faulty_test_scanner, 'failed');
  assert.equal(report.scan_statistics.scanner_outcomes?.security_headers, 'executed');
  assert.ok(report.findings.some((f) => f.scanner_name === 'security_headers'));
  assert.ok(logs.some((l) => l.level === 'error' && l.message.includes('faulty_test_scanner')));
});

test('Audit 4: Sandbox assessment populates incomplete, insufficient_evidence, disabled, and planned scanner outcomes accurately', async () => {
  const registry = createDefaultScannerRegistry();
  const plan = prepareAssessmentPlan(registry, {
    targetUrl: SANDBOX_TARGET_URL,
    profile: 'passive',
    authorizationConfirmed: true,
    disabledPlugins: ['cookie_security'],
  });

  const report = await executeAssessmentPlan({
    registry,
    plan,
    validatePublicTarget: async () => {
      throw new Error('Sandbox must not invoke DNS validator');
    },
    fetchValidatedResponse: async () => {
      throw new Error('Sandbox must not invoke HTTP fetch');
    },
  });

  assert.equal(report.scan_statistics.scanners_failed?.length, 0);
  assert.deepEqual(report.scan_statistics.scanners_disabled, ['cookie_security']);
  assert.deepEqual(report.scan_statistics.scanners_profile_skipped, []);
  assert.deepEqual(
    report.scan_statistics.scanners_insufficient_evidence?.slice().sort(),
    [
      'api_security',
      'command_injection_posture',
      'dns_security_posture',
      'file_upload_security',
      'graphql_security',
      'sql_injection_posture',
      'tls_certificate_security',
      'xss_posture',
    ]
  );

  const outcomes = report.scan_statistics.scanner_outcomes!;
  assert.equal(outcomes.cookie_security, 'disabled_by_operator');
  assert.equal(outcomes.security_headers, 'executed');
  assert.equal(outcomes.sensitive_info_exposure, 'executed');
  assert.equal(outcomes.websocket_security, 'executed');
  assert.equal(outcomes.tls_certificate_security, 'insufficient_evidence');
  assert.equal(outcomes.dns_security_posture, 'insufficient_evidence');
  assert.equal(outcomes.api_security, 'insufficient_evidence');
  assert.equal(outcomes.graphql_security, 'insufficient_evidence');
  assert.equal(outcomes.sql_injection_posture, 'insufficient_evidence');
  assert.equal(outcomes.xss_posture, 'insufficient_evidence');
  assert.equal(outcomes.command_injection_posture, 'insufficient_evidence');
  assert.equal(outcomes.file_upload_security, 'insufficient_evidence');
  assert.equal(outcomes.jwt_security, 'executed');
});

test('Audit 5: Stage 7C safety invariants — scanners make zero direct network calls and safeHttpClient blocks SSRF targets', async () => {
  const scannersDir = path.resolve(process.cwd(), 'src/scanners');
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.test.ts')) files.push(full);
    }
  };
  walk(scannersDir);

  const forbiddenPatterns = [
    /\bfetch\s*\(/,
    /\bhttps?\.request\s*\(/,
    /\bnet\.connect\s*\(/,
    /\btls\.connect\s*\(/,
    /\bdns\.(lookup|resolve)/,
  ];

  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    for (const pat of forbiddenPatterns) {
      assert.equal(
        pat.test(content),
        false,
        `Scanner code '${path.relative(process.cwd(), file)}' must not match ${pat}`
      );
    }
  }

  for (const blockedUrl of [
    'http://127.0.0.1/',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.1/admin',
    'ftp://example.com/',
  ]) {
    await assert.rejects(
      () => resolveAndValidateTarget(blockedUrl),
      (err: unknown) => err instanceof SafeNetworkError
    );
  }
});

test('Audit 6: Enterprise (60/60) and Infrastructure Base Adapters (11/11) remain separate and intact', () => {
  const enterpriseMetrics = defaultAssessmentModuleRegistry.getMetrics();
  assert.equal(enterpriseMetrics.totalCatalogModules, 60);
  assert.equal(enterpriseMetrics.operationalModuleCount, 60);
  assert.equal(enterpriseMetrics.plannedModules, 0);
  assert.equal(enterpriseMetrics.partialModules, 0);
  assert.equal(enterpriseMetrics.unsupportedModules, 0);

  const adapters = defaultInfrastructureRegistry.listAdapters();
  assert.equal(adapters.length, 11);
  assert.equal(adapters.filter((a) => a.executable).length, 11);
  assert.equal(adapters.filter((a) => a.implementationStatus === 'planned').length, 0);
});
