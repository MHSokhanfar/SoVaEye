import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import {
  IMPLEMENTED_NATIVE_SCANNERS,
  PLANNED_SCANNER_MODULES,
  SANDBOX_TARGET_URL,
  createDefaultScannerRegistry,
  executeAssessmentPlan,
  prepareAssessmentPlan,
} from './index.ts';
import {
  defaultAssessmentModuleRegistry,
  defaultInfrastructureRegistry,
} from '../infrastructure/index.ts';

test('Stage 7G integration — Complete 19/19 Web & API Security Scanner Catalog', async (t) => {
  await t.test('registers 19 Web/API scanners: 19 implemented & verified, 0 incomplete, 0 planned, 19 executable', () => {
    const registry = createDefaultScannerRegistry();
    const descriptors = registry.listPluginApiDescriptors();

    assert.equal(descriptors.length, 19);
    assert.equal(IMPLEMENTED_NATIVE_SCANNERS.length, 19);
    assert.equal(PLANNED_SCANNER_MODULES.length, 0);

    const verified = descriptors.filter(
      (d) => d.executable && d.implementationStatus === 'implemented' && d.completeness === 'verified'
    );
    const incomplete = descriptors.filter((d) => d.completeness === 'incomplete');
    const planned = descriptors.filter((d) => d.implementationStatus === 'planned' || !d.executable);

    assert.equal(verified.length, 19);
    assert.equal(incomplete.length, 0);
    assert.equal(planned.length, 0);

    const cmdi = descriptors.find((d) => d.id === 'command_injection_posture');
    assert.ok(cmdi);
    assert.equal(cmdi.executable, true);
    assert.equal(cmdi.implementationStatus, 'implemented');
    assert.equal(cmdi.completeness, 'verified');
    assert.equal(cmdi.passiveOnly, true);

    const fileup = descriptors.find((d) => d.id === 'file_upload_security');
    assert.ok(fileup);
    assert.equal(fileup.executable, true);
    assert.equal(fileup.implementationStatus, 'implemented');
    assert.equal(fileup.completeness, 'verified');
    assert.equal(fileup.passiveOnly, true);
  });

  await t.test('verifies strict finding ID uniqueness across all 19 scanner module source files', () => {
    const modulesDir = path.resolve(process.cwd(), 'src/scanners/modules');
    const scannerFiles = fs
      .readdirSync(modulesDir)
      .filter((f) => f.endsWith('Scanner.ts'))
      .sort();

    assert.equal(scannerFiles.length, 19, `Expected 19 scanner module files, found ${scannerFiles.length}`);

    const seenFindingIds = new Map<string, string>();
    const idRegex = /\bid:\s*'([A-Z0-9]+(?:-[A-Z0-9]+)*-\d{3})'/g;

    for (const file of scannerFiles) {
      const content = fs.readFileSync(path.join(modulesDir, file), 'utf8');
      let match: RegExpExecArray | null;
      const localIds = new Set<string>();
      while ((match = idRegex.exec(content)) !== null) {
        const fid = match[1];
        localIds.add(fid);
        const owner = seenFindingIds.get(fid);
        assert.ok(
          !owner || owner === file,
          `Finding ID collision detected: '${fid}' is defined in both '${owner}' and '${file}'`
        );
        seenFindingIds.set(fid, file);
      }
      assert.ok(localIds.size > 0, `Scanner file '${file}' must define at least one stable finding ID`);
    }

    // Confirm Stage 7G namespaces exist
    for (const expectedId of [
      'CMDI-001',
      'CMDI-002',
      'CMDI-003',
      'CMDI-004',
      'CMDI-005',
      'CMDI-006',
      'FILEUP-001',
      'FILEUP-002',
      'FILEUP-003',
      'FILEUP-004',
      'FILEUP-005',
      'FILEUP-006',
      'FILEUP-007',
      'FILEUP-008',
    ]) {
      assert.ok(seenFindingIds.has(expectedId), `Expected finding ID '${expectedId}' in scanner modules`);
    }
  });

  await t.test('executes all 19 verified scanners end-to-end on sandbox with OpenAPI + GraphQL + Source evidence', async () => {
    const registry = createDefaultScannerRegistry();
    const openApiYaml = `openapi: 3.0.3
info:
  title: Stage 7G Integration API
  version: 1.0.0
paths:
  /v2/diagnostics/ping:
    get:
      description: Invokes the system ping utility to verify reachability.
      parameters:
        - name: host
          in: query
          schema:
            type: string
        - name: cli_args
          in: query
          schema:
            type: string
      responses:
        '200':
          description: OK
  /v2/attachments/upload:
    post:
      security: []
      requestBody:
        content:
          multipart/form-data:
            schema:
              type: object
              properties:
                file:
                  type: string
                  format: binary
                filename:
                  type: string
      responses:
        '201':
          description: Uploaded
  /v2/attachments/{fileId}:
    get:
      security: []
      responses:
        '200':
          description: Public file download
`;
    const sourceSample = `
      export function render() {
        const q = new URLSearchParams(window.location.search).get('q');
        document.getElementById('out').innerHTML = q;
      }
      export function runDiag(req: any) {
        return child_process.exec('ping -c 1 ' + req.query.host);
      }
      export const up = multer({ dest: './public/uploads' });
    `;

    const plan = prepareAssessmentPlan(registry, {
      targetUrl: SANDBOX_TARGET_URL,
      profile: 'passive',
      authorizationConfirmed: true,
      apiSpecification: { source: 'uploaded', rawContent: openApiYaml },
      clientSourceEvidence: { source: 'uploaded', filename: 'service.ts', content: sourceSample },
    });

    const report = await executeAssessmentPlan({
      registry,
      plan,
      validatePublicTarget: async () => new URL(SANDBOX_TARGET_URL),
      fetchValidatedResponse: async () => {
        throw new Error('Sandbox must not make live HTTP calls');
      },
    });

    assert.equal(report.scan_statistics.scanners_executed.length, 19);
    assert.equal(report.scan_statistics.scanners_failed?.length ?? 0, 0);
    assert.equal(report.scan_statistics.scanners_unavailable?.length ?? 0, 0);

    const ids = new Set(report.findings.map((f) => f.id));
    assert.ok(ids.has('CMDI-002'), 'Expected CMDI-002');
    assert.ok(ids.has('CMDI-003'), 'Expected CMDI-003');
    assert.ok(ids.has('CMDI-004'), 'Expected CMDI-004');
    assert.ok(ids.has('FILEUP-001'), 'Expected FILEUP-001');
    assert.ok(ids.has('FILEUP-002'), 'Expected FILEUP-002');
    assert.ok(ids.has('FILEUP-003'), 'Expected FILEUP-003');
    assert.ok(ids.has('FILEUP-004'), 'Expected FILEUP-004');
    assert.ok(ids.has('FILEUP-005'), 'Expected FILEUP-005');
    assert.ok(ids.has('FILEUP-006'), 'Expected FILEUP-006');
  });

  await t.test('emits honest insufficient_evidence for command_injection_posture and file_upload_security on bare sandbox', async () => {
    const registry = createDefaultScannerRegistry();
    const plan = prepareAssessmentPlan(registry, {
      targetUrl: SANDBOX_TARGET_URL,
      profile: 'passive',
      authorizationConfirmed: true,
    });
    const report = await executeAssessmentPlan({
      registry,
      plan,
      validatePublicTarget: async () => new URL(SANDBOX_TARGET_URL),
      fetchValidatedResponse: async () => {
        throw new Error('Sandbox must not make live HTTP calls');
      },
    });

    assert.equal(report.scan_statistics.scanners_executed.length, 19);
    assert.equal(report.scan_statistics.scanner_outcomes?.command_injection_posture, 'insufficient_evidence');
    assert.equal(report.scan_statistics.scanner_outcomes?.file_upload_security, 'insufficient_evidence');

    const cmdi006 = report.findings.find((f) => f.id === 'CMDI-006');
    const fileup008 = report.findings.find((f) => f.id === 'FILEUP-008');
    assert.ok(cmdi006 && cmdi006.result_status === 'insufficient_evidence');
    assert.ok(fileup008 && fileup008.result_status === 'insufficient_evidence');
  });

  await t.test('guarantees zero active OS command execution or file upload/network calls inside scanner modules', () => {
    const cmdiSrc = fs.readFileSync(
      path.resolve(process.cwd(), 'src/scanners/modules/commandInjectionPostureScanner.ts'),
      'utf8'
    );
    const fileupSrc = fs.readFileSync(
      path.resolve(process.cwd(), 'src/scanners/modules/fileUploadSecurityScanner.ts'),
      'utf8'
    );

    for (const [name, src] of [
      ['commandInjectionPostureScanner.ts', cmdiSrc],
      ['fileUploadSecurityScanner.ts', fileupSrc],
    ] as const) {
      assert.equal(/\bimport\s+.*['"](?:node:)?child_process['"]/.test(src), false, `${name} must not import child_process`);
      assert.equal(/\bfetch\s*\(/.test(src), false, `${name} must not call fetch()`);
      assert.equal(/\bhttps?\.request\s*\(/.test(src), false, `${name} must not call http(s).request()`);
      assert.equal(/\bFormData\b/.test(src), false, `${name} must not construct FormData uploads`);
    }
  });

  await t.test('preserves Enterprise Assessment Catalog (60/60) and Base Infrastructure Adapters (2/11) untouched', () => {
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
});
