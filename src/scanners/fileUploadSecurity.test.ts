import test from 'node:test';
import assert from 'node:assert/strict';
import {
  fileUploadSecurityScanner,
  type ScannerExecutionContext,
  type ValidatedHttpResponse,
} from './index.ts';

function makeResponse(overrides: Partial<ValidatedHttpResponse> = {}): ValidatedHttpResponse {
  return {
    url: overrides.url ?? 'https://app.example.com/',
    statusCode: overrides.statusCode ?? 200,
    headers: overrides.headers ?? { 'content-type': 'text/html; charset=utf-8' },
    body: overrides.body ?? '<html><body><h1>App Home</h1></body></html>',
    contentType: overrides.contentType ?? 'text/html; charset=utf-8',
    fetchedAt: overrides.fetchedAt ?? '2026-12-03T12:00:00.000Z',
  };
}

function makeContext(
  overrides: Partial<ScannerExecutionContext> & { moduleSettings?: Record<string, unknown> } = {}
): ScannerExecutionContext {
  const primary = overrides.primaryResponse ?? makeResponse();
  return {
    target: overrides.target ?? {
      url: 'https://app.example.com/',
      parsedUrl: new URL('https://app.example.com/'),
      hostname: 'app.example.com',
      protocol: 'https:',
      allowedDomains: ['app.example.com'],
      authorizationConfirmed: true,
      isSandbox: false,
    },
    primaryResponse: primary,
    responses: overrides.responses ?? [primary],
    discoveredEndpoints: overrides.discoveredEndpoints ?? [],
    crawl: overrides.crawl ?? null,
    apiSpecification: overrides.apiSpecification ?? null,
    apiDiscovery: overrides.apiDiscovery ?? null,
    clientSourceEvidence: overrides.clientSourceEvidence ?? null,
    activeScannerIds: overrides.activeScannerIds ?? ['file_upload_security'],
    config: overrides.config ?? {
      profile: 'passive',
      passiveMode: true,
      readOnly: true,
      safeTestMode: true,
      maxDepth: 1,
      maxRequests: 5,
      requestTimeoutMs: 5000,
      moduleSettings: overrides.moduleSettings ?? {},
    },
    signal: overrides.signal ?? new AbortController().signal,
    log: () => {},
  };
}

test('file_upload_security (Stage 7G)', async (t) => {
  await t.test('declares strictly passive verified metadata and independent configuration schema', () => {
    assert.equal(fileUploadSecurityScanner.id, 'file_upload_security');
    assert.equal(fileUploadSecurityScanner.category, 'File Upload Security');
    assert.equal(fileUploadSecurityScanner.passiveOnly, true);
    assert.equal(fileUploadSecurityScanner.executionMode, 'passive');
    assert.equal(fileUploadSecurityScanner.completeness, 'verified');
    assert.equal(fileUploadSecurityScanner.riskLevel, 'Low');
    assert.equal(fileUploadSecurityScanner.enabledByDefault, true);
    assert.deepEqual(
      Object.keys(fileUploadSecurityScanner.configurationSchema).sort(),
      ['inspectHtmlForms', 'inspectOpenApiSpecs', 'inspectSourceEvidence', 'maxSpecBytes']
    );
  });

  await t.test('discovers multipart endpoints and flags dangerous/permissive MIME & extension policies (FILEUP-001)', async () => {
    const specYaml = `openapi: 3.0.3
info:
  title: File Service API
  version: 1.0.0
security:
  - BearerAuth: []
paths:
  /api/v1/uploads:
    post:
      requestBody:
        content:
          multipart/form-data:
            schema:
              type: object
              properties:
                file:
                  type: string
                  format: binary
            encoding:
              file:
                contentType: image/png, image/svg+xml, text/html
      responses:
        '201':
          description: Created
`;
    const res = await fileUploadSecurityScanner.execute(
      makeContext({ apiSpecification: { source: 'uploaded', rawContent: specYaml } })
    );
    const f1 = res.findings.find((f) => f.id === 'FILEUP-001');
    assert.ok(f1, 'Expected FILEUP-001');
    assert.equal(f1.severity, 'High');
    assert.equal(f1.result_status, 'warning');
    const dangerous = (f1.evidence as { dangerous_types_detected: string[] }).dangerous_types_detected;
    assert.ok(dangerous.includes('image/svg+xml'));
    assert.ok(dangerous.includes('text/html'));
    assert.equal(res.discoveredEndpoints?.some((e) => e.url.includes('/api/v1/uploads')), true);
  });

  await t.test('flags missing or excessive upload size constraints (FILEUP-002)', async () => {
    const specYaml = `openapi: 3.0.3
info:
  title: Large Upload API
  version: 1.0.0
security:
  - BearerAuth: []
paths:
  /api/v1/assets/upload:
    post:
      x-max-file-size: 500MB
      requestBody:
        content:
          multipart/form-data:
            schema:
              type: object
              properties:
                file:
                  type: string
                  format: binary
            encoding:
              file:
                contentType: image/png
      responses:
        '201':
          description: Created
`;
    const res = await fileUploadSecurityScanner.execute(
      makeContext({ apiSpecification: { source: 'uploaded', rawContent: specYaml } })
    );
    const f2 = res.findings.find((f) => f.id === 'FILEUP-002');
    assert.ok(f2, 'Expected FILEUP-002 for excessive 500MB limit');
    assert.equal(f2.severity, 'Medium');
    assert.equal(f2.result_status, 'warning');
  });

  await t.test('flags unconstrained filename/path parameters and unsafe originalname handling (FILEUP-003)', async () => {
    const specYaml = `openapi: 3.0.3
info:
  title: Docs Upload API
  version: 1.0.0
security:
  - BearerAuth: []
paths:
  /api/v1/documents/upload:
    post:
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
                destination:
                  type: string
      responses:
        '201':
          description: Created
`;
    const unsafeSource = `
      import multer from 'multer';
      import path from 'path';
      import fs from 'fs';
      const upload = multer({ dest: './public/uploads' });
      export function saveFile(req: any) {
        const target = path.join('/var/data/uploads', req.file.originalname);
        fs.writeFileSync(target, req.file.buffer);
      }
    `;
    const res = await fileUploadSecurityScanner.execute(
      makeContext({
        apiSpecification: { source: 'uploaded', rawContent: specYaml },
        clientSourceEvidence: { source: 'uploaded', filename: 'upload.ts', content: unsafeSource },
      })
    );
    const f3 = res.findings.find((f) => f.id === 'FILEUP-003');
    assert.ok(f3, 'Expected FILEUP-003');
    assert.equal(f3.severity, 'High');
    assert.equal(f3.result_status, 'warning');
    const f4 = res.findings.find((f) => f.id === 'FILEUP-004');
    assert.ok(f4, 'Expected FILEUP-004 for ./public/uploads webroot storage');
  });

  await t.test('detects public upload storage, direct retrieval exposure, and active Content-Type serving (FILEUP-004)', async () => {
    const retrievalResp = makeResponse({
      url: 'https://app.example.com/uploads/user-avatar.svg',
      statusCode: 200,
      headers: { 'content-type': 'image/svg+xml' },
      contentType: 'image/svg+xml',
      body: '<svg xmlns="http://www.w3.org/2000/svg"></svg>',
    });
    const res = await fileUploadSecurityScanner.execute(
      makeContext({ primaryResponse: retrievalResp, responses: [retrievalResp] })
    );
    const f4 = res.findings.find((f) => f.id === 'FILEUP-004');
    assert.ok(f4, 'Expected FILEUP-004 for active SVG served from /uploads without attachment/nosniff');
    assert.equal(f4.result_status, 'warning');
  });

  await t.test('detects unauthenticated upload operations and insecure HTML multipart forms (FILEUP-005)', async () => {
    const specYaml = `openapi: 3.0.3
info:
  title: Open Upload API
  version: 1.0.0
paths:
  /api/v1/public/upload:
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
      responses:
        '201':
          description: Created
`;
    const formResp = makeResponse({
      url: 'https://app.example.com/profile',
      body: `<form method="POST" action="http://app.example.com/upload" enctype="multipart/form-data">
        <input type="file" name="avatar" accept="*/*" />
        <button type="submit">Upload</button>
      </form>`,
    });
    const res = await fileUploadSecurityScanner.execute(
      makeContext({
        primaryResponse: formResp,
        responses: [formResp],
        apiSpecification: { source: 'uploaded', rawContent: specYaml },
      })
    );
    const f5 = res.findings.find((f) => f.id === 'FILEUP-005');
    assert.ok(f5, 'Expected FILEUP-005 for unauthenticated upload + HTTP/CSRF-less form');
    assert.equal(f5.severity, 'High');
    assert.equal(f5.result_status, 'fail');
    const f1 = res.findings.find((f) => f.id === 'FILEUP-001');
    assert.ok(f1, 'Expected FILEUP-001 for wildcard accept="*/*"');
  });

  await t.test('detects missing malware scanning and magic-byte content consistency indicators (FILEUP-006)', async () => {
    const specYaml = `openapi: 3.0.3
info:
  title: Partial Upload API
  version: 1.0.0
security:
  - BearerAuth: []
paths:
  /api/v1/avatar:
    post:
      x-max-file-size: 5MB
      requestBody:
        content:
          multipart/form-data:
            schema:
              type: object
              properties:
                file:
                  type: string
                  format: binary
            encoding:
              file:
                contentType: image/png, image/jpeg
      responses:
        '201':
          description: Uploaded
`;
    const res = await fileUploadSecurityScanner.execute(
      makeContext({ apiSpecification: { source: 'uploaded', rawContent: specYaml } })
    );
    assert.equal(res.findings.some((f) => f.id === 'FILEUP-001'), false);
    assert.equal(res.findings.some((f) => f.id === 'FILEUP-002'), false);
    assert.equal(res.findings.some((f) => f.id === 'FILEUP-005'), false);
    const f6 = res.findings.find((f) => f.id === 'FILEUP-006');
    assert.ok(f6, 'Expected FILEUP-006 when malware scan and magic-byte checks are absent');
    assert.equal(f6.severity, 'Low');
    assert.equal(f6.result_status, 'warning');
  });

  await t.test('produces zero risk findings on a hardened benign upload specification', async () => {
    const hardenedSpec = `openapi: 3.0.3
info:
  title: Hardened Upload API
  version: 1.0.0
security:
  - BearerAuth: []
paths:
  /api/v1/receipts/upload:
    post:
      summary: Upload PDF or PNG receipt
      description: Files are validated via magic bytes, quarantined for ClamAV malware scanning, renamed to UUIDv4, and stored in a private S3 bucket (max 5MB).
      x-max-file-size: 5MB
      x-malware-scan: clamav-quarantine
      x-magic-bytes-validation: true
      x-storage-visibility: private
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
                  pattern: '^[a-zA-Z0-9._-]{1,64}$'
            encoding:
              file:
                contentType: application/pdf, image/png
      responses:
        '201':
          description: Quarantined and stored privately
`;
    const res = await fileUploadSecurityScanner.execute(
      makeContext({ apiSpecification: { source: 'uploaded', rawContent: hardenedSpec } })
    );
    assert.deepEqual(
      res.findings,
      [],
      `Expected zero risk findings for hardened upload spec, got: ${res.findings.map((f) => f.id).join(', ')}`
    );
    assert.equal((res.metadata as Record<string, unknown>).upload_endpoints_found, 1);
    assert.equal((res.metadata as Record<string, unknown>).active_files_uploaded, 0);
  });

  await t.test('emits honest FILEUP-008 insufficient_evidence when no upload surface or config exists', async () => {
    const res = await fileUploadSecurityScanner.execute(makeContext());
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].id, 'FILEUP-008');
    assert.equal(res.findings[0].result_status, 'insufficient_evidence');
    assert.equal(res.findings[0].severity, 'Informational');
  });

  await t.test('safely rejects unsafe specs (FILEUP-007), redacts secrets, is deterministic, and honors toggles & abort', async () => {
    const secretKey = ["sk_live", "_1234567890abcdef1234567890"].join('');
    const unsafeSource = `
      const upload = multer({ dest: './public/uploads' }); // key=${secretKey}
    `;
    const ctx = makeContext({
      apiSpecification: { source: 'uploaded', rawContent: '{ bad yaml: [' },
      clientSourceEvidence: { source: 'uploaded', filename: 'up.ts', content: unsafeSource },
    });
    const r1 = await fileUploadSecurityScanner.execute(ctx);
    const r2 = await fileUploadSecurityScanner.execute(ctx);
    assert.deepEqual(r1.findings, r2.findings);
    assert.ok(r1.findings.some((f) => f.id === 'FILEUP-007'));
    assert.equal(JSON.stringify(r1.findings).includes(secretKey), false, 'Secret must be redacted');

    // Toggle inspectSourceEvidence: false suppresses source-derived FILEUP-004
    const toggled = await fileUploadSecurityScanner.execute(
      makeContext({
        clientSourceEvidence: { source: 'uploaded', filename: 'up.ts', content: unsafeSource },
        moduleSettings: { inspectSourceEvidence: false },
      })
    );
    assert.equal(toggled.findings.some((f) => f.id === 'FILEUP-004'), false);

    // AbortSignal
    const ac = new AbortController();
    ac.abort();
    const aborted = await fileUploadSecurityScanner.execute(
      makeContext({
        clientSourceEvidence: { source: 'uploaded', filename: 'up.ts', content: unsafeSource },
        signal: ac.signal,
      })
    );
    assert.deepEqual(aborted.findings, []);
  });
});
