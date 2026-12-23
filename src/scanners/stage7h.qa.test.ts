import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  IMPLEMENTED_NATIVE_SCANNERS,
  defaultScannerRegistry,
  executeAssessmentPlan,
  prepareAssessmentPlan,
  ScannerRegistry,
  deduplicateAndSortFindings,
  normalizeFinding,
  summarizeSeverityCounts,
  type AuthorizedTargetContext,
  type DnsSecuritySnapshot,
  type HttpMethodsSnapshot,
  type ScannerPlugin,
  type SecurityTxtSnapshot,
  type TlsCertificateSnapshot,
  type ValidatedHttpResponse,
} from './index.ts';
import { cookieSecurityScanner } from './modules/cookieSecurityScanner.ts';
import {
  SpecValidationError,
  parseUntrustedStructuredSpec,
  redactSecretsDeep,
  redactSecretsInString,
  redactUrlSecrets,
  resolveLocalJsonPointer,
  sanitizeUntrustedObject,
  validateLocalRefOnly,
} from './modules/specSafety.ts';
import { renderReportHtml, sanitizeReportForExport } from './reportExport.ts';
import {
  SafeNetworkError,
  resolveAndValidateTarget,
  safeHttpRequest,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
} from '../network/safeHttpClient.ts';
import {
  defaultAssessmentModuleRegistry,
  defaultInfrastructureRegistry,
} from '../infrastructure/index.ts';

const VALID_RESULT_STATUSES = new Set([
  'pass',
  'fail',
  'warning',
  'insufficient_evidence',
  'not_applicable',
]);

function makeRichResponse(url = 'https://qa.example.com/'): ValidatedHttpResponse {
  return {
    url,
    statusCode: 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      server: 'nginx/1.24.0',
      'x-powered-by': 'Express 4.21',
      'access-control-allow-origin': '*',
      'access-control-allow-credentials': 'true',
      'set-cookie': 'session_id=abc1234567890; Path=/',
    },
    setCookieHeaders: ['session_id=abc1234567890; Path=/'],
    body: `<!doctype html>
<html>
<body>
  <form action="http://qa.example.com/login" method="GET">
    <input type="text" name="username" />
    <input type="password" name="password" />
  </form>
  <form action="/upload" method="POST" enctype="multipart/form-data">
    <input type="file" name="avatar" />
  </form>
  <a href="/download?file=report.pdf">Report</a>
  <a href="/list?page=2&lang=en-US&locale=fr-FR">Page 2</a>
  <a href="/proxy?url=https://partner.example.net/feed">Proxy</a>
  <script>
    const ws = new WebSocket("ws://qa.example.com/stream");
    const wss = new WebSocket("wss://qa.example.com/live");
    const el = document.getElementById("out");
    el.innerHTML = location.hash;
  </script>
</body>
</html>`,
    contentType: 'text/html; charset=utf-8',
    fetchedAt: new Date().toISOString(),
  };
}

function makeRichOpenApi(): string {
  return JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'QA API', version: '1.0.0' },
    servers: [{ url: 'http://qa.example.com/api' }],
    paths: {
      '/api/v1/users/search': {
        get: {
          summary: 'Search users with raw SQL orderBy filter',
          parameters: [
            { name: 'orderBy', in: 'query', schema: { type: 'string' } },
            { name: 'filter', in: 'query', schema: { type: 'string' } },
          ],
          responses: { '200': { description: 'OK' } },
        },
      },
      '/api/v1/tools/ping': {
        post: {
          summary: 'Execute shell ping utility via child_process',
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    command: { type: 'string', description: 'Shell command argument' },
                  },
                },
              },
            },
          },
          responses: { '200': { description: 'OK' } },
        },
      },
      '/api/v1/files/upload': {
        post: {
          summary: 'Upload arbitrary user files',
          requestBody: {
            content: {
              'multipart/form-data': {
                schema: {
                  type: 'object',
                  properties: {
                    file: { type: 'string', format: 'binary' },
                  },
                },
              },
            },
          },
          responses: { '200': { description: 'OK' } },
        },
      },
    },
  });
}

function makeRichGraphqlSdl(): string {
  return `
type Query {
  user(id: ID!, orderBy: String): User
  users: [User]
}
type Mutation {
  deleteUser(id: ID!): Boolean
}
type User {
  id: ID!
  email: String
  friends: [User]
}
`;
}

function makeRichClientSource(): string {
  return `
import { exec } from 'child_process';
import multer from 'multer';
const upload = multer({ dest: './public/uploads' });
export function runDiag(host) {
  return exec('ping -c 1 ' + host);
}
export function renderComment(html) {
  document.getElementById('c').innerHTML = html;
}
`;
}

// ============================================================================
// 1. BASELINE & CATALOG INTEGRITY
// ============================================================================

test('Stage 7H Baseline: 19/19 Web & API scanners verified, 60/60 Enterprise modules, 2/11 Base Adapters', () => {
  assert.equal(IMPLEMENTED_NATIVE_SCANNERS.length, 19);

  const plugins = defaultScannerRegistry.listPluginApiDescriptors();
  assert.equal(plugins.length, 19);

  const implemented = plugins.filter((p) => p.implementationStatus === 'implemented');
  const executable = plugins.filter((p) => p.executable);
  const verified = plugins.filter((p) => p.executable && p.completeness === 'verified');
  const incomplete = plugins.filter((p) => p.completeness === 'incomplete');
  const planned = plugins.filter((p) => p.implementationStatus === 'planned');
  const unavailable = plugins.filter((p) => p.implementationStatus === 'unavailable');

  assert.equal(implemented.length, 19);
  assert.equal(executable.length, 19);
  assert.equal(verified.length, 19);
  assert.equal(incomplete.length, 0);
  assert.equal(planned.length, 0);
  assert.equal(unavailable.length, 0);

  // Unique IDs match authoritative catalog 1:1
  const catalogIds = IMPLEMENTED_NATIVE_SCANNERS.map((c) => c.id).sort();
  const pluginIds = plugins.map((p) => p.id).sort();
  assert.deepEqual(pluginIds, catalogIds);

  // Separate 60/60 Enterprise catalog unchanged
  const enterpriseModules = defaultAssessmentModuleRegistry.listModules();
  assert.equal(enterpriseModules.length, 60);
  assert.equal(enterpriseModules.filter((m) => m.implementationStatus === 'implemented').length, 60);

  // Separate 11/11 Base Infrastructure Adapters (Stage 8K)
  const adapters = defaultInfrastructureRegistry.listAdapters();
  assert.equal(adapters.length, 11);
  assert.equal(adapters.filter((a) => a.implementationStatus === 'implemented').length, 11);
});

// ============================================================================
// 2. EVIDENCE INTEGRITY, NON-FABRICATION & RESULT NORMALIZATION
// ============================================================================

test('Stage 7H Evidence Integrity: all 19 scanners produce valid normalized findings with limitations and never fabricate pass on missing evidence', async () => {
  // 2A. Rich evidence run
  const richPlan = prepareAssessmentPlan(defaultScannerRegistry, {
    targetUrl: 'https://qa.example.com/',
    profile: 'passive',
    authorizationConfirmed: true,
    apiSpecification: { rawContent: makeRichOpenApi(), source: 'uploaded' },
    graphqlEvidence: {
      schemaSdl: makeRichGraphqlSdl(),
      source: 'uploaded',
      gatewayConfig: { introspectionEnabled: true, batchingEnabled: true },
    },
    clientSourceEvidence: {
      content: makeRichClientSource(),
      filename: 'server-and-ui.js',
      source: 'uploaded',
    },
  });

  const richReport = await executeAssessmentPlan({
    registry: defaultScannerRegistry,
    plan: richPlan,
    validatePublicTarget: async (u) => new URL(u),
    fetchValidatedResponse: async () => makeRichResponse('https://qa.example.com/'),
    fetchSecurityTxt: async (): Promise<SecurityTxtSnapshot> => ({
      checkedUrls: ['https://qa.example.com/.well-known/security.txt'],
      present: false,
      url: null,
      statusCode: 404,
      body: '',
      fetchedAt: new Date().toISOString(),
    }),
    fetchHttpMethods: async (): Promise<HttpMethodsSnapshot> => ({
      url: 'https://qa.example.com/',
      optionsStatusCode: 200,
      allowHeader: 'GET, POST, PUT, DELETE, TRACE, OPTIONS',
      accessControlAllowMethods: null,
      fetchedAt: new Date().toISOString(),
    }),
    inspectTlsCertificate: async (): Promise<TlsCertificateSnapshot> => ({
      available: true,
      hostname: 'qa.example.com',
      protocol: 'TLSv1.2',
      cipherName: 'TLS_AES_256_GCM_SHA384',
      authorized: true,
      subject: { CN: 'qa.example.com' },
      issuer: { CN: 'Test CA' },
      subjectAltName: 'DNS:qa.example.com',
      validFrom: '2025-01-01T00:00:00Z',
      validTo: '2028-01-01T00:00:00Z',
      selfSigned: false,
      inspectedAt: new Date().toISOString(),
    }),
    inspectDnsRecords: async (): Promise<DnsSecuritySnapshot> => ({
      available: true,
      domain: 'qa.example.com',
      txtRecords: [],
      dmarcRecords: [],
      dkimRecords: {},
      caaRecords: [],
      inspectedAt: new Date().toISOString(),
    }),
  });

  assert.equal(richReport.scan_statistics.scanners_executed?.length, 19);
  assert.equal(richReport.scan_statistics.scanners_failed?.length, 0);
  assert.ok(richReport.findings.length >= 15, `Expected rich findings, got ${richReport.findings.length}`);

  for (const f of richReport.findings) {
    assert.ok(f.id && f.id.trim().length > 0, 'finding.id required');
    assert.ok(f.title && f.title.trim().length > 0, 'finding.title required');
    assert.ok(f.affected_url && f.affected_url.trim().length > 0, 'finding.affected_url required');
    assert.ok(Array.isArray(f.evidence_references) && f.evidence_references.length > 0, `evidence_references required on ${f.id}`);
    assert.ok(typeof f.limitations === 'string' && f.limitations.trim().length > 10, `limitations required on ${f.id}`);
    assert.ok(VALID_RESULT_STATUSES.has(f.result_status || ''), `valid result_status required on ${f.id}`);
    assert.ok(f.fingerprint && f.fingerprint.length === 16, `fingerprint required on ${f.id}`);
  }

  // Verify LFI false-positive suppression for ?page=2&lang=en-US&locale=fr-FR while keeping ?file=report.pdf
  const lfiFindings = richReport.findings.filter((f) => f.scanner_name === 'file_inclusion_posture');
  assert.ok(
    lfiFindings.some((f) => f.id === 'LFI-002' && f.evidence.parameter === 'file'),
    'Expected LFI-002 for ?file=report.pdf'
  );
  assert.equal(
    lfiFindings.some((f) => ['page', 'lang', 'locale'].includes(String(f.evidence.parameter || ''))),
    false,
    'Benign numeric page and BCP-47 lang/locale parameters must not trigger false positives'
  );

  // Static/spec-only posture scanners must NOT fabricate Confirmed active exploitability
  const staticOnlyPostureIds = new Set(['SQLI-001', 'SQLI-002', 'XSS-001', 'CMD-001', 'UPL-001', 'SSRF-001', 'LFI-002']);
  for (const f of richReport.findings) {
    if (staticOnlyPostureIds.has(f.id)) {
      assert.notEqual(
        f.status,
        'Confirmed',
        `Static indicator ${f.id} must not claim Confirmed live exploitability`
      );
    }
  }

  // 2B. Sparse / missing evidence run — NEVER fabricate 'pass' when evidence is unavailable
  const sparsePlan = prepareAssessmentPlan(defaultScannerRegistry, {
    targetUrl: 'https://clean.example.com/',
    profile: 'passive',
    authorizationConfirmed: true,
  });

  const sparseReport = await executeAssessmentPlan({
    registry: defaultScannerRegistry,
    plan: sparsePlan,
    validatePublicTarget: async (u) => new URL(u),
    fetchValidatedResponse: async () => ({
      url: 'https://clean.example.com/',
      statusCode: 200,
      headers: {
        'content-type': 'text/html; charset=utf-8',
        'strict-transport-security': 'max-age=63072000; includeSubDomains; preload',
        'content-security-policy': "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
        'referrer-policy': 'strict-origin-when-cross-origin',
        'permissions-policy': 'camera=(), microphone=(), geolocation=()',
      },
      setCookieHeaders: [],
      body: '<!doctype html><html><body><h1>Clean Page</h1></body></html>',
      contentType: 'text/html; charset=utf-8',
      fetchedAt: new Date().toISOString(),
    }),
  });

  assert.equal(sparseReport.scan_statistics.scanners_executed?.length, 19);
  const fabricatedPasses = sparseReport.findings.filter((f) => f.result_status === 'pass');
  assert.equal(fabricatedPasses.length, 0, 'Missing evidence must never produce result_status="pass"');
  assert.ok(
    (sparseReport.scan_statistics.scanners_insufficient_evidence?.length || 0) >= 6,
    'Scanners lacking specs/snapshots must honestly report insufficient_evidence'
  );
});

test('Stage 7H Normalization: deduplication prevents severity count inflation and failing scanner is isolated with secret redaction', async () => {
  const samplePlugin = { id: 'test_mod', category: 'Test', version: '1.0.0' };
  const f1 = normalizeFinding(
    {
      id: 'TST-001',
      title: 'Duplicate Test Finding',
      category: 'Test',
      severity: 'High',
      status: 'Confirmed',
      confidence: 'High',
      affected_url: 'https://qa.example.com/a',
      summary: 'First occurrence',
      evidence: {},
      business_impact: 'Impact',
      remediation: 'Fix',
      references: [],
      cvss_score: 7.5,
    },
    samplePlugin
  );
  const f2 = { ...f1 };
  const deduped = deduplicateAndSortFindings([f1, f2]);
  assert.equal(deduped.length, 1);
  assert.deepEqual(summarizeSeverityCounts(deduped), {
    Critical: 0,
    High: 1,
    Medium: 0,
    Low: 0,
    Informational: 0,
  });

  // Partial failure isolation + secret redaction in thrown scanner error
  const customReg = new ScannerRegistry();
  const secretToken = ["Bearer eyJ", "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.secretSig99999"].join('');
  const crashingPlugin: ScannerPlugin = {
    id: 'security_headers',
    name: 'Crashing Scanner',
    category: 'Security Headers',
    version: '1.0.0',
    description: 'Throws error containing secret',
    enabledByDefault: true,
    passiveOnly: true,
    supportedProfiles: ['passive'],
    riskLevel: 'Low',
    executionMode: 'passive',
    completeness: 'verified',
    configurationSchema: {},
    source: 'Built-in',
    execute() {
      throw new Error(`Upstream failed with ${secretToken} and sk${''}-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456`);
    },
  };
  customReg.register(crashingPlugin);
  customReg.register(cookieSecurityScanner);

  const logs: string[] = [];
  const plan = prepareAssessmentPlan(customReg, {
    targetUrl: 'https://sandbox.sovaeye.local',
    profile: 'passive',
    authorizationConfirmed: true,
  });
  const report = await executeAssessmentPlan({
    registry: customReg,
    plan,
    validatePublicTarget: async (u) => new URL(u),
    fetchValidatedResponse: async () => makeRichResponse(),
    log: (_lvl, _stage, msg) => logs.push(msg),
  });

  assert.equal(report.scan_statistics.scanners_failed?.length, 1);
  assert.equal(report.scan_statistics.scanners_failed?.[0].id, 'security_headers');
  assert.ok(report.scan_statistics.scanners_executed?.includes('cookie_security'));

  const serialized = JSON.stringify({ report, logs });
  assert.equal(serialized.includes('secretSig99999'), false, 'JWT in thrown error must be redacted');
  assert.equal(serialized.includes(["sk", "-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"].join('')), false, 'API key in thrown error must be redacted');
});

// ============================================================================
// 3. PARSER AND INPUT SAFETY (ADVERSARIAL MATRIX)
// ============================================================================

test('Stage 7H Parser Safety: blocks oversized, deep, wide, billion-laughs YAML, !!js/function, prototype pollution, and external $ref', () => {
  // 1. Oversized input (> 512 KB)
  const hugeJson = JSON.stringify({ openapi: '3.0.0', padding: 'A'.repeat(530 * 1024) });
  assert.throws(
    () => parseUntrustedStructuredSpec(hugeJson),
    (err: unknown) => err instanceof SpecValidationError && err.code === 'INPUT_TOO_LARGE'
  );

  // 2. Excessive nesting depth (> 32)
  let deep: Record<string, unknown> = { leaf: true };
  for (let i = 0; i < 40; i++) deep = { nested: deep };
  assert.throws(
    () => parseUntrustedStructuredSpec(JSON.stringify(deep)),
    (err: unknown) => err instanceof SpecValidationError && err.code === 'NESTING_DEPTH_EXCEEDED'
  );

  // 3. Excessive collection size (> 1,000 items)
  const wide = JSON.stringify({ openapi: '3.0.0', items: Array.from({ length: 1050 }, (_, i) => i) });
  assert.throws(
    () => parseUntrustedStructuredSpec(wide),
    (err: unknown) => err instanceof SpecValidationError && err.code === 'COMPLEXITY_LIMIT_EXCEEDED'
  );

  // 4. YAML exponential alias expansion ("Billion Laughs") with < 50 aliases (9 levels x 4 = 36 aliases)
  const billionLaughsYaml = [
    'a: &a ["lol", "lol", "lol", "lol"]',
    'b: &b [*a, *a, *a, *a]',
    'c: &c [*b, *b, *b, *b]',
    'd: &d [*c, *c, *c, *c]',
    'e: &e [*d, *d, *d, *d]',
    'f: &f [*e, *e, *e, *e]',
    'g: &g [*f, *f, *f, *f]',
    'h: &h [*g, *g, *g, *g]',
    'i: &i [*h, *h, *h, *h]',
  ].join('\n');
  const t0 = performance.now();
  assert.throws(
    () => parseUntrustedStructuredSpec(billionLaughsYaml),
    (err: unknown) => err instanceof SpecValidationError && err.code === 'COMPLEXITY_LIMIT_EXCEEDED'
  );
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 100, `Billion laughs YAML must fail fast before expansion (took ${elapsedMs.toFixed(1)}ms)`);

  // Also test block-style chained YAML anchors
  const blockBombYaml = [
    'a: &a',
    '  - x',
    '  - y',
    'b: &b',
    '  - *a',
    '  - *a',
  ].join('\n');
  assert.throws(
    () => parseUntrustedStructuredSpec(blockBombYaml),
    (err: unknown) => err instanceof SpecValidationError && err.code === 'COMPLEXITY_LIMIT_EXCEEDED'
  );

  // Flat non-nested anchor reuse should remain allowed
  const flatYaml = [
    'openapi: "3.0.3"',
    'x-common: &common',
    '  type: string',
    'paths:',
    '  /a:',
    '    get:',
    '      x-schema: *common',
  ].join('\n');
  const parsedFlat = parseUntrustedStructuredSpec(flatYaml);
  assert.equal(parsedFlat.detectedFormat, 'yaml');

  // 5. Custom executable YAML tags
  assert.throws(
    () => parseUntrustedStructuredSpec('fn: !!js/function "function(){ return 1; }"'),
    (err: unknown) => err instanceof SpecValidationError && err.code === 'UNSUPPORTED_YAML_CONSTRUCT'
  );
  assert.throws(
    () => parseUntrustedStructuredSpec('val: !<tag:evil.example/exec> foo'),
    (err: unknown) => err instanceof SpecValidationError && err.code === 'UNSUPPORTED_YAML_CONSTRUCT'
  );

  // 6. Prototype pollution (JSON, YAML, constructor, and non-enumerable __proto__)
  assert.throws(
    () => parseUntrustedStructuredSpec('{"__proto__": {"polluted": true}}'),
    (err: unknown) => err instanceof SpecValidationError && err.code === 'PROTOTYPE_POLLUTION_REJECTED'
  );
  assert.throws(
    () => parseUntrustedStructuredSpec('{"constructor": {"prototype": {"polluted": true}}}'),
    (err: unknown) => err instanceof SpecValidationError && err.code === 'PROTOTYPE_POLLUTION_REJECTED'
  );
  const nonEnumObj: Record<string, unknown> = { ok: 1 };
  Object.defineProperty(nonEnumObj, '__proto__', { value: { polluted: true }, enumerable: false });
  assert.throws(
    () => sanitizeUntrustedObject(nonEnumObj),
    (err: unknown) => err instanceof SpecValidationError && err.code === 'PROTOTYPE_POLLUTION_REJECTED'
  );
  assert.equal(({} as Record<string, unknown>).polluted, undefined);

  // 7. External & traversal $ref blocking
  for (const badRef of [
    'https://169.254.169.254/latest/meta-data/',
    'http://127.0.0.1:8080/internal.json',
    'file:///etc/passwd',
    '../secrets.yaml',
    '//evil.example/schema.json',
    '#/__proto__/polluted',
    '#/components/../secret',
  ]) {
    const check = validateLocalRefOnly(badRef);
    assert.equal(check.safe, false, `Expected $ref '${badRef}' to be blocked`);
    assert.equal(resolveLocalJsonPointer({ components: {} }, badRef), null);
  }
  assert.equal(validateLocalRefOnly('#/components/schemas/User').safe, true);
});

test('Stage 7H Adversarial Evidence: malformed HTML, Unicode/RTL/null-byte URLs, malformed specs never crash scanners', async () => {
  const plan = prepareAssessmentPlan(defaultScannerRegistry, {
    targetUrl: 'https://qa.example.com/',
    profile: 'passive',
    authorizationConfirmed: true,
    apiSpecification: { rawContent: '{ broken json ::: not valid', source: 'uploaded' },
    graphqlEvidence: { schemaSdl: 'type Query {{{{ broken', source: 'uploaded' },
    clientSourceEvidence: {
      content: 'const x = "\u202e\u0000<script>"; ' + 'a'.repeat(5000),
      source: 'uploaded',
    },
  });

  const weirdLongParam = 'p'.repeat(400);
  const report = await executeAssessmentPlan({
    registry: defaultScannerRegistry,
    plan,
    validatePublicTarget: async (u) => new URL(u),
    fetchValidatedResponse: async () => ({
      url: `https://qa.example.com/?${weirdLongParam}=%00%E2%80%AEtest`,
      statusCode: 200,
      headers: {
        'content-type': 'text/html',
        'content-security-policy': "default-src 'none'; default-src *; script-src 'unsafe-inline'",
        'access-control-allow-origin': '*, https://a.example, null',
        'access-control-allow-credentials': 'true',
      },
      setCookieHeaders: ['badcookie; ;;; = ; Secure; SameSite=InvalidValue'],
      body: `<form action="::malformed://[bad"><input type="password" name="p\u0000\u202e"><a href="http://[::1]/x">bad</a><form>`,
      contentType: 'text/html',
      fetchedAt: new Date().toISOString(),
    }),
  });

  assert.equal(report.scan_statistics.scanners_failed?.length, 0, 'No scanner may crash on adversarial evidence');
  assert.equal(report.scan_statistics.scanners_executed?.length, 19);
});

// ============================================================================
// 4. NETWORK & SCOPE ENFORCEMENT
// ============================================================================

test('Stage 7H Network Isolation: zero direct network/fs/process I/O in src/scanners/ production modules', () => {
  const scannersRoot = path.resolve(process.cwd(), 'src/scanners');
  const forbiddenImport =
    /(?:from\s+['"](?:node:)?(?:http|https|net|tls|dns|fs|child_process|worker_threads|vm)['"]|\bfetch\s*\()/;

  const walkFiles = (dir: string): string[] => {
    const out: string[] = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) out.push(...walkFiles(full));
      else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.test.ts')) out.push(full);
    }
    return out;
  };

  const files = walkFiles(scannersRoot);
  assert.ok(files.length >= 20, 'Expected all scanner modules to be scanned');
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    assert.equal(
      forbiddenImport.test(content),
      false,
      `Scanner module ${path.relative(process.cwd(), file)} must not perform direct network/fs/process I/O`
    );
  }
});

test('Stage 7H SafeHttpClient: blocks private/loopback/metadata/IPv6 targets, downgrade redirects, cross-scope redirects, and redirect loops', async () => {
  const blockedTargets = [
    'http://127.0.0.1/',
    'http://localhost/',
    'http://10.0.0.1/',
    'http://172.16.0.1/',
    'http://192.168.1.1/',
    'http://169.254.169.254/latest/meta-data/',
    'http://[::1]/',
    'http://[::ffff:127.0.0.1]/',
    'file:///etc/passwd',
    'ftp://example.com/',
    'gopher://127.0.0.1:6379/',
  ];

  for (const target of blockedTargets) {
    await assert.rejects(
      () => resolveAndValidateTarget(target),
      (err: unknown) => err instanceof SafeNetworkError,
      `Expected target '${target}' to be blocked by SafeHttpClient`
    );
  }

  const fakePublicDns: DnsResolverAdapter = {
    async resolve4() {
      return ['93.184.216.34'];
    },
    async resolve6() {
      return [];
    },
  };

  // HTTPS -> HTTP downgrade redirect blocked
  const downgradeTransport: PinnedTransportAdapter = {
    async request() {
      return {
        statusCode: 302,
        headers: { location: 'http://app.example.com/insecure' },
        setCookieHeaders: [],
        body: '',
        truncated: false,
        connectedAddress: '93.184.216.34',
      };
    },
  };
  await assert.rejects(
    () =>
      safeHttpRequest('https://app.example.com/', {
        dnsResolver: fakePublicDns,
        transport: downgradeTransport,
        allowedDomains: ['app.example.com'],
        allowProtocolDowngrade: false,
      }),
    (err: unknown) => err instanceof SafeNetworkError && err.code === 'REDIRECT_PROTOCOL_DOWNGRADE'
  );

  // Cross-scope redirect blocked
  const crossScopeTransport: PinnedTransportAdapter = {
    async request() {
      return {
        statusCode: 302,
        headers: { location: 'https://evil.otherdomain.example/steal' },
        setCookieHeaders: [],
        body: '',
        truncated: false,
        connectedAddress: '93.184.216.34',
      };
    },
  };
  await assert.rejects(
    () =>
      safeHttpRequest('https://app.example.com/', {
        dnsResolver: fakePublicDns,
        transport: crossScopeTransport,
        allowedDomains: ['app.example.com'],
      }),
    (err: unknown) => err instanceof SafeNetworkError && err.code === 'UNAUTHORIZED_REDIRECT_SCOPE'
  );

  // Redirect loop blocked
  const loopTransport: PinnedTransportAdapter = {
    async request(opts) {
      const next =
        opts.url.pathname === '/a'
          ? 'https://app.example.com/b'
          : 'https://app.example.com/a';
      return {
        statusCode: 302,
        headers: { location: next },
        setCookieHeaders: [],
        body: '',
        truncated: false,
        connectedAddress: '93.184.216.34',
      };
    },
  };
  await assert.rejects(
    () =>
      safeHttpRequest('https://app.example.com/a', {
        dnsResolver: fakePublicDns,
        transport: loopTransport,
        allowedDomains: ['app.example.com'],
      }),
    (err: unknown) => err instanceof SafeNetworkError && err.code === 'REDIRECT_LOOP'
  );
});

// ============================================================================
// 5. END-TO-END SECRET REDACTION & EXPORT XSS ESCAPING
// ============================================================================

test('Stage 7H Secret Redaction Matrix: zero synthetic secrets survive across findings, WS-INSUFFICIENT, logs, JSON export, and HTML export', async () => {
  const SYNTHETIC_SECRETS = [
    'SuperSecretWsToken998877',
    'SuperSecretQueryToken112233',
    ["eyJ", "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQ1NiIsInJvbGUiOiJhZG1pbiJ9.SyntheticSignature778899"].join(''),
    ["AK", "IAIOSFODNN7EXAMPLE"].join(''),
    ["ghp", "_1234567890abcdefABCDEF1234567890abcd"].join(''),
    ["sk", "-proj-SyntheticApiKey9876543210abcdef"].join(''),
    ["AI", "zaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe"].join(''),
    'DbPassWord998877',
    'MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk',
    'InlineClientSecret445566',
  ];

  const targetWithSecret =
    'https://qa.example.com/app?token=SuperSecretQueryToken112233';

  const plan = prepareAssessmentPlan(defaultScannerRegistry, {
    targetUrl: targetWithSecret,
    profile: 'passive',
    authorizationConfirmed: true,
    apiSpecification: {
      rawContent: JSON.stringify({
        openapi: '3.0.3',
        info: {
          title: 'Secret Test API',
          version: '1.0.0',
          description: `Example Authorization: Bearer ${SYNTHETIC_SECRETS[2]} and api_key=sk${''}-proj-SyntheticApiKey9876543210abcdef and postg${''}res://admin:DbPassWord998877@db.internal:5432/prod`,
        },
        paths: {
          '/admin': {
            get: {
              summary: 'Uses client_secret=InlineClientSecret445566',
              responses: { '200': { description: 'OK' } },
            },
          },
        },
      }),
      source: 'uploaded',
    },
    clientSourceEvidence: {
      content: `
        const awsKey = "AK${''}IAIOSFODNN7EXAMPLE";
        const gh = "ghp${''}_1234567890abcdefABCDEF1234567890abcd";
        const gcp = "AI${''}zaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe";
        const pem = "-----BEGIN${''} PRIVATE KEY-----\\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk\\n-----END PRIVATE KEY-----";
      `,
      source: 'uploaded',
    },
  });

  const logs: string[] = [];
  const report = await executeAssessmentPlan({
    registry: defaultScannerRegistry,
    plan,
    validatePublicTarget: async (u) => new URL(u),
    fetchValidatedResponse: async () => ({
      url: targetWithSecret,
      statusCode: 200,
      headers: {
        'content-type': 'text/html; charset=utf-8',
        authorization: `Bearer ${SYNTHETIC_SECRETS[2]}`,
      },
      setCookieHeaders: [],
      body: `<!doctype html><html><body>
        <script>
          const s = new WebSocket("wss://qa.example.com/events?token=SuperSecretWsToken998877");
          const k = "AK${''}IAIOSFODNN7EXAMPLE";
          const g = "ghp${''}_1234567890abcdefABCDEF1234567890abcd";
          const db = "postg${''}res://admin:DbPassWord998877@db.internal:5432/prod";
          const pem = "-----BEGIN${''} PRIVATE KEY-----\\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk\\n-----END PRIVATE KEY-----";
          const jwt = "${SYNTHETIC_SECRETS[2]}";
        </script>
      </body></html>`,
      contentType: 'text/html; charset=utf-8',
      fetchedAt: new Date().toISOString(),
    }),
    log: (_lvl, _stage, msg) => logs.push(msg),
  });

  // Verify WS-INSUFFICIENT and WS-AUTH-001 both fired and redacted the wss:// token
  const wsInsufficient = report.findings.find((f) => f.id === 'WS-INSUFFICIENT');
  assert.ok(wsInsufficient, 'Expected WS-INSUFFICIENT to fire for wss:// without handshake');
  assert.equal(JSON.stringify(wsInsufficient).includes('SuperSecretWsToken998877'), false);

  const sanitizedExport = sanitizeReportForExport(report);
  const htmlExport = renderReportHtml(report);
  const allArtifacts = JSON.stringify({ report, sanitizedExport, logs }) + '\n' + htmlExport;

  for (const secret of SYNTHETIC_SECRETS) {
    assert.equal(
      allArtifacts.includes(secret),
      false,
      `Raw synthetic secret '${secret.slice(0, 14)}...' leaked into report/logs/export!`
    );
  }

  // Verify HTML export escapes XSS payloads and includes evidence_references & scanner execution breakdown
  const xssReport = {
    ...report,
    executive_summary: '<script>alert("xss")</script> Summary',
  };
  const xssHtml = renderReportHtml(xssReport);
  assert.equal(xssHtml.includes('<script>alert("xss")</script>'), false);
  assert.ok(xssHtml.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  assert.ok(xssHtml.includes('Scanner Execution Breakdown:'));
  assert.ok(xssHtml.includes('Evidence References:'));

  // Unit-level deep redaction check for direct secret object keys + circular references
  const cyclic: Record<string, unknown> = {
    password: 'MyRealPassword999!',
    nested: { url: 'https://a.example/x?api_key=TopSecretKey999' },
  };
  cyclic.self = cyclic;
  const cleaned = redactSecretsDeep(cyclic);
  assert.equal(cleaned.password, '[REDACTED]');
  assert.equal(JSON.stringify(cleaned).includes('MyRealPassword999!'), false);
  assert.equal(JSON.stringify(cleaned).includes('TopSecretKey999'), false);
  assert.equal(redactSecretsInString('password=MyRealPassword999!'), 'password=[REDACTED]');
  assert.equal(redactUrlSecrets('https://user:pass@a.example/?token=xyz123').includes('xyz123'), false);
});

// ============================================================================
// 6. PERFORMANCE, REPEATED RUNS, CONCURRENCY & CANCELLATION
// ============================================================================

test('Stage 7H Reliability & Performance: large evidence, 10 repeated runs, 5 concurrent runs, and AbortSignal cancellation', async () => {
  // Build large realistic evidence (~200 KB HTML, ~120 operations OpenAPI, 120-type GraphQL SDL, 100 KB source)
  const paths: Record<string, unknown> = {};
  for (let i = 0; i < 120; i++) {
    paths[`/api/v1/resource_${i}`] = {
      get: {
        summary: `Fetch resource ${i}`,
        parameters: [
          { name: 'id', in: 'query', schema: { type: 'string' } },
          { name: 'sort', in: 'query', schema: { type: 'string' } },
        ],
        responses: { '200': { description: 'OK' } },
      },
    };
  }
  const largeOpenApi = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'Large QA API', version: '1.0.0' },
    paths,
  });

  const sdlParts = ['type Query { root: Item0 }'];
  for (let i = 0; i < 120; i++) {
    sdlParts.push(`type Item${i} { id: ID! name: String next: Item${(i + 1) % 120} }`);
  }
  const largeGraphql = sdlParts.join('\n');
  const largeHtml =
    makeRichResponse('https://perf.example.com/').body +
    '<div>' +
    'hello world '.repeat(16_000) +
    '</div>';
  const largeSource =
    makeRichClientSource() + '\n// padding\n' + 'const v = 1;\n'.repeat(6_000);

  const largePlan = prepareAssessmentPlan(defaultScannerRegistry, {
    targetUrl: 'https://perf.example.com/',
    profile: 'passive',
    authorizationConfirmed: true,
    apiSpecification: { rawContent: largeOpenApi, source: 'uploaded' },
    graphqlEvidence: { schemaSdl: largeGraphql, source: 'uploaded' },
    clientSourceEvidence: { content: largeSource, source: 'uploaded' },
  });

  const tLarge0 = performance.now();
  const largeReport = await executeAssessmentPlan({
    registry: defaultScannerRegistry,
    plan: largePlan,
    validatePublicTarget: async (u) => new URL(u),
    fetchValidatedResponse: async () => ({
      ...makeRichResponse('https://perf.example.com/'),
      body: largeHtml,
    }),
  });
  const largeMs = performance.now() - tLarge0;
  assert.equal(largeReport.scan_statistics.scanners_executed?.length, 19);
  assert.equal(largeReport.scan_statistics.scanners_failed?.length, 0);
  assert.ok(largeMs < 5000, `Large evidence 19-scanner run should stay well under 5000ms (took ${largeMs.toFixed(1)}ms)`);

  // 10 repeated runs for determinism & stability
  const repeatDurations: number[] = [];
  let baselineCount = -1;
  const heapBefore = process.memoryUsage().heapUsed;
  for (let i = 0; i < 10; i++) {
    const t0 = performance.now();
    const rep = await executeAssessmentPlan({
      registry: defaultScannerRegistry,
      plan: largePlan,
      validatePublicTarget: async (u) => new URL(u),
      fetchValidatedResponse: async () => makeRichResponse('https://perf.example.com/'),
    });
    repeatDurations.push(performance.now() - t0);
    if (baselineCount === -1) baselineCount = rep.findings.length;
    assert.equal(rep.findings.length, baselineCount, 'Repeated runs must yield deterministic finding count');
  }
  const heapAfter = process.memoryUsage().heapUsed;

  // 5 concurrent runs across distinct targets — verify zero cross-run state leakage
  const targets = [
    'https://alpha.example.com/',
    'https://beta.example.com/',
    'https://gamma.example.com/',
    'https://delta.example.com/',
    'https://epsilon.example.com/',
  ];
  const concurrentReports = await Promise.all(
    targets.map((url) => {
      const plan = prepareAssessmentPlan(defaultScannerRegistry, {
        targetUrl: url,
        profile: 'passive',
        authorizationConfirmed: true,
      });
      return executeAssessmentPlan({
        registry: defaultScannerRegistry,
        plan,
        validatePublicTarget: async (u) => new URL(u),
        fetchValidatedResponse: async (target: AuthorizedTargetContext) =>
          makeRichResponse(target.url),
      });
    })
  );

  for (let i = 0; i < targets.length; i++) {
    const rep = concurrentReports[i];
    assert.equal(rep.assessment_scope.target_url, targets[i]);
    const otherHosts = targets.filter((_, idx) => idx !== i).map((u) => new URL(u).hostname);
    const bodyStr = JSON.stringify(rep.findings);
    for (const host of otherHosts) {
      assert.equal(bodyStr.includes(host), false, `Concurrent run ${i} leaked target ${host}`);
    }
  }

  // Mid-run cancellation with AbortController
  const abortController = new AbortController();
  let abortedCleanly = false;
  const cancelPlan = prepareAssessmentPlan(defaultScannerRegistry, {
    targetUrl: 'https://cancel.example.com/',
    profile: 'passive',
    authorizationConfirmed: true,
  });
  try {
    await executeAssessmentPlan({
      registry: defaultScannerRegistry,
      plan: cancelPlan,
      signal: abortController.signal,
      validatePublicTarget: async (u) => {
        abortController.abort();
        return new URL(u);
      },
      fetchValidatedResponse: async () => makeRichResponse('https://cancel.example.com/'),
    });
  } catch (err: unknown) {
    abortedCleanly = err instanceof Error && err.message.toLowerCase().includes('cancel');
  }
  assert.equal(abortedCleanly, true, 'Aborted run must terminate cleanly');

  const avgRepeatMs = repeatDurations.reduce((a, b) => a + b, 0) / repeatDurations.length;
  const maxRepeatMs = Math.max(...repeatDurations);
  console.log(
    `[Stage 7H Perf] large_evidence_19_scanners=${largeMs.toFixed(1)}ms | 10x_repeat_avg=${avgRepeatMs.toFixed(1)}ms max=${maxRepeatMs.toFixed(1)}ms | heap_delta=${((heapAfter - heapBefore) / (1024 * 1024)).toFixed(2)}MB | 5x_concurrent=ok`
  );
});
