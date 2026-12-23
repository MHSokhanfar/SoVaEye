import test from 'node:test';
import assert from 'node:assert/strict';
import {
  commandInjectionPostureScanner,
  type ScannerExecutionContext,
  type ValidatedHttpResponse,
} from './index.ts';

function makeResponse(overrides: Partial<ValidatedHttpResponse> = {}): ValidatedHttpResponse {
  return {
    url: overrides.url ?? 'https://app.example.com/',
    statusCode: overrides.statusCode ?? 200,
    headers: overrides.headers ?? { 'content-type': 'text/html; charset=utf-8' },
    body: overrides.body ?? '<html><body><h1>Service Home</h1></body></html>',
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
    activeScannerIds: overrides.activeScannerIds ?? ['command_injection_posture'],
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

test('command_injection_posture (Stage 7G)', async (t) => {
  await t.test('declares strictly passive verified metadata and independent configuration schema', () => {
    assert.equal(commandInjectionPostureScanner.id, 'command_injection_posture');
    assert.equal(commandInjectionPostureScanner.category, 'Command Injection');
    assert.equal(commandInjectionPostureScanner.passiveOnly, true);
    assert.equal(commandInjectionPostureScanner.executionMode, 'passive');
    assert.equal(commandInjectionPostureScanner.completeness, 'verified');
    assert.equal(commandInjectionPostureScanner.riskLevel, 'Low');
    assert.equal(commandInjectionPostureScanner.enabledByDefault, true);
    assert.deepEqual(
      Object.keys(commandInjectionPostureScanner.configurationSchema).sort(),
      ['inspectOpenApiSpecs', 'inspectResponseErrors', 'inspectSourceEvidence', 'maxSpecBytes']
    );
  });

  await t.test('detects CMDI-002 for unconstrained OpenAPI command & system-utility parameters', async () => {
    const specYaml = `openapi: 3.0.3
info:
  title: Ops Utility API
  version: 1.0.0
paths:
  /api/v1/diagnostics/ping:
    get:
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
`;
    const res = await commandInjectionPostureScanner.execute(
      makeContext({ apiSpecification: { source: 'uploaded', rawContent: specYaml } })
    );
    const cmdi002 = res.findings.find((f) => f.id === 'CMDI-002');
    assert.ok(cmdi002, 'Expected CMDI-002 finding');
    assert.equal(cmdi002.severity, 'High');
    assert.equal(cmdi002.result_status, 'warning');
    assert.equal(cmdi002.status, 'Potential Risk');
    assert.ok(cmdi002.limitations && cmdi002.limitations.includes('does not prove'));
    const params = (cmdi002.evidence as { spec_parameters: Array<{ name: string }> }).spec_parameters;
    assert.deepEqual(params.map((p) => p.name).sort(), ['cli_args', 'host']);
    assert.equal(res.findings.some((f) => f.id === 'CMDI-006'), false);
  });

  await t.test('avoids false positives on strictly constrained enum/IPv4/anchored-regex command parameters', async () => {
    const hardenedSpec = `openapi: 3.0.3
info:
  title: Hardened Ops API
  version: 1.0.0
paths:
  /api/v1/diagnostics/ping:
    get:
      parameters:
        - name: command
          in: query
          schema:
            type: string
            enum: [status, version, health]
        - name: host
          in: query
          schema:
            type: string
            format: ipv4
        - name: target
          in: query
          schema:
            type: string
            pattern: '^[a-zA-Z0-9.-]{1,64}$'
      responses:
        '200':
          description: OK
`;
    const res = await commandInjectionPostureScanner.execute(
      makeContext({ apiSpecification: { source: 'uploaded', rawContent: hardenedSpec } })
    );
    assert.equal(res.findings.some((f) => f.id === 'CMDI-002'), false);
    assert.equal(res.findings.some((f) => f.id === 'CMDI-006'), false);
    assert.equal((res.metadata as Record<string, unknown>).constrained_command_parameters, 3);
  });

  await t.test('detects CMDI-003 for documented shell/process/CLI interfaces while ignoring benign CQRS/negated docs', async () => {
    const specYaml = `openapi: 3.0.3
info:
  title: Mixed API
  version: 1.0.0
paths:
  /api/v1/media/convert:
    post:
      summary: Media transcoding wrapper
      description: Invokes the system ffmpeg utility to transcode uploaded media files.
      responses:
        '200':
          description: Converted
  /api/v1/orders/dispatch:
    post:
      summary: CQRS command dispatcher
      description: Processes a domain CQRS command pattern message and never executes a shell command.
      parameters:
        - name: command
          in: query
          description: Domain CQRS command bus identifier; does not execute shell commands.
          schema:
            type: string
      responses:
        '202':
          description: Accepted
`;
    const res = await commandInjectionPostureScanner.execute(
      makeContext({ apiSpecification: { source: 'uploaded', rawContent: specYaml } })
    );
    const cmdi003 = res.findings.find((f) => f.id === 'CMDI-003');
    assert.ok(cmdi003, 'Expected CMDI-003 for documented ffmpeg CLI wrapper');
    assert.equal(cmdi003.severity, 'Medium');
    assert.equal(cmdi003.result_status, 'warning');
    const interfaces = (cmdi003.evidence as { interfaces: Array<{ operation: string }> }).interfaces;
    assert.equal(interfaces.length, 1);
    assert.equal(interfaces[0].operation, 'POST /api/v1/media/convert');
    // Benign CQRS command parameter must NOT trigger CMDI-002
    assert.equal(res.findings.some((f) => f.id === 'CMDI-002'), false);
  });

  await t.test('detects CMDI-001 for POSIX/Windows/subprocess command error disclosures in HTTP responses', async () => {
    const errResp = makeResponse({
      url: 'https://app.example.com/api/diag?host=test',
      statusCode: 500,
      contentType: 'application/json',
      body: JSON.stringify({
        error: '/bin/sh: 1: traceroute: command not found',
        trace: 'subprocess.CalledProcessError: Command [\'/bin/sh\', \'-c\', \'traceroute\'] returned non-zero exit status 127',
      }),
    });
    const res = await commandInjectionPostureScanner.execute(
      makeContext({ primaryResponse: errResp, responses: [errResp] })
    );
    const cmdi001 = res.findings.find((f) => f.id === 'CMDI-001');
    assert.ok(cmdi001, 'Expected CMDI-001 finding');
    assert.equal(cmdi001.severity, 'High');
    assert.equal(cmdi001.result_status, 'fail');
    assert.equal(cmdi001.confidence, 'High');
    assert.equal((cmdi001.evidence as Record<string, unknown>).active_command_payloads_sent, 0);
  });

  await t.test('suppresses CMDI-001 false positives on benign HTTP 200 documentation examples', async () => {
    const docResp = makeResponse({
      url: 'https://app.example.com/docs/troubleshooting',
      statusCode: 200,
      contentType: 'text/html',
      body: `<html><body>
        <h2>Troubleshooting Guide</h2>
        <p>For example, if bash is missing a tool you may see the following sample output:</p>
        <pre class="example">/bin/sh: 1: jq: command not found</pre>
      </body></html>`,
    });
    const res = await commandInjectionPostureScanner.execute(
      makeContext({ primaryResponse: docResp, responses: [docResp] })
    );
    assert.equal(res.findings.some((f) => f.id === 'CMDI-001'), false);
    assert.ok(res.findings.some((f) => f.id === 'CMDI-006' && f.result_status === 'insufficient_evidence'));
  });

  await t.test('detects CMDI-004 for dangerous shell process sinks in supplied source while ignoring comments and safe execFile', async () => {
    const unsafeSource = `
      // Commented out: child_process.exec('ls ' + req.query.dir)
      import { execFile, exec } from 'child_process';
      export function safeList(dir: string) {
        return execFile('/bin/ls', ['-la', dir]);
      }
      export function unsafePing(req: any) {
        return exec('ping -c 1 ' + req.query.host);
      }
    `;
    const res = await commandInjectionPostureScanner.execute(
      makeContext({
        clientSourceEvidence: { source: 'uploaded', filename: 'diag.ts', content: unsafeSource },
      })
    );
    const cmdi004 = res.findings.find((f) => f.id === 'CMDI-004');
    assert.ok(cmdi004, 'Expected CMDI-004 finding');
    assert.equal(cmdi004.severity, 'High');
    assert.equal(cmdi004.result_status, 'warning');
    const sinks = (cmdi004.evidence as { sinks: Array<{ excerpt: string }> }).sinks;
    assert.equal(sinks.length, 1);
    assert.ok(sinks[0].excerpt.includes('req.query.host'));

    // Purely safe source with non-shell execFile and constant os.system("clear") produces zero CMDI-004
    const safeSource = `
      import { execFile } from 'child_process';
      export function ok() {
        return execFile('/usr/bin/git', ['status']);
      }
      // os.system(user_input)
    `;
    const safeRes = await commandInjectionPostureScanner.execute(
      makeContext({
        clientSourceEvidence: { source: 'uploaded', filename: 'safe.ts', content: safeSource },
      })
    );
    assert.equal(safeRes.findings.some((f) => f.id === 'CMDI-004'), false);
  });

  await t.test('emits CMDI-005 safely on malformed, oversized, prototype-polluted, and external-$ref specs', async () => {
    const protoPolluted = '{"openapi":"3.0.3","__proto__":{"polluted":true},"paths":{}}';
    const r1 = await commandInjectionPostureScanner.execute(
      makeContext({ apiSpecification: { source: 'uploaded', rawContent: protoPolluted } })
    );
    assert.ok(r1.findings.some((f) => f.id === 'CMDI-005'));
    assert.equal(({} as Record<string, unknown>).polluted, undefined);

    const extRefSpec = JSON.stringify({
      openapi: '3.0.3',
      info: { title: 'ExtRef', version: '1.0' },
      paths: {
        '/run': {
          get: {
            parameters: [{ $ref: 'http://169.254.169.254/latest/meta-data/' }],
            responses: { '200': { description: 'OK' } },
          },
        },
      },
    });
    const r2 = await commandInjectionPostureScanner.execute(
      makeContext({ apiSpecification: { source: 'uploaded', rawContent: extRefSpec } })
    );
    const cmdi005 = r2.findings.find((f) => f.id === 'CMDI-005');
    assert.ok(cmdi005);
    const blocked = (cmdi005.evidence as { blocked_external_refs: string[] }).blocked_external_refs;
    assert.ok(blocked.includes('http://169.254.169.254/latest/meta-data/'));
  });

  await t.test('emits honest CMDI-006 insufficient_evidence when no command evidence is available', async () => {
    const res = await commandInjectionPostureScanner.execute(makeContext());
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].id, 'CMDI-006');
    assert.equal(res.findings[0].result_status, 'insufficient_evidence');
    assert.equal(res.findings[0].severity, 'Informational');
  });

  await t.test('redacts secrets in excerpts, stays deterministic, respects toggles, and honors AbortSignal', async () => {
    const secretToken = ["ghp", "_1234567890abcdefghijklmnopQRSTUVWX"].join('');
    const errResp = makeResponse({
      url: `https://app.example.com/api/diag?api_key=supersecretkey999&cmd=ls`,
      statusCode: 500,
      body: `/bin/bash: line 1: curl -H "Authorization: Bearer ${secretToken}": command not found`,
    });
    const ctx = makeContext({ primaryResponse: errResp, responses: [errResp] });
    const r1 = await commandInjectionPostureScanner.execute(ctx);
    const r2 = await commandInjectionPostureScanner.execute(ctx);
    assert.deepEqual(r1.findings, r2.findings);

    const serialized = JSON.stringify(r1.findings);
    assert.equal(serialized.includes(secretToken), false, 'Raw GitHub/Bearer token must be redacted');
    assert.equal(serialized.includes('supersecretkey999'), false, 'Raw query api_key must be redacted');

    // Toggle inspectResponseErrors: false suppresses CMDI-001
    const toggled = await commandInjectionPostureScanner.execute(
      makeContext({
        primaryResponse: errResp,
        responses: [errResp],
        moduleSettings: { inspectResponseErrors: false },
      })
    );
    assert.equal(toggled.findings.some((f) => f.id === 'CMDI-001'), false);

    // AbortSignal stops cleanly
    const ac = new AbortController();
    ac.abort();
    const aborted = await commandInjectionPostureScanner.execute(
      makeContext({ primaryResponse: errResp, signal: ac.signal })
    );
    assert.deepEqual(aborted.findings, []);
  });
});
