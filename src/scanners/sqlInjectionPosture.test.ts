import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  sqlInjectionPostureScanner,
  type ScannerExecutionContext,
  type ValidatedHttpResponse,
} from './index.ts';

function makeResponse(overrides: Partial<ValidatedHttpResponse> = {}): ValidatedHttpResponse {
  return {
    url: 'https://api.example.com/v2/orders',
    statusCode: 200,
    headers: {
      'content-type': 'application/json; charset=utf-8',
    },
    setCookieHeaders: [],
    body: '{"items":[]}',
    contentType: 'application/json; charset=utf-8',
    fetchedAt: '2026-12-03T00:00:00.000Z',
    ...overrides,
  };
}

function makeContext(
  overrides: Partial<ScannerExecutionContext> & {
    moduleSettings?: Record<string, unknown>;
    targetUrl?: string;
  } = {}
): ScannerExecutionContext {
  const url = overrides.targetUrl ?? overrides.primaryResponse?.url ?? 'https://api.example.com/v2/orders';
  const parsedUrl = new URL(url);
  const primaryResponse = overrides.primaryResponse ?? makeResponse({ url });
  return {
    target: {
      url,
      parsedUrl,
      hostname: parsedUrl.hostname,
      protocol: parsedUrl.protocol === 'https:' ? 'https:' : 'http:',
      allowedDomains: [parsedUrl.hostname],
      authorizationConfirmed: true,
      isSandbox: false,
    },
    primaryResponse,
    responses: overrides.responses ?? [primaryResponse],
    redirectResponses: [],
    discoveredEndpoints: [{ url, method: 'GET', source: 'target' }],
    crawl: null,
    apiSpecification: overrides.apiSpecification ?? null,
    apiDiscovery: overrides.apiDiscovery ?? null,
    activeScannerIds: overrides.activeScannerIds ?? ['sql_injection_posture'],
    config: {
      profile: 'passive',
      passiveMode: true,
      readOnly: true,
      safeTestMode: true,
      maxDepth: 1,
      maxRequests: 5,
      requestTimeoutMs: 9000,
      moduleSettings: overrides.moduleSettings ?? {},
    },
    signal: overrides.signal ?? new AbortController().signal,
    log: () => undefined,
  };
}

describe('sql_injection_posture scanner (Stage 7F)', () => {
  it('declares passive, verified metadata and functional configuration schema', () => {
    assert.equal(sqlInjectionPostureScanner.id, 'sql_injection_posture');
    assert.equal(sqlInjectionPostureScanner.executionMode, 'passive');
    assert.equal(sqlInjectionPostureScanner.passiveOnly, true);
    assert.equal(sqlInjectionPostureScanner.completeness, 'verified');
    assert.equal(typeof sqlInjectionPostureScanner.execute, 'function');
    const keys = Object.keys(sqlInjectionPostureScanner.configurationSchema);
    assert.deepEqual(keys, [
      'inspectOpenApiSpecs',
      'inspectResponseErrors',
      'flagUnconstrainedQueryParams',
      'maxSpecBytes',
    ]);
  });

  it('detects SQLI-002 risky raw-query/filter/sort params and SQLI-003 unconstrained DB-facing OpenAPI params', async () => {
    const specYaml = `
openapi: 3.0.3
info:
  title: Orders Service
  version: 1.0.0
paths:
  /api/orders:
    get:
      parameters:
        - name: where_clause
          in: query
          schema:
            type: string
        - name: sortBy
          in: query
          schema:
            type: string
        - name: customerName
          in: query
          schema:
            type: string
        - name: status
          in: query
          schema:
            type: string
            enum: [pending, paid, shipped]
      responses:
        '200':
          description: OK
  /api/users/{userKey}:
    post:
      parameters:
        - name: userKey
          in: path
          required: true
          schema:
            type: string
        - name: X-Tenant-Filter
          in: header
          schema:
            type: string
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                rawSql:
                  type: string
                notes:
                  type: string
      responses:
        '200':
          description: OK
`;

    const result = await sqlInjectionPostureScanner.execute(
      makeContext({
        apiSpecification: { source: 'uploaded', rawContent: specYaml },
      })
    );

    const sqli002 = result.findings.find((f) => f.id === 'SQLI-002');
    assert.ok(sqli002, 'Expected SQLI-002 for risky raw-query and unconstrained sort/filter parameters');
    assert.equal(sqli002.severity, 'High');
    assert.equal(sqli002.result_status, 'warning');
    assert.ok(sqli002.limitations && sqli002.limitations.length > 20);
    const riskyParams = (sqli002.evidence?.spec_parameters as Array<{ name: string }>) ?? [];
    assert.ok(riskyParams.some((p) => p.name === 'where_clause'));
    assert.ok(riskyParams.some((p) => p.name === 'sortBy'));
    assert.ok(riskyParams.some((p) => p.name === 'rawSql'));
    assert.ok(!riskyParams.some((p) => p.name === 'status'), 'Enum-constrained status param must not be flagged');

    const sqli003 = result.findings.find((f) => f.id === 'SQLI-003');
    assert.ok(sqli003, 'Expected SQLI-003 for unconstrained DB-facing query/path/header/body inputs');
    assert.equal(sqli003.severity, 'Medium');
    const unconstrained = (sqli003.evidence?.parameters as Array<{ name: string }>) ?? [];
    assert.ok(unconstrained.some((p) => p.name === 'customerName'));
    assert.ok(unconstrained.some((p) => p.name === 'userKey'));
  });

  it('does not false-positive when OpenAPI parameters are strictly constrained by enum, pattern, or integer types', async () => {
    const hardenedSpec = JSON.stringify({
      openapi: '3.0.3',
      info: { title: 'Hardened Orders API', version: '1.0.0' },
      paths: {
        '/api/orders/{orderId}': {
          get: {
            parameters: [
              { name: 'orderId', in: 'path', required: true, schema: { type: 'integer', minimum: 1 } },
              { name: 'sortBy', in: 'query', schema: { type: 'string', enum: ['created_at', 'total'] } },
              { name: 'search', in: 'query', schema: { type: 'string', pattern: '^[a-zA-Z0-9 -]{1,40}$', maxLength: 40 } },
            ],
            responses: { '200': { description: 'OK' } },
          },
        },
      },
    });

    const result = await sqlInjectionPostureScanner.execute(
      makeContext({
        apiSpecification: { source: 'uploaded', rawContent: hardenedSpec },
      })
    );

    assert.equal(result.findings.find((f) => f.id === 'SQLI-001'), undefined);
    assert.equal(result.findings.find((f) => f.id === 'SQLI-002'), undefined);
    assert.equal(result.findings.find((f) => f.id === 'SQLI-003'), undefined);
    assert.equal(result.findings.find((f) => f.id === 'SQLI-004'), undefined);
    assert.equal(result.findings.find((f) => f.id === 'SQLI-006'), undefined);
  });

  it('detects database-specific SQL error signatures (MySQL, PostgreSQL, MSSQL, Oracle, SQLite, SQLSTATE) in SQLI-001', async () => {
    const samples = [
      {
        engine: 'MySQL',
        body: "Error: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '' at line 1",
      },
      {
        engine: 'PostgreSQL',
        body: 'PSQLException: ERROR: syntax error at or near "ORDER" at character 42',
      },
      {
        engine: 'MSSQL',
        body: "Microsoft OLE DB Provider for SQL Server: Unclosed quotation mark after the character string 'admin'.",
      },
      {
        engine: 'Oracle',
        body: 'Database failure: ORA-00933: SQL command not properly ended',
      },
      {
        engine: 'SQLite',
        body: 'sqlite3.OperationalError: near "UNION": syntax error',
      },
      {
        engine: 'SQLSTATE',
        body: 'SQLSTATE[42000]: Syntax error or access violation: 1064',
      },
    ];

    for (const sample of samples) {
      const result = await sqlInjectionPostureScanner.execute(
        makeContext({
          primaryResponse: makeResponse({
            statusCode: 500,
            contentType: 'text/plain',
            body: sample.body,
          }),
        })
      );
      const sqli001 = result.findings.find((f) => f.id === 'SQLI-001');
      assert.ok(sqli001, `Expected SQLI-001 for ${sample.engine}`);
      assert.equal(sqli001.severity, 'High');
      assert.equal(sqli001.result_status, 'fail');
    }
  });

  it('does not trigger SQLI-001 on generic HTTP 500 errors or benign documentation examples', async () => {
    const generic500 = await sqlInjectionPostureScanner.execute(
      makeContext({
        primaryResponse: makeResponse({
          statusCode: 500,
          contentType: 'application/json',
          body: '{"error":"Internal Server Error","requestId":"req-12345"}',
        }),
      })
    );
    assert.equal(generic500.findings.find((f) => f.id === 'SQLI-001'), undefined);
    assert.ok(generic500.findings.some((f) => f.id === 'SQLI-006'));

    const docPage = await sqlInjectionPostureScanner.execute(
      makeContext({
        primaryResponse: makeResponse({
          statusCode: 200,
          contentType: 'text/html',
          body: '<html><body><h1>SQL Troubleshooting Guide</h1><p>For example, you might see an example error like: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server.</p></body></html>',
        }),
      })
    );
    assert.equal(docPage.findings.find((f) => f.id === 'SQLI-001'), undefined);
  });

  it('detects SQLI-004 for DB driver/ORM/header disclosure and OpenAPI verbose DB error schema', async () => {
    const specWithDbErrorSchema = JSON.stringify({
      openapi: '3.0.3',
      info: { title: 'Catalog API', version: '1.0.0' },
      paths: {
        '/api/products': {
          get: {
            responses: {
              '500': {
                description: 'Server Error',
                content: {
                  'application/json': {
                    schema: {
                      type: 'object',
                      properties: {
                        message: { type: 'string' },
                        sql_query: { type: 'string' },
                        sqlstate: { type: 'string' },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
    });

    const result = await sqlInjectionPostureScanner.execute(
      makeContext({
        primaryResponse: makeResponse({
          statusCode: 500,
          headers: {
            'content-type': 'application/json',
            'x-db-engine': 'PostgreSQL 15.4',
          },
          body: '{"error":"PrismaClientKnownRequestError while executing query on PostgreSQL 15.4"}',
        }),
        apiSpecification: { source: 'uploaded', rawContent: specWithDbErrorSchema },
      })
    );

    const sqli004 = result.findings.find((f) => f.id === 'SQLI-004');
    assert.ok(sqli004, 'Expected SQLI-004 for ORM/driver/header and OpenAPI error schema disclosure');
    assert.equal(sqli004.severity, 'Medium');
    assert.equal(sqli004.result_status, 'warning');
  });

  it('safely handles malformed, oversized, prototype-polluted, and external-$ref OpenAPI specs via SQLI-005', async () => {
    const malformed = await sqlInjectionPostureScanner.execute(
      makeContext({
        apiSpecification: { source: 'uploaded', rawContent: '{ bad json: [' },
      })
    );
    assert.ok(malformed.findings.some((f) => f.id === 'SQLI-005'));

    const externalRef = await sqlInjectionPostureScanner.execute(
      makeContext({
        apiSpecification: {
          source: 'uploaded',
          rawContent: JSON.stringify({
            openapi: '3.0.3',
            info: { title: 'External Ref Spec', version: '1.0.0' },
            paths: {
              '/api/items': {
                get: {
                  parameters: [{ $ref: 'https://evil.example.invalid/params.yaml#/Sort' }],
                  responses: { '200': { description: 'OK' } },
                },
              },
            },
          }),
        },
      })
    );
    assert.ok(externalRef.findings.some((f) => f.id === 'SQLI-005'));

    const oversized = await sqlInjectionPostureScanner.execute(
      makeContext({
        apiSpecification: { source: 'uploaded', rawContent: 'a'.repeat(10_000) },
        moduleSettings: { maxSpecBytes: 4096 },
      })
    );
    assert.ok(oversized.findings.some((f) => f.id === 'SQLI-005'));

    const protoPolluted = await sqlInjectionPostureScanner.execute(
      makeContext({
        apiSpecification: {
          source: 'uploaded',
          rawContent: '{"openapi":"3.0.3","__proto__":{"polluted":true},"paths":{}}',
        },
      })
    );
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
    assert.ok(protoPolluted.findings.some((f) => f.id === 'SQLI-005'));
  });

  it('redacts database connection strings, bearer tokens, and query secrets from evidence and URLs', async () => {
    const result = await sqlInjectionPostureScanner.execute(
      makeContext({
        targetUrl: ["https://api.example.com/v2/orders?api_key=sk_live", "_SUPERSECRET12345&sortBy=name"].join(''),
        primaryResponse: makeResponse({
          url: ["https://api.example.com/v2/orders?api_key=sk_live", "_SUPERSECRET12345&sortBy=name"].join(''),
          statusCode: 500,
          body: ["PSQLException: ERROR: syntax error at or near \"DROP\" while using postg", "res://admin:SuperSecretPass99@db.internal:5432/prod with Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef.ghijkl"].join(''),
        }),
      })
    );

    const serialized = JSON.stringify(result.findings);
    assert.ok(!serialized.includes('SuperSecretPass99'), 'DB password must be redacted');
    assert.ok(!serialized.includes(["sk_live", "_SUPERSECRET12345"].join('')), 'Query API key must be redacted');
    assert.ok(!serialized.includes('eyJhbGciOiJIUzI1NiJ9'), 'Bearer JWT must be redacted');
  });

  it('emits honest SQLI-006 insufficient_evidence when no API spec, SQL errors, or risky parameters exist', async () => {
    const result = await sqlInjectionPostureScanner.execute(makeContext());
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].id, 'SQLI-006');
    assert.equal(result.findings[0].result_status, 'insufficient_evidence');
    assert.equal(result.findings[0].severity, 'Informational');
  });

  it('respects module configuration toggles, determinism, and abort cancellation', async () => {
    const ctx = makeContext({
      primaryResponse: makeResponse({
        statusCode: 500,
        body: 'SQLSTATE[42000]: Syntax error or access violation',
      }),
      moduleSettings: {
        inspectResponseErrors: false,
        inspectOpenApiSpecs: false,
        flagUnconstrainedQueryParams: false,
      },
    });
    const disabledRes = await sqlInjectionPostureScanner.execute(ctx);
    assert.equal(disabledRes.findings.find((f) => f.id === 'SQLI-001'), undefined);
    assert.ok(disabledRes.findings.some((f) => f.id === 'SQLI-006'));

    const detCtx = makeContext({
      primaryResponse: makeResponse({
        statusCode: 500,
        body: 'SQLSTATE[42000]: Syntax error or access violation',
      }),
    });
    const r1 = await sqlInjectionPostureScanner.execute(detCtx);
    const r2 = await sqlInjectionPostureScanner.execute(detCtx);
    assert.deepEqual(r1.findings, r2.findings);

    const ac = new AbortController();
    ac.abort();
    const aborted = await sqlInjectionPostureScanner.execute(
      makeContext({ signal: ac.signal })
    );
    assert.equal(aborted.findings.length, 0);
  });
});
