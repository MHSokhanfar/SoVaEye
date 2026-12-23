import test from 'node:test';
import assert from 'node:assert/strict';
import {
  apiSecurityScanner,
  MAX_SPEC_INPUT_BYTES,
  type AuthorizedTargetContext,
  type ScannerExecutionContext,
  type ValidatedHttpResponse,
} from './index.ts';

function makeTarget(url = 'https://api.example.test/'): AuthorizedTargetContext {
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

function makeResponse(overrides: Partial<ValidatedHttpResponse> = {}): ValidatedHttpResponse {
  return {
    url: overrides.url ?? 'https://api.example.test/',
    statusCode: overrides.statusCode ?? 200,
    headers: overrides.headers ?? { 'content-type': 'text/html; charset=utf-8' },
    headerValues: overrides.headerValues,
    setCookieHeaders: overrides.setCookieHeaders,
    body: overrides.body ?? '<html><body>Landing</body></html>',
    contentType: overrides.contentType ?? 'text/html; charset=utf-8',
    fetchedAt: overrides.fetchedAt ?? '2026-12-03T12:00:00.000Z',
  };
}

function makeContext(overrides: Partial<ScannerExecutionContext> = {}): ScannerExecutionContext {
  const primaryResponse = overrides.primaryResponse ?? makeResponse();
  return {
    target: overrides.target ?? makeTarget(primaryResponse.url),
    primaryResponse,
    responses: overrides.responses ?? [primaryResponse],
    discoveredEndpoints: overrides.discoveredEndpoints ?? [
      { url: primaryResponse.url, method: 'GET', source: 'target' },
    ],
    crawl: null,
    apiSpecification: overrides.apiSpecification ?? null,
    apiDiscovery: overrides.apiDiscovery ?? null,
    activeScannerIds: overrides.activeScannerIds ?? [
      'api_security',
      'cors_security',
      'jwt_security',
      'security_headers',
      'tls_certificate_security',
    ],
    config: overrides.config ?? {
      profile: 'passive',
      passiveMode: true,
      readOnly: true,
      safeTestMode: true,
      maxDepth: 1,
      maxRequests: 3,
      requestTimeoutMs: 9000,
      moduleSettings: {},
    },
    signal: overrides.signal ?? new AbortController().signal,
    log: () => undefined,
  };
}

test('api_security — assesses hardened OpenAPI 3.0 JSON cleanly without false positives', async () => {
  const hardenedSpec = {
    openapi: '3.0.3',
    info: { title: 'Hardened Orders API', version: '2.0.0' },
    servers: [{ url: 'https://api.example.test' }],
    components: {
      securitySchemes: {
        OAuth2PKCE: {
          type: 'oauth2',
          flows: {
            authorizationCode: {
              authorizationUrl: 'https://auth.example.test/authorize',
              tokenUrl: 'https://auth.example.test/token',
              scopes: { 'orders:read': 'Read orders', 'orders:write': 'Create orders' },
            },
          },
        },
      },
      schemas: {
        OrderSummary: {
          type: 'object',
          additionalProperties: false,
          properties: {
            id: { type: 'string', format: 'uuid' },
            status: { type: 'string', enum: ['open', 'closed'] },
          },
        },
        CreateOrderInput: {
          type: 'object',
          additionalProperties: false,
          properties: {
            sku: { type: 'string', maxLength: 64 },
            quantity: { type: 'integer', minimum: 1, maximum: 50 },
          },
        },
      },
    },
    security: [{ OAuth2PKCE: ['orders:read'] }],
    paths: {
      '/v2/orders': {
        get: {
          parameters: [
            {
              name: 'limit',
              in: 'query',
              schema: { type: 'integer', minimum: 1, maximum: 100 },
            },
          ],
          responses: {
            '200': {
              description: 'OK',
              headers: { 'RateLimit-Limit': { schema: { type: 'integer' } } },
              content: {
                'application/json': {
                  schema: { type: 'array', items: { $ref: '#/components/schemas/OrderSummary' } },
                },
              },
            },
            '429': { description: 'Too Many Requests' },
          },
        },
        post: {
          security: [{ OAuth2PKCE: ['orders:write'] }],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/CreateOrderInput' },
              },
            },
          },
          responses: {
            '201': { description: 'Created' },
            '403': { description: 'Forbidden' },
            '429': { description: 'Too Many Requests' },
          },
        },
      },
      '/v2/orders/{orderId}': {
        get: {
          parameters: [
            {
              name: 'orderId',
              in: 'path',
              required: true,
              schema: { type: 'string', format: 'uuid' },
            },
          ],
          responses: {
            '200': {
              description: 'OK',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/OrderSummary' },
                },
              },
            },
            '403': { description: 'Forbidden' },
          },
        },
      },
    },
  };

  const res = await apiSecurityScanner.execute(
    makeContext({
      apiSpecification: { source: 'uploaded', parsedDocument: hardenedSpec },
    })
  );

  assert.equal(res.findings.length, 0);
  assert.equal(res.metadata?.specs_analyzed, 1);
  assert.equal(res.metadata?.total_spec_operations, 3);
  assert.ok((res.discoveredEndpoints?.length ?? 0) >= 3);
});

test('api_security — parses OpenAPI 3.0 YAML and detects auth, BOLA, BFLA, schema, pagination, PII, error schema, deprecation, and rate-limit issues', async () => {
  const vulnerableYaml = `
openapi: 3.0.3
info:
  title: Vulnerable Partner API
  version: 2.0.0
servers:
  - url: http://api.example.test
components:
  securitySchemes:
    BearerAuth:
      type: http
      scheme: bearer
    QueryKey:
      type: apiKey
      in: query
      name: api_key
    LegacyImplicit:
      type: oauth2
      flows:
        implicit:
          authorizationUrl: https://auth.example.test/auth
          scopes:
            "*": Full access
security:
  - BearerAuth: []
paths:
  /v1/users/{userId}:
    get:
      deprecated: true
      parameters:
        - name: userId
          in: path
          required: true
          schema:
            type: integer
      responses:
        "200":
          description: User
          content:
            application/json:
              schema:
                type: object
                properties:
                  id: { type: integer }
                  passwordHash: { type: string }
                  ssn: { type: string }
        "500":
          description: Error
          content:
            application/json:
              schema:
                type: object
                properties:
                  stackTrace: { type: string }
  /v2/users:
    get:
      responses:
        "200":
          description: All users
          content:
            application/json:
              schema:
                type: array
                items:
                  type: object
                  properties:
                    id: { type: string }
    post:
      requestBody:
        content:
          "*/*":
            schema:
              type: object
              additionalProperties: true
      responses:
        "201":
          description: Created
  /v2/admin/roles:
    delete:
      security: []
      responses:
        "200":
          description: Deleted
`;

  const res = await apiSecurityScanner.execute(
    makeContext({
      apiSpecification: {
        source: 'discovered',
        url: 'https://api.example.test/openapi.yaml',
        rawContent: vulnerableYaml,
      },
    })
  );

  const ids = res.findings.map((f) => f.id);
  for (const expectedId of [
    'API-SEC-001',
    'API-SEC-005',
    'API-SEC-006',
    'API-SEC-008',
    'API-SEC-009',
    'API-SEC-010',
    'API-SEC-011',
    'API-SEC-012',
    'API-SEC-013',
    'API-SEC-014',
    'API-SEC-015',
  ]) {
    assert.ok(ids.includes(expectedId), `Expected ${expectedId}, got [${ids.join(', ')}]`);
  }

  // BOLA and BFLA findings must explicitly declare static analysis limitations
  const bola = res.findings.find((f) => f.id === 'API-SEC-008')!;
  const bfla = res.findings.find((f) => f.id === 'API-SEC-009')!;
  assert.equal(bola.status, 'Potential Risk');
  assert.equal(bola.result_status, 'warning');
  assert.match(bola.limitations || '', /cannot prove/i);
  assert.equal(bfla.status, 'Potential Risk');
  assert.match(bfla.limitations || '', /cannot prove/i);
});

test('api_security — supports Swagger 2.0 and flags missing global authentication schemes (API-SEC-004)', async () => {
  const swagger2 = {
    swagger: '2.0',
    info: { title: 'Legacy Swagger API', version: '1.0' },
    host: 'legacy.example.test',
    basePath: '/api',
    schemes: ['https'],
    paths: {
      '/items': {
        post: {
          parameters: [
            {
              in: 'body',
              name: 'payload',
              schema: { type: 'object', additionalProperties: true },
            },
          ],
          responses: {
            '200': { description: 'OK' },
          },
        },
      },
    },
  };

  const res = await apiSecurityScanner.execute(
    makeContext({
      apiSpecification: { source: 'uploaded', rawContent: JSON.stringify(swagger2) },
    })
  );

  const ids = res.findings.map((f) => f.id);
  assert.ok(ids.includes('API-SEC-004'));
  assert.ok(ids.includes('API-SEC-010'));
});

test('api_security — blocks external and relative file $ref without network or disk access (API-SEC-003)', async () => {
  const specWithExternalRefs = {
    openapi: '3.0.1',
    info: { title: 'External Ref Spec', version: '1.0.0' },
    components: {
      securitySchemes: { Bearer: { type: 'http', scheme: 'bearer' } },
    },
    security: [{ Bearer: [] }],
    paths: {
      '/v1/docs': {
        get: {
          responses: {
            '200': {
              description: 'OK',
              content: {
                'application/json': {
                  schema: { $ref: 'http://169.254.169.254/latest/meta-data/iam.json' },
                },
              },
            },
            '400': {
              description: 'Err',
              content: {
                'application/json': {
                  schema: { $ref: 'file:///etc/passwd' },
                },
              },
            },
            '404': {
              description: 'Not found',
              content: {
                'application/json': {
                  schema: { $ref: '../secrets/common.yaml#/Key' },
                },
              },
            },
            '429': { description: 'Rate limited' },
          },
        },
      },
    },
  };

  const res = await apiSecurityScanner.execute(
    makeContext({
      apiSpecification: { source: 'uploaded', parsedDocument: specWithExternalRefs },
    })
  );

  const extRefFinding = res.findings.find((f) => f.id === 'API-SEC-003');
  assert.ok(extRefFinding, 'Expected API-SEC-003');
  assert.equal(extRefFinding.result_status, 'fail');
  assert.equal(extRefFinding.evidence.external_fetching_performed, false);
  const blocked = extRefFinding.evidence.blocked_external_refs as string[];
  assert.equal(blocked.length, 3);
});

test('api_security — safely rejects malformed JSON/YAML, prototype pollution, custom YAML tags, and oversized specs (API-SEC-002)', async () => {
  // 1. Prototype pollution
  const protoRes = await apiSecurityScanner.execute(
    makeContext({
      apiSpecification: {
        source: 'uploaded',
        rawContent: '{"openapi":"3.0.0","__proto__":{"polluted":true},"paths":{}}',
      },
    })
  );
  const protoFinding = protoRes.findings.find((f) => f.id === 'API-SEC-002');
  assert.ok(protoFinding);
  assert.equal(protoFinding.evidence.validation_error_code, 'PROTOTYPE_POLLUTION_REJECTED');
  assert.equal(({} as Record<string, unknown>).polluted, undefined);

  // 2. Dangerous YAML tag !!js/function
  const yamlTagRes = await apiSecurityScanner.execute(
    makeContext({
      apiSpecification: {
        source: 'uploaded',
        rawContent: 'openapi: 3.0.0\npaths:\n  /x: !!js/function "function(){return 1}"\n',
      },
    })
  );
  const yamlTagFinding = yamlTagRes.findings.find((f) => f.id === 'API-SEC-002');
  assert.ok(yamlTagFinding);
  assert.equal(yamlTagFinding.evidence.validation_error_code, 'UNSUPPORTED_YAML_CONSTRUCT');

  // 3. Oversized spec (> 512 KB)
  const oversized = `{"openapi":"3.0.0","paths":{},"x-pad":"${'A'.repeat(MAX_SPEC_INPUT_BYTES + 2048)}"}`;
  const sizeRes = await apiSecurityScanner.execute(
    makeContext({
      apiSpecification: { source: 'uploaded', rawContent: oversized },
    })
  );
  const sizeFinding = sizeRes.findings.find((f) => f.id === 'API-SEC-002');
  assert.ok(sizeFinding);
  assert.equal(sizeFinding.evidence.validation_error_code, 'INPUT_TOO_LARGE');

  // 4. Malformed non-OpenAPI JSON
  const badRootRes = await apiSecurityScanner.execute(
    makeContext({
      apiSpecification: { source: 'uploaded', rawContent: '{"hello":"world"}' },
    })
  );
  const badRootFinding = badRootRes.findings.find((f) => f.id === 'API-SEC-002');
  assert.ok(badRootFinding);
  assert.equal(badRootFinding.evidence.validation_error_code, 'UNSUPPORTED_SPEC_STRUCTURE');
});

test('api_security — detects and strictly redacts embedded secrets and weak JWT examples in specs (API-SEC-007) without leaking raw tokens', async () => {
  const rawAwsKey = ["AK", "IAIOSFODNN7EXAMPLE"].join('');
  const rawStripeKey = ["sk_live", "_51SuperSecretTestValue999888777"].join('');
  const unsignedJwtHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const unsignedJwtPayload = Buffer.from(JSON.stringify({ sub: 'u1', password: 'raw-secret-password' })).toString('base64url');
  const rawJwt = `${unsignedJwtHeader}.${unsignedJwtPayload}.`;

  const specWithSecrets = {
    openapi: '3.0.3',
    info: { title: 'Leaky Spec', version: '1.0.0' },
    components: { securitySchemes: { Bearer: { type: 'http', scheme: 'bearer' } } },
    security: [{ Bearer: [] }],
    paths: {
      '/v1/ping': {
        get: {
          description: `Example token ${rawJwt} and keys ${rawAwsKey} / ${rawStripeKey}`,
          responses: {
            '200': { description: 'OK' },
            '429': { description: 'Too Many Requests' },
          },
        },
      },
    },
  };

  const res = await apiSecurityScanner.execute(
    makeContext({
      apiSpecification: { source: 'uploaded', rawContent: JSON.stringify(specWithSecrets) },
    })
  );

  const secretFinding = res.findings.find((f) => f.id === 'API-SEC-007');
  assert.ok(secretFinding, 'Expected API-SEC-007');
  assert.equal(secretFinding.severity, 'High');
  assert.equal(secretFinding.evidence.reused_jwt_logic, 'jwtSecurityScanner.inspectJwtTokensInText');

  const serialized = JSON.stringify(res.findings);
  assert.equal(serialized.includes(rawAwsKey), false, 'Raw AWS key must be redacted');
  assert.equal(serialized.includes(rawStripeKey), false, 'Raw Stripe key must be redacted');
  assert.equal(serialized.includes(rawJwt), false, 'Raw JWT must be redacted');
});

test('api_security — observes Swagger UI HTML, JSON API error disclosure, and avoids duplicating CORS/Header/HTTP-JWT findings', async () => {
  const swaggerHtml = makeResponse({
    url: 'https://api.example.test/docs',
    headers: {
      'content-type': 'text/html',
      'access-control-allow-origin': '*',
      'access-control-allow-credentials': 'true',
    },
    body: '<html><head><script src="/swagger-ui-bundle.js"></script></head><body><div id="swagger-ui"></div></body></html>',
  });

  const apiErrorResp = makeResponse({
    url: 'https://api.example.test/api/v1/orders',
    statusCode: 500,
    headers: { 'content-type': 'application/json' },
    contentType: 'application/json',
    body: JSON.stringify({
      error: 'Database failure',
      stack: 'Error: boom at /srv/app/orders.ts:42:11',
      sql: 'SELECT * FROM orders',
    }),
  });

  const res = await apiSecurityScanner.execute(
    makeContext({
      primaryResponse: swaggerHtml,
      responses: [swaggerHtml, apiErrorResp],
    })
  );

  const ids = res.findings.map((f) => f.id);
  assert.ok(ids.includes('API-SEC-001'));
  assert.ok(ids.includes('API-SEC-013'));
  assert.ok(ids.includes('API-SEC-015'));
  // Must NOT emit CORS-* or HDR-* or JWT-* findings
  assert.equal(ids.some((id) => id.startsWith('CORS-') || id.startsWith('HDR-') || id.startsWith('JWT-')), false);
});

test('api_security — returns honest API-SEC-016 insufficient_evidence when no spec or API responses exist, and respects determinism & cancellation', async () => {
  const htmlOnly = makeResponse({
    url: 'https://www.example.test/',
    body: '<html><body><a href="/api/v1/health">Health</a></body></html>',
  });

  const r1 = await apiSecurityScanner.execute(makeContext({ primaryResponse: htmlOnly }));
  const r2 = await apiSecurityScanner.execute(makeContext({ primaryResponse: htmlOnly }));
  assert.equal(r1.findings.length, 1);
  assert.equal(r1.findings[0].id, 'API-SEC-016');
  assert.equal(r1.findings[0].result_status, 'insufficient_evidence');
  assert.deepEqual(r1.findings, r2.findings);

  const ac = new AbortController();
  ac.abort();
  const aborted = await apiSecurityScanner.execute(
    makeContext({ primaryResponse: htmlOnly, signal: ac.signal })
  );
  assert.equal(aborted.findings.length, 0);
});
