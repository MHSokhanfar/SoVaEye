import test from 'node:test';
import assert from 'node:assert/strict';
import {
  IMPLEMENTED_NATIVE_SCANNERS,
  PLANNED_SCANNER_MODULES,
  SANDBOX_TARGET_URL,
  createDefaultScannerRegistry,
  executeAssessmentPlan,
  prepareAssessmentPlan,
  type ValidatedHttpResponse,
} from './index.ts';
import {
  defaultAssessmentModuleRegistry,
  defaultInfrastructureRegistry,
} from '../infrastructure/index.ts';

function makePublicResponse(overrides: Partial<ValidatedHttpResponse> = {}): ValidatedHttpResponse {
  return {
    url: overrides.url ?? 'https://portal.example.test/',
    statusCode: overrides.statusCode ?? 200,
    headers: overrides.headers ?? { 'content-type': 'text/html; charset=utf-8' },
    body: overrides.body ?? '<html><body>Portal</body></html>',
    contentType: overrides.contentType ?? 'text/html; charset=utf-8',
    fetchedAt: overrides.fetchedAt ?? '2026-12-03T12:00:00.000Z',
  };
}

test('Stage 7E Integration 1 — Registry exposes exactly 19 Web/API scanners (19 verified executable, 0 incomplete, 0 planned)', () => {
  const registry = createDefaultScannerRegistry();
  const descriptors = registry.listPluginApiDescriptors();

  assert.equal(descriptors.length, 19);
  assert.equal(IMPLEMENTED_NATIVE_SCANNERS.length, 19);
  assert.equal(PLANNED_SCANNER_MODULES.length, 0);

  const apiDesc = descriptors.find((d) => d.id === 'api_security');
  const gqlDesc = descriptors.find((d) => d.id === 'graphql_security');
  assert.ok(apiDesc && gqlDesc);
  assert.equal(apiDesc.executable, true);
  assert.equal(apiDesc.completeness, 'verified');
  assert.equal(apiDesc.auditClassification, 'implemented_and_verified');
  assert.equal(gqlDesc.executable, true);
  assert.equal(gqlDesc.completeness, 'verified');
  assert.equal(gqlDesc.auditClassification, 'implemented_and_verified');

  const plannedIds = descriptors.filter((d) => d.implementationStatus === 'planned').map((d) => d.id);
  assert.deepEqual(plannedIds, []);
});

test('Stage 7E Integration 2 — Orchestrator executes api_security and graphql_security end-to-end with supplied OpenAPI + GraphQL SDL evidence on sandbox', async () => {
  const registry = createDefaultScannerRegistry();
  const plan = prepareAssessmentPlan(registry, {
    targetUrl: SANDBOX_TARGET_URL,
    profile: 'passive',
    authorizationConfirmed: true,
    apiSpecification: {
      source: 'uploaded',
      rawContent: `
openapi: 3.0.3
info:
  title: Sandbox Demo API
  version: 1.0.0
paths:
  /v1/accounts/{accountId}:
    get:
      parameters:
        - name: accountId
          in: path
          required: true
          schema:
            type: integer
      responses:
        '200':
          description: Account
          content:
            application/json:
              schema:
                type: object
                properties:
                  id: { type: integer }
                  passwordHash: { type: string }
`,
    },
    graphqlEvidence: {
      source: 'uploaded',
      schemaSdl: `
type Query {
  user(id: ID!): User
  users: [User!]!
}
type Mutation {
  deleteUser(id: ID!): Boolean
}
type User {
  id: ID!
  passwordHash: String
  friends: [User!]!
}
`,
      gatewayConfig: {
        introspectionEnabled: true,
        maxDepth: null,
        maxComplexity: null,
        batchingEnabled: true,
        rateLimitConfigured: false,
      },
    },
  });

  const report = await executeAssessmentPlan({
    registry,
    plan,
    validatePublicTarget: async () => {
      throw new Error('Sandbox must not invoke DNS validation');
    },
    fetchValidatedResponse: async () => {
      throw new Error('Sandbox must not invoke outbound fetch');
    },
  });

  assert.equal(report.scan_statistics.scanners_executed.length, 19);
  assert.equal(report.scan_statistics.scanners_failed?.length, 0);
  assert.equal(report.scan_statistics.scanner_outcomes?.api_security, 'executed');
  assert.equal(report.scan_statistics.scanner_outcomes?.graphql_security, 'executed');

  const apiFindings = report.findings.filter((f) => f.scanner_name === 'api_security');
  const gqlFindings = report.findings.filter((f) => f.scanner_name === 'graphql_security');

  assert.ok(apiFindings.some((f) => f.id === 'API-SEC-004'));
  assert.ok(apiFindings.some((f) => f.id === 'API-SEC-008'));
  assert.ok(apiFindings.some((f) => f.id === 'API-SEC-012'));

  assert.ok(gqlFindings.some((f) => f.id === 'GRAPHQL-SEC-001'));
  assert.ok(gqlFindings.some((f) => f.id === 'GRAPHQL-SEC-003'));
  assert.ok(gqlFindings.some((f) => f.id === 'GRAPHQL-SEC-004'));
  assert.ok(gqlFindings.some((f) => f.id === 'GRAPHQL-SEC-007'));
});

test('Stage 7E Integration 3 — Bounded read-only discovery runs ONLY under standard profile when explicitly opted in via module settings', async () => {
  const registry = createDefaultScannerRegistry();
  let apiDiscoveryCalls = 0;
  let gqlDiscoveryCalls = 0;

  // Passive profile: discovery hooks must NOT run even if settings flag is toggled true
  const passivePlan = prepareAssessmentPlan(registry, {
    targetUrl: 'https://portal.example.test/',
    profile: 'passive',
    authorizationConfirmed: true,
    enabledPlugins: ['api_security', 'graphql_security'],
    moduleSettings: {
      api_security: { enableBoundedSpecDiscovery: true },
      graphql_security: { enableBoundedEndpointDiscovery: true },
    },
  });

  await executeAssessmentPlan({
    registry,
    plan: passivePlan,
    validatePublicTarget: async (raw) => new URL(raw),
    fetchValidatedResponse: async () => makePublicResponse(),
    fetchApiDiscovery: async () => {
      apiDiscoveryCalls += 1;
      return {
        checkedUrls: ['https://portal.example.test/openapi.json'],
        discoveredSpecs: [],
        discoveredDocsUrls: [],
        fetchedAt: new Date().toISOString(),
      };
    },
    fetchGraphqlDiscovery: async () => {
      gqlDiscoveryCalls += 1;
      return {
        checkedUrls: ['https://portal.example.test/graphql'],
        detectedEndpoints: [],
        observedResponses: [],
        introspectionProbeAttempted: false,
        introspectionEnabled: null,
        fetchedAt: new Date().toISOString(),
      };
    },
  });

  assert.equal(apiDiscoveryCalls, 0);
  assert.equal(gqlDiscoveryCalls, 0);

  // Standard profile + opt-in: bounded discovery runs and feeds discovered spec & GraphQL response into scanners
  const standardPlan = prepareAssessmentPlan(registry, {
    targetUrl: 'https://portal.example.test/',
    profile: 'standard',
    authorizationConfirmed: true,
    enabledPlugins: ['api_security', 'graphql_security'],
    moduleSettings: {
      api_security: { enableBoundedSpecDiscovery: true },
      graphql_security: { enableBoundedEndpointDiscovery: true },
    },
  });

  const stdReport = await executeAssessmentPlan({
    registry,
    plan: standardPlan,
    validatePublicTarget: async (raw) => new URL(raw),
    fetchValidatedResponse: async () => makePublicResponse(),
    fetchApiDiscovery: async () => {
      apiDiscoveryCalls += 1;
      return {
        checkedUrls: ['https://portal.example.test/openapi.json'],
        discoveredSpecs: [
          {
            url: 'https://portal.example.test/openapi.json',
            statusCode: 200,
            contentType: 'application/json',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              openapi: '3.0.0',
              info: { title: 'Discovered', version: '1.0' },
              paths: { '/v1/health': { get: { responses: { '200': { description: 'OK' } } } } },
            }),
          },
        ],
        discoveredDocsUrls: [],
        fetchedAt: new Date().toISOString(),
      };
    },
    fetchGraphqlDiscovery: async () => {
      gqlDiscoveryCalls += 1;
      return {
        checkedUrls: ['https://portal.example.test/graphql'],
        detectedEndpoints: ['https://portal.example.test/graphql'],
        observedResponses: [
          makePublicResponse({
            url: 'https://portal.example.test/graphql?query=%7B__typename%7D',
            headers: { 'content-type': 'application/json' },
            contentType: 'application/json',
            body: JSON.stringify({
              errors: [{ message: 'Cannot query field "usr". Did you mean "user"?' }],
            }),
          }),
        ],
        introspectionProbeAttempted: false,
        introspectionEnabled: null,
        fetchedAt: new Date().toISOString(),
      };
    },
  });

  assert.equal(apiDiscoveryCalls, 1);
  assert.equal(gqlDiscoveryCalls, 1);
  assert.ok(stdReport.findings.some((f) => f.id === 'API-SEC-001'));
  assert.ok(stdReport.findings.some((f) => f.id === 'GRAPHQL-SEC-009'));
  assert.equal(stdReport.scan_statistics.requests_sent, 3); // 1 primary + 1 api + 1 gql
});

test('Stage 7E Integration 4 — Regression guard confirms Enterprise (60/60) and Base Adapters (11/11) remain separate and complete', () => {
  const enterprise = defaultAssessmentModuleRegistry.getMetrics();
  assert.equal(enterprise.totalCatalogModules, 60);
  assert.equal(enterprise.operationalModuleCount, 60);
  assert.equal(enterprise.plannedModules, 0);

  const adapters = defaultInfrastructureRegistry.listAdapters();
  assert.equal(adapters.length, 11);
  assert.equal(adapters.filter((a) => a.executable).length, 11);
});
