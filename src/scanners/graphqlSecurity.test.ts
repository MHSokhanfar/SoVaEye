import test from 'node:test';
import assert from 'node:assert/strict';
import {
  graphqlSecurityScanner,
  MAX_SPEC_INPUT_BYTES,
  type AuthorizedTargetContext,
  type ScannerExecutionContext,
  type ValidatedHttpResponse,
} from './index.ts';

function makeTarget(url = 'https://api.example.test/graphql'): AuthorizedTargetContext {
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
    body: overrides.body ?? '<html><body>App</body></html>',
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
    discoveredEndpoints: [{ url: primaryResponse.url, method: 'GET', source: 'target' }],
    crawl: null,
    graphqlEvidence: overrides.graphqlEvidence ?? null,
    graphqlDiscovery: overrides.graphqlDiscovery ?? null,
    config: overrides.config ?? {
      profile: 'passive',
      passiveMode: true,
      readOnly: true,
      safeTestMode: true,
      maxDepth: 1,
      maxRequests: 2,
      requestTimeoutMs: 9000,
      moduleSettings: {},
    },
    signal: overrides.signal ?? new AbortController().signal,
    log: () => undefined,
  };
}

test('graphql_security — hardened SDL + hardened gatewayConfig produces zero findings', async () => {
  const hardenedSdl = `
    type Query {
      viewer: Viewer @auth
      articles(first: Int, after: String): [Article!]! @auth
    }
    type Mutation {
      updateProfile(displayName: String!): Viewer @auth
    }
    type Viewer {
      id: ID!
      displayName: String!
    }
    type Article {
      id: ID!
      title: String!
    }
  `;

  const res = await graphqlSecurityScanner.execute(
    makeContext({
      graphqlEvidence: {
        source: 'uploaded',
        endpointUrl: 'https://api.example.test/graphql',
        schemaSdl: hardenedSdl,
        gatewayConfig: {
          introspectionEnabled: false,
          maxDepth: 6,
          maxComplexity: 250,
          batchingEnabled: false,
          rateLimitConfigured: true,
          persistedQueriesOnly: true,
        },
      },
    })
  );

  assert.equal(res.findings.length, 0);
  assert.equal(res.metadata?.schema_parsed, true);
  assert.equal(res.metadata?.schema_format, 'sdl');
});

test('graphql_security — analyzes SDL schema for cycles, unbounded lists, sensitive fields, admin ops, unguarded mutations, object/field auth gaps, and gateway config', async () => {
  const riskySdl = `
    type Query {
      user(id: ID!): User
      users: [User!]!
      adminAuditLogs: [String!]!
    }
    type Mutation {
      deleteUser(id: ID!): Boolean
      grantAdminRole(userId: ID!, role: String!): User
    }
    type User {
      id: ID!
      email: String
      passwordHash: String
      posts: [Post!]!
    }
    type Post {
      id: ID!
      title: String
      author: User!
    }
  `;

  const res = await graphqlSecurityScanner.execute(
    makeContext({
      graphqlEvidence: {
        source: 'uploaded',
        endpointUrl: 'https://api.example.test/graphql',
        schemaSdl: riskySdl,
        gatewayConfig: {
          introspectionEnabled: true,
          maxDepth: null,
          maxComplexity: null,
          batchingEnabled: true,
          rateLimitConfigured: false,
        },
      },
    })
  );

  const ids = res.findings.map((f) => f.id);
  for (const expectedId of [
    'GRAPHQL-SEC-001',
    'GRAPHQL-SEC-003',
    'GRAPHQL-SEC-004',
    'GRAPHQL-SEC-005',
    'GRAPHQL-SEC-006',
    'GRAPHQL-SEC-007',
    'GRAPHQL-SEC-008',
    'GRAPHQL-SEC-010',
    'GRAPHQL-SEC-011',
  ]) {
    assert.ok(ids.includes(expectedId), `Expected ${expectedId}, got [${ids.join(', ')}]`);
  }

  // Verify mutations were NEVER executed and static limitations are stated
  const mutFinding = res.findings.find((f) => f.id === 'GRAPHQL-SEC-007')!;
  assert.equal(mutFinding.evidence.mutations_executed, false);
  assert.match(mutFinding.limitations || '', /cannot prove runtime authorization bypass/i);

  const authGap = res.findings.find((f) => f.id === 'GRAPHQL-SEC-008')!;
  assert.equal(authGap.evidence.runtime_bypass_tested, false);
});

test('graphql_security — schema-only SDL without gatewayConfig emits GRAPHQL-SEC-005 as insufficient_evidence and does NOT fabricate introspection exposure', async () => {
  const simpleSdl = `
    type Query {
      health: String
    }
  `;

  const res = await graphqlSecurityScanner.execute(
    makeContext({
      graphqlEvidence: {
        source: 'uploaded',
        schemaSdl: simpleSdl,
      },
    })
  );

  assert.equal(
    res.findings.some((f) => f.id === 'GRAPHQL-SEC-001'),
    false,
    'Must NEVER claim introspection is enabled solely because SDL was uploaded'
  );
  const depthConfigFinding = res.findings.find((f) => f.id === 'GRAPHQL-SEC-005');
  assert.ok(depthConfigFinding);
  assert.equal(depthConfigFinding.result_status, 'insufficient_evidence');
});

test('graphql_security — parses Introspection JSON and flags cycles, unbounded lists, and sensitive fields', async () => {
  const introspectionDoc = {
    data: {
      __schema: {
        queryType: { name: 'Query' },
        mutationType: { name: 'Mutation' },
        types: [
          {
            kind: 'OBJECT',
            name: 'Query',
            fields: [
              {
                name: 'allUsers',
                args: [],
                type: { kind: 'LIST', name: null, ofType: { kind: 'OBJECT', name: 'Account', ofType: null } },
              },
            ],
          },
          {
            kind: 'OBJECT',
            name: 'Mutation',
            fields: [
              {
                name: 'purgeAuditRecords',
                args: [],
                type: { kind: 'SCALAR', name: 'Boolean', ofType: null },
              },
            ],
          },
          {
            kind: 'OBJECT',
            name: 'Account',
            fields: [
              { name: 'id', args: [], type: { kind: 'SCALAR', name: 'ID', ofType: null } },
              { name: 'secretKey', args: [], type: { kind: 'SCALAR', name: 'String', ofType: null } },
              {
                name: 'parent',
                args: [],
                type: { kind: 'OBJECT', name: 'Account', ofType: null },
              },
            ],
          },
        ],
      },
    },
  };

  const res = await graphqlSecurityScanner.execute(
    makeContext({
      graphqlEvidence: {
        source: 'uploaded',
        introspectionJson: introspectionDoc,
      },
    })
  );

  const ids = res.findings.map((f) => f.id);
  assert.equal(res.metadata?.schema_format, 'introspection_json');
  assert.ok(ids.includes('GRAPHQL-SEC-003'));
  assert.ok(ids.includes('GRAPHQL-SEC-004'));
  assert.ok(ids.includes('GRAPHQL-SEC-006'));
  assert.ok(ids.includes('GRAPHQL-SEC-007'));
});

test('graphql_security — detects GraphiQL IDE, GraphQL error leaks, stack traces, array batching, alias amplification, deep sample queries, and permissive content-type', async () => {
  const ideResponse = makeResponse({
    url: 'https://api.example.test/graphiql',
    body: '<html><head><title>GraphiQL</title><script src="/graphiql.min.js"></script></head><body></body></html>',
  });

  const batchErrorResponse = makeResponse({
    url: 'https://api.example.test/graphql',
    statusCode: 200,
    headers: { 'content-type': 'text/plain; charset=utf-8', allow: 'GET, POST' },
    contentType: 'text/plain; charset=utf-8',
    body: JSON.stringify([
      {
        errors: [
          {
            message: 'Cannot query field "usr" on type "Query". Did you mean "user"?',
            extensions: {
              exception: {
                stacktrace: ['Error: resolver failed at /srv/gql/user.ts:19:5'],
              },
            },
          },
        ],
      },
      { data: { __typename: 'Query' } },
    ]),
  });

  const deepAndAliasedQuery = `
    query DeepBatch {
      a1: user { a2: posts { a3: author { a4: posts { a5: author { a6: posts { id } } } } } }
      b1: viewer { id }
      b2: viewer { id }
      b3: viewer { id }
      b4: viewer { id }
      b5: viewer { id }
    }
  `;

  const res = await graphqlSecurityScanner.execute(
    makeContext({
      primaryResponse: ideResponse,
      responses: [ideResponse, batchErrorResponse],
      graphqlEvidence: {
        source: 'uploaded',
        sampleQueries: [deepAndAliasedQuery],
      },
    })
  );

  const ids = res.findings.map((f) => f.id);
  assert.ok(ids.includes('GRAPHQL-SEC-001'));
  assert.ok(ids.includes('GRAPHQL-SEC-003'));
  assert.ok(ids.includes('GRAPHQL-SEC-009'));
  assert.ok(ids.includes('GRAPHQL-SEC-010'));
  assert.ok(ids.includes('GRAPHQL-SEC-011'));
});

test('graphql_security — safely rejects malformed SDL, prototype pollution in introspection JSON, oversized inputs, and malformed sample queries (GRAPHQL-SEC-002)', async () => {
  // 1. Malformed SDL (unbalanced braces)
  const badSdl = await graphqlSecurityScanner.execute(
    makeContext({
      graphqlEvidence: { source: 'uploaded', schemaSdl: 'type Query { broken: String' },
    })
  );
  assert.ok(badSdl.findings.some((f) => f.id === 'GRAPHQL-SEC-002'));

  // 2. Prototype pollution in introspection JSON
  const protoJson = await graphqlSecurityScanner.execute(
    makeContext({
      graphqlEvidence: {
        source: 'uploaded',
        introspectionJson: '{"__proto__":{"pollutedGql":true},"__schema":{"types":[]}}',
      },
    })
  );
  const protoFinding = protoJson.findings.find((f) => f.id === 'GRAPHQL-SEC-002');
  assert.ok(protoFinding);
  assert.equal(protoFinding.evidence.validation_error_code, 'PROTOTYPE_POLLUTION_REJECTED');
  assert.equal(({} as Record<string, unknown>).pollutedGql, undefined);

  // 3. Oversized SDL
  const oversizedSdl = `type Query { f: String }\n# ${'x'.repeat(MAX_SPEC_INPUT_BYTES + 1024)}`;
  const sizeRes = await graphqlSecurityScanner.execute(
    makeContext({
      graphqlEvidence: { source: 'uploaded', schemaSdl: oversizedSdl },
    })
  );
  const sizeFinding = sizeRes.findings.find((f) => f.id === 'GRAPHQL-SEC-002');
  assert.ok(sizeFinding);
  assert.equal(sizeFinding.evidence.validation_error_code, 'INPUT_TOO_LARGE');

  // 4. Malformed sample query
  const badQuery = await graphqlSecurityScanner.execute(
    makeContext({
      graphqlEvidence: { source: 'uploaded', sampleQueries: ['query { unclosed'] },
    })
  );
  assert.ok(badQuery.findings.some((f) => f.id === 'GRAPHQL-SEC-002'));
});

test('graphql_security — emits honest GRAPHQL-SEC-012 insufficient_evidence when no GraphQL evidence is available, and respects determinism & cancellation', async () => {
  const htmlWithHint = makeResponse({
    url: 'https://www.example.test/',
    body: '<html><script>window.endpoint = "/graphql";</script></html>',
  });

  const r1 = await graphqlSecurityScanner.execute(makeContext({ primaryResponse: htmlWithHint }));
  const r2 = await graphqlSecurityScanner.execute(makeContext({ primaryResponse: htmlWithHint }));

  assert.equal(r1.findings.length, 1);
  assert.equal(r1.findings[0].id, 'GRAPHQL-SEC-012');
  assert.equal(r1.findings[0].result_status, 'insufficient_evidence');
  assert.deepEqual(r1.findings, r2.findings);

  const ac = new AbortController();
  ac.abort();
  const aborted = await graphqlSecurityScanner.execute(
    makeContext({ primaryResponse: htmlWithHint, signal: ac.signal })
  );
  assert.equal(aborted.findings.length, 0);
});
