import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import express from 'express';
import { OperationalDatabase } from '../ops/database';
import { AuditLogService } from '../ops/auditLog';
import { IamService, createRbacGuards } from '../iam/index';
import {
  AI_PROVIDER_DEFINITIONS,
  AiProviderService,
  AiRuntimeError,
  MANAGED_AI_PROVIDER_TYPES,
  ProviderSecretVault,
  executeAiProviderJsonCompletion,
  inspectAiRuntimeResolution,
  parseJsonFromModelText,
  resolveAiRuntimeExecutionTarget,
} from './index';

const TEST_MASTER_KEY = crypto.randomBytes(32).toString('hex');

function startServer(
  handler: http.RequestListener
): Promise<{ server: http.Server; baseUrl: string }> {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as AddressInfo;
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function closeServer(server: http.Server): Promise<void> {
  return new Promise((resolve) => server.close(() => resolve()));
}

function readBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

test('Stage E3-D4 catalog covers all 5 providers with active non-deprecated Gemini models and runtime execution metadata', () => {
  assert.deepEqual([...MANAGED_AI_PROVIDER_TYPES], [
    'openai',
    'anthropic',
    'xai',
    'gemini',
    'ollama',
  ]);

  for (const type of MANAGED_AI_PROVIDER_TYPES) {
    const def = AI_PROVIDER_DEFINITIONS[type];
    assert.equal(def.runtimeExecutionSupported, true);
    assert.ok(def.completionEndpointDescription.length > 0);
    assert.ok(def.suggestedModels.length >= 3);
  }

  const geminiModelIds = AI_PROVIDER_DEFINITIONS.gemini.suggestedModels.map((m) => m.id);
  assert.ok(!geminiModelIds.includes('gemini-2.0-flash'), 'Deprecated gemini-2.0-flash must not be suggested');
  assert.ok(geminiModelIds.includes('gemini-2.5-flash'));
  assert.ok(geminiModelIds.includes('gemini-4-hydrogen'));
});

test('parseJsonFromModelText extracts raw JSON, fenced JSON, and fails cleanly on invalid payloads', () => {
  assert.deepEqual(
    parseJsonFromModelText('{"executive_summary":"ok","priority_actions":["a"]}'),
    { executive_summary: 'ok', priority_actions: ['a'] }
  );
  assert.deepEqual(
    parseJsonFromModelText('Here is the result:\n```json\n{"executive_summary":"fenced","priority_actions":["b"]}\n```'),
    { executive_summary: 'fenced', priority_actions: ['b'] }
  );
  assert.throws(
    () => parseJsonFromModelText('not json at all'),
    (err: unknown) => err instanceof AiRuntimeError && err.code === 'AI_INVALID_JSON_RESPONSE'
  );
});

test('Runtime resolution follows strict deterministic precedence, fail-closed health checks, and zero secret exposure in diagnostics', async () => {
  const db = new OperationalDatabase({ dbPath: ':memory:' });
  const auditLog = new AuditLogService(db);
  const envBase: Record<string, string | undefined> = {
    SOVAEYE_PROVIDER_SECRET_KEY: TEST_MASTER_KEY,
    SOVAEYE_ALLOW_LAN_OLLAMA: 'false',
    SOVAEYE_ALLOWED_AI_PROVIDER_HOSTS: 'gateway.corp.example',
  };
  const vault = new ProviderSecretVault(() => envBase);
  const service = new AiProviderService({
    db,
    auditLog,
    vault,
    env: envBase,
    allowLoopbackTestFixture: true,
  });

  try {
    // 1. Unconfigured -> ready: false (fail-closed)
    const emptyRes = inspectAiRuntimeResolution(service, envBase);
    assert.equal(emptyRes.ready, false);
    assert.equal(emptyRes.source, 'none');
    assert.equal(emptyRes.reasonCode, 'NO_AI_PROVIDER_CONFIGURED');
    assert.throws(
      () => resolveAiRuntimeExecutionTarget(service, envBase),
      (err: unknown) => err instanceof AiRuntimeError && err.statusCode === 503
    );

    // 2. Legacy GEMINI_API_KEY env fallback when no managed default exists
    const envWithGemini = { ...envBase, GEMINI_API_KEY: ["AI", "zaSyMockEnvFallbackKey1234567890"].join('') };
    const legacyRes = inspectAiRuntimeResolution(service, envWithGemini);
    assert.equal(legacyRes.ready, true);
    assert.equal(legacyRes.source, 'legacy_env_gemini');
    assert.equal(legacyRes.providerType, 'gemini');

    // 3. Managed default provider takes priority over GEMINI_API_KEY
    const rawSecret = ["sk", "-proj-ManagedDefaultSecret987654321"].join('');
    const openai = service.createProvider(
      {
        name: 'Primary OpenAI',
        providerType: 'openai',
        model: 'gpt-4o-mini',
        apiKey: rawSecret,
        isDefault: true,
      },
      'admin'
    );
    const managedRes = inspectAiRuntimeResolution(service, envWithGemini);
    assert.equal(managedRes.ready, true);
    assert.equal(managedRes.source, 'managed_provider');
    assert.equal(managedRes.providerId, openai.id);
    assert.equal(managedRes.providerType, 'openai');

    // Diagnostics never leak plaintext keys or ciphertext
    const diag = service.getDiagnostics();
    const diagJson = JSON.stringify(diag);
    assert.ok(!diagJson.includes(rawSecret));
    assert.ok(!diagJson.includes(TEST_MASTER_KEY));
    assert.equal(diag.providersByType.openai.configured, 1);
    assert.equal(diag.networkPolicy.cloudHttpsEnforced, true);
    assert.deepEqual(diag.networkPolicy.extraAllowedCloudHosts, ['gateway.corp.example']);

    // Server-internal resolver decrypts credential in memory
    const target = resolveAiRuntimeExecutionTarget(service, envWithGemini);
    assert.equal(target.providerId, openai.id);
    assert.equal(target.apiKey, rawSecret);

    // 4. Unhealthy default provider fails closed (409) instead of falling back to env
    db.getConnection()
      .prepare(`UPDATE ai_providers SET health_status = 'invalid_credentials' WHERE id = ?`)
      .run(openai.id);
    const unhealthyRes = inspectAiRuntimeResolution(service, envWithGemini);
    assert.equal(unhealthyRes.ready, false);
    assert.equal(unhealthyRes.reasonCode, 'DEFAULT_PROVIDER_UNHEALTHY');
    assert.throws(
      () => resolveAiRuntimeExecutionTarget(service, envWithGemini),
      (err: unknown) =>
        err instanceof AiRuntimeError &&
        err.code === 'DEFAULT_PROVIDER_UNHEALTHY' &&
        err.statusCode === 409
    );
  } finally {
    db.close();
  }
});

test('executeAiProviderJsonCompletion executes live loopback mock completions for all 5 providers with exact auth headers and redacts secrets on error', async () => {
  const KEYS = {
    openai: ["sk", "-proj-OpenAiRuntimeTestKey111111"].join(''),
    anthropic: ["sk", "-ant-AnthropicRuntimeTestKey222222"].join(''),
    xai: 'xai-GrokRuntimeTestKey333333',
    gemini: ["AI", "zaSyGeminiRuntimeTestKey4444444444"].join(''),
    ollama: 'ollama-proxy-token-555555',
  };

  let failMode: 'none' | '401' | '429' | '302' = 'none';
  const observedRequests: Array<{ url: string; headers: http.IncomingHttpHeaders; body: string }> = [];

  const { server, baseUrl } = await startServer(async (req, res) => {
    const body = await readBody(req);
    observedRequests.push({ url: req.url || '', headers: req.headers, body });

    if (failMode === '401') {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: `Invalid key ${KEYS.openai}` }));
      return;
    }
    if (failMode === '429') {
      res.writeHead(429, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Too many requests' }));
      return;
    }
    if (failMode === '302') {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data' });
      res.end();
      return;
    }

    // OpenAI / xAI /v1/chat/completions
    if (req.url === '/v1/chat/completions') {
      if (req.headers.authorization === `Bearer ${KEYS.openai}`) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    executive_summary: 'OpenAI summary verified.',
                    priority_actions: ['Harden CSP header'],
                  }),
                },
              },
            ],
          })
        );
        return;
      }
      if (req.headers.authorization === `Bearer ${KEYS.xai}`) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    executive_summary: 'xAI Grok summary verified.',
                    priority_actions: ['Restrict CORS origin'],
                  }),
                },
              },
            ],
          })
        );
        return;
      }
      res.writeHead(401);
      res.end();
      return;
    }

    // Anthropic /v1/messages
    if (req.url === '/v1/messages') {
      if (
        req.headers['x-api-key'] === KEYS.anthropic &&
        req.headers['anthropic-version'] === '2023-06-01'
      ) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            content: [
              {
                type: 'text',
                text: '```json\n{"executive_summary":"Anthropic summary verified.","priority_actions":["Enforce HSTS"]}\n```',
              },
            ],
          })
        );
        return;
      }
      res.writeHead(401);
      res.end();
      return;
    }

    // Gemini /v1beta/models/gemini-2.5-flash:generateContent (header-only auth, NEVER query string!)
    if (req.url === '/v1beta/models/gemini-2.5-flash:generateContent') {
      assert.ok(!req.url.includes('key='), 'Gemini API key must never appear in query string');
      if (req.headers['x-goog-api-key'] === KEYS.gemini) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            candidates: [
              {
                content: {
                  parts: [
                    {
                      text: JSON.stringify({
                        executive_summary: 'Gemini summary verified.',
                        priority_actions: ['Rotate JWT signing secret'],
                      }),
                    },
                  ],
                },
              },
            ],
          })
        );
        return;
      }
      res.writeHead(403);
      res.end();
      return;
    }

    // Ollama /api/chat
    if (req.url === '/api/chat') {
      if (req.headers.authorization === `Bearer ${KEYS.ollama}`) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            message: {
              role: 'assistant',
              content: JSON.stringify({
                executive_summary: 'Ollama summary verified.',
                priority_actions: ['Disable directory listing'],
              }),
            },
          })
        );
        return;
      }
      res.writeHead(401);
      res.end();
      return;
    }

    res.writeHead(404);
    res.end();
  });

  const db = new OperationalDatabase({ dbPath: ':memory:' });
  const auditLog = new AuditLogService(db);
  const env = { SOVAEYE_PROVIDER_SECRET_KEY: TEST_MASTER_KEY };
  const service = new AiProviderService({
    db,
    auditLog,
    env,
    allowLoopbackTestFixture: true,
  });

  try {
    const fixtures: Array<{
      type: 'openai' | 'anthropic' | 'xai' | 'gemini' | 'ollama';
      model: string;
      apiKey: string;
      expectedSummary: string;
    }> = [
      { type: 'openai', model: 'gpt-4o-mini', apiKey: KEYS.openai, expectedSummary: 'OpenAI summary verified.' },
      { type: 'anthropic', model: 'claude-3-5-sonnet-latest', apiKey: KEYS.anthropic, expectedSummary: 'Anthropic summary verified.' },
      { type: 'xai', model: 'grok-3-mini', apiKey: KEYS.xai, expectedSummary: 'xAI Grok summary verified.' },
      { type: 'gemini', model: 'gemini-2.5-flash', apiKey: KEYS.gemini, expectedSummary: 'Gemini summary verified.' },
      { type: 'ollama', model: 'llama3.1', apiKey: KEYS.ollama, expectedSummary: 'Ollama summary verified.' },
    ];

    for (const fx of fixtures) {
      const created = service.createProvider(
        {
          name: `${fx.type} Runtime`,
          providerType: fx.type,
          baseUrl,
          model: fx.model,
          apiKey: fx.apiKey,
          parameters: { temperature: 0.2, topP: 0.9 },
        },
        'admin'
      );
      const target = resolveAiRuntimeExecutionTarget(service, env, created.id);
      const result = await executeAiProviderJsonCompletion<{
        executive_summary: string;
        priority_actions: string[];
      }>(target, { userPrompt: 'Analyze findings.' }, { env });

      assert.equal(result.provider, fx.type);
      assert.equal(result.providerId, created.id);
      assert.equal(result.model, fx.model);
      assert.equal(result.source, 'managed_provider');
      assert.equal(result.parsed.executive_summary, fx.expectedSummary);
      assert.equal(result.parsed.priority_actions.length, 1);
    }

    // Verify error handling & secret redaction
    const openAiProvider = service.listProviders().find((p) => p.providerType === 'openai')!;
    const openAiTarget = resolveAiRuntimeExecutionTarget(service, env, openAiProvider.id);

    failMode = '401';
    await assert.rejects(
      () => executeAiProviderJsonCompletion(openAiTarget, { userPrompt: 'test' }, { env }),
      (err: unknown) =>
        err instanceof AiRuntimeError &&
        err.code === 'AI_INVALID_CREDENTIALS' &&
        !err.message.includes(KEYS.openai)
    );

    failMode = '429';
    await assert.rejects(
      () => executeAiProviderJsonCompletion(openAiTarget, { userPrompt: 'test' }, { env }),
      (err: unknown) => err instanceof AiRuntimeError && err.code === 'AI_RATE_LIMITED'
    );

    failMode = '302';
    await assert.rejects(
      () => executeAiProviderJsonCompletion(openAiTarget, { userPrompt: 'test' }, { env }),
      (err: unknown) => err instanceof AiRuntimeError && err.code === 'AI_REDIRECT_BLOCKED'
    );
  } finally {
    await closeServer(server);
    db.close();
  }
});

test('Stage 8P RBAC enforces ai_providers.view vs ai_providers.manage on diagnostics and mutation routes', async () => {
  const env: NodeJS.ProcessEnv = {
    NODE_ENV: 'test',
    SOVAEYE_DB_PATH: ':memory:',
    SOVAEYE_SESSION_TTL_MINUTES: '60',
    SOVAEYE_PROVIDER_SECRET_KEY: TEST_MASTER_KEY,
    SOVAEYE_DELIVERY_WORKER_ENABLED: 'false',
  };
  const db = new OperationalDatabase({ dbPath: ':memory:' });
  const auditLog = new AuditLogService(db);
  const iam = new IamService({ db, auditLog, env });
  const guards = createRbacGuards(iam, auditLog);
  const aiProviders = new AiProviderService({
    db,
    auditLog,
    env,
    allowLoopbackTestFixture: true,
  });

  // Bootstrap super admin and create a read-only viewer (ai_providers.view only)
  const adminBootstrap = iam.bootstrapSuperAdmin(
    {
      username: 'rootadmin',
      displayName: 'Root Admin',
      password: 'StrongPassword!2026',
    },
    'web_ui',
    { ipAddress: '127.0.0.1', userAgent: 'test-runner' }
  );
  const adminLogin = iam.login(
    {
      username: 'rootadmin',
      password: 'StrongPassword!2026',
    },
    { ipAddress: '127.0.0.1', userAgent: 'test-runner' }
  );
  const adminActor = iam.authenticateToken(adminLogin.sessionToken, 'bearer')!;
  const viewerRole = iam.createRole(adminActor, {
    name: 'AI Viewer Only',
    description: 'Read-only AI diagnostics viewer',
    permissions: ['ai_providers.view'],
  });
  iam.createUser(adminActor, {
    username: 'aiviewer',
    displayName: 'AI Viewer',
    password: 'ViewerPassword!2026',
    roleIds: [viewerRole.id],
    mustChangePassword: false,
  });
  const viewerLogin = iam.login(
    {
      username: 'aiviewer',
      password: 'ViewerPassword!2026',
    },
    { ipAddress: '127.0.0.1', userAgent: 'test-runner' }
  );
  assert.ok(adminBootstrap.sessionToken);

  const app = express();
  app.use(express.json());
  app.get(
    '/api/ai-providers/diagnostics',
    guards.requirePermission('ai_providers.view'),
    (_req, res) => {
      res.json(aiProviders.getDiagnostics());
    }
  );
  app.post(
    '/api/ai-providers',
    guards.requirePermission('ai_providers.manage'),
    (req, res) => {
      const actor = (req as { iamActor?: { username: string } }).iamActor;
      const provider = aiProviders.createProvider(req.body, actor?.username ?? 'admin');
      res.status(201).json({ provider });
    }
  );

  const { server, baseUrl } = await startServer(app);
  try {
    // 401 when unauthenticated
    const unauth = await fetch(`${baseUrl}/api/ai-providers/diagnostics`);
    assert.equal(unauth.status, 401);

    // 200 for ai_providers.view on GET diagnostics
    const viewerGet = await fetch(`${baseUrl}/api/ai-providers/diagnostics`, {
      headers: { Authorization: `Bearer ${viewerLogin.sessionToken}` },
    });
    assert.equal(viewerGet.status, 200);
    const diagBody = (await viewerGet.json()) as {
      runtime: { ready: boolean };
      networkPolicy: { cloudHttpsEnforced: boolean };
    };
    assert.equal(diagBody.runtime.ready, false);
    assert.equal(diagBody.networkPolicy.cloudHttpsEnforced, true);

    // 403 for ai_providers.view on POST create
    const viewerPost = await fetch(`${baseUrl}/api/ai-providers`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${viewerLogin.sessionToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        name: 'Forbidden Ollama',
        providerType: 'ollama',
        model: 'llama3.1',
      }),
    });
    assert.equal(viewerPost.status, 403);

    // 201 for Super Admin with ai_providers.manage
    const adminPost = await fetch(`${baseUrl}/api/ai-providers`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${adminLogin.sessionToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        name: 'Authorized Ollama',
        providerType: 'ollama',
        model: 'llama3.1',
        isDefault: true,
      }),
    });
    assert.equal(adminPost.status, 201);
  } finally {
    await closeServer(server);
    db.close();
  }
});
