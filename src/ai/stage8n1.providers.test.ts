import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { OperationalDatabase } from '../ops/database';
import { AuditLogService } from '../ops/auditLog';
import { exportSanitizedConfiguration } from '../ops/backupManager';
import {
  AiProviderService,
  ProviderSecretVault,
  ProviderValidationError,
  SecretVaultError,
  buildMaskedSecretHint,
  testAiProviderConnectivity,
  validateProviderBaseUrl,
} from './index';

const MASTER_KEY_HEX_1 = crypto.randomBytes(32).toString('hex');
const MASTER_KEY_HEX_2 = crypto.randomBytes(32).toString('hex');
const MASTER_KEY_B64 = crypto.randomBytes(32).toString('base64');

function startMockHttpServer(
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

function closeServer(server: http.Server | https.Server): Promise<void> {
  return new Promise((resolve) => server.close(() => resolve()));
}

test('ProviderSecretVault enforces AES-256-GCM encryption, random IVs, AAD binding, and fail-closed behavior', () => {
  // Missing key fails closed
  const missingVault = new ProviderSecretVault(() => ({}));
  const missingStatus = missingVault.getStatus();
  assert.equal(missingStatus.configured, false);
  assert.equal(missingStatus.persistentStorageEnabled, false);
  assert.equal(missingStatus.externalKmsIntegrated, false);
  assert.throws(
    () => missingVault.encryptSecret(["sk", "-test-secret-1234567890"].join(''), 'aad:1'),
    (err: unknown) => err instanceof SecretVaultError && err.statusCode === 503
  );

  // Malformed key fails closed
  const badVault = new ProviderSecretVault(() => ({
    SOVAEYE_PROVIDER_SECRET_KEY: 'too-short',
  }));
  assert.equal(badVault.getStatus().valid, false);
  assert.equal(badVault.getStatus().persistentStorageEnabled, false);

  // Valid 64-hex and 44-base64 keys work cleanly
  const vault = new ProviderSecretVault(() => ({
    SOVAEYE_PROVIDER_SECRET_KEY: MASTER_KEY_HEX_1,
  }));
  assert.equal(vault.getStatus().persistentStorageEnabled, true);
  assert.equal(vault.getStatus().algorithm, 'aes-256-gcm');

  const b64Vault = new ProviderSecretVault(() => ({
    SOVAEYE_PROVIDER_SECRET_KEY: MASTER_KEY_B64,
  }));
  assert.equal(b64Vault.getStatus().persistentStorageEnabled, true);

  const secret = ["sk", "-proj-UltraSecretTestKey987654321"].join('');
  const blob1 = vault.encryptSecret(secret, 'sovaeye:ai_provider:v1:p1:openai');
  const blob2 = vault.encryptSecret(secret, 'sovaeye:ai_provider:v1:p1:openai');
  assert.notEqual(blob1.ivHex, blob2.ivHex, 'Each encryption must use a fresh random 12-byte IV');
  assert.notEqual(blob1.ciphertextHex, blob2.ciphertextHex);
  assert.ok(!blob1.ciphertextHex.includes(secret));

  const dec = vault.decryptSecret(blob1, 'sovaeye:ai_provider:v1:p1:openai');
  assert.equal(dec.plaintext, secret);
  assert.equal(dec.usedPreviousKey, false);

  // Tampered AAD must fail authentication
  assert.throws(
    () => vault.decryptSecret(blob1, 'sovaeye:ai_provider:v1:p2:openai'),
    (err: unknown) => err instanceof SecretVaultError && err.code === 'SECRET_DECRYPTION_FAILED'
  );

  // Tampered ciphertext must fail authentication
  const tampered = {
    ...blob1,
    ciphertextHex:
      (blob1.ciphertextHex.startsWith('0') ? '1' : '0') + blob1.ciphertextHex.slice(1),
  };
  assert.throws(
    () => vault.decryptSecret(tampered, 'sovaeye:ai_provider:v1:p1:openai'),
    (err: unknown) => err instanceof SecretVaultError
  );

  // Masking never exposes full key
  const masked = buildMaskedSecretHint(secret);
  assert.ok(!masked.includes('UltraSecret'));
  assert.ok(masked.endsWith('4321'));
});

test('validateProviderBaseUrl enforces strict SSRF boundaries for cloud providers and narrowly scoped policy for Ollama', () => {
  // Cloud providers require HTTPS + default/env host allowlist, never IPs or HTTP
  assert.equal(validateProviderBaseUrl('openai', 'https://api.openai.com', {}).valid, true);
  assert.equal(validateProviderBaseUrl('anthropic', 'https://api.anthropic.com', {}).valid, true);
  assert.equal(validateProviderBaseUrl('xai', 'https://api.x.ai', {}).valid, true);
  assert.equal(
    validateProviderBaseUrl('gemini', 'https://generativelanguage.googleapis.com', {}).valid,
    true
  );

  // Reject HTTP, IP literals, loopback, metadata, RFC1918, unauthorized domains, embedded creds, query params
  for (const badUrl of [
    'http://api.openai.com',
    'https://127.0.0.1:443',
    'https://169.254.169.254/latest/meta-data',
    'https://10.0.0.5/v1',
    'https://evil.example.com',
    'https://user:pass@api.openai.com',
    'https://api.openai.com?key=leak',
  ]) {
    const res = validateProviderBaseUrl('openai', badUrl, {});
    assert.equal(res.valid, false, `Expected OpenAI to reject ${badUrl}`);
  }

  // Enterprise HTTPS gateway permitted ONLY when explicitly whitelisted via env
  const gatewayAllowed = validateProviderBaseUrl(
    'openai',
    'https://ai-gateway.corp.example',
    { SOVAEYE_ALLOWED_AI_PROVIDER_HOSTS: 'ai-gateway.corp.example' }
  );
  assert.equal(gatewayAllowed.valid, true);

  // Ollama local policy: loopback allowed by default
  assert.equal(validateProviderBaseUrl('ollama', 'http://127.0.0.1:11434', {}).valid, true);
  assert.equal(validateProviderBaseUrl('ollama', 'http://localhost:11434', {}).valid, true);
  assert.equal(validateProviderBaseUrl('ollama', 'http://[::1]:11434', {}).valid, true);

  // Ollama blocks RFC1918 LAN by default, allows when SOVAEYE_ALLOW_LAN_OLLAMA=true
  assert.equal(
    validateProviderBaseUrl('ollama', 'http://192.168.1.50:11434', {}).valid,
    false
  );
  assert.equal(
    validateProviderBaseUrl('ollama', 'http://192.168.1.50:11434', {
      SOVAEYE_ALLOW_LAN_OLLAMA: 'true',
    }).valid,
    true
  );

  // Ollama ALWAYS blocks cloud metadata, link-local, 0.0.0.0, and public internet even with LAN enabled
  for (const blockedOllama of [
    'http://169.254.169.254',
    'http://169.254.1.10:11434',
    'http://0.0.0.0:11434',
    'http://8.8.8.8:11434',
    'https://api.openai.com',
  ]) {
    const res = validateProviderBaseUrl('ollama', blockedOllama, {
      SOVAEYE_ALLOW_LAN_OLLAMA: 'true',
    });
    assert.equal(res.valid, false, `Expected Ollama to always reject ${blockedOllama}`);
  }
});

test('AiProviderService CRUD, AES-256-GCM storage, zero secret leakage, fail-closed persistence, and key rotation', () => {
  const db = new OperationalDatabase({ dbPath: ':memory:' });
  const auditLog = new AuditLogService(db);

  // 1. Fail-closed when SOVAEYE_PROVIDER_SECRET_KEY is missing
  const noKeyService = new AiProviderService({ db, auditLog, env: {} });
  assert.throws(
    () =>
      noKeyService.createProvider(
        {
          name: 'OpenAI Blocked',
          providerType: 'openai',
          model: 'gpt-4o-mini',
          apiKey: ["sk", "-proj-NeverStoreInPlaintext123456"].join(''),
        },
        'operator'
      ),
    (err: unknown) => err instanceof SecretVaultError && err.statusCode === 503
  );
  // Zero rows stored on failure
  assert.equal(noKeyService.listProviders().length, 0);

  // Ollama without API key succeeds even without SOVAEYE_PROVIDER_SECRET_KEY
  const localOllama = noKeyService.createProvider(
    {
      name: 'Local Ollama',
      providerType: 'ollama',
      baseUrl: 'http://127.0.0.1:11434',
      model: 'llama3.1',
    },
    'operator'
  );
  assert.equal(localOllama.hasApiKey, false);

  // 2. Encrypted persistence with valid master key
  let envState: Record<string, string | undefined> = {
    SOVAEYE_PROVIDER_SECRET_KEY: MASTER_KEY_HEX_1,
  };
  const vault = new ProviderSecretVault(() => envState);
  const service = new AiProviderService({ db, auditLog, vault, env: envState });

  const rawOpenAiKey = ["sk", "-proj-SuperConfidentialOpenAiKey9999"].join('');
  const rawAnthropicKey = ["sk", "-ant-SuperConfidentialClaudeKey8888"].join('');

  const openai = service.createProvider(
    {
      name: 'OpenAI Primary',
      providerType: 'openai',
      model: 'gpt-4o-mini',
      apiKey: rawOpenAiKey,
      timeoutMs: 12000,
      maxOutputTokens: 4096,
      parameters: { temperature: 0.2, topP: 0.9 },
      isDefault: true,
    },
    'operator'
  );
  const anthropic = service.createProvider(
    {
      name: 'Anthropic Secondary',
      providerType: 'anthropic',
      model: 'claude-3-5-sonnet-latest',
      apiKey: rawAnthropicKey,
    },
    'operator'
  );

  // Public views never expose plaintext keys
  const serializedPublic = JSON.stringify(service.listProviders());
  assert.ok(!serializedPublic.includes(rawOpenAiKey));
  assert.ok(!serializedPublic.includes(rawAnthropicKey));
  assert.equal(openai.hasApiKey, true);
  assert.equal(openai.isDefault, true);
  assert.ok(openai.apiKeyMaskedHint?.endsWith('9999'));

  // Raw SQLite database rows contain ZERO plaintext secrets
  const rawRows = db.getConnection().prepare('SELECT * FROM ai_providers').all();
  const rawJson = JSON.stringify(rawRows);
  assert.ok(!rawJson.includes(rawOpenAiKey), 'Plaintext OpenAI key must NEVER appear in SQLite');
  assert.ok(!rawJson.includes(rawAnthropicKey), 'Plaintext Anthropic key must NEVER appear in SQLite');
  assert.ok(!rawJson.includes(MASTER_KEY_HEX_1), 'Master key must NEVER be stored in SQLite');

  // Audit logs contain ZERO plaintext secrets
  const auditJson = JSON.stringify(auditLog.list({ limit: 100 }));
  assert.ok(!auditJson.includes(rawOpenAiKey));
  assert.ok(!auditJson.includes(rawAnthropicKey));

  // Sanitized configuration export contains metadata only, ZERO ciphertext or plaintext keys
  const exported = exportSanitizedConfiguration(db);
  const exportedJson = JSON.stringify(exported);
  assert.equal(exported.aiProviders.length, 3);
  assert.ok(!exportedJson.includes(rawOpenAiKey));
  assert.ok(!exportedJson.includes('api_key_ciphertext'));

  // Disabling a default provider clears default flag; disabled provider cannot be set as default
  const disabled = service.setEnabled(openai.id, false, 'operator');
  assert.equal(disabled.enabled, false);
  assert.equal(disabled.isDefault, false);
  assert.throws(
    () => service.setDefaultProvider(openai.id, 'operator'),
    (err: unknown) =>
      err instanceof ProviderValidationError &&
      err.code === 'DISABLED_PROVIDER_CANNOT_BE_DEFAULT' &&
      err.statusCode === 409
  );

  // Replace API key & clear API key
  const replacedKey = ["sk", "-proj-RotatedNewKeyValue7777"].join('');
  const updated = service.updateProvider(
    anthropic.id,
    { apiKey: replacedKey, name: 'Anthropic Updated' },
    'operator'
  );
  assert.equal(updated.name, 'Anthropic Updated');
  assert.ok(updated.apiKeyMaskedHint?.endsWith('7777'));

  // Zero-downtime master key rotation using SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS
  const fpBefore = updated.apiKeyFingerprint;
  envState = {
    SOVAEYE_PROVIDER_SECRET_KEY: MASTER_KEY_HEX_2,
    SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS: MASTER_KEY_HEX_1,
  };
  const rotation = service.rotateEncryptedSecrets('operator');
  assert.equal(rotation.rotatedCount, 2);
  assert.equal(rotation.failedIds.length, 0);
  const afterRotation = service.getProvider(anthropic.id)!;
  assert.notEqual(afterRotation.apiKeyFingerprint, fpBefore);

  // Delete provider
  assert.equal(service.deleteProvider(localOllama.id, 'operator'), true);
  assert.equal(service.getProvider(localOllama.id), null);

  db.close();
});

test('Real connectivity tests across all 5 provider adapters distinguish success, auth failure, 429, 503, 404, missing model, timeout, and failed default guard', async () => {
  const VALID_OPENAI = ["sk", "-proj-ValidMockOpenAiKey12345"].join('');
  const VALID_ANTHROPIC = ["sk", "-ant-ValidMockClaudeKey12345"].join('');
  const VALID_XAI = 'xai-ValidMockGrokKey12345';
  const VALID_GEMINI = ["AI", "zaSyMockValidGeminiKey1234567890"].join('');

  let mode: 'ok' | '401' | '429' | '503' | '404' | 'bad_json' | 'slow' = 'ok';

  const { server, baseUrl } = await startMockHttpServer((req, res) => {
    if (mode === 'slow') {
      setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ data: [{ id: 'gpt-4o-mini' }] }));
        }
      }, 3000);
      return;
    }
    if (mode === '401') {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Invalid API key' }));
      return;
    }
    if (mode === '429') {
      res.writeHead(429, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Rate limit exceeded' }));
      return;
    }
    if (mode === '503') {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Service temporarily unavailable' }));
      return;
    }
    if (mode === '404') {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not found');
      return;
    }
    if (mode === 'bad_json') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html>not json</html>');
      return;
    }

    // OpenAI / xAI / Anthropic /v1/models
    if (req.url === '/v1/models') {
      if (req.headers['x-api-key'] === VALID_ANTHROPIC && req.headers['anthropic-version'] === '2023-06-01') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ data: [{ id: 'claude-3-5-sonnet-latest' }, { id: 'claude-3-5-haiku-latest' }] }));
        return;
      }
      if (req.headers.authorization === `Bearer ${VALID_OPENAI}`) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ data: [{ id: 'gpt-4o-mini' }, { id: 'gpt-4o' }] }));
        return;
      }
      if (req.headers.authorization === `Bearer ${VALID_XAI}`) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ data: [{ id: 'grok-2-latest' }, { id: 'grok-3-mini' }] }));
        return;
      }
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }

    // Gemini /v1beta/models via x-goog-api-key header (never query string!)
    if (req.url === '/v1beta/models') {
      if (req.headers['x-goog-api-key'] === VALID_GEMINI) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            models: [{ name: 'models/gemini-2.5-flash' }, { name: 'models/gemini-2.5-pro' }],
          })
        );
        return;
      }
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Forbidden' }));
      return;
    }

    // Ollama /api/tags
    if (req.url === '/api/tags') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          models: [{ name: 'llama3.1:latest' }, { name: 'qwen2.5:latest' }],
        })
      );
      return;
    }

    res.writeHead(404);
    res.end();
  });

  const db = new OperationalDatabase({ dbPath: ':memory:' });
  const auditLog = new AuditLogService(db);
  const env = { SOVAEYE_PROVIDER_SECRET_KEY: MASTER_KEY_HEX_1 };
  const service = new AiProviderService({
    db,
    auditLog,
    env,
    allowLoopbackTestFixture: true,
  });

  try {
    // 1. All 5 providers succeed with valid credentials & available models
    const pOpenAi = service.createProvider(
      { name: 'OpenAI Mock', providerType: 'openai', baseUrl, model: 'gpt-4o-mini', apiKey: VALID_OPENAI },
      'operator'
    );
    const pAnthropic = service.createProvider(
      { name: 'Anthropic Mock', providerType: 'anthropic', baseUrl, model: 'claude-3-5-sonnet-latest', apiKey: VALID_ANTHROPIC },
      'operator'
    );
    const pXai = service.createProvider(
      { name: 'xAI Mock', providerType: 'xai', baseUrl, model: 'grok-2-latest', apiKey: VALID_XAI },
      'operator'
    );
    const pGemini = service.createProvider(
      { name: 'Gemini Mock', providerType: 'gemini', baseUrl, model: 'gemini-2.5-flash', apiKey: VALID_GEMINI },
      'operator'
    );
    const pOllama = service.createProvider(
      { name: 'Ollama Mock', providerType: 'ollama', baseUrl, model: 'llama3.1' },
      'operator'
    );

    for (const p of [pOpenAi, pAnthropic, pXai, pGemini, pOllama]) {
      const { provider, result } = await service.testConnection(p.id, 'operator');
      assert.equal(result.status, 'test_successful', `${p.providerType} should succeed`);
      assert.equal(result.checks.configurationValid, true);
      assert.equal(result.checks.providerReachable, true);
      assert.equal(result.checks.authenticationSuccessful, true);
      assert.equal(result.checks.modelAvailable, true);
      assert.equal(result.checks.testSuccessful, true);
      assert.ok(result.discoveredModels.length >= 2);
      assert.equal(provider.healthStatus, 'test_successful');
    }

    // 2. Missing model -> model_unavailable (distinct from auth failure)
    const pMissingModel = service.createProvider(
      { name: 'Missing Model', providerType: 'openai', baseUrl, model: 'nonexistent-model-xyz', apiKey: VALID_OPENAI },
      'operator'
    );
    const missingRes = await service.testConnection(pMissingModel.id, 'operator');
    assert.equal(missingRes.result.status, 'model_unavailable');
    assert.equal(missingRes.result.checks.authenticationSuccessful, true);
    assert.equal(missingRes.result.checks.modelAvailable, false);
    assert.equal(missingRes.result.checks.testSuccessful, false);

    // Failed provider cannot silently become default (409)
    assert.throws(
      () => service.setDefaultProvider(pMissingModel.id, 'operator'),
      (err: unknown) =>
        err instanceof ProviderValidationError &&
        err.code === 'FAILED_PROVIDER_CANNOT_BE_DEFAULT' &&
        err.statusCode === 409
    );

    // 3. Invalid credentials (401/403)
    mode = '401';
    const authFail = await service.testConnection(pOpenAi.id, 'operator');
    assert.equal(authFail.result.status, 'invalid_credentials');
    assert.equal(authFail.result.checks.providerReachable, true);
    assert.equal(authFail.result.checks.authenticationSuccessful, false);

    // 4. Rate limited (429)
    mode = '429';
    const rlRes = await service.testConnection(pOpenAi.id, 'operator');
    assert.equal(rlRes.result.status, 'rate_limited');

    // 5. Provider unavailable (503)
    mode = '503';
    const unavailRes = await service.testConnection(pOpenAi.id, 'operator');
    assert.equal(unavailRes.result.status, 'provider_unavailable');

    // 6. Unsupported endpoint (404 & non-JSON 200)
    mode = '404';
    const notFoundRes = await service.testConnection(pOpenAi.id, 'operator');
    assert.equal(notFoundRes.result.status, 'unsupported_endpoint');

    mode = 'bad_json';
    const badJsonRes = await service.testConnection(pOpenAi.id, 'operator');
    assert.equal(badJsonRes.result.status, 'unsupported_endpoint');

    // 7. Timeout
    mode = 'slow';
    const timeoutRes = await testAiProviderConnectivity({
      providerType: 'openai',
      baseUrl,
      model: 'gpt-4o-mini',
      apiKey: VALID_OPENAI,
      timeoutMs: 2000,
      allowLoopbackTestFixture: true,
    });
    assert.equal(timeoutRes.status, 'timeout');
    assert.equal(timeoutRes.checks.testSuccessful, false);
  } finally {
    await closeServer(server);
    db.close();
  }
});

test('TLS certificate validation rejects untrusted self-signed HTTPS certificates (rejectUnauthorized: true)', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-tls-test-'));
  const keyPath = path.join(tmpDir, 'key.pem');
  const certPath = path.join(tmpDir, 'cert.pem');
  try {
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '1',
        '-nodes',
        '-subj',
        '/CN=127.0.0.1',
      ],
      { stdio: 'ignore' }
    );
    const httpsServer = https.createServer(
      {
        key: fs.readFileSync(keyPath),
        cert: fs.readFileSync(certPath),
      },
      (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ models: [{ name: 'llama3.1' }] }));
      }
    );
    await new Promise<void>((resolve) => httpsServer.listen(0, '127.0.0.1', () => resolve()));
    const addr = httpsServer.address() as AddressInfo;
    try {
      const res = await testAiProviderConnectivity({
        providerType: 'ollama',
        baseUrl: `https://127.0.0.1:${addr.port}`,
        model: 'llama3.1',
        timeoutMs: 5000,
      });
      assert.equal(res.checks.testSuccessful, false);
      assert.equal(res.errorCode, 'TLS_VALIDATION_FAILED');
    } finally {
      await closeServer(httpsServer);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
