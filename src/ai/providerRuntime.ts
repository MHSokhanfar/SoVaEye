import http from 'node:http';
import https from 'node:https';
import {
  safeHttpRequest,
  SafeNetworkError,
  stripIpBracketsAndZone,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
} from '../network/safeHttpClient.ts';
import { redactSecretString } from '../infrastructure/credentialManager.ts';
import {
  AI_PROVIDER_DEFINITIONS,
  type ManagedAiProviderType,
} from './providerCatalog.ts';
import {
  validateProviderBaseUrl,
  type ProviderConnectionStatus,
} from './providerClient.ts';
import type { ManagedAiProviderPublicView } from './providerService.ts';

export type AiRuntimeSource = 'managed_provider' | 'legacy_env_gemini' | 'none';

export interface AiRuntimeResolutionStatus {
  readonly ready: boolean;
  readonly source: AiRuntimeSource;
  readonly providerId: string | null;
  readonly providerName: string | null;
  readonly providerType: ManagedAiProviderType | null;
  readonly model: string | null;
  readonly baseUrl: string | null;
  readonly healthStatus: ProviderConnectionStatus | 'legacy_env' | 'unconfigured';
  readonly reasonCode: string;
  readonly reason: string;
  readonly legacyGeminiEnvConfigured: boolean;
}

/**
 * Server-internal resolved execution target holding an in-memory decrypted API key.
 * NEVER serialize or return this object in HTTP responses, logs, or audit metadata.
 */
export interface ResolvedAiRuntimeTarget {
  readonly source: Exclude<AiRuntimeSource, 'none'>;
  readonly providerId: string | null;
  readonly providerName: string;
  readonly providerType: ManagedAiProviderType;
  readonly baseUrl: string;
  readonly model: string;
  readonly apiKey: string | null;
  readonly timeoutMs: number;
  readonly maxOutputTokens: number;
  readonly temperature: number | null;
  readonly topP: number | null;
  readonly allowLoopbackTestFixture: boolean;
}

export interface AiRuntimeProviderLookup {
  listProviders(): ManagedAiProviderPublicView[];
  getProvider(providerId: string): ManagedAiProviderPublicView | null;
  resolveDecryptedCredential(providerId: string): {
    provider: ManagedAiProviderPublicView;
    apiKey: string | null;
  };
  isLoopbackTestFixtureAllowed(): boolean;
}

export interface AiJsonCompletionRequest {
  readonly systemPrompt?: string;
  readonly userPrompt: string;
}

export interface AiJsonCompletionResponse<T = Record<string, unknown>> {
  readonly provider: ManagedAiProviderType;
  readonly providerId: string | null;
  readonly providerName: string;
  readonly model: string;
  readonly source: Exclude<AiRuntimeSource, 'none'>;
  readonly latencyMs: number;
  readonly endpoint: string;
  readonly rawText: string;
  readonly parsed: T;
}

export class AiRuntimeError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, statusCode: number, message: string) {
    super(message);
    this.name = 'AiRuntimeError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

const MAX_COMPLETION_RESPONSE_BYTES = 524_288; // 512 KB
const LEGACY_GEMINI_DEFAULT_MODEL = 'gemini-4-hydrogen';

function sanitizeRuntimeError(raw: string, apiKey?: string | null): string {
  let out = redactSecretString(raw || 'AI runtime request failed.');
  if (apiKey && apiKey.trim().length >= 6) {
    out = out.split(apiKey.trim()).join('[REDACTED]');
  }
  out = out
    .replace(/\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{12,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\bxai-[A-Za-z0-9_-]{12,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, '[REDACTED_API_KEY]');
  return out.slice(0, 320);
}

function isLegacyGeminiEnvKeyConfigured(
  env: Record<string, string | undefined>
): boolean {
  const raw = (env.GEMINI_API_KEY ?? '').trim();
  return raw.length > 0 && raw !== 'MY_GEMINI_API_KEY';
}

function isHealthStatusFailed(status: ProviderConnectionStatus): boolean {
  return status !== 'test_successful' && status !== 'untested';
}

/**
 * Inspects which AI provider SoVaEye runtime consumers (such as POST /api/ai/analyze)
 * will resolve to. Strictly sanitized — never accesses or exposes decrypted credentials.
 */
export function inspectAiRuntimeResolution(
  lookup: Pick<AiRuntimeProviderLookup, 'listProviders' | 'getProvider'>,
  env: Record<string, string | undefined> = process.env,
  preferredProviderId?: string | null
): AiRuntimeResolutionStatus {
  const legacyGeminiEnvConfigured = isLegacyGeminiEnvKeyConfigured(env);

  if (preferredProviderId && preferredProviderId.trim()) {
    const requested = lookup.getProvider(preferredProviderId.trim());
    if (!requested) {
      return {
        ready: false,
        source: 'none',
        providerId: null,
        providerName: null,
        providerType: null,
        model: null,
        baseUrl: null,
        healthStatus: 'unconfigured',
        reasonCode: 'REQUESTED_PROVIDER_NOT_FOUND',
        reason: 'Requested AI provider configuration was not found.',
        legacyGeminiEnvConfigured,
      };
    }
    return evaluateManagedProviderReadiness(requested, legacyGeminiEnvConfigured);
  }

  const all = lookup.listProviders();
  const managedDefault = all.find((p) => p.isDefault) ?? null;

  if (managedDefault) {
    return evaluateManagedProviderReadiness(managedDefault, legacyGeminiEnvConfigured);
  }

  if (legacyGeminiEnvConfigured) {
    return {
      ready: true,
      source: 'legacy_env_gemini',
      providerId: null,
      providerName: 'Server Environment Gemini (GEMINI_API_KEY)',
      providerType: 'gemini',
      model: LEGACY_GEMINI_DEFAULT_MODEL,
      baseUrl: AI_PROVIDER_DEFINITIONS.gemini.defaultBaseUrl,
      healthStatus: 'legacy_env',
      reasonCode: 'LEGACY_ENV_FALLBACK_ACTIVE',
      reason:
        'No managed default AI provider is set; runtime is falling back to the server GEMINI_API_KEY environment variable.',
      legacyGeminiEnvConfigured: true,
    };
  }

  const enabledCount = all.filter((p) => p.enabled).length;
  return {
    ready: false,
    source: 'none',
    providerId: null,
    providerName: null,
    providerType: null,
    model: null,
    baseUrl: null,
    healthStatus: 'unconfigured',
    reasonCode: enabledCount > 0 ? 'NO_DEFAULT_PROVIDER_SET' : 'NO_AI_PROVIDER_CONFIGURED',
    reason:
      enabledCount > 0
        ? `${enabledCount} AI provider(s) configured, but none is marked as the active default. Mark a healthy enabled provider as Default in Administration -> AI Providers.`
        : 'No managed AI provider is configured and GEMINI_API_KEY is not set on the server. Configure an AI provider in Administration -> AI Providers.',
    legacyGeminiEnvConfigured: false,
  };
}

function evaluateManagedProviderReadiness(
  provider: ManagedAiProviderPublicView,
  legacyGeminiEnvConfigured: boolean
): AiRuntimeResolutionStatus {
  const def = AI_PROVIDER_DEFINITIONS[provider.providerType];

  if (!provider.enabled) {
    return {
      ready: false,
      source: 'managed_provider',
      providerId: provider.id,
      providerName: provider.name,
      providerType: provider.providerType,
      model: provider.model,
      baseUrl: provider.baseUrl,
      healthStatus: provider.healthStatus,
      reasonCode: 'PROVIDER_DISABLED',
      reason: `Managed AI provider "${provider.name}" is disabled and will not be invoked (fail-closed).`,
      legacyGeminiEnvConfigured,
    };
  }

  if (def.requiresApiKey && !provider.hasApiKey) {
    return {
      ready: false,
      source: 'managed_provider',
      providerId: provider.id,
      providerName: provider.name,
      providerType: provider.providerType,
      model: provider.model,
      baseUrl: provider.baseUrl,
      healthStatus: provider.healthStatus,
      reasonCode: 'PROVIDER_API_KEY_MISSING',
      reason: `Managed AI provider "${provider.name}" (${def.displayName}) has no stored encrypted API key.`,
      legacyGeminiEnvConfigured,
    };
  }

  if (isHealthStatusFailed(provider.healthStatus)) {
    return {
      ready: false,
      source: 'managed_provider',
      providerId: provider.id,
      providerName: provider.name,
      providerType: provider.providerType,
      model: provider.model,
      baseUrl: provider.baseUrl,
      healthStatus: provider.healthStatus,
      reasonCode: 'DEFAULT_PROVIDER_UNHEALTHY',
      reason: `Managed AI provider "${provider.name}" failed its last connectivity check (${provider.healthStatus}). Re-test or select a healthy default provider.`,
      legacyGeminiEnvConfigured,
    };
  }

  return {
    ready: true,
    source: 'managed_provider',
    providerId: provider.id,
    providerName: provider.name,
    providerType: provider.providerType,
    model: provider.model,
    baseUrl: provider.baseUrl,
    healthStatus: provider.healthStatus,
    reasonCode:
      provider.healthStatus === 'test_successful'
        ? 'MANAGED_DEFAULT_VERIFIED'
        : 'MANAGED_DEFAULT_UNTESTED',
    reason:
      provider.healthStatus === 'test_successful'
        ? `Active runtime resolved to verified managed provider "${provider.name}" (${def.displayName} / ${provider.model}).`
        : `Active runtime resolved to managed provider "${provider.name}" (${def.displayName} / ${provider.model}). Run Test Connection to verify live reachability.`,
    legacyGeminiEnvConfigured,
  };
}

/**
 * Resolves the authoritative runtime execution target and decrypts credentials
 * strictly in server memory. Fails closed if the resolved provider is disabled,
 * unhealthy, missing credentials, or unconfigured.
 */
export function resolveAiRuntimeExecutionTarget(
  lookup: AiRuntimeProviderLookup,
  env: Record<string, string | undefined> = process.env,
  preferredProviderId?: string | null
): ResolvedAiRuntimeTarget {
  const status = inspectAiRuntimeResolution(lookup, env, preferredProviderId);

  if (!status.ready) {
    const httpStatus =
      status.reasonCode === 'REQUESTED_PROVIDER_NOT_FOUND'
        ? 404
        : status.reasonCode === 'PROVIDER_DISABLED' ||
            status.reasonCode === 'DEFAULT_PROVIDER_UNHEALTHY'
          ? 409
          : 503;
    throw new AiRuntimeError(status.reasonCode, httpStatus, status.reason);
  }

  if (status.source === 'managed_provider' && status.providerId) {
    const { provider, apiKey } = lookup.resolveDecryptedCredential(status.providerId);
    const def = AI_PROVIDER_DEFINITIONS[provider.providerType];
    if (def.requiresApiKey && !apiKey) {
      throw new AiRuntimeError(
        'PROVIDER_CREDENTIALS_UNAVAILABLE',
        503,
        `Encrypted API key for "${provider.name}" is missing or unavailable.`
      );
    }

    return {
      source: 'managed_provider',
      providerId: provider.id,
      providerName: provider.name,
      providerType: provider.providerType,
      baseUrl: provider.baseUrl,
      model: provider.model,
      apiKey,
      timeoutMs: provider.timeoutMs,
      maxOutputTokens: provider.maxOutputTokens,
      temperature: provider.parameters.temperature ?? null,
      topP: provider.parameters.topP ?? null,
      allowLoopbackTestFixture: lookup.isLoopbackTestFixtureAllowed(),
    };
  }

  if (status.source === 'legacy_env_gemini') {
    const apiKey = (env.GEMINI_API_KEY ?? '').trim();
    return {
      source: 'legacy_env_gemini',
      providerId: null,
      providerName: 'Server Environment Gemini (GEMINI_API_KEY)',
      providerType: 'gemini',
      baseUrl: AI_PROVIDER_DEFINITIONS.gemini.defaultBaseUrl,
      model: LEGACY_GEMINI_DEFAULT_MODEL,
      apiKey,
      timeoutMs: AI_PROVIDER_DEFINITIONS.gemini.defaultTimeoutMs,
      maxOutputTokens: AI_PROVIDER_DEFINITIONS.gemini.defaultMaxOutputTokens,
      temperature: null,
      topP: null,
      allowLoopbackTestFixture: lookup.isLoopbackTestFixtureAllowed(),
    };
  }

  throw new AiRuntimeError(
    'NO_AI_PROVIDER_CONFIGURED',
    503,
    'No active AI provider is configured.'
  );
}

/**
 * Extracts and parses a JSON object from model output (handles optional ```json fences).
 */
export function parseJsonFromModelText<T = Record<string, unknown>>(
  rawText: string
): T {
  const trimmed = (rawText || '').trim();
  if (!trimmed) {
    throw new AiRuntimeError(
      'AI_EMPTY_RESPONSE',
      502,
      'AI provider returned an empty response.'
    );
  }

  const fenceMatch = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = (fenceMatch ? fenceMatch[1] : trimmed).trim();

  try {
    return JSON.parse(candidate) as T;
  } catch {
    const startIdx = candidate.indexOf('{');
    const endIdx = candidate.lastIndexOf('}');
    if (startIdx >= 0 && endIdx > startIdx) {
      try {
        return JSON.parse(candidate.slice(startIdx, endIdx + 1)) as T;
      } catch {
        // Fall through to typed error
      }
    }
    throw new AiRuntimeError(
      'AI_INVALID_JSON_RESPONSE',
      502,
      'AI provider response was not valid JSON.'
    );
  }
}

function buildCompletionRequestSpec(
  target: ResolvedAiRuntimeTarget,
  normalizedBaseUrl: string,
  req: AiJsonCompletionRequest
): {
  url: string;
  headers: Record<string, string>;
  body: string;
} {
  const base = normalizedBaseUrl.replace(/\/+$/, '');
  const cleanKey = (target.apiKey ?? '').trim();
  const systemText =
    req.systemPrompt?.trim() ||
    'You are a defensive security architect. Respond strictly with a valid JSON object.';

  switch (target.providerType) {
    case 'openai': {
      const endpoint = base.endsWith('/v1')
        ? `${base}/chat/completions`
        : `${base}/v1/chat/completions`;
      const payload: Record<string, unknown> = {
        model: target.model,
        messages: [
          { role: 'system', content: systemText },
          { role: 'user', content: req.userPrompt },
        ],
        max_tokens: target.maxOutputTokens,
        response_format: { type: 'json_object' },
      };
      if (target.temperature !== null) payload.temperature = target.temperature;
      if (target.topP !== null) payload.top_p = target.topP;
      return {
        url: endpoint,
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          Authorization: `Bearer ${cleanKey}`,
          'User-Agent': 'SoVaEye-AiRuntime/1.0',
        },
        body: JSON.stringify(payload),
      };
    }

    case 'xai': {
      const endpoint = base.endsWith('/v1')
        ? `${base}/chat/completions`
        : `${base}/v1/chat/completions`;
      const payload: Record<string, unknown> = {
        model: target.model,
        messages: [
          { role: 'system', content: systemText },
          { role: 'user', content: req.userPrompt },
        ],
        max_tokens: target.maxOutputTokens,
        response_format: { type: 'json_object' },
      };
      if (target.temperature !== null) payload.temperature = target.temperature;
      if (target.topP !== null) payload.top_p = target.topP;
      return {
        url: endpoint,
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          Authorization: `Bearer ${cleanKey}`,
          'User-Agent': 'SoVaEye-AiRuntime/1.0',
        },
        body: JSON.stringify(payload),
      };
    }

    case 'anthropic': {
      const endpoint = base.endsWith('/v1')
        ? `${base}/messages`
        : `${base}/v1/messages`;
      const payload: Record<string, unknown> = {
        model: target.model,
        max_tokens: target.maxOutputTokens,
        system: systemText,
        messages: [{ role: 'user', content: req.userPrompt }],
      };
      if (target.temperature !== null) payload.temperature = target.temperature;
      if (target.topP !== null) payload.top_p = target.topP;
      return {
        url: endpoint,
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'x-api-key': cleanKey,
          'anthropic-version': '2023-06-01',
          'User-Agent': 'SoVaEye-AiRuntime/1.0',
        },
        body: JSON.stringify(payload),
      };
    }

    case 'gemini': {
      const modelPath = target.model.startsWith('models/')
        ? target.model.slice('models/'.length)
        : target.model;
      const encodedModel = encodeURIComponent(modelPath);
      const prefix =
        base.endsWith('/v1beta') || base.endsWith('/v1')
          ? base
          : `${base}/v1beta`;
      const endpoint = `${prefix}/models/${encodedModel}:generateContent`;
      const generationConfig: Record<string, unknown> = {
        responseMimeType: 'application/json',
        maxOutputTokens: target.maxOutputTokens,
      };
      if (target.temperature !== null) generationConfig.temperature = target.temperature;
      if (target.topP !== null) generationConfig.topP = target.topP;

      const payload = {
        systemInstruction: {
          parts: [{ text: systemText }],
        },
        contents: [
          {
            role: 'user',
            parts: [{ text: req.userPrompt }],
          },
        ],
        generationConfig,
      };
      return {
        url: endpoint,
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'x-goog-api-key': cleanKey,
          'User-Agent': 'SoVaEye/1.0.1',
        },
        body: JSON.stringify(payload),
      };
    }

    case 'ollama': {
      const endpoint = base.endsWith('/api')
        ? `${base}/chat`
        : `${base}/api/chat`;
      const options: Record<string, unknown> = {
        num_predict: target.maxOutputTokens,
      };
      if (target.temperature !== null) options.temperature = target.temperature;
      if (target.topP !== null) options.top_p = target.topP;

      const payload = {
        model: target.model,
        stream: false,
        format: 'json',
        messages: [
          { role: 'system', content: systemText },
          { role: 'user', content: req.userPrompt },
        ],
        options,
      };
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'User-Agent': 'SoVaEye-AiRuntime/1.0',
      };
      if (cleanKey) {
        headers.Authorization = `Bearer ${cleanKey}`;
      }
      return {
        url: endpoint,
        headers,
        body: JSON.stringify(payload),
      };
    }
  }
}

function extractTextFromProviderResponse(
  providerType: ManagedAiProviderType,
  rawBody: string
): string {
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(rawBody) as Record<string, unknown>;
  } catch {
    throw new AiRuntimeError(
      'AI_MALFORMED_PROVIDER_RESPONSE',
      502,
      'AI provider returned a non-JSON payload.'
    );
  }

  switch (providerType) {
    case 'openai':
    case 'xai': {
      const choices = parsed.choices as Array<{ message?: { content?: unknown } }> | undefined;
      const content = choices?.[0]?.message?.content;
      if (typeof content === 'string') return content;
      break;
    }
    case 'anthropic': {
      const blocks = parsed.content as Array<{ type?: string; text?: string }> | undefined;
      if (Array.isArray(blocks)) {
        const text = blocks
          .filter((b) => b && b.type === 'text' && typeof b.text === 'string')
          .map((b) => b.text)
          .join('\n');
        if (text.trim()) return text;
      }
      break;
    }
    case 'gemini': {
      const candidates = parsed.candidates as
        | Array<{ content?: { parts?: Array<{ text?: string }> } }>
        | undefined;
      const parts = candidates?.[0]?.content?.parts;
      if (Array.isArray(parts)) {
        const text = parts
          .filter((p) => p && typeof p.text === 'string')
          .map((p) => p.text)
          .join('\n');
        if (text.trim()) return text;
      }
      break;
    }
    case 'ollama': {
      const msg = parsed.message as { content?: unknown } | undefined;
      if (typeof msg?.content === 'string') return msg.content;
      if (typeof parsed.response === 'string') return parsed.response;
      break;
    }
  }

  throw new AiRuntimeError(
    'AI_UNEXPECTED_RESPONSE_SCHEMA',
    502,
    `AI provider (${providerType}) returned an unrecognized response schema.`
  );
}

async function performLocalScopedPost(params: {
  url: string;
  headers: Record<string, string>;
  body: string;
  timeoutMs: number;
  maxResponseBytes: number;
}): Promise<{ statusCode: number; body: string }> {
  const parsed = new URL(params.url);
  const isHttps = parsed.protocol === 'https:';
  const mod = isHttps ? https : http;
  const payloadBuffer = Buffer.from(params.body, 'utf8');

  return new Promise((resolve, reject) => {
    let settled = false;
    let totalBytes = 0;
    const chunks: Buffer[] = [];

    const req = mod.request(
      {
        protocol: parsed.protocol,
        hostname: stripIpBracketsAndZone(parsed.hostname),
        port: parsed.port ? Number(parsed.port) : isHttps ? 443 : 80,
        path: `${parsed.pathname}${parsed.search}`,
        method: 'POST',
        headers: {
          ...params.headers,
          'Content-Length': String(payloadBuffer.length),
        },
        timeout: params.timeoutMs,
        ...(isHttps ? { rejectUnauthorized: true } : {}),
      },
      (res) => {
        const statusCode = res.statusCode ?? 0;
        res.on('data', (chunk: Buffer) => {
          totalBytes += chunk.length;
          if (totalBytes <= params.maxResponseBytes) {
            chunks.push(chunk);
          } else {
            res.destroy();
            if (!settled) {
              settled = true;
              reject(
                new SafeNetworkError(
                  'RESPONSE_TOO_LARGE',
                  502,
                  'AI provider response exceeded maximum allowed size.'
                )
              );
            }
          }
        });
        res.on('end', () => {
          if (settled) return;
          settled = true;
          resolve({
            statusCode,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
        res.on('error', (err) => {
          if (settled) return;
          settled = true;
          reject(err);
        });
      }
    );

    req.on('timeout', () => {
      req.destroy();
      if (!settled) {
        settled = true;
        reject(
          new SafeNetworkError(
            'REQUEST_TIMEOUT',
            504,
            `AI provider request timed out after ${params.timeoutMs} ms.`
          )
        );
      }
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });

    req.write(payloadBuffer);
    req.end();
  });
}

/**
 * Executes a structured JSON completion against any of the 5 managed AI providers
 * (OpenAI, Anthropic, xAI/Grok, Google Gemini, Ollama) using strict SSRF, TLS,
 * timeout, and secret-redaction boundaries.
 */
export async function executeAiProviderJsonCompletion<
  T = Record<string, unknown>,
>(
  target: ResolvedAiRuntimeTarget,
  request: AiJsonCompletionRequest,
  options?: {
    env?: Record<string, string | undefined>;
    dnsResolver?: DnsResolverAdapter;
    transport?: PinnedTransportAdapter;
  }
): Promise<AiJsonCompletionResponse<T>> {
  const startedAt = Date.now();
  const env = options?.env ?? process.env;

  const urlCheck = validateProviderBaseUrl(
    target.providerType,
    target.baseUrl,
    env,
    target.allowLoopbackTestFixture
  );
  if (!urlCheck.valid || !urlCheck.normalizedBaseUrl) {
    throw new AiRuntimeError(
      urlCheck.errorCode ?? 'INVALID_ENDPOINT_URL',
      400,
      urlCheck.errorMessage ?? 'Provider endpoint URL failed security policy validation.'
    );
  }

  const spec = buildCompletionRequestSpec(
    target,
    urlCheck.normalizedBaseUrl,
    request
  );

  let statusCode: number;
  let rawBody: string;

  try {
    if (target.providerType === 'ollama' || target.allowLoopbackTestFixture) {
      const resp = await performLocalScopedPost({
        url: spec.url,
        headers: spec.headers,
        body: spec.body,
        timeoutMs: target.timeoutMs,
        maxResponseBytes: MAX_COMPLETION_RESPONSE_BYTES,
      });
      statusCode = resp.statusCode;
      rawBody = resp.body;
    } else {
      const resp = await safeHttpRequest(spec.url, {
        method: 'POST',
        headers: spec.headers,
        body: spec.body,
        timeoutMs: target.timeoutMs,
        followRedirects: false,
        maxResponseBytes: MAX_COMPLETION_RESPONSE_BYTES,
        truncateOnLimit: false,
        dnsResolver: options?.dnsResolver,
        transport: options?.transport,
      });
      statusCode = resp.statusCode;
      rawBody = resp.body;
    }
  } catch (err) {
    if (err instanceof AiRuntimeError) throw err;
    if (err instanceof SafeNetworkError) {
      throw new AiRuntimeError(
        err.code,
        err.statusCode,
        sanitizeRuntimeError(err.message, target.apiKey)
      );
    }
    const rawMsg = err instanceof Error ? err.message : String(err);
    throw new AiRuntimeError(
      'AI_PROVIDER_TRANSPORT_ERROR',
      502,
      sanitizeRuntimeError(rawMsg, target.apiKey)
    );
  }

  const latencyMs = Math.max(0, Date.now() - startedAt);

  if (statusCode === 401 || statusCode === 403) {
    throw new AiRuntimeError(
      'AI_INVALID_CREDENTIALS',
      502,
      `AI provider "${target.providerName}" rejected credentials (HTTP ${statusCode}).`
    );
  }
  if (statusCode === 429) {
    throw new AiRuntimeError(
      'AI_RATE_LIMITED',
      429,
      `AI provider "${target.providerName}" rate-limited the request (HTTP 429).`
    );
  }
  if (statusCode >= 300 && statusCode < 400) {
    throw new AiRuntimeError(
      'AI_REDIRECT_BLOCKED',
      502,
      `AI provider "${target.providerName}" returned an unauthorized HTTP redirect (${statusCode}).`
    );
  }
  if (statusCode < 200 || statusCode >= 300) {
    throw new AiRuntimeError(
      'AI_UPSTREAM_ERROR',
      502,
      sanitizeRuntimeError(
        `AI provider "${target.providerName}" returned HTTP ${statusCode}.`,
        target.apiKey
      )
    );
  }

  const rawText = extractTextFromProviderResponse(target.providerType, rawBody);
  const parsed = parseJsonFromModelText<T>(rawText);

  return {
    provider: target.providerType,
    providerId: target.providerId,
    providerName: target.providerName,
    model: target.model,
    source: target.source,
    latencyMs,
    endpoint: spec.url,
    rawText,
    parsed,
  };
}
