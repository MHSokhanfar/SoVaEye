import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import {
  classifyIpAddress,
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

export type ProviderConnectionStatus =
  | 'untested'
  | 'test_successful'
  | 'invalid_credentials'
  | 'rate_limited'
  | 'provider_unavailable'
  | 'unsupported_endpoint'
  | 'timeout'
  | 'model_unavailable'
  | 'config_invalid'
  | 'connection_failed';

export interface ProviderEndpointValidationResult {
  readonly valid: boolean;
  readonly normalizedBaseUrl?: string;
  readonly hostname?: string;
  readonly errorCode?: string;
  readonly errorMessage?: string;
}

export interface ProviderConnectivityChecks {
  readonly configurationValid: boolean;
  readonly providerReachable: boolean;
  readonly authenticationSuccessful: boolean;
  readonly modelAvailable: boolean | null;
  readonly testSuccessful: boolean;
}

export interface ProviderConnectivityResult {
  readonly status: ProviderConnectionStatus;
  readonly checks: ProviderConnectivityChecks;
  readonly httpStatus: number | null;
  readonly latencyMs: number;
  readonly testedEndpoint: string | null;
  readonly discoveredModels: readonly string[];
  readonly selectedModelFound: boolean | null;
  readonly message: string;
  readonly errorCode: string | null;
  readonly testedAt: string;
}

export interface ProviderClientTestOptions {
  readonly providerType: ManagedAiProviderType;
  readonly baseUrl: string;
  readonly model: string;
  readonly apiKey?: string | null;
  readonly timeoutMs: number;
  readonly env?: Record<string, string | undefined>;
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
  /**
   * Test-only override allowing controlled loopback HTTP/HTTPS mock fixtures for
   * automated unit/integration tests. Never exposed via API or environment variables.
   */
  readonly allowLoopbackTestFixture?: boolean;
}

const MAX_PROVIDER_RESPONSE_BYTES = 262_144; // 256 KB
const MIN_TIMEOUT_MS = 2_000;
const MAX_TIMEOUT_MS = 60_000;

const OLLAMA_LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);
const BLOCKED_METADATA_HOSTS = new Set([
  '169.254.169.254',
  'metadata',
  'metadata.goog',
  'metadata.google.internal',
  'metadata.azure.internal',
  'instance-data',
  'instance-data.ec2.internal',
  '0.0.0.0',
  '::',
]);

function sanitizeErrorText(raw: string, apiKey?: string | null): string {
  let out = redactSecretString(raw || 'Provider request failed.');
  if (apiKey && apiKey.trim().length >= 6) {
    out = out.split(apiKey.trim()).join('[REDACTED]');
  }
  // Additional AI provider key prefix scrubbing (OpenAI sk-, Anthropic sk-ant-, xAI xai-, Gemini AIza)
  out = out
    .replace(/\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{12,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\bxai-[A-Za-z0-9_-]{12,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, '[REDACTED_API_KEY]');
  return out.slice(0, 320);
}

function getExtraAllowedCloudHosts(
  env: Record<string, string | undefined>
): Set<string> {
  const raw = (env.SOVAEYE_ALLOWED_AI_PROVIDER_HOSTS ?? '').trim();
  const out = new Set<string>();
  if (!raw) return out;
  for (const part of raw.split(',')) {
    const clean = part.trim().toLowerCase();
    if (clean && /^[a-z0-9.-]+$/.test(clean) && !BLOCKED_METADATA_HOSTS.has(clean)) {
      out.add(clean);
    }
  }
  return out;
}

/**
 * Validates a provider endpoint URL against strict SSRF, scheme, and per-provider
 * hostname boundaries.
 */
export function validateProviderBaseUrl(
  providerType: ManagedAiProviderType,
  rawBaseUrl: string,
  env: Record<string, string | undefined> = process.env,
  allowLoopbackTestFixture = false
): ProviderEndpointValidationResult {
  const def = AI_PROVIDER_DEFINITIONS[providerType];
  const trimmed = (rawBaseUrl || '').trim();
  if (!trimmed) {
    return {
      valid: false,
      errorCode: 'ENDPOINT_REQUIRED',
      errorMessage: 'Provider endpoint URL is required.',
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      valid: false,
      errorCode: 'INVALID_ENDPOINT_URL',
      errorMessage: 'Provider endpoint must be a valid URL.',
    };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      errorCode: 'CREDENTIALS_IN_URL_FORBIDDEN',
      errorMessage: 'Embedded credentials in provider URLs are forbidden.',
    };
  }

  if (parsed.search || parsed.hash) {
    return {
      valid: false,
      errorCode: 'QUERY_OR_HASH_FORBIDDEN',
      errorMessage: 'Provider base URL must not contain query parameters or fragments.',
    };
  }

  const normalizedHost = stripIpBracketsAndZone(parsed.hostname);
  if (BLOCKED_METADATA_HOSTS.has(normalizedHost)) {
    return {
      valid: false,
      errorCode: 'PROHIBITED_METADATA_HOST',
      errorMessage: 'Cloud metadata and unspecified hosts are strictly prohibited.',
    };
  }

  // Test-only loopback override for deterministic automated mock server suites
  if (allowLoopbackTestFixture && OLLAMA_LOOPBACK_HOSTS.has(normalizedHost)) {
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        valid: false,
        errorCode: 'UNSUPPORTED_PROTOCOL',
        errorMessage: 'Unsupported URL scheme.',
      };
    }
    const cleanPath = parsed.pathname.replace(/\/+$/, '');
    return {
      valid: true,
      normalizedBaseUrl: `${parsed.origin}${cleanPath}`,
      hostname: normalizedHost,
    };
  }

  // Narrowly scoped local-provider policy strictly for Ollama
  if (providerType === 'ollama') {
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        valid: false,
        errorCode: 'UNSUPPORTED_PROTOCOL',
        errorMessage: 'Ollama endpoint must use http:// or https://.',
      };
    }

    const isLoopback = OLLAMA_LOOPBACK_HOSTS.has(normalizedHost);
    const allowLanOllama =
      (env.SOVAEYE_ALLOW_LAN_OLLAMA ?? '').trim().toLowerCase() === 'true';

    if (!isLoopback) {
      // Only permit explicit RFC1918 private LAN IPv4 addresses when SOVAEYE_ALLOW_LAN_OLLAMA=true.
      // Never permit link-local (169.254.0.0/16), metadata, or arbitrary external internet hosts.
      if (!allowLanOllama) {
        return {
          valid: false,
          errorCode: 'OLLAMA_LOCAL_POLICY_VIOLATION',
          errorMessage:
            'Ollama endpoints are restricted to loopback (127.0.0.1, localhost, ::1) by default. Set SOVAEYE_ALLOW_LAN_OLLAMA=true on the server to allow private RFC1918 LAN Ollama hosts.',
        };
      }

      if (!net.isIPv4(normalizedHost)) {
        return {
          valid: false,
          errorCode: 'OLLAMA_LAN_IP_REQUIRED',
          errorMessage:
            'When SOVAEYE_ALLOW_LAN_OLLAMA=true, non-loopback Ollama endpoints must specify an explicit private RFC1918 IPv4 address.',
        };
      }

      const ipClass = classifyIpAddress(normalizedHost);
      if (ipClass.reason !== 'private_rfc1918') {
        return {
          valid: false,
          errorCode: 'OLLAMA_PROHIBITED_DESTINATION',
          errorMessage: `Ollama LAN policy rejected non-private IP address (${ipClass.reason ?? 'public_ip'}). Link-local, metadata, and public destinations are blocked.`,
        };
      }
    }

    const cleanPath = parsed.pathname.replace(/\/+$/, '');
    return {
      valid: true,
      normalizedBaseUrl: `${parsed.origin}${cleanPath}`,
      hostname: normalizedHost,
    };
  }

  // Strict HTTPS-only & host-allowlist enforcement for external cloud AI providers
  if (parsed.protocol !== 'https:') {
    return {
      valid: false,
      errorCode: 'HTTPS_REQUIRED',
      errorMessage: `${def.displayName} endpoints must use HTTPS with valid TLS certificates.`,
    };
  }

  if (net.isIP(normalizedHost)) {
    return {
      valid: false,
      errorCode: 'IP_LITERAL_FORBIDDEN',
      errorMessage: `${def.displayName} endpoints must use an authorized HTTPS domain name, not an IP literal.`,
    };
  }

  const allowedHosts = new Set<string>([
    ...def.allowedDefaultHosts.map((h) => h.toLowerCase()),
    ...getExtraAllowedCloudHosts(env),
  ]);

  if (!allowedHosts.has(normalizedHost)) {
    return {
      valid: false,
      errorCode: 'UNSUPPORTED_ENDPOINT',
      errorMessage: `Host '${normalizedHost}' is not in the authorized endpoint allowlist for ${def.displayName} (${def.allowedDefaultHosts.join(', ')}). Configure SOVAEYE_ALLOWED_AI_PROVIDER_HOSTS on the server to authorize an enterprise HTTPS gateway.`,
    };
  }

  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  return {
    valid: true,
    normalizedBaseUrl: `${parsed.origin}${cleanPath}`,
    hostname: normalizedHost,
  };
}

function buildProbeTarget(
  providerType: ManagedAiProviderType,
  normalizedBaseUrl: string,
  apiKey?: string | null
): {
  url: string;
  headers: Record<string, string>;
} {
  const cleanKey = (apiKey ?? '').trim();
  const base = normalizedBaseUrl.replace(/\/+$/, '');
  const commonHeaders: Record<string, string> = {
    Accept: 'application/json',
    'User-Agent': 'SoVaEye-ProviderCheck/1.0',
  };

  switch (providerType) {
    case 'openai': {
      const endpoint = base.endsWith('/v1') ? `${base}/models` : `${base}/v1/models`;
      return {
        url: endpoint,
        headers: {
          ...commonHeaders,
          Authorization: `Bearer ${cleanKey}`,
        },
      };
    }
    case 'xai': {
      const endpoint = base.endsWith('/v1') ? `${base}/models` : `${base}/v1/models`;
      return {
        url: endpoint,
        headers: {
          ...commonHeaders,
          Authorization: `Bearer ${cleanKey}`,
        },
      };
    }
    case 'anthropic': {
      const endpoint = base.endsWith('/v1') ? `${base}/models` : `${base}/v1/models`;
      return {
        url: endpoint,
        headers: {
          ...commonHeaders,
          'x-api-key': cleanKey,
          'anthropic-version': '2023-06-01',
        },
      };
    }
    case 'gemini': {
      const endpoint = base.endsWith('/v1beta')
        ? `${base}/models`
        : base.endsWith('/v1')
          ? `${base}/models`
          : `${base}/v1beta/models`;
      return {
        url: endpoint,
        headers: {
          ...commonHeaders,
          'x-goog-api-key': cleanKey,
        },
      };
    }
    case 'ollama': {
      const endpoint = base.endsWith('/api') ? `${base}/tags` : `${base}/api/tags`;
      const headers = { ...commonHeaders };
      if (cleanKey) {
        headers.Authorization = `Bearer ${cleanKey}`;
      }
      return { url: endpoint, headers };
    }
  }
}

/**
 * Narrowly scoped HTTP/HTTPS client used ONLY for validated Ollama loopback/LAN endpoints
 * or controlled loopback test fixtures. Strictly enforces timeout, response size cap,
 * no redirect following, and TLS verification (`rejectUnauthorized: true`) for HTTPS.
 */
async function performLocalScopedRequest(params: {
  url: string;
  headers: Record<string, string>;
  timeoutMs: number;
  maxResponseBytes: number;
}): Promise<{ statusCode: number; body: string }> {
  const parsed = new URL(params.url);
  const isHttps = parsed.protocol === 'https:';
  const mod = isHttps ? https : http;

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
        method: 'GET',
        headers: params.headers,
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
                  'Provider response exceeded maximum allowed size (256 KB).'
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
            `Provider request timed out after ${params.timeoutMs} ms.`
          )
        );
      }
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });

    req.end();
  });
}

function parseDiscoveredModels(
  providerType: ManagedAiProviderType,
  rawBody: string
): { validSchema: boolean; models: string[] } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return { validSchema: false, models: [] };
  }
  if (!parsed || typeof parsed !== 'object') {
    return { validSchema: false, models: [] };
  }
  const obj = parsed as Record<string, unknown>;

  if (providerType === 'openai' || providerType === 'xai' || providerType === 'anthropic') {
    if (!Array.isArray(obj.data)) {
      return { validSchema: false, models: [] };
    }
    const ids = obj.data
      .map((item) =>
        item && typeof item === 'object' && typeof (item as { id?: unknown }).id === 'string'
          ? (item as { id: string }).id.trim()
          : ''
      )
      .filter(Boolean);
    return { validSchema: true, models: Array.from(new Set(ids)).sort() };
  }

  if (providerType === 'gemini') {
    if (!Array.isArray(obj.models)) {
      return { validSchema: false, models: [] };
    }
    const ids = obj.models
      .map((item) => {
        if (!item || typeof item !== 'object') return '';
        const name = (item as { name?: unknown }).name;
        if (typeof name !== 'string') return '';
        return name.replace(/^models\//, '').trim();
      })
      .filter(Boolean);
    return { validSchema: true, models: Array.from(new Set(ids)).sort() };
  }

  // Ollama: { models: [{ name: "llama3.1:latest", model: "llama3.1:latest" }] }
  if (!Array.isArray(obj.models)) {
    return { validSchema: false, models: [] };
  }
  const ids = obj.models
    .map((item) => {
      if (!item || typeof item !== 'object') return '';
      const rawName = (item as { name?: unknown; model?: unknown }).name ?? (item as { model?: unknown }).model;
      return typeof rawName === 'string' ? rawName.trim() : '';
    })
    .filter(Boolean);
  return { validSchema: true, models: Array.from(new Set(ids)).sort() };
}

function doesModelMatchCatalog(
  providerType: ManagedAiProviderType,
  configuredModel: string,
  discoveredModels: readonly string[]
): boolean {
  const target = configuredModel.trim().toLowerCase().replace(/^models\//, '');
  if (!target) return false;
  for (const m of discoveredModels) {
    const candidate = m.toLowerCase().replace(/^models\//, '');
    if (candidate === target) return true;
    // Ollama tags often append ":latest" when user selects "llama3.1"
    if (providerType === 'ollama' && candidate === `${target}:latest`) return true;
    if (providerType === 'ollama' && candidate.split(':')[0] === target) return true;
  }
  return false;
}

/**
 * Executes a real authenticated lightweight connectivity and model-availability check
 * against the configured AI provider. Never fabricates success from syntax validation alone.
 */
export async function testAiProviderConnectivity(
  options: ProviderClientTestOptions
): Promise<ProviderConnectivityResult> {
  const startedAt = Date.now();
  const testedAt = new Date(startedAt).toISOString();
  const env = options.env ?? process.env;
  const def = AI_PROVIDER_DEFINITIONS[options.providerType];
  const timeoutMs = Math.min(
    Math.max(Number(options.timeoutMs) || def.defaultTimeoutMs, MIN_TIMEOUT_MS),
    MAX_TIMEOUT_MS
  );

  // 1. Validate endpoint URL & SSRF boundary
  const endpointCheck = validateProviderBaseUrl(
    options.providerType,
    options.baseUrl,
    env,
    Boolean(options.allowLoopbackTestFixture)
  );
  if (!endpointCheck.valid || !endpointCheck.normalizedBaseUrl) {
    return {
      status:
        endpointCheck.errorCode === 'UNSUPPORTED_ENDPOINT' ||
        endpointCheck.errorCode === 'OLLAMA_LOCAL_POLICY_VIOLATION' ||
        endpointCheck.errorCode === 'PROHIBITED_METADATA_HOST'
          ? 'unsupported_endpoint'
          : 'config_invalid',
      checks: {
        configurationValid: false,
        providerReachable: false,
        authenticationSuccessful: false,
        modelAvailable: null,
        testSuccessful: false,
      },
      httpStatus: null,
      latencyMs: Date.now() - startedAt,
      testedEndpoint: null,
      discoveredModels: [],
      selectedModelFound: null,
      message: endpointCheck.errorMessage ?? 'Invalid provider endpoint configuration.',
      errorCode: endpointCheck.errorCode ?? 'CONFIG_INVALID',
      testedAt,
    };
  }

  // 2. Validate required credentials before outbound request
  const cleanApiKey = (options.apiKey ?? '').trim();
  if (def.requiresApiKey && !cleanApiKey) {
    return {
      status: 'invalid_credentials',
      checks: {
        configurationValid: false,
        providerReachable: false,
        authenticationSuccessful: false,
        modelAvailable: null,
        testSuccessful: false,
      },
      httpStatus: null,
      latencyMs: Date.now() - startedAt,
      testedEndpoint: endpointCheck.normalizedBaseUrl,
      discoveredModels: [],
      selectedModelFound: null,
      message: `${def.displayName} requires a configured API key before connectivity testing can succeed.`,
      errorCode: 'API_KEY_MISSING',
      testedAt,
    };
  }

  const probe = buildProbeTarget(
    options.providerType,
    endpointCheck.normalizedBaseUrl,
    cleanApiKey
  );

  let statusCode: number;
  let body: string;

  try {
    const useLocalScoped =
      options.providerType === 'ollama' ||
      (Boolean(options.allowLoopbackTestFixture) &&
        OLLAMA_LOOPBACK_HOSTS.has(endpointCheck.hostname ?? ''));

    if (useLocalScoped && !options.transport) {
      const resp = await performLocalScopedRequest({
        url: probe.url,
        headers: probe.headers,
        timeoutMs,
        maxResponseBytes: MAX_PROVIDER_RESPONSE_BYTES,
      });
      statusCode = resp.statusCode;
      body = resp.body;
    } else {
      const resp = await safeHttpRequest(probe.url, {
        method: 'GET',
        headers: probe.headers,
        timeoutMs,
        maxResponseBytes: MAX_PROVIDER_RESPONSE_BYTES,
        truncateOnLimit: false,
        followRedirects: false,
        dnsResolver: options.dnsResolver,
        transport: options.transport,
      });
      statusCode = resp.statusCode;
      body = resp.body;
    }
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    const rawMsg = err instanceof Error ? err.message : String(err);
    const errCode =
      err instanceof SafeNetworkError
        ? err.code
        : typeof (err as { code?: unknown })?.code === 'string'
          ? String((err as { code: string }).code)
          : 'CONNECTION_FAILED';

    const isTimeout =
      errCode === 'REQUEST_TIMEOUT' ||
      errCode === 'ETIMEDOUT' ||
      /timed?\s*out/i.test(rawMsg);

    const isTlsError =
      /CERT_|TLS|SSL|SELF_SIGNED|UNABLE_TO_VERIFY|HOSTNAME|ALTNAME/i.test(errCode) ||
      /certificate|self[- ]signed|tls|ssl/i.test(rawMsg);

    const isSsrfBlocked =
      err instanceof SafeNetworkError &&
      (err.code === 'PROHIBITED_DESTINATION' ||
        err.code === 'PROHIBITED_HOSTNAME' ||
        err.code === 'UNSUPPORTED_PROTOCOL');

    return {
      status: isTimeout
        ? 'timeout'
        : isSsrfBlocked
          ? 'unsupported_endpoint'
          : 'provider_unavailable',
      checks: {
        configurationValid: !isSsrfBlocked,
        providerReachable: false,
        authenticationSuccessful: false,
        modelAvailable: null,
        testSuccessful: false,
      },
      httpStatus: null,
      latencyMs,
      testedEndpoint: probe.url,
      discoveredModels: [],
      selectedModelFound: null,
      message: isTimeout
        ? `Connection to ${def.displayName} timed out after ${timeoutMs} ms.`
        : isTlsError
          ? `TLS certificate validation failed for ${def.displayName}. Self-signed or untrusted certificates are rejected.`
          : sanitizeErrorText(rawMsg, cleanApiKey),
      errorCode: isTlsError ? 'TLS_VALIDATION_FAILED' : errCode,
      testedAt,
    };
  }

  const latencyMs = Date.now() - startedAt;

  // 3. Classify HTTP response accurately (never fake success!)
  if (statusCode === 401 || statusCode === 403) {
    return {
      status: 'invalid_credentials',
      checks: {
        configurationValid: true,
        providerReachable: true,
        authenticationSuccessful: false,
        modelAvailable: null,
        testSuccessful: false,
      },
      httpStatus: statusCode,
      latencyMs,
      testedEndpoint: probe.url,
      discoveredModels: [],
      selectedModelFound: null,
      message: `Authentication rejected by ${def.displayName} (HTTP ${statusCode}). Verify the configured API key and account permissions.`,
      errorCode: statusCode === 401 ? 'INVALID_CREDENTIALS' : 'FORBIDDEN_CREDENTIALS',
      testedAt,
    };
  }

  if (statusCode === 429) {
    return {
      status: 'rate_limited',
      checks: {
        configurationValid: true,
        providerReachable: true,
        authenticationSuccessful: true,
        modelAvailable: null,
        testSuccessful: false,
      },
      httpStatus: statusCode,
      latencyMs,
      testedEndpoint: probe.url,
      discoveredModels: [],
      selectedModelFound: null,
      message: `${def.displayName} returned HTTP 429 (rate limited / quota exceeded). Retry after provider rate-limit window resets.`,
      errorCode: 'RATE_LIMITED',
      testedAt,
    };
  }

  if (statusCode === 404 || statusCode === 405 || (statusCode >= 300 && statusCode < 400)) {
    return {
      status: 'unsupported_endpoint',
      checks: {
        configurationValid: true,
        providerReachable: true,
        authenticationSuccessful: false,
        modelAvailable: null,
        testSuccessful: false,
      },
      httpStatus: statusCode,
      latencyMs,
      testedEndpoint: probe.url,
      discoveredModels: [],
      selectedModelFound: null,
      message: `Endpoint returned HTTP ${statusCode}. Verify the configured base URL matches the ${def.displayName} REST API.`,
      errorCode: 'UNSUPPORTED_ENDPOINT',
      testedAt,
    };
  }

  if (statusCode >= 500) {
    return {
      status: 'provider_unavailable',
      checks: {
        configurationValid: true,
        providerReachable: true,
        authenticationSuccessful: false,
        modelAvailable: null,
        testSuccessful: false,
      },
      httpStatus: statusCode,
      latencyMs,
      testedEndpoint: probe.url,
      discoveredModels: [],
      selectedModelFound: null,
      message: `${def.displayName} returned server error HTTP ${statusCode} (provider unavailable).`,
      errorCode: 'PROVIDER_UNAVAILABLE',
      testedAt,
    };
  }

  if (statusCode < 200 || statusCode >= 300) {
    return {
      status: 'connection_failed',
      checks: {
        configurationValid: true,
        providerReachable: true,
        authenticationSuccessful: false,
        modelAvailable: null,
        testSuccessful: false,
      },
      httpStatus: statusCode,
      latencyMs,
      testedEndpoint: probe.url,
      discoveredModels: [],
      selectedModelFound: null,
      message: `Unexpected HTTP ${statusCode} response from ${def.displayName}.`,
      errorCode: `HTTP_${statusCode}`,
      testedAt,
    };
  }

  // 4. Parse model catalog & verify selected model availability
  const parsedCatalog = parseDiscoveredModels(options.providerType, body);
  if (!parsedCatalog.validSchema) {
    return {
      status: 'unsupported_endpoint',
      checks: {
        configurationValid: true,
        providerReachable: true,
        authenticationSuccessful: true,
        modelAvailable: null,
        testSuccessful: false,
      },
      httpStatus: statusCode,
      latencyMs,
      testedEndpoint: probe.url,
      discoveredModels: [],
      selectedModelFound: null,
      message: `${def.displayName} responded HTTP 200, but response body did not match expected model catalog JSON schema.`,
      errorCode: 'UNEXPECTED_RESPONSE_SCHEMA',
      testedAt,
    };
  }

  const configuredModel = options.model.trim();
  const modelFound =
    parsedCatalog.models.length > 0
      ? doesModelMatchCatalog(options.providerType, configuredModel, parsedCatalog.models)
      : false;

  if (!modelFound) {
    return {
      status: 'model_unavailable',
      checks: {
        configurationValid: true,
        providerReachable: true,
        authenticationSuccessful: true,
        modelAvailable: false,
        testSuccessful: false,
      },
      httpStatus: statusCode,
      latencyMs,
      testedEndpoint: probe.url,
      discoveredModels: parsedCatalog.models,
      selectedModelFound: false,
      message:
        parsedCatalog.models.length === 0
          ? `Connected to ${def.displayName}, but no models were returned by the provider (selected model '${configuredModel}' not found).`
          : `Authenticated with ${def.displayName} (${parsedCatalog.models.length} models discovered), but configured model '${configuredModel}' was not found in available models.`,
      errorCode: 'MODEL_UNAVAILABLE',
      testedAt,
    };
  }

  return {
    status: 'test_successful',
    checks: {
      configurationValid: true,
      providerReachable: true,
      authenticationSuccessful: true,
      modelAvailable: true,
      testSuccessful: true,
    },
    httpStatus: statusCode,
    latencyMs,
    testedEndpoint: probe.url,
    discoveredModels: parsedCatalog.models,
    selectedModelFound: true,
    message: `Connected and authenticated with ${def.displayName}. Model '${configuredModel}' is available (${parsedCatalog.models.length} models discovered, ${latencyMs} ms).`,
    errorCode: null,
    testedAt,
  };
}
