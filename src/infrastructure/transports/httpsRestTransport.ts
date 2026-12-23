import { createHash, createHmac } from 'crypto';
import {
  SafeNetworkError,
  resolveAndValidateTarget,
  safeHttpRequest,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type SafeHttpResponse,
  type ValidatedTargetResolution,
} from '../../network/safeHttpClient.ts';
import type { ResolvedCredentialSecret } from '../types.ts';

export interface HttpsRestTransportConfig {
  readonly baseUrl: string;
  readonly allowedDomains: readonly string[];
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly maxRedirects?: number;
  readonly credential?: ResolvedCredentialSecret | null;
  readonly signal?: AbortSignal;
  // Optional deterministic test adapters (never weaken production validation)
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
}

export interface HttpsRestRequestResult {
  readonly response: SafeHttpResponse;
  readonly latencyMs: number;
  readonly resolution: ValidatedTargetResolution;
}

export type ReadOnlyPostReason =
  | 'oauth2_token_exchange'
  | 'vsphere_session_login'
  | 'winrm_wsman_readonly'
  | 'readonly_query_search'
  | 'aws_readonly_query';

const DEFAULT_TIMEOUT_MS = 8000;
const DEFAULT_MAX_RESPONSE_BYTES = 200_000;

/**
 * Builds outbound request headers strictly in server memory without ever
 * logging or serializing credential material.
 */
function buildAuthHeaders(
  credential: ResolvedCredentialSecret | null | undefined,
  skipDefaultAuth = false
): Record<string, string> {
  if (skipDefaultAuth || !credential || credential.category === 'none') {
    return {};
  }
  if (credential.category === 'api_token') {
    return { Authorization: `Bearer ${credential.secretValue}` };
  }
  if (credential.category === 'api_key') {
    const headerName = credential.headerName || 'X-API-Key';
    return { [headerName]: credential.secretValue };
  }
  if (
    credential.category === 'windows_username_password' ||
    credential.category === 'ssh_password'
  ) {
    const user = credential.username ?? '';
    const encoded = Buffer.from(`${user}:${credential.secretValue}`, 'utf8').toString('base64');
    return { Authorization: `Basic ${encoded}` };
  }
  if (credential.category === 'windows_integrated') {
    return { Authorization: `Negotiate ${credential.secretValue}` };
  }
  if (credential.category === 'oauth2_client_credentials') {
    // OAuth2 bearer tokens are exchanged explicitly via exchangeOAuth2ClientCredentials
    // and passed via extraHeaders; if secretValue is already a bearer token, caller sets skipDefaultAuth=false only when desired.
    return {};
  }
  if (credential.category === 'certificate') {
    // Client certificate references are handled via TLS / header metadata if applicable.
    return {};
  }
  throw new SafeNetworkError(
    'INVALID_URL',
    400,
    `Authentication category '${credential.category}' is not supported for direct HTTPS/REST header injection.`
  );
}

/**
 * Pure Node.js AWS Signature Version 4 request signer strictly for read-only
 * AWS control plane queries (STS GetCallerIdentity, IAM AccountSummary, S3/EC2/CloudTrail metadata).
 */
export function signAwsSigV4ReadOnlyRequest(params: {
  readonly method: 'GET' | 'POST';
  readonly url: URL;
  readonly region: string;
  readonly service: string;
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken?: string;
  readonly body?: string;
  readonly amzDate?: Date;
  readonly extraHeaders?: Record<string, string>;
}): Record<string, string> {
  const now = params.amzDate ?? new Date();
  const iso = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const amzDate = iso.slice(0, 15) + 'Z';
  const dateStamp = iso.slice(0, 8);
  const payload = params.body ?? '';
  const payloadHash = createHash('sha256').update(payload, 'utf8').digest('hex');

  const host =
    params.url.port && params.url.port !== '443'
      ? `${params.url.hostname}:${params.url.port}`
      : params.url.hostname;

  const baseHeaders: Record<string, string> = {
    host,
    'x-amz-date': amzDate,
    'x-amz-content-sha256': payloadHash,
  };
  if (params.sessionToken) {
    baseHeaders['x-amz-security-token'] = params.sessionToken;
  }
  if (params.extraHeaders) {
    for (const [k, v] of Object.entries(params.extraHeaders)) {
      baseHeaders[k.toLowerCase()] = v.trim();
    }
  }

  const sortedKeys = Object.keys(baseHeaders).sort();
  const canonicalHeaders = sortedKeys.map((k) => `${k}:${baseHeaders[k]}\n`).join('');
  const signedHeaders = sortedKeys.join(';');

  const queryParams = Array.from(params.url.searchParams.entries())
    .sort(([aKey, aVal], [bKey, bVal]) =>
      aKey === bKey ? aVal.localeCompare(bVal) : aKey.localeCompare(bKey)
    )
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');

  const canonicalUri = params.url.pathname || '/';
  const canonicalRequest = [
    params.method,
    canonicalUri,
    queryParams,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${params.region}/${params.service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    createHash('sha256').update(canonicalRequest, 'utf8').digest('hex'),
  ].join('\n');

  const hmac = (key: Buffer | string, data: string) =>
    createHmac('sha256', key).update(data, 'utf8').digest();
  const kDate = hmac(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, params.region);
  const kService = hmac(kRegion, params.service);
  const kSigning = hmac(kService, 'aws4_request');
  const signature = createHmac('sha256', kSigning).update(stringToSign, 'utf8').digest('hex');

  const authorization = `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const out: Record<string, string> = {
    'X-Amz-Date': amzDate,
    'X-Amz-Content-Sha256': payloadHash,
    Authorization: authorization,
  };
  if (params.sessionToken) {
    out['X-Amz-Security-Token'] = params.sessionToken;
  }
  return out;
}

/**
 * Performs an OAuth2 client-credentials token exchange over the IP-pinned
 * HttpsRestTransport for read-only vendor APIs (Entra ID, Azure, CrowdStrike, Defender).
 */
export async function exchangeOAuth2ClientCredentials(params: {
  readonly transport: HttpsRestTransport;
  readonly tokenPath: string;
  readonly clientId: string;
  readonly clientSecret: string;
  readonly scope?: string;
}): Promise<{ readonly accessToken: string; readonly latencyMs: number; readonly statusCode: number }> {
  const form = new URLSearchParams();
  form.set('grant_type', 'client_credentials');
  form.set('client_id', params.clientId);
  form.set('client_secret', params.clientSecret);
  if (params.scope) {
    form.set('scope', params.scope);
  }

  const res = await params.transport.postReadOnlyOperation(
    params.tokenPath,
    form.toString(),
    'oauth2_token_exchange',
    {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    }
  );

  if (res.response.statusCode === 401 || res.response.statusCode === 403) {
    throw Object.assign(
      new Error(`OAuth2 token exchange rejected with HTTP ${res.response.statusCode}.`),
      { code: 'AUTHENTICATION_FAILED', httpStatus: res.response.statusCode }
    );
  }
  if (res.response.statusCode < 200 || res.response.statusCode >= 300) {
    throw Object.assign(
      new Error(`OAuth2 token endpoint returned HTTP ${res.response.statusCode}.`),
      { code: 'TOKEN_EXCHANGE_FAILED', httpStatus: res.response.statusCode }
    );
  }

  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(res.response.body) as Record<string, unknown>;
  } catch {
    throw Object.assign(new Error('OAuth2 token endpoint returned malformed JSON.'), {
      code: 'MALFORMED_RESPONSE',
      httpStatus: res.response.statusCode,
    });
  }

  const accessToken = typeof parsed.access_token === 'string' ? parsed.access_token.trim() : '';
  if (!accessToken) {
    throw Object.assign(new Error('OAuth2 token response did not contain an access_token.'), {
      code: 'AUTHENTICATION_FAILED',
      httpStatus: res.response.statusCode,
    });
  }

  return {
    accessToken,
    latencyMs: res.latencyMs,
    statusCode: res.response.statusCode,
  };
}

/**
 * Bounded read-only JSON pagination helper ensuring adapters never enter
 * unbounded pagination loops or exceed memory budgets.
 */
export async function paginateReadOnlyJson<TItem>(params: {
  readonly initialPath: string;
  readonly maxPages?: number;
  readonly maxItems?: number;
  readonly fetchPage: (path: string) => Promise<{ statusCode: number; body: string }>;
  readonly extractPage: (
    parsed: Record<string, unknown>
  ) => { readonly items: TItem[]; readonly nextPath: string | null };
}): Promise<{
  readonly items: TItem[];
  readonly pagesFetched: number;
  readonly truncated: boolean;
  readonly lastStatusCode: number;
  readonly malformed: boolean;
}> {
  const maxPages = Math.max(1, Math.min(10, params.maxPages ?? 5));
  const maxItems = Math.max(1, Math.min(2000, params.maxItems ?? 500));
  const collected: TItem[] = [];
  let nextPath: string | null = params.initialPath;
  let pagesFetched = 0;
  let truncated = false;
  let lastStatusCode = 200;
  const visited = new Set<string>();

  while (nextPath && pagesFetched < maxPages) {
    if (visited.has(nextPath)) break;
    visited.add(nextPath);
    const resp = await params.fetchPage(nextPath);
    lastStatusCode = resp.statusCode;
    pagesFetched += 1;

    if (resp.statusCode < 200 || resp.statusCode >= 300) {
      return {
        items: collected,
        pagesFetched,
        truncated,
        lastStatusCode,
        malformed: false,
      };
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(resp.body);
    } catch {
      return {
        items: collected,
        pagesFetched,
        truncated,
        lastStatusCode,
        malformed: true,
      };
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        items: collected,
        pagesFetched,
        truncated,
        lastStatusCode,
        malformed: true,
      };
    }

    const { items, nextPath: upcoming } = params.extractPage(parsed as Record<string, unknown>);
    for (const item of items) {
      if (collected.length >= maxItems) {
        truncated = true;
        break;
      }
      collected.push(item);
    }

    if (truncated) break;
    if (upcoming && pagesFetched >= maxPages) {
      truncated = true;
      break;
    }
    nextPath = upcoming;
  }

  return {
    items: collected,
    pagesFetched,
    truncated,
    lastStatusCode,
    malformed: false,
  };
}

/**
 * Reusable HTTPS/REST API transport strictly backed by SoVaEye's centralized
 * IP-pinned `safeHttpClient.ts`. Never uses direct `fetch()` or unpinned sockets.
 */
export class HttpsRestTransport {
  private readonly config: HttpsRestTransportConfig;
  private cachedResolution: ValidatedTargetResolution | null = null;

  constructor(config: HttpsRestTransportConfig) {
    this.config = config;
  }

  /**
   * Validates URL syntax, enforces HTTPS, resolves all A/AAAA records, and pins
   * the destination IP via `resolveAndValidateTarget()`.
   */
  async validateAndResolveEndpoint(): Promise<ValidatedTargetResolution> {
    let parsed: URL;
    try {
      parsed = new URL(this.config.baseUrl);
    } catch {
      throw new SafeNetworkError('INVALID_URL', 400, 'Invalid infrastructure API base URL.');
    }

    if (parsed.protocol !== 'https:') {
      throw new SafeNetworkError(
        'UNSUPPORTED_PROTOCOL',
        400,
        'Infrastructure HTTPS/REST transport requires an https:// endpoint.'
      );
    }

    const resolution = await resolveAndValidateTarget(parsed.toString(), {
      dnsResolver: this.config.dnsResolver,
      allowedDomains: this.config.allowedDomains,
    });
    this.cachedResolution = resolution;
    return resolution;
  }

  private async resolveSameOriginPath(relativePath: string): Promise<{
    resolution: ValidatedTargetResolution;
    targetUrl: URL;
  }> {
    const resolution = this.cachedResolution ?? (await this.validateAndResolveEndpoint());
    let targetUrl: URL;
    try {
      targetUrl = relativePath
        ? new URL(relativePath, resolution.url)
        : new URL(resolution.url.toString());
    } catch {
      throw new SafeNetworkError('INVALID_URL', 400, 'Invalid API request path.');
    }

    if (targetUrl.origin !== resolution.url.origin) {
      throw new SafeNetworkError(
        'UNAUTHORIZED_REDIRECT_SCOPE',
        403,
        'API request path attempted to escape the authorized target origin.'
      );
    }

    return { resolution, targetUrl };
  }

  /**
   * Executes a read-only GET or HEAD request strictly through `safeHttpRequest`
   * using the pinned destination IP, per-hop redirect safety, and TLS verification.
   */
  async getReadOnly(
    relativePath = '',
    options: {
      method?: 'GET' | 'HEAD';
      extraHeaders?: Record<string, string>;
      skipDefaultAuth?: boolean;
    } = {}
  ): Promise<HttpsRestRequestResult> {
    const method = options.method === 'HEAD' ? 'HEAD' : 'GET';
    const { resolution, targetUrl } = await this.resolveSameOriginPath(relativePath);
    const authHeaders = buildAuthHeaders(this.config.credential, options.skipDefaultAuth);
    const started = Date.now();
    const response = await safeHttpRequest(targetUrl.toString(), {
      method,
      headers: {
        Accept: 'application/json, text/plain;q=0.5',
        ...authHeaders,
        ...(options.extraHeaders ?? {}),
      },
      timeoutMs: this.config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      maxResponseBytes: this.config.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
      truncateOnLimit: true,
      followRedirects: true,
      maxRedirects: Math.min(3, this.config.maxRedirects ?? 3),
      allowProtocolDowngrade: false,
      allowedDomains: this.config.allowedDomains,
      prevalidatedResolution: resolution,
      signal: this.config.signal,
      dnsResolver: this.config.dnsResolver,
      transport: this.config.transport,
    });

    const latencyMs = Math.max(0, Date.now() - started);
    return { response, latencyMs, resolution };
  }

  /**
   * Executes an explicitly categorized read-only POST operation (OAuth2 token
   * exchange, vSphere session login, WinRM WS-Man SOAP read-only envelope, or
   * read-only search query) strictly through IP-pinned `safeHttpRequest`.
   */
  async postReadOnlyOperation(
    relativePath: string,
    body: string,
    _reason: ReadOnlyPostReason,
    extraHeaders: Record<string, string> = {},
    options: { skipDefaultAuth?: boolean } = {}
  ): Promise<HttpsRestRequestResult> {
    const { resolution, targetUrl } = await this.resolveSameOriginPath(relativePath);
    const authHeaders = buildAuthHeaders(this.config.credential, options.skipDefaultAuth ?? true);
    const started = Date.now();
    const response = await safeHttpRequest(targetUrl.toString(), {
      method: 'POST',
      headers: {
        Accept: 'application/json, application/soap+xml, application/xml, text/plain;q=0.5',
        'Content-Length': String(Buffer.byteLength(body, 'utf8')),
        ...authHeaders,
        ...extraHeaders,
      },
      body,
      timeoutMs: this.config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      maxResponseBytes: this.config.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
      truncateOnLimit: true,
      followRedirects: false,
      maxRedirects: 0,
      allowProtocolDowngrade: false,
      allowedDomains: this.config.allowedDomains,
      prevalidatedResolution: resolution,
      signal: this.config.signal,
      dnsResolver: this.config.dnsResolver,
      transport: this.config.transport,
    });

    const latencyMs = Math.max(0, Date.now() - started);
    return { response, latencyMs, resolution };
  }

  /**
   * Strictly limited to cleaning up ephemeral API authentication sessions
   * (e.g., vSphere DELETE /api/session) on disconnect/finally.
   */
  async deleteSessionCleanup(
    sessionPath: string,
    extraHeaders: Record<string, string> = {}
  ): Promise<HttpsRestRequestResult> {
    if (!/\/session(\/|$)/i.test(sessionPath) && !/\/logout(\/|$)/i.test(sessionPath)) {
      throw new SafeNetworkError(
        'INVALID_URL',
        403,
        'Session cleanup DELETE is strictly restricted to session/logout endpoints.'
      );
    }
    const { resolution, targetUrl } = await this.resolveSameOriginPath(sessionPath);
    const started = Date.now();
    const response = await safeHttpRequest(targetUrl.toString(), {
      method: 'DELETE',
      headers: {
        Accept: 'application/json',
        ...extraHeaders,
      },
      timeoutMs: Math.min(4000, this.config.timeoutMs ?? DEFAULT_TIMEOUT_MS),
      maxResponseBytes: 32_768,
      truncateOnLimit: true,
      followRedirects: false,
      maxRedirects: 0,
      allowProtocolDowngrade: false,
      allowedDomains: this.config.allowedDomains,
      prevalidatedResolution: resolution,
      signal: this.config.signal,
      dnsResolver: this.config.dnsResolver,
      transport: this.config.transport,
    });
    return { response, latencyMs: Math.max(0, Date.now() - started), resolution };
  }
}
