import {
  SafeNetworkError,
  safeHttpRequest,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type SafeHttpMethod,
} from '../../../network/safeHttpClient.ts';
import { scrubSplunkSecrets } from '../splunkSecurity.ts';
import { SplunkIntegrationError } from '../types.ts';
import {
  buildSplunkEsAuthorizationHeader,
  type ResolvedSplunkEsTransportConfig,
  type SplunkEsCredentialResolver,
} from './splunkEsCredentialResolver.ts';
import {
  buildSafeHttpOptionsForSplunkEsRequest,
  loadSplunkEsTrustedNetworkPolicy,
  validateSplunkEs7NotableUpdateFormBody,
  validateSplunkEs8FindingUpdateJsonBody,
  validateSplunkEs8InvestigationUpdateJsonBody,
  validateSplunkEsReadOnlySearchFormBody,
  validateSplunkEsRequestPolicy,
  type SplunkEsApiOperationId,
  type SplunkEsTrustedNetworkPolicy,
} from './splunkEsSecurity.ts';
import {
  SplunkEsError,
  type SplunkEsHttpErrorCategory,
} from './types.ts';

/**
 * Operations explicitly permitted for read-only discovery in Stage E3-C.
 * Mutating, deployment, notable-write, and SPL-dispatch operations remain
 * fail-closed blocked in Stage E3-C.
 */
export const STAGE_E3C_ALLOWED_READ_ONLY_OPERATIONS: ReadonlySet<SplunkEsApiOperationId> =
  new Set<SplunkEsApiOperationId>([
    'es_server_info',
    'es_current_context',
    'es_app_inspect_es_suite',
    'es_app_inspect_missioncontrol',
    'es_correlation_searches_list',
    'es_mc_findings_list',
    'es_mc_investigations_list',
    'es_review_statuses_read',
  ]);

/**
 * Operations explicitly permitted for Stage E3-D2 operational read-only retrieval.
 *
 * Security boundary:
 * - Only read-only data retrieval operations are enabled.
 * - `POST` is permitted EXCLUSIVELY for `es_search_job_create_readonly` with a
 *   server-authored, strictly validated form body (`validateSplunkEsReadOnlySearchFormBody`).
 * - `DELETE` is permitted EXCLUSIVELY for `es_search_job_cancel_readonly` to cancel
 *   incomplete temporary read-only search jobs created by SoVaEye.
 * - ALL write/mutation operations (`es_legacy_notable_update`, `es_mc_finding_create`,
 *   `es_mc_finding_update`, `es_mc_investigation_update`, `es_correlation_search_upsert`,
 *   `es_correlation_search_delete`) remain strictly blocked.
 */
export const STAGE_E3D2_ALLOWED_OPERATIONAL_READ_OPERATIONS: ReadonlySet<SplunkEsApiOperationId> =
  new Set<SplunkEsApiOperationId>([
    'es_search_job_create_readonly',
    'es_search_job_status',
    'es_search_job_results',
    'es_search_job_cancel_readonly',
    'es_review_statuses_read',
    'es_mc_findings_list',
    'es_mc_finding_get',
    'es_mc_investigations_list',
    'es_mc_investigation_get',
    'es_mc_investigation_notes_list',
  ]);

/**
 * Operations explicitly permitted for Stage E3-D3 controlled triage mutations.
 *
 * Security boundary:
 * - Strictly limited to ES 7.x single-notable update (`es_legacy_notable_update`)
 *   and ES 8.x single-finding update (`es_mc_finding_update_post`).
 * - Mission Control Investigations (`es_mc_investigation_update`), Finding creation
 *   (`es_mc_finding_create`), Correlation Search deployment (`es_correlation_search_upsert` /
 *   `es_correlation_search_delete`), and all other operations remain strictly blocked.
 */
export const STAGE_E3D3_ALLOWED_MUTATION_OPERATIONS: ReadonlySet<SplunkEsApiOperationId> =
  new Set<SplunkEsApiOperationId>([
    'es_legacy_notable_update',
    'es_mc_finding_update_post',
  ]);

/**
 * Operations explicitly permitted for Stage E3-D5C controlled ES 8.x Investigation triage
 * updates ONLY when the live-verification / deferred-write gate is explicitly unlocked.
 *
 * Completely isolated from Stage E3-D3 (`STAGE_E3D3_ALLOWED_MUTATION_OPERATIONS`),
 * Stage E3-D2 operational reads, and Stage E3-C discovery.
 */
export const STAGE_E3D5C_ALLOWED_INVESTIGATION_MUTATION_OPERATIONS: ReadonlySet<SplunkEsApiOperationId> =
  new Set<SplunkEsApiOperationId>(['es_mc_investigation_update_post']);

const READ_ONLY_METHODS: ReadonlySet<SafeHttpMethod> = new Set(['GET', 'HEAD']);

const DEFAULT_TIMEOUT_MS = 8_000;
const MAX_TIMEOUT_MS = 15_000;
const MIN_TIMEOUT_MS = 500;
const DEFAULT_MAX_RESPONSE_BYTES = 200_000;
const HARD_MAX_RESPONSE_BYTES = 256_000;
const HARD_MAX_REQUEST_BODY_BYTES = 65_536;
const DEFAULT_MAX_CONCURRENT_PER_INTEGRATION = 2;

export interface SplunkEsRestClientOptions {
  readonly credentialResolver: SplunkEsCredentialResolver;
  readonly envProvider?: () => Record<string, string | undefined>;
  readonly networkPolicy?: SplunkEsTrustedNetworkPolicy;
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
  readonly defaultTimeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly maxConcurrentPerIntegration?: number;
}

export interface SplunkEsRestRequestParams {
  readonly integrationId: string;
  readonly operationId: SplunkEsApiOperationId;
  readonly apiPath: string;
  readonly method?: SafeHttpMethod;
  readonly queryParams?: Record<string, string | number | undefined>;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly signal?: AbortSignal;
  /** Optional explicit body (rejected in Stage E3-C read-only mode; capped at 64 KB generally). */
  readonly body?: string;
}

export interface SplunkEsOperationalReadRequestParams {
  readonly integrationId: string;
  readonly operationId: SplunkEsApiOperationId;
  readonly apiPath: string;
  readonly method?: SafeHttpMethod;
  readonly queryParams?: Record<string, string | number | undefined>;
  /** Strictly form-encoded server-authored search payload (ONLY allowed on `es_search_job_create_readonly`). */
  readonly formBody?: string;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly signal?: AbortSignal;
}

export interface SplunkEsControlledMutationRequestParams {
  readonly integrationId: string;
  readonly operationId: SplunkEsApiOperationId;
  readonly apiPath: string;
  readonly method: 'POST';
  readonly queryParams?: Record<string, string | number | undefined>;
  readonly body: string;
  readonly contentType: 'application/x-www-form-urlencoded' | 'application/json';
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly signal?: AbortSignal;
}

export interface SplunkEsInvestigationMutationRequestParams {
  readonly integrationId: string;
  readonly operationId: SplunkEsApiOperationId;
  readonly apiPath: string;
  readonly method: 'POST';
  readonly body: string;
  readonly contentType: 'application/json';
  /**
   * Fail-closed live-verification gate: MUST be explicitly true (only granted by an
   * authorized harness or post-live-verification service configuration). Defaults to false/blocked.
   */
  readonly liveVerifiedWriteGateOpen: boolean;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly signal?: AbortSignal;
}

export interface SplunkEsRestResponse<TJson = Record<string, unknown>> {
  readonly ok: boolean;
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly json: TJson | null;
  readonly jsonParseError: boolean;
  readonly latencyMs: number;
  readonly operationId: SplunkEsApiOperationId;
  readonly canonicalPath: string;
  readonly resolvedIp: string;
  readonly customCaUsed: boolean;
  readonly errorCategory: SplunkEsHttpErrorCategory | null;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
}

const TLS_DETAIL_PATTERN =
  /TLS|CERT|SELF_SIGNED|UNABLE_TO_VERIFY|ALTNAME|HANDSHAKE|SSL/i;

function classifySafeNetworkError(
  err: SafeNetworkError,
  secrets: readonly string[]
): {
  readonly category: SplunkEsHttpErrorCategory;
  readonly code: string;
  readonly statusCode: number;
  readonly message: string;
} {
  const safeMsg = scrubSplunkSecrets(err.publicMessage || err.message, secrets);
  const rawInternal = `${err.code} ${err.message} ${err.publicMessage}`;

  if (
    err.code === 'TLS_CA_NOT_AUTHORIZED' ||
    err.code === 'INVALID_TLS_CA_CONFIG' ||
    TLS_DETAIL_PATTERN.test(rawInternal)
  ) {
    return {
      category: 'tls_failed',
      code: 'SPLUNK_ES_TLS_FAILED',
      statusCode: 502,
      message:
        err.code === 'INVALID_TLS_CA_CONFIG' || err.code === 'TLS_CA_NOT_AUTHORIZED'
          ? 'Server-managed Splunk ES internal CA bundle is invalid or unauthorized.'
          : 'TLS certificate verification failed for the Splunk ES endpoint.',
    };
  }

  if (err.code === 'DNS_RESOLUTION_FAILED') {
    return {
      category: 'dns_failed',
      code: 'SPLUNK_ES_DNS_FAILED',
      statusCode: 502,
      message: 'DNS resolution failed or returned disallowed addresses for the Splunk ES host.',
    };
  }

  if (err.code === 'REQUEST_TIMEOUT' || err.code === 'ABORTED') {
    return {
      category: 'timeout',
      code: 'SPLUNK_ES_TIMEOUT',
      statusCode: 504,
      message: 'Splunk ES REST request timed out before completing.',
    };
  }

  if (err.code === 'RESPONSE_TOO_LARGE') {
    return {
      category: 'response_invalid',
      code: 'SPLUNK_ES_RESPONSE_TOO_LARGE',
      statusCode: 502,
      message: 'Splunk ES REST response exceeded the maximum safe response size limit.',
    };
  }

  if (
    err.code === 'PROHIBITED_HOSTNAME' ||
    err.code === 'PROHIBITED_DESTINATION' ||
    err.code === 'INVALID_PRIVATE_NETWORK_POLICY' ||
    err.code === 'UNSUPPORTED_PRIVATE_IPV6_POLICY' ||
    err.code === 'UNSUPPORTED_PROTOCOL' ||
    err.code === 'METHOD_NOT_AUTHORIZED' ||
    err.code === 'REDIRECT_LIMIT_EXCEEDED' ||
    err.code === 'REDIRECT_LOOP' ||
    err.code === 'REDIRECT_PROTOCOL_DOWNGRADE' ||
    err.code === 'UNAUTHORIZED_REDIRECT_SCOPE' ||
    err.code === 'INVALID_REDIRECT_LOCATION' ||
    err.code === 'PINNED_IP_MISMATCH' ||
    err.code === 'INVALID_URL'
  ) {
    return {
      category: 'endpoint_blocked',
      code: `SPLUNK_ES_${err.code}`,
      statusCode: 403,
      message: safeMsg || 'Splunk ES endpoint was blocked by outbound security policy.',
    };
  }

  return {
    category: 'remote_unavailable',
    code: 'SPLUNK_ES_UNAVAILABLE',
    statusCode: 502,
    message: 'Unable to reach the Splunk ES management endpoint.',
  };
}

function classifyHttpStatus(status: number): {
  readonly ok: boolean;
  readonly category: SplunkEsHttpErrorCategory | null;
  readonly code: string | null;
  readonly message: string | null;
} {
  if (status === 200 || status === 201 || status === 204) {
    return { ok: true, category: null, code: null, message: null };
  }
  if (status >= 300 && status < 400) {
    return {
      ok: false,
      category: 'endpoint_blocked',
      code: 'SPLUNK_ES_REDIRECT_BLOCKED',
      message: `Splunk ES endpoint responded with HTTP ${status} redirect; redirects are prohibited.`,
    };
  }
  if (status === 400) {
    return {
      ok: false,
      category: 'invalid_request',
      code: 'SPLUNK_ES_HTTP_400',
      message: 'Splunk ES rejected the REST request as invalid (HTTP 400).',
    };
  }
  if (status === 401) {
    return {
      ok: false,
      category: 'authentication_failed',
      code: 'SPLUNK_ES_AUTH_FAILED',
      message: 'Splunk ES rejected the configured authentication token (HTTP 401).',
    };
  }
  if (status === 403) {
    return {
      ok: false,
      category: 'permission_denied',
      code: 'SPLUNK_ES_PERMISSION_DENIED',
      message: 'Authenticated Splunk account lacks required permissions for this REST endpoint (HTTP 403).',
    };
  }
  if (status === 404) {
    return {
      ok: false,
      category: 'not_found',
      code: 'SPLUNK_ES_ENDPOINT_NOT_FOUND',
      message: 'Requested Splunk ES REST endpoint or app was not found (HTTP 404).',
    };
  }
  if (status === 405) {
    return {
      ok: false,
      category: 'method_not_allowed',
      code: 'SPLUNK_ES_METHOD_NOT_ALLOWED',
      message: 'HTTP method is not supported by the target Splunk ES endpoint (HTTP 405).',
    };
  }
  if (status === 429) {
    return {
      ok: false,
      category: 'rate_limited',
      code: 'SPLUNK_ES_RATE_LIMITED',
      message: 'Splunk ES management API rate-limited the request (HTTP 429).',
    };
  }
  if (status === 500 || status === 502 || status === 503 || status === 504) {
    return {
      ok: false,
      category: 'remote_unavailable',
      code: `SPLUNK_ES_HTTP_${status}`,
      message: `Splunk ES service returned a temporary availability failure (HTTP ${status}).`,
    };
  }
  return {
    ok: false,
    category: 'remote_unavailable',
    code: `SPLUNK_ES_HTTP_${status}`,
    message: `Splunk ES returned unexpected HTTP status ${status}.`,
  };
}

/**
 * Stage E3-C Secure Splunk Enterprise Security REST Client.
 *
 * Security invariants:
 * - Strictly routes every outbound request through E3-B `validateSplunkEsRequestPolicy`
 *   + `buildSafeHttpOptionsForSplunkEsRequest` + Stage 7C `safeHttpRequest`.
 * - Enforces Stage E3-C read-only operation and method allowlists (`GET` / `HEAD` only).
 * - Enforces HTTPS, DNS pinning, strict TLS verification (`rejectUnauthorized: true`),
 *   zero redirects, server-managed internal CA trust handles only, bounded timeouts,
 *   bounded request/response sizes, and per-integration concurrency caps.
 * - Never logs, persists, or returns plaintext credentials, Authorization headers, or
 *   raw untrusted error bodies.
 */
export class SplunkEsRestClient {
  private readonly credentialResolver: SplunkEsCredentialResolver;
  private readonly envProvider: () => Record<string, string | undefined>;
  private readonly fixedNetworkPolicy?: SplunkEsTrustedNetworkPolicy;
  private readonly dnsResolver?: DnsResolverAdapter;
  private readonly transport?: PinnedTransportAdapter;
  private readonly defaultTimeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly maxConcurrentPerIntegration: number;
  private readonly activeRequestsByIntegration = new Map<string, number>();

  constructor(options: SplunkEsRestClientOptions) {
    this.credentialResolver = options.credentialResolver;
    this.envProvider = options.envProvider ?? (() => process.env);
    this.fixedNetworkPolicy = options.networkPolicy;
    this.dnsResolver = options.dnsResolver;
    this.transport = options.transport;
    this.defaultTimeoutMs = Math.max(
      MIN_TIMEOUT_MS,
      Math.min(MAX_TIMEOUT_MS, options.defaultTimeoutMs ?? DEFAULT_TIMEOUT_MS)
    );
    this.maxResponseBytes = Math.max(
      4_096,
      Math.min(
        HARD_MAX_RESPONSE_BYTES,
        options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES
      )
    );
    this.maxConcurrentPerIntegration = Math.max(
      1,
      Math.min(
        10,
        options.maxConcurrentPerIntegration ??
          DEFAULT_MAX_CONCURRENT_PER_INTEGRATION
      )
    );
  }

  getActiveConcurrency(integrationId: string): number {
    return this.activeRequestsByIntegration.get(integrationId) ?? 0;
  }

  resolveNetworkPolicy(): SplunkEsTrustedNetworkPolicy {
    return (
      this.fixedNetworkPolicy ??
      loadSplunkEsTrustedNetworkPolicy(this.envProvider())
    );
  }

  /**
   * Executes a single policy-validated, read-only Splunk ES REST request.
   * Returns a classified `SplunkEsRestResponse` for HTTP responses (2xx/4xx/5xx) and
   * throws `SplunkEsError` for local policy violations, concurrency caps, credential
   * decryption errors, or transport-level network/TLS/DNS/timeout failures.
   */
  async executeReadOnlyRequest<TJson = Record<string, unknown>>(
    params: SplunkEsRestRequestParams
  ): Promise<SplunkEsRestResponse<TJson>> {
    const method: SafeHttpMethod = params.method ?? 'GET';

    // 1. Enforce Stage E3-C read-only boundary unconditionally
    if (!STAGE_E3C_ALLOWED_READ_ONLY_OPERATIONS.has(params.operationId)) {
      throw new SplunkEsError(
        'SPLUNK_ES_OPERATION_DEFERRED_IN_E3C',
        403,
        `Splunk ES operation "${params.operationId}" is not enabled in Stage E3-C read-only discovery mode.`,
        { category: 'endpoint_blocked' }
      );
    }
    if (!READ_ONLY_METHODS.has(method)) {
      throw new SplunkEsError(
        'SPLUNK_ES_METHOD_NOT_PERMITTED_IN_E3C',
        403,
        `HTTP method "${method}" is prohibited in Stage E3-C read-only discovery mode.`,
        { category: 'endpoint_blocked' }
      );
    }
    if (params.body !== undefined) {
      const bodyBytes = Buffer.byteLength(params.body, 'utf8');
      if (bodyBytes > HARD_MAX_REQUEST_BODY_BYTES || bodyBytes > 0) {
        throw new SplunkEsError(
          'SPLUNK_ES_REQUEST_BODY_PROHIBITED',
          400,
          'Read-only Splunk ES discovery requests cannot transmit request bodies.',
          { category: 'invalid_request' }
        );
      }
    }

    // 2. Resolve non-secret integration config first (never decrypt before policy passes)
    return this.executeValidatedRequest<TJson>({
      integrationId: params.integrationId,
      operationId: params.operationId,
      apiPath: params.apiPath,
      method,
      queryParams: params.queryParams,
      timeoutMs: params.timeoutMs,
      maxResponseBytes: params.maxResponseBytes,
      signal: params.signal,
      requireEnabled: false,
      userAgent: 'SoVaEye-SplunkES-Discovery/1.0',
    });
  }

  /**
   * Executes a single Stage E3-D2 operational read-only Splunk ES REST request.
   *
   * Security invariants:
   * - Enforces `STAGE_E3D2_ALLOWED_OPERATIONAL_READ_OPERATIONS` allowlist (all writes/mutations blocked).
   * - Requires the target Splunk ES integration to be enabled (`409 SPLUNK_ES_INTEGRATION_DISABLED`).
   * - Permits `POST` + form body ONLY for `es_search_job_create_readonly` and strictly validates
   *   the payload via `validateSplunkEsReadOnlySearchFormBody()`.
   * - Permits `DELETE` ONLY for `es_search_job_cancel_readonly` (zero body) for temporary job cleanup.
   * - Unconditionally blocks `PUT` and `PATCH`.
   * - Routes exclusively through Stage E3-B policy validation + Stage 7C `safeHttpRequest`.
   */
  async executeOperationalReadRequest<TJson = Record<string, unknown>>(
    params: SplunkEsOperationalReadRequestParams
  ): Promise<SplunkEsRestResponse<TJson>> {
    const method: SafeHttpMethod = params.method ?? 'GET';

    if (!STAGE_E3D2_ALLOWED_OPERATIONAL_READ_OPERATIONS.has(params.operationId)) {
      throw new SplunkEsError(
        'SPLUNK_ES_OPERATION_NOT_PERMITTED_IN_E3D2',
        403,
        `Splunk ES operation "${params.operationId}" is not permitted in Stage E3-D2 read-only retrieval mode.`,
        { category: 'endpoint_blocked' }
      );
    }

    let validatedFormBody: string | undefined;
    let contentType: string | undefined;

    if (params.operationId === 'es_search_job_create_readonly') {
      if (method !== 'POST') {
        throw new SplunkEsError(
          'SPLUNK_ES_METHOD_NOT_PERMITTED_IN_E3D2',
          403,
          `Operation "es_search_job_create_readonly" requires HTTP POST, received "${method}".`,
          { category: 'endpoint_blocked' }
        );
      }
      if (typeof params.formBody !== 'string' || params.formBody.trim().length === 0) {
        throw new SplunkEsError(
          'SPLUNK_ES_SEARCH_BODY_INVALID',
          400,
          'Read-only search job creation requires a server-authored form body.',
          { category: 'invalid_request' }
        );
      }
      try {
        validateSplunkEsReadOnlySearchFormBody(params.formBody);
      } catch (err) {
        if (err instanceof SplunkIntegrationError) {
          throw new SplunkEsError(err.code, err.statusCode, err.message, {
            category: 'endpoint_blocked',
          });
        }
        throw err;
      }
      validatedFormBody = params.formBody;
      contentType = 'application/x-www-form-urlencoded';
    } else if (params.operationId === 'es_search_job_cancel_readonly') {
      if (method !== 'DELETE') {
        throw new SplunkEsError(
          'SPLUNK_ES_METHOD_NOT_PERMITTED_IN_E3D2',
          403,
          `Operation "es_search_job_cancel_readonly" requires HTTP DELETE, received "${method}".`,
          { category: 'endpoint_blocked' }
        );
      }
      if (params.formBody !== undefined && params.formBody.length > 0) {
        throw new SplunkEsError(
          'SPLUNK_ES_REQUEST_BODY_PROHIBITED',
          400,
          'Search job cleanup requests cannot transmit request bodies.',
          { category: 'invalid_request' }
        );
      }
    } else {
      if (params.operationId === 'es_mc_investigation_notes_list' && method !== 'GET') {
        throw new SplunkEsError(
          'SPLUNK_ES_METHOD_NOT_PERMITTED_IN_E3D2',
          403,
          `Operation "es_mc_investigation_notes_list" requires HTTP GET strictly, received "${method}".`,
          { category: 'endpoint_blocked' }
        );
      }
      if (!READ_ONLY_METHODS.has(method)) {
        throw new SplunkEsError(
          'SPLUNK_ES_METHOD_NOT_PERMITTED_IN_E3D2',
          403,
          `HTTP method "${method}" is prohibited for read-only Splunk ES operation "${params.operationId}".`,
          { category: 'endpoint_blocked' }
        );
      }
      if (params.formBody !== undefined && params.formBody.length > 0) {
        throw new SplunkEsError(
          'SPLUNK_ES_REQUEST_BODY_PROHIBITED',
          400,
          'Read-only Splunk ES retrieval requests cannot transmit request bodies.',
          { category: 'invalid_request' }
        );
      }
    }

    return this.executeValidatedRequest<TJson>({
      integrationId: params.integrationId,
      operationId: params.operationId,
      apiPath: params.apiPath,
      method,
      queryParams: params.queryParams,
      body: validatedFormBody,
      contentType,
      timeoutMs: params.timeoutMs,
      maxResponseBytes: params.maxResponseBytes,
      signal: params.signal,
      requireEnabled: true,
      userAgent: 'SoVaEye-SplunkES-ReadOnly/1.0',
    });
  }

  /**
   * Executes a single Stage E3-D3 explicitly authorized, strictly validated Splunk ES
   * triage mutation request.
   *
   * Security invariants:
   * - Completely separated from `executeReadOnlyRequest()` and `executeOperationalReadRequest()`.
   * - Enforces `STAGE_E3D3_ALLOWED_MUTATION_OPERATIONS` (`es_legacy_notable_update` and
   *   `es_mc_finding_update_post` ONLY — investigations, finding create, correlation search deploy blocked).
   * - Requires HTTP `POST`, strict content-type match, and defense-in-depth payload validation.
   * - Requires the target Splunk ES integration to be enabled (`409 SPLUNK_ES_INTEGRATION_DISABLED`).
   * - Routes 100% through Stage E3-B policy validation + Stage 7C `safeHttpRequest`
   *   (strict TLS, custom CA fail-closed, DNS pinning, redirect blocking, size caps, concurrency caps).
   * - NEVER retries automatically; classifies post-dispatch timeout/transport ambiguity with
   *   `dispatchedUncertain: true` so the caller performs read-back reconciliation only.
   */
  async executeControlledMutationRequest<TJson = Record<string, unknown>>(
    params: SplunkEsControlledMutationRequestParams
  ): Promise<SplunkEsRestResponse<TJson>> {
    if (!STAGE_E3D3_ALLOWED_MUTATION_OPERATIONS.has(params.operationId)) {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_OPERATION_NOT_PERMITTED',
        403,
        `Splunk ES operation "${params.operationId}" is not authorized for Stage E3-D3 controlled mutations.`,
        { category: 'endpoint_blocked' }
      );
    }

    if (params.method !== 'POST') {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_METHOD_NOT_PERMITTED',
        403,
        `Stage E3-D3 controlled mutation "${params.operationId}" requires HTTP POST.`,
        { category: 'endpoint_blocked' }
      );
    }

    if (typeof params.body !== 'string' || params.body.trim().length === 0) {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_BODY_INVALID',
        400,
        'Controlled Splunk ES mutation requires a validated non-empty request body.',
        { category: 'invalid_request' }
      );
    }

    try {
      if (params.operationId === 'es_legacy_notable_update') {
        if (params.contentType !== 'application/x-www-form-urlencoded') {
          throw new SplunkEsError(
            'SPLUNK_ES_MUTATION_CONTENT_TYPE_INVALID',
            400,
            'ES 7.x notable update requires application/x-www-form-urlencoded content-type.',
            { category: 'invalid_request' }
          );
        }
        validateSplunkEs7NotableUpdateFormBody(params.body);
      } else if (params.operationId === 'es_mc_finding_update_post') {
        if (params.contentType !== 'application/json') {
          throw new SplunkEsError(
            'SPLUNK_ES_MUTATION_CONTENT_TYPE_INVALID',
            400,
            'ES 8.x Mission Control finding update requires application/json content-type.',
            { category: 'invalid_request' }
          );
        }
        validateSplunkEs8FindingUpdateJsonBody(params.body);
      }
    } catch (err) {
      if (err instanceof SplunkEsError) {
        throw err;
      }
      if (err instanceof SplunkIntegrationError) {
        throw new SplunkEsError(err.code, err.statusCode, err.message, {
          category: err.statusCode === 403 ? 'endpoint_blocked' : 'invalid_request',
        });
      }
      throw err;
    }

    return this.executeValidatedRequest<TJson>({
      integrationId: params.integrationId,
      operationId: params.operationId,
      apiPath: params.apiPath,
      method: 'POST',
      queryParams: params.queryParams,
      body: params.body,
      contentType: params.contentType,
      timeoutMs: params.timeoutMs,
      maxResponseBytes: params.maxResponseBytes,
      signal: params.signal,
      requireEnabled: true,
      userAgent: 'SoVaEye-SplunkES-Mutation/1.0',
      isMutation: true,
    });
  }

  /**
   * Executes a single Stage E3-D5C controlled ES 8.x Mission Control Investigation triage
   * update via `POST /servicesNS/nobody/missioncontrol/public/v2/investigations/{id}`.
   *
   * Security invariants:
   * - Completely isolated from Stage E3-D3 `executeControlledMutationRequest()`.
   * - Fails closed (`422 SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED`) unless `liveVerifiedWriteGateOpen === true`.
   * - Enforces `es_mc_investigation_update_post`, HTTP `POST`, `application/json`, and
   *   `validateSplunkEs8InvestigationUpdateJsonBody()` strictly.
   * - Inherits Stage 7C strict TLS, custom CA verification, DNS pinning, disabled redirects,
   *   bounded timeout/response size, concurrency cap, and zero automatic retries.
   */
  async executeInvestigationMutationRequest<TJson = Record<string, unknown>>(
    params: SplunkEsInvestigationMutationRequestParams
  ): Promise<SplunkEsRestResponse<TJson>> {
    if (params.liveVerifiedWriteGateOpen !== true) {
      throw new SplunkEsError(
        'SPLUNK_ES_INVESTIGATION_WRITE_DEFERRED',
        422,
        'Splunk ES 8.x Mission Control investigation mutation capability is deferred and disabled pending live Splunk ES 8.x tenant verification.',
        { category: 'endpoint_blocked' }
      );
    }

    if (
      !STAGE_E3D5C_ALLOWED_INVESTIGATION_MUTATION_OPERATIONS.has(params.operationId)
    ) {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_OPERATION_NOT_PERMITTED',
        403,
        `Splunk ES operation "${params.operationId}" is not authorized for Stage E3-D5C investigation triage mutations.`,
        { category: 'endpoint_blocked' }
      );
    }

    if (params.method !== 'POST') {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_METHOD_NOT_PERMITTED',
        403,
        'Stage E3-D5C ES 8.x investigation triage mutation requires HTTP POST strictly.',
        { category: 'endpoint_blocked' }
      );
    }

    if (params.contentType !== 'application/json') {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_CONTENT_TYPE_INVALID',
        400,
        'Stage E3-D5C ES 8.x investigation triage mutation requires application/json content-type.',
        { category: 'invalid_request' }
      );
    }

    if (typeof params.body !== 'string' || params.body.trim().length === 0) {
      throw new SplunkEsError(
        'SPLUNK_ES_MUTATION_BODY_INVALID',
        400,
        'Controlled ES 8.x investigation mutation requires a validated non-empty JSON body.',
        { category: 'invalid_request' }
      );
    }

    try {
      validateSplunkEs8InvestigationUpdateJsonBody(params.body);
    } catch (err) {
      if (err instanceof SplunkEsError) throw err;
      if (err instanceof SplunkIntegrationError) {
        throw new SplunkEsError(err.code, err.statusCode, err.message, {
          category: err.statusCode === 403 ? 'endpoint_blocked' : 'invalid_request',
        });
      }
      throw err;
    }

    return this.executeValidatedRequest<TJson>({
      integrationId: params.integrationId,
      operationId: params.operationId,
      apiPath: params.apiPath,
      method: 'POST',
      body: params.body,
      contentType: 'application/json',
      timeoutMs: params.timeoutMs,
      maxResponseBytes: params.maxResponseBytes,
      signal: params.signal,
      requireEnabled: true,
      userAgent: 'SoVaEye-SplunkES-InvestigationMutation/1.0',
      isMutation: true,
    });
  }

  private async executeValidatedRequest<TJson = Record<string, unknown>>(params: {
    readonly integrationId: string;
    readonly operationId: SplunkEsApiOperationId;
    readonly apiPath: string;
    readonly method: SafeHttpMethod;
    readonly queryParams?: Record<string, string | number | undefined>;
    readonly body?: string;
    readonly contentType?: string;
    readonly timeoutMs?: number;
    readonly maxResponseBytes?: number;
    readonly signal?: AbortSignal;
    readonly requireEnabled: boolean;
    readonly userAgent: string;
    readonly isMutation?: boolean;
  }): Promise<SplunkEsRestResponse<TJson>> {
    const method = params.method;
    const config: ResolvedSplunkEsTransportConfig | null =
      this.credentialResolver.resolveTransportConfig(params.integrationId);
    if (!config) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_NOT_FOUND',
        404,
        `Splunk ES integration "${params.integrationId}" was not found.`,
        { category: 'not_found' }
      );
    }

    if (params.requireEnabled && !config.enabled) {
      throw new SplunkEsError(
        'SPLUNK_ES_INTEGRATION_DISABLED',
        409,
        `Splunk ES integration "${config.id}" is disabled; operational ${params.isMutation ? 'mutation' : 'read'} requests are blocked.`,
        { category: 'endpoint_blocked' }
      );
    }

    // 3. Enforce per-integration concurrency cap
    const currentInFlight = this.activeRequestsByIntegration.get(config.id) ?? 0;
    if (currentInFlight >= this.maxConcurrentPerIntegration) {
      throw new SplunkEsError(
        'SPLUNK_ES_CONCURRENCY_LIMITED',
        429,
        `Too many concurrent Splunk ES REST requests are in flight for integration "${config.id}".`,
        { category: 'concurrency_limited' }
      );
    }

    this.activeRequestsByIntegration.set(config.id, currentInFlight + 1);
    const startMs = Date.now();
    let decryptedToken = '';
    let dispatchedToSafeHttp = false;

    try {
      // 4. Load server-managed ES network policy and validate CA availability if required
      let networkPolicy: SplunkEsTrustedNetworkPolicy;
      try {
        networkPolicy = this.resolveNetworkPolicy();
      } catch (err) {
        if (err instanceof SplunkIntegrationError) {
          const isCa =
            err.code === 'SPLUNK_ES_INVALID_CA_CONFIG' ||
            /CA|certificate|PEM/i.test(err.message);
          throw new SplunkEsError(err.code, err.statusCode, err.message, {
            category: isCa ? 'tls_failed' : 'endpoint_blocked',
          });
        }
        throw err;
      }

      if (config.customCaEnabled && !networkPolicy.tlsCaTrust) {
        throw new SplunkEsError(
          'SPLUNK_ES_CA_NOT_CONFIGURED',
          503,
          'Integration requires server-managed custom CA trust, but SOVAEYE_SPLUNK_ES_CA_CERT_PATH is not configured on the server.',
          { category: 'tls_failed' }
        );
      }

      // 5. Validate full request policy (base URL, host/port allowlist, path allowlist, query allowlist, method auth)
      let validated;
      try {
        validated = validateSplunkEsRequestPolicy({
          baseUrl: config.endpointUrl,
          apiPath: params.apiPath,
          method,
          operationId: params.operationId,
          queryParams: params.queryParams,
          policy: networkPolicy,
        });
      } catch (err) {
        if (err instanceof SplunkIntegrationError) {
          throw new SplunkEsError(err.code, err.statusCode, err.message, {
            category: 'endpoint_blocked',
          });
        }
        throw err;
      }

      // 6. Decrypt credential ONLY after all endpoint, path, and policy checks succeed
      const credential = this.credentialResolver.decryptCredential(config.id);
      if (!credential || !credential.token) {
        throw new SplunkEsError(
          'SPLUNK_ES_CREDENTIAL_UNAVAILABLE',
          500,
          'Stored Splunk ES credentials could not be resolved.',
          { category: 'authentication_failed' }
        );
      }
      decryptedToken = credential.token;

      // Only pass server-managed CA handle when customCaEnabled is true AND handle is configured
      const effectivePolicy: SplunkEsTrustedNetworkPolicy =
        config.customCaEnabled
          ? networkPolicy
          : { ...networkPolicy, tlsCaTrust: null };

      const timeoutMs = Math.max(
        MIN_TIMEOUT_MS,
        Math.min(MAX_TIMEOUT_MS, params.timeoutMs ?? this.defaultTimeoutMs)
      );
      const maxResponseBytes = Math.max(
        4_096,
        Math.min(
          HARD_MAX_RESPONSE_BYTES,
          params.maxResponseBytes ?? this.maxResponseBytes
        )
      );

      const safeOptions = buildSafeHttpOptionsForSplunkEsRequest(
        validated,
        effectivePolicy,
        {
          headers: {
            Accept: 'application/json',
            Authorization: buildSplunkEsAuthorizationHeader(
              credential.authenticationType,
              credential.token
            ),
            ...(params.contentType ? { 'Content-Type': params.contentType } : {}),
            'User-Agent': params.userAgent,
          },
          ...(params.body !== undefined ? { body: params.body } : {}),
          timeoutMs,
          maxResponseBytes,
          signal: params.signal,
          dnsResolver: this.dnsResolver,
        }
      );

      // 7. Execute strictly through Stage 7C Safe HTTP Client
      dispatchedToSafeHttp = true;
      const response = await safeHttpRequest(validated.fullCanonicalUrl, {
        ...safeOptions,
        transport: this.transport,
      });

      const latencyMs = Math.max(0, Date.now() - startMs);
      const statusClassification = classifyHttpStatus(response.statusCode);

      let parsedJson: TJson | null = null;
      let jsonParseError = false;
      // Never parse or forward raw error response bodies on non-2xx responses (prevents secret echo/data leakage).
      if (statusClassification.ok && method !== 'HEAD' && response.body.trim().length > 0) {
        try {
          const parsed: unknown = JSON.parse(response.body);
          if (parsed && typeof parsed === 'object') {
            parsedJson = parsed as TJson;
          } else {
            jsonParseError = true;
          }
        } catch {
          jsonParseError = true;
        }
      }

      // Extract only safe, non-sensitive diagnostic response headers
      const safeHeaders: Record<string, string> = {};
      for (const safeKey of ['content-type', 'server', 'x-splunk-request-id', 'retry-after']) {
        const val = response.headers[safeKey];
        if (typeof val === 'string' && val.trim()) {
          safeHeaders[safeKey] = scrubSplunkSecrets(val.trim(), [decryptedToken]).slice(0, 160);
        }
      }

      return {
        ok: statusClassification.ok,
        status: response.statusCode,
        headers: Object.freeze(safeHeaders),
        json: parsedJson,
        jsonParseError,
        latencyMs,
        operationId: params.operationId,
        canonicalPath: validated.normalizedPath,
        resolvedIp: response.connectedAddress || response.pinnedAddress.address,
        customCaUsed: Boolean(effectivePolicy.tlsCaTrust),
        errorCategory: statusClassification.category,
        errorCode: statusClassification.code,
        errorMessage: statusClassification.message,
      };
    } catch (err) {
      if (err instanceof SplunkEsError) {
        throw err;
      }
      if (err instanceof SafeNetworkError) {
        const classified = classifySafeNetworkError(
          err,
          decryptedToken ? [decryptedToken] : []
        );
        // For mutations, a timeout or post-dispatch socket/response-size failure after safeHttpRequest
        // began leaves remote state uncertain (Splunk may have committed the write). Policy, DNS,
        // and TLS handshake failures happen strictly before transmission and are definitively not dispatched.
        const isPreDispatchFailure =
          classified.category === 'endpoint_blocked' ||
          classified.category === 'dns_failed' ||
          classified.category === 'tls_failed';
        const dispatchedUncertain =
          Boolean(params.isMutation) &&
          dispatchedToSafeHttp &&
          !isPreDispatchFailure &&
          (classified.category === 'timeout' ||
            classified.category === 'response_invalid' ||
            classified.category === 'remote_unavailable');
        throw new SplunkEsError(
          classified.code,
          classified.statusCode,
          classified.message,
          {
            category: classified.category,
            dispatchedUncertain,
          }
        );
      }
      if (err instanceof SplunkIntegrationError) {
        throw new SplunkEsError(
          err.code,
          err.statusCode,
          scrubSplunkSecrets(err.message, decryptedToken ? [decryptedToken] : []),
          { category: 'endpoint_blocked' }
        );
      }
      throw new SplunkEsError(
        'SPLUNK_ES_TRANSPORT_ERROR',
        502,
        'Unexpected transport failure while communicating with Splunk ES.',
        {
          category: 'remote_unavailable',
          dispatchedUncertain: Boolean(params.isMutation) && dispatchedToSafeHttp,
        }
      );
    } finally {
      const remaining = (this.activeRequestsByIntegration.get(config.id) ?? 1) - 1;
      if (remaining <= 0) {
        this.activeRequestsByIntegration.delete(config.id);
      } else {
        this.activeRequestsByIntegration.set(config.id, remaining);
      }
    }
  }
}
