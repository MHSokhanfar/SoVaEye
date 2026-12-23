import { SecretVaultError } from '../../ai/secretVault.ts';
import {
  SafeNetworkError,
  safeHttpRequest,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
  type ScopedPrivateNetworkPolicy,
} from '../../network/safeHttpClient.ts';
import { parseRetryAfterSeconds } from '../delivery/deliveryRetryPolicy.ts';
import type {
  DeliveryFailureCategory,
  DeliveryProvider,
  DeliveryProviderRequest,
  DeliveryProviderResult,
  NormalizedEventEnvelope,
} from '../delivery/types.ts';
import type {
  ResolvedSplunkIntegrationConfig,
  SplunkCredentialResolver,
} from './splunkCredentialResolver.ts';
import {
  resolveCimMappingProfile,
  type CimMappingProfileId,
} from './cim/index.ts';
import {
  SPLUNK_MAX_PAYLOAD_BYTES,
  normalizeSoVaEyeEventForSplunk,
} from './splunkEventNormalizer.ts';
import {
  buildSafeHttpPrivatePolicyForSplunkDestination,
  loadSplunkTrustedNetworkPolicy,
  parseSplunkLogicalDestination,
  scrubSplunkSecrets,
  validateSplunkHecEndpointUrl,
  validateSplunkHecToken,
  type SplunkTrustedNetworkPolicy,
  type ValidatedSplunkHecEndpoint,
} from './splunkSecurity.ts';
import {
  SPLUNK_HEC_PROVIDER_TYPE,
  SplunkIntegrationError,
  type SplunkConnectionTestStatus,
} from './types.ts';

/**
 * Maximum plausible Unix epoch seconds value (rejects accidental epoch-ms timestamps
 * such as 1_700_000_000_000 before sending to Splunk HEC).
 */
const MAX_PLAUSIBLE_UNIX_SECONDS = 9_999_999_999; // Year 2286

export const SPLUNK_HEC_DELIVERY_SEMANTICS_NOTE =
  'HTTP 200 with HEC JSON {"code":0} confirms the Splunk HEC endpoint accepted the event under useACK=0; it does not prove the event is indexed or searchable in Splunk. Delivery semantics are at-least-once via the Stage 8O-A persistent queue, so network failures after remote HEC acceptance can result in duplicate delivery on retry.';

export interface SplunkHecProviderOptions {
  readonly credentialResolver: SplunkCredentialResolver;
  /**
   * Optional trusted server-side environment source for loading Splunk network allowlists.
   * Defaults to `() => process.env`. Never derived from delivery payloads or user input.
   */
  readonly envProvider?: () => Record<string, string | undefined>;
  /**
   * Optional pre-loaded trusted server-side network policy (primarily for deterministic testing).
   * When omitted, policy is loaded from `envProvider()` on each delivery attempt.
   */
  readonly networkPolicy?: SplunkTrustedNetworkPolicy;
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
  /**
   * Optional opt-in CIM mapping profile (Stage 8O-C Phase E2-1B).
   * Defaults to `'canonical_only'` when omitted. Unknown values fail closed.
   */
  readonly cimMappingProfile?: CimMappingProfileId | string | null;
}

export interface SplunkHecParsedResponse {
  readonly validJsonObject: boolean;
  readonly code: number | null;
  readonly text: string | null;
}

export interface SplunkHecClassifiedResponse {
  readonly success: boolean;
  readonly failureCategory: DeliveryFailureCategory | null;
  readonly testStatus: SplunkConnectionTestStatus;
  readonly hecCode: number | null;
  readonly errorMessage: string | null;
}

function parseSplunkHecResponseBody(bodyText: string): SplunkHecParsedResponse {
  const trimmed = (bodyText ?? '').trim();
  if (!trimmed) {
    return { validJsonObject: false, code: null, text: null };
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (
      typeof parsed !== 'object' ||
      parsed === null ||
      Array.isArray(parsed)
    ) {
      return { validJsonObject: false, code: null, text: null };
    }
    const obj = parsed as Record<string, unknown>;
    const code =
      typeof obj.code === 'number' && Number.isInteger(obj.code)
        ? obj.code
        : null;
    const text =
      typeof obj.text === 'string' && obj.text.trim().length > 0
        ? obj.text.trim().slice(0, 120)
        : null;
    return { validJsonObject: true, code, text };
  } catch {
    return { validJsonObject: false, code: null, text: null };
  }
}

function classifySplunkHecCode(
  httpStatus: number,
  hecCode: number
): SplunkHecClassifiedResponse {
  switch (hecCode) {
    case 1:
      return {
        success: false,
        failureCategory: 'http_403',
        testStatus: 'token_disabled',
        hecCode,
        errorMessage: `Splunk HEC token is disabled (HTTP ${httpStatus}, HEC code 1).`,
      };
    case 2:
    case 3:
    case 4:
      return {
        success: false,
        failureCategory: 'http_401',
        testStatus: 'invalid_token',
        hecCode,
        errorMessage: `Splunk HEC rejected authentication token (HTTP ${httpStatus}, HEC code ${hecCode}).`,
      };
    case 5:
    case 6:
    case 7:
    case 10:
    case 11:
    case 12:
    case 13:
    case 14:
    case 15:
      return {
        success: false,
        failureCategory: 'http_400',
        testStatus: 'invalid_configuration',
        hecCode,
        errorMessage: `Splunk HEC rejected event request or configuration (HTTP ${httpStatus}, HEC code ${hecCode}).`,
      };
    case 8:
      return {
        success: false,
        failureCategory: 'http_5xx',
        testStatus: 'server_error',
        hecCode,
        errorMessage: `Splunk HEC reported internal server error (HTTP ${httpStatus}, HEC code 8).`,
      };
    case 9:
      return {
        success: false,
        failureCategory: 'http_5xx',
        testStatus: 'server_busy',
        hecCode,
        errorMessage: `Splunk HEC server is busy (HTTP ${httpStatus}, HEC code 9).`,
      };
    case 16:
      return {
        success: false,
        failureCategory: 'http_403',
        testStatus: 'invalid_configuration',
        hecCode,
        errorMessage: `Splunk HEC rejected authorization method (HTTP ${httpStatus}, HEC code 16).`,
      };
    default:
      return {
        success: false,
        failureCategory: 'http_400',
        testStatus: 'invalid_configuration',
        hecCode,
        errorMessage: `Splunk HEC returned non-zero status code ${hecCode} (HTTP ${httpStatus}).`,
      };
  }
}

/**
 * Validates HTTP status and Splunk HEC JSON response body independently.
 *
 * Acceptance rule (useACK=0):
 * - ONLY HTTP 200 with valid JSON containing integer `code === 0` is treated as
 *   HEC endpoint acceptance.
 * - Malformed JSON, missing `code`, unexpected HTTP status, or non-zero HEC code
 *   is never treated as a successful delivery.
 */
export function classifySplunkHecHttpResponse(
  status: number,
  bodyText: string
): SplunkHecClassifiedResponse {
  const parsed = parseSplunkHecResponseBody(bodyText);

  if (status === 200) {
    if (!parsed.validJsonObject || parsed.code === null) {
      return {
        success: false,
        failureCategory: 'http_400',
        testStatus: 'invalid_endpoint',
        hecCode: null,
        errorMessage:
          'Splunk HEC returned HTTP 200 with a malformed or non-HEC JSON response body.',
      };
    }
    if (parsed.code === 0) {
      return {
        success: true,
        failureCategory: null,
        testStatus: 'test_successful',
        hecCode: 0,
        errorMessage: null,
      };
    }
    return classifySplunkHecCode(status, parsed.code);
  }

  if (status >= 201 && status <= 299) {
    return {
      success: false,
      failureCategory: 'http_400',
      testStatus: 'invalid_endpoint',
      hecCode: parsed.code,
      errorMessage: `Splunk HEC returned unexpected HTTP ${status} instead of HTTP 200 with HEC code 0.`,
    };
  }

  if (status >= 300 && status <= 399) {
    return {
      success: false,
      failureCategory: 'redirect_rejected',
      testStatus: 'redirect_rejected',
      hecCode: parsed.code,
      errorMessage: `Splunk HEC endpoint returned HTTP ${status} redirect, which is rejected by outbound security policy.`,
    };
  }

  if (status === 401) {
    return {
      success: false,
      failureCategory: 'http_401',
      testStatus: 'invalid_token',
      hecCode: parsed.code,
      errorMessage:
        parsed.code !== null
          ? `Splunk HEC rejected authentication (HTTP 401, HEC code ${parsed.code}).`
          : 'Splunk HEC rejected authentication (HTTP 401 Unauthorized).',
    };
  }

  if (status === 403) {
    return {
      success: false,
      failureCategory: 'http_403',
      testStatus: parsed.code === 1 ? 'token_disabled' : 'invalid_token',
      hecCode: parsed.code,
      errorMessage:
        parsed.code === 1
          ? 'Splunk HEC token is disabled (HTTP 403, HEC code 1).'
          : parsed.code !== null
            ? `Splunk HEC denied authorization (HTTP 403, HEC code ${parsed.code}).`
            : 'Splunk HEC denied authorization (HTTP 403 Forbidden).',
    };
  }

  if (status === 400) {
    return {
      success: false,
      failureCategory: 'http_400',
      testStatus: 'invalid_configuration',
      hecCode: parsed.code,
      errorMessage:
        parsed.code !== null
          ? `Splunk HEC rejected the event payload (HTTP 400, HEC code ${parsed.code}).`
          : 'Splunk HEC rejected the event payload (HTTP 400 Bad Request).',
    };
  }

  if (status === 404) {
    return {
      success: false,
      failureCategory: 'http_4xx',
      testStatus: 'invalid_endpoint',
      hecCode: parsed.code,
      errorMessage:
        'Splunk HEC endpoint /services/collector/event was not found (HTTP 404).',
    };
  }

  if (status === 408) {
    return {
      success: false,
      failureCategory: 'http_408',
      testStatus: 'timeout',
      hecCode: parsed.code,
      errorMessage: 'Splunk HEC request timed out (HTTP 408 Request Timeout).',
    };
  }

  if (status === 413) {
    return {
      success: false,
      failureCategory: 'http_4xx',
      testStatus: 'payload_too_large',
      hecCode: parsed.code,
      errorMessage: 'Splunk HEC rejected oversized payload (HTTP 413 Payload Too Large).',
    };
  }

  if (status === 429) {
    return {
      success: false,
      failureCategory: 'http_429',
      testStatus: 'rate_limited',
      hecCode: parsed.code,
      errorMessage: 'Splunk HEC rate-limited event delivery (HTTP 429 Too Many Requests).',
    };
  }

  if (status >= 400 && status <= 499) {
    return {
      success: false,
      failureCategory: 'http_4xx',
      testStatus: 'invalid_configuration',
      hecCode: parsed.code,
      errorMessage:
        parsed.code !== null
          ? `Splunk HEC returned non-retryable client error (HTTP ${status}, HEC code ${parsed.code}).`
          : `Splunk HEC returned non-retryable client error (HTTP ${status}).`,
    };
  }

  if (status >= 500 && status <= 599) {
    return {
      success: false,
      failureCategory: 'http_5xx',
      testStatus:
        status === 503 || parsed.code === 9 ? 'server_busy' : 'server_error',
      hecCode: parsed.code,
      errorMessage:
        parsed.code !== null
          ? `Splunk HEC returned transient server error (HTTP ${status}, HEC code ${parsed.code}).`
          : `Splunk HEC returned transient server error (HTTP ${status}).`,
    };
  }

  return {
    success: false,
    failureCategory: 'unknown_error',
    testStatus: 'network_error',
    hecCode: parsed.code,
    errorMessage: `Splunk HEC returned unexpected HTTP status ${status}.`,
  };
}

function classifySafeNetworkErrorForSplunk(
  err: SafeNetworkError,
  knownHecToken?: string | null
): {
  readonly failureCategory: DeliveryFailureCategory;
  readonly testStatus: SplunkConnectionTestStatus;
  readonly errorMessage: string;
} {
  const pub = scrubSplunkSecrets(
    err.publicMessage || 'Outbound Splunk HEC network error.',
    knownHecToken
  );
  const internal = err.message || '';

  switch (err.code) {
    case 'ABORTED':
      return {
        failureCategory: 'worker_cancelled',
        testStatus: 'network_error',
        errorMessage: 'Splunk HEC delivery attempt was cancelled.',
      };
    case 'REQUEST_TIMEOUT':
      return {
        failureCategory: 'network_timeout',
        testStatus: 'timeout',
        errorMessage: 'Splunk HEC request timed out.',
      };
    case 'DNS_RESOLUTION_FAILED':
      return {
        failureCategory: 'dns_failure',
        testStatus: 'network_error',
        errorMessage: 'Splunk HEC destination hostname could not be resolved via DNS.',
      };
    case 'RESPONSE_TOO_LARGE':
      return {
        failureCategory: 'response_too_large',
        testStatus: 'network_error',
        errorMessage: 'Splunk HEC response exceeded maximum safe byte limit.',
      };
    case 'PROHIBITED_HOSTNAME':
    case 'PROHIBITED_DESTINATION':
    case 'INVALID_PRIVATE_NETWORK_POLICY':
    case 'UNSUPPORTED_PRIVATE_IPV6_POLICY':
    case 'UNAUTHORIZED_REDIRECT_SCOPE':
    case 'PINNED_IP_MISMATCH':
    case 'UNSUPPORTED_PROTOCOL':
      return {
        failureCategory: 'ssrf_policy_rejected',
        testStatus: 'ssrf_blocked',
        errorMessage: pub,
      };
    case 'REDIRECT_LIMIT_EXCEEDED':
    case 'REDIRECT_LOOP':
    case 'REDIRECT_PROTOCOL_DOWNGRADE':
    case 'INVALID_REDIRECT_LOCATION':
      return {
        failureCategory: 'redirect_rejected',
        testStatus: 'redirect_rejected',
        errorMessage: 'Splunk HEC redirect was rejected by outbound security policy.',
      };
    case 'INVALID_URL':
      return {
        failureCategory: 'invalid_destination',
        testStatus: 'invalid_endpoint',
        errorMessage: pub,
      };
    case 'CONNECTION_LIMIT_EXCEEDED':
      return {
        failureCategory: 'connection_failed',
        testStatus: 'network_error',
        errorMessage:
          'Outbound connection concurrency limit reached for Splunk HEC; retry scheduled.',
      };
    case 'CONNECTION_FAILED': {
      if (
        /TLS certificate/i.test(pub) ||
        /CERT|TLS|SSL|SELF_SIGNED|UNABLE_TO_VERIFY|HOSTNAME_MISMATCH/i.test(internal)
      ) {
        return {
          failureCategory: 'tls_validation_failed',
          testStatus: 'tls_error',
          errorMessage:
            'TLS certificate verification failed for the Splunk HEC destination.',
        };
      }
      if (/ECONNREFUSED|connection refused/i.test(internal) || /refused/i.test(pub)) {
        return {
          failureCategory: 'connection_refused',
          testStatus: 'network_error',
          errorMessage: 'Splunk HEC destination refused the network connection.',
        };
      }
      return {
        failureCategory: 'connection_failed',
        testStatus: 'network_error',
        errorMessage: pub,
      };
    }
    default:
      return {
        failureCategory: 'unknown_error',
        testStatus: 'network_error',
        errorMessage: pub,
      };
  }
}

/**
 * Enterprise Splunk HTTP Event Collector (HEC) DeliveryProvider (Stage 8O-C Phase C).
 *
 * Security & operational invariants:
 * - Implements the existing Stage 8O-A `DeliveryProvider` interface (`splunk_hec`).
 * - Accepts only logical destinations (`splunk-hec://<integrationId>`).
 * - Resolves non-secret config from SQLite `splunk_integrations` and validates
 *   server-side network policy, enabled state, `useACK=0`, and normalized payload
 *   BEFORE decrypting the HEC token via `ProviderSecretVault`.
 * - Sends the HEC token exclusively via the `Authorization: Splunk <token>` header;
 *   never places tokens in URLs, query parameters, request bodies, queue records, or errors.
 * - Dispatches exclusively through Stage 7C `safeHttpRequest` with HTTPS-only,
 *   strict TLS (`rejectUnauthorized: true`), disabled redirects (`followRedirects: false`),
 *   DNS pinning, socket peer IP check, and explicitly scoped RFC1918 policy ONLY for
 *   `approved_internal_https` destinations.
 * - Enforces `useACK=0` only. HTTP 200 with HEC JSON `code: 0` indicates endpoint
 *   acceptance only (not Splunk searchability or exactly-once delivery).
 */
export class SplunkHecProvider implements DeliveryProvider {
  readonly providerType = SPLUNK_HEC_PROVIDER_TYPE;
  readonly displayName = 'Splunk HTTP Event Collector (HEC)';

  private readonly credentialResolver: SplunkCredentialResolver;
  private readonly envProvider: () => Record<string, string | undefined>;
  private readonly fixedNetworkPolicy?: SplunkTrustedNetworkPolicy;
  private readonly dnsResolver?: DnsResolverAdapter;
  private readonly transport?: PinnedTransportAdapter;
  private readonly cimMappingProfile: CimMappingProfileId;
  private readonly explicitProviderProfileOverride: CimMappingProfileId | null;

  constructor(options: SplunkHecProviderOptions) {
    this.credentialResolver = options.credentialResolver;
    this.envProvider = options.envProvider ?? (() => process.env);
    this.fixedNetworkPolicy = options.networkPolicy;
    this.dnsResolver = options.dnsResolver;
    this.transport = options.transport;
    this.cimMappingProfile = resolveCimMappingProfile(options.cimMappingProfile);
    this.explicitProviderProfileOverride =
      options.cimMappingProfile !== undefined && options.cimMappingProfile !== null
        ? this.cimMappingProfile
        : null;
  }

  /**
   * Deterministically resolves the effective CIM mapping profile for a single delivery
   * with strict per-integration isolation and zero global mutable state:
   * 1. Enqueue-time snapshot (`envelope.metadata.cimMappingProfile`) when present,
   *    preserving exact profile semantics across automatic/manual retries and restarts.
   * 2. Explicit provider-level constructor override (when explicitly passed in tests)
   *    or the authoritative persisted per-integration profile (`config.cimMappingProfile`),
   *    always validating DB state fail-closed.
   */
  private resolveEffectiveCimProfile(
    envelope: NormalizedEventEnvelope,
    config: ResolvedSplunkIntegrationConfig
  ): CimMappingProfileId {
    const meta =
      envelope.metadata &&
      typeof envelope.metadata === 'object' &&
      !Array.isArray(envelope.metadata)
        ? (envelope.metadata as Record<string, unknown>)
        : null;

    if (
      meta &&
      Object.prototype.hasOwnProperty.call(meta, 'cimMappingProfile') &&
      meta.cimMappingProfile !== undefined &&
      meta.cimMappingProfile !== null
    ) {
      return resolveCimMappingProfile(meta.cimMappingProfile);
    }

    const dbProfile = resolveCimMappingProfile(config.cimMappingProfile);
    if (this.explicitProviderProfileOverride !== null) {
      return this.explicitProviderProfileOverride;
    }
    return dbProfile;
  }

  private resolveTrustedDestination(config: ResolvedSplunkIntegrationConfig): {
    readonly validated: ValidatedSplunkHecEndpoint;
    readonly privateNetworkPolicy: ScopedPrivateNetworkPolicy | undefined;
  } {
    if (
      config.destinationScope !== 'public_https' &&
      config.destinationScope !== 'approved_internal_https'
    ) {
      throw new SplunkIntegrationError(
        'SPLUNK_INVALID_DESTINATION_SCOPE',
        400,
        `Splunk integration "${config.id}" has an unsupported destination scope.`
      );
    }

    const trustedPolicy =
      this.fixedNetworkPolicy ?? loadSplunkTrustedNetworkPolicy(this.envProvider());
    const validated = validateSplunkHecEndpointUrl(
      config.hecEndpointUrl,
      trustedPolicy
    );

    // Public destinations must NEVER inherit private-network exceptions.
    if (config.destinationScope === 'public_https') {
      if (validated.destinationScope !== 'public_https') {
        throw new SplunkIntegrationError(
          'SPLUNK_DESTINATION_SCOPE_MISMATCH',
          403,
          `Splunk destination "${validated.hostname}" does not match its configured public_https scope under current server policy.`
        );
      }
      return { validated, privateNetworkPolicy: undefined };
    }

    // Internal destinations require explicit current server-side internal host + RFC1918 CIDR approval.
    if (validated.destinationScope !== 'approved_internal_https') {
      throw new SplunkIntegrationError(
        'SPLUNK_DESTINATION_SCOPE_MISMATCH',
        403,
        `Splunk internal destination "${validated.hostname}" is no longer approved by server internal host and RFC1918 CIDR policy.`
      );
    }

    const privateNetworkPolicy = buildSafeHttpPrivatePolicyForSplunkDestination(
      'approved_internal_https',
      trustedPolicy
    );

    return { validated, privateNetworkPolicy };
  }

  async deliver(request: DeliveryProviderRequest): Promise<DeliveryProviderResult> {
    const startedMs = Date.now();

    // 1. Validate logical destination format strictly (`splunk-hec://<integrationId>`)
    const integrationId = parseSplunkLogicalDestination(request.destinationUrl);
    if (!integrationId) {
      return {
        success: false,
        httpStatus: null,
        durationMs: Math.max(0, Date.now() - startedMs),
        failureCategory: 'invalid_destination',
        errorMessage:
          'Invalid Splunk integration destination reference (expected splunk-hec://<id>).',
        retryAfterSeconds: null,
      };
    }

    // 2. Load non-secret integration config from SQLite before any secret decryption
    let config: ResolvedSplunkIntegrationConfig | null;
    try {
      config = this.credentialResolver.resolveIntegrationConfig(integrationId);
    } catch {
      return {
        success: false,
        httpStatus: null,
        durationMs: Math.max(0, Date.now() - startedMs),
        failureCategory: 'invalid_destination',
        errorMessage: 'Failed to load Splunk integration configuration from database.',
        retryAfterSeconds: null,
      };
    }

    if (!config) {
      return {
        success: false,
        httpStatus: null,
        durationMs: Math.max(0, Date.now() - startedMs),
        failureCategory: 'invalid_destination',
        errorMessage: `Splunk integration "${integrationId}" does not exist.`,
        retryAfterSeconds: null,
      };
    }

    if (!config.enabled) {
      return {
        success: false,
        httpStatus: null,
        durationMs: Math.max(0, Date.now() - startedMs),
        failureCategory: 'worker_cancelled',
        errorMessage: `Splunk integration "${config.name}" is disabled.`,
        retryAfterSeconds: null,
      };
    }

    // Phase C strictly enforces useACK=0 only (no HEC indexer acknowledgment polling).
    if (config.indexerAckEnabled) {
      return {
        success: false,
        httpStatus: null,
        durationMs: Math.max(0, Date.now() - startedMs),
        failureCategory: 'invalid_destination',
        errorMessage:
          'Splunk HEC indexer acknowledgment (useACK=1) is not supported; configure useACK=0.',
        retryAfterSeconds: null,
      };
    }

    // 3. Re-validate HEC endpoint against trusted server-side network policy (never payload-derived)
    let validatedDest: ValidatedSplunkHecEndpoint;
    let privateNetworkPolicy: ScopedPrivateNetworkPolicy | undefined;
    try {
      const resolvedDest = this.resolveTrustedDestination(config);
      validatedDest = resolvedDest.validated;
      privateNetworkPolicy = resolvedDest.privateNetworkPolicy;
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedMs);
      if (err instanceof SafeNetworkError) {
        const classified = classifySafeNetworkErrorForSplunk(err);
        return {
          success: false,
          httpStatus: null,
          durationMs,
          failureCategory: classified.failureCategory,
          errorMessage: classified.errorMessage,
          retryAfterSeconds: null,
        };
      }
      if (err instanceof SplunkIntegrationError) {
        const isPolicyRejection =
          err.statusCode === 403 || err.code === 'SPLUNK_INVALID_NETWORK_POLICY';
        return {
          success: false,
          httpStatus: null,
          durationMs,
          failureCategory: isPolicyRejection
            ? 'ssrf_policy_rejected'
            : 'invalid_destination',
          errorMessage: scrubSplunkSecrets(err.message),
          retryAfterSeconds: null,
        };
      }
      return {
        success: false,
        httpStatus: null,
        durationMs,
        failureCategory: 'ssrf_policy_rejected',
        errorMessage: 'Splunk HEC destination failed server-side security policy validation.',
        retryAfterSeconds: null,
      };
    }

    // 4. Parse queued envelope, validate timestamp, and build canonical Phase B HEC payload
    let envelope: NormalizedEventEnvelope;
    try {
      const parsed: unknown = JSON.parse(request.payloadJson);
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        throw new Error('Envelope is not a JSON object');
      }
      envelope = parsed as NormalizedEventEnvelope;
    } catch {
      return {
        success: false,
        httpStatus: null,
        durationMs: Math.max(0, Date.now() - startedMs),
        failureCategory: 'invalid_payload',
        errorMessage: 'Persisted Splunk delivery payload is not valid JSON.',
        retryAfterSeconds: null,
      };
    }

    // Explicitly validate eventTimestamp when provided (never silently mask malformed timestamps)
    if (
      envelope.eventTimestamp !== undefined &&
      envelope.eventTimestamp !== null
    ) {
      if (
        typeof envelope.eventTimestamp !== 'string' ||
        !envelope.eventTimestamp.trim()
      ) {
        return {
          success: false,
          httpStatus: null,
          durationMs: Math.max(0, Date.now() - startedMs),
          failureCategory: 'invalid_payload',
          errorMessage: 'Splunk event envelope contains an invalid eventTimestamp.',
          retryAfterSeconds: null,
        };
      }
      const parsedTsMs = Date.parse(envelope.eventTimestamp.trim());
      if (!Number.isFinite(parsedTsMs) || parsedTsMs <= 0) {
        return {
          success: false,
          httpStatus: null,
          durationMs: Math.max(0, Date.now() - startedMs),
          failureCategory: 'invalid_payload',
          errorMessage: 'Splunk event envelope eventTimestamp is not a valid ISO-8601 timestamp.',
          retryAfterSeconds: null,
        };
      }
    }

    // Transport-controlled fields always originate from trusted SQLite config + delivery request,
    // never from event payload data. CIM mapping profile uses the enqueue-time snapshot when
    // present (guaranteeing deterministic retries) or the integration's persisted DB profile.
    let normalizationOptions: {
      readonly integrationId: string;
      readonly deliveryId: string;
      readonly idempotencyKey: string | null;
      readonly targetIndex: string | null;
      readonly defaultSource: string;
      readonly hostOverride: string | null;
      readonly maxPayloadBytes: number;
      readonly cimMappingProfile: CimMappingProfileId;
    };
    let normalized;
    try {
      const effectiveCimProfile = this.resolveEffectiveCimProfile(
        envelope,
        config
      );
      normalizationOptions = {
        integrationId: config.id,
        deliveryId: request.deliveryId,
        idempotencyKey: request.idempotencyKey,
        targetIndex: config.targetIndex,
        defaultSource: config.defaultSource,
        hostOverride: config.hostOverride,
        maxPayloadBytes: SPLUNK_MAX_PAYLOAD_BYTES,
        cimMappingProfile: effectiveCimProfile,
      };
      normalized = normalizeSoVaEyeEventForSplunk(envelope, normalizationOptions);
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedMs);
      if (err instanceof SplunkIntegrationError) {
        const isConfigError =
          err.code === 'SPLUNK_INVALID_INDEX' ||
          err.code === 'SPLUNK_INVALID_SOURCE' ||
          err.code === 'SPLUNK_INVALID_HOST_OVERRIDE' ||
          err.code === 'SPLUNK_INVALID_CIM_PROFILE';
        return {
          success: false,
          httpStatus: null,
          durationMs,
          failureCategory: isConfigError ? 'invalid_destination' : 'invalid_payload',
          errorMessage: scrubSplunkSecrets(err.message),
          retryAfterSeconds: null,
        };
      }
      return {
        success: false,
        httpStatus: null,
        durationMs,
        failureCategory: 'invalid_payload',
        errorMessage: 'Failed to normalize event payload into Splunk HEC envelope.',
        retryAfterSeconds: null,
      };
    }

    // Defensive guard: ensure HEC `time` is strictly Unix seconds, never epoch milliseconds.
    if (
      typeof normalized.hecEnvelope.time !== 'number' ||
      !Number.isFinite(normalized.hecEnvelope.time) ||
      normalized.hecEnvelope.time <= 0 ||
      normalized.hecEnvelope.time > MAX_PLAUSIBLE_UNIX_SECONDS
    ) {
      return {
        success: false,
        httpStatus: null,
        durationMs: Math.max(0, Date.now() - startedMs),
        failureCategory: 'invalid_payload',
        errorMessage:
          'Normalized Splunk HEC timestamp must be a valid Unix epoch value in seconds.',
        retryAfterSeconds: null,
      };
    }

    if (normalized.payloadBytes > SPLUNK_MAX_PAYLOAD_BYTES) {
      return {
        success: false,
        httpStatus: null,
        durationMs: Math.max(0, Date.now() - startedMs),
        failureCategory: 'invalid_payload',
        errorMessage: `Normalized Splunk HEC payload (${normalized.payloadBytes} bytes) exceeds maximum limit (${SPLUNK_MAX_PAYLOAD_BYTES} bytes).`,
        retryAfterSeconds: null,
      };
    }

    // 5. Decrypt HEC token on demand ONLY when outbound HTTPS dispatch is ready
    let hecToken: string;
    try {
      const rawDecryptedToken =
        this.credentialResolver.decryptHecToken(integrationId);
      if (!rawDecryptedToken) {
        return {
          success: false,
          httpStatus: null,
          durationMs: Math.max(0, Date.now() - startedMs),
          failureCategory: 'invalid_destination',
          errorMessage: `Splunk HEC credential for integration "${integrationId}" is missing.`,
          retryAfterSeconds: null,
        };
      }
      hecToken = validateSplunkHecToken(rawDecryptedToken);
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedMs);
      if (err instanceof SecretVaultError) {
        return {
          success: false,
          httpStatus: null,
          durationMs,
          failureCategory: 'invalid_destination',
          errorMessage:
            'Splunk HEC credential could not be decrypted because the server SecretVault key is missing, invalid, or mismatched.',
          retryAfterSeconds: null,
        };
      }
      if (err instanceof SplunkIntegrationError) {
        return {
          success: false,
          httpStatus: null,
          durationMs,
          failureCategory: 'invalid_destination',
          errorMessage: 'Decrypted Splunk HEC credential failed format validation.',
          retryAfterSeconds: null,
        };
      }
      return {
        success: false,
        httpStatus: null,
        durationMs,
        failureCategory: 'invalid_destination',
        errorMessage:
          'Splunk HEC credential could not be decrypted or failed integrity verification.',
        retryAfterSeconds: null,
      };
    }

    // Ensure the active HEC token can never accidentally leak inside the serialized HEC body
    let outboundPayloadJson = normalized.payloadJson;
    if (outboundPayloadJson.includes(hecToken)) {
      const rescrubbed = normalizeSoVaEyeEventForSplunk(envelope, {
        ...normalizationOptions,
        knownSecretsToScrub: [hecToken],
      });
      outboundPayloadJson = rescrubbed.payloadJson;
    }

    // 6. Dispatch exclusively through Stage 7C safeHttpRequest (HTTPS-only, strict TLS, no redirects)
    const headers: Record<string, string> = {
      Authorization: `Splunk ${hecToken}`,
      'Content-Type': 'application/json; charset=utf-8',
      Accept: 'application/json',
      'User-Agent': 'SoVaEye-SplunkHecProvider/1.0.0',
      'X-SoVaEye-Delivery-Id': request.deliveryId,
      'X-SoVaEye-Event-Id': request.eventId,
      'X-SoVaEye-Event-Type': request.eventType,
    };
    if (request.idempotencyKey) {
      headers['X-SoVaEye-Idempotency-Key'] = request.idempotencyKey;
    }

    try {
      const response = await safeHttpRequest(validatedDest.canonicalUrl, {
        method: 'POST',
        headers,
        body: outboundPayloadJson,
        timeoutMs: request.timeoutMs,
        maxResponseBytes: request.maxResponseBytes,
        truncateOnLimit: false,
        followRedirects: false,
        maxRedirects: 0,
        allowProtocolDowngrade: false,
        allowedDomains: [validatedDest.hostname],
        privateNetworkPolicy,
        signal: request.signal,
        dnsResolver: this.dnsResolver,
        transport: this.transport,
      });

      const durationMs = Math.max(0, Date.now() - startedMs);
      const classified = classifySplunkHecHttpResponse(
        response.statusCode,
        response.body
      );

      const retryAfterSeconds =
        classified.failureCategory === 'http_429' ||
        classified.failureCategory === 'http_5xx'
          ? parseRetryAfterSeconds(response.headers['retry-after'])
          : null;

      if (classified.success) {
        this.credentialResolver.markDeliverySucceeded?.(
          integrationId,
          new Date().toISOString()
        );
      }

      return {
        success: classified.success,
        httpStatus: response.statusCode,
        durationMs,
        failureCategory: classified.failureCategory,
        errorMessage: classified.errorMessage
          ? scrubSplunkSecrets(classified.errorMessage, hecToken)
          : null,
        retryAfterSeconds,
      };
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedMs);
      if (err instanceof SafeNetworkError) {
        const classified = classifySafeNetworkErrorForSplunk(err, hecToken);
        return {
          success: false,
          httpStatus: null,
          durationMs,
          failureCategory: classified.failureCategory,
          errorMessage: classified.errorMessage,
          retryAfterSeconds: null,
        };
      }
      return {
        success: false,
        httpStatus: null,
        durationMs,
        failureCategory: 'unknown_error',
        errorMessage: 'Unexpected internal error while executing Splunk HEC delivery.',
        retryAfterSeconds: null,
      };
    }
  }

  /**
   * Executes a controlled Splunk HEC connectivity test for a specific configured
   * integration using the EXACT same server-side network policy, Stage 7C `safeHttpRequest`,
   * strict TLS verification, disabled redirects, and HEC response validation used by live delivery.
   *
   * Operational & security invariants:
   * - Sends strictly a synthetic `integration.connection_test` event (`sourcetype: 'sovaeye:security:healthcheck'`)
   *   under `useACK=0` — NEVER creates normal security findings or triggers operational pipelines.
   * - Works for both enabled and disabled integrations without silently enabling disabled integrations.
   * - Never logs, persists, or echoes the plaintext HEC token in responses or errors.
   */
  async sendConnectionTest(params: {
    readonly integrationId: string;
    readonly timeoutMs: number;
    readonly maxResponseBytes: number;
    readonly signal?: AbortSignal;
  }): Promise<{
    readonly success: boolean;
    readonly httpStatus: number | null;
    readonly hecCode: number | null;
    readonly testStatus: SplunkConnectionTestStatus;
    readonly durationMs: number;
    readonly failureCategory: DeliveryFailureCategory | null;
    readonly errorMessage: string | null;
    readonly destinationScope: 'public_https' | 'approved_internal_https' | null;
  }> {
    const startedMs = Date.now();
    const integrationId = (params.integrationId ?? '').trim();

    let config: ResolvedSplunkIntegrationConfig | null;
    try {
      config = this.credentialResolver.resolveIntegrationConfig(integrationId);
    } catch {
      return {
        success: false,
        httpStatus: null,
        hecCode: null,
        testStatus: 'invalid_configuration',
        durationMs: Math.max(0, Date.now() - startedMs),
        failureCategory: 'invalid_destination',
        errorMessage: 'Failed to load Splunk integration configuration from database.',
        destinationScope: null,
      };
    }

    if (!config) {
      throw new SplunkIntegrationError(
        'SPLUNK_INTEGRATION_NOT_FOUND',
        404,
        `Splunk integration "${integrationId}" was not found.`
      );
    }

    if (config.indexerAckEnabled) {
      return {
        success: false,
        httpStatus: null,
        hecCode: null,
        testStatus: 'invalid_configuration',
        durationMs: Math.max(0, Date.now() - startedMs),
        failureCategory: 'invalid_destination',
        errorMessage:
          'Splunk HEC indexer acknowledgment (useACK=1) is not supported; configure useACK=0.',
        destinationScope:
          config.destinationScope === 'public_https' ||
          config.destinationScope === 'approved_internal_https'
            ? config.destinationScope
            : null,
      };
    }

    let validatedDest: ValidatedSplunkHecEndpoint;
    let privateNetworkPolicy: ScopedPrivateNetworkPolicy | undefined;
    try {
      const resolvedDest = this.resolveTrustedDestination(config);
      validatedDest = resolvedDest.validated;
      privateNetworkPolicy = resolvedDest.privateNetworkPolicy;
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedMs);
      if (err instanceof SafeNetworkError) {
        const classified = classifySafeNetworkErrorForSplunk(err);
        return {
          success: false,
          httpStatus: null,
          hecCode: null,
          testStatus: classified.testStatus,
          durationMs,
          failureCategory: classified.failureCategory,
          errorMessage: classified.errorMessage,
          destinationScope: null,
        };
      }
      if (err instanceof SplunkIntegrationError) {
        const isPolicyRejection =
          err.statusCode === 403 || err.code === 'SPLUNK_INVALID_NETWORK_POLICY';
        return {
          success: false,
          httpStatus: null,
          hecCode: null,
          testStatus: isPolicyRejection ? 'ssrf_blocked' : 'invalid_endpoint',
          durationMs,
          failureCategory: isPolicyRejection
            ? 'ssrf_policy_rejected'
            : 'invalid_destination',
          errorMessage: scrubSplunkSecrets(err.message),
          destinationScope: null,
        };
      }
      return {
        success: false,
        httpStatus: null,
        hecCode: null,
        testStatus: 'ssrf_blocked',
        durationMs,
        failureCategory: 'ssrf_policy_rejected',
        errorMessage:
          'Splunk HEC destination failed server-side security policy validation.',
        destinationScope: null,
      };
    }

    // Decrypt HEC token on demand ONLY after server-side destination policy passes
    let hecToken: string;
    try {
      const rawDecryptedToken =
        this.credentialResolver.decryptHecToken(integrationId);
      if (!rawDecryptedToken) {
        return {
          success: false,
          httpStatus: null,
          hecCode: null,
          testStatus: 'invalid_token',
          durationMs: Math.max(0, Date.now() - startedMs),
          failureCategory: 'invalid_destination',
          errorMessage: `Splunk HEC credential for integration "${integrationId}" is missing.`,
          destinationScope: validatedDest.destinationScope,
        };
      }
      hecToken = validateSplunkHecToken(rawDecryptedToken);
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedMs);
      if (err instanceof SecretVaultError) {
        return {
          success: false,
          httpStatus: null,
          hecCode: null,
          testStatus: 'invalid_configuration',
          durationMs,
          failureCategory: 'invalid_destination',
          errorMessage:
            'Splunk HEC credential could not be decrypted because the server SecretVault key is missing, invalid, or mismatched.',
          destinationScope: validatedDest.destinationScope,
        };
      }
      return {
        success: false,
        httpStatus: null,
        hecCode: null,
        testStatus: 'invalid_token',
        durationMs,
        failureCategory: 'invalid_destination',
        errorMessage:
          'Splunk HEC credential could not be decrypted or failed format validation.',
        destinationScope: validatedDest.destinationScope,
      };
    }

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const epochSeconds = Number((nowMs / 1000).toFixed(3));
    const testEventId = `hec_test_${nowMs}_${integrationId.slice(0, 12)}`;

    const hecEnvelope = {
      time: epochSeconds,
      ...(config.hostOverride ? { host: config.hostOverride } : {}),
      source: config.defaultSource || 'sovaeye',
      sourcetype: 'sovaeye:security:healthcheck' as const,
      ...(config.targetIndex ? { index: config.targetIndex } : {}),
      event: {
        event_id: testEventId,
        event_type: 'integration.connection_test' as const,
        event_time: nowIso,
        event_version: '1.0.0' as const,
        product: 'SoVaEye' as const,
        integration_id: config.id,
        severity: 'informational' as const,
        severity_rank: 1,
        category: 'healthcheck',
        title: `SoVaEye Splunk HEC Connectivity Test (${config.name})`,
        description:
          'Controlled administrative connectivity test verifying HTTPS transport, TLS certificate trust, HEC token authorization, and HEC JSON code=0 acceptance under useACK=0. Not an operational security finding.',
        source_module: 'SplunkIntegrationService',
        tags: ['sovaeye', 'healthcheck', 'connection_test'],
        details: {
          synthetic_healthcheck: true,
          integration_enabled: config.enabled,
          destination_scope: validatedDest.destinationScope,
          indexer_ack_mode: 'useACK=0',
        },
      },
    };

    const payloadJson = JSON.stringify(hecEnvelope);
    const headers: Record<string, string> = {
      Authorization: `Splunk ${hecToken}`,
      'Content-Type': 'application/json; charset=utf-8',
      Accept: 'application/json',
      'User-Agent': 'SoVaEye-SplunkHecProvider/1.0.0',
      'X-SoVaEye-Event-Id': testEventId,
      'X-SoVaEye-Event-Type': 'integration.connection_test',
    };

    try {
      const response = await safeHttpRequest(validatedDest.canonicalUrl, {
        method: 'POST',
        headers,
        body: payloadJson,
        timeoutMs: params.timeoutMs,
        maxResponseBytes: params.maxResponseBytes,
        truncateOnLimit: false,
        followRedirects: false,
        maxRedirects: 0,
        allowProtocolDowngrade: false,
        allowedDomains: [validatedDest.hostname],
        privateNetworkPolicy,
        signal: params.signal,
        dnsResolver: this.dnsResolver,
        transport: this.transport,
      });

      const durationMs = Math.max(0, Date.now() - startedMs);
      const classified = classifySplunkHecHttpResponse(
        response.statusCode,
        response.body
      );

      return {
        success: classified.success,
        httpStatus: response.statusCode,
        hecCode: classified.hecCode,
        testStatus: classified.testStatus,
        durationMs,
        failureCategory: classified.failureCategory,
        errorMessage: classified.errorMessage
          ? scrubSplunkSecrets(classified.errorMessage, hecToken)
          : null,
        destinationScope: validatedDest.destinationScope,
      };
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedMs);
      if (err instanceof SafeNetworkError) {
        const classified = classifySafeNetworkErrorForSplunk(err, hecToken);
        return {
          success: false,
          httpStatus: null,
          hecCode: null,
          testStatus: classified.testStatus,
          durationMs,
          failureCategory: classified.failureCategory,
          errorMessage: classified.errorMessage,
          destinationScope: validatedDest.destinationScope,
        };
      }
      return {
        success: false,
        httpStatus: null,
        hecCode: null,
        testStatus: 'network_error',
        durationMs,
        failureCategory: 'unknown_error',
        errorMessage:
          'Unexpected internal error while executing Splunk HEC connectivity test.',
        destinationScope: validatedDest.destinationScope,
      };
    }
  }
}
