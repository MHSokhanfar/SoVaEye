import {
  SafeNetworkError,
  safeHttpRequest,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
} from '../../network/safeHttpClient.ts';
import { DeliveryEndpointSecurity } from './deliveryEndpointSecurity.ts';
import { parseRetryAfterSeconds } from './deliveryRetryPolicy.ts';
import {
  DeliveryError,
  type DeliveryFailureCategory,
  type DeliveryProvider,
  type DeliveryProviderRequest,
  type DeliveryProviderResult,
} from './types.ts';

export interface GenericHttpsWebhookProviderOptions {
  readonly endpointSecurity: DeliveryEndpointSecurity;
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
}

function classifyHttpStatus(status: number): {
  success: boolean;
  failureCategory: DeliveryFailureCategory | null;
  errorMessage: string | null;
} {
  if (status >= 200 && status <= 299) {
    return { success: true, failureCategory: null, errorMessage: null };
  }
  if (status >= 300 && status <= 399) {
    return {
      success: false,
      failureCategory: 'redirect_rejected',
      errorMessage: `Destination returned HTTP ${status} redirect, which is rejected by webhook security policy.`,
    };
  }
  if (status === 400) {
    return {
      success: false,
      failureCategory: 'http_400',
      errorMessage: 'Destination rejected the webhook payload (HTTP 400 Bad Request).',
    };
  }
  if (status === 401) {
    return {
      success: false,
      failureCategory: 'http_401',
      errorMessage: 'Destination rejected authentication (HTTP 401 Unauthorized).',
    };
  }
  if (status === 403) {
    return {
      success: false,
      failureCategory: 'http_403',
      errorMessage: 'Destination denied delivery access (HTTP 403 Forbidden).',
    };
  }
  if (status === 408) {
    return {
      success: false,
      failureCategory: 'http_408',
      errorMessage: 'Destination timed out waiting for webhook request (HTTP 408).',
    };
  }
  if (status === 429) {
    return {
      success: false,
      failureCategory: 'http_429',
      errorMessage: 'Destination rate-limited webhook delivery (HTTP 429 Too Many Requests).',
    };
  }
  if (status >= 400 && status <= 499) {
    return {
      success: false,
      failureCategory: 'http_4xx',
      errorMessage: `Destination returned non-retryable client error (HTTP ${status}).`,
    };
  }
  if (status >= 500 && status <= 599) {
    return {
      success: false,
      failureCategory: 'http_5xx',
      errorMessage: `Destination returned transient server error (HTTP ${status}).`,
    };
  }
  return {
    success: false,
    failureCategory: 'unknown_error',
    errorMessage: `Destination returned unexpected HTTP status ${status}.`,
  };
}

function classifySafeNetworkError(err: SafeNetworkError): {
  failureCategory: DeliveryFailureCategory;
  errorMessage: string;
} {
  const pub = err.publicMessage || 'Outbound webhook network error.';
  const internal = err.message || '';

  switch (err.code) {
    case 'ABORTED':
      return {
        failureCategory: 'worker_cancelled',
        errorMessage: 'Webhook delivery attempt was cancelled.',
      };
    case 'REQUEST_TIMEOUT':
      return {
        failureCategory: 'network_timeout',
        errorMessage: 'Webhook delivery request timed out.',
      };
    case 'DNS_RESOLUTION_FAILED':
      return {
        failureCategory: 'dns_failure',
        errorMessage: 'Webhook destination hostname could not be resolved via DNS.',
      };
    case 'RESPONSE_TOO_LARGE':
      return {
        failureCategory: 'response_too_large',
        errorMessage: 'Webhook destination response exceeded maximum safe byte limit.',
      };
    case 'PROHIBITED_HOSTNAME':
    case 'PROHIBITED_DESTINATION':
    case 'UNAUTHORIZED_REDIRECT_SCOPE':
    case 'PINNED_IP_MISMATCH':
    case 'UNSUPPORTED_PROTOCOL':
      return {
        failureCategory: 'ssrf_policy_rejected',
        errorMessage: pub,
      };
    case 'REDIRECT_LIMIT_EXCEEDED':
    case 'REDIRECT_LOOP':
    case 'REDIRECT_PROTOCOL_DOWNGRADE':
    case 'INVALID_REDIRECT_LOCATION':
      return {
        failureCategory: 'redirect_rejected',
        errorMessage: 'Webhook destination redirect is rejected by security policy.',
      };
    case 'INVALID_URL':
      return {
        failureCategory: 'invalid_destination',
        errorMessage: pub,
      };
    case 'CONNECTION_LIMIT_EXCEEDED':
      return {
        failureCategory: 'connection_failed',
        errorMessage: 'Outbound connection concurrency limit reached; retry scheduled.',
      };
    case 'CONNECTION_FAILED': {
      if (
        /TLS certificate/i.test(pub) ||
        /CERT|TLS|SSL|SELF_SIGNED|UNABLE_TO_VERIFY|HOSTNAME_MISMATCH/i.test(internal)
      ) {
        return {
          failureCategory: 'tls_validation_failed',
          errorMessage:
            'TLS certificate verification failed for the webhook destination host.',
        };
      }
      if (/ECONNREFUSED|connection refused/i.test(internal) || /refused/i.test(pub)) {
        return {
          failureCategory: 'connection_refused',
          errorMessage: 'Webhook destination refused the network connection.',
        };
      }
      return {
        failureCategory: 'connection_failed',
        errorMessage: pub,
      };
    }
    default:
      return {
        failureCategory: 'unknown_error',
        errorMessage: pub,
      };
  }
}

/**
 * Generic HTTPS Webhook Delivery Provider.
 *
 * Security invariants:
 * - Exclusively uses Stage 7C `safeHttpRequest` (IP-pinned, zero-TOCTOU, DNS rebinding protection,
 *   strict TLS verification `rejectUnauthorized: true`, bounded response bytes).
 * - Re-validates destination against `DeliveryEndpointSecurity` on every attempt (handles config updates).
 * - Strictly disables redirects (`followRedirects: false`, `maxRedirects: 0`) and rejects all 3xx responses.
 * - Never sends or persists `Authorization` headers or secrets in Stage 8O-A.
 */
export class GenericHttpsWebhookProvider implements DeliveryProvider {
  readonly providerType = 'generic_https_webhook' as const;
  readonly displayName = 'Generic HTTPS Webhook';

  private readonly endpointSecurity: DeliveryEndpointSecurity;
  private readonly dnsResolver?: DnsResolverAdapter;
  private readonly transport?: PinnedTransportAdapter;

  constructor(options: GenericHttpsWebhookProviderOptions) {
    this.endpointSecurity = options.endpointSecurity;
    this.dnsResolver = options.dnsResolver;
    this.transport = options.transport;
  }

  async deliver(
    request: DeliveryProviderRequest
  ): Promise<DeliveryProviderResult> {
    const startedMs = Date.now();

    // Re-validate destination policy immediately prior to outbound dispatch
    let validatedDest;
    try {
      validatedDest = this.endpointSecurity.validateDestination(
        request.destinationUrl
      );
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedMs);
      if (err instanceof DeliveryError) {
        return {
          success: false,
          httpStatus: null,
          durationMs,
          failureCategory: err.failureCategory ?? 'ssrf_policy_rejected',
          errorMessage: err.message,
          retryAfterSeconds: null,
        };
      }
      return {
        success: false,
        httpStatus: null,
        durationMs,
        failureCategory: 'invalid_destination',
        errorMessage: 'Destination URL failed security validation.',
        retryAfterSeconds: null,
      };
    }

    const headers: Record<string, string> = {
      'Content-Type': 'application/json; charset=utf-8',
      Accept: 'application/json, text/plain;q=0.5, */*;q=0.1',
      'User-Agent': 'SoVaEye-WebhookEngine/1.0.0',
      'X-SoVaEye-Delivery-Id': request.deliveryId,
      'X-SoVaEye-Event-Id': request.eventId,
      'X-SoVaEye-Event-Type': request.eventType,
      'X-SoVaEye-Schema-Version': request.schemaVersion,
      'X-SoVaEye-Attempt': String(request.attemptNumber),
    };
    if (request.idempotencyKey) {
      headers['X-SoVaEye-Idempotency-Key'] = request.idempotencyKey;
    }

    try {
      const response = await safeHttpRequest(validatedDest.canonicalUrl, {
        method: 'POST',
        headers,
        body: request.payloadJson,
        timeoutMs: request.timeoutMs,
        maxResponseBytes: request.maxResponseBytes,
        truncateOnLimit: false,
        followRedirects: false,
        maxRedirects: 0,
        allowProtocolDowngrade: false,
        allowedDomains: [validatedDest.hostname],
        signal: request.signal,
        dnsResolver: this.dnsResolver,
        transport: this.transport,
      });

      const durationMs = Math.max(0, Date.now() - startedMs);
      const classified = classifyHttpStatus(response.statusCode);
      const retryAfterSeconds =
        classified.failureCategory === 'http_429' ||
        classified.failureCategory === 'http_5xx'
          ? parseRetryAfterSeconds(response.headers['retry-after'])
          : null;

      return {
        success: classified.success,
        httpStatus: response.statusCode,
        durationMs,
        failureCategory: classified.failureCategory,
        errorMessage: classified.errorMessage,
        retryAfterSeconds,
      };
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedMs);
      if (err instanceof SafeNetworkError) {
        const classified = classifySafeNetworkError(err);
        return {
          success: false,
          httpStatus: null,
          durationMs,
          failureCategory: classified.failureCategory,
          errorMessage: classified.errorMessage,
          retryAfterSeconds: null,
        };
      }
      const message = err instanceof Error ? err.message : String(err);
      if (/ECONNREFUSED/i.test(message)) {
        return {
          success: false,
          httpStatus: null,
          durationMs,
          failureCategory: 'connection_refused',
          errorMessage: 'Webhook destination refused the network connection.',
          retryAfterSeconds: null,
        };
      }
      return {
        success: false,
        httpStatus: null,
        durationMs,
        failureCategory: 'unknown_error',
        errorMessage: 'Unexpected internal error while executing webhook delivery.',
        retryAfterSeconds: null,
      };
    }
  }
}
