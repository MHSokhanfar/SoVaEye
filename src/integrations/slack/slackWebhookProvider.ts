import {
  SafeNetworkError,
  safeHttpRequest,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
} from '../../network/safeHttpClient.ts';
import { SecretVaultError } from '../../ai/secretVault.ts';
import { parseRetryAfterSeconds } from '../delivery/deliveryRetryPolicy.ts';
import type {
  DeliveryFailureCategory,
  DeliveryProvider,
  DeliveryProviderRequest,
  DeliveryProviderResult,
  NormalizedEventEnvelope,
} from '../delivery/types.ts';
import {
  buildConnectionTestSlackMessage,
  formatSlackMessageForEnvelope,
} from './slackMessageFormatter.ts';
import {
  ALLOWED_SLACK_WEBHOOK_HOSTS,
  parseSlackLogicalDestination,
  scrubSlackSecrets,
  validateSlackWebhookUrl,
} from './slackSecurity.ts';
import {
  SLACK_PROVIDER_TYPE,
  SlackIntegrationError,
  type SlackBlockKitPayload,
  type SlackConnectionTestStatus,
} from './types.ts';

export interface SlackCredentialResolver {
  resolveDecryptedWebhook(integrationId: string): {
    webhookUrl: string;
    name: string;
    channelLabel: string | null;
    appBaseUrl: string | null;
    enabled: boolean;
  } | null;
  markDeliverySucceeded?(integrationId: string, deliveredAtIso: string): void;
}

export interface SlackIncomingWebhookProviderOptions {
  readonly credentialResolver: SlackCredentialResolver;
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
  readonly defaultAppBaseUrl?: string | null;
}

function classifySlackHttpResponse(
  status: number,
  bodyText: string
): {
  success: boolean;
  failureCategory: DeliveryFailureCategory | null;
  testStatus: SlackConnectionTestStatus;
  errorMessage: string | null;
} {
  const trimmedBody = bodyText.trim().slice(0, 120);
  const loweredBody = trimmedBody.toLowerCase();

  if (status >= 200 && status <= 299) {
    // Official Slack Incoming Webhook API returns HTTP 200 with plain text body "ok".
    if (loweredBody === 'ok') {
      return {
        success: true,
        failureCategory: null,
        testStatus: 'test_successful',
        errorMessage: null,
      };
    }
    return {
      success: false,
      failureCategory: 'http_400',
      testStatus: 'invalid_webhook',
      errorMessage:
        'Slack webhook endpoint returned HTTP 2xx without the expected "ok" ingestion acknowledgment.',
    };
  }

  if (status >= 300 && status <= 399) {
    return {
      success: false,
      failureCategory: 'redirect_rejected',
      testStatus: 'redirect_rejected',
      errorMessage: `Slack webhook returned HTTP ${status} redirect, which is rejected by outbound security policy.`,
    };
  }

  if (status === 400) {
    return {
      success: false,
      failureCategory: 'http_400',
      testStatus: 'invalid_webhook',
      errorMessage:
        loweredBody === 'invalid_payload' ||
        loweredBody === 'invalid_blocks' ||
        loweredBody === 'no_text'
          ? `Slack rejected the webhook payload (${trimmedBody}, HTTP 400).`
          : 'Slack rejected the webhook request (HTTP 400 Bad Request).',
    };
  }

  if (status === 401) {
    return {
      success: false,
      failureCategory: 'http_401',
      testStatus: 'invalid_webhook',
      errorMessage: 'Slack rejected the webhook token (HTTP 401 Unauthorized).',
    };
  }

  if (status === 403) {
    return {
      success: false,
      failureCategory: 'http_403',
      testStatus: 'invalid_webhook',
      errorMessage:
        'Slack denied delivery to this webhook (HTTP 403 Forbidden / action_prohibited).',
    };
  }

  if (status === 404) {
    return {
      success: false,
      failureCategory: 'http_4xx',
      testStatus: 'invalid_webhook',
      errorMessage:
        'Slack webhook not found or channel/service revoked (HTTP 404).',
    };
  }

  if (status === 408) {
    return {
      success: false,
      failureCategory: 'http_408',
      testStatus: 'timeout',
      errorMessage: 'Slack webhook request timed out (HTTP 408).',
    };
  }

  if (status === 410) {
    return {
      success: false,
      failureCategory: 'http_4xx',
      testStatus: 'invalid_webhook',
      errorMessage: 'Slack target channel is archived or webhook disabled (HTTP 410 Gone).',
    };
  }

  if (status === 429) {
    return {
      success: false,
      failureCategory: 'http_429',
      testStatus: 'rate_limited',
      errorMessage: 'Slack rate-limited webhook delivery (HTTP 429 Too Many Requests).',
    };
  }

  if (status >= 400 && status <= 499) {
    return {
      success: false,
      failureCategory: 'http_4xx',
      testStatus: 'invalid_webhook',
      errorMessage: `Slack returned non-retryable client error (HTTP ${status}).`,
    };
  }

  if (status >= 500 && status <= 599) {
    return {
      success: false,
      failureCategory: 'http_5xx',
      testStatus: 'server_error',
      errorMessage: `Slack returned transient server error (HTTP ${status}).`,
    };
  }

  return {
    success: false,
    failureCategory: 'unknown_error',
    testStatus: 'network_error',
    errorMessage: `Slack returned unexpected HTTP status ${status}.`,
  };
}

function classifySafeNetworkErrorForSlack(
  err: SafeNetworkError,
  webhookUrl: string
): {
  failureCategory: DeliveryFailureCategory;
  testStatus: SlackConnectionTestStatus;
  errorMessage: string;
} {
  const pub = scrubSlackSecrets(
    err.publicMessage || 'Outbound Slack webhook network error.',
    webhookUrl
  );
  const internal = err.message || '';

  switch (err.code) {
    case 'ABORTED':
      return {
        failureCategory: 'worker_cancelled',
        testStatus: 'network_error',
        errorMessage: 'Slack webhook delivery attempt was cancelled.',
      };
    case 'REQUEST_TIMEOUT':
      return {
        failureCategory: 'network_timeout',
        testStatus: 'timeout',
        errorMessage: 'Slack webhook request timed out.',
      };
    case 'DNS_RESOLUTION_FAILED':
      return {
        failureCategory: 'dns_failure',
        testStatus: 'network_error',
        errorMessage: 'Slack webhook hostname could not be resolved via DNS.',
      };
    case 'RESPONSE_TOO_LARGE':
      return {
        failureCategory: 'response_too_large',
        testStatus: 'network_error',
        errorMessage: 'Slack webhook response exceeded maximum safe byte limit.',
      };
    case 'PROHIBITED_HOSTNAME':
    case 'PROHIBITED_DESTINATION':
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
        errorMessage: 'Slack webhook redirect was rejected by outbound security policy.',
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
            'TLS certificate verification failed for the Slack webhook destination.',
        };
      }
      if (/ECONNREFUSED|connection refused/i.test(internal) || /refused/i.test(pub)) {
        return {
          failureCategory: 'connection_refused',
          testStatus: 'network_error',
          errorMessage: 'Slack webhook destination refused the network connection.',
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
 * Enterprise Slack Incoming Webhook DeliveryProvider (Stage 8O-B).
 *
 * Security & operational invariants:
 * - Implements the existing Stage 8O-A `DeliveryProvider` interface (`slack_incoming_webhook`).
 * - Resolves encrypted Slack webhook URLs on demand via `ProviderSecretVault` — never stores
 *   plaintext webhook URLs in `webhook_deliveries`, logs, audit events, or error messages.
 * - Dispatches exclusively through Stage 7C `safeHttpRequest` with IP pinning, strict TLS
 *   (`rejectUnauthorized: true`), disabled redirects (`followRedirects: false`), bounded
 *   request timeouts, and bounded response reads.
 * - Acknowledgment semantics: HTTP 200 with body `"ok"` confirms Slack's webhook endpoint
 *   accepted the message for ingestion; it does NOT guarantee visual rendering in an archived,
 *   muted, or remapped Slack channel. Remote delivery semantics remain at-least-once.
 */
export class SlackIncomingWebhookProvider implements DeliveryProvider {
  readonly providerType = SLACK_PROVIDER_TYPE;
  readonly displayName = 'Slack Incoming Webhook';

  private readonly credentialResolver: SlackCredentialResolver;
  private readonly dnsResolver?: DnsResolverAdapter;
  private readonly transport?: PinnedTransportAdapter;
  private readonly defaultAppBaseUrl: string | null;

  constructor(options: SlackIncomingWebhookProviderOptions) {
    this.credentialResolver = options.credentialResolver;
    this.dnsResolver = options.dnsResolver;
    this.transport = options.transport;
    this.defaultAppBaseUrl = options.defaultAppBaseUrl ?? null;
  }

  async postBlockKitPayload(params: {
    webhookUrl: string;
    payload: SlackBlockKitPayload;
    timeoutMs: number;
    maxResponseBytes: number;
    signal?: AbortSignal;
  }): Promise<
    DeliveryProviderResult & { readonly testStatus: SlackConnectionTestStatus }
  > {
    const startedMs = Date.now();

    let validated;
    try {
      validated = validateSlackWebhookUrl(params.webhookUrl);
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedMs);
      const isPolicyBlock =
        err instanceof SlackIntegrationError && err.statusCode === 403;
      return {
        success: false,
        httpStatus: null,
        durationMs,
        failureCategory: isPolicyBlock ? 'ssrf_policy_rejected' : 'invalid_destination',
        testStatus: isPolicyBlock ? 'ssrf_blocked' : 'invalid_webhook',
        errorMessage: scrubSlackSecrets(
          err instanceof Error ? err.message : 'Invalid Slack webhook URL.',
          params.webhookUrl
        ),
        retryAfterSeconds: null,
      };
    }

    const bodyJson = JSON.stringify(params.payload);

    try {
      const response = await safeHttpRequest(validated.canonicalUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          Accept: 'text/plain, application/json;q=0.5',
          'User-Agent': 'SoVaEye-SlackWebhookProvider/1.0.0',
        },
        body: bodyJson,
        timeoutMs: params.timeoutMs,
        maxResponseBytes: params.maxResponseBytes,
        truncateOnLimit: false,
        followRedirects: false,
        maxRedirects: 0,
        allowProtocolDowngrade: false,
        allowedDomains: Array.from(ALLOWED_SLACK_WEBHOOK_HOSTS),
        signal: params.signal,
        dnsResolver: this.dnsResolver,
        transport: this.transport,
      });

      const durationMs = Math.max(0, Date.now() - startedMs);
      const classified = classifySlackHttpResponse(
        response.statusCode,
        response.body
      );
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
        testStatus: classified.testStatus,
        errorMessage: classified.errorMessage
          ? scrubSlackSecrets(classified.errorMessage, validated.canonicalUrl)
          : null,
        retryAfterSeconds,
      };
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedMs);
      if (err instanceof SafeNetworkError) {
        const classified = classifySafeNetworkErrorForSlack(
          err,
          validated.canonicalUrl
        );
        return {
          success: false,
          httpStatus: null,
          durationMs,
          failureCategory: classified.failureCategory,
          testStatus: classified.testStatus,
          errorMessage: classified.errorMessage,
          retryAfterSeconds: null,
        };
      }
      return {
        success: false,
        httpStatus: null,
        durationMs,
        failureCategory: 'unknown_error',
        testStatus: 'network_error',
        errorMessage: 'Unexpected internal error while executing Slack webhook delivery.',
        retryAfterSeconds: null,
      };
    }
  }

  async sendConnectionTest(params: {
    webhookUrl: string;
    integrationName: string;
    channelLabel?: string | null;
    appBaseUrl?: string | null;
    timeoutMs: number;
    maxResponseBytes: number;
  }): Promise<
    DeliveryProviderResult & { readonly testStatus: SlackConnectionTestStatus }
  > {
    const testedAt = new Date().toISOString();
    const payload = buildConnectionTestSlackMessage({
      integrationName: params.integrationName,
      channelLabel: params.channelLabel,
      testedAt,
      appBaseUrl: params.appBaseUrl ?? this.defaultAppBaseUrl,
    });
    return this.postBlockKitPayload({
      webhookUrl: params.webhookUrl,
      payload,
      timeoutMs: params.timeoutMs,
      maxResponseBytes: params.maxResponseBytes,
    });
  }

  async deliver(request: DeliveryProviderRequest): Promise<DeliveryProviderResult> {
    const startedMs = Date.now();
    const integrationId = parseSlackLogicalDestination(request.destinationUrl);
    if (!integrationId) {
      return {
        success: false,
        httpStatus: null,
        durationMs: Math.max(0, Date.now() - startedMs),
        failureCategory: 'invalid_destination',
        errorMessage:
          'Invalid Slack integration destination reference (expected slack-integration://<id>).',
        retryAfterSeconds: null,
      };
    }

    let resolved;
    try {
      resolved = this.credentialResolver.resolveDecryptedWebhook(integrationId);
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedMs);
      if (err instanceof SecretVaultError) {
        return {
          success: false,
          httpStatus: null,
          durationMs,
          failureCategory: 'invalid_destination',
          errorMessage:
            'Slack webhook credential could not be decrypted because the server SecretVault key is missing, invalid, or mismatched.',
          retryAfterSeconds: null,
        };
      }
      return {
        success: false,
        httpStatus: null,
        durationMs,
        failureCategory: 'unknown_error',
        errorMessage: 'Failed to resolve encrypted Slack webhook configuration.',
        retryAfterSeconds: null,
      };
    }

    if (!resolved) {
      return {
        success: false,
        httpStatus: null,
        durationMs: Math.max(0, Date.now() - startedMs),
        failureCategory: 'invalid_destination',
        errorMessage: `Slack integration "${integrationId}" no longer exists.`,
        retryAfterSeconds: null,
      };
    }

    if (!resolved.enabled) {
      return {
        success: false,
        httpStatus: null,
        durationMs: Math.max(0, Date.now() - startedMs),
        failureCategory: 'worker_cancelled',
        errorMessage: `Slack integration "${resolved.name}" is disabled.`,
        retryAfterSeconds: null,
      };
    }

    let envelope: NormalizedEventEnvelope;
    try {
      envelope = JSON.parse(request.payloadJson) as NormalizedEventEnvelope;
    } catch {
      return {
        success: false,
        httpStatus: null,
        durationMs: Math.max(0, Date.now() - startedMs),
        failureCategory: 'invalid_payload',
        errorMessage: 'Persisted webhook event payload is not valid JSON.',
        retryAfterSeconds: null,
      };
    }

    const blockKitPayload = formatSlackMessageForEnvelope(envelope, {
      appBaseUrl: resolved.appBaseUrl ?? this.defaultAppBaseUrl,
      integrationName: resolved.name,
    });

    const result = await this.postBlockKitPayload({
      webhookUrl: resolved.webhookUrl,
      payload: blockKitPayload,
      timeoutMs: request.timeoutMs,
      maxResponseBytes: request.maxResponseBytes,
      signal: request.signal,
    });

    if (result.success) {
      this.credentialResolver.markDeliverySucceeded?.(
        integrationId,
        new Date().toISOString()
      );
    }

    return {
      success: result.success,
      httpStatus: result.httpStatus,
      durationMs: result.durationMs,
      failureCategory: result.failureCategory,
      errorMessage: result.errorMessage,
      retryAfterSeconds: result.retryAfterSeconds,
    };
  }
}
