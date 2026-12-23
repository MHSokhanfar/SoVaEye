import {
  SafeNetworkError,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
} from '../../network/safeHttpClient.ts';
import type {
  ConnectionValidationResult,
  InfrastructureAdapter,
  InfrastructureAssessmentContext,
  InfrastructureExecutionResult,
  ValidationStageResult,
  VerifiedPlatformIdentity,
} from '../types.ts';
import { createInfrastructureEvidence } from '../evidence.ts';
import { HttpsRestTransport } from '../transports/httpsRestTransport.ts';
import { buildAdapterVerificationStatus } from './adapterHelpers.ts';

export interface HttpsRestBaselineAdapterOptions {
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
}

function buildTargetUrl(host: string, port?: number, basePath?: string): string {
  const cleanHost = host.trim();
  if (/^https?:\/\//i.test(cleanHost)) {
    const parsed = new URL(cleanHost);
    if (basePath && (!parsed.pathname || parsed.pathname === '/')) {
      parsed.pathname = basePath.startsWith('/') ? basePath : `/${basePath}`;
    }
    return parsed.toString();
  }
  const formattedHost = cleanHost.includes(':') && !cleanHost.startsWith('[')
    ? `[${cleanHost}]`
    : cleanHost;
  const portSuffix = port && port !== 443 ? `:${port}` : '';
  const pathPart = basePath ? (basePath.startsWith('/') ? basePath : `/${basePath}`) : '/';
  return `https://${formattedHost}${portSuffix}${pathPart}`;
}

function extractTrustworthyPlatformIdentity(
  profilePlatform: InfrastructureAssessmentContext['profile']['platformFamily'],
  headers: Record<string, string>,
  body: string,
  contentType: string
): VerifiedPlatformIdentity | null {
  if (contentType.toLowerCase().includes('application/json') && body.trim().startsWith('{')) {
    try {
      const parsed = JSON.parse(body) as Record<string, unknown>;
      const product =
        typeof parsed.product === 'string'
          ? parsed.product.trim()
          : typeof parsed.platform === 'string'
            ? parsed.platform.trim()
            : typeof parsed.service === 'string'
              ? parsed.service.trim()
              : '';
      const version =
        typeof parsed.version === 'string'
          ? parsed.version.trim()
          : typeof parsed.gitVersion === 'string'
            ? parsed.gitVersion.trim()
            : undefined;
      if (product) {
        return {
          platformFamily: profilePlatform,
          product: product.slice(0, 120),
          ...(version ? { version: version.slice(0, 64) } : {}),
          evidenceSource: 'verified_json_metadata',
        };
      }
    } catch {
      // Do not fabricate identity from malformed JSON
    }
  }

  const serverHeader = headers['server']?.trim();
  if (serverHeader) {
    return {
      platformFamily: profilePlatform,
      product: serverHeader.slice(0, 120),
      evidenceSource: 'http_server_header',
    };
  }

  return null;
}

export function createHttpsRestBaselineAdapter(
  options: HttpsRestBaselineAdapterOptions = {}
): InfrastructureAdapter {
  return {
    id: 'https_rest_baseline',
    displayName: 'HTTPS / REST Infrastructure API Adapter',
    description:
      'Foundational read-only HTTPS/REST adapter routed strictly through SoVaEye IP-pinned safe networking for API-driven infrastructure endpoints.',
    version: '1.0.0',
    platformFamily: 'cloud_platforms',
    supportedProducts: [
      'REST-enabled Infrastructure Management APIs (HTTPS)',
      'Cloud Control Plane Read-Only Metadata Endpoints',
    ],
    supportedVendors: ['generic_https_rest'],
    supportedProtocols: ['HTTPS/1.1+ (TLS 1.2+ verified, IP-pinned)'],
    supportedConnectionMethods: ['https_rest'],
    requiredPermissions: [
      'Read-only API metadata access (GET/HEAD)',
      'Valid TLS certificate chain on target HTTPS endpoint',
    ],
    capabilities: [
      {
        id: 'https_rest_validate',
        name: 'Staged HTTPS Connection Validation',
        description:
          'Validates configuration, credentials, IP-pinned network reachability, authentication status, verifiable platform headers/JSON, and read-only access.',
        operation: 'validate_connection',
        readOnly: true,
        supportedMethods: ['https_rest'],
      },
      {
        id: 'https_rest_readonly_metadata',
        name: 'Read-Only API Metadata Collection',
        description:
          'Collects bounded, secret-scrubbed read-only HTTPS API metadata snapshots with SHA-256 integrity digests.',
        operation: 'collect_readonly_metadata',
        readOnly: true,
        supportedMethods: ['https_rest'],
      },
    ],
    configurationSchema: {
      basePath: {
        type: 'string',
        label: 'Read-Only Health / Metadata Path',
        description: 'Relative HTTPS endpoint path queried with a read-only GET request.',
        default: '/',
        maxLength: 256,
        placeholder: '/api/v1/status',
      },
    },
    requiredCredentialCategories: ['api_token', 'api_key', 'none'],
    supportsReadOnly: true,
    implementationStatus: 'implemented',
    collectionLimitations: [
      'Collects generic read-only HTTP metadata and bounded JSON/text preview from the configured path.',
      'Requires public/authorized DNS resolution and valid CA-signed TLS certificates.',
    ],
    verificationStatus: buildAdapterVerificationStatus({
      tier: 'mock_verified',
      supportedVendorVersions: ['Generic HTTPS/1.1+ JSON REST APIs (TLS 1.2+ target; live vendor unverified)'],
    }),

    async validateConnection(
      context: InfrastructureAssessmentContext
    ): Promise<ConnectionValidationResult> {
      const timestamp = new Date().toISOString();
      const stages: ValidationStageResult[] = [];

      // Stage 1: Configuration validation
      if (context.profile.connectionMethod !== 'https_rest') {
        stages.push({
          stage: 'configuration',
          status: 'failed',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "HTTPS/REST adapter requires connection method 'https_rest'.",
        });
        return {
          success: false,
          overallStatus: 'failed',
          failedStage: 'configuration',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "HTTPS/REST adapter requires connection method 'https_rest'.",
          latencyMs: null,
          platformIdentity: null,
          stages,
          timestamp,
          profileId: context.profile.id,
          adapterId: 'https_rest_baseline',
        };
      }

      if (!context.profile.tlsSettings.verifyCertificates) {
        stages.push({
          stage: 'configuration',
          status: 'failed',
          code: 'TLS_VERIFICATION_REQUIRED',
          message: 'TLS certificate verification cannot be disabled for HTTPS/REST infrastructure connections.',
        });
        return {
          success: false,
          overallStatus: 'failed',
          failedStage: 'configuration',
          code: 'TLS_VERIFICATION_REQUIRED',
          message: 'TLS certificate verification cannot be disabled.',
          latencyMs: null,
          platformIdentity: null,
          stages,
          timestamp,
          profileId: context.profile.id,
          adapterId: 'https_rest_baseline',
        };
      }

      let baseUrl: string;
      try {
        baseUrl = buildTargetUrl(
          context.profile.targetHost,
          context.profile.port,
          context.profile.basePath
        );
        const parsed = new URL(baseUrl);
        if (parsed.protocol !== 'https:') {
          throw new Error('HTTPS required');
        }
      } catch {
        stages.push({
          stage: 'configuration',
          status: 'failed',
          code: 'INVALID_ENDPOINT_CONFIGURATION',
          message: 'Target host configuration must resolve to a valid https:// endpoint.',
        });
        return {
          success: false,
          overallStatus: 'failed',
          failedStage: 'configuration',
          code: 'INVALID_ENDPOINT_CONFIGURATION',
          message: 'Target host configuration must resolve to a valid https:// endpoint.',
          latencyMs: null,
          platformIdentity: null,
          stages,
          timestamp,
          profileId: context.profile.id,
          adapterId: 'https_rest_baseline',
        };
      }

      stages.push({
        stage: 'configuration',
        status: 'passed',
        code: 'CONFIG_VALID',
        message: 'HTTPS endpoint, timeout, and TLS verification settings passed validation.',
      });

      // Stage 2: Credential validation
      const cred = context.credentialSecret;
      if (
        cred &&
        cred.category !== 'api_token' &&
        cred.category !== 'api_key' &&
        cred.category !== 'none'
      ) {
        stages.push({
          stage: 'credential',
          status: 'failed',
          code: 'UNSUPPORTED_CREDENTIAL_TYPE',
          message: `Credential category '${cred.category}' is not supported by HTTPS/REST baseline adapter.`,
        });
        return {
          success: false,
          overallStatus: 'failed',
          failedStage: 'credential',
          code: 'UNSUPPORTED_CREDENTIAL_TYPE',
          message: `Credential category '${cred.category}' is not supported by this adapter.`,
          latencyMs: null,
          platformIdentity: null,
          stages,
          timestamp,
          profileId: context.profile.id,
          adapterId: 'https_rest_baseline',
        };
      }

      stages.push({
        stage: 'credential',
        status: 'passed',
        code: cred && cred.category !== 'none' ? 'CREDENTIAL_RESOLVED' : 'NO_CREDENTIAL_REQUIRED',
        message:
          cred && cred.category !== 'none'
            ? `Authorized credential reference (${cred.category}) resolved in server memory.`
            : 'Profile configured for unauthenticated read-only HTTPS endpoint validation.',
      });

      // Stage 3: Safe IP-pinned network reachability
      const transport = new HttpsRestTransport({
        baseUrl,
        allowedDomains: [context.profile.authorizationScope],
        timeoutMs: context.profile.connectionTimeoutMs,
        credential: cred,
        signal: context.signal,
        dnsResolver: options.dnsResolver,
        transport: options.transport,
      });

      let reqResult;
      try {
        reqResult = await transport.getReadOnly();
      } catch (err) {
        const safeCode = err instanceof SafeNetworkError ? err.code : 'CONNECTION_FAILED';
        const safeMsg =
          err instanceof SafeNetworkError
            ? err.publicMessage
            : 'Unable to reach target HTTPS endpoint through safe networking.';
        stages.push({
          stage: 'reachability',
          status: 'failed',
          code: safeCode,
          message: safeMsg,
        });
        return {
          success: false,
          overallStatus: 'failed',
          failedStage: 'reachability',
          code: safeCode,
          message: safeMsg,
          latencyMs: null,
          platformIdentity: null,
          stages,
          timestamp,
          profileId: context.profile.id,
          adapterId: 'https_rest_baseline',
        };
      }

      stages.push({
        stage: 'reachability',
        status: 'passed',
        code: 'REACHABLE_PINNED_HTTPS',
        message: `IP-pinned HTTPS request completed with HTTP ${reqResult.response.statusCode}.`,
        latencyMs: reqResult.latencyMs,
      });

      // Stage 4: Authentication verification (never equate TCP/HTTP reachability with auth success)
      const status = reqResult.response.statusCode;
      if (status === 401) {
        stages.push({
          stage: 'authentication',
          status: 'failed',
          code: 'AUTHENTICATION_FAILED',
          message: 'Remote HTTPS API rejected authentication (HTTP 401 Unauthorized).',
        });
        return {
          success: false,
          overallStatus: 'failed',
          failedStage: 'authentication',
          code: 'AUTHENTICATION_FAILED',
          message: 'Remote HTTPS API rejected authentication (HTTP 401 Unauthorized).',
          latencyMs: reqResult.latencyMs,
          platformIdentity: null,
          stages,
          timestamp,
          profileId: context.profile.id,
          adapterId: 'https_rest_baseline',
        };
      }

      const hasActiveCredential = Boolean(cred && cred.category !== 'none');
      if (status >= 200 && status < 300 && hasActiveCredential) {
        stages.push({
          stage: 'authentication',
          status: 'passed',
          code: 'AUTHENTICATION_VERIFIED',
          message: 'Authenticated read-only HTTPS request accepted by remote API.',
        });
      } else if (status === 403 && hasActiveCredential) {
        stages.push({
          stage: 'authentication',
          status: 'passed',
          code: 'AUTHENTICATED_ACCESS_DENIED',
          message: 'Credentials were accepted, but the remote API denied access (HTTP 403).',
        });
      } else {
        stages.push({
          stage: 'authentication',
          status: 'unverified',
          code: 'AUTHENTICATION_NOT_VERIFIED',
          message: hasActiveCredential
            ? `Endpoint returned HTTP ${status}; authentication could not be confirmed.`
            : 'No credential was supplied; endpoint authentication was not verified.',
        });
      }

      // Stage 5: Platform identification (only when trustworthy evidence exists)
      const identity = extractTrustworthyPlatformIdentity(
        context.profile.platformFamily,
        reqResult.response.headers,
        reqResult.response.body,
        reqResult.response.contentType
      );
      if (identity) {
        stages.push({
          stage: 'platform_identification',
          status: 'passed',
          code: 'PLATFORM_IDENTIFIED',
          message: `Identified '${identity.product}'${identity.version ? ` (${identity.version})` : ''} from ${identity.evidenceSource}.`,
        });
      } else {
        stages.push({
          stage: 'platform_identification',
          status: 'unverified',
          code: 'PLATFORM_UNVERIFIED',
          message:
            'Remote endpoint did not expose trustworthy platform or product version metadata.',
        });
      }

      // Stage 6: Permission validation
      if (status === 403) {
        stages.push({
          stage: 'permissions',
          status: 'failed',
          code: 'INSUFFICIENT_PERMISSIONS',
          message: 'Remote API returned HTTP 403 Forbidden for read-only metadata request.',
        });
        return {
          success: false,
          overallStatus: 'failed',
          executionStatus: 'insufficient_evidence',
          failedStage: 'permissions',
          code: 'INSUFFICIENT_PERMISSIONS',
          message: 'Insufficient read-only permissions on target HTTPS API (HTTP 403).',
          latencyMs: reqResult.latencyMs,
          platformIdentity: identity,
          stages,
          timestamp,
          profileId: context.profile.id,
          adapterId: 'https_rest_baseline',
        };
      }

      if (status === 429) {
        stages.push({
          stage: 'permissions',
          status: 'failed',
          code: 'RATE_LIMITED',
          message: 'Remote HTTPS API rate-limited the read-only request (HTTP 429 Too Many Requests).',
        });
        return {
          success: false,
          overallStatus: 'failed',
          executionStatus: 'connection_failed',
          failedStage: 'permissions',
          code: 'RATE_LIMITED',
          message: 'Remote HTTPS API rate-limited the read-only validation request (HTTP 429). Retry after backoff.',
          latencyMs: reqResult.latencyMs,
          platformIdentity: identity,
          stages,
          timestamp,
          profileId: context.profile.id,
          adapterId: 'https_rest_baseline',
        };
      }

      const permissionsPassed = status >= 200 && status < 300;
      stages.push({
        stage: 'permissions',
        status: permissionsPassed ? 'passed' : 'failed',
        code: permissionsPassed ? 'READ_ONLY_ACCESS_CONFIRMED' : 'UNEXPECTED_HTTP_STATUS',
        message: permissionsPassed
          ? 'Read-only HTTPS GET access confirmed.'
          : `Read-only request returned HTTP ${status}; expected 2xx response.`,
      });

      return {
        success: permissionsPassed,
        overallStatus: permissionsPassed ? 'passed' : 'failed',
        executionStatus: permissionsPassed
          ? hasActiveCredential
            ? 'authentication_successful'
            : 'connection_successful'
          : 'connection_failed',
        failedStage: permissionsPassed ? null : 'permissions',
        code: permissionsPassed ? 'CONNECTION_VALIDATED' : 'UNEXPECTED_HTTP_STATUS',
        message: permissionsPassed
          ? 'HTTPS/REST connection validated through IP-pinned safe networking.'
          : `Endpoint reachable, but read-only validation returned HTTP ${status}.`,
        latencyMs: reqResult.latencyMs,
        platformIdentity: identity,
        stages,
        timestamp,
        profileId: context.profile.id,
        adapterId: 'https_rest_baseline',
      };
    },

    async collectEvidence(
      context: InfrastructureAssessmentContext
    ): Promise<InfrastructureExecutionResult> {
      const startedAt = new Date().toISOString();
      const baseUrl = buildTargetUrl(
        context.profile.targetHost,
        context.profile.port,
        context.profile.basePath
      );

      const transport = new HttpsRestTransport({
        baseUrl,
        allowedDomains: [context.profile.authorizationScope],
        timeoutMs: context.profile.connectionTimeoutMs,
        credential: context.credentialSecret,
        signal: context.signal,
        dnsResolver: options.dnsResolver,
        transport: options.transport,
      });

      try {
        const reqResult = await transport.getReadOnly();
        const statusCode = reqResult.response.statusCode;
        if (statusCode === 401) {
          return {
            adapterId: 'https_rest_baseline',
            assetId: context.asset.id,
            status: 'failed',
            executionStatus: 'connection_failed',
            evidence: [],
            findings: [],
            soVaEyeFindings: [],
            startedAt,
            completedAt: new Date().toISOString(),
            errorCode: 'AUTHENTICATION_FAILED',
            errorMessage: 'Remote HTTPS API rejected authentication (HTTP 401 Unauthorized).',
          };
        }
        if (statusCode === 403) {
          return {
            adapterId: 'https_rest_baseline',
            assetId: context.asset.id,
            status: 'failed',
            executionStatus: 'insufficient_evidence',
            evidence: [],
            findings: [],
            soVaEyeFindings: [],
            startedAt,
            completedAt: new Date().toISOString(),
            errorCode: 'INSUFFICIENT_PERMISSIONS',
            errorMessage: 'Insufficient read-only permissions on target HTTPS API (HTTP 403 Forbidden).',
          };
        }
        if (statusCode === 429) {
          return {
            adapterId: 'https_rest_baseline',
            assetId: context.asset.id,
            status: 'failed',
            executionStatus: 'connection_failed',
            evidence: [],
            findings: [],
            soVaEyeFindings: [],
            startedAt,
            completedAt: new Date().toISOString(),
            errorCode: 'RATE_LIMITED',
            errorMessage: 'Remote HTTPS API rate-limited read-only collection (HTTP 429 Too Many Requests).',
          };
        }
        if (statusCode < 200 || statusCode >= 300) {
          return {
            adapterId: 'https_rest_baseline',
            assetId: context.asset.id,
            status: 'failed',
            executionStatus: 'connection_failed',
            evidence: [],
            findings: [],
            soVaEyeFindings: [],
            startedAt,
            completedAt: new Date().toISOString(),
            errorCode: 'UNEXPECTED_HTTP_STATUS',
            errorMessage: `Remote HTTPS API returned unexpected HTTP ${statusCode} during read-only collection.`,
          };
        }

        const knownSecrets = context.credentialSecret?.secretValue
          ? [context.credentialSecret.secretValue]
          : [];
        const identity = extractTrustworthyPlatformIdentity(
          context.profile.platformFamily,
          reqResult.response.headers,
          reqResult.response.body,
          reqResult.response.contentType
        );

        const evidenceItem = createInfrastructureEvidence({
          assetId: context.asset.id,
          adapterId: 'https_rest_baseline',
          collectionMethod: 'https_rest',
          sourceType: 'api_response',
          evidenceType: 'https_readonly_metadata',
          content: {
            statusCode: reqResult.response.statusCode,
            contentType: reqResult.response.contentType,
            headers: reqResult.response.headers,
            bodyPreview: reqResult.response.body.slice(0, 4096),
            truncated: reqResult.response.truncated,
          },
          sourceMetadata: {
            url: reqResult.response.url,
            latencyMs: reqResult.latencyMs,
          },
          knownSecretsToScrub: knownSecrets,
        });

        return {
          adapterId: 'https_rest_baseline',
          assetId: context.asset.id,
          status: 'completed',
          executionStatus: 'collection_successful',
          evidence: [evidenceItem],
          findings: [],
          soVaEyeFindings: [],
          platformIdentity: identity,
          startedAt,
          completedAt: new Date().toISOString(),
        };
      } catch (err) {
        return {
          adapterId: 'https_rest_baseline',
          assetId: context.asset.id,
          status: 'failed',
          executionStatus: 'connection_failed',
          evidence: [],
          findings: [],
          soVaEyeFindings: [],
          startedAt,
          completedAt: new Date().toISOString(),
          errorCode: err instanceof SafeNetworkError ? err.code : 'COLLECTION_FAILED',
          errorMessage:
            err instanceof SafeNetworkError
              ? err.publicMessage
              : 'Read-only HTTPS evidence collection failed.',
        };
      }
    },
  };
}
