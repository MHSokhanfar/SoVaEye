import {
  SafeNetworkError,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
} from '../../network/safeHttpClient.ts';
import type {
  AdapterPartialError,
  ConnectionValidationResult,
  InfrastructureAdapter,
  InfrastructureAssessmentContext,
  InfrastructureEvidence,
  InfrastructureExecutionResult,
  ValidationStageResult,
  VerifiedPlatformIdentity,
} from '../types.ts';
import type { NormalizeInfrastructureFindingInput } from '../normalizer.ts';
import { createInfrastructureEvidence } from '../evidence.ts';
import {
  HttpsRestTransport,
  exchangeOAuth2ClientCredentials,
} from '../transports/httpsRestTransport.ts';
import {
  buildAdapterVerificationStatus,
  buildEvidenceLinkedFindings,
  buildHttpsBaseUrl,
  collectOfflineSnapshotEvidence,
  makeExecutionFailure,
  makeValidationFailure,
  makeValidationSuccess,
  safeParseJsonObject,
  validateOfflineSnapshotStage,
} from './adapterHelpers.ts';

export interface SecurityProductAdapterOptions {
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
}

export type SupportedSecurityVendor =
  | 'crowdstrike_falcon'
  | 'microsoft_defender'
  | 'splunk'
  | 'elastic_security';

export const SUPPORTED_SECURITY_VENDORS: readonly SupportedSecurityVendor[] = [
  'crowdstrike_falcon',
  'microsoft_defender',
  'splunk',
  'elastic_security',
];

const SECURITY_VENDOR_SPECS: Readonly<
  Record<
    SupportedSecurityVendor,
    {
      readonly displayName: string;
      readonly tokenPath?: string;
      readonly identityPath: string;
      readonly endpoints: readonly { key: string; path: string }[];
    }
  >
> = {
  crowdstrike_falcon: {
    displayName: 'CrowdStrike Falcon API',
    tokenPath: '/oauth2/token',
    identityPath: '/sensors/queries/devices/v1?limit=1',
    endpoints: [
      { key: 'sensors', path: '/sensors/queries/devices/v1?limit=100' },
      { key: 'prevention_policies', path: '/policy/combined/prevention/v1?limit=50' },
    ],
  },
  microsoft_defender: {
    displayName: 'Microsoft Defender for Endpoint API',
    tokenPath: '/oauth2/v2.0/token',
    identityPath: '/api/machines?$top=1',
    endpoints: [
      { key: 'machines', path: '/api/machines?$top=100' },
      { key: 'alerts', path: '/api/alerts?$top=50' },
    ],
  },
  splunk: {
    displayName: 'Splunk Enterprise REST API',
    identityPath: '/services/server/info?output_mode=json',
    endpoints: [
      { key: 'server_info', path: '/services/server/info?output_mode=json' },
      { key: 'indexes', path: '/services/data/indexes?output_mode=json&count=50' },
      { key: 'saved_searches', path: '/services/saved/searches?output_mode=json&count=50' },
    ],
  },
  elastic_security: {
    displayName: 'Elastic Security / Fleet API',
    identityPath: '/_cluster/health',
    endpoints: [
      { key: 'cluster_health', path: '/_cluster/health' },
      { key: 'fleet_agents', path: '/api/fleet/agents?perPage=100' },
      { key: 'detection_rules', path: '/api/detection_engine/rules/_find?per_page=50' },
    ],
  },
};

function resolveSecurityVendor(profileVendor?: string, cfgVendor?: unknown): string {
  return String(profileVendor ?? cfgVendor ?? '').trim().toLowerCase();
}

function isSupportedSecurityVendor(v: string): v is SupportedSecurityVendor {
  return (SUPPORTED_SECURITY_VENDORS as readonly string[]).includes(v);
}

function evaluateSecurityProductFindings(params: {
  readonly assetId: string;
  readonly targetHost: string;
  readonly vendor: string;
  readonly collected: readonly { key: string; evidenceId: string; data: Record<string, unknown> }[];
}): NormalizeInfrastructureFindingInput[] {
  const findings: NormalizeInfrastructureFindingInput[] = [];

  for (const item of params.collected) {
    if (item.key === 'cluster_health' && String(item.data.status ?? '').toLowerCase() === 'red') {
      findings.push({
        assetId: params.assetId,
        platform: 'security_products',
        adapterId: 'security_product_audit',
        ruleId: 'SEC-BASE-ELASTIC-CLUSTER-RED',
        title: 'Elastic Security cluster health status is RED',
        category: 'SIEM Operational Health',
        severity: 'High',
        confidence: 'High',
        status: 'Confirmed',
        description:
          'Read-only /_cluster/health inspection reported cluster status RED, indicating unassigned primary shards and potential telemetry loss.',
        evidenceReferences: [item.evidenceId],
        remediationGuidance:
          'Investigate failed Elastic nodes and unassigned primary shards immediately to restore security telemetry ingestion.',
        complianceReferences: ['NIST SP 800-92'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-778'],
      });
    }

    if (item.key === 'prevention_policies') {
      const resources = Array.isArray(item.data.resources) ? item.data.resources : [];
      const disabled = resources.filter(
        (r) => r && typeof r === 'object' && (r as Record<string, unknown>).enabled === false
      );
      if (disabled.length > 0) {
        findings.push({
          assetId: params.assetId,
          platform: 'security_products',
          adapterId: 'security_product_audit',
          ruleId: 'SEC-BASE-EDR-POLICY-DISABLED',
          title: `${disabled.length} EDR prevention policy(ies) are disabled`,
          category: 'EDR Policy Coverage',
          severity: 'Medium',
          confidence: 'High',
          status: 'Confirmed',
          description: `Read-only CrowdStrike Falcon prevention policy inspection detected ${disabled.length} disabled prevention policy(ies).`,
          evidenceReferences: [item.evidenceId],
          remediationGuidance:
            'Review disabled prevention policies and ensure all active host groups are assigned to an enabled prevention baseline.',
          complianceReferences: ['CIS Controls v8 10.1'],
          affectedTarget: params.targetHost,
          cweIds: ['CWE-693'],
        });
      }
    }

    if (item.key === 'machines') {
      const machines = Array.isArray(item.data.value) ? item.data.value : [];
      const unhealthy = machines.filter(
        (m) =>
          m &&
          typeof m === 'object' &&
          String((m as Record<string, unknown>).healthStatus ?? '').toLowerCase() === 'inactive'
      );
      if (unhealthy.length > 0) {
        findings.push({
          assetId: params.assetId,
          platform: 'security_products',
          adapterId: 'security_product_audit',
          ruleId: 'SEC-BASE-INACTIVE-SENSORS',
          title: `${unhealthy.length} endpoint security sensor(s) reported Inactive`,
          category: 'EDR Sensor Coverage',
          severity: 'Medium',
          confidence: 'High',
          status: 'Confirmed',
          description: `Read-only Microsoft Defender machine telemetry reported ${unhealthy.length} inactive endpoint sensor(s).`,
          evidenceReferences: [item.evidenceId],
          remediationGuidance:
            'Investigate inactive endpoint sensors for tampering, network isolation, or decommissioned asset drift.',
          complianceReferences: ['CIS Controls v8 10.1'],
          affectedTarget: params.targetHost,
          cweIds: ['CWE-693'],
        });
      }
    }
  }

  return findings;
}

export function createSecurityProductAdapter(
  options: SecurityProductAdapterOptions = {}
): InfrastructureAdapter {
  const id = 'security_product_audit';

  return {
    id,
    displayName: 'Security Products & SIEM/EDR Adapter',
    description:
      'Read-only security tooling posture collector supporting CrowdStrike Falcon, Microsoft Defender, Splunk Enterprise, and Elastic Security APIs. Strictly read-only: never modifies policies, quarantines hosts, or deploys agents.',
    version: '1.0.0',
    platformFamily: 'security_products',
    supportedProducts: [
      'CrowdStrike Falcon (Read-Only OAuth2 REST API)',
      'Microsoft Defender for Endpoint (Read-Only OAuth2/Bearer REST API)',
      'Splunk Enterprise (Read-Only REST API /services/*)',
      'Elastic Security & Fleet (Read-Only REST API)',
    ],
    supportedVendors: [...SUPPORTED_SECURITY_VENDORS],
    supportedProtocols: [
      'CrowdStrike Falcon OAuth2 HTTPS REST',
      'Microsoft Defender HTTPS REST',
      'Splunk Enterprise HTTPS REST',
      'Elastic Security HTTPS REST',
      'Offline Snapshot',
    ],
    supportedConnectionMethods: ['https_rest', 'offline_snapshot'],
    requiredPermissions: [
      'CrowdStrike: Read-only Hosts:Read and Prevention Policies:Read API scopes',
      'Microsoft Defender: Machine.Read.All and Alert.Read.All read-only scopes',
      'Splunk / Elastic: Read-only monitoring/auditor role',
      'Zero containment, quarantine, policy-write, or agent-deployment permissions',
    ],
    capabilities: [
      {
        id: 'secprod_validate',
        name: 'Security Product API Auth & Health Validation',
        description:
          'Validates explicit vendor connector, TLS verification, OAuth2/API-key/Bearer authentication, and read-only health endpoint.',
        operation: 'validate_connection',
        readOnly: true,
        supportedMethods: ['https_rest', 'offline_snapshot'],
      },
      {
        id: 'secprod_collect_readonly',
        name: 'Read-Only Security Tooling Posture Collection',
        description:
          'Collects sensor coverage, prevention policies, SIEM cluster/index health, and detection rule inventory without modifying tooling.',
        operation: 'collect_readonly_metadata',
        readOnly: true,
        supportedMethods: ['https_rest', 'offline_snapshot'],
      },
    ],
    configurationSchema: {
      vendor: {
        type: 'enum',
        label: 'Security Product Vendor',
        description: 'Supported vendor connector (crowdstrike_falcon, microsoft_defender, splunk, elastic_security).',
        enum: [...SUPPORTED_SECURITY_VENDORS],
        default: 'elastic_security',
      },
    },
    requiredCredentialCategories: [
      'oauth2_client_credentials',
      'api_token',
      'api_key',
      'windows_username_password',
      'none',
    ],
    supportsReadOnly: true,
    implementationStatus: 'implemented',
    collectionLimitations: [
      'Supports CrowdStrike Falcon, Microsoft Defender, Splunk Enterprise, and Elastic Security only; other security products are explicitly reported as unsupported.',
      'Strictly read-only: never executes host isolation, quarantine, policy changes, or agent deployment.',
    ],
    verificationStatus: buildAdapterVerificationStatus({
      tier: 'mock_verified',
      supportedVendorVersions: [
        'CrowdStrike Falcon OAuth2 REST API v1 (unverified live)',
        'Microsoft Defender for Endpoint REST API (unverified live)',
        'Splunk Enterprise REST API /services/* (unverified live)',
        'Elastic Security / Fleet REST API 8.x+ (unverified live)',
      ],
    }),

    async validateConnection(
      context: InfrastructureAssessmentContext
    ): Promise<ConnectionValidationResult> {
      const stages: ValidationStageResult[] = [];

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return validateOfflineSnapshotStage(id, context, stages, 'Security Product Platform');
      }

      if (context.profile.connectionMethod !== 'https_rest') {
        stages.push({
          stage: 'configuration',
          status: 'failed',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "Security Product adapter requires 'https_rest' or 'offline_snapshot'.",
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'configuration',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "Security Product adapter requires 'https_rest' or 'offline_snapshot'.",
          executionStatus: 'unsupported',
          stages,
        });
      }

      const vendor = resolveSecurityVendor(context.profile.vendor, context.profile.adapterConfig?.vendor);
      if (!vendor || !isSupportedSecurityVendor(vendor)) {
        const msg = `Security product vendor '${vendor || '(none)'}' is unsupported. Supported vendors: ${SUPPORTED_SECURITY_VENDORS.join(', ')}.`;
        stages.push({ stage: 'configuration', status: 'failed', code: 'UNSUPPORTED_VENDOR', message: msg });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'configuration',
          code: 'UNSUPPORTED_VENDOR',
          message: msg,
          executionStatus: 'unsupported',
          stages,
        });
      }

      const spec = SECURITY_VENDOR_SPECS[vendor];
      stages.push({
        stage: 'configuration',
        status: 'passed',
        code: 'CONFIG_VALID',
        message: `Configured ${spec.displayName} over verified HTTPS.`,
      });

      const cred = context.credentialSecret;
      if (!cred || cred.category === 'none') {
        stages.push({
          stage: 'credential',
          status: 'failed',
          code: 'CREDENTIAL_REQUIRED',
          message: `${spec.displayName} requires a server-side read-only credential reference.`,
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'credential',
          code: 'CREDENTIAL_REQUIRED',
          message: 'Security product API credential reference is required.',
          executionStatus: 'configuration_valid',
          stages,
        });
      }
      stages.push({
        stage: 'credential',
        status: 'passed',
        code: 'CREDENTIAL_RESOLVED',
        message: `Resolved ${cred.category} credential in server memory.`,
      });

      const transport = new HttpsRestTransport({
        baseUrl: buildHttpsBaseUrl(context.profile.targetHost, context.profile.port),
        allowedDomains: [context.profile.authorizationScope],
        timeoutMs: context.profile.connectionTimeoutMs,
        credential: cred,
        signal: context.signal,
        dnsResolver: options.dnsResolver,
        transport: options.transport,
      });

      try {
        let extraHeaders: Record<string, string> = {};
        let skipDefaultAuth = false;
        if (cred.category === 'oauth2_client_credentials' && spec.tokenPath) {
          const tok = await exchangeOAuth2ClientCredentials({
            transport,
            tokenPath: spec.tokenPath,
            clientId: cred.username ?? '',
            clientSecret: cred.secretValue,
          });
          extraHeaders = { Authorization: `Bearer ${tok.accessToken}` };
          skipDefaultAuth = true;
        }

        const res = await transport.getReadOnly(spec.identityPath, { skipDefaultAuth, extraHeaders });
        const status = res.response.statusCode;
        stages.push({
          stage: 'reachability',
          status: 'passed',
          code: 'SECURITY_API_REACHABLE',
          message: `Reached ${spec.identityPath} over IP-pinned HTTPS (HTTP ${status}, ${res.latencyMs}ms).`,
          latencyMs: res.latencyMs,
        });

        if (status === 401) {
          stages.push({
            stage: 'authentication',
            status: 'failed',
            code: 'AUTHENTICATION_FAILED',
            message: `${spec.displayName} rejected authentication (HTTP 401).`,
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'authentication',
            code: 'AUTHENTICATION_FAILED',
            message: `${spec.displayName} authentication failed (HTTP 401).`,
            executionStatus: 'connection_failed',
            stages,
            latencyMs: res.latencyMs,
          });
        }
        if (status === 403) {
          stages.push({
            stage: 'authentication',
            status: 'passed',
            code: 'AUTHENTICATED_ACCESS_DENIED',
            message: 'Credentials accepted, but API denied read-only scope (HTTP 403).',
          });
          stages.push({
            stage: 'permissions',
            status: 'failed',
            code: 'INSUFFICIENT_PERMISSIONS',
            message: `${spec.displayName} denied read-only telemetry scope (HTTP 403).`,
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'permissions',
            code: 'INSUFFICIENT_PERMISSIONS',
            message: `Insufficient read-only permissions on ${spec.displayName} (HTTP 403).`,
            executionStatus: 'insufficient_evidence',
            stages,
            latencyMs: res.latencyMs,
          });
        }
        if (status < 200 || status >= 300) {
          stages.push({
            stage: 'permissions',
            status: 'failed',
            code: 'UNEXPECTED_HTTP_STATUS',
            message: `${spec.displayName} returned HTTP ${status}.`,
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'permissions',
            code: 'UNEXPECTED_HTTP_STATUS',
            message: `${spec.displayName} returned HTTP ${status}.`,
            executionStatus: 'connection_failed',
            stages,
            latencyMs: res.latencyMs,
          });
        }

        const parsed = safeParseJsonObject(res.response.body);
        if (!parsed) {
          stages.push({
            stage: 'platform_identification',
            status: 'failed',
            code: 'MALFORMED_RESPONSE',
            message: `${spec.displayName} returned malformed JSON.`,
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'platform_identification',
            code: 'MALFORMED_RESPONSE',
            message: `${spec.displayName} returned malformed JSON.`,
            executionStatus: 'connection_failed',
            stages,
            latencyMs: res.latencyMs,
          });
        }

        const identity: VerifiedPlatformIdentity = {
          platformFamily: 'security_products',
          product: spec.displayName,
          ...(typeof parsed.cluster_name === 'string'
            ? { version: parsed.cluster_name.slice(0, 64) }
            : {}),
          evidenceSource: `${vendor}_rest_api`,
        };

        stages.push({
          stage: 'authentication',
          status: 'passed',
          code: 'AUTHENTICATION_VERIFIED',
          message: `${spec.displayName} authenticated successfully.`,
        });
        stages.push({
          stage: 'platform_identification',
          status: 'passed',
          code: 'PLATFORM_IDENTIFIED',
          message: `Identified '${identity.product}'.`,
        });
        stages.push({
          stage: 'permissions',
          status: 'passed',
          code: 'READ_ONLY_ACCESS_CONFIRMED',
          message: 'Read-only security product API access confirmed.',
        });

        return makeValidationSuccess({
          adapterId: id,
          profileId: context.profile.id,
          code: 'CONNECTION_VALIDATED',
          message: `${spec.displayName} validated over IP-pinned HTTPS.`,
          executionStatus: 'authentication_successful',
          stages,
          latencyMs: res.latencyMs,
          platformIdentity: identity,
        });
      } catch (err) {
        const e = err as { code?: string; message?: string };
        const code = err instanceof SafeNetworkError ? err.code : e.code || 'CONNECTION_FAILED';
        const message =
          err instanceof SafeNetworkError
            ? err.publicMessage
            : e.message || 'Unable to connect to security product API.';
        const stage = code === 'AUTHENTICATION_FAILED' ? 'authentication' : 'reachability';
        stages.push({ stage, status: 'failed', code, message });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: stage,
          code,
          message,
          executionStatus: 'connection_failed',
          stages,
        });
      }
    },

    async collectEvidence(
      context: InfrastructureAssessmentContext
    ): Promise<InfrastructureExecutionResult> {
      const startedAt = new Date().toISOString();

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return collectOfflineSnapshotEvidence(id, context, startedAt, (data, evId) =>
          evaluateSecurityProductFindings({
            assetId: context.asset.id,
            targetHost: context.profile.targetHost,
            vendor: resolveSecurityVendor(context.profile.vendor, data.vendor) || 'security_offline',
            collected: [
              { key: 'cluster_health', evidenceId: evId, data },
              { key: 'prevention_policies', evidenceId: evId, data },
              { key: 'machines', evidenceId: evId, data },
            ],
          })
        );
      }

      const vendor = resolveSecurityVendor(context.profile.vendor, context.profile.adapterConfig?.vendor);
      if (!vendor || !isSupportedSecurityVendor(vendor)) {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'unsupported',
          errorCode: 'UNSUPPORTED_VENDOR',
          errorMessage: `Unsupported security product vendor '${vendor || '(none)'}'. Supported: ${SUPPORTED_SECURITY_VENDORS.join(', ')}.`,
        });
      }

      const cred = context.credentialSecret;
      if (!cred || cred.category === 'none') {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'configuration_valid',
          errorCode: 'CREDENTIAL_REQUIRED',
          errorMessage: 'Security product API collection requires a credential reference.',
        });
      }

      const spec = SECURITY_VENDOR_SPECS[vendor];
      const transport = new HttpsRestTransport({
        baseUrl: buildHttpsBaseUrl(context.profile.targetHost, context.profile.port),
        allowedDomains: [context.profile.authorizationScope],
        timeoutMs: context.profile.connectionTimeoutMs,
        credential: cred,
        signal: context.signal,
        dnsResolver: options.dnsResolver,
        transport: options.transport,
      });

      const knownSecrets = cred.secretValue ? [cred.secretValue] : [];
      const evidence: InfrastructureEvidence[] = [];
      const partialErrors: AdapterPartialError[] = [];
      const collected: Array<{ key: string; evidenceId: string; data: Record<string, unknown> }> = [];
      let extraHeaders: Record<string, string> = {};
      let skipDefaultAuth = false;

      if (cred.category === 'oauth2_client_credentials' && spec.tokenPath) {
        try {
          const tok = await exchangeOAuth2ClientCredentials({
            transport,
            tokenPath: spec.tokenPath,
            clientId: cred.username ?? '',
            clientSecret: cred.secretValue,
          });
          extraHeaders = { Authorization: `Bearer ${tok.accessToken}` };
          skipDefaultAuth = true;
          knownSecrets.push(tok.accessToken);
        } catch (err) {
          const e = err as { code?: string; message?: string };
          return makeExecutionFailure({
            adapterId: id,
            assetId: context.asset.id,
            startedAt,
            executionStatus: 'connection_failed',
            errorCode: e.code || 'AUTHENTICATION_FAILED',
            errorMessage: e.message || `${spec.displayName} OAuth2 authentication failed.`,
          });
        }
      }

      for (const ep of spec.endpoints) {
        if (context.signal.aborted) {
          return makeExecutionFailure({
            adapterId: id,
            assetId: context.asset.id,
            startedAt,
            executionStatus: 'connection_failed',
            errorCode: 'ABORTED',
            errorMessage: 'Security product read-only collection was cancelled.',
          });
        }
        try {
          const res = await transport.getReadOnly(ep.path, { skipDefaultAuth, extraHeaders });
          if (res.response.statusCode === 401) {
            return makeExecutionFailure({
              adapterId: id,
              assetId: context.asset.id,
              startedAt,
              executionStatus: 'connection_failed',
              errorCode: 'AUTHENTICATION_FAILED',
              errorMessage: `${spec.displayName} rejected authentication (HTTP 401).`,
            });
          }
          if (res.response.statusCode === 403) {
            partialErrors.push({
              code: 'INSUFFICIENT_PERMISSIONS',
              resource: ep.path,
              message: `Read-only access to ${ep.path} denied (HTTP 403).`,
              httpStatus: 403,
            });
            continue;
          }
          if (res.response.statusCode < 200 || res.response.statusCode >= 300) {
            partialErrors.push({
              code: 'HTTP_ERROR',
              resource: ep.path,
              message: `Endpoint ${ep.path} returned HTTP ${res.response.statusCode}.`,
              httpStatus: res.response.statusCode,
            });
            continue;
          }
          const parsed = safeParseJsonObject(res.response.body);
          if (!parsed) {
            partialErrors.push({
              code: 'MALFORMED_RESPONSE',
              resource: ep.path,
              message: `Endpoint ${ep.path} returned malformed JSON.`,
            });
            continue;
          }
          const ev = createInfrastructureEvidence({
            assetId: context.asset.id,
            adapterId: id,
            collectionMethod: 'https_rest',
            sourceType: 'api_response',
            evidenceType: `secprod_${vendor}_${ep.key}`,
            content: { vendor, resource: ep.key, data: parsed },
            sourceMetadata: { vendor, endpoint: ep.path, latencyMs: res.latencyMs },
            knownSecretsToScrub: knownSecrets,
          });
          evidence.push(ev);
          collected.push({ key: ep.key, evidenceId: ev.evidenceId, data: parsed });
        } catch (err) {
          if (err instanceof SafeNetworkError && (err.code === 'ABORTED' || err.code === 'REQUEST_TIMEOUT')) {
            return makeExecutionFailure({
              adapterId: id,
              assetId: context.asset.id,
              startedAt,
              executionStatus: 'connection_failed',
              errorCode: err.code,
              errorMessage: err.publicMessage,
              partialErrors,
            });
          }
          partialErrors.push({
            code: err instanceof SafeNetworkError ? err.code : 'CONNECTION_FAILED',
            resource: ep.path,
            message: err instanceof SafeNetworkError ? err.publicMessage : `Failed querying ${ep.path}.`,
          });
        }
      }

      if (evidence.length === 0) {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'insufficient_evidence',
          errorCode: partialErrors[0]?.code ?? 'INSUFFICIENT_EVIDENCE',
          errorMessage: 'No read-only security product evidence could be collected.',
          partialErrors,
        });
      }

      const findingInputs = evaluateSecurityProductFindings({
        assetId: context.asset.id,
        targetHost: context.profile.targetHost,
        vendor,
        collected,
      });
      const { findings, soVaEyeFindings } = buildEvidenceLinkedFindings(findingInputs, evidence);

      return {
        adapterId: id,
        assetId: context.asset.id,
        status: 'completed',
        executionStatus: partialErrors.length > 0 ? 'insufficient_evidence' : 'collection_successful',
        evidence,
        findings,
        soVaEyeFindings,
        platformIdentity: {
          platformFamily: 'security_products',
          product: spec.displayName,
          evidenceSource: `${vendor}_rest_api`,
        },
        ...(partialErrors.length > 0 ? { partialErrors } : {}),
        startedAt,
        completedAt: new Date().toISOString(),
      };
    },
  };
}
