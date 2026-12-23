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
  signAwsSigV4ReadOnlyRequest,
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

export interface CloudPostureAdapterOptions {
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
}

export type SupportedCloudProvider = 'aws' | 'azure' | 'gcp';

export const SUPPORTED_CLOUD_PROVIDERS: readonly SupportedCloudProvider[] = [
  'aws',
  'azure',
  'gcp',
];

function resolveCloudProvider(profileVendor?: string, cfgProvider?: unknown): string {
  return String(profileVendor ?? cfgProvider ?? '').trim().toLowerCase();
}

function isSupportedCloudProvider(v: string): v is SupportedCloudProvider {
  return (SUPPORTED_CLOUD_PROVIDERS as readonly string[]).includes(v);
}

function evaluateCloudFindings(params: {
  readonly assetId: string;
  readonly targetHost: string;
  readonly provider: string;
  readonly evidenceItems: readonly { key: string; evidenceId: string; data: Record<string, unknown> }[];
}): NormalizeInfrastructureFindingInput[] {
  const findings: NormalizeInfrastructureFindingInput[] = [];

  for (const item of params.evidenceItems) {
    const raw = JSON.stringify(item.data);

    // AWS root MFA check
    if (
      params.provider === 'aws' &&
      item.key === 'iam_summary' &&
      /"AccountMFAEnabled"\s*:\s*0\b/.test(raw)
    ) {
      findings.push({
        assetId: params.assetId,
        platform: 'cloud_platforms',
        adapterId: 'cloud_posture_audit',
        ruleId: 'CLD-BASE-AWS-ROOT-MFA-OFF',
        title: 'AWS account root user MFA is not enabled',
        category: 'Cloud IAM Posture',
        severity: 'Critical',
        confidence: 'High',
        status: 'Confirmed',
        description:
          'Read-only AWS IAM GetAccountSummary reported AccountMFAEnabled = 0 for the root account.',
        evidenceReferences: [item.evidenceId],
        remediationGuidance:
          'Enable hardware or FIDO2 MFA on the AWS root user immediately and avoid using root credentials for routine operations.',
        complianceReferences: ['CIS AWS Foundations Benchmark 1.5'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-308'],
      });
    }

    // Azure storage public blob access check
    if (
      params.provider === 'azure' &&
      item.key === 'storage_accounts' &&
      /"allowBlobPublicAccess"\s*:\s*true/i.test(raw)
    ) {
      findings.push({
        assetId: params.assetId,
        platform: 'cloud_platforms',
        adapterId: 'cloud_posture_audit',
        ruleId: 'CLD-BASE-AZURE-PUBLIC-BLOB',
        title: 'Azure Storage Account permits anonymous public blob access',
        category: 'Cloud Storage Exposure',
        severity: 'High',
        confidence: 'High',
        status: 'Confirmed',
        description:
          'Read-only Azure Resource Manager metadata inspection detected storage account(s) with allowBlobPublicAccess=true.',
        evidenceReferences: [item.evidenceId],
        remediationGuidance:
          'Set allowBlobPublicAccess to false on storage accounts unless explicitly approved for public static content.',
        complianceReferences: ['CIS Microsoft Azure Foundations Benchmark 3.7'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-284'],
      });
    }

    // GCP firewall overly broad ingress check
    if (
      params.provider === 'gcp' &&
      item.key === 'firewalls' &&
      /"0\.0\.0\.0\/0"/.test(raw) &&
      /"direction"\s*:\s*"INGRESS"/i.test(raw) &&
      /("22"|"3389")/.test(raw)
    ) {
      findings.push({
        assetId: params.assetId,
        platform: 'cloud_platforms',
        adapterId: 'cloud_posture_audit',
        ruleId: 'CLD-BASE-GCP-PUBLIC-ADMIN-INGRESS',
        title: 'GCP VPC firewall permits 0.0.0.0/0 ingress to administrative ports (SSH/RDP)',
        category: 'Cloud Network Security',
        severity: 'High',
        confidence: 'High',
        status: 'Confirmed',
        description:
          'Read-only GCP Compute firewall rule metadata shows INGRESS allowance from 0.0.0.0/0 to port 22 or 3389.',
        evidenceReferences: [item.evidenceId],
        remediationGuidance:
          'Restrict SSH/RDP ingress to Identity-Aware Proxy (IAP) or dedicated bastion CIDR ranges.',
        complianceReferences: ['CIS Google Cloud Platform Foundation Benchmark 3.6'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-284'],
      });
    }
  }

  return findings;
}

export function createCloudPostureAdapter(
  options: CloudPostureAdapterOptions = {}
): InfrastructureAdapter {
  const id = 'cloud_posture_audit';

  return {
    id,
    displayName: 'Cloud Platform Posture Adapter (AWS / Azure / GCP)',
    description:
      'Read-only cloud control-plane metadata collector supporting AWS (SigV4 HTTPS REST), Microsoft Azure (ARM HTTPS REST), and Google Cloud Platform (GCP HTTPS REST), strictly distinguishing missing permissions (HTTP 403) from misconfigured controls.',
    version: '1.0.0',
    platformFamily: 'cloud_platforms',
    supportedProducts: [
      'Amazon Web Services (STS, IAM, S3, CloudTrail Read-Only REST APIs)',
      'Microsoft Azure (ARM Subscriptions, Storage, NSGs, RBAC Read-Only REST APIs)',
      'Google Cloud Platform (Resource Manager, VPC Firewalls, Cloud Storage Read-Only REST APIs)',
    ],
    supportedVendors: [...SUPPORTED_CLOUD_PROVIDERS],
    supportedProtocols: [
      'AWS SigV4 Read-Only HTTPS REST',
      'Azure ARM HTTPS REST (OAuth2 / Bearer)',
      'GCP Control Plane HTTPS REST (Bearer)',
      'Offline Snapshot',
    ],
    supportedConnectionMethods: ['https_rest', 'offline_snapshot'],
    requiredPermissions: [
      'AWS: ReadOnlyAccess / SecurityAudit IAM permissions (sts:GetCallerIdentity, iam:GetAccountSummary, s3:ListAllMyBuckets, cloudtrail:DescribeTrails)',
      'Azure: Reader role on target subscription',
      'GCP: Viewer / Security Reviewer role on target project',
      'Zero write, provisioning, or data-plane object-read permissions requested',
    ],
    capabilities: [
      {
        id: 'cloud_validate',
        name: 'Cloud Control-Plane Auth & Scope Validation',
        description:
          'Validates explicit cloud provider connector, TLS endpoint, SigV4/OAuth2/Bearer auth, and read-only caller identity.',
        operation: 'validate_connection',
        readOnly: true,
        supportedMethods: ['https_rest', 'offline_snapshot'],
      },
      {
        id: 'cloud_collect_readonly',
        name: 'Read-Only Cloud Metadata Collection',
        description:
          'Collects bounded IAM, storage metadata, network/firewall, and logging posture without mutating cloud resources.',
        operation: 'collect_readonly_metadata',
        readOnly: true,
        supportedMethods: ['https_rest', 'offline_snapshot'],
      },
    ],
    configurationSchema: {
      vendor: {
        type: 'enum',
        label: 'Cloud Provider',
        description: 'Explicit supported cloud provider (aws, azure, gcp).',
        enum: [...SUPPORTED_CLOUD_PROVIDERS],
        default: 'aws',
      },
      region: {
        type: 'string',
        label: 'AWS Region (for AWS)',
        description: 'Target AWS region for SigV4 signing (default us-east-1).',
        default: 'us-east-1',
        maxLength: 32,
      },
      subscriptionId: {
        type: 'string',
        label: 'Azure Subscription ID (for Azure)',
        description: 'Target Azure subscription GUID for ARM read-only queries.',
        maxLength: 64,
      },
      projectId: {
        type: 'string',
        label: 'GCP Project ID (for GCP)',
        description: 'Target GCP project ID for control-plane read-only queries.',
        maxLength: 64,
      },
    },
    requiredCredentialCategories: ['api_token', 'api_key', 'oauth2_client_credentials', 'none'],
    supportsReadOnly: true,
    implementationStatus: 'implemented',
    collectionLimitations: [
      'Explicitly supports AWS, Azure, and GCP only; other cloud providers return unsupported.',
      'HTTP 403 responses from individual cloud services are recorded as INSUFFICIENT_PERMISSIONS partial errors rather than false-positive misconfigurations.',
      'Collects control-plane metadata only; never reads S3 object contents, Azure blob contents, or GCS file payloads.',
    ],
    verificationStatus: buildAdapterVerificationStatus({
      tier: 'mock_verified',
      supportedVendorVersions: [
        'AWS STS/IAM/S3/CloudTrail SigV4 HTTPS REST (unverified live)',
        'Microsoft Azure ARM 2022-12-01+ / 2023-05-01 (unverified live)',
        'Google Cloud Resource Manager v1 / Compute v1 / Storage v1 (unverified live)',
      ],
    }),

    async validateConnection(
      context: InfrastructureAssessmentContext
    ): Promise<ConnectionValidationResult> {
      const stages: ValidationStageResult[] = [];

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return validateOfflineSnapshotStage(id, context, stages, 'Cloud Platform');
      }

      if (context.profile.connectionMethod !== 'https_rest') {
        stages.push({
          stage: 'configuration',
          status: 'failed',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "Cloud Posture adapter requires 'https_rest' or 'offline_snapshot'.",
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'configuration',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "Cloud Posture adapter requires 'https_rest' or 'offline_snapshot'.",
          executionStatus: 'unsupported',
          stages,
        });
      }

      const provider = resolveCloudProvider(
        context.profile.vendor,
        context.profile.adapterConfig?.vendor
      );
      if (!provider || !isSupportedCloudProvider(provider)) {
        const msg = `Cloud provider '${provider || '(none)'}' is unsupported. Supported providers: ${SUPPORTED_CLOUD_PROVIDERS.join(', ')}.`;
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

      const baseUrl = buildHttpsBaseUrl(context.profile.targetHost, context.profile.port);
      stages.push({
        stage: 'configuration',
        status: 'passed',
        code: 'CONFIG_VALID',
        message: `Configured ${provider.toUpperCase()} read-only HTTPS control-plane connector.`,
      });

      const cred = context.credentialSecret;
      if (!cred || cred.category === 'none') {
        stages.push({
          stage: 'credential',
          status: 'failed',
          code: 'CREDENTIAL_REQUIRED',
          message: `${provider.toUpperCase()} control-plane validation requires a server-side credential reference.`,
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'credential',
          code: 'CREDENTIAL_REQUIRED',
          message: 'Cloud API credential reference is required.',
          executionStatus: 'configuration_valid',
          stages,
        });
      }
      stages.push({
        stage: 'credential',
        status: 'passed',
        code: 'CREDENTIAL_RESOLVED',
        message: `Resolved ${provider.toUpperCase()} credential (${cred.category}) in server memory.`,
      });

      const transport = new HttpsRestTransport({
        baseUrl,
        allowedDomains: [context.profile.authorizationScope],
        timeoutMs: context.profile.connectionTimeoutMs,
        credential: cred,
        signal: context.signal,
        dnsResolver: options.dnsResolver,
        transport: options.transport,
      });

      try {
        let res;
        let productLabel = '';

        if (provider === 'aws') {
          productLabel = 'Amazon Web Services (STS/IAM)';
          const region = String(context.profile.adapterConfig?.region || 'us-east-1');
          const accessKeyId = cred.username?.trim() || 'AKIA_CONFIGURED_KEY';
          const path = '/?Action=GetCallerIdentity&Version=2011-06-15';
          const targetUrl = new URL(path, baseUrl);
          const sigHeaders = signAwsSigV4ReadOnlyRequest({
            method: 'GET',
            url: targetUrl,
            region,
            service: 'sts',
            accessKeyId,
            secretAccessKey: cred.secretValue,
          });
          res = await transport.getReadOnly(path, {
            skipDefaultAuth: true,
            extraHeaders: { Accept: 'application/json', ...sigHeaders },
          });
        } else if (provider === 'azure') {
          productLabel = 'Microsoft Azure Resource Manager';
          let bearer = cred.secretValue;
          if (cred.category === 'oauth2_client_credentials') {
            const tenantId = String(context.profile.adapterConfig?.tenantId || 'common');
            const tok = await exchangeOAuth2ClientCredentials({
              transport,
              tokenPath: `/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`,
              clientId: cred.username ?? '',
              clientSecret: cred.secretValue,
              scope: 'https://management.azure.com/.default',
            });
            bearer = tok.accessToken;
          }
          res = await transport.getReadOnly('/subscriptions?api-version=2022-12-01', {
            skipDefaultAuth: true,
            extraHeaders: { Authorization: `Bearer ${bearer}` },
          });
        } else {
          productLabel = 'Google Cloud Platform';
          res = await transport.getReadOnly('/v1/projects?pageSize=1');
        }

        const status = res.response.statusCode;
        stages.push({
          stage: 'reachability',
          status: 'passed',
          code: 'CLOUD_API_REACHABLE',
          message: `Reached ${provider.toUpperCase()} HTTPS control-plane API (HTTP ${status}, ${res.latencyMs}ms).`,
          latencyMs: res.latencyMs,
        });

        if (status === 401) {
          stages.push({
            stage: 'authentication',
            status: 'failed',
            code: 'AUTHENTICATION_FAILED',
            message: `${productLabel} rejected credentials (HTTP 401).`,
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'authentication',
            code: 'AUTHENTICATION_FAILED',
            message: `${productLabel} authentication failed (HTTP 401).`,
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
            message: 'Credentials accepted, but cloud IAM policy denied read access (HTTP 403).',
          });
          stages.push({
            stage: 'permissions',
            status: 'failed',
            code: 'INSUFFICIENT_PERMISSIONS',
            message: `${productLabel} denied read-only metadata permission (HTTP 403).`,
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'permissions',
            code: 'INSUFFICIENT_PERMISSIONS',
            message: `Insufficient read-only cloud permissions on ${productLabel} (HTTP 403).`,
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
            message: `${productLabel} returned HTTP ${status}.`,
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'permissions',
            code: 'UNEXPECTED_HTTP_STATUS',
            message: `${productLabel} returned HTTP ${status}.`,
            executionStatus: 'connection_failed',
            stages,
            latencyMs: res.latencyMs,
          });
        }

        const identity: VerifiedPlatformIdentity = {
          platformFamily: 'cloud_platforms',
          product: productLabel,
          evidenceSource: `${provider}_control_plane_api`,
        };
        stages.push({
          stage: 'authentication',
          status: 'passed',
          code: 'AUTHENTICATION_VERIFIED',
          message: `${productLabel} read-only authentication succeeded.`,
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
          message: 'Read-only cloud control-plane metadata access confirmed.',
        });

        return makeValidationSuccess({
          adapterId: id,
          profileId: context.profile.id,
          code: 'CONNECTION_VALIDATED',
          message: `${productLabel} validated with read-only control-plane access.`,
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
            : e.message || 'Cloud control-plane validation failed.';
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
        return collectOfflineSnapshotEvidence(id, context, startedAt, (data, evId) => {
          const prov = resolveCloudProvider(context.profile.vendor, data.provider) || 'aws';
          return evaluateCloudFindings({
            assetId: context.asset.id,
            targetHost: context.profile.targetHost,
            provider: prov,
            evidenceItems: [
              { key: 'iam_summary', evidenceId: evId, data },
              { key: 'storage_accounts', evidenceId: evId, data },
              { key: 'firewalls', evidenceId: evId, data },
            ],
          });
        });
      }

      const provider = resolveCloudProvider(
        context.profile.vendor,
        context.profile.adapterConfig?.vendor
      );
      if (!provider || !isSupportedCloudProvider(provider)) {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'unsupported',
          errorCode: 'UNSUPPORTED_VENDOR',
          errorMessage: `Unsupported cloud provider '${provider || '(none)'}'. Supported: ${SUPPORTED_CLOUD_PROVIDERS.join(', ')}.`,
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
          errorMessage: 'Cloud posture collection requires a server-side credential reference.',
        });
      }

      const baseUrl = buildHttpsBaseUrl(context.profile.targetHost, context.profile.port);
      const transport = new HttpsRestTransport({
        baseUrl,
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
      const collectedForEval: Array<{ key: string; evidenceId: string; data: Record<string, unknown> }> = [];
      let bearerOverride: string | null = null;

      if (provider === 'azure' && cred.category === 'oauth2_client_credentials') {
        try {
          const tenantId = String(context.profile.adapterConfig?.tenantId || 'common');
          const tok = await exchangeOAuth2ClientCredentials({
            transport,
            tokenPath: `/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`,
            clientId: cred.username ?? '',
            clientSecret: cred.secretValue,
            scope: 'https://management.azure.com/.default',
          });
          bearerOverride = tok.accessToken;
          knownSecrets.push(tok.accessToken);
        } catch (err) {
          const e = err as { code?: string; message?: string };
          return makeExecutionFailure({
            adapterId: id,
            assetId: context.asset.id,
            startedAt,
            executionStatus: 'connection_failed',
            errorCode: e.code || 'AUTHENTICATION_FAILED',
            errorMessage: e.message || 'Azure OAuth2 token exchange failed.',
          });
        }
      }

      const region = String(context.profile.adapterConfig?.region || 'us-east-1');
      const subId = String(context.profile.adapterConfig?.subscriptionId || 'default-sub');
      const projectId = String(context.profile.adapterConfig?.projectId || 'default-project');

      const queries: Array<{ key: string; path: string; awsService?: string }> =
        provider === 'aws'
          ? [
              { key: 'caller_identity', path: '/?Action=GetCallerIdentity&Version=2011-06-15', awsService: 'sts' },
              { key: 'iam_summary', path: '/?Action=GetAccountSummary&Version=2010-05-08', awsService: 'iam' },
              { key: 's3_buckets', path: '/s3/buckets?max-buckets=100', awsService: 's3' },
              { key: 'cloudtrail', path: '/?Action=DescribeTrails&Version=2013-11-01', awsService: 'cloudtrail' },
            ]
          : provider === 'azure'
            ? [
                { key: 'subscriptions', path: '/subscriptions?api-version=2022-12-01' },
                {
                  key: 'storage_accounts',
                  path: `/subscriptions/${encodeURIComponent(subId)}/providers/Microsoft.Storage/storageAccounts?api-version=2023-01-01`,
                },
                {
                  key: 'network_security_groups',
                  path: `/subscriptions/${encodeURIComponent(subId)}/providers/Microsoft.Network/networkSecurityGroups?api-version=2023-05-01`,
                },
                {
                  key: 'role_assignments',
                  path: `/subscriptions/${encodeURIComponent(subId)}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01`,
                },
              ]
            : [
                { key: 'projects', path: '/v1/projects?pageSize=50' },
                { key: 'firewalls', path: `/compute/v1/projects/${encodeURIComponent(projectId)}/global/firewalls?maxResults=100` },
                { key: 'buckets', path: `/storage/v1/b?project=${encodeURIComponent(projectId)}&maxResults=100` },
              ];

      for (const q of queries) {
        if (context.signal.aborted) {
          return makeExecutionFailure({
            adapterId: id,
            assetId: context.asset.id,
            startedAt,
            executionStatus: 'connection_failed',
            errorCode: 'ABORTED',
            errorMessage: 'Cloud posture collection was cancelled.',
          });
        }
        try {
          let extraHeaders: Record<string, string> = {};
          let skipDefaultAuth = false;
          if (provider === 'aws') {
            skipDefaultAuth = true;
            extraHeaders = {
              Accept: 'application/json',
              ...signAwsSigV4ReadOnlyRequest({
                method: 'GET',
                url: new URL(q.path, baseUrl),
                region,
                service: q.awsService || 'sts',
                accessKeyId: cred.username?.trim() || 'AKIA_CONFIGURED_KEY',
                secretAccessKey: cred.secretValue,
              }),
            };
          } else if (bearerOverride) {
            skipDefaultAuth = true;
            extraHeaders = { Authorization: `Bearer ${bearerOverride}` };
          }

          const res = await transport.getReadOnly(q.path, { skipDefaultAuth, extraHeaders });
          if (res.response.statusCode === 401) {
            return makeExecutionFailure({
              adapterId: id,
              assetId: context.asset.id,
              startedAt,
              executionStatus: 'connection_failed',
              errorCode: 'AUTHENTICATION_FAILED',
              errorMessage: `${provider.toUpperCase()} API rejected authentication (HTTP 401).`,
            });
          }
          if (res.response.statusCode === 403) {
            partialErrors.push({
              code: 'INSUFFICIENT_PERMISSIONS',
              resource: q.path,
              message: `Missing read-only permission for ${q.key} (HTTP 403); not treated as a control misconfiguration.`,
              httpStatus: 403,
            });
            continue;
          }
          if (res.response.statusCode < 200 || res.response.statusCode >= 300) {
            partialErrors.push({
              code: 'HTTP_ERROR',
              resource: q.path,
              message: `Cloud API ${q.key} returned HTTP ${res.response.statusCode}.`,
              httpStatus: res.response.statusCode,
            });
            continue;
          }
          const parsed = safeParseJsonObject(res.response.body);
          if (!parsed) {
            partialErrors.push({
              code: 'MALFORMED_RESPONSE',
              resource: q.path,
              message: `Cloud API ${q.key} returned malformed JSON.`,
            });
            continue;
          }
          const ev = createInfrastructureEvidence({
            assetId: context.asset.id,
            adapterId: id,
            collectionMethod: 'https_rest',
            sourceType: 'api_response',
            evidenceType: `cloud_${provider}_${q.key}`,
            content: { provider, resource: q.key, data: parsed },
            sourceMetadata: { provider, resource: q.key, latencyMs: res.latencyMs },
            knownSecretsToScrub: knownSecrets,
          });
          evidence.push(ev);
          collectedForEval.push({ key: q.key, evidenceId: ev.evidenceId, data: parsed });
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
            resource: q.path,
            message: err instanceof SafeNetworkError ? err.publicMessage : `Failed querying ${q.key}.`,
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
          errorMessage: `No ${provider.toUpperCase()} control-plane metadata could be collected with current permissions.`,
          partialErrors,
        });
      }

      const findingInputs = evaluateCloudFindings({
        assetId: context.asset.id,
        targetHost: context.profile.targetHost,
        provider,
        evidenceItems: collectedForEval,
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
          platformFamily: 'cloud_platforms',
          product:
            provider === 'aws'
              ? 'Amazon Web Services'
              : provider === 'azure'
                ? 'Microsoft Azure'
                : 'Google Cloud Platform',
          evidenceSource: `${provider}_control_plane_api`,
        },
        ...(partialErrors.length > 0 ? { partialErrors } : {}),
        startedAt,
        completedAt: new Date().toISOString(),
      };
    },
  };
}
