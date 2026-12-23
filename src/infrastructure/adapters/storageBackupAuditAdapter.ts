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
import { HttpsRestTransport } from '../transports/httpsRestTransport.ts';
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

export interface StorageBackupAuditAdapterOptions {
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
}

export type SupportedStorageVendor = 'netapp_ontap' | 'veeam_bdr' | 'pure_storage';

export const SUPPORTED_STORAGE_VENDORS: readonly SupportedStorageVendor[] = [
  'netapp_ontap',
  'veeam_bdr',
  'pure_storage',
];

const STORAGE_VENDOR_SPECS: Readonly<
  Record<
    SupportedStorageVendor,
    {
      readonly displayName: string;
      readonly identityPath: string;
      readonly endpoints: readonly { key: string; path: string }[];
    }
  >
> = {
  netapp_ontap: {
    displayName: 'NetApp ONTAP REST API',
    identityPath: '/api/cluster',
    endpoints: [
      { key: 'cluster', path: '/api/cluster' },
      { key: 'aggregates', path: '/api/storage/aggregates?max_records=100' },
      { key: 'nfs_exports', path: '/api/protocols/nfs/export-policies?max_records=100' },
      { key: 'cifs_shares', path: '/api/protocols/cifs/shares?max_records=100' },
      { key: 'snapshot_policies', path: '/api/storage/snapshot-policies?max_records=100' },
      { key: 'security_audit', path: '/api/security/audit' },
    ],
  },
  veeam_bdr: {
    displayName: 'Veeam Backup & Replication REST API',
    identityPath: '/api/v1/serverInfo',
    endpoints: [
      { key: 'server_info', path: '/api/v1/serverInfo' },
      { key: 'repositories', path: '/api/v1/backupInfrastructure/repositories?limit=100' },
      { key: 'jobs', path: '/api/v1/jobs?limit=100' },
      { key: 'sessions', path: '/api/v1/sessions?limit=50' },
    ],
  },
  pure_storage: {
    displayName: 'Pure Storage FlashArray REST API',
    identityPath: '/api/2.26/arrays',
    endpoints: [
      { key: 'arrays', path: '/api/2.26/arrays' },
      { key: 'volumes', path: '/api/2.26/volumes?limit=100' },
      { key: 'protection_groups', path: '/api/2.26/protection-groups?limit=100' },
      { key: 'audit', path: '/api/2.26/audit?limit=50' },
    ],
  },
};

function resolveStorageVendor(profileVendor?: string, cfgVendor?: unknown): string {
  return String(profileVendor ?? cfgVendor ?? '').trim().toLowerCase();
}

function isSupportedStorageVendor(v: string): v is SupportedStorageVendor {
  return (SUPPORTED_STORAGE_VENDORS as readonly string[]).includes(v);
}

function evaluateStorageFindings(params: {
  readonly assetId: string;
  readonly targetHost: string;
  readonly vendor: string;
  readonly collected: readonly { key: string; evidenceId: string; data: Record<string, unknown> }[];
}): NormalizeInfrastructureFindingInput[] {
  const findings: NormalizeInfrastructureFindingInput[] = [];

  for (const item of params.collected) {
    const raw = JSON.stringify(item.data);

    if (
      item.key === 'repositories' &&
      (/"makeRecentBackupsImmutable"\s*:\s*false/i.test(raw) ||
        /"immutable"\s*:\s*false/i.test(raw))
    ) {
      findings.push({
        assetId: params.assetId,
        platform: 'storage_backup',
        adapterId: 'storage_backup_audit',
        ruleId: 'STR-BASE-BACKUP-NOT-IMMUTABLE',
        title: 'Backup repository does not enforce immutability',
        category: 'Backup Ransomware Resilience',
        severity: 'High',
        confidence: 'High',
        status: 'Confirmed',
        description:
          'Read-only backup repository metadata indicates immutability protection is disabled on one or more backup repositories.',
        evidenceReferences: [item.evidenceId],
        remediationGuidance:
          'Enable hardened Linux repository immutability or Object Lock (WORM) retention on primary and offsite backup repositories.',
        complianceReferences: ['NIST SP 800-209', 'CISA Ransomware Guide'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-693'],
      });
    }

    if (
      item.key === 'security_audit' &&
      /"enabled"\s*:\s*false/i.test(raw)
    ) {
      findings.push({
        assetId: params.assetId,
        platform: 'storage_backup',
        adapterId: 'storage_backup_audit',
        ruleId: 'STR-BASE-AUDIT-LOGGING-OFF',
        title: 'Storage management security audit logging is disabled',
        category: 'Storage Audit & Accountability',
        severity: 'Medium',
        confidence: 'High',
        status: 'Confirmed',
        description:
          'Read-only NetApp ONTAP /api/security/audit inspection reported audit logging disabled.',
        evidenceReferences: [item.evidenceId],
        remediationGuidance:
          'Enable ONTAP management and data-access security audit logging and forward events to a central SIEM.',
        complianceReferences: ['NIST SP 800-209'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-778'],
      });
    }

    if (
      (item.key === 'aggregates' || item.key === 'volumes' || item.key === 'jobs') &&
      (/"encryption"\s*:\s*\{[^}]*"enabled"\s*:\s*false/i.test(raw) ||
        /"encryptionEnabled"\s*:\s*false/i.test(raw))
    ) {
      findings.push({
        assetId: params.assetId,
        platform: 'storage_backup',
        adapterId: 'storage_backup_audit',
        ruleId: 'STR-BASE-ENCRYPTION-DISABLED',
        title: `Storage or backup encryption disabled on ${params.vendor}`,
        category: 'Data-at-Rest Encryption',
        severity: 'High',
        confidence: 'High',
        status: 'Confirmed',
        description:
          'Read-only storage/backup configuration metadata reported encryption disabled on one or more pools, volumes, or backup jobs.',
        evidenceReferences: [item.evidenceId],
        remediationGuidance:
          'Enable hardware or software AES-256 encryption at rest backed by an isolated KMIP/KMS key management server.',
        complianceReferences: ['NIST SP 800-209', 'ISO 27001 A.8.24'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-311'],
      });
    }
  }

  return findings;
}

export function createStorageBackupAuditAdapter(
  options: StorageBackupAuditAdapterOptions = {}
): InfrastructureAdapter {
  const id = 'storage_backup_audit';

  return {
    id,
    displayName: 'Storage & Backup Systems Adapter',
    description:
      'Read-only storage and backup management API collector supporting NetApp ONTAP, Veeam Backup & Replication, and Pure Storage FlashArray. Never deletes, modifies, restores, or reads file contents.',
    version: '1.0.0',
    platformFamily: 'storage_backup',
    supportedProducts: [
      'NetApp ONTAP 9.x+ (REST API /api/*)',
      'Veeam Backup & Replication v12+ (REST API /api/v1/*)',
      'Pure Storage FlashArray (REST API /api/2.x/*)',
    ],
    supportedVendors: [...SUPPORTED_STORAGE_VENDORS],
    supportedProtocols: [
      'NetApp ONTAP HTTPS REST',
      'Veeam Backup & Replication HTTPS REST',
      'Pure Storage FlashArray HTTPS REST',
      'Offline Snapshot',
    ],
    supportedConnectionMethods: ['https_rest', 'offline_snapshot'],
    requiredPermissions: [
      'Read-only storage/backup auditor role (ONTAP readonly, Veeam Backup Viewer, Pure Read-Only)',
      'Valid TLS certificate chain on storage/backup management endpoint',
      'Zero restore, delete, snapshot-purge, share-mount, or data-read privileges',
    ],
    capabilities: [
      {
        id: 'storage_validate',
        name: 'Storage/Backup API Vendor & Auth Validation',
        description:
          'Validates vendor support, TLS endpoint, read-only credentials, and appliance version identity.',
        operation: 'validate_connection',
        readOnly: true,
        supportedMethods: ['https_rest', 'offline_snapshot'],
      },
      {
        id: 'storage_collect_readonly',
        name: 'Read-Only Storage & Backup Posture Collection',
        description:
          'Collects pools/aggregates, shares/exports, snapshot policies, backup repositories, immutability, encryption, and audit logging metadata.',
        operation: 'collect_readonly_metadata',
        readOnly: true,
        supportedMethods: ['https_rest', 'offline_snapshot'],
      },
    ],
    configurationSchema: {
      vendor: {
        type: 'enum',
        label: 'Storage / Backup Vendor',
        description: 'Supported vendor connector (netapp_ontap, veeam_bdr, pure_storage).',
        enum: [...SUPPORTED_STORAGE_VENDORS],
        default: 'netapp_ontap',
      },
    },
    requiredCredentialCategories: ['api_token', 'api_key', 'windows_username_password', 'none'],
    supportsReadOnly: true,
    implementationStatus: 'implemented',
    collectionLimitations: [
      'Supports NetApp ONTAP, Veeam Backup & Replication, and Pure Storage FlashArray; other storage/backup products are reported as unsupported.',
      'Strictly metadata-only: never performs backup restores, snapshot deletions, volume modifications, or user file content reads.',
    ],
    verificationStatus: buildAdapterVerificationStatus({
      tier: 'mock_verified',
      supportedVendorVersions: [
        'NetApp ONTAP 9.x+ REST API /api/* (unverified live)',
        'Veeam Backup & Replication v12+ REST API /api/v1/* (unverified live)',
        'Pure Storage FlashArray REST API /api/2.26/* (unverified live)',
      ],
    }),

    async validateConnection(
      context: InfrastructureAssessmentContext
    ): Promise<ConnectionValidationResult> {
      const stages: ValidationStageResult[] = [];

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return validateOfflineSnapshotStage(id, context, stages, 'Storage & Backup Platform');
      }

      if (context.profile.connectionMethod !== 'https_rest') {
        stages.push({
          stage: 'configuration',
          status: 'failed',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "Storage & Backup adapter requires 'https_rest' or 'offline_snapshot'.",
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'configuration',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "Storage & Backup adapter requires 'https_rest' or 'offline_snapshot'.",
          executionStatus: 'unsupported',
          stages,
        });
      }

      const vendor = resolveStorageVendor(context.profile.vendor, context.profile.adapterConfig?.vendor);
      if (!vendor || !isSupportedStorageVendor(vendor)) {
        const msg = `Storage/backup vendor '${vendor || '(none)'}' is unsupported. Supported vendors: ${SUPPORTED_STORAGE_VENDORS.join(', ')}.`;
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

      const spec = STORAGE_VENDOR_SPECS[vendor];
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
          message: 'Storage/backup API credential reference is required.',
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
        const res = await transport.getReadOnly(spec.identityPath);
        const status = res.response.statusCode;
        stages.push({
          stage: 'reachability',
          status: 'passed',
          code: 'STORAGE_API_REACHABLE',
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
            message: 'Storage/backup API authentication failed (HTTP 401).',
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
            message: 'Credentials accepted, but read-only metadata endpoint denied access (HTTP 403).',
          });
          stages.push({
            stage: 'permissions',
            status: 'failed',
            code: 'INSUFFICIENT_PERMISSIONS',
            message: `${spec.displayName} denied read-only permission (HTTP 403).`,
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'permissions',
            code: 'INSUFFICIENT_PERMISSIONS',
            message: 'Insufficient read-only permissions on storage/backup API (HTTP 403).',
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
            message: `Storage/backup API returned HTTP ${status}.`,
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
            message: 'Storage/backup API returned malformed JSON.',
            executionStatus: 'connection_failed',
            stages,
            latencyMs: res.latencyMs,
          });
        }

        const version =
          typeof parsed.buildVersion === 'string'
            ? parsed.buildVersion
            : typeof (parsed.version as Record<string, unknown> | undefined)?.full === 'string'
              ? String((parsed.version as Record<string, unknown>).full)
              : typeof parsed.version === 'string'
                ? parsed.version
                : undefined;

        const identity: VerifiedPlatformIdentity = {
          platformFamily: 'storage_backup',
          product: spec.displayName,
          ...(version ? { version: version.slice(0, 64) } : {}),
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
          message: `Identified '${identity.product}'${identity.version ? ` (${identity.version})` : ''}.`,
        });
        stages.push({
          stage: 'permissions',
          status: 'passed',
          code: 'READ_ONLY_ACCESS_CONFIRMED',
          message: 'Read-only storage/backup management API access verified.',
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
        const code = err instanceof SafeNetworkError ? err.code : 'CONNECTION_FAILED';
        const message =
          err instanceof SafeNetworkError
            ? err.publicMessage
            : 'Unable to reach storage/backup API.';
        stages.push({ stage: 'reachability', status: 'failed', code, message });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'reachability',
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
          evaluateStorageFindings({
            assetId: context.asset.id,
            targetHost: context.profile.targetHost,
            vendor: resolveStorageVendor(context.profile.vendor, data.vendor) || 'storage_offline',
            collected: [
              { key: 'repositories', evidenceId: evId, data },
              { key: 'security_audit', evidenceId: evId, data },
              { key: 'aggregates', evidenceId: evId, data },
            ],
          })
        );
      }

      const vendor = resolveStorageVendor(context.profile.vendor, context.profile.adapterConfig?.vendor);
      if (!vendor || !isSupportedStorageVendor(vendor)) {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'unsupported',
          errorCode: 'UNSUPPORTED_VENDOR',
          errorMessage: `Unsupported storage/backup vendor '${vendor || '(none)'}'. Supported: ${SUPPORTED_STORAGE_VENDORS.join(', ')}.`,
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
          errorMessage: 'Storage/backup API collection requires a credential reference.',
        });
      }

      const spec = STORAGE_VENDOR_SPECS[vendor];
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
      let identity: VerifiedPlatformIdentity | null = null;

      for (const ep of spec.endpoints) {
        if (context.signal.aborted) {
          return makeExecutionFailure({
            adapterId: id,
            assetId: context.asset.id,
            startedAt,
            executionStatus: 'connection_failed',
            errorCode: 'ABORTED',
            errorMessage: 'Storage/backup read-only collection was cancelled.',
          });
        }
        try {
          const res = await transport.getReadOnly(ep.path);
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
          if (!identity) {
            const ver =
              typeof parsed.buildVersion === 'string'
                ? parsed.buildVersion
                : typeof (parsed.version as Record<string, unknown> | undefined)?.full === 'string'
                  ? String((parsed.version as Record<string, unknown>).full)
                  : typeof parsed.version === 'string'
                    ? parsed.version
                    : undefined;
            identity = {
              platformFamily: 'storage_backup',
              product: spec.displayName,
              ...(ver ? { version: ver.slice(0, 64) } : {}),
              evidenceSource: `${vendor}_rest_api`,
            };
          }
          const ev = createInfrastructureEvidence({
            assetId: context.asset.id,
            adapterId: id,
            collectionMethod: 'https_rest',
            sourceType: 'api_response',
            evidenceType: `storage_${vendor}_${ep.key}`,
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
          errorMessage: 'No read-only storage/backup evidence could be collected.',
          partialErrors,
        });
      }

      const findingInputs = evaluateStorageFindings({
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
        platformIdentity: identity,
        ...(partialErrors.length > 0 ? { partialErrors } : {}),
        startedAt,
        completedAt: new Date().toISOString(),
      };
    },
  };
}
