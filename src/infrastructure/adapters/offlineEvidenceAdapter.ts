import type {
  ConnectionValidationResult,
  InfrastructureAdapter,
  InfrastructureAssessmentContext,
  InfrastructureExecutionResult,
  ValidationStageResult,
  VerifiedPlatformIdentity,
} from '../types.ts';
import { createInfrastructureEvidence } from '../evidence.ts';
import {
  OfflineSnapshotValidationError,
  validateAndParseOfflineSnapshot,
} from '../transports/offlineSnapshotTransport.ts';
import { buildAdapterVerificationStatus } from './adapterHelpers.ts';

function extractOfflinePlatformIdentity(
  profilePlatform: InfrastructureAssessmentContext['profile']['platformFamily'],
  data: Record<string, unknown>
): VerifiedPlatformIdentity | null {
  const product =
    typeof data.product === 'string'
      ? data.product.trim()
      : typeof data.platform === 'string'
        ? data.platform.trim()
        : '';
  if (!product) return null;
  const version =
    typeof data.version === 'string'
      ? data.version.trim()
      : typeof data.osVersion === 'string'
        ? data.osVersion.trim()
        : undefined;
  return {
    platformFamily: profilePlatform,
    product: product.slice(0, 120),
    ...(version ? { version: version.slice(0, 64) } : {}),
    evidenceSource: 'offline_snapshot_metadata',
  };
}

export function createOfflineEvidenceAdapter(): InfrastructureAdapter {
  return {
    id: 'offline_evidence_bundle',
    displayName: 'Offline Infrastructure Snapshot Adapter',
    description:
      'Ingests and validates exported JSON, YAML, or configuration snapshots for read-only offline posture analysis without establishing live network connections.',
    version: '1.0.0',
    platformFamily: 'security_products',
    supportedProducts: [
      'Exported JSON/YAML Host & Appliance Configuration Snapshots',
      'Air-Gapped Read-Only Evidence Bundles (.json, .yaml, .yml, .conf, .txt)',
    ],
    supportedVendors: ['offline_json_yaml_conf'],
    supportedProtocols: ['Offline Snapshot Ingestion (Zero Network Traffic)'],
    supportedConnectionMethods: ['offline_snapshot'],
    requiredPermissions: [
      'No live network credentials required',
      'Explicit offline assessment authorization record',
    ],
    capabilities: [
      {
        id: 'offline_validate',
        name: 'Offline Snapshot Validation',
        description:
          'Validates snapshot filename safety, allowed file extensions, size bounds, non-executable content, and structured schema.',
        operation: 'validate_connection',
        readOnly: true,
        supportedMethods: ['offline_snapshot'],
      },
      {
        id: 'offline_ingest',
        name: 'Offline Evidence Ingestion',
        description:
          'Parses untrusted configuration snapshots into SHA-256 integrity-hashed, secret-scrubbed InfrastructureEvidence records.',
        operation: 'ingest_offline_snapshot',
        readOnly: true,
        supportedMethods: ['offline_snapshot'],
      },
    ],
    configurationSchema: {
      expectedFormat: {
        type: 'enum',
        label: 'Expected Snapshot Format',
        description: 'Preferred format for imported offline configuration files.',
        enum: ['auto', 'json', 'yaml', 'text'],
        default: 'auto',
      },
    },
    requiredCredentialCategories: ['none'],
    supportsReadOnly: true,
    implementationStatus: 'implemented',
    collectionLimitations: [
      'Air-gapped snapshot ingestion only; bounded to 512 KB UTF-8 JSON, YAML, CONF, or TXT exports.',
      'Does not execute live network connectivity or remote authentication checks.',
    ],
    verificationStatus: buildAdapterVerificationStatus({
      tier: 'mock_verified',
      supportedVendorVersions: [
        'Offline UTF-8 JSON / YAML / CONF / TXT snapshots (<= 512 KB, zero network traffic)',
      ],
      note: 'Unit-tested and offline snapshot parsing verified locally; no external customer export bundles have been validated yet.',
    }),

    async validateConnection(
      context: InfrastructureAssessmentContext
    ): Promise<ConnectionValidationResult> {
      const timestamp = new Date().toISOString();
      const stages: ValidationStageResult[] = [];

      if (context.profile.connectionMethod !== 'offline_snapshot') {
        stages.push({
          stage: 'configuration',
          status: 'failed',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "Offline snapshot adapter requires connection method 'offline_snapshot'.",
        });
        return {
          success: false,
          overallStatus: 'failed',
          failedStage: 'configuration',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "Offline snapshot adapter requires connection method 'offline_snapshot'.",
          latencyMs: null,
          platformIdentity: null,
          stages,
          timestamp,
          profileId: context.profile.id,
          adapterId: 'offline_evidence_bundle',
        };
      }

      stages.push({
        stage: 'configuration',
        status: 'passed',
        code: 'OFFLINE_CONFIG_VALID',
        message: 'Offline snapshot transport configuration validated (no live network traffic).',
      });

      stages.push({
        stage: 'credential',
        status: 'passed',
        code: 'NO_CREDENTIAL_REQUIRED',
        message: 'Offline snapshot assessment operates without live credentials.',
      });

      if (!context.offlineSnapshot) {
        stages.push({
          stage: 'reachability',
          status: 'failed',
          code: 'SNAPSHOT_REQUIRED',
          message: 'Provide an offline snapshot payload to validate offline evidence ingestion.',
        });
        return {
          success: false,
          overallStatus: 'failed',
          failedStage: 'reachability',
          code: 'SNAPSHOT_REQUIRED',
          message: 'Offline snapshot payload is required for offline validation.',
          latencyMs: null,
          platformIdentity: null,
          stages,
          timestamp,
          profileId: context.profile.id,
          adapterId: 'offline_evidence_bundle',
        };
      }

      const started = Date.now();
      let parsed;
      try {
        parsed = validateAndParseOfflineSnapshot(context.offlineSnapshot);
      } catch (err) {
        const code =
          err instanceof OfflineSnapshotValidationError ? err.code : 'INVALID_SNAPSHOT';
        const message =
          err instanceof OfflineSnapshotValidationError
            ? err.message
            : 'Offline snapshot failed validation.';
        stages.push({
          stage: 'reachability',
          status: 'failed',
          code,
          message,
        });
        return {
          success: false,
          overallStatus: 'failed',
          failedStage: 'reachability',
          code,
          message,
          latencyMs: null,
          platformIdentity: null,
          stages,
          timestamp,
          profileId: context.profile.id,
          adapterId: 'offline_evidence_bundle',
        };
      }

      const parseLatencyMs = Math.max(0, Date.now() - started);
      stages.push({
        stage: 'reachability',
        status: 'passed',
        code: 'OFFLINE_SNAPSHOT_PARSED',
        message: `Validated ${parsed.format.toUpperCase()} snapshot '${parsed.sanitizedFilename}' (${parsed.byteLength} bytes, SHA-256 verified).`,
        latencyMs: parseLatencyMs,
      });

      stages.push({
        stage: 'authentication',
        status: 'skipped',
        code: 'OFFLINE_NO_AUTH',
        message: 'Authentication stage skipped for offline evidence mode.',
      });

      const identity = extractOfflinePlatformIdentity(
        context.profile.platformFamily,
        parsed.structuredData
      );
      stages.push(
        identity
          ? {
              stage: 'platform_identification',
              status: 'passed',
              code: 'PLATFORM_DECLARED_IN_SNAPSHOT',
              message: `Snapshot declares '${identity.product}'${identity.version ? ` (${identity.version})` : ''}.`,
            }
          : {
              stage: 'platform_identification',
              status: 'unverified',
              code: 'PLATFORM_UNVERIFIED',
              message: 'Snapshot does not declare explicit product/version metadata.',
            }
      );

      stages.push({
        stage: 'permissions',
        status: 'passed',
        code: 'READ_ONLY_OFFLINE_CONFIRMED',
        message: 'Read-only offline snapshot ingestion permitted by authorization scope.',
      });

      return {
        success: true,
        overallStatus: 'passed',
        executionStatus: 'connection_successful',
        failedStage: null,
        code: 'OFFLINE_SNAPSHOT_VALIDATED',
        message: `Offline snapshot '${parsed.sanitizedFilename}' passed structure, safety, and integrity validation.`,
        latencyMs: parseLatencyMs,
        platformIdentity: identity,
        stages,
        timestamp,
        profileId: context.profile.id,
        adapterId: 'offline_evidence_bundle',
      };
    },

    async collectEvidence(
      context: InfrastructureAssessmentContext
    ): Promise<InfrastructureExecutionResult> {
      const startedAt = new Date().toISOString();
      if (!context.offlineSnapshot) {
        return {
          adapterId: 'offline_evidence_bundle',
          assetId: context.asset.id,
          status: 'failed',
          evidence: [],
          findings: [],
          soVaEyeFindings: [],
          startedAt,
          completedAt: new Date().toISOString(),
          errorCode: 'SNAPSHOT_REQUIRED',
          errorMessage: 'Offline snapshot input is required for offline evidence ingestion.',
        };
      }

      try {
        const parsed = validateAndParseOfflineSnapshot(context.offlineSnapshot);
        const identity = extractOfflinePlatformIdentity(
          context.profile.platformFamily,
          parsed.structuredData
        );

        const evidenceItem = createInfrastructureEvidence({
          assetId: context.asset.id,
          adapterId: 'offline_evidence_bundle',
          collectionMethod: 'offline_snapshot',
          sourceType: 'offline_snapshot',
          evidenceType: `offline_${parsed.format}_config`,
          content: parsed.structuredData,
          collectedAt: parsed.collectedAt,
          sourceMetadata: {
            filename: parsed.sanitizedFilename,
            format: parsed.format,
            rawSha256: parsed.sha256,
            rawByteLength: parsed.byteLength,
            sourceLabel: parsed.sourceLabel,
          },
        });

        return {
          adapterId: 'offline_evidence_bundle',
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
          adapterId: 'offline_evidence_bundle',
          assetId: context.asset.id,
          status: 'failed',
          executionStatus: 'connection_failed',
          evidence: [],
          findings: [],
          soVaEyeFindings: [],
          startedAt,
          completedAt: new Date().toISOString(),
          errorCode:
            err instanceof OfflineSnapshotValidationError ? err.code : 'INVALID_SNAPSHOT',
          errorMessage:
            err instanceof OfflineSnapshotValidationError
              ? err.message
              : 'Failed to ingest offline snapshot.',
        };
      }
    },
  };
}
