import type {
  AdapterExecutionStatus,
  AdapterPartialError,
  AdapterVerificationStatus,
  ConnectionValidationResult,
  InfrastructureAssessmentContext,
  InfrastructureEvidence,
  InfrastructureExecutionResult,
  InfrastructureFinding,
  ValidationStageName,
  ValidationStageResult,
  VerifiedPlatformIdentity,
} from '../types.ts';
import type { Finding } from '../../types/sovaeye.ts';
import { createInfrastructureEvidence } from '../evidence.ts';
import {
  normalizeInfrastructureFinding,
  toSoVaEyeFinding,
  type NormalizeInfrastructureFindingInput,
} from '../normalizer.ts';
import {
  OfflineSnapshotValidationError,
  validateAndParseOfflineSnapshot,
  type ParsedOfflineSnapshot,
} from '../transports/offlineSnapshotTransport.ts';

export const MOCK_ONLY_VERIFICATION_STATUS: AdapterVerificationStatus = {
  verificationTier: 'mock_verified',
  unitTested: true,
  mockIntegrationTested: true,
  loopbackIntegrationTested: false,
  stagingVerified: false,
  realVendorIntegrationTested: false,
  lastSuccessfulValidationAt: null,
  externalVerificationNote:
    'Verified with unit tests and deterministic mock protocol servers. No staging or live external vendor appliance validation has been performed.',
};

export function buildAdapterVerificationStatus(params: {
  readonly tier: 'mock_verified' | 'loopback_verified';
  readonly supportedVendorVersions: readonly string[];
  readonly note?: string;
}): AdapterVerificationStatus {
  const isLoopback = params.tier === 'loopback_verified';
  return {
    verificationTier: params.tier,
    unitTested: true,
    mockIntegrationTested: true,
    loopbackIntegrationTested: isLoopback,
    stagingVerified: false,
    realVendorIntegrationTested: false,
    lastSuccessfulValidationAt: null,
    supportedVendorVersions: [...params.supportedVendorVersions],
    externalVerificationNote:
      params.note ??
      (isLoopback
        ? 'Verified with unit tests, deterministic mock servers, and local loopback protocol server tests. Not verified against external staging or live vendor appliances.'
        : 'Verified with unit tests and deterministic mock protocol servers. Not verified against external staging or live vendor appliances.'),
  };
}

export function buildHttpsBaseUrl(host: string, port?: number, basePath?: string): string {
  const cleanHost = host.trim();
  if (/^https?:\/\//i.test(cleanHost)) {
    const parsed = new URL(cleanHost);
    if (basePath && (!parsed.pathname || parsed.pathname === '/')) {
      parsed.pathname = basePath.startsWith('/') ? basePath : `/${basePath}`;
    }
    return parsed.toString();
  }
  const formattedHost =
    cleanHost.includes(':') && !cleanHost.startsWith('[') ? `[${cleanHost}]` : cleanHost;
  const portSuffix = port && port !== 443 ? `:${port}` : '';
  const pathPart = basePath ? (basePath.startsWith('/') ? basePath : `/${basePath}`) : '/';
  return `https://${formattedHost}${portSuffix}${pathPart}`;
}

export function safeParseJsonObject(raw: string): Record<string, unknown> | null {
  if (!raw || !raw.trim()) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      out[k] = v;
    }
    return out;
  } catch {
    return null;
  }
}

export function safeParseJsonAny(raw: string): unknown | null {
  if (!raw || !raw.trim()) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export function makeValidationFailure(params: {
  readonly adapterId: string;
  readonly profileId?: string;
  readonly failedStage: ValidationStageName;
  readonly code: string;
  readonly message: string;
  readonly executionStatus: AdapterExecutionStatus;
  readonly stages: readonly ValidationStageResult[];
  readonly latencyMs?: number | null;
  readonly platformIdentity?: VerifiedPlatformIdentity | null;
  readonly limitations?: readonly string[];
}): ConnectionValidationResult {
  return {
    success: false,
    overallStatus: 'failed',
    executionStatus: params.executionStatus,
    failedStage: params.failedStage,
    code: params.code,
    message: params.message,
    latencyMs: params.latencyMs ?? null,
    platformIdentity: params.platformIdentity ?? null,
    stages: [...params.stages],
    ...(params.limitations && params.limitations.length > 0
      ? { limitations: [...params.limitations] }
      : {}),
    timestamp: new Date().toISOString(),
    profileId: params.profileId,
    adapterId: params.adapterId,
  };
}

export function makeValidationSuccess(params: {
  readonly adapterId: string;
  readonly profileId?: string;
  readonly code: string;
  readonly message: string;
  readonly executionStatus: AdapterExecutionStatus;
  readonly stages: readonly ValidationStageResult[];
  readonly latencyMs: number | null;
  readonly platformIdentity: VerifiedPlatformIdentity | null;
  readonly limitations?: readonly string[];
}): ConnectionValidationResult {
  return {
    success: true,
    overallStatus: 'passed',
    executionStatus: params.executionStatus,
    failedStage: null,
    code: params.code,
    message: params.message,
    latencyMs: params.latencyMs,
    platformIdentity: params.platformIdentity,
    stages: [...params.stages],
    ...(params.limitations && params.limitations.length > 0
      ? { limitations: [...params.limitations] }
      : {}),
    timestamp: new Date().toISOString(),
    profileId: params.profileId,
    adapterId: params.adapterId,
  };
}

export function buildEvidenceLinkedFindings(
  inputs: readonly NormalizeInfrastructureFindingInput[],
  evidence: readonly InfrastructureEvidence[]
): { readonly findings: InfrastructureFinding[]; readonly soVaEyeFindings: Finding[] } {
  const evMap = new Map<string, InfrastructureEvidence>();
  for (const e of evidence) evMap.set(e.evidenceId, e);
  const findings: InfrastructureFinding[] = [];
  const soVaEyeFindings: Finding[] = [];
  for (const input of inputs) {
    const normalized = normalizeInfrastructureFinding(input, evidence);
    findings.push(normalized);
    soVaEyeFindings.push(toSoVaEyeFinding(normalized, evMap));
  }
  return { findings, soVaEyeFindings };
}

export function validateOfflineSnapshotStage(
  adapterId: string,
  context: InfrastructureAssessmentContext,
  stages: ValidationStageResult[],
  expectedProductFallback: string
): ConnectionValidationResult {
  stages.push({
    stage: 'configuration',
    status: 'passed',
    code: 'OFFLINE_CONFIG_VALID',
    message: 'Offline snapshot mode configured (no live network traffic).',
  });
  stages.push({
    stage: 'credential',
    status: 'passed',
    code: 'NO_CREDENTIAL_REQUIRED',
    message: 'No live credentials required for offline snapshot validation.',
  });

  if (!context.offlineSnapshot) {
    stages.push({
      stage: 'reachability',
      status: 'failed',
      code: 'SNAPSHOT_REQUIRED',
      message: 'Offline snapshot payload is required when using offline_snapshot mode.',
    });
    return makeValidationFailure({
      adapterId,
      profileId: context.profile.id,
      failedStage: 'reachability',
      code: 'SNAPSHOT_REQUIRED',
      message: 'Offline snapshot payload is required for offline validation.',
      executionStatus: 'insufficient_evidence',
      stages,
    });
  }

  const started = Date.now();
  let parsed: ParsedOfflineSnapshot;
  try {
    parsed = validateAndParseOfflineSnapshot(context.offlineSnapshot);
  } catch (err) {
    const code = err instanceof OfflineSnapshotValidationError ? err.code : 'INVALID_SNAPSHOT';
    const message =
      err instanceof OfflineSnapshotValidationError
        ? err.message
        : 'Offline snapshot failed validation.';
    stages.push({ stage: 'reachability', status: 'failed', code, message });
    return makeValidationFailure({
      adapterId,
      profileId: context.profile.id,
      failedStage: 'reachability',
      code,
      message,
      executionStatus: 'connection_failed',
      stages,
    });
  }

  const latencyMs = Math.max(0, Date.now() - started);
  stages.push({
    stage: 'reachability',
    status: 'passed',
    code: 'OFFLINE_SNAPSHOT_PARSED',
    message: `Validated ${parsed.format.toUpperCase()} snapshot '${parsed.sanitizedFilename}' (${parsed.byteLength} bytes).`,
    latencyMs,
  });
  stages.push({
    stage: 'authentication',
    status: 'skipped',
    code: 'OFFLINE_NO_AUTH',
    message: 'Authentication stage skipped for offline evidence mode.',
  });

  const product =
    typeof parsed.structuredData.product === 'string' && parsed.structuredData.product.trim()
      ? parsed.structuredData.product.trim().slice(0, 120)
      : expectedProductFallback;
  const version =
    typeof parsed.structuredData.version === 'string' && parsed.structuredData.version.trim()
      ? parsed.structuredData.version.trim().slice(0, 64)
      : undefined;

  const identity: VerifiedPlatformIdentity = {
    platformFamily: context.profile.platformFamily,
    product,
    ...(version ? { version } : {}),
    evidenceSource: 'offline_snapshot_metadata',
  };

  stages.push({
    stage: 'platform_identification',
    status: 'passed',
    code: 'PLATFORM_DECLARED_IN_SNAPSHOT',
    message: `Snapshot identifies '${identity.product}'${identity.version ? ` (${identity.version})` : ''}.`,
  });
  stages.push({
    stage: 'permissions',
    status: 'passed',
    code: 'READ_ONLY_OFFLINE_CONFIRMED',
    message: 'Read-only offline snapshot ingestion authorized.',
  });

  return makeValidationSuccess({
    adapterId,
    profileId: context.profile.id,
    code: 'OFFLINE_SNAPSHOT_VALIDATED',
    message: `Offline snapshot '${parsed.sanitizedFilename}' passed structure and safety validation.`,
    executionStatus: 'connection_successful',
    stages,
    latencyMs,
    platformIdentity: identity,
    limitations: ['Offline snapshot validation verifies exported evidence only; no live network connection was tested.'],
  });
}

export function collectOfflineSnapshotEvidence(
  adapterId: string,
  context: InfrastructureAssessmentContext,
  startedAt: string,
  evaluateSnapshot?: (
    data: Record<string, unknown>,
    evidenceId: string
  ) => readonly NormalizeInfrastructureFindingInput[]
): InfrastructureExecutionResult {
  if (!context.offlineSnapshot) {
    return {
      adapterId,
      assetId: context.asset.id,
      status: 'failed',
      executionStatus: 'insufficient_evidence',
      evidence: [],
      findings: [],
      soVaEyeFindings: [],
      startedAt,
      completedAt: new Date().toISOString(),
      errorCode: 'SNAPSHOT_REQUIRED',
      errorMessage: 'Offline snapshot payload is required for offline evidence collection.',
    };
  }

  try {
    const parsed = validateAndParseOfflineSnapshot(context.offlineSnapshot);
    const ev = createInfrastructureEvidence({
      assetId: context.asset.id,
      adapterId,
      collectionMethod: 'offline_snapshot',
      sourceType: 'offline_snapshot',
      evidenceType: `${adapterId}_offline_snapshot`,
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

    const findingInputs = evaluateSnapshot ? evaluateSnapshot(parsed.structuredData, ev.evidenceId) : [];
    const { findings, soVaEyeFindings } = buildEvidenceLinkedFindings(findingInputs, [ev]);

    const product =
      typeof parsed.structuredData.product === 'string' && parsed.structuredData.product.trim()
        ? parsed.structuredData.product.trim().slice(0, 120)
        : undefined;
    const version =
      typeof parsed.structuredData.version === 'string' && parsed.structuredData.version.trim()
        ? parsed.structuredData.version.trim().slice(0, 64)
        : undefined;

    return {
      adapterId,
      assetId: context.asset.id,
      status: 'completed',
      executionStatus: 'collection_successful',
      evidence: [ev],
      findings,
      soVaEyeFindings,
      platformIdentity: product
        ? {
            platformFamily: context.profile.platformFamily,
            product,
            ...(version ? { version } : {}),
            evidenceSource: 'offline_snapshot_metadata',
          }
        : null,
      limitations: ['Evidence collected from offline exported snapshot rather than live remote transport.'],
      startedAt,
      completedAt: new Date().toISOString(),
    };
  } catch (err) {
    return {
      adapterId,
      assetId: context.asset.id,
      status: 'failed',
      executionStatus: 'connection_failed',
      evidence: [],
      findings: [],
      soVaEyeFindings: [],
      startedAt,
      completedAt: new Date().toISOString(),
      errorCode: err instanceof OfflineSnapshotValidationError ? err.code : 'INVALID_SNAPSHOT',
      errorMessage:
        err instanceof OfflineSnapshotValidationError
          ? err.message
          : 'Failed to ingest offline snapshot.',
    };
  }
}

export function makeExecutionFailure(params: {
  readonly adapterId: string;
  readonly assetId: string;
  readonly startedAt: string;
  readonly executionStatus: AdapterExecutionStatus;
  readonly errorCode: string;
  readonly errorMessage: string;
  readonly partialErrors?: readonly AdapterPartialError[];
  readonly limitations?: readonly string[];
}): InfrastructureExecutionResult {
  return {
    adapterId: params.adapterId,
    assetId: params.assetId,
    status: 'failed',
    executionStatus: params.executionStatus,
    evidence: [],
    findings: [],
    soVaEyeFindings: [],
    ...(params.partialErrors && params.partialErrors.length > 0
      ? { partialErrors: [...params.partialErrors] }
      : {}),
    ...(params.limitations && params.limitations.length > 0
      ? { limitations: [...params.limitations] }
      : {}),
    startedAt: params.startedAt,
    completedAt: new Date().toISOString(),
    errorCode: params.errorCode,
    errorMessage: params.errorMessage,
  };
}
