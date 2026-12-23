import { createHash } from 'crypto';
import type { Finding, Severity, VerificationStatus } from '../../types/sovaeye.ts';
import type {
  InfrastructureAsset,
  InfrastructureAuthorization,
  InfrastructureConnectionProfile,
  InfrastructureEvidence,
  OfflineSnapshotInput,
  ResolvedCredentialSecret,
} from '../types.ts';
import type {
  AssessmentCollectionError,
  AssessmentControlFinding,
  AssessmentControlFindingDraft,
  AssessmentExecutionMethod,
  AssessmentLifecycleStepTrace,
  AssessmentModuleExecutionContext,
  AssessmentModuleExecutionResult,
  DetectedPlatformMetadata,
} from './types.ts';
import { validateInfrastructureAuthorization } from '../authorization.ts';
import {
  CredentialManagerError,
  redactSecretString,
  type CredentialManager,
} from '../credentialManager.ts';
import type { AssessmentModuleRegistry } from './registry.ts';

const VALID_SEVERITIES = new Set<Severity>([
  'Critical',
  'High',
  'Medium',
  'Low',
  'Informational',
]);

export function computeAssessmentControlFingerprint(parts: {
  assetId: string;
  moduleId: string;
  controlId: string;
  evidenceSource: string;
}): string {
  const raw = `${parts.assetId}|${parts.moduleId}|${parts.controlId}|${parts.evidenceSource}`;
  return createHash('sha256').update(raw, 'utf8').digest('hex').slice(0, 16);
}

/**
 * Normalizes a security control finding and enforces the anti-fabrication invariant:
 * - `fail`, `pass`, and `warning` findings MUST reference at least one verified
 *   collected evidence record (never fabricated from missing evidence).
 * - `insufficient_evidence` and `error` findings explicitly carry `evidenceQuality: 'missing'`
 *   and are never misrepresented as `pass`.
 */
export function normalizeAssessmentControlFinding(
  draft: AssessmentControlFindingDraft,
  collectedEvidence: readonly InfrastructureEvidence[],
  assetId: string,
  knownSecretsToScrub: readonly string[] = []
): AssessmentControlFinding {
  const moduleId = String(draft.moduleId || '').trim();
  const controlId = String(draft.controlId || '').trim();
  const title = String(draft.title || '').trim();
  const evidenceSource = String(draft.evidenceSource || '').trim();

  if (!moduleId || !controlId || !title || !evidenceSource) {
    throw new Error(
      'Assessment finding requires moduleId, controlId, title, and evidenceSource.'
    );
  }

  const evidenceMap = new Map(collectedEvidence.map((ev) => [ev.evidenceId, ev]));
  const validRefs = Array.from(
    new Set(
      (draft.evidenceReferences || [])
        .map((id) => String(id).trim())
        .filter((id) => id && evidenceMap.has(id))
    )
  );

  const requiresCollectedEvidence =
    draft.resultStatus === 'fail' ||
    draft.resultStatus === 'pass' ||
    draft.resultStatus === 'warning';

  if (requiresCollectedEvidence && validRefs.length === 0) {
    throw new Error(
      `Refused to emit '${draft.resultStatus}' finding for '${moduleId}/${controlId}': findings require at least one verified collected evidence reference.`
    );
  }

  const firstEvidence = validRefs.length > 0 ? evidenceMap.get(validRefs[0]) : undefined;
  const evidenceTimestamp =
    draft.evidenceTimestamp || firstEvidence?.collectedAt || new Date().toISOString();

  const fingerprint = computeAssessmentControlFingerprint({
    assetId,
    moduleId,
    controlId,
    evidenceSource,
  });

  const severity: Severity = VALID_SEVERITIES.has(draft.severity)
    ? draft.severity
    : 'Informational';

  const evidenceQuality =
    draft.resultStatus === 'collection_error' || draft.resultStatus === 'error'
      ? 'missing'
      : draft.resultStatus === 'insufficient_evidence'
        ? validRefs.length > 0 && draft.evidenceQuality === 'partial'
          ? 'partial'
          : 'missing'
        : draft.resultStatus === 'not_applicable' || draft.resultStatus === 'not_assessed'
          ? draft.evidenceQuality ?? (validRefs.length > 0 ? 'verified' : 'partial')
          : draft.evidenceQuality ?? 'verified';

  return {
    findingId:
      draft.findingId?.trim() ||
      `MOD-${controlId.toUpperCase().replace(/[^A-Z0-9_-]/g, '')}-${fingerprint.slice(0, 6).toUpperCase()}`,
    moduleId,
    controlId,
    title: redactSecretString(title, knownSecretsToScrub),
    severity,
    resultStatus: draft.resultStatus,
    evidenceReferences: validRefs,
    evidenceSource: redactSecretString(evidenceSource, knownSecretsToScrub),
    evidenceTimestamp,
    technicalExplanation: redactSecretString(
      String(draft.technicalExplanation || '').trim(),
      knownSecretsToScrub
    ),
    riskAndImpact: redactSecretString(
      String(draft.riskAndImpact || '').trim(),
      knownSecretsToScrub
    ),
    remediationGuidance: redactSecretString(
      String(draft.remediationGuidance || '').trim(),
      knownSecretsToScrub
    ),
    confidence: draft.confidence,
    evidenceQuality,
    ...(Array.isArray(draft.benchmarkMapping) && draft.benchmarkMapping.length > 0
      ? { benchmarkMapping: draft.benchmarkMapping.map((b) => String(b).trim()).filter(Boolean) }
      : {}),
    fingerprint,
  };
}

/**
 * Generates an explicit `insufficient_evidence` finding whenever required evidence
 * could not be collected or failed schema validation. Missing evidence is NEVER PASS.
 */
export function createInsufficientEvidenceFinding(params: {
  assetId: string;
  moduleId: string;
  evidenceSpecId: string;
  evidenceName: string;
  evidenceSource: string;
  reason: string;
}): AssessmentControlFinding {
  return normalizeAssessmentControlFinding(
    {
      moduleId: params.moduleId,
      controlId: `MISSING_EVIDENCE_${params.evidenceSpecId.toUpperCase()}`,
      title: `Insufficient Evidence: ${params.evidenceName}`,
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [],
      evidenceSource: params.evidenceSource,
      technicalExplanation: `Required evidence '${params.evidenceName}' (${params.evidenceSpecId}) was missing or failed validation: ${params.reason}`,
      riskAndImpact:
        'Security posture for controls depending on this evidence could not be verified. Missing evidence is explicitly flagged and never evaluated as PASS.',
      remediationGuidance:
        'Verify read-only collection permissions, transport availability, or offline export completeness and re-run the module.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    },
    [],
    params.assetId
  );
}

/**
 * Projects a normalized AssessmentControlFinding onto SoVaEye's existing `Finding` contract.
 */
export function projectControlFindingToSoVaEye(
  finding: AssessmentControlFinding,
  asset: InfrastructureAsset,
  evidenceMap: ReadonlyMap<string, InfrastructureEvidence>
): Finding {
  const verificationStatus: VerificationStatus =
    finding.resultStatus === 'fail'
      ? 'Confirmed'
      : finding.resultStatus === 'warning'
        ? 'Potential Risk'
        : 'Informational Observation';

  const attachedEvidence = finding.evidenceReferences
    .map((id) => evidenceMap.get(id))
    .filter((ev): ev is InfrastructureEvidence => Boolean(ev))
    .map((ev) => ({
      evidenceId: ev.evidenceId,
      evidenceType: ev.evidenceType,
      sourceType: ev.sourceType,
      collectedAt: ev.collectedAt,
      sha256: ev.integrity.digest,
    }));

  return {
    id: finding.findingId,
    title: finding.title,
    category: `${asset.platformFamily} / ${finding.moduleId}`,
    severity: finding.severity,
    status: verificationStatus,
    confidence: finding.confidence,
    affected_url: asset.targetAddress,
    summary: finding.technicalExplanation,
    evidence: {
      asset_id: asset.id,
      control_id: finding.controlId,
      result_status: finding.resultStatus,
      evidence_source: finding.evidenceSource,
      evidence_timestamp: finding.evidenceTimestamp,
      evidence_quality: finding.evidenceQuality,
      evidence_references: attachedEvidence,
    },
    business_impact: finding.riskAndImpact,
    remediation: finding.remediationGuidance,
    references: finding.benchmarkMapping ? [...finding.benchmarkMapping] : [],
    cvss_score: null,
    scanner_name: finding.moduleId,
    detected_at: finding.evidenceTimestamp,
    fingerprint: finding.fingerprint,
    module_id: finding.moduleId,
  };
}

export interface ExecuteAssessmentModuleRequest {
  readonly moduleId: string;
  readonly profile: InfrastructureConnectionProfile;
  readonly authorization: unknown;
  readonly executionMethod: AssessmentExecutionMethod;
  readonly moduleSettings?: Readonly<Record<string, unknown>>;
  readonly offlineSnapshot?: OfflineSnapshotInput;
  readonly signal?: AbortSignal;
  readonly now?: Date;
}

/**
 * Shared 9-step assessment lifecycle orchestrator enforcing:
 * 1. Asset identity & scope validation
 * 2. Authorization, expiration & read-only enforcement
 * 3. Module implementation verification & explicit transport selection
 * 4. Read-only evidence collection
 * 5. Evidence schema validation & missing-evidence detection
 * 6. Deterministic security checks
 * 7. Evidence-backed finding normalization
 * 8. Collection error & insufficient-evidence recording (never PASS on missing evidence)
 * 9. Structured result assembly
 */
export class AssessmentModuleRunner {
  private readonly registry: AssessmentModuleRegistry;
  private readonly credentials: CredentialManager;

  constructor(deps: {
    registry: AssessmentModuleRegistry;
    credentials: CredentialManager;
  }) {
    this.registry = deps.registry;
    this.credentials = deps.credentials;
  }

  async execute(
    request: ExecuteAssessmentModuleRequest
  ): Promise<AssessmentModuleExecutionResult> {
    const startedAt = new Date().toISOString();
    const trace: AssessmentLifecycleStepTrace[] = [];
    const collectionErrors: AssessmentCollectionError[] = [];
    const { profile, moduleId, executionMethod } = request;
    const assetId = `asset_${profile.id}`;

    const descriptor = this.registry.getDescriptor(moduleId);
    if (!descriptor) {
      return {
        moduleId,
        assetId,
        executionMethod,
        status: 'failed',
        code: 'UNKNOWN_ASSESSMENT_MODULE',
        message: `Assessment module '${moduleId}' is not registered in the catalog.`,
        lifecycleTrace: [
          {
            step: 1,
            stage: 'asset_scope_validation',
            status: 'failed',
            message: `Unknown module '${moduleId}'.`,
          },
        ],
        evidence: [],
        missingRequiredEvidenceIds: [],
        findings: [],
        soVaEyeFindings: [],
        collectionErrors: [
          {
            code: 'UNKNOWN_ASSESSMENT_MODULE',
            stage: 'asset_scope_validation',
            message: `Assessment module '${moduleId}' is not registered in the catalog.`,
            recoverable: false,
            timestamp: startedAt,
          },
        ],
        limitations: [],
        startedAt,
        completedAt: new Date().toISOString(),
      };
    }

    // Step 1: Validate asset identity and scope
    if (!profile.targetHost?.trim() || !profile.authorizationScope?.trim()) {
      const msg = 'Asset identity and explicit authorizationScope are required before module execution.';
      trace.push({ step: 1, stage: 'asset_scope_validation', status: 'failed', message: msg });
      collectionErrors.push({
        code: 'INVALID_ASSET_SCOPE',
        stage: 'asset_scope_validation',
        message: msg,
        recoverable: false,
        timestamp: new Date().toISOString(),
      });
      return this.buildEarlyFailure(descriptor, assetId, executionMethod, 'failed', 'INVALID_ASSET_SCOPE', msg, trace, collectionErrors, startedAt);
    }

    if (profile.platformFamily !== descriptor.platformFamily) {
      const msg = `Profile platform '${profile.platformFamily}' does not match module platform '${descriptor.platformFamily}'.`;
      trace.push({ step: 1, stage: 'asset_scope_validation', status: 'failed', message: msg });
      collectionErrors.push({
        code: 'PLATFORM_SCOPE_MISMATCH',
        stage: 'asset_scope_validation',
        message: msg,
        recoverable: false,
        timestamp: new Date().toISOString(),
      });
      return this.buildEarlyFailure(descriptor, assetId, executionMethod, 'failed', 'PLATFORM_SCOPE_MISMATCH', msg, trace, collectionErrors, startedAt);
    }

    trace.push({
      step: 1,
      stage: 'asset_scope_validation',
      status: 'completed',
      message: `Validated asset '${profile.targetHost}' for platform '${descriptor.platformFamily}'.`,
    });

    // Step 2: Validate authorization, expiration, and read-only boundary
    const requiredOperation =
      executionMethod === 'offline' ? 'ingest_offline_snapshot' : 'collect_readonly_config';

    const authCheck = validateInfrastructureAuthorization(request.authorization, {
      targetHost: profile.targetHost,
      platformFamily: profile.platformFamily,
      connectionMethod: profile.connectionMethod,
      operation: requiredOperation,
      now: request.now,
    });

    if (!authCheck.valid) {
      const code = authCheck.code || 'AUTHORIZATION_REQUIRED';
      const msg = authCheck.errors.join(' ');
      trace.push({ step: 2, stage: 'authorization_validation', status: 'failed', message: msg });
      collectionErrors.push({
        code,
        stage: 'authorization_validation',
        message: msg,
        recoverable: false,
        timestamp: new Date().toISOString(),
      });
      return this.buildEarlyFailure(descriptor, assetId, executionMethod, 'failed', code, msg, trace, collectionErrors, startedAt);
    }

    trace.push({
      step: 2,
      stage: 'authorization_validation',
      status: 'completed',
      message: 'Explicit read-only authorization, expiration, and scope verified.',
    });

    // Step 3: Verify module is genuinely implemented & select explicitly supported transport
    const executable = this.registry.getExecutable(moduleId);
    if (!executable) {
      const msg =
        descriptor.unavailableReason ||
        `Assessment module '${descriptor.name}' has status '${descriptor.implementationStatus}' and cannot execute.`;
      trace.push({
        step: 3,
        stage: 'transport_selection',
        status: 'not_implemented',
        message: msg,
      });
      collectionErrors.push({
        code: 'NOT_IMPLEMENTED',
        stage: 'transport_selection',
        message: msg,
        recoverable: false,
        timestamp: new Date().toISOString(),
      });
      return this.buildEarlyFailure(
        descriptor,
        assetId,
        executionMethod,
        'not_implemented',
        'NOT_IMPLEMENTED',
        msg,
        trace,
        collectionErrors,
        startedAt
      );
    }

    // Explicitly block agent execution unless marked supported
    const methodSpec = descriptor.executionMethods.find((m) => m.method === executionMethod);
    if (!methodSpec || methodSpec.status !== 'supported') {
      const isPlanned = methodSpec?.status === 'planned';
      const code = isPlanned ? 'EXECUTION_METHOD_NOT_IMPLEMENTED' : 'UNSUPPORTED_EXECUTION_METHOD';
      const msg =
        methodSpec?.notes ||
        `Execution method '${executionMethod}' is not supported for module '${descriptor.id}'.`;
      trace.push({
        step: 3,
        stage: 'transport_selection',
        status: isPlanned ? 'not_implemented' : 'failed',
        message: msg,
      });
      collectionErrors.push({
        code,
        stage: 'transport_selection',
        message: msg,
        recoverable: false,
        timestamp: new Date().toISOString(),
      });
      return this.buildEarlyFailure(
        descriptor,
        assetId,
        executionMethod,
        isPlanned ? 'not_implemented' : 'failed',
        code,
        msg,
        trace,
        collectionErrors,
        startedAt
      );
    }

    if (!descriptor.transportRequirements.includes(profile.connectionMethod)) {
      const msg = `Profile transport '${profile.connectionMethod}' is not supported by module '${descriptor.id}'.`;
      trace.push({ step: 3, stage: 'transport_selection', status: 'failed', message: msg });
      collectionErrors.push({
        code: 'UNSUPPORTED_TRANSPORT',
        stage: 'transport_selection',
        message: msg,
        recoverable: false,
        timestamp: new Date().toISOString(),
      });
      return this.buildEarlyFailure(descriptor, assetId, executionMethod, 'failed', 'UNSUPPORTED_TRANSPORT', msg, trace, collectionErrors, startedAt);
    }

    // Resolve credential reference strictly on backend after authorization check
    const authRecord = request.authorization as InfrastructureAuthorization;
    let credentialSecret: ResolvedCredentialSecret | null = null;
    if (profile.credentialRefId) {
      try {
        credentialSecret = this.credentials.resolveForAuthorizedUse(
          profile.credentialRefId,
          authRecord,
          {
            targetHost: profile.targetHost,
            platformFamily: profile.platformFamily,
            connectionMethod: profile.connectionMethod,
            operation: requiredOperation,
          }
        );
      } catch (err) {
        const code =
          err instanceof CredentialManagerError ? err.code : 'CREDENTIAL_RESOLUTION_FAILED';
        const msg =
          err instanceof CredentialManagerError
            ? err.message
            : 'Unable to resolve credential reference.';
        trace.push({ step: 3, stage: 'transport_selection', status: 'failed', message: msg });
        collectionErrors.push({
          code,
          stage: 'transport_selection',
          message: msg,
          recoverable: false,
          timestamp: new Date().toISOString(),
        });
        return this.buildEarlyFailure(descriptor, assetId, executionMethod, 'failed', code, msg, trace, collectionErrors, startedAt);
      }
    }

    trace.push({
      step: 3,
      stage: 'transport_selection',
      status: 'completed',
      message: `Selected '${executionMethod}' execution over '${profile.connectionMethod}' transport.`,
    });

    const asset: InfrastructureAsset = {
      id: assetId,
      name: profile.displayName,
      platformFamily: profile.platformFamily,
      targetAddress: profile.targetHost,
      connectionMethod: profile.connectionMethod,
    };

    const controller = new AbortController();
    const context: AssessmentModuleExecutionContext = {
      module: descriptor,
      asset,
      profile,
      authorization: authRecord,
      executionMethod,
      credentialSecret,
      moduleSettings: request.moduleSettings ?? {},
      offlineSnapshot: request.offlineSnapshot,
      signal: request.signal ?? controller.signal,
    };

    const knownSecrets = credentialSecret?.secretValue ? [credentialSecret.secretValue] : [];

    // Step 4: Collect only required read-only evidence
    const collected = await executable.collectReadOnlyEvidence(context);
    collectionErrors.push(...collected.errors);
    trace.push({
      step: 4,
      stage: 'evidence_collection',
      status: collected.evidence.length > 0 ? 'completed' : 'failed',
      message: `Collected ${collected.evidence.length} read-only evidence artifact(s).`,
    });

    // Step 5: Validate and normalize evidence & detect missing required evidence
    const validated = await executable.validateAndNormalizeEvidence(collected, context);
    collectionErrors.push(...validated.errors);

    const providedSet = new Set(collected.providedEvidenceSpecIds);
    const missingRequired = new Set<string>(validated.missingRequiredEvidenceIds);
    for (const reqEv of descriptor.requiredEvidence) {
      if (reqEv.required && !providedSet.has(reqEv.id)) {
        missingRequired.add(reqEv.id);
      }
    }
    const missingList = Array.from(missingRequired);

    trace.push({
      step: 5,
      stage: 'evidence_validation',
      status: missingList.length === 0 && validated.valid ? 'completed' : 'failed',
      message:
        missingList.length === 0 && validated.valid
          ? `Validated ${validated.normalizedEvidence.length} evidence artifact(s) against schema ${descriptor.evidenceSchema.schemaId}@${descriptor.evidenceSchema.version}.`
          : `Missing or invalid required evidence: ${missingList.join(', ') || 'schema validation failed'}.`,
    });

    // Step 6 & 7: Execute deterministic security checks on validated evidence & normalize findings
    const normalizedFindings: AssessmentControlFinding[] = [];
    if (validated.normalizedEvidence.length > 0) {
      const drafts = await executable.evaluateSecurityChecks(validated, context);
      trace.push({
        step: 6,
        stage: 'security_checks',
        status: 'completed',
        message: `Executed deterministic checks producing ${drafts.length} candidate finding(s).`,
      });

      for (const draft of drafts) {
        normalizedFindings.push(
          normalizeAssessmentControlFinding(
            draft,
            validated.normalizedEvidence,
            assetId,
            knownSecrets
          )
        );
      }
      trace.push({
        step: 7,
        stage: 'finding_generation',
        status: 'completed',
        message: `Normalized ${normalizedFindings.length} evidence-backed finding(s).`,
      });
    } else {
      trace.push({
        step: 6,
        stage: 'security_checks',
        status: 'skipped',
        message: 'Skipped security checks because no valid evidence was collected.',
      });
      trace.push({
        step: 7,
        stage: 'finding_generation',
        status: 'skipped',
        message: 'No check findings emitted without verified evidence.',
      });
    }

    // Step 8: Record missing evidence explicitly (NEVER treat missing evidence as PASS)
    for (const missingSpecId of missingList) {
      const spec = descriptor.requiredEvidence.find((e) => e.id === missingSpecId);
      const errMsg = `Required evidence '${spec?.name ?? missingSpecId}' was not collected or failed validation.`;
      collectionErrors.push({
        code: 'MISSING_REQUIRED_EVIDENCE',
        stage: 'evidence_validation',
        message: errMsg,
        evidenceId: missingSpecId,
        recoverable: true,
        timestamp: new Date().toISOString(),
      });
      normalizedFindings.push(
        createInsufficientEvidenceFinding({
          assetId,
          moduleId: descriptor.id,
          evidenceSpecId: missingSpecId,
          evidenceName: spec?.name ?? missingSpecId,
          evidenceSource: spec?.source ?? profile.connectionMethod,
          reason: errMsg,
        })
      );
    }

    trace.push({
      step: 8,
      stage: 'error_recording',
      status: 'completed',
      message: `Recorded ${collectionErrors.length} collection error(s) and ${missingList.length} missing-evidence record(s).`,
    });

    // Step 9: Assemble structured result & project findings onto SoVaEye contract
    const evidenceMap = new Map(validated.normalizedEvidence.map((ev) => [ev.evidenceId, ev]));
    const soVaEyeFindings = normalizedFindings.map((f) =>
      projectControlFindingToSoVaEye(f, asset, evidenceMap)
    );

    // Extract detected platform metadata from validated evidence if present
    let platformMetadata: DetectedPlatformMetadata | undefined;
    for (const ev of validated.normalizedEvidence) {
      const content = ev.content as Record<string, unknown>;
      const pm = content?.platformMetadata;
      if (pm && typeof pm === 'object' && !Array.isArray(pm)) {
        const rec = pm as Record<string, unknown>;
        platformMetadata = {
          ...(typeof rec.distribution === 'string' ? { distribution: rec.distribution } : {}),
          ...(typeof rec.distributionId === 'string' ? { distributionId: rec.distributionId } : {}),
          ...(typeof rec.distributionVersion === 'string'
            ? { distributionVersion: rec.distributionVersion }
            : {}),
          ...(typeof rec.kernelVersion === 'string' ? { kernelVersion: rec.kernelVersion } : {}),
          ...(typeof rec.architecture === 'string' ? { architecture: rec.architecture } : {}),
          ...(typeof rec.hostIdentifier === 'string' ? { hostIdentifier: rec.hostIdentifier } : {}),
          ...(typeof rec.supportedDistribution === 'boolean'
            ? { supportedDistribution: rec.supportedDistribution }
            : {}),
          ...(typeof rec.supportNote === 'string' ? { supportNote: rec.supportNote } : {}),
        };
        break;
      }
    }

    const finalStatus: AssessmentModuleExecutionResult['status'] =
      missingList.length > 0
        ? 'insufficient_evidence'
        : normalizedFindings.some(
              (f) => f.resultStatus === 'insufficient_evidence' || f.resultStatus === 'collection_error'
            ) &&
            !normalizedFindings.some(
              (f) => f.resultStatus === 'pass' || f.resultStatus === 'fail' || f.resultStatus === 'warning'
            )
          ? 'insufficient_evidence'
          : 'completed';

    trace.push({
      step: 9,
      stage: 'result_assembly',
      status: 'completed',
      message: `Assembled structured result with status '${finalStatus}'.`,
    });

    return {
      moduleId: descriptor.id,
      assetId,
      executionMethod,
      status: finalStatus,
      code:
        finalStatus === 'completed' ? 'ASSESSMENT_COMPLETED' : 'INSUFFICIENT_EVIDENCE',
      message:
        finalStatus === 'completed'
          ? `Assessment module '${descriptor.name}' completed with ${normalizedFindings.length} traceable finding(s).`
          : `Assessment module '${descriptor.name}' encountered missing or incomplete evidence (${missingList.join(', ') || 'see findings'}); unverified controls were marked insufficient_evidence rather than PASS.`,
      lifecycleTrace: trace,
      evidence: validated.normalizedEvidence,
      missingRequiredEvidenceIds: missingList,
      findings: normalizedFindings,
      soVaEyeFindings,
      collectionErrors,
      limitations: [...descriptor.knownLimitations],
      ...(platformMetadata ? { platformMetadata } : {}),
      startedAt,
      completedAt: new Date().toISOString(),
    };
  }

  private buildEarlyFailure(
    descriptor: { readonly id: string; readonly knownLimitations: readonly string[] },
    assetId: string,
    executionMethod: AssessmentExecutionMethod,
    status: 'failed' | 'not_implemented',
    code: string,
    message: string,
    lifecycleTrace: AssessmentLifecycleStepTrace[],
    collectionErrors: AssessmentCollectionError[],
    startedAt: string
  ): AssessmentModuleExecutionResult {
    return {
      moduleId: descriptor.id,
      assetId,
      executionMethod,
      status,
      code,
      message,
      lifecycleTrace,
      evidence: [],
      missingRequiredEvidenceIds: [],
      findings: [],
      soVaEyeFindings: [],
      collectionErrors,
      limitations: [...descriptor.knownLimitations],
      startedAt,
      completedAt: new Date().toISOString(),
    };
  }
}
