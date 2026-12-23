import { createHash } from 'crypto';
import type {
  ConfidenceLevel,
  Finding,
  Severity,
  VerificationStatus,
} from '../types/sovaeye.ts';
import type {
  InfrastructureEvidence,
  InfrastructureFinding,
  PlatformFamilyId,
} from './types.ts';
import { redactSecretString } from './credentialManager.ts';

const VALID_SEVERITIES = new Set<Severity>([
  'Critical',
  'High',
  'Medium',
  'Low',
  'Informational',
]);

const VALID_CONFIDENCES = new Set<ConfidenceLevel>(['High', 'Medium', 'Low']);

const VALID_STATUSES = new Set<VerificationStatus>([
  'Confirmed',
  'Potential Risk',
  'Informational Observation',
]);

export interface InfrastructureFindingDraft {
  readonly id?: string;
  readonly assetId: string;
  readonly platform: PlatformFamilyId;
  readonly adapterId: string;
  readonly ruleId: string;
  readonly title: string;
  readonly category: string;
  readonly severity: Severity;
  readonly confidence: ConfidenceLevel;
  readonly status?: VerificationStatus;
  readonly description: string;
  readonly evidenceReferences: readonly string[];
  readonly remediationGuidance: string;
  readonly complianceReferences?: readonly string[];
  readonly affectedTarget: string;
  readonly detectedAt?: string;
  readonly cvssScore?: number | null;
  readonly cweIds?: readonly string[];
}

export type NormalizeInfrastructureFindingInput = InfrastructureFindingDraft;

export function computeInfrastructureFindingFingerprint(parts: {
  assetId: string;
  platform: PlatformFamilyId;
  adapterId: string;
  ruleId: string;
  affectedTarget: string;
}): string {
  const raw = `${parts.assetId}|${parts.platform}|${parts.adapterId}|${parts.ruleId}|${parts.affectedTarget}`;
  return createHash('sha256').update(raw, 'utf8').digest('hex').slice(0, 16);
}

/**
 * Normalizes an infrastructure finding and strictly enforces that every finding
 * is backed by at least one verified evidence reference (never emitting
 * evidence-free findings).
 */
export function normalizeInfrastructureFinding(
  draft: InfrastructureFindingDraft,
  availableEvidence: readonly InfrastructureEvidence[],
  knownSecretsToScrub: readonly string[] = []
): InfrastructureFinding {
  const assetId = String(draft.assetId || '').trim();
  const adapterId = String(draft.adapterId || '').trim();
  const ruleId = String(draft.ruleId || '').trim();
  const title = String(draft.title || '').trim();
  const affectedTarget = String(draft.affectedTarget || '').trim();

  if (!assetId || !adapterId || !ruleId || !title || !affectedTarget) {
    throw new Error(
      'Infrastructure finding requires assetId, adapterId, ruleId, title, and affectedTarget.'
    );
  }

  const evidenceIds = new Set(availableEvidence.map((ev) => ev.evidenceId));
  const validRefs = Array.from(
    new Set(
      (draft.evidenceReferences || [])
        .map((id) => String(id).trim())
        .filter((id) => id && evidenceIds.has(id))
    )
  );

  if (validRefs.length === 0) {
    throw new Error(
      `Refused to emit infrastructure finding '${ruleId}': findings must reference at least one collected evidence record.`
    );
  }

  const fingerprint = computeInfrastructureFindingFingerprint({
    assetId,
    platform: draft.platform,
    adapterId,
    ruleId,
    affectedTarget,
  });

  const severity: Severity = VALID_SEVERITIES.has(draft.severity)
    ? draft.severity
    : 'Informational';
  const confidence: ConfidenceLevel = VALID_CONFIDENCES.has(draft.confidence)
    ? draft.confidence
    : 'Low';
  const status: VerificationStatus =
    draft.status && VALID_STATUSES.has(draft.status)
      ? draft.status
      : 'Informational Observation';

  const evidenceMapById = new Map(availableEvidence.map((ev) => [ev.evidenceId, ev]));
  const inferredOrigin = validRefs
    .map((id) => evidenceMapById.get(id)?.evidence_origin)
    .find((origin) => Boolean(origin));

  return {
    id: draft.id?.trim() || `INFRA-${ruleId.toUpperCase()}-${fingerprint.slice(0, 6).toUpperCase()}`,
    assetId,
    platform: draft.platform,
    adapterId,
    ruleId,
    title: redactSecretString(title, knownSecretsToScrub),
    category: String(draft.category || 'Infrastructure Configuration').trim(),
    severity,
    confidence,
    status,
    description: redactSecretString(String(draft.description || '').trim(), knownSecretsToScrub),
    evidenceReferences: validRefs,
    remediationGuidance: redactSecretString(
      String(draft.remediationGuidance || '').trim(),
      knownSecretsToScrub
    ),
    complianceReferences: Array.isArray(draft.complianceReferences)
      ? draft.complianceReferences.map((c) => String(c).trim()).filter(Boolean)
      : [],
    detectedAt: draft.detectedAt || new Date().toISOString(),
    fingerprint,
    affectedTarget,
    ...(draft.cvssScore !== undefined ? { cvssScore: draft.cvssScore } : {}),
    ...(Array.isArray(draft.cweIds) && draft.cweIds.length > 0
      ? { cweIds: [...draft.cweIds] }
      : {}),
    ...(inferredOrigin ? { evidence_origin: inferredOrigin } : {}),
  };
}

/**
 * Projects a normalized InfrastructureFinding onto the existing SoVaEye Finding
 * contract so existing ReportsView, ComparisonView, and PDF/HTML/JSON exports
 * remain 100% compatible.
 */
export function toSoVaEyeFinding(
  finding: InfrastructureFinding,
  evidenceMap: ReadonlyMap<string, InfrastructureEvidence>
): Finding {
  const attachedEvidence = finding.evidenceReferences
    .map((id) => evidenceMap.get(id))
    .filter((ev): ev is InfrastructureEvidence => Boolean(ev))
    .map((ev) => ({
      evidenceId: ev.evidenceId,
      evidenceType: ev.evidenceType,
      sourceType: ev.sourceType,
      collectedAt: ev.collectedAt,
      sha256: ev.integrity.digest,
      ...(ev.evidence_origin ? { evidence_origin: ev.evidence_origin } : {}),
    }));

  const origin =
    finding.evidence_origin ??
    attachedEvidence.find((ev) => ev.evidence_origin)?.evidence_origin;

  return {
    id: finding.id,
    title: finding.title,
    category: finding.category,
    severity: finding.severity,
    status: finding.status,
    confidence: finding.confidence,
    affected_url: finding.affectedTarget,
    summary: finding.description,
    evidence: {
      asset_id: finding.assetId,
      platform: finding.platform,
      rule_id: finding.ruleId,
      ...(origin ? { evidence_origin: origin } : {}),
      evidence_references: attachedEvidence,
    },
    business_impact: `Infrastructure posture finding on ${finding.platform} asset '${finding.assetId}'.`,
    remediation: finding.remediationGuidance,
    references: [...finding.complianceReferences],
    cvss_score: finding.cvssScore ?? null,
    scanner_name: finding.adapterId,
    detected_at: finding.detectedAt,
    fingerprint: finding.fingerprint,
    module_id: finding.adapterId,
    evidence_references: [...finding.evidenceReferences],
    ...(finding.cweIds ? { cwe_ids: [...finding.cweIds] } : {}),
    ...(origin ? { evidence_origin: origin } : {}),
  };
}
