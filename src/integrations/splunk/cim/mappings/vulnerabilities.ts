import type { SplunkNormalizedEvent } from '../../types.ts';
import {
  mapCanonicalSeverityToCimAlerts,
  validateCimConfidence,
  validateCimCvssScore,
  validateCimCvssVector,
  validateCimCweIds,
  validateCimEvidence,
  validateCimModuleVersion,
  validateCimOwaspCategories,
  validateCimSignature,
  validateCimSignatureId,
  validateCimTimestamp,
} from '../cimFieldValidators.ts';
import type {
  CimDatasetMapper,
  CimDatasetMapperContext,
  CimDatasetMappingOutput,
  CimOmittedFieldReason,
  CimValidatedVulnerabilityMetadata,
} from '../types.ts';

/**
 * Validates verified Phase E2-1A vulnerability-related metadata already present
 * on a canonical `SplunkNormalizedEvent` without fabricating CVEs, deriving CVSS
 * from severity, or inferring CWEs from prose.
 *
 * Used by future CIM Vulnerabilities profile extensions and metadata integrity tests.
 */
export function extractValidatedFindingVulnerabilityMetadata(
  event: SplunkNormalizedEvent,
  knownSecrets: readonly string[] = []
): {
  readonly metadata: CimValidatedVulnerabilityMetadata;
  readonly validatedEvidence: Record<string, unknown> | string | undefined;
  readonly omittedFields: readonly CimOmittedFieldReason[];
} {
  const details =
    event.details && typeof event.details === 'object' ? event.details : undefined;
  const fingerprint =
    details && typeof details.finding_fingerprint === 'string'
      ? details.finding_fingerprint
      : undefined;

  const metadata: {
    signature?: string;
    signature_id?: string;
    severity?: CimValidatedVulnerabilityMetadata['severity'];
    cvss?: number;
    cvss_vector?: string;
    cwe_ids?: readonly string[];
    owasp_categories?: readonly string[];
    confidence?: 'high' | 'medium' | 'low';
    detected_at?: string;
    module_version?: string;
  } = {};

  const omittedFields: CimOmittedFieldReason[] = [
    {
      field: 'cve',
      reason:
        'Omitted: SoVaEye defensive scanners do not emit verified CVE identifiers; never derived from product versions or descriptions.',
    },
    {
      field: 'dest',
      reason:
        'Omitted: Vulnerabilities dataset requires verified asset inventory host semantics not guaranteed across all passive/spec findings.',
    },
  ];

  const signature = validateCimSignature(event.title, knownSecrets);
  if (signature) metadata.signature = signature;

  const signatureId = validateCimSignatureId(event.rule_id, fingerprint);
  if (signatureId) metadata.signature_id = signatureId;

  const severity = mapCanonicalSeverityToCimAlerts(event.severity);
  if (severity) metadata.severity = severity;

  const cvss = validateCimCvssScore(details?.cvss_score);
  if (cvss !== undefined) {
    metadata.cvss = cvss;
  } else {
    omittedFields.push({
      field: 'cvss',
      reason:
        'Omitted: Verified numeric cvss_score (0.0–10.0) is absent; never derived from severity.',
    });
  }

  const cvssVector = validateCimCvssVector(details?.cvss_vector);
  if (cvssVector) metadata.cvss_vector = cvssVector;

  const cweIds = validateCimCweIds(details?.cwe_ids);
  if (cweIds) {
    metadata.cwe_ids = cweIds;
  } else {
    omittedFields.push({
      field: 'cwe_ids',
      reason:
        'Omitted: Verified CWE identifiers are absent; never inferred from finding text.',
    });
  }

  const owasp = validateCimOwaspCategories(
    details?.owasp_categories,
    knownSecrets
  );
  if (owasp) metadata.owasp_categories = owasp;

  const confidence = validateCimConfidence(event.confidence);
  if (confidence) metadata.confidence = confidence;

  const detectedAt = validateCimTimestamp(details?.detected_at);
  if (detectedAt) metadata.detected_at = detectedAt;

  const moduleVersion = validateCimModuleVersion(details?.module_version);
  if (moduleVersion) metadata.module_version = moduleVersion;

  const validatedEvidence = validateCimEvidence(event.evidence, knownSecrets);

  return {
    metadata: Object.freeze({ ...metadata }),
    validatedEvidence,
    omittedFields: Object.freeze(omittedFields),
  };
}

/**
 * Deferred CIM 5.x Vulnerabilities Dataset Mapper scaffold.
 *
 * Intentionally NOT enabled in `cim_5x_v1` (`enabledInProfiles: []`):
 * - Phase E2A determined that SoVaEye's current `finding.created` and
 *   `finding.severity_changed` events map primarily to CIM Alerts.
 * - CIM Vulnerabilities requires verified asset inventory (`dest`), vulnerability
 *   lifecycle state, and/or verified CVE provenance that is not universally present
 *   across passive web/API posture checks.
 * - Registered as an extensible, zero-producer-change hook for future profiles.
 */
export const cimVulnerabilitiesMapper: CimDatasetMapper = Object.freeze({
  dataset: 'vulnerabilities',
  cimDataModelName: 'Vulnerabilities',
  cimSpecVersion: '5.x',
  mapperVersion: '0.1.0-deferred',
  supportedEventTypes: Object.freeze([]),
  enabledInProfiles: Object.freeze([]),

  map(
    event: SplunkNormalizedEvent,
    context: CimDatasetMapperContext
  ): CimDatasetMappingOutput {
    const evaluated = extractValidatedFindingVulnerabilityMetadata(
      event,
      context.knownSecretsToScrub
    );
    return {
      dataset: 'vulnerabilities',
      fields: Object.freeze({ ...evaluated.metadata }),
      mappedFieldNames: Object.freeze(Object.keys(evaluated.metadata)),
      omittedFields: evaluated.omittedFields,
    };
  },
});
