import { createHash } from 'crypto';
import type {
  ConfidenceLevel,
  Finding,
  FindingResultStatus,
  Severity,
  SeverityCounts,
  VerificationStatus,
} from '../types/sovaeye.ts';
import type {
  NormalizedAssessmentFinding,
  ScannerFindingDraft,
  ScannerPlugin,
} from './types.ts';
import {
  redactSecretsDeep,
  redactSecretsInString,
  redactUrlSecrets,
} from './modules/specSafety.ts';
import { deriveStableFindingRuleId } from '../ops/eventProducerHelpers.ts';

const DEFAULT_PASSIVE_LIMITATION =
  'Evaluated passively from observed HTTP, TLS, DNS, or operator-supplied specification/source evidence in this assessment snapshot without active exploitation or destructive probing.';

const VALID_SEVERITIES = new Set<Severity>([
  'Critical',
  'High',
  'Medium',
  'Low',
  'Informational',
]);

const VALID_STATUSES = new Set<VerificationStatus>([
  'Confirmed',
  'Potential Risk',
  'Informational Observation',
]);

const VALID_CONFIDENCES = new Set<ConfidenceLevel>(['High', 'Medium', 'Low']);

const VALID_RESULT_STATUSES = new Set<FindingResultStatus>([
  'pass',
  'fail',
  'warning',
  'insufficient_evidence',
  'not_applicable',
]);

const SEVERITY_RANK: Record<Severity, number> = {
  Critical: 5,
  High: 4,
  Medium: 3,
  Low: 2,
  Informational: 1,
};

function deriveResultStatus(
  id: string,
  severity: Severity,
  status: VerificationStatus,
  explicit?: FindingResultStatus
): FindingResultStatus {
  if (explicit && VALID_RESULT_STATUSES.has(explicit)) {
    return explicit;
  }
  if (id.endsWith('-INSUFFICIENT') || id === 'SECTXT-000') {
    return 'insufficient_evidence';
  }
  if (
    status === 'Confirmed' &&
    (severity === 'Critical' || severity === 'High' || severity === 'Medium')
  ) {
    return 'fail';
  }
  return 'warning';
}

function deriveEvidenceReferences(
  draft: ScannerFindingDraft,
  affectedUrl: string,
  evidence: Record<string, unknown>
): string[] {
  if (Array.isArray(draft.evidence_references) && draft.evidence_references.length > 0) {
    return Array.from(
      new Set(draft.evidence_references.map((item) => String(item).trim()).filter(Boolean))
    );
  }
  const refs: string[] = [affectedUrl];
  for (const key of Object.keys(evidence).slice(0, 6)) {
    refs.push(`evidence.${key}`);
  }
  return refs;
}

export function computeFindingFingerprint(parts: {
  id: string;
  category: string;
  title: string;
  affected_url: string;
  scanner_name: string;
}): string {
  const raw = `${parts.category}|${parts.title}|${parts.affected_url}|${parts.scanner_name}`;
  return createHash('sha256').update(raw, 'utf8').digest('hex').slice(0, 16);
}

export function normalizeFinding(
  draft: ScannerFindingDraft,
  plugin: Pick<ScannerPlugin, 'id' | 'category' | 'version'>,
  detectedAtIso?: string
): NormalizedAssessmentFinding {
  const id = String(draft.id || '').trim();
  const title = redactSecretsInString(String(draft.title || '').trim());
  const rawAffectedUrl = String(draft.affected_url || '').trim();
  const affectedUrl = redactUrlSecrets(rawAffectedUrl);
  if (!id || !title || !affectedUrl) {
    throw new Error(
      `Scanner '${plugin.id}' emitted an invalid finding missing required id, title, or affected_url.`
    );
  }

  const category = String(draft.category || plugin.category).trim() || plugin.category;
  const severity: Severity = VALID_SEVERITIES.has(draft.severity)
    ? draft.severity
    : 'Informational';
  const status: VerificationStatus = VALID_STATUSES.has(draft.status)
    ? draft.status
    : 'Informational Observation';
  const confidence: ConfidenceLevel = VALID_CONFIDENCES.has(draft.confidence)
    ? draft.confidence
    : 'Low';

  const detectedAt = draft.detected_at || detectedAtIso || new Date().toISOString();
  const rawEvidence =
    draft.evidence && typeof draft.evidence === 'object' && !Array.isArray(draft.evidence)
      ? { ...draft.evidence }
      : {};
  const evidence = redactSecretsDeep(rawEvidence, 16);
  const references = Array.isArray(draft.references)
    ? draft.references.map((r) => String(r)).filter(Boolean)
    : [];
  const cvssScore =
    typeof draft.cvss_score === 'number' && Number.isFinite(draft.cvss_score)
      ? draft.cvss_score
      : null;
  const resultStatus = deriveResultStatus(id, severity, status, draft.result_status);
  const evidenceReferences = deriveEvidenceReferences(draft, affectedUrl, evidence).map((ref) =>
    /^(?:https?|wss?):\/\//i.test(ref) ? redactUrlSecrets(ref) : redactSecretsInString(ref)
  );

  const fingerprint = computeFindingFingerprint({
    id,
    category,
    title,
    affected_url: affectedUrl,
    scanner_name: plugin.id,
  });

  const stableRuleId = deriveStableFindingRuleId({
    explicitRuleId: draft.rule_id,
    moduleId: plugin.id,
    scannerName: plugin.id,
    checkId: id,
    fingerprint,
  });

  const normalized: NormalizedAssessmentFinding = {
    id,
    ...(stableRuleId ? { rule_id: stableRuleId } : {}),
    title,
    category,
    severity,
    status,
    confidence,
    affected_url: affectedUrl,
    summary: redactSecretsInString(String(draft.summary || '').trim()),
    evidence,
    business_impact: redactSecretsInString(String(draft.business_impact || '').trim()),
    remediation: redactSecretsInString(String(draft.remediation || '').trim()),
    references,
    cvss_score: cvssScore,
    scanner_name: plugin.id,
    detected_at: detectedAt,
    fingerprint,
    module_id: plugin.id,
    module_version: plugin.version,
    result_status: resultStatus,
    evidence_references: evidenceReferences,
    limitations:
      typeof draft.limitations === 'string' && draft.limitations.trim()
        ? redactSecretsInString(draft.limitations.trim())
        : DEFAULT_PASSIVE_LIMITATION,
  };

  if (draft.cvss_vector !== undefined) {
    normalized.cvss_vector = draft.cvss_vector;
  }
  if (Array.isArray(draft.cwe_ids) && draft.cwe_ids.length > 0) {
    normalized.cwe_ids = [...draft.cwe_ids];
  }
  if (Array.isArray(draft.owasp_categories) && draft.owasp_categories.length > 0) {
    normalized.owasp_categories = [...draft.owasp_categories];
  }
  if (
    typeof draft.redacted_evidence_excerpt === 'string' &&
    draft.redacted_evidence_excerpt.trim()
  ) {
    normalized.redacted_evidence_excerpt = redactSecretsInString(
      draft.redacted_evidence_excerpt.trim()
    ).slice(0, 300);
  }

  return normalized;
}

export function deduplicateAndSortFindings<T extends Finding>(findings: T[]): T[] {
  const seen = new Set<string>();
  const unique: T[] = [];

  for (const item of findings) {
    const key =
      item.fingerprint ||
      computeFindingFingerprint({
        id: item.id,
        category: item.category,
        title: item.title,
        affected_url: item.affected_url,
        scanner_name: item.scanner_name,
      });
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(item);
  }

  return unique.sort((a, b) => {
    const sevDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    if (sevDiff !== 0) return sevDiff;
    const idDiff = a.id.localeCompare(b.id);
    if (idDiff !== 0) return idDiff;
    return a.affected_url.localeCompare(b.affected_url);
  });
}

export function summarizeSeverityCounts(findings: readonly Finding[]): SeverityCounts {
  const counts: SeverityCounts = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Informational: 0,
  };
  for (const finding of findings) {
    if (finding.severity in counts) {
      counts[finding.severity] += 1;
    }
  }
  return counts;
}
