import { createHash } from 'node:crypto';
import type { Finding } from '../../types/sovaeye.ts';
import type {
  InfrastructureEvidence,
  InfrastructureFinding,
} from '../types.ts';
import {
  SIMULATION_EVIDENCE_ORIGIN,
  type EvidenceIntegrityCheckItem,
  type EvidenceIntegrityValidationReport,
  type SimulatedAdapterExecutionRecord,
} from './types.ts';

/**
 * Stamps every simulated evidence record with explicit `evidence_origin: 'simulation'`
 * and deterministic provenance metadata without altering its content hash.
 */
export function stampSimulationEvidence(
  items: readonly InfrastructureEvidence[],
  meta: {
    readonly environmentId: string;
    readonly scenarioId: string;
    readonly syntheticTargetId: string;
    readonly simulationMode: string;
  }
): InfrastructureEvidence[] {
  return items.map((ev) => ({
    ...ev,
    evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
    sourceMetadata: {
      ...(ev.sourceMetadata ?? {}),
      evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
      simulation_environment_id: meta.environmentId,
      simulation_scenario_id: meta.scenarioId,
      synthetic_target_id: meta.syntheticTargetId,
      protocol_simulation_mode: meta.simulationMode,
    },
  }));
}

/**
 * Stamps every simulated infrastructure finding with `evidence_origin: 'simulation'`.
 */
export function stampSimulationInfraFindings(
  findings: readonly InfrastructureFinding[]
): InfrastructureFinding[] {
  return findings.map((f) => ({
    ...f,
    evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
  }));
}

/**
 * Stamps every projected SoVaEye Finding with `evidence_origin: 'simulation'`
 * while preserving all existing finding semantics.
 */
export function stampSimulationSoVaEyeFindings(findings: readonly Finding[]): Finding[] {
  return findings.map((f) => ({
    ...f,
    evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
    evidence: {
      ...(f.evidence ?? {}),
      evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
    },
  }));
}

/**
 * Deterministically deduplicates evidence records sharing the same
 * (assetId, adapterId, evidenceType, integrity.digest) tuple.
 * Returns the deduplicated list plus a remapping table from removed duplicate
 * evidenceIds to their canonical surviving evidenceId.
 */
export function deduplicateSimulationEvidence(
  items: readonly InfrastructureEvidence[]
): {
  readonly deduplicated: InfrastructureEvidence[];
  readonly duplicateCount: number;
  readonly idRemap: Map<string, string>;
} {
  const seen = new Map<string, string>();
  const idRemap = new Map<string, string>();
  const deduplicated: InfrastructureEvidence[] = [];
  let duplicateCount = 0;

  for (const ev of items) {
    const key = `${ev.assetId}|${ev.adapterId}|${ev.evidenceType}|${ev.integrity.digest}`;
    const canonicalId = seen.get(key);
    if (canonicalId) {
      duplicateCount += 1;
      idRemap.set(ev.evidenceId, canonicalId);
      continue;
    }
    seen.set(key, ev.evidenceId);
    idRemap.set(ev.evidenceId, ev.evidenceId);
    deduplicated.push(ev);
  }

  return { deduplicated, duplicateCount, idRemap };
}

/**
 * Dedicated Stage 8M Evidence Integrity Validation Engine.
 * Independently verifies all 12 evidence provenance, reference, anti-fabrication,
 * redaction, and cross-target isolation invariants before persistence and export.
 */
export function validateSimulationEvidenceIntegrity(params: {
  readonly intendedAssetIds: ReadonlySet<string>;
  readonly evidence: readonly InfrastructureEvidence[];
  readonly infrastructureFindings: readonly InfrastructureFinding[];
  readonly soVaEyeFindings: readonly Finding[];
  readonly adapterExecutions: readonly SimulatedAdapterExecutionRecord[];
  readonly syntheticSecretsToVerifyScrubbed: readonly string[];
  readonly duplicateEvidenceRemoved?: number;
}): EvidenceIntegrityValidationReport {
  const checkedAt = new Date().toISOString();
  const checks: EvidenceIntegrityCheckItem[] = [];
  const violations: string[] = [];

  const evidenceMap = new Map<string, InfrastructureEvidence>();
  for (const ev of params.evidence) {
    evidenceMap.set(ev.evidenceId, ev);
  }

  // 1. Target binding: every evidence item belongs to an intended synthetic target
  const strayEvidence = params.evidence.filter(
    (ev) => !params.intendedAssetIds.has(ev.assetId)
  );
  checks.push({
    id: 'target_binding',
    name: 'Evidence belongs to intended synthetic target',
    passed: strayEvidence.length === 0,
    details:
      strayEvidence.length === 0
        ? `All ${params.evidence.length} evidence record(s) map to authorized synthetic targets.`
        : `${strayEvidence.length} evidence record(s) reference an unexpected assetId.`,
  });
  if (strayEvidence.length > 0) {
    violations.push(`Target binding violation on ${strayEvidence.length} evidence item(s).`);
  }

  // 2. Stable references & SHA-256 digest verification
  let digestMismatches = 0;
  let duplicateIds = 0;
  const seenIds = new Set<string>();
  for (const ev of params.evidence) {
    if (seenIds.has(ev.evidenceId)) {
      duplicateIds += 1;
    }
    seenIds.add(ev.evidenceId);
    const serialized = JSON.stringify(ev.content ?? {});
    const recomputed = createHash('sha256').update(serialized, 'utf8').digest('hex');
    if (recomputed !== ev.integrity.digest) {
      digestMismatches += 1;
    }
  }
  const refCheckPass = digestMismatches === 0 && duplicateIds === 0;
  checks.push({
    id: 'stable_references_and_digests',
    name: 'Evidence references are stable and SHA-256 digests verify',
    passed: refCheckPass,
    details: refCheckPass
      ? `Verified ${params.evidence.length} unique evidence IDs and SHA-256 integrity digests.`
      : `Detected ${duplicateIds} duplicate ID(s) and ${digestMismatches} SHA-256 digest mismatch(es).`,
  });
  if (!refCheckPass) {
    violations.push('Evidence ID uniqueness or SHA-256 digest integrity check failed.');
  }

  // 3. Consistent ISO-8601 timestamps
  const invalidTimestamps = params.evidence.filter((ev) => {
    const parsed = Date.parse(ev.collectedAt);
    return Number.isNaN(parsed);
  });
  checks.push({
    id: 'consistent_timestamps',
    name: 'Evidence timestamps are valid ISO-8601 values',
    passed: invalidTimestamps.length === 0,
    details:
      invalidTimestamps.length === 0
        ? `All ${params.evidence.length} evidence timestamps parsed cleanly.`
        : `${invalidTimestamps.length} evidence record(s) have invalid timestamps.`,
  });
  if (invalidTimestamps.length > 0) {
    violations.push('Invalid evidence timestamps detected.');
  }

  // 4. Evidence origin identifiable everywhere
  const missingOriginEvidence = params.evidence.filter(
    (ev) => ev.evidence_origin !== SIMULATION_EVIDENCE_ORIGIN
  );
  const missingOriginFindings = params.soVaEyeFindings.filter(
    (f) => f.evidence_origin !== SIMULATION_EVIDENCE_ORIGIN
  );
  const originPass =
    missingOriginEvidence.length === 0 && missingOriginFindings.length === 0;
  checks.push({
    id: 'origin_identifiable',
    name: 'Explicit evidence_origin: simulation marker preserved',
    passed: originPass,
    details: originPass
      ? `All ${params.evidence.length} evidence record(s) and ${params.soVaEyeFindings.length} finding(s) carry evidence_origin: simulation.`
      : `Missing simulation origin on ${missingOriginEvidence.length} evidence record(s) and ${missingOriginFindings.length} finding(s).`,
  });
  if (!originPass) {
    violations.push('Simulation provenance marker missing on evidence or findings.');
  }

  // 5. Infrastructure findings reference actual collected evidence
  const unbackedInfraFindings = params.infrastructureFindings.filter(
    (f) =>
      f.evidenceReferences.length === 0 ||
      f.evidenceReferences.some((ref) => !evidenceMap.has(ref))
  );
  checks.push({
    id: 'findings_reference_evidence',
    name: 'Infrastructure findings reference actual collected evidence',
    passed: unbackedInfraFindings.length === 0,
    details:
      unbackedInfraFindings.length === 0
        ? `All ${params.infrastructureFindings.length} infrastructure finding(s) trace directly to collected evidence IDs.`
        : `${unbackedInfraFindings.length} finding(s) reference missing evidence.`,
  });
  if (unbackedInfraFindings.length > 0) {
    violations.push('One or more infrastructure findings lack valid evidence references.');
  }

  // 6. Duplicate evidence handled deterministically
  const digestKeys = new Set<string>();
  let remainingDuplicates = 0;
  for (const ev of params.evidence) {
    const k = `${ev.assetId}|${ev.adapterId}|${ev.evidenceType}|${ev.integrity.digest}`;
    if (digestKeys.has(k)) remainingDuplicates += 1;
    digestKeys.add(k);
  }
  checks.push({
    id: 'duplicate_evidence_handling',
    name: 'Duplicate evidence handled deterministically',
    passed: remainingDuplicates === 0,
    details:
      remainingDuplicates === 0
        ? `Zero un-deduplicated duplicate evidence records remain (${params.duplicateEvidenceRemoved ?? 0} duplicate(s) removed).`
        : `${remainingDuplicates} duplicate evidence record(s) remained after normalization.`,
  });
  if (remainingDuplicates > 0) {
    violations.push('Duplicate evidence records were not deduplicated.');
  }

  // 7. Missing evidence never creates PASS
  const fabricatedPassOnMissing = params.soVaEyeFindings.filter(
    (f) =>
      f.result_status === 'pass' &&
      (!Array.isArray(f.evidence_references) || f.evidence_references.length === 0)
  );
  checks.push({
    id: 'missing_evidence_never_pass',
    name: 'Missing evidence never produces PASS',
    passed: fabricatedPassOnMissing.length === 0,
    details:
      fabricatedPassOnMissing.length === 0
        ? 'Zero PASS findings emitted without backing evidence.'
        : `${fabricatedPassOnMissing.length} PASS finding(s) emitted without evidence.`,
  });
  if (fabricatedPassOnMissing.length > 0) {
    violations.push('Detected PASS finding with missing evidence.');
  }

  // 8. Insufficient permissions never become PASS
  const permFailures = params.adapterExecutions.filter(
    (ex) =>
      ex.errorClassification === 'INSUFFICIENT_PERMISSIONS' ||
      ex.partialErrors.some((pe) => pe.httpStatus === 403 || /permission/i.test(pe.code))
  );
  const falsePassOnPermFailure = permFailures.filter((ex) => {
    const targetFindings = params.soVaEyeFindings.filter(
      (f) => f.affected_url === ex.targetHost && f.result_status === 'pass'
    );
    return targetFindings.length > 0;
  });
  checks.push({
    id: 'insufficient_permissions_never_pass',
    name: 'Insufficient permissions never become PASS',
    passed: falsePassOnPermFailure.length === 0,
    details:
      falsePassOnPermFailure.length === 0
        ? `Verified ${permFailures.length} permission-restricted target execution(s) produced zero PASS claims.`
        : `${falsePassOnPermFailure.length} permission-restricted target(s) falsely emitted PASS.`,
  });
  if (falsePassOnPermFailure.length > 0) {
    violations.push('Insufficient permissions resulted in PASS finding.');
  }

  // 9. Unsupported operations/vendors never become PASS
  const unsupportedExecs = params.adapterExecutions.filter(
    (ex) => ex.resultStatus === 'unsupported' || ex.errorClassification === 'UNSUPPORTED_VENDOR'
  );
  const falsePassOnUnsupported = unsupportedExecs.filter(
    (ex) => ex.collectionOutcome === 'passed' || ex.connectionOutcome === 'passed'
  );
  checks.push({
    id: 'unsupported_never_pass',
    name: 'Unsupported operations and vendors never become PASS',
    passed: falsePassOnUnsupported.length === 0,
    details:
      falsePassOnUnsupported.length === 0
        ? `Verified ${unsupportedExecs.length} unsupported vendor/operation check(s) failed closed.`
        : `${falsePassOnUnsupported.length} unsupported execution(s) reported passed.`,
  });
  if (falsePassOnUnsupported.length > 0) {
    violations.push('Unsupported operation/vendor reported passed.');
  }

  // 10. Incomplete collection explicitly reported
  const partialExecs = params.adapterExecutions.filter(
    (ex) => ex.partialErrors.length > 0 || ex.collectionOutcome === 'partial'
  );
  const unreportedPartials = partialExecs.filter(
    (ex) => ex.limitations.length === 0 && ex.partialErrors.length === 0
  );
  checks.push({
    id: 'incomplete_collection_reported',
    name: 'Incomplete collection is explicitly reported',
    passed: unreportedPartials.length === 0,
    details:
      unreportedPartials.length === 0
        ? `All ${partialExecs.length} partial/incomplete execution(s) carry explicit partial errors or limitations.`
        : `${unreportedPartials.length} partial execution(s) lacked explicit reporting.`,
  });
  if (unreportedPartials.length > 0) {
    violations.push('Incomplete collection lacked explicit limitation reporting.');
  }

  // 11. Secret redaction applied before persistence and export
  const serializedAll = JSON.stringify({
    evidence: params.evidence,
    infrastructureFindings: params.infrastructureFindings,
    soVaEyeFindings: params.soVaEyeFindings,
    adapterExecutions: params.adapterExecutions,
  });
  const leakedSecrets = params.syntheticSecretsToVerifyScrubbed.filter(
    (s) => s.length >= 8 && serializedAll.includes(s)
  );
  const hasRawPrivateKeyBlock = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(serializedAll);
  const secretRedactionPassed = leakedSecrets.length === 0 && !hasRawPrivateKeyBlock;
  checks.push({
    id: 'secret_redaction_enforced',
    name: 'Synthetic secrets redacted before persistence and export',
    passed: secretRedactionPassed,
    details: secretRedactionPassed
      ? `Verified zero leakage across ${params.syntheticSecretsToVerifyScrubbed.length} synthetic secret token(s) and PEM key patterns.`
      : `${leakedSecrets.length} synthetic secret(s) and/or raw private key block detected in output payload.`,
  });
  if (!secretRedactionPassed) {
    violations.push('Synthetic secret or private key material leaked into serialized evidence or findings.');
  }

  // 12. Cross-target isolation verified
  let crossTargetViolations = 0;
  for (const f of params.infrastructureFindings) {
    for (const refId of f.evidenceReferences) {
      const ev = evidenceMap.get(refId);
      if (ev && ev.assetId !== f.assetId) {
        crossTargetViolations += 1;
      }
    }
  }
  checks.push({
    id: 'cross_target_isolation',
    name: 'Cross-target evidence cannot leak between targets',
    passed: crossTargetViolations === 0,
    details:
      crossTargetViolations === 0
        ? 'Every finding strictly references evidence belonging to the exact same synthetic target assetId.'
        : `${crossTargetViolations} cross-target evidence reference mismatch(es) detected.`,
  });
  if (crossTargetViolations > 0) {
    violations.push('Cross-target evidence leakage detected between findings and evidence.');
  }

  return {
    valid: violations.length === 0,
    checkedAt,
    evidenceCount: params.evidence.length,
    findingCount: params.soVaEyeFindings.length,
    duplicateEvidenceRemoved: params.duplicateEvidenceRemoved ?? 0,
    checks,
    violations,
  };
}
