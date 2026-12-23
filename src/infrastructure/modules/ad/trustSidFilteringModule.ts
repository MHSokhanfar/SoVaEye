import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  buildAdSectionEvidence,
  parseAndValidateAdOfflineBundle,
  type AdBundleDomainMetadata,
  type AdBundleExecutionContextMetadata,
  type AdBundleScopeMetadata,
  type ValidatedAdBundleEnvelope,
} from './bundleSchema.ts';

export const AD_TRUST_SID_FILTERING_MODULE_ID = 'ad_trust_sid_filtering';
export const AD_TRUST_SID_FILTERING_EVIDENCE_ID = 'ad_trust_objects';

export interface NormalizedAdTrustRecord {
  readonly targetName: string;
  readonly trustType: string;
  readonly trustDirection: string;
  readonly isIntraForest: boolean | null;
  readonly trustAttributesBitmask: number | null;
  readonly sidFilteringQuarantined: boolean | null;
  readonly treatAsExternal: boolean | null;
  readonly selectiveAuthentication: boolean | null;
  readonly tgtDelegationEnabled: boolean | null;
  readonly usesRc4Encryption: boolean | null;
  readonly usesAesEncryption: boolean | null;
}

export interface NormalizedAdTrustsEvidence {
  readonly status: string;
  readonly querySucceeded: boolean;
  readonly trustCount: number;
  readonly trusts: readonly NormalizedAdTrustRecord[];
  readonly sidHistoryAccountCount: number | null;
  readonly truncated: boolean;
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asStr(v: unknown, fallback = 'Unknown', maxLen = 128): string {
  if (typeof v !== 'string') return fallback;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : fallback;
}

export function normalizeAdTrustsEvidence(
  rawSection: Record<string, unknown>
): NormalizedAdTrustsEvidence {
  const rawTrusts = Array.isArray(rawSection.trusts) ? rawSection.trusts : [];
  const trusts: NormalizedAdTrustRecord[] = rawTrusts
    .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
    .slice(0, 100)
    .map((item) => {
      const r = item as Record<string, unknown>;
      const mask = asNullableInt(r.trustAttributesBitmask);
      const trustType = asStr(r.trustType, 'Unknown', 64);
      const isIntraForest =
        asNullableBool(r.isIntraForest) ??
        (mask !== null ? (mask & 0x20) !== 0 : null);

      // Decode standard Microsoft trustAttributes bitmask only when numeric mask is present
      const sidFilteringQuarantined =
        asNullableBool(r.sidFilteringQuarantined) ??
        (mask !== null ? (mask & 0x4) !== 0 : null);
      const treatAsExternal =
        asNullableBool(r.treatAsExternal) ??
        (mask !== null ? (mask & 0x40) !== 0 : null);
      const selectiveAuthentication =
        asNullableBool(r.selectiveAuthentication) ??
        (mask !== null ? (mask & 0x10) !== 0 : null);
      const tgtDelegationEnabled =
        asNullableBool(r.tgtDelegationEnabled) ??
        (mask !== null
          ? (mask & 0x800) !== 0
            ? true
            : (mask & 0x200) !== 0
              ? false
              : null
          : null);
      const usesRc4Encryption =
        asNullableBool(r.usesRc4Encryption) ??
        (mask !== null ? (mask & 0x80) !== 0 : null);

      return {
        targetName: asStr(r.targetName, 'unknown-trust', 128),
        trustType,
        trustDirection: asStr(r.trustDirection, 'Unknown', 32),
        isIntraForest,
        trustAttributesBitmask: mask,
        sidFilteringQuarantined,
        treatAsExternal,
        selectiveAuthentication,
        tgtDelegationEnabled,
        usesRc4Encryption,
        usesAesEncryption: asNullableBool(r.usesAesEncryption),
      };
    });

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    querySucceeded: rawSection.querySucceeded !== false && rawSection.status !== 'unavailable',
    trustCount: asNullableInt(rawSection.trustCount) ?? trusts.length,
    trusts,
    sidHistoryAccountCount: asNullableInt(rawSection.sidHistoryAccountCount),
    truncated: Boolean(rawSection.truncated),
  };
}

function isInboundOrBi(direction: string): boolean {
  const lower = direction.toLowerCase();
  return lower.includes('inbound') || lower.includes('bidirectional') || lower === 'both';
}

function isForestTrust(t: NormalizedAdTrustRecord): boolean {
  const lower = t.trustType.toLowerCase();
  if (lower.includes('forest')) return true;
  if (t.trustAttributesBitmask !== null && (t.trustAttributesBitmask & 0x8) !== 0) return true;
  return false;
}

export const adTrustSidFilteringModule: ExecutableAssessmentModule = {
  id: AD_TRUST_SID_FILTERING_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateAdOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: AD_TRUST_SID_FILTERING_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedAdBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.trusts;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_AD_TRUSTS_SECTION',
            stage: 'evidence_collection',
            message:
              'Active Directory offline evidence bundle does not contain a modules.trusts section (collect with sovaeye-ad-collector.ps1 v1.1.0+).',
            evidenceId: AD_TRUST_SID_FILTERING_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildAdSectionEvidence({
      context,
      bundle,
      evidenceType: AD_TRUST_SID_FILTERING_EVIDENCE_ID,
      sectionName: 'trusts',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [AD_TRUST_SID_FILTERING_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    collected: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = collected.evidence.find((e) => e.evidenceType === AD_TRUST_SID_FILTERING_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [AD_TRUST_SID_FILTERING_EVIDENCE_ID],
        errors: collected.errors,
      };
    }

    const rawContent = asRecord(ev.content);
    const section = asRecord(rawContent.section);
    const normalized = normalizeAdTrustsEvidence(section);

    return {
      valid: true,
      normalizedEvidence: [
        {
          ...ev,
          content: {
            ...rawContent,
            normalizedTrusts: normalized,
          },
        },
      ],
      missingRequiredEvidenceIds: [],
      errors: collected.errors,
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const ev = validated.normalizedEvidence.find(
      (e) => e.evidenceType === AD_TRUST_SID_FILTERING_EVIDENCE_ID
    );
    if (!ev) return [];

    const content = asRecord(ev.content);
    const data = content.normalizedTrusts as NormalizedAdTrustsEvidence;
    const scope = content.scope as AdBundleScopeMetadata | undefined;
    const execCtx = content.executionContext as AdBundleExecutionContextMetadata | undefined;
    const domain = content.domain as AdBundleDomainMetadata | undefined;
    const filename = String(ev.sourceMetadata?.filename || 'ad-bundle.json');
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours || 0);
    const collectedAtIso = String(ev.collectedAt);
    const sectionErrors = Array.isArray(content.bundleErrors)
      ? (content.bundleErrors as Array<{ code?: string; message?: string; item?: string }>)
      : [];

    const findings: AssessmentControlFindingDraft[] = [];
    const push = (draft: {
      controlId: string;
      title: string;
      severity: AssessmentControlFindingDraft['severity'];
      resultStatus: AssessmentControlFindingDraft['resultStatus'];
      confidence: AssessmentControlFindingDraft['confidence'];
      evidenceQuality: AssessmentControlFindingDraft['evidenceQuality'];
      evidenceSource: string;
      technicalExplanation: string;
      riskAndImpact: string;
      remediationGuidance: string;
    }) => {
      findings.push({
        moduleId: AD_TRUST_SID_FILTERING_MODULE_ID,
        controlId: draft.controlId,
        title: draft.title,
        severity: draft.severity,
        resultStatus: draft.resultStatus,
        evidenceReferences: [ev.evidenceId],
        evidenceSource: draft.evidenceSource,
        evidenceTimestamp: collectedAtIso,
        technicalExplanation: draft.technicalExplanation,
        riskAndImpact: draft.riskAndImpact,
        remediationGuidance: draft.remediationGuidance,
        confidence: draft.confidence,
        evidenceQuality: draft.evidenceQuality,
        benchmarkMapping: [
          'Microsoft Active Directory Forest & Domain Trust Security Considerations',
          'CIS Microsoft Windows Server / Active Directory Benchmark — Trust Hardening',
        ],
      });
    };

    const scopeNote = `Scope boundary: Trust metadata queried from domain ${domain?.dnsRoot || 'unknown'} via ${scope?.queriedDomainController || 'unknown DC'}. Evaluates TrustedDomain attribute flags from the queried domain perspective only; does not inspect foreign-domain ACLs or prove an exploitable cross-trust attack path.`;

    // AD-TRUST-000: Evidence completeness & staleness
    if (!data.querySucceeded || data.status === 'unavailable' || data.status === 'uncollected') {
      push({
        controlId: 'AD-TRUST-000',
        title: 'AD Trust Enumeration Evidence Unavailable or Uncollected',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'missing',
        evidenceSource: `${filename} :: modules.trusts`,
        technicalExplanation:
          execCtx && !execCtx.adPowerShellModuleAvailable
            ? `ActiveDirectory PowerShell module was unavailable during collection. Trust objects could not be queried. Missing trust evidence never defaults to PASS. ${scopeNote}`
            : `TrustedDomain object query did not complete (status='${data.status}', errors=${sectionErrors.length}). Missing trust evidence never evaluates as PASS. ${scopeNote}`,
        riskAndImpact: 'Cross-forest/external trust SID filtering gaps and TGT delegation cannot be assessed without verified TrustedDomain metadata.',
        remediationGuidance: 'Run collectors/ad/sovaeye-ad-collector.ps1 with RSAT ActiveDirectory module installed.',
      });
      return findings;
    }

    if (data.status === 'error' || sectionErrors.length > 0 || data.truncated) {
      push({
        controlId: 'AD-TRUST-000',
        title: data.truncated
          ? 'AD Trust Enumeration Reached Record Limit'
          : 'AD Trust Enumeration Recorded Partial Errors',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.trusts`,
        technicalExplanation: `Section status='${data.status}', truncated=${String(data.truncated)}, errors=${sectionErrors.length}. ${scopeNote}`,
        riskAndImpact: 'Partial trust metadata could omit an unhardened trust boundary.',
        remediationGuidance: 'Re-run trust enumeration verifying zero collection errors.',
      });
    } else if (stale) {
      push({
        controlId: 'AD-TRUST-000',
        title: 'AD Trust Bundle Exceeds 7-Day Freshness Window',
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: collectedAt`,
        technicalExplanation: `Offline bundle is ${ageHours} hours old (collectedAt=${collectedAtIso}). ${scopeNote}`,
        riskAndImpact: 'Trust attributes or selective authentication settings may have changed since export.',
        remediationGuidance: 'Refresh offline evidence via sovaeye-ad-collector.ps1.',
      });
    }

    if (data.trustCount === 0 && data.trusts.length === 0) {
      push({
        controlId: 'AD-TRUST-001',
        title: 'No Active Directory Domain or Forest Trusts Configured',
        severity: 'Informational',
        resultStatus: 'not_applicable',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.trusts`,
        technicalExplanation: `Verified trust query returned 0 TrustedDomain objects in ${domain?.dnsRoot || 'this domain'}. Cross-trust SID filtering and selective authentication checks are not_applicable. ${scopeNote}`,
        riskAndImpact: 'Single-domain isolation eliminates cross-domain/cross-forest trust boundary exposure.',
        remediationGuidance: 'No action required.',
      });
      return findings;
    }

    // Separate trusts cleanly
    const externalTrusts = data.trusts.filter(
      (t) => t.isIntraForest === false && !isForestTrust(t)
    );
    const forestTrusts = data.trusts.filter(
      (t) => t.isIntraForest === false && isForestTrust(t)
    );
    const intraForestTrusts = data.trusts.filter((t) => t.isIntraForest === true);
    const unclassifiedTrusts = data.trusts.filter((t) => t.isIntraForest === null);

    // AD-TRUST-001: External Trust SID Filtering / Quarantine
    const incompleteExternal = externalTrusts.filter(
      (t) => t.sidFilteringQuarantined === null
    );
    const unquarantinedExternal = externalTrusts.filter(
      (t) => t.sidFilteringQuarantined === false
    );
    if (externalTrusts.length > 0) {
      if (unquarantinedExternal.length > 0) {
        push({
          controlId: 'AD-TRUST-001',
          title: `External Trust(s) Without SID Filtering Quarantine (${unquarantinedExternal.length})`,
          severity: 'Critical',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.trusts.trusts`,
          technicalExplanation: `Detected ${unquarantinedExternal.length} external trust(s) missing TRUST_ATTRIBUTE_QUARANTINED_DOMAIN (0x4): ${unquarantinedExternal
            .map((t) => `${t.targetName} (direction=${t.trustDirection}, mask=${t.trustAttributesBitmask ?? 'n/a'})`)
            .join('; ')}. ${scopeNote}`,
          riskAndImpact:
            'Without SID filtering quarantine on an external trust, forged or legacy sIDHistory claims from the trusted external domain are accepted during authorization.',
          remediationGuidance:
            'Enable SID filtering (`netdom trust <Domain> /domain:<TrustedDomain> /quarantine:Yes`) unless a documented migration actively requires exceptions.',
        });
      } else if (incompleteExternal.length > 0) {
        push({
          controlId: 'AD-TRUST-001',
          title: 'External Trust SID Filtering Attributes Incomplete',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          confidence: 'High',
          evidenceQuality: 'partial',
          evidenceSource: `${filename} :: modules.trusts.trusts`,
          technicalExplanation: `${incompleteExternal.length} external trust(s) lacked trustAttributesBitmask or sidFilteringQuarantined boolean (${incompleteExternal.map((t) => t.targetName).join(', ')}). Incomplete trust metadata is never assumed secure. ${scopeNote}`,
          riskAndImpact: 'SID filtering quarantine status cannot be confirmed without trustAttributes bitmask metadata.',
          remediationGuidance: 'Verify Get-ADTrust includes TrustAttributes integer bitmask.',
        });
      } else {
        push({
          controlId: 'AD-TRUST-001',
          title: `External Trust SID Filtering (Quarantine) Enabled (${externalTrusts.length})`,
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.trusts.trusts`,
          technicalExplanation: `All ${externalTrusts.length} external trust(s) enforce TRUST_ATTRIBUTE_QUARANTINED_DOMAIN (0x4). ${scopeNote}`,
          riskAndImpact: 'SID filtering rejects unverified foreign SIDs across external domain trust boundaries.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-TRUST-002: Forest Trust SID Filtering & Intra-Forest Boundary Nuance
    if (forestTrusts.length > 0) {
      const relaxedForest = forestTrusts.filter(
        (t) => t.treatAsExternal === false && t.sidFilteringQuarantined === false
      );
      const incompleteForest = forestTrusts.filter(
        (t) => t.treatAsExternal === null && t.sidFilteringQuarantined === null
      );

      if (incompleteForest.length > 0 && relaxedForest.length === 0) {
        push({
          controlId: 'AD-TRUST-002',
          title: 'Forest Trust SID Filtering / TreatAsExternal Metadata Incomplete',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          confidence: 'Medium',
          evidenceQuality: 'partial',
          evidenceSource: `${filename} :: modules.trusts.trusts`,
          technicalExplanation: `${incompleteForest.length} forest trust(s) lacked trustAttributes flags (${incompleteForest.map((t) => t.targetName).join(', ')}). ${scopeNote}`,
          riskAndImpact: 'Forest trust SID filtering posture (Quarantined / TreatAsExternal) cannot be verified.',
          remediationGuidance: 'Re-collect trustAttributes bitmasks for every forest trust.',
        });
      } else if (relaxedForest.length > 0) {
        push({
          controlId: 'AD-TRUST-002',
          title: `Forest Trust(s) Without Quarantine or TreatAsExternal Hardening (${relaxedForest.length})`,
          severity: 'Medium',
          resultStatus: 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.trusts.trusts`,
          technicalExplanation: `${relaxedForest.length} cross-forest trust(s) rely solely on default forest SID filtering without TRUST_ATTRIBUTE_TREAT_AS_EXTERNAL (0x40) or Quarantine (0x4): ${relaxedForest
            .map((t) => `${t.targetName} (direction=${t.trustDirection})`)
            .join('; ')}. Default forest trusts allow SIDs belonging to the partner forest’s registered SID prefixes/namespaces. ${scopeNote}`,
          riskAndImpact:
            'If a partner forest shares SID namespaces or holds sensitive sIDHistory claims across domains, default forest-trust filtering trusts SIDs within the partner forest’s claimed prefix unless TreatAsExternal or Quarantine is applied.',
          remediationGuidance:
            'Evaluate enabling `netdom trust ... /EnableSIDHistory:No` and `TreatAsExternal` / Quarantine for external or M&A partner forests.',
        });
      } else {
        push({
          controlId: 'AD-TRUST-002',
          title: `Forest Trust SID Filtering Hardening Configured (${forestTrusts.length})`,
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.trusts.trusts`,
          technicalExplanation: `All ${forestTrusts.length} forest trust(s) have Quarantine or TreatAsExternal SID-filtering flags enabled. ${scopeNote}`,
          riskAndImpact: 'Limits cross-forest SID history acceptance.',
          remediationGuidance: 'No action required.',
        });
      }
    } else if (intraForestTrusts.length > 0 || unclassifiedTrusts.length > 0) {
      push({
        controlId: 'AD-TRUST-002',
        title:
          unclassifiedTrusts.length > 0
            ? 'Trust Classification Metadata Incomplete (Intra-Forest vs External)'
            : `Intra-Forest Parent-Child / Tree-Root Trusts Observed (${intraForestTrusts.length})`,
        severity: unclassifiedTrusts.length > 0 ? 'Medium' : 'Informational',
        resultStatus: unclassifiedTrusts.length > 0 ? 'insufficient_evidence' : 'pass',
        confidence: 'High',
        evidenceQuality: unclassifiedTrusts.length > 0 ? 'partial' : 'verified',
        evidenceSource: `${filename} :: modules.trusts.trusts`,
        technicalExplanation:
          unclassifiedTrusts.length > 0
            ? `${unclassifiedTrusts.length} trust object(s) lacked intra-forest classification metadata. Never infer trust boundaries from incomplete metadata. ${scopeNote}`
            : `Detected ${intraForestTrusts.length} intra-forest trust(s) (${intraForestTrusts.map((t) => t.targetName).join(', ')}). By Active Directory design, intra-forest trusts do not enforce SID filtering because the Forest—not individual child domains—is the security boundary. ${scopeNote}`,
        riskAndImpact:
          unclassifiedTrusts.length > 0
            ? 'Missing trust classification prevents verifying whether SID filtering applies.'
            : 'Administrative compromise of any domain within the same forest should be treated as a potential escalation path to the forest root.',
        remediationGuidance:
          unclassifiedTrusts.length > 0
            ? 'Ensure IsIntraForest and TrustAttributes are included in offline trust exports.'
            : 'Treat all Domain Controllers across every domain in this forest at equivalent Tier-0 trust.',
      });
    }

    // AD-TRUST-003: Cross-Trust TGT Delegation (0x800)
    const crossBoundaryTrusts = data.trusts.filter((t) => t.isIntraForest === false);
    if (crossBoundaryTrusts.length > 0) {
      const tgtEnabled = crossBoundaryTrusts.filter((t) => t.tgtDelegationEnabled === true);
      const tgtUnknown = crossBoundaryTrusts.filter((t) => t.tgtDelegationEnabled === null);

      if (tgtEnabled.length > 0) {
        push({
          controlId: 'AD-TRUST-003',
          title: `Cross-Trust Kerberos TGT Delegation Enabled (${tgtEnabled.length} Trust(s))`,
          severity: 'High',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.trusts.trusts`,
          technicalExplanation: `TRUST_ATTRIBUTE_CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION (0x800) is set on: ${tgtEnabled.map((t) => `${t.targetName} (${t.trustType})`).join(', ')}. ${scopeNote}`,
          riskAndImpact:
            'Allowing full Kerberos TGT delegation across an external or forest trust exposes forwarded TGTs of authenticating users to hosts configured for unconstrained delegation in the partner forest.',
          remediationGuidance:
            'Disable cross-trust TGT delegation (`netdom trust <Domain> /domain:<TrustedDomain> /EnableTgtDelegation:No`) immediately unless explicitly required and mitigated.',
        });
      } else if (tgtUnknown.length === crossBoundaryTrusts.length) {
        push({
          controlId: 'AD-TRUST-003',
          title: 'Cross-Trust TGT Delegation Flag Uncollected',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          confidence: 'Medium',
          evidenceQuality: 'partial',
          evidenceSource: `${filename} :: modules.trusts.trusts`,
          technicalExplanation: `Trust attributes bitmask lacked TGT delegation flag verification across ${tgtUnknown.length} cross-boundary trust(s). ${scopeNote}`,
          riskAndImpact: 'Cross-trust unconstrained TGT forwarding cannot be ruled out without bitmask verification.',
          remediationGuidance: 'Ensure collector exports raw trustAttributes integer bitmasks.',
        });
      } else {
        push({
          controlId: 'AD-TRUST-003',
          title: 'Cross-Trust TGT Delegation Disabled Across Evaluated External/Forest Trusts',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.trusts.trusts`,
          technicalExplanation: `Checked ${crossBoundaryTrusts.length - tgtUnknown.length} cross-boundary trust(s); cross-organization TGT delegation is disabled. ${scopeNote}`,
          riskAndImpact: 'Blocks cross-forest forwarded TGT harvesting via unconstrained delegation.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-TRUST-004: Selective Authentication on Inbound / Bidirectional Cross-Boundary Trusts
    const inboundCross = crossBoundaryTrusts.filter((t) => isInboundOrBi(t.trustDirection));
    if (inboundCross.length > 0) {
      const noSelective = inboundCross.filter((t) => t.selectiveAuthentication === false);
      const unknownSelective = inboundCross.filter((t) => t.selectiveAuthentication === null);

      if (noSelective.length > 0) {
        push({
          controlId: 'AD-TRUST-004',
          title: `Inbound/Bidirectional External or Forest Trusts Use Forest-Wide Auth Instead of Selective Auth (${noSelective.length})`,
          severity: 'High',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.trusts.trusts`,
          technicalExplanation: `Selective Authentication (TRUST_ATTRIBUTE_CROSS_ORGANIZATION 0x10) is NOT enabled on inbound/bidirectional trusts: ${noSelective.map((t) => `${t.targetName} (${t.trustDirection})`).join(', ')}. Domain/forest-wide authentication grants authenticated users from the partner domain membership in local Authenticated Users. ${scopeNote}`,
          riskAndImpact:
            'Every authenticated user in the partner domain/forest receives Authenticated Users access on systems and shares in this domain unless Selective Authentication is enabled.',
          remediationGuidance:
            'Enable Selective Authentication (`netdom trust ... /selectiveauth:yes`) and explicitly grant Allowed-to-Authenticate permissions only on authorized target hosts.',
        });
      } else if (unknownSelective.length > 0) {
        push({
          controlId: 'AD-TRUST-004',
          title: 'Selective Authentication Status Uncollected on Inbound Cross-Boundary Trusts',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          confidence: 'Medium',
          evidenceQuality: 'partial',
          evidenceSource: `${filename} :: modules.trusts.trusts`,
          technicalExplanation: `Selective Authentication bitmask metadata was missing for ${unknownSelective.length} inbound/bidirectional trust(s). ${scopeNote}`,
          riskAndImpact: 'Broad partner Authenticated Users exposure cannot be dismissed without verifying 0x10.',
          remediationGuidance: 'Ensure trustAttributes metadata is present in the AD offline export.',
        });
      } else {
        push({
          controlId: 'AD-TRUST-004',
          title: 'Selective Authentication Enforced on Inbound External/Forest Trusts',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.trusts.trusts`,
          technicalExplanation: `All ${inboundCross.length} inbound/bidirectional external/forest trust(s) enforce Selective Authentication (0x10). ${scopeNote}`,
          riskAndImpact: 'Prevents partner principals from automatically authenticating against all domain resources.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-TRUST-005: Trust Encryption (RC4 vs AES)
    const rc4Trusts = data.trusts.filter(
      (t) => t.usesRc4Encryption === true && t.usesAesEncryption !== true
    );
    const aesMissingInfo = data.trusts.filter(
      (t) => t.usesRc4Encryption === null && t.usesAesEncryption === null
    );
    if (rc4Trusts.length > 0) {
      push({
        controlId: 'AD-TRUST-005',
        title: `AD Trust Configured for Weak RC4 Encryption Without AES (${rc4Trusts.length})`,
        severity: 'Medium',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.trusts.trusts`,
        technicalExplanation: `Trust(s) [${rc4Trusts.map((t) => t.targetName).join(', ')}] have TRUST_ATTRIBUTE_USES_RC4_ENCRYPTION (0x80) without AES enabled. ${scopeNote}`,
        riskAndImpact: 'RC4-HMAC inter-realm trust keys provide weaker cryptographic protection than AES-128/AES-256.',
        remediationGuidance: 'Enable AES encryption (`netdom trust <Domain> /domain:<Trusted> /EnableAES:Yes` or msDS-SupportedEncryptionTypes) on both sides of the trust.',
      });
    } else if (aesMissingInfo.length === data.trusts.length) {
      push({
        controlId: 'AD-TRUST-005',
        title: 'Trust Cryptographic Encryption Support Metadata Uncollected',
        severity: 'Low',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.trusts.trusts`,
        technicalExplanation: `Neither RC4 nor AES trust encryption flags were available across ${data.trusts.length} trust(s). ${scopeNote}`,
        riskAndImpact: 'Inter-realm Kerberos RC4 usage cannot be ruled out.',
        remediationGuidance: 'Export trustAttributes and TDO msDS-SupportedEncryptionTypes.',
      });
    } else {
      push({
        controlId: 'AD-TRUST-005',
        title: 'AD Trust Inter-Realm Encryption Avoids RC4-Only Downgrade',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.trusts.trusts`,
        technicalExplanation: `Evaluated trusts do not rely on RC4-only inter-realm encryption flags. ${scopeNote}`,
        riskAndImpact: 'Supports AES inter-realm Kerberos ticket protection.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-TRUST-006: sIDHistory Migration Hygiene & Explicit Exploitability Boundary
    if (data.sidHistoryAccountCount !== null) {
      if (data.sidHistoryAccountCount > 0) {
        push({
          controlId: 'AD-TRUST-006',
          title: `Accounts with Populated sIDHistory Attribute Detected (${data.sidHistoryAccountCount})`,
          severity: 'Medium',
          resultStatus: 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.trusts.sidHistoryAccountCount`,
          technicalExplanation: `Found ${data.sidHistoryAccountCount} account(s) carrying non-empty sIDHistory in ${domain?.dnsRoot || 'this domain'}. Presence of sIDHistory metadata alone does not prove an exploitable attack path without reviewing referenced target SID privileges and trust filtering posture. ${scopeNote}`,
          riskAndImpact: 'Lingering sIDHistory from completed domain migrations can silently grant legacy administrative SID permissions if not scrubbed.',
          remediationGuidance: 'Audit accounts retaining sIDHistory and clear obsolete migration SIDs once migration transitions conclude.',
        });
      } else {
        push({
          controlId: 'AD-TRUST-006',
          title: 'Zero Accounts Retaining sIDHistory Detected',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.trusts.sidHistoryAccountCount`,
          technicalExplanation: `Bounded sIDHistory query found 0 accounts with populated sIDHistory. ${scopeNote}`,
          riskAndImpact: 'Reduces hidden cross-domain privilege inheritance from stale migration SIDs.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    return findings;
  },
};
