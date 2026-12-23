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
  type AdEnvironmentSupportResult,
  type ValidatedAdBundleEnvelope,
} from './bundleSchema.ts';

export const AD_KERBEROS_DELEGATION_MODULE_ID = 'ad_kerberos_delegation_posture';
export const AD_KERBEROS_DELEGATION_EVIDENCE_ID = 'ad_delegation_objects';

export interface NormalizedUnconstrainedDelegationEntry {
  readonly samAccountName: string;
  readonly objectClass: string;
  readonly enabled: boolean | null;
  readonly isDomainController: boolean;
}

export interface NormalizedConstrainedDelegationEntry {
  readonly samAccountName: string;
  readonly objectClass: string;
  readonly enabled: boolean | null;
  readonly protocolTransition: boolean;
  readonly allowedTargets: readonly string[];
}

export interface NormalizedRbcdTargetEntry {
  readonly samAccountName: string;
  readonly objectClass: string;
  readonly enabled: boolean | null;
  readonly isDomainController: boolean;
  readonly hasRbcdDescriptor: boolean;
}

export interface NormalizedTier0DelegatableAccount {
  readonly samAccountName: string;
  readonly group: string;
  readonly enabled: boolean | null;
  readonly accountNotDelegated: boolean;
  readonly inProtectedUsers: boolean;
}

export interface NormalizedAdKerberosDelegationEvidence {
  readonly status: string;
  readonly unconstrainedDelegation: readonly NormalizedUnconstrainedDelegationEntry[];
  readonly constrainedDelegation: readonly NormalizedConstrainedDelegationEntry[];
  readonly rbcdTargets: readonly NormalizedRbcdTargetEntry[];
  readonly tier0DelegatableAccounts: readonly NormalizedTier0DelegatableAccount[];
  readonly truncated: boolean;
  readonly hasAnyQueryArrays: boolean;
}

const HIGH_VALUE_SPN_PREFIXES = /^(ldap|cifs|host|krbtgt|gc|rpcss|wsman|http\/.*dc|mssqlsvc)\//i;

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asStr(v: unknown, fallback = 'Unknown', maxLen = 128): string {
  if (typeof v !== 'string') return fallback;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : fallback;
}

export function normalizeAdKerberosDelegationEvidence(
  rawSection: Record<string, unknown>
): NormalizedAdKerberosDelegationEvidence {
  const hasAnyQueryArrays =
    Array.isArray(rawSection.unconstrainedDelegation) ||
    Array.isArray(rawSection.constrainedDelegation) ||
    Array.isArray(rawSection.rbcdTargets) ||
    Array.isArray(rawSection.tier0DelegatableAccounts);

  const unconstrainedDelegation: NormalizedUnconstrainedDelegationEntry[] = (
    Array.isArray(rawSection.unconstrainedDelegation) ? rawSection.unconstrainedDelegation : []
  )
    .filter((i) => i && typeof i === 'object' && !Array.isArray(i))
    .slice(0, 500)
    .map((i) => {
      const r = i as Record<string, unknown>;
      return {
        samAccountName: asStr(r.samAccountName, 'unknown', 128),
        objectClass: asStr(r.objectClass, 'computer', 32).toLowerCase(),
        enabled: asNullableBool(r.enabled),
        isDomainController: Boolean(r.isDomainController),
      };
    });

  const constrainedDelegation: NormalizedConstrainedDelegationEntry[] = (
    Array.isArray(rawSection.constrainedDelegation) ? rawSection.constrainedDelegation : []
  )
    .filter((i) => i && typeof i === 'object' && !Array.isArray(i))
    .slice(0, 500)
    .map((i) => {
      const r = i as Record<string, unknown>;
      const targets = Array.isArray(r.allowedTargets)
        ? r.allowedTargets
            .filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
            .slice(0, 50)
            .map((t) => t.trim().slice(0, 160))
        : [];
      return {
        samAccountName: asStr(r.samAccountName, 'unknown', 128),
        objectClass: asStr(r.objectClass, 'computer', 32).toLowerCase(),
        enabled: asNullableBool(r.enabled),
        protocolTransition: Boolean(r.protocolTransition),
        allowedTargets: targets,
      };
    });

  const rbcdTargets: NormalizedRbcdTargetEntry[] = (
    Array.isArray(rawSection.rbcdTargets) ? rawSection.rbcdTargets : []
  )
    .filter((i) => i && typeof i === 'object' && !Array.isArray(i))
    .slice(0, 500)
    .map((i) => {
      const r = i as Record<string, unknown>;
      return {
        samAccountName: asStr(r.samAccountName, 'unknown', 128),
        objectClass: asStr(r.objectClass, 'computer', 32).toLowerCase(),
        enabled: asNullableBool(r.enabled),
        isDomainController: Boolean(r.isDomainController),
        hasRbcdDescriptor: r.hasRbcdDescriptor !== false,
      };
    });

  const tier0DelegatableAccounts: NormalizedTier0DelegatableAccount[] = (
    Array.isArray(rawSection.tier0DelegatableAccounts) ? rawSection.tier0DelegatableAccounts : []
  )
    .filter((i) => i && typeof i === 'object' && !Array.isArray(i))
    .slice(0, 500)
    .map((i) => {
      const r = i as Record<string, unknown>;
      return {
        samAccountName: asStr(r.samAccountName, 'unknown', 128),
        group: asStr(r.group, 'Tier-0', 64),
        enabled: asNullableBool(r.enabled),
        accountNotDelegated: Boolean(r.accountNotDelegated),
        inProtectedUsers: Boolean(r.inProtectedUsers),
      };
    });

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    unconstrainedDelegation,
    constrainedDelegation,
    rbcdTargets,
    tier0DelegatableAccounts,
    truncated: Boolean(rawSection.truncated),
    hasAnyQueryArrays,
  };
}

export const adKerberosDelegationPostureModule: ExecutableAssessmentModule = {
  id: AD_KERBEROS_DELEGATION_MODULE_ID,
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
            evidenceId: AD_KERBEROS_DELEGATION_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedAdBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.kerberosDelegation;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_AD_KERBEROS_DELEGATION_SECTION',
            stage: 'evidence_collection',
            message:
              'Active Directory offline evidence bundle does not contain a modules.kerberosDelegation section.',
            evidenceId: AD_KERBEROS_DELEGATION_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildAdSectionEvidence({
      context,
      bundle,
      evidenceType: AD_KERBEROS_DELEGATION_EVIDENCE_ID,
      sectionName: 'kerberosDelegation',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [AD_KERBEROS_DELEGATION_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    collected: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = collected.evidence.find((e) => e.evidenceType === AD_KERBEROS_DELEGATION_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [AD_KERBEROS_DELEGATION_EVIDENCE_ID],
        errors: collected.errors,
      };
    }

    const rawContent = asRecord(ev.content);
    const section = asRecord(rawContent.section);
    const normalized = normalizeAdKerberosDelegationEvidence(section);

    return {
      valid: true,
      normalizedEvidence: [
        {
          ...ev,
          content: {
            ...rawContent,
            normalizedKerberosDelegation: normalized,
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
      (e) => e.evidenceType === AD_KERBEROS_DELEGATION_EVIDENCE_ID
    );
    if (!ev) return [];

    const content = asRecord(ev.content);
    const data = content.normalizedKerberosDelegation as NormalizedAdKerberosDelegationEvidence;
    const scope = content.scope as AdBundleScopeMetadata | undefined;
    const execCtx = content.executionContext as AdBundleExecutionContextMetadata | undefined;
    const domain = content.domain as AdBundleDomainMetadata | undefined;
    const envSupport = content.environmentSupport as AdEnvironmentSupportResult | undefined;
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
        moduleId: AD_KERBEROS_DELEGATION_MODULE_ID,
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
          'Microsoft Active Directory Kerberos Delegation Guidance',
          'MITRE ATT&CK T1558 / Kerberos Delegation Hardening',
        ],
      });
    };

    const scopeNote = `Scope boundary: Read-only directory attribute snapshot for domain ${domain?.dnsRoot || 'unknown'} queried via ${scope?.queriedDomainController || 'unknown DC'}; never requests, relays, or abuses Kerberos tickets and does not assert posture across other forest domains.`;

    // AD-KDEL-000: Evidence availability, permissions, truncation, staleness
    if (!data.hasAnyQueryArrays || data.status === 'unavailable') {
      push({
        controlId: 'AD-KDEL-000',
        title: 'AD Kerberos Delegation Evidence Unavailable or Uncollected',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'missing',
        evidenceSource: `${filename} :: modules.kerberosDelegation`,
        technicalExplanation:
          execCtx && !execCtx.adPowerShellModuleAvailable
            ? `ActiveDirectory PowerShell module was unavailable during collection. Missing Kerberos delegation evidence never evaluates as PASS. ${scopeNote}`
            : `Kerberos delegation attribute arrays were missing or unavailable (status='${data.status}', errors=${sectionErrors.length}). Missing evidence never evaluates as PASS. ${scopeNote}`,
        riskAndImpact:
          'Unconstrained delegation, S4U2Self protocol transition, and unexpected RBCD descriptors cannot be ruled out.',
        remediationGuidance:
          'Run collectors/ad/sovaeye-ad-collector.ps1 with RSAT ActiveDirectory module installed and read access to AD user/computer delegation attributes.',
      });
      return findings;
    }

    const truncated =
      data.truncated || Boolean(scope?.truncatedSections.includes('kerberosDelegation'));
    if (data.status === 'error' || sectionErrors.length > 0 || truncated) {
      push({
        controlId: 'AD-KDEL-000',
        title: truncated
          ? 'Kerberos Delegation Inventory Reached Collector Record Limit'
          : 'Kerberos Delegation Evidence Collection Encountered Partial Errors',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.kerberosDelegation`,
        technicalExplanation: `Section status='${data.status}', errors=${sectionErrors.length}, truncated=${String(truncated)}. Truncated results represent a minimum bound of delegation findings. ${scopeNote}`,
        riskAndImpact: 'Additional principals with delegation flags may exist beyond the collector cap.',
        remediationGuidance:
          'Review delegation sprawl and re-run with a larger -MaxRecordsPerCategory (up to 500) if needed.',
      });
    } else if (stale) {
      push({
        controlId: 'AD-KDEL-000',
        title: 'AD Kerberos Delegation Evidence Exceeds 7-Day Freshness Window',
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: collectedAt`,
        technicalExplanation: `Offline AD bundle is ${ageHours} hours old (collectedAt=${collectedAtIso}). ${scopeNote}`,
        riskAndImpact: 'Delegation attributes may have changed since collection.',
        remediationGuidance: 'Collect a fresh read-only AD evidence bundle.',
      });
    }

    // AD-KDEL-001: Non-DC Unconstrained Delegation (strictly separate DCs, enabled non-DCs, and disabled non-DCs)
    const nonDcUnconstrained = data.unconstrainedDelegation.filter((e) => !e.isDomainController);
    const enabledNonDcUnconstrained = nonDcUnconstrained.filter((e) => e.enabled !== false);
    const disabledNonDcUnconstrained = nonDcUnconstrained.filter((e) => e.enabled === false);

    if (enabledNonDcUnconstrained.length > 0) {
      push({
        controlId: 'AD-KDEL-001',
        title: `Non-Domain Controller Unconstrained Kerberos Delegation Enabled (${enabledNonDcUnconstrained.length} Principal(s))`,
        severity: 'Critical',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: truncated ? 'partial' : 'verified',
        evidenceSource: `${filename} :: modules.kerberosDelegation.unconstrainedDelegation`,
        technicalExplanation: `Detected ${enabledNonDcUnconstrained.length} enabled non-DC principal(s) with TRUSTED_FOR_DELEGATION: ${enabledNonDcUnconstrained
          .slice(0, 8)
          .map((e) => `${e.samAccountName} (${e.objectClass})`)
          .join(', ')}. Disabled non-DC unconstrained principals: ${disabledNonDcUnconstrained.length}. Domain Controllers are legitimately excluded. ${scopeNote}`,
        riskAndImpact:
          'Hosts or service accounts with Unconstrained Delegation cache forwarded Kerberos TGTs of connecting users in memory, allowing full impersonation and lateral movement if compromised.',
        remediationGuidance:
          'Remove TRUSTED_FOR_DELEGATION from all non-Domain Controller accounts and migrate required multi-hop workloads to Kerberos Constrained Delegation or Resource-Based Constrained Delegation (RBCD).',
      });
    } else if (disabledNonDcUnconstrained.length > 0) {
      push({
        controlId: 'AD-KDEL-001',
        title: `Disabled Non-DC Account(s) Retain Unconstrained Delegation Flag (${disabledNonDcUnconstrained.length})`,
        severity: 'Medium',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: truncated ? 'partial' : 'verified',
        evidenceSource: `${filename} :: modules.kerberosDelegation.unconstrainedDelegation`,
        technicalExplanation: `Zero enabled non-DC unconstrained delegation principals were found, but ${disabledNonDcUnconstrained.length} disabled object(s) retain TRUSTED_FOR_DELEGATION: ${disabledNonDcUnconstrained
          .slice(0, 6)
          .map((e) => e.samAccountName)
          .join(', ')}. Because these accounts are disabled they are not currently exploitable, but re-enabling them immediately reintroduces unconstrained delegation. ${scopeNote}`,
        riskAndImpact:
          'Latent unconstrained delegation flags on disabled objects pose re-enablement risk.',
        remediationGuidance:
          'Clear TrustedForDelegation on disabled accounts prior to archival or deletion.',
      });
    } else {
      push({
        controlId: 'AD-KDEL-001',
        title: 'No Non-Domain Controller Unconstrained Delegation Detected',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: truncated ? 'partial' : 'verified',
        evidenceSource: `${filename} :: modules.kerberosDelegation.unconstrainedDelegation`,
        technicalExplanation: `Zero non-DC user or computer principals are configured with TRUSTED_FOR_DELEGATION. ${scopeNote}`,
        riskAndImpact: 'Eliminating non-DC unconstrained delegation prevents arbitrary TGT harvesting on member servers.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-KDEL-002: Constrained Delegation with Protocol Transition (S4U2Self)
    const protoTransAll = data.constrainedDelegation.filter((e) => e.protocolTransition);
    const enabledProtoTrans = protoTransAll.filter((e) => e.enabled !== false);
    const disabledProtoTrans = protoTransAll.filter((e) => e.enabled === false);
    const highValueProtoTrans = enabledProtoTrans.filter((e) =>
      e.allowedTargets.some((t) => HIGH_VALUE_SPN_PREFIXES.test(t))
    );

    if (enabledProtoTrans.length > 0) {
      push({
        controlId: 'AD-KDEL-002',
        title: `Constrained Delegation with Protocol Transition (S4U2Self) Enabled (${enabledProtoTrans.length} Principal(s))`,
        severity: highValueProtoTrans.length > 0 ? 'Critical' : 'High',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: truncated ? 'partial' : 'verified',
        evidenceSource: `${filename} :: modules.kerberosDelegation.constrainedDelegation`,
        technicalExplanation: `Detected ${enabledProtoTrans.length} enabled principal(s) with TRUSTED_TO_AUTH_FOR_DELEGATION (protocol transition / "Use any authentication protocol"): ${enabledProtoTrans
          .slice(0, 6)
          .map(
            (e) =>
              `${e.samAccountName} -> [${e.allowedTargets.slice(0, 3).join(', ') || 'no SPNs listed'}]`
          )
          .join('; ')}. High-value SPN targets (LDAP/CIFS/HOST/KRBTGT/etc.): ${highValueProtoTrans.length}. Disabled protocol-transition objects: ${disabledProtoTrans.length}. ${scopeNote}`,
        riskAndImpact:
          'Protocol transition (S4U2Self) allows a compromised account to obtain service tickets on behalf of any non-protected user without requiring that user to authenticate via Kerberos first.',
        remediationGuidance:
          'Switch constrained delegation to "Use Kerberos only" (remove TRUSTED_TO_AUTH_FOR_DELEGATION), remove Tier-0 / LDAP / CIFS / HOST SPN targets where unnecessary, and protect Tier-0 accounts with AccountNotDelegated and Protected Users.',
      });
    } else if (disabledProtoTrans.length > 0) {
      push({
        controlId: 'AD-KDEL-002',
        title: `Disabled Account(s) Retain Protocol Transition Delegation Flag (${disabledProtoTrans.length})`,
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.kerberosDelegation.constrainedDelegation`,
        technicalExplanation: `Zero enabled protocol-transition principals were found, but ${disabledProtoTrans.length} disabled object(s) still carry TRUSTED_TO_AUTH_FOR_DELEGATION. ${scopeNote}`,
        riskAndImpact: 'Stale delegation attributes on disabled accounts create latent risk if re-enabled.',
        remediationGuidance: 'Clear msDS-AllowedToDelegateTo and protocol transition flags on disabled accounts.',
      });
    } else {
      push({
        controlId: 'AD-KDEL-002',
        title: 'No Enabled Protocol-Transition (S4U2Self) Constrained Delegation Detected',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: truncated ? 'partial' : 'verified',
        evidenceSource: `${filename} :: modules.kerberosDelegation.constrainedDelegation`,
        technicalExplanation: `Zero enabled accounts are configured with TRUSTED_TO_AUTH_FOR_DELEGATION (protocol transition). ${scopeNote}`,
        riskAndImpact: 'Restricting S4U2Self prevents unilateral impersonation without an inbound Kerberos ticket.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-KDEL-003: Traditional Kerberos-Only Constrained Delegation review
    const kerberosOnlyConstrained = data.constrainedDelegation.filter(
      (e) => !e.protocolTransition && e.enabled !== false
    );
    const highValueKcd = kerberosOnlyConstrained.filter((e) =>
      e.allowedTargets.some((t) => HIGH_VALUE_SPN_PREFIXES.test(t))
    );

    if (highValueKcd.length > 0) {
      push({
        controlId: 'AD-KDEL-003',
        title: `Kerberos-Only Constrained Delegation Targets High-Value SPNs (${highValueKcd.length} Principal(s))`,
        severity: 'Medium',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.kerberosDelegation.constrainedDelegation`,
        technicalExplanation: `Detected ${kerberosOnlyConstrained.length} enabled Kerberos-only constrained delegation principal(s), of which ${highValueKcd.length} list high-value SPNs (LDAP/CIFS/HOST/WSMAN/SQL): ${highValueKcd
          .slice(0, 5)
          .map((e) => `${e.samAccountName} -> [${e.allowedTargets.slice(0, 3).join(', ')}]`)
          .join('; ')}. Kerberos-only constrained delegation is safer than unconstrained delegation or S4U2Self, but targets should be strictly minimized. ${scopeNote}`,
        riskAndImpact:
          'If a constrained delegation source is compromised, an attacker can delegate inbound user Kerberos sessions to listed high-value target services.',
        remediationGuidance:
          'Validate business justification for each listed SPN target and ensure Tier-0 accounts are excluded from delegation via AccountNotDelegated / Protected Users.',
      });
    } else if (kerberosOnlyConstrained.length > 0) {
      push({
        controlId: 'AD-KDEL-003',
        title: `Kerberos-Only Constrained Delegation Configured (${kerberosOnlyConstrained.length} Principal(s)) — Routine Review`,
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.kerberosDelegation.constrainedDelegation`,
        technicalExplanation: `Found ${kerberosOnlyConstrained.length} enabled Kerberos-only constrained delegation principal(s) without protocol transition and without high-value DC/Tier-0 SPNs. ${scopeNote}`,
        riskAndImpact: 'Scoped Kerberos-only constrained delegation is the expected pattern for legitimate multi-hop services.',
        remediationGuidance: 'Continue periodic authorization reviews of msDS-AllowedToDelegateTo entries.',
      });
    } else {
      push({
        controlId: 'AD-KDEL-003',
        title: 'No Traditional Constrained Delegation Assignments Configured',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.kerberosDelegation.constrainedDelegation`,
        technicalExplanation: `Zero enabled traditional constrained delegation principals were observed. ${scopeNote}`,
        riskAndImpact: 'Minimal delegation footprint reduces lateral movement paths.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-KDEL-004: Resource-Based Constrained Delegation (RBCD)
    if (envSupport && !envSupport.dflSupportsRbcd) {
      push({
        controlId: 'AD-KDEL-004',
        title: 'Resource-Based Constrained Delegation (RBCD) Unsupported at Current DFL',
        severity: 'Informational',
        resultStatus: 'not_applicable',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: domain.domainMode`,
        technicalExplanation: `Domain Functional Level '${domain?.domainMode || 'unknown'}' predates Windows Server 2012 RBCD support. ${scopeNote}`,
        riskAndImpact: 'RBCD evaluation is not applicable below DFL Windows Server 2012.',
        remediationGuidance: 'Upgrade Domain Functional Level to Windows Server 2016+.',
      });
    } else {
      const dcRbcd = data.rbcdTargets.filter((r) => r.isDomainController && r.hasRbcdDescriptor);
      const enabledNonDcRbcd = data.rbcdTargets.filter(
        (r) => !r.isDomainController && r.hasRbcdDescriptor && r.enabled !== false
      );
      if (dcRbcd.length > 0) {
        push({
          controlId: 'AD-KDEL-004',
          title: `RBCD Configured on Domain Controller Object(s) (${dcRbcd.length})`,
          severity: 'Critical',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.kerberosDelegation.rbcdTargets`,
          technicalExplanation: `Detected msDS-AllowedToActOnBehalfOfOtherIdentity populated on Domain Controller account(s): ${dcRbcd
            .map((r) => r.samAccountName)
            .join(', ')}. ${scopeNote}`,
          riskAndImpact:
            'RBCD configured on a Domain Controller object can allow listed principals to impersonate privileged users directly against the Domain Controller.',
          remediationGuidance:
            'Immediately audit and clear unauthorized msDS-AllowedToActOnBehalfOfOtherIdentity descriptors on Domain Controller computer accounts and investigate how the attribute was modified.',
        });
      } else if (enabledNonDcRbcd.length > 0) {
        push({
          controlId: 'AD-KDEL-004',
          title: `Resource-Based Constrained Delegation (RBCD) Configured on ${enabledNonDcRbcd.length} Enabled Target(s)`,
          severity: 'Medium',
          resultStatus: 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.kerberosDelegation.rbcdTargets`,
          technicalExplanation: `Detected ${enabledNonDcRbcd.length} enabled non-DC object(s) with msDS-AllowedToActOnBehalfOfOtherIdentity populated: ${enabledNonDcRbcd
            .slice(0, 8)
            .map((r) => `${r.samAccountName} (${r.objectClass})`)
            .join(', ')}. RBCD can be legitimate for modern multi-hop services, but unexpected entries are a common post-exploitation persistence indicator and require explicit authorization review. ${scopeNote}`,
          riskAndImpact:
            'Unauthorized RBCD descriptors enable S4U2Self/S4U2Proxy impersonation against the target host.',
          remediationGuidance:
            'Verify each RBCD target against documented application architecture and audit WriteProperty/GenericWrite ACLs on computer objects.',
        });
      } else {
        push({
          controlId: 'AD-KDEL-004',
          title: 'No Unexpected RBCD Assignments Detected on Domain Controllers or Enabled Targets',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: truncated ? 'partial' : 'verified',
          evidenceSource: `${filename} :: modules.kerberosDelegation.rbcdTargets`,
          technicalExplanation: `Zero Domain Controllers and zero enabled member objects have msDS-AllowedToActOnBehalfOfOtherIdentity populated. ${scopeNote}`,
          riskAndImpact: 'Clean RBCD state reduces risk of unauthorized S4U2Proxy persistence.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-KDEL-005: Tier-0 accounts lacking AccountNotDelegated / Protected Users protection
    const enabledDelegatableTier0 = data.tier0DelegatableAccounts.filter(
      (a) => a.enabled !== false && !a.accountNotDelegated && !a.inProtectedUsers
    );
    const disabledDelegatableTier0 = data.tier0DelegatableAccounts.filter(
      (a) => a.enabled === false && !a.accountNotDelegated && !a.inProtectedUsers
    );

    if (enabledDelegatableTier0.length > 0) {
      push({
        controlId: 'AD-KDEL-005',
        title: `${enabledDelegatableTier0.length} Enabled Tier-0 Account(s) Permit Kerberos Delegation`,
        severity: 'High',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.kerberosDelegation.tier0DelegatableAccounts`,
        technicalExplanation: `Detected ${enabledDelegatableTier0.length} enabled Tier-0 account(s) lacking both AccountNotDelegated=true and Protected Users membership: ${enabledDelegatableTier0
          .slice(0, 8)
          .map((a) => `${a.samAccountName} (${a.group})`)
          .join(', ')}. Disabled delegatable Tier-0 accounts: ${disabledDelegatableTier0.length}. ${scopeNote}`,
        riskAndImpact:
          'If an unprotected Tier-0 account authenticates to a server configured for unconstrained or constrained delegation, its Kerberos credentials can be delegated and abused.',
        remediationGuidance:
          'Set "Account is sensitive and cannot be delegated" (AccountNotDelegated=true) and enroll eligible Tier-0 accounts in the Protected Users security group.',
      });
    } else if (disabledDelegatableTier0.length > 0) {
      push({
        controlId: 'AD-KDEL-005',
        title: `Disabled Tier-0 Account(s) Lack AccountNotDelegated Flag (${disabledDelegatableTier0.length})`,
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.kerberosDelegation.tier0DelegatableAccounts`,
        technicalExplanation: `Zero enabled Tier-0 accounts permit delegation, but ${disabledDelegatableTier0.length} disabled Tier-0 account(s) lack AccountNotDelegated. ${scopeNote}`,
        riskAndImpact: 'Latent delegation exposure if disabled Tier-0 accounts are re-enabled.',
        remediationGuidance: 'Remove disabled accounts from Tier-0 groups or set AccountNotDelegated=true.',
      });
    } else {
      push({
        controlId: 'AD-KDEL-005',
        title: 'Evaluated Tier-0 Accounts Protected Against Kerberos Delegation',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.kerberosDelegation.tier0DelegatableAccounts`,
        technicalExplanation: `All evaluated enabled Tier-0 accounts have AccountNotDelegated=true or Protected Users membership enforced. ${scopeNote}`,
        riskAndImpact: 'Preventing Tier-0 delegation blocks TGT forwarding and S4U2Proxy impersonation of domain admins.',
        remediationGuidance: 'No action required.',
      });
    }

    return findings;
  },
};
