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

export const AD_GPO_SYSVOL_MODULE_ID = 'ad_gpo_permissions_sysvol';
export const AD_GPO_SYSVOL_EVIDENCE_ID = 'ad_gpo_acls';

export interface NormalizedGpoDelegationRecord {
  readonly id: string;
  readonly displayName: string;
  readonly owner: string;
  readonly linksToDomainRoot: boolean;
  readonly linksToDomainControllersOu: boolean;
  readonly linksToTier0Ou: boolean;
  readonly linksToStandardOuOnly: boolean;
  readonly nonTier0EditPrincipals: readonly string[];
  readonly nonTier0WriteDaclPrincipals: readonly string[];
  readonly sysvolAclWeakPrincipals: readonly string[];
  readonly aclCollected: boolean;
  readonly gppCpasswordDetected: boolean;
}

export interface NormalizedHardenedUncPathEntry {
  readonly path: string;
  readonly requireMutualAuth: boolean | null;
  readonly requireIntegrity: boolean | null;
  readonly requirePrivacy: boolean | null;
  readonly configuredByGpo: string | null;
}

export interface NormalizedGpoSysvolEvidence {
  readonly status: string;
  readonly gpoQuerySucceeded: boolean;
  readonly sysvolAclQuerySucceeded: boolean;
  readonly gpoCount: number;
  readonly gpos: readonly NormalizedGpoDelegationRecord[];
  readonly hardenedUncCollected: boolean;
  readonly hardenedUncPaths: readonly NormalizedHardenedUncPathEntry[];
  readonly gppCpasswordScanPerformed: boolean;
  readonly gppCpasswordDetectedCount: number;
  readonly gppCpasswordAffectedGpos: readonly string[];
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

function asStringList(v: unknown, maxItems = 50): readonly string[] {
  if (!Array.isArray(v)) return [];
  return v
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .slice(0, maxItems)
    .map((item) => item.trim().slice(0, 128));
}

function isTier0Principal(name: string): boolean {
  const lower = name.toLowerCase();
  if (!lower || lower === 'unknown') return false;
  return (
    lower.includes('domain admins') ||
    lower.includes('enterprise admins') ||
    lower.includes('schema admins') ||
    lower.includes('enterprise domain controllers') ||
    lower.includes('domain controllers') ||
    lower.includes('group policy creator owners') ||
    lower.includes('administrators') ||
    lower === 'system' ||
    lower.endsWith('\\system') ||
    lower.endsWith('\\administrator') ||
    lower === 'administrator'
  );
}

export function normalizeAdGpoSysvolEvidence(
  rawSection: Record<string, unknown>
): NormalizedGpoSysvolEvidence {
  const rawGpos = Array.isArray(rawSection.gpos) ? rawSection.gpos : [];
  const gpos: NormalizedGpoDelegationRecord[] = rawGpos
    .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
    .slice(0, 250)
    .map((item) => {
      const r = item as Record<string, unknown>;
      const linksToDomainRoot = Boolean(r.linksToDomainRoot);
      const linksToDomainControllersOu = Boolean(r.linksToDomainControllersOu);
      const linksToTier0Ou = Boolean(r.linksToTier0Ou);
      return {
        id: asStr(r.id, '00000000-0000-0000-0000-000000000000', 64),
        displayName: asStr(r.displayName, 'Unnamed GPO', 128),
        owner: asStr(r.owner, 'Unknown', 128),
        linksToDomainRoot,
        linksToDomainControllersOu,
        linksToTier0Ou,
        linksToStandardOuOnly:
          r.linksToStandardOuOnly !== undefined
            ? Boolean(r.linksToStandardOuOnly)
            : !(linksToDomainRoot || linksToDomainControllersOu || linksToTier0Ou),
        nonTier0EditPrincipals: asStringList(r.nonTier0EditPrincipals, 25),
        nonTier0WriteDaclPrincipals: asStringList(r.nonTier0WriteDaclPrincipals, 25),
        sysvolAclWeakPrincipals: asStringList(r.sysvolAclWeakPrincipals, 25),
        aclCollected:
          r.aclCollected !== false &&
          (r.aclCollected === true ||
            Array.isArray(r.nonTier0EditPrincipals) ||
            Array.isArray(r.nonTier0WriteDaclPrincipals)),
        gppCpasswordDetected: Boolean(r.gppCpasswordDetected),
      };
    });

  const rawUnc = Array.isArray(rawSection.hardenedUncPaths) ? rawSection.hardenedUncPaths : [];
  const hardenedUncPaths: NormalizedHardenedUncPathEntry[] = rawUnc
    .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
    .slice(0, 30)
    .map((item) => {
      const r = item as Record<string, unknown>;
      return {
        path: asStr(r.path, 'unknown', 128),
        requireMutualAuth: asNullableBool(r.requireMutualAuth),
        requireIntegrity: asNullableBool(r.requireIntegrity),
        requirePrivacy: asNullableBool(r.requirePrivacy),
        configuredByGpo: typeof r.configuredByGpo === 'string' ? r.configuredByGpo.trim().slice(0, 128) : null,
      };
    });

  const gppGposFromList = asStringList(rawSection.gppCpasswordAffectedGpos, 50);
  const gppGposDerived = gpos.filter((g) => g.gppCpasswordDetected).map((g) => g.displayName);
  const combinedGppGpos = Array.from(new Set([...gppGposFromList, ...gppGposDerived])).slice(0, 50);
  const declaredGppCount = asNullableInt(rawSection.gppCpasswordDetectedCount);

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    gpoQuerySucceeded: rawSection.gpoQuerySucceeded !== false && rawSection.status !== 'unavailable',
    sysvolAclQuerySucceeded: rawSection.sysvolAclQuerySucceeded === true,
    gpoCount: asNullableInt(rawSection.gpoCount) ?? gpos.length,
    gpos,
    hardenedUncCollected:
      rawSection.hardenedUncCollected === true || hardenedUncPaths.length > 0,
    hardenedUncPaths,
    gppCpasswordScanPerformed: rawSection.gppCpasswordScanPerformed === true,
    gppCpasswordDetectedCount: declaredGppCount ?? combinedGppGpos.length,
    gppCpasswordAffectedGpos: combinedGppGpos,
    truncated: Boolean(rawSection.truncated),
  };
}

export const adGpoPermissionsSysvolModule: ExecutableAssessmentModule = {
  id: AD_GPO_SYSVOL_MODULE_ID,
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
            evidenceId: AD_GPO_SYSVOL_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedAdBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.gpoSysvol;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_AD_GPO_SYSVOL_SECTION',
            stage: 'evidence_collection',
            message:
              'Active Directory offline evidence bundle does not contain a modules.gpoSysvol section (collect with sovaeye-ad-collector.ps1 v1.1.0+).',
            evidenceId: AD_GPO_SYSVOL_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildAdSectionEvidence({
      context,
      bundle,
      evidenceType: AD_GPO_SYSVOL_EVIDENCE_ID,
      sectionName: 'gpoSysvol',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [AD_GPO_SYSVOL_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    collected: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = collected.evidence.find((e) => e.evidenceType === AD_GPO_SYSVOL_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [AD_GPO_SYSVOL_EVIDENCE_ID],
        errors: collected.errors,
      };
    }

    const rawContent = asRecord(ev.content);
    const section = asRecord(rawContent.section);
    const normalized = normalizeAdGpoSysvolEvidence(section);

    return {
      valid: true,
      normalizedEvidence: [
        {
          ...ev,
          content: {
            ...rawContent,
            normalizedGpoSysvol: normalized,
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
      (e) => e.evidenceType === AD_GPO_SYSVOL_EVIDENCE_ID
    );
    if (!ev) return [];

    const content = asRecord(ev.content);
    const data = content.normalizedGpoSysvol as NormalizedGpoSysvolEvidence;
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
        moduleId: AD_GPO_SYSVOL_MODULE_ID,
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
          'Microsoft MS15-011 Hardened UNC Paths',
          'CIS Microsoft Windows Server / Active Directory Benchmark — Group Policy Security',
        ],
      });
    };

    const scopeNote = `Scope boundary: GPO and SYSVOL metadata inspected for domain ${domain?.dnsRoot || 'unknown'} via ${scope?.queriedDomainController || 'unknown DC'}; never dumps full SYSVOL contents or retains GPP encrypted/decrypted secret strings.`;

    // AD-GPO-000: Evidence completeness, RSAT availability, truncation, staleness
    if (!data.gpoQuerySucceeded || data.status === 'unavailable' || data.status === 'uncollected') {
      push({
        controlId: 'AD-GPO-000',
        title: 'AD GPO & SYSVOL Evidence Unavailable or Uncollected',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'missing',
        evidenceSource: `${filename} :: modules.gpoSysvol`,
        technicalExplanation:
          execCtx && !execCtx.adPowerShellModuleAvailable
            ? `ActiveDirectory PowerShell module was unavailable during collection. Missing GPO/SYSVOL metadata never evaluates as PASS. ${scopeNote}`
            : `GPO/SYSVOL collection failed or was uncollected (status='${data.status}', errors=${sectionErrors.length}). Missing GPO evidence never evaluates as PASS. ${scopeNote}`,
        riskAndImpact:
          'Privilege-escalating GPO write ACLs, unhardened SYSVOL/NETLOGON UNC paths, and legacy GPP cpassword artifacts cannot be ruled out.',
        remediationGuidance:
          'Run collectors/ad/sovaeye-ad-collector.ps1 with ActiveDirectory and GroupPolicy RSAT modules and read access to SYSVOL.',
      });
      return findings;
    }

    if (data.status === 'error' || sectionErrors.length > 0 || data.truncated) {
      push({
        controlId: 'AD-GPO-000',
        title: data.truncated
          ? 'AD GPO Enumeration Reached Record Limit'
          : 'AD GPO & SYSVOL Collection Encountered Partial Errors',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.gpoSysvol`,
        technicalExplanation: `Section status='${data.status}', truncated=${String(data.truncated)}, errors=${sectionErrors.length}. ${sectionErrors.slice(0, 3).map((e) => `${e.code || 'ERR'}: ${e.message || e.item || ''}`).join('; ')} ${scopeNote}`,
        riskAndImpact: 'Truncated or partial GPO collection can overlook delegated write ACLs on linked GPOs.',
        remediationGuidance: 'Ensure GroupPolicy RSAT and SYSVOL read access are present and adjust -MaxRecordsPerCategory if truncated.',
      });
    } else if (stale) {
      push({
        controlId: 'AD-GPO-000',
        title: 'AD GPO & SYSVOL Bundle Exceeds 7-Day Freshness Threshold',
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: collectedAt`,
        technicalExplanation: `Offline bundle is ${ageHours} hours old (collectedAt=${collectedAtIso}). ${scopeNote}`,
        riskAndImpact: 'GPO delegation, links, or Hardened UNC settings may have changed since export.',
        remediationGuidance: 'Collect a fresh read-only AD bundle via sovaeye-ad-collector.ps1.',
      });
    }

    const gposWithAcl = data.gpos.filter((g) => g.aclCollected);
    const tier0RiskGpos = gposWithAcl.filter(
      (g) =>
        (g.linksToDomainRoot || g.linksToDomainControllersOu || g.linksToTier0Ou) &&
        (g.nonTier0EditPrincipals.length > 0 || g.nonTier0WriteDaclPrincipals.length > 0)
    );
    const delegatedOuOnlyGpos = gposWithAcl.filter(
      (g) =>
        !(g.linksToDomainRoot || g.linksToDomainControllersOu || g.linksToTier0Ou) &&
        (g.nonTier0EditPrincipals.length > 0 || g.nonTier0WriteDaclPrincipals.length > 0)
    );

    // AD-GPO-001: Distinguish genuine Tier-0/Domain Root/DC OU GPO write paths vs ordinary delegated OU admin
    if (gposWithAcl.length === 0 && data.gpos.length > 0) {
      push({
        controlId: 'AD-GPO-001',
        title: 'GPO Security Descriptor (Edit/WriteDacl) Metadata Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.gpoSysvol.gpos`,
        technicalExplanation: `Listed ${data.gpos.length} GPO(s) without readable permission descriptors. Unverified GPO write ACLs never evaluate as PASS. ${scopeNote}`,
        riskAndImpact: 'Non-Tier-0 principals could hold write permissions on Domain Root or Domain Controllers GPOs.',
        remediationGuidance: 'Run the collector with GroupPolicy RSAT or read access to CN=Policies,CN=System.',
      });
    } else if (tier0RiskGpos.length > 0) {
      push({
        controlId: 'AD-GPO-001',
        title: `Non-Tier-0 Write/Edit Permissions on Privilege-Impacting GPO(s) (${tier0RiskGpos.length})`,
        severity: 'Critical',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.gpoSysvol.gpos`,
        technicalExplanation: `Detected ${tier0RiskGpos.length} high-impact GPO(s) linked to the Domain Root, Domain Controllers OU, or Tier-0 OUs with non-Tier-0 edit/WriteDacl permissions: ${tier0RiskGpos
          .slice(0, 5)
          .map((g) => `${g.displayName} (domainRoot=${String(g.linksToDomainRoot)}, dcOu=${String(g.linksToDomainControllersOu)}, principals=${[...g.nonTier0EditPrincipals, ...g.nonTier0WriteDaclPrincipals].join(',')})`)
          .join('; ')}.${delegatedOuOnlyGpos.length > 0 ? ` Additionally, ${delegatedOuOnlyGpos.length} standard-OU GPO(s) have delegated OU edit rights.` : ''} ${scopeNote}`,
        riskAndImpact:
          'Edit, WriteDacl, or WriteOwner rights on GPOs linked to the Domain Root, Domain Controllers OU, or Tier-0 OUs permit arbitrary code/policy execution on Domain Controllers and Tier-0 hosts.',
        remediationGuidance:
          'Immediately remove non-Tier-0 EditSettings/ModifySecurity/WriteDacl/WriteOwner permissions on all GPOs linked to Domain Root, Domain Controllers OU, and Tier-0 OUs.',
      });
    } else if (delegatedOuOnlyGpos.length > 0) {
      push({
        controlId: 'AD-GPO-001',
        title: `Delegated Standard-OU GPO Edit Permissions Detected (${delegatedOuOnlyGpos.length}) — Zero Tier-0 Paths`,
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.gpoSysvol.gpos`,
        technicalExplanation: `Zero high-impact Domain Root, Domain Controllers OU, or Tier-0 GPOs allow non-Tier-0 modification. However, ${delegatedOuOnlyGpos.length} GPO(s) scoped strictly to standard delegated OUs grant edit rights to non-Tier-0 principals: ${delegatedOuOnlyGpos
          .slice(0, 5)
          .map((g) => `${g.displayName} [${g.nonTier0EditPrincipals.join(', ')}]`)
          .join('; ')}. Ordinary OU delegation is distinguished from Tier-0 privilege escalation paths. ${scopeNote}`,
        riskAndImpact:
          'Standard-OU GPO delegation affects systems within the delegated OU scope and should match documented OU-administrator boundaries without overlapping Tier-0 targets.',
        remediationGuidance:
          'Confirm each delegated GPO editor matches authorized OU admin teams and ensure none of those GPOs are linked upward to Tier-0 OUs.',
      });
    } else {
      push({
        controlId: 'AD-GPO-001',
        title: 'GPO Edit & WriteDacl Delegation Restricted to Tier-0 Administrators',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.gpoSysvol.gpos`,
        technicalExplanation: `Inspected ${gposWithAcl.length} GPO(s); no non-Tier-0 edit or WriteDacl principals were detected on Domain Root, Domain Controllers OU, or evaluated GPOs. ${scopeNote}`,
        riskAndImpact: 'Strong GPO write ACL isolation blocks Group Policy modification privilege-escalation vectors.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-GPO-002: GPO object ownership review
    const nonTier0Owners = gposWithAcl.filter((g) => g.owner !== 'Unknown' && !isTier0Principal(g.owner));
    if (gposWithAcl.length > 0) {
      if (nonTier0Owners.length > 0) {
        const tier0OwnedIssue = nonTier0Owners.filter(
          (g) => g.linksToDomainRoot || g.linksToDomainControllersOu || g.linksToTier0Ou
        );
        push({
          controlId: 'AD-GPO-002',
          title: `Non-Tier-0 Owner Detected on ${nonTier0Owners.length} Group Policy Object(s)`,
          severity: tier0OwnedIssue.length > 0 ? 'High' : 'Medium',
          resultStatus: tier0OwnedIssue.length > 0 ? 'fail' : 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.gpoSysvol.gpos`,
          technicalExplanation: `${nonTier0Owners.length} GPO(s) (${tier0OwnedIssue.length} linked to Domain Root/DC/Tier-0) are owned by non-Tier-0 principals rather than Domain Admins / Enterprise Admins / SYSTEM: ${nonTier0Owners
            .slice(0, 5)
            .map((g) => `${g.displayName} (owner=${g.owner})`)
            .join('; ')}. ${scopeNote}`,
          riskAndImpact:
            'An AD object owner implicitly retains the ability to modify DACLs on that GPO regardless of explicit deny/remove entries.',
          remediationGuidance:
            'Transfer ownership of all production GPOs to Domain Admins or Enterprise Admins and restrict Group Policy Creator Owners membership.',
        });
      } else {
        push({
          controlId: 'AD-GPO-002',
          title: 'Evaluated GPO Owners Belong to Tier-0 Administrative Groups',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.gpoSysvol.gpos`,
          technicalExplanation: `All ${gposWithAcl.length} evaluated GPO(s) are owned by Tier-0 administrative principals. ${scopeNote}`,
          riskAndImpact: 'Prevents latent DACL takeover via GPO object ownership.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-GPO-003: SYSVOL Policy Folder ACL Integrity
    if (!data.sysvolAclQuerySucceeded) {
      push({
        controlId: 'AD-GPO-003',
        title: 'SYSVOL Policies Directory ACLs Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.gpoSysvol.sysvolAclQuerySucceeded`,
        technicalExplanation: `SYSVOL Policies folder NTFS/share ACLs were not collected (sysvolAclQuerySucceeded=false). Missing SYSVOL ACL metadata never defaults to PASS. ${scopeNote}`,
        riskAndImpact: 'Mismatched or overly permissive SYSVOL folder permissions allow attackers to alter GPO scripts/files even if AD GPC ACLs look tight.',
        remediationGuidance: 'Run the collector on a domain-joined host/DC with read access to \\\\domain\\SYSVOL\\domain\\Policies.',
      });
    } else {
      const weakSysvol = data.gpos.filter((g) => g.sysvolAclWeakPrincipals.length > 0);
      if (weakSysvol.length > 0) {
        const tier0Sysvol = weakSysvol.filter(
          (g) => g.linksToDomainRoot || g.linksToDomainControllersOu || g.linksToTier0Ou
        );
        push({
          controlId: 'AD-GPO-003',
          title: `Permissive SYSVOL Policy Folder Write Permissions Detected (${weakSysvol.length} GPO(s))`,
          severity: tier0Sysvol.length > 0 ? 'Critical' : 'High',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.gpoSysvol.gpos.sysvolAclWeakPrincipals`,
          technicalExplanation: `${weakSysvol.length} GPO folder(s) under SYSVOL\\Policies grant non-Tier-0 write/modify ACLs (${weakSysvol.slice(0, 5).map((g) => `${g.displayName} [${g.sysvolAclWeakPrincipals.join(',')}]`).join('; ')}). ${scopeNote}`,
          riskAndImpact: 'Write access to SYSVOL GPO folders enables modifying logon scripts, Registry.pol, or GptTmpl.inf processed by domain machines.',
          remediationGuidance: 'Run `Set-GPPermission` / GPMC ACL reconciliation so AD GPC and SYSVOL Policies folder ACLs enforce Tier-0-only write access.',
        });
      } else {
        push({
          controlId: 'AD-GPO-003',
          title: 'SYSVOL Policy Folder Write ACLs Properly Restricted',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.gpoSysvol`,
          technicalExplanation: `Inspected ${data.gpos.length} GPO SYSVOL directory ACL(s); zero broad or unprivileged SYSVOL write permissions detected. ${scopeNote}`,
          riskAndImpact: 'Maintains integrity between AD Group Policy containers and SYSVOL file-system policy templates.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-GPO-004: Hardened UNC Paths (MS15-011) for \\*\SYSVOL and \\*\NETLOGON
    if (!data.hardenedUncCollected) {
      push({
        controlId: 'AD-GPO-004',
        title: 'Hardened UNC Paths (SYSVOL / NETLOGON) Configuration Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.gpoSysvol.hardenedUncPaths`,
        technicalExplanation: `Hardened UNC Path policy telemetry for \\\\*\\SYSVOL and \\\\*\\NETLOGON was not collected. Missing MS15-011 evidence never defaults to PASS. ${scopeNote}`,
        riskAndImpact: 'Without Hardened UNC Paths, domain clients retrieving GPOs or scripts over SMB are vulnerable to MITM tampering and downgrade attacks.',
        remediationGuidance: 'Ensure GroupPolicy RSAT or local HardenedPaths policy registry keys are collected.',
      });
    } else {
      const findUnc = (needle: string) =>
        data.hardenedUncPaths.find((u) => u.path.toLowerCase().includes(needle));
      const sysvolUnc = findUnc('sysvol');
      const netlogonUnc = findUnc('netlogon');
      const isHardened = (u: NormalizedHardenedUncPathEntry | undefined) =>
        Boolean(u && u.requireMutualAuth === true && u.requireIntegrity === true);

      if (!isHardened(sysvolUnc) || !isHardened(netlogonUnc)) {
        push({
          controlId: 'AD-GPO-004',
          title: 'Hardened UNC Paths Not Enforced for \\\\*\\SYSVOL and \\\\*\\NETLOGON (MS15-011)',
          severity: 'High',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.gpoSysvol.hardenedUncPaths`,
          technicalExplanation: `Hardened UNC state: \\\\*\\SYSVOL [MutualAuth=${String(sysvolUnc?.requireMutualAuth ?? 'missing')}, Integrity=${String(sysvolUnc?.requireIntegrity ?? 'missing')}]; \\\\*\\NETLOGON [MutualAuth=${String(netlogonUnc?.requireMutualAuth ?? 'missing')}, Integrity=${String(netlogonUnc?.requireIntegrity ?? 'missing')}]. ${scopeNote}`,
          riskAndImpact:
            'Missing RequireMutualAuthentication=1 and RequireIntegrity=1 allows SMB spoofing and malicious GPO/logon-script injection against domain workstations and servers.',
          remediationGuidance:
            'Configure Computer Configuration -> Administrative Templates -> Network -> Network Provider -> Hardened UNC Paths for \\\\*\\SYSVOL and \\\\*\\NETLOGON with RequireMutualAuthentication=1,RequireIntegrity=1.',
        });
      } else {
        push({
          controlId: 'AD-GPO-004',
          title: 'Hardened UNC Paths Enforced for \\\\*\\SYSVOL and \\\\*\\NETLOGON',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.gpoSysvol.hardenedUncPaths`,
          technicalExplanation: `Both \\\\*\\SYSVOL (GPO=${sysvolUnc?.configuredByGpo || 'policy'}) and \\\\*\\NETLOGON (GPO=${netlogonUnc?.configuredByGpo || 'policy'}) enforce RequireMutualAuthentication=1 and RequireIntegrity=1. ${scopeNote}`,
          riskAndImpact: 'Protects Group Policy and NETLOGON SMB retrieval against MITM tampering and spoofing.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-GPO-005: Legacy GPP cpassword boolean/metadata check (NEVER handles secret values)
    if (!data.gppCpasswordScanPerformed) {
      push({
        controlId: 'AD-GPO-005',
        title: 'Legacy GPP cpassword Indicator Scan Not Performed',
        severity: 'Low',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.gpoSysvol.gppCpasswordScanPerformed`,
        technicalExplanation: `Collector did not run the read-only SYSVOL GPP cpassword attribute indicator check (gppCpasswordScanPerformed=false). Missing evidence never evaluates as PASS. ${scopeNote}`,
        riskAndImpact: 'Legacy Group Policy Preferences XML files with cpassword attributes contain credentials encrypted with Microsoft’s publicly known AES key.',
        remediationGuidance: 'Re-run collector with read access to SYSVOL Preferences XML metadata (note: collector reports boolean/GPO name only, never secret values).',
      });
    } else if (data.gppCpasswordDetectedCount > 0 || data.gppCpasswordAffectedGpos.length > 0) {
      push({
        controlId: 'AD-GPO-005',
        title: `Deprecated Group Policy Preferences (cpassword) Detected in ${Math.max(data.gppCpasswordDetectedCount, data.gppCpasswordAffectedGpos.length)} GPO(s)`,
        severity: 'Critical',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.gpoSysvol.gppCpasswordAffectedGpos`,
        technicalExplanation: `Boolean/metadata-only SYSVOL scan detected legacy GPP cpassword attribute indicators in ${Math.max(data.gppCpasswordDetectedCount, data.gppCpasswordAffectedGpos.length)} GPO(s): [${data.gppCpasswordAffectedGpos.join(', ') || 'GPO metadata count only'}]. In accordance with SoVaEye read-only privacy rules, encrypted/decrypted credential strings are never collected or displayed. ${scopeNote}`,
        riskAndImpact:
          'Any domain user with read access to SYSVOL can decrypt legacy GPP cpassword values using Microsoft’s published AES-256 key (MS14-025).',
        remediationGuidance:
          'Delete the legacy GPP credential preference XML entries from SYSVOL/GPMC, rotate every account password referenced in those policies, and migrate to LAPS or gMSAs.',
      });
    } else {
      push({
        controlId: 'AD-GPO-005',
        title: 'No Deprecated Group Policy Preferences (cpassword) Detected in SYSVOL',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.gpoSysvol.gppCpasswordDetectedCount`,
        technicalExplanation: `Read-only boolean SYSVOL XML metadata scan completed with 0 cpassword attributes detected across inspected GPOs. ${scopeNote}`,
        riskAndImpact: 'Eliminates trivial domain-readable GPP credential disclosure (MS14-025).',
        remediationGuidance: 'No action required.',
      });
    }

    return findings;
  },
};
