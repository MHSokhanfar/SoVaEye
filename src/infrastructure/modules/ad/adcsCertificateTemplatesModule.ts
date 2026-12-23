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

export const AD_ADCS_TEMPLATES_MODULE_ID = 'ad_adcs_certificate_templates';
export const AD_ADCS_TEMPLATES_EVIDENCE_ID = 'ad_adcs_templates';

export interface NormalizedAdcsCaRecord {
  readonly name: string;
  readonly dnsHostName: string;
  readonly editFlagsSanEnabled: boolean | null;
  readonly editFlagsRaw: number | null;
  readonly webEnrollmentEnabled: boolean | null;
  readonly webEnrollmentHttpsOnly: boolean | null;
  readonly webEnrollmentEpaEnabled: boolean | null;
  readonly strongCertBindingMode: number | null;
  readonly weakCaPermissionsPrincipals: readonly string[];
  readonly caAclCollected: boolean;
}

export interface NormalizedAdcsTemplateRecord {
  readonly name: string;
  readonly displayName: string;
  readonly publishedToCa: boolean;
  readonly schemaVersion: number | null;
  readonly enrolleeSuppliesSubject: boolean | null;
  readonly hasClientAuthEku: boolean | null;
  readonly isAnyPurposeOrSubCa: boolean;
  readonly isEnrollmentAgent: boolean;
  readonly managerApprovalRequired: boolean | null;
  readonly authorizedSignaturesRequired: number | null;
  readonly noSecurityExtension: boolean;
  readonly owner: string;
  readonly aclCollected: boolean;
  readonly lowPrivEnrollPrincipals: readonly string[];
  readonly lowPrivWritePrincipals: readonly string[];
}

export interface NormalizedAdcsEvidence {
  readonly status: string;
  readonly adcsPresent: boolean | null;
  readonly configurationQuerySucceeded: boolean;
  readonly enterpriseCas: readonly NormalizedAdcsCaRecord[];
  readonly templates: readonly NormalizedAdcsTemplateRecord[];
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

export function normalizeAdcsTemplatesEvidence(
  rawSection: Record<string, unknown>
): NormalizedAdcsEvidence {
  const rawCas = Array.isArray(rawSection.enterpriseCas) ? rawSection.enterpriseCas : [];
  const enterpriseCas: NormalizedAdcsCaRecord[] = rawCas
    .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
    .slice(0, 50)
    .map((item) => {
      const r = item as Record<string, unknown>;
      return {
        name: asStr(r.name, 'UnnamedCA', 128),
        dnsHostName: asStr(r.dnsHostName, 'unknown', 128),
        editFlagsSanEnabled: asNullableBool(r.editFlagsSanEnabled),
        editFlagsRaw: asNullableInt(r.editFlagsRaw),
        webEnrollmentEnabled: asNullableBool(r.webEnrollmentEnabled),
        webEnrollmentHttpsOnly: asNullableBool(r.webEnrollmentHttpsOnly),
        webEnrollmentEpaEnabled: asNullableBool(r.webEnrollmentEpaEnabled),
        strongCertBindingMode: asNullableInt(r.strongCertBindingMode),
        weakCaPermissionsPrincipals: asStringList(r.weakCaPermissionsPrincipals, 25),
        caAclCollected: r.caAclCollected === true,
      };
    });

  const rawTemplates = Array.isArray(rawSection.templates) ? rawSection.templates : [];
  const templates: NormalizedAdcsTemplateRecord[] = rawTemplates
    .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
    .slice(0, 250)
    .map((item) => {
      const r = item as Record<string, unknown>;
      return {
        name: asStr(r.name, 'UnnamedTemplate', 128),
        displayName: asStr(r.displayName, asStr(r.name, 'UnnamedTemplate', 128), 128),
        publishedToCa: Boolean(r.publishedToCa),
        schemaVersion: asNullableInt(r.schemaVersion),
        enrolleeSuppliesSubject: asNullableBool(r.enrolleeSuppliesSubject),
        hasClientAuthEku: asNullableBool(r.hasClientAuthEku),
        isAnyPurposeOrSubCa: Boolean(r.isAnyPurposeOrSubCa),
        isEnrollmentAgent: Boolean(r.isEnrollmentAgent),
        managerApprovalRequired: asNullableBool(r.managerApprovalRequired),
        authorizedSignaturesRequired: asNullableInt(r.authorizedSignaturesRequired),
        noSecurityExtension: Boolean(r.noSecurityExtension),
        owner: asStr(r.owner, 'Unknown', 128),
        aclCollected: r.aclCollected !== false && (
          r.aclCollected === true ||
          Array.isArray(r.lowPrivEnrollPrincipals) ||
          Array.isArray(r.lowPrivWritePrincipals)
        ),
        lowPrivEnrollPrincipals: asStringList(r.lowPrivEnrollPrincipals, 25),
        lowPrivWritePrincipals: asStringList(r.lowPrivWritePrincipals, 25),
      };
    });

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    adcsPresent: asNullableBool(rawSection.adcsPresent),
    configurationQuerySucceeded: rawSection.configurationQuerySucceeded !== false && rawSection.status !== 'unavailable',
    enterpriseCas,
    templates,
    truncated: Boolean(rawSection.truncated),
  };
}

function isTier0Owner(owner: string): boolean {
  const lower = owner.toLowerCase();
  if (!lower || lower === 'unknown') return false;
  return (
    lower.includes('domain admins') ||
    lower.includes('enterprise admins') ||
    lower.includes('schema admins') ||
    lower.includes('administrators') ||
    lower.includes('system') ||
    lower.endsWith('\\administrator') ||
    lower === 'administrator'
  );
}

export const adcsCertificateTemplatesModule: ExecutableAssessmentModule = {
  id: AD_ADCS_TEMPLATES_MODULE_ID,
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
            evidenceId: AD_ADCS_TEMPLATES_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedAdBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.adcsTemplates;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_ADCS_TEMPLATES_SECTION',
            stage: 'evidence_collection',
            message:
              'Active Directory offline evidence bundle does not contain a modules.adcsTemplates section (collect with sovaeye-ad-collector.ps1 v1.1.0+).',
            evidenceId: AD_ADCS_TEMPLATES_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildAdSectionEvidence({
      context,
      bundle,
      evidenceType: AD_ADCS_TEMPLATES_EVIDENCE_ID,
      sectionName: 'adcsTemplates',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [AD_ADCS_TEMPLATES_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    collected: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = collected.evidence.find((e) => e.evidenceType === AD_ADCS_TEMPLATES_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [AD_ADCS_TEMPLATES_EVIDENCE_ID],
        errors: collected.errors,
      };
    }

    const rawContent = asRecord(ev.content);
    const section = asRecord(rawContent.section);
    const normalized = normalizeAdcsTemplatesEvidence(section);

    return {
      valid: true,
      normalizedEvidence: [
        {
          ...ev,
          content: {
            ...rawContent,
            normalizedAdcs: normalized,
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
      (e) => e.evidenceType === AD_ADCS_TEMPLATES_EVIDENCE_ID
    );
    if (!ev) return [];

    const content = asRecord(ev.content);
    const data = content.normalizedAdcs as NormalizedAdcsEvidence;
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
        moduleId: AD_ADCS_TEMPLATES_MODULE_ID,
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
          'Microsoft KB5014754 Certificate-Based Authentication Hardening',
          'Certified Pre-Owned / ADCS Escalation Defense Guidelines',
        ],
      });
    };

    const scopeNote = `Scope boundary: Configuration-partition ADCS inspection queried from ${scope?.queriedDomainController || 'unknown DC'} (${scope?.collectionScopeType || scope?.coverageLevel || 'single_dc'}); forest-wide CA host registry/IIS settings not executed locally on remote CA servers remain out of scope unless exported per CA.`;

    if (!data.configurationQuerySucceeded || data.status === 'unavailable' || data.status === 'uncollected') {
      push({
        controlId: 'AD-ADCS-000',
        title: 'ADCS Configuration & Certificate Template Evidence Uncollected',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'missing',
        evidenceSource: `${filename} :: modules.adcsTemplates`,
        technicalExplanation:
          execCtx && !execCtx.adPowerShellModuleAvailable
            ? `ActiveDirectory PowerShell module was unavailable during collection; CN=Public Key Services,CN=Services,CN=Configuration could not be queried. Missing evidence is never evaluated as PASS. ${scopeNote}`
            : `ADCS template/CA query was incomplete or unavailable (status='${data.status}', errors=${sectionErrors.length}). Missing PKI metadata is never evaluated as PASS. ${scopeNote}`,
        riskAndImpact:
          'Risky certificate template enrollment combinations or insecure CA flags cannot be ruled out without verified ADCS Configuration partition evidence.',
        remediationGuidance:
          'Collect read-only ADCS metadata with RSAT-AD-PowerShell and read access to CN=Public Key Services,CN=Services,CN=Configuration.',
      });
      return findings;
    }

    if (data.adcsPresent === false && data.enterpriseCas.length === 0 && data.templates.length === 0) {
      push({
        controlId: 'AD-ADCS-000',
        title: 'No Enterprise ADCS Deployment Detected in Configuration Partition',
        severity: 'Informational',
        resultStatus: 'not_applicable',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.adcsTemplates.adcsPresent`,
        technicalExplanation: `Verified Configuration partition query returned adcsPresent=false with 0 Enterprise Certification Authorities and 0 published certificate templates. Checks requiring ADCS are marked not_applicable. ${scopeNote}`,
        riskAndImpact:
          'No Active Directory Certificate Services infrastructure was detected for the queried forest configuration partition.',
        remediationGuidance:
          'No action required unless standalone/third-party PKI issuers are trusted in NTAuthCertificates.',
      });
      return findings;
    }

    if (data.status === 'error' || sectionErrors.length > 0 || data.truncated) {
      push({
        controlId: 'AD-ADCS-000',
        title: data.truncated
          ? 'ADCS Certificate Template Collection Reached Record Limit'
          : 'ADCS Collection Recorded Partial Warnings or Errors',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.adcsTemplates`,
        technicalExplanation: `Section status='${data.status}', truncated=${String(data.truncated)}, errors=${sectionErrors.length}. ${sectionErrors.slice(0, 3).map((e) => `${e.code || 'ERR'}: ${e.message || e.item || ''}`).join('; ')} ${scopeNote}`,
        riskAndImpact: 'Partial ADCS enumeration may omit unpublished or newly added templates or CA registry flags.',
        remediationGuidance: 'Verify read access to CN=Public Key Services and CA policy keys and re-run collection.',
      });
    } else if (stale) {
      push({
        controlId: 'AD-ADCS-000',
        title: 'ADCS Evidence Snapshot Exceeds 7-Day Freshness Window',
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: collectedAt`,
        technicalExplanation: `AD offline bundle is ${ageHours} hours old (collectedAt=${collectedAtIso}). ${scopeNote}`,
        riskAndImpact: 'Certificate templates and CA EditFlags may have changed since export.',
        remediationGuidance: 'Collect a fresh read-only bundle via sovaeye-ad-collector.ps1.',
      });
    }

    const published = data.templates.filter((t) => t.publishedToCa);
    const missingAclTemplates = published.filter((t) => !t.aclCollected);

    // AD-ADCS-001: Published templates combining Enrollee-Supplied SAN + Auth EKU + Missing Manager/Signature Controls + Low-Priv Enroll
    const riskySanTemplates = published.filter(
      (t) =>
        t.enrolleeSuppliesSubject === true &&
        t.hasClientAuthEku === true &&
        t.managerApprovalRequired !== true &&
        (t.authorizedSignaturesRequired === null || t.authorizedSignaturesRequired < 1) &&
        t.lowPrivEnrollPrincipals.length > 0
    );

    const partialSanTemplates = published.filter(
      (t) =>
        t.enrolleeSuppliesSubject === true &&
        t.hasClientAuthEku === true &&
        !t.aclCollected
    );

    if (published.length === 0) {
      push({
        controlId: 'AD-ADCS-001',
        title: 'No Published Certificate Templates Present on Enterprise CAs',
        severity: 'Informational',
        resultStatus: 'not_applicable',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.adcsTemplates.templates`,
        technicalExplanation: `Evaluated ${data.templates.length} template object(s); 0 are currently published on an Enterprise CA. ${scopeNote}`,
        riskAndImpact: 'Unpublished templates cannot be directly enrolled until added to a CA.',
        remediationGuidance: 'Keep unused templates unpublished and audit template write ACLs periodically.',
      });
    } else if (riskySanTemplates.length > 0) {
      push({
        controlId: 'AD-ADCS-001',
        title: `Published Template(s) Allow Enrollee-Supplied SAN + Client Auth Without Approval (${riskySanTemplates.length})`,
        severity: 'Critical',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.adcsTemplates.templates`,
        technicalExplanation: `Detected ${riskySanTemplates.length} published template(s) combining CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT, Client/Smartcard Authentication EKU, absent manager approval (CT_FLAG_PEND_ALL_REQUESTS=false) and 0 required authorized signatures, with broad low-privilege enrollment ACLs: ${riskySanTemplates
          .slice(0, 5)
          .map((t) => `${t.name} [enroll=${t.lowPrivEnrollPrincipals.join(', ')}]`)
          .join('; ')}. Note: this reports the exact verified template & ACL attribute combination (without executing enrollment probes). ${scopeNote}`,
        riskAndImpact:
          'A non-privileged principal permitted to enroll on a published SAN-editable authentication template may be able to request a certificate asserting another principal identity (e.g., Domain Admin) unless CA manager approval or strong binding prevents impersonation.',
        remediationGuidance:
          'Unpublish the affected template immediately or disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT, enable Manager Approval (CA Certificate Manager Approval), restrict enrollment ACLs to dedicated security groups, and enforce KB5014754 strong certificate mapping on Domain Controllers.',
      });
    } else if (partialSanTemplates.length > 0 || (missingAclTemplates.length > 0 && published.length > 0)) {
      push({
        controlId: 'AD-ADCS-001',
        title: 'Published Template Enrollment ACLs Partially Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.adcsTemplates.templates`,
        technicalExplanation: `${missingAclTemplates.length} of ${published.length} published template(s) lacked nTSecurityDescriptor enrollment ACL metadata (${partialSanTemplates.length} with SAN+Auth flags). Missing ACL metadata is never treated as PASS. ${scopeNote}`,
        riskAndImpact: 'Overly permissive template enrollment permissions cannot be ruled out without ACL descriptors.',
        remediationGuidance: 'Ensure collector has read permission on pKICertificateTemplate security descriptors in CN=Certificate Templates.',
      });
    } else {
      push({
        controlId: 'AD-ADCS-001',
        title: 'No Published Enrollee-Supplied SAN + Unapproved Auth Template Combinations Detected',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.adcsTemplates.templates`,
        technicalExplanation: `Inspected ${published.length} published template(s) with enrollment ACL metadata; none combine enrollee-supplied SAN, client authentication EKU, missing manager approval/signatures, and broad low-privilege enrollment ACLs. ${scopeNote}`,
        riskAndImpact: 'Published templates evaluated do not exhibit the classic unapproved enrollee-supplied SAN escalation combination.',
        remediationGuidance: 'Continue periodic reviews whenever new templates are published.',
      });
    }

    // AD-ADCS-002: SubCA / Any-Purpose / Enrollment Agent published templates with broad enrollment or missing signatures
    const riskyEkuTemplates = published.filter(
      (t) =>
        t.isAnyPurposeOrSubCa &&
        t.managerApprovalRequired !== true &&
        t.lowPrivEnrollPrincipals.length > 0
    );
    const riskyAgentTemplates = published.filter(
      (t) =>
        t.isEnrollmentAgent &&
        t.managerApprovalRequired !== true &&
        (t.authorizedSignaturesRequired === null || t.authorizedSignaturesRequired < 1) &&
        t.lowPrivEnrollPrincipals.length > 0
    );

    if (published.length > 0 && missingAclTemplates.length === 0) {
      if (riskyEkuTemplates.length > 0 || riskyAgentTemplates.length > 0) {
        push({
          controlId: 'AD-ADCS-002',
          title: `High-Risk Published SubCA/Any-Purpose or Unprotected Enrollment Agent Templates (${riskyEkuTemplates.length + riskyAgentTemplates.length})`,
          severity: 'Critical',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.adcsTemplates.templates`,
          technicalExplanation: `Found ${riskyEkuTemplates.length} published SubCA/Any-Purpose template(s) (${riskyEkuTemplates.map((t) => t.name).join(', ') || 'none'}) and ${riskyAgentTemplates.length} Enrollment Agent template(s) (${riskyAgentTemplates.map((t) => t.name).join(', ') || 'none'}) with low-privilege enrollment ACLs and absent manager approval / signature requirements. ${scopeNote}`,
          riskAndImpact:
            'SubCA or Any-Purpose templates grant unrestricted certificate issuance or authentication capability, while unprotected Enrollment Agent templates allow enrolling certificates on behalf of other users.',
          remediationGuidance:
            'Unpublish SubCA/Any-Purpose templates unless strictly required with Manager Approval and restricted Tier-0 enrollment ACLs. Require Enrollment Agent restrictions and Manager Approval on agent templates.',
        });
      } else {
        push({
          controlId: 'AD-ADCS-002',
          title: 'No Unprotected Published SubCA, Any-Purpose, or Enrollment Agent Templates Found',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.adcsTemplates.templates`,
          technicalExplanation: `All ${published.length} published template(s) passed checks for SubCA/Any-Purpose and unprotected Enrollment Agent low-privilege enrollment combinations. ${scopeNote}`,
          riskAndImpact: 'Reduces unauthorized cross-principal or unrestricted EKU certificate issuance.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-ADCS-003: Published & unpublished template write ACLs & ownership
    const templatesWithAcl = data.templates.filter((t) => t.aclCollected);
    const writeDelegatedTemplates = templatesWithAcl.filter(
      (t) => t.lowPrivWritePrincipals.length > 0 || !isTier0Owner(t.owner)
    );
    if (templatesWithAcl.length === 0 && data.templates.length > 0) {
      push({
        controlId: 'AD-ADCS-003',
        title: 'ADCS Template Ownership & Write DACL Metadata Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.adcsTemplates.templates`,
        technicalExplanation: `None of the ${data.templates.length} template record(s) contained readable nTSecurityDescriptor ownership or write-DACL metadata. ${scopeNote}`,
        riskAndImpact: 'Low-privilege principals with WriteProperty/WriteDacl on templates can modify template flags into exploitable configurations.',
        remediationGuidance: 'Re-run AD collection with permission to read template security descriptors.',
      });
    } else if (writeDelegatedTemplates.length > 0) {
      const publishedWrite = writeDelegatedTemplates.filter((t) => t.publishedToCa);
      push({
        controlId: 'AD-ADCS-003',
        title: `Non-Tier-0 Ownership or Write Permissions Detected on ${writeDelegatedTemplates.length} ADCS Template(s)`,
        severity: publishedWrite.length > 0 ? 'High' : 'Medium',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.adcsTemplates.templates`,
        technicalExplanation: `${writeDelegatedTemplates.length} template(s) (${publishedWrite.length} published) have non-Tier-0 owners or low-privilege write/owner/DACL ACEs: ${writeDelegatedTemplates
          .slice(0, 5)
          .map((t) => `${t.name} [published=${String(t.publishedToCa)}, owner=${t.owner}, write=${t.lowPrivWritePrincipals.join(',') || 'none'}]`)
          .join('; ')}. ${scopeNote}`,
        riskAndImpact:
          'Principals with WriteProperty, WriteDacl, or WriteOwner rights on a certificate template can enable enrollee-supplied SAN flags and broaden enrollment permissions.',
        remediationGuidance:
          'Reset certificate template ownership to Domain Admins / Enterprise Admins and remove WriteProperty, GenericAll, WriteDacl, and WriteOwner permissions for non-Tier-0 principals.',
      });
    } else if (templatesWithAcl.length > 0) {
      push({
        controlId: 'AD-ADCS-003',
        title: 'ADCS Certificate Template Ownership & Write ACLs Restricted to Tier-0 Principals',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.adcsTemplates.templates`,
        technicalExplanation: `All ${templatesWithAcl.length} evaluated template(s) are owned by Tier-0 administrative identities with zero non-Tier-0 write/DACL ACEs detected. ${scopeNote}`,
        riskAndImpact: 'Prevents non-administrative template tampering.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-ADCS-004: Enterprise CA EditFlags (EDITF_ATTRIBUTESUBJECTALTNAME2) & CA Write ACLs
    if (data.enterpriseCas.length === 0) {
      push({
        controlId: 'AD-ADCS-004',
        title: 'No Enterprise Certification Authority Metadata Collected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.adcsTemplates.enterpriseCas`,
        technicalExplanation: `Templates exist (${data.templates.length}) but enterpriseCas list is empty. Missing CA configuration cannot be verified as PASS. ${scopeNote}`,
        riskAndImpact: 'CA-wide EditFlags such as EDITF_ATTRIBUTESUBJECTALTNAME2 apply across all templates issued by that CA.',
        remediationGuidance: 'Export CA configuration metadata from Enrollment Services and local/target CA policy registry.',
      });
    } else {
      const sanEditFlagsCas = data.enterpriseCas.filter((ca) => ca.editFlagsSanEnabled === true);
      const unknownEditFlagsCas = data.enterpriseCas.filter((ca) => ca.editFlagsSanEnabled === null);
      const weakAclCas = data.enterpriseCas.filter((ca) => ca.weakCaPermissionsPrincipals.length > 0);

      if (sanEditFlagsCas.length > 0 || weakAclCas.length > 0) {
        push({
          controlId: 'AD-ADCS-004',
          title: 'Insecure Enterprise CA EditFlags (SAN Attribute) or Weak CA Security ACL Detected',
          severity: 'Critical',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.adcsTemplates.enterpriseCas`,
          technicalExplanation: `CA findings: editFlagsSanEnabled=true (EDITF_ATTRIBUTESUBJECTALTNAME2) on [${sanEditFlagsCas.map((c) => c.name).join(', ') || 'none'}]; weak CA permissions on [${weakAclCas.map((c) => `${c.name}(${c.weakCaPermissionsPrincipals.join(',')})`).join(', ') || 'none'}]. Note: when EDITF_ATTRIBUTESUBJECTALTNAME2 is active on a CA, requesters can supply arbitrary SANs on *any* template published on that CA. ${scopeNote}`,
          riskAndImpact:
            'EDITF_ATTRIBUTESUBJECTALTNAME2 or ManageCA / ManageCertificates permissions for non-Tier-0 principals allow domain privilege escalation via forged SAN requests or CA tampering.',
          remediationGuidance:
            'Run `certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2` and restart CertSvc on affected CAs, and restrict ManageCA/ManageCertificates strictly to Tier-0 admins.',
        });
      } else if (unknownEditFlagsCas.length === data.enterpriseCas.length) {
        push({
          controlId: 'AD-ADCS-004',
          title: 'Enterprise CA EditFlags Policy Value Could Not Be Read Remotely',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          confidence: 'High',
          evidenceQuality: 'partial',
          evidenceSource: `${filename} :: modules.adcsTemplates.enterpriseCas`,
          technicalExplanation: `Detected ${data.enterpriseCas.length} Enterprise CA(s) (${data.enterpriseCas.map((c) => c.dnsHostName).join(', ')}), but CA EditFlags registry telemetry was not collected (requires running collector on each CA host or authorized CA config read). Missing CA EditFlags never defaults to PASS. ${scopeNote}`,
          riskAndImpact: 'EDITF_ATTRIBUTESUBJECTALTNAME2 cannot be ruled out across Enterprise CAs without CA policy registry inspection.',
          remediationGuidance: 'Run the read-only collector on each Enterprise CA server or export CA EditFlags/Security metadata.',
        });
      } else if (unknownEditFlagsCas.length > 0) {
        push({
          controlId: 'AD-ADCS-004',
          title: `Enterprise CA EditFlags Verified on Subset Only (${unknownEditFlagsCas.length} Uncollected)`,
          severity: 'Medium',
          resultStatus: 'warning',
          confidence: 'Medium',
          evidenceQuality: 'partial',
          evidenceSource: `${filename} :: modules.adcsTemplates.enterpriseCas`,
          technicalExplanation: `Checked CAs with EditFlags=false: ${data.enterpriseCas.filter((c) => c.editFlagsSanEnabled === false).map((c) => c.name).join(', ') || 'none'}; uncollected CAs: ${unknownEditFlagsCas.map((c) => c.name).join(', ')}. ${scopeNote}`,
          riskAndImpact: 'Uninspected CAs may still allow requester-supplied SAN attributes.',
          remediationGuidance: 'Verify EditFlags on every remaining Enterprise CA server.',
        });
      } else {
        push({
          controlId: 'AD-ADCS-004',
          title: 'Enterprise CA EditFlags (EDITF_ATTRIBUTESUBJECTALTNAME2) Disabled',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.adcsTemplates.enterpriseCas`,
          technicalExplanation: `All ${data.enterpriseCas.length} inspected Enterprise CA(s) report EDITF_ATTRIBUTESUBJECTALTNAME2 disabled (${data.enterpriseCas.map((c) => c.name).join(', ')}). ${scopeNote}`,
          riskAndImpact: 'Prevents CA-level overrides allowing arbitrary SAN attributes on issued certificates.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-ADCS-005: CA Web Enrollment HTTP / HTTPS & EPA posture
    const webEnabledCas = data.enterpriseCas.filter((ca) => ca.webEnrollmentEnabled === true);
    const webUnknownCas = data.enterpriseCas.filter((ca) => ca.webEnrollmentEnabled === null);
    if (data.enterpriseCas.length > 0) {
      const httpOnlyCas = webEnabledCas.filter((ca) => ca.webEnrollmentHttpsOnly === false);
      const noEpaCas = webEnabledCas.filter(
        (ca) => ca.webEnrollmentHttpsOnly === true && ca.webEnrollmentEpaEnabled === false
      );
      const unknownTlsOrEpa = webEnabledCas.filter(
        (ca) => ca.webEnrollmentHttpsOnly === null || ca.webEnrollmentEpaEnabled === null
      );

      if (httpOnlyCas.length > 0) {
        push({
          controlId: 'AD-ADCS-005',
          title: `ADCS Web Enrollment Exposed Over Plaintext HTTP (${httpOnlyCas.length} CA(s))`,
          severity: 'Critical',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.adcsTemplates.enterpriseCas`,
          technicalExplanation: `Enterprise CA Web Enrollment (/certsrv) is enabled without HTTPS-only enforcement on: ${httpOnlyCas.map((c) => c.name).join(', ')}. ${scopeNote}`,
          riskAndImpact:
            'HTTP ADCS Web Enrollment with Windows Integrated Authentication is a classic NTLM relay target enabling domain authentication relay to certificate issuance.',
          remediationGuidance:
            'Decommission unused CA Web Enrollment (/certsrv), or require HTTPS with Extended Protection for Authentication (EPA) and disable NTLM where feasible.',
        });
      } else if (noEpaCas.length > 0) {
        push({
          controlId: 'AD-ADCS-005',
          title: `ADCS Web Enrollment Over HTTPS Lacks Extended Protection (EPA) (${noEpaCas.length} CA(s))`,
          severity: 'High',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.adcsTemplates.enterpriseCas`,
          technicalExplanation: `Web Enrollment uses HTTPS on [${noEpaCas.map((c) => c.name).join(', ')}], but IIS Extended Protection for Authentication (EPA) is disabled (webEnrollmentEpaEnabled=false). ${scopeNote}`,
          riskAndImpact:
            'Without EPA (channel binding), cross-protocol NTLM/SMB-to-HTTPS relay attacks against CA Web Enrollment remain possible depending on SMB signing and client settings.',
          remediationGuidance:
            'Enable Extended Protection for Authentication (Require) on the CertSrv IIS application or remove Web Enrollment if not needed.',
        });
      } else if (webEnabledCas.length > 0 && unknownTlsOrEpa.length > 0) {
        push({
          controlId: 'AD-ADCS-005',
          title: 'ADCS Web Enrollment HTTPS/EPA Configuration Partially Uncollected',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          confidence: 'Medium',
          evidenceQuality: 'partial',
          evidenceSource: `${filename} :: modules.adcsTemplates.enterpriseCas`,
          technicalExplanation: `CA Web Enrollment is enabled on [${webEnabledCas.map((c) => c.name).join(', ')}], but HTTPS-only and/or IIS EPA flags were uncollected. ${scopeNote}`,
          riskAndImpact: 'Relay exposure on /certsrv cannot be dismissed without verifying HTTPS and EPA enforcement.',
          remediationGuidance: 'Inspect IIS SSLFlags and ExtendedProtectionTokenChecking on the CertSrv virtual directory.',
        });
      } else if (webUnknownCas.length === data.enterpriseCas.length) {
        push({
          controlId: 'AD-ADCS-005',
          title: 'CA Web Enrollment Posture Could Not Be Determined',
          severity: 'Low',
          resultStatus: 'insufficient_evidence',
          confidence: 'Medium',
          evidenceQuality: 'partial',
          evidenceSource: `${filename} :: modules.adcsTemplates.enterpriseCas`,
          technicalExplanation: `webEnrollmentEnabled was null across all ${data.enterpriseCas.length} Enterprise CA record(s) (IIS Web Enrollment state only inspectable locally on CA servers). ${scopeNote}`,
          riskAndImpact: 'HTTP/EPA Web Enrollment posture remains unverified on remote CAs.',
          remediationGuidance: 'Collect IIS/Web Enrollment status directly from each Enterprise CA host.',
        });
      } else {
        push({
          controlId: 'AD-ADCS-005',
          title: 'ADCS Web Enrollment Disabled or Protected by HTTPS + EPA',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.adcsTemplates.enterpriseCas`,
          technicalExplanation: `Inspected Enterprise CAs either have Web Enrollment disabled or enforce HTTPS + EPA. ${scopeNote}`,
          riskAndImpact: 'Eliminates or mitigates HTTP-based ADCS NTLM relay paths on inspected CAs.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // AD-ADCS-006: Honest coverage notice for non-collected ADCS escalation conditions (e.g., strong mapping / NDES / CES)
    const missingBinding = data.enterpriseCas.filter((ca) => ca.strongCertBindingMode === null);
    if (missingBinding.length > 0 || scope?.singleDcSnapshot !== false) {
      push({
        controlId: 'AD-ADCS-006',
        title: 'ADCS Assessment Scope Boundary & Unverified Escalation Vectors',
        severity: 'Informational',
        resultStatus: missingBinding.length === data.enterpriseCas.length ? 'warning' : 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: scope`,
        technicalExplanation: `Evaluated published certificate template attributes (${published.length} published / ${data.templates.length} total) and ${data.enterpriseCas.length} Enterprise CA(s) for domain ${domain?.dnsRoot || 'unknown'}. This module does NOT claim complete ESC1-ESC8 coverage where CA-host IIS/CES/CEP/NDES endpoints, KDC StrongCertificateBindingEnforcement registry keys on all DCs, or uncollected ACLs were absent (strongCertBindingMode uncollected on ${missingBinding.length}/${data.enterpriseCas.length} CA records).`,
        riskAndImpact:
          'Equating partial AD Configuration partition checks with full PKI immunity can miss host-specific CA or KDC certificate mapping gaps.',
        remediationGuidance:
          'Verify StrongCertificateBindingEnforcement=2 across all Domain Controllers (KB5014754) and audit NDES/CEP/CES services directly on PKI hosts.',
      });
    }

    return findings;
  },
};
