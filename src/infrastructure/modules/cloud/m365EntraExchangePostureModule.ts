import type {
  AssessmentControlFindingDraft,
  AssessmentEvidenceQuality,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_M365_APP_GRANTS,
  MAX_M365_CA_POLICIES,
  MAX_M365_DOMAINS,
  buildCloudM365SectionEvidence,
  checkCloudTenantScopeMatch,
  parseAndValidateCloudM365OfflineBundle,
  type CloudBundleScopeMetadata,
  type CloudTenantMetadata,
} from './bundleSchema.ts';

export const M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID = 'm365_entra_exchange_posture';
export const M365_TENANT_POLICY_SNAPSHOT_EVIDENCE_ID = 'm365_tenant_policy_snapshot';

export interface NormalizedConditionalAccessSummary {
  readonly name: string;
  readonly state: 'enabled' | 'enabledForReportingButNotEnforced' | 'disabled' | 'unknown';
  readonly targetsAllUsers: boolean;
  readonly targetsPrivilegedRoles: boolean;
  readonly blocksLegacyAuth: boolean;
  readonly requiresMfa: boolean;
  readonly requiresPhishingResistantMfa: boolean;
  readonly excludedUsersCount: number;
  readonly excludedGroupsCount: number;
}

export interface NormalizedAppConsentSummary {
  readonly appDisplayName: string;
  readonly highPrivilegeGraphPermissions: readonly string[];
  readonly adminConsentGrantedTenantWide: boolean;
}

export interface NormalizedDomainEmailAuthSummary {
  readonly domain: string;
  readonly spfConfigured: boolean | null;
  readonly dkimEnabled: boolean | null;
  readonly dmarcPolicy: 'reject' | 'quarantine' | 'none' | 'missing' | 'unknown';
}

export interface NormalizedM365TenantEvidence {
  readonly status: string;
  readonly inventoryComplete: boolean | null;
  readonly globalAdminCount: number | null;
  readonly globalAdminMfaEnforced: boolean | null;
  readonly globalAdminPhishingResistantMfaEnforced: boolean | null;
  readonly securityDefaultsEnabled: boolean | null;
  readonly conditionalAccessPolicies: readonly NormalizedConditionalAccessSummary[] | null;
  readonly legacyAuthBlocked: boolean | null;
  readonly guestInviteSetting:
    | 'none'
    | 'adminsAndGuestInviters'
    | 'adminsGuestInvitersAndAllMembers'
    | 'everyone'
    | 'unknown'
    | null;
  readonly userAppConsentRestricted: boolean | null;
  readonly highPrivilegeAppGrants: readonly NormalizedAppConsentSummary[] | null;
  readonly exchangeExternalForwardingBlocked: boolean | null;
  readonly emailAuthDomains: readonly NormalizedDomainEmailAuthSummary[] | null;
  readonly sharePointAnonymousLinksDisabled: boolean | null;
  readonly oneDriveAnonymousLinksDisabled: boolean | null;
  readonly unifiedAuditLogEnabled: boolean | null;
  readonly defenderBaselineConfigured: boolean | null;
  readonly runtimePolicyEnforcementVerified: boolean | null;
  readonly entriesTruncated: boolean;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableStr(v: unknown, maxLen = 128): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asNullableNonNegInt(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return null;
  return Math.floor(v);
}

function normalizeCaState(
  raw: unknown
): 'enabled' | 'enabledForReportingButNotEnforced' | 'disabled' | 'unknown' {
  const v = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (v === 'enabled') return 'enabled';
  if (
    v === 'enabledforreportingbutnotenforced' ||
    v === 'report_only' ||
    v === 'reportonly'
  ) {
    return 'enabledForReportingButNotEnforced';
  }
  if (v === 'disabled') return 'disabled';
  return 'unknown';
}

function normalizeGuestInvite(
  raw: unknown
):
  | 'none'
  | 'adminsAndGuestInviters'
  | 'adminsGuestInvitersAndAllMembers'
  | 'everyone'
  | 'unknown'
  | null {
  if (typeof raw !== 'string') return null;
  const v = raw.trim().toLowerCase();
  if (!v) return null;
  if (v === 'none') return 'none';
  if (v === 'adminsandguestinviters' || v === 'admins_and_guest_inviters') {
    return 'adminsAndGuestInviters';
  }
  if (v === 'adminsguestinvitersandallmembers') return 'adminsGuestInvitersAndAllMembers';
  if (v === 'everyone') return 'everyone';
  return 'unknown';
}

function normalizeDmarcPolicy(
  raw: unknown
): 'reject' | 'quarantine' | 'none' | 'missing' | 'unknown' {
  const v = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (v === 'reject' || v === 'p=reject') return 'reject';
  if (v === 'quarantine' || v === 'p=quarantine') return 'quarantine';
  if (v === 'none' || v === 'p=none') return 'none';
  if (v === 'missing' || v === 'absent') return 'missing';
  return 'unknown';
}

function normalizeM365Section(raw: Record<string, unknown>): NormalizedM365TenantEvidence {
  const status = asNullableStr(raw.status, 32)?.toLowerCase() ?? 'ok';

  let conditionalAccessPolicies: NormalizedConditionalAccessSummary[] | null = null;
  if (Array.isArray(raw.conditionalAccessPolicies)) {
    conditionalAccessPolicies = raw.conditionalAccessPolicies
      .slice(0, MAX_M365_CA_POLICIES)
      .filter((p): p is Record<string, unknown> => Boolean(p && typeof p === 'object'))
      .map((p, idx) => ({
        name: asNullableStr(p.name, 128) ?? `ca-policy-${idx + 1}`,
        state: normalizeCaState(p.state),
        targetsAllUsers: p.targetsAllUsers === true,
        targetsPrivilegedRoles: p.targetsPrivilegedRoles === true,
        blocksLegacyAuth: p.blocksLegacyAuth === true,
        requiresMfa: p.requiresMfa === true,
        requiresPhishingResistantMfa: p.requiresPhishingResistantMfa === true,
        excludedUsersCount: asNullableNonNegInt(p.excludedUsersCount) ?? 0,
        excludedGroupsCount: asNullableNonNegInt(p.excludedGroupsCount) ?? 0,
      }));
  }

  let highPrivilegeAppGrants: NormalizedAppConsentSummary[] | null = null;
  if (Array.isArray(raw.highPrivilegeAppGrants)) {
    highPrivilegeAppGrants = raw.highPrivilegeAppGrants
      .slice(0, MAX_M365_APP_GRANTS)
      .filter((a): a is Record<string, unknown> => Boolean(a && typeof a === 'object'))
      .map((a, idx) => ({
        appDisplayName: asNullableStr(a.appDisplayName, 128) ?? `app-${idx + 1}`,
        highPrivilegeGraphPermissions: Array.isArray(a.highPrivilegeGraphPermissions)
          ? a.highPrivilegeGraphPermissions
              .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
              .slice(0, 24)
              .map((s) => s.trim().slice(0, 96))
          : [],
        adminConsentGrantedTenantWide: a.adminConsentGrantedTenantWide === true,
      }));
  }

  let emailAuthDomains: NormalizedDomainEmailAuthSummary[] | null = null;
  if (Array.isArray(raw.emailAuthDomains)) {
    emailAuthDomains = raw.emailAuthDomains
      .slice(0, MAX_M365_DOMAINS)
      .filter((d): d is Record<string, unknown> => Boolean(d && typeof d === 'object'))
      .map((d, idx) => ({
        domain: asNullableStr(d.domain, 128) ?? `domain-${idx + 1}`,
        spfConfigured: asNullableBool(d.spfConfigured),
        dkimEnabled: asNullableBool(d.dkimEnabled),
        dmarcPolicy: normalizeDmarcPolicy(d.dmarcPolicy),
      }));
  }

  return {
    status,
    inventoryComplete: asNullableBool(raw.inventoryComplete),
    globalAdminCount: asNullableNonNegInt(raw.globalAdminCount),
    globalAdminMfaEnforced: asNullableBool(raw.globalAdminMfaEnforced),
    globalAdminPhishingResistantMfaEnforced: asNullableBool(
      raw.globalAdminPhishingResistantMfaEnforced
    ),
    securityDefaultsEnabled: asNullableBool(raw.securityDefaultsEnabled),
    conditionalAccessPolicies,
    legacyAuthBlocked: asNullableBool(raw.legacyAuthBlocked),
    guestInviteSetting: normalizeGuestInvite(raw.guestInviteSetting),
    userAppConsentRestricted: asNullableBool(raw.userAppConsentRestricted),
    highPrivilegeAppGrants,
    exchangeExternalForwardingBlocked: asNullableBool(raw.exchangeExternalForwardingBlocked),
    emailAuthDomains,
    sharePointAnonymousLinksDisabled: asNullableBool(raw.sharePointAnonymousLinksDisabled),
    oneDriveAnonymousLinksDisabled: asNullableBool(raw.oneDriveAnonymousLinksDisabled),
    unifiedAuditLogEnabled: asNullableBool(raw.unifiedAuditLogEnabled),
    defenderBaselineConfigured: asNullableBool(raw.defenderBaselineConfigured),
    runtimePolicyEnforcementVerified: asNullableBool(raw.runtimePolicyEnforcementVerified),
    entriesTruncated: raw.entriesTruncated === true,
  };
}

function resolveMaxGlobalAdmins(settings: Readonly<Record<string, unknown>>): number {
  const raw = settings.maxGlobalAdmins;
  if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 2 && raw <= 20) {
    return Math.floor(raw);
  }
  return 5;
}

export const m365EntraExchangePostureModule: ExecutableAssessmentModule = {
  id: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateCloudM365OfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_validation',
            message: parsed.message,
            evidenceId: M365_TENANT_POLICY_SNAPSHOT_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const scopeMatch = checkCloudTenantScopeMatch(parsed.bundle, context.profile.targetHost);
    if (!scopeMatch.matches) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'TENANT_SCOPE_MISMATCH',
            stage: 'evidence_validation',
            message:
              scopeMatch.reason ||
              'Microsoft 365 offline evidence bundle tenant does not match authorized target scope.',
            evidenceId: M365_TENANT_POLICY_SNAPSHOT_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = parsed.bundle.modules.m365Tenant;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_M365_TENANT_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Cloud & Microsoft 365 bundle does not contain a modules.m365Tenant section required for m365_entra_exchange_posture.',
            evidenceId: M365_TENANT_POLICY_SNAPSHOT_EVIDENCE_ID,
            recoverable: false,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const normalized = normalizeM365Section(rawSection as Record<string, unknown>);
    const built = buildCloudM365SectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: M365_TENANT_POLICY_SNAPSHOT_EVIDENCE_ID,
      sectionName: 'm365Tenant',
      sectionData: normalized as unknown as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [M365_TENANT_POLICY_SNAPSHOT_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    if (batch.evidence.length === 0) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [M365_TENANT_POLICY_SNAPSHOT_EVIDENCE_ID],
        errors:
          batch.errors.length > 0
            ? batch.errors
            : [
                {
                  code: 'MISSING_REQUIRED_EVIDENCE',
                  stage: 'evidence_validation',
                  message:
                    'Required Microsoft 365 & Entra ID tenant policy evidence (modules.m365Tenant) is missing or invalid.',
                  evidenceId: M365_TENANT_POLICY_SNAPSHOT_EVIDENCE_ID,
                  recoverable: false,
                  timestamp: new Date().toISOString(),
                },
              ],
      };
    }

    return {
      valid: true,
      normalizedEvidence: batch.evidence,
      missingRequiredEvidenceIds: [],
      errors: batch.errors,
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const primary = validated.normalizedEvidence[0];
    if (!primary || !primary.content || typeof primary.content !== 'object') {
      return [];
    }

    const content = primary.content as {
      schemaId?: string;
      schemaVersion?: string;
      stale?: boolean;
      tenant?: CloudTenantMetadata;
      scope?: CloudBundleScopeMetadata;
      section?: NormalizedM365TenantEvidence;
    };

    const m365 = content.section;
    const tenant = content.tenant;
    const scope = content.scope;
    const evidenceId = primary.evidenceId;
    const schemaRef = `offline_bundle:${String(content.schemaId ?? 'sovaeye.cloud_m365.offline_bundle')}@${String(content.schemaVersion ?? '1.0.0')}`;
    const stale = content.stale === true;
    const maxGlobalAdmins = resolveMaxGlobalAdmins(context.moduleSettings);

    if (!m365 || !tenant || !evidenceId) {
      return [];
    }

    const targetLabel = `${tenant.tenantDomain ?? tenant.displayName} (${tenant.providerDisplayName})`;
    const evidenceRefs = [evidenceId];
    const quality: AssessmentEvidenceQuality = stale ? 'partial' : 'verified';
    const findings: AssessmentControlFindingDraft[] = [];

    if (m365.status === 'not_applicable') {
      findings.push({
        moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
        controlId: 'M365-TENANT-001',
        title: 'Microsoft 365 & Entra ID Assessment Not Applicable for Target Scope',
        severity: 'Informational',
        confidence: 'Medium',
        resultStatus: 'not_applicable',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `modules.m365Tenant was marked not_applicable for ${targetLabel} (e.g., AWS-only or GCP-only cloud account bundle).`,
        riskAndImpact:
          'Microsoft 365 / Entra ID tenant checks do not apply to non-M365 cloud scopes.',
        remediationGuidance:
          'Submit a Microsoft 365 / Entra ID tenant export to assess Entra ID, Exchange Online, and SharePoint controls.',
        benchmarkMapping: ['CIS Microsoft 365 Foundations Benchmark'],
      });
      return findings;
    }

    if (m365.status === 'unavailable' || m365.status === 'error') {
      findings.push({
        moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
        controlId: 'M365-TENANT-001',
        title: 'Microsoft 365 & Entra ID Policy Metadata Unavailable in Offline Bundle',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'missing',
        technicalExplanation: `modules.m365Tenant reported status '${m365.status}' for ${targetLabel}. Required read-only Entra ID / Exchange / SharePoint policy metadata could not be evaluated.`,
        riskAndImpact:
          'Without tenant policy metadata, weak Global Admin MFA, legacy auth exposure, or open external sharing cannot be detected.',
        remediationGuidance:
          'Run the read-only offline collector with Global Reader / Security Reader permissions (never collecting tokens, passwords, or mailbox content) and re-upload.',
        benchmarkMapping: ['CIS Microsoft 365 Foundations Benchmark'],
      });
      return findings;
    }

    // 1. M365-TENANT-001: Global Admin Count Bounds & Phishing-Resistant MFA
    if (
      m365.globalAdminCount === null &&
      m365.globalAdminMfaEnforced === null &&
      m365.globalAdminPhishingResistantMfaEnforced === null
    ) {
      findings.push({
        moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
        controlId: 'M365-TENANT-001',
        title: 'Insufficient Evidence for Global Administrator Hygiene & MFA',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.m365Tenant for ${targetLabel} omitted Global Administrator count and MFA enforcement metadata.`,
        riskAndImpact:
          'Unverified Global Administrator MFA and count bounds leave full tenant takeover risks undetected.',
        remediationGuidance:
          'Export Global Administrator role counts and admin MFA enforcement policy flags without user PII or MFA secrets.',
        benchmarkMapping: ['CIS Microsoft 365 Foundations Benchmark 1.1.3', 'CISA SCuBA MS.AAD.7.1'],
      });
    } else {
      const adminCount = m365.globalAdminCount;
      const mfaOff = m365.globalAdminMfaEnforced === false;
      const tooManyAdmins = adminCount !== null && adminCount > maxGlobalAdmins;
      const tooFewAdmins = adminCount !== null && adminCount < 2;
      const phishingResistant = m365.globalAdminPhishingResistantMfaEnforced;

      if (mfaOff || tooManyAdmins) {
        const reasons: string[] = [];
        if (mfaOff) reasons.push('Global Administrator MFA enforcement is disabled');
        if (tooManyAdmins) {
          reasons.push(
            `Global Administrator count (${adminCount}) exceeds threshold (${maxGlobalAdmins})`
          );
        }
        findings.push({
          moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
          controlId: 'M365-TENANT-001',
          title: 'Global Administrator Privilege or MFA Posture Non-Compliant',
          severity: mfaOff ? 'Critical' : 'High',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Entra ID tenant metadata for ${targetLabel} reports: ${reasons.join('; ')}.`,
          riskAndImpact:
            'Excessive standing Global Administrators or missing admin MFA significantly increase tenant takeover likelihood via credential stuffing or adversary-in-the-middle phishing.',
          remediationGuidance: `Reduce permanent Global Administrators to 2–${maxGlobalAdmins} accounts using Entra PIM just-in-time activation and enforce phishing-resistant MFA (FIDO2/WHfB/CBA) via Conditional Access.`,
          benchmarkMapping: ['CIS Microsoft 365 Foundations Benchmark 1.1.3', 'CISA SCuBA MS.AAD.7.1'],
        });
      } else if (phishingResistant !== true || tooFewAdmins || adminCount === null) {
        findings.push({
          moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
          controlId: 'M365-TENANT-001',
          title:
            tooFewAdmins
              ? 'Single Global Administrator Creates Tenant Lockout Risk'
              : 'Phishing-Resistant MFA Not Confirmed for Global Administrators',
          severity: 'Medium',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Entra ID metadata for ${targetLabel} shows globalAdminCount=${String(adminCount)}, globalAdminMfaEnforced=${String(m365.globalAdminMfaEnforced)}, globalAdminPhishingResistantMfaEnforced=${String(phishingResistant)}.`,
          riskAndImpact:
            'Non-phishing-resistant MFA methods remain vulnerable to AiTM session theft, while having only one Global Admin risks administrative lockout.',
          remediationGuidance:
            'Maintain 2–5 Global Administrators (including break-glass coverage) and require phishing-resistant authentication strengths for all privileged roles.',
          benchmarkMapping: ['CISA SCuBA MS.AAD.3.6', 'CIS Microsoft 365 Foundations Benchmark 1.1.3'],
        });
      } else {
        findings.push({
          moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
          controlId: 'M365-TENANT-001',
          title: `Global Administrator Count (${adminCount}) & Phishing-Resistant MFA Compliant (Metadata)`,
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Entra ID metadata for ${targetLabel} confirms ${adminCount} Global Administrator(s) (within 2–${maxGlobalAdmins}) with phishing-resistant MFA policy enforced.`,
          riskAndImpact:
            'Bounded Global Administrator membership and phishing-resistant MFA harden the tenant control plane.',
          remediationGuidance:
            'Continue quarterly privileged role reviews and PIM eligibility audits.',
          benchmarkMapping: ['CIS Microsoft 365 Foundations Benchmark 1.1.3'],
        });
      }
    }

    // 2. M365-TENANT-002: Conditional Access / Security Defaults & Legacy Authentication Blocking
    const caList = m365.conditionalAccessPolicies;
    const enabledCa = caList ? caList.filter((p) => p.state === 'enabled') : [];
    const caBlocksLegacy = enabledCa.some((p) => p.blocksLegacyAuth);
    const caRequiresAllUsersMfa = enabledCa.some((p) => p.targetsAllUsers && p.requiresMfa);
    const reportOnlyLegacy = caList
      ? caList.some((p) => p.state === 'enabledForReportingButNotEnforced' && p.blocksLegacyAuth)
      : false;
    const largeCaExclusions = enabledCa.filter(
      (p) => (p.requiresMfa || p.blocksLegacyAuth) && (p.excludedUsersCount > 5 || p.excludedGroupsCount > 2)
    );

    if (
      m365.securityDefaultsEnabled === null &&
      m365.legacyAuthBlocked === null &&
      caList === null
    ) {
      findings.push({
        moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
        controlId: 'M365-TENANT-002',
        title: 'Insufficient Evidence for Conditional Access, Security Defaults & Legacy Auth Blocking',
        severity: 'High',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.m365Tenant for ${targetLabel} omitted Conditional Access policies, securityDefaultsEnabled, and legacyAuthBlocked.`,
        riskAndImpact:
          'Without Conditional Access or Security Defaults evidence, legacy authentication bypasses and unprotected user sign-ins cannot be ruled out.',
        remediationGuidance:
          'Export read-only Conditional Access policy summaries and Security Defaults state from Entra ID.',
        benchmarkMapping: ['CISA SCuBA MS.AAD.1.1 & MS.AAD.3.1'],
      });
    } else {
      const legacyExplicitlyUnblocked =
        m365.legacyAuthBlocked === false ||
        (m365.securityDefaultsEnabled === false &&
          m365.legacyAuthBlocked !== true &&
          caList !== null &&
          !caBlocksLegacy &&
          m365.inventoryComplete === true);

      const noMfaBaseline =
        m365.securityDefaultsEnabled === false &&
        caList !== null &&
        !caRequiresAllUsersMfa &&
        m365.inventoryComplete === true;

      if (legacyExplicitlyUnblocked || noMfaBaseline) {
        const issues: string[] = [];
        if (legacyExplicitlyUnblocked) {
          issues.push(
            reportOnlyLegacy
              ? 'legacy authentication blocking is only in report-only mode, not enforced'
              : 'legacy authentication (IMAP/POP/SMTP Basic) is not blocked tenant-wide'
          );
        }
        if (noMfaBaseline) {
          issues.push('neither Security Defaults nor an enabled all-users MFA Conditional Access policy is active');
        }
        findings.push({
          moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
          controlId: 'M365-TENANT-002',
          title: 'Legacy Authentication Exposed or Tenant-Wide MFA Policy Missing',
          severity: 'Critical',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Entra ID policy metadata for ${targetLabel} indicates: ${issues.join('; ')}. Legacy auth bypasses MFA enforcement.`,
          riskAndImpact:
            'Legacy authentication protocols (Basic IMAP/POP/SMTP) bypass MFA and are the primary vector for password-spray account compromise.',
          remediationGuidance:
            'Enable a tenant-wide Conditional Access policy blocking legacy authentication clients (or enable Security Defaults) and require MFA for all interactive user sign-ins.',
          benchmarkMapping: ['CISA SCuBA MS.AAD.1.1', 'CIS Microsoft 365 Foundations Benchmark 5.2.2.1'],
        });
      } else if (
        largeCaExclusions.length > 0 ||
        (caList !== null &&
          caList.length === 0 &&
          m365.securityDefaultsEnabled !== true &&
          m365.inventoryComplete !== true)
      ) {
        findings.push({
          moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
          controlId: 'M365-TENANT-002',
          title:
            largeCaExclusions.length > 0
              ? `Broad Conditional Access Policy Exclusions Detected (${largeCaExclusions.length} Policy(ies))`
              : 'Conditional Access Policy Inventory Incomplete',
          severity: 'Medium',
          confidence: 'Medium',
          resultStatus: largeCaExclusions.length > 0 ? 'warning' : 'insufficient_evidence',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: largeCaExclusions.length > 0 ? quality : 'partial',
          technicalExplanation:
            largeCaExclusions.length > 0
              ? `MFA/legacy-auth Conditional Access policies on ${targetLabel} are enabled, but ${largeCaExclusions.length} policy(ies) have broad exclusions (>5 users or >2 groups): ${largeCaExclusions.slice(0, 4).map((p) => `${p.name} (excludedUsers=${p.excludedUsersCount}, excludedGroups=${p.excludedGroupsCount})`).join('; ')}.`
              : `No Conditional Access policies were returned for ${targetLabel} and inventoryComplete is '${String(m365.inventoryComplete)}'.`,
          riskAndImpact:
            'Overly broad Conditional Access exclusions create unprotected user populations that bypass tenant MFA and legacy-auth blocks.',
          remediationGuidance:
            'Limit Conditional Access exclusions strictly to documented break-glass emergency accounts and verify complete policy inventory.',
          benchmarkMapping: ['CISA SCuBA MS.AAD.3.2'],
        });
      } else if (
        m365.securityDefaultsEnabled === true ||
        (caBlocksLegacy && caRequiresAllUsersMfa) ||
        m365.legacyAuthBlocked === true
      ) {
        findings.push({
          moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
          controlId: 'M365-TENANT-002',
          title: 'Legacy Authentication Blocked & Tenant MFA Baseline Configured (Metadata)',
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Entra ID policy metadata for ${targetLabel} confirms legacy authentication blocking and tenant MFA baseline (securityDefaultsEnabled=${String(m365.securityDefaultsEnabled)}, enabledCaPolicies=${enabledCa.length}, legacyAuthBlocked=${String(m365.legacyAuthBlocked)}).`,
          riskAndImpact:
            'Blocking legacy protocols and requiring tenant-wide MFA mitigates password-spray and credential-stuffing attacks.',
          remediationGuidance:
            'Regularly review sign-in logs for legacy auth attempts and verify Conditional Access exclusions remain minimal.',
          benchmarkMapping: ['CISA SCuBA MS.AAD.1.1', 'CIS Microsoft 365 Foundations Benchmark 5.2.2'],
        });
      } else {
        findings.push({
          moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
          controlId: 'M365-TENANT-002',
          title: 'Partial Conditional Access / Legacy Auth Evidence',
          severity: 'Medium',
          confidence: 'Low',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `Available policy fields on ${targetLabel} do not conclusively confirm tenant-wide MFA and legacy authentication blocking.`,
          riskAndImpact:
            'Incomplete Conditional Access metadata leaves sign-in protection coverage unverified.',
          remediationGuidance:
            'Include complete Conditional Access policy summaries (state, targets, grant controls, exclusion counts) in the offline bundle.',
          benchmarkMapping: ['CISA SCuBA MS.AAD.1.1'],
        });
      }
    }

    // 3. M365-TENANT-003: Exchange Online Auto-Forwarding & Email Authentication (SPF/DKIM/DMARC)
    const domains = m365.emailAuthDomains;
    const weakDomains = domains
      ? domains.filter(
          (d) =>
            d.spfConfigured === false ||
            d.dkimEnabled === false ||
            d.dmarcPolicy === 'none' ||
            d.dmarcPolicy === 'missing'
        )
      : [];

    if (m365.exchangeExternalForwardingBlocked === null && domains === null) {
      findings.push({
        moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
        controlId: 'M365-TENANT-003',
        title: 'Insufficient Evidence for Exchange Online Forwarding & Email Authentication',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.m365Tenant for ${targetLabel} omitted exchangeExternalForwardingBlocked and emailAuthDomains metadata.`,
        riskAndImpact:
          'Unassessed Exchange Online forwarding and SPF/DKIM/DMARC posture may allow silent email exfiltration or domain spoofing.',
        remediationGuidance:
          'Export Exchange Online outbound anti-spam auto-forwarding settings and accepted-domain SPF/DKIM/DMARC metadata.',
        benchmarkMapping: ['CIS Microsoft 365 Foundations Benchmark 2.1.6–2.1.11', 'CISA SCuBA MS.EXO'],
      });
    } else if (m365.exchangeExternalForwardingBlocked === false || weakDomains.length > 0) {
      const reasons: string[] = [];
      if (m365.exchangeExternalForwardingBlocked === false) {
        reasons.push('automatic external email forwarding is not blocked in Exchange Online');
      }
      if (weakDomains.length > 0) {
        reasons.push(
          `${weakDomains.length} domain(s) lack enforced SPF/DKIM/DMARC [${weakDomains.slice(0, 4).map((d) => `${d.domain}(spf=${String(d.spfConfigured)},dkim=${String(d.dkimEnabled)},dmarc=${d.dmarcPolicy})`).join('; ')}]`
        );
      }
      findings.push({
        moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
        controlId: 'M365-TENANT-003',
        title: 'Exchange Online External Forwarding or Email Authentication Gaps Detected',
        severity: m365.exchangeExternalForwardingBlocked === false ? 'High' : 'Medium',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Exchange Online configuration metadata for ${targetLabel} reports: ${reasons.join('; ')}.`,
        riskAndImpact:
          'Permissive automatic external forwarding enables covert mailbox exfiltration after business email compromise, while weak SPF/DKIM/DMARC enables brand spoofing.',
        remediationGuidance:
          'Disable automatic external forwarding in Defender/Exchange outbound spam policies (allow only explicit exception groups) and enforce SPF, DKIM signing, and DMARC p=quarantine/reject across all accepted domains.',
        benchmarkMapping: ['CISA SCuBA MS.EXO.1.1 & MS.EXO.2–4', 'CIS Microsoft 365 Foundations Benchmark 2.1'],
      });
    } else if (domains === null || domains.length === 0 || m365.exchangeExternalForwardingBlocked === null) {
      findings.push({
        moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
        controlId: 'M365-TENANT-003',
        title: 'Partial Exchange Online & Email Authentication Coverage',
        severity: 'Low',
        confidence: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Exchange Online posture for ${targetLabel} had partial metadata (exchangeExternalForwardingBlocked=${String(m365.exchangeExternalForwardingBlocked)}, emailAuthDomainsCount=${domains ? domains.length : 0}).`,
        riskAndImpact:
          'Missing domain-level SPF/DKIM/DMARC or outbound forwarding flags limit complete Exchange Online assurance.',
        remediationGuidance:
          'Supply both Exchange external auto-forwarding policy and per-domain SPF/DKIM/DMARC records for complete verification.',
        benchmarkMapping: ['CISA SCuBA MS.EXO'],
      });
    } else {
      findings.push({
        moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
        controlId: 'M365-TENANT-003',
        title: 'Exchange External Auto-Forwarding Blocked & Domain Email Auth Enforced (Metadata)',
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Exchange Online metadata for ${targetLabel} confirms external auto-forwarding is blocked and all ${domains.length} domain(s) have SPF, DKIM, and enforced DMARC (quarantine/reject).`,
        riskAndImpact:
          'Blocked auto-forwarding and enforced email authentication reduce BEC exfiltration and spoofing risks.',
        remediationGuidance:
          'Monitor DMARC aggregate reports and audit transport rules periodically for unauthorized forwarding.',
        benchmarkMapping: ['CISA SCuBA MS.EXO'],
      });
    }

    // 4. M365-TENANT-004: SharePoint/OneDrive External Sharing, Guest Invites & App Consent
    const riskyApps = m365.highPrivilegeAppGrants
      ? m365.highPrivilegeAppGrants.filter((a) => a.highPrivilegeGraphPermissions.length > 0)
      : [];

    if (
      m365.sharePointAnonymousLinksDisabled === null &&
      m365.oneDriveAnonymousLinksDisabled === null &&
      m365.userAppConsentRestricted === null &&
      m365.guestInviteSetting === null
    ) {
      findings.push({
        moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
        controlId: 'M365-TENANT-004',
        title: 'Insufficient Evidence for SharePoint/OneDrive Sharing, Guest & App Consent Posture',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.m365Tenant for ${targetLabel} omitted SharePoint/OneDrive anonymous sharing, guest invite restrictions, and application consent settings.`,
        riskAndImpact:
          'Unassessed collaboration and OAuth consent policies may allow anonymous document leakage or illicit consent grants.',
        remediationGuidance:
          'Export SharePoint/OneDrive tenant sharing settings, Entra external collaboration settings, and enterprise app consent policy metadata.',
        benchmarkMapping: ['CIS Microsoft 365 Foundations Benchmark 7.2', 'CISA SCuBA MS.SHAREPOINT.1.1'],
      });
    } else {
      const spAnonAllowed = m365.sharePointAnonymousLinksDisabled === false;
      const odAnonAllowed = m365.oneDriveAnonymousLinksDisabled === false;
      const appConsentOpen = m365.userAppConsentRestricted === false;
      const guestInviteOpen =
        m365.guestInviteSetting === 'everyone' ||
        m365.guestInviteSetting === 'adminsGuestInvitersAndAllMembers';

      if (spAnonAllowed || odAnonAllowed || appConsentOpen) {
        const issues: string[] = [];
        if (spAnonAllowed) issues.push('SharePoint anonymous "Anyone" sharing links are enabled');
        if (odAnonAllowed) issues.push('OneDrive anonymous sharing links are enabled');
        if (appConsentOpen) issues.push('end-user OAuth application consent is unrestricted');
        if (guestInviteOpen) issues.push(`guest invites overly broad (${m365.guestInviteSetting})`);
        if (riskyApps.length > 0) {
          issues.push(`${riskyApps.length} app(s) hold high-privilege Microsoft Graph grants`);
        }
        findings.push({
          moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
          controlId: 'M365-TENANT-004',
          title: 'Permissive SharePoint/OneDrive External Sharing or OAuth App Consent Detected',
          severity: appConsentOpen || spAnonAllowed ? 'High' : 'Medium',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Tenant collaboration and app governance metadata for ${targetLabel} indicates: ${issues.join('; ')}.`,
          riskAndImpact:
            'Anonymous SharePoint/OneDrive links expose internal files without authentication, and open user OAuth consent enables illicit-consent phishing attacks.',
          remediationGuidance:
            'Disable anonymous "Anyone" SharePoint/OneDrive links tenant-wide, restrict OAuth app consent to admin approval workflow, restrict guest invitations to admins/Guest Inviters, and audit high-privilege Graph API app grants.',
          benchmarkMapping: ['CISA SCuBA MS.SHAREPOINT.1.1', 'CISA SCuBA MS.AAD.5.1'],
        });
      } else if (guestInviteOpen || riskyApps.length > 0) {
        findings.push({
          moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
          controlId: 'M365-TENANT-004',
          title: 'Guest Invite Breadth or High-Privilege OAuth App Grants Require Review',
          severity: 'Medium',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `SharePoint/OneDrive anonymous sharing and user app consent are restricted on ${targetLabel}, but guestInviteSetting='${String(m365.guestInviteSetting)}' and ${riskyApps.length} high-privilege Graph app grant(s) were reported [${riskyApps.slice(0, 4).map((a) => `${a.appDisplayName}:${a.highPrivilegeGraphPermissions.join(',')}`).join('; ')}].`,
          riskAndImpact:
            'Unconstrained guest invitation permissions or broad tenant-wide Microsoft Graph app permissions increase external access and API abuse risks.',
          remediationGuidance:
            'Restrict guest invitations to Admins/Guest Inviters and review tenant-wide high-privilege Microsoft Graph application permissions for least privilege.',
          benchmarkMapping: ['CISA SCuBA MS.AAD.5.2–5.3'],
        });
      } else {
        findings.push({
          moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
          controlId: 'M365-TENANT-004',
          title: 'SharePoint/OneDrive Sharing, Guest Invites & App Consent Hardened (Metadata)',
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Tenant metadata for ${targetLabel} confirms anonymous SharePoint/OneDrive links are disabled, end-user OAuth consent is restricted, guest invites are bounded, and zero unreviewed high-privilege Graph grants were flagged.`,
          riskAndImpact:
            'Hardened sharing and OAuth consent boundaries limit unauthorized data exposure and malicious app access.',
          remediationGuidance:
            'Continue periodic OAuth enterprise app consent audits and external sharing link expiry reviews.',
          benchmarkMapping: ['CIS Microsoft 365 Foundations Benchmark 7.2'],
        });
      }
    }

    // 5. M365-TENANT-005: Unified Audit Log, Defender Baseline & Config-vs-Runtime Boundary
    const runtimeVerified =
      m365.runtimePolicyEnforcementVerified === true && scope?.runtimeEnforcementVerified === true;

    if (m365.unifiedAuditLogEnabled === false) {
      findings.push({
        moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
        controlId: 'M365-TENANT-005',
        title: 'Microsoft 365 Unified Audit Log Disabled',
        severity: 'High',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `modules.m365Tenant for ${targetLabel} reports unifiedAuditLogEnabled=false. Without Unified Audit Log ingestion, tenant compromise investigation across Entra ID, Exchange, and SharePoint is severely impaired.`,
        riskAndImpact:
          'Disabling Unified Audit Log eliminates forensic visibility into sign-ins, mailbox rules, app consents, and SharePoint access during incident response.',
        remediationGuidance:
          'Enable Microsoft Purview Unified Audit Log ingestion immediately and forward audit logs to a centralized SIEM with appropriate retention.',
        benchmarkMapping: ['CIS Microsoft 365 Foundations Benchmark 6.1.1', 'CISA SCuBA MS.AAD.7.1'],
      });
    } else if (m365.unifiedAuditLogEnabled === null) {
      findings.push({
        moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
        controlId: 'M365-TENANT-005',
        title: 'Insufficient Evidence for Microsoft 365 Unified Audit Log Configuration',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.m365Tenant for ${targetLabel} omitted unifiedAuditLogEnabled. Missing audit-logging metadata cannot be treated as compliant.`,
        riskAndImpact:
          'Without Unified Audit Log status metadata, forensic logging coverage across M365 services cannot be verified.',
        remediationGuidance:
          'Export Get-AdminAuditLogConfig UnifiedAuditLogIngestionEnabled metadata and re-run assessment.',
        benchmarkMapping: ['CIS Microsoft 365 Foundations Benchmark 6.1.1'],
      });
    } else if (!runtimeVerified || m365.defenderBaselineConfigured === false) {
      findings.push({
        moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
        controlId: 'M365-TENANT-005',
        title:
          m365.defenderBaselineConfigured === false
            ? 'Unified Audit Log Enabled, but Defender Security Baseline Not Configured'
            : 'Unified Audit Log Enabled — Offline Policy Metadata vs. Runtime Enforcement Boundary',
        severity: m365.defenderBaselineConfigured === false ? 'Medium' : 'Low',
        confidence: 'High',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Unified Audit Log is enabled on ${targetLabel} (defenderBaselineConfigured=${String(m365.defenderBaselineConfigured)}), but offline tenant policy exports evaluate configuration metadata only and do not verify runtime Conditional Access sign-in evaluation, live Defender alert ingestion, or mailbox/object contents.`,
        riskAndImpact:
          'Configured policies may not fire as expected at runtime if alert pipelines, Defender policies, or Conditional Access exclusions drift.',
        remediationGuidance:
          'Validate Conditional Access enforcement with Entra What-If / sign-in logs and confirm Defender for Office 365 / Purview alert pipelines are actively delivering events.',
        benchmarkMapping: ['CIS Microsoft 365 Foundations Benchmark 6.1.1'],
      });
    } else {
      findings.push({
        moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
        controlId: 'M365-TENANT-005',
        title: 'Microsoft 365 Unified Audit Log & Defender Baseline Verified',
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Tenant metadata for ${targetLabel} confirms Unified Audit Log is enabled, Defender baseline is configured, and runtime policy enforcement verification was independently recorded.`,
        riskAndImpact:
          'Verified audit logging and Defender baselines support timely detection and response.',
        remediationGuidance:
          'Maintain audit log retention policies and periodic alert-pipeline tabletop tests.',
        benchmarkMapping: ['CIS Microsoft 365 Foundations Benchmark 6.1.1'],
      });
    }

    return findings;
  },
};
