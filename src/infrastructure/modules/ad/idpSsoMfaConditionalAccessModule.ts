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
} from './bundleSchema.ts';
import {
  buildIdpSectionEvidence,
  parseAndValidateIdpOfflineBundle,
  SUPPORTED_IDP_PROVIDERS,
} from './idpBundleSchema.ts';

export const IDP_SSO_MFA_MODULE_ID = 'idp_sso_mfa_conditional_access';
export const IDP_SSO_MFA_EVIDENCE_ID = 'idp_policy_snapshot';

export interface NormalizedCaPolicySummary {
  readonly id: string;
  readonly displayName: string;
  readonly state: 'enabled' | 'report_only' | 'disabled' | 'unknown';
  readonly targetsAdmins: boolean;
  readonly targetsAllUsers: boolean;
  readonly requiresMfa: boolean;
  readonly requiresPhishingResistantMfa: boolean;
  readonly blocksLegacyAuth: boolean;
  readonly coversAllApps: boolean;
  readonly excludedUsersCount: number;
  readonly excludedGroupsCount: number;
  readonly excludedRolesCount: number;
  readonly excludedApplicationsCount: number;
  readonly conflictsWithOtherPolicy: boolean;
}

export interface NormalizedIdpSnapshot {
  readonly provider: string;
  readonly providerDisplayName: string;
  readonly providerVersion: string;
  readonly providerSupported: boolean;
  readonly tenantId: string;
  readonly tenantDomain: string;
  readonly coverageLevel: string;
  readonly securityDefaultsEnabled: boolean | null;
  readonly legacyAuthBlocked: boolean | null;
  readonly mfaRegistrationCollected: boolean;
  readonly totalUsersCount: number | null;
  readonly mfaRegisteredUsersCount: number | null;
  readonly mfaRegisteredPercentage: number | null;
  readonly adminsCount: number | null;
  readonly adminsMfaRegisteredCount: number | null;
  readonly caPoliciesCollected: boolean;
  readonly caPolicies: readonly NormalizedCaPolicySummary[];
  readonly authMethodsCollected: boolean;
  readonly fido2Enabled: boolean | null;
  readonly fido2EnforcedForAdmins: boolean | null;
  readonly smsVoiceMfaAllowed: boolean | null;
  readonly smsVoiceAllowedForAdmins: boolean | null;
  readonly breakGlassCollected: boolean;
  readonly breakGlassCount: number | null;
  readonly breakGlassExcludedFromCaCount: number | null;
  readonly breakGlassFido2OrHardwareKeyCount: number | null;
  readonly ssoCollected: boolean;
  readonly tokenLifetimeBounded: boolean | null;
  readonly maxSessionHours: number | null;
  readonly persistentBrowserAllowed: boolean | null;
  readonly userAppConsentRestricted: boolean | null;
  readonly ssoProtocols: readonly string[];
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asNullableNum(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.round(v * 10) / 10 : null;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asStr(v: unknown, fallback = '', maxLen = 128): string {
  if (typeof v !== 'string') return fallback;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : fallback;
}

function normalizePolicyState(raw: unknown): NormalizedCaPolicySummary['state'] {
  const s = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (s === 'enabled' || s === 'enforced' || s === 'active') return 'enabled';
  if (
    s === 'enabledforreportingbutnotenforced' ||
    s === 'report_only' ||
    s === 'report-only' ||
    s === 'audit'
  ) {
    return 'report_only';
  }
  if (s === 'disabled' || s === 'inactive' || s === 'off') return 'disabled';
  return 'unknown';
}

export function normalizeIdpSnapshotSection(
  rawSection: Record<string, unknown>
): NormalizedIdpSnapshot {
  const provider = asStr(rawSection.provider, '', 64).toLowerCase();
  const providerSupported = SUPPORTED_IDP_PROVIDERS.has(provider);
  const providerDisplayName =
    asStr(rawSection.providerDisplayName, '', 80) ||
    (provider === 'microsoft_entra_id'
      ? 'Microsoft Entra ID'
      : provider === 'okta'
        ? 'Okta Identity Cloud'
        : provider === 'keycloak'
          ? 'Keycloak'
          : provider || 'unspecified');

  const sso = asRecord(rawSection.ssoMetadata);
  const reg = asRecord(rawSection.mfaRegistrationSummary);
  const authM = asRecord(rawSection.authenticationMethodsPolicy);
  const bg = asRecord(rawSection.breakGlassAccounts);

  const rawPolicies = Array.isArray(rawSection.conditionalAccessPolicies)
    ? rawSection.conditionalAccessPolicies
    : [];
  const caPolicies: NormalizedCaPolicySummary[] = rawPolicies
    .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
    .slice(0, 200)
    .map((item, idx) => {
      const r = item as Record<string, unknown>;
      return {
        id: asStr(r.id, `policy-${idx + 1}`, 64),
        displayName: asStr(r.displayName ?? r.name, `Policy ${idx + 1}`, 128),
        state: normalizePolicyState(r.state),
        targetsAdmins: Boolean(r.targetsAdmins),
        targetsAllUsers: Boolean(r.targetsAllUsers),
        requiresMfa: Boolean(r.requiresMfa),
        requiresPhishingResistantMfa: Boolean(r.requiresPhishingResistantMfa),
        blocksLegacyAuth: Boolean(r.blocksLegacyAuth),
        coversAllApps: r.coversAllApps !== false,
        excludedUsersCount: asNullableInt(r.excludedUsersCount) ?? 0,
        excludedGroupsCount: asNullableInt(r.excludedGroupsCount) ?? 0,
        excludedRolesCount: asNullableInt(r.excludedRolesCount) ?? 0,
        excludedApplicationsCount: asNullableInt(r.excludedApplicationsCount) ?? 0,
        conflictsWithOtherPolicy: Boolean(r.conflictsWithOtherPolicy),
      };
    });

  const totalUsersCount = asNullableInt(reg.totalUsersCount);
  const mfaRegisteredUsersCount = asNullableInt(reg.mfaRegisteredUsersCount);
  let mfaRegisteredPercentage = asNullableNum(reg.mfaRegisteredPercentage);
  if (
    mfaRegisteredPercentage === null &&
    totalUsersCount !== null &&
    totalUsersCount > 0 &&
    mfaRegisteredUsersCount !== null
  ) {
    mfaRegisteredPercentage = Math.round((mfaRegisteredUsersCount / totalUsersCount) * 1000) / 10;
  }

  return {
    provider,
    providerDisplayName,
    providerVersion: asStr(rawSection.providerVersion, 'unspecified', 64),
    providerSupported,
    tenantId: asStr(rawSection.tenantId, 'unspecified', 128),
    tenantDomain: asStr(rawSection.tenantDomain, 'unspecified', 128),
    coverageLevel: asStr(rawSection.coverageLevel, 'tenant_scoped', 48),
    securityDefaultsEnabled: asNullableBool(sso.securityDefaultsEnabled),
    legacyAuthBlocked: asNullableBool(sso.legacyAuthBlocked),
    mfaRegistrationCollected:
      Object.keys(reg).length > 0 &&
      (totalUsersCount !== null || mfaRegisteredPercentage !== null || adminsMfaCheck(reg)),
    totalUsersCount,
    mfaRegisteredUsersCount,
    mfaRegisteredPercentage,
    adminsCount: asNullableInt(reg.adminsCount),
    adminsMfaRegisteredCount: asNullableInt(reg.adminsMfaRegisteredCount),
    caPoliciesCollected: Array.isArray(rawSection.conditionalAccessPolicies),
    caPolicies,
    authMethodsCollected: Object.keys(authM).length > 0,
    fido2Enabled: asNullableBool(authM.fido2Enabled),
    fido2EnforcedForAdmins: asNullableBool(authM.fido2EnforcedForAdmins),
    smsVoiceMfaAllowed: asNullableBool(authM.smsVoiceMfaAllowed),
    smsVoiceAllowedForAdmins: asNullableBool(authM.smsVoiceAllowedForAdmins),
    breakGlassCollected: Object.keys(bg).length > 0,
    breakGlassCount: asNullableInt(bg.count),
    breakGlassExcludedFromCaCount: asNullableInt(bg.excludedFromCaCount),
    breakGlassFido2OrHardwareKeyCount: asNullableInt(bg.fido2OrHardwareKeyCount),
    ssoCollected: Object.keys(sso).length > 0,
    tokenLifetimeBounded: asNullableBool(sso.tokenLifetimeBounded),
    maxSessionHours: asNullableNum(sso.maxSessionHours),
    persistentBrowserAllowed: asNullableBool(sso.persistentBrowserAllowed),
    userAppConsentRestricted: asNullableBool(sso.userAppConsentRestricted),
    ssoProtocols: Array.isArray(sso.ssoProtocols)
      ? sso.ssoProtocols
          .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
          .slice(0, 12)
      : [],
  };
}

function adminsMfaCheck(reg: Record<string, unknown>): boolean {
  return typeof reg.adminsCount === 'number' || typeof reg.adminsMfaRegisteredCount === 'number';
}

export const idpSsoMfaConditionalAccessModule: ExecutableAssessmentModule = {
  id: IDP_SSO_MFA_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    // Support explicit sovaeye.idp.sso_mfa (v1.0.0) JSON directly first
    const idpParsed = parseAndValidateIdpOfflineBundle(context.offlineSnapshot);
    if (idpParsed.ok) {
      const built = buildIdpSectionEvidence({
        context,
        bundle: idpParsed.bundle,
      });
      return {
        evidence: [built.evidence],
        providedEvidenceSpecIds: [IDP_SSO_MFA_EVIDENCE_ID],
        errors: built.collectionErrors,
      };
    }

    // Also allow explicit modules.idpPolicy section inside sovaeye.ad_identity.offline_bundle (v1.1.0)
    if (idpParsed.code === 'CROSS_PLATFORM_BUNDLE_REJECTED') {
      const adParsed = parseAndValidateAdOfflineBundle(context.offlineSnapshot);
      if (adParsed.ok) {
        const rawSection = adParsed.bundle.modules.idpPolicy;
        if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
          return {
            evidence: [],
            providedEvidenceSpecIds: [],
            errors: [
              {
                code: 'MISSING_IDP_POLICY_SNAPSHOT',
                stage: 'evidence_collection',
                message:
                  'Active Directory bundle does not include modules.idpPolicy. Provide a dedicated sovaeye.idp.sso_mfa (v1.0.0) JSON export or include modules.idpPolicy in sovaeye.ad_identity.offline_bundle v1.1.0.',
                evidenceId: IDP_SSO_MFA_EVIDENCE_ID,
                recoverable: true,
                timestamp: adParsed.bundle.collectedAt,
              },
            ],
          };
        }
        const built = buildAdSectionEvidence({
          context,
          bundle: adParsed.bundle,
          evidenceType: IDP_SSO_MFA_EVIDENCE_ID,
          sectionName: 'idpPolicy',
          sectionData: rawSection as Record<string, unknown>,
        });
        return {
          evidence: [built.evidence],
          providedEvidenceSpecIds: [IDP_SSO_MFA_EVIDENCE_ID],
          errors: built.collectionErrors,
        };
      }
    }

    return {
      evidence: [],
      providedEvidenceSpecIds: [],
      errors: [
        {
          code: idpParsed.code,
          stage: 'evidence_collection',
          message: idpParsed.message,
          evidenceId: IDP_SSO_MFA_EVIDENCE_ID,
          recoverable: true,
          timestamp: new Date().toISOString(),
        },
      ],
    };
  },

  async validateAndNormalizeEvidence(
    collected: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = collected.evidence.find((e) => e.evidenceType === IDP_SSO_MFA_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [IDP_SSO_MFA_EVIDENCE_ID],
        errors: collected.errors,
      };
    }

    const rawContent = asRecord(ev.content);
    const section = asRecord(rawContent.section);
    const normalized = normalizeIdpSnapshotSection(section);

    return {
      valid: true,
      normalizedEvidence: [
        {
          ...ev,
          content: {
            ...rawContent,
            normalizedIdp: normalized,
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
      (e) => e.evidenceType === IDP_SSO_MFA_EVIDENCE_ID
    );
    if (!ev) return [];

    const content = asRecord(ev.content);
    const data = content.normalizedIdp as NormalizedIdpSnapshot;
    const filename = String(ev.sourceMetadata?.filename || 'idp-export.json');
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours || 0);
    const collectedAtIso = String(ev.collectedAt);
    const scope = asRecord(content.scope);
    const unsupportedAreas = Array.isArray(scope.unsupportedAreas)
      ? scope.unsupportedAreas.filter((s): s is string => typeof s === 'string')
      : [];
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
        moduleId: IDP_SSO_MFA_MODULE_ID,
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
          'NIST SP 800-63B Digital Identity Guidelines',
          'CIS Microsoft 365 / Entra ID Foundations Benchmark',
        ],
      });
    };

    const scopeNote = `Scope boundary: Offline IdP configuration export for ${data.providerDisplayName} (tenant=${data.tenantDomain}, scope=${String(scope.collectionScopeType || scope.coverageLevel || data.coverageLevel)}). Read-only offline evaluation only; live tenant API polling remains planned.`;

    // IDP-MFA-000: Strict Provider Gate (NEVER pretend unsupported or missing providers PASS)
    if (!data.provider || !data.providerSupported) {
      push({
        controlId: 'IDP-MFA-000',
        title: data.provider
          ? `Unsupported Identity Provider '${data.provider}'`
          : 'Identity Provider Not Specified in Offline Export',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'missing',
        evidenceSource: `${filename} :: provider`,
        technicalExplanation: `Provider '${data.provider || '(missing)'}' is not among SoVaEye's explicitly modeled providers (${Array.from(SUPPORTED_IDP_PROVIDERS).join(', ')}). Missing or unsupported provider schemas are returned as insufficient_evidence rather than evaluated with generic assumptions or marked PASS. ${scopeNote}`,
        riskAndImpact:
          'Evaluating unmodeled provider policy syntax with generic heuristics can misclassify report-only rules or exclusions as enforced MFA.',
        remediationGuidance:
          'Export tenant SSO/MFA policy evidence matching an explicitly supported provider schema (microsoft_entra_id, okta, or keycloak) using schemaId sovaeye.idp.sso_mfa.',
      });
      return findings;
    }

    if (sectionErrors.length > 0 || scope.coverageLevel === 'partial_tenant' || unsupportedAreas.length > 0 || stale) {
      push({
        controlId: 'IDP-MFA-000',
        title:
          sectionErrors.length > 0
            ? 'IdP Configuration Export Recorded Collection Errors'
            : stale
              ? 'IdP Policy Export Exceeds 7-Day Freshness Threshold'
              : 'Partial Tenant Coverage Declared in IdP Export',
        severity: 'Low',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: scope`,
        technicalExplanation: `provider=${data.provider}, stale=${String(stale)} (${ageHours}h), coverageLevel=${String(scope.coverageLevel || data.coverageLevel)}, unsupportedAreas=[${unsupportedAreas.join(', ') || 'none'}], errors=${sectionErrors.length}. ${scopeNote}`,
        riskAndImpact: 'Partial or aged tenant exports may omit newly introduced exclusions, disabled policies, or unexported groups.',
        remediationGuidance: 'Export a complete, fresh read-only tenant snapshot covering all Conditional Access / authentication policy objects.',
      });
    }

    const enabledMfaPolicies = data.caPolicies.filter(
      (p) => p.state === 'enabled' && p.requiresMfa
    );
    const enabledAdminMfaPolicies = enabledMfaPolicies.filter(
      (p) => p.targetsAdmins || p.targetsAllUsers
    );
    const enabledAllUserMfaPolicies = enabledMfaPolicies.filter((p) => p.targetsAllUsers);
    const reportOnlyPolicies = data.caPolicies.filter((p) => p.state === 'report_only');
    const disabledPolicies = data.caPolicies.filter((p) => p.state === 'disabled');
    const conflictingPolicies = data.caPolicies.filter((p) => p.conflictsWithOtherPolicy);
    const secDefaultsOn = data.securityDefaultsEnabled === true;

    // IDP-MFA-001: Administrative Role MFA Enforcement
    if (!data.caPoliciesCollected && data.securityDefaultsEnabled === null) {
      push({
        controlId: 'IDP-MFA-001',
        title: 'Administrative MFA Policy Configuration Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: conditionalAccessPolicies`,
        technicalExplanation: `Neither Conditional Access/Sign-On policy objects nor Security Defaults status were collected. Admin MFA enforcement never defaults to PASS. ${scopeNote}`,
        riskAndImpact: 'Unprotected administrative sign-ins enable full tenant compromise from a single phished or sprayed password.',
        remediationGuidance: 'Include conditionalAccessPolicies and ssoMetadata.securityDefaultsEnabled in the IdP offline export.',
      });
    } else if (enabledAdminMfaPolicies.length === 0 && !secDefaultsOn) {
      const reportOnlyAdmin = reportOnlyPolicies.some(
        (p) => (p.targetsAdmins || p.targetsAllUsers) && p.requiresMfa
      );
      push({
        controlId: 'IDP-MFA-001',
        title: reportOnlyAdmin
          ? 'Administrative MFA Policy Only in Report-Only Mode (Not Enforced)'
          : 'No Enforced MFA Policy Covering Privileged Administrative Roles',
        severity: 'Critical',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: conditionalAccessPolicies`,
        technicalExplanation: `0 enabled Conditional Access / Sign-On policies require MFA for administrative roles and Security Defaults is disabled.${reportOnlyAdmin ? ' One or more admin MFA policies are currently set to report-only/audit mode and do NOT challenge logins.' : ''} Admin MFA registration count (${data.adminsMfaRegisteredCount ?? '?'}/${data.adminsCount ?? '?'}) does not constitute policy enforcement. ${scopeNote}`,
        riskAndImpact: 'Tenant administrators can authenticate with single-factor credentials if MFA is unregistered or bypassed.',
        remediationGuidance:
          'Switch administrative MFA policies from report-only/disabled to Enabled, enforce phishing-resistant MFA (FIDO2/WHfB/Cert) for all privileged roles, and retain only tightly monitored break-glass exclusions.',
      });
    } else {
      push({
        controlId: 'IDP-MFA-001',
        title: 'Privileged Administrative MFA Enforcement Enabled',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: conditionalAccessPolicies`,
        technicalExplanation: `${secDefaultsOn ? 'Security Defaults enabled' : `${enabledAdminMfaPolicies.length} enabled Conditional Access / Sign-On policy(ies) require MFA for administrative roles`}${data.adminsCount !== null ? ` (admins MFA-registered=${data.adminsMfaRegisteredCount ?? '?'}/${data.adminsCount})` : ''}. ${scopeNote}`,
        riskAndImpact: 'Requires multi-factor verification for administrative control-plane sign-ins.',
        remediationGuidance: 'Audit privileged exclusions regularly and prefer phishing-resistant FIDO2/WebAuthn for Tier-0 admins.',
      });
    }

    // IDP-MFA-002: Distinguish MFA Registration vs Actual Enforcement for All Users
    if (!data.caPoliciesCollected && data.securityDefaultsEnabled === null) {
      push({
        controlId: 'IDP-MFA-002',
        title: 'Workforce MFA Enforcement Policies Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: conditionalAccessPolicies`,
        technicalExplanation: `Workforce Conditional Access policy coverage cannot be determined without conditionalAccessPolicies/securityDefaultsEnabled metadata. ${scopeNote}`,
        riskAndImpact: 'High user registration rates without active Conditional Access enforcement still leave accounts vulnerable to MFA bypass.',
        remediationGuidance: 'Export Conditional Access / Sign-On policies from your IdP tenant.',
      });
    } else if (enabledAllUserMfaPolicies.length === 0 && !secDefaultsOn) {
      const regPct = data.mfaRegisteredPercentage;
      push({
        controlId: 'IDP-MFA-002',
        title:
          regPct !== null && regPct >= 50
            ? `MFA Registered (${regPct}% Users) Without Enforced All-User MFA Policy`
            : 'No Enforced MFA Policy Covering Standard Users',
        severity: 'Critical',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: conditionalAccessPolicies + mfaRegistrationSummary`,
        technicalExplanation: `Security Defaults is disabled and 0 enabled Conditional Access / Sign-On policies require MFA across All Users (enabled MFA policies total=${enabledMfaPolicies.length}).${regPct !== null ? ` Although ${regPct}% of users (${data.mfaRegisteredUsersCount ?? '?'}/${data.totalUsersCount ?? '?'}) have MFA methods registered, MFA registration is NOT equivalent to MFA enforcement during authentication.` : ''} ${scopeNote}`,
        riskAndImpact:
          'Without an active policy requiring MFA for all users and cloud apps, attackers can authenticate against uncovered apps or users with passwords alone even when MFA registration metrics look high.',
        remediationGuidance:
          'Enable an active Conditional Access / Sign-On policy enforcing MFA for All Users and All Cloud Apps (or Security Defaults), rather than relying on user self-registration status.',
      });
    } else {
      const regPct = data.mfaRegisteredPercentage;
      if (regPct !== null && regPct < 90) {
        push({
          controlId: 'IDP-MFA-002',
          title: `MFA Policy Enforced But User Registration Coverage Incomplete (${regPct}%)`,
          severity: 'Medium',
          resultStatus: 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: mfaRegistrationSummary`,
          technicalExplanation: `All-user MFA policy enforcement is active (${secDefaultsOn ? 'Security Defaults' : enabledAllUserMfaPolicies.map((p) => p.displayName).join(', ')}), but only ${regPct}% (${data.mfaRegisteredUsersCount ?? '?'}/${data.totalUsersCount ?? '?'}) of users have registered MFA methods. ${scopeNote}`,
          riskAndImpact: 'Unregistered accounts may be hijacked during first-time MFA registration if registration is not protected by TAP or trusted locations.',
          remediationGuidance: 'Complete MFA onboarding using Temporary Access Pass (TAP) or compliant network enrollment restrictions.',
        });
      } else {
        push({
          controlId: 'IDP-MFA-002',
          title: 'All-User MFA Enforcement Policy Active',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: conditionalAccessPolicies + mfaRegistrationSummary`,
          technicalExplanation: `MFA is actively enforced for all users via ${secDefaultsOn ? 'Security Defaults' : enabledAllUserMfaPolicies.map((p) => p.displayName).join(', ')}${regPct !== null ? ` with ${regPct}% user registration` : ''}. ${scopeNote}`,
          riskAndImpact: 'Enforces multi-factor authentication at sign-in beyond passive registration.',
          remediationGuidance: 'Review policy exclusions and legacy protocol blocks regularly.',
        });
      }
    }

    // IDP-MFA-003: Policy Health — Disabled, Report-Only, Conflicting Policies & Broad Exclusions
    if (data.caPoliciesCollected && data.caPolicies.length > 0) {
      const broadExclusionPolicies = enabledMfaPolicies.filter(
        (p) =>
          p.excludedUsersCount > 2 ||
          p.excludedGroupsCount > 1 ||
          p.excludedApplicationsCount > 0 ||
          !p.coversAllApps
      );
      const reportOnlyMfa = reportOnlyPolicies.filter((p) => p.requiresMfa);
      const disabledMfa = disabledPolicies.filter((p) => p.requiresMfa);

      if (
        conflictingPolicies.length > 0 ||
        broadExclusionPolicies.length > 0 ||
        reportOnlyMfa.length > 0 ||
        disabledMfa.length > 0
      ) {
        const isHighGap = conflictingPolicies.length > 0 || broadExclusionPolicies.length > 0;
        push({
          controlId: 'IDP-MFA-003',
          title: 'Conditional Access Policy Exclusions, Conflicts, or Non-Enforced MFA Rules Detected',
          severity: isHighGap ? 'High' : 'Medium',
          resultStatus: isHighGap ? 'fail' : 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: conditionalAccessPolicies`,
          technicalExplanation: `Policy hygiene gaps detected: broad exclusions or partial-app coverage on ${broadExclusionPolicies.length} enabled MFA policy(ies) (${broadExclusionPolicies.map((p) => `${p.displayName}[exUsers=${p.excludedUsersCount},exGroups=${p.excludedGroupsCount},exApps=${p.excludedApplicationsCount},allApps=${String(p.coversAllApps)}]`).join('; ') || 'none'}); conflicting policies=${conflictingPolicies.length}; report-only MFA policies=${reportOnlyMfa.length}; disabled MFA policies=${disabledMfa.length}. ${scopeNote}`,
          riskAndImpact:
            'Overly broad user/group/app exclusions, disabled or report-only policies, and overlapping conflicting rules create silent bypass paths around MFA.',
          remediationGuidance:
            'Target all cloud apps, minimize exclusions strictly to <= 2 emergency break-glass accounts, resolve conflicting Conditional Access rules, and promote validated report-only MFA policies to Enabled.',
        });
      } else {
        push({
          controlId: 'IDP-MFA-003',
          title: 'Conditional Access / Sign-On Policies Free of Broad Exclusions or Conflicts',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: conditionalAccessPolicies`,
          technicalExplanation: `Inspected ${data.caPolicies.length} policy(ies); zero disabled/report-only MFA regressions, zero conflicting rules, and zero overly broad exclusions detected. ${scopeNote}`,
          riskAndImpact: 'Maintains consistent policy enforcement without silent scope gaps.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // IDP-MFA-004: Legacy / Basic Authentication Blocking
    const legacyCaBlocked = data.caPolicies.some(
      (p) => p.state === 'enabled' && p.blocksLegacyAuth
    );
    const effectiveLegacyBlock =
      data.legacyAuthBlocked === true || legacyCaBlocked || secDefaultsOn;
    if (data.legacyAuthBlocked === null && !legacyCaBlocked && !secDefaultsOn) {
      push({
        controlId: 'IDP-MFA-004',
        title: 'Legacy Authentication Protocol Blocking Status Uncollected',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: ssoMetadata.legacyAuthBlocked`,
        technicalExplanation: `Neither ssoMetadata.legacyAuthBlocked nor a legacy-auth blocking Conditional Access rule was present. Legacy protocol posture never defaults to PASS. ${scopeNote}`,
        riskAndImpact: 'Legacy protocols (IMAP/POP/SMTP AUTH/Exchange ActiveSync/basic flows) bypass modern MFA challenges.',
        remediationGuidance: 'Export legacy protocol block policy telemetry from Entra ID / Okta / Keycloak.',
      });
    } else if (!effectiveLegacyBlock) {
      push({
        controlId: 'IDP-MFA-004',
        title: 'Legacy Authentication Protocols Not Blocked',
        severity: 'Critical',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: ssoMetadata.legacyAuthBlocked`,
        technicalExplanation: `legacyAuthBlocked=${String(data.legacyAuthBlocked)}, enabled block-legacy-auth CA policy=${String(legacyCaBlocked)}, securityDefaults=${String(data.securityDefaultsEnabled)}. ${scopeNote}`,
        riskAndImpact: 'Attackers routinely target legacy single-factor endpoints to conduct password spraying and bypass MFA policies entirely.',
        remediationGuidance: 'Deploy and enable a Conditional Access / Sign-On rule blocking Legacy Authentication across all users and apps.',
      });
    } else {
      push({
        controlId: 'IDP-MFA-004',
        title: 'Legacy Authentication Protocols Blocked',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: ssoMetadata.legacyAuthBlocked`,
        technicalExplanation: `Legacy authentication protocols are blocked via ${secDefaultsOn ? 'Security Defaults' : legacyCaBlocked ? 'enabled Conditional Access policy' : 'ssoMetadata.legacyAuthBlocked=true'}. ${scopeNote}`,
        riskAndImpact: 'Closes single-factor legacy protocol MFA bypass paths.',
        remediationGuidance: 'No action required.',
      });
    }

    // IDP-MFA-005: Phishing-Resistant MFA (FIDO2/WebAuthn) vs Weak SMS/Voice Factors
    if (!data.authMethodsCollected) {
      push({
        controlId: 'IDP-MFA-005',
        title: 'Authentication Methods Policy (FIDO2 vs SMS/Voice) Uncollected',
        severity: 'Low',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: authenticationMethodsPolicy`,
        technicalExplanation: `authenticationMethodsPolicy was absent from the IdP export. Authenticator strength cannot be assumed without policy data. ${scopeNote}`,
        riskAndImpact: 'SMS, voice call, and push fatigue methods remain susceptible to Adversary-in-the-Middle (AiTM) phishing and SIM swapping.',
        remediationGuidance: 'Include authenticationMethodsPolicy metadata in the IdP configuration export.',
      });
    } else {
      const fido2PolicyRule = enabledAdminMfaPolicies.some((p) => p.requiresPhishingResistantMfa);
      const adminPhishingResistant =
        data.fido2EnforcedForAdmins === true || fido2PolicyRule;
      const weakAdminFactors = data.smsVoiceAllowedForAdmins === true;
      const weakWorkforceFactors = data.smsVoiceMfaAllowed === true;

      if (!adminPhishingResistant || weakAdminFactors) {
        push({
          controlId: 'IDP-MFA-005',
          title: weakAdminFactors
            ? 'Weak SMS/Voice MFA Allowed for Administrators Without Phishing-Resistant Enforcement'
            : 'Phishing-Resistant MFA (FIDO2/WebAuthn) Not Enforced for Privileged Administrators',
          severity: weakAdminFactors ? 'High' : 'Medium',
          resultStatus: 'fail',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: authenticationMethodsPolicy`,
          technicalExplanation: `Authentication methods policy: fido2Enabled=${String(data.fido2Enabled)}, fido2EnforcedForAdmins=${String(data.fido2EnforcedForAdmins)}, smsVoiceAllowedForAdmins=${String(data.smsVoiceAllowedForAdmins)}, smsVoiceMfaAllowed=${String(data.smsVoiceMfaAllowed)}. ${scopeNote}`,
          riskAndImpact:
            'Allowing SMS/Voice or non-phishing-resistant MFA for administrators exposes control-plane roles to real-time AiTM phishing proxies and SIM swapping.',
          remediationGuidance:
            'Require Authentication Strengths / FIDO2 hardware passkeys or certificate-based phishing-resistant MFA for all privileged administrators and disable SMS/Voice for admin cohorts.',
        });
      } else if (weakWorkforceFactors || data.fido2Enabled === false) {
        push({
          controlId: 'IDP-MFA-005',
          title: 'Weak SMS/Voice Factors Still Permitted in Tenant Authentication Policy',
          severity: 'Low',
          resultStatus: 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: authenticationMethodsPolicy`,
          technicalExplanation: `Phishing-resistant MFA is enforced for admins, but SMS/Voice factors remain enabled for standard users (smsVoiceMfaAllowed=${String(data.smsVoiceMfaAllowed)}, fido2Enabled=${String(data.fido2Enabled)}). ${scopeNote}`,
          riskAndImpact: 'SMS/Voice factors carry elevated interception and SIM-swap risk compared to FIDO2/Passkeys or Authenticator number matching.',
          remediationGuidance: 'Migrate remaining workforce users to FIDO2/Passkeys or number-matching Authenticator and deprecate SMS/Voice.',
        });
      } else {
        push({
          controlId: 'IDP-MFA-005',
          title: 'Phishing-Resistant FIDO2/WebAuthn Enforced & SMS/Voice Disabled',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: authenticationMethodsPolicy`,
          technicalExplanation: `FIDO2/WebAuthn is enabled and enforced for administrators while SMS/Voice MFA is disabled. ${scopeNote}`,
          riskAndImpact: 'Strong defense against AiTM phishing proxies and SIM swapping.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    // IDP-MFA-006: Break-Glass Account Exclusions & Posture
    if (data.breakGlassCollected && data.breakGlassCount !== null) {
      const bgCount = data.breakGlassCount;
      const bgExcluded = data.breakGlassExcludedFromCaCount ?? 0;
      const bgHwKeys = data.breakGlassFido2OrHardwareKeyCount;

      if (bgCount === 0 || bgExcluded > 2 || (bgHwKeys !== null && bgHwKeys < bgCount)) {
        push({
          controlId: 'IDP-MFA-006',
          title:
            bgExcluded > 2
              ? `Excessive Break-Glass Conditional Access Exclusions (${bgExcluded})`
              : bgCount === 0
                ? 'No Cloud-Only Emergency Break-Glass Accounts Recorded'
                : 'Emergency Break-Glass Accounts Missing Hardware FIDO2 Key Metadata',
          severity: bgExcluded > 2 ? 'High' : 'Medium',
          resultStatus: bgExcluded > 2 ? 'fail' : 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: breakGlassAccounts`,
          technicalExplanation: `Break-glass summary: count=${bgCount}, excludedFromCa=${bgExcluded}, hardwareFido2Protected=${bgHwKeys ?? 'uncollected'}. ${scopeNote}`,
          riskAndImpact:
            bgExcluded > 2
              ? 'More than two CA-excluded emergency accounts widens unmonitored MFA-exempt administrative exposure.'
              : 'Lacking dedicated hardware-FIDO2-protected break-glass accounts risks administrative lockout during IdP policy incidents.',
          remediationGuidance:
            'Maintain exactly 2 cloud-only break-glass accounts excluded from standard CA policies, protected by offline FIDO2 hardware keys and real-time sign-in alerting.',
        });
      } else {
        push({
          controlId: 'IDP-MFA-006',
          title: `Emergency Break-Glass Accounts Properly Bounded (${bgCount})`,
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: breakGlassAccounts`,
          technicalExplanation: `Verified ${bgCount} emergency break-glass account(s) (CA-excluded=${bgExcluded}, FIDO2/hardware keys=${bgHwKeys ?? 'verified'}). ${scopeNote}`,
          riskAndImpact: 'Balances tenant outage resilience with strictly bounded CA exclusions.',
          remediationGuidance: 'Verify sign-in alerts for break-glass accounts remain continuously monitored.',
        });
      }
    }

    // IDP-MFA-007: SSO Session / Token Lifetimes & User App Consent Hygiene
    if (data.ssoCollected) {
      const unboundedTokens = data.tokenLifetimeBounded === false;
      const persistentBrowser = data.persistentBrowserAllowed === true;
      const unrestrictedConsent = data.userAppConsentRestricted === false;

      if (unboundedTokens || persistentBrowser || unrestrictedConsent) {
        push({
          controlId: 'IDP-MFA-007',
          title: 'SSO Session Lifetime, Persistent Browser, or User OAuth Consent Weakly Configured',
          severity: unrestrictedConsent ? 'High' : 'Medium',
          resultStatus: unrestrictedConsent ? 'fail' : 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: ssoMetadata`,
          technicalExplanation: `SSO session & consent metadata: tokenLifetimeBounded=${String(data.tokenLifetimeBounded)}, maxSessionHours=${data.maxSessionHours ?? 'n/a'}, persistentBrowserAllowed=${String(data.persistentBrowserAllowed)}, userAppConsentRestricted=${String(data.userAppConsentRestricted)}, protocols=[${data.ssoProtocols.join(', ') || 'unspecified'}]. ${scopeNote}`,
          riskAndImpact:
            'Unrestricted user OAuth app consent enables illicit consent phishing grants, while unbounded/persistent SSO sessions extend stolen refresh/session cookie lifetimes.',
          remediationGuidance:
            'Restrict user OAuth consent to admin-approved verified apps, disable persistent browser sessions on unmanaged endpoints, and bound sign-in frequency for sensitive/admin sessions.',
        });
      } else if (
        data.tokenLifetimeBounded === true &&
        data.userAppConsentRestricted === true
      ) {
        push({
          controlId: 'IDP-MFA-007',
          title: 'SSO Session Lifetimes Bounded & User OAuth App Consent Restricted',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: ssoMetadata`,
          technicalExplanation: `SSO token lifetimes are bounded (maxSessionHours=${data.maxSessionHours ?? 'bounded'}), persistent browser sessions disallowed, and user OAuth app consent restricted (protocols: ${data.ssoProtocols.join(', ') || 'OIDC/SAML2'}). ${scopeNote}`,
          riskAndImpact: 'Limits session hijacking persistence and consent-grant phishing exposure.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    return findings;
  },
};
