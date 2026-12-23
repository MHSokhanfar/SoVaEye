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

export const AD_KERBEROS_EXPOSURE_MODULE_ID = 'ad_kerberoasting_asrep_exposure';
export const AD_KERBEROS_EXPOSURE_EVIDENCE_ID = 'ad_spn_kerberos_accounts';

export interface NormalizedAsRepUser {
  readonly samAccountName: string;
  readonly enabled: boolean | null;
  readonly isPrivileged: boolean;
  readonly supportedEncryptionTypes: number | null;
}

export interface NormalizedSpnUserAccount {
  readonly samAccountName: string;
  readonly enabled: boolean | null;
  readonly isPrivileged: boolean;
  readonly isKrbtgt: boolean;
  readonly isGmsa: boolean;
  readonly spnCount: number;
  readonly spnServiceClasses: readonly string[];
  readonly supportedEncryptionTypes: number | null;
  readonly pwdAgeDays: number | null;
  readonly passwordNeverExpires: boolean | null;
}

export interface NormalizedKerberosPolicy {
  readonly collected: boolean;
  readonly maxTicketAgeHours: number | null;
  readonly maxRenewAgeDays: number | null;
  readonly maxServiceAgeMinutes: number | null;
  readonly maxClockSkewMinutes: number | null;
  readonly ticketValidateClient: boolean | null;
}

export interface NormalizedAdKerberosExposureEvidence {
  readonly status: string;
  readonly asRepRoastableUsers: readonly NormalizedAsRepUser[];
  readonly spnUserAccounts: readonly NormalizedSpnUserAccount[];
  readonly gmsaAccountCount: number | null;
  readonly kerberosPolicy: NormalizedKerberosPolicy;
  readonly truncated: boolean;
  readonly hasQueryArrays: boolean;
}

// msDS-SupportedEncryptionTypes bitmask flags
const ENC_DES_CBC_CRC = 0x1;
const ENC_DES_CBC_MD5 = 0x2;
const ENC_RC4_HMAC = 0x4;
const ENC_AES128 = 0x8;
const ENC_AES256 = 0x10;

export function classifyKerberosEncryptionMask(mask: number | null): {
  readonly allowsDes: boolean;
  readonly allowsRc4: boolean;
  readonly aesOnly: boolean;
  readonly label: string;
} {
  if (mask === null || mask === 0) {
    // In AD DS, msDS-SupportedEncryptionTypes = 0/unset permits RC4 by default for legacy compatibility
    return {
      allowsDes: false,
      allowsRc4: true,
      aesOnly: false,
      label: 'Default/Unset (RC4 permitted)',
    };
  }
  const allowsDes = Boolean(mask & (ENC_DES_CBC_CRC | ENC_DES_CBC_MD5));
  const allowsRc4 = Boolean(mask & ENC_RC4_HMAC);
  const hasAes = Boolean(mask & (ENC_AES128 | ENC_AES256));
  const aesOnly = hasAes && !allowsDes && !allowsRc4;
  const parts: string[] = [];
  if (allowsDes) parts.push('DES');
  if (allowsRc4) parts.push('RC4');
  if (mask & ENC_AES128) parts.push('AES128');
  if (mask & ENC_AES256) parts.push('AES256');
  return {
    allowsDes,
    allowsRc4,
    aesOnly,
    label: parts.length > 0 ? parts.join('+') : `Mask(0x${mask.toString(16)})`,
  };
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asStr(v: unknown, fallback = 'Unknown', maxLen = 128): string {
  if (typeof v !== 'string') return fallback;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : fallback;
}

export function normalizeAdKerberosExposureEvidence(
  rawSection: Record<string, unknown>
): NormalizedAdKerberosExposureEvidence {
  const hasQueryArrays =
    Array.isArray(rawSection.asRepRoastableUsers) || Array.isArray(rawSection.spnUserAccounts);

  const asRepRoastableUsers: NormalizedAsRepUser[] = (
    Array.isArray(rawSection.asRepRoastableUsers) ? rawSection.asRepRoastableUsers : []
  )
    .filter((i) => i && typeof i === 'object' && !Array.isArray(i))
    .slice(0, 500)
    .map((i) => {
      const r = i as Record<string, unknown>;
      return {
        samAccountName: asStr(r.samAccountName, 'unknown', 128),
        enabled: asNullableBool(r.enabled),
        isPrivileged: Boolean(r.isPrivileged),
        supportedEncryptionTypes: asNullableInt(r.supportedEncryptionTypes),
      };
    });

  const spnUserAccounts: NormalizedSpnUserAccount[] = (
    Array.isArray(rawSection.spnUserAccounts) ? rawSection.spnUserAccounts : []
  )
    .filter((i) => i && typeof i === 'object' && !Array.isArray(i))
    .slice(0, 500)
    .map((i) => {
      const r = i as Record<string, unknown>;
      const sam = asStr(r.samAccountName, 'unknown', 128);
      const spnClasses = Array.isArray(r.spnServiceClasses)
        ? r.spnServiceClasses
            .filter((c): c is string => typeof c === 'string' && c.trim().length > 0)
            .slice(0, 16)
            .map((c) => c.trim().slice(0, 48))
        : [];
      return {
        samAccountName: sam,
        enabled: asNullableBool(r.enabled),
        isPrivileged: Boolean(r.isPrivileged),
        isKrbtgt: Boolean(r.isKrbtgt) || /^krbtgt(?:_\d+)?$/i.test(sam),
        isGmsa: Boolean(r.isGmsa),
        spnCount: asNullableInt(r.spnCount) ?? spnClasses.length,
        spnServiceClasses: spnClasses,
        supportedEncryptionTypes: asNullableInt(r.supportedEncryptionTypes),
        pwdAgeDays: asNullableInt(r.pwdAgeDays),
        passwordNeverExpires: asNullableBool(r.passwordNeverExpires),
      };
    });

  const rawPol = asRecord(rawSection.kerberosPolicy);

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    asRepRoastableUsers,
    spnUserAccounts,
    gmsaAccountCount: asNullableInt(rawSection.gmsaAccountCount),
    kerberosPolicy: {
      collected: Boolean(rawPol.collected),
      maxTicketAgeHours: asNullableInt(rawPol.maxTicketAgeHours),
      maxRenewAgeDays: asNullableInt(rawPol.maxRenewAgeDays),
      maxServiceAgeMinutes: asNullableInt(rawPol.maxServiceAgeMinutes),
      maxClockSkewMinutes: asNullableInt(rawPol.maxClockSkewMinutes),
      ticketValidateClient: asNullableBool(rawPol.ticketValidateClient),
    },
    truncated: Boolean(rawSection.truncated),
    hasQueryArrays,
  };
}

export const adKerberoastingAsrepExposureModule: ExecutableAssessmentModule = {
  id: AD_KERBEROS_EXPOSURE_MODULE_ID,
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
            evidenceId: AD_KERBEROS_EXPOSURE_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedAdBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.kerberosExposure;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_AD_KERBEROS_EXPOSURE_SECTION',
            stage: 'evidence_collection',
            message:
              'Active Directory offline evidence bundle does not contain a modules.kerberosExposure section.',
            evidenceId: AD_KERBEROS_EXPOSURE_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildAdSectionEvidence({
      context,
      bundle,
      evidenceType: AD_KERBEROS_EXPOSURE_EVIDENCE_ID,
      sectionName: 'kerberosExposure',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [AD_KERBEROS_EXPOSURE_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    collected: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = collected.evidence.find((e) => e.evidenceType === AD_KERBEROS_EXPOSURE_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [AD_KERBEROS_EXPOSURE_EVIDENCE_ID],
        errors: collected.errors,
      };
    }

    const rawContent = asRecord(ev.content);
    const section = asRecord(rawContent.section);
    const normalized = normalizeAdKerberosExposureEvidence(section);

    return {
      valid: true,
      normalizedEvidence: [
        {
          ...ev,
          content: {
            ...rawContent,
            normalizedKerberosExposure: normalized,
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
      (e) => e.evidenceType === AD_KERBEROS_EXPOSURE_EVIDENCE_ID
    );
    if (!ev) return [];

    const content = asRecord(ev.content);
    const data = content.normalizedKerberosExposure as NormalizedAdKerberosExposureEvidence;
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
        moduleId: AD_KERBEROS_EXPOSURE_MODULE_ID,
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
          'Microsoft Kerberos Encryption Types & gMSA Hardening Guidance',
          'MITRE ATT&CK T1558.003 / T1558.004 Defensive Assessment',
        ],
      });
    };

    const scopeNote = `Scope boundary: Strictly read-only directory attribute evaluation for domain ${domain?.dnsRoot || 'unknown'} via ${scope?.queriedDomainController || 'unknown DC'}; never requests TGS/AS-REP tickets, extracts hashes, or performs cracking.`;

    // AD-KRB-000: Evidence availability, permissions, truncation, staleness
    if (!data.hasQueryArrays || data.status === 'unavailable') {
      push({
        controlId: 'AD-KRB-000',
        title: 'AD SPN & Kerberos Exposure Evidence Unavailable',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'insufficient_evidence',
        confidence: 'High',
        evidenceQuality: 'missing',
        evidenceSource: `${filename} :: modules.kerberosExposure`,
        technicalExplanation:
          execCtx && !execCtx.adPowerShellModuleAvailable
            ? `ActiveDirectory PowerShell module was unavailable during collection. Missing Kerberos metadata never evaluates as PASS. ${scopeNote}`
            : `SPN and AS-REP exposure arrays were uncollected (status='${data.status}', errors=${sectionErrors.length}). Missing evidence never evaluates as PASS. ${scopeNote}`,
        riskAndImpact:
          'AS-REP roastable accounts, user-owned SPNs, and legacy DES/RC4 Kerberos encryption types cannot be evaluated.',
        remediationGuidance:
          'Run collectors/ad/sovaeye-ad-collector.ps1 with RSAT ActiveDirectory module installed and read access to user SPN/Kerberos metadata.',
      });
      return findings;
    }

    const truncated =
      data.truncated || Boolean(scope?.truncatedSections.includes('kerberosExposure'));
    if (data.status === 'error' || sectionErrors.length > 0 || truncated) {
      push({
        controlId: 'AD-KRB-000',
        title: truncated
          ? 'AD Kerberos Exposure Collection Reached Record Limit'
          : 'AD Kerberos Exposure Evidence Collection Had Partial Errors',
        severity: 'Medium',
        resultStatus: sectionErrors.length > 0 ? 'collection_error' : 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.kerberosExposure`,
        technicalExplanation: `Section status='${data.status}', errors=${sectionErrors.length}, truncated=${String(truncated)}. Truncated counts represent a lower bound on Kerberos exposure. ${scopeNote}`,
        riskAndImpact: 'Additional SPN or AS-REP roastable accounts may exist beyond the collector cap.',
        remediationGuidance:
          'Remediate listed accounts or re-run the collector with a larger -MaxRecordsPerCategory (up to 500).',
      });
    } else if (stale) {
      push({
        controlId: 'AD-KRB-000',
        title: 'AD Kerberos Exposure Evidence Exceeds 7-Day Freshness Window',
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: collectedAt`,
        technicalExplanation: `Offline AD bundle is ${ageHours} hours old (collectedAt=${collectedAtIso}). ${scopeNote}`,
        riskAndImpact: 'SPN assignments and encryption types may have changed since collection.',
        remediationGuidance: 'Collect a fresh read-only AD evidence bundle.',
      });
    }

    // AD-KRB-001: AS-REP Roastable Accounts (DONT_REQ_PREAUTH)
    const enabledAsRep = data.asRepRoastableUsers.filter((u) => u.enabled !== false);
    const enabledPrivAsRep = enabledAsRep.filter((u) => u.isPrivileged);
    const disabledAsRep = data.asRepRoastableUsers.filter((u) => u.enabled === false);

    if (enabledAsRep.length > 0) {
      push({
        controlId: 'AD-KRB-001',
        title: `Kerberos Pre-Authentication Disabled (AS-REP Roastable) on ${enabledAsRep.length} Enabled Account(s)`,
        severity: enabledPrivAsRep.length > 0 ? 'Critical' : 'High',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: truncated ? 'partial' : 'verified',
        evidenceSource: `${filename} :: modules.kerberosExposure.asRepRoastableUsers`,
        technicalExplanation: `Detected ${enabledAsRep.length} enabled user account(s) with DONT_REQ_PREAUTH (${enabledPrivAsRep.length} privileged): ${enabledAsRep
          .slice(0, 8)
          .map((u) => `${u.samAccountName}${u.isPrivileged ? ' [privileged]' : ''}`)
          .join(', ')}. Disabled accounts with DONT_REQ_PREAUTH: ${disabledAsRep.length}. ${scopeNote}`,
        riskAndImpact:
          'Disabling Kerberos pre-authentication allows any unauthenticated party on the network to request AS-REP encrypted material for the account and attempt offline brute-force recovery.',
        remediationGuidance:
          'Re-enable Kerberos pre-authentication (clear DoesNotRequirePreAuth) on all affected accounts and rotate their credentials immediately.',
      });
    } else if (disabledAsRep.length > 0) {
      push({
        controlId: 'AD-KRB-001',
        title: `Disabled Account(s) Retain DONT_REQ_PREAUTH Flag (${disabledAsRep.length})`,
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.kerberosExposure.asRepRoastableUsers`,
        technicalExplanation: `Zero enabled accounts have Kerberos pre-authentication disabled, but ${disabledAsRep.length} disabled account(s) still have DoesNotRequirePreAuth=true (${disabledAsRep
          .slice(0, 6)
          .map((u) => u.samAccountName)
          .join(', ')}). Disabled accounts cannot be AS-REP roasted while disabled, but re-enabling them restores exposure. ${scopeNote}`,
        riskAndImpact: 'Latent AS-REP roastable configuration if disabled accounts are reactivated.',
        remediationGuidance: 'Clear DoesNotRequirePreAuth on disabled accounts prior to archival.',
      });
    } else {
      push({
        controlId: 'AD-KRB-001',
        title: 'Kerberos Pre-Authentication Enforced Across Evaluated User Accounts',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: truncated ? 'partial' : 'verified',
        evidenceSource: `${filename} :: modules.kerberosExposure.asRepRoastableUsers`,
        technicalExplanation: `Zero user accounts were found with DONT_REQ_PREAUTH enabled. ${scopeNote}`,
        riskAndImpact: 'Requiring Kerberos pre-authentication prevents unauthenticated AS-REP roasting.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-KRB-002: User Accounts with SPNs (explicitly exclude krbtgt & gMSA to avoid false positives!)
    const nonExemptSpnUsers = data.spnUserAccounts.filter((u) => !u.isKrbtgt && !u.isGmsa);
    const exemptCount = data.spnUserAccounts.length - nonExemptSpnUsers.length;
    const enabledSpnUsers = nonExemptSpnUsers.filter((u) => u.enabled !== false);
    const disabledSpnUsers = nonExemptSpnUsers.filter((u) => u.enabled === false);
    const enabledPrivSpnUsers = enabledSpnUsers.filter((u) => u.isPrivileged);
    const enabledHighRiskSpnUsers = enabledSpnUsers.filter((u) => {
      const enc = classifyKerberosEncryptionMask(u.supportedEncryptionTypes);
      const staleCred = u.pwdAgeDays !== null && u.pwdAgeDays > 365;
      return enc.allowsDes || enc.allowsRc4 || staleCred || u.passwordNeverExpires === true;
    });

    if (enabledPrivSpnUsers.length > 0) {
      push({
        controlId: 'AD-KRB-002',
        title: `Privileged User Account(s) Configured with SPNs — Elevated Kerberoasting Exposure (${enabledPrivSpnUsers.length})`,
        severity: 'Critical',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: truncated ? 'partial' : 'verified',
        evidenceSource: `${filename} :: modules.kerberosExposure.spnUserAccounts`,
        technicalExplanation: `Detected ${enabledPrivSpnUsers.length} enabled privileged user account(s) with registered SPNs (${enabledSpnUsers.length} total enabled non-gMSA/non-krbtgt SPN users; ${exemptCount} krbtgt/gMSA excluded to prevent false positives): ${enabledPrivSpnUsers
          .slice(0, 6)
          .map(
            (u) =>
              `${u.samAccountName} (classes=${u.spnServiceClasses.slice(0, 3).join('/') || 'SPN'}, enc=${classifyKerberosEncryptionMask(u.supportedEncryptionTypes).label}, ageDays=${u.pwdAgeDays ?? '?'})`
          )
          .join('; ')}. ${scopeNote}`,
        riskAndImpact:
          'Any authenticated domain user can request a TGS service ticket encrypted with the credential key of a user account bearing an SPN. Privileged user SPN accounts expose Tier-0/admin rights to offline cracking if credentials are weak or RC4 is permitted.',
        remediationGuidance:
          'Remove SPNs from privileged user accounts, decouple services from administrative groups, migrate service accounts to Group Managed Service Accounts (gMSAs), and enforce AES-only Kerberos encryption.',
      });
    } else if (enabledHighRiskSpnUsers.length > 0) {
      push({
        controlId: 'AD-KRB-002',
        title: `Standard User SPN Accounts With Weak Encryption or Aged Credentials (${enabledHighRiskSpnUsers.length})`,
        severity: 'High',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: truncated ? 'partial' : 'verified',
        evidenceSource: `${filename} :: modules.kerberosExposure.spnUserAccounts`,
        technicalExplanation: `Found ${enabledHighRiskSpnUsers.length} enabled non-privileged user SPN account(s) permitting DES/RC4, exceeding 365 days since rotation, or marked PasswordNeverExpires (${exemptCount} krbtgt/gMSA excluded): ${enabledHighRiskSpnUsers
          .slice(0, 6)
          .map(
            (u) =>
              `${u.samAccountName} (enc=${classifyKerberosEncryptionMask(u.supportedEncryptionTypes).label}, ageDays=${u.pwdAgeDays ?? '?'})`
          )
          .join('; ')}. ${scopeNote}`,
        riskAndImpact:
          'Traditional user accounts with SPNs and RC4/DES or long-lived static credentials are prime targets for Kerberoasting.',
        remediationGuidance:
          'Migrate service accounts to gMSAs (240-byte auto-rotated keys). Where gMSA is unsupported, enforce >= 25-character random credentials, AES128/AES256-only encryption, and scheduled rotation.',
      });
    } else if (enabledSpnUsers.length > 0 || disabledSpnUsers.length > 0) {
      push({
        controlId: 'AD-KRB-002',
        title: `User SPN Accounts Present (${enabledSpnUsers.length} Enabled AES-Hardened, ${disabledSpnUsers.length} Disabled)`,
        severity: 'Low',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.kerberosExposure.spnUserAccounts`,
        technicalExplanation: `Found ${enabledSpnUsers.length} enabled non-privileged AES-only user SPN account(s) with recent rotation and ${disabledSpnUsers.length} disabled user SPN account(s) (${exemptCount} krbtgt/gMSA excluded). Disabled SPN accounts cannot obtain live TGS tickets while disabled, and AES-only rotated user SPNs reduce risk, though gMSAs remain preferred. ${scopeNote}`,
        riskAndImpact:
          'Non-gMSA user SPN accounts still rely on manual credential hygiene and should be migrated to gMSAs over time.',
        remediationGuidance:
          'Clear SPNs from disabled accounts and migrate remaining user SPN accounts to gMSAs where supported.',
      });
    } else {
      push({
        controlId: 'AD-KRB-002',
        title: 'No Traditional Non-gMSA User Accounts with SPNs Detected',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: truncated ? 'partial' : 'verified',
        evidenceSource: `${filename} :: modules.kerberosExposure.spnUserAccounts`,
        technicalExplanation: `Zero non-gMSA/non-krbtgt user accounts carry Service Principal Names (${exemptCount} exempt krbtgt/gMSA object(s) excluded). ${scopeNote}`,
        riskAndImpact: 'Eliminating traditional user SPNs removes standard Kerberoasting targets.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-KRB-003: Weak Kerberos Encryption Types (DES / RC4) across enabled SPN & AS-REP accounts
    const enabledDesAccounts: string[] = [];
    const enabledRc4Accounts: string[] = [];
    for (const u of enabledSpnUsers) {
      const enc = classifyKerberosEncryptionMask(u.supportedEncryptionTypes);
      if (enc.allowsDes) enabledDesAccounts.push(`${u.samAccountName} (${enc.label})`);
      else if (enc.allowsRc4) enabledRc4Accounts.push(`${u.samAccountName} (${enc.label})`);
    }
    for (const u of enabledAsRep) {
      const enc = classifyKerberosEncryptionMask(u.supportedEncryptionTypes);
      if (enc.allowsDes) enabledDesAccounts.push(`${u.samAccountName} [AS-REP] (${enc.label})`);
      else if (enc.allowsRc4) enabledRc4Accounts.push(`${u.samAccountName} [AS-REP] (${enc.label})`);
    }

    if (enabledDesAccounts.length > 0) {
      push({
        controlId: 'AD-KRB-003',
        title: `Legacy DES Kerberos Encryption Enabled on ${enabledDesAccounts.length} Account(s)`,
        severity: 'Critical',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.kerberosExposure`,
        technicalExplanation: `Detected enabled SPN/AS-REP account(s) permitting deprecated DES encryption: ${enabledDesAccounts
          .slice(0, 6)
          .join(', ')}. Additional accounts permitting RC4: ${enabledRc4Accounts.length}. ${scopeNote}`,
        riskAndImpact:
          '56-bit DES Kerberos encryption is cryptographically broken and enables rapid offline key recovery.',
        remediationGuidance:
          'Disable DES immediately, set msDS-SupportedEncryptionTypes to 24 (AES128+AES256) or 16 (AES256), and rotate account credentials.',
      });
    } else if (enabledRc4Accounts.length > 0) {
      push({
        controlId: 'AD-KRB-003',
        title: `RC4 Kerberos Encryption Still Permitted on ${enabledRc4Accounts.length} Enabled Service/Exposed Account(s)`,
        severity: 'High',
        resultStatus: 'fail',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.kerberosExposure`,
        technicalExplanation: `Detected ${enabledRc4Accounts.length} enabled SPN/AS-REP account(s) allowing RC4-HMAC (explicit bit 0x4 or unset default 0): ${enabledRc4Accounts
          .slice(0, 6)
          .join(', ')}. ${scopeNote}`,
        riskAndImpact:
          'RC4-HMAC (etype 23) tickets are substantially faster to crack offline than AES-256 (etype 18) and do not benefit from PBKDF2 key stretching.',
        remediationGuidance:
          'Configure msDS-SupportedEncryptionTypes to AES-only (0x18 = AES128+AES256 or 0x10 = AES256), validate application compatibility, and rotate credentials so AES keys are generated.',
      });
    } else {
      push({
        controlId: 'AD-KRB-003',
        title: 'Evaluated Kerberos Service/Exposed Accounts Enforce AES-Only Encryption',
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.kerberosExposure`,
        technicalExplanation: `Zero enabled SPN or AS-REP accounts permit legacy DES or RC4 Kerberos encryption types. ${scopeNote}`,
        riskAndImpact: 'AES-only Kerberos encryption significantly raises computational cost of offline ticket attacks.',
        remediationGuidance: 'No action required.',
      });
    }

    // AD-KRB-004: gMSA adoption visibility
    if (data.gmsaAccountCount === null) {
      push({
        controlId: 'AD-KRB-004',
        title: 'Group Managed Service Account (gMSA) Inventory Uncollected',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.kerberosExposure.gmsaAccountCount`,
        technicalExplanation: `gMSA inventory count was not collected (may require DFL >= 2012 and KDS Root Key). ${scopeNote}`,
        riskAndImpact: 'Cannot measure migration progress from traditional user SPN accounts to gMSAs.',
        remediationGuidance: 'Ensure collector has read access to CN=Managed Service Accounts.',
      });
    } else if (enabledSpnUsers.length > 0 && data.gmsaAccountCount === 0) {
      push({
        controlId: 'AD-KRB-004',
        title: 'Zero gMSAs Deployed Alongside Traditional User SPN Service Accounts',
        severity: 'Medium',
        resultStatus: 'warning',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.kerberosExposure.gmsaAccountCount`,
        technicalExplanation: `Domain reports 0 Group Managed Service Accounts while ${enabledSpnUsers.length} traditional enabled user SPN account(s) are active. ${scopeNote}`,
        riskAndImpact:
          'Without gMSAs, service credentials rely on static manually rotated passwords vulnerable to Kerberoasting.',
        remediationGuidance:
          'Initialize a KDS Root Key (if not already present) and migrate eligible Windows services and IIS pools to gMSAs.',
      });
    } else {
      push({
        controlId: 'AD-KRB-004',
        title: `Group Managed Service Accounts (gMSA) Adoption Observed (${data.gmsaAccountCount} gMSA(s))`,
        severity: 'Informational',
        resultStatus: 'pass',
        confidence: 'High',
        evidenceQuality: 'verified',
        evidenceSource: `${filename} :: modules.kerberosExposure.gmsaAccountCount`,
        technicalExplanation: `Domain reports ${data.gmsaAccountCount} gMSA object(s) alongside ${enabledSpnUsers.length} traditional enabled user SPN account(s). ${scopeNote}`,
        riskAndImpact: 'gMSAs automatically rotate high-entropy 240-byte keys, neutralizing Kerberoasting against migrated workloads.',
        remediationGuidance: 'Continue migrating any remaining eligible service accounts to gMSAs.',
      });
    }

    // AD-KRB-005: Kerberos Ticket Lifetime Policy
    const kp = data.kerberosPolicy;
    if (!kp.collected) {
      push({
        controlId: 'AD-KRB-005',
        title: 'Domain Kerberos Ticket Policy Settings Uncollected',
        severity: 'Low',
        resultStatus: 'insufficient_evidence',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        evidenceSource: `${filename} :: modules.kerberosExposure.kerberosPolicy`,
        technicalExplanation: `Kerberos ticket policy (MaxTicketAge, MaxRenewAge, MaxServiceAge, MaxClockSkew, TicketValidateClient) was not collected from Default Domain Policy GPO. Missing evidence never evaluates as PASS. ${scopeNote}`,
        riskAndImpact: 'Excessive TGT/TGS lifetimes or disabled client validation cannot be ruled out.',
        remediationGuidance:
          'Run the collector with the RSAT GroupPolicy PowerShell module available to export Kerberos Policy from Default Domain Policy.',
      });
    } else {
      const issues: string[] = [];
      if (kp.maxTicketAgeHours !== null && kp.maxTicketAgeHours > 10) {
        issues.push(`MaxTicketAge=${kp.maxTicketAgeHours}h (>10h)`);
      }
      if (kp.maxRenewAgeDays !== null && kp.maxRenewAgeDays > 7) {
        issues.push(`MaxRenewAge=${kp.maxRenewAgeDays}d (>7d)`);
      }
      if (kp.maxServiceAgeMinutes !== null && kp.maxServiceAgeMinutes > 600) {
        issues.push(`MaxServiceAge=${kp.maxServiceAgeMinutes}m (>600m)`);
      }
      if (kp.maxClockSkewMinutes !== null && kp.maxClockSkewMinutes > 5) {
        issues.push(`MaxClockSkew=${kp.maxClockSkewMinutes}m (>5m)`);
      }
      if (kp.ticketValidateClient === false) {
        issues.push('TicketValidateClient=false');
      }

      if (issues.length > 0) {
        push({
          controlId: 'AD-KRB-005',
          title: 'Domain Kerberos Ticket Lifetime or Validation Policy Exceeds CIS Baseline',
          severity: kp.ticketValidateClient === false ? 'High' : 'Medium',
          resultStatus: kp.ticketValidateClient === false ? 'fail' : 'warning',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.kerberosExposure.kerberosPolicy`,
          technicalExplanation: `Kerberos Policy deviations detected: ${issues.join(', ')}. ${scopeNote}`,
          riskAndImpact:
            'Overly long Kerberos ticket lifetimes extend the usability window of stolen TGTs/TGSs, and disabling TicketValidateClient weakens replay/validation checks.',
          remediationGuidance:
            'Configure Default Domain Policy Kerberos Policy to MaxTicketAge <= 10 hours, MaxRenewAge <= 7 days, MaxServiceAge <= 600 minutes, MaxClockSkew <= 5 minutes, and Enforce User Logon Restrictions = Enabled.',
        });
      } else {
        push({
          controlId: 'AD-KRB-005',
          title: 'Domain Kerberos Ticket Lifetime Policy Meets CIS Baseline',
          severity: 'Informational',
          resultStatus: 'pass',
          confidence: 'High',
          evidenceQuality: 'verified',
          evidenceSource: `${filename} :: modules.kerberosExposure.kerberosPolicy`,
          technicalExplanation: `Kerberos Policy aligns with CIS baseline (MaxTicketAge=${kp.maxTicketAgeHours ?? '?'}h, MaxRenewAge=${kp.maxRenewAgeDays ?? '?'}d, MaxServiceAge=${kp.maxServiceAgeMinutes ?? '?'}m, MaxClockSkew=${kp.maxClockSkewMinutes ?? '?'}m, TicketValidateClient=${String(kp.ticketValidateClient)}). ${scopeNote}`,
          riskAndImpact: 'Bounded ticket lifetimes limit replay and credential theft windows.',
          remediationGuidance: 'No action required.',
        });
      }
    }

    return findings;
  },
};
