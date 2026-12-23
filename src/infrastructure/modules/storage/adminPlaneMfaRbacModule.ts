import type {
  AssessmentControlFindingDraft,
  AssessmentEvidenceQuality,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_STORAGE_ADMIN_ACCOUNTS,
  MAX_STORAGE_ADMIN_ROLES,
  MAX_STORAGE_INTERFACES,
  MAX_STORAGE_SERVICE_ACCOUNTS,
  buildStorageBackupSectionEvidence,
  checkStorageTargetScopeMatch,
  parseAndValidateStorageBackupOfflineBundle,
  type StorageBundleScopeMetadata,
  type StorageTargetMetadata,
} from './bundleSchema.ts';

export const STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID = 'storage_admin_plane_mfa_rbac';
export const STORAGE_ADMIN_ACCESS_CONFIG_EVIDENCE_ID = 'storage_admin_access_config';

export interface NormalizedStorageAdminAccount {
  readonly accountLabel: string;
  readonly roleName: string;
  readonly isBreakGlass: boolean;
  readonly isSharedAccount: boolean;
  readonly mfaEnabled: boolean | null;
  readonly enabled: boolean;
  readonly dormantDays: number | null;
}

export interface NormalizedStorageAdminRole {
  readonly roleName: string;
  readonly fullSystemPrivileges: boolean;
  readonly separatedSecurityAdmin: boolean | null;
  readonly assignedCount: number;
}

export interface NormalizedStorageServiceAccount {
  readonly accountLabel: string;
  readonly scope: string;
  readonly overPrivileged: boolean;
  readonly interactiveLoginBlocked: boolean | null;
}

export interface NormalizedManagementInterface {
  readonly name: string;
  readonly networkZone: 'dedicated_oob' | 'internal_mgmt' | 'public_internet' | 'unknown';
  readonly publiclyExposed: boolean | null;
  readonly tlsOnlyEnforced: boolean | null;
  readonly insecureProtocolsEnabled: readonly string[];
}

export interface NormalizedStorageAdminPlaneEvidence {
  readonly status: string;
  readonly inventoryComplete: boolean | null;
  readonly mfaRequiredForAdmins: boolean | null;
  readonly phishingResistantMfaForAdmins: boolean | null;
  readonly breakGlassMfaExemptCount: number | null;
  readonly dualApprovalForDestructiveActions: boolean | null;
  readonly multiAdminApprovalForRetentionOrWormChanges: boolean | null;
  readonly roleSeparationConfigured: boolean | null;
  readonly dedicatedBackupCredentialsIsolatedFromProdAd: boolean | null;
  readonly sharedAdminAccountsCount: number | null;
  readonly dormantAdminAccountsCount: number | null;
  readonly overPrivilegedServiceAccountCount: number | null;
  readonly lastAccessReviewAgeDays: number | null;
  readonly publicManagementInterfaceExposed: boolean | null;
  readonly privilegedSessionAuditEnabled: boolean | null;
  readonly adminAccounts: readonly NormalizedStorageAdminAccount[] | null;
  readonly adminRoles: readonly NormalizedStorageAdminRole[] | null;
  readonly serviceAccounts: readonly NormalizedStorageServiceAccount[] | null;
  readonly managementInterfaces: readonly NormalizedManagementInterface[] | null;
  readonly runtimeMfaAndRbacVerified: boolean | null;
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

function normalizeNetworkZone(
  raw: unknown
): 'dedicated_oob' | 'internal_mgmt' | 'public_internet' | 'unknown' {
  const s = typeof raw === 'string' ? raw.trim().toLowerCase().replace(/[\s-]+/g, '_') : '';
  if (s === 'dedicated_oob' || s === 'oob' || s === 'management_vlan') return 'dedicated_oob';
  if (s === 'internal_mgmt' || s === 'internal' || s === 'private_vpc') return 'internal_mgmt';
  if (s === 'public_internet' || s === 'public' || s === 'internet') return 'public_internet';
  return 'unknown';
}

function normalizeAdminPlaneSection(
  raw: Record<string, unknown>
): NormalizedStorageAdminPlaneEvidence {
  const status = asNullableStr(raw.status, 32)?.toLowerCase() ?? 'ok';
  const inventoryComplete = asNullableBool(raw.inventoryComplete);
  let truncated = raw.entriesTruncated === true;

  let adminAccounts: NormalizedStorageAdminAccount[] | null = null;
  if (Array.isArray(raw.adminAccounts)) {
    if (raw.adminAccounts.length > MAX_STORAGE_ADMIN_ACCOUNTS) truncated = true;
    adminAccounts = raw.adminAccounts
      .slice(0, MAX_STORAGE_ADMIN_ACCOUNTS)
      .filter((a): a is Record<string, unknown> => Boolean(a && typeof a === 'object'))
      .map((a, idx) => ({
        accountLabel: asNullableStr(a.accountLabel, 96) ?? `admin-${idx + 1}`,
        roleName: asNullableStr(a.roleName, 64) ?? 'storage_admin',
        isBreakGlass: a.isBreakGlass === true,
        isSharedAccount: a.isSharedAccount === true,
        mfaEnabled: asNullableBool(a.mfaEnabled),
        enabled: a.enabled !== false,
        dormantDays: asNullableNonNegInt(a.dormantDays),
      }));
  }

  let adminRoles: NormalizedStorageAdminRole[] | null = null;
  if (Array.isArray(raw.adminRoles)) {
    if (raw.adminRoles.length > MAX_STORAGE_ADMIN_ROLES) truncated = true;
    adminRoles = raw.adminRoles
      .slice(0, MAX_STORAGE_ADMIN_ROLES)
      .filter((r): r is Record<string, unknown> => Boolean(r && typeof r === 'object'))
      .map((r, idx) => ({
        roleName: asNullableStr(r.roleName, 96) ?? `role-${idx + 1}`,
        fullSystemPrivileges: r.fullSystemPrivileges === true,
        separatedSecurityAdmin: asNullableBool(r.separatedSecurityAdmin),
        assignedCount: asNullableNonNegInt(r.assignedCount) ?? 0,
      }));
  }

  let serviceAccounts: NormalizedStorageServiceAccount[] | null = null;
  if (Array.isArray(raw.serviceAccounts)) {
    if (raw.serviceAccounts.length > MAX_STORAGE_SERVICE_ACCOUNTS) truncated = true;
    serviceAccounts = raw.serviceAccounts
      .slice(0, MAX_STORAGE_SERVICE_ACCOUNTS)
      .filter((s): s is Record<string, unknown> => Boolean(s && typeof s === 'object'))
      .map((s, idx) => ({
        accountLabel: asNullableStr(s.accountLabel, 96) ?? `svc-${idx + 1}`,
        scope: asNullableStr(s.scope, 64) ?? 'unspecified',
        overPrivileged: s.overPrivileged === true,
        interactiveLoginBlocked: asNullableBool(s.interactiveLoginBlocked),
      }));
  }

  let managementInterfaces: NormalizedManagementInterface[] | null = null;
  if (Array.isArray(raw.managementInterfaces)) {
    if (raw.managementInterfaces.length > MAX_STORAGE_INTERFACES) truncated = true;
    managementInterfaces = raw.managementInterfaces
      .slice(0, MAX_STORAGE_INTERFACES)
      .filter((m): m is Record<string, unknown> => Boolean(m && typeof m === 'object'))
      .map((m, idx) => ({
        name: asNullableStr(m.name, 96) ?? `mgmt-if-${idx + 1}`,
        networkZone: normalizeNetworkZone(m.networkZone),
        publiclyExposed: asNullableBool(m.publiclyExposed),
        tlsOnlyEnforced: asNullableBool(m.tlsOnlyEnforced),
        insecureProtocolsEnabled: Array.isArray(m.insecureProtocolsEnabled)
          ? m.insecureProtocolsEnabled
              .slice(0, 16)
              .filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
              .map((p) => p.trim().toLowerCase().slice(0, 32))
          : [],
      }));
  }

  return {
    status,
    inventoryComplete,
    mfaRequiredForAdmins: asNullableBool(raw.mfaRequiredForAdmins),
    phishingResistantMfaForAdmins: asNullableBool(raw.phishingResistantMfaForAdmins),
    breakGlassMfaExemptCount: asNullableNonNegInt(raw.breakGlassMfaExemptCount),
    dualApprovalForDestructiveActions: asNullableBool(raw.dualApprovalForDestructiveActions),
    multiAdminApprovalForRetentionOrWormChanges: asNullableBool(
      raw.multiAdminApprovalForRetentionOrWormChanges
    ),
    roleSeparationConfigured: asNullableBool(raw.roleSeparationConfigured),
    dedicatedBackupCredentialsIsolatedFromProdAd: asNullableBool(
      raw.dedicatedBackupCredentialsIsolatedFromProdAd
    ),
    sharedAdminAccountsCount: asNullableNonNegInt(raw.sharedAdminAccountsCount),
    dormantAdminAccountsCount: asNullableNonNegInt(raw.dormantAdminAccountsCount),
    overPrivilegedServiceAccountCount: asNullableNonNegInt(raw.overPrivilegedServiceAccountCount),
    lastAccessReviewAgeDays: asNullableNonNegInt(
      raw.lastAccessReviewAgeDays ?? raw.accessReviewAgeDays
    ),
    publicManagementInterfaceExposed: asNullableBool(raw.publicManagementInterfaceExposed),
    privilegedSessionAuditEnabled: asNullableBool(raw.privilegedSessionAuditEnabled),
    adminAccounts,
    adminRoles,
    serviceAccounts,
    managementInterfaces,
    runtimeMfaAndRbacVerified: asNullableBool(raw.runtimeMfaAndRbacVerified),
    entriesTruncated: truncated,
  };
}

function resolveMaxAccessReviewAgeDays(settings: Readonly<Record<string, unknown>>): number {
  const raw = settings.maxAccessReviewAgeDays;
  if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 7 && raw <= 365) {
    return Math.floor(raw);
  }
  return 90;
}

export const storageAdminPlaneMfaRbacModule: ExecutableAssessmentModule = {
  id: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateStorageBackupOfflineBundle(context.offlineSnapshot);
    if (parsed.ok === false) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_validation',
            message: parsed.message,
            evidenceId: STORAGE_ADMIN_ACCESS_CONFIG_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const scopeMatch = checkStorageTargetScopeMatch(
      parsed.bundle.storageTarget,
      parsed.bundle.scope,
      context.profile.targetHost,
      context.authorization.targetScope
    );

    const rawSection = parsed.bundle.modules.adminPlane;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_STORAGE_ADMIN_PLANE_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Storage & Backup bundle does not contain a modules.adminPlane section required for storage_admin_plane_mfa_rbac.',
            evidenceId: STORAGE_ADMIN_ACCESS_CONFIG_EVIDENCE_ID,
            recoverable: false,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const normalized = normalizeAdminPlaneSection(rawSection as Record<string, unknown>);
    const built = buildStorageBackupSectionEvidence({
      context,
      bundle: parsed.bundle,
      moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
      evidenceType: STORAGE_ADMIN_ACCESS_CONFIG_EVIDENCE_ID,
      evidenceSource: 'offline_bundle',
      sectionKey: 'adminPlane',
      normalizedData: { section: normalized },
      scopeMismatch: scopeMatch,
    });

    return {
      evidence: [...built.evidence],
      providedEvidenceSpecIds:
        built.evidence.length > 0 ? [STORAGE_ADMIN_ACCESS_CONFIG_EVIDENCE_ID] : [],
      errors: [...built.collectionErrors],
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    if (batch.evidence.length === 0) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [STORAGE_ADMIN_ACCESS_CONFIG_EVIDENCE_ID],
        errors:
          batch.errors.length > 0
            ? batch.errors
            : [
                {
                  code: 'MISSING_REQUIRED_EVIDENCE',
                  stage: 'evidence_validation',
                  message:
                    'Required storage & backup admin-plane access metadata (modules.adminPlane) is missing or failed validation.',
                  evidenceId: STORAGE_ADMIN_ACCESS_CONFIG_EVIDENCE_ID,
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
      ageHours?: number;
      scope?: StorageBundleScopeMetadata;
      storageTarget?: StorageTargetMetadata;
      section?: NormalizedStorageAdminPlaneEvidence;
    };

    const section = content.section;
    const target = content.storageTarget;
    const scope = content.scope;
    const evidenceId = primary.evidenceId;
    if (!section || !target || !evidenceId) {
      return [];
    }

    const schemaRef = `offline_bundle:${String(content.schemaId ?? 'sovaeye.storage_backup.offline_bundle')}@${String(content.schemaVersion ?? '1.0.0')}`;
    const stale = content.stale === true;
    const targetLabel = `${target.displayName} (${target.platformDisplayName})`;
    const evidenceRefs = [evidenceId];
    const quality: AssessmentEvidenceQuality = stale ? 'partial' : 'verified';
    const maxReviewDays = resolveMaxAccessReviewAgeDays(context.moduleSettings);
    const findings: AssessmentControlFindingDraft[] = [];

    if (section.status === 'not_applicable') {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-000',
        title: 'Storage Admin Plane Access Metadata Marked Not Applicable',
        severity: 'Informational',
        confidence: 'Medium',
        resultStatus: 'not_applicable',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `modules.adminPlane was explicitly marked not_applicable for ${targetLabel}. No management-plane compliance was inferred.`,
        riskAndImpact: 'Verify this scope matches an external read-only or managed-only environment.',
        remediationGuidance:
          'Export read-only MFA, dual-approval, and RBAC metadata whenever managing enterprise storage or backup consoles.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
      return findings;
    }

    if (section.status === 'unavailable' || section.status === 'error') {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-000',
        title: 'Storage & Backup Admin Plane Metadata Unavailable in Offline Bundle',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'missing',
        technicalExplanation: `modules.adminPlane reported status '${section.status}' for ${targetLabel}. Missing management-plane access configuration cannot yield PASS.`,
        riskAndImpact:
          'Single-factor console logins, missing four-eyes authorization, or exposed management interfaces cannot be ruled out.',
        remediationGuidance:
          'Collect read-only admin-plane MFA, RBAC, and network interface metadata and re-import the bundle.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
      return findings;
    }

    // STORAGE-ADMIN-000: Export Completeness & Freshness
    findings.push({
      moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
      controlId: 'STORAGE-ADMIN-000',
      title: stale
        ? `Storage Admin Plane Bundle Evaluated (${content.ageHours ?? 'unknown'}h old — Stale Export)`
        : `Storage & Backup Admin Plane Metadata Evaluated for ${targetLabel}`,
      severity: stale ? 'Low' : 'Informational',
      confidence: stale || section.inventoryComplete !== true ? 'Medium' : 'High',
      resultStatus:
        stale || section.inventoryComplete !== true || section.entriesTruncated ? 'warning' : 'pass',
      evidenceReferences: evidenceRefs,
      evidenceSource: schemaRef,
      evidenceQuality: stale || section.inventoryComplete !== true ? 'partial' : 'verified',
      technicalExplanation: `Evaluated sanitized modules.adminPlane metadata for ${targetLabel}: stale=${String(stale)}, inventoryComplete=${String(section.inventoryComplete)}, entriesTruncated=${String(section.entriesTruncated)}, maxAccessReviewAgeDays=${maxReviewDays}.`,
      riskAndImpact:
        'Stale or partial admin inventories may miss newly created local break-glass or service accounts.',
      remediationGuidance:
        'Refresh offline admin-plane exports regularly and keep account/interface inventories complete.',
      benchmarkMapping: ['NIST SP 800-209'],
    });

    // STORAGE-ADMIN-001: Console MFA Enforcement & Break-Glass Hygiene
    const accounts = section.adminAccounts ?? [];
    const activeNonBreakGlassNoMfa = accounts.filter(
      (a) => a.enabled && !a.isBreakGlass && a.mfaEnabled === false
    );
    const derivedBreakGlassCount =
      section.breakGlassMfaExemptCount ??
      accounts.filter((a) => a.enabled && a.isBreakGlass && a.mfaEnabled === false).length;

    if (section.mfaRequiredForAdmins === null && activeNonBreakGlassNoMfa.length === 0) {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-001',
        title: 'Insufficient Evidence for Storage Console Admin MFA Enforcement',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `mfaRequiredForAdmins was omitted and adminAccounts lacked MFA flags on ${targetLabel}. MFA enforcement cannot be inferred.`,
        riskAndImpact:
          'Password-only backup or storage console logins are prime targets for credential stuffing and ransomware operators.',
        remediationGuidance:
          'Export mfaRequiredForAdmins, phishingResistantMfaForAdmins, and per-account mfaEnabled metadata.',
        benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
      });
    } else if (section.mfaRequiredForAdmins === false || activeNonBreakGlassNoMfa.length > 0) {
      const reasons: string[] = [];
      if (section.mfaRequiredForAdmins === false) {
        reasons.push('console-wide mfaRequiredForAdmins=false');
      }
      if (activeNonBreakGlassNoMfa.length > 0) {
        reasons.push(
          `${activeNonBreakGlassNoMfa.length} active admin account(s) lack MFA (${activeNonBreakGlassNoMfa.map((a) => a.accountLabel).slice(0, 5).join(', ')})`
        );
      }
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-001',
        title: 'Storage & Backup Management Console Lacks Mandatory Admin MFA',
        severity: 'Critical',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Admin authentication metadata for ${targetLabel} reports: ${reasons.join('; ')}.`,
        riskAndImpact:
          'Any attacker with leaked or phished admin credentials can directly access the backup or storage console to destroy snapshots, alter policies, or expose volumes.',
        remediationGuidance:
          'Enforce mandatory MFA (preferably FIDO2/WebAuthn phishing-resistant MFA) across all storage/backup console accounts and SSO integrations.',
        benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
      });
    } else if (
      section.phishingResistantMfaForAdmins === false ||
      derivedBreakGlassCount > 2
    ) {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-001',
        title: 'Admin MFA Enabled with Phishing-Resistant Gap or Excess Break-Glass Exemptions',
        severity: 'Medium',
        confidence: 'High',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `mfaRequiredForAdmins=true on ${targetLabel}, but phishingResistantMfaForAdmins=${String(section.phishingResistantMfaForAdmins)} and breakGlassMfaExemptCount=${derivedBreakGlassCount}.`,
        riskAndImpact:
          'Excess MFA-exempt break-glass accounts or SMS/push-only MFA increases susceptibility to adversary-in-the-middle phishing and MFA fatigue.',
        remediationGuidance:
          'Restrict emergency MFA-exempt accounts to <= 2 hardware-keyed/vaulted break-glass accounts and adopt FIDO2/certificate-based MFA for storage admins.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-001',
        title: 'Mandatory MFA Configured for Storage & Backup Administrators (Metadata)',
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Offline configuration metadata for ${targetLabel} confirms mfaRequiredForAdmins=true with ${derivedBreakGlassCount} MFA-exempt break-glass account(s).`,
        riskAndImpact:
          'Enforced MFA significantly raises the difficulty of unauthorized console takeover.',
        remediationGuidance:
          'Continue reviewing MFA challenge logs and break-glass vault checkout alerts.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    }

    // STORAGE-ADMIN-002: Dual Approval / Four-Eyes Authorization on Destructive Changes
    if (
      section.dualApprovalForDestructiveActions === null &&
      section.multiAdminApprovalForRetentionOrWormChanges === null
    ) {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-002',
        title: 'Insufficient Evidence for Four-Eyes / Multi-Admin Approval Controls',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `dualApprovalForDestructiveActions and multiAdminApprovalForRetentionOrWormChanges were omitted for ${targetLabel}.`,
        riskAndImpact:
          'Without dual-approval verification, compromise of a single backup administrator account enables silent backup deletion or retention reduction.',
        remediationGuidance:
          'Export four-eyes / multi-admin approval settings (e.g., Veeam Four-Eyes Authorization, ONTAP Multi-Admin Verification, Pure SafeMode PIN).',
        benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
      });
    } else if (
      section.dualApprovalForDestructiveActions === false ||
      section.multiAdminApprovalForRetentionOrWormChanges === false
    ) {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-002',
        title: 'Dual-Approval / Four-Eyes Authorization Disabled for Destructive Storage Operations',
        severity: 'High',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Metadata on ${targetLabel} reports dualApprovalForDestructiveActions=${String(section.dualApprovalForDestructiveActions)} and multiAdminApprovalForRetentionOrWormChanges=${String(section.multiAdminApprovalForRetentionOrWormChanges)}.`,
        riskAndImpact:
          'A single compromised administrator or malicious insider can unilaterally delete snapshots, disable repositories, or shorten immutable retention windows.',
        remediationGuidance:
          'Enable multi-person / four-eyes authorization requiring an independent Security Officer approval before deleting backups, modifying MFA/RBAC, or changing retention policies.',
        benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
      });
    } else if (
      section.dualApprovalForDestructiveActions === null ||
      section.multiAdminApprovalForRetentionOrWormChanges === null
    ) {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-002',
        title: 'Four-Eyes Authorization Partially Documented Across Destructive Operations',
        severity: 'Medium',
        confidence: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `One four-eyes flag is enabled on ${targetLabel}, while another destructive-operation approval flag was omitted.`,
        riskAndImpact:
          'Partial dual-approval coverage can leave retention-shortening or security-admin changes protected by only a single approver.',
        remediationGuidance:
          'Confirm multi-admin approval covers both backup deletion and retention/WORM/RBAC modifications.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-002',
        title: 'Dual-Approval / Four-Eyes Authorization Configured for Destructive Actions (Metadata)',
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Configuration metadata for ${targetLabel} confirms dualApprovalForDestructiveActions=true and multiAdminApprovalForRetentionOrWormChanges=true.`,
        riskAndImpact:
          'Multi-admin verification prevents unilateral destructive mutations by a single compromised console account.',
        remediationGuidance:
          'Ensure approver identities belong to distinct individuals and review pending approval logs regularly.',
        benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
      });
    }

    // STORAGE-ADMIN-003: RBAC Separation, Shared/Dormant Accounts, AD Isolation & Access Reviews
    const derivedShared =
      section.sharedAdminAccountsCount ??
      accounts.filter((a) => a.enabled && a.isSharedAccount).length;
    const derivedDormant =
      section.dormantAdminAccountsCount ??
      accounts.filter((a) => a.enabled && a.dormantDays !== null && a.dormantDays >= 90).length;

    if (
      section.roleSeparationConfigured === null &&
      section.dedicatedBackupCredentialsIsolatedFromProdAd === null &&
      section.sharedAdminAccountsCount === null &&
      accounts.length === 0
    ) {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-003',
        title: 'Insufficient Evidence for Storage RBAC Separation & Admin Account Hygiene',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `RBAC separation, AD isolation, and admin account hygiene metadata were omitted for ${targetLabel}.`,
        riskAndImpact:
          'Unverified RBAC and account hygiene may leave shared root credentials, dormant admin accounts, or AD domain coupling undetected.',
        remediationGuidance:
          'Export roleSeparationConfigured, dedicatedBackupCredentialsIsolatedFromProdAd, sharedAdminAccountsCount, dormantAdminAccountsCount, and lastAccessReviewAgeDays.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else if (
      section.roleSeparationConfigured === false ||
      section.dedicatedBackupCredentialsIsolatedFromProdAd === false ||
      derivedShared > 0 ||
      derivedDormant > 0
    ) {
      const issues: string[] = [];
      if (section.roleSeparationConfigured === false) {
        issues.push('RBAC role separation disabled (monolithic super-admin model)');
      }
      if (section.dedicatedBackupCredentialsIsolatedFromProdAd === false) {
        issues.push('management plane coupled to production Active Directory');
      }
      if (derivedShared > 0) {
        issues.push(`${derivedShared} shared administrative account(s) active`);
      }
      if (derivedDormant > 0) {
        issues.push(`${derivedDormant} dormant administrative account(s) (>= 90d inactive)`);
      }
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-003',
        title: 'Storage Admin RBAC Separation or Account Hygiene Deficiencies Detected',
        severity:
          section.dedicatedBackupCredentialsIsolatedFromProdAd === false || derivedShared > 0
            ? 'High'
            : 'Medium',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `RBAC & account hygiene metadata on ${targetLabel} reports: ${issues.join('; ')}.`,
        riskAndImpact:
          'Shared or dormant accounts destroy attribution, while missing RBAC or production-AD coupling exposes every storage/backup subsystem to privilege escalation.',
        remediationGuidance:
          'Enforce least-privilege RBAC roles (Operator vs Security Officer vs Auditor), eliminate shared generic logins, disable dormant accounts, and isolate management plane auth from production AD.',
        benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
      });
    } else if (
      section.lastAccessReviewAgeDays === null ||
      section.lastAccessReviewAgeDays > maxReviewDays
    ) {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-003',
        title:
          section.lastAccessReviewAgeDays === null
            ? 'RBAC Isolation Configured, but Privileged Access Review Age Missing'
            : `Privileged Storage Admin Access Review Overdue (${section.lastAccessReviewAgeDays}d > ${maxReviewDays}d)`,
        severity: 'Medium',
        confidence: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: section.lastAccessReviewAgeDays === null ? 'partial' : quality,
        technicalExplanation: `RBAC separation and account hygiene flags passed on ${targetLabel}, but lastAccessReviewAgeDays=${String(section.lastAccessReviewAgeDays)} against threshold maxAccessReviewAgeDays=${maxReviewDays}.`,
        riskAndImpact:
          'Without periodic access recertification, former administrators or temporary elevated roles retain standing storage privileges.',
        remediationGuidance: `Complete and record privileged storage/backup access recertification within every ${maxReviewDays} days.`,
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-003',
        title: `Least-Privilege RBAC, Account Hygiene & Recent Access Review (${section.lastAccessReviewAgeDays}d) Configured`,
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Metadata for ${targetLabel} confirms roleSeparationConfigured=true, isolated management authentication, 0 shared/dormant admin accounts, and recent access review (${section.lastAccessReviewAgeDays}d <= ${maxReviewDays}d).`,
        riskAndImpact:
          'Least-privilege separation and regular access reviews constrain privilege misuse across storage arrays and backup consoles.',
        remediationGuidance:
          'Maintain strict RBAC separation and schedule recurring privileged role recertifications.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    }

    // STORAGE-ADMIN-004: Management Plane Exposure, Insecure Protocols & Service Accounts
    const interfaces = section.managementInterfaces ?? [];
    const exposedInterfaces = interfaces.filter(
      (i) => i.networkZone === 'public_internet' || i.publiclyExposed === true
    );
    const insecureInterfaces = interfaces.filter(
      (i) => i.tlsOnlyEnforced === false || i.insecureProtocolsEnabled.length > 0
    );
    const derivedOverPrivSvc =
      section.overPrivilegedServiceAccountCount ??
      (section.serviceAccounts?.filter((s) => s.overPrivileged).length ?? null);

    if (
      section.publicManagementInterfaceExposed === null &&
      interfaces.length === 0 &&
      derivedOverPrivSvc === null &&
      section.privilegedSessionAuditEnabled === null
    ) {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-004',
        title: 'Insufficient Evidence for Storage Management Interface Exposure & Service Accounts',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `Management network exposure, service account privilege, and privileged session audit fields were omitted for ${targetLabel}.`,
        riskAndImpact:
          'Internet-exposed storage management APIs, cleartext management protocols, or over-privileged automation tokens may exist undetected.',
        remediationGuidance:
          'Export managementInterfaces, publicManagementInterfaceExposed, overPrivilegedServiceAccountCount, and privilegedSessionAuditEnabled metadata.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else if (
      section.publicManagementInterfaceExposed === true ||
      exposedInterfaces.length > 0 ||
      insecureInterfaces.length > 0 ||
      (derivedOverPrivSvc !== null && derivedOverPrivSvc > 0)
    ) {
      const issues: string[] = [];
      if (section.publicManagementInterfaceExposed === true || exposedInterfaces.length > 0) {
        issues.push(
          `publicly exposed management plane (${exposedInterfaces.map((i) => i.name).slice(0, 4).join(', ') || 'reported at section level'})`
        );
      }
      if (insecureInterfaces.length > 0) {
        issues.push(
          `insecure/non-TLS management protocols enabled (${insecureInterfaces.map((i) => `${i.name}:[${i.insecureProtocolsEnabled.join(',') || 'tlsOff'}]`).slice(0, 4).join('; ')})`
        );
      }
      if (derivedOverPrivSvc !== null && derivedOverPrivSvc > 0) {
        issues.push(`${derivedOverPrivSvc} over-privileged automation/service account(s)`);
      }
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-004',
        title: 'Storage Management Interface Exposure or Over-Privileged Service Account Risks',
        severity:
          section.publicManagementInterfaceExposed === true || exposedInterfaces.length > 0
            ? 'Critical'
            : 'High',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Management-plane exposure analysis on ${targetLabel}: ${issues.join('; ')}.`,
        riskAndImpact:
          'Publicly reachable or cleartext management interfaces and broad service accounts bypass OOB segmentation and allow silent credential interception or API abuse.',
        remediationGuidance:
          'Isolate storage/backup management interfaces to dedicated out-of-band / bastion networks, disable HTTP/Telnet/legacy APIs in favor of TLS 1.2+, and scope service accounts to minimal permissions.',
        benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
      });
    } else if (section.privilegedSessionAuditEnabled !== true) {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-004',
        title: 'Management Plane Isolated, but Privileged Action Audit Logging Unconfirmed',
        severity: 'Medium',
        confidence: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: section.privilegedSessionAuditEnabled === null ? 'partial' : quality,
        technicalExplanation: `No public/insecure management interfaces or over-privileged service accounts were reported on ${targetLabel}, but privilegedSessionAuditEnabled=${String(section.privilegedSessionAuditEnabled)}.`,
        riskAndImpact:
          'Without centralized privileged management audit trails, administrative modifications to backup retention or exports cannot be reconstructed.',
        remediationGuidance:
          'Forward storage/backup console audit logs (syslog/SIEM) for every login, role change, and policy mutation.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-004',
        title: 'Storage Management Interfaces Isolated, Scoped & Audit-Logged (Metadata)',
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Metadata for ${targetLabel} confirms private/OOB management interface isolation, TLS-only administration, 0 over-privileged service accounts, and privilegedSessionAuditEnabled=true.`,
        riskAndImpact:
          'Out-of-band network isolation paired with scoped service accounts minimizes management-plane attack surface.',
        remediationGuidance:
          'Verify bastion/firewall ACLs enforce source allowlists around management LIFs and consoles.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    }

    // STORAGE-ADMIN-005: Configured Admin Controls vs Independently Verified Runtime Enforcement
    const runtimeVerified =
      section.runtimeMfaAndRbacVerified === true && scope?.runtimeEnforcementVerified === true;

    if (!runtimeVerified) {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-005',
        title: 'Offline Admin Metadata Does Not Verify Live MFA Challenge or Runtime RBAC Enforcement',
        severity: 'Low',
        confidence: 'High',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Offline configuration flags for ${targetLabel} do not verify live IdP MFA prompt execution, physical serial/IPMI/iDRAC/iLO bypass paths, or live RBAC authorization behavior (runtimeMfaAndRbacVerified=${String(section.runtimeMfaAndRbacVerified)}, scope.runtimeEnforcementVerified=${String(scope?.runtimeEnforcementVerified ?? false)}).`,
        riskAndImpact:
          'Legacy BMC/IPMI consoles, bypassed SSH keys, or misconfigured IdP conditional rules can undermine static RBAC/MFA metadata.',
        remediationGuidance:
          'Validate live console authentication flows, OOB IPMI/iLO/iDRAC hardening, and destructive-action four-eyes prompts interactively.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else {
      findings.push({
        moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        controlId: 'STORAGE-ADMIN-005',
        title: 'Admin Plane MFA & RBAC Metadata Paired with Verified Runtime Enforcement',
        severity: 'Informational',
        confidence: 'Medium',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Bundle provenance for ${targetLabel} confirms independently verified live MFA and RBAC enforcement alongside sanitized configuration metadata.`,
        riskAndImpact:
          'Combined configuration and runtime testing confirms administrative control planes resist credential and privilege bypass.',
        remediationGuidance:
          'Re-verify interactive MFA and multi-admin approval workflows after appliance firmware upgrades.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    }

    return findings;
  },
};
