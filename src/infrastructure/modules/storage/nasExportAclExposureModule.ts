import type {
  AssessmentControlFindingDraft,
  AssessmentEvidenceQuality,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_NFS_EXPORTS,
  MAX_SMB_SHARES,
  buildStorageBackupSectionEvidence,
  checkStorageTargetScopeMatch,
  parseAndValidateStorageBackupOfflineBundle,
  type StorageBundleScopeMetadata,
  type StorageTargetMetadata,
} from './bundleSchema.ts';

export const STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID = 'storage_nas_export_acl_exposure';
export const STORAGE_NAS_EXPORTS_EVIDENCE_ID = 'storage_nas_exports';

export interface NormalizedNfsExportRecord {
  readonly exportPath: string;
  readonly policyName: string | null;
  readonly enabled: boolean;
  readonly wildcardHostsAllowed: boolean;
  readonly clientCidrs: readonly string[];
  readonly accessMode: 'ro' | 'rw' | 'unknown';
  readonly rootSquashEnabled: boolean | null;
  readonly nfsVersions: readonly string[];
  readonly authFlavors: readonly string[];
}

export interface NormalizedSmbShareRecord {
  readonly shareName: string;
  readonly enabled: boolean;
  readonly anonymousAccessAllowed: boolean | null;
  readonly guestAccessEnabled: boolean | null;
  readonly everyoneReadAllowed: boolean | null;
  readonly everyoneWriteAllowed: boolean | null;
  readonly authenticatedUsersWriteAllowed: boolean | null;
  readonly smbEncryptionEnabled: boolean | null;
  readonly smbSigningRequired: boolean | null;
  readonly accessBasedEnumerationEnabled: boolean | null;
}

export interface NormalizedStorageNasExportsEvidence {
  readonly status: string;
  readonly inventoryComplete: boolean | null;
  readonly shareContentsRead: boolean;
  readonly nfsExports: readonly NormalizedNfsExportRecord[] | null;
  readonly smbShares: readonly NormalizedSmbShareRecord[] | null;
  readonly smbV1Enabled: boolean | null;
  readonly globalSmbEncryptionEnabled: boolean | null;
  readonly globalSmbSigningRequired: boolean | null;
  readonly nfsv3EnabledGlobally: boolean | null;
  readonly kerberosNfsEnabled: boolean | null;
  readonly runtimeNasAccessVerified: boolean | null;
  readonly entriesTruncated: boolean;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableStr(v: unknown, maxLen = 160): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function normalizeStringArray(raw: unknown, maxItems = 32): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const item of raw) {
    if (out.length >= maxItems) break;
    if (typeof item === 'string' && item.trim()) {
      out.push(item.trim().toLowerCase().slice(0, 64));
    }
  }
  return out;
}

function normalizeAccessMode(raw: unknown): 'ro' | 'rw' | 'unknown' {
  const s = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (s === 'ro' || s === 'read_only' || s === 'readonly') return 'ro';
  if (s === 'rw' || s === 'read_write' || s === 'readwrite') return 'rw';
  return 'unknown';
}

function isWildcardClientEntry(raw: string): boolean {
  const v = raw.trim().toLowerCase();
  return v === '*' || v === '0.0.0.0/0' || v === '::/0' || v === 'all' || v === 'any';
}

function normalizeNasExportsSection(
  raw: Record<string, unknown>
): NormalizedStorageNasExportsEvidence {
  const status = asNullableStr(raw.status, 32)?.toLowerCase() ?? 'ok';
  const inventoryComplete = asNullableBool(raw.inventoryComplete);
  let truncated = raw.entriesTruncated === true;

  let nfsExports: NormalizedNfsExportRecord[] | null = null;
  if (Array.isArray(raw.nfsExports)) {
    if (raw.nfsExports.length > MAX_NFS_EXPORTS) truncated = true;
    nfsExports = raw.nfsExports
      .slice(0, MAX_NFS_EXPORTS)
      .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object'))
      .map((e, idx) => {
        const clientCidrs = normalizeStringArray(e.clientCidrs, 40);
        const explicitWildcard = e.wildcardHostsAllowed === true;
        const cidrWildcard = clientCidrs.some((c) => isWildcardClientEntry(c));
        return {
          exportPath: asNullableStr(e.exportPath, 160) ?? `/export-${idx + 1}`,
          policyName: asNullableStr(e.policyName, 96),
          enabled: e.enabled !== false,
          wildcardHostsAllowed: explicitWildcard || cidrWildcard,
          clientCidrs,
          accessMode: normalizeAccessMode(e.accessMode),
          rootSquashEnabled: asNullableBool(e.rootSquashEnabled),
          nfsVersions: normalizeStringArray(e.nfsVersions, 12),
          authFlavors: normalizeStringArray(e.authFlavors, 12),
        };
      });
  }

  let smbShares: NormalizedSmbShareRecord[] | null = null;
  if (Array.isArray(raw.smbShares)) {
    if (raw.smbShares.length > MAX_SMB_SHARES) truncated = true;
    smbShares = raw.smbShares
      .slice(0, MAX_SMB_SHARES)
      .filter((s): s is Record<string, unknown> => Boolean(s && typeof s === 'object'))
      .map((s, idx) => ({
        shareName: asNullableStr(s.shareName, 128) ?? `share-${idx + 1}`,
        enabled: s.enabled !== false,
        anonymousAccessAllowed: asNullableBool(s.anonymousAccessAllowed),
        guestAccessEnabled: asNullableBool(s.guestAccessEnabled),
        everyoneReadAllowed: asNullableBool(s.everyoneReadAllowed),
        everyoneWriteAllowed: asNullableBool(s.everyoneWriteAllowed),
        authenticatedUsersWriteAllowed: asNullableBool(s.authenticatedUsersWriteAllowed),
        smbEncryptionEnabled: asNullableBool(s.smbEncryptionEnabled),
        smbSigningRequired: asNullableBool(s.smbSigningRequired),
        accessBasedEnumerationEnabled: asNullableBool(s.accessBasedEnumerationEnabled),
      }));
  }

  return {
    status,
    inventoryComplete,
    shareContentsRead: false, // Metadata-only guarantee
    nfsExports,
    smbShares,
    smbV1Enabled: asNullableBool(raw.smbV1Enabled),
    globalSmbEncryptionEnabled: asNullableBool(raw.globalSmbEncryptionEnabled),
    globalSmbSigningRequired: asNullableBool(raw.globalSmbSigningRequired),
    nfsv3EnabledGlobally: asNullableBool(raw.nfsv3EnabledGlobally),
    kerberosNfsEnabled: asNullableBool(raw.kerberosNfsEnabled),
    runtimeNasAccessVerified: asNullableBool(raw.runtimeNasAccessVerified),
    entriesTruncated: truncated,
  };
}

function resolveRequireSmbEncryption(settings: Readonly<Record<string, unknown>>): boolean {
  if (typeof settings.requireSmbEncryption === 'boolean') {
    return settings.requireSmbEncryption;
  }
  return true;
}

export const storageNasExportAclExposureModule: ExecutableAssessmentModule = {
  id: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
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
            evidenceId: STORAGE_NAS_EXPORTS_EVIDENCE_ID,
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

    const rawSection = parsed.bundle.modules.nasExports;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_STORAGE_NAS_EXPORTS_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Storage & Backup bundle does not contain a modules.nasExports section required for storage_nas_export_acl_exposure.',
            evidenceId: STORAGE_NAS_EXPORTS_EVIDENCE_ID,
            recoverable: false,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const normalized = normalizeNasExportsSection(rawSection as Record<string, unknown>);
    const built = buildStorageBackupSectionEvidence({
      context,
      bundle: parsed.bundle,
      moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
      evidenceType: STORAGE_NAS_EXPORTS_EVIDENCE_ID,
      evidenceSource: 'offline_bundle',
      sectionKey: 'nasExports',
      normalizedData: { section: normalized },
      scopeMismatch: scopeMatch,
    });

    return {
      evidence: [...built.evidence],
      providedEvidenceSpecIds: built.evidence.length > 0 ? [STORAGE_NAS_EXPORTS_EVIDENCE_ID] : [],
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
        missingRequiredEvidenceIds: [STORAGE_NAS_EXPORTS_EVIDENCE_ID],
        errors:
          batch.errors.length > 0
            ? batch.errors
            : [
                {
                  code: 'MISSING_REQUIRED_EVIDENCE',
                  stage: 'evidence_validation',
                  message:
                    'Required NAS NFS export & SMB share ACL metadata (modules.nasExports) is missing or failed validation.',
                  evidenceId: STORAGE_NAS_EXPORTS_EVIDENCE_ID,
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
      section?: NormalizedStorageNasExportsEvidence;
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
    const requireSmbEncryption = resolveRequireSmbEncryption(context.moduleSettings);
    const findings: AssessmentControlFindingDraft[] = [];

    if (section.status === 'not_applicable') {
      findings.push({
        moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
        controlId: 'STORAGE-NAS-000',
        title: 'NAS Export & Share ACL Metadata Marked Not Applicable',
        severity: 'Informational',
        confidence: 'Medium',
        resultStatus: 'not_applicable',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `modules.nasExports was explicitly marked not_applicable for ${targetLabel} (for example, dedicated block/backup appliance with no NFS or SMB shares).`,
        riskAndImpact:
          'Verify NFS/SMB file services are disabled or unused on this target scope.',
        remediationGuidance:
          'Export modules.nasExports metadata whenever NFS exports or SMB shares are hosted.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
      return findings;
    }

    if (section.status === 'unavailable' || section.status === 'error') {
      findings.push({
        moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
        controlId: 'STORAGE-NAS-000',
        title: 'NAS Export & SMB Share ACL Metadata Unavailable in Offline Bundle',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'missing',
        technicalExplanation: `modules.nasExports reported status '${section.status}' for ${targetLabel}. Missing export and share ACL configuration never produces PASS.`,
        riskAndImpact:
          'Wildcard NFS exports, no_root_squash, SMBv1, or Everyone/Anonymous shares cannot be ruled out.',
        remediationGuidance:
          'Export read-only NFS export policy and SMB share ACL metadata (without mounting shares or reading files) and re-import.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
      return findings;
    }

    // STORAGE-NAS-000: Export Policy Metadata Completeness (Strictly Zero File Reads)
    findings.push({
      moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
      controlId: 'STORAGE-NAS-000',
      title: stale
        ? `NAS Export/Share Metadata Evaluated (${content.ageHours ?? 'unknown'}h old — Stale Export)`
        : `NAS Export Policy & Share ACL Metadata Evaluated for ${targetLabel} (No File Reads)`,
      severity: stale ? 'Low' : 'Informational',
      confidence: stale || section.inventoryComplete !== true ? 'Medium' : 'High',
      resultStatus:
        stale || section.inventoryComplete !== true || section.entriesTruncated ? 'warning' : 'pass',
      evidenceReferences: evidenceRefs,
      evidenceSource: schemaRef,
      evidenceQuality: stale || section.inventoryComplete !== true ? 'partial' : 'verified',
      technicalExplanation: `Evaluated policy-level modules.nasExports metadata for ${targetLabel} (shareContentsRead=false, stale=${String(stale)}, inventoryComplete=${String(section.inventoryComplete)}, entriesTruncated=${String(section.entriesTruncated)}, requireSmbEncryption=${String(requireSmbEncryption)}).`,
      riskAndImpact:
        'Stale or truncated share inventories may omit newly exposed ad-hoc NFS exports or SMB shares.',
      remediationGuidance:
        'Refresh offline NAS policy exports within 168 hours while maintaining zero file-payload access.',
      benchmarkMapping: ['NIST SP 800-209'],
    });

    const nfsExports = section.nfsExports;
    const activeNfs = nfsExports?.filter((e) => e.enabled) ?? [];

    // STORAGE-NAS-001: NFS Wildcard Host Exports & no_root_squash
    if (nfsExports === null) {
      findings.push({
        moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
        controlId: 'STORAGE-NAS-001',
        title: 'Insufficient Evidence for NFS Export Host Restrictions & Root Squashing',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.nasExports.nfsExports was omitted for ${targetLabel}. NFS wildcard and root-squash posture cannot be verified.`,
        riskAndImpact:
          'Wildcard NFS exports and disabled root squashing allow any network host to mount exports and impersonate root UID 0.',
        remediationGuidance:
          'Export read-only NFS export rules (or an explicit empty list [] if NFS is unused) into modules.nasExports.nfsExports.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else if (activeNfs.length === 0) {
      findings.push({
        moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
        controlId: 'STORAGE-NAS-001',
        title: 'No Active NFS Exports Configured on Target Scope (Metadata)',
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `modules.nasExports.nfsExports reported 0 enabled NFS exports on ${targetLabel}.`,
        riskAndImpact: 'Minimized NFS attack surface when NFS export services are disabled or unused.',
        remediationGuidance: 'Confirm nfsd / ONTAP NFS LIFs remain disabled unless explicitly authorized.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else {
      const wildcardRw = activeNfs.filter(
        (e) => e.wildcardHostsAllowed && e.accessMode !== 'ro'
      );
      const wildcardRo = activeNfs.filter(
        (e) => e.wildcardHostsAllowed && e.accessMode === 'ro'
      );
      const noRootSquash = activeNfs.filter((e) => e.rootSquashEnabled === false);
      const unknownSquash = activeNfs.filter((e) => e.rootSquashEnabled === null);

      if (wildcardRw.length > 0 || noRootSquash.length > 0 || wildcardRo.length > 0) {
        const issues: string[] = [];
        if (wildcardRw.length > 0) {
          issues.push(
            `wildcard host/CIDR (* or 0.0.0.0/0) read-write NFS export(s): ${wildcardRw.map((e) => e.exportPath).slice(0, 4).join(', ')}`
          );
        }
        if (noRootSquash.length > 0) {
          issues.push(
            `root squashing disabled (no_root_squash): ${noRootSquash.map((e) => e.exportPath).slice(0, 4).join(', ')}`
          );
        }
        if (wildcardRo.length > 0) {
          issues.push(
            `wildcard host read-only export(s): ${wildcardRo.map((e) => e.exportPath).slice(0, 4).join(', ')}`
          );
        }
        findings.push({
          moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
          controlId: 'STORAGE-NAS-001',
          title: 'Overly Permissive NFS Export Hosts or Disabled Root Squashing Detected',
          severity: wildcardRw.length > 0 || noRootSquash.length > 0 ? 'Critical' : 'High',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Evaluated ${activeNfs.length} active NFS export(s) on ${targetLabel}: ${issues.join('; ')}.`,
          riskAndImpact:
            'Unrestricted NFS client allowlists and no_root_squash permit untrusted hosts to modify exported filesystems or forge UID 0 root ownership.',
          remediationGuidance:
            'Restrict NFS export rules to explicit client IP/subnet allowlists (remove * / 0.0.0.0/0) and enforce root_squash (UID 0 mapping to anonymous nobody).',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      } else if (unknownSquash.length > 0) {
        findings.push({
          moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
          controlId: 'STORAGE-NAS-001',
          title: 'NFS Exports Have Host Allowlists, but Root-Squash Setting Partially Omitted',
          severity: 'Medium',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `${activeNfs.length} NFS export(s) on ${targetLabel} restrict client hosts, but ${unknownSquash.length} omitted rootSquashEnabled.`,
          riskAndImpact: 'Implicit vendor defaults may grant root access unless root squashing is explicit.',
          remediationGuidance:
            'Explicitly configure and export rootSquashEnabled=true across all NFS export policies.',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      } else {
        findings.push({
          moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
          controlId: 'STORAGE-NAS-001',
          title: `NFS Exports Enforcing Explicit Host Allowlists & Root Squashing (${activeNfs.length} Active)`,
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `All ${activeNfs.length} active NFS export(s) on ${targetLabel} disallow wildcard hosts and enable root squashing (metadata only).`,
          riskAndImpact:
            'Scoped NFS client policies and root squashing block unauthenticated host mounting and UID 0 impersonation.',
          remediationGuidance: 'Audit export client CIDRs periodically as compute subnets evolve.',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      }
    }

    // STORAGE-NAS-002: NFS Protocol Version & Kerberos Authentication (krb5i/krb5p vs AUTH_SYS)
    if (nfsExports === null) {
      findings.push({
        moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
        controlId: 'STORAGE-NAS-002',
        title: 'Insufficient Evidence for NFS Protocol Version & Kerberos Authentication',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `NFS export metadata was omitted for ${targetLabel}; NFSv3/AUTH_SYS vs NFSv4.1 Kerberos posture cannot be evaluated.`,
        riskAndImpact:
          'AUTH_SYS trusts self-reported client UIDs over unencrypted traffic unless Kerberos integrity/privacy (krb5i/krb5p) is enforced.',
        remediationGuidance:
          'Export nfsVersions and authFlavors per NFS export in modules.nasExports.nfsExports.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else if (activeNfs.length === 0) {
      findings.push({
        moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
        controlId: 'STORAGE-NAS-002',
        title: 'No Active NFS Exports — Legacy NFSv3 / AUTH_SYS Attack Surface Absent',
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Zero enabled NFS exports reported on ${targetLabel}; NFS protocol downgrade exposure is absent.`,
        riskAndImpact: 'Disabling unused NFSv3 services avoids cleartext UID-spoofing risks.',
        remediationGuidance: 'Keep legacy NFSv2/NFSv3 listeners disabled.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else {
      const legacyNfs = activeNfs.filter((e) =>
        e.nfsVersions.some((v) => v === '2' || v === 'v2' || v === 'nfsv2' || v === '3' || v === 'v3' || v === 'nfsv3')
      );
      const authSysOnly = activeNfs.filter((e) => {
        if (e.authFlavors.length === 0) return false;
        const hasKerberos = e.authFlavors.some((f) => f.includes('krb5i') || f.includes('krb5p'));
        const hasSys = e.authFlavors.some((f) => f === 'sys' || f === 'auth_sys');
        return hasSys && !hasKerberos;
      });
      const unannotatedAuth = activeNfs.filter(
        (e) => e.nfsVersions.length === 0 || e.authFlavors.length === 0
      );

      if (legacyNfs.length > 0 || authSysOnly.length > 0 || section.nfsv3EnabledGlobally === true) {
        const reasons: string[] = [];
        if (legacyNfs.length > 0 || section.nfsv3EnabledGlobally === true) {
          reasons.push(
            `legacy NFSv2/v3 enabled (${legacyNfs.map((e) => e.exportPath).slice(0, 4).join(', ') || 'global nfsv3EnabledGlobally=true'})`
          );
        }
        if (authSysOnly.length > 0) {
          reasons.push(
            `AUTH_SYS without krb5i/krb5p Kerberos (${authSysOnly.map((e) => e.exportPath).slice(0, 4).join(', ')})`
          );
        }
        findings.push({
          moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
          controlId: 'STORAGE-NAS-002',
          title: 'Legacy NFSv3 or Unauthenticated AUTH_SYS Exports Detected Without Kerberos',
          severity: 'High',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `NFS protocol and authentication evaluation on ${targetLabel}: ${reasons.join('; ')}.`,
          riskAndImpact:
            'NFSv3 with AUTH_SYS blindly trusts client-asserted UID/GID values and sends file payloads unencrypted over the LAN.',
          remediationGuidance:
            'Disable NFSv2/NFSv3 where supported, migrate exports to NFSv4.1+, and require Kerberos sec=krb5i or sec=krb5p (encrypted NFS).',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      } else if (unannotatedAuth.length > 0) {
        findings.push({
          moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
          controlId: 'STORAGE-NAS-002',
          title: 'NFS Exports Omitted Protocol Version or Security Flavor Metadata',
          severity: 'Medium',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `${unannotatedAuth.length}/${activeNfs.length} active NFS export(s) on ${targetLabel} omitted nfsVersions or authFlavors.`,
          riskAndImpact: 'Without explicit security flavors, exports may silently fall back to AUTH_SYS.',
          remediationGuidance: 'Export complete nfsVersions and authFlavors arrays for every NFS export.',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      } else {
        findings.push({
          moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
          controlId: 'STORAGE-NAS-002',
          title: `NFSv4.x with Kerberos Integrity/Privacy (krb5i/krb5p) Configured (${activeNfs.length} Exports)`,
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `All ${activeNfs.length} active NFS export(s) on ${targetLabel} disable NFSv2/v3 and require Kerberos krb5i/krb5p authentication.`,
          riskAndImpact: 'Kerberized NFSv4+ authenticates principals cryptographically and protects payloads.',
          remediationGuidance: 'Monitor KDC/Kerberos keytab rotation for NAS SVM SPNs.',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      }
    }

    const smbShares = section.smbShares;
    const activeSmb = smbShares?.filter((s) => s.enabled) ?? [];

    // STORAGE-NAS-003: SMB Share ACL Exposure (Anonymous, Guest, Everyone Write/Read)
    if (smbShares === null) {
      findings.push({
        moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
        controlId: 'STORAGE-NAS-003',
        title: 'Insufficient Evidence for SMB Share ACL & Anonymous Access Exposure',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.nasExports.smbShares was omitted for ${targetLabel}. SMB Everyone/Anonymous ACL exposure cannot be assessed.`,
        riskAndImpact:
          'Permissive SMB share ACLs (Everyone Full Control, Anonymous, Guest) allow lateral ransomware encryption across shared folders.',
        remediationGuidance:
          'Export read-only SMB share ACL metadata (or [] if SMB is unused) into modules.nasExports.smbShares.',
        benchmarkMapping: ['NIST SP 800-209', 'CIS Windows / SMB Hardening'],
      });
    } else if (activeSmb.length === 0) {
      findings.push({
        moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
        controlId: 'STORAGE-NAS-003',
        title: 'No Active SMB Shares Configured on Target Scope (Metadata)',
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `modules.nasExports.smbShares reported 0 active SMB shares on ${targetLabel}.`,
        riskAndImpact: 'Absent SMB shares avoid SMB share-enumeration and anonymous write exposure.',
        remediationGuidance: 'Keep unused CIFS/SMB services disabled.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else {
      const anonOrGuest = activeSmb.filter(
        (s) => s.anonymousAccessAllowed === true || s.guestAccessEnabled === true
      );
      const everyoneWrite = activeSmb.filter((s) => s.everyoneWriteAllowed === true);
      const broadReadOrAuthWrite = activeSmb.filter(
        (s) => s.everyoneReadAllowed === true || s.authenticatedUsersWriteAllowed === true
      );
      const noAbe = activeSmb.filter((s) => s.accessBasedEnumerationEnabled === false);

      if (anonOrGuest.length > 0 || everyoneWrite.length > 0) {
        const issues: string[] = [];
        if (anonOrGuest.length > 0) {
          issues.push(
            `anonymous/guest SMB access enabled (${anonOrGuest.map((s) => s.shareName).slice(0, 4).join(', ')})`
          );
        }
        if (everyoneWrite.length > 0) {
          issues.push(
            `Everyone write/full-control share ACL (${everyoneWrite.map((s) => s.shareName).slice(0, 4).join(', ')})`
          );
        }
        findings.push({
          moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
          controlId: 'STORAGE-NAS-003',
          title: 'Anonymous, Guest, or Everyone-Writable SMB Shares Detected',
          severity: 'Critical',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Evaluated ${activeSmb.length} active SMB share(s) on ${targetLabel}: ${issues.join('; ')}.`,
          riskAndImpact:
            'Anonymous or Everyone-writable shares allow any compromised endpoint on the network to harvest or encrypt shared corporate files.',
          remediationGuidance:
            'Disable guest and anonymous SMB access immediately, replace Everyone/Authenticated Users write ACLs with explicit scoped AD security groups, and enable Access-Based Enumeration (ABE).',
          benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
        });
      } else if (broadReadOrAuthWrite.length > 0 || noAbe.length > 0) {
        findings.push({
          moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
          controlId: 'STORAGE-NAS-003',
          title: 'Overly Broad SMB Share Read/Write ACLs or Disabled Access-Based Enumeration',
          severity: 'Medium',
          confidence: 'High',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `SMB shares on ${targetLabel} block anonymous/Everyone-write, but ${broadReadOrAuthWrite.length} grant Everyone-read or AuthenticatedUsers-write (${broadReadOrAuthWrite.map((s) => s.shareName).slice(0, 4).join(', ') || 'none'}) and ${noAbe.length} disable Access-Based Enumeration.`,
          riskAndImpact:
            'Domain-wide share permissions ease automated ransomware file discovery and lateral sensitive data harvesting.',
          remediationGuidance:
            'Scope share ACLs and NTFS permissions to department/role groups and enable Access-Based Enumeration (ABE).',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      } else {
        findings.push({
          moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
          controlId: 'STORAGE-NAS-003',
          title: `SMB Share ACLs Restrictive with Zero Anonymous/Everyone Exposure (${activeSmb.length} Shares)`,
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `All ${activeSmb.length} active SMB share(s) on ${targetLabel} block anonymous/guest access and Everyone/broad domain write ACLs (metadata only).`,
          riskAndImpact: 'Least-privilege SMB share ACLs restrict lateral file tampering.',
          remediationGuidance: 'Continue periodic share-ACL reviews against NTFS folder permissions.',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      }
    }

    // STORAGE-NAS-004: SMBv1 Protocol Hardening, SMB Signing & Encryption
    if (
      section.smbV1Enabled === null &&
      section.globalSmbEncryptionEnabled === null &&
      section.globalSmbSigningRequired === null &&
      activeSmb.length === 0
    ) {
      findings.push({
        moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
        controlId: 'STORAGE-NAS-004',
        title: 'Insufficient Evidence for SMBv1, SMB Signing & SMB Encryption Posture',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `SMBv1, SMB signing, and SMB encryption flags were omitted for ${targetLabel}.`,
        riskAndImpact:
          'SMBv1 enables legacy remote/worm exploits (EternalBlue) and un-signed/unencrypted SMB exposes traffic to NTLM relay and sniffing.',
        remediationGuidance:
          'Export smbV1Enabled, globalSmbSigningRequired, and globalSmbEncryptionEnabled metadata.',
        benchmarkMapping: ['NIST SP 800-209', 'CIS Windows / SMB Hardening'],
      });
    } else {
      const sharesNoSign = activeSmb.filter((s) => s.smbSigningRequired === false);
      const sharesNoEncrypt = activeSmb.filter((s) => s.smbEncryptionEnabled === false);
      const unencryptedFail =
        requireSmbEncryption &&
        (section.globalSmbEncryptionEnabled === false || sharesNoEncrypt.length > 0);

      if (
        section.smbV1Enabled === true ||
        section.globalSmbSigningRequired === false ||
        sharesNoSign.length > 0 ||
        unencryptedFail
      ) {
        const issues: string[] = [];
        if (section.smbV1Enabled === true) issues.push('SMBv1 protocol enabled');
        if (section.globalSmbSigningRequired === false || sharesNoSign.length > 0) {
          issues.push(
            `SMB signing not required (${sharesNoSign.map((s) => s.shareName).slice(0, 4).join(', ') || 'global setting'})`
          );
        }
        if (unencryptedFail) {
          issues.push(
            `SMB encryption disabled with requireSmbEncryption=true (${sharesNoEncrypt.map((s) => s.shareName).slice(0, 4).join(', ') || 'global setting'})`
          );
        }
        findings.push({
          moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
          controlId: 'STORAGE-NAS-004',
          title: 'SMB Protocol Hardening Deficiencies (SMBv1, Missing Signing, or Unencrypted Shares)',
          severity: section.smbV1Enabled === true ? 'Critical' : 'High',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `SMB protocol posture on ${targetLabel}: ${issues.join('; ')}.`,
          riskAndImpact:
            'SMBv1 introduces severe RCE/worm risk; disabled SMB signing enables NTLM relay; unencrypted SMB exposes sensitive share payloads.',
          remediationGuidance:
            'Disable SMBv1 permanently, enforce SMB 3.1.1 with required SMB signing, and enable SMB encryption on sensitive/corporate shares.',
          benchmarkMapping: ['NIST SP 800-209', 'CIS Windows / SMB Hardening'],
        });
      } else if (
        (!requireSmbEncryption &&
          (section.globalSmbEncryptionEnabled === false || sharesNoEncrypt.length > 0)) ||
        section.smbV1Enabled === null ||
        section.globalSmbSigningRequired === null
      ) {
        findings.push({
          moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
          controlId: 'STORAGE-NAS-004',
          title: 'SMB Signing/SMBv1 Hardening Incomplete or SMB Encryption Disabled (Optional)',
          severity: 'Low',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `SMB checks on ${targetLabel}: smbV1Enabled=${String(section.smbV1Enabled)}, globalSmbSigningRequired=${String(section.globalSmbSigningRequired)}, globalSmbEncryptionEnabled=${String(section.globalSmbEncryptionEnabled)}, requireSmbEncryption=${String(requireSmbEncryption)}.`,
          riskAndImpact: 'Unencrypted SMB shares expose file transfers to on-path network sniffing.',
          remediationGuidance:
            'Enable SMBv3 AES-GCM encryption globally or per sensitive share and confirm SMBv1=false.',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      } else {
        findings.push({
          moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
          controlId: 'STORAGE-NAS-004',
          title: 'SMBv1 Disabled with SMB Signing & Encryption Configured (Metadata)',
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Metadata for ${targetLabel} confirms SMBv1 disabled, SMB signing required, and SMB encryption configured.`,
          riskAndImpact:
            'Modern SMB 3.x signing and encryption defend against relay and passive capture attacks.',
          remediationGuidance: 'Retain SMBv1 disabled policy during NAS firmware upgrades.',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      }
    }

    // STORAGE-NAS-005: Policy-Only Metadata vs Verified Runtime Export Access Boundary
    const runtimeVerified =
      section.runtimeNasAccessVerified === true && scope?.runtimeEnforcementVerified === true;

    if (!runtimeVerified) {
      findings.push({
        moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
        controlId: 'STORAGE-NAS-005',
        title: 'Offline NAS Policy Metadata Does Not Independently Verify Live Mount / Share ACL Enforcement',
        severity: 'Low',
        confidence: 'High',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Offline NAS metadata for ${targetLabel} inspects share and export policy configuration only without mounting filesystems, reading files, or executing live mount attempts (runtimeNasAccessVerified=${String(section.runtimeNasAccessVerified)}, scope.runtimeEnforcementVerified=${String(scope?.runtimeEnforcementVerified ?? false)}).`,
        riskAndImpact:
          'Permissive underlying NTFS/POSIX directory ACLs, nested AD group memberships, or VLAN routing leaks can still expose shares despite strict share/export policies.',
        remediationGuidance:
          'Combine share-policy audits with controlled non-destructive client-perspective mount tests and NTFS/POSIX ACL spot checks from segmented test subnets.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else {
      findings.push({
        moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
        controlId: 'STORAGE-NAS-005',
        title: 'NAS Export Policy Metadata Paired with Verified Runtime Access Control Checks',
        severity: 'Informational',
        confidence: 'Medium',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Bundle provenance for ${targetLabel} confirms verified runtime share/export isolation alongside sanitized policy metadata.`,
        riskAndImpact:
          'Combining share policy metadata with verified mount testing validates both layers of NAS access control.',
        remediationGuidance: 'Maintain regular client-subnet mount-isolation checks.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    }

    return findings;
  },
};
