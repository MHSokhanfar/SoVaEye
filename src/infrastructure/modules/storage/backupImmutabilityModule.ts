import type {
  AssessmentControlFindingDraft,
  AssessmentEvidenceQuality,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_BACKUP_JOBS,
  MAX_STORAGE_REPOSITORIES,
  buildStorageBackupSectionEvidence,
  checkStorageTargetScopeMatch,
  parseAndValidateStorageBackupOfflineBundle,
  type StorageBundleScopeMetadata,
  type StorageTargetMetadata,
} from './bundleSchema.ts';

export const STORAGE_BACKUP_IMMUTABILITY_MODULE_ID = 'storage_backup_immutability';
export const STORAGE_BACKUP_IMMUTABILITY_EVIDENCE_ID = 'storage_backup_immutability_policy';

export interface NormalizedBackupRepository {
  readonly name: string;
  readonly repositoryType: string;
  readonly wormOrObjectLockEnabled: boolean | null;
  readonly immutabilityMode: 'compliance' | 'governance' | 'time_locked' | 'disabled' | 'unknown';
  readonly immutableRetentionDays: number | null;
  readonly deletionProtectionEnabled: boolean | null;
  readonly clockTamperProtectionEnabled: boolean | null;
  readonly administrativeOverrideRestricted: boolean | null;
  readonly isolatedFromPrimaryDomain: boolean | null;
}

export interface NormalizedBackupJobPolicy {
  readonly name: string;
  readonly criticalTier: boolean;
  readonly targetsImmutableRepository: boolean | null;
  readonly hasAirGapOrOffsiteCopy: boolean | null;
  readonly secondaryCopyConfigured: boolean | null;
  readonly rpoConfiguredHours: number | null;
  readonly rtoConfiguredHours: number | null;
}

export interface NormalizedRecoveryTestingMetadata {
  readonly automatedRestoreVerificationConfigured: boolean | null;
  readonly lastTestAgeDays: number | null;
  readonly lastTestResult: 'passed' | 'failed' | 'warning' | 'unknown' | null;
}

export interface NormalizedBackupImmutabilityEvidence {
  readonly status: string;
  readonly inventoryComplete: boolean | null;
  readonly repositories: readonly NormalizedBackupRepository[] | null;
  readonly backupJobs: readonly NormalizedBackupJobPolicy[] | null;
  readonly dedicatedBackupCredentialsIsolatedFromProdAd: boolean | null;
  readonly storageAndBackupAdminsSeparated: boolean | null;
  readonly snapshotLockingEnabled: boolean | null;
  readonly recoveryTesting: NormalizedRecoveryTestingMetadata | null;
  readonly runtimeDeletionResistanceVerified: boolean | null;
  readonly runtimeRestoreVerified: boolean | null;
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

function asNullableNonNegNum(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return null;
  return Math.round(v * 10) / 10;
}

function normalizeImmutabilityMode(
  raw: unknown,
  wormFlag: boolean | null
): 'compliance' | 'governance' | 'time_locked' | 'disabled' | 'unknown' {
  const s = typeof raw === 'string' ? raw.trim().toLowerCase().replace(/[\s-]+/g, '_') : '';
  if (s === 'compliance' || s === 'enterprise_compliance' || s === 'hardened_linux_immutable') {
    return 'compliance';
  }
  if (s === 'governance' || s === 'enterprise_governance') return 'governance';
  if (s === 'time_locked' || s === 'safemode' || s === 'retention_lock' || s === 'worm') {
    return 'time_locked';
  }
  if (s === 'disabled' || s === 'none' || s === 'off') return 'disabled';
  if (wormFlag === false) return 'disabled';
  return 'unknown';
}

function normalizeLastTestResult(
  raw: unknown
): 'passed' | 'failed' | 'warning' | 'unknown' | null {
  if (raw === null || raw === undefined) return null;
  const s = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (s === 'passed' || s === 'pass' || s === 'success') return 'passed';
  if (s === 'failed' || s === 'fail' || s === 'error') return 'failed';
  if (s === 'warning' || s === 'partial') return 'warning';
  return 'unknown';
}

function normalizeBackupImmutabilitySection(
  raw: Record<string, unknown>
): NormalizedBackupImmutabilityEvidence {
  const status = asNullableStr(raw.status, 32)?.toLowerCase() ?? 'ok';
  const inventoryComplete = asNullableBool(raw.inventoryComplete);
  let truncated = raw.entriesTruncated === true;

  let repositories: NormalizedBackupRepository[] | null = null;
  if (Array.isArray(raw.repositories)) {
    if (raw.repositories.length > MAX_STORAGE_REPOSITORIES) truncated = true;
    repositories = raw.repositories
      .slice(0, MAX_STORAGE_REPOSITORIES)
      .filter((r): r is Record<string, unknown> => Boolean(r && typeof r === 'object'))
      .map((r, idx) => {
        const wormFlag = asNullableBool(r.wormOrObjectLockEnabled);
        return {
          name: asNullableStr(r.name, 128) ?? `repo-${idx + 1}`,
          repositoryType: asNullableStr(r.repositoryType, 64) ?? 'generic_repository',
          wormOrObjectLockEnabled: wormFlag,
          immutabilityMode: normalizeImmutabilityMode(r.immutabilityMode, wormFlag),
          immutableRetentionDays: asNullableNonNegNum(r.immutableRetentionDays),
          deletionProtectionEnabled: asNullableBool(r.deletionProtectionEnabled),
          clockTamperProtectionEnabled: asNullableBool(r.clockTamperProtectionEnabled),
          administrativeOverrideRestricted: asNullableBool(r.administrativeOverrideRestricted),
          isolatedFromPrimaryDomain: asNullableBool(r.isolatedFromPrimaryDomain),
        };
      });
  }

  let backupJobs: NormalizedBackupJobPolicy[] | null = null;
  if (Array.isArray(raw.backupJobs)) {
    if (raw.backupJobs.length > MAX_BACKUP_JOBS) truncated = true;
    backupJobs = raw.backupJobs
      .slice(0, MAX_BACKUP_JOBS)
      .filter((j): j is Record<string, unknown> => Boolean(j && typeof j === 'object'))
      .map((j, idx) => ({
        name: asNullableStr(j.name, 128) ?? `job-${idx + 1}`,
        criticalTier: j.criticalTier !== false,
        targetsImmutableRepository: asNullableBool(j.targetsImmutableRepository),
        hasAirGapOrOffsiteCopy: asNullableBool(j.hasAirGapOrOffsiteCopy),
        secondaryCopyConfigured: asNullableBool(j.secondaryCopyConfigured),
        rpoConfiguredHours: asNullableNonNegNum(j.rpoConfiguredHours),
        rtoConfiguredHours: asNullableNonNegNum(j.rtoConfiguredHours),
      }));
  }

  let recoveryTesting: NormalizedRecoveryTestingMetadata | null = null;
  if (raw.recoveryTesting && typeof raw.recoveryTesting === 'object' && !Array.isArray(raw.recoveryTesting)) {
    const rt = raw.recoveryTesting as Record<string, unknown>;
    recoveryTesting = {
      automatedRestoreVerificationConfigured: asNullableBool(
        rt.automatedRestoreVerificationConfigured
      ),
      lastTestAgeDays: asNullableNonNegNum(rt.lastTestAgeDays),
      lastTestResult: normalizeLastTestResult(rt.lastTestResult),
    };
  }

  return {
    status,
    inventoryComplete,
    repositories,
    backupJobs,
    dedicatedBackupCredentialsIsolatedFromProdAd: asNullableBool(
      raw.dedicatedBackupCredentialsIsolatedFromProdAd
    ),
    storageAndBackupAdminsSeparated: asNullableBool(raw.storageAndBackupAdminsSeparated),
    snapshotLockingEnabled: asNullableBool(raw.snapshotLockingEnabled),
    recoveryTesting,
    runtimeDeletionResistanceVerified: asNullableBool(raw.runtimeDeletionResistanceVerified),
    runtimeRestoreVerified: asNullableBool(raw.runtimeRestoreVerified),
    entriesTruncated: truncated,
  };
}

function resolveMinImmutableDays(settings: Readonly<Record<string, unknown>>): number {
  const raw = settings.minImmutableDays;
  if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 1 && raw <= 365) {
    return Math.floor(raw);
  }
  return 14;
}

export const storageBackupImmutabilityModule: ExecutableAssessmentModule = {
  id: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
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
            evidenceId: STORAGE_BACKUP_IMMUTABILITY_EVIDENCE_ID,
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

    const rawSection = parsed.bundle.modules.backupImmutability;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_STORAGE_BACKUP_IMMUTABILITY_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Storage & Backup bundle does not contain a modules.backupImmutability section required for storage_backup_immutability.',
            evidenceId: STORAGE_BACKUP_IMMUTABILITY_EVIDENCE_ID,
            recoverable: false,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const normalized = normalizeBackupImmutabilitySection(rawSection as Record<string, unknown>);
    const built = buildStorageBackupSectionEvidence({
      context,
      bundle: parsed.bundle,
      moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
      evidenceType: STORAGE_BACKUP_IMMUTABILITY_EVIDENCE_ID,
      evidenceSource: 'offline_bundle',
      sectionKey: 'backupImmutability',
      normalizedData: { section: normalized },
      scopeMismatch: scopeMatch,
    });

    return {
      evidence: [...built.evidence],
      providedEvidenceSpecIds:
        built.evidence.length > 0 ? [STORAGE_BACKUP_IMMUTABILITY_EVIDENCE_ID] : [],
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
        missingRequiredEvidenceIds: [STORAGE_BACKUP_IMMUTABILITY_EVIDENCE_ID],
        errors:
          batch.errors.length > 0
            ? batch.errors
            : [
                {
                  code: 'MISSING_REQUIRED_EVIDENCE',
                  stage: 'evidence_validation',
                  message:
                    'Required backup immutability metadata (modules.backupImmutability) is missing or failed validation.',
                  evidenceId: STORAGE_BACKUP_IMMUTABILITY_EVIDENCE_ID,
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
      section?: NormalizedBackupImmutabilityEvidence;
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
    const minImmutableDays = resolveMinImmutableDays(context.moduleSettings);
    const findings: AssessmentControlFindingDraft[] = [];

    if (section.status === 'not_applicable') {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-000',
        title: 'Backup Immutability Metadata Marked Not Applicable for Target Scope',
        severity: 'Informational',
        confidence: 'Medium',
        resultStatus: 'not_applicable',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `modules.backupImmutability was explicitly marked not_applicable for ${targetLabel}. No backup immutability compliance was inferred.`,
        riskAndImpact:
          'Verify this target is strictly non-backup NAS storage; production backup vaults require WORM/Object Lock controls.',
        remediationGuidance:
          'If backup repositories or snapshot vaults exist on this appliance, export read-only modules.backupImmutability metadata.',
        benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
      });
      return findings;
    }

    if (section.status === 'unavailable' || section.status === 'error') {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-000',
        title: 'Backup Immutability & Retention Metadata Unavailable in Offline Bundle',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'missing',
        technicalExplanation: `modules.backupImmutability reported status '${section.status}' on ${targetLabel}. Missing backup repository and retention metadata never produces PASS.`,
        riskAndImpact:
          'Without immutable policy metadata, mutable repositories susceptible to ransomware deletion cannot be ruled out.',
        remediationGuidance:
          'Run collectors/storage/sovaeye-storage-backup-collector.ps1 with read-only storage auditor permissions and re-import the bundle.',
        benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
      });
      return findings;
    }

    // STORAGE-BACKUP-000: Evidence Completeness & Staleness Summary
    findings.push({
      moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
      controlId: 'STORAGE-BACKUP-000',
      title: stale
        ? `Backup Immutability Bundle Evaluated (${content.ageHours ?? 'unknown'}h old — Stale Export)`
        : `Backup Immutability Offline Metadata Evaluated for ${targetLabel}`,
      severity: stale ? 'Low' : 'Informational',
      confidence: stale || section.inventoryComplete !== true ? 'Medium' : 'High',
      resultStatus: stale || section.inventoryComplete !== true || section.entriesTruncated ? 'warning' : 'pass',
      evidenceReferences: evidenceRefs,
      evidenceSource: schemaRef,
      evidenceQuality: stale || section.inventoryComplete !== true ? 'partial' : 'verified',
      technicalExplanation: `Evaluated modules.backupImmutability for ${targetLabel}: stale=${String(stale)}, inventoryComplete=${String(section.inventoryComplete)}, entriesTruncated=${String(section.entriesTruncated)}, minImmutableDays=${minImmutableDays}.`,
      riskAndImpact:
        'Stale or truncated inventory exports may omit newly provisioned mutable repositories or modified retention schedules.',
      remediationGuidance:
        'Refresh offline storage & backup exports within 168 hours and keep repository/job inventories complete.',
      benchmarkMapping: ['NIST SP 800-209'],
    });

    const repos = section.repositories;

    // STORAGE-BACKUP-001: WORM / Object Lock / Immutable Snapshot Coverage
    if (repos === null) {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-001',
        title: 'Insufficient Evidence for Backup Repository WORM / Immutability Coverage',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.backupImmutability.repositories was omitted for ${targetLabel}. Immutability coverage cannot be assumed.`,
        riskAndImpact:
          'Mutable backup repositories allow attackers or rogue administrators to purge recovery points during a ransomware event.',
        remediationGuidance:
          'Export read-only repository and snapshot WORM settings into modules.backupImmutability.repositories.',
        benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
      });
    } else if (repos.length === 0) {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-001',
        title: 'No Backup Repositories Reported in Offline Metadata',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.backupImmutability.repositories is empty for ${targetLabel} (inventoryComplete=${String(section.inventoryComplete)}).`,
        riskAndImpact:
          'Absence of repository records prevents verification of WORM / Object Lock / SafeMode protection.',
        remediationGuidance:
          'Verify collector visibility into backup repositories or snapshot vaults and re-export.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else {
      const immutableRepos = repos.filter(
        (r) =>
          r.wormOrObjectLockEnabled === true ||
          r.immutabilityMode === 'compliance' ||
          r.immutabilityMode === 'time_locked' ||
          r.immutabilityMode === 'governance'
      );
      const mutableRepos = repos.filter(
        (r) => r.wormOrObjectLockEnabled === false || r.immutabilityMode === 'disabled'
      );
      const governanceOnlyRepos = repos.filter((r) => r.immutabilityMode === 'governance');

      if (immutableRepos.length === 0) {
        findings.push({
          moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
          controlId: 'STORAGE-BACKUP-001',
          title: `Zero Immutable WORM / Object Lock Repositories Configured (${repos.length} Evaluated)`,
          severity: 'Critical',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Evaluated ${repos.length} backup/snapshot repository record(s) on ${targetLabel}: 0 have WORM, S3 Object Lock, SnapLock, or SafeMode immutability enabled.`,
          riskAndImpact:
            'Without immutable repositories, compromised backup or storage administrator credentials can immediately encrypt or delete all online backups.',
          remediationGuidance:
            'Enable Compliance-mode S3 Object Lock, Hardened Linux Repository XFS immutability, NetApp SnapLock Compliance, or Pure SafeMode on backup repositories.',
          benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
        });
      } else if (mutableRepos.length > 0) {
        findings.push({
          moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
          controlId: 'STORAGE-BACKUP-001',
          title: `Mixed Immutability Posture: ${mutableRepos.length} Repository(ies) Lack WORM Protection`,
          severity: 'High',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Out of ${repos.length} repositories on ${targetLabel}, ${immutableRepos.length} enable immutability while ${mutableRepos.length} do not (${mutableRepos.map((r) => r.name).slice(0, 5).join(', ')}).`,
          riskAndImpact:
            'Any tier-1 workloads targeted only at mutable repositories remain exposed to administrative or ransomware deletion.',
          remediationGuidance:
            'Migrate production backup jobs off mutable repositories onto WORM/Object Lock Compliance-mode repositories and decommission legacy mutable targets.',
          benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
        });
      } else if (governanceOnlyRepos.length > 0) {
        findings.push({
          moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
          controlId: 'STORAGE-BACKUP-001',
          title: `Immutability Configured in Governance/Bypassable Mode on ${governanceOnlyRepos.length} Repository(ies)`,
          severity: 'Medium',
          confidence: 'High',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Repositories (${governanceOnlyRepos.map((r) => r.name).slice(0, 5).join(', ')}) on ${targetLabel} report 'governance' mode rather than strict 'compliance' / 'time_locked' immutability.`,
          riskAndImpact:
            'Governance-mode locks can typically be overridden by privileged account admins or root users if credentials are compromised.',
          remediationGuidance:
            'Transition critical ransomware-recovery vaults from Governance mode to Compliance / strictly time-locked WORM retention.',
          benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
        });
      } else {
        findings.push({
          moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
          controlId: 'STORAGE-BACKUP-001',
          title: `WORM / Object Lock Immutability Configured Across ${repos.length} Repository(ies) (Metadata)`,
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `All ${repos.length} repository record(s) on ${targetLabel} report strict immutability/WORM protection enabled in configuration metadata.`,
          riskAndImpact:
            'Strict WORM configuration helps protect recovery points against immediate deletion during intrusion.',
          remediationGuidance:
            'Continue periodic audits to confirm newly provisioned storage tiers enforce Compliance-mode immutability.',
          benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
        });
      }
    }

    // STORAGE-BACKUP-002: Retention Window Consistency & Deletion/Override Protection
    if (!repos || repos.length === 0) {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-002',
        title: 'Insufficient Evidence for Immutable Retention Windows & Override Protections',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `No repository retention records were available for ${targetLabel} to verify retention windows >= ${minImmutableDays} days or deletion protection flags.`,
        riskAndImpact:
          'Short immutable retention windows can expire before silent intrusions are detected.',
        remediationGuidance:
          'Export immutableRetentionDays, deletionProtectionEnabled, and administrativeOverrideRestricted metadata.',
        benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
      });
    } else {
      const shortRetention = repos.filter(
        (r) => r.immutableRetentionDays !== null && r.immutableRetentionDays < minImmutableDays
      );
      const missingRetention = repos.filter((r) => r.immutableRetentionDays === null);
      const weakDeleteProt = repos.filter((r) => r.deletionProtectionEnabled === false);
      const overrideAllowed = repos.filter((r) => r.administrativeOverrideRestricted === false);
      const noClockProt = repos.filter((r) => r.clockTamperProtectionEnabled === false);

      if (missingRetention.length === repos.length && weakDeleteProt.length === 0 && overrideAllowed.length === 0) {
        findings.push({
          moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
          controlId: 'STORAGE-BACKUP-002',
          title: 'Insufficient Evidence for Repository Immutable Retention Durations',
          severity: 'Medium',
          confidence: 'Low',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `All ${repos.length} repository record(s) on ${targetLabel} omitted immutableRetentionDays; retention sufficiency against ${minImmutableDays} days cannot be assumed.`,
          riskAndImpact:
            'Unknown retention durations prevent confirming whether backups survive dwell times typical of ransomware attacks.',
          remediationGuidance:
            'Include immutableRetentionDays and deletionProtectionEnabled in offline repository exports.',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      } else if (shortRetention.length > 0 || weakDeleteProt.length > 0 || overrideAllowed.length > 0) {
        const issues: string[] = [];
        if (shortRetention.length > 0) {
          issues.push(
            `${shortRetention.length} repo(s) below ${minImmutableDays}d threshold (${shortRetention.map((r) => `${r.name}=${r.immutableRetentionDays}d`).slice(0, 4).join(', ')})`
          );
        }
        if (weakDeleteProt.length > 0) {
          issues.push(
            `deletionProtectionEnabled=false on ${weakDeleteProt.map((r) => r.name).slice(0, 4).join(', ')}`
          );
        }
        if (overrideAllowed.length > 0) {
          issues.push(
            `admin retention override not restricted on ${overrideAllowed.map((r) => r.name).slice(0, 4).join(', ')}`
          );
        }
        findings.push({
          moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
          controlId: 'STORAGE-BACKUP-002',
          title: 'Immutable Retention Policy or Deletion Protection Gaps Detected',
          severity: weakDeleteProt.length > 0 || overrideAllowed.length > 0 ? 'High' : 'Medium',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Repository retention evaluation on ${targetLabel} against minImmutableDays=${minImmutableDays}: ${issues.join('; ')}.`,
          riskAndImpact:
            'Short retention windows or unrestricted administrative retention reduction permit premature expiration or forced purge of backup chains.',
          remediationGuidance: `Set immutable retention >= ${minImmutableDays} days (commonly 30+ days for Tier-1 systems), enable deletion protection, and block admin lock-shortening overrides.`,
          benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
        });
      } else if (missingRetention.length > 0 || noClockProt.length > 0) {
        findings.push({
          moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
          controlId: 'STORAGE-BACKUP-002',
          title: 'Retention Consistency Partially Verified (Missing Fields or Clock Protection)',
          severity: 'Medium',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `Repositories on ${targetLabel} passed configured minimums where present, but ${missingRetention.length} repo(s) omitted immutableRetentionDays and ${noClockProt.length} reported clockTamperProtectionEnabled=false.`,
          riskAndImpact:
            'Manipulating NTP/system time on hardened storage hosts without compliance clocks or missing retention durations can undermine time-locked retention.',
          remediationGuidance:
            'Configure hardware/authenticated compliance clocks (e.g., SnapLock Compliance Clock / SafeMode) and ensure all repositories export retention metadata.',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      } else {
        findings.push({
          moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
          controlId: 'STORAGE-BACKUP-002',
          title: `Immutable Retention (>= ${minImmutableDays} Days) & Deletion Protections Configured`,
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `All ${repos.length} repositories on ${targetLabel} report immutableRetentionDays >= ${minImmutableDays} and enabled deletion/override protections (metadata only).`,
          riskAndImpact:
            'Adequate immutable retention windows and deletion locks reduce the blast radius of credential theft or operator error.',
          remediationGuidance:
            'Review retention windows quarterly against organizational ransomware dwell-time assumptions and compliance mandates.',
          benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
        });
      }
    }

    // STORAGE-BACKUP-003: Air-Gap / Offsite Copy & Recovery Objectives (RPO/RTO) Coverage
    const jobs = section.backupJobs;
    if (jobs === null) {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-003',
        title: 'Insufficient Evidence for Backup Job Copy, Air-Gap & RPO/RTO Policies',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.backupImmutability.backupJobs was omitted for ${targetLabel}. Critical backup job copy, air-gap, and RPO/RTO alignment cannot be assessed.`,
        riskAndImpact:
          'Even when immutable repositories exist, unmapped backup jobs may target non-immutable disks or lack offsite replication.',
        remediationGuidance:
          'Export read-only backup job policy metadata (targetsImmutableRepository, hasAirGapOrOffsiteCopy, rpoConfiguredHours, rtoConfiguredHours).',
        benchmarkMapping: ['NIST SP 800-209', 'CISA 3-2-1-1-0 Backup Rule'],
      });
    } else if (jobs.length === 0) {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-003',
        title: 'Empty Backup Job Policy Inventory in Offline Bundle',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.backupImmutability.backupJobs is empty on ${targetLabel}; air-gap and secondary copy coverage cannot be verified.`,
        riskAndImpact:
          'Cannot confirm whether Tier-1 workloads are backed up to immutable and offsite/air-gapped tiers.',
        remediationGuidance:
          'Include backup job policy metadata in offline exports or mark modules.backupImmutability.backupJobs accurately.',
        benchmarkMapping: ['CISA 3-2-1-1-0 Backup Rule'],
      });
    } else {
      const criticalJobs = jobs.filter((j) => j.criticalTier);
      const nonImmutableJobs = criticalJobs.filter((j) => j.targetsImmutableRepository === false);
      const noAirGapJobs = criticalJobs.filter((j) => j.hasAirGapOrOffsiteCopy === false);
      const missingRpoRto = criticalJobs.some(
        (j) => j.rpoConfiguredHours === null && j.rtoConfiguredHours === null
      );

      if (nonImmutableJobs.length > 0 || noAirGapJobs.length > 0) {
        const parts: string[] = [];
        if (nonImmutableJobs.length > 0) {
          parts.push(
            `${nonImmutableJobs.length} critical job(s) lack an immutable target (${nonImmutableJobs.map((j) => j.name).slice(0, 4).join(', ')})`
          );
        }
        if (noAirGapJobs.length > 0) {
          parts.push(
            `${noAirGapJobs.length} critical job(s) lack an offsite/air-gapped copy (${noAirGapJobs.map((j) => j.name).slice(0, 4).join(', ')})`
          );
        }
        findings.push({
          moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
          controlId: 'STORAGE-BACKUP-003',
          title: 'Critical Backup Jobs Missing Immutable or Air-Gapped Secondary Copies',
          severity: nonImmutableJobs.length > 0 ? 'High' : 'Medium',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Evaluated ${criticalJobs.length} critical backup job(s) on ${targetLabel}: ${parts.join('; ')}.`,
          riskAndImpact:
            'Single-site or non-immutable backup jobs violate 3-2-1-1-0 resilience, exposing workloads to site-wide destruction or credential compromise.',
          remediationGuidance:
            'Configure immutable secondary backup copy / replication jobs to logically air-gapped vaults or cross-account WORM object storage, and document RPO/RTO targets.',
          benchmarkMapping: ['NIST SP 800-209', 'CISA 3-2-1-1-0 Backup Rule'],
        });
      } else if (missingRpoRto) {
        findings.push({
          moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
          controlId: 'STORAGE-BACKUP-003',
          title: 'Backup Jobs Report Immutable/Offsite Copies, but RPO/RTO Targets Omitted',
          severity: 'Low',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `Critical jobs on ${targetLabel} report immutable and offsite/air-gap copy targets, but RPO/RTO policy thresholds were omitted for one or more critical jobs.`,
          riskAndImpact:
            'Unrecorded RPO/RTO targets prevent deterministic validation that backup schedules meet business continuity SLAs.',
          remediationGuidance:
            'Record RPO/RTO SLA policies per critical workload tier in backup job metadata.',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      } else {
        findings.push({
          moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
          controlId: 'STORAGE-BACKUP-003',
          title: `Backup Jobs Configured with Immutable Copies, Air-Gap/Offsite Tier & RPO/RTO (${criticalJobs.length} Critical)`,
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `All ${criticalJobs.length} critical backup job(s) on ${targetLabel} target immutable repositories, maintain air-gap/offsite copies, and specify RPO/RTO schedules (metadata only).`,
          riskAndImpact:
            'Multi-copy immutable topology aligns with 3-2-1-1-0 resilience expectations.',
          remediationGuidance:
            'Verify replication lag metrics and offline vault capacity regularly.',
          benchmarkMapping: ['CISA 3-2-1-1-0 Backup Rule'],
        });
      }
    }

    // STORAGE-BACKUP-004: Separation of Backup Administration from Production Administration
    if (
      section.dedicatedBackupCredentialsIsolatedFromProdAd === null &&
      section.storageAndBackupAdminsSeparated === null
    ) {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-004',
        title: 'Insufficient Evidence for Backup vs Production Admin Separation',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `Offline metadata for ${targetLabel} omitted dedicatedBackupCredentialsIsolatedFromProdAd and storageAndBackupAdminsSeparated.`,
        riskAndImpact:
          'Domain-joined backup servers or shared production AD Domain Admin credentials expose backup consoles directly to Active Directory lateral movement.',
        remediationGuidance:
          'Export isolation flags confirming whether backup consoles and storage hosts use dedicated non-AD / separate security realm credentials.',
        benchmarkMapping: ['CISA Ransomware Guide', 'NIST SP 800-209'],
      });
    } else if (
      section.dedicatedBackupCredentialsIsolatedFromProdAd === false ||
      section.storageAndBackupAdminsSeparated === false
    ) {
      const reasons: string[] = [];
      if (section.dedicatedBackupCredentialsIsolatedFromProdAd === false) {
        reasons.push('backup infrastructure shares authentication/credentials with production Active Directory');
      }
      if (section.storageAndBackupAdminsSeparated === false) {
        reasons.push('same administrators manage both production workloads and immutable backup vaults');
      }
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-004',
        title: 'Backup Administration Not Isolated from Production Domain / Workload Admins',
        severity: 'High',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Administrative isolation metadata for ${targetLabel} reports: ${reasons.join('; ')}.`,
        riskAndImpact:
          'When Domain Admins or production sysadmins control backup infrastructure, a single AD breach simultaneously compromises production hosts and backup planes.',
        remediationGuidance:
          'Remove backup servers/repositories from the production AD domain, enforce dedicated hardened identity realms, and separate backup vault operators from production server administrators.',
        benchmarkMapping: ['CISA Ransomware Guide', 'NIST SP 800-209'],
      });
    } else if (
      section.dedicatedBackupCredentialsIsolatedFromProdAd === null ||
      section.storageAndBackupAdminsSeparated === null
    ) {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-004',
        title: 'Backup Administrative Separation Partially Documented',
        severity: 'Low',
        confidence: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `One isolation flag is confirmed true on ${targetLabel}, while another (dedicatedBackupCredentialsIsolatedFromProdAd=${String(section.dedicatedBackupCredentialsIsolatedFromProdAd)}, storageAndBackupAdminsSeparated=${String(section.storageAndBackupAdminsSeparated)}) was omitted.`,
        riskAndImpact:
          'Partial role-separation metadata leaves ambiguity over credential blast radius between production and backup tiers.',
        remediationGuidance:
          'Document both AD isolation and distinct role-owner separation in offline metadata.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-004',
        title: 'Backup Administration Isolated from Production AD & Workload Operators (Metadata)',
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Metadata for ${targetLabel} indicates backup credentials are isolated from production Active Directory and backup/storage admins are separated from production workload administrators.`,
        riskAndImpact:
          'Isolating backup control planes prevents production Domain Admin compromise from automatically granting backup management access.',
        remediationGuidance:
          'Audit firewall segmentation and separate identity realm memberships on an ongoing basis.',
        benchmarkMapping: ['CISA Ransomware Guide', 'NIST SP 800-209'],
      });
    }

    // STORAGE-BACKUP-005: Recovery Testing Configuration & Recorded Test Metadata
    const rt = section.recoveryTesting;
    if (!rt) {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-005',
        title: 'Insufficient Evidence for Backup Recovery Testing & Verification Metadata',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.backupImmutability.recoveryTesting was omitted for ${targetLabel}. Automated recovery testing and restore drill recency cannot be assessed.`,
        riskAndImpact:
          'Untested backups frequently fail during real disaster recovery due to corrupt chains, missing keys, or dependency mismatches.',
        remediationGuidance:
          'Enable automated backup verification (e.g., SureBackup / isolated sandbox restore checks) and export recoveryTesting metadata.',
        benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
      });
    } else if (rt.lastTestResult === 'failed' || rt.automatedRestoreVerificationConfigured === false) {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-005',
        title: 'Automated Restore Verification Disabled or Last Recovery Test Failed',
        severity: rt.lastTestResult === 'failed' ? 'High' : 'Medium',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Recovery test metadata for ${targetLabel} reports automatedRestoreVerificationConfigured=${String(rt.automatedRestoreVerificationConfigured)}, lastTestResult=${String(rt.lastTestResult)}, lastTestAgeDays=${String(rt.lastTestAgeDays)}.`,
        riskAndImpact:
          'Failed or unconfigured recovery drills leave silent backup corruption undetected until crisis restoration is attempted.',
        remediationGuidance:
          'Investigate and remediate failed restore tests, configure recurring automated sandbox recovery checks, and verify Tier-1 application boot.',
        benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
      });
    } else if (
      rt.lastTestAgeDays === null ||
      rt.lastTestAgeDays > 90 ||
      rt.lastTestResult === 'warning' ||
      rt.lastTestResult === 'unknown' ||
      rt.lastTestResult === null
    ) {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-005',
        title: 'Recorded Recovery Test Overdue (> 90 Days) or Status Incomplete',
        severity: 'Medium',
        confidence: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: rt.lastTestAgeDays === null ? 'partial' : quality,
        technicalExplanation: `Automated verification is configured on ${targetLabel}, but lastTestAgeDays=${String(rt.lastTestAgeDays)} and lastTestResult=${String(rt.lastTestResult)}.`,
        riskAndImpact:
          'Stale recovery test records (> 90 days) may not reflect recent schema, key, or workload changes.',
        remediationGuidance:
          'Execute and record an isolated recovery drill within every 30–90 day cycle.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-005',
        title: `Recovery Testing Configured with Recent Recorded Pass (${rt.lastTestAgeDays}d Ago)`,
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Metadata for ${targetLabel} records automated restore verification enabled with lastTestResult='${rt.lastTestResult}' (${rt.lastTestAgeDays} day(s) ago).`,
        riskAndImpact:
          'Routine restore verification reduces recovery surprises during incident response.',
        remediationGuidance:
          'Continue periodic end-to-end disaster recovery drills in an isolated network.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    }

    // STORAGE-BACKUP-006: Configured Immutability vs Runtime Deletion Resistance & Recoverability Boundary
    const runtimeVerified =
      section.runtimeDeletionResistanceVerified === true &&
      section.runtimeRestoreVerified === true &&
      scope?.runtimeEnforcementVerified === true;

    if (!runtimeVerified) {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-006',
        title: 'Offline Policy Metadata Does Not Independently Verify Deletion Resistance or Recoverability',
        severity: 'Low',
        confidence: 'High',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Offline configuration metadata for ${targetLabel} cannot independently prove backups are ransomware-proof, tamper-free, or end-to-end recoverable in production (runtimeDeletionResistanceVerified=${String(section.runtimeDeletionResistanceVerified)}, runtimeRestoreVerified=${String(section.runtimeRestoreVerified)}, scope.runtimeEnforcementVerified=${String(scope?.runtimeEnforcementVerified ?? false)}).`,
        riskAndImpact:
          'Physical root console access, cloud root account takeover, NTP manipulation, or broken encryption-key escrow can still defeat static configuration policies.',
        remediationGuidance:
          'Treat WORM flags as configuration baseline evidence only; validate actual deletion resistance via out-of-band penetration testing and full bare-metal / clean-room restore exercises.',
        benchmarkMapping: ['NIST SP 800-209', 'CISA Ransomware Guide'],
      });
    } else {
      findings.push({
        moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        controlId: 'STORAGE-BACKUP-006',
        title: 'Immutability Policies Paired with Independently Verified Deletion & Restore Provenance',
        severity: 'Informational',
        confidence: 'Medium',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Bundle provenance for ${targetLabel} indicates independently verified deletion resistance and restoration testing alongside offline configuration metadata.`,
        riskAndImpact:
          'Combining immutable storage configurations with independent clean-room restoration checks provides high confidence in recovery readiness.',
        remediationGuidance:
          'Re-run out-of-band recovery drills whenever backup architectures or KMS keys rotate.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    }

    return findings;
  },
};
