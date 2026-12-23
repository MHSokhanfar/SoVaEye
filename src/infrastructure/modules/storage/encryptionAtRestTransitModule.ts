import type {
  AssessmentControlFindingDraft,
  AssessmentEvidenceQuality,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_ENCRYPTION_VOLUMES,
  MAX_TLS_ENDPOINTS,
  buildStorageBackupSectionEvidence,
  checkStorageTargetScopeMatch,
  parseAndValidateStorageBackupOfflineBundle,
  type StorageBundleScopeMetadata,
  type StorageTargetMetadata,
} from './bundleSchema.ts';

export const STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID = 'storage_encryption_at_rest_transit';
export const STORAGE_ENCRYPTION_STATE_EVIDENCE_ID = 'storage_encryption_state';

export interface NormalizedEncryptedVolumeRecord {
  readonly name: string;
  readonly assetType: 'volume' | 'aggregate' | 'repository' | 'snapshot_tier' | 'lun';
  readonly encryptionAtRestEnabled: boolean;
  readonly encryptionAlgorithm: string | null;
  readonly keyManagementType: 'external_kmip' | 'cloud_kms_cmek' | 'onboard_key_manager' | 'none' | 'unknown';
}

export interface NormalizedStorageTlsEndpoint {
  readonly name: string;
  readonly channel: 'replication' | 'management_api' | 'kmip' | 'backup_transport' | 'other';
  readonly tlsEnabled: boolean;
  readonly minimumTlsVersion: string | null;
  readonly weakCipherSuitesEnabled: boolean | null;
  readonly certificateVerificationEnabled: boolean | null;
}

export interface NormalizedStorageEncryptionEvidence {
  readonly status: string;
  readonly inventoryComplete: boolean | null;
  readonly volumes: readonly NormalizedEncryptedVolumeRecord[] | null;
  readonly backupArchiveEncryptionEnabled: boolean | null;
  readonly snapshotEncryptionEnabled: boolean | null;
  readonly externalKmsConfigured: boolean | null;
  readonly kmsProviderType: 'external_kmip' | 'cloud_kms_cmek' | 'onboard_key_manager' | 'none' | 'unknown';
  readonly keyAccessSeparatedFromVolumeAdmins: boolean | null;
  readonly keyVaultOrKmipHaEnabled: boolean | null;
  readonly keyRotationEnabled: boolean | null;
  readonly keyRotationPolicyDays: number | null;
  readonly lastKeyRotationAgeDays: number | null;
  readonly keyMaterialExcluded: boolean | null;
  readonly replicationTlsEnabled: boolean | null;
  readonly managementTlsEnabled: boolean | null;
  readonly kmipTlsEnabled: boolean | null;
  readonly tlsEndpoints: readonly NormalizedStorageTlsEndpoint[] | null;
  readonly runtimeCryptoEffectivenessVerified: boolean | null;
  readonly entriesTruncated: boolean;
}

const WEAK_ALGORITHMS = new Set(['none', 'des', '3des', 'rc4', 'blowfish', 'aes-128-ecb', 'ecb']);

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

function normalizeAssetType(
  raw: unknown
): 'volume' | 'aggregate' | 'repository' | 'snapshot_tier' | 'lun' {
  const s = typeof raw === 'string' ? raw.trim().toLowerCase().replace(/[\s-]+/g, '_') : '';
  if (s === 'aggregate' || s === 'pool') return 'aggregate';
  if (s === 'repository' || s === 'backup_repository' || s === 'vault') return 'repository';
  if (s === 'snapshot_tier' || s === 'snapshot') return 'snapshot_tier';
  if (s === 'lun') return 'lun';
  return 'volume';
}

function normalizeKeyManagementType(
  raw: unknown
): 'external_kmip' | 'cloud_kms_cmek' | 'onboard_key_manager' | 'none' | 'unknown' {
  const s = typeof raw === 'string' ? raw.trim().toLowerCase().replace(/[\s-]+/g, '_') : '';
  if (s === 'external_kmip' || s === 'kmip' || s === 'hsm') return 'external_kmip';
  if (s === 'cloud_kms_cmek' || s === 'cmek' || s === 'kms' || s === 'byok') {
    return 'cloud_kms_cmek';
  }
  if (s === 'onboard_key_manager' || s === 'onboard' || s === 'local_okm' || s === 'internal') {
    return 'onboard_key_manager';
  }
  if (s === 'none' || s === 'disabled') return 'none';
  return 'unknown';
}

function normalizeTlsChannel(
  raw: unknown
): 'replication' | 'management_api' | 'kmip' | 'backup_transport' | 'other' {
  const s = typeof raw === 'string' ? raw.trim().toLowerCase().replace(/[\s-]+/g, '_') : '';
  if (s === 'replication' || s === 'snapmirror' || s === 'async_replication') return 'replication';
  if (s === 'management_api' || s === 'management' || s === 'https_mgmt') return 'management_api';
  if (s === 'kmip') return 'kmip';
  if (s === 'backup_transport' || s === 'transport' || s === 'data_mover') {
    return 'backup_transport';
  }
  return 'other';
}

function isWeakTlsVersion(raw: string | null): boolean {
  if (!raw) return false;
  const v = raw.trim().toLowerCase().replace(/[^a-z0-9]/g, '');
  return (
    v === 'ssl' ||
    v === 'sslv2' ||
    v === 'sslv3' ||
    v === 'tls10' ||
    v === 'tlsv10' ||
    v === 'tls1' ||
    v === 'tls11' ||
    v === 'tlsv11'
  );
}

function normalizeEncryptionSection(
  raw: Record<string, unknown>
): NormalizedStorageEncryptionEvidence {
  const status = asNullableStr(raw.status, 32)?.toLowerCase() ?? 'ok';
  const inventoryComplete = asNullableBool(raw.inventoryComplete);
  let truncated = raw.entriesTruncated === true;

  let volumes: NormalizedEncryptedVolumeRecord[] | null = null;
  if (Array.isArray(raw.volumes)) {
    if (raw.volumes.length > MAX_ENCRYPTION_VOLUMES) truncated = true;
    volumes = raw.volumes
      .slice(0, MAX_ENCRYPTION_VOLUMES)
      .filter((v): v is Record<string, unknown> => Boolean(v && typeof v === 'object'))
      .map((v, idx) => ({
        name: asNullableStr(v.name, 128) ?? `volume-${idx + 1}`,
        assetType: normalizeAssetType(v.assetType),
        encryptionAtRestEnabled: v.encryptionAtRestEnabled === true,
        encryptionAlgorithm: asNullableStr(v.encryptionAlgorithm, 64),
        keyManagementType: normalizeKeyManagementType(v.keyManagementType),
      }));
  }

  let tlsEndpoints: NormalizedStorageTlsEndpoint[] | null = null;
  if (Array.isArray(raw.tlsEndpoints)) {
    if (raw.tlsEndpoints.length > MAX_TLS_ENDPOINTS) truncated = true;
    tlsEndpoints = raw.tlsEndpoints
      .slice(0, MAX_TLS_ENDPOINTS)
      .filter((t): t is Record<string, unknown> => Boolean(t && typeof t === 'object'))
      .map((t, idx) => ({
        name: asNullableStr(t.name, 128) ?? `endpoint-${idx + 1}`,
        channel: normalizeTlsChannel(t.channel),
        tlsEnabled: t.tlsEnabled === true,
        minimumTlsVersion: asNullableStr(t.minimumTlsVersion, 32),
        weakCipherSuitesEnabled: asNullableBool(t.weakCipherSuitesEnabled),
        certificateVerificationEnabled: asNullableBool(t.certificateVerificationEnabled),
      }));
  }

  return {
    status,
    inventoryComplete,
    volumes,
    backupArchiveEncryptionEnabled: asNullableBool(raw.backupArchiveEncryptionEnabled),
    snapshotEncryptionEnabled: asNullableBool(raw.snapshotEncryptionEnabled),
    externalKmsConfigured: asNullableBool(raw.externalKmsConfigured),
    kmsProviderType: normalizeKeyManagementType(raw.kmsProviderType ?? raw.keyManagementType),
    keyAccessSeparatedFromVolumeAdmins: asNullableBool(raw.keyAccessSeparatedFromVolumeAdmins),
    keyVaultOrKmipHaEnabled: asNullableBool(raw.keyVaultOrKmipHaEnabled),
    keyRotationEnabled: asNullableBool(raw.keyRotationEnabled),
    keyRotationPolicyDays: asNullableNonNegInt(raw.keyRotationPolicyDays),
    lastKeyRotationAgeDays: asNullableNonNegInt(raw.lastKeyRotationAgeDays),
    keyMaterialExcluded: asNullableBool(raw.keyMaterialExcluded),
    replicationTlsEnabled: asNullableBool(raw.replicationTlsEnabled),
    managementTlsEnabled: asNullableBool(raw.managementTlsEnabled),
    kmipTlsEnabled: asNullableBool(raw.kmipTlsEnabled),
    tlsEndpoints,
    runtimeCryptoEffectivenessVerified: asNullableBool(raw.runtimeCryptoEffectivenessVerified),
    entriesTruncated: truncated,
  };
}

function resolveRequireExternalKms(settings: Readonly<Record<string, unknown>>): boolean {
  return settings.requireExternalKms === true;
}

function resolveMaxKeyRotationAgeDays(settings: Readonly<Record<string, unknown>>): number {
  const raw = settings.maxKeyRotationAgeDays;
  if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 30 && raw <= 1095) {
    return Math.floor(raw);
  }
  return 365;
}

export const storageEncryptionAtRestTransitModule: ExecutableAssessmentModule = {
  id: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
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
            evidenceId: STORAGE_ENCRYPTION_STATE_EVIDENCE_ID,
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

    const rawSection = parsed.bundle.modules.encryption;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_STORAGE_ENCRYPTION_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Storage & Backup bundle does not contain a modules.encryption section required for storage_encryption_at_rest_transit.',
            evidenceId: STORAGE_ENCRYPTION_STATE_EVIDENCE_ID,
            recoverable: false,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const normalized = normalizeEncryptionSection(rawSection as Record<string, unknown>);
    const built = buildStorageBackupSectionEvidence({
      context,
      bundle: parsed.bundle,
      moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
      evidenceType: STORAGE_ENCRYPTION_STATE_EVIDENCE_ID,
      evidenceSource: 'offline_bundle',
      sectionKey: 'encryption',
      normalizedData: { section: normalized },
      scopeMismatch: scopeMatch,
    });

    return {
      evidence: [...built.evidence],
      providedEvidenceSpecIds:
        built.evidence.length > 0 ? [STORAGE_ENCRYPTION_STATE_EVIDENCE_ID] : [],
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
        missingRequiredEvidenceIds: [STORAGE_ENCRYPTION_STATE_EVIDENCE_ID],
        errors:
          batch.errors.length > 0
            ? batch.errors
            : [
                {
                  code: 'MISSING_REQUIRED_EVIDENCE',
                  stage: 'evidence_validation',
                  message:
                    'Required storage & backup encryption metadata (modules.encryption) is missing or failed validation.',
                  evidenceId: STORAGE_ENCRYPTION_STATE_EVIDENCE_ID,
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
      section?: NormalizedStorageEncryptionEvidence;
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
    const requireExternalKms = resolveRequireExternalKms(context.moduleSettings);
    const maxKeyRotDays = resolveMaxKeyRotationAgeDays(context.moduleSettings);
    const findings: AssessmentControlFindingDraft[] = [];

    if (section.status === 'not_applicable') {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-000',
        title: 'Storage Encryption Posture Metadata Marked Not Applicable',
        severity: 'Informational',
        confidence: 'Medium',
        resultStatus: 'not_applicable',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `modules.encryption was explicitly marked not_applicable for ${targetLabel}. No cryptographic compliance was inferred.`,
        riskAndImpact: 'Confirm storage encryption controls are tracked elsewhere if persistent data is stored.',
        remediationGuidance:
          'Export read-only volume encryption, KMS/KMIP, and TLS metadata without exporting any key material.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
      return findings;
    }

    if (section.status === 'unavailable' || section.status === 'error') {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-000',
        title: 'Storage & Backup Encryption Metadata Unavailable in Offline Bundle',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'missing',
        technicalExplanation: `modules.encryption reported status '${section.status}' for ${targetLabel}. Missing encryption posture metadata never produces PASS.`,
        riskAndImpact:
          'Unencrypted LUNs, missing backup archive encryption, or legacy TLS transport cannot be ruled out.',
        remediationGuidance:
          'Collect read-only volume encryption, KMIP, and TLS endpoint metadata and re-import the bundle.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
      return findings;
    }

    // STORAGE-ENC-000: Export Completeness & Secret-Free Boundary
    findings.push({
      moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
      controlId: 'STORAGE-ENC-000',
      title: stale
        ? `Storage Encryption Metadata Evaluated (${content.ageHours ?? 'unknown'}h old — Stale Export)`
        : `Storage Encryption Configuration Metadata Evaluated for ${targetLabel}`,
      severity: stale ? 'Low' : 'Informational',
      confidence: stale || section.inventoryComplete !== true ? 'Medium' : 'High',
      resultStatus:
        stale || section.inventoryComplete !== true || section.entriesTruncated ? 'warning' : 'pass',
      evidenceReferences: evidenceRefs,
      evidenceSource: schemaRef,
      evidenceQuality: stale || section.inventoryComplete !== true ? 'partial' : 'verified',
      technicalExplanation: `Evaluated modules.encryption metadata for ${targetLabel} (keyMaterialExcluded=${String(section.keyMaterialExcluded)}, stale=${String(stale)}, inventoryComplete=${String(section.inventoryComplete)}, requireExternalKms=${String(requireExternalKms)}, maxKeyRotationAgeDays=${maxKeyRotDays}).`,
      riskAndImpact:
        'Stale or truncated storage inventories may miss newly created unencrypted volumes or legacy TLS listeners.',
      remediationGuidance:
        'Refresh offline encryption metadata exports periodically without ever including key material.',
      benchmarkMapping: ['NIST SP 800-209'],
    });

    // STORAGE-ENC-001: Volume / Aggregate / Backup Archive Encryption-at-Rest
    const volumes = section.volumes;
    if (volumes === null && section.backupArchiveEncryptionEnabled === null) {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-001',
        title: 'Insufficient Evidence for Encryption-at-Rest Across Volumes & Archives',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.encryption.volumes and backupArchiveEncryptionEnabled were omitted for ${targetLabel}.`,
        riskAndImpact:
          'Unencrypted drives, snapshots, or backup archives expose data-at-rest if media is retired, stolen, or improperly decommissioned.',
        remediationGuidance:
          'Export encryptionAtRestEnabled and encryptionAlgorithm metadata for all volumes, repositories, and backup archives.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else if (volumes && volumes.length === 0 && section.backupArchiveEncryptionEnabled === null) {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-001',
        title: 'Empty Volume Inventory Without Archive Encryption Metadata',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `modules.encryption.volumes is empty and backupArchiveEncryptionEnabled was omitted on ${targetLabel}.`,
        riskAndImpact: 'Encryption-at-rest coverage cannot be verified without storage asset records.',
        remediationGuidance: 'Verify storage inventory collection permissions and re-export.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else {
      const volList = volumes ?? [];
      const unencryptedVols = volList.filter((v) => !v.encryptionAtRestEnabled);
      const weakAlgoVols = volList.filter(
        (v) =>
          v.encryptionAtRestEnabled &&
          v.encryptionAlgorithm &&
          WEAK_ALGORITHMS.has(v.encryptionAlgorithm.toLowerCase())
      );

      if (
        unencryptedVols.length > 0 ||
        weakAlgoVols.length > 0 ||
        section.backupArchiveEncryptionEnabled === false ||
        section.snapshotEncryptionEnabled === false
      ) {
        const issues: string[] = [];
        if (unencryptedVols.length > 0) {
          issues.push(
            `${unencryptedVols.length}/${volList.length} volume/repo asset(s) unencrypted (${unencryptedVols.map((v) => v.name).slice(0, 5).join(', ')})`
          );
        }
        if (weakAlgoVols.length > 0) {
          issues.push(
            `weak cipher configured (${weakAlgoVols.map((v) => `${v.name}=${v.encryptionAlgorithm}`).slice(0, 4).join(', ')})`
          );
        }
        if (section.backupArchiveEncryptionEnabled === false) {
          issues.push('backup archive payload encryption disabled');
        }
        if (section.snapshotEncryptionEnabled === false) {
          issues.push('snapshot encryption disabled');
        }
        findings.push({
          moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
          controlId: 'STORAGE-ENC-001',
          title: 'Storage Encryption-at-Rest or Backup Archive Encryption Gaps Detected',
          severity: unencryptedVols.length > 0 || section.backupArchiveEncryptionEnabled === false ? 'High' : 'Medium',
          confidence: 'High',
          resultStatus: 'fail',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `Encryption-at-rest inspection on ${targetLabel}: ${issues.join('; ')}.`,
          riskAndImpact:
            'Unencrypted disks, aggregates, snapshots, or backup files risk data exposure during physical drive RMA, theft, or backup repository leakage.',
          remediationGuidance:
            'Enable AES-256 encryption across all storage volumes/aggregates, snapshots, and backup archives.',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      } else if (section.backupArchiveEncryptionEnabled === null || section.snapshotEncryptionEnabled === null) {
        findings.push({
          moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
          controlId: 'STORAGE-ENC-001',
          title: 'Volume Encryption Enabled, but Archive/Snapshot Encryption Partially Omitted',
          severity: 'Low',
          confidence: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: 'partial',
          technicalExplanation: `Evaluated volumes on ${targetLabel} report encryption enabled, but backupArchiveEncryptionEnabled=${String(section.backupArchiveEncryptionEnabled)} or snapshotEncryptionEnabled=${String(section.snapshotEncryptionEnabled)} was omitted.`,
          riskAndImpact:
            'Archive copies or snapshot tiers may rely on different encryption policies than primary volumes.',
          remediationGuidance:
            'Explicitly verify and export backupArchiveEncryptionEnabled and snapshotEncryptionEnabled metadata.',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      } else {
        findings.push({
          moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
          controlId: 'STORAGE-ENC-001',
          title: `AES Encryption-at-Rest Configured Across Volumes, Snapshots & Archives (${volList.length} Assets)`,
          severity: 'Informational',
          confidence: 'High',
          resultStatus: 'pass',
          evidenceReferences: evidenceRefs,
          evidenceSource: schemaRef,
          evidenceQuality: quality,
          technicalExplanation: `All ${volList.length} reported storage/repository asset(s), snapshots, and backup archives on ${targetLabel} specify encryption-at-rest enabled (configuration metadata only).`,
          riskAndImpact:
            'Comprehensive encryption-at-rest limits data disclosure from retired or compromised physical media.',
          remediationGuidance:
            'Ensure newly provisioned volumes inherit encrypted storage policies by default.',
          benchmarkMapping: ['NIST SP 800-209'],
        });
      }
    }

    // STORAGE-ENC-002: External KMS / KMIP Integration & Key-Admin Separation
    if (
      section.externalKmsConfigured === null &&
      section.kmsProviderType === 'unknown' &&
      section.keyAccessSeparatedFromVolumeAdmins === null
    ) {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-002',
        title: 'Insufficient Evidence for External KMS / KMIP & Key Separation Posture',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `KMS/KMIP provider type and key-access separation metadata were omitted for ${targetLabel}.`,
        riskAndImpact:
          'Without key management metadata, co-located keys stored on the appliance itself or shared admin access to keys and volumes cannot be ruled out.',
        remediationGuidance:
          'Export externalKmsConfigured, kmsProviderType, keyVaultOrKmipHaEnabled, and keyAccessSeparatedFromVolumeAdmins metadata.',
        benchmarkMapping: ['NIST SP 800-209', 'NIST SP 800-57'],
      });
    } else if (
      section.kmsProviderType === 'none' ||
      section.keyAccessSeparatedFromVolumeAdmins === false ||
      (requireExternalKms &&
        (section.externalKmsConfigured === false ||
          section.kmsProviderType === 'onboard_key_manager'))
    ) {
      const reasons: string[] = [];
      if (section.kmsProviderType === 'none') {
        reasons.push('no KMS/key manager configured');
      }
      if (section.keyAccessSeparatedFromVolumeAdmins === false) {
        reasons.push('volume administrators share privileges to export/control encryption keys');
      }
      if (
        requireExternalKms &&
        (section.externalKmsConfigured === false || section.kmsProviderType === 'onboard_key_manager')
      ) {
        reasons.push(
          `external KMS required (requireExternalKms=true), but found kmsProviderType='${section.kmsProviderType}'`
        );
      }
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-002',
        title: 'Key Management Isolation or External KMS/KMIP Requirement Failed',
        severity: 'High',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Key-management configuration for ${targetLabel}: ${reasons.join('; ')}.`,
        riskAndImpact:
          'Co-located onboard keys or unseparated key-admin rights allow a compromised array administrator or stolen chassis to decrypt all stored volumes.',
        remediationGuidance:
          'Integrate storage and backup systems with redundant external KMIP / Cloud KMS (CMEK) servers and enforce separation of duties between key custodians and volume admins.',
        benchmarkMapping: ['NIST SP 800-209', 'NIST SP 800-57'],
      });
    } else if (
      section.externalKmsConfigured === false ||
      section.kmsProviderType === 'onboard_key_manager' ||
      section.keyVaultOrKmipHaEnabled === false
    ) {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-002',
        title: 'Onboard Key Manager or Non-HA KMIP Configuration Increases Key Exposure Risk',
        severity: 'Medium',
        confidence: 'High',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Key management on ${targetLabel} reports externalKmsConfigured=${String(section.externalKmsConfigured)}, kmsProviderType='${section.kmsProviderType}', keyVaultOrKmipHaEnabled=${String(section.keyVaultOrKmipHaEnabled)}.`,
        riskAndImpact:
          'Onboard key managers weaken key escrow isolation compared to external HA KMIP clusters, and single-node KMIP risks storage unavailability during reboots.',
        remediationGuidance:
          'Deploy redundant external KMIP / enterprise KMS clusters with documented offline escrow recovery.',
        benchmarkMapping: ['NIST SP 800-209', 'NIST SP 800-57'],
      });
    } else {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-002',
        title: `External HA KMS / KMIP Key Management & Duty Separation Configured (${section.kmsProviderType})`,
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Metadata for ${targetLabel} confirms external HA KMS/KMIP integration ('${section.kmsProviderType}') with key access separated from volume administrators.`,
        riskAndImpact:
          'Externalized key custody prevents physical hardware theft from yielding cleartext storage access.',
        remediationGuidance:
          'Continue testing KMIP cluster failover and verify KMS audit logs independently.',
        benchmarkMapping: ['NIST SP 800-209', 'NIST SP 800-57'],
      });
    }

    // STORAGE-ENC-003: Key Rotation Policy & Age
    if (section.keyRotationEnabled === null && section.lastKeyRotationAgeDays === null) {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-003',
        title: 'Insufficient Evidence for Encryption Key Rotation Policy & Age',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `keyRotationEnabled and lastKeyRotationAgeDays were omitted for ${targetLabel}. Cryptographic key rotation compliance cannot be assumed.`,
        riskAndImpact:
          'Indefinitely reused KEK/DEK hierarchies increase exposure window if a historical key backup is ever compromised.',
        remediationGuidance:
          'Export keyRotationEnabled, keyRotationPolicyDays, and lastKeyRotationAgeDays metadata.',
        benchmarkMapping: ['NIST SP 800-57'],
      });
    } else if (
      section.keyRotationEnabled === false ||
      (section.lastKeyRotationAgeDays !== null && section.lastKeyRotationAgeDays > maxKeyRotDays)
    ) {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-003',
        title: 'Encryption Key Rotation Disabled or Key Age Exceeds Policy Threshold',
        severity: 'Medium',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Key rotation evaluation on ${targetLabel}: keyRotationEnabled=${String(section.keyRotationEnabled)}, lastKeyRotationAgeDays=${String(section.lastKeyRotationAgeDays)}, maxKeyRotationAgeDays=${maxKeyRotDays}.`,
        riskAndImpact:
          'Overdue or disabled key rotation prolongs the impact window of undetected key-escrow or backup-key exposure.',
        remediationGuidance: `Enable automated key-encryption-key (KEK) rotation with maximum age <= ${maxKeyRotDays} days.`,
        benchmarkMapping: ['NIST SP 800-57'],
      });
    } else if (section.lastKeyRotationAgeDays === null || section.keyRotationPolicyDays === null) {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-003',
        title: 'Key Rotation Enabled, but Rotation Interval or Last Rotation Age Omitted',
        severity: 'Low',
        confidence: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `keyRotationEnabled=true on ${targetLabel}, but keyRotationPolicyDays=${String(section.keyRotationPolicyDays)} or lastKeyRotationAgeDays=${String(section.lastKeyRotationAgeDays)} is incomplete.`,
        riskAndImpact:
          'Missing timestamps make it impossible to verify scheduled rotation jobs actually ran.',
        remediationGuidance:
          'Record key rotation interval and last completed rotation age in offline metadata.',
        benchmarkMapping: ['NIST SP 800-57'],
      });
    } else {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-003',
        title: `Key Rotation Policy Configured Within Threshold (${section.lastKeyRotationAgeDays}d <= ${maxKeyRotDays}d)`,
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Metadata for ${targetLabel} indicates key rotation enabled (policy=${section.keyRotationPolicyDays}d, lastRotated=${section.lastKeyRotationAgeDays}d ago).`,
        riskAndImpact: 'Periodic key rotation limits cryptographic key exposure lifetimes.',
        remediationGuidance: 'Retain audited key-version retirement records in your KMS.',
        benchmarkMapping: ['NIST SP 800-57'],
      });
    }

    // STORAGE-ENC-004: Encryption In-Transit (Replication, Management API & KMIP TLS 1.2+)
    const endpoints = section.tlsEndpoints ?? [];
    const noTlsEndpoints = endpoints.filter((e) => !e.tlsEnabled);
    const weakTlsEndpoints = endpoints.filter(
      (e) =>
        e.tlsEnabled &&
        (isWeakTlsVersion(e.minimumTlsVersion) ||
          e.weakCipherSuitesEnabled === true ||
          e.certificateVerificationEnabled === false)
    );

    if (
      section.replicationTlsEnabled === null &&
      section.managementTlsEnabled === null &&
      section.kmipTlsEnabled === null &&
      endpoints.length === 0
    ) {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-004',
        title: 'Insufficient Evidence for Storage In-Transit TLS & Replication Encryption',
        severity: 'Medium',
        confidence: 'Low',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `Replication TLS, management TLS, KMIP TLS, and tlsEndpoints metadata were omitted for ${targetLabel}.`,
        riskAndImpact:
          'Unencrypted replication links or deprecated TLS 1.0/1.1 APIs expose sensitive storage traffic and credentials in transit.',
        remediationGuidance:
          'Export replicationTlsEnabled, managementTlsEnabled, kmipTlsEnabled, and tlsEndpoints metadata.',
        benchmarkMapping: ['NIST SP 800-209', 'NIST SP 800-52r2'],
      });
    } else if (
      section.replicationTlsEnabled === false ||
      section.managementTlsEnabled === false ||
      section.kmipTlsEnabled === false ||
      noTlsEndpoints.length > 0 ||
      weakTlsEndpoints.length > 0
    ) {
      const issues: string[] = [];
      if (section.replicationTlsEnabled === false) issues.push('replication TLS disabled');
      if (section.managementTlsEnabled === false) issues.push('management API TLS disabled');
      if (section.kmipTlsEnabled === false) issues.push('KMIP mutual TLS disabled');
      if (noTlsEndpoints.length > 0) {
        issues.push(
          `plaintext endpoint(s): ${noTlsEndpoints.map((e) => `${e.name}(${e.channel})`).slice(0, 4).join(', ')}`
        );
      }
      if (weakTlsEndpoints.length > 0) {
        issues.push(
          `weak TLS/ciphers/cert-verify disabled on: ${weakTlsEndpoints.map((e) => `${e.name}[${e.minimumTlsVersion ?? 'unknown'}]`).slice(0, 4).join(', ')}`
        );
      }
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-004',
        title: 'Storage Replication, KMIP, or Management In-Transit Encryption Gaps Detected',
        severity:
          section.kmipTlsEnabled === false || noTlsEndpoints.length > 0 ? 'Critical' : 'High',
        confidence: 'High',
        resultStatus: 'fail',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `In-transit TLS analysis on ${targetLabel}: ${issues.join('; ')}.`,
        riskAndImpact:
          'Unencrypted replication or KMIP channels or legacy TLS 1.0/1.1 expose backup payloads, admin credentials, and wrapped keys on the wire.',
        remediationGuidance:
          'Enforce TLS 1.2/1.3 with strong AEAD ciphers and strict certificate validation across all replication, KMIP, backup transport, and management endpoints.',
        benchmarkMapping: ['NIST SP 800-209', 'NIST SP 800-52r2'],
      });
    } else if (
      section.replicationTlsEnabled === null ||
      section.managementTlsEnabled === null ||
      (section.externalKmsConfigured === true && section.kmipTlsEnabled === null)
    ) {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-004',
        title: 'In-Transit TLS Partially Verified Across Storage Channels',
        severity: 'Low',
        confidence: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: 'partial',
        technicalExplanation: `No unencrypted or weak TLS endpoints were reported on ${targetLabel}, but one or more channel TLS flags (replication=${String(section.replicationTlsEnabled)}, mgmt=${String(section.managementTlsEnabled)}, kmip=${String(section.kmipTlsEnabled)}) were omitted.`,
        riskAndImpact: 'Unreported channels cannot be assumed to enforce TLS 1.2+.',
        remediationGuidance:
          'Explicitly capture TLS flags and minimum TLS protocol versions across management, replication, and KMIP links.',
        benchmarkMapping: ['NIST SP 800-52r2'],
      });
    } else {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-004',
        title: `TLS 1.2+ Configured Across Management, Replication & KMIP Channels (${endpoints.length} Endpoints)`,
        severity: 'Informational',
        confidence: 'High',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Metadata for ${targetLabel} confirms TLS enabled on management, replication, and KMIP channels with strong protocol versions and certificate verification.`,
        riskAndImpact:
          'Authenticated TLS protects storage management, key requests, and offsite replication in transit.',
        remediationGuidance:
          'Monitor certificate expiration and disable TLS 1.0/1.1 across management gateways.',
        benchmarkMapping: ['NIST SP 800-209', 'NIST SP 800-52r2'],
      });
    }

    // STORAGE-ENC-005: Configured Cryptography vs Runtime Effectiveness Boundary
    const runtimeVerified =
      section.runtimeCryptoEffectivenessVerified === true &&
      scope?.runtimeEnforcementVerified === true;

    if (!runtimeVerified) {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-005',
        title: 'Offline Encryption Metadata Does Not Independently Verify Live Cryptographic Enforcement',
        severity: 'Low',
        confidence: 'High',
        resultStatus: 'warning',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Offline metadata for ${targetLabel} records encryption flags without inspecting key material or probing live handshakes (runtimeCryptoEffectivenessVerified=${String(section.runtimeCryptoEffectivenessVerified)}, scope.runtimeEnforcementVerified=${String(scope?.runtimeEnforcementVerified ?? false)}).`,
        riskAndImpact:
          'Static config flags do not confirm whether legacy pre-encryption blocks were re-keyed, whether TLS certs are trusted end-to-end, or whether KMIP mutual-TLS fails closed.',
        remediationGuidance:
          'Independently verify live TLS cipher handshakes via authorized network probes and validate full-volume re-encryption completion status.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    } else {
      findings.push({
        moduleId: STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        controlId: 'STORAGE-ENC-005',
        title: 'Storage Encryption Metadata Paired with Verified Live Cryptographic Posture',
        severity: 'Informational',
        confidence: 'Medium',
        resultStatus: 'pass',
        evidenceReferences: evidenceRefs,
        evidenceSource: schemaRef,
        evidenceQuality: quality,
        technicalExplanation: `Bundle provenance for ${targetLabel} indicates verified live cryptographic enforcement alongside sanitized configuration metadata.`,
        riskAndImpact: 'Combined metadata and runtime checks confirm encryption is active.',
        remediationGuidance: 'Continue periodic TLS and KMS key-health verification.',
        benchmarkMapping: ['NIST SP 800-209'],
      });
    }

    return findings;
  },
};
