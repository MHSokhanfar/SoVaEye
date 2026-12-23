import type {
  AssessmentCollectionError,
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  buildWindowsSectionEvidence,
  parseAndValidateWindowsOfflineBundle,
  type ValidatedWindowsBundleEnvelope,
} from './bundleSchema.ts';

export const WIN_BITLOCKER_MODULE_ID = 'win_bitlocker_volume_encryption';
export const WIN_BITLOCKER_EVIDENCE_ID = 'win_bitlocker_volumes';

const STRONG_XTS_METHODS = new Set(['xtsaes256', 'xtsaes128']);
const LEGACY_CBC_METHODS = new Set(['aes256', 'aes128', 'aes256diffuser', 'aes128diffuser']);
const TPM_PROTECTOR_TYPES = new Set(['tpm', 'tpmpin', 'tpmstartupkey', 'tpmpinstartupkey']);

interface NormalizedBitLockerVolume {
  readonly mountPoint: string;
  readonly volumeType: string;
  readonly volumeStatus: string;
  readonly protectionStatus: string;
  readonly encryptionMethod: string;
  readonly encryptionPercentage: number | null;
  readonly lockStatus: string;
  readonly keyProtectorTypes: readonly string[];
  readonly hasRecoveryPasswordProtector: boolean;
}

interface NormalizedBitLockerSection {
  readonly status: string;
  readonly bitlockerCmdletPresent: boolean;
  readonly volumes: readonly NormalizedBitLockerVolume[];
  readonly tpm: {
    readonly collected: boolean;
    readonly tpmPresent: boolean | null;
    readonly tpmReady: boolean | null;
    readonly tpmEnabled: boolean | null;
    readonly tpmActivated: boolean | null;
    readonly specVersion: string | null;
  };
  readonly secureBoot: {
    readonly collected: boolean;
    readonly supported: boolean | null;
    readonly enabled: boolean | null;
  };
}

function asStr(v: unknown, fallback = 'Unknown', maxLen = 64): string {
  return typeof v === 'string' && v.trim() ? v.trim().slice(0, maxLen) : fallback;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function normalizeBitLockerSection(raw: Record<string, unknown>): NormalizedBitLockerSection {
  const rawVolumes = Array.isArray(raw.volumes) ? raw.volumes : [];
  const volumes: NormalizedBitLockerVolume[] = rawVolumes
    .slice(0, 24)
    .filter((v): v is Record<string, unknown> => Boolean(v && typeof v === 'object'))
    .map((v) => {
      const protectorTypes = Array.isArray(v.keyProtectorTypes)
        ? v.keyProtectorTypes
            .slice(0, 16)
            .filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
            .map((t) => t.trim().slice(0, 48))
        : [];
      return {
        mountPoint: asStr(v.mountPoint, '?', 32),
        volumeType: asStr(v.volumeType, 'Unknown', 32),
        volumeStatus: asStr(v.volumeStatus, 'Unknown', 40),
        protectionStatus: asStr(v.protectionStatus, 'Unknown', 32),
        encryptionMethod: asStr(v.encryptionMethod, 'Unknown', 40),
        encryptionPercentage: asNullableInt(v.encryptionPercentage),
        lockStatus: asStr(v.lockStatus, 'Unknown', 32),
        keyProtectorTypes: protectorTypes,
        hasRecoveryPasswordProtector:
          typeof v.hasRecoveryPasswordProtector === 'boolean'
            ? v.hasRecoveryPasswordProtector
            : protectorTypes.some((t) => t.toLowerCase() === 'recoverypassword'),
      };
    });

  const rawTpm =
    raw.tpm && typeof raw.tpm === 'object' && !Array.isArray(raw.tpm)
      ? (raw.tpm as Record<string, unknown>)
      : {};
  const rawSb =
    raw.secureBoot && typeof raw.secureBoot === 'object' && !Array.isArray(raw.secureBoot)
      ? (raw.secureBoot as Record<string, unknown>)
      : {};

  return {
    status: asStr(raw.status, 'ok', 32),
    bitlockerCmdletPresent: Boolean(raw.bitlockerCmdletPresent),
    volumes,
    tpm: {
      collected: Boolean(rawTpm.collected),
      tpmPresent: asNullableBool(rawTpm.tpmPresent),
      tpmReady: asNullableBool(rawTpm.tpmReady),
      tpmEnabled: asNullableBool(rawTpm.tpmEnabled),
      tpmActivated: asNullableBool(rawTpm.tpmActivated),
      specVersion:
        typeof rawTpm.specVersion === 'string' && rawTpm.specVersion.trim()
          ? rawTpm.specVersion.trim().slice(0, 32)
          : null,
    },
    secureBoot: {
      collected: Boolean(rawSb.collected),
      supported: asNullableBool(rawSb.supported),
      enabled: asNullableBool(rawSb.enabled),
    },
  };
}

export const windowsBitlockerVolumeEncryptionModule: ExecutableAssessmentModule = {
  id: WIN_BITLOCKER_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateWindowsOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: WIN_BITLOCKER_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedWindowsBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.bitlocker;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_BITLOCKER_SECTION',
            stage: 'evidence_collection',
            message:
              'Windows offline evidence bundle does not contain a modules.bitlocker section.',
            evidenceId: WIN_BITLOCKER_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildWindowsSectionEvidence({
      context,
      bundle,
      evidenceType: WIN_BITLOCKER_EVIDENCE_ID,
      sectionName: 'bitlocker',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [WIN_BITLOCKER_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const errors: AssessmentCollectionError[] = [];
    const ev = batch.evidence.find((e) => e.evidenceType === WIN_BITLOCKER_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [WIN_BITLOCKER_EVIDENCE_ID],
        errors,
      };
    }
    return {
      valid: true,
      normalizedEvidence: [ev],
      missingRequiredEvidenceIds: [],
      errors,
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch
  ): Promise<AssessmentControlFindingDraft[]> {
    const ev = validated.normalizedEvidence.find((e) => e.evidenceType === WIN_BITLOCKER_EVIDENCE_ID);
    if (!ev) return [];

    const content = ev.content as Record<string, unknown>;
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours ?? 0);
    const host = (content.host ?? {}) as { hostnameIdentifier?: string; productType?: string };
    const bundleErrors = Array.isArray(content.bundleErrors)
      ? (content.bundleErrors as Array<{ code?: string; item?: string; message?: string }>)
      : [];
    const section = normalizeBitLockerSection(content.section as Record<string, unknown>);

    const evId = ev.evidenceId;
    const evSource = `${String(ev.sourceMetadata?.filename ?? 'windows-bundle.json')} :: modules.bitlocker`;
    const findings: AssessmentControlFindingDraft[] = [];

    // WIN-BL-000: Stale bundle check
    if (stale) {
      findings.push({
        moduleId: WIN_BITLOCKER_MODULE_ID,
        controlId: 'WIN-BL-000',
        title: `Offline Windows Evidence Bundle Is Stale (${ageHours}h Old)`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: collectedAt`,
        technicalExplanation: `The Windows evidence bundle for '${host.hostnameIdentifier ?? 'unknown'}' was collected at ${ev.collectedAt} (${ageHours} hours ago, exceeding the 168-hour freshness threshold).`,
        riskAndImpact:
          'BitLocker protection status or volume encryption posture may have changed since the offline snapshot was exported.',
        remediationGuidance:
          'Re-run collectors/windows/sovaeye-windows-collector.ps1 to capture a fresh read-only BitLocker and TPM snapshot.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    }

    // WIN-BL-001: Volume encryption & protection state
    const bitlockerFailed = bundleErrors.some((e) => e.code === 'BITLOCKER_QUERY_FAILED');
    const contradictoryVolumes: string[] = [];
    const unencryptedVolumes: string[] = [];
    const suspendedVolumes: string[] = [];
    const inProgressVolumes: string[] = [];
    const encryptedProtectedVolumes: NormalizedBitLockerVolume[] = [];

    if (!section.bitlockerCmdletPresent) {
      findings.push({
        moduleId: WIN_BITLOCKER_MODULE_ID,
        controlId: 'WIN-BL-001',
        title: 'BitLocker Cmdlet Unavailable — Volume Encryption Not Assessed',
        severity: 'Informational',
        resultStatus: 'collection_error',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: bitlockerCmdletPresent`,
        technicalExplanation:
          'Get-BitLockerVolume was unavailable on the target host (on Windows Server, the BitLocker Drive Encryption feature may not be installed, or collector lacked privileges). Volume encryption is NEVER treated as PASS.',
        riskAndImpact: 'At-rest disk encryption status could not be verified from host telemetry.',
        remediationGuidance:
          'Install the BitLocker feature (or audit underlying SAN/hypervisor encryption separately) and re-run the collector with elevated read-only privileges.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    } else if (section.volumes.length === 0) {
      findings.push({
        moduleId: WIN_BITLOCKER_MODULE_ID,
        controlId: 'WIN-BL-001',
        title: bitlockerFailed
          ? 'BitLocker Volume Query Failed'
          : 'No BitLocker Volumes Present in Evidence',
        severity: 'Informational',
        resultStatus: bitlockerFailed ? 'collection_error' : 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: volumes`,
        technicalExplanation: bitlockerFailed
          ? 'Get-BitLockerVolume failed during collection (Administrator privileges are normally required). Volume encryption status is NEVER treated as PASS.'
          : 'modules.bitlocker.volumes was empty; OS and fixed data volume encryption cannot be verified.',
        riskAndImpact: 'Unverified disk encryption posture leaves data-at-rest risk unknown.',
        remediationGuidance:
          'Run collectors/windows/sovaeye-windows-collector.ps1 from an elevated PowerShell session so Get-BitLockerVolume can enumerate volumes.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    } else {
      for (const vol of section.volumes) {
        const vsLow = vol.volumeStatus.toLowerCase();
        const psLow = vol.protectionStatus.toLowerCase();
        const emLow = vol.encryptionMethod.toLowerCase();
        const label = `${vol.mountPoint} (${vol.volumeType})`;

        const claimsEncryptedWithNone =
          vsLow === 'fullyencrypted' && (emLow === 'none' || vol.encryptionPercentage === 0);
        const claimsDecryptedWithProtectionOn = vsLow === 'fullydecrypted' && psLow === 'on';

        if (claimsEncryptedWithNone || claimsDecryptedWithProtectionOn) {
          contradictoryVolumes.push(
            `${label}: VolumeStatus=${vol.volumeStatus}, ProtectionStatus=${vol.protectionStatus}, EncryptionMethod=${vol.encryptionMethod}, Pct=${vol.encryptionPercentage ?? 'null'}`
          );
          continue;
        }

        if (vsLow === 'fullydecrypted' || vsLow === 'decryptioninprogress') {
          unencryptedVolumes.push(`${label} [${vol.volumeStatus}]`);
        } else if (vsLow === 'fullyencrypted' && psLow !== 'on') {
          suspendedVolumes.push(`${label} [ProtectionStatus=${vol.protectionStatus}]`);
        } else if (vsLow === 'encryptioninprogress') {
          inProgressVolumes.push(
            `${label} [${vol.encryptionPercentage !== null ? `${vol.encryptionPercentage}%` : 'in progress'}]`
          );
        } else if (vsLow === 'fullyencrypted' && psLow === 'on') {
          encryptedProtectedVolumes.push(vol);
        } else {
          contradictoryVolumes.push(
            `${label}: unrecognized state (${vol.volumeStatus}/${vol.protectionStatus})`
          );
        }
      }

      if (
        contradictoryVolumes.length > 0 &&
        unencryptedVolumes.length === 0 &&
        suspendedVolumes.length === 0
      ) {
        findings.push({
          moduleId: WIN_BITLOCKER_MODULE_ID,
          controlId: 'WIN-BL-001',
          title: 'Conflicting or Ambiguous BitLocker Volume State',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: volumes`,
          technicalExplanation: `Contradictory BitLocker metadata was observed and cannot be trusted as PASS: ${contradictoryVolumes.join('; ')}.`,
          riskAndImpact: 'Inconsistent volume encryption telemetry prevents reliable data-at-rest verification.',
          remediationGuidance:
            'Verify volume status directly via Get-BitLockerVolume or manage-bde -status and re-collect a clean bundle.',
          confidence: 'Medium',
          evidenceQuality: 'partial',
        });
      } else if (unencryptedVolumes.length > 0 || suspendedVolumes.length > 0) {
        const parts: string[] = [];
        if (unencryptedVolumes.length > 0) {
          parts.push(`Unencrypted volume(s): ${unencryptedVolumes.join(', ')}`);
        }
        if (suspendedVolumes.length > 0) {
          parts.push(
            `Suspended protection (clear key exposed on disk): ${suspendedVolumes.join(', ')}`
          );
        }
        if (inProgressVolumes.length > 0) {
          parts.push(`Encryption in progress: ${inProgressVolumes.join(', ')}`);
        }
        findings.push({
          moduleId: WIN_BITLOCKER_MODULE_ID,
          controlId: 'WIN-BL-001',
          title: 'BitLocker Encryption Missing or Protection Suspended on Volume(s)',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: volumes`,
          technicalExplanation: `${parts.join('; ')}. Unencrypted volumes or volumes with ProtectionStatus=Off do not protect data at rest against offline disk theft or unauthorized image mounting.`,
          riskAndImpact:
            'Sensitive OS credentials, local databases, and configuration files can be read directly from physical disks or VM virtual disk snapshots.',
          remediationGuidance:
            'Enable BitLocker with XTS-AES-256 and active TPM/recovery protectors on OS and fixed data volumes, and resume protection on suspended volumes (Resume-BitLocker).',
          confidence: 'High',
          evidenceQuality: contradictoryVolumes.length > 0 ? 'partial' : 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Enterprise Benchmark 18.10.9'],
        });
      } else if (inProgressVolumes.length > 0) {
        findings.push({
          moduleId: WIN_BITLOCKER_MODULE_ID,
          controlId: 'WIN-BL-001',
          title: 'BitLocker Volume Encryption Still In Progress',
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: volumes`,
          technicalExplanation: `Encryption is still in progress for: ${inProgressVolumes.join(', ')}. Full at-rest protection is not complete until VolumeStatus reaches FullyEncrypted and ProtectionStatus is On.`,
          riskAndImpact: 'Unencrypted disk sectors remain exposed until conversion completes.',
          remediationGuidance: 'Wait for encryption completion and re-verify BitLocker status.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else {
        findings.push({
          moduleId: WIN_BITLOCKER_MODULE_ID,
          controlId: 'WIN-BL-001',
          title: 'OS and Fixed Data Volumes Encrypted with BitLocker Protection Active',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: volumes`,
          technicalExplanation: `All ${encryptedProtectedVolumes.length} reported volume(s) (${encryptedProtectedVolumes.map((v) => v.mountPoint).join(', ')}) are FullyEncrypted with ProtectionStatus=On. Recovery passwords are never collected or stored by SoVaEye.`,
          riskAndImpact: 'Data at rest is protected by active BitLocker volume encryption.',
          remediationGuidance: 'No action required.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Enterprise Benchmark 18.10.9'],
        });
      }
    }

    // WIN-BL-002: BitLocker Cipher Strength (XTS-AES vs legacy CBC)
    if (section.bitlockerCmdletPresent && section.volumes.length > 0) {
      const legacyCbcVols: string[] = [];
      const strongXtsVols: string[] = [];
      const noneOnEncrypted: string[] = [];

      for (const vol of section.volumes) {
        const vsLow = vol.volumeStatus.toLowerCase();
        if (vsLow === 'fullydecrypted') continue;
        const emLow = vol.encryptionMethod.toLowerCase();
        if (STRONG_XTS_METHODS.has(emLow)) {
          strongXtsVols.push(`${vol.mountPoint}(${vol.encryptionMethod})`);
        } else if (LEGACY_CBC_METHODS.has(emLow)) {
          legacyCbcVols.push(`${vol.mountPoint}(${vol.encryptionMethod})`);
        } else {
          noneOnEncrypted.push(`${vol.mountPoint}(${vol.encryptionMethod})`);
        }
      }

      if (noneOnEncrypted.length > 0) {
        findings.push({
          moduleId: WIN_BITLOCKER_MODULE_ID,
          controlId: 'WIN-BL-002',
          title: 'BitLocker Encryption Cipher Indeterminate or Contradictory',
          severity: 'Medium',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: volumes`,
          technicalExplanation: `Non-decrypted volume(s) reported an unrecognized or 'None' encryption method: ${noneOnEncrypted.join(', ')}.`,
          riskAndImpact: 'Cipher strength cannot be verified from conflicting metadata.',
          remediationGuidance: 'Inspect volume encryption method using manage-bde -status.',
          confidence: 'Medium',
          evidenceQuality: 'partial',
        });
      } else if (legacyCbcVols.length > 0) {
        findings.push({
          moduleId: WIN_BITLOCKER_MODULE_ID,
          controlId: 'WIN-BL-002',
          title: 'Legacy AES-CBC BitLocker Cipher Configured Instead of XTS-AES',
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: volumes`,
          technicalExplanation: `Volume(s) ${legacyCbcVols.join(', ')} use legacy CBC-mode AES rather than XTS-AES-128 or XTS-AES-256.`,
          riskAndImpact:
            'Legacy CBC mode lacks the tweakable-block ciphertext manipulation resistance provided by IEEE 1619 XTS-AES disk encryption.',
          remediationGuidance:
            'Configure Group Policy "Choose drive encryption method and cipher strength" to XTS-AES 256-bit and plan re-encryption during maintenance windows.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else if (strongXtsVols.length > 0) {
        findings.push({
          moduleId: WIN_BITLOCKER_MODULE_ID,
          controlId: 'WIN-BL-002',
          title: 'Modern XTS-AES BitLocker Cipher Strength Verified',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: volumes`,
          technicalExplanation: `Encrypted volume(s) use approved XTS-AES cipher strength: ${strongXtsVols.join(', ')}.`,
          riskAndImpact: 'Volumes use modern disk encryption cipher suites.',
          remediationGuidance: 'No action required.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else {
        findings.push({
          moduleId: WIN_BITLOCKER_MODULE_ID,
          controlId: 'WIN-BL-002',
          title: 'BitLocker Cipher Strength Not Applicable (No Encrypted Volumes)',
          severity: 'Informational',
          resultStatus: 'not_applicable',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: volumes`,
          technicalExplanation:
            'No encrypted volumes were present to evaluate BitLocker cipher strength (see WIN-BL-001).',
          riskAndImpact: 'Cipher strength applies once volume encryption is enabled.',
          remediationGuidance: 'Enable BitLocker with XTS-AES-256 when encrypting volumes.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // WIN-BL-003: TPM readiness & Key Protector metadata (never recovery passwords)
    const tpmError = bundleErrors.some((e) => e.item === 'Get-Tpm');
    if (!section.tpm.collected) {
      findings.push({
        moduleId: WIN_BITLOCKER_MODULE_ID,
        controlId: 'WIN-BL-003',
        title: tpmError
          ? 'TPM Status Query Failed — Hardware Root of Trust Not Verified'
          : 'TPM Readiness Metadata Not Collected',
        severity: 'Informational',
        resultStatus: tpmError ? 'collection_error' : 'not_assessed',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: tpm`,
        technicalExplanation: tpmError
          ? 'Get-Tpm failed or was unavailable during collection (Administrator privileges are normally required). TPM readiness is NEVER treated as PASS.'
          : 'TPM readiness metadata was not collected in modules.bitlocker.tpm and is NEVER treated as PASS.',
        riskAndImpact: 'Cannot verify hardware or virtual TPM backing for BitLocker key sealing.',
        remediationGuidance:
          'Run the collector with Administrator privileges on hosts with TrustedPlatformModule cmdlets to verify TPM 2.0 readiness.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    } else if (section.tpm.tpmPresent === false) {
      findings.push({
        moduleId: WIN_BITLOCKER_MODULE_ID,
        controlId: 'WIN-BL-003',
        title: 'No Hardware or Virtual TPM Detected',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: tpm`,
        technicalExplanation: `TpmPresent=False on '${host.hostnameIdentifier ?? 'unknown'}' (${host.productType ?? 'Unknown'}). Without a hardware TPM 2.0 or hypervisor vTPM, BitLocker cannot seal OS keys to measured platform boot integrity.`,
        riskAndImpact:
          'Absence of TPM weakens unattended boot-integrity verification and prevents hardware-backed credential isolation.',
        remediationGuidance:
          'Enable TPM 2.0 in UEFI firmware on physical systems or attach an encrypted vTPM on supported virtualization platforms.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if (
      section.tpm.tpmReady !== true ||
      section.tpm.tpmEnabled === false ||
      section.tpm.tpmActivated === false
    ) {
      findings.push({
        moduleId: WIN_BITLOCKER_MODULE_ID,
        controlId: 'WIN-BL-003',
        title: 'TPM Present But Not Ready / Enabled / Activated',
        severity: 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: tpm`,
        technicalExplanation: `TPM is present (SpecVersion=${section.tpm.specVersion ?? 'unknown'}) but not fully operational: TpmReady=${String(section.tpm.tpmReady)}, TpmEnabled=${String(section.tpm.tpmEnabled)}, TpmActivated=${String(section.tpm.tpmActivated)}.`,
        riskAndImpact: 'An uninitialized or disabled TPM cannot seal BitLocker volume master keys.',
        remediationGuidance:
          'Initialize and enable the TPM in UEFI firmware and Windows Security before binding BitLocker OS protectors.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      const osVol = section.volumes.find((v) => v.volumeType.toLowerCase() === 'operatingsystem');
      const osHasTpmProtector = osVol
        ? osVol.keyProtectorTypes.some((t) => TPM_PROTECTOR_TYPES.has(t.toLowerCase()))
        : false;
      const osEncrypted = Boolean(osVol && osVol.volumeStatus.toLowerCase() === 'fullyencrypted');
      const missingRecoveryProtector = osEncrypted && !osVol?.hasRecoveryPasswordProtector;

      if (osEncrypted && !osHasTpmProtector && osVol) {
        findings.push({
          moduleId: WIN_BITLOCKER_MODULE_ID,
          controlId: 'WIN-BL-003',
          title: 'TPM Ready, But Encrypted OS Volume Does Not Use a TPM Key Protector',
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: tpm`,
          technicalExplanation: `TPM is Ready (SpecVersion=${section.tpm.specVersion ?? 'unknown'}), but OS volume '${osVol.mountPoint}' protector types are [${osVol.keyProtectorTypes.join(', ') || 'none'}] with no TPM protector.`,
          riskAndImpact: 'OS volume unlocking is not bound to TPM platform configuration registers (PCRs).',
          remediationGuidance:
            'Add a TPM (or TPM+PIN) key protector to the OS volume so boot integrity measurements gate key release.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else if (missingRecoveryProtector && osVol) {
        findings.push({
          moduleId: WIN_BITLOCKER_MODULE_ID,
          controlId: 'WIN-BL-003',
          title: 'TPM Ready, But Encrypted OS Volume Lacks a RecoveryPassword Protector Type',
          severity: 'Low',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: volumes`,
          technicalExplanation: `TPM is Ready and bound to OS volume '${osVol.mountPoint}', but no RecoveryPassword protector type was listed in metadata (protectors: ${osVol.keyProtectorTypes.join(', ') || 'none'}). Note: SoVaEye checks only protector presence metadata and never reads recovery password values.`,
          riskAndImpact:
            'Without a recovery password protector escrowed to AD/Entra ID, firmware updates or motherboard replacement can cause permanent data lockout.',
          remediationGuidance:
            'Provision a RecoveryPassword protector and escrow the recovery key to Active Directory or Entra ID / Intune.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else {
        findings.push({
          moduleId: WIN_BITLOCKER_MODULE_ID,
          controlId: 'WIN-BL-003',
          title: 'TPM Ready and BitLocker Protector Metadata Verified',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: tpm`,
          technicalExplanation: `TPM is Present, Ready, Enabled, and Activated (SpecVersion=${section.tpm.specVersion ?? 'unspecified'}).${osVol ? ` OS volume '${osVol.mountPoint}' protector types: [${osVol.keyProtectorTypes.join(', ') || 'none'}] (recovery password values are never collected).` : ''}`,
          riskAndImpact: 'Hardware/virtual TPM root of trust is operational.',
          remediationGuidance: 'No action required.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // WIN-BL-004: UEFI Secure Boot posture
    const sbError = bundleErrors.some((e) => e.item === 'Confirm-SecureBootUEFI');
    if (!section.secureBoot.collected) {
      findings.push({
        moduleId: WIN_BITLOCKER_MODULE_ID,
        controlId: 'WIN-BL-004',
        title: sbError
          ? 'UEFI Secure Boot Query Failed'
          : 'UEFI Secure Boot State Not Collected',
        severity: 'Informational',
        resultStatus: sbError ? 'collection_error' : 'not_assessed',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: secureBoot`,
        technicalExplanation: sbError
          ? 'Confirm-SecureBootUEFI failed during collection (Administrator privileges are normally required). Secure Boot state is NEVER treated as PASS.'
          : 'UEFI Secure Boot status was not collected and is NEVER treated as PASS.',
        riskAndImpact: 'Pre-OS boot loader signature verification posture is unverified.',
        remediationGuidance:
          'Re-run the collector with elevated privileges to verify Confirm-SecureBootUEFI.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    } else if (section.secureBoot.supported === false) {
      findings.push({
        moduleId: WIN_BITLOCKER_MODULE_ID,
        controlId: 'WIN-BL-004',
        title: 'UEFI Secure Boot Not Supported on Host Firmware (Legacy BIOS / Gen1 VM)',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: secureBoot`,
        technicalExplanation:
          'Confirm-SecureBootUEFI reported that Secure Boot is not supported on this platform (Legacy BIOS or Generation 1 virtual machine).',
        riskAndImpact:
          'Pre-OS boot integrity enforcement is unavailable on legacy BIOS firmware, weakening bootkit resistance.',
        remediationGuidance:
          'Migrate workloads to UEFI-capable Generation 2 VMs or UEFI firmware with Secure Boot enabled during hardware/image upgrades.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if (section.secureBoot.enabled === false) {
      findings.push({
        moduleId: WIN_BITLOCKER_MODULE_ID,
        controlId: 'WIN-BL-004',
        title: 'UEFI Secure Boot Disabled',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: secureBoot`,
        technicalExplanation:
          'UEFI Secure Boot is supported by host firmware but currently disabled (Enabled=False).',
        riskAndImpact:
          'Disabling Secure Boot permits unsigned boot loaders or rootkits to execute prior to OS initialization and weakens BitLocker PCR 7 binding.',
        remediationGuidance:
          'Enable UEFI Secure Boot in firmware or hypervisor VM settings (verify BitLocker recovery keys are escrowed prior to changing boot settings).',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Microsoft Windows Enterprise Benchmark'],
      });
    } else {
      findings.push({
        moduleId: WIN_BITLOCKER_MODULE_ID,
        controlId: 'WIN-BL-004',
        title: 'UEFI Secure Boot Enabled',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: secureBoot`,
        technicalExplanation: 'UEFI Secure Boot is supported and enabled on this Windows host.',
        riskAndImpact: 'Pre-OS boot components are validated against UEFI Secure Boot signatures.',
        remediationGuidance: 'No action required.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    return findings;
  },
};
