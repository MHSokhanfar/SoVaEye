import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  buildVmwareSectionEvidence,
  parseAndValidateVmwareOfflineBundle,
  type ValidatedVmwareBundleEnvelope,
  type VmwareBundleScopeMetadata,
  type VmwareEnvironmentSupportResult,
  type VmwareEvidenceConflict,
} from './bundleSchema.ts';

export const VMWARE_ESXI_VIB_SECURE_BOOT_MODULE_ID = 'vmware_esxi_vib_secure_boot';
export const VMWARE_ESXI_INTEGRITY_EVIDENCE_ID = 'vmware_esxi_integrity';

export type NormalizedVibAcceptanceLevel =
  | 'VMwareCertified'
  | 'VMwareAccepted'
  | 'PartnerSupported'
  | 'CommunitySupported';

export type NormalizedBootType = 'uefi' | 'legacy_bios' | 'unknown';

export type NormalizedTpmAttestationStatus =
  | 'passed'
  | 'failed'
  | 'none'
  | 'not_supported'
  | 'unknown';

export type NormalizedVibSignatureStatus =
  | 'valid'
  | 'unsigned'
  | 'invalid'
  | 'unverified'
  | 'unknown';

export interface NormalizedEsxiVibRecord {
  readonly name: string;
  readonly version: string | null;
  readonly vendor: string | null;
  readonly acceptanceLevel: NormalizedVibAcceptanceLevel | null;
  readonly signatureVerified: boolean | null;
  readonly signatureStatus: NormalizedVibSignatureStatus | null;
  readonly installDate: string | null;
}

export interface NormalizedEsxiImageProfile {
  readonly name: string | null;
  readonly vendor: string | null;
  readonly acceptanceLevel: NormalizedVibAcceptanceLevel | null;
  readonly creationTime: string | null;
  readonly depotSource: string | null;
}

export interface NormalizedEsxiIntegrityHostRecord {
  readonly hostId: string;
  readonly hostname: string;
  readonly managedByVcenter: boolean | null;
  readonly bootType: NormalizedBootType | null;
  readonly secureBootSupported: boolean | null;
  readonly secureBootEnabled: boolean | null;
  readonly secureBootEnforcedVerified: boolean | null;
  readonly tpmPresent: boolean | null;
  readonly tpmVersion: string | null;
  readonly tpmAttestationStatus: NormalizedTpmAttestationStatus | null;
  readonly tpmAttestationVerified: boolean | null;
  readonly tpmAttestationTimestamp: string | null;
  readonly tpmAttestationMessage: string | null;
  readonly vibAcceptanceLevel: NormalizedVibAcceptanceLevel | null;
  readonly vcenterReportedVibAcceptanceLevel: NormalizedVibAcceptanceLevel | null;
  readonly execInstalledOnly: boolean | null;
  readonly vibInventoryCollected: boolean | null;
  readonly totalVibCount: number | null;
  readonly vibsTruncated: boolean;
  readonly signatureVerificationCollected: boolean | null;
  readonly vibs: readonly NormalizedEsxiVibRecord[] | null;
  readonly imageProfile: NormalizedEsxiImageProfile | null;
}

export interface NormalizedEsxiIntegrityEvidence {
  readonly status: string;
  readonly hosts: readonly NormalizedEsxiIntegrityHostRecord[];
  readonly hostsTruncated: boolean;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asNullableStr(v: unknown, maxLen = 128): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asStr(v: unknown, fallback = 'unknown', maxLen = 128): string {
  return asNullableStr(v, maxLen) ?? fallback;
}

function normalizeAcceptanceLevel(v: unknown): NormalizedVibAcceptanceLevel | null {
  if (typeof v !== 'string') return null;
  const n = v.trim().toLowerCase().replace(/[\s_-]+/g, '');
  if (n === 'vmwarecertified') return 'VMwareCertified';
  if (n === 'vmwareaccepted') return 'VMwareAccepted';
  if (n === 'partnersupported') return 'PartnerSupported';
  if (n === 'communitysupported') return 'CommunitySupported';
  return null;
}

function normalizeBootType(v: unknown): NormalizedBootType | null {
  if (typeof v !== 'string') return null;
  const n = v.trim().toLowerCase();
  if (n === 'uefi' || n === 'efi') return 'uefi';
  if (n === 'legacy_bios' || n === 'bios' || n === 'legacy') return 'legacy_bios';
  if (n === 'unknown') return 'unknown';
  return null;
}

function normalizeTpmAttestationStatus(v: unknown): NormalizedTpmAttestationStatus | null {
  if (typeof v !== 'string') return null;
  const n = v.trim().toLowerCase();
  if (n === 'passed' || n === 'pass' || n === 'healthy' || n === 'attested') return 'passed';
  if (n === 'failed' || n === 'fail' || n === 'error' || n === 'untrusted') return 'failed';
  if (n === 'none' || n === 'not_attested' || n === 'unconfigured') return 'none';
  if (n === 'not_supported' || n === 'unsupported' || n === 'unavailable') return 'not_supported';
  if (n === 'unknown') return 'unknown';
  return null;
}

function normalizeVibSignatureStatus(v: unknown): NormalizedVibSignatureStatus | null {
  if (typeof v !== 'string') return null;
  const n = v.trim().toLowerCase();
  if (n === 'valid' || n === 'verified' || n === 'signed_valid') return 'valid';
  if (n === 'unsigned' || n === 'missing_signature') return 'unsigned';
  if (n === 'invalid' || n === 'failed' || n === 'tampered' || n === 'corrupt') return 'invalid';
  if (n === 'unverified' || n === 'not_checked' || n === 'skipped') return 'unverified';
  if (n === 'unknown') return 'unknown';
  return null;
}

export function normalizeEsxiIntegrityEvidence(
  rawSection: Record<string, unknown>
): NormalizedEsxiIntegrityEvidence {
  const rawHosts = Array.isArray(rawSection.hosts) ? rawSection.hosts : [];
  const hosts: NormalizedEsxiIntegrityHostRecord[] = rawHosts
    .filter(
      (h): h is Record<string, unknown> =>
        Boolean(h && typeof h === 'object' && !Array.isArray(h))
    )
    .slice(0, 100)
    .map((hr, idx) => {
      const hostname = asStr(hr.hostname, `esxi-host-${idx + 1}`, 128);
      const rawVibs = hr.vibs;
      const vibs: NormalizedEsxiVibRecord[] | null = Array.isArray(rawVibs)
        ? rawVibs
            .filter(
              (v): v is Record<string, unknown> =>
                Boolean(v && typeof v === 'object' && !Array.isArray(v))
            )
            .slice(0, 250)
            .map((vr, vIdx) => ({
              name: asStr(vr.name, `vib-${vIdx + 1}`, 128),
              version: asNullableStr(vr.version, 96),
              vendor: asNullableStr(vr.vendor, 96),
              acceptanceLevel: normalizeAcceptanceLevel(vr.acceptanceLevel),
              signatureVerified: asNullableBool(vr.signatureVerified),
              signatureStatus: normalizeVibSignatureStatus(vr.signatureStatus),
              installDate: asNullableStr(vr.installDate, 64),
            }))
        : null;

      const rawImg =
        hr.imageProfile && typeof hr.imageProfile === 'object' && !Array.isArray(hr.imageProfile)
          ? (hr.imageProfile as Record<string, unknown>)
          : null;

      const imageProfile: NormalizedEsxiImageProfile | null = rawImg
        ? {
            name: asNullableStr(rawImg.name, 160),
            vendor: asNullableStr(rawImg.vendor, 96),
            acceptanceLevel: normalizeAcceptanceLevel(rawImg.acceptanceLevel),
            creationTime: asNullableStr(rawImg.creationTime, 64),
            depotSource: asNullableStr(rawImg.depotSource, 160),
          }
        : null;

      return {
        hostId: asStr(hr.hostId, `esxi-int-${idx + 1}-${hostname}`, 96),
        hostname,
        managedByVcenter: asNullableBool(hr.managedByVcenter),
        bootType: normalizeBootType(hr.bootType),
        secureBootSupported: asNullableBool(hr.secureBootSupported),
        secureBootEnabled: asNullableBool(hr.secureBootEnabled),
        secureBootEnforcedVerified: asNullableBool(hr.secureBootEnforcedVerified),
        tpmPresent: asNullableBool(hr.tpmPresent),
        tpmVersion: asNullableStr(hr.tpmVersion, 32),
        tpmAttestationStatus: normalizeTpmAttestationStatus(hr.tpmAttestationStatus),
        tpmAttestationVerified: asNullableBool(hr.tpmAttestationVerified),
        tpmAttestationTimestamp: asNullableStr(hr.tpmAttestationTimestamp, 64),
        tpmAttestationMessage: asNullableStr(hr.tpmAttestationMessage, 240),
        vibAcceptanceLevel: normalizeAcceptanceLevel(hr.vibAcceptanceLevel),
        vcenterReportedVibAcceptanceLevel: normalizeAcceptanceLevel(
          hr.vcenterReportedVibAcceptanceLevel
        ),
        execInstalledOnly: asNullableBool(hr.execInstalledOnly),
        vibInventoryCollected: asNullableBool(hr.vibInventoryCollected),
        totalVibCount: asNullableInt(hr.totalVibCount),
        vibsTruncated: Boolean(hr.vibsTruncated),
        signatureVerificationCollected: asNullableBool(hr.signatureVerificationCollected),
        vibs,
        imageProfile,
      };
    });

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    hosts,
    hostsTruncated: Boolean(rawSection.hostsTruncated),
  };
}

export function evaluateEsxiVibSecureBootChecks(params: {
  readonly evidenceId: string;
  readonly evidenceTimestamp: string;
  readonly evidenceSource: string;
  readonly data: NormalizedEsxiIntegrityEvidence;
  readonly scope: VmwareBundleScopeMetadata;
  readonly environmentSupport: VmwareEnvironmentSupportResult;
  readonly crossLayerConflicts: readonly VmwareEvidenceConflict[];
  readonly stale: boolean;
  readonly ageHours: number;
  readonly maxAllowedCommunityVibs: number;
}): AssessmentControlFindingDraft[] {
  const findings: AssessmentControlFindingDraft[] = [];
  const {
    evidenceId,
    evidenceTimestamp,
    evidenceSource,
    data,
    scope,
    environmentSupport,
    crossLayerConflicts,
    stale,
    ageHours,
    maxAllowedCommunityVibs,
  } = params;

  const baseRef = {
    moduleId: VMWARE_ESXI_VIB_SECURE_BOOT_MODULE_ID,
    evidenceReferences: [evidenceId],
    evidenceSource,
    evidenceTimestamp,
  };

  // Detect per-host integrity conflicts between local host config and vCenter metadata
  const integrityConflicts: string[] = [];
  for (const h of data.hosts) {
    if (
      h.vibAcceptanceLevel !== null &&
      h.vcenterReportedVibAcceptanceLevel !== null &&
      h.vibAcceptanceLevel !== h.vcenterReportedVibAcceptanceLevel
    ) {
      integrityConflicts.push(
        `${h.hostname}: host VIB acceptance level '${h.vibAcceptanceLevel}' contradicts vCenter-reported '${h.vcenterReportedVibAcceptanceLevel}'`
      );
    }
    if (h.secureBootEnabled === true && h.bootType === 'legacy_bios') {
      integrityConflicts.push(
        `${h.hostname}: secureBootEnabled=true contradicts bootType='legacy_bios' (UEFI is required for Secure Boot)`
      );
    }
    if (h.tpmPresent === false && h.tpmAttestationStatus === 'passed') {
      integrityConflicts.push(
        `${h.hostname}: tpmAttestationStatus='passed' contradicts tpmPresent=false`
      );
    }
  }

  // VMW-INT-000: Scope, freshness, truncation & host-vs-vCenter integrity conflicts
  const scopeNotes: string[] = [];
  if (scope.singleHostSnapshot || scope.coverageLevel === 'single_esxi_host') {
    scopeNotes.push(
      'Single ESXi host snapshot: host integrity findings apply strictly to the collected host and MUST NOT be extrapolated to other cluster or vCenter hosts.'
    );
  } else if (!scope.vcenterWideClaimSupported) {
    scopeNotes.push(
      `Partial inventory coverage (${scope.coverageLevel}; ${data.hosts.length} host integrity record(s) collected${scope.totalEsxiHostsInInventory !== null ? ` of ${scope.totalEsxiHostsInInventory} total` : ''}).`
    );
  }
  if (stale) {
    scopeNotes.push(`Offline bundle is stale (${ageHours} hours old).`);
  }
  if (data.hostsTruncated || scope.truncatedSections.includes('esxiIntegrity')) {
    scopeNotes.push(
      'ESXi integrity host records were truncated by collector bounds; additional hosts were not evaluated.'
    );
  }
  if (scope.unsupportedAreas.length > 0) {
    scopeNotes.push(`Unsupported/uncollected areas declared: ${scope.unsupportedAreas.join(', ')}.`);
  }

  if (crossLayerConflicts.length > 0 || integrityConflicts.length > 0) {
    const conflictSummaries = [
      ...crossLayerConflicts.map((c) => `[${c.code}] ${c.detail}`),
      ...integrityConflicts.map((d) => `[INTEGRITY_METADATA_CONFLICT] ${d}`),
    ];
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-000-CONFLICT',
      controlId: 'VMW-INT-000',
      title: 'Conflicting ESXi Integrity and vCenter Metadata Detected',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Contradictory host integrity metadata was detected: ${conflictSummaries.join(' ')}`,
      riskAndImpact:
        'Contradictions between ESXi host configuration and vCenter inventory metadata indicate stale cached state, boot/attestation reporting anomalies, or modified offline evidence.',
      remediationGuidance:
        'Re-collect read-only host integrity evidence directly from the authoritative vCenter Server and host configuration views, and investigate the cause of the metadata divergence.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['VMware vSphere Security Configuration Guide', 'CIS VMware ESXi Benchmark'],
    });
  } else if (scopeNotes.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-000-SCOPE',
      controlId: 'VMW-INT-000',
      title: 'ESXi Integrity Assessment Scope, Freshness & Coverage Boundaries',
      severity: stale ? 'Medium' : 'Informational',
      resultStatus: stale || data.hostsTruncated ? 'warning' : 'not_assessed',
      technicalExplanation: scopeNotes.join(' '),
      riskAndImpact:
        'Single-host, truncated, or stale offline snapshots cannot guarantee uniform Secure Boot, TPM attestation, or VIB integrity across uncollected hosts.',
      remediationGuidance:
        'Collect a fresh read-only vCenter inventory export covering all in-scope ESXi hosts within the 7-day freshness window.',
      confidence: 'High',
      evidenceQuality: data.hostsTruncated ? 'partial' : 'verified',
    });
  }

  if (data.hosts.length === 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-000-NOHOSTS',
      controlId: 'VMW-INT-000-EMPTY',
      title: 'Insufficient Evidence: No ESXi Integrity Host Records Collected',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      technicalExplanation:
        'The modules.esxiIntegrity section contained zero ESXi host records. UEFI Secure Boot, TPM 2.0 attestation, VIB acceptance levels, execInstalledOnly, and VIB signature evidence could not be evaluated.',
      riskAndImpact:
        'Unverified hypervisor boot and package integrity controls cannot be treated as compliant.',
      remediationGuidance:
        'Run the read-only collector with ESXi host integrity metadata collection enabled and re-import the bundle.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
    return findings;
  }

  // VMW-INT-001: ESXi Version & Lifecycle Baseline (never claims CVEs from version strings)
  const eolHosts = environmentSupport.hostSupports.filter((h) => h.evaluation.lifecycle === 'eol');
  const unknownHosts = environmentSupport.hostSupports.filter(
    (h) => h.evaluation.lifecycle === 'unknown'
  );
  if (eolHosts.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-001-EOL',
      controlId: 'VMW-INT-001',
      title: `End-of-Support ESXi Release Detected on ${eolHosts.length} Host(s)`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `End-of-General-Support ESXi release(s) detected: ${eolHosts.map((h) => `${h.hostname} (${h.evaluation.displayName})`).join(', ')}. Lifecycle status reflects Broadcom/VMware support dates only and does not claim specific CVEs from version strings alone.`,
      riskAndImpact:
        'Unsupported ESXi branches no longer receive routine hypervisor integrity, Secure Boot, or security updates.',
      remediationGuidance:
        'Upgrade unsupported ESXi hosts to a supported vSphere release (such as vSphere 8.0) after verifying hardware compatibility and TPM 2.0 / UEFI Secure Boot support.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['VMware Product Lifecycle Matrix'],
    });
  } else if (unknownHosts.length > 0 || environmentSupport.hostSupports.length === 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-001-UNKNOWN',
      controlId: 'VMW-INT-001',
      title: 'Insufficient Evidence: ESXi Version Lifecycle Metadata Missing or Unrecognized',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation:
        unknownHosts.length > 0
          ? `ESXi version lifecycle could not be verified for: ${unknownHosts.map((h) => `${h.hostname} (${h.evaluation.displayName})`).join(', ')}.`
          : 'No ESXi host version metadata was provided in esxiHosts[].',
      riskAndImpact:
        'Hypervisor support branch eligibility cannot be confirmed without recognized ESXi version metadata.',
      remediationGuidance:
        'Include complete esxiHosts[] version and build metadata in the offline bundle.',
      confidence: 'Low',
      evidenceQuality: unknownHosts.length > 0 ? 'partial' : 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-001-PASS',
      controlId: 'VMW-INT-001',
      title: `All ${environmentSupport.hostSupports.length} ESXi Host(s) Run a Supported vSphere Branch`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified supported vSphere major.minor branch on: ${environmentSupport.hostSupports.map((h) => `${h.hostname} (${h.evaluation.displayName})`).join(', ')}. Branch support status does not imply individual CVE patch compliance.`,
      riskAndImpact: 'Supported ESXi branches remain eligible for vendor security and integrity updates.',
      remediationGuidance: 'Continue maintaining hosts on supported vSphere branches via vLCM.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['VMware Product Lifecycle Matrix'],
    });
  }

  // VMW-INT-002: UEFI Secure Boot Configuration vs Verified Enforcement
  const secureBootDisabled: string[] = [];
  const secureBootMissing: string[] = [];
  const secureBootUnverifiedRuntime: string[] = [];
  const secureBootEnabledHosts: string[] = [];

  for (const h of data.hosts) {
    if (h.secureBootEnabled === false) {
      const reason =
        h.bootType === 'legacy_bios'
          ? 'legacy BIOS boot (UEFI required)'
          : h.secureBootSupported === false
            ? 'hardware/firmware reports Secure Boot unsupported'
            : 'UEFI Secure Boot disabled';
      secureBootDisabled.push(`${h.hostname} (${reason})`);
    } else if (h.secureBootEnabled === null) {
      secureBootMissing.push(h.hostname);
    } else if (h.secureBootEnforcedVerified === false) {
      secureBootUnverifiedRuntime.push(
        `${h.hostname} (secureBootEnabled=true but runtime enforcement verification failed)`
      );
    } else {
      const runtimeTag =
        h.secureBootEnforcedVerified === true
          ? 'configured + runtime enforcement verified'
          : 'configured enabled (runtime cryptographic attestation evaluated separately in VMW-INT-003)';
      secureBootEnabledHosts.push(`${h.hostname} [${runtimeTag}]`);
    }
  }

  if (secureBootDisabled.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-002-FAIL',
      controlId: 'VMW-INT-002',
      title: `UEFI Secure Boot Disabled on ${secureBootDisabled.length} ESXi Host(s)`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `UEFI Secure Boot is not enabled on: ${secureBootDisabled.join('; ')}.`,
      riskAndImpact:
        'Without UEFI Secure Boot, unsigned or tampered hypervisor bootloaders, kernel modules, or VIB binaries can load at host startup without cryptographic verification.',
      remediationGuidance:
        'Verify all installed VIBs pass signature verification (secureboot-check), switch firmware to UEFI mode, and enable UEFI Secure Boot on every ESXi host.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 1.1', 'VMware SCG ESXi.Enable-Secure-Boot'],
    });
  } else if (secureBootUnverifiedRuntime.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-002-RUNTIME-FAIL',
      controlId: 'VMW-INT-002',
      title: `ESXi Secure Boot Runtime Enforcement Failed on ${secureBootUnverifiedRuntime.length} Host(s)`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Secure Boot is marked configured, but runtime enforcement verification failed on: ${secureBootUnverifiedRuntime.join('; ')}.`,
      riskAndImpact:
        'A configuration flag alone does not guarantee active cryptographic boot-chain enforcement when runtime verification fails.',
      remediationGuidance:
        'Inspect host UEFI firmware configuration and VIB integrity via read-only esxcli/vCenter host attestation checks before returning the host to production.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 1.1'],
    });
  } else if (secureBootMissing.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-002-MISSING',
      controlId: 'VMW-INT-002',
      title: `Insufficient Evidence: UEFI Secure Boot Status Missing on ${secureBootMissing.length} Host(s)`,
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `UEFI Secure Boot state (secureBootEnabled) was not collected for: ${secureBootMissing.join(', ')}. Missing Secure Boot evidence is never evaluated as PASS.`,
      riskAndImpact: 'Hypervisor boot-chain cryptographic enforcement could not be confirmed.',
      remediationGuidance:
        'Collect host UEFI Secure Boot state via read-only vSphere/ESXi host integrity inspection and re-export the offline bundle.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-002-PASS',
      controlId: 'VMW-INT-002',
      title: `UEFI Secure Boot Enabled on All ${secureBootEnabledHosts.length} ESXi Host(s)`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `UEFI Secure Boot is enabled on: ${secureBootEnabledHosts.join('; ')}. Note: Configured Secure Boot state is distinct from vCenter TPM 2.0 runtime cryptographic attestation, which is evaluated independently in VMW-INT-003.`,
      riskAndImpact: 'UEFI Secure Boot enforces signature validation across the ESXi boot chain.',
      remediationGuidance: 'Pair UEFI Secure Boot with physical TPM 2.0 attestation and execInstalledOnly enforcement.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 1.1', 'VMware SCG ESXi.Enable-Secure-Boot'],
    });
  }

  // VMW-INT-003: TPM 2.0 Presence vs Verified Runtime Attestation
  // CRITICAL: NEVER infer verified attestation from tpmPresent === true alone.
  const tpmAttestationFailed: string[] = [];
  const tpmLegacyVersion: string[] = [];
  const tpmPresentUnverified: string[] = [];
  const tpmAbsent: string[] = [];
  const tpmMissing: string[] = [];
  const tpmVerifiedPassed: string[] = [];

  for (const h of data.hosts) {
    if (h.tpmAttestationStatus === 'failed') {
      tpmAttestationFailed.push(
        `${h.hostname}${h.tpmAttestationMessage ? ` (${h.tpmAttestationMessage})` : ''}`
      );
      continue;
    }
    if (h.tpmPresent === null) {
      tpmMissing.push(h.hostname);
      continue;
    }
    if (h.tpmPresent === false) {
      tpmAbsent.push(h.hostname);
      continue;
    }
    if (h.tpmVersion && /^1\./.test(h.tpmVersion)) {
      tpmLegacyVersion.push(`${h.hostname} (TPM ${h.tpmVersion})`);
      continue;
    }
    if (h.tpmAttestationStatus === 'passed' && h.tpmAttestationVerified === true) {
      tpmVerifiedPassed.push(
        `${h.hostname} (TPM ${h.tpmVersion ?? '2.0'}, attested${h.tpmAttestationTimestamp ? ` at ${h.tpmAttestationTimestamp}` : ''})`
      );
    } else {
      tpmPresentUnverified.push(
        `${h.hostname} (tpmPresent=true, tpmVersion=${h.tpmVersion ?? 'unknown'}, attestationStatus=${h.tpmAttestationStatus ?? 'missing'}, attestationVerified=${String(h.tpmAttestationVerified)})`
      );
    }
  }

  if (tpmAttestationFailed.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-003-ATTESTATION-FAIL',
      controlId: 'VMW-INT-003',
      title: `TPM 2.0 Host Attestation Failed on ${tpmAttestationFailed.length} ESXi Host(s)`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `vCenter/ESXi TPM runtime attestation explicitly reported 'failed' on: ${tpmAttestationFailed.join('; ')}.`,
      riskAndImpact:
        'A failed TPM attestation indicates an untrusted boot measurement, unexpected firmware/VIB change, Secure Boot mismatch, or endorsement key trust failure.',
      remediationGuidance:
        'Investigate vCenter Host Attestation alarms, verify firmware/UEFI/VIB integrity, confirm endorsement certificate trust, and resolve attestation errors before trusting the host for sensitive workloads.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 1.2', 'VMware SCG ESXi.Enable-TPM-Attestation'],
    });
  } else if (tpmLegacyVersion.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-003-LEGACY-TPM',
      controlId: 'VMW-INT-003',
      title: `Deprecated TPM 1.2 Hardware Detected on ${tpmLegacyVersion.length} ESXi Host(s)`,
      severity: 'Medium',
      resultStatus: 'fail',
      technicalExplanation: `Legacy TPM 1.2 module reported on: ${tpmLegacyVersion.join(', ')}. vSphere 8.0 requires TPM 2.0 with SHA-256 PCR banks for supported remote attestation.`,
      riskAndImpact: 'TPM 1.2 lacks modern SHA-256 attestation support and is deprecated in current vSphere releases.',
      remediationGuidance: 'Plan hardware upgrade or TPM 2.0 module enablement with UEFI Secure Boot and SHA-256 PCR banks.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['VMware vSphere Security Configuration Guide'],
    });
  } else if (tpmPresentUnverified.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-003-UNVERIFIED',
      controlId: 'VMW-INT-003',
      title: `Insufficient Evidence: TPM Present but Runtime Attestation Not Verified on ${tpmPresentUnverified.length} Host(s)`,
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Physical TPM presence was detected, but verified runtime attestation evidence is missing or unconfirmed on: ${tpmPresentUnverified.join('; ')}. Physical TPM hardware presence alone NEVER proves active cryptographic attestation and is never evaluated as PASS.`,
      riskAndImpact:
        'A present TPM chip without verified vCenter runtime attestation does not establish cryptographic proof of host boot integrity.',
      remediationGuidance:
        'Collect vCenter Host TPM Attestation status (passed/failed + verification confirmation) and confirm SHA-256 PCR bank attestation is operational in vCenter Server.',
      confidence: 'Medium',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 1.2'],
    });
  } else if (tpmMissing.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-003-MISSING',
      controlId: 'VMW-INT-003',
      title: `Insufficient Evidence: TPM Presence & Attestation Metadata Missing on ${tpmMissing.length} Host(s)`,
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `TPM 2.0 presence and attestation fields were not collected for: ${tpmMissing.join(', ')}. Missing hardware attestation evidence is never evaluated as PASS.`,
      riskAndImpact: 'Cannot verify hardware-rooted boot integrity attestation on these hosts.',
      remediationGuidance:
        'Include read-only TPM hardware presence and vCenter attestation status in the offline evidence bundle.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else if (tpmAbsent.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-003-NO-TPM',
      controlId: 'VMW-INT-003',
      title: `No Physical TPM 2.0 Hardware Detected on ${tpmAbsent.length} ESXi Host(s)`,
      severity: 'Medium',
      resultStatus: 'warning',
      technicalExplanation: `Physical TPM 2.0 hardware is reported absent (tpmPresent=false) on: ${tpmAbsent.join(', ')}.${tpmVerifiedPassed.length > 0 ? ` Verified TPM attestation passed on: ${tpmVerifiedPassed.join('; ')}.` : ''}`,
      riskAndImpact:
        'Without physical TPM 2.0 hardware, hosts cannot perform hardware-rooted remote attestation or hardware-sealed ESXi configuration encryption.',
      remediationGuidance:
        'Enable or install a compatible TPM 2.0 chip (SHA-256 PCR bank, UEFI Secure Boot) on server hardware where supported.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 1.2', 'VMware SCG ESXi.Enable-TPM-Attestation'],
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-003-PASS',
      controlId: 'VMW-INT-003',
      title: `TPM 2.0 Present with Verified Runtime Attestation on All ${tpmVerifiedPassed.length} Host(s)`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified TPM 2.0 hardware presence AND confirmed runtime attestation status ('passed', verified=true) on: ${tpmVerifiedPassed.join('; ')}.`,
      riskAndImpact: 'Hardware-rooted cryptographic attestation provides verifiable evidence of hypervisor boot-chain integrity.',
      remediationGuidance: 'Monitor vCenter Host Attestation alarms continuously for attestation drift or firmware changes.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 1.2', 'VMware SCG ESXi.Enable-TPM-Attestation'],
    });
  }

  // VMW-INT-004: Host VIB Acceptance Level & execInstalledOnly Kernel Enforcement
  const communityHostLevels: string[] = [];
  const execInstalledDisabled: string[] = [];
  const missingLevelOrExec: string[] = [];
  const verifiedHostPolicy: string[] = [];

  for (const h of data.hosts) {
    if (h.vibAcceptanceLevel === 'CommunitySupported') {
      communityHostLevels.push(h.hostname);
    }
    if (h.execInstalledOnly === false) {
      execInstalledDisabled.push(h.hostname);
    }
    if (h.vibAcceptanceLevel === null || h.execInstalledOnly === null) {
      const missingParts: string[] = [];
      if (h.vibAcceptanceLevel === null) missingParts.push('vibAcceptanceLevel');
      if (h.execInstalledOnly === null) missingParts.push('execInstalledOnly');
      missingLevelOrExec.push(`${h.hostname} (${missingParts.join(', ')})`);
    } else if (h.vibAcceptanceLevel !== 'CommunitySupported' && h.execInstalledOnly === true) {
      verifiedHostPolicy.push(
        `${h.hostname} (acceptanceLevel=${h.vibAcceptanceLevel}, execInstalledOnly=true)`
      );
    }
  }

  if (communityHostLevels.length > 0 || execInstalledDisabled.length > 0) {
    const details: string[] = [];
    if (communityHostLevels.length > 0) {
      details.push(
        `Host VIB acceptance level set to 'CommunitySupported' on: ${communityHostLevels.join(', ')} (note: CommunitySupported does not by itself prove malicious packages, but permits packages without VMware or partner signing/support validation)`
      );
    }
    if (execInstalledDisabled.length > 0) {
      details.push(
        `Kernel setting execInstalledOnly is disabled (false) on: ${execInstalledDisabled.join(', ')}`
      );
    }
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-004-FAIL',
      controlId: 'VMW-INT-004',
      title: 'Weak ESXi VIB Acceptance Level or Disabled execInstalledOnly Enforcement',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `${details.join('; ')}.`,
      riskAndImpact:
        'A CommunitySupported host acceptance level weakens package signing governance, and disabling execInstalledOnly allows execution of binaries on ESXi that were not installed via signed VIB packages.',
      remediationGuidance:
        'Raise host VIB acceptance level to PartnerSupported, VMwareAccepted, or VMwareCertified after reviewing non-certified packages, and enable VMkernel.Boot.execInstalledOnly=true with UEFI Secure Boot.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: [
        'CIS VMware ESXi 8 Benchmark 1.3 / 1.4',
        'VMware SCG ESXi.config-vib-acceptance-level / ESXi.enable-execInstalledOnly',
      ],
    });
  } else if (missingLevelOrExec.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-004-MISSING',
      controlId: 'VMW-INT-004',
      title: 'Insufficient Evidence: VIB Acceptance Level or execInstalledOnly Missing',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Required host package integrity settings were not collected for: ${missingLevelOrExec.join('; ')}. Missing configuration is never evaluated as PASS.`,
      riskAndImpact: 'Cannot confirm that the hypervisor rejects unverified VIBs or arbitrary unsigned binaries.',
      remediationGuidance:
        'Collect host VIB acceptance level (esxcli software acceptance get / HostImageConfigManager) and VMkernel.Boot.execInstalledOnly setting in the offline bundle.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-004-PASS',
      controlId: 'VMW-INT-004',
      title: `VIB Acceptance Level Hardened and execInstalledOnly Active on All ${verifiedHostPolicy.length} Host(s)`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified signed VIB acceptance policy (PartnerSupported or stricter) and execInstalledOnly=true on: ${verifiedHostPolicy.join('; ')}.`,
      riskAndImpact: 'Hypervisor runtime execution is constrained to installed VIB packages governed by partner/VMware signing tiers.',
      remediationGuidance: 'Maintain VIB acceptance level and execInstalledOnly consistently via vSphere Configuration Profiles.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 1.3 / 1.4'],
    });
  }

  // VMW-INT-005: Installed VIB Inventory, Community-Supported VIBs & Signature Verification Metadata
  const unsignedOrInvalidVibs: string[] = [];
  const communityVibs: string[] = [];
  const missingVibInventoryHosts: string[] = [];
  const missingSigEvidenceHosts: string[] = [];
  const truncatedVibHosts: string[] = [];
  let totalVibsEvaluated = 0;

  for (const h of data.hosts) {
    if (h.vibInventoryCollected === false || h.vibs === null) {
      missingVibInventoryHosts.push(h.hostname);
      continue;
    }
    if (h.vibsTruncated) {
      truncatedVibHosts.push(h.hostname);
    }
    let hostMissingSig = h.signatureVerificationCollected === false;

    for (const vib of h.vibs) {
      totalVibsEvaluated += 1;
      if (
        vib.signatureVerified === false ||
        vib.signatureStatus === 'unsigned' ||
        vib.signatureStatus === 'invalid'
      ) {
        unsignedOrInvalidVibs.push(
          `${h.hostname}:${vib.name} (${vib.acceptanceLevel ?? 'unknown'}, sig=${vib.signatureStatus ?? String(vib.signatureVerified)})`
        );
      } else if (
        vib.signatureVerified === null &&
        (vib.signatureStatus === null ||
          vib.signatureStatus === 'unverified' ||
          vib.signatureStatus === 'unknown')
      ) {
        hostMissingSig = true;
      }

      if (vib.acceptanceLevel === 'CommunitySupported') {
        communityVibs.push(`${h.hostname}:${vib.name} (vendor=${vib.vendor ?? 'unknown'})`);
      }
    }

    if (hostMissingSig || h.vibs.length === 0) {
      missingSigEvidenceHosts.push(
        `${h.hostname}${h.vibs.length === 0 ? ' (0 VIBs listed)' : ' (signature verification metadata missing/unverified)'}`
      );
    }
  }

  if (unsignedOrInvalidVibs.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-005-UNSIGNED-FAIL',
      controlId: 'VMW-INT-005',
      title: `Unsigned or Invalid-Signature VIB Package(s) Detected (${unsignedOrInvalidVibs.length})`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `The following installed VIB package(s) reported unsigned or invalid cryptographic signatures: ${unsignedOrInvalidVibs.slice(0, 12).join('; ')}${unsignedOrInvalidVibs.length > 12 ? ` (+${unsignedOrInvalidVibs.length - 12} more)` : ''}. Note: An unsigned or community VIB is an integrity and support-governance risk rather than proof of malware by itself.`,
      riskAndImpact:
        'Unsigned or signature-invalid VIBs prevent UEFI Secure Boot enforcement and introduce unverified code into the hypervisor kernel or userworld.',
      remediationGuidance:
        'Audit each unsigned/invalid VIB against approved vendor software depots, remove unapproved packages, or replace them with signed PartnerSupported/VMwareCertified equivalents.',
      confidence: 'High',
      evidenceQuality: truncatedVibHosts.length > 0 ? 'partial' : 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 1.3', 'VMware SCG ESXi.config-vib-acceptance-level'],
    });
  } else if (communityVibs.length > maxAllowedCommunityVibs) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-005-COMMUNITY-FAIL',
      controlId: 'VMW-INT-005',
      title: `CommunitySupported VIB Package(s) Exceed Threshold (${communityVibs.length} > ${maxAllowedCommunityVibs})`,
      severity: 'Medium',
      resultStatus: 'fail',
      technicalExplanation: `Detected ${communityVibs.length} CommunitySupported VIB package(s) (threshold <= ${maxAllowedCommunityVibs}): ${communityVibs.slice(0, 12).join('; ')}${communityVibs.length > 12 ? ` (+${communityVibs.length - 12} more)` : ''}. CommunitySupported VIBs are not necessarily malicious, but they are not signed or validated by Broadcom/VMware or certified OEM partners.`,
      riskAndImpact:
        'Community-supported packages bypass VMware/partner signing chains, complicate Secure Boot enforcement, and increase supply-chain and operational support risk.',
      remediationGuidance:
        'Review business justification for each CommunitySupported VIB, replace with signed PartnerSupported/VMwareAccepted drivers or tools where available, and document approved exceptions.',
      confidence: 'High',
      evidenceQuality: truncatedVibHosts.length > 0 ? 'partial' : 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 1.3'],
    });
  } else if (missingVibInventoryHosts.length > 0 || missingSigEvidenceHosts.length > 0) {
    const parts: string[] = [];
    if (missingVibInventoryHosts.length > 0) {
      parts.push(`VIB inventory not collected on: ${missingVibInventoryHosts.join(', ')}`);
    }
    if (missingSigEvidenceHosts.length > 0) {
      parts.push(`VIB signature verification metadata absent/unverified on: ${missingSigEvidenceHosts.join('; ')}`);
    }
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-005-MISSING',
      controlId: 'VMW-INT-005',
      title: 'Insufficient Evidence: Installed VIB Inventory or Signature Verification Metadata Missing',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `${parts.join('. ')}. Missing VIB inventory or signature validation metadata is NEVER evaluated as PASS.`,
      riskAndImpact:
        'Without VIB inventory and signature verification evidence, unsigned or non-certified hypervisor packages cannot be ruled out.',
      remediationGuidance:
        'Collect read-only VIB package list and signature verification metadata (e.g., esxcli software vib list / esxcli software vib signature get) and re-import the bundle.',
      confidence: 'Low',
      evidenceQuality: missingVibInventoryHosts.length === data.hosts.length ? 'missing' : 'partial',
    });
  } else if (truncatedVibHosts.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-005-TRUNCATED',
      controlId: 'VMW-INT-005',
      title: `VIB Inventory Partially Truncated on ${truncatedVibHosts.length} Host(s)`,
      severity: 'Medium',
      resultStatus: 'warning',
      technicalExplanation: `All ${totalVibsEvaluated} collected VIB(s) had valid signatures and acceptable tiers, but VIB lists were truncated by collector bounds on: ${truncatedVibHosts.join(', ')}. Uncollected VIBs cannot be declared compliant.`,
      riskAndImpact: 'Unsigned or CommunitySupported VIBs beyond the collection cap could remain undetected.',
      remediationGuidance:
        'Review full host VIB signature status via vLCM image compliance or collect per-host VIB signature summaries for truncated hosts.',
      confidence: 'Medium',
      evidenceQuality: 'partial',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-005-PASS',
      controlId: 'VMW-INT-005',
      title: `All ${totalVibsEvaluated} Inspected VIB Package(s) Signed and Within Acceptable Tiers`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Evaluated ${totalVibsEvaluated} installed VIB package(s) across ${data.hosts.length} ESXi host(s): zero unsigned/invalid signatures and ${communityVibs.length} CommunitySupported VIB(s) (threshold <= ${maxAllowedCommunityVibs}).`,
      riskAndImpact: 'Installed hypervisor packages maintain verifiable vendor/partner signature integrity.',
      remediationGuidance: 'Continue managing ESXi VIBs through signed vSphere Lifecycle Manager (vLCM) images.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 1.3'],
    });
  }

  // VMW-INT-006: Image Profile, Depot Metadata & Multi-Host Integrity Parity
  const missingProfiles: string[] = [];
  const communityProfiles: string[] = [];
  const profileNames = new Set<string>();
  const acceptanceLevels = new Set<string>();
  const secureBootStates = new Set<boolean>();

  for (const h of data.hosts) {
    if (h.vibAcceptanceLevel) acceptanceLevels.add(h.vibAcceptanceLevel);
    if (h.secureBootEnabled !== null) secureBootStates.add(h.secureBootEnabled);
    if (!h.imageProfile || !h.imageProfile.name) {
      missingProfiles.push(h.hostname);
    } else {
      profileNames.add(h.imageProfile.name);
      if (h.imageProfile.acceptanceLevel === 'CommunitySupported') {
        communityProfiles.push(`${h.hostname} (${h.imageProfile.name})`);
      }
    }
  }

  const driftNotes: string[] = [];
  if (data.hosts.length > 1) {
    if (profileNames.size > 1) {
      driftNotes.push(`Mismatched ESXi image profiles across hosts (${Array.from(profileNames).join(', ')})`);
    }
    if (acceptanceLevels.size > 1) {
      driftNotes.push(`Inconsistent VIB acceptance levels across hosts (${Array.from(acceptanceLevels).join(', ')})`);
    }
    if (secureBootStates.size > 1) {
      driftNotes.push('Inconsistent UEFI Secure Boot states across hosts');
    }
  }

  if (communityProfiles.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-006-PROFILE-FAIL',
      controlId: 'VMW-INT-006',
      title: `ESXi Image Profile Uses CommunitySupported Acceptance Level (${communityProfiles.length})`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Host image profile metadata specifies CommunitySupported acceptance level on: ${communityProfiles.join(', ')}.`,
      riskAndImpact: 'Deploying hosts from a CommunitySupported image profile propagates uncertified package acceptance across cluster nodes.',
      remediationGuidance: 'Transition clusters to a signed PartnerSupported or VMwareCertified vSphere Lifecycle Manager (vLCM) single-image baseline.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  } else if (driftNotes.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-006-DRIFT',
      controlId: 'VMW-INT-006',
      title: 'Multi-Host ESXi Integrity & Image Profile Drift Detected',
      severity: 'Medium',
      resultStatus: 'warning',
      technicalExplanation: `Configuration drift detected across collected ESXi hosts: ${driftNotes.join('; ')}.${missingProfiles.length > 0 ? ` Image profile metadata also missing on: ${missingProfiles.join(', ')}.` : ''}`,
      riskAndImpact:
        'Inconsistent image profiles, Secure Boot settings, or VIB acceptance tiers across cluster hosts create uneven hypervisor integrity guarantees.',
      remediationGuidance:
        'Enforce a single vLCM cluster image and consistent UEFI Secure Boot / VIB acceptance baselines across all cluster hosts.',
      confidence: 'High',
      evidenceQuality: missingProfiles.length > 0 ? 'partial' : 'verified',
    });
  } else if (missingProfiles.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-006-MISSING',
      controlId: 'VMW-INT-006',
      title: `Insufficient Evidence: ESXi Image Profile Metadata Missing on ${missingProfiles.length} Host(s)`,
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Image profile metadata (name/vendor/acceptanceLevel) was not collected for: ${missingProfiles.join(', ')}. Missing image profile metadata is never evaluated as PASS.`,
      riskAndImpact: 'Cannot verify whether hosts share a consistent signed software depot image profile.',
      remediationGuidance: 'Include HostImageConfigManager / esxcli software profile metadata in the read-only offline bundle.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-INT-006-PASS',
      controlId: 'VMW-INT-006',
      title: `Consistent Signed ESXi Image Profile & Integrity Posture Across ${data.hosts.length} Host(s)`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified consistent signed image profile (${Array.from(profileNames).join(', ')}) and uniform Secure Boot / VIB acceptance settings across all ${data.hosts.length} collected ESXi host(s).`,
      riskAndImpact: 'Uniform signed image profiles minimize hypervisor supply-chain and configuration drift.',
      remediationGuidance: 'Continue validating image compliance via vLCM before cluster updates.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  }

  return findings;
}

export const vmwareEsxiVibSecureBootModule: ExecutableAssessmentModule = {
  id: VMWARE_ESXI_VIB_SECURE_BOOT_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateVmwareOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: VMWARE_ESXI_INTEGRITY_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedVmwareBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.esxiIntegrity;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_VMWARE_SECTION',
            stage: 'evidence_collection',
            message:
              'VMware offline bundle does not contain the required modules.esxiIntegrity section.',
            evidenceId: VMWARE_ESXI_INTEGRITY_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildVmwareSectionEvidence({
      context,
      bundle,
      evidenceType: VMWARE_ESXI_INTEGRITY_EVIDENCE_ID,
      sectionName: 'esxiIntegrity',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [VMWARE_ESXI_INTEGRITY_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch,
    _context: AssessmentModuleExecutionContext
  ): Promise<ValidatedEvidenceBatch> {
    const item = batch.evidence.find((e) => e.evidenceType === VMWARE_ESXI_INTEGRITY_EVIDENCE_ID);
    if (!item) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [VMWARE_ESXI_INTEGRITY_EVIDENCE_ID],
        errors: [
          {
            code: 'MISSING_REQUIRED_EVIDENCE',
            stage: 'evidence_validation',
            message: `Required VMware ESXi integrity evidence (${VMWARE_ESXI_INTEGRITY_EVIDENCE_ID}) was not collected.`,
            evidenceId: VMWARE_ESXI_INTEGRITY_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const content = item.content as Record<string, unknown>;
    const rawSection = content.section;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [VMWARE_ESXI_INTEGRITY_EVIDENCE_ID],
        errors: [
          {
            code: 'INVALID_VMWARE_SECTION',
            stage: 'evidence_validation',
            message: 'modules.esxiIntegrity evidence section is malformed.',
            evidenceId: VMWARE_ESXI_INTEGRITY_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const normalized = normalizeEsxiIntegrityEvidence(rawSection as Record<string, unknown>);
    const normalizedEvidence = {
      ...item,
      content: {
        ...content,
        normalized,
      },
    };

    return {
      valid: true,
      normalizedEvidence: [normalizedEvidence],
      missingRequiredEvidenceIds: [],
      errors: [],
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const item = validated.normalizedEvidence.find(
      (e) => e.evidenceType === VMWARE_ESXI_INTEGRITY_EVIDENCE_ID
    );
    if (!item) return [];

    const content = item.content as Record<string, unknown>;
    const data =
      (content.normalized as NormalizedEsxiIntegrityEvidence | undefined) ??
      normalizeEsxiIntegrityEvidence((content.section as Record<string, unknown>) ?? {});
    const scope = content.scope as VmwareBundleScopeMetadata;
    const environmentSupport = content.environmentSupport as VmwareEnvironmentSupportResult;
    const crossLayerConflicts = (content.crossLayerConflicts as VmwareEvidenceConflict[]) ?? [];
    const stale = Boolean(content.stale);
    const ageHours = typeof content.ageHours === 'number' ? content.ageHours : 0;

    const rawMaxCommunity = Number(context.moduleSettings?.maxAllowedCommunityVibs ?? 0);
    const maxAllowedCommunityVibs = Number.isFinite(rawMaxCommunity)
      ? Math.max(0, Math.min(25, Math.trunc(rawMaxCommunity)))
      : 0;

    return evaluateEsxiVibSecureBootChecks({
      evidenceId: item.evidenceId,
      evidenceTimestamp: item.collectedAt,
      evidenceSource: `offline_bundle:${String(content.schemaId ?? '')}@${String(content.schemaVersion ?? '')}`,
      data,
      scope,
      environmentSupport,
      crossLayerConflicts,
      stale,
      ageHours,
      maxAllowedCommunityVibs,
    });
  },
};
