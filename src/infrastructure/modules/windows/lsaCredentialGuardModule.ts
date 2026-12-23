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

export const WIN_LSA_MODULE_ID = 'win_lsa_credential_guard';
export const WIN_LSA_EVIDENCE_ID = 'win_lsa_vbs_state';

export interface NormalizedLsaSection {
  readonly status: string;
  readonly lsaRegistry: {
    readonly runAsPpl: number | null;
    readonly runAsPplBoot: number | null;
    readonly lsaCfgFlags: number | null;
    readonly noLmHash: number | null;
    readonly lmCompatibilityLevel: number | null;
  };
  readonly deviceGuardPolicy: {
    readonly enableVirtualizationBasedSecurity: number | null;
    readonly requirePlatformSecurityFeatures: number | null;
    readonly lsaCfgFlags: number | null;
  };
  readonly wdigest: {
    readonly useLogonCredential: number | null;
  };
  readonly winlogon: {
    readonly cachedLogonsCount: number | null;
  };
  readonly deviceGuardRuntime: {
    readonly cimAvailable: boolean;
    readonly vbsStatus: number | null; // 0=Not enabled, 1=Enabled not running, 2=Running
    readonly securityServicesConfigured: readonly number[]; // 1=Credential Guard, 2=HVCI
    readonly securityServicesRunning: readonly number[]; // 1=Credential Guard, 2=HVCI
    readonly availableSecurityProperties: readonly number[]; // 1=BaseVirt, 2=SecureBoot, 3=DMA, 4=SecureMemOverwrite, 5=UEFI, 6=SMM, 7=MBEC
    readonly requiredSecurityProperties: readonly number[];
  };
  readonly hardwareSupport: {
    readonly tpmPresent: boolean | null;
    readonly tpmReady: boolean | null;
    readonly tpmSpecVersion: string | null;
    readonly secureBootSupported: boolean | null;
    readonly secureBootEnabled: boolean | null;
    readonly hypervisorPresent: boolean | null;
  };
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function asStr(v: unknown, fallback = 'ok', maxLen = 64): string {
  return typeof v === 'string' && v.trim() ? v.trim().slice(0, maxLen) : fallback;
}

function asNullableStr(v: unknown, maxLen = 64): string | null {
  return typeof v === 'string' && v.trim() ? v.trim().slice(0, maxLen) : null;
}

function asNullableInt(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return Math.trunc(v);
  if (typeof v === 'string' && /^-?\d+$/.test(v.trim())) return Number.parseInt(v.trim(), 10);
  return null;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asIntArray(v: unknown): number[] {
  if (!Array.isArray(v)) return [];
  const out: number[] = [];
  for (const item of v.slice(0, 32)) {
    const n = asNullableInt(item);
    if (n !== null) out.push(n);
  }
  return out;
}

function normalizeLsaSection(raw: Record<string, unknown>): NormalizedLsaSection {
  const reg = asRecord(raw.lsaRegistry);
  const dgPol = asRecord(raw.deviceGuardPolicy);
  const wd = asRecord(raw.wdigest);
  const wl = asRecord(raw.winlogon);
  const dgRt = asRecord(raw.deviceGuardRuntime);
  const hw = asRecord(raw.hardwareSupport);

  return {
    status: asStr(raw.status, 'ok', 32),
    lsaRegistry: {
      runAsPpl: asNullableInt(reg.runAsPpl),
      runAsPplBoot: asNullableInt(reg.runAsPplBoot),
      lsaCfgFlags: asNullableInt(reg.lsaCfgFlags),
      noLmHash: asNullableInt(reg.noLmHash),
      lmCompatibilityLevel: asNullableInt(reg.lmCompatibilityLevel),
    },
    deviceGuardPolicy: {
      enableVirtualizationBasedSecurity: asNullableInt(dgPol.enableVirtualizationBasedSecurity),
      requirePlatformSecurityFeatures: asNullableInt(dgPol.requirePlatformSecurityFeatures),
      lsaCfgFlags: asNullableInt(dgPol.lsaCfgFlags),
    },
    wdigest: {
      useLogonCredential: asNullableInt(wd.useLogonCredential),
    },
    winlogon: {
      cachedLogonsCount: asNullableInt(wl.cachedLogonsCount),
    },
    deviceGuardRuntime: {
      cimAvailable: Boolean(dgRt.cimAvailable),
      vbsStatus: asNullableInt(dgRt.vbsStatus),
      securityServicesConfigured: asIntArray(dgRt.securityServicesConfigured),
      securityServicesRunning: asIntArray(dgRt.securityServicesRunning),
      availableSecurityProperties: asIntArray(dgRt.availableSecurityProperties),
      requiredSecurityProperties: asIntArray(dgRt.requiredSecurityProperties),
    },
    hardwareSupport: {
      tpmPresent: asNullableBool(hw.tpmPresent),
      tpmReady: asNullableBool(hw.tpmReady),
      tpmSpecVersion: asNullableStr(hw.tpmSpecVersion, 48),
      secureBootSupported: asNullableBool(hw.secureBootSupported),
      secureBootEnabled: asNullableBool(hw.secureBootEnabled),
      hypervisorPresent: asNullableBool(hw.hypervisorPresent),
    },
  };
}

function isCredentialGuardEditionSupported(host: {
  caption?: string;
  editionId?: string;
  buildNumber?: number;
}): { supported: boolean; reason: string } {
  const editionLower = `${host.editionId ?? ''} ${host.caption ?? ''}`.toLowerCase();
  const build = Number(host.buildNumber ?? 0);

  if (build > 0 && build < 14393) {
    return {
      supported: false,
      reason: `Windows build ${build} predates Credential Guard support (requires Windows 10/Server 2016 build 14393+).`,
    };
  }
  if (editionLower.includes('home') || editionLower.includes('core')) {
    return {
      supported: false,
      reason: `Edition '${host.editionId || host.caption || 'Home'}' does not support Windows Defender Credential Guard (requires Enterprise, Education, Pro on Win11 22H2+, or Windows Server).`,
    };
  }
  return {
    supported: true,
    reason: 'OS edition/build supports VBS and Credential Guard when virtualization hardware and UEFI Secure Boot are available.',
  };
}

export const windowsLsaCredentialGuardModule: ExecutableAssessmentModule = {
  id: WIN_LSA_MODULE_ID,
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
            evidenceId: WIN_LSA_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedWindowsBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.lsa;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_LSA_SECTION',
            stage: 'evidence_collection',
            message:
              'Windows offline evidence bundle does not contain a modules.lsa section (requires collector v1.1.0+).',
            evidenceId: WIN_LSA_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildWindowsSectionEvidence({
      context,
      bundle,
      evidenceType: WIN_LSA_EVIDENCE_ID,
      sectionName: 'lsa',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [WIN_LSA_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const errors: AssessmentCollectionError[] = [];
    const ev = batch.evidence.find((e) => e.evidenceType === WIN_LSA_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [WIN_LSA_EVIDENCE_ID],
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
    const ev = validated.normalizedEvidence.find((e) => e.evidenceType === WIN_LSA_EVIDENCE_ID);
    if (!ev) return [];

    const content = ev.content as Record<string, unknown>;
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours ?? 0);
    const host = (content.host ?? {}) as {
      hostnameIdentifier?: string;
      caption?: string;
      editionId?: string;
      buildNumber?: number;
    };
    const bundleErrors = Array.isArray(content.bundleErrors)
      ? (content.bundleErrors as Array<{ code?: string; item?: string; message?: string }>)
      : [];
    const section = normalizeLsaSection(content.section as Record<string, unknown>);

    const evId = ev.evidenceId;
    const evSource = `${String(ev.sourceMetadata?.filename ?? 'windows-bundle.json')} :: modules.lsa`;
    const findings: AssessmentControlFindingDraft[] = [];

    // WIN-LSA-000: Stale bundle warning
    if (stale) {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-000',
        title: `Offline Windows Evidence Bundle Is Stale (${ageHours}h Old)`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: collectedAt`,
        technicalExplanation: `The Windows evidence bundle for '${host.hostnameIdentifier ?? 'unknown'}' was collected at ${ev.collectedAt} (${ageHours} hours ago, exceeding the 168-hour freshness threshold).`,
        riskAndImpact: 'LSA Protection or Credential Guard runtime state may have changed across reboots.',
        remediationGuidance: 'Re-run collectors/windows/sovaeye-windows-collector.ps1 to capture fresh LSA/VBS evidence.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    }

    // WIN-LSA-001: LSA Protection (RunAsPPL configuration vs RunAsPPLBoot runtime indicator)
    const ppl = section.lsaRegistry.runAsPpl;
    const pplBoot = section.lsaRegistry.runAsPplBoot;
    const pplConfigured = ppl === 1 || ppl === 2;
    const pplBootVerified = pplBoot === 1 || pplBoot === 2;

    if (section.status === 'unavailable') {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-001',
        title: 'LSA Protection (RunAsPPL) Registry Evidence Unavailable',
        severity: 'Informational',
        resultStatus: 'collection_error',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: lsaRegistry.runAsPpl`,
        technicalExplanation:
          'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa could not be collected. Missing telemetry is NEVER treated as PASS.',
        riskAndImpact: 'Cannot verify whether LSASS is protected against untrusted plug-ins and memory injection.',
        remediationGuidance: 'Re-run collector with read-only registry access to Control\\Lsa.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    } else if (pplConfigured && pplBoot === 0) {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-001',
        title: 'Conflicting LSA Protection Evidence: RunAsPPL Configured But RunAsPPLBoot Reports Inactive (0)',
        severity: 'High',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: lsaRegistry.runAsPpl`,
        technicalExplanation: `RunAsPPL=${ppl} is configured in the registry, but RunAsPPLBoot=0 indicates Protected Process Light was NOT active at last boot (e.g., pending reboot, UEFI lock incompatibility, or blocked unsigned LSA plugin). SoVaEye never touches LSASS memory or process handles.`,
        riskAndImpact: 'LSA Protection cannot be assumed active while boot-time PPL status conflicts with registry configuration.',
        remediationGuidance:
          'Inspect Microsoft-Windows-CodeIntegrity/Operational and System Event ID 12/3065, reboot if pending, and verify RunAsPPLBoot reflects active PPL.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    } else if (pplConfigured && pplBootVerified) {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-001',
        title: 'LSA Protection (RunAsPPL) Configured and Boot-Verified Active',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: lsaRegistry.runAsPpl`,
        technicalExplanation: `RunAsPPL=${ppl} (${ppl === 1 ? 'UEFI lock' : 'without UEFI lock'}) and RunAsPPLBoot=${pplBoot} confirm LSA Protection was active at boot without reading LSASS memory.`,
        riskAndImpact: 'Unprotected user-mode processes are prevented from injecting into LSASS or reading process memory.',
        remediationGuidance: 'No action required.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['Microsoft Additional LSA Protection Guidance', 'CIS 18.4.x'],
      });
    } else if (pplConfigured && pplBoot === null) {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-001',
        title: 'LSA Protection (RunAsPPL) Configured in Registry — Boot Runtime Status Not Independently Verified',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: lsaRegistry.runAsPpl`,
        technicalExplanation: `RunAsPPL=${ppl} is configured in Control\\Lsa, but RunAsPPLBoot is absent on this build/export. Configuration is present, yet runtime enforcement at boot cannot be independently proven from registry alone without inspecting LSASS (which SoVaEye intentionally refuses to touch).`,
        riskAndImpact: 'Pending reboots or incompatible unsigned LSA packages can prevent RunAsPPL from activating at boot.',
        remediationGuidance:
          'Verify WinInit Event ID 12 in the System event log after reboot to confirm LSASS started as a Protected Process.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
        benchmarkMapping: ['Microsoft Additional LSA Protection Guidance'],
      });
    } else {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-001',
        title: 'LSA Protection (RunAsPPL) Disabled or Not Configured',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: lsaRegistry.runAsPpl`,
        technicalExplanation: `Control\\Lsa\\RunAsPPL is ${ppl === 0 ? 'explicitly disabled (0)' : 'not configured (unset)'}.`,
        riskAndImpact:
          'Without RunAsPPL, privileged non-protected processes can inject into LSASS and extract in-memory authentication secrets.',
        remediationGuidance:
          'Enable LSA Protection via Group Policy or set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RunAsPPL=1 (after auditing third-party LSA packages in audit mode) and reboot.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['Microsoft Additional LSA Protection Guidance'],
      });
    }

    // WIN-LSA-002: Credential Guard & VBS (Running & Verified vs Configured Not Running vs Unsupported vs Disabled vs Unavailable)
    const dgRt = section.deviceGuardRuntime;
    const dgPol = section.deviceGuardPolicy;
    const hw = section.hardwareSupport;
    const editionCheck = isCredentialGuardEditionSupported(host);

    const cgConfiguredFlags =
      section.lsaRegistry.lsaCfgFlags === 1 ||
      section.lsaRegistry.lsaCfgFlags === 2 ||
      dgPol.lsaCfgFlags === 1 ||
      dgPol.lsaCfgFlags === 2 ||
      dgRt.securityServicesConfigured.includes(1);

    const cgExplicitlyDisabledInPolicy =
      dgPol.lsaCfgFlags === 0 && section.lsaRegistry.lsaCfgFlags === 0;
    const vbsRunning = dgRt.vbsStatus === 2;
    const cgRunning = vbsRunning && dgRt.securityServicesRunning.includes(1);

    const dgCimError = bundleErrors.some((e) => e.code === 'DEVICEGUARD_CIM_FAILED');
    const platformUnsupportedHardware =
      !editionCheck.supported ||
      hw.secureBootSupported === false ||
      hw.hypervisorPresent === false;

    const conflictingCgEvidence =
      (cgRunning && cgExplicitlyDisabledInPolicy) ||
      (dgRt.vbsStatus === 0 && dgRt.securityServicesRunning.includes(1)) ||
      (dgPol.lsaCfgFlags === 0 && section.lsaRegistry.lsaCfgFlags !== null && section.lsaRegistry.lsaCfgFlags > 0) ||
      (section.lsaRegistry.lsaCfgFlags === 0 && dgPol.lsaCfgFlags !== null && dgPol.lsaCfgFlags > 0);

    if (conflictingCgEvidence) {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-002',
        title: 'Conflicting Credential Guard Configuration and Runtime Telemetry',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: deviceGuardRuntime`,
        technicalExplanation: `Credential Guard evidence conflicts: VBS status=${String(dgRt.vbsStatus)}, SecurityServicesConfigured=[${dgRt.securityServicesConfigured.join(',')}], SecurityServicesRunning=[${dgRt.securityServicesRunning.join(',')}], Registry LsaCfgFlags=${String(section.lsaRegistry.lsaCfgFlags)}, Policy LsaCfgFlags=${String(dgPol.lsaCfgFlags)}. Conflicting evidence is NEVER treated as PASS.`,
        riskAndImpact: 'Cannot reliably determine whether Credential Guard virtualization isolation is protecting domain secrets.',
        remediationGuidance:
          'Reconcile Group Policy DeviceGuard\\LsaCfgFlags with Control\\Lsa\\LsaCfgFlags, verify msinfo32 Virtualization-based security state, and reboot if policy changes are pending.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    } else if (cgRunning) {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-002',
        title: 'Windows Defender Credential Guard and VBS Verified Running',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: deviceGuardRuntime`,
        technicalExplanation: `Win32_DeviceGuard reports VirtualizationBasedSecurityStatus=2 (Running) and SecurityServicesRunning includes 1 (Credential Guard). Hardware support: SecureBootEnabled=${String(hw.secureBootEnabled)}, TPM Ready=${String(hw.tpmReady)} (${hw.tpmSpecVersion ?? 'n/a'}), HVCI running=${String(dgRt.securityServicesRunning.includes(2))}.`,
        riskAndImpact: 'Derived domain credentials (NTLM hashes, Kerberos TGTs) are isolated inside a VBS secure enclave.',
        remediationGuidance: 'No action required.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['Microsoft Credential Guard Baseline', 'CIS 18.9.x'],
      });
    } else if (!dgRt.cimAvailable) {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-002',
        title: dgCimError
          ? 'DeviceGuard / VBS Runtime Status Collection Failed'
          : 'DeviceGuard / VBS Runtime Telemetry Unavailable',
        severity: 'Informational',
        resultStatus: dgCimError ? 'collection_error' : 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: deviceGuardRuntime`,
        technicalExplanation: `Win32_DeviceGuard runtime status was unavailable (configured registry/GPO LsaCfgFlags=${String(section.lsaRegistry.lsaCfgFlags ?? dgPol.lsaCfgFlags)}). Configured registry flags alone cannot prove Credential Guard is running; missing runtime evidence is NEVER treated as PASS.`,
        riskAndImpact: 'Runtime VBS/Credential Guard enforcement cannot be verified without Win32_DeviceGuard telemetry.',
        remediationGuidance:
          'Run collectors/windows/sovaeye-windows-collector.ps1 as Administrator on a Windows host with root\\Microsoft\\Windows\\DeviceGuard WMI namespace accessible.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    } else if (cgConfiguredFlags && !cgRunning) {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-002',
        title: 'Credential Guard Configured But NOT Verified as Running',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: deviceGuardRuntime`,
        technicalExplanation: `Credential Guard is configured (LsaCfgFlags=${String(section.lsaRegistry.lsaCfgFlags ?? dgPol.lsaCfgFlags)}, SecurityServicesConfigured=[${dgRt.securityServicesConfigured.join(',')}]), but Win32_DeviceGuard reports VBS status=${String(dgRt.vbsStatus)} and SecurityServicesRunning=[${dgRt.securityServicesRunning.join(',')}] (Credential Guard is NOT running). Hardware: SecureBootSupported=${String(hw.secureBootSupported)}, SecureBootEnabled=${String(hw.secureBootEnabled)}, HypervisorPresent=${String(hw.hypervisorPresent)}.`,
        riskAndImpact:
          'Operators may assume Credential Guard is protecting domain hashes when VBS failed to start due to missing UEFI Secure Boot, disabled nested virtualization, or pending reboot.',
        remediationGuidance:
          'Verify UEFI Secure Boot, TPM 2.0, and CPU/VM nested virtualization support, resolve Device Guard boot errors, and reboot to confirm SecurityServicesRunning includes 1.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['Microsoft Credential Guard Baseline'],
      });
    } else if (platformUnsupportedHardware) {
      const reasons: string[] = [];
      if (!editionCheck.supported) reasons.push(editionCheck.reason);
      if (hw.secureBootSupported === false) reasons.push('UEFI Secure Boot is not supported (Legacy BIOS or VM firmware limitation)');
      if (hw.hypervisorPresent === false) reasons.push('Hardware virtualization / hypervisor is not exposed to the OS');
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-002',
        title: 'Credential Guard Unsupported by Current OS Edition or Hardware/VM Firmware',
        severity: 'Low',
        resultStatus: 'not_applicable',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: hardwareSupport`,
        technicalExplanation: `Credential Guard is not supported on this platform configuration: ${reasons.join('; ')}. (VBS status=${String(dgRt.vbsStatus)}). Unsupported platforms are reported transparently rather than silently passed.`,
        riskAndImpact:
          'Without VBS/Credential Guard support, derived NTLM/Kerberos secrets remain in standard LSASS memory; compensating controls (RunAsPPL, tiered admin, MFA) are essential.',
        remediationGuidance:
          'Enable UEFI + Secure Boot + vTPM/nested virtualization on supported Windows Server/Enterprise guests, or enforce compensating credential hygiene controls.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-002',
        title: 'Windows Defender Credential Guard Disabled on Capable Platform',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: deviceGuardRuntime`,
        technicalExplanation: `Platform appears capable (${host.caption ?? 'Windows'}, SecureBootEnabled=${String(hw.secureBootEnabled)}, TPM Ready=${String(hw.tpmReady)}), but Credential Guard is disabled (VBS status=${String(dgRt.vbsStatus)}, SecurityServicesConfigured=[${dgRt.securityServicesConfigured.join(',')}], SecurityServicesRunning=[${dgRt.securityServicesRunning.join(',')}]).`,
        riskAndImpact:
          'Without Credential Guard, attackers who obtain local Administrator privileges can extract NTLM hashes and Kerberos TGTs for pass-the-hash / pass-the-ticket lateral movement.',
        remediationGuidance:
          'Enable Virtualization-Based Security and Windows Defender Credential Guard via Group Policy (Turn On Virtualization Based Security -> Credential Guard Configuration = Enabled with UEFI lock).',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['Microsoft Credential Guard Baseline', 'CIS 18.9.x'],
      });
    }

    // WIN-LSA-003: WDigest Plaintext Credential Caching
    const wdigestVal = section.wdigest.useLogonCredential;
    const buildNum = Number(host.buildNumber ?? 0);
    if (wdigestVal === 1) {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-003',
        title: 'WDigest Plaintext Credential Caching Enabled (UseLogonCredential=1)',
        severity: 'Critical',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: wdigest.useLogonCredential`,
        technicalExplanation:
          'HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential is explicitly set to 1, forcing LSASS to retain cleartext passwords in memory.',
        riskAndImpact:
          'Plaintext user/admin passwords cached in memory drastically simplify credential harvesting and domain escalation.',
        remediationGuidance:
          'Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential to 0 (DWORD) and enforce via Group Policy.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 18.4.1', 'MITRE ATT&CK T1003.001'],
      });
    } else if (wdigestVal === 0 || (wdigestVal === null && buildNum >= 14393)) {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-003',
        title: 'WDigest Plaintext Credential Caching Disabled',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: wdigest.useLogonCredential`,
        technicalExplanation:
          wdigestVal === 0
            ? 'WDigest UseLogonCredential is explicitly set to 0.'
            : `WDigest UseLogonCredential is absent on Windows build ${buildNum} (modern Windows defaults to disabled; explicit 0 via GPO is still recommended for drift prevention).`,
        riskAndImpact: 'WDigest cleartext credential retention is disabled.',
        remediationGuidance:
          wdigestVal === 0
            ? 'No action required.'
            : 'Optionally enforce UseLogonCredential=0 explicitly via Group Policy.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 18.4.1'],
      });
    } else {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-003',
        title: 'WDigest UseLogonCredential Not Explicitly Configured on Legacy/Unknown Build',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: wdigest.useLogonCredential`,
        technicalExplanation: `UseLogonCredential is unset and host build (${buildNum}) cannot guarantee modern Windows WDigest-disabled defaults.`,
        riskAndImpact: 'Legacy Windows builds without KB2871997 and UseLogonCredential=0 cache cleartext WDigest credentials.',
        remediationGuidance: 'Explicitly set WDigest\\UseLogonCredential=0 and migrate off legacy builds.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    }

    // WIN-LSA-004: LM Hash Storage, NTLM Compatibility Level & Cached Logons
    const lmLevel = section.lsaRegistry.lmCompatibilityLevel;
    const noLmHash = section.lsaRegistry.noLmHash;
    const cachedLogons = section.winlogon.cachedLogonsCount;

    const ntlmIssues: string[] = [];
    if (noLmHash === 0) {
      ntlmIssues.push('NoLMHash=0 (weak legacy LAN Manager password hashes enabled)');
    }
    if (lmLevel !== null && lmLevel < 3) {
      ntlmIssues.push(`LmCompatibilityLevel=${lmLevel} (permits legacy LM/NTLMv1 authentication)`);
    }

    if (ntlmIssues.length > 0) {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-004',
        title: 'Weak Legacy LM Hash or NTLMv1 Authentication Policy Permitted',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: lsaRegistry.lmCompatibilityLevel`,
        technicalExplanation: `${ntlmIssues.join('; ')}. (CachedLogonsCount=${String(cachedLogons ?? 'unset')}).`,
        riskAndImpact:
          'LM hashes and NTLMv1 challenge-response traffic are cryptographically broken and trivially cracked offline.',
        remediationGuidance:
          'Set NoLMHash=1 ("Do not store LAN Manager hash value on next password change") and LmCompatibilityLevel=5 ("Send NTLMv2 response only. Refuse LM & NTLM").',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 2.3.11.6 / 2.3.11.7'],
      });
    } else if (lmLevel === null && noLmHash === null) {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-004',
        title: 'NTLM Compatibility Level and NoLMHash Telemetry Not Explicitly Set',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: lsaRegistry.lmCompatibilityLevel`,
        technicalExplanation: `LmCompatibilityLevel is unset (Windows defaults to NTLMv2 client but does not explicitly refuse inbound NTLMv1 unless set to 5), NoLMHash is unset, CachedLogonsCount=${String(cachedLogons ?? 'default')}.`,
        riskAndImpact: 'Without explicit LmCompatibilityLevel=5, servers may still accept NTLMv1 authentication from legacy clients.',
        remediationGuidance:
          'Explicitly configure LmCompatibilityLevel=5, NoLMHash=1, and CachedLogonsCount <= 4 (servers: 0–2) via Group Policy.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 2.3.11.7'],
      });
    } else if ((lmLevel !== null && lmLevel < 5) || (cachedLogons !== null && cachedLogons > 4)) {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-004',
        title: 'NTLM Refusal or Cached Logons Count Below Hardened Baseline',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: lsaRegistry.lmCompatibilityLevel`,
        technicalExplanation: `LmCompatibilityLevel=${String(lmLevel ?? 'unset')} (hardened baseline is 5 to refuse LM & NTLM), NoLMHash=${String(noLmHash ?? 'default/1')}, CachedLogonsCount=${String(cachedLogons ?? 'default')} (recommended <= 4).`,
        riskAndImpact: 'Allowing NTLMv1 acceptance or excessive cached domain logons increases offline credential-cracking exposure.',
        remediationGuidance:
          'Set LmCompatibilityLevel=5 and reduce CachedLogonsCount to <= 4 (0–2 for servers).',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        moduleId: WIN_LSA_MODULE_ID,
        controlId: 'WIN-LSA-004',
        title: 'NTLMv2-Only Policy and LM Hash Prohibition Enforced',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: lsaRegistry.lmCompatibilityLevel`,
        technicalExplanation: `LmCompatibilityLevel=${String(lmLevel)}, NoLMHash=${String(noLmHash ?? 'default/1')}, CachedLogonsCount=${String(cachedLogons ?? 'default')}.`,
        riskAndImpact: 'Legacy LM and NTLMv1 authentication are refused by local host policy.',
        remediationGuidance: 'No action required.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 2.3.11.6 / 2.3.11.7'],
      });
    }

    return findings;
  },
};
