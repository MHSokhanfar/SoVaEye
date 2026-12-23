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

export const WIN_PS_MODULE_ID = 'win_powershell_logging_constrained_mode';
export const WIN_PS_EVIDENCE_ID = 'win_powershell_policy';

export interface NormalizedPowerShellSection {
  readonly status: string;
  readonly runtimeMetadata: {
    readonly psVersion: string;
    readonly psEdition: string;
    readonly pwshInstalled: boolean | null;
  };
  readonly psV2Engine: {
    readonly featureState: string;
    readonly registryVersionPresent: boolean | null;
    readonly collectionMethod: string;
  };
  readonly scriptBlockLogging: {
    readonly enableScriptBlockLogging: number | null;
    readonly enableScriptBlockInvocationLogging: number | null;
    readonly wow64EnableScriptBlockLogging: number | null;
    readonly psCoreEnableScriptBlockLogging: number | null;
  };
  readonly moduleLogging: {
    readonly enableModuleLogging: number | null;
    readonly moduleNamesCount: number;
    readonly includesWildcard: boolean;
    readonly psCoreEnableModuleLogging: number | null;
  };
  readonly transcription: {
    readonly enableTranscripting: number | null;
    readonly enableInvocationHeader: number | null;
    readonly outputDirectoryConfigured: boolean;
  };
  readonly languageModeAndExecution: {
    readonly systemPsLockdownPolicy: string | null;
    readonly appLockerScriptEnforcementMode: number | null;
    readonly umciEnforcementStatus: number | null;
    readonly observedProcessLanguageMode: string;
    readonly isProcessLocalOnly: boolean;
    readonly machinePolicyExecutionPolicy: string | null;
    readonly localMachineExecutionPolicy: string | null;
  };
}

function asStr(v: unknown, fallback = 'Unknown', maxLen = 64): string {
  return typeof v === 'string' && v.trim() ? v.trim().slice(0, maxLen) : fallback;
}

function asNullableStr(v: unknown, maxLen = 64): string | null {
  return typeof v === 'string' && v.trim() ? v.trim().slice(0, maxLen) : null;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function normalizePowerShellSection(raw: Record<string, unknown>): NormalizedPowerShellSection {
  const rt = asRecord(raw.runtimeMetadata);
  const v2 = asRecord(raw.psV2Engine);
  const sb = asRecord(raw.scriptBlockLogging);
  const ml = asRecord(raw.moduleLogging);
  const tr = asRecord(raw.transcription);
  const lm = asRecord(raw.languageModeAndExecution);

  return {
    status: asStr(raw.status, 'ok', 32),
    runtimeMetadata: {
      psVersion: asStr(rt.psVersion, 'Unknown', 32),
      psEdition: asStr(rt.psEdition, 'Unknown', 32),
      pwshInstalled: asNullableBool(rt.pwshInstalled),
    },
    psV2Engine: {
      featureState: asStr(v2.featureState, 'Unknown', 48),
      registryVersionPresent: asNullableBool(v2.registryVersionPresent),
      collectionMethod: asStr(v2.collectionMethod, 'unknown', 48),
    },
    scriptBlockLogging: {
      enableScriptBlockLogging: asNullableInt(sb.enableScriptBlockLogging),
      enableScriptBlockInvocationLogging: asNullableInt(sb.enableScriptBlockInvocationLogging),
      wow64EnableScriptBlockLogging: asNullableInt(sb.wow64EnableScriptBlockLogging),
      psCoreEnableScriptBlockLogging: asNullableInt(sb.psCoreEnableScriptBlockLogging),
    },
    moduleLogging: {
      enableModuleLogging: asNullableInt(ml.enableModuleLogging),
      moduleNamesCount: asNullableInt(ml.moduleNamesCount) ?? 0,
      includesWildcard: Boolean(ml.includesWildcard),
      psCoreEnableModuleLogging: asNullableInt(ml.psCoreEnableModuleLogging),
    },
    transcription: {
      enableTranscripting: asNullableInt(tr.enableTranscripting),
      enableInvocationHeader: asNullableInt(tr.enableInvocationHeader),
      outputDirectoryConfigured: Boolean(tr.outputDirectoryConfigured),
    },
    languageModeAndExecution: {
      systemPsLockdownPolicy: asNullableStr(lm.systemPsLockdownPolicy, 32),
      appLockerScriptEnforcementMode: asNullableInt(lm.appLockerScriptEnforcementMode),
      umciEnforcementStatus: asNullableInt(lm.umciEnforcementStatus),
      observedProcessLanguageMode: asStr(lm.observedProcessLanguageMode, 'Unknown', 48),
      isProcessLocalOnly: lm.isProcessLocalOnly !== false,
      machinePolicyExecutionPolicy: asNullableStr(lm.machinePolicyExecutionPolicy, 48),
      localMachineExecutionPolicy: asNullableStr(lm.localMachineExecutionPolicy, 48),
    },
  };
}

export const windowsPowershellLoggingModule: ExecutableAssessmentModule = {
  id: WIN_PS_MODULE_ID,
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
            evidenceId: WIN_PS_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedWindowsBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.powershell;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_POWERSHELL_SECTION',
            stage: 'evidence_collection',
            message:
              'Windows offline evidence bundle does not contain a modules.powershell section (requires collector v1.1.0+).',
            evidenceId: WIN_PS_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildWindowsSectionEvidence({
      context,
      bundle,
      evidenceType: WIN_PS_EVIDENCE_ID,
      sectionName: 'powershell',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [WIN_PS_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const errors: AssessmentCollectionError[] = [];
    const ev = batch.evidence.find((e) => e.evidenceType === WIN_PS_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [WIN_PS_EVIDENCE_ID],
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
    const ev = validated.normalizedEvidence.find((e) => e.evidenceType === WIN_PS_EVIDENCE_ID);
    if (!ev) return [];

    const content = ev.content as Record<string, unknown>;
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours ?? 0);
    const host = (content.host ?? {}) as { hostnameIdentifier?: string };
    const section = normalizePowerShellSection(content.section as Record<string, unknown>);

    const evId = ev.evidenceId;
    const evSource = `${String(ev.sourceMetadata?.filename ?? 'windows-bundle.json')} :: modules.powershell`;
    const findings: AssessmentControlFindingDraft[] = [];

    // WIN-PS-000: Stale bundle check
    if (stale) {
      findings.push({
        moduleId: WIN_PS_MODULE_ID,
        controlId: 'WIN-PS-000',
        title: `Offline Windows Evidence Bundle Is Stale (${ageHours}h Old)`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: collectedAt`,
        technicalExplanation: `The Windows evidence bundle for '${host.hostnameIdentifier ?? 'unknown'}' was collected at ${ev.collectedAt} (${ageHours} hours ago, exceeding the 168-hour freshness threshold).`,
        riskAndImpact: 'PowerShell logging policies or WDAC/AppLocker enforcement may have changed since export.',
        remediationGuidance: 'Re-run collectors/windows/sovaeye-windows-collector.ps1 to capture a fresh snapshot.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    }

    // WIN-PS-001: Script Block Logging Policy
    const sbVal = section.scriptBlockLogging.enableScriptBlockLogging;
    const wow64Sb = section.scriptBlockLogging.wow64EnableScriptBlockLogging;
    const psCoreSb = section.scriptBlockLogging.psCoreEnableScriptBlockLogging;
    const sbConflict =
      (sbVal === 1 && wow64Sb === 0) ||
      (sbVal === 1 && section.runtimeMetadata.pwshInstalled === true && psCoreSb === 0);

    if (section.status === 'unavailable') {
      findings.push({
        moduleId: WIN_PS_MODULE_ID,
        controlId: 'WIN-PS-001',
        title: 'PowerShell Logging Policy Registry Telemetry Unavailable',
        severity: 'Informational',
        resultStatus: 'collection_error',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: scriptBlockLogging`,
        technicalExplanation:
          'PowerShell Group Policy registry paths could not be collected. Missing telemetry is NEVER treated as PASS.',
        riskAndImpact: 'Cannot verify whether obfuscated PowerShell payloads are captured in Event ID 4104.',
        remediationGuidance: 'Re-run collector with read access to HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    } else if (sbConflict) {
      findings.push({
        moduleId: WIN_PS_MODULE_ID,
        controlId: 'WIN-PS-001',
        title: 'Conflicting PowerShell Script Block Logging Across Runtime Architectures / Editions',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: scriptBlockLogging`,
        technicalExplanation: `Windows PowerShell 64-bit EnableScriptBlockLogging=1, but conflicting disabled policy detected on WOW64 (${String(wow64Sb)}) or PowerShell 7/Core (${String(psCoreSb)}, pwshInstalled=${String(section.runtimeMetadata.pwshInstalled)}). Attackers can invoke an unlogged PowerShell runtime to bypass logging.`,
        riskAndImpact: 'Inconsistent Script Block Logging across 32-bit/64-bit or PowerShell 7 runtimes creates blind spots.',
        remediationGuidance:
          'Ensure EnableScriptBlockLogging=1 is uniformly enforced across Windows PowerShell, WOW64, and PowerShellCore policy paths.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 18.10.88.2'],
      });
    } else if (sbVal === 1) {
      findings.push({
        moduleId: WIN_PS_MODULE_ID,
        controlId: 'WIN-PS-001',
        title: 'PowerShell Script Block Logging Enabled via Policy',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: scriptBlockLogging`,
        technicalExplanation: `EnableScriptBlockLogging=1 (EnableScriptBlockInvocationLogging=${String(section.scriptBlockLogging.enableScriptBlockInvocationLogging)}, PS ${section.runtimeMetadata.psVersion} ${section.runtimeMetadata.psEdition}). Limitation: Policy presence confirms configuration only; it does not verify downstream SIEM collection of Operational Event ID 4104.`,
        riskAndImpact: 'De-obfuscated PowerShell script blocks are configured for local Event ID 4104 logging.',
        remediationGuidance: 'No action required.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 18.10.88.2'],
      });
    } else {
      findings.push({
        moduleId: WIN_PS_MODULE_ID,
        controlId: 'WIN-PS-001',
        title: 'PowerShell Script Block Logging Not Enabled',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: scriptBlockLogging`,
        technicalExplanation: `EnableScriptBlockLogging is ${sbVal === 0 ? 'explicitly disabled (0)' : 'not configured (unset)'} in HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging.`,
        riskAndImpact:
          'Without Script Block Logging, encoded or dynamically constructed PowerShell commands execute without capturing full de-obfuscated script content in Event ID 4104.',
        remediationGuidance:
          'Enable "Turn on PowerShell Script Block Logging" (EnableScriptBlockLogging=1) via Group Policy across Windows PowerShell and PowerShell 7 if installed.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 18.10.88.2'],
      });
    }

    // WIN-PS-002: Module Logging & Transcription Policy
    const mlVal = section.moduleLogging.enableModuleLogging;
    const trVal = section.transcription.enableTranscripting;
    if (mlVal === 1 && (section.moduleLogging.includesWildcard || section.moduleLogging.moduleNamesCount > 0)) {
      if (trVal === 1) {
        findings.push({
          moduleId: WIN_PS_MODULE_ID,
          controlId: 'WIN-PS-002',
          title: 'PowerShell Module Logging and Transcription Policies Enabled',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: moduleLogging`,
          technicalExplanation: `EnableModuleLogging=1 (module entries: ${section.moduleLogging.moduleNamesCount}, wildcard=${String(section.moduleLogging.includesWildcard)}) and EnableTranscripting=1 (OutputDirectoryConfigured=${String(section.transcription.outputDirectoryConfigured)}). Note: SoVaEye never collects transcript files, command history, or script contents.`,
          riskAndImpact: 'Pipeline execution details and PowerShell session transcription are configured.',
          remediationGuidance: 'Ensure transcript output directories are write-only / protected from non-admin read access.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 18.10.88.1'],
        });
      } else {
        findings.push({
          moduleId: WIN_PS_MODULE_ID,
          controlId: 'WIN-PS-002',
          title: 'PowerShell Module Logging Enabled; Transcription Not Enabled (Advisory)',
          severity: 'Low',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: transcription`,
          technicalExplanation: `EnableModuleLogging=1 (wildcard=${String(section.moduleLogging.includesWildcard)}, modules=${section.moduleLogging.moduleNamesCount}), while EnableTranscripting=${String(trVal ?? 'not configured')}.`,
          riskAndImpact: 'Without transcription, interactive console output is not captured unless centrally forwarded via Event ID 4103/4104.',
          remediationGuidance:
            'Optionally enable PowerShell Transcription to a restricted central write-only share if required by incident response policy.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    } else if (mlVal === 1 && section.moduleLogging.moduleNamesCount === 0 && !section.moduleLogging.includesWildcard) {
      findings.push({
        moduleId: WIN_PS_MODULE_ID,
        controlId: 'WIN-PS-002',
        title: 'PowerShell Module Logging Enabled Without Any Target ModuleNames Configured',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: moduleLogging`,
        technicalExplanation:
          'EnableModuleLogging=1 is set, but ModuleNames is empty (no wildcard "*" or explicit module entries). No modules will actually emit Event ID 4103 unless ModuleNames is populated.',
        riskAndImpact: 'Effective module logging is inactive despite the top-level toggle being enabled.',
        remediationGuidance:
          'Configure ModuleNames to "*" (or targeted security-critical modules) under HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging\\ModuleNames.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        moduleId: WIN_PS_MODULE_ID,
        controlId: 'WIN-PS-002',
        title: 'PowerShell Module Logging Policy Not Enabled',
        severity: 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: moduleLogging`,
        technicalExplanation: `EnableModuleLogging is ${mlVal === 0 ? 'explicitly disabled (0)' : 'not configured (unset)'}; EnableTranscripting is ${String(trVal ?? 'unset')}.`,
        riskAndImpact:
          'Without Module Logging, pipeline execution details and parameter bindings (Event ID 4103) are not captured.',
        remediationGuidance:
          'Enable "Turn on Module Logging" via Group Policy with ModuleNames set to "*".',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Microsoft Windows Server Benchmark 18.10.88.1'],
      });
    }

    // WIN-PS-003: Legacy PowerShell v2 Engine Status (Logging Downgrade Vector)
    const v2Lower = section.psV2Engine.featureState.toLowerCase();
    const v2Enabled = v2Lower === 'enabled' || v2Lower === 'installed';
    const v2Disabled =
      v2Lower === 'disabled' ||
      v2Lower === 'removed' ||
      v2Lower === 'disabledwithpayloadremoved' ||
      v2Lower === 'notinstalled' ||
      v2Lower === 'available';

    if (v2Enabled) {
      findings.push({
        moduleId: WIN_PS_MODULE_ID,
        controlId: 'WIN-PS-003',
        title: 'Legacy Windows PowerShell 2.0 Engine Feature Enabled (Logging Bypass Risk)',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: psV2Engine`,
        technicalExplanation: `PowerShell v2 engine feature reports '${section.psV2Engine.featureState}' (method: ${section.psV2Engine.collectionMethod}). PowerShell 2.0 does not support Script Block Logging, AMSI, or Constrained Language Mode.`,
        riskAndImpact:
          'Attackers can run `powershell.exe -Version 2` to bypass Script Block Logging, AMSI inspection, and modern PowerShell defenses.',
        remediationGuidance:
          'Disable and remove the MicrosoftWindowsPowerShellV2 and MicrosoftWindowsPowerShellV2Root Windows features.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['Microsoft PowerShell 2.0 Deprecation', 'MITRE ATT&CK T1059.001'],
      });
    } else if (v2Disabled) {
      findings.push({
        moduleId: WIN_PS_MODULE_ID,
        controlId: 'WIN-PS-003',
        title: 'Legacy Windows PowerShell 2.0 Engine Feature Disabled/Removed',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: psV2Engine`,
        technicalExplanation: `PowerShell v2 engine feature state is '${section.psV2Engine.featureState}' (method: ${section.psV2Engine.collectionMethod}), preventing v2 downgrade bypasses.`,
        riskAndImpact: 'PowerShell v2 logging/AMSI downgrade vector is mitigated.',
        remediationGuidance: 'No action required.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        moduleId: WIN_PS_MODULE_ID,
        controlId: 'WIN-PS-003',
        title: 'Legacy PowerShell 2.0 Engine Feature State Unavailable',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: psV2Engine`,
        technicalExplanation: `PowerShell v2 feature state is '${section.psV2Engine.featureState}' (Registry Engine present=${String(section.psV2Engine.registryVersionPresent)}). Elevated read access to Windows optional features is needed to confirm removal; unknown state is NEVER treated as PASS.`,
        riskAndImpact: 'Cannot verify whether PowerShell v2 downgrade attacks are prevented.',
        remediationGuidance:
          'Re-run collector as Administrator or inspect Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    }

    // WIN-PS-004: Constrained Language Mode & Execution Policy Posture
    // STRICT RULE: Never claim global CLM enforcement based only on a local process observation!
    const lm = section.languageModeAndExecution;
    const umciEnforced = lm.umciEnforcementStatus === 2;
    const appLockerEnforced = lm.appLockerScriptEnforcementMode === 1;
    const envLockdown = lm.systemPsLockdownPolicy === '4';
    const hasConfiguredClmPolicy = umciEnforced || appLockerEnforced || envLockdown;
    const observedClm = lm.observedProcessLanguageMode.toLowerCase() === 'constrainedlanguage';
    const observedFull = lm.observedProcessLanguageMode.toLowerCase() === 'fulllanguage';

    const policySources: string[] = [];
    if (umciEnforced) policySources.push('WDAC/UMCI EnforcementStatus=2');
    if (appLockerEnforced) policySources.push('AppLocker Script EnforcementMode=1');
    if (envLockdown) policySources.push('System __PSLockdownPolicy=4');

    const policyVsProcessConflict =
      (hasConfiguredClmPolicy && observedFull) || (!hasConfiguredClmPolicy && observedClm);

    if (policyVsProcessConflict) {
      findings.push({
        moduleId: WIN_PS_MODULE_ID,
        controlId: 'WIN-PS-004',
        title: hasConfiguredClmPolicy
          ? 'Constrained Language Policy Configured, But Collector Process Observed FullLanguage'
          : 'Collector Process Observed ConstrainedLanguage Without Verified System-Wide WDAC/AppLocker Policy',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: languageModeAndExecution`,
        technicalExplanation: hasConfiguredClmPolicy
          ? `Configured CLM enforcement indicator(s) present (${policySources.join(', ')}), yet collector process observed '${lm.observedProcessLanguageMode}' (often expected if collector ran as trusted Administrator under AppLocker exemptions, or indicates policy is not yet enforced globally). ExecutionPolicy: MachinePolicy=${lm.machinePolicyExecutionPolicy ?? 'unset'}, LocalMachine=${lm.localMachineExecutionPolicy ?? 'unset'}.`
          : `The local collector process observed '${lm.observedProcessLanguageMode}', but NO system-wide enforcement policy (WDAC/UMCI=2, AppLocker Script EnforcementMode=1, or System __PSLockdownPolicy=4) was verified. SoVaEye NEVER claims global Constrained Language Mode enforcement based solely on a single local process observation.`,
        riskAndImpact:
          'Without verified system-wide WDAC or AppLocker enforcement, standard users may still launch unrestricted FullLanguage PowerShell sessions.',
        remediationGuidance:
          'Verify WDAC (Windows Defender Application Control) or AppLocker Script Rules enforcement across standard user accounts.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    } else if (hasConfiguredClmPolicy && observedClm) {
      findings.push({
        moduleId: WIN_PS_MODULE_ID,
        controlId: 'WIN-PS-004',
        title: 'Constrained Language Mode Policy Configured and Observed',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: languageModeAndExecution`,
        technicalExplanation: `System-wide CLM enforcement indicator(s) verified (${policySources.join(', ')}) and collector process observed '${lm.observedProcessLanguageMode}'. ExecutionPolicy: MachinePolicy=${lm.machinePolicyExecutionPolicy ?? 'unset'}, LocalMachine=${lm.localMachineExecutionPolicy ?? 'unset'}. Limitation: Offline policy inspection does not execute test payloads across all user contexts.`,
        riskAndImpact: 'PowerShell Constrained Language Mode limits arbitrary .NET reflection and Win32 API invocation.',
        remediationGuidance: 'No action required.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if (
      lm.umciEnforcementStatus === null &&
      lm.appLockerScriptEnforcementMode === null &&
      lm.systemPsLockdownPolicy === null &&
      lm.observedProcessLanguageMode === 'Unknown'
    ) {
      findings.push({
        moduleId: WIN_PS_MODULE_ID,
        controlId: 'WIN-PS-004',
        title: 'PowerShell Constrained Language Mode Evidence Unavailable',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: languageModeAndExecution`,
        technicalExplanation:
          'Neither WDAC/AppLocker enforcement policies nor local PowerShell LanguageMode were collected. Missing evidence is NEVER treated as PASS.',
        riskAndImpact: 'Cannot verify whether PowerShell Constrained Language Mode is enforced.',
        remediationGuidance: 'Re-run sovaeye-windows-collector.ps1 to inspect AppLocker, DeviceGuard UMCI, and environment policy keys.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    } else {
      const execPolicyNote =
        lm.machinePolicyExecutionPolicy || lm.localMachineExecutionPolicy
          ? ` ExecutionPolicy: MachinePolicy=${lm.machinePolicyExecutionPolicy ?? 'unset'}, LocalMachine=${lm.localMachineExecutionPolicy ?? 'unset'} (note: ExecutionPolicy is a safety guardrail, not a security boundary).`
          : '';
      findings.push({
        moduleId: WIN_PS_MODULE_ID,
        controlId: 'WIN-PS-004',
        title: 'PowerShell Constrained Language Mode Not Enforced by System Policy',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: languageModeAndExecution`,
        technicalExplanation: `No system-wide Constrained Language Mode enforcement policy detected (WDAC UMCI=${String(lm.umciEnforcementStatus)}, AppLocker Script EnforcementMode=${String(lm.appLockerScriptEnforcementMode)}, System __PSLockdownPolicy=${String(lm.systemPsLockdownPolicy)}; observed collector process LanguageMode='${lm.observedProcessLanguageMode}').${execPolicyNote}`,
        riskAndImpact:
          'FullLanguage PowerShell allows arbitrary .NET type creation, reflective assembly loading, and COM/Win32 API calls by standard users.',
        remediationGuidance:
          'Deploy Windows Defender Application Control (WDAC) or AppLocker Script Rules in Enforced mode to enforce Constrained Language Mode for non-administrative users.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['Microsoft PowerShell Constrained Language Mode Guidance'],
      });
    }

    return findings;
  },
};
