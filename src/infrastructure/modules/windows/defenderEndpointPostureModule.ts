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

export const WIN_DEFENDER_MODULE_ID = 'win_defender_endpoint_posture';
export const WIN_DEFENDER_EVIDENCE_ID = 'win_defender_status';

interface DefenderSectionNormalized {
  readonly status: string;
  readonly service: { readonly present: boolean; readonly status: string; readonly startMode: string };
  readonly cmdletAvailable: boolean;
  readonly computerStatus: {
    readonly amServiceEnabled: boolean | null;
    readonly antivirusEnabled: boolean | null;
    readonly antispywareEnabled: boolean | null;
    readonly realTimeProtectionEnabled: boolean | null;
    readonly behaviorMonitorEnabled: boolean | null;
    readonly ioavProtectionEnabled: boolean | null;
    readonly niseEnabled: boolean | null;
    readonly isTamperProtected: boolean | null;
    readonly tamperProtectionSource: string | null;
    readonly amRunningMode: string | null;
    readonly antivirusSignatureAge: number | null;
    readonly antivirusSignatureLastUpdated: string | null;
    readonly antivirusSignatureVersion: string | null;
  } | null;
  readonly preferences: {
    readonly mapsReporting: number | null;
    readonly submitSamplesConsent: number | null;
    readonly puaProtection: number | null;
    readonly disableRealtimeMonitoring: boolean | null;
    readonly disableBehaviorMonitoring: boolean | null;
    readonly asrRules: readonly { readonly ruleId: string; readonly action: number }[];
    readonly exclusionPaths: readonly string[];
    readonly exclusionExtensions: readonly string[];
    readonly exclusionProcesses: readonly string[];
    readonly exclusionsTruncated: boolean;
  } | null;
  readonly thirdPartyAvProducts: readonly { readonly displayName: string; readonly productState: number }[];
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asNullableStr(v: unknown, maxLen = 128): string | null {
  return typeof v === 'string' && v.trim() ? v.trim().slice(0, maxLen) : null;
}

function normalizeDefenderSection(raw: Record<string, unknown>): DefenderSectionNormalized {
  const svc =
    raw.service && typeof raw.service === 'object' && !Array.isArray(raw.service)
      ? (raw.service as Record<string, unknown>)
      : {};
  const cs =
    raw.computerStatus && typeof raw.computerStatus === 'object' && !Array.isArray(raw.computerStatus)
      ? (raw.computerStatus as Record<string, unknown>)
      : null;
  const pref =
    raw.preferences && typeof raw.preferences === 'object' && !Array.isArray(raw.preferences)
      ? (raw.preferences as Record<string, unknown>)
      : null;

  const thirdPartyRaw = Array.isArray(raw.thirdPartyAvProducts) ? raw.thirdPartyAvProducts : [];
  const thirdPartyAvProducts = thirdPartyRaw
    .slice(0, 15)
    .filter((p): p is Record<string, unknown> => Boolean(p && typeof p === 'object'))
    .map((p) => ({
      displayName: asNullableStr(p.displayName, 128) ?? 'Unknown AV',
      productState: asNullableInt(p.productState) ?? 0,
    }));

  return {
    status: asNullableStr(raw.status, 32) ?? 'ok',
    service: {
      present: Boolean(svc.present),
      status: asNullableStr(svc.status, 32) ?? 'Unknown',
      startMode: asNullableStr(svc.startMode, 32) ?? 'Unknown',
    },
    cmdletAvailable: Boolean(raw.cmdletAvailable),
    computerStatus: cs
      ? {
          amServiceEnabled: asNullableBool(cs.amServiceEnabled),
          antivirusEnabled: asNullableBool(cs.antivirusEnabled),
          antispywareEnabled: asNullableBool(cs.antispywareEnabled),
          realTimeProtectionEnabled: asNullableBool(cs.realTimeProtectionEnabled),
          behaviorMonitorEnabled: asNullableBool(cs.behaviorMonitorEnabled),
          ioavProtectionEnabled: asNullableBool(cs.ioavProtectionEnabled),
          niseEnabled: asNullableBool(cs.niseEnabled),
          isTamperProtected: asNullableBool(cs.isTamperProtected),
          tamperProtectionSource: asNullableStr(cs.tamperProtectionSource, 64),
          amRunningMode: asNullableStr(cs.amRunningMode, 64),
          antivirusSignatureAge: asNullableInt(cs.antivirusSignatureAge),
          antivirusSignatureLastUpdated: asNullableStr(cs.antivirusSignatureLastUpdated, 48),
          antivirusSignatureVersion: asNullableStr(cs.antivirusSignatureVersion, 48),
        }
      : null,
    preferences: pref
      ? {
          mapsReporting: asNullableInt(pref.mapsReporting),
          submitSamplesConsent: asNullableInt(pref.submitSamplesConsent),
          puaProtection: asNullableInt(pref.puaProtection),
          disableRealtimeMonitoring: asNullableBool(pref.disableRealtimeMonitoring),
          disableBehaviorMonitoring: asNullableBool(pref.disableBehaviorMonitoring),
          asrRules: Array.isArray(pref.asrRules)
            ? pref.asrRules
                .slice(0, 50)
                .filter((r): r is Record<string, unknown> => Boolean(r && typeof r === 'object'))
                .map((r) => ({
                  ruleId: asNullableStr(r.ruleId, 64) ?? '',
                  action: asNullableInt(r.action) ?? 0,
                }))
                .filter((r) => r.ruleId.length > 0)
            : [],
          exclusionPaths: Array.isArray(pref.exclusionPaths)
            ? pref.exclusionPaths
                .slice(0, 100)
                .filter((x): x is string => typeof x === 'string' && x.trim().length > 0)
                .map((x) => x.trim().slice(0, 200))
            : [],
          exclusionExtensions: Array.isArray(pref.exclusionExtensions)
            ? pref.exclusionExtensions
                .slice(0, 100)
                .filter((x): x is string => typeof x === 'string' && x.trim().length > 0)
                .map((x) => x.trim().slice(0, 32))
            : [],
          exclusionProcesses: Array.isArray(pref.exclusionProcesses)
            ? pref.exclusionProcesses
                .slice(0, 100)
                .filter((x): x is string => typeof x === 'string' && x.trim().length > 0)
                .map((x) => x.trim().slice(0, 128))
            : [],
          exclusionsTruncated: Boolean(pref.exclusionsTruncated),
        }
      : null,
    thirdPartyAvProducts,
  };
}

const RISKY_EXCLUSION_PATH_PATTERNS = [
  /^[a-z]:\\?\*?$/i, // Whole drive e.g. C:\ or C:\*
  /^\\?\*$/,
  /^(?:%temp%|%tmp%|c:\\temp|c:\\windows\\temp|c:\\users|c:\\programdata|c:\\windows)\\?\*?$/i,
];
const RISKY_EXCLUSION_EXTENSIONS = new Set([
  'exe',
  '.exe',
  'dll',
  '.dll',
  'ps1',
  '.ps1',
  'bat',
  '.bat',
  'cmd',
  '.cmd',
  'vbs',
  '.vbs',
  'js',
  '.js',
  'scr',
  '.scr',
  '*',
]);
const RISKY_EXCLUSION_PROCESSES = new Set([
  'powershell.exe',
  'pwsh.exe',
  'cmd.exe',
  'wscript.exe',
  'cscript.exe',
  'mshta.exe',
  'rundll32.exe',
  'regsvr32.exe',
]);

export const windowsDefenderEndpointPostureModule: ExecutableAssessmentModule = {
  id: WIN_DEFENDER_MODULE_ID,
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
            evidenceId: WIN_DEFENDER_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedWindowsBundleEnvelope = parsed.bundle;
    const rawDefender = bundle.modules.defender;
    if (!rawDefender || typeof rawDefender !== 'object' || Array.isArray(rawDefender)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_DEFENDER_SECTION',
            stage: 'evidence_collection',
            message: 'Windows offline evidence bundle does not contain a modules.defender section.',
            evidenceId: WIN_DEFENDER_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildWindowsSectionEvidence({
      context,
      bundle,
      evidenceType: WIN_DEFENDER_EVIDENCE_ID,
      sectionName: 'defender',
      sectionData: rawDefender as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [WIN_DEFENDER_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const errors: AssessmentCollectionError[] = [];
    const ev = batch.evidence.find((e) => e.evidenceType === WIN_DEFENDER_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [WIN_DEFENDER_EVIDENCE_ID],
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
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<AssessmentControlFindingDraft[]> {
    const ev = validated.normalizedEvidence.find((e) => e.evidenceType === WIN_DEFENDER_EVIDENCE_ID);
    if (!ev) return [];

    const content = ev.content as Record<string, unknown>;
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours ?? 0);
    const section = normalizeDefenderSection(content.section as Record<string, unknown>);

    const rawMaxSigAge = context.moduleSettings?.maxSignatureAgeDays;
    const maxSignatureAgeDays =
      typeof rawMaxSigAge === 'number' && Number.isFinite(rawMaxSigAge) && rawMaxSigAge >= 1 && rawMaxSigAge <= 30
        ? Math.floor(rawMaxSigAge)
        : 7;

    const evId = ev.evidenceId;
    const evSource = `${String(ev.sourceMetadata?.filename ?? 'windows-bundle.json')} :: modules.defender`;
    const findings: AssessmentControlFindingDraft[] = [];

    if (stale) {
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-000',
        title: `Offline Evidence Bundle Is Stale (${ageHours}h Old)`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: collectedAt`,
        technicalExplanation: `Evidence was collected at ${ev.collectedAt} (${ageHours} hours prior to evaluation).`,
        riskAndImpact: 'Defender protection state and signature freshness may have changed since export.',
        remediationGuidance: 'Collect a fresh offline Windows evidence bundle.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    }

    // Detect active third-party AV / EDR or Defender Passive Mode to avoid false positives
    const nonDefenderProducts = section.thirdPartyAvProducts.filter(
      (p) => !/windows defender|microsoft defender/i.test(p.displayName)
    );
    const runningModeLower = (section.computerStatus?.amRunningMode ?? '').toLowerCase();
    const isPassiveOrThirdParty =
      runningModeLower.includes('passive') ||
      runningModeLower.includes('edr block') ||
      nonDefenderProducts.length > 0;

    if (isPassiveOrThirdParty) {
      const thirdPartyLabel = nonDefenderProducts.map((p) => p.displayName).join(', ');
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-001',
        title: 'Third-Party Antivirus / EDR or Defender Passive Mode Detected',
        severity: 'Informational',
        resultStatus: 'not_applicable',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: AMRunningMode / SecurityCenter2`,
        technicalExplanation: `Microsoft Defender is operating in '${section.computerStatus?.amRunningMode ?? 'non-primary'}' mode${thirdPartyLabel ? ` alongside registered security product(s): ${thirdPartyLabel}` : ''}. Native Defender active-mode checks are marked not_applicable to prevent false positives.`,
        riskAndImpact:
          'Endpoint protection efficacy depends on the active third-party EDR/AV solution, which is outside native Microsoft Defender telemetry scope.',
        remediationGuidance:
          'Verify health, tamper protection, and policy coverage directly in your primary EDR management console.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
      return findings;
    }

    if (!section.cmdletAvailable || !section.computerStatus) {
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-001',
        title: 'Microsoft Defender Telemetry Unavailable (Cmdlet Missing or Query Failed)',
        severity: 'Informational',
        resultStatus: 'collection_error',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: Get-MpComputerStatus`,
        technicalExplanation: `Defender PowerShell status could not be queried (cmdletAvailable=${String(section.cmdletAvailable)}, WinDefend service=${section.service.status}/${section.service.startMode}). Host may have Defender feature uninstalled or rely on a third-party EDR on a Server SKU without SecurityCenter2.`,
        riskAndImpact: 'Endpoint antimalware posture cannot be verified from this bundle.',
        remediationGuidance:
          'Confirm whether Microsoft Defender Antivirus feature is installed or document the active third-party EDR agent.',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
      return findings;
    }

    const cs = section.computerStatus;
    const pref = section.preferences;

    // WIN-DEF-001: Service & Core Engine Status
    const serviceRunning = section.service.present && section.service.status.toLowerCase() === 'running';
    if (!serviceRunning || cs.amServiceEnabled === false || cs.antivirusEnabled === false) {
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-001',
        title: 'Microsoft Defender Antivirus Service or Engine Is Disabled',
        severity: 'Critical',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: WinDefend / AMServiceEnabled`,
        technicalExplanation: `WinDefend service status=${section.service.status} (startMode=${section.service.startMode}), AMServiceEnabled=${String(cs.amServiceEnabled)}, AntivirusEnabled=${String(cs.antivirusEnabled)}, AMRunningMode=${cs.amRunningMode ?? 'unknown'}.`,
        riskAndImpact:
          'Without an active antimalware engine (and with no registered third-party EDR observed), malware execution goes undetected on the host.',
        remediationGuidance:
          'Enable and start the Microsoft Defender Antivirus service (WinDefend) via Group Policy / MDM, or verify third-party EDR coverage.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-001',
        title: `Microsoft Defender Antivirus Service Active (${cs.amRunningMode ?? 'Normal'})`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: WinDefend / AMServiceEnabled`,
        technicalExplanation: `WinDefend service is Running (${section.service.startMode}), AMServiceEnabled=true, AntivirusEnabled=true.`,
        riskAndImpact: 'Core Microsoft Defender engine is operational.',
        remediationGuidance: 'Continue enforcing Defender protection policies.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // WIN-DEF-002: Real-Time Protection & Behavior Monitoring (with conflict detection)
    const rtpConflict =
      (cs.realTimeProtectionEnabled === true && pref?.disableRealtimeMonitoring === true) ||
      (cs.behaviorMonitorEnabled === true && pref?.disableBehaviorMonitoring === true);

    if (rtpConflict) {
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-002',
        title: 'Conflicting Defender Real-Time / Behavior Monitoring State Observed',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: Get-MpComputerStatus vs Get-MpPreference`,
        technicalExplanation: `Contradictory telemetry: Get-MpComputerStatus reports RealTimeProtectionEnabled=${String(cs.realTimeProtectionEnabled)} / BehaviorMonitorEnabled=${String(cs.behaviorMonitorEnabled)} while Get-MpPreference reports DisableRealtimeMonitoring=${String(pref?.disableRealtimeMonitoring)} / DisableBehaviorMonitoring=${String(pref?.disableBehaviorMonitoring)}.`,
        riskAndImpact:
          'Conflicting runtime vs preference telemetry may indicate tamper-protection override, stale WMI cache, or policy conflict and cannot be evaluated as PASS.',
        remediationGuidance:
          'Inspect Microsoft Defender policies and Tamper Protection status directly on the host.',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    } else if (cs.realTimeProtectionEnabled === false || cs.behaviorMonitorEnabled === false) {
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-002',
        title: 'Microsoft Defender Real-Time Protection or Behavior Monitoring Disabled',
        severity: 'Critical',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: computerStatus`,
        technicalExplanation: `Observed RealTimeProtectionEnabled=${String(cs.realTimeProtectionEnabled)}, BehaviorMonitorEnabled=${String(cs.behaviorMonitorEnabled)}, IoavProtectionEnabled=${String(cs.ioavProtectionEnabled)}.`,
        riskAndImpact:
          'Disabling real-time scanning or behavior monitoring allows malicious binaries, scripts, and ransomware to execute without on-access interception.',
        remediationGuidance:
          'Enable Real-Time Protection and Behavior Monitoring via Group Policy / Intune Defender Antivirus policies.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-002',
        title: 'Real-Time Protection & Behavior Monitoring Enabled',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: computerStatus`,
        technicalExplanation: `RealTimeProtectionEnabled=true, BehaviorMonitorEnabled=true, IoavProtectionEnabled=${String(cs.ioavProtectionEnabled)}.`,
        riskAndImpact: 'Active on-access and behavioral malware protection is enabled.',
        remediationGuidance: 'Keep real-time and behavior monitoring enforced via policy.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // WIN-DEF-003: Cloud-Delivered Protection (MAPS) & Tamper Protection
    const cloudIssues: string[] = [];
    const mapsDisabled = pref !== null && pref.mapsReporting === 0;
    if (mapsDisabled) {
      cloudIssues.push('Cloud-delivered protection (MAPSReporting=0) is disabled');
    }
    if (cs.isTamperProtected === false) {
      cloudIssues.push('Tamper Protection (IsTamperProtected=false) is disabled');
    }

    if (cloudIssues.length > 0) {
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-003',
        title: `Defender Cloud Protection or Tamper Protection Gap (${cloudIssues.length})`,
        severity: cs.isTamperProtected === false ? 'High' : 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: IsTamperProtected / MAPSReporting`,
        technicalExplanation: `${cloudIssues.join('; ')}.${cs.tamperProtectionSource ? ` TamperProtectionSource=${cs.tamperProtectionSource}.` : ''}`,
        riskAndImpact:
          'Without Tamper Protection, privileged malware can disable Defender locally; without MAPS cloud protection, detection of rapidly emerging threats is degraded.',
        remediationGuidance:
          'Enable Tamper Protection via Microsoft Defender for Endpoint / Intune and set MAPSReporting to Advanced (2) or Basic (1).',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if (cs.isTamperProtected === null && pref === null) {
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-003',
        title: 'Tamper Protection & Cloud Reporting State Unavailable',
        severity: 'Informational',
        resultStatus: 'not_assessed',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: IsTamperProtected / preferences`,
        technicalExplanation:
          'IsTamperProtected property and Get-MpPreference cloud reporting settings were not available on this host/SKU.',
        riskAndImpact: 'Cloud protection and tamper resistance could not be confirmed.',
        remediationGuidance:
          'Verify Tamper Protection and MAPS settings via elevated Defender console or MDE portal.',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    } else {
      const tamperNote =
        cs.isTamperProtected === true
          ? `IsTamperProtected=true (${cs.tamperProtectionSource ?? 'enabled'})`
          : 'IsTamperProtected=unavailable on SKU';
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-003',
        title: 'Defender Cloud-Delivered Protection & Tamper Protection Configured',
        severity: 'Informational',
        resultStatus: cs.isTamperProtected === null ? 'warning' : 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: IsTamperProtected / MAPSReporting`,
        technicalExplanation: `${tamperNote}; MAPSReporting=${pref?.mapsReporting ?? 'unavailable'}.`,
        riskAndImpact:
          cs.isTamperProtected === null
            ? 'MAPS is enabled, but Tamper Protection state could not be observed on this Windows SKU.'
            : 'Defender settings are protected against unauthorized local tampering and backed by cloud intelligence.',
        remediationGuidance: 'Keep Tamper Protection and cloud protection enabled.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // WIN-DEF-004: Antimalware Signature Freshness
    if (cs.antivirusSignatureAge === null) {
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-004',
        title: 'Antimalware Signature Age Unavailable',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: antivirusSignatureAge`,
        technicalExplanation: 'AntivirusSignatureAge was not reported by Get-MpComputerStatus.',
        riskAndImpact: 'Signature currency could not be verified.',
        remediationGuidance: 'Check Defender definition update history directly on the host.',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    } else if (cs.antivirusSignatureAge > maxSignatureAgeDays) {
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-004',
        title: `Stale Microsoft Defender Signatures (${cs.antivirusSignatureAge} Days Old)`,
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: antivirusSignatureAge`,
        technicalExplanation: `Antivirus signatures (version ${cs.antivirusSignatureVersion ?? 'unknown'}, last updated ${cs.antivirusSignatureLastUpdated ?? 'unknown'}) are ${cs.antivirusSignatureAge} days old, exceeding the ${maxSignatureAgeDays}-day threshold.`,
        riskAndImpact: 'Outdated antimalware definitions fail to detect recently cataloged malware signatures.',
        remediationGuidance:
          'Verify Defender signature update channels (Windows Update / WSUS / UNC share) and run Update-MpSignature.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-004',
        title: `Defender Signatures Current (${cs.antivirusSignatureAge}d Old)`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: antivirusSignatureAge`,
        technicalExplanation: `AntivirusSignatureVersion=${cs.antivirusSignatureVersion ?? 'unknown'}, age=${cs.antivirusSignatureAge} day(s) (<= ${maxSignatureAgeDays}-day threshold).`,
        riskAndImpact: 'Antimalware signature definitions are up to date.',
        remediationGuidance: 'Continue automated daily signature updates.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // WIN-DEF-005: Risky Exclusions & Attack Surface Reduction (ASR) Rules
    if (!pref) {
      findings.push({
        moduleId: WIN_DEFENDER_MODULE_ID,
        controlId: 'WIN-DEF-005',
        title: 'Defender Exclusions & ASR Preferences Could Not Be Collected',
        severity: 'Informational',
        resultStatus: 'collection_error',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: Get-MpPreference`,
        technicalExplanation:
          'Get-MpPreference output was unavailable (often restricted to local Administrators when Defender hardening is enabled).',
        riskAndImpact: 'Potentially dangerous scan exclusions and ASR rule coverage could not be verified.',
        remediationGuidance:
          'Re-run sovaeye-windows-collector.ps1 with elevated read-only Administrator privileges.',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
    } else {
      const riskyPaths = pref.exclusionPaths.filter((p) =>
        RISKY_EXCLUSION_PATH_PATTERNS.some((rx) => rx.test(p.trim()))
      );
      const riskyExts = pref.exclusionExtensions.filter((e) =>
        RISKY_EXCLUSION_EXTENSIONS.has(e.trim().toLowerCase())
      );
      const riskyProcs = pref.exclusionProcesses.filter((p) => {
        const base = p.trim().split(/[\\/]/).pop()?.toLowerCase() ?? '';
        return RISKY_EXCLUSION_PROCESSES.has(base);
      });

      const asrBlockCount = pref.asrRules.filter((r) => r.action === 1).length;
      const asrAuditCount = pref.asrRules.filter((r) => r.action === 2).length;

      if (riskyPaths.length > 0 || riskyExts.length > 0 || riskyProcs.length > 0) {
        const details: string[] = [];
        if (riskyPaths.length > 0) details.push(`broad paths [${riskyPaths.join(', ')}]`);
        if (riskyExts.length > 0) details.push(`executable/script extensions [${riskyExts.join(', ')}]`);
        if (riskyProcs.length > 0) details.push(`script/shell interpreters [${riskyProcs.join(', ')}]`);
        findings.push({
          moduleId: WIN_DEFENDER_MODULE_ID,
          controlId: 'WIN-DEF-005',
          title: 'Overly Broad Microsoft Defender Scan Exclusions Detected',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: preferences.exclusions`,
          technicalExplanation: `Detected high-risk Defender exclusions: ${details.join('; ')} (ASR rules: ${asrBlockCount} block, ${asrAuditCount} audit).`,
          riskAndImpact:
            'Broad drive, temporary directory, executable extension, or interpreter exclusions create blind spots routinely abused by attackers to evade Defender.',
          remediationGuidance:
            'Remove overly broad exclusions and scope any operationally necessary exclusions to specific signed application paths.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else if (asrBlockCount === 0 && asrAuditCount === 0) {
        findings.push({
          moduleId: WIN_DEFENDER_MODULE_ID,
          controlId: 'WIN-DEF-005',
          title: 'No Attack Surface Reduction (ASR) Rules Configured',
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: preferences.asrRules`,
          technicalExplanation: `No high-risk Defender exclusions detected (${pref.exclusionPaths.length} path, ${pref.exclusionExtensions.length} extension, ${pref.exclusionProcesses.length} process exclusions), but zero ASR rules are enabled in Block or Audit mode.`,
          riskAndImpact:
            'Without ASR rules, common post-exploitation techniques (Office child processes, credential theft from LSASS, obfuscated scripts) lack behavioral blocking.',
          remediationGuidance:
            'Deploy Microsoft Attack Surface Reduction rules starting in Audit mode and transitioning to Block mode via Group Policy or Intune.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else {
        findings.push({
          moduleId: WIN_DEFENDER_MODULE_ID,
          controlId: 'WIN-DEF-005',
          title: `Defender ASR Rules Active (${asrBlockCount} Block, ${asrAuditCount} Audit) & Clean Exclusions`,
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: preferences`,
          technicalExplanation: `ASR rules configured (${asrBlockCount} Block, ${asrAuditCount} Audit) with no overly broad drive, extension, or interpreter exclusions observed.`,
          riskAndImpact: 'Attack Surface Reduction rules and scoped exclusions strengthen endpoint defense.',
          remediationGuidance: 'Periodically review ASR audit telemetry and exclusions.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    return findings;
  },
};
