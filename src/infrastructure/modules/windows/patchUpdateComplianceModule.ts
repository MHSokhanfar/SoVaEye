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
  type WindowsHostIdentity,
  type WindowsVersionSupportResult,
} from './bundleSchema.ts';

export const WIN_PATCH_MODULE_ID = 'win_patch_update_compliance';
export const WIN_PATCH_EVIDENCE_ID = 'win_os_hotfix_inventory';

interface HotfixRecord {
  readonly hotFixId: string;
  readonly description: string;
  readonly installedOn: string | null;
}

interface PatchSectionNormalized {
  readonly status: string;
  readonly hotfixQuerySucceeded: boolean;
  readonly hotfixesTruncated: boolean;
  readonly hotfixes: readonly HotfixRecord[];
  readonly pendingReboot: {
    readonly cbsRebootPending: boolean;
    readonly windowsUpdateRebootReq: boolean;
    readonly pendingFileRenameOpsCount: number;
    readonly anyPending: boolean;
  };
  readonly windowsUpdateService: {
    readonly present: boolean;
    readonly status: string;
    readonly startMode: string;
  };
  readonly windowsUpdatePolicy: {
    readonly noAutoUpdate: boolean | null;
    readonly auOptions: number | null;
    readonly useWUServer: boolean | null;
    readonly wsusServerPresent: boolean;
    readonly wsusUsesHttps: boolean | null;
  };
}

function normalizePatchSection(raw: Record<string, unknown>): PatchSectionNormalized {
  const rawHotfixes = Array.isArray(raw.hotfixes) ? raw.hotfixes : [];
  const hotfixes: HotfixRecord[] = rawHotfixes
    .slice(0, 100)
    .filter((h): h is Record<string, unknown> => Boolean(h && typeof h === 'object'))
    .map((h) => ({
      hotFixId: typeof h.hotFixId === 'string' ? h.hotFixId.trim().slice(0, 32) : '',
      description: typeof h.description === 'string' ? h.description.trim().slice(0, 64) : '',
      installedOn:
        typeof h.installedOn === 'string' && h.installedOn.trim()
          ? h.installedOn.trim().slice(0, 48)
          : null,
    }))
    .filter((h) => h.hotFixId.length > 0);

  const pr =
    raw.pendingReboot && typeof raw.pendingReboot === 'object' && !Array.isArray(raw.pendingReboot)
      ? (raw.pendingReboot as Record<string, unknown>)
      : {};
  const svc =
    raw.windowsUpdateService &&
    typeof raw.windowsUpdateService === 'object' &&
    !Array.isArray(raw.windowsUpdateService)
      ? (raw.windowsUpdateService as Record<string, unknown>)
      : {};
  const pol =
    raw.windowsUpdatePolicy &&
    typeof raw.windowsUpdatePolicy === 'object' &&
    !Array.isArray(raw.windowsUpdatePolicy)
      ? (raw.windowsUpdatePolicy as Record<string, unknown>)
      : {};

  const cbs = Boolean(pr.cbsRebootPending);
  const wuReq = Boolean(pr.windowsUpdateRebootReq);

  return {
    status: typeof raw.status === 'string' ? raw.status.trim() : 'ok',
    hotfixQuerySucceeded: Boolean(raw.hotfixQuerySucceeded),
    hotfixesTruncated: Boolean(raw.hotfixesTruncated),
    hotfixes,
    pendingReboot: {
      cbsRebootPending: cbs,
      windowsUpdateRebootReq: wuReq,
      pendingFileRenameOpsCount:
        typeof pr.pendingFileRenameOpsCount === 'number' && Number.isFinite(pr.pendingFileRenameOpsCount)
          ? Math.max(0, Math.floor(pr.pendingFileRenameOpsCount))
          : 0,
      anyPending: Boolean(pr.anyPending) || cbs || wuReq,
    },
    windowsUpdateService: {
      present: Boolean(svc.present),
      status: typeof svc.status === 'string' ? svc.status.trim() : 'Unknown',
      startMode: typeof svc.startMode === 'string' ? svc.startMode.trim() : 'Unknown',
    },
    windowsUpdatePolicy: {
      noAutoUpdate: typeof pol.noAutoUpdate === 'boolean' ? pol.noAutoUpdate : null,
      auOptions:
        typeof pol.auOptions === 'number' && Number.isFinite(pol.auOptions) ? pol.auOptions : null,
      useWUServer: typeof pol.useWUServer === 'boolean' ? pol.useWUServer : null,
      wsusServerPresent: Boolean(pol.wsusServerPresent),
      wsusUsesHttps: typeof pol.wsusUsesHttps === 'boolean' ? pol.wsusUsesHttps : null,
    },
  };
}

export const windowsPatchUpdateComplianceModule: ExecutableAssessmentModule = {
  id: WIN_PATCH_MODULE_ID,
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
            evidenceId: WIN_PATCH_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedWindowsBundleEnvelope = parsed.bundle;
    const rawPatch = bundle.modules.patch;
    if (!rawPatch || typeof rawPatch !== 'object' || Array.isArray(rawPatch)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_PATCH_SECTION',
            stage: 'evidence_collection',
            message: 'Windows offline evidence bundle does not contain a modules.patch section.',
            evidenceId: WIN_PATCH_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildWindowsSectionEvidence({
      context,
      bundle,
      evidenceType: WIN_PATCH_EVIDENCE_ID,
      sectionName: 'patch',
      sectionData: rawPatch as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [WIN_PATCH_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const errors: AssessmentCollectionError[] = [];
    const ev = batch.evidence.find((e) => e.evidenceType === WIN_PATCH_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [WIN_PATCH_EVIDENCE_ID],
        errors,
      };
    }

    const content = ev.content as Record<string, unknown>;
    const rawSection = content.section;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      errors.push({
        code: 'INVALID_PATCH_EVIDENCE',
        stage: 'evidence_validation',
        message: 'Patch evidence section is missing or not a JSON object.',
        evidenceId: WIN_PATCH_EVIDENCE_ID,
        recoverable: true,
        timestamp: new Date().toISOString(),
      });
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [WIN_PATCH_EVIDENCE_ID],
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
    const ev = validated.normalizedEvidence.find((e) => e.evidenceType === WIN_PATCH_EVIDENCE_ID);
    if (!ev) return [];

    const content = ev.content as Record<string, unknown>;
    const host = content.host as WindowsHostIdentity;
    const versionSupport = content.versionSupport as WindowsVersionSupportResult;
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours ?? 0);
    const section = normalizePatchSection(content.section as Record<string, unknown>);
    const collectedMs = new Date(ev.collectedAt).getTime();

    const rawMaxAge = context.moduleSettings?.maxPatchAgeDays;
    const maxPatchAgeDays =
      typeof rawMaxAge === 'number' && Number.isFinite(rawMaxAge) && rawMaxAge >= 7 && rawMaxAge <= 180
        ? Math.floor(rawMaxAge)
        : 35;

    const evId = ev.evidenceId;
    const evSource = `${String(ev.sourceMetadata?.filename ?? 'windows-bundle.json')} :: modules.patch`;
    const findings: AssessmentControlFindingDraft[] = [];

    if (stale) {
      findings.push({
        moduleId: WIN_PATCH_MODULE_ID,
        controlId: 'WIN-PATCH-000',
        title: `Offline Evidence Bundle Is Stale (${ageHours}h Old)`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: collectedAt`,
        technicalExplanation: `Evidence was collected at ${ev.collectedAt} (${ageHours} hours prior to evaluation), exceeding the 168-hour freshness threshold.`,
        riskAndImpact:
          'Patch compliance and pending reboot status may have changed since collection.',
        remediationGuidance:
          'Re-run collectors/windows/sovaeye-windows-collector.ps1 on the target host to generate a fresh snapshot.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
    }

    // WIN-PATCH-001: OS Edition & Build Lifecycle Status
    if (versionSupport.isKnownEol || versionSupport.lifecycle === 'eol') {
      findings.push({
        moduleId: WIN_PATCH_MODULE_ID,
        controlId: 'WIN-PATCH-001',
        title: `End-of-Life Windows Release Detected (${versionSupport.displayName})`,
        severity: 'Critical',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: host.buildNumber`,
        technicalExplanation: `Host reports ${versionSupport.displayName} (Build ${versionSupport.buildString}, Edition=${host.editionId}). ${versionSupport.supportNote}`,
        riskAndImpact:
          'End-of-life operating systems no longer receive standard security updates from Microsoft, leaving known vulnerabilities permanently unpatched unless enrolled in verified ESU.',
        remediationGuidance:
          'Plan an in-place upgrade or migration to a currently supported Windows Server (2022/2025) or Windows 11 release.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if (!versionSupport.supported) {
      findings.push({
        moduleId: WIN_PATCH_MODULE_ID,
        controlId: 'WIN-PATCH-001',
        title: `Unverified or Unsupported Windows Build (${versionSupport.buildString})`,
        severity: 'Informational',
        resultStatus: 'not_assessed',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: host.buildNumber`,
        technicalExplanation: `${versionSupport.supportNote} Lifecycle compliance cannot be automatically verified for this build.`,
        riskAndImpact:
          'Unverified Windows builds may be preview, custom LTSC, or legacy releases whose servicing status requires manual verification.',
        remediationGuidance:
          'Confirm Microsoft servicing lifecycle status for this exact Windows build and SKU manually.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    } else if (versionSupport.lifecycle === 'extended_or_eos') {
      findings.push({
        moduleId: WIN_PATCH_MODULE_ID,
        controlId: 'WIN-PATCH-001',
        title: `Windows Build Approaching or Past Standard Servicing (${versionSupport.displayName})`,
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: host.buildNumber`,
        technicalExplanation: `Host reports ${versionSupport.displayName} (Build ${versionSupport.buildString}, Edition=${host.editionId}). ${versionSupport.supportNote}`,
        riskAndImpact:
          'Workstation editions past mainstream servicing require verified Enterprise/Education servicing or Extended Security Updates (ESU) to continue receiving security patches.',
        remediationGuidance:
          'Verify ESU/Enterprise servicing eligibility or upgrade to a fully supported Windows 11 release.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        moduleId: WIN_PATCH_MODULE_ID,
        controlId: 'WIN-PATCH-001',
        title: `Supported Windows Release Verified (${versionSupport.displayName})`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: host.buildNumber`,
        technicalExplanation: `Host reports ${versionSupport.displayName} (Build ${versionSupport.buildString}, Edition=${host.editionId}, Arch=${host.architecture}). ${versionSupport.supportNote}`,
        riskAndImpact: 'Operating system build is within an actively serviced Microsoft release branch.',
        remediationGuidance: 'Continue applying monthly cumulative security updates on schedule.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // WIN-PATCH-002: Installed Hotfix Recency (with strict honesty about local history scope)
    if (!section.hotfixQuerySucceeded) {
      findings.push({
        moduleId: WIN_PATCH_MODULE_ID,
        controlId: 'WIN-PATCH-002',
        title: 'Installed Update Metadata Could Not Be Collected',
        severity: 'Informational',
        resultStatus: 'collection_error',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: Win32_QuickFixEngineering`,
        technicalExplanation:
          'Collector reported that Win32_QuickFixEngineering hotfix enumeration failed. Patch recency cannot be determined.',
        riskAndImpact:
          'Missing local hotfix metadata prevents verifying whether recent cumulative security updates were installed.',
        remediationGuidance:
          'Verify WMI/CIM service health and re-run the read-only collector with appropriate privileges.',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
    } else if (section.hotfixes.length === 0) {
      findings.push({
        moduleId: WIN_PATCH_MODULE_ID,
        controlId: 'WIN-PATCH-002',
        title: 'No Installed Hotfix Records Observed in Local WMI Inventory',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: hotfixes`,
        technicalExplanation:
          'Win32_QuickFixEngineering returned zero hotfix records. This may indicate a newly imaged host, stripped WMI metadata, or an unpatched system.',
        riskAndImpact:
          'Without hotfix install timestamps, patch currency cannot be verified from offline evidence.',
        remediationGuidance:
          'Verify installed cumulative updates via Windows Update history or enterprise patch management (WSUS/Intune/MECM).',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    } else {
      const datedHotfixes = section.hotfixes
        .map((hf) => ({
          ...hf,
          ts: hf.installedOn ? new Date(hf.installedOn).getTime() : Number.NaN,
        }))
        .filter((hf) => Number.isFinite(hf.ts))
        .sort((a, b) => b.ts - a.ts);

      if (datedHotfixes.length === 0) {
        findings.push({
          moduleId: WIN_PATCH_MODULE_ID,
          controlId: 'WIN-PATCH-002',
          title: `Installed Hotfixes (${section.hotfixes.length}) Lack Parseable Installation Dates`,
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: hotfixes`,
          technicalExplanation: `Observed ${section.hotfixes.length} hotfix record(s) (${section.hotfixes
            .slice(0, 5)
            .map((h) => h.hotFixId)
            .join(', ')}), but none contained a valid InstalledOn date.`,
          riskAndImpact: 'Elapsed patch age cannot be computed without valid installation timestamps.',
          remediationGuidance:
            'Inspect Windows Update history or WSUS/MECM compliance reports to confirm patch currency.',
          confidence: 'Low',
          evidenceQuality: 'partial',
        });
      } else {
        const latest = datedHotfixes[0];
        const refNow = Number.isFinite(collectedMs) ? collectedMs : Date.now();
        const daysSinceLast = Math.max(0, Math.floor((refNow - latest.ts) / (1000 * 60 * 60 * 24)));
        const truncNote = section.hotfixesTruncated
          ? ' (collector list truncated to bounded ceiling; verify full history if needed)'
          : '';

        if (daysSinceLast > maxPatchAgeDays) {
          findings.push({
            moduleId: WIN_PATCH_MODULE_ID,
            controlId: 'WIN-PATCH-002',
            title: `Most Recent Local Hotfix Is ${daysSinceLast} Days Old (Exceeds ${maxPatchAgeDays}-Day Policy)`,
            severity: daysSinceLast > 90 ? 'High' : 'Medium',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: hotfixes[${latest.hotFixId}]`,
            technicalExplanation: `Latest recorded local update is ${latest.hotFixId} (${latest.description || 'Update'}) installed on ${latest.installedOn} (${daysSinceLast} days before collection)${truncNote}. Threshold: ${maxPatchAgeDays} days.`,
            riskAndImpact:
              'Systems that miss monthly Patch Tuesday cumulative updates remain exposed to publicly disclosed Windows kernel and service vulnerabilities.',
            remediationGuidance:
              'Review pending Microsoft security updates via Windows Update, WSUS, or MECM/Intune and deploy the latest cumulative update.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else {
          findings.push({
            moduleId: WIN_PATCH_MODULE_ID,
            controlId: 'WIN-PATCH-002',
            title: `Recent Local Update Recorded (${latest.hotFixId}, ${daysSinceLast}d Ago — Local History Only)`,
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: hotfixes[${latest.hotFixId}]`,
            technicalExplanation: `Most recent locally recorded hotfix ${latest.hotFixId} (${latest.description || 'Update'}) was installed ${daysSinceLast} day(s) before collection (within ${maxPatchAgeDays}-day threshold)${truncNote}. Note: Local WMI hotfix history confirms recent servicing activity only and does not prove absence of unpatched CVEs or third-party software vulnerabilities.`,
            riskAndImpact:
              'Recent cumulative update installation lowers exposure to known OS vulnerabilities, though authoritative patch compliance still requires WSUS/MECM or authenticated vulnerability catalog verification.',
            remediationGuidance:
              'Cross-check local hotfix history with centralized patch management to verify zero missing security KBs.',
            confidence: 'Medium',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    // WIN-PATCH-003: Pending Reboot Indicators
    if (section.pendingReboot.anyPending) {
      const reasons: string[] = [];
      if (section.pendingReboot.cbsRebootPending) reasons.push('Component Based Servicing (RebootPending)');
      if (section.pendingReboot.windowsUpdateRebootReq) reasons.push('Windows Update (RebootRequired)');
      findings.push({
        moduleId: WIN_PATCH_MODULE_ID,
        controlId: 'WIN-PATCH-003',
        title: 'Pending System Reboot Required to Complete Security Servicing',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: pendingReboot`,
        technicalExplanation: `Active servicing reboot flags detected: ${reasons.join('; ') || 'Pending reboot flag set'} (PendingFileRenameOperations count: ${section.pendingReboot.pendingFileRenameOpsCount}).`,
        riskAndImpact:
          'Staged OS and kernel security patches do not take full effect until the host completes its pending restart.',
        remediationGuidance:
          'Schedule a maintenance restart to finalize staged security updates and verify reboot flags clear.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        moduleId: WIN_PATCH_MODULE_ID,
        controlId: 'WIN-PATCH-003',
        title: 'No CBS or Windows Update Pending Reboot Flags Detected',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: pendingReboot`,
        technicalExplanation: `CBS RebootPending and Windows Update RebootRequired registry keys are absent (PendingFileRenameOperations count: ${section.pendingReboot.pendingFileRenameOpsCount}).`,
        riskAndImpact: 'Installed Windows servicing updates are not blocked waiting for a reboot.',
        remediationGuidance: 'No immediate reboot required for OS servicing.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // WIN-PATCH-004: Windows Update Service & Policy Configuration
    const svcDisabled =
      section.windowsUpdateService.present &&
      section.windowsUpdateService.startMode.toLowerCase() === 'disabled';
    const pol = section.windowsUpdatePolicy;
    const conflictingAuPolicy =
      pol.noAutoUpdate === true && pol.auOptions !== null && pol.auOptions >= 3;

    if (conflictingAuPolicy) {
      findings.push({
        moduleId: WIN_PATCH_MODULE_ID,
        controlId: 'WIN-PATCH-004',
        title: 'Conflicting Windows Update Automatic Servicing Policy Detected',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: windowsUpdatePolicy`,
        technicalExplanation: `Policy sets NoAutoUpdate=1 while simultaneously configuring AUOptions=${pol.auOptions} (wuauserv=${section.windowsUpdateService.status}/${section.windowsUpdateService.startMode}).`,
        riskAndImpact:
          'Contradictory Windows Update registry policies can cause unintended automatic-update disablement.',
        remediationGuidance:
          'Reconcile Group Policy / MDM Windows Update settings so NoAutoUpdate and AUOptions are consistent.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if ((svcDisabled || pol.noAutoUpdate === true) && !pol.useWUServer) {
      findings.push({
        moduleId: WIN_PATCH_MODULE_ID,
        controlId: 'WIN-PATCH-004',
        title: 'Windows Update Automatic Servicing Appears Disabled Without WSUS Policy',
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: windowsUpdateService/windowsUpdatePolicy`,
        technicalExplanation: `Observed wuauserv status=${section.windowsUpdateService.status} (startMode=${section.windowsUpdateService.startMode}), NoAutoUpdate=${String(pol.noAutoUpdate)}, UseWUServer=${String(pol.useWUServer)}.`,
        riskAndImpact:
          'Disabling Windows Update without an alternative enterprise patching pipeline (WSUS/MECM/Intune) prevents timely delivery of security patches.',
        remediationGuidance:
          'Re-enable Windows Update automatic servicing or configure managed WSUS/MECM/Intune patching with TLS.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if (pol.useWUServer && pol.wsusServerPresent && pol.wsusUsesHttps === false) {
      findings.push({
        moduleId: WIN_PATCH_MODULE_ID,
        controlId: 'WIN-PATCH-004',
        title: 'WSUS Update Server Configured Over Unencrypted HTTP',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: windowsUpdatePolicy.wsusUsesHttps`,
        technicalExplanation:
          'Host is configured with UseWUServer=1 pointing to an HTTP (non-HTTPS) WSUS server URL.',
        riskAndImpact:
          'Unencrypted HTTP WSUS channels expose update metadata and increase risk of on-path tampering or WSUS spoofing attacks.',
        remediationGuidance:
          'Configure WSUS with TLS (HTTPS) and enforce signed update verification via Group Policy.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if (!section.windowsUpdateService.present) {
      findings.push({
        moduleId: WIN_PATCH_MODULE_ID,
        controlId: 'WIN-PATCH-004',
        title: 'Windows Update Service (wuauserv) Status Unavailable',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: windowsUpdateService`,
        technicalExplanation: 'wuauserv service metadata was not reported in the collected snapshot.',
        riskAndImpact: 'Unable to confirm whether the Windows Update service is enabled.',
        remediationGuidance: 'Verify wuauserv service configuration directly on the host.',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
    } else {
      findings.push({
        moduleId: WIN_PATCH_MODULE_ID,
        controlId: 'WIN-PATCH-004',
        title: 'Windows Update Service & Servicing Policy Enabled',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: windowsUpdateService`,
        technicalExplanation: `wuauserv is present (status=${section.windowsUpdateService.status}, startMode=${section.windowsUpdateService.startMode}); NoAutoUpdate=${String(pol.noAutoUpdate)}, UseWUServer=${String(pol.useWUServer)}${pol.wsusUsesHttps === true ? ' (HTTPS)' : ''}.`,
        riskAndImpact: 'Host servicing stack is configured to receive updates.',
        remediationGuidance: 'Maintain regular patch compliance monitoring.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    return findings;
  },
};
