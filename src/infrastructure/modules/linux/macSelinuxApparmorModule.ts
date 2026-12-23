import type {
  AssessmentCollectionError,
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  ExecutableAssessmentModule,
} from '../types.ts';
import {
  buildLinuxSectionEvidence,
  parseAndValidateLinuxOfflineBundle,
  parseLinuxFileRecord,
  type LinuxBundleCollectionErrorRecord,
  type LinuxCollectedFileRecord,
  type LinuxDistributionSupportResult,
} from './bundleSchema.ts';

export const LINUX_MAC_MODULE_ID = 'linux_mac_selinux_apparmor';
export const LINUX_MAC_EVIDENCE_ID = 'linux_mac_status';

interface ParsedAppArmorStatus {
  readonly loadedProfiles: number;
  readonly enforceProfiles: number;
  readonly complainProfiles: number;
  readonly unconfinedWithProfiles: number;
  readonly source: 'json' | 'text';
}

function parseSelinuxConfig(content: string | null): {
  mode: string | null;
  policyType: string | null;
} {
  if (!content) return { mode: null, policyType: null };
  let mode: string | null = null;
  let policyType: string | null = null;
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) continue;
    const key = line.slice(0, eqIdx).trim().toUpperCase();
    const val = line.slice(eqIdx + 1).trim().replace(/^["']|["']$/g, '').toLowerCase();
    if (key === 'SELINUX') mode = val;
    if (key === 'SELINUXTYPE') policyType = val;
  }
  return { mode, policyType };
}

function parseSestatusOutput(text: string | null): {
  status: string | null;
  currentMode: string | null;
  configMode: string | null;
  policyName: string | null;
} {
  if (!text) return { status: null, currentMode: null, configMode: null, policyName: null };
  const extract = (label: RegExp): string | null => {
    for (const line of text.split(/\r?\n/)) {
      const m = label.exec(line);
      if (m && m[1]) return m[1].trim().toLowerCase();
    }
    return null;
  };
  return {
    status: extract(/^SELinux status:\s*(.+)$/i),
    currentMode: extract(/^Current mode:\s*(.+)$/i),
    configMode: extract(/^Mode from config file:\s*(.+)$/i),
    policyName: extract(/^Loaded policy name:\s*(.+)$/i),
  };
}

function parseAppArmorStatus(
  aaStatusJson: string | null,
  aaStatusText: string | null
): ParsedAppArmorStatus | null {
  if (aaStatusJson && aaStatusJson.trim()) {
    try {
      const parsed = JSON.parse(aaStatusJson) as Record<string, unknown>;
      const profiles =
        parsed.profiles && typeof parsed.profiles === 'object' && !Array.isArray(parsed.profiles)
          ? (parsed.profiles as Record<string, unknown>)
          : null;
      if (profiles) {
        let enforce = 0;
        let complain = 0;
        for (const mode of Object.values(profiles)) {
          const m = String(mode ?? '').toLowerCase();
          if (m === 'enforce') enforce++;
          else if (m === 'complain') complain++;
        }
        const loaded = Object.keys(profiles).length;
        const processes =
          parsed.processes && typeof parsed.processes === 'object' && !Array.isArray(parsed.processes)
            ? (parsed.processes as Record<string, unknown>)
            : null;
        let unconfinedWithProfiles = 0;
        if (processes) {
          for (const entries of Object.values(processes)) {
            if (!Array.isArray(entries)) continue;
            for (const entry of entries) {
              if (
                entry &&
                typeof entry === 'object' &&
                String((entry as Record<string, unknown>).status ?? '').toLowerCase() === 'unconfined'
              ) {
                unconfinedWithProfiles++;
              }
            }
          }
        }
        return {
          loadedProfiles: loaded,
          enforceProfiles: enforce,
          complainProfiles: complain,
          unconfinedWithProfiles,
          source: 'json',
        };
      }
    } catch {
      // Fall through to text parser
    }
  }

  if (aaStatusText && aaStatusText.trim()) {
    const loadedMatch = /(\d+)\s+profiles?\s+are\s+loaded/i.exec(aaStatusText);
    const enforceMatch = /(\d+)\s+profiles?\s+are\s+in\s+enforce\s+mode/i.exec(aaStatusText);
    const complainMatch = /(\d+)\s+profiles?\s+are\s+in\s+complain\s+mode/i.exec(aaStatusText);
    const unconfinedMatch =
      /(\d+)\s+processes?\s+are\s+unconfined\s+but\s+have\s+a\s+profile\s+defined/i.exec(aaStatusText);

    if (loadedMatch || enforceMatch || complainMatch) {
      return {
        loadedProfiles: loadedMatch ? Number(loadedMatch[1]) : 0,
        enforceProfiles: enforceMatch ? Number(enforceMatch[1]) : 0,
        complainProfiles: complainMatch ? Number(complainMatch[1]) : 0,
        unconfinedWithProfiles: unconfinedMatch ? Number(unconfinedMatch[1]) : 0,
        source: 'text',
      };
    }
  }

  return null;
}

export const linuxMacSelinuxApparmorModule: ExecutableAssessmentModule = {
  id: LINUX_MAC_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(context: AssessmentModuleExecutionContext) {
    const validated = parseAndValidateLinuxOfflineBundle(context.offlineSnapshot);
    if (!validated.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: validated.code,
            stage: 'evidence_collection',
            message: validated.message,
            evidenceId: LINUX_MAC_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawMac = validated.bundle.modules.mac;
    if (!rawMac || typeof rawMac !== 'object' || Array.isArray(rawMac)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_MAC_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Linux bundle does not contain a modules.mac evidence section (requires collector schema v1.1.0+).',
            evidenceId: LINUX_MAC_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildLinuxSectionEvidence({
      context,
      bundle: validated.bundle,
      evidenceType: LINUX_MAC_EVIDENCE_ID,
      sectionName: 'mac',
      sectionData: rawMac as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [LINUX_MAC_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(batch) {
    const errors: AssessmentCollectionError[] = [];
    const ev = batch.evidence.find((e) => e.evidenceType === LINUX_MAC_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [LINUX_MAC_EVIDENCE_ID],
        errors: [
          {
            code: 'MISSING_REQUIRED_EVIDENCE',
            stage: 'evidence_validation',
            message: 'Required Linux MAC (SELinux / AppArmor) evidence artifact is missing.',
            evidenceId: LINUX_MAC_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const content = ev.content as Record<string, unknown>;
    const section = content.section as Record<string, unknown> | undefined;
    if (!section || typeof section !== 'object') {
      errors.push({
        code: 'MALFORMED_MAC_SECTION',
        stage: 'evidence_validation',
        message: 'MAC evidence section is malformed.',
        evidenceId: LINUX_MAC_EVIDENCE_ID,
        recoverable: false,
        timestamp: new Date().toISOString(),
      });
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [LINUX_MAC_EVIDENCE_ID],
        errors,
      };
    }

    const rawSelinux =
      section.selinux && typeof section.selinux === 'object' && !Array.isArray(section.selinux)
        ? (section.selinux as Record<string, unknown>)
        : {};
    const rawApparmor =
      section.apparmor && typeof section.apparmor === 'object' && !Array.isArray(section.apparmor)
        ? (section.apparmor as Record<string, unknown>)
        : {};

    const selinuxConfigFile = parseLinuxFileRecord(rawSelinux.configFile);
    const aaService =
      rawApparmor.service && typeof rawApparmor.service === 'object'
        ? (rawApparmor.service as Record<string, unknown>)
        : null;

    const normalizedContent = {
      ...content,
      normalizedMac: {
        selinux: {
          available: Boolean(rawSelinux.available),
          getenforce:
            typeof rawSelinux.getenforce === 'string' && rawSelinux.getenforce.trim()
              ? rawSelinux.getenforce.trim()
              : null,
          sestatus:
            typeof rawSelinux.sestatus === 'string' && rawSelinux.sestatus.trim()
              ? rawSelinux.sestatus
              : null,
          configFile: selinuxConfigFile,
        },
        apparmor: {
          available: Boolean(rawApparmor.available),
          kernelEnabled:
            typeof rawApparmor.kernelEnabled === 'string' && rawApparmor.kernelEnabled.trim()
              ? rawApparmor.kernelEnabled.trim().toUpperCase()
              : null,
          service: aaService
            ? {
                service: String(aaService.service ?? 'apparmor'),
                active: String(aaService.active ?? 'unknown').trim().toLowerCase(),
                enabled: String(aaService.enabled ?? 'unknown').trim().toLowerCase(),
              }
            : null,
          aaStatusJson:
            typeof rawApparmor.aaStatusJson === 'string' && rawApparmor.aaStatusJson.trim()
              ? rawApparmor.aaStatusJson
              : null,
          aaStatusText:
            typeof rawApparmor.aaStatusText === 'string' && rawApparmor.aaStatusText.trim()
              ? rawApparmor.aaStatusText
              : null,
        },
        unconfinedNetworkDaemons: Array.isArray(section.unconfinedNetworkDaemons)
          ? section.unconfinedNetworkDaemons
              .map((v) => String(v ?? '').trim())
              .filter(Boolean)
          : [],
      },
    };

    return {
      valid: true,
      normalizedEvidence: [{ ...ev, content: normalizedContent }],
      missingRequiredEvidenceIds: [],
      errors,
    };
  },

  async evaluateSecurityChecks(validated) {
    const ev = validated.normalizedEvidence[0];
    const evId = ev.evidenceId;
    const evSource = `${ev.sourceMetadata?.filename ?? 'offline-bundle'} :: modules.mac`;
    const content = ev.content as Record<string, unknown>;
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours ?? 0);
    const distro = content.distroSupport as LinuxDistributionSupportResult;
    const bundleErrors = (content.bundleErrors as LinuxBundleCollectionErrorRecord[]) ?? [];

    const mac = content.normalizedMac as {
      selinux: {
        available: boolean;
        getenforce: string | null;
        sestatus: string | null;
        configFile: LinuxCollectedFileRecord | null;
      };
      apparmor: {
        available: boolean;
        kernelEnabled: string | null;
        service: { service: string; active: string; enabled: string } | null;
        aaStatusJson: string | null;
        aaStatusText: string | null;
      };
      unconfinedNetworkDaemons: string[];
    };

    const findings: AssessmentControlFindingDraft[] = [];

    if (stale) {
      findings.push({
        moduleId: LINUX_MAC_MODULE_ID,
        controlId: 'LNX-MAC-000',
        title: 'Offline MAC Evidence Bundle Is Stale',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Evidence bundle was collected ${ageHours} hours ago, exceeding the 168-hour freshness threshold.`,
        riskAndImpact: 'MAC enforcement mode or loaded confinement profiles may have changed since collection.',
        remediationGuidance: 'Re-run sovaeye-linux-collector.sh to obtain a fresh offline evidence bundle.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    }

    if (!distro.supported) {
      findings.push({
        moduleId: LINUX_MAC_MODULE_ID,
        controlId: 'LNX-MAC-DISTRO',
        title: `Linux Distribution '${distro.displayName}' Outside Supported MAC Matrix`,
        severity: 'Informational',
        resultStatus: 'not_assessed',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: /etc/os-release`,
        technicalExplanation: `${distro.supportNote} Expected MAC framework defaults cannot be inferred safely for unsupported distributions.`,
        riskAndImpact: 'Distribution-specific SELinux vs AppArmor baseline expectations are unverified.',
        remediationGuidance: 'Review Mandatory Access Control posture manually or run against a supported Linux LTS/enterprise release.',
        confidence: 'High',
        evidenceQuality: 'partial',
      });
      return findings;
    }

    const expectedFramework: 'selinux' | 'apparmor' =
      distro.family === 'rhel_family' ? 'selinux' : 'apparmor';

    const selinuxParsedConf = parseSelinuxConfig(mac.selinux.configFile?.content ?? null);
    const sestatusParsed = parseSestatusOutput(mac.selinux.sestatus);
    const selinuxRuntimeMode = (
      mac.selinux.getenforce ??
      sestatusParsed.currentMode ??
      (sestatusParsed.status === 'disabled' ? 'disabled' : null)
    )?.toLowerCase() ?? null;

    const aaParsed = parseAppArmorStatus(mac.apparmor.aaStatusJson, mac.apparmor.aaStatusText);
    const aaKernelActive = mac.apparmor.kernelEnabled === 'Y' || mac.apparmor.kernelEnabled === '1';
    const aaServiceActive = mac.apparmor.service?.active === 'active';
    const aaServiceEnabled = mac.apparmor.service?.enabled === 'enabled';

    const selinuxActive =
      selinuxRuntimeMode === 'enforcing' || selinuxRuntimeMode === 'permissive';
    const apparmorActive = aaKernelActive || aaServiceActive || (aaParsed !== null && aaParsed.loadedProfiles > 0);

    // LNX-MAC-001: Active MAC Framework & Enforcement Mode
    if (selinuxActive && apparmorActive) {
      findings.push({
        moduleId: LINUX_MAC_MODULE_ID,
        controlId: 'LNX-MAC-001',
        title: 'Conflicting MAC Evidence: Both SELinux and AppArmor Reported Active',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Evidence reports both SELinux (runtime=${selinuxRuntimeMode}) and AppArmor (kernelEnabled=${mac.apparmor.kernelEnabled ?? 'unknown'}, service=${mac.apparmor.service?.active ?? 'unknown'}) active simultaneously.`,
        riskAndImpact: 'Standard enterprise Linux kernels typically enforce a single primary MAC LSM; conflicting evidence indicates collector anomaly or non-standard LSM stacking.',
        remediationGuidance: 'Verify active LSM stack via `/sys/kernel/security/lsm` and confirm intended enforcing MAC framework.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    } else if (expectedFramework === 'selinux' || (selinuxActive && !apparmorActive)) {
      // Evaluate SELinux path
      if (!mac.selinux.available && !mac.selinux.configFile?.exists) {
        findings.push({
          moduleId: LINUX_MAC_MODULE_ID,
          controlId: 'LNX-MAC-001',
          title: 'SELinux Not Installed or Unavailable on RHEL-Family Host',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: selinux`,
          technicalExplanation: `Expected SELinux on ${distro.displayName}, but neither getenforce/sestatus nor /etc/selinux/config was detected.`,
          riskAndImpact: 'Without Mandatory Access Control, compromised daemons are constrained only by discretionary UID/GID permissions.',
          remediationGuidance: 'Install selinux-policy-targeted and enable SELinux in enforcing mode (`SELINUX=enforcing` in `/etc/selinux/config`).',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Configure SELinux'],
        });
      } else if (!selinuxRuntimeMode) {
        findings.push({
          moduleId: LINUX_MAC_MODULE_ID,
          controlId: 'LNX-MAC-001',
          title: 'SELinux Runtime Enforcement Mode Could Not Be Verified',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: selinux`,
          technicalExplanation: 'Neither `getenforce` nor `sestatus` runtime output was present in collected evidence.',
          riskAndImpact: 'Cannot verify whether SELinux is actively enforcing in the running kernel.',
          remediationGuidance: 'Ensure `getenforce` and `sestatus` are available and re-run the read-only collector.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else if (selinuxRuntimeMode === 'disabled') {
        findings.push({
          moduleId: LINUX_MAC_MODULE_ID,
          controlId: 'LNX-MAC-001',
          title: 'SELinux Is Disabled at Runtime',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: getenforce / sestatus`,
          technicalExplanation: `SELinux runtime state is 'disabled' on ${distro.displayName}.`,
          riskAndImpact: 'Mandatory Access Control confinement is completely inactive, leaving network-facing daemons unconfined.',
          remediationGuidance: 'Set `SELINUX=enforcing` and `SELINUXTYPE=targeted` in `/etc/selinux/config`, relabel filesystem, and reboot.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Ensure SELinux state is enforcing'],
        });
      } else if (selinuxRuntimeMode === 'permissive') {
        findings.push({
          moduleId: LINUX_MAC_MODULE_ID,
          controlId: 'LNX-MAC-001',
          title: 'SELinux Is Running in Permissive Mode (Non-Enforcing)',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: getenforce / sestatus`,
          technicalExplanation: `SELinux runtime mode is 'permissive' (policy=${sestatusParsed.policyName ?? selinuxParsedConf.policyType ?? 'unknown'}). Policy violations are logged but not blocked.`,
          riskAndImpact: 'Permissive mode does not prevent exploitation or lateral confinement escapes.',
          remediationGuidance: 'Resolve AVC denials and switch SELinux to enforcing mode (`setenforce 1` and `SELINUX=enforcing`).',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Ensure SELinux mode is enforcing'],
        });
      } else if (selinuxRuntimeMode === 'enforcing') {
        findings.push({
          moduleId: LINUX_MAC_MODULE_ID,
          controlId: 'LNX-MAC-001',
          title: 'SELinux Is Active in Enforcing Mode',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: getenforce / sestatus`,
          technicalExplanation: `SELinux is actively enforcing (policy=${sestatusParsed.policyName ?? selinuxParsedConf.policyType ?? 'targeted'}).`,
          riskAndImpact: 'Provides kernel-enforced Mandatory Access Control confinement for confined services.',
          remediationGuidance: 'Maintain SELinux in enforcing mode and monitor AVC denials.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Ensure SELinux mode is enforcing'],
        });
      }

      // LNX-MAC-002: SELinux Persistent Configuration & Runtime/Persistent Drift
      if (mac.selinux.configFile?.exists && mac.selinux.configFile.readable) {
        const persistedMode = selinuxParsedConf.mode;
        if (!persistedMode) {
          findings.push({
            moduleId: LINUX_MAC_MODULE_ID,
            controlId: 'LNX-MAC-002',
            title: 'SELinux Persistent Mode Missing in /etc/selinux/config',
            severity: 'Medium',
            resultStatus: 'warning',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: /etc/selinux/config`,
            technicalExplanation: 'No `SELINUX=` directive was parsed from `/etc/selinux/config`.',
            riskAndImpact: 'Boot-time SELinux enforcement posture is ambiguous.',
            remediationGuidance: 'Explicitly configure `SELINUX=enforcing` and `SELINUXTYPE=targeted` in `/etc/selinux/config`.',
            confidence: 'Medium',
            evidenceQuality: 'partial',
          });
        } else if (persistedMode !== 'enforcing') {
          findings.push({
            moduleId: LINUX_MAC_MODULE_ID,
            controlId: 'LNX-MAC-002',
            title: `SELinux Persistent Boot Configuration Set to '${persistedMode}'`,
            severity: 'High',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: /etc/selinux/config`,
            technicalExplanation: `/etc/selinux/config sets SELINUX=${persistedMode} (runtime=${selinuxRuntimeMode ?? 'unknown'}).${selinuxRuntimeMode === 'enforcing' ? ' Runtime/persistent drift detected: enforcing mode will be lost on next reboot.' : ''}`,
            riskAndImpact: 'The host will boot without enforcing SELinux confinement after restart.',
            remediationGuidance: 'Set `SELINUX=enforcing` in `/etc/selinux/config`.',
            confidence: 'High',
            evidenceQuality: 'verified',
            benchmarkMapping: ['CIS Linux Benchmark: Ensure SELinux is not disabled in /etc/selinux/config'],
          });
        } else {
          findings.push({
            moduleId: LINUX_MAC_MODULE_ID,
            controlId: 'LNX-MAC-002',
            title: 'SELinux Persistent Boot Configuration Enforcing',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: /etc/selinux/config`,
            technicalExplanation: `/etc/selinux/config enforces SELINUX=enforcing (policy=${selinuxParsedConf.policyType ?? 'targeted'}).`,
            riskAndImpact: 'SELinux enforcement persists across system reboots.',
            remediationGuidance: 'Keep SELINUX=enforcing under configuration management.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      } else if (mac.selinux.configFile?.isSymlink) {
        findings.push({
          moduleId: LINUX_MAC_MODULE_ID,
          controlId: 'LNX-MAC-002',
          title: '/etc/selinux/config Rejected Because It Is a Symlink',
          severity: 'Medium',
          resultStatus: 'collection_error',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/selinux/config`,
          technicalExplanation: 'Collector refused to follow a symlink at `/etc/selinux/config`.',
          riskAndImpact: 'Persistent SELinux boot policy could not be safely verified.',
          remediationGuidance: 'Verify `/etc/selinux/config` integrity and replace untrusted symlinks with a regular root-owned file.',
          confidence: 'High',
          evidenceQuality: 'missing',
        });
      }
    } else {
      // Evaluate AppArmor path (Ubuntu / Debian / SLES)
      const aaError = bundleErrors.find((e) => e.item === 'aa-status');

      if (!mac.apparmor.available && !aaServiceActive) {
        findings.push({
          moduleId: LINUX_MAC_MODULE_ID,
          controlId: 'LNX-MAC-001',
          title: `AppArmor Not Available or Disabled on ${distro.displayName}`,
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: apparmor`,
          technicalExplanation: `Expected AppArmor on ${distro.displayName}, but kernel parameter /sys/module/apparmor/parameters/enabled and aa-status were not available and apparmor service is '${mac.apparmor.service?.active ?? 'unknown'}'.`,
          riskAndImpact: 'No Mandatory Access Control confinement is enforced for host daemons.',
          remediationGuidance: 'Install and enable AppArmor (`apparmor`, `apparmor-utils`) and ensure kernel boot parameters include `apparmor=1 security=apparmor`.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Configure AppArmor'],
        });
      } else if (mac.apparmor.kernelEnabled === 'N' || mac.apparmor.kernelEnabled === '0') {
        findings.push({
          moduleId: LINUX_MAC_MODULE_ID,
          controlId: 'LNX-MAC-001',
          title: 'AppArmor Kernel Module Is Disabled',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /sys/module/apparmor/parameters/enabled`,
          technicalExplanation: `/sys/module/apparmor/parameters/enabled returned '${mac.apparmor.kernelEnabled}'.`,
          riskAndImpact: 'AppArmor profiles cannot be enforced while the kernel LSM is disabled.',
          remediationGuidance: 'Enable AppArmor in bootloader kernel parameters (`apparmor=1 security=apparmor`) and reboot.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Ensure AppArmor is enabled in bootloader configuration'],
        });
      } else if (!aaParsed) {
        findings.push({
          moduleId: LINUX_MAC_MODULE_ID,
          controlId: 'LNX-MAC-001',
          title: 'AppArmor Profile Enforcement Status Could Not Be Verified',
          severity: 'Informational',
          resultStatus: aaError ? 'collection_error' : 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: aa-status`,
          technicalExplanation: aaError
            ? `Collector could not inspect AppArmor profiles (${aaError.code}: ${aaError.message}). AppArmor enforcement is NOT assumed compliant.`
            : 'AppArmor is present, but neither `aa-status --json` nor `aa-status` output was collected.',
          riskAndImpact: 'Unable to confirm whether loaded profiles are in enforce mode rather than complain mode or empty.',
          remediationGuidance: 'Re-run sovaeye-linux-collector.sh with root privileges so `aa-status --json` can enumerate loaded profiles.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else if (aaParsed.loadedProfiles === 0 || aaParsed.enforceProfiles === 0) {
        findings.push({
          moduleId: LINUX_MAC_MODULE_ID,
          controlId: 'LNX-MAC-001',
          title:
            aaParsed.complainProfiles > 0
              ? `AppArmor Profiles Running in Complain Mode Only (${aaParsed.complainProfiles} complain, 0 enforce)`
              : 'AppArmor Has Zero Enforcing Profiles Loaded',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: aa-status (${aaParsed.source})`,
          technicalExplanation: `AppArmor reports ${aaParsed.loadedProfiles} loaded profiles (${aaParsed.enforceProfiles} enforce, ${aaParsed.complainProfiles} complain).`,
          riskAndImpact: 'Complain-only or empty AppArmor profiles do not block unauthorized daemon actions.',
          remediationGuidance: 'Load distribution AppArmor profiles and transition them to enforcing mode using `aa-enforce`.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Ensure all AppArmor Profiles are enforcing'],
        });
      } else if (aaParsed.complainProfiles > 0) {
        findings.push({
          moduleId: LINUX_MAC_MODULE_ID,
          controlId: 'LNX-MAC-001',
          title: `AppArmor Enforcing (${aaParsed.enforceProfiles}) With ${aaParsed.complainProfiles} Profile(s) Still in Complain Mode`,
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: aa-status (${aaParsed.source})`,
          technicalExplanation: `AppArmor has ${aaParsed.enforceProfiles} enforcing profile(s) and ${aaParsed.complainProfiles} profile(s) in complain (audit-only) mode out of ${aaParsed.loadedProfiles} loaded.`,
          riskAndImpact: 'Processes covered by complain-mode profiles are logged but not restricted on policy violations.',
          remediationGuidance: 'Audit complain-mode profiles and enforce them with `aa-enforce` where operationally validated.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Ensure all AppArmor Profiles are enforcing'],
        });
      } else {
        findings.push({
          moduleId: LINUX_MAC_MODULE_ID,
          controlId: 'LNX-MAC-001',
          title: `AppArmor Active With All ${aaParsed.enforceProfiles} Loaded Profiles in Enforce Mode`,
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: aa-status (${aaParsed.source})`,
          technicalExplanation: `AppArmor kernel LSM is enabled and all ${aaParsed.enforceProfiles} loaded profiles are in enforce mode (0 complain).`,
          riskAndImpact: 'Confined services are actively restricted by AppArmor Mandatory Access Control profiles.',
          remediationGuidance: 'Continue maintaining enforcing AppArmor profiles for installed daemons.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Ensure all AppArmor Profiles are enforcing'],
        });
      }

      // LNX-MAC-002: AppArmor Persistent Boot Service Status
      if (mac.apparmor.service) {
        if (aaServiceEnabled && aaServiceActive) {
          findings.push({
            moduleId: LINUX_MAC_MODULE_ID,
            controlId: 'LNX-MAC-002',
            title: 'AppArmor Systemd Service Active and Enabled at Boot',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: systemd(apparmor)`,
            technicalExplanation: 'apparmor.service is both active and enabled at boot.',
            riskAndImpact: 'AppArmor profiles will reload consistently after host restart.',
            remediationGuidance: 'Keep apparmor.service enabled.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (aaServiceActive && !aaServiceEnabled) {
          findings.push({
            moduleId: LINUX_MAC_MODULE_ID,
            controlId: 'LNX-MAC-002',
            title: 'AppArmor Service Active at Runtime but Disabled at Boot (Runtime/Persistent Drift)',
            severity: 'Medium',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: systemd(apparmor)`,
            technicalExplanation: `apparmor.service is active='${mac.apparmor.service.active}' but enabled='${mac.apparmor.service.enabled}'.`,
            riskAndImpact: 'Profiles may fail to load on next reboot.',
            remediationGuidance: 'Run `systemctl enable apparmor` to ensure boot-time profile loading.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else if (!aaServiceActive && mac.apparmor.service.active !== 'unknown') {
          findings.push({
            moduleId: LINUX_MAC_MODULE_ID,
            controlId: 'LNX-MAC-002',
            title: `AppArmor Service Is Not Active (${mac.apparmor.service.active})`,
            severity: 'High',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: systemd(apparmor)`,
            technicalExplanation: `apparmor.service reports active='${mac.apparmor.service.active}', enabled='${mac.apparmor.service.enabled}'.`,
            riskAndImpact: 'AppArmor profile loading service is not running.',
            remediationGuidance: 'Enable and start apparmor.service (`systemctl enable --now apparmor`).',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    // LNX-MAC-003: Unconfined Daemons / Unconfined Processes With Profiles Defined
    const unconfinedSelinux = mac.unconfinedNetworkDaemons;
    const unconfinedAppArmor = aaParsed?.unconfinedWithProfiles ?? 0;

    if (unconfinedSelinux.length > 0 || unconfinedAppArmor > 0) {
      const detailParts: string[] = [];
      if (unconfinedSelinux.length > 0) {
        detailParts.push(
          `SELinux unconfined_service_t daemons (${unconfinedSelinux.length}): ${unconfinedSelinux.slice(0, 10).join(', ')}`
        );
      }
      if (unconfinedAppArmor > 0) {
        detailParts.push(
          `AppArmor reports ${unconfinedAppArmor} running process(es) unconfined despite having a defined profile`
        );
      }
      findings.push({
        moduleId: LINUX_MAC_MODULE_ID,
        controlId: 'LNX-MAC-003',
        title: 'Unconfined Daemons Detected Under Active MAC Framework',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: confinement`,
        technicalExplanation: `${detailParts.join('; ')}.`,
        riskAndImpact: 'Daemons running unconfined bypass MAC isolation even when SELinux or AppArmor is globally enforcing.',
        remediationGuidance:
          'Restart processes that were started before AppArmor profiles loaded, or assign/create targeted SELinux domains for custom services.',
        confidence: 'Medium',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Linux Benchmark: Ensure no unconfined services exist'],
      });
    } else if (selinuxRuntimeMode === 'enforcing' || (aaParsed && aaParsed.enforceProfiles > 0)) {
      findings.push({
        moduleId: LINUX_MAC_MODULE_ID,
        controlId: 'LNX-MAC-003',
        title: 'No Unconfined Services Reported by MAC Collector',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: confinement`,
        technicalExplanation:
          'No SELinux `unconfined_service_t` daemons and 0 AppArmor unconfined-with-profile processes were reported.',
        riskAndImpact: 'Reduces blast radius if a confined service is compromised.',
        remediationGuidance: 'Continue reviewing newly deployed daemons for MAC confinement.',
        confidence: 'Medium',
        evidenceQuality: 'verified',
      });
    }

    return findings;
  },
};
