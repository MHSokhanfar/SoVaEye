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
  type LinuxCollectedFileRecord,
  type LinuxDistributionSupportResult,
} from './bundleSchema.ts';

export const LINUX_PACKAGES_MODULE_ID = 'linux_package_security_updates';
export const LINUX_PACKAGES_EVIDENCE_ID = 'linux_package_posture';

interface DistroEolPolicy {
  readonly standardSupportEndIso: string; // YYYY-MM-DD (standard community/vendor support)
  readonly label: string;
}

// Known standard security support dates (UTC YYYY-MM-DD) for major enterprise Linux releases.
// Evaluated deterministically against bundle collectedAt timestamp (never guesses CVEs).
const DISTRO_STANDARD_EOL: Readonly<Record<string, DistroEolPolicy>> = {
  'ubuntu:16.04': { standardSupportEndIso: '2021-04-30', label: 'Ubuntu 16.04 LTS' },
  'ubuntu:18.04': { standardSupportEndIso: '2023-05-31', label: 'Ubuntu 18.04 LTS' },
  'ubuntu:20.04': { standardSupportEndIso: '2025-05-31', label: 'Ubuntu 20.04 LTS' },
  'ubuntu:22.04': { standardSupportEndIso: '2027-04-30', label: 'Ubuntu 22.04 LTS' },
  'ubuntu:24.04': { standardSupportEndIso: '2029-05-31', label: 'Ubuntu 24.04 LTS' },
  'debian:9': { standardSupportEndIso: '2022-06-30', label: 'Debian 9 (Stretch)' },
  'debian:10': { standardSupportEndIso: '2024-06-30', label: 'Debian 10 (Buster)' },
  'debian:11': { standardSupportEndIso: '2026-08-31', label: 'Debian 11 (Bullseye)' },
  'debian:12': { standardSupportEndIso: '2028-06-30', label: 'Debian 12 (Bookworm)' },
  'rhel:7': { standardSupportEndIso: '2024-06-30', label: 'RHEL 7' },
  'rhel:8': { standardSupportEndIso: '2029-05-31', label: 'RHEL 8' },
  'rhel:9': { standardSupportEndIso: '2032-05-31', label: 'RHEL 9' },
  'centos:7': { standardSupportEndIso: '2024-06-30', label: 'CentOS 7' },
  'centos:8': { standardSupportEndIso: '2021-12-31', label: 'CentOS Linux 8' },
  'rocky:8': { standardSupportEndIso: '2029-05-31', label: 'Rocky Linux 8' },
  'rocky:9': { standardSupportEndIso: '2032-05-31', label: 'Rocky Linux 9' },
  'almalinux:8': { standardSupportEndIso: '2029-05-31', label: 'AlmaLinux 8' },
  'almalinux:9': { standardSupportEndIso: '2032-05-31', label: 'AlmaLinux 9' },
  'sles:12': { standardSupportEndIso: '2024-10-31', label: 'SLES 12' },
  'sles:15': { standardSupportEndIso: '2028-07-31', label: 'SLES 15' },
};

function inspectRepoGpgViolations(
  packageManager: string,
  repoConfigs: readonly LinuxCollectedFileRecord[]
): {
  readonly inspectedCount: number;
  readonly violations: string[];
  readonly warnings: string[];
} {
  let inspectedCount = 0;
  const violations: string[] = [];
  const warnings: string[] = [];

  for (const f of repoConfigs) {
    if (!f.exists || !f.readable || f.content === null) continue;
    inspectedCount++;
    const lines = f.content.split(/\r?\n/);

    if (packageManager === 'apt') {
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        if (/trusted\s*=\s*yes/i.test(line)) {
          violations.push(`${f.path}: repository disables APT signature verification (trusted=yes)`);
        }
        if (/Trusted:\s*yes\b/i.test(line)) {
          violations.push(`${f.path}: Deb822 repository sets Trusted: yes (bypasses GPG verification)`);
        }
        if (
          /AllowUnauthenticated\s+["']?(true|1|yes)["']?/i.test(line) ||
          /AllowInsecureRepositories\s+["']?(true|1|yes)["']?/i.test(line) ||
          /AllowDowngradeToInsecureRepositories\s+["']?(true|1|yes)["']?/i.test(line)
        ) {
          violations.push(`${f.path}: APT config allows unauthenticated/insecure repositories (${line.slice(0, 80)})`);
        }
        if (/^deb(?:-src)?\s+(?:\[[^\]]*\]\s+)?http:\/\//i.test(line)) {
          warnings.push(`${f.path}: plaintext HTTP APT repository configured (signature check still protects integrity, but HTTPS is recommended for metadata privacy)`);
        }
      }
    } else if (packageManager === 'dnf' || packageManager === 'yum' || packageManager === 'zypper') {
      let currentSection = '[global]';
      let sectionEnabled = true;
      let sectionGpgCheck: string | null = null;
      let isRepoFile = f.path.endsWith('.repo');

      const flushSection = () => {
        if (isRepoFile && sectionEnabled && sectionGpgCheck === '0') {
          violations.push(`${f.path} ${currentSection}: gpgcheck=0 on enabled repository`);
        } else if (
          isRepoFile &&
          sectionEnabled &&
          sectionGpgCheck === null &&
          currentSection !== '[global]'
        ) {
          warnings.push(`${f.path} ${currentSection}: gpgcheck not explicitly set in repo stanza (relies on global default)`);
        }
      };

      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#') || line.startsWith(';')) continue;
        if (line.startsWith('[') && line.endsWith(']')) {
          flushSection();
          currentSection = line;
          sectionEnabled = true;
          sectionGpgCheck = null;
          continue;
        }
        const eqIdx = line.indexOf('=');
        if (eqIdx === -1) continue;
        const k = line.slice(0, eqIdx).trim().toLowerCase();
        const v = line.slice(eqIdx + 1).trim().toLowerCase();

        if (k === 'enabled') {
          sectionEnabled = v !== '0' && v !== 'false' && v !== 'no';
        }
        if (k === 'gpgcheck' || k === 'localpkg_gpgcheck') {
          if (!isRepoFile && (v === '0' || v === 'false' || v === 'no')) {
            violations.push(`${f.path} ${currentSection}: ${k}=${v} globally disables package signature checks`);
          } else if (k === 'gpgcheck') {
            sectionGpgCheck = v === '0' || v === 'false' || v === 'no' ? '0' : '1';
          }
        }
      }
      flushSection();
    }
  }

  return {
    inspectedCount,
    violations: Array.from(new Set(violations)),
    warnings: Array.from(new Set(warnings)),
  };
}

function compareKernelVersions(a: string, b: string): number {
  const pa = a.split(/[.-]/).map((s) => (/^\d+$/.test(s) ? Number(s) : s));
  const pb = b.split(/[.-]/).map((s) => (/^\d+$/.test(s) ? Number(s) : s));
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const va = pa[i] ?? 0;
    const vb = pb[i] ?? 0;
    if (typeof va === 'number' && typeof vb === 'number') {
      if (va !== vb) return va - vb;
    } else {
      const sa = String(va);
      const sb = String(vb);
      if (sa !== sb) return sa.localeCompare(sb);
    }
  }
  return 0;
}

export const linuxPackageSecurityUpdatesModule: ExecutableAssessmentModule = {
  id: LINUX_PACKAGES_MODULE_ID,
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
            evidenceId: LINUX_PACKAGES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawPkgs = validated.bundle.modules.packages;
    if (!rawPkgs || typeof rawPkgs !== 'object' || Array.isArray(rawPkgs)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_PACKAGES_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Linux bundle does not contain a modules.packages evidence section (requires collector schema v1.1.0+).',
            evidenceId: LINUX_PACKAGES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildLinuxSectionEvidence({
      context,
      bundle: validated.bundle,
      evidenceType: LINUX_PACKAGES_EVIDENCE_ID,
      sectionName: 'packages',
      sectionData: rawPkgs as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [LINUX_PACKAGES_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(batch) {
    const errors: AssessmentCollectionError[] = [];
    const ev = batch.evidence.find((e) => e.evidenceType === LINUX_PACKAGES_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [LINUX_PACKAGES_EVIDENCE_ID],
        errors: [
          {
            code: 'MISSING_REQUIRED_EVIDENCE',
            stage: 'evidence_validation',
            message: 'Required Linux package security posture evidence artifact is missing.',
            evidenceId: LINUX_PACKAGES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const content = ev.content as Record<string, unknown>;
    const section = content.section as Record<string, unknown> | undefined;
    if (!section || typeof section !== 'object') {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [LINUX_PACKAGES_EVIDENCE_ID],
        errors: [
          {
            code: 'MALFORMED_PACKAGES_SECTION',
            stage: 'evidence_validation',
            message: 'Packages evidence section is malformed.',
            evidenceId: LINUX_PACKAGES_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const repoConfigs = Array.isArray(section.repoConfigs)
      ? section.repoConfigs
          .map(parseLinuxFileRecord)
          .filter((f): f is LinuxCollectedFileRecord => f !== null)
      : [];

    const rawAuto =
      section.autoUpdates && typeof section.autoUpdates === 'object'
        ? (section.autoUpdates as Record<string, unknown>)
        : {};
    const rawSecUpd =
      section.securityUpdates && typeof section.securityUpdates === 'object'
        ? (section.securityUpdates as Record<string, unknown>)
        : {};
    const rawKernel =
      section.kernelState && typeof section.kernelState === 'object'
        ? (section.kernelState as Record<string, unknown>)
        : {};

    const parseSvc = (raw: unknown, fallback: string) => {
      if (!raw || typeof raw !== 'object') {
        return { service: fallback, active: 'unknown', enabled: 'unknown' };
      }
      const r = raw as Record<string, unknown>;
      return {
        service: String(r.service ?? fallback),
        active: String(r.active ?? 'unknown').trim().toLowerCase(),
        enabled: String(r.enabled ?? 'unknown').trim().toLowerCase(),
      };
    };

    const normalizedContent = {
      ...content,
      normalizedPackages: {
        packageManager:
          typeof section.packageManager === 'string' && section.packageManager.trim()
            ? section.packageManager.trim().toLowerCase()
            : 'unknown',
        repoConfigs,
        autoUpdates: {
          unattendedUpgradesInstalled: Boolean(rawAuto.unattendedUpgradesInstalled),
          aptAutoUpgradesConfig: parseLinuxFileRecord(rawAuto.aptAutoUpgradesConfig),
          dnfAutomaticTimer: parseSvc(rawAuto.dnfAutomaticTimer, 'dnf-automatic.timer'),
          yumCronService: parseSvc(rawAuto.yumCronService, 'yum-cron'),
        },
        securityUpdates: {
          checkPerformed: Boolean(rawSecUpd.checkPerformed),
          cacheOnly: rawSecUpd.cacheOnly !== false,
          pendingSecurityCount:
            typeof rawSecUpd.pendingSecurityCount === 'number' &&
            Number.isFinite(rawSecUpd.pendingSecurityCount)
              ? rawSecUpd.pendingSecurityCount
              : null,
          pendingTotalCount:
            typeof rawSecUpd.pendingTotalCount === 'number' &&
            Number.isFinite(rawSecUpd.pendingTotalCount)
              ? rawSecUpd.pendingTotalCount
              : null,
          errorCode:
            typeof rawSecUpd.errorCode === 'string' && rawSecUpd.errorCode.trim()
              ? rawSecUpd.errorCode.trim()
              : null,
          errorMessage:
            typeof rawSecUpd.errorMessage === 'string' && rawSecUpd.errorMessage.trim()
              ? rawSecUpd.errorMessage.trim()
              : null,
        },
        kernelState: {
          runningKernel:
            typeof rawKernel.runningKernel === 'string' && rawKernel.runningKernel.trim()
              ? rawKernel.runningKernel.trim()
              : null,
          installedKernels: Array.isArray(rawKernel.installedKernels)
            ? rawKernel.installedKernels.map((k) => String(k ?? '').trim()).filter(Boolean)
            : [],
          rebootRequiredFileExists: Boolean(rawKernel.rebootRequiredFileExists),
          needsRestartingExitCode:
            typeof rawKernel.needsRestartingExitCode === 'number'
              ? rawKernel.needsRestartingExitCode
              : null,
        },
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
    const evSource = `${ev.sourceMetadata?.filename ?? 'offline-bundle'} :: modules.packages`;
    const content = ev.content as Record<string, unknown>;
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours ?? 0);
    const distro = content.distroSupport as LinuxDistributionSupportResult;

    const pkg = content.normalizedPackages as {
      packageManager: string;
      repoConfigs: LinuxCollectedFileRecord[];
      autoUpdates: {
        unattendedUpgradesInstalled: boolean;
        aptAutoUpgradesConfig: LinuxCollectedFileRecord | null;
        dnfAutomaticTimer: { service: string; active: string; enabled: string };
        yumCronService: { service: string; active: string; enabled: string };
      };
      securityUpdates: {
        checkPerformed: boolean;
        cacheOnly: boolean;
        pendingSecurityCount: number | null;
        pendingTotalCount: number | null;
        errorCode: string | null;
        errorMessage: string | null;
      };
      kernelState: {
        runningKernel: string | null;
        installedKernels: string[];
        rebootRequiredFileExists: boolean;
        needsRestartingExitCode: number | null;
      };
    };

    const findings: AssessmentControlFindingDraft[] = [];

    if (stale) {
      findings.push({
        moduleId: LINUX_PACKAGES_MODULE_ID,
        controlId: 'LNX-PKG-000',
        title: 'Offline Package Posture Bundle Is Stale',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Evidence bundle was collected ${ageHours} hours ago, exceeding the 168-hour freshness threshold.`,
        riskAndImpact: 'New security advisories may have been published since collection.',
        remediationGuidance: 'Refresh package metadata and re-run sovaeye-linux-collector.sh.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    }

    // LNX-PKG-001: OS Release Lifecycle / End-of-Life Check
    {
      const majorKey = `${distro.id}:${distro.versionId.split('.')[0] ?? ''}`;
      const exactKey = `${distro.id}:${distro.versionId}`;
      const eolPolicy = DISTRO_STANDARD_EOL[exactKey] ?? DISTRO_STANDARD_EOL[majorKey] ?? null;
      const evalDate = new Date(ev.collectedAt);

      if (!eolPolicy) {
        findings.push({
          moduleId: LINUX_PACKAGES_MODULE_ID,
          controlId: 'LNX-PKG-001',
          title: `Distribution Lifecycle Not Mapped (${distro.displayName})`,
          severity: 'Informational',
          resultStatus: distro.supported ? 'warning' : 'not_assessed',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/os-release`,
          technicalExplanation: `${distro.supportNote} No deterministic standard EOL date is mapped for '${distro.id}:${distro.versionId}'.`,
          riskAndImpact: 'Cannot verify vendor security patch lifecycle status automatically.',
          remediationGuidance: 'Confirm OS vendor security support lifecycle manually.',
          confidence: 'Low',
          evidenceQuality: 'partial',
        });
      } else {
        const eolDate = new Date(`${eolPolicy.standardSupportEndIso}T23:59:59Z`);
        if (!Number.isNaN(evalDate.getTime()) && evalDate > eolDate) {
          findings.push({
            moduleId: LINUX_PACKAGES_MODULE_ID,
            controlId: 'LNX-PKG-001',
            title: `Linux Release Past Standard Vendor Security Support (${eolPolicy.label})`,
            severity: 'High',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: /etc/os-release`,
            technicalExplanation: `${eolPolicy.label} reached standard vendor security support EOL on ${eolPolicy.standardSupportEndIso} (bundle collected ${ev.collectedAt.slice(0, 10)}). Note: Extended paid maintenance programs (e.g., Ubuntu Pro ESM / RHEL ELS) are not verified offline.`,
            riskAndImpact: 'Hosts past standard vendor support stop receiving timely security patches unless enrolled in an extended maintenance subscription.',
            remediationGuidance: 'Upgrade to a currently supported LTS/enterprise Linux release or verify active extended security maintenance enrollment.',
            confidence: 'High',
            evidenceQuality: 'verified',
            benchmarkMapping: ['NIST SP 800-40: Enterprise Patch Management'],
          });
        } else {
          findings.push({
            moduleId: LINUX_PACKAGES_MODULE_ID,
            controlId: 'LNX-PKG-001',
            title: `Linux Distribution Release Within Standard Support Lifecycle (${eolPolicy.label})`,
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: /etc/os-release`,
            technicalExplanation: `${eolPolicy.label} standard vendor security support runs through ${eolPolicy.standardSupportEndIso}.`,
            riskAndImpact: 'Release remains eligible for upstream vendor security patches.',
            remediationGuidance: 'Plan major version upgrades prior to the documented EOL date.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    // LNX-PKG-002: Package Repository GPG Signature Enforcement
    {
      const gpg = inspectRepoGpgViolations(pkg.packageManager, pkg.repoConfigs);
      if (pkg.packageManager === 'unknown' || gpg.inspectedCount === 0) {
        findings.push({
          moduleId: LINUX_PACKAGES_MODULE_ID,
          controlId: 'LNX-PKG-002',
          title: 'Package Repository GPG Configuration Not Verifiable',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: repoConfigs`,
          technicalExplanation: `Detected packageManager='${pkg.packageManager}' with ${gpg.inspectedCount} readable repository configuration file(s). Signature enforcement cannot be assumed compliant.`,
          riskAndImpact: 'Unable to confirm whether package installations require cryptographic GPG verification.',
          remediationGuidance: 'Ensure repository configuration files (/etc/apt/sources.list*, /etc/dnf/dnf.conf, /etc/yum.repos.d/*.repo, /etc/zypp/repos.d/*.repo) are collected.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else if (gpg.violations.length > 0) {
        findings.push({
          moduleId: LINUX_PACKAGES_MODULE_ID,
          controlId: 'LNX-PKG-002',
          title: `Package Repository GPG Verification Disabled (${gpg.violations.length} Issue${gpg.violations.length > 1 ? 's' : ''})`,
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: ${pkg.packageManager} repoConfigs`,
          technicalExplanation: `Detected disabled cryptographic verification across ${gpg.inspectedCount} inspected config(s): ${gpg.violations.slice(0, 10).join('; ')}.`,
          riskAndImpact: 'Allowing unsigned packages enables supply-chain or mirror-compromise root code execution during routine updates.',
          remediationGuidance:
            pkg.packageManager === 'apt'
              ? 'Remove `trusted=yes`, `AllowUnauthenticated`, and `AllowInsecureRepositories`, and pin vendor signing keys via `signed-by=`.'
              : 'Set `gpgcheck=1` and `localpkg_gpgcheck=1` globally and across all enabled `.repo` stanzas.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Ensure package manager repositories are configured with GPG verification'],
        });
      } else if (gpg.warnings.length > 0) {
        findings.push({
          moduleId: LINUX_PACKAGES_MODULE_ID,
          controlId: 'LNX-PKG-002',
          title: `Package Repository Configuration Warnings (${gpg.warnings.length})`,
          severity: 'Low',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: ${pkg.packageManager} repoConfigs`,
          technicalExplanation: `No explicit GPG-bypass directives were found across ${gpg.inspectedCount} file(s), but review recommended: ${gpg.warnings.slice(0, 6).join('; ')}.`,
          riskAndImpact: 'Implicit repo defaults or plaintext HTTP mirrors reduce defense-in-depth.',
          remediationGuidance: 'Explicitly configure `gpgcheck=1` / `signed-by=` and prefer HTTPS package mirrors.',
          confidence: 'Medium',
          evidenceQuality: 'verified',
        });
      } else {
        findings.push({
          moduleId: LINUX_PACKAGES_MODULE_ID,
          controlId: 'LNX-PKG-002',
          title: `Package Repository GPG Signature Enforcement Verified (${gpg.inspectedCount} Config Files)`,
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: ${pkg.packageManager} repoConfigs`,
          technicalExplanation: `Inspected ${gpg.inspectedCount} ${pkg.packageManager.toUpperCase()} repository config file(s); zero GPG bypasses or insecure repository overrides detected.`,
          riskAndImpact: 'Protects package supply-chain integrity during updates.',
          remediationGuidance: 'Keep GPG signature verification enforced for all repositories.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // LNX-PKG-003: Pending Security Updates (Honest Cache-Only Evaluation — Never PASS on Failed Check!)
    {
      const su = pkg.securityUpdates;
      if (!su.checkPerformed || su.pendingSecurityCount === null) {
        findings.push({
          moduleId: LINUX_PACKAGES_MODULE_ID,
          controlId: 'LNX-PKG-003',
          title: 'Pending Security Updates Could Not Be Evaluated From Local Metadata Cache',
          severity: 'Informational',
          resultStatus: su.errorCode ? 'collection_error' : 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: securityUpdates`,
          technicalExplanation:
            su.errorMessage ||
            'Read-only package manager security update check was not completed (air-gapped host or missing local metadata cache). Patch compliance is NOT assumed.',
          riskAndImpact: 'Unpatched OS vulnerabilities cannot be ruled out without valid local or internal-mirror security metadata.',
          remediationGuidance:
            'Refresh package index metadata via authorized patch management (`apt-get update` / `dnf makecache`) and re-run the collector.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else if (su.pendingSecurityCount > 0) {
        findings.push({
          moduleId: LINUX_PACKAGES_MODULE_ID,
          controlId: 'LNX-PKG-003',
          title: `${su.pendingSecurityCount} Pending Security Package Update${su.pendingSecurityCount === 1 ? '' : 's'} Detected`,
          severity: su.pendingSecurityCount >= 10 ? 'High' : 'Medium',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: ${pkg.packageManager} cache-only check`,
          technicalExplanation: `Local read-only ${pkg.packageManager.toUpperCase()} metadata reports ${su.pendingSecurityCount} pending security update(s)${su.pendingTotalCount !== null ? ` (${su.pendingTotalCount} total upgradable packages)` : ''}. Limitation: Cache-only offline check reflects the host's last package index sync and does not query external vulnerability feeds.`,
          riskAndImpact: 'Unapplied vendor security updates leave known vulnerabilities exposed on the host.',
          remediationGuidance:
            'Review and apply pending security patches through change-controlled patch management and schedule a reboot if kernel/core libraries are updated.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['NIST SP 800-40: Timely Security Patching'],
        });
      } else {
        findings.push({
          moduleId: LINUX_PACKAGES_MODULE_ID,
          controlId: 'LNX-PKG-003',
          title: 'Zero Pending Security Updates Reported by Local Package Cache',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: ${pkg.packageManager} cache-only check`,
          technicalExplanation: `Local ${pkg.packageManager.toUpperCase()} cache reports 0 pending security updates${su.pendingTotalCount !== null ? ` (${su.pendingTotalCount} non-security updates)` : ''}. Note: Accuracy depends on freshness of the host's local package metadata cache.`,
          riskAndImpact: 'Host packages align with the latest locally synced vendor security metadata.',
          remediationGuidance: 'Continue regular security metadata refreshes and patching cadence.',
          confidence: 'Medium',
          evidenceQuality: 'verified',
        });
      }
    }

    // LNX-PKG-004: Unattended / Automated Security Updates Posture
    {
      if (pkg.packageManager === 'apt') {
        const autoConf = pkg.autoUpdates.aptAutoUpgradesConfig?.content ?? '';
        const unattendedEnabled =
          /APT::Periodic::Unattended-Upgrade\s+"1"/i.test(autoConf) &&
          pkg.autoUpdates.unattendedUpgradesInstalled;
        if (unattendedEnabled) {
          findings.push({
            moduleId: LINUX_PACKAGES_MODULE_ID,
            controlId: 'LNX-PKG-004',
            title: 'APT Unattended Security Upgrades Configured',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: /etc/apt/apt.conf.d/20auto-upgrades`,
            technicalExplanation: 'unattended-upgrades is installed and enabled (`APT::Periodic::Unattended-Upgrade "1"`).',
            riskAndImpact: 'Reduces mean time to remediate critical OS security advisories.',
            remediationGuidance: 'Keep unattended security upgrades monitored alongside reboot policies.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        } else {
          findings.push({
            moduleId: LINUX_PACKAGES_MODULE_ID,
            controlId: 'LNX-PKG-004',
            title: 'APT Unattended Security Upgrades Not Enabled',
            severity: 'Low',
            resultStatus: 'warning',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: autoUpdates`,
            technicalExplanation: `unattended-upgrades installed=${pkg.autoUpdates.unattendedUpgradesInstalled}, 20auto-upgrades enabled=false. (Acceptable if host is managed by an external patch orchestrator such as Ansible/Landscape/Satellite.)`,
            riskAndImpact: 'Without automated or centrally orchestrated patching, security updates can accumulate.',
            remediationGuidance: 'Enable `unattended-upgrades` for security pockets or confirm central patch management SLA.',
            confidence: 'Medium',
            evidenceQuality: 'verified',
          });
        }
      } else if (pkg.packageManager === 'dnf' || pkg.packageManager === 'yum') {
        const timerActive =
          pkg.autoUpdates.dnfAutomaticTimer.active === 'active' ||
          pkg.autoUpdates.dnfAutomaticTimer.enabled === 'enabled' ||
          pkg.autoUpdates.yumCronService.active === 'active';
        findings.push({
          moduleId: LINUX_PACKAGES_MODULE_ID,
          controlId: 'LNX-PKG-004',
          title: timerActive
            ? 'Automated DNF/YUM Security Update Timer Enabled'
            : 'Local Automated DNF/YUM Security Update Timer Not Enabled',
          severity: timerActive ? 'Informational' : 'Low',
          resultStatus: timerActive ? 'pass' : 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: dnf-automatic.timer / yum-cron`,
          technicalExplanation: timerActive
            ? `dnf-automatic.timer (${pkg.autoUpdates.dnfAutomaticTimer.active}/${pkg.autoUpdates.dnfAutomaticTimer.enabled}) or yum-cron is enabled.`
            : 'Neither dnf-automatic.timer nor yum-cron is enabled locally. Acceptable if patched via central management (e.g., Red Hat Satellite/Ansible).',
          riskAndImpact: timerActive
            ? 'Supports timely application or notification of security errata.'
            : 'Relies entirely on external or manual patching workflows.',
          remediationGuidance: 'Enable `dnf-automatic.timer` (security-only) or verify central enterprise patch orchestration.',
          confidence: 'Medium',
          evidenceQuality: 'verified',
        });
      }
    }

    // LNX-PKG-005: Pending Security Reboot / Stale Running Kernel
    {
      const ks = pkg.kernelState;
      let newerKernelInstalled: string | null = null;
      if (ks.runningKernel && ks.installedKernels.length > 0) {
        const sorted = [...ks.installedKernels].sort(compareKernelVersions);
        const newest = sorted[sorted.length - 1];
        if (newest && newest !== ks.runningKernel && compareKernelVersions(newest, ks.runningKernel) > 0) {
          newerKernelInstalled = newest;
        }
      }

      const rebootNeeded =
        ks.rebootRequiredFileExists ||
        ks.needsRestartingExitCode === 1 ||
        newerKernelInstalled !== null;

      if (!ks.runningKernel) {
        findings.push({
          moduleId: LINUX_PACKAGES_MODULE_ID,
          controlId: 'LNX-PKG-005',
          title: 'Running Kernel State Not Available',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: kernelState`,
          technicalExplanation: 'Running kernel identifier was not included in modules.packages.kernelState.',
          riskAndImpact: 'Cannot check whether a newer patched kernel is awaiting reboot.',
          remediationGuidance: 'Ensure collector populates `kernelState.runningKernel` and `installedKernels`.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else if (rebootNeeded) {
        const reasons: string[] = [];
        if (newerKernelInstalled) {
          reasons.push(`running kernel '${ks.runningKernel}' is older than installed kernel '${newerKernelInstalled}'`);
        }
        if (ks.rebootRequiredFileExists) reasons.push('/var/run/reboot-required flag is present');
        if (ks.needsRestartingExitCode === 1) reasons.push('needs-restarting -r exited 1 (core libraries/kernel updated)');

        findings.push({
          moduleId: LINUX_PACKAGES_MODULE_ID,
          controlId: 'LNX-PKG-005',
          title: 'Host Reboot Required to Activate Installed Kernel or Core Security Updates',
          severity: 'Medium',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: kernelState`,
          technicalExplanation: `Pending reboot detected: ${reasons.join('; ')}.`,
          riskAndImpact: 'Security fixes in newly installed kernels or shared libraries do not take effect until the host reboots (or live-patched).',
          remediationGuidance: 'Schedule a controlled maintenance reboot to boot into the newest installed kernel.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else {
        findings.push({
          moduleId: LINUX_PACKAGES_MODULE_ID,
          controlId: 'LNX-PKG-005',
          title: `Running Kernel (${ks.runningKernel}) Matches Newest Installed Kernel (No Pending Reboot)`,
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: kernelState`,
          technicalExplanation: `Running kernel '${ks.runningKernel}' is the newest kernel installed and no reboot-required indicator was present.`,
          riskAndImpact: 'Installed kernel patches are active in memory.',
          remediationGuidance: 'Continue rebooting promptly after kernel security updates.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    return findings;
  },
};
