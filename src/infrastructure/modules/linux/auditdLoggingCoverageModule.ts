import type {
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
} from './bundleSchema.ts';

export const LINUX_AUDITD_MODULE_ID = 'linux_auditd_logging_coverage';
export const LINUX_AUDITD_EVIDENCE_ID = 'linux_auditd_config';

interface AuditCoverageSummary {
  readonly identityWatches: boolean;
  readonly sudoersWatches: boolean;
  readonly kernelModuleRules: boolean;
  readonly privilegedExecRules: boolean;
  readonly timeOrMacOrAuditTamperRules: boolean;
  readonly immutableFlagInRules: boolean;
  readonly totalEffectiveRules: number;
}

function parseKeyValueConfig(content: string | null): Map<string, string> {
  const map = new Map<string, string>();
  if (!content) return map;
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) continue;
    const k = line.slice(0, eqIdx).trim().toLowerCase();
    const v = line.slice(eqIdx + 1).trim().toLowerCase();
    if (k) map.set(k, v);
  }
  return map;
}

function extractRuleLines(text: string): string[] {
  const lines: string[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (/^no rules$/i.test(trimmed)) continue;
    lines.push(trimmed);
  }
  return lines;
}

function evaluateRuleCoverage(ruleLines: readonly string[]): AuditCoverageSummary {
  const joined = ruleLines.join('\n').toLowerCase();

  const hasPasswd = /\/etc\/passwd\b/.test(joined);
  const hasShadow = /\/etc\/shadow\b/.test(joined);
  const hasGroup = /\/etc\/group\b/.test(joined);
  const identityWatches = hasPasswd && hasShadow && hasGroup;

  const sudoersWatches = /\/etc\/sudoers\b/.test(joined);

  const kernelModuleRules =
    /\b(init_module|finit_module|delete_module)\b/.test(joined) ||
    /\/sbin\/(insmod|rmmod|modprobe)\b/.test(joined) ||
    /\/usr\/sbin\/(insmod|rmmod|modprobe)\b/.test(joined);

  const privilegedExecRules =
    /\bexecve\b/.test(joined) ||
    /\bsetuid\b/.test(joined) ||
    /perm=x\b/.test(joined) ||
    /-a\s+(always,exit|exit,always)\b.*auid>=/.test(joined);

  const timeOrMacOrAuditTamperRules =
    /\b(adjtimex|settimeofday|clock_settime)\b/.test(joined) ||
    /\/etc\/(selinux|apparmor)\b/.test(joined) ||
    /\/etc\/audit\b/.test(joined);

  const immutableFlagInRules = ruleLines.some((l) => /^-e\s+2(\s|$|#)/.test(l.trim()));

  const effectiveRules = ruleLines.filter(
    (l) => !/^-D\b/.test(l) && !/^-b\b/.test(l) && !/^-f\b/.test(l) && !/^-e\b/.test(l)
  );

  return {
    identityWatches,
    sudoersWatches,
    kernelModuleRules,
    privilegedExecRules,
    timeOrMacOrAuditTamperRules,
    immutableFlagInRules,
    totalEffectiveRules: effectiveRules.length,
  };
}

function parseAuditctlStatusEnabled(statusText: string | null): number | null {
  if (!statusText) return null;
  const m = /^enabled\s+(\d+)/im.exec(statusText);
  return m ? Number(m[1]) : null;
}

function detectRemoteLogForwarding(
  remoteFiles: readonly LinuxCollectedFileRecord[],
  rsyslogActive: boolean,
  journalUploadActive: boolean
): {
  readonly configured: boolean;
  readonly activeTransport: boolean;
  readonly targets: string[];
  readonly usesTls: boolean;
} {
  const targets: string[] = [];
  let usesTls = false;

  for (const f of remoteFiles) {
    if (!f.exists || !f.readable || !f.content) continue;
    const isJournalUpload = f.path.endsWith('journal-upload.conf');

    for (const rawLine of f.content.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;

      if (isJournalUpload) {
        const urlMatch = /^URL\s*=\s*(.+)$/i.exec(line);
        if (urlMatch && urlMatch[1].trim()) {
          const val = urlMatch[1].trim();
          targets.push(`journal-upload:${val}`);
          if (/^https:\/\//i.test(val)) usesTls = true;
        }
        continue;
      }

      // Legacy rsyslog forwarding (*.* @@host:514 or *.* @host:514)
      const legacyMatch = /(@@?)([A-Za-z0-9._:[\]-]+(?::\d+)?)/.exec(line);
      if (legacyMatch && !line.startsWith('$') && !/^\s*#/.test(line)) {
        const proto = legacyMatch[1] === '@@' ? 'tcp' : 'udp';
        targets.push(`rsyslog-${proto}:${legacyMatch[2]}`);
      }

      // RainerScript omfwd action
      if (/type\s*=\s*"omfwd"/i.test(line)) {
        const targetMatch = /target\s*=\s*"([^"]+)"/i.exec(line);
        const targetHost = targetMatch ? targetMatch[1] : 'configured-omfwd';
        targets.push(`rsyslog-omfwd:${targetHost}`);
        if (/StreamDriverMode\s*=\s*"1"/i.test(line) || /StreamDriver\s*=\s*"gtls"/i.test(line)) {
          usesTls = true;
        }
      }

      if (/\$DefaultNetstreamDriver\s+gtls/i.test(line) || /\$ActionSendStreamDriverMode\s+1/i.test(line)) {
        usesTls = true;
      }
    }
  }

  const deduped = Array.from(new Set(targets));
  const hasRsyslogTarget = deduped.some((t) => t.startsWith('rsyslog-'));
  const hasJournalTarget = deduped.some((t) => t.startsWith('journal-upload:'));
  const activeTransport =
    (hasRsyslogTarget && rsyslogActive) || (hasJournalTarget && journalUploadActive);

  return {
    configured: deduped.length > 0,
    activeTransport,
    targets: deduped,
    usesTls,
  };
}

export const linuxAuditdLoggingCoverageModule: ExecutableAssessmentModule = {
  id: LINUX_AUDITD_MODULE_ID,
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
            evidenceId: LINUX_AUDITD_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawAuditd = validated.bundle.modules.auditd;
    if (!rawAuditd || typeof rawAuditd !== 'object' || Array.isArray(rawAuditd)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_AUDITD_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Linux bundle does not contain a modules.auditd evidence section (requires collector schema v1.1.0+).',
            evidenceId: LINUX_AUDITD_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildLinuxSectionEvidence({
      context,
      bundle: validated.bundle,
      evidenceType: LINUX_AUDITD_EVIDENCE_ID,
      sectionName: 'auditd',
      sectionData: rawAuditd as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [LINUX_AUDITD_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(batch) {
    const ev = batch.evidence.find((e) => e.evidenceType === LINUX_AUDITD_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [LINUX_AUDITD_EVIDENCE_ID],
        errors: [
          {
            code: 'MISSING_REQUIRED_EVIDENCE',
            stage: 'evidence_validation',
            message: 'Required Linux auditd & syslog evidence artifact is missing.',
            evidenceId: LINUX_AUDITD_EVIDENCE_ID,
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
        missingRequiredEvidenceIds: [LINUX_AUDITD_EVIDENCE_ID],
        errors: [
          {
            code: 'MALFORMED_AUDITD_SECTION',
            stage: 'evidence_validation',
            message: 'Auditd evidence section is malformed.',
            evidenceId: LINUX_AUDITD_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const parseSvc = (raw: unknown, fallbackName: string) => {
      if (!raw || typeof raw !== 'object') {
        return { service: fallbackName, active: 'unknown', enabled: 'unknown' };
      }
      const r = raw as Record<string, unknown>;
      return {
        service: String(r.service ?? fallbackName),
        active: String(r.active ?? 'unknown').trim().toLowerCase(),
        enabled: String(r.enabled ?? 'unknown').trim().toLowerCase(),
      };
    };

    const persistentRuleFiles = Array.isArray(section.persistentRuleFiles)
      ? section.persistentRuleFiles
          .map(parseLinuxFileRecord)
          .filter((f): f is LinuxCollectedFileRecord => f !== null)
      : [];

    const remoteLoggingConfigs = Array.isArray(section.remoteLoggingConfigs)
      ? section.remoteLoggingConfigs
          .map(parseLinuxFileRecord)
          .filter((f): f is LinuxCollectedFileRecord => f !== null)
      : [];

    const normalizedContent = {
      ...content,
      normalizedAuditd: {
        service: parseSvc(section.service, 'auditd'),
        auditdConf: parseLinuxFileRecord(section.auditdConf),
        runtimeStatus:
          typeof section.runtimeStatus === 'string' && section.runtimeStatus.trim()
            ? section.runtimeStatus
            : null,
        runtimeRules:
          typeof section.runtimeRules === 'string' && section.runtimeRules.trim()
            ? section.runtimeRules
            : null,
        persistentRuleFiles,
        rsyslogService: parseSvc(section.rsyslogService, 'rsyslog'),
        journalUploadService: parseSvc(section.journalUploadService, 'systemd-journal-upload'),
        remoteLoggingConfigs,
      },
    };

    return {
      valid: true,
      normalizedEvidence: [{ ...ev, content: normalizedContent }],
      missingRequiredEvidenceIds: [],
      errors: [],
    };
  },

  async evaluateSecurityChecks(validated) {
    const ev = validated.normalizedEvidence[0];
    const evId = ev.evidenceId;
    const evSource = `${ev.sourceMetadata?.filename ?? 'offline-bundle'} :: modules.auditd`;
    const content = ev.content as Record<string, unknown>;
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours ?? 0);
    const bundleErrors = (content.bundleErrors as LinuxBundleCollectionErrorRecord[]) ?? [];

    const audit = content.normalizedAuditd as {
      service: { service: string; active: string; enabled: string };
      auditdConf: LinuxCollectedFileRecord | null;
      runtimeStatus: string | null;
      runtimeRules: string | null;
      persistentRuleFiles: LinuxCollectedFileRecord[];
      rsyslogService: { service: string; active: string; enabled: string };
      journalUploadService: { service: string; active: string; enabled: string };
      remoteLoggingConfigs: LinuxCollectedFileRecord[];
    };

    const findings: AssessmentControlFindingDraft[] = [];

    if (stale) {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-000',
        title: 'Offline Auditd Evidence Bundle Is Stale',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Evidence bundle was collected ${ageHours} hours ago, exceeding the 168-hour freshness threshold.`,
        riskAndImpact: 'Audit rules or log forwarding targets may have changed since collection.',
        remediationGuidance: 'Re-run sovaeye-linux-collector.sh for current auditd telemetry.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    }

    // LNX-AUD-001: auditd Service Active & Enabled
    const svcActive = audit.service.active === 'active';
    const svcEnabled = audit.service.enabled === 'enabled';
    if (audit.service.active === 'unknown' && audit.service.enabled === 'unknown') {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-001',
        title: 'Auditd Service State Could Not Be Verified',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: systemd(auditd)`,
        technicalExplanation: 'auditd systemd active/enabled status was not present in the evidence bundle.',
        riskAndImpact: 'Cannot verify whether the Linux audit daemon is actively recording security events.',
        remediationGuidance: 'Collect systemctl status for auditd and re-assess.',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
    } else if (!svcActive || !svcEnabled) {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-001',
        title: !svcActive
          ? `Linux auditd Daemon Is Not Running (${audit.service.active})`
          : `Linux auditd Daemon Active but Not Enabled at Boot (${audit.service.enabled})`,
        severity: !svcActive ? 'High' : 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: systemd(auditd)`,
        technicalExplanation: `auditd.service reports active='${audit.service.active}', enabled='${audit.service.enabled}'.`,
        riskAndImpact:
          'Security-relevant kernel syscalls, privilege escalations, and identity file modifications will not be recorded.',
        remediationGuidance: 'Install auditd and run `systemctl enable --now auditd`.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Linux Benchmark: Ensure auditd service is enabled and active'],
      });
    } else {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-001',
        title: 'Linux auditd Daemon Is Active and Enabled',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: systemd(auditd)`,
        technicalExplanation: 'auditd.service is active at runtime and enabled at boot.',
        riskAndImpact: 'Kernel audit subsystem events are collected by auditd.',
        remediationGuidance: 'Keep auditd enabled and monitored.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Linux Benchmark: Ensure auditd service is enabled and active'],
      });
    }

    // LNX-AUD-002: Critical Audit Rule Coverage (Runtime vs Persistent)
    const runtimeRuleLines = audit.runtimeRules ? extractRuleLines(audit.runtimeRules) : null;
    const persistentRuleLines: string[] = [];
    for (const rf of audit.persistentRuleFiles) {
      if (rf.exists && rf.readable && rf.content) {
        persistentRuleLines.push(...extractRuleLines(rf.content));
      }
    }

    const auditctlErr = bundleErrors.find(
      (e) => e.item === 'auditctl -l' || e.item === 'auditctl'
    );
    const rulesDirErr = bundleErrors.find((e) => e.item === '/etc/audit/rules.d');

    if (runtimeRuleLines === null && persistentRuleLines.length === 0) {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-002',
        title: 'Auditd Rules Could Not Be Inspected',
        severity: 'Informational',
        resultStatus: auditctlErr || rulesDirErr ? 'collection_error' : 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: auditctl -l / rules.d`,
        technicalExplanation:
          auditctlErr?.message ||
          rulesDirErr?.message ||
          'Neither `auditctl -l` runtime rules nor `/etc/audit/rules.d/*.rules` files were readable in the collected bundle.',
        riskAndImpact: 'Audit rule coverage is unknown; missing evidence is never assumed compliant.',
        remediationGuidance: 'Run sovaeye-linux-collector.sh with root privileges so `auditctl -l` and `/etc/audit/rules.d` can be read.',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
    } else {
      const primaryLines = runtimeRuleLines ?? persistentRuleLines;
      const primarySource =
        runtimeRuleLines !== null
          ? `${evSource} :: auditctl -l`
          : `${evSource} :: /etc/audit/rules.d/*.rules (persistent only)`;
      const cov = evaluateRuleCoverage(primaryLines);

      const missingCategories: string[] = [];
      if (!cov.identityWatches) missingCategories.push('identity files (/etc/passwd, /etc/shadow, /etc/group)');
      if (!cov.sudoersWatches) missingCategories.push('sudoers scope (/etc/sudoers)');
      if (!cov.kernelModuleRules) missingCategories.push('kernel module loading (init_module/finit_module/delete_module)');
      if (!cov.privilegedExecRules) missingCategories.push('privileged command execution (execve/setuid)');

      if (cov.totalEffectiveRules === 0) {
        findings.push({
          moduleId: LINUX_AUDITD_MODULE_ID,
          controlId: 'LNX-AUD-002',
          title: 'Zero Active Auditd Security Rules Configured',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: primarySource,
          technicalExplanation:
            'Audit rule inventory contains zero effective security watch or syscall rules (`No rules`).',
          riskAndImpact: 'Running auditd with an empty ruleset provides no detection for privilege escalation, identity tampering, or kernel module abuse.',
          remediationGuidance:
            'Deploy baseline CIS/NIST audit rules in `/etc/audit/rules.d/50-security.rules` covering identity files, sudoers, kernel modules, and privileged execution, then run `augenrules --load`.',
          confidence: 'High',
          evidenceQuality: runtimeRuleLines !== null ? 'verified' : 'partial',
          benchmarkMapping: ['CIS Linux Benchmark: Configure Data Collection (auditd rules)'],
        });
      } else if (missingCategories.length > 0) {
        findings.push({
          moduleId: LINUX_AUDITD_MODULE_ID,
          controlId: 'LNX-AUD-002',
          title: `Incomplete Auditd Security Rule Coverage (${missingCategories.length} Critical Category Gap${missingCategories.length > 1 ? 's' : ''})`,
          severity: missingCategories.length >= 2 ? 'High' : 'Medium',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: primarySource,
          technicalExplanation: `Evaluated ${cov.totalEffectiveRules} rule(s). Missing critical audit coverage for: ${missingCategories.join('; ')}.${runtimeRuleLines === null ? ' Note: Evaluated from persistent files only because runtime `auditctl -l` was unavailable.' : ''}`,
          riskAndImpact: 'Blind spots in auditd rules allow attackers to alter accounts, escalate privileges, or load kernel modules without generating audit records.',
          remediationGuidance: `Add audit watches/syscall rules for ${missingCategories.join(', ')} in \`/etc/audit/rules.d/\` and reload with \`augenrules --load\`.`,
          confidence: runtimeRuleLines !== null ? 'High' : 'Medium',
          evidenceQuality: runtimeRuleLines !== null ? 'verified' : 'partial',
          benchmarkMapping: ['CIS Linux Benchmark: Configure Data Collection (auditd rules)'],
        });
      } else {
        findings.push({
          moduleId: LINUX_AUDITD_MODULE_ID,
          controlId: 'LNX-AUD-002',
          title: `Auditd Covers Core Security Categories (${cov.totalEffectiveRules} Effective Rules)`,
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: primarySource,
          technicalExplanation: `Verified audit rule coverage for identity files, sudoers, kernel module operations, and privileged execution across ${cov.totalEffectiveRules} effective rule(s).`,
          riskAndImpact: 'Provides forensic visibility into critical host security events.',
          remediationGuidance: 'Periodically validate rules against CIS/NIST baselines and SIEM parsers.',
          confidence: runtimeRuleLines !== null ? 'High' : 'Medium',
          evidenceQuality: runtimeRuleLines !== null ? 'verified' : 'partial',
        });
      }

      // Runtime vs Persistent Drift Check when both exist
      if (runtimeRuleLines !== null && persistentRuleLines.length > 0) {
        const runtimeCov = evaluateRuleCoverage(runtimeRuleLines);
        const persistCov = evaluateRuleCoverage(persistentRuleLines);
        if (
          runtimeCov.identityWatches !== persistCov.identityWatches ||
          runtimeCov.sudoersWatches !== persistCov.sudoersWatches ||
          runtimeCov.kernelModuleRules !== persistCov.kernelModuleRules ||
          (runtimeCov.totalEffectiveRules === 0 && persistCov.totalEffectiveRules > 0)
        ) {
          findings.push({
            moduleId: LINUX_AUDITD_MODULE_ID,
            controlId: 'LNX-AUD-003',
            title: 'Auditd Runtime Rules Drift From Persistent /etc/audit/rules.d Configuration',
            severity: 'Medium',
            resultStatus: 'warning',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: auditctl -l vs /etc/audit/rules.d`,
            technicalExplanation: `Loaded kernel audit rules (${runtimeCov.totalEffectiveRules} effective) differ in category coverage from persistent rules.d files (${persistCov.totalEffectiveRules} effective).`,
            riskAndImpact: 'Unloaded persistent rules do not protect the running host, or ad-hoc runtime rules will disappear on reboot.',
            remediationGuidance: 'Reconcile `/etc/audit/rules.d/*.rules` and apply with `augenrules --load` (reboot if `-e 2` immutable mode is active).',
            confidence: 'High',
            evidenceQuality: 'verified',
            benchmarkMapping: ['CIS Linux Benchmark: Ensure running and on-disk audit configuration are the same'],
          });
        }
      }
    }

    // LNX-AUD-004: Audit Rule Immutability (-e 2 / enabled 2)
    const runtimeEnabledFlag = parseAuditctlStatusEnabled(audit.runtimeStatus);
    const persistCovForImm = evaluateRuleCoverage(persistentRuleLines);

    if (runtimeEnabledFlag === 2) {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-004',
        title: 'Auditd Configuration Is Locked Immutable at Runtime (enabled=2)',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: auditctl -s`,
        technicalExplanation: '`auditctl -s` confirms `enabled 2`, preventing runtime tampering with audit rules until reboot.',
        riskAndImpact: 'Blocks attackers with root access from silently flushing audit rules without rebooting the host.',
        remediationGuidance: 'Retain `-e 2` as the final rule in `/etc/audit/rules.d/99-finalize.rules`.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Linux Benchmark: Ensure the audit configuration is immutable'],
      });
    } else if (runtimeEnabledFlag === 1 || runtimeEnabledFlag === 0) {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-004',
        title:
          runtimeEnabledFlag === 0
            ? 'Kernel Audit Subsystem Is Disabled (enabled=0)'
            : 'Auditd Configuration Is Not Immutable (enabled=1, Missing -e 2)',
        severity: runtimeEnabledFlag === 0 ? 'High' : 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: auditctl -s`,
        technicalExplanation: `\`auditctl -s\` reports \`enabled ${runtimeEnabledFlag}\`.${persistCovForImm.immutableFlagInRules ? ' Persistent rules contain `-e 2` but it is not currently active in the kernel.' : ''}`,
        riskAndImpact:
          runtimeEnabledFlag === 0
            ? 'Kernel auditing is turned off.'
            : 'A privileged intruder can modify or flush active audit rules at runtime without triggering a reboot.',
        remediationGuidance: 'Append `-e 2` in `/etc/audit/rules.d/99-finalize.rules` and reload with `augenrules --load`.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Linux Benchmark: Ensure the audit configuration is immutable'],
      });
    } else if (persistCovForImm.immutableFlagInRules) {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-004',
        title: 'Auditd Immutability (-e 2) Present in Persistent Rules (Runtime Unverified)',
        severity: 'Informational',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: /etc/audit/rules.d`,
        technicalExplanation: '`-e 2` was found in `/etc/audit/rules.d`, but `auditctl -s` runtime status was unavailable to confirm active kernel lock.',
        riskAndImpact: 'Runtime kernel lock state cannot be confirmed without `auditctl -s`.',
        remediationGuidance: 'Run the collector with root privileges to confirm `enabled 2` via `auditctl -s`.',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    } else {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-004',
        title: 'Auditd Rule Immutability Could Not Be Confirmed',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: auditctl -s`,
        technicalExplanation: 'Neither `auditctl -s` output nor `-e 2` in persistent rules was available.',
        riskAndImpact: 'Unable to determine whether runtime audit rules are protected from tampering.',
        remediationGuidance: 'Collect `auditctl -s` and `/etc/audit/rules.d/*.rules` with read-only audit privileges.',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
    }

    // LNX-AUD-005: auditd.conf Retention & Disk-Full Behavior
    if (!audit.auditdConf || !audit.auditdConf.exists || !audit.auditdConf.readable) {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-005',
        title: '/etc/audit/auditd.conf Not Readable or Missing',
        severity: 'Informational',
        resultStatus: audit.auditdConf?.exists ? 'collection_error' : 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: /etc/audit/auditd.conf`,
        technicalExplanation:
          'Could not inspect `/etc/audit/auditd.conf` to evaluate log rotation and disk-full failure actions.',
        riskAndImpact: 'Audit log retention and disk exhaustion behavior are unverified.',
        remediationGuidance: 'Ensure `/etc/audit/auditd.conf` exists and is readable by the read-only collector.',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
    } else {
      const conf = parseKeyValueConfig(audit.auditdConf.content);
      const maxLogAction = conf.get('max_log_file_action') ?? '';
      const spaceLeftAction = conf.get('space_left_action') ?? '';
      const adminSpaceLeftAction = conf.get('admin_space_left_action') ?? '';
      const diskFullAction = conf.get('disk_full_action') ?? '';

      const issues: string[] = [];
      if (maxLogAction === 'ignore' || maxLogAction === 'rotate') {
        issues.push(`max_log_file_action=${maxLogAction} (overwrites/ignores instead of keep_logs)`);
      }
      if (!spaceLeftAction || spaceLeftAction === 'ignore' || spaceLeftAction === 'suspend') {
        issues.push(`space_left_action=${spaceLeftAction || 'unset'}`);
      }
      if (!adminSpaceLeftAction || adminSpaceLeftAction === 'ignore') {
        issues.push(`admin_space_left_action=${adminSpaceLeftAction || 'unset'}`);
      }
      if (diskFullAction === 'ignore') {
        issues.push('disk_full_action=ignore');
      }

      if (issues.length > 0) {
        findings.push({
          moduleId: LINUX_AUDITD_MODULE_ID,
          controlId: 'LNX-AUD-005',
          title: 'Auditd Log Retention or Disk-Full Actions Not Hardened',
          severity: 'Medium',
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/audit/auditd.conf`,
          technicalExplanation: `Detected weak auditd.conf retention/disk-full settings: ${issues.join('; ')}.`,
          riskAndImpact: 'Audit logs may be silently overwritten or dropped during disk exhaustion or log flooding attacks.',
          remediationGuidance:
            'Configure `max_log_file_action = keep_logs`, `space_left_action = email` (or `syslog`/`exec`), and hardened `admin_space_left_action` / `disk_full_action` per organizational availability/compliance policy.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Configure Data Retention (auditd.conf)'],
        });
      } else {
        findings.push({
          moduleId: LINUX_AUDITD_MODULE_ID,
          controlId: 'LNX-AUD-005',
          title: 'Auditd Log Retention and Disk-Full Actions Configured',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: /etc/audit/auditd.conf`,
          technicalExplanation: `auditd.conf configures max_log_file_action=${maxLogAction || 'default'}, space_left_action=${spaceLeftAction}, admin_space_left_action=${adminSpaceLeftAction}.`,
          riskAndImpact: 'Protects against silent audit log truncation during high event volume.',
          remediationGuidance: 'Monitor audit partition capacity alongside remote log shipping.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    // LNX-AUD-006: Remote Syslog / Journald Forwarding (Local Config Only — Cannot Prove Downstream SIEM Reachability)
    const remote = detectRemoteLogForwarding(
      audit.remoteLoggingConfigs,
      audit.rsyslogService.active === 'active',
      audit.journalUploadService.active === 'active'
    );

    if (audit.remoteLoggingConfigs.length === 0) {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-006',
        title: 'Remote Syslog / Journald Forwarding Configuration Not Present in Evidence',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: rsyslog / journal-upload`,
        technicalExplanation:
          'No `/etc/rsyslog.conf`, `/etc/rsyslog.d/*.conf`, or `/etc/systemd/journal-upload.conf` files were collected.',
        riskAndImpact: 'Cannot verify whether security logs are forwarded off-host.',
        remediationGuidance: 'Verify remote log shipper configuration (rsyslog, systemd-journal-upload, or enterprise log forwarder).',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
    } else if (!remote.configured) {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-006',
        title: 'No Remote Syslog or Journald Forwarding Target Configured',
        severity: 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: rsyslog / journal-upload`,
        technicalExplanation:
          'Inspected local rsyslog and systemd-journal-upload configuration files and found no remote log forwarding target.',
        riskAndImpact:
          'If logs remain solely on local disk, an attacker who compromises the host can erase local audit trails.',
        remediationGuidance:
          'Configure TLS-encrypted remote log forwarding via rsyslog (`omfwd` with `StreamDriver="gtls"`) or `systemd-journal-upload` to a central SIEM/log collector.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['NIST SP 800-92', 'CIS Linux Benchmark: Configure remote logging'],
      });
    } else if (!remote.activeTransport) {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-006',
        title: 'Remote Log Target Configured but Forwarding Service Is Inactive',
        severity: 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: rsyslog / journal-upload`,
        technicalExplanation: `Remote log target(s) found (${remote.targets.join(', ')}), but neither rsyslog (${audit.rsyslogService.active}) nor systemd-journal-upload (${audit.journalUploadService.active}) is active.`,
        riskAndImpact: 'Configured log forwarding is not actively transmitting events off-host.',
        remediationGuidance: 'Enable and start the configured log forwarding service (`rsyslog` or `systemd-journal-upload`).',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if (!remote.usesTls) {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-006',
        title: 'Remote Log Forwarding Configured Without Apparent TLS Encryption',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: rsyslog / journal-upload`,
        technicalExplanation: `Active remote log forwarding target(s) detected (${remote.targets.join(', ')}), without explicit TLS/HTTPS stream driver directives. Note: Offline assessment checks local configuration only and cannot verify downstream SIEM availability or network transport wrappers (e.g., IPSec/WireGuard).`,
        riskAndImpact: 'Unencrypted syslog streams can expose host telemetry or allow log injection on untrusted network segments.',
        remediationGuidance: 'Enable TLS (`gtls` / `https://`) with mutual authentication for remote log shipping.',
        confidence: 'Medium',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        moduleId: LINUX_AUDITD_MODULE_ID,
        controlId: 'LNX-AUD-006',
        title: 'TLS-Enabled Remote Log Forwarding Configured (Local Config Verified)',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: rsyslog / journal-upload`,
        technicalExplanation: `Active forwarding service configured with TLS target(s): ${remote.targets.join(', ')}. Limitation: Offline assessment verifies local host configuration only and does not confirm downstream SIEM ingestion or network reachability.`,
        riskAndImpact: 'Reduces risk of local log tampering and protects log confidentiality in transit.',
        remediationGuidance: 'Continuously verify end-to-end event receipt in the central SIEM.',
        confidence: 'Medium',
        evidenceQuality: 'verified',
      });
    }

    return findings;
  },
};
