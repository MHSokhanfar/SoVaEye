import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import type { Severity } from '../../../types/sovaeye.ts';
import type { InfrastructureEvidence } from '../../types.ts';
import {
  buildLinuxSectionEvidence,
  parseAndValidateLinuxOfflineBundle,
  parseKernelMajorMinor,
  parseLinuxFileRecord,
  type LinuxCollectedFileRecord,
  type LinuxHostIdentity,
} from './bundleSchema.ts';

export const LINUX_SYSCTL_MODULE_ID = 'linux_kernel_sysctl_hardening';
export const LINUX_SYSCTL_EVIDENCE_ID = 'linux_sysctl_values';

export interface ParsedPersistentSysctlEntry {
  readonly key: string;
  readonly value: string;
  readonly source: string;
  readonly lineNumber: number;
}

/**
 * Parses sysctl persistent configuration files in systemd-sysctl precedence order
 * (later entries override earlier entries; /etc/sysctl.d overrides /usr/lib/sysctl.d;
 * /etc/sysctl.conf evaluated in precedence).
 */
export function parsePersistentSysctlFiles(
  files: readonly LinuxCollectedFileRecord[]
): ReadonlyMap<string, ParsedPersistentSysctlEntry> {
  // Order: /usr/lib/sysctl.d/*.conf < /etc/sysctl.d/*.conf < /etc/sysctl.conf (simplified deterministic priority)
  const priority = (path: string): number => {
    if (path.startsWith('/usr/lib/sysctl.d/') || path.startsWith('/lib/sysctl.d/')) return 1;
    if (path.startsWith('/etc/sysctl.d/')) return 2;
    if (path === '/etc/sysctl.conf') return 3;
    return 2;
  };

  const ordered = [...files]
    .filter((f) => f.exists && !f.isSymlink && f.readable && typeof f.content === 'string')
    .sort((a, b) => {
      const pa = priority(a.path);
      const pb = priority(b.path);
      return pa !== pb ? pa - pb : a.path.localeCompare(b.path);
    });

  const map = new Map<string, ParsedPersistentSysctlEntry>();
  for (const file of ordered) {
    const lines = (file.content ?? '').split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const trimmed = (lines[i] ?? '').trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;
      const cleaned = trimmed.replace(/\s+[#;].*$/, '').trim();
      const eq = cleaned.indexOf('=');
      if (eq <= 0) continue;
      const key = cleaned.slice(0, eq).trim().replace(/^[-]/, '').replace(/\//g, '.');
      const value = cleaned.slice(eq + 1).trim();
      if (key) {
        map.set(key, { key, value, source: file.path, lineNumber: i + 1 });
      }
    }
  }
  return map;
}

interface SysctlControlSpec {
  readonly controlId: string;
  readonly key: string;
  readonly title: string;
  readonly severity: Severity;
  readonly isCompliant: (val: string) => boolean;
  readonly expectedLabel: string;
  readonly riskAndImpact: string;
  readonly remediation: string;
  readonly ipv6Only?: boolean;
  readonly routingExempt?: boolean;
  readonly minKernel?: { major: number; minor: number };
  readonly optionalKernelFeature?: boolean;
}

const SYSCTL_CONTROLS: readonly SysctlControlSpec[] = [
  {
    controlId: 'LNX-SYSCTL-001',
    key: 'net.ipv4.ip_forward',
    title: 'IPv4 Packet Forwarding',
    severity: 'Medium',
    isCompliant: (v) => v === '0',
    expectedLabel: '0',
    riskAndImpact: 'Enabling IPv4 forwarding on non-router hosts can allow traffic pivoting across network interfaces.',
    remediation: 'Set `net.ipv4.ip_forward = 0` in /etc/sysctl.d/99-hardening.conf and apply with `sysctl --system` (exempt only on routers/container hosts).',
    routingExempt: true,
  },
  {
    controlId: 'LNX-SYSCTL-002',
    key: 'net.ipv6.conf.all.forwarding',
    title: 'IPv6 Packet Forwarding',
    severity: 'Medium',
    isCompliant: (v) => v === '0',
    expectedLabel: '0',
    riskAndImpact: 'Enabling IPv6 forwarding on non-router hosts permits unintended IPv6 packet routing across interfaces.',
    remediation: 'Set `net.ipv6.conf.all.forwarding = 0` in /etc/sysctl.d/99-hardening.conf and apply with `sysctl --system`.',
    ipv6Only: true,
    routingExempt: true,
  },
  {
    controlId: 'LNX-SYSCTL-003',
    key: 'net.ipv4.conf.all.accept_source_route',
    title: 'IPv4 Source-Routed Packets Rejected',
    severity: 'Medium',
    isCompliant: (v) => v === '0',
    expectedLabel: '0',
    riskAndImpact: 'Accepting source-routed packets allows attackers to specify custom return paths and spoof trusted network sources.',
    remediation: 'Set `net.ipv4.conf.all.accept_source_route = 0` and `net.ipv4.conf.default.accept_source_route = 0`.',
  },
  {
    controlId: 'LNX-SYSCTL-004',
    key: 'net.ipv4.conf.all.accept_redirects',
    title: 'IPv4 ICMP Redirect Acceptance Disabled',
    severity: 'Medium',
    isCompliant: (v) => v === '0',
    expectedLabel: '0',
    riskAndImpact: 'Accepting ICMP redirects can allow an on-path attacker to alter host routing tables.',
    remediation: 'Set `net.ipv4.conf.all.accept_redirects = 0` and `net.ipv4.conf.default.accept_redirects = 0`.',
  },
  {
    controlId: 'LNX-SYSCTL-005',
    key: 'net.ipv6.conf.all.accept_redirects',
    title: 'IPv6 ICMP Redirect Acceptance Disabled',
    severity: 'Medium',
    isCompliant: (v) => v === '0',
    expectedLabel: '0',
    riskAndImpact: 'Accepting IPv6 ICMP redirects permits malicious routing manipulation on local segments.',
    remediation: 'Set `net.ipv6.conf.all.accept_redirects = 0` in /etc/sysctl.d/99-hardening.conf.',
    ipv6Only: true,
  },
  {
    controlId: 'LNX-SYSCTL-006',
    key: 'net.ipv4.conf.all.rp_filter',
    title: 'IPv4 Reverse Path Filtering (rp_filter)',
    severity: 'Medium',
    isCompliant: (v) => v === '1' || v === '2',
    expectedLabel: '1 (strict) or 2 (loose)',
    riskAndImpact: 'Disabling reverse path filtering (0) makes the host more susceptible to IP spoofing.',
    remediation: 'Set `net.ipv4.conf.all.rp_filter = 1` (or `2` where asymmetric routing is required) and apply with `sysctl --system`.',
  },
  {
    controlId: 'LNX-SYSCTL-007',
    key: 'net.ipv4.tcp_syncookies',
    title: 'TCP SYN Cookies Protection',
    severity: 'Medium',
    isCompliant: (v) => v === '1',
    expectedLabel: '1',
    riskAndImpact: 'Disabling tcp_syncookies increases vulnerability to TCP SYN flood denial-of-service exhaustion.',
    remediation: 'Set `net.ipv4.tcp_syncookies = 1` in /etc/sysctl.d/99-hardening.conf.',
  },
  {
    controlId: 'LNX-SYSCTL-008',
    key: 'kernel.kptr_restrict',
    title: 'Kernel Pointer Exposure Restriction (kptr_restrict)',
    severity: 'Medium',
    isCompliant: (v) => v === '1' || v === '2',
    expectedLabel: '1 or 2',
    riskAndImpact: 'Exposing kernel symbol addresses assists local privilege escalation exploits in bypassing KASLR.',
    remediation: 'Set `kernel.kptr_restrict = 2` (or `1`) in /etc/sysctl.d/99-hardening.conf.',
  },
  {
    controlId: 'LNX-SYSCTL-009',
    key: 'kernel.dmesg_restrict',
    title: 'Kernel Log Access Restriction (dmesg_restrict)',
    severity: 'Low',
    isCompliant: (v) => v === '1',
    expectedLabel: '1',
    riskAndImpact: 'Unprivileged access to kernel ring buffer messages can disclose memory addresses and sensitive kernel diagnostics.',
    remediation: 'Set `kernel.dmesg_restrict = 1` in /etc/sysctl.d/99-hardening.conf.',
  },
  {
    controlId: 'LNX-SYSCTL-010',
    key: 'kernel.randomize_va_space',
    title: 'Address Space Layout Randomization (ASLR)',
    severity: 'High',
    isCompliant: (v) => v === '2',
    expectedLabel: '2',
    riskAndImpact: 'Disabling or weakening ASLR (< 2) significantly lowers the difficulty of memory corruption exploitation.',
    remediation: 'Set `kernel.randomize_va_space = 2` in /etc/sysctl.d/99-hardening.conf and apply immediately.',
  },
  {
    controlId: 'LNX-SYSCTL-011',
    key: 'fs.suid_dumpable',
    title: 'SUID Core Dump Restriction (fs.suid_dumpable)',
    severity: 'Medium',
    isCompliant: (v) => v === '0',
    expectedLabel: '0',
    riskAndImpact: 'Allowing core dumps of setuid binaries can leak sensitive memory contents from privileged processes.',
    remediation: 'Set `fs.suid_dumpable = 0` in /etc/sysctl.d/99-hardening.conf.',
  },
  {
    controlId: 'LNX-SYSCTL-012',
    key: 'kernel.unprivileged_bpf_disabled',
    title: 'Unprivileged eBPF Restriction',
    severity: 'High',
    isCompliant: (v) => v === '1' || v === '2',
    expectedLabel: '1 or 2',
    riskAndImpact: 'Allowing unprivileged eBPF programs increases exposure to kernel verifier and JIT local privilege escalation vulnerabilities.',
    remediation: 'Set `kernel.unprivileged_bpf_disabled = 1` in /etc/sysctl.d/99-hardening.conf.',
    minKernel: { major: 4, minor: 4 },
    optionalKernelFeature: true,
  },
  {
    controlId: 'LNX-SYSCTL-013',
    key: 'kernel.yama.ptrace_scope',
    title: 'Yama ptrace Scope Restriction',
    severity: 'Medium',
    isCompliant: (v) => v === '1' || v === '2' || v === '3',
    expectedLabel: '1, 2, or 3',
    riskAndImpact: 'ptrace_scope=0 allows arbitrary same-UID processes to inspect memory and inject into peer processes (e.g., ssh-agent).',
    remediation: 'Set `kernel.yama.ptrace_scope = 1` (or `2` on hardened servers) where Yama LSM is compiled into the kernel.',
    optionalKernelFeature: true,
  },
];

export const linuxKernelSysctlModule: ExecutableAssessmentModule = {
  id: LINUX_SYSCTL_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateLinuxOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: LINUX_SYSCTL_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSection = parsed.bundle.modules.sysctl;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_SYSCTL_SECTION',
            stage: 'evidence_collection',
            message: 'Offline Linux bundle does not contain a modules.sysctl evidence section.',
            evidenceId: LINUX_SYSCTL_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildLinuxSectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: LINUX_SYSCTL_EVIDENCE_ID,
      sectionName: 'sysctl',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [LINUX_SYSCTL_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    const ev = batch.evidence.find((e) => e.evidenceType === LINUX_SYSCTL_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [LINUX_SYSCTL_EVIDENCE_ID],
        errors: [
          {
            code: 'MISSING_SYSCTL_EVIDENCE',
            stage: 'evidence_validation',
            message: 'Kernel sysctl evidence is required.',
            evidenceId: LINUX_SYSCTL_EVIDENCE_ID,
            recoverable: true,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }
    return {
      valid: true,
      normalizedEvidence: [ev],
      missingRequiredEvidenceIds: [],
      errors: [],
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const ev: InfrastructureEvidence | undefined = validated.normalizedEvidence.find(
      (e) => e.evidenceType === LINUX_SYSCTL_EVIDENCE_ID
    );
    if (!ev) return [];

    const evId = ev.evidenceId;
    const evSource = `${ev.sourceMetadata?.filename ?? 'offline_bundle'} :: modules.sysctl`;
    const content = ev.content as Record<string, unknown>;
    const section = (content.section ?? {}) as Record<string, unknown>;
    const host = content.host as LinuxHostIdentity | undefined;
    const kernelVer = parseKernelMajorMinor(host?.kernelVersion ?? '');
    const ipv6Disabled = Boolean(section.ipv6Disabled);
    const isRouterOrContainerNode = Boolean(context.moduleSettings.isRouterOrContainerNode);

    const runtimeRaw =
      section.runtime && typeof section.runtime === 'object' && !Array.isArray(section.runtime)
        ? (section.runtime as Record<string, unknown>)
        : {};
    const runtimeMap = new Map<string, string>();
    for (const [k, v] of Object.entries(runtimeRaw)) {
      if (typeof v === 'string' || typeof v === 'number') {
        runtimeMap.set(k.trim(), String(v).trim());
      }
    }

    const persistentFiles: LinuxCollectedFileRecord[] = Array.isArray(section.persistentFiles)
      ? section.persistentFiles
          .map((f) => parseLinuxFileRecord(f))
          .filter((f): f is LinuxCollectedFileRecord => Boolean(f))
      : [];
    const persistentMap = parsePersistentSysctlFiles(persistentFiles);

    const findings: AssessmentControlFindingDraft[] = [];

    if (Boolean(content.stale)) {
      findings.push({
        moduleId: LINUX_SYSCTL_MODULE_ID,
        controlId: 'LNX-SYSCTL-000-STALE',
        title: 'Offline Evidence Bundle Is Stale',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Imported bundle is ${String(content.ageHours ?? 'unknown')} hours old.`,
        riskAndImpact: 'Runtime kernel sysctl parameters may have changed since collection.',
        remediationGuidance: 'Collect a fresh offline bundle with sovaeye-linux-collector.sh.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    if (runtimeMap.size === 0) {
      findings.push({
        moduleId: LINUX_SYSCTL_MODULE_ID,
        controlId: 'LNX-SYSCTL-COLLECTION',
        title: 'No Runtime Kernel Sysctl Values Collected',
        severity: 'Informational',
        resultStatus: 'collection_error',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: /proc/sys`,
        technicalExplanation: 'The modules.sysctl.runtime map was empty; /proc/sys runtime kernel parameters were not collected.',
        riskAndImpact: 'Kernel hardening posture cannot be verified from persistent files alone without runtime /proc/sys values.',
        remediationGuidance: 'Ensure /proc/sys is readable and re-run sovaeye-linux-collector.sh.',
        confidence: 'Low',
        evidenceQuality: 'missing',
      });
      return findings;
    }

    for (const spec of SYSCTL_CONTROLS) {
      // Context applicability: IPv6 disabled
      if (spec.ipv6Only && ipv6Disabled) {
        findings.push({
          moduleId: LINUX_SYSCTL_MODULE_ID,
          controlId: spec.controlId,
          title: `${spec.title} Not Applicable (IPv6 Disabled)`,
          severity: 'Informational',
          resultStatus: 'not_applicable',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: ipv6Disabled=true`,
          technicalExplanation: `IPv6 is disabled on this host (net.ipv6.conf.all.disable_ipv6=1); '${spec.key}' is not applicable.`,
          riskAndImpact: 'No IPv6 network stack exposure while IPv6 remains disabled.',
          remediationGuidance: 'No action required unless IPv6 is enabled in the future.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
        continue;
      }

      // Context applicability: Router / Container Node exemption for forwarding
      if (spec.routingExempt && isRouterOrContainerNode) {
        findings.push({
          moduleId: LINUX_SYSCTL_MODULE_ID,
          controlId: spec.controlId,
          title: `${spec.title} Exempt (Router / Container Node Role)`,
          severity: 'Informational',
          resultStatus: 'not_applicable',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: ${spec.key}`,
          technicalExplanation: `Host is configured with isRouterOrContainerNode=true; packet forwarding ('${spec.key}'=${runtimeMap.get(spec.key) ?? 'unset'}) is operationally required.`,
          riskAndImpact: 'Forwarding is expected on container hosts and gateways; enforce strict host firewall forwarding policies.',
          remediationGuidance: 'Verify nftables/iptables FORWARD chain restricts forwarding to authorized container/bridge networks.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
        continue;
      }

      // Kernel version applicability check
      if (
        spec.minKernel &&
        kernelVer &&
        (kernelVer.major < spec.minKernel.major ||
          (kernelVer.major === spec.minKernel.major && kernelVer.minor < spec.minKernel.minor))
      ) {
        findings.push({
          moduleId: LINUX_SYSCTL_MODULE_ID,
          controlId: spec.controlId,
          title: `${spec.title} Not Applicable on Kernel ${host?.kernelVersion}`,
          severity: 'Informational',
          resultStatus: 'not_applicable',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: kernel ${host?.kernelVersion}`,
          technicalExplanation: `Parameter '${spec.key}' requires Linux kernel >= ${spec.minKernel.major}.${spec.minKernel.minor}; host kernel is ${host?.kernelVersion}.`,
          riskAndImpact: 'Kernel parameter does not exist on this kernel version.',
          remediationGuidance: 'Upgrade to a modern supported enterprise Linux kernel where available.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
        continue;
      }

      const rtVal = runtimeMap.get(spec.key);
      const persist = persistentMap.get(spec.key);

      if (rtVal === undefined) {
        findings.push({
          moduleId: LINUX_SYSCTL_MODULE_ID,
          controlId: spec.controlId,
          title: spec.optionalKernelFeature
            ? `${spec.title} Unavailable in Host Kernel (${spec.key})`
            : `Missing Runtime Sysctl Evidence: ${spec.key}`,
          severity: 'Informational',
          resultStatus: spec.optionalKernelFeature ? 'not_assessed' : 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: ${spec.key}`,
          technicalExplanation: spec.optionalKernelFeature
            ? `Runtime sysctl node '${spec.key}' was not exposed under /proc/sys (feature may not be compiled into kernel ${host?.kernelVersion ?? 'unknown'}).`
            : `Runtime parameter '${spec.key}' was absent from the collected /proc/sys snapshot.`,
          riskAndImpact: 'Uncollected kernel parameters cannot be verified and are never assumed PASS.',
          remediationGuidance: spec.optionalKernelFeature
            ? 'Verify whether the corresponding kernel LSM/subsystem is compiled and enabled on this distribution.'
            : 'Ensure /proc/sys is readable and re-collect the Linux evidence bundle.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
        continue;
      }

      const rtOk = spec.isCompliant(rtVal);
      const persistOk = persist ? spec.isCompliant(persist.value) : null;

      if (!rtOk) {
        const driftNote =
          persist && persistOk
            ? ` Persistent configuration (${persist.source}:${persist.lineNumber}) sets '${persist.value}', indicating unapplied persistent hardening or runtime override.`
            : persist
              ? ` Persistent configuration (${persist.source}:${persist.lineNumber}) also sets non-compliant value '${persist.value}'.`
              : ' No compliant persistent override was found in /etc/sysctl.conf or /etc/sysctl.d/*.conf.';

        findings.push({
          moduleId: LINUX_SYSCTL_MODULE_ID,
          controlId: spec.controlId,
          title: `${spec.title} Non-Compliant (${spec.key} = ${rtVal})`,
          severity: spec.severity,
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: runtime ${spec.key}`,
          technicalExplanation: `Effective runtime value of '${spec.key}' is '${rtVal}' (expected ${spec.expectedLabel}).${driftNote}`,
          riskAndImpact: spec.riskAndImpact,
          remediationGuidance: spec.remediation,
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: [`Linux Kernel sysctl: ${spec.key}`],
        });
      } else if (persist && persistOk === false) {
        // Runtime is hardened, but persistent config is insecure (will regress on reboot!)
        findings.push({
          moduleId: LINUX_SYSCTL_MODULE_ID,
          controlId: spec.controlId,
          title: `Runtime vs Persistent Drift on ${spec.key} (Will Regress on Reboot)`,
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: runtime=${rtVal} vs ${persist.source}:${persist.lineNumber}=${persist.value}`,
          technicalExplanation: `Runtime '${spec.key}' is compliant ('${rtVal}'), but persistent file ${persist.source}:${persist.lineNumber} configures insecure value '${persist.value}'.`,
          riskAndImpact: 'Hardening will be silently lost after the next system reboot or `sysctl --system` reload.',
          remediationGuidance: `Update ${persist.source} (or add higher-priority /etc/sysctl.d/99-hardening.conf) so '${spec.key}' persists as ${spec.expectedLabel}.`,
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else {
        const persistenceDetail = persist
          ? ` Persisted as '${persist.value}' in ${persist.source}:${persist.lineNumber}.`
          : ' Enforced by runtime/kernel default (no conflicting persistent file found).';
        findings.push({
          moduleId: LINUX_SYSCTL_MODULE_ID,
          controlId: spec.controlId,
          title: `${spec.title} Hardened (${spec.key} = ${rtVal})`,
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: runtime ${spec.key}`,
          technicalExplanation: `Runtime '${spec.key}' is '${rtVal}' (meets ${spec.expectedLabel}).${persistenceDetail}`,
          riskAndImpact: 'Kernel hardening control is active at runtime.',
          remediationGuidance: `Maintain '${spec.key}' at ${spec.expectedLabel} across reboots.`,
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      }
    }

    return findings;
  },
};
