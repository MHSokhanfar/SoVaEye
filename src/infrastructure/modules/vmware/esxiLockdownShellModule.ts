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
  type VmwareEsxiHostMetadata,
  type VmwareEvidenceConflict,
  type VmwareVcenterMetadata,
} from './bundleSchema.ts';

export const VMWARE_ESXI_LOCKDOWN_MODULE_ID = 'vmware_esxi_lockdown_shell';
export const VMWARE_ESXI_LOCKDOWN_EVIDENCE_ID = 'vmware_esxi_host_access';

export interface NormalizedEsxiServiceEntry {
  readonly key: string;
  readonly label: string;
  readonly running: boolean | null;
  readonly policy: 'on' | 'off' | 'automatic' | 'unknown';
}

export interface NormalizedEsxiFirewallRule {
  readonly id: string;
  readonly label: string;
  readonly enabled: boolean | null;
  readonly allowedAllIps: boolean | null;
  readonly allowedIpSubnets: readonly string[];
  readonly direction: 'inbound' | 'outbound' | 'both' | 'unknown';
}

export interface NormalizedEsxiPostureContext {
  readonly secureBootEnabled: boolean | null;
  readonly tpmPresent: boolean | null;
  readonly tpmAttestationStatus: string | null;
  readonly vibAcceptanceLevel: string | null;
  readonly ntpRunning: boolean | null;
  readonly syslogConfigured: boolean | null;
}

export interface NormalizedEsxiHostAccessRecord {
  readonly hostId: string;
  readonly hostname: string;
  readonly managedByVcenter: boolean | null;
  readonly lockdownMode: 'disabled' | 'normal' | 'strict' | null;
  readonly vcenterReportedLockdownMode: 'disabled' | 'normal' | 'strict' | null;
  readonly exceptionUsers: readonly string[] | null;
  readonly sshRunning: boolean | null;
  readonly sshPolicy: 'on' | 'off' | 'automatic' | 'unknown';
  readonly esxiShellRunning: boolean | null;
  readonly esxiShellPolicy: 'on' | 'off' | 'automatic' | 'unknown';
  readonly dcuiRunning: boolean | null;
  readonly esxiShellTimeOutSeconds: number | null;
  readonly esxiShellInteractiveTimeOutSeconds: number | null;
  readonly dcuiTimeOutSeconds: number | null;
  readonly services: readonly NormalizedEsxiServiceEntry[];
  readonly firewallRules: readonly NormalizedEsxiFirewallRule[] | null;
  readonly hostPostureContext: NormalizedEsxiPostureContext | null;
}

export interface NormalizedEsxiHostAccessEvidence {
  readonly status: string;
  readonly hosts: readonly NormalizedEsxiHostAccessRecord[];
  readonly hostsTruncated: boolean;
}

const RISKY_MANAGEMENT_FW_IDS = new Set([
  'sshserver',
  'vsphereclient',
  'webaccess',
  'cimhttpserver',
  'cimhttpsserver',
  'snmp',
  'gdbserver',
  'dvssync',
  'vpxheartbeats',
]);

const LEGACY_OR_UNNECESSARY_SERVICES = new Set([
  'cimhttpserver',
  'slpd',
  'snmpd',
  'snmp',
  'gdbserver',
]);

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asStr(v: unknown, fallback = 'unknown', maxLen = 128): string {
  if (typeof v !== 'string') return fallback;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : fallback;
}

function normalizeLockdown(v: unknown): 'disabled' | 'normal' | 'strict' | null {
  if (typeof v !== 'string') return null;
  const n = v.trim().toLowerCase().replace(/^lockdown/, '');
  if (n === 'disabled' || n === 'none' || n === 'off') return 'disabled';
  if (n === 'normal') return 'normal';
  if (n === 'strict') return 'strict';
  return null;
}

function normalizeServicePolicy(v: unknown): 'on' | 'off' | 'automatic' | 'unknown' {
  if (typeof v !== 'string') return 'unknown';
  const n = v.trim().toLowerCase();
  if (n === 'on') return 'on';
  if (n === 'off') return 'off';
  if (n === 'automatic' || n === 'auto') return 'automatic';
  return 'unknown';
}

export function normalizeEsxiHostAccessEvidence(
  rawSection: Record<string, unknown>
): NormalizedEsxiHostAccessEvidence {
  const rawHosts = Array.isArray(rawSection.hosts) ? rawSection.hosts : [];
  const hosts: NormalizedEsxiHostAccessRecord[] = rawHosts
    .filter((h): h is Record<string, unknown> => Boolean(h && typeof h === 'object' && !Array.isArray(h)))
    .slice(0, 100)
    .map((hr, idx) => {
      const rawServices = Array.isArray(hr.services) ? hr.services : [];
      const services: NormalizedEsxiServiceEntry[] = rawServices
        .filter((s): s is Record<string, unknown> => Boolean(s && typeof s === 'object' && !Array.isArray(s)))
        .slice(0, 80)
        .map((sr) => ({
          key: asStr(sr.key, 'unknown-svc', 64),
          label: asStr(sr.label, asStr(sr.key, 'unknown-svc', 64), 96),
          running: asNullableBool(sr.running),
          policy: normalizeServicePolicy(sr.policy),
        }));

      const rawFw = hr.firewallRules;
      const firewallRules: NormalizedEsxiFirewallRule[] | null = Array.isArray(rawFw)
        ? rawFw
            .filter((f): f is Record<string, unknown> => Boolean(f && typeof f === 'object' && !Array.isArray(f)))
            .slice(0, 150)
            .map((fr) => {
              const rawDir = String(fr.direction ?? 'unknown').toLowerCase().trim();
              const direction: NormalizedEsxiFirewallRule['direction'] =
                rawDir === 'inbound'
                  ? 'inbound'
                  : rawDir === 'outbound'
                    ? 'outbound'
                    : rawDir === 'both'
                      ? 'both'
                      : 'unknown';
              const subnets = Array.isArray(fr.allowedIpSubnets)
                ? fr.allowedIpSubnets
                    .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
                    .slice(0, 30)
                    .map((s) => s.trim().slice(0, 64))
                : [];
              return {
                id: asStr(fr.id, 'unknown-fw', 64),
                label: asStr(fr.label, asStr(fr.id, 'unknown-fw', 64), 96),
                enabled: asNullableBool(fr.enabled),
                allowedAllIps: asNullableBool(fr.allowedAllIps),
                allowedIpSubnets: subnets,
                direction,
              };
            })
        : null;

      const rawContext =
        hr.hostPostureContext && typeof hr.hostPostureContext === 'object' && !Array.isArray(hr.hostPostureContext)
          ? (hr.hostPostureContext as Record<string, unknown>)
          : null;

      const hostPostureContext: NormalizedEsxiPostureContext | null = rawContext
        ? {
            secureBootEnabled: asNullableBool(rawContext.secureBootEnabled),
            tpmPresent: asNullableBool(rawContext.tpmPresent),
            tpmAttestationStatus:
              typeof rawContext.tpmAttestationStatus === 'string' && rawContext.tpmAttestationStatus.trim()
                ? rawContext.tpmAttestationStatus.trim().slice(0, 64)
                : null,
            vibAcceptanceLevel:
              typeof rawContext.vibAcceptanceLevel === 'string' && rawContext.vibAcceptanceLevel.trim()
                ? rawContext.vibAcceptanceLevel.trim().slice(0, 64)
                : null,
            ntpRunning: asNullableBool(rawContext.ntpRunning),
            syslogConfigured: asNullableBool(rawContext.syslogConfigured),
          }
        : null;

      const sshSvc = services.find((s) => s.key.toLowerCase() === 'tsm-ssh');
      const shellSvc = services.find((s) => s.key.toLowerCase() === 'tsm');
      const dcuiSvc = services.find((s) => s.key.toLowerCase() === 'dcui');

      const exceptionUsers: readonly string[] | null = Array.isArray(hr.exceptionUsers)
        ? hr.exceptionUsers
            .filter((u): u is string => typeof u === 'string' && u.trim().length > 0)
            .slice(0, 60)
            .map((u) => u.trim().slice(0, 96))
        : null;

      const hostname = asStr(hr.hostname, `esxi-host-${idx + 1}`, 128);
      return {
        hostId: asStr(hr.hostId, `esxi-${idx + 1}-${hostname}`, 96),
        hostname,
        managedByVcenter: asNullableBool(hr.managedByVcenter),
        lockdownMode: normalizeLockdown(hr.lockdownMode),
        vcenterReportedLockdownMode: normalizeLockdown(hr.vcenterReportedLockdownMode),
        exceptionUsers,
        sshRunning: asNullableBool(hr.sshRunning) ?? sshSvc?.running ?? null,
        sshPolicy:
          hr.sshPolicy !== undefined
            ? normalizeServicePolicy(hr.sshPolicy)
            : sshSvc?.policy ?? 'unknown',
        esxiShellRunning: asNullableBool(hr.esxiShellRunning) ?? shellSvc?.running ?? null,
        esxiShellPolicy:
          hr.esxiShellPolicy !== undefined
            ? normalizeServicePolicy(hr.esxiShellPolicy)
            : shellSvc?.policy ?? 'unknown',
        dcuiRunning: asNullableBool(hr.dcuiRunning) ?? dcuiSvc?.running ?? null,
        esxiShellTimeOutSeconds: asNullableInt(hr.esxiShellTimeOutSeconds),
        esxiShellInteractiveTimeOutSeconds: asNullableInt(hr.esxiShellInteractiveTimeOutSeconds),
        dcuiTimeOutSeconds: asNullableInt(hr.dcuiTimeOutSeconds),
        services,
        firewallRules,
        hostPostureContext,
      };
    });

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    hosts,
    hostsTruncated: Boolean(rawSection.hostsTruncated),
  };
}

export function evaluateEsxiLockdownShellChecks(params: {
  readonly evidenceId: string;
  readonly evidenceTimestamp: string;
  readonly evidenceSource: string;
  readonly data: NormalizedEsxiHostAccessEvidence;
  readonly scope: VmwareBundleScopeMetadata;
  readonly vcenter: VmwareVcenterMetadata;
  readonly esxiHosts: readonly VmwareEsxiHostMetadata[];
  readonly environmentSupport: VmwareEnvironmentSupportResult;
  readonly crossLayerConflicts: readonly VmwareEvidenceConflict[];
  readonly stale: boolean;
  readonly ageHours: number;
  readonly maxExceptionUsers: number;
  readonly maxShellTimeoutSeconds: number;
  readonly maxDcuiTimeoutSeconds: number;
}): AssessmentControlFindingDraft[] {
  const findings: AssessmentControlFindingDraft[] = [];
  const {
    evidenceId,
    evidenceTimestamp,
    evidenceSource,
    data,
    scope,
    vcenter,
    esxiHosts,
    environmentSupport,
    crossLayerConflicts,
    stale,
    ageHours,
    maxExceptionUsers,
    maxShellTimeoutSeconds,
    maxDcuiTimeoutSeconds,
  } = params;

  const baseRef = {
    moduleId: VMWARE_ESXI_LOCKDOWN_MODULE_ID,
    evidenceReferences: [evidenceId],
    evidenceSource,
    evidenceTimestamp,
  };

  // Detect per-host lockdown conflicts between vCenter view and local ESXi host view
  const lockdownConflicts: string[] = [];
  for (const h of data.hosts) {
    if (
      h.lockdownMode !== null &&
      h.vcenterReportedLockdownMode !== null &&
      h.lockdownMode !== h.vcenterReportedLockdownMode
    ) {
      lockdownConflicts.push(
        `${h.hostname} (host='${h.lockdownMode}' vs vCenter='${h.vcenterReportedLockdownMode}')`
      );
    }
  }

  // VMW-ESXI-000: Scope, freshness, truncation & host-vs-vCenter evidence conflicts
  const scopeNotes: string[] = [];
  if (scope.singleHostSnapshot || scope.coverageLevel === 'single_esxi_host') {
    scopeNotes.push(
      'Single ESXi host snapshot: results apply strictly to the collected host and MUST NOT be extrapolated to the wider vCenter Server inventory.'
    );
  } else if (!scope.vcenterWideClaimSupported) {
    scopeNotes.push(
      `Partial inventory coverage (${scope.coverageLevel}; ${data.hosts.length} host record(s) collected${scope.totalEsxiHostsInInventory !== null ? ` of ${scope.totalEsxiHostsInInventory} total` : ''}).`
    );
  }
  if (stale) {
    scopeNotes.push(`Offline bundle is stale (${ageHours} hours old).`);
  }
  if (data.hostsTruncated || scope.truncatedSections.includes('esxiHostAccess')) {
    scopeNotes.push('Host access records were truncated by collector bounds; additional hosts were not evaluated.');
  }
  if (scope.unsupportedAreas.length > 0) {
    scopeNotes.push(`Unsupported/uncollected areas declared: ${scope.unsupportedAreas.join(', ')}.`);
  }

  if (crossLayerConflicts.length > 0 || lockdownConflicts.length > 0) {
    const conflictSummaries = [
      ...crossLayerConflicts.map((c) => `[${c.code}] ${c.detail}`),
      ...lockdownConflicts.map((d) => `[LOCKDOWN_STATE_CONFLICT] ${d}`),
    ];
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-000-CONFLICT',
      controlId: 'VMW-ESXI-000',
      title: 'Conflicting ESXi Host and vCenter Server Evidence Detected',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Contradictory metadata was detected between ESXi host evidence and vCenter inventory metadata: ${conflictSummaries.join(' ')}`,
      riskAndImpact:
        'Conflicting vCenter and ESXi host states indicate configuration drift, stale cached inventory, split-brain management, or tampered offline exports.',
      remediationGuidance:
        'Re-collect read-only evidence directly from the authoritative vCenter Server and verify host synchronization state before relying on lockdown or management controls.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['VMware vSphere Security Configuration Guide', 'CIS VMware ESXi Benchmark'],
    });
  } else if (scopeNotes.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-000-SCOPE',
      controlId: 'VMW-ESXI-000',
      title: 'ESXi Assessment Scope, Freshness & Coverage Boundaries',
      severity: stale ? 'Medium' : 'Informational',
      resultStatus: stale || data.hostsTruncated ? 'warning' : 'not_assessed',
      technicalExplanation: scopeNotes.join(' '),
      riskAndImpact:
        'Partial or stale offline snapshots cannot guarantee uniform security posture across uncollected ESXi hosts or changes applied after collection.',
      remediationGuidance:
        'Collect a fresh read-only vCenter inventory export covering all in-scope clusters and ESXi hosts within the 7-day freshness window.',
      confidence: 'High',
      evidenceQuality: data.hostsTruncated ? 'partial' : 'verified',
    });
  }

  if (data.hosts.length === 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-000-NOHOSTS',
      controlId: 'VMW-ESXI-000-EMPTY',
      title: 'Insufficient Evidence: No ESXi Host Access Records Collected',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      technicalExplanation:
        'The modules.esxiHostAccess section contained zero ESXi host records. Lockdown mode, SSH/Shell services, timeouts, and firewall rules could not be evaluated.',
      riskAndImpact:
        'Unverified hypervisor host access controls cannot be treated as compliant.',
      remediationGuidance:
        'Run the read-only collector against at least one ESXi host or vCenter inventory with Read-Only permissions and re-import the bundle.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
    return findings;
  }

  // VMW-ESXI-001: ESXi Version & Lifecycle Posture (never claims CVEs from version strings alone)
  const eolHosts = environmentSupport.hostSupports.filter((h) => h.evaluation.lifecycle === 'eol');
  const unknownHosts = environmentSupport.hostSupports.filter((h) => h.evaluation.lifecycle === 'unknown');
  if (eolHosts.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-001-EOL',
      controlId: 'VMW-ESXI-001',
      title: `End-of-Support VMware ESXi Release Detected on ${eolHosts.length} Host(s)`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `The following ESXi host(s) run an End-of-General-Support vSphere release: ${eolHosts.map((h) => `${h.hostname} (${h.evaluation.displayName})`).join(', ')}. Note: Lifecycle assessment reflects official support timelines only and does not claim specific CVE vulnerability presence from version strings alone.`,
      riskAndImpact:
        'Unsupported hypervisor branches no longer receive routine security patches or vendor fixes, increasing exposure to hypervisor escape and management-plane threats.',
      remediationGuidance:
        'Plan an authorized upgrade to a supported VMware vSphere release (e.g., vSphere 8.0) following VMware Lifecycle Manager and hardware compatibility verification.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['VMware Product Lifecycle Matrix', 'CIS VMware ESXi Benchmark'],
    });
  } else if (unknownHosts.length > 0 || environmentSupport.hostSupports.length === 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-001-UNKNOWN',
      controlId: 'VMW-ESXI-001',
      title: 'Unrecognized or Missing ESXi Version Lifecycle Metadata',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation:
        unknownHosts.length > 0
          ? `ESXi version lifecycle could not be deterministically verified for ${unknownHosts.map((h) => `${h.hostname} (${h.evaluation.displayName})`).join(', ')}. SoVaEye does not claim vulnerabilities solely from unrecognized version strings.`
          : 'No ESXi host version/build records were provided in esxiHosts[].',
      riskAndImpact:
        'Without verified product version metadata, hypervisor support lifecycle compliance cannot be confirmed.',
      remediationGuidance:
        'Verify ESXi product version and build numbers against Broadcom/VMware Lifecycle documentation and include complete esxiHosts metadata in the offline bundle.',
      confidence: 'Low',
      evidenceQuality: unknownHosts.length > 0 ? 'partial' : 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-001-PASS',
      controlId: 'VMW-ESXI-001',
      title: `All ${environmentSupport.hostSupports.length} ESXi Host(s) Run a Supported vSphere Branch`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified supported vSphere major.minor release on ${environmentSupport.hostSupports.map((h) => `${h.hostname} (${h.evaluation.displayName})`).join(', ')}. Note: Branch lifecycle verification does not prove individual security advisory/CVE patch compliance without a tested advisory mapping.`,
      riskAndImpact: 'Supported hypervisor branches remain eligible for vendor security updates.',
      remediationGuidance: 'Continue tracking Broadcom security advisories and vSphere Lifecycle Manager baselines.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['VMware Product Lifecycle Matrix'],
    });
  }

  // Merge managedByVcenter from esxiHosts[] envelope if omitted per hostAccess entry
  const hostMetaByName = new Map(esxiHosts.map((h) => [h.hostname.toLowerCase(), h]));

  // VMW-ESXI-002: ESXi Lockdown Mode
  const managedDisabledLockdown: string[] = [];
  const missingLockdown: string[] = [];
  const standaloneHosts: string[] = [];
  const hardenedLockdown: string[] = [];

  for (const h of data.hosts) {
    const meta = hostMetaByName.get(h.hostname.toLowerCase());
    const isManaged = h.managedByVcenter ?? meta?.managedByVcenter ?? (vcenter.present ? true : null);

    if (isManaged === false) {
      standaloneHosts.push(`${h.hostname} (standalone, lockdown=${h.lockdownMode ?? 'n/a'})`);
    } else if (h.lockdownMode === null) {
      missingLockdown.push(h.hostname);
    } else if (h.lockdownMode === 'disabled') {
      managedDisabledLockdown.push(h.hostname);
    } else {
      hardenedLockdown.push(`${h.hostname} (${h.lockdownMode})`);
    }
  }

  if (managedDisabledLockdown.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-002-FAIL',
      controlId: 'VMW-ESXI-002',
      title: `ESXi Lockdown Mode Disabled on ${managedDisabledLockdown.length} vCenter-Managed Host(s)`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Lockdown Mode is set to 'disabled' on vCenter-managed ESXi host(s): ${managedDisabledLockdown.join(', ')}.`,
      riskAndImpact:
        'Without Normal or Strict Lockdown Mode, direct host management interfaces remain accessible to local accounts, bypassing vCenter RBAC, auditing, and centralized authentication controls.',
      remediationGuidance:
        'Enable Normal or Strict Lockdown Mode on all vCenter-managed ESXi hosts and maintain a minimal, documented Exception Users list only for required backup/monitoring accounts.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 3.1', 'VMware SCG ESXi.enable-normal-lockdown-mode'],
    });
  } else if (missingLockdown.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-002-MISSING',
      controlId: 'VMW-ESXI-002',
      title: `Insufficient Evidence: Lockdown Mode Missing on ${missingLockdown.length} Host(s)`,
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Lockdown mode state was not collected for ESXi host(s): ${missingLockdown.join(', ')}. Missing evidence is never evaluated as PASS.`,
      riskAndImpact: 'Cannot verify whether direct host management is restricted to vCenter Server.',
      remediationGuidance: 'Ensure the read-only collector has Host.Config.SystemManagement read visibility or HostAccessManager access and re-export.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else if (hardenedLockdown.length === 0 && standaloneHosts.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-002-NA',
      controlId: 'VMW-ESXI-002',
      title: 'ESXi Lockdown Mode Not Applicable for Standalone Unmanaged Host(s)',
      severity: 'Informational',
      resultStatus: 'not_applicable',
      technicalExplanation: `Standalone host(s) not managed by vCenter Server cannot enforce vCenter Lockdown Mode: ${standaloneHosts.join(', ')}.`,
      riskAndImpact:
        'Standalone ESXi hosts lack centralized vCenter RBAC and Lockdown Mode enforcement; strict firewall, SSH/Shell disablement, and MFA jump-host isolation are critical compensating controls.',
      remediationGuidance:
        'Join production ESXi hosts to vCenter Server where feasible, or restrict direct Host Client / management access via dedicated out-of-band management VLANs and ESXi firewall allowlists.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-002-PASS',
      controlId: 'VMW-ESXI-002',
      title: `ESXi Lockdown Mode Active on ${hardenedLockdown.length} Managed Host(s)`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified Normal or Strict Lockdown Mode enabled on: ${hardenedLockdown.join(', ')}.`,
      riskAndImpact: 'Direct ESXi host management access is restricted through vCenter Server RBAC and auditing.',
      remediationGuidance: 'Periodically review Exception Users and verify Strict Lockdown Mode for high-security clusters.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 3.1', 'VMware SCG ESXi.enable-normal-lockdown-mode'],
    });
  }

  // VMW-ESXI-003: SSH (TSM-SSH) and ESXi Shell (TSM) Service State & Policy
  const runningRemoteShells: string[] = [];
  const autoStartShells: string[] = [];
  const missingShellState: string[] = [];

  for (const h of data.hosts) {
    if (h.sshRunning === null || h.esxiShellRunning === null) {
      missingShellState.push(h.hostname);
      continue;
    }
    if (h.sshRunning) runningRemoteShells.push(`${h.hostname} (TSM-SSH running, policy=${h.sshPolicy})`);
    if (h.esxiShellRunning) runningRemoteShells.push(`${h.hostname} (ESXi Shell/TSM running, policy=${h.esxiShellPolicy})`);
    if (!h.sshRunning && h.sshPolicy === 'on') {
      autoStartShells.push(`${h.hostname} (TSM-SSH policy=on)`);
    }
    if (!h.esxiShellRunning && h.esxiShellPolicy === 'on') {
      autoStartShells.push(`${h.hostname} (ESXi Shell/TSM policy=on)`);
    }
  }

  if (runningRemoteShells.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-003-FAIL',
      controlId: 'VMW-ESXI-003',
      title: 'ESXi SSH and/or ESXi Shell Services Currently Running',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Interactive administrative shell services are running: ${runningRemoteShells.join('; ')}.`,
      riskAndImpact:
        'Leaving SSH or ESXi Shell enabled exposes a high-value root shell attack surface directly on the hypervisor and is a frequent lateral-movement and ransomware staging vector.',
      remediationGuidance:
        'Stop TSM-SSH and TSM (ESXi Shell) services and set their startup policy to "off" (Start and stop manually), enabling them only transiently during approved break-glass maintenance.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 2.1 / 2.2', 'VMware SCG ESXi.Disable-SSH / ESXi.Disable-ESXi-Shell'],
    });
  } else if (autoStartShells.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-003-POLICY',
      controlId: 'VMW-ESXI-003',
      title: 'ESXi SSH or ESXi Shell Configured to Auto-Start at Boot',
      severity: 'Medium',
      resultStatus: 'fail',
      technicalExplanation: `Shell services are currently stopped, but startup policy is set to 'on' (start with host): ${autoStartShells.join('; ')}.`,
      riskAndImpact:
        'After the next host reboot or maintenance cycle, SSH or ESXi Shell will automatically re-enable without operator approval.',
      remediationGuidance:
        'Change TSM-SSH and TSM startup policy to "off" (Start and stop manually) across all ESXi hosts.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 2.1 / 2.2'],
    });
  } else if (missingShellState.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-003-MISSING',
      controlId: 'VMW-ESXI-003',
      title: `Insufficient Evidence: SSH / ESXi Shell Service State Missing on ${missingShellState.length} Host(s)`,
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `TSM-SSH and/or TSM service running status was unavailable for: ${missingShellState.join(', ')}.`,
      riskAndImpact: 'Hypervisor shell exposure cannot be verified without service state evidence.',
      remediationGuidance: 'Ensure Get-VMHostService read access is available during collection and re-run.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-003-PASS',
      controlId: 'VMW-ESXI-003',
      title: `SSH and ESXi Shell Stopped and Not Auto-Started on All ${data.hosts.length} Host(s)`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified TSM-SSH and TSM (ESXi Shell) services are stopped with non-auto-start policy on all ${data.hosts.length} collected ESXi host(s).`,
      riskAndImpact: 'Hypervisor interactive shell attack surface is minimized.',
      remediationGuidance: 'Keep SSH and ESXi Shell disabled by default and monitor vCenter alarms for shell enablement.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 2.1 / 2.2'],
    });
  }

  // VMW-ESXI-004: Shell / DCUI Idle Timeouts & Exception Users Hygiene
  const timeoutFailures: string[] = [];
  const exceptionFailures: string[] = [];
  const missingTimeoutOrEx: string[] = [];

  for (const h of data.hosts) {
    if (
      h.esxiShellTimeOutSeconds === null ||
      h.esxiShellInteractiveTimeOutSeconds === null ||
      h.dcuiTimeOutSeconds === null
    ) {
      missingTimeoutOrEx.push(`${h.hostname} (timeouts)`);
    } else {
      if (h.esxiShellTimeOutSeconds <= 0 || h.esxiShellTimeOutSeconds > maxShellTimeoutSeconds) {
        timeoutFailures.push(
          `${h.hostname} ESXiShellTimeOut=${h.esxiShellTimeOutSeconds}s (expected 1..${maxShellTimeoutSeconds}s)`
        );
      }
      if (
        h.esxiShellInteractiveTimeOutSeconds <= 0 ||
        h.esxiShellInteractiveTimeOutSeconds > maxShellTimeoutSeconds
      ) {
        timeoutFailures.push(
          `${h.hostname} ESXiShellInteractiveTimeOut=${h.esxiShellInteractiveTimeOutSeconds}s (expected 1..${maxShellTimeoutSeconds}s)`
        );
      }
      if (h.dcuiTimeOutSeconds <= 0 || h.dcuiTimeOutSeconds > maxDcuiTimeoutSeconds) {
        timeoutFailures.push(
          `${h.hostname} DcuiTimeOut=${h.dcuiTimeOutSeconds}s (expected 1..${maxDcuiTimeoutSeconds}s)`
        );
      }
    }

    if (h.exceptionUsers === null) {
      missingTimeoutOrEx.push(`${h.hostname} (exceptionUsers)`);
    } else {
      const hasRootException = h.exceptionUsers.some((u) => u.toLowerCase() === 'root');
      if (hasRootException) {
        exceptionFailures.push(`${h.hostname} includes 'root' in Lockdown Exception Users`);
      }
      if (h.exceptionUsers.length > maxExceptionUsers) {
        exceptionFailures.push(
          `${h.hostname} has ${h.exceptionUsers.length} Exception Users (threshold <= ${maxExceptionUsers}: ${h.exceptionUsers.slice(0, 6).join(', ')})`
        );
      }
    }
  }

  if (timeoutFailures.length > 0 || exceptionFailures.length > 0) {
    const details = [...timeoutFailures, ...exceptionFailures];
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-004-FAIL',
      controlId: 'VMW-ESXI-004',
      title: 'ESXi Shell/DCUI Timeouts Unbounded or Exception Users Overly Broad',
      severity: exceptionFailures.some((e) => e.includes("'root'")) ? 'High' : 'Medium',
      resultStatus: 'fail',
      technicalExplanation: `Non-compliant timeout or Lockdown Exception User settings detected: ${details.join('; ')}.`,
      riskAndImpact:
        'Zero or excessive shell/DCUI timeouts leave temporarily enabled shells or console sessions open indefinitely; adding root or excess accounts to Exception Users undermines Lockdown Mode.',
      remediationGuidance:
        `Configure UserVars.ESXiShellTimeOut <= ${maxShellTimeoutSeconds}s, UserVars.ESXiShellInteractiveTimeOut <= ${maxShellTimeoutSeconds}s, UserVars.DcuiTimeOut <= ${maxDcuiTimeoutSeconds}s, remove 'root' from Exception Users, and limit Exception Users to strictly justified service accounts (<= ${maxExceptionUsers}).`,
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 2.3 / 2.4 / 2.5 / 3.2'],
    });
  } else if (missingTimeoutOrEx.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-004-MISSING',
      controlId: 'VMW-ESXI-004',
      title: 'Insufficient Evidence: ESXi Timeout or Exception Users Metadata Incomplete',
      severity: 'Low',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Missing shell/DCUI timeout or Lockdown Exception Users evidence for: ${missingTimeoutOrEx.join(', ')}.`,
      riskAndImpact: 'Idle session timeout enforcement and Lockdown bypass exceptions could not be verified.',
      remediationGuidance: 'Collect UserVars.ESXiShellTimeOut, UserVars.ESXiShellInteractiveTimeOut, UserVars.DcuiTimeOut, and HostAccessManager Exception Users.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-004-PASS',
      controlId: 'VMW-ESXI-004',
      title: 'ESXi Shell/DCUI Timeouts and Lockdown Exception Users Within Hardened Bounds',
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `All ${data.hosts.length} ESXi host(s) enforce bounded ESXi Shell/Interactive/DCUI timeouts and minimal Exception Users lists.`,
      riskAndImpact: 'Temporary maintenance shells auto-expire and Lockdown Mode exception bypasses remain tightly controlled.',
      remediationGuidance: 'Maintain standardized timeout and Exception User policies via Host Profiles or vSphere Configuration Profiles.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 2.3 / 2.4 / 2.5 / 3.2'],
    });
  }

  // VMW-ESXI-005: ESXi Firewall Rules & Enabled Services Exposure
  const unrestrictedFwRules: string[] = [];
  const legacyRunningServices: string[] = [];
  const missingFwHosts: string[] = [];

  for (const h of data.hosts) {
    if (h.firewallRules === null) {
      missingFwHosts.push(h.hostname);
    } else {
      for (const rule of h.firewallRules) {
        if (
          rule.enabled === true &&
          rule.allowedAllIps === true &&
          RISKY_MANAGEMENT_FW_IDS.has(rule.id.toLowerCase())
        ) {
          unrestrictedFwRules.push(`${h.hostname}:${rule.id}`);
        }
      }
    }
    for (const svc of h.services) {
      if (svc.running === true && LEGACY_OR_UNNECESSARY_SERVICES.has(svc.key.toLowerCase())) {
        legacyRunningServices.push(`${h.hostname}:${svc.key}`);
      }
    }
  }

  if (unrestrictedFwRules.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-005-FAIL',
      controlId: 'VMW-ESXI-005',
      title: `Unrestricted ESXi Management Firewall Rules (AllowedAll) on ${unrestrictedFwRules.length} Rule(s)`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Enabled ESXi host firewall rule(s) allow connections from ALL IP addresses (allowedAllIps=true): ${unrestrictedFwRules.slice(0, 12).join(', ')}${unrestrictedFwRules.length > 12 ? ` (+${unrestrictedFwRules.length - 12} more)` : ''}.${legacyRunningServices.length > 0 ? ` Additionally, unnecessary/legacy services are running: ${legacyRunningServices.join(', ')}.` : ''}`,
      riskAndImpact:
        'Unrestricted ESXi management firewall rules permit any host with Layer-3 routing to the management network to reach SSH, vSphere Client, CIM, or SNMP ports.',
      remediationGuidance:
        'Restrict ESXi firewall rules for management services (sshServer, vSphereClient, CIMHttpsServer, snmp) to explicit jump-host, vCenter, and management subnet CIDR allowlists, and disable unnecessary legacy services.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 5.1', 'VMware SCG ESXi.config-firewall-restrict-access'],
    });
  } else if (legacyRunningServices.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-005-WARN',
      controlId: 'VMW-ESXI-005',
      title: `Legacy or Unnecessary ESXi Services Running (${legacyRunningServices.length})`,
      severity: 'Medium',
      resultStatus: 'warning',
      technicalExplanation: `Management firewall rules are restricted, but potentially unnecessary or legacy services are running: ${legacyRunningServices.join(', ')}.`,
      riskAndImpact:
        'Services such as slpd, CIM HTTP, or SNMP increase the hypervisor network attack surface (e.g., historic OpenSLP vulnerabilities).',
      remediationGuidance:
        'Disable and stop slpd, CIMHttpServer, and SNMP unless strictly required and isolated to dedicated monitoring networks.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['VMware SCG ESXi.Disable-SLP'],
    });
  } else if (missingFwHosts.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-005-MISSING',
      controlId: 'VMW-ESXI-005',
      title: `Insufficient Evidence: ESXi Firewall Rules Missing on ${missingFwHosts.length} Host(s)`,
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `ESXi host firewall rules were not collected for: ${missingFwHosts.join(', ')}. Missing firewall evidence is never evaluated as PASS.`,
      riskAndImpact: 'Host-level management network restrictions could not be verified.',
      remediationGuidance: 'Include Get-VMHostFirewallException output in the read-only offline bundle and re-run.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-005-PASS',
      controlId: 'VMW-ESXI-005',
      title: 'ESXi Management Firewall Rules Scoped and Legacy Services Stopped',
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified zero unrestricted (allowedAllIps=true) enabled management firewall rules and zero running legacy services (slpd/CIMHttp/SNMP) across ${data.hosts.length} ESXi host(s).`,
      riskAndImpact: 'Host-level network access to ESXi management endpoints is constrained to explicit subnets.',
      remediationGuidance: 'Audit ESXi firewall allowlists after network changes or host profile updates.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 5.1'],
    });
  }

  // VMW-ESXI-006: Multi-host Configuration Consistency & Optional Hardware/Telemetry Context
  const postureFailures: string[] = [];
  const hardwareUnavailable: string[] = [];
  const lockdownModesObserved = new Set<string>();
  const sshStatesObserved = new Set<boolean>();

  for (const h of data.hosts) {
    if (h.lockdownMode) lockdownModesObserved.add(h.lockdownMode);
    if (h.sshRunning !== null) sshStatesObserved.add(h.sshRunning);
    if (h.hostPostureContext) {
      const ctx = h.hostPostureContext;
      if (ctx.secureBootEnabled === false) {
        postureFailures.push(`${h.hostname}: UEFI Secure Boot disabled`);
      } else if (ctx.secureBootEnabled === null) {
        hardwareUnavailable.push(`${h.hostname}: Secure Boot status unavailable`);
      }
      if (ctx.tpmPresent === null) {
        hardwareUnavailable.push(`${h.hostname}: TPM 2.0 presence/attestation unavailable`);
      } else if (
        ctx.tpmPresent === true &&
        ctx.tpmAttestationStatus &&
        ctx.tpmAttestationStatus.toLowerCase() === 'failed'
      ) {
        postureFailures.push(`${h.hostname}: TPM attestation failed`);
      }
      if (
        ctx.vibAcceptanceLevel &&
        ctx.vibAcceptanceLevel.toLowerCase() === 'communitysupported'
      ) {
        postureFailures.push(`${h.hostname}: VIB acceptance level is CommunitySupported`);
      }
      if (ctx.ntpRunning === false) {
        postureFailures.push(`${h.hostname}: NTP daemon not running`);
      }
      if (ctx.syslogConfigured === false) {
        postureFailures.push(`${h.hostname}: remote Syslog not configured`);
      }
    } else {
      hardwareUnavailable.push(`${h.hostname}: hardware/telemetry posture context not included`);
    }
  }

  const hostDriftNotes: string[] = [];
  if (data.hosts.length > 1) {
    if (lockdownModesObserved.size > 1) {
      hostDriftNotes.push(`Inconsistent Lockdown Modes across hosts (${Array.from(lockdownModesObserved).join(', ')})`);
    }
    if (sshStatesObserved.size > 1) {
      hostDriftNotes.push('Inconsistent SSH running states across hosts');
    }
  }

  if (postureFailures.length > 0 || hostDriftNotes.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-006-POSTURE',
      controlId: 'VMW-ESXI-006',
      title: 'ESXi Host Configuration Drift or Supporting Security Context Issues',
      severity: postureFailures.some((p) => p.includes('Secure Boot') || p.includes('CommunitySupported') || p.includes('TPM'))
        ? 'High'
        : 'Medium',
      resultStatus: postureFailures.length > 0 ? 'fail' : 'warning',
      technicalExplanation: `${[...postureFailures, ...hostDriftNotes].join('; ')}.${hardwareUnavailable.length > 0 ? ` Unavailable hardware/telemetry fields (not treated as PASS): ${hardwareUnavailable.slice(0, 4).join('; ')}.` : ''} Note: For deep-dive VIB/TPM/Secure Boot or Syslog/NTP/Patch evaluation, run vmware_esxi_vib_secure_boot and vmware_syslog_ntp_patch_baseline.`,
      riskAndImpact:
        'Host configuration drift across clusters creates inconsistent attack surfaces; disabled Secure Boot, CommunitySupported VIBs, or missing NTP/Syslog weaken hypervisor integrity and forensic visibility.',
      remediationGuidance:
        'Standardize ESXi host configurations via vSphere Configuration Profiles / Host Profiles, enforce UEFI Secure Boot and PartnerSupported/VMwareCertified VIBs, and verify NTP and remote TLS Syslog across every host.',
      confidence: 'High',
      evidenceQuality: hardwareUnavailable.length > 0 ? 'partial' : 'verified',
    });
  } else if (hardwareUnavailable.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-006-HW-MISSING',
      controlId: 'VMW-ESXI-006',
      title: 'Insufficient Evidence: ESXi Hardware Security Context (Secure Boot / TPM) Unavailable',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Hardware/telemetry context was not available for all host(s): ${hardwareUnavailable.slice(0, 6).join('; ')}. Unavailable hardware security evidence (Secure Boot, TPM 2.0) is explicitly recorded as insufficient_evidence and never evaluated as PASS.`,
      riskAndImpact:
        'Without hardware attestation and Secure Boot evidence, boot-chain integrity cannot be verified from this bundle.',
      remediationGuidance:
        'Collect host Secure Boot, TPM 2.0 attestation, VIB acceptance level, NTP, and Syslog metadata using a read-only collector with hardware attestation visibility.',
      confidence: 'Low',
      evidenceQuality: 'partial',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-ESXI-006-PASS',
      controlId: 'VMW-ESXI-006',
      title: 'ESXi Host Configuration Consistent with Verified Hardware & Telemetry Context',
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `All ${data.hosts.length} ESXi host(s) show consistent access posture and verified Secure Boot, TPM, VIB acceptance level, NTP, and Syslog context indicators.`,
      riskAndImpact: 'Consistent hypervisor hardening reduces drift-induced exposure across clusters.',
      remediationGuidance: 'Continue enforcing baseline parity via vSphere Configuration Profiles.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  }

  return findings;
}

export const vmwareEsxiLockdownShellModule: ExecutableAssessmentModule = {
  id: VMWARE_ESXI_LOCKDOWN_MODULE_ID,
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
            evidenceId: VMWARE_ESXI_LOCKDOWN_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedVmwareBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.esxiHostAccess;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_VMWARE_SECTION',
            stage: 'evidence_collection',
            message:
              'VMware offline bundle does not contain the required modules.esxiHostAccess section.',
            evidenceId: VMWARE_ESXI_LOCKDOWN_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildVmwareSectionEvidence({
      context,
      bundle,
      evidenceType: VMWARE_ESXI_LOCKDOWN_EVIDENCE_ID,
      sectionName: 'esxiHostAccess',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [VMWARE_ESXI_LOCKDOWN_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch,
    _context: AssessmentModuleExecutionContext
  ): Promise<ValidatedEvidenceBatch> {
    const ev = batch.evidence.find((e) => e.evidenceType === VMWARE_ESXI_LOCKDOWN_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [VMWARE_ESXI_LOCKDOWN_EVIDENCE_ID],
        errors: [],
      };
    }
    const content = asRecord(ev.content);
    const rawSection = asRecord(content.section);
    const normalized = normalizeEsxiHostAccessEvidence(rawSection);

    const normalizedEvidence = {
      ...ev,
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
    const ev = validated.normalizedEvidence.find(
      (e) => e.evidenceType === VMWARE_ESXI_LOCKDOWN_EVIDENCE_ID
    );
    if (!ev) return [];
    const content = asRecord(ev.content);
    const data = content.normalized as NormalizedEsxiHostAccessEvidence;
    const scope = content.scope as VmwareBundleScopeMetadata;
    const vcenter = content.vcenter as VmwareVcenterMetadata;
    const esxiHosts = (content.esxiHosts as readonly VmwareEsxiHostMetadata[]) ?? [];
    const environmentSupport = content.environmentSupport as VmwareEnvironmentSupportResult;
    const crossLayerConflicts = (content.crossLayerConflicts as readonly VmwareEvidenceConflict[]) ?? [];

    const maxExceptionUsers =
      typeof context.moduleSettings.maxExceptionUsers === 'number' &&
      Number.isFinite(context.moduleSettings.maxExceptionUsers)
        ? Math.max(0, Math.min(20, Math.trunc(context.moduleSettings.maxExceptionUsers)))
        : 2;
    const maxShellTimeoutSeconds =
      typeof context.moduleSettings.maxShellTimeoutSeconds === 'number' &&
      Number.isFinite(context.moduleSettings.maxShellTimeoutSeconds)
        ? Math.max(60, Math.min(3600, Math.trunc(context.moduleSettings.maxShellTimeoutSeconds)))
        : 900;
    const maxDcuiTimeoutSeconds =
      typeof context.moduleSettings.maxDcuiTimeoutSeconds === 'number' &&
      Number.isFinite(context.moduleSettings.maxDcuiTimeoutSeconds)
        ? Math.max(60, Math.min(3600, Math.trunc(context.moduleSettings.maxDcuiTimeoutSeconds)))
        : 600;

    return evaluateEsxiLockdownShellChecks({
      evidenceId: ev.evidenceId,
      evidenceTimestamp: ev.collectedAt,
      evidenceSource: `offline_bundle:${String(content.schemaId ?? '')}@${String(content.schemaVersion ?? '')}`,
      data,
      scope,
      vcenter,
      esxiHosts,
      environmentSupport,
      crossLayerConflicts,
      stale: Boolean(content.stale),
      ageHours: typeof content.ageHours === 'number' ? content.ageHours : 0,
      maxExceptionUsers,
      maxShellTimeoutSeconds,
      maxDcuiTimeoutSeconds,
    });
  },
};
