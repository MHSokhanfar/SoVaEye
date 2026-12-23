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

export const VMWARE_SYSLOG_NTP_PATCH_MODULE_ID = 'vmware_syslog_ntp_patch_baseline';
export const VMWARE_LOGGING_NTP_BUILD_EVIDENCE_ID = 'vmware_logging_ntp_build';

export type NormalizedSyslogProtocol = 'tls' | 'tcp' | 'udp' | 'unknown';
export type NormalizedDeliveryStatus = 'verified' | 'unverified' | 'failing' | 'unknown';
export type NormalizedServicePolicy = 'on' | 'off' | 'automatic' | 'unknown';
export type NormalizedTimeSyncProtocol = 'ntp' | 'ptp' | 'none' | 'unknown';
export type NormalizedVlcmCompliance = 'compliant' | 'non_compliant' | 'incompatible' | 'unknown';

export interface NormalizedSyslogTarget {
  readonly destination: string;
  readonly protocol: NormalizedSyslogProtocol;
  readonly port: number | null;
  readonly deliveryVerified: boolean | null;
  readonly deliveryStatus: NormalizedDeliveryStatus | null;
}

export interface NormalizedVcenterOpsBaseline {
  readonly hostname: string | null;
  readonly version: string | null;
  readonly build: string | null;
  readonly syslogTargets: readonly NormalizedSyslogTarget[] | null;
  readonly syslogServiceRunning: boolean | null;
  readonly ntpServers: readonly string[] | null;
  readonly ntpServiceRunning: boolean | null;
  readonly timeSynchronized: boolean | null;
  readonly clockOffsetMs: number | null;
  readonly lastPatchedAt: string | null;
  readonly pendingUpdatesCount: number | null;
  readonly patchHistoryCollected: boolean | null;
}

export interface NormalizedEsxiOpsBaselineHost {
  readonly hostId: string;
  readonly hostname: string;
  readonly version: string | null;
  readonly build: string | null;
  readonly imageProfileName: string | null;
  readonly syslogGlobalLogHost: string | null;
  readonly syslogTargets: readonly NormalizedSyslogTarget[] | null;
  readonly syslogLocalPersistentLogDir: string | null;
  readonly syslogLocalPersistent: boolean | null;
  readonly syslogServiceRunning: boolean | null;
  readonly syslogServicePolicy: NormalizedServicePolicy | null;
  readonly timeSyncProtocol: NormalizedTimeSyncProtocol | null;
  readonly ntpServers: readonly string[] | null;
  readonly ntpServiceRunning: boolean | null;
  readonly ntpServicePolicy: NormalizedServicePolicy | null;
  readonly timeSynchronized: boolean | null;
  readonly clockOffsetMs: number | null;
  readonly hostTimestampUtc: string | null;
  readonly patchHistoryCollected: boolean | null;
  readonly lastPatchedAt: string | null;
  readonly installedPatchCount: number | null;
  readonly vlcmManaged: boolean | null;
  readonly vlcmComplianceStatus: NormalizedVlcmCompliance | null;
  readonly baselineName: string | null;
  readonly pendingSecurityUpdatesCount: number | null;
}

export interface NormalizedSyslogNtpPatchEvidence {
  readonly status: string;
  readonly vcenter: NormalizedVcenterOpsBaseline | null;
  readonly hosts: readonly NormalizedEsxiOpsBaselineHost[];
  readonly hostsTruncated: boolean;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableNum(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asNullableStr(v: unknown, maxLen = 160): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asStr(v: unknown, fallback = 'unknown', maxLen = 128): string {
  return asNullableStr(v, maxLen) ?? fallback;
}

function normalizeSyslogProtocol(v: unknown, dest = ''): NormalizedSyslogProtocol {
  if (typeof v === 'string') {
    const n = v.trim().toLowerCase();
    if (n === 'tls' || n === 'ssl' || n === 'tls_tcp') return 'tls';
    if (n === 'tcp') return 'tcp';
    if (n === 'udp') return 'udp';
  }
  const d = dest.trim().toLowerCase();
  if (d.startsWith('ssl://') || d.startsWith('tls://')) return 'tls';
  if (d.startsWith('tcp://')) return 'tcp';
  if (d.startsWith('udp://')) return 'udp';
  return 'unknown';
}

function normalizeDeliveryStatus(v: unknown): NormalizedDeliveryStatus | null {
  if (typeof v !== 'string') return null;
  const n = v.trim().toLowerCase();
  if (n === 'verified' || n === 'healthy' || n === 'delivered' || n === 'ok') return 'verified';
  if (n === 'unverified' || n === 'not_checked') return 'unverified';
  if (n === 'failing' || n === 'failed' || n === 'error' || n === 'unreachable') return 'failing';
  if (n === 'unknown') return 'unknown';
  return null;
}

function normalizeServicePolicy(v: unknown): NormalizedServicePolicy | null {
  if (typeof v !== 'string') return null;
  const n = v.trim().toLowerCase();
  if (n === 'on') return 'on';
  if (n === 'off') return 'off';
  if (n === 'automatic' || n === 'auto') return 'automatic';
  if (n === 'unknown') return 'unknown';
  return null;
}

function normalizeTimeSyncProtocol(v: unknown): NormalizedTimeSyncProtocol | null {
  if (typeof v !== 'string') return null;
  const n = v.trim().toLowerCase();
  if (n === 'ntp') return 'ntp';
  if (n === 'ptp') return 'ptp';
  if (n === 'none' || n === 'disabled') return 'none';
  if (n === 'unknown') return 'unknown';
  return null;
}

function normalizeVlcmCompliance(v: unknown): NormalizedVlcmCompliance | null {
  if (typeof v !== 'string') return null;
  const n = v.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (n === 'compliant') return 'compliant';
  if (n === 'non_compliant' || n === 'noncompliant' || n === 'out_of_compliance')
    return 'non_compliant';
  if (n === 'incompatible') return 'incompatible';
  if (n === 'unknown') return 'unknown';
  return null;
}

function parseSyslogTargetsFromString(logHost: string): NormalizedSyslogTarget[] {
  return logHost
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part.length > 0)
    .slice(0, 16)
    .map((dest) => {
      const portMatch = /:(\d{1,5})$/.exec(dest);
      const port = portMatch ? Number(portMatch[1]) : null;
      return {
        destination: dest.slice(0, 160),
        protocol: normalizeSyslogProtocol(null, dest),
        port: port && Number.isFinite(port) ? port : null,
        deliveryVerified: null,
        deliveryStatus: null,
      };
    });
}

function normalizeSyslogTargets(raw: unknown): NormalizedSyslogTarget[] | null {
  if (!Array.isArray(raw)) return null;
  return raw
    .filter(
      (t): t is Record<string, unknown> =>
        Boolean(t && typeof t === 'object' && !Array.isArray(t))
    )
    .slice(0, 20)
    .map((tr, idx) => {
      const destination = asStr(tr.destination, `syslog-target-${idx + 1}`, 160);
      return {
        destination,
        protocol: normalizeSyslogProtocol(tr.protocol, destination),
        port: asNullableInt(tr.port),
        deliveryVerified: asNullableBool(tr.deliveryVerified),
        deliveryStatus: normalizeDeliveryStatus(tr.deliveryStatus),
      };
    });
}

function normalizeStringList(raw: unknown, maxItems = 16, maxLen = 128): string[] | null {
  if (!Array.isArray(raw)) return null;
  return raw
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .slice(0, maxItems)
    .map((item) => item.trim().slice(0, maxLen));
}

export function normalizeSyslogNtpPatchEvidence(
  rawSection: Record<string, unknown>
): NormalizedSyslogNtpPatchEvidence {
  const rawVc =
    rawSection.vcenter &&
    typeof rawSection.vcenter === 'object' &&
    !Array.isArray(rawSection.vcenter)
      ? (rawSection.vcenter as Record<string, unknown>)
      : null;

  const vcenter: NormalizedVcenterOpsBaseline | null = rawVc
    ? {
        hostname: asNullableStr(rawVc.hostname, 128),
        version: asNullableStr(rawVc.version, 64),
        build: asNullableStr(rawVc.build, 64),
        syslogTargets: normalizeSyslogTargets(rawVc.syslogTargets),
        syslogServiceRunning: asNullableBool(rawVc.syslogServiceRunning),
        ntpServers: normalizeStringList(rawVc.ntpServers, 16, 128),
        ntpServiceRunning: asNullableBool(rawVc.ntpServiceRunning),
        timeSynchronized: asNullableBool(rawVc.timeSynchronized),
        clockOffsetMs: asNullableNum(rawVc.clockOffsetMs),
        lastPatchedAt: asNullableStr(rawVc.lastPatchedAt, 64),
        pendingUpdatesCount: asNullableInt(rawVc.pendingUpdatesCount),
        patchHistoryCollected: asNullableBool(rawVc.patchHistoryCollected),
      }
    : null;

  const rawHosts = Array.isArray(rawSection.hosts) ? rawSection.hosts : [];
  const hosts: NormalizedEsxiOpsBaselineHost[] = rawHosts
    .filter(
      (h): h is Record<string, unknown> =>
        Boolean(h && typeof h === 'object' && !Array.isArray(h))
    )
    .slice(0, 100)
    .map((hr, idx) => {
      const hostname = asStr(hr.hostname, `esxi-host-${idx + 1}`, 128);
      const rawLogHost =
        typeof hr.syslogGlobalLogHost === 'string' ? hr.syslogGlobalLogHost.trim().slice(0, 300) : null;
      const explicitTargets = normalizeSyslogTargets(hr.syslogTargets);
      const derivedTargets =
        explicitTargets !== null
          ? explicitTargets
          : rawLogHost !== null
            ? parseSyslogTargetsFromString(rawLogHost)
            : null;

      return {
        hostId: asStr(hr.hostId, `esxi-ops-${idx + 1}-${hostname}`, 96),
        hostname,
        version: asNullableStr(hr.version, 64),
        build: asNullableStr(hr.build, 64),
        imageProfileName: asNullableStr(hr.imageProfileName, 160),
        syslogGlobalLogHost: rawLogHost,
        syslogTargets: derivedTargets,
        syslogLocalPersistentLogDir: asNullableStr(hr.syslogLocalPersistentLogDir, 160),
        syslogLocalPersistent: asNullableBool(hr.syslogLocalPersistent),
        syslogServiceRunning: asNullableBool(hr.syslogServiceRunning),
        syslogServicePolicy: normalizeServicePolicy(hr.syslogServicePolicy),
        timeSyncProtocol: normalizeTimeSyncProtocol(hr.timeSyncProtocol),
        ntpServers: normalizeStringList(hr.ntpServers, 16, 128),
        ntpServiceRunning: asNullableBool(hr.ntpServiceRunning),
        ntpServicePolicy: normalizeServicePolicy(hr.ntpServicePolicy),
        timeSynchronized: asNullableBool(hr.timeSynchronized),
        clockOffsetMs: asNullableNum(hr.clockOffsetMs),
        hostTimestampUtc: asNullableStr(hr.hostTimestampUtc, 64),
        patchHistoryCollected: asNullableBool(hr.patchHistoryCollected),
        lastPatchedAt: asNullableStr(hr.lastPatchedAt, 64),
        installedPatchCount: asNullableInt(hr.installedPatchCount),
        vlcmManaged: asNullableBool(hr.vlcmManaged),
        vlcmComplianceStatus: normalizeVlcmCompliance(hr.vlcmComplianceStatus),
        baselineName: asNullableStr(hr.baselineName, 160),
        pendingSecurityUpdatesCount: asNullableInt(hr.pendingSecurityUpdatesCount),
      };
    });

  return {
    status: asStr(rawSection.status, 'ok', 32).toLowerCase(),
    vcenter,
    hosts,
    hostsTruncated: Boolean(rawSection.hostsTruncated),
  };
}

export function evaluateSyslogNtpPatchChecks(params: {
  readonly evidenceId: string;
  readonly evidenceTimestamp: string;
  readonly evidenceSource: string;
  readonly data: NormalizedSyslogNtpPatchEvidence;
  readonly scope: VmwareBundleScopeMetadata;
  readonly vcenterEnvelope: VmwareVcenterMetadata;
  readonly esxiHostsEnvelope: readonly VmwareEsxiHostMetadata[];
  readonly environmentSupport: VmwareEnvironmentSupportResult;
  readonly crossLayerConflicts: readonly VmwareEvidenceConflict[];
  readonly stale: boolean;
  readonly ageHours: number;
  readonly maxClockOffsetMs: number;
  readonly maxPatchAgeDays: number;
}): AssessmentControlFindingDraft[] {
  const findings: AssessmentControlFindingDraft[] = [];
  const {
    evidenceId,
    evidenceTimestamp,
    evidenceSource,
    data,
    scope,
    vcenterEnvelope,
    esxiHostsEnvelope,
    environmentSupport,
    crossLayerConflicts,
    stale,
    ageHours,
    maxClockOffsetMs,
    maxPatchAgeDays,
  } = params;

  const baseRef = {
    moduleId: VMWARE_SYSLOG_NTP_PATCH_MODULE_ID,
    evidenceReferences: [evidenceId],
    evidenceSource,
    evidenceTimestamp,
  };

  // Detect version/build conflicts between envelope inventory and syslogNtpPatch section
  const opsConflicts: string[] = [];
  const hostEnvByName = new Map(esxiHostsEnvelope.map((h) => [h.hostname.toLowerCase(), h]));

  if (data.vcenter && vcenterEnvelope.present) {
    if (
      data.vcenter.version &&
      vcenterEnvelope.version &&
      data.vcenter.version !== vcenterEnvelope.version
    ) {
      opsConflicts.push(
        `vCenter version '${data.vcenter.version}' in modules.syslogNtpPatch contradicts envelope vcenter.version '${vcenterEnvelope.version}'`
      );
    }
    if (
      data.vcenter.build &&
      vcenterEnvelope.build &&
      data.vcenter.build !== vcenterEnvelope.build
    ) {
      opsConflicts.push(
        `vCenter build '${data.vcenter.build}' in modules.syslogNtpPatch contradicts envelope vcenter.build '${vcenterEnvelope.build}'`
      );
    }
  }

  for (const h of data.hosts) {
    const envHost = hostEnvByName.get(h.hostname.toLowerCase());
    if (envHost) {
      if (h.version && envHost.version && h.version !== envHost.version) {
        opsConflicts.push(
          `${h.hostname}: version '${h.version}' contradicts esxiHosts[] version '${envHost.version}'`
        );
      }
      if (h.build && envHost.build && h.build !== envHost.build) {
        opsConflicts.push(
          `${h.hostname}: build '${h.build}' contradicts esxiHosts[] build '${envHost.build}'`
        );
      }
    }
  }

  // VMW-OPS-000: Scope, freshness, truncation & conflicts
  const scopeNotes: string[] = [];
  if (scope.singleHostSnapshot || scope.coverageLevel === 'single_esxi_host') {
    scopeNotes.push(
      'Single ESXi host snapshot: Syslog, NTP, and patch baseline findings apply strictly to the collected host and MUST NOT be extrapolated to vCenter or other cluster hosts.'
    );
  } else if (!scope.vcenterWideClaimSupported) {
    scopeNotes.push(
      `Partial inventory coverage (${scope.coverageLevel}; ${data.hosts.length} ESXi host(s) collected${scope.totalEsxiHostsInInventory !== null ? ` of ${scope.totalEsxiHostsInInventory} total` : ''}).`
    );
  }
  if (stale) {
    scopeNotes.push(
      `Offline bundle is stale (${ageHours} hours old); time synchronization and patch compliance metadata may no longer reflect live state.`
    );
  }
  if (data.hostsTruncated || scope.truncatedSections.includes('syslogNtpPatch')) {
    scopeNotes.push(
      'Host logging/NTP/patch records were truncated by collector bounds; additional hosts were not evaluated.'
    );
  }

  if (crossLayerConflicts.length > 0 || opsConflicts.length > 0) {
    const conflictSummaries = [
      ...crossLayerConflicts.map((c) => `[${c.code}] ${c.detail}`),
      ...opsConflicts.map((d) => `[OPS_BASELINE_CONFLICT] ${d}`),
    ];
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-000-CONFLICT',
      controlId: 'VMW-OPS-000',
      title: 'Conflicting Version, Build, or Inventory Metadata Detected',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Contradictory metadata was detected between inventory and operational baseline evidence: ${conflictSummaries.join(' ')}`,
      riskAndImpact:
        'Version or build contradictions undermine patch baseline integrity and may indicate stale cached data or altered exports.',
      remediationGuidance:
        'Re-collect a fresh read-only VMware offline bundle from the authoritative vCenter/ESXi source and verify host synchronization.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  } else if (scopeNotes.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-000-SCOPE',
      controlId: 'VMW-OPS-000',
      title: 'Syslog, NTP & Patch Assessment Scope, Freshness & Coverage Boundaries',
      severity: stale ? 'Medium' : 'Informational',
      resultStatus: stale || data.hostsTruncated ? 'warning' : 'not_assessed',
      technicalExplanation: scopeNotes.join(' '),
      riskAndImpact:
        'Stale or partial snapshots reduce confidence in current time synchronization, log forwarding, and patch currency across the environment.',
      remediationGuidance:
        'Collect a fresh read-only vCenter inventory export covering all hosts within the 7-day freshness window.',
      confidence: 'High',
      evidenceQuality: data.hostsTruncated ? 'partial' : 'verified',
    });
  }

  if (data.hosts.length === 0 && !data.vcenter) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-000-EMPTY',
      controlId: 'VMW-OPS-000-EMPTY',
      title: 'Insufficient Evidence: No ESXi or vCenter Operational Baseline Records Collected',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      technicalExplanation:
        'The modules.syslogNtpPatch section contained zero ESXi host records and no vCenter baseline object. Syslog, NTP, and patch posture could not be evaluated.',
      riskAndImpact: 'Unverified logging, time sync, and patching controls cannot be treated as compliant.',
      remediationGuidance:
        'Collect read-only ESXi/vCenter Syslog, NTP, and build/patch metadata and re-import the offline bundle.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
    return findings;
  }

  // VMW-OPS-001: Remote Syslog Configuration & Persistent Local Scratch Logging
  const noRemoteSyslog: string[] = [];
  const cleartextSyslog: string[] = [];
  const nonPersistentScratch: string[] = [];
  const missingSyslogConfig: string[] = [];
  const configuredTlsTargets: string[] = [];

  if (data.vcenter) {
    if (data.vcenter.syslogTargets === null) {
      missingSyslogConfig.push(`vCenter:${data.vcenter.hostname ?? 'vcenter'}`);
    } else if (data.vcenter.syslogTargets.length === 0) {
      noRemoteSyslog.push(`vCenter:${data.vcenter.hostname ?? 'vcenter'}`);
    } else {
      for (const t of data.vcenter.syslogTargets) {
        if (t.protocol !== 'tls') {
          cleartextSyslog.push(`vCenter -> ${t.destination} (protocol=${t.protocol})`);
        } else {
          configuredTlsTargets.push(`vCenter -> ${t.destination}`);
        }
      }
    }
  }

  for (const h of data.hosts) {
    if (h.syslogTargets === null) {
      missingSyslogConfig.push(h.hostname);
    } else if (h.syslogTargets.length === 0) {
      noRemoteSyslog.push(h.hostname);
    } else {
      for (const t of h.syslogTargets) {
        if (t.protocol !== 'tls') {
          cleartextSyslog.push(`${h.hostname} -> ${t.destination} (protocol=${t.protocol})`);
        } else {
          configuredTlsTargets.push(`${h.hostname} -> ${t.destination}`);
        }
      }
    }
    if (h.syslogLocalPersistent === false) {
      nonPersistentScratch.push(
        `${h.hostname} (logDir=${h.syslogLocalPersistentLogDir ?? 'non-persistent/ramdisk'})`
      );
    } else if (h.syslogLocalPersistent === null && h.syslogTargets !== null) {
      missingSyslogConfig.push(`${h.hostname} (local persistent logDir status)`);
    }
  }

  if (noRemoteSyslog.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-001-FAIL',
      controlId: 'VMW-OPS-001',
      title: `Remote Syslog Destination Not Configured on ${noRemoteSyslog.length} System(s)`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `No remote Syslog destination (Syslog.global.logHost / vCenter remote syslog) is configured on: ${noRemoteSyslog.join(', ')}.${nonPersistentScratch.length > 0 ? ` Additionally, non-persistent local logging detected on: ${nonPersistentScratch.join(', ')}.` : ''}`,
      riskAndImpact:
        'Without centralized remote Syslog forwarding, hypervisor security events can be lost upon host reboot or tampered with during an intrusion.',
      remediationGuidance:
        'Configure encrypted TLS remote Syslog (ssl://<syslog-host>:6514) via Syslog.global.logHost on all ESXi hosts and VAMI remote logging on vCenter Server, plus persistent local scratch storage.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 4.1 / 4.2', 'VMware SCG ESXi.config-syslog'],
    });
  } else if (cleartextSyslog.length > 0 || nonPersistentScratch.length > 0) {
    const details: string[] = [];
    if (cleartextSyslog.length > 0) {
      details.push(`Unencrypted/non-TLS Syslog transport configured: ${cleartextSyslog.slice(0, 10).join('; ')}`);
    }
    if (nonPersistentScratch.length > 0) {
      details.push(`Local scratch log storage is non-persistent: ${nonPersistentScratch.slice(0, 8).join('; ')}`);
    }
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-001-WARN',
      controlId: 'VMW-OPS-001',
      title: 'Remote Syslog Uses Non-TLS Transport or Local Scratch Logging Is Non-Persistent',
      severity: 'Medium',
      resultStatus: 'warning',
      technicalExplanation: `${details.join('. ')}. Note: Configuring a remote Syslog target does not prove SIEM ingestion; delivery verification is evaluated separately in VMW-OPS-002.`,
      riskAndImpact:
        'Cleartext UDP/TCP Syslog exposes audit telemetry to interception or loss, and non-persistent scratch logs are erased on host reboot.',
      remediationGuidance:
        'Migrate remote Syslog destinations to mutually authenticated TLS (ssl://...:6514) and configure persistent datastore-backed Syslog.global.logDir on every ESXi host.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 4.1 / 4.2'],
    });
  } else if (missingSyslogConfig.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-001-MISSING',
      controlId: 'VMW-OPS-001',
      title: 'Insufficient Evidence: Remote Syslog or Local Scratch Configuration Missing',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Syslog configuration metadata was incomplete for: ${missingSyslogConfig.slice(0, 10).join(', ')}. Missing logging configuration is never evaluated as PASS.`,
      riskAndImpact: 'Cannot confirm centralized hypervisor audit log forwarding or local log persistence.',
      remediationGuidance: 'Collect Syslog.global.logHost, Syslog.global.logDir, and vCenter remote syslog settings.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-001-PASS',
      controlId: 'VMW-OPS-001',
      title: `TLS Remote Syslog & Persistent Local Logging Configured (${configuredTlsTargets.length} Target(s))`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified encrypted TLS remote Syslog configuration (${configuredTlsTargets.slice(0, 8).join('; ')}) and persistent local scratch logging. Important boundary: This control verifies Syslog configuration only — actual remote delivery and SIEM ingestion are evaluated separately in VMW-OPS-002.`,
      riskAndImpact: 'Encrypted remote Syslog configuration and persistent scratch storage strengthen forensic auditability.',
      remediationGuidance: 'Independently verify log receipt and parsing inside your SIEM platform.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 4.1 / 4.2'],
    });
  }

  // VMW-OPS-002: Syslog Service State & Remote Log Delivery Verification Boundary
  // CRITICAL: NEVER infer verified log delivery or SIEM ingestion from configured destinations alone!
  const syslogServiceStopped: string[] = [];
  const deliveryFailing: string[] = [];
  const deliveryUnverified: string[] = [];
  const syslogPolicyOff: string[] = [];
  const verifiedDeliveries: string[] = [];

  if (data.vcenter) {
    if (data.vcenter.syslogServiceRunning === false) {
      syslogServiceStopped.push(`vCenter:${data.vcenter.hostname ?? 'vcenter'}`);
    } else if (data.vcenter.syslogServiceRunning === null) {
      deliveryUnverified.push(`vCenter:${data.vcenter.hostname ?? 'vcenter'} (syslogServiceRunning missing)`);
    }
    if (data.vcenter.syslogTargets && data.vcenter.syslogTargets.length > 0) {
      for (const t of data.vcenter.syslogTargets) {
        if (t.deliveryVerified === false || t.deliveryStatus === 'failing') {
          deliveryFailing.push(`vCenter -> ${t.destination}`);
        } else if (t.deliveryVerified === true && t.deliveryStatus !== 'unverified') {
          verifiedDeliveries.push(`vCenter -> ${t.destination}`);
        } else {
          deliveryUnverified.push(`vCenter -> ${t.destination} (delivery not independently verified)`);
        }
      }
    }
  }

  for (const h of data.hosts) {
    if (h.syslogServiceRunning === false) {
      syslogServiceStopped.push(`${h.hostname} (vmsyslogd stopped)`);
    } else if (h.syslogServiceRunning === null) {
      deliveryUnverified.push(`${h.hostname} (vmsyslogd service state missing)`);
    } else if (h.syslogServicePolicy === 'off') {
      syslogPolicyOff.push(`${h.hostname} (vmsyslogd policy=off)`);
    }

    if (h.syslogTargets && h.syslogTargets.length > 0) {
      for (const t of h.syslogTargets) {
        if (t.deliveryVerified === false || t.deliveryStatus === 'failing') {
          deliveryFailing.push(`${h.hostname} -> ${t.destination}`);
        } else if (t.deliveryVerified === true && t.deliveryStatus !== 'unverified') {
          verifiedDeliveries.push(`${h.hostname} -> ${t.destination}`);
        } else {
          deliveryUnverified.push(`${h.hostname} -> ${t.destination} (configured only; delivery unverified)`);
        }
      }
    } else {
      deliveryUnverified.push(`${h.hostname} (no verified remote syslog destination)`);
    }
  }

  if (syslogServiceStopped.length > 0 || deliveryFailing.length > 0) {
    const details: string[] = [];
    if (syslogServiceStopped.length > 0) {
      details.push(`Logging service stopped on: ${syslogServiceStopped.join('; ')}`);
    }
    if (deliveryFailing.length > 0) {
      details.push(`Remote Syslog delivery reported failing for: ${deliveryFailing.join('; ')}`);
    }
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-002-FAIL',
      controlId: 'VMW-OPS-002',
      title: 'Syslog Service Stopped or Remote Log Delivery Failing',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `${details.join('. ')}.`,
      riskAndImpact:
        'Stopped logging services or failing remote Syslog delivery prevent security events from reaching centralized monitoring and incident response systems.',
      remediationGuidance:
        'Start and enable vmsyslogd/vCenter syslog forwarding, verify TLS trust certificates and firewall rules to the Syslog collector, and confirm receipt in the SIEM.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 4.1'],
    });
  } else if (deliveryUnverified.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-002-UNVERIFIED',
      controlId: 'VMW-OPS-002',
      title: 'Insufficient Evidence: Remote Syslog Delivery / SIEM Ingestion Not Independently Verified',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Configured Syslog targets do NOT prove successful network delivery or SIEM ingestion. Delivery verification telemetry was absent or unverified for: ${deliveryUnverified.slice(0, 10).join('; ')}. SoVaEye never reports PASS for log delivery without explicit delivery verification evidence.`,
      riskAndImpact:
        'Firewall drops, expired collector TLS certificates, or SIEM parser failures can silently break log ingestion even when Syslog.global.logHost is configured.',
      remediationGuidance:
        'Perform independent SIEM receipt verification (e.g., verify recent ESXi/vCenter host events in the SIEM) and include explicit delivery verification telemetry in future exports.',
      confidence: 'Medium',
      evidenceQuality: 'partial',
    });
  } else if (syslogPolicyOff.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-002-POLICY-WARN',
      controlId: 'VMW-OPS-002',
      title: `Syslog Service Not Configured to Auto-Start on ${syslogPolicyOff.length} Host(s)`,
      severity: 'Medium',
      resultStatus: 'warning',
      technicalExplanation: `Syslog delivery is verified currently, but service startup policy is set to 'off' on: ${syslogPolicyOff.join(', ')}.`,
      riskAndImpact: 'After a host reboot, logging may not resume automatically.',
      remediationGuidance: 'Set vmsyslogd startup policy to start and stop with host ("on").',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-002-PASS',
      controlId: 'VMW-OPS-002',
      title: `Syslog Service Running with Verified Delivery Telemetry (${verifiedDeliveries.length} Target(s))`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Syslog daemon is active with explicit delivery verification telemetry recorded at ${evidenceTimestamp} for: ${verifiedDeliveries.slice(0, 8).join('; ')}. Note: Offline delivery telemetry reflects point-in-time verification rather than continuous live SIEM monitoring.`,
      riskAndImpact: 'Verified log forwarding reduces forensic blind spots during security incidents.',
      remediationGuidance: 'Maintain continuous SIEM heartbeat alerting for silent ESXi/vCenter log sources.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  }

  // VMW-OPS-003: NTP / PTP Server Configuration & Daemon State
  const ntpDisabledOrStopped: string[] = [];
  const ntpPolicyOff: string[] = [];
  const singleNtpSource: string[] = [];
  const missingNtpConfig: string[] = [];
  let configuredSystemsCount = 0;

  if (data.vcenter) {
    if (data.vcenter.ntpServers === null || data.vcenter.ntpServiceRunning === null) {
      missingNtpConfig.push(`vCenter:${data.vcenter.hostname ?? 'vcenter'}`);
    } else {
      configuredSystemsCount += 1;
      if (data.vcenter.ntpServers.length === 0 || data.vcenter.ntpServiceRunning === false) {
        ntpDisabledOrStopped.push(
          `vCenter:${data.vcenter.hostname ?? 'vcenter'} (servers=${data.vcenter.ntpServers.length}, running=${String(data.vcenter.ntpServiceRunning)})`
        );
      } else if (data.vcenter.ntpServers.length < 2) {
        singleNtpSource.push(`vCenter:${data.vcenter.hostname ?? 'vcenter'} (1 NTP server)`);
      }
    }
  }

  for (const h of data.hosts) {
    const usesPtp = h.timeSyncProtocol === 'ptp';
    if (h.ntpServiceRunning === null || (!usesPtp && h.ntpServers === null)) {
      missingNtpConfig.push(h.hostname);
      continue;
    }
    configuredSystemsCount += 1;
    if (h.ntpServiceRunning === false || (!usesPtp && (h.ntpServers?.length ?? 0) === 0)) {
      ntpDisabledOrStopped.push(
        `${h.hostname} (protocol=${h.timeSyncProtocol ?? 'ntp'}, servers=${h.ntpServers?.length ?? 0}, running=${String(h.ntpServiceRunning)})`
      );
    } else if (h.ntpServicePolicy === 'off') {
      ntpPolicyOff.push(`${h.hostname} (ntpd policy=off)`);
    } else if (!usesPtp && (h.ntpServers?.length ?? 0) < 2) {
      singleNtpSource.push(`${h.hostname} (only 1 NTP server: ${h.ntpServers?.join(', ')})`);
    }
  }

  if (ntpDisabledOrStopped.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-003-FAIL',
      controlId: 'VMW-OPS-003',
      title: `NTP / Time Service Stopped or Unconfigured on ${ntpDisabledOrStopped.length} System(s)`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Time synchronization service is stopped or lacks configured servers on: ${ntpDisabledOrStopped.join('; ')}.`,
      riskAndImpact:
        'Without running NTP/PTP time synchronization, clock drift breaks Kerberos/SSO authentication, TLS certificate validity checks, and cross-host incident log correlation.',
      remediationGuidance:
        'Configure at least two authoritative internal NTP servers (or PTP where supported), start ntpd/ptpd, and set the service startup policy to "on" (Start and stop with host).',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 4.3', 'VMware SCG ESXi.config-ntp'],
    });
  } else if (ntpPolicyOff.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-003-POLICY-FAIL',
      controlId: 'VMW-OPS-003',
      title: `NTP Service Not Configured to Auto-Start on ${ntpPolicyOff.length} Host(s)`,
      severity: 'Medium',
      resultStatus: 'fail',
      technicalExplanation: `NTP service is currently running, but startup policy is set to 'off' on: ${ntpPolicyOff.join(', ')}.`,
      riskAndImpact: 'NTP will remain stopped after a host reboot, causing gradual clock skew.',
      remediationGuidance: 'Set ntpd startup policy to "on" (Start and stop with host) on all ESXi hosts.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 4.3'],
    });
  } else if (missingNtpConfig.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-003-MISSING',
      controlId: 'VMW-OPS-003',
      title: 'Insufficient Evidence: NTP Server List or Service State Missing',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `NTP server configuration and/or service running status was not collected for: ${missingNtpConfig.join(', ')}. Missing NTP metadata is never evaluated as PASS.`,
      riskAndImpact: 'Time service configuration cannot be verified across the environment.',
      remediationGuidance: 'Collect Get-VMHostNtpServer, ntpd service state/policy, and vCenter NTP configuration.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else if (singleNtpSource.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-003-SINGLE-WARN',
      controlId: 'VMW-OPS-003',
      title: `Non-Redundant Single NTP Server Configured on ${singleNtpSource.length} System(s)`,
      severity: 'Medium',
      resultStatus: 'warning',
      technicalExplanation: `Time service is running, but fewer than 2 NTP servers are configured on: ${singleNtpSource.join('; ')}. Note: Server configuration alone does not verify active clock synchronization (evaluated in VMW-OPS-004).`,
      riskAndImpact: 'A single NTP source creates a single point of failure for hypervisor time synchronization.',
      remediationGuidance: 'Configure at least two redundant authoritative NTP servers across all ESXi hosts and vCenter Server.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 4.3'],
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-003-PASS',
      controlId: 'VMW-OPS-003',
      title: `Redundant NTP/PTP Sources & Active Time Service Configured on ${configuredSystemsCount} System(s)`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified redundant NTP servers (or PTP) and active auto-start time service across ${configuredSystemsCount} system(s). Important boundary: NTP configuration alone does NOT prove verified active time synchronization — see VMW-OPS-004.`,
      riskAndImpact: 'Redundant running time services provide the prerequisite for accurate clock synchronization.',
      remediationGuidance: 'Monitor active NTP reachability and clock offset continuously.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 4.3'],
    });
  }

  // VMW-OPS-004: Verified Time Synchronization & Clock Offset / Drift
  // CRITICAL: NEVER infer active time sync from configured NTP servers alone!
  const unsynchronizedSystems: string[] = [];
  const excessiveDriftSystems: string[] = [];
  const missingSyncVerification: string[] = [];
  const verifiedSyncSystems: string[] = [];
  const bundleCollectedMs = Date.parse(evidenceTimestamp);

  if (data.vcenter) {
    const label = `vCenter:${data.vcenter.hostname ?? 'vcenter'}`;
    if (data.vcenter.timeSynchronized === false) {
      unsynchronizedSystems.push(`${label} (timeSynchronized=false)`);
    } else if (
      data.vcenter.clockOffsetMs !== null &&
      Math.abs(data.vcenter.clockOffsetMs) > maxClockOffsetMs
    ) {
      excessiveDriftSystems.push(
        `${label} (clockOffsetMs=${data.vcenter.clockOffsetMs}ms > +/-${maxClockOffsetMs}ms)`
      );
    } else if (data.vcenter.timeSynchronized === true) {
      verifiedSyncSystems.push(
        `${label}${data.vcenter.clockOffsetMs !== null ? ` (offset=${data.vcenter.clockOffsetMs}ms)` : ''}`
      );
    } else {
      missingSyncVerification.push(`${label} (timeSynchronized not collected)`);
    }
  }

  for (const h of data.hosts) {
    if (h.timeSynchronized === false) {
      unsynchronizedSystems.push(`${h.hostname} (timeSynchronized=false)`);
      continue;
    }
    let driftFlagged = false;
    if (h.clockOffsetMs !== null && Math.abs(h.clockOffsetMs) > maxClockOffsetMs) {
      excessiveDriftSystems.push(
        `${h.hostname} (clockOffsetMs=${h.clockOffsetMs}ms > +/-${maxClockOffsetMs}ms)`
      );
      driftFlagged = true;
    }
    if (h.hostTimestampUtc && Number.isFinite(bundleCollectedMs)) {
      const hostMs = Date.parse(h.hostTimestampUtc);
      if (Number.isFinite(hostMs)) {
        const diffMs = Math.abs(hostMs - bundleCollectedMs);
        // Allow up to max(maxClockOffsetMs, 60_000) for normal sequential collector execution across hosts
        if (diffMs > Math.max(maxClockOffsetMs, 60_000)) {
          excessiveDriftSystems.push(
            `${h.hostname} (hostTimestampUtc deviates ${Math.round(diffMs / 1000)}s from bundle collectedAt)`
          );
          driftFlagged = true;
        }
      }
    }
    if (driftFlagged) continue;

    if (h.timeSynchronized === true) {
      verifiedSyncSystems.push(
        `${h.hostname}${h.clockOffsetMs !== null ? ` (offset=${h.clockOffsetMs}ms)` : ''}`
      );
    } else {
      missingSyncVerification.push(
        `${h.hostname} (configured NTP does not prove sync; timeSynchronized missing)`
      );
    }
  }

  if (unsynchronizedSystems.length > 0 || excessiveDriftSystems.length > 0) {
    const details = [...unsynchronizedSystems, ...excessiveDriftSystems];
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-004-FAIL',
      controlId: 'VMW-OPS-004',
      title: 'Time Synchronization Failed or Excessive Clock Drift Detected',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Time synchronization failure or clock offset exceeding +/-${maxClockOffsetMs}ms detected on: ${details.join('; ')}.`,
      riskAndImpact:
        'Unsynchronized hypervisor clocks cause Kerberos/SSO ticket rejections, premature/invalid certificate checks, and inaccurate security log timelines across ESXi and vCenter.',
      remediationGuidance:
        'Verify UDP/123 reachability to internal NTP servers, resolve stratum/reachability errors (ntpq -p), and re-synchronize host clocks with authoritative time sources.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 4.3'],
    });
  } else if (missingSyncVerification.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-004-UNVERIFIED',
      controlId: 'VMW-OPS-004',
      title: 'Insufficient Evidence: Active Time Synchronization Not Verified',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Configured NTP servers alone NEVER prove active clock synchronization. Synchronization status (timeSynchronized / clock offset telemetry) was missing for: ${missingSyncVerification.slice(0, 10).join('; ')}. Never evaluated as PASS.`,
      riskAndImpact:
        'NTP servers may be unreachable due to firewall rules or authentication mismatches even when ntpd is running.',
      remediationGuidance:
        'Collect read-only NTP peer synchronization status and clock offset telemetry (e.g., esxcli system ntp get / ntpq -p) and re-import.',
      confidence: 'Medium',
      evidenceQuality: 'partial',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-004-PASS',
      controlId: 'VMW-OPS-004',
      title: `Active Time Synchronization Verified Across ${verifiedSyncSystems.length} System(s)`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified active time synchronization within +/-${maxClockOffsetMs}ms on: ${verifiedSyncSystems.slice(0, 10).join('; ')}.`,
      riskAndImpact: 'Synchronized clocks maintain reliable SSO/Kerberos authentication and forensic timeline integrity.',
      remediationGuidance: 'Continue alerting on NTP stratum loss or clock skew > 1 second.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 4.3'],
    });
  }

  // VMW-OPS-005: ESXi & vCenter Version, Build Lifecycle & Multi-Host Build Parity
  // CRITICAL: NEVER claim patch compliance solely from a version string and NEVER fabricate CVE mappings!
  const eolComponents: string[] = [];
  const unknownComponents: string[] = [];
  if (environmentSupport.vcenterSupport) {
    if (environmentSupport.vcenterSupport.lifecycle === 'eol') {
      eolComponents.push(
        `vCenter:${vcenterEnvelope.hostname ?? 'vcenter'} (${environmentSupport.vcenterSupport.displayName})`
      );
    } else if (environmentSupport.vcenterSupport.lifecycle === 'unknown') {
      unknownComponents.push(
        `vCenter:${vcenterEnvelope.hostname ?? 'vcenter'} (${environmentSupport.vcenterSupport.displayName})`
      );
    }
  }
  for (const hs of environmentSupport.hostSupports) {
    if (hs.evaluation.lifecycle === 'eol') {
      eolComponents.push(`${hs.hostname} (${hs.evaluation.displayName})`);
    } else if (hs.evaluation.lifecycle === 'unknown') {
      unknownComponents.push(`${hs.hostname} (${hs.evaluation.displayName})`);
    }
  }

  const distinctHostBuilds = new Set<string>();
  for (const h of data.hosts) {
    const buildVal = h.build ?? hostEnvByName.get(h.hostname.toLowerCase())?.build ?? null;
    if (buildVal) distinctHostBuilds.add(buildVal);
  }

  if (eolComponents.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-005-EOL-FAIL',
      controlId: 'VMW-OPS-005',
      title: `End-of-Support VMware vSphere Release Detected (${eolComponents.length})`,
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `End-of-General-Support vSphere component(s) detected: ${eolComponents.join(', ')}. Note: Lifecycle assessment reflects official Broadcom/VMware support dates only — SoVaEye does NOT fabricate CVE mappings or claim patch compliance from version strings alone.`,
      riskAndImpact:
        'End-of-support vCenter and ESXi releases no longer receive routine security patches from Broadcom/VMware.',
      remediationGuidance:
        'Plan an authorized upgrade to a supported vSphere release (such as vSphere 8.0) via vSphere Lifecycle Manager.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['VMware Product Lifecycle Matrix'],
    });
  } else if (
    unknownComponents.length > 0 ||
    (environmentSupport.vcenterSupport === null && environmentSupport.hostSupports.length === 0)
  ) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-005-UNKNOWN',
      controlId: 'VMW-OPS-005',
      title: 'Insufficient Evidence: ESXi / vCenter Version Lifecycle Metadata Missing or Unrecognized',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation:
        unknownComponents.length > 0
          ? `Lifecycle status could not be verified for: ${unknownComponents.join(', ')}. SoVaEye does not claim CVE status or patch compliance from unrecognized version strings.`
          : 'No vCenter or ESXi version/build metadata was present in the bundle.',
      riskAndImpact: 'Hypervisor support lifecycle compliance cannot be confirmed without verified version metadata.',
      remediationGuidance: 'Include complete vCenter and ESXi version/build numbers in the offline bundle.',
      confidence: 'Low',
      evidenceQuality: unknownComponents.length > 0 ? 'partial' : 'missing',
    });
  } else if (distinctHostBuilds.size > 1) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-005-BUILD-DRIFT',
      controlId: 'VMW-OPS-005',
      title: `Inconsistent ESXi Build Numbers Across Collected Hosts (${distinctHostBuilds.size} Distinct Builds)`,
      severity: 'Medium',
      resultStatus: 'warning',
      technicalExplanation: `All components run a supported vSphere major.minor branch, but ESXi hosts report divergent build numbers (${Array.from(distinctHostBuilds).join(', ')}). Important boundary: A supported branch version does NOT prove full security patch or CVE compliance without authoritative vLCM/advisory evidence (evaluated in VMW-OPS-006; SoVaEye never fabricates CVE mappings).`,
      riskAndImpact:
        'Divergent ESXi builds across a cluster indicate incomplete patch rollouts and uneven hypervisor security posture.',
      remediationGuidance:
        'Standardize all cluster ESXi hosts to a single current vLCM image build and track Broadcom Security Advisories (VMSA).',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-005-PASS',
      controlId: 'VMW-OPS-005',
      title: 'Supported vSphere Lifecycle Branch & Uniform ESXi Build Observed',
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `All collected vCenter/ESXi components run a supported vSphere major.minor release with uniform ESXi build metadata (${Array.from(distinctHostBuilds).join(', ') || 'n/a'}). Explicit limitation: Branch lifecycle verification NEVER proves individual security patch or CVE compliance without patch history/vLCM baseline evidence (VMW-OPS-006) and an authoritative Broadcom VMSA advisory feed.`,
      riskAndImpact: 'Consistent supported builds keep hosts eligible for vendor security updates.',
      remediationGuidance: 'Continue cross-checking Broadcom VMSA advisories and vLCM compliance reports.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['VMware Product Lifecycle Matrix'],
    });
  }

  // VMW-OPS-006: Patch History, vLCM Baseline Compliance & Patch Evidence Freshness
  // CRITICAL: Missing patch history or stale patch evidence NEVER produces PASS!
  const nonCompliantPatchSystems: string[] = [];
  const stalePatchSystems: string[] = [];
  const missingPatchHistory: string[] = [];
  const verifiedPatchSystems: string[] = [];
  const refNowMs = Number.isFinite(bundleCollectedMs) ? bundleCollectedMs : Date.now();

  const evaluatePatchDate = (
    label: string,
    lastPatchedAt: string | null,
    pendingUpdates: number | null,
    patchHistoryCollected: boolean | null,
    vlcmStatus: NormalizedVlcmCompliance | null
  ) => {
    if (vlcmStatus === 'non_compliant' || vlcmStatus === 'incompatible') {
      nonCompliantPatchSystems.push(`${label} (vLCM status=${vlcmStatus})`);
      return;
    }
    if (pendingUpdates !== null && pendingUpdates > 0) {
      nonCompliantPatchSystems.push(`${label} (${pendingUpdates} pending security update(s))`);
      return;
    }
    if (patchHistoryCollected === false || (lastPatchedAt === null && vlcmStatus === null)) {
      missingPatchHistory.push(`${label} (patch history / vLCM baseline metadata not collected)`);
      return;
    }
    if (lastPatchedAt === null) {
      missingPatchHistory.push(`${label} (lastPatchedAt missing — cannot verify patch freshness)`);
      return;
    }
    const patchedMs = Date.parse(lastPatchedAt);
    if (!Number.isFinite(patchedMs)) {
      missingPatchHistory.push(`${label} (lastPatchedAt '${lastPatchedAt}' is not a valid ISO-8601 timestamp)`);
      return;
    }
    const ageDays = Math.round(((refNowMs - patchedMs) / (1000 * 60 * 60 * 24)) * 10) / 10;
    if (ageDays < -1) {
      missingPatchHistory.push(`${label} (lastPatchedAt '${lastPatchedAt}' is in the future relative to collection time)`);
      return;
    }
    if (ageDays > maxPatchAgeDays) {
      stalePatchSystems.push(`${label} (last patched ${ageDays} days ago > ${maxPatchAgeDays}d threshold)`);
      return;
    }
    verifiedPatchSystems.push(
      `${label} (lastPatched=${lastPatchedAt.slice(0, 10)}, age=${ageDays}d${vlcmStatus ? `, vLCM=${vlcmStatus}` : ''})`
    );
  };

  if (data.vcenter) {
    evaluatePatchDate(
      `vCenter:${data.vcenter.hostname ?? 'vcenter'}`,
      data.vcenter.lastPatchedAt,
      data.vcenter.pendingUpdatesCount,
      data.vcenter.patchHistoryCollected,
      null
    );
  }
  for (const h of data.hosts) {
    evaluatePatchDate(
      h.hostname,
      h.lastPatchedAt,
      h.pendingSecurityUpdatesCount,
      h.patchHistoryCollected,
      h.vlcmComplianceStatus
    );
  }

  if (nonCompliantPatchSystems.length > 0 || stalePatchSystems.length > 0) {
    const details = [...nonCompliantPatchSystems, ...stalePatchSystems];
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-006-FAIL',
      controlId: 'VMW-OPS-006',
      title: 'Hypervisor / vCenter Patch Baseline Non-Compliant or Patch History Stale',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Patch baseline compliance or currency gaps detected: ${details.slice(0, 12).join('; ')}.${missingPatchHistory.length > 0 ? ` Additionally, patch history was incomplete for: ${missingPatchHistory.slice(0, 6).join('; ')}.` : ''}`,
      riskAndImpact:
        'Out-of-date ESXi/vCenter builds or non-compliant vLCM baselines leave hypervisors exposed to remediated security defects.',
      remediationGuidance:
        `Review pending updates in vSphere Lifecycle Manager (vLCM) / VAMI against Broadcom VMSA advisories and remediate hosts exceeding the ${maxPatchAgeDays}-day patch freshness baseline during an authorized maintenance window.`,
      confidence: 'High',
      evidenceQuality: missingPatchHistory.length > 0 ? 'partial' : 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 1.5', 'VMware vSphere Security Configuration Guide'],
    });
  } else if (missingPatchHistory.length > 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-006-MISSING',
      controlId: 'VMW-OPS-006',
      title: 'Insufficient Evidence: Patch History or vLCM Compliance Metadata Incomplete',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `Patch baseline compliance cannot be inferred from version strings alone. Patch history / vLCM compliance / last-patched date was missing or unparseable for: ${missingPatchHistory.slice(0, 10).join('; ')}. Missing patch evidence is NEVER evaluated as PASS.`,
      riskAndImpact:
        'Without verified patch history or vLCM compliance evidence, unpatched security bulletins may remain undetected.',
      remediationGuidance:
        'Export read-only vLCM compliance status, VAMI update status, and host patch installation dates into modules.syslogNtpPatch and re-run.',
      confidence: 'Low',
      evidenceQuality: verifiedPatchSystems.length > 0 ? 'partial' : 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-OPS-006-PASS',
      controlId: 'VMW-OPS-006',
      title: `Patch Baseline & Freshness Within ${maxPatchAgeDays}-Day Policy (${verifiedPatchSystems.length} System(s))`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `Verified patch history freshness (<= ${maxPatchAgeDays} days) and zero reported pending security updates / vLCM non-compliance on: ${verifiedPatchSystems.slice(0, 8).join('; ')}. Explicit limitation: This reflects exported vLCM/patch baseline metadata at ${evidenceTimestamp} and does not perform live Broadcom VMSA CVE mapping.`,
      riskAndImpact: 'Current vLCM compliance and recent patching reduce exposure to known hypervisor flaws.',
      remediationGuidance: 'Continue scheduled vLCM remediation cycles and monitor Broadcom Security Advisories.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS VMware ESXi 8 Benchmark 1.5'],
    });
  }

  return findings;
}

export const vmwareSyslogNtpPatchBaselineModule: ExecutableAssessmentModule = {
  id: VMWARE_SYSLOG_NTP_PATCH_MODULE_ID,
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
            evidenceId: VMWARE_LOGGING_NTP_BUILD_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedVmwareBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.syslogNtpPatch;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_VMWARE_SECTION',
            stage: 'evidence_collection',
            message:
              'VMware offline bundle does not contain the required modules.syslogNtpPatch section.',
            evidenceId: VMWARE_LOGGING_NTP_BUILD_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildVmwareSectionEvidence({
      context,
      bundle,
      evidenceType: VMWARE_LOGGING_NTP_BUILD_EVIDENCE_ID,
      sectionName: 'syslogNtpPatch',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [VMWARE_LOGGING_NTP_BUILD_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch,
    _context: AssessmentModuleExecutionContext
  ): Promise<ValidatedEvidenceBatch> {
    const item = batch.evidence.find(
      (e) => e.evidenceType === VMWARE_LOGGING_NTP_BUILD_EVIDENCE_ID
    );
    if (!item) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [VMWARE_LOGGING_NTP_BUILD_EVIDENCE_ID],
        errors: [
          {
            code: 'MISSING_REQUIRED_EVIDENCE',
            stage: 'evidence_validation',
            message: `Required VMware Syslog/NTP/Patch evidence (${VMWARE_LOGGING_NTP_BUILD_EVIDENCE_ID}) was not collected.`,
            evidenceId: VMWARE_LOGGING_NTP_BUILD_EVIDENCE_ID,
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
        missingRequiredEvidenceIds: [VMWARE_LOGGING_NTP_BUILD_EVIDENCE_ID],
        errors: [
          {
            code: 'INVALID_VMWARE_SECTION',
            stage: 'evidence_validation',
            message: 'modules.syslogNtpPatch evidence section is malformed.',
            evidenceId: VMWARE_LOGGING_NTP_BUILD_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const normalized = normalizeSyslogNtpPatchEvidence(rawSection as Record<string, unknown>);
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
      (e) => e.evidenceType === VMWARE_LOGGING_NTP_BUILD_EVIDENCE_ID
    );
    if (!item) return [];

    const content = item.content as Record<string, unknown>;
    const data =
      (content.normalized as NormalizedSyslogNtpPatchEvidence | undefined) ??
      normalizeSyslogNtpPatchEvidence((content.section as Record<string, unknown>) ?? {});
    const scope = content.scope as VmwareBundleScopeMetadata;
    const vcenterEnvelope = content.vcenter as VmwareVcenterMetadata;
    const esxiHostsEnvelope = (content.esxiHosts as VmwareEsxiHostMetadata[]) ?? [];
    const environmentSupport = content.environmentSupport as VmwareEnvironmentSupportResult;
    const crossLayerConflicts = (content.crossLayerConflicts as VmwareEvidenceConflict[]) ?? [];
    const stale = Boolean(content.stale);
    const ageHours = typeof content.ageHours === 'number' ? content.ageHours : 0;

    const rawMaxOffset = Number(context.moduleSettings?.maxClockOffsetMs ?? 5000);
    const maxClockOffsetMs = Number.isFinite(rawMaxOffset)
      ? Math.max(100, Math.min(60000, Math.trunc(rawMaxOffset)))
      : 5000;

    const rawMaxPatchDays = Number(context.moduleSettings?.maxPatchAgeDays ?? 90);
    const maxPatchAgeDays = Number.isFinite(rawMaxPatchDays)
      ? Math.max(14, Math.min(365, Math.trunc(rawMaxPatchDays)))
      : 90;

    return evaluateSyslogNtpPatchChecks({
      evidenceId: item.evidenceId,
      evidenceTimestamp: item.collectedAt,
      evidenceSource: `offline_bundle:${String(content.schemaId ?? '')}@${String(content.schemaVersion ?? '')}`,
      data,
      scope,
      vcenterEnvelope,
      esxiHostsEnvelope,
      environmentSupport,
      crossLayerConflicts,
      stale,
      ageHours,
      maxClockOffsetMs,
      maxPatchAgeDays,
    });
  },
};
