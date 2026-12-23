import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_NETWORK_NTP_SERVERS,
  MAX_NETWORK_SYSLOG_TARGETS,
  buildNetworkSectionEvidence,
  checkNetworkDeviceScopeMatch,
  parseAndValidateNetworkOfflineBundle,
  type NetworkDeviceMetadata,
} from './bundleSchema.ts';

export const NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID = 'net_syslog_ntp_config_drift';
export const NET_TELEMETRY_CONFIG_EVIDENCE_ID = 'net_telemetry_config';

export interface NormalizedSyslogTargetRecord {
  readonly host: string;
  readonly protocol: 'tls' | 'tcp' | 'udp' | 'unknown';
  readonly port: number | null;
  readonly minSeverity: string | null;
}

export interface NormalizedNtpServerRecord {
  readonly host: string;
  readonly authenticated: boolean | null;
  readonly authAlgorithm: string | null;
  readonly preferred: boolean;
}

export interface NormalizedSyslogNtpConfigEvidence {
  readonly status: string;
  readonly syslogTargets: readonly NormalizedSyslogTargetRecord[] | null;
  readonly logTimestampsIncludeYearAndTimezone: boolean | null;
  readonly syslogDeliveryVerified: boolean | null;
  readonly ntpServers: readonly NormalizedNtpServerRecord[] | null;
  readonly ntpAuthenticationEnabled: boolean | null;
  readonly ntpSyncVerified: boolean | null;
  readonly clockOffsetMs: number | null;
  readonly unsavedConfigDriftDetected: boolean | null;
  readonly lastConfigSavedAt: string | null;
  readonly configBackupArchivingConfigured: boolean | null;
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

function asNullableStr(v: unknown, maxLen = 128): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function normalizeSyslogProto(raw: unknown): NormalizedSyslogTargetRecord['protocol'] {
  if (typeof raw !== 'string') return 'unknown';
  const n = raw.trim().toLowerCase();
  if (n === 'tls' || n === 'ssl' || n === 'tcp+tls' || n === 'rfc5425') return 'tls';
  if (n === 'tcp') return 'tcp';
  if (n === 'udp') return 'udp';
  return 'unknown';
}

export function normalizeSyslogNtpSection(
  raw: Record<string, unknown>
): NormalizedSyslogNtpConfigEvidence {
  const rawSyslog = Array.isArray(raw.syslogTargets) ? raw.syslogTargets : null;
  const syslogTargets: NormalizedSyslogTargetRecord[] | null = rawSyslog
    ? rawSyslog
        .slice(0, MAX_NETWORK_SYSLOG_TARGETS)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          host: asNullableStr(item.host, 96) ?? `syslog-${idx + 1}`,
          protocol: normalizeSyslogProto(item.protocol),
          port: asNullableInt(item.port),
          minSeverity: asNullableStr(item.minSeverity, 32),
        }))
    : null;

  const rawNtp = Array.isArray(raw.ntpServers) ? raw.ntpServers : null;
  const ntpServers: NormalizedNtpServerRecord[] | null = rawNtp
    ? rawNtp
        .slice(0, MAX_NETWORK_NTP_SERVERS)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          host: asNullableStr(item.host, 96) ?? `ntp-${idx + 1}`,
          authenticated: asNullableBool(item.authenticated),
          authAlgorithm: asNullableStr(item.authAlgorithm, 32),
          preferred: item.preferred === true,
        }))
    : null;

  return {
    status: asNullableStr(raw.status, 32) ?? 'collected',
    syslogTargets,
    logTimestampsIncludeYearAndTimezone: asNullableBool(
      raw.logTimestampsIncludeYearAndTimezone
    ),
    syslogDeliveryVerified: asNullableBool(raw.syslogDeliveryVerified),
    ntpServers,
    ntpAuthenticationEnabled: asNullableBool(raw.ntpAuthenticationEnabled),
    ntpSyncVerified: asNullableBool(raw.ntpSyncVerified),
    clockOffsetMs: asNullableNum(raw.clockOffsetMs),
    unsavedConfigDriftDetected: asNullableBool(raw.unsavedConfigDriftDetected),
    lastConfigSavedAt: asNullableStr(raw.lastConfigSavedAt, 64),
    configBackupArchivingConfigured: asNullableBool(raw.configBackupArchivingConfigured),
  };
}

export function evaluateSyslogNtpConfigChecks(params: {
  readonly normalized: NormalizedSyslogNtpConfigEvidence;
  readonly device: NetworkDeviceMetadata;
  readonly evidenceId: string;
  readonly evidenceSource: string;
  readonly evidenceTimestamp: string;
  readonly maxClockOffsetMs: number;
}): AssessmentControlFindingDraft[] {
  const {
    normalized,
    device,
    evidenceId,
    evidenceSource,
    evidenceTimestamp,
    maxClockOffsetMs,
  } = params;
  const drafts: AssessmentControlFindingDraft[] = [];
  const devLabel = `${device.hostname} (${device.vendorDisplayName})`;

  // NET-LOG-001: Remote Syslog Targets & Transport Security
  if (normalized.syslogTargets === null) {
    drafts.push({
      findingId: 'NET-LOG-001',
      moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
      controlId: 'NET-LOG-001',
      title: 'Remote Syslog Configuration Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No syslogTargets array was present in modules.syslogNtpConfig for ${devLabel}.`,
      riskAndImpact: 'Without centralized remote syslog forwarding, attackers can erase local device logs.',
      remediationGuidance: 'Include syslogTargets configuration metadata in modules.syslogNtpConfig.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Network Device Benchmark — Logging', 'NIST SP 800-53 AU-4'],
    });
  } else if (normalized.syslogTargets.length === 0) {
    drafts.push({
      findingId: 'NET-LOG-001',
      moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
      controlId: 'NET-LOG-001',
      title: 'No Remote Syslog Destinations Configured',
      severity: 'High',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Device ${devLabel} has zero configured remote Syslog destinations.`,
      riskAndImpact:
        'Security events, firewall denies, and admin configuration changes remain solely on volatile local buffers and cannot trigger SIEM detections.',
      remediationGuidance:
        'Configure at least two redundant remote Syslog collectors over TLS (RFC 5425) or authenticated TCP.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — Logging', 'NIST SP 800-53 AU-4'],
    });
  } else {
    const udpOnlyTargets = normalized.syslogTargets.filter((t) => t.protocol === 'udp');
    const hasTls = normalized.syslogTargets.some((t) => t.protocol === 'tls');
    if (udpOnlyTargets.length === normalized.syslogTargets.length) {
      drafts.push({
        findingId: 'NET-LOG-001',
        moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
        controlId: 'NET-LOG-001',
        title: `Remote Syslog Configured Using Unencrypted UDP Only (${udpOnlyTargets.length} Target(s))`,
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Configured Syslog destination(s) on ${devLabel} (${udpOnlyTargets.map((t) => t.host).join(', ')}) rely exclusively on unencrypted UDP without TLS transport protection.`,
        riskAndImpact: 'UDP Syslog is susceptible to silent packet loss, log spoofing, and passive eavesdropping.',
        remediationGuidance: 'Migrate Syslog export to TLS (TCP/6514) where supported by the network appliance.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Network Device Benchmark — Logging'],
      });
    } else if (normalized.syslogTargets.length < 2) {
      drafts.push({
        findingId: 'NET-LOG-001',
        moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
        controlId: 'NET-LOG-001',
        title: `Single Remote Syslog Destination Configured (${normalized.syslogTargets[0].protocol.toUpperCase()})`,
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Device ${devLabel} configures only 1 remote Syslog collector (${normalized.syslogTargets[0].host}, protocol=${normalized.syslogTargets[0].protocol}).`,
        riskAndImpact: 'A single collector outage creates blind spots in security monitoring.',
        remediationGuidance: 'Add a secondary redundant TLS Syslog collector.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Network Device Benchmark — Logging'],
      });
    } else {
      drafts.push({
        findingId: 'NET-LOG-001',
        moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
        controlId: 'NET-LOG-001',
        title: `Redundant Remote Syslog Configured (${normalized.syslogTargets.length} Targets${hasTls ? ', TLS Enabled' : ''})`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Device ${devLabel} configures ${normalized.syslogTargets.length} remote Syslog target(s) (${normalized.syslogTargets.map((t) => `${t.host}:${t.protocol}`).join(', ')}). Configured targets alone do not prove live SIEM ingestion.`,
        riskAndImpact: 'Redundant encrypted Syslog targets improve log resilience and confidentiality.',
        remediationGuidance: 'Correlate with SIEM heartbeat monitoring to verify live delivery.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Network Device Benchmark — Logging'],
      });
    }
  }

  // NET-LOG-002: Configured Syslog vs Verified Runtime SIEM Delivery
  if (normalized.syslogDeliveryVerified === null) {
    drafts.push({
      findingId: 'NET-LOG-002',
      moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
      controlId: 'NET-LOG-002',
      title: 'Remote Syslog Runtime Delivery Unverified (Configuration Export Only)',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Offline configuration evidence for ${devLabel} does not include verified SIEM delivery telemetry (syslogDeliveryVerified=null). Configured Syslog destinations never prove logs actually arrive at SIEM.`,
      riskAndImpact: 'Firewall ACLs, TLS certificate mismatches, or collector drops can silently halt log ingestion.',
      remediationGuidance: 'Verify recent device log ingestion independently in your SIEM or collector health telemetry.',
      confidence: 'High',
      evidenceQuality: 'partial',
      benchmarkMapping: ['NIST SP 800-53 AU-5'],
    });
  } else if (normalized.syslogDeliveryVerified === false) {
    drafts.push({
      findingId: 'NET-LOG-002',
      moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
      controlId: 'NET-LOG-002',
      title: 'Remote Syslog Delivery Reported Failing / Unhealthy',
      severity: 'High',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Telemetry included for ${devLabel} explicitly reports syslogDeliveryVerified=false.`,
      riskAndImpact: 'Active log forwarding failure prevents real-time detection of network attacks.',
      remediationGuidance: 'Inspect Syslog TLS handshake logs, source interface bindings, and intermediate firewall rules to restore SIEM ingestion.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-53 AU-5'],
    });
  } else {
    drafts.push({
      findingId: 'NET-LOG-002',
      moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
      controlId: 'NET-LOG-002',
      title: 'Remote Syslog Delivery Reported Verified in Telemetry',
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Provided telemetry for ${devLabel} reports syslogDeliveryVerified=true.`,
      riskAndImpact: 'Verified SIEM delivery confirms active event visibility.',
      remediationGuidance: 'Maintain continuous SIEM missing-source alerts.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-53 AU-5'],
    });
  }

  // NET-LOG-003: Redundant Authenticated NTP Configuration
  if (normalized.ntpServers === null) {
    drafts.push({
      findingId: 'NET-LOG-003',
      moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
      controlId: 'NET-LOG-003',
      title: 'NTP Time Synchronization Configuration Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No ntpServers list was included in modules.syslogNtpConfig for ${devLabel}.`,
      riskAndImpact: 'Unsynchronized clocks corrupt cross-system log correlation and break certificate/Kerberos/IPsec validity checks.',
      remediationGuidance: 'Include ntpServers and ntpAuthenticationEnabled metadata (never raw NTP keys) in modules.syslogNtpConfig.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['RFC 8633', 'CIS Network Device Benchmark — NTP'],
    });
  } else if (normalized.ntpServers.length === 0) {
    drafts.push({
      findingId: 'NET-LOG-003',
      moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
      controlId: 'NET-LOG-003',
      title: 'No NTP Servers Configured',
      severity: 'High',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Device ${devLabel} configures zero NTP servers.`,
      riskAndImpact: 'Clock drift impairs forensic timeline reconstruction and breaks TLS/IPsec validation.',
      remediationGuidance: 'Configure at least two redundant internal authenticated NTP servers.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 8633', 'CIS Network Device Benchmark — NTP'],
    });
  } else {
    const unauthServers = normalized.ntpServers.filter((s) => s.authenticated !== true);
    const authDisabled =
      normalized.ntpAuthenticationEnabled === false || unauthServers.length > 0;
    const lowRedundancy = normalized.ntpServers.length < 2;

    if (authDisabled || lowRedundancy) {
      const issues: string[] = [];
      if (authDisabled) {
        issues.push('NTP cryptographic authentication (symmetric SHA-2/NTS) is disabled or incomplete');
      }
      if (lowRedundancy) {
        issues.push(`only ${normalized.ntpServers.length} NTP server configured (recommended >= 2)`);
      }
      drafts.push({
        findingId: 'NET-LOG-003',
        moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
        controlId: 'NET-LOG-003',
        title: authDisabled
          ? 'NTP Configured Without Full Cryptographic Authentication'
          : 'Single NTP Server Configured Without Redundancy',
        severity: authDisabled ? 'Medium' : 'Low',
        resultStatus: authDisabled ? 'fail' : 'warning',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `NTP posture on ${devLabel}: ${issues.join('; ')}. (NTP shared key material is never collected.)`,
        riskAndImpact:
          'Unauthenticated NTP allows on-path clock manipulation to expire certificates prematurely or obscure audit timelines.',
        remediationGuidance:
          'Configure >= 2 redundant NTP servers with NTP authentication (SHA-256 symmetric keys or NTS where supported).',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 8633', 'CIS Network Device Benchmark — NTP'],
      });
    } else {
      drafts.push({
        findingId: 'NET-LOG-003',
        moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
        controlId: 'NET-LOG-003',
        title: `Redundant Authenticated NTP Configured (${normalized.ntpServers.length} Servers)`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Device ${devLabel} configures ${normalized.ntpServers.length} authenticated NTP server(s). Configured servers alone do not prove active runtime clock sync.`,
        riskAndImpact: 'Authenticated redundant NTP preserves trustworthy log and certificate timestamps.',
        remediationGuidance: 'Monitor active NTP stratum and offset telemetry continuously.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 8633', 'CIS Network Device Benchmark — NTP'],
      });
    }
  }

  // NET-LOG-004: Active Runtime Clock Sync & Drift Bounds
  if (normalized.ntpSyncVerified === null && normalized.clockOffsetMs === null) {
    drafts.push({
      findingId: 'NET-LOG-004',
      moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
      controlId: 'NET-LOG-004',
      title: 'Runtime NTP Clock Synchronization Status Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Offline export for ${devLabel} does not include runtime clock sync verification (ntpSyncVerified=null, clockOffsetMs=null). Configured NTP servers never prove active clock synchronization.`,
      riskAndImpact: 'Blocked UDP/123 or mismatched NTP keys can silently break synchronization despite valid configuration.',
      remediationGuidance: 'Include runtime NTP association/offset telemetry alongside configuration exports.',
      confidence: 'High',
      evidenceQuality: 'partial',
      benchmarkMapping: ['RFC 8633'],
    });
  } else if (
    normalized.ntpSyncVerified === false ||
    (normalized.clockOffsetMs !== null && Math.abs(normalized.clockOffsetMs) > maxClockOffsetMs)
  ) {
    drafts.push({
      findingId: 'NET-LOG-004',
      moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
      controlId: 'NET-LOG-004',
      title: 'Active NTP Synchronization Failed or Clock Offset Exceeds Threshold',
      severity: 'High',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Runtime timing telemetry on ${devLabel} reports ntpSyncVerified=${String(normalized.ntpSyncVerified)}, clockOffsetMs=${String(normalized.clockOffsetMs)} (threshold <= ${maxClockOffsetMs} ms).`,
      riskAndImpact: 'Significant clock skew disrupts log correlation and cryptographic token/certificate validation.',
      remediationGuidance: 'Verify NTP peer reachability, authentication key parity, and stratum status.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 8633'],
    });
  } else {
    drafts.push({
      findingId: 'NET-LOG-004',
      moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
      controlId: 'NET-LOG-004',
      title: `Runtime NTP Synchronization Verified (${normalized.clockOffsetMs ?? 0} ms Offset)`,
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Runtime telemetry for ${devLabel} confirms active NTP synchronization within the ${maxClockOffsetMs} ms threshold.`,
      riskAndImpact: 'Synchronized clocks support reliable forensic timelines.',
      remediationGuidance: 'Maintain ongoing NTP drift monitoring.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 8633'],
    });
  }

  // NET-LOG-005: Running-vs-Startup Configuration Drift & Log Timestamp Precision
  if (
    normalized.unsavedConfigDriftDetected === null &&
    normalized.logTimestampsIncludeYearAndTimezone === null
  ) {
    drafts.push({
      findingId: 'NET-LOG-005',
      moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
      controlId: 'NET-LOG-005',
      title: 'Running-vs-Startup Config Drift & Timestamp Precision Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Neither unsavedConfigDriftDetected nor logTimestampsIncludeYearAndTimezone was included for ${devLabel}.`,
      riskAndImpact: 'Unsaved running changes can disappear after power loss or failover, reverting security hardening.',
      remediationGuidance: 'Include running-vs-startup diff status and log timestamp format flags in modules.syslogNtpConfig.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Network Device Benchmark — Configuration Integrity'],
    });
  } else if (
    normalized.unsavedConfigDriftDetected === true ||
    normalized.logTimestampsIncludeYearAndTimezone === false
  ) {
    const reasons: string[] = [];
    if (normalized.unsavedConfigDriftDetected === true) {
      reasons.push('unsaved running-vs-startup configuration drift detected');
    }
    if (normalized.logTimestampsIncludeYearAndTimezone === false) {
      reasons.push('log timestamps omit year or timezone precision');
    }
    drafts.push({
      findingId: 'NET-LOG-005',
      moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
      controlId: 'NET-LOG-005',
      title:
        normalized.unsavedConfigDriftDetected === true
          ? 'Unsaved Running-vs-Startup Configuration Drift Detected'
          : 'Log Timestamps Lack Year / Timezone Precision',
      severity: normalized.unsavedConfigDriftDetected === true ? 'Medium' : 'Low',
      resultStatus: normalized.unsavedConfigDriftDetected === true ? 'fail' : 'warning',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Configuration integrity audit on ${devLabel}: ${reasons.join('; ')}.`,
      riskAndImpact:
        'Unsaved changes risk silently reverting security policies upon device reboot, and ambiguous log timestamps hinder multi-site correlation.',
      remediationGuidance:
        'Review and commit approved running configuration to startup/persistent storage via change control and enable ISO/UTC year+timezone log timestamps.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — Configuration Integrity'],
    });
  } else {
    drafts.push({
      findingId: 'NET-LOG-005',
      moduleId: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
      controlId: 'NET-LOG-005',
      title: 'No Unsaved Configuration Drift Detected & Log Timestamps Standardized',
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Device ${devLabel} reports no running-vs-startup configuration drift and includes full year/timezone log timestamps.`,
      riskAndImpact: 'Consistent saved configuration and precise timestamps protect change integrity.',
      remediationGuidance: 'Continue automated encrypted configuration backups and drift alerting.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — Configuration Integrity'],
    });
  }

  return drafts;
}

export const netSyslogNtpConfigDriftModule: ExecutableAssessmentModule = {
  id: NET_SYSLOG_NTP_CONFIG_DRIFT_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(
    context: AssessmentModuleExecutionContext
  ): Promise<CollectedEvidenceBatch> {
    const parsed = parseAndValidateNetworkOfflineBundle(context.offlineSnapshot);
    if (!parsed.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: parsed.code,
            stage: 'evidence_collection',
            message: parsed.message,
            evidenceId: NET_TELEMETRY_CONFIG_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const scopeMatch = checkNetworkDeviceScopeMatch(parsed.bundle, context.asset.targetAddress);
    if (!scopeMatch.matches) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'DEVICE_SCOPE_MISMATCH',
            stage: 'evidence_collection',
            message: scopeMatch.reason || 'Bundle device identity does not match target scope.',
            evidenceId: NET_TELEMETRY_CONFIG_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const section = parsed.bundle.modules.syslogNtpConfig;
    if (!section || typeof section !== 'object' || Array.isArray(section)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_SYSLOG_NTP_SECTION',
            stage: 'evidence_collection',
            message:
              'Network & Firewall offline bundle does not include the required modules.syslogNtpConfig section.',
            evidenceId: NET_TELEMETRY_CONFIG_EVIDENCE_ID,
            recoverable: true,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildNetworkSectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: NET_TELEMETRY_CONFIG_EVIDENCE_ID,
      sectionName: 'syslogNtpConfig',
      sectionData: section as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [NET_TELEMETRY_CONFIG_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch
  ): Promise<ValidatedEvidenceBatch> {
    if (batch.evidence.length === 0) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [NET_TELEMETRY_CONFIG_EVIDENCE_ID],
        errors: [],
      };
    }
    return {
      valid: true,
      normalizedEvidence: batch.evidence,
      missingRequiredEvidenceIds: [],
      errors: [],
    };
  },

  async evaluateSecurityChecks(
    validated: ValidatedEvidenceBatch,
    context: AssessmentModuleExecutionContext
  ): Promise<readonly AssessmentControlFindingDraft[]> {
    const ev = validated.normalizedEvidence[0];
    if (!ev) return [];
    const content = ev.content as Record<string, unknown>;
    const section = (content.section ?? {}) as Record<string, unknown>;
    const device = content.device as NetworkDeviceMetadata;
    const normalized = normalizeSyslogNtpSection(section);

    const rawMaxOffset = Number(context.moduleSettings?.maxClockOffsetMs);
    const maxClockOffsetMs =
      Number.isFinite(rawMaxOffset) && rawMaxOffset >= 100 && rawMaxOffset <= 60000
        ? Math.floor(rawMaxOffset)
        : 5000;

    return evaluateSyslogNtpConfigChecks({
      normalized,
      device,
      evidenceId: ev.evidenceId,
      evidenceSource: `offline_bundle:${content.schemaId}@${content.schemaVersion}`,
      evidenceTimestamp: ev.collectedAt,
      maxClockOffsetMs,
    });
  },
};
