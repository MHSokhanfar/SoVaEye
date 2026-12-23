import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_NETWORK_ACLS,
  MAX_NETWORK_INTERFACES,
  buildNetworkSectionEvidence,
  checkNetworkDeviceScopeMatch,
  parseAndValidateNetworkOfflineBundle,
  type NetworkBundleScopeMetadata,
  type NetworkDeviceMetadata,
} from './bundleSchema.ts';

export const NET_MGMT_PLANE_EXPOSURE_MODULE_ID = 'net_mgmt_plane_exposure';
export const NET_MGMT_CONFIG_EVIDENCE_ID = 'net_mgmt_config';

export interface NormalizedMgmtInterfaceRecord {
  readonly name: string;
  readonly zone: string | null;
  readonly isExternalOrUntrusted: boolean | null;
  readonly isDedicatedOutOfBand: boolean | null;
  readonly mgmtServicesEnabled: readonly string[];
  readonly allowedSourceCidrs: readonly string[] | null;
  readonly mgmtAclApplied: boolean | null;
}

export interface NormalizedMgmtPlaneEvidence {
  readonly status: string;
  readonly telnetEnabled: boolean | null;
  readonly httpCleartextEnabled: boolean | null;
  readonly httpsEnabled: boolean | null;
  readonly sshEnabled: boolean | null;
  readonly sshVersion: string | null;
  readonly sshWeakCiphersOrKex: readonly string[];
  readonly loginBannerConfigured: boolean | null;
  readonly idleTimeoutMinutes: number | null;
  readonly trustedHostAclConfigured: boolean | null;
  readonly trustedSourceCidrs: readonly string[];
  readonly managementInterfaces: readonly NormalizedMgmtInterfaceRecord[] | null;
  readonly runtimeReachabilityVerified: boolean | null;
  readonly interfacesTruncated: boolean;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asNullableStr(v: unknown, maxLen = 128): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asStrList(v: unknown, maxItems = 40, maxLen = 64): string[] {
  if (!Array.isArray(v)) return [];
  return v
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .slice(0, maxItems)
    .map((item) => item.trim().slice(0, maxLen));
}

function isWildcardSource(cidr: string): boolean {
  const n = cidr.trim().toLowerCase();
  return n === '0.0.0.0/0' || n === '::/0' || n === 'any' || n === '*';
}

export function normalizeMgmtPlaneSection(
  raw: Record<string, unknown>
): NormalizedMgmtPlaneEvidence {
  const rawIfaces = Array.isArray(raw.managementInterfaces)
    ? raw.managementInterfaces
    : null;
  const interfacesTruncated =
    raw.interfacesTruncated === true ||
    (rawIfaces !== null && rawIfaces.length > MAX_NETWORK_INTERFACES);

  const managementInterfaces: NormalizedMgmtInterfaceRecord[] | null = rawIfaces
    ? rawIfaces
        .slice(0, MAX_NETWORK_INTERFACES)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          name: asNullableStr(item.name, 64) ?? `iface-${idx + 1}`,
          zone: asNullableStr(item.zone, 64),
          isExternalOrUntrusted: asNullableBool(item.isExternalOrUntrusted),
          isDedicatedOutOfBand: asNullableBool(item.isDedicatedOutOfBand),
          mgmtServicesEnabled: asStrList(item.mgmtServicesEnabled, 16, 32).map((s) =>
            s.toLowerCase()
          ),
          allowedSourceCidrs: Array.isArray(item.allowedSourceCidrs)
            ? asStrList(item.allowedSourceCidrs, MAX_NETWORK_ACLS, 64)
            : null,
          mgmtAclApplied: asNullableBool(item.mgmtAclApplied),
        }))
    : null;

  return {
    status: asNullableStr(raw.status, 32) ?? 'collected',
    telnetEnabled: asNullableBool(raw.telnetEnabled),
    httpCleartextEnabled: asNullableBool(raw.httpCleartextEnabled),
    httpsEnabled: asNullableBool(raw.httpsEnabled),
    sshEnabled: asNullableBool(raw.sshEnabled),
    sshVersion: asNullableStr(raw.sshVersion, 32),
    sshWeakCiphersOrKex: asStrList(raw.sshWeakCiphersOrKex, 24, 64),
    loginBannerConfigured: asNullableBool(raw.loginBannerConfigured),
    idleTimeoutMinutes: asNullableInt(raw.idleTimeoutMinutes),
    trustedHostAclConfigured: asNullableBool(raw.trustedHostAclConfigured),
    trustedSourceCidrs: asStrList(raw.trustedSourceCidrs, MAX_NETWORK_ACLS, 64),
    managementInterfaces,
    runtimeReachabilityVerified: asNullableBool(raw.runtimeReachabilityVerified),
    interfacesTruncated,
  };
}

export function evaluateMgmtPlaneChecks(params: {
  readonly normalized: NormalizedMgmtPlaneEvidence;
  readonly device: NetworkDeviceMetadata;
  readonly scope: NetworkBundleScopeMetadata;
  readonly evidenceId: string;
  readonly evidenceSource: string;
  readonly evidenceTimestamp: string;
  readonly maxIdleTimeoutMinutes: number;
}): AssessmentControlFindingDraft[] {
  const {
    normalized,
    device,
    scope,
    evidenceId,
    evidenceSource,
    evidenceTimestamp,
    maxIdleTimeoutMinutes,
  } = params;
  const drafts: AssessmentControlFindingDraft[] = [];
  const devLabel = `${device.hostname} (${device.vendorDisplayName})`;
  const runtimeNote =
    normalized.runtimeReachabilityVerified === true || scope.runtimeEnforcementVerified
      ? 'Independent runtime reachability verification metadata was included.'
      : 'Configured management-plane policy only; offline configuration exports never prove live upstream ACL enforcement or runtime network reachability.';

  // NET-MGMT-001: Cleartext Telnet / HTTP management services
  const cleartextServices: string[] = [];
  if (normalized.telnetEnabled === true) cleartextServices.push('Telnet (TCP/23)');
  if (normalized.httpCleartextEnabled === true) cleartextServices.push('Cleartext HTTP (TCP/80)');
  if (normalized.managementInterfaces) {
    for (const iface of normalized.managementInterfaces) {
      if (iface.mgmtServicesEnabled.includes('telnet') && !cleartextServices.includes('Telnet (TCP/23)')) {
        cleartextServices.push(`Telnet on ${iface.name}`);
      }
      if (iface.mgmtServicesEnabled.includes('http') && !cleartextServices.includes('Cleartext HTTP (TCP/80)')) {
        cleartextServices.push(`Cleartext HTTP on ${iface.name}`);
      }
    }
  }

  if (normalized.telnetEnabled === null && normalized.httpCleartextEnabled === null) {
    drafts.push({
      findingId: 'NET-MGMT-001',
      moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
      controlId: 'NET-MGMT-001',
      title: 'Cleartext Management Protocol Status Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Neither telnetEnabled nor httpCleartextEnabled was reported for ${devLabel}. Missing evidence is never treated as PASS.`,
      riskAndImpact: 'Cleartext administrative protocols expose privileged credentials and sessions to passive interception.',
      remediationGuidance: 'Include explicit Telnet and HTTP management service flags in the offline device export.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['NIST SP 800-41 §4.3', 'CIS Network Device Benchmark — Management Plane'],
    });
  } else if (cleartextServices.length > 0) {
    drafts.push({
      findingId: 'NET-MGMT-001',
      moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
      controlId: 'NET-MGMT-001',
      title: `Cleartext Management Protocol(s) Enabled (${cleartextServices.join(', ')})`,
      severity: 'Critical',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Configuration evidence for ${devLabel} shows cleartext management protocol(s) enabled: ${cleartextServices.join(', ')}. ${runtimeNote}`,
      riskAndImpact:
        'Cleartext Telnet and HTTP management interfaces transmit administrative credentials and device configuration commands without confidentiality or integrity protection.',
      remediationGuidance:
        'Disable Telnet and plaintext HTTP management across all VTY lines, management profiles, and interfaces; enforce SSHv2 and TLS 1.2+/1.3 HTTPS exclusively.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-41 §4.3', 'CIS Network Device Benchmark — Management Plane'],
    });
  } else {
    drafts.push({
      findingId: 'NET-MGMT-001',
      moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
      controlId: 'NET-MGMT-001',
      title: 'Cleartext Management Protocols (Telnet / HTTP) Disabled in Configuration',
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Offline configuration for ${devLabel} reports telnetEnabled=false and httpCleartextEnabled=false across collected management interfaces. ${runtimeNote}`,
      riskAndImpact: 'Disabling cleartext administrative listeners reduces credential interception risk on the management plane.',
      remediationGuidance: 'Maintain configuration drift monitoring to prevent accidental re-enablement of Telnet or HTTP.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-41 §4.3', 'CIS Network Device Benchmark — Management Plane'],
    });
  }

  // NET-MGMT-002: Public / Untrusted WAN management plane exposure
  if (normalized.managementInterfaces === null || normalized.managementInterfaces.length === 0) {
    drafts.push({
      findingId: 'NET-MGMT-002',
      moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
      controlId: 'NET-MGMT-002',
      title: 'Management Interface Exposure Unverified (No Interface Inventory)',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No managementInterfaces inventory was provided for ${devLabel}. External/WAN management exposure cannot be evaluated.`,
      riskAndImpact: 'Exposing firewall or router management interfaces on untrusted or WAN zones enables direct brute-force and control-plane attacks.',
      remediationGuidance: 'Export interface management-service bindings and zone classifications in modules.mgmtPlane.managementInterfaces.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['NIST SP 800-41 §4.3', 'CISA Hardening Network Infrastructure Devices'],
    });
  } else {
    const exposedExternal = normalized.managementInterfaces.filter(
      (iface) => iface.isExternalOrUntrusted === true && iface.mgmtServicesEnabled.length > 0
    );
    if (exposedExternal.length > 0) {
      const details = exposedExternal
        .map(
          (i) =>
            `${i.name}${i.zone ? ` (zone=${i.zone})` : ''} [${i.mgmtServicesEnabled.join(', ')}]`
        )
        .join('; ');
      drafts.push({
        findingId: 'NET-MGMT-002',
        moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
        controlId: 'NET-MGMT-002',
        title: `Management Services Bound to ${exposedExternal.length} External/Untrusted Interface(s)`,
        severity: 'Critical',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Management services are enabled on external or untrusted interface(s) of ${devLabel}: ${details}. ${runtimeNote}`,
        riskAndImpact:
          'Exposing administrative interfaces (HTTPS/SSH/API/Telnet) on untrusted or public-facing zones directly exposes the device control plane to internet-wide scanning and exploitation.',
        remediationGuidance:
          'Remove management service bindings from all WAN/untrusted interfaces and restrict administrative access strictly to a dedicated out-of-band management VRF/interface.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['NIST SP 800-41 §4.3', 'CISA Hardening Network Infrastructure Devices'],
      });
    } else {
      drafts.push({
        findingId: 'NET-MGMT-002',
        moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
        controlId: 'NET-MGMT-002',
        title: 'No Management Services Bound to External/Untrusted Interfaces',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Inspected ${normalized.managementInterfaces.length} management interface record(s) on ${devLabel}; none bind management services to external/untrusted zones. ${runtimeNote}`,
        riskAndImpact: 'Isolating administrative listeners off untrusted interfaces reduces direct control-plane exposure.',
        remediationGuidance: 'Continue validating upstream perimeter filters to confirm out-of-band isolation at runtime.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['NIST SP 800-41 §4.3', 'CISA Hardening Network Infrastructure Devices'],
      });
    }
  }

  // NET-MGMT-003: Management ACL / Trusted Host Source Restrictions
  const wildcardSources = [
    ...normalized.trustedSourceCidrs.filter(isWildcardSource),
    ...(normalized.managementInterfaces ?? []).flatMap((i) =>
      (i.allowedSourceCidrs ?? []).filter(isWildcardSource).map((c) => `${i.name}:${c}`)
    ),
  ];

  if (
    normalized.trustedHostAclConfigured === null &&
    normalized.trustedSourceCidrs.length === 0
  ) {
    drafts.push({
      findingId: 'NET-MGMT-003',
      moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
      controlId: 'NET-MGMT-003',
      title: 'Management Trusted-Host / ACL Restrictions Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No trustedHostAclConfigured flag or trustedSourceCidrs list was provided for ${devLabel}.`,
      riskAndImpact: 'Without explicit source-IP allowlists, compromised internal hosts may reach administrative listeners.',
      remediationGuidance: 'Include management ACL / trusted-host definitions in the offline configuration export.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Network Device Benchmark — Management Access Control'],
    });
  } else if (
    normalized.trustedHostAclConfigured === false ||
    wildcardSources.length > 0 ||
    (normalized.trustedHostAclConfigured === true && normalized.trustedSourceCidrs.length === 0)
  ) {
    drafts.push({
      findingId: 'NET-MGMT-003',
      moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
      controlId: 'NET-MGMT-003',
      title:
        wildcardSources.length > 0
          ? 'Management Trusted-Host ACL Permits Wildcard (Any / 0.0.0.0/0) Sources'
          : 'Management Plane Lacks Explicit Trusted-Host / Source-IP ACL Restrictions',
      severity: 'High',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation:
        wildcardSources.length > 0
          ? `Wildcard management source entries detected on ${devLabel}: ${wildcardSources.join(', ')}. ${runtimeNote}`
          : `Management trusted-host ACL restriction is disabled or lacks scoped trusted CIDRs on ${devLabel}. ${runtimeNote}`,
      riskAndImpact:
        'Unrestricted management source access permits lateral movement from any reachable subnet to administrative CLI/GUI/API endpoints.',
      remediationGuidance:
        'Configure explicit management ACLs / permitted-IP lists restricting administrative access solely to hardened jump-host or out-of-band management subnets.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — Management Access Control'],
    });
  } else {
    drafts.push({
      findingId: 'NET-MGMT-003',
      moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
      controlId: 'NET-MGMT-003',
      title: `Management Trusted-Host ACL Configured (${normalized.trustedSourceCidrs.length} Scoped Source CIDR(s))`,
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Management access on ${devLabel} is restricted in configuration to ${normalized.trustedSourceCidrs.length} explicit CIDR/host entry(ies) with no wildcard sources. ${runtimeNote}`,
      riskAndImpact: 'Scoped management allowlists limit administrative reachability to authorized bastion subnets.',
      remediationGuidance: 'Periodically review permitted management CIDRs and verify runtime enforcement from non-management VLANs.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — Management Access Control'],
    });
  }

  // NET-MGMT-004: SSHv2-only & Cryptography Hardening
  if (normalized.sshEnabled === false) {
    drafts.push({
      findingId: 'NET-MGMT-004',
      moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
      controlId: 'NET-MGMT-004',
      title: 'SSH Management Service Disabled',
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `SSH management service is disabled in configuration on ${devLabel}.`,
      riskAndImpact: 'Disabled SSH removes the SSH protocol attack surface.',
      remediationGuidance: 'No action required unless break-glass CLI management is expected.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — SSH Hardening'],
    });
  } else if (normalized.sshVersion === null) {
    drafts.push({
      findingId: 'NET-MGMT-004',
      moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
      controlId: 'NET-MGMT-004',
      title: 'SSH Protocol Version & Cipher Posture Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `SSH protocol version metadata (sshVersion) was not present in the offline export for ${devLabel}.`,
      riskAndImpact: 'SSHv1 and legacy CBC/SHA-1/DH-group1 algorithms are vulnerable to downgrade and cryptographic attacks.',
      remediationGuidance: 'Include sshVersion and active SSH cipher/KEX settings in modules.mgmtPlane.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Network Device Benchmark — SSH Hardening'],
    });
  } else {
    const versionLower = normalized.sshVersion.toLowerCase();
    const allowsSshV1 =
      versionLower === '1' ||
      versionLower === '1.5' ||
      versionLower === '1.99' ||
      versionLower.includes('v1') ||
      versionLower.includes('1_and_2');
    const hasWeakCrypto = normalized.sshWeakCiphersOrKex.length > 0;

    if (allowsSshV1 || hasWeakCrypto) {
      drafts.push({
        findingId: 'NET-MGMT-004',
        moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
        controlId: 'NET-MGMT-004',
        title: allowsSshV1
          ? `Legacy SSHv1 Compatibility Permitted (${normalized.sshVersion})`
          : `Weak SSH Ciphers or Key Exchange Algorithms Configured (${normalized.sshWeakCiphersOrKex.length})`,
        severity: allowsSshV1 ? 'High' : 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `SSH posture on ${devLabel}: sshVersion='${normalized.sshVersion}'${hasWeakCrypto ? `, weak algorithms=[${normalized.sshWeakCiphersOrKex.join(', ')}]` : ''}. ${runtimeNote}`,
        riskAndImpact:
          'Permitting SSHv1 or deprecated CBC/ARC4/SHA-1/DH-group1 algorithms weakens confidentiality and integrity of privileged CLI sessions.',
        remediationGuidance:
          'Enforce SSH protocol version 2 exclusively and restrict ciphers/MACs/KEX to modern AEAD (AES-GCM/ChaCha20) and SHA-2 algorithms.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Network Device Benchmark — SSH Hardening'],
      });
    } else {
      drafts.push({
        findingId: 'NET-MGMT-004',
        moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
        controlId: 'NET-MGMT-004',
        title: `SSHv2-Only Enforced Without Reported Weak Algorithms (${normalized.sshVersion})`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Configuration evidence for ${devLabel} enforces SSH version '${normalized.sshVersion}' with zero reported weak ciphers/KEX. ${runtimeNote}`,
        riskAndImpact: 'SSHv2 with modern algorithms protects administrative sessions against downgrade attacks.',
        remediationGuidance: 'Periodically validate live SSH banner and negotiated algorithms during authorized maintenance windows.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CIS Network Device Benchmark — SSH Hardening'],
      });
    }
  }

  // NET-MGMT-005: Executive Login Banner & Idle Session Timeout
  const bannerMissing = normalized.loginBannerConfigured === false;
  const timeoutTooLong =
    normalized.idleTimeoutMinutes !== null &&
    (normalized.idleTimeoutMinutes <= 0 ||
      normalized.idleTimeoutMinutes > maxIdleTimeoutMinutes);

  if (normalized.loginBannerConfigured === null && normalized.idleTimeoutMinutes === null) {
    drafts.push({
      findingId: 'NET-MGMT-005',
      moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
      controlId: 'NET-MGMT-005',
      title: 'Administrative Login Banner & Idle Timeout Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Neither loginBannerConfigured nor idleTimeoutMinutes was included for ${devLabel}.`,
      riskAndImpact: 'Missing idle timeouts leave unattended privileged sessions open; missing warning banners weaken legal notice posture.',
      remediationGuidance: 'Include loginBannerConfigured and idleTimeoutMinutes in modules.mgmtPlane.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Network Device Benchmark — Session Timeout & Login Banner'],
    });
  } else if (bannerMissing || timeoutTooLong) {
    const reasons: string[] = [];
    if (bannerMissing) reasons.push('legal/login warning banner is not configured');
    if (timeoutTooLong) {
      reasons.push(
        normalized.idleTimeoutMinutes === 0
          ? 'idle session timeout is disabled (0 minutes)'
          : `idle session timeout (${normalized.idleTimeoutMinutes} min) exceeds baseline (${maxIdleTimeoutMinutes} min)`
      );
    }
    drafts.push({
      findingId: 'NET-MGMT-005',
      moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
      controlId: 'NET-MGMT-005',
      title: 'Management Session Idle Timeout or Login Banner Deficient',
      severity: timeoutTooLong ? 'Medium' : 'Low',
      resultStatus: timeoutTooLong ? 'fail' : 'warning',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `On ${devLabel}, ${reasons.join('; ')}.`,
      riskAndImpact:
        'Disabled or overly long executive timeouts expose unattended administrative terminals to unauthorized use.',
      remediationGuidance: `Configure an explicit authorized-use login banner and set CLI/GUI idle timeout to <= ${maxIdleTimeoutMinutes} minutes.`,
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — Session Timeout & Login Banner'],
    });
  } else {
    drafts.push({
      findingId: 'NET-MGMT-005',
      moduleId: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
      controlId: 'NET-MGMT-005',
      title: `Login Banner & Bounded Session Timeout Configured (${normalized.idleTimeoutMinutes ?? 'n/a'} min)`,
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Configuration on ${devLabel} confirms an executive login banner is present and idle timeout (${normalized.idleTimeoutMinutes ?? 'unbounded? no'} min) is within the ${maxIdleTimeoutMinutes}-minute baseline.`,
      riskAndImpact: 'Bounded session timeouts limit exposure of idle administrative sessions.',
      remediationGuidance: 'Maintain consistent timeout baselines across console, VTY, SSH, and Web GUI sessions.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — Session Timeout & Login Banner'],
    });
  }

  return drafts;
}

export const netMgmtPlaneExposureModule: ExecutableAssessmentModule = {
  id: NET_MGMT_PLANE_EXPOSURE_MODULE_ID,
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
            evidenceId: NET_MGMT_CONFIG_EVIDENCE_ID,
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
            evidenceId: NET_MGMT_CONFIG_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const section = parsed.bundle.modules.mgmtPlane;
    if (!section || typeof section !== 'object' || Array.isArray(section)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_MGMT_PLANE_SECTION',
            stage: 'evidence_collection',
            message:
              'Network & Firewall offline bundle does not include the required modules.mgmtPlane section.',
            evidenceId: NET_MGMT_CONFIG_EVIDENCE_ID,
            recoverable: true,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildNetworkSectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: NET_MGMT_CONFIG_EVIDENCE_ID,
      sectionName: 'mgmtPlane',
      sectionData: section as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [NET_MGMT_CONFIG_EVIDENCE_ID],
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
        missingRequiredEvidenceIds: [NET_MGMT_CONFIG_EVIDENCE_ID],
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
    const scope = content.scope as NetworkBundleScopeMetadata;
    const normalized = normalizeMgmtPlaneSection(section);

    const rawMaxIdle = Number(context.moduleSettings?.maxIdleTimeoutMinutes);
    const maxIdleTimeoutMinutes =
      Number.isFinite(rawMaxIdle) && rawMaxIdle >= 1 && rawMaxIdle <= 60
        ? Math.floor(rawMaxIdle)
        : 10;

    return evaluateMgmtPlaneChecks({
      normalized,
      device,
      scope,
      evidenceId: ev.evidenceId,
      evidenceSource: `offline_bundle:${content.schemaId}@${content.schemaVersion}`,
      evidenceTimestamp: ev.collectedAt,
      maxIdleTimeoutMinutes,
    });
  },
};
