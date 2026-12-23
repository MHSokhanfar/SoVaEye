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

export const VMWARE_TLS_POSTURE_MODULE_ID = 'vmware_tls_certificate_posture';
export const VMWARE_TLS_POSTURE_EVIDENCE_ID = 'vmware_tls_metadata';

export interface NormalizedVmwareTlsEndpointPolicy {
  readonly endpointId: string;
  readonly targetType: 'vcenter_rhttpproxy' | 'vcenter_vami' | 'vcenter_sts' | 'vcenter_directory' | 'esxi_host' | 'unknown';
  readonly targetName: string;
  readonly tls10Enabled: boolean | null;
  readonly tls11Enabled: boolean | null;
  readonly tls12Enabled: boolean | null;
  readonly tls13Enabled: boolean | null;
  readonly weakCiphersEnabled: boolean | null;
  readonly enabledWeakCipherNames: readonly string[];
}

export interface NormalizedVmwareCertificateMetadata {
  readonly certId: string;
  readonly targetType:
    | 'vcenter_machine_ssl'
    | 'vcenter_sts_signing'
    | 'vcenter_solution_user'
    | 'vcenter_vami'
    | 'esxi_host'
    | 'unknown';
  readonly targetName: string;
  readonly subjectCn: string | null;
  readonly sanDnsNames: readonly string[];
  readonly issuer: string | null;
  readonly issuerType:
    | 'enterprise_ca'
    | 'vmca_subordinate'
    | 'vmca_default_self_signed'
    | 'self_signed'
    | 'unknown';
  readonly notBefore: string | null;
  readonly notAfter: string | null;
  readonly keyAlgorithm: string | null;
  readonly keySizeBits: number | null;
  readonly signatureAlgorithm: string | null;
  readonly chainComplete: boolean | null;
  readonly hostnameMatchesTarget: boolean | null;
}

export interface NormalizedVmwareTlsPostureEvidence {
  readonly status: string;
  readonly esxiCertificateMode: 'vmca' | 'custom' | 'thumbprint' | 'unknown';
  readonly tlsVerificationStrict: boolean | null;
  readonly tlsEndpoints: readonly NormalizedVmwareTlsEndpointPolicy[] | null;
  readonly certificates: readonly NormalizedVmwareCertificateMetadata[] | null;
  readonly certificatesTruncated: boolean;
}

const WEAK_SIG_ALGS = ['md5', 'sha1', 'sha-1'];

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

function asNullableInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
}

function asNullableStr(v: unknown, maxLen = 160): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function normalizeEndpointTargetType(
  v: unknown
): NormalizedVmwareTlsEndpointPolicy['targetType'] {
  if (typeof v !== 'string') return 'unknown';
  const n = v.trim().toLowerCase();
  if (n === 'vcenter_rhttpproxy' || n === 'rhttpproxy' || n === 'vcenter_proxy') return 'vcenter_rhttpproxy';
  if (n === 'vcenter_vami' || n === 'vami') return 'vcenter_vami';
  if (n === 'vcenter_sts' || n === 'sts') return 'vcenter_sts';
  if (n === 'vcenter_directory' || n === 'ldaps' || n === 'vmdir') return 'vcenter_directory';
  if (n === 'esxi_host' || n === 'esxi') return 'esxi_host';
  return 'unknown';
}

function normalizeCertTargetType(
  v: unknown
): NormalizedVmwareCertificateMetadata['targetType'] {
  if (typeof v !== 'string') return 'unknown';
  const n = v.trim().toLowerCase();
  if (n === 'vcenter_machine_ssl' || n === 'machine_ssl') return 'vcenter_machine_ssl';
  if (n === 'vcenter_sts_signing' || n === 'sts_signing') return 'vcenter_sts_signing';
  if (n === 'vcenter_solution_user' || n === 'solution_user') return 'vcenter_solution_user';
  if (n === 'vcenter_vami' || n === 'vami') return 'vcenter_vami';
  if (n === 'esxi_host' || n === 'esxi') return 'esxi_host';
  return 'unknown';
}

function normalizeIssuerType(
  v: unknown
): NormalizedVmwareCertificateMetadata['issuerType'] {
  if (typeof v !== 'string') return 'unknown';
  const n = v.trim().toLowerCase();
  if (n === 'enterprise_ca' || n === 'custom_ca' || n === 'public_ca') return 'enterprise_ca';
  if (n === 'vmca_subordinate' || n === 'subordinate_vmca') return 'vmca_subordinate';
  if (n === 'vmca_default_self_signed' || n === 'vmca_default') return 'vmca_default_self_signed';
  if (n === 'self_signed' || n === 'self-signed') return 'self_signed';
  return 'unknown';
}

function normalizeCertMode(v: unknown): NormalizedVmwareTlsPostureEvidence['esxiCertificateMode'] {
  if (typeof v !== 'string') return 'unknown';
  const n = v.trim().toLowerCase();
  if (n === 'vmca') return 'vmca';
  if (n === 'custom') return 'custom';
  if (n === 'thumbprint') return 'thumbprint';
  return 'unknown';
}

export function normalizeVmwareTlsPostureEvidence(
  rawSection: Record<string, unknown>
): NormalizedVmwareTlsPostureEvidence {
  const tlsEndpoints: NormalizedVmwareTlsEndpointPolicy[] | null = Array.isArray(rawSection.tlsEndpoints)
    ? rawSection.tlsEndpoints
        .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object' && !Array.isArray(e)))
        .slice(0, 150)
        .map((er, idx) => ({
          endpointId: asNullableStr(er.endpointId, 96) ?? `tls-ep-${idx + 1}`,
          targetType: normalizeEndpointTargetType(er.targetType),
          targetName: asNullableStr(er.targetName, 128) ?? `endpoint-${idx + 1}`,
          tls10Enabled: asNullableBool(er.tls10Enabled),
          tls11Enabled: asNullableBool(er.tls11Enabled),
          tls12Enabled: asNullableBool(er.tls12Enabled),
          tls13Enabled: asNullableBool(er.tls13Enabled),
          weakCiphersEnabled: asNullableBool(er.weakCiphersEnabled),
          enabledWeakCipherNames: Array.isArray(er.enabledWeakCipherNames)
            ? er.enabledWeakCipherNames
                .filter((c): c is string => typeof c === 'string' && c.trim().length > 0)
                .slice(0, 20)
                .map((c) => c.trim().slice(0, 64))
            : [],
        }))
    : null;

  const certificates: NormalizedVmwareCertificateMetadata[] | null = Array.isArray(rawSection.certificates)
    ? rawSection.certificates
        .filter((c): c is Record<string, unknown> => Boolean(c && typeof c === 'object' && !Array.isArray(c)))
        .slice(0, 200)
        .map((cr, idx) => ({
          certId: asNullableStr(cr.certId, 96) ?? `cert-${idx + 1}`,
          targetType: normalizeCertTargetType(cr.targetType),
          targetName: asNullableStr(cr.targetName, 128) ?? `cert-target-${idx + 1}`,
          subjectCn: asNullableStr(cr.subjectCn, 160),
          sanDnsNames: Array.isArray(cr.sanDnsNames)
            ? cr.sanDnsNames
                .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
                .slice(0, 30)
                .map((s) => s.trim().slice(0, 128))
            : [],
          issuer: asNullableStr(cr.issuer, 180),
          issuerType: normalizeIssuerType(cr.issuerType),
          notBefore: asNullableStr(cr.notBefore, 64),
          notAfter: asNullableStr(cr.notAfter, 64),
          keyAlgorithm: asNullableStr(cr.keyAlgorithm, 32),
          keySizeBits: asNullableInt(cr.keySizeBits),
          signatureAlgorithm: asNullableStr(cr.signatureAlgorithm, 64),
          chainComplete: asNullableBool(cr.chainComplete),
          hostnameMatchesTarget: asNullableBool(cr.hostnameMatchesTarget),
        }))
    : null;

  return {
    status: (asNullableStr(rawSection.status, 32) ?? 'ok').toLowerCase(),
    esxiCertificateMode: normalizeCertMode(rawSection.esxiCertificateMode),
    tlsVerificationStrict: asNullableBool(rawSection.tlsVerificationStrict),
    tlsEndpoints,
    certificates,
    certificatesTruncated: Boolean(rawSection.certificatesTruncated),
  };
}

export function evaluateVmwareTlsPostureChecks(params: {
  readonly evidenceId: string;
  readonly evidenceTimestamp: string;
  readonly evidenceSource: string;
  readonly data: NormalizedVmwareTlsPostureEvidence;
  readonly scope: VmwareBundleScopeMetadata;
  readonly vcenter: VmwareVcenterMetadata;
  readonly esxiHosts: readonly VmwareEsxiHostMetadata[];
  readonly environmentSupport: VmwareEnvironmentSupportResult;
  readonly crossLayerConflicts: readonly VmwareEvidenceConflict[];
  readonly stale: boolean;
  readonly ageHours: number;
  readonly now: Date;
  readonly certCriticalDays: number;
  readonly certWarningDays: number;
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
    now,
    certCriticalDays,
    certWarningDays,
  } = params;

  const baseRef = {
    moduleId: VMWARE_TLS_POSTURE_MODULE_ID,
    evidenceReferences: [evidenceId],
    evidenceSource,
    evidenceTimestamp,
  };

  // Detect TLS-specific vCenter vs ESXi conflicts (e.g., certificate target references host not in esxiHosts or wrong vCenter hostname)
  const tlsConflicts: string[] = [];
  const knownHostnames = new Set(esxiHosts.map((h) => h.hostname.toLowerCase()));
  const normalizedVcHost = vcenter.hostname?.toLowerCase() ?? null;

  for (const cert of data.certificates ?? []) {
    if (
      cert.targetType === 'vcenter_machine_ssl' &&
      normalizedVcHost &&
      cert.targetName.toLowerCase() !== normalizedVcHost
    ) {
      tlsConflicts.push(
        `Machine SSL certificate target '${cert.targetName}' does not match vCenter hostname '${vcenter.hostname}'`
      );
    }
    if (
      cert.targetType === 'esxi_host' &&
      knownHostnames.size > 0 &&
      !knownHostnames.has(cert.targetName.toLowerCase())
    ) {
      tlsConflicts.push(
        `ESXi certificate target '${cert.targetName}' is not present in bundle esxiHosts inventory`
      );
    }
  }

  // VMW-TLS-000: Scope, freshness, truncation & vCenter/host identity conflicts
  if (crossLayerConflicts.length > 0 || tlsConflicts.length > 0) {
    const allConflicts = [
      ...crossLayerConflicts.map((c) => `[${c.code}] ${c.detail}`),
      ...tlsConflicts.map((t) => `[TLS_INVENTORY_CONFLICT] ${t}`),
    ];
    findings.push({
      ...baseRef,
      findingId: 'VMW-TLS-000-CONFLICT',
      controlId: 'VMW-TLS-000',
      title: 'Conflicting vCenter / ESXi TLS & Inventory Identity Evidence',
      severity: 'High',
      resultStatus: 'fail',
      technicalExplanation: `Conflicting inventory and certificate metadata detected: ${allConflicts.join(' ')}`,
      riskAndImpact:
        'Mismatched certificate targets or conflicting host-to-vCenter records indicate stale inventory exports or misconfigured PKI identities.',
      remediationGuidance:
        'Re-export a fresh read-only VMware bundle from the authoritative vCenter Server and verify host certificate bindings.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  } else if (stale || data.certificatesTruncated || scope.singleHostSnapshot) {
    const notes: string[] = [];
    if (scope.singleHostSnapshot) {
      notes.push(
        'Single ESXi host snapshot: TLS/certificate results cover only the collected host and do NOT assess vCenter Server Machine SSL, STS signing, or other hosts.'
      );
    }
    if (stale) notes.push(`Bundle is stale (${ageHours} hours old).`);
    if (data.certificatesTruncated) notes.push('Certificate list was truncated by collector limits.');
    findings.push({
      ...baseRef,
      findingId: 'VMW-TLS-000-SCOPE',
      controlId: 'VMW-TLS-000',
      title: 'TLS & Certificate Assessment Scope and Freshness Boundaries',
      severity: stale ? 'Medium' : 'Informational',
      resultStatus: stale || data.certificatesTruncated ? 'warning' : 'not_assessed',
      technicalExplanation: `${notes.join(' ')} Offline certificate metadata does not replace live IP-pinned TLS handshake validation against reachable HTTPS endpoints.`,
      riskAndImpact:
        'Stale or partial exports can miss newly expiring certificates or uncollected vCenter services.',
      remediationGuidance:
        'Collect fresh vCenter + ESXi certificate exports covering all hosts and vCenter certificate stores.',
      confidence: 'High',
      evidenceQuality: data.certificatesTruncated ? 'partial' : 'verified',
    });
  }

  // VMW-TLS-001: vCenter/ESXi Lifecycle Context & Remote Syslog TLS Transport
  const lifecycleIssues: string[] = [];
  if (environmentSupport.vcenterSupport?.lifecycle === 'eol') {
    lifecycleIssues.push(`vCenter ${environmentSupport.vcenterSupport.displayName} is End of General Support`);
  }
  const eolHosts = environmentSupport.hostSupports.filter((h) => h.evaluation.lifecycle === 'eol');
  if (eolHosts.length > 0) {
    lifecycleIssues.push(
      `${eolHosts.length} ESXi host(s) run EOL release(s): ${eolHosts.map((h) => h.hostname).join(', ')}`
    );
  }
  const syslogCleartext =
    vcenter.present &&
    vcenter.loggingAudit &&
    vcenter.loggingAudit.remoteSyslogConfigured === true &&
    vcenter.loggingAudit.syslogProtocol &&
    !vcenter.loggingAudit.syslogProtocol.toLowerCase().includes('tls');

  if (lifecycleIssues.length > 0 || syslogCleartext) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-TLS-001-FAIL',
      controlId: 'VMW-TLS-001',
      title: 'vSphere Lifecycle Support or Unencrypted vCenter Syslog Transport Issues',
      severity: lifecycleIssues.length > 0 ? 'High' : 'Medium',
      resultStatus: 'fail',
      technicalExplanation: `${[
        ...lifecycleIssues,
        ...(syslogCleartext
          ? [`vCenter remote Syslog uses unencrypted protocol '${vcenter.loggingAudit!.syslogProtocol}' instead of TLS`]
          : []),
      ].join('; ')}. Lifecycle checks rely strictly on official release support windows and never claim CVE presence solely from version strings.`,
      riskAndImpact:
        'Unsupported vSphere releases lack current cryptographic updates, and cleartext Syslog exposes control-plane audit logs in transit.',
      remediationGuidance:
        'Upgrade End-of-Support vCenter/ESXi components to a supported vSphere release and configure vCenter remote Syslog forwarding over TLS.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  } else if (environmentSupport.hasUnknownVersionComponent) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-TLS-001-UNKNOWN',
      controlId: 'VMW-TLS-001',
      title: 'Unverified VMware Version Lifecycle Metadata',
      severity: 'Low',
      resultStatus: 'insufficient_evidence',
      technicalExplanation: `${environmentSupport.supportNote}`,
      riskAndImpact: 'Version support status could not be confirmed deterministically.',
      remediationGuidance: 'Verify vCenter and ESXi version/build strings against Broadcom lifecycle tables.',
      confidence: 'Low',
      evidenceQuality: 'partial',
    });
  }

  // VMW-TLS-002: Deprecated TLS 1.0 / TLS 1.1 Protocol Disablement & Weak Ciphers
  if (!data.tlsEndpoints || data.tlsEndpoints.length === 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-TLS-002-MISSING',
      controlId: 'VMW-TLS-002',
      title: 'Insufficient Evidence: TLS Protocol Configuration Missing',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation:
        'modules.tlsCertificates.tlsEndpoints was missing or empty. TLS 1.0/1.1 disablement and cipher posture could not be verified.',
      riskAndImpact: 'Deprecated TLS protocols or weak cipher suites could remain active undetected.',
      remediationGuidance: 'Include vCenter TLS Reconfigurator / rhttpproxy / VAMI / ESXi TLS protocol configuration in the offline export.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    const legacyTlsEndpoints: string[] = [];
    const weakCipherEndpoints: string[] = [];
    const noModernTlsEndpoints: string[] = [];
    const incompleteTlsEndpoints: string[] = [];

    for (const ep of data.tlsEndpoints) {
      if (ep.tls10Enabled === null || ep.tls11Enabled === null || ep.tls12Enabled === null) {
        incompleteTlsEndpoints.push(`${ep.targetName} (${ep.targetType})`);
        continue;
      }
      const badProtos: string[] = [];
      if (ep.tls10Enabled === true) badProtos.push('TLS 1.0');
      if (ep.tls11Enabled === true) badProtos.push('TLS 1.1');
      if (badProtos.length > 0) {
        legacyTlsEndpoints.push(`${ep.targetName}/${ep.targetType} [${badProtos.join(', ')}]`);
      }
      if (ep.tls12Enabled === false && ep.tls13Enabled !== true) {
        noModernTlsEndpoints.push(`${ep.targetName}/${ep.targetType}`);
      }
      if (ep.weakCiphersEnabled === true || ep.enabledWeakCipherNames.length > 0) {
        weakCipherEndpoints.push(
          `${ep.targetName}/${ep.targetType}${ep.enabledWeakCipherNames.length > 0 ? ` (${ep.enabledWeakCipherNames.join(', ')})` : ''}`
        );
      }
    }

    if (legacyTlsEndpoints.length > 0 || weakCipherEndpoints.length > 0 || noModernTlsEndpoints.length > 0) {
      const reasons: string[] = [];
      if (legacyTlsEndpoints.length > 0) {
        reasons.push(`Deprecated TLS 1.0/1.1 enabled on: ${legacyTlsEndpoints.join('; ')}`);
      }
      if (weakCipherEndpoints.length > 0) {
        reasons.push(`Weak cipher suites enabled on: ${weakCipherEndpoints.join('; ')}`);
      }
      if (noModernTlsEndpoints.length > 0) {
        reasons.push(`TLS 1.2/1.3 disabled on: ${noModernTlsEndpoints.join('; ')}`);
      }
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-002-FAIL',
        controlId: 'VMW-TLS-002',
        title: 'Deprecated TLS 1.0/1.1 Protocols or Weak Ciphers Enabled on vSphere Endpoints',
        severity: 'High',
        resultStatus: 'fail',
        technicalExplanation: `${reasons.join('. ')}.`,
        riskAndImpact:
          'Supporting TLS 1.0, TLS 1.1, or weak ciphers exposes vCenter/ESXi management traffic to downgrade attacks and fails modern compliance baselines.',
        remediationGuidance:
          'Disable TLS 1.0 and TLS 1.1 across vCenter Server (via VMware TLS Reconfigurator) and all ESXi hosts (UserVars.ESXiVPsDisabledProtocols), enforcing TLS 1.2/1.3 with AEAD ciphers only.',
        confidence: 'High',
        evidenceQuality: incompleteTlsEndpoints.length > 0 ? 'partial' : 'verified',
        benchmarkMapping: ['VMware Managing TLS Protocol Configuration in vSphere', 'CIS VMware ESXi / vCenter Benchmark'],
      });
    } else if (incompleteTlsEndpoints.length > 0) {
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-002-INCOMPLETE',
        controlId: 'VMW-TLS-002',
        title: 'Insufficient Evidence: Incomplete TLS Protocol Flags on One or More Endpoints',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        technicalExplanation: `Missing TLS 1.0/1.1/1.2 boolean flags for: ${incompleteTlsEndpoints.join(', ')}. Missing flags are never treated as PASS.`,
        riskAndImpact: 'Deprecated TLS protocol status could not be confirmed for every endpoint.',
        remediationGuidance: 'Collect explicit TLS protocol flags for all vCenter services and ESXi hosts.',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    } else {
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-002-PASS',
        controlId: 'VMW-TLS-002',
        title: `TLS 1.2/1.3 Only Enforced Across All ${data.tlsEndpoints.length} Collected vSphere Endpoint(s)`,
        severity: 'Informational',
        resultStatus: 'pass',
        technicalExplanation: `Verified TLS 1.0 and TLS 1.1 are disabled, TLS 1.2+ is enabled, and no weak ciphers are active across all ${data.tlsEndpoints.length} collected endpoint(s).`,
        riskAndImpact: 'vSphere control-plane transport protocols meet modern cryptographic standards.',
        remediationGuidance: 'Re-verify TLS protocol settings after vSphere upgrades or appliance redeployments.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['VMware Managing TLS Protocol Configuration in vSphere'],
      });
    }
  }

  // VMW-TLS-003, 004, 005: Certificate Expiration Edge Cases, Trust/CA Mode & Crypto Strength
  if (!data.certificates || data.certificates.length === 0) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-TLS-003-MISSING',
      controlId: 'VMW-TLS-003',
      title: 'Insufficient Evidence: vCenter & ESXi Certificate Metadata Missing',
      severity: 'Medium',
      resultStatus: 'insufficient_evidence',
      technicalExplanation:
        'modules.tlsCertificates.certificates was missing or empty. Certificate expiration horizons, CA trust mode, chain completeness, and cryptographic strength cannot be verified.',
      riskAndImpact:
        'Expiring vCenter Machine SSL or STS signing certificates can cause sudden vCenter outages and broken authentication.',
      remediationGuidance:
        'Export public certificate metadata (subject, issuer, notBefore, notAfter, key algorithm/size, signature algorithm — never private keys) for vCenter Machine SSL, STS signing, and ESXi hosts.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    const expiredCerts: string[] = [];
    const notYetValidCerts: string[] = [];
    const criticalExpiringCerts: string[] = [];
    const warningExpiringCerts: string[] = [];
    const missingDatesCerts: string[] = [];

    const selfSignedCerts: string[] = [];
    const vmcaDefaultCerts: string[] = [];
    const brokenChainCerts: string[] = [];
    const hostnameMismatchCerts: string[] = [];
    const missingTrustMetaCerts: string[] = [];

    const weakCryptoCerts: string[] = [];
    const missingCryptoMetaCerts: string[] = [];

    const nowMs = now.getTime();
    const MS_PER_DAY = 24 * 60 * 60 * 1000;

    for (const cert of data.certificates) {
      const label = `${cert.targetName} [${cert.targetType}]`;

      // Expiration edge cases
      const nbDate = cert.notBefore ? new Date(cert.notBefore) : new Date(NaN);
      const naDate = cert.notAfter ? new Date(cert.notAfter) : new Date(NaN);
      if (Number.isNaN(nbDate.getTime()) || Number.isNaN(naDate.getTime())) {
        missingDatesCerts.push(`${label} (missing/invalid notBefore or notAfter)`);
      } else {
        const daysRemaining = (naDate.getTime() - nowMs) / MS_PER_DAY;
        if (naDate.getTime() <= nowMs) {
          expiredCerts.push(`${label} expired on ${naDate.toISOString().slice(0, 10)}`);
        } else if (nbDate.getTime() > nowMs) {
          notYetValidCerts.push(`${label} not valid until ${nbDate.toISOString().slice(0, 10)}`);
        } else if (daysRemaining <= certCriticalDays) {
          criticalExpiringCerts.push(
            `${label} expires in ${Math.max(0, Math.floor(daysRemaining))} day(s) (${naDate.toISOString().slice(0, 10)})`
          );
        } else if (daysRemaining <= certWarningDays) {
          warningExpiringCerts.push(
            `${label} expires in ${Math.floor(daysRemaining)} day(s) (${naDate.toISOString().slice(0, 10)})`
          );
        }
      }

      // Trust, CA mode, chain & hostname matching
      if (cert.issuerType === 'self_signed') {
        selfSignedCerts.push(label);
      } else if (cert.issuerType === 'vmca_default_self_signed') {
        vmcaDefaultCerts.push(label);
      } else if (cert.issuerType === 'unknown') {
        missingTrustMetaCerts.push(`${label} (issuerType unknown)`);
      }

      if (cert.chainComplete === false) {
        brokenChainCerts.push(label);
      } else if (cert.chainComplete === null) {
        missingTrustMetaCerts.push(`${label} (chainComplete missing)`);
      }

      if (cert.hostnameMatchesTarget === false) {
        hostnameMismatchCerts.push(`${label} (CN=${cert.subjectCn ?? 'none'})`);
      }

      // Cryptographic strength
      const alg = (cert.keyAlgorithm ?? '').toUpperCase();
      const sig = (cert.signatureAlgorithm ?? '').toLowerCase();
      if (!alg || cert.keySizeBits === null || !sig) {
        missingCryptoMetaCerts.push(label);
      } else {
        if (alg.includes('RSA') && cert.keySizeBits < 2048) {
          weakCryptoCerts.push(`${label} uses weak RSA-${cert.keySizeBits}`);
        } else if ((alg.includes('EC') || alg.includes('ECDSA')) && cert.keySizeBits < 256) {
          weakCryptoCerts.push(`${label} uses weak ECDSA-${cert.keySizeBits}`);
        }
        if (WEAK_SIG_ALGS.some((w) => sig.includes(w))) {
          weakCryptoCerts.push(`${label} uses deprecated signature algorithm '${cert.signatureAlgorithm}'`);
        }
      }
    }

    // VMW-TLS-003: Certificate Expiration & Validity Window
    if (expiredCerts.length > 0) {
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-003-EXPIRED',
        controlId: 'VMW-TLS-003',
        title: `Expired vSphere Certificate(s) Detected (${expiredCerts.length})`,
        severity: 'Critical',
        resultStatus: 'fail',
        technicalExplanation: `Expired certificate(s): ${expiredCerts.join('; ')}.${notYetValidCerts.length > 0 ? ` Not-yet-valid: ${notYetValidCerts.join('; ')}.` : ''}${criticalExpiringCerts.length > 0 ? ` Expiring <=${certCriticalDays}d: ${criticalExpiringCerts.join('; ')}.` : ''}`,
        riskAndImpact:
          'Expired Machine SSL, STS signing, or ESXi certificates break TLS verification, cause vCenter/host communication outages, and encourage operators to bypass certificate validation.',
        remediationGuidance:
          'Immediately renew and replace expired vCenter/STS/ESXi certificates via VMware Certificate Manager or vSphere Client Certificate Management.',
        confidence: 'High',
        evidenceQuality: missingDatesCerts.length > 0 ? 'partial' : 'verified',
        benchmarkMapping: ['VMware vSphere Certificate Management Best Practices'],
      });
    } else if (notYetValidCerts.length > 0 || criticalExpiringCerts.length > 0) {
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-003-IMMINENT',
        controlId: 'VMW-TLS-003',
        title: 'vSphere Certificate(s) Not Yet Valid or Expiring Imminently',
        severity: 'High',
        resultStatus: 'fail',
        technicalExplanation: `${[
          ...(notYetValidCerts.length > 0 ? [`Not yet valid (notBefore in future): ${notYetValidCerts.join('; ')}`] : []),
          ...(criticalExpiringCerts.length > 0
            ? [`Expiring within ${certCriticalDays} days: ${criticalExpiringCerts.join('; ')}`]
            : []),
        ].join('. ')}.`,
        riskAndImpact:
          'Imminently expiring or future-dated certificates risk imminent TLS trust failure or authentication outage across vCenter and ESXi hosts.',
        remediationGuidance:
          'Schedule immediate certificate renewal and verify NTP clock synchronization across vCenter Server and ESXi hosts.',
        confidence: 'High',
        evidenceQuality: missingDatesCerts.length > 0 ? 'partial' : 'verified',
      });
    } else if (missingDatesCerts.length > 0) {
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-003-MISSING-DATES',
        controlId: 'VMW-TLS-003',
        title: 'Insufficient Evidence: Certificate Validity Dates Missing or Unparseable',
        severity: 'Medium',
        resultStatus: 'insufficient_evidence',
        technicalExplanation: `Certificate validity timestamps were missing or invalid for: ${missingDatesCerts.join('; ')}. Missing expiration metadata is never evaluated as PASS.`,
        riskAndImpact: 'Cannot verify whether affected vSphere certificates are expired or nearing expiration.',
        remediationGuidance: 'Ensure ISO-8601 notBefore and notAfter timestamps are exported for every certificate.',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    } else if (warningExpiringCerts.length > 0) {
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-003-WARN',
        controlId: 'VMW-TLS-003',
        title: `vSphere Certificate(s) Expiring Within ${certWarningDays}-Day Warning Window`,
        severity: 'Medium',
        resultStatus: 'warning',
        technicalExplanation: `Certificate(s) approaching expiration: ${warningExpiringCerts.join('; ')}.`,
        riskAndImpact: 'Unplanned certificate expiration can disrupt vSphere management, STS token signing, or host trust.',
        remediationGuidance: 'Plan certificate rotation before entering the 30-day critical window.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-003-PASS',
        controlId: 'VMW-TLS-003',
        title: `All ${data.certificates.length} vSphere Certificate(s) Valid Beyond ${certWarningDays}-Day Horizon`,
        severity: 'Informational',
        resultStatus: 'pass',
        technicalExplanation: `Verified valid notBefore/notAfter windows (> ${certWarningDays} days remaining) for all ${data.certificates.length} collected certificate(s).`,
        riskAndImpact: 'No imminent certificate expiration risk identified in collected stores.',
        remediationGuidance: 'Maintain automated expiry alerting for vCenter Machine SSL, STS signing, and ESXi certificates.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // VMW-TLS-004: Certificate Trust, CA Mode (VMCA vs Enterprise CA), Chain & Hostname Match
    if (selfSignedCerts.length > 0 || brokenChainCerts.length > 0 || hostnameMismatchCerts.length > 0) {
      const trustIssues: string[] = [];
      if (selfSignedCerts.length > 0) trustIssues.push(`Self-signed certs: ${selfSignedCerts.join(', ')}`);
      if (brokenChainCerts.length > 0) trustIssues.push(`Incomplete chain: ${brokenChainCerts.join(', ')}`);
      if (hostnameMismatchCerts.length > 0) trustIssues.push(`CN/SAN hostname mismatch: ${hostnameMismatchCerts.join(', ')}`);
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-004-FAIL',
        controlId: 'VMW-TLS-004',
        title: 'vSphere Certificate Trust, Chain, or Hostname Identity Failures',
        severity: 'High',
        resultStatus: 'fail',
        technicalExplanation: `PKI trust issues detected: ${trustIssues.join('; ')}.${vmcaDefaultCerts.length > 0 ? ` Default self-signed VMCA certs also present: ${vmcaDefaultCerts.join(', ')}.` : ''}`,
        riskAndImpact:
          'Self-signed certificates, broken chains, or hostname mismatches facilitate Man-in-the-Middle attacks and train operators to ignore browser/API TLS warnings.',
        remediationGuidance:
          'Replace self-signed or mismatched certificates with certificates signed by an Enterprise CA (or configure VMCA as a Subordinate CA) including accurate DNS SAN entries and complete intermediate chains.',
        confidence: 'High',
        evidenceQuality: missingTrustMetaCerts.length > 0 ? 'partial' : 'verified',
        benchmarkMapping: ['VMware vSphere Security Configuration Guide — PKI / VMCA'],
      });
    } else if (vmcaDefaultCerts.length > 0) {
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-004-VMCA-DEFAULT',
        controlId: 'VMW-TLS-004',
        title: `Default Self-Signed VMCA Certificates In Use (${vmcaDefaultCerts.length})`,
        severity: 'Medium',
        resultStatus: 'warning',
        technicalExplanation: `The following endpoint(s) use default self-signed VMCA certificates rather than an Enterprise PKI or Subordinate VMCA chain: ${vmcaDefaultCerts.join(', ')}.`,
        riskAndImpact:
          'Default VMCA root certificates are not natively trusted by enterprise workstations and API clients unless explicitly distributed.',
        remediationGuidance:
          'Replace vCenter Machine SSL certificates with Enterprise CA-signed certificates or configure VMCA as an Enterprise Subordinate CA.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else if (missingTrustMetaCerts.length > 0) {
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-004-MISSING',
        controlId: 'VMW-TLS-004',
        title: 'Insufficient Evidence: Certificate Issuer or Chain Completeness Metadata Missing',
        severity: 'Low',
        resultStatus: 'insufficient_evidence',
        technicalExplanation: `Issuer classification or chain completeness was unavailable for: ${missingTrustMetaCerts.slice(0, 6).join('; ')}.`,
        riskAndImpact: 'Certificate trust posture cannot be verified as PASS without issuer and chain metadata.',
        remediationGuidance: 'Export issuerType and chainComplete flags for all vSphere certificates.',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    } else {
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-004-PASS',
        controlId: 'VMW-TLS-004',
        title: 'vSphere Certificates Issued by Enterprise/Subordinate CA with Complete Chains',
        severity: 'Informational',
        resultStatus: 'pass',
        technicalExplanation: `All ${data.certificates.length} certificate(s) use Enterprise CA or Subordinate VMCA trust with complete chains and matching hostnames.`,
        riskAndImpact: 'Management clients can perform strict TLS verification without trust overrides.',
        remediationGuidance: 'Maintain strict certificate verification across all automation tools and clients.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }

    // VMW-TLS-005: Certificate Cryptographic Strength
    if (weakCryptoCerts.length > 0) {
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-005-FAIL',
        controlId: 'VMW-TLS-005',
        title: `Weak Cryptographic Key Size or Signature Algorithm on ${weakCryptoCerts.length} Certificate(s)`,
        severity: 'High',
        resultStatus: 'fail',
        technicalExplanation: `Weak certificate cryptography detected: ${weakCryptoCerts.join('; ')}.`,
        riskAndImpact:
          'Keys under RSA-2048/ECDSA-256 or SHA-1/MD5 signatures are cryptographically deprecated and vulnerable to forgery or factoring.',
        remediationGuidance:
          'Reissue affected certificates with RSA >= 2048-bit (or ECDSA P-256+) keys and SHA-256/SHA-384 signatures.',
        confidence: 'High',
        evidenceQuality: missingCryptoMetaCerts.length > 0 ? 'partial' : 'verified',
      });
    } else if (missingCryptoMetaCerts.length > 0) {
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-005-MISSING',
        controlId: 'VMW-TLS-005',
        title: 'Insufficient Evidence: Certificate Key Size or Signature Algorithm Missing',
        severity: 'Low',
        resultStatus: 'insufficient_evidence',
        technicalExplanation: `Key algorithm, key size, or signature algorithm was not provided for: ${missingCryptoMetaCerts.slice(0, 6).join(', ')}.`,
        riskAndImpact: 'Certificate cryptographic strength cannot be verified without key and signature metadata.',
        remediationGuidance: 'Include keyAlgorithm, keySizeBits, and signatureAlgorithm in the read-only certificate export.',
        confidence: 'Low',
        evidenceQuality: 'partial',
      });
    } else {
      findings.push({
        ...baseRef,
        findingId: 'VMW-TLS-005-PASS',
        controlId: 'VMW-TLS-005',
        title: 'vSphere Certificates Meet Modern Key Size and SHA-2 Signature Baselines',
        severity: 'Informational',
        resultStatus: 'pass',
        technicalExplanation: `All ${data.certificates.length} certificate(s) meet RSA >= 2048 / ECDSA >= 256 and SHA-256+ signature baselines.`,
        riskAndImpact: 'Certificate key and signature algorithms resist modern cryptographic attacks.',
        remediationGuidance: 'Enforce RSA-2048+/ECDSA-P256+ and SHA-256+ in Enterprise CA certificate templates.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    }
  }

  // VMW-TLS-006: ESXi Certificate Mode & Strict TLS Verification Posture
  if (data.esxiCertificateMode === 'thumbprint' || data.tlsVerificationStrict === false) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-TLS-006-FAIL',
      controlId: 'VMW-TLS-006',
      title: 'Legacy Thumbprint Certificate Mode or Relaxed TLS Verification Configured',
      severity: 'Medium',
      resultStatus: 'fail',
      technicalExplanation: `vCenter ESXi certificate mode is '${data.esxiCertificateMode}' and tlsVerificationStrict=${String(data.tlsVerificationStrict)}.`,
      riskAndImpact:
        'Legacy thumbprint verification mode bypasses full PKI chain validation between vCenter and ESXi hosts, weakening MITM resistance.',
      remediationGuidance:
        'Set vCenter vpxd.certmgmt.mode to "vmca" (with Subordinate CA) or "custom" and enforce strict TLS certificate validation.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['VMware vSphere Security Configuration Guide — Certificate Mode'],
    });
  } else if (data.esxiCertificateMode === 'unknown' && data.tlsVerificationStrict === null) {
    findings.push({
      ...baseRef,
      findingId: 'VMW-TLS-006-MISSING',
      controlId: 'VMW-TLS-006',
      title: 'Insufficient Evidence: vCenter ESXi Certificate Verification Mode Unavailable',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      technicalExplanation:
        'Neither esxiCertificateMode (vpxd.certmgmt.mode) nor tlsVerificationStrict was included in modules.tlsCertificates.',
      riskAndImpact: 'Cannot verify whether vCenter uses CA-based verification or legacy thumbprint mode for ESXi hosts.',
      remediationGuidance: 'Include vpxd.certmgmt.mode metadata in the offline vCenter bundle.',
      confidence: 'Low',
      evidenceQuality: 'missing',
    });
  } else {
    findings.push({
      ...baseRef,
      findingId: 'VMW-TLS-006-PASS',
      controlId: 'VMW-TLS-006',
      title: `Strict Certificate Verification Active (ESXi Cert Mode: ${data.esxiCertificateMode})`,
      severity: 'Informational',
      resultStatus: 'pass',
      technicalExplanation: `vCenter enforces strict TLS certificate validation using certificate mode '${data.esxiCertificateMode}'.`,
      riskAndImpact: 'vCenter validates ESXi host certificates against trusted CA chains rather than static thumbprints.',
      remediationGuidance: 'Maintain CA-backed certificate management across all vSphere clusters.',
      confidence: 'High',
      evidenceQuality: 'verified',
    });
  }

  return findings;
}

export const vmwareTlsCertificatePostureModule: ExecutableAssessmentModule = {
  id: VMWARE_TLS_POSTURE_MODULE_ID,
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
            evidenceId: VMWARE_TLS_POSTURE_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const bundle: ValidatedVmwareBundleEnvelope = parsed.bundle;
    const rawSection = bundle.modules.tlsCertificates;
    if (!rawSection || typeof rawSection !== 'object' || Array.isArray(rawSection)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_VMWARE_SECTION',
            stage: 'evidence_collection',
            message:
              'VMware offline bundle does not contain the required modules.tlsCertificates section.',
            evidenceId: VMWARE_TLS_POSTURE_EVIDENCE_ID,
            recoverable: true,
            timestamp: bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildVmwareSectionEvidence({
      context,
      bundle,
      evidenceType: VMWARE_TLS_POSTURE_EVIDENCE_ID,
      sectionName: 'tlsCertificates',
      sectionData: rawSection as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [VMWARE_TLS_POSTURE_EVIDENCE_ID],
      errors: built.collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(
    batch: CollectedEvidenceBatch,
    _context: AssessmentModuleExecutionContext
  ): Promise<ValidatedEvidenceBatch> {
    const ev = batch.evidence.find((e) => e.evidenceType === VMWARE_TLS_POSTURE_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [VMWARE_TLS_POSTURE_EVIDENCE_ID],
        errors: [],
      };
    }
    const content = asRecord(ev.content);
    const rawSection = asRecord(content.section);
    const normalized = normalizeVmwareTlsPostureEvidence(rawSection);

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
      (e) => e.evidenceType === VMWARE_TLS_POSTURE_EVIDENCE_ID
    );
    if (!ev) return [];
    const content = asRecord(ev.content);
    const data = content.normalized as NormalizedVmwareTlsPostureEvidence;
    const scope = content.scope as VmwareBundleScopeMetadata;
    const vcenter = content.vcenter as VmwareVcenterMetadata;
    const esxiHosts = (content.esxiHosts as readonly VmwareEsxiHostMetadata[]) ?? [];
    const environmentSupport = content.environmentSupport as VmwareEnvironmentSupportResult;
    const crossLayerConflicts = (content.crossLayerConflicts as readonly VmwareEvidenceConflict[]) ?? [];

    const certCriticalDays =
      typeof context.moduleSettings.certCriticalDays === 'number' &&
      Number.isFinite(context.moduleSettings.certCriticalDays)
        ? Math.max(1, Math.min(90, Math.trunc(context.moduleSettings.certCriticalDays)))
        : 30;
    const certWarningDays =
      typeof context.moduleSettings.certWarningDays === 'number' &&
      Number.isFinite(context.moduleSettings.certWarningDays)
        ? Math.max(certCriticalDays + 1, Math.min(365, Math.trunc(context.moduleSettings.certWarningDays)))
        : 90;

    let now = new Date();
    if (typeof context.moduleSettings.referenceNow === 'string') {
      const parsedNow = new Date(context.moduleSettings.referenceNow);
      if (!Number.isNaN(parsedNow.getTime())) {
        now = parsedNow;
      }
    }

    return evaluateVmwareTlsPostureChecks({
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
      now,
      certCriticalDays,
      certWarningDays,
    });
  },
};
